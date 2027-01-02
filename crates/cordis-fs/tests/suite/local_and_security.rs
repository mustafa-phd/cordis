#[cfg(unix)]
use crate::common::create_fifo;
use crate::common::{TestDir, WatchHarness, assert_err, confined_local_fs, local_fs, next_matching_event, pos_lt, recv_timeout, set_mtime, wait_until, watch_hub_lock, watch_off_runtime};
use cordis_fs::local::confine::{
  ConfineError, canonicalize_best_effort, canonicalize_confined, canonicalize_under_canon_root, has_traversal_or_abs, non_empty_parent, normalize_confined_rel_path, parent_dir_or_dot,
  read_bounded_bytes, read_bounded_string, read_bounded_string_async, read_bounded_string_nofollow, resolve_relative_path,
};
use cordis_fs::local::safe_open::{
  SafeOpenOptions, create_dir_all_leaf_nofollow, create_dir_all_nofollow, is_symlink_io_error, open_dir_leaf_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow,
  open_file_nofollow_in, open_file_nofollow_in_dir,
};
use cordis_fs::local::watcher::{classify_event_kind, map_event_kind, merge_event_kind, watch_path};
use cordis_fs::{
  BoxFuture, Capabilities, CopyOptions, DirEntryStream, EntryType, FileTimes, Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsPolicy, FsProvider, FsResult, LocalFs, OpContext, OpenOptions,
  OpenedBody, RealpathResult, RemoveOptions, StatOptions, Stats, SupportedOps, WalkOptions, WatchEvent, WatchEventKind, WatchFilter, WatchOptions, Watcher, WriteOptions, collect_stream,
  is_temporary_file,
};
use futures_util::{StreamExt, TryStreamExt, stream};
use notify::event::{CreateKind, DataChange, EventKind, ModifyKind, RemoveKind, RenameMode};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::oneshot;
use url::Url;

const W10: WatchOptions =
  WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, mode: cordis_fs::WatchMode::Auto, poll_interval_ms: None, compare_contents: false, follow_symlinks: false };

#[cfg(unix)]
fn run_unprivileged_self_test(exact_test: &str) {
  use std::os::unix::process::CommandExt as _;
  assert!(std::env::var_os("CORDIS_FS_DROPPED_UID").is_none(), "privilege drop failed for {exact_test}: subprocess still running as uid 0 with CORDIS_FS_DROPPED_UID set");
  let output = std::process::Command::new(std::env::current_exe().unwrap())
    .args(["--exact", exact_test, "--nocapture"])
    .env("CORDIS_FS_DROPPED_UID", "1")
    .uid(65534)
    .gid(65534)
    .output()
    .unwrap_or_else(|e| panic!("spawn unprivileged UID 65534 probe for {exact_test}: {e}"));
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "unprivileged probe {exact_test} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}");
  assert!(stdout.contains("1 passed"), "unprivileged probe {exact_test} did not execute target test (expected '1 passed'):\nstdout:\n{stdout}\nstderr:\n{stderr}");
}

#[cfg(unix)]
async fn assert_single_file_unreadable_and_fifo(dir: &TestDir, fs: &Fs, name: &str, fifo_name: &str, check_head: bool) {
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
  let secret = dir.write(name, "secret-body");
  std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
  let file_url = dir.url(name);
  let confined = fs.with_intercept(FsIntercept::allow(file_url.as_str(), FsPermissionSet::READ)).unwrap();

  // Confined-escape denial verifies resolve_and_open_batch PermissionDenied propagation under all UIDs (including root).
  let escape_dir = TestDir::new("single-file-escape-target");
  let outside = escape_dir.write("outside.txt", "outside-secret");
  let escape_link_name = format!("{name}.escape");
  symlink(&outside, dir.join(&escape_link_name)).unwrap();
  let escape_url = dir.url(&escape_link_name);
  let confined_root = confined_local_fs(&dir.url(""), FsPermissionSet::READ);
  let escape_res = confined_root.resolve_and_open_batch(std::slice::from_ref(&escape_url), StatOptions { follow: true }, 1024).await.unwrap();
  assert_eq!(escape_res[0].as_ref().err().expect("confined symlink escape must fail under all UIDs").code, FsErrorCode::InterceptDenied);

  let is_root = std::fs::metadata(&secret).unwrap().uid() == 0;
  if !is_root {
    for follow in [true, false] {
      let res = confined.resolve_and_open_batch(std::slice::from_ref(&file_url), StatOptions { follow }, 1024).await.unwrap();
      assert_eq!(res[0].as_ref().err().expect("0o000 must fail for non-root").code, FsErrorCode::PermissionDenied, "follow={follow}");
    }
  } else {
    run_unprivileged_self_test("local_and_security::confined_single_file_resolve_and_open_propagates_permission_denied");
  }
  // Atomic writes against a 0o000 target enforce write-bit checks in LocalFs even under root UID.
  let confined_write = fs.with_intercept(FsIntercept::allow(dir.url("").as_str(), FsPermissionSet::WRITE)).unwrap();
  assert_err!(confined_write.write_file_with(&file_url, "blocked", WriteOptions { atomic: true, ..Default::default() }).await, PermissionDenied);
  if check_head {
    let head = confined.resolve_and_open_batch(std::slice::from_ref(&file_url), StatOptions::default(), 0).await.unwrap();
    let ok = head[0].as_ref().unwrap();
    assert!(matches!(ok.body, OpenedBody::None) && ok.stats.entry_type == EntryType::File);
  }
  std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
  assert_eq!(confined.read_text(&file_url).await.unwrap(), "secret-body");

  let fifo = dir.join(fifo_name);
  create_fifo(&fifo);
  let fifo_url = dir.url(fifo_name);
  let confined_fifo = fs.with_intercept(FsIntercept::allow(fifo_url.as_str(), FsPermissionSet::READ)).unwrap();
  let res = tokio::time::timeout(Duration::from_secs(2), confined_fifo.resolve_and_open_batch(std::slice::from_ref(&fifo_url), StatOptions { follow: true }, 1024))
    .await
    .expect("resolve_and_open_batch hung on fifo")
    .unwrap();
  let ok = res[0].as_ref().expect("fifo should return None body");
  assert!(ok.stats.entry_type == EntryType::Other && matches!(ok.body, OpenedBody::None));
}

#[tokio::test]
async fn local_fs_crud_atomic_exclusive_conditional_and_walk() {
  let dir = TestDir::new("local-crud");
  let fs = local_fs();
  let f_url = dir.url("sub/hello.txt");
  fs.mkdir_all(dir.url("sub/")).await.unwrap();
  fs.write_file_with(&f_url, "hello world", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text(&f_url).await.unwrap(), "hello world");

  let fref = fs.file(&f_url).unwrap();
  assert_eq!(fref.slice(Some(0), Some(5)).text().await.unwrap(), "hello");
  fref.write_with("!", WriteOptions { append: true, ..Default::default() }).await.unwrap();
  assert_eq!(fref.text().await.unwrap(), "hello world!");

  let ver = fs.stat(&f_url).await.unwrap().version.unwrap();
  assert_err!(fs.write_file_with(&f_url, "bad", WriteOptions { atomic: true, if_match: Some("stale".into()), ..Default::default() }).await, VersionMismatch);
  fs.write_file_with(&f_url, "v2", WriteOptions { atomic: true, if_match: Some(ver), ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text(&f_url).await.unwrap(), "v2");

  let ex_url = dir.url("sub/excl.txt");
  fs.write_file_with(&ex_url, "once", WriteOptions { atomic: true, exclusive: true, ..Default::default() }).await.unwrap();
  assert_err!(fs.write_file_with(&ex_url, "twice", WriteOptions { atomic: true, exclusive: true, ..Default::default() }).await, AlreadyExists);

  fs.truncate(&ex_url, 2).await.unwrap();
  assert_eq!(fs.read_text(&ex_url).await.unwrap(), "on");
  fs.set_permissions(&ex_url, 0o600).await.unwrap();
  set_mtime(&fs, ex_url.as_str(), 1_700_000_000_000).await;

  let (cp_url, mv_url) = (dir.url("sub/copy.txt"), dir.url("sub/moved.txt"));
  assert_eq!((fs.copy(&ex_url, &ex_url).await.unwrap(), fs.copy(&ex_url, &cp_url).await.unwrap()), (2, 2));
  fs.rename(&cp_url, &mv_url).await.unwrap();
  assert!(fs.exists(&mv_url).await.unwrap() && !fs.exists(&cp_url).await.unwrap());

  assert_eq!(fs.glob(dir.url(""), ["**/*.txt"]).filter_map(|r| async { r.ok() }).collect::<Vec<_>>().await.len(), 3);
  let batch = fs.resolve_and_stat_batch(&[f_url, dir.url("nope.txt")], StatOptions::default()).await.unwrap();
  assert!(batch[0].is_ok());
  assert_err!(batch[1].as_ref(), NotFound);
  assert!(!fs.readdir(dir.url("sub/")).await.unwrap().iter().any(|e| is_temporary_file(&e.name())));

  fs.remove_with(dir.url("sub/"), RemoveOptions { recursive: true, force: false }).await.unwrap();
  assert!(!fs.exists(dir.url("sub/")).await.unwrap());
}

#[cfg(unix)]
#[tokio::test]
async fn local_confinement_blocks_symlink_escapes_without_leaking_target() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("conf-root");
  let outside = TestDir::new("conf-outside");
  let secret_file = outside.write("secret.txt", "classified");
  root.write("inside.txt", "public");
  root.symlink("inside.txt", "good_link.txt");
  root.symlink(&secret_file, "escape_abs.txt");
  root.symlink(outside.path(), "escape_dir");
  root.symlink("../../../../etc/passwd", "escape_rel.txt");

  let fs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);
  assert_eq!(fs.read_text(root.url("inside.txt")).await.unwrap(), "public");
  assert_eq!(fs.read_text(root.url("good_link.txt")).await.unwrap(), "public");
  assert_eq!(fs.realpath(root.url("good_link.txt")).await.unwrap(), root.url("inside.txt"));
  fs.symlink("inside.txt", root.url("created_good_link")).await.unwrap();
  assert_eq!(fs.file(root.url("created_good_link")).unwrap().text().await.unwrap(), "public");
  assert_err!(fs.read_text(outside.url("secret.txt")).await, InterceptDenied);

  let outside_str = outside.path().to_string_lossy().to_string();
  let assert_blocked = |err: cordis_fs::FsError, label: &str| {
    assert_eq!(err.code, FsErrorCode::InterceptDenied, "{label}: {err:?}");
    assert!(!err.message.contains(&outside_str), "{label}: leaked outside path: {}", err.message);
    if let Some(u) = &err.url {
      assert!(!u.as_str().contains(&outside_str), "{label}: leaked outside url: {u}");
    }
  };
  let esc = root.url("escape_abs.txt");
  assert_blocked(fs.read_text(&esc).await.unwrap_err(), "read");
  assert_blocked(fs.write_file(&esc, "x").await.unwrap_err(), "write");
  assert_blocked(fs.write_file_with(&esc, "x", WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err(), "atomic write");
  assert_blocked(fs.stat(&esc).await.unwrap_err(), "stat");
  assert_blocked(fs.realpath(&esc).await.unwrap_err(), "realpath");
  assert_blocked(fs.truncate(&esc, 0).await.unwrap_err(), "truncate");
  assert_blocked(fs.set_permissions(&esc, 0o644).await.unwrap_err(), "set_permissions");
  assert_blocked(fs.copy(&esc, root.url("stolen.txt")).await.unwrap_err(), "copy");
  assert_blocked(fs.watch_async(&esc).await.err().unwrap(), "watch");
  assert_blocked(fs.read_text(root.url("escape_dir/secret.txt")).await.unwrap_err(), "read via escape_dir");
  assert_blocked(fs.readdir(root.url("escape_dir/")).await.err().unwrap(), "readdir escape_dir");

  assert_err!(fs.symlink(secret_file.to_string_lossy().to_string(), root.url("bad_sym")).await, InterceptDenied);
  assert_err!(fs.symlink("../outside", root.url("bad_rel_sym")).await, InterceptDenied);
  assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "classified");
}

#[cfg(unix)]
#[tokio::test]
async fn fifo_is_rejected_non_blockingly_everywhere() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("fifo");
  let fifo = dir.join("pipe.fifo");
  create_fifo(&fifo);
  let fifo_url = dir.url("pipe.fifo");
  let fs = local_fs();
  let dl = Duration::from_secs(2);

  assert_err!(tokio::time::timeout(dl, fs.read_text(&fifo_url)).await.expect("read hung"), NotSupported);
  assert_err!(tokio::time::timeout(dl, fs.write_file(&fifo_url, "data")).await.expect("write hung"), NotSupported);
  assert_err!(tokio::time::timeout(dl, fs.truncate(&fifo_url, 0)).await.expect("truncate hung"), NotSupported);
  assert_err!(tokio::time::timeout(dl, fs.set_times(&fifo_url, FileTimes { accessed_ms: None, modified_ms: Some(1_700_000_000_000) })).await.expect("set_times hung"), NotSupported);
  assert_eq!(fs.watch_async(&fifo_url).await.err().expect("watch should reject fifo").code, FsErrorCode::NotSupported);
  assert_eq!(open_file_nofollow(&fifo, SafeOpenOptions::read_only()).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
  assert_eq!(read_bounded_string_nofollow(&fifo, 1024).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn safe_open_and_confine_primitives() {
  let dir = TestDir::new("safe-open");
  let outside = TestDir::new("safe-open-out");
  let f = dir.write("a/b.txt", "content");
  outside.write("ext.txt", "ext");

  assert_eq!(normalize_confined_rel_path(Path::new("a/./b/../c")), Some(Path::new("a/c").to_path_buf()));
  assert_eq!(normalize_confined_rel_path(Path::new("../escape")), None);
  assert_eq!(cordis_fs::normalize_lexical_path(Path::new("")), PathBuf::from("."));
  assert_eq!(cordis_fs::normalize_lexical_path(Path::new(".")), PathBuf::from("."));
  assert_eq!(cordis_fs::normalize_lexical_path(Path::new("../a/./b/../c")), PathBuf::from("../a/c"));
  assert_eq!(cordis_fs::normalize_lexical_path(Path::new("a/../../b")), PathBuf::from("../b"));
  assert_eq!(cordis_fs::normalize_lexical_path(Path::new("/../a/./b/../c")), PathBuf::from("/a/c"));
  assert!(has_traversal_or_abs(Path::new("../x")) && has_traversal_or_abs(Path::new("/abs")) && !has_traversal_or_abs(Path::new("a/b.txt")));

  assert!(canonicalize_confined(dir.path(), &f, false).is_ok());
  assert!(matches!(canonicalize_confined(dir.path(), &outside.join("ext.txt"), false), Err(ConfineError::Escapes)));
  assert!(canonicalize_under_canon_root(dir.path(), dir.path(), true).is_ok());
  assert!(matches!(canonicalize_under_canon_root(dir.path(), dir.path(), false), Err(ConfineError::Escapes)));

  assert_eq!(read_bounded_bytes(&f, 16).unwrap(), b"content");
  assert_eq!(read_bounded_bytes(&f, 3).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
  assert_eq!(read_bounded_string(&f, 16).unwrap(), "content");
  assert_eq!(read_bounded_string_nofollow(&f, 16).unwrap(), "content");
  assert_eq!(read_bounded_string_async(&f, 16).await.unwrap(), "content");

  let anchor = open_dir_nofollow(dir.path()).unwrap();
  assert!(open_file_nofollow_in_dir(&anchor, Path::new("a/b.txt"), SafeOpenOptions::read_only()).is_ok());
  assert_eq!(open_file_nofollow_in_dir(&anchor, Path::new("../x"), SafeOpenOptions::read_only()).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
  assert!(open_file_nofollow_in(dir.path(), Path::new("a/b.txt"), SafeOpenOptions::read_only()).is_ok());
  assert!(create_dir_all_nofollow(&dir.join("new/nested"), Some(0o755)).is_ok());
  assert!(create_dir_all_leaf_nofollow(&dir.join("leaf/nested"), Some(0o755)).is_ok());

  #[cfg(unix)]
  {
    dir.symlink(&f, "leaf_sym.txt");
    dir.symlink(dir.join("a"), "dir_sym");
    assert!(is_symlink_io_error(&open_file_nofollow_in_dir(&anchor, Path::new("leaf_sym.txt"), SafeOpenOptions::read_only()).unwrap_err(), &anchor, Path::new("leaf_sym.txt")));
    assert!(is_symlink_io_error(&open_file_leaf_nofollow(&dir.join("leaf_sym.txt"), SafeOpenOptions::read_only()).unwrap_err(), &anchor, Path::new("leaf_sym.txt")));
    assert!(is_symlink_io_error(&open_dir_leaf_nofollow(&dir.join("dir_sym")).unwrap_err(), &anchor, Path::new("dir_sym")));
    assert!(open_file_leaf_nofollow(&dir.join("dir_sym/b.txt"), SafeOpenOptions::read_only()).is_ok());
    assert!(is_symlink_io_error(&open_file_nofollow(&dir.join("dir_sym/b.txt"), SafeOpenOptions::read_only()).unwrap_err(), &anchor, Path::new("dir_sym")));
  }
}

#[test]
fn watcher_kind_classification_and_merging() {
  assert_eq!(map_event_kind(&EventKind::Create(CreateKind::File)), Some(WatchEventKind::Create));
  for (kind, exists, is_dir, was_dir, expected) in [
    (EventKind::Create(CreateKind::Folder), true, true, false, Some(WatchEventKind::CreateDir)),
    (EventKind::Remove(RemoveKind::Folder), false, false, true, Some(WatchEventKind::RemoveDir)),
    (EventKind::Remove(RemoveKind::Any), false, false, true, Some(WatchEventKind::RemoveDir)),
    (EventKind::Remove(RemoveKind::Any), false, false, false, Some(WatchEventKind::Remove)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::From)), false, false, true, Some(WatchEventKind::RemoveDir)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::From)), false, false, false, Some(WatchEventKind::Remove)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Both)), false, false, true, Some(WatchEventKind::RemoveDir)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Both)), false, false, false, Some(WatchEventKind::Remove)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Both)), true, true, false, Some(WatchEventKind::CreateDir)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Both)), true, false, false, Some(WatchEventKind::Modify)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Any)), false, false, true, Some(WatchEventKind::RemoveDir)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Any)), false, false, false, Some(WatchEventKind::Remove)),
    (EventKind::Modify(ModifyKind::Data(DataChange::Content)), true, true, false, None),
    (EventKind::Modify(ModifyKind::Name(RenameMode::To)), true, true, false, Some(WatchEventKind::CreateDir)),
  ] {
    assert_eq!(classify_event_kind(&kind, exists, is_dir, was_dir), expected);
  }
  for (a, b, exp) in [
    (WatchEventKind::Create, WatchEventKind::Modify, WatchEventKind::Create),
    (WatchEventKind::Create, WatchEventKind::Remove, WatchEventKind::Remove),
    (WatchEventKind::Any, WatchEventKind::Modify, WatchEventKind::Modify),
    (WatchEventKind::Rename, WatchEventKind::Modify, WatchEventKind::Rename),
    (WatchEventKind::Rename, WatchEventKind::Remove, WatchEventKind::Remove),
    (WatchEventKind::RenameDir, WatchEventKind::Any, WatchEventKind::RenameDir),
    (WatchEventKind::RenameDir, WatchEventKind::RemoveDir, WatchEventKind::RemoveDir),
    (WatchEventKind::Modify, WatchEventKind::Rename, WatchEventKind::Rename),
    (WatchEventKind::CreateDir, WatchEventKind::RenameDir, WatchEventKind::RenameDir),
  ] {
    assert_eq!(merge_event_kind(a, b), exp);
  }
}

#[tokio::test]
async fn local_watcher_directory_tracking_and_file_rename_classification() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("watch-dir-track");
  dir.mkdir("seeded_dir");
  dir.write("src_file.txt", "hello");
  let mut wh = WatchHarness::start_exclusive(&local_fs(), &dir.url(""), W10).await;
  let changes = Arc::new(std::sync::Mutex::new(Vec::<Url>::new()));
  let changes_cb = Arc::clone(&changes);
  let _unsub_change = wh.watcher.on_change(move |u| changes_cb.lock().expect("lock").push(u));

  std::fs::remove_dir(dir.join("seeded_dir")).unwrap();
  wh.expect(WatchEventKind::RemoveDir, "/seeded_dir/").await;

  dir.mkdir("live_dir");
  wh.expect(WatchEventKind::CreateDir, "/live_dir/").await;
  std::fs::rename(dir.join("live_dir"), dir.join("renamed_dir")).unwrap();
  wh.expect_dir_rename("/live_dir/", "/renamed_dir/").await;

  {
    let rec = changes.lock().expect("lock");
    assert!(
      !rec.iter().any(|u| ["/seeded_dir", "/seeded_dir/", "/live_dir", "/live_dir/", "/renamed_dir", "/renamed_dir/"].iter().any(|s| u.as_str().ends_with(s))),
      "dir leaked into on_change: {rec:?}"
    );
  }

  dir.write("seeded_dir", "reused-as-file");
  assert!(next_matching_event(&mut wh.rx, Duration::from_secs(3), |_| {}, |e| e.is_file() && e.url.as_str().ends_with("/seeded_dir")).await.is_some());
  std::fs::remove_file(dir.join("seeded_dir")).unwrap();
  wh.expect(WatchEventKind::Remove, "/seeded_dir").await;

  std::fs::rename(dir.join("src_file.txt"), dir.join("dst_file.txt")).unwrap();
  assert!(
    next_matching_event(
      &mut wh.rx,
      Duration::from_secs(3),
      |_| {},
      |e| {
        (e.kind == WatchEventKind::Rename && e.url.as_str().ends_with("/dst_file.txt") && e.from_url.as_ref().is_some_and(|u| u.as_str().ends_with("/src_file.txt")))
          || (e.kind == WatchEventKind::Remove && e.url.as_str().ends_with("/src_file.txt"))
      },
    )
    .await
    .is_some(),
    "expected Rename(/src_file.txt -> /dst_file.txt) or Remove(/src_file.txt)"
  );
  wh.dispose();
}

#[tokio::test]
async fn local_watcher_events_filtering_and_policy_confinement() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("watch-dir");
  dir.mkdir("allowed");
  dir.mkdir("denied");
  let confined = local_fs().with_intercept(FsIntercept::allow(dir.url("allowed/").as_str(), FsPermissionSet::ALL)).unwrap();
  let mut wh = WatchHarness::start_exclusive(
    &confined,
    &dir.url("allowed/"),
    WatchOptions { debounce_ms: Some(10), filter: Some(WatchFilter::Patterns(vec!["**/*.txt".into()])), recursive: true, ..Default::default() },
  )
  .await;

  let assert_allowed = |e: &WatchEvent| {
    let s = e.url.as_str();
    assert!(!s.ends_with("/denied/secret.txt") && !s.ends_with("/allowed/skip.tmp") && !s.ends_with("/allowed/ignore.md"), "unexpected event: {e:?}");
  };
  dir.write("allowed/skip.tmp", "tmp");
  dir.write("denied/secret.txt", "no");
  dir.write("allowed/ignore.md", "md");
  dir.write("allowed/hit.txt", "yes");
  assert!(next_matching_event(&mut wh.rx, Duration::from_secs(3), assert_allowed, |e| e.url.as_str().ends_with("/allowed/hit.txt")).await.is_some());

  dir.write("allowed/hit.txt", "modified");
  let ev_mod = next_matching_event(&mut wh.rx, Duration::from_secs(3), assert_allowed, |e| e.url.as_str().ends_with("/allowed/hit.txt") && e.kind == WatchEventKind::Modify).await.unwrap();
  assert_eq!(ev_mod.kind, WatchEventKind::Modify);

  std::fs::remove_file(dir.join("allowed/hit.txt")).unwrap();
  assert!(next_matching_event(&mut wh.rx, Duration::from_secs(3), assert_allowed, |e| e.url.as_str().ends_with("/allowed/hit.txt") && e.kind == WatchEventKind::Remove).await.is_some());

  wh.watcher.dispose();
  assert!(wh.watcher.is_closed());
  while let Ok(ev) = wh.rx.try_recv() {
    assert_allowed(&ev);
  }
}

#[tokio::test]
async fn local_fs_copy_policies_recursive_merge_and_fileref_lifecycle() {
  let dir = TestDir::new("local-cp");
  let fs = local_fs();
  dir.write("src.txt", "fresh-content");
  dir.write("dst.txt", "keep");
  let (src_u, dst_u) = (dir.url("src.txt"), dir.url("dst.txt"));
  assert_eq!(fs.copy_with(&src_u, &dst_u, CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.read_text(&dst_u).await.unwrap(), "keep");
  assert_err!(fs.copy_with(&src_u, &dst_u, CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);
  assert_eq!(fs.read_text(&dst_u).await.unwrap(), "keep");
  assert_eq!(fs.copy_with(&src_u, &dst_u, CopyOptions::default()).await.unwrap(), 13);
  assert_eq!(fs.read_text(&dst_u).await.unwrap(), "fresh-content");

  dir.write("tree_src/shared.txt", "src-ver");
  dir.write("tree_src/nested/new.txt", "new");
  dir.write("tree_dst/pre.txt", "pre-existing");
  dir.write("tree_dst/shared.txt", "dst-ver");
  let (ts_u, td_u) = (dir.url("tree_src"), dir.url("tree_dst"));

  assert_eq!(fs.copy_with(&ts_u, &td_u, CopyOptions { recursive: true, force: false, ..Default::default() }).await.unwrap(), 3);
  assert_eq!(fs.read_text(dir.url("tree_dst/pre.txt")).await.unwrap(), "pre-existing");
  assert_eq!(fs.read_text(dir.url("tree_dst/shared.txt")).await.unwrap(), "dst-ver");
  assert_eq!(fs.read_text(dir.url("tree_dst/nested/new.txt")).await.unwrap(), "new");

  assert_err!(fs.copy_with(&ts_u, &td_u, CopyOptions { recursive: true, force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);
  assert_eq!(fs.copy_with(&ts_u, &td_u, CopyOptions { recursive: true, ..Default::default() }).await.unwrap(), 10);
  assert_eq!(fs.read_text(dir.url("tree_dst/shared.txt")).await.unwrap(), "src-ver");
  assert_eq!(fs.read_text(dir.url("tree_dst/pre.txt")).await.unwrap(), "pre-existing");

  dir.write("plain_file", "stay");
  assert_err!(fs.copy_with(&ts_u, dir.url("plain_file"), CopyOptions { recursive: true, ..Default::default() }).await, NotADirectory);
  assert_eq!(fs.read_text(dir.url("plain_file")).await.unwrap(), "stay");
  assert_err!(fs.copy_with(&src_u, &td_u, CopyOptions { force: false, ..Default::default() }).await, IsADirectory);

  let fref = fs.file(&src_u).unwrap();
  assert_eq!(fref.text().await.unwrap(), "fresh-content");
  let sl = fref.slice(Some(0), Some(5));
  assert_eq!(sl.text().await.unwrap(), "fresh");
  assert_err!(sl.write("nope").await, InvalidPath);

  let (cp_u, mv_u) = (dir.url("via_ref.txt"), dir.url("via_ref_moved.txt"));
  assert_eq!(fs.copy(&src_u, &cp_u).await.unwrap(), 13);
  assert_eq!(fs.copy_with(&src_u, &cp_u, CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  fs.rename(&cp_u, &mv_u).await.unwrap();
  assert!(!fs.exists(&cp_u).await.unwrap() && fs.file(&mv_u).unwrap().text().await.unwrap() == "fresh-content");
  fs.remove(&mv_u).await.unwrap();
  assert!(!fs.exists(&mv_u).await.unwrap());
}

#[cfg(unix)]
#[tokio::test]
async fn local_confined_copy_and_merge_preserve_nofollow_safety() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("cp-conf-root");
  let outside = TestDir::new("cp-conf-out");
  let secret = outside.write("secret.txt", "untouched");
  root.write("src/a.txt", "payload");
  root.write("target.txt", "internal");
  root.symlink(&secret, "dst_escape.txt");
  root.symlink(outside.path(), "dst_escape_dir");
  root.mkdir("real_dir");
  root.symlink("real_dir", "internal_dir_link");
  root.symlink("target.txt", "internal_file_link");

  let fs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);
  let out_str = outside.path().to_string_lossy().to_string();
  for opts in [CopyOptions::default(), CopyOptions { force: false, ..Default::default() }, CopyOptions { force: false, error_on_exist: true, ..Default::default() }] {
    let err = fs.copy_with(root.url("src/a.txt"), root.url("dst_escape.txt"), opts).await.unwrap_err();
    assert!(err.code == FsErrorCode::InterceptDenied && !err.message.contains(&out_str));
  }
  assert_eq!(std::fs::read_to_string(&secret).unwrap(), "untouched");

  let err_dir = fs.copy_with(root.url("src"), root.url("dst_escape_dir"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap_err();
  assert!(matches!(err_dir.code, FsErrorCode::InterceptDenied | FsErrorCode::NotADirectory) && !outside.join("a.txt").exists());
  assert_err!(fs.copy_with(root.url("src"), root.url("internal_dir_link/"), CopyOptions { recursive: true, ..Default::default() }).await, NotADirectory);
  assert!(!root.join("real_dir/a.txt").exists());

  assert_eq!(fs.copy_with(root.url("src/a.txt"), root.url("internal_file_link"), CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.read_text(root.url("target.txt")).await.unwrap(), "internal");
}

#[tokio::test]
async fn copy_tree_depth_cap_and_local_copy_failure_cleanup() {
  let dir = TestDir::new("copy-depth-cleanup");
  let fs = local_fs();
  let deep = (0..66).fold(dir.join("src"), |p, _| p.join("d"));
  std::fs::create_dir_all(&deep).unwrap();
  std::fs::write(deep.join("leaf.txt"), "too-deep").unwrap();
  assert_err!(fs.copy_with(dir.url("src"), dir.url("dst"), CopyOptions { recursive: true, ..Default::default() }).await, InvalidPath);

  #[cfg(target_os = "linux")]
  {
    let proc_mem = Url::from_file_path("/proc/self/mem").unwrap();
    let dst = dir.join("no_leak.bin");
    let err = fs.copy_with(proc_mem, dir.url("no_leak.bin"), CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await.unwrap_err();
    assert!(matches!(err.code, FsErrorCode::Unknown | FsErrorCode::PermissionDenied) && !dst.exists());
  }
}

#[tokio::test]
async fn local_fs_hard_link_semantics_confinement_and_policy() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("hl-root");
  let outside = TestDir::new("hl-out");
  root.write("a.txt", "hello-local");
  root.mkdir("subdir");
  let secret = outside.write("secret.txt", "top-secret");

  let fs = local_fs();
  #[cfg(feature = "memory")]
  let _mem = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();

  fs.hard_link(root.url("a.txt"), root.url("b.txt")).await.unwrap();
  #[cfg(unix)]
  {
    let (sa, sb) = (fs.stat(root.url("a.txt")).await.unwrap(), fs.stat(root.url("b.txt")).await.unwrap());
    assert_eq!((sa.dev, sa.ino), (sb.dev, sb.ino));
  }
  assert_eq!(fs.read_text(root.url("b.txt")).await.unwrap(), "hello-local");
  fs.write_file(root.url("b.txt"), "mutated").await.unwrap();
  assert_eq!(fs.read_text(root.url("a.txt")).await.unwrap(), "mutated");
  fs.remove(root.url("a.txt")).await.unwrap();
  assert_eq!(fs.read_text(root.url("b.txt")).await.unwrap(), "mutated");

  assert_err!(fs.hard_link(root.url("b.txt"), root.url("b.txt")).await, AlreadyExists);
  assert_err!(fs.hard_link(root.url("subdir"), root.url("subdir_hl")).await, IsADirectory);
  #[cfg(feature = "memory")]
  assert_err!(fs.hard_link(root.url("b.txt"), "memory:///x.txt").await, CrossesDevices);

  #[cfg(unix)]
  {
    root.symlink(outside.path(), "escape_dir");
    let cfs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);
    cfs.hard_link(root.url("b.txt"), root.url("c.txt")).await.unwrap();
    assert_eq!(cfs.read_text(root.url("c.txt")).await.unwrap(), "mutated");

    let out_str = outside.path().to_string_lossy().to_string();
    let e1 = cfs.hard_link(root.url("escape_dir/secret.txt"), root.url("stolen.txt")).await.unwrap_err();
    assert!(e1.code == FsErrorCode::InterceptDenied && !e1.message.contains(&out_str) && !root.join("stolen.txt").exists());
    let e2 = cfs.hard_link(root.url("b.txt"), root.url("escape_dir/injected.txt")).await.unwrap_err();
    assert!(e2.code == FsErrorCode::InterceptDenied && !e2.message.contains(&out_str) && !outside.join("injected.txt").exists() && std::fs::read_to_string(&secret).unwrap() == "top-secret");

    root.write("ro/file.txt", "readonly");
    root.mkdir("rw");
    let ro_rw =
      local_fs().with_intercept(FsIntercept::allow(root.url("ro/").as_str(), FsPermissionSet::READ).with_rule(root.url("rw/").as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
    assert_err!(ro_rw.hard_link(root.url("ro/file.txt"), root.url("rw/escalated.txt")).await, InterceptDenied);

    root.symlink("b.txt", "sym_internal");
    root.symlink(&secret, "sym_escape");
    create_fifo(&root.join("pipe.fifo"));
    for target_fs in [&fs, &cfs] {
      for (src_rel, dst_rel) in [("sym_internal", "hl_sym_int"), ("sym_escape", "hl_sym_esc"), ("pipe.fifo", "hl_fifo")] {
        let err = tokio::time::timeout(Duration::from_secs(2), target_fs.hard_link(root.url(src_rel), root.url(dst_rel))).await.expect("hard_link hung").unwrap_err();
        assert!(err.code == FsErrorCode::NotSupported && !err.message.contains(&out_str) && !root.join(dst_rel).exists());
      }
    }
  }
}

#[tokio::test]
async fn copy_with_write_only_destination_local_and_memory() {
  let _hub_guard = watch_hub_lock().read().await;
  async fn exercise_write_only_copy(admin: &Fs, scoped: &Fs, src_base: &str, dst_base: &str, denied_base: &str, test_symlinks: bool) {
    let (su, du, nu) = (|r: &str| format!("{src_base}{r}"), |r: &str| format!("{dst_base}{r}"), |r: &str| format!("{denied_base}{r}"));
    admin.write_file(du("existing.txt"), "keep-me").await.unwrap();
    assert_err!(scoped.lstat(du("existing.txt")).await, InterceptDenied);

    admin.write_file(su("single.txt"), "payload").await.unwrap();
    assert_eq!(scoped.copy_with(su("single.txt"), du("fresh.txt"), CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await.unwrap(), 7);
    assert_eq!(admin.read_text(du("fresh.txt")).await.unwrap(), "payload");

    assert_eq!(scoped.copy_with(su("single.txt"), du("existing.txt"), CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
    assert_eq!(admin.read_text(du("existing.txt")).await.unwrap(), "keep-me");
    assert_err!(scoped.copy_with(su("single.txt"), du("existing.txt"), CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);

    admin.mkdir_all(du("existing_dir")).await.unwrap();
    assert_err!(scoped.copy_with(su("single.txt"), du("existing_dir"), CopyOptions { force: false, ..Default::default() }).await, IsADirectory);

    admin.mkdir_all(su("tree/sub")).await.unwrap();
    admin.write_file(su("tree/a.txt"), "aaa").await.unwrap();
    admin.write_file(su("tree/sub/b.txt"), "bbbb").await.unwrap();
    assert_eq!(scoped.copy_with(su("tree"), du("copied_tree"), CopyOptions { recursive: true, force: false, error_on_exist: true, ..Default::default() }).await.unwrap(), 7);
    assert!(admin.read_text(du("copied_tree/a.txt")).await.unwrap() == "aaa" && admin.read_text(du("copied_tree/sub/b.txt")).await.unwrap() == "bbbb");

    admin.write_file(su("tree/sub/c.txt"), "cc").await.unwrap();
    assert_eq!(scoped.copy_with(su("tree"), du("copied_tree"), CopyOptions { recursive: true, force: false, ..Default::default() }).await.unwrap(), 2);
    assert_eq!(admin.read_text(du("copied_tree/sub/c.txt")).await.unwrap(), "cc");

    if test_symlinks {
      admin.mkdir_all(su("sym_src")).await.unwrap();
      admin.write_file(su("sym_src/target.txt"), "t").await.unwrap();
      admin.symlink("target.txt", su("sym_src/link")).await.unwrap();

      scoped.copy_with(su("sym_src"), du("sym_dst"), CopyOptions { recursive: true, force: false, error_on_exist: true, ..Default::default() }).await.unwrap();
      assert_eq!(admin.read_link(du("sym_dst/link")).await.unwrap(), "target.txt");
      assert_err!(scoped.lstat(du("sym_dst/link")).await, InterceptDenied);

      scoped.copy_with(su("sym_src"), du("sym_dst"), CopyOptions { recursive: true, force: false, ..Default::default() }).await.unwrap();
      assert_err!(scoped.copy_with(su("sym_src"), du("sym_dst"), CopyOptions { recursive: true, force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);
      scoped.copy_with(su("sym_src"), du("sym_dst"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap();
      assert_eq!(admin.read_link(du("sym_dst/link")).await.unwrap(), "target.txt");

      admin.mkdir_all(du("sym_dir_hit/link")).await.unwrap();
      assert_err!(scoped.copy_with(su("sym_src"), du("sym_dir_hit"), CopyOptions { recursive: true, ..Default::default() }).await, IsADirectory);
    }

    assert_err!(scoped.copy_with(su("single.txt"), nu("blocked.txt"), CopyOptions::default()).await, InterceptDenied);
    assert_err!(scoped.copy_with(su("tree"), nu("blocked_tree"), CopyOptions { recursive: true, ..Default::default() }).await, InterceptDenied);
  }

  let make_ic = |src: &str, dst: &str, denied: &str| {
    FsIntercept::allow(src, FsPermissionSet::READ)
      .with_rule(dst, FsPermissionSet::WRITE)
      .with_rule(format!("{dst}sym_dst/target.txt"), FsPermissionSet::READ | FsPermissionSet::WRITE)
      .with_rule(format!("{dst}sym_dir_hit/target.txt"), FsPermissionSet::READ | FsPermissionSet::WRITE)
      .with_rule(denied, FsPermissionSet::READ)
  };

  let dir = TestDir::new("wo-copy-local");
  for d in ["src", "dst", "denied"] {
    dir.mkdir(d);
  }
  let local_admin = local_fs();
  let (ls, ld, ln) = (dir.url("src/"), dir.url("dst/"), dir.url("denied/"));
  let local_scoped = local_admin.with_intercept(make_ic(ls.as_str(), ld.as_str(), ln.as_str())).unwrap();
  exercise_write_only_copy(&local_admin, &local_scoped, ls.as_str(), ld.as_str(), ln.as_str(), cfg!(unix)).await;

  #[cfg(feature = "memory")]
  {
    let mem_admin = Fs::new();
    let _guard = mem_admin.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
    for d in ["memory:///src", "memory:///dst", "memory:///denied"] {
      mem_admin.mkdir_all(d).await.unwrap();
    }
    let mem_scoped = mem_admin.with_intercept(make_ic("memory:///src/", "memory:///dst/", "memory:///denied/")).unwrap();
    exercise_write_only_copy(&mem_admin, &mem_scoped, "memory:///src/", "memory:///dst/", "memory:///denied/", true).await;
  }
}

#[tokio::test]
async fn local_confined_deep_nested_ops_and_symlink_containment() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("deep-conf-root");
  let outside = TestDir::new("deep-conf-out");
  let secret = outside.write("secret.txt", "classified");
  let fs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);

  let depth = 40usize;
  let deep_dir_rel: String = (0..depth).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/");
  let deep_file_rel = format!("{deep_dir_rel}/leaf.txt");
  fs.mkdir_all(root.url(&format!("{deep_dir_rel}/"))).await.unwrap();
  fs.write_file(root.url(&deep_file_rel), "deep-payload").await.unwrap();
  assert_eq!(fs.read_text(root.url(&deep_file_rel)).await.unwrap(), "deep-payload");
  let st = fs.stat(root.url(&deep_file_rel)).await.unwrap();
  assert!(st.entry_type == EntryType::File && st.size == 12 && fs.realpath(root.url(&deep_file_rel)).await.unwrap() == root.url(&deep_file_rel));

  let handles: Vec<_> = (0..8)
    .map(|_| {
      let (fs_c, u) = (fs.clone(), root.url(&deep_file_rel));
      tokio::spawn(async move { fs_c.read_text(u).await.unwrap() })
    })
    .collect();
  for h in handles {
    assert_eq!(h.await.unwrap(), "deep-payload");
  }

  #[cfg(unix)]
  {
    root.write("d0/sibling/ok.txt", "sibling-ok");
    root.symlink(format!("{}/sibling/ok.txt", vec![".."; depth - 1].join("/")), &format!("{deep_dir_rel}/rel_ok"));
    assert_eq!(fs.read_text(root.url(&format!("{deep_dir_rel}/rel_ok"))).await.unwrap(), "sibling-ok");
    assert_eq!(fs.realpath(root.url(&format!("{deep_dir_rel}/rel_ok"))).await.unwrap(), root.url("d0/sibling/ok.txt"));

    root.symlink(root.join(&deep_file_rel), "abs_internal");
    assert_eq!(fs.read_text(root.url("abs_internal")).await.unwrap(), "deep-payload");
    assert_eq!(fs.realpath(root.url("abs_internal")).await.unwrap(), root.url(&deep_file_rel));

    let out_str = outside.path().to_string_lossy().to_string();
    root.symlink(format!("{}/etc/passwd", vec![".."; depth + 2].join("/")), &format!("{deep_dir_rel}/esc_rel"));
    root.symlink(&secret, &format!("{deep_dir_rel}/esc_abs"));
    for rel in [format!("{deep_dir_rel}/esc_rel"), format!("{deep_dir_rel}/esc_abs")] {
      let (e1, e2) = (fs.read_text(root.url(&rel)).await.unwrap_err(), fs.realpath(root.url(&rel)).await.unwrap_err());
      assert!(e1.code == FsErrorCode::InterceptDenied && !e1.message.contains(&out_str) && e2.code == FsErrorCode::InterceptDenied && !e2.message.contains(&out_str));
    }
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "classified");
  }
}

#[tokio::test]
async fn cached_confinement_root_detects_unlink_swap_and_symlink_replacement() {
  let _hub_guard = watch_hub_lock().read().await;
  let parent = TestDir::new("conf-root-lifecycle");
  let outside = TestDir::new("conf-root-outside");
  outside.write("secret.txt", "outside-secret");
  let root_path = parent.mkdir("root");
  let fs = confined_local_fs(&parent.url("root/"), FsPermissionSet::ALL);

  fs.write_file(parent.url("root/a.txt"), "v1").await.unwrap();
  assert_eq!(fs.read_text(parent.url("root/a.txt")).await.unwrap(), "v1");

  std::fs::remove_dir_all(&root_path).unwrap();
  wait_until("removed root write -> NotFound", || async { fs.write_file(parent.url("root/b.txt"), "ghost").await.is_err_and(|e| e.code == FsErrorCode::NotFound) }).await;
  assert_err!(fs.read_text(parent.url("root/a.txt")).await, NotFound);

  std::fs::create_dir(&root_path).unwrap();
  fs.write_file(parent.url("root/old.txt"), "old-data").await.unwrap();
  let old_moved = parent.join("root_old");
  std::fs::rename(&root_path, &old_moved).unwrap();
  std::fs::create_dir(&root_path).unwrap();
  wait_until("renamed root old.txt -> NotFound", || async { fs.read_text(parent.url("root/old.txt")).await.is_err_and(|e| e.code == FsErrorCode::NotFound) }).await;
  fs.write_file(parent.url("root/new.txt"), "new-data").await.unwrap();
  assert!(std::fs::read_to_string(root_path.join("new.txt")).unwrap() == "new-data" && !old_moved.join("new.txt").exists());

  #[cfg(unix)]
  {
    std::fs::remove_dir_all(&root_path).unwrap();
    std::os::unix::fs::symlink(outside.path(), &root_path).unwrap();
    wait_until("symlink root -> InterceptDenied", || async { fs.read_text(parent.url("root/secret.txt")).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
    assert_err!(fs.write_file(parent.url("root/pwn.txt"), "bad").await, InterceptDenied);
    assert_err!(fs.write_file_with(parent.url("root/pwn_atomic.txt"), "bad", WriteOptions { atomic: true, ..Default::default() }).await, InterceptDenied);
    assert!(!outside.join("pwn.txt").exists() && !outside.join("pwn_atomic.txt").exists());
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_trailing_slash_symlink_remove_and_rename_do_not_mutate_target() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("trail-sym-local");
  root.write("real_dir/keep.txt", "precious");
  root.symlink(root.join("real_dir"), "abs_link");
  root.mkdir("sub");
  root.symlink("../real_dir", "sub/rel_link");

  for fs in [local_fs(), confined_local_fs(&root.url(""), FsPermissionSet::ALL)] {
    for link in ["abs_link", "sub/rel_link"] {
      let (ls, lp, mv, mvs) = (root.url(&format!("{link}/")), root.url(link), root.url("moved"), root.url("moved/"));
      assert_err!(fs.remove(ls.clone()).await, NotADirectory);
      assert_err!(fs.remove_all(ls.clone()).await, NotADirectory);
      assert_err!(fs.rename(ls, mv).await, NotADirectory);
      assert_err!(fs.rename(lp, mvs).await, NotADirectory);
      assert!(std::fs::symlink_metadata(root.join(link)).unwrap().file_type().is_symlink());
      assert_eq!(std::fs::read_to_string(root.join("real_dir/keep.txt")).unwrap(), "precious");
      assert!(!root.join("moved").exists());
    }
  }
}

#[tokio::test]
async fn local_root_rotation_cache_eviction_and_confined_symlink_loops() {
  let _hub_guard = watch_hub_lock().read().await;
  let parent = TestDir::new("root-rotate");
  parent.write("root/file.txt", "gen1");
  parent.write("staging/file.txt", "gen2");
  let base_fs = local_fs();
  let confined = base_fs.with_intercept(FsIntercept::allow(parent.url("root/").as_str(), FsPermissionSet::ALL)).unwrap();
  assert_eq!(confined.read_text(parent.url("root/file.txt")).await.unwrap(), "gen1");

  std::fs::rename(parent.join("root"), parent.join("rotated_gen1")).unwrap();
  std::fs::rename(parent.join("staging"), parent.join("root")).unwrap();
  wait_until("rotated root -> gen2", || async { confined.read_text(parent.url("root/file.txt")).await.ok().as_deref() == Some("gen2") }).await;
  assert_eq!(confined.readdir(parent.url("root/")).await.unwrap().iter().map(|e| e.name()).collect::<Vec<_>>(), vec!["file.txt"]);
  confined.write_file_with(parent.url("root/atomic.txt"), "gen2-atomic", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert!(std::fs::read_to_string(parent.join("root/atomic.txt")).unwrap() == "gen2-atomic" && !parent.join("rotated_gen1/atomic.txt").exists());

  base_fs.rename(parent.url("root"), parent.url("rotated_gen2")).await.unwrap();
  parent.write("root/file.txt", "gen3");
  assert!(confined.read_text(parent.url("root/file.txt")).await.unwrap() == "gen3" && std::fs::read_to_string(parent.join("rotated_gen2/file.txt")).unwrap() == "gen2");

  let cache_dir = TestDir::new("root-cache-evict");
  let local = Arc::new(LocalFs::new());
  let shared = Fs::new();
  let _guard = shared.mount("file:", local.clone()).unwrap();
  let tasks: Vec<_> = (0..300usize)
    .map(|i| {
      let rel = format!("r{i}");
      cache_dir.mkdir(&rel);
      let cfs = shared.with_intercept(FsIntercept::allow(cache_dir.url(&format!("{rel}/")).as_str(), FsPermissionSet::ALL)).unwrap();
      let (file_url, expected) = (cache_dir.url(&format!("{rel}/data.txt")), format!("payload-{i}"));
      tokio::spawn(async move {
        cfs.write_file(&file_url, expected.as_str()).await.unwrap();
        assert_eq!(cfs.read_text(&file_url).await.unwrap(), expected);
      })
    })
    .collect();
  for t in tasks {
    t.await.unwrap();
  }
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 256 }");

  let r0_fs = shared.with_intercept(FsIntercept::allow(cache_dir.url("r0/").as_str(), FsPermissionSet::ALL)).unwrap();
  assert_eq!(r0_fs.read_text(cache_dir.url("r0/data.txt")).await.unwrap(), "payload-0");
  assert_err!(r0_fs.read_text(cache_dir.url("r299/data.txt")).await, InterceptDenied);

  #[cfg(unix)]
  {
    let loop_dir = TestDir::new("conf-sym-loops");
    loop_dir.write("target.txt", "reached");
    loop_dir.symlink("self_loop", "self_loop");
    loop_dir.symlink("cycle_b", "cycle_a");
    loop_dir.symlink("cycle_a", "cycle_b");
    loop_dir.symlink("target.txt", "hop_0");
    for i in 1..=40 {
      loop_dir.symlink(format!("hop_{}", i - 1), &format!("hop_{i}"));
    }
    let lfs = confined_local_fs(&loop_dir.url(""), FsPermissionSet::ALL);
    assert_eq!(lfs.read_text(loop_dir.url("hop_39")).await.unwrap(), "reached");
    assert_eq!(lfs.realpath(loop_dir.url("hop_39")).await.unwrap(), loop_dir.url("target.txt"));
    for bad in ["self_loop", "cycle_a", "hop_40"] {
      let u = loop_dir.url(bad);
      assert_err!(lfs.read_text(&u).await, InvalidPath, "read {bad}");
      assert_err!(lfs.stat(&u).await, InvalidPath, "stat {bad}");
      assert_err!(lfs.realpath(&u).await, InvalidPath, "realpath {bad}");
    }
  }
}

#[tokio::test]
async fn root_cache_hit_reuse_and_deterministic_lru_eviction() {
  let _hub_guard = watch_hub_lock().read().await;
  let root_dir = TestDir::new("root-cache-lru");
  let local = Arc::new(LocalFs::new());
  let shared = Fs::new();
  let _guard = shared.mount("file:", local.clone()).unwrap();

  root_dir.mkdir("single");
  let single_fs = shared.with_intercept(FsIntercept::allow(root_dir.url("single/").as_str(), FsPermissionSet::ALL)).unwrap();
  for i in 0..5 {
    let payload = format!("iter-{i}");
    single_fs.write_file_with(root_dir.url("single/f.txt"), payload.as_str(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
    assert!(single_fs.read_text(root_dir.url("single/f.txt")).await.unwrap() == payload && format!("{local:?}") == "LocalFs { cached_roots: 1 }");
  }
  std::fs::remove_dir_all(root_dir.join("single")).unwrap();
  wait_until("single root removed -> cached_roots: 0", || async {
    let _ = single_fs.write_file_with(root_dir.url("single/f.txt"), "gone", WriteOptions { atomic: true, ..Default::default() }).await;
    format!("{local:?}") == "LocalFs { cached_roots: 0 }"
  })
  .await;
  assert_err!(single_fs.write_file_with(root_dir.url("single/f.txt"), "gone", WriteOptions { atomic: true, ..Default::default() }).await, NotFound);
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 0 }");

  let root_fs: Vec<_> = (0..257usize)
    .map(|i| {
      root_dir.mkdir(&format!("r{i}"));
      shared.with_intercept(FsIntercept::allow(root_dir.url(&format!("r{i}/")).as_str(), FsPermissionSet::ALL)).unwrap()
    })
    .collect();
  for (i, cfs) in root_fs.iter().enumerate().take(256) {
    cfs.write_file(root_dir.url(&format!("r{i}/a.txt")), "ok").await.unwrap();
  }
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 256 }");
  assert_eq!(root_fs[0].read_text(root_dir.url("r0/a.txt")).await.unwrap(), "ok");
  root_fs[256].write_file(root_dir.url("r256/a.txt"), "ok").await.unwrap();
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 256 }");

  std::fs::remove_dir_all(root_dir.join("r1")).unwrap();
  assert_err!(root_fs[1].read_text(root_dir.url("r1/a.txt")).await, NotFound);
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 256 }");

  std::fs::remove_dir_all(root_dir.join("r0")).unwrap();
  wait_until("r0 removed -> cached_roots: 255", || async {
    let _ = root_fs[0].read_text(root_dir.url("r0/a.txt")).await;
    format!("{local:?}") == "LocalFs { cached_roots: 255 }"
  })
  .await;
  assert_err!(root_fs[0].read_text(root_dir.url("r0/a.txt")).await, NotFound);
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 255 }");
}

#[tokio::test]
async fn cross_mount_local_rename_partial_file_cleanup_and_empty_dir() {
  let dir = TestDir::new("xmount-local-rename");
  dir.mkdir("src_mount");
  dir.mkdir("dst_mount");
  let fs = Fs::new();
  let _m_root = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let _m_dst = fs.mount(dir.url("dst_mount/").as_str(), Arc::new(LocalFs::new())).unwrap();

  #[cfg(target_os = "linux")]
  {
    let proc_mem = Url::from_file_path("/proc/self/mem").unwrap();
    let err = fs.rename(&proc_mem, dir.url("dst_mount/no_partial.bin")).await.unwrap_err();
    assert!(matches!(err.code, FsErrorCode::Unknown | FsErrorCode::PermissionDenied) && !dir.join("dst_mount/no_partial.bin").exists());
    let existing = dir.write("dst_mount/pre_existing.bin", "keep-me");
    let err2 = fs.rename(&proc_mem, dir.url("dst_mount/pre_existing.bin")).await.unwrap_err();
    assert!(matches!(err2.code, FsErrorCode::Unknown | FsErrorCode::PermissionDenied) && existing.exists());
  }

  dir.write("src_mount/dir_ok/a.txt", "hello");
  dir.write("src_mount/dir_ok/sub/b.txt", "world");
  dir.mkdir("dst_mount/empty_target");
  fs.rename(dir.url("src_mount/dir_ok"), dir.url("dst_mount/empty_target")).await.unwrap();
  assert!(!dir.join("src_mount/dir_ok").exists());
  assert!(fs.read_text(dir.url("dst_mount/empty_target/a.txt")).await.unwrap() == "hello" && fs.read_text(dir.url("dst_mount/empty_target/sub/b.txt")).await.unwrap() == "world");

  dir.write("src_mount/dir_fail/x.txt", "x");
  dir.write("dst_mount/non_empty/keep.txt", "stay");
  assert_err!(fs.rename(dir.url("src_mount/dir_fail"), dir.url("dst_mount/non_empty")).await, DirectoryNotEmpty);
  assert!(dir.join("src_mount/dir_fail/x.txt").exists() && fs.read_text(dir.url("dst_mount/non_empty/keep.txt")).await.unwrap() == "stay");

  dir.write("dst_mount/plain_file", "not-a-dir");
  assert_err!(fs.rename(dir.url("src_mount/dir_fail"), dir.url("dst_mount/plain_file")).await, NotADirectory);
  assert!(dir.join("src_mount/dir_fail/x.txt").exists() && fs.read_text(dir.url("dst_mount/plain_file")).await.unwrap() == "not-a-dir");
}

#[tokio::test]
async fn local_watcher_fifo_debounce_compaction_and_excluded_subtree_filtering() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("watch-fifo-debounce");
  let mut wh =
    WatchHarness::start_exclusive(&confined_local_fs(&dir.url(""), FsPermissionSet::ALL), &dir.url(""), WatchOptions { debounce_ms: Some(25), filter: None, recursive: true, ..Default::default() })
      .await;
  dir.write("first.txt", "1");
  for i in 0..300 {
    dir.write("hot.txt", format!("v{i}"));
  }
  dir.write("second.txt", "2");
  let (mut s1, mut sh, mut s2) = (false, false, false);
  let _ = next_matching_event(
    &mut wh.rx,
    Duration::from_secs(3),
    |_| {},
    |e| {
      s1 |= e.url.as_str().ends_with("/first.txt");
      sh |= e.url.as_str().ends_with("/hot.txt");
      s2 |= e.url.as_str().ends_with("/second.txt");
      s1 && sh && s2
    },
  )
  .await;
  assert!(s1 && sh && s2);
  wh.dispose();

  let fdir = TestDir::new("watch-excluded-subtree");
  fdir.mkdir("src");
  fdir.mkdir("target");
  let outside = TestDir::new("watch-excluded-outside");
  outside.write("secret.txt", "classified");
  let mut fwh = WatchHarness::start_exclusive(
    &confined_local_fs(&fdir.url(""), FsPermissionSet::ALL),
    &fdir.url(""),
    WatchOptions { debounce_ms: Some(15), filter: Some(WatchFilter::Patterns(vec!["src/**".into()])), recursive: true, ..Default::default() },
  )
  .await;
  for i in 0..100 {
    fdir.write(&format!("target/build_{i}.o"), "obj");
  }
  #[cfg(unix)]
  fdir.symlink(outside.join("secret.txt"), "src/escape_link");
  fdir.write("src/sentinel.rs", "fn main() {}");
  let (mut leaked_excl, mut leaked_esc) = (false, false);
  let hit = next_matching_event(
    &mut fwh.rx,
    Duration::from_secs(3),
    |e| {
      leaked_excl |= e.url.as_str().contains("/target/");
      leaked_esc |= e.url.as_str().ends_with("/escape_link") || e.url.as_str().contains("secret.txt");
    },
    |e| e.url.as_str().ends_with("/src/sentinel.rs"),
  )
  .await;
  assert!(hit.is_some() && !leaked_excl && !leaked_esc);
  fwh.dispose();

  let pdir = TestDir::new("watch-predicate-isdir");
  pdir.mkdir("sub");
  let wrong_flag = Arc::new(AtomicBool::new(false));
  let wc = Arc::clone(&wrong_flag);
  let mut pwh = WatchHarness::start_exclusive(
    &confined_local_fs(&pdir.url(""), FsPermissionSet::ALL),
    &pdir.url(""),
    WatchOptions {
      debounce_ms: Some(15),
      filter: Some(WatchFilter::Predicate(Arc::new(move |rel, is_dir| {
        if rel == "sub/plain.txt" && is_dir {
          wc.store(true, Ordering::Release);
        }
        is_dir || rel.ends_with(".txt")
      }))),
      recursive: true,

      ..Default::default()
    },
  )
  .await;
  pdir.write("sub/plain.txt", "hello");
  assert!(next_matching_event(&mut pwh.rx, Duration::from_secs(3), |_| {}, |e| e.url.as_str().ends_with("/sub/plain.txt")).await.is_some());
  assert!(!wrong_flag.load(Ordering::Acquire));
  pwh.dispose();
}

#[tokio::test]
async fn atomic_write_rejects_mid_stream_root_rotation_for_subdir_and_file_roots() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::{FsProvider, OpContext};

  fn gated_stream(payload: &'static [u8]) -> (cordis_fs::ByteStream, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (opened_tx, opened_rx) = oneshot::channel();
    let (proceed_tx, proceed_rx) = oneshot::channel();
    let body: cordis_fs::ByteStream = Box::pin(stream::once(async move {
      let _ = opened_tx.send(());
      let _ = proceed_rx.await;
      Ok(payload.to_vec())
    }));
    (body, opened_rx, proceed_tx)
  }
  fn has_temps(dir: &Path) -> bool {
    std::fs::read_dir(dir).into_iter().flatten().flatten().any(|e| e.file_name().to_str().is_some_and(is_temporary_file))
  }

  for (prefix, rel, exclusive) in [("atomic-midstream-subdir", "root/sub/out.txt", false), ("atomic-midstream-subdir-excl", "root/sub/excl.txt", true)] {
    let parent = TestDir::new(prefix);
    parent.mkdir("root/sub");
    let fs = confined_local_fs(&parent.url("root/"), FsPermissionSet::ALL);
    let (body, opened_rx, proceed_tx) = gated_stream(b"payload");
    let u = parent.url(rel);
    let task = tokio::spawn(async move { fs.write_file_with(u, body, WriteOptions { atomic: true, exclusive, ..Default::default() }).await });
    opened_rx.await.unwrap();
    std::fs::rename(parent.join("root"), parent.join("root_old")).unwrap();
    std::fs::create_dir_all(parent.join("root/sub")).unwrap();
    proceed_tx.send(()).unwrap();
    assert_err!(task.await.unwrap(), InterceptDenied);
    assert!(!parent.join(&rel.replace("root/", "root_old/")).exists() && !parent.join(rel).exists() && !has_temps(&parent.join("root_old/sub")));
  }

  {
    let parent = TestDir::new("atomic-midstream-fileroot");
    let target_path = parent.write("root/target.txt", "original");
    let (file_url, local) = (parent.url("root/target.txt"), Arc::new(LocalFs::new()));
    let (body, opened_rx, proceed_tx) = gated_stream(b"rotated-file-root");
    let task = tokio::spawn(async move { local.write(file_url, body, WriteOptions { atomic: true, ..Default::default() }, &OpContext::confined(target_path)).await });
    opened_rx.await.unwrap();
    std::fs::rename(parent.join("root"), parent.join("root_old")).unwrap();
    std::fs::create_dir(parent.join("root")).unwrap();
    proceed_tx.send(()).unwrap();
    assert_err!(task.await.unwrap(), InterceptDenied);
    assert!(std::fs::read_to_string(parent.join("root_old/target.txt")).unwrap() == "original" && !has_temps(&parent.join("root_old")));
  }

  #[cfg(unix)]
  {
    let (parent, outside) = (TestDir::new("atomic-midstream-sym-dir"), TestDir::new("atomic-midstream-sym-out"));
    outside.mkdir("sub");
    parent.mkdir("root/sub");
    let fs = confined_local_fs(&parent.url("root/"), FsPermissionSet::ALL);
    let (body, opened_rx, proceed_tx) = gated_stream(b"pwn-subdir");
    let u = parent.url("root/sub/pwn.txt");
    let task = tokio::spawn(async move { fs.write_file_with(u, body, WriteOptions { atomic: true, ..Default::default() }).await });
    opened_rx.await.unwrap();
    std::fs::rename(parent.join("root"), parent.join("root_old")).unwrap();
    std::os::unix::fs::symlink(outside.path(), parent.join("root")).unwrap();
    proceed_tx.send(()).unwrap();
    assert_err!(task.await.unwrap(), InterceptDenied);
    assert!(!outside.join("sub/pwn.txt").exists() && !parent.join("root_old/sub/pwn.txt").exists());

    let (fparent, foutside) = (TestDir::new("atomic-midstream-sym-file"), TestDir::new("atomic-midstream-sym-file-out"));
    foutside.write("secret.txt", "keep-secret");
    let target_path = fparent.write("root/target.txt", "orig");
    let (file_url, local) = (fparent.url("root/target.txt"), Arc::new(LocalFs::new()));
    let (body, opened_rx, proceed_tx) = gated_stream(b"pwn-file");
    let task = tokio::spawn(async move { local.write(file_url, body, WriteOptions { atomic: true, ..Default::default() }, &OpContext::confined(target_path)).await });
    opened_rx.await.unwrap();
    std::fs::remove_file(fparent.join("root/target.txt")).unwrap();
    std::os::unix::fs::symlink(foutside.join("secret.txt"), fparent.join("root/target.txt")).unwrap();
    proceed_tx.send(()).unwrap();
    assert_err!(task.await.unwrap(), InterceptDenied);
    assert_eq!(std::fs::read_to_string(foutside.join("secret.txt")).unwrap(), "keep-secret");
  }
}

#[tokio::test]
async fn local_copy_preserve_timestamps_dereference_and_confinement() {
  let _hub_guard = watch_hub_lock().read().await;
  let (root, outside) = (TestDir::new("cp-ts-deref-root"), TestDir::new("cp-ts-deref-out"));
  let secret = outside.write("secret.txt", "outside-secret");
  let fs = local_fs();
  let (t_root, t_sub, t_fa, t_fb) = (1_650_000_000_000i64, 1_660_000_000_000i64, 1_670_000_000_000i64, 1_680_000_000_000i64);

  root.write("src/a.txt", "local-alpha");
  root.write("src/sub/b.txt", "local-bravo");
  for (rel, t) in [("src/a.txt", t_fa), ("src/sub/b.txt", t_fb), ("src/sub", t_sub), ("src", t_root)] {
    fs.set_times(root.url(rel), FileTimes { accessed_ms: Some(t), modified_ms: Some(t) }).await.unwrap();
  }

  #[cfg(unix)]
  fs.set_permissions(root.url("src/a.txt"), 0o444).await.unwrap();
  fs.copy_with(root.url("src/a.txt"), root.url("single_no_ts.txt"), CopyOptions::default()).await.unwrap();
  assert!(fs.stat(root.url("single_no_ts.txt")).await.unwrap().mtime_ms > t_fa);
  fs.copy_with(root.url("src/a.txt"), root.url("single_ts.txt"), CopyOptions { preserve_timestamps: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.stat(root.url("single_ts.txt")).await.unwrap().mtime_ms, t_fa);
  #[cfg(unix)]
  {
    assert_eq!(fs.stat(root.url("single_ts.txt")).await.unwrap().mode.unwrap() & 0o777, 0o444);
    for rel in ["src/a.txt", "single_ts.txt", "single_no_ts.txt"] {
      fs.set_permissions(root.url(rel), 0o644).await.unwrap();
    }
    for (rel, t) in [("src/a.txt", t_fa), ("src", t_root)] {
      fs.set_times(root.url(rel), FileTimes { accessed_ms: Some(t), modified_ms: Some(t) }).await.unwrap();
    }
  }

  let check_tree = |base: String| {
    let fs = fs.clone();
    async move {
      for (suf, exp) in [("/a.txt", t_fa), ("/sub/b.txt", t_fb), ("/sub", t_sub), ("", t_root)] {
        assert_eq!(fs.stat(format!("{base}{suf}")).await.unwrap().mtime_ms, exp);
      }
    }
  };
  let rec_ts = CopyOptions { recursive: true, preserve_timestamps: true, ..Default::default() };
  fs.copy_with(root.url("src"), root.url("dst_tree"), rec_ts.clone()).await.unwrap();
  check_tree(root.url("dst_tree").to_string()).await;

  #[cfg(feature = "memory")]
  {
    let _mg = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
    fs.copy_with(root.url("src"), "memory:///from_local", rec_ts.clone()).await.unwrap();
    check_tree("memory:///from_local".into()).await;
    fs.copy_with("memory:///from_local", root.url("from_mem"), rec_ts.clone()).await.unwrap();
    check_tree(root.url("from_mem").to_string()).await;
  }

  #[cfg(unix)]
  {
    root.write("shared/item.txt", "shared-local");
    set_mtime(&fs, root.url("shared/item.txt").as_str(), t_fb).await;
    set_mtime(&fs, root.url("shared").as_str(), t_sub).await;
    root.mkdir("sym_src");
    root.symlink("../src/a.txt", "sym_src/file_link");
    root.symlink("../shared", "sym_src/dir_a");
    root.symlink("../shared", "sym_src/dir_b");

    fs.copy_with(root.url("sym_src"), root.url("sym_deref"), CopyOptions { dereference: true, ..rec_ts }).await.unwrap();
    assert!(
      fs.lstat(root.url("sym_deref/file_link")).await.unwrap().entry_type == EntryType::File
        && fs.read_text(root.url("sym_deref/file_link")).await.unwrap() == "local-alpha"
        && fs.stat(root.url("sym_deref/file_link")).await.unwrap().mtime_ms == t_fa
    );
    for d in ["dir_a", "dir_b"] {
      assert!(
        fs.lstat(root.url(&format!("sym_deref/{d}"))).await.unwrap().entry_type == EntryType::Directory
          && fs.read_text(root.url(&format!("sym_deref/{d}/item.txt"))).await.unwrap() == "shared-local"
          && fs.stat(root.url(&format!("sym_deref/{d}/item.txt"))).await.unwrap().mtime_ms == t_fb
          && fs.stat(root.url(&format!("sym_deref/{d}"))).await.unwrap().mtime_ms == t_sub
      );
    }

    let deref_opts = CopyOptions { recursive: true, dereference: true, ..Default::default() };
    root.mkdir("broken_src");
    root.symlink("nonexistent.txt", "broken_src/dangling");
    assert_err!(fs.copy_with(root.url("broken_src"), root.url("broken_dst"), deref_opts.clone()).await, NotFound);

    for d in ["cycle_src/sub", "mutual/a", "mutual/b", "dst_contain/to_dst_src", "dst_contain/to_parent_src", "dst_contain/to_sub_src/sub", "dst_contain/real_base", "dst_contain/alias_src"] {
      root.mkdir(d);
    }
    root.symlink("..", "cycle_src/sub/back");
    root.symlink("../b", "mutual/a/to_b");
    root.symlink("../a", "mutual/b/to_a");
    root.symlink("../to_dst_out", "dst_contain/to_dst_src/out");
    root.symlink("..", "dst_contain/to_parent_src/parent");
    root.symlink("../../to_sub_out/sub", "dst_contain/to_sub_src/sub/loop");
    root.symlink("real_base", "dst_contain/alias_base");
    root.symlink("../real_base/alias_out", "dst_contain/alias_src/out");
    for (src, dst, absent) in [
      ("cycle_src", "cycle_dst", None),
      ("mutual", "mutual_dst", None),
      ("dst_contain/to_dst_src", "dst_contain/to_dst_out", Some("dst_contain/to_dst_out/out")),
      ("dst_contain/to_parent_src", "dst_contain/to_parent_out", Some("dst_contain/to_parent_out/parent")),
      ("dst_contain/to_sub_src", "dst_contain/to_sub_out", Some("dst_contain/to_sub_out/sub/loop")),
      ("dst_contain/alias_src", "dst_contain/alias_base/alias_out", Some("dst_contain/real_base/alias_out/out")),
    ] {
      assert_err!(fs.copy_with(root.url(src), root.url(dst), deref_opts.clone()).await, InvalidPath);
      if let Some(p) = absent {
        assert!(!root.join(p).exists());
      }
    }

    root.write("sub_to_parent/sub/ok.txt", "ok-local");
    fs.copy_with(root.url("sub_to_parent/sub"), root.url("sub_to_parent"), deref_opts.clone()).await.unwrap();
    assert_eq!(fs.read_text(root.url("sub_to_parent/ok.txt")).await.unwrap(), "ok-local");

    let cfs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);
    let out_str = outside.path().to_string_lossy().to_string();
    root.mkdir("esc_file_src");
    root.symlink(&secret, "esc_file_src/leak.txt");
    root.mkdir("esc_dir_src");
    root.symlink(outside.path(), "esc_dir_src/out_dir");
    for (src, dst, absent) in [("esc_file_src", "esc_file_dst", "esc_file_dst/leak.txt"), ("esc_dir_src", "esc_dir_dst", "esc_dir_dst/out_dir")] {
      let err = cfs.copy_with(root.url(src), root.url(dst), deref_opts.clone()).await.unwrap_err();
      assert!(err.code == FsErrorCode::InterceptDenied && !err.message.contains(&out_str) && !root.join(absent).exists());
    }
  }
}

#[tokio::test]
async fn local_watcher_bounded_seeding_prompt_startup_and_depth_limit() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("watch-bounded-seed");
  let deep = (0..48).fold(dir.join("deep"), |p, i| p.join(format!("l{i}")));
  std::fs::create_dir_all(&deep).unwrap();
  for i in 0..128 {
    dir.mkdir(&format!("wide/w{i}"));
  }
  dir.mkdir("shallow_dir");

  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url(""), W10).await;
  let quick = fs.watch_async_with(dir.url(""), W10).await.unwrap();
  quick.dispose();
  assert!(quick.is_closed());

  std::fs::remove_dir(dir.join("shallow_dir")).unwrap();
  wh.expect(WatchEventKind::RemoveDir, "/shallow_dir/").await;
  std::fs::remove_dir(&deep).unwrap();
  wh.expect(WatchEventKind::RemoveDir, "/l47/").await;
  wh.dispose();

  let fdir = TestDir::new("watch-seed-filter");
  fdir.mkdir("included/sub");
  fdir.mkdir("excluded/a/b/c");
  let mut fwh = WatchHarness::start_exclusive(
    &confined_local_fs(&fdir.url(""), FsPermissionSet::ALL),
    &fdir.url(""),
    WatchOptions { debounce_ms: Some(10), filter: Some(WatchFilter::Patterns(vec!["included/**".into()])), recursive: true, ..Default::default() },
  )
  .await;
  std::fs::remove_dir(fdir.join("excluded/a/b/c")).unwrap();
  std::fs::remove_dir(fdir.join("included/sub")).unwrap();
  let mut leaked = false;
  let ev = next_matching_event(
    &mut fwh.rx,
    Duration::from_secs(3),
    |e| leaked |= e.url.as_str().contains("/excluded/"),
    |e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/included/sub/"),
  )
  .await;
  assert!(ev.is_some() && !leaked);
  fwh.dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn local_watcher_confined_seeding_skips_symlinks_and_cycles() {
  let _hub_guard = watch_hub_lock().read().await;
  let (root, outside) = (TestDir::new("watch-seed-sym-root"), TestDir::new("watch-seed-sym-out"));
  outside.mkdir("ext_sub/nested");
  outside.write("ext_sub/secret.txt", "classified");
  root.mkdir("real_dir");
  root.symlink(outside.path(), "escape_dir");
  root.symlink(root.join("real_dir"), "internal_link");
  root.symlink("..", "real_dir/self_cycle");

  let mut cwh = WatchHarness::start_exclusive(&confined_local_fs(&root.url(""), FsPermissionSet::ALL), &root.url(""), W10).await;
  outside.write("ext_sub/mutated.txt", "outside-change");
  root.mkdir("created_inside");
  let mut leaked = false;
  let ev = next_matching_event(
    &mut cwh.rx,
    Duration::from_secs(3),
    |e| leaked |= e.url.as_str().contains("ext_sub") || e.url.as_str().contains("escape_dir"),
    |e| e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/created_inside/"),
  )
  .await;
  assert!(ev.is_some() && !leaked);
  std::fs::remove_dir(root.join("created_inside")).unwrap();
  cwh.expect(WatchEventKind::RemoveDir, "/created_inside/").await;
  cwh.dispose();

  let mut uwh = WatchHarness::start_exclusive(&local_fs(), &root.url(""), W10).await;
  root.mkdir("unconfined_dir");
  uwh.expect(WatchEventKind::CreateDir, "/unconfined_dir/").await;
  std::fs::remove_dir(root.join("unconfined_dir")).unwrap();
  uwh.expect(WatchEventKind::RemoveDir, "/unconfined_dir/").await;
  uwh.dispose();
}

#[tokio::test]
async fn local_watcher_runtime_directory_churn_and_remove_dir_tracking() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("watch-dir-churn");
  let mut wh = WatchHarness::start_exclusive(&confined_local_fs(&dir.url(""), FsPermissionSet::ALL), &dir.url(""), W10).await;
  let changes = Arc::new(std::sync::Mutex::new(Vec::<Url>::new()));
  let cb = Arc::clone(&changes);
  let _unsub_change = wh.watcher.on_change(move |u| cb.lock().expect("lock").push(u));

  for i in 0..200 {
    std::fs::remove_dir(dir.mkdir(&format!("churn_{i}"))).unwrap();
  }
  dir.mkdir("tracked_after_churn");
  wh.expect(WatchEventKind::CreateDir, "/tracked_after_churn/").await;
  std::fs::rename(dir.join("tracked_after_churn"), dir.join("renamed_after_churn")).unwrap();
  wh.expect_dir_rename("/tracked_after_churn/", "/renamed_after_churn/").await;
  std::fs::remove_dir(dir.join("renamed_after_churn")).unwrap();
  wh.expect(WatchEventKind::RemoveDir, "/renamed_after_churn/").await;

  let rec = changes.lock().expect("lock");
  assert!(!rec.iter().any(|u| u.as_str().contains("tracked_after_churn") || u.as_str().contains("renamed_after_churn")), "leaked: {rec:?}");
  wh.dispose();
}

#[tokio::test(flavor = "current_thread")]
async fn single_thread_tokio_local_io_offloads_without_stalling_async_tasks() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::sync::atomic::AtomicUsize;

  let dir = TestDir::new("single-thread-offload");
  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let (file_url, atomic_url, dir_url) = (dir.url("offload.bin"), dir.url("offload_atomic.bin"), dir.url(""));
  let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
  let ticks = Arc::new(AtomicUsize::new(0));
  let t_bg = Arc::clone(&ticks);
  let ticker = tokio::spawn(async move {
    while matches!(tokio::time::timeout(Duration::from_secs(10), rx.recv()).await, Ok(Some(()))) {
      t_bg.fetch_add(1, Ordering::Relaxed);
    }
  });
  tokio::task::yield_now().await;
  let payload = vec![b'a'; 1024];

  macro_rules! check_offload {
    ($label:expr, $op:expr) => {{
      let before = ticks.load(Ordering::Relaxed);
      for _ in 0..8 {
        tx.send(()).unwrap();
        $op;
      }
      assert!(ticks.load(Ordering::Relaxed) > before, "{} must offload", $label);
    }};
  }
  check_offload!("write_bytes", fs.write_file(&file_url, payload.clone()).await.unwrap());
  check_offload!("atomic write_bytes", fs.write_file_with(&atomic_url, payload.clone(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap());
  check_offload!("read_bytes", assert_eq!(fs.read_bytes(&file_url).await.unwrap().len(), payload.len()));
  check_offload!("stat", assert_eq!(fs.stat(&file_url).await.unwrap().size, payload.len() as u64));
  check_offload!("readdir", assert!(fs.readdir(&dir_url).await.unwrap().len() >= 2));

  drop(tx);
  ticker.await.unwrap();
}

#[tokio::test]
async fn concurrent_shorter_non_atomic_write_leaves_zero_stale_tail_bytes() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("shorter-write-trunc");
  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let target = dir.url("target.bin");

  fs.write_file(&target, vec![b'L'; 4096]).await.unwrap();
  let ver = fs.stat(&target).await.unwrap().version.unwrap();
  let short_payload = b"short-tail-0".to_vec();
  fs.write_file_with(&target, short_payload.clone(), WriteOptions { if_match: Some(ver), ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_bytes(&target).await.unwrap(), short_payload);

  let (long_buf, short_buf) = (vec![b'L'; 8192], vec![b'S'; 16]);
  for _ in 0..32 {
    fs.write_file(&target, b"init".as_slice()).await.unwrap();
    let bar = Arc::new(tokio::sync::Barrier::new(2));
    let spawn_w = |buf: Vec<u8>| {
      let (fs, u, b) = (fs.clone(), target.clone(), Arc::clone(&bar));
      tokio::spawn(async move {
        b.wait().await;
        fs.write_file(&u, buf).await.unwrap();
      })
    };
    let (t1, t2) = (spawn_w(long_buf.clone()), spawn_w(short_buf.clone()));
    t1.await.unwrap();
    t2.await.unwrap();

    let post = fs.read_bytes(&target).await.unwrap();
    assert!(post.len() == short_buf.len() || post.len() == long_buf.len(), "unexpected len {}", post.len());
    if post.len() == short_buf.len() {
      assert!(post.iter().all(|&b| b == b'S' || b == b'L'));
    }
    let final_short = b"final-clean-16!!".to_vec();
    fs.write_file(&target, final_short.clone()).await.unwrap();
    assert_eq!(fs.read_bytes(&target).await.unwrap(), final_short);
  }
}

#[tokio::test]
async fn concurrent_root_cache_contention_and_rotation_liveness() {
  let _hub_guard = watch_hub_lock().read().await;
  let parent = TestDir::new("root-cache-contention");
  let local = Arc::new(LocalFs::new());
  let shared = Fs::new();
  let _guard = shared.mount("file:", local.clone()).unwrap();

  parent.mkdir("hot");
  for i in 0..4 {
    parent.write(&format!("hot/f{i}.bin"), vec![b'h'; 4096]);
  }
  let hot_fs = shared.with_intercept(FsIntercept::allow(parent.url("hot/").as_str(), FsPermissionSet::ALL)).unwrap();
  let batch_urls: Vec<_> = (0..4).map(|i| parent.url(&format!("hot/f{i}.bin"))).collect();
  parent.write("rot/val.txt", "gen0");
  let rot_fs = shared.with_intercept(FsIntercept::allow(parent.url("rot/").as_str(), FsPermissionSet::ALL)).unwrap();
  assert_eq!(rot_fs.read_text(parent.url("rot/val.txt")).await.unwrap(), "gen0");

  let barrier = Arc::new(tokio::sync::Barrier::new(17));
  let mut tasks: Vec<_> = (0..16usize)
    .map(|tid| {
      let (hfs, urls, bar) = (hot_fs.clone(), batch_urls.clone(), Arc::clone(&barrier));
      let f0 = urls[tid % 4].clone();
      tokio::spawn(async move {
        bar.wait().await;
        for _ in 0..25 {
          assert_eq!(hfs.stat(&f0).await.unwrap().size, 4096);
          assert_eq!(hfs.read_bytes(&f0).await.unwrap().len(), 4096);
          let batch = hfs.resolve_and_stat_batch(&urls, StatOptions::default()).await.unwrap();
          assert!(batch.len() == 4 && batch.iter().all(Result::is_ok));
        }
      })
    })
    .collect();

  let (rfs, p_root, p_rot_url, bar) = (rot_fs, parent.path().to_path_buf(), parent.url("rot/val.txt"), Arc::clone(&barrier));
  tasks.push(tokio::spawn(async move {
    bar.wait().await;
    for g in 1..=6usize {
      let (staging, old) = (p_root.join(format!("rot_stage_{g}")), p_root.join(format!("rot_old_{g}")));
      std::fs::create_dir(&staging).unwrap();
      let exp = format!("gen{g}");
      std::fs::write(staging.join("val.txt"), &exp).unwrap();
      std::fs::rename(p_root.join("rot"), &old).unwrap();
      std::fs::rename(&staging, p_root.join("rot")).unwrap();
      wait_until("rotated contention gen", || {
        let exp = exp.as_str();
        async { rfs.read_text(&p_rot_url).await.ok().as_deref() == Some(exp) }
      })
      .await;
    }
  }));
  for t in tasks {
    t.await.unwrap();
  }
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 2 }");
}

#[tokio::test]
async fn local_watcher_reparents_and_prunes_descendant_dirs_on_rename_and_remove() {
  let _hub_guard = watch_hub_lock().read().await;
  let (dir, outside) = (TestDir::new("watch-rename-subdirs"), TestDir::new("watch-rename-outside"));
  dir.mkdir("a/sub/deep");
  dir.mkdir("stale/child");
  outside.mkdir("moved/nested");

  let mut wh = WatchHarness::start_exclusive(&confined_local_fs(&dir.url(""), FsPermissionSet::ALL), &dir.url(""), W10).await;

  std::fs::rename(dir.join("a"), dir.join("b")).unwrap();
  wh.expect_dir_rename("/a/", "/b/").await;
  for rel in ["b/sub/deep", "b/sub"] {
    std::fs::remove_dir(dir.join(rel)).unwrap();
    let ev = next_matching_event(&mut wh.rx, Duration::from_secs(3), |_| {}, |e| e.url.as_str().contains(&format!("/{rel}"))).await;
    assert_eq!(ev.map(|e| e.kind), Some(WatchEventKind::RemoveDir), "RemoveDir for {rel}");
  }

  std::fs::rename(outside.join("moved"), dir.join("moved")).unwrap();
  wh.expect(WatchEventKind::CreateDir, "/moved/").await;
  std::fs::remove_dir(dir.join("moved/nested")).unwrap();
  assert_eq!(next_matching_event(&mut wh.rx, Duration::from_secs(3), |_| {}, |e| e.url.as_str().contains("/moved/nested")).await.map(|e| e.kind), Some(WatchEventKind::RemoveDir));

  std::fs::rename(dir.join("stale"), outside.join("stale_out")).unwrap();
  wh.expect(WatchEventKind::RemoveDir, "/stale/").await;
  dir.mkdir("stale");
  wh.expect(WatchEventKind::CreateDir, "/stale/").await;
  dir.write("stale/child", "now-a-file");
  wh.expect(WatchEventKind::Create, "/stale/child").await;
  std::fs::remove_file(dir.join("stale/child")).unwrap();
  assert_eq!(next_matching_event(&mut wh.rx, Duration::from_secs(3), |_| {}, |e| e.url.as_str().contains("/stale/child")).await.map(|e| e.kind), Some(WatchEventKind::Remove));
  wh.dispose();
}

#[tokio::test]
async fn local_fs_stats_timestamps_set_times_and_copy_preservation() {
  let dir = TestDir::new("local-timestamps");
  let fs = local_fs();
  let (sub_url, file_url) = (dir.url("src/sub"), dir.url("src/sub/data.txt"));
  fs.mkdir_all(&sub_url).await.unwrap();
  fs.write_file(&file_url, "hello").await.unwrap();

  let st0 = fs.stat(&file_url).await.unwrap();
  assert!(st0.atime_ms.is_some());
  let orig_birth = st0.birthtime_ms;

  let (t_at, t_mt, d_at, d_mt) = (1_700_000_111_000, 1_700_000_222_000, 1_700_000_333_000, 1_700_000_444_000);
  for (at, mt) in [(t_at, t_mt), (-86_400_000, -172_800_000), (t_at, t_mt)] {
    fs.set_times(&file_url, FileTimes { accessed_ms: Some(at), modified_ms: Some(mt) }).await.unwrap();
    let st = fs.stat(&file_url).await.unwrap();
    assert_eq!((st.atime_ms, st.mtime_ms, st.birthtime_ms), (Some(at), mt, orig_birth));
  }
  fs.set_times(&sub_url, FileTimes { accessed_ms: Some(d_at), modified_ms: Some(d_mt) }).await.unwrap();

  let keep_ts = CopyOptions { preserve_timestamps: true, ..Default::default() };
  let same_copy = dir.url("same_copy.txt");
  fs.copy_with(&file_url, &same_copy, keep_ts.clone()).await.unwrap();
  let st_same = fs.stat(&same_copy).await.unwrap();
  assert_eq!((st_same.atime_ms, st_same.mtime_ms), (Some(t_at), t_mt));

  #[cfg(feature = "memory")]
  {
    let _mem = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
    fs.set_times(&file_url, FileTimes { accessed_ms: Some(t_at), modified_ms: Some(t_mt) }).await.unwrap();
    fs.copy_with(&file_url, "memory:///from_local.txt", keep_ts.clone()).await.unwrap();
    let st_tm = fs.stat("memory:///from_local.txt").await.unwrap();
    assert_eq!((st_tm.atime_ms, st_tm.mtime_ms), (Some(t_at), t_mt));

    fs.set_times(&sub_url, FileTimes { accessed_ms: Some(d_at), modified_ms: Some(d_mt) }).await.unwrap();
    fs.set_times(&file_url, FileTimes { accessed_ms: Some(t_at), modified_ms: Some(t_mt) }).await.unwrap();
    fs.copy_with(dir.url("src"), "memory:///tree_from_local", CopyOptions { recursive: true, ..keep_ts.clone() }).await.unwrap();
    let (md, mf) = (fs.stat("memory:///tree_from_local/sub").await.unwrap(), fs.stat("memory:///tree_from_local/sub/data.txt").await.unwrap());
    assert_eq!((md.atime_ms, md.mtime_ms, mf.atime_ms, mf.mtime_ms), (Some(d_at), d_mt, Some(t_at), t_mt));

    fs.copy_with("memory:///tree_from_local", dir.url("from_mem"), CopyOptions { recursive: true, ..keep_ts }).await.unwrap();
    let (bd, bf) = (fs.stat(dir.url("from_mem/sub")).await.unwrap(), fs.stat(dir.url("from_mem/sub/data.txt")).await.unwrap());
    assert_eq!((bd.atime_ms, bd.mtime_ms, bf.atime_ms, bf.mtime_ms), (Some(d_at), d_mt, Some(t_at), t_mt));
  }
}

#[test]
fn safe_open_primitives_reject_traversal_symlinks_and_fifos() {
  use cordis_fs::local::safe_open::{PathTarget, create_dir_all_nofollow_temp, open_path_nofollow, open_regular_file_in_dir};
  use std::ffi::OsStr;
  use std::io::{self, Read as _, Write as _};

  let td = TestDir::new("safe-open");
  let root = td.path();
  assert_eq!(create_dir_all_nofollow_temp(Path::new(""), true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  assert_eq!(open_path_nofollow(Path::new("")).err().unwrap().kind(), io::ErrorKind::InvalidInput);

  let nested = root.join("sub").join("deep");
  let cap_dir = create_dir_all_nofollow_temp(&nested, true).unwrap();
  open_regular_file_in_dir(&cap_dir, OsStr::new("data.bin"), true).unwrap().write_all(b"hello-safe-open").unwrap();
  let mut buf = Vec::new();
  open_regular_file_in_dir(&cap_dir, OsStr::new("data.bin"), false).unwrap().read_to_end(&mut buf).unwrap();
  assert_eq!(buf, b"hello-safe-open");

  let data_path = nested.join("data.bin");
  assert!(matches!(open_path_nofollow(&data_path), Ok(PathTarget::File(_))));
  assert!(matches!(open_path_nofollow(&nested), Ok(PathTarget::Dir(_))));
  assert!(matches!(open_path_nofollow(Path::new(&format!("{}/", nested.display()))), Ok(PathTarget::Dir(_))));
  assert_eq!(open_path_nofollow(Path::new(&format!("{}/", data_path.display()))).err().unwrap().kind(), io::ErrorKind::NotADirectory);

  let _ = create_dir_all_nofollow_temp(&nested.join("child"), true).unwrap();
  assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new("child"), false).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  assert_eq!(create_dir_all_nofollow_temp(&nested.join("..").join("escape"), true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  assert_eq!(open_path_nofollow(&nested.join("..").join("deep").join("data.bin")).err().unwrap().kind(), io::ErrorKind::InvalidInput);
  assert_eq!(open_path_nofollow(&nested.join("..")).err().unwrap().kind(), io::ErrorKind::InvalidInput);
  for bad in ["..", "../data.bin"] {
    assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new(bad), false).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
  }

  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let leaf_sym_file = nested.join("leaf-file.lnk");
    symlink(&data_path, &leaf_sym_file).unwrap();
    for append in [false, true] {
      assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new("leaf-file.lnk"), append).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
    assert_eq!(open_path_nofollow(&leaf_sym_file).err().unwrap().kind(), io::ErrorKind::InvalidInput);

    let leaf_sym_dir = root.join("sym-dir");
    symlink(&nested, &leaf_sym_dir).unwrap();
    for p in [&leaf_sym_dir, &leaf_sym_dir.join("next")] {
      assert_eq!(create_dir_all_nofollow_temp(p, true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
    for p in [leaf_sym_dir.clone(), Path::new(&format!("{}/", leaf_sym_dir.display())).to_path_buf(), leaf_sym_dir.join("data.bin")] {
      assert_eq!(open_path_nofollow(&p).err().unwrap().kind(), io::ErrorKind::InvalidInput);
    }

    let fifo = nested.join("pipe.fifo");
    create_fifo(&fifo);
    for append in [false, true] {
      assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new("pipe.fifo"), append).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
    assert_eq!(open_path_nofollow(&fifo).err().unwrap().kind(), io::ErrorKind::InvalidData);
    assert_eq!(create_dir_all_nofollow_temp(&fifo, true).unwrap_err().kind(), io::ErrorKind::NotADirectory);
  }
}

#[cfg(unix)]
#[tokio::test]
async fn cached_root_ancestor_symlink_replacement_fails_closed() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::os::unix::fs::symlink;
  let dir = TestDir::new("cached-root-ancestor-symlink");

  dir.write("parent/child/root/secret.txt", "top-secret");
  let (root_url, secret_url) = (dir.url("parent/child/root/"), dir.url("parent/child/root/secret.txt"));
  let confined = confined_local_fs(&root_url, FsPermissionSet::ALL);
  assert_eq!(confined.read_text(&secret_url).await.unwrap(), "top-secret");
  std::fs::rename(dir.join("parent/child"), dir.join("relocated_child")).unwrap();
  symlink(dir.join("relocated_child"), dir.join("parent/child")).unwrap();
  wait_until("ancestor child symlink -> InterceptDenied", || async { confined.read_bytes(&secret_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
  assert_err!(confined.stat(&secret_url).await, InterceptDenied);
  assert_err!(confined.readdir(&root_url).await, InterceptDenied);
  assert_err!(confined.write_file(&secret_url, "tampered").await, InterceptDenied);

  dir.write("top/mid/root2/data.txt", "nested-ok");
  let data_url = dir.url("top/mid/root2/data.txt");
  let confined2 = confined_local_fs(&dir.url("top/mid/root2/"), FsPermissionSet::ALL);
  assert_eq!(confined2.read_text(&data_url).await.unwrap(), "nested-ok");
  std::fs::rename(dir.join("top"), dir.join("relocated_top")).unwrap();
  symlink(dir.join("relocated_top"), dir.join("top")).unwrap();
  wait_until("ancestor top symlink -> InterceptDenied", || async { confined2.read_bytes(&data_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
  assert_err!(confined2.stat(&data_url).await, InterceptDenied);

  dir.write("fparent/fchild/single.txt", "one");
  let single_url = dir.url("fparent/fchild/single.txt");
  let confined_file = confined_local_fs(&single_url, FsPermissionSet::ALL);
  assert_eq!(confined_file.read_text(&single_url).await.unwrap(), "one");
  std::fs::rename(dir.join("fparent/fchild"), dir.join("relocated_fchild")).unwrap();
  symlink(dir.join("relocated_fchild"), dir.join("fparent/fchild")).unwrap();
  assert_err!(confined_file.read_bytes(&single_url).await, InterceptDenied);
  assert_err!(confined_file.write_file_with(&single_url, b"two".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await, InterceptDenied);
}

#[tokio::test]
async fn local_walk_contents_first_and_follow_symlinks() {
  let dir = TestDir::new("local-walk-contents-first");
  dir.write("tree/a/sub/deep.txt", "deep");
  dir.write("tree/a/1.txt", "1");
  dir.write("tree/b.txt", "b");
  dir.write("tree/c/2.txt", "2");
  dir.mkdir("tree/empty");
  dir.write("tree/skip/secret.txt", "s");
  let (fs, tree_url) = (local_fs(), dir.url("tree/"));
  let excl = || vec!["skip/**".into()];

  let rels: Vec<String> =
    fs.walk_with(&tree_url, WalkOptions { contents_first: true, exclude: excl(), ..Default::default() }).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  for (a, b) in [("a/sub/deep.txt", "a/sub"), ("a/sub", "a"), ("a/1.txt", "a"), ("c/2.txt", "c")] {
    pos_lt(&rels, a, b);
  }
  assert!(rels.iter().any(|p| p == "empty") && !rels.iter().any(|p| p.starts_with("skip")));

  let max1: Vec<String> = fs
    .walk_with(&tree_url, WalkOptions { contents_first: true, max_depth: Some(1), exclude: excl(), ..Default::default() })
    .try_collect::<Vec<_>>()
    .await
    .unwrap()
    .into_iter()
    .map(|e| e.relative_path)
    .collect();
  assert_eq!(max1, vec!["a", "b.txt", "c", "empty"]);
  assert_eq!(fs.walk_with(&tree_url, WalkOptions { contents_first: true, max_entries: Some(3), exclude: excl(), ..Default::default() }).try_collect::<Vec<_>>().await.unwrap().len(), 3);

  let globbed: Vec<String> =
    fs.glob_with(&tree_url, ["a/**"], WalkOptions { contents_first: true, ..Default::default() }).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  pos_lt(&globbed, "a/sub/deep.txt", "a/sub");
  pos_lt(&globbed, "a/sub", "a");

  #[cfg(unix)]
  {
    dir.write("ext/inner/file.txt", "x");
    dir.symlink(dir.join("ext"), "tree/ext_link");
    dir.symlink(dir.join("tree"), "ext/inner/loop_dir");
    let followed: Vec<String> = fs
      .walk_with(&tree_url, WalkOptions { contents_first: true, follow_symlinks: true, exclude: excl(), ..Default::default() })
      .try_collect::<Vec<_>>()
      .await
      .unwrap()
      .into_iter()
      .map(|e| e.relative_path)
      .collect();
    pos_lt(&followed, "ext_link/inner/file.txt", "ext_link/inner");
    pos_lt(&followed, "ext_link/inner", "ext_link");
  }
}

#[tokio::test]
async fn local_fs_virtual_procfs_and_growing_file_reads() {
  use cordis_fs::{FsProvider, OpContext, ReadOptions};
  use std::io::Write;

  let (fs, dir) = (local_fs(), TestDir::new("local-eof-reads"));
  dir.write("empty.bin", []);
  assert!(fs.read_bytes(dir.url("empty.bin")).await.unwrap().is_empty());

  let (initial, appended) = (vec![b'A'; 300 * 1024], vec![b'B'; 100 * 1024]);
  let grow_path = dir.write("growing.bin", &initial);
  let rd = LocalFs::new().read(dir.url("growing.bin"), ReadOptions::default(), &OpContext::unconfined()).await.unwrap();
  {
    let mut f = std::fs::OpenOptions::new().append(true).open(&grow_path).unwrap();
    f.write_all(&appended).unwrap();
    f.flush().unwrap();
  }
  let collected = collect_stream(rd.stream).await.unwrap();
  let mut expected = initial;
  expected.extend_from_slice(&appended);
  assert_eq!(collected, expected);

  dir.write("range.txt", b"0123456789");
  let fref = fs.file(dir.url("range.txt")).unwrap();
  assert!(fref.slice(Some(5), Some(5)).bytes().await.unwrap().is_empty() && fref.slice(Some(8), Some(3)).bytes().await.unwrap().is_empty());
  assert_eq!(fref.slice(Some(2), Some(6)).bytes().await.unwrap(), b"2345");
  assert_eq!(fref.slice(Some(6), Some(999)).bytes().await.unwrap(), b"6789");

  #[cfg(target_os = "linux")]
  {
    let std_comm = std::fs::read("/proc/self/comm").expect("reading /proc/self/comm must succeed on Linux");
    let comm_url = Url::from_file_path("/proc/self/comm").unwrap();
    assert!(fs.read_bytes(&comm_url).await.unwrap() == std_comm && fs.file(&comm_url).unwrap().bytes().await.unwrap() == std_comm && !std_comm.is_empty());
    let n = std_comm.len().min(3) as i64;
    assert_eq!(fs.file(&comm_url).unwrap().slice(Some(0), Some(n)).bytes().await.unwrap(), &std_comm[..n as usize]);
    assert!(fs.file(&comm_url).unwrap().slice(Some(n), Some(n)).bytes().await.unwrap().is_empty());

    let std_status = std::fs::read("/proc/self/status").expect("reading /proc/self/status must succeed on Linux");
    assert!(!std_status.is_empty());
    let su = Url::from_file_path("/proc/self/status").unwrap();
    assert!(fs.read_bytes(&su).await.unwrap().starts_with(b"Name:\t") && fs.file(&su).unwrap().bytes().await.unwrap().starts_with(b"Name:\t"));
  }
}

#[cfg(unix)]
#[test]
fn path_input_rejects_non_utf8_os_paths_without_aliasing() {
  use cordis_fs::resolve_path;
  use std::ffi::OsStr;
  use std::os::unix::ffi::OsStrExt;
  use std::path::PathBuf;

  let base = Url::parse("file:///workspace/").unwrap();
  let fs = Fs::with_base_url(&base).unwrap();
  for p in [PathBuf::from(OsStr::from_bytes(b"file_\x80.txt")), PathBuf::from(OsStr::from_bytes(b"file_\xff.txt"))] {
    assert_err!(resolve_path(p.as_path(), None), InvalidPath);
    assert_err!(resolve_path(p.as_path(), Some(&base)), InvalidPath);
    assert_err!(resolve_path(p.clone(), None), InvalidPath);
    assert_err!(resolve_path(p.clone(), Some(&base)), InvalidPath);
    assert_err!(resolve_path(&p, None), InvalidPath);
    assert_err!(resolve_path(&p, Some(&base)), InvalidPath);
    assert_err!(fs.resolve(p.as_path()), InvalidPath);
    assert_err!(fs.resolve(p.clone()), InvalidPath);
    assert_err!(fs.resolve(&p), InvalidPath);
  }
  let valid = PathBuf::from("dir/valid_file.txt");
  let exp = resolve_path("dir/valid_file.txt", Some(&base)).unwrap();
  assert!(
    resolve_path(valid.as_path(), Some(&base)).unwrap() == exp
      && resolve_path(valid.clone(), Some(&base)).unwrap() == exp
      && resolve_path(&valid, Some(&base)).unwrap() == exp
      && fs.resolve(&valid).unwrap() == exp
  );
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn resolve_and_stat_batch_enforces_policy_on_non_local_file_provider() {
  let fs = Fs::new();
  std::mem::forget(fs.mount("file:", Arc::new(cordis_fs::MemoryFs::new())).expect("mount memory on file:"));
  let (ok_url, escape_url) = (Url::parse("file:///allowed/ok.txt").unwrap(), Url::parse("file:///allowed/dangling_escape").unwrap());
  fs.mkdir_all("file:///allowed/").await.unwrap();
  fs.write_file(&ok_url, "hello").await.unwrap();
  fs.symlink("/outside/nonexistent.txt", &escape_url).await.unwrap();

  let confined = fs.with_intercept(FsIntercept::allow("file:///allowed/", FsPermissionSet::READ)).unwrap();
  assert_err!(confined.resolve_and_stat(&escape_url).await, InterceptDenied);
  let batch = confined.resolve_and_stat_batch(&[ok_url.clone(), escape_url], StatOptions::default()).await.unwrap();
  assert!(batch.len() == 2 && batch[0].as_ref().unwrap().url == ok_url);
  assert_err!(batch[1].as_ref(), InterceptDenied);
}

#[tokio::test]
async fn local_batched_walk_parity_security_submount_and_early_drop() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::{BoxFuture, Capabilities, DirEntryStream, FsProvider, OpContext, RealpathResult, Stats, SupportedOps, WalkEntry};
  use url::Url;

  struct NoFastWalkLocal(LocalFs);
  impl FsProvider for NoFastWalkLocal {
    fn capabilities(&self) -> Capabilities {
      self.0.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.0.supported_ops()
    }
    fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      self.0.readdir(url, ctx)
    }
    fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.0.stat(url, follow, ctx)
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.0.realpath(url, ctx)
    }
  }

  let dir = TestDir::new("local-batched-walk-parity");
  dir.write("tree/a/sub/deep.rs", "fn deep() {}");
  dir.write("tree/a/1.txt", "1");
  dir.write("tree/b.rs", "fn b() {}");
  dir.write("tree/c/2.rs", "fn c() {}");
  dir.mkdir("tree/empty");
  dir.write("tree/skip/hidden.rs", "skip");
  dir.write("outside/secret.txt", "top-secret");
  #[cfg(unix)]
  {
    for (tgt, lnk) in [
      ("tree/a/sub", "tree/link_sub"),
      ("tree/b.rs", "tree/link_file"),
      ("tree/no_such_target", "tree/broken_link"),
      ("tree", "tree/a/cycle_root"),
      ("outside", "tree/escape_dir"),
      ("outside/secret.txt", "tree/escape_file"),
    ] {
      dir.symlink(dir.join(tgt), lnk);
    }
  }

  let (fast_fs, generic_fs) = (local_fs(), Fs::new());
  std::mem::forget(generic_fs.mount("file:", Arc::new(NoFastWalkLocal(LocalFs::new()))).unwrap());
  let tree_url = dir.url("tree/");
  let fast_conf = fast_fs.with_intercept(FsIntercept::allow(tree_url.as_str(), FsPermissionSet::READ)).unwrap();
  let generic_conf = generic_fs.with_intercept(FsIntercept::allow(tree_url.as_str(), FsPermissionSet::READ)).unwrap();

  for opts in [
    WalkOptions::default(),
    WalkOptions { min_depth: 2, max_depth: Some(3), ..Default::default() },
    WalkOptions { max_depth: Some(0), ..Default::default() },
    WalkOptions { max_entries: Some(4), ..Default::default() },
    WalkOptions { include_dirs: false, exclude: vec!["skip/".into()], ..Default::default() },
    WalkOptions { contents_first: true, exclude: vec!["skip/**".into()], ..Default::default() },
    WalkOptions { follow_symlinks: true, contents_first: true, exclude: vec!["skip/".into()], ..Default::default() },
    WalkOptions { follow_symlinks: true, max_depth: Some(2), ..Default::default() },
  ] {
    let a: Vec<WalkEntry> = fast_conf.walk_with(&tree_url, opts.clone()).try_collect().await.unwrap();
    let b: Vec<WalkEntry> = generic_conf.walk_with(&tree_url, opts.clone()).try_collect().await.unwrap();
    assert_eq!(a, b, "parity mismatch for {opts:?}");
    assert!(!a.iter().any(|e| e.relative_path.contains("secret.txt") || e.url.as_str().contains("outside")));
  }

  let dir_glob: Vec<WalkEntry> = fast_conf.glob(&tree_url, ["a/"]).try_collect().await.unwrap();
  assert!(dir_glob.len() == 1 && dir_glob[0].relative_path == "a" && dir_glob[0].entry_type == EntryType::Directory);
  #[cfg(unix)]
  {
    for pat in ["link_sub/", "link_*/"] {
      let g: Vec<WalkEntry> = fast_conf.glob_with(&tree_url, [pat], WalkOptions { follow_symlinks: true, ..Default::default() }).try_collect().await.unwrap();
      assert!(g.len() == 1 && g[0].relative_path == "link_sub" && g[0].entry_type == EntryType::Directory);
    }
  }

  #[cfg(feature = "memory")]
  {
    dir.mkdir("tree/virtual");
    let v_url = dir.url("tree/virtual/");
    let _sub = fast_fs.mount(v_url.as_str(), Arc::new(cordis_fs::MemoryFs::new())).unwrap();
    fast_fs.mkdir_all(&v_url).await.unwrap();
    fast_fs.write_file(dir.url("tree/virtual/in_mem.txt"), "hello-mem").await.unwrap();
    let walked: Vec<String> = fast_fs.walk(&tree_url).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert!(walked.iter().any(|p| p == "virtual/in_mem.txt"));
  }

  let big = TestDir::new("local-batched-walk-early-drop");
  for i in 0..600 {
    big.write(&format!("f_{i:04}.txt"), "x");
  }
  let mut stream = fast_fs.walk(big.url("")).take(1);
  assert!(stream.try_next().await.unwrap().is_some());
  drop(stream);
}

#[tokio::test]
async fn local_set_times_directories_and_windows_flag_helper() {
  assert_eq!(SafeOpenOptions::default().windows_open_flags(false), (None, 0));
  assert_eq!(SafeOpenOptions::default().windows_open_flags(true), (None, 0x0020_0000));
  assert_eq!(SafeOpenOptions::for_set_times().windows_open_flags(false), (Some(0x0100), 0x0200_0000));
  assert_eq!(SafeOpenOptions::for_set_times().windows_open_flags(true), (Some(0x0100), 0x0220_0000));

  let (dir, fs) = (TestDir::new("local-set-times-dir"), local_fs());
  dir.mkdir("sub");
  dir.write("file.txt", "data");
  let t1 = FileTimes { accessed_ms: Some(1_700_001_000_000), modified_ms: Some(1_700_002_000_000) };
  fs.set_times(dir.url("sub"), t1).await.unwrap();
  assert_eq!(fs.stat(dir.url("sub")).await.unwrap().mtime_ms, 1_700_002_000_000);
  let t2 = FileTimes { accessed_ms: Some(1_700_003_000_000), modified_ms: Some(1_700_004_000_000) };
  fs.set_times(dir.url("sub/"), t2).await.unwrap();
  assert_eq!(fs.stat(dir.url("sub/")).await.unwrap().mtime_ms, 1_700_004_000_000);
  assert_err!(fs.set_times(dir.url("file.txt/"), t1).await, NotADirectory);
}

#[tokio::test]
async fn local_copy_options_exclude_and_deref_symlinks() {
  let (dir, fs) = (TestDir::new("local-copy-exclude"), local_fs());
  dir.write("src/keep.rs", "fn main() {}");
  dir.write("src/skip.log", "noisy");
  dir.write("src/node_modules/a/index.js", "js");
  dir.write("src/real/inside.txt", "ok");
  #[cfg(unix)]
  dir.symlink(dir.join("src/real"), "src/linked_dir");

  let bad = "{".repeat(20) + "x" + &"}".repeat(20);
  assert_err!(fs.copy_with(dir.url("src"), dir.url("dst_bad"), CopyOptions { recursive: true, exclude: vec![bad], ..Default::default() }).await, InvalidPath);
  assert!(!dir.join("dst_bad").exists());

  fs.copy_with(dir.url("src"), dir.url("dst"), CopyOptions { recursive: true, dereference: true, exclude: vec!["*.log".into(), "node_modules/".into(), "linked_dir/".into()], ..Default::default() })
    .await
    .unwrap();
  assert!(
    dir.join("dst/keep.rs").exists()
      && dir.join("dst/real/inside.txt").exists()
      && !dir.join("dst/skip.log").exists()
      && !dir.join("dst/node_modules").exists()
      && !dir.join("dst/linked_dir").exists()
  );
}

#[tokio::test]
async fn local_copy_filter_single_recursive_pruning_exclude_and_deref() {
  use std::collections::HashSet;
  use std::sync::Mutex;

  let (dir, fs) = (TestDir::new("local-copy-filter"), local_fs());
  dir.write("src/keep/a.rs", "fn a() {}");
  dir.write("src/keep/skip.txt", "skip");
  dir.write("src/keep/debug.log", "log");
  dir.write("src/pruned/deep/secret.rs", "secret");
  dir.write("src/excluded_dir/ignored.rs", "ignored");
  dir.write("src/real_file.txt", "real-file");
  dir.write("src/real_dir/inside.rs", "inside");
  #[cfg(unix)]
  {
    dir.symlink(dir.join("src/real_file.txt"), "src/link_file.txt");
    dir.symlink(dir.join("src/real_dir"), "src/link_dir");
    dir.symlink(dir.join("src/real_dir"), "src/excluded_link_dir");
  }

  // Single-entry rejection & acceptance
  let single_seen = Arc::new(Mutex::new(Vec::new()));
  let single_seen_cb = Arc::clone(&single_seen);
  let rej_opts = CopyOptions::default().filter(move |e| {
    single_seen_cb.lock().unwrap().push((e.relative_path.to_owned(), e.entry_type, e.depth));
    false
  });
  assert_eq!(fs.copy_with(dir.url("src/keep/a.rs"), dir.url("single_rej.rs"), rej_opts).await.unwrap(), 0);
  assert!(!dir.join("single_rej.rs").exists());
  assert_eq!(*single_seen.lock().unwrap(), vec![(String::new(), EntryType::File, 0)]);

  let ok_opts = CopyOptions::default().filter(|e| e.relative_path.is_empty() && e.depth == 0 && e.entry_type == EntryType::File);
  assert_eq!(fs.copy_with(dir.url("src/keep/a.rs"), dir.url("single_ok.rs"), ok_opts).await.unwrap(), 9);
  assert_eq!(fs.read_text(dir.url("single_ok.rs")).await.unwrap(), "fn a() {}");

  // Root rejection
  let root_seen = Arc::new(Mutex::new(Vec::new()));
  let root_seen_cb = Arc::clone(&root_seen);
  let root_opts = CopyOptions { recursive: true, ..Default::default() }.filter(move |e| {
    root_seen_cb.lock().unwrap().push((e.relative_path.to_owned(), e.entry_type, e.depth));
    e.depth > 0
  });
  assert_eq!(fs.copy_with(dir.url("src"), dir.url("dst_root_rej"), root_opts).await.unwrap(), 0);
  assert!(!dir.join("dst_root_rej").exists());
  assert_eq!(*root_seen.lock().unwrap(), vec![(String::new(), EntryType::Directory, 0)]);

  // Recursive allowlist, pruning, and exclude precedence
  let rec_seen = Arc::new(Mutex::new(Vec::new()));
  let rec_seen_cb = Arc::clone(&rec_seen);
  let rec_opts = CopyOptions { recursive: true, exclude: vec!["**/*.log".into(), "excluded_dir/".into()], ..Default::default() }.filter(move |e| {
    rec_seen_cb.lock().unwrap().push((e.relative_path.to_owned(), e.entry_type, e.depth));
    if e.relative_path == "pruned" {
      return false;
    }
    e.entry_type == EntryType::Directory || (e.entry_type == EntryType::File && e.relative_path.ends_with(".rs"))
  });
  assert_eq!(fs.copy_with(dir.url("src"), dir.url("dst_rec"), rec_opts).await.unwrap(), 15);
  assert!(
    dir.join("dst_rec/keep/a.rs").exists()
      && dir.join("dst_rec/real_dir/inside.rs").exists()
      && !dir.join("dst_rec/keep/skip.txt").exists()
      && !dir.join("dst_rec/keep/debug.log").exists()
      && !dir.join("dst_rec/pruned").exists()
      && !dir.join("dst_rec/excluded_dir").exists()
  );
  {
    let rec_log = rec_seen.lock().unwrap();
    assert!(rec_log.iter().any(|(r, et, d)| r == "pruned" && *et == EntryType::Directory && *d == 1));
    assert!(!rec_log.iter().any(|(r, _, _)| r.starts_with("pruned/")));
    assert!(!rec_log.iter().any(|(r, _, _)| r == "keep/debug.log" || r == "excluded_dir" || r.starts_with("excluded_dir/")));
  }

  #[cfg(unix)]
  {
    let deref_seen = Arc::new(Mutex::new(Vec::new()));
    let deref_seen_cb = Arc::clone(&deref_seen);
    let deref_opts = CopyOptions { recursive: true, dereference: true, exclude: vec!["**/*.log".into(), "excluded_dir/".into(), "excluded_link_dir/".into()], ..Default::default() }.filter(move |e| {
      deref_seen_cb.lock().unwrap().push((e.relative_path.to_owned(), e.entry_type, e.depth));
      e.relative_path != "pruned"
    });
    fs.copy_with(dir.url("src"), dir.url("dst_deref"), deref_opts).await.unwrap();
    assert!(
      dir.join("dst_deref/link_file.txt").exists() && dir.join("dst_deref/link_dir/inside.rs").exists() && !dir.join("dst_deref/excluded_link_dir").exists() && !dir.join("dst_deref/pruned").exists()
    );
    assert_eq!(fs.lstat(dir.url("dst_deref/link_file.txt")).await.unwrap().entry_type, EntryType::File);
    assert_eq!(fs.lstat(dir.url("dst_deref/link_dir")).await.unwrap().entry_type, EntryType::Directory);
    let deref_log = deref_seen.lock().unwrap();
    assert!(deref_log.iter().any(|(r, et, d)| r == "link_file.txt" && *et == EntryType::File && *d == 1));
    assert!(deref_log.iter().any(|(r, et, d)| r == "link_dir" && *et == EntryType::Directory && *d == 1));
    assert!(!deref_log.iter().any(|(r, _, _)| r == "excluded_link_dir" || r.starts_with("excluded_link_dir/")));
    assert!(!deref_log.iter().any(|(r, _, _)| r.starts_with("pruned/")));
    let unique: HashSet<&str> = deref_log.iter().map(|(r, _, _)| r.as_str()).collect();
    assert_eq!(unique.len(), deref_log.len(), "each entry should be evaluated at most once: {deref_log:?}");
  }
}

#[tokio::test]
async fn local_resolve_and_open_batch_inline_stream_head_and_confinement() {
  let _hub_guard = watch_hub_lock().read().await;
  let (dir, fs) = (TestDir::new("local-resolve-open-batch"), local_fs());
  dir.write("root/small.txt", "hello-small");
  dir.write("root/empty.txt", "");
  let big_payload = vec![b'X'; 8192];
  dir.write("root/big.bin", &big_payload);
  dir.mkdir("root/subdir");
  dir.write("outside/secret.txt", "secret");
  #[cfg(unix)]
  dir.symlink(dir.join("outside/secret.txt"), "root/escape.txt");

  let confined = fs.with_intercept(FsIntercept::allow(dir.url("root/").as_str(), FsPermissionSet::READ)).unwrap();
  let urls = [dir.url("root/missing.txt"), dir.url("root/small.txt"), dir.url("root/empty.txt"), dir.url("root/big.bin"), dir.url("root/subdir")];

  let res = confined.resolve_and_open_batch(&urls, StatOptions::default(), 1024).await.unwrap();
  assert_eq!(res.len(), 5);
  assert_eq!(res[0].as_ref().err().map(|e| e.code), Some(FsErrorCode::NotFound));
  assert!(matches!(&res[1].as_ref().unwrap().body, OpenedBody::Inline(b) if b == b"hello-small") && res[1].as_ref().unwrap().stats.size == 11);
  assert!(matches!(&res[2].as_ref().unwrap().body, OpenedBody::Inline(b) if b.is_empty()));
  assert!(matches!(&res[4].as_ref().unwrap().body, OpenedBody::None) && res[4].as_ref().unwrap().stats.entry_type == EntryType::Directory);
  let big = res.into_iter().nth(3).unwrap().unwrap();
  assert_eq!(big.stats.size, 8192);
  match big.body {
    OpenedBody::Stream(s) => assert_eq!(collect_stream(s).await.unwrap(), big_payload),
    _ => panic!("expected streaming body"),
  }

  let head = confined.resolve_and_open_batch(&urls[1..4], StatOptions::default(), 0).await.unwrap();
  assert!(head.iter().all(|r| matches!(r.as_ref().unwrap().body, OpenedBody::None)));

  #[cfg(unix)]
  {
    let esc = confined.resolve_and_open_batch(&[dir.url("root/escape.txt")], StatOptions::default(), 1024).await.unwrap();
    let err = esc[0].as_ref().err().unwrap();
    assert!(err.code == FsErrorCode::InterceptDenied && !err.message.contains("outside/secret.txt"));
  }
}

#[tokio::test]
async fn local_file_handle_conformance_and_confinement_security() {
  let _hub_guard = watch_hub_lock().read().await;
  let (root, outside) = (TestDir::new("fh-root"), TestDir::new("fh-outside"));
  let secret = outside.write("secret.txt", "top-secret");
  #[cfg(unix)]
  {
    root.symlink(&secret, "escape_read.txt");
    root.symlink(outside.path(), "escape_dir");
  }
  #[cfg(not(unix))]
  let _ = secret;

  let root_url = root.url("");
  let fs = confined_local_fs(&root_url, FsPermissionSet::ALL);
  crate::common::assert_file_handle_conformance(&fs, &root_url).await;
  crate::common::assert_direct_provider_handle_invariants(&LocalFs::new(), &root_url, &OpContext::confined(root.path())).await;
  assert_err!(fs.open(outside.url("secret.txt"), OpenOptions::new().read(true)).await, InterceptDenied);

  #[cfg(unix)]
  {
    let outside_str = outside.path().to_string_lossy().to_string();
    for (url, opts) in [
      (root.url("escape_read.txt"), OpenOptions::new().read(true)),
      (root.url("escape_read.txt"), OpenOptions::new().write(true)),
      (root.url("escape_dir/new.txt"), OpenOptions::new().write(true).create(true)),
      (root.url("escape_dir/excl.txt"), OpenOptions::new().write(true).create_new(true)),
    ] {
      let err = fs.open(url, opts).await.unwrap_err();
      assert!(err.code == FsErrorCode::InterceptDenied && !err.message.contains(&outside_str));
    }
    let h = fs.open(root.url("private.bin"), OpenOptions::new().read(true).write(true).create_new(true).mode(0o600)).await.unwrap();
    assert_eq!(h.stat().await.unwrap().mode.map(|m| m & 0o777), Some(0o600));
    h.close().await.unwrap();
  }
}

#[tokio::test]
async fn local_file_handle_read_at_virtual_procfs_and_growing_file() {
  let (dir, fs) = (TestDir::new("fh-virtual-growing"), local_fs());
  let growing_url = dir.url("growing.bin");
  dir.write("growing.bin", [b'A'; 16]);
  let reader = fs.open(&growing_url, OpenOptions::new().read(true)).await.unwrap();
  let extra = vec![b'B'; 8192];
  fs.write_file_with(&growing_url, extra.clone(), WriteOptions { append: true, ..Default::default() }).await.unwrap();
  let full = reader.read_at(0, 16384).await.unwrap();
  assert!(full.len() == 16 + 8192 && full[..16] == [b'A'; 16] && &full[16..] == extra.as_slice());
  reader.close().await.unwrap();

  #[cfg(target_os = "linux")]
  {
    let ph = fs.open(Url::from_file_path("/proc/self/status").unwrap(), OpenOptions::new().read(true)).await.unwrap();
    assert_eq!(ph.stat().await.unwrap().size, 0);
    let data = ph.read_at(0, 65536).await.unwrap();
    assert!(!data.is_empty() && String::from_utf8_lossy(&data).contains("Pid:"));
    assert!(!ph.read_at(4, 65536).await.unwrap().is_empty());
    ph.close().await.unwrap();
  }
}

#[tokio::test]
async fn local_walk_sort_inline_stat_and_same_file_system() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("walk-parity-opts");
  dir.write("z.txt", "zzz");
  dir.write("a.txt", "a");
  dir.write("sub/b.txt", "bb");
  #[cfg(unix)]
  dir.symlink(dir.join("a.txt"), "link_a");

  let root_url = dir.url("");
  let fs = confined_local_fs(&root_url, FsPermissionSet::READ);
  let sorted: Vec<_> = fs.walk_with(&root_url, WalkOptions { sort: true, stat: true, follow_symlinks: true, ..Default::default() }).map(Result::unwrap).collect().await;
  for e in &sorted {
    let st = e.stat.as_ref().expect("inline stat");
    assert_eq!(st.entry_type, e.entry_type);
    if e.relative_path == "z.txt" {
      assert_eq!(st.size, 3);
    }
    if e.relative_path == "sub/b.txt" {
      assert_eq!(st.size, 2);
    }
  }
  let unsorted: Vec<_> = fs.walk_with(&root_url, WalkOptions { sort: false, stat: false, follow_symlinks: true, ..Default::default() }).map(Result::unwrap).collect().await;
  assert!(unsorted.iter().all(|e| e.stat.is_none()));
  let (mut s_rels, mut u_rels): (Vec<_>, Vec<_>) = (sorted.iter().map(|e| e.relative_path.clone()).collect(), unsorted.iter().map(|e| e.relative_path.clone()).collect());
  s_rels.sort();
  u_rels.sort();
  assert_eq!(s_rels, u_rels);

  #[cfg(target_os = "linux")]
  {
    use std::os::unix::fs::MetadataExt as _;
    let temp_dev = std::fs::metadata(dir.path()).unwrap().dev();
    let proc_meta = std::fs::metadata("/proc").expect("stat /proc must succeed on Linux");
    assert_ne!(proc_meta.dev(), temp_dev, "/proc must reside on a distinct device from temp dir");
    dir.symlink("/proc", "proc_mount");
    let unconf = local_fs();
    let pruned: Vec<_> = unconf.walk_with(&root_url, WalkOptions { follow_symlinks: true, same_file_system: true, max_depth: Some(2), ..Default::default() }).map(Result::unwrap).collect().await;
    assert!(pruned.iter().all(|e| !e.relative_path.starts_with("proc_mount/")));
    let crossed: Vec<_> =
      unconf.walk_with(&root_url, WalkOptions { follow_symlinks: true, same_file_system: false, max_depth: Some(2), max_entries: Some(64), ..Default::default() }).map(Result::unwrap).collect().await;
    assert!(crossed.iter().any(|e| e.relative_path.starts_with("proc_mount/")));
  }
}

#[cfg(unix)]
#[tokio::test]
async fn confined_single_file_resolve_and_open_propagates_permission_denied() {
  let dir = TestDir::new("single-file-open-eacces");
  assert_single_file_unreadable_and_fifo(&dir, &local_fs(), "unreadable.txt", "pipe.fifo", false).await;
}

#[tokio::test]
async fn local_open_if_match_with_create_on_missing_file_does_not_leak_empty_file() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("open-if-match-no-leak");
  let (unconf, conf) = (local_fs(), confined_local_fs(&dir.url(""), FsPermissionSet::ALL));
  for (label, fs) in [("unconfined", &unconf), ("confined", &conf)] {
    for (idx, opts) in [
      OpenOptions::new().write(true).create(true).if_match("stale-ver"),
      OpenOptions::new().read(true).write(true).create(true).truncate(true).if_match("stale-ver"),
      OpenOptions::new().append(true).create(true).if_match("stale-ver"),
    ]
    .into_iter()
    .enumerate()
    {
      let rel = format!("{label}_missing_{idx}.txt");
      assert_err!(fs.open(dir.url(&rel), opts).await, VersionMismatch, "{label}[{idx}]");
      assert!(!dir.join(&rel).exists());
    }
    let rel = format!("{label}_existing.txt");
    dir.write(&rel, "hello");
    let url = dir.url(&rel);
    let ver = fs.stat(&url).await.unwrap().version.unwrap();
    let h = fs.open(&url, OpenOptions::new().read(true).write(true).create(true).if_match(ver)).await.unwrap();
    assert_eq!(h.read_at(0, 16).await.unwrap(), b"hello");
    h.close().await.unwrap();
  }
}

#[tokio::test]
async fn confined_root_cache_invalidation_and_concurrent_multi_root_hits() {
  let _hub_guard = watch_hub_lock().read().await;
  let (base, outside) = (TestDir::new("conf-cache-inval"), TestDir::new("conf-cache-out"));
  outside.write("data.txt", "outside-secret");
  base.write("parent/root/data.txt", "v1");

  let local = Arc::new(LocalFs::new());
  let shared = Fs::new();
  let _guard = shared.mount("file:", local).unwrap();
  let cfs = shared.with_intercept(FsIntercept::allow(base.url("parent/root/").as_str(), FsPermissionSet::ALL)).unwrap();
  assert!(cfs.read_text(base.url("parent/root/data.txt")).await.unwrap() == "v1" && cfs.stat(base.url("parent/root/data.txt")).await.unwrap().size == 2);

  base.write("parent/staging/data.txt", "v2-swapped");
  std::fs::rename(base.join("parent/root"), base.join("parent/root_old")).unwrap();
  std::fs::rename(base.join("parent/staging"), base.join("parent/root")).unwrap();
  wait_until("swapped root -> v2-swapped", || async { cfs.read_text(base.url("parent/root/data.txt")).await.ok().as_deref() == Some("v2-swapped") }).await;

  std::fs::remove_dir_all(base.join("parent/root")).unwrap();
  wait_until("removed root -> NotFound", || async { cfs.stat(base.url("parent/root/data.txt")).await.is_err_and(|e| e.code == FsErrorCode::NotFound) }).await;

  #[cfg(unix)]
  {
    base.write("parent/root/data.txt", "v3");
    wait_until("recreated root -> v3", || async { cfs.read_text(base.url("parent/root/data.txt")).await.ok().as_deref() == Some("v3") }).await;
    std::fs::remove_dir_all(base.join("parent/root")).unwrap();
    base.symlink(outside.path(), "parent/root");
    wait_until("root symlink -> InterceptDenied", || async { cfs.read_text(base.url("parent/root/data.txt")).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
    assert_err!(cfs.stat(base.url("parent/root/data.txt")).await, InterceptDenied);

    std::fs::remove_file(base.join("parent/root")).unwrap();
    base.write("parent/root/data.txt", "v4");
    wait_until("recreated root -> v4", || async { cfs.read_text(base.url("parent/root/data.txt")).await.ok().as_deref() == Some("v4") }).await;
    std::fs::rename(base.join("parent"), base.join("parent_moved")).unwrap();
    base.symlink(base.join("parent_moved"), "parent");
    wait_until("parent symlink -> InterceptDenied", || async { cfs.read_text(base.url("parent/root/data.txt")).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
    assert_err!(cfs.stat(base.url("parent/root/data.txt")).await, InterceptDenied);
  }

  let root_handles: Vec<_> = (0..8usize)
    .map(|i| {
      base.write(&format!("multi_{i}/file.txt"), format!("root-{i}"));
      (Arc::new(shared.with_intercept(FsIntercept::allow(base.url(&format!("multi_{i}/")).as_str(), FsPermissionSet::READ)).unwrap()), base.url(&format!("multi_{i}/file.txt")), format!("root-{i}"))
    })
    .collect();
  let tasks: Vec<_> = (0..12usize)
    .map(|t| {
      let (rfs, url, exp) = root_handles[t % root_handles.len()].clone();
      tokio::spawn(async move {
        for _ in 0..100 {
          assert!(rfs.stat(&url).await.unwrap().size == exp.len() as u64 && rfs.read_text(&url).await.unwrap() == exp);
        }
      })
    })
    .collect();
  for task in tasks {
    task.await.unwrap();
  }
}

#[tokio::test]
async fn confined_single_file_resolve_and_open_batch_errors_and_bodies() {
  let _hub_guard = watch_hub_lock().read().await;
  let (dir, fs) = (TestDir::new("single-file-open"), local_fs());
  let payload = vec![b'A'; 128];
  dir.write("readable.bin", &payload);
  let readable_url = dir.url("readable.bin");
  let readable_fs = fs.with_intercept(FsIntercept::allow(readable_url.as_str(), FsPermissionSet::READ)).unwrap();

  let inline_res = readable_fs.resolve_and_open_batch(std::slice::from_ref(&readable_url), StatOptions::default(), 256).await.unwrap();
  assert!(matches!(&inline_res[0].as_ref().unwrap().body, OpenedBody::Inline(b) if b == &payload));

  let stream_res = readable_fs.resolve_and_open_batch(std::slice::from_ref(&readable_url), StatOptions::default(), 32).await.unwrap();
  match stream_res.into_iter().next().unwrap().unwrap().body {
    OpenedBody::Stream(s) => assert_eq!(collect_stream(s).await.unwrap(), payload),
    _ => panic!("expected streamed body"),
  }

  let head_res = readable_fs.resolve_and_open_batch(std::slice::from_ref(&readable_url), StatOptions::default(), 0).await.unwrap();
  assert!(matches!(head_res[0].as_ref().unwrap().body, OpenedBody::None));

  #[cfg(unix)]
  assert_single_file_unreadable_and_fifo(&dir, &fs, "unreadable.txt", "entry.fifo", true).await;
}

#[test]
fn local_file_handle_locking_avoids_blocking_pool_exhaustion_and_handles_cancel_close() {
  let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().expect("build constrained tokio runtime");
  rt.block_on(async {
    let dir = TestDir::new("lock-pool");
    let fs = local_fs();
    let lock_url = dir.url("contended.lock");
    let opts = OpenOptions::new().read(true).write(true).create(true);

    let holder = fs.open(&lock_url, opts.clone()).await.unwrap();
    holder.lock().await.unwrap();

    // Park 16 concurrent waiters on a runtime with max_blocking_threads(1).
    let mut started_rxs = Vec::with_capacity(16);
    let mut waiters = Vec::with_capacity(16);
    for i in 0..16usize {
      let h = fs.open(&lock_url, opts.clone()).await.unwrap();
      let (stx, srx) = oneshot::channel();
      started_rxs.push(srx);
      waiters.push(tokio::spawn(async move {
        let _ = stx.send(());
        if i % 2 == 0 {
          h.lock().await.unwrap();
        } else {
          h.lock_shared().await.unwrap();
        }
        h.unlock().await.unwrap();
        h.close().await.unwrap();
      }));
    }
    for rx in started_rxs {
      rx.await.unwrap();
    }
    tokio::task::yield_now().await;

    // The single spawn_blocking thread must still be completely free for normal FS I/O.
    let st = tokio::time::timeout(Duration::from_secs(2), fs.stat(&lock_url)).await.expect("spawn_blocking pool exhausted by lock waiters").unwrap();
    assert_eq!(st.entry_type, EntryType::File);

    // Cancelling a parked lock waiter must not leak threads or block subsequent close().
    let cancel_h = fs.open(&lock_url, opts.clone()).await.unwrap();
    let (ctx, crx) = oneshot::channel();
    let cancel_h_task = cancel_h.clone();
    let cancel_task = tokio::spawn(async move {
      let _ = ctx.send(());
      let _ = cancel_h_task.lock().await;
    });
    crx.await.unwrap();
    tokio::task::yield_now().await;
    cancel_task.abort();
    let _ = cancel_task.await;
    cancel_h.close().await.unwrap();

    // Closing a handle with an active lock waiter must wake it immediately with InvalidPath.
    let close_h = fs.open(&lock_url, opts).await.unwrap();
    let (wtx, wrx) = oneshot::channel();
    let close_h_wait = close_h.clone();
    let close_waiter = tokio::spawn(async move {
      let _ = wtx.send(());
      close_h_wait.lock().await
    });
    wrx.await.unwrap();
    tokio::task::yield_now().await;
    close_h.close().await.unwrap();
    let close_res = tokio::time::timeout(Duration::from_secs(2), close_waiter).await.expect("close did not wake parked lock waiter").unwrap();
    assert_err!(close_res, InvalidPath);

    // Unlocking the holder must succeed without deadlocking and let all 16 waiters finish.
    holder.unlock().await.unwrap();
    holder.close().await.unwrap();
    for w in waiters {
      tokio::time::timeout(Duration::from_secs(5), w).await.expect("lock waiter timed out after unlock").unwrap();
    }
  });
}

#[cfg(unix)]
#[tokio::test]
async fn confined_local_fs_atomic_writes_and_mkdir_block_leaf_dangling_and_dir_symlinks() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("cap-conf-root");
  let outside = TestDir::new("cap-conf-outside");
  let secret = outside.write("secret.txt", "untouched");
  root.write("inside.txt", "original");
  root.mkdir("real_sub");
  root.symlink("inside.txt", "leaf_internal.txt");
  root.symlink(&secret, "leaf_escape.txt");
  root.symlink("dangling_target.txt", "leaf_dangling.txt");
  root.symlink(outside.path(), "dir_escape");
  root.symlink("real_sub", "dir_internal");

  // 1. Direct root-confined LocalFs with NO FsIntercept policy still enforces CapDir confinement.
  let direct_fs = Fs::new();
  let _direct_mount = direct_fs.mount("file:", Arc::new(LocalFs::confined(root.path()))).unwrap();
  // 2. Policy-confined LocalFs enforces the same symlink confinement rules.
  let policy_fs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);

  for (label, fs) in [("direct-confined", &direct_fs), ("policy-confined", &policy_fs)] {
    for atomic in [WriteOptions { atomic: true, ..Default::default() }, WriteOptions { atomic: true, exclusive: true, ..Default::default() }] {
      for bad in ["leaf_internal.txt", "leaf_escape.txt", "leaf_dangling.txt", "dir_escape/pwn.txt", "dir_internal/pwn.txt"] {
        let err = fs.write_file_with(root.url(bad), "ESCAPED", atomic.clone()).await.unwrap_err();
        assert_eq!(err.code, FsErrorCode::InterceptDenied, "{label} atomic write {bad}: {err:?}");
      }
      let stream_err = fs.write_file_with(root.url("leaf_escape.txt"), cordis_fs::bytes_stream(b"ESCAPED".to_vec()), atomic).await.unwrap_err();
      assert_eq!(stream_err.code, FsErrorCode::InterceptDenied, "{label} streaming atomic write: {stream_err:?}");
    }
    for bad_dir in ["dir_escape/a", "dir_escape/a/b", "dir_internal/a", "dir_internal/a/b", "dir_escape", "dir_internal", "leaf_dangling.txt"] {
      assert_eq!(fs.mkdir(root.url(bad_dir)).await.unwrap_err().code, FsErrorCode::InterceptDenied, "{label} mkdir {bad_dir}");
      assert_eq!(fs.mkdir_all(root.url(bad_dir)).await.unwrap_err().code, FsErrorCode::InterceptDenied, "{label} mkdir_all {bad_dir}");
    }
  }
  // Direct confined LocalFs also blocks absolute paths outside its root without any FsIntercept.
  assert_err!(direct_fs.write_file_with(outside.url("direct_pwn.txt"), "ESCAPED", WriteOptions { atomic: true, ..Default::default() }).await, InterceptDenied);
  assert_err!(direct_fs.mkdir_all(outside.url("direct_dir/sub")).await, InterceptDenied);

  // Legitimate nested mkdir and atomic writes inside the confined root succeed.
  direct_fs.mkdir_all(root.url("ok/nested")).await.unwrap();
  direct_fs.write_file_with(root.url("ok/nested/file.txt"), "safe", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(direct_fs.read_text(root.url("ok/nested/file.txt")).await.unwrap(), "safe");

  // Verify zero host or internal symlink targets were mutated.
  assert_eq!(std::fs::read_to_string(&secret).unwrap(), "untouched");
  assert_eq!(std::fs::read_to_string(root.join("inside.txt")).unwrap(), "original");
  assert!(!root.join("dangling_target.txt").exists() && !outside.join("pwn.txt").exists() && !outside.join("a").exists() && !outside.join("direct_pwn.txt").exists());
}

#[test]
fn shared_atomic_nofollow_and_canonicalize_best_effort() {
  let root = TestDir::new("shared-atomic-canon");
  let nested = root.join("sub/secret.key");
  cordis_fs::write_file_atomic_nofollow(&nested, b"v1", 0o600, "secret key", false).unwrap();
  assert_eq!(std::fs::read(&nested).unwrap(), b"v1");
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777, 0o600);
  }
  let err = cordis_fs::write_file_atomic_nofollow(&nested, b"v2", 0o600, "secret key", false).unwrap_err();
  assert!(err.contains("refusing to overwrite existing secret key"), "unexpected error: {err}");
  assert_eq!(std::fs::read(&nested).unwrap(), b"v1");
  cordis_fs::write_file_atomic_nofollow(&nested, b"v2", 0o640, "secret key", true).unwrap();
  assert_eq!(std::fs::read(&nested).unwrap(), b"v2");
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777, 0o640);
    let sym = root.join("sub/link.key");
    std::os::unix::fs::symlink(&nested, &sym).unwrap();
    let sym_err = cordis_fs::write_file_atomic_nofollow(&sym, b"pwn", 0o600, "secret key", true).unwrap_err();
    assert!(sym_err.contains("refusing to overwrite symlink secret key"), "unexpected error: {sym_err}");
    assert_eq!(std::fs::read(&nested).unwrap(), b"v2");
    assert!(canonicalize_best_effort(&root.join("sub/./missing/tail.wasm")).unwrap().ends_with("sub/missing/tail.wasm"));
    let broken_link = root.join("sub/broken_link");
    std::os::unix::fs::symlink(root.join("sub/nonexistent"), &broken_link).unwrap();
    assert!(canonicalize_best_effort(&broken_link).is_none());
  }
  let dir_err = cordis_fs::write_file_atomic_nofollow(&root.join("sub"), b"x", 0o600, "secret key", true).unwrap_err();
  assert!(dir_err.contains("refusing to overwrite directory secret key"), "unexpected error: {dir_err}");
}

#[test]
fn leaf_nofollow_helpers_reject_parent_traversal_upfront() {
  let root = TestDir::new("leaf-nofollow-parent-dir");
  let existing = root.join("existing");
  std::fs::create_dir_all(existing.join("sub")).unwrap();
  root.write("existing/sub/ok.txt", "ok");
  root.write("sibling.txt", "sibling");

  let assert_parent_err = |res: std::io::Result<()>, label: &str| {
    let err = res.expect_err(label);
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{label}: {err}");
    assert!(err.to_string().contains("parent traversal ('..') disallowed"), "{label}: {err}");
  };

  // Trailing `..`, existing-prefix `..`, and interior `..` must all be rejected upfront.
  for bad_dir in [Path::new("..").to_path_buf(), existing.join(".."), existing.join("sub/.."), existing.join("../escaped_dir"), existing.join("sub/../escaped_dir"), existing.join("sub/../sub")] {
    assert_parent_err(create_dir_all_leaf_nofollow(&bad_dir, None).map(|_| ()), &format!("create_dir_all_leaf_nofollow {}", bad_dir.display()));
    assert_parent_err(open_dir_leaf_nofollow(&bad_dir).map(|_| ()), &format!("open_dir_leaf_nofollow {}", bad_dir.display()));
  }

  for bad_file in [Path::new("..").to_path_buf(), existing.join(".."), existing.join("../sibling.txt"), existing.join("sub/../sub/ok.txt"), existing.join("../escaped.txt")] {
    assert_parent_err(open_file_leaf_nofollow(&bad_file, SafeOpenOptions::read_only()).map(|_| ()), &format!("open_file_leaf_nofollow {}", bad_file.display()));
  }

  for bad_atomic in [existing.join("../escaped.txt"), existing.join("sub/../escaped.txt"), existing.join("sub/../new_dir/escaped.txt")] {
    let err = cordis_fs::write_file_atomic_nofollow(&bad_atomic, b"nope", 0o600, "secret", true).unwrap_err();
    assert!(err.contains("parent traversal ('..') disallowed"), "write_file_atomic_nofollow {}: {err}", bad_atomic.display());
  }
  assert!(!root.join("escaped_dir").exists() && !root.join("escaped.txt").exists() && !existing.join("escaped_dir").exists() && !existing.join("escaped.txt").exists());

  // Valid `.` and `/` paths without `..` must continue to work.
  assert!(create_dir_all_leaf_nofollow(Path::new("."), None).is_ok());
  assert!(open_dir_leaf_nofollow(Path::new(".")).is_ok());
  #[cfg(unix)]
  {
    assert!(create_dir_all_leaf_nofollow(Path::new("/"), None).is_ok());
    assert!(open_dir_leaf_nofollow(Path::new("/")).is_ok());

    // Symlink-prefix `..` must be rejected while valid paths under symlinked ancestors succeed.
    let target = root.join("link_target");
    std::fs::create_dir_all(&target).unwrap();
    root.write("link_target/file.txt", "from-target");
    root.symlink(&target, "dir_link");
    let link = root.join("dir_link");

    for bad_link_dir in [link.join(".."), link.join("../escaped_via_link"), link.join("new/../escaped_via_link")] {
      assert_parent_err(create_dir_all_leaf_nofollow(&bad_link_dir, None).map(|_| ()), &format!("create_dir_all_leaf_nofollow {}", bad_link_dir.display()));
      assert_parent_err(open_dir_leaf_nofollow(&bad_link_dir).map(|_| ()), &format!("open_dir_leaf_nofollow {}", bad_link_dir.display()));
    }
    for bad_link_file in [link.join("../sibling.txt"), link.join("sub/../file.txt")] {
      assert_parent_err(open_file_leaf_nofollow(&bad_link_file, SafeOpenOptions::read_only()).map(|_| ()), &format!("open_file_leaf_nofollow {}", bad_link_file.display()));
    }
    for bad_link_atomic in [link.join("../escaped_via_link.txt"), link.join("sub/../escaped_via_link.txt")] {
      let err = cordis_fs::write_file_atomic_nofollow(&bad_link_atomic, b"nope", 0o600, "secret", true).unwrap_err();
      assert!(err.contains("parent traversal ('..') disallowed"), "write_file_atomic_nofollow {}: {err}", bad_link_atomic.display());
    }
    assert!(!root.join("escaped_via_link").exists() && !root.join("escaped_via_link.txt").exists());

    // Valid nested creation, directory open, file open, and atomic write under a symlinked ancestor directory.
    let deep = link.join("new-sub/deep");
    assert!(create_dir_all_leaf_nofollow(&deep, Some(0o755)).is_ok());
    assert!(open_dir_leaf_nofollow(&deep).is_ok());
    assert!(target.join("new-sub/deep").is_dir());
    let deep_file = deep.join("ok.txt");
    cordis_fs::write_file_atomic_nofollow(&deep_file, b"ok-deep", 0o600, "deep file", false).unwrap();
    assert!(open_file_leaf_nofollow(&deep_file, SafeOpenOptions::read_only()).is_ok());
    assert_eq!(std::fs::read(&deep_file).unwrap(), b"ok-deep");
  }
}

#[tokio::test]
async fn confined_local_watch_and_reroute_enforce_confinement_and_policy() {
  let _hub_guard = watch_hub_lock().read().await;
  let tmp = TestDir::new("watch-confine");
  let root = tmp.path().join("root");
  let inside = root.join("inside");
  let outside = tmp.path().join("outside");
  std::fs::create_dir_all(&inside).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  let inside_url = Url::from_directory_path(&inside).unwrap();
  let outside_url = Url::from_directory_path(&outside).unwrap();

  // 1. Direct LocalFs::confined(root).watch(...) rejects out-of-root paths and symlink escapes.
  let confined = LocalFs::confined(&root);
  let out_watcher = Arc::new(Watcher::new(outside_url.clone(), WatchOptions::default()));
  {
    let c = confined.clone();
    assert_eq!(watch_off_runtime(move || c.watch(out_watcher)).err().unwrap().code, FsErrorCode::InterceptDenied);
  }

  #[cfg(unix)]
  {
    let escape = root.join("escape_link");
    std::os::unix::fs::symlink(&outside, &escape).unwrap();
    let escape_url = Url::from_directory_path(&escape).unwrap();
    let esc_watcher = Arc::new(Watcher::new(escape_url, WatchOptions::default()));
    let c = confined.clone();
    assert_eq!(watch_off_runtime(move || c.watch(esc_watcher)).err().unwrap().code, FsErrorCode::InterceptDenied);
  }

  // Inside path works directly on confined LocalFs.
  let ok_watcher = Arc::new(Watcher::new(inside_url.clone(), WatchOptions::default()));
  let disp = {
    let c = confined.clone();
    watch_off_runtime(move || c.watch(ok_watcher)).unwrap()
  };
  disp();

  // 2. Fs with LocalFs::confined(root) and NO FsPolicy still enforces confinement on watch().
  let fs_no_pol = Fs::new();
  let _g1 = fs_no_pol.mount("file:", Arc::new(LocalFs::confined(&root))).unwrap();
  assert_eq!(fs_no_pol.watch_async(&outside_url).await.err().unwrap().code, FsErrorCode::InterceptDenied);
  #[cfg(unix)]
  {
    let escape_url = Url::from_directory_path(root.join("escape_link")).unwrap();
    assert_eq!(fs_no_pol.watch_async(&escape_url).await.err().unwrap().code, FsErrorCode::InterceptDenied);
  }
  let w_in = fs_no_pol.watch_async(&inside_url).await.unwrap();
  w_in.dispose();

  // 3. Fs with LocalFs::confined(root) AND broader FsPolicy enforces the stricter LocalFs root.
  let fs_broad_base = Fs::new();
  let _g2 = fs_broad_base.mount("file:", Arc::new(LocalFs::confined(&root))).unwrap();
  let fs_broad = fs_broad_base.with_intercept(FsIntercept::allow(Url::from_directory_path(tmp.path()).unwrap().as_str(), FsPermissionSet::ALL)).unwrap();
  assert_eq!(fs_broad.watch_async(&outside_url).await.err().unwrap().code, FsErrorCode::InterceptDenied);
  let w_broad_in = fs_broad.watch_async(&inside_url).await.unwrap();
  w_broad_in.dispose();

  // 4. Dynamic remount via Fs::reroute_watchers fails closed when new mount confinement rejects w.url().
  let fs_remount = Fs::new();
  let _base = fs_remount.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let watcher = fs_remount.watch_async(&outside_url).await.unwrap();
  let (tx_err, mut rx_err) = tokio::sync::mpsc::unbounded_channel();
  let _unsub = watcher.on_error(move |e| {
    let _ = tx_err.send(e);
  });
  // Mount a stricter confined provider over the same prefix: reroute_watchers must fail closed and emit error.
  let _overlay = fs_remount.mount(outside_url.as_str(), Arc::new(LocalFs::confined(&root))).unwrap();
  let err = recv_timeout(&mut rx_err).await;
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  watcher.dispose();
}

#[tokio::test]
async fn local_statfs_reports_capacity_and_enforces_confinement() {
  let _hub_guard = watch_hub_lock().read().await;
  let tmp = TestDir::new("local-statfs");
  let root = tmp.path().join("root");
  let outside = tmp.path().join("outside");
  std::fs::create_dir_all(&root).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  let file_path = root.join("hello.txt");
  std::fs::write(&file_path, b"hello").unwrap();

  let fs = Fs::new();
  let _g = fs.mount("file:", Arc::new(LocalFs::confined(&root))).unwrap();
  let root_url = Url::from_directory_path(&root).unwrap();
  let file_url = Url::from_file_path(&file_path).unwrap();
  let missing_url = Url::from_file_path(root.join("missing.txt")).unwrap();
  let outside_url = Url::from_directory_path(&outside).unwrap();

  assert_eq!(LocalFs::new().supported_ops().statfs, cfg!(unix));

  #[cfg(unix)]
  {
    let st = fs.statfs(&root_url).await.unwrap();
    assert!(st.bsize > 0);
    assert!(st.blocks > 0);
    assert!(st.bfree <= st.blocks);
    assert!(st.bavail <= st.blocks);
    let json = serde_json::to_value(st).unwrap();
    assert!(json.get("type").is_some(), "expected JSON key 'type': {json}");

    // Works on regular file, rejects trailing slash on regular file, rejects missing and outside paths.
    let st_file = fs.statfs(&file_url).await.unwrap();
    assert_eq!(st_file.bsize, st.bsize);
    assert_err!(fs.statfs(format!("{file_url}/")).await, NotADirectory);
    assert_err!(fs.statfs(&missing_url).await, NotFound);
    assert_err!(fs.statfs(&outside_url).await, InterceptDenied);

    // Nested dirs/files, internal symlinks, symlink escapes, FIFOs, and single-file confined root.
    let sub = root.join("sub");
    let leaf = sub.join("leaf.txt");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(&leaf, b"leaf").unwrap();
    let outside_file = outside.join("secret.txt");
    std::fs::write(&outside_file, b"secret").unwrap();

    let sub_url = Url::from_directory_path(&sub).unwrap();
    let sub_noslash = Url::from_file_path(&sub).unwrap();
    let leaf_url = Url::from_file_path(&leaf).unwrap();
    assert_eq!(fs.statfs(&sub_url).await.unwrap().bsize, st.bsize);
    assert_eq!(fs.statfs(&sub_noslash).await.unwrap().bsize, st.bsize);
    assert_eq!(fs.statfs(&leaf_url).await.unwrap().bsize, st.bsize);
    assert_err!(fs.statfs(format!("{leaf_url}/")).await, NotADirectory);

    // Internal symlinks succeed; trailing slash on symlink-to-file fails with NotADirectory.
    let link_leaf = sub.join("link_leaf");
    let link_sub = root.join("link_sub");
    std::os::unix::fs::symlink("leaf.txt", &link_leaf).unwrap();
    std::os::unix::fs::symlink("sub", &link_sub).unwrap();
    let link_leaf_url = Url::from_file_path(&link_leaf).unwrap();
    let link_sub_url = Url::from_directory_path(&link_sub).unwrap();
    assert_eq!(fs.statfs(&link_leaf_url).await.unwrap().bsize, st.bsize);
    assert_err!(fs.statfs(format!("{link_leaf_url}/")).await, NotADirectory);
    assert_eq!(fs.statfs(&link_sub_url).await.unwrap().bsize, st.bsize);

    // Symlink escapes outside confined root are rejected.
    let esc_dir = root.join("esc_dir");
    let esc_file = root.join("esc_file");
    std::os::unix::fs::symlink(&outside, &esc_dir).unwrap();
    std::os::unix::fs::symlink(&outside_file, &esc_file).unwrap();
    assert_err!(fs.statfs(Url::from_directory_path(&esc_dir).unwrap()).await, InterceptDenied);
    assert_err!(fs.statfs(Url::from_file_path(&esc_file).unwrap()).await, InterceptDenied);

    // FIFO inside confined root must not block on O_NONBLOCK; trailing slash returns NotADirectory.
    let fifo = root.join("pipe");
    create_fifo(&fifo);
    let fifo_url = Url::from_file_path(&fifo).unwrap();
    assert_eq!(fs.statfs(&fifo_url).await.unwrap().bsize, st.bsize);
    assert_err!(fs.statfs(format!("{fifo_url}/")).await, NotADirectory);

    // Single-file confined root (ConfinedRoot::File) works without trailing slash and rejects trailing slash.
    let fs_file_root = Fs::new();
    let _g_file = fs_file_root.mount("file:", Arc::new(LocalFs::confined(&file_path))).unwrap();
    assert_eq!(fs_file_root.statfs(&file_url).await.unwrap().bsize, st.bsize);
    assert_err!(fs_file_root.statfs(format!("{file_url}/")).await, NotADirectory);

    // Policy-confined single-file root via FsIntercept also works.
    let fs_pol_file = confined_local_fs(&file_url, FsPermissionSet::READ);
    assert_eq!(fs_pol_file.statfs(&file_url).await.unwrap().bsize, st.bsize);
    assert_err!(fs_pol_file.statfs(format!("{file_url}/")).await, NotADirectory);
  }
  #[cfg(not(unix))]
  {
    let _ = (root_url, file_url, missing_url, outside_url);
  }
}

#[tokio::test]
async fn walk_confined_local_matches_generic_fs_walk() {
  let _hub_guard = watch_hub_lock().read().await;
  struct NoFastWalk(LocalFs);
  impl FsProvider for NoFastWalk {
    fn capabilities(&self) -> Capabilities {
      self.0.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.0.supported_ops()
    }
    fn is_confined(&self) -> bool {
      self.0.is_confined()
    }
    fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.0.stat(url, follow, ctx)
    }
    fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      self.0.readdir(url, ctx)
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.0.realpath(url, ctx)
    }
  }

  let tmp = TestDir::new("walk-parity");
  let root = tmp.path().join("tree");
  std::fs::create_dir_all(root.join("a/b")).unwrap();
  std::fs::write(root.join("top.txt"), b"1").unwrap();
  std::fs::write(root.join("a/mid.rs"), b"22").unwrap();
  std::fs::write(root.join("a/b/leaf.rs"), b"333").unwrap();
  let root_url = Url::from_directory_path(&root).unwrap();

  let fs_fast = Fs::new();
  let _g1 = fs_fast.mount("file:", Arc::new(LocalFs::confined(&root))).unwrap();
  let fs_generic = Fs::new();
  let _g2 = fs_generic.mount("file:", Arc::new(NoFastWalk(LocalFs::confined(&root)))).unwrap();

  let opts = WalkOptions { stat: true, ..WalkOptions::default() };
  let fast_items: Vec<(String, EntryType, Option<u64>)> =
    fs_fast.walk_with(&root_url, opts.clone()).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| (e.relative_path, e.entry_type, e.stat.map(|s| s.size))).collect();
  let generic_items: Vec<(String, EntryType, Option<u64>)> =
    fs_generic.walk_with(&root_url, opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| (e.relative_path, e.entry_type, e.stat.map(|s| s.size))).collect();
  assert_eq!(fast_items, generic_items);
  assert_eq!(fast_items.len(), 5);
}

#[test]
fn local_watch_and_watch_path_enforce_policy_confinement_fail_closed() {
  let _hub_guard = watch_hub_lock().blocking_read();
  let allowed = TestDir::new("watch-pol-allowed");
  let outside = TestDir::new("watch-pol-outside");
  allowed.write("ok.txt", "ok");
  outside.write("secret.txt", "secret");

  let allowed_dir_url = allowed.url("");
  let allowed_file_url = allowed.url("ok.txt");
  let outside_dir_url = outside.url("");
  let outside_file_url = outside.url("secret.txt");
  let outside_missing_url = outside.url("does-not-exist.txt");

  let watch_pol = Arc::new(FsPolicy::compile(FsIntercept::allow(allowed_dir_url.as_str(), FsPermissionSet::WATCH)).unwrap());
  let read_only_pol = Arc::new(FsPolicy::compile(FsIntercept::allow(allowed_dir_url.as_str(), FsPermissionSet::READ)).unwrap());
  let unrestricted_pol = Arc::new(FsPolicy::compile(FsIntercept::unrestricted()).unwrap());
  let scheme_pol = Arc::new(FsPolicy::compile(FsIntercept::allow("file:", FsPermissionSet::WATCH)).unwrap());
  let mk_watcher = |url: &Url, pol: Option<Arc<FsPolicy>>| Arc::new(Watcher::new(url.clone(), WatchOptions::default()).with_policy(pol));

  let local = LocalFs::new();
  let confined = LocalFs::confined(allowed.path());

  // 1. Direct LocalFs::watch rejects policy-denied URLs (existing, missing, or wrong permission)
  //    before touching the filesystem or merging with self.confined_root.
  for provider in [&local, &confined] {
    for (url, pol, label) in [
      (&outside_dir_url, &watch_pol, "outside dir"),
      (&outside_file_url, &watch_pol, "outside file"),
      (&outside_missing_url, &watch_pol, "outside missing oracle"),
      (&allowed_dir_url, &read_only_pol, "allowed dir without WATCH"),
      (&allowed_file_url, &read_only_pol, "allowed file without WATCH"),
    ] {
      let err = match provider.watch(mk_watcher(url, Some(Arc::clone(pol)))) {
        Ok(dispose) => {
          dispose();
          panic!("expected InterceptDenied for {label} ({url})");
        }
        Err(e) => e,
      };
      assert_eq!(err.code, FsErrorCode::InterceptDenied, "{label}: {err}");
      assert!(!err.message.contains("No such file"), "existence oracle leaked for {label}: {err}");

      let res_err = provider.resolve_watch_url_with_policy(url, Some(pol.as_ref())).expect("LocalFs resolves watch URLs").unwrap_err();
      assert_eq!(res_err.code, FsErrorCode::InterceptDenied, "resolve {label}: {res_err}");
    }
  }

  // 2. Direct watch_path rejects policy-denied URLs (existing, missing, wrong permission) immediately.
  for (url, path, pol, label) in [
    (&outside_dir_url, outside.path().to_path_buf(), &watch_pol, "watch_path outside dir"),
    (&outside_file_url, outside.join("secret.txt"), &watch_pol, "watch_path outside file"),
    (&outside_missing_url, outside.join("does-not-exist.txt"), &watch_pol, "watch_path outside missing"),
    (&allowed_dir_url, allowed.path().to_path_buf(), &read_only_pol, "watch_path missing WATCH"),
  ] {
    let err = match watch_path(&mk_watcher(url, Some(Arc::clone(pol))), path) {
      Ok(dispose) => {
        dispose();
        panic!("expected InterceptDenied for {label}");
      }
      Err(e) => e,
    };
    assert_eq!(err.code, FsErrorCode::InterceptDenied, "{label}: {err}");
  }

  // 3. Non-file-path rule prefixes (e.g. file://host/ on Unix) must fail closed with InterceptDenied
  //    instead of silently falling back to unconfined watching.
  #[cfg(unix)]
  {
    let host_pol = Arc::new(FsPolicy::compile(FsIntercept::allow("file://host/", FsPermissionSet::WATCH)).unwrap());
    let host_url = Url::parse("file://host/share/secret.txt").unwrap();

    for provider in [&local, &confined] {
      let err = match provider.watch(mk_watcher(&host_url, Some(Arc::clone(&host_pol)))) {
        Ok(dispose) => {
          dispose();
          panic!("expected InterceptDenied for non-file-path rule prefix");
        }
        Err(e) => e,
      };
      assert_eq!(err.code, FsErrorCode::InterceptDenied, "provider.watch non-file-path: {err}");

      let res_err = provider.resolve_watch_url_with_policy(&host_url, Some(host_pol.as_ref())).unwrap().unwrap_err();
      assert_eq!(res_err.code, FsErrorCode::InterceptDenied, "resolve non-file-path: {res_err}");
    }

    let wp_err = match watch_path(&mk_watcher(&host_url, Some(Arc::clone(&host_pol))), outside.join("secret.txt")) {
      Ok(dispose) => {
        dispose();
        panic!("expected InterceptDenied for watch_path with non-file-path rule prefix");
      }
      Err(e) => e,
    };
    assert_eq!(wp_err.code, FsErrorCode::InterceptDenied, "watch_path non-file-path: {wp_err}");
  }

  // 4. Permitted cases still succeed: prefix-confined, unrestricted, and scheme-level file: policies.
  for pol in [Some(Arc::clone(&watch_pol)), Some(Arc::clone(&unrestricted_pol)), Some(Arc::clone(&scheme_pol)), None] {
    let d1 = local.watch(mk_watcher(&allowed_dir_url, pol.clone())).unwrap();
    d1();
    let d2 = confined.watch(mk_watcher(&allowed_dir_url, pol.clone())).unwrap();
    d2();
    let d3 = watch_path(&mk_watcher(&allowed_dir_url, pol.clone()), allowed.path().to_path_buf()).unwrap();
    d3();
    assert!(local.resolve_watch_url_with_policy(&allowed_file_url, pol.as_deref()).unwrap().is_ok());
  }

  // 5. Unrestricted and scheme-level file: policies allow watching outside dirs on unconfined LocalFs
  //    and direct watch_path, while LocalFs::confined still enforces its fixed root.
  for pol in [Arc::clone(&unrestricted_pol), Arc::clone(&scheme_pol)] {
    let d1 = local.watch(mk_watcher(&outside_dir_url, Some(Arc::clone(&pol)))).unwrap();
    d1();
    let d2 = watch_path(&mk_watcher(&outside_dir_url, Some(Arc::clone(&pol))), outside.path().to_path_buf()).unwrap();
    d2();
    let err = match confined.watch(mk_watcher(&outside_dir_url, Some(pol))) {
      Ok(dispose) => {
        dispose();
        panic!("confined LocalFs must still block outside dir");
      }
      Err(e) => e,
    };
    assert_eq!(err.code, FsErrorCode::InterceptDenied, "confined root must block outside: {err}");
  }
}

#[tokio::test]
async fn local_fs_non_recursive_watch_and_parity() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("watch-nonrec");
  dir.mkdir("existing_sub/deep");
  dir.write("single.txt", "v1");

  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let mut wh_nr = WatchHarness::start_exclusive(&fs, &dir.url(""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  let mut wh_rec = WatchHarness::start_exclusive(&fs, &dir.url(""), W10).await;

  // 1. Nested grandchild write must be ignored by non-recursive watcher, delivered to recursive watcher.
  dir.write("existing_sub/deep/grandchild.txt", "nested");
  dir.write("direct.txt", "top");
  let mut leaked_nested = false;
  let direct_ev = next_matching_event(
    &mut wh_nr.rx,
    Duration::from_secs(3),
    |e| leaked_nested |= e.url.as_str().contains("/deep/") || e.url.as_str().ends_with("/grandchild.txt"),
    |e| e.url.as_str().ends_with("/direct.txt"),
  )
  .await;
  assert!(direct_ev.is_some() && !leaked_nested, "non-recursive watcher leaked nested event or missed direct.txt");
  let rec_nested = next_matching_event(&mut wh_rec.rx, Duration::from_secs(3), |_| {}, |e| e.url.as_str().ends_with("/existing_sub/deep/grandchild.txt")).await;
  assert!(rec_nested.is_some(), "recursive watcher should receive nested grandchild event");

  // 2. Removing a pre-existing direct-child directory must be classified as RemoveDir (proving depth-0 seeding).
  std::fs::remove_dir_all(dir.join("existing_sub")).unwrap();
  let mut leaked_deep_rm = false;
  let rm_dir_ev = next_matching_event(
    &mut wh_nr.rx,
    Duration::from_secs(3),
    |e| leaked_deep_rm |= e.url.as_str().contains("/deep"),
    |e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/existing_sub/"),
  )
  .await;
  assert!(rm_dir_ev.is_some() && !leaked_deep_rm, "expected RemoveDir for direct child existing_sub without nested events");

  // 3. Creating and removing a new direct-child directory under non-recursive watch.
  dir.mkdir("fresh_sub");
  wh_nr.expect(WatchEventKind::CreateDir, "/fresh_sub/").await;
  std::fs::remove_dir(dir.join("fresh_sub")).unwrap();
  wh_nr.expect(WatchEventKind::RemoveDir, "/fresh_sub/").await;

  wh_nr.dispose();
  wh_rec.dispose();

  // 4. Exact file watch parity with recursive: false.
  let mut wh_file = WatchHarness::start_exclusive(&fs, &dir.url("single.txt"), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  dir.write("single.txt", "v2");
  let ev = next_matching_event(&mut wh_file.rx, Duration::from_secs(3), |_| {}, |e| e.url.as_str().ends_with("/single.txt")).await;
  assert!(ev.is_some(), "expected event for single-file watch with recursive: false");
  wh_file.dispose();
}

#[tokio::test]
async fn local_fs_watcher_parity_self_events_same_name_and_recursive_mkdir() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("watch-parity");
  let fs = local_fs();
  let nonrec = WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() };
  let nonrec_filt = WatchOptions { debounce_ms: Some(10), filter: Some(WatchFilter::Patterns(vec!["*.rs".into()])), recursive: false, ..Default::default() };

  // 1. Non-recursive root self-events (including with a WatchFilter configured).
  dir.mkdir("self_target");
  let mut wh_self = WatchHarness::start_exclusive(&fs, &dir.url("self_target/"), nonrec.clone()).await;
  let mut wh_self_filt = WatchHarness::start_exclusive(&fs, &dir.url("self_target/"), nonrec_filt).await;

  dir.write("self_target/note.txt", "skip");
  dir.write("self_target/hit.rs", "match");
  let mut filt_leaked_txt = false;
  let hit = next_matching_event(&mut wh_self_filt.rx, Duration::from_secs(3), |e| filt_leaked_txt |= e.url.as_str().ends_with("/note.txt"), |e| e.url.as_str().ends_with("/hit.rs")).await;
  assert!(hit.is_some() && !filt_leaked_txt, "filtered watcher should match hit.rs and skip note.txt");

  std::fs::remove_file(dir.join("self_target/note.txt")).unwrap();
  std::fs::remove_file(dir.join("self_target/hit.rs")).unwrap();
  std::fs::remove_dir(dir.join("self_target")).unwrap();
  wh_self.expect(WatchEventKind::RemoveDir, "/self_target/").await;
  wh_self_filt.expect(WatchEventKind::RemoveDir, "/self_target/").await;
  wh_self.dispose();
  wh_self_filt.dispose();

  // 2. Same-name parent/file watch (foo/foo) ignores parent directory events and only emits for foo/foo.
  dir.mkdir("foo");
  dir.write("foo/foo", "v1");
  let mut wh_same = WatchHarness::start_exclusive(&fs, &dir.url("foo/foo"), nonrec.clone()).await;

  set_mtime(&fs, dir.url("foo/").as_str(), 1_700_000_000_000).await;
  dir.write("foo/other.txt", "sibling");
  std::fs::remove_file(dir.join("foo/other.txt")).unwrap();
  dir.write("foo/foo", "v2");
  let mut misrouted = Vec::new();
  let ev_same = next_matching_event(
    &mut wh_same.rx,
    Duration::from_secs(3),
    |e| {
      if !e.url.as_str().ends_with("/foo/foo") {
        misrouted.push(e.clone());
      }
    },
    |e| e.url.as_str().ends_with("/foo/foo"),
  )
  .await;
  assert!(ev_same.is_some() && misrouted.is_empty(), "expected /foo/foo event without parent/sibling leaks: {misrouted:?}");
  wh_same.dispose();

  // 3. Recursive mkdir notifies non-recursive ancestor watcher for newly created direct child only.
  dir.mkdir("anc");
  let mut wh_anc = WatchHarness::start_exclusive(&fs, &dir.url("anc/"), nonrec).await;
  fs.mkdir_all(dir.url("anc/fresh/mid/leaf")).await.unwrap();
  let mut leaked_nested = false;
  let ev_anc = next_matching_event(
    &mut wh_anc.rx,
    Duration::from_secs(3),
    |e| leaked_nested |= e.url.as_str().contains("/mid") || e.url.as_str().contains("/leaf"),
    |e| e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/anc/fresh/"),
  )
  .await;
  assert!(ev_anc.is_some() && !leaked_nested, "non-recursive ancestor watcher missed /anc/fresh/ or leaked nested segment");
  wh_anc.dispose();
}

#[tokio::test]
async fn local_fs_atomic_sync_persists_confined_unconfined_and_exclusive() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("atomic-sync");
  let fs = local_fs();

  // 1. Unconfined atomic + sync create and overwrite.
  let unconfined_url = dir.url("unconfined.txt");
  fs.write_file_with(&unconfined_url, "v1", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text(&unconfined_url).await.unwrap(), "v1");
  fs.write_file_with(&unconfined_url, "v2", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text(&unconfined_url).await.unwrap(), "v2");

  // 2. Confined directory-root atomic + sync create, overwrite, and exclusive create.
  let confined = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let nested_url = dir.url("sub/confined.txt");
  confined.mkdir_all(dir.url("sub/")).await.unwrap();
  confined.write_file_with(&nested_url, "c1", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(confined.read_text(&nested_url).await.unwrap(), "c1");
  confined.write_file_with(&nested_url, "c2", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(confined.read_text(&nested_url).await.unwrap(), "c2");

  let excl_url = dir.url("sub/exclusive.txt");
  confined.write_file_with(&excl_url, "only-once", WriteOptions { atomic: true, sync: true, exclusive: true, ..Default::default() }).await.unwrap();
  assert_eq!(confined.read_text(&excl_url).await.unwrap(), "only-once");
  assert_err!(confined.write_file_with(&excl_url, "dup", WriteOptions { atomic: true, sync: true, exclusive: true, ..Default::default() }).await, AlreadyExists);

  // 3. Confined single-file-root atomic + sync (exercises FileRootIdentity::is_still_valid + parent dir fsync).
  let single_path = dir.write("sub/single.txt", "s0");
  let single_url = dir.url("sub/single.txt");
  let local = LocalFs::new();
  let single_ctx = OpContext::confined(single_path.clone());
  local.write_bytes(single_url.clone(), b"s1".to_vec(), WriteOptions { atomic: true, sync: true, ..Default::default() }, &single_ctx).await.unwrap();
  assert_eq!(std::fs::read_to_string(&single_path).unwrap(), "s1");
  local.write_bytes(single_url, b"s2".to_vec(), WriteOptions { atomic: true, sync: true, ..Default::default() }, &single_ctx).await.unwrap();
  assert_eq!(std::fs::read_to_string(&single_path).unwrap(), "s2");

  assert!(!confined.readdir(dir.url("sub/")).await.unwrap().iter().any(|e| is_temporary_file(&e.name())));
}

#[tokio::test]
async fn local_confined_atomic_write_rejects_subdir_rename_outside_root() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::WriteSource;

  let root = TestDir::new("atomic-subdir-root");
  let outside = TestDir::new("atomic-subdir-out");
  let confined = confined_local_fs(&root.url(""), FsPermissionSet::ALL);

  // Normal nested atomic write (bytes and stream) succeeds.
  root.mkdir("ok/deep");
  confined.write_file_with(root.url("ok/deep/a.txt"), "bytes-ok", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(confined.read_text(root.url("ok/deep/a.txt")).await.unwrap(), "bytes-ok");
  let ok_stream = WriteSource::Stream(Box::pin(stream::iter([Ok(b"stream-".to_vec()), Ok(b"ok".to_vec())])));
  confined.write_file_with(root.url("ok/deep/b.txt"), ok_stream, WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(confined.read_text(root.url("ok/deep/b.txt")).await.unwrap(), "stream-ok");

  // Paused stream: rename target subdirectory outside the confinement root before final chunk commits.
  for replace_with_fresh in [false, true] {
    let sub_name = if replace_with_fresh { "sub_replace" } else { "sub_move" };
    let escaped_name = if replace_with_fresh { "escaped_replace" } else { "escaped_move" };
    root.mkdir(sub_name);
    let target_url = root.url(&format!("{sub_name}/secret.txt"));
    let (opened_tx, opened_rx) = oneshot::channel::<()>();
    let (resume_tx, resume_rx) = oneshot::channel::<()>();
    let paused = WriteSource::Stream(Box::pin(stream::unfold(Some((opened_tx, resume_rx)), |state| async move {
      let (tx, rx) = state?;
      let _ = tx.send(());
      let _ = rx.await;
      Some((Ok(b"escaped-payload".to_vec()), None))
    })));
    let write_fs = confined.clone();
    let handle = tokio::spawn(async move { write_fs.write_file_with(target_url, paused, WriteOptions { atomic: true, ..Default::default() }).await });

    opened_rx.await.expect("stream started after open_atomic_temp");
    let escaped_dir = outside.join(escaped_name);
    std::fs::rename(root.join(sub_name), &escaped_dir).unwrap();
    if replace_with_fresh {
      root.mkdir(sub_name);
    }
    resume_tx.send(()).unwrap();

    let err = handle.await.unwrap().expect_err("commit after subdir escape must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied, "replace_with_fresh={replace_with_fresh}: {err:?}");
    assert!(!escaped_dir.join("secret.txt").exists(), "must not commit target outside confinement root");
    let leftover: Vec<_> = std::fs::read_dir(&escaped_dir).unwrap().filter_map(|e| e.ok()).collect();
    assert!(leftover.is_empty(), "TempFileGuard must remove staged temp file on denied commit, found: {leftover:?}");
    if replace_with_fresh {
      assert!(!root.join(&format!("{sub_name}/secret.txt")).exists());
    }
  }
}

#[tokio::test]
async fn local_fs_walk_filter_entry_and_sort_by_hooks() {
  use std::cmp::Ordering as CmpOrdering;

  let dir = TestDir::new("local-walk-hooks");
  dir.write("b_file.txt", "b");
  dir.write("a_file.txt", "a");
  dir.write("keep_dir/z.txt", "z");
  dir.write("keep_dir/a.txt", "a");
  dir.write("skip_dir/secret.txt", "nope");
  dir.write("skip_dir/nested/deep.txt", "nope");
  let fs = local_fs();

  // Custom sort_by (dirs first, then descending name) overrides sort: false, and filter_entry prunes skip_dir.
  let opts = WalkOptions { sort: false, ..Default::default() }.filter_entry(|e| e.name != "skip_dir").sort_by(|a, b| {
    let a_dir = a.entry_type == EntryType::Directory;
    let b_dir = b.entry_type == EntryType::Directory;
    b_dir.cmp(&a_dir).then_with(|| b.name.cmp(&a.name))
  });
  let rels: Vec<String> = fs.walk_with(dir.url(""), opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  assert_eq!(rels, vec!["keep_dir", "b_file.txt", "a_file.txt", "keep_dir/z.txt", "keep_dir/a.txt"]);

  // contents_first combined with filter_entry and sort_by.
  let cf_opts = WalkOptions { contents_first: true, sort: false, ..Default::default() }.filter_entry(|e| e.name != "skip_dir").sort_by(|a, b| a.name.cmp(&b.name));
  let cf_rels: Vec<String> = fs.walk_with(dir.url(""), cf_opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  assert_eq!(cf_rels, vec!["a_file.txt", "b_file.txt", "keep_dir/a.txt", "keep_dir/z.txt", "keep_dir"]);

  // Symlinked directory with follow_symlinks: allow Symlink initially, prune when re-evaluated as Directory.
  #[cfg(unix)]
  {
    let sym_dir = TestDir::new("local-walk-sym");
    sym_dir.write("real_dir/inside.txt", "ok");
    sym_dir.write("target_dir/hidden.txt", "secret");
    sym_dir.symlink("target_dir", "link_to_dir");

    let sym_opts = WalkOptions { follow_symlinks: true, ..Default::default() }.filter_entry(|e| !(e.name == "link_to_dir" && e.entry_type == EntryType::Directory)).sort_by(|a, b| {
      match (a.entry_type, b.entry_type) {
        (EntryType::Directory, EntryType::Directory) => a.name.cmp(&b.name),
        (EntryType::Directory, _) => CmpOrdering::Less,
        (_, EntryType::Directory) => CmpOrdering::Greater,
        _ => a.name.cmp(&b.name),
      }
    });
    let sym_rels: Vec<String> = fs.walk_with(sym_dir.url(""), sym_opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert!(!sym_rels.iter().any(|r| r.starts_with("link_to_dir")), "symlinked dir should be pruned on Directory eval: {sym_rels:?}");
    assert!(sym_rels.contains(&"real_dir/inside.txt".to_string()));
  }
}

#[tokio::test]
async fn local_confined_depth_two_read_dir_and_watcher_rename_reseeding() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::sync::Mutex;

  let dir = TestDir::new("conf-depth2-seed");
  dir.write("a/b/leaf.txt", "hello");
  dir.write("a/b/sub/deep.txt", "world");

  let cfs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);

  // Depth-0, depth-1, depth-2, and depth-3 confined readdir must all succeed (no Linux O_PATH EBADF).
  let d0: Vec<String> = cfs.readdir(dir.url("")).await.unwrap().into_iter().map(|e| e.name().to_string()).collect();
  let d1: Vec<String> = cfs.readdir(dir.url("a/")).await.unwrap().into_iter().map(|e| e.name().to_string()).collect();
  let d2: Vec<String> = cfs.readdir(dir.url("a/b/")).await.unwrap().into_iter().map(|e| e.name().to_string()).collect();
  let d3: Vec<String> = cfs.readdir(dir.url("a/b/sub/")).await.unwrap().into_iter().map(|e| e.name().to_string()).collect();
  assert_eq!(d0, vec!["a"]);
  assert_eq!(d1, vec!["b"]);
  assert!(d2.contains(&"leaf.txt".to_string()) && d2.contains(&"sub".to_string()));
  assert_eq!(d3, vec!["deep.txt"]);

  // Confined watcher seeding & rename re-seeding must traverse depth-2+ dirs without errors.
  let mut harness = WatchHarness::start_exclusive(&cfs, &dir.url(""), WatchOptions { recursive: true, ..Default::default() }).await;
  let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let err_c = Arc::clone(&errors);
  let _err_unsub = harness.watcher.on_error(move |e| err_c.lock().unwrap().push(e.to_string()));

  cfs.rename(dir.url("a"), dir.url("renamed_a")).await.unwrap();
  harness.expect_dir_rename("a/", "renamed_a/").await;

  // Removing a depth-3 dir under the renamed subtree must be classified as RemoveDir (proving seed_from tracked it).
  cfs.remove_all(dir.url("renamed_a/b/sub")).await.unwrap();
  harness.expect(WatchEventKind::RemoveDir, "renamed_a/b/sub/").await;

  assert!(errors.lock().unwrap().is_empty(), "unexpected watcher errors: {:?}", errors.lock().unwrap());
  harness.dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn local_walk_follow_symlinks_filter_entry_called_once_with_resolved_type() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::sync::Mutex;

  let dir = TestDir::new("local-walk-sym-once");
  dir.write("real_dir/child.txt", "c");
  dir.write("real_file.txt", "f");
  dir.symlink("real_dir", "link_dir");
  dir.symlink("real_file.txt", "link_file");
  dir.symlink("does_not_exist", "dangling");

  for fs in [local_fs(), confined_local_fs(&dir.url(""), FsPermissionSet::ALL)] {
    let seen: Arc<Mutex<Vec<(String, EntryType)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen);
    let opts = WalkOptions { follow_symlinks: true, ..Default::default() }.filter_entry(move |e| {
      seen_c.lock().unwrap().push((e.relative_path.to_string(), e.entry_type));
      true
    });
    let rels: Vec<String> = fs.walk_with(dir.url(""), opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert!(rels.contains(&"link_dir/child.txt".to_string()));
    assert!(rels.contains(&"link_file".to_string()));
    assert!(rels.contains(&"dangling".to_string()));

    let calls = seen.lock().unwrap().clone();
    let for_path = |p: &str| calls.iter().filter(|(rp, _)| rp == p).map(|(_, t)| *t).collect::<Vec<_>>();
    assert_eq!(for_path("link_dir"), vec![EntryType::Directory]);
    assert_eq!(for_path("link_file"), vec![EntryType::File]);
    assert_eq!(for_path("dangling"), vec![EntryType::Symlink]);

    let prune_opts = WalkOptions { follow_symlinks: true, ..Default::default() }
      .filter_entry(|e| !((e.relative_path == "link_file" && e.entry_type == EntryType::File) || (e.relative_path == "link_dir" && e.entry_type == EntryType::Directory)));
    let pruned: Vec<String> = fs.walk_with(dir.url(""), prune_opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert!(!pruned.iter().any(|r| r == "link_file" || r.starts_with("link_dir")));
    assert!(pruned.contains(&"dangling".to_string()));
  }
}

#[tokio::test]
async fn local_watcher_idle_disposal_debounce_flush_and_overflow() {
  let _hub_guard = watch_hub_lock().read().await;
  use crate::common::DropNotify;

  let fs = local_fs();

  // 1. Idle watcher with debounce_ms = 5000ms must wake and exit worker thread promptly on dispose.
  {
    let dir = TestDir::new("watch-idle-dispose");
    let (exit_tx, exit_rx) = oneshot::channel();
    let guard = Arc::new(DropNotify(Some(exit_tx)));
    let wh = WatchHarness::start_exclusive(
      &fs,
      &dir.url(""),
      WatchOptions {
        debounce_ms: Some(5_000),
        filter: Some(WatchFilter::Predicate(Arc::new(move |_, _| {
          let _keep = &guard;
          true
        }))),
        recursive: true,

        ..Default::default()
      },
    )
    .await;
    wh.dispose();
    tokio::time::timeout(Duration::from_secs(2), exit_rx).await.expect("idle watcher worker did not exit promptly").unwrap();
  }

  // 2. Watcher blocked on a 5000ms debounce timer must also wake and exit promptly on dispose.
  {
    let dir = TestDir::new("watch-pending-dispose");
    let (exit_tx, exit_rx) = oneshot::channel();
    let (seen_tx, seen_rx) = oneshot::channel();
    let seen_tx = std::sync::Mutex::new(Some(seen_tx));
    let guard = Arc::new(DropNotify(Some(exit_tx)));
    let wh = WatchHarness::start_exclusive(
      &fs,
      &dir.url(""),
      WatchOptions {
        debounce_ms: Some(5_000),
        filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
          let _keep = &guard;
          if rel.ends_with("pending.txt")
            && let Some(tx) = seen_tx.lock().unwrap().take()
          {
            let _ = tx.send(());
          }
          true
        }))),
        recursive: true,

        ..Default::default()
      },
    )
    .await;
    dir.write("pending.txt", "queued");
    tokio::time::timeout(Duration::from_secs(3), seen_rx).await.expect("worker did not receive pending event").unwrap();
    wh.dispose();
    tokio::time::timeout(Duration::from_secs(2), exit_rx).await.expect("debouncing watcher worker did not exit promptly").unwrap();
  }

  // 3. Events flush accurately at a debounce deadline > 50ms.
  {
    let dir = TestDir::new("watch-debounce-flush");
    let mut wh = WatchHarness::start_exclusive(&fs, &dir.url(""), WatchOptions { debounce_ms: Some(120), filter: None, recursive: true, ..Default::default() }).await;
    let wrote_at = std::time::Instant::now();
    dir.write("debounced.txt", "v1");
    dir.write("debounced.txt", "v2");
    let ev = next_matching_event(&mut wh.rx, Duration::from_secs(3), |_| {}, |e| e.url.as_str().ends_with("/debounced.txt")).await.expect("debounced event did not flush");
    assert!(ev.is_file());
    assert!(wrote_at.elapsed() >= Duration::from_millis(80), "debounced event flushed too early: {:?}", wrote_at.elapsed());
    wh.dispose();
  }
}

#[tokio::test]
async fn direct_local_write_validates_options_and_preserves_existing_file() {
  let dir = TestDir::new("direct-write-validate");
  dir.write("existing.txt", "precious");
  let local = LocalFs::new();
  let ctx = OpContext::unconfined();
  let url = dir.url("existing.txt");
  let ver = local.stat(url.clone(), true, &ctx).await.unwrap().version.expect("local file version");

  // 1. Direct non-atomic exclusive + if_match rejects with InvalidPath without draining stream or mutating file.
  let bad_excl = WriteOptions { exclusive: true, if_match: Some(ver.clone()), ..Default::default() };
  assert_err!(local.write_bytes(url.clone(), b"overwrite".to_vec(), bad_excl.clone(), &ctx).await, InvalidPath);

  let polled = Arc::new(AtomicBool::new(false));
  let polled_flag = Arc::clone(&polled);
  let body: cordis_fs::ByteStream = Box::pin(stream::unfold((), move |()| {
    polled_flag.store(true, Ordering::SeqCst);
    std::future::ready(Some((Ok(b"overwrite".to_vec()), ())))
  }));
  assert_err!(local.write(url.clone(), body, bad_excl, &ctx).await, InvalidPath);
  assert!(!polled.load(Ordering::SeqCst), "invalid WriteOptions must reject before polling stream");
  assert_eq!(std::fs::read_to_string(dir.join("existing.txt")).unwrap(), "precious");

  // 2. Direct atomic + append rejects with InvalidPath and preserves existing file.
  let bad_append = WriteOptions { atomic: true, append: true, ..Default::default() };
  assert_err!(local.write_bytes(url.clone(), b"extra".to_vec(), bad_append.clone(), &ctx).await, InvalidPath);
  assert_err!(local.write(url.clone(), cordis_fs::bytes_stream(b"extra".to_vec()), bad_append, &ctx).await, InvalidPath);
  assert_eq!(std::fs::read_to_string(dir.join("existing.txt")).unwrap(), "precious");

  // 3. Valid non-atomic exclusive write on a new file still unlinks the newly created file on stream error.
  let new_url = dir.url("new-exclusive.txt");
  let fail_stream = |u: Url| -> cordis_fs::ByteStream { Box::pin(stream::iter(vec![Ok(b"partial".to_vec()), Err(cordis_fs::FsError::new(FsErrorCode::Unknown, Some(u), "injected stream failure"))])) };
  let excl_opts = WriteOptions { exclusive: true, ..Default::default() };
  assert_err!(local.write(new_url.clone(), fail_stream(new_url.clone()), excl_opts, &ctx).await, Unknown);
  assert!(!dir.join("new-exclusive.txt").exists(), "newly created exclusive file should be unlinked on write error");

  // 4. Valid non-atomic conditional write (if_match without exclusive) leaves pre-existing file intact on stream error (not unlinked).
  let cond_opts = WriteOptions { if_match: Some(ver), ..Default::default() };
  assert_err!(local.write(url.clone(), fail_stream(url.clone()), cond_opts, &ctx).await, Unknown);
  assert!(dir.join("existing.txt").exists(), "pre-existing file must not be unlinked on conditional write error");
}

#[tokio::test]
async fn watcher_quotas_enforce_busy_in_fs_and_local_fs() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("watcher-quotas");
  dir.mkdir("a");
  dir.mkdir("b");
  dir.mkdir("c");

  // 1. LocalFs::with_max_watchers(0) rejects immediately with Busy.
  let zero_local = LocalFs::new().with_max_watchers(0);
  assert_eq!(zero_local.max_watchers(), Some(0));
  let w0 = Arc::new(Watcher::new(dir.url("a/"), W10));
  assert_eq!(watch_off_runtime(move || zero_local.watch(w0)).err().expect("quota 0 must fail").code, FsErrorCode::Busy);

  // 2. LocalFs::with_max_watchers(2) allows 2, rejects 3rd with Busy, frees slot on dispose.
  let capped_local = LocalFs::new().with_max_watchers(2);
  let w1 = Arc::new(Watcher::new(dir.url("a/"), W10));
  let w2 = Arc::new(Watcher::new(dir.url("b/"), W10));
  let w3 = Arc::new(Watcher::new(dir.url("c/"), W10));
  let d1 = {
    let (l, w) = (capped_local.clone(), Arc::clone(&w1));
    watch_off_runtime(move || l.watch(w)).unwrap()
  };
  let d2 = {
    let (l, w) = (capped_local.clone(), Arc::clone(&w2));
    watch_off_runtime(move || l.watch(w)).unwrap()
  };
  {
    let (l, w) = (capped_local.clone(), Arc::clone(&w3));
    assert_eq!(watch_off_runtime(move || l.watch(w)).err().expect("3rd local watch must fail").code, FsErrorCode::Busy);
  }
  d1();
  let d3 = {
    let (l, w) = (capped_local.clone(), Arc::clone(&w3));
    watch_off_runtime(move || l.watch(w)).unwrap()
  };
  d2();
  d3();

  // 3. Fs::with_max_watchers(2) enforces Busy and frees capacity on dispose.
  let fs = Fs::new().with_max_watchers(2);
  assert_eq!(fs.max_watchers(), Some(2));
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let fw1 = fs.watch_async_with(dir.url("a/"), W10).await.unwrap();
  let fw2 = fs.watch_async_with(dir.url("b/"), W10).await.unwrap();
  assert_eq!(fs.watch_async_with(dir.url("c/"), W10).await.err().expect("3rd Fs watch must fail").code, FsErrorCode::Busy);
  fw1.dispose();
  let fw3 = fs.watch_async_with(dir.url("c/"), W10).await.unwrap();
  assert_eq!(fs.watch_async_with(dir.url("a/"), W10).await.err().expect("4th Fs watch must fail while 2 active").code, FsErrorCode::Busy);
  fs.set_max_watchers(None);
  assert_eq!(fs.max_watchers(), None);
  let fw4 = fs.watch_async_with(dir.url("a/"), W10).await.unwrap();
  fw2.dispose();
  fw3.dispose();
  fw4.dispose();
}

#[tokio::test]
async fn local_fs_max_read_bytes_enforces_cap() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("local-max-read-bytes");
  dir.write("empty.bin", "");
  dir.write("one.bin", "x");
  dir.write("exact16.bin", "0123456789abcdef");
  dir.write("over17.bin", "0123456789abcdef!");

  let ctx = OpContext::unconfined();
  let capped = LocalFs::new().with_max_read_bytes(16);
  assert_eq!(capped.max_read_bytes(), Some(16));
  assert_eq!(capped.read_bytes(dir.url("empty.bin"), &ctx).await.unwrap(), b"");
  assert_eq!(capped.read_bytes(dir.url("exact16.bin"), &ctx).await.unwrap(), b"0123456789abcdef");
  assert_err!(capped.read_bytes(dir.url("over17.bin"), &ctx).await, PermissionDenied);

  let zero_cap = LocalFs::new().with_max_read_bytes(0);
  assert_eq!(zero_cap.read_bytes(dir.url("empty.bin"), &ctx).await.unwrap(), b"");
  assert_err!(zero_cap.read_bytes(dir.url("one.bin"), &ctx).await, PermissionDenied);

  let confined_capped = LocalFs::confined(dir.path()).with_max_read_bytes(16);
  assert_eq!(confined_capped.read_bytes(dir.url("exact16.bin"), &ctx).await.unwrap(), b"0123456789abcdef");
  assert_err!(confined_capped.read_bytes(dir.url("over17.bin"), &ctx).await, PermissionDenied);

  // Streaming reads, FileRef helpers, OpenedFile handles, and resolve_and_open_batch must all enforce max_read_bytes.
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::confined(dir.path()).with_max_read_bytes(16))).unwrap();

  // FileRef::bytes / text / text_with_version / stream / slice
  assert_eq!(fs.file(dir.url("exact16.bin")).unwrap().bytes().await.unwrap(), b"0123456789abcdef");
  assert_eq!(fs.file(dir.url("exact16.bin")).unwrap().text().await.unwrap(), "0123456789abcdef");
  assert_eq!(fs.file(dir.url("exact16.bin")).unwrap().text_with_version().await.unwrap().text, "0123456789abcdef");
  assert_err!(fs.file(dir.url("over17.bin")).unwrap().bytes().await, PermissionDenied);
  assert_err!(fs.file(dir.url("over17.bin")).unwrap().text().await, PermissionDenied);
  assert_err!(fs.file(dir.url("over17.bin")).unwrap().text_with_version().await, PermissionDenied);
  assert_err!(collect_stream(fs.file(dir.url("over17.bin")).unwrap().stream().unwrap()).await, PermissionDenied);
  // Bounded slice within cap succeeds; slice exceeding cap fails.
  assert_eq!(fs.file(dir.url("over17.bin")).unwrap().slice(Some(0), Some(10)).bytes().await.unwrap(), b"0123456789");
  assert_err!(fs.file(dir.url("over17.bin")).unwrap().slice(Some(0), Some(17)).bytes().await, PermissionDenied);

  // OpenedFile: read_at, cumulative multi-chunk reads, read_vectored_at, and AsyncReadExt::read_to_end.
  {
    use futures_util::io::{AsyncReadExt, BufReader};
    use std::io::IoSliceMut;

    let f_ok = fs.open(dir.url("exact16.bin"), OpenOptions::new().read(true)).await.unwrap();
    assert_eq!(f_ok.read_at(0, 16).await.unwrap(), b"0123456789abcdef");
    assert_eq!(f_ok.read_at(16, 16).await.unwrap(), b"");
    f_ok.close().await.unwrap();

    // Cumulative multi-chunk read_at cannot bypass max_read_bytes.
    let f_cum = fs.open(dir.url("over17.bin"), OpenOptions::new().read(true)).await.unwrap();
    assert_eq!(f_cum.read_at(0, 8).await.unwrap(), b"01234567");
    assert_eq!(f_cum.read_at(8, 8).await.unwrap(), b"89abcdef");
    assert_err!(f_cum.read_at(16, 1).await, PermissionDenied);
    f_cum.close().await.unwrap();

    // read_vectored_at enforces max_read_bytes.
    let f_vec = fs.open(dir.url("over17.bin"), OpenOptions::new().read(true)).await.unwrap();
    let (mut a, mut b) = ([0u8; 10], [0u8; 10]);
    assert_err!(f_vec.read_vectored_at(0, &mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).await, PermissionDenied);
    f_vec.close().await.unwrap();

    // AsyncReadExt::read_to_end (and small BufReader) enforces max_read_bytes.
    let mut f_end_ok = fs.open(dir.url("exact16.bin"), OpenOptions::new().read(true)).await.unwrap();
    let mut buf = Vec::new();
    f_end_ok.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"0123456789abcdef");
    f_end_ok.close().await.unwrap();

    let f_end_over = fs.open(dir.url("over17.bin"), OpenOptions::new().read(true)).await.unwrap();
    let mut br = BufReader::with_capacity(6, f_end_over);
    let mut over_buf = Vec::new();
    let io_err = br.read_to_end(&mut over_buf).await.unwrap_err();
    assert_eq!(io_err.kind(), std::io::ErrorKind::PermissionDenied);
  }

  // resolve_and_open_batch: inline within cap succeeds, streaming within cap succeeds, over cap fails.
  dir.mkdir("subdir");
  dir.write("twelve.bin", "0123456789ab");
  let urls = [dir.url("exact16.bin"), dir.url("over17.bin"), dir.url("subdir/")];
  let res = fs.resolve_and_open_batch(&urls, StatOptions::default(), 64).await.unwrap();
  assert!(matches!(&res[0], Ok(r) if matches!(&r.body, OpenedBody::Inline(b) if b == b"0123456789abcdef")));
  assert!(matches!(&res[1], Err(e) if e.code == FsErrorCode::PermissionDenied));
  assert!(matches!(&res[2], Ok(r) if matches!(r.body, OpenedBody::None)));

  // With inline_limit smaller than file size (8 < 12 <= 16), OpenedBody::Stream succeeds; 17 fails.
  let stream_urls = [dir.url("twelve.bin"), dir.url("over17.bin")];
  let stream_res = fs.resolve_and_open_batch(&stream_urls, StatOptions::default(), 8).await.unwrap();
  match stream_res.into_iter().collect::<Vec<_>>().as_mut_slice() {
    [Ok(first), Err(second)] => {
      let body = std::mem::replace(&mut first.body, OpenedBody::None);
      match body {
        OpenedBody::Stream(s) => assert_eq!(collect_stream(s).await.unwrap(), b"0123456789ab"),
        _ => panic!("expected OpenedBody::Stream for 12-byte file with inline_limit=8"),
      }
      assert_eq!(second.code, FsErrorCode::PermissionDenied);
    }
    _ => panic!("expected [Ok(Stream), Err(PermissionDenied)]"),
  }
}

async fn wait_removed(fs: &Fs, url: &Url) {
  tokio::time::timeout(Duration::from_secs(5), async {
    while fs.exists(url).await.unwrap() {
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or_else(|_| panic!("timed out waiting for {url} removal"));
}

#[tokio::test]
async fn confined_raii_temp_dir_and_temp_file_local() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("raii-temp-local");
  let outside = TestDir::new("raii-temp-outside");
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::confined(root.path()))).unwrap();

  // 1. TempDir: drop cleans up recursively via background offload on Tokio.
  let dropped_dir_url = {
    let td = fs.temp_dir(root.url("work-")).await.unwrap();
    assert!(fs.exists(td.url()).await.unwrap());
    let nested = td.file("nested/hello.txt").unwrap();
    fs.mkdir_all(td.resolve("nested/").unwrap()).await.unwrap();
    nested.write("world").await.unwrap();
    assert_eq!(nested.text().await.unwrap(), "world");
    // Path escape from TempDir is rejected.
    assert_err!(td.resolve("../escape.txt"), InterceptDenied);
    td.url().clone()
  };
  wait_removed(&fs, &dropped_dir_url).await;

  // 2. TempDir::close() removes explicitly.
  let td_close = fs.temp_dir(root.url("")).await.unwrap();
  let close_url = td_close.url().clone();
  td_close.file("a.txt").unwrap().write("x").await.unwrap();
  td_close.close().await.unwrap();
  assert!(!fs.exists(&close_url).await.unwrap());

  // 3. TempDir::keep() preserves directory on drop.
  let kept_dir_url = {
    let td = fs.temp_dir(root.url("keep-")).await.unwrap();
    td.file("stay.txt").unwrap().write("kept").await.unwrap();
    td.keep()
  };
  assert!(fs.exists(&kept_dir_url).await.unwrap());
  assert_eq!(fs.read_text(kept_dir_url.join("stay.txt").unwrap()).await.unwrap(), "kept");
  fs.remove_all(&kept_dir_url).await.unwrap();

  // 4. TempFile: drop cleans up via background offload, close() removes, keep() preserves.
  let dropped_file_url = {
    let tf = fs.temp_file(root.url("tmpfile-")).await.unwrap();
    assert!(fs.exists(tf.url()).await.unwrap());
    tf.write("secret").await.unwrap();
    assert_eq!(tf.read_text().await.unwrap(), "secret");
    tf.url().clone()
  };
  wait_removed(&fs, &dropped_file_url).await;

  let tf_close = fs.temp_file(root.url("")).await.unwrap();
  let tf_close_url = tf_close.url().clone();
  tf_close.close().await.unwrap();
  assert!(!fs.exists(&tf_close_url).await.unwrap());

  let kept_file_url = {
    let tf = fs.temp_file(root.url("kept-")).await.unwrap();
    tf.write("persist").await.unwrap();
    tf.keep()
  };
  assert_eq!(fs.read_text(&kept_file_url).await.unwrap(), "persist");
  fs.remove(&kept_file_url).await.unwrap();

  // 5. Confinement: LocalFs::confined and FsIntercept reject escapes outside allowed root.
  assert_err!(fs.temp_dir(outside.url("escape-")).await, InterceptDenied);
  assert_err!(fs.temp_file(outside.url("escape-")).await, InterceptDenied);

  let ro_fs = fs.with_intercept(FsIntercept::allow(root.url("").as_str(), FsPermissionSet::READ)).unwrap();
  assert_err!(ro_fs.temp_dir(root.url("denied-")).await, InterceptDenied);
  assert_err!(ro_fs.temp_file(root.url("denied-")).await, InterceptDenied);
}

#[tokio::test]
async fn watcher_wait_ready_resolves_for_memory_local_error_and_dispose() {
  let _hub_guard = watch_hub_lock().read().await;
  // 1. MemoryFs watcher is immediately ready.
  #[cfg(feature = "memory")]
  {
    let mem = Fs::new();
    let _mm = mem.mount("mem:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
    let mw = mem.watch_async_with(Url::parse("mem:///").unwrap(), WatchOptions::default()).await.unwrap();
    mw.wait_ready().await.unwrap();
    mw.dispose();
  }

  // 2. LocalFs watcher becomes ready and observes an immediate subsequent write.
  let dir = TestDir::new("wait-ready-local");
  let lfs = Fs::new();
  let _lm = lfs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let lw = lfs.watch_async_with(dir.url(""), WatchOptions { debounce_ms: Some(10), ..Default::default() }).await.unwrap();
  let (tx, rx) = oneshot::channel();
  let tx = Arc::new(std::sync::Mutex::new(Some(tx)));
  let _unsub = lw.on_change(move |_| {
    if let Some(t) = tx.lock().unwrap().take() {
      let _ = t.send(());
    }
  });
  lw.wait_ready().await.unwrap();
  dir.write("trigger.txt", "ok");
  tokio::time::timeout(Duration::from_secs(5), rx).await.unwrap().unwrap();
  lw.dispose();

  // 3. Manual Watcher::emit_error and Watcher::dispose wake pending wait_ready callers with Err.
  let w_err = Arc::new(Watcher::new(dir.url(""), WatchOptions::default()));
  let w_err_bg = Arc::clone(&w_err);
  let h_err = tokio::spawn(async move { w_err_bg.wait_ready().await });
  tokio::task::yield_now().await;
  w_err.emit_error(cordis_fs::FsError::new(FsErrorCode::PermissionDenied, Some(dir.url("")), "boom"));
  assert_eq!(h_err.await.unwrap().unwrap_err().code, FsErrorCode::PermissionDenied);

  let w_disp = Arc::new(Watcher::new(dir.url(""), WatchOptions::default()));
  let w_disp_bg = Arc::clone(&w_disp);
  let h_disp = tokio::spawn(async move { w_disp_bg.wait_ready().await });
  tokio::task::yield_now().await;
  w_disp.dispose();
  assert!(h_disp.await.unwrap().unwrap_err().message.contains("disposed"));
}

#[tokio::test]
async fn pinned_confined_local_fs_invalidates_on_root_and_ancestor_mutations() {
  let _hub_guard = watch_hub_lock().read().await;
  let parent = TestDir::new("pinned-conf-inval");
  let outside = TestDir::new("pinned-conf-outside");
  outside.write("data.txt", "outside-secret");
  parent.write("anc/root/data.txt", "v1");

  let root_path = parent.join("anc/root");
  let data_url = parent.url("anc/root/data.txt");
  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::confined(&root_path))).unwrap();

  // Warm pinned fast path and verify repeated reads/stats plus in-root churn stay valid.
  for _ in 0..8 {
    assert_eq!(fs.stat(&data_url).await.unwrap().size, 2);
    assert_eq!(fs.read_text(&data_url).await.unwrap(), "v1");
  }
  fs.write_file(parent.url("anc/root/ephemeral.txt"), "tmp").await.unwrap();
  fs.remove(parent.url("anc/root/ephemeral.txt")).await.unwrap();
  assert_eq!(fs.read_text(&data_url).await.unwrap(), "v1");

  // External rename + replacement of confinement root invalidates pinned handle.
  parent.write("anc/staging/data.txt", "v2-rotated");
  std::fs::rename(&root_path, parent.join("anc/root_old")).unwrap();
  std::fs::rename(parent.join("anc/staging"), &root_path).unwrap();
  wait_until("pinned rotated -> v2-rotated", || async { fs.read_text(&data_url).await.ok().as_deref() == Some("v2-rotated") }).await;

  // External deletion of confinement root fails closed with NotFound.
  std::fs::remove_dir_all(&root_path).unwrap();
  wait_until("pinned deleted -> NotFound", || async { fs.stat(&data_url).await.is_err_and(|e| e.code == FsErrorCode::NotFound) }).await;
  assert_err!(fs.read_text(&data_url).await, NotFound);

  // External symlink swap of root and ancestor directory both fail closed with InterceptDenied.
  #[cfg(unix)]
  {
    parent.write("anc/root/data.txt", "v3");
    wait_until("pinned recreated -> v3", || async { fs.read_text(&data_url).await.ok().as_deref() == Some("v3") }).await;
    assert_eq!(fs.read_text(&data_url).await.unwrap(), "v3");
    std::fs::remove_dir_all(&root_path).unwrap();
    parent.symlink(outside.path(), "anc/root");
    wait_until("pinned root symlink -> InterceptDenied", || async { fs.stat(&data_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
    assert_err!(fs.read_text(&data_url).await, InterceptDenied);

    std::fs::remove_file(&root_path).unwrap();
    parent.write("anc/root/data.txt", "v4");
    wait_until("pinned recreated -> v4", || async { fs.read_text(&data_url).await.ok().as_deref() == Some("v4") }).await;
    assert_eq!(fs.read_text(&data_url).await.unwrap(), "v4");
    std::fs::rename(parent.join("anc"), parent.join("anc_moved")).unwrap();
    parent.symlink(parent.join("anc_moved"), "anc");
    wait_until("pinned anc symlink -> InterceptDenied", || async { fs.stat(&data_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
    assert_err!(fs.read_text(&data_url).await, InterceptDenied);
  }

  // In-process LocalFs remove/rename targeting an ancestor eagerly evicts cached roots.
  let inproc = TestDir::new("inproc-ancestor-inval");
  inproc.write("parent/child/f.txt", "ok");
  let shared_local = Arc::new(LocalFs::new());
  let shared_fs = Fs::new();
  let _sg = shared_fs.mount("file:", shared_local.clone()).unwrap();
  let cfs = shared_fs.with_intercept(FsIntercept::allow(inproc.url("parent/child/").as_str(), FsPermissionSet::ALL)).unwrap();
  assert_eq!(cfs.read_text(inproc.url("parent/child/f.txt")).await.unwrap(), "ok");
  assert_eq!(format!("{shared_local:?}"), "LocalFs { cached_roots: 1 }");
  shared_fs.rename(inproc.url("parent"), inproc.url("parent_moved")).await.unwrap();
  assert_eq!(format!("{shared_local:?}"), "LocalFs { cached_roots: 0 }");
  assert_err!(cfs.stat(inproc.url("parent/child/f.txt")).await, NotFound);
}

#[tokio::test]
async fn confined_root_handles_queue_overflow_burst_and_cleans_up_watches() {
  let _hub_guard = watch_hub_lock().read().await;
  // 1. Real inotify queue overflow burst (> max_queued_events) falls back cleanly to dir_is_live.
  {
    let base = TestDir::new("watcher-overflow-rotate");
    let outside = TestDir::new("watcher-overflow-outside");
    outside.write("secret.txt", "outside-secret");
    base.write("root/target.txt", "before");
    base.write("next/target.txt", "after");
    let root = base.join("root");
    let target_url = base.url("root/target.txt");
    let fs = Fs::new();
    let _g = fs.mount("file:", Arc::new(LocalFs::confined(&root))).unwrap();
    assert_eq!(fs.read_text(&target_url).await.unwrap(), "before");

    // Generate enough create+remove events to overflow the kernel inotify queue when small.
    #[cfg(target_os = "linux")]
    let burst: usize = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events").ok().and_then(|s| s.trim().parse::<usize>().ok()).map_or(256, |cap| (cap / 2 + 64).min(9_000));
    #[cfg(not(target_os = "linux"))]
    let burst: usize = 256;

    let churn_file = root.join("churn.tmp");
    for _ in 0..burst {
      std::fs::File::create(&churn_file).unwrap();
      std::fs::remove_file(&churn_file).unwrap();
    }
    std::fs::rename(&root, base.join("root_old")).unwrap();
    std::fs::rename(base.join("next"), &root).unwrap();
    wait_until("overflow burst rotate -> after", || async { fs.read_text(&target_url).await.ok().as_deref() == Some("after") }).await;

    #[cfg(unix)]
    {
      std::fs::remove_dir_all(&root).unwrap();
      std::os::unix::fs::symlink(outside.path(), &root).unwrap();
      let secret_url = base.url("root/secret.txt");
      wait_until("overflow burst symlink -> InterceptDenied", || async { fs.read_text(&secret_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
      assert_err!(fs.stat(&secret_url).await, InterceptDenied);
    }
  }
}

#[tokio::test]
async fn temp_dir_policy_confinement_blocks_symlink_escapes_and_preserves_parent_policy() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("tempdir-confine-root");
  let outside = TestDir::new("tempdir-confine-outside");
  let outside_file = outside.write("secret.txt", "outside-secret");

  // Unconfined parent Fs: TempDir must still enforce real symlink confinement.
  let fs = local_fs();
  let td = fs.temp_dir(root.url("work-")).await.unwrap();
  let td_url = td.url().clone();
  let td_path = td_url.to_file_path().unwrap();

  td.file("inside.txt").unwrap().write("inside-ok").await.unwrap();
  assert_eq!(td.fs().read_text("inside.txt").await.unwrap(), "inside-ok");
  assert_err!(td.fs().read_text(outside.url("secret.txt")).await, InterceptDenied);

  let nested_td = td.temp_dir("nested-").await.unwrap();
  let nested_url = nested_td.url().clone();
  nested_td.file("leaf.txt").unwrap().write("leaf").await.unwrap();
  assert_eq!(nested_td.fs().read_text("leaf.txt").await.unwrap(), "leaf");
  nested_td.close().await.unwrap();
  assert!(!fs.exists(&nested_url).await.unwrap());

  let nested_tf = td.temp_file("f-").await.unwrap();
  let nested_tf_url = nested_tf.url().clone();
  nested_tf.write("tmp").await.unwrap();
  assert_eq!(nested_tf.read_text().await.unwrap(), "tmp");
  nested_tf.close().await.unwrap();
  assert!(!fs.exists(&nested_tf_url).await.unwrap());

  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(&outside_file, td_path.join("escape_file")).unwrap();
    std::os::unix::fs::symlink(outside.path(), td_path.join("escape_dir")).unwrap();

    let esc_ref = td.file("escape_file").unwrap();
    assert_err!(esc_ref.text().await, InterceptDenied);
    assert_err!(esc_ref.write("overwrite").await, InterceptDenied);
    assert_err!(esc_ref.open(OpenOptions::new().read(true)).await, InterceptDenied);

    assert_err!(td.fs().read_text("escape_file").await, InterceptDenied);
    assert_err!(td.fs().write_file("escape_file", "overwrite").await, InterceptDenied);
    assert_err!(td.fs().open("escape_file", OpenOptions::new().read(true)).await, InterceptDenied);
    assert_err!(td.fs().stat("escape_file").await, InterceptDenied);
    assert_err!(td.temp_dir("escape_dir/sub-").await, InterceptDenied);
    assert_err!(td.temp_file("escape_dir/sub-").await, InterceptDenied);

    assert_eq!(std::fs::read_to_string(&outside_file).unwrap(), "outside-secret");
  }

  // Parent removal authority allows TempDir::close() to remove the root cleanly.
  td.close().await.unwrap();
  assert!(!fs.exists(&td_url).await.unwrap());

  // Restricted parent FsPolicy must never be widened by TempDir.
  let wo_fs = fs.with_intercept(FsIntercept::allow(root.url("").as_str(), FsPermissionSet::WRITE)).unwrap();
  let wo_td = wo_fs.temp_dir(root.url("wo-")).await.unwrap();
  let wo_url = wo_td.url().clone();
  wo_td.file("data.txt").unwrap().write("write-only").await.unwrap();
  assert_err!(wo_td.file("data.txt").unwrap().text().await, InterceptDenied);
  assert_err!(wo_td.fs().read_text("data.txt").await, InterceptDenied);
  assert_err!(wo_td.fs().watch_async_with(wo_td.url(), WatchOptions::default()).await.map(|_| ()), InterceptDenied);
  wo_td.close().await.unwrap();
  assert!(!fs.exists(&wo_url).await.unwrap());

  let rw_fs = fs.with_intercept(FsIntercept::allow(root.url("").as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  let rw_td = rw_fs.temp_dir(root.url("rw-")).await.unwrap();
  let rw_url = rw_td.url().clone();
  rw_td.file("data.txt").unwrap().write("rw-ok").await.unwrap();
  assert_eq!(rw_td.file("data.txt").unwrap().text().await.unwrap(), "rw-ok");
  assert_err!(rw_td.fs().watch_async_with(rw_td.url(), WatchOptions::default()).await.map(|_| ()), InterceptDenied);
  rw_td.close().await.unwrap();
  assert!(!fs.exists(&rw_url).await.unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn local_temp_drop_offloads_on_current_thread_runtime_and_cleans_sync_on_non_tokio_thread() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("temp-drop-offload");
  let local = Arc::new(LocalFs::confined(root.path()));
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::clone(&local) as Arc<dyn FsProvider>).unwrap();

  // 1. LocalFs::remove_sync refuses inline blocking deletion when a Tokio runtime is active.
  let probe_url = root.url("remove-sync-probe.txt");
  fs.write_file(&probe_url, "keep").await.unwrap();
  assert!(local.remove_sync(&probe_url, false, &OpContext::unconfined()).is_none(), "LocalFs::remove_sync must return None inside an active Tokio runtime");
  assert!(fs.exists(&probe_url).await.unwrap());
  fs.remove(&probe_url).await.unwrap();

  // 2. Dropping a populated TempDir and TempFile on a single-threaded Tokio runtime offloads cleanup
  //    without blocking concurrent tasks on the same worker thread.
  let td = fs.temp_dir(root.url("populated-")).await.unwrap();
  let dropped_dir_url = td.url().clone();
  td.fs().mkdir_all("a/b/c/").await.unwrap();
  for i in 0..32 {
    td.file(format!("a/b/c/f-{i}.txt")).unwrap().write("payload").await.unwrap();
  }
  let tf = fs.temp_file(root.url("drop-file-")).await.unwrap();
  let dropped_file_url = tf.url().clone();
  tf.write("payload").await.unwrap();

  let (tick_tx, tick_rx) = oneshot::channel();
  let concurrent = tokio::spawn(async move {
    let _ = tick_tx.send(());
  });

  drop(td);
  drop(tf);

  tokio::time::timeout(Duration::from_secs(5), tick_rx).await.expect("concurrent task stalled").unwrap();
  concurrent.await.unwrap();
  wait_removed(&fs, &dropped_dir_url).await;
  wait_removed(&fs, &dropped_file_url).await;

  // 3. TempDir::close() and TempFile::close() deterministically delete before returning and disarm Drop.
  let td_close = fs.temp_dir(root.url("close-dir-")).await.unwrap();
  let td_close_url = td_close.url().clone();
  td_close.file("x.txt").unwrap().write("x").await.unwrap();
  td_close.close().await.unwrap();
  assert!(!fs.exists(&td_close_url).await.unwrap());

  let tf_close = fs.temp_file(root.url("close-file-")).await.unwrap();
  let tf_close_url = tf_close.url().clone();
  tf_close.write("y").await.unwrap();
  tf_close.close().await.unwrap();
  assert!(!fs.exists(&tf_close_url).await.unwrap());

  // 4. Dropping TempDir and TempFile on a non-Tokio sync thread removes local paths synchronously.
  let sync_td = fs.temp_dir(root.url("sync-dir-")).await.unwrap();
  let sync_dir_path = sync_td.url().to_file_path().unwrap();
  sync_td.file("nested.txt").unwrap().write("sync").await.unwrap();

  let sync_tf = fs.temp_file(root.url("sync-file-")).await.unwrap();
  let sync_file_path = sync_tf.url().to_file_path().unwrap();
  sync_tf.write("sync").await.unwrap();

  let join = std::thread::spawn(move || {
    drop(sync_td);
    drop(sync_tf);
    assert!(!sync_dir_path.exists(), "TempDir drop on non-Tokio thread must remove directory before returning");
    assert!(!sync_file_path.exists(), "TempFile drop on non-Tokio thread must remove file before returning");
  });
  tokio::task::spawn_blocking(move || join.join().unwrap()).await.unwrap();
}

#[tokio::test]
async fn temp_file_persist_and_noclobber_local() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::PersistError;

  let root = TestDir::new("temp-persist-local");
  let outside = TestDir::new("temp-persist-outside");
  let fs = Fs::new();
  let _local = fs.mount("file:///", Arc::new(LocalFs::confined(root.path()))).unwrap();
  #[cfg(feature = "memory")]
  let _mem = {
    let g = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
    fs.mkdir_all("memory:///dest/").await.unwrap();
    g
  };

  // 1. persist() creates destination and overwrites existing file atomically.
  let tf1 = fs.temp_file(root.url("stage-")).await.unwrap();
  let tf1_url = tf1.url().clone();
  tf1.write("v1").await.unwrap();
  let dest = root.url("target.txt");
  assert_eq!(tf1.persist(&dest).await.unwrap(), dest);
  assert!(!fs.exists(&tf1_url).await.unwrap());
  assert_eq!(fs.read_text(&dest).await.unwrap(), "v1");

  let tf2 = fs.temp_file(root.url("stage-")).await.unwrap();
  let tf2_url = tf2.url().clone();
  tf2.write("v2").await.unwrap();
  assert_eq!(tf2.persist(&dest).await.unwrap(), dest);
  assert!(!fs.exists(&tf2_url).await.unwrap());
  assert_eq!(fs.read_text(&dest).await.unwrap(), "v2");

  // 2. persist() and persist_noclobber() to self URL disarm without deleting.
  let tf_self = fs.temp_file(root.url("self-")).await.unwrap();
  let self_url = tf_self.url().clone();
  tf_self.write("keep-self").await.unwrap();
  assert_eq!(tf_self.persist(&self_url).await.unwrap(), self_url);
  assert_eq!(fs.read_text(&self_url).await.unwrap(), "keep-self");
  fs.remove(&self_url).await.unwrap();

  let tf_self_nc = fs.temp_file(root.url("self-nc-")).await.unwrap();
  let self_nc_url = tf_self_nc.url().clone();
  tf_self_nc.write("keep-self-nc").await.unwrap();
  assert_eq!(tf_self_nc.persist_noclobber(&self_nc_url).await.unwrap(), self_nc_url);
  assert_eq!(fs.read_text(&self_nc_url).await.unwrap(), "keep-self-nc");
  fs.remove(&self_nc_url).await.unwrap();

  // 3. persist_noclobber() fails with AlreadyExists on existing destination without clobbering,
  //    retains armed TempFile in PersistError, and succeeds on retry to a new destination.
  let tf_nc = fs.temp_file(root.url("nc-")).await.unwrap();
  let nc_tmp_url = tf_nc.url().clone();
  tf_nc.write("atomic-nc").await.unwrap();
  let err: PersistError = tf_nc.persist_noclobber(&dest).await.unwrap_err();
  assert_eq!(err.error.code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.read_text(&dest).await.unwrap(), "v2", "existing destination must remain intact");
  assert!(fs.exists(&nc_tmp_url).await.unwrap(), "temp file must remain intact on AlreadyExists");
  assert_eq!(err.file.read_text().await.unwrap(), "atomic-nc");

  let fresh = root.url("fresh.txt");
  assert_eq!(err.file.persist_noclobber(&fresh).await.unwrap(), fresh);
  assert!(!fs.exists(&nc_tmp_url).await.unwrap());
  assert_eq!(fs.read_text(&fresh).await.unwrap(), "atomic-nc");

  // 4. Cross-mount (LocalFs -> MemoryFs) persist() stages and commits; persist_noclobber() fails closed with NotSupported.
  #[cfg(feature = "memory")]
  {
    let tf_xm = fs.temp_file(root.url("xm-")).await.unwrap();
    let xm_tmp_url = tf_xm.url().clone();
    tf_xm.write("local-to-mem-1").await.unwrap();
    let xm_dest = fs.resolve("memory:///dest/file.txt").unwrap();
    assert_eq!(tf_xm.persist(&xm_dest).await.unwrap(), xm_dest);
    assert!(!fs.exists(&xm_tmp_url).await.unwrap());
    assert_eq!(fs.read_text(&xm_dest).await.unwrap(), "local-to-mem-1");

    let tf_xm_nc = fs.temp_file(root.url("xm-nc-")).await.unwrap();
    let xm_nc_tmp_url = tf_xm_nc.url().clone();
    tf_xm_nc.write("local-to-mem-2").await.unwrap();
    let xm_dest2 = fs.resolve("memory:///dest/file-2.txt").unwrap();
    let xm_err = tf_xm_nc.persist_noclobber(&xm_dest2).await.unwrap_err();
    assert_eq!(xm_err.error.code, FsErrorCode::NotSupported);
    assert!(!fs.exists(&xm_dest2).await.unwrap());
    assert!(fs.exists(&xm_nc_tmp_url).await.unwrap());
    drop(xm_err);
    wait_removed(&fs, &xm_nc_tmp_url).await;
  }

  // 5. Confinement boundary rejection and automatic cleanup when PersistError is converted/dropped.
  let tf_escape = fs.temp_file(root.url("escape-")).await.unwrap();
  let escape_tmp_url = tf_escape.url().clone();
  tf_escape.write("blocked").await.unwrap();
  let esc_err = tf_escape.persist(outside.url("pwn.txt")).await.unwrap_err();
  assert_eq!(esc_err.error.code, FsErrorCode::InterceptDenied);
  assert!(!outside.path().join("pwn.txt").exists());
  let fs_err: cordis_fs::FsError = esc_err.into();
  assert_eq!(fs_err.code, FsErrorCode::InterceptDenied);
  wait_removed(&fs, &escape_tmp_url).await;

  let tf_escape_nc = fs.temp_file(root.url("escape-nc-")).await.unwrap();
  let escape_nc_url = tf_escape_nc.url().clone();
  tf_escape_nc.write("blocked").await.unwrap();
  {
    let err = tf_escape_nc.persist_noclobber(outside.url("pwn-nc.txt")).await.unwrap_err();
    assert_eq!(err.error.code, FsErrorCode::InterceptDenied);
    assert!(!outside.path().join("pwn-nc.txt").exists());
  }
  wait_removed(&fs, &escape_nc_url).await;

  // 6. Symlink escape inside confined root is rejected for both persist() and persist_noclobber().
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(outside.path(), root.path().join("escape_link")).unwrap();
    let tf_sym = fs.temp_file(root.url("sym-")).await.unwrap();
    let sym_tmp_url = tf_sym.url().clone();
    tf_sym.write("no-escape").await.unwrap();
    let err = tf_sym.persist(root.url("escape_link/out.txt")).await.unwrap_err();
    assert_eq!(err.error.code, FsErrorCode::InterceptDenied);
    assert!(!outside.path().join("out.txt").exists());
    let err2 = err.file.persist_noclobber(root.url("escape_link/out-nc.txt")).await.unwrap_err();
    assert_eq!(err2.error.code, FsErrorCode::InterceptDenied);
    assert!(!outside.path().join("out-nc.txt").exists());
    drop(err2);
    wait_removed(&fs, &sym_tmp_url).await;
  }
}

#[cfg(unix)]
#[tokio::test]
async fn temp_file_and_mkdtemp_enforce_private_unix_modes() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::os::unix::fs::PermissionsExt as _;

  let root = TestDir::new("temp-private-modes");
  let fs_unconfined = local_fs();
  let fs_confined = Fs::new();
  let _g = fs_confined.mount("file:///", Arc::new(LocalFs::confined(root.path()))).unwrap();

  for (label, fs) in [("unconfined", &fs_unconfined), ("confined", &fs_confined)] {
    let tf = fs.temp_file(root.url(&format!("{label}-f-"))).await.unwrap();
    let tf_path = tf.url().to_file_path().unwrap();
    let tf_mode = std::fs::symlink_metadata(&tf_path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(tf_mode, 0o600, "{label} temp_file must have mode 0o600, got {tf_mode:#o}");
    tf.close().await.unwrap();

    let td_url = fs.mkdtemp(root.url(&format!("{label}-d-"))).await.unwrap();
    let td_path = td_url.to_file_path().unwrap();
    let td_mode = std::fs::symlink_metadata(&td_path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(td_mode, 0o700, "{label} mkdtemp must have mode 0o700, got {td_mode:#o}");
    fs.remove(&td_url).await.unwrap();
  }

  #[cfg(feature = "memory")]
  {
    let mem_fs = Fs::new();
    let _mg = mem_fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
    mem_fs.mkdir_all("memory:///tmp/").await.unwrap();
    let mtf = mem_fs.temp_file("memory:///tmp/f-").await.unwrap();
    assert_eq!(mem_fs.stat(mtf.url()).await.unwrap().mode, Some(0o600));
    mtf.close().await.unwrap();
    let mtd = mem_fs.mkdtemp("memory:///tmp/d-").await.unwrap();
    assert_eq!(mem_fs.stat(&mtd).await.unwrap().mode, Some(0o700));
  }
}

#[tokio::test]
async fn temp_file_cross_device_persist_and_noclobber_staging_sync_mode_and_cleanup() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::{
    BoxFuture, ByteStream, Capabilities, DirEntryStream, FileHandle, FileTimes, FsError, OpenOptions, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, WriteOptions, WriteResult,
  };
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  type FailWriteHook = Arc<Mutex<Option<Box<dyn Fn() + Send + Sync>>>>;

  struct TrackedHandle {
    inner: Box<dyn FileHandle>,
    sync_data_calls: Arc<AtomicUsize>,
    fail_write_hook: FailWriteHook,
    url: Url,
  }
  impl FileHandle for TrackedHandle {
    fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, FsResult<Vec<u8>>> {
      self.inner.read_at(offset, len)
    }
    fn write_at(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, FsResult<usize>> {
      let hook = self.fail_write_hook.lock().unwrap().take();
      if let Some(f) = hook {
        f();
        let url = self.url.clone();
        return Box::pin(async move { Err(FsError::new(FsErrorCode::Unknown, Some(url), "injected mid-copy write failure")) });
      }
      self.inner.write_at(offset, data)
    }
    fn truncate(&self, len: u64) -> BoxFuture<'_, FsResult<()>> {
      self.inner.truncate(len)
    }
    fn stat(&self) -> BoxFuture<'_, FsResult<Stats>> {
      self.inner.stat()
    }
    fn set_permissions(&self, mode: u32) -> BoxFuture<'_, FsResult<()>> {
      self.inner.set_permissions(mode)
    }
    fn set_times(&self, times: FileTimes) -> BoxFuture<'_, FsResult<()>> {
      self.inner.set_times(times)
    }
    fn sync_data(&self) -> BoxFuture<'_, FsResult<()>> {
      self.sync_data_calls.fetch_add(1, Ordering::AcqRel);
      self.inner.sync_data()
    }
    fn sync_all(&self) -> BoxFuture<'_, FsResult<()>> {
      self.inner.sync_all()
    }
    fn close(&self) -> BoxFuture<'_, FsResult<()>> {
      self.inner.close()
    }
  }

  struct CrossDeviceLocal {
    inner: LocalFs,
    src_prefix: String,
    dst_prefix: String,
    sync_data_calls: Arc<AtomicUsize>,
    parent_sync_calls: Arc<AtomicUsize>,
    staged_renames: Arc<AtomicUsize>,
    staged_hard_links: Arc<AtomicUsize>,
    fail_hard_link_not_supported: Arc<AtomicBool>,
    fail_write_hook: FailWriteHook,
  }
  impl CrossDeviceLocal {
    fn is_cross(&self, src: &Url, dst: &Url) -> bool {
      src.as_str().starts_with(&self.src_prefix) && dst.as_str().starts_with(&self.dst_prefix)
    }
  }
  impl FsProvider for CrossDeviceLocal {
    fn capabilities(&self) -> Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.inner.supported_ops()
    }
    fn is_confined(&self) -> bool {
      self.inner.is_confined()
    }
    fn read(&self, url: Url, o: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      self.inner.read(url, o, ctx)
    }
    fn write(&self, url: Url, b: ByteStream, o: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      self.inner.write(url, b, o, ctx)
    }
    fn write_bytes(&self, url: Url, d: Vec<u8>, o: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      self.inner.write_bytes(url, d, o, ctx)
    }
    fn rename(&self, src: Url, dst: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      if self.is_cross(&src, &dst) {
        return Box::pin(async move { Err(FsError::new(FsErrorCode::CrossesDevices, Some(src), "simulated EXDEV rename")) });
      }
      if src.as_str().starts_with(&self.dst_prefix) && dst.as_str().starts_with(&self.dst_prefix) {
        self.staged_renames.fetch_add(1, Ordering::AcqRel);
      }
      self.inner.rename(src, dst, ctx)
    }
    fn hard_link(&self, src: Url, dst: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      if self.is_cross(&src, &dst) {
        return Box::pin(async move { Err(FsError::new(FsErrorCode::CrossesDevices, Some(src), "simulated EXDEV hard_link")) });
      }
      if self.fail_hard_link_not_supported.load(Ordering::Acquire) {
        return Box::pin(async move { Err(FsError::new(FsErrorCode::NotSupported, Some(dst), "simulated EOPNOTSUPP hard_link")) });
      }
      if src.as_str().starts_with(&self.dst_prefix) && dst.as_str().starts_with(&self.dst_prefix) {
        self.staged_hard_links.fetch_add(1, Ordering::AcqRel);
      }
      self.inner.hard_link(src, dst, ctx)
    }
    fn remove(&self, url: Url, r: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.remove(url, r, ctx)
    }
    fn remove_sync(&self, url: &Url, r: bool, ctx: &OpContext) -> Option<FsResult<()>> {
      self.inner.remove_sync(url, r, ctx)
    }
    fn stat(&self, url: Url, f: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.inner.stat(url, f, ctx)
    }
    fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      self.inner.readdir(url, ctx)
    }
    fn mkdir(&self, url: Url, r: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.mkdir(url, r, ctx)
    }
    fn mkdir_with_mode(&self, url: Url, r: bool, m: Option<u32>, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.mkdir_with_mode(url, r, m, ctx)
    }
    fn sync_parent_dir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.parent_sync_calls.fetch_add(1, Ordering::AcqRel);
      self.inner.sync_parent_dir(url, ctx)
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.inner.realpath(url, ctx)
    }
    fn set_permissions(&self, url: Url, m: u32, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.set_permissions(url, m, ctx)
    }
    fn open(&self, url: Url, o: OpenOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<Box<dyn FileHandle>>> {
      let sync_data_calls = Arc::clone(&self.sync_data_calls);
      let fail_write_hook = Arc::clone(&self.fail_write_hook);
      let url_clone = url.clone();
      let fut = self.inner.open(url, o, ctx);
      Box::pin(async move {
        let inner = fut.await?;
        Ok(Box::new(TrackedHandle { inner, sync_data_calls, fail_write_hook, url: url_clone }) as Box<dyn FileHandle>)
      })
    }
  }

  let root = TestDir::new("temp-xdev");
  root.mkdir("src");
  root.mkdir("dst");
  let sync_data_calls = Arc::new(AtomicUsize::new(0));
  let parent_sync_calls = Arc::new(AtomicUsize::new(0));
  let staged_renames = Arc::new(AtomicUsize::new(0));
  let staged_hard_links = Arc::new(AtomicUsize::new(0));
  let fail_hard_link_not_supported = Arc::new(AtomicBool::new(false));
  let fail_write_hook: FailWriteHook = Arc::new(Mutex::new(None));

  let prov = Arc::new(CrossDeviceLocal {
    inner: LocalFs::confined(root.path()),
    src_prefix: root.url("src/").to_string(),
    dst_prefix: root.url("dst/").to_string(),
    sync_data_calls: Arc::clone(&sync_data_calls),
    parent_sync_calls: Arc::clone(&parent_sync_calls),
    staged_renames: Arc::clone(&staged_renames),
    staged_hard_links: Arc::clone(&staged_hard_links),
    fail_hard_link_not_supported: Arc::clone(&fail_hard_link_not_supported),
    fail_write_hook: Arc::clone(&fail_write_hook),
  });
  let fs = Fs::new();
  let _g = fs.mount("file:///", prov).unwrap();

  let assert_no_leftover_staged = || {
    let entries: Vec<_> = std::fs::read_dir(root.join("dst")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(!entries.iter().any(|n| n.starts_with(".cordis-persist-")), "leftover staged file in dst: {entries:?}");
  };

  // 1. Cross-device persist() stages in dst, calls sync_data, preserves mode, commits via rename, and fsyncs parent dir.
  let tf1 = fs.temp_file(root.url("src/p-")).await.unwrap();
  let tf1_url = tf1.url().clone();
  tf1.write("cross-persist-body").await.unwrap();
  #[cfg(unix)]
  fs.set_permissions(&tf1_url, 0o640).await.unwrap();
  let dst1 = root.url("dst/persisted.txt");
  assert_eq!(tf1.persist(&dst1).await.unwrap(), dst1);
  assert!(!fs.exists(&tf1_url).await.unwrap());
  assert_eq!(fs.read_text(&dst1).await.unwrap(), "cross-persist-body");
  assert_eq!(sync_data_calls.load(Ordering::Acquire), 1);
  assert_eq!(staged_renames.load(Ordering::Acquire), 1);
  assert!(parent_sync_calls.load(Ordering::Acquire) >= 1);
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::symlink_metadata(root.join("dst/persisted.txt")).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o640, "cross-device persist must preserve source mode");
  }
  assert_no_leftover_staged();

  // 2. Cross-device persist_noclobber() stages in dst, calls sync_data, preserves mode, and publishes atomically via hard_link.
  let tf2 = fs.temp_file(root.url("src/nc-")).await.unwrap();
  let tf2_url = tf2.url().clone();
  tf2.write("cross-nc-body").await.unwrap();
  #[cfg(unix)]
  fs.set_permissions(&tf2_url, 0o644).await.unwrap();
  let dst2 = root.url("dst/noclobber.txt");
  assert_eq!(tf2.persist_noclobber(&dst2).await.unwrap(), dst2);
  assert!(!fs.exists(&tf2_url).await.unwrap());
  assert_eq!(fs.read_text(&dst2).await.unwrap(), "cross-nc-body");
  assert_eq!(sync_data_calls.load(Ordering::Acquire), 2);
  assert_eq!(staged_hard_links.load(Ordering::Acquire), 1);
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::symlink_metadata(root.join("dst/noclobber.txt")).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o644, "cross-device persist_noclobber must preserve source mode");
  }
  assert_no_leftover_staged();

  // 3. Cross-device persist_noclobber() returns AlreadyExists without clobbering or leaving staged files.
  let tf3 = fs.temp_file(root.url("src/nc-dup-")).await.unwrap();
  let tf3_url = tf3.url().clone();
  tf3.write("clobber-attempt").await.unwrap();
  let err3 = tf3.persist_noclobber(&dst2).await.unwrap_err();
  assert_eq!(err3.error.code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.read_text(&dst2).await.unwrap(), "cross-nc-body");
  assert!(fs.exists(&tf3_url).await.unwrap());
  drop(err3);
  wait_removed(&fs, &tf3_url).await;
  assert_no_leftover_staged();

  // 4. Cross-device persist_noclobber() fails closed on NotSupported from destination hard_link, leaving target untouched.
  fail_hard_link_not_supported.store(true, Ordering::Release);
  let tf4 = fs.temp_file(root.url("src/nc-nosup-")).await.unwrap();
  let tf4_url = tf4.url().clone();
  tf4.write("no-hardlink").await.unwrap();
  let dst4 = root.url("dst/never-created.txt");
  let err4 = tf4.persist_noclobber(&dst4).await.unwrap_err();
  assert_eq!(err4.error.code, FsErrorCode::NotSupported);
  assert!(!fs.exists(&dst4).await.unwrap(), "target must remain untouched on NotSupported");
  assert!(fs.exists(&tf4_url).await.unwrap());
  drop(err4);
  wait_removed(&fs, &tf4_url).await;
  fail_hard_link_not_supported.store(false, Ordering::Release);
  assert_no_leftover_staged();

  // 5. Mid-copy failure removes only the staged sibling and never unlinks a concurrently created file at target.
  let race_path = root.join("dst/race-winner.txt");
  let race_path_hook = race_path.clone();
  *fail_write_hook.lock().unwrap() = Some(Box::new(move || {
    std::fs::write(&race_path_hook, "concurrent-winner").unwrap();
  }));
  let tf5 = fs.temp_file(root.url("src/race-")).await.unwrap();
  let tf5_url = tf5.url().clone();
  tf5.write("loser-payload").await.unwrap();
  let err5 = tf5.persist_noclobber(root.url("dst/race-winner.txt")).await.unwrap_err();
  assert_eq!(err5.error.code, FsErrorCode::Unknown);
  assert_eq!(std::fs::read_to_string(&race_path).unwrap(), "concurrent-winner", "mid-copy failure must never unlink concurrent target");
  assert!(fs.exists(&tf5_url).await.unwrap());
  drop(err5);
  wait_removed(&fs, &tf5_url).await;
  assert_no_leftover_staged();
}

#[cfg(unix)]
#[tokio::test]
async fn pinned_root_concurrent_cold_start_and_over_256_eviction_detects_root_swap() {
  let _hub_guard = watch_hub_lock().read().await;
  use futures_util::future::join_all;

  // 1. Concurrent cold-start opens on a pinned LocalFs::confined root must not detach the OnceLock winner.
  let base = TestDir::new("pinned-cold-start");
  let pinned_dir = base.mkdir("pinned");
  let outside_dir = base.mkdir("outside");
  base.write("pinned/secret.txt", "inside");
  base.write("outside/secret.txt", "outside");

  let fs = Fs::new();
  let _g = fs.mount("file:///", Arc::new(LocalFs::confined(&pinned_dir))).unwrap();
  let target = base.url("pinned/secret.txt");

  let results = join_all((0..8).map(|_| fs.read_text(&target))).await;
  for r in results {
    assert_eq!(r.unwrap(), "inside");
  }

  let backup = base.join("pinned_bak");
  std::fs::rename(&pinned_dir, &backup).unwrap();
  std::os::unix::fs::symlink(&outside_dir, &pinned_dir).unwrap();
  wait_until("swapped pinned root after concurrent cold start", || async { fs.read_text(&target).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;

  // 2. Inserting >256 sub-roots into RootCache must not evict or detach the active pinned root.
  let base2 = TestDir::new("pinned-over-256");
  let pinned2 = base2.mkdir("pinned");
  let outside2 = base2.mkdir("outside");
  base2.write("pinned/secret.txt", "inside-2");
  base2.write("outside/secret.txt", "outside-2");
  for i in 0..270 {
    base2.write(&format!("pinned/sub_{i:03}/f.txt"), "ok");
  }

  let fs2 = Fs::new();
  let _g2 = fs2.mount("file:///", Arc::new(LocalFs::confined(&pinned2))).unwrap();
  assert_eq!(fs2.read_text(base2.url("pinned/secret.txt")).await.unwrap(), "inside-2");

  for i in 0..270 {
    let sub_url = base2.url(&format!("pinned/sub_{i:03}/"));
    let scoped = fs2.with_intercept(FsIntercept::allow(sub_url.as_str(), FsPermissionSet::READ)).unwrap();
    assert_eq!(scoped.read_text(base2.url(&format!("pinned/sub_{i:03}/f.txt"))).await.unwrap(), "ok");
  }

  let backup2 = base2.join("pinned_bak");
  std::fs::rename(&pinned2, &backup2).unwrap();
  std::os::unix::fs::symlink(&outside2, &pinned2).unwrap();
  let secret2 = base2.url("pinned/secret.txt");
  wait_until("pinned root swap after >256 cache inserts", || async { fs2.read_text(&secret2).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
}

#[cfg(unix)]
#[tokio::test]
async fn watcher_confined_root_refresh_detects_swap_after_cache_eviction_detaches_handle() {
  use crate::common::{WatchHarness, wait_ready, watch_rx};

  let _hub_guard = watch_hub_lock().read().await;
  let base = TestDir::new("watcher-detach-refresh");
  let watched_dir = base.mkdir("watched");
  let outside_dir = base.mkdir("outside");
  base.mkdir("sentinel");
  base.write("watched/init.txt", "v1");
  base.write("outside/escaped.txt", "secret");
  for i in 0..270 {
    base.write(&format!("other_{i:03}/f.txt"), "ok");
  }

  let fs = local_fs();
  let watched_url = base.url("watched/");
  let scoped_watch = fs.with_intercept(FsIntercept::allow(watched_url.as_str(), FsPermissionSet::READ | FsPermissionSet::WATCH)).unwrap();
  let watcher = scoped_watch.watch_async_with(&watched_url, WatchOptions { recursive: false, debounce_ms: Some(0), ..Default::default() }).await.unwrap();
  let (mut ev_rx, _unsub_ev) = watch_rx(&watcher);
  wait_ready(&watcher).await;

  let mut sentinel = WatchHarness::start_exclusive(&fs, &base.url("sentinel/"), WatchOptions { recursive: false, debounce_ms: Some(0), ..Default::default() }).await;

  // Evict watched_dir from LocalFs's RootCache so detach_watch() runs on the ConfinedDir held by the watcher.
  for i in 0..270 {
    let other_url = base.url(&format!("other_{i:03}/"));
    let scoped_other = fs.with_intercept(FsIntercept::allow(other_url.as_str(), FsPermissionSet::READ)).unwrap();
    assert_eq!(scoped_other.read_text(base.url(&format!("other_{i:03}/f.txt"))).await.unwrap(), "ok");
  }

  // Swap watched_dir with a symlink to outside_dir, mutate inside the moved inode (which still has the OS watch),
  // and synchronize via the sentinel watcher without wall-clock sleeps.
  let backup = base.join("watched_bak");
  std::fs::rename(&watched_dir, &backup).unwrap();
  std::os::unix::fs::symlink(&outside_dir, &watched_dir).unwrap();
  std::fs::write(backup.join("stale_after_swap.txt"), "trigger").unwrap();
  std::fs::write(base.join("sentinel/done.txt"), "sync").unwrap();
  sentinel.expect(WatchEventKind::Create, "sentinel/done.txt").await;

  while let Ok(ev) = ev_rx.try_recv() {
    assert!(!ev.url.as_str().contains("stale_after_swap.txt"), "detached watcher handle failed to run dir_is_live on refresh and emitted stale event: {ev:?}");
    assert!(!ev.url.as_str().contains("escaped.txt"), "watcher leaked escaped file event: {ev:?}");
  }
  sentinel.dispose();
  watcher.dispose();
}

#[cfg(unix)]
struct RestorePermGuard {
  path: PathBuf,
  mode: u32,
}
#[cfg(unix)]
impl Drop for RestorePermGuard {
  fn drop(&mut self) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(self.mode));
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_walk_and_glob_continue_on_unreadable_subdir_with_exact_url() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

  let dir = TestDir::new("walk-unreadable");
  dir.write("root.txt", "root");
  dir.write("a_good/ok1.txt", "ok1");
  dir.write("b_denied/secret.txt", "secret");
  dir.write("c_good/ok2.txt", "ok2");
  let denied_dir = dir.join("b_denied");
  if std::fs::metadata(&denied_dir).unwrap().uid() == 0 {
    run_unprivileged_self_test("local_and_security::local_walk_and_glob_continue_on_unreadable_subdir_with_exact_url");
    return;
  }
  std::fs::set_permissions(&denied_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
  let _restore = RestorePermGuard { path: denied_dir, mode: 0o755 };
  let expected_err_url = dir.url("b_denied");
  let root_url = dir.url("");

  for (label, fs) in [("unconfined", local_fs()), ("confined", confined_local_fs(&root_url, FsPermissionSet::READ))] {
    let walk_items: Vec<_> = fs.walk(&root_url).collect().await;
    let walk_errs: Vec<_> = walk_items.iter().filter_map(|r| r.as_ref().err()).collect();
    let walk_ok: Vec<&str> = walk_items.iter().filter_map(|r| r.as_ref().ok().map(|e| e.relative_path.as_str())).collect();
    assert_eq!(walk_errs.len(), 1, "{label} walk errs: {walk_errs:?}");
    assert_eq!(walk_errs[0].code, FsErrorCode::PermissionDenied, "{label} walk err code");
    assert_eq!(walk_errs[0].url(), Some(&expected_err_url), "{label} walk err url must match failing subdir");
    for expected in ["root.txt", "a_good/ok1.txt", "c_good/ok2.txt"] {
      assert!(walk_ok.contains(&expected), "{label} walk missing {expected}: {walk_ok:?}");
    }

    let glob_items: Vec<_> = fs.glob(&root_url, ["**/*.txt"]).collect().await;
    let glob_errs: Vec<_> = glob_items.iter().filter_map(|r| r.as_ref().err()).collect();
    let glob_ok: Vec<&str> = glob_items.iter().filter_map(|r| r.as_ref().ok().map(|e| e.relative_path.as_str())).collect();
    assert_eq!(glob_errs.len(), 1, "{label} glob errs: {glob_errs:?}");
    assert_eq!(glob_errs[0].code, FsErrorCode::PermissionDenied, "{label} glob err code");
    assert_eq!(glob_errs[0].url(), Some(&expected_err_url), "{label} glob err url must match failing subdir");
    for expected in ["root.txt", "a_good/ok1.txt", "c_good/ok2.txt"] {
      assert!(glob_ok.contains(&expected), "{label} glob missing {expected}: {glob_ok:?}");
    }
  }
}

#[tokio::test]
async fn local_walk_root_init_errors_terminate_cleanly() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("walk-root-errors");
  let fs = local_fs();

  let missing_url = dir.url("does-not-exist/");
  let missing_items: Vec<_> = fs.walk(&missing_url).collect().await;
  assert_eq!(missing_items.len(), 1);
  let err = missing_items[0].as_ref().unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotFound);
  assert_eq!(err.url(), Some(&missing_url));

  let allowed_dir = dir.mkdir("allowed");
  let denied_dir = dir.mkdir("denied");
  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
  let denied_url = Url::from_directory_path(&denied_dir).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::READ)).unwrap();
  let denied_items: Vec<_> = scoped.walk(&denied_url).collect().await;
  assert_eq!(denied_items.len(), 1);
  let err = denied_items[0].as_ref().unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(err.url(), Some(&denied_url));
}

#[cfg(target_os = "linux")]
fn count_open_fds_under(root: &Path) -> usize {
  std::fs::read_dir("/proc/self/fd").into_iter().flatten().flatten().filter(|ent| std::fs::read_link(ent.path()).is_ok_and(|target| target.starts_with(root))).count()
}

#[tokio::test]
async fn local_walk_max_open_bounds_open_dir_handles_on_deep_tree() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::sync::atomic::AtomicUsize;

  let dir = TestDir::new("walk-max-open-32");
  let mut rel_chain = String::new();
  let mut expected_files = Vec::new();
  for level in 1..=32 {
    if !rel_chain.is_empty() {
      rel_chain.push('/');
    }
    rel_chain.push_str(&format!("d{level:02}"));
    if matches!(level, 1 | 8 | 16 | 24) {
      let sib = format!("{rel_chain}/z_sib_{level:02}/leaf.txt");
      dir.write(&sib, "sib");
      expected_files.push(sib);
    }
  }
  let deepest = format!("{rel_chain}/deep.txt");
  dir.write(&deepest, "deep");
  expected_files.push(deepest);
  dir.write("z_top_sib/top.txt", "top");
  expected_files.push("z_top_sib/top.txt".to_owned());

  let root_url = dir.url("");
  #[cfg(target_os = "linux")]
  let canon_root = std::fs::canonicalize(dir.path()).unwrap();

  for (label, fs, extra_root_fds) in [("unconfined", local_fs(), 0usize), ("confined", confined_local_fs(&root_url, FsPermissionSet::READ), 1usize)] {
    let _ = extra_root_fds;
    for max_open in [4usize, 1usize, 0usize] {
      let effective_max = max_open.max(1);
      let peak_fds = Arc::new(AtomicUsize::new(0));
      let peak_clone = Arc::clone(&peak_fds);
      #[cfg(target_os = "linux")]
      let root_for_cb = canon_root.clone();
      let mut opts = if max_open == 0 { WalkOptions { max_open: 0, ..Default::default() } } else { WalkOptions::default().max_open(max_open) };
      opts = opts.filter_entry(move |_| {
        #[cfg(target_os = "linux")]
        {
          let cur = count_open_fds_under(&root_for_cb);
          peak_clone.fetch_max(cur, Ordering::Relaxed);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = &peak_clone;
        true
      });
      let entries: Vec<_> = fs.walk_with(&root_url, opts).try_collect().await.unwrap();
      let rels: Vec<&str> = entries.iter().map(|e| e.relative_path.as_str()).collect();
      for exp in &expected_files {
        assert!(rels.contains(&exp.as_str()), "{label} max_open={max_open} missing {exp}");
      }
      #[cfg(target_os = "linux")]
      {
        let peak = peak_fds.load(Ordering::Relaxed);
        assert!(peak <= effective_max + extra_root_fds, "{label} max_open={max_open}: observed peak {peak} FDs > limit {}", effective_max + extra_root_fds);
      }
    }

    let globbed: Vec<_> = fs.glob_with(&root_url, ["**/*.txt"], WalkOptions::default().max_open(4)).try_collect().await.unwrap();
    let glob_rels: Vec<&str> = globbed.iter().map(|e| e.relative_path.as_str()).collect();
    for exp in &expected_files {
      assert!(glob_rels.contains(&exp.as_str()), "{label} glob max_open=4 missing {exp}");
    }
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_walk_max_open_reopens_across_symlink_jumps() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("walk-max-open-sym");
  dir.write("target/t1/t2/t3/t4/deep.txt", "deep");
  dir.write("target/t1/z_sib/sib.txt", "sib");
  dir.mkdir("work/a");
  dir.symlink(dir.join("target"), "work/a/jump");
  dir.write("work/a/z_after/after.txt", "after");
  dir.write("work/z_root/end.txt", "end");

  let conf_url = dir.url("");
  let walk_url = dir.url("work/");
  for (label, fs) in [("unconfined", local_fs()), ("confined", confined_local_fs(&conf_url, FsPermissionSet::READ))] {
    let opts = WalkOptions { follow_symlinks: true, ..Default::default() }.max_open(2);
    let entries: Vec<_> = fs.walk_with(&walk_url, opts).try_collect().await.unwrap();
    let rels: Vec<&str> = entries.iter().map(|e| e.relative_path.as_str()).collect();
    for exp in ["a/jump/t1/t2/t3/t4/deep.txt", "a/jump/t1/z_sib/sib.txt", "a/z_after/after.txt", "z_root/end.txt"] {
      assert!(rels.contains(&exp), "{label} missing {exp} in {rels:?}");
    }
  }
}

#[test]
fn is_temporary_file_handles_24_byte_utf8_boundaries_and_watcher_emit_event() {
  let span_8 = "aaaaaaaéaaaaaaaaaaaaaaa";
  let span_20 = ".cordis-aaaaaaaaaaaéaaa";
  assert_eq!(span_8.len(), 24);
  assert_eq!(span_20.len(), 24);
  assert!(!is_temporary_file(span_8));
  assert!(!is_temporary_file(span_20));

  for valid in [".cordis-0123456789ab.tmp", ".CoRdIs-0123aBcDeF89.TmP", ".CORDIS-abcdef012345.TMP"] {
    assert!(is_temporary_file(valid), "expected temp file: {valid}");
  }
  assert!(!is_temporary_file(".cordis-0123456789ag.tmp"));

  let watcher = Arc::new(Watcher::new(Url::parse("file:///tmp/watch/").unwrap(), WatchOptions::default()));
  let seen = Arc::new(std::sync::Mutex::new(Vec::<Url>::new()));
  let seen_cb = Arc::clone(&seen);
  let _unsub = watcher.on_event(move |ev| seen_cb.lock().expect("lock").push(ev.url));

  for name in [span_8, span_20, ".CoRdIs-0123aBcDeF89.TmP"] {
    let url = Url::parse(&format!("file:///tmp/watch/{name}")).unwrap();
    watcher.emit_event(WatchEvent { url, kind: WatchEventKind::Create, from_url: None });
  }
  let recorded = seen.lock().expect("lock");
  assert_eq!(recorded.len(), 2);
  assert!(recorded.iter().all(|u| !u.as_str().ends_with(".TmP")));
}

#[tokio::test]
async fn local_write_and_write_bytes_return_version_and_chain_if_match() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::{WriteSource, bytes_stream};

  let dir = TestDir::new("local-write-versions");
  let conf_url = dir.url("");

  for (label, fs) in [("unconfined", local_fs()), ("confined", confined_local_fs(&conf_url, FsPermissionSet::ALL))] {
    for (mode, atomic) in [("non-atomic", false), ("atomic", true)] {
      // 1. write_bytes returns version matching stat().version and chains if_match.
      let u_bytes = dir.url(&format!("{label}_{mode}_bytes.txt"));
      let r1 = fs.write_file_with(&u_bytes, b"v1".to_vec(), WriteOptions { atomic, ..Default::default() }).await.unwrap();
      let v1 = r1.version.expect("write_bytes must return a version token");
      assert_eq!(fs.stat(&u_bytes).await.unwrap().version.as_deref(), Some(v1.as_str()), "{label}/{mode} write_bytes version mismatch");

      let r2 = fs.write_file_with(&u_bytes, b"v2-longer".to_vec(), WriteOptions { atomic, if_match: Some(v1.clone()), ..Default::default() }).await.unwrap();
      let v2 = r2.version.expect("chained write_bytes must return updated version");
      assert_eq!(fs.stat(&u_bytes).await.unwrap().version.as_deref(), Some(v2.as_str()));
      assert_ne!(v1, v2);

      let stale = fs.write_file_with(&u_bytes, b"v3".to_vec(), WriteOptions { atomic, if_match: Some(v1), ..Default::default() }).await.unwrap_err();
      assert_eq!(stale.code, FsErrorCode::VersionMismatch, "{label}/{mode} stale write_bytes if_match should fail");

      // 2. streaming write returns version matching stat().version and chains if_match.
      let u_stream = dir.url(&format!("{label}_{mode}_stream.txt"));
      let sr1 = fs.write_file_with(&u_stream, WriteSource::Stream(bytes_stream(b"s1".to_vec())), WriteOptions { atomic, ..Default::default() }).await.unwrap();
      let sv1 = sr1.version.expect("streaming write must return a version token");
      assert_eq!(fs.stat(&u_stream).await.unwrap().version.as_deref(), Some(sv1.as_str()), "{label}/{mode} stream write version mismatch");

      let sr2 = fs.write_file_with(&u_stream, WriteSource::Stream(bytes_stream(b"s2-longer".to_vec())), WriteOptions { atomic, if_match: Some(sv1.clone()), ..Default::default() }).await.unwrap();
      let sv2 = sr2.version.expect("chained streaming write must return updated version");
      assert_eq!(fs.stat(&u_stream).await.unwrap().version.as_deref(), Some(sv2.as_str()));
      assert_ne!(sv1, sv2);

      let stale_s = fs.write_file_with(&u_stream, WriteSource::Stream(bytes_stream(b"s3".to_vec())), WriteOptions { atomic, if_match: Some(sv1), ..Default::default() }).await.unwrap_err();
      assert_eq!(stale_s.code, FsErrorCode::VersionMismatch, "{label}/{mode} stale stream write if_match should fail");
    }
  }
}

#[tokio::test]
async fn local_temp_file_builder_suffix_permissions_and_keep() {
  use cordis_fs::TempFileBuilder;

  let dir = TestDir::new("local-temp-builder");
  let fs = local_fs();
  let base_url = dir.url("");

  // 1. Temp file with suffix + custom Unix permissions + default cleanup.
  let tf = fs.temp_file_with(&base_url, &TempFileBuilder::new().prefix("app-").suffix(".toml").rand_bytes(6).permissions(0o640)).await.unwrap();
  let tf_url = tf.url().clone();
  let tf_path = tf_url.to_file_path().unwrap();
  assert!(tf_path.file_name().unwrap().to_str().unwrap().ends_with(".toml"));
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::symlink_metadata(&tf_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "expected custom file mode 0o640, got {mode:#o}");
  }
  tf.close().await.unwrap();
  assert!(!tf_path.exists());

  // 2. Temp dir with suffix + custom Unix permissions + keep(true).
  let td = fs.temp_dir_with(&base_url, &TempFileBuilder::new().prefix("work-").suffix(".tmpd").permissions(0o750).keep(true)).await.unwrap();
  let td_path = td.url().to_file_path().unwrap();
  assert!(td_path.file_name().unwrap().to_str().unwrap().ends_with(".tmpd"));
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::symlink_metadata(&td_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o750, "expected custom dir mode 0o750, got {mode:#o}");
  }
  drop(td);
  assert!(td_path.exists(), "keep(true) must preserve local temp dir on drop");
}

#[tokio::test]
async fn path_confinement_helper_boundaries() {
  let _hub_guard = watch_hub_lock().read().await;
  // 1. normalize_confined_rel_path boundaries: empty, CurDir, internal ParentDir, exact pop-to-empty, escapes, absolute.
  assert_eq!(normalize_confined_rel_path(Path::new("")), Some(PathBuf::new()));
  assert_eq!(normalize_confined_rel_path(Path::new(".")), Some(PathBuf::new()));
  assert_eq!(normalize_confined_rel_path(Path::new("./a/./b/../c")), Some(PathBuf::from("a/c")));
  assert_eq!(normalize_confined_rel_path(Path::new("a/b/../..")), Some(PathBuf::new()));
  for escaping in ["..", "../a", "a/../..", "a/b/../../../c", "/abs", "/abs/path"] {
    assert_eq!(normalize_confined_rel_path(Path::new(escaping)), None, "expected None for {escaping:?}");
  }

  // 2. has_traversal_or_abs boundaries.
  for bad in ["..", "../x", "a/../b", "a/b/..", "/", "/abs", "/a/b"] {
    assert!(has_traversal_or_abs(Path::new(bad)), "expected traversal/abs for {bad:?}");
  }
  for ok in ["", ".", "./a", "a/b.txt", "a/..hidden", "a/file..name"] {
    assert!(!has_traversal_or_abs(Path::new(ok)), "expected safe relative path for {ok:?}");
  }

  // 3. non_empty_parent, parent_dir_or_dot, resolve_relative_path boundaries.
  assert_eq!(non_empty_parent(Path::new("")), None);
  assert_eq!(non_empty_parent(Path::new("file.txt")), None);
  assert_eq!(non_empty_parent(Path::new("dir/file.txt")), Some(Path::new("dir")));
  assert_eq!(parent_dir_or_dot(Path::new("file.txt")), Path::new("."));
  assert_eq!(parent_dir_or_dot(Path::new("dir/file.txt")), Path::new("dir"));
  assert_eq!(resolve_relative_path(Path::new("/base"), "rel/a.txt"), PathBuf::from("/base/rel/a.txt"));
  assert_eq!(resolve_relative_path(Path::new("/base"), "/abs/a.txt"), PathBuf::from("/abs/a.txt"));

  // 4. canonicalize_confined & canonicalize_under_canon_root: allow_equal, sibling prefix collision, missing base/target, symlink escape.
  let parent = TestDir::new("confine-boundaries");
  let base = parent.mkdir("root");
  let sibling = parent.mkdir("root2");
  let inside = parent.write("root/sub/ok.txt", "ok");
  let sibling_file = parent.write("root2/evil.txt", "evil");

  assert_eq!(canonicalize_confined(&base, &inside, false).unwrap(), std::fs::canonicalize(&inside).unwrap());
  assert_eq!(canonicalize_confined(&base, &base, true).unwrap(), std::fs::canonicalize(&base).unwrap());
  assert!(matches!(canonicalize_confined(&base, &base, false), Err(ConfineError::Escapes)));
  assert!(matches!(canonicalize_confined(&base, &sibling, true), Err(ConfineError::Escapes)));
  assert!(matches!(canonicalize_confined(&base, &sibling_file, true), Err(ConfineError::Escapes)));
  assert!(matches!(canonicalize_confined(&parent.join("missing-base"), &inside, true), Err(ConfineError::BaseIo(_))));
  assert!(matches!(canonicalize_confined(&base, &parent.join("root/missing.txt"), true), Err(ConfineError::TargetIo(_))));

  let canon_base = std::fs::canonicalize(&base).unwrap();
  assert!(matches!(canonicalize_under_canon_root(&canon_base, &base, false), Err(ConfineError::Escapes)));
  assert_eq!(canonicalize_under_canon_root(&canon_base, &base, true).unwrap(), canon_base);

  #[cfg(unix)]
  {
    let esc_link = parent.symlink(&sibling_file, "root/esc.txt");
    assert!(matches!(canonicalize_confined(&base, &esc_link, true), Err(ConfineError::Escapes)));
    let dangling = parent.symlink(parent.join("root2/nonexistent.txt"), "root/dangling.txt");
    assert_eq!(canonicalize_best_effort(&dangling), None);
  }

  // 5. canonicalize_best_effort for existing & non-existing nested descendant.
  let missing_nested = base.join("new_dir/./leaf.txt");
  assert_eq!(canonicalize_best_effort(&missing_nested), Some(canon_base.join("new_dir/leaf.txt")));

  // 6. LocalFs rejects null bytes (%00) in URLs rather than accessing truncated OS paths.
  let fs = confined_local_fs(&parent.url("root/"), FsPermissionSet::ALL);
  let nul_url = Url::parse(&format!("{}bad%00name.txt", parent.url("root/"))).unwrap();
  for err in [fs.stat(&nul_url).await.unwrap_err(), fs.read_bytes(&nul_url).await.unwrap_err(), fs.write_file(&nul_url, "nope").await.unwrap_err()] {
    assert!(matches!(err.code, FsErrorCode::InvalidPath | FsErrorCode::Unknown), "unexpected error code for NUL URL: {err:?}");
    let msg = err.message.to_ascii_lowercase();
    assert!(msg.contains("nul") || msg.contains("invalid argument") || msg.contains("invalid file url"), "unexpected error message for NUL URL: {}", err.message);
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_fs_mkdir_with_mode_single_recursive_and_masking() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::MkdirOptions;

  async fn exercise_mkdir_mode(dir: &TestDir, fs: &Fs) {
    // Single directory with mode: Some(0o700)
    let single_priv = dir.url("single_priv");
    fs.mkdir_with(&single_priv, MkdirOptions { recursive: false, mode: Some(0o700) }).await.unwrap();
    let single_priv_mode = fs.stat(&single_priv).await.unwrap().mode.expect("unix dir mode");
    assert_eq!(single_priv_mode & 0o7777, 0o700);

    // Single directory with mode: None (uses default OS permissions)
    let single_default = dir.url("single_default");
    fs.mkdir_with(&single_default, MkdirOptions { recursive: false, mode: None }).await.unwrap();
    let single_default_st = fs.stat(&single_default).await.unwrap();
    assert_eq!(single_default_st.entry_type, EntryType::Directory);
    assert_eq!(single_default_st.mode.expect("unix dir mode") & 0o700, 0o700);

    // Single directory with high bits outside 0o7777 masked off
    let single_masked = dir.url("single_masked");
    fs.mkdir_with(&single_masked, MkdirOptions { recursive: false, mode: Some(0o17_0700) }).await.unwrap();
    let single_masked_mode = fs.stat(&single_masked).await.unwrap().mode.expect("unix dir mode");
    assert_eq!(single_masked_mode & 0o7777, 0o700);

    // Recursive directory creation with mode: Some(0o700); pre-existing parent keeps its mode
    let existing = dir.url("existing");
    fs.mkdir_with(&existing, MkdirOptions { recursive: false, mode: Some(0o755) }).await.unwrap();
    let existing_before = fs.stat(&existing).await.unwrap().mode.expect("unix dir mode");
    fs.mkdir_with(dir.url("existing/mid/leaf"), MkdirOptions { recursive: true, mode: Some(0o700) }).await.unwrap();
    assert_eq!(fs.stat(&existing).await.unwrap().mode.expect("unix dir mode"), existing_before);
    assert_eq!(fs.stat(dir.url("existing/mid")).await.unwrap().mode.expect("unix dir mode") & 0o7777, 0o700);
    assert_eq!(fs.stat(dir.url("existing/mid/leaf")).await.unwrap().mode.expect("unix dir mode") & 0o7777, 0o700);

    // Recursive directory creation with mode: None
    fs.mkdir_with(dir.url("rec_default/a/b"), MkdirOptions { recursive: true, mode: None }).await.unwrap();
    assert_eq!(fs.stat(dir.url("rec_default/a/b")).await.unwrap().entry_type, EntryType::Directory);

    // Recursive directory creation with 0o7777 bit masking
    fs.mkdir_with(dir.url("rec_masked/mid/leaf"), MkdirOptions { recursive: true, mode: Some(0o20_0700) }).await.unwrap();
    assert_eq!(fs.stat(dir.url("rec_masked")).await.unwrap().mode.expect("unix dir mode") & 0o7777, 0o700);
    assert_eq!(fs.stat(dir.url("rec_masked/mid")).await.unwrap().mode.expect("unix dir mode") & 0o7777, 0o700);
    assert_eq!(fs.stat(dir.url("rec_masked/mid/leaf")).await.unwrap().mode.expect("unix dir mode") & 0o7777, 0o700);
  }

  let unconfined_dir = TestDir::new("mkdir-mode-unconfined");
  exercise_mkdir_mode(&unconfined_dir, &local_fs()).await;

  let confined_dir = TestDir::new("mkdir-mode-confined");
  let confined = confined_local_fs(&confined_dir.url(""), FsPermissionSet::ALL);
  exercise_mkdir_mode(&confined_dir, &confined).await;
}

#[cfg(unix)]
#[tokio::test]
async fn confined_chained_symlink_escape_blocked_on_symlink_and_read_link() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("chained-sym-root");
  let outside = TestDir::new("chained-sym-out");
  outside.write("secret.txt", "top-secret");
  root.mkdir("a/b/c");
  root.mkdir("sub");

  let fs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);

  // Valid in-root symlinks that land at confinement root.
  fs.symlink("../..", root.url("a/b/hop")).await.unwrap();
  let canon_root = std::fs::canonicalize(root.path()).unwrap();
  fs.symlink(canon_root.to_string_lossy().as_ref(), root.url("sub/abs_hop")).await.unwrap();

  // Chained relative and absolute symlinks attempting to traverse above root via hop/.. must be denied.
  assert_err!(fs.symlink("hop/..", root.url("a/b/esc_rel")).await, InterceptDenied);
  assert_err!(fs.symlink("hop/../../secret.txt", root.url("a/b/esc_rel2")).await, InterceptDenied);
  assert_err!(fs.symlink(format!("{}/sub/abs_hop/..", canon_root.display()), root.url("sub/esc_abs")).await, InterceptDenied);
  assert_err!(fs.symlink("missing/../hop/..", root.url("a/b/esc_after_missing")).await, InterceptDenied);

  // Chained symlinks that stay inside root (including dangling targets) are permitted.
  fs.symlink("hop/a/b/ok.txt", root.url("a/b/valid_chain")).await.unwrap();
  assert_eq!(fs.read_link(root.url("a/b/valid_chain")).await.unwrap(), "hop/a/b/ok.txt");
  fs.symlink("hop/nonexistent/deep/../ok", root.url("a/b/valid_dangling")).await.unwrap();

  // Pre-existing on-disk chained escape symlink must also be blocked on read_link().
  root.symlink("hop/..", "a/b/pre_existing_esc");
  assert_err!(fs.read_link(root.url("a/b/pre_existing_esc")).await, InterceptDenied);
}

#[tokio::test(flavor = "current_thread")]
async fn watch_async_convenience_and_nonblocking_local_handle_unlock_close() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("watch-async-unlock-close");
  let fs = local_fs();
  let w = fs.watch_async(dir.url("")).await.unwrap();
  let (mut rx, _unsub) = crate::common::watch_rx(&w);
  crate::common::wait_ready(&w).await;
  dir.write("probe.txt", "hi");
  assert!(
    next_matching_event(&mut rx, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/probe.txt")).await.is_some(),
    "watch_async missed file creation event"
  );
  w.dispose();

  // Verify unlock(), close(), and Drop on LocalFileHandle release locks without stalling a current_thread runtime.
  let lock_url = dir.url("lock.bin");
  let opts = OpenOptions::new().read(true).write(true).create(true);
  let a = fs.open(&lock_url, opts.clone()).await.unwrap();
  let b = fs.open(&lock_url, opts.clone()).await.unwrap();
  a.lock().await.unwrap();
  let b_wait = b.clone();
  let waiter = tokio::spawn(async move { b_wait.lock().await.unwrap() });
  tokio::task::yield_now().await;
  a.unlock().await.unwrap();
  tokio::time::timeout(Duration::from_secs(5), waiter).await.expect("unlock handoff timed out").unwrap();
  b.close().await.unwrap();

  let c = fs.open(&lock_url, opts).await.unwrap();
  c.lock().await.unwrap();
  let a_wait = a.clone();
  let drop_waiter = tokio::spawn(async move { a_wait.lock().await.unwrap() });
  tokio::task::yield_now().await;
  drop(c);
  tokio::time::timeout(Duration::from_secs(5), drop_waiter).await.expect("drop handoff timed out").unwrap();
  a.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn mkdir_with_symlink_target_and_restrictive_mode_edges() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::MkdirOptions;
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

  // 1. Symlink target edges (existing symlink to dir, dangling symlink, symlink intermediate component).
  let conf_dir = TestDir::new("mkdir-sym-confined");
  if std::fs::metadata(conf_dir.path()).unwrap().uid() == 0 {
    run_unprivileged_self_test("local_and_security::mkdir_with_symlink_target_and_restrictive_mode_edges");
    return;
  }
  conf_dir.mkdir("real_dir");
  conf_dir.symlink("real_dir", "link_to_dir");
  conf_dir.symlink("no_such_target", "dangling_link");
  let conf_fs = confined_local_fs(&conf_dir.url(""), FsPermissionSet::ALL);

  for (rel, recursive) in [("link_to_dir", false), ("link_to_dir", true), ("dangling_link", false), ("dangling_link", true), ("link_to_dir/child", false), ("link_to_dir/child/deep", true)] {
    assert_err!(
      conf_fs.mkdir_with(conf_dir.url(rel), MkdirOptions { recursive, mode: Some(0o700) }).await,
      InterceptDenied,
      "confined mkdir_with({rel}, recursive={recursive}) must reject symlink component"
    );
  }

  let unconf_dir = TestDir::new("mkdir-sym-unconfined");
  unconf_dir.mkdir("real_dir");
  unconf_dir.symlink("real_dir", "link_to_dir");
  unconf_dir.symlink("no_such_target", "dangling_link");
  let unconf_fs = local_fs();
  assert_err!(unconf_fs.mkdir_with(unconf_dir.url("link_to_dir"), MkdirOptions { recursive: false, mode: Some(0o700) }).await, AlreadyExists);
  assert_err!(unconf_fs.mkdir_with(unconf_dir.url("dangling_link"), MkdirOptions { recursive: false, mode: Some(0o700) }).await, AlreadyExists);
  assert_err!(unconf_fs.mkdir_with(unconf_dir.url("dangling_link"), MkdirOptions { recursive: true, mode: Some(0o700) }).await, AlreadyExists);

  // 2. Restrictive mode edges (0o500 and 0o000) in both unconfined and confined modes.
  for (label, is_confined) in [("unconfined", false), ("confined", true)] {
    let dir = TestDir::new(&format!("mkdir-restrictive-{label}"));
    let fs = if is_confined { confined_local_fs(&dir.url(""), FsPermissionSet::ALL) } else { local_fs() };

    let ro_url = dir.url("mode_500");
    fs.mkdir_with(&ro_url, MkdirOptions { recursive: false, mode: Some(0o500) }).await.unwrap();
    assert_eq!(fs.stat(&ro_url).await.unwrap().mode.unwrap() & 0o777, 0o500, "{label}: 0o500 mode mismatch");

    let zero_url = dir.url("mode_000");
    fs.mkdir_with(&zero_url, MkdirOptions { recursive: false, mode: Some(0o000) }).await.unwrap();
    assert_eq!(fs.stat(&zero_url).await.unwrap().mode.unwrap() & 0o777, 0o000, "{label}: 0o000 mode mismatch");

    // Recursive mkdir with mode 0o000 on a multi-level path fails when descending into the 0o000 parent.
    let rec_zero = dir.url("rec_000/child");
    let rec_res = fs.mkdir_with(&rec_zero, MkdirOptions { recursive: true, mode: Some(0o000) }).await;

    // Restore owner rwx before asserting so TempDir cleanup succeeds deterministically.
    for rel in ["mode_500", "mode_000", "rec_000"] {
      let p = dir.join(rel);
      if p.exists() {
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700));
      }
    }
    let err = rec_res.expect_err(&format!("{label}: descending into 0o000 dir must fail with PermissionDenied"));
    assert_eq!(err.code, FsErrorCode::PermissionDenied, "{label}: expected PermissionDenied descending into 0o000 dir");
  }
}

#[cfg(unix)]
#[tokio::test]
async fn sync_parent_dir_propagates_reopen_and_sync_errors() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

  let dir = TestDir::new("sync-parent-dir-errors");
  if std::fs::metadata(dir.path()).unwrap().uid() == 0 {
    run_unprivileged_self_test("local_and_security::sync_parent_dir_propagates_reopen_and_sync_errors");
    return;
  }
  dir.mkdir("ok");
  dir.mkdir("outside");
  dir.mkdir("locked");
  dir.symlink("outside", "sym_dir");

  let confined = LocalFs::confined(dir.path());
  let ctx = OpContext::unconfined();

  // 1. Existing parent directory succeeds.
  confined.sync_parent_dir(dir.url("ok/file.txt"), &ctx).await.expect("existing parent dir should sync cleanly");

  // 2. Missing relative parent directory propagates NotFound instead of silently returning Ok(()).
  let missing_err = confined.sync_parent_dir(dir.url("missing_sub/file.txt"), &ctx).await.expect_err("missing parent dir must return error");
  assert_eq!(missing_err.code, FsErrorCode::NotFound);

  // 3. Symlink parent directory under confinement propagates InterceptDenied.
  let sym_err = confined.sync_parent_dir(dir.url("sym_dir/file.txt"), &ctx).await.expect_err("symlink parent dir must fail under confinement");
  assert_eq!(sym_err.code, FsErrorCode::InterceptDenied);

  // 4. Unreadable 0o000 parent directory propagates PermissionDenied.
  let locked_path = dir.join("locked");
  std::fs::set_permissions(&locked_path, std::fs::Permissions::from_mode(0o000)).unwrap();
  let locked_res = confined.sync_parent_dir(dir.url("locked/file.txt"), &ctx).await;
  std::fs::set_permissions(&locked_path, std::fs::Permissions::from_mode(0o700)).unwrap();
  let err = locked_res.expect_err("0o000 parent dir must fail with PermissionDenied");
  assert_eq!(err.code, FsErrorCode::PermissionDenied);
}

#[tokio::test]
async fn local_watch_and_resolve_watch_url_guard_tokio_runtime_threads() {
  let _guard = watch_hub_lock().read().await;
  let dir = TestDir::new("local-watch-async-guard");
  dir.mkdir("a");
  let a_url = dir.url("a/");
  let local = LocalFs::new();

  // 1. Direct LocalFs::watch() and LocalFs::resolve_watch_url_with_policy() reject Tokio runtime threads.
  let w_direct = Arc::new(Watcher::new(a_url.clone(), WatchOptions { debounce_ms: Some(0), ..Default::default() }));
  let direct_err = local.watch(w_direct).err().expect("LocalFs::watch must reject Tokio thread");
  assert_eq!(direct_err.code, FsErrorCode::NotSupported);
  assert!(direct_err.message.contains("Fs::watch_async()") && direct_err.message.contains("non-Tokio thread"), "unexpected guard_sync_watch message: {}", direct_err.message);
  assert_eq!(local.resolve_watch_url_with_policy(&a_url, None).expect("LocalFs returns Some").expect_err("resolve_watch_url_with_policy must reject Tokio thread").code, FsErrorCode::NotSupported);

  // 2. Synchronous Fs::watch() on a LocalFs mount rejects Tokio runtime threads in favor of Fs::watch_async().
  let fs = Fs::new();
  let _m1 = fs.mount("file://", Arc::new(LocalFs::new())).unwrap();
  assert_eq!(fs.watch(&a_url).err().expect("Fs::watch on LocalFs must reject Tokio thread").code, FsErrorCode::NotSupported);

  // 3. Off-runtime calls succeed.
  {
    let l = local.clone();
    let u = a_url.clone();
    let resolved = watch_off_runtime(move || l.resolve_watch_url_with_policy(&u, None).unwrap()).unwrap();
    assert_eq!(resolved, dir.url("a"));
  }

  // 4. Fs::watch_async() succeeds on the Tokio runtime thread and delivers events.
  let w = fs.watch_async_with(&a_url, WatchOptions { debounce_ms: Some(0), ..Default::default() }).await.unwrap();
  let (mut rx, _unsub) = crate::common::watch_rx(&w);
  crate::common::wait_ready(&w).await;

  // 5. Fs::reroute_watchers() triggered from a Tokio runtime thread offloads LocalFs remounts cleanly.
  let _m2 = fs.mount(a_url.as_str(), Arc::new(LocalFs::new())).unwrap();
  wait_until("remounted watcher receives event", || {
    let probe = dir.join("a/after_remount.txt");
    let _ = std::fs::write(&probe, "ok");
    let found = rx.try_recv().is_ok();
    async move { found }
  })
  .await;
  w.dispose();
}

#[tokio::test]
async fn exclusive_atomic_writes_concurrent_symlink_refusal_and_no_temp_leaks() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("exclusive-atomic-writes");
  let assert_no_temp_files = |dir: &Path| {
    let temps: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|name| is_temporary_file(name)).collect();
    assert!(temps.is_empty(), "leftover temp files in {}: {temps:?}", dir.display());
  };

  // 1. Concurrent write_file_atomic_nofollow(..., force = false): exactly one writer succeeds and no temp files remain.
  {
    let sub = root.join("nofollow_race");
    std::fs::create_dir_all(&sub).unwrap();
    let target = sub.join("secret.key");
    const WRITERS: usize = 8;
    let barrier = Arc::new(std::sync::Barrier::new(WRITERS));
    let mut handles = Vec::with_capacity(WRITERS);
    for id in 0..WRITERS {
      let b = Arc::clone(&barrier);
      let p = target.clone();
      handles.push(std::thread::spawn(move || {
        let payload = format!("writer-{id}");
        b.wait();
        cordis_fs::write_file_atomic_nofollow(&p, payload.as_bytes(), 0o600, "secret key", false).map(|()| payload)
      }));
    }
    let mut winners = Vec::new();
    let mut losers = Vec::new();
    for h in handles {
      match h.join().unwrap() {
        Ok(payload) => winners.push(payload),
        Err(err) => losers.push(err),
      }
    }
    assert_eq!(winners.len(), 1, "expected exactly 1 exclusive nofollow winner, got {winners:?}");
    assert_eq!(losers.len(), WRITERS - 1);
    for err in &losers {
      assert!(err.contains("refusing to overwrite existing secret key"), "unexpected loser error: {err}");
    }
    assert_eq!(std::fs::read_to_string(&target).unwrap(), winners[0]);
    assert_no_temp_files(&sub);
  }

  // 2. Concurrent LocalFs exclusive atomic writes: exactly one writer succeeds, others get AlreadyExists, no temp leaks.
  {
    let sub = root.join("localfs_race");
    std::fs::create_dir_all(&sub).unwrap();
    let fs = Arc::new(confined_local_fs(&root.url(""), FsPermissionSet::ALL));
    let target_url = root.url("localfs_race/token.dat");
    const WRITERS: usize = 8;
    let barrier = Arc::new(tokio::sync::Barrier::new(WRITERS));
    let mut handles = Vec::with_capacity(WRITERS);
    for id in 0..WRITERS {
      let b = Arc::clone(&barrier);
      let fs = Arc::clone(&fs);
      let u = target_url.clone();
      handles.push(tokio::spawn(async move {
        let payload = format!("async-writer-{id}");
        b.wait().await;
        fs.write_file_with(&u, payload.as_bytes(), WriteOptions { atomic: true, exclusive: true, ..Default::default() }).await.map(|_| payload)
      }));
    }
    let mut winners = Vec::new();
    let mut losers = Vec::new();
    for h in handles {
      match h.await.unwrap() {
        Ok(payload) => winners.push(payload),
        Err(err) => losers.push(err),
      }
    }
    assert_eq!(winners.len(), 1, "expected exactly 1 exclusive LocalFs winner, got {winners:?}");
    assert_eq!(losers.len(), WRITERS - 1);
    for err in &losers {
      assert_eq!(err.code, FsErrorCode::AlreadyExists, "unexpected LocalFs loser error: {err:?}");
    }
    assert_eq!(std::fs::read_to_string(sub.join("token.dat")).unwrap(), winners[0]);
    assert_no_temp_files(&sub);
  }

  // 3. Existing symlink refusal (live + dangling) for exclusive writes leaves targets intact and leaks no temp files.
  #[cfg(unix)]
  {
    let sub = root.join("symlink_refusal");
    std::fs::create_dir_all(&sub).unwrap();
    let real_target = sub.join("real.txt");
    std::fs::write(&real_target, "original").unwrap();
    let live_link = sub.join("live_link.txt");
    let dangling_link = sub.join("dangling_link.txt");
    let missing_target = sub.join("missing.txt");
    std::os::unix::fs::symlink(&real_target, &live_link).unwrap();
    std::os::unix::fs::symlink(&missing_target, &dangling_link).unwrap();

    for (path, name) in [(&live_link, "live_link.txt"), (&dangling_link, "dangling_link.txt")] {
      let err = cordis_fs::write_file_atomic_nofollow(path, b"clobber", 0o600, "secret key", false).unwrap_err();
      assert!(err.contains("refusing to overwrite symlink secret key"), "nofollow {name}: {err}");
    }

    let confined = confined_local_fs(&root.url(""), FsPermissionSet::ALL);
    let unconfined = local_fs();
    let opts = WriteOptions { atomic: true, exclusive: true, ..Default::default() };
    for name in ["live_link.txt", "dangling_link.txt"] {
      let u = root.url(&format!("symlink_refusal/{name}"));
      assert_err!(confined.write_file_with(&u, "clobber", opts.clone()).await, InterceptDenied, "confined {name}");
      assert_err!(unconfined.write_file_with(&u, "clobber", opts.clone()).await, AlreadyExists, "unconfined {name}");
    }

    assert_eq!(std::fs::read_to_string(&real_target).unwrap(), "original");
    assert!(!missing_target.exists(), "dangling symlink target must not be created");
    assert!(std::fs::symlink_metadata(&live_link).unwrap().file_type().is_symlink());
    assert!(std::fs::symlink_metadata(&dangling_link).unwrap().file_type().is_symlink());
    assert_no_temp_files(&sub);
  }
}

#[cfg(unix)]
#[test]
#[ignore = "worker invoked by sigkill_mid_write_preserves_atomicity_and_allows_orphan_temp_cleanup"]
fn sigkill_atomic_overwrite_child_helper() {
  use cordis_fs::WriteSource;
  use std::io::Write as _;

  let Ok(mode) = std::env::var("CORDIS_FS_SIGKILL_MODE") else {
    return;
  };
  let target = PathBuf::from(std::env::var_os("CORDIS_FS_SIGKILL_TARGET").expect("CORDIS_FS_SIGKILL_TARGET"));
  let payload_len: usize = std::env::var("CORDIS_FS_SIGKILL_LEN").expect("CORDIS_FS_SIGKILL_LEN").parse().expect("valid payload length");

  let mut stdout = std::io::stdout().lock();
  writeln!(stdout, "CORDIS_FS_SIGKILL_READY").expect("write ready marker");
  stdout.flush().expect("flush ready marker");

  match mode.as_str() {
    "nofollow" => {
      drop(stdout);
      let mut iter = 0usize;
      loop {
        let tag = b'1' + (iter % 9) as u8;
        let payload = vec![tag; payload_len];
        cordis_fs::write_file_atomic_nofollow(&target, &payload, 0o600, "sigkill-test", true).expect("write_file_atomic_nofollow");
        iter = iter.wrapping_add(1);
      }
    }
    "local_fs" | "local_fs_nosync" => {
      drop(stdout);
      let sync = mode == "local_fs";
      let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("child tokio runtime");
      let provider = LocalFs::new();
      let target_url = Url::from_file_path(&target).expect("target file url");
      let opts = WriteOptions { atomic: true, sync, ..Default::default() };
      let ctx = OpContext::unconfined();
      let mut iter = 0usize;
      loop {
        let tag = b'1' + (iter % 9) as u8;
        let payload = vec![tag; payload_len];
        rt.block_on(provider.write_bytes(target_url.clone(), payload, opts.clone(), &ctx)).expect("LocalFs::write_bytes");
        iter = iter.wrapping_add(1);
      }
    }
    "write_stream" => {
      drop(stdout);
      let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("child tokio runtime");
      let fs = local_fs();
      let target_url = Url::from_file_path(&target).expect("target file url");
      let opts = WriteOptions { atomic: true, sync: true, ..Default::default() };
      let chunk_size = 64 * 1024;
      let chunk_count = payload_len.div_ceil(chunk_size);
      let mut iter = 0usize;
      loop {
        let tag = b'1' + (iter % 9) as u8;
        let chunks: Vec<FsResult<Vec<u8>>> = (0..chunk_count)
          .map(|c| {
            let remaining = payload_len - c * chunk_size;
            Ok(vec![tag; remaining.min(chunk_size)])
          })
          .collect();
        let source = WriteSource::Stream(Box::pin(stream::iter(chunks)));
        rt.block_on(fs.write_file_with(&target_url, source, opts.clone())).expect("Fs::write_file_with(Stream)");
        iter = iter.wrapping_add(1);
      }
    }
    "rename" => {
      let src_dir = PathBuf::from(std::env::var_os("CORDIS_FS_SIGKILL_SRC_DIR").expect("CORDIS_FS_SIGKILL_SRC_DIR"));
      let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("child tokio runtime");
      let fs = local_fs();
      let target_url = Url::from_file_path(&target).expect("target file url");
      let staging = src_dir.join("staging.bin");
      let staging_url = Url::from_file_path(&staging).expect("staging file url");
      let mut iter = 0usize;
      loop {
        let tag = b'1' + (iter % 9) as u8;
        std::fs::write(&staging, vec![tag; payload_len]).expect("write rename staging");
        rt.block_on(fs.rename(&staging_url, &target_url)).expect("Fs::rename");
        let _ = writeln!(stdout, "ITER:{iter}");
        let _ = stdout.flush();
        iter = iter.wrapping_add(1);
      }
    }
    "copy_with" => {
      let src_dir = PathBuf::from(std::env::var_os("CORDIS_FS_SIGKILL_SRC_DIR").expect("CORDIS_FS_SIGKILL_SRC_DIR"));
      let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("child tokio runtime");
      let fs = local_fs();
      let target_url = Url::from_file_path(&target).expect("target file url");
      let src_a_url = Url::from_file_path(src_dir.join("src_a.bin")).expect("src_a url");
      let src_b_url = Url::from_file_path(src_dir.join("src_b.bin")).expect("src_b url");
      let opts = CopyOptions { force: true, ..Default::default() };
      let mut iter = 0usize;
      loop {
        let src_url = if iter.is_multiple_of(2) { &src_a_url } else { &src_b_url };
        rt.block_on(fs.copy_with(src_url, &target_url, opts.clone())).expect("Fs::copy_with");
        let _ = writeln!(stdout, "ITER:{iter}");
        let _ = stdout.flush();
        iter = iter.wrapping_add(1);
      }
    }
    other => panic!("unexpected CORDIS_FS_SIGKILL_MODE: {other}"),
  }
}

#[cfg(unix)]
#[tokio::test]
async fn sigkill_mid_write_preserves_atomicity_and_allows_orphan_temp_cleanup() {
  use cordis_fs::WriteSource;
  use std::collections::BTreeSet;
  use std::io::{BufRead as _, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::{Command, Stdio};
  use std::time::Instant;

  const PAYLOAD_LEN: usize = 2 * 1024 * 1024;
  const NOSYNC_PAYLOAD_LEN: usize = 8 * 1024 * 1024;
  const ROUNDS_PER_MODE: usize = 4;

  let root = TestDir::new("sigkill-atomic");
  let exe = std::env::current_exe().expect("current_exe");
  let fs = local_fs();

  let collect_temps = |dir: &Path, allowed: &[&str], label: &str| -> BTreeSet<String> {
    let mut temps = BTreeSet::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
      let name = entry.file_name().to_string_lossy().into_owned();
      if allowed.contains(&name.as_str()) {
        continue;
      }
      assert!(is_temporary_file(&name), "{label}: unexpected non-temp sibling {name:?} in {}", dir.display());
      temps.insert(name);
    }
    temps
  };

  for mode in ["nofollow", "local_fs", "local_fs_nosync", "write_stream", "rename", "copy_with"] {
    let sub = root.join(mode);
    std::fs::create_dir_all(&sub).unwrap();
    let src_dir = root.join(&format!("{mode}_src"));
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload_len = if mode == "local_fs_nosync" { NOSYNC_PAYLOAD_LEN } else { PAYLOAD_LEN };
    let target = sub.join("target.bin");
    std::fs::write(&target, vec![b'0'; payload_len]).unwrap();

    if mode == "copy_with" {
      std::fs::write(src_dir.join("src_a.bin"), vec![b'1'; payload_len]).unwrap();
      std::fs::write(src_dir.join("src_b.bin"), vec![b'2'; payload_len]).unwrap();
    }

    let uses_temp_staging = matches!(mode, "nofollow" | "local_fs" | "local_fs_nosync" | "write_stream");
    let mut observed_in_flight_temp = 0usize;
    let mut known_orphans = BTreeSet::new();

    for round in 0..ROUNDS_PER_MODE {
      let mut cmd = Command::new(&exe);
      cmd
        .args(["--exact", "local_and_security::sigkill_atomic_overwrite_child_helper", "--ignored", "--nocapture"])
        .env("CORDIS_FS_SIGKILL_MODE", mode)
        .env("CORDIS_FS_SIGKILL_TARGET", &target)
        .env("CORDIS_FS_SIGKILL_LEN", payload_len.to_string())
        .env("CORDIS_FS_SIGKILL_SRC_DIR", &src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
      let mut child = cmd.spawn().unwrap_or_else(|e| panic!("spawn sigkill helper ({mode} round {round}): {e}"));

      let mut reader = BufReader::new(child.stdout.take().expect("piped stdout"));
      let mut line = String::new();
      let mut ready = false;
      loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read helper stdout");
        if n == 0 {
          break;
        }
        if line.contains("CORDIS_FS_SIGKILL_READY") {
          ready = true;
          break;
        }
      }
      assert!(ready, "sigkill helper ({mode} round {round}) exited before signaling ready");

      if uses_temp_staging {
        // Poll directory until a NEW in-flight temporary file (not an existing crash orphan) is visible,
        // then immediately deliver real SIGKILL.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
          let has_new_temp = std::fs::read_dir(&sub).unwrap().flatten().any(|e| e.file_name().to_str().is_some_and(|n| is_temporary_file(n) && !known_orphans.contains(n)));
          if has_new_temp {
            observed_in_flight_temp += 1;
            break;
          }
          std::thread::yield_now();
        }
      } else {
        // For rename and copy_with, wait deterministically for at least two completed iterations before SIGKILL.
        let mut completed = 0usize;
        while completed < 2 {
          line.clear();
          let n = reader.read_line(&mut line).expect("read helper iter stdout");
          assert!(n > 0, "sigkill helper ({mode} round {round}) exited before completing 2 iterations");
          if line.trim().starts_with("ITER:") {
            completed += 1;
          }
        }
      }

      child.kill().expect("send SIGKILL to child");
      let status = child.wait().expect("reap SIGKILL child");
      assert_eq!(status.signal(), Some(9), "expected child to terminate via SIGKILL (9) in {mode} round {round}, got {status:?}");

      if mode == "copy_with" {
        // Source files must remain completely intact after SIGKILL mid-copy_with.
        assert_eq!(std::fs::read(src_dir.join("src_a.bin")).unwrap(), vec![b'1'; payload_len]);
        assert_eq!(std::fs::read(src_dir.join("src_b.bin")).unwrap(), vec![b'2'; payload_len]);
      } else {
        // Verify strict old-or-new atomicity: target must be exact payload_len and uniform fill byte.
        let data = std::fs::read(&target).unwrap_or_else(|e| panic!("read target after SIGKILL ({mode} round {round}): {e}"));
        assert_eq!(data.len(), payload_len, "torn/truncated target length after SIGKILL ({mode} round {round})");
        let fill = data[0];
        assert!(fill.is_ascii_digit(), "unexpected payload tag byte {fill:#x} after SIGKILL ({mode} round {round})");
        assert!(data.iter().all(|&b| b == fill), "torn/mixed payload bytes after SIGKILL ({mode} round {round})");
      }

      // Record crash orphan temp files WITHOUT deleting them before post-crash recovery.
      known_orphans = collect_temps(&sub, &["target.bin"], &format!("{mode} round {round} post-kill"));
    }

    if uses_temp_staging {
      assert!(observed_in_flight_temp > 0, "expected to catch at least one in-flight temp file during {mode} SIGKILL rounds");
    }

    // Run post-crash recovery with all crash orphans STILL PRESENT on disk, and verify zero new temp files are created.
    let pre_recovery_orphans = collect_temps(&sub, &["target.bin"], &format!("{mode} pre-recovery"));
    let recovered = b"post-crash-recovered";
    let target_url = Url::from_file_path(&target).unwrap();
    match mode {
      "nofollow" => cordis_fs::write_file_atomic_nofollow(&target, recovered, 0o600, "sigkill-recover", true).unwrap(),
      "local_fs" => {
        let provider = LocalFs::new();
        provider.write_bytes(target_url.clone(), recovered.to_vec(), WriteOptions { atomic: true, sync: true, ..Default::default() }, &OpContext::unconfined()).await.unwrap();
      }
      "local_fs_nosync" => {
        let provider = LocalFs::new();
        provider.write_bytes(target_url.clone(), recovered.to_vec(), WriteOptions { atomic: true, sync: false, ..Default::default() }, &OpContext::unconfined()).await.unwrap();
      }
      "write_stream" => {
        let source = WriteSource::Stream(Box::pin(stream::iter([Ok(b"post-crash-".to_vec()), Ok(b"recovered".to_vec())])));
        fs.write_file_with(&target_url, source, WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
      }
      "rename" => {
        let recover_src = src_dir.join("recover_rename.bin");
        std::fs::write(&recover_src, recovered).unwrap();
        fs.rename(Url::from_file_path(&recover_src).unwrap(), &target_url).await.unwrap();
      }
      "copy_with" => {
        let recover_src = src_dir.join("recover_copy.bin");
        std::fs::write(&recover_src, recovered).unwrap();
        fs.copy_with(Url::from_file_path(&recover_src).unwrap(), &target_url, CopyOptions { force: true, ..Default::default() }).await.unwrap();
      }
      _ => unreachable!(),
    }
    assert_eq!(std::fs::read(&target).unwrap(), recovered);

    // Also verify copy_with and rename succeed cleanly alongside pre-existing crash orphans.
    let copied_path = sub.join("copied.bin");
    let renamed_path = sub.join("renamed.bin");
    let copied_url = Url::from_file_path(&copied_path).unwrap();
    let renamed_url = Url::from_file_path(&renamed_path).unwrap();
    fs.copy_with(&target_url, &copied_url, CopyOptions { force: true, ..Default::default() }).await.unwrap();
    assert_eq!(std::fs::read(&copied_path).unwrap(), recovered);
    fs.rename(&copied_url, &renamed_url).await.unwrap();
    assert_eq!(std::fs::read(&renamed_path).unwrap(), recovered);
    assert!(!copied_path.exists());

    let post_recovery_temps = collect_temps(&sub, &["target.bin", "renamed.bin"], &format!("{mode} post-recovery"));
    let new_temps: Vec<_> = post_recovery_temps.difference(&pre_recovery_orphans).collect();
    assert!(new_temps.is_empty(), "post-crash recovery in {mode} leaked new temp files: {new_temps:?}");

    // Verify all pre-existing crash orphans are cleanly removable after recovery.
    for orphan in post_recovery_temps {
      std::fs::remove_file(sub.join(&orphan)).unwrap_or_else(|e| panic!("remove orphan temp {orphan} in {mode}: {e}"));
    }
    assert!(collect_temps(&sub, &["target.bin", "renamed.bin"], &format!("{mode} post-cleanup")).is_empty(), "temp files remained after cleanup in {mode}");
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_non_recursive_copy_preserves_symlinks_cross_mount_and_confinement() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("nonrec-sym-root");
  let outside = TestDir::new("nonrec-sym-out");
  let secret = outside.write("secret.txt", "outside-secret");
  root.write("target.txt", "local-target");
  root.write("sub/child.txt", "child");
  root.write("existing.txt", "keep-me");
  root.mkdir("existing_dir");
  root.symlink("target.txt", "file_link");
  root.symlink("sub", "dir_link");
  root.symlink("nowhere.txt", "dangling_link");
  root.symlink(&secret, "escape_link");

  let fs = local_fs();
  #[cfg(feature = "memory")]
  let _mem = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();

  for (src, dst, target) in
    [(root.url("file_link"), root.url("file_link_cp"), "target.txt"), (root.url("dir_link"), root.url("dir_link_cp"), "sub"), (root.url("dangling_link"), root.url("dangling_link_cp"), "nowhere.txt")]
  {
    assert_eq!(fs.copy(&src, &dst).await.unwrap(), 0);
    assert_eq!(fs.lstat(&dst).await.unwrap().entry_type, EntryType::Symlink);
    assert_eq!(fs.read_link(&dst).await.unwrap(), target);
  }

  // Self-copy with force: true preserves the symlink target.
  assert_eq!(fs.copy(root.url("file_link"), root.url("file_link")).await.unwrap(), 0);
  assert_eq!(fs.read_link(root.url("file_link")).await.unwrap(), "target.txt");

  // force: false, error_on_exist, force: true, and directory destination.
  assert_eq!(fs.copy_with(root.url("file_link"), root.url("existing.txt"), CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.lstat(root.url("existing.txt")).await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.read_text(root.url("existing.txt")).await.unwrap(), "keep-me");
  assert_err!(fs.copy_with(root.url("file_link"), root.url("existing.txt"), CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);
  assert_eq!(fs.copy(root.url("file_link"), root.url("existing.txt")).await.unwrap(), 0);
  assert_eq!(fs.lstat(root.url("existing.txt")).await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.read_link(root.url("existing.txt")).await.unwrap(), "target.txt");
  assert_err!(fs.copy(root.url("file_link"), root.url("existing_dir")).await, IsADirectory);

  // filter accepts/rejects symlinks with EntryType::Symlink.
  assert_eq!(fs.copy_with(root.url("dangling_link"), root.url("filtered_out"), CopyOptions::default().filter(|e| e.entry_type != EntryType::Symlink)).await.unwrap(), 0);
  assert_err!(fs.lstat(root.url("filtered_out")).await, NotFound);
  assert_eq!(fs.copy_with(root.url("dangling_link"), root.url("filtered_in"), CopyOptions::default().filter(|e| e.entry_type == EntryType::Symlink)).await.unwrap(), 0);
  assert_eq!(fs.read_link(root.url("filtered_in")).await.unwrap(), "nowhere.txt");

  // dereference: true copies target bytes for file links and fails on dangling links.
  assert_eq!(fs.copy_with(root.url("file_link"), root.url("deref_file.txt"), CopyOptions { dereference: true, ..Default::default() }).await.unwrap(), 12);
  assert_eq!(fs.lstat(root.url("deref_file.txt")).await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.read_text(root.url("deref_file.txt")).await.unwrap(), "local-target");
  assert_err!(fs.copy_with(root.url("dangling_link"), root.url("deref_dangling"), CopyOptions { dereference: true, ..Default::default() }).await, NotFound);

  #[cfg(feature = "memory")]
  {
    assert_eq!(fs.copy(root.url("file_link"), "memory:///from_local_file").await.unwrap(), 0);
    assert_eq!(fs.read_link("memory:///from_local_file").await.unwrap(), "target.txt");
    assert_eq!(fs.copy(root.url("dangling_link"), "memory:///from_local_dangling").await.unwrap(), 0);
    assert_eq!(fs.read_link("memory:///from_local_dangling").await.unwrap(), "nowhere.txt");
    assert_eq!(fs.copy("memory:///from_local_dangling", root.url("from_mem_dangling")).await.unwrap(), 0);
    assert_eq!(fs.lstat(root.url("from_mem_dangling")).await.unwrap().entry_type, EntryType::Symlink);
    assert_eq!(fs.read_link(root.url("from_mem_dangling")).await.unwrap(), "nowhere.txt");
  }

  // Confinement rejects escaping symlink copies without leaking outside paths while allowing internal symlinks.
  let confined = confined_local_fs(&root.url(""), FsPermissionSet::ALL);
  let out_str = outside.path().to_string_lossy().to_string();
  let err = confined.copy(root.url("escape_link"), root.url("escape_cp")).await.unwrap_err();
  assert!(err.code == FsErrorCode::InterceptDenied && !err.message.contains(&out_str));
  assert!(!root.join("escape_cp").exists());
  assert_eq!(confined.copy(root.url("file_link"), root.url("confined_cp")).await.unwrap(), 0);
  assert_eq!(confined.read_link(root.url("confined_cp")).await.unwrap(), "target.txt");
}

#[cfg(unix)]
#[tokio::test]
async fn local_copy_symlink_self_copy_atomic_overwrite_and_tree_destinations() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("cp-sym-atomic-tree");
  root.write("a.txt", "alpha");
  root.write("b.txt", "beta");
  root.mkdir("real_dir");
  root.write("real_dir/target.txt", "inside");
  root.symlink("target.txt", "real_dir/self_link");
  root.symlink("real_dir", "alias_dir");
  root.symlink("a.txt", "src_link");
  root.symlink("b.txt", "dst_link");
  root.write("dst_file.txt", "old-file");
  root.mkdir("dst_dir");

  let fs = local_fs();
  let confined = confined_local_fs(&root.url(""), FsPermissionSet::ALL);

  // Forced self-copy via same path and via aliased parent directory preserves symlink on both unconfined & confined LocalFs.
  for client in [&fs, &confined] {
    assert_eq!(client.copy(root.url("real_dir/self_link"), root.url("real_dir/self_link")).await.unwrap(), 0);
    assert_eq!(client.copy(root.url("real_dir/self_link"), root.url("alias_dir/self_link")).await.unwrap(), 0);
    assert_eq!(client.lstat(root.url("real_dir/self_link")).await.unwrap().entry_type, EntryType::Symlink);
    assert_eq!(client.read_link(root.url("real_dir/self_link")).await.unwrap(), "target.txt");
  }

  // Forced atomic overwrite of an existing symlink replaces the link itself without touching the old target, leaving no temp siblings.
  assert_eq!(confined.copy(root.url("src_link"), root.url("dst_link")).await.unwrap(), 0);
  assert_eq!(confined.lstat(root.url("dst_link")).await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(confined.read_link(root.url("dst_link")).await.unwrap(), "a.txt");
  assert_eq!(confined.read_text(root.url("b.txt")).await.unwrap(), "beta");

  // Forced atomic overwrite of an existing regular file with a symlink leaves no temp siblings.
  assert_eq!(confined.copy(root.url("src_link"), root.url("dst_file.txt")).await.unwrap(), 0);
  assert_eq!(confined.lstat(root.url("dst_file.txt")).await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(confined.read_link(root.url("dst_file.txt")).await.unwrap(), "a.txt");
  assert_err!(confined.copy(root.url("src_link"), root.url("dst_dir")).await, IsADirectory);

  let leftovers: Vec<_> = std::fs::read_dir(root.path()).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.contains(".tmp-")).collect();
  assert!(leftovers.is_empty(), "unexpected temp symlink leftovers: {leftovers:?}");

  // Recursive copy over fresh directory, existing directory, and existing regular file.
  root.write("tree_src/sub/f1.txt", "one");
  root.write("tree_src/f2.txt", "two");
  assert_eq!(confined.copy_with(root.url("tree_src"), root.url("tree_fresh"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap(), 6);
  assert_eq!(confined.read_text(root.url("tree_fresh/sub/f1.txt")).await.unwrap(), "one");

  root.write("tree_existing/keep.txt", "keep");
  assert_eq!(confined.copy_with(root.url("tree_src"), root.url("tree_existing"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap(), 6);
  assert_eq!(confined.read_text(root.url("tree_existing/keep.txt")).await.unwrap(), "keep");
  assert_eq!(confined.read_text(root.url("tree_existing/sub/f1.txt")).await.unwrap(), "one");

  root.write("tree_collide_file", "not-a-dir");
  assert_err!(confined.copy_with(root.url("tree_src"), root.url("tree_collide_file"), CopyOptions { recursive: true, ..Default::default() }).await, NotADirectory);
}

#[tokio::test]
async fn local_walk_ignore_hidden_and_hierarchical_gitignore_with_glob_and_confinement() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("local-walk-gitignore");
  let outside = TestDir::new("local-walk-gitignore-out");
  outside.write("evil.gitignore", "*.rs\n");

  root.write(".gitignore", "*.log\n!keep.log\ntarget/\n/top.rs\n");
  root.write(".secret", "hidden");
  root.write(".hidden_dir/inside.rs", "hidden");
  root.write("drop.log", "drop");
  root.write("keep.log", "keep");
  root.write("top.rs", "ignored-at-root");
  root.write("main.rs", "fn main() {}");
  root.write("target/gen.rs", "pruned");
  root.write("sub/.gitignore", "!top.rs\n*.tmp\n");
  root.write("sub/top.rs", "kept-in-sub");
  root.write("sub/x.tmp", "ignored-in-sub");
  root.write("sub/mod.rs", "mod sub;");
  #[cfg(unix)]
  {
    root.mkdir("sym_gi");
    root.write("sym_gi/real.rs", "should-not-be-ignored-by-symlinked-gitignore");
    root.symlink(outside.join("evil.gitignore"), "sym_gi/.gitignore");
  }

  let unconfined = local_fs();
  let confined = confined_local_fs(&root.url(""), FsPermissionSet::ALL);

  for client in [&unconfined, &confined] {
    // 1. Walk with both ignore_hidden and gitignore enabled.
    let rels: Vec<_> = client.walk_with(root.url(""), WalkOptions::default().ignore_hidden(true).gitignore(true)).map(Result::unwrap).map(|e| e.relative_path).collect().await;
    assert!(!rels.iter().any(|p| p.split('/').any(|seg| seg.starts_with('.'))), "hidden entries leaked: {rels:?}");
    assert!(rels.contains(&"main.rs".to_owned()) && rels.contains(&"keep.log".to_owned()) && rels.contains(&"sub/top.rs".to_owned()) && rels.contains(&"sub/mod.rs".to_owned()));
    assert!(!rels.iter().any(|p| p == "drop.log" || p == "top.rs" || p == "target" || p == "target/gen.rs" || p == "sub/x.tmp"), "gitignored entries leaked: {rels:?}");
    #[cfg(unix)]
    assert!(rels.contains(&"sym_gi/real.rs".to_owned()), "symlinked .gitignore must not be followed");

    // 2. glob_with + gitignore still loads .gitignore despite leaf_matcher filtering for *.rs.
    let glob_rels: Vec<_> = client.glob_with(root.url(""), ["**/*.rs"], WalkOptions::default().ignore_hidden(true).gitignore(true)).map(Result::unwrap).map(|e| e.relative_path).collect().await;
    assert!(glob_rels.contains(&"main.rs".to_owned()) && glob_rels.contains(&"sub/top.rs".to_owned()) && glob_rels.contains(&"sub/mod.rs".to_owned()));
    assert!(!glob_rels.iter().any(|p| p == "top.rs" || p == "target/gen.rs" || p == ".hidden_dir/inside.rs"), "glob_with leaked ignored/hidden rs files: {glob_rels:?}");
  }
}

#[tokio::test]
async fn local_walk_gitignore_trailing_globstar_descendants_and_negation() {
  let _hub_guard = watch_hub_lock().read().await;
  let root = TestDir::new("local-walk-gitignore-globstar");
  root.write(
    ".gitignore",
    concat!(
      "build/**\n", "!build/keep.txt\n", "!build/keep/\n", "!build/keep/inner.txt\n", "**/dist/**\n", "!sub/dist/keep.txt\n", "!sub/dist/keep/\n", "!sub/dist/keep/inner.txt\n", "pruned/\n",
      "!pruned/keep.txt\n", "multi/**/**\n", "!multi/keep.txt\n", "**/deep_multi/**/**\n", "!sub/deep_multi/keep.txt\n", "*.log\n", "!**/logs/**\n",
    ),
  );
  root.write("build/keep.txt", "keep");
  root.write("build/drop.txt", "drop");
  root.write("build/keep/inner.txt", "keep");
  root.write("build/keep/drop.txt", "drop");
  root.write("build/other/drop.txt", "drop");
  root.write("dist/drop.txt", "drop");
  root.write("sub/dist/keep.txt", "keep");
  root.write("sub/dist/drop.txt", "drop");
  root.write("sub/dist/keep/inner.txt", "keep");
  root.write("sub/dist/keep/drop.txt", "drop");
  root.write("pruned/keep.txt", "pruned");
  root.write("multi/keep.txt", "keep");
  root.write("multi/drop.txt", "drop");
  root.write("sub/deep_multi/keep.txt", "keep");
  root.write("sub/deep_multi/drop.txt", "drop");
  root.write("top.log", "drop");
  root.write("sub/logs/ok.log", "keep");

  let unconfined = local_fs();
  let confined = confined_local_fs(&root.url(""), FsPermissionSet::ALL);

  for client in [&unconfined, &confined] {
    let rels: Vec<_> = client.walk_with(root.url(""), WalkOptions::default().ignore_hidden(true).gitignore(true)).map(Result::unwrap).map(|e| e.relative_path).collect().await;

    for expected in [
      "build", "build/keep.txt", "build/keep", "build/keep/inner.txt", "dist", "sub/dist", "sub/dist/keep.txt", "sub/dist/keep", "sub/dist/keep/inner.txt", "multi", "multi/keep.txt",
      "sub/deep_multi", "sub/deep_multi/keep.txt", "sub/logs/ok.log",
    ] {
      assert!(rels.iter().any(|p| p == expected), "expected {expected:?} in local gitignore walk, got {rels:?}");
    }
    for skipped in [
      "build/drop.txt", "build/keep/drop.txt", "build/other", "build/other/drop.txt", "dist/drop.txt", "sub/dist/drop.txt", "sub/dist/keep/drop.txt", "pruned", "pruned/keep.txt", "multi/drop.txt",
      "sub/deep_multi/drop.txt", "top.log",
    ] {
      assert!(!rels.iter().any(|p| p == skipped), "expected {skipped:?} to be gitignored in local walk, got {rels:?}");
    }
  }
}

#[cfg(unix)]
#[tokio::test]
async fn confined_symlink_validation_fails_closed_on_eacces_and_preserves_dangling_targets() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

  let dir = TestDir::new("confined-symlink-eacces");
  let outside = TestDir::new("confined-symlink-eacces-outside");
  let secret = outside.write("secret.txt", "top-secret");
  dir.mkdir("locked");
  dir.symlink(&secret, "locked/escape");

  let locked_path = dir.join("locked");
  let is_root = std::fs::metadata(&locked_path).unwrap().uid() == 0;
  if is_root {
    run_unprivileged_self_test("local_and_security::confined_symlink_validation_fails_closed_on_eacces_and_preserves_dangling_targets");
    return;
  }

  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);

  // Valid dangling symlink inside confine_root remains allowed, while escaping dangling symlink is denied.
  fs.symlink("nonexistent/future.txt", dir.url("good_dangling")).await.unwrap();
  assert_err!(fs.symlink("nonexistent/../../outside.txt", dir.url("bad_dangling")).await, InterceptDenied);

  // With locked/ chmod 0o000, open_dir_step fails with EACCES: validation MUST fail closed
  // instead of entering missing_depth = 1 and skipping validation of `locked/escape`.
  std::fs::set_permissions(&locked_path, std::fs::Permissions::from_mode(0o000)).unwrap();
  let res = fs.symlink("locked/escape", dir.url("via_locked")).await;
  std::fs::set_permissions(&locked_path, std::fs::Permissions::from_mode(0o700)).unwrap();

  let err = res.expect_err("EACCES on intermediate dir must fail closed during symlink validation");
  assert_eq!(err.code, FsErrorCode::PermissionDenied);
}

#[tokio::test]
async fn level1_parity_access_dir_ref_and_copy_local() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::AccessMode;

  let dir = TestDir::new("local-level1-parity");
  let outside = TestDir::new("local-level1-outside");
  dir.mkdir("root/sub");
  dir.write("root/src.txt", "local-hello");
  dir.write("root/sub/nested.txt", "local-nested");
  outside.write("secret.txt", "secret");
  #[cfg(unix)]
  {
    dir.symlink(outside.join("secret.txt"), "root/escape.txt");
    dir.symlink("src.txt", "root/link.txt");
  }

  let fs = confined_local_fs(&dir.url("root/"), FsPermissionSet::ALL);

  // 1. access(Write): confined symlink escape is denied; trailing slash on file fails with NotADirectory.
  fs.access(dir.url("root/src.txt"), AccessMode::Write).await.unwrap();
  fs.access(dir.url("root/sub/"), AccessMode::Write).await.unwrap();
  assert_err!(fs.access(dir.url("root/src.txt/"), AccessMode::Write).await, NotADirectory);
  assert_err!(fs.access(dir.url("root/missing.txt"), AccessMode::Write).await, NotFound);
  #[cfg(unix)]
  {
    assert_err!(fs.access(dir.url("root/escape.txt"), AccessMode::Write).await, InterceptDenied);
    fs.access(dir.url("root/link.txt"), AccessMode::Write).await.unwrap();
    use std::os::unix::fs::MetadataExt as _;
    if std::fs::metadata(dir.join("root/src.txt")).unwrap().uid() == 0 {
      run_unprivileged_self_test("local_and_security::level1_parity_access_dir_ref_and_copy_local");
    } else {
      fs.set_permissions(dir.url("root/src.txt"), 0o444).await.unwrap();
      assert_err!(fs.access(dir.url("root/src.txt"), AccessMode::Write).await, PermissionDenied);
      fs.set_permissions(dir.url("root/src.txt"), 0o644).await.unwrap();
    }
  }

  // 2. DirRef on local filesystem
  let root_ref = fs.dir(dir.url("root")).unwrap();
  assert_eq!(root_ref.url().as_str(), dir.url("root/").as_str());
  assert_eq!(root_ref.dir("sub").unwrap().file("nested.txt").unwrap().text().await.unwrap(), "local-nested");
  let listed = root_ref.list().await.unwrap();
  assert!(listed.iter().any(|e| e.name() == "src.txt" && e.file().is_some()));
  assert!(listed.iter().any(|e| e.name() == "sub" && e.dir().is_some()));

  // 3. CopyOptions { exclusive, atomic } on LocalFs
  dir.write("root/existing.txt", "keep-me");
  assert_err!(fs.copy_with(dir.url("root/src.txt"), dir.url("root/existing.txt"), CopyOptions { exclusive: true, ..Default::default() }).await, AlreadyExists);
  assert_eq!(fs.read_text(dir.url("root/existing.txt")).await.unwrap(), "keep-me");

  let n = fs.copy_with(dir.url("root/src.txt"), dir.url("root/atomic.txt"), CopyOptions { atomic: true, exclusive: true, ..Default::default() }).await.unwrap();
  assert_eq!(n, 11);
  assert_eq!(fs.read_text(dir.url("root/atomic.txt")).await.unwrap(), "local-hello");
  assert_err!(fs.copy_with(dir.url("root/src.txt"), dir.url("root/atomic.txt"), CopyOptions { atomic: true, exclusive: true, ..Default::default() }).await, AlreadyExists);

  // Atomic rejects directory before mutation.
  assert_err!(fs.copy_with(dir.url("root/sub/"), dir.url("root/sub_atomic/"), CopyOptions { atomic: true, recursive: true, ..Default::default() }).await, NotSupported);
  assert_err!(fs.stat(dir.url("root/sub_atomic/")).await, NotFound);
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn access_confined_rejects_symlink_escapes_and_pins_targets() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::AccessMode;
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

  let dir = TestDir::new("access-confined-symlink-security");
  dir.write("outside/secret.txt", "host-secret");
  dir.write("outside/ro.txt", "host-ro");
  std::fs::set_permissions(dir.join("outside/ro.txt"), std::fs::Permissions::from_mode(0o444)).unwrap();

  dir.write("root/inside.txt", "inside");
  dir.write("root/sub/nested.txt", "nested");
  dir.symlink(dir.join("outside/secret.txt"), "root/escape_abs.txt");
  dir.symlink("../outside/secret.txt", "root/escape_rel.txt");
  dir.symlink(dir.join("outside"), "root/escape_dir");
  dir.symlink("../../outside/secret.txt", "root/sub/escape_up.txt");
  dir.symlink("../inside.txt", "root/sub/in_link.txt");
  dir.symlink("..", "root/sub/to_root");
  dir.symlink("does_not_exist.txt", "root/dangling.txt");

  let policy_fs = confined_local_fs(&dir.url("root/"), FsPermissionSet::ALL);
  let direct_fs = Fs::new();
  direct_fs.mount("file:", Arc::new(LocalFs::confined(dir.join("root")))).unwrap().detach();

  for client in [&policy_fs, &direct_fs] {
    // Escaping symlinks (leaf, relative, intermediate dir, read-only outside target) must be denied.
    assert_err!(client.access(dir.url("root/escape_abs.txt"), AccessMode::Write).await, InterceptDenied);
    assert_err!(client.access(dir.url("root/escape_rel.txt"), AccessMode::Write).await, InterceptDenied);
    assert_err!(client.access(dir.url("root/escape_dir/secret.txt"), AccessMode::Write).await, InterceptDenied);
    assert_err!(client.access(dir.url("root/escape_dir/ro.txt"), AccessMode::Write).await, InterceptDenied);
    assert_err!(client.access(dir.url("root/sub/escape_up.txt"), AccessMode::Write).await, InterceptDenied);

    // Dangling in-root symlink and trailing slash on file symlink return NotFound / NotADirectory.
    assert_err!(client.access(dir.url("root/dangling.txt"), AccessMode::Write).await, NotFound);
    assert_err!(client.access(dir.url("root/sub/in_link.txt/"), AccessMode::Write).await, NotADirectory);

    // In-confinement targets (root dir, regular files, subdirs, in-root symlinks) succeed.
    client.access(dir.url("root/"), AccessMode::Write).await.unwrap();
    client.access(dir.url("root/inside.txt"), AccessMode::Write).await.unwrap();
    client.access(dir.url("root/sub/nested.txt"), AccessMode::Write).await.unwrap();
    client.access(dir.url("root/sub/in_link.txt"), AccessMode::Write).await.unwrap();
    client.access(dir.url("root/sub/to_root/"), AccessMode::Write).await.unwrap();

    if std::fs::metadata(dir.join("root/inside.txt")).unwrap().uid() == 0 {
      run_unprivileged_self_test("local_and_security::access_confined_rejects_symlink_escapes_and_pins_targets");
    } else {
      client.set_permissions(dir.url("root/inside.txt"), 0o444).await.unwrap();
      assert_err!(client.access(dir.url("root/sub/in_link.txt"), AccessMode::Write).await, PermissionDenied);
      client.set_permissions(dir.url("root/inside.txt"), 0o644).await.unwrap();
    }
  }

  // Single-file confinement root works for the pinned file and rejects trailing slash.
  let file_conf = Fs::new();
  file_conf.mount("file:", Arc::new(LocalFs::confined(dir.join("root/inside.txt")))).unwrap().detach();
  file_conf.access(dir.url("root/inside.txt"), AccessMode::Write).await.unwrap();
  assert_err!(file_conf.access(dir.url("root/inside.txt/"), AccessMode::Write).await, NotADirectory);
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn access_mode_local_permissions_policy_and_confined_symlinks() {
  let _hub_guard = watch_hub_lock().read().await;
  use cordis_fs::AccessMode;
  use std::os::unix::fs::MetadataExt as _;

  let dir = TestDir::new("local-access-modes");
  dir.write("outside/secret.txt", "secret");
  dir.write("root/target.txt", "hello");
  dir.symlink(dir.join("outside/secret.txt"), "root/escape.txt");
  dir.symlink("target.txt", "root/link.txt");

  if std::fs::metadata(dir.join("root/target.txt")).unwrap().uid() == 0 {
    run_unprivileged_self_test("local_and_security::access_mode_local_permissions_policy_and_confined_symlinks");
    return;
  }

  let target_path = dir.join("root/target.txt");
  let _restore = RestorePermGuard { path: target_path.clone(), mode: 0o600 };

  let unconfined = local_fs();
  let confined = confined_local_fs(&dir.url("root/"), FsPermissionSet::ALL);

  // Confined symlink escape must be denied for every AccessMode variant.
  for mode in [AccessMode::F_OK, AccessMode::R_OK, AccessMode::W_OK, AccessMode::X_OK, AccessMode::READ_WRITE, AccessMode::ALL] {
    assert_err!(confined.access(dir.url("root/escape.txt"), mode).await, InterceptDenied);
  }

  // Permission matrix on both unconfined and confined LocalFs.
  for (file_mode, allow_r, allow_w, allow_x) in [
    (0o000u32, false, false, false),
    (0o400, true, false, false),
    (0o200, false, true, false),
    (0o100, false, false, true),
    (0o600, true, true, false),
    (0o500, true, false, true),
    (0o700, true, true, true),
  ] {
    confined.set_permissions(dir.url("root/target.txt"), file_mode).await.unwrap();
    for fs in [&unconfined, &confined] {
      for url in [dir.url("root/target.txt"), dir.url("root/link.txt")] {
        fs.access(&url, AccessMode::F_OK).await.unwrap();
        assert_eq!(fs.access(&url, AccessMode::R_OK).await.is_ok(), allow_r, "mode={file_mode:#o} R_OK");
        assert_eq!(fs.access(&url, AccessMode::W_OK).await.is_ok(), allow_w, "mode={file_mode:#o} W_OK");
        assert_eq!(fs.access(&url, AccessMode::X_OK).await.is_ok(), allow_x, "mode={file_mode:#o} X_OK");
        assert_eq!(fs.access(&url, AccessMode::R_OK | AccessMode::W_OK).await.is_ok(), allow_r && allow_w, "mode={file_mode:#o} RW");
        assert_eq!(fs.access(&url, AccessMode::ALL).await.is_ok(), allow_r && allow_w && allow_x, "mode={file_mode:#o} ALL");
      }
    }
  }
  confined.set_permissions(dir.url("root/target.txt"), 0o700).await.unwrap();

  // Policy checks on LocalFs.
  let ro = confined_local_fs(&dir.url("root/"), FsPermissionSet::READ);
  ro.access(dir.url("root/target.txt"), AccessMode::F_OK).await.unwrap();
  ro.access(dir.url("root/target.txt"), AccessMode::R_OK).await.unwrap();
  ro.access(dir.url("root/target.txt"), AccessMode::X_OK).await.unwrap();
  assert_err!(ro.access(dir.url("root/target.txt"), AccessMode::W_OK).await, InterceptDenied);
  assert_err!(ro.access(dir.url("root/target.txt"), AccessMode::R_OK | AccessMode::W_OK).await, InterceptDenied);

  let wo = confined_local_fs(&dir.url("root/"), FsPermissionSet::WRITE);
  wo.access(dir.url("root/target.txt"), AccessMode::W_OK).await.unwrap();
  assert_err!(wo.access(dir.url("root/target.txt"), AccessMode::F_OK).await, InterceptDenied);
  assert_err!(wo.access(dir.url("root/target.txt"), AccessMode::R_OK).await, InterceptDenied);
  assert_err!(wo.access(dir.url("root/target.txt"), AccessMode::X_OK).await, InterceptDenied);
}

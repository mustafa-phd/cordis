#[cfg(unix)]
use crate::common::create_fifo;
use crate::common::{TestDir, confined_local_fs, local_fs, next_matching_event, wait_ready, watch_rx};
use cordis_fs::local::confine::{
  ConfineError, canonicalize_confined, canonicalize_under_canon_root, has_traversal_or_abs, normalize_confined_rel_path, read_bounded_bytes, read_bounded_bytes_async, read_bounded_string,
  read_bounded_string_async, read_bounded_string_nofollow,
};
use cordis_fs::local::safe_open::{
  SafeOpenOptions, create_dir_all_leaf_nofollow, create_dir_all_nofollow, is_symlink_io_error, open_dir_leaf_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow,
  open_file_nofollow_in, open_file_nofollow_in_dir,
};
use cordis_fs::local::watcher::{classify_event_kind, map_event_kind, merge_event_kind};
use cordis_fs::{
  CopyOptions, EntryType, FileTimes, Fs, FsErrorCode, FsIntercept, FsPermissionSet, LocalFs, RemoveOptions, StatOptions, WalkOptions, WatchEvent, WatchEventKind, WatchFilter, WatchOptions,
  WriteOptions, is_temporary_file,
};
use futures_util::{StreamExt, TryStreamExt, stream};
use notify::event::{CreateKind, DataChange, EventKind, ModifyKind, RemoveKind, RenameMode};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::oneshot;

#[tokio::test]
async fn local_fs_crud_atomic_exclusive_conditional_and_walk() {
  let dir = TestDir::new("local-crud");
  let fs = local_fs();

  let f_url = dir.url("sub/hello.txt");
  fs.mkdir_all(dir.url("sub/")).await.unwrap();
  fs.write_file_with(&f_url, "hello world", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text(&f_url).await.unwrap(), "hello world");

  // Range read & append via FileRef.
  let fref = fs.file(&f_url).unwrap();
  assert_eq!(fref.slice(Some(0), Some(5)).text().await.unwrap(), "hello");
  fref.write_with("!", WriteOptions { append: true, ..Default::default() }).await.unwrap();
  assert_eq!(fref.text().await.unwrap(), "hello world!");

  // Conditional write (atomic) and version mismatch.
  let st = fs.stat(&f_url).await.unwrap();
  let ver = st.version.clone().unwrap();
  let bad = fs.write_file_with(&f_url, "bad", WriteOptions { atomic: true, if_match: Some("stale".into()), ..Default::default() }).await.unwrap_err();
  assert_eq!(bad.code, FsErrorCode::VersionMismatch);
  fs.write_file_with(&f_url, "v2", WriteOptions { atomic: true, if_match: Some(ver), ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text(&f_url).await.unwrap(), "v2");

  // Exclusive write (atomic).
  let ex_url = dir.url("sub/excl.txt");
  fs.write_file_with(&ex_url, "once", WriteOptions { atomic: true, exclusive: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.write_file_with(&ex_url, "twice", WriteOptions { atomic: true, exclusive: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::AlreadyExists);

  // Truncate, set_permissions, set_times, copy (including self-copy), rename, remove.
  fs.truncate(&ex_url, 2).await.unwrap();
  assert_eq!(fs.read_text(&ex_url).await.unwrap(), "on");
  fs.set_permissions(&ex_url, 0o600).await.unwrap();
  fs.set_times(&ex_url, FileTimes { accessed_ms: None, modified_ms: Some(1_700_000_000_000) }).await.unwrap();

  let cp_url = dir.url("sub/copy.txt");
  assert_eq!(fs.copy(&ex_url, &ex_url).await.unwrap(), 2);
  assert_eq!(fs.copy(&ex_url, &cp_url).await.unwrap(), 2);
  let mv_url = dir.url("sub/moved.txt");
  fs.rename(&cp_url, &mv_url).await.unwrap();
  assert!(fs.exists(&mv_url).await.unwrap());
  assert!(!fs.exists(&cp_url).await.unwrap());

  // Walk, glob, readdir, resolve_and_stat_batch.
  let globs: Vec<_> = fs.glob(dir.url(""), ["**/*.txt"]).filter_map(|r| async { r.ok() }).collect().await;
  assert_eq!(globs.len(), 3);

  let batch = fs.resolve_and_stat_batch(&[f_url.clone(), dir.url("nope.txt")], StatOptions::default()).await.unwrap();
  assert!(batch[0].is_ok());
  assert_eq!(batch[1].as_ref().unwrap_err().code, FsErrorCode::NotFound);

  // Ensure no leaked temp files in sub/.
  let entries = fs.readdir(dir.url("sub/")).await.unwrap();
  assert!(!entries.iter().any(|e| is_temporary_file(&e.name())));

  fs.remove_with(dir.url("sub/"), RemoveOptions { recursive: true, force: false }).await.unwrap();
  assert!(!fs.exists(dir.url("sub/")).await.unwrap());
}

#[cfg(unix)]
#[tokio::test]
async fn local_confinement_blocks_symlink_escapes_without_leaking_target() {
  let root = TestDir::new("conf-root");
  let outside = TestDir::new("conf-outside");
  let secret_file = outside.write("secret.txt", "classified");
  root.write("inside.txt", "public");
  root.symlink("inside.txt", "good_link.txt");
  root.symlink(&secret_file, "escape_abs.txt");
  root.symlink(outside.path(), "escape_dir");
  root.symlink("../../../../etc/passwd", "escape_rel.txt");

  let fs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);

  // Allowed operations inside root (including internal symlinks).
  assert_eq!(fs.read_text(root.url("inside.txt")).await.unwrap(), "public");
  assert_eq!(fs.read_text(root.url("good_link.txt")).await.unwrap(), "public");
  assert_eq!(fs.realpath(root.url("good_link.txt")).await.unwrap(), root.url("inside.txt"));
  fs.symlink("inside.txt", root.url("created_good_link")).await.unwrap();
  assert_eq!(fs.file(root.url("created_good_link")).unwrap().text().await.unwrap(), "public");

  // Direct outside access denied.
  let out_u = outside.url("secret.txt");
  assert_eq!(fs.read_text(&out_u).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // Symlink escape attempts must fail uniformly with InterceptDenied and never leak outside path.
  let outside_str = outside.path().to_string_lossy().to_string();
  let assert_blocked = |err: cordis_fs::FsError, label: &str| {
    assert_eq!(err.code, FsErrorCode::InterceptDenied, "{label}: expected InterceptDenied, got {err:?}");
    assert!(!err.message.contains(&outside_str), "{label}: leaked outside path in message: {}", err.message);
    if let Some(u) = &err.url {
      assert!(!u.as_str().contains(&outside_str), "{label}: leaked outside path in url: {u}");
    }
  };

  let esc = root.url("escape_abs.txt");
  assert_blocked(fs.read_text(&esc).await.unwrap_err(), "read escape_abs");
  assert_blocked(fs.write_file(&esc, "x").await.unwrap_err(), "write escape_abs");
  assert_blocked(fs.write_file_with(&esc, "x", WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err(), "atomic write escape_abs");
  assert_blocked(fs.stat(&esc).await.unwrap_err(), "stat escape_abs");
  assert_blocked(fs.realpath(&esc).await.unwrap_err(), "realpath escape_abs");
  assert_blocked(fs.truncate(&esc, 0).await.unwrap_err(), "truncate escape_abs");
  assert_blocked(fs.set_permissions(&esc, 0o644).await.unwrap_err(), "set_permissions escape_abs");
  assert_blocked(fs.copy(&esc, root.url("stolen.txt")).await.unwrap_err(), "copy from escape_abs");
  assert_blocked(fs.watch(&esc).err().unwrap(), "watch escape_abs");

  let esc_dir_file = root.url("escape_dir/secret.txt");
  assert_blocked(fs.read_text(&esc_dir_file).await.unwrap_err(), "read via escape_dir");
  assert_blocked(fs.readdir(root.url("escape_dir/")).await.err().unwrap(), "readdir escape_dir");

  // Creating an escaping symlink inside confinement is blocked.
  assert_eq!(fs.symlink(secret_file.to_string_lossy().to_string(), root.url("bad_sym")).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.symlink("../outside", root.url("bad_rel_sym")).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // Outside secret file must remain untouched.
  assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "classified");
}

#[cfg(unix)]
#[tokio::test]
async fn fifo_is_rejected_non_blockingly_everywhere() {
  let dir = TestDir::new("fifo");
  let fifo = dir.join("pipe.fifo");
  create_fifo(&fifo);
  let fifo_url = dir.url("pipe.fifo");
  let fs = local_fs();
  let dl = Duration::from_secs(2);

  let r = tokio::time::timeout(dl, fs.read_text(&fifo_url)).await.expect("read hung on fifo").unwrap_err();
  assert_eq!(r.code, FsErrorCode::NotSupported);

  let w = tokio::time::timeout(dl, fs.write_file(&fifo_url, "data")).await.expect("write hung on fifo").unwrap_err();
  assert_eq!(w.code, FsErrorCode::NotSupported);

  let t = tokio::time::timeout(dl, fs.truncate(&fifo_url, 0)).await.expect("truncate hung on fifo").unwrap_err();
  assert_eq!(t.code, FsErrorCode::NotSupported);

  let st = tokio::time::timeout(dl, fs.set_times(&fifo_url, FileTimes { accessed_ms: None, modified_ms: Some(1_700_000_000_000) })).await.expect("set_times hung on fifo").unwrap_err();
  assert_eq!(st.code, FsErrorCode::NotSupported);

  let werr = fs.watch(&fifo_url).err().expect("watch should reject fifo");
  assert_eq!(werr.code, FsErrorCode::NotSupported);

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
  assert!(has_traversal_or_abs(Path::new("../x")));
  assert!(has_traversal_or_abs(Path::new("/abs")));
  assert!(!has_traversal_or_abs(Path::new("a/b.txt")));

  assert!(canonicalize_confined(dir.path(), &f, false).is_ok());
  assert!(matches!(canonicalize_confined(dir.path(), &outside.join("ext.txt"), false), Err(ConfineError::Escapes)));
  assert!(canonicalize_under_canon_root(dir.path(), dir.path(), true).is_ok());
  assert!(matches!(canonicalize_under_canon_root(dir.path(), dir.path(), false), Err(ConfineError::Escapes)));

  assert_eq!(read_bounded_bytes(&f, 16).unwrap(), b"content");
  assert_eq!(read_bounded_bytes(&f, 3).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
  assert_eq!(read_bounded_string(&f, 16).unwrap(), "content");
  assert_eq!(read_bounded_string_nofollow(&f, 16).unwrap(), "content");
  assert_eq!(read_bounded_bytes_async(&f, 16).await.unwrap(), b"content");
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
    let err = open_file_nofollow_in_dir(&anchor, Path::new("leaf_sym.txt"), SafeOpenOptions::read_only()).unwrap_err();
    assert!(is_symlink_io_error(&err, &anchor, Path::new("leaf_sym.txt")));
    let leaf_err = open_file_leaf_nofollow(&dir.join("leaf_sym.txt"), SafeOpenOptions::read_only()).unwrap_err();
    assert!(is_symlink_io_error(&leaf_err, &anchor, Path::new("leaf_sym.txt")), "unexpected leaf_sym err: {leaf_err:?}");
    let dir_sym_err = open_dir_leaf_nofollow(&dir.join("dir_sym")).unwrap_err();
    assert!(is_symlink_io_error(&dir_sym_err, &anchor, Path::new("dir_sym")), "unexpected dir_sym err: {dir_sym_err:?}");
    assert!(open_file_leaf_nofollow(&dir.join("dir_sym/b.txt"), SafeOpenOptions::read_only()).is_ok());
    let inter_err = open_file_nofollow(&dir.join("dir_sym/b.txt"), SafeOpenOptions::read_only()).unwrap_err();
    assert!(is_symlink_io_error(&inter_err, &anchor, Path::new("dir_sym")), "unexpected intermediate dir_sym err: {inter_err:?}");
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
  ] {
    assert_eq!(merge_event_kind(a, b), exp);
  }
}

#[tokio::test]
async fn local_watcher_directory_tracking_and_file_rename_classification() {
  let dir = TestDir::new("watch-dir-track");
  dir.mkdir("seeded_dir");
  dir.write("src_file.txt", "hello");

  let fs = local_fs();
  let watcher = fs.watch_with(dir.url(""), WatchOptions { debounce_ms: Some(10), filter: None }).unwrap();
  let (mut stream, _unsub) = watch_rx(&watcher);
  let changes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<url::Url>::new()));
  let changes_cb = std::sync::Arc::clone(&changes);
  let _unsub_change = watcher.on_change(move |u| {
    changes_cb.lock().expect("lock changes").push(u);
  });
  wait_ready(&watcher).await;

  // 1. Removing a pre-existing seeded directory emits RemoveDir and does not fire on_change.
  std::fs::remove_dir(dir.join("seeded_dir")).unwrap();
  let ev_rm_seeded = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/seeded_dir/")).await;
  assert!(ev_rm_seeded.is_some(), "expected RemoveDir for seeded_dir");

  // 2. Creating and renaming a directory emits RemoveDir for source and CreateDir for dest without firing on_change.
  dir.mkdir("live_dir");
  let ev_mk_live = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/live_dir/")).await;
  assert!(ev_mk_live.is_some(), "expected CreateDir for live_dir");

  std::fs::rename(dir.join("live_dir"), dir.join("renamed_dir")).unwrap();
  let mut saw_rm_live = false;
  let mut saw_mk_renamed = false;
  let _ = next_matching_event(
    &mut stream,
    Duration::from_secs(3),
    |_| {},
    |e| {
      if e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/live_dir/") {
        saw_rm_live = true;
      }
      if e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/renamed_dir/") {
        saw_mk_renamed = true;
      }
      saw_rm_live && saw_mk_renamed
    },
  )
  .await;
  assert!(saw_rm_live, "expected RemoveDir for renamed source directory live_dir");
  assert!(saw_mk_renamed, "expected CreateDir for renamed dest directory renamed_dir");

  {
    let recorded = changes.lock().expect("lock changes");
    assert!(
      !recorded.iter().any(|u| {
        let s = u.as_str();
        s.ends_with("/seeded_dir") || s.ends_with("/seeded_dir/") || s.ends_with("/live_dir") || s.ends_with("/live_dir/") || s.ends_with("/renamed_dir") || s.ends_with("/renamed_dir/")
      }),
      "directory remove/rename leaked into on_change: {recorded:?}"
    );
  }

  // 3. Reusing a removed directory path as a regular file clears stale known_dirs state.
  dir.write("seeded_dir", "reused-as-file");
  let ev_file_create = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.is_file() && e.url.as_str().ends_with("/seeded_dir")).await;
  assert!(ev_file_create.is_some(), "expected file event for reused seeded_dir path");
  std::fs::remove_file(dir.join("seeded_dir")).unwrap();
  let ev_file_rm = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::Remove && e.url.as_str().ends_with("/seeded_dir")).await;
  assert!(ev_file_rm.is_some(), "expected Remove (not RemoveDir) when file reusing directory path is removed");

  // 4. Renaming a regular file emits Remove for the source path.
  std::fs::rename(dir.join("src_file.txt"), dir.join("dst_file.txt")).unwrap();
  let ev_src_rm = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::Remove && e.url.as_str().ends_with("/src_file.txt")).await;
  assert!(ev_src_rm.is_some(), "expected Remove event for renamed file source path src_file.txt");

  watcher.dispose();
}

#[tokio::test]
async fn local_watcher_events_filtering_and_policy_confinement() {
  let dir = TestDir::new("watch-dir");
  dir.mkdir("allowed");
  dir.mkdir("denied");

  let fs = local_fs();
  let intercept = FsIntercept::allow(dir.url("allowed/").as_str(), FsPermissionSet::ALL);
  let confined = fs.with_intercept(intercept).unwrap();

  let opts = WatchOptions { debounce_ms: Some(10), filter: Some(WatchFilter::Patterns(vec!["**/*.txt".into()])) };
  let watcher = confined.watch_with(dir.url("allowed/"), opts).unwrap();
  let (mut stream, _unsub) = watch_rx(&watcher);
  wait_ready(&watcher).await;

  let assert_allowed = |e: &WatchEvent| {
    let s = e.url.as_str();
    assert!(!s.ends_with("/denied/secret.txt") && !s.ends_with("/allowed/skip.tmp") && !s.ends_with("/allowed/ignore.md"), "unexpected watcher event for filtered or denied path: {e:?}");
  };

  dir.write("allowed/skip.tmp", "tmp");
  dir.write("denied/secret.txt", "no");
  dir.write("allowed/ignore.md", "md");
  dir.write("allowed/hit.txt", "yes");

  let ev = next_matching_event(&mut stream, Duration::from_secs(3), assert_allowed, |e| e.url.as_str().ends_with("/allowed/hit.txt")).await;
  assert!(ev.is_some(), "expected watch event for allowed/hit.txt");

  dir.write("allowed/hit.txt", "modified");
  let ev_mod = next_matching_event(&mut stream, Duration::from_secs(3), assert_allowed, |e| e.url.as_str().ends_with("/allowed/hit.txt") && e.kind == WatchEventKind::Modify)
    .await
    .expect("expected modify event for allowed/hit.txt");
  assert_eq!(ev_mod.kind, WatchEventKind::Modify);

  std::fs::remove_file(dir.join("allowed/hit.txt")).unwrap();
  let ev_rem = next_matching_event(&mut stream, Duration::from_secs(3), assert_allowed, |e| e.url.as_str().ends_with("/allowed/hit.txt") && e.kind == WatchEventKind::Remove).await;
  assert!(ev_rem.is_some(), "expected remove event for allowed/hit.txt");

  watcher.dispose();
  assert!(watcher.is_closed());
  while let Ok(ev) = stream.try_recv() {
    assert_allowed(&ev);
  }
}

#[tokio::test]
async fn local_fs_copy_policies_recursive_merge_and_fileref_lifecycle() {
  let dir = TestDir::new("local-cp");
  let fs = local_fs();

  // Single-file conflict controls.
  dir.write("src.txt", "fresh-content");
  dir.write("dst.txt", "keep");
  let (src_u, dst_u) = (dir.url("src.txt"), dir.url("dst.txt"));
  assert_eq!(fs.copy_with(&src_u, &dst_u, CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.read_text(&dst_u).await.unwrap(), "keep");
  assert_eq!(fs.copy_with(&src_u, &dst_u, CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.read_text(&dst_u).await.unwrap(), "keep");
  assert_eq!(fs.copy_with(&src_u, &dst_u, CopyOptions::default()).await.unwrap(), 13);
  assert_eq!(fs.read_text(&dst_u).await.unwrap(), "fresh-content");

  // Recursive directory merge into existing destination directory.
  dir.write("tree_src/shared.txt", "src-ver");
  dir.write("tree_src/nested/new.txt", "new");
  dir.write("tree_dst/pre.txt", "pre-existing");
  dir.write("tree_dst/shared.txt", "dst-ver");
  let (ts_u, td_u) = (dir.url("tree_src"), dir.url("tree_dst"));

  assert_eq!(fs.copy_with(&ts_u, &td_u, CopyOptions { recursive: true, force: false, ..Default::default() }).await.unwrap(), 3);
  assert_eq!(fs.read_text(dir.url("tree_dst/pre.txt")).await.unwrap(), "pre-existing");
  assert_eq!(fs.read_text(dir.url("tree_dst/shared.txt")).await.unwrap(), "dst-ver");
  assert_eq!(fs.read_text(dir.url("tree_dst/nested/new.txt")).await.unwrap(), "new");

  assert_eq!(fs.copy_with(&ts_u, &td_u, CopyOptions { recursive: true, force: false, error_on_exist: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.copy_with(&ts_u, &td_u, CopyOptions { recursive: true, ..Default::default() }).await.unwrap(), 10);
  assert_eq!(fs.read_text(dir.url("tree_dst/shared.txt")).await.unwrap(), "src-ver");
  assert_eq!(fs.read_text(dir.url("tree_dst/pre.txt")).await.unwrap(), "pre-existing");

  // Directory-over-file and file-over-directory collisions fail cleanly.
  dir.write("plain_file", "stay");
  assert_eq!(fs.copy_with(&ts_u, dir.url("plain_file"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.read_text(dir.url("plain_file")).await.unwrap(), "stay");
  assert_eq!(fs.copy_with(&src_u, &td_u, CopyOptions { force: false, ..Default::default() }).await.unwrap_err().code, FsErrorCode::IsADirectory);

  // FileRef slice guards and Fs lifecycle methods on LocalFs.
  let fref = fs.file(&src_u).unwrap();
  assert_eq!(fref.text().await.unwrap(), "fresh-content");
  let sl = fref.slice(Some(0), Some(5));
  assert_eq!(sl.text().await.unwrap(), "fresh");
  assert_eq!(sl.write("nope").await.unwrap_err().code, FsErrorCode::InvalidPath);

  let cp_u = dir.url("via_ref.txt");
  assert_eq!(fs.copy(&src_u, &cp_u).await.unwrap(), 13);
  assert_eq!(fs.copy_with(&src_u, &cp_u, CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  let mv_u = dir.url("via_ref_moved.txt");
  fs.rename(&cp_u, &mv_u).await.unwrap();
  assert!(!fs.exists(&cp_u).await.unwrap());
  assert_eq!(fs.file(&mv_u).unwrap().text().await.unwrap(), "fresh-content");
  fs.remove(&mv_u).await.unwrap();
  assert!(!fs.exists(&mv_u).await.unwrap());
}

#[cfg(unix)]
#[tokio::test]
async fn local_confined_copy_and_merge_preserve_nofollow_safety() {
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

  // Escaping destination symlink is blocked under both force: true and force: false.
  for opts in [CopyOptions::default(), CopyOptions { force: false, ..Default::default() }, CopyOptions { force: false, error_on_exist: true, ..Default::default() }] {
    let err = fs.copy_with(root.url("src/a.txt"), root.url("dst_escape.txt"), opts).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert!(!err.message.contains(&out_str));
  }
  assert_eq!(std::fs::read_to_string(&secret).unwrap(), "untouched");

  // Recursive merge rejects escaping directory symlink and internal directory symlink (never follows symlink as merge dir).
  let err_dir = fs.copy_with(root.url("src"), root.url("dst_escape_dir"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap_err();
  assert!(matches!(err_dir.code, FsErrorCode::InterceptDenied | FsErrorCode::AlreadyExists));
  assert!(!outside.join("a.txt").exists());
  let err_int = fs.copy_with(root.url("src"), root.url("internal_dir_link/"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(err_int.code, FsErrorCode::AlreadyExists);
  assert!(!root.join("real_dir/a.txt").exists());

  // Internal file symlink is skipped under force: false without modifying target.
  assert_eq!(fs.copy_with(root.url("src/a.txt"), root.url("internal_file_link"), CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.read_text(root.url("target.txt")).await.unwrap(), "internal");
}

#[tokio::test]
async fn copy_tree_depth_cap_and_local_copy_failure_cleanup() {
  let dir = TestDir::new("copy-depth-cleanup");
  let fs = local_fs();

  // Build a 66-level nested directory tree (> MAX_COPY_DEPTH = 64) and verify copy_tree rejects it.
  let mut deep = dir.join("src");
  for _ in 0..66 {
    deep.push("d");
  }
  std::fs::create_dir_all(&deep).unwrap();
  std::fs::write(deep.join("leaf.txt"), "too-deep").unwrap();
  let err = fs.copy_with(dir.url("src"), dir.url("dst"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InvalidPath);

  // On Linux, /proc/self/mem is a regular file whose read() fails with EIO after open() succeeds,
  // exercising LocalFs::copy_with cleanup when force == false.
  #[cfg(target_os = "linux")]
  {
    let proc_mem = url::Url::from_file_path("/proc/self/mem").unwrap();
    let dst = dir.join("no_leak.bin");
    let err = fs.copy_with(proc_mem, dir.url("no_leak.bin"), CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await.expect_err("copying /proc/self/mem should fail on read");
    assert!(matches!(err.code, FsErrorCode::Unknown | FsErrorCode::PermissionDenied), "unexpected error code copying /proc/self/mem: {:?}", err.code);
    assert!(!dst.exists(), "failed copy_with(force: false) must not leak destination file");
  }
}

#[tokio::test]
async fn local_fs_hard_link_semantics_confinement_and_policy() {
  let root = TestDir::new("hl-root");
  let outside = TestDir::new("hl-out");
  root.write("a.txt", "hello-local");
  root.mkdir("subdir");
  let secret = outside.write("secret.txt", "top-secret");

  let fs = local_fs();
  #[cfg(feature = "memory")]
  let _mem = fs.mount("memory:", std::sync::Arc::new(cordis_fs::MemoryFs::new())).unwrap();

  // Unconfined hard_link: shared inode, shared writes, unlink preservation.
  fs.hard_link(root.url("a.txt"), root.url("b.txt")).await.unwrap();
  let sa = fs.stat(root.url("a.txt")).await.unwrap();
  let sb = fs.stat(root.url("b.txt")).await.unwrap();
  #[cfg(unix)]
  assert_eq!((sa.dev, sa.ino), (sb.dev, sb.ino));
  assert_eq!(fs.read_text(root.url("b.txt")).await.unwrap(), "hello-local");
  fs.write_file(root.url("b.txt"), "mutated").await.unwrap();
  assert_eq!(fs.read_text(root.url("a.txt")).await.unwrap(), "mutated");
  fs.remove(root.url("a.txt")).await.unwrap();
  assert_eq!(fs.read_text(root.url("b.txt")).await.unwrap(), "mutated");

  // Error cases: AlreadyExists, IsADirectory, CrossesDevices.
  assert_eq!(fs.hard_link(root.url("b.txt"), root.url("b.txt")).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.hard_link(root.url("subdir"), root.url("subdir_hl")).await.unwrap_err().code, FsErrorCode::IsADirectory);
  #[cfg(feature = "memory")]
  assert_eq!(fs.hard_link(root.url("b.txt"), "memory:///x.txt").await.unwrap_err().code, FsErrorCode::CrossesDevices);

  // Confined LocalFs: internal hard_link succeeds; symlink escape and read-only escalation are blocked.
  #[cfg(unix)]
  {
    root.symlink(outside.path(), "escape_dir");
    let cfs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);
    cfs.hard_link(root.url("b.txt"), root.url("c.txt")).await.unwrap();
    assert_eq!(cfs.read_text(root.url("c.txt")).await.unwrap(), "mutated");

    let out_str = outside.path().to_string_lossy().to_string();
    let e1 = cfs.hard_link(root.url("escape_dir/secret.txt"), root.url("stolen.txt")).await.unwrap_err();
    assert_eq!(e1.code, FsErrorCode::InterceptDenied);
    assert!(!e1.message.contains(&out_str));
    assert!(!root.join("stolen.txt").exists());

    let e2 = cfs.hard_link(root.url("b.txt"), root.url("escape_dir/injected.txt")).await.unwrap_err();
    assert_eq!(e2.code, FsErrorCode::InterceptDenied);
    assert!(!e2.message.contains(&out_str));
    assert!(!outside.join("injected.txt").exists());
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "top-secret");

    // Read-only source + writable destination policy denies hard_link.
    root.write("ro/file.txt", "readonly");
    root.mkdir("rw");
    let ro_rw =
      local_fs().with_intercept(FsIntercept::allow(root.url("ro/").as_str(), FsPermissionSet::READ).with_rule(root.url("rw/").as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
    assert_eq!(ro_rw.hard_link(root.url("ro/file.txt"), root.url("rw/escalated.txt")).await.unwrap_err().code, FsErrorCode::InterceptDenied);

    // Symlink (internal and escaping) and FIFO sources are rejected non-blockingly in both unconfined and confined LocalFs.
    root.symlink("b.txt", "sym_internal");
    root.symlink(&secret, "sym_escape");
    let fifo = root.join("pipe.fifo");
    create_fifo(&fifo);
    let dl = Duration::from_secs(2);
    for target_fs in [&fs, &cfs] {
      for (src_rel, dst_rel) in [("sym_internal", "hl_sym_int"), ("sym_escape", "hl_sym_esc"), ("pipe.fifo", "hl_fifo")] {
        let err = tokio::time::timeout(dl, target_fs.hard_link(root.url(src_rel), root.url(dst_rel))).await.expect("hard_link hung").unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotSupported, "expected NotSupported for hard_link({src_rel})");
        assert!(!err.message.contains(&out_str));
        assert!(!root.join(dst_rel).exists());
      }
    }
  }
}

#[tokio::test]
async fn copy_with_write_only_destination_local_and_memory() {
  async fn exercise_write_only_copy(admin: &Fs, scoped: &Fs, src_base: &str, dst_base: &str, denied_base: &str, test_symlinks: bool) {
    let su = |rel: &str| format!("{src_base}{rel}");
    let du = |rel: &str| format!("{dst_base}{rel}");
    let nu = |rel: &str| format!("{denied_base}{rel}");

    // Confirm public lstat on write-only destination is still denied (no READ permission).
    admin.write_file(du("existing.txt"), "keep-me").await.unwrap();
    assert_eq!(scoped.lstat(du("existing.txt")).await.unwrap_err().code, FsErrorCode::InterceptDenied);

    // Non-force file copy: absent destination succeeds.
    admin.write_file(su("single.txt"), "payload").await.unwrap();
    let n = scoped.copy_with(su("single.txt"), du("fresh.txt"), CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await.unwrap();
    assert_eq!(n, 7);
    assert_eq!(admin.read_text(du("fresh.txt")).await.unwrap(), "payload");

    // Non-force file copy: existing file skips when error_on_exist=false and errors when error_on_exist=true.
    assert_eq!(scoped.copy_with(su("single.txt"), du("existing.txt"), CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
    assert_eq!(admin.read_text(du("existing.txt")).await.unwrap(), "keep-me");
    assert_eq!(scoped.copy_with(su("single.txt"), du("existing.txt"), CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::AlreadyExists);

    // Non-force file copy: existing directory returns IsADirectory.
    admin.mkdir_all(du("existing_dir")).await.unwrap();
    assert_eq!(scoped.copy_with(su("single.txt"), du("existing_dir"), CopyOptions { force: false, ..Default::default() }).await.unwrap_err().code, FsErrorCode::IsADirectory);

    // Recursive directory copy into absent and existing write-only destination.
    admin.mkdir_all(su("tree/sub")).await.unwrap();
    admin.write_file(su("tree/a.txt"), "aaa").await.unwrap();
    admin.write_file(su("tree/sub/b.txt"), "bbbb").await.unwrap();
    let total = scoped.copy_with(su("tree"), du("copied_tree"), CopyOptions { recursive: true, force: false, error_on_exist: true, ..Default::default() }).await.unwrap();
    assert_eq!(total, 7);
    assert_eq!(admin.read_text(du("copied_tree/a.txt")).await.unwrap(), "aaa");
    assert_eq!(admin.read_text(du("copied_tree/sub/b.txt")).await.unwrap(), "bbbb");

    // Recursive merge into existing write-only destination directory.
    admin.write_file(su("tree/sub/c.txt"), "cc").await.unwrap();
    let merged = scoped.copy_with(su("tree"), du("copied_tree"), CopyOptions { recursive: true, force: false, ..Default::default() }).await.unwrap();
    assert_eq!(merged, 2);
    assert_eq!(admin.read_text(du("copied_tree/sub/c.txt")).await.unwrap(), "cc");

    // Symlink collision copy on write-only destination.
    if test_symlinks {
      admin.mkdir_all(su("sym_src")).await.unwrap();
      admin.write_file(su("sym_src/target.txt"), "t").await.unwrap();
      admin.symlink("target.txt", su("sym_src/link")).await.unwrap();

      // Initial recursive copy creates the symlink; verify link itself is write-only (lstat denied).
      scoped.copy_with(su("sym_src"), du("sym_dst"), CopyOptions { recursive: true, force: false, error_on_exist: true, ..Default::default() }).await.unwrap();
      assert_eq!(admin.read_link(du("sym_dst/link")).await.unwrap(), "target.txt");
      assert_eq!(scoped.lstat(du("sym_dst/link")).await.unwrap_err().code, FsErrorCode::InterceptDenied);

      // Collision with existing symlink: force=false + error_on_exist=false skips; error_on_exist=true returns AlreadyExists; force=true replaces.
      scoped.copy_with(su("sym_src"), du("sym_dst"), CopyOptions { recursive: true, force: false, ..Default::default() }).await.unwrap();
      assert_eq!(
        scoped.copy_with(su("sym_src"), du("sym_dst"), CopyOptions { recursive: true, force: false, error_on_exist: true, ..Default::default() }).await.unwrap_err().code,
        FsErrorCode::AlreadyExists
      );
      scoped.copy_with(su("sym_src"), du("sym_dst"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap();
      assert_eq!(admin.read_link(du("sym_dst/link")).await.unwrap(), "target.txt");

      // Symlink colliding with an existing directory returns IsADirectory.
      admin.mkdir_all(du("sym_dir_hit/link")).await.unwrap();
      assert_eq!(scoped.copy_with(su("sym_src"), du("sym_dir_hit"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::IsADirectory);
    }

    // Write-denied destination is rejected with InterceptDenied.
    assert_eq!(scoped.copy_with(su("single.txt"), nu("blocked.txt"), CopyOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(scoped.copy_with(su("tree"), nu("blocked_tree"), CopyOptions { recursive: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  }

  // 1. LocalFs mount.
  let dir = TestDir::new("wo-copy-local");
  dir.mkdir("src");
  dir.mkdir("dst");
  dir.mkdir("denied");
  let local_admin = local_fs();
  let local_scoped = local_admin
    .with_intercept(
      FsIntercept::allow(dir.url("src/").as_str(), FsPermissionSet::READ)
        .with_rule(dir.url("dst/").as_str(), FsPermissionSet::WRITE)
        .with_rule(dir.url("dst/sym_dst/target.txt").as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)
        .with_rule(dir.url("dst/sym_dir_hit/target.txt").as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)
        .with_rule(dir.url("denied/").as_str(), FsPermissionSet::READ),
    )
    .unwrap();
  exercise_write_only_copy(&local_admin, &local_scoped, dir.url("src/").as_str(), dir.url("dst/").as_str(), dir.url("denied/").as_str(), cfg!(unix)).await;

  // 2. MemoryFs mount.
  #[cfg(feature = "memory")]
  {
    let mem_admin = cordis_fs::Fs::new();
    let _guard = mem_admin.mount("memory:", std::sync::Arc::new(cordis_fs::MemoryFs::new())).unwrap();
    mem_admin.mkdir_all("memory:///src").await.unwrap();
    mem_admin.mkdir_all("memory:///dst").await.unwrap();
    mem_admin.mkdir_all("memory:///denied").await.unwrap();
    let mem_scoped = mem_admin
      .with_intercept(
        FsIntercept::allow("memory:///src/", FsPermissionSet::READ)
          .with_rule("memory:///dst/", FsPermissionSet::WRITE)
          .with_rule("memory:///dst/sym_dst/target.txt", FsPermissionSet::READ | FsPermissionSet::WRITE)
          .with_rule("memory:///dst/sym_dir_hit/target.txt", FsPermissionSet::READ | FsPermissionSet::WRITE)
          .with_rule("memory:///denied/", FsPermissionSet::READ),
      )
      .unwrap();
    exercise_write_only_copy(&mem_admin, &mem_scoped, "memory:///src/", "memory:///dst/", "memory:///denied/", true).await;
  }
}

#[tokio::test]
async fn local_confined_deep_nested_ops_and_symlink_containment() {
  let root = TestDir::new("deep-conf-root");
  let outside = TestDir::new("deep-conf-out");
  let secret = outside.write("secret.txt", "classified");
  let fs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);

  // Build a depth-40 nested directory path (>= 32) and verify CRUD + metadata + realpath.
  let depth = 40usize;
  let deep_dir_rel: String = (0..depth).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/");
  let deep_file_rel = format!("{deep_dir_rel}/leaf.txt");
  fs.mkdir_all(root.url(&format!("{deep_dir_rel}/"))).await.unwrap();
  fs.write_file(root.url(&deep_file_rel), "deep-payload").await.unwrap();
  assert_eq!(fs.read_text(root.url(&deep_file_rel)).await.unwrap(), "deep-payload");
  let st = fs.stat(root.url(&deep_file_rel)).await.unwrap();
  assert_eq!(st.entry_type, EntryType::File);
  assert_eq!(st.size, 12);
  assert_eq!(fs.realpath(root.url(&deep_file_rel)).await.unwrap(), root.url(&deep_file_rel));

  // Verify repeated concurrent confined reads hit the cached root handle cleanly.
  let mut handles = Vec::new();
  for _ in 0..8 {
    let fs_c = fs.clone();
    let u = root.url(&deep_file_rel);
    handles.push(tokio::spawn(async move { fs_c.read_text(u).await.unwrap() }));
  }
  for h in handles {
    assert_eq!(h.await.unwrap(), "deep-payload");
  }

  #[cfg(unix)]
  {
    // Internal relative symlink using `..` from depth 40 to a sibling branch inside confinement.
    root.write("d0/sibling/ok.txt", "sibling-ok");
    let up = vec![".."; depth - 1].join("/");
    let rel_target = format!("{up}/sibling/ok.txt");
    root.symlink(&rel_target, &format!("{deep_dir_rel}/rel_ok"));
    assert_eq!(fs.read_text(root.url(&format!("{deep_dir_rel}/rel_ok"))).await.unwrap(), "sibling-ok");
    assert_eq!(fs.realpath(root.url(&format!("{deep_dir_rel}/rel_ok"))).await.unwrap(), root.url("d0/sibling/ok.txt"));

    // Internal absolute symlink pointing inside confinement.
    root.symlink(root.join(&deep_file_rel), "abs_internal");
    assert_eq!(fs.read_text(root.url("abs_internal")).await.unwrap(), "deep-payload");
    assert_eq!(fs.realpath(root.url("abs_internal")).await.unwrap(), root.url(&deep_file_rel));

    // Escaping relative and absolute symlinks at depth 40 must be blocked without leaking outside path.
    let out_str = outside.path().to_string_lossy().to_string();
    let escape_up = vec![".."; depth + 2].join("/");
    root.symlink(format!("{escape_up}/etc/passwd"), &format!("{deep_dir_rel}/esc_rel"));
    root.symlink(&secret, &format!("{deep_dir_rel}/esc_abs"));
    for rel in [format!("{deep_dir_rel}/esc_rel"), format!("{deep_dir_rel}/esc_abs")] {
      let err = fs.read_text(root.url(&rel)).await.unwrap_err();
      assert_eq!(err.code, FsErrorCode::InterceptDenied);
      assert!(!err.message.contains(&out_str));
      let rp_err = fs.realpath(root.url(&rel)).await.unwrap_err();
      assert_eq!(rp_err.code, FsErrorCode::InterceptDenied);
      assert!(!rp_err.message.contains(&out_str));
    }
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "classified");
  }
}

#[tokio::test]
async fn cached_confinement_root_detects_unlink_swap_and_symlink_replacement() {
  let parent = TestDir::new("conf-root-lifecycle");
  let outside = TestDir::new("conf-root-outside");
  outside.write("secret.txt", "outside-secret");
  let root_path = parent.mkdir("root");
  let root_url = parent.url("root/");
  let fs = confined_local_fs(&root_url, FsPermissionSet::ALL);

  // Warm the confinement root cache.
  fs.write_file(parent.url("root/a.txt"), "v1").await.unwrap();
  assert_eq!(fs.read_text(parent.url("root/a.txt")).await.unwrap(), "v1");

  // 1. Unlinked root: writes and reads must fail with NotFound rather than silently using the unlinked fd.
  std::fs::remove_dir_all(&root_path).unwrap();
  assert_eq!(fs.write_file(parent.url("root/b.txt"), "ghost").await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(fs.read_text(parent.url("root/a.txt")).await.unwrap_err().code, FsErrorCode::NotFound);

  // 2. Swapped root: recreate root, warm cache, then swap directory with a fresh directory at the same path.
  std::fs::create_dir(&root_path).unwrap();
  fs.write_file(parent.url("root/old.txt"), "old-data").await.unwrap();
  let old_moved = parent.join("root_old");
  std::fs::rename(&root_path, &old_moved).unwrap();
  std::fs::create_dir(&root_path).unwrap();

  assert_eq!(fs.read_text(parent.url("root/old.txt")).await.unwrap_err().code, FsErrorCode::NotFound);
  fs.write_file(parent.url("root/new.txt"), "new-data").await.unwrap();
  assert_eq!(std::fs::read_to_string(root_path.join("new.txt")).unwrap(), "new-data");
  assert!(!old_moved.join("new.txt").exists(), "write must target the new root, not the old moved directory");

  // 3. Symlink-replaced root: replace cached root with a symlink to outside directory.
  #[cfg(unix)]
  {
    std::fs::remove_dir_all(&root_path).unwrap();
    std::os::unix::fs::symlink(outside.path(), &root_path).unwrap();
    assert_eq!(fs.read_text(parent.url("root/secret.txt")).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.write_file(parent.url("root/pwn.txt"), "bad").await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.write_file_with(parent.url("root/pwn_atomic.txt"), "bad", WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert!(!outside.join("pwn.txt").exists());
    assert!(!outside.join("pwn_atomic.txt").exists());
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_trailing_slash_symlink_remove_and_rename_do_not_mutate_target() {
  let root = TestDir::new("trail-sym-local");
  root.write("real_dir/keep.txt", "precious");
  root.symlink(root.join("real_dir"), "abs_link");
  root.mkdir("sub");
  root.symlink("../real_dir", "sub/rel_link");

  for fs in [local_fs(), confined_local_fs(&root.url(""), FsPermissionSet::ALL)] {
    for link in ["abs_link", "sub/rel_link"] {
      let link_slash = root.url(&format!("{link}/"));
      let link_plain = root.url(link);
      let moved = root.url("moved");
      let moved_slash = root.url("moved/");

      assert_eq!(fs.remove(link_slash.clone()).await.unwrap_err().code, FsErrorCode::NotADirectory);
      assert_eq!(fs.remove_all(link_slash.clone()).await.unwrap_err().code, FsErrorCode::NotADirectory);
      assert_eq!(fs.rename(link_slash, moved.clone()).await.unwrap_err().code, FsErrorCode::NotADirectory);
      assert_eq!(fs.rename(link_plain, moved_slash).await.unwrap_err().code, FsErrorCode::NotADirectory);

      assert!(std::fs::symlink_metadata(root.join(link)).unwrap().file_type().is_symlink());
      assert_eq!(std::fs::read_to_string(root.join("real_dir/keep.txt")).unwrap(), "precious");
      assert!(!root.join("moved").exists());
    }
  }
}

#[tokio::test]
async fn local_root_rotation_cache_eviction_and_confined_symlink_loops() {
  // 1. Mounted root directory rotation: swap in a pre-populated staging directory and rotate via Fs::rename.
  let parent = TestDir::new("root-rotate");
  parent.write("root/file.txt", "gen1");
  parent.write("staging/file.txt", "gen2");
  let base_fs = local_fs();
  let confined = base_fs.with_intercept(FsIntercept::allow(parent.url("root/").as_str(), FsPermissionSet::ALL)).unwrap();
  assert_eq!(confined.read_text(parent.url("root/file.txt")).await.unwrap(), "gen1");

  std::fs::rename(parent.join("root"), parent.join("rotated_gen1")).unwrap();
  std::fs::rename(parent.join("staging"), parent.join("root")).unwrap();

  assert_eq!(confined.read_text(parent.url("root/file.txt")).await.unwrap(), "gen2");
  let entries = confined.readdir(parent.url("root/")).await.unwrap();
  assert_eq!(entries.iter().map(|e| e.name()).collect::<Vec<_>>(), vec!["file.txt"]);
  confined.write_file_with(parent.url("root/atomic.txt"), "gen2-atomic", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read_to_string(parent.join("root/atomic.txt")).unwrap(), "gen2-atomic");
  assert!(!parent.join("rotated_gen1/atomic.txt").exists(), "rotated-out root must not receive writes");

  base_fs.rename(parent.url("root"), parent.url("rotated_gen2")).await.unwrap();
  parent.write("root/file.txt", "gen3");
  assert_eq!(confined.read_text(parent.url("root/file.txt")).await.unwrap(), "gen3");
  assert_eq!(std::fs::read_to_string(parent.join("rotated_gen2/file.txt")).unwrap(), "gen2");

  // 2. ROOT_CACHE_MAX (256) eviction under concurrent contention across 300 distinct roots on one LocalFs.
  let cache_dir = TestDir::new("root-cache-evict");
  let local = std::sync::Arc::new(LocalFs::new());
  let shared = Fs::new();
  let _guard = shared.mount("file:", local.clone()).unwrap();
  let root_count = 300usize;
  let mut tasks = Vec::with_capacity(root_count);
  for i in 0..root_count {
    let rel = format!("r{i}");
    cache_dir.mkdir(&rel);
    let cfs = shared.with_intercept(FsIntercept::allow(cache_dir.url(&format!("{rel}/")).as_str(), FsPermissionSet::ALL)).unwrap();
    let file_url = cache_dir.url(&format!("{rel}/data.txt"));
    let expected = format!("payload-{i}");
    tasks.push(tokio::spawn(async move {
      cfs.write_file(&file_url, expected.as_str()).await.unwrap();
      let got = cfs.read_text(&file_url).await.unwrap();
      assert_eq!(got, expected);
    }));
  }
  for t in tasks {
    t.await.unwrap();
  }
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 256 }");

  // Evicted roots transparently reopen and continue enforcing confinement boundaries.
  let r0_fs = shared.with_intercept(FsIntercept::allow(cache_dir.url("r0/").as_str(), FsPermissionSet::ALL)).unwrap();
  assert_eq!(r0_fs.read_text(cache_dir.url("r0/data.txt")).await.unwrap(), "payload-0");
  assert_eq!(r0_fs.read_text(cache_dir.url("r299/data.txt")).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // 3. Confined symlink loops and chains hitting MAX_LINKS = 40 without infinite recursion.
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
    // 40 symlink hops (hop_39 -> ... -> hop_0 -> target.txt) succeeds.
    assert_eq!(lfs.read_text(loop_dir.url("hop_39")).await.unwrap(), "reached");
    assert_eq!(lfs.realpath(loop_dir.url("hop_39")).await.unwrap(), loop_dir.url("target.txt"));

    // Self-loop, mutual cycle, and 41-hop chain (hop_40) exceed MAX_LINKS = 40 and fail with InvalidPath.
    for bad in ["self_loop", "cycle_a", "hop_40"] {
      let u = loop_dir.url(bad);
      assert_eq!(lfs.read_text(&u).await.unwrap_err().code, FsErrorCode::InvalidPath, "read_text({bad})");
      assert_eq!(lfs.stat(&u).await.unwrap_err().code, FsErrorCode::InvalidPath, "stat({bad})");
      assert_eq!(lfs.realpath(&u).await.unwrap_err().code, FsErrorCode::InvalidPath, "realpath({bad})");
    }
  }
}

#[tokio::test]
async fn root_cache_hit_reuse_and_deterministic_lru_eviction() {
  let root_dir = TestDir::new("root-cache-lru");
  let local = std::sync::Arc::new(LocalFs::new());
  let shared = Fs::new();
  let _guard = shared.mount("file:", local.clone()).unwrap();

  // 1. Cache hit reuse on repeated operations against one confined root.
  root_dir.mkdir("single");
  let single_fs = shared.with_intercept(FsIntercept::allow(root_dir.url("single/").as_str(), FsPermissionSet::ALL)).unwrap();
  for i in 0..5 {
    let payload = format!("iter-{i}");
    single_fs.write_file_with(root_dir.url("single/f.txt"), payload.as_str(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
    assert_eq!(single_fs.read_text(root_dir.url("single/f.txt")).await.unwrap(), payload);
    assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 1 }");
  }

  // Unlinked root invalidates and removes the stale entry during atomic write.
  std::fs::remove_dir_all(root_dir.join("single")).unwrap();
  assert_eq!(single_fs.write_file_with(root_dir.url("single/f.txt"), "gone", WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 0 }");

  // 2. Deterministic LRU eviction: fill 256 roots (r0..r255), promote r0 to MRU, insert r256.
  //    r1 (the LRU entry) must be evicted while r0 remains cached.
  let mut root_fs = Vec::with_capacity(257);
  for i in 0..257usize {
    let rel = format!("r{i}");
    root_dir.mkdir(&rel);
    root_fs.push(shared.with_intercept(FsIntercept::allow(root_dir.url(&format!("{rel}/")).as_str(), FsPermissionSet::ALL)).unwrap());
  }
  for (i, cfs) in root_fs.iter().enumerate().take(256) {
    cfs.write_file(root_dir.url(&format!("r{i}/a.txt")), "ok").await.unwrap();
  }
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 256 }");

  // Touch r0 so it becomes MRU and r1 becomes LRU.
  assert_eq!(root_fs[0].read_text(root_dir.url("r0/a.txt")).await.unwrap(), "ok");
  // Insert r256: must evict r1, keeping r0.
  root_fs[256].write_file(root_dir.url("r256/a.txt"), "ok").await.unwrap();
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 256 }");

  // Removing r1 on disk and accessing it must NOT reduce cached_roots (r1 was already evicted).
  std::fs::remove_dir_all(root_dir.join("r1")).unwrap();
  assert_eq!(root_fs[1].read_text(root_dir.url("r1/a.txt")).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 256 }");

  // Removing r0 on disk and accessing it MUST reduce cached_roots from 256 to 255 (r0 was cached).
  std::fs::remove_dir_all(root_dir.join("r0")).unwrap();
  assert_eq!(root_fs[0].read_text(root_dir.url("r0/a.txt")).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 255 }");
}

#[tokio::test]
async fn cross_mount_local_rename_partial_file_cleanup_and_empty_dir() {
  let dir = TestDir::new("xmount-local-rename");
  dir.mkdir("src_mount");
  dir.mkdir("dst_mount");

  let fs = Fs::new();
  let _m_root = fs.mount("file:", std::sync::Arc::new(LocalFs::new())).unwrap();
  let _m_dst = fs.mount(dir.url("dst_mount/").as_str(), std::sync::Arc::new(LocalFs::new())).unwrap();

  // On Linux, /proc/self/mem opens cleanly but fails mid-read with EIO; cross-mount rename onto an
  // absent destination must clean up the partially created file, while preserving a pre-existing target.
  #[cfg(target_os = "linux")]
  {
    let proc_mem = url::Url::from_file_path("/proc/self/mem").unwrap();
    let partial_dst = dir.join("dst_mount/no_partial.bin");
    let err = fs.rename(&proc_mem, dir.url("dst_mount/no_partial.bin")).await.expect_err("cross-mount rename from /proc/self/mem should fail");
    assert!(matches!(err.code, FsErrorCode::Unknown | FsErrorCode::PermissionDenied), "unexpected error code renaming /proc/self/mem: {:?}", err.code);
    assert!(!partial_dst.exists(), "failed cross-mount file rename must not leave partial destination file behind");

    let existing_dst = dir.write("dst_mount/pre_existing.bin", "keep-me");
    let err2 = fs.rename(&proc_mem, dir.url("dst_mount/pre_existing.bin")).await.expect_err("cross-mount rename from /proc/self/mem onto existing file should fail");
    assert!(matches!(err2.code, FsErrorCode::Unknown | FsErrorCode::PermissionDenied), "unexpected error code renaming /proc/self/mem onto existing: {:?}", err2.code);
    assert!(existing_dst.exists(), "failed cross-mount file rename must not delete pre-existing target file");
  }

  // Cross-mount directory rename onto an existing empty directory succeeds.
  dir.write("src_mount/dir_ok/a.txt", "hello");
  dir.write("src_mount/dir_ok/sub/b.txt", "world");
  dir.mkdir("dst_mount/empty_target");
  fs.rename(dir.url("src_mount/dir_ok"), dir.url("dst_mount/empty_target")).await.unwrap();
  assert!(!dir.join("src_mount/dir_ok").exists());
  assert_eq!(fs.read_text(dir.url("dst_mount/empty_target/a.txt")).await.unwrap(), "hello");
  assert_eq!(fs.read_text(dir.url("dst_mount/empty_target/sub/b.txt")).await.unwrap(), "world");

  // Cross-mount directory rename onto a non-empty directory fails with DirectoryNotEmpty.
  dir.write("src_mount/dir_fail/x.txt", "x");
  dir.write("dst_mount/non_empty/keep.txt", "stay");
  assert_eq!(fs.rename(dir.url("src_mount/dir_fail"), dir.url("dst_mount/non_empty")).await.unwrap_err().code, FsErrorCode::DirectoryNotEmpty);
  assert!(dir.join("src_mount/dir_fail/x.txt").exists());
  assert_eq!(fs.read_text(dir.url("dst_mount/non_empty/keep.txt")).await.unwrap(), "stay");

  // Cross-mount directory rename onto a regular file fails with NotADirectory.
  dir.write("dst_mount/plain_file", "not-a-dir");
  assert_eq!(fs.rename(dir.url("src_mount/dir_fail"), dir.url("dst_mount/plain_file")).await.unwrap_err().code, FsErrorCode::NotADirectory);
  assert!(dir.join("src_mount/dir_fail/x.txt").exists());
  assert_eq!(fs.read_text(dir.url("dst_mount/plain_file")).await.unwrap(), "not-a-dir");
}

#[tokio::test]
async fn local_watcher_fifo_debounce_compaction_and_excluded_subtree_filtering() {
  // 1. Rapid repeated writes to one file coalesce and trigger stale-generation compaction while
  //    preserving delivery for all distinct files.
  let dir = TestDir::new("watch-fifo-debounce");
  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let watcher = fs.watch_with(dir.url(""), WatchOptions { debounce_ms: Some(25), filter: None }).unwrap();
  let (mut stream, _unsub) = watch_rx(&watcher);
  wait_ready(&watcher).await;

  dir.write("first.txt", "1");
  for i in 0..300 {
    dir.write("hot.txt", format!("v{i}"));
  }
  dir.write("second.txt", "2");

  let (mut saw_first, mut saw_hot, mut saw_second) = (false, false, false);
  let _ = next_matching_event(
    &mut stream,
    Duration::from_secs(3),
    |_| {},
    |e| {
      if e.url.as_str().ends_with("/first.txt") {
        saw_first = true;
      } else if e.url.as_str().ends_with("/hot.txt") {
        saw_hot = true;
      } else if e.url.as_str().ends_with("/second.txt") {
        saw_second = true;
      }
      saw_first && saw_hot && saw_second
    },
  )
  .await;
  assert!(saw_first && saw_hot && saw_second, "expected all debounced files (first={saw_first}, hot={saw_hot}, second={saw_second})");
  watcher.dispose();

  // 2. Confined watcher with WatchFilter::Patterns(["src/**"]) discards excluded target/ bursts
  //    in memory without leaking events and still delivers src/ events and blocks symlink escapes.
  let fdir = TestDir::new("watch-excluded-subtree");
  fdir.mkdir("src");
  fdir.mkdir("target");
  let outside = TestDir::new("watch-excluded-outside");
  outside.write("secret.txt", "classified");
  let ffs = confined_local_fs(&fdir.url(""), FsPermissionSet::ALL);
  let fwatch = ffs.watch_with(fdir.url(""), WatchOptions { debounce_ms: Some(15), filter: Some(WatchFilter::Patterns(vec!["src/**".into()])) }).unwrap();
  let (mut fstream, _funsub) = watch_rx(&fwatch);
  wait_ready(&fwatch).await;

  for i in 0..100 {
    fdir.write(&format!("target/build_{i}.o"), "obj");
  }
  #[cfg(unix)]
  fdir.symlink(outside.join("secret.txt"), "src/escape_link");
  fdir.write("src/sentinel.rs", "fn main() {}");

  let mut leaked_excluded = false;
  let mut leaked_escape = false;
  let hit = next_matching_event(
    &mut fstream,
    Duration::from_secs(3),
    |e| {
      if e.url.as_str().contains("/target/") {
        leaked_excluded = true;
      }
      if e.url.as_str().ends_with("/escape_link") || e.url.as_str().contains("secret.txt") {
        leaked_escape = true;
      }
    },
    |e| e.url.as_str().ends_with("/src/sentinel.rs"),
  )
  .await;
  assert!(hit.is_some(), "expected sentinel event under src/");
  assert!(!leaked_excluded, "excluded target/ events must not be emitted");
  assert!(!leaked_escape, "escaping symlink under src/ must not be emitted");
  fwatch.dispose();

  // 3. WatchFilter::Predicate must never be invoked with is_dir=true for regular files.
  let pdir = TestDir::new("watch-predicate-isdir");
  pdir.mkdir("sub");
  let pfs = confined_local_fs(&pdir.url(""), FsPermissionSet::ALL);
  let wrong_file_flag = Arc::new(AtomicBool::new(false));
  let wrong_clone = Arc::clone(&wrong_file_flag);
  let pwatch = pfs
    .watch_with(
      pdir.url(""),
      WatchOptions {
        debounce_ms: Some(15),
        filter: Some(WatchFilter::Predicate(Arc::new(move |rel, is_dir| {
          if rel == "sub/plain.txt" && is_dir {
            wrong_clone.store(true, Ordering::Release);
          }
          is_dir || rel.ends_with(".txt")
        }))),
      },
    )
    .unwrap();
  let (mut pstream, _punsub) = watch_rx(&pwatch);
  wait_ready(&pwatch).await;

  pdir.write("sub/plain.txt", "hello");
  let phit = next_matching_event(&mut pstream, Duration::from_secs(3), |_| {}, |e| e.url.as_str().ends_with("/sub/plain.txt")).await;
  assert!(phit.is_some(), "expected predicate-matched file event");
  assert!(!wrong_file_flag.load(Ordering::Acquire), "predicate must not receive is_dir=true for a regular file");
  pwatch.dispose();
}

#[tokio::test]
async fn atomic_write_rejects_mid_stream_root_rotation_for_subdir_and_file_roots() {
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

  fn has_temp_files(dir: &std::path::Path) -> bool {
    std::fs::read_dir(dir).into_iter().flatten().flatten().any(|e| e.file_name().to_str().is_some_and(cordis_fs::is_temporary_file))
  }

  // 1. Subdirectory non-exclusive atomic write with mid-stream root rotation.
  {
    let parent = TestDir::new("atomic-midstream-subdir");
    parent.mkdir("root/sub");
    let fs = confined_local_fs(&parent.url("root/"), FsPermissionSet::ALL);
    let (body, opened_rx, proceed_tx) = gated_stream(b"non-exclusive-payload");
    let target_url = parent.url("root/sub/out.txt");
    let write_task = tokio::spawn({
      let fs = fs.clone();
      let u = target_url.clone();
      async move { fs.write_file_with(u, body, WriteOptions { atomic: true, exclusive: false, ..Default::default() }).await }
    });
    opened_rx.await.unwrap();
    std::fs::rename(parent.join("root"), parent.join("root_old")).unwrap();
    std::fs::create_dir_all(parent.join("root/sub")).unwrap();
    proceed_tx.send(()).unwrap();

    let err = write_task.await.unwrap().unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert!(!parent.join("root_old/sub/out.txt").exists(), "rotated-out subdir must not receive committed file");
    assert!(!parent.join("root/sub/out.txt").exists(), "new root subdir must not receive stale file");
    assert!(!has_temp_files(&parent.join("root_old/sub")), "temp file must be cleaned up on commit denial");
  }

  // 2. Subdirectory exclusive atomic write with mid-stream root rotation.
  {
    let parent = TestDir::new("atomic-midstream-subdir-excl");
    parent.mkdir("root/sub");
    let fs = confined_local_fs(&parent.url("root/"), FsPermissionSet::ALL);
    let (body, opened_rx, proceed_tx) = gated_stream(b"exclusive-payload");
    let target_url = parent.url("root/sub/excl.txt");
    let write_task = tokio::spawn({
      let fs = fs.clone();
      let u = target_url.clone();
      async move { fs.write_file_with(u, body, WriteOptions { atomic: true, exclusive: true, ..Default::default() }).await }
    });
    opened_rx.await.unwrap();
    std::fs::rename(parent.join("root"), parent.join("root_old")).unwrap();
    std::fs::create_dir_all(parent.join("root/sub")).unwrap();
    proceed_tx.send(()).unwrap();

    let err = write_task.await.unwrap().unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert!(!parent.join("root_old/sub/excl.txt").exists(), "rotated-out subdir must not receive exclusive file");
    assert!(!parent.join("root/sub/excl.txt").exists());
    assert!(!has_temp_files(&parent.join("root_old/sub")), "temp file must be cleaned up on exclusive commit denial");
  }

  // 3. Single-file confinement root with mid-stream parent rotation.
  {
    let parent = TestDir::new("atomic-midstream-fileroot");
    let target_path = parent.write("root/target.txt", "original");
    let file_url = parent.url("root/target.txt");
    let local = std::sync::Arc::new(LocalFs::new());
    let (body, opened_rx, proceed_tx) = gated_stream(b"rotated-file-root");
    let write_task = tokio::spawn({
      let local = std::sync::Arc::clone(&local);
      let u = file_url.clone();
      let ctx = OpContext::confined(target_path);
      async move { local.write(u, body, WriteOptions { atomic: true, ..Default::default() }, &ctx).await }
    });
    opened_rx.await.unwrap();
    std::fs::rename(parent.join("root"), parent.join("root_old")).unwrap();
    std::fs::create_dir(parent.join("root")).unwrap();
    proceed_tx.send(()).unwrap();

    let err = write_task.await.unwrap().unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert_eq!(std::fs::read_to_string(parent.join("root_old/target.txt")).unwrap(), "original");
    assert!(!has_temp_files(&parent.join("root_old")));
  }

  #[cfg(unix)]
  {
    // 4a. Symlink-replaced directory root during subdirectory atomic write.
    let parent = TestDir::new("atomic-midstream-sym-dir");
    let outside = TestDir::new("atomic-midstream-sym-out");
    outside.mkdir("sub");
    parent.mkdir("root/sub");
    let fs = confined_local_fs(&parent.url("root/"), FsPermissionSet::ALL);
    let (body, opened_rx, proceed_tx) = gated_stream(b"pwn-subdir");
    let write_task = tokio::spawn({
      let fs = fs.clone();
      let u = parent.url("root/sub/pwn.txt");
      async move { fs.write_file_with(u, body, WriteOptions { atomic: true, ..Default::default() }).await }
    });
    opened_rx.await.unwrap();
    std::fs::rename(parent.join("root"), parent.join("root_old")).unwrap();
    std::os::unix::fs::symlink(outside.path(), parent.join("root")).unwrap();
    proceed_tx.send(()).unwrap();

    let err = write_task.await.unwrap().unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert!(!outside.join("sub/pwn.txt").exists());
    assert!(!parent.join("root_old/sub/pwn.txt").exists());

    // 4b. Symlink-replaced single-file confinement root mid-stream.
    let fparent = TestDir::new("atomic-midstream-sym-file");
    let foutside = TestDir::new("atomic-midstream-sym-file-out");
    foutside.write("secret.txt", "keep-secret");
    let target_path = fparent.write("root/target.txt", "orig");
    let file_url = fparent.url("root/target.txt");
    let local = std::sync::Arc::new(LocalFs::new());
    let (body, opened_rx, proceed_tx) = gated_stream(b"pwn-file");
    let write_task = tokio::spawn({
      let local = std::sync::Arc::clone(&local);
      let u = file_url.clone();
      let ctx = OpContext::confined(target_path);
      async move { local.write(u, body, WriteOptions { atomic: true, ..Default::default() }, &ctx).await }
    });
    opened_rx.await.unwrap();
    std::fs::remove_file(fparent.join("root/target.txt")).unwrap();
    std::os::unix::fs::symlink(foutside.join("secret.txt"), fparent.join("root/target.txt")).unwrap();
    proceed_tx.send(()).unwrap();

    let err = write_task.await.unwrap().unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert_eq!(std::fs::read_to_string(foutside.join("secret.txt")).unwrap(), "keep-secret");
  }
}

#[tokio::test]
async fn local_copy_preserve_timestamps_dereference_and_confinement() {
  let root = TestDir::new("cp-ts-deref-root");
  let outside = TestDir::new("cp-ts-deref-out");
  let secret = outside.write("secret.txt", "outside-secret");
  let fs = local_fs();

  let t_root = 1_650_000_000_000i64;
  let t_sub = 1_660_000_000_000i64;
  let t_file_a = 1_670_000_000_000i64;
  let t_file_b = 1_680_000_000_000i64;

  // Build local source tree with distinct historical timestamps.
  root.write("src/a.txt", "local-alpha");
  root.write("src/sub/b.txt", "local-bravo");
  fs.set_times(root.url("src/a.txt"), FileTimes { accessed_ms: Some(t_file_a), modified_ms: Some(t_file_a) }).await.unwrap();
  fs.set_times(root.url("src/sub/b.txt"), FileTimes { accessed_ms: Some(t_file_b), modified_ms: Some(t_file_b) }).await.unwrap();
  fs.set_times(root.url("src/sub"), FileTimes { accessed_ms: Some(t_sub), modified_ms: Some(t_sub) }).await.unwrap();
  fs.set_times(root.url("src"), FileTimes { accessed_ms: Some(t_root), modified_ms: Some(t_root) }).await.unwrap();

  // Single-file LocalFs copy preserves timestamps (even on read-only source files).
  #[cfg(unix)]
  fs.set_permissions(root.url("src/a.txt"), 0o444).await.unwrap();
  fs.copy_with(root.url("src/a.txt"), root.url("single_no_ts.txt"), CopyOptions::default()).await.unwrap();
  assert!(fs.stat(root.url("single_no_ts.txt")).await.unwrap().mtime_ms > t_file_a);
  fs.copy_with(root.url("src/a.txt"), root.url("single_ts.txt"), CopyOptions { preserve_timestamps: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.stat(root.url("single_ts.txt")).await.unwrap().mtime_ms, t_file_a);
  #[cfg(unix)]
  {
    assert_eq!(fs.stat(root.url("single_ts.txt")).await.unwrap().mode.unwrap() & 0o777, 0o444);
    fs.set_permissions(root.url("src/a.txt"), 0o644).await.unwrap();
    fs.set_permissions(root.url("single_ts.txt"), 0o644).await.unwrap();
    fs.set_permissions(root.url("single_no_ts.txt"), 0o644).await.unwrap();
    fs.set_times(root.url("src/a.txt"), FileTimes { accessed_ms: Some(t_file_a), modified_ms: Some(t_file_a) }).await.unwrap();
    fs.set_times(root.url("src"), FileTimes { accessed_ms: Some(t_root), modified_ms: Some(t_root) }).await.unwrap();
  }

  // Recursive LocalFs copy preserves file and directory timestamps in reverse post-order.
  fs.copy_with(root.url("src"), root.url("dst_tree"), CopyOptions { recursive: true, preserve_timestamps: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.stat(root.url("dst_tree/a.txt")).await.unwrap().mtime_ms, t_file_a);
  assert_eq!(fs.stat(root.url("dst_tree/sub/b.txt")).await.unwrap().mtime_ms, t_file_b);
  assert_eq!(fs.stat(root.url("dst_tree/sub")).await.unwrap().mtime_ms, t_sub);
  assert_eq!(fs.stat(root.url("dst_tree")).await.unwrap().mtime_ms, t_root);

  // Cross-mount LocalFs <-> MemoryFs timestamp preservation.
  #[cfg(feature = "memory")]
  {
    let _mg = fs.mount("memory:", std::sync::Arc::new(cordis_fs::MemoryFs::new())).unwrap();
    fs.copy_with(root.url("src"), "memory:///from_local", CopyOptions { recursive: true, preserve_timestamps: true, ..Default::default() }).await.unwrap();
    assert_eq!(fs.stat("memory:///from_local/a.txt").await.unwrap().mtime_ms, t_file_a);
    assert_eq!(fs.stat("memory:///from_local/sub/b.txt").await.unwrap().mtime_ms, t_file_b);
    assert_eq!(fs.stat("memory:///from_local/sub").await.unwrap().mtime_ms, t_sub);
    assert_eq!(fs.stat("memory:///from_local").await.unwrap().mtime_ms, t_root);

    fs.copy_with("memory:///from_local", root.url("from_mem"), CopyOptions { recursive: true, preserve_timestamps: true, ..Default::default() }).await.unwrap();
    assert_eq!(fs.stat(root.url("from_mem/a.txt")).await.unwrap().mtime_ms, t_file_a);
    assert_eq!(fs.stat(root.url("from_mem/sub/b.txt")).await.unwrap().mtime_ms, t_file_b);
    assert_eq!(fs.stat(root.url("from_mem/sub")).await.unwrap().mtime_ms, t_sub);
    assert_eq!(fs.stat(root.url("from_mem")).await.unwrap().mtime_ms, t_root);
  }

  #[cfg(unix)]
  {
    // Symlink dereferencing on LocalFs (file symlink, directory symlink, non-cyclic sibling symlinks).
    root.write("shared/item.txt", "shared-local");
    fs.set_times(root.url("shared/item.txt"), FileTimes { accessed_ms: None, modified_ms: Some(t_file_b) }).await.unwrap();
    fs.set_times(root.url("shared"), FileTimes { accessed_ms: None, modified_ms: Some(t_sub) }).await.unwrap();
    root.mkdir("sym_src");
    root.symlink("../src/a.txt", "sym_src/file_link");
    root.symlink("../shared", "sym_src/dir_a");
    root.symlink("../shared", "sym_src/dir_b");

    fs.copy_with(root.url("sym_src"), root.url("sym_deref"), CopyOptions { recursive: true, dereference: true, preserve_timestamps: true, ..Default::default() }).await.unwrap();
    assert_eq!(fs.lstat(root.url("sym_deref/file_link")).await.unwrap().entry_type, EntryType::File);
    assert_eq!(fs.read_text(root.url("sym_deref/file_link")).await.unwrap(), "local-alpha");
    assert_eq!(fs.stat(root.url("sym_deref/file_link")).await.unwrap().mtime_ms, t_file_a);
    for d in ["dir_a", "dir_b"] {
      assert_eq!(fs.lstat(root.url(&format!("sym_deref/{d}"))).await.unwrap().entry_type, EntryType::Directory);
      assert_eq!(fs.read_text(root.url(&format!("sym_deref/{d}/item.txt"))).await.unwrap(), "shared-local");
      assert_eq!(fs.stat(root.url(&format!("sym_deref/{d}/item.txt"))).await.unwrap().mtime_ms, t_file_b);
      assert_eq!(fs.stat(root.url(&format!("sym_deref/{d}"))).await.unwrap().mtime_ms, t_sub);
    }

    // Broken symlink under dereference: true returns NotFound.
    root.mkdir("broken_src");
    root.symlink("nonexistent.txt", "broken_src/dangling");
    assert_eq!(fs.copy_with(root.url("broken_src"), root.url("broken_dst"), CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::NotFound);

    // Symlink cycle (ancestor back-link and mutual 2-cycle) under dereference: true returns InvalidPath.
    root.mkdir("cycle_src/sub");
    root.symlink("..", "cycle_src/sub/back");
    assert_eq!(fs.copy_with(root.url("cycle_src"), root.url("cycle_dst"), CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InvalidPath);
    root.mkdir("mutual/a");
    root.mkdir("mutual/b");
    root.symlink("../b", "mutual/a/to_b");
    root.symlink("../a", "mutual/b/to_a");
    assert_eq!(fs.copy_with(root.url("mutual"), root.url("mutual_dst"), CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InvalidPath);

    // Symlink targeting destination, destination's parent, or a destination subdirectory fails with InvalidPath and creates zero nested dirs.
    root.mkdir("dst_contain/to_dst_src");
    root.symlink("../to_dst_out", "dst_contain/to_dst_src/out");
    assert_eq!(
      fs.copy_with(root.url("dst_contain/to_dst_src"), root.url("dst_contain/to_dst_out"), CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code,
      FsErrorCode::InvalidPath
    );
    assert!(!root.join("dst_contain/to_dst_out/out").exists());

    root.mkdir("dst_contain/to_parent_src");
    root.symlink("..", "dst_contain/to_parent_src/parent");
    assert_eq!(
      fs.copy_with(root.url("dst_contain/to_parent_src"), root.url("dst_contain/to_parent_out"), CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code,
      FsErrorCode::InvalidPath
    );
    assert!(!root.join("dst_contain/to_parent_out/parent").exists());

    root.mkdir("dst_contain/to_sub_src/sub");
    root.symlink("../../to_sub_out/sub", "dst_contain/to_sub_src/sub/loop");
    assert_eq!(
      fs.copy_with(root.url("dst_contain/to_sub_src"), root.url("dst_contain/to_sub_out"), CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code,
      FsErrorCode::InvalidPath
    );
    assert!(!root.join("dst_contain/to_sub_out/sub/loop").exists());

    // Symlinked destination parent still canonicalizes and rejects destination containment.
    root.mkdir("dst_contain/real_base");
    root.symlink("real_base", "dst_contain/alias_base");
    root.mkdir("dst_contain/alias_src");
    root.symlink("../real_base/alias_out", "dst_contain/alias_src/out");
    assert_eq!(
      fs.copy_with(root.url("dst_contain/alias_src"), root.url("dst_contain/alias_base/alias_out"), CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code,
      FsErrorCode::InvalidPath
    );
    assert!(!root.join("dst_contain/real_base/alias_out/out").exists());

    // Copying a subdirectory into its parent directory remains valid under dereference: true.
    root.write("sub_to_parent/sub/ok.txt", "ok-local");
    fs.copy_with(root.url("sub_to_parent/sub"), root.url("sub_to_parent"), CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap();
    assert_eq!(fs.read_text(root.url("sub_to_parent/ok.txt")).await.unwrap(), "ok-local");

    // Confined LocalFs rejects escaping file and directory symlinks under dereference: true with InterceptDenied.
    let cfs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);
    let out_str = outside.path().to_string_lossy().to_string();
    root.mkdir("esc_file_src");
    root.symlink(&secret, "esc_file_src/leak.txt");
    let e_file = cfs.copy_with(root.url("esc_file_src"), root.url("esc_file_dst"), CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err();
    assert_eq!(e_file.code, FsErrorCode::InterceptDenied);
    assert!(!e_file.message.contains(&out_str));
    assert!(!root.join("esc_file_dst/leak.txt").exists());

    root.mkdir("esc_dir_src");
    root.symlink(outside.path(), "esc_dir_src/out_dir");
    let e_dir = cfs.copy_with(root.url("esc_dir_src"), root.url("esc_dir_dst"), CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err();
    assert_eq!(e_dir.code, FsErrorCode::InterceptDenied);
    assert!(!e_dir.message.contains(&out_str));
    assert!(!root.join("esc_dir_dst/out_dir").exists());
  }
}

#[tokio::test]
async fn local_watcher_bounded_seeding_prompt_startup_and_depth_limit() {
  // 1. Deep (> MAX_SEED_DEPTH = 32) and wide directory tree: watch_with returns promptly without
  //    blocking on synchronous traversal, tracks shallow dirs, and falls back cleanly on deep dirs.
  let dir = TestDir::new("watch-bounded-seed");
  let mut deep = dir.join("deep");
  for i in 0..48 {
    deep.push(format!("l{i}"));
  }
  std::fs::create_dir_all(&deep).unwrap();
  for i in 0..128 {
    dir.mkdir(&format!("wide/w{i}"));
  }
  dir.mkdir("shallow_dir");

  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let watcher = fs.watch_with(dir.url(""), WatchOptions { debounce_ms: Some(10), filter: None }).unwrap();
  let (mut stream, _unsub) = watch_rx(&watcher);
  wait_ready(&watcher).await;

  // Immediate disposal during/after seeding exits cleanly without hanging.
  let quick = fs.watch_with(dir.url(""), WatchOptions { debounce_ms: Some(10), filter: None }).unwrap();
  quick.dispose();
  assert!(quick.is_closed());

  // Removing a shallow directory emits RemoveDir.
  std::fs::remove_dir(dir.join("shallow_dir")).unwrap();
  let ev_shallow = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/shallow_dir/")).await;
  assert!(ev_shallow.is_some(), "expected RemoveDir for shallow_dir");

  // Removing a leaf directory beyond MAX_SEED_DEPTH still classifies cleanly via fallback.
  std::fs::remove_dir(&deep).unwrap();
  let ev_deep = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/l47/")).await;
  assert!(ev_deep.is_some(), "expected RemoveDir fallback for deep leaf directory");
  watcher.dispose();

  // 2. Excluded subtrees are skipped during initial seeding while included directories are tracked.
  let fdir = TestDir::new("watch-seed-filter");
  fdir.mkdir("included/sub");
  fdir.mkdir("excluded/a/b/c");
  let ffs = confined_local_fs(&fdir.url(""), FsPermissionSet::ALL);
  let fwatch = ffs.watch_with(fdir.url(""), WatchOptions { debounce_ms: Some(10), filter: Some(WatchFilter::Patterns(vec!["included/**".into()])) }).unwrap();
  let (mut fstream, _funsub) = watch_rx(&fwatch);
  wait_ready(&fwatch).await;

  std::fs::remove_dir(fdir.join("excluded/a/b/c")).unwrap();
  std::fs::remove_dir(fdir.join("included/sub")).unwrap();
  let mut leaked_excluded = false;
  let ev_inc = next_matching_event(
    &mut fstream,
    Duration::from_secs(3),
    |e| {
      if e.url.as_str().contains("/excluded/") {
        leaked_excluded = true;
      }
    },
    |e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/included/sub/"),
  )
  .await;
  assert!(ev_inc.is_some(), "expected RemoveDir for included/sub");
  assert!(!leaked_excluded, "excluded subtree must not emit events");
  fwatch.dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn local_watcher_confined_seeding_skips_symlinks_and_cycles() {
  let root = TestDir::new("watch-seed-sym-root");
  let outside = TestDir::new("watch-seed-sym-out");
  outside.mkdir("ext_sub/nested");
  outside.write("ext_sub/secret.txt", "classified");

  root.mkdir("real_dir");
  root.symlink(outside.path(), "escape_dir");
  root.symlink(root.join("real_dir"), "internal_link");
  // Cyclic symlink pointing to parent would loop infinitely if seeding followed symlinks.
  root.symlink("..", "real_dir/self_cycle");

  // 1. Confined watcher skips escaping, internal, and cyclic symlinks during seeding and runtime.
  let cfs = confined_local_fs(&root.url(""), FsPermissionSet::ALL);
  let cwatch = cfs.watch_with(root.url(""), WatchOptions { debounce_ms: Some(10), filter: None }).unwrap();
  let (mut cstream, _cunsub) = watch_rx(&cwatch);
  wait_ready(&cwatch).await;

  outside.write("ext_sub/mutated.txt", "outside-change");
  root.mkdir("created_inside");
  let mut leaked_outside = false;
  let ev_mk = next_matching_event(
    &mut cstream,
    Duration::from_secs(3),
    |e| {
      if e.url.as_str().contains("ext_sub") || e.url.as_str().contains("escape_dir") {
        leaked_outside = true;
      }
    },
    |e| e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/created_inside/"),
  )
  .await;
  assert!(ev_mk.is_some(), "expected CreateDir for created_inside");
  assert!(!leaked_outside, "confined watcher must not emit events from outside symlink target");

  std::fs::remove_dir(root.join("created_inside")).unwrap();
  let ev_rm = next_matching_event(&mut cstream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/created_inside/")).await;
  assert!(ev_rm.is_some(), "expected RemoveDir for created_inside");
  cwatch.dispose();

  // 2. Unconfined watcher also skips cyclic symlinks during seeding without hanging.
  let ufs = local_fs();
  let uwatch = ufs.watch_with(root.url(""), WatchOptions { debounce_ms: Some(10), filter: None }).unwrap();
  let (mut ustream, _uunsub) = watch_rx(&uwatch);
  wait_ready(&uwatch).await;

  root.mkdir("unconfined_dir");
  let ev_umk = next_matching_event(&mut ustream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/unconfined_dir/")).await;
  assert!(ev_umk.is_some(), "expected CreateDir for unconfined_dir");
  std::fs::remove_dir(root.join("unconfined_dir")).unwrap();
  let ev_urm = next_matching_event(&mut ustream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/unconfined_dir/")).await;
  assert!(ev_urm.is_some(), "expected RemoveDir for unconfined_dir");
  uwatch.dispose();
}

#[tokio::test]
async fn local_watcher_runtime_directory_churn_and_remove_dir_tracking() {
  let dir = TestDir::new("watch-dir-churn");
  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let watcher = fs.watch_with(dir.url(""), WatchOptions { debounce_ms: Some(10), filter: None }).unwrap();
  let (mut stream, _unsub) = watch_rx(&watcher);
  let changes = Arc::new(std::sync::Mutex::new(Vec::<url::Url>::new()));
  let changes_cb = Arc::clone(&changes);
  let _unsub_change = watcher.on_change(move |u| {
    changes_cb.lock().expect("lock changes").push(u);
  });
  wait_ready(&watcher).await;

  // Rapidly churn directories to exercise runtime known_dirs insertion, removal, and LRU tracking.
  for i in 0..200 {
    let p = dir.mkdir(&format!("churn_{i}"));
    std::fs::remove_dir(p).unwrap();
  }

  // Create, observe, and rename a tracked directory after churn; verify RemoveDir / CreateDir classification.
  dir.mkdir("tracked_after_churn");
  let ev_mk = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/tracked_after_churn/")).await;
  assert!(ev_mk.is_some(), "expected CreateDir for tracked_after_churn");

  std::fs::rename(dir.join("tracked_after_churn"), dir.join("renamed_after_churn")).unwrap();
  let (mut saw_rm, mut saw_new) = (false, false);
  let _ = next_matching_event(
    &mut stream,
    Duration::from_secs(3),
    |_| {},
    |e| {
      if e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/tracked_after_churn/") {
        saw_rm = true;
      }
      if e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/renamed_after_churn/") {
        saw_new = true;
      }
      saw_rm && saw_new
    },
  )
  .await;
  assert!(saw_rm, "expected RemoveDir for renamed source directory after churn");
  assert!(saw_new, "expected CreateDir for renamed destination directory after churn");

  std::fs::remove_dir(dir.join("renamed_after_churn")).unwrap();
  let ev_rm_final = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/renamed_after_churn/")).await;
  assert!(ev_rm_final.is_some(), "expected RemoveDir for final directory removal");

  let recorded = changes.lock().expect("lock changes");
  assert!(!recorded.iter().any(|u| u.as_str().contains("tracked_after_churn") || u.as_str().contains("renamed_after_churn")), "directory lifecycle events leaked into on_change: {recorded:?}");
  watcher.dispose();
}

#[tokio::test(flavor = "current_thread")]
async fn single_thread_tokio_local_io_offloads_without_stalling_async_tasks() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  let dir = TestDir::new("single-thread-offload");
  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let file_url = dir.url("offload.bin");
  let atomic_url = dir.url("offload_atomic.bin");
  let dir_url = dir.url("");

  // Use an mpsc-driven background task so wakeups enter the normal FIFO run queue
  // (unlike yield_now, which defers until the run queue drains). If any local I/O op
  // ran synchronously inline on the current_thread worker, the op would never return
  // Poll::Pending and `ticks` would remain unchanged across the loop.
  let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
  let ticks = Arc::new(AtomicUsize::new(0));
  let t_bg = Arc::clone(&ticks);
  let ticker = tokio::spawn(async move {
    while matches!(tokio::time::timeout(Duration::from_secs(10), rx.recv()).await, Ok(Some(()))) {
      t_bg.fetch_add(1, Ordering::Relaxed);
    }
  });

  // Prime the ticker task once so it is parked on `rx.recv()`.
  tokio::task::yield_now().await;

  let payload = vec![b'a'; 1024];

  let before = ticks.load(Ordering::Relaxed);
  for _ in 0..8 {
    tx.send(()).unwrap();
    fs.write_file(&file_url, payload.clone()).await.unwrap();
  }
  assert!(ticks.load(Ordering::Relaxed) > before, "write_bytes must not run inline on the Tokio worker thread");

  let before = ticks.load(Ordering::Relaxed);
  for _ in 0..8 {
    tx.send(()).unwrap();
    fs.write_file_with(&atomic_url, payload.clone(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  }
  assert!(ticks.load(Ordering::Relaxed) > before, "atomic write_bytes must not run inline on the Tokio worker thread");

  let before = ticks.load(Ordering::Relaxed);
  for _ in 0..8 {
    tx.send(()).unwrap();
    let got = fs.read_bytes(&file_url).await.unwrap();
    assert_eq!(got.len(), payload.len());
  }
  assert!(ticks.load(Ordering::Relaxed) > before, "read_bytes must not run inline on the Tokio worker thread");

  let before = ticks.load(Ordering::Relaxed);
  for _ in 0..8 {
    tx.send(()).unwrap();
    let st = fs.stat(&file_url).await.unwrap();
    assert_eq!(st.size, payload.len() as u64);
  }
  assert!(ticks.load(Ordering::Relaxed) > before, "stat must not run inline on the Tokio worker thread");

  let before = ticks.load(Ordering::Relaxed);
  for _ in 0..8 {
    tx.send(()).unwrap();
    let entries = fs.readdir(&dir_url).await.unwrap();
    assert!(entries.len() >= 2);
  }
  assert!(ticks.load(Ordering::Relaxed) > before, "readdir must not run inline on the Tokio worker thread");

  drop(tx);
  ticker.await.unwrap();
}

#[tokio::test]
async fn concurrent_shorter_non_atomic_write_leaves_zero_stale_tail_bytes() {
  let dir = TestDir::new("shorter-write-trunc");
  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let target = dir.url("target.bin");

  // 1. Conditional (if_match) shorter write where O_TRUNC is skipped at open time must truncate cleanly.
  let long_payload = vec![b'L'; 4096];
  fs.write_file(&target, long_payload.clone()).await.unwrap();
  let ver = fs.stat(&target).await.unwrap().version.expect("version");
  let short_payload = b"short-tail-0".to_vec();
  fs.write_file_with(&target, short_payload.clone(), WriteOptions { if_match: Some(ver), ..Default::default() }).await.unwrap();
  let got = fs.read_bytes(&target).await.unwrap();
  assert_eq!(got, short_payload, "if_match shorter write left stale trailing bytes");

  // 2. Concurrent growth racing with shorter non-atomic write_bytes must never leave stale tail bytes
  //    after the shorter writer completes.
  let long_buf = vec![b'L'; 8192];
  let short_buf = vec![b'S'; 16];
  for _ in 0..32 {
    fs.write_file(&target, b"init".as_slice()).await.unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (fs_long, u_long, b_long, lp) = (fs.clone(), target.clone(), Arc::clone(&barrier), long_buf.clone());
    let (fs_short, u_short, b_short, sp) = (fs.clone(), target.clone(), Arc::clone(&barrier), short_buf.clone());
    let t_long = tokio::spawn(async move {
      b_long.wait().await;
      fs_long.write_file(&u_long, lp).await.unwrap();
    });
    let t_short = tokio::spawn(async move {
      b_short.wait().await;
      fs_short.write_file(&u_short, sp).await.unwrap();
    });
    t_long.await.unwrap();
    t_short.await.unwrap();

    // Inspect post-race file contents BEFORE any follow-up write so a stale tail left by the
    // racing shorter writer is caught immediately rather than masked by a subsequent truncation.
    let post_race = fs.read_bytes(&target).await.unwrap();
    assert!(
      post_race.len() == short_buf.len() || post_race.len() == long_buf.len(),
      "post-race file had unexpected length {} (neither short {} nor long {})",
      post_race.len(),
      short_buf.len(),
      long_buf.len()
    );
    if post_race.len() == short_buf.len() {
      assert!(post_race.iter().all(|&b| b == b'S' || b == b'L'), "post-race short file contained unexpected bytes: {post_race:?}");
    }

    // A subsequent shorter non-atomic write must always truncate to exact length with zero 'L' tail bytes.
    let final_short = b"final-clean-16!!".to_vec();
    fs.write_file(&target, final_short.clone()).await.unwrap();
    let after = fs.read_bytes(&target).await.unwrap();
    assert_eq!(after, final_short, "shorter non-atomic write left stale trailing bytes");
  }
}

#[tokio::test]
async fn concurrent_root_cache_contention_and_rotation_liveness() {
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

  // Also set up a second root that rotates concurrently to test Arc::ptr_eq stale invalidation.
  parent.write("rot/val.txt", "gen0");
  let rot_fs = shared.with_intercept(FsIntercept::allow(parent.url("rot/").as_str(), FsPermissionSet::ALL)).unwrap();
  assert_eq!(rot_fs.read_text(parent.url("rot/val.txt")).await.unwrap(), "gen0");

  let barrier = Arc::new(tokio::sync::Barrier::new(17));
  let mut tasks = Vec::with_capacity(17);
  for tid in 0..16usize {
    let (hfs, urls, bar) = (hot_fs.clone(), batch_urls.clone(), Arc::clone(&barrier));
    let f0 = urls[tid % 4].clone();
    tasks.push(tokio::spawn(async move {
      bar.wait().await;
      for _ in 0..25 {
        let st = hfs.stat(&f0).await.unwrap();
        assert_eq!(st.size, 4096);
        let bytes = hfs.read_bytes(&f0).await.unwrap();
        assert_eq!(bytes.len(), 4096);
        let batch = hfs.resolve_and_stat_batch(&urls, StatOptions::default()).await.unwrap();
        assert_eq!(batch.len(), 4);
        assert!(batch.iter().all(Result::is_ok));
      }
    }));
  }

  let (rfs, p_root, p_rot_url, bar) = (rot_fs.clone(), parent.path().to_path_buf(), parent.url("rot/val.txt"), Arc::clone(&barrier));
  tasks.push(tokio::spawn(async move {
    bar.wait().await;
    for generation in 1..=6usize {
      let staging = p_root.join(format!("rot_stage_{generation}"));
      let old = p_root.join(format!("rot_old_{generation}"));
      std::fs::create_dir(&staging).unwrap();
      let expected = format!("gen{generation}");
      std::fs::write(staging.join("val.txt"), &expected).unwrap();
      std::fs::rename(p_root.join("rot"), &old).unwrap();
      std::fs::rename(&staging, p_root.join("rot")).unwrap();
      assert_eq!(rfs.read_text(&p_rot_url).await.unwrap(), expected);
    }
  }));

  for t in tasks {
    t.await.unwrap();
  }
  assert_eq!(format!("{local:?}"), "LocalFs { cached_roots: 2 }");
}

#[tokio::test]
async fn local_watcher_reparents_and_prunes_descendant_dirs_on_rename_and_remove() {
  let dir = TestDir::new("watch-rename-subdirs");
  let outside = TestDir::new("watch-rename-outside");
  dir.mkdir("a/sub/deep");
  dir.mkdir("stale/child");
  outside.mkdir("moved/nested");

  let fs = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);
  let watcher = fs.watch_with(dir.url(""), WatchOptions { debounce_ms: Some(10), filter: None }).unwrap();
  let (mut stream, _unsub) = watch_rx(&watcher);
  wait_ready(&watcher).await;

  // Rename directory with nested subdirectories inside the watched root.
  std::fs::rename(dir.join("a"), dir.join("b")).unwrap();
  let ev_b = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/b/")).await;
  assert!(ev_b.is_some(), "expected CreateDir for renamed /b/");

  // Removing renamed descendants must be classified as RemoveDir, not Remove.
  std::fs::remove_dir(dir.join("b/sub/deep")).unwrap();
  let ev_deep = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.url.as_str().contains("/b/sub/deep")).await;
  assert_eq!(ev_deep.map(|e| e.kind), Some(WatchEventKind::RemoveDir), "expected RemoveDir for b/sub/deep");

  std::fs::remove_dir(dir.join("b/sub")).unwrap();
  let ev_sub = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.url.as_str().contains("/b/sub")).await;
  assert_eq!(ev_sub.map(|e| e.kind), Some(WatchEventKind::RemoveDir), "expected RemoveDir for b/sub");

  // Moving a pre-populated directory tree in from outside must seed its descendants.
  std::fs::rename(outside.join("moved"), dir.join("moved")).unwrap();
  let ev_moved = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/moved/")).await;
  assert!(ev_moved.is_some(), "expected CreateDir for moved-in /moved/");

  std::fs::remove_dir(dir.join("moved/nested")).unwrap();
  let ev_nested = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.url.as_str().contains("/moved/nested")).await;
  assert_eq!(ev_nested.map(|e| e.kind), Some(WatchEventKind::RemoveDir), "expected RemoveDir for moved/nested");

  // Moving a directory out must prune its descendants so a later file at the same path is classified as Remove.
  std::fs::rename(dir.join("stale"), outside.join("stale_out")).unwrap();
  let ev_stale = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/stale/")).await;
  assert!(ev_stale.is_some(), "expected RemoveDir for moved-out /stale/");

  dir.mkdir("stale");
  let ev_stale_new = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with("/stale/")).await;
  assert!(ev_stale_new.is_some(), "expected CreateDir for recreated /stale/");

  dir.write("stale/child", "now-a-file");
  let ev_file = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/stale/child")).await;
  assert!(ev_file.is_some(), "expected Create for recreated file /stale/child");

  std::fs::remove_file(dir.join("stale/child")).unwrap();
  let ev_rm_file = next_matching_event(&mut stream, Duration::from_secs(3), |_| {}, |e| e.url.as_str().contains("/stale/child")).await;
  assert_eq!(ev_rm_file.map(|e| e.kind), Some(WatchEventKind::Remove), "expected Remove (file) for stale/child after pruning");

  watcher.dispose();
}

#[tokio::test]
async fn local_fs_stats_timestamps_set_times_and_copy_preservation() {
  let dir = TestDir::new("local-timestamps");
  let fs = local_fs();

  let sub_url = dir.url("src/sub");
  fs.mkdir_all(&sub_url).await.unwrap();
  let file_url = dir.url("src/sub/data.txt");
  fs.write_file(&file_url, "hello").await.unwrap();

  let st0 = fs.stat(&file_url).await.unwrap();
  assert!(st0.atime_ms.is_some());
  let orig_birth = st0.birthtime_ms;

  // Round-trip set_times for both accessed_ms and modified_ms (whole seconds for broad FS compatibility).
  let target_atime = 1_700_000_111_000;
  let target_mtime = 1_700_000_222_000;
  fs.set_times(&file_url, FileTimes { accessed_ms: Some(target_atime), modified_ms: Some(target_mtime) }).await.unwrap();
  let st1 = fs.stat(&file_url).await.unwrap();
  assert_eq!(st1.atime_ms, Some(target_atime));
  assert_eq!(st1.mtime_ms, target_mtime);
  assert_eq!(st1.birthtime_ms, orig_birth);

  // Pre-epoch negative timestamp round-trip without overflow.
  let pre_epoch_atime = -86_400_000;
  let pre_epoch_mtime = -172_800_000;
  fs.set_times(&file_url, FileTimes { accessed_ms: Some(pre_epoch_atime), modified_ms: Some(pre_epoch_mtime) }).await.unwrap();
  let st_neg = fs.stat(&file_url).await.unwrap();
  assert_eq!(st_neg.atime_ms, Some(pre_epoch_atime));
  assert_eq!(st_neg.mtime_ms, pre_epoch_mtime);
  assert_eq!(st_neg.birthtime_ms, orig_birth);

  // Restore positive timestamps for copy tests and set directory timestamps too.
  fs.set_times(&file_url, FileTimes { accessed_ms: Some(target_atime), modified_ms: Some(target_mtime) }).await.unwrap();
  let dir_atime = 1_700_000_333_000;
  let dir_mtime = 1_700_000_444_000;
  fs.set_times(&sub_url, FileTimes { accessed_ms: Some(dir_atime), modified_ms: Some(dir_mtime) }).await.unwrap();

  // Same-provider LocalFs copy preserves both atime_ms and mtime_ms.
  let same_copy = dir.url("same_copy.txt");
  fs.copy_with(&file_url, &same_copy, CopyOptions { preserve_timestamps: true, ..Default::default() }).await.unwrap();
  let st_same = fs.stat(&same_copy).await.unwrap();
  assert_eq!(st_same.atime_ms, Some(target_atime));
  assert_eq!(st_same.mtime_ms, target_mtime);

  // Cross-provider LocalFs <-> MemoryFs copy preserves both atime_ms and mtime_ms for files and directories.
  #[cfg(feature = "memory")]
  {
    let _mem = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();

    // Re-apply source timestamps since same_copy read file_url (which updates kernel relatime atime).
    fs.set_times(&file_url, FileTimes { accessed_ms: Some(target_atime), modified_ms: Some(target_mtime) }).await.unwrap();
    fs.copy_with(&file_url, "memory:///from_local.txt", CopyOptions { preserve_timestamps: true, ..Default::default() }).await.unwrap();
    let st_to_mem = fs.stat("memory:///from_local.txt").await.unwrap();
    assert_eq!(st_to_mem.atime_ms, Some(target_atime));
    assert_eq!(st_to_mem.mtime_ms, target_mtime);

    // Re-apply directory timestamps in case reading src/sub updated its atime on the host FS.
    fs.set_times(&sub_url, FileTimes { accessed_ms: Some(dir_atime), modified_ms: Some(dir_mtime) }).await.unwrap();
    fs.set_times(&file_url, FileTimes { accessed_ms: Some(target_atime), modified_ms: Some(target_mtime) }).await.unwrap();

    fs.copy_with(dir.url("src"), "memory:///tree_from_local", CopyOptions { recursive: true, preserve_timestamps: true, ..Default::default() }).await.unwrap();
    let st_mem_dir = fs.stat("memory:///tree_from_local/sub").await.unwrap();
    assert_eq!(st_mem_dir.atime_ms, Some(dir_atime));
    assert_eq!(st_mem_dir.mtime_ms, dir_mtime);
    let st_mem_file = fs.stat("memory:///tree_from_local/sub/data.txt").await.unwrap();
    assert_eq!(st_mem_file.atime_ms, Some(target_atime));
    assert_eq!(st_mem_file.mtime_ms, target_mtime);

    // Copy back MemoryFs -> LocalFs (recursive directory).
    let back_dir = dir.url("from_mem");
    fs.copy_with("memory:///tree_from_local", &back_dir, CopyOptions { recursive: true, preserve_timestamps: true, ..Default::default() }).await.unwrap();
    let st_back_dir = fs.stat(dir.url("from_mem/sub")).await.unwrap();
    assert_eq!(st_back_dir.atime_ms, Some(dir_atime));
    assert_eq!(st_back_dir.mtime_ms, dir_mtime);
    let st_back_file = fs.stat(dir.url("from_mem/sub/data.txt")).await.unwrap();
    assert_eq!(st_back_file.atime_ms, Some(target_atime));
    assert_eq!(st_back_file.mtime_ms, target_mtime);
  }
}

#[test]
fn safe_open_primitives_reject_traversal_symlinks_and_fifos() {
  use cordis_fs::local::safe_open::{PathTarget, create_dir_all_nofollow_temp, open_path_nofollow, open_regular_file_in_dir};
  use std::ffi::OsStr;
  use std::io::{self, Read as _, Write as _};

  let td = TestDir::new("safe-open");
  let root = td.path();

  // 1. Empty paths rejected.
  assert_eq!(create_dir_all_nofollow_temp(Path::new(""), true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  assert_eq!(open_path_nofollow(Path::new("")).err().unwrap().kind(), io::ErrorKind::InvalidInput);

  // 2. Happy path: nested directory creation, regular file append/read, and open_path_nofollow targets.
  let nested = root.join("sub").join("deep");
  let cap_dir = create_dir_all_nofollow_temp(&nested, true).unwrap();
  {
    let mut f = open_regular_file_in_dir(&cap_dir, OsStr::new("data.bin"), true).unwrap();
    f.write_all(b"hello-safe-open").unwrap();
  }
  {
    let mut f = open_regular_file_in_dir(&cap_dir, OsStr::new("data.bin"), false).unwrap();
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"hello-safe-open");
  }
  let data_path = nested.join("data.bin");
  assert!(matches!(open_path_nofollow(&data_path), Ok(PathTarget::File(_))));
  assert!(matches!(open_path_nofollow(&nested), Ok(PathTarget::Dir(_))));
  assert!(matches!(open_path_nofollow(Path::new(&format!("{}/", nested.display()))), Ok(PathTarget::Dir(_))));
  assert_eq!(open_path_nofollow(Path::new(&format!("{}/", data_path.display()))).err().unwrap().kind(), io::ErrorKind::InvalidInput);

  // Opening a subdirectory via open_regular_file_in_dir fails closed.
  let _ = create_dir_all_nofollow_temp(&nested.join("child"), true).unwrap();
  assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new("child"), false).unwrap_err().kind(), io::ErrorKind::InvalidInput);

  // 3. Parent traversal ('..') rejected across all three primitives.
  assert_eq!(create_dir_all_nofollow_temp(&nested.join("..").join("escape"), true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  assert_eq!(open_path_nofollow(&nested.join("..").join("deep").join("data.bin")).err().unwrap().kind(), io::ErrorKind::InvalidInput);
  assert_eq!(open_path_nofollow(&nested.join("..")).err().unwrap().kind(), io::ErrorKind::InvalidInput);
  assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new(".."), false).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
  assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new("../data.bin"), false).unwrap_err().kind(), io::ErrorKind::PermissionDenied);

  // 4. Symlinks (leaf and intermediate) and FIFOs rejected without following or blocking on Unix.
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;

    let leaf_sym_file = nested.join("leaf-file.lnk");
    symlink(&data_path, &leaf_sym_file).unwrap();
    assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new("leaf-file.lnk"), false).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new("leaf-file.lnk"), true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_path_nofollow(&leaf_sym_file).err().unwrap().kind(), io::ErrorKind::InvalidInput);

    let leaf_sym_dir = root.join("sym-dir");
    symlink(&nested, &leaf_sym_dir).unwrap();
    assert_eq!(create_dir_all_nofollow_temp(&leaf_sym_dir, true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_path_nofollow(&leaf_sym_dir).err().unwrap().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_path_nofollow(Path::new(&format!("{}/", leaf_sym_dir.display()))).err().unwrap().kind(), io::ErrorKind::InvalidInput);

    // Intermediate symlink component rejected.
    assert_eq!(create_dir_all_nofollow_temp(&leaf_sym_dir.join("next"), true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_path_nofollow(&leaf_sym_dir.join("data.bin")).err().unwrap().kind(), io::ErrorKind::InvalidInput);

    // FIFO rejected without blocking.
    let fifo = nested.join("pipe.fifo");
    create_fifo(&fifo);
    assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new("pipe.fifo"), false).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_regular_file_in_dir(&cap_dir, OsStr::new("pipe.fifo"), true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_path_nofollow(&fifo).err().unwrap().kind(), io::ErrorKind::InvalidData);
    assert_eq!(create_dir_all_nofollow_temp(&fifo, true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  }
}

#[cfg(unix)]
#[tokio::test]
async fn cached_root_ancestor_symlink_replacement_fails_closed() {
  use std::os::unix::fs::symlink;

  let dir = TestDir::new("cached-root-ancestor-symlink");

  // 1. Immediate parent directory of the confinement root replaced with a symlink to a relocated copy
  //    (same filesystem, so the root directory retains identical (dev, ino)).
  dir.write("parent/child/root/secret.txt", "top-secret");
  let root_url = dir.url("parent/child/root/");
  let secret_url = dir.url("parent/child/root/secret.txt");
  let confined = confined_local_fs(&root_url, FsPermissionSet::ALL);

  // Populate RootCache via a hot read.
  assert_eq!(confined.read_text(&secret_url).await.unwrap(), "top-secret");

  // Relocate `parent/child` and replace it with a symlink pointing to the relocated tree.
  let relocated = dir.join("relocated_child");
  std::fs::rename(dir.join("parent/child"), &relocated).unwrap();
  symlink(&relocated, dir.join("parent/child")).unwrap();

  // Subsequent cached operations must fail closed identically to cold opens.
  assert_eq!(confined.read_bytes(&secret_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.stat(&secret_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.readdir(&root_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.write_file(&secret_url, "tampered").await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // 2. Higher ancestor directory (`top`) replaced with a symlink after cache population.
  dir.write("top/mid/root2/data.txt", "nested-ok");
  let root2_url = dir.url("top/mid/root2/");
  let data_url = dir.url("top/mid/root2/data.txt");
  let confined2 = confined_local_fs(&root2_url, FsPermissionSet::ALL);

  assert_eq!(confined2.read_text(&data_url).await.unwrap(), "nested-ok");

  let relocated_top = dir.join("relocated_top");
  std::fs::rename(dir.join("top"), &relocated_top).unwrap();
  symlink(&relocated_top, dir.join("top")).unwrap();

  assert_eq!(confined2.read_bytes(&data_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined2.stat(&data_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // 3. File confinement root where an ancestor directory is replaced with a symlink.
  dir.write("fparent/fchild/single.txt", "one");
  let single_url = dir.url("fparent/fchild/single.txt");
  let confined_file = confined_local_fs(&single_url, FsPermissionSet::ALL);

  assert_eq!(confined_file.read_text(&single_url).await.unwrap(), "one");

  let relocated_fchild = dir.join("relocated_fchild");
  std::fs::rename(dir.join("fparent/fchild"), &relocated_fchild).unwrap();
  symlink(&relocated_fchild, dir.join("fparent/fchild")).unwrap();

  assert_eq!(confined_file.read_bytes(&single_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined_file.write_file_with(&single_url, b"two".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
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

  let fs = local_fs();
  let tree_url = dir.url("tree/");

  let cf = fs.walk_with(&tree_url, WalkOptions { contents_first: true, exclude: vec!["skip/**".into()], ..Default::default() }).try_collect::<Vec<_>>().await.unwrap();
  let rels: Vec<&str> = cf.iter().map(|e| e.relative_path.as_str()).collect();
  let pos = |name: &str| rels.iter().position(|&p| p == name).unwrap_or_else(|| panic!("missing {name} in {rels:?}"));
  assert!(pos("a/sub/deep.txt") < pos("a/sub"));
  assert!(pos("a/sub") < pos("a"));
  assert!(pos("a/1.txt") < pos("a"));
  assert!(pos("c/2.txt") < pos("c"));
  assert!(rels.contains(&"empty"));
  assert!(!rels.iter().any(|p| p.starts_with("skip")));

  // max_depth = 1 yields leaf directories without descending.
  let max1: Vec<String> = fs
    .walk_with(&tree_url, WalkOptions { contents_first: true, max_depth: Some(1), exclude: vec!["skip/**".into()], ..Default::default() })
    .try_collect::<Vec<_>>()
    .await
    .unwrap()
    .into_iter()
    .map(|e| e.relative_path)
    .collect();
  assert_eq!(max1, vec!["a", "b.txt", "c", "empty"]);

  // max_entries stops strictly without trailing Leave entries.
  let capped = fs.walk_with(&tree_url, WalkOptions { contents_first: true, max_entries: Some(3), exclude: vec!["skip/**".into()], ..Default::default() }).try_collect::<Vec<_>>().await.unwrap();
  assert_eq!(capped.len(), 3);

  // glob_with + contents_first on LocalFs.
  let globbed: Vec<String> =
    fs.glob_with(&tree_url, ["a/**"], WalkOptions { contents_first: true, ..Default::default() }).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  let gpos = |name: &str| globbed.iter().position(|p| p == name).unwrap_or_else(|| panic!("missing {name} in {globbed:?}"));
  assert!(gpos("a/sub/deep.txt") < gpos("a/sub"));
  assert!(gpos("a/sub") < gpos("a"));

  #[cfg(unix)]
  {
    dir.write("ext/inner/file.txt", "x");
    dir.symlink(dir.join("ext"), "tree/ext_link");
    dir.symlink(dir.join("tree"), "ext/inner/loop_dir");

    let followed: Vec<String> = fs
      .walk_with(&tree_url, WalkOptions { contents_first: true, follow_symlinks: true, exclude: vec!["skip/**".into()], ..Default::default() })
      .try_collect::<Vec<_>>()
      .await
      .unwrap()
      .into_iter()
      .map(|e| e.relative_path)
      .collect();
    let fpos = |name: &str| followed.iter().position(|p| p == name).unwrap_or_else(|| panic!("missing {name} in {followed:?}"));
    assert!(fpos("ext_link/inner/file.txt") < fpos("ext_link/inner"));
    assert!(fpos("ext_link/inner") < fpos("ext_link"));
  }
}

#[tokio::test]
async fn local_fs_virtual_procfs_and_growing_file_reads() {
  use cordis_fs::{FsProvider, OpContext, ReadOptions};
  use std::io::Write;

  let fs = local_fs();
  let dir = TestDir::new("local-eof-reads");

  // Empty regular file returns empty bytes.
  dir.write("empty.bin", []);
  assert!(fs.read_bytes(dir.url("empty.bin")).await.unwrap().is_empty());

  // Growing file: open stream when file is 300 KiB (> CHUNK), then append 100 KiB before draining.
  let initial = vec![b'A'; 300 * 1024];
  let appended = vec![b'B'; 100 * 1024];
  let grow_path = dir.write("growing.bin", &initial);
  let grow_url = dir.url("growing.bin");

  let provider = LocalFs::new();
  let rd = provider.read(grow_url.clone(), ReadOptions::default(), &OpContext::unconfined()).await.unwrap();
  {
    let mut f = std::fs::OpenOptions::new().append(true).open(&grow_path).unwrap();
    f.write_all(&appended).unwrap();
    f.flush().unwrap();
  }
  let mut collected = Vec::new();
  let mut stream = rd.stream;
  while let Some(chunk) = stream.try_next().await.unwrap() {
    collected.extend_from_slice(&chunk);
  }
  let mut expected = initial;
  expected.extend_from_slice(&appended);
  assert_eq!(collected.len(), expected.len());
  assert_eq!(collected, expected);

  // Explicit range reads: end <= start returns empty; end > len reads to EOF.
  let slice_url = dir.url("range.txt");
  dir.write("range.txt", b"0123456789");
  let fref = fs.file(&slice_url).unwrap();
  assert!(fref.slice(Some(5), Some(5)).bytes().await.unwrap().is_empty());
  assert!(fref.slice(Some(8), Some(3)).bytes().await.unwrap().is_empty());
  assert_eq!(fref.slice(Some(2), Some(6)).bytes().await.unwrap(), b"2345");
  assert_eq!(fref.slice(Some(6), Some(999)).bytes().await.unwrap(), b"6789");

  #[cfg(target_os = "linux")]
  {
    let comm_path = Path::new("/proc/self/comm");
    if let Ok(std_comm) = std::fs::read(comm_path) {
      let comm_url = url::Url::from_file_path(comm_path).unwrap();
      assert_eq!(fs.read_bytes(&comm_url).await.unwrap(), std_comm);
      let streamed = fs.file(&comm_url).unwrap().bytes().await.unwrap();
      assert_eq!(streamed, std_comm);
      assert!(!std_comm.is_empty());
      let prefix_end = std_comm.len().min(3) as i64;
      assert_eq!(fs.file(&comm_url).unwrap().slice(Some(0), Some(prefix_end)).bytes().await.unwrap(), &std_comm[..prefix_end as usize]);
      assert!(fs.file(&comm_url).unwrap().slice(Some(prefix_end), Some(prefix_end)).bytes().await.unwrap().is_empty());
    }

    let status_path = Path::new("/proc/self/status");
    if let Ok(std_status) = std::fs::read(status_path) {
      assert!(!std_status.is_empty());
      let status_url = url::Url::from_file_path(status_path).unwrap();
      let rb = fs.read_bytes(&status_url).await.unwrap();
      let st = fs.file(&status_url).unwrap().bytes().await.unwrap();
      assert!(rb.starts_with(b"Name:\t"), "expected procfs status header, got {:?}", String::from_utf8_lossy(&rb));
      assert!(st.starts_with(b"Name:\t"), "expected streamed procfs status header");
    }
  }
}

#[cfg(unix)]
#[test]
fn path_input_rejects_non_utf8_os_paths_without_aliasing() {
  use cordis_fs::resolve_path;
  use std::ffi::OsStr;
  use std::os::unix::ffi::OsStrExt;
  use std::path::PathBuf;

  let base = url::Url::parse("file:///workspace/").unwrap();
  let fs = Fs::with_base_url(&base).unwrap();

  let bad_a = PathBuf::from(OsStr::from_bytes(b"file_\x80.txt"));
  let bad_b = PathBuf::from(OsStr::from_bytes(b"file_\xff.txt"));

  for p in [&bad_a, &bad_b] {
    assert_eq!(resolve_path(p.as_path(), None).unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(resolve_path(p.as_path(), Some(&base)).unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(resolve_path(p.clone(), None).unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(resolve_path(p.clone(), Some(&base)).unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(resolve_path(p, None).unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(resolve_path(p, Some(&base)).unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(fs.resolve(p.as_path()).unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(fs.resolve(p.clone()).unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(fs.resolve(p).unwrap_err().code, FsErrorCode::InvalidPath);
  }

  let valid = PathBuf::from("dir/valid_file.txt");
  let expected = resolve_path("dir/valid_file.txt", Some(&base)).unwrap();
  assert_eq!(resolve_path(valid.as_path(), Some(&base)).unwrap(), expected);
  assert_eq!(resolve_path(valid.clone(), Some(&base)).unwrap(), expected);
  assert_eq!(resolve_path(&valid, Some(&base)).unwrap(), expected);
  assert_eq!(fs.resolve(&valid).unwrap(), expected);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn resolve_and_stat_batch_enforces_policy_on_non_local_file_provider() {
  use cordis_fs::MemoryFs;

  let fs = Fs::new();
  std::mem::forget(fs.mount("file:", Arc::new(MemoryFs::new())).expect("mount memory on file:"));

  let ok_url = url::Url::parse("file:///allowed/ok.txt").unwrap();
  let escape_url = url::Url::parse("file:///allowed/dangling_escape").unwrap();
  fs.mkdir_all("file:///allowed/").await.unwrap();
  fs.write_file(&ok_url, "hello").await.unwrap();
  fs.symlink("/outside/nonexistent.txt", &escape_url).await.unwrap();

  let confined = fs.with_intercept(FsIntercept::allow("file:///allowed/", FsPermissionSet::READ)).unwrap();

  let single_err = confined.resolve_and_stat(&escape_url).await.unwrap_err();
  assert_eq!(single_err.code, FsErrorCode::InterceptDenied);

  let batch = confined.resolve_and_stat_batch(&[ok_url.clone(), escape_url.clone()], StatOptions::default()).await.unwrap();
  assert_eq!(batch.len(), 2);
  assert_eq!(batch[0].as_ref().unwrap().url, ok_url);
  assert_eq!(batch[1].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn local_batched_walk_parity_security_submount_and_early_drop() {
  use cordis_fs::{BoxFuture, Capabilities, DirEntryStream, FsProvider, OpContext, RealpathResult, Stats, SupportedOps, WalkEntry, WalkOptions};
  use url::Url;

  struct NoFastWalkLocal(LocalFs);
  impl FsProvider for NoFastWalkLocal {
    fn capabilities(&self) -> Capabilities {
      self.0.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.0.supported_ops()
    }
    fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<DirEntryStream>> {
      self.0.readdir(url, ctx)
    }
    fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<Stats>> {
      self.0.stat(url, follow, ctx)
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<RealpathResult>> {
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
    dir.symlink(dir.join("tree/a/sub"), "tree/link_sub");
    dir.symlink(dir.join("tree/b.rs"), "tree/link_file");
    dir.symlink(dir.join("tree/no_such_target"), "tree/broken_link");
    dir.symlink(dir.join("tree"), "tree/a/cycle_root");
    dir.symlink(dir.join("outside"), "tree/escape_dir");
    dir.symlink(dir.join("outside/secret.txt"), "tree/escape_file");
  }

  let fast_fs = local_fs();
  let generic_fs = Fs::new();
  std::mem::forget(generic_fs.mount("file:", Arc::new(NoFastWalkLocal(LocalFs::new()))).unwrap());

  let tree_url = dir.url("tree/");
  let fast_conf = fast_fs.with_intercept(FsIntercept::allow(tree_url.as_str(), FsPermissionSet::READ)).unwrap();
  let generic_conf = generic_fs.with_intercept(FsIntercept::allow(tree_url.as_str(), FsPermissionSet::READ)).unwrap();

  let option_sets = [
    WalkOptions::default(),
    WalkOptions { min_depth: 2, max_depth: Some(3), ..Default::default() },
    WalkOptions { max_depth: Some(0), ..Default::default() },
    WalkOptions { max_entries: Some(4), ..Default::default() },
    WalkOptions { include_dirs: false, exclude: vec!["skip/".into()], ..Default::default() },
    WalkOptions { contents_first: true, exclude: vec!["skip/**".into()], ..Default::default() },
    WalkOptions { follow_symlinks: true, contents_first: true, exclude: vec!["skip/".into()], ..Default::default() },
    WalkOptions { follow_symlinks: true, max_depth: Some(2), ..Default::default() },
  ];

  for opts in option_sets {
    let a: Vec<WalkEntry> = fast_conf.walk_with(&tree_url, opts.clone()).try_collect().await.unwrap();
    let b: Vec<WalkEntry> = generic_conf.walk_with(&tree_url, opts.clone()).try_collect().await.unwrap();
    assert_eq!(a, b, "confined walk parity mismatch for {opts:?}");
    assert!(!a.iter().any(|e| e.relative_path.contains("secret.txt") || e.url.as_str().contains("outside")), "confinement leaked outside target");
  }

  // Trailing-slash directory globs & followed directory symlinks at max_depth=1 on LocalFs.
  let dir_glob: Vec<WalkEntry> = fast_conf.glob(&tree_url, ["a/"]).try_collect().await.unwrap();
  assert_eq!(dir_glob.len(), 1);
  assert_eq!(dir_glob[0].relative_path, "a");
  assert_eq!(dir_glob[0].entry_type, EntryType::Directory);

  #[cfg(unix)]
  {
    let sym_dir_glob: Vec<WalkEntry> = fast_conf.glob_with(&tree_url, ["link_sub/"], WalkOptions { follow_symlinks: true, ..Default::default() }).try_collect().await.unwrap();
    assert_eq!(sym_dir_glob.len(), 1);
    assert_eq!(sym_dir_glob[0].relative_path, "link_sub");
    assert_eq!(sym_dir_glob[0].entry_type, EntryType::Directory);

    let sym_wild: Vec<WalkEntry> = fast_conf.glob_with(&tree_url, ["link_*/"], WalkOptions { follow_symlinks: true, ..Default::default() }).try_collect().await.unwrap();
    assert_eq!(sym_wild.iter().map(|e| e.relative_path.as_str()).collect::<Vec<_>>(), vec!["link_sub"]);
  }

  // Nested sub-mount fallback: mount MemoryFs under tree/virtual/ and verify Fs::walk yields virtual entries.
  #[cfg(feature = "memory")]
  {
    use cordis_fs::MemoryFs;
    dir.mkdir("tree/virtual");
    let v_url = dir.url("tree/virtual/");
    let mem = Arc::new(MemoryFs::new());
    let _sub = fast_fs.mount(v_url.as_str(), mem).unwrap();
    fast_fs.mkdir_all(&v_url).await.unwrap();
    fast_fs.write_file(dir.url("tree/virtual/in_mem.txt"), "hello-mem").await.unwrap();
    let walked: Vec<String> = fast_fs.walk(&tree_url).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert!(walked.iter().any(|p| p == "virtual/in_mem.txt"), "nested sub-mount entry missing: {walked:?}");
  }

  // Early stream drop on > 512 entries (multi-batch) drops cleanly without panicking or hanging.
  let big = TestDir::new("local-batched-walk-early-drop");
  for i in 0..600 {
    big.write(&format!("f_{i:04}.txt"), "x");
  }
  let mut stream = fast_fs.walk(big.url("")).take(1);
  let first = stream.try_next().await.unwrap();
  assert!(first.is_some());
  drop(stream);
}

#[tokio::test]
async fn local_set_times_directories_and_windows_flag_helper() {
  // Verify SafeOpenOptions Windows flag construction cross-platform.
  assert_eq!(SafeOpenOptions::default().windows_open_flags(false), (None, 0));
  assert_eq!(SafeOpenOptions::default().windows_open_flags(true), (None, 0x0020_0000));
  assert_eq!(SafeOpenOptions::for_set_times().windows_open_flags(false), (Some(0x0100), 0x0200_0000));
  assert_eq!(SafeOpenOptions::for_set_times().windows_open_flags(true), (Some(0x0100), 0x0220_0000));

  let dir = TestDir::new("local-set-times-dir");
  let fs = local_fs();
  dir.mkdir("sub");
  dir.write("file.txt", "data");

  let t1 = FileTimes { accessed_ms: Some(1_700_001_000_000), modified_ms: Some(1_700_002_000_000) };
  fs.set_times(dir.url("sub"), t1).await.unwrap();
  let st1 = fs.stat(dir.url("sub")).await.unwrap();
  assert_eq!(st1.mtime_ms, 1_700_002_000_000);

  let t2 = FileTimes { accessed_ms: Some(1_700_003_000_000), modified_ms: Some(1_700_004_000_000) };
  fs.set_times(dir.url("sub/"), t2).await.unwrap();
  let st2 = fs.stat(dir.url("sub/")).await.unwrap();
  assert_eq!(st2.mtime_ms, 1_700_004_000_000);

  // Trailing slash on a regular file must fail with NotADirectory.
  let err = fs.set_times(dir.url("file.txt/"), t1).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
}

#[tokio::test]
async fn local_copy_options_exclude_and_deref_symlinks() {
  let dir = TestDir::new("local-copy-exclude");
  let fs = local_fs();
  dir.write("src/keep.rs", "fn main() {}");
  dir.write("src/skip.log", "noisy");
  dir.write("src/node_modules/a/index.js", "js");
  dir.write("src/real/inside.txt", "ok");
  #[cfg(unix)]
  dir.symlink(dir.join("src/real"), "src/linked_dir");

  // Invalid glob fails fast before creating dst.
  let bad = "{".repeat(20) + "x" + &"}".repeat(20);
  let err = fs.copy_with(dir.url("src"), dir.url("dst_bad"), CopyOptions { recursive: true, exclude: vec![bad], ..Default::default() }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InvalidPath);
  assert!(!dir.join("dst_bad").exists());

  let opts = CopyOptions { recursive: true, dereference: true, exclude: vec!["*.log".into(), "node_modules/".into(), "linked_dir/".into()], ..Default::default() };
  fs.copy_with(dir.url("src"), dir.url("dst"), opts).await.unwrap();
  assert!(dir.join("dst/keep.rs").exists());
  assert!(dir.join("dst/real/inside.txt").exists());
  assert!(!dir.join("dst/skip.log").exists());
  assert!(!dir.join("dst/node_modules").exists());
  assert!(!dir.join("dst/linked_dir").exists());
}

#[tokio::test]
async fn local_resolve_and_open_batch_inline_stream_head_and_confinement() {
  use cordis_fs::{OpenedBody, collect_stream};

  let dir = TestDir::new("local-resolve-open-batch");
  let fs = local_fs();
  dir.write("root/small.txt", "hello-small");
  dir.write("root/empty.txt", "");
  let big_payload = vec![b'X'; 8192];
  dir.write("root/big.bin", &big_payload);
  dir.mkdir("root/subdir");
  dir.write("outside/secret.txt", "secret");
  #[cfg(unix)]
  dir.symlink(dir.join("outside/secret.txt"), "root/escape.txt");

  let root_url = dir.url("root/");
  let confined = fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::READ)).unwrap();

  let urls = [dir.url("root/missing.txt"), dir.url("root/small.txt"), dir.url("root/empty.txt"), dir.url("root/big.bin"), dir.url("root/subdir")];

  // Single-hop batch with inline_limit = 1024.
  let res = confined.resolve_and_open_batch(&urls, StatOptions::default(), 1024).await.unwrap();
  assert_eq!(res.len(), 5);
  assert_eq!(res[0].as_ref().err().map(|e| e.code), Some(FsErrorCode::NotFound));
  match &res[1].as_ref().unwrap().body {
    OpenedBody::Inline(b) => {
      assert_eq!(b, b"hello-small");
      assert_eq!(res[1].as_ref().unwrap().stats.size, 11);
    }
    _ => panic!("expected inline body for small.txt"),
  }
  match &res[2].as_ref().unwrap().body {
    OpenedBody::Inline(b) => assert!(b.is_empty()),
    _ => panic!("expected inline empty body for empty.txt"),
  }
  match &res[4].as_ref().unwrap().body {
    OpenedBody::None => assert_eq!(res[4].as_ref().unwrap().stats.entry_type, EntryType::Directory),
    _ => panic!("expected None body for subdir"),
  }
  let mut it = res.into_iter();
  let big = it.nth(3).unwrap().unwrap();
  assert_eq!(big.stats.size, 8192);
  match big.body {
    OpenedBody::Stream(s) => assert_eq!(collect_stream(s).await.unwrap(), big_payload),
    _ => panic!("expected streaming body for big.bin"),
  }

  // HEAD mode (inline_limit == 0) returns OpenedBody::None without reading.
  let head = confined.resolve_and_open_batch(&urls[1..4], StatOptions::default(), 0).await.unwrap();
  assert!(matches!(head[0].as_ref().unwrap().body, OpenedBody::None));
  assert!(matches!(head[1].as_ref().unwrap().body, OpenedBody::None));
  assert!(matches!(head[2].as_ref().unwrap().body, OpenedBody::None));

  // Confined symlink escape is rejected without leaking target path.
  #[cfg(unix)]
  {
    let esc = confined.resolve_and_open_batch(&[dir.url("root/escape.txt")], StatOptions::default(), 1024).await.unwrap();
    let err = esc[0].as_ref().err().unwrap();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert!(!err.message.contains("outside/secret.txt"));
  }
}

#[tokio::test]
async fn local_file_handle_conformance_and_confinement_security() {
  use cordis_fs::OpenOptions;

  let root = TestDir::new("fh-root");
  let outside = TestDir::new("fh-outside");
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

  // Direct LocalFs::open invariants (bypassing Fs/OpenedFile).
  let direct_local = LocalFs::new();
  crate::common::assert_direct_provider_handle_invariants(&direct_local, &root_url, &cordis_fs::OpContext::confined(root.path())).await;

  // Direct outside open is denied by FsPolicy.
  assert_eq!(fs.open(outside.url("secret.txt"), OpenOptions::new().read(true)).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // Symlink escapes through CapDir are blocked without leaking outside paths.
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
      assert_eq!(err.code, FsErrorCode::InterceptDenied, "expected InterceptDenied, got {err:?}");
      assert!(!err.message.contains(&outside_str), "leaked outside path: {}", err.message);
    }

    // Mode option sets permissions on newly created local files.
    let mode_url = root.url("private.bin");
    let h = fs.open(&mode_url, OpenOptions::new().read(true).write(true).create_new(true).mode(0o600)).await.unwrap();
    let st = h.stat().await.unwrap();
    assert_eq!(st.mode.map(|m| m & 0o777), Some(0o600));
    h.close().await.unwrap();
  }
}

#[tokio::test]
async fn local_file_handle_read_at_virtual_procfs_and_growing_file() {
  use cordis_fs::OpenOptions;

  let dir = TestDir::new("fh-virtual-growing");
  let fs = local_fs();

  // Growing file: handle opened when file is 16 bytes reads full data after growth past 4 KiB.
  let growing_url = dir.url("growing.bin");
  dir.write("growing.bin", [b'A'; 16]);
  let reader = fs.open(&growing_url, OpenOptions::new().read(true)).await.unwrap();
  let extra = vec![b'B'; 8192];
  fs.write_file_with(&growing_url, extra.clone(), WriteOptions { append: true, ..Default::default() }).await.unwrap();
  let full = reader.read_at(0, 16384).await.unwrap();
  assert_eq!(full.len(), 16 + 8192);
  assert_eq!(&full[..16], &[b'A'; 16]);
  assert_eq!(&full[16..], extra.as_slice());
  reader.close().await.unwrap();

  // Virtual zero-size procfs file on Linux with len > 4096 must not short-circuit empty.
  #[cfg(target_os = "linux")]
  {
    let proc_url = url::Url::from_file_path("/proc/self/status").unwrap();
    let ph = fs.open(&proc_url, OpenOptions::new().read(true)).await.unwrap();
    assert_eq!(ph.stat().await.unwrap().size, 0);
    let data = ph.read_at(0, 65536).await.unwrap();
    assert!(!data.is_empty(), "read_at(0, 65536) on /proc/self/status must not return empty");
    let text = String::from_utf8_lossy(&data);
    assert!(text.contains("Pid:"), "expected Pid: header in /proc/self/status, got {text:?}");
    let sliced = ph.read_at(4, 65536).await.unwrap();
    assert!(!sliced.is_empty());
    ph.close().await.unwrap();
  }
}

#[tokio::test]
async fn local_walk_sort_inline_stat_and_same_file_system() {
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
    let st = e.stat.as_ref().expect("inline stat must be populated");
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
  let mut s_rels: Vec<_> = sorted.iter().map(|e| e.relative_path.clone()).collect();
  let mut u_rels: Vec<_> = unsorted.iter().map(|e| e.relative_path.clone()).collect();
  s_rels.sort();
  u_rels.sort();
  assert_eq!(s_rels, u_rels);

  // Unix mount-boundary pruning via same_file_system on Linux (/proc is a separate filesystem).
  #[cfg(target_os = "linux")]
  {
    use std::os::unix::fs::MetadataExt as _;
    let temp_dev = std::fs::metadata(dir.path()).unwrap().dev();
    if let Ok(proc_meta) = std::fs::metadata("/proc")
      && proc_meta.dev() != temp_dev
    {
      dir.symlink("/proc", "proc_mount");
      let unconf = local_fs();
      let pruned: Vec<_> = unconf.walk_with(&root_url, WalkOptions { follow_symlinks: true, same_file_system: true, max_depth: Some(2), ..Default::default() }).map(Result::unwrap).collect().await;
      assert!(pruned.iter().all(|e| !e.relative_path.starts_with("proc_mount/")), "same_file_system=true must not descend across mount boundary into /proc");
      let crossed: Vec<_> = unconf
        .walk_with(&root_url, WalkOptions { follow_symlinks: true, same_file_system: false, max_depth: Some(2), max_entries: Some(64), ..Default::default() })
        .map(Result::unwrap)
        .collect()
        .await;
      assert!(crossed.iter().any(|e| e.relative_path.starts_with("proc_mount/")), "same_file_system=false should descend into /proc");
    }
  }
}

#[cfg(unix)]
#[tokio::test]
async fn confined_single_file_resolve_and_open_propagates_permission_denied() {
  use std::os::unix::fs::PermissionsExt as _;

  let dir = TestDir::new("single-file-open-eacces");
  let secret = dir.write("unreadable.txt", "secret-body");
  std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();

  let file_url = dir.url("unreadable.txt");
  let confined = confined_local_fs(&file_url, FsPermissionSet::READ);

  // Only enforce when the OS actually denies opening 0o000 (non-root user).
  if std::fs::File::open(&secret).is_err() {
    for follow in [true, false] {
      let res = confined.resolve_and_open_batch(std::slice::from_ref(&file_url), StatOptions { follow }, 1024).await.unwrap();
      assert_eq!(res.len(), 1);
      let err = res[0].as_ref().err().expect("unreadable single-file confined open must not succeed with empty body");
      assert_eq!(err.code, FsErrorCode::PermissionDenied, "follow={follow}: expected PermissionDenied, got {err:?}");
    }
  }

  // Restore permissions so TestDir cleanup succeeds cleanly.
  std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();

  // A FIFO confined as a single-file root under follow=true still yields OpenedBody::None non-blockingly.
  let fifo = dir.join("pipe.fifo");
  create_fifo(&fifo);
  let fifo_url = dir.url("pipe.fifo");
  let confined_fifo = confined_local_fs(&fifo_url, FsPermissionSet::READ);
  let res = tokio::time::timeout(Duration::from_secs(2), confined_fifo.resolve_and_open_batch(std::slice::from_ref(&fifo_url), StatOptions { follow: true }, 1024))
    .await
    .expect("resolve_and_open_batch hung on fifo")
    .unwrap();
  let ok = res[0].as_ref().expect("fifo resolve_and_open should return metadata with None body");
  assert_eq!(ok.stats.entry_type, EntryType::Other);
  assert!(matches!(ok.body, cordis_fs::OpenedBody::None));
}

#[tokio::test]
async fn local_open_if_match_with_create_on_missing_file_does_not_leak_empty_file() {
  use cordis_fs::OpenOptions;

  let dir = TestDir::new("open-if-match-no-leak");
  let unconf = local_fs();
  let conf = confined_local_fs(&dir.url(""), FsPermissionSet::ALL);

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
      let path = dir.join(&rel);
      let url = dir.url(&rel);
      let err = fs.open(&url, opts).await.expect_err("if_match + create on missing file must fail");
      assert_eq!(err.code, FsErrorCode::VersionMismatch, "{label}[{idx}]: expected VersionMismatch, got {err:?}");
      assert!(!path.exists(), "{label}[{idx}]: must not leak a zero-byte file on disk");
    }

    // Matching version on an existing file with create=true still succeeds.
    let existing_rel = format!("{label}_existing.txt");
    dir.write(&existing_rel, "hello");
    let existing_url = dir.url(&existing_rel);
    let ver = fs.stat(&existing_url).await.unwrap().version.expect("version");
    let h = fs.open(&existing_url, OpenOptions::new().read(true).write(true).create(true).if_match(ver)).await.unwrap();
    assert_eq!(h.read_at(0, 16).await.unwrap(), b"hello");
    h.close().await.unwrap();
  }
}

#[tokio::test]
async fn confined_root_cache_invalidation_and_concurrent_multi_root_hits() {
  let base = TestDir::new("conf-cache-inval");
  let outside = TestDir::new("conf-cache-out");
  outside.write("data.txt", "outside-secret");

  // 1. Root unlink, root swap/rename, root symlink replacement, and ancestor symlink replacement all fail closed.
  base.write("parent/root/data.txt", "v1");
  let local = Arc::new(LocalFs::new());
  let shared = Fs::new();
  let _guard = shared.mount("file:", local.clone()).unwrap();
  let cfs = shared.with_intercept(FsIntercept::allow(base.url("parent/root/").as_str(), FsPermissionSet::ALL)).unwrap();

  // Warm cache.
  assert_eq!(cfs.read_text(base.url("parent/root/data.txt")).await.unwrap(), "v1");
  assert_eq!(cfs.stat(base.url("parent/root/data.txt")).await.unwrap().size, 2);

  // Swap root with staging directory: zero-stale-window detection.
  base.write("parent/staging/data.txt", "v2-swapped");
  std::fs::rename(base.join("parent/root"), base.join("parent/root_old")).unwrap();
  std::fs::rename(base.join("parent/staging"), base.join("parent/root")).unwrap();
  assert_eq!(cfs.read_text(base.url("parent/root/data.txt")).await.unwrap(), "v2-swapped");

  // Unlink root: fail closed with NotFound and evict cached root.
  std::fs::remove_dir_all(base.join("parent/root")).unwrap();
  assert_eq!(cfs.stat(base.url("parent/root/data.txt")).await.unwrap_err().code, FsErrorCode::NotFound);

  // Recreate root, warm cache, then replace root with symlink to outside.
  #[cfg(unix)]
  {
    base.write("parent/root/data.txt", "v3");
    assert_eq!(cfs.read_text(base.url("parent/root/data.txt")).await.unwrap(), "v3");
    std::fs::remove_dir_all(base.join("parent/root")).unwrap();
    base.symlink(outside.path(), "parent/root");
    assert_eq!(cfs.read_text(base.url("parent/root/data.txt")).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(cfs.stat(base.url("parent/root/data.txt")).await.unwrap_err().code, FsErrorCode::InterceptDenied);

    // Ancestor directory replaced by symlink (even pointing back to the moved directory).
    std::fs::remove_file(base.join("parent/root")).unwrap();
    base.write("parent/root/data.txt", "v4");
    assert_eq!(cfs.read_text(base.url("parent/root/data.txt")).await.unwrap(), "v4");
    std::fs::rename(base.join("parent"), base.join("parent_moved")).unwrap();
    base.symlink(base.join("parent_moved"), "parent");
    assert_eq!(cfs.read_text(base.url("parent/root/data.txt")).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(cfs.stat(base.url("parent/root/data.txt")).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  }

  // 2. Multi-root concurrent hits under 12 Tokio tasks.
  let mut root_handles = Vec::new();
  for i in 0..8usize {
    let rel = format!("multi_{i}");
    base.write(&format!("{rel}/file.txt"), format!("root-{i}"));
    let rfs = Arc::new(shared.with_intercept(FsIntercept::allow(base.url(&format!("{rel}/")).as_str(), FsPermissionSet::READ)).unwrap());
    root_handles.push((rfs, base.url(&format!("{rel}/file.txt")), format!("root-{i}")));
  }
  let mut tasks = Vec::with_capacity(12);
  for t in 0..12usize {
    let (rfs, url, expected) = root_handles[t % root_handles.len()].clone();
    tasks.push(tokio::spawn(async move {
      for _ in 0..100 {
        let st = rfs.stat(&url).await.unwrap();
        assert_eq!(st.size, expected.len() as u64);
        assert_eq!(rfs.read_text(&url).await.unwrap(), expected);
      }
    }));
  }
  for task in tasks {
    task.await.unwrap();
  }
}

#[tokio::test]
async fn confined_single_file_resolve_and_open_batch_errors_and_bodies() {
  use cordis_fs::{OpenedBody, collect_stream};

  let dir = TestDir::new("single-file-open");
  let fs = local_fs();

  // Readable single-file root: inline when size <= inline_limit, stream when size > inline_limit, None when inline_limit == 0.
  let payload = vec![b'A'; 128];
  dir.write("readable.bin", &payload);
  let readable_url = dir.url("readable.bin");
  let readable_fs = fs.with_intercept(FsIntercept::allow(readable_url.as_str(), FsPermissionSet::READ)).unwrap();

  let inline_res = readable_fs.resolve_and_open_batch(std::slice::from_ref(&readable_url), StatOptions::default(), 256).await.unwrap();
  match &inline_res[0].as_ref().unwrap().body {
    OpenedBody::Inline(b) => assert_eq!(b, &payload),
    _ => panic!("expected inline body for readable single-file root"),
  }

  let stream_res = readable_fs.resolve_and_open_batch(std::slice::from_ref(&readable_url), StatOptions::default(), 32).await.unwrap();
  match stream_res.into_iter().next().unwrap().unwrap().body {
    OpenedBody::Stream(s) => assert_eq!(collect_stream(s).await.unwrap(), payload),
    _ => panic!("expected streamed body for readable single-file root"),
  }

  let head_res = readable_fs.resolve_and_open_batch(std::slice::from_ref(&readable_url), StatOptions::default(), 0).await.unwrap();
  assert!(matches!(head_res[0].as_ref().unwrap().body, OpenedBody::None));

  // Unix: 0o000 unreadable single-file root returns PermissionDenied for both follow=true and follow=false
  // when inline_limit > 0, and OpenedBody::None when inline_limit == 0; FIFO returns OpenedBody::None.
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt as _;

    let secret_path = dir.write("unreadable.txt", "secret-content");
    let secret_url = dir.url("unreadable.txt");
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o000)).unwrap();

    // Guard for root UID (where DAC 0o000 is bypassed by CAP_DAC_OVERRIDE).
    let dac_enforced = std::fs::File::open(&secret_path).is_err();
    let secret_fs = fs.with_intercept(FsIntercept::allow(secret_url.as_str(), FsPermissionSet::READ)).unwrap();
    if dac_enforced {
      for follow in [true, false] {
        let res = secret_fs.resolve_and_open_batch(std::slice::from_ref(&secret_url), StatOptions { follow }, 1024).await.unwrap();
        let err = res[0].as_ref().err().expect("0o000 regular file must not swallow PermissionDenied");
        assert_eq!(err.code, FsErrorCode::PermissionDenied, "follow={follow}");
      }
    }
    let head = secret_fs.resolve_and_open_batch(std::slice::from_ref(&secret_url), StatOptions::default(), 0).await.unwrap();
    assert!(matches!(head[0].as_ref().unwrap().body, OpenedBody::None));
    assert_eq!(head[0].as_ref().unwrap().stats.entry_type, EntryType::File);
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    // Non-file single-file root (FIFO) returns OpenedBody::None without hanging.
    let fifo_path = dir.join("entry.fifo");
    create_fifo(&fifo_path);
    let fifo_url = dir.url("entry.fifo");
    let fifo_fs = fs.with_intercept(FsIntercept::allow(fifo_url.as_str(), FsPermissionSet::READ)).unwrap();
    let fifo_res = fifo_fs.resolve_and_open_batch(std::slice::from_ref(&fifo_url), StatOptions::default(), 1024).await.unwrap();
    let ok = fifo_res[0].as_ref().unwrap();
    assert!(matches!(ok.body, OpenedBody::None));
    assert_eq!(ok.stats.entry_type, EntryType::Other);
  }
}

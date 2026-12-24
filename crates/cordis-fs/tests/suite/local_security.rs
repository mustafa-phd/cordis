use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use cordis_fs::local::LocalFs;
use cordis_fs::local::watcher::watch_path;
use cordis_fs::safe_open::{
  SafeOpenOptions, create_dir_all_leaf_nofollow, create_dir_all_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow, open_file_nofollow_in, open_file_nofollow_in_dir,
};
use cordis_fs::{
  BoxFuture, ByteStream, Capabilities, EntryType, FileTimes, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsPolicy, FsProvider, MkdirOptions, OpContext, ReadOptions, RealpathResult,
  RemoveOptions, ResolveAndStatResult, StatOptions, Stats, SupportedOps, TransferOptions, WatchOptions, Watcher, WriteOptions, WriteResult, bytes_stream,
};
use futures_util::{TryStreamExt, stream};
use url::Url;

use crate::common::{
  ModeRestore, TempDir, TestProvider, assert_err, assert_no_event_matching, dir_url, file_url, local_fs, make_confined_fs, make_confined_pair, u, wait_for_event_suffix, wait_for_ready, watch_events,
};

fn mode(p: &Path) -> u32 {
  std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn assert_uniform_denied(err: &FsError, requested: &Url, forbidden: &[&str], label: &str) {
  assert_eq!(err.code, FsErrorCode::InterceptDenied, "{label}: expected InterceptDenied, got {err:?}");
  assert_eq!(err.url(), Some(requested), "{label}: error URL must stay on requested in-root URL");
  for needle in forbidden {
    assert!(!err.message.contains(needle), "{label}: error message leaked {needle:?}: {}", err.message);
  }
}

fn reexec_if_root(exact_test: &str) -> bool {
  let uid_out = Command::new("id").arg("-u").output().expect("run id -u");
  assert!(uid_out.status.success());
  let uid: u32 = String::from_utf8_lossy(&uid_out.stdout).trim().parse().unwrap();
  if uid == 0 && std::env::var_os("CORDIS_FS_UNPRIV_CHILD").is_none() {
    let status = Command::new(std::env::current_exe().unwrap()).args(["--exact", exact_test, "--nocapture"]).env("CORDIS_FS_UNPRIV_CHILD", "1").uid(65534).gid(65534).status().unwrap();
    assert!(status.success(), "unprivileged child test failed: {status}");
    return true;
  }
  false
}

#[tokio::test]
async fn local_policy_symlink_escape_in_root_symlinks_and_nested_exclusive() {
  let (_base, inside, outside, fs, _g) = make_confined_pair("det-escape");
  let nested = inside.join("nested/sub/dir");
  std::fs::create_dir_all(&nested).unwrap();
  let real_file = nested.join("real.txt");
  std::fs::write(&real_file, b"hello-in-root").unwrap();

  let outside_secret = outside.join("secret.txt");
  std::fs::write(&outside_secret, b"TOP_SECRET_OUTSIDE").unwrap();
  let orig_mtime = std::fs::metadata(&outside_secret).unwrap().modified().unwrap();

  symlink(&outside, inside.join("escape_dir")).unwrap();
  symlink(&outside_secret, inside.join("escape_leaf.txt")).unwrap();
  symlink(&nested, inside.join("dir_link")).unwrap();
  symlink(&real_file, inside.join("file_link.txt")).unwrap();

  // Escaping symlinks & outside path fail closed; outside untouched
  for target in [file_url(&inside.join("escape_dir/secret.txt")), file_url(&inside.join("escape_leaf.txt")), file_url(&outside_secret)] {
    assert_err(fs.read_bytes(target.clone(), None).await, FsErrorCode::InterceptDenied);
    assert_err(fs.write_file(target, b"OVERWRITTEN".to_vec(), WriteOptions::default()).await, FsErrorCode::InterceptDenied);
  }
  assert_eq!(std::fs::read(&outside_secret).unwrap(), b"TOP_SECRET_OUTSIDE");
  assert_eq!(std::fs::metadata(&outside_secret).unwrap().modified().unwrap(), orig_mtime);

  // Regular file as intermediate parent -> NotADirectory
  assert_err(fs.read_bytes(file_url(&real_file.join("child.txt")), None).await, FsErrorCode::NotADirectory);

  // Root stat, valid in-root symlinks, and nested exclusive leaf creation
  assert_eq!(fs.stat(dir_url(&inside), StatOptions { follow: true }).await.unwrap().entry_type, EntryType::Directory);
  assert_eq!(fs.read_bytes(file_url(&inside.join("dir_link/real.txt")), None).await.unwrap(), b"hello-in-root");
  assert_eq!(fs.read_bytes(file_url(&inside.join("file_link.txt")), None).await.unwrap(), b"hello-in-root");
  fs.write_file(file_url(&inside.join("file_link.txt")), b"updated-via-link".to_vec(), WriteOptions::default()).await.unwrap();
  assert_eq!(std::fs::read(&real_file).unwrap(), b"updated-via-link");

  let created_url = file_url(&nested.join("created.txt"));
  fs.write_file(created_url.clone(), b"created-via-cap-std".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read(nested.join("created.txt")).unwrap(), b"created-via-cap-std");
  assert_err(fs.write_file(created_url, b"dup".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await, FsErrorCode::AlreadyExists);
}

#[tokio::test]
async fn local_policy_symlink_swap_race_all_ops_fail_closed() {
  let (_base, inside, outside, fs, _g) = make_confined_pair("swap-race");
  let real_sub = inside.join("real_sub");
  std::fs::create_dir_all(&real_sub).unwrap();
  std::fs::write(real_sub.join("target.txt"), b"inside-payload").unwrap();
  std::fs::write(inside.join("leaf.txt"), b"inside-leaf-data").unwrap();

  let outside_secret = outside.join("target.txt");
  let secret_bytes = b"DO_NOT_TOUCH_OUTSIDE_SECRET";
  std::fs::write(&outside_secret, secret_bytes).unwrap();
  std::fs::set_permissions(&outside_secret, std::fs::Permissions::from_mode(0o644)).unwrap();
  let orig_mtime = std::fs::metadata(&outside_secret).unwrap().modified().unwrap();
  std::fs::write(outside.join("outside_only_sentinel"), b"sentinel").unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let (stop_s, in_c, out_c, sec_c) = (Arc::clone(&stop), inside.clone(), outside.clone(), outside_secret.clone());
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

  let swapper = std::thread::spawn(move || {
    let mut ready_tx = Some(ready_tx);
    let mut iter = 0u64;
    while !stop_s.load(Ordering::Relaxed) {
      let tmp_dir = in_c.join("sub_tmp");
      let _ = std::fs::remove_file(&tmp_dir);
      let dir_target = if iter.is_multiple_of(2) { in_c.join("real_sub") } else { out_c.clone() };
      if symlink(&dir_target, &tmp_dir).is_ok() {
        let _ = std::fs::rename(&tmp_dir, in_c.join("sub"));
      }
      let tmp_leaf = in_c.join("leaf_tmp");
      let _ = std::fs::remove_file(&tmp_leaf);
      if iter.is_multiple_of(2) {
        let _ = std::fs::write(&tmp_leaf, b"inside-leaf-data");
      } else {
        let _ = symlink(&sec_c, &tmp_leaf);
      }
      let _ = std::fs::rename(&tmp_leaf, in_c.join("leaf.txt"));
      if let Some(tx) = ready_tx.take() {
        let _ = tx.send(());
      }
      iter = iter.wrapping_add(1);
    }
  });

  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.unwrap().unwrap();
  let (swapped_sub, swapped_leaf) = (inside.join("sub"), inside.join("leaf.txt"));
  let dir_target_url = file_url(&swapped_sub.join("target.txt"));
  let leaf_url = file_url(&swapped_leaf);

  for i in 0..70usize {
    for url in [&dir_target_url, &leaf_url] {
      if let Ok(bytes) = fs.read_bytes(url.clone(), None).await {
        assert_ne!(bytes.as_slice(), secret_bytes, "read escaped confinement");
      }
      let _ = fs.write_file(url.clone(), b"inside-payload".to_vec(), WriteOptions::default()).await;
    }
    let _ = fs.set_permissions(dir_target_url.clone(), 0o600).await;
    let _ = fs.mkdir(file_url(&swapped_sub.join(format!("d_{i}"))), MkdirOptions { recursive: false }).await;
    let _ = fs.remove(file_url(&swapped_sub.join(format!("d_{i}"))), RemoveOptions { recursive: true, force: true }).await;
    let _ = fs.rename(dir_target_url.clone(), file_url(&swapped_sub.join("renamed.txt"))).await;
    let _ = fs.stat(dir_target_url.clone(), StatOptions { follow: true }).await;
    if let Ok(entries) = fs.readdir(dir_url(&swapped_sub)).await {
      assert!(!entries.iter().any(|e| e.name() == "outside_only_sentinel"));
    }
  }

  stop.store(true, Ordering::Relaxed);
  swapper.join().unwrap();
  assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes);
  assert_eq!(std::fs::metadata(&outside_secret).unwrap().modified().unwrap(), orig_mtime);
  assert_eq!(mode(&outside_secret), 0o644);
  assert!(!outside.join("renamed.txt").exists());
}

#[tokio::test]
async fn local_fifo_all_ops_reject_immediately_without_blocking() {
  let base = TempDir::new("fifo-reject");
  let fifo_path = base.join("pipe.fifo");
  assert!(Command::new("mkfifo").arg(&fifo_path).status().unwrap().success());
  let fifo_url = file_url(&fifo_path);
  let (local, ctx, dl) = (LocalFs::new(), OpContext::unconfined(), Duration::from_secs(2));
  let (fs, _g) = make_confined_fs(base.path());

  assert_eq!(tokio::time::timeout(dl, local.read(fifo_url.clone(), ReadOptions::default(), &ctx)).await.unwrap().err().unwrap().code, FsErrorCode::NotSupported);
  assert_err(tokio::time::timeout(dl, local.write(fifo_url.clone(), bytes_stream(b"hello".to_vec()), TransferOptions::default(), &ctx)).await.unwrap(), FsErrorCode::NotSupported);
  assert_err(tokio::time::timeout(dl, fs.read_bytes(fifo_url.clone(), None)).await.unwrap(), FsErrorCode::NotSupported);
  assert_err(tokio::time::timeout(dl, fs.write_file(fifo_url, b"hello".to_vec(), WriteOptions::default())).await.unwrap(), FsErrorCode::NotSupported);
}

#[tokio::test]
async fn local_policy_single_file_and_overlapping_rules() {
  let base = TempDir::new("single-overlapping");
  let sandbox = base.path().to_path_buf();
  let outside = TempDir::new("nested-outside");
  let outside_secret = outside.write("outside_secret.txt", b"outside-secret");
  base.mkdir("shared");
  base.mkdir("sub");
  let shared_cfg = base.write("shared/config.toml", b"shared-config");
  let parent_secret = base.write("parent_secret.txt", b"parent-secret");
  let target = base.write("target.txt", b"initial");
  base.symlink("../shared/config.toml", "sub/link");
  base.symlink("../parent_secret.txt", "sub/up_link");
  base.symlink(&outside_secret, "sub/escape_link");

  let base_fs = local_fs();
  let (sandbox_url, sub_url, target_url) = (dir_url(&sandbox), dir_url(&base.join("sub")), file_url(&target));

  // 1. Overlapping dir + single-file ALL allows both bytes & stream atomic writes with no leftover temps
  let fs_ov = base_fs.with_intercept(FsIntercept::allow(sandbox_url.as_str(), FsPermissionSet::ALL).with_rule(target_url.as_str(), FsPermissionSet::ALL)).unwrap();
  fs_ov.write_file(&target_url, b"atomic-bytes".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read(&target).unwrap(), b"atomic-bytes");
  fs_ov.write_file(&target_url, bytes_stream(b"atomic-stream".to_vec()), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read(&target).unwrap(), b"atomic-stream");

  // 2. Single-file-only rule creates missing/exclusive files, preserves NotFound, denies atomic writes (bytes & stream)
  let (missing_u, excl_u, no_par_u) = (base.url("created.txt"), base.url("exclusive.txt"), base.url("no_such_dir/file.txt"));
  let fs_sf = base_fs
    .with_intercept(
      FsIntercept::allow(target_url.as_str(), FsPermissionSet::ALL)
        .with_rule(missing_u.as_str(), FsPermissionSet::ALL)
        .with_rule(excl_u.as_str(), FsPermissionSet::ALL)
        .with_rule(no_par_u.as_str(), FsPermissionSet::ALL),
    )
    .unwrap();
  assert_err(fs_sf.read_bytes(&missing_u, None).await, FsErrorCode::NotFound);
  assert_err(fs_sf.write_file(&no_par_u, b"x".to_vec(), WriteOptions::default()).await, FsErrorCode::NotFound);
  fs_sf.write_file(&missing_u, b"created".to_vec(), WriteOptions::default()).await.unwrap();
  assert_eq!(base.read("created.txt"), b"created");
  fs_sf.write_file(&excl_u, b"excl".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await.unwrap();
  assert_eq!(base.read("exclusive.txt"), b"excl");
  assert_err(fs_sf.write_file(&target_url, b"deny".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
  assert_err(fs_sf.write_file(&target_url, bytes_stream(b"deny".to_vec()), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(&target).unwrap(), b"atomic-stream");

  // 3. Overlapping dir READ + single-file READ|WRITE vs dir READ|WRITE + single-file ALL
  let df_fs = base_fs.with_intercept(FsIntercept::allow(sandbox_url.as_str(), FsPermissionSet::READ).with_rule(target_url.as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  assert_eq!(df_fs.read_bytes(file_url(&parent_secret), None).await.unwrap(), b"parent-secret");
  df_fs.write_file(&target_url, b"direct-upd".to_vec(), WriteOptions::default()).await.unwrap();
  assert_err(df_fs.write_file(file_url(&parent_secret), b"no".to_vec(), WriteOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_err(df_fs.write_file(&target_url, b"no-tmp".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);

  let rw_df = base_fs.with_intercept(FsIntercept::allow(sandbox_url.as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE).with_rule(target_url.as_str(), FsPermissionSet::ALL)).unwrap();
  rw_df.write_file(&target_url, b"atomic-ok".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(rw_df.read_bytes(&target_url, None).await.unwrap(), b"atomic-ok");

  // 4. Nested directory policy: READ on /sandbox/, READ|WRITE on /sandbox/sub/
  let nested = base_fs.with_intercept(FsIntercept::allow(sandbox_url.as_str(), FsPermissionSet::READ).with_rule(sub_url.as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  let link_u = base.url("sub/link");
  assert_eq!(nested.read_bytes(&link_u, None).await.unwrap(), b"shared-config");
  assert_eq!(nested.stat(&link_u, StatOptions { follow: true }).await.unwrap().size, 13);
  assert_eq!(nested.realpath(&link_u).await.unwrap(), file_url(&shared_cfg));
  assert_eq!(nested.resolve_and_stat(&link_u, StatOptions { follow: true }).await.unwrap().url, file_url(&shared_cfg));
  assert_err(nested.write_file(base.url("sub/up_link"), b"pwn".to_vec(), WriteOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_err(nested.write_file(base.url("sub/up_link"), b"pwn".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(&parent_secret).unwrap(), b"parent-secret");
  assert_err(nested.read_bytes(base.url("sub/escape_link"), None).await, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn local_policy_all_metadata_and_mutation_ops_reject_symlink_escapes() {
  let (_base, inside, outside, fs, _g) = make_confined_pair("all-ops-escape");
  let outside_file = outside.join("secret.txt");
  std::fs::write(&outside_file, b"OUTSIDE_SECRET").unwrap();
  std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o644)).unwrap();
  let outside_sub = outside.join("keep_dir");
  std::fs::create_dir_all(&outside_sub).unwrap();
  std::fs::write(outside_sub.join("nested.txt"), b"KEEP_ME").unwrap();

  let escape_dir = inside.join("escape_dir");
  let escape_leaf = inside.join("escape_leaf.txt");
  let inside_file = inside.join("inside.txt");
  std::fs::write(&inside_file, b"INSIDE_DATA").unwrap();
  std::fs::set_permissions(&inside_file, std::fs::Permissions::from_mode(0o644)).unwrap();
  symlink(&outside, &escape_dir).unwrap();
  symlink(&outside_file, &escape_leaf).unwrap();
  symlink("loop_link", inside.join("loop_link")).unwrap();
  symlink("inside.txt", inside.join("in_link.txt")).unwrap();

  // set_permissions: escape, ELOOP, trailing slash on regular file
  for t in [escape_dir.join("secret.txt"), escape_leaf.clone()] {
    assert_err(fs.set_permissions(file_url(&t), 0o600).await, FsErrorCode::InterceptDenied);
  }
  assert_err(fs.set_permissions(file_url(&inside.join("loop_link")), 0o600).await, FsErrorCode::InvalidPath);
  assert_err(fs.set_permissions(u(&format!("{}/", file_url(&inside_file))), 0o600).await, FsErrorCode::NotADirectory);
  assert_eq!((mode(&outside_file), mode(&inside_file)), (0o644, 0o644));

  // mkdir, remove, rename, stat, readdir, resolve_and_stat through escape symlinks
  for recursive in [false, true] {
    assert_err(fs.mkdir(file_url(&escape_dir.join("new_dir/deep")), MkdirOptions { recursive }).await, FsErrorCode::InterceptDenied);
    assert_err(fs.remove(file_url(&escape_dir.join("keep_dir")), RemoveOptions { recursive, force: false }).await, FsErrorCode::InterceptDenied);
  }
  assert!(!outside.join("new_dir").exists() && outside_sub.join("nested.txt").exists());

  assert_err(fs.rename(file_url(&escape_dir.join("secret.txt")), file_url(&inside.join("stolen.txt"))).await, FsErrorCode::InterceptDenied);
  assert_err(fs.rename(file_url(&inside_file), file_url(&escape_dir.join("pwned.txt"))).await, FsErrorCode::InterceptDenied);
  assert!(outside_file.exists() && !outside.join("pwned.txt").exists() && inside_file.exists());

  for follow in [false, true] {
    assert_err(fs.stat(file_url(&escape_dir.join("secret.txt")), StatOptions { follow }).await, FsErrorCode::InterceptDenied);
  }
  assert_err(fs.stat(file_url(&escape_leaf), StatOptions { follow: true }).await, FsErrorCode::InterceptDenied);
  assert_err(fs.readdir(dir_url(&escape_dir)).await, FsErrorCode::InterceptDenied);
  assert_err(fs.resolve_and_stat(file_url(&escape_leaf), StatOptions { follow: true }).await, FsErrorCode::InterceptDenied);

  // Direct and container recursive remove over dir symlink removes only symlink/inside dir
  let direct_link = inside.join("direct_link");
  symlink(&outside_sub, &direct_link).unwrap();
  fs.remove(file_url(&direct_link), RemoveOptions { recursive: true, force: false }).await.unwrap();
  assert!(std::fs::symlink_metadata(&direct_link).is_err());

  let trap_dir = inside.join("trap_dir");
  std::fs::create_dir_all(&trap_dir).unwrap();
  symlink(&outside_sub, trap_dir.join("link_to_outside")).unwrap();
  std::fs::write(trap_dir.join("local.txt"), b"local").unwrap();
  fs.remove(dir_url(&trap_dir), RemoveOptions { recursive: true, force: false }).await.unwrap();
  assert!(!trap_dir.exists() && std::fs::read(outside_sub.join("nested.txt")).unwrap() == b"KEEP_ME");

  // truncate & set_times: in-root symlink ok, out-of-root / escape denied & redacted, read-only denied
  fs.truncate(file_url(&inside.join("in_link.txt")), 6).await.unwrap();
  assert_eq!(std::fs::read(&inside_file).unwrap(), b"INSIDE");
  fs.set_times(file_url(&inside.join("in_link.txt")), FileTimes { accessed_ms: Some(1_700_000_000_000), modified_ms: Some(1_700_000_555_000) }).await.unwrap();
  assert_eq!(fs.stat(file_url(&inside_file), StatOptions::default()).await.unwrap().mtime_ms, 1_700_000_555_000);

  let (out_u, esc_u) = (file_url(&outside_file), file_url(&escape_leaf));
  assert_err(fs.truncate(&out_u, 0).await, FsErrorCode::InterceptDenied);
  assert_err(fs.set_times(&out_u, FileTimes { accessed_ms: None, modified_ms: Some(1000) }).await, FsErrorCode::InterceptDenied);
  assert_uniform_denied(&fs.truncate(&esc_u, 0).await.unwrap_err(), &esc_u, &["outside"], "truncate");
  assert_uniform_denied(&fs.set_times(&esc_u, FileTimes { accessed_ms: None, modified_ms: Some(1000) }).await.unwrap_err(), &esc_u, &["outside"], "set_times");

  let ro = local_fs().with_intercept(FsIntercept::allow(dir_url(&inside).as_str(), FsPermissionSet::READ)).unwrap();
  assert_err(ro.truncate(file_url(&inside_file), 0).await, FsErrorCode::InterceptDenied);
  assert_err(ro.set_times(file_url(&inside_file), FileTimes { accessed_ms: None, modified_ms: Some(1000) }).await, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(&outside_file).unwrap(), b"OUTSIDE_SECRET");

  // Confined symlink & read_link canonicalize upward/downward parent symlinks
  std::fs::create_dir_all(inside.join("sub")).unwrap();
  std::fs::create_dir_all(inside.join("nested/dir")).unwrap();
  std::fs::write(inside.join("nested/sibling.txt"), b"ok").unwrap();
  symlink("..", inside.join("sub/a")).unwrap();
  symlink("nested/dir", inside.join("alias")).unwrap();
  let (local, ctx) = (LocalFs::new(), OpContext::confined(&inside));
  let esc_up = file_url(&inside.join("sub/a/escape"));
  assert_err(local.symlink("../outside".into(), esc_up.clone(), &ctx).await, FsErrorCode::InterceptDenied);
  assert!(std::fs::symlink_metadata(inside.join("escape")).is_err());
  symlink("../outside", inside.join("escape")).unwrap();
  assert_err(local.read_link(esc_up, &ctx).await, FsErrorCode::InterceptDenied);
  let valid_via_alias = file_url(&inside.join("alias/link.txt"));
  local.symlink("../sibling.txt".into(), valid_via_alias.clone(), &ctx).await.unwrap();
  assert_eq!(local.read_link(valid_via_alias, &ctx).await.unwrap(), "../sibling.txt");
  assert_eq!(std::fs::read(inside.join("nested/dir/link.txt")).unwrap(), b"ok");
}

#[tokio::test]
async fn local_policy_missing_root_mkdir_symlinks_swap_race_and_resolve_policy_url() {
  let base = TempDir::new("missing-root");
  let root = base.path().to_path_buf();
  let outside = base.mkdir("outside");
  let real_dir = base.mkdir("real");
  base.symlink(&real_dir, "link");

  // Async resolve_policy_url
  let resolved = LocalFs::new().resolve_policy_url(base.url("link/nonexistent/leaf.txt"), &OpContext::unconfined()).await.unwrap().unwrap();
  assert_eq!(resolved, base.url("real/nonexistent/leaf.txt"));

  let base_fs = local_fs();

  // 1. Symlink at & beneath missing policy root rejected
  let missing_root = root.join("policy_root");
  let mr_url = dir_url(&missing_root);
  let fs = base_fs.with_intercept(FsIntercept::allow(mr_url.as_str(), FsPermissionSet::ALL)).unwrap();
  symlink(&outside, &missing_root).unwrap();
  assert_err(fs.mkdir(&mr_url, MkdirOptions { recursive: true }).await, FsErrorCode::InterceptDenied);
  assert_err(fs.mkdir(file_url(&missing_root.join("escape/deep")), MkdirOptions { recursive: true }).await, FsErrorCode::InterceptDenied);
  assert!(!outside.join("escape").exists());

  std::fs::remove_file(&missing_root).unwrap();
  fs.mkdir(file_url(&missing_root.join("sub")), MkdirOptions { recursive: true }).await.unwrap();
  symlink(&outside, missing_root.join("sub/escape_link")).unwrap();
  assert_err(fs.mkdir(file_url(&missing_root.join("sub/escape_link/pwned/nested")), MkdirOptions { recursive: true }).await, FsErrorCode::InterceptDenied);
  assert!(!outside.join("pwned").exists());

  // 2. Multi-level missing root + file intermediate blockers -> NotADirectory
  let deep_root = root.join("missing_a/missing_b/policy_root");
  let deep_fs = base_fs.with_intercept(FsIntercept::allow(dir_url(&deep_root).as_str(), FsPermissionSet::ALL)).unwrap();
  let leaf = deep_root.join("child/grandchild");
  deep_fs.mkdir(dir_url(&leaf), MkdirOptions { recursive: true }).await.unwrap();
  assert!(leaf.is_dir());

  let blocker = deep_root.join("file_blocker");
  std::fs::write(&blocker, b"x").unwrap();
  for recursive in [true, false] {
    assert_err(deep_fs.mkdir(dir_url(&blocker.join("sub")), MkdirOptions { recursive }).await, FsErrorCode::NotADirectory);
  }
  let above_blocker = base.write("above_blocker", b"x");
  let blocked_root = above_blocker.join("sub/root");
  let blocked_fs = base_fs.with_intercept(FsIntercept::allow(dir_url(&blocked_root).as_str(), FsPermissionSet::ALL)).unwrap();
  assert_err(blocked_fs.mkdir(dir_url(&blocked_root.join("leaf")), MkdirOptions { recursive: true }).await, FsErrorCode::NotADirectory);

  // 3. Missing-root symlink swap race fails closed
  let race_root = root.join("race_root");
  let race_fs = base_fs.with_intercept(FsIntercept::allow(dir_url(&race_root).as_str(), FsPermissionSet::ALL)).unwrap();
  let stop = Arc::new(AtomicBool::new(false));
  let (stop_s, rr_c, out_c) = (Arc::clone(&stop), race_root.clone(), outside.clone());
  let (tx, rx) = tokio::sync::oneshot::channel::<()>();
  let swapper = std::thread::spawn(move || {
    let mut tx = Some(tx);
    while !stop_s.load(Ordering::Relaxed) {
      let _ = std::fs::remove_file(&rr_c);
      let _ = std::fs::remove_dir_all(&rr_c);
      let _ = symlink(&out_c, &rr_c);
      if let Some(t) = tx.take() {
        let _ = t.send(());
      }
      let _ = std::fs::remove_file(&rr_c);
    }
  });
  tokio::time::timeout(Duration::from_secs(5), rx).await.unwrap().unwrap();
  for i in 0..80usize {
    let _ = race_fs.mkdir(file_url(&race_root.join(format!("dir_{i}/nested"))), MkdirOptions { recursive: true }).await;
  }
  stop.store(true, Ordering::Relaxed);
  swapper.join().unwrap();
  assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
}

#[tokio::test]
async fn local_failed_exclusive_write_cleanup_and_scheme_policy_leaf_symlinks() {
  let (_base, inside, outside, fs, _g) = make_confined_pair("confined-excl-cleanup");
  let inside_sub = inside.join("sub");
  std::fs::create_dir_all(&inside_sub).unwrap();

  let normal_target = inside_sub.join("normal_fail.txt");
  let fail_stream: ByteStream = Box::pin(stream::iter(vec![Ok(b"partial".to_vec()), Err(FsError::new(FsErrorCode::Unknown, None, "boom"))]));
  assert_err(fs.write_file(file_url(&normal_target), fail_stream, WriteOptions { exclusive: true, ..Default::default() }).await, FsErrorCode::Unknown);
  assert!(!normal_target.exists());

  // Mid-stream swap of inside/sub -> outside preserves outside file
  let escape_target = inside_sub.join("part.txt");
  let outside_moved = outside.join("part.txt");
  let (sub_m, esc_m, out_m, mov_m) = (inside_sub.clone(), escape_target.clone(), outside.clone(), outside_moved.clone());
  let swap_stream: ByteStream = Box::pin(stream::unfold(0u8, move |step| {
    let (sub_m, esc_m, out_m, mov_m) = (sub_m.clone(), esc_m.clone(), out_m.clone(), mov_m.clone());
    async move {
      match step {
        0 => Some((Ok(b"partial-bytes".to_vec()), 1)),
        1 => {
          std::fs::rename(&esc_m, &mov_m).unwrap();
          std::fs::remove_dir(&sub_m).unwrap();
          symlink(&out_m, &sub_m).unwrap();
          Some((Err(FsError::new(FsErrorCode::Unknown, None, "after swap")), 2))
        }
        _ => None,
      }
    }
  }));
  assert_err(fs.write_file(file_url(&escape_target), swap_stream, WriteOptions { exclusive: true, ..Default::default() }).await, FsErrorCode::Unknown);
  assert_eq!(std::fs::read(&outside_moved).unwrap(), b"partial-bytes");

  // Scheme-level policy exclusive write rejects dangling & existing leaf symlinks; non-exclusive follows
  let sdir = TempDir::new("scheme-excl");
  let existing = sdir.write("existing.txt", b"keep");
  let missing = sdir.join("missing.txt");
  sdir.symlink(&missing, "dangling.txt");
  sdir.symlink(&existing, "live.txt");
  let sfs = local_fs().with_intercept(FsIntercept::allow("file:", FsPermissionSet::ALL)).unwrap();
  let excl = WriteOptions { exclusive: true, ..Default::default() };
  assert_err(sfs.write_file(sdir.url("dangling.txt"), b"no".to_vec(), excl.clone()).await, FsErrorCode::AlreadyExists);
  assert!(!missing.exists());
  assert_err(sfs.write_file(sdir.url("live.txt"), b"no".to_vec(), excl).await, FsErrorCode::AlreadyExists);
  assert_eq!(std::fs::read(&existing).unwrap(), b"keep");
  sfs.write_file(sdir.url("live.txt"), b"updated".to_vec(), WriteOptions::default()).await.unwrap();
  assert_eq!(std::fs::read(&existing).unwrap(), b"updated");
}

#[tokio::test]
async fn local_symlinked_and_ancestor_symlinked_confinement_root_denied() {
  let base = TempDir::new("symlink-root-all");
  let root_dir = base.mkdir("root");
  let outside = base.mkdir("outside");
  let outside_secret = base.write("outside/secret.txt", b"OUTSIDE_ROOT_SECRET");
  std::fs::set_permissions(&outside_secret, std::fs::Permissions::from_mode(0o644)).unwrap();

  let (fs, _g) = make_confined_fs(&root_dir);
  std::fs::remove_dir(&root_dir).unwrap();
  symlink(&outside, &root_dir).unwrap();

  let (rf_u, rd_u) = (file_url(&root_dir.join("secret.txt")), dir_url(&root_dir));
  assert_err(fs.read_bytes(&rf_u, None).await, FsErrorCode::InterceptDenied);
  assert_err(fs.write_file(&rf_u, b"pwn".to_vec(), WriteOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_err(fs.stat(file_url(&root_dir), StatOptions { follow: false }).await, FsErrorCode::InterceptDenied);
  assert_err(fs.stat(&rd_u, StatOptions { follow: true }).await, FsErrorCode::InterceptDenied);
  assert_err(fs.stat(&rf_u, StatOptions { follow: true }).await, FsErrorCode::InterceptDenied);
  assert_err(fs.readdir(&rd_u).await, FsErrorCode::InterceptDenied);
  assert_err(fs.remove(file_url(&root_dir), RemoveOptions { recursive: true, force: false }).await, FsErrorCode::InterceptDenied);
  assert_err(fs.remove(&rf_u, RemoveOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_err(fs.rename(&rf_u, file_url(&root_dir.join("moved.txt"))).await, FsErrorCode::InterceptDenied);
  assert_err(fs.set_permissions(&rf_u, 0o600).await, FsErrorCode::InterceptDenied);
  assert_err(fs.set_permissions(&rd_u, 0o700).await, FsErrorCode::InterceptDenied);
  for recursive in [false, true] {
    assert_err(fs.mkdir(file_url(&root_dir.join("newdir")), MkdirOptions { recursive }).await, FsErrorCode::InterceptDenied);
  }
  assert_eq!((std::fs::read(&outside_secret).unwrap(), mode(&outside_secret), outside.join("newdir").exists()), (b"OUTSIDE_ROOT_SECRET".to_vec(), 0o644, false));

  // Single-file root works until replaced by symlink
  let single = base.write("single_regular.txt", b"single-init");
  let single_u = file_url(&single);
  let base_fs = local_fs();
  let sfs = base_fs.with_intercept(FsIntercept::allow(single_u.as_str(), FsPermissionSet::ALL)).unwrap();
  assert_eq!(sfs.read_bytes(&single_u, None).await.unwrap(), b"single-init");
  sfs.write_file(&single_u, b"single-updated".to_vec(), WriteOptions::default()).await.unwrap();
  assert_eq!(sfs.stat(&single_u, StatOptions { follow: false }).await.unwrap().size, 14);
  sfs.set_permissions(&single_u, 0o600).await.unwrap();
  assert_eq!(mode(&single), 0o600);
  sfs.remove(&single_u, RemoveOptions::default()).await.unwrap();
  symlink(&outside_secret, &single).unwrap();
  assert_err(sfs.read_bytes(&single_u, None).await, FsErrorCode::InterceptDenied);
  assert_err(sfs.stat(&single_u, StatOptions { follow: false }).await, FsErrorCode::InterceptDenied);

  // Ancestor symlink above confinement parent rejected across all ops
  let real_anc = base.mkdir("real_anc/mid/root");
  base.write("real_anc/mid/root/file.txt", b"hello");
  let link_anc = base.symlink(base.join("real_anc"), "link_anc");
  let sym_root = link_anc.join("mid/root");
  let sym_file = file_url(&sym_root.join("file.txt"));
  let anc_fs = base_fs.with_intercept(FsIntercept::allow(dir_url(&sym_root).as_str(), FsPermissionSet::ALL)).unwrap();
  assert_err(anc_fs.stat(&sym_file, StatOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_err(anc_fs.read_bytes(&sym_file, None).await, FsErrorCode::InterceptDenied);
  assert_err(anc_fs.write_file(file_url(&sym_root.join("new.txt")), b"x".to_vec(), WriteOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_err(anc_fs.mkdir(dir_url(&sym_root.join("sub")), MkdirOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_err(anc_fs.readdir(dir_url(&sym_root)).await, FsErrorCode::InterceptDenied);
  assert_err(anc_fs.realpath(&sym_file).await, FsErrorCode::InterceptDenied);
  assert_err(anc_fs.resolve_and_stat(&sym_file, StatOptions::default()).await, FsErrorCode::InterceptDenied);
  let _ = real_anc;

  // Post-cache ancestor symlink swap rejected
  let anc = base.mkdir("anc");
  let cached_root = base.mkdir("anc/mid/root");
  base.write("anc/mid/root/file.txt", b"orig");
  let other_anc = base.mkdir("other_anc");
  base.mkdir("other_anc/mid/root");
  base.write("other_anc/mid/root/file.txt", b"swapped");
  let c_fs = base_fs.with_intercept(FsIntercept::allow(dir_url(&cached_root).as_str(), FsPermissionSet::ALL)).unwrap();
  let cf_u = file_url(&cached_root.join("file.txt"));
  assert_eq!(c_fs.read_bytes(&cf_u, None).await.unwrap(), b"orig");
  std::fs::rename(&anc, base.join("anc_old")).unwrap();
  symlink(&other_anc, &anc).unwrap();
  assert_err(c_fs.read_bytes(&cf_u, None).await, FsErrorCode::InterceptDenied);
  assert_err(c_fs.stat(&cf_u, StatOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_err(c_fs.write_file(file_url(&cached_root.join("pwn.txt")), b"x".to_vec(), WriteOptions::default()).await, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn local_confined_set_permissions_on_zero_mode_file_and_dir_as_non_root() {
  if reexec_if_root("local_security::local_confined_set_permissions_on_zero_mode_file_and_dir_as_non_root") {
    return;
  }
  let base = TempDir::new("zero-mode-chmod");
  let inside = base.mkdir("inside");
  let zero_file = base.write("inside/zero.txt", b"locked");
  let zero_dir = base.mkdir("inside/zero_dir");
  std::fs::set_permissions(&zero_file, std::fs::Permissions::from_mode(0o000)).unwrap();
  let _rf = ModeRestore(zero_file.clone(), 0o600);
  std::fs::set_permissions(&zero_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
  let _rd = ModeRestore(zero_dir.clone(), 0o700);

  assert_eq!(std::fs::File::open(&zero_file).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
  assert_eq!(std::fs::read_dir(&zero_dir).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);

  let (fs, _g) = make_confined_fs(&inside);
  fs.set_permissions(file_url(&zero_file), 0o600).await.unwrap();
  fs.set_permissions(dir_url(&zero_dir), 0o700).await.unwrap();
  assert_eq!((mode(&zero_file), mode(&zero_dir)), (0o600, 0o700));
}

#[tokio::test]
async fn safe_open_symlinks_create_new_mode_and_fifo() {
  use std::io::{Read as _, Write as _};

  let base = TempDir::new("safe-open");
  let real_dir = base.mkdir("real");
  let outside = base.mkdir("outside");
  let real_file = base.write("real/data.txt", b"hello-safe");
  let outside_file = base.write("outside/secret.txt", b"secret");

  let mut buf = String::new();
  open_file_nofollow(&real_file, SafeOpenOptions::read_only()).unwrap().read_to_string(&mut buf).unwrap();
  assert_eq!(buf, "hello-safe");

  // Leaf symlink, dangling leaf symlink, parent symlink, and '..' traversal rejected
  let leaf_link = base.symlink(&outside_file, "real/leaf_link.txt");
  assert!(open_file_nofollow(&leaf_link, SafeOpenOptions::read_only()).is_err());
  assert!(open_file_nofollow_in(&real_dir, Path::new("leaf_link.txt"), SafeOpenOptions::read_only()).is_err());

  let dangling_target = outside.join("must_not_create.log");
  let dangling = base.symlink(&dangling_target, "real/dangling.log");
  assert!(open_file_nofollow(&dangling, SafeOpenOptions::append_create()).is_err() && !dangling_target.exists());

  let parent_link = base.symlink(&outside, "sym_parent");
  assert!(open_file_nofollow(&parent_link.join("secret.txt"), SafeOpenOptions::read_only()).is_err());
  assert!(open_dir_nofollow(&parent_link).is_err());
  assert!(create_dir_all_nofollow(&parent_link.join("nested_escape"), None).is_err() && !outside.join("nested_escape").exists());
  assert!(open_file_nofollow(&real_dir.join("../outside/secret.txt"), SafeOpenOptions::read_only()).is_err());
  assert!(open_file_nofollow_in(&real_dir, Path::new("../outside/secret.txt"), SafeOpenOptions::read_only()).is_err());

  // write_create_new applies mode, rejects existing and dangling symlink
  let opts = SafeOpenOptions::write_create_new().with_mode(0o600);
  let abs_f = base.join("cache_probe.bin");
  open_file_nofollow(&abs_f, opts).unwrap().write_all(b"probe").unwrap();
  assert_eq!(std::fs::symlink_metadata(&abs_f).unwrap().permissions().mode() & 0o7777, 0o600);
  assert_eq!(open_file_nofollow(&abs_f, opts).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);

  open_file_nofollow_in(base.path(), Path::new("rel_probe.bin"), opts).unwrap().write_all(b"rel").unwrap();
  assert_eq!(std::fs::symlink_metadata(base.join("rel_probe.bin")).unwrap().permissions().mode() & 0o7777, 0o600);
  assert_eq!(open_file_nofollow_in(base.path(), Path::new("rel_probe.bin"), opts).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);

  let out_t = base.join("outside_target.bin");
  let dang_p = base.symlink(&out_t, "dangling_probe.bin");
  assert!(open_file_nofollow(&dang_p, opts).is_err() && !out_t.exists());

  // FIFO rejects immediately without blocking
  let fifo = base.join("pipe.fifo");
  assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
  let dl = Duration::from_secs(2);
  let (p1, r2, p3) = (fifo.clone(), base.path().to_path_buf(), fifo);
  assert_eq!(
    tokio::time::timeout(dl, tokio::task::spawn_blocking(move || open_file_nofollow(&p1, SafeOpenOptions::read_only()))).await.unwrap().unwrap().unwrap_err().kind(),
    std::io::ErrorKind::InvalidInput
  );
  assert_eq!(
    tokio::time::timeout(dl, tokio::task::spawn_blocking(move || open_file_nofollow_in(&r2, Path::new("pipe.fifo"), SafeOpenOptions::read_only()))).await.unwrap().unwrap().unwrap_err().kind(),
    std::io::ErrorKind::InvalidInput
  );
  assert!(tokio::time::timeout(dl, tokio::task::spawn_blocking(move || open_file_nofollow(&p3, SafeOpenOptions::append_create()))).await.unwrap().unwrap().is_err());
}

#[test]
fn safe_open_hardening_and_leaf_anchor_helpers() {
  use std::io::{ErrorKind, Read as _, Write as _};

  let base = TempDir::new("safe-open-hardening");
  let real_dir = base.mkdir("real");
  base.mkdir("real/sub");
  let outside = base.mkdir("outside");
  let real_file = base.write("real/data.txt", b"hello-leaf");
  base.write("real/sub/nested.txt", b"nested-ok");
  let outside_file = base.write("outside/secret.txt", b"outside-secret");

  // 1. Empty path rejection in open_ambient & create_dir_all_leaf_nofollow
  assert_eq!(open_dir_nofollow(Path::new("")).unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(create_dir_all_nofollow(Path::new(""), None).unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(create_dir_all_leaf_nofollow(Path::new(""), None).unwrap_err().kind(), ErrorKind::InvalidInput);

  // 2. Trailing non-file suffix rejection in open_file_nofollow, open_file_nofollow_in, open_file_nofollow_in_dir, open_file_leaf_nofollow
  let anchor = open_dir_nofollow(&real_dir).unwrap();
  for bad in ["", ".", "..", "data.txt/", "data.txt/.", "data.txt/.."] {
    assert_eq!(open_file_nofollow(Path::new(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput, "open_file_nofollow({bad:?})");
    assert_eq!(open_file_nofollow_in(&real_dir, Path::new(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput, "open_file_nofollow_in({bad:?})");
    assert_eq!(open_file_nofollow_in_dir(&anchor, Path::new(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput, "open_file_nofollow_in_dir({bad:?})");
    assert_eq!(open_file_leaf_nofollow(Path::new(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput, "open_file_leaf_nofollow({bad:?})");
  }
  for suffix in ["/", "/.", "/.."] {
    let abs_bad = std::path::PathBuf::from(format!("{}{suffix}", real_file.display()));
    assert_eq!(open_file_nofollow(&abs_bad, SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput, "open_file_nofollow({abs_bad:?})");
    assert_eq!(open_file_leaf_nofollow(&abs_bad, SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput, "open_file_leaf_nofollow({abs_bad:?})");
  }

  // 3. Symlink ELOOP normalization in open_dir_step (dir symlink, file symlink, dangling symlink vs regular file)
  let sym_to_dir = base.symlink(&outside, "sym_to_dir");
  let sym_to_file = base.symlink(&outside_file, "sym_to_file");
  let sym_dangling = base.symlink(outside.join("does_not_exist"), "sym_dangling");
  for (label, p) in [("dir symlink", &sym_to_dir), ("file symlink", &sym_to_file), ("dangling symlink", &sym_dangling)] {
    let err = open_dir_nofollow(p).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{label}: expected ELOOP, got {err:?}");
  }
  assert_eq!(open_dir_nofollow(&real_file).unwrap_err().kind(), ErrorKind::NotADirectory);

  // 4a. open_file_nofollow_in_dir: valid direct & nested, rejects leaf/intermediate symlinks, absolute, '..'
  let mut buf = String::new();
  open_file_nofollow_in_dir(&anchor, Path::new("data.txt"), SafeOpenOptions::read_only()).unwrap().read_to_string(&mut buf).unwrap();
  assert_eq!(buf, "hello-leaf");
  buf.clear();
  open_file_nofollow_in_dir(&anchor, Path::new("sub/nested.txt"), SafeOpenOptions::read_only()).unwrap().read_to_string(&mut buf).unwrap();
  assert_eq!(buf, "nested-ok");

  base.symlink(&outside_file, "real/leaf_sym.txt");
  base.symlink(&outside, "real/dir_sym");
  assert!(open_file_nofollow_in_dir(&anchor, Path::new("leaf_sym.txt"), SafeOpenOptions::read_only()).is_err());
  assert_eq!(open_file_nofollow_in_dir(&anchor, Path::new("dir_sym/secret.txt"), SafeOpenOptions::read_only()).unwrap_err().raw_os_error(), Some(libc::ELOOP));
  assert_eq!(open_file_nofollow_in_dir(&anchor, &outside_file, SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(open_file_nofollow_in_dir(&anchor, Path::new("../outside/secret.txt"), SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput);

  // 4b. open_file_leaf_nofollow: allows symlinked ancestors, rejects leaf symlinks
  let sym_anc = base.symlink(&real_dir, "sym_anc");
  buf.clear();
  open_file_leaf_nofollow(&sym_anc.join("data.txt"), SafeOpenOptions::read_only()).unwrap().read_to_string(&mut buf).unwrap();
  assert_eq!(buf, "hello-leaf");
  let created_via_anc = sym_anc.join("created_leaf.txt");
  open_file_leaf_nofollow(&created_via_anc, SafeOpenOptions::write_create_new().with_mode(0o600)).unwrap().write_all(b"leaf-new").unwrap();
  assert_eq!(std::fs::read(real_dir.join("created_leaf.txt")).unwrap(), b"leaf-new");
  assert!(open_file_leaf_nofollow(&sym_anc.join("leaf_sym.txt"), SafeOpenOptions::read_only()).is_err());
  let dang_target = outside.join("must_not_exist.txt");
  let dang_leaf = base.symlink(&dang_target, "real/dang_leaf.txt");
  assert!(open_file_leaf_nofollow(&dang_leaf, SafeOpenOptions::append_create()).is_err() && !dang_target.exists());

  // 4c. create_dir_all_leaf_nofollow: allows symlinked existing ancestors, rejects symlink at leaf/suffix & file leaf & '..'
  let deep_dir = sym_anc.join("leaf_created/deep");
  let _cap = create_dir_all_leaf_nofollow(&deep_dir, Some(0o700)).unwrap();
  assert!(real_dir.join("leaf_created/deep").is_dir());
  assert_eq!(mode(&real_dir.join("leaf_created/deep")), 0o700);
  // Existing real directory through symlinked ancestor succeeds
  assert!(create_dir_all_leaf_nofollow(&deep_dir, None).is_ok());
  // Existing symlink at leaf is rejected
  assert_eq!(create_dir_all_leaf_nofollow(&sym_anc, None).unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(create_dir_all_leaf_nofollow(&sym_anc.join("dir_sym"), None).unwrap_err().kind(), ErrorKind::InvalidInput);
  // Existing regular file at leaf -> NotADirectory
  assert_eq!(create_dir_all_leaf_nofollow(&sym_anc.join("data.txt"), None).unwrap_err().kind(), ErrorKind::NotADirectory);
  // Parent traversal in missing suffix -> InvalidInput
  assert_eq!(create_dir_all_leaf_nofollow(&real_dir.join("missing_a/../missing_b"), None).unwrap_err().kind(), ErrorKind::InvalidInput);
  // Symlink in existing dir cannot be traversed to create a new subdir outside via open_dir_step
  assert!(create_dir_all_nofollow(&sym_anc.join("dir_sym/escaped"), None).is_err() && !outside.join("escaped").exists());
}

#[tokio::test]
async fn confined_realpath_and_batch_confinement_and_redaction() {
  let (base, inside, outside, fs, _g) = make_confined_pair("realpath-batch");
  let inside_sub = inside.join("sub");
  let outside_dir = outside.join("host_dir");
  std::fs::create_dir_all(&inside_sub).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  let outside_file = outside.join("host_file.txt");
  std::fs::write(&outside_file, b"host-secret").unwrap();
  let file_a = inside.join("a.txt");
  std::fs::write(&file_a, b"alpha").unwrap();
  let inside_real = inside_sub.join("real.txt");
  std::fs::write(&inside_real, b"in-root-payload").unwrap();

  for (target, link) in [
    (Path::new("../outside/host_file.txt"), inside.join("rel_file")),
    (outside_file.as_path(), inside.join("abs_file")),
    (Path::new("../outside/host_dir"), inside.join("rel_dir")),
    (outside_dir.as_path(), inside.join("abs_dir")),
    (Path::new("../outside/does_not_exist.txt"), inside.join("rel_missing")),
    (&outside.join("does_not_exist.txt"), inside.join("abs_missing")),
    (Path::new("rel_file"), inside.join("chained_escape")),
    (Path::new("../../outside/host_file.txt"), inside_sub.join("nested_rel_file")),
    (Path::new("sub/real.txt"), inside.join("in_rel_file")),
    (inside_real.as_path(), inside.join("in_abs_file")),
    (Path::new("sub"), inside.join("in_rel_dir")),
    (inside_sub.as_path(), inside.join("in_abs_dir")),
    (Path::new("in_rel_file"), inside.join("in_chained_file")),
  ] {
    symlink(target, link).unwrap();
  }

  let forbidden = ["outside", "host_file", "host_dir", "does_not_exist", "Not a directory", "No such file"];
  let escape_urls = vec![
    file_url(&inside.join("rel_file")),
    file_url(&inside.join("abs_file")),
    file_url(&inside.join("rel_dir")),
    file_url(&inside.join("abs_dir")),
    file_url(&inside.join("rel_missing")),
    file_url(&inside.join("abs_missing")),
    file_url(&inside.join("chained_escape")),
    file_url(&inside_sub.join("nested_rel_file")),
    file_url(&inside.join("rel_file/child")),
    file_url(&inside.join("abs_file/child")),
    file_url(&inside.join("chained_escape/child")),
    file_url(&inside_sub.join("nested_rel_file/child")),
    file_url(&inside.join("rel_dir/child")),
    file_url(&inside.join("abs_dir/child")),
    file_url(&inside.join("rel_missing/child")),
    file_url(&inside.join("abs_missing/child")),
    u(&format!("{}/", file_url(&inside.join("rel_file")))),
    u(&format!("{}/", file_url(&inside.join("abs_file")))),
  ];

  for url in &escape_urls {
    assert_uniform_denied(&fs.realpath(url).await.unwrap_err(), url, &forbidden, "realpath");
    assert_uniform_denied(&fs.stat(url, StatOptions { follow: true }).await.unwrap_err(), url, &forbidden, "stat");
    assert_uniform_denied(&fs.resolve_and_stat(url, StatOptions { follow: true }).await.unwrap_err(), url, &forbidden, "ras");
  }
  let batch = fs.resolve_and_stat_batch(&escape_urls, StatOptions { follow: true }).await.unwrap();
  for (url, item) in escape_urls.iter().zip(batch.iter()) {
    assert_uniform_denied(item.as_ref().unwrap_err(), url, &forbidden, "batch");
  }

  let inter_esc = vec![
    file_url(&inside.join("rel_file/child")),
    file_url(&inside.join("abs_file/child")),
    file_url(&inside.join("rel_dir/child")),
    file_url(&inside.join("abs_dir/child")),
    file_url(&inside.join("rel_missing/child")),
    file_url(&inside.join("abs_missing/child")),
    u(&format!("{}/", file_url(&inside.join("rel_file")))),
  ];
  for url in &inter_esc {
    assert_uniform_denied(&fs.stat(url, StatOptions { follow: false }).await.unwrap_err(), url, &forbidden, "stat(nf)");
    assert_uniform_denied(&fs.resolve_and_stat(url, StatOptions { follow: false }).await.unwrap_err(), url, &forbidden, "ras(nf)");
  }
  let b_nf = fs.resolve_and_stat_batch(&inter_esc, StatOptions { follow: false }).await.unwrap();
  for (url, item) in inter_esc.iter().zip(b_nf.iter()) {
    assert_uniform_denied(item.as_ref().unwrap_err(), url, &forbidden, "batch(nf)");
  }

  // Valid in-root symlinks work across all ops; in-root file/child -> NotADirectory
  let exp_url = file_url(&inside_real);
  let valid_urls = vec![
    file_url(&inside.join("in_rel_file")),
    file_url(&inside.join("in_abs_file")),
    file_url(&inside.join("in_chained_file")),
    file_url(&inside.join("in_rel_dir/real.txt")),
    file_url(&inside.join("in_abs_dir/real.txt")),
  ];
  for url in &valid_urls {
    assert_eq!(fs.realpath(url).await.unwrap(), exp_url);
    assert_eq!(fs.stat(url, StatOptions { follow: true }).await.unwrap().size, 15);
    assert_eq!(fs.resolve_and_stat(url, StatOptions { follow: true }).await.unwrap().url, exp_url);
  }
  for item in fs.resolve_and_stat_batch(&valid_urls, StatOptions { follow: true }).await.unwrap() {
    assert_eq!(item.unwrap().url, exp_url);
  }
  let in_nondir = file_url(&inside.join("in_rel_file/child"));
  assert_err(fs.realpath(&in_nondir).await, FsErrorCode::NotADirectory);
  assert_err(fs.resolve_and_stat(&in_nondir, StatOptions { follow: true }).await, FsErrorCode::NotADirectory);

  // Mixed batch (hits, misses, symlinks, special roots)
  let mixed = vec![
    file_url(&file_a),
    dir_url(&inside_sub),
    dir_url(&inside),
    file_url(&inside.join("in_rel_file")),
    file_url(&inside.join("missing.txt")),
    file_url(&inside.join("missing_dir/x")),
    file_url(&inside.join("rel_file")),
    file_url(&inside.join("rel_dir/secret")),
    file_url(&file_a.join("child")),
  ];
  let mf = fs.resolve_and_stat_batch(&mixed, StatOptions { follow: true }).await.unwrap();
  assert_eq!(
    (mf[0].as_ref().unwrap().stats.size, mf[1].as_ref().unwrap().stats.entry_type, mf[2].as_ref().unwrap().stats.entry_type, mf[3].as_ref().unwrap().url.clone()),
    (5, EntryType::Directory, EntryType::Directory, exp_url)
  );
  assert_eq!(
    (mf[4].as_ref().unwrap_err().code, mf[5].as_ref().unwrap_err().code, mf[6].as_ref().unwrap_err().code, mf[7].as_ref().unwrap_err().code, mf[8].as_ref().unwrap_err().code),
    (FsErrorCode::NotFound, FsErrorCode::NotFound, FsErrorCode::InterceptDenied, FsErrorCode::InterceptDenied, FsErrorCode::NotADirectory)
  );

  let mnf = fs.resolve_and_stat_batch(&mixed, StatOptions { follow: false }).await.unwrap();
  assert_eq!(
    (mnf[3].as_ref().unwrap().stats.entry_type, mnf[6].as_ref().unwrap().stats.entry_type, mnf[7].as_ref().unwrap_err().code, mnf[8].as_ref().unwrap_err().code),
    (EntryType::Symlink, EntryType::Symlink, FsErrorCode::InterceptDenied, FsErrorCode::NotADirectory)
  );

  // Special roots: symlinked root, missing root, single-file root
  let raw_fs = local_fs();
  let sym_root = base.symlink(&inside, "sym_root");
  let sym_c = raw_fs.with_intercept(FsIntercept::allow(dir_url(&sym_root).as_str(), FsPermissionSet::ALL)).unwrap();
  for item in sym_c.resolve_and_stat_batch(&[file_url(&sym_root.join("a.txt")), file_url(&sym_root.join("missing.txt"))], StatOptions { follow: true }).await.unwrap() {
    assert_eq!(item.unwrap_err().code, FsErrorCode::InterceptDenied);
  }
  let miss_root = base.join("nonexistent_root");
  let miss_c = raw_fs.with_intercept(FsIntercept::allow(dir_url(&miss_root).as_str(), FsPermissionSet::ALL)).unwrap();
  for item in miss_c.resolve_and_stat_batch(&[file_url(&miss_root.join("a.txt")), file_url(&miss_root.join("sub/b.txt"))], StatOptions { follow: true }).await.unwrap() {
    assert_eq!(item.unwrap_err().code, FsErrorCode::NotFound);
  }
  let single_c = raw_fs.with_intercept(FsIntercept::allow(file_url(&file_a).as_str(), FsPermissionSet::ALL)).unwrap();
  let sb = single_c.resolve_and_stat_batch(&[file_url(&file_a), u(&format!("{}/", file_url(&file_a))), file_url(&file_a.join("child"))], StatOptions { follow: true }).await.unwrap();
  assert_eq!((sb[0].as_ref().unwrap().stats.size, sb[1].as_ref().unwrap_err().code, sb[2].as_ref().unwrap_err().code), (5, FsErrorCode::NotADirectory, FsErrorCode::NotADirectory));

  // Custom provider batch redaction
  let prov = TestProvider::new(SupportedOps { stat: true, realpath: true, ..Default::default() })
    .with_realpath(|url| match url.path() {
      p if p.ends_with("/escape") => Ok(RealpathResult { url: u("custom:///secret/target.txt") }),
      p if p.ends_with("/leaking_err") => Err(FsError::new(FsErrorCode::NotADirectory, Some(u("custom:///secret/file/child")), "not a dir custom:///secret/file/child")),
      _ => Ok(RealpathResult { url }),
    })
    .with_stat(|_, _| Ok(Stats { entry_type: EntryType::File, size: 3, mtime_ms: 0, mode: None, ino: None, dev: None, version: None }))
    .arc();
  let cfs = Fs::new();
  let _cg = cfs.mount("custom:", prov).unwrap();
  let scoped = cfs.with_intercept(FsIntercept::allow("custom:///allowed/", FsPermissionSet::READ)).unwrap();
  let (ok_u, esc_u, leak_u) = (u("custom:///allowed/ok.txt"), u("custom:///allowed/escape"), u("custom:///allowed/leaking_err"));
  let cb = scoped.resolve_and_stat_batch(&[ok_u.clone(), esc_u, leak_u.clone()], StatOptions::default()).await.unwrap();
  assert_eq!((cb[0].as_ref().unwrap().url.clone(), cb[1].as_ref().unwrap_err().code), (ok_u, FsErrorCode::InterceptDenied));
  assert_uniform_denied(cb[2].as_ref().unwrap_err(), &leak_u, &["secret"], "custom batch");
}

#[tokio::test]
async fn confined_realpath_does_not_leak_unreadable_host_path_permissions() {
  if reexec_if_root("local_security::confined_realpath_does_not_leak_unreadable_host_path_permissions") {
    return;
  }
  let base = TempDir::new("realpath-unreadable-host");
  let inside = base.mkdir("inside");
  let locked_dir = base.mkdir("locked_outside");
  let locked_secret = base.write("locked_outside/secret.txt", b"top-secret");
  std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
  let _restore = ModeRestore(locked_dir, 0o700);
  assert_eq!(std::fs::metadata(&locked_secret).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);

  symlink("../locked_outside/secret.txt", inside.join("rel_locked")).unwrap();
  symlink(&locked_secret, inside.join("abs_locked")).unwrap();
  symlink("../locked_outside", inside.join("rel_locked_dir")).unwrap();

  let (fs, _g) = make_confined_fs(&inside);
  let forbidden = ["locked_outside", "Permission denied", "secret.txt"];
  let urls = vec![file_url(&inside.join("rel_locked")), file_url(&inside.join("abs_locked")), file_url(&inside.join("rel_locked_dir/secret.txt"))];
  for url in &urls {
    assert_uniform_denied(&fs.realpath(url).await.unwrap_err(), url, &forbidden, "realpath");
    assert_uniform_denied(&fs.stat(url, StatOptions { follow: true }).await.unwrap_err(), url, &forbidden, "stat");
    assert_uniform_denied(&fs.resolve_and_stat(url, StatOptions { follow: true }).await.unwrap_err(), url, &forbidden, "ras");
  }
  for (url, item) in urls.iter().zip(fs.resolve_and_stat_batch(&urls, StatOptions { follow: true }).await.unwrap().iter()) {
    assert_uniform_denied(item.as_ref().unwrap_err(), url, &forbidden, "batch");
  }
}

#[tokio::test]
async fn local_copy_and_rename_independent_confinement_asymmetric_policies() {
  let base = TempDir::new("asym-copy-rename");
  let (c_src, c_dst, amb, out) = (base.mkdir("confined_src"), base.mkdir("confined_dst"), base.mkdir("ambient"), base.mkdir("outside"));
  let out_secret = base.write("outside/secret.txt", b"OUTSIDE_SECRET");
  let src_file = base.write("confined_src/data.txt", b"from-confined-src");
  let amb_file = base.write("ambient/plain.txt", b"from-ambient-src");
  std::fs::set_permissions(&src_file, std::fs::Permissions::from_mode(0o600)).unwrap();
  std::fs::set_permissions(&amb_file, std::fs::Permissions::from_mode(0o640)).unwrap();

  let amb_link = base.symlink(&out_secret, "ambient/link_to_outside.txt");
  let c_src_esc = base.symlink(&out_secret, "confined_src/escape_src.txt");
  let c_dst_esc_leaf = base.symlink(&out_secret, "confined_dst/escape_dst.txt");
  let c_dst_esc_dir = base.symlink(&out, "confined_dst/escape_dir");
  let base_fs = local_fs();

  // Confined src -> ambient dst
  let c2a = base_fs.with_intercept(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::WRITE).with_rule(dir_url(&c_src).as_str(), FsPermissionSet::READ)).unwrap();
  let amb_out = amb.join("copied_from_confined.txt");
  assert_eq!(c2a.copy(file_url(&src_file), file_url(&amb_out)).await.unwrap(), 17);
  assert_eq!((std::fs::read(&amb_out).unwrap(), mode(&amb_out)), (b"from-confined-src".to_vec(), 0o600));
  assert_err(c2a.copy(file_url(&c_src_esc), file_url(&amb.join("stolen.txt"))).await, FsErrorCode::InterceptDenied);
  assert!(!amb.join("stolen.txt").exists());

  // Ambient src -> confined dst
  let a2c = base_fs.with_intercept(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::READ).with_rule(dir_url(&c_dst).as_str(), FsPermissionSet::WRITE)).unwrap();
  let conf_out = c_dst.join("copied_from_ambient.txt");
  assert_eq!(a2c.copy(file_url(&amb_file), file_url(&conf_out)).await.unwrap(), 16);
  assert_eq!((std::fs::read(&conf_out).unwrap(), mode(&conf_out)), (b"from-ambient-src".to_vec(), 0o640));
  let from_link = c_dst.join("from_amb_link.txt");
  assert_eq!(a2c.copy(file_url(&amb_link), file_url(&from_link)).await.unwrap(), 14);
  assert_eq!(std::fs::read(&from_link).unwrap(), b"OUTSIDE_SECRET");
  for bad in [c_dst_esc_leaf, c_dst_esc_dir.join("pwned.txt")] {
    assert_err(a2c.copy(file_url(&amb_file), file_url(&bad)).await, FsErrorCode::InterceptDenied);
  }
  assert_eq!(std::fs::read(&out_secret).unwrap(), b"OUTSIDE_SECRET");
  assert!(!out.join("pwned.txt").exists());

  // Cross-root rename both directions + escape rejection
  let two = base_fs.with_intercept(FsIntercept::allow(dir_url(&c_src).as_str(), FsPermissionSet::WRITE).with_rule(dir_url(&c_dst).as_str(), FsPermissionSet::WRITE)).unwrap();
  let mv_src = base.write("confined_src/move_me.txt", b"move-payload");
  let (mv_dst, mv_back) = (c_dst.join("moved.txt"), c_src.join("moved_back.txt"));
  two.rename(file_url(&mv_src), file_url(&mv_dst)).await.unwrap();
  assert!(!mv_src.exists() && std::fs::read(&mv_dst).unwrap() == b"move-payload");
  two.rename(file_url(&mv_dst), file_url(&mv_back)).await.unwrap();
  assert!(!mv_dst.exists() && std::fs::read(&mv_back).unwrap() == b"move-payload");

  let c_src_esc_dir = base.symlink(&out, "confined_src/escape_dir");
  assert_err(two.rename(file_url(&c_src_esc_dir.join("secret.txt")), file_url(&c_dst.join("stolen.txt"))).await, FsErrorCode::InterceptDenied);
  assert_err(two.rename(file_url(&mv_back), file_url(&c_dst_esc_dir.join("pwned.txt"))).await, FsErrorCode::InterceptDenied);
  assert!(std::fs::read(&out_secret).unwrap() == b"OUTSIDE_SECRET" && !out.join("pwned.txt").exists() && mv_back.exists());
}

#[tokio::test]
async fn local_confined_copy_and_rename_in_root_absolute_symlinks_and_same_file() {
  let base = TempDir::new("inroot-abs-copy-rename");
  let inside = base.mkdir("inside");
  let real_src = base.mkdir("inside/real_src");
  let real_dst = base.mkdir("inside/real_dst");
  let amb = base.mkdir("ambient");
  let outside = base.mkdir("outside");

  let payload = b"in-root-absolute-symlink-payload";
  let src_file = base.write("inside/real_src/data.txt", payload);
  let out_secret = base.write("outside/secret.txt", b"OUTSIDE_SECRET");
  let canon_src_dir = std::fs::canonicalize(&real_src).unwrap();
  let canon_dst_dir = std::fs::canonicalize(&real_dst).unwrap();
  let canon_src_file = std::fs::canonicalize(&src_file).unwrap();

  let abs_src_dir_link = base.symlink(&canon_src_dir, "inside/abs_src_dir");
  let abs_dst_dir_link = base.symlink(&canon_dst_dir, "inside/abs_dst_dir");
  let abs_file_link = base.symlink(&canon_src_file, "inside/abs_file_link.txt");
  let esc_file_link = base.symlink(&out_secret, "inside/esc_file_link.txt");
  let esc_dir_link = base.symlink(&outside, "inside/esc_dir_link");

  let (fs, _g) = make_confined_fs(&inside);

  // 1. Confined copy through valid in-root absolute symlinks (file symlink, src parent symlink, dst parent symlink, both)
  let c1 = real_dst.join("from_abs_file_link.txt");
  assert_eq!(fs.copy(file_url(&abs_file_link), file_url(&c1)).await.unwrap(), payload.len() as u64);
  assert_eq!(std::fs::read(&c1).unwrap(), payload);

  let c2 = abs_dst_dir_link.join("via_both_abs_dirs.txt");
  assert_eq!(fs.copy(file_url(&abs_src_dir_link.join("data.txt")), file_url(&c2)).await.unwrap(), payload.len() as u64);
  assert_eq!(std::fs::read(real_dst.join("via_both_abs_dirs.txt")).unwrap(), payload);

  // Overwriting an existing file through an in-root absolute file symlink
  let target_overwrite = base.write("inside/real_dst/overwrite_target.txt", b"old");
  let abs_overwrite_link = base.symlink(std::fs::canonicalize(&target_overwrite).unwrap(), "inside/abs_overwrite.txt");
  assert_eq!(fs.copy(file_url(&src_file), file_url(&abs_overwrite_link)).await.unwrap(), payload.len() as u64);
  assert_eq!(std::fs::read(&target_overwrite).unwrap(), payload);

  // 2. Mixed confined <-> ambient copy through valid in-root absolute symlinks
  let base_fs = local_fs();
  let c2a = base_fs.with_intercept(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::WRITE).with_rule(dir_url(&inside).as_str(), FsPermissionSet::READ)).unwrap();
  let amb_copied = amb.join("from_abs_confined.txt");
  assert_eq!(c2a.copy(file_url(&abs_file_link), file_url(&amb_copied)).await.unwrap(), payload.len() as u64);
  assert_eq!(std::fs::read(&amb_copied).unwrap(), payload);
  assert_err(c2a.copy(file_url(&esc_file_link), file_url(&amb.join("nope.txt"))).await, FsErrorCode::InterceptDenied);

  let a2c = base_fs.with_intercept(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::READ).with_rule(dir_url(&inside).as_str(), FsPermissionSet::WRITE)).unwrap();
  let dst_via_abs = abs_dst_dir_link.join("from_ambient_via_abs.txt");
  assert_eq!(a2c.copy(file_url(&amb_copied), file_url(&dst_via_abs)).await.unwrap(), payload.len() as u64);
  assert_eq!(std::fs::read(real_dst.join("from_ambient_via_abs.txt")).unwrap(), payload);
  assert_err(a2c.copy(file_url(&amb_copied), file_url(&esc_file_link)).await, FsErrorCode::InterceptDenied);
  assert_err(a2c.copy(file_url(&amb_copied), file_url(&esc_dir_link.join("nope.txt"))).await, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(&out_secret).unwrap(), b"OUTSIDE_SECRET");

  // 3. Same-file copy detection through in-root absolute symlinks and single-file root without truncating
  assert_eq!(fs.copy(file_url(&src_file), file_url(&abs_file_link)).await.unwrap(), payload.len() as u64);
  assert_eq!(fs.copy(file_url(&abs_file_link), file_url(&src_file)).await.unwrap(), payload.len() as u64);
  assert_eq!(fs.copy(file_url(&abs_src_dir_link.join("data.txt")), file_url(&abs_file_link)).await.unwrap(), payload.len() as u64);
  assert_eq!(std::fs::read(&src_file).unwrap(), payload);

  let single_fs = base_fs.with_intercept(FsIntercept::allow(file_url(&src_file).as_str(), FsPermissionSet::ALL)).unwrap();
  assert_eq!(single_fs.copy(file_url(&src_file), file_url(&src_file)).await.unwrap(), payload.len() as u64);
  assert_eq!(std::fs::read(&src_file).unwrap(), payload);

  // 4. Escaping symlinks in confined copy are rejected with InterceptDenied
  assert_err(fs.copy(file_url(&esc_file_link), file_url(&real_dst.join("stolen.txt"))).await, FsErrorCode::InterceptDenied);
  assert_err(fs.copy(file_url(&src_file), file_url(&esc_file_link)).await, FsErrorCode::InterceptDenied);
  assert_err(fs.copy(file_url(&src_file), file_url(&esc_dir_link.join("pwned.txt"))).await, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(&out_secret).unwrap(), b"OUTSIDE_SECRET");
  assert!(!outside.join("pwned.txt").exists());

  // 5. Confined rename through valid in-root absolute parent symlinks
  let mv_file = base.write("inside/real_src/move_me.txt", b"renamed-payload");
  fs.rename(file_url(&abs_src_dir_link.join("move_me.txt")), file_url(&abs_dst_dir_link.join("moved_me.txt"))).await.unwrap();
  assert!(!mv_file.exists());
  assert_eq!(std::fs::read(real_dst.join("moved_me.txt")).unwrap(), b"renamed-payload");

  // 6. Confined rename of a leaf symlink inside a symlinked parent preserves the leaf symlink itself
  let leaf_target = base.write("inside/real_src/leaf_target.txt", b"keep-target");
  let leaf_link = base.symlink("leaf_target.txt", "inside/real_src/leaf_link");
  let moved_link = real_dst.join("moved_leaf_link");
  fs.rename(file_url(&abs_src_dir_link.join("leaf_link")), file_url(&abs_dst_dir_link.join("moved_leaf_link"))).await.unwrap();
  assert!(std::fs::symlink_metadata(&leaf_link).is_err());
  assert!(leaf_target.exists(), "renaming a leaf symlink must not move its target");
  assert!(std::fs::symlink_metadata(&moved_link).unwrap().file_type().is_symlink());
  assert_eq!(std::fs::read_link(&moved_link).unwrap(), Path::new("leaf_target.txt"));

  // 7. Confined trailing-slash directory rename (`require_dir = true`) through in-root absolute symlinks
  let child_dir = base.mkdir("inside/real_src/child_dir");
  base.write("inside/real_src/child_dir/item.txt", b"inside-dir");
  fs.rename(dir_url(&abs_src_dir_link.join("child_dir")), dir_url(&abs_dst_dir_link.join("renamed_child_dir"))).await.unwrap();
  assert!(!child_dir.exists());
  assert_eq!(std::fs::read(real_dst.join("renamed_child_dir/item.txt")).unwrap(), b"inside-dir");

  // Trailing-slash rename on an in-root absolute dir symlink renames the symlink itself without mutating the target dir
  let dir_sym_src = base.symlink(&canon_dst_dir, "inside/dir_sym_src");
  let dir_sym_dst = inside.join("dir_sym_dst");
  fs.rename(dir_url(&dir_sym_src), dir_url(&dir_sym_dst)).await.unwrap();
  assert!(std::fs::symlink_metadata(&dir_sym_src).is_err());
  assert!(std::fs::symlink_metadata(&dir_sym_dst).unwrap().file_type().is_symlink());
  assert!(real_dst.is_dir());

  // Trailing-slash rename on a non-directory through an in-root absolute symlink returns NotADirectory
  assert_err(fs.rename(dir_url(&abs_file_link), dir_url(&inside.join("not_a_dir"))).await, FsErrorCode::NotADirectory);

  // 8. Escaping symlinks in confined rename (including trailing-slash) are rejected with InterceptDenied
  assert_err(fs.rename(file_url(&esc_dir_link.join("secret.txt")), file_url(&real_dst.join("stolen.txt"))).await, FsErrorCode::InterceptDenied);
  assert_err(fs.rename(file_url(&src_file), file_url(&esc_dir_link.join("pwned.txt"))).await, FsErrorCode::InterceptDenied);
  assert_err(fs.rename(dir_url(&esc_dir_link), dir_url(&inside.join("esc_renamed"))).await, FsErrorCode::InterceptDenied);
  assert!(std::fs::symlink_metadata(&esc_dir_link).is_ok());
  assert_eq!(std::fs::read(&out_secret).unwrap(), b"OUTSIDE_SECRET");
}

#[tokio::test]
async fn local_standalone_file_rule_all_ops_atomic_sibling_isolation_and_symlink_denial() {
  let base = TempDir::new("standalone-file-rule");
  let outside = TempDir::new("standalone-outside");
  let cfg_path = base.write("config.toml", b"v1");
  let sib_path = base.write("sibling.txt", b"SIBLING_SECRET");
  let out_secret = outside.write("secret.txt", b"OUTSIDE_SECRET");
  let (cfg_u, sib_u) = (file_url(&cfg_path), file_url(&sib_path));
  let fs = local_fs().with_intercept(FsIntercept::allow(cfg_u.as_str(), FsPermissionSet::ALL)).unwrap();

  assert_eq!(fs.read_bytes(&cfg_u, None).await.unwrap(), b"v1");
  assert_eq!(fs.stat(&cfg_u, StatOptions { follow: true }).await.unwrap().size, 2);
  assert_eq!(fs.resolve_and_stat(&cfg_u, StatOptions { follow: true }).await.unwrap().url, cfg_u);
  assert_eq!(fs.realpath(&cfg_u).await.unwrap(), cfg_u);
  fs.write_file(&cfg_u, b"v2-direct".to_vec(), WriteOptions::default()).await.unwrap();
  fs.set_permissions(&cfg_u, 0o640).await.unwrap();
  assert_eq!(mode(&cfg_path), 0o640);

  let v2 = fs.stat(&cfg_u, StatOptions::default()).await.unwrap().version.unwrap();
  assert_err(fs.write_file(&cfg_u, b"stale".to_vec(), WriteOptions { if_match: Some("wrong".into()), ..Default::default() }).await, FsErrorCode::VersionMismatch);
  fs.write_file(&cfg_u, b"v3-cond".to_vec(), WriteOptions { if_match: Some(v2), ..Default::default() }).await.unwrap();
  assert_err(fs.write_file(&cfg_u, b"dup".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await, FsErrorCode::AlreadyExists);
  assert_err(fs.write_file(&cfg_u, b"atomic".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
  assert_eq!(fs.read_bytes(&cfg_u, None).await.unwrap(), b"v3-cond");

  // Watch receives allowed file events and ignores sibling
  let w = fs.watch(&cfg_u, WatchOptions { debounce_ms: Some(20), ..Default::default() }).unwrap();
  wait_for_ready(&w).await;
  let (mut rx, _u) = watch_events(&w);
  std::fs::write(&sib_path, b"SIBLING_UPDATED").unwrap();
  fs.write_file(&cfg_u, b"v4-watched".to_vec(), WriteOptions::default()).await.unwrap();
  let ev = wait_for_event_suffix(&mut rx, "/config.toml", Duration::from_secs(3)).await;
  assert!(ev.url.as_str().ends_with("/config.toml"));
  while let Ok(extra) = rx.try_recv() {
    assert!(!extra.url.as_str().ends_with("/sibling.txt"));
  }
  w.dispose();

  // Sibling denied across all ops
  assert_err(fs.read_bytes(&sib_u, None).await, FsErrorCode::InterceptDenied);
  assert_err(fs.write_file(&sib_u, b"pwn".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
  assert_err(fs.stat(&sib_u, StatOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_err(fs.realpath(&sib_u).await, FsErrorCode::InterceptDenied);
  assert_err(fs.remove(&sib_u, RemoveOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_eq!(fs.watch(&sib_u, WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(&sib_path).unwrap(), b"SIBLING_UPDATED");

  // Remove + recreate exclusively
  fs.remove(&cfg_u, RemoveOptions::default()).await.unwrap();
  assert_err(fs.write_file(&cfg_u, b"no".to_vec(), WriteOptions { if_match: Some("v".into()), ..Default::default() }).await, FsErrorCode::VersionMismatch);
  fs.write_file(&cfg_u, b"v5-recreated".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_bytes(&cfg_u, None).await.unwrap(), b"v5-recreated");

  // Replacing file root with symlink (to sibling or outside) fails closed across all ops
  for target in [&sib_path, &out_secret] {
    let before = std::fs::read(target).unwrap();
    let _ = std::fs::remove_file(&cfg_path);
    symlink(target, &cfg_path).unwrap();
    assert_err(fs.read_bytes(&cfg_u, None).await, FsErrorCode::InterceptDenied);
    assert_err(fs.write_file(&cfg_u, b"pwn".to_vec(), WriteOptions::default()).await, FsErrorCode::InterceptDenied);
    assert_err(fs.write_file(&cfg_u, b"pwn".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
    assert_err(fs.stat(&cfg_u, StatOptions { follow: false }).await, FsErrorCode::InterceptDenied);
    assert_err(fs.stat(&cfg_u, StatOptions { follow: true }).await, FsErrorCode::InterceptDenied);
    assert_err(fs.resolve_and_stat(&cfg_u, StatOptions { follow: true }).await, FsErrorCode::InterceptDenied);
    assert_err(fs.realpath(&cfg_u).await, FsErrorCode::InterceptDenied);
    assert_err(fs.set_permissions(&cfg_u, 0o600).await, FsErrorCode::InterceptDenied);
    assert_err(fs.remove(&cfg_u, RemoveOptions::default()).await, FsErrorCode::InterceptDenied);
    assert_eq!(fs.watch(&cfg_u, WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_eq!(std::fs::read(target).unwrap(), before);
  }
}

#[tokio::test]
async fn explicit_op_context_direct_and_spawned_fs_ops() {
  struct StagedLocalFs(LocalFs);
  impl FsProvider for StagedLocalFs {
    fn capabilities(&self) -> Capabilities {
      Capabilities { atomic: false, ..self.0.capabilities() }
    }
    fn supported_ops(&self) -> SupportedOps {
      self.0.supported_ops()
    }
    fn read(&self, u: Url, o: ReadOptions, c: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<cordis_fs::ReadResult>> {
      self.0.read(u, o, c)
    }
    fn write(&self, u: Url, b: ByteStream, o: TransferOptions, c: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<WriteResult>> {
      self.0.write(u, b, o, c)
    }
    fn rename(&self, s: Url, d: Url, c: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<()>> {
      self.0.rename(s, d, c)
    }
    fn remove(&self, u: Url, r: bool, c: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<()>> {
      self.0.remove(u, r, c)
    }
    fn stat(&self, u: Url, f: bool, c: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<Stats>> {
      self.0.stat(u, f, c)
    }
    fn realpath(&self, u: Url, c: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<RealpathResult>> {
      self.0.realpath(u, c)
    }
    fn copy(&self, s: Url, d: Url, c: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<u64>> {
      self.0.copy(s, d, c)
    }
    fn resolve_and_stat(&self, u: Url, f: bool, c: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<ResolveAndStatResult>> {
      self.0.resolve_and_stat(u, f, c)
    }
    fn resolve_and_stat_batch(&self, u: &[Url], o: StatOptions, c: &OpContext) -> BoxFuture<'_, Vec<cordis_fs::FsResult<ResolveAndStatResult>>> {
      self.0.resolve_and_stat_batch(u, o, c)
    }
    fn resolve_policy_url(&self, u: Url, c: &OpContext) -> BoxFuture<'_, Option<cordis_fs::FsResult<Url>>> {
      self.0.resolve_policy_url(u, c)
    }
  }

  let tmp = TempDir::new("explicit-op-ctx");
  let (in_a, in_b, out) = (tmp.mkdir("inside_a"), tmp.mkdir("inside_b"), tmp.mkdir("outside"));
  let secret = tmp.write("outside/secret.txt", b"OUTSIDE_SECRET");
  let ok_a = tmp.write("inside_a/ok.txt", b"hello-a");
  let big_payload = vec![b'A'; 300 * 1024];
  let big_file = tmp.write("inside_a/big.bin", &big_payload);
  let esc_a = tmp.symlink(&secret, "inside_a/esc.txt");
  let esc_a_dir = tmp.symlink(&out, "inside_a/esc_dir");
  let esc_b = tmp.symlink(&secret, "inside_b/esc_dst.txt");
  let esc_b_dir = tmp.symlink(&out, "inside_b/esc_dir");

  // OpContext constructors & accessors
  let unconf = OpContext::unconfined();
  assert!(!unconf.is_confined() && unconf.primary_root().is_none() && unconf.secondary_root().is_none());
  let single = OpContext::confined(&in_a);
  assert!(single.is_confined() && single.primary_root() == Some(in_a.as_path()) && single.secondary_root().is_none());
  let pair = OpContext::confined_pair(in_a.clone(), in_b.clone());
  assert!(pair.is_confined() && pair.primary_root() == Some(in_a.as_path()) && pair.secondary_root() == Some(in_b.as_path()));

  // 1. Direct LocalFs across tokio::spawn
  let local = Arc::new(LocalFs::new());
  let (ok_a_u, esc_a_u, esc_b_u, esc_b_dir_u, copy_b_u, ren_b_u) =
    (file_url(&ok_a), file_url(&esc_a), file_url(&esc_b), file_url(&esc_b_dir.join("pwn.txt")), file_url(&in_b.join("copied.txt")), file_url(&in_b.join("renamed.txt")));
  tokio::spawn(async move {
    assert_eq!(local.read(esc_a_u.clone(), ReadOptions::default(), &single).await.err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_err(local.write(esc_a_u.clone(), bytes_stream(b"pwn".to_vec()), TransferOptions::default(), &single).await, FsErrorCode::InterceptDenied);
    assert_err(local.stat(esc_a_u.clone(), true, &single).await, FsErrorCode::InterceptDenied);
    assert_err(local.realpath(esc_a_u.clone(), &single).await, FsErrorCode::InterceptDenied);
    assert_err(local.resolve_and_stat(esc_a_u.clone(), true, &single).await, FsErrorCode::InterceptDenied);
    let b = local.resolve_and_stat_batch(&[ok_a_u.clone(), esc_a_u.clone()], StatOptions { follow: true }, &single).await;
    assert!(b[0].is_ok() && b[1].as_ref().unwrap_err().code == FsErrorCode::InterceptDenied);
    assert_err(local.copy(ok_a_u.clone(), esc_b_u, &pair).await, FsErrorCode::InterceptDenied);
    assert_err(local.copy(esc_a_u, copy_b_u.clone(), &pair).await, FsErrorCode::InterceptDenied);
    assert_eq!(local.copy(ok_a_u.clone(), copy_b_u, &pair).await.unwrap(), 7);
    assert_err(local.rename(ok_a_u.clone(), esc_b_dir_u, &pair).await, FsErrorCode::InterceptDenied);
    local.rename(ok_a_u, ren_b_u, &pair).await.unwrap();
  })
  .await
  .unwrap();
  assert_eq!((std::fs::read(in_b.join("copied.txt")).unwrap(), std::fs::read(in_b.join("renamed.txt")).unwrap()), (b"hello-a".to_vec(), b"hello-a".to_vec()));

  // 2. Staged Fs (streamed read, staged write, copy, rename, batch) across tokio::spawn + remote host policy
  let root_fs = Fs::new();
  let _g = root_fs.mount("file:", Arc::new(StagedLocalFs(LocalFs::new()))).unwrap();
  let fs = root_fs.with_intercept(FsIntercept::allow(dir_url(&in_a).as_str(), FsPermissionSet::ALL)).unwrap();

  let (fs1, big_u, esc_u, big_exp) = (fs.clone(), file_url(&big_file), file_url(&esc_a), big_payload);
  let (staged_u, copy_u, ren_u, esc_dir_u) = (file_url(&in_a.join("staged.txt")), file_url(&in_a.join("copied.txt")), file_url(&in_a.join("renamed.txt")), file_url(&esc_a_dir.join("pwn.txt")));
  tokio::spawn(async move {
    let combined: Vec<u8> = fs1.file(big_u).unwrap().stream(None).unwrap().try_collect::<Vec<_>>().await.unwrap().into_iter().flatten().collect();
    assert_eq!(combined, big_exp);
    assert_err(fs1.file(&esc_u).unwrap().stream(None).unwrap().try_collect::<Vec<_>>().await, FsErrorCode::InterceptDenied);

    fs1.write_file(&staged_u, b"staged-ok".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
    assert_err(fs1.write_file(&esc_u, b"pwn".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);

    assert_eq!(fs1.copy(&staged_u, &copy_u).await.unwrap(), 9);
    assert_err(fs1.copy(&esc_u, &copy_u).await, FsErrorCode::InterceptDenied);
    assert_err(fs1.copy(&staged_u, &esc_u).await, FsErrorCode::InterceptDenied);
    fs1.rename(&copy_u, &ren_u).await.unwrap();
    assert_err(fs1.rename(&ren_u, &esc_dir_u).await, FsErrorCode::InterceptDenied);
    let b = fs1.resolve_and_stat_batch(&[ren_u, esc_u], StatOptions { follow: true }).await.unwrap();
    assert!(b[0].is_ok() && b[1].as_ref().unwrap_err().code == FsErrorCode::InterceptDenied);
  })
  .await
  .unwrap();

  let remote_fs = root_fs.with_intercept(FsIntercept::allow("file://remote-host/share/", FsPermissionSet::READ)).unwrap();
  assert_err(remote_fs.stat("file://remote-host/share/data.txt", StatOptions::default()).await, FsErrorCode::InterceptDenied);
  assert!(std::fs::read(&secret).unwrap() == b"OUTSIDE_SECRET" && !out.join("pwn.txt").exists() && std::fs::read(in_a.join("renamed.txt")).unwrap() == b"staged-ok");
}

#[tokio::test]
async fn policy_error_redaction_symlink_copy_rename_write_and_watch() {
  use std::sync::atomic::AtomicUsize;

  struct RedactTestProvider {
    ops: SupportedOps,
    caps: Capabilities,
    secret_url: Url,
    fail_mode: Arc<std::sync::Mutex<&'static str>>,
    write_stage_calls: AtomicUsize,
  }

  impl FsProvider for RedactTestProvider {
    fn capabilities(&self) -> Capabilities {
      self.caps
    }
    fn supported_ops(&self) -> SupportedOps {
      self.ops
    }
    fn stat(&self, url: Url, _follow: bool, _ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<Stats>> {
      let mode = *self.fail_mode.lock().unwrap();
      let secret = self.secret_url.clone();
      Box::pin(async move {
        if mode == "check_ver_leak" {
          return Err(FsError::new(FsErrorCode::PermissionDenied, Some(secret), "secret stat err"));
        }
        if mode == "staged_commit_leak" && url.path().ends_with("/target.txt") {
          return Ok(Stats { entry_type: EntryType::File, size: 4, mtime_ms: 1, mode: Some(0o644), ino: None, dev: None, version: Some("v1".into()) });
        }
        Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found"))
      })
    }
    fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<RealpathResult>> {
      let secret = self.secret_url.clone();
      Box::pin(async move {
        if url.path().ends_with("/escape") {
          return Ok(RealpathResult { url: secret });
        }
        Ok(RealpathResult { url })
      })
    }
    fn copy(&self, _from: Url, to: Url, _ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<u64>> {
      let mode = *self.fail_mode.lock().unwrap();
      let secret = self.secret_url.clone();
      Box::pin(async move {
        match mode {
          "copy_dst_exists" => Err(FsError::new(FsErrorCode::AlreadyExists, Some(to), "dest already exists")),
          "copy_leak" => Err(FsError::new(FsErrorCode::PermissionDenied, Some(secret), "secret copy err")),
          _ => Ok(0),
        }
      })
    }
    fn rename(&self, _from: Url, _to: Url, _ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<()>> {
      let mode = *self.fail_mode.lock().unwrap();
      let secret = self.secret_url.clone();
      Box::pin(async move {
        match mode {
          "rename_leak" | "staged_commit_leak" => Err(FsError::new(FsErrorCode::PermissionDenied, Some(secret), "secret rename err")),
          "rename_denied" => Err(FsError::intercept_denied(Some(secret), "raw denied")),
          "rename_not_found" => Err(FsError::new(FsErrorCode::NotFound, Some(u("red:///dst/missing.txt")), "missing")),
          _ => Ok(()),
        }
      })
    }
    fn write(&self, url: Url, _data: ByteStream, _opts: TransferOptions, _ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<WriteResult>> {
      let mode = *self.fail_mode.lock().unwrap();
      let secret = self.secret_url.clone();
      let call = self.write_stage_calls.fetch_add(1, Ordering::SeqCst);
      Box::pin(async move {
        match mode {
          "write_leak" => Err(FsError::new(FsErrorCode::PermissionDenied, Some(secret), "secret write err")),
          "staged_write_leak" => Err(FsError::new(FsErrorCode::PermissionDenied, Some(secret), "secret stage err")),
          "staged_commit_leak" if call < 10 => Ok(WriteResult::default()),
          _ => Ok(WriteResult { version: Some(url.to_string()) }),
        }
      })
    }
    fn remove(&self, _url: Url, _recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<()>> {
      Box::pin(async { Ok(()) })
    }
    fn resolve_watch_url_with_policy(&self, url: &Url, _policy: Option<&cordis_fs::FsPolicy>) -> Option<cordis_fs::FsResult<Url>> {
      if url.path().ends_with("/escape") {
        return Some(Ok(self.secret_url.clone()));
      }
      Some(Ok(url.clone()))
    }
    fn watch(&self, _watcher: Arc<cordis_fs::Watcher>) -> cordis_fs::FsResult<cordis_fs::WatchDisposer> {
      Err(FsError::new(FsErrorCode::PermissionDenied, Some(self.secret_url.clone()), "secret watch err"))
    }
  }

  let fail_mode = Arc::new(std::sync::Mutex::new(""));
  let secret_url = u("red:///secret/hidden_canonical_target.txt");
  let prov = Arc::new(RedactTestProvider {
    ops: SupportedOps { stat: true, realpath: true, copy: true, rename: true, write: true, remove: true, watch: true, ..Default::default() },
    caps: Capabilities { exclusive: true, atomic: false, local_confinement: false, conditional: cordis_fs::ConditionalCapabilities { stat: true, ..Default::default() }, ..Default::default() },
    secret_url: secret_url.clone(),
    fail_mode: Arc::clone(&fail_mode),
    write_stage_calls: AtomicUsize::new(0),
  });

  let base = Fs::new();
  let _g = base.mount("red:", prov).unwrap();
  let scoped =
    base.with_intercept(FsIntercept::allow("red:///src/", FsPermissionSet::READ).with_rule("red:///dst/", FsPermissionSet::WRITE).with_rule("red:///watch/", FsPermissionSet::WATCH)).unwrap();

  // 1. resolve_policy_url_with must never leak resolved canonical URL in InterceptDenied message
  let esc_read = u("red:///src/escape");
  let err = assert_err(scoped.stat(&esc_read, StatOptions { follow: true }).await, FsErrorCode::InterceptDenied);
  assert_uniform_denied(&err, &esc_read, &["secret", "hidden_canonical_target"], "resolve_policy_url_with");

  // 2. Fs::copy preserves valid write-only destination errors while redacting unpermitted error URLs
  let (src_file, dst_file) = (u("red:///src/a.txt"), u("red:///dst/b.txt"));
  *fail_mode.lock().unwrap() = "copy_dst_exists";
  let err = assert_err(scoped.copy(&src_file, &dst_file).await, FsErrorCode::AlreadyExists);
  assert_eq!(err.url(), Some(&dst_file), "write-only destination error must be preserved");

  *fail_mode.lock().unwrap() = "copy_leak";
  let err = assert_err(scoped.copy(&src_file, &dst_file).await, FsErrorCode::InterceptDenied);
  assert_uniform_denied(&err, &src_file, &["secret", "hidden_canonical_target"], "copy_leak");

  // 3. Same-mount Fs::rename redacts unpermitted error URLs and InterceptDenied while preserving permitted errors
  let (ren_src, ren_dst) = (u("red:///dst/from.txt"), u("red:///dst/to.txt"));
  *fail_mode.lock().unwrap() = "rename_leak";
  let err = assert_err(scoped.rename(&ren_src, &ren_dst).await, FsErrorCode::InterceptDenied);
  assert_uniform_denied(&err, &ren_src, &["secret", "hidden_canonical_target"], "rename_leak");

  *fail_mode.lock().unwrap() = "rename_denied";
  let err = assert_err(scoped.rename(&ren_src, &ren_dst).await, FsErrorCode::InterceptDenied);
  assert_uniform_denied(&err, &ren_src, &["secret", "hidden_canonical_target"], "rename_denied");

  *fail_mode.lock().unwrap() = "rename_not_found";
  let err = assert_err(scoped.rename(&ren_src, &ren_dst).await, FsErrorCode::NotFound);
  assert_eq!(err.url(), Some(&u("red:///dst/missing.txt")));

  // 4. Non-confined Fs::write_source redacts direct write, check_ver, exclusive write, staging write, and commit rename errors
  let w_target = u("red:///dst/target.txt");
  *fail_mode.lock().unwrap() = "write_leak";
  let err = assert_err(scoped.write_file(&w_target, b"abc".to_vec(), WriteOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_uniform_denied(&err, &w_target, &["secret", "hidden_canonical_target"], "write_direct_leak");

  let err = assert_err(scoped.write_file(&w_target, b"abc".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
  assert_uniform_denied(&err, &w_target, &["secret", "hidden_canonical_target"], "write_exclusive_leak");

  *fail_mode.lock().unwrap() = "check_ver_leak";
  let err = assert_err(scoped.write_file(&w_target, b"abc".to_vec(), WriteOptions { if_match: Some("v1".into()), ..Default::default() }).await, FsErrorCode::InterceptDenied);
  assert_uniform_denied(&err, &w_target, &["secret", "hidden_canonical_target"], "write_check_ver_leak");

  *fail_mode.lock().unwrap() = "staged_write_leak";
  let err = assert_err(scoped.write_file(&w_target, b"abc".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
  assert_uniform_denied(&err, &w_target, &["secret", "hidden_canonical_target"], "write_staged_leak");

  *fail_mode.lock().unwrap() = "staged_commit_leak";
  let err = assert_err(scoped.write_file(&w_target, b"abc".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
  assert_uniform_denied(&err, &w_target, &["secret", "hidden_canonical_target"], "write_commit_leak");

  // 5. Fs::start_watcher redacts resolve_watch_url denial and provider.watch errors
  let w_escape = u("red:///watch/escape");
  let err = scoped.watch(&w_escape, WatchOptions::default()).err().expect("expected InterceptDenied");
  assert_uniform_denied(&err, &w_escape, &["secret", "hidden_canonical_target"], "watch_resolve_denied");

  let w_ok = u("red:///watch/dir");
  let err = scoped.watch(&w_ok, WatchOptions::default()).err().expect("expected InterceptDenied");
  assert_uniform_denied(&err, &w_ok, &["secret", "hidden_canonical_target"], "watch_provider_leak");
}

#[tokio::test]
async fn confined_mkdir_and_remove_through_in_policy_absolute_symlinks() {
  let (_base, inside, outside, fs, _g) = make_confined_pair("confined-mkdir-remove-abs-sym");
  let real_sub = inside.join("real_sub");
  std::fs::create_dir_all(&real_sub).unwrap();
  std::fs::write(outside.join("keep_outside.txt"), b"OUTSIDE_UNTOUCHED").unwrap();

  let abs_link = inside.join("abs_link");
  let escape_link = inside.join("escape_link");
  symlink(&real_sub, &abs_link).unwrap();
  symlink(&outside, &escape_link).unwrap();

  // Confined mkdir (non-recursive and recursive) through in-policy absolute symlink parent
  fs.mkdir(file_url(&abs_link.join("single_dir")), MkdirOptions { recursive: false }).await.unwrap();
  assert!(real_sub.join("single_dir").is_dir());

  fs.mkdir(file_url(&abs_link.join("nested/a/b")), MkdirOptions { recursive: true }).await.unwrap();
  assert!(real_sub.join("nested/a/b").is_dir());

  // Out-of-policy absolute symlink parent must still be denied
  assert_err(fs.mkdir(file_url(&escape_link.join("pwn_single")), MkdirOptions { recursive: false }).await, FsErrorCode::InterceptDenied);
  assert_err(fs.mkdir(file_url(&escape_link.join("pwn_deep/x/y")), MkdirOptions { recursive: true }).await, FsErrorCode::InterceptDenied);
  assert!(!outside.join("pwn_single").exists() && !outside.join("pwn_deep").exists());

  // Confined remove: regular file, symlink leaf (unlinked without following), empty dir, trailing-slash dir, recursive dir
  std::fs::write(real_sub.join("victim.txt"), b"bye").unwrap();
  fs.remove(file_url(&abs_link.join("victim.txt")), RemoveOptions::default()).await.unwrap();
  assert!(!real_sub.join("victim.txt").exists());

  let keep_target = real_sub.join("keep_target.txt");
  std::fs::write(&keep_target, b"stay").unwrap();
  symlink(&keep_target, real_sub.join("leaf_sym")).unwrap();
  fs.remove(file_url(&abs_link.join("leaf_sym")), RemoveOptions::default()).await.unwrap();
  assert!(std::fs::symlink_metadata(real_sub.join("leaf_sym")).is_err());
  assert_eq!(std::fs::read(&keep_target).unwrap(), b"stay");

  std::fs::create_dir(real_sub.join("empty_dir")).unwrap();
  fs.remove(file_url(&abs_link.join("empty_dir")), RemoveOptions::default()).await.unwrap();
  assert!(!real_sub.join("empty_dir").exists());

  std::fs::create_dir(real_sub.join("trail_dir")).unwrap();
  fs.remove(dir_url(&abs_link.join("trail_dir")), RemoveOptions::default()).await.unwrap();
  assert!(!real_sub.join("trail_dir").exists());

  std::fs::create_dir_all(real_sub.join("rec_dir/child")).unwrap();
  std::fs::write(real_sub.join("rec_dir/child/f.txt"), b"nested").unwrap();
  fs.remove(file_url(&abs_link.join("rec_dir")), RemoveOptions { recursive: true, force: false }).await.unwrap();
  assert!(!real_sub.join("rec_dir").exists());

  // Out-of-policy remove through absolute symlink parent must still be denied
  assert_err(fs.remove(file_url(&escape_link.join("keep_outside.txt")), RemoveOptions::default()).await, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(outside.join("keep_outside.txt")).unwrap(), b"OUTSIDE_UNTOUCHED");
}

#[tokio::test]
async fn confined_remove_trailing_slash_symlinks() {
  let (_base, inside, outside, fs, _g) = make_confined_pair("confined-remove-trail-sym");
  let real_sub = inside.join("real_sub");
  std::fs::create_dir_all(&real_sub).unwrap();
  std::fs::write(real_sub.join("keep.txt"), b"keep-dir").unwrap();
  let real_file = inside.join("real.txt");
  std::fs::write(&real_file, b"keep-file").unwrap();
  std::fs::write(outside.join("outside.txt"), b"keep-outside").unwrap();

  // 1. Absolute in-root directory symlink with trailing slash unlinks only the symlink
  let abs_dir_link = inside.join("abs_dir_link");
  symlink(&real_sub, &abs_dir_link).unwrap();
  fs.remove(dir_url(&abs_dir_link), RemoveOptions::default()).await.unwrap();
  assert!(std::fs::symlink_metadata(&abs_dir_link).is_err());
  assert_eq!(std::fs::read(real_sub.join("keep.txt")).unwrap(), b"keep-dir");

  let abs_dir_link_rec = inside.join("abs_dir_link_rec");
  symlink(&real_sub, &abs_dir_link_rec).unwrap();
  fs.remove(dir_url(&abs_dir_link_rec), RemoveOptions { recursive: true, force: false }).await.unwrap();
  assert!(std::fs::symlink_metadata(&abs_dir_link_rec).is_err());
  assert_eq!(std::fs::read(real_sub.join("keep.txt")).unwrap(), b"keep-dir");

  // 2. Absolute symlink to the confinement root with trailing slash unlinks only the symlink
  let abs_root_link = inside.join("abs_root_link");
  symlink(&inside, &abs_root_link).unwrap();
  fs.remove(dir_url(&abs_root_link), RemoveOptions::default()).await.unwrap();
  assert!(std::fs::symlink_metadata(&abs_root_link).is_err());
  assert!(inside.is_dir() && real_sub.join("keep.txt").exists());

  // 3. Symlink to a regular file with trailing slash returns NotADirectory and leaves both intact
  let rel_file_link = inside.join("rel_file_link");
  let abs_file_link = inside.join("abs_file_link");
  symlink("real.txt", &rel_file_link).unwrap();
  symlink(&real_file, &abs_file_link).unwrap();
  for link in [&rel_file_link, &abs_file_link] {
    assert_err(fs.remove(dir_url(link), RemoveOptions::default()).await, FsErrorCode::NotADirectory);
    assert!(std::fs::symlink_metadata(link).is_ok());
  }
  assert_eq!(std::fs::read(&real_file).unwrap(), b"keep-file");

  // 4. Escaping symlink with trailing slash is denied and leaves symlink and outside target intact
  let rel_escape = inside.join("rel_escape");
  let abs_escape = inside.join("abs_escape");
  symlink("../outside", &rel_escape).unwrap();
  symlink(&outside, &abs_escape).unwrap();
  for link in [&rel_escape, &abs_escape] {
    assert_err(fs.remove(dir_url(link), RemoveOptions::default()).await, FsErrorCode::InterceptDenied);
    assert!(std::fs::symlink_metadata(link).is_ok());
  }
  assert_eq!(std::fs::read(outside.join("outside.txt")).unwrap(), b"keep-outside");
}

#[tokio::test]
async fn local_watcher_partial_policy_escape_redaction_and_fifo_rejection() {
  let base = TempDir::new("watch-sec-partial");
  let public = base.mkdir("inside/public");
  let private = base.mkdir("inside/private");
  let outside = base.mkdir("outside");
  base.write("inside/private/secret.txt", b"PRIVATE_SECRET");
  base.write("outside/secret.txt", b"OUTSIDE_SECRET");
  let link_private = base.symlink(&private, "inside/public/link_private");
  let link_outside = base.symlink(&outside, "inside/public/link_outside");

  let public_url = dir_url(&public);
  let private_url = dir_url(&private);
  let inside_url = dir_url(&base.join("inside"));
  let outside_url = dir_url(&outside);

  let intercept = FsIntercept::allow(public_url.as_str(), FsPermissionSet::ALL).with_rule(private_url.as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE);
  let fs = local_fs().with_intercept(intercept.clone()).unwrap();

  // 1. Parent without WATCH, private dir (READ|WRITE only), outside dir, and escaping symlinks rejected with uniform redaction
  for denied_u in [&inside_url, &private_url, &outside_url] {
    assert_eq!(fs.watch(denied_u, WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.watch_async(denied_u, WatchOptions::default()).await.err().unwrap().code, FsErrorCode::InterceptDenied);
  }
  let forbidden = ["private", "outside", "secret.txt"];
  for sym_u in [file_url(&link_private), file_url(&link_outside)] {
    assert_uniform_denied(&fs.watch(&sym_u, WatchOptions::default()).err().unwrap(), &sym_u, &forbidden, "watch_escape_symlink");
    assert_uniform_denied(&fs.watch_async(&sym_u, WatchOptions::default()).await.err().unwrap(), &sym_u, &forbidden, "watch_async_escape_symlink");
  }

  // 2. Confined watch on public/ delivers public events and drops private/outside mutations
  let w_pub = fs.watch_async(&public_url, WatchOptions { filter: None, debounce_ms: Some(15) }).await.unwrap();
  let (mut rx_pub, _up) = watch_events(&w_pub);
  base.write("inside/private/secret.txt", b"PRIVATE_UPDATED");
  base.write("outside/secret.txt", b"OUTSIDE_UPDATED");
  base.write("inside/public/ok.txt", b"PUBLIC_OK");
  let ev = wait_for_event_suffix(&mut rx_pub, "/inside/public/ok.txt", Duration::from_secs(3)).await;
  assert!(ev.url.as_str().ends_with("/inside/public/ok.txt"));
  assert_no_event_matching(&mut rx_pub, |e| e.url.as_str().contains("/private/") || e.url.as_str().contains("/outside/"), Duration::from_millis(150)).await;
  w_pub.dispose();

  // 3. Direct watch_path on inside/ with partial FsPolicy ignores private/ and unpermitted symlink targets
  let policy = Arc::new(FsPolicy::compile(intercept).unwrap());
  let w_par = Arc::new(Watcher::new(inside_url, WatchOptions { filter: None, debounce_ms: Some(15) }).with_policy(Some(policy)));
  let (mut rx_par, _upar) = watch_events(&w_par);
  let dispose = watch_path(Arc::clone(&w_par), base.join("inside")).unwrap();
  wait_for_ready(&w_par).await;

  base.write("inside/private/hidden.txt", b"hidden");
  base.write("outside/hidden_out.txt", b"hidden_out");
  base.write("inside/public/sentinel.txt", b"visible");
  wait_for_event_suffix(&mut rx_par, "/inside/public/sentinel.txt", Duration::from_secs(3)).await;
  assert_no_event_matching(&mut rx_par, |e| e.url.as_str().contains("/private/") || e.url.as_str().contains("/outside/") || e.url.as_str().contains("link_"), Duration::from_millis(150)).await;
  w_par.dispose();
  dispose();

  // 4. Confined watch on FIFO inside allowed root rejects immediately without blocking
  let fifo = public.join("pipe.fifo");
  assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
  let fifo_url = file_url(&fifo);
  let dl = Duration::from_secs(2);
  assert_eq!(tokio::time::timeout(dl, fs.watch_async(&fifo_url, WatchOptions::default())).await.unwrap().err().unwrap().code, FsErrorCode::NotSupported);
}

#[tokio::test]
async fn local_fs_root_cache_o1_lru_eviction_and_invalidation() {
  let tmp = TempDir::new("root-cache-lru");
  let (r1, r2, r3) = (tmp.mkdir("r1"), tmp.mkdir("r2"), tmp.mkdir("r3"));
  let (f1, f2, f3) = (tmp.write("r1/a.txt", b"1"), tmp.write("r2/b.txt", b"2"), tmp.write("r3/c.txt", b"3"));
  let (u1, u2, u3) = (file_url(&f1), file_url(&f2), file_url(&f3));
  let (c1, c2, c3) = (OpContext::confined(&r1), OpContext::confined(&r2), OpContext::confined(&r3));

  // Capacity 2: verify MRU promotion and single-entry LRU eviction (no full clear)
  let local = LocalFs::with_root_cache_capacity(2);
  assert_eq!(local.root_cache_len(), 0);
  assert_eq!(local.stat(u1.clone(), true, &c1).await.unwrap().size, 1);
  assert_eq!(local.root_cache_len(), 1);
  assert!(local.root_cache_contains(&r1));

  assert_eq!(local.stat(u2.clone(), true, &c2).await.unwrap().size, 1);
  assert_eq!(local.root_cache_len(), 2);
  assert!(local.root_cache_contains(&r1) && local.root_cache_contains(&r2));

  // Touch r1 -> promotes r1 to MRU; r2 becomes LRU
  assert_eq!(local.stat(u1.clone(), true, &c1).await.unwrap().size, 1);
  assert_eq!(local.root_cache_len(), 2);

  // Insert r3 -> evicts only r2 (LRU), retaining r1 (MRU) and r3
  assert_eq!(local.stat(u3.clone(), true, &c3).await.unwrap().size, 1);
  assert_eq!(local.root_cache_len(), 2);
  assert!(local.root_cache_contains(&r1) && !local.root_cache_contains(&r2) && local.root_cache_contains(&r3));

  // Re-open evicted r2 -> evicts r1 (now LRU), retaining r3 and r2
  assert_eq!(local.stat(u2.clone(), true, &c2).await.unwrap().size, 1);
  assert_eq!(local.root_cache_len(), 2);
  assert!(!local.root_cache_contains(&r1) && local.root_cache_contains(&r2) && local.root_cache_contains(&r3));

  // Deleting cached root r3 invalidates and purges it from the cache on next access
  std::fs::remove_dir_all(&r3).unwrap();
  assert_err(local.stat(u3, true, &c3).await, FsErrorCode::NotFound);
  assert!(!local.root_cache_contains(&r3));
  assert_eq!(local.root_cache_len(), 1);
  assert!(local.root_cache_contains(&r2));

  // Capacity 0 never caches; capacity 1 retains only the single most recently used root
  let zero = LocalFs::with_root_cache_capacity(0);
  assert_eq!(zero.stat(u1.clone(), true, &c1).await.unwrap().size, 1);
  assert_eq!(zero.root_cache_len(), 0);
  assert!(!zero.root_cache_contains(&r1));

  let one = LocalFs::with_root_cache_capacity(1);
  assert_eq!(one.stat(u1, true, &c1).await.unwrap().size, 1);
  assert!(one.root_cache_len() == 1 && one.root_cache_contains(&r1));
  assert_eq!(one.stat(u2, true, &c2).await.unwrap().size, 1);
  assert!(one.root_cache_len() == 1 && !one.root_cache_contains(&r1) && one.root_cache_contains(&r2));
}

#[tokio::test]
async fn confined_bounded_reads_reject_symlinks_dirs_and_fifos_sync_and_async() {
  use cordis_fs::{
    read_bounded_bytes, read_bounded_bytes_async, read_bounded_bytes_display, read_bounded_bytes_nofollow, read_bounded_string_async, read_bounded_string_display, read_bounded_string_nofollow,
  };
  use std::io::ErrorKind;

  let (dir, outside) = (TempDir::new("bounded-read-sec"), TempDir::new("bounded-read-out"));
  let reg = dir.write("hello.txt", b"hello bounded");
  let sub = dir.mkdir("subdir");
  let secret = outside.write("secret.txt", b"secret-content");
  let leaf_link = dir.symlink(&secret, "leaf_link.txt");
  let dangling = dir.symlink(outside.join("missing.txt"), "dangling.txt");
  let fifo = dir.join("pipe.fifo");
  assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());

  // 1. Regular file: valid, exact limit, over limit (with display path preserved)
  assert_eq!(read_bounded_bytes(&reg, 64).unwrap(), b"hello bounded");
  assert_eq!(read_bounded_bytes(&reg, 13).unwrap(), b"hello bounded");
  assert_eq!(read_bounded_bytes_async(&reg, 64).await.unwrap(), b"hello bounded");
  assert_eq!(read_bounded_string_async(&reg, 64).await.unwrap(), "hello bounded");
  let disp = Path::new("virtual/display.txt");
  let over_err = read_bounded_string_display(&reg, disp, 5).unwrap_err();
  assert_eq!(over_err.kind(), ErrorKind::InvalidData);
  assert!(over_err.to_string().contains("virtual/display.txt") && over_err.to_string().contains("exceeds maximum allowed size"));
  let over_async = read_bounded_bytes_async(&reg, 5).await.unwrap_err();
  assert_eq!(over_async.kind(), ErrorKind::InvalidData);

  // 2. Leaf symlinks (pointing to real file or dangling) rejected without following
  assert!(read_bounded_bytes(&leaf_link, 64).is_err());
  assert!(read_bounded_bytes_display(&leaf_link, disp, 64).is_err());
  assert!(read_bounded_bytes_async(&leaf_link, 64).await.is_err());
  assert!(read_bounded_string_async(&leaf_link, 64).await.is_err());
  assert!(read_bounded_bytes(&dangling, 64).is_err());
  assert!(read_bounded_bytes_async(&dangling, 64).await.is_err());

  // 3. Directories rejected as non-regular files
  for err in [read_bounded_bytes(&sub, 64).unwrap_err(), read_bounded_bytes_async(&sub, 64).await.unwrap_err()] {
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert!(err.to_string().contains("not a regular file"), "got: {err}");
  }

  // 4. FIFOs rejected immediately without hanging (sync and async)
  let dl = Duration::from_secs(2);
  let fifo_sync = fifo.clone();
  let sync_err = tokio::time::timeout(dl, tokio::task::spawn_blocking(move || read_bounded_bytes(&fifo_sync, 64))).await.expect("sync read_bounded_bytes hung on FIFO").unwrap().unwrap_err();
  assert_eq!(sync_err.kind(), ErrorKind::InvalidInput);
  assert!(sync_err.to_string().contains("not a regular file"), "got: {sync_err}");

  let async_err = tokio::time::timeout(dl, read_bounded_bytes_async(&fifo, 64)).await.expect("async read_bounded_bytes_async hung on FIFO").unwrap_err();
  assert_eq!(async_err.kind(), ErrorKind::InvalidInput);
  assert!(async_err.to_string().contains("not a regular file"), "got: {async_err}");

  let fifo_nofollow_bytes = fifo.clone();
  let nofollow_bytes_err =
    tokio::time::timeout(dl, tokio::task::spawn_blocking(move || read_bounded_bytes_nofollow(&fifo_nofollow_bytes, 64))).await.expect("read_bounded_bytes_nofollow hung on FIFO").unwrap().unwrap_err();
  assert_eq!(nofollow_bytes_err.kind(), ErrorKind::InvalidInput);
  assert!(nofollow_bytes_err.to_string().contains("not a regular file"), "got: {nofollow_bytes_err}");

  let fifo_nofollow_str = fifo.clone();
  let nofollow_str_err =
    tokio::time::timeout(dl, tokio::task::spawn_blocking(move || read_bounded_string_nofollow(&fifo_nofollow_str, 64))).await.expect("read_bounded_string_nofollow hung on FIFO").unwrap().unwrap_err();
  assert_eq!(nofollow_str_err.kind(), ErrorKind::InvalidInput);
  assert!(nofollow_str_err.to_string().contains("not a regular file"), "got: {nofollow_str_err}");
}

#[tokio::test]
async fn env_fs_reader_and_confine_reject_traversal_symlinks_oversized_and_invalid_utf8() {
  use cordis_fs::env::{DEFAULT_MAX_ENV_FILE_BYTES, EnvError, EnvLoadOptions, FileReader, FsFileReader, loader, read_bounded_regular_file};
  use cordis_fs::{
    ConfineError, canonicalize_confined, canonicalize_under_canon_root, has_traversal_or_abs, read_bounded_bytes_nofollow, read_bounded_string, read_bounded_string_async, read_bounded_string_nofollow,
  };
  use std::collections::BTreeMap;
  use std::io::ErrorKind;

  let (base, outside) = (TempDir::new("env-confine-base"), TempDir::new("env-confine-out"));
  let secret = outside.write("secret.env", b"SECRET=escaped\n");
  let inside_env = base.write(".env", b"APP_MODE=safe\n");
  let nested = base.mkdir("nested");
  let nested_file = base.write("nested/ok.env", b"NESTED=1\n");
  let bad_utf8 = base.write("bad_utf8.env", [0xff, 0xfe, 0x00]);
  let oversized = base.write("oversized.env", vec![b'A'; DEFAULT_MAX_ENV_FILE_BYTES + 1]);

  base.symlink(&secret, "escape_leaf.env");
  base.symlink(outside.path(), "escape_dir");
  base.symlink(&nested, "in_dir_link");
  base.symlink(outside.join("missing.env"), "dangling.env");

  // 1. confine::has_traversal_or_abs
  for bad in ["../a", "a/../b", "/abs/path", "/"] {
    assert!(has_traversal_or_abs(Path::new(bad)), "expected traversal/abs: {bad:?}");
  }
  for ok in [".env", "nested/ok.env", "./.env"] {
    assert!(!has_traversal_or_abs(Path::new(ok)), "expected relative: {ok:?}");
  }

  // 2. confine::canonicalize_confined & canonicalize_under_canon_root
  let canon_base = std::fs::canonicalize(base.path()).unwrap();
  assert!(matches!(canonicalize_confined(base.path(), base.path(), false), Err(ConfineError::Escapes)));
  assert!(canonicalize_confined(base.path(), base.path(), true).is_ok());
  assert!(matches!(canonicalize_confined(base.path(), &base.join("escape_leaf.env"), true), Err(ConfineError::Escapes)));
  assert!(matches!(canonicalize_confined(base.path(), &base.join("escape_dir/secret.env"), true), Err(ConfineError::Escapes)));
  assert!(matches!(canonicalize_under_canon_root(&canon_base, &secret, true), Err(ConfineError::Escapes)));
  assert!(matches!(canonicalize_confined(base.path(), &base.join("dangling.env"), true), Err(ConfineError::TargetIo(_))));
  assert!(matches!(canonicalize_confined(&base.join("missing_base"), &inside_env, true), Err(ConfineError::BaseIo(_))));
  assert_eq!(canonicalize_under_canon_root(&canon_base, &nested_file, false).unwrap(), std::fs::canonicalize(&nested_file).unwrap());

  // 3. confine nofollow & invalid UTF-8 bounded reads
  assert!(read_bounded_bytes_nofollow(&base.join("in_dir_link/ok.env"), 64).is_err());
  assert!(read_bounded_string_nofollow(&base.join("escape_leaf.env"), 64).is_err());
  assert_eq!(read_bounded_string_nofollow(&nested_file, 64).unwrap(), "NESTED=1\n");
  assert_eq!(read_bounded_string(&bad_utf8, 64).unwrap_err().kind(), ErrorKind::InvalidData);
  assert_eq!(read_bounded_string_async(&bad_utf8, 64).await.unwrap_err().kind(), ErrorKind::InvalidData);

  // 4. env::FsFileReader negative security checks
  let reader = FsFileReader::new(base.path());
  assert_eq!(reader.read_to_string(".env").unwrap(), "APP_MODE=safe\n");
  for bad in ["../secret.env", "nested/../../secret.env", "/etc/hosts", "bad\0path", "escape_leaf.env", "escape_dir/secret.env"] {
    assert!(matches!(reader.read_to_string(bad), Err(EnvError::PermissionDenied(_))), "expected PermissionDenied for {bad:?}");
  }
  assert!(matches!(reader.read_to_string("missing.env"), Err(EnvError::NotFound(_))));
  assert!(matches!(reader.read_to_string("dangling.env"), Err(EnvError::NotFound(_))));
  assert!(matches!(reader.read_to_string("oversized.env"), Err(EnvError::Io(ref m)) if m.contains("exceeds maximum allowed size")));
  assert!(matches!(reader.read_to_string("bad_utf8.env"), Err(EnvError::Io(_))));
  assert!(matches!(read_bounded_regular_file(&oversized, &oversized, 16), Err(EnvError::Io(ref m)) if m.contains("exceeds maximum allowed size")));

  // 5. env::loader explicit & default cascade with NUL / oversized / symlink escape
  let cfg_path = base.join("cordis.toml");
  let cfg_str = cfg_path.to_string_lossy();
  let empty_penv = BTreeMap::new();
  let ok_res = loader::load_cli_env_for_config_with_process_env(&cfg_str, &EnvLoadOptions::default(), &empty_penv).unwrap();
  assert_eq!(ok_res.loaded.env.get("APP_MODE"), Some("safe"));

  let nul_opts = EnvLoadOptions { env_files: vec!["bad\0.env".into()], ..Default::default() };
  assert!(matches!(loader::load_cli_env_for_config_with_process_env(&cfg_str, &nul_opts, &empty_penv), Err(EnvError::Config(_))));
  let big_opts = EnvLoadOptions { env_files: vec!["oversized.env".into()], ..Default::default() };
  assert!(matches!(loader::load_cli_env_for_config_with_process_env(&cfg_str, &big_opts, &empty_penv), Err(EnvError::Io(_))));
  let sym_opts = EnvLoadOptions { env_files: vec!["escape_leaf.env".into()], ..Default::default() };
  assert!(loader::load_cli_env_for_config_with_process_env(&cfg_str, &sym_opts, &empty_penv).is_err());
}

#[tokio::test]
async fn local_fs_resolve_and_stat_batch_parent_cache_eviction_symlinks_and_ordering() {
  let (_base, inside, outside, fs, _g) = make_confined_pair("batch-par-cache");
  let canon_inside = std::fs::canonicalize(&inside).unwrap();
  let outside_file = outside.join("secret.txt");
  std::fs::write(&outside_file, b"top-secret").unwrap();

  // Create 80 distinct nested directories (> 64-entry batch parent cache cap) with 2 files each
  for d in 0..80usize {
    let dir = inside.join(format!("g{}/d{d:03}", d % 4));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f0.txt"), format!("p0-{d}")).unwrap();
    std::fs::write(dir.join("f1.txt"), format!("p1-{d}")).unwrap();
  }
  // In-root symlinked parent dir, escaping symlinked parent dir, and escaping leaf symlink
  symlink(inside.join("g0/d000"), inside.join("sym_in_parent")).unwrap();
  symlink(&outside, inside.join("sym_out_parent")).unwrap();
  symlink(&outside_file, inside.join("g0/d000/escape_leaf.txt")).unwrap();

  // Interleave f0 across all 80 dirs, then f1 across all 80 dirs (forces LRU evictions + re-opens),
  // plus symlinked parents, escaping leaf, missing file in cached parent, and missing parent dir.
  let mut urls = Vec::new();
  for d in 0..80usize {
    urls.push(file_url(&inside.join(format!("g{}/d{d:03}/f0.txt", d % 4))));
  }
  urls.push(file_url(&inside.join("sym_in_parent/f0.txt"))); // idx 80
  urls.push(file_url(&inside.join("sym_out_parent/secret.txt"))); // idx 81
  urls.push(file_url(&inside.join("g0/d000/escape_leaf.txt"))); // idx 82
  urls.push(file_url(&inside.join("g0/d000/missing_in_cached.txt"))); // idx 83
  urls.push(file_url(&inside.join("no_such_dir/missing.txt"))); // idx 84
  for d in 0..80usize {
    urls.push(file_url(&inside.join(format!("g{}/d{d:03}/f1.txt", d % 4))));
  }

  // Pass 1: follow = true
  let res_follow = fs.resolve_and_stat_batch(&urls, StatOptions { follow: true }).await.unwrap();
  assert_eq!(res_follow.len(), urls.len());
  for d in 0..80usize {
    let r0 = res_follow[d].as_ref().unwrap();
    assert_eq!(r0.url, file_url(&canon_inside.join(format!("g{}/d{d:03}/f0.txt", d % 4))));
    assert_eq!(r0.stats.entry_type, EntryType::File);
    assert_eq!(r0.stats.size, format!("p0-{d}").len() as u64);

    let r1 = res_follow[85 + d].as_ref().unwrap();
    assert_eq!(r1.url, file_url(&canon_inside.join(format!("g{}/d{d:03}/f1.txt", d % 4))));
    assert_eq!(r1.stats.entry_type, EntryType::File);
    assert_eq!(r1.stats.size, format!("p1-{d}").len() as u64);
  }
  // In-root symlinked parent resolves to canonical g0/d000/f0.txt
  let sym_in = res_follow[80].as_ref().unwrap();
  assert_eq!(sym_in.url, file_url(&canon_inside.join("g0/d000/f0.txt")));
  assert_eq!(sym_in.stats.entry_type, EntryType::File);

  // Escaping parent & escaping leaf denied with redacted error (no outside path leak)
  for &idx in &[81usize, 82usize] {
    let err = res_follow[idx].as_ref().unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert!(!err.to_string().contains("outside") && !err.to_string().contains("top-secret"), "leaked: {err}");
  }
  assert_eq!(res_follow[83].as_ref().unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(res_follow[84].as_ref().unwrap_err().code, FsErrorCode::NotFound);

  // Pass 2: follow = false (escaping leaf symlink reports Symlink with canonical parent URL)
  let res_nofollow = fs.resolve_and_stat_batch(&urls, StatOptions { follow: false }).await.unwrap();
  assert_eq!(res_nofollow.len(), urls.len());
  assert_eq!(res_nofollow[81].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
  let leaf_sym = res_nofollow[82].as_ref().unwrap();
  assert_eq!(leaf_sym.url, file_url(&canon_inside.join("g0/d000/escape_leaf.txt")));
  assert_eq!(leaf_sym.stats.entry_type, EntryType::Symlink);
  assert_eq!(res_nofollow[83].as_ref().unwrap_err().code, FsErrorCode::NotFound);
}

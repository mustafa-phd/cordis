use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use cordis_fs::local::LocalFs;
use cordis_fs::{
  EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, OpContext, ReadOptions, RealpathResult, StatOptions, SupportedOps, TransferOptions, WriteOptions, bytes_stream,
};
use url::Url;

use crate::common::{ModeRestore, TempDir, dir_url, file_url, make_confined_fs};

#[tokio::test]
async fn local_policy_symlink_escape_deterministic_fails_closed() {
  let base = TempDir::new("det-escape");
  let inside = base.path().join("inside");
  let outside = base.path().join("outside");
  std::fs::create_dir_all(&inside).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let outside_secret = outside.join("secret.txt");
  let secret_bytes = b"TOP_SECRET_OUTSIDE";
  std::fs::write(&outside_secret, secret_bytes).unwrap();
  let orig_mtime = std::fs::metadata(&outside_secret).unwrap().modified().unwrap();

  // Intermediate directory symlink pointing outside the policy root.
  let escape_dir = inside.join("escape_dir");
  symlink(&outside, &escape_dir).unwrap();
  let through_dir_url = file_url(&escape_dir.join("secret.txt"));

  // Leaf file symlink pointing outside the policy root.
  let escape_leaf = inside.join("escape_leaf.txt");
  symlink(&outside_secret, &escape_leaf).unwrap();
  let leaf_url = file_url(&escape_leaf);

  let (fs, _guard) = make_confined_fs(&inside);

  for target_url in [&through_dir_url, &leaf_url] {
    // read
    let err = fs.read_bytes(target_url.clone(), None).await.expect_err("read through escape symlink must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    // write
    let err = fs.write_file(target_url.clone(), b"OVERWRITTEN".to_vec(), WriteOptions::default()).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  }

  // Outside file must be completely untouched.
  assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes);
  assert_eq!(std::fs::metadata(&outside_secret).unwrap().modified().unwrap(), orig_mtime);
}

#[tokio::test]
async fn local_policy_symlink_swap_race_fails_closed() {
  let base = TempDir::new("swap-race");
  let inside = base.path().join("inside");
  let outside = base.path().join("outside");
  std::fs::create_dir_all(&inside).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let outside_secret = outside.join("target.txt");
  let secret_bytes = b"DO_NOT_TOUCH_OUTSIDE_SECRET";
  std::fs::write(&outside_secret, secret_bytes).unwrap();
  let orig_mtime = std::fs::metadata(&outside_secret).unwrap().modified().unwrap();

  // Prepare real inside directory and real inside leaf file.
  let real_sub = inside.join("real_sub");
  std::fs::create_dir_all(&real_sub).unwrap();
  std::fs::write(real_sub.join("target.txt"), b"inside-payload").unwrap();

  let swapped_dir = inside.join("sub");
  let swapped_leaf = inside.join("leaf.txt");
  std::fs::write(&swapped_leaf, b"inside-leaf-data").unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let stop_swapper = Arc::clone(&stop);
  let inside_clone = inside.clone();
  let outside_clone = outside.clone();
  let outside_secret_clone = outside_secret.clone();

  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

  // Background thread rapidly swaps:
  // 1. `inside/sub` between symlink -> `inside/real_sub` and symlink -> `outside`
  // 2. `inside/leaf.txt` between real file and symlink -> `outside/target.txt`
  let swapper = std::thread::spawn(move || {
    let mut ready_tx = Some(ready_tx);
    let mut iter = 0u64;
    while !stop_swapper.load(Ordering::Relaxed) {
      let tmp_dir_link = inside_clone.join("sub_tmp");
      let _ = std::fs::remove_file(&tmp_dir_link);
      let dir_target = if iter.is_multiple_of(2) { inside_clone.join("real_sub") } else { outside_clone.clone() };
      if symlink(&dir_target, &tmp_dir_link).is_ok() {
        let _ = std::fs::rename(&tmp_dir_link, inside_clone.join("sub"));
      }

      let tmp_leaf = inside_clone.join("leaf_tmp");
      let _ = std::fs::remove_file(&tmp_leaf);
      if iter.is_multiple_of(2) {
        let _ = std::fs::write(&tmp_leaf, b"inside-leaf-data");
      } else {
        let _ = symlink(&outside_secret_clone, &tmp_leaf);
      }
      let _ = std::fs::rename(&tmp_leaf, inside_clone.join("leaf.txt"));

      if let Some(tx) = ready_tx.take() {
        let _ = tx.send(());
      }

      iter = iter.wrapping_add(1);
    }
  });

  // Wait until the swapper has completed at least one full swap cycle.
  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("timed out waiting for swapper thread startup").expect("swapper readiness channel closed");

  let (fs, _guard) = make_confined_fs(&inside);
  let dir_target_url = file_url(&swapped_dir.join("target.txt"));
  let leaf_url = file_url(&swapped_leaf);

  for _ in 0..80 {
    for url in [&dir_target_url, &leaf_url] {
      // read: must never return outside secret
      if let Ok(bytes) = fs.read_bytes(url.clone(), None).await {
        assert_ne!(bytes.as_slice(), secret_bytes, "read escaped FsPolicy confinement and read outside file");
      }

      // write
      let _ = fs.write_file(url.clone(), b"inside-payload".to_vec(), WriteOptions::default()).await;
    }
  }

  stop.store(true, Ordering::Relaxed);
  swapper.join().expect("swapper thread panicked");

  // Verify outside file was NEVER read or modified.
  assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes, "outside file contents were modified during symlink swap race");
  assert_eq!(std::fs::metadata(&outside_secret).unwrap().modified().unwrap(), orig_mtime, "outside file mtime was modified during symlink swap race");
}

#[tokio::test]
async fn local_policy_valid_in_root_symlinks_remain_supported() {
  let base = TempDir::new("in-root-symlinks");
  let inside = base.path().join("inside");
  let nested = inside.join("nested");
  std::fs::create_dir_all(&nested).unwrap();

  let real_file = nested.join("real.txt");
  std::fs::write(&real_file, b"hello-in-root").unwrap();

  // Valid symlink to directory inside root
  let dir_link = inside.join("dir_link");
  symlink(&nested, &dir_link).unwrap();

  // Valid symlink to file inside root
  let file_link = inside.join("file_link.txt");
  symlink(&real_file, &file_link).unwrap();

  let (fs, _guard) = make_confined_fs(&inside);

  // Read through directory symlink and leaf symlink
  let b1 = fs.read_bytes(file_url(&dir_link.join("real.txt")), None).await.expect("read via in-root dir symlink");
  assert_eq!(b1, b"hello-in-root");

  let b2 = fs.read_bytes(file_url(&file_link), None).await.expect("read via in-root leaf symlink");
  assert_eq!(b2, b"hello-in-root");

  // Write through in-root symlink
  fs.write_file(file_url(&file_link), b"updated-via-link".to_vec(), WriteOptions::default()).await.expect("write via in-root symlink");
  assert_eq!(std::fs::read(&real_file).unwrap(), b"updated-via-link");
}

#[tokio::test]
async fn local_fifo_all_ops_reject_immediately_without_blocking() {
  let base = TempDir::new("fifo-reject");
  let fifo_path = base.path().join("pipe.fifo");
  let status = Command::new("mkfifo").arg(&fifo_path).status().expect("invoke mkfifo");
  assert!(status.success(), "mkfifo failed");

  let fifo_url = file_url(&fifo_path);

  let local = LocalFs::new();
  let ctx = OpContext::unconfined();
  let deadline = Duration::from_secs(2);

  // 1. LocalFs::read on FIFO (no writer attached) must fail immediately.
  let err = tokio::time::timeout(deadline, local.read(fifo_url.clone(), ReadOptions::default(), &ctx)).await.expect("LocalFs::read on FIFO blocked").err().expect("LocalFs::read on FIFO must fail");
  assert_eq!(err.code, FsErrorCode::NotSupported);

  // 2. LocalFs::write on FIFO (no reader attached) must fail immediately.
  let err =
    tokio::time::timeout(deadline, local.write(fifo_url.clone(), bytes_stream(b"hello".to_vec()), TransferOptions::default(), &ctx)).await.expect("LocalFs::write on FIFO blocked").unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotSupported);

  // Also verify via confined Fs wrapper (openat2 path).
  let (fs, _guard) = make_confined_fs(base.path());

  let err = tokio::time::timeout(deadline, fs.read_bytes(fifo_url.clone(), None)).await.expect("Fs::read_bytes on FIFO blocked").expect_err("Fs::read_bytes on FIFO must fail");
  assert_eq!(err.code, FsErrorCode::NotSupported);

  let err = tokio::time::timeout(deadline, fs.write_file(fifo_url, b"hello".to_vec(), WriteOptions::default())).await.expect("Fs::write_file on FIFO blocked").unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotSupported);
}

#[tokio::test]
async fn local_policy_atomic_staged_write_with_overlapping_dir_and_file_rules() {
  let base = TempDir::new("overlapping-atomic");
  let root = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
  let target = root.join("target.txt");
  std::fs::write(&target, b"initial-content").unwrap();

  let root_url = dir_url(&root);
  let target_url = file_url(&target);

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).expect("mount LocalFs");
  // Overlapping directory rule and single-file rule: FsPolicy::confinement_root(&target_url)
  // resolves to the file itself, while sibling temp files resolve to the directory rule.
  let fs = base_fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL).with_rule(target_url.as_str(), FsPermissionSet::ALL)).expect("apply overlapping FsIntercept");

  // 1. Retryable atomic write (WriteSource::Bytes)
  fs.write_file(target_url.clone(), b"atomic-bytes-update".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.expect("retryable atomic write under overlapping dir and file rules");
  assert_eq!(std::fs::read(&target).unwrap(), b"atomic-bytes-update");

  // 2. Non-retryable stream atomic write (WriteSource::Stream -> reserve_file + transfer)
  fs.write_file(target_url.clone(), bytes_stream(b"atomic-stream-update".to_vec()), WriteOptions { atomic: true, ..Default::default() })
    .await
    .expect("non-retryable stream atomic write under overlapping dir and file rules");
  assert_eq!(std::fs::read(&target).unwrap(), b"atomic-stream-update");

  // Verify no leftover temporary files remain in the directory.
  let entries: Vec<_> = std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name()).collect();
  assert_eq!(entries.len(), 1);
}

#[tokio::test]
async fn local_policy_single_file_rule_creates_missing_file_and_preserves_not_found() {
  let base = TempDir::new("single-file-create");
  let root = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
  let missing_file = root.join("created.txt");
  let exclusive_file = root.join("exclusive.txt");
  let missing_parent_file = root.join("no_such_dir").join("file.txt");

  let missing_url = file_url(&missing_file);
  let exclusive_url = file_url(&exclusive_file);
  let missing_parent_url = file_url(&missing_parent_file);

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).expect("mount LocalFs");
  let fs = base_fs
    .with_intercept(FsIntercept::allow(missing_url.as_str(), FsPermissionSet::ALL).with_rule(exclusive_url.as_str(), FsPermissionSet::ALL).with_rule(missing_parent_url.as_str(), FsPermissionSet::ALL))
    .expect("apply single-file FsIntercept");

  // Opening a missing file without create/create_new must still return NotFound.
  let err = fs.read_bytes(missing_url.clone(), None).await.expect_err("reading missing single-file target must fail with NotFound");
  assert_eq!(err.code, FsErrorCode::NotFound);

  // Creating a missing file whose parent directory does not exist must return NotFound.
  let err = fs.write_file(missing_parent_url, b"should-fail".to_vec(), WriteOptions::default()).await.expect_err("creating file under missing parent dir must fail with NotFound");
  assert_eq!(err.code, FsErrorCode::NotFound);

  // Non-atomic creation of a missing file under a single-file rule must succeed.
  fs.write_file(missing_url.clone(), b"created-via-single-file-rule".to_vec(), WriteOptions::default()).await.expect("non-atomic creation of missing file under single-file rule");
  assert_eq!(std::fs::read(&missing_file).unwrap(), b"created-via-single-file-rule");

  // Exclusive creation of a missing file under a single-file rule must also succeed.
  fs.write_file(exclusive_url, b"created-exclusively".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await.expect("exclusive creation of missing file under single-file rule");
  assert_eq!(std::fs::read(&exclusive_file).unwrap(), b"created-exclusively");
}

#[tokio::test]
async fn local_policy_single_file_only_staged_write_fails_closed() {
  let base = TempDir::new("single-file-staged-deny");
  let root = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
  let target = root.join("only_this.txt");
  std::fs::write(&target, b"original-data").unwrap();
  let target_url = file_url(&target);

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).expect("mount LocalFs");
  // Grant write access ONLY to the single target file, without parent directory write access.
  let fs = base_fs.with_intercept(FsIntercept::allow(target_url.as_str(), FsPermissionSet::ALL)).expect("apply single-file-only FsIntercept");

  // 1. Retryable atomic write must fail closed with InterceptDenied.
  let err = fs
    .write_file(target_url.clone(), b"bypass-attempt-bytes".to_vec(), WriteOptions { atomic: true, ..Default::default() })
    .await
    .expect_err("retryable atomic write without parent dir write rule must fail closed");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);

  // 2. Non-retryable stream atomic write (reserve_file) must also fail closed with InterceptDenied.
  let err = fs
    .write_file(target_url, bytes_stream(b"bypass-attempt-stream".to_vec()), WriteOptions { atomic: true, ..Default::default() })
    .await
    .expect_err("stream atomic write without parent dir write rule must fail closed");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);

  // Target file must remain unmodified and no sibling temporary files may exist.
  assert_eq!(std::fs::read(&target).unwrap(), b"original-data");
  let entries: Vec<_> = std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name()).collect();
  assert_eq!(entries.len(), 1);
}

#[tokio::test]
async fn confined_nested_traversal_and_exclusive_leaf_creation() {
  let base = TempDir::new("cap-ok");
  let root = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
  let deep_dir = root.join("nested").join("sub").join("dir");
  std::fs::create_dir_all(&deep_dir).unwrap();
  std::fs::write(deep_dir.join("existing.txt"), b"existing-payload").unwrap();

  let (fs, _guard) = make_confined_fs(&root);

  // Root directory stat and nested read succeed under confinement.
  let root_stat = fs.stat(dir_url(&root), cordis_fs::StatOptions { follow: true }).await.expect("root stat");
  assert_eq!(root_stat.entry_type, cordis_fs::EntryType::Directory);

  let existing = fs.read_bytes(file_url(&deep_dir.join("existing.txt")), None).await.expect("nested read");
  assert_eq!(existing, b"existing-payload");

  // Exclusive leaf file creation beneath nested directories succeeds once, then fails with AlreadyExists.
  let created_url = file_url(&deep_dir.join("created.txt"));
  fs.write_file(created_url.clone(), b"created-via-cap-std".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await.expect("exclusive leaf creation");
  assert_eq!(std::fs::read(deep_dir.join("created.txt")).unwrap(), b"created-via-cap-std");

  let err = fs.write_file(created_url, b"dup".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await.expect_err("exclusive write must fail for existing file");
  assert_eq!(err.code, FsErrorCode::AlreadyExists);
}

#[tokio::test]
async fn confined_rejects_escape_paths_symlinks_and_nondir_parents() {
  let base = TempDir::new("cap-reject");
  let inside = base.path().join("inside");
  let outside = base.path().join("outside");
  let real_dir = inside.join("real_dir");
  std::fs::create_dir_all(&real_dir).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let outside_secret = outside.join("secret.txt");
  std::fs::write(&outside_secret, b"outside-secret").unwrap();
  let inside_file = real_dir.join("file.txt");
  std::fs::write(&inside_file, b"inside-file").unwrap();

  symlink(&outside, inside.join("dir_link")).unwrap();
  symlink(&outside_secret, inside.join("leaf_link")).unwrap();

  let (fs, _guard) = make_confined_fs(&inside);

  // Outside absolute path and escaping symlinks fail closed with InterceptDenied.
  for target in [outside_secret.clone(), inside.join("dir_link/secret.txt"), inside.join("leaf_link")] {
    let err = fs.read_bytes(file_url(&target), None).await.expect_err("escape path must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  }

  // Regular file used as an intermediate parent fails with NotADirectory.
  let err = fs.read_bytes(file_url(&inside_file.join("child.txt")), None).await.expect_err("non-directory parent must fail");
  assert_eq!(err.code, FsErrorCode::NotADirectory);
}

#[tokio::test]
async fn local_policy_all_metadata_and_mutation_ops_reject_symlink_escapes() {
  use cordis_fs::{MkdirOptions, RemoveOptions, StatOptions};
  use std::os::unix::fs::PermissionsExt;

  let base = TempDir::new("all-ops-escape");
  let inside = base.path().join("inside");
  let outside = base.path().join("outside");
  std::fs::create_dir_all(&inside).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let outside_file = outside.join("secret.txt");
  std::fs::write(&outside_file, b"OUTSIDE_SECRET").unwrap();
  std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o644)).unwrap();
  let outside_sub = outside.join("keep_dir");
  std::fs::create_dir_all(&outside_sub).unwrap();
  std::fs::write(outside_sub.join("nested.txt"), b"KEEP_ME").unwrap();

  // Intermediate directory symlink pointing outside the policy root.
  let escape_dir = inside.join("escape_dir");
  symlink(&outside, &escape_dir).unwrap();

  // Leaf symlink pointing outside the policy root.
  let escape_leaf = inside.join("escape_leaf.txt");
  symlink(&outside_file, &escape_leaf).unwrap();

  // Inside file for rename source/dest tests.
  let inside_file = inside.join("inside.txt");
  std::fs::write(&inside_file, b"INSIDE_DATA").unwrap();

  let (fs, _guard) = make_confined_fs(&inside);

  // 1. set_permissions through intermediate and leaf escape symlinks -> InterceptDenied.
  for target in [escape_dir.join("secret.txt"), escape_leaf.clone()] {
    let err = fs.set_permissions(file_url(&target), 0o600).await.expect_err("set_permissions through escape symlink must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  }
  assert_eq!(std::fs::metadata(&outside_file).unwrap().permissions().mode() & 0o777, 0o644);

  // 2. mkdir (non-recursive & recursive) through escape dir symlink -> InterceptDenied.
  for recursive in [false, true] {
    let err = fs.mkdir(file_url(&escape_dir.join("new_dir").join("deep")), MkdirOptions { recursive }).await.expect_err("mkdir through escape symlink must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  }
  assert!(!outside.join("new_dir").exists());

  // 3. remove (non-recursive & recursive) through escape dir symlink -> InterceptDenied.
  for recursive in [false, true] {
    let err = fs.remove(file_url(&escape_dir.join("keep_dir")), RemoveOptions { recursive, force: false }).await.expect_err("remove through escape symlink must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  }
  assert!(outside_sub.join("nested.txt").exists());

  // 4. rename with src or dest escaping via symlink -> InterceptDenied.
  let err = fs.rename(file_url(&escape_dir.join("secret.txt")), file_url(&inside.join("stolen.txt"))).await.expect_err("rename from escape symlink must fail");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);

  let err = fs.rename(file_url(&inside_file), file_url(&escape_dir.join("pwned.txt"))).await.expect_err("rename into escape symlink must fail");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert!(outside_file.exists());
  assert!(!outside.join("pwned.txt").exists());
  assert!(inside_file.exists());

  // 5. stat (follow=true & follow=false) through escape dir symlink -> InterceptDenied.
  for follow in [false, true] {
    let err = fs.stat(file_url(&escape_dir.join("secret.txt")), StatOptions { follow }).await.expect_err("stat through escape dir symlink must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  }
  // stat(follow=true) on leaf escape symlink -> InterceptDenied.
  let err = fs.stat(file_url(&escape_leaf), StatOptions { follow: true }).await.expect_err("stat(follow=true) on escape leaf symlink must fail");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);

  // 6. readdir through escape dir symlink -> InterceptDenied.
  let err = fs.readdir(dir_url(&escape_dir)).await.expect_err("readdir on escape dir symlink must fail");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);

  // 7. resolve_and_stat through escape symlinks -> InterceptDenied.
  let err = fs.resolve_and_stat(file_url(&escape_leaf), StatOptions { follow: true }).await.expect_err("resolve_and_stat on escape leaf symlink must fail");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);

  // 8. Recursive remove of an inside directory containing an escape symlink removes ONLY the
  //    inside directory and symlink itself, leaving the outside directory untouched.
  let trap_dir = inside.join("trap_dir");
  std::fs::create_dir_all(&trap_dir).unwrap();
  symlink(&outside_sub, trap_dir.join("link_to_outside")).unwrap();
  std::fs::write(trap_dir.join("local.txt"), b"local").unwrap();

  fs.remove(dir_url(&trap_dir), RemoveOptions { recursive: true, force: false }).await.expect("recursive remove of confined dir with escape symlink succeeds safely");
  assert!(!trap_dir.exists());
  assert_eq!(std::fs::read(outside_sub.join("nested.txt")).unwrap(), b"KEEP_ME");
}

#[tokio::test]
async fn local_policy_symlink_swap_race_metadata_and_mutations_fail_closed() {
  use cordis_fs::{MkdirOptions, RemoveOptions, StatOptions};
  use std::os::unix::fs::PermissionsExt;

  let base = TempDir::new("swap-race-all-ops");
  let inside = base.path().join("inside");
  let outside = base.path().join("outside");
  let real_sub = inside.join("real_sub");
  std::fs::create_dir_all(&real_sub).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let outside_secret = outside.join("target.txt");
  let secret_bytes = b"OUTSIDE_UNTOUCHED";
  std::fs::write(&outside_secret, secret_bytes).unwrap();
  std::fs::set_permissions(&outside_secret, std::fs::Permissions::from_mode(0o644)).unwrap();
  std::fs::write(outside.join("outside_only_sentinel"), b"sentinel").unwrap();

  std::fs::write(real_sub.join("target.txt"), b"inside").unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let stop_swapper = Arc::clone(&stop);
  let inside_clone = inside.clone();
  let outside_clone = outside.clone();
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

  let swapper = std::thread::spawn(move || {
    let mut ready_tx = Some(ready_tx);
    let mut iter = 0u64;
    while !stop_swapper.load(Ordering::Relaxed) {
      let tmp_link = inside_clone.join("swap_tmp");
      let _ = std::fs::remove_file(&tmp_link);
      let target = if iter.is_multiple_of(2) { inside_clone.join("real_sub") } else { outside_clone.clone() };
      if symlink(&target, &tmp_link).is_ok() {
        let _ = std::fs::rename(&tmp_link, inside_clone.join("sub"));
      }
      if let Some(tx) = ready_tx.take() {
        let _ = tx.send(());
      }
      iter = iter.wrapping_add(1);
    }
  });

  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("timed out waiting for swapper").expect("swapper channel closed");

  let (fs, _guard) = make_confined_fs(&inside);
  let swapped_sub = inside.join("sub");
  let swapped_target = swapped_sub.join("target.txt");

  for i in 0..60usize {
    let _ = fs.set_permissions(file_url(&swapped_target), 0o600).await;
    let _ = fs.mkdir(file_url(&swapped_sub.join(format!("d_{i}"))), MkdirOptions { recursive: false }).await;
    let _ = fs.remove(file_url(&swapped_sub.join(format!("d_{i}"))), RemoveOptions { recursive: true, force: true }).await;
    let _ = fs.rename(file_url(&swapped_target), file_url(&swapped_sub.join("renamed.txt"))).await;
    let _ = fs.stat(file_url(&swapped_target), StatOptions { follow: true }).await;
    if let Ok(entries) = fs.readdir(dir_url(&swapped_sub)).await {
      // Readdir must never leak outside-only entries.
      assert!(!entries.iter().any(|e| e.name() == "outside_only_sentinel"));
    }
  }

  stop.store(true, Ordering::Relaxed);
  swapper.join().expect("swapper panicked");

  // Outside secret must be completely unmodified and still mode 0o644.
  assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes);
  assert_eq!(std::fs::metadata(&outside_secret).unwrap().permissions().mode() & 0o777, 0o644);
  assert!(!outside.join("renamed.txt").exists());
}

#[tokio::test]
async fn local_fs_resolve_policy_url_runs_asynchronously_off_worker_thread() {
  let base = TempDir::new("async-policy-resolve");
  let root = std::fs::canonicalize(base.path()).unwrap();
  let real_dir = root.join("real");
  std::fs::create_dir_all(&real_dir).unwrap();
  let link_dir = root.join("link");
  symlink(&real_dir, &link_dir).unwrap();

  let local = LocalFs::new();
  let missing_through_link = file_url(&link_dir.join("nonexistent").join("leaf.txt"));
  let resolved = local.resolve_policy_url(missing_through_link, &OpContext::unconfined()).await.expect("LocalFs implements resolve_policy_url").expect("async policy resolution succeeds");
  assert_eq!(resolved, file_url(&real_dir.join("nonexistent").join("leaf.txt")));
}

#[tokio::test]
async fn local_policy_recursive_mkdir_missing_root_rejects_symlinks_at_and_beneath_root() {
  use cordis_fs::MkdirOptions;

  let base = TempDir::new("missing-root-symlink");
  let base_canon = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
  let outside = base_canon.join("outside");
  std::fs::create_dir_all(&outside).unwrap();

  let missing_root = base_canon.join("policy_root");
  let missing_root_url = dir_url(&missing_root);

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).expect("mount LocalFs");
  let fs = base_fs.with_intercept(FsIntercept::allow(missing_root_url.as_str(), FsPermissionSet::ALL)).expect("apply FsIntercept");

  // 1. Symlink planted AT the policy root pointing outside must be rejected for recursive mkdir.
  symlink(&outside, &missing_root).unwrap();
  let err = fs.mkdir(missing_root_url.clone(), MkdirOptions { recursive: true }).await.expect_err("recursive mkdir on symlinked policy root must fail");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);

  let err = fs.mkdir(file_url(&missing_root.join("escape").join("deep")), MkdirOptions { recursive: true }).await.expect_err("recursive mkdir through symlinked policy root must fail");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert!(!outside.join("escape").exists());

  // 2. Remove the symlink, create the policy root and a subdir via recursive mkdir,
  //    then plant a symlink beneath the root and verify recursive mkdir rejects it.
  std::fs::remove_file(&missing_root).unwrap();
  fs.mkdir(file_url(&missing_root.join("sub")), MkdirOptions { recursive: true }).await.expect("recursive mkdir under real missing root succeeds");
  assert!(missing_root.join("sub").is_dir());

  let escape_link = missing_root.join("sub").join("escape_link");
  symlink(&outside, &escape_link).unwrap();
  let err = fs.mkdir(file_url(&escape_link.join("pwned").join("nested")), MkdirOptions { recursive: true }).await.expect_err("recursive mkdir through symlink beneath root must fail");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert!(!outside.join("pwned").exists());
}

#[tokio::test]
async fn local_policy_recursive_mkdir_missing_root_symlink_swap_race_fails_closed() {
  use cordis_fs::MkdirOptions;

  let base = TempDir::new("missing-root-swap-race");
  let base_canon = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
  let outside = base_canon.join("outside");
  std::fs::create_dir_all(&outside).unwrap();

  let race_root = base_canon.join("race_root");
  let race_root_url = dir_url(&race_root);

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).expect("mount LocalFs");
  let fs = base_fs.with_intercept(FsIntercept::allow(race_root_url.as_str(), FsPermissionSet::ALL)).expect("apply FsIntercept");

  let stop = Arc::new(AtomicBool::new(false));
  let stop_swapper = Arc::clone(&stop);
  let race_root_clone = race_root.clone();
  let outside_clone = outside.clone();
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

  // Rapidly alternate `race_root` between missing and symlink -> `outside`.
  let swapper = std::thread::spawn(move || {
    let mut ready_tx = Some(ready_tx);
    while !stop_swapper.load(Ordering::Relaxed) {
      let _ = std::fs::remove_file(&race_root_clone);
      let _ = std::fs::remove_dir_all(&race_root_clone);
      let _ = symlink(&outside_clone, &race_root_clone);
      if let Some(tx) = ready_tx.take() {
        let _ = tx.send(());
      }
      let _ = std::fs::remove_file(&race_root_clone);
    }
  });

  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("timed out waiting for swapper").expect("swapper channel closed");

  for i in 0..80usize {
    let _ = fs.mkdir(file_url(&race_root.join(format!("dir_{i}")).join("nested")), MkdirOptions { recursive: true }).await;
  }

  stop.store(true, Ordering::Relaxed);
  swapper.join().expect("swapper panicked");

  // Outside directory must remain completely empty.
  let outside_entries: Vec<_> = std::fs::read_dir(&outside).unwrap().collect();
  assert!(outside_entries.is_empty(), "recursive mkdir escaped via missing-root symlink swap race: {outside_entries:?}");
}

#[tokio::test]
async fn local_failed_exclusive_write_cleanup_stays_confined_under_root() {
  use cordis_fs::FsError;
  use futures_util::stream;

  let base = TempDir::new("confined-excl-cleanup");
  let inside = base.path().join("inside");
  let inside_sub = inside.join("sub");
  let outside = base.path().join("outside");
  std::fs::create_dir_all(&inside_sub).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let (fs, _guard) = make_confined_fs(&inside);

  // 1. Normal failed exclusive write inside root cleans up the partial file.
  let normal_target = inside_sub.join("normal_fail.txt");
  let fail_stream: cordis_fs::ByteStream = Box::pin(stream::iter(vec![Ok(b"partial".to_vec()), Err(FsError::new(FsErrorCode::Unknown, None, "stream boom"))]));
  let err = fs.write_file(file_url(&normal_target), fail_stream, WriteOptions { exclusive: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert!(!normal_target.exists(), "normal failed exclusive write must clean up partial file");

  // 2. If `inside/sub` is swapped to a symlink -> `outside` (with the same inode moved to `outside`)
  //    mid-stream, confined cleanup must NOT follow the escaping symlink or unlink `outside/part.txt`.
  let escape_target = inside_sub.join("part.txt");
  let outside_moved = outside.join("part.txt");
  let inside_sub_move = inside_sub.clone();
  let escape_target_move = escape_target.clone();
  let outside_move = outside.clone();
  let outside_moved_clone = outside_moved.clone();

  let swap_and_fail_stream: cordis_fs::ByteStream = Box::pin(stream::unfold(0u8, move |step| {
    let inside_sub = inside_sub_move.clone();
    let escape_target = escape_target_move.clone();
    let outside = outside_move.clone();
    let outside_moved = outside_moved_clone.clone();
    async move {
      match step {
        0 => Some((Ok(b"partial-bytes".to_vec()), 1)),
        1 => {
          // Move the created file outside (preserving dev/ino) and swap `inside/sub` to symlink -> `outside`.
          std::fs::rename(&escape_target, &outside_moved).expect("move partial file outside");
          std::fs::remove_dir(&inside_sub).expect("remove inside/sub");
          symlink(&outside, &inside_sub).expect("plant escaping symlink at inside/sub");
          Some((Err(FsError::new(FsErrorCode::Unknown, None, "injected failure after swap")), 2))
        }
        _ => None,
      }
    }
  }));

  let err = fs.write_file(file_url(&escape_target), swap_and_fail_stream, WriteOptions { exclusive: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert!(outside_moved.exists(), "confined cleanup must never unlink a file outside the confinement root");
  assert_eq!(std::fs::read(&outside_moved).unwrap(), b"partial-bytes");
}

#[tokio::test]
async fn local_symlinked_confinement_root_denied_across_all_ops_and_single_file_root_works() {
  use cordis_fs::{MkdirOptions, RemoveOptions, StatOptions};
  use std::os::unix::fs::PermissionsExt;

  let base = TempDir::new("symlink-root-all-ops");
  let base_canon = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
  let root_dir = base_canon.join("root");
  let outside = base_canon.join("outside");
  std::fs::create_dir_all(&root_dir).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let outside_secret = outside.join("secret.txt");
  std::fs::write(&outside_secret, b"OUTSIDE_ROOT_SECRET").unwrap();
  std::fs::set_permissions(&outside_secret, std::fs::Permissions::from_mode(0o644)).unwrap();

  let (fs, _guard) = make_confined_fs(&root_dir);

  // Replace the confinement root directory with a symlink pointing to `outside`.
  std::fs::remove_dir(&root_dir).unwrap();
  symlink(&outside, &root_dir).unwrap();

  let root_file_url = file_url(&root_dir.join("secret.txt"));
  let root_dir_url = dir_url(&root_dir);

  // 1. read
  assert_eq!(fs.read_bytes(root_file_url.clone(), None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  // 2. write
  assert_eq!(fs.write_file(root_file_url.clone(), b"pwned".to_vec(), WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  // 3. stat (both follow=false and follow=true, on root itself and child)
  assert_eq!(fs.stat(file_url(&root_dir), StatOptions { follow: false }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.stat(root_dir_url.clone(), StatOptions { follow: true }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.stat(root_file_url.clone(), StatOptions { follow: true }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  // 4. readdir
  assert_eq!(fs.readdir(root_dir_url.clone()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  // 5. remove
  assert_eq!(fs.remove(file_url(&root_dir), RemoveOptions { recursive: true, force: false }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.remove(root_file_url.clone(), RemoveOptions { recursive: false, force: false }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  // 6. rename
  assert_eq!(fs.rename(root_file_url.clone(), file_url(&root_dir.join("moved.txt"))).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  // 7. set_permissions
  assert_eq!(fs.set_permissions(root_file_url.clone(), 0o600).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.set_permissions(root_dir_url.clone(), 0o700).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  // 8. mkdir
  assert_eq!(fs.mkdir(file_url(&root_dir.join("newdir")), MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.mkdir(file_url(&root_dir.join("newdir")), MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // Outside file must remain completely untouched.
  assert_eq!(std::fs::read(&outside_secret).unwrap(), b"OUTSIDE_ROOT_SECRET");
  assert_eq!(std::fs::metadata(&outside_secret).unwrap().permissions().mode() & 0o777, 0o644);
  assert!(!outside.join("newdir").exists());

  // Single-file regular confinement root still works for read, write, stat, set_permissions, and remove.
  let single = base_canon.join("single_regular.txt");
  std::fs::write(&single, b"single-init").unwrap();
  let single_url = file_url(&single);
  let base_fs = Fs::new();
  let _g2 = base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let single_fs = base_fs.with_intercept(FsIntercept::allow(single_url.as_str(), FsPermissionSet::ALL)).unwrap();

  assert_eq!(single_fs.read_bytes(single_url.clone(), None).await.unwrap(), b"single-init");
  single_fs.write_file(single_url.clone(), b"single-updated".to_vec(), WriteOptions::default()).await.unwrap();
  assert_eq!(single_fs.stat(single_url.clone(), StatOptions { follow: false }).await.unwrap().size, 14);
  single_fs.set_permissions(single_url.clone(), 0o600).await.unwrap();
  assert_eq!(std::fs::metadata(&single).unwrap().permissions().mode() & 0o777, 0o600);
  single_fs.remove(single_url.clone(), RemoveOptions { recursive: false, force: false }).await.unwrap();
  assert!(!single.exists());

  // Replacing single-file root with a symlink must be denied.
  symlink(&outside_secret, &single).unwrap();
  assert_eq!(single_fs.read_bytes(single_url.clone(), None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(single_fs.stat(single_url, StatOptions { follow: false }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn local_confined_set_permissions_on_zero_mode_file_and_dir_as_non_root() {
  use std::os::unix::fs::PermissionsExt;
  use std::os::unix::process::CommandExt;

  let uid_out = Command::new("id").arg("-u").output().expect("run id -u");
  assert!(uid_out.status.success(), "id -u failed");
  let uid: u32 = String::from_utf8_lossy(&uid_out.stdout).trim().parse().expect("parse uid");

  if uid == 0 && std::env::var_os("CORDIS_FS_UNPRIV_CHILD").is_none() {
    let exe = std::env::current_exe().expect("current_exe");
    let status = Command::new(exe)
      .args(["--exact", "local_security_tests::local_confined_set_permissions_on_zero_mode_file_and_dir_as_non_root", "--nocapture"])
      .env("CORDIS_FS_UNPRIV_CHILD", "1")
      .uid(65534)
      .gid(65534)
      .status()
      .expect("spawn unprivileged child test");
    assert!(status.success(), "unprivileged child test failed: {status}");
    return;
  }

  let base = TempDir::new("zero-mode-chmod");
  let inside = base.path().join("inside");
  std::fs::create_dir_all(&inside).unwrap();

  let zero_file = inside.join("zero.txt");
  let zero_dir = inside.join("zero_dir");
  std::fs::write(&zero_file, b"locked").unwrap();
  std::fs::create_dir(&zero_dir).unwrap();
  std::fs::set_permissions(&zero_file, std::fs::Permissions::from_mode(0o000)).unwrap();
  let _restore_file = ModeRestore(zero_file.clone(), 0o600);
  std::fs::set_permissions(&zero_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
  let _restore_dir = ModeRestore(zero_dir.clone(), 0o700);

  // Verify the kernel genuinely returns EACCES when opening as a non-root user.
  assert_eq!(std::fs::File::open(&zero_file).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
  assert_eq!(std::fs::read_dir(&zero_dir).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);

  let (fs, _guard) = make_confined_fs(&inside);
  fs.set_permissions(file_url(&zero_file), 0o600).await.expect("confined set_permissions on 0o000 file must succeed as non-root");
  fs.set_permissions(dir_url(&zero_dir), 0o700).await.expect("confined set_permissions on 0o000 dir must succeed as non-root");

  assert_eq!(std::fs::metadata(&zero_file).unwrap().permissions().mode() & 0o777, 0o600);
  assert_eq!(std::fs::metadata(&zero_dir).unwrap().permissions().mode() & 0o777, 0o700);
}

#[tokio::test]
async fn local_confined_set_permissions_rejects_symlink_and_trailing_slash_file() {
  use std::os::unix::fs::PermissionsExt;

  let base = TempDir::new("chmod-symlink-enotdir");
  let inside = base.path().join("inside");
  let outside = base.path().join("outside");
  std::fs::create_dir_all(&inside).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let inside_file = inside.join("regular.txt");
  std::fs::write(&inside_file, b"hello").unwrap();
  std::fs::set_permissions(&inside_file, std::fs::Permissions::from_mode(0o644)).unwrap();

  let outside_file = outside.join("secret.txt");
  std::fs::write(&outside_file, b"secret").unwrap();
  std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o644)).unwrap();

  let escape_link = inside.join("escape_link");
  symlink(&outside_file, &escape_link).unwrap();

  let loop_link = inside.join("loop_link");
  symlink("loop_link", &loop_link).unwrap();

  let (fs, _guard) = make_confined_fs(&inside);

  // Escaping symlink must fail closed with InterceptDenied.
  let err = fs.set_permissions(file_url(&escape_link), 0o600).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::metadata(&outside_file).unwrap().permissions().mode() & 0o777, 0o644);

  // Self-referential symlink loop (ELOOP) must fail closed.
  let err = fs.set_permissions(file_url(&loop_link), 0o600).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InvalidPath);

  // Trailing slash on a regular file must fail with NotADirectory (ENOTDIR).
  let trailing_file_url = Url::parse(&format!("{}/", file_url(&inside_file))).unwrap();
  let err = fs.set_permissions(trailing_file_url, 0o600).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
  assert_eq!(std::fs::metadata(&inside_file).unwrap().permissions().mode() & 0o777, 0o644);
}

#[tokio::test]
async fn local_confined_mkdir_multi_level_missing_root_and_file_intermediate_enotdir() {
  use cordis_fs::MkdirOptions;

  let base = TempDir::new("mkdir-multilevel-enotdir");
  let base_canon = std::fs::canonicalize(base.path()).expect("canonicalize base dir");

  // 1. Multi-level missing root succeeds under recursive mkdir.
  let deep_root = base_canon.join("missing_a").join("missing_b").join("policy_root");
  let base_fs = Fs::new();
  let _g1 = base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let deep_fs = base_fs.with_intercept(FsIntercept::allow(dir_url(&deep_root).as_str(), FsPermissionSet::ALL)).unwrap();

  let target_leaf = deep_root.join("child").join("grandchild");
  deep_fs.mkdir(dir_url(&target_leaf), MkdirOptions { recursive: true }).await.expect("recursive mkdir with multi-level missing root succeeds");
  assert!(target_leaf.is_dir());

  // 2. File at an intermediate segment beneath existing root returns NotADirectory.
  let blocker = deep_root.join("file_blocker");
  std::fs::write(&blocker, b"not-a-dir").unwrap();
  let err = deep_fs.mkdir(dir_url(&blocker.join("sub")), MkdirOptions { recursive: true }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
  let err = deep_fs.mkdir(dir_url(&blocker.join("sub")), MkdirOptions { recursive: false }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);

  // 3. File at an intermediate segment above a missing root also returns NotADirectory.
  let above_blocker = base_canon.join("above_blocker");
  std::fs::write(&above_blocker, b"not-a-dir").unwrap();
  let blocked_root = above_blocker.join("sub").join("root");
  let blocked_fs = base_fs.with_intercept(FsIntercept::allow(dir_url(&blocked_root).as_str(), FsPermissionSet::ALL)).unwrap();
  let err = blocked_fs.mkdir(dir_url(&blocked_root.join("leaf")), MkdirOptions { recursive: true }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
}

#[tokio::test]
async fn local_confined_recursive_remove_over_dir_symlink_leaves_outside_intact() {
  use cordis_fs::RemoveOptions;

  let base = TempDir::new("remove-dir-symlink");
  let inside = base.path().join("inside");
  let outside = base.path().join("outside");
  std::fs::create_dir_all(&inside).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let outside_file = outside.join("keep.txt");
  std::fs::write(&outside_file, b"MUST_SURVIVE").unwrap();

  let (fs, _guard) = make_confined_fs(&inside);

  // 1. Direct recursive remove on a directory symlink pointing outside removes only the symlink.
  let direct_link = inside.join("direct_link");
  symlink(&outside, &direct_link).unwrap();
  fs.remove(file_url(&direct_link), RemoveOptions { recursive: true, force: false }).await.expect("recursive remove on symlink removes only the symlink");
  assert!(std::fs::symlink_metadata(&direct_link).is_err());
  assert_eq!(std::fs::read(&outside_file).unwrap(), b"MUST_SURVIVE");

  // 2. Recursive remove on a directory containing a directory symlink pointing outside.
  let container = inside.join("container");
  std::fs::create_dir_all(&container).unwrap();
  symlink(&outside, container.join("nested_link")).unwrap();
  std::fs::write(container.join("local.txt"), b"ephemeral").unwrap();
  fs.remove(dir_url(&container), RemoveOptions { recursive: true, force: false }).await.expect("recursive remove of container dir succeeds");
  assert!(!container.exists());
  assert_eq!(std::fs::read(&outside_file).unwrap(), b"MUST_SURVIVE");
}

#[test]
fn safe_open_rejects_leaf_symlink_parent_symlink_and_parent_traversal() {
  use cordis_fs::safe_open::{SafeOpenOptions, create_dir_all_nofollow, open_dir_nofollow, open_file_nofollow, open_file_nofollow_in};
  use std::io::Read as _;

  let base = TempDir::new("safe-open-symlinks");
  let root = std::fs::canonicalize(base.path()).unwrap();
  let real_dir = root.join("real");
  let outside = root.join("outside");
  std::fs::create_dir_all(&real_dir).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let real_file = real_dir.join("data.txt");
  std::fs::write(&real_file, b"hello-safe").unwrap();
  let outside_file = outside.join("secret.txt");
  std::fs::write(&outside_file, b"secret").unwrap();

  // 1. Regular file opens cleanly.
  let mut buf = String::new();
  open_file_nofollow(&real_file, SafeOpenOptions::read_only()).unwrap().read_to_string(&mut buf).unwrap();
  assert_eq!(buf, "hello-safe");

  // 2. Leaf symlink is atomically rejected.
  let leaf_link = real_dir.join("leaf_link.txt");
  symlink(&outside_file, &leaf_link).unwrap();
  assert!(open_file_nofollow(&leaf_link, SafeOpenOptions::read_only()).is_err());
  assert!(open_file_nofollow_in(&real_dir, Path::new("leaf_link.txt"), SafeOpenOptions::read_only()).is_err());

  // 3. Dangling leaf symlink with create+append is rejected and target is never created.
  let dangling_target = outside.join("must_not_create.log");
  let dangling_link = real_dir.join("dangling.log");
  symlink(&dangling_target, &dangling_link).unwrap();
  assert!(open_file_nofollow(&dangling_link, SafeOpenOptions::append_create()).is_err());
  assert!(!dangling_target.exists());

  // 4. Parent-directory symlink is atomically rejected for both file and directory open/create.
  let parent_link = root.join("sym_parent");
  symlink(&outside, &parent_link).unwrap();
  assert!(open_file_nofollow(&parent_link.join("secret.txt"), SafeOpenOptions::read_only()).is_err());
  assert!(open_dir_nofollow(&parent_link).is_err());
  assert!(create_dir_all_nofollow(&parent_link.join("nested_escape"), None).is_err());
  assert!(!outside.join("nested_escape").exists());

  // 5. Parent traversal ('..') is rejected.
  assert!(open_file_nofollow(&real_dir.join("..").join("outside").join("secret.txt"), SafeOpenOptions::read_only()).is_err());
  assert!(open_file_nofollow_in(&real_dir, Path::new("../outside/secret.txt"), SafeOpenOptions::read_only()).is_err());
}

#[test]
fn safe_open_write_create_new_applies_mode_and_rejects_existing_and_symlink() {
  use cordis_fs::safe_open::{SafeOpenOptions, open_file_nofollow, open_file_nofollow_in};
  use std::io::Write as _;

  let base = TempDir::new("safe-open-create-new-mode");
  let root = std::fs::canonicalize(base.path()).unwrap();
  let opts = SafeOpenOptions::write_create_new().with_mode(0o600);

  let abs_file = root.join("cache_probe.bin");
  let mut f = open_file_nofollow(&abs_file, opts).unwrap();
  f.write_all(b"probe").unwrap();
  drop(f);
  assert_eq!(std::fs::symlink_metadata(&abs_file).unwrap().permissions().mode() & 0o7777, 0o600);
  assert_eq!(open_file_nofollow(&abs_file, opts).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);

  let mut rel_f = open_file_nofollow_in(&root, Path::new("rel_probe.bin"), opts).unwrap();
  rel_f.write_all(b"rel").unwrap();
  drop(rel_f);
  assert_eq!(std::fs::symlink_metadata(root.join("rel_probe.bin")).unwrap().permissions().mode() & 0o7777, 0o600);
  assert_eq!(open_file_nofollow_in(&root, Path::new("rel_probe.bin"), opts).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);

  let outside_target = root.join("outside_target.bin");
  let dangling = root.join("dangling_probe.bin");
  symlink(&outside_target, &dangling).unwrap();
  assert!(open_file_nofollow(&dangling, opts).is_err());
  assert!(!outside_target.exists());
}

fn assert_uniform_denied(err: &FsError, requested: &Url, forbidden_substrings: &[&str], label: &str) {
  assert_eq!(err.code, FsErrorCode::InterceptDenied, "{label}: expected InterceptDenied, got {err:?}");
  assert_eq!(err.url(), Some(requested), "{label}: error URL must stay on requested in-root URL");
  for needle in forbidden_substrings {
    assert!(!err.message.contains(needle), "{label}: error message leaked {needle:?}: {}", err.message);
  }
}

#[tokio::test]
async fn confined_realpath_and_stat_do_not_leak_host_metadata_through_escaping_symlinks() {
  let base = TempDir::new("realpath-confinement");
  let base_canon = std::fs::canonicalize(base.path()).expect("canonicalize base");
  let inside = base_canon.join("inside");
  let inside_sub = inside.join("sub");
  let outside = base_canon.join("outside");
  let outside_dir = outside.join("host_dir");
  std::fs::create_dir_all(&inside_sub).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();

  let outside_file = outside.join("host_file.txt");
  std::fs::write(&outside_file, b"host-secret").unwrap();
  let outside_missing = outside.join("does_not_exist.txt");

  let inside_real_file = inside_sub.join("real.txt");
  std::fs::write(&inside_real_file, b"in-root-payload").unwrap();

  // Escaping symlinks (both relative and absolute, plus chained).
  symlink("../outside/host_file.txt", inside.join("rel_file")).unwrap();
  symlink(&outside_file, inside.join("abs_file")).unwrap();
  symlink("../outside/host_dir", inside.join("rel_dir")).unwrap();
  symlink(&outside_dir, inside.join("abs_dir")).unwrap();
  symlink("../outside/does_not_exist.txt", inside.join("rel_missing")).unwrap();
  symlink(&outside_missing, inside.join("abs_missing")).unwrap();
  symlink("rel_file", inside.join("chained_escape")).unwrap();
  symlink("../../outside/host_file.txt", inside_sub.join("nested_rel_file")).unwrap();

  // Legitimate in-root symlinks (relative, absolute, chained, dir + file).
  symlink("sub/real.txt", inside.join("in_rel_file")).unwrap();
  symlink(&inside_real_file, inside.join("in_abs_file")).unwrap();
  symlink("sub", inside.join("in_rel_dir")).unwrap();
  symlink(&inside_sub, inside.join("in_abs_dir")).unwrap();
  symlink("in_rel_file", inside.join("in_chained_file")).unwrap();

  let (fs, _guard) = make_confined_fs(&inside);

  let forbidden = ["outside", "host_file", "host_dir", "does_not_exist", "Not a directory", "No such file"];

  // All escaping targets (direct, trailing slash, and non-directory + trailing child component).
  let escape_urls = vec![
    file_url(&inside.join("rel_file")),
    file_url(&inside.join("abs_file")),
    file_url(&inside.join("rel_dir")),
    file_url(&inside.join("abs_dir")),
    file_url(&inside.join("rel_missing")),
    file_url(&inside.join("abs_missing")),
    file_url(&inside.join("chained_escape")),
    file_url(&inside_sub.join("nested_rel_file")),
    // Non-directory host file with trailing child component (would leak NotADirectory vs NotFound if unconfined).
    file_url(&inside.join("rel_file").join("child")),
    file_url(&inside.join("abs_file").join("child")),
    file_url(&inside.join("chained_escape").join("child")),
    file_url(&inside_sub.join("nested_rel_file").join("child")),
    // Existing host directory / missing host path with trailing child component.
    file_url(&inside.join("rel_dir").join("child")),
    file_url(&inside.join("abs_dir").join("child")),
    file_url(&inside.join("rel_missing").join("child")),
    file_url(&inside.join("abs_missing").join("child")),
    // Trailing slash on symlink to host file.
    Url::parse(&format!("{}/", file_url(&inside.join("rel_file")))).unwrap(),
    Url::parse(&format!("{}/", file_url(&inside.join("abs_file")))).unwrap(),
  ];

  // 1. realpath: all escaping targets return uniform InterceptDenied.
  for u in &escape_urls {
    let err = fs.realpath(u.clone()).await.expect_err("realpath on escaping symlink must fail");
    assert_uniform_denied(&err, u, &forbidden, &format!("realpath({u})"));
  }

  // 2. stat(follow: true): all escaping targets return uniform InterceptDenied.
  for u in &escape_urls {
    let err = fs.stat(u.clone(), StatOptions { follow: true }).await.expect_err("stat(follow=true) on escaping symlink must fail");
    assert_uniform_denied(&err, u, &forbidden, &format!("stat(follow=true, {u})"));
  }

  // 3. resolve_and_stat(follow: true): all escaping targets return uniform InterceptDenied.
  for u in &escape_urls {
    let err = fs.resolve_and_stat(u.clone(), StatOptions { follow: true }).await.expect_err("resolve_and_stat(follow=true) on escaping symlink must fail");
    assert_uniform_denied(&err, u, &forbidden, &format!("resolve_and_stat(follow=true, {u})"));
  }

  // 4. resolve_and_stat_batch(follow: true): all escaping targets return uniform InterceptDenied in-place.
  let batch = fs.resolve_and_stat_batch(&escape_urls, StatOptions { follow: true }).await.expect("batch itself succeeds");
  assert_eq!(batch.len(), escape_urls.len());
  for (u, item) in escape_urls.iter().zip(batch.iter()) {
    let err = item.as_ref().expect_err("batch item on escaping symlink must fail");
    assert_uniform_denied(err, u, &forbidden, &format!("resolve_and_stat_batch(follow=true, {u})"));
  }

  // 5. Intermediate escaping symlinks with follow: false must also return uniform InterceptDenied
  //    across stat, resolve_and_stat, and resolve_and_stat_batch (no NotADirectory vs NotFound leak).
  let intermediate_escape_urls = vec![
    file_url(&inside.join("rel_file").join("child")),
    file_url(&inside.join("abs_file").join("child")),
    file_url(&inside.join("rel_dir").join("child")),
    file_url(&inside.join("abs_dir").join("child")),
    file_url(&inside.join("rel_missing").join("child")),
    file_url(&inside.join("abs_missing").join("child")),
    Url::parse(&format!("{}/", file_url(&inside.join("rel_file")))).unwrap(),
  ];

  for u in &intermediate_escape_urls {
    let err = fs.stat(u.clone(), StatOptions { follow: false }).await.expect_err("stat(follow=false) through escaping symlink must fail");
    assert_uniform_denied(&err, u, &forbidden, &format!("stat(follow=false, {u})"));

    let err = fs.resolve_and_stat(u.clone(), StatOptions { follow: false }).await.expect_err("resolve_and_stat(follow=false) through escaping symlink must fail");
    assert_uniform_denied(&err, u, &forbidden, &format!("resolve_and_stat(follow=false, {u})"));
  }

  let batch_nofollow = fs.resolve_and_stat_batch(&intermediate_escape_urls, StatOptions { follow: false }).await.expect("batch follow=false succeeds");
  assert_eq!(batch_nofollow.len(), intermediate_escape_urls.len());
  for (u, item) in intermediate_escape_urls.iter().zip(batch_nofollow.iter()) {
    let err = item.as_ref().expect_err("batch(follow=false) through escaping symlink must fail");
    assert_uniform_denied(err, u, &forbidden, &format!("resolve_and_stat_batch(follow=false, {u})"));
  }

  // 6. Legitimate in-root symlinks continue to work normally across all operations.
  let expected_file_url = file_url(&inside_real_file);
  let valid_file_urls = vec![
    file_url(&inside.join("in_rel_file")),
    file_url(&inside.join("in_abs_file")),
    file_url(&inside.join("in_chained_file")),
    file_url(&inside.join("in_rel_dir").join("real.txt")),
    file_url(&inside.join("in_abs_dir").join("real.txt")),
  ];

  for u in &valid_file_urls {
    assert_eq!(fs.realpath(u.clone()).await.expect("valid in-root realpath"), expected_file_url);
    let st = fs.stat(u.clone(), StatOptions { follow: true }).await.expect("valid in-root stat");
    assert_eq!(st.entry_type, EntryType::File);
    assert_eq!(st.size, 15);
    let rs = fs.resolve_and_stat(u.clone(), StatOptions { follow: true }).await.expect("valid in-root resolve_and_stat");
    assert_eq!(rs.url, expected_file_url);
    assert_eq!(rs.stats.entry_type, EntryType::File);
  }

  let valid_batch = fs.resolve_and_stat_batch(&valid_file_urls, StatOptions { follow: true }).await.expect("valid batch");
  assert_eq!(valid_batch.len(), valid_file_urls.len());
  for item in valid_batch {
    let rs = item.expect("valid batch item");
    assert_eq!(rs.url, expected_file_url);
    assert_eq!(rs.stats.entry_type, EntryType::File);
  }

  // Legitimate in-root file with trailing child still returns NotADirectory.
  let in_root_nondir = file_url(&inside.join("in_rel_file").join("child"));
  assert_eq!(fs.realpath(in_root_nondir.clone()).await.unwrap_err().code, FsErrorCode::NotADirectory);
  assert_eq!(fs.resolve_and_stat(in_root_nondir, StatOptions { follow: true }).await.unwrap_err().code, FsErrorCode::NotADirectory);
}

#[tokio::test]
async fn confined_realpath_does_not_leak_unreadable_host_path_permissions() {
  use std::os::unix::process::CommandExt;

  let uid_out = Command::new("id").arg("-u").output().expect("run id -u");
  assert!(uid_out.status.success(), "id -u failed");
  let uid: u32 = String::from_utf8_lossy(&uid_out.stdout).trim().parse().expect("parse uid");

  if uid == 0 && std::env::var_os("CORDIS_FS_UNPRIV_CHILD").is_none() {
    let exe = std::env::current_exe().expect("current_exe");
    let status = Command::new(exe)
      .args(["--exact", "local_security_tests::confined_realpath_does_not_leak_unreadable_host_path_permissions", "--nocapture"])
      .env("CORDIS_FS_UNPRIV_CHILD", "1")
      .uid(65534)
      .gid(65534)
      .status()
      .expect("spawn unprivileged child test");
    assert!(status.success(), "unprivileged child test failed: {status}");
    return;
  }

  let base = TempDir::new("realpath-unreadable-host");
  let base_canon = std::fs::canonicalize(base.path()).expect("canonicalize base");
  let inside = base_canon.join("inside");
  let locked_dir = base_canon.join("locked_outside");
  std::fs::create_dir_all(&inside).unwrap();
  std::fs::create_dir_all(&locked_dir).unwrap();

  let locked_secret = locked_dir.join("secret.txt");
  std::fs::write(&locked_secret, b"top-secret").unwrap();
  std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
  let _restore = ModeRestore(locked_dir.clone(), 0o700);

  // Confirm the kernel genuinely returns PermissionDenied on the host path when accessed unconfined.
  assert_eq!(std::fs::metadata(&locked_secret).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);

  symlink("../locked_outside/secret.txt", inside.join("rel_locked")).unwrap();
  symlink(&locked_secret, inside.join("abs_locked")).unwrap();
  symlink("../locked_outside", inside.join("rel_locked_dir")).unwrap();

  let (fs, _guard) = make_confined_fs(&inside);
  let forbidden = ["locked_outside", "Permission denied", "secret.txt"];

  let locked_urls = vec![file_url(&inside.join("rel_locked")), file_url(&inside.join("abs_locked")), file_url(&inside.join("rel_locked_dir").join("secret.txt"))];

  for u in &locked_urls {
    let err = fs.realpath(u.clone()).await.expect_err("realpath on unreadable host target must fail");
    assert_uniform_denied(&err, u, &forbidden, &format!("realpath({u})"));

    let err = fs.stat(u.clone(), StatOptions { follow: true }).await.expect_err("stat on unreadable host target must fail");
    assert_uniform_denied(&err, u, &forbidden, &format!("stat({u})"));

    let err = fs.resolve_and_stat(u.clone(), StatOptions { follow: true }).await.expect_err("resolve_and_stat on unreadable host target must fail");
    assert_uniform_denied(&err, u, &forbidden, &format!("resolve_and_stat({u})"));
  }

  let batch = fs.resolve_and_stat_batch(&locked_urls, StatOptions { follow: true }).await.expect("batch succeeds");
  assert_eq!(batch.len(), locked_urls.len());
  for (u, item) in locked_urls.iter().zip(batch.iter()) {
    let err = item.as_ref().expect_err("batch item on unreadable host target must fail");
    assert_uniform_denied(err, u, &forbidden, &format!("resolve_and_stat_batch({u})"));
  }
}

#[tokio::test]
async fn resolve_and_stat_batch_enforces_resolve_policy_url_and_redacts_custom_provider_errors() {
  let provider = crate::common::TestProvider::new(SupportedOps { stat: true, realpath: true, ..SupportedOps::default() })
    .with_realpath(|url| {
      if url.path().ends_with("/escape") {
        Ok(RealpathResult { url: Url::parse("custom:///secret/target.txt").unwrap() })
      } else if url.path().ends_with("/leaking_err") {
        Err(FsError::new(FsErrorCode::NotADirectory, Some(Url::parse("custom:///secret/file/child").unwrap()), "not a dir custom:///secret/file/child"))
      } else {
        Ok(RealpathResult { url })
      }
    })
    .with_stat(|_, _| Ok(cordis_fs::Stats { entry_type: EntryType::File, size: 3, mtime_ms: 0, mode: None, ino: None, dev: None, version: None }))
    .arc();

  let fs = Fs::new();
  let _guard = fs.mount("custom:", provider).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("custom:///allowed/", FsPermissionSet::READ)).unwrap();

  let ok_url = Url::parse("custom:///allowed/ok.txt").unwrap();
  let esc_url = Url::parse("custom:///allowed/escape").unwrap();
  let leak_url = Url::parse("custom:///allowed/leaking_err").unwrap();

  let batch = scoped.resolve_and_stat_batch(&[ok_url.clone(), esc_url.clone(), leak_url.clone()], StatOptions::default()).await.unwrap();
  assert_eq!(batch.len(), 3);
  assert_eq!(batch[0].as_ref().unwrap().url, ok_url);
  assert_eq!(batch[1].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
  let leak_err = batch[2].as_ref().unwrap_err();
  assert_eq!(leak_err.code, FsErrorCode::InterceptDenied);
  assert_eq!(leak_err.url(), Some(&leak_url));
  assert!(!leak_err.message.contains("secret"));
}

#[tokio::test]
async fn confined_resolve_and_stat_batch_mixed_hits_misses_symlinks_and_special_roots() {
  let base = TempDir::new("batch-verified-root");
  let base_canon = std::fs::canonicalize(base.path()).expect("canonicalize base");
  let inside = base_canon.join("inside");
  let sub = inside.join("sub");
  let outside = base_canon.join("outside");
  std::fs::create_dir_all(&sub).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let file_a = inside.join("a.txt");
  let file_b = sub.join("b.txt");
  let outside_file = outside.join("secret.txt");
  std::fs::write(&file_a, b"alpha").unwrap();
  std::fs::write(&file_b, b"beta-payload").unwrap();
  std::fs::write(&outside_file, b"outside-secret").unwrap();

  symlink("sub/b.txt", inside.join("in_link")).unwrap();
  symlink("../outside/secret.txt", inside.join("esc_link")).unwrap();
  symlink("../outside", inside.join("esc_dir")).unwrap();

  let (fs, _guard) = make_confined_fs(&inside);

  let urls = vec![
    file_url(&file_a),                                // 0: regular file hit
    dir_url(&sub),                                    // 1: directory hit (trailing slash)
    dir_url(&inside),                                 // 2: confinement root itself
    file_url(&inside.join("in_link")),                // 3: in-root symlink
    file_url(&inside.join("missing.txt")),            // 4: missing file
    file_url(&inside.join("missing_dir").join("x")),  // 5: missing parent + child
    file_url(&inside.join("esc_link")),               // 6: escaping leaf symlink
    file_url(&inside.join("esc_dir").join("secret")), // 7: escaping parent symlink
    file_url(&file_a.join("child")),                  // 8: file as dir -> NotADirectory
  ];

  // 1. follow = true
  let follow_res = fs.resolve_and_stat_batch(&urls, StatOptions { follow: true }).await.unwrap();
  assert_eq!(follow_res.len(), urls.len());
  assert_eq!(follow_res[0].as_ref().unwrap().url, file_url(&file_a));
  assert_eq!(follow_res[0].as_ref().unwrap().stats.size, 5);
  assert_eq!(follow_res[1].as_ref().unwrap().stats.entry_type, EntryType::Directory);
  assert_eq!(follow_res[2].as_ref().unwrap().stats.entry_type, EntryType::Directory);
  assert_eq!(follow_res[3].as_ref().unwrap().url, file_url(&file_b));
  assert_eq!(follow_res[3].as_ref().unwrap().stats.size, 12);
  assert_eq!(follow_res[4].as_ref().unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(follow_res[5].as_ref().unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(follow_res[6].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(follow_res[7].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(follow_res[8].as_ref().unwrap_err().code, FsErrorCode::NotADirectory);

  // 2. follow = false (leaf symlinks return Symlink; intermediate escaping symlinks still fail closed)
  let nofollow_res = fs.resolve_and_stat_batch(&urls, StatOptions { follow: false }).await.unwrap();
  assert_eq!(nofollow_res.len(), urls.len());
  assert_eq!(nofollow_res[0].as_ref().unwrap().stats.entry_type, EntryType::File);
  assert_eq!(nofollow_res[1].as_ref().unwrap().stats.entry_type, EntryType::Directory);
  assert_eq!(nofollow_res[2].as_ref().unwrap().stats.entry_type, EntryType::Directory);
  assert_eq!(nofollow_res[3].as_ref().unwrap().url, file_url(&inside.join("in_link")));
  assert_eq!(nofollow_res[3].as_ref().unwrap().stats.entry_type, EntryType::Symlink);
  assert_eq!(nofollow_res[4].as_ref().unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(nofollow_res[5].as_ref().unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(nofollow_res[6].as_ref().unwrap().stats.entry_type, EntryType::Symlink);
  assert_eq!(nofollow_res[7].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(nofollow_res[8].as_ref().unwrap_err().code, FsErrorCode::NotADirectory);

  // 3. Symlinked confinement root must fail closed with InterceptDenied for every URL in batch.
  let sym_root = base_canon.join("sym_root");
  symlink(&inside, &sym_root).unwrap();
  let raw_fs = Fs::new();
  let _raw_guard = raw_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let sym_confined = raw_fs.with_intercept(FsIntercept::allow(dir_url(&sym_root).as_str(), FsPermissionSet::ALL)).unwrap();
  let sym_batch = sym_confined.resolve_and_stat_batch(&[file_url(&sym_root.join("a.txt")), file_url(&sym_root.join("missing.txt"))], StatOptions { follow: true }).await.unwrap();
  assert_eq!(sym_batch.len(), 2);
  for item in &sym_batch {
    assert_eq!(item.as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
  }

  // 4. Missing confinement root must preserve NotFound for every URL in batch.
  let missing_root = base_canon.join("nonexistent_root");
  let missing_confined = raw_fs.with_intercept(FsIntercept::allow(dir_url(&missing_root).as_str(), FsPermissionSet::ALL)).unwrap();
  let missing_batch = missing_confined.resolve_and_stat_batch(&[file_url(&missing_root.join("a.txt")), file_url(&missing_root.join("sub").join("b.txt"))], StatOptions { follow: true }).await.unwrap();
  assert_eq!(missing_batch.len(), 2);
  for item in &missing_batch {
    assert_eq!(item.as_ref().unwrap_err().code, FsErrorCode::NotFound);
  }

  // 5. Single-file confinement root: exact file succeeds, trailing slash / child returns NotADirectory.
  let single_confined = raw_fs.with_intercept(FsIntercept::allow(file_url(&file_a).as_str(), FsPermissionSet::ALL)).unwrap();
  let single_urls = vec![file_url(&file_a), Url::parse(&format!("{}/", file_url(&file_a))).unwrap(), file_url(&file_a.join("child"))];
  let single_batch = single_confined.resolve_and_stat_batch(&single_urls, StatOptions { follow: true }).await.unwrap();
  assert_eq!(single_batch.len(), 3);
  assert_eq!(single_batch[0].as_ref().unwrap().url, file_url(&file_a));
  assert_eq!(single_batch[0].as_ref().unwrap().stats.size, 5);
  assert_eq!(single_batch[1].as_ref().unwrap_err().code, FsErrorCode::NotADirectory);
  assert_eq!(single_batch[2].as_ref().unwrap_err().code, FsErrorCode::NotADirectory);
}

#[tokio::test]
async fn local_copy_and_rename_independent_confinement_asymmetric_policies() {
  let base = TempDir::new("asym-copy-rename");
  let root = std::fs::canonicalize(base.path()).expect("canonicalize base");
  let confined_src = root.join("confined_src");
  let confined_dst = root.join("confined_dst");
  let ambient_dir = root.join("ambient");
  let outside = root.join("outside");
  for dir in [&confined_src, &confined_dst, &ambient_dir, &outside] {
    std::fs::create_dir_all(dir).unwrap();
  }

  let outside_secret = outside.join("secret.txt");
  std::fs::write(&outside_secret, b"OUTSIDE_SECRET").unwrap();

  let src_file = confined_src.join("data.txt");
  std::fs::write(&src_file, b"from-confined-src").unwrap();
  std::fs::set_permissions(&src_file, std::fs::Permissions::from_mode(0o600)).unwrap();

  let ambient_file = ambient_dir.join("plain.txt");
  std::fs::write(&ambient_file, b"from-ambient-src").unwrap();
  std::fs::set_permissions(&ambient_file, std::fs::Permissions::from_mode(0o640)).unwrap();

  // Unconfined source symlink pointing outside its parent directory.
  let ambient_link = ambient_dir.join("link_to_outside.txt");
  symlink(&outside_secret, &ambient_link).unwrap();

  // Escaping symlinks inside confined roots.
  let confined_src_escape = confined_src.join("escape_src.txt");
  symlink(&outside_secret, &confined_src_escape).unwrap();
  let confined_dst_escape_leaf = confined_dst.join("escape_dst.txt");
  symlink(&outside_secret, &confined_dst_escape_leaf).unwrap();
  let confined_dst_escape_dir = confined_dst.join("escape_dir");
  symlink(&outside, &confined_dst_escape_dir).unwrap();

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

  // 1. Confined src -> ambient dst (scheme-wide WRITE, prefix-confined READ).
  let fs_conf_to_amb = base_fs.with_intercept(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::WRITE).with_rule(dir_url(&confined_src).as_str(), FsPermissionSet::READ)).unwrap();
  let amb_out = ambient_dir.join("copied_from_confined.txt");
  let copied = fs_conf_to_amb.copy(file_url(&src_file), file_url(&amb_out)).await.expect("confined src -> ambient dst copy must succeed");
  assert_eq!(copied, b"from-confined-src".len() as u64);
  assert_eq!(std::fs::read(&amb_out).unwrap(), b"from-confined-src");
  assert_eq!(std::fs::metadata(&amb_out).unwrap().permissions().mode() & 0o777, 0o600);

  // Confined src escape symlink must still fail closed with InterceptDenied.
  let err = fs_conf_to_amb.copy(file_url(&confined_src_escape), file_url(&ambient_dir.join("stolen.txt"))).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert!(!ambient_dir.join("stolen.txt").exists());

  // 2. Ambient src -> confined dst (scheme-wide READ, prefix-confined WRITE).
  let fs_amb_to_conf = base_fs.with_intercept(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::READ).with_rule(dir_url(&confined_dst).as_str(), FsPermissionSet::WRITE)).unwrap();
  let conf_out = confined_dst.join("copied_from_ambient.txt");
  let copied = fs_amb_to_conf.copy(file_url(&ambient_file), file_url(&conf_out)).await.expect("ambient src -> confined dst copy must succeed");
  assert_eq!(copied, b"from-ambient-src".len() as u64);
  assert_eq!(std::fs::read(&conf_out).unwrap(), b"from-ambient-src");
  assert_eq!(std::fs::metadata(&conf_out).unwrap().permissions().mode() & 0o777, 0o640);

  // Unconfined source symlink pointing outside its parent directory copies cleanly into confined dst.
  let conf_from_link = confined_dst.join("copied_from_ambient_link.txt");
  let copied = fs_amb_to_conf.copy(file_url(&ambient_link), file_url(&conf_from_link)).await.expect("ambient symlink src -> confined dst copy must succeed");
  assert_eq!(copied, b"OUTSIDE_SECRET".len() as u64);
  assert_eq!(std::fs::read(&conf_from_link).unwrap(), b"OUTSIDE_SECRET");

  // Confined dst escape attempts (leaf symlink & parent dir symlink) must return InterceptDenied.
  for bad_dst in [confined_dst_escape_leaf.clone(), confined_dst_escape_dir.join("pwned.txt")] {
    let err = fs_amb_to_conf.copy(file_url(&ambient_file), file_url(&bad_dst)).await.expect_err("copy into escaping confined dst must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  }
  assert_eq!(std::fs::read(&outside_secret).unwrap(), b"OUTSIDE_SECRET");
  assert!(!outside.join("pwned.txt").exists());

  // 3. Rename across two independently confined roots in both directions, plus escape rejections.
  let fs_two_roots = base_fs.with_intercept(FsIntercept::allow(dir_url(&confined_src).as_str(), FsPermissionSet::WRITE).with_rule(dir_url(&confined_dst).as_str(), FsPermissionSet::WRITE)).unwrap();
  let mv_src = confined_src.join("move_me.txt");
  let mv_dst = confined_dst.join("moved.txt");
  std::fs::write(&mv_src, b"move-payload").unwrap();

  fs_two_roots.rename(file_url(&mv_src), file_url(&mv_dst)).await.expect("rename across distinct confined roots must succeed");
  assert!(!mv_src.exists());
  assert_eq!(std::fs::read(&mv_dst).unwrap(), b"move-payload");

  // Reverse direction.
  let mv_back = confined_src.join("moved_back.txt");
  fs_two_roots.rename(file_url(&mv_dst), file_url(&mv_back)).await.expect("reverse rename across distinct confined roots must succeed");
  assert!(!mv_dst.exists());
  assert_eq!(std::fs::read(&mv_back).unwrap(), b"move-payload");

  // Escaping confined src or confined dst on rename must fail closed with InterceptDenied.
  let confined_src_escape_dir = confined_src.join("escape_dir");
  symlink(&outside, &confined_src_escape_dir).unwrap();
  assert_eq!(fs_two_roots.rename(file_url(&confined_src_escape_dir.join("secret.txt")), file_url(&confined_dst.join("stolen.txt"))).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs_two_roots.rename(file_url(&mv_back), file_url(&confined_dst_escape_dir.join("pwned.txt"))).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(&outside_secret).unwrap(), b"OUTSIDE_SECRET");
  assert!(!outside.join("pwned.txt").exists());
  assert!(mv_back.exists());
}

#[tokio::test]
async fn safe_open_rejects_unix_fifo_immediately_without_blocking() {
  use cordis_fs::safe_open::{SafeOpenOptions, open_file_nofollow, open_file_nofollow_in};

  let base = TempDir::new("safe-open-fifo");
  let root = std::fs::canonicalize(base.path()).expect("canonicalize base");
  let fifo_path = root.join("pipe.fifo");
  let status = Command::new("mkfifo").arg(&fifo_path).status().expect("invoke mkfifo");
  assert!(status.success(), "mkfifo failed");

  let deadline = Duration::from_secs(2);

  // 1. Read-only open on FIFO must not block (O_NONBLOCK) and must fail the non-regular leaf check with InvalidInput.
  let p1 = fifo_path.clone();
  let err = tokio::time::timeout(deadline, tokio::task::spawn_blocking(move || open_file_nofollow(&p1, SafeOpenOptions::read_only())))
    .await
    .expect("open_file_nofollow(read_only) on FIFO blocked")
    .expect("blocking task panicked")
    .expect_err("open_file_nofollow(read_only) on FIFO must fail");
  assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

  // 2. Relative open_file_nofollow_in(read_only) on FIFO must also reject immediately with InvalidInput.
  let r2 = root.clone();
  let err = tokio::time::timeout(deadline, tokio::task::spawn_blocking(move || open_file_nofollow_in(&r2, Path::new("pipe.fifo"), SafeOpenOptions::read_only())))
    .await
    .expect("open_file_nofollow_in(read_only) on FIFO blocked")
    .expect("blocking task panicked")
    .expect_err("open_file_nofollow_in(read_only) on FIFO must fail");
  assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

  // 3. Write/append open on FIFO with no reader attached must return an error immediately without blocking.
  let p3 = fifo_path.clone();
  let res = tokio::time::timeout(deadline, tokio::task::spawn_blocking(move || open_file_nofollow(&p3, SafeOpenOptions::append_create())))
    .await
    .expect("open_file_nofollow(append_create) on FIFO blocked")
    .expect("blocking task panicked");
  assert!(res.is_err(), "open_file_nofollow(append_create) on FIFO must fail");
}

#[tokio::test]
async fn local_standalone_file_rule_all_ops_atomic_sibling_isolation_and_symlink_denial() {
  use crate::common::{wait_for_event_suffix, wait_for_ready};
  use cordis_fs::{RemoveOptions, WatchEvent, WatchOptions};
  use std::sync::Mutex;

  let base = TempDir::new("standalone-file-rule");
  let sandbox = std::fs::canonicalize(base.path()).expect("canonicalize base");
  let cfg_path = sandbox.join("config.toml");
  let sibling_path = sandbox.join("sibling.txt");
  let outside_dir = TempDir::new("standalone-file-outside");
  let outside_secret = std::fs::canonicalize(outside_dir.path()).unwrap().join("secret.txt");

  std::fs::write(&cfg_path, b"v1").unwrap();
  std::fs::write(&sibling_path, b"SIBLING_SECRET").unwrap();
  std::fs::write(&outside_secret, b"OUTSIDE_SECRET").unwrap();

  let cfg_url = file_url(&cfg_path);
  let sibling_url = file_url(&sibling_path);

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let fs = base_fs.with_intercept(FsIntercept::allow(cfg_url.as_str(), FsPermissionSet::ALL)).unwrap();

  // 1. Read, stat, resolve_and_stat, realpath, direct write, set_permissions on standalone file rule.
  assert_eq!(fs.read_bytes(cfg_url.clone(), None).await.unwrap(), b"v1");
  let st = fs.stat(cfg_url.clone(), StatOptions { follow: true }).await.unwrap();
  assert_eq!(st.entry_type, EntryType::File);
  assert_eq!(st.size, 2);
  let ras = fs.resolve_and_stat(cfg_url.clone(), StatOptions { follow: true }).await.unwrap();
  assert_eq!(ras.url, cfg_url);
  assert_eq!(ras.stats.size, 2);
  assert_eq!(fs.realpath(cfg_url.clone()).await.unwrap(), cfg_url);

  fs.write_file(cfg_url.clone(), b"v2-direct".to_vec(), WriteOptions::default()).await.unwrap();
  assert_eq!(fs.read_bytes(cfg_url.clone(), None).await.unwrap(), b"v2-direct");

  fs.set_permissions(cfg_url.clone(), 0o640).await.unwrap();
  assert_eq!(std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o640);

  // 2. Direct conditional/exclusive writes succeed on standalone file rule; atomic write fails closed with InterceptDenied (sibling temp file is outside file-only rule, never NotADirectory).
  let v2 = fs.stat(cfg_url.clone(), StatOptions::default()).await.unwrap().version.unwrap();
  let mismatch_err = fs.write_file(cfg_url.clone(), b"stale".to_vec(), WriteOptions { if_match: Some("wrong-ver".to_owned()), ..Default::default() }).await.unwrap_err();
  assert_eq!(mismatch_err.code, FsErrorCode::VersionMismatch);
  assert_eq!(fs.read_bytes(cfg_url.clone(), None).await.unwrap(), b"v2-direct");

  fs.write_file(cfg_url.clone(), b"v3-conditional".to_vec(), WriteOptions { if_match: Some(v2), ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_bytes(cfg_url.clone(), None).await.unwrap(), b"v3-conditional");

  let excl_err = fs.write_file(cfg_url.clone(), b"dup".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(excl_err.code, FsErrorCode::AlreadyExists);

  let atomic_err = fs.write_file(cfg_url.clone(), b"atomic-denied".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(atomic_err.code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.read_bytes(cfg_url.clone(), None).await.unwrap(), b"v3-conditional");

  // 3. Watch on standalone file rule receives events for the allowed file and ignores siblings.
  let watcher = fs.watch(cfg_url.clone(), WatchOptions { debounce_ms: Some(20), ..Default::default() }).unwrap();
  wait_for_ready(&watcher).await;
  let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let seen = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
  let seen_cb = Arc::clone(&seen);
  let _unsub = watcher.on_event(move |ev| {
    seen_cb.lock().unwrap().push(ev.clone());
    let _ = tx.send(ev);
  });

  std::fs::write(&sibling_path, b"SIBLING_UPDATED").unwrap();
  fs.write_file(cfg_url.clone(), b"v4-watched".to_vec(), WriteOptions::default()).await.unwrap();
  wait_for_event_suffix(&mut rx, "/config.toml", Duration::from_secs(3)).await;
  assert!(!seen.lock().unwrap().iter().any(|e| e.url.as_str().ends_with("/sibling.txt")), "sibling events must never leak through file watcher");
  watcher.dispose();

  // 4. Sibling isolation: sibling file in the same parent directory is denied across ops.
  assert_eq!(fs.read_bytes(sibling_url.clone(), None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.write_file(sibling_url.clone(), b"pwned".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.stat(sibling_url.clone(), StatOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.realpath(sibling_url.clone()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.remove(sibling_url.clone(), RemoveOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.watch(sibling_url.clone(), WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(&sibling_path).unwrap(), b"SIBLING_UPDATED");

  // 5. Remove and recreate via exclusive write on standalone file rule.
  fs.remove(cfg_url.clone(), RemoveOptions::default()).await.unwrap();
  assert!(!cfg_path.exists());
  let missing_im = fs.write_file(cfg_url.clone(), b"nope".to_vec(), WriteOptions { if_match: Some("v".to_owned()), ..Default::default() }).await.unwrap_err();
  assert_eq!(missing_im.code, FsErrorCode::VersionMismatch);
  fs.write_file(cfg_url.clone(), b"v5-recreated".to_vec(), WriteOptions { exclusive: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_bytes(cfg_url.clone(), None).await.unwrap(), b"v5-recreated");

  // 6. Replacing the file confinement root with a symlink (to sibling or outside) returns InterceptDenied across all ops.
  for target in [&sibling_path, &outside_secret] {
    let before = std::fs::read(target).unwrap();
    let _ = std::fs::remove_file(&cfg_path);
    symlink(target, &cfg_path).unwrap();

    assert_eq!(fs.read_bytes(cfg_url.clone(), None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.write_file(cfg_url.clone(), b"pwned".to_vec(), WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.write_file(cfg_url.clone(), b"pwned".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.stat(cfg_url.clone(), StatOptions { follow: false }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.stat(cfg_url.clone(), StatOptions { follow: true }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.resolve_and_stat(cfg_url.clone(), StatOptions { follow: true }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.realpath(cfg_url.clone()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.set_permissions(cfg_url.clone(), 0o600).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.remove(cfg_url.clone(), RemoveOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs.watch(cfg_url.clone(), WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_eq!(std::fs::read(target).unwrap(), before, "symlink target must remain untouched");
  }
}

#[tokio::test]
async fn local_overlapping_dir_plus_file_and_nested_dir_symlink_confinement() {
  let base = TempDir::new("overlapping-and-nested-confinement");
  let sandbox = std::fs::canonicalize(base.path()).expect("canonicalize base");
  let outside = TempDir::new("nested-outside");
  let outside_secret = std::fs::canonicalize(outside.path()).unwrap().join("outside_secret.txt");

  let shared = sandbox.join("shared");
  let sub = sandbox.join("sub");
  std::fs::create_dir_all(&shared).unwrap();
  std::fs::create_dir_all(&sub).unwrap();

  let shared_cfg = shared.join("config.toml");
  let parent_secret = sandbox.join("parent_secret.txt");
  let writable_cfg = sandbox.join("config.toml");
  std::fs::write(&shared_cfg, b"shared-config").unwrap();
  std::fs::write(&parent_secret, b"parent-secret").unwrap();
  std::fs::write(&writable_cfg, b"initial").unwrap();
  std::fs::write(&outside_secret, b"outside-secret").unwrap();

  symlink("../shared/config.toml", sub.join("link")).unwrap();
  symlink("../parent_secret.txt", sub.join("up_link")).unwrap();
  symlink(&outside_secret, sub.join("escape_link")).unwrap();

  let sandbox_url = dir_url(&sandbox);
  let sub_url = dir_url(&sub);
  let writable_cfg_url = file_url(&writable_cfg);
  let link_url = file_url(&sub.join("link"));
  let up_link_url = file_url(&sub.join("up_link"));
  let escape_link_url = file_url(&sub.join("escape_link"));

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

  // Scenario A: Overlapping directory READ + single-file READ | WRITE.
  let dir_file_fs =
    base_fs.with_intercept(FsIntercept::allow(sandbox_url.as_str(), FsPermissionSet::READ).with_rule(writable_cfg_url.as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  assert_eq!(dir_file_fs.read_bytes(writable_cfg_url.clone(), None).await.unwrap(), b"initial");
  assert_eq!(dir_file_fs.read_bytes(file_url(&parent_secret), None).await.unwrap(), b"parent-secret");
  dir_file_fs.write_file(writable_cfg_url.clone(), b"updated-direct".to_vec(), WriteOptions::default()).await.unwrap();
  assert_eq!(dir_file_fs.read_bytes(writable_cfg_url.clone(), None).await.unwrap(), b"updated-direct");
  assert_eq!(dir_file_fs.write_file(file_url(&parent_secret), b"denied".to_vec(), WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(dir_file_fs.write_file(writable_cfg_url.clone(), b"no-temp-perm".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // Scenario A2: Overlapping directory READ | WRITE + single-file ALL allows atomic writes cleanly.
  let rw_dir_file_fs =
    base_fs.with_intercept(FsIntercept::allow(sandbox_url.as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE).with_rule(writable_cfg_url.as_str(), FsPermissionSet::ALL)).unwrap();
  rw_dir_file_fs.write_file(writable_cfg_url.clone(), b"updated-atomic".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(rw_dir_file_fs.read_bytes(writable_cfg_url.clone(), None).await.unwrap(), b"updated-atomic");

  // Scenario B: Nested directory policy (READ on /sandbox/, READ | WRITE on /sandbox/sub/).
  let nested_fs = base_fs.with_intercept(FsIntercept::allow(sandbox_url.as_str(), FsPermissionSet::READ).with_rule(sub_url.as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();

  // READ through /sandbox/sub/link -> ../shared/config.toml confines to /sandbox/ and succeeds.
  assert_eq!(nested_fs.read_bytes(link_url.clone(), None).await.unwrap(), b"shared-config");
  assert_eq!(nested_fs.stat(link_url.clone(), StatOptions { follow: true }).await.unwrap().size, 13);
  assert_eq!(nested_fs.realpath(link_url.clone()).await.unwrap(), file_url(&shared_cfg));
  assert_eq!(nested_fs.resolve_and_stat(link_url.clone(), StatOptions { follow: true }).await.unwrap().url, file_url(&shared_cfg));

  // WRITE (direct and atomic) through /sandbox/sub/up_link -> ../parent_secret.txt confines to /sandbox/sub/ and fails with InterceptDenied.
  assert_eq!(nested_fs.write_file(up_link_url.clone(), b"pwned".to_vec(), WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(nested_fs.write_file(up_link_url.clone(), b"pwned".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(&parent_secret).unwrap(), b"parent-secret");

  // READ through /sandbox/sub/escape_link -> outside_secret still fails with InterceptDenied.
  assert_eq!(nested_fs.read_bytes(escape_link_url, None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(unix)]
#[tokio::test]
async fn ancestor_symlink_above_confinement_parent_is_rejected_for_ops() {
  let tmp = TempDir::new("ancestor-symlink-ops");
  let base = std::fs::canonicalize(tmp.path()).unwrap();
  let real_anc = base.join("real_anc");
  let real_root = real_anc.join("mid").join("root");
  std::fs::create_dir_all(&real_root).unwrap();
  std::fs::write(real_root.join("file.txt"), b"hello").unwrap();

  let link_anc = base.join("link_anc");
  std::os::unix::fs::symlink(&real_anc, &link_anc).unwrap();
  let sym_root = link_anc.join("mid").join("root");
  let sym_file = sym_root.join("file.txt");

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let confined = base_fs.with_intercept(FsIntercept::allow(dir_url(&sym_root).as_str(), FsPermissionSet::ALL)).unwrap();

  assert_eq!(confined.stat(file_url(&sym_file), StatOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.read_bytes(file_url(&sym_file), None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.write_file(file_url(&sym_root.join("new.txt")), b"x".to_vec(), WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.mkdir(dir_url(&sym_root.join("sub")), cordis_fs::MkdirOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.readdir(dir_url(&sym_root)).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.realpath(file_url(&sym_file)).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.resolve_and_stat(file_url(&sym_file), StatOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(unix)]
#[tokio::test]
async fn post_cache_ancestor_symlink_swap_is_rejected() {
  let tmp = TempDir::new("ancestor-swap-cache");
  let base = std::fs::canonicalize(tmp.path()).unwrap();
  let anc = base.join("anc");
  let root = anc.join("mid").join("root");
  std::fs::create_dir_all(&root).unwrap();
  std::fs::write(root.join("file.txt"), b"orig").unwrap();

  let other_anc = base.join("other_anc");
  let other_root = other_anc.join("mid").join("root");
  std::fs::create_dir_all(&other_root).unwrap();
  std::fs::write(other_root.join("file.txt"), b"swapped").unwrap();

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let confined = base_fs.with_intercept(FsIntercept::allow(dir_url(&root).as_str(), FsPermissionSet::ALL)).unwrap();

  // Populate RootCache with legitimate non-symlink ancestors.
  assert_eq!(confined.read_bytes(file_url(&root.join("file.txt")), None).await.unwrap(), b"orig");

  // Swap ancestor directory above root's parent with a symlink to other_anc.
  std::fs::rename(&anc, base.join("anc_old")).unwrap();
  std::os::unix::fs::symlink(&other_anc, &anc).unwrap();

  assert_eq!(confined.read_bytes(file_url(&root.join("file.txt")), None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.stat(file_url(&root.join("file.txt")), StatOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.write_file(file_url(&root.join("pwn.txt")), b"x".to_vec(), WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn explicit_op_context_fails_closed_across_tokio_spawn_and_direct_local_fs() {
  let tmp = TempDir::new("explicit-op-ctx-direct");
  let base = std::fs::canonicalize(tmp.path()).unwrap();
  let inside_a = base.join("inside_a");
  let inside_b = base.join("inside_b");
  let outside = base.join("outside");
  std::fs::create_dir_all(&inside_a).unwrap();
  std::fs::create_dir_all(&inside_b).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let secret = outside.join("secret.txt");
  std::fs::write(&secret, b"OUTSIDE_SECRET").unwrap();
  let in_a_file = inside_a.join("ok.txt");
  std::fs::write(&in_a_file, b"hello-a").unwrap();

  let esc_a = inside_a.join("esc.txt");
  symlink(&secret, &esc_a).unwrap();
  let esc_b = inside_b.join("esc_dst.txt");
  symlink(&secret, &esc_b).unwrap();
  let esc_b_dir = inside_b.join("esc_dir");
  symlink(&outside, &esc_b_dir).unwrap();

  // Verify OpContext constructors and accessors.
  let unconf = OpContext::unconfined();
  assert!(!unconf.is_confined());
  assert_eq!(unconf.primary_root(), None);
  assert_eq!(unconf.secondary_root(), None);

  let single = OpContext::confined(&inside_a);
  assert!(single.is_confined());
  assert_eq!(single.primary_root(), Some(inside_a.as_path()));
  assert_eq!(single.secondary_root(), None);

  let pair = OpContext::confined_pair(inside_a.clone(), inside_b.clone());
  assert!(pair.is_confined());
  assert_eq!(pair.primary_root(), Some(inside_a.as_path()));
  assert_eq!(pair.secondary_root(), Some(inside_b.as_path()));

  let local = Arc::new(LocalFs::new());
  let local_t = Arc::clone(&local);
  let esc_a_url = file_url(&esc_a);
  let esc_b_url = file_url(&esc_b);
  let esc_b_dir_target_url = file_url(&esc_b_dir.join("pwn.txt"));
  let ok_a_url = file_url(&in_a_file);
  let ok_b_copy_url = file_url(&inside_b.join("copied.txt"));
  let ok_b_ren_url = file_url(&inside_b.join("renamed.txt"));

  // Run all direct LocalFs operations on a fresh tokio::spawn task with zero ambient task-locals.
  tokio::spawn(async move {
    assert_eq!(local_t.read(esc_a_url.clone(), ReadOptions::default(), &single).await.err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_eq!(local_t.write(esc_a_url.clone(), bytes_stream(b"pwn".to_vec()), TransferOptions::default(), &single).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(local_t.stat(esc_a_url.clone(), true, &single).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(local_t.realpath(esc_a_url.clone(), &single).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(local_t.resolve_and_stat(esc_a_url.clone(), true, &single).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    let batch = local_t.resolve_and_stat_batch(&[ok_a_url.clone(), esc_a_url.clone()], StatOptions { follow: true }, &single).await;
    assert_eq!(batch.len(), 2);
    assert!(batch[0].is_ok());
    assert_eq!(batch[1].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);

    // Pair confinement: escaping dest is rejected, in-bounds cross-root copy and rename succeed.
    assert_eq!(local_t.copy(ok_a_url.clone(), esc_b_url.clone(), &pair).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(local_t.copy(esc_a_url.clone(), ok_b_copy_url.clone(), &pair).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(local_t.copy(ok_a_url.clone(), ok_b_copy_url.clone(), &pair).await.unwrap(), 7);

    assert_eq!(local_t.rename(ok_a_url.clone(), esc_b_dir_target_url, &pair).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    local_t.rename(ok_a_url, ok_b_ren_url, &pair).await.unwrap();
  })
  .await
  .unwrap();

  assert_eq!(std::fs::read(&secret).unwrap(), b"OUTSIDE_SECRET");
  assert!(!outside.join("pwn.txt").exists());
  assert_eq!(std::fs::read(inside_b.join("copied.txt")).unwrap(), b"hello-a");
  assert_eq!(std::fs::read(inside_b.join("renamed.txt")).unwrap(), b"hello-a");
}

#[tokio::test]
async fn explicit_op_context_fs_spawned_streamed_read_staged_write_copy_rename_batch() {
  use cordis_fs::{BoxFuture, ByteStream, Capabilities, ResolveAndStatResult, Stats, WriteResult};
  use futures_util::TryStreamExt;

  /// Thin `LocalFs` wrapper with `atomic: false` to exercise `Fs` staged writes while forwarding `OpContext`.
  struct StagedLocalFs(LocalFs);
  impl FsProvider for StagedLocalFs {
    fn capabilities(&self) -> Capabilities {
      Capabilities { atomic: false, ..self.0.capabilities() }
    }
    fn supported_ops(&self) -> SupportedOps {
      self.0.supported_ops()
    }
    fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<cordis_fs::ReadResult>> {
      self.0.read(url, opts, ctx)
    }
    fn write(&self, url: Url, body: ByteStream, opts: TransferOptions, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<WriteResult>> {
      self.0.write(url, body, opts, ctx)
    }
    fn rename(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<()>> {
      self.0.rename(src, dest, ctx)
    }
    fn remove(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<()>> {
      self.0.remove(url, recursive, ctx)
    }
    fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<Stats>> {
      self.0.stat(url, follow, ctx)
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<RealpathResult>> {
      self.0.realpath(url, ctx)
    }
    fn copy(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<u64>> {
      self.0.copy(src, dest, ctx)
    }
    fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, cordis_fs::FsResult<ResolveAndStatResult>> {
      self.0.resolve_and_stat(url, follow, ctx)
    }
    fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<cordis_fs::FsResult<ResolveAndStatResult>>> {
      self.0.resolve_and_stat_batch(urls, opts, ctx)
    }
    fn resolve_policy_url(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, Option<cordis_fs::FsResult<Url>>> {
      self.0.resolve_policy_url(url, ctx)
    }
  }

  let tmp = TempDir::new("explicit-op-ctx-fs");
  let base = std::fs::canonicalize(tmp.path()).unwrap();
  let inside = base.join("inside");
  let outside = base.join("outside");
  std::fs::create_dir_all(&inside).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let secret = outside.join("secret.txt");
  std::fs::write(&secret, b"OUTSIDE_SECRET").unwrap();

  // Multi-chunk file (> 256 KiB) to exercise LocalFs streamed read continuation across spawn.
  let big_payload = vec![b'A'; 300 * 1024];
  let big_file = inside.join("big.bin");
  std::fs::write(&big_file, &big_payload).unwrap();

  let escape_link = inside.join("escape.txt");
  symlink(&secret, &escape_link).unwrap();
  let escape_dir = inside.join("escape_dir");
  symlink(&outside, &escape_dir).unwrap();

  let root_fs = Fs::new();
  let _guard = root_fs.mount("file:", Arc::new(StagedLocalFs(LocalFs::new()))).unwrap();
  let fs = root_fs.with_intercept(FsIntercept::allow(dir_url(&inside).as_str(), FsPermissionSet::ALL)).unwrap();

  // 1. Streamed reads across tokio::spawn (in-root succeeds, escape fails closed).
  let fs1 = fs.clone();
  let big_url = file_url(&big_file);
  let esc_url = file_url(&escape_link);
  let big_expected = big_payload.clone();
  tokio::spawn(async move {
    let chunks: Vec<Vec<u8>> = fs1.file(big_url).unwrap().stream(None).unwrap().try_collect().await.unwrap();
    let combined: Vec<u8> = chunks.into_iter().flatten().collect();
    assert_eq!(combined, big_expected);

    let err = fs1.file(esc_url).unwrap().stream(None).unwrap().try_collect::<Vec<_>>().await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  })
  .await
  .unwrap();

  // 2. Staged writes across tokio::spawn (in-root succeeds, escape fails closed).
  let fs2 = fs.clone();
  let staged_ok = file_url(&inside.join("staged.txt"));
  let esc_url2 = file_url(&escape_link);
  tokio::spawn(async move {
    fs2.write_file(staged_ok, b"staged-ok".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
    let err = fs2.write_file(esc_url2, b"pwned".to_vec(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  })
  .await
  .unwrap();

  // 3. copy, rename, and resolve_and_stat_batch across tokio::spawn.
  let fs3 = fs.clone();
  let src_ok = file_url(&inside.join("staged.txt"));
  let copy_ok = file_url(&inside.join("copied.txt"));
  let ren_ok = file_url(&inside.join("renamed.txt"));
  let esc_url3 = file_url(&escape_link);
  let esc_dir_target = file_url(&escape_dir.join("pwn.txt"));
  tokio::spawn(async move {
    assert_eq!(fs3.copy(src_ok.clone(), copy_ok.clone()).await.unwrap(), 9);
    assert_eq!(fs3.copy(esc_url3.clone(), copy_ok.clone()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(fs3.copy(src_ok.clone(), esc_url3.clone()).await.unwrap_err().code, FsErrorCode::InterceptDenied);

    fs3.rename(copy_ok, ren_ok.clone()).await.unwrap();
    assert_eq!(fs3.rename(ren_ok.clone(), esc_dir_target).await.unwrap_err().code, FsErrorCode::InterceptDenied);

    let batch = fs3.resolve_and_stat_batch(&[ren_ok, esc_url3], StatOptions { follow: true }).await.unwrap();
    assert_eq!(batch.len(), 2);
    assert!(batch[0].is_ok());
    assert_eq!(batch[1].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
  })
  .await
  .unwrap();

  // 4. Policy requiring local confinement for a file:// URL whose confinement root has no valid local path fails closed.
  let remote_fs = root_fs.with_intercept(FsIntercept::allow("file://remote-host/share/", FsPermissionSet::READ)).unwrap();
  let remote_err = remote_fs.stat("file://remote-host/share/data.txt", StatOptions::default()).await.unwrap_err();
  assert_eq!(remote_err.code, FsErrorCode::InterceptDenied);

  assert_eq!(std::fs::read(&secret).unwrap(), b"OUTSIDE_SECRET");
  assert!(!outside.join("pwn.txt").exists());
  assert_eq!(std::fs::read(inside.join("renamed.txt")).unwrap(), b"staged-ok");
}

#[tokio::test]
async fn local_confined_symlink_and_read_link_canonicalize_parent_directory() {
  let base = TempDir::new("confined-symlink-parent-canon");
  let inside = base.path().join("inside");
  let outside = base.path().join("outside");
  std::fs::create_dir_all(inside.join("sub")).unwrap();
  std::fs::create_dir_all(inside.join("nested").join("dir")).unwrap();
  std::fs::write(inside.join("nested").join("sibling.txt"), b"ok").unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  // Upward in-root directory symlink: sub/a -> .. (resolves to confinement root at depth 0).
  symlink("..", inside.join("sub").join("a")).unwrap();
  // Downward in-root directory symlink: alias -> nested/dir (resolves to depth 2).
  symlink("nested/dir", inside.join("alias")).unwrap();

  let local = LocalFs::new();
  let ctx = OpContext::confined(&inside);

  // Direct confined symlink through upward parent symlink must fail closed and create nothing.
  let escape_via_upward = file_url(&inside.join("sub").join("a").join("escape"));
  let err = local.symlink("../outside".to_owned(), escape_via_upward.clone(), &ctx).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert!(std::fs::symlink_metadata(inside.join("escape")).is_err());

  // Plant an escaping symlink at <root>/escape -> ../outside and attempt read_link via sub/a/escape.
  symlink("../outside", inside.join("escape")).unwrap();
  let err = local.read_link(escape_via_upward, &ctx).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);

  // Legitimate in-root symlink creation and read_link through symlinked subdirectory succeed.
  let valid_via_alias = file_url(&inside.join("alias").join("link.txt"));
  local.symlink("../sibling.txt".to_owned(), valid_via_alias.clone(), &ctx).await.unwrap();
  assert_eq!(local.read_link(valid_via_alias, &ctx).await.unwrap(), "../sibling.txt");
  assert_eq!(std::fs::read(inside.join("nested").join("dir").join("link.txt")).unwrap(), b"ok");
}

#[tokio::test]
async fn local_scheme_policy_exclusive_write_rejects_dangling_and_existing_leaf_symlinks() {
  let base = TempDir::new("scheme-policy-excl-symlink");
  let root = base.path();
  let existing = root.join("existing.txt");
  let missing = root.join("missing.txt");
  std::fs::write(&existing, b"keep").unwrap();

  let dangling_link = root.join("dangling.txt");
  let live_link = root.join("live.txt");
  symlink(&missing, &dangling_link).unwrap();
  symlink(&existing, &live_link).unwrap();

  // Scheme-level policy without a directory confinement root bypasses `direct_root`.
  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let fs = base_fs.with_intercept(FsIntercept::allow("file:", FsPermissionSet::ALL)).unwrap();

  let excl = WriteOptions { exclusive: true, ..Default::default() };
  let err = fs.write_file(file_url(&dangling_link), b"nope".to_vec(), excl.clone()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::AlreadyExists);
  assert!(!missing.exists(), "exclusive write must not create dangling symlink target");

  let err = fs.write_file(file_url(&live_link), b"overwrite".to_vec(), excl).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::AlreadyExists);
  assert_eq!(std::fs::read(&existing).unwrap(), b"keep");

  // Non-exclusive write still follows the in-policy leaf symlink.
  fs.write_file(file_url(&live_link), b"updated".to_vec(), WriteOptions::default()).await.unwrap();
  assert_eq!(std::fs::read(&existing).unwrap(), b"updated");
}

#[tokio::test]
async fn local_confined_truncate_and_set_times_deny_escapes_and_redact_errors() {
  use cordis_fs::FileTimes;

  let base = TempDir::new("confined-truncate-set-times");
  let inside = base.path().join("inside");
  let outside = base.path().join("outside");
  std::fs::create_dir_all(&inside).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let in_file = inside.join("in.txt");
  let out_file = outside.join("secret.txt");
  std::fs::write(&in_file, b"inside-data").unwrap();
  std::fs::write(&out_file, b"outside-secret").unwrap();

  let escape_link = inside.join("escape.txt");
  symlink(&out_file, &escape_link).unwrap();
  let in_link = inside.join("in_link.txt");
  symlink("in.txt", &in_link).unwrap();

  let root_fs = Fs::new();
  let _guard = root_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let confined = root_fs.with_intercept(FsIntercept::allow(dir_url(&inside).as_str(), FsPermissionSet::ALL)).unwrap();
  let read_only = root_fs.with_intercept(FsIntercept::allow(dir_url(&inside).as_str(), FsPermissionSet::READ)).unwrap();

  // In-root operations (direct and via in-root symlink) succeed.
  confined.truncate(file_url(&in_link), 6).await.unwrap();
  assert_eq!(std::fs::read(&in_file).unwrap(), b"inside");
  confined.set_times(file_url(&in_link), FileTimes { accessed_ms: Some(1_700_000_000_000), modified_ms: Some(1_700_000_555_000) }).await.unwrap();
  assert_eq!(confined.stat(file_url(&in_file), StatOptions::default()).await.unwrap().mtime_ms, 1_700_000_555_000);

  // Out-of-root direct calls are denied with InterceptDenied.
  let out_url = file_url(&out_file);
  assert_eq!(confined.truncate(&out_url, 0).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.set_times(&out_url, FileTimes { accessed_ms: None, modified_ms: Some(1000) }).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // Symlink escape calls are denied with InterceptDenied and redacted (do not leak outside path).
  let esc_url = file_url(&escape_link);
  let trunc_err = confined.truncate(&esc_url, 0).await.unwrap_err();
  assert_eq!(trunc_err.code, FsErrorCode::InterceptDenied);
  assert!(!trunc_err.message.contains("outside"), "error message must not leak outside path: {}", trunc_err.message);
  assert_eq!(trunc_err.url().map(Url::as_str), Some(esc_url.as_str()));

  let times_err = confined.set_times(&esc_url, FileTimes { accessed_ms: None, modified_ms: Some(1000) }).await.unwrap_err();
  assert_eq!(times_err.code, FsErrorCode::InterceptDenied);
  assert!(!times_err.message.contains("outside"), "error message must not leak outside path: {}", times_err.message);
  assert_eq!(times_err.url().map(Url::as_str), Some(esc_url.as_str()));

  // Read-only policy denies truncate and set_times.
  assert_eq!(read_only.truncate(file_url(&in_file), 0).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(read_only.set_times(file_url(&in_file), FileTimes { accessed_ms: None, modified_ms: Some(1000) }).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // Outside file remains completely untouched.
  assert_eq!(std::fs::read(&out_file).unwrap(), b"outside-secret");
}

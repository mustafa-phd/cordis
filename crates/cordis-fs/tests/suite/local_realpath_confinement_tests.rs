use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use cordis_fs::local::LocalFs;
use cordis_fs::{BoxFuture, EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, FsResult, MountGuard, RealpathResult, ResolveAndStatResult, StatOptions, SupportedOps};
use url::Url;

use crate::common::TempDir;

fn dir_url(path: &Path) -> Url {
  Url::from_directory_path(path).expect("dir url")
}

fn file_url(path: &Path) -> Url {
  Url::from_file_path(path).expect("file url")
}

fn make_confined_fs(allowed_dir: &Path) -> (Fs, MountGuard) {
  let root = std::fs::canonicalize(allowed_dir).expect("canonicalize allowed_dir");
  let root_url = dir_url(&root);
  let base = Fs::new();
  let guard = base.mount("file:", Arc::new(LocalFs::new())).expect("mount LocalFs");
  let confined = base.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).expect("apply FsIntercept");
  (confined, guard)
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

  struct ModeRestore(PathBuf, u32);
  impl Drop for ModeRestore {
    fn drop(&mut self) {
      let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
    }
  }

  let uid_out = Command::new("id").arg("-u").output().expect("run id -u");
  assert!(uid_out.status.success(), "id -u failed");
  let uid: u32 = String::from_utf8_lossy(&uid_out.stdout).trim().parse().expect("parse uid");

  if uid == 0 && std::env::var_os("CORDIS_FS_UNPRIV_CHILD").is_none() {
    let exe = std::env::current_exe().expect("current_exe");
    let status = Command::new(exe)
      .args(["--exact", "local_realpath_confinement_tests::confined_realpath_does_not_leak_unreadable_host_path_permissions", "--nocapture"])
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
  struct CustomRealpathProvider;

  impl FsProvider for CustomRealpathProvider {
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { stat: true, realpath: true, ..SupportedOps::default() }
    }

    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
      Box::pin(async move {
        if url.path().ends_with("/escape") {
          Ok(RealpathResult { url: Url::parse("custom:///secret/target.txt").unwrap() })
        } else if url.path().ends_with("/leaking_err") {
          Err(FsError::new(FsErrorCode::NotADirectory, Some(Url::parse("custom:///secret/file/child").unwrap()), "not a dir custom:///secret/file/child"))
        } else {
          Ok(RealpathResult { url })
        }
      })
    }

    fn resolve_and_stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      Box::pin(async move { Ok(ResolveAndStatResult { url, stats: cordis_fs::Stats { entry_type: EntryType::File, size: 3, mtime_ms: 0, mode: None, ino: None, dev: None, version: None } }) })
    }
  }

  let fs = Fs::new();
  let _guard = fs.mount("custom:", Arc::new(CustomRealpathProvider)).unwrap();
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

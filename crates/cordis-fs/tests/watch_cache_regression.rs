#![forbid(unsafe_code)]
#![cfg(all(not(target_arch = "wasm32"), feature = "local"))]

#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

use common_temp_dir::TempDir;
use cordis_fs::{Fs, FsErrorCode, FsIntercept, FsPermissionSet, LocalFs};
use std::path::Path;
use std::sync::Arc;
use url::Url;

fn file_url(p: &Path) -> Url {
  Url::from_file_path(p).unwrap()
}

fn dir_url(p: &Path) -> Url {
  Url::from_directory_path(p).unwrap()
}

#[cfg(target_os = "linux")]
fn count_open_fds_matching(prefix: &Path) -> usize {
  let Ok(rd) = std::fs::read_dir("/proc/self/fd") else { return 0 };
  rd.flatten().filter_map(|e| std::fs::read_link(e.path()).ok()).filter(|target| target.starts_with(prefix) || target.to_string_lossy().contains(&*prefix.to_string_lossy())).count()
}

#[tokio::test]
async fn pinned_root_cache_recovers_after_invalidation_and_drops_evicted_fds() {
  let base = TempDir::new_canonical("fs-pinned-arc-swap");
  let root = base.join("root");
  std::fs::create_dir_all(&root).unwrap();
  std::fs::write(root.join("data.txt"), "v0").unwrap();

  let fs = Arc::new(Fs::new());
  let _mount = fs.mount("file:///", Arc::new(LocalFs::confined(&root))).unwrap();
  let data_url = file_url(&root.join("data.txt"));

  assert_eq!(fs.read_text(&data_url).await.unwrap(), "v0");
  #[cfg(target_os = "linux")]
  let baseline_fds = count_open_fds_matching(base.path());

  // 1. External rename + recreate triggers evict_if on the pinned slot and must drop the old CapDir fd.
  let moved = base.join("root_moved");
  std::fs::rename(&root, &moved).unwrap();
  std::fs::create_dir_all(&root).unwrap();
  std::fs::write(root.join("data.txt"), "v1").unwrap();
  assert_eq!(fs.read_text(&data_url).await.unwrap(), "v1");
  #[cfg(target_os = "linux")]
  assert_eq!(count_open_fds_matching(&moved), 0, "evicted pinned CapDir fd must drop immediately");

  // 2. Repeated remove/recreate cycles must repopulate the pinned slot without leaking file descriptors.
  for i in 2..42u32 {
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    let expected = format!("v{i}");
    std::fs::write(root.join("data.txt"), &expected).unwrap();
    assert_eq!(fs.read_text(&data_url).await.unwrap(), expected);
  }
  #[cfg(target_os = "linux")]
  {
    let after_fds = count_open_fds_matching(base.path());
    assert!(after_fds <= baseline_fds + 2, "pinned RootCache leaked fds across invalidation cycles (baseline={baseline_fds}, after={after_fds})");
  }

  // 3. Concurrent reopen after eviction must not clobber newly installed handles or fail.
  std::fs::remove_dir_all(&root).unwrap();
  std::fs::create_dir_all(&root).unwrap();
  std::fs::write(root.join("data.txt"), "concurrent").unwrap();
  let mut tasks = Vec::with_capacity(8);
  for _ in 0..8 {
    let fs_c = Arc::clone(&fs);
    let u = data_url.clone();
    tasks.push(tokio::spawn(async move { fs_c.read_text(&u).await.unwrap() }));
  }
  for t in tasks {
    assert_eq!(t.await.unwrap(), "concurrent");
  }
  #[cfg(target_os = "linux")]
  {
    let after_conc = count_open_fds_matching(base.path());
    assert!(after_conc <= baseline_fds + 2, "concurrent pinned reopen leaked fds (baseline={baseline_fds}, after_conc={after_conc})");
  }
}

#[cfg(unix)]
#[tokio::test]
async fn shared_parent_recreated_root_detects_subsequent_ancestor_symlink_swap() {
  use std::os::unix::fs::symlink;

  let base = TempDir::new_canonical("fs-shared-parent-swap");
  let outside = TempDir::new_canonical("fs-shared-parent-outside");
  std::fs::create_dir_all(outside.join("root_a")).unwrap();
  std::fs::write(outside.join("root_a/secret.txt"), "outside-secret").unwrap();

  let parent = base.join("parent");
  let root_a = parent.join("root_a");
  let root_b = parent.join("root_b");
  std::fs::create_dir_all(&root_a).unwrap();
  std::fs::create_dir_all(&root_b).unwrap();
  std::fs::write(root_a.join("a.txt"), "a1").unwrap();
  std::fs::write(root_b.join("b.txt"), "b1").unwrap();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let conf_a = fs.with_intercept(FsIntercept::allow(dir_url(&root_a).as_str(), FsPermissionSet::ALL)).unwrap();
  let conf_b = fs.with_intercept(FsIntercept::allow(dir_url(&root_b).as_str(), FsPermissionSet::ALL)).unwrap();

  // Cache both roots so they share the watched ancestor `parent`.
  assert_eq!(conf_a.read_text(&file_url(&root_a.join("a.txt"))).await.unwrap(), "a1");
  assert_eq!(conf_b.read_text(&file_url(&root_b.join("b.txt"))).await.unwrap(), "b1");

  // Rename shared parent while sibling `root_b` stays cached, then recreate `parent/root_a`.
  std::fs::rename(&parent, base.join("parent_old")).unwrap();
  std::fs::create_dir_all(&root_a).unwrap();
  std::fs::write(root_a.join("a.txt"), "a2").unwrap();

  // Reopen recreated `root_a`; hub must drain pending events and attach a live watch on recreated `parent`.
  assert_eq!(conf_a.read_text(&file_url(&root_a.join("a.txt"))).await.unwrap(), "a2");

  // Swap recreated `parent` with a symlink to `outside` and verify `conf_a` rejects operations.
  std::fs::rename(&parent, base.join("parent_old2")).unwrap();
  symlink(outside.path(), &parent).unwrap();
  assert_eq!(conf_a.read_text(&file_url(&root_a.join("secret.txt"))).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(conf_a.stat(&file_url(&root_a.join("secret.txt"))).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(unix)]
#[tokio::test]
async fn untouched_sibling_root_evicts_stale_handle_after_ancestor_rename() {
  use std::os::unix::fs::symlink;

  let base = TempDir::new_canonical("fs-sibling-evict");
  let outside = TempDir::new_canonical("fs-sibling-outside");
  std::fs::create_dir_all(outside.join("root_b")).unwrap();
  std::fs::write(outside.join("root_b/b.txt"), "evil").unwrap();

  let parent = base.join("parent");
  let root_a = parent.join("root_a");
  let root_b = parent.join("root_b");
  std::fs::create_dir_all(&root_a).unwrap();
  std::fs::create_dir_all(&root_b).unwrap();
  std::fs::write(root_a.join("a.txt"), "a1").unwrap();
  std::fs::write(root_b.join("b.txt"), "b1").unwrap();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let conf_a = fs.with_intercept(FsIntercept::allow(dir_url(&root_a).as_str(), FsPermissionSet::ALL)).unwrap();
  let conf_b = fs.with_intercept(FsIntercept::allow(dir_url(&root_b).as_str(), FsPermissionSet::ALL)).unwrap();

  assert_eq!(conf_a.read_text(&file_url(&root_a.join("a.txt"))).await.unwrap(), "a1");
  assert_eq!(conf_b.read_text(&file_url(&root_b.join("b.txt"))).await.unwrap(), "b1");

  // Rename shared parent and replace it with a symlink to `outside`.
  std::fs::rename(&parent, base.join("parent_old")).unwrap();
  symlink(outside.path(), &parent).unwrap();

  // Untouched sibling `root_b` must lose WATCH_ACTIVE, run dir_is_live, evict the stale root, and deny access.
  let err = conf_b.read_text(&file_url(&root_b.join("b.txt"))).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(conf_b.stat(&file_url(&root_b.join("b.txt"))).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(unix)]
#[tokio::test]
async fn healthy_sibling_mutations_keep_parent_watch_live_and_detect_later_swap() {
  use std::os::unix::fs::symlink;

  let base = TempDir::new_canonical("fs-healthy-sibling");
  let outside = TempDir::new_canonical("fs-healthy-outside");
  std::fs::create_dir_all(outside.join("root_a")).unwrap();
  std::fs::write(outside.join("root_a/a.txt"), "evil").unwrap();

  let parent = base.join("parent");
  let root_a = parent.join("root_a");
  std::fs::create_dir_all(&root_a).unwrap();
  std::fs::write(root_a.join("a.txt"), "ok").unwrap();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let conf_a = fs.with_intercept(FsIntercept::allow(dir_url(&root_a).as_str(), FsPermissionSet::ALL)).unwrap();

  assert_eq!(conf_a.read_text(&file_url(&root_a.join("a.txt"))).await.unwrap(), "ok");

  // Create and delete sibling files/dirs under the healthy parent directory.
  let sibling_file = parent.join("sibling.txt");
  let sibling_dir = parent.join("sibling_dir");
  std::fs::write(&sibling_file, "tmp").unwrap();
  std::fs::create_dir_all(&sibling_dir).unwrap();
  std::fs::remove_file(&sibling_file).unwrap();
  std::fs::remove_dir(&sibling_dir).unwrap();

  // Root remains valid and restores clean fast path.
  assert_eq!(conf_a.read_text(&file_url(&root_a.join("a.txt"))).await.unwrap(), "ok");

  // Subsequent symlink swap on `parent` is still detected because the parent watch stayed live.
  std::fs::rename(&parent, base.join("parent_old")).unwrap();
  symlink(outside.path(), &parent).unwrap();
  assert_eq!(conf_a.read_text(&file_url(&root_a.join("a.txt"))).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn pinned_root_cache_concurrent_reads_and_invalidations_recover_cleanly() {
  use std::sync::atomic::{AtomicBool, Ordering};

  let base = TempDir::new_canonical("fs-pinned-concurrent-race");
  let root = base.join("root");
  std::fs::create_dir_all(&root).unwrap();
  std::fs::write(root.join("data.txt"), "v0").unwrap();

  let fs = Arc::new(Fs::new());
  let _mount = fs.mount("file:///", Arc::new(LocalFs::confined(&root))).unwrap();
  let data_url = file_url(&root.join("data.txt"));
  let sub_url = dir_url(&root.join("sub"));

  assert_eq!(fs.read_text(&data_url).await.unwrap(), "v0");
  #[cfg(target_os = "linux")]
  let baseline_fds = count_open_fds_matching(base.path());

  let done = Arc::new(AtomicBool::new(false));
  let mut readers = Vec::with_capacity(6);
  for _ in 0..6 {
    let fs_c = Arc::clone(&fs);
    let url_c = data_url.clone();
    let done_c = Arc::clone(&done);
    readers.push(tokio::spawn(async move {
      let mut ok_reads = 0usize;
      while !done_c.load(Ordering::Acquire) {
        if let Ok(text) = fs_c.read_text(&url_c).await {
          assert!(text.starts_with('v'), "unexpected payload: {text}");
          ok_reads += 1;
        }
        tokio::task::yield_now().await;
      }
      ok_reads
    }));
  }

  for i in 1..40u32 {
    let moved = base.join(format!("root_old_{i}"));
    std::fs::rename(&root, &moved).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("data.txt"), format!("v{i}")).unwrap();
    let _ = fs.mkdir_all(&sub_url).await;
    let _ = fs.remove_all(&sub_url).await;
    std::fs::remove_dir_all(&moved).unwrap();
  }

  done.store(true, Ordering::Release);
  for r in readers {
    r.await.unwrap();
  }

  // Final read must recover cleanly onto the live root without leaking fds.
  std::fs::write(root.join("data.txt"), "v-final").unwrap();
  assert_eq!(fs.read_text(&data_url).await.unwrap(), "v-final");
  assert_eq!(fs.read_text(&data_url).await.unwrap(), "v-final");
  #[cfg(target_os = "linux")]
  {
    let after_fds = count_open_fds_matching(base.path());
    assert!(after_fds <= baseline_fds + 2, "concurrent pinned cache race leaked fds (baseline={baseline_fds}, after={after_fds})");
  }
}

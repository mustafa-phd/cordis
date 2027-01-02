use crate::common::{WatchHarness, dir_url, file_url, wait_until, watch_hub_lock};
use crate::common_temp_dir::TempDir;
use cordis_fs::{Fs, FsErrorCode, FsIntercept, FsPermissionSet, LocalFs, WatchEventKind, WatchOptions};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::sync::Arc;

#[cfg(target_os = "linux")]
fn count_open_fds_matching(prefix: &Path) -> usize {
  let Ok(rd) = std::fs::read_dir("/proc/self/fd") else { return 0 };
  rd.flatten().filter_map(|e| std::fs::read_link(e.path()).ok()).filter(|target| target.starts_with(prefix) || target.to_string_lossy().contains(&*prefix.to_string_lossy())).count()
}

#[cfg(target_os = "linux")]
fn count_inotify_fds() -> usize {
  let Ok(rd) = std::fs::read_dir("/proc/self/fd") else { return 0 };
  rd.flatten().filter_map(|e| std::fs::read_link(e.path()).ok()).filter(|target| target.to_string_lossy() == "anon_inode:inotify").count()
}

#[cfg(target_os = "linux")]
fn count_root_watch_threads() -> usize {
  let Ok(rd) = std::fs::read_dir("/proc/self/task") else { return 0 };
  rd.flatten().filter(|e| std::fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim() == "cordis-fs-root")).count()
}

#[tokio::test]
async fn pinned_root_cache_recovers_after_invalidation_and_drops_evicted_fds() {
  let _hub_guard = watch_hub_lock().read().await;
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
  wait_until("pinned root rename -> v1", || async { fs.read_text(&data_url).await.ok().as_deref() == Some("v1") }).await;
  #[cfg(target_os = "linux")]
  assert_eq!(count_open_fds_matching(&moved), 0, "evicted pinned CapDir fd must drop immediately");

  // 2. Repeated remove/recreate cycles must repopulate the pinned slot without leaking file descriptors.
  for i in 2..42u32 {
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    let expected = format!("v{i}");
    std::fs::write(root.join("data.txt"), &expected).unwrap();
    wait_until("pinned root recreate", || async { fs.read_text(&data_url).await.ok().as_deref() == Some(expected.as_str()) }).await;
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
  wait_until("pinned root concurrent prep", || async { fs.read_text(&data_url).await.ok().as_deref() == Some("concurrent") }).await;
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
  let _hub_guard = watch_hub_lock().read().await;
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
  let a_url = file_url(&root_a.join("a.txt"));
  wait_until("recreated root_a -> a2", || async { conf_a.read_text(&a_url).await.ok().as_deref() == Some("a2") }).await;

  // Swap recreated `parent` with a symlink to `outside` and verify `conf_a` rejects operations.
  std::fs::rename(&parent, base.join("parent_old2")).unwrap();
  symlink(outside.path(), &parent).unwrap();
  let secret_url = file_url(&root_a.join("secret.txt"));
  wait_until("swapped parent -> InterceptDenied", || async { conf_a.read_text(&secret_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
  assert_eq!(conf_a.stat(&secret_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(unix)]
#[tokio::test]
async fn untouched_sibling_root_evicts_stale_handle_after_ancestor_rename() {
  let _hub_guard = watch_hub_lock().read().await;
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
  let b_url = file_url(&root_b.join("b.txt"));
  wait_until("untouched sibling -> InterceptDenied", || async { conf_b.read_text(&b_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
  assert_eq!(conf_b.stat(&b_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(unix)]
#[tokio::test]
async fn healthy_sibling_mutations_keep_parent_watch_live_and_detect_later_swap() {
  let _hub_guard = watch_hub_lock().read().await;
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
  let a_url = file_url(&root_a.join("a.txt"));
  wait_until("healthy sibling later swap -> InterceptDenied", || async { conf_a.read_text(&a_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
}

#[tokio::test]
async fn pinned_root_cache_concurrent_reads_and_invalidations_recover_cleanly() {
  let _hub_guard = watch_hub_lock().read().await;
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
    let tmp = root.join(format!(".data.{i}.tmp"));
    std::fs::write(&tmp, format!("v{i}")).unwrap();
    std::fs::rename(&tmp, root.join("data.txt")).unwrap();
    let _ = fs.mkdir_all(&sub_url).await;
    let _ = fs.remove_all(&sub_url).await;
    std::fs::remove_dir_all(&moved).unwrap();
  }

  done.store(true, Ordering::Release);
  let mut total_ok_reads = 0usize;
  for r in readers {
    total_ok_reads += r.await.unwrap();
  }
  assert!(total_ok_reads > 0, "expected concurrent readers to complete at least one successful read during root rotation");

  // Final read must recover cleanly onto the live root without leaking fds.
  let tmp_final = root.join(".data.final.tmp");
  std::fs::write(&tmp_final, "v-final").unwrap();
  std::fs::rename(&tmp_final, root.join("data.txt")).unwrap();
  wait_until("concurrent pinned -> v-final", || async { fs.read_text(&data_url).await.ok().as_deref() == Some("v-final") }).await;
  assert_eq!(fs.read_text(&data_url).await.unwrap(), "v-final");
  #[cfg(target_os = "linux")]
  {
    let after_fds = count_open_fds_matching(base.path());
    assert!(after_fds <= baseline_fds + 2, "concurrent pinned cache race leaked fds (baseline={baseline_fds}, after={after_fds})");
  }
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_confined_reads_and_eviction_churn_never_resurrect_detached_watch() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::os::unix::fs::symlink;
  use std::sync::atomic::{AtomicBool, Ordering};

  let base = TempDir::new_canonical("fs-concurrent-detach-swap");
  let outside = TempDir::new_canonical("fs-concurrent-detach-out");
  std::fs::write(outside.join("data.txt"), "outside-secret").unwrap();

  let target = base.join("target");
  std::fs::create_dir_all(&target).unwrap();
  std::fs::write(target.join("data.txt"), "inside-ok").unwrap();
  for i in 0..270 {
    let sub = base.join(format!("churn_{i:03}"));
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("f.txt"), "c").unwrap();
  }

  let fs = Arc::new(Fs::new());
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let target_fs = Arc::new(fs.with_intercept(FsIntercept::allow(dir_url(&target).as_str(), FsPermissionSet::READ)).unwrap());
  let data_url = file_url(&target.join("data.txt"));
  assert_eq!(target_fs.read_text(&data_url).await.unwrap(), "inside-ok");

  let done = Arc::new(AtomicBool::new(false));
  let mut readers = Vec::with_capacity(6);
  for _ in 0..6 {
    let rfs = Arc::clone(&target_fs);
    let url = data_url.clone();
    let flag = Arc::clone(&done);
    readers.push(tokio::spawn(async move {
      while !flag.load(Ordering::Acquire) {
        match rfs.read_text(&url).await {
          Ok(text) => assert_eq!(text, "inside-ok", "leaked outside content during concurrent reads"),
          Err(e) => assert!(matches!(e.code, FsErrorCode::InterceptDenied | FsErrorCode::NotFound), "unexpected error: {e:?}"),
        }
        tokio::task::yield_now().await;
      }
    }));
  }

  // Churn >256 sibling roots to force RootCache evictions + detach_watch() while readers are active.
  for i in 0..270 {
    let sub = base.join(format!("churn_{i:03}"));
    let scoped = fs.with_intercept(FsIntercept::allow(dir_url(&sub).as_str(), FsPermissionSet::READ)).unwrap();
    assert_eq!(scoped.read_text(&file_url(&sub.join("f.txt"))).await.unwrap(), "c");
  }

  // Swap target with a symlink to outside while readers are still running.
  std::fs::rename(&target, base.join("target_bak")).unwrap();
  symlink(outside.path(), &target).unwrap();

  wait_until("concurrent swap -> InterceptDenied", || async { target_fs.read_text(&data_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;

  done.store(true, Ordering::Release);
  for r in readers {
    r.await.unwrap();
  }
  assert_eq!(target_fs.read_text(&data_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(unix)]
#[tokio::test]
async fn indexed_clock_ring_eviction_and_trie_descendant_invalidation_under_high_churn() {
  let _hub_guard = watch_hub_lock().read().await;
  let tmp = TempDir::new_canonical("watch-cache-o1-ring-trie");
  let base = tmp.path();
  let branch = base.join("branch");
  let outside = TempDir::new_canonical("watch-cache-o1-outside");
  std::fs::write(outside.path().join("f.txt"), "outside-secret").unwrap();

  for i in 0..300 {
    let sub = branch.join(format!("sub_{i:03}"));
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("f.txt"), format!("v1-{i}")).unwrap();
  }

  let fs = Fs::new();
  let _mount = fs.mount("file://", Arc::new(LocalFs::new())).unwrap();

  // Populate >256 confined roots under branch/ to exercise O(1) clock-ring eviction and WatchRegistry ID churn.
  for i in 0..300 {
    let sub = branch.join(format!("sub_{i:03}"));
    let scoped = fs.with_intercept(FsIntercept::allow(dir_url(&sub).as_str(), FsPermissionSet::READ)).unwrap();
    assert_eq!(scoped.read_text(&file_url(&sub.join("f.txt"))).await.unwrap(), format!("v1-{i}"));
  }

  // Touch a hot subset so referenced bits are exercised in the clock ring, then evict more roots.
  for i in 260..280 {
    let sub = branch.join(format!("sub_{i:03}"));
    let scoped = fs.with_intercept(FsIntercept::allow(dir_url(&sub).as_str(), FsPermissionSet::READ)).unwrap();
    assert_eq!(scoped.read_text(&file_url(&sub.join("f.txt"))).await.unwrap(), format!("v1-{i}"));
  }

  // Rename ancestor `branch` -> `branch_old` and replace `branch` with a symlink to `outside`.
  // PathTrie descendant invalidation in RootWatchHub and RootCache must detach/evict all cached descendants.
  let moved = base.join("branch_old");
  std::fs::rename(&branch, &moved).unwrap();
  std::os::unix::fs::symlink(outside.path(), &branch).unwrap();

  let probe_sub = branch.join("sub_275");
  let probe_fs = fs.with_intercept(FsIntercept::allow(dir_url(&probe_sub).as_str(), FsPermissionSet::READ)).unwrap();
  let probe_file = file_url(&probe_sub.join("f.txt"));
  wait_until("ancestor swap invalidates cached descendant", || async { probe_fs.read_text(&probe_file).await.is_err_and(|e| matches!(e.code, FsErrorCode::InterceptDenied | FsErrorCode::NotFound)) })
    .await;

  // Also verify Fs::rename triggers RootCache::invalidate_path via PathTrie on nested cached roots.
  std::fs::remove_file(&branch).unwrap();
  std::fs::rename(&moved, &branch).unwrap();
  let sub_keep = branch.join("sub_290");
  let scoped_keep = fs.with_intercept(FsIntercept::allow(dir_url(&sub_keep).as_str(), FsPermissionSet::READ)).unwrap();
  assert_eq!(scoped_keep.read_text(&file_url(&sub_keep.join("f.txt"))).await.unwrap(), "v1-290");

  fs.rename(dir_url(&branch), dir_url(&base.join("branch_renamed"))).await.unwrap();
  let err = scoped_keep.read_text(&file_url(&sub_keep.join("f.txt"))).await.unwrap_err();
  let err_lower = err.to_string().to_ascii_lowercase();
  assert!(err_lower.contains("not found") || err_lower.contains("no such file") || err_lower.contains("denied") || err_lower.contains("missing"), "unexpected post-rename read error: {err}");
}

#[tokio::test]
async fn global_root_watch_hub_shares_single_inotify_across_200_confined_roots_and_cleans_up() {
  let _hub_guard = watch_hub_lock().write().await;

  #[cfg(target_os = "linux")]
  let baseline_watches = crate::common::count_inotify_watches();
  #[cfg(target_os = "linux")]
  let baseline_fds = count_inotify_fds();

  let base = TempDir::new_canonical("fs-global-root-hub-200");
  let watch_dir = base.join("watched");
  std::fs::create_dir_all(&watch_dir).unwrap();

  let mut instances = Vec::with_capacity(200);
  for i in 0..200usize {
    let root = base.join(format!("group_{:02}/tenant_{i:03}", i / 20));
    std::fs::create_dir_all(&root).unwrap();
    let payload = format!("tenant-{i}");
    std::fs::write(root.join("data.txt"), &payload).unwrap();

    let fs = Fs::new();
    let mount = fs.mount("file:///", Arc::new(LocalFs::confined(&root))).unwrap();
    let data_url = file_url(&root.join("data.txt"));
    assert_eq!(fs.read_text(&data_url).await.unwrap(), payload);
    instances.push((fs, mount, root, data_url));
  }

  // Start LocalWatchHub watchers alongside 200 active confined LocalFs instances (no EMFILE).
  let watch_fs = Fs::new();
  let watch_mount = watch_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let mut harness = WatchHarness::start_exclusive(&watch_fs, &dir_url(&watch_dir), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  std::fs::write(watch_dir.join("probe.txt"), "ok").unwrap();
  let ev = harness.expect(WatchEventKind::Create, "/probe.txt").await;
  assert!(ev.is_file());

  #[cfg(target_os = "linux")]
  {
    assert_eq!(count_root_watch_threads(), 1, "expected exactly 1 process-global cordis-fs-root thread for 200 confined LocalFs instances");
    assert!(count_inotify_fds() <= 2, "expected at most 2 inotify fds (1 RootWatchHub + 1 LocalWatchHub), got {}", count_inotify_fds());
  }

  // Ancestor rename invalidation (and symlink swap on Unix).
  let group_0 = base.join("group_00");
  let group_0_moved = base.join("group_00_moved");
  std::fs::rename(&group_0, &group_0_moved).unwrap();
  #[cfg(unix)]
  {
    let outside = TempDir::new_canonical("fs-global-root-hub-outside");
    std::fs::create_dir_all(outside.join("tenant_000")).unwrap();
    std::fs::write(outside.join("tenant_000/data.txt"), "outside-secret").unwrap();
    std::os::unix::fs::symlink(outside.path(), &group_0).unwrap();
    let (ref fs_0, _, _, ref url_0) = instances[0];
    wait_until("ancestor rename + symlink swap invalidates confined root", || async { fs_0.read_text(url_0).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
    assert_eq!(fs_0.stat(url_0).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  }
  #[cfg(not(unix))]
  {
    let (ref fs_0, _, _, ref url_0) = instances[0];
    wait_until("ancestor rename invalidates confined root", || async { fs_0.read_text(url_0).await.is_err_and(|e| matches!(e.code, FsErrorCode::InterceptDenied | FsErrorCode::NotFound)) }).await;
  }

  // Ancestor delete invalidation and clean recovery after recreation.
  let group_1 = base.join("group_01");
  std::fs::remove_dir_all(&group_1).unwrap();
  let (ref fs_20, _, ref root_20, ref url_20) = instances[20];
  wait_until("ancestor delete invalidates confined root", || async { fs_20.read_text(url_20).await.is_err_and(|e| matches!(e.code, FsErrorCode::InterceptDenied | FsErrorCode::NotFound)) }).await;
  std::fs::create_dir_all(root_20).unwrap();
  std::fs::write(root_20.join("data.txt"), "recreated-20").unwrap();
  wait_until("recreated ancestor recovers confined root", || async { fs_20.read_text(url_20).await.ok().as_deref() == Some("recreated-20") }).await;

  // Dispose watchers and drop all 200 confined LocalFs instances; verify watches and fds do not leak.
  harness.dispose();
  drop(watch_mount);
  drop(watch_fs);
  drop(instances);

  #[cfg(target_os = "linux")]
  wait_until("confined root watches released after drop", || async { crate::common::count_inotify_watches() <= baseline_watches && count_inotify_fds() <= baseline_fds.max(1) }).await;
}

#[cfg(target_os = "linux")]
#[ignore = "invoked by global_root_watch_hub_closes_inotify_fd_synchronously_on_last_drop"]
#[tokio::test]
async fn global_root_watch_hub_zero_fd_child_helper() {
  let _hub_guard = watch_hub_lock().read().await;
  assert!(std::env::var_os("CORDIS_FS_ROOT_HUB_FD_CHILD").is_some(), "global_root_watch_hub_zero_fd_child_helper requires CORDIS_FS_ROOT_HUB_FD_CHILD=1");
  assert_eq!(count_root_watch_threads(), 0, "expected 0 cordis-fs-root threads initially");
  assert_eq!(count_inotify_fds(), 0, "expected 0 inotify fds initially");

  let base = TempDir::new_canonical("fs-global-root-hub-fd-child");
  let mut instances = Vec::with_capacity(200);
  for i in 0..200usize {
    let root = base.join(format!("r_{i:03}"));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("f.txt"), "ok").unwrap();
    let fs = Fs::new();
    let mount = fs.mount("file:///", Arc::new(LocalFs::confined(&root))).unwrap();
    assert_eq!(fs.read_text(&file_url(&root.join("f.txt"))).await.unwrap(), "ok");
    instances.push((fs, mount));
  }

  assert_eq!(count_root_watch_threads(), 1, "expected exactly 1 cordis-fs-root thread for 200 confined roots");
  assert_eq!(count_inotify_fds(), 1, "expected exactly 1 confinement inotify fd for 200 confined roots");

  // Dropping the last confined LocalFs must synchronously join the reader thread and close the inotify fd.
  drop(instances);
  assert_eq!(count_root_watch_threads(), 0, "cordis-fs-root thread must exit synchronously on last drop");
  assert_eq!(count_inotify_fds(), 0, "confinement inotify fd must close synchronously on last drop");
}

#[cfg(target_os = "linux")]
#[test]
fn global_root_watch_hub_closes_inotify_fd_synchronously_on_last_drop() {
  let exe = std::env::current_exe().expect("current_exe");
  let output = std::process::Command::new(exe)
    .env("CORDIS_FS_ROOT_HUB_FD_CHILD", "1")
    .args(["--exact", "watch_cache_regression::global_root_watch_hub_zero_fd_child_helper", "--ignored", "--nocapture"])
    .output()
    .expect("spawn child test");
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "isolated fd cleanup child failed:\nstdout:\n{stdout}\nstderr:\n{stderr}");
  assert!(stdout.contains("1 passed"), "isolated fd cleanup child did not execute target test (expected '1 passed'):\nstdout:\n{stdout}\nstderr:\n{stderr}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_root_watcher_tracks_multiple_aliased_paths_per_wd() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::os::unix::fs::symlink;

  let base = TempDir::new_canonical("fs-linux-multipath-wd");
  let outside = TempDir::new_canonical("fs-linux-multipath-outside");
  std::fs::write(outside.join("data.txt"), "outside-secret").unwrap();

  // Case 1: Two confined roots share the same inode/wd via an aliased CurDir path;
  // dropping the second alias must not remove the shared kernel wd for the surviving root.
  let root = base.join("root");
  std::fs::create_dir_all(&root).unwrap();
  std::fs::write(root.join("data.txt"), "inside-ok").unwrap();
  let root_alias = base.join(".").join("root");

  let fs_surviving = Fs::new();
  let _mount_surviving = fs_surviving.mount("file:///", Arc::new(LocalFs::confined(&root))).unwrap();
  let fs_alias = Fs::new();
  let mount_alias = fs_alias.mount("file:///", Arc::new(LocalFs::confined(&root_alias))).unwrap();

  let data_url = file_url(&root.join("data.txt"));
  assert_eq!(fs_surviving.read_text(&data_url).await.unwrap(), "inside-ok");
  assert_eq!(fs_alias.read_text(&data_url).await.unwrap(), "inside-ok");

  // Drop the alias root; surviving root's kernel watch must stay alive.
  drop(mount_alias);
  drop(fs_alias);

  // Swap the directory with a symlink to `outside` and verify surviving root invalidates.
  std::fs::rename(&root, base.join("root_moved")).unwrap();
  symlink(outside.path(), &root).unwrap();
  wait_until("surviving root invalidates after alias drop", || async { fs_surviving.read_text(&data_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
  assert_eq!(fs_surviving.stat(&data_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // Case 2: While both aliased roots are live, an event on the shared wd fans out to both.
  let root2 = base.join("root2");
  std::fs::create_dir_all(&root2).unwrap();
  std::fs::write(root2.join("data.txt"), "inside-2").unwrap();
  let root2_alias = base.join(".").join("root2");

  let fs_a = Fs::new();
  let _mount_a = fs_a.mount("file:///", Arc::new(LocalFs::confined(&root2))).unwrap();
  let fs_b = Fs::new();
  let _mount_b = fs_b.mount("file:///", Arc::new(LocalFs::confined(&root2_alias))).unwrap();

  let data2_url = file_url(&root2.join("data.txt"));
  assert_eq!(fs_a.read_text(&data2_url).await.unwrap(), "inside-2");
  assert_eq!(fs_b.read_text(&data2_url).await.unwrap(), "inside-2");

  std::fs::rename(&root2, base.join("root2_moved")).unwrap();
  symlink(outside.path(), &root2).unwrap();
  wait_until("alias A invalidates on shared wd event", || async { fs_a.read_text(&data2_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
  wait_until("alias B invalidates on shared wd event", || async { fs_b.read_text(&data2_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_ancestor_rename_and_symlink_swap_during_registration_never_arms_stale_watch() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::os::unix::fs::symlink;
  use tokio::sync::Barrier;

  let base = TempDir::new_canonical("fs-reg-toctou-swap");
  let outside = TempDir::new_canonical("fs-reg-toctou-outside");
  let parent = base.join("parent");
  const WORKERS: usize = 6;
  const ROUNDS: usize = 16;

  for round in 0..ROUNDS {
    for w in 0..WORKERS {
      let rel = format!("mid_{round}/root_{w}");
      std::fs::create_dir_all(parent.join(&rel)).unwrap();
      std::fs::write(parent.join(&rel).join("data.txt"), "inside-ok").unwrap();
      std::fs::create_dir_all(outside.join(&rel)).unwrap();
      std::fs::write(outside.join(&rel).join("data.txt"), "outside-secret").unwrap();
    }

    // Pre-register a sibling so `parent` is already in `live_watches` before the race.
    let anchor_dir = parent.join(format!("mid_{round}/anchor"));
    std::fs::create_dir_all(&anchor_dir).unwrap();
    std::fs::write(anchor_dir.join("a.txt"), "anchor").unwrap();
    let anchor_fs = Fs::new();
    let _anchor_mount = anchor_fs.mount("file:///", Arc::new(LocalFs::confined(&anchor_dir))).unwrap();
    assert_eq!(anchor_fs.read_text(&file_url(&anchor_dir.join("a.txt"))).await.unwrap(), "anchor");

    let barrier = Arc::new(Barrier::new(WORKERS + 1));
    let mut handles = Vec::with_capacity(WORKERS);
    for w in 0..WORKERS {
      let root = parent.join(format!("mid_{round}/root_{w}"));
      let data_url = file_url(&root.join("data.txt"));
      let fs = Arc::new(Fs::new());
      let mount = fs.mount("file:///", Arc::new(LocalFs::confined(&root))).unwrap();
      let b = Arc::clone(&barrier);
      handles.push(tokio::spawn(async move {
        b.wait().await;
        match fs.read_text(&data_url).await {
          Ok(text) => assert_eq!(text, "inside-ok", "leaked outside content during registration race"),
          Err(e) => assert!(matches!(e.code, FsErrorCode::InterceptDenied | FsErrorCode::NotFound), "unexpected error: {e:?}"),
        }
        (fs, mount, data_url)
      }));
    }

    let moved = base.join(format!("parent_moved_{round}"));
    let p_clone = parent.clone();
    let o_clone = outside.path().to_path_buf();
    let m_clone = moved.clone();
    barrier.wait().await;
    tokio::task::spawn_blocking(move || {
      std::fs::rename(&p_clone, &m_clone).unwrap();
      symlink(&o_clone, &p_clone).unwrap();
    })
    .await
    .unwrap();

    let mut confined = Vec::with_capacity(WORKERS);
    for h in handles {
      confined.push(h.await.unwrap());
    }

    // Every confined handle registered during the race must reject reads/stats after the swap (no stale WATCH_ACTIVE).
    for (fs, _mount, data_url) in &confined {
      wait_until("race-registered handle rejects swapped ancestor", || async { fs.read_text(data_url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
      assert_eq!(fs.stat(data_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    }

    drop(confined);
    drop(_anchor_mount);
    drop(anchor_fs);
    std::fs::remove_file(&parent).unwrap();
    std::fs::remove_dir_all(&moved).unwrap();
  }
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_root_registration_and_parent_recreation_recovers_and_detects_subsequent_swap() {
  let _hub_guard = watch_hub_lock().read().await;
  use std::os::unix::fs::symlink;
  use std::sync::atomic::{AtomicBool, Ordering};

  let base = TempDir::new_canonical("fs-reg-toctou-recover");
  let outside = TempDir::new_canonical("fs-reg-toctou-recover-out");
  let parent = base.join("parent");
  const ROOTS: usize = 4;

  let mut mounts = Vec::with_capacity(ROOTS);
  for i in 0..ROOTS {
    let root = parent.join(format!("root_{i}"));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("data.txt"), "v0").unwrap();
    std::fs::create_dir_all(outside.join(format!("root_{i}"))).unwrap();
    std::fs::write(outside.join(format!("root_{i}/data.txt")), "outside-secret").unwrap();

    let fs = Arc::new(Fs::new());
    let mount = fs.mount("file:///", Arc::new(LocalFs::confined(&root))).unwrap();
    let url = file_url(&root.join("data.txt"));
    assert_eq!(fs.read_text(&url).await.unwrap(), "v0");
    mounts.push((fs, mount, root, url));
  }

  let done = Arc::new(AtomicBool::new(false));
  let mut readers = Vec::with_capacity(ROOTS);
  for (fs, _, _, url) in &mounts {
    let fs_c = Arc::clone(fs);
    let url_c = url.clone();
    let done_c = Arc::clone(&done);
    readers.push(tokio::spawn(async move {
      while !done_c.load(Ordering::Acquire) {
        match fs_c.read_text(&url_c).await {
          Ok(text) => assert!(text.starts_with('v'), "unexpected payload: {text}"),
          Err(e) => assert!(matches!(e.code, FsErrorCode::InterceptDenied | FsErrorCode::NotFound), "unexpected error: {e:?}"),
        }
        tokio::task::yield_now().await;
      }
    }));
  }

  for round in 1..20u32 {
    let staged = base.join(format!("parent_next_{round}"));
    for i in 0..ROOTS {
      let root = staged.join(format!("root_{i}"));
      std::fs::create_dir_all(&root).unwrap();
      std::fs::write(root.join("data.txt"), format!("v{round}")).unwrap();
    }
    let moved = base.join(format!("parent_old_{round}"));
    std::fs::rename(&parent, &moved).unwrap();
    std::fs::rename(&staged, &parent).unwrap();
    std::fs::remove_dir_all(&moved).unwrap();
    tokio::task::yield_now().await;
  }

  done.store(true, Ordering::Release);
  for r in readers {
    r.await.unwrap();
  }

  // All confined roots must recover cleanly onto the recreated parent.
  for (fs, _, root, url) in &mounts {
    std::fs::write(root.join("data.txt"), "v-recovered").unwrap();
    wait_until("recreated parent recovers confined root", || async { fs.read_text(url).await.ok().as_deref() == Some("v-recovered") }).await;
  }

  // Subsequent symlink swap on the recreated parent must invalidate every root.
  let final_moved = base.join("parent_final_moved");
  std::fs::rename(&parent, &final_moved).unwrap();
  symlink(outside.path(), &parent).unwrap();
  for (fs, _, _, url) in &mounts {
    wait_until("post-recovery symlink swap -> InterceptDenied", || async { fs.read_text(url).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
    assert_eq!(fs.stat(url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  }
}

#[tokio::test]
async fn unrelated_sibling_deletions_preserve_concurrent_watch_registration_while_tracked_deletions_invalidate() {
  let _hub_guard = watch_hub_lock().write().await;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  let base = TempDir::new_canonical("fs-unrelated-sibling-epoch");
  let parent = base.join("parent");
  let anchor = parent.join("anchor");
  std::fs::create_dir_all(&anchor).unwrap();
  std::fs::write(anchor.join("a.txt"), "anchor").unwrap();

  let anchor_fs = Fs::new();
  let _anchor_mount = anchor_fs.mount("file:///", Arc::new(LocalFs::confined(&anchor))).unwrap();
  assert_eq!(anchor_fs.read_text(&file_url(&anchor.join("a.txt"))).await.unwrap(), "anchor");

  #[cfg(target_os = "linux")]
  let baseline_watches = crate::common::count_inotify_watches();

  const ROOTS: usize = 32;
  let mut root_dirs = Vec::with_capacity(ROOTS);
  for i in 0..ROOTS {
    let root = parent.join(format!("root_{i:02}"));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("data.txt"), format!("ok-{i}")).unwrap();
    root_dirs.push(root);
  }

  let done = Arc::new(AtomicBool::new(false));
  let churn_ops = Arc::new(AtomicUsize::new(0));
  let done_churn = Arc::clone(&done);
  let ops_churn = Arc::clone(&churn_ops);
  let parent_churn = parent.clone();
  let churn = tokio::task::spawn_blocking(move || {
    let mut seq = 0u64;
    while !done_churn.load(Ordering::Acquire) {
      let a = parent_churn.join(format!("unrelated_a_{seq}"));
      let b = parent_churn.join(format!("unrelated_b_{seq}"));
      std::fs::create_dir(&a).unwrap();
      std::fs::rename(&a, &b).unwrap();
      std::fs::remove_dir(&b).unwrap();
      seq = seq.wrapping_add(1);
      ops_churn.fetch_add(1, Ordering::Release);
    }
  });

  wait_until("sibling churn started", || async { churn_ops.load(Ordering::Acquire) > 0 }).await;

  let mut mounts = Vec::with_capacity(ROOTS);
  for (i, root) in root_dirs.iter().enumerate() {
    let fs = Fs::new();
    let mount = fs.mount("file:///", Arc::new(LocalFs::confined(root))).unwrap();
    let url = file_url(&root.join("data.txt"));
    assert_eq!(fs.read_text(&url).await.unwrap(), format!("ok-{i}"));
    mounts.push((fs, mount, root.clone(), url));
  }

  done.store(true, Ordering::Release);
  churn.await.unwrap();

  #[cfg(target_os = "linux")]
  assert_eq!(crate::common::count_inotify_watches(), baseline_watches + ROOTS, "unrelated sibling deletions must not abort concurrent RootWatchHub::register");

  // Tracked root deletion must still invalidate and detach its watch.
  let (ref fs_0, _, ref root_0, ref url_0) = mounts[0];
  std::fs::remove_dir_all(root_0).unwrap();
  wait_until("tracked root deletion invalidates confined root", || async { fs_0.read_text(url_0).await.is_err_and(|e| matches!(e.code, FsErrorCode::InterceptDenied | FsErrorCode::NotFound)) }).await;

  // Tracked ancestor rename/swap must still invalidate remaining roots.
  let moved = base.join("parent_moved");
  std::fs::rename(&parent, &moved).unwrap();
  #[cfg(unix)]
  {
    let outside = TempDir::new_canonical("fs-unrelated-sibling-outside");
    std::fs::create_dir_all(outside.join("root_01")).unwrap();
    std::fs::write(outside.join("root_01/data.txt"), "outside-secret").unwrap();
    std::os::unix::fs::symlink(outside.path(), &parent).unwrap();
    let (ref fs_1, _, _, ref url_1) = mounts[1];
    wait_until("tracked ancestor swap invalidates confined root", || async { fs_1.read_text(url_1).await.is_err_and(|e| e.code == FsErrorCode::InterceptDenied) }).await;
    assert_eq!(fs_1.stat(url_1).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  }
  #[cfg(not(unix))]
  {
    let (ref fs_1, _, _, ref url_1) = mounts[1];
    wait_until("tracked ancestor rename invalidates confined root", || async { fs_1.read_text(url_1).await.is_err_and(|e| matches!(e.code, FsErrorCode::InterceptDenied | FsErrorCode::NotFound)) })
      .await;
  }

  drop(mounts);
  drop(_anchor_mount);
  drop(anchor_fs);
}

#[tokio::test]
async fn watched_root_handle_tracks_invalidation_and_fallbacks() {
  let _hub_guard = watch_hub_lock().write().await;
  let base = TempDir::new_canonical("fs-watched-root-handle");
  let parent = base.join("parent");
  let root = parent.join("root");
  let moved = base.join("parent_moved");
  std::fs::create_dir_all(&root).unwrap();
  std::fs::write(root.join("a.txt"), "v1").unwrap();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();

  let root_url = dir_url(&root);
  let handle = fs.watch_root(&root_url).await.expect("LocalFs real directory must produce WatchedRoot");
  assert!(handle.is_valid(), "fresh WatchedRoot must be valid");

  // Mutating an ancestor via Fs::rename triggers RootCache::invalidate_path synchronously.
  fs.rename(dir_url(&parent), dir_url(&moved)).await.unwrap();
  assert!(!handle.is_valid(), "RootCache::invalidate_path must invalidate WatchedRoot immediately");

  // Recreate and verify external OS rename/symlink swap invalidates via OS watcher.
  std::fs::create_dir_all(&root).unwrap();
  let handle2 = fs.watch_root(&root_url).await.expect("recreated root must produce WatchedRoot");
  assert!(handle2.is_valid());
  let moved2 = base.join("parent_moved2");
  std::fs::rename(&parent, &moved2).unwrap();
  #[cfg(unix)]
  {
    let outside = TempDir::new_canonical("fs-watched-root-outside");
    std::fs::create_dir_all(outside.join("root")).unwrap();
    std::os::unix::fs::symlink(outside.path(), &parent).unwrap();
    wait_until("external ancestor symlink swap invalidates WatchedRoot", || async { !handle2.is_valid() }).await;
    assert!(fs.watch_root(&root_url).await.is_none(), "symlinked ancestor must fall back to None");
  }
  #[cfg(not(unix))]
  wait_until("external ancestor rename invalidates WatchedRoot", || async { !handle2.is_valid() }).await;

  // Non-local provider (MemoryFs) gracefully returns None.
  #[cfg(feature = "memory")]
  {
    let mem_fs = Fs::new();
    let _mem_mount = mem_fs.mount("mem:///", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
    assert!(mem_fs.watch_root("mem:///site/").await.is_none());
  }
}

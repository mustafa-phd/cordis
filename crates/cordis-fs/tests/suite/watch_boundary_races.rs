#[cfg(target_os = "linux")]
use crate::common::{DropNotify, count_inotify_watches, wait_ready, wait_until, watch_rx};
use crate::common::{WatchHarness, temp_url as dir_url, watch_hub_lock};
use crate::common_temp_dir::TempDir;
use cordis_fs::{Fs, FsIntercept, FsPermissionSet, LocalFs, WatchEventKind, WatchOptions};
#[cfg(target_os = "linux")]
use cordis_fs::{FsErrorCode, FsProvider, WatchFilter, WatchMode, Watcher, local::watcher::set_max_os_watches};
use std::{
  sync::{Arc, Barrier},
  time::Duration,
};
#[cfg(target_os = "linux")]
use tokio::sync::oneshot;

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_inotify_rewatch_during_pending_unwatch_pruning_keeps_emitting_events() {
  let _test_guard = watch_hub_lock().write().await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-rewatch-pending-prune");
  dir.create_dir("unrelated");
  dir.create_dir("tree");
  // >4x PRUNE_SLICE_DIRS (256) so incremental pending_unwatch spans multiple worker slices.
  for i in 0..1_200usize {
    dir.create_dir(format!("tree/d{i:04}"));
  }
  dir.create_dir("tree/d1100/nested");

  let unrelated_url = dir_url(&dir, "unrelated/");
  let tree_url = dir_url(&dir, "tree/");
  let d0900_url = dir_url(&dir, "tree/d0900/");
  let d1100_url = dir_url(&dir, "tree/d1100/");
  let d1150_url = dir_url(&dir, "tree/d1150/");
  let d1199_url = dir_url(&dir, "tree/d1199/");

  let unrelated = WatchHarness::start_exclusive(&fs, &unrelated_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
  let mut non_rec = WatchHarness::start_exclusive(&fs, &tree_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
  let baseline_wd = count_inotify_watches();

  // 1. Downgrade path: dispose recursive watch and immediately re-watch tail directories
  //    while pending_unwatch is still draining in 256-dir slices.
  let (drop_tx, drop_rx) = oneshot::channel();
  let drop_guard = Arc::new(DropNotify(Some(drop_tx)));
  let rec = WatchHarness::start_exclusive(
    &fs,
    &tree_url,
    WatchOptions {
      debounce_ms: Some(0),
      filter: Some(WatchFilter::Predicate(Arc::new(move |_, _| {
        let _keep = &drop_guard;
        true
      }))),
      recursive: true,

      ..Default::default()
    },
  )
  .await;
  assert!(count_inotify_watches() >= baseline_wd + 1_190, "expected recursive watch to register >=1,190 inotify watches");

  rec.dispose();
  tokio::time::timeout(Duration::from_secs(5), drop_rx).await.expect("timed out waiting for recursive subscriber drop").unwrap();

  // Queue all three re-watches immediately after remove_subscriber triggers queue_prune_linux.
  let w_mid = fs.watch_async_with(&d0900_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await.unwrap();
  let (mut rx_mid, _u_mid) = watch_rx(&w_mid);
  let w_rec = fs.watch_async_with(&d1100_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await.unwrap();
  let (mut rx_rec, _u_rec) = watch_rx(&w_rec);
  let w_tail = fs.watch_async_with(&d1199_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await.unwrap();
  let (mut rx_tail, _u_tail) = watch_rx(&w_tail);

  wait_ready(&w_mid).await;
  wait_ready(&w_rec).await;
  wait_ready(&w_tail).await;

  // Wait for incremental pending_unwatch to drain all non-rewatched directories.
  wait_until("downgrade pending_unwatch drain", || async { count_inotify_watches() <= baseline_wd + 8 }).await;

  // Every re-watched directory and the kept root must still emit real filesystem events.
  dir.write_file("tree/d0900/live_mid.txt", "mid");
  dir.write_file("tree/d1100/nested/live_rec.txt", "rec");
  dir.write_file("tree/d1199/live_tail.txt", "tail");
  dir.write_file("tree/root_live.txt", "root");

  assert!(
    crate::common::next_matching_event(&mut rx_mid, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/tree/d0900/live_mid.txt")).await.is_some(),
    "re-watched d0900 stopped emitting events after pending_unwatch drain"
  );
  assert!(
    crate::common::next_matching_event(&mut rx_rec, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/tree/d1100/nested/live_rec.txt"))
      .await
      .is_some(),
    "re-watched recursive d1100 stopped emitting events after pending_unwatch drain"
  );
  assert!(
    crate::common::next_matching_event(&mut rx_tail, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/tree/d1199/live_tail.txt")).await.is_some(),
    "re-watched d1199 stopped emitting events after pending_unwatch drain"
  );
  non_rec.expect(WatchEventKind::Create, "/tree/root_live.txt").await;

  w_mid.dispose();
  w_rec.dispose();
  w_tail.dispose();
  non_rec.dispose();

  // 2. Full unwatch path: recursive watch on tree/ with no remaining root subscriber.
  let (drop2_tx, drop2_rx) = oneshot::channel();
  let drop2_guard = Arc::new(DropNotify(Some(drop2_tx)));
  let rec2 = WatchHarness::start_exclusive(
    &fs,
    &tree_url,
    WatchOptions {
      debounce_ms: Some(0),
      filter: Some(WatchFilter::Predicate(Arc::new(move |_, _| {
        let _keep = &drop2_guard;
        true
      }))),
      recursive: true,

      ..Default::default()
    },
  )
  .await;
  assert!(count_inotify_watches() >= baseline_wd + 1_190, "expected second recursive watch to register >=1,190 inotify watches");

  rec2.dispose();
  tokio::time::timeout(Duration::from_secs(5), drop2_rx).await.expect("timed out waiting for second recursive subscriber drop").unwrap();

  let w_unwatch_re = fs.watch_async_with(&d1150_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await.unwrap();
  let (mut rx_unwatch_re, _u_unwatch_re) = watch_rx(&w_unwatch_re);
  wait_ready(&w_unwatch_re).await;

  wait_until("unwatch pending_unwatch drain", || async { count_inotify_watches() <= baseline_wd + 4 }).await;

  dir.write_file("tree/d1150/after_unwatch.txt", "ok");
  assert!(
    crate::common::next_matching_event(&mut rx_unwatch_re, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/tree/d1150/after_unwatch.txt"))
      .await
      .is_some(),
    "re-watched d1150 stopped emitting events after unwatch pending_unwatch drain"
  );

  w_unwatch_re.dispose();
  unrelated.dispose();
}

#[tokio::test]
async fn interleaved_multi_cookie_renames_preserve_watch_maps_and_event_delivery() {
  let _test_guard = watch_hub_lock().write().await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-interleaved-renames");
  dir.create_dir("root/alpha_0/nested");
  dir.create_dir("root/beta_0/nested");

  let root_url = dir_url(&dir, "root/");
  let mut wh = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;

  #[cfg(target_os = "linux")]
  let baseline_wd = count_inotify_watches();

  const ROUNDS: usize = 12;
  for r in 0..ROUNDS {
    let a_from = dir.join(format!("root/alpha_{r}"));
    let a_to = dir.join(format!("root/alpha_{}", r + 1));
    let b_from = dir.join(format!("root/beta_{r}"));
    let b_to = dir.join(format!("root/beta_{}", r + 1));

    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let t1 = std::thread::spawn(move || {
      b1.wait();
      std::fs::rename(&a_from, &a_to).expect("rename alpha");
    });
    let b2 = Arc::clone(&barrier);
    let t2 = std::thread::spawn(move || {
      b2.wait();
      std::fs::rename(&b_from, &b_to).expect("rename beta");
    });
    t1.join().unwrap();
    t2.join().unwrap();

    // Wait for both rename pairs' RemoveDir and CreateDir events in any interleaved order.
    let a_rm_sfx = format!("/root/alpha_{r}/");
    let a_mk_sfx = format!("/root/alpha_{}/", r + 1);
    let b_rm_sfx = format!("/root/beta_{r}/");
    let b_mk_sfx = format!("/root/beta_{}/", r + 1);
    let (mut a_rm, mut a_mk, mut b_rm, mut b_mk) = (false, false, false, false);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(a_rm && a_mk && b_rm && b_mk) {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      let ev = tokio::time::timeout(rem, wh.rx.recv())
        .await
        .unwrap_or_else(|_| panic!("round {r}: timed out waiting for rename events (a_rm={a_rm}, a_mk={a_mk}, b_rm={b_rm}, b_mk={b_mk})"))
        .expect("watcher closed");
      let u = ev.url.as_str();
      if ev.kind == WatchEventKind::RenameDir && u.ends_with(&a_mk_sfx) && ev.from_url.as_ref().is_some_and(|f| f.as_str().ends_with(&a_rm_sfx)) {
        a_rm = true;
        a_mk = true;
      }
      if ev.kind == WatchEventKind::RenameDir && u.ends_with(&b_mk_sfx) && ev.from_url.as_ref().is_some_and(|f| f.as_str().ends_with(&b_rm_sfx)) {
        b_rm = true;
        b_mk = true;
      }
      if ev.kind == WatchEventKind::RemoveDir && u.ends_with(&a_rm_sfx) {
        a_rm = true;
      }
      if ev.kind == WatchEventKind::CreateDir && u.ends_with(&a_mk_sfx) {
        a_mk = true;
      }
      if ev.kind == WatchEventKind::RemoveDir && u.ends_with(&b_rm_sfx) {
        b_rm = true;
      }
      if ev.kind == WatchEventKind::CreateDir && u.ends_with(&b_mk_sfx) {
        b_mk = true;
      }
    }

    // Subsequent nested writes under BOTH renamed subtrees must deliver events at their new paths.
    dir.write_file(format!("root/alpha_{}/nested/probe_{r}.txt", r + 1), format!("a{r}"));
    dir.write_file(format!("root/beta_{}/nested/probe_{r}.txt", r + 1), format!("b{r}"));

    let want_a = format!("/root/alpha_{}/nested/probe_{r}.txt", r + 1);
    let want_b = format!("/root/beta_{}/nested/probe_{r}.txt", r + 1);
    let (mut saw_a, mut saw_b) = (false, false);
    let probe_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(saw_a && saw_b) {
      let rem = probe_deadline.saturating_duration_since(tokio::time::Instant::now());
      let ev =
        tokio::time::timeout(rem, wh.rx.recv()).await.unwrap_or_else(|_| panic!("round {r}: timed out waiting for post-rename nested writes (saw_a={saw_a}, saw_b={saw_b})")).expect("watcher closed");
      if ev.kind == WatchEventKind::Create {
        if ev.url.as_str().ends_with(&want_a) {
          saw_a = true;
        }
        if ev.url.as_str().ends_with(&want_b) {
          saw_b = true;
        }
      }
    }
  }

  // Verify known_dirs consistency by removing the final nested directories and expecting RemoveDir.
  std::fs::remove_dir_all(dir.join(format!("root/alpha_{ROUNDS}/nested"))).unwrap();
  std::fs::remove_dir_all(dir.join(format!("root/beta_{ROUNDS}/nested"))).unwrap();
  let rm_a_sfx = format!("/root/alpha_{ROUNDS}/nested/");
  let rm_b_sfx = format!("/root/beta_{ROUNDS}/nested/");
  let (mut saw_rm_a, mut saw_rm_b) = (false, false);
  let rm_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !(saw_rm_a && saw_rm_b) {
    let rem = rm_deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, wh.rx.recv()).await.unwrap_or_else(|_| panic!("timed out waiting for RemoveDir on renamed nested dirs (a={saw_rm_a}, b={saw_rm_b})")).expect("watcher closed");
    if ev.kind == WatchEventKind::RemoveDir {
      if ev.url.as_str().ends_with(&rm_a_sfx) {
        saw_rm_a = true;
      }
      if ev.url.as_str().ends_with(&rm_b_sfx) {
        saw_rm_b = true;
      }
    }
  }

  #[cfg(target_os = "linux")]
  {
    let after_wd = count_inotify_watches();
    assert!(after_wd <= baseline_wd + 2, "interleaved multi-cookie renames leaked inotify watches (baseline={baseline_wd}, after={after_wd})");
  }

  wh.dispose();
}

#[tokio::test]
async fn canon_dir_cache_eviction_past_4096_dirs_stays_bounded_and_delivers_events() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TempDir::new_canonical("fs-canon-cache-evict");
  let base_fs = Fs::new();
  let _mount = base_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  // Unconfined scheme-level policy watcher exercises CanonDirCache::resolve_unconfined.
  let pol_fs = base_fs.with_intercept(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::ALL)).unwrap();

  let root_url = dir_url(&dir, "");
  let mut wh = WatchHarness::start_exclusive(&pol_fs, &root_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;

  #[cfg(target_os = "linux")]
  let baseline_wd = count_inotify_watches();

  // Create 4,352 (> MAX_CANON_CACHE = 4,096) directories in batches of 256 so the hub
  // channel never overflows and CanonDirCache genuinely fills past 4,096 and evicts.
  const BATCH: usize = 256;
  const TOTAL_DIRS: usize = BATCH * 17;
  for start in (0..TOTAL_DIRS).step_by(BATCH) {
    for i in start..(start + BATCH) {
      dir.create_dir(format!("d{i:04}"));
    }
    let mut seen = [false; BATCH];
    let mut remaining = BATCH;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while remaining > 0 {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      let ev = tokio::time::timeout(rem, wh.rx.recv()).await.unwrap_or_else(|_| panic!("batch {start}: timed out with {remaining} CreateDir events remaining")).expect("watcher closed");
      assert_ne!(ev.kind, WatchEventKind::Any, "unexpected overflow cleared CanonDirCache at batch {start}");
      if ev.kind == WatchEventKind::CreateDir
        && let Some(idx) = ev.url.as_str().trim_end_matches('/').rsplit('/').next().and_then(|s| s.strip_prefix('d')).and_then(|s| s.parse::<usize>().ok())
        && idx >= start
        && idx < start + BATCH
        && !seen[idx - start]
      {
        seen[idx - start] = true;
        remaining -= 1;
      }
    }
  }

  // Exercise both an evicted early directory (d0000) and a still-cached recent directory (d4351).
  std::fs::rename(dir.join("d0000"), dir.join("d0000_renamed")).unwrap();
  wh.expect_dir_rename("/d0000/", "/d0000_renamed/").await;

  let last_name = format!("d{:04}", TOTAL_DIRS - 1);
  let last_renamed = format!("{last_name}_renamed");
  std::fs::rename(dir.join(&last_name), dir.join(&last_renamed)).unwrap();
  wh.expect_dir_rename(&format!("/{last_name}/"), &format!("/{last_renamed}/")).await;

  // Verify subsequent directory/file creates and removals continue delivering cleanly.
  dir.create_dir("d_after");
  wh.expect(WatchEventKind::CreateDir, "/d_after/").await;
  dir.write_file("after.txt", "ok");
  wh.expect(WatchEventKind::Create, "/after.txt").await;
  std::fs::remove_dir(dir.join("d_after")).unwrap();
  wh.expect(WatchEventKind::RemoveDir, "/d_after/").await;

  #[cfg(target_os = "linux")]
  {
    let after_wd = count_inotify_watches();
    assert!(after_wd <= baseline_wd + 2, "CanonDirCache eviction test leaked inotify watches (baseline={baseline_wd}, after={after_wd})");
  }

  wh.dispose();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_inotify_wd_reuse_during_deferred_step_unwatch_keeps_active_watches_alive() {
  let _test_guard = watch_hub_lock().write().await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-wd-reuse-step-unwatch");
  dir.create_dir("unrelated");
  dir.create_dir("fresh");
  dir.create_dir("tree");
  // >4x PRUNE_SLICE_DIRS (256) so deferred pending_unwatch spans multiple worker slices.
  for i in 0..1_200usize {
    dir.create_dir(format!("tree/d{i:04}"));
  }

  let unrelated = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "unrelated/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
  let baseline_wd = count_inotify_watches();

  let (drop_tx, drop_rx) = oneshot::channel();
  let drop_guard = Arc::new(DropNotify(Some(drop_tx)));
  let rec = WatchHarness::start_exclusive(
    &fs,
    &dir_url(&dir, "tree/"),
    WatchOptions {
      debounce_ms: Some(0),
      filter: Some(WatchFilter::Predicate(Arc::new(move |_, _| {
        let _keep = &drop_guard;
        true
      }))),
      recursive: true,

      ..Default::default()
    },
  )
  .await;
  assert!(count_inotify_watches() >= baseline_wd + 1_190, "expected recursive watch to register >=1,190 inotify watches");

  // Dispose recursive watch and wait for remove_subscriber to enqueue pending_unwatch.
  rec.dispose();
  tokio::time::timeout(Duration::from_secs(5), drop_rx).await.expect("timed out waiting for recursive subscriber drop").unwrap();

  // Rename tail directories still queued in pending_unwatch to new paths under fresh/ and watch them.
  // Because Linux inotify_add_watch keys by inode, watching the renamed directories deterministically
  // reuses the exact watch descriptors still sitting in pending_unwatch under the old tree/ paths.
  let mut moved_watchers = Vec::new();
  for idx in [1_100usize, 1_150, 1_199] {
    let old_path = dir.join(format!("tree/d{idx:04}"));
    let new_rel = format!("fresh/moved_{idx:04}");
    let new_path = dir.join(&new_rel);
    std::fs::rename(&old_path, &new_path).unwrap();
    let w = fs.watch_async_with(dir_url(&dir, &format!("{new_rel}/")), WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await.unwrap();
    let (rx, unsub) = watch_rx(&w);
    moved_watchers.push((idx, new_rel, w, rx, unsub));
  }
  for (_, _, w, _, _) in &moved_watchers {
    wait_ready(w).await;
  }

  // Wait for deferred step_unwatch to drain all non-reused watches.
  wait_until("wd-reuse pending_unwatch drain", || async { count_inotify_watches() <= baseline_wd + 6 }).await;

  // Every active watcher whose wd was reused from pending_unwatch must still deliver events.
  for (idx, rel, _, rx, _) in &mut moved_watchers {
    let fname = format!("alive_{idx}.txt");
    dir.write_file(format!("{rel}/{fname}"), "ok");
    let suffix = format!("/{rel}/{fname}");
    assert!(
      crate::common::next_matching_event(rx, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with(&suffix)).await.is_some(),
      "active watcher for {rel} lost its inotify watch after deferred step_unwatch"
    );
  }

  for (_, _, w, _, unsub) in moved_watchers {
    drop(unsub);
    w.dispose();
  }
  unrelated.dispose();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_interleaved_directory_renames_pair_all_cookies_without_duplicate_create_dir() {
  let _test_guard = watch_hub_lock().write().await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-interleaved-dir-renames-no-dup");
  for i in 0..4usize {
    dir.create_dir(format!("root/d{i}/nested"));
  }

  let mut wh = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "root/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
  let baseline_wd = count_inotify_watches();

  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::with_capacity(4);
  for i in 0..4usize {
    let b = Arc::clone(&barrier);
    let from = dir.join(format!("root/d{i}"));
    let to = dir.join(format!("root/d{i}_renamed"));
    handles.push(std::thread::spawn(move || {
      b.wait();
      std::fs::rename(&from, &to).expect("concurrent dir rename");
    }));
  }
  for h in handles {
    h.join().unwrap();
  }

  // Write a sentinel after all renames complete so we can drain all rename events deterministically.
  dir.write_file("root/sentinel.txt", "done");

  let mut create_counts = [0usize; 4];
  let mut remove_seen = [false; 4];
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  loop {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, wh.rx.recv()).await.expect("timed out waiting for interleaved rename sentinel").expect("watcher closed");
    let u = ev.url.as_str();
    if ev.kind == WatchEventKind::Create && u.ends_with("/root/sentinel.txt") {
      break;
    }
    for i in 0..4usize {
      if ev.kind == WatchEventKind::RenameDir && u.ends_with(&format!("/root/d{i}_renamed/")) && ev.from_url.as_ref().is_some_and(|f| f.as_str().ends_with(&format!("/root/d{i}/"))) {
        create_counts[i] += 1;
        remove_seen[i] = true;
      }
      if ev.kind == WatchEventKind::CreateDir && u.ends_with(&format!("/root/d{i}_renamed/")) {
        create_counts[i] += 1;
      }
      if ev.kind == WatchEventKind::RemoveDir && u.ends_with(&format!("/root/d{i}/")) {
        remove_seen[i] = true;
      }
    }
  }

  for i in 0..4usize {
    assert!(remove_seen[i], "missing RemoveDir for d{i}");
    assert_eq!(create_counts[i], 1, "expected exactly 1 CreateDir for d{i}_renamed (got {})", create_counts[i]);
  }

  // Verify all 4 renamed subtrees remain actively watched and known_dirs is consistent.
  for i in 0..4usize {
    dir.write_file(format!("root/d{i}_renamed/nested/probe.txt"), "ok");
  }
  let mut probes = [false; 4];
  let probe_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !probes.iter().all(|&seen| seen) {
    let rem = probe_deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, wh.rx.recv()).await.expect("timed out waiting for post-rename probes").expect("watcher closed");
    if ev.kind == WatchEventKind::Create {
      for (i, seen) in probes.iter_mut().enumerate() {
        if ev.url.as_str().ends_with(&format!("/root/d{i}_renamed/nested/probe.txt")) {
          *seen = true;
        }
      }
    }
  }

  let after_wd = count_inotify_watches();
  assert!(after_wd <= baseline_wd + 2, "interleaved directory renames leaked inotify watches (baseline={baseline_wd}, after={after_wd})");

  wh.dispose();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_nested_recursive_watch_during_pending_watch_traversal_delivers_events_to_both_watchers() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-nested-rec-pending-watch");
  dir.create_dir("root");
  dir.create_dir("staging/moved_in");
  // > WATCH_SLICE_DIRS (16) so sync_linux_event leaves depth>=2 subdirs in pending_watch.
  for i in 0..32usize {
    dir.create_dir(format!("staging/moved_in/s{i:02}/child/deep"));
  }
  dir.create_dir("staging/moved_in_2");
  for i in 0..32usize {
    dir.create_dir(format!("staging/moved_in_2/t{i:02}/deep"));
  }

  let (p1_tx, p1_rx) = oneshot::channel();
  let (r1_tx, r1_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let (p2_tx, p2_rx) = oneshot::channel();
  let (r2_tx, r2_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let p1_tx = std::sync::Mutex::new(Some(p1_tx));
  let r1_rx = std::sync::Mutex::new(Some(r1_rx));
  let p2_tx = std::sync::Mutex::new(Some(p2_tx));
  let r2_rx = std::sync::Mutex::new(Some(r2_rx));

  let mut ancestor = WatchHarness::start_exclusive(
    &fs,
    &dir_url(&dir, "root/"),
    WatchOptions {
      debounce_ms: Some(0),
      filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
        if rel == "moved_in"
          && let Some(tx) = p1_tx.lock().unwrap().take()
        {
          let _ = tx.send(());
          if let Some(rx) = r1_rx.lock().unwrap().take() {
            let _ = rx.recv();
          }
        } else if rel == "moved_in_2"
          && let Some(tx) = p2_tx.lock().unwrap().take()
        {
          let _ = tx.send(());
          if let Some(rx) = r2_rx.lock().unwrap().take() {
            let _ = rx.recv();
          }
        }
        true
      }))),
      recursive: true,

      ..Default::default()
    },
  )
  .await;
  let baseline_wd = count_inotify_watches();

  // Phase 1: Move a 97-dir tree into watched root/. When the predicate pauses on "moved_in",
  // sync_linux_event has already exhausted its 16-dir slice budget on moved_in + 15 of s00..s31,
  // so every sXX/child and sXX/child/deep is still unwatched and pending deferred step_watch.
  std::fs::rename(dir.join("staging/moved_in"), dir.join("root/moved_in")).unwrap();
  tokio::time::timeout(Duration::from_secs(5), p1_rx).await.expect("timed out waiting for phase 1 pauser").unwrap();

  // Register (a) a brand-new nested recursive watch on s00/child/, and
  // (b) a non-recursive watch immediately upgraded to recursive on s01/child/.
  // Both execute in drain_control() before the next deferred step_watch slice runs.
  let w_child = fs.watch_async_with(dir_url(&dir, "root/moved_in/s00/child/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await.unwrap();
  let (mut rx_child, _u_child) = watch_rx(&w_child);

  let w_upgrade_nonrec = fs.watch_async_with(dir_url(&dir, "root/moved_in/s01/child/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await.unwrap();
  let w_upgrade_rec = fs.watch_async_with(dir_url(&dir, "root/moved_in/s01/child/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await.unwrap();
  let (mut rx_upgrade, _u_upgrade) = watch_rx(&w_upgrade_rec);

  let _ = r1_tx.send(());
  wait_ready(&w_child).await;
  wait_ready(&w_upgrade_nonrec).await;
  wait_ready(&w_upgrade_rec).await;

  // Immediately after readiness, writes in both nested subtrees must reach BOTH the nested watcher and the ancestor watcher.
  dir.write_file("root/moved_in/s00/child/deep/immediate_new.txt", "v1");
  dir.write_file("root/moved_in/s01/child/deep/immediate_upgrade.txt", "v2");

  assert!(
    crate::common::next_matching_event(
      &mut rx_child,
      Duration::from_secs(5),
      |_| {},
      |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/root/moved_in/s00/child/deep/immediate_new.txt")
    )
    .await
    .is_some(),
    "nested recursive watcher on s00/child missed immediate deep event"
  );
  assert!(
    crate::common::next_matching_event(
      &mut rx_upgrade,
      Duration::from_secs(5),
      |_| {},
      |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/root/moved_in/s01/child/deep/immediate_upgrade.txt")
    )
    .await
    .is_some(),
    "upgraded nested recursive watcher on s01/child missed immediate deep event"
  );
  ancestor.expect(WatchEventKind::Create, "/root/moved_in/s00/child/deep/immediate_new.txt").await;
  ancestor.expect(WatchEventKind::Create, "/root/moved_in/s01/child/deep/immediate_upgrade.txt").await;

  // Wait for deferred step_watch to finish covering the entire 97-dir moved_in tree,
  // then verify both nested subtrees AND an unwatched sibling subtree still emit events.
  wait_until("moved_in deferred traversal complete", || async { count_inotify_watches() >= baseline_wd + 97 }).await;

  dir.write_file("root/moved_in/s00/child/deep/after_scan.txt", "v3");
  dir.write_file("root/moved_in/s01/child/deep/after_scan.txt", "v4");
  dir.write_file("root/moved_in/s31/child/deep/sibling.txt", "v5");

  assert!(
    crate::common::next_matching_event(&mut rx_child, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/root/moved_in/s00/child/deep/after_scan.txt"))
      .await
      .is_some(),
    "nested recursive watcher on s00/child missed post-scan deep event"
  );
  assert!(
    crate::common::next_matching_event(
      &mut rx_upgrade,
      Duration::from_secs(5),
      |_| {},
      |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/root/moved_in/s01/child/deep/after_scan.txt")
    )
    .await
    .is_some(),
    "upgraded nested recursive watcher on s01/child missed post-scan deep event"
  );
  ancestor.expect(WatchEventKind::Create, "/root/moved_in/s00/child/deep/after_scan.txt").await;
  ancestor.expect(WatchEventKind::Create, "/root/moved_in/s01/child/deep/after_scan.txt").await;
  ancestor.expect(WatchEventKind::Create, "/root/moved_in/s31/child/deep/sibling.txt").await;

  // Phase 2: Register a nested recursive watch on moved_in_2/ itself while moved_in_2/ IS already
  // in os_dirs from the first step_watch slice, but its descendants t00..t31/deep are still in pending_watch.
  std::fs::rename(dir.join("staging/moved_in_2"), dir.join("root/moved_in_2")).unwrap();
  tokio::time::timeout(Duration::from_secs(5), p2_rx).await.expect("timed out waiting for phase 2 pauser").unwrap();

  let w_mid = fs.watch_async_with(dir_url(&dir, "root/moved_in_2/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await.unwrap();
  let (mut rx_mid, _u_mid) = watch_rx(&w_mid);

  let _ = r2_tx.send(());
  wait_ready(&w_mid).await;

  dir.write_file("root/moved_in_2/t00/deep/first.txt", "a");
  dir.write_file("root/moved_in_2/t31/deep/last.txt", "b");

  assert!(
    crate::common::next_matching_event(&mut rx_mid, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/root/moved_in_2/t00/deep/first.txt"))
      .await
      .is_some(),
    "nested watcher on already-watched root/moved_in_2 missed t00/deep event"
  );
  assert!(
    crate::common::next_matching_event(&mut rx_mid, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/root/moved_in_2/t31/deep/last.txt"))
      .await
      .is_some(),
    "nested watcher on already-watched root/moved_in_2 missed t31/deep event"
  );
  ancestor.expect(WatchEventKind::Create, "/root/moved_in_2/t00/deep/first.txt").await;
  ancestor.expect(WatchEventKind::Create, "/root/moved_in_2/t31/deep/last.txt").await;

  w_mid.dispose();
  w_upgrade_rec.dispose();
  w_upgrade_nonrec.dispose();
  w_child.dispose();
  ancestor.dispose();
  wait_until("nested watch inotify cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
struct MaxOsWatchesGuard(Option<usize>);

#[cfg(target_os = "linux")]
impl MaxOsWatchesGuard {
  fn set(limit: usize) -> Self {
    Self(set_max_os_watches(Some(limit)))
  }
}

#[cfg(target_os = "linux")]
impl Drop for MaxOsWatchesGuard {
  fn drop(&mut self) {
    set_max_os_watches(self.0);
  }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_enospc_rollback_preserves_reused_watch_descriptors() {
  let _test_guard = watch_hub_lock().write().await;

  let local: Arc<dyn FsProvider> = Arc::new(LocalFs::new());
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::clone(&local)).unwrap();
  let dir = TempDir::new_canonical("fs-enospc-rollback-reused-wd");
  dir.create_dir("live_parent/live");
  for i in 0..6usize {
    dir.create_dir(format!("live_parent/live/n{i}"));
  }
  dir.create_dir("fail_tree");

  let mut live = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "live_parent/live/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
  let baseline_wd = count_inotify_watches();

  // Move unwatched live_parent/ under fail_tree/ so fail_tree/moved_parent/live aliases
  // live_parent/live's inode (and reuses its inotify wd) without emitting MOVE_SELF on live/.
  std::fs::rename(dir.join("live_parent"), dir.join("fail_tree/moved_parent")).unwrap();

  // Cap at 4 hub watches: live (1) + fail_tree (1) + moved_parent (1) + one child nX (1) = 4.
  // moved_parent/live reuses live's existing wd (0 new wds), and the 2nd child nY hits ENOSPC.
  let quota_guard = MaxOsWatchesGuard::set(4);

  let w_fail = Arc::new(Watcher::new(dir_url(&dir, "fail_tree/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, mode: WatchMode::Native, ..Default::default() }));
  let (err_tx, err_rx) = oneshot::channel();
  let err_tx = std::sync::Mutex::new(Some(err_tx));
  let _err_unsub = w_fail.on_error(move |err| {
    if let Some(tx) = err_tx.lock().unwrap().take() {
      let _ = tx.send(err);
    }
  });
  let fail_disposer = {
    let (l, w) = (Arc::clone(&local), Arc::clone(&w_fail));
    crate::common::watch_off_runtime(move || l.watch(w)).unwrap()
  };

  let err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for ENOSPC watch error").unwrap();
  assert_eq!(err.code, FsErrorCode::Busy, "expected MaxFilesWatch -> Busy on ENOSPC, got {err:?}");

  // Release reserved watches and restore live_parent/ to its original path.
  drop(quota_guard);
  fail_disposer();
  w_fail.dispose();
  std::fs::rename(dir.join("fail_tree/moved_parent"), dir.join("live_parent")).unwrap();

  // Newly added fail_tree watches must be rolled back while live's pre-existing watch stays intact.
  assert_eq!(count_inotify_watches(), baseline_wd, "ENOSPC rollback either leaked new watches or destroyed reused live watch");

  // Pre-existing live watch must still deliver real events.
  dir.write_file("live_parent/live/still_alive.txt", "ok");
  live.expect(WatchEventKind::Create, "/live_parent/live/still_alive.txt").await;

  // Rolled-back fail_tree must be cleanly watchable again (not stuck in os_dirs).
  let mut retry = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "fail_tree/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
  dir.write_file("fail_tree/after_rollback.txt", "ok");
  retry.expect(WatchEventKind::Create, "/fail_tree/after_rollback.txt").await;

  retry.dispose();
  live.dispose();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_ancestor_recursive_watch_during_nested_burst_queueing_preserves_pending_subtrees() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-ancestor-rec-nested-burst");
  dir.create_dir("root/nested");
  dir.create_dir("staging/burst");
  // > WATCH_SLICE_DIRS (16) so queue_watch_linux leaves overflow subdirs in pending_watch.
  for i in 0..32usize {
    dir.create_dir(format!("staging/burst/s{i:02}/child/deep"));
  }

  let (pause_tx, pause_rx) = oneshot::channel();
  let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let pause_tx = std::sync::Mutex::new(Some(pause_tx));
  let resume_rx = std::sync::Mutex::new(Some(resume_rx));

  let mut nested = WatchHarness::start_exclusive(
    &fs,
    &dir_url(&dir, "root/nested/"),
    WatchOptions {
      debounce_ms: Some(0),
      filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
        if rel == "burst"
          && let Some(tx) = pause_tx.lock().unwrap().take()
        {
          let _ = tx.send(());
          if let Some(rx) = resume_rx.lock().unwrap().take() {
            let _ = rx.recv();
          }
        }
        true
      }))),
      recursive: true,

      ..Default::default()
    },
  )
  .await;

  // Move the 97-dir burst tree into watched root/nested/. When the predicate pauses on "burst",
  // sync_linux_event has exhausted its 16-dir slice budget and left the rest in pending_watch.
  std::fs::rename(dir.join("staging/burst"), dir.join("root/nested/burst")).unwrap();
  tokio::time::timeout(Duration::from_secs(5), pause_rx).await.expect("timed out waiting for burst pauser").unwrap();

  // Register an ancestor recursive watch on root/ while root/nested/ has queued pending_watch entries.
  let w_ancestor = fs.watch_async_with(dir_url(&dir, "root/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await.unwrap();
  let (mut rx_ancestor, _u_ancestor) = watch_rx(&w_ancestor);

  let _ = resume_tx.send(());
  wait_ready(&w_ancestor).await;

  // Immediately after ancestor readiness, writes across the queued burst subtrees must reach BOTH watchers.
  for idx in [0usize, 16, 31] {
    let rel = format!("root/nested/burst/s{idx:02}/child/deep/probe_{idx}.txt");
    let suffix = format!("/{rel}");
    dir.write_file(&rel, "ok");
    assert!(
      crate::common::next_matching_event(&mut rx_ancestor, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with(&suffix)).await.is_some(),
      "ancestor watcher missed queued burst event for {rel}"
    );
    nested.expect(WatchEventKind::Create, &suffix).await;
  }

  drop(_u_ancestor);
  w_ancestor.dispose();
  nested.dispose();
  wait_until("ancestor burst inotify cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_deleted_and_recreated_nested_recursive_root_descends_on_ancestor_watch() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-recreated-nested-rec-root");
  dir.create_dir("root/nested/old_sub");

  let mut nested = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "root/nested/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
  dir.write_file("root/nested/old_sub/init.txt", "init");
  nested.expect(WatchEventKind::Create, "/root/nested/old_sub/init.txt").await;

  // Remove the nested recursive root and wait for forget_linux_subtree to clear its os_dirs entries
  // while self.watches still retains rc.recursive > 0 for root/nested/.
  std::fs::remove_dir_all(dir.join("root/nested")).unwrap();
  wait_until("forget_linux_subtree cleanup", || async { count_inotify_watches() <= initial_wd }).await;

  // Recreate the nested root with subdirectories before adding an ancestor recursive watch.
  dir.create_dir("root/nested/recreated/deep");

  let mut ancestor = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "root/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;

  dir.write_file("root/nested/recreated/deep/probe.txt", "ok");
  ancestor.expect(WatchEventKind::Create, "/root/nested/recreated/deep/probe.txt").await;
  nested.expect(WatchEventKind::Create, "/root/nested/recreated/deep/probe.txt").await;

  ancestor.dispose();
  nested.dispose();
  wait_until("recreated nested root inotify cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_step_watch_enospc_notifies_affected_watcher_and_preserves_unrelated_roots() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-step-watch-enospc-iso");
  dir.create_dir("root_a");
  dir.create_dir("root_b");
  for i in 0..6usize {
    dir.create_dir(format!("staging/burst_a/d{i}"));
  }

  let mut wa = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "root_a/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, mode: WatchMode::Native, ..Default::default() }).await;
  let mut wb = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "root_b/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;

  let (err_tx, err_rx) = oneshot::channel();
  let err_tx = std::sync::Mutex::new(Some(err_tx));
  let _err_unsub = wa.watcher.on_error(move |err| {
    if let Some(tx) = err_tx.lock().unwrap().take() {
      let _ = tx.send(err);
    }
  });

  // Allow root_a (1) + root_b (1) + 2 more watches = 4; moving burst_a (7 dirs) into root_a hits ENOSPC in step_watch.
  let quota_guard = MaxOsWatchesGuard::set(4);
  std::fs::rename(dir.join("staging/burst_a"), dir.join("root_a/burst_a")).unwrap();

  let err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for step_watch ENOSPC error").unwrap();
  assert_eq!(err.code, FsErrorCode::Busy, "expected Busy on step_watch ENOSPC, got {err:?}");
  wa.expect(WatchEventKind::Any, "/root_a/").await;

  drop(quota_guard);

  // Unrelated root_b must continue watching new subdirectories and delivering events cleanly.
  dir.create_dir("root_b/sub");
  wb.expect(WatchEventKind::CreateDir, "/root_b/sub/").await;
  dir.write_file("root_b/sub/ok.txt", "alive");
  wb.expect(WatchEventKind::Create, "/root_b/sub/ok.txt").await;

  wb.dispose();
  wa.dispose();
  wait_until("step_watch enospc cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_recreated_dir_restores_watch_on_add_while_old_handle_open() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-recreated-dir-restore-on-add");
  dir.create_dir("target");

  let mut w1 = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "target/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
  dir.write_file("target/before.txt", "1");
  w1.expect(WatchEventKind::Create, "/target/before.txt").await;

  // Delete and recreate target/ with a new inode while w1 stays open.
  std::fs::remove_dir_all(dir.join("target")).unwrap();
  wait_until("deleted target watch cleared", || async { count_inotify_watches() <= initial_wd }).await;
  dir.create_dir("target");

  // Adding a second watcher on the same root must restore the OS inotify watch.
  let mut w2 = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "target/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
  dir.write_file("target/after.txt", "2");
  w2.expect(WatchEventKind::Create, "/target/after.txt").await;
  w1.expect(WatchEventKind::Create, "/target/after.txt").await;

  w2.dispose();
  w1.dispose();
  wait_until("recreated target cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_stale_dir_replacement_at_max_os_watches_succeeds_1_for_1() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let local: Arc<dyn FsProvider> = Arc::new(LocalFs::new());
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::clone(&local)).unwrap();

  for recursive in [false, true] {
    let dir = TempDir::new_canonical(&format!("fs-stale-cap-1for1-rec-{recursive}"));
    dir.create_dir("parent/target");
    dir.create_dir("other");
    let target_url = dir_url(&dir, "parent/target/");

    let mut w1 = WatchHarness::start_exclusive(&fs, &target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive, ..Default::default() }).await;
    assert_eq!(count_inotify_watches(), initial_wd + 1, "recursive={recursive}: expected 1 active watch");

    // Rename unwatched parent/ so parent/target/ becomes a new inode without emitting events on target/.
    std::fs::rename(dir.join("parent"), dir.join("parent_old")).unwrap();
    dir.create_dir("parent/target");

    // Hold exact cap = 1: 1-for-1 replacement of stale parent/target/ must succeed, while adding a new path must still fail.
    let quota_guard = MaxOsWatchesGuard::set(1);
    let mut w2 = WatchHarness::start_exclusive(&fs, &target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive, ..Default::default() }).await;
    assert_eq!(count_inotify_watches(), initial_wd + 1, "recursive={recursive}: 1-for-1 refresh must keep watch count at cap");

    let w_extra = Arc::new(Watcher::new(dir_url(&dir, "other/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, mode: WatchMode::Native, ..Default::default() }));
    let (err_tx, err_rx) = oneshot::channel();
    let err_tx = std::sync::Mutex::new(Some(err_tx));
    let _err_unsub = w_extra.on_error(move |err| {
      if let Some(tx) = err_tx.lock().unwrap().take() {
        let _ = tx.send(err);
      }
    });
    let extra_disposer = {
      let (l, w) = (Arc::clone(&local), Arc::clone(&w_extra));
      crate::common::watch_off_runtime(move || l.watch(w)).unwrap()
    };
    let err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for cap ENOSPC").unwrap();
    assert_eq!(err.code, FsErrorCode::Busy, "recursive={recursive}: new unrelated path at cap must fail with Busy");
    extra_disposer();
    w_extra.dispose();
    drop(quota_guard);

    dir.write_file("parent/target/live.txt", "ok");
    w2.expect(WatchEventKind::Create, "/parent/target/live.txt").await;
    w1.expect(WatchEventKind::Create, "/parent/target/live.txt").await;

    w2.dispose();
    w1.dispose();
    wait_until("stale 1-for-1 cap cleanup", || async { count_inotify_watches() <= initial_wd }).await;
  }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_stale_dir_refresh_failure_rolls_back_probe_wd() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let local: Arc<dyn FsProvider> = Arc::new(LocalFs::new());
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::clone(&local)).unwrap();

  // 1. Failure in open_dir_nofollow after probe add_watch_linux succeeds on a replaced non-directory.
  {
    let dir = TempDir::new_canonical("fs-stale-refresh-open-fail");
    dir.create_dir("pauser");
    dir.create_dir("parent/target");

    let (pause_tx, pause_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let pause_tx = std::sync::Mutex::new(Some(pause_tx));
    let resume_rx = std::sync::Mutex::new(Some(resume_rx));

    let pauser = WatchHarness::start_exclusive(
      &fs,
      &dir_url(&dir, "pauser/"),
      WatchOptions {
        debounce_ms: Some(0),
        filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
          if rel.ends_with("pause.txt")
            && let Some(tx) = pause_tx.lock().unwrap().take()
          {
            let _ = tx.send(());
            if let Some(rx) = resume_rx.lock().unwrap().take() {
              let _ = rx.recv();
            }
          }
          true
        }))),
        recursive: false,

        ..Default::default()
      },
    )
    .await;
    let pauser_wd = count_inotify_watches();

    let target_url = dir_url(&dir, "parent/target/");
    let w1 = WatchHarness::start_exclusive(&fs, &target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
    assert_eq!(count_inotify_watches(), pauser_wd + 1);

    dir.write_file("pauser/pause.txt", "1");
    tokio::time::timeout(Duration::from_secs(5), pause_rx).await.expect("pauser did not trigger").unwrap();

    // Move unwatched parent/ away and create a new parent/target/ directory so watch registration accepts it.
    std::fs::rename(dir.join("parent"), dir.join("parent_old")).unwrap();
    dir.create_dir("parent/target");

    let w2 = Arc::new(Watcher::new(target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }));
    let (err_tx, err_rx) = oneshot::channel();
    let err_tx = std::sync::Mutex::new(Some(err_tx));
    let _err_unsub = w2.on_error(move |err| {
      if let Some(tx) = err_tx.lock().unwrap().take() {
        let _ = tx.send(err);
      }
    });
    let w2_disposer = {
      let (l, w) = (Arc::clone(&local), Arc::clone(&w2));
      crate::common::watch_off_runtime(move || l.watch(w)).unwrap()
    };

    // Before the hub worker resumes, swap parent/target with a regular file so inotify::add_watch succeeds
    // with a brand-new probe wd while watch_tree_linux's open_dir_nofollow fails with ENOTDIR.
    std::fs::remove_dir_all(dir.join("parent/target")).unwrap();
    dir.write_file("parent/target", "not-a-dir");

    let _ = resume_tx.send(());
    let _err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for refresh error").unwrap();

    // Only pauser's watch must remain; neither old_wd nor the probe wd may leak.
    assert_eq!(count_inotify_watches(), pauser_wd, "stale refresh open_dir_nofollow failure leaked probe wd");

    w2_disposer();
    w2.dispose();
    w1.dispose();
    pauser.dispose();
    wait_until("stale refresh open_dir_nofollow cleanup", || async { count_inotify_watches() <= initial_wd }).await;
  }

  // 2. ENOSPC failure during recursive refresh when replaced directory now has a subdirectory exceeding cap.
  {
    let dir = TempDir::new_canonical("fs-stale-refresh-enospc-fail");
    dir.create_dir("parent/target");
    let target_url = dir_url(&dir, "parent/target/");

    let w1 = WatchHarness::start_exclusive(&fs, &target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
    assert_eq!(count_inotify_watches(), initial_wd + 1);

    std::fs::rename(dir.join("parent"), dir.join("parent_old")).unwrap();
    dir.create_dir("parent/target/sub");

    let quota_guard = MaxOsWatchesGuard::set(1);
    let w2 = Arc::new(Watcher::new(target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, mode: WatchMode::Native, ..Default::default() }));
    let (err_tx, err_rx) = oneshot::channel();
    let err_tx = std::sync::Mutex::new(Some(err_tx));
    let _err_unsub = w2.on_error(move |err| {
      if let Some(tx) = err_tx.lock().unwrap().take() {
        let _ = tx.send(err);
      }
    });
    let w2_disposer = {
      let (l, w) = (Arc::clone(&local), Arc::clone(&w2));
      crate::common::watch_off_runtime(move || l.watch(w)).unwrap()
    };

    let err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for ENOSPC refresh error").unwrap();
    assert_eq!(err.code, FsErrorCode::Busy, "expected Busy on recursive refresh ENOSPC, got {err:?}");
    drop(quota_guard);

    assert_eq!(count_inotify_watches(), initial_wd, "stale recursive refresh ENOSPC leaked inotify wd");

    w2_disposer();
    w2.dispose();
    w1.dispose();
    wait_until("stale refresh enospc cleanup", || async { count_inotify_watches() <= initial_wd }).await;
  }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_stale_dir_replacement_before_upgrade_restores_watch_and_descends() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();

  // 1. Uncovered non-recursive -> recursive upgrade after unwatched parent rename replacement.
  {
    let dir = TempDir::new_canonical("fs-stale-upgrade-uncovered");
    dir.create_dir("parent/target");
    let target_url = dir_url(&dir, "parent/target/");

    let mut non_rec = WatchHarness::start_exclusive(&fs, &target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
    dir.write_file("parent/target/before.txt", "1");
    non_rec.expect(WatchEventKind::Create, "/parent/target/before.txt").await;

    // Rename unwatched parent/ so parent/target/ becomes a new inode without emitting events on target/.
    std::fs::rename(dir.join("parent"), dir.join("parent_old")).unwrap();
    dir.create_dir("parent/target/nested");

    // Upgrading the existing non-recursive watch to recursive must probe and replace the stale wd and descend.
    let mut rec = WatchHarness::start_exclusive(&fs, &target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
    assert_eq!(count_inotify_watches(), initial_wd + 2, "expected refreshed root + nested watch descriptors");

    dir.write_file("parent/target/root_after.txt", "2");
    rec.expect(WatchEventKind::Create, "/parent/target/root_after.txt").await;
    non_rec.expect(WatchEventKind::Create, "/parent/target/root_after.txt").await;

    dir.write_file("parent/target/nested/deep_after.txt", "3");
    rec.expect(WatchEventKind::Create, "/parent/target/nested/deep_after.txt").await;

    rec.dispose();
    non_rec.dispose();
    wait_until("stale upgrade uncovered cleanup", || async { count_inotify_watches() <= initial_wd }).await;
  }

  // 2. Covered non-recursive -> recursive upgrade under a recursive ancestor watch after unwatched outer rename.
  {
    let dir = TempDir::new_canonical("fs-stale-upgrade-covered");
    dir.create_dir("outer/ancestor/target");
    let ancestor_url = dir_url(&dir, "outer/ancestor/");
    let target_url = dir_url(&dir, "outer/ancestor/target/");

    let mut ancestor = WatchHarness::start_exclusive(&fs, &ancestor_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
    let mut non_rec = WatchHarness::start_exclusive(&fs, &target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;

    std::fs::rename(dir.join("outer"), dir.join("outer_old")).unwrap();
    dir.create_dir("outer/ancestor/target/nested");

    let mut rec = WatchHarness::start_exclusive(&fs, &target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;

    dir.write_file("outer/ancestor/target/root_after.txt", "2");
    rec.expect(WatchEventKind::Create, "/outer/ancestor/target/root_after.txt").await;
    non_rec.expect(WatchEventKind::Create, "/outer/ancestor/target/root_after.txt").await;
    ancestor.expect(WatchEventKind::Create, "/outer/ancestor/target/root_after.txt").await;

    dir.write_file("outer/ancestor/target/nested/deep_after.txt", "3");
    rec.expect(WatchEventKind::Create, "/outer/ancestor/target/nested/deep_after.txt").await;
    ancestor.expect(WatchEventKind::Create, "/outer/ancestor/target/nested/deep_after.txt").await;

    rec.dispose();
    non_rec.dispose();
    ancestor.dispose();
    wait_until("stale upgrade covered cleanup", || async { count_inotify_watches() <= initial_wd }).await;
  }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_stale_dir_replacement_before_new_subdir_watch_under_recursive_ancestor() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();

  for recursive in [false, true] {
    let dir = TempDir::new_canonical(&format!("fs-stale-new-subdir-rec-{recursive}"));
    dir.create_dir("outer/ancestor/sub/nested");
    let ancestor_url = dir_url(&dir, "outer/ancestor/");
    let sub_url = dir_url(&dir, "outer/ancestor/sub/");

    let mut ancestor = WatchHarness::start_exclusive(&fs, &ancestor_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
    dir.write_file("outer/ancestor/sub/before.txt", "1");
    ancestor.expect(WatchEventKind::Create, "/outer/ancestor/sub/before.txt").await;

    // Rename unwatched outer/ so outer/ancestor/sub/ remains in os_dirs with a stale wd.
    std::fs::rename(dir.join("outer"), dir.join("outer_old")).unwrap();
    dir.create_dir("outer/ancestor/sub/nested");

    // Adding a brand-new watch on outer/ancestor/sub/ must probe and replace the stale wd.
    let mut sub = WatchHarness::start_exclusive(&fs, &sub_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive, ..Default::default() }).await;

    dir.write_file("outer/ancestor/sub/after.txt", "2");
    sub.expect(WatchEventKind::Create, "/outer/ancestor/sub/after.txt").await;
    ancestor.expect(WatchEventKind::Create, "/outer/ancestor/sub/after.txt").await;

    dir.write_file("outer/ancestor/sub/nested/deep_after.txt", "3");
    if recursive {
      sub.expect(WatchEventKind::Create, "/outer/ancestor/sub/nested/deep_after.txt").await;
    }
    ancestor.expect(WatchEventKind::Create, "/outer/ancestor/sub/nested/deep_after.txt").await;

    sub.dispose();
    ancestor.dispose();
    wait_until("stale new subdir cleanup", || async { count_inotify_watches() <= initial_wd }).await;
  }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_stale_restore_preserves_recursive_ancestor_and_independent_descendants() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();

  // 1. Existing non-recursive subdir watch under an active recursive ancestor:
  // replacing the directory and adding another non-recursive watch on `sub/` must preserve
  // recursive coverage for nested files under `ancestor/`.
  {
    let dir = TempDir::new_canonical("fs-stale-existing-sub-covered");
    dir.create_dir("outer/ancestor/sub/nested");
    let ancestor_url = dir_url(&dir, "outer/ancestor/");
    let sub_url = dir_url(&dir, "outer/ancestor/sub/");

    let mut ancestor = WatchHarness::start_exclusive(&fs, &ancestor_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
    let mut sub1 = WatchHarness::start_exclusive(&fs, &sub_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
    dir.write_file("outer/ancestor/sub/before.txt", "1");
    sub1.expect(WatchEventKind::Create, "/outer/ancestor/sub/before.txt").await;
    ancestor.expect(WatchEventKind::Create, "/outer/ancestor/sub/before.txt").await;

    std::fs::rename(dir.join("outer"), dir.join("outer_old")).unwrap();
    dir.create_dir("outer/ancestor/sub/nested");

    let mut sub2 = WatchHarness::start_exclusive(&fs, &sub_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
    dir.write_file("outer/ancestor/sub/after.txt", "2");
    sub2.expect(WatchEventKind::Create, "/outer/ancestor/sub/after.txt").await;
    ancestor.expect(WatchEventKind::Create, "/outer/ancestor/sub/after.txt").await;

    dir.write_file("outer/ancestor/sub/nested/deep_after.txt", "3");
    ancestor.expect(WatchEventKind::Create, "/outer/ancestor/sub/nested/deep_after.txt").await;

    sub2.dispose();
    sub1.dispose();
    ancestor.dispose();
    wait_until("stale existing sub covered cleanup", || async { count_inotify_watches() <= initial_wd }).await;
  }

  // 2. Non-recursive root watch with independent descendant watches (recursive, non-recursive, and
  // one deleted during replacement): stale restore on `root/` must re-register surviving siblings
  // without aborting on the deleted descendant.
  {
    let dir = TempDir::new_canonical("fs-stale-independent-descendants");
    dir.create_dir("outer/root/keep_rec/deep");
    dir.create_dir("outer/root/keep_nonrec");
    dir.create_dir("outer/root/deleted");
    let root_url = dir_url(&dir, "outer/root/");
    let keep_rec_url = dir_url(&dir, "outer/root/keep_rec/");
    let keep_nonrec_url = dir_url(&dir, "outer/root/keep_nonrec/");
    let deleted_url = dir_url(&dir, "outer/root/deleted/");

    let mut root1 = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
    let mut keep_rec = WatchHarness::start_exclusive(&fs, &keep_rec_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
    let mut keep_nonrec = WatchHarness::start_exclusive(&fs, &keep_nonrec_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
    let deleted = WatchHarness::start_exclusive(&fs, &deleted_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;

    dir.write_file("outer/root/before.txt", "1");
    root1.expect(WatchEventKind::Create, "/outer/root/before.txt").await;

    // Replace unwatched `outer/` and recreate only `keep_rec/deep` and `keep_nonrec` (omit `deleted`).
    std::fs::rename(dir.join("outer"), dir.join("outer_old")).unwrap();
    dir.create_dir("outer/root/keep_rec/deep");
    dir.create_dir("outer/root/keep_nonrec");

    // Adding a non-recursive watch on `outer/root/` triggers stale restore with `!effective_rec`.
    let mut root2 = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;

    dir.write_file("outer/root/after.txt", "2");
    root2.expect(WatchEventKind::Create, "/outer/root/after.txt").await;
    root1.expect(WatchEventKind::Create, "/outer/root/after.txt").await;

    dir.write_file("outer/root/keep_rec/deep/nested.txt", "3");
    keep_rec.expect(WatchEventKind::Create, "/outer/root/keep_rec/deep/nested.txt").await;

    dir.write_file("outer/root/keep_nonrec/direct.txt", "4");
    keep_nonrec.expect(WatchEventKind::Create, "/outer/root/keep_nonrec/direct.txt").await;

    root2.dispose();
    deleted.dispose();
    keep_nonrec.dispose();
    keep_rec.dispose();
    root1.dispose();
    wait_until("stale independent descendants cleanup", || async { count_inotify_watches() <= initial_wd }).await;
  }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_overlapping_recursive_upgrade_during_multi_root_burst_drains_and_commits_cleanly() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-overlap-upgrade-multi-burst");
  dir.create_dir("root/n0");
  dir.create_dir("root/n1");
  for i in 0..32usize {
    dir.create_dir(format!("staging/burst/s{i:02}/deep"));
  }

  let (pause_tx, pause_rx) = oneshot::channel();
  let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let pause_tx = std::sync::Mutex::new(Some(pause_tx));
  let resume_rx = std::sync::Mutex::new(Some(resume_rx));

  let mut non_rec = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "root/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, ..Default::default() }).await;
  let mut n0 = WatchHarness::start_exclusive(
    &fs,
    &dir_url(&dir, "root/n0/"),
    WatchOptions {
      debounce_ms: Some(0),
      filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
        if rel == "burst"
          && let Some(tx) = pause_tx.lock().unwrap().take()
        {
          let _ = tx.send(());
          if let Some(rx) = resume_rx.lock().unwrap().take() {
            let _ = rx.recv();
          }
        }
        true
      }))),
      recursive: true,

      ..Default::default()
    },
  )
  .await;
  let mut n1 = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "root/n1/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;

  std::fs::rename(dir.join("staging/burst"), dir.join("root/n0/burst")).unwrap();
  tokio::time::timeout(Duration::from_secs(5), pause_rx).await.expect("timed out waiting for burst pauser").unwrap();

  // Upgrade existing non-recursive watch on `root/` to recursive while `pending_watch` is populated.
  let w_up = fs.watch_async_with(dir_url(&dir, "root/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await.unwrap();
  let (mut rx_up, _u_up) = watch_rx(&w_up);

  let _ = resume_tx.send(());
  wait_ready(&w_up).await;

  for idx in [0usize, 16, 31] {
    let rel = format!("root/n0/burst/s{idx:02}/deep/p_{idx}.txt");
    let suffix = format!("/{rel}");
    dir.write_file(&rel, "ok");
    assert!(
      crate::common::next_matching_event(&mut rx_up, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with(&suffix)).await.is_some(),
      "upgraded watcher missed queued burst event for {rel}"
    );
    n0.expect(WatchEventKind::Create, &suffix).await;
  }

  dir.write_file("root/n1/sib.txt", "ok");
  assert!(
    crate::common::next_matching_event(&mut rx_up, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/root/n1/sib.txt")).await.is_some(),
    "upgraded watcher missed sibling event"
  );
  n1.expect(WatchEventKind::Create, "/root/n1/sib.txt").await;

  dir.write_file("root/top.txt", "ok");
  non_rec.expect(WatchEventKind::Create, "/root/top.txt").await;

  drop(_u_up);
  w_up.dispose();
  n1.dispose();
  n0.dispose();
  non_rec.dispose();
  wait_until("overlap upgrade cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_stale_recovery_drains_only_stale_subtree_and_preserves_unrelated_pending_queue() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-stale-pending-isolation");
  dir.create_dir("outer/stale");
  dir.create_dir("unrelated");
  for i in 0..32usize {
    dir.create_dir(format!("staging/stale_burst/s{i:02}/deep"));
    dir.create_dir(format!("staging/other_burst/u{i:02}/deep"));
  }

  let (pause_tx, pause_rx) = oneshot::channel();
  let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let pause_tx = std::sync::Mutex::new(Some(pause_tx));
  let resume_rx = std::sync::Mutex::new(Some(resume_rx));

  let mut stale1 = WatchHarness::start_exclusive(
    &fs,
    &dir_url(&dir, "outer/stale/"),
    WatchOptions {
      debounce_ms: Some(0),
      filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
        if rel == "stale_burst"
          && let Some(tx) = pause_tx.lock().unwrap().take()
        {
          let _ = tx.send(());
          if let Some(rx) = resume_rx.lock().unwrap().take() {
            let _ = rx.recv();
          }
        }
        true
      }))),
      recursive: true,

      ..Default::default()
    },
  )
  .await;
  let mut unrelated = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "unrelated/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;

  std::fs::rename(dir.join("staging/stale_burst"), dir.join("outer/stale/stale_burst")).unwrap();
  tokio::time::timeout(Duration::from_secs(5), pause_rx).await.expect("timed out waiting for stale burst pauser").unwrap();

  // While paused, inject a burst into `unrelated/` and replace `outer/` so `outer/stale/` becomes stale.
  std::fs::rename(dir.join("staging/other_burst"), dir.join("unrelated/other_burst")).unwrap();
  std::fs::rename(dir.join("outer"), dir.join("outer_old")).unwrap();
  dir.create_dir("outer/stale/fresh_sub");

  let w_stale2 = fs.watch_async_with(dir_url(&dir, "outer/stale/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await.unwrap();
  let (mut rx_stale2, _u_stale2) = watch_rx(&w_stale2);

  let _ = resume_tx.send(());
  wait_ready(&w_stale2).await;

  // Restored stale watch must deliver events under its fresh subtree.
  dir.write_file("outer/stale/fresh_sub/live.txt", "ok");
  assert!(
    crate::common::next_matching_event(&mut rx_stale2, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/outer/stale/fresh_sub/live.txt"))
      .await
      .is_some(),
    "restored stale watch missed fresh_sub event"
  );
  stale1.expect(WatchEventKind::Create, "/outer/stale/fresh_sub/live.txt").await;

  // Wait for unrelated's queued burst (1 + 32*2 = 65 dirs) to finish watching, then verify deepest leaf.
  wait_until("unrelated burst watched", || async {
    dir.write_file("unrelated/other_burst/u31/deep/probe.txt", "ok");
    let _ = std::fs::remove_file(dir.join("unrelated/other_burst/u31/deep/probe.txt"));
    count_inotify_watches() >= initial_wd + 67
  })
  .await;
  dir.write_file("unrelated/other_burst/u31/deep/final.txt", "ok");
  unrelated.expect(WatchEventKind::Create, "/unrelated/other_burst/u31/deep/final.txt").await;

  drop(_u_stale2);
  w_stale2.dispose();
  stale1.dispose();
  unrelated.dispose();
  wait_until("stale pending isolation cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_watch_tree_enospc_rollback_restores_drained_pending_subtrees() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let local: Arc<dyn FsProvider> = Arc::new(LocalFs::new());
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::clone(&local)).unwrap();
  let dir = TempDir::new_canonical("fs-tree-enospc-restore-pending");
  dir.create_dir("root/nested");
  for i in 0..32usize {
    dir.create_dir(format!("staging/burst/s{i:02}/deep"));
  }

  let (pause_tx, pause_rx) = oneshot::channel();
  let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let pause_tx = std::sync::Mutex::new(Some(pause_tx));
  let resume_rx = std::sync::Mutex::new(Some(resume_rx));

  let mut nested = WatchHarness::start_exclusive(
    &fs,
    &dir_url(&dir, "root/nested/"),
    WatchOptions {
      debounce_ms: Some(0),
      filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
        if rel == "burst"
          && let Some(tx) = pause_tx.lock().unwrap().take()
        {
          let _ = tx.send(());
          if let Some(rx) = resume_rx.lock().unwrap().take() {
            let _ = rx.recv();
          }
        }
        true
      }))),
      recursive: true,

      ..Default::default()
    },
  )
  .await;

  std::fs::rename(dir.join("staging/burst"), dir.join("root/nested/burst")).unwrap();
  tokio::time::timeout(Duration::from_secs(5), pause_rx).await.expect("timed out waiting for burst pauser").unwrap();

  let active_before_cap = count_inotify_watches().saturating_sub(initial_wd);
  // Allow just enough watches for `root/` + a few drained pending dirs before hitting ENOSPC mid-batch.
  let quota_guard = MaxOsWatchesGuard::set(active_before_cap + 4);

  let w_fail = Arc::new(Watcher::new(dir_url(&dir, "root/"), WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, mode: WatchMode::Native, ..Default::default() }));
  let (err_tx, err_rx) = oneshot::channel();
  let err_tx = std::sync::Mutex::new(Some(err_tx));
  let _err_unsub = w_fail.on_error(move |err| {
    if let Some(tx) = err_tx.lock().unwrap().take() {
      let _ = tx.send(err);
    }
  });
  let fail_disposer = {
    let (l, w) = (Arc::clone(&local), Arc::clone(&w_fail));
    crate::common::watch_off_runtime(move || l.watch(w)).unwrap()
  };

  let _ = resume_tx.send(());
  let err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for watch_tree ENOSPC").unwrap();
  assert_eq!(err.code, FsErrorCode::Busy, "expected MaxFilesWatch -> Busy on watch_tree ENOSPC, got {err:?}");

  // Lift the cap and dispose the failed ancestor watcher; nested's rolled-back pending queue must finish watching the burst.
  drop(quota_guard);
  fail_disposer();
  w_fail.dispose();

  // Total watches for root/nested (1) + burst (1) + 32 * (sXX + deep) (64) = 66.
  wait_until("nested burst finished after rollback", || async { count_inotify_watches() >= initial_wd + 66 }).await;
  for idx in [0usize, 16, 31] {
    let rel = format!("root/nested/burst/s{idx:02}/deep/after_rollback_{idx}.txt");
    let suffix = format!("/{rel}");
    dir.write_file(&rel, "ok");
    nested.expect(WatchEventKind::Create, &suffix).await;
  }

  nested.dispose();
  wait_until("tree enospc pending restore cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_watch_tree_and_step_watch_concurrent_mutations_drop_zero_events() {
  use std::sync::atomic::{AtomicBool, Ordering};

  let _test_guard = watch_hub_lock().write().await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-inotify-locked-reg");
  dir.create_dir("tree");
  // > 3x WATCH_SLICE_DIRS (16) so watch_tree_linux registers across multiple locked chunks.
  const TREE_DIRS: usize = 64;
  for i in 0..TREE_DIRS {
    dir.create_dir(format!("tree/d{i:03}"));
  }
  let baseline_wd = count_inotify_watches();
  let tree_path = dir.join("tree");
  let stop_tree = Arc::new(AtomicBool::new(false));
  let stop_tree_bg = Arc::clone(&stop_tree);
  let tree_path_bg = tree_path.clone();
  let mutator = std::thread::spawn(move || {
    let mut seq = 0usize;
    while !stop_tree_bg.load(Ordering::Acquire) {
      let idx = seq % TREE_DIRS;
      let _ = std::fs::write(tree_path_bg.join(format!("d{idx:03}/churn_{seq}.txt")), b"x");
      seq += 1;
      if seq.is_multiple_of(16) {
        std::thread::yield_now();
      }
    }
  });

  let tree_url = dir_url(&dir, "tree/");
  let mut wh = WatchHarness::start_exclusive(&fs, &tree_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
  stop_tree.store(true, Ordering::Release);
  mutator.join().unwrap();

  assert!(count_inotify_watches() > baseline_wd + TREE_DIRS, "expected all tree dirs watched");

  // Every directory across all chunks must deliver post-registration sentinel writes without drops.
  let mut expected_tree: std::collections::HashSet<String> = std::collections::HashSet::new();
  for i in 0..TREE_DIRS {
    let rel = format!("tree/d{i:03}/sentinel_{i:03}.txt");
    dir.write_file(&rel, "ok");
    expected_tree.insert(format!("/{rel}"));
  }
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !expected_tree.is_empty() {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, wh.rx.recv()).await.unwrap_or_else(|_| panic!("timed out waiting for tree sentinels; remaining={}", expected_tree.len())).expect("watcher closed");
    if ev.kind == WatchEventKind::Create {
      expected_tree.retain(|sfx| !ev.url.as_str().ends_with(sfx));
    }
  }

  // Batched step_watch path: move a 48-dir subtree into tree/ so step_watch registers it in slices
  // while a background thread mutates files concurrently; then verify all burst dirs deliver events.
  const BURST_DIRS: usize = 48;
  dir.create_dir("staging/burst");
  for i in 0..BURST_DIRS {
    dir.create_dir(format!("staging/burst/b{i:03}"));
  }
  let burst_dest = dir.join("tree/burst");
  let stop_burst = Arc::new(AtomicBool::new(false));
  let stop_burst_bg = Arc::clone(&stop_burst);
  let burst_dest_bg = burst_dest.clone();
  std::fs::rename(dir.join("staging/burst"), &burst_dest).unwrap();
  let burst_mutator = std::thread::spawn(move || {
    let mut seq = 0usize;
    while !stop_burst_bg.load(Ordering::Acquire) {
      let idx = seq % BURST_DIRS;
      let _ = std::fs::write(burst_dest_bg.join(format!("b{idx:03}/churn_{seq}.txt")), b"y");
      seq += 1;
      if seq.is_multiple_of(16) {
        std::thread::yield_now();
      }
    }
  });

  wait_until("step_watch registered all burst dirs", || async { count_inotify_watches() >= baseline_wd + TREE_DIRS + BURST_DIRS + 2 }).await;
  stop_burst.store(true, Ordering::Release);
  burst_mutator.join().unwrap();

  let mut expected_burst: std::collections::HashSet<String> = std::collections::HashSet::new();
  for i in 0..BURST_DIRS {
    let rel = format!("tree/burst/b{i:03}/burst_sentinel_{i:03}.txt");
    dir.write_file(&rel, "ok");
    expected_burst.insert(format!("/{rel}"));
  }
  let burst_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !expected_burst.is_empty() {
    let rem = burst_deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, wh.rx.recv()).await.unwrap_or_else(|_| panic!("timed out waiting for burst sentinels; remaining={}", expected_burst.len())).expect("watcher closed");
    if ev.kind == WatchEventKind::Create {
      expected_burst.retain(|sfx| !ev.url.as_str().ends_with(sfx));
    }
  }

  wh.dispose();
  wait_until("locked reg test cleanup", || async { count_inotify_watches() <= baseline_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_inotify_concurrent_dir_create_and_immediate_write_during_recursive_watch_registration() {
  use std::sync::atomic::{AtomicBool, Ordering};

  let _test_guard = watch_hub_lock().write().await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-inotify-reg-immediate-write");
  dir.create_dir("root");
  dir.create_dir("root/existing");
  // > 2x WATCH_SLICE_DIRS (16) so watch_tree_linux and step_watch span multiple slices.
  const DIRS: usize = 40;
  for i in 0..DIRS {
    dir.create_dir(format!("root/existing/e{i:02}"));
  }
  let baseline_wd = count_inotify_watches();

  let root_url = dir_url(&dir, "root/");
  let mut wh = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
  assert!(count_inotify_watches() >= baseline_wd + DIRS + 2);

  // Concurrently create a burst of new subdirectories (> WATCH_SLICE_DIRS) and immediately write
  // a file inside each newly created directory while step_watch is actively registering watches.
  const DYN_DIRS: usize = 32;
  let root_path = dir.join("root");
  let stop_bg = Arc::new(AtomicBool::new(false));
  let stop_bg_clone = Arc::clone(&stop_bg);
  let root_path_bg = root_path.clone();
  let creator = std::thread::spawn(move || {
    for i in 0..DYN_DIRS {
      let sub = root_path_bg.join(format!("dyn_{i:02}"));
      std::fs::create_dir(&sub).unwrap();
      std::fs::write(sub.join(format!("immediate_{i:02}.txt")), b"imm").unwrap();
    }
    // Keep writing into already-watched existing dirs while step_watch drains pending_watch.
    let mut seq = 0usize;
    while !stop_bg_clone.load(Ordering::Acquire) {
      let idx = seq % DIRS;
      let _ = std::fs::write(root_path_bg.join(format!("existing/e{idx:02}/concurrent_{seq}.txt")), b"c");
      seq += 1;
      if seq.is_multiple_of(8) {
        std::thread::yield_now();
      }
    }
  });

  // Wait until step_watch has registered every dynamic directory watch.
  wait_until("step_watch registered dynamic dirs", || async { count_inotify_watches() >= baseline_wd + DIRS + DYN_DIRS + 2 }).await;
  stop_bg.store(true, Ordering::Release);
  creator.join().unwrap();

  // Immediately write a follow-up file into every dynamic dir and verify zero dropped events
  // and exact paths (no misattribution across directories).
  let mut expected: std::collections::HashSet<String> = std::collections::HashSet::with_capacity(DYN_DIRS);
  for i in 0..DYN_DIRS {
    let rel = format!("root/dyn_{i:02}/after_{i:02}.txt");
    dir.write_file(&rel, "ok");
    expected.insert(format!("/{rel}"));
  }
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !expected.is_empty() {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, wh.rx.recv()).await.unwrap_or_else(|_| panic!("timed out waiting for dynamic dir writes; remaining={}", expected.len())).expect("watcher closed");
    if ev.kind == WatchEventKind::Create {
      let u = ev.url.as_str();
      // Verify every immediate_XX.txt or after_XX.txt event is attributed to its matching dyn_XX dir.
      if let Some(rest) = u.rsplit_once("/root/dyn_").map(|(_, r)| r)
        && let Some((dir_id, fname)) = rest.split_once('/')
      {
        if let Some(file_id) = fname.strip_prefix("immediate_").and_then(|s| s.strip_suffix(".txt")) {
          assert_eq!(dir_id, file_id, "misattributed immediate file event: {u}");
        }
        if let Some(file_id) = fname.strip_prefix("after_").and_then(|s| s.strip_suffix(".txt")) {
          assert_eq!(dir_id, file_id, "misattributed follow-up file event: {u}");
        }
      }
      expected.retain(|sfx| !u.ends_with(sfx));
    }
  }

  wh.dispose();
  wait_until("concurrent reg immediate write cleanup", || async { count_inotify_watches() <= baseline_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_inotify_ignored_on_dir_delete_prevents_stale_path_misattribution() {
  let _test_guard = watch_hub_lock().write().await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-inotify-ignored-stale");
  dir.create_dir("root");
  let baseline_wd = count_inotify_watches();

  let root_url = dir_url(&dir, "root/");
  let mut wh = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;

  const ROUNDS: usize = 20;
  for r in 0..ROUNDS {
    let victim_rel = format!("root/victim_{r:02}");
    let repl_rel = format!("root/replacement_{r:02}");
    dir.create_dir(&victim_rel);
    wh.expect(WatchEventKind::CreateDir, &format!("/{victim_rel}/")).await;
    wait_until("victim dir watch registered", || async { count_inotify_watches() >= baseline_wd + 2 }).await;

    // Confirm victim dir is actively watched before deletion.
    let vfile = format!("{victim_rel}/before.txt");
    dir.write_file(&vfile, "v");
    wh.expect(WatchEventKind::Create, &format!("/{vfile}")).await;

    // Delete victim dir (kernel emits DELETE_SELF + IGNORED) and immediately create replacement dir.
    std::fs::remove_dir_all(dir.join(&victim_rel)).unwrap();
    dir.create_dir(&repl_rel);
    let rfile = format!("{repl_rel}/fresh_{r:02}.txt");
    let expected_suffix = format!("/{rfile}");
    let stale_prefix = format!("/{victim_rel}/");

    // Wait for replacement dir watch registration, then write fresh file and verify exact path.
    wh.expect(WatchEventKind::CreateDir, &format!("/{repl_rel}/")).await;
    dir.write_file(&rfile, "fresh");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_fresh = false;
    while !saw_fresh {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      let ev = tokio::time::timeout(rem, wh.rx.recv()).await.unwrap_or_else(|_| panic!("round {r}: timed out waiting for {expected_suffix}")).expect("watcher closed");
      let u = ev.url.as_str();
      assert!(!(ev.kind == WatchEventKind::Create && u.contains(&stale_prefix) && u.ends_with(&format!("fresh_{r:02}.txt"))), "round {r}: stale-path misattribution for deleted victim dir: {ev:?}");
      if ev.kind == WatchEventKind::Create && u.ends_with(&expected_suffix) {
        saw_fresh = true;
      }
    }

    std::fs::remove_dir_all(dir.join(&repl_rel)).unwrap();
    wh.expect(WatchEventKind::RemoveDir, &format!("/{repl_rel}/")).await;
  }

  wh.dispose();
  wait_until("ignored stale cleanup", || async { count_inotify_watches() <= baseline_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_inotify_duplicate_registration_keeps_wd_ref_counts_and_max_os_watches_exact() {
  struct ResetMaxWatches;
  impl Drop for ResetMaxWatches {
    fn drop(&mut self) {
      let _ = set_max_os_watches(None);
    }
  }

  let _test_guard = watch_hub_lock().write().await;
  let _reset = ResetMaxWatches;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-inotify-dup-refcount");
  dir.create_dir("tree");
  // > 2x PRUNE_SLICE_DIRS (256) so tail dirs remain in pending_unwatch after dispose.
  for i in 0..600usize {
    dir.create_dir(format!("tree/d{i:04}"));
  }
  let baseline_wd = count_inotify_watches();

  let tree_url = dir_url(&dir, "tree/");
  let target_rel = "tree/d0590";
  let target_url = dir_url(&dir, &format!("{target_rel}/"));

  // Start a recursive watch on tree/, then dispose it so d0590 is removed from os_dirs
  // and queued in pending_unwatch while its (wd, path) entry is still present in wd_to_path.
  let (drop_tx, drop_rx) = oneshot::channel();
  let drop_guard = Arc::new(DropNotify(Some(drop_tx)));
  let rec = WatchHarness::start_exclusive(
    &fs,
    &tree_url,
    WatchOptions {
      debounce_ms: Some(0),
      filter: Some(WatchFilter::Predicate(Arc::new(move |_, _| {
        let _keep = &drop_guard;
        true
      }))),
      recursive: true,
      ..Default::default()
    },
  )
  .await;
  assert!(count_inotify_watches() >= baseline_wd + 590);

  rec.dispose();
  tokio::time::timeout(Duration::from_secs(5), drop_rx).await.expect("timed out waiting for recursive subscriber drop").unwrap();

  // Immediately re-watch d0590 while it is still queued in pending_unwatch (duplicate wd+path registration).
  let mut w1 = WatchHarness::start_exclusive(&fs, &target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, mode: WatchMode::Native, ..Default::default() }).await;

  // Wait for pending_unwatch to drain all other tree/ dirs so only d0590 remains watched (1 active wd).
  wait_until("pending_unwatch drained to single target watch", || async { count_inotify_watches() <= baseline_wd + 1 }).await;

  // Cap MAX_OS_WATCHES at exactly 1 active watch (the exact count for d0590).
  // If wd_ref_counts drifted to 2 on duplicate registration, replacing d0590's inode below
  // would see frees_old == false and fail with ENOSPC (FsErrorCode::Busy).
  let _ = set_max_os_watches(Some(1));

  // Replace d0590 with a fresh directory inode and add a second Native watcher to trigger
  // restore_linux_watch_if_stale(..., replacing = Some(old_wd)).
  let target_path = dir.join(target_rel);
  std::fs::remove_dir(&target_path).unwrap();
  std::fs::create_dir(&target_path).unwrap();

  let mut w2 = WatchHarness::start_exclusive(&fs, &target_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, mode: WatchMode::Native, ..Default::default() }).await;

  // Both watchers must receive events on the replaced directory inode.
  dir.write_file(format!("{target_rel}/after_replace.txt"), "ok");
  w1.expect(WatchEventKind::Create, &format!("/{target_rel}/after_replace.txt")).await;
  w2.expect(WatchEventKind::Create, &format!("/{target_rel}/after_replace.txt")).await;

  w2.dispose();
  w1.dispose();
  let _ = set_max_os_watches(None);
  wait_until("dup refcount cleanup", || async { count_inotify_watches() <= baseline_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_inotify_stale_ignored_does_not_drop_reused_wd() {
  let _test_guard = watch_hub_lock().write().await;
  let baseline_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-wd-reuse-ignored");
  dir.create_dir("a");
  dir.create_dir("b");

  let url_a = url::Url::from_directory_path(dir.join("a")).unwrap();
  let url_b = url::Url::from_directory_path(dir.join("b")).unwrap();
  let opts = WatchOptions { debounce_ms: Some(0), filter: None, recursive: false, mode: WatchMode::Native, ..Default::default() };

  // 1. Rapid dispose + immediate re-watch under a 1-watch cap: async IN_IGNORED from the prior
  //    inotify_rm_watch must never drop the newly-registered watch.
  let _prev_cap = set_max_os_watches(Some(1));
  for i in 0..8usize {
    let target_url = if i % 2 == 0 { &url_a } else { &url_b };
    let target_dir = if i % 2 == 0 { "a" } else { "b" };
    let mut wh = WatchHarness::start_exclusive(&fs, target_url, opts.clone()).await;
    let name = format!("f{i}.txt");
    dir.write_file(format!("{target_dir}/{name}"), "ok");
    wh.expect(WatchEventKind::Create, &format!("/{target_dir}/{name}")).await;
    wh.dispose();
  }

  // 2. Spontaneous kernel IN_IGNORED from rmdir must clean up quota so a fresh watch succeeds
  //    under the same 1-watch cap and receives events.
  dir.create_dir("ephemeral");
  let url_eph = url::Url::from_directory_path(dir.join("ephemeral")).unwrap();
  let wh_eph = WatchHarness::start_exclusive(&fs, &url_eph, opts.clone()).await;
  std::fs::remove_dir(dir.join("ephemeral")).unwrap();
  wait_until("spontaneous IN_IGNORED releases watch", || async { count_inotify_watches() <= baseline_wd }).await;
  wh_eph.dispose();

  dir.create_dir("ephemeral");
  let mut wh_recreated = WatchHarness::start_exclusive(&fs, &url_eph, opts).await;
  dir.write_file("ephemeral/recreated.txt", "ok");
  wh_recreated.expect(WatchEventKind::Create, "/ephemeral/recreated.txt").await;
  wh_recreated.dispose();

  let _ = set_max_os_watches(None);
  wait_until("wd reuse test cleanup", || async { count_inotify_watches() <= baseline_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_inotify_ignored_under_overflow_releases_max_os_watches_quota() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-ignored-overflow-quota");
  dir.create_dir("pause_dir");
  dir.create_dir("victim");
  dir.create_dir("fresh");

  let (paused_tx, paused_rx) = oneshot::channel();
  let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let paused_tx = std::sync::Mutex::new(Some(paused_tx));
  let resume_rx = std::sync::Mutex::new(Some(resume_rx));

  let mut pauser = WatchHarness::start_exclusive(
    &fs,
    &dir_url(&dir, "pause_dir/"),
    WatchOptions {
      debounce_ms: Some(0),
      recursive: false,
      mode: WatchMode::Native,
      filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
        if rel.ends_with("trigger.txt")
          && let Some(tx) = paused_tx.lock().unwrap().take()
        {
          let _ = tx.send(());
          if let Some(rx) = resume_rx.lock().unwrap().take() {
            let _ = rx.recv();
          }
        }
        true
      }))),
      ..Default::default()
    },
  )
  .await;
  let victim = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "victim/"), WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Native, ..Default::default() }).await;

  // Pause HubWorker, flood the 4096-slot HubMsg channel so DELETE_SELF overflows, then rmdir victim/.
  dir.write_file("pause_dir/trigger.txt", "go");
  tokio::time::timeout(Duration::from_secs(3), paused_rx).await.expect("pauser did not trigger").unwrap();
  let (fa, fb) = (dir.join("pause_dir/a.txt"), dir.join("pause_dir/b.txt"));
  for i in 0..5_000u32 {
    std::fs::write(if i % 2 == 0 { &fa } else { &fb }, i.to_le_bytes()).unwrap();
  }
  std::fs::remove_dir(dir.join("victim")).unwrap();

  // Cap MAX_OS_WATCHES at 2: pause_dir (1) + fresh (1). If victim's IN_IGNORED leaked quota,
  // registering fresh/ below would fail with FsErrorCode::Busy.
  let _quota = MaxOsWatchesGuard::set(2);
  let _ = resume_tx.send(());

  let pause_url = dir_url(&dir, "pause_dir/");
  let saw_any = crate::common::next_matching_event(&mut pauser.rx, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Any && e.url == pause_url).await;
  assert!(saw_any.is_some(), "expected overflow WatchEventKind::Any after resuming pauser");

  // Registering a new Native watcher on fresh/ must succeed without hitting MAX_OS_WATCHES.
  let mut fresh = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "fresh/"), WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Native, ..Default::default() }).await;
  dir.write_file("fresh/ok.txt", "1");
  fresh.expect(WatchEventKind::Create, "/fresh/ok.txt").await;

  fresh.dispose();
  victim.dispose();
  pauser.dispose();
  wait_until("overflow quota cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_restore_watch_if_stale_rolls_back_failed_aliased_inode() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let local: Arc<dyn FsProvider> = Arc::new(LocalFs::new());
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::clone(&local)).unwrap();
  let dir = TempDir::new_canonical("fs-restore-stale-alias-rollback");
  dir.create_dir("base/live");
  for i in 0..4usize {
    dir.create_dir(format!("base/live/c{i}"));
  }
  dir.create_dir("other/slot/live");
  dir.create_dir("parked");

  let mut live_w = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "base/live/"), WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Native, ..Default::default() }).await;
  let mut slot_w = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "other/slot/live/"), WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Native, ..Default::default() }).await;
  let baseline_wd = count_inotify_watches();

  // Swap unwatched parent dirs so other/slot/live now aliases base/live's inode (same wd)
  // without emitting MOVE_SELF on base/live.
  std::fs::rename(dir.join("other/slot"), dir.join("parked/slot")).unwrap();
  std::fs::rename(dir.join("base"), dir.join("other/slot")).unwrap();

  // Cap MAX_OS_WATCHES at 2: base/live (1) + 1 child subdir (1) -> 2nd child hits ENOSPC,
  // forcing restore_linux_watch_if_stale on other/slot/live to fail and roll back the aliased wd.
  let quota = MaxOsWatchesGuard::set(2);
  let w_upgrade = Arc::new(Watcher::new(dir_url(&dir, "other/slot/live/"), WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Native, ..Default::default() }));
  let (err_tx, err_rx) = oneshot::channel();
  let err_tx = std::sync::Mutex::new(Some(err_tx));
  let _err_unsub = w_upgrade.on_error(move |err| {
    if let Some(tx) = err_tx.lock().unwrap().take() {
      let _ = tx.send(err);
    }
  });
  let disposer = {
    let (l, w) = (Arc::clone(&local), Arc::clone(&w_upgrade));
    crate::common::watch_off_runtime(move || l.watch(w)).unwrap()
  };

  let err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for aliased restore ENOSPC").unwrap();
  assert_eq!(err.code, FsErrorCode::Busy);

  drop(quota);
  disposer();
  w_upgrade.dispose();

  // Restore original directory layout.
  std::fs::rename(dir.join("other/slot"), dir.join("base")).unwrap();
  std::fs::rename(dir.join("parked/slot"), dir.join("other/slot")).unwrap();

  // base/live must still deliver real events, and slot_w must NOT receive phantom events from base/live's wd.
  dir.write_file("base/live/real.txt", "ok");
  live_w.expect(WatchEventKind::Create, "/base/live/real.txt").await;
  dir.write_file("base/live/real2.txt", "ok2");
  live_w.expect(WatchEventKind::Create, "/base/live/real2.txt").await;

  while let Ok(ev) = slot_w.rx.try_recv() {
    assert!(!ev.url.as_str().ends_with("/real.txt") && !ev.url.as_str().ends_with("/real2.txt"), "failed aliased restore leaked phantom event to slot_w: {ev:?}");
  }

  assert!(count_inotify_watches() <= baseline_wd, "failed aliased restore leaked inotify watches");

  slot_w.dispose();
  live_w.dispose();
  wait_until("aliased restore cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_follow_confined_watch_widens_on_narrow_dispose() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let base_fs = Fs::new();
  let _mount = base_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-follow-confined-widen");
  dir.create_dir("wide/shared");
  dir.create_dir("wide/narrow");
  dir.create_dir("barrier");
  std::os::unix::fs::symlink(dir.join("wide/shared"), dir.join("wide/narrow/link_shared")).unwrap();

  let wide_url = dir_url(&dir, "wide/");
  let narrow_url = dir_url(&dir, "wide/narrow/");
  let wide_fs = base_fs.with_intercept(FsIntercept::allow(wide_url.as_str(), FsPermissionSet::ALL)).unwrap();
  let narrow_fs = base_fs.with_intercept(FsIntercept::allow(narrow_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let (drop_tx, drop_rx) = oneshot::channel();
  let drop_guard = Arc::new(DropNotify(Some(drop_tx)));
  let narrow_opts = WatchOptions {
    debounce_ms: Some(0),
    recursive: true,
    follow_symlinks: true,
    mode: WatchMode::Native,
    filter: Some(WatchFilter::Predicate(Arc::new(move |_, _| {
      let _keep = &drop_guard;
      true
    }))),
    ..Default::default()
  };
  let wide_opts = WatchOptions { debounce_ms: Some(0), recursive: true, follow_symlinks: true, mode: WatchMode::Native, ..Default::default() };
  let narrow_w = WatchHarness::start_exclusive(&narrow_fs, &narrow_url, narrow_opts).await;
  let mut wide_w = WatchHarness::start_exclusive(&wide_fs, &wide_url, wide_opts).await;

  // Disposing narrow_w widens wide/narrow's active confine root to wide/, so wide/narrow/link_shared
  // must immediately receive an inotify watch and deliver events to wide_w.
  narrow_w.dispose();
  tokio::time::timeout(Duration::from_secs(5), drop_rx).await.expect("timed out waiting for narrow watcher drop").unwrap();
  // Register and wait for a barrier watcher on the same HubWorker so remove_os_watch has completed.
  let barrier = WatchHarness::start_exclusive(&base_fs, &dir_url(&dir, "barrier/"), WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Native, ..Default::default() }).await;
  barrier.dispose();

  dir.write_file("wide/narrow/link_shared/restored.txt", "ok");
  wide_w.expect(WatchEventKind::Create, "/wide/narrow/link_shared/restored.txt").await;

  wide_w.dispose();
  drop(wide_fs);
  drop(narrow_fs);
  drop(_mount);
  drop(base_fs);
  wait_until("follow confined widen cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_follow_confined_watch_narrows_on_narrow_add() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = count_inotify_watches();

  let base_fs = Fs::new();
  let _mount = base_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-follow-confined-narrow");
  dir.create_dir("wide/shared");
  dir.create_dir("wide/sub/narrow");
  std::os::unix::fs::symlink(dir.join("wide/shared"), dir.join("wide/sub/narrow/link_shared")).unwrap();

  let wide_conf_url = dir_url(&dir, "wide/");
  let wide_watch_url = dir_url(&dir, "wide/sub/");
  let narrow_url = dir_url(&dir, "wide/sub/narrow/");
  let wide_fs = base_fs.with_intercept(FsIntercept::allow(wide_conf_url.as_str(), FsPermissionSet::ALL)).unwrap();
  let narrow_fs = base_fs.with_intercept(FsIntercept::allow(narrow_url.as_str(), FsPermissionSet::ALL)).unwrap();

  // Pre-warm RootCache for narrow_fs so its confinement-root cache watches are already counted in wds_before.
  narrow_fs.stat(&narrow_url).await.unwrap();

  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, follow_symlinks: true, mode: WatchMode::Native, ..Default::default() };
  let mut wide_w = WatchHarness::start_exclusive(&wide_fs, &wide_watch_url, opts.clone()).await;

  // Before narrowing, wide/sub/narrow/link_shared is watched because wide/shared is within wide/.
  dir.write_file("wide/sub/narrow/link_shared/before.txt", "1");
  wide_w.expect(WatchEventKind::Create, "/wide/sub/narrow/link_shared/before.txt").await;
  let wds_before = count_inotify_watches();

  // Adding narrow_w must NOT blind wide_w: link_shared stays watched for wide_w while narrow_w filters it out.
  let mut narrow_w = WatchHarness::start_exclusive(&narrow_fs, &narrow_url, opts).await;
  assert!(count_inotify_watches() >= wds_before, "adding narrower watcher must not prune link_shared while wide_w is active");

  dir.write_file("wide/sub/narrow/link_shared/during.txt", "2");
  wide_w.expect(WatchEventKind::Create, "/wide/sub/narrow/link_shared/during.txt").await;
  dir.write_file("wide/sub/narrow/inside.txt", "ok");
  narrow_w.expect(WatchEventKind::Create, "/wide/sub/narrow/inside.txt").await;
  while let Ok(ev) = narrow_w.rx.try_recv() {
    assert!(!ev.url.as_str().contains("link_shared"), "narrow_w leaked out-of-confine symlink event: {ev:?}");
  }

  // Once wide_w is disposed, only narrow_w remains, so reconciliation must prune link_shared and never re-attach it.
  wide_w.dispose();
  wait_until("link_shared watch pruned after wide_w disposed", || async { count_inotify_watches() < wds_before }).await;

  dir.write_file("wide/sub/narrow/link_shared/after_dispose.txt", "3");
  dir.write_file("wide/sub/narrow/inside2.txt", "ok2");
  narrow_w.expect(WatchEventKind::Create, "/wide/sub/narrow/inside2.txt").await;
  while let Ok(ev) = narrow_w.rx.try_recv() {
    assert!(!ev.url.as_str().contains("link_shared"), "narrow_w leaked symlink event after reconciliation: {ev:?}");
  }

  narrow_w.dispose();
  drop(narrow_fs);
  drop(wide_fs);
  drop(_mount);
  drop(base_fs);
  wait_until("follow confined narrow cleanup", || async { count_inotify_watches() <= initial_wd }).await;
}

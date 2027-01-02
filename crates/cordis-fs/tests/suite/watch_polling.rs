use crate::common::{TestDir, WatchHarness, confined_local_fs, local_fs, next_matching_event, wait_ready, wait_until, watch_hub_lock, watch_off_runtime, watch_rx};
#[cfg(target_os = "linux")]
use cordis_fs::local::watcher::set_max_os_watches;
use cordis_fs::{FileTimes, Fs, FsErrorCode, FsPermissionSet, FsProvider, LocalFs, WatchEventKind, WatchFilter, WatchMode, WatchOptions, Watcher};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::oneshot;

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
fn count_poll_threads() -> usize {
  let Ok(rd) = std::fs::read_dir("/proc/self/task") else { return 0 };
  rd.flatten().filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok()).filter(|name| name.trim() == "notify-rs poll").count()
}

#[cfg(target_os = "linux")]
fn count_inotify_threads() -> usize {
  let Ok(rd) = std::fs::read_dir("/proc/self/task") else { return 0 };
  rd.flatten().filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok()).filter(|name| name.trim().starts_with("cordis-fs-inot")).count()
}

fn poll_opts(recursive: bool, poll_interval_ms: Option<u64>) -> WatchOptions {
  WatchOptions { debounce_ms: Some(0), recursive, mode: WatchMode::Poll, poll_interval_ms, ..Default::default() }
}

async fn bump_mtime(fs: &Fs, url: &url::Url, delta_ms: i64) {
  let st = fs.stat(url).await.unwrap();
  fs.set_times(url, FileTimes { accessed_ms: None, modified_ms: Some(st.mtime_ms + delta_ms) }).await.unwrap();
}

#[tokio::test]
async fn poll_mode_crud_and_rename_recursive_and_non_recursive() {
  let fs = local_fs();
  let dir = TestDir::new("poll-crud");
  dir.mkdir("sub");

  // 1. Recursive WatchMode::Poll via Fs::watch_with: create, modify, rename, remove.
  let mut rec = WatchHarness::start(&fs, &dir.url(""), poll_opts(true, Some(25))).await;

  let nested_url = dir.url("sub/item.txt");
  dir.write("sub/item.txt", "v1");
  rec.expect(WatchEventKind::Create, "/sub/item.txt").await;

  dir.write("sub/item.txt", "v2-updated");
  bump_mtime(&fs, &nested_url, 2_000).await;
  rec.expect(WatchEventKind::Modify, "/sub/item.txt").await;

  std::fs::rename(dir.join("sub/item.txt"), dir.join("sub/renamed.txt")).unwrap();
  let (mut saw_rm, mut saw_cr) = (false, false);
  let _ = next_matching_event(
    &mut rec.rx,
    Duration::from_secs(5),
    |_| {},
    |e| {
      if e.kind == WatchEventKind::Remove && e.url.as_str().ends_with("/sub/item.txt") {
        saw_rm = true;
      }
      if e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/sub/renamed.txt") {
        saw_cr = true;
      }
      saw_rm && saw_cr
    },
  )
  .await;
  assert!(saw_rm && saw_cr, "expected poll rename to emit Remove + Create, got saw_rm={saw_rm}, saw_cr={saw_cr}");

  std::fs::remove_file(dir.join("sub/renamed.txt")).unwrap();
  rec.expect(WatchEventKind::Remove, "/sub/renamed.txt").await;
  rec.dispose();

  // 2. Non-recursive WatchMode::Poll via direct LocalFs::watch: top-level delivered, nested ignored.
  let _hub_guard = watch_hub_lock().read().await;
  let local = Arc::new(LocalFs::new());
  let w = Arc::new(Watcher::new(dir.url(""), poll_opts(false, Some(25))));
  let (mut rx, _unsub) = watch_rx(&w);
  let disposer = {
    let (l, w_clone) = (Arc::clone(&local), Arc::clone(&w));
    watch_off_runtime(move || l.watch(w_clone)).unwrap()
  };
  wait_ready(&w).await;

  dir.write("sub/deep_ignored.txt", "nope");
  dir.write("top.txt", "yes");

  let mut saw_nested = false;
  let top_ev = next_matching_event(
    &mut rx,
    Duration::from_secs(5),
    |e| {
      if e.url.as_str().ends_with("/sub/deep_ignored.txt") {
        saw_nested = true;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/top.txt"),
  )
  .await;
  assert!(top_ev.is_some(), "expected top-level Create in non-recursive poll mode");
  assert!(!saw_nested, "non-recursive poll mode must not emit nested file events");

  disposer();
  w.dispose();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn auto_mode_falls_back_to_polling_on_registration_enospc() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = crate::common::count_inotify_watches();
  let fs = local_fs();
  let dir = TestDir::new("auto-reg-enospc");

  let _cap = MaxOsWatchesGuard::set(0);
  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Auto, poll_interval_ms: Some(25), ..Default::default() };
  let watcher = fs.watch_async_with(dir.url(""), opts).await.unwrap();
  let err_count = Arc::new(AtomicUsize::new(0));
  let ec = Arc::clone(&err_count);
  let _err_unsub = watcher.on_error(move |_| {
    ec.fetch_add(1, Ordering::AcqRel);
  });
  let (mut rx, _unsub) = watch_rx(&watcher);
  wait_ready(&watcher).await;

  assert_eq!(err_count.load(Ordering::Acquire), 0, "Auto fallback must not emit Busy error");
  assert_eq!(crate::common::count_inotify_watches(), initial_wd, "registration ENOSPC fallback must not allocate inotify wds");
  assert_eq!(count_poll_threads(), 1, "Auto fallback must lazily start shared PollWatcher");

  dir.write("fallback.txt", "hello");
  let ev = next_matching_event(&mut rx, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/fallback.txt")).await;
  assert!(ev.is_some(), "expected Create event via PollWatcher fallback");

  watcher.dispose();
  wait_until("poll thread shutdown after auto registration fallback", || async { count_poll_threads() == 0 }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn auto_mode_falls_back_to_polling_on_step_watch_enospc() {
  let _test_guard = watch_hub_lock().write().await;
  let initial_wd = crate::common::count_inotify_watches();
  let fs = local_fs();
  let dir = TestDir::new("auto-step-enospc");
  dir.mkdir("root");
  for i in 0..6usize {
    dir.mkdir(&format!("staging/burst/d{i}"));
  }

  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Auto, poll_interval_ms: Some(25), ..Default::default() };
  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("root/"), opts).await;
  let err_count = Arc::new(AtomicUsize::new(0));
  let ec = Arc::clone(&err_count);
  let _err_unsub = wh.watcher.on_error(move |_| {
    ec.fetch_add(1, Ordering::AcqRel);
  });
  assert_eq!(count_poll_threads(), 0, "native watch before ENOSPC must spawn zero poll threads");

  // Cap at 2 watches (root + 1 subdir): moving 7-dir burst into root hits ENOSPC in step_watch.
  let _cap = MaxOsWatchesGuard::set(2);
  std::fs::rename(dir.join("staging/burst"), dir.join("root/burst")).unwrap();

  wait_until("step_watch ENOSPC fallback activates poll thread and frees inotify watches", || async { count_poll_threads() == 1 && crate::common::count_inotify_watches() <= initial_wd }).await;
  assert_eq!(err_count.load(Ordering::Acquire), 0, "Auto step_watch fallback must not emit Busy error");

  let any_ev = next_matching_event(&mut wh.rx, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Any && e.url == dir.url("root/")).await;
  assert!(any_ev.is_some(), "Auto step_watch fallback must emit WatchEventKind::Any rescan signal");

  dir.write("root/burst/d5/after_fallback.txt", "ok");
  wh.expect(WatchEventKind::Create, "/root/burst/d5/after_fallback.txt").await;

  wh.dispose();
  wait_until("poll thread shutdown after step_watch fallback", || async { count_poll_threads() == 0 }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn native_mode_emits_busy_without_starting_polling_on_enospc() {
  let _test_guard = watch_hub_lock().write().await;
  let local: Arc<dyn FsProvider> = Arc::new(LocalFs::new());
  let dir = TestDir::new("native-enospc");

  let _cap = MaxOsWatchesGuard::set(0);
  let w = Arc::new(Watcher::new(dir.url(""), WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Native, ..Default::default() }));
  let (err_tx, err_rx) = oneshot::channel();
  let err_tx = Mutex::new(Some(err_tx));
  let _err_unsub = w.on_error(move |err| {
    if let Some(tx) = err_tx.lock().unwrap().take() {
      let _ = tx.send(err);
    }
  });
  let disposer = {
    let (l, w_clone) = (Arc::clone(&local), Arc::clone(&w));
    watch_off_runtime(move || l.watch(w_clone)).unwrap()
  };

  let err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for Native Busy error").unwrap();
  assert_eq!(err.code, FsErrorCode::Busy);
  assert_eq!(count_poll_threads(), 0, "WatchMode::Native must never spawn PollWatcher");

  disposer();
  w.dispose();
}

#[tokio::test]
async fn poll_mode_enforces_filter_temp_files_confinement_policy_and_debounce() {
  let _hub_guard = watch_hub_lock().read().await;
  let dir = TestDir::new("poll-security-filter");
  let outside = TestDir::new("poll-outside");
  outside.write("secret.rs", "outside");
  let root_url = dir.url("");

  // Confined + policy-restricted Fs allowing WATCH only inside dir.
  let conf_fs = confined_local_fs(&root_url, FsPermissionSet::WATCH | FsPermissionSet::READ | FsPermissionSet::WRITE);
  let opts = WatchOptions { filter: Some(WatchFilter::Patterns(vec!["*.rs".into()])), debounce_ms: Some(30), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), ..Default::default() };
  let mut wh = WatchHarness::start_exclusive(&conf_fs, &root_url, opts).await;

  // Ignored by WatchFilter, temporary filename, and symlink escaping confinement.
  dir.write("ignored.txt", "skip");
  dir.write("temp.rs.tmp", "skip");
  #[cfg(unix)]
  dir.symlink(outside.join("secret.rs"), "escape.rs");

  // Allowed file matching filter & confinement.
  dir.write("allowed.rs", "fn main() {}");

  let mut saw_forbidden = false;
  let ev = next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |e| {
      let s = e.url.as_str();
      if s.ends_with("/ignored.txt") || s.ends_with("/temp.rs.tmp") || s.ends_with("/escape.rs") {
        saw_forbidden = true;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/allowed.rs"),
  )
  .await;
  assert!(ev.is_some(), "expected allowed.rs Create event in confined poll mode");
  assert!(!saw_forbidden, "polled events must enforce filter, temporary file check, confinement, and policy");

  wh.dispose();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn poll_interval_reconciliation_and_clean_disposal_without_leaks() {
  let _test_guard = watch_hub_lock().write().await;
  let dir = TestDir::new("poll-reconcile-cleanup");
  dir.mkdir("sub");

  // 1. Native watcher spawns zero poll threads.
  let fs = local_fs();
  let native = WatchHarness::start_exclusive(&fs, &dir.url(""), WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Native, ..Default::default() }).await;
  assert_eq!(count_poll_threads(), 0, "native-only watcher must spawn zero poll threads");
  native.dispose();

  // 2. Overlapping polled roots reconcile to minimum non-zero interval and share one poll thread.
  let mut slow_parent = WatchHarness::start_exclusive(&fs, &dir.url(""), poll_opts(true, Some(10_000))).await;
  wait_until("slow poll thread started", || async { count_poll_threads() == 1 }).await;

  let mut fast_child = WatchHarness::start_exclusive(&fs, &dir.url("sub/"), poll_opts(true, Some(25))).await;
  wait_until("reconciled to single fast poll thread", || async { count_poll_threads() == 1 }).await;

  // Because interval reconciled to 25ms, both parent and child observe changes well before 10s.
  dir.write("sub/fast.txt", "1");
  fast_child.expect(WatchEventKind::Create, "/sub/fast.txt").await;
  slow_parent.expect(WatchEventKind::Create, "/sub/fast.txt").await;

  fast_child.dispose();
  slow_parent.dispose();
  wait_until("poll thread dropped after last polled watcher disposed", || async { count_poll_threads() == 0 }).await;

  // 3. WatcherQuotaSlot is released cleanly on polled watcher disposal.
  let limited = Arc::new(LocalFs::new().with_max_watchers(1));
  let w1 = Arc::new(Watcher::new(dir.url(""), poll_opts(false, Some(25))));
  let d1 = {
    let (l, w) = (Arc::clone(&limited), Arc::clone(&w1));
    watch_off_runtime(move || l.watch(w)).unwrap()
  };
  wait_ready(&w1).await;

  let w2 = Arc::new(Watcher::new(dir.url("sub/"), poll_opts(false, Some(25))));
  let res2 = {
    let (l, w) = (Arc::clone(&limited), Arc::clone(&w2));
    watch_off_runtime(move || l.watch(w))
  };
  assert_eq!(res2.err().expect("quota 1 must reject 2nd polled watcher").code, FsErrorCode::Busy);

  d1();
  w1.dispose();
  wait_until("poll thread and quota released", || async { count_poll_threads() == 0 }).await;

  let w3 = Arc::new(Watcher::new(dir.url("sub/"), poll_opts(false, Some(25))));
  let d3 = {
    let (l, w) = (Arc::clone(&limited), Arc::clone(&w3));
    watch_off_runtime(move || l.watch(w)).unwrap()
  };
  wait_ready(&w3).await;
  d3();
  w3.dispose();
  wait_until("final poll thread released", || async { count_poll_threads() == 0 }).await;
}

#[tokio::test]
async fn mixed_native_and_poll_isolation_and_poll_only_skips_os_watcher() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = local_fs();
  let dir = TestDir::new("mixed-native-poll");

  // 1. Poll-only hub does not start OsWatchTable or allocate inotify watches.
  #[cfg(target_os = "linux")]
  let initial_wd = crate::common::count_inotify_watches();
  let poll_only = WatchHarness::start_exclusive(&fs, &dir.url(""), poll_opts(false, Some(25))).await;
  #[cfg(target_os = "linux")]
  {
    assert_eq!(count_poll_threads(), 1, "poll-only watcher must start poll thread");
    assert_eq!(count_inotify_threads(), 0, "poll-only hub must not start inotify reader thread");
    assert_eq!(crate::common::count_inotify_watches(), initial_wd, "poll-only hub must not allocate inotify watches");
  }
  poll_only.dispose();
  #[cfg(target_os = "linux")]
  wait_until("poll-only thread released", || async { count_poll_threads() == 0 }).await;

  // 2. Mixed Native + Poll on the same directory do not cross-deliver duplicate events.
  let mut native = WatchHarness::start_exclusive(&fs, &dir.url(""), WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Native, ..Default::default() }).await;
  let mut poll = WatchHarness::start_exclusive(&fs, &dir.url(""), poll_opts(false, Some(25))).await;

  dir.write("one.txt", "1");
  dir.write("two.txt", "2");

  // Collect both one.txt and two.txt in any order (PollWatcher readdir order is FS-dependent),
  // then write a subsequent fence.txt to catch any delayed cross-delivered duplicate.
  let (mut native_one, mut poll_one) = (0usize, 0usize);
  let (mut native_two, mut poll_two) = (false, false);
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !(native_one >= 1 && native_two) {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, native.rx.recv()).await.expect("native timed out").expect("native closed");
    if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/one.txt") {
      native_one += 1;
    } else if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/two.txt") {
      native_two = true;
    }
  }
  while !(poll_one >= 1 && poll_two) {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, poll.rx.recv()).await.expect("poll timed out").expect("poll closed");
    if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/one.txt") {
      poll_one += 1;
    } else if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/two.txt") {
      poll_two = true;
    }
  }

  dir.write("fence.txt", "f");
  let nat_fence = next_matching_event(
    &mut native.rx,
    Duration::from_secs(5),
    |e| {
      if e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/one.txt") {
        native_one += 1;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/fence.txt"),
  )
  .await;
  let poll_fence = next_matching_event(
    &mut poll.rx,
    Duration::from_secs(5),
    |e| {
      if e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/one.txt") {
        poll_one += 1;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/fence.txt"),
  )
  .await;
  assert!(nat_fence.is_some() && poll_fence.is_some(), "expected both native and poll watchers to observe fence.txt");
  assert_eq!(native_one, 1, "native watcher must not receive duplicate poll events");
  assert_eq!(poll_one, 1, "poll watcher must not receive duplicate native events");

  native.dispose();
  poll.dispose();
  #[cfg(target_os = "linux")]
  wait_until("poll thread released after mixed test", || async { count_poll_threads() == 0 }).await;
}

#[tokio::test]
async fn poll_watch_propagates_errors_and_unwatches_subsumed_descendants() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = local_fs();
  let dir = TestDir::new("poll-err-and-subsume");
  dir.mkdir("pause_dir");
  dir.mkdir("victim_initial");
  dir.mkdir("keep");
  dir.mkdir("victim_rebuild");
  dir.mkdir("tree/child");

  // Helper to pause the hub worker via a native predicate filter.
  let start_pauser = |name: &str| {
    let pause_url = dir.url("pause_dir/");
    let fs_ref = &fs;
    let trigger_name = name.to_owned();
    async move {
      let (paused_tx, paused_rx) = oneshot::channel();
      let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
      let paused_tx = Mutex::new(Some(paused_tx));
      let resume_rx = Mutex::new(Some(resume_rx));
      let tname = trigger_name.clone();
      let wh = WatchHarness::start_exclusive(
        fs_ref,
        &pause_url,
        WatchOptions {
          debounce_ms: Some(0),
          recursive: false,
          mode: WatchMode::Native,
          filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
            if rel.ends_with(&tname)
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
      (wh, paused_rx, resume_tx)
    }
  };

  // 1. Initial poll watch error propagation: victim_initial is deleted while hub worker is paused.
  let (pauser1, paused_rx1, resume_tx1) = start_pauser("p1.txt").await;
  dir.write("pause_dir/p1.txt", "1");
  tokio::time::timeout(Duration::from_secs(3), paused_rx1).await.expect("pauser1 did not trigger").unwrap();

  let local = Arc::new(LocalFs::new());
  let w_init_fail = Arc::new(Watcher::new(dir.url("victim_initial/"), poll_opts(false, Some(25))));
  let (err_tx1, err_rx1) = oneshot::channel();
  let err_tx1 = Mutex::new(Some(err_tx1));
  let _eu1 = w_init_fail.on_error(move |e| {
    if let Some(tx) = err_tx1.lock().unwrap().take() {
      let _ = tx.send(e);
    }
  });
  let d_init = {
    let (l, w) = (Arc::clone(&local), Arc::clone(&w_init_fail));
    watch_off_runtime(move || l.watch(w)).unwrap()
  };
  std::fs::remove_dir_all(dir.join("victim_initial")).unwrap();
  let _ = resume_tx1.send(());

  let err1 = tokio::time::timeout(Duration::from_secs(5), err_rx1).await.expect("timed out waiting for initial poll watch error").unwrap();
  assert!(matches!(err1.code, FsErrorCode::NotFound | FsErrorCode::Unknown), "expected poll error code, got {:?}", err1.code);
  d_init();
  w_init_fail.dispose();
  pauser1.dispose();
  #[cfg(target_os = "linux")]
  wait_until("zero poll threads after failed initial poll watch", || async { count_poll_threads() == 0 }).await;

  // 2. Interval-reducing poll watch error propagation keeps existing poll watcher alive.
  let mut keep = WatchHarness::start_exclusive(&fs, &dir.url("keep/"), poll_opts(false, Some(150))).await;
  let (pauser2, paused_rx2, resume_tx2) = start_pauser("p2.txt").await;
  dir.write("pause_dir/p2.txt", "2");
  tokio::time::timeout(Duration::from_secs(3), paused_rx2).await.expect("pauser2 did not trigger").unwrap();

  let w_rebuild_fail = Arc::new(Watcher::new(dir.url("victim_rebuild/"), poll_opts(false, Some(25))));
  let (err_tx2, err_rx2) = oneshot::channel();
  let err_tx2 = Mutex::new(Some(err_tx2));
  let _eu2 = w_rebuild_fail.on_error(move |e| {
    if let Some(tx) = err_tx2.lock().unwrap().take() {
      let _ = tx.send(e);
    }
  });
  let d_reb = {
    let (l, w) = (Arc::clone(&local), Arc::clone(&w_rebuild_fail));
    watch_off_runtime(move || l.watch(w)).unwrap()
  };
  std::fs::remove_dir_all(dir.join("victim_rebuild")).unwrap();
  let _ = resume_tx2.send(());

  let err2 = tokio::time::timeout(Duration::from_secs(5), err_rx2).await.expect("timed out waiting for rebuild poll watch error").unwrap();
  assert!(matches!(err2.code, FsErrorCode::NotFound | FsErrorCode::Unknown), "expected rebuild poll error code, got {:?}", err2.code);
  d_reb();
  w_rebuild_fail.dispose();
  pauser2.dispose();

  assert!(!keep.watcher.is_closed(), "keep watcher was unexpectedly closed");
  #[cfg(target_os = "linux")]
  wait_until("keep poll thread remains 1 after failed rebuild", || async { count_poll_threads() == 1 }).await;
  dir.write("keep/still_alive.txt", "ok");
  keep.expect(WatchEventKind::Create, "/keep/still_alive.txt").await;
  keep.dispose();
  #[cfg(target_os = "linux")]
  wait_until("poll thread released after keep disposed", || async { count_poll_threads() == 0 }).await;

  // 3. Adding a recursive poll ancestor unwatches subsumed descendants (no duplicate events).
  let mut child = WatchHarness::start_exclusive(&fs, &dir.url("tree/child/"), poll_opts(true, Some(25))).await;
  let mut parent = WatchHarness::start_exclusive(&fs, &dir.url("tree/"), poll_opts(true, Some(25))).await;

  dir.write("tree/child/a.txt", "a");
  child.expect(WatchEventKind::Create, "/tree/child/a.txt").await;
  parent.expect(WatchEventKind::Create, "/tree/child/a.txt").await;
  dir.write("tree/child/b.txt", "b");

  let (mut child_a, mut parent_a) = (1usize, 1usize);
  let child_b = next_matching_event(
    &mut child.rx,
    Duration::from_secs(5),
    |e| {
      if e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/tree/child/a.txt") {
        child_a += 1;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/tree/child/b.txt"),
  )
  .await;
  let parent_b = next_matching_event(
    &mut parent.rx,
    Duration::from_secs(5),
    |e| {
      if e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/tree/child/a.txt") {
        parent_a += 1;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/tree/child/b.txt"),
  )
  .await;
  assert!(child_b.is_some() && parent_b.is_some(), "expected both child and parent poll watchers to observe b.txt");
  assert_eq!(child_a, 1, "child poll watcher must not receive duplicate events after ancestor subsumption");
  assert_eq!(parent_a, 1, "parent poll watcher must not receive duplicate events after ancestor subsumption");

  child.dispose();
  parent.dispose();
  #[cfg(target_os = "linux")]
  wait_until("poll thread released after subsumption test", || async { count_poll_threads() == 0 }).await;
}

#[tokio::test]
async fn poll_compare_contents_detects_same_mtime_writes_in_isolated_slot() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = local_fs();
  let dir = TestDir::new("poll-compare-contents");
  dir.mkdir("watched");
  dir.mkdir("staging");
  dir.write("watched/target.txt", "aaaa");

  // Pin an explicit mtime on target.txt before starting watchers.
  let target_url = dir.url("watched/target.txt");
  let orig_mtime = fs.stat(&target_url).await.unwrap().mtime_ms - 5_000;
  fs.set_times(&target_url, FileTimes { accessed_ms: None, modified_ms: Some(orig_mtime) }).await.unwrap();

  let mtime_opts = WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Poll, poll_interval_ms: Some(25), compare_contents: false, ..Default::default() };
  let content_opts = WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Poll, poll_interval_ms: Some(25), compare_contents: true, ..Default::default() };
  assert!(!WatchOptions::default().compare_contents, "compare_contents must default to false");

  let mut mtime_w = WatchHarness::start_exclusive(&fs, &dir.url("watched/"), mtime_opts).await;
  let mut content_w = WatchHarness::start_exclusive(&fs, &dir.url("watched/"), content_opts).await;
  #[cfg(target_os = "linux")]
  wait_until("separate mtime and compare_contents poll threads started", || async { count_poll_threads() == 2 }).await;

  // Atomically replace watched/target.txt with equal-length different bytes and identical mtime.
  dir.write("staging/replacement.txt", "bbbb");
  let staged_url = dir.url("staging/replacement.txt");
  fs.set_times(&staged_url, FileTimes { accessed_ms: None, modified_ms: Some(orig_mtime) }).await.unwrap();
  std::fs::rename(dir.join("staging/replacement.txt"), dir.join("watched/target.txt")).unwrap();

  // Sentinel file ensures both poll slots have completed a scan after the replacement.
  dir.write("watched/sentinel.txt", "done");

  let mut content_saw_modify = false;
  let content_sentinel = next_matching_event(
    &mut content_w.rx,
    Duration::from_secs(5),
    |e| {
      if e.kind == WatchEventKind::Modify && e.url.as_str().ends_with("/watched/target.txt") {
        content_saw_modify = true;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/watched/sentinel.txt"),
  )
  .await;
  assert!(content_sentinel.is_some(), "compare_contents poll watcher did not observe sentinel.txt");
  if !content_saw_modify {
    let mod_ev = next_matching_event(&mut content_w.rx, Duration::from_secs(5), |_| {}, |e| e.kind == WatchEventKind::Modify && e.url.as_str().ends_with("/watched/target.txt")).await;
    content_saw_modify = mod_ev.is_some();
  }
  assert!(content_saw_modify, "compare_contents: true must detect equal-length same-mtime content change");

  let mut mtime_saw_modify = false;
  let mtime_sentinel = next_matching_event(
    &mut mtime_w.rx,
    Duration::from_secs(5),
    |e| {
      if e.kind == WatchEventKind::Modify && e.url.as_str().ends_with("/watched/target.txt") {
        mtime_saw_modify = true;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/watched/sentinel.txt"),
  )
  .await;
  assert!(mtime_sentinel.is_some(), "mtime-only poll watcher did not observe sentinel.txt");
  assert!(!mtime_saw_modify, "compare_contents: false must not hash equal-length same-mtime writes");

  content_w.dispose();
  #[cfg(target_os = "linux")]
  wait_until("compare_contents poll thread released independently", || async { count_poll_threads() == 1 }).await;

  mtime_w.dispose();
  #[cfg(target_os = "linux")]
  wait_until("all poll threads released", || async { count_poll_threads() == 0 }).await;
}

#[tokio::test]
async fn poll_compare_contents_modes_do_not_cross_deliver_or_duplicate_events() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = local_fs();
  let dir = TestDir::new("poll-no-cross-deliver");
  dir.mkdir("watched");
  dir.mkdir("staging");
  dir.write("watched/same_mtime.txt", "1111");

  let target_url = dir.url("watched/same_mtime.txt");
  let orig_mtime = fs.stat(&target_url).await.unwrap().mtime_ms - 5_000;
  fs.set_times(&target_url, FileTimes { accessed_ms: None, modified_ms: Some(orig_mtime) }).await.unwrap();

  let mtime_opts = WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Poll, poll_interval_ms: Some(25), compare_contents: false, ..Default::default() };
  let content_opts = WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Poll, poll_interval_ms: Some(25), compare_contents: true, ..Default::default() };

  let mut mtime_w = WatchHarness::start_exclusive(&fs, &dir.url("watched/"), mtime_opts).await;
  let mut content_w = WatchHarness::start_exclusive(&fs, &dir.url("watched/"), content_opts).await;

  // 1. Normal file creation must be delivered exactly once to each mode (zero cross-delivery duplication).
  dir.write("watched/only_once.txt", "a");
  dir.write("watched/fence1.txt", "f1");

  let (mut mtime_once, mut content_once) = (0usize, 0usize);
  let mut mtime_fence1 = false;
  let mut content_fence1 = false;
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !(mtime_once >= 1 && mtime_fence1) {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, mtime_w.rx.recv()).await.expect("mtime_w timed out").expect("mtime_w closed");
    if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/watched/only_once.txt") {
      mtime_once += 1;
    } else if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/watched/fence1.txt") {
      mtime_fence1 = true;
    }
  }
  while !(content_once >= 1 && content_fence1) {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, content_w.rx.recv()).await.expect("content_w timed out").expect("content_w closed");
    if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/watched/only_once.txt") {
      content_once += 1;
    } else if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/watched/fence1.txt") {
      content_fence1 = true;
    }
  }

  // 2. Same-mtime equal-length content swap must only notify compare_contents: true.
  dir.write("staging/rep.txt", "2222");
  let staged_url = dir.url("staging/rep.txt");
  fs.set_times(&staged_url, FileTimes { accessed_ms: None, modified_ms: Some(orig_mtime) }).await.unwrap();
  std::fs::rename(dir.join("staging/rep.txt"), dir.join("watched/same_mtime.txt")).unwrap();
  dir.write("watched/fence2.txt", "f2");

  let mut content_saw_mod = false;
  let mut content_fence2 = false;
  while !(content_saw_mod && content_fence2) {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, content_w.rx.recv()).await.expect("content_w timed out on modify").expect("content_w closed");
    if ev.kind == WatchEventKind::Modify && ev.url.as_str().ends_with("/watched/same_mtime.txt") {
      content_saw_mod = true;
    } else if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/watched/fence2.txt") {
      content_fence2 = true;
    } else if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/watched/only_once.txt") {
      content_once += 1;
    }
  }

  let mut mtime_saw_mod = false;
  let mtime_fence2 = next_matching_event(
    &mut mtime_w.rx,
    Duration::from_secs(5),
    |e| {
      if e.kind == WatchEventKind::Modify && e.url.as_str().ends_with("/watched/same_mtime.txt") {
        mtime_saw_mod = true;
      } else if e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/watched/only_once.txt") {
        mtime_once += 1;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/watched/fence2.txt"),
  )
  .await;
  assert!(mtime_fence2.is_some(), "mtime_w did not observe fence2.txt");
  assert_eq!(mtime_once, 1, "mtime_w must receive only_once.txt exactly once without cross-delivery");
  assert_eq!(content_once, 1, "content_w must receive only_once.txt exactly once without cross-delivery");
  assert!(!mtime_saw_mod, "mtime_w must not receive compare_contents Modify event via cross-delivery");

  content_w.dispose();
  mtime_w.dispose();
  #[cfg(target_os = "linux")]
  wait_until("all poll threads released after cross-delivery test", || async { count_poll_threads() == 0 }).await;
}

#[cfg(unix)]
#[tokio::test]
async fn watch_follow_symlinks_native_and_poll_with_cycle_protection_and_isolation() {
  let _test_guard = watch_hub_lock().write().await;
  assert!(!WatchOptions::default().follow_symlinks, "follow_symlinks must default to false");

  let fs = local_fs();
  let dir = TestDir::new("watch-follow-symlinks");
  dir.mkdir("root");
  dir.mkdir("target/sub");
  dir.mkdir("target_dyn");
  dir.symlink(dir.join("target"), "root/link");
  // Symlink cycles: direct self-loop and mutual loop via target/.
  dir.symlink(dir.join("root"), "root/loop_self");
  dir.symlink(dir.join("root"), "target/loop_back");

  // 1. Native mode: concurrent follow_symlinks: false and follow_symlinks: true with cycles.
  let no_follow_opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Native, follow_symlinks: false, ..Default::default() };
  let follow_opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Native, follow_symlinks: true, ..Default::default() };

  let mut nat_no_follow = WatchHarness::start_exclusive(&fs, &dir.url("root/"), no_follow_opts).await;
  let mut nat_follow = WatchHarness::start_exclusive(&fs, &dir.url("root/"), follow_opts).await;

  dir.write("target/sub/via_link.txt", "linked");
  dir.write("root/direct.txt", "direct");

  nat_follow.expect(WatchEventKind::Create, "/root/link/sub/via_link.txt").await;
  nat_follow.expect(WatchEventKind::Create, "/root/direct.txt").await;

  let mut no_follow_saw_linked = false;
  let got_direct = next_matching_event(
    &mut nat_no_follow.rx,
    Duration::from_secs(5),
    |e| {
      if e.url.as_str().contains("/link/") {
        no_follow_saw_linked = true;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/root/direct.txt"),
  )
  .await;
  assert!(got_direct.is_some(), "native follow_symlinks: false must still observe direct files");
  assert!(!no_follow_saw_linked, "native follow_symlinks: false must not receive symlinked target events");

  // Dynamic symlink creation while watching with follow_symlinks: true.
  dir.symlink(dir.join("target_dyn"), "root/dyn_link");
  nat_follow.expect(WatchEventKind::CreateDir, "/root/dyn_link/").await;
  dir.write("target_dyn/after_link.txt", "ok");
  nat_follow.expect(WatchEventKind::Create, "/root/dyn_link/after_link.txt").await;

  nat_follow.dispose();
  nat_no_follow.dispose();

  // 2. Poll mode: concurrent follow_symlinks: false and follow_symlinks: true with cycles.
  let poll_no_follow_opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), follow_symlinks: false, ..Default::default() };
  let poll_follow_opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), follow_symlinks: true, ..Default::default() };

  let mut poll_no_follow = WatchHarness::start_exclusive(&fs, &dir.url("root/"), poll_no_follow_opts).await;
  let mut poll_follow = WatchHarness::start_exclusive(&fs, &dir.url("root/"), poll_follow_opts).await;

  dir.write("target/sub/poll_linked.txt", "poll-linked");
  dir.write("root/poll_direct.txt", "poll-direct");

  let (mut saw_poll_link, mut saw_poll_direct) = (false, false);
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !(saw_poll_link && saw_poll_direct) {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, poll_follow.rx.recv()).await.expect("poll_follow timed out").expect("poll_follow closed");
    if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/root/link/sub/poll_linked.txt") {
      saw_poll_link = true;
    } else if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/root/poll_direct.txt") {
      saw_poll_direct = true;
    }
  }

  let mut poll_no_follow_saw_linked = false;
  let got_poll_direct = next_matching_event(
    &mut poll_no_follow.rx,
    Duration::from_secs(5),
    |e| {
      if e.url.as_str().contains("/link/") {
        poll_no_follow_saw_linked = true;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/root/poll_direct.txt"),
  )
  .await;
  assert!(got_poll_direct.is_some(), "poll follow_symlinks: false must still observe direct files");
  assert!(!poll_no_follow_saw_linked, "poll follow_symlinks: false must not receive symlinked target events");

  poll_follow.dispose();
  poll_no_follow.dispose();
  #[cfg(target_os = "linux")]
  wait_until("all poll threads released after follow_symlinks test", || async { count_poll_threads() == 0 }).await;
}

#[cfg(unix)]
#[tokio::test]
async fn confined_watch_follow_symlinks_native_blocks_external_escape_and_quota() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-watch-native-symlink");
  dir.mkdir("confined/inner");
  dir.mkdir("outside");
  for i in 0..5usize {
    dir.mkdir(&format!("outside/d{i}"));
  }
  dir.write("outside/secret.txt", "secret-v1");
  dir.write("confined/inner/ok.txt", "ok-v1");

  // External symlinks (dir + file) and an internal symlink inside ConfinedRoot.
  dir.symlink(dir.join("outside"), "confined/escape_dir");
  dir.symlink(dir.join("outside/secret.txt"), "confined/escape_file");
  dir.symlink(dir.join("confined/inner"), "confined/link_in");

  let outside_str = dir.join("outside").to_string_lossy().into_owned();
  let fs = confined_local_fs(&dir.url("confined/"), FsPermissionSet::all());

  let follow_opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Native, follow_symlinks: true, ..Default::default() };

  // Direct watch on external symlink targets must be denied without leaking outside path.
  let err_dir = fs.watch_async_with(dir.url("confined/escape_dir/"), follow_opts.clone()).await.err().expect("external symlink dir watch must fail");
  assert_eq!(err_dir.code, FsErrorCode::InterceptDenied);
  assert!(!err_dir.to_string().contains(&outside_str), "error must not leak external path: {err_dir}");

  let err_file = fs.watch_async_with(dir.url("confined/escape_file"), follow_opts.clone()).await.err().expect("external symlink file watch must fail");
  assert_eq!(err_file.code, FsErrorCode::InterceptDenied);
  assert!(!err_file.to_string().contains(&outside_str), "error must not leak external path: {err_file}");

  // Under a tight OS watch cap (only 2 watches: confined + confined/inner), external symlink
  // subdirs (outside + d0..d4 = 6 dirs) must consume zero OS watch quota.
  #[cfg(target_os = "linux")]
  let baseline_wd = crate::common::count_inotify_watches();
  #[cfg(target_os = "linux")]
  let _cap = MaxOsWatchesGuard::set(2);

  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("confined/"), follow_opts).await;
  let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let err_sink = Arc::clone(&errors);
  let _err_unsub = wh.watcher.on_error(move |e| {
    err_sink.lock().unwrap().push(e.to_string());
  });

  #[cfg(target_os = "linux")]
  assert!(crate::common::count_inotify_watches() <= baseline_wd + 2, "external symlink subdirs must not consume inotify watch descriptors");

  // Create a dynamic external symlink while watching, mutate outside targets, and mutate inside.
  dir.symlink(dir.join("outside"), "confined/dyn_escape");
  dir.write("outside/d0/leak.txt", "leak");
  dir.write("outside/secret.txt", "secret-v2");
  dir.write("confined/inner/in.txt", "inside");
  dir.write("confined/direct.txt", "direct");

  let (mut saw_direct, mut saw_inner, mut saw_escape) = (false, false, false);
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !(saw_direct && saw_inner) {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, wh.rx.recv()).await.expect("confined native watch timed out").expect("watch closed");
    let s = ev.url.as_str();
    if s.contains("outside") || s.contains("/escape_dir/") || s.contains("/dyn_escape/") || s.contains("leak.txt") || s.contains("secret.txt") {
      saw_escape = true;
    }
    if ev.kind == WatchEventKind::Create && s.ends_with("/confined/direct.txt") {
      saw_direct = true;
    } else if ev.kind == WatchEventKind::Create && (s.ends_with("/confined/inner/in.txt") || s.ends_with("/confined/link_in/in.txt")) {
      saw_inner = true;
    }
  }
  assert!(!saw_escape, "confined native watcher must never emit events for external symlink targets");
  let recorded_errors = errors.lock().unwrap().clone();
  assert!(recorded_errors.is_empty(), "confined native watcher must not emit errors: {recorded_errors:?}");

  wh.dispose();
  #[cfg(target_os = "linux")]
  wait_until("confined native watches cleaned up", || async { crate::common::count_inotify_watches() <= baseline_wd }).await;
}

#[cfg(unix)]
#[tokio::test]
async fn confined_watch_follow_symlinks_poll_blocks_external_escape_and_hashing() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-watch-poll-symlink");
  dir.mkdir("confined/inner");
  dir.mkdir("outside/sub");
  dir.write("outside/secret.txt", "secret-v1");
  dir.write("confined/inner/target.txt", "aaaa");

  // External FIFO: if Poll mode with compare_contents: true ever opens/hashes the external target,
  // snapshot or poll scan will block forever on O_RDONLY open().
  let fifo_path = dir.join("outside/hang.fifo");
  crate::common::create_fifo(&fifo_path);

  dir.symlink(dir.join("outside"), "confined/escape_dir");
  dir.symlink(dir.join("outside/secret.txt"), "confined/escape_file");
  dir.symlink(&fifo_path, "confined/escape_fifo");
  dir.symlink(dir.join("confined/inner"), "confined/link_in");
  dir.symlink(dir.join("confined/inner/target.txt"), "confined/link_file");

  let fs = confined_local_fs(&dir.url("confined/"), FsPermissionSet::all());

  for compare_contents in [false, true] {
    let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), compare_contents, follow_symlinks: true, ..Default::default() };
    let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("confined/"), opts).await;
    let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let err_sink = Arc::clone(&errors);
    let _err_unsub = wh.watcher.on_error(move |e| {
      err_sink.lock().unwrap().push(e.to_string());
    });

    // Mutate external targets (must produce zero events and zero errors).
    dir.write("outside/secret.txt", if compare_contents { "secret-v3" } else { "secret-v2" });
    dir.write(&format!("outside/sub/new_{compare_contents}.txt"), "external");

    // Mutate internal files: for compare_contents=true, do an equal-length same-mtime swap.
    let target_url = dir.url("confined/inner/target.txt");
    if compare_contents {
      let st = fs.stat(&target_url).await.unwrap();
      dir.write("confined/inner/target.txt", "bbbb");
      fs.set_times(&target_url, FileTimes { accessed_ms: None, modified_ms: Some(st.mtime_ms) }).await.unwrap();
    } else {
      dir.write("confined/inner/target.txt", "cccc-longer");
      bump_mtime(&fs, &target_url, 2_000).await;
    }
    let direct_name = format!("direct_{compare_contents}.txt");
    dir.write(&format!("confined/{direct_name}"), "ok");

    let (mut saw_direct, mut saw_target, mut saw_escape) = (false, false, false);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(saw_direct && saw_target) {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      let ev = tokio::time::timeout(rem, wh.rx.recv()).await.expect("confined poll watch timed out").expect("watch closed");
      let s = ev.url.as_str();
      if s.contains("outside") || s.contains("/escape_dir") || s.contains("/escape_file") || s.contains("/escape_fifo") || s.contains("secret.txt") {
        saw_escape = true;
      }
      if ev.kind == WatchEventKind::Create && s.ends_with(&format!("/confined/{direct_name}")) {
        saw_direct = true;
      } else if ev.kind == WatchEventKind::Modify && (s.ends_with("/confined/inner/target.txt") || s.ends_with("/confined/link_file") || s.ends_with("/confined/link_in/target.txt")) {
        saw_target = true;
      }
    }
    assert!(!saw_escape, "confined poll watcher (compare_contents={compare_contents}) must never emit events for external symlink targets");
    let recorded_errors = errors.lock().unwrap().clone();
    assert!(recorded_errors.is_empty(), "confined poll watcher must not emit errors: {recorded_errors:?}");

    wh.dispose();
    #[cfg(target_os = "linux")]
    wait_until("confined poll thread shutdown", || async { count_poll_threads() == 0 }).await;
  }
}

#[cfg(unix)]
#[tokio::test]
async fn unconfined_watch_follow_symlinks_cycle_does_not_starve_real_dir_classification() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = local_fs();
  let dir = TestDir::new("unconfined-cycle-seed");
  dir.mkdir("root");
  dir.mkdir("ext_a");
  dir.mkdir("ext_b");
  // Branching mutual external symlink cycle: without visited-inode detection,
  // 2^depth expansion exhausts MAX_KNOWN_DIRS (16,384) and starves real subdirs.
  dir.symlink(dir.join("ext_a"), "root/00_cycle_entry");
  dir.symlink(dir.join("ext_b"), "ext_a/b1");
  dir.symlink(dir.join("ext_b"), "ext_a/b2");
  dir.symlink(dir.join("ext_a"), "ext_b/a1");
  dir.symlink(dir.join("ext_a"), "ext_b/a2");

  // Real subdirectories whose delete/rename classification depends on known_dirs seeding.
  dir.mkdir("root/zz_real_rm/nested");
  dir.mkdir("root/zz_real_mv/nested");

  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Native, follow_symlinks: true, ..Default::default() };
  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("root/"), opts).await;

  // Delete a real subdirectory and verify RemoveDir (not Remove).
  std::fs::remove_dir(dir.join("root/zz_real_rm/nested")).unwrap();
  wh.expect(WatchEventKind::RemoveDir, "/root/zz_real_rm/nested/").await;

  // Rename a real subdirectory and verify RenameDir (not Rename).
  std::fs::rename(dir.join("root/zz_real_mv/nested"), dir.join("root/zz_real_mv/renamed")).unwrap();
  let mv_ev = next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |_| {},
    |e| matches!(e.kind, WatchEventKind::RenameDir | WatchEventKind::CreateDir) && e.url.as_str().ends_with("/root/zz_real_mv/renamed/"),
  )
  .await;
  assert!(mv_ev.is_some(), "expected directory rename event for real subdir after cycle seeding");

  wh.dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn confined_poll_follow_symlinks_sibling_cycle_is_bounded_without_amplification() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-poll-sibling-cycle");
  dir.mkdir("confined/watched");
  dir.mkdir("confined/cycle");
  // Sibling symlink entering a cycle with two self-links (would trigger O(2^39) traversal
  // and 40x phantom cyclic events without canonical-dir visited tracking).
  dir.symlink(std::path::Path::new("../cycle"), "confined/watched/enter");
  dir.symlink(std::path::Path::new("../cycle"), "confined/cycle/loop1");
  dir.symlink(std::path::Path::new("../cycle"), "confined/cycle/loop2");

  let fs = confined_local_fs(&dir.url("confined/"), FsPermissionSet::all());
  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), follow_symlinks: true, ..Default::default() };

  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("confined/watched/"), opts).await;

  dir.write("confined/cycle/one.txt", "hello");
  let mut one_count = 0usize;
  let mut phantom_cycle_events = Vec::new();
  let got_one = next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |e| {
      let s = e.url.as_str();
      if s.contains("/loop1") || s.contains("/loop2") {
        phantom_cycle_events.push(s.to_owned());
      }
      if e.kind == WatchEventKind::Create && s.ends_with("/watched/enter/one.txt") {
        one_count += 1;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/watched/enter/one.txt"),
  )
  .await;
  assert!(got_one.is_some(), "expected Create event for /watched/enter/one.txt");

  // Write a fence file to flush any remaining events from the poll tick containing one.txt.
  dir.write("confined/watched/fence.txt", "done");
  let got_fence = next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |e| {
      let s = e.url.as_str();
      if s.contains("/loop1") || s.contains("/loop2") {
        phantom_cycle_events.push(s.to_owned());
      }
      if e.kind == WatchEventKind::Create && s.ends_with("/watched/enter/one.txt") {
        one_count += 1;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/watched/fence.txt"),
  )
  .await;
  assert!(got_fence.is_some(), "expected Create event for /watched/fence.txt");
  assert_eq!(one_count, 1, "expected exactly 1 event for one.txt without cyclic amplification");
  assert!(phantom_cycle_events.is_empty(), "must not emit phantom cyclic events: {phantom_cycle_events:?}");

  wh.dispose();
  #[cfg(target_os = "linux")]
  wait_until("confined poll thread shutdown after cycle test", || async { count_poll_threads() == 0 }).await;
}

#[cfg(unix)]
#[tokio::test]
async fn confined_native_follow_symlinks_tracks_writes_in_renamed_directory() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-native-rename-dir");
  dir.mkdir("confined/a/sub");

  let fs = confined_local_fs(&dir.url("confined/"), FsPermissionSet::all());
  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Native, follow_symlinks: true, ..Default::default() };

  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("confined/"), opts).await;

  std::fs::rename(dir.join("confined/a"), dir.join("confined/b")).unwrap();
  wh.expect_dir_rename("/confined/a/", "/confined/b/").await;

  // Writes directly inside the renamed directory and its nested subdir must deliver events.
  dir.write("confined/b/after.txt", "renamed");
  wh.expect(WatchEventKind::Create, "/confined/b/after.txt").await;

  dir.write("confined/b/sub/nested.txt", "nested");
  wh.expect(WatchEventKind::Create, "/confined/b/sub/nested.txt").await;

  wh.dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn confined_poll_overlapping_confine_roots_refcount_and_rescan() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-poll-overlap-roots");
  dir.mkdir("wide/narrow");
  dir.mkdir("wide/shared");
  dir.mkdir("sync");
  dir.symlink(dir.join("wide/shared"), "wide/narrow/link_shared");

  let sync_fs = local_fs();
  let sync_hub = || async {
    let opts = WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Native, ..Default::default() };
    let s1 = WatchHarness::start_exclusive(&sync_fs, &dir.url("sync/"), opts.clone()).await;
    let s2 = WatchHarness::start_exclusive(&sync_fs, &dir.url("sync/"), opts).await;
    s1.dispose();
    s2.dispose();
  };

  let wide_fs = confined_local_fs(&dir.url("wide/"), FsPermissionSet::all());
  let narrow_fs = confined_local_fs(&dir.url("wide/narrow/"), FsPermissionSet::all());
  let poll_follow = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), follow_symlinks: true, ..Default::default() };

  // 1. Wider confined watcher observes symlink target inside `wide/`.
  let mut wide_w1 = WatchHarness::start_exclusive(&wide_fs, &dir.url("wide/narrow/"), poll_follow.clone()).await;
  dir.write("wide/shared/step1.txt", "s1");
  wide_w1.expect(WatchEventKind::Create, "/wide/narrow/link_shared/step1.txt").await;

  // 2. Adding a narrower confined watcher must NOT starve the wider watcher, while per-subscriber
  //    confinement still blocks external symlink events from reaching the narrower subscriber.
  let mut narrow_w = WatchHarness::start_exclusive(&narrow_fs, &dir.url("wide/narrow/"), poll_follow.clone()).await;
  dir.write("wide/shared/step2_wide_only.txt", "s2");
  dir.write("wide/narrow/fence2.txt", "f2");

  let mut narrow_saw_step2 = false;
  let got_f2_narrow = next_matching_event(
    &mut narrow_w.rx,
    Duration::from_secs(5),
    |e| {
      if e.url.as_str().contains("step2_wide_only.txt") {
        narrow_saw_step2 = true;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/wide/narrow/fence2.txt"),
  )
  .await;
  let (mut wide_saw_step2, mut wide_saw_f2) = (false, false);
  let got_wide2 = next_matching_event(
    &mut wide_w1.rx,
    Duration::from_secs(5),
    |_| {},
    |e| {
      if e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/wide/narrow/link_shared/step2_wide_only.txt") {
        wide_saw_step2 = true;
      } else if e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/wide/narrow/fence2.txt") {
        wide_saw_f2 = true;
      }
      wide_saw_step2 && wide_saw_f2
    },
  )
  .await;
  assert!(got_f2_narrow.is_some(), "expected fence2.txt on narrow watcher");
  assert!(got_wide2.is_some(), "expected both step2_wide_only.txt and fence2.txt on wide watcher");
  assert!(!narrow_saw_step2, "narrower subscriber must never receive symlink events outside wide/narrow/");

  // 3. A second subscriber sharing the wider root keeps it active when the first wide subscriber leaves.
  let mut wide_w2 = WatchHarness::start_exclusive(&wide_fs, &dir.url("wide/narrow/"), poll_follow.clone()).await;
  wide_w1.dispose();
  sync_hub().await;

  dir.write("wide/shared/step3_still_wide.txt", "s3");
  dir.write("wide/narrow/fence3.txt", "f3");

  let mut narrow_saw_step3 = false;
  let got_f3_narrow = next_matching_event(
    &mut narrow_w.rx,
    Duration::from_secs(5),
    |e| {
      if e.url.as_str().contains("step3_still_wide.txt") {
        narrow_saw_step3 = true;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/wide/narrow/fence3.txt"),
  )
  .await;
  let (mut wide2_saw_step3, mut wide2_saw_f3) = (false, false);
  let got_wide3 = next_matching_event(
    &mut wide_w2.rx,
    Duration::from_secs(5),
    |_| {},
    |e| {
      if e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/wide/narrow/link_shared/step3_still_wide.txt") {
        wide2_saw_step3 = true;
      } else if e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/wide/narrow/fence3.txt") {
        wide2_saw_f3 = true;
      }
      wide2_saw_step3 && wide2_saw_f3
    },
  )
  .await;
  assert!(got_f3_narrow.is_some(), "expected fence3.txt on narrow watcher");
  assert!(got_wide3.is_some(), "shared wider root must remain active until final wider subscriber leaves");
  assert!(!narrow_saw_step3, "narrower subscriber must still be blocked from wide/shared/");

  // 4. Removing the final wider subscriber narrows the active poll root back to wide/narrow/,
  //    and re-adding a wider subscriber widens it again (narrow-then-wide order).
  wide_w2.dispose();
  sync_hub().await;

  dir.write("wide/shared/step4_narrow_only.txt", "s4");
  dir.write("wide/narrow/fence4.txt", "f4");
  let mut narrow_saw_step4 = false;
  let got_f4_narrow = next_matching_event(
    &mut narrow_w.rx,
    Duration::from_secs(5),
    |e| {
      if e.url.as_str().contains("step4_narrow_only.txt") {
        narrow_saw_step4 = true;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/wide/narrow/fence4.txt"),
  )
  .await;
  assert!(got_f4_narrow.is_some(), "expected fence4.txt on narrow watcher");
  assert!(!narrow_saw_step4, "narrower watcher must not observe wide/shared/ after wide subscribers leave");

  let mut wide_w3 = WatchHarness::start_exclusive(&wide_fs, &dir.url("wide/narrow/"), poll_follow).await;
  dir.write("wide/shared/step5_rewidened.txt", "s5");
  wide_w3.expect(WatchEventKind::Create, "/wide/narrow/link_shared/step5_rewidened.txt").await;

  wide_w3.dispose();
  narrow_w.dispose();
  #[cfg(target_os = "linux")]
  wait_until("confined poll thread shutdown after overlap test", || async { count_poll_threads() == 0 }).await;
}

#[cfg(unix)]
#[tokio::test]
async fn confined_poll_sibling_symlink_alias_and_multi_hop_cycles() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-poll-alias-cycles");
  dir.mkdir("confined/real/sub");
  dir.mkdir("confined/cyc_a");
  dir.mkdir("confined/cyc_b");
  dir.symlink(std::path::Path::new("real"), "confined/alias");
  dir.symlink(std::path::Path::new("."), "confined/real/self_loop");
  dir.symlink(std::path::Path::new("../cyc_b"), "confined/cyc_a/to_b");
  dir.symlink(std::path::Path::new("../cyc_a"), "confined/cyc_b/to_a");

  let fs = confined_local_fs(&dir.url("confined/"), FsPermissionSet::all());
  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), follow_symlinks: true, ..Default::default() };
  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("confined/"), opts).await;

  dir.write("confined/real/sub/hello.txt", "hi");
  dir.write("confined/cyc_a/ping.txt", "pong");

  let (mut saw_real, mut saw_alias, mut saw_cyc_a, mut saw_cyc_b_alias) = (false, false, false, false);
  let mut phantom = Vec::new();
  let got_all = next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |_| {},
    |e| {
      let s = e.url.as_str();
      if s.contains("/self_loop") || s.contains("/to_b/to_a") || s.contains("/to_a/to_b") {
        phantom.push(s.to_owned());
      }
      if e.kind == WatchEventKind::Create {
        if s.ends_with("/confined/real/sub/hello.txt") {
          saw_real = true;
        } else if s.ends_with("/confined/alias/sub/hello.txt") {
          saw_alias = true;
        } else if s.ends_with("/confined/cyc_a/ping.txt") {
          saw_cyc_a = true;
        } else if s.ends_with("/confined/cyc_b/to_a/ping.txt") {
          saw_cyc_b_alias = true;
        }
      }
      saw_real && saw_alias && saw_cyc_a && saw_cyc_b_alias
    },
  )
  .await;
  assert!(got_all.is_some(), "expected events on both real and sibling alias paths (saw_real={saw_real}, saw_alias={saw_alias}, saw_cyc_a={saw_cyc_a}, saw_cyc_b_alias={saw_cyc_b_alias})");
  assert!(phantom.is_empty(), "must not emit phantom cycle events: {phantom:?}");

  wh.dispose();
  #[cfg(target_os = "linux")]
  wait_until("confined poll thread shutdown after alias test", || async { count_poll_threads() == 0 }).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_follow_confined_watches_across_confined_symlinks_and_blocks_escape() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("linux-follow-confined-pinned");
  let outside = TestDir::new("linux-follow-confined-outside");
  dir.mkdir("confined/target/nested");
  dir.symlink(std::path::Path::new("target"), "confined/link_dir");
  dir.symlink(outside.path(), "confined/escape_dir");

  let fs = confined_local_fs(&dir.url("confined/"), FsPermissionSet::all());
  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Native, follow_symlinks: true, ..Default::default() };
  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("confined/"), opts).await;

  dir.write("confined/target/nested/inside.txt", "ok");
  let (mut saw_target, mut saw_link) = (false, false);
  let got_both = next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |_| {},
    |e| {
      if e.kind == WatchEventKind::Create {
        if e.url.as_str().ends_with("/confined/target/nested/inside.txt") {
          saw_target = true;
        } else if e.url.as_str().ends_with("/confined/link_dir/nested/inside.txt") {
          saw_link = true;
        }
      }
      saw_target && saw_link
    },
  )
  .await;
  assert!(got_both.is_some(), "expected Linux FollowConfined events through confined symlink (saw_target={saw_target}, saw_link={saw_link})");

  outside.write("secret.txt", "nope");
  dir.write("confined/fence.txt", "done");
  let mut saw_escape = false;
  let got_fence = next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |e| {
      if e.url.as_str().contains("secret.txt") || e.url.as_str().contains("escape_dir") {
        saw_escape = true;
      }
    },
    |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/confined/fence.txt"),
  )
  .await;
  assert!(got_fence.is_some(), "expected fence.txt Create event");
  assert!(!saw_escape, "FollowConfined must never emit events from escaping symlink target");

  wh.dispose();
}

#[tokio::test]
async fn confined_poll_hash_cap_skips_oversized_file_hashing_but_keeps_mtime_fallback() {
  use cordis_fs::local::watcher::MAX_POLL_HASH_BYTES;
  use std::io::{Seek, SeekFrom, Write};

  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-poll-hash-cap");
  dir.mkdir("confined");
  let small_path = dir.write("confined/small.bin", "aaaaaaaaaaaaaaaa");
  let large_path = dir.join("confined/large.bin");
  {
    let f = std::fs::File::create(&large_path).unwrap();
    f.set_len(MAX_POLL_HASH_BYTES + 1).unwrap();
  }
  let small_mtime = std::fs::metadata(&small_path).unwrap().modified().unwrap();
  let large_mtime = std::fs::metadata(&large_path).unwrap().modified().unwrap();

  let fs = confined_local_fs(&dir.url("confined/"), FsPermissionSet::all());
  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), compare_contents: true, follow_symlinks: true, ..Default::default() };
  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("confined/"), opts).await;

  // Mutate both files in-place with identical length and restored mtime.
  {
    let mut f = std::fs::OpenOptions::new().write(true).open(&large_path).unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(&[0x5a]).unwrap();
    f.set_modified(large_mtime).unwrap();
  }
  {
    let mut f = std::fs::OpenOptions::new().write(true).open(&small_path).unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(b"bbbbbbbbbbbbbbbb").unwrap();
    f.set_modified(small_mtime).unwrap();
  }

  // Small file must emit Modify via content hash; oversized file must skip hashing (no Modify).
  let mut saw_large_same_mtime = false;
  let got_small = next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |e| {
      if e.kind == WatchEventKind::Modify && e.url.as_str().ends_with("/confined/large.bin") {
        saw_large_same_mtime = true;
      }
    },
    |e| e.kind == WatchEventKind::Modify && e.url.as_str().ends_with("/confined/small.bin"),
  )
  .await;
  assert!(got_small.is_some(), "expected compare_contents Modify on small.bin with same mtime/len");
  assert!(!saw_large_same_mtime, "oversized file > MAX_POLL_HASH_BYTES must skip content hashing");

  // Bumping mtime on the oversized file must still trigger Modify via metadata comparison.
  bump_mtime(&fs, &dir.url("confined/large.bin"), 2_000).await;
  wh.expect(WatchEventKind::Modify, "/confined/large.bin").await;

  wh.dispose();
  #[cfg(target_os = "linux")]
  wait_until("confined poll thread shutdown after hash cap test", || async { count_poll_threads() == 0 }).await;
}

#[tokio::test]
async fn confined_poll_add_and_remove_respect_poll_interval_without_unscheduled_rescan() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-poll-schedule");
  dir.mkdir("a");
  dir.mkdir("b");
  dir.mkdir("fence");

  let fs_a = confined_local_fs(&dir.url("a/"), FsPermissionSet::all());
  let fs_b = confined_local_fs(&dir.url("b/"), FsPermissionSet::all());
  let fs_fence = local_fs();

  let slow_opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(60_000), follow_symlinks: true, ..Default::default() };
  let mut w_a = WatchHarness::start_exclusive(&fs_a, &dir.url("a/"), slow_opts.clone()).await;

  // Mutate dir a/ after w_a's initial snapshot.
  dir.write("a/pending.txt", "v1");

  // Adding and removing another slow confined poll watch must NOT trigger an immediate rescan of a/.
  let w_b = WatchHarness::start_exclusive(&fs_b, &dir.url("b/"), slow_opts).await;
  w_b.dispose();

  // Synchronize through a native watcher on an unrelated directory (zero wall-clock sleep).
  let mut fence = WatchHarness::start_exclusive(&fs_fence, &dir.url("fence/"), WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Native, ..Default::default() }).await;
  dir.write("fence/ping.txt", "1");
  fence.expect(WatchEventKind::Create, "/fence/ping.txt").await;
  fence.dispose();

  assert!(w_a.rx.try_recv().is_err(), "adding/removing a slow confined poll watch must not trigger an unscheduled rescan");

  // Adding a faster confined poll watch SHOULD shorten next_tick and deliver a/pending.txt promptly.
  let fast_opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), follow_symlinks: true, ..Default::default() };
  let w_fast = WatchHarness::start_exclusive(&fs_b, &dir.url("b/"), fast_opts).await;
  w_a.expect(WatchEventKind::Create, "/a/pending.txt").await;

  w_fast.dispose();
  w_a.dispose();
  #[cfg(target_os = "linux")]
  wait_until("confined poll thread shutdown after schedule test", || async { count_poll_threads() == 0 }).await;
}

#[cfg(unix)]
#[tokio::test]
async fn confined_poll_capability_anchored_scan_hashes_nested_and_symlinked_files() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-poll-cap-scan");
  dir.mkdir("confined/deep/nested");
  dir.mkdir("confined/targets");
  dir.mkdir("outside");
  let nested_file = dir.write("confined/deep/nested/doc.txt", "aaaa");
  let target_file = dir.write("confined/targets/linked.txt", "1111");
  dir.write("outside/secret.txt", "secret");
  dir.symlink(dir.join("confined/targets/linked.txt"), "confined/sym_file.txt");
  dir.symlink(dir.join("outside"), "confined/escape_dir");

  let nested_mtime = std::fs::metadata(&nested_file).unwrap().modified().unwrap();
  let target_mtime = std::fs::metadata(&target_file).unwrap().modified().unwrap();

  let fs = confined_local_fs(&dir.url("confined/"), FsPermissionSet::all());
  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), compare_contents: true, follow_symlinks: true, ..Default::default() };
  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("confined/"), opts).await;

  // Rewrite both nested and symlinked files with same length + restored mtime to exercise capability-anchored hashing.
  std::fs::write(&nested_file, "bbbb").unwrap();
  std::fs::File::options().write(true).open(&nested_file).unwrap().set_modified(nested_mtime).unwrap();
  std::fs::write(&target_file, "2222").unwrap();
  std::fs::File::options().write(true).open(&target_file).unwrap().set_modified(target_mtime).unwrap();
  dir.write("outside/new_secret.txt", "nope");

  let (mut saw_nested, mut saw_sym, mut saw_escape) = (false, false, false);
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !(saw_nested && saw_sym) {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ev = tokio::time::timeout(rem, wh.rx.recv()).await.expect("timed out waiting for cap-anchored hash events").expect("watcher closed");
    if ev.url.as_str().contains("escape_dir") || ev.url.as_str().contains("secret") {
      saw_escape = true;
    }
    if ev.kind == WatchEventKind::Modify && ev.url.as_str().ends_with("/confined/deep/nested/doc.txt") {
      saw_nested = true;
    } else if ev.kind == WatchEventKind::Modify && ev.url.as_str().ends_with("/confined/sym_file.txt") {
      saw_sym = true;
    }
  }
  assert!(!saw_escape, "capability-anchored confined poll scan must never leak outside files");

  wh.dispose();
  #[cfg(target_os = "linux")]
  wait_until("confined poll thread shutdown after cap scan test", || async { count_poll_threads() == 0 }).await;
}

#[cfg(unix)]
#[tokio::test]
async fn confined_poll_wide_sibling_tree_bounds_open_fds_and_scans_all_dirs() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-poll-wide-siblings");
  // Create 96 sibling subdirectories (exceeding MAX_OPEN_SCAN_DIRS = 64).
  for i in 0..96usize {
    dir.write(&format!("confined/d_{i:03}/init.txt"), "init");
  }

  let fs = confined_local_fs(&dir.url("confined/"), FsPermissionSet::all());
  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), follow_symlinks: true, ..Default::default() };
  let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("confined/"), opts).await;

  // Mutate files in early, middle, and late sibling dirs (beyond MAX_OPEN_SCAN_DIRS).
  dir.write("confined/d_000/added.txt", "first");
  dir.write("confined/d_048/added.txt", "mid");
  dir.write("confined/d_095/added.txt", "last");

  let (mut saw_first, mut saw_mid, mut saw_last) = (false, false, false);
  let got_all = next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |_| {},
    |e| {
      if e.kind == WatchEventKind::Create {
        let s = e.url.as_str();
        if s.ends_with("/confined/d_000/added.txt") {
          saw_first = true;
        } else if s.ends_with("/confined/d_048/added.txt") {
          saw_mid = true;
        } else if s.ends_with("/confined/d_095/added.txt") {
          saw_last = true;
        }
      }
      saw_first && saw_mid && saw_last
    },
  )
  .await;
  assert!(got_all.is_some(), "expected all wide sibling dir events without skipping (saw_first={saw_first}, saw_mid={saw_mid}, saw_last={saw_last})");

  wh.dispose();
  #[cfg(target_os = "linux")]
  wait_until("confined poll thread shutdown after wide sibling test", || async { count_poll_threads() == 0 }).await;
}

#[cfg(unix)]
async fn start_hub_pauser(fs: &Fs, pause_url: &url::Url, trigger_name: &str) -> (WatchHarness, oneshot::Receiver<()>, std::sync::mpsc::SyncSender<()>) {
  let (paused_tx, paused_rx) = oneshot::channel();
  let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let paused_tx = Mutex::new(Some(paused_tx));
  let resume_rx = Mutex::new(Some(resume_rx));
  let tname = trigger_name.to_owned();
  let wh = WatchHarness::start_exclusive(
    fs,
    pause_url,
    WatchOptions {
      debounce_ms: Some(0),
      recursive: false,
      mode: WatchMode::Native,
      filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
        if rel.ends_with(&tname)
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
  (wh, paused_rx, resume_tx)
}

#[cfg(unix)]
#[tokio::test]
async fn confined_poll_rejects_nonexistent_child_under_file_root_and_symlink_toctou() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-poll-file-root-reject");
  dir.mkdir("pause_dir");
  dir.mkdir("root_replaced/sub");
  dir.write("sym_root.txt", "initial");
  let outside = dir.write("outside.txt", "outside");

  let unconfined = local_fs();
  let poll_follow = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), follow_symlinks: true, ..Default::default() };

  // 1. Directory confinement root replaced by a regular file before hub registers child watch.
  let (pauser1, paused_rx1, resume_tx1) = start_hub_pauser(&unconfined, &dir.url("pause_dir/"), "p1.txt").await;
  dir.write("pause_dir/p1.txt", "1");
  tokio::time::timeout(Duration::from_secs(3), paused_rx1).await.expect("pauser1 did not trigger").unwrap();

  let conf_dir_fs = confined_local_fs(&dir.url("root_replaced/"), FsPermissionSet::all());
  let w_child = conf_dir_fs.watch_async_with(dir.url("root_replaced/sub/"), poll_follow.clone()).await.unwrap();
  let (err_tx1, err_rx1) = oneshot::channel();
  let err_tx1 = Mutex::new(Some(err_tx1));
  let _eu1 = w_child.on_error(move |e| {
    if let Some(tx) = err_tx1.lock().unwrap().take() {
      let _ = tx.send(e);
    }
  });
  let ready1 = Arc::new(AtomicUsize::new(0));
  let r1 = Arc::clone(&ready1);
  let _ru1 = w_child.on_ready(move || {
    r1.fetch_add(1, Ordering::AcqRel);
  });

  std::fs::remove_dir_all(dir.join("root_replaced")).unwrap();
  std::fs::write(dir.join("root_replaced"), "now-a-regular-file").unwrap();
  let _ = resume_tx1.send(());

  let err1 = tokio::time::timeout(Duration::from_secs(5), err_rx1).await.expect("timed out waiting for nonexistent child under file root error").unwrap();
  assert_eq!(err1.code, FsErrorCode::NotFound, "nonexistent child under file root must fail with NotFound, got {err1:?}");
  assert_eq!(ready1.load(Ordering::Acquire), 0, "invalid confined poll root must never emit ready");
  w_child.dispose();
  pauser1.dispose();
  #[cfg(target_os = "linux")]
  wait_until("zero poll threads after rejected child under file root", || async { count_poll_threads() == 0 }).await;

  // 2. Single-file confinement root replaced by a symlink before hub registers watch (no TOCTOU).
  let (pauser2, paused_rx2, resume_tx2) = start_hub_pauser(&unconfined, &dir.url("pause_dir/"), "p2.txt").await;
  dir.write("pause_dir/p2.txt", "2");
  tokio::time::timeout(Duration::from_secs(3), paused_rx2).await.expect("pauser2 did not trigger").unwrap();

  let conf_file_fs = confined_local_fs(&dir.url("sym_root.txt"), FsPermissionSet::all());
  let w_sym = conf_file_fs.watch_async_with(dir.url("sym_root.txt"), WatchOptions { recursive: false, ..poll_follow }).await.unwrap();
  let (err_tx2, err_rx2) = oneshot::channel();
  let err_tx2 = Mutex::new(Some(err_tx2));
  let _eu2 = w_sym.on_error(move |e| {
    if let Some(tx) = err_tx2.lock().unwrap().take() {
      let _ = tx.send(e);
    }
  });
  let ready2 = Arc::new(AtomicUsize::new(0));
  let r2 = Arc::clone(&ready2);
  let _ru2 = w_sym.on_ready(move || {
    r2.fetch_add(1, Ordering::AcqRel);
  });

  std::fs::remove_file(dir.join("sym_root.txt")).unwrap();
  std::os::unix::fs::symlink(&outside, dir.join("sym_root.txt")).unwrap();
  let _ = resume_tx2.send(());

  let err2 = tokio::time::timeout(Duration::from_secs(5), err_rx2).await.expect("timed out waiting for symlink-replaced file root error").unwrap();
  assert_eq!(err2.code, FsErrorCode::NotFound, "symlink-replaced file root must fail with NotFound, got {err2:?}");
  assert_eq!(ready2.load(Ordering::Acquire), 0, "symlink-replaced file root must never emit ready");
  w_sym.dispose();
  pauser2.dispose();
  #[cfg(target_os = "linux")]
  wait_until("zero poll threads after rejected symlink file root", || async { count_poll_threads() == 0 }).await;
}

#[cfg(unix)]
#[tokio::test]
async fn confined_poll_rejects_nonexistent_path_under_unreadable_dir() {
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
  use std::os::unix::process::CommandExt as _;

  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-poll-unreadable-dir");
  if std::fs::metadata(dir.path()).unwrap().uid() == 0 {
    assert!(std::env::var_os("CORDIS_FS_DROPPED_UID").is_none(), "privilege drop failed for watch_polling::confined_poll_rejects_nonexistent_path_under_unreadable_dir: still running as uid 0");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "watch_polling::confined_poll_rejects_nonexistent_path_under_unreadable_dir", "--nocapture"])
      .env("CORDIS_FS_DROPPED_UID", "1")
      .uid(65534)
      .gid(65534)
      .output()
      .expect("spawn unprivileged UID 65534 probe");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "unprivileged probe failed:\nstdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("1 passed"), "unprivileged probe did not run target test:\nstdout:\n{stdout}\nstderr:\n{stderr}");
    return;
  }

  dir.mkdir("pause_dir");
  let unreadable_dir = dir.mkdir("unreadable");
  dir.mkdir("unreadable/child");

  let unconfined = local_fs();
  let (pauser, paused_rx, resume_tx) = start_hub_pauser(&unconfined, &dir.url("pause_dir/"), "p.txt").await;
  dir.write("pause_dir/p.txt", "1");
  tokio::time::timeout(Duration::from_secs(3), paused_rx).await.expect("pauser did not trigger").unwrap();

  let conf_fs = confined_local_fs(&dir.url("unreadable/"), FsPermissionSet::all());
  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), follow_symlinks: true, ..Default::default() };
  let w = conf_fs.watch_async_with(dir.url("unreadable/child/"), opts).await.unwrap();
  let (err_tx, err_rx) = oneshot::channel();
  let err_tx = Mutex::new(Some(err_tx));
  let _eu = w.on_error(move |e| {
    if let Some(tx) = err_tx.lock().unwrap().take() {
      let _ = tx.send(e);
    }
  });
  let ready = Arc::new(AtomicUsize::new(0));
  let r = Arc::clone(&ready);
  let _ru = w.on_ready(move || {
    r.fetch_add(1, Ordering::AcqRel);
  });

  // Remove child and revoke all permissions on the confinement directory before hub processes registration.
  std::fs::remove_dir(dir.join("unreadable/child")).unwrap();
  std::fs::set_permissions(&unreadable_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
  let _ = resume_tx.send(());

  let err_res = tokio::time::timeout(Duration::from_secs(5), err_rx).await;
  let _ = std::fs::set_permissions(&unreadable_dir, std::fs::Permissions::from_mode(0o755));

  let err = err_res.expect("timed out waiting for unreadable directory error").unwrap();
  assert_eq!(err.code, FsErrorCode::PermissionDenied, "nonexistent path under unreadable dir must fail with PermissionDenied, got {err:?}");
  assert_eq!(ready.load(Ordering::Acquire), 0, "unreadable confined poll root must never emit ready");

  w.dispose();
  pauser.dispose();
  #[cfg(target_os = "linux")]
  wait_until("zero poll threads after rejected unreadable dir", || async { count_poll_threads() == 0 }).await;
}

#[tokio::test]
async fn confined_poll_valid_single_file_and_directory_roots() {
  let _test_guard = watch_hub_lock().write().await;

  let dir = TestDir::new("confined-poll-valid-roots");
  let file_a = dir.write("a.txt", "aaaa");
  let file_b = dir.write("b.txt", "1111");
  dir.mkdir("tree/sub");

  let fs_a = confined_local_fs(&dir.url("a.txt"), FsPermissionSet::all());
  let fs_b = confined_local_fs(&dir.url("b.txt"), FsPermissionSet::all());
  let fs_tree = confined_local_fs(&dir.url("tree/"), FsPermissionSet::all());

  // 1. Two sibling single-file confined poll roots (both mtime and compare_contents modes) work accurately without colliding.
  for compare_contents in [false, true] {
    let opts = WatchOptions { debounce_ms: Some(0), recursive: false, mode: WatchMode::Poll, poll_interval_ms: Some(25), compare_contents, follow_symlinks: true, ..Default::default() };
    let mut w_a = WatchHarness::start_exclusive(&fs_a, &dir.url("a.txt"), opts.clone()).await;
    let mut w_b = WatchHarness::start_exclusive(&fs_b, &dir.url("b.txt"), opts).await;

    if compare_contents {
      let mtime_a = std::fs::metadata(&file_a).unwrap().modified().unwrap();
      let mtime_b = std::fs::metadata(&file_b).unwrap().modified().unwrap();
      std::fs::write(&file_a, "bbbb-v2").unwrap();
      std::fs::File::options().write(true).open(&file_a).unwrap().set_modified(mtime_a).unwrap();
      std::fs::write(&file_b, "2222-v2").unwrap();
      std::fs::File::options().write(true).open(&file_b).unwrap().set_modified(mtime_b).unwrap();
    } else {
      std::fs::write(&file_a, "aaaa-v2").unwrap();
      bump_mtime(&fs_a, &dir.url("a.txt"), 2_000).await;
      std::fs::write(&file_b, "1111-v2").unwrap();
      bump_mtime(&fs_b, &dir.url("b.txt"), 2_000).await;
    }

    let mut a_saw_b = false;
    let got_a = next_matching_event(
      &mut w_a.rx,
      Duration::from_secs(5),
      |e| {
        if e.url.as_str().ends_with("/b.txt") {
          a_saw_b = true;
        }
      },
      |e| e.kind == WatchEventKind::Modify && e.url.as_str().ends_with("/a.txt"),
    )
    .await;
    assert!(got_a.is_some(), "single-file confined poll root a.txt must emit Modify (compare_contents={compare_contents})");
    assert!(!a_saw_b, "single-file confined poll root a.txt must not receive events for b.txt");

    let mut b_saw_a = false;
    let got_b = next_matching_event(
      &mut w_b.rx,
      Duration::from_secs(5),
      |e| {
        if e.url.as_str().ends_with("/a.txt") {
          b_saw_a = true;
        }
      },
      |e| e.kind == WatchEventKind::Modify && e.url.as_str().ends_with("/b.txt"),
    )
    .await;
    assert!(got_b.is_some(), "single-file confined poll root b.txt must emit Modify (compare_contents={compare_contents})");
    assert!(!b_saw_a, "single-file confined poll root b.txt must not receive events for a.txt");

    w_a.dispose();
    w_b.dispose();
    #[cfg(target_os = "linux")]
    wait_until("confined poll threads shutdown after single-file root test", || async { count_poll_threads() == 0 }).await;
  }

  // 2. Valid subdirectory under a confined directory poll root works accurately.
  let dir_opts = WatchOptions { debounce_ms: Some(0), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25), follow_symlinks: true, ..Default::default() };
  let mut w_sub = WatchHarness::start_exclusive(&fs_tree, &dir.url("tree/sub/"), dir_opts).await;
  dir.write("tree/sub/nested.txt", "hello");
  w_sub.expect(WatchEventKind::Create, "/tree/sub/nested.txt").await;

  w_sub.dispose();
  #[cfg(target_os = "linux")]
  wait_until("confined poll thread shutdown after directory root test", || async { count_poll_threads() == 0 }).await;
}

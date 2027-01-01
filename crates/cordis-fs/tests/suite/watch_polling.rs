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
  let dir = TestDir::new("poll-security-filter");
  let outside = TestDir::new("poll-outside");
  outside.write("secret.rs", "outside");
  let root_url = dir.url("");

  // Confined + policy-restricted Fs allowing WATCH only inside dir.
  let conf_fs = confined_local_fs(&root_url, FsPermissionSet::WATCH | FsPermissionSet::READ | FsPermissionSet::WRITE);
  let opts = WatchOptions { filter: Some(WatchFilter::Patterns(vec!["*.rs".into()])), debounce_ms: Some(30), recursive: true, mode: WatchMode::Poll, poll_interval_ms: Some(25) };
  let mut wh = WatchHarness::start(&conf_fs, &root_url, opts).await;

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

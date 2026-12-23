use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::Context;
use cordis_timer::{ConflictPolicy, CronSchedule, NamedTimerKind, OverlapPolicy, TimerService};
use tokio::sync::{Notify, oneshot};

use crate::common::{DropCounter, scoped_pair, yield_rounds};

#[tokio::test(start_paused = true)]
async fn slow_async_timer_does_not_block_other_timers_on_same_service() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  let (entered_tx, entered_rx) = oneshot::channel::<()>();
  let (release_tx, release_rx) = oneshot::channel::<()>();
  let slow_done = Arc::new(AtomicBool::new(false));
  let sd = Arc::clone(&slow_done);

  let _slow = timer.timeout_async(Duration::from_millis(10), move || async move {
    let _ = entered_tx.send(());
    let _ = release_rx.await;
    sd.store(true, Ordering::SeqCst);
  });

  let fast_hits = Arc::new(AtomicUsize::new(0));
  let fh = Arc::clone(&fast_hits);
  let _fast = timer.timeout_cb(Duration::from_millis(25), move || {
    fh.fetch_add(1, Ordering::SeqCst);
  });

  let fast_async_hits = Arc::new(AtomicUsize::new(0));
  let fah = Arc::clone(&fast_async_hits);
  let _fast_async = timer.timeout_async(Duration::from_millis(30), move || async move {
    fah.fetch_add(1, Ordering::SeqCst);
  });

  tokio::time::advance(Duration::from_millis(10)).await;
  entered_rx.await.expect("slow async timer should start");
  assert!(!slow_done.load(Ordering::SeqCst));

  // Advance past both fast timers while slow async timer is still suspended.
  tokio::time::advance(Duration::from_millis(25)).await;
  yield_rounds(6).await;
  assert_eq!(fast_hits.load(Ordering::SeqCst), 1);
  assert_eq!(fast_async_hits.load(Ordering::SeqCst), 1);
  assert!(!slow_done.load(Ordering::SeqCst));

  release_tx.send(()).unwrap();
  yield_rounds(6).await;
  assert!(slow_done.load(Ordering::SeqCst));

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn overlap_policy_skip_if_running_skips_ticks_and_updates_metrics() {
  assert_eq!(OverlapPolicy::default(), OverlapPolicy::SkipIfRunning);

  let root = Context::new();
  let timer = TimerService::for_context(&root);

  let started = Arc::new(AtomicUsize::new(0));
  let gate = Arc::new(Notify::new());
  let entered = Arc::new(Notify::new());

  let (s_ref, g_ref, e_ref) = (Arc::clone(&started), Arc::clone(&gate), Arc::clone(&entered));
  let handle = timer
    .named_interval_async("skip-job", Duration::from_millis(20), ConflictPolicy::Reject, OverlapPolicy::SkipIfRunning, move || {
      let s = Arc::clone(&s_ref);
      let g = Arc::clone(&g_ref);
      let e = Arc::clone(&e_ref);
      async move {
        s.fetch_add(1, Ordering::SeqCst);
        e.notify_one();
        g.notified().await;
      }
    })
    .unwrap();

  // First tick launches and suspends on `gate`.
  tokio::time::advance(Duration::from_millis(20)).await;
  entered.notified().await;
  assert_eq!(started.load(Ordering::SeqCst), 1);
  let info = timer.get_named_timer("skip-job").unwrap();
  assert!(info.running);
  assert_eq!(info.run_count, 1);
  assert_eq!(info.skipped_count, 0);

  // Next 3 ticks overlap and must be skipped while run 1 is still active.
  for _ in 0..3 {
    tokio::time::advance(Duration::from_millis(20)).await;
    yield_rounds(4).await;
  }
  assert_eq!(started.load(Ordering::SeqCst), 1);
  let info = timer.get_named_timer("skip-job").unwrap();
  assert!(info.running);
  assert_eq!(info.run_count, 1);
  assert_eq!(info.skipped_count, 3);

  // Release run 1: running resets to false.
  gate.notify_one();
  yield_rounds(6).await;
  let info = timer.get_named_timer("skip-job").unwrap();
  assert!(!info.running);
  assert_eq!(info.run_count, 1);
  assert_eq!(info.skipped_count, 3);

  // Next tick launches run 2 normally.
  tokio::time::advance(Duration::from_millis(20)).await;
  entered.notified().await;
  assert_eq!(started.load(Ordering::SeqCst), 2);
  assert!(timer.get_named_timer("skip-job").unwrap().running);

  gate.notify_one();
  yield_rounds(6).await;
  let info = timer.get_named_timer("skip-job").unwrap();
  assert!(!info.running);
  assert_eq!(info.run_count, 2);
  assert_eq!(info.skipped_count, 3);

  handle.dispose();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn overlap_policy_concurrent_runs_in_parallel_and_tracks_running_until_last_finishes() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  let active = Arc::new(AtomicUsize::new(0));
  let max_active = Arc::new(AtomicUsize::new(0));
  let releases: Arc<Mutex<Vec<oneshot::Sender<()>>>> = Arc::new(Mutex::new(Vec::new()));
  let entered = Arc::new(Notify::new());

  let (a_ref, m_ref, r_ref, e_ref) = (Arc::clone(&active), Arc::clone(&max_active), Arc::clone(&releases), Arc::clone(&entered));
  let handle = timer
    .named_interval_async("concurrent-job", Duration::from_millis(20), ConflictPolicy::Reject, OverlapPolicy::Concurrent, move || {
      let a = Arc::clone(&a_ref);
      let m = Arc::clone(&m_ref);
      let r = Arc::clone(&r_ref);
      let e = Arc::clone(&e_ref);
      async move {
        let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
        m.fetch_max(cur, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        r.lock().unwrap().push(tx);
        e.notify_one();
        let _ = rx.await;
        a.fetch_sub(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  // Launch 3 overlapping concurrent runs.
  for _ in 0..3 {
    tokio::time::advance(Duration::from_millis(20)).await;
    entered.notified().await;
  }
  assert_eq!(active.load(Ordering::SeqCst), 3);
  assert_eq!(max_active.load(Ordering::SeqCst), 3);
  let info = timer.get_named_timer("concurrent-job").unwrap();
  assert!(info.running);
  assert_eq!(info.run_count, 3);
  assert_eq!(info.skipped_count, 0);

  // Finish run 1 and run 2: running must stay true while run 3 is still active.
  let tx1 = releases.lock().unwrap().remove(0);
  let tx2 = releases.lock().unwrap().remove(0);
  let tx3 = releases.lock().unwrap().remove(0);

  tx1.send(()).unwrap();
  yield_rounds(6).await;
  assert_eq!(active.load(Ordering::SeqCst), 2);
  assert!(timer.get_named_timer("concurrent-job").unwrap().running);

  tx2.send(()).unwrap();
  yield_rounds(6).await;
  assert_eq!(active.load(Ordering::SeqCst), 1);
  assert!(timer.get_named_timer("concurrent-job").unwrap().running);

  // Finish run 3: running resets to false.
  tx3.send(()).unwrap();
  yield_rounds(6).await;
  assert_eq!(active.load(Ordering::SeqCst), 0);
  assert!(!timer.get_named_timer("concurrent-job").unwrap().running);

  handle.dispose();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn overlap_policy_cancel_previous_aborts_in_flight_run_on_next_tick() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  let started = Arc::new(AtomicUsize::new(0));
  let dropped = Arc::new(AtomicUsize::new(0));
  let completed = Arc::new(AtomicUsize::new(0));
  let entered = Arc::new(Notify::new());
  let release_last = Arc::new(Notify::new());

  let (s_ref, d_ref, c_ref, e_ref, rl_ref) = (Arc::clone(&started), Arc::clone(&dropped), Arc::clone(&completed), Arc::clone(&entered), Arc::clone(&release_last));
  let handle = timer
    .named_interval_async("cancel-prev-job", Duration::from_millis(20), ConflictPolicy::Reject, OverlapPolicy::CancelPrevious, move || {
      let s = Arc::clone(&s_ref);
      let d = Arc::clone(&d_ref);
      let c = Arc::clone(&c_ref);
      let e = Arc::clone(&e_ref);
      let rl = Arc::clone(&rl_ref);
      async move {
        let _drop_guard = DropCounter(d);
        let n = s.fetch_add(1, Ordering::SeqCst) + 1;
        e.notify_one();
        if n == 1 {
          std::future::pending::<()>().await;
        } else {
          rl.notified().await;
        }
        c.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  // Tick 1 starts and parks forever.
  tokio::time::advance(Duration::from_millis(20)).await;
  entered.notified().await;
  assert_eq!(started.load(Ordering::SeqCst), 1);
  assert_eq!(dropped.load(Ordering::SeqCst), 0);
  assert!(timer.get_named_timer("cancel-prev-job").unwrap().running);

  // Tick 2 aborts tick 1 (dropping its future) and starts run 2.
  tokio::time::advance(Duration::from_millis(20)).await;
  entered.notified().await;
  yield_rounds(6).await;
  assert_eq!(started.load(Ordering::SeqCst), 2);
  assert_eq!(dropped.load(Ordering::SeqCst), 1, "previous run must have been aborted and dropped");
  assert_eq!(completed.load(Ordering::SeqCst), 0);
  assert!(timer.get_named_timer("cancel-prev-job").unwrap().running);

  // Complete run 2 normally.
  release_last.notify_one();
  yield_rounds(6).await;
  assert_eq!(completed.load(Ordering::SeqCst), 1);
  assert_eq!(dropped.load(Ordering::SeqCst), 2);
  assert!(!timer.get_named_timer("cancel-prev-job").unwrap().running);

  handle.dispose();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cancel_dispose_and_panic_cleanly_abort_and_drain_async_tasks_without_blocking_other_scopes() {
  let (provider, caller_a, caller_b, _base, scoped_a, scoped_b) = scoped_pair();

  // 1. Cancelling an in-flight anonymous timeout_async aborts its task immediately.
  let anon_entered = Arc::new(Notify::new());
  let anon_dropped = Arc::new(AtomicUsize::new(0));
  let (ae, ad) = (Arc::clone(&anon_entered), Arc::clone(&anon_dropped));
  let anon_handle = scoped_a.timeout_async(Duration::from_millis(10), move || async move {
    let _drop = DropCounter(ad);
    ae.notify_one();
    std::future::pending::<()>().await;
  });
  tokio::time::advance(Duration::from_millis(10)).await;
  anon_entered.notified().await;
  assert_eq!(anon_dropped.load(Ordering::SeqCst), 0);
  anon_handle.dispose();
  yield_rounds(6).await;
  assert_eq!(anon_dropped.load(Ordering::SeqCst), 1, "disposing handle must abort in-flight async timeout");

  // 2. Panicking named_timeout_async cleans up entry and does not leak in-flight count.
  let panic_entered = Arc::new(Notify::new());
  let pe = Arc::clone(&panic_entered);
  let _p = scoped_a
    .named_timeout_async("panic-async", Duration::from_millis(10), ConflictPolicy::Reject, move || async move {
      pe.notify_one();
      tokio::task::yield_now().await;
      panic!("intentional async timer panic");
    })
    .unwrap();
  tokio::time::advance(Duration::from_millis(10)).await;
  panic_entered.notified().await;
  yield_rounds(6).await;
  assert!(scoped_a.get_named_timer("panic-async").is_none(), "panicked named async timeout must clean up its entry");

  // 3. Disposing scope A aborts its in-flight async interval and drains cleanly without blocking scope B.
  let a_entered = Arc::new(Notify::new());
  let a_dropped = Arc::new(AtomicUsize::new(0));
  let (ae2, ad2) = (Arc::clone(&a_entered), Arc::clone(&a_dropped));
  let _a_job = scoped_a
    .named_interval_async("stuck-a", Duration::from_millis(20), ConflictPolicy::Reject, OverlapPolicy::SkipIfRunning, move || {
      let e = Arc::clone(&ae2);
      let d = Arc::clone(&ad2);
      async move {
        let _drop = DropCounter(d);
        e.notify_one();
        std::future::pending::<()>().await;
      }
    })
    .unwrap();

  let b_hits = Arc::new(AtomicUsize::new(0));
  let bh = Arc::clone(&b_hits);
  let _b_job = scoped_b
    .named_interval_async("healthy-b", Duration::from_millis(20), ConflictPolicy::Reject, OverlapPolicy::SkipIfRunning, move || {
      let h = Arc::clone(&bh);
      async move {
        h.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  tokio::time::advance(Duration::from_millis(20)).await;
  a_entered.notified().await;
  yield_rounds(4).await;
  assert_eq!(b_hits.load(Ordering::SeqCst), 1);

  // Disposing caller_a must abort stuck-a and complete promptly.
  caller_a.fiber().dispose().await.unwrap();
  assert_eq!(a_dropped.load(Ordering::SeqCst), 1, "scope disposal must abort and drop in-flight async task");
  assert!(scoped_a.get_named_timer("stuck-a").is_none());

  // Scope B continues running unaffected.
  tokio::time::advance(Duration::from_millis(20)).await;
  yield_rounds(6).await;
  assert_eq!(b_hits.load(Ordering::SeqCst), 2);
  assert!(scoped_b.get_named_timer("healthy-b").is_some());

  caller_b.fiber().dispose().await.unwrap();
  provider.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn sibling_scopes_isolate_identical_named_timers_completely() {
  let (provider, caller_a, caller_b, base, scoped_a, scoped_b) = scoped_pair();

  let hits_a = Arc::new(AtomicUsize::new(0));
  let hits_b = Arc::new(AtomicUsize::new(0));
  let (ha, hb) = (Arc::clone(&hits_a), Arc::clone(&hits_b));

  // Both sibling scopes register the exact same timer name under ConflictPolicy::Reject.
  let _ta = scoped_a
    .named_interval_cb("sync-job", Duration::from_millis(20), ConflictPolicy::Reject, move || {
      ha.fetch_add(1, Ordering::SeqCst);
    })
    .expect("scope A registration should succeed");
  let _tb = scoped_b
    .named_interval_cb("sync-job", Duration::from_millis(30), ConflictPolicy::Reject, move || {
      hb.fetch_add(1, Ordering::SeqCst);
    })
    .expect("scope B registration with identical name under Reject must not collide with scope A");

  // Each scope only sees its own timer; base sees neither.
  assert_eq!(scoped_a.get_named_timer("sync-job").unwrap().kind, NamedTimerKind::Interval { delay_ms: 20 });
  assert_eq!(scoped_b.get_named_timer("sync-job").unwrap().kind, NamedTimerKind::Interval { delay_ms: 30 });
  assert!(base.get_named_timer("sync-job").is_none());
  assert_eq!(scoped_a.list_named_timers().len(), 1);
  assert_eq!(scoped_b.list_named_timers().len(), 1);
  assert!(base.list_named_timers().is_empty());

  // Pausing in scope A does not pause scope B.
  assert!(scoped_a.pause_named_timer("sync-job"));
  assert!(scoped_a.get_named_timer("sync-job").unwrap().paused);
  assert!(!scoped_b.get_named_timer("sync-job").unwrap().paused);

  tokio::time::advance(Duration::from_millis(30)).await;
  yield_rounds(6).await;
  assert_eq!(hits_a.load(Ordering::SeqCst), 0);
  assert_eq!(hits_b.load(Ordering::SeqCst), 1);

  // Resuming in scope A resumes only scope A.
  assert!(scoped_a.resume_named_timer("sync-job"));
  assert!(!scoped_a.get_named_timer("sync-job").unwrap().paused);
  tokio::time::advance(Duration::from_millis(20)).await;
  yield_rounds(6).await;
  assert_eq!(hits_a.load(Ordering::SeqCst), 1);

  // Replacing in scope A with ConflictPolicy::Replace does not overwrite scope B.
  let hits_a2 = Arc::new(AtomicUsize::new(0));
  let ha2 = Arc::clone(&hits_a2);
  let _ta2 = scoped_a
    .named_interval_cb("sync-job", Duration::from_millis(15), ConflictPolicy::Replace, move || {
      ha2.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
  assert_eq!(scoped_a.get_named_timer("sync-job").unwrap().kind, NamedTimerKind::Interval { delay_ms: 15 });
  assert_eq!(scoped_b.get_named_timer("sync-job").unwrap().kind, NamedTimerKind::Interval { delay_ms: 30 });

  // Deleting in scope A does not delete scope B.
  assert!(scoped_a.delete_named_timer("sync-job"));
  assert!(scoped_a.get_named_timer("sync-job").is_none());
  assert!(scoped_b.get_named_timer("sync-job").is_some());

  // Re-registering in scope A and disposing caller_a does not cancel scope B's timer.
  let _ta3 = scoped_a.named_interval_cb("sync-job", Duration::from_millis(20), ConflictPolicy::Reject, || {}).unwrap();
  caller_a.fiber().dispose().await.unwrap();
  assert!(scoped_a.get_named_timer("sync-job").is_none());
  assert!(scoped_b.get_named_timer("sync-job").is_some());

  let before_b = hits_b.load(Ordering::SeqCst);
  tokio::time::advance(Duration::from_millis(30)).await;
  yield_rounds(6).await;
  assert_eq!(hits_b.load(Ordering::SeqCst), before_b + 1);

  caller_b.fiber().dispose().await.unwrap();
  provider.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn async_cron_and_named_cron_execute_and_respect_overlap_and_dispose() {
  let root = Context::new();
  let timer = TimerService::for_context(&root);

  let sched = CronSchedule::parse("* * * * * *").unwrap();
  let anon_hits = Arc::new(AtomicUsize::new(0));
  let ah = Arc::clone(&anon_hits);
  let anon_handle = timer.cron_async(&sched, OverlapPolicy::SkipIfRunning, move || {
    let h = Arc::clone(&ah);
    async move {
      h.fetch_add(1, Ordering::SeqCst);
    }
  });

  let named_hits = Arc::new(AtomicUsize::new(0));
  let nh = Arc::clone(&named_hits);
  let named_handle = timer
    .named_cron_async("async-cron", sched, ConflictPolicy::Reject, OverlapPolicy::SkipIfRunning, move || {
      let h = Arc::clone(&nh);
      async move {
        h.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  assert!(matches!(timer.get_named_timer("async-cron").unwrap().kind, NamedTimerKind::Cron { .. }));

  for _ in 0..2 {
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(6).await;
  }
  assert!(anon_hits.load(Ordering::SeqCst) >= 1);
  assert!(named_hits.load(Ordering::SeqCst) >= 1);
  let info = timer.get_named_timer("async-cron").unwrap();
  assert!(!info.running);
  assert!(info.run_count >= 1);

  anon_handle.dispose();
  named_handle.dispose();
  assert!(timer.get_named_timer("async-cron").is_none());

  let (a_before, n_before) = (anon_hits.load(Ordering::SeqCst), named_hits.load(Ordering::SeqCst));
  tokio::time::advance(Duration::from_secs(3)).await;
  yield_rounds(6).await;
  assert_eq!(anon_hits.load(Ordering::SeqCst), a_before);
  assert_eq!(named_hits.load(Ordering::SeqCst), n_before);

  root.fiber().dispose().await.unwrap();
}

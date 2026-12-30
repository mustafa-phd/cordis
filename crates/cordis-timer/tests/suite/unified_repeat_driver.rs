use crate::common::{recv_msg as recv_signal, spawn_child_ctx, wait_notified};
use cordis_core::Context;
use cordis_timer::{CronSchedule, DrainOutcome, JobOptions, OverlapPolicy, TimerHandle, TimerSchedule, TimerService};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::runtime::{Handle, RuntimeMetrics};
use tokio::sync::{Notify, mpsc};

async fn wait_for_alive_tasks(metrics: &RuntimeMetrics, expected: usize, what: &str) {
  tokio::time::timeout(Duration::from_secs(5), async {
    while metrics.num_alive_tasks() != expected {
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or_else(|_| panic!("timed out waiting for {what}: expected {expected} alive tasks, got {}", metrics.num_alive_tasks()));
}

#[tokio::test(start_paused = true)]
async fn parked_repeating_and_cron_timers_spawn_zero_per_job_tasks() {
  let ctx = Context::new();
  let timer = TimerService;
  let metrics = Handle::current().metrics();
  let baseline_tasks = metrics.num_alive_tasks();

  let fired = Arc::new(AtomicUsize::new(0));
  let mut handles = Vec::with_capacity(2_000);
  for _ in 0..1_000 {
    let c = Arc::clone(&fired);
    handles.push(timer.every_in(&ctx, Duration::from_secs(3_600), move || {
      let c = Arc::clone(&c);
      async move {
        c.fetch_add(1, Ordering::Relaxed);
      }
    }));
  }
  let yearly_cron = CronSchedule::parse("0 0 1 1 *").expect("valid cron");
  for _ in 0..1_000 {
    let c = Arc::clone(&fired);
    handles.push(timer.cron_in(&ctx, yearly_cron.clone(), move || {
      let c = Arc::clone(&c);
      async move {
        c.fetch_add(1, Ordering::Relaxed);
      }
    }));
  }

  let parked_tasks = metrics.num_alive_tasks();
  assert_eq!(timer.jobs_in(&ctx).len(), 2_000);
  assert!(
    parked_tasks.saturating_sub(baseline_tasks) <= 16,
    "expected at most SHARD_COUNT driver tasks for 2,000 parked repeating/cron timers, got delta {}",
    parked_tasks.saturating_sub(baseline_tasks)
  );

  // Advance past the 60s wall-clock drift check window; still zero per-job tasks.
  tokio::time::advance(Duration::from_secs(120)).await;
  assert_eq!(fired.load(Ordering::Relaxed), 0);
  let after_advance_tasks = metrics.num_alive_tasks();
  assert!(after_advance_tasks.saturating_sub(baseline_tasks) <= 16, "expected bounded driver tasks after 120s advance, got delta {}", after_advance_tasks.saturating_sub(baseline_tasks));

  for h in &handles {
    h.cancel();
  }
  assert!(timer.jobs_in(&ctx).is_empty());
  wait_for_alive_tasks(&metrics, baseline_tasks, "driver exit after cancelling 2,000 timers").await;
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn unified_driver_overlap_pause_resume_reschedule_and_grace_period() {
  let ctx = Context::new();
  let timer = TimerService;

  // 1. CancelOther with cancel_grace_period cooperative cancellation.
  let grace_cleaned = Arc::new(AtomicBool::new(false));
  let run2_saw_cleanup = Arc::new(AtomicBool::new(false));
  let run1_started = Arc::new(Notify::new());
  let run2_done = Arc::new(Notify::new());
  let started = Arc::new(AtomicUsize::new(0));
  let (gc, r2s, r1s, r2d, st) = (Arc::clone(&grace_cleaned), Arc::clone(&run2_saw_cleanup), Arc::clone(&run1_started), Arc::clone(&run2_done), Arc::clone(&started));
  let cancel_other = timer
    .schedule_in_with_context(
      &ctx,
      TimerSchedule::Every(Duration::from_millis(50)),
      JobOptions::new().with_overlap(OverlapPolicy::CancelOther).with_cancel_grace_period(Duration::from_millis(200)),
      move |jctx| {
        let (gc, r2s, r1s, r2d, st) = (Arc::clone(&gc), Arc::clone(&r2s), Arc::clone(&r1s), Arc::clone(&r2d), Arc::clone(&st));
        async move {
          let n = st.fetch_add(1, Ordering::SeqCst) + 1;
          if n == 1 {
            r1s.notify_one();
            jctx.cancelled().await;
            tokio::task::yield_now().await;
            gc.store(true, Ordering::SeqCst);
          } else if n == 2 {
            r2s.store(gc.load(Ordering::SeqCst), Ordering::SeqCst);
            r2d.notify_one();
          }
        }
      },
    )
    .expect("schedule CancelOther");

  tokio::time::advance(Duration::from_millis(50)).await;
  wait_notified(&run1_started, "CancelOther run 1 start").await;
  assert_eq!(started.load(Ordering::SeqCst), 1);

  tokio::time::advance(Duration::from_millis(50)).await;
  wait_notified(&run2_done, "CancelOther run 2 completion").await;
  assert!(grace_cleaned.load(Ordering::SeqCst), "preempted run should finish cooperative cleanup within grace period");
  assert!(run2_saw_cleanup.load(Ordering::SeqCst), "next run should start after preempted run finished cleanup");
  cancel_other.cancel();

  // 2. AllowAll concurrent execution on the unified driver.
  let gate = Arc::new(Notify::new());
  let (allow_started_tx, mut allow_started_rx) = mpsc::unbounded_channel::<()>();
  let (allow_done_tx, mut allow_done_rx) = mpsc::unbounded_channel::<()>();
  let concurrent = Arc::new(AtomicUsize::new(0));
  let peak = Arc::new(AtomicUsize::new(0));
  let (g, conc, pk) = (Arc::clone(&gate), Arc::clone(&concurrent), Arc::clone(&peak));
  let allow_all = timer
    .schedule_in(&ctx, TimerSchedule::Every(Duration::from_millis(20)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll), move || {
      let (g, conc, pk, stx, dtx) = (Arc::clone(&g), Arc::clone(&conc), Arc::clone(&pk), allow_started_tx.clone(), allow_done_tx.clone());
      async move {
        let cur = conc.fetch_add(1, Ordering::SeqCst) + 1;
        pk.fetch_max(cur, Ordering::SeqCst);
        let _ = stx.send(());
        g.notified().await;
        conc.fetch_sub(1, Ordering::SeqCst);
        let _ = dtx.send(());
      }
    })
    .expect("schedule AllowAll");

  tokio::time::advance(Duration::from_millis(20)).await;
  recv_signal(&mut allow_started_rx, "AllowAll run 1 start").await;
  tokio::time::advance(Duration::from_millis(20)).await;
  recv_signal(&mut allow_started_rx, "AllowAll run 2 start").await;
  assert!(peak.load(Ordering::SeqCst) >= 2, "AllowAll must overlap concurrent runs");
  gate.notify_waiters();
  recv_signal(&mut allow_done_rx, "AllowAll run 1 completion").await;
  recv_signal(&mut allow_done_rx, "AllowAll run 2 completion").await;
  assert_eq!(concurrent.load(Ordering::SeqCst), 0);
  allow_all.cancel();

  // 3. BufferOne buffers a manual trigger while running and executes it upon completion.
  let buf_gate = Arc::new(Notify::new());
  let buf_run1_started = Arc::new(Notify::new());
  let buf_run2_done = Arc::new(Notify::new());
  let buf_runs = Arc::new(AtomicUsize::new(0));
  let (bg, br1s, br2d, br) = (Arc::clone(&buf_gate), Arc::clone(&buf_run1_started), Arc::clone(&buf_run2_done), Arc::clone(&buf_runs));
  let buffer_one = timer
    .schedule_in(&ctx, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::BufferOne), move || {
      let (bg, br1s, br2d, br) = (Arc::clone(&bg), Arc::clone(&br1s), Arc::clone(&br2d), Arc::clone(&br));
      async move {
        let n = br.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
          br1s.notify_one();
          bg.notified().await;
        } else if n == 2 {
          br2d.notify_one();
        }
      }
    })
    .expect("schedule BufferOne");

  assert!(buffer_one.trigger());
  wait_notified(&buf_run1_started, "BufferOne run 1 start").await;
  assert_eq!(buf_runs.load(Ordering::SeqCst), 1);
  assert!(buffer_one.trigger());
  assert!(!buffer_one.trigger(), "BufferOne coalesces additional triggers while buffered");
  buf_gate.notify_waiters();
  wait_notified(&buf_run2_done, "BufferOne buffered run 2 completion").await;
  assert_eq!(buf_runs.load(Ordering::SeqCst), 2);
  buffer_one.cancel();

  // 4. Pause, resume, and reschedule (including Every -> Cron) on the unified driver.
  let ticks = Arc::new(AtomicUsize::new(0));
  let (tick_tx, mut tick_rx) = mpsc::unbounded_channel::<usize>();
  let t = Arc::clone(&ticks);
  let handle = timer.every_in(&ctx, Duration::from_millis(40), move || {
    let (t, tx) = (Arc::clone(&t), tick_tx.clone());
    async move {
      let n = t.fetch_add(1, Ordering::SeqCst) + 1;
      let _ = tx.send(n);
    }
  });
  tokio::time::advance(Duration::from_millis(40)).await;
  assert_eq!(recv_signal(&mut tick_rx, "every_in tick 1").await, 1);
  assert_eq!(ticks.load(Ordering::SeqCst), 1);

  assert!(handle.pause());
  assert!(handle.is_paused());
  tokio::time::advance(Duration::from_millis(200)).await;
  assert_eq!(tick_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "paused timer must not fire");
  assert_eq!(ticks.load(Ordering::SeqCst), 1);

  assert!(handle.resume());
  assert!(!handle.is_paused());
  tokio::time::advance(Duration::from_millis(40)).await;
  assert_eq!(recv_signal(&mut tick_rx, "every_in tick 2 after resume").await, 2);
  assert_eq!(ticks.load(Ordering::SeqCst), 2);

  handle.reschedule(TimerSchedule::Every(Duration::from_millis(100))).expect("reschedule Every");
  tokio::time::advance(Duration::from_millis(50)).await;
  assert_eq!(tick_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "rescheduled 100ms timer must not fire at 50ms");
  assert_eq!(ticks.load(Ordering::SeqCst), 2);
  tokio::time::advance(Duration::from_millis(50)).await;
  assert_eq!(recv_signal(&mut tick_rx, "every_in tick 3 after reschedule").await, 3);
  assert_eq!(ticks.load(Ordering::SeqCst), 3);

  handle.reschedule(TimerSchedule::Cron(CronSchedule::parse("* * * * *").expect("valid cron"))).expect("reschedule Cron");
  assert!(!handle.next_runs(1).is_empty());
  handle.cancel();
  assert!(timer.jobs_in(&ctx).is_empty());
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn unified_driver_expired_cancel_grace_period_forces_abort() {
  struct AbortGuard {
    dropped: Arc<AtomicBool>,
    done: Arc<Notify>,
  }
  impl Drop for AbortGuard {
    fn drop(&mut self) {
      self.dropped.store(true, Ordering::SeqCst);
      self.done.notify_one();
    }
  }

  let root = Context::new();
  let timer = TimerService;

  // 1. Explicit handle.cancel() with an in-flight callback that stalls past cancel_grace_period.
  {
    let started = Arc::new(Notify::new());
    let cancel_observed = Arc::new(Notify::new());
    let drop_done = Arc::new(Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let finished_normally = Arc::new(AtomicBool::new(false));

    let (st, co, dd, dr, fnm) = (Arc::clone(&started), Arc::clone(&cancel_observed), Arc::clone(&drop_done), Arc::clone(&dropped), Arc::clone(&finished_normally));
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_cancel_grace_period(Duration::from_millis(100)), move |jctx| {
        let (st, co, dd, dr, fnm) = (Arc::clone(&st), Arc::clone(&co), Arc::clone(&dd), Arc::clone(&dr), Arc::clone(&fnm));
        async move {
          let _guard = AbortGuard { dropped: dr, done: dd };
          st.notify_one();
          jctx.cancelled().await;
          co.notify_one();
          std::future::pending::<()>().await;
          fnm.store(true, Ordering::SeqCst);
        }
      })
      .expect("schedule repeating job with cancel_grace_period");

    tokio::time::advance(Duration::from_millis(50)).await;
    wait_notified(&started, "cancel grace test run start").await;
    assert!(handle.is_running());
    assert!(!dropped.load(Ordering::SeqCst));

    handle.cancel();
    wait_notified(&cancel_observed, "cancel grace test cancellation signal").await;

    // Advancing to grace - 1ms must keep the callback alive inside its grace period.
    tokio::time::advance(Duration::from_millis(99)).await;
    assert!(!dropped.load(Ordering::SeqCst), "callback must not be force-aborted before cancel_grace_period expires");
    assert!(handle.is_running());

    // Advancing the final 1ms crosses cancel_grace_period and forces abort + cleanup.
    tokio::time::advance(Duration::from_millis(1)).await;
    wait_notified(&drop_done, "cancel grace test force-abort drop").await;
    assert!(dropped.load(Ordering::SeqCst));
    assert!(!finished_normally.load(Ordering::SeqCst));
    assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
    assert!(!handle.is_running());
    assert!(!handle.is_active());
    assert!(timer.jobs_in(&root).is_empty());
  }

  // 2. Fiber disposal with an in-flight callback that stalls past cancel_grace_period.
  {
    let (child_fiber, child_ctx) = spawn_child_ctx(&root).await;
    let started = Arc::new(Notify::new());
    let cancel_observed = Arc::new(Notify::new());
    let drop_done = Arc::new(Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let finished_normally = Arc::new(AtomicBool::new(false));

    let (st, co, dd, dr, fnm) = (Arc::clone(&started), Arc::clone(&cancel_observed), Arc::clone(&drop_done), Arc::clone(&dropped), Arc::clone(&finished_normally));
    let handle = timer
      .schedule_in_with_context(&child_ctx, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_cancel_grace_period(Duration::from_millis(100)), move |jctx| {
        let (st, co, dd, dr, fnm) = (Arc::clone(&st), Arc::clone(&co), Arc::clone(&dd), Arc::clone(&dr), Arc::clone(&fnm));
        async move {
          let _guard = AbortGuard { dropped: dr, done: dd };
          st.notify_one();
          jctx.cancelled().await;
          co.notify_one();
          std::future::pending::<()>().await;
          fnm.store(true, Ordering::SeqCst);
        }
      })
      .expect("schedule child repeating job with cancel_grace_period");

    tokio::time::advance(Duration::from_millis(50)).await;
    wait_notified(&started, "disposal grace test run start").await;
    assert!(handle.is_running());

    let mut dispose_fut = std::pin::pin!(child_fiber.dispose());
    let mut disposed = false;
    tokio::select! {
      biased;
      res = &mut dispose_fut => {
        res.unwrap();
        disposed = true;
      }
      () = wait_notified(&cancel_observed, "disposal grace test cancellation signal") => {}
    }
    if disposed {
      wait_notified(&cancel_observed, "disposal grace test cancellation signal").await;
    }

    tokio::time::advance(Duration::from_millis(99)).await;
    assert!(!dropped.load(Ordering::SeqCst), "disposed callback must not be force-aborted before cancel_grace_period expires");
    assert!(handle.is_running());

    tokio::time::advance(Duration::from_millis(1)).await;
    wait_notified(&drop_done, "disposal grace test force-abort drop").await;
    if !disposed {
      dispose_fut.await.unwrap();
    }
    assert!(dropped.load(Ordering::SeqCst));
    assert!(!finished_normally.load(Ordering::SeqCst));
    assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
    assert!(!handle.is_running());
    assert!(!handle.is_active());
    assert!(timer.jobs_in(&child_ctx).is_empty());
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cancel_other_self_cancel_during_initial_pending_poll_clears_running() {
  for grace in [None, Some(Duration::from_millis(100))] {
    let ctx = Context::new();
    let timer = TimerService;
    let slot = Arc::new(Mutex::new(None::<TimerHandle>));
    let cleaned = Arc::new(AtomicBool::new(false));
    let slot_c = Arc::clone(&slot);
    let cleaned_c = Arc::clone(&cleaned);
    let mut opts = JobOptions::new().with_overlap(OverlapPolicy::CancelOther);
    if let Some(g) = grace {
      opts = opts.with_cancel_grace_period(g);
    }
    let handle = timer
      .schedule_in_with_context(&ctx, TimerSchedule::Every(Duration::from_millis(50)), opts, move |jctx| {
        let (slot, cleaned) = (Arc::clone(&slot_c), Arc::clone(&cleaned_c));
        async move {
          if let Some(h) = slot.lock().unwrap().as_ref() {
            h.cancel();
          }
          if grace.is_some() {
            jctx.cancelled().await;
            tokio::task::yield_now().await;
            cleaned.store(true, Ordering::SeqCst);
          } else {
            std::future::pending::<()>().await;
          }
        }
      })
      .expect("schedule CancelOther self-cancelling job");
    *slot.lock().unwrap() = Some(handle.clone());

    tokio::time::advance(Duration::from_millis(50)).await;
    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    if grace.is_some() {
      assert!(cleaned.load(Ordering::SeqCst), "grace period cooperative cleanup should complete");
    }
    assert!(!handle.is_running(), "FLAG_RUNNING must be cleared after initial-poll eviction cleanup (grace={grace:?})");
    assert!(!handle.is_active());
    assert!(timer.jobs_in(&ctx).is_empty());
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn cancel_other_initial_poll_grace_wait_does_not_stall_shard() {
  let ctx = Context::new();
  let timer = TimerService;
  let slot = Arc::new(Mutex::new(None::<TimerHandle>));
  let grace_started = Arc::new(Notify::new());
  let grace_cleaned = Arc::new(AtomicBool::new(false));
  let sibling_fired = Arc::new(AtomicBool::new(false));
  let sibling_done = Arc::new(Notify::new());

  let (slot_c, gs, gc) = (Arc::clone(&slot), Arc::clone(&grace_started), Arc::clone(&grace_cleaned));
  let cancel_other = timer
    .schedule_in_with_context(
      &ctx,
      TimerSchedule::Every(Duration::from_millis(50)),
      JobOptions::new().with_overlap(OverlapPolicy::CancelOther).with_cancel_grace_period(Duration::from_secs(5)),
      move |jctx| {
        let (slot, gs, gc) = (Arc::clone(&slot_c), Arc::clone(&gs), Arc::clone(&gc));
        async move {
          if let Some(h) = slot.lock().unwrap().as_ref() {
            h.cancel();
          }
          jctx.cancelled().await;
          gs.notify_one();
          tokio::time::sleep(Duration::from_secs(2)).await;
          gc.store(true, Ordering::SeqCst);
        }
      },
    )
    .expect("schedule CancelOther job");
  *slot.lock().unwrap() = Some(cancel_other.clone());

  // Sibling job on the exact same shard (current-thread runtime) due 10ms after cancel_other.
  let (sf, sd) = (Arc::clone(&sibling_fired), Arc::clone(&sibling_done));
  let sibling = timer.after_in(&ctx, Duration::from_millis(60), async move {
    sf.store(true, Ordering::SeqCst);
    sd.notify_one();
  });

  // Advance 50ms: cancel_other starts, self-cancels on initial poll, and enters offloaded grace wait.
  tokio::time::advance(Duration::from_millis(50)).await;
  wait_notified(&grace_started, "offloaded cancel grace cleanup start").await;
  assert!(!grace_cleaned.load(Ordering::SeqCst));
  assert!(!sibling_fired.load(Ordering::SeqCst));

  // Advance 10ms (well inside the 5s grace period): sibling MUST fire immediately without shard stall!
  tokio::time::advance(Duration::from_millis(10)).await;
  wait_notified(&sibling_done, "sibling timer firing while cancel_other is in grace wait").await;
  assert!(sibling_fired.load(Ordering::SeqCst));
  assert!(!grace_cleaned.load(Ordering::SeqCst), "cancel_other should still be in its 2s cooperative cleanup");

  // Advance 2s: offloaded cooperative cleanup finishes and clears FLAG_RUNNING cleanly.
  tokio::time::advance(Duration::from_secs(2)).await;
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  assert!(grace_cleaned.load(Ordering::SeqCst));
  assert!(!cancel_other.is_running());
  assert!(!cancel_other.is_active());
  assert!(!sibling.is_active());
  ctx.fiber().dispose().await.unwrap();
}

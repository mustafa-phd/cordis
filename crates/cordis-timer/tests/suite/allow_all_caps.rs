use crate::common::{ActiveGuard, ms, recv_msg, wait_notified};
use cordis_core::Context;
use cordis_timer::{
  BackfillRequest, DEFAULT_MAX_CONCURRENT_RUNS, DEFAULT_MAX_PENDING_TRIGGERS, DrainOutcome, FailurePolicy, JobContext, JobOptions, JobOptionsUpdate, OverlapPolicy, ScheduleError, TimerFailedEvent,
  TimerRemovalReason, TimerRemovedEvent, TimerSchedule, TimerService,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};

#[tokio::test(start_paused = true)]
async fn rejects_zero_concurrency_and_pending_trigger_limits() {
  let root = Context::new();
  let timer = TimerService;

  const { assert!(DEFAULT_MAX_CONCURRENT_RUNS > 0) };
  const { assert!(DEFAULT_MAX_PENDING_TRIGGERS > 0) };

  let err_conc = timer.schedule_in(&root, TimerSchedule::Every(ms(10)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(0), || async {}).unwrap_err();
  assert_eq!(err_conc, ScheduleError::InvalidConcurrencyLimit);
  assert!(!err_conc.to_string().is_empty());

  let err_pending = timer.schedule_in(&root, TimerSchedule::Every(ms(10)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_pending_triggers(0), || async {}).unwrap_err();
  assert_eq!(err_pending, ScheduleError::InvalidConcurrencyLimit);

  let h_custom =
    timer.schedule_in(&root, TimerSchedule::Every(ms(10)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(4).with_max_pending_triggers(8), || async {}).unwrap();
  assert_eq!(h_custom.max_concurrent_runs(), Some(4));
  assert_eq!(h_custom.max_pending_triggers(), Some(8));
  h_custom.cancel();

  let h_default = timer.schedule_in(&root, TimerSchedule::Every(ms(10)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll), || async {}).unwrap();
  assert_eq!(h_default.max_concurrent_runs(), None);
  assert_eq!(h_default.max_pending_triggers(), None);
  h_default.cancel();

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn stalled_1ms_allow_all_respects_custom_and_default_concurrency_caps() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Custom concurrency cap = 3 on a 1ms repeating job.
  {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<Arc<Notify>>();
    let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel::<()>();

    let active_cb = Arc::clone(&active);
    let peak_cb = Arc::clone(&peak);
    let handle = timer
      .schedule_in(&root, TimerSchedule::Every(ms(1)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(3), move || {
        let active = Arc::clone(&active_cb);
        let peak = Arc::clone(&peak_cb);
        let tx = started_tx.clone();
        let dtx = dropped_tx.clone();
        async move {
          let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
          let _guard = ActiveGuard::with_signal(Arc::clone(&active), dtx);
          peak.fetch_max(cur, Ordering::SeqCst);
          let gate = Arc::new(Notify::new());
          let _ = tx.send(Arc::clone(&gate));
          gate.notified().await;
        }
      })
      .unwrap();

    // Advance 3 ticks to saturate cap = 3, then 17 more ticks that must be skipped.
    let mut gates = Vec::new();
    for _ in 0..3 {
      tokio::time::advance(ms(1)).await;
      gates.push(recv_msg(&mut started_rx, "expected 3 concurrent runs to start").await);
    }
    for _ in 0..17 {
      tokio::time::advance(ms(1)).await;
    }
    assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)), "no 4th concurrent run may start while saturated");
    assert_eq!(active.load(Ordering::SeqCst), 3);
    assert_eq!(peak.load(Ordering::SeqCst), 3);
    assert_eq!(handle.runs(), 3, "skipped saturated ticks must not increment runs()");

    // Release one in-flight run: the next 1ms tick must resume spawning immediately.
    gates.remove(0).notify_one();
    recv_msg(&mut dropped_rx, "expected released run to drop").await;
    assert_eq!(active.load(Ordering::SeqCst), 2);

    tokio::time::advance(ms(1)).await;
    let gate4 = recv_msg(&mut started_rx, "expected 4th run after slot freed").await;
    gates.push(gate4);
    assert_eq!(active.load(Ordering::SeqCst), 3);
    assert_eq!(peak.load(Ordering::SeqCst), 3);
    assert_eq!(handle.runs(), 4);

    // Cancel while saturated: all 3 in-flight runs must drop and release capacity cleanly.
    handle.cancel();
    for _ in 0..3 {
      recv_msg(&mut dropped_rx, "expected cancelled run to drop").await;
    }
    assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert!(!handle.is_running());
    drop(gates);
  }

  // 2. Default fail-closed concurrency cap on a 1ms repeating job when unset.
  {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<()>();
    let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel::<()>();

    let active_cb = Arc::clone(&active);
    let peak_cb = Arc::clone(&peak);
    let release_cb = Arc::clone(&release);
    let handle = timer
      .schedule_in(&root, TimerSchedule::Every(ms(1)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll), move || {
        let active = Arc::clone(&active_cb);
        let peak = Arc::clone(&peak_cb);
        let release = Arc::clone(&release_cb);
        let stx = started_tx.clone();
        let dtx = dropped_tx.clone();
        async move {
          let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
          let _guard = ActiveGuard::with_signal(Arc::clone(&active), dtx);
          peak.fetch_max(cur, Ordering::SeqCst);
          let _ = stx.send(());
          release.notified().await;
        }
      })
      .unwrap();

    for _ in 0..DEFAULT_MAX_CONCURRENT_RUNS {
      tokio::time::advance(ms(1)).await;
      recv_msg(&mut started_rx, "expected default-cap run to start").await;
    }
    for _ in 0..20 {
      tokio::time::advance(ms(1)).await;
    }
    assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "no run past DEFAULT_MAX_CONCURRENT_RUNS may start");

    assert_eq!(active.load(Ordering::SeqCst), DEFAULT_MAX_CONCURRENT_RUNS);
    assert_eq!(peak.load(Ordering::SeqCst), DEFAULT_MAX_CONCURRENT_RUNS);
    assert_eq!(handle.runs(), DEFAULT_MAX_CONCURRENT_RUNS as u64);

    handle.cancel();
    for _ in 0..DEFAULT_MAX_CONCURRENT_RUNS {
      recv_msg(&mut dropped_rx, "expected cancelled default-cap run to drop").await;
    }
    assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert!(!handle.is_running());
    drop(release);
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn trigger_job_enforces_pending_trigger_cap_and_drains_on_slot_release() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Custom concurrency cap = 2, pending trigger cap = 3.
  {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<Arc<Notify>>();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();

    let active_cb = Arc::clone(&active);
    let peak_cb = Arc::clone(&peak);
    let handle = timer
      .schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_secs(3600)),
        JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(2).with_max_pending_triggers(3),
        move || {
          let active = Arc::clone(&active_cb);
          let peak = Arc::clone(&peak_cb);
          let tx = started_tx.clone();
          let dtx = done_tx.clone();
          async move {
            let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(cur, Ordering::SeqCst);
            let gate = Arc::new(Notify::new());
            let _ = tx.send(Arc::clone(&gate));
            gate.notified().await;
            active.fetch_sub(1, Ordering::SeqCst);
            let _ = dtx.send(());
          }
        },
      )
      .unwrap();

    // Saturate the 2 concurrency slots with manual triggers.
    assert!(handle.trigger());
    assert!(handle.trigger());
    let g1 = recv_msg(&mut started_rx, "expected trigger 1 to start").await;
    let g2 = recv_msg(&mut started_rx, "expected trigger 2 to start").await;
    assert_eq!(active.load(Ordering::SeqCst), 2);
    assert_eq!(handle.runs(), 2);

    // Queue up to max_pending_triggers (3) while saturated; excess calls must return false.
    for i in 0..3 {
      assert!(handle.trigger(), "trigger {i} within pending cap must succeed");
    }
    for i in 0..10 {
      assert!(!handle.trigger(), "excess trigger {i} past pending cap must return false");
    }
    tokio::task::yield_now().await;
    assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)), "queued triggers must wait while saturated");
    assert_eq!(handle.runs(), 2);

    // Release g1 WITHOUT advancing time: AllowAllRunGuard::drop must wake RepeatControl.0 immediately.
    g1.notify_one();
    let g3 = recv_msg(&mut started_rx, "expected queued trigger 3 to resume immediately").await;
    assert_eq!(active.load(Ordering::SeqCst), 2);
    assert_eq!(peak.load(Ordering::SeqCst), 2);
    assert_eq!(handle.runs(), 3);

    // A pending slot opened when trigger 3 was dispatched, so one new trigger is accepted and the next is rejected.
    assert!(handle.trigger(), "1 new pending trigger should fit after 1 dispatched");
    assert!(!handle.trigger(), "queue should be full again");

    // Release remaining runs one by one and confirm all 3 queued triggers drain cleanly without advancing time.
    g2.notify_one();
    let g4 = recv_msg(&mut started_rx, "expected queued trigger 4 to resume").await;
    g3.notify_one();
    let g5 = recv_msg(&mut started_rx, "expected queued trigger 5 to resume").await;
    g4.notify_one();
    let g6 = recv_msg(&mut started_rx, "expected queued trigger 6 to resume").await;
    g5.notify_one();
    g6.notify_one();
    for _ in 0..6 {
      recv_msg(&mut done_rx, "expected all 6 triggered runs to complete").await;
    }

    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert_eq!(peak.load(Ordering::SeqCst), 2);
    assert_eq!(handle.runs(), 6);
    handle.cancel();
  }

  // 2. Default pending trigger cap when unset.
  {
    let active = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<()>();
    let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel::<()>();
    let active_cb = Arc::clone(&active);
    let release_cb = Arc::clone(&release);
    let handle = timer
      .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(3600)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(1), move || {
        let active = Arc::clone(&active_cb);
        let release = Arc::clone(&release_cb);
        let tx = started_tx.clone();
        let dtx = dropped_tx.clone();
        async move {
          active.fetch_add(1, Ordering::SeqCst);
          let _guard = ActiveGuard::with_signal(active, dtx);
          let _ = tx.send(());
          release.notified().await;
        }
      })
      .unwrap();

    assert!(handle.trigger());
    recv_msg(&mut started_rx, "expected initial run to start").await;

    let mut accepted = 0u32;
    for _ in 0..(DEFAULT_MAX_PENDING_TRIGGERS + 20) {
      if handle.trigger() {
        accepted += 1;
      }
    }
    assert_eq!(accepted, DEFAULT_MAX_PENDING_TRIGGERS, "trigger_job must cap pending queue at DEFAULT_MAX_PENDING_TRIGGERS");

    handle.cancel();
    release.notify_waiters();
    recv_msg(&mut dropped_rx, "expected default-pending run to drop").await;
    assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn releases_slot_on_panic_error_timeout_cancel_and_drain() {
  let root = Context::new();
  let timer = TimerService;
  let _suppress_err = root.on_error(|_| Ok(()));

  // 1. Synchronous factory panic, async panic, async error, and run_timeout all release capacity cleanly (cap = 1).
  {
    let step = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let stalled_started = Arc::new(Notify::new());
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<usize>();
    let (fail_tx, mut fail_rx) = mpsc::unbounded_channel::<u64>();
    let _fail_sub = root.on_default::<TimerFailedEvent, _>(move |ev| {
      let _ = fail_tx.send(ev.job_id);
      Ok(())
    });

    let step_cb = Arc::clone(&step);
    let completed_cb = Arc::clone(&completed);
    let stalled_cb = Arc::clone(&stalled_started);
    let handle = timer
      .try_schedule_in_with_context(
        &root,
        TimerSchedule::Every(ms(20)),
        JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(1).with_run_timeout(ms(15)),
        move |_jctx: JobContext| {
          let s = step_cb.fetch_add(1, Ordering::SeqCst);
          if s == 0 {
            panic!("sync factory panic must release reserved slot");
          }
          let completed = Arc::clone(&completed_cb);
          let stalled = Arc::clone(&stalled_cb);
          let tx = done_tx.clone();
          async move {
            match s {
              1 => panic!("async panic must release slot"),
              2 => Err::<(), &str>("async error must release slot"),
              3 => {
                // Stall forever until run_timeout (15ms) fires and drops AllowAllRunGuard.
                stalled.notify_one();
                std::future::pending::<()>().await;
                Ok(())
              }
              _ => {
                completed.fetch_add(1, Ordering::SeqCst);
                let _ = tx.send(s);
                Ok(())
              }
            }
          }
        },
      )
      .unwrap();

    // Tick 1 (s=0): sync factory panic -> slot released immediately.
    tokio::time::advance(ms(20)).await;
    assert_eq!(recv_msg(&mut fail_rx, "sync factory panic failure event").await, handle.id());
    // Tick 2 (s=1): async panic -> guard drops -> slot released.
    tokio::time::advance(ms(20)).await;
    assert_eq!(recv_msg(&mut fail_rx, "async panic failure event").await, handle.id());
    // Tick 3 (s=2): async error -> guard drops -> slot released.
    tokio::time::advance(ms(20)).await;
    assert_eq!(recv_msg(&mut fail_rx, "async error failure event").await, handle.id());
    // Tick 4 (s=3): times out after 15ms -> guard drops -> slot released before tick 5 at +20ms.
    tokio::time::advance(ms(20)).await;
    wait_notified(&stalled_started, "stalled run start").await;
    tokio::time::advance(ms(15)).await;
    assert_eq!(recv_msg(&mut fail_rx, "timeout failure event").await, handle.id());
    // Advance remaining 5ms for tick 5 (s=4): must execute and succeed!
    tokio::time::advance(ms(5)).await;
    let final_step = recv_msg(&mut done_rx, "expected run after sync panic, async panic, async error, and timeout").await;
    assert_eq!(final_step, 4);
    assert_eq!(completed.load(Ordering::SeqCst), 1);
    handle.cancel();
  }

  // 2. Preserves max_runs and StopOnError under concurrency cap.
  {
    let runs = Arc::new(AtomicUsize::new(0));
    let (rem_tx, mut rem_rx) = mpsc::unbounded_channel::<u64>();
    let _rem_sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      let _ = rem_tx.send(ev.job_id);
      Ok(())
    });
    let runs_cb = Arc::clone(&runs);
    let h = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Every(ms(10)),
        JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(2).with_failure_policy(FailurePolicy::StopOnError),
        move || {
          let runs = Arc::clone(&runs_cb);
          async move {
            runs.fetch_add(1, Ordering::SeqCst);
            Err::<(), &str>("stop now")
          }
        },
      )
      .unwrap();

    tokio::time::advance(ms(10)).await;
    assert_eq!(recv_msg(&mut rem_rx, "StopOnError removal event").await, h.id());
    tokio::time::advance(ms(50)).await;
    assert_eq!(runs.load(Ordering::SeqCst), 1, "StopOnError must still halt bounded AllowAll job");
    assert!(!h.is_active());
  }

  // 3. Graceful drain with saturated in-flight runs + queued pending triggers finishes in-flight runs and returns Idle.
  {
    let completed = Arc::new(AtomicUsize::new(0));
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<Arc<Notify>>();
    let completed_cb = Arc::clone(&completed);

    let handle = timer
      .schedule_in(&root, TimerSchedule::Every(ms(10)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(2).with_max_pending_triggers(2), move || {
        let completed = Arc::clone(&completed_cb);
        let tx = started_tx.clone();
        async move {
          let gate = Arc::new(Notify::new());
          let _ = tx.send(Arc::clone(&gate));
          gate.notified().await;
          completed.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    // Saturate 2 slots + queue 2 pending triggers.
    assert!(handle.trigger());
    assert!(handle.trigger());
    let g1 = recv_msg(&mut started_rx, "expected in-flight 1").await;
    let g2 = recv_msg(&mut started_rx, "expected in-flight 2").await;
    assert!(handle.trigger());
    assert!(handle.trigger());
    assert!(!handle.trigger());

    let mut drain_fut = std::pin::pin!(timer.drain(Some(Duration::from_secs(5))));
    tokio::select! {
      biased;
      _ = &mut drain_fut => panic!("drain must wait for in-flight runs"),
      () = std::future::ready(()) => {}
    }

    // Release both in-flight runs; queued triggers must NOT start during drain.
    g1.notify_one();
    g2.notify_one();
    let outcome = drain_fut.await;
    assert_eq!(outcome, DrainOutcome::Idle);
    assert_eq!(completed.load(Ordering::SeqCst), 2, "only the 2 in-flight runs should complete during drain");
    assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)), "queued triggers must not start once draining");
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allow_all_overlapping_completions_never_leave_is_running_stuck() {
  let root = Context::new();
  let timer = TimerService;

  for round in 0..64 {
    let release = Arc::new(Notify::new());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<()>();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();

    let release_cb = Arc::clone(&release);
    let handle = timer
      .schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_secs(3600)),
        JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(8).with_max_pending_triggers(16),
        move || {
          let release = Arc::clone(&release_cb);
          let stx = started_tx.clone();
          let dtx = done_tx.clone();
          async move {
            let notified = release.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _ = stx.send(());
            notified.await;
            let _ = dtx.send(());
          }
        },
      )
      .unwrap();

    for _ in 0..6 {
      assert!(handle.trigger(), "round {round}: trigger failed");
    }
    for _ in 0..6 {
      recv_msg(&mut started_rx, "expected overlapping run to start").await;
    }
    assert!(handle.is_running(), "round {round}: handle must report running while 6 runs are active");

    // Race releasing all 6 runs simultaneously with triggering one more overlapping run and polling is_running().
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let b1 = Arc::clone(&barrier);
    let rel = Arc::clone(&release);
    let t1 = tokio::spawn(async move {
      b1.wait().await;
      rel.notify_waiters();
    });
    let b2 = Arc::clone(&barrier);
    let h_trigger = handle.clone();
    let t2 = tokio::spawn(async move {
      b2.wait().await;
      let triggered = h_trigger.trigger();
      for _ in 0..32 {
        let _ = h_trigger.is_running();
        tokio::task::yield_now().await;
      }
      triggered
    });
    barrier.wait().await;
    t1.await.unwrap();
    let extra = t2.await.unwrap();
    if extra {
      recv_msg(&mut started_rx, "expected racing extra run to start").await;
      release.notify_waiters();
    }

    let expected_done = 6 + usize::from(extra);
    for _ in 0..expected_done {
      recv_msg(&mut done_rx, "expected overlapping run to finish").await;
    }
    assert!(timer.wait_idle(Some(Duration::from_secs(5))).await, "round {round}: scheduler failed to become idle");
    assert!(!handle.is_running(), "round {round}: AllowAll is_running must be false once all runs finish");

    handle.cancel();
    assert_eq!(timer.active_count(), 0, "round {round}: active_count must be 0 after cancel");
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allow_all_concurrent_completions_race_drain_cleanly() {
  for round in 0..32 {
    let root = Context::new();
    let timer = TimerService;
    let release = Arc::new(Notify::new());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<()>();
    let (rem_tx, mut rem_rx) = mpsc::unbounded_channel::<(u64, TimerRemovalReason)>();
    let _rem_sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      let _ = rem_tx.send((ev.job_id, ev.reason));
      Ok(())
    });

    let release_cb = Arc::clone(&release);
    let handle = timer
      .schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_secs(3600)),
        JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(4).with_max_pending_triggers(8),
        move || {
          let release = Arc::clone(&release_cb);
          let stx = started_tx.clone();
          async move {
            let notified = release.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _ = stx.send(());
            notified.await;
          }
        },
      )
      .unwrap();

    for _ in 0..4 {
      assert!(handle.trigger(), "round {round}: trigger failed");
    }
    for _ in 0..4 {
      recv_msg(&mut started_rx, "expected in-flight run to start before drain").await;
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let rel = Arc::clone(&release);
    let release_task = tokio::spawn(async move {
      b1.wait().await;
      rel.notify_waiters();
    });

    barrier.wait().await;
    let outcome = timer.drain(Some(Duration::from_secs(5))).await;
    release_task.await.unwrap();

    assert_eq!(outcome, DrainOutcome::Idle, "round {round}: drain must reach Idle without leaking slots");
    assert_eq!(timer.active_count(), 0, "round {round}: active_count must be 0 after drain");
    assert!(!handle.is_running(), "round {round}: is_running must be false after drain");

    let (removed_id, reason) = recv_msg(&mut rem_rx, "expected TimerRemovedEvent after drain").await;
    assert_eq!(removed_id, handle.id(), "round {round}: removed job id mismatch");
    assert_eq!(reason, TimerRemovalReason::Drained, "round {round}: expected Drained removal reason");

    root.fiber().dispose().await.unwrap();
    tokio::task::yield_now().await;
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allow_all_inline_ready_completion_orders_drop_and_removal_before_idle() {
  struct DropCounter(Arc<AtomicUsize>);
  impl Drop for DropCounter {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::Release);
    }
  }

  for round in 0..48 {
    let root = Context::new();
    let timer = TimerService;
    let drops = Arc::new(AtomicUsize::new(0));
    let runs = Arc::new(AtomicUsize::new(0));
    let (rem_tx, mut rem_rx) = mpsc::unbounded_channel::<(u64, TimerRemovalReason)>();
    let _rem_sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      let _ = rem_tx.send((ev.job_id, ev.reason));
      Ok(())
    });

    let drops_cb = Arc::clone(&drops);
    let runs_cb = Arc::clone(&runs);
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();
    let handle = timer
      .schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_secs(3600)),
        JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(4).with_max_pending_triggers(8),
        move || {
          let _guard = DropCounter(Arc::clone(&drops_cb));
          runs_cb.fetch_add(1, Ordering::AcqRel);
          let _ = done_tx.send(());
          std::future::ready(())
        },
      )
      .unwrap();

    // Race trigger() against wait_idle() across inline Poll::Ready completions
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let h1 = handle.clone();
    let trig_task = tokio::spawn(async move {
      b1.wait().await;
      let mut n = 0usize;
      for _ in 0..4 {
        if h1.trigger() {
          n += 1;
        }
      }
      n
    });
    barrier.wait().await;
    let idle = timer.wait_idle(Some(Duration::from_secs(5))).await;
    let triggered = trig_task.await.unwrap();
    assert!(idle, "round {round}: wait_idle failed");
    for _ in 0..triggered {
      recv_msg(&mut done_rx, "inline Poll::Ready run completion").await;
    }
    assert!(timer.wait_idle(Some(Duration::from_secs(5))).await, "round {round}: second wait_idle failed");
    assert!(!handle.is_running(), "round {round}: handle still running after wait_idle");
    assert_eq!(drops.load(Ordering::Acquire), runs.load(Ordering::Acquire), "round {round}: inline future drop guard not dropped before wait_idle returned");

    // Race trigger() against drain() and verify drop + TimerRemovedEvent ordering
    let b_drain = Arc::new(tokio::sync::Barrier::new(2));
    let bd1 = Arc::clone(&b_drain);
    let h2 = handle.clone();
    let trig_drain = tokio::spawn(async move {
      bd1.wait().await;
      let _ = h2.trigger();
    });
    b_drain.wait().await;
    let outcome = timer.drain(Some(Duration::from_secs(5))).await;
    trig_drain.await.unwrap();

    assert_eq!(outcome, DrainOutcome::Idle, "round {round}: drain must return Idle");
    assert!(!handle.is_running(), "round {round}: is_running must be false immediately after drain");
    assert_eq!(timer.active_count(), 0, "round {round}: active_count must be 0 immediately after drain");
    assert_eq!(drops.load(Ordering::Acquire), runs.load(Ordering::Acquire), "round {round}: drop guard not dropped before drain returned");
    let (removed_id, reason) = recv_msg(&mut rem_rx, "expected TimerRemovedEvent after drain").await;
    assert_eq!((removed_id, reason), (handle.id(), TimerRemovalReason::Drained));

    root.fiber().dispose().await.unwrap();
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_schedule_in_after_drain_never_returns_draining() {
  for round in 0..48 {
    let root = Context::new();
    let timer = TimerService;
    let release = Arc::new(Notify::new());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<()>();

    let rel_cb = Arc::clone(&release);
    let handle = timer
      .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(3600)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll), move || {
        let rel = Arc::clone(&rel_cb);
        let stx = started_tx.clone();
        async move {
          let n = rel.notified();
          tokio::pin!(n);
          n.as_mut().enable();
          let _ = stx.send(());
          n.await;
        }
      })
      .unwrap();

    assert!(handle.trigger(), "round {round}: initial trigger failed");
    recv_msg(&mut started_rx, "initial job start").await;

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let rel = Arc::clone(&release);
    let rel_task = tokio::spawn(async move {
      b1.wait().await;
      rel.notify_waiters();
    });

    barrier.wait().await;
    let outcome = timer.drain(Some(Duration::from_secs(5))).await;
    assert_eq!(outcome, DrainOutcome::Idle, "round {round}: drain must return Idle");

    // Immediately reschedule without waiting for driver tasks to exit
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();
    let h_new = timer
      .schedule_in(&root, TimerSchedule::After(Duration::ZERO), JobOptions::new(), move || {
        let tx = done_tx.clone();
        async move {
          let _ = tx.send(());
        }
      })
      .unwrap_or_else(|err| panic!("round {round}: immediate post-drain schedule_in failed with {err:?}"));

    recv_msg(&mut done_rx, "newly scheduled post-drain job completion").await;
    rel_task.await.unwrap();
    h_new.cancel();
    root.fiber().dispose().await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn allow_all_completion_drains_queued_buffer_one_backfill_below_concurrency_cap() {
  let root = Context::new();
  let timer = TimerService;
  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<(bool, i64, Arc<Notify>)>();
  let (done_tx, mut done_rx) = mpsc::unbounded_channel::<(bool, i64)>();

  let handle = timer
    .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(4), move |jctx: JobContext| {
      let stx = started_tx.clone();
      let dtx = done_tx.clone();
      async move {
        let gate = Arc::new(Notify::new());
        let _ = stx.send((jctx.is_backfill(), jctx.scheduled_fire_time_ms(), Arc::clone(&gate)));
        gate.notified().await;
        let _ = dtx.send((jctx.is_backfill(), jctx.scheduled_fire_time_ms()));
      }
    })
    .unwrap();

  // Start 1 active AllowAll run (prev = 1 < max_concurrent_runs = 4).
  assert!(handle.trigger());
  let (is_bf1, _, gate1) = recv_msg(&mut started_rx, "initial AllowAll run start").await;
  assert!(!is_bf1);

  // Queue a BufferOne backfill while run #1 is active: 1 entry is buffered, the rest are skipped.
  let out = handle.backfill(BackfillRequest::new(10_000, 130_000).with_overlap(OverlapPolicy::BufferOne)).unwrap();
  assert_eq!(out.scheduled_times_ms, vec![10_000]);
  assert_eq!(out.skipped, 2);

  tokio::task::yield_now().await;
  assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)), "BufferOne backfill must wait for active AllowAll run");

  // Completing run #1 drops concurrency 1 -> 0 and must immediately re-enqueue and run the buffered backfill.
  gate1.notify_one();
  let (done_bf1, _) = recv_msg(&mut done_rx, "initial AllowAll run completion").await;
  assert!(!done_bf1);

  let (is_bf2, bf_ts, gate2) = recv_msg(&mut started_rx, "queued BufferOne backfill start").await;
  assert!(is_bf2);
  assert_eq!(bf_ts, 10_000);
  gate2.notify_one();
  assert_eq!(recv_msg(&mut done_rx, "queued BufferOne backfill completion").await, (true, 10_000));
  assert_eq!(handle.runs(), 2);

  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn allow_all_switched_to_buffer_one_drains_buffered_trigger_and_unblocks_future_triggers() {
  let root = Context::new();
  let timer = TimerService;
  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<Arc<Notify>>();
  let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();

  let handle = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(3600)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(4), move || {
      let stx = started_tx.clone();
      let dtx = done_tx.clone();
      async move {
        let gate = Arc::new(Notify::new());
        let _ = stx.send(Arc::clone(&gate));
        gate.notified().await;
        let _ = dtx.send(());
      }
    })
    .unwrap();

  // Start 1 active AllowAll run (prev = 1 < max_concurrent_runs = 4).
  assert!(handle.trigger());
  let gate1 = recv_msg(&mut started_rx, "initial AllowAll run start").await;

  // Switch the running job to BufferOne and buffer a manual trigger.
  handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::BufferOne)).unwrap();
  assert!(handle.trigger(), "first trigger under BufferOne while running must be buffered");
  assert!(!handle.trigger(), "second trigger while BufferOne already has a buffered trigger must return false");

  tokio::task::yield_now().await;
  assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)), "buffered trigger must wait for active run");

  // Completing run #1 drops concurrency 1 -> 0 and must execute the buffered trigger.
  gate1.notify_one();
  recv_msg(&mut done_rx, "initial AllowAll run completion").await;

  let gate2 = recv_msg(&mut started_rx, "buffered trigger run start").await;
  gate2.notify_one();
  recv_msg(&mut done_rx, "buffered trigger run completion").await;
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(handle.runs(), 2);

  // Subsequent trigger() calls must work normally (not permanently return false).
  assert!(handle.trigger(), "subsequent trigger after buffered run must succeed");
  let gate3 = recv_msg(&mut started_rx, "subsequent trigger run start").await;
  gate3.notify_one();
  recv_msg(&mut done_rx, "subsequent trigger run completion").await;
  assert_eq!(handle.runs(), 3);

  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn raising_allow_all_max_concurrent_runs_from_1_to_2_wakes_queued_manual_triggers() {
  let root = Context::new();
  let timer = TimerService;
  let active = Arc::new(AtomicUsize::new(0));
  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<Arc<Notify>>();
  let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();

  let active_cb = Arc::clone(&active);
  let handle = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(3600)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(1).with_max_pending_triggers(4), move || {
      let active = Arc::clone(&active_cb);
      let stx = started_tx.clone();
      let dtx = done_tx.clone();
      async move {
        active.fetch_add(1, Ordering::SeqCst);
        let gate = Arc::new(Notify::new());
        let _ = stx.send(Arc::clone(&gate));
        gate.notified().await;
        active.fetch_sub(1, Ordering::SeqCst);
        let _ = dtx.send(());
      }
    })
    .unwrap();

  // Saturate cap = 1 with run 1, then queue 2 manual triggers while saturated.
  assert!(handle.trigger());
  let g1 = recv_msg(&mut started_rx, "expected run 1 to start").await;
  assert!(handle.trigger());
  assert!(handle.trigger());
  tokio::task::yield_now().await;
  assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)), "queued triggers must wait while cap = 1 is saturated");
  assert_eq!(active.load(Ordering::SeqCst), 1);
  assert_eq!(handle.runs(), 1);

  // Raise cap 1 -> 2: run 2 must start immediately while run 1 is still in-flight, without advancing time.
  handle.update_options(JobOptionsUpdate::new().with_max_concurrent_runs(Some(2))).unwrap();
  let g2 = recv_msg(&mut started_rx, "expected queued trigger 2 to wake immediately on 1 -> 2 limit increase").await;
  tokio::task::yield_now().await;
  assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)), "3rd trigger must remain queued at cap = 2");
  assert_eq!(active.load(Ordering::SeqCst), 2);
  assert_eq!(handle.runs(), 2);

  // Completing run 1 frees a slot and must immediately dispatch the remaining queued trigger 3.
  g1.notify_one();
  recv_msg(&mut done_rx, "expected run 1 to complete").await;
  let g3 = recv_msg(&mut started_rx, "expected queued trigger 3 to start after run 1 completed").await;
  assert_eq!(active.load(Ordering::SeqCst), 2);
  assert_eq!(handle.runs(), 3);

  g2.notify_one();
  g3.notify_one();
  recv_msg(&mut done_rx, "expected run 2 to complete").await;
  recv_msg(&mut done_rx, "expected run 3 to complete").await;
  assert_eq!(active.load(Ordering::SeqCst), 0);

  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn raising_allow_all_max_concurrent_runs_from_2_to_4_wakes_queued_triggers_and_backfill() {
  let root = Context::new();
  let timer = TimerService;
  let active = Arc::new(AtomicUsize::new(0));
  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<(bool, Arc<Notify>)>();
  let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();

  let active_cb = Arc::clone(&active);
  let handle = timer
    .schedule_in_with_context(
      &root,
      TimerSchedule::Every(Duration::from_secs(60)),
      JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(2).with_max_pending_triggers(4),
      move |ctx: JobContext| {
        let active = Arc::clone(&active_cb);
        let stx = started_tx.clone();
        let dtx = done_tx.clone();
        async move {
          active.fetch_add(1, Ordering::SeqCst);
          let gate = Arc::new(Notify::new());
          let _ = stx.send((ctx.is_backfill(), Arc::clone(&gate)));
          gate.notified().await;
          active.fetch_sub(1, Ordering::SeqCst);
          let _ = dtx.send(());
        }
      },
    )
    .unwrap();

  // Saturate cap = 2 with 2 active runs.
  assert!(handle.trigger());
  assert!(handle.trigger());
  let (bf1, g1) = recv_msg(&mut started_rx, "expected run 1 to start").await;
  let (bf2, g2) = recv_msg(&mut started_rx, "expected run 2 to start").await;
  assert!(!bf1 && !bf2);
  assert_eq!(active.load(Ordering::SeqCst), 2);

  // Queue 2 manual triggers + 1 backfill entry while saturated.
  assert!(handle.trigger());
  assert!(handle.trigger());
  let bf_out = handle.backfill(BackfillRequest::new(10_000, 10_000)).unwrap();
  assert_eq!(bf_out.scheduled_times_ms, vec![10_000]);
  tokio::task::yield_now().await;
  assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)), "queued work must wait while cap = 2 is saturated");

  // Raise cap 2 -> 4 alongside a schedule replan option (jitter): runs 3 and 4 must wake immediately.
  handle.update_options(JobOptionsUpdate::new().with_max_concurrent_runs(Some(4)).with_jitter(Some(ms(10)))).unwrap();
  let (bf3, g3) = recv_msg(&mut started_rx, "expected queued trigger 3 to wake immediately on 2 -> 4").await;
  let (bf4, g4) = recv_msg(&mut started_rx, "expected queued trigger 4 to wake immediately on 2 -> 4").await;
  assert!(!bf3 && !bf4);
  tokio::task::yield_now().await;
  assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)), "backfill entry must wait while cap = 4 is saturated");
  assert_eq!(active.load(Ordering::SeqCst), 4);
  assert_eq!(handle.runs(), 4);

  // Completing run 1 frees a slot and must immediately dispatch the queued backfill entry.
  g1.notify_one();
  recv_msg(&mut done_rx, "expected run 1 to complete").await;
  let (bf5, g5) = recv_msg(&mut started_rx, "expected queued backfill entry to start after run 1 completed").await;
  assert!(bf5);
  assert_eq!(active.load(Ordering::SeqCst), 4);
  assert_eq!(handle.runs(), 5);

  for gate in [g2, g3, g4, g5] {
    gate.notify_one();
  }
  for _ in 0..4 {
    recv_msg(&mut done_rx, "expected remaining runs to complete").await;
  }
  assert_eq!(active.load(Ordering::SeqCst), 0);

  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn raising_allow_all_max_concurrent_runs_keeps_paused_job_paused() {
  let root = Context::new();
  let timer = TimerService;
  let active = Arc::new(AtomicUsize::new(0));
  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<Arc<Notify>>();
  let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();

  let active_cb = Arc::clone(&active);
  let handle = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(3600)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(1).with_max_pending_triggers(4), move || {
      let active = Arc::clone(&active_cb);
      let stx = started_tx.clone();
      let dtx = done_tx.clone();
      async move {
        active.fetch_add(1, Ordering::SeqCst);
        let gate = Arc::new(Notify::new());
        let _ = stx.send(Arc::clone(&gate));
        gate.notified().await;
        active.fetch_sub(1, Ordering::SeqCst);
        let _ = dtx.send(());
      }
    })
    .unwrap();

  // Start run 1, pause the job, then queue a manual trigger while saturated.
  assert!(handle.trigger());
  let g1 = recv_msg(&mut started_rx, "expected run 1 to start").await;
  assert!(handle.pause());
  assert!(handle.is_paused());
  assert!(handle.trigger());

  // Raising max_concurrent_runs on a paused job must NOT wake the paused job.
  handle.update_options(JobOptionsUpdate::new().with_max_concurrent_runs(Some(2))).unwrap();
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert!(handle.is_paused());
  assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)), "paused job must not wake queued work on update_options");
  assert_eq!(active.load(Ordering::SeqCst), 1);
  assert_eq!(handle.runs(), 1);

  // Clean up.
  g1.notify_one();
  recv_msg(&mut done_rx, "expected run 1 to complete").await;
  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn allow_all_release_wakes_queued_work_when_prev_below_raised_cap() {
  let root = Context::new();
  let timer = TimerService;
  let active = Arc::new(AtomicUsize::new(0));
  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<Arc<Notify>>();
  let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();

  let active_cb = Arc::clone(&active);
  let handle = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(3600)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(2), move || {
      let active = Arc::clone(&active_cb);
      let stx = started_tx.clone();
      let dtx = done_tx.clone();
      async move {
        active.fetch_add(1, Ordering::SeqCst);
        let gate = Arc::new(Notify::new());
        let _ = stx.send(Arc::clone(&gate));
        gate.notified().await;
        active.fetch_sub(1, Ordering::SeqCst);
        let _ = dtx.send(());
      }
    })
    .unwrap();

  // Saturate cap = 2, pause the job, then queue a manual trigger while saturated.
  assert!(handle.trigger());
  assert!(handle.trigger());
  let g1 = recv_msg(&mut started_rx, "run 1 start").await;
  let g2 = recv_msg(&mut started_rx, "run 2 start").await;
  assert_eq!(active.load(Ordering::SeqCst), 2);

  assert!(handle.pause());
  assert!(handle.is_paused());
  assert!(handle.trigger(), "queued trigger while paused and saturated");

  // Raising max_concurrent_runs on a paused job must NOT wake queued work.
  handle.update_options(JobOptionsUpdate::new().with_max_concurrent_runs(Some(4))).unwrap();
  tokio::task::yield_now().await;
  assert!(handle.is_paused());
  assert!(matches!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)), "paused job must not wake on update_options");
  assert_eq!(active.load(Ordering::SeqCst), 2);

  // Completing run 1 drops active 2 -> 1 (1 < prev = 2 < max_concurrent_runs = 4) and must wake the queued work.
  g1.notify_one();
  recv_msg(&mut done_rx, "run 1 done").await;
  let g3 = recv_msg(&mut started_rx, "completing run with active < max_concurrent_runs must wake queued work").await;
  assert!(handle.is_paused());
  assert_eq!(active.load(Ordering::SeqCst), 2);

  g2.notify_one();
  g3.notify_one();
  for _ in 0..2 {
    recv_msg(&mut done_rx, "remaining runs done").await;
  }
  assert_eq!(active.load(Ordering::SeqCst), 0);
  assert_eq!(handle.runs(), 3);
  assert!(handle.is_paused());

  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

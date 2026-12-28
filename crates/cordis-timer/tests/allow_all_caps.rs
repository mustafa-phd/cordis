#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use cordis_core::Context;
use cordis_timer::{DEFAULT_MAX_CONCURRENT_RUNS, DEFAULT_MAX_PENDING_TRIGGERS, DrainOutcome, FailurePolicy, JobContext, JobOptions, OverlapPolicy, ScheduleError, TimerSchedule, TimerService};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};

fn ms(v: u64) -> Duration {
  Duration::from_millis(v)
}

async fn yield_turns(n: usize) {
  for _ in 0..n {
    tokio::task::yield_now().await;
  }
}

async fn recv_bounded<T>(rx: &mut mpsc::UnboundedReceiver<T>, msg: &str) -> T {
  for _ in 0..256 {
    if let Ok(v) = rx.try_recv() {
      return v;
    }
    tokio::task::yield_now().await;
  }
  panic!("{msg}");
}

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

struct ActiveGuard(Arc<AtomicUsize>);
impl Drop for ActiveGuard {
  fn drop(&mut self) {
    self.0.fetch_sub(1, Ordering::SeqCst);
  }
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

    let active_cb = Arc::clone(&active);
    let peak_cb = Arc::clone(&peak);
    let handle = timer
      .schedule_in(&root, TimerSchedule::Every(ms(1)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(3), move || {
        let active = Arc::clone(&active_cb);
        let peak = Arc::clone(&peak_cb);
        let tx = started_tx.clone();
        async move {
          let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
          let _guard = ActiveGuard(Arc::clone(&active));
          peak.fetch_max(cur, Ordering::SeqCst);
          let gate = Arc::new(Notify::new());
          let _ = tx.send(Arc::clone(&gate));
          gate.notified().await;
        }
      })
      .unwrap();

    // Advance 20 ticks of 1ms: only 3 concurrent runs may spawn, skipped ticks must not increment runs().
    for _ in 0..20 {
      tokio::time::advance(ms(1)).await;
      yield_turns(8).await;
    }

    let mut gates = Vec::new();
    for _ in 0..3 {
      gates.push(recv_bounded(&mut started_rx, "expected 3 concurrent runs to start").await);
    }
    assert!(started_rx.try_recv().is_err(), "no 4th concurrent run may start while saturated");
    assert_eq!(active.load(Ordering::SeqCst), 3);
    assert_eq!(peak.load(Ordering::SeqCst), 3);
    assert_eq!(handle.runs(), 3, "skipped saturated ticks must not increment runs()");

    // Release one in-flight run: the next 1ms tick must resume spawning immediately.
    gates.remove(0).notify_one();
    yield_turns(8).await;
    assert_eq!(active.load(Ordering::SeqCst), 2);

    tokio::time::advance(ms(1)).await;
    yield_turns(8).await;
    let gate4 = recv_bounded(&mut started_rx, "expected 4th run after slot freed").await;
    gates.push(gate4);
    assert_eq!(active.load(Ordering::SeqCst), 3);
    assert_eq!(peak.load(Ordering::SeqCst), 3);
    assert_eq!(handle.runs(), 4);

    // Cancel while saturated: all 3 in-flight runs must drop and release capacity cleanly.
    handle.cancel();
    yield_turns(16).await;
    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert!(!handle.is_running());
    drop(gates);
  }

  // 2. Default fail-closed concurrency cap on a 1ms repeating job when unset.
  {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());

    let active_cb = Arc::clone(&active);
    let peak_cb = Arc::clone(&peak);
    let release_cb = Arc::clone(&release);
    let handle = timer
      .schedule_in(&root, TimerSchedule::Every(ms(1)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll), move || {
        let active = Arc::clone(&active_cb);
        let peak = Arc::clone(&peak_cb);
        let release = Arc::clone(&release_cb);
        async move {
          let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
          let _guard = ActiveGuard(Arc::clone(&active));
          peak.fetch_max(cur, Ordering::SeqCst);
          release.notified().await;
        }
      })
      .unwrap();

    for _ in 0..(DEFAULT_MAX_CONCURRENT_RUNS + 20) {
      tokio::time::advance(ms(1)).await;
      yield_turns(4).await;
    }

    assert_eq!(active.load(Ordering::SeqCst), DEFAULT_MAX_CONCURRENT_RUNS);
    assert_eq!(peak.load(Ordering::SeqCst), DEFAULT_MAX_CONCURRENT_RUNS);
    assert_eq!(handle.runs(), DEFAULT_MAX_CONCURRENT_RUNS as u64);

    handle.cancel();
    yield_turns(32).await;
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
          async move {
            let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(cur, Ordering::SeqCst);
            let gate = Arc::new(Notify::new());
            let _ = tx.send(Arc::clone(&gate));
            gate.notified().await;
            active.fetch_sub(1, Ordering::SeqCst);
          }
        },
      )
      .unwrap();

    // Saturate the 2 concurrency slots with manual triggers.
    assert!(handle.trigger());
    assert!(handle.trigger());
    let g1 = recv_bounded(&mut started_rx, "expected trigger 1 to start").await;
    let g2 = recv_bounded(&mut started_rx, "expected trigger 2 to start").await;
    assert_eq!(active.load(Ordering::SeqCst), 2);
    assert_eq!(handle.runs(), 2);

    // Queue up to max_pending_triggers (3) while saturated; excess calls must return false.
    for i in 0..3 {
      assert!(handle.trigger(), "trigger {i} within pending cap must succeed");
    }
    for i in 0..10 {
      assert!(!handle.trigger(), "excess trigger {i} past pending cap must return false");
    }
    yield_turns(16).await;
    assert!(started_rx.try_recv().is_err(), "queued triggers must wait while saturated");
    assert_eq!(handle.runs(), 2);

    // Release g1 WITHOUT advancing time: AllowAllRunGuard::drop must wake RepeatControl.0 immediately.
    g1.notify_one();
    let g3 = recv_bounded(&mut started_rx, "expected queued trigger 3 to resume immediately").await;
    assert_eq!(active.load(Ordering::SeqCst), 2);
    assert_eq!(peak.load(Ordering::SeqCst), 2);
    assert_eq!(handle.runs(), 3);

    // A pending slot opened when trigger 3 was dispatched, so one new trigger is accepted and the next is rejected.
    assert!(handle.trigger(), "1 new pending trigger should fit after 1 dispatched");
    assert!(!handle.trigger(), "queue should be full again");

    // Release remaining runs one by one and confirm all 3 queued triggers drain cleanly without advancing time.
    g2.notify_one();
    let g4 = recv_bounded(&mut started_rx, "expected queued trigger 4 to resume").await;
    g3.notify_one();
    let g5 = recv_bounded(&mut started_rx, "expected queued trigger 5 to resume").await;
    g4.notify_one();
    let g6 = recv_bounded(&mut started_rx, "expected queued trigger 6 to resume").await;
    g5.notify_one();
    g6.notify_one();
    yield_turns(16).await;

    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert_eq!(peak.load(Ordering::SeqCst), 2);
    assert_eq!(handle.runs(), 6);
    handle.cancel();
  }

  // 2. Default pending trigger cap when unset.
  {
    let release = Arc::new(Notify::new());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<()>();
    let release_cb = Arc::clone(&release);
    let handle = timer
      .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(3600)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(1), move || {
        let release = Arc::clone(&release_cb);
        let tx = started_tx.clone();
        async move {
          let _ = tx.send(());
          release.notified().await;
        }
      })
      .unwrap();

    assert!(handle.trigger());
    recv_bounded(&mut started_rx, "expected initial run to start").await;

    let mut accepted = 0u32;
    for _ in 0..(DEFAULT_MAX_PENDING_TRIGGERS + 20) {
      if handle.trigger() {
        accepted += 1;
      }
    }
    assert_eq!(accepted, DEFAULT_MAX_PENDING_TRIGGERS, "trigger_job must cap pending queue at DEFAULT_MAX_PENDING_TRIGGERS");

    handle.cancel();
    release.notify_waiters();
    yield_turns(16).await;
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn releases_slot_on_panic_error_timeout_cancel_and_drain() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Synchronous factory panic, async panic, async error, and run_timeout all release capacity cleanly (cap = 1).
  {
    let step = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<usize>();

    let step_cb = Arc::clone(&step);
    let completed_cb = Arc::clone(&completed);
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
          let tx = done_tx.clone();
          async move {
            match s {
              1 => panic!("async panic must release slot"),
              2 => Err::<(), &str>("async error must release slot"),
              3 => {
                // Stall forever until run_timeout (15ms) fires and drops AllowAllRunGuard.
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
    yield_turns(12).await;
    // Tick 2 (s=1): async panic -> guard drops -> slot released.
    tokio::time::advance(ms(20)).await;
    yield_turns(12).await;
    // Tick 3 (s=2): async error -> guard drops -> slot released.
    tokio::time::advance(ms(20)).await;
    yield_turns(12).await;
    // Tick 4 (s=3): times out after 15ms -> guard drops -> slot released before tick 5 at +20ms.
    tokio::time::advance(ms(20)).await;
    yield_turns(12).await;
    // Advance 15ms for timeout, then 5ms for tick 5 (s=4): must execute and succeed!
    tokio::time::advance(ms(20)).await;
    let final_step = recv_bounded(&mut done_rx, "expected run after sync panic, async panic, async error, and timeout").await;
    assert_eq!(final_step, 4);
    assert_eq!(completed.load(Ordering::SeqCst), 1);
    handle.cancel();
  }

  // 2. Preserves max_runs and StopOnError under concurrency cap.
  {
    let runs = Arc::new(AtomicUsize::new(0));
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
    yield_turns(16).await;
    tokio::time::advance(ms(50)).await;
    yield_turns(16).await;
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
    let g1 = recv_bounded(&mut started_rx, "expected in-flight 1").await;
    let g2 = recv_bounded(&mut started_rx, "expected in-flight 2").await;
    assert!(handle.trigger());
    assert!(handle.trigger());
    assert!(!handle.trigger());

    let drain_task = tokio::spawn(async move { timer.drain(Some(Duration::from_secs(5))).await });
    yield_turns(12).await;

    // Release both in-flight runs; queued triggers must NOT start during drain.
    g1.notify_one();
    g2.notify_one();
    let outcome = drain_task.await.unwrap();
    assert_eq!(outcome, DrainOutcome::Idle);
    assert_eq!(completed.load(Ordering::SeqCst), 2, "only the 2 in-flight runs should complete during drain");
    assert!(started_rx.try_recv().is_err(), "queued triggers must not start once draining");
  }

  root.fiber().dispose().await.unwrap();
}

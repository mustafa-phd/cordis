use crate::common::{DropSignal, ms, recv_msg};
use cordis_core::Context;
use cordis_timer::{DrainOutcome, FailurePolicy, JobContext, JobOptions, OverlapPolicy, TimerCompletedEvent, TimerFailedEvent, TimerRemovalReason, TimerRemovedEvent, TimerSchedule, TimerService};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};

#[tokio::test(start_paused = true)]
async fn interrupt_returns_false_when_idle_paused_finished_or_cancelled() {
  let root = Context::new();
  let timer = TimerService;

  assert!(!timer.interrupt_by_name("missing"));
  assert_eq!(timer.interrupt_group("missing-group"), 0);

  let handle = timer.schedule_in(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_name("idle-job").with_group("idle-grp"), || async {}).unwrap();
  assert!(!handle.is_running());
  assert!(!handle.interrupt());
  assert!(!timer.interrupt_by_name("idle-job"));
  assert_eq!(timer.interrupt_group("idle-grp"), 0);

  assert!(handle.pause());
  assert!(!handle.interrupt());
  assert!(!timer.interrupt_by_name("idle-job"));
  assert_eq!(timer.interrupt_group("idle-grp"), 0);

  handle.cancel();
  assert!(!handle.interrupt());
  assert!(!timer.interrupt_by_name("idle-job"));
  assert_eq!(timer.interrupt_group("idle-grp"), 0);

  let oneshot = timer.after_in(&root, ms(10), async {});
  assert!(!oneshot.interrupt());
  tokio::time::advance(ms(15)).await;
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert!(!oneshot.is_active());
  assert!(!oneshot.interrupt());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interrupt_skip_repeating_honors_grace_period_and_preserves_schedule() {
  let root = Context::new();
  let timer = TimerService;

  let completed = Arc::new(AtomicUsize::new(0));
  let failed = Arc::new(AtomicUsize::new(0));
  let removed = Arc::new(AtomicUsize::new(0));
  let c_ev = Arc::clone(&completed);
  let _s1 = root
    .on_default::<TimerCompletedEvent, _>(move |_| {
      c_ev.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let f_ev = Arc::clone(&failed);
  let _s2 = root
    .on_default::<TimerFailedEvent, _>(move |_| {
      f_ev.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let r_ev = Arc::clone(&removed);
  let _s3 = root
    .on_default::<TimerRemovedEvent, _>(move |_| {
      r_ev.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<u64>();
  let (cancelled_tx, mut cancelled_rx) = mpsc::unbounded_channel::<u64>();
  let (cleaned_tx, mut cleaned_rx) = mpsc::unbounded_channel::<u64>();
  let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel::<u64>();

  let handle = timer
    .schedule_in_with_context(
      &root,
      TimerSchedule::Every(ms(100)),
      JobOptions::new().with_overlap(OverlapPolicy::Skip).with_cancel_grace_period(ms(50)).with_failure_policy(FailurePolicy::StopOnError),
      move |jctx: JobContext| {
        let stx = started_tx.clone();
        let ctx = cancelled_tx.clone();
        let cltx = cleaned_tx.clone();
        let dtx = dropped_tx.clone();
        async move {
          let run = jctx.run_number();
          let _drop = DropSignal::unbounded(dtx, run);
          let _ = stx.send(run);
          match run {
            // Run 1: cooperative cleanup within grace period (20ms < 50ms).
            1 => {
              jctx.cancelled().await;
              let _ = ctx.send(run);
              tokio::time::sleep(ms(20)).await;
              let _ = cltx.send(run);
            }
            // Run 2: ignores cancellation -> forced drop after 50ms grace period.
            2 => {
              jctx.cancelled().await;
              let _ = ctx.send(run);
              std::future::pending::<()>().await;
            }
            // Run 3+: completes normally.
            _ => {}
          }
        }
      },
    )
    .unwrap();

  // Run 1 starts at t=100ms.
  tokio::time::advance(ms(100)).await;
  assert_eq!(recv_msg(&mut started_rx, "run 1 start").await, 1);
  assert!(handle.is_running());

  // Interrupt run 1: receives cancelled(), cleans up after 20ms grace sleep.
  assert!(handle.interrupt());
  assert_eq!(recv_msg(&mut cancelled_rx, "run 1 cancelled").await, 1);
  tokio::task::yield_now().await;
  assert_eq!(cleaned_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "cleanup should still be in grace period");
  tokio::time::advance(ms(20)).await;
  assert_eq!(recv_msg(&mut cleaned_rx, "run 1 cleaned").await, 1);
  assert_eq!(recv_msg(&mut dropped_rx, "run 1 dropped").await, 1);

  // Schedule must remain intact with zero errors and no removal event.
  assert!(handle.is_active());
  assert!(!handle.is_cancelled());
  assert_eq!(handle.error_count(), 0);
  assert_eq!(handle.consecutive_failures(), 0);
  assert_eq!(completed.load(Ordering::SeqCst), 0);
  assert_eq!(failed.load(Ordering::SeqCst), 0);
  assert_eq!(removed.load(Ordering::SeqCst), 0);

  // Run 2 starts on next tick (t=200ms).
  tokio::time::advance(ms(80)).await;
  assert_eq!(recv_msg(&mut started_rx, "run 2 start").await, 2);
  assert!(handle.interrupt());
  assert_eq!(recv_msg(&mut cancelled_rx, "run 2 cancelled").await, 2);
  tokio::time::advance(ms(40)).await;
  assert_eq!(dropped_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "run 2 must not be dropped before grace period expires");
  tokio::time::advance(ms(15)).await;
  assert_eq!(recv_msg(&mut dropped_rx, "run 2 force-dropped after grace").await, 2);

  assert!(handle.is_active());
  assert!(!handle.is_cancelled());
  assert_eq!(handle.error_count(), 0);
  assert_eq!(handle.consecutive_failures(), 0);
  assert_eq!(removed.load(Ordering::SeqCst), 0);

  // Run 3 fires on next tick and completes normally.
  tokio::time::advance(ms(100)).await;
  assert_eq!(recv_msg(&mut started_rx, "run 3 start").await, 3);
  assert_eq!(recv_msg(&mut dropped_rx, "run 3 drop").await, 3);
  assert_eq!(completed.load(Ordering::SeqCst), 1);
  assert_eq!(failed.load(Ordering::SeqCst), 0);
  assert_eq!(removed.load(Ordering::SeqCst), 0);

  handle.cancel();
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interrupt_buffer_one_preserves_pending_tick_manual_trigger_and_max_runs() {
  let root = Context::new();
  let timer = TimerService;

  let (removed_tx, mut removed_rx) = mpsc::unbounded_channel::<TimerRemovalReason>();
  let _sr = root
    .on_default::<TimerRemovedEvent, _>(move |ev| {
      let _ = removed_tx.send(ev.reason);
      Ok(())
    })
    .unwrap();

  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<(u64, bool)>();
  let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel::<u64>();

  let handle = timer
    .schedule_in_with_context(&root, TimerSchedule::Every(ms(20)), JobOptions::new().with_overlap(OverlapPolicy::BufferOne).with_max_runs(3), move |jctx: JobContext| {
      let stx = started_tx.clone();
      let dtx = dropped_tx.clone();
      async move {
        let run = jctx.run_number();
        let _drop = DropSignal::unbounded(dtx, run);
        let _ = stx.send((run, jctx.is_manual_trigger()));
        if run <= 2 {
          jctx.cancelled().await;
        }
      }
    })
    .unwrap();

  // Run 1 fires at 20ms, then stays running past 40ms so an overdue tick is buffered.
  tokio::time::advance(ms(20)).await;
  assert_eq!(recv_msg(&mut started_rx, "run 1").await, (1, false));
  tokio::time::advance(ms(25)).await;
  assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));

  // Interrupt run 1 -> buffered overdue tick fires run 2 immediately.
  assert!(handle.interrupt());
  assert_eq!(recv_msg(&mut dropped_rx, "run 1 drop").await, 1);
  assert_eq!(recv_msg(&mut started_rx, "run 2 buffered").await, (2, false));

  // Queue a manual trigger while run 2 is running, then interrupt run 2 -> run 3 fires immediately.
  assert!(handle.trigger());
  assert!(handle.interrupt());
  assert_eq!(recv_msg(&mut dropped_rx, "run 2 drop").await, 2);
  assert_eq!(recv_msg(&mut started_rx, "run 3 manual").await, (3, true));
  assert_eq!(recv_msg(&mut dropped_rx, "run 3 drop").await, 3);

  // max_runs = 3 reached -> job removed with MaxRuns, no 4th run.
  assert_eq!(recv_msg(&mut removed_rx, "max_runs removal").await, TimerRemovalReason::MaxRuns);
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  tokio::time::advance(ms(100)).await;
  assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
  assert_eq!(handle.runs(), 3);
  assert!(!handle.interrupt());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interrupt_cancel_other_fresh_and_chained() {
  let root = Context::new();
  let timer = TimerService;

  let removed = Arc::new(AtomicUsize::new(0));
  let r_ev = Arc::clone(&removed);
  let _sr = root
    .on_default::<TimerRemovedEvent, _>(move |_| {
      r_ev.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<u64>();
  let (cancelled_tx, mut cancelled_rx) = mpsc::unbounded_channel::<u64>();
  let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel::<u64>();

  let handle = timer
    .schedule_in_with_context(&root, TimerSchedule::Every(ms(30)), JobOptions::new().with_overlap(OverlapPolicy::CancelOther).with_cancel_grace_period(ms(15)), move |jctx: JobContext| {
      let stx = started_tx.clone();
      let ctx = cancelled_tx.clone();
      let dtx = dropped_tx.clone();
      async move {
        let run = jctx.run_number();
        let _drop = DropSignal::unbounded(dtx, run);
        let _ = stx.send(run);
        if run <= 3 {
          jctx.cancelled().await;
          let _ = ctx.send(run);
          tokio::time::sleep(ms(5)).await;
        }
      }
    })
    .unwrap();

  // Run 1 (CancelOtherFresh) starts at 30ms.
  tokio::time::advance(ms(30)).await;
  assert_eq!(recv_msg(&mut started_rx, "run 1 start").await, 1);
  assert!(handle.interrupt());
  assert_eq!(recv_msg(&mut cancelled_rx, "run 1 cancelled").await, 1);
  tokio::time::advance(ms(5)).await;
  assert_eq!(recv_msg(&mut dropped_rx, "run 1 dropped").await, 1);
  assert!(handle.is_active());
  assert!(!handle.is_cancelled());
  assert!(!handle.is_running());
  assert_eq!(removed.load(Ordering::SeqCst), 0);

  // Run 2 starts at 60ms, hangs past 90ms so run 3 chains onto run 2 (CancelOtherChained).
  tokio::time::advance(ms(25)).await;
  assert_eq!(recv_msg(&mut started_rx, "run 2 start").await, 2);
  tokio::time::advance(ms(30)).await;
  assert_eq!(recv_msg(&mut cancelled_rx, "run 2 superseded").await, 2);
  tokio::time::advance(ms(5)).await;
  assert_eq!(recv_msg(&mut dropped_rx, "run 2 dropped").await, 2);
  assert_eq!(recv_msg(&mut started_rx, "run 3 chained start").await, 3);

  // Interrupt chained run 3: must abort cooperatively and keep schedule alive for run 4.
  assert!(handle.interrupt());
  assert_eq!(recv_msg(&mut cancelled_rx, "run 3 cancelled").await, 3);
  tokio::time::advance(ms(5)).await;
  assert_eq!(recv_msg(&mut dropped_rx, "run 3 dropped").await, 3);
  assert!(handle.is_active());
  assert!(!handle.is_cancelled());
  assert!(!handle.is_running());
  assert_eq!(removed.load(Ordering::SeqCst), 0);

  // Run 4 fires at 120ms and completes normally.
  tokio::time::advance(ms(25)).await;
  assert_eq!(recv_msg(&mut started_rx, "run 4 start").await, 4);
  assert_eq!(recv_msg(&mut dropped_rx, "run 4 dropped").await, 4);

  handle.cancel();
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interrupt_allow_all_aborts_all_concurrent_runs_and_preserves_schedule_and_max_runs() {
  let root = Context::new();
  let timer = TimerService;

  let (removed_tx, mut removed_rx) = mpsc::unbounded_channel::<TimerRemovalReason>();
  let _sr = root
    .on_default::<TimerRemovedEvent, _>(move |ev| {
      let _ = removed_tx.send(ev.reason);
      Ok(())
    })
    .unwrap();

  let active = Arc::new(AtomicUsize::new(0));
  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<u64>();
  let (cancelled_tx, mut cancelled_rx) = mpsc::unbounded_channel::<u64>();
  let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel::<u64>();

  let active_cb = Arc::clone(&active);
  let handle = timer
    .schedule_in_with_context(
      &root,
      TimerSchedule::Every(ms(10)),
      JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_cancel_grace_period(ms(20)).with_max_runs(5),
      move |jctx: JobContext| {
        let active = Arc::clone(&active_cb);
        let stx = started_tx.clone();
        let ctx = cancelled_tx.clone();
        let dtx = dropped_tx.clone();
        async move {
          let run = jctx.run_number();
          active.fetch_add(1, Ordering::SeqCst);
          let _drop = DropSignal::unbounded(dtx, run);
          let _ = stx.send(run);
          if run <= 3 {
            jctx.cancelled().await;
            let _ = ctx.send(run);
            tokio::time::sleep(ms(5)).await;
          }
          active.fetch_sub(1, Ordering::SeqCst);
        }
      },
    )
    .unwrap();

  // Start 3 concurrent runs at 10ms, 20ms, 30ms.
  for expected in 1..=3 {
    tokio::time::advance(ms(10)).await;
    assert_eq!(recv_msg(&mut started_rx, "allow_all start").await, expected);
  }
  assert_eq!(active.load(Ordering::SeqCst), 3);
  assert!(handle.is_running());

  // Interrupt wakes all 3 concurrent runs simultaneously.
  assert!(handle.interrupt());
  let mut cancelled_runs = Vec::new();
  for _ in 0..3 {
    cancelled_runs.push(recv_msg(&mut cancelled_rx, "allow_all cancelled").await);
  }
  cancelled_runs.sort_unstable();
  assert_eq!(cancelled_runs, vec![1, 2, 3]);

  tokio::time::advance(ms(5)).await;
  for _ in 0..3 {
    recv_msg(&mut dropped_rx, "allow_all dropped").await;
  }
  assert_eq!(active.load(Ordering::SeqCst), 0);
  assert!(!handle.is_running());
  assert!(handle.is_active());
  assert!(!handle.is_cancelled());
  assert_eq!(removed_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));

  // Future ticks (runs 4 and 5) proceed unaffected and stop at max_runs = 5.
  tokio::time::advance(ms(5)).await;
  assert_eq!(recv_msg(&mut started_rx, "run 4 start").await, 4);
  assert_eq!(recv_msg(&mut dropped_rx, "run 4 drop").await, 4);
  tokio::time::advance(ms(10)).await;
  assert_eq!(recv_msg(&mut started_rx, "run 5 start").await, 5);
  assert_eq!(recv_msg(&mut dropped_rx, "run 5 drop").await, 5);

  assert_eq!(recv_msg(&mut removed_rx, "max_runs removal").await, TimerRemovalReason::MaxRuns);
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(handle.runs(), 5);
  assert!(!handle.interrupt());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interrupt_oneshot_after_and_at() {
  let root = Context::new();
  let timer = TimerService;

  let completed = Arc::new(AtomicUsize::new(0));
  let failed = Arc::new(AtomicUsize::new(0));
  let c_ev = Arc::clone(&completed);
  let _s1 = root
    .on_default::<TimerCompletedEvent, _>(move |_| {
      c_ev.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let f_ev = Arc::clone(&failed);
  let _s2 = root
    .on_default::<TimerFailedEvent, _>(move |_| {
      f_ev.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  // 1. One-shot After with cooperative grace period.
  {
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<()>();
    let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel::<u64>();
    let saw_cancel = Arc::new(AtomicBool::new(false));
    let sc = Arc::clone(&saw_cancel);

    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::After(ms(10)), JobOptions::new().with_cancel_grace_period(ms(25)), move |jctx: JobContext| {
        let stx = started_tx.clone();
        let dtx = dropped_tx.clone();
        let sc = Arc::clone(&sc);
        async move {
          let _drop = DropSignal::unbounded(dtx, 1);
          let _ = stx.send(());
          jctx.cancelled().await;
          sc.store(true, Ordering::SeqCst);
          tokio::time::sleep(ms(10)).await;
        }
      })
      .unwrap();

    assert!(!handle.interrupt(), "idle After job must return false");
    tokio::time::advance(ms(10)).await;
    recv_msg(&mut started_rx, "after start").await;
    assert!(handle.is_running());

    assert!(handle.interrupt());
    tokio::time::advance(ms(10)).await;
    assert_eq!(recv_msg(&mut dropped_rx, "after drop").await, 1);
    assert!(saw_cancel.load(Ordering::SeqCst));
    assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
    assert!(!handle.is_active());
    assert!(!handle.interrupt());
  }

  // 2. One-shot At with forced drop after grace period.
  {
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<()>();
    let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel::<u64>();
    let target_ms = (cordis_core::now_epoch_ms() as i64).saturating_add(10);

    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::At(target_ms), JobOptions::new().with_cancel_grace_period(ms(20)), move |jctx: JobContext| {
        let stx = started_tx.clone();
        let dtx = dropped_tx.clone();
        async move {
          let _drop = DropSignal::unbounded(dtx, 2);
          let _ = stx.send(());
          jctx.cancelled().await;
          std::future::pending::<()>().await;
        }
      })
      .unwrap();

    assert!(!handle.interrupt(), "idle At job must return false");
    tokio::time::advance(ms(15)).await;
    recv_msg(&mut started_rx, "at start").await;
    assert!(handle.interrupt());
    tokio::time::advance(ms(25)).await;
    assert_eq!(recv_msg(&mut dropped_rx, "at drop").await, 2);
    assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
    assert!(!handle.is_active());
    assert!(!handle.interrupt());
  }

  assert_eq!(completed.load(Ordering::SeqCst), 0);
  assert_eq!(failed.load(Ordering::SeqCst), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interrupt_by_name_and_interrupt_group() {
  let root = Context::new();
  let timer = TimerService;

  let (tx, mut rx) = mpsc::unbounded_channel::<(&'static str, &'static str, u64)>();
  let other_gate = Arc::new(Notify::new());

  let spawn_named = |name: &'static str, group: &'static str, period_ms: u64, gate: Option<Arc<Notify>>| {
    let tx = tx.clone();
    timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(period_ms)), JobOptions::new().with_name(name).with_group(group), move |jctx: JobContext| {
        let tx = tx.clone();
        let gate = gate.clone();
        async move {
          let run = jctx.run_number();
          let _ = tx.send((name, "start", run));
          if let Some(g) = gate {
            g.notified().await;
          } else {
            jctx.cancelled().await;
          }
          let _ = tx.send((name, "exit", run));
        }
      })
      .unwrap()
  };

  let h1 = spawn_named("w1", "workers", 20, None);
  let h2 = spawn_named("w2", "workers", 20, None);
  let h_idle = spawn_named("w-idle", "workers", 500, None);
  let h_other = spawn_named("o1", "other", 20, Some(Arc::clone(&other_gate)));

  // Advance 20ms: w1, w2, and o1 start; w-idle remains idle.
  tokio::time::advance(ms(20)).await;
  let mut started = Vec::new();
  for _ in 0..3 {
    started.push(recv_msg(&mut rx, "initial starts").await);
  }
  started.sort_unstable();
  assert_eq!(started, vec![("o1", "start", 1), ("w1", "start", 1), ("w2", "start", 1)]);

  // interrupt_by_name on idle job returns false.
  assert!(!timer.interrupt_by_name("w-idle"));

  // interrupt_by_name on running job w1 interrupts only w1.
  assert!(timer.interrupt_by_name("w1"));
  assert_eq!(recv_msg(&mut rx, "w1 exit").await, ("w1", "exit", 1));
  assert!(h1.is_active() && !h1.is_cancelled());
  assert!(h2.is_running());
  assert!(h_other.is_running());

  // Advance 20ms so w1 starts run 2 while w2 is still on run 1 and w-idle is still idle.
  tokio::time::advance(ms(20)).await;
  assert_eq!(recv_msg(&mut rx, "w1 run 2 start").await, ("w1", "start", 2));

  // interrupt_group("workers") must interrupt both running jobs (w1 and w2) and return 2.
  assert_eq!(timer.interrupt_group("workers"), 2);
  let mut exits = Vec::new();
  for _ in 0..2 {
    exits.push(recv_msg(&mut rx, "group exits").await);
  }
  exits.sort_unstable();
  assert_eq!(exits, vec![("w1", "exit", 2), ("w2", "exit", 1)]);

  // Other group job must remain running untouched, and repeating workers remain active.
  assert!(h_other.is_running());
  assert!(h1.is_active() && !h1.is_cancelled());
  assert!(h2.is_active() && !h2.is_cancelled());
  assert!(h_idle.is_active() && !h_idle.is_running());
  assert_eq!(timer.interrupt_group("workers"), 0);

  // Release o1 and clean up.
  other_gate.notify_one();
  assert_eq!(recv_msg(&mut rx, "o1 exit").await, ("o1", "exit", 1));
  h1.cancel();
  h2.cancel();
  h_idle.cancel();
  h_other.cancel();
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cancel_other_drain_prevents_chained_run_after_grace_cleanup() {
  let root = Context::new();
  let timer = TimerService;

  let (removed_tx, mut removed_rx) = mpsc::unbounded_channel::<TimerRemovalReason>();
  let _sr = root
    .on_default::<TimerRemovedEvent, _>(move |ev| {
      let _ = removed_tx.send(ev.reason);
      Ok(())
    })
    .unwrap();

  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<u64>();
  let (grace_tx, mut grace_rx) = mpsc::unbounded_channel::<u64>();
  let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel::<u64>();
  let started_count = Arc::new(AtomicUsize::new(0));
  let started_count_c = Arc::clone(&started_count);
  let cleanup_gate = Arc::new(Notify::new());
  let cleanup_gate_c = Arc::clone(&cleanup_gate);

  let handle = timer
    .schedule_in_with_context(&root, TimerSchedule::Every(ms(30)), JobOptions::new().with_overlap(OverlapPolicy::CancelOther).with_cancel_grace_period(ms(100)), move |jctx: JobContext| {
      let stx = started_tx.clone();
      let gtx = grace_tx.clone();
      let dtx = dropped_tx.clone();
      let sc = Arc::clone(&started_count_c);
      let gate = Arc::clone(&cleanup_gate_c);
      async move {
        let run = jctx.run_number();
        sc.fetch_add(1, Ordering::SeqCst);
        let _drop = DropSignal::unbounded(dtx, run);
        let _ = stx.send(run);
        jctx.cancelled().await;
        let _ = gtx.send(run);
        gate.notified().await;
      }
    })
    .unwrap();

  // Run 1 starts at 30ms.
  tokio::time::advance(ms(30)).await;
  assert_eq!(recv_msg(&mut started_rx, "run 1 start").await, 1);

  // At 60ms, tick 2 preempts run 1 and chains run 2 behind run 1's cooperative grace cleanup.
  tokio::time::advance(ms(30)).await;
  assert_eq!(recv_msg(&mut grace_rx, "run 1 entered grace cleanup").await, 1);

  // Initiate timer drain while run 1 is still in cooperative grace cleanup.
  let mut drain_fut = std::pin::pin!(timer.drain(Some(Duration::from_secs(5))));
  let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
  assert!(std::future::Future::poll(drain_fut.as_mut(), &mut cx).is_pending(), "drain must wait for run 1 grace cleanup");

  // Allow run 1 to exit grace cleanup; chained run 2 must NOT start and drain must complete cleanly.
  cleanup_gate.notify_one();
  assert_eq!(recv_msg(&mut dropped_rx, "run 1 dropped").await, 1);
  assert_eq!(drain_fut.await, DrainOutcome::Idle);

  assert_eq!(started_count.load(Ordering::SeqCst), 1, "chained run 2 must not start after drain");
  assert!(started_rx.try_recv().is_err(), "no chained run start event expected after drain");
  assert!(!handle.is_running());
  assert!(!handle.is_active());
  assert!(!handle.is_cancelled());
  assert_eq!(timer.active_count(), 0);
  assert_eq!(recv_msg(&mut removed_rx, "drained removal event").await, TimerRemovalReason::Drained);

  root.fiber().dispose().await.unwrap();
}

#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use cordis_core::Context;
use cordis_timer::{CronSchedule, ExclusionCalendar, JobOptions, MisfirePolicy, ScheduleError, TimerKind, TimerSchedule, TimerService};
use std::sync::{
  Arc,
  atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::mpsc;

async fn adv_ms(ms: u64) {
  tokio::time::advance(Duration::from_millis(ms)).await;
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
}

async fn yield_until(mut cond: impl FnMut() -> bool, label: &str) {
  for _ in 0..256 {
    if cond() {
      return;
    }
    tokio::task::yield_now().await;
  }
  panic!("timed out waiting for condition: {label}");
}

fn clock_now_ms(ctx: &Context, timer: &TimerService) -> i64 {
  let probe = timer.after_in(ctx, Duration::ZERO, async {});
  let now = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
  probe.cancel();
  now
}

#[tokio::test(start_paused = true)]
async fn at_in_and_at_in_with_context_fire_at_target_timestamp() {
  let (root, timer) = (Context::new(), TimerService);
  let now_ms = clock_now_ms(&root, &timer);
  let target_ms = now_ms + 5_000;

  let (tx, mut rx) = mpsc::unbounded_channel::<&'static str>();
  let tx1 = tx.clone();
  let h1 = timer.at_in(&root, target_ms, async move {
    let _ = tx1.send("at_in");
  });
  assert_eq!(h1.kind(), Some(TimerKind::At));
  assert_eq!(h1.next_run(), Some(target_ms));
  assert_eq!(h1.next_runs(5), vec![target_ms]);

  let (ctx_tx, mut ctx_rx) = mpsc::unbounded_channel::<(u64, i64, bool)>();
  let target2_ms = now_ms + 8_000;
  let h2 = timer.at_in_with_context(&root, target2_ms, move |jctx| async move {
    let _ = ctx_tx.send((jctx.run_number(), jctx.scheduled_fire_time_ms(), jctx.is_manual_trigger()));
  });
  assert_eq!(h2.kind(), Some(TimerKind::At));
  assert_eq!(h2.next_run(), Some(target2_ms));

  adv_ms(4_999).await;
  assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  assert_eq!(h1.runs(), 0);

  adv_ms(1).await;
  assert_eq!(rx.try_recv(), Ok("at_in"));
  yield_until(|| !h1.is_active(), "h1 completed").await;
  assert_eq!(h1.runs(), 1);
  assert_eq!(h1.next_run(), None);
  assert!(h1.next_runs(3).is_empty());

  adv_ms(2_999).await;
  assert_eq!(ctx_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(ctx_rx.try_recv(), Ok((1, target2_ms, false)));
  yield_until(|| !h2.is_active(), "h2 completed").await;
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn past_due_at_honors_misfire_skip_vs_immediate_fire() {
  let (root, timer) = (Context::new(), TimerService);
  let now_ms = clock_now_ms(&root, &timer);
  let past_ms = now_ms - 5_000;

  // MisfirePolicy::Skip skips past-due absolute one-shots and evicts cleanly.
  let skip_runs = Arc::new(AtomicUsize::new(0));
  let skip_runs_c = Arc::clone(&skip_runs);
  let h_skip = timer
    .schedule_in(&root, TimerSchedule::At(past_ms), JobOptions::new().with_name("past-skip").with_misfire(MisfirePolicy::Skip), move || {
      let c = Arc::clone(&skip_runs_c);
      async move {
        c.fetch_add(1, Ordering::Relaxed);
      }
    })
    .unwrap();
  assert!(!h_skip.is_active());
  assert_eq!(h_skip.runs(), 0);
  assert!(!timer.has_job("past-skip"));
  assert_eq!(skip_runs.load(Ordering::Relaxed), 0);

  // Default / FireOnceNow / Delay / Burst fire immediately when past due.
  for (label, policy) in [("default", None), ("delay", Some(MisfirePolicy::Delay)), ("burst", Some(MisfirePolicy::Burst)), ("fire-once", Some(MisfirePolicy::FireOnceNow))] {
    let (tx, mut rx) = mpsc::unbounded_channel::<()>();
    let mut opts = JobOptions::new();
    if let Some(p) = policy {
      opts = opts.with_misfire(p);
    }
    let h = timer
      .schedule_in(&root, TimerSchedule::At(past_ms), opts, move || {
        let tx = tx.clone();
        async move {
          let _ = tx.send(());
        }
      })
      .unwrap();
    assert_eq!(h.kind(), Some(TimerKind::At));
    adv_ms(1).await;
    assert_eq!(rx.try_recv(), Ok(()), "past-due At under {label} must fire immediately");
    yield_until(|| !h.is_active(), "past-due immediate At completion").await;
    assert_eq!(h.runs(), 1);
  }

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn at_jobs_fire_at_exact_target_after_virtual_time_advance() {
  let (root, timer) = (Context::new(), TimerService);

  let now_ms = clock_now_ms(&root, &timer);
  let (tx, mut rx) = mpsc::unbounded_channel::<()>();
  let h = timer.at_in(&root, now_ms + 30_000, async move {
    let _ = tx.send(());
  });
  adv_ms(29_999).await;
  assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  assert_eq!(h.runs(), 0);
  assert!(h.is_active());

  adv_ms(1).await;
  assert_eq!(rx.try_recv(), Ok(()));
  yield_until(|| !h.is_active(), "At completed").await;
  assert_eq!(h.runs(), 1);
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn wall_clock_forward_and_backward_jumps_realign_at_and_cron_jobs() {
  use cordis_timer::CronSchedule;

  let (root, timer) = (Context::new(), TimerService);

  // 1. TimerKind::At forward jump: target is 120s ahead, wall clock jumps forward 120s -> fires on drift check.
  let now_ms = clock_now_ms(&root, &timer);
  let (tx_fwd, mut rx_fwd) = mpsc::unbounded_channel::<()>();
  let h_fwd = timer.at_in(&root, now_ms + 120_000, async move {
    let _ = tx_fwd.send(());
  });
  timer.shift_wall_clock_ms(120_000);
  adv_ms(60_000).await;
  assert_eq!(rx_fwd.try_recv(), Ok(()));
  yield_until(|| !h_fwd.is_active(), "forward-shifted At completed").await;
  assert_eq!(h_fwd.runs(), 1);

  // 2. TimerKind::At backward jump: target is 30s ahead, wall clock jumps backward 20s -> must NOT fire at +30s, fires at +50s.
  let base_ms = clock_now_ms(&root, &timer);
  let (tx_bwd, mut rx_bwd) = mpsc::unbounded_channel::<()>();
  let h_bwd = timer.at_in(&root, base_ms + 30_000, async move {
    let _ = tx_bwd.send(());
  });
  timer.shift_wall_clock_ms(-20_000);
  adv_ms(30_000).await;
  assert_eq!(rx_bwd.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  assert_eq!(h_bwd.runs(), 0);
  assert!(h_bwd.is_active());

  adv_ms(19_950).await;
  assert_eq!(rx_bwd.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(100).await;
  assert_eq!(rx_bwd.try_recv(), Ok(()));
  yield_until(|| !h_bwd.is_active(), "backward-shifted At completed").await;
  assert_eq!(h_bwd.runs(), 1);

  // 3. Cron forward & backward wall-clock jump realignment.
  let cron_sched = CronSchedule::parse("0 */5 * * * *").unwrap();
  let (tx_cron, mut rx_cron) = mpsc::unbounded_channel::<()>();
  let h_cron = timer.cron_in(&root, cron_sched, move || {
    let tx = tx_cron.clone();
    async move {
      let _ = tx.send(());
    }
  });
  let first_next = h_cron.next_run().expect("cron must have next_run");
  let cur_ms = clock_now_ms(&root, &timer);
  let until_first = (first_next - cur_ms).max(1) as u64;
  // Backward jump by 20s delays the first cron firing past the original deadline.
  timer.shift_wall_clock_ms(-20_000);
  adv_ms(until_first).await;
  assert_eq!(rx_cron.try_recv(), Err(mpsc::error::TryRecvError::Empty), "backward NTP jump must delay cron tick");
  adv_ms(20_100).await;
  assert_eq!(rx_cron.try_recv(), Ok(()), "cron tick must fire after backward-shifted wall clock reaches boundary");
  yield_until(|| h_cron.runs() == 1, "first cron run completed").await;

  // Next cron tick is 300s away; forward jump by 300s fires it on the 60s drift-check cap (240s early).
  timer.shift_wall_clock_ms(300_000);
  adv_ms(60_000).await;
  assert_eq!(rx_cron.try_recv(), Ok(()), "forward NTP jump must fire cron tick on 60s drift check");
  yield_until(|| h_cron.runs() >= 2, "forward-shifted cron run completed").await;
  h_cron.cancel();

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn pause_and_resume_replan_at_against_target_timestamp() {
  let (root, timer) = (Context::new(), TimerService);
  let now_ms = clock_now_ms(&root, &timer);

  // 1. Resume while target is still in the future: fires at original absolute timestamp, not shifted by pause duration.
  let target1 = now_ms + 10_000;
  let (tx1, mut rx1) = mpsc::unbounded_channel::<()>();
  let h1 = timer.at_in(&root, target1, async move {
    let _ = tx1.send(());
  });
  assert!(h1.pause());
  assert!(h1.is_paused());
  assert_eq!(h1.next_run(), None);
  adv_ms(6_000).await;
  assert_eq!(rx1.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  assert!(h1.resume());
  assert_eq!(h1.next_run(), Some(target1));
  adv_ms(3_999).await;
  assert_eq!(rx1.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(rx1.try_recv(), Ok(()));
  yield_until(|| !h1.is_active(), "resumed future At completed").await;

  // 2. Resume after target passed while paused: default fires immediately, Skip evicts without firing.
  let now2_ms = clock_now_ms(&root, &timer);
  let (tx_imm, mut rx_imm) = mpsc::unbounded_channel::<()>();
  let h_imm = timer.at_in(&root, now2_ms + 2_000, async move {
    let _ = tx_imm.send(());
  });
  let skip_runs = Arc::new(AtomicUsize::new(0));
  let skip_runs_c = Arc::clone(&skip_runs);
  let h_skip = timer
    .schedule_in(&root, TimerSchedule::At(now2_ms + 2_000), JobOptions::new().with_misfire(MisfirePolicy::Skip), move || {
      let c = Arc::clone(&skip_runs_c);
      async move {
        c.fetch_add(1, Ordering::Relaxed);
      }
    })
    .unwrap();
  assert!(h_imm.pause());
  assert!(h_skip.pause());
  adv_ms(5_000).await;
  assert!(h_imm.resume());
  assert!(h_skip.resume());
  adv_ms(1).await;
  assert_eq!(rx_imm.try_recv(), Ok(()));
  yield_until(|| !h_imm.is_active() && !h_skip.is_active(), "resumed past-due At jobs completed").await;
  assert_eq!(h_imm.runs(), 1);
  assert_eq!(h_skip.runs(), 0);
  assert_eq!(skip_runs.load(Ordering::Relaxed), 0);
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn reschedule_between_after_and_at_and_reject_repeat_mismatch() {
  let (root, timer) = (Context::new(), TimerService);
  let now_ms = clock_now_ms(&root, &timer);

  // Start as After, reschedule to At, verify wall-clock tracking works, then reschedule back to After.
  let (tx, mut rx) = mpsc::unbounded_channel::<()>();
  let h = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name("swap-oneshot"), move || {
      let tx = tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h.kind(), Some(TimerKind::After));

  // Reject rescheduling one-shot to Every or Cron.
  assert_eq!(h.reschedule(TimerSchedule::Every(Duration::from_secs(1))), Err(ScheduleError::UnsupportedReschedule));
  assert_eq!(h.reschedule(TimerSchedule::Cron(CronSchedule::parse("* * * * *").unwrap())), Err(ScheduleError::UnsupportedReschedule));

  // Reschedule After -> At (by name).
  let target_ms = now_ms + 20_000;
  assert_eq!(timer.reschedule_by_name("swap-oneshot", TimerSchedule::At(target_ms)), Ok(true));
  assert_eq!(h.kind(), Some(TimerKind::At));
  assert_eq!(h.next_run(), Some(target_ms));

  // Pause while At, reschedule to After(3s), resume -> fires in 3s.
  assert!(h.pause());
  assert_eq!(h.reschedule(TimerSchedule::After(Duration::from_secs(3))), Ok(()));
  assert_eq!(h.kind(), Some(TimerKind::After));
  assert!(h.resume());
  adv_ms(2_999).await;
  assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(rx.try_recv(), Ok(()));
  yield_until(|| !h.is_active(), "rescheduled oneshot completed").await;

  // Reject rescheduling repeating job to At.
  let h_rep = timer.every_in(&root, Duration::from_secs(60), || async {});
  assert_eq!(h_rep.reschedule(TimerSchedule::At(now_ms + 10_000)), Err(ScheduleError::UnsupportedReschedule));
  h_rep.cancel();
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn at_honors_start_at_end_at_exclusion_calendar_and_jitter() {
  let (root, timer) = (Context::new(), TimerService);
  let now_ms = clock_now_ms(&root, &timer);

  // 1. start_at_ms clamps earlier At timestamp forward.
  let (tx_start, mut rx_start) = mpsc::unbounded_channel::<()>();
  let start_ms = now_ms + 5_000;
  let h_start = timer
    .schedule_in(&root, TimerSchedule::At(now_ms + 1_000), JobOptions::new().with_start_at_ms(start_ms), move || {
      let tx = tx_start.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h_start.next_run(), Some(start_ms));
  adv_ms(4_999).await;
  assert_eq!(rx_start.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(rx_start.try_recv(), Ok(()));
  yield_until(|| !h_start.is_active(), "start_at clamped At completed").await;

  // 2. end_at_ms evicts cleanly when target > end_at_ms.
  let now2_ms = clock_now_ms(&root, &timer);
  let runs_end = Arc::new(AtomicUsize::new(0));
  let runs_end_c = Arc::clone(&runs_end);
  let h_end = timer
    .schedule_in(&root, TimerSchedule::At(now2_ms + 10_000), JobOptions::new().with_name("beyond-end").with_end_at_ms(now2_ms + 5_000), move || {
      let c = Arc::clone(&runs_end_c);
      async move {
        c.fetch_add(1, Ordering::Relaxed);
      }
    })
    .unwrap();
  assert!(!h_end.is_active());
  assert!(!timer.has_job("beyond-end"));
  assert_eq!(runs_end.load(Ordering::Relaxed), 0);

  // 3. exclusion_calendar shifts At out of blocked range to the first allowed ms, and evicts if no allowed slot before end_at_ms.
  let now3_ms = clock_now_ms(&root, &timer);
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(now3_ms + 2_000, now3_ms + 6_000).unwrap());
  let (tx_cal, mut rx_cal) = mpsc::unbounded_channel::<()>();
  let h_cal = timer
    .schedule_in(&root, TimerSchedule::At(now3_ms + 3_000), JobOptions::new().with_exclusion_calendar(Arc::clone(&cal)), move || {
      let tx = tx_cal.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h_cal.next_run(), Some(now3_ms + 6_000));
  adv_ms(5_999).await;
  assert_eq!(rx_cal.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(rx_cal.try_recv(), Ok(()));
  yield_until(|| !h_cal.is_active(), "calendar-shifted At completed").await;

  // No allowed slot before end_at_ms -> evicted immediately.
  let h_cal_evict = timer.schedule_in(&root, TimerSchedule::At(now3_ms + 3_000), JobOptions::new().with_exclusion_calendar(cal).with_end_at_ms(now3_ms + 5_000), || async {}).unwrap();
  assert!(!h_cal_evict.is_active());

  // 4. jitter adds bounded delay without exceeding end_at_ms.
  let now4_ms = clock_now_ms(&root, &timer);
  let target_j = now4_ms + 1_000;
  let (tx_j, mut rx_j) = mpsc::unbounded_channel::<()>();
  let h_j = timer
    .schedule_in(&root, TimerSchedule::At(target_j), JobOptions::new().with_jitter(Duration::from_millis(500)).with_end_at_ms(target_j + 200), move || {
      let tx = tx_j.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h_j.next_run(), Some(target_j));
  adv_ms(999).await;
  assert_eq!(rx_j.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(201).await;
  assert_eq!(rx_j.try_recv(), Ok(()));
  yield_until(|| !h_j.is_active(), "jittered At completed").await;

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

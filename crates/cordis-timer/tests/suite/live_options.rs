use crate::common::{adv_ms, clock_now_ms, ms, yield_n, yield_until};
use cordis_core::Context;
use cordis_timer::{CronSchedule, ExclusionCalendar, FailurePolicy, JobOptions, JobOptionsUpdate, OverlapPolicy, ScheduleError, TimerRemovalReason, TimerRemovedEvent, TimerSchedule, TimerService};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::Notify;

async fn step_ms(step: u64, count: usize) {
  for _ in 0..count {
    adv_ms(step).await;
  }
}

#[tokio::test(start_paused = true)]
async fn live_update_exclusion_calendar_add_replace_and_clear() {
  let ctx = Context::new();
  let timer = TimerService;

  let runs = Arc::new(AtomicUsize::new(0));
  let runs_cb = Arc::clone(&runs);
  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(100)), JobOptions::new().with_name("live-cal").with_group("ops"), move || {
      let runs_cb = Arc::clone(&runs_cb);
      async move {
        runs_cb.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  let job_id = handle.id();

  adv_ms(100).await;
  yield_until(|| runs.load(Ordering::SeqCst) == 1, "initial run").await;

  // Add an exclusion calendar blocking [now, now + 500ms); job must not fire during the window.
  let now = clock_now_ms(&ctx, &timer);
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(now, now + 500).unwrap());
  handle.update_options(JobOptionsUpdate::new().with_exclusion_calendar(Some(cal))).unwrap();
  assert_eq!(handle.id(), job_id);
  assert_eq!(handle.name(), Some("live-cal"));
  assert_eq!(handle.group(), Some("ops"));

  step_ms(100, 2).await;
  assert_eq!(runs.load(Ordering::SeqCst), 1, "job should be skipped while inside exclusion window");

  // Clearing the exclusion calendar unblocks the calendar-anchored job immediately on next period.
  handle.update_options(JobOptionsUpdate::new().with_exclusion_calendar(None)).unwrap();
  adv_ms(100).await;
  yield_until(|| runs.load(Ordering::SeqCst) == 2, "resumed run after calendar clear").await;
  assert_eq!(handle.id(), job_id);
  assert_eq!(handle.runs(), 2);

  handle.cancel();
}

#[tokio::test(start_paused = true)]
async fn live_update_exclusion_calendar_on_cron_job() {
  let ctx = Context::new();
  let timer = TimerService;

  let runs = Arc::new(AtomicUsize::new(0));
  let runs_cb = Arc::clone(&runs);
  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap()), JobOptions::new().with_name("live-cron-cal"), move || {
      let runs_cb = Arc::clone(&runs_cb);
      async move {
        runs_cb.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  adv_ms(1_100).await;
  yield_until(|| runs.load(Ordering::SeqCst) >= 1, "first cron run").await;
  let before = runs.load(Ordering::SeqCst);

  // Exclude the next 3 seconds.
  let now = clock_now_ms(&ctx, &timer);
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(now, now + 3_000).unwrap());
  handle.update_options(JobOptionsUpdate::new().with_exclusion_calendar(Some(cal))).unwrap();

  step_ms(1_000, 2).await;
  assert_eq!(runs.load(Ordering::SeqCst), before, "cron job must not fire inside excluded range");

  // Clear the calendar and verify it resumes within 1s.
  handle.update_options(JobOptionsUpdate::new().with_exclusion_calendar(None)).unwrap();
  adv_ms(1_100).await;
  yield_until(|| runs.load(Ordering::SeqCst) > before, "cron resumed after calendar clear").await;

  handle.cancel();
}

#[tokio::test(start_paused = true)]
async fn live_update_jitter_add_update_and_clear() {
  let ctx = Context::new();
  let timer = TimerService;

  let times = Arc::new(Mutex::new(Vec::<tokio::time::Instant>::new()));
  let times_cb = Arc::clone(&times);
  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(100)), JobOptions::new(), move || {
      let times_cb = Arc::clone(&times_cb);
      async move {
        times_cb.lock().unwrap().push(tokio::time::Instant::now());
      }
    })
    .unwrap();

  let start = tokio::time::Instant::now();
  adv_ms(100).await;
  yield_until(|| times.lock().unwrap().len() == 1, "run 1 without jitter").await;
  assert_eq!(times.lock().unwrap()[0].duration_since(start), ms(100));

  // Enable bounded jitter of 50ms: next run must occur within [100ms, 150ms] of run 1.
  handle.update_options(JobOptionsUpdate::new().with_jitter(Some(ms(50)))).unwrap();
  adv_ms(150).await;
  yield_until(|| times.lock().unwrap().len() >= 2, "run 2 with jitter").await;
  let t1 = times.lock().unwrap()[0];
  let t2 = times.lock().unwrap()[1];
  let delta = t2.duration_since(t1);
  assert!(delta <= ms(150), "jittered delta {delta:?} exceeded period + jitter (150ms)");

  // Clear jitter and verify future cadence is deterministic 100ms again.
  handle.update_options(JobOptionsUpdate::new().with_jitter(None)).unwrap();
  let count_before = times.lock().unwrap().len();
  step_ms(100, 3).await;
  yield_until(|| times.lock().unwrap().len() >= count_before + 2, "runs after clearing jitter").await;
  let snap = times.lock().unwrap().clone();
  let last = snap[snap.len() - 1];
  let prev = snap[snap.len() - 2];
  assert_eq!(last.duration_since(prev), ms(100), "clearing jitter should restore exact 100ms cadence");

  handle.cancel();
}

#[tokio::test(start_paused = true)]
async fn live_update_overlap_policies_and_fixed_delay_validation() {
  let ctx = Context::new();
  let timer = TimerService;

  let active = Arc::new(AtomicUsize::new(0));
  let peak = Arc::new(AtomicUsize::new(0));
  let started = Arc::new(AtomicUsize::new(0));
  let gate = Arc::new(Notify::new());

  let active_cb = Arc::clone(&active);
  let peak_cb = Arc::clone(&peak);
  let started_cb = Arc::clone(&started);
  let gate_cb = Arc::clone(&gate);

  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::Skip), move || {
      let active_cb = Arc::clone(&active_cb);
      let peak_cb = Arc::clone(&peak_cb);
      let started_cb = Arc::clone(&started_cb);
      let gate_cb = Arc::clone(&gate_cb);
      async move {
        let cur = active_cb.fetch_add(1, Ordering::SeqCst) + 1;
        peak_cb.fetch_max(cur, Ordering::SeqCst);
        started_cb.fetch_add(1, Ordering::SeqCst);
        gate_cb.notified().await;
        active_cb.fetch_sub(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  // Start run 1 (blocked on gate).
  adv_ms(50).await;
  yield_until(|| started.load(Ordering::SeqCst) == 1, "run 1 started").await;

  // Under OverlapPolicy::Skip, next tick at +50ms is skipped.
  adv_ms(50).await;
  assert_eq!(started.load(Ordering::SeqCst), 1);
  assert_eq!(peak.load(Ordering::SeqCst), 1);

  // Live-update to AllowAll while run 1 is in-flight, then release run 1 so the
  // next scheduled run dispatches under AllowAll and permits concurrent overlap.
  handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(Some(3))).unwrap();
  gate.notify_one();
  yield_until(|| active.load(Ordering::SeqCst) == 0, "run 1 drained").await;

  adv_ms(50).await;
  yield_until(|| started.load(Ordering::SeqCst) == 2, "run 2 started under AllowAll").await;
  adv_ms(50).await;
  yield_until(|| started.load(Ordering::SeqCst) == 3, "run 3 started concurrently under AllowAll").await;
  assert_eq!(peak.load(Ordering::SeqCst), 2, "AllowAll should permit concurrent overlap");

  // Release both in-flight runs and switch to BufferOne.
  gate.notify_waiters();
  yield_until(|| active.load(Ordering::SeqCst) == 0, "all runs drained").await;
  handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::BufferOne)).unwrap();

  // Trigger run 4 (blocked), then tick while blocked -> buffered, then release -> run 5 runs immediately.
  adv_ms(50).await;
  yield_until(|| started.load(Ordering::SeqCst) == 4, "run 4 started under BufferOne").await;
  adv_ms(50).await;
  assert_eq!(started.load(Ordering::SeqCst), 4, "BufferOne must not overlap");
  gate.notify_one();
  yield_until(|| started.load(Ordering::SeqCst) == 5, "buffered run 5 started after run 4 finished").await;
  gate.notify_waiters();
  yield_until(|| active.load(Ordering::SeqCst) == 0, "run 5 drained").await;

  handle.cancel();

  // FixedDelay must reject AllowAll and CancelOther while preserving its existing overlap policy.
  let fd = timer.schedule_in(&ctx, TimerSchedule::FixedDelay(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::Skip), || async {}).unwrap();
  assert_eq!(fd.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::AllowAll)), Err(ScheduleError::InvalidOverlapPolicy));
  assert_eq!(fd.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::CancelOther)), Err(ScheduleError::InvalidOverlapPolicy));
  assert!(fd.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::BufferOne)).is_ok());
  assert!(fd.is_active());
  fd.cancel();
}

#[tokio::test(start_paused = true)]
async fn live_update_end_bounds_end_at_ms_and_max_runs() {
  let ctx = Context::new();
  let timer = TimerService;

  let removed = Arc::new(Mutex::new(Vec::<(u64, TimerRemovalReason)>::new()));
  let removed_cb = Arc::clone(&removed);
  let _d = ctx
    .on_default::<TimerRemovedEvent, _>(move |p| {
      removed_cb.lock().unwrap().push((p.job_id, p.reason));
      Ok(())
    })
    .unwrap();

  // 1. Raise max_runs live from 2 -> 4 after 1 run.
  let runs_a = Arc::new(AtomicU64::new(0));
  let runs_a_cb = Arc::clone(&runs_a);
  let a = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(100)), JobOptions::new().with_max_runs(2), move || {
      let runs_a_cb = Arc::clone(&runs_a_cb);
      async move {
        runs_a_cb.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  adv_ms(100).await;
  yield_until(|| runs_a.load(Ordering::SeqCst) == 1, "job a run 1").await;
  a.update_options(JobOptionsUpdate::new().with_max_runs(Some(4))).unwrap();
  step_ms(100, 3).await;
  yield_until(|| !a.is_active(), "job a finished at max_runs=4").await;
  assert_eq!(runs_a.load(Ordering::SeqCst), 4);
  assert!(removed.lock().unwrap().contains(&(a.id(), TimerRemovalReason::MaxRuns)));

  // 2. Lower max_runs to <= current runs -> immediate termination without another run.
  let runs_b = Arc::new(AtomicU64::new(0));
  let runs_b_cb = Arc::clone(&runs_b);
  let b = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(100)), JobOptions::new(), move || {
      let runs_b_cb = Arc::clone(&runs_b_cb);
      async move {
        runs_b_cb.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  step_ms(100, 2).await;
  yield_until(|| runs_b.load(Ordering::SeqCst) == 2, "job b 2 runs").await;
  b.update_options(JobOptionsUpdate::new().with_max_runs(Some(2))).unwrap();
  yield_n(4).await;
  assert!(!b.is_active(), "lowering max_runs to current runs should immediately terminate job");
  step_ms(100, 2).await;
  assert_eq!(runs_b.load(Ordering::SeqCst), 2);
  assert!(removed.lock().unwrap().contains(&(b.id(), TimerRemovalReason::MaxRuns)));

  // 3. Extend end_at_ms, then tighten end_at_ms into the past -> immediate termination.
  let runs_c = Arc::new(AtomicU64::new(0));
  let runs_c_cb = Arc::clone(&runs_c);
  let now = clock_now_ms(&ctx, &timer);
  let c = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(100)), JobOptions::new().with_end_at_ms(now + 250), move || {
      let runs_c_cb = Arc::clone(&runs_c_cb);
      async move {
        runs_c_cb.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  c.update_options(JobOptionsUpdate::new().with_end_at_ms(Some(now + 550))).unwrap();
  step_ms(100, 3).await;
  yield_until(|| runs_c.load(Ordering::SeqCst) == 3, "job c ran past original end_at_ms").await;
  assert!(c.is_active());

  let now2 = clock_now_ms(&ctx, &timer);
  c.update_options(JobOptionsUpdate::new().with_end_at_ms(Some(now2 - 1))).unwrap();
  yield_n(4).await;
  assert!(!c.is_active(), "tightening end_at_ms into the past should terminate job immediately");
  assert!(removed.lock().unwrap().contains(&(c.id(), TimerRemovalReason::Completed)));
}

#[tokio::test(start_paused = true)]
async fn live_update_failure_limits_and_policy() {
  let ctx = Context::new();
  let timer = TimerService;

  let removed = Arc::new(Mutex::new(Vec::<(u64, TimerRemovalReason)>::new()));
  let removed_cb = Arc::clone(&removed);
  let _d = ctx
    .on_default::<TimerRemovedEvent, _>(move |p| {
      removed_cb.lock().unwrap().push((p.job_id, p.reason));
      Ok(())
    })
    .unwrap();

  // 1. Lowering max_consecutive_failures to <= current failure streak stops the job immediately.
  let runs_a = Arc::new(AtomicUsize::new(0));
  let runs_a_cb = Arc::clone(&runs_a);
  let a = timer
    .try_schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_failure_policy(FailurePolicy::Continue).with_max_consecutive_failures(5), move || {
      let runs_a_cb = Arc::clone(&runs_a_cb);
      async move {
        runs_a_cb.fetch_add(1, Ordering::SeqCst);
        Err::<(), String>("boom".into())
      }
    })
    .unwrap();
  step_ms(50, 2).await;
  yield_until(|| runs_a.load(Ordering::SeqCst) == 2, "job a 2 failures").await;
  assert!(a.is_active());

  a.update_options(JobOptionsUpdate::new().with_max_consecutive_failures(Some(2))).unwrap();
  yield_n(4).await;
  assert!(!a.is_active(), "lowering max_consecutive_failures to current streak should stop job");
  step_ms(50, 3).await;
  assert_eq!(runs_a.load(Ordering::SeqCst), 2);
  assert!(removed.lock().unwrap().contains(&(a.id(), TimerRemovalReason::FailureStopped)));

  // 2. Switching failure_policy from Continue to StopOnError stops on the next failure.
  let runs_b = Arc::new(AtomicUsize::new(0));
  let runs_b_cb = Arc::clone(&runs_b);
  let b = timer
    .try_schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_failure_policy(FailurePolicy::Continue), move || {
      let runs_b_cb = Arc::clone(&runs_b_cb);
      async move {
        runs_b_cb.fetch_add(1, Ordering::SeqCst);
        Err::<(), String>("fail".into())
      }
    })
    .unwrap();
  adv_ms(50).await;
  yield_until(|| runs_b.load(Ordering::SeqCst) == 1, "job b first failure under Continue").await;
  assert!(b.is_active());

  // Invalid updates must fail and preserve existing options.
  assert_eq!(b.update_options(JobOptionsUpdate::new().with_run_timeout(Some(Duration::ZERO))), Err(ScheduleError::InvalidTimeout));
  assert_eq!(b.update_options(JobOptionsUpdate::new().with_max_concurrent_runs(Some(0))), Err(ScheduleError::InvalidConcurrencyLimit));
  assert_eq!(
    b.update_options(JobOptionsUpdate::new().with_failure_policy(FailurePolicy::Backoff { initial_delay: Duration::ZERO, max_delay: ms(100), multiplier: 2 })),
    Err(ScheduleError::InvalidFailurePolicy)
  );
  assert!(b.is_active());

  b.update_options(JobOptionsUpdate::new().with_failure_policy(FailurePolicy::StopOnError)).unwrap();
  adv_ms(50).await;
  yield_until(|| !b.is_active(), "job b stopped after switching to StopOnError").await;
  assert_eq!(runs_b.load(Ordering::SeqCst), 2);
  assert!(removed.lock().unwrap().contains(&(b.id(), TimerRemovalReason::FailureStopped)));
}

#[tokio::test(start_paused = true)]
async fn live_update_by_name_and_inactive_noop() {
  let ctx = Context::new();
  let timer = TimerService;

  let runs = Arc::new(AtomicUsize::new(0));
  let runs_cb = Arc::clone(&runs);
  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(100)), JobOptions::new().with_name("named-live").with_group("svc"), move || {
      let runs_cb = Arc::clone(&runs_cb);
      async move {
        runs_cb.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  let job_id = handle.id();

  assert_eq!(timer.update_options_by_name("missing-job", JobOptionsUpdate::new().with_max_runs(Some(1))), Ok(false));
  assert_eq!(timer.update_options_by_name("named-live", JobOptionsUpdate::new().with_max_runs(Some(2))), Ok(true));

  step_ms(100, 2).await;
  yield_until(|| !handle.is_active(), "named job completed at max_runs=2").await;
  assert_eq!(handle.id(), job_id);
  assert_eq!(handle.name(), Some("named-live"));
  assert_eq!(handle.group(), Some("svc"));
  assert_eq!(runs.load(Ordering::SeqCst), 2);

  // Updating an already-inactive job returns UnsupportedReschedule on handle (matching reschedule) and Ok(false) by name.
  assert_eq!(handle.update_options(JobOptionsUpdate::new().with_jitter(Some(ms(10)))), Err(ScheduleError::UnsupportedReschedule));
  assert_eq!(timer.update_options_by_name("named-live", JobOptionsUpdate::new().with_jitter(Some(ms(10)))), Ok(false));
}

async fn assert_live_overlap_transition(from: OverlapPolicy, to: OverlapPolicy) {
  let ctx = Context::new();
  let timer = TimerService;
  let started = Arc::new(AtomicUsize::new(0));
  let gate = Arc::new(tokio::sync::Notify::new());
  let started_cb = Arc::clone(&started);
  let gate_cb = Arc::clone(&gate);

  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(from), move || {
      let started_cb = Arc::clone(&started_cb);
      let gate_cb = Arc::clone(&gate_cb);
      async move {
        let n = started_cb.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
          gate_cb.notified().await;
        }
      }
    })
    .unwrap();

  // Trigger run #1 and keep it in-flight while the next tick is pre-armed on the heap.
  adv_ms(50).await;
  yield_until(|| started.load(Ordering::SeqCst) == 1, "initial run started").await;
  assert!(handle.is_running());

  // Switch overlap policy while run #1 is active.
  handle.update_options(JobOptionsUpdate::new().with_overlap(to)).unwrap();

  // Advance across two scheduled ticks while run #1 is still active.
  step_ms(50, 2).await;
  yield_n(8).await;
  assert_eq!(started.load(Ordering::SeqCst), 1, "new policy {to:?} must not overlap in-flight {from:?} run");
  assert!(handle.is_active(), "job must remain active after pre-armed ticks fire under {from:?} -> {to:?}");

  // Release run #1.
  gate.notify_one();
  yield_n(8).await;
  assert!(handle.is_active(), "job must not be evicted or orphaned when in-flight {from:?} run completes under {to:?}");

  let expected_after_release = if to == OverlapPolicy::BufferOne {
    yield_until(|| started.load(Ordering::SeqCst) == 2, "buffered tick fired immediately after release").await;
    2
  } else {
    assert_eq!(started.load(Ordering::SeqCst), 1, "Skip policy must not fire a buffered tick on completion");
    1
  };

  // Subsequent scheduled ticks must continue firing normally.
  adv_ms(50).await;
  yield_until(|| started.load(Ordering::SeqCst) == expected_after_release + 1, "next scheduled tick fired").await;
  adv_ms(50).await;
  yield_until(|| started.load(Ordering::SeqCst) == expected_after_release + 2, "following scheduled tick fired").await;

  handle.cancel();
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn live_update_overlap_cancel_other_to_skip_and_buffer_one_while_running() {
  assert_live_overlap_transition(OverlapPolicy::CancelOther, OverlapPolicy::Skip).await;
  assert_live_overlap_transition(OverlapPolicy::CancelOther, OverlapPolicy::BufferOne).await;
}

#[tokio::test(start_paused = true)]
async fn live_update_overlap_allow_all_to_skip_and_buffer_one_while_running() {
  assert_live_overlap_transition(OverlapPolicy::AllowAll, OverlapPolicy::Skip).await;
  assert_live_overlap_transition(OverlapPolicy::AllowAll, OverlapPolicy::BufferOne).await;
}

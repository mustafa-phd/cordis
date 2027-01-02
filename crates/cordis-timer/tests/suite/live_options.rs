use crate::common::{adv_ms, clock_now_ms, ms, wait_for_alive_tasks, yield_n, yield_until};
use cordis_core::Context;
use cordis_timer::{
  CronSchedule, ExclusionCalendar, FailurePolicy, JobOptions, JobOptionsUpdate, OverlapPolicy, RetryPolicy, ScheduleError, TimerCompletedEvent, TimerFailedEvent, TimerRemovalReason,
  TimerRemovedEvent, TimerSchedule, TimerService, TimerStartedEvent,
};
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
  let gate = Arc::new(Notify::new());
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

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn live_overlap_switch_skip_to_allow_all_and_cancel_other_with_trigger_on_current_thread() {
  let timer = TimerService;

  for target in [OverlapPolicy::AllowAll, OverlapPolicy::CancelOther] {
    let ctx = Context::new();
    let started = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let (st_cb, done_cb, gate_cb) = (Arc::clone(&started), Arc::clone(&completed), Arc::clone(&gate));

    let handle = timer
      .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::Skip), move || {
        let (st, done, gate) = (Arc::clone(&st_cb), Arc::clone(&done_cb), Arc::clone(&gate_cb));
        async move {
          let n = st.fetch_add(1, Ordering::SeqCst) + 1;
          if n == 1 {
            gate.notified().await;
          }
          done.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    adv_ms(50).await;
    yield_until(|| started.load(Ordering::SeqCst) == 1, "initial Skip run started").await;
    assert!(handle.is_running());

    handle.update_options(JobOptionsUpdate::new().with_overlap(target)).unwrap();
    assert!(handle.trigger(), "trigger should succeed after live switch to {target:?}");

    if target == OverlapPolicy::AllowAll {
      yield_until(|| started.load(Ordering::SeqCst) == 2, "AllowAll trigger dispatched concurrently").await;
      gate.notify_one();
      yield_until(|| completed.load(Ordering::SeqCst) == 2, "both AllowAll runs completed").await;
    } else {
      yield_n(8).await;
      assert_eq!(started.load(Ordering::SeqCst), 1, "CancelOther trigger waits for non-CancelOther active run without spinning");
      gate.notify_one();
      yield_until(|| completed.load(Ordering::SeqCst) == 2, "CancelOther trigger dispatched after active run finished").await;
    }

    handle.cancel();
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn deferred_heap_job_does_not_starve_concurrent_shard_job() {
  let ctx = Context::new();
  let timer = TimerService;

  let a_started = Arc::new(AtomicUsize::new(0));
  let a_gate = Arc::new(Notify::new());
  let (a_st_cb, a_gate_cb) = (Arc::clone(&a_started), Arc::clone(&a_gate));

  // BufferAll keeps its next tick armed on the heap while run #1 is in-flight.
  let handle_a = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move || {
      let (st, gate) = (Arc::clone(&a_st_cb), Arc::clone(&a_gate_cb));
      async move {
        let n = st.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
          gate.notified().await;
        }
      }
    })
    .unwrap();

  let b_fired = Arc::new(AtomicUsize::new(0));
  let b_cb = Arc::clone(&b_fired);
  let handle_b = timer.after_in(&ctx, ms(110), async move {
    b_cb.fetch_add(1, Ordering::SeqCst);
  });
  assert_eq!((handle_a.id() >> 24) & 31, (handle_b.id() >> 24) & 31, "both jobs must share the same shard");

  adv_ms(50).await;
  yield_until(|| a_started.load(Ordering::SeqCst) == 1, "job A run #1 started").await;
  handle_a.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::CancelOther)).unwrap();

  // Advance past job A's due tick (100ms) and job B's deadline (110ms): job A is deferred, job B fires on time.
  adv_ms(60).await;
  yield_until(|| b_fired.load(Ordering::SeqCst) == 1, "job B fired while job A was deferred").await;
  assert_eq!(a_started.load(Ordering::SeqCst), 1, "job A remains deferred while run #1 holds FLAG_RUNNING");

  // Releasing run #1 re-enqueues job A's deferred tick and fires it immediately.
  a_gate.notify_one();
  yield_until(|| a_started.load(Ordering::SeqCst) == 2, "deferred job A tick dispatched after release").await;

  handle_a.cancel();
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_shard_job_fires_while_chained_cancel_other_holds_task_fn() {
  let ctx = Context::new();
  let timer = TimerService;

  let run1_started = Arc::new(Notify::new());
  let inv_count = Arc::new(AtomicUsize::new(0));
  let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let release_rx = Arc::new(Mutex::new(release_rx));
  let a_completed = Arc::new(AtomicUsize::new(0));

  let (r1_cb, inv_cb, done_cb, rel_cb) = (Arc::clone(&run1_started), Arc::clone(&inv_count), Arc::clone(&a_completed), Arc::clone(&release_rx));

  let handle_a = timer
    .schedule_in_with_context(&ctx, TimerSchedule::Every(ms(2)), JobOptions::new().with_overlap(OverlapPolicy::CancelOther), move |jctx| {
      let n = inv_cb.fetch_add(1, Ordering::SeqCst) + 1;
      if n == 2 {
        // Chained CancelOther task holds task_fn across this synchronous factory call.
        let _ = entered_tx.send(());
        let _ = rel_cb.lock().unwrap().recv();
      }
      let (r1, done) = (Arc::clone(&r1_cb), Arc::clone(&done_cb));
      async move {
        if n == 1 {
          r1.notify_one();
          jctx.cancelled().await;
        } else {
          done.fetch_add(1, Ordering::SeqCst);
        }
      }
    })
    .unwrap();

  let b_fired = Arc::new(Notify::new());
  let b_cb = Arc::clone(&b_fired);
  // Schedule job B on the same thread before any await so it shares the same shard as job A.
  let handle_b = timer.after_in(&ctx, ms(5), async move {
    b_cb.notify_one();
  });
  assert_eq!((handle_a.id() >> 24) & 31, (handle_b.id() >> 24) & 31, "job A and job B must share the same shard");

  assert!(handle_a.trigger());
  tokio::time::timeout(Duration::from_secs(5), run1_started.notified()).await.expect("run 1 started");

  // Wait until chained CancelOther run #2 holds task_fn inside invoke_repeat_fn.
  tokio::task::spawn_blocking(move || entered_rx.recv().unwrap()).await.unwrap();

  // Switch policy to AllowAll and trigger while task_fn is held: must gate queuing and park due heap ticks without starving job B.
  handle_a.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::AllowAll)).unwrap();
  assert!(handle_a.trigger());

  // Job B on the same shard must fire promptly while job A's task_fn is still held.
  tokio::time::timeout(Duration::from_secs(5), b_fired.notified()).await.expect("job B must not starve while job A holds task_fn");

  // Release task_fn: deferred work and gated trigger must wake and complete.
  let _ = release_tx.send(());
  yield_until(|| a_completed.load(Ordering::SeqCst) >= 2, "chained run and gated trigger completed after task_fn returned").await;

  handle_a.cancel();
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancel_deferred_job_cleans_up_and_allows_idle_driver_exit() {
  let metrics = tokio::runtime::Handle::current().metrics();
  let baseline_tasks = metrics.num_alive_tasks();

  let ctx = Context::new();
  let timer = TimerService;

  let started = Arc::new(AtomicUsize::new(0));
  let gate = Arc::new(Notify::new());
  let (st_cb, gate_cb) = (Arc::clone(&started), Arc::clone(&gate));

  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move || {
      let (st, gate) = (Arc::clone(&st_cb), Arc::clone(&gate_cb));
      async move {
        st.fetch_add(1, Ordering::SeqCst);
        gate.notified().await;
      }
    })
    .unwrap();

  adv_ms(50).await;
  yield_until(|| started.load(Ordering::SeqCst) == 1, "initial run started").await;

  // Switch to CancelOther and advance so the due heap entry is popped into deferred_slots.
  handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::CancelOther)).unwrap();
  adv_ms(50).await;
  yield_n(8).await;

  // Cancel the deferred job and release its in-flight run; shard driver and worker must exit cleanly.
  handle.cancel();
  gate.notify_one();
  wait_for_alive_tasks(&metrics, baseline_tasks, "idle shard driver exit after cancelling deferred job").await;

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn live_upgrade_running_skip_or_buffer_one_to_buffer_all_requeues_heap() {
  let timer = TimerService;
  for from in [OverlapPolicy::Skip, OverlapPolicy::BufferOne] {
    let ctx = Context::new();
    let started = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let (st_cb, done_cb, gate_cb) = (Arc::clone(&started), Arc::clone(&completed), Arc::clone(&gate));

    let handle = timer
      .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(from), move || {
        let (st, done, gate) = (Arc::clone(&st_cb), Arc::clone(&done_cb), Arc::clone(&gate_cb));
        async move {
          let n = st.fetch_add(1, Ordering::SeqCst) + 1;
          if n == 1 {
            gate.notified().await;
          }
          done.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    adv_ms(50).await;
    yield_until(|| started.load(Ordering::SeqCst) == 1, "initial run started").await;
    assert!(handle.is_running());

    handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::BufferAll)).unwrap();
    assert!(handle.next_run().is_some(), "upgrading {from:?} -> BufferAll must reinsert job onto heap");

    step_ms(50, 3).await;
    yield_n(8).await;
    assert_eq!(started.load(Ordering::SeqCst), 1, "BufferAll must not overlap in-flight run");

    gate.notify_one();
    yield_until(|| completed.load(Ordering::SeqCst) == 4, "in-flight run plus 3 buffered ticks completed").await;
    yield_n(8).await;
    assert_eq!(started.load(Ordering::SeqCst), 4, "no duplicate tick should fire on completion");

    adv_ms(50).await;
    yield_until(|| completed.load(Ordering::SeqCst) == 5, "next scheduled tick fired on cadence").await;

    handle.cancel();
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn live_upgrade_running_skip_or_buffer_one_to_allow_all_runs_concurrently() {
  let timer = TimerService;
  for from in [OverlapPolicy::Skip, OverlapPolicy::BufferOne] {
    let ctx = Context::new();
    let started = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let (st_cb, act_cb, pk_cb, done_cb, gate_cb) = (Arc::clone(&started), Arc::clone(&active), Arc::clone(&peak), Arc::clone(&completed), Arc::clone(&gate));

    let handle = timer
      .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(from), move || {
        let (st, act, pk, done, gate) = (Arc::clone(&st_cb), Arc::clone(&act_cb), Arc::clone(&pk_cb), Arc::clone(&done_cb), Arc::clone(&gate_cb));
        async move {
          let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
          pk.fetch_max(cur, Ordering::SeqCst);
          let n = st.fetch_add(1, Ordering::SeqCst) + 1;
          if n <= 3 {
            gate.notified().await;
          }
          act.fetch_sub(1, Ordering::SeqCst);
          done.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    adv_ms(50).await;
    yield_until(|| started.load(Ordering::SeqCst) == 1, "initial run started").await;

    handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(Some(4))).unwrap();
    assert!(handle.next_run().is_some(), "upgrading {from:?} -> AllowAll must reinsert job onto heap");

    adv_ms(50).await;
    yield_until(|| started.load(Ordering::SeqCst) == 2, "concurrent run 2 started").await;
    adv_ms(50).await;
    yield_until(|| started.load(Ordering::SeqCst) == 3, "concurrent run 3 started").await;
    assert_eq!(peak.load(Ordering::SeqCst), 3, "AllowAll should overlap with original {from:?} run");

    gate.notify_waiters();
    yield_until(|| completed.load(Ordering::SeqCst) == 3, "all 3 concurrent runs completed").await;
    yield_n(8).await;
    assert_eq!(started.load(Ordering::SeqCst), 3, "no duplicate tick should fire when original run finishes");

    adv_ms(50).await;
    yield_until(|| completed.load(Ordering::SeqCst) == 4, "subsequent scheduled tick fired").await;

    handle.cancel();
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn live_upgrade_fixed_delay_and_paused_stay_off_heap() {
  let ctx = Context::new();
  let timer = TimerService;

  // 1. FixedDelay remains off-heap when switching Skip -> BufferAll while running.
  let fd_started = Arc::new(AtomicUsize::new(0));
  let fd_gate = Arc::new(Notify::new());
  let (fd_st_cb, fd_gate_cb) = (Arc::clone(&fd_started), Arc::clone(&fd_gate));
  let fd = timer
    .schedule_in(&ctx, TimerSchedule::FixedDelay(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::Skip), move || {
      let (st, gate) = (Arc::clone(&fd_st_cb), Arc::clone(&fd_gate_cb));
      async move {
        if st.fetch_add(1, Ordering::SeqCst) == 0 {
          gate.notified().await;
        }
      }
    })
    .unwrap();

  adv_ms(50).await;
  yield_until(|| fd_started.load(Ordering::SeqCst) == 1, "fixed delay run 1 started").await;
  fd.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::BufferAll)).unwrap();
  assert!(fd.next_run().is_none(), "FixedDelay must stay off-heap while running");

  step_ms(50, 3).await;
  fd_gate.notify_one();
  yield_n(8).await;
  assert_eq!(fd_started.load(Ordering::SeqCst), 1, "FixedDelay must not buffer ticks while running");
  adv_ms(50).await;
  yield_until(|| fd_started.load(Ordering::SeqCst) == 2, "FixedDelay next run fires after completion delay").await;
  fd.cancel();

  // 2. Paused running Every job stays off-heap when switching Skip -> BufferAll.
  let p_started = Arc::new(AtomicUsize::new(0));
  let p_gate = Arc::new(Notify::new());
  let (p_st_cb, p_gate_cb) = (Arc::clone(&p_started), Arc::clone(&p_gate));
  let paused = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::Skip), move || {
      let (st, gate) = (Arc::clone(&p_st_cb), Arc::clone(&p_gate_cb));
      async move {
        if st.fetch_add(1, Ordering::SeqCst) == 0 {
          gate.notified().await;
        }
      }
    })
    .unwrap();

  adv_ms(50).await;
  yield_until(|| p_started.load(Ordering::SeqCst) == 1, "paused job run 1 started").await;
  assert!(paused.pause());
  paused.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::BufferAll)).unwrap();
  assert!(paused.next_run().is_none(), "paused job must stay off-heap on overlap upgrade");

  step_ms(50, 3).await;
  p_gate.notify_one();
  yield_n(8).await;
  assert_eq!(p_started.load(Ordering::SeqCst), 1, "paused job must not buffer or run ticks");
  assert!(paused.is_paused());
  assert!(paused.next_run().is_none());
  paused.cancel();

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn live_downgrade_buffer_all_to_buffer_one_or_skip_near_end_at_ms() {
  let timer = TimerService;
  for (target, expected_runs) in [(OverlapPolicy::BufferOne, 2usize), (OverlapPolicy::Skip, 1usize)] {
    let ctx = Context::new();
    let started = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let (st_cb, done_cb, gate_cb) = (Arc::clone(&started), Arc::clone(&completed), Arc::clone(&gate));

    let now = clock_now_ms(&ctx, &timer);
    let handle = timer
      .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_end_at_ms(now + 120), move || {
        let (st, done, gate) = (Arc::clone(&st_cb), Arc::clone(&done_cb), Arc::clone(&gate_cb));
        async move {
          let n = st.fetch_add(1, Ordering::SeqCst) + 1;
          if n == 1 {
            gate.notified().await;
          }
          done.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    adv_ms(50).await;
    yield_until(|| started.load(Ordering::SeqCst) == 1, "run 1 started").await;
    assert!(handle.is_running());

    handle.update_options(JobOptionsUpdate::new().with_overlap(target)).unwrap();

    // Advance to the +100ms tick while run 1 is still in-flight; next tick (+150ms) exceeds end_at_ms (+120ms).
    adv_ms(50).await;
    yield_n(8).await;
    assert!(handle.is_running(), "run 1 must still be running under {target:?}");
    assert!(handle.is_active(), "running job must remain active until completion under {target:?}");
    assert_eq!(started.load(Ordering::SeqCst), 1);

    gate.notify_one();
    yield_until(|| completed.load(Ordering::SeqCst) == expected_runs, "expected runs completed").await;
    yield_until(|| !handle.is_active(), "job evicted cleanly after completion").await;
    assert_eq!(started.load(Ordering::SeqCst), expected_runs);
    assert!(!handle.is_running());

    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn live_transition_out_of_allow_all_to_cancel_other_requeues_deferred_tick_and_continues() {
  let ctx = Context::new();
  let timer = TimerService;
  let started = Arc::new(AtomicUsize::new(0));
  let completed = Arc::new(AtomicUsize::new(0));
  let gate = Arc::new(Notify::new());
  let (st_cb, done_cb, gate_cb) = (Arc::clone(&started), Arc::clone(&completed), Arc::clone(&gate));

  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll), move || {
      let (st, done, gate) = (Arc::clone(&st_cb), Arc::clone(&done_cb), Arc::clone(&gate_cb));
      async move {
        let n = st.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
          gate.notified().await;
        }
        done.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  adv_ms(50).await;
  yield_until(|| started.load(Ordering::SeqCst) == 1, "allow_all run 1 started").await;
  assert!(handle.is_running());

  // Switch out of AllowAll to CancelOther while run 1 is in-flight.
  handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::CancelOther)).unwrap();

  // Next tick arrives while allow_all_active > 0 and gets deferred.
  adv_ms(50).await;
  yield_n(8).await;
  assert_eq!(started.load(Ordering::SeqCst), 1, "deferred while allow_all run is active");

  // Releasing run 1 must requeue the deferred tick so the job never stalls or leaks its slot.
  gate.notify_one();
  yield_until(|| completed.load(Ordering::SeqCst) >= 2, "deferred tick requeued and executed").await;
  assert!(handle.is_active());

  // Subsequent scheduled ticks must continue firing normally.
  adv_ms(50).await;
  yield_until(|| completed.load(Ordering::SeqCst) >= 3, "subsequent tick executed").await;

  handle.cancel();
  yield_until(|| timer.active_count() == 0, "no leaked timer slots").await;
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn live_transition_buffer_all_to_skip_pause_resume_while_running_does_not_evict() {
  let ctx = Context::new();
  let timer = TimerService;
  let started = Arc::new(AtomicUsize::new(0));
  let completed = Arc::new(AtomicUsize::new(0));
  let gate = Arc::new(Notify::new());
  let (st_cb, done_cb, gate_cb) = (Arc::clone(&started), Arc::clone(&completed), Arc::clone(&gate));

  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move || {
      let (st, done, gate) = (Arc::clone(&st_cb), Arc::clone(&done_cb), Arc::clone(&gate_cb));
      async move {
        let n = st.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
          gate.notified().await;
        }
        done.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  adv_ms(50).await;
  yield_until(|| started.load(Ordering::SeqCst) == 1, "run 1 started under BufferAll").await;

  // Switch to Skip, then pause and resume while run 1 is still executing.
  handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::Skip)).unwrap();
  assert!(handle.pause());
  assert!(handle.resume());

  // Complete run 1: the job must replan instead of being prematurely evicted.
  gate.notify_one();
  yield_until(|| completed.load(Ordering::SeqCst) == 1, "run 1 finished").await;
  yield_n(8).await;
  assert!(handle.is_active(), "job must not be prematurely evicted after pause/resume while running");
  assert!(handle.next_run().is_some(), "job must have a next_run scheduled");

  adv_ms(50).await;
  yield_until(|| completed.load(Ordering::SeqCst) == 2, "run 2 executed after replan").await;

  handle.cancel();
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn live_transition_out_of_allow_all_to_skip_trigger_checks_is_running() {
  let ctx = Context::new();
  let timer = TimerService;
  let started = Arc::new(AtomicUsize::new(0));
  let gate = Arc::new(Notify::new());
  let (st_cb, gate_cb) = (Arc::clone(&started), Arc::clone(&gate));

  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll), move || {
      let (st, gate) = (Arc::clone(&st_cb), Arc::clone(&gate_cb));
      async move {
        let n = st.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
          gate.notified().await;
        }
      }
    })
    .unwrap();

  adv_ms(100).await;
  yield_until(|| started.load(Ordering::SeqCst) == 1, "run 1 started").await;
  handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::Skip)).unwrap();
  assert!(!handle.trigger(), "Skip trigger must reject while AllowAll run is still active");

  gate.notify_one();
  yield_until(|| !handle.is_running(), "run 1 finished").await;
  assert!(handle.trigger(), "Skip trigger succeeds once AllowAll run finishes");
  yield_until(|| started.load(Ordering::SeqCst) == 2, "manual trigger ran").await;

  handle.cancel();
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn failure_policy_pause_on_error_and_pause_after_consecutive_failures() {
  let ctx = Context::new();
  let timer = TimerService;

  // Validation: pause_after_consecutive_failures == 0 is invalid.
  let err = timer.try_schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_pause_after_consecutive_failures(0), || async { Ok::<(), cordis_core::CoreError>(()) }).unwrap_err();
  assert_eq!(err, ScheduleError::InvalidFailurePolicy);

  // 1. FailurePolicy::PauseOnError pauses immediately after the first failure, and resume() recovers.
  let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
  let runs = Arc::new(AtomicUsize::new(0));
  let (ff_cb, runs_cb) = (Arc::clone(&fail_flag), Arc::clone(&runs));
  let h1 = timer
    .try_schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_failure_policy(FailurePolicy::PauseOnError), move || {
      let (ff, runs) = (Arc::clone(&ff_cb), Arc::clone(&runs_cb));
      async move {
        runs.fetch_add(1, Ordering::SeqCst);
        if ff.load(Ordering::SeqCst) { Err(cordis_core::CoreError::custom("boom")) } else { Ok(()) }
      }
    })
    .unwrap();

  adv_ms(50).await;
  yield_until(|| h1.is_paused(), "PauseOnError paused job on first failure").await;
  assert!(h1.is_active());
  assert_eq!(h1.consecutive_failures(), 1);
  assert_eq!(h1.next_run(), None);

  // While paused, advancing time must not trigger additional runs.
  step_ms(50, 3).await;
  assert_eq!(runs.load(Ordering::SeqCst), 1);

  // Fix failure and resume: job runs again and resets consecutive_failures to 0.
  fail_flag.store(false, Ordering::SeqCst);
  assert!(h1.resume());
  adv_ms(50).await;
  yield_until(|| runs.load(Ordering::SeqCst) == 2 && h1.consecutive_failures() == 0, "resumed job succeeded").await;
  assert!(!h1.is_paused());
  h1.cancel();

  // 2. pause_after_consecutive_failures(2): tolerates 1 failure, pauses on 2nd; live update below streak also pauses.
  let runs2 = Arc::new(AtomicUsize::new(0));
  let runs2_cb = Arc::clone(&runs2);
  let h2 = timer
    .try_schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_pause_after_consecutive_failures(2), move || {
      let runs = Arc::clone(&runs2_cb);
      async move {
        runs.fetch_add(1, Ordering::SeqCst);
        Err::<(), _>(cordis_core::CoreError::custom("transient"))
      }
    })
    .unwrap();
  assert_eq!(h2.pause_after_consecutive_failures(), Some(2));

  adv_ms(50).await;
  yield_until(|| runs2.load(Ordering::SeqCst) == 1, "first failure").await;
  assert!(!h2.is_paused(), "should not pause after 1 of 2 failures");

  adv_ms(50).await;
  yield_until(|| h2.is_paused(), "paused on 2nd consecutive failure").await;
  assert_eq!(h2.consecutive_failures(), 2);
  assert!(h2.is_active());

  // Raising threshold & resuming, then lowering threshold live below current streak pauses immediately.
  h2.update_options(JobOptionsUpdate::new().with_pause_after_consecutive_failures(Some(5))).unwrap();
  assert!(h2.resume());
  assert!(!h2.is_paused());
  h2.update_options(JobOptionsUpdate::new().with_pause_after_consecutive_failures(Some(2))).unwrap();
  assert!(h2.is_paused(), "lowering pause threshold <= current streak must pause immediately");
  h2.cancel();

  // 3. AllowAll + FailurePolicy::PauseOnError pauses cleanly.
  let h3 = timer
    .try_schedule_in(&ctx, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_failure_policy(FailurePolicy::PauseOnError), || async {
      Err::<(), _>(cordis_core::CoreError::custom("allow-all boom"))
    })
    .unwrap();
  adv_ms(50).await;
  yield_until(|| h3.is_paused(), "AllowAll PauseOnError paused job").await;
  assert!(h3.is_active());
  h3.cancel();

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn terminal_option_update_defers_eviction_for_running_skip_buffer_one_and_oneshot() {
  async fn verify_case(name: &str, schedule: TimerSchedule, overlap: Option<OverlapPolicy>, trigger_buffered_tick: bool, use_end_at: bool) {
    let ctx = Context::new();
    let timer = TimerService;

    let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let removed_reason = Arc::new(Mutex::new(None::<TimerRemovalReason>));
    let target_id = Arc::new(AtomicU64::new(0));

    let (ev_s, tid_s) = (Arc::clone(&events), Arc::clone(&target_id));
    let _ds = ctx
      .on_default::<TimerStartedEvent, _>(move |p| {
        if p.job_id == tid_s.load(Ordering::Acquire) {
          ev_s.lock().unwrap().push("started");
        }
        Ok(())
      })
      .unwrap();
    let (ev_f, tid_f) = (Arc::clone(&events), Arc::clone(&target_id));
    let _df = ctx
      .on_default::<TimerFailedEvent, _>(move |p| {
        if p.job_id == tid_f.load(Ordering::Acquire) {
          ev_f.lock().unwrap().push("failed");
        }
        Ok(())
      })
      .unwrap();
    let (ev_c, tid_c) = (Arc::clone(&events), Arc::clone(&target_id));
    let _dc = ctx
      .on_default::<TimerCompletedEvent, _>(move |p| {
        if p.job_id == tid_c.load(Ordering::Acquire) {
          ev_c.lock().unwrap().push("completed");
        }
        Ok(())
      })
      .unwrap();
    let (ev_r, rr_cb, tid_r) = (Arc::clone(&events), Arc::clone(&removed_reason), Arc::clone(&target_id));
    let _dr = ctx
      .on_default::<TimerRemovedEvent, _>(move |p| {
        if p.job_id == tid_r.load(Ordering::Acquire) {
          ev_r.lock().unwrap().push("removed");
          *rr_cb.lock().unwrap() = Some(p.reason);
        }
        Ok(())
      })
      .unwrap();

    let gate = Arc::new(Notify::new());
    let attempts = Arc::new(Mutex::new(Vec::<(u64, u32, bool)>::new()));
    let (gate_cb, attempts_cb) = (Arc::clone(&gate), Arc::clone(&attempts));

    let mut opts = JobOptions::new().with_name(name).with_retry_policy(RetryPolicy::fixed(2, ms(25)));
    if let Some(policy) = overlap {
      opts = opts.with_overlap(policy);
    }

    let handle = timer
      .try_schedule_in_with_context(&ctx, schedule, opts, move |jctx| {
        let (gate, attempts) = (Arc::clone(&gate_cb), Arc::clone(&attempts_cb));
        async move {
          attempts.lock().unwrap().push((jctx.run_number(), jctx.attempt(), jctx.is_retry()));
          if jctx.attempt() == 1 {
            gate.notified().await;
            return Err::<(), _>(cordis_core::CoreError::custom("transient failure"));
          }
          Ok(())
        }
      })
      .unwrap();
    target_id.store(handle.id(), Ordering::Release);

    adv_ms(100).await;
    yield_until(|| attempts.lock().unwrap().len() == 1, "initial attempt started").await;
    assert!(handle.is_active());
    assert!(handle.is_running());

    if trigger_buffered_tick {
      // Advance past one period while attempt 1 is still in-flight so BufferOne records a buffered tick.
      adv_ms(100).await;
      yield_n(4).await;
    }

    let (update, expected_reason) = if use_end_at {
      let past = clock_now_ms(&ctx, &timer).saturating_sub(1);
      (JobOptionsUpdate::new().with_end_at_ms(Some(past)), TimerRemovalReason::Completed)
    } else {
      (JobOptionsUpdate::new().with_max_runs(Some(1)), TimerRemovalReason::MaxRuns)
    };
    handle.update_options(update).unwrap();

    // Eviction must be deferred while in-flight: job stays active/running, name remains exclusive, no Removed event yet.
    assert!(handle.is_active(), "{name}: running job must remain active after terminal option update");
    assert!(handle.is_running(), "{name}: running job must remain running after terminal option update");
    assert_eq!(handle.next_run(), None, "{name}: stopped job must not advertise a next run");
    assert_eq!(
      timer.schedule_in(&ctx, TimerSchedule::After(ms(50)), JobOptions::new().with_name(name), || async {}).unwrap_err(),
      ScheduleError::DuplicateName,
      "{name}: unique name must remain reserved while in-flight"
    );
    assert_eq!(*events.lock().unwrap(), vec!["started"], "{name}: Removed must not emit before completion");

    // Release attempt 1 so it fails; pending retry must be preserved rather than silently cancelled.
    gate.notify_one();
    yield_until(|| events.lock().unwrap().as_slice() == ["started", "failed"], "attempt 1 failed").await;
    assert!(handle.is_active(), "{name}: job must remain active during retry backoff");
    assert!(handle.is_running(), "{name}: job must remain running during retry backoff");
    assert_eq!(
      timer.schedule_in(&ctx, TimerSchedule::After(ms(50)), JobOptions::new().with_name(name), || async {}).unwrap_err(),
      ScheduleError::DuplicateName,
      "{name}: unique name must remain reserved during retry backoff"
    );

    // Advance past retry backoff; attempt 2 runs, succeeds, and only then evicts the job.
    adv_ms(25).await;
    yield_until(|| !handle.is_active() && removed_reason.lock().unwrap().is_some(), "retry completed and job evicted").await;

    assert!(!handle.is_running());
    assert_eq!(handle.runs(), 1);
    assert_eq!(*attempts.lock().unwrap(), vec![(1, 1, false), (1, 2, true)], "{name}: retry attempt must execute after initial failure");
    assert_eq!(*events.lock().unwrap(), vec!["started", "failed", "started", "completed", "removed"], "{name}: lifecycle events must end with Removed after Completed");
    assert_eq!(*removed_reason.lock().unwrap(), Some(expected_reason));

    // Unique name is now released and reusable.
    let replacement = timer.schedule_in(&ctx, TimerSchedule::After(ms(50)), JobOptions::new().with_name(name), || async {}).unwrap();
    replacement.cancel();

    // Advancing further time must not trigger additional runs or buffered ticks.
    step_ms(100, 3).await;
    assert_eq!(attempts.lock().unwrap().len(), 2, "{name}: stopped job must not run again");

    ctx.fiber().dispose().await.unwrap();
  }

  // Default OverlapPolicy::Skip (via max_runs and via end_at_ms).
  verify_case("defer-skip-max-runs", TimerSchedule::Every(ms(100)), None, false, false).await;
  verify_case("defer-skip-end-at", TimerSchedule::Every(ms(100)), Some(OverlapPolicy::Skip), false, true).await;

  // OverlapPolicy::BufferOne with a pending buffered tick recorded before update_options.
  verify_case("defer-buffer-one-max-runs", TimerSchedule::Every(ms(100)), Some(OverlapPolicy::BufferOne), true, false).await;
  verify_case("defer-buffer-one-end-at", TimerSchedule::Every(ms(100)), Some(OverlapPolicy::BufferOne), true, true).await;

  // Oneshot TimerSchedule::After (via max_runs and via end_at_ms).
  verify_case("defer-oneshot-max-runs", TimerSchedule::After(ms(100)), None, false, false).await;
  verify_case("defer-oneshot-end-at", TimerSchedule::After(ms(100)), None, false, true).await;
}

use crate::common::{adv_ms, clock_now_ms, ms, recv_msg, yield_until};
use cordis_core::{Context, CoreError};
use cordis_timer::{
  CronSchedule, DrainOutcome, ExclusionCalendar, FailurePolicy, JobContext, JobOptions, MisfirePolicy, OverlapPolicy, ScheduleError, TimerCompletedEvent, TimerFailedEvent, TimerKind,
  TimerRemovalReason, TimerRemovedEvent, TimerSchedule, TimerService, TimerStartedEvent,
};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

#[tokio::test(start_paused = true)]
async fn fixed_delay_enforces_post_completion_cooldown_for_fast_and_slow_runs() {
  let root = Context::new();
  let timer = TimerService;
  let origin = Instant::now();
  let log = Arc::new(Mutex::new(Vec::<(u64, u128, u128)>::new()));
  let run_counter = Arc::new(AtomicU64::new(0));

  let log_c = Arc::clone(&log);
  let rc = Arc::clone(&run_counter);
  let handle = timer
    .schedule_in(&root, TimerSchedule::FixedDelay(ms(100)), JobOptions::new().with_misfire(MisfirePolicy::Burst), move || {
      let log_c = Arc::clone(&log_c);
      let run = rc.fetch_add(1, Ordering::SeqCst) + 1;
      async move {
        let start = origin.elapsed().as_millis();
        let work_ms = match run {
          1 => 0,
          2 => 80,
          3 => 250,
          _ => 10,
        };
        if work_ms > 0 {
          tokio::time::sleep(ms(work_ms)).await;
        }
        let end = origin.elapsed().as_millis();
        log_c.lock().unwrap().push((run, start, end));
      }
    })
    .unwrap();

  assert_eq!(handle.kind(), Some(TimerKind::FixedDelay));

  // Run 1: starts at 100ms, finishes at 100ms (0ms work).
  adv_ms(100).await;
  yield_until(|| log.lock().unwrap().len() == 1, "run 1").await;

  // Run 2: starts at 200ms, takes 80ms -> finishes at 280ms.
  adv_ms(99).await;
  assert_eq!(log.lock().unwrap().len(), 1);
  adv_ms(1).await;
  yield_until(|| handle.is_running(), "run 2 started").await;
  adv_ms(80).await;
  yield_until(|| log.lock().unwrap().len() == 2, "run 2 finished").await;

  // Run 3: must wait full 100ms after run 2 ended (280 + 100 = 380ms), NOT 300ms.
  adv_ms(99).await;
  assert_eq!(log.lock().unwrap().len(), 2);
  assert!(!handle.is_running());
  adv_ms(1).await;
  yield_until(|| handle.is_running(), "run 3 started").await;
  // Slow run: 250ms (> 100ms delay) -> finishes at 630ms.
  adv_ms(250).await;
  yield_until(|| log.lock().unwrap().len() == 3, "run 3 finished").await;

  // Run 4: must wait full 100ms after slow run 3 ended (630 + 100 = 730ms), ignoring MisfirePolicy::Burst.
  adv_ms(99).await;
  assert_eq!(log.lock().unwrap().len(), 3);
  assert!(!handle.is_running());
  adv_ms(1).await;
  adv_ms(10).await;
  yield_until(|| log.lock().unwrap().len() == 4, "run 4 finished").await;

  let entries = log.lock().unwrap().clone();
  assert_eq!(entries.len(), 4);
  assert_eq!(entries[0], (1, 100, 100));
  assert_eq!(entries[1], (2, 200, 280));
  assert_eq!(entries[2], (3, 380, 630));
  assert_eq!(entries[3], (4, 730, 740));
  for pair in entries.windows(2) {
    assert!(pair[1].1 >= pair[0].2 + 100, "cooldown violated: prev_end={}, next_start={}", pair[0].2, pair[1].1);
  }

  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fixed_delay_helpers_clamping_context_and_next_runs() {
  let root = Context::new();
  let timer = TimerService;

  // Zero duration is clamped to MIN_INTERVAL (1ms).
  let fast_hits = Arc::new(AtomicUsize::new(0));
  let fh = Arc::clone(&fast_hits);
  let fast = timer.fixed_delay_in(&root, Duration::ZERO, move || {
    let fh = Arc::clone(&fh);
    async move {
      fh.fetch_add(1, Ordering::SeqCst);
    }
  });
  assert_eq!(fast.kind(), Some(TimerKind::FixedDelay));
  assert!(fast.is_active());
  adv_ms(1).await;
  yield_until(|| fast_hits.load(Ordering::SeqCst) >= 1, "clamped fixed_delay").await;
  fast.cancel();

  // Context helper: JobContext::next_fire_time_ms() is None while running;
  // TimerHandle::next_runs(5) returns only 1 known timestamp when idle and 0 while running.
  let gate = Arc::new(Notify::new());
  let (started_tx, mut started_rx) = mpsc::unbounded_channel::<(u64, Option<i64>)>();
  let gate_c = Arc::clone(&gate);
  let handle = timer.fixed_delay_in_with_context(&root, ms(100), move |jctx: JobContext| {
    let gate_c = Arc::clone(&gate_c);
    let stx = started_tx.clone();
    async move {
      let _ = stx.send((jctx.run_number(), jctx.next_fire_time_ms()));
      gate_c.notified().await;
    }
  });

  assert_eq!(handle.kind(), Some(TimerKind::FixedDelay));
  let initial_next = handle.next_run().expect("idle fixed_delay should have next_run");
  assert_eq!(handle.next_runs(0), Vec::<i64>::new());
  assert_eq!(handle.next_runs(1), vec![initial_next]);
  assert_eq!(handle.next_runs(5), vec![initial_next]);

  // Trigger run 1 via time advance.
  adv_ms(100).await;
  let (run1, next_in_ctx) = recv_msg(&mut started_rx, "run 1 started").await;
  assert_eq!(run1, 1);
  assert_eq!(next_in_ctx, None, "JobContext::next_fire_time_ms must be None for FixedDelay");
  assert!(handle.is_running());
  assert_eq!(handle.next_run(), None);
  assert_eq!(handle.next_runs(5), Vec::<i64>::new());

  // Complete run 1 after 40ms.
  adv_ms(40).await;
  gate.notify_one();
  yield_until(|| !handle.is_running(), "run 1 completed").await;

  let after_run1_next = handle.next_run().expect("idle after run 1 should have next_run");
  assert!(after_run1_next >= initial_next + 140);
  assert_eq!(handle.next_runs(5), vec![after_run1_next]);

  handle.cancel();
  assert_eq!(handle.next_runs(5), Vec::<i64>::new());
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fixed_delay_rejects_concurrent_overlap_policies_on_schedule_and_reschedule() {
  let root = Context::new();
  let timer = TimerService;

  for bad_policy in [OverlapPolicy::AllowAll, OverlapPolicy::CancelOther] {
    let err = timer.schedule_in(&root, TimerSchedule::FixedDelay(ms(100)), JobOptions::new().with_name("bad-fd").with_overlap(bad_policy), || async {}).unwrap_err();
    assert_eq!(err, ScheduleError::InvalidOverlapPolicy);
    assert!(!timer.has_job("bad-fd"), "rejected schedule must not register job name");

    // Existing Every job with AllowAll / CancelOther cannot be rescheduled to FixedDelay without mutating state.
    let existing = timer.schedule_in(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_name("keep-every").with_overlap(bad_policy), || async {}).unwrap();
    let prev_next = existing.next_run();
    assert_eq!(existing.reschedule(TimerSchedule::FixedDelay(ms(50))), Err(ScheduleError::InvalidOverlapPolicy));
    assert_eq!(timer.reschedule_by_name("keep-every", TimerSchedule::FixedDelay(ms(50))), Err(ScheduleError::InvalidOverlapPolicy));
    assert_eq!(existing.kind(), Some(TimerKind::Every));
    assert!(existing.is_active());
    assert_eq!(existing.next_run(), prev_next);
    existing.cancel();
  }

  // Default (Skip), explicit Skip, and BufferOne are accepted.
  let h_skip = timer.schedule_in(&root, TimerSchedule::FixedDelay(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::Skip), || async {}).unwrap();
  let h_buf = timer.schedule_in(&root, TimerSchedule::FixedDelay(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::BufferOne), || async {}).unwrap();
  assert_eq!(h_skip.kind(), Some(TimerKind::FixedDelay));
  assert_eq!(h_buf.kind(), Some(TimerKind::FixedDelay));
  h_skip.cancel();
  h_buf.cancel();

  // Rescheduling a one-shot job to FixedDelay returns UnsupportedReschedule.
  let oneshot = timer.after_in(&root, ms(100), async {});
  assert_eq!(oneshot.reschedule(TimerSchedule::FixedDelay(ms(50))), Err(ScheduleError::UnsupportedReschedule));
  assert_eq!(oneshot.kind(), Some(TimerKind::After));
  oneshot.cancel();

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fixed_delay_lifecycle_events_report_fixed_delay_kind() {
  let root = Context::new();
  let timer = TimerService;

  let started = Arc::new(Mutex::new(Vec::<(TimerKind, u64, bool)>::new()));
  let completed = Arc::new(Mutex::new(Vec::<(TimerKind, u64)>::new()));
  let failed = Arc::new(Mutex::new(Vec::<(TimerKind, u64)>::new()));
  let removed = Arc::new(Mutex::new(Vec::<(TimerKind, u64, TimerRemovalReason)>::new()));

  let s_log = Arc::clone(&started);
  let _sub1 = root
    .on_default::<TimerStartedEvent, _>(move |p| {
      s_log.lock().unwrap().push((p.kind, p.run_number, p.is_manual_trigger));
      Ok(())
    })
    .unwrap();
  let c_log = Arc::clone(&completed);
  let _sub2 = root
    .on_default::<TimerCompletedEvent, _>(move |p| {
      c_log.lock().unwrap().push((p.kind, p.run_number));
      Ok(())
    })
    .unwrap();
  let f_log = Arc::clone(&failed);
  let _sub3 = root
    .on_default::<TimerFailedEvent, _>(move |p| {
      f_log.lock().unwrap().push((p.kind, p.run_number));
      Ok(())
    })
    .unwrap();
  let r_log = Arc::clone(&removed);
  let _sub4 = root
    .on_default::<TimerRemovedEvent, _>(move |p| {
      r_log.lock().unwrap().push((p.kind, p.runs, p.reason));
      Ok(())
    })
    .unwrap();

  let run = Arc::new(AtomicU64::new(0));
  let run_c = Arc::clone(&run);
  let handle = timer
    .try_schedule_in(&root, TimerSchedule::FixedDelay(ms(50)), JobOptions::new().with_max_runs(2), move || {
      let n = run_c.fetch_add(1, Ordering::SeqCst) + 1;
      async move { if n == 1 { Ok(()) } else { Err(CoreError::custom("boom")) } }
    })
    .unwrap();

  adv_ms(50).await;
  yield_until(|| completed.lock().unwrap().len() == 1, "run 1 completed").await;
  adv_ms(50).await;
  yield_until(|| removed.lock().unwrap().len() == 1, "job removed at max_runs").await;

  assert!(!handle.is_active());
  assert_eq!(*started.lock().unwrap(), vec![(TimerKind::FixedDelay, 1, false), (TimerKind::FixedDelay, 2, false)]);
  assert_eq!(*completed.lock().unwrap(), vec![(TimerKind::FixedDelay, 1)]);
  assert_eq!(*failed.lock().unwrap(), vec![(TimerKind::FixedDelay, 2)]);
  assert_eq!(*removed.lock().unwrap(), vec![(TimerKind::FixedDelay, 2, TimerRemovalReason::MaxRuns)]);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fixed_delay_failure_policy_backoff_and_recovery() {
  let root = Context::new();
  let timer = TimerService;
  let origin = Instant::now();
  let times = Arc::new(Mutex::new(Vec::<u128>::new()));
  let attempt = Arc::new(AtomicU64::new(0));

  let t_c = Arc::clone(&times);
  let a_c = Arc::clone(&attempt);
  let handle = timer
    .try_schedule_in(&root, TimerSchedule::FixedDelay(ms(100)), JobOptions::new().with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(40), max_delay: ms(200), multiplier: 2 }), move || {
      let t_c = Arc::clone(&t_c);
      let n = a_c.fetch_add(1, Ordering::SeqCst) + 1;
      async move {
        t_c.lock().unwrap().push(origin.elapsed().as_millis());
        if n <= 2 { Err(CoreError::custom("transient")) } else { Ok(()) }
      }
    })
    .unwrap();

  // Run 1 at 100ms -> fails -> backoff 40ms -> Run 2 at 140ms.
  adv_ms(100).await;
  yield_until(|| times.lock().unwrap().len() == 1, "run 1").await;

  adv_ms(39).await;
  assert_eq!(times.lock().unwrap().len(), 1);
  adv_ms(1).await;
  yield_until(|| times.lock().unwrap().len() == 2, "run 2").await;

  // Run 2 at 140ms -> fails -> backoff 80ms -> Run 3 at 220ms.
  adv_ms(79).await;
  assert_eq!(times.lock().unwrap().len(), 2);
  adv_ms(1).await;
  yield_until(|| times.lock().unwrap().len() == 3, "run 3").await;

  // Run 3 at 220ms -> succeeds -> returns to FixedDelay 100ms -> Run 4 at 320ms.
  adv_ms(99).await;
  assert_eq!(times.lock().unwrap().len(), 3);
  adv_ms(1).await;
  yield_until(|| times.lock().unwrap().len() == 4, "run 4").await;

  assert_eq!(*times.lock().unwrap(), vec![100, 140, 220, 320]);
  assert_eq!(handle.consecutive_failures(), 0);
  assert_eq!(handle.error_count(), 2);

  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fixed_delay_exclusion_calendar_skips_blackout_via_next_allowed_ms() {
  let root = Context::new();
  let timer = TimerService;
  let now_ms = clock_now_ms(&root, &timer);
  // Blackout window from now + 80ms to now + 350ms (exclusive end).
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(now_ms + 80, now_ms + 350).unwrap());

  let runs = Arc::new(Mutex::new(Vec::<i64>::new()));
  let runs_c = Arc::clone(&runs);
  let handle = timer
    .schedule_in_with_context(&root, TimerSchedule::FixedDelay(ms(100)), JobOptions::new().with_exclusion_calendar(cal), move |jctx: JobContext| {
      let runs_c = Arc::clone(&runs_c);
      async move {
        runs_c.lock().unwrap().push(jctx.fire_time_ms());
      }
    })
    .unwrap();

  // Initial candidate is now + 100ms, which falls in [now + 80, now + 350), so next_allowed_ms pushes it to now + 350ms.
  assert_eq!(handle.next_run(), Some(now_ms + 350));

  adv_ms(349).await;
  assert!(runs.lock().unwrap().is_empty());
  adv_ms(1).await;
  yield_until(|| runs.lock().unwrap().len() == 1, "run 1 after blackout").await;

  // Next run is 100ms after run 1 (now + 450ms).
  adv_ms(100).await;
  yield_until(|| runs.lock().unwrap().len() == 2, "run 2").await;

  let fired = runs.lock().unwrap().clone();
  assert!(fired[0] >= now_ms + 350);
  assert!(fired[1] >= fired[0] + 100);

  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fixed_delay_jitter_start_end_window_and_max_runs() {
  let root = Context::new();
  let timer = TimerService;
  let now_ms = clock_now_ms(&root, &timer);

  // Jitter: every gap between completion and next start is within [delay, delay + jitter].
  let origin = Instant::now();
  let starts = Arc::new(Mutex::new(Vec::<u128>::new()));
  let s_c = Arc::clone(&starts);
  let j_handle = timer
    .schedule_in(&root, TimerSchedule::FixedDelay(ms(100)), JobOptions::new().with_jitter(ms(50)).with_max_runs(3), move || {
      let s_c = Arc::clone(&s_c);
      async move {
        s_c.lock().unwrap().push(origin.elapsed().as_millis());
      }
    })
    .unwrap();

  for target in 1..=3 {
    for _ in 0..160 {
      if starts.lock().unwrap().len() == target {
        break;
      }
      adv_ms(1).await;
    }
    assert_eq!(starts.lock().unwrap().len(), target, "jittered run {target} did not fire within 160ms");
  }
  yield_until(|| !j_handle.is_active(), "jittered job completed").await;
  let s = starts.lock().unwrap().clone();
  assert!(s[0] >= 100 && s[0] <= 150, "run 1 start out of jitter bounds: {}", s[0]);
  for w in s.windows(2) {
    let gap = w[1] - w[0];
    assert!((100..=150).contains(&gap), "gap out of jitter bounds: {gap}");
  }

  // start_at_ms / end_at_ms window: starts at now + 200ms, 100ms delay, ends at now + 350ms -> runs at +200 and +300, stops before +400.
  let now_ms2 = clock_now_ms(&root, &timer);
  let win_runs = Arc::new(AtomicUsize::new(0));
  let wr = Arc::clone(&win_runs);
  let w_handle = timer
    .schedule_in(&root, TimerSchedule::FixedDelay(ms(100)), JobOptions::new().with_start_at_ms(now_ms2 + 200).with_end_at_ms(now_ms2 + 350), move || {
      let wr = Arc::clone(&wr);
      async move {
        wr.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  assert_eq!(w_handle.next_run(), Some(now_ms2 + 200));
  adv_ms(199).await;
  assert_eq!(win_runs.load(Ordering::SeqCst), 0);
  adv_ms(1).await;
  yield_until(|| win_runs.load(Ordering::SeqCst) == 1, "window run 1").await;
  adv_ms(100).await;
  yield_until(|| win_runs.load(Ordering::SeqCst) == 2, "window run 2").await;
  yield_until(|| !w_handle.is_active(), "window job finished after end_at_ms").await;
  adv_ms(200).await;
  assert_eq!(win_runs.load(Ordering::SeqCst), 2);
  let _ = now_ms;

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fixed_delay_pause_resume_idle_and_running() {
  let root = Context::new();
  let timer = TimerService;
  let gate = Arc::new(Notify::new());
  let hits = Arc::new(AtomicUsize::new(0));

  let gate_c = Arc::clone(&gate);
  let hits_c = Arc::clone(&hits);
  let handle = timer.fixed_delay_in(&root, ms(100), move || {
    let gate_c = Arc::clone(&gate_c);
    let hits_c = Arc::clone(&hits_c);
    async move {
      hits_c.fetch_add(1, Ordering::SeqCst);
      gate_c.notified().await;
    }
  });

  // Pause while idle after 40ms -> 60ms remaining.
  adv_ms(40).await;
  assert!(handle.pause());
  assert!(handle.is_paused());
  assert_eq!(handle.next_run(), None);
  assert_eq!(handle.next_runs(3), Vec::<i64>::new());

  // Time passes while paused; must not fire.
  adv_ms(200).await;
  assert_eq!(hits.load(Ordering::SeqCst), 0);

  // Resume -> fires after remaining 60ms.
  assert!(handle.resume());
  adv_ms(59).await;
  assert_eq!(hits.load(Ordering::SeqCst), 0);
  adv_ms(1).await;
  yield_until(|| handle.is_running() && hits.load(Ordering::SeqCst) == 1, "run 1 after resume").await;

  // Pause while running, then complete run 1 -> must not arm until resumed.
  assert!(handle.pause());
  gate.notify_one();
  yield_until(|| !handle.is_running(), "run 1 finished while paused").await;
  adv_ms(300).await;
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // Resume after paused completion -> waits full 100ms delay.
  assert!(handle.resume());
  adv_ms(99).await;
  assert_eq!(hits.load(Ordering::SeqCst), 1);
  adv_ms(1).await;
  yield_until(|| handle.is_running() && hits.load(Ordering::SeqCst) == 2, "run 2 after resume").await;

  gate.notify_one();
  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fixed_delay_reschedule_between_every_fixed_delay_and_cron() {
  let root = Context::new();
  let timer = TimerService;
  let origin = Instant::now();
  let gate = Arc::new(Notify::new());
  let log = Arc::new(Mutex::new(Vec::<(u64, u128)>::new()));
  let run = Arc::new(AtomicU64::new(0));

  let gate_c = Arc::clone(&gate);
  let log_c = Arc::clone(&log);
  let run_c = Arc::clone(&run);
  let handle = timer
    .schedule_in(&root, TimerSchedule::Every(ms(50)), JobOptions::new().with_name("switchable"), move || {
      let gate_c = Arc::clone(&gate_c);
      let log_c = Arc::clone(&log_c);
      let n = run_c.fetch_add(1, Ordering::SeqCst) + 1;
      async move {
        log_c.lock().unwrap().push((n, origin.elapsed().as_millis()));
        if n == 1 {
          gate_c.notified().await;
        }
      }
    })
    .unwrap();
  assert_eq!(handle.kind(), Some(TimerKind::Every));

  // Run 1 starts at 50ms and stays running.
  adv_ms(50).await;
  yield_until(|| handle.is_running(), "run 1 running").await;

  // Reschedule while running from Every(50ms) to FixedDelay(120ms) by name.
  assert_eq!(timer.reschedule_by_name("switchable", TimerSchedule::FixedDelay(ms(120))), Ok(true));
  assert_eq!(handle.kind(), Some(TimerKind::FixedDelay));

  // Finish run 1 at 90ms -> next run must wait 120ms -> 210ms.
  adv_ms(40).await;
  gate.notify_one();
  yield_until(|| !handle.is_running(), "run 1 done").await;

  adv_ms(119).await;
  assert_eq!(log.lock().unwrap().len(), 1);
  adv_ms(1).await;
  yield_until(|| log.lock().unwrap().len() == 2, "run 2 with FixedDelay").await;

  // Reschedule from FixedDelay to Cron and back to FixedDelay while idle.
  let cron = CronSchedule::parse("* * * * * *").unwrap();
  assert_eq!(handle.reschedule(TimerSchedule::Cron(cron)), Ok(()));
  assert_eq!(handle.kind(), Some(TimerKind::Cron));
  assert_eq!(handle.reschedule(TimerSchedule::FixedDelay(ms(80))), Ok(()));
  assert_eq!(handle.kind(), Some(TimerKind::FixedDelay));

  adv_ms(79).await;
  assert_eq!(log.lock().unwrap().len(), 2);
  adv_ms(1).await;
  yield_until(|| log.lock().unwrap().len() == 3, "run 3 after resched back to FixedDelay").await;

  let entries = log.lock().unwrap().clone();
  assert_eq!(entries, vec![(1, 50), (2, 210), (3, 290)]);

  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fixed_delay_trigger_buffer_one_interrupt_and_drain() {
  let root = Context::new();
  let timer = TimerService;
  let origin = Instant::now();
  let gate = Arc::new(Notify::new());
  let events = Arc::new(Mutex::new(Vec::<(u64, bool, u128)>::new()));
  let cancelled_seen = Arc::new(AtomicUsize::new(0));

  let gate_c = Arc::clone(&gate);
  let events_c = Arc::clone(&events);
  let cs_c = Arc::clone(&cancelled_seen);
  let handle = timer
    .schedule_in_with_context(&root, TimerSchedule::FixedDelay(ms(200)), JobOptions::new().with_overlap(OverlapPolicy::BufferOne).with_cancel_grace_period(ms(50)), move |jctx: JobContext| {
      let gate_c = Arc::clone(&gate_c);
      let events_c = Arc::clone(&events_c);
      let cs_c = Arc::clone(&cs_c);
      async move {
        let run = jctx.run_number();
        events_c.lock().unwrap().push((run, jctx.is_manual_trigger(), origin.elapsed().as_millis()));
        if run == 1 || run == 3 || run == 4 {
          tokio::select! {
            _ = gate_c.notified() => {}
            _ = jctx.cancelled() => {
              cs_c.fetch_add(1, Ordering::SeqCst);
            }
          }
        }
      }
    })
    .unwrap();

  // Manual trigger while idle starts run 1 immediately.
  assert!(handle.trigger());
  yield_until(|| handle.is_running() && events.lock().unwrap().len() == 1, "manual run 1").await;

  // BufferOne: one trigger while running is accepted, second is rejected.
  assert!(handle.trigger());
  assert!(!handle.trigger());

  // Complete run 1 at 30ms -> buffered manual trigger runs immediately as run 2 at 30ms.
  adv_ms(30).await;
  gate.notify_one();
  yield_until(|| events.lock().unwrap().len() == 2 && !handle.is_running(), "buffered run 2").await;

  // Scheduled run 3 waits full 200ms cooldown after run 2 ended (30 + 200 = 230ms).
  adv_ms(199).await;
  assert_eq!(events.lock().unwrap().len(), 2);
  adv_ms(1).await;
  yield_until(|| handle.is_running() && events.lock().unwrap().len() == 3, "scheduled run 3").await;

  // Interrupt run 3 -> cooperative cancel fires, schedule preserved, next run waits 200ms cooldown.
  adv_ms(20).await;
  assert!(handle.interrupt());
  yield_until(|| !handle.is_running() && cancelled_seen.load(Ordering::SeqCst) == 1, "run 3 interrupted").await;
  assert!(handle.is_active());

  // Run 4 starts 200ms after run 3 was interrupted (250 + 200 = 450ms).
  adv_ms(199).await;
  assert_eq!(events.lock().unwrap().len(), 3);
  adv_ms(1).await;
  yield_until(|| handle.is_running() && events.lock().unwrap().len() == 4, "run 4 after interrupt").await;

  // Drain cancels in-flight run 4 cooperatively and prevents future cooldowns.
  let drain_fut = timer.drain(Some(Duration::from_secs(1)));
  assert_eq!(drain_fut.await, DrainOutcome::Idle);
  assert_eq!(cancelled_seen.load(Ordering::SeqCst), 2);
  assert!(!handle.is_active());

  // Advance well past cooldown: no further runs occur.
  adv_ms(500).await;
  assert_eq!(events.lock().unwrap().len(), 4);
  assert_eq!(*events.lock().unwrap(), vec![(1, true, 0), (2, true, 30), (3, false, 230), (4, false, 450)]);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn initial_delay_supports_immediate_and_custom_warmup_for_every_and_fixed_delay() {
  let root = Context::new();
  let timer = TimerService;
  let origin = Instant::now();

  // 1. Every with initial_delay = ZERO fires immediately at 0ms, then every 100ms.
  let every_zero_times = Arc::new(Mutex::new(Vec::<u128>::new()));
  let ez = Arc::clone(&every_zero_times);
  let h_ez = timer
    .schedule_in(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_initial_delay(Duration::ZERO), move || {
      let ez = Arc::clone(&ez);
      async move {
        ez.lock().unwrap().push(origin.elapsed().as_millis());
      }
    })
    .unwrap();
  assert_eq!(h_ez.initial_delay(), Some(Duration::ZERO));

  // 2. Every with custom initial_delay = 30ms fires at 30ms, then 130ms, 230ms.
  let every_custom_times = Arc::new(Mutex::new(Vec::<u128>::new()));
  let ec = Arc::clone(&every_custom_times);
  let h_ec = timer
    .schedule_in(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_initial_delay(ms(30)), move || {
      let ec = Arc::clone(&ec);
      async move {
        ec.lock().unwrap().push(origin.elapsed().as_millis());
      }
    })
    .unwrap();
  assert_eq!(h_ec.initial_delay(), Some(ms(30)));

  // 3. FixedDelay with initial_delay = ZERO fires immediately at 0ms, does 20ms work, next at 120ms.
  let fd_zero_times = Arc::new(Mutex::new(Vec::<u128>::new()));
  let fz = Arc::clone(&fd_zero_times);
  let h_fz = timer
    .schedule_in(&root, TimerSchedule::FixedDelay(ms(100)), JobOptions::new().with_initial_delay(Duration::ZERO), move || {
      let fz = Arc::clone(&fz);
      async move {
        fz.lock().unwrap().push(origin.elapsed().as_millis());
        tokio::time::sleep(ms(20)).await;
      }
    })
    .unwrap();
  assert_eq!(h_fz.initial_delay(), Some(Duration::ZERO));

  // 4. FixedDelay with initial_delay = 40ms, paused at 15ms and resumed at 55ms -> remaining 25ms -> fires at 80ms, then 180ms.
  let fd_pause_times = Arc::new(Mutex::new(Vec::<u128>::new()));
  let fp = Arc::clone(&fd_pause_times);
  let h_fp = timer
    .schedule_in(&root, TimerSchedule::FixedDelay(ms(100)), JobOptions::new().with_initial_delay(ms(40)), move || {
      let fp = Arc::clone(&fp);
      async move {
        fp.lock().unwrap().push(origin.elapsed().as_millis());
      }
    })
    .unwrap();
  assert_eq!(h_fp.initial_delay(), Some(ms(40)));

  // Yield at t=0 so ZERO initial_delay jobs run immediately.
  yield_until(|| every_zero_times.lock().unwrap().len() == 1 && fd_zero_times.lock().unwrap().len() == 1, "immediate initial_delay runs").await;
  assert_eq!(*every_zero_times.lock().unwrap(), vec![0]);
  assert_eq!(*fd_zero_times.lock().unwrap(), vec![0]);

  adv_ms(15).await;
  assert!(h_fp.pause());
  adv_ms(5).await; // t = 20ms -> h_fz finishes its 20ms work (next at 120ms)
  yield_until(|| !h_fz.is_running(), "fd zero run 1 finished").await;
  adv_ms(10).await; // t = 30ms -> h_ec fires
  yield_until(|| every_custom_times.lock().unwrap().len() == 1, "every custom run 1").await;
  adv_ms(25).await; // t = 55ms -> resume h_fp (25ms remaining -> 80ms)
  assert!(h_fp.resume());

  adv_ms(25).await; // t = 80ms -> h_fp fires
  yield_until(|| fd_pause_times.lock().unwrap().len() == 1, "fd paused initial_delay run 1").await;

  adv_ms(20).await; // t = 100ms -> h_ez fires
  yield_until(|| every_zero_times.lock().unwrap().len() == 2, "every zero run 2").await;

  adv_ms(20).await; // t = 120ms -> h_fz fires (0 + 20ms work + 100ms delay)
  yield_until(|| fd_zero_times.lock().unwrap().len() == 2, "fd zero run 2").await;

  adv_ms(10).await; // t = 130ms -> h_ec fires
  yield_until(|| every_custom_times.lock().unwrap().len() == 2, "every custom run 2").await;

  adv_ms(50).await; // t = 180ms -> h_fp fires
  yield_until(|| fd_pause_times.lock().unwrap().len() == 2, "fd paused run 2").await;

  assert_eq!(*every_zero_times.lock().unwrap(), vec![0, 100]);
  assert_eq!(*every_custom_times.lock().unwrap(), vec![30, 130]);
  assert_eq!(*fd_zero_times.lock().unwrap(), vec![0, 120]);
  assert_eq!(*fd_pause_times.lock().unwrap(), vec![80, 180]);

  h_ez.cancel();
  h_ec.cancel();
  h_fz.cancel();
  h_fp.cancel();
  root.fiber().dispose().await.unwrap();
}

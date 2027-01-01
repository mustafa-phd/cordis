use crate::common::utc_ms;
use cordis_timer::{CalendarIntervalTrigger, CalendarIntervalUnit, CustomTrigger, ExclusionCalendar, FnTrigger, MAX_CALENDAR_SKIP_ITERATIONS, Trigger, TriggerContext};
use std::sync::{
  Arc,
  atomic::{AtomicU64, Ordering},
};

#[test]
fn custom_trigger_pointer_equality_and_debug() {
  let t1 = CustomTrigger::from_fn(|ctx| Some(ctx.now_ms + 100));
  let t1_clone = t1.clone();
  let t2 = CustomTrigger::from_fn(|ctx| Some(ctx.now_ms + 100));
  assert_eq!(t1, t1_clone);
  assert_ne!(t1, t2);
  assert!(format!("{t1:?}").contains("FnTrigger"));

  let arc_trig: Arc<dyn Trigger> = Arc::new(FnTrigger::new(|ctx: &TriggerContext| Some(ctx.now_ms + 50)));
  let t3 = CustomTrigger::from_arc(Arc::clone(&arc_trig));
  let t4 = CustomTrigger::from(arc_trig);
  assert_eq!(t3, t4);
  assert_eq!(t3.as_trigger().next_fire_ms(&TriggerContext::initial(1_000)), Some(1_050));
}

#[test]
fn calendar_interval_trigger_days_weeks_months_years_clamping_and_leap_years() {
  // Zero step clamps to 1.
  let clamped = CalendarIntervalTrigger::new(utc_ms(2025, 1, 1, 0, 0, 0), 0, CalendarIntervalUnit::Day);
  assert_eq!(clamped.step(), 1);
  assert_eq!(clamped.unit(), CalendarIntervalUnit::Day);
  assert_eq!(clamped.anchor_ms(), utc_ms(2025, 1, 1, 0, 0, 0));

  // Bi-weekly (every 2 weeks).
  let biweekly = CalendarIntervalTrigger::weeks(utc_ms(2025, 1, 1, 8, 30, 0), 2);
  let f0 = biweekly.next_fire_ms(&TriggerContext::initial(utc_ms(2025, 1, 1, 0, 0, 0))).unwrap();
  assert_eq!(f0, utc_ms(2025, 1, 1, 8, 30, 0));
  let f1 = biweekly.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(f0), ..TriggerContext::initial(f0) }).unwrap();
  assert_eq!(f1, utc_ms(2025, 1, 15, 8, 30, 0));
  let f2 = biweekly.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(f1), ..TriggerContext::initial(f1) }).unwrap();
  assert_eq!(f2, utc_ms(2025, 1, 29, 8, 30, 0));

  // Multi-month (quarterly) + month-end clamping: Jan 31 -> Feb 28 -> Mar 31 -> Apr 30 -> May 31.
  let monthly = CalendarIntervalTrigger::months(utc_ms(2025, 1, 31, 9, 0, 0), 1);
  let mut cur = monthly.next_fire_ms(&TriggerContext::initial(utc_ms(2025, 1, 31, 9, 0, 0))).unwrap();
  let mut seq = vec![cur];
  for _ in 0..4 {
    cur = monthly.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(cur), ..TriggerContext::initial(cur) }).unwrap();
    seq.push(cur);
  }
  assert_eq!(seq, vec![utc_ms(2025, 1, 31, 9, 0, 0), utc_ms(2025, 2, 28, 9, 0, 0), utc_ms(2025, 3, 31, 9, 0, 0), utc_ms(2025, 4, 30, 9, 0, 0), utc_ms(2025, 5, 31, 9, 0, 0)]);

  // Multi-month (3 months) anchored on 2025-11-30: Nov 30 -> Feb 28 2026 -> May 30 2026.
  let quarterly = CalendarIntervalTrigger::months(utc_ms(2025, 11, 30, 10, 0, 0), 3);
  let q0 = quarterly.next_fire_ms(&TriggerContext::initial(utc_ms(2025, 11, 30, 10, 0, 0))).unwrap();
  let q1 = quarterly.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(q0), ..TriggerContext::initial(q0) }).unwrap();
  let q2 = quarterly.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(q1), ..TriggerContext::initial(q1) }).unwrap();
  assert_eq!((q0, q1, q2), (utc_ms(2025, 11, 30, 10, 0, 0), utc_ms(2026, 2, 28, 10, 0, 0), utc_ms(2026, 5, 30, 10, 0, 0)));

  // Leap-year annual clamping: 2024-02-29 -> 2025-02-28 -> 2026-02-28 -> 2027-02-28 -> 2028-02-29.
  let yearly = CalendarIntervalTrigger::years(utc_ms(2024, 2, 29, 12, 0, 0), 1);
  let mut ycur = yearly.next_fire_ms(&TriggerContext::initial(utc_ms(2024, 2, 29, 12, 0, 0))).unwrap();
  let mut yseq = vec![ycur];
  for _ in 0..4 {
    ycur = yearly.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(ycur), ..TriggerContext::initial(ycur) }).unwrap();
    yseq.push(ycur);
  }
  assert_eq!(yseq, vec![utc_ms(2024, 2, 29, 12, 0, 0), utc_ms(2025, 2, 28, 12, 0, 0), utc_ms(2026, 2, 28, 12, 0, 0), utc_ms(2027, 2, 28, 12, 0, 0), utc_ms(2028, 2, 29, 12, 0, 0)]);

  // O(1) jump from anchor many years in the past.
  let old_anchor = CalendarIntervalTrigger::months(utc_ms(1990, 1, 31, 6, 0, 0), 1);
  assert_eq!(old_anchor.next_fire_ms(&TriggerContext::initial(utc_ms(2026, 2, 1, 0, 0, 0))), Some(utc_ms(2026, 2, 28, 6, 0, 0)));
}

#[test]
fn calendar_interval_trigger_day_and_week_wide_spans_and_overflow_bounds() {
  // 1. i64::MIN anchor to target 0 (diff > i64::MAX) for Day and Week.
  let day_min = CalendarIntervalTrigger::days(i64::MIN, 1);
  assert_eq!(day_min.next_fire_ms(&TriggerContext::initial(0)), Some(60_424_192));
  assert_eq!(day_min.next_fire_ms(&TriggerContext::initial(i64::MIN)), Some(i64::MIN));
  assert_eq!(day_min.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(0), ..TriggerContext::initial(0) }), Some(60_424_192));

  let week_min = CalendarIntervalTrigger::weeks(i64::MIN, 1);
  assert_eq!(week_min.next_fire_ms(&TriggerContext::initial(0)), Some(319_624_192));
  assert_eq!(week_min.next_fire_ms(&TriggerContext::initial(i64::MIN)), Some(i64::MIN));

  // 2. Negative anchor with diff <= i64::MAX where k * period_ms > i64::MAX, yet anchor + k * period_ms <= i64::MAX.
  let day_neg = CalendarIntervalTrigger::days(-1_000_000_000, 1);
  assert_eq!(day_neg.next_fire_ms(&TriggerContext::initial(i64::MAX - 1_000_000_000)), Some(9_223_372_035_915_200_000));

  let week_neg = CalendarIntervalTrigger::weeks(-1_000_000_000, 1);
  assert_eq!(week_neg.next_fire_ms(&TriggerContext::initial(i64::MAX - 1_000_000_000)), Some(9_223_372_036_174_400_000));

  // 3. diff > i64::MAX with positive target far above 0.
  assert_eq!(day_min.next_fire_ms(&TriggerContext::initial(1_000_000_000)), Some(1_010_824_192));
  assert_eq!(week_min.next_fire_ms(&TriggerContext::initial(1_000_000_000)), Some(1_529_224_192));

  // 4. step == 0 clamps to 1 and handles wide spans identically.
  let day_zero_step = CalendarIntervalTrigger::days(i64::MIN, 0);
  assert_eq!(day_zero_step.step(), 1);
  assert_eq!(day_zero_step.next_fire_ms(&TriggerContext::initial(0)), Some(60_424_192));

  let week_zero_step = CalendarIntervalTrigger::weeks(i64::MIN, 0);
  assert_eq!(week_zero_step.step(), 1);
  assert_eq!(week_zero_step.next_fire_ms(&TriggerContext::initial(0)), Some(319_624_192));

  // 5. True i64::MAX overflow returns None for Day and Week (and last_scheduled_ms == i64::MAX).
  assert_eq!(day_neg.next_fire_ms(&TriggerContext::initial(i64::MAX)), None);
  assert_eq!(week_neg.next_fire_ms(&TriggerContext::initial(i64::MAX)), None);
  assert_eq!(CalendarIntervalTrigger::days(i64::MAX - 10, 1).next_fire_ms(&TriggerContext::initial(i64::MAX)), None);
  assert_eq!(CalendarIntervalTrigger::weeks(i64::MAX - 10, 1).next_fire_ms(&TriggerContext::initial(i64::MAX)), None);
  assert_eq!(day_min.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(i64::MAX), ..TriggerContext::initial(0) }), None);
  assert_eq!(week_min.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(i64::MAX), ..TriggerContext::initial(0) }), None);
}

#[test]
fn exclusion_calendar_next_allowed_trigger_skips_and_bounds() {
  // 2026-01-03 is Saturday, 2026-01-04 is Sunday, 2026-01-05 is Monday.
  let cal = ExclusionCalendar::new().exclude_weekends().exclude_date(2026, 1, 5).unwrap();
  let daily: CustomTrigger = CalendarIntervalTrigger::days(utc_ms(2026, 1, 3, 9, 0, 0), 1).into();
  // Sat, Sun, and holiday Mon are excluded -> skips straight to Tue 2026-01-06 09:00:00.
  let next = cal.next_allowed_trigger_ms(&daily, TriggerContext::initial(utc_ms(2026, 1, 3, 0, 0, 0)), None, None);
  assert_eq!(next, Some(utc_ms(2026, 1, 6, 9, 0, 0)));

  // Respects end_at_ms.
  let capped = cal.next_allowed_trigger_ms(&daily, TriggerContext::initial(utc_ms(2026, 1, 3, 0, 0, 0)), None, Some(utc_ms(2026, 1, 5, 23, 59, 59)));
  assert_eq!(capped, None);

  // Non-monotonic trigger stops cleanly.
  let stuck = CustomTrigger::from_fn(|_| Some(utc_ms(2026, 1, 3, 9, 0, 0)));
  assert_eq!(cal.next_allowed_trigger_ms(&stuck, TriggerContext::initial(utc_ms(2026, 1, 3, 0, 0, 0)), None, None), None);

  // Stateful trigger exceeding MAX_CALENDAR_SKIP_ITERATIONS inside a long blocked range stops cleanly.
  let base = utc_ms(2026, 2, 1, 0, 0, 0);
  let long_block = ExclusionCalendar::new().exclude_range_ms(base, base + (MAX_CALENDAR_SKIP_ITERATIONS as i64 + 100) * 1_000).unwrap();
  let calls = Arc::new(AtomicU64::new(0));
  let calls_clone = Arc::clone(&calls);
  let slow_step = CustomTrigger::from_fn(move |_| {
    let n = calls_clone.fetch_add(1, Ordering::SeqCst);
    Some(base + (n as i64) * 1_000)
  });
  assert_eq!(long_block.next_allowed_trigger_ms(&slow_step, TriggerContext::initial(base), None, None), None);
  assert!(calls.load(Ordering::SeqCst) <= (MAX_CALENDAR_SKIP_ITERATIONS as u64) + 2);
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::*;
  use crate::common::{adv_ms, clock_now_ms, ms, yield_n, yield_until};
  use cordis_core::{Context, CoreError};
  use cordis_timer::{DrainOutcome, FailurePolicy, JobOptions, MisfirePolicy, OverlapPolicy, TimerKind, TimerRemovalReason, TimerRemovedEvent, TimerSchedule, TimerService};
  use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicUsize},
  };
  use std::time::Duration;
  use tokio::sync::Notify;

  #[tokio::test(start_paused = true)]
  async fn custom_trigger_all_schedule_apis_and_kind() {
    let (root, timer) = (Context::new(), TimerService);
    let c1 = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::new(AtomicUsize::new(0));
    let c3 = Arc::new(AtomicUsize::new(0));
    let c4 = Arc::new(AtomicUsize::new(0));

    let make_trig = || CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.map_or(ctx.now_ms + 50, |last| last + 50)));

    let c1c = Arc::clone(&c1);
    let h1 = timer
      .schedule_in(&root, TimerSchedule::Custom(make_trig()), JobOptions::new().with_max_runs(2), move || {
        let c = Arc::clone(&c1c);
        async move {
          c.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    let c2c = Arc::clone(&c2);
    let h2 = timer
      .try_schedule_in(&root, TimerSchedule::Custom(make_trig()), JobOptions::new().with_max_runs(2), move || {
        let c = Arc::clone(&c2c);
        async move {
          c.fetch_add(1, Ordering::SeqCst);
          Ok::<(), CoreError>(())
        }
      })
      .unwrap();

    let c3c = Arc::clone(&c3);
    let h3 = timer
      .schedule_in_with_context(&root, TimerSchedule::Custom(make_trig()), JobOptions::new().with_max_runs(2), move |jctx| {
        let c = Arc::clone(&c3c);
        async move {
          assert!(jctx.run_number() >= 1);
          c.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    let c4c = Arc::clone(&c4);
    let h4 = timer
      .try_schedule_in_with_context(&root, TimerSchedule::Custom(make_trig()), JobOptions::new().with_max_runs(2), move |jctx| {
        let c = Arc::clone(&c4c);
        async move {
          assert!(jctx.run_number() >= 1);
          c.fetch_add(1, Ordering::SeqCst);
          Ok::<(), CoreError>(())
        }
      })
      .unwrap();

    assert_eq!(h1.kind(), Some(TimerKind::Custom));
    assert_eq!(h2.kind(), Some(TimerKind::Custom));
    assert_eq!(h3.kind(), Some(TimerKind::Custom));
    assert_eq!(h4.kind(), Some(TimerKind::Custom));

    adv_ms(50).await;
    adv_ms(50).await;
    yield_until(|| !h1.is_active() && !h2.is_active() && !h3.is_active() && !h4.is_active(), "all four custom APIs to complete").await;

    assert_eq!(c1.load(Ordering::SeqCst), 2);
    assert_eq!(c2.load(Ordering::SeqCst), 2);
    assert_eq!(c3.load(Ordering::SeqCst), 2);
    assert_eq!(c4.load(Ordering::SeqCst), 2);

    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn custom_trigger_context_fields_across_runs_and_failures() {
    let (root, timer) = (Context::new(), TimerService);
    let seen = Arc::new(Mutex::new(Vec::<TriggerContext>::new()));
    let seen_c = Arc::clone(&seen);

    // Adaptive polling: widen delay to 200ms after failure, 60ms after success, stop after 3 runs.
    let trigger = CustomTrigger::from_fn(move |ctx| {
      seen_c.lock().unwrap().push(*ctx);
      if ctx.runs >= 3 {
        return None;
      }
      let base = ctx.last_completion_ms.unwrap_or(ctx.now_ms);
      let step = if ctx.consecutive_failures > 0 { 200 } else { 60 };
      Some(base + step)
    });

    let run_count = Arc::new(AtomicUsize::new(0));
    let rc = Arc::clone(&run_count);
    let handle = timer
      .try_schedule_in(&root, TimerSchedule::Custom(trigger), JobOptions::new().with_failure_policy(FailurePolicy::Continue), move || {
        let rc = Arc::clone(&rc);
        async move {
          let n = rc.fetch_add(1, Ordering::SeqCst) + 1;
          tokio::time::sleep(ms(25)).await;
          if n == 2 { Err(CoreError::custom("boom")) } else { Ok(()) }
        }
      })
      .unwrap();

    // Run 1: fires at +60, sleeps 25ms, completes at +85.
    adv_ms(60).await;
    adv_ms(25).await;
    assert_eq!(run_count.load(Ordering::SeqCst), 1);

    // Run 2: fires at +85 + 60 = +145, sleeps 25ms, fails at +170.
    adv_ms(60).await;
    adv_ms(25).await;
    assert_eq!(run_count.load(Ordering::SeqCst), 2);
    assert_eq!(handle.consecutive_failures(), 1);

    // After failure, adaptive trigger widened delay to 200ms -> should NOT have fired after 150ms.
    adv_ms(150).await;
    assert_eq!(run_count.load(Ordering::SeqCst), 2);

    // Advance remaining 50ms to fire Run 3, then 25ms for Run 3 to complete -> trigger returns None.
    adv_ms(50).await;
    adv_ms(25).await;
    yield_until(|| !handle.is_active(), "adaptive custom job to finish").await;
    assert_eq!(run_count.load(Ordering::SeqCst), 3);

    let history = seen.lock().unwrap().clone();
    assert_eq!(history.len(), 4);

    // Initial computation.
    assert_eq!(history[0].runs, 0);
    assert_eq!(history[0].last_scheduled_ms, None);
    assert_eq!(history[0].last_actual_ms, None);
    assert_eq!(history[0].last_completion_ms, None);
    assert_eq!(history[0].consecutive_failures, 0);

    // After Run 1 (succeeded after 25ms).
    assert_eq!(history[1].runs, 1);
    assert!(history[1].last_scheduled_ms.is_some());
    assert!(history[1].last_actual_ms.is_some());
    assert!(history[1].last_completion_ms.unwrap() >= history[1].last_actual_ms.unwrap() + 25);
    assert_eq!(history[1].consecutive_failures, 0);

    // After Run 2 (failed after 25ms).
    assert_eq!(history[2].runs, 2);
    assert_eq!(history[2].consecutive_failures, 1);
    assert!(history[2].last_completion_ms.unwrap() >= history[2].last_actual_ms.unwrap() + 25);

    // After Run 3 (succeeded -> consecutive_failures reset to 0).
    assert_eq!(history[3].runs, 3);
    assert_eq!(history[3].consecutive_failures, 0);

    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn custom_trigger_none_panic_and_non_monotonic_stop_cleanly() {
    let (root, timer) = (Context::new(), TimerService);
    let removed = Arc::new(Mutex::new(Vec::<(u64, u64, TimerRemovalReason)>::new()));
    let rem_c = Arc::clone(&removed);
    let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      rem_c.lock().unwrap().push((ev.job_id, ev.runs, ev.reason));
      Ok(())
    });

    // 1. Trigger returning None after 2 runs.
    let h_none = timer.schedule_in(&root, TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| (ctx.runs < 2).then_some(ctx.now_ms + 20))), JobOptions::new(), || async {}).unwrap();

    // 2. Trigger panicking on initial schedule.
    let h_panic_init = timer.schedule_in(&root, TimerSchedule::Custom(CustomTrigger::from_fn(|_| panic!("init trigger boom"))), JobOptions::new(), || async {}).unwrap();
    assert!(!h_panic_init.is_active());

    // 3. Trigger panicking on second computation.
    let h_panic_second = timer
      .schedule_in(
        &root,
        TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| {
          if ctx.runs >= 1 {
            panic!("second trigger boom");
          }
          Some(ctx.now_ms + 20)
        })),
        JobOptions::new(),
        || async {},
      )
      .unwrap();

    // 4. Non-monotonic trigger returning last_scheduled_ms (no progress).
    let h_non_mono = timer.schedule_in(&root, TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.unwrap_or(ctx.now_ms + 20)))), JobOptions::new(), || async {}).unwrap();

    // 5. Healthy sibling job must keep firing without shard poisoning.
    let sibling_hits = Arc::new(AtomicUsize::new(0));
    let sh = Arc::clone(&sibling_hits);
    let h_sibling = timer
      .schedule_in(&root, TimerSchedule::Every(ms(25)), JobOptions::new(), move || {
        let sh = Arc::clone(&sh);
        async move {
          sh.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    for _ in 0..5 {
      adv_ms(25).await;
    }
    yield_until(|| !h_none.is_active() && !h_panic_second.is_active() && !h_non_mono.is_active(), "terminating custom jobs").await;

    assert!(sibling_hits.load(Ordering::SeqCst) >= 4);
    h_sibling.cancel();

    let events = removed.lock().unwrap().clone();
    let find_ev = |id: u64| events.iter().find(|&&(eid, _, _)| eid == id).copied();
    assert_eq!(find_ev(h_none.id()), Some((h_none.id(), 2, TimerRemovalReason::Completed)));
    assert_eq!(find_ev(h_panic_init.id()), Some((h_panic_init.id(), 0, TimerRemovalReason::Completed)));
    assert_eq!(find_ev(h_panic_second.id()), Some((h_panic_second.id(), 1, TimerRemovalReason::Completed)));
    assert_eq!(find_ev(h_non_mono.id()), Some((h_non_mono.id(), 1, TimerRemovalReason::Completed)));

    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn custom_trigger_next_runs_and_exclusion_calendar() {
    let (root, timer) = (Context::new(), TimerService);
    let now_ms = clock_now_ms(&root, &timer);
    let anchor = now_ms + 1_000;

    // CalendarIntervalTrigger next_runs with ExclusionCalendar & max_runs.
    let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(anchor + 14 * 86_400_000, anchor + 15 * 86_400_000).unwrap());
    let biweekly = CalendarIntervalTrigger::weeks(anchor, 2);
    let h = timer.schedule_in(&root, TimerSchedule::Custom(biweekly.into()), JobOptions::new().with_exclusion_calendar(cal).with_max_runs(3), || async {}).unwrap();

    let runs = h.next_runs(5);
    // Max runs caps at 3; second occurrence (+14d) is excluded so it skips to +28d, then +42d.
    assert_eq!(runs, vec![anchor, anchor + 28 * 86_400_000, anchor + 42 * 86_400_000]);
    h.cancel();

    // Runtime execution skips excluded maintenance range and fires at next allowed timestamp.
    let fired_at = Arc::new(Mutex::new(Vec::<i64>::new()));
    let fa = Arc::clone(&fired_at);
    let start_now = clock_now_ms(&root, &timer);
    let range_cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(start_now + 100, start_now + 250).unwrap());
    let step_trig = CustomTrigger::from_fn(move |ctx| Some(ctx.last_scheduled_ms.map_or(start_now + 50, |last| last + 100)));
    let h2 = timer
      .schedule_in_with_context(&root, TimerSchedule::Custom(step_trig), JobOptions::new().with_exclusion_calendar(range_cal).with_max_runs(2), move |jctx| {
        let fa = Arc::clone(&fa);
        async move {
          fa.lock().unwrap().push(jctx.scheduled_fire_time_ms());
        }
      })
      .unwrap();

    adv_ms(50).await;
    adv_ms(300).await;
    yield_until(|| !h2.is_active(), "excluded custom job to finish").await;
    let recorded = fired_at.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0], start_now + 50);
    assert!(recorded[1] >= start_now + 250);

    // next_runs on panicking/non-monotonic triggers never panics or loops forever.
    let h_panic = timer
      .schedule_in(
        &root,
        TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| {
          if ctx.last_scheduled_ms.is_some() {
            panic!("next_runs boom");
          }
          Some(ctx.now_ms + 1_000)
        })),
        JobOptions::new(),
        || async {},
      )
      .unwrap();
    assert_eq!(h_panic.next_runs(5).len(), 1);
    h_panic.cancel();

    let h_non_mono = timer.schedule_in(&root, TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.unwrap_or(ctx.now_ms + 1_000)))), JobOptions::new(), || async {}).unwrap();
    assert_eq!(h_non_mono.next_runs(5).len(), 1);
    h_non_mono.cancel();

    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn custom_trigger_misfire_policies() {
    let (root, timer) = (Context::new(), TimerService);

    // Helper: trigger fires every 50ms from start; run 1 sleeps 180ms (missing 3 slots).
    let run_with_policy = |policy: MisfirePolicy| {
      let root = root.clone();
      async move {
        let count = Arc::new(AtomicUsize::new(0));
        let cc = Arc::clone(&count);
        let trig = CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.map_or(ctx.now_ms + 50, |last| last + 50)));
        let h = timer
          .schedule_in(&root, TimerSchedule::Custom(trig), JobOptions::new().with_misfire(policy).with_max_runs(5), move || {
            let cc = Arc::clone(&cc);
            async move {
              let n = cc.fetch_add(1, Ordering::SeqCst) + 1;
              if n == 1 {
                tokio::time::sleep(ms(180)).await;
              }
            }
          })
          .unwrap();
        // Advance 50ms so run 1 starts and registers its 180ms sleep, then 180ms for run 1 to finish.
        adv_ms(50).await;
        adv_ms(180).await;
        yield_n(12).await;
        let after_overrun = count.load(Ordering::SeqCst);
        h.cancel();
        after_overrun
      }
    };

    // Skip: skips missed slots (100, 150, 200) and waits for 250 -> only run 1 has executed at 235ms.
    assert_eq!(run_with_policy(MisfirePolicy::Skip).await, 1);
    // FireOnceNow: fires once immediately upon completion -> 2 runs at 235ms.
    assert_eq!(run_with_policy(MisfirePolicy::FireOnceNow).await, 2);
    // Burst: catches up all 3 missed slots (100, 150, 200) immediately -> 4 runs at 235ms.
    assert_eq!(run_with_policy(MisfirePolicy::Burst).await, 4);

    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn custom_trigger_failure_policies_stop_and_backoff() {
    let (root, timer) = (Context::new(), TimerService);

    // StopOnError stops after first failure.
    let stop_runs = Arc::new(AtomicUsize::new(0));
    let sr = Arc::clone(&stop_runs);
    let h_stop = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.map_or(ctx.now_ms + 30, |l| l + 30)))),
        JobOptions::new().with_failure_policy(FailurePolicy::StopOnError),
        move || {
          let sr = Arc::clone(&sr);
          async move {
            sr.fetch_add(1, Ordering::SeqCst);
            Err::<(), CoreError>(CoreError::custom("fail"))
          }
        },
      )
      .unwrap();
    adv_ms(100).await;
    yield_until(|| !h_stop.is_active(), "StopOnError custom job").await;
    assert_eq!(stop_runs.load(Ordering::SeqCst), 1);

    // Backoff retries after backoff delay, then returns to custom trigger on recovery.
    let backoff_runs = Arc::new(AtomicUsize::new(0));
    let br = Arc::clone(&backoff_runs);
    let saw_post_recovery = Arc::new(AtomicBool::new(false));
    let spr = Arc::clone(&saw_post_recovery);
    let h_backoff = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Custom(CustomTrigger::from_fn(move |ctx| {
          if ctx.runs >= 2 && ctx.consecutive_failures == 0 {
            spr.store(true, Ordering::SeqCst);
          }
          Some(ctx.now_ms + 40)
        })),
        JobOptions::new().with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(120), max_delay: ms(500), multiplier: 2 }).with_max_runs(3),
        move || {
          let br = Arc::clone(&br);
          async move {
            let n = br.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 { Err(CoreError::custom("transient")) } else { Ok(()) }
          }
        },
      )
      .unwrap();

    // Run 1 fails at +40ms -> backs off 120ms (to +160ms).
    adv_ms(40).await;
    adv_ms(60).await;
    assert_eq!(backoff_runs.load(Ordering::SeqCst), 1);

    // At +160ms Run 2 succeeds -> replans via custom trigger (+40ms = +200ms) -> Run 3 completes.
    adv_ms(60).await;
    adv_ms(40).await;
    yield_until(|| !h_backoff.is_active(), "Backoff custom job to complete").await;
    assert_eq!(backoff_runs.load(Ordering::SeqCst), 3);
    assert!(saw_post_recovery.load(Ordering::SeqCst));

    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn custom_trigger_overlap_policies() {
    let (root, timer) = (Context::new(), TimerService);

    // AllowAll runs concurrently.
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let (a, ma) = (Arc::clone(&active), Arc::clone(&max_active));
    let h_allow = timer
      .schedule_in(
        &root,
        TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.map_or(ctx.now_ms + 30, |l| l + 30)))),
        JobOptions::new().with_overlap(OverlapPolicy::AllowAll).with_max_runs(3),
        move || {
          let (a, ma) = (Arc::clone(&a), Arc::clone(&ma));
          async move {
            let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
            ma.fetch_max(cur, Ordering::SeqCst);
            tokio::time::sleep(ms(100)).await;
            a.fetch_sub(1, Ordering::SeqCst);
          }
        },
      )
      .unwrap();
    for _ in 0..8 {
      adv_ms(30).await;
    }
    yield_until(|| !h_allow.is_active(), "AllowAll custom job").await;
    assert!(max_active.load(Ordering::SeqCst) >= 2);

    // CancelOther cancels in-flight run when next custom tick arrives.
    let cancelled_first = Arc::new(AtomicBool::new(false));
    let cf = Arc::clone(&cancelled_first);
    let gate = Arc::new(Notify::new());
    let gc = Arc::clone(&gate);
    let h_cancel = timer
      .schedule_in_with_context(
        &root,
        TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.map_or(ctx.now_ms + 30, |l| l + 30)))),
        JobOptions::new().with_overlap(OverlapPolicy::CancelOther).with_max_runs(2),
        move |jctx| {
          let (cf, gc) = (Arc::clone(&cf), Arc::clone(&gc));
          async move {
            if jctx.run_number() == 1 {
              jctx.cancelled().await;
              cf.store(true, Ordering::SeqCst);
              gc.notify_one();
            }
          }
        },
      )
      .unwrap();
    adv_ms(30).await;
    adv_ms(30).await;
    yield_until(|| !h_cancel.is_active() && cancelled_first.load(Ordering::SeqCst), "CancelOther custom job").await;

    // BufferOne fires buffered run immediately after slow first run finishes.
    let buf_runs = Arc::new(AtomicUsize::new(0));
    let br = Arc::clone(&buf_runs);
    let h_buf = timer
      .schedule_in(
        &root,
        TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.map_or(ctx.now_ms + 30, |l| l + 30)))),
        JobOptions::new().with_overlap(OverlapPolicy::BufferOne).with_max_runs(2),
        move || {
          let br = Arc::clone(&br);
          async move {
            let n = br.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
              tokio::time::sleep(ms(80)).await;
            }
          }
        },
      )
      .unwrap();
    adv_ms(30).await;
    adv_ms(80).await;
    yield_until(|| !h_buf.is_active(), "BufferOne custom job").await;
    assert_eq!(buf_runs.load(Ordering::SeqCst), 2);

    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn custom_trigger_pause_resume_and_reschedule() {
    let (root, timer) = (Context::new(), TimerService);
    let hits = Arc::new(AtomicUsize::new(0));
    let hc = Arc::clone(&hits);

    // Start as Every(100ms) with name & group.
    let handle = timer
      .schedule_in(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_name("live-job").with_group("ops"), move || {
        let hc = Arc::clone(&hc);
        async move {
          hc.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();
    assert_eq!(handle.kind(), Some(TimerKind::Every));

    adv_ms(110).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Live reschedule by name from Every -> Custom (40ms steps).
    let changed = timer.reschedule_by_name("live-job", TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.map_or(ctx.now_ms + 40, |l| l + 40))))).unwrap();
    assert!(changed);
    assert_eq!(handle.kind(), Some(TimerKind::Custom));
    assert_eq!(handle.name(), Some("live-job"));
    assert_eq!(handle.group(), Some("ops"));

    adv_ms(40).await;
    adv_ms(40).await;
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    // Pause stops firing; resume resumes from current clock without bursting missed ticks.
    assert!(handle.pause());
    assert!(handle.is_paused());
    adv_ms(200).await;
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    assert!(handle.resume());
    assert!(!handle.is_paused());
    adv_ms(50).await;
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    // Reschedule via handle from Custom -> Every(200ms).
    handle.reschedule(TimerSchedule::Every(ms(200))).unwrap();
    assert_eq!(handle.kind(), Some(TimerKind::Every));
    adv_ms(100).await;
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    adv_ms(110).await;
    assert_eq!(hits.load(Ordering::SeqCst), 5);

    handle.cancel();
    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn custom_trigger_standby_and_drain() {
    let (root, timer) = (Context::new(), TimerService);
    let hits = Arc::new(AtomicUsize::new(0));
    let hc = Arc::clone(&hits);
    let removed = Arc::new(Mutex::new(Vec::<(u64, TimerRemovalReason)>::new()));
    let rc = Arc::clone(&removed);
    let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      rc.lock().unwrap().push((ev.job_id, ev.reason));
      Ok(())
    });

    let handle = timer
      .schedule_in(&root, TimerSchedule::Custom(CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.map_or(ctx.now_ms + 50, |l| l + 50)))), JobOptions::new(), move || {
        let hc = Arc::clone(&hc);
        async move {
          hc.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    assert!(timer.standby());
    adv_ms(300).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    assert!(timer.resume_all());
    yield_n(12).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    assert!(!handle.is_active());
    assert!(removed.lock().unwrap().contains(&(handle.id(), TimerRemovalReason::Drained)));

    root.fiber().dispose().await.unwrap();
  }
}

#[cfg(feature = "cron-tz")]
mod tz_tests {
  use super::*;
  use cordis_timer::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy};

  fn collect_runs(trigger: &CalendarIntervalTrigger, start_ms: i64, count: usize) -> Vec<i64> {
    let mut out = Vec::with_capacity(count);
    let mut ctx = TriggerContext::initial(start_ms);
    for _ in 0..count {
      let next = trigger.next_fire_ms(&ctx).expect("expected next fire timestamp");
      out.push(next);
      ctx.last_scheduled_ms = Some(next);
      ctx.now_ms = next;
      ctx.runs += 1;
    }
    out
  }

  #[test]
  fn calendar_interval_trigger_tz_builders_getters_and_validation() {
    let anchor = utc_ms(2025, 3, 8, 14, 0, 0);
    let default_trig = CalendarIntervalTrigger::days(anchor, 1);
    assert_eq!(default_trig.timezone(), &CronTimeZone::Utc);
    assert_eq!(default_trig.dst_policy(), DstPolicy::default());
    assert!(default_trig.is_preserve_hour_of_day_across_dst());

    let ny = CronTimeZone::parse("America/New_York").unwrap();
    let policy = DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::Both);
    let configured = CalendarIntervalTrigger::weeks(anchor, 2).in_timezone("America/New_York").unwrap().with_dst_policy(policy).preserve_hour_of_day_across_dst(false);
    assert_eq!(configured.timezone(), &ny);
    assert_eq!(configured.dst_policy(), policy);
    assert!(!configured.is_preserve_hour_of_day_across_dst());

    let via_with = CalendarIntervalTrigger::days(anchor, 1).with_timezone(ny.clone()).unwrap();
    assert_eq!(via_with.timezone(), &ny);

    let err = CalendarIntervalTrigger::days(anchor, 1).in_timezone("Not/A_Real_Zone").unwrap_err();
    assert!(err.to_string().contains("unknown timezone 'Not/A_Real_Zone'"), "unexpected error: {err}");
    let err = CalendarIntervalTrigger::days(anchor, 1).with_timezone(CronTimeZone::FixedOffset(999_999)).unwrap_err();
    assert!(err.to_string().contains("UTC offset 999999s out of range"), "unexpected error: {err}");

    // CustomTrigger::apply_timezone_options binds onto CalendarIntervalTrigger and rejects invalid zones.
    let custom: CustomTrigger = CalendarIntervalTrigger::days(anchor, 1).into();
    let bound = custom.apply_timezone_options(Some(&ny), Some(policy)).unwrap();
    assert_ne!(bound, custom);
    let err = custom.apply_timezone_options(Some(&CronTimeZone::FixedOffset(999_999)), None).unwrap_err();
    assert!(err.to_string().contains("UTC offset 999999s out of range"), "unexpected error: {err}");

    // Non-timezone CustomTrigger ignores valid overrides and keeps pointer identity, while still rejecting invalid zones.
    let plain = CustomTrigger::from_fn(|ctx| Some(ctx.now_ms + 10));
    assert_eq!(plain.apply_timezone_options(Some(&ny), Some(policy)).unwrap(), plain);
    let err = plain.apply_timezone_options(Some(&CronTimeZone::FixedOffset(999_999)), None).unwrap_err();
    assert!(err.to_string().contains("UTC offset 999999s out of range"), "unexpected error: {err}");
  }

  #[test]
  fn calendar_interval_trigger_day_week_month_year_dst_new_york() {
    // America/New_York 2025: spring-forward 2025-03-09 02:00 EST -> 03:00 EDT; fall-back 2025-11-02 02:00 EDT -> 01:00 EST.
    // Day across spring-forward (09:00 local).
    let day_spring = CalendarIntervalTrigger::days(utc_ms(2025, 3, 8, 14, 0, 0), 1).in_timezone("America/New_York").unwrap();
    assert_eq!(collect_runs(&day_spring, utc_ms(2025, 3, 8, 0, 0, 0), 3), vec![utc_ms(2025, 3, 8, 14, 0, 0), utc_ms(2025, 3, 9, 13, 0, 0), utc_ms(2025, 3, 10, 13, 0, 0)]);

    // Day across fall-back (09:00 local).
    let day_fall = CalendarIntervalTrigger::days(utc_ms(2025, 11, 1, 13, 0, 0), 1).in_timezone("America/New_York").unwrap();
    assert_eq!(collect_runs(&day_fall, utc_ms(2025, 11, 1, 0, 0, 0), 3), vec![utc_ms(2025, 11, 1, 13, 0, 0), utc_ms(2025, 11, 2, 14, 0, 0), utc_ms(2025, 11, 3, 14, 0, 0)]);

    // Bi-weekly across spring-forward and fall-back (09:00 local).
    let week_spring = CalendarIntervalTrigger::weeks(utc_ms(2025, 2, 26, 14, 0, 0), 2).in_timezone("America/New_York").unwrap();
    assert_eq!(collect_runs(&week_spring, utc_ms(2025, 2, 26, 0, 0, 0), 3), vec![utc_ms(2025, 2, 26, 14, 0, 0), utc_ms(2025, 3, 12, 13, 0, 0), utc_ms(2025, 3, 26, 13, 0, 0)]);

    let week_fall = CalendarIntervalTrigger::weeks(utc_ms(2025, 10, 22, 13, 0, 0), 2).in_timezone("America/New_York").unwrap();
    assert_eq!(collect_runs(&week_fall, utc_ms(2025, 10, 22, 0, 0, 0), 3), vec![utc_ms(2025, 10, 22, 13, 0, 0), utc_ms(2025, 11, 5, 14, 0, 0), utc_ms(2025, 11, 19, 14, 0, 0)]);

    // Month with local-civil month-end clamping across DST when local date differs from UTC date:
    // 2025-01-31 22:00 EST (2025-02-01 03:00 UTC) -> 2025-02-28 22:00 EST (2025-03-01 03:00 UTC)
    // -> 2025-03-31 22:00 EDT (2025-04-01 02:00 UTC) -> 2025-04-30 22:00 EDT (2025-05-01 02:00 UTC).
    let month_clamp = CalendarIntervalTrigger::months(utc_ms(2025, 2, 1, 3, 0, 0), 1).in_timezone("America/New_York").unwrap();
    assert_eq!(collect_runs(&month_clamp, utc_ms(2025, 2, 1, 0, 0, 0), 4), vec![utc_ms(2025, 2, 1, 3, 0, 0), utc_ms(2025, 3, 1, 3, 0, 0), utc_ms(2025, 4, 1, 2, 0, 0), utc_ms(2025, 5, 1, 2, 0, 0)]);

    // Month crossing fall-back: 2025-10-31 09:00 EDT (13:00 UTC) -> 2025-11-30 09:00 EST (14:00 UTC).
    let month_fall = CalendarIntervalTrigger::months(utc_ms(2025, 10, 31, 13, 0, 0), 1).in_timezone("America/New_York").unwrap();
    assert_eq!(collect_runs(&month_fall, utc_ms(2025, 10, 31, 0, 0, 0), 2), vec![utc_ms(2025, 10, 31, 13, 0, 0), utc_ms(2025, 11, 30, 14, 0, 0)]);

    // Year crossing DST boundary shifts (Mar 9 is EST in 2024, EDT in 2025/2026, EST in 2027) and Nov 2 (EDT in 2024/2027, EST in 2025/2026).
    let year_spring = CalendarIntervalTrigger::years(utc_ms(2024, 3, 9, 14, 0, 0), 1).in_timezone("America/New_York").unwrap();
    assert_eq!(
      collect_runs(&year_spring, utc_ms(2024, 3, 9, 0, 0, 0), 4),
      vec![utc_ms(2024, 3, 9, 14, 0, 0), utc_ms(2025, 3, 9, 13, 0, 0), utc_ms(2026, 3, 9, 13, 0, 0), utc_ms(2027, 3, 9, 14, 0, 0)]
    );

    let year_fall = CalendarIntervalTrigger::years(utc_ms(2024, 11, 2, 13, 0, 0), 1).in_timezone("America/New_York").unwrap();
    assert_eq!(
      collect_runs(&year_fall, utc_ms(2024, 11, 2, 0, 0, 0), 4),
      vec![utc_ms(2024, 11, 2, 13, 0, 0), utc_ms(2025, 11, 2, 14, 0, 0), utc_ms(2026, 11, 2, 14, 0, 0), utc_ms(2027, 11, 2, 13, 0, 0)]
    );
  }

  #[test]
  fn calendar_interval_trigger_day_week_month_year_dst_berlin() {
    // Europe/Berlin 2025: spring-forward 2025-03-30 02:00 CET (+1) -> 03:00 CEST (+2); fall-back 2025-10-26 03:00 CEST -> 02:00 CET.
    let day_spring = CalendarIntervalTrigger::days(utc_ms(2025, 3, 29, 8, 0, 0), 1).in_timezone("Europe/Berlin").unwrap();
    assert_eq!(collect_runs(&day_spring, utc_ms(2025, 3, 29, 0, 0, 0), 3), vec![utc_ms(2025, 3, 29, 8, 0, 0), utc_ms(2025, 3, 30, 7, 0, 0), utc_ms(2025, 3, 31, 7, 0, 0)]);

    let day_fall = CalendarIntervalTrigger::days(utc_ms(2025, 10, 25, 7, 0, 0), 1).in_timezone("Europe/Berlin").unwrap();
    assert_eq!(collect_runs(&day_fall, utc_ms(2025, 10, 25, 0, 0, 0), 3), vec![utc_ms(2025, 10, 25, 7, 0, 0), utc_ms(2025, 10, 26, 8, 0, 0), utc_ms(2025, 10, 27, 8, 0, 0)]);

    let week_spring = CalendarIntervalTrigger::weeks(utc_ms(2025, 3, 19, 8, 0, 0), 2).in_timezone("Europe/Berlin").unwrap();
    assert_eq!(collect_runs(&week_spring, utc_ms(2025, 3, 19, 0, 0, 0), 2), vec![utc_ms(2025, 3, 19, 8, 0, 0), utc_ms(2025, 4, 2, 7, 0, 0)]);

    let week_fall = CalendarIntervalTrigger::weeks(utc_ms(2025, 10, 15, 7, 0, 0), 2).in_timezone("Europe/Berlin").unwrap();
    assert_eq!(collect_runs(&week_fall, utc_ms(2025, 10, 15, 0, 0, 0), 2), vec![utc_ms(2025, 10, 15, 7, 0, 0), utc_ms(2025, 10, 29, 8, 0, 0)]);

    let month_both = CalendarIntervalTrigger::months(utc_ms(2025, 3, 15, 8, 0, 0), 1).in_timezone("Europe/Berlin").unwrap();
    let m_runs = collect_runs(&month_both, utc_ms(2025, 3, 15, 0, 0, 0), 9);
    assert_eq!(m_runs[0], utc_ms(2025, 3, 15, 8, 0, 0)); // Mar 15 09:00 CET
    assert_eq!(m_runs[1], utc_ms(2025, 4, 15, 7, 0, 0)); // Apr 15 09:00 CEST
    assert_eq!(m_runs[7], utc_ms(2025, 10, 15, 7, 0, 0)); // Oct 15 09:00 CEST
    assert_eq!(m_runs[8], utc_ms(2025, 11, 15, 8, 0, 0)); // Nov 15 09:00 CET

    // Year crossing EU DST boundary (Mar 30 is CET in 2024, CEST in 2025/2026/2027; Oct 26 is CEST in 2024, CET in 2025/2026, CEST in 2027).
    let year_eu = CalendarIntervalTrigger::years(utc_ms(2024, 3, 30, 8, 0, 0), 1).in_timezone("Europe/Berlin").unwrap();
    assert_eq!(collect_runs(&year_eu, utc_ms(2024, 3, 30, 0, 0, 0), 4), vec![utc_ms(2024, 3, 30, 8, 0, 0), utc_ms(2025, 3, 30, 7, 0, 0), utc_ms(2026, 3, 30, 7, 0, 0), utc_ms(2027, 3, 30, 7, 0, 0)]);

    let year_eu_fall = CalendarIntervalTrigger::years(utc_ms(2024, 10, 26, 7, 0, 0), 1).in_timezone("Europe/Berlin").unwrap();
    assert_eq!(
      collect_runs(&year_eu_fall, utc_ms(2024, 10, 26, 0, 0, 0), 4),
      vec![utc_ms(2024, 10, 26, 7, 0, 0), utc_ms(2025, 10, 26, 8, 0, 0), utc_ms(2026, 10, 26, 8, 0, 0), utc_ms(2027, 10, 26, 7, 0, 0)]
    );
  }

  #[test]
  fn calendar_interval_trigger_dst_gap_and_fold_policies() {
    // 1. America/New_York spring-forward gap: 02:30 on 2025-03-09 does not exist.
    let ny_gap_anchor = utc_ms(2025, 3, 8, 7, 30, 0) + 500; // 2025-03-08 02:30:00.500 EST
    let ny_shift = CalendarIntervalTrigger::days(ny_gap_anchor, 1).in_timezone("America/New_York").unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::ShiftForward));
    assert_eq!(
      collect_runs(&ny_shift, ny_gap_anchor - 1_000, 3),
      vec![
        ny_gap_anchor,
        utc_ms(2025, 3, 9, 7, 0, 0),         // 03:00:00.000 EDT (transition instant)
        utc_ms(2025, 3, 10, 6, 30, 0) + 500  // 02:30:00.500 EDT
      ]
    );

    let ny_skip = CalendarIntervalTrigger::days(ny_gap_anchor, 1).in_timezone("America/New_York").unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
    assert_eq!(
      collect_runs(&ny_skip, ny_gap_anchor - 1_000, 3),
      vec![
        ny_gap_anchor,
        utc_ms(2025, 3, 10, 6, 30, 0) + 500, // 2025-03-09 skipped
        utc_ms(2025, 3, 11, 6, 30, 0) + 500
      ]
    );

    // 2. Europe/Berlin spring-forward gap: 02:30 on 2025-03-30 does not exist.
    let ber_gap_anchor = utc_ms(2025, 3, 29, 1, 30, 0); // 02:30 CET
    let ber_shift = CalendarIntervalTrigger::days(ber_gap_anchor, 1).in_timezone("Europe/Berlin").unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::ShiftForward));
    assert_eq!(collect_runs(&ber_shift, ber_gap_anchor - 1_000, 3), vec![ber_gap_anchor, utc_ms(2025, 3, 30, 1, 0, 0), utc_ms(2025, 3, 31, 0, 30, 0)]);

    let ber_skip = CalendarIntervalTrigger::days(ber_gap_anchor, 1).in_timezone("Europe/Berlin").unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
    assert_eq!(collect_runs(&ber_skip, ber_gap_anchor - 1_000, 2), vec![ber_gap_anchor, utc_ms(2025, 3, 31, 0, 30, 0)]);

    // 3. America/New_York fall-back fold: 01:30 on 2025-11-02 occurs twice (05:30 UTC EDT and 06:30 UTC EST).
    let ny_fold_anchor = utc_ms(2025, 11, 1, 5, 30, 0) + 250; // 2025-11-01 01:30:00.250 EDT
    let ny_first = CalendarIntervalTrigger::days(ny_fold_anchor, 1).in_timezone("America/New_York").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
    assert_eq!(collect_runs(&ny_first, ny_fold_anchor - 1_000, 3), vec![ny_fold_anchor, utc_ms(2025, 11, 2, 5, 30, 0) + 250, utc_ms(2025, 11, 3, 6, 30, 0) + 250]);

    let ny_second = CalendarIntervalTrigger::days(ny_fold_anchor, 1).in_timezone("America/New_York").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
    assert_eq!(collect_runs(&ny_second, ny_fold_anchor - 1_000, 3), vec![ny_fold_anchor, utc_ms(2025, 11, 2, 6, 30, 0) + 250, utc_ms(2025, 11, 3, 6, 30, 0) + 250]);

    let ny_both = CalendarIntervalTrigger::days(ny_fold_anchor, 1).in_timezone("America/New_York").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
    assert_eq!(collect_runs(&ny_both, ny_fold_anchor - 1_000, 4), vec![ny_fold_anchor, utc_ms(2025, 11, 2, 5, 30, 0) + 250, utc_ms(2025, 11, 2, 6, 30, 0) + 250, utc_ms(2025, 11, 3, 6, 30, 0) + 250]);

    // 4. Europe/Berlin fall-back fold: 02:30 on 2025-10-26 occurs twice (00:30 UTC CEST and 01:30 UTC CET).
    let ber_fold_anchor = utc_ms(2025, 10, 25, 0, 30, 0);
    let ber_first = CalendarIntervalTrigger::days(ber_fold_anchor, 1).in_timezone("Europe/Berlin").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
    let ber_second = CalendarIntervalTrigger::days(ber_fold_anchor, 1).in_timezone("Europe/Berlin").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
    let ber_both = CalendarIntervalTrigger::days(ber_fold_anchor, 1).in_timezone("Europe/Berlin").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
    assert_eq!(collect_runs(&ber_first, ber_fold_anchor - 1_000, 3), vec![ber_fold_anchor, utc_ms(2025, 10, 26, 0, 30, 0), utc_ms(2025, 10, 27, 1, 30, 0)]);
    assert_eq!(collect_runs(&ber_second, ber_fold_anchor - 1_000, 3), vec![ber_fold_anchor, utc_ms(2025, 10, 26, 1, 30, 0), utc_ms(2025, 10, 27, 1, 30, 0)]);
    assert_eq!(collect_runs(&ber_both, ber_fold_anchor - 1_000, 4), vec![ber_fold_anchor, utc_ms(2025, 10, 26, 0, 30, 0), utc_ms(2025, 10, 26, 1, 30, 0), utc_ms(2025, 10, 27, 1, 30, 0)]);
  }

  #[test]
  fn calendar_interval_trigger_fold_anchor_policies() {
    let cases = [
      // America/New_York fall-back: 2025-11-02 01:30:00.250 occurs at 05:30:00.250 UTC (EDT) and 06:30:00.250 UTC (EST).
      (
        "America/New_York",
        utc_ms(2025, 11, 2, 5, 30, 0) + 250,
        utc_ms(2025, 11, 2, 6, 30, 0) + 250,
        utc_ms(2025, 11, 2, 6, 0, 0),
        [
          (CalendarIntervalUnit::Day, utc_ms(2025, 11, 3, 6, 30, 0) + 250),
          (CalendarIntervalUnit::Week, utc_ms(2025, 11, 9, 6, 30, 0) + 250),
          (CalendarIntervalUnit::Month, utc_ms(2025, 12, 2, 6, 30, 0) + 250),
          (CalendarIntervalUnit::Year, utc_ms(2026, 11, 2, 6, 30, 0) + 250),
        ],
      ),
      // Europe/Berlin fall-back: 2025-10-26 02:30:00 occurs at 00:30:00 UTC (CEST) and 01:30:00 UTC (CET).
      (
        "Europe/Berlin",
        utc_ms(2025, 10, 26, 0, 30, 0),
        utc_ms(2025, 10, 26, 1, 30, 0),
        utc_ms(2025, 10, 26, 1, 0, 0),
        [
          (CalendarIntervalUnit::Day, utc_ms(2025, 10, 27, 1, 30, 0)),
          (CalendarIntervalUnit::Week, utc_ms(2025, 11, 2, 1, 30, 0)),
          (CalendarIntervalUnit::Month, utc_ms(2025, 11, 26, 1, 30, 0)),
          (CalendarIntervalUnit::Year, utc_ms(2026, 10, 26, 1, 30, 0)),
        ],
      ),
    ];

    let assert_runs = |trigger: &CalendarIntervalTrigger, now_ms: i64, expected: &[i64]| {
      let runs = collect_runs(trigger, now_ms, expected.len());
      assert_eq!(runs, expected);
      assert!(runs.iter().all(|&ts| ts >= trigger.anchor_ms() && ts >= now_ms));
      assert!(runs.windows(2).all(|w| w[0] < w[1]));
    };

    for (tz_name, t1, t2, t_mid, unit_nexts) in cases {
      for (unit, t_next) in unit_nexts {
        // First-fold anchor (t1): k = 0 resolves through DstFoldPolicy and never fires before t1.
        let first_t1 = CalendarIntervalTrigger::new(t1, 1, unit).in_timezone(tz_name).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
        let second_t1 = CalendarIntervalTrigger::new(t1, 1, unit).in_timezone(tz_name).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
        let both_t1 = CalendarIntervalTrigger::new(t1, 1, unit).in_timezone(tz_name).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));

        for before_or_at_t1 in [i64::MIN, t1 - 1_000, t1] {
          assert_runs(&first_t1, before_or_at_t1, &[t1, t_next]);
          assert_runs(&second_t1, before_or_at_t1, &[t2, t_next]);
          assert_runs(&both_t1, before_or_at_t1, &[t1, t2, t_next]);
        }
        for between in [t1 + 1, t_mid, t2] {
          assert_runs(&first_t1, between, &[t_next]);
          assert_runs(&second_t1, between, &[t2, t_next]);
          assert_runs(&both_t1, between, &[t2, t_next]);
        }
        assert_runs(&first_t1, t2 + 1, &[t_next]);
        assert_runs(&second_t1, t2 + 1, &[t_next]);
        assert_runs(&both_t1, t2 + 1, &[t_next]);

        // Second-fold anchor (t2): clamping target.max(anchor_ms) ensures First and Both never fire at t1 (< t2).
        let first_t2 = CalendarIntervalTrigger::new(t2, 1, unit).in_timezone(tz_name).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
        let second_t2 = CalendarIntervalTrigger::new(t2, 1, unit).in_timezone(tz_name).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
        let both_t2 = CalendarIntervalTrigger::new(t2, 1, unit).in_timezone(tz_name).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));

        for before_or_at_t2 in [i64::MIN, t1 - 1_000, t1, t1 + 1, t_mid, t2] {
          assert_runs(&first_t2, before_or_at_t2, &[t_next]);
          assert_runs(&second_t2, before_or_at_t2, &[t2, t_next]);
          assert_runs(&both_t2, before_or_at_t2, &[t2, t_next]);
        }
        assert_runs(&first_t2, t2 + 1, &[t_next]);
        assert_runs(&second_t2, t2 + 1, &[t_next]);
        assert_runs(&both_t2, t2 + 1, &[t_next]);
      }
    }
  }

  #[test]
  fn calendar_interval_trigger_all_units_dst_gaps_folds_and_apply_options() {
    let ny = CronTimeZone::parse("America/New_York").unwrap();

    // Week across spring-forward gap (2025-03-09 02:30 does not exist) and fall-back fold (2025-11-02 01:30).
    let w_gap_anchor = utc_ms(2025, 3, 2, 7, 30, 0);
    let w_shift = CalendarIntervalTrigger::weeks(w_gap_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::ShiftForward));
    let w_skip = CalendarIntervalTrigger::weeks(w_gap_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
    assert_eq!(collect_runs(&w_shift, w_gap_anchor - 1_000, 3), vec![w_gap_anchor, utc_ms(2025, 3, 9, 7, 0, 0), utc_ms(2025, 3, 16, 6, 30, 0)]);
    assert_eq!(collect_runs(&w_skip, w_gap_anchor - 1_000, 2), vec![w_gap_anchor, utc_ms(2025, 3, 16, 6, 30, 0)]);

    let w_fold_anchor = utc_ms(2025, 10, 26, 5, 30, 0);
    let w_first = CalendarIntervalTrigger::weeks(w_fold_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
    let w_second = CalendarIntervalTrigger::weeks(w_fold_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
    let w_both = CalendarIntervalTrigger::weeks(w_fold_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
    assert_eq!(collect_runs(&w_first, w_fold_anchor - 1_000, 3), vec![w_fold_anchor, utc_ms(2025, 11, 2, 5, 30, 0), utc_ms(2025, 11, 9, 6, 30, 0)]);
    assert_eq!(collect_runs(&w_second, w_fold_anchor - 1_000, 3), vec![w_fold_anchor, utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 11, 9, 6, 30, 0)]);
    assert_eq!(collect_runs(&w_both, w_fold_anchor - 1_000, 4), vec![w_fold_anchor, utc_ms(2025, 11, 2, 5, 30, 0), utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 11, 9, 6, 30, 0)]);

    // Month across spring-forward gap (2025-03-09 02:30) and fall-back fold (2025-11-02 01:30).
    let m_gap_anchor = utc_ms(2025, 2, 9, 7, 30, 0);
    let m_shift = CalendarIntervalTrigger::months(m_gap_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::ShiftForward));
    let m_skip = CalendarIntervalTrigger::months(m_gap_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
    assert_eq!(collect_runs(&m_shift, m_gap_anchor - 1_000, 3), vec![m_gap_anchor, utc_ms(2025, 3, 9, 7, 0, 0), utc_ms(2025, 4, 9, 6, 30, 0)]);
    assert_eq!(collect_runs(&m_skip, m_gap_anchor - 1_000, 2), vec![m_gap_anchor, utc_ms(2025, 4, 9, 6, 30, 0)]);

    let m_fold_anchor = utc_ms(2025, 10, 2, 5, 30, 0);
    let m_first = CalendarIntervalTrigger::months(m_fold_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
    let m_second = CalendarIntervalTrigger::months(m_fold_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
    let m_both = CalendarIntervalTrigger::months(m_fold_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
    assert_eq!(collect_runs(&m_first, m_fold_anchor - 1_000, 3), vec![m_fold_anchor, utc_ms(2025, 11, 2, 5, 30, 0), utc_ms(2025, 12, 2, 6, 30, 0)]);
    assert_eq!(collect_runs(&m_second, m_fold_anchor - 1_000, 3), vec![m_fold_anchor, utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 12, 2, 6, 30, 0)]);
    assert_eq!(collect_runs(&m_both, m_fold_anchor - 1_000, 4), vec![m_fold_anchor, utc_ms(2025, 11, 2, 5, 30, 0), utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 12, 2, 6, 30, 0)]);

    // Year across spring-forward gap (2025-03-09 02:30) and fall-back fold (2025-11-02 01:30).
    let y_gap_anchor = utc_ms(2024, 3, 9, 7, 30, 0);
    let y_shift = CalendarIntervalTrigger::years(y_gap_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::ShiftForward));
    let y_skip = CalendarIntervalTrigger::years(y_gap_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
    assert_eq!(collect_runs(&y_shift, y_gap_anchor - 1_000, 3), vec![y_gap_anchor, utc_ms(2025, 3, 9, 7, 0, 0), utc_ms(2026, 3, 9, 6, 30, 0)]);
    assert_eq!(collect_runs(&y_skip, y_gap_anchor - 1_000, 2), vec![y_gap_anchor, utc_ms(2026, 3, 9, 6, 30, 0)]);

    let y_fold_anchor = utc_ms(2024, 11, 2, 5, 30, 0);
    let y_first = CalendarIntervalTrigger::years(y_fold_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
    let y_second = CalendarIntervalTrigger::years(y_fold_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
    let y_both = CalendarIntervalTrigger::years(y_fold_anchor, 1).with_timezone(ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
    assert_eq!(collect_runs(&y_first, y_fold_anchor - 1_000, 3), vec![y_fold_anchor, utc_ms(2025, 11, 2, 5, 30, 0), utc_ms(2026, 11, 2, 6, 30, 0)]);
    assert_eq!(collect_runs(&y_second, y_fold_anchor - 1_000, 3), vec![y_fold_anchor, utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2026, 11, 2, 6, 30, 0)]);
    assert_eq!(collect_runs(&y_both, y_fold_anchor - 1_000, 4), vec![y_fold_anchor, utc_ms(2025, 11, 2, 5, 30, 0), utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2026, 11, 2, 6, 30, 0)]);

    // apply_timezone_options populates cached anchor state and respects fold-anchor policy.
    let fold_t1 = utc_ms(2025, 11, 2, 5, 30, 0);
    let fold_t2 = utc_ms(2025, 11, 2, 6, 30, 0);
    let custom: CustomTrigger = CalendarIntervalTrigger::days(fold_t1, 1).into();
    assert_eq!(custom.apply_timezone_options(None, None).unwrap(), custom);
    let bound = custom.apply_timezone_options(Some(&ny), Some(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::Second))).unwrap();
    assert_eq!(bound.as_trigger().next_fire_ms(&TriggerContext::initial(fold_t1 - 1_000)), Some(fold_t2));

    // Equality is preserved between default UTC and explicit with_timezone(Utc), and between in_timezone and with_timezone.
    assert_eq!(CalendarIntervalTrigger::days(fold_t1, 1), CalendarIntervalTrigger::days(fold_t1, 1).with_timezone(CronTimeZone::Utc).unwrap());
    assert_eq!(CalendarIntervalTrigger::days(fold_t1, 1).in_timezone("America/New_York").unwrap(), CalendarIntervalTrigger::days(fold_t1, 1).with_timezone(ny).unwrap());
  }

  #[test]
  fn calendar_interval_trigger_preserve_hour_false_and_utc_parity() {
    let anchors = [
      (CalendarIntervalUnit::Day, utc_ms(2025, 3, 8, 14, 0, 0), 1u32),
      (CalendarIntervalUnit::Week, utc_ms(2025, 2, 26, 14, 0, 0), 2u32),
      (CalendarIntervalUnit::Month, utc_ms(2025, 1, 31, 14, 0, 0), 1u32),
      (CalendarIntervalUnit::Year, utc_ms(2024, 3, 9, 14, 0, 0), 1u32),
    ];
    for (unit, anchor, step) in anchors {
      let utc_trig = CalendarIntervalTrigger::new(anchor, step, unit);
      let explicit_utc = CalendarIntervalTrigger::new(anchor, step, unit).with_timezone(CronTimeZone::Utc).unwrap();
      let no_preserve = CalendarIntervalTrigger::new(anchor, step, unit).in_timezone("America/New_York").unwrap().preserve_hour_of_day_across_dst(false);
      let expected = collect_runs(&utc_trig, anchor - 1_000, 6);
      assert_eq!(collect_runs(&explicit_utc, anchor - 1_000, 6), expected);
      assert_eq!(collect_runs(&no_preserve, anchor - 1_000, 6), expected);
    }
  }

  #[test]
  fn calendar_interval_trigger_zoned_dst_mid_fold_now_ms() {
    // Anchor strictly before the DST fall-back day so the fold occurs at k = 1,
    // then query with now_ms landing inside the ambiguous fold window.
    let cases = [
      (
        "America/New_York",
        utc_ms(2025, 11, 1, 5, 30, 0) + 250, // 2025-11-01 01:30:00.250 EDT (k = 0)
        utc_ms(2025, 11, 2, 5, 30, 0) + 250, // t1: 2025-11-02 01:30:00.250 EDT (k = 1, 1st fold)
        utc_ms(2025, 11, 2, 6, 0, 0),        // t_mid: between t1 and t2
        utc_ms(2025, 11, 2, 6, 30, 0) + 250, // t2: 2025-11-02 01:30:00.250 EST (k = 1, 2nd fold)
        utc_ms(2025, 11, 3, 6, 30, 0) + 250, // next: 2025-11-03 01:30:00.250 EST (k = 2)
      ),
      (
        "Europe/Berlin",
        utc_ms(2025, 10, 25, 0, 30, 0), // 2025-10-25 02:30:00 CEST (k = 0)
        utc_ms(2025, 10, 26, 0, 30, 0), // t1: 2025-10-26 02:30:00 CEST (k = 1, 1st fold)
        utc_ms(2025, 10, 26, 1, 0, 0),  // t_mid: between t1 and t2
        utc_ms(2025, 10, 26, 1, 30, 0), // t2: 2025-10-26 02:30:00 CET (k = 1, 2nd fold)
        utc_ms(2025, 10, 27, 1, 30, 0), // next: 2025-10-27 02:30:00 CET (k = 2)
      ),
    ];

    for (tz_name, anchor, t1, t_mid, t2, t_next) in cases {
      let first = CalendarIntervalTrigger::days(anchor, 1).in_timezone(tz_name).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
      let second = CalendarIntervalTrigger::days(anchor, 1).in_timezone(tz_name).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
      let both = CalendarIntervalTrigger::days(anchor, 1).in_timezone(tz_name).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));

      // At t1: First and Both fire at t1; Second waits for t2.
      assert_eq!(collect_runs(&first, t1, 2), vec![t1, t_next]);
      assert_eq!(collect_runs(&second, t1, 2), vec![t2, t_next]);
      assert_eq!(collect_runs(&both, t1, 3), vec![t1, t2, t_next]);

      // Mid-fold (t1 + 1, t_mid, t2): First has already passed so jumps to t_next; Second and Both fire at t2 then t_next.
      for mid in [t1 + 1, t_mid, t2] {
        assert_eq!(collect_runs(&first, mid, 1), vec![t_next], "{tz_name} First at {mid}");
        assert_eq!(collect_runs(&second, mid, 2), vec![t2, t_next], "{tz_name} Second at {mid}");
        assert_eq!(collect_runs(&both, mid, 2), vec![t2, t_next], "{tz_name} Both at {mid}");
      }

      // Just past t2: all policies advance to t_next.
      assert_eq!(first.next_fire_ms(&TriggerContext::initial(t2 + 1)), Some(t_next));
      assert_eq!(second.next_fire_ms(&TriggerContext::initial(t2 + 1)), Some(t_next));
      assert_eq!(both.next_fire_ms(&TriggerContext::initial(t2 + 1)), Some(t_next));
    }
  }

  #[test]
  fn calendar_interval_trigger_fixed_offset_all_units() {
    // FixedOffset(-05:00): local date differs from UTC date when local time is 22:00 (03:00 UTC next day).
    // Unlike America/New_York, FixedOffset never shifts for DST.
    let minus_five = CronTimeZone::fixed_offset(-5 * 3600).unwrap();
    let day = CalendarIntervalTrigger::days(utc_ms(2025, 3, 8, 14, 0, 0), 1).with_timezone(minus_five.clone()).unwrap();
    assert_eq!(collect_runs(&day, utc_ms(2025, 3, 8, 0, 0, 0), 3), vec![utc_ms(2025, 3, 8, 14, 0, 0), utc_ms(2025, 3, 9, 14, 0, 0), utc_ms(2025, 3, 10, 14, 0, 0)]);

    let week = CalendarIntervalTrigger::weeks(utc_ms(2025, 3, 8, 14, 0, 0), 1).with_timezone(minus_five.clone()).unwrap();
    assert_eq!(collect_runs(&week, utc_ms(2025, 3, 8, 0, 0, 0), 3), vec![utc_ms(2025, 3, 8, 14, 0, 0), utc_ms(2025, 3, 15, 14, 0, 0), utc_ms(2025, 3, 22, 14, 0, 0)]);

    // Month-end clamping in local civil calendar at UTC-05:00:
    // 2025-01-31 22:00 (-05:00) = 2025-02-01 03:00 UTC -> 2025-02-28 22:00 = 2025-03-01 03:00 UTC
    // -> 2025-03-31 22:00 = 2025-04-01 03:00 UTC -> 2025-04-30 22:00 = 2025-05-01 03:00 UTC.
    let month = CalendarIntervalTrigger::months(utc_ms(2025, 2, 1, 3, 0, 0), 1).with_timezone(minus_five.clone()).unwrap();
    assert_eq!(collect_runs(&month, utc_ms(2025, 2, 1, 0, 0, 0), 4), vec![utc_ms(2025, 2, 1, 3, 0, 0), utc_ms(2025, 3, 1, 3, 0, 0), utc_ms(2025, 4, 1, 3, 0, 0), utc_ms(2025, 5, 1, 3, 0, 0)]);

    // Positive half-hour offset (UTC+05:30): 2024-02-29 01:00 (+05:30) = 2024-02-28 19:30 UTC
    // -> 2025-02-28 01:00 (+05:30) = 2025-02-27 19:30 UTC -> 2028-02-29 01:00 (+05:30) = 2028-02-28 19:30 UTC.
    let plus_530 = CronTimeZone::fixed_offset(5 * 3600 + 30 * 60).unwrap();
    let year = CalendarIntervalTrigger::years(utc_ms(2024, 2, 28, 19, 30, 0), 1).with_timezone(plus_530).unwrap();
    let y_runs = collect_runs(&year, utc_ms(2024, 2, 28, 0, 0, 0), 5);
    assert_eq!(y_runs, vec![utc_ms(2024, 2, 28, 19, 30, 0), utc_ms(2025, 2, 27, 19, 30, 0), utc_ms(2026, 2, 27, 19, 30, 0), utc_ms(2027, 2, 27, 19, 30, 0), utc_ms(2028, 2, 28, 19, 30, 0),]);
  }

  #[test]
  fn calendar_interval_trigger_i64_max_overflow_returns_none() {
    let anchor = utc_ms(2025, 1, 1, 0, 0, 0);
    let zones = [CronTimeZone::Utc, CronTimeZone::parse("America/New_York").unwrap(), CronTimeZone::fixed_offset(5 * 3600).unwrap()];
    let units = [CalendarIntervalUnit::Day, CalendarIntervalUnit::Week, CalendarIntervalUnit::Month, CalendarIntervalUnit::Year];

    for tz in &zones {
      for unit in units {
        let trig = CalendarIntervalTrigger::new(anchor, 1, unit).with_timezone(tz.clone()).unwrap();
        assert_eq!(trig.next_fire_ms(&TriggerContext::initial(i64::MAX)), None, "now_ms=i64::MAX {tz:?} {unit:?}");
        let after_max = TriggerContext { now_ms: i64::MAX, last_scheduled_ms: Some(i64::MAX), last_actual_ms: None, last_completion_ms: None, runs: 1, consecutive_failures: 0 };
        assert_eq!(trig.next_fire_ms(&after_max), None, "last_scheduled_ms=i64::MAX {tz:?} {unit:?}");

        let near_max = CalendarIntervalTrigger::new(i64::MAX - 1_000, 1, unit).with_timezone(tz.clone()).unwrap();
        assert_eq!(near_max.next_fire_ms(&TriggerContext::initial(i64::MAX)), None, "near_max {tz:?} {unit:?}");
      }
    }
  }
}

#[cfg(all(feature = "cron-tz", not(target_arch = "wasm32")))]
mod tz_native {
  use super::*;
  use crate::common::ms;
  use cordis_core::Context;
  use cordis_timer::{CronTimeZone, DrainOutcome, DstFoldPolicy, DstGapPolicy, DstPolicy, JobOptions, ScheduleError, TimerSchedule, TimerService};
  use std::time::Duration;

  #[tokio::test(start_paused = true)]
  async fn schedule_in_and_reschedule_propagate_timezone_and_dst_policy_to_calendar_trigger() {
    let (root, timer) = (Context::new(), TimerService);
    let ny = CronTimeZone::parse("America/New_York").unwrap();

    // 2030 America/New_York spring-forward: Sunday 2030-03-10 02:00 EST -> 03:00 EDT (07:00 UTC).
    // Anchor at 2030-03-09 02:30 EST (07:30 UTC) with DstGapPolicy::Skip via JobOptions.
    let gap_anchor = utc_ms(2030, 3, 9, 7, 30, 0);
    let trigger: CustomTrigger = CalendarIntervalTrigger::days(gap_anchor, 1).into();
    let handle = timer
      .schedule_in(&root, TimerSchedule::Custom(trigger), JobOptions::new().with_timezone(ny.clone()).with_dst_policy(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::Both)), || async {})
      .unwrap();

    // JobOptions::timezone + DstGapPolicy::Skip propagated: 2030-03-10 is skipped, next is 2030-03-11 02:30 EDT (06:30 UTC).
    assert_eq!(handle.next_runs(3), vec![utc_ms(2030, 3, 9, 7, 30, 0), utc_ms(2030, 3, 11, 6, 30, 0), utc_ms(2030, 3, 12, 6, 30, 0)]);

    // Reschedule onto a fall-back fold anchor (2030-11-03 01:30 occurs twice: 05:30 UTC EDT and 06:30 UTC EST).
    // JobOptions::timezone + DstFoldPolicy::Both must propagate through Shard::reschedule_slot_locked.
    let fold_anchor = utc_ms(2030, 11, 2, 5, 30, 0);
    handle.reschedule(TimerSchedule::Custom(CalendarIntervalTrigger::days(fold_anchor, 1).into())).unwrap();
    assert_eq!(handle.next_runs(4), vec![utc_ms(2030, 11, 2, 5, 30, 0), utc_ms(2030, 11, 3, 5, 30, 0), utc_ms(2030, 11, 3, 6, 30, 0), utc_ms(2030, 11, 4, 6, 30, 0)]);

    // Invalid timezone in JobOptions is rejected on schedule_in with ScheduleError::InvalidTimezone.
    let invalid_tz = CronTimeZone::FixedOffset(999_999);
    let err = timer.schedule_in(&root, TimerSchedule::Custom(CalendarIntervalTrigger::days(gap_anchor, 1).into()), JobOptions::new().with_timezone(invalid_tz), || async {}).unwrap_err();
    assert_eq!(err, ScheduleError::InvalidTimezone);

    // Trigger rejecting a timezone option during reschedule returns ScheduleError::InvalidTimezone without disturbing the active job.
    #[derive(Debug)]
    struct RejectTzTrigger;
    impl Trigger for RejectTzTrigger {
      fn next_fire_ms(&self, ctx: &TriggerContext) -> Option<i64> {
        Some(ctx.now_ms + 1_000)
      }
      fn apply_timezone_options(&self, timezone: Option<&CronTimeZone>, _dst_policy: Option<DstPolicy>) -> Result<Option<CustomTrigger>, cordis_timer::CronError> {
        if timezone.is_some() {
          return Err(CronTimeZone::parse("Invalid/Zone").unwrap_err());
        }
        Ok(None)
      }
    }
    let every_handle = timer.schedule_in(&root, TimerSchedule::Every(ms(1_000)), JobOptions::new().with_timezone(ny), || async {}).unwrap();
    let resched_err = every_handle.reschedule(TimerSchedule::Custom(CustomTrigger::new(RejectTzTrigger))).unwrap_err();
    assert_eq!(resched_err, ScheduleError::InvalidTimezone);
    assert!(every_handle.is_active());

    handle.cancel();
    every_handle.cancel();
    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn composite_triggers_propagate_timezone_and_dst_policy() {
    use cordis_timer::{AndTrigger, CronSchedule, OrTrigger};

    let (root, timer) = (Context::new(), TimerService);
    let ny = CronTimeZone::parse("America/New_York").unwrap();

    // 2030 America/New_York spring-forward: Sunday 2030-03-10 02:00 EST -> 03:00 EDT (07:00 UTC).
    // Cron at 02:30 local time + CalendarIntervalTrigger at 2030-03-09 02:30 EST (07:30 UTC).
    let cron = CronSchedule::parse("0 30 2 * * *").unwrap();
    let cal = CalendarIntervalTrigger::days(utc_ms(2030, 3, 9, 7, 30, 0), 1);

    let or_trig = OrTrigger::new([cron.clone().into_custom(), cal.clone().into_custom()]);
    let or_handle = timer
      .schedule_in(
        &root,
        TimerSchedule::Custom(or_trig.into_custom()),
        JobOptions::new().with_start_at_ms(utc_ms(2030, 3, 9, 0, 0, 0)).with_timezone(ny.clone()).with_dst_policy(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::First)),
        || async {},
      )
      .unwrap();
    let or_next = or_handle.next_runs(3);
    // 2030-03-10 02:30 is skipped in America/New_York under DstGapPolicy::Skip -> 2030-03-11 02:30 EDT = 06:30 UTC.
    assert_eq!(or_next, vec![utc_ms(2030, 3, 9, 7, 30, 0), utc_ms(2030, 3, 11, 6, 30, 0), utc_ms(2030, 3, 12, 6, 30, 0)]);

    let and_trig = AndTrigger::new([cron.into_custom(), cal.into_custom()]);
    let and_handle = timer
      .schedule_in(&root, TimerSchedule::Custom(and_trig.into_custom()), JobOptions::new().with_timezone(ny).with_dst_policy(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::First)), || async {})
      .unwrap();
    assert_eq!(and_handle.next_runs(3), vec![utc_ms(2030, 3, 9, 7, 30, 0), utc_ms(2030, 3, 11, 6, 30, 0), utc_ms(2030, 3, 12, 6, 30, 0)]);

    or_handle.cancel();
    and_handle.cancel();
    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }
}

#[test]
fn cron_schedule_trigger_parity_and_or_and_composites() {
  use cordis_timer::{AndTrigger, CronSchedule, DEFAULT_AND_TRIGGER_MAX_STEPS, DailyIntervalUnit, DailyTimeIntervalTrigger, OrTrigger, TimeOfDay};

  // 1. CronSchedule implements Trigger: inclusive at initial boundary (last_scheduled_ms: None), strictly after thereafter.
  let cron = CronSchedule::parse("0 */15 * * * *").unwrap();
  let t0 = utc_ms(2026, 6, 1, 10, 0, 0);
  let custom_cron = CustomTrigger::new(cron.clone());
  let mut cursor = t0;
  let mut last = None;
  for _ in 0..5 {
    let expected = cron.next_utc_millis_after(last.unwrap_or_else(|| cursor.saturating_sub(1))).unwrap();
    let got = custom_cron.as_trigger().next_fire_ms(&TriggerContext { last_scheduled_ms: last, ..TriggerContext::initial(cursor) }).unwrap();
    assert_eq!(got, expected);
    cursor = got;
    last = Some(got);
  }

  // 2. OrTrigger computes earliest next fire across heterogeneous triggers and stops only when all exhaust.
  let every_2m = CronSchedule::parse("0 */2 * * * *").unwrap().into_custom();
  let every_3m = CronSchedule::parse("0 */3 * * * *").unwrap().into_custom();
  let one_shot = CustomTrigger::from_fn(move |ctx| {
    let target = t0 + 30_000;
    if ctx.last_scheduled_ms.is_some_and(|l| l >= target) { None } else { Some(target) }
  });
  let or = OrTrigger::new([every_2m.clone(), every_3m.clone(), one_shot]);
  assert_eq!(or.triggers().len(), 3);
  let mut or_seq = Vec::new();
  let mut or_last = None;
  for _ in 0..5 {
    let next = or.next_fire_ms(&TriggerContext { last_scheduled_ms: or_last, ..TriggerContext::initial(t0) }).unwrap();
    or_seq.push(next - t0);
    or_last = Some(next);
  }
  assert_eq!(or_seq, vec![0, 30_000, 120_000, 180_000, 240_000]);

  // Empty or all-exhausted OrTrigger returns None.
  assert_eq!(OrTrigger::new([]).next_fire_ms(&TriggerContext::initial(t0)), None);
  let exhausted = CustomTrigger::from_fn(|_| None);
  assert_eq!(OrTrigger::new([exhausted.clone()]).next_fire_ms(&TriggerContext::initial(t0)), None);

  // 3. AndTrigger intersects triggers (every 2m AND every 3m => every 6m).
  let and = AndTrigger::new([every_2m.clone(), every_3m.clone()]);
  assert_eq!(and.max_steps(), DEFAULT_AND_TRIGGER_MAX_STEPS);
  assert_eq!(and.triggers().len(), 2);
  let mut and_seq = Vec::new();
  let mut and_last = None;
  for _ in 0..3 {
    let next = and.next_fire_ms(&TriggerContext { last_scheduled_ms: and_last, ..TriggerContext::initial(t0) }).unwrap();
    and_seq.push(next - t0);
    and_last = Some(next);
  }
  assert_eq!(and_seq, vec![0, 360_000, 720_000]);

  // AndTrigger with disjoint schedules terminates cleanly with None via bounded step cap.
  let at_sec_0 = CronSchedule::parse("0 * * * * *").unwrap().into_custom();
  let at_sec_30 = CronSchedule::parse("30 * * * * *").unwrap().into_custom();
  let disjoint = AndTrigger::new([at_sec_0, at_sec_30]).with_max_steps(32);
  assert_eq!(disjoint.max_steps(), 32);
  assert_eq!(disjoint.next_fire_ms(&TriggerContext::initial(t0)), None);
  assert_eq!(AndTrigger::new([]).next_fire_ms(&TriggerContext::initial(t0)), None);
  assert_eq!(AndTrigger::new([every_2m.clone(), exhausted]).next_fire_ms(&TriggerContext::initial(t0)), None);

  // 4. Nested composite: (every 2m OR every 3m) AND DailyTimeIntervalTrigger (every 1m in 10:00..=10:05).
  let daily = DailyTimeIntervalTrigger::new(TimeOfDay::new(10, 0, 0).unwrap(), TimeOfDay::new(10, 5, 0).unwrap(), 1, DailyIntervalUnit::Minute).unwrap().into_custom();
  let nested = AndTrigger::new([OrTrigger::new([every_2m, every_3m]).into_custom(), daily]);
  let mut nested_seq = Vec::new();
  let mut n_last = None;
  for _ in 0..3 {
    let next = nested.next_fire_ms(&TriggerContext { last_scheduled_ms: n_last, ..TriggerContext::initial(t0) }).unwrap();
    nested_seq.push(next - t0);
    n_last = Some(next);
  }
  assert_eq!(nested_seq, vec![0, 120_000, 180_000]);
}

#[test]
fn and_trigger_three_and_four_triggers_tie_orderings_no_false_matches() {
  use cordis_timer::AndTrigger;

  let schedule = |times: &'static [i64]| CustomTrigger::from_fn(move |ctx| times.iter().copied().find(|&t| t >= ctx.now_ms && ctx.last_scheduled_ms.is_none_or(|last| t > last)));

  let collect_all = |and: &AndTrigger, start_ms: i64| {
    let mut out = Vec::new();
    let mut ctx = TriggerContext::initial(start_ms);
    while let Some(next) = and.next_fire_ms(&ctx) {
      out.push(next);
      ctx.now_ms = next;
      ctx.last_scheduled_ms = Some(next);
      ctx.runs += 1;
    }
    out
  };

  // Regression: 3 triggers [50, 100, 100] where T0 does NOT match 100.
  // Must advance to the actual common timestamp (200) and never falsely return 100.
  let three_advance = AndTrigger::new([schedule(&[50, 200, 300]), schedule(&[100, 200, 300]), schedule(&[100, 200, 400])]);
  assert_eq!(collect_all(&three_advance, 0), vec![200]);

  // 3 triggers [50, 100, 100] where T0 never matches 100 or any later timestamp -> None.
  let three_no_match = AndTrigger::new([schedule(&[50, 150]), schedule(&[100, 200]), schedule(&[100, 200])]);
  assert_eq!(three_no_match.next_fire_ms(&TriggerContext::initial(0)), None);

  // 3 triggers: first two tie [100, 100, 50] where T2 does not match 100, converges at 200.
  let three_first_two_tie = AndTrigger::new([schedule(&[100, 200]), schedule(&[100, 200]), schedule(&[50, 200])]);
  assert_eq!(collect_all(&three_first_two_tie, 0), vec![200]);

  // 3 triggers: first & last tie [100, 50, 100] where T1 does not match 100, converges at 200.
  let three_first_last_tie = AndTrigger::new([schedule(&[100, 200]), schedule(&[50, 200]), schedule(&[100, 200])]);
  assert_eq!(collect_all(&three_first_last_tie, 0), vec![200]);

  // 3 triggers: all tie initially [100, 100, 100], then last two tie [150, 200, 200] -> next is 300.
  let three_all_tie_then_diverge = AndTrigger::new([schedule(&[100, 150, 300]), schedule(&[100, 200, 300]), schedule(&[100, 200, 300])]);
  assert_eq!(collect_all(&three_all_tie_then_diverge, 0), vec![100, 300]);

  // 3 triggers: disjoint schedules -> None.
  let three_disjoint = AndTrigger::new([schedule(&[50, 150, 250]), schedule(&[100, 200, 300]), schedule(&[100, 200, 300])]);
  assert_eq!(three_disjoint.next_fire_ms(&TriggerContext::initial(0)), None);

  // 4 triggers: first two tie [100, 100, 50, 60] -> converges at 250.
  let four_first_two_tie = AndTrigger::new([schedule(&[100, 250]), schedule(&[100, 250]), schedule(&[50, 100, 250]), schedule(&[60, 250])]);
  assert_eq!(collect_all(&four_first_two_tie, 0), vec![250]);

  // 4 triggers: last two tie [50, 60, 100, 100] -> converges at 250.
  let four_last_two_tie = AndTrigger::new([schedule(&[50, 250]), schedule(&[60, 100, 250]), schedule(&[100, 250]), schedule(&[100, 250])]);
  assert_eq!(collect_all(&four_last_two_tie, 0), vec![250]);

  // 4 triggers: first & last tie [100, 50, 60, 100] -> converges at 250.
  let four_first_last_tie = AndTrigger::new([schedule(&[100, 250]), schedule(&[50, 100, 250]), schedule(&[60, 250]), schedule(&[100, 250])]);
  assert_eq!(collect_all(&four_first_last_tie, 0), vec![250]);

  // 4 triggers: alternating ties [50, 100, 60, 100] where T2 matches 100 but T0 does not -> converges at 300.
  let four_alternating_tie = AndTrigger::new([schedule(&[50, 300]), schedule(&[100, 300]), schedule(&[60, 100, 300]), schedule(&[100, 300])]);
  assert_eq!(collect_all(&four_alternating_tie, 0), vec![300]);

  // 4 triggers: three tie [50, 100, 100, 100] where T0 does not match 100 -> None when disjoint, 300 when shared.
  let four_three_tie_none = AndTrigger::new([schedule(&[50, 150]), schedule(&[100, 200]), schedule(&[100, 200]), schedule(&[100, 200])]);
  assert_eq!(four_three_tie_none.next_fire_ms(&TriggerContext::initial(0)), None);
  let four_three_tie_match = AndTrigger::new([schedule(&[50, 300]), schedule(&[100, 300]), schedule(&[100, 300]), schedule(&[100, 300])]);
  assert_eq!(collect_all(&four_three_tie_match, 0), vec![300]);

  // 4 triggers: all tie [100, 100, 100, 100] -> immediate match without lockstep.
  let four_all_tie = AndTrigger::new([schedule(&[100, 200]), schedule(&[100, 200]), schedule(&[100, 200]), schedule(&[100, 200])]);
  assert_eq!(collect_all(&four_all_tie, 0), vec![100, 200]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn composite_trigger_single_job_enforces_shared_overlap_max_runs_and_exclusion() {
  use cordis_core::Context;
  use cordis_timer::{DrainOutcome, JobOptions, OrTrigger, OverlapPolicy, TimerSchedule, TimerService};
  use std::time::Duration;

  let (root, timer) = (Context::new(), TimerService);
  let runs = Arc::new(AtomicU64::new(0));
  let r = Arc::clone(&runs);

  let step_100 = CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.map_or(ctx.now_ms + 100, |l| l + 100)));
  let step_150 = CustomTrigger::from_fn(|ctx| Some(ctx.last_scheduled_ms.map_or(ctx.now_ms + 150, |l| l + 150)));
  let combined = OrTrigger::new([step_100, step_150]);

  let handle = timer
    .schedule_in(&root, TimerSchedule::Custom(combined.into_custom()), JobOptions::new().with_name("composite-shared").with_overlap(OverlapPolicy::Skip).with_max_runs(3), move || {
      let r = Arc::clone(&r);
      async move {
        r.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  for _ in 0..6 {
    tokio::time::advance(Duration::from_millis(100)).await;
    tokio::task::yield_now().await;
  }
  assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
  assert_eq!(runs.load(Ordering::SeqCst), 3);
  assert!(!handle.is_active());
  assert!(!handle.is_cancelled());
  root.fiber().dispose().await.unwrap();
}

#[test]
fn cron_schedule_trigger_includes_exact_start_at_boundary_and_epoch_zero() {
  use cordis_timer::CronSchedule;

  let cron = CronSchedule::parse("0 * * * * *").unwrap();

  // Exact matching boundary on initial evaluation fires at now_ms rather than skipping an interval.
  assert_eq!(cron.next_fire_ms(&TriggerContext::initial(60_000)), Some(60_000));
  // Subsequent evaluation with last_scheduled_ms advances strictly to the next interval.
  assert_eq!(cron.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(60_000), ..TriggerContext::initial(60_000) }), Some(120_000));
  // 1ms past the boundary advances to the next matching minute.
  assert_eq!(cron.next_fire_ms(&TriggerContext::initial(60_001)), Some(120_000));

  // Epoch 0 edge case: no underflow and no double-match on subsequent evaluation.
  assert_eq!(cron.next_fire_ms(&TriggerContext::initial(0)), Some(0));
  assert_eq!(cron.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(0), ..TriggerContext::initial(0) }), Some(60_000));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn cron_schedule_custom_trigger_matches_timer_schedule_cron_start_at_boundary() {
  use crate::common::clock_now_ms;
  use cordis_core::Context;
  use cordis_timer::{CronSchedule, JobOptions, TimerSchedule, TimerService};

  let (root, timer) = (Context::new(), TimerService);
  let now_ms = clock_now_ms(&root, &timer);
  // Pick a future exact minute boundary as start_at_ms.
  let start_at_ms = ((now_ms / 60_000) + 2) * 60_000;
  let cron = CronSchedule::parse("0 * * * * *").unwrap();

  let h_cron = timer.schedule_in(&root, TimerSchedule::Cron(cron.clone()), JobOptions::new().with_start_at_ms(start_at_ms), || async {}).unwrap();
  let h_custom = timer.schedule_in(&root, TimerSchedule::Custom(cron.into_custom()), JobOptions::new().with_start_at_ms(start_at_ms), || async {}).unwrap();

  assert_eq!(h_cron.next_run(), Some(start_at_ms));
  assert_eq!(h_custom.next_run(), Some(start_at_ms));

  h_cron.cancel();
  h_custom.cancel();
  root.fiber().dispose().await.unwrap();
}

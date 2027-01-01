#[cfg(feature = "cron-tz")]
use crate::common::day_of_year_from_epoch_days;
use crate::common::utc_ms;
#[cfg(not(target_arch = "wasm32"))]
use crate::common::{clock_now_ms, yield_n};
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::Context;
use cordis_timer::{CronSchedule, ExclusionCalendar, MAX_CALENDAR_CRON_RULES, MAX_CALENDAR_DAILY_WINDOWS, MAX_CALENDAR_HOLIDAYS, MAX_CALENDAR_RANGES, MAX_CALENDAR_SKIP_ITERATIONS};
#[cfg(feature = "cron-tz")]
use cordis_timer::{CronTimeZone, DstRule, DstTransition};
#[cfg(not(target_arch = "wasm32"))]
use cordis_timer::{JobOptions, MisfirePolicy, TimerSchedule, TimerService};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

#[test]
fn calendar_validation_and_limits() {
  let assert_cal_err = |res: Result<ExclusionCalendar, cordis_timer::CalendarError>, expected: &str| {
    let err = res.expect_err(&format!("expected CalendarError containing {expected:?}")).to_string();
    assert!(err.contains(expected), "expected CalendarError containing {expected:?}, got: {err}");
  };

  assert_cal_err(ExclusionCalendar::new().exclude_date(2026, 2, 29), "invalid calendar date 2026-02-29");
  assert_cal_err(ExclusionCalendar::new().exclude_date(2026, 13, 1), "invalid calendar date 2026-13-01");
  assert!(ExclusionCalendar::new().exclude_date(2024, 2, 29).is_ok());

  assert_cal_err(ExclusionCalendar::new().exclude_daily_window(86_400, 86_401), "out of range");
  assert_cal_err(ExclusionCalendar::new().exclude_daily_window(3600, 3600), "cannot be empty");
  assert!(ExclusionCalendar::new().exclude_daily_window(22 * 3600, 6 * 3600).is_ok());

  assert_cal_err(ExclusionCalendar::new().exclude_range_ms(1000, 1000), "must have start_ms < end_ms");
  assert_cal_err(ExclusionCalendar::new().exclude_range_ms(2000, 1000), "must have start_ms < end_ms");

  assert_cal_err(ExclusionCalendar::new().with_excluded_weekdays_mask(0x80), "invalid weekday bitmask");
  assert_cal_err(ExclusionCalendar::new().exclude_weekday(7), "weekday 7 out of range");
  assert_cal_err(ExclusionCalendar::new().with_utc_offset_secs(90_000), "offset");

  // Hard cap: holidays
  let mut cal = ExclusionCalendar::new();
  for i in 0..MAX_CALENDAR_HOLIDAYS {
    cal = cal.exclude_epoch_day(20_000 + i as i64).unwrap();
  }
  assert_cal_err(cal.exclude_date(2099, 12, 31), "holiday count exceeds maximum");

  // Hard cap: daily windows (non-overlapping 60s windows)
  let mut cal = ExclusionCalendar::new();
  for i in 0..MAX_CALENDAR_DAILY_WINDOWS {
    let s = (i as u32) * 120;
    cal = cal.exclude_daily_window(s, s + 60).unwrap();
  }
  assert_cal_err(cal.exclude_daily_window(80_000, 80_060), "daily window count");

  // Hard cap: maintenance ranges
  let mut cal = ExclusionCalendar::new();
  for i in 0..MAX_CALENDAR_RANGES {
    let s = (i as i64) * 10_000;
    cal = cal.exclude_range_ms(s, s + 5_000).unwrap();
  }
  assert_cal_err(cal.exclude_range_ms(99_999_000, 99_999_500), "maintenance range count");

  // Hard cap: cron rules
  let mut cal = ExclusionCalendar::new();
  for i in 0..MAX_CALENDAR_CRON_RULES {
    let sched = CronSchedule::parse(&format!("0 {i} * * *")).unwrap();
    cal = cal.exclude_cron(sched).unwrap();
  }
  assert_cal_err(cal.exclude_cron(CronSchedule::parse("0 23 * * *").unwrap()), "cron exclusion rule count exceeds maximum");
}

#[test]
fn calendar_serde_postcard_roundtrip_and_normalization() {
  let cal = ExclusionCalendar::new()
    .exclude_weekends()
    .exclude_date(2026, 12, 25)
    .unwrap()
    .exclude_date(2026, 1, 1)
    .unwrap()
    .exclude_date(2026, 12, 25)
    .unwrap() // duplicate holiday deduped
    .exclude_daily_window(22 * 3600, 6 * 3600)
    .unwrap() // midnight wrap -> [0, 21600) + [79200, 86400)
    .exclude_daily_window(5 * 3600, 7 * 3600)
    .unwrap() // merges into [0, 25200)
    .exclude_range_ms(utc_ms(2026, 6, 1, 10, 0, 0), utc_ms(2026, 6, 1, 12, 0, 0))
    .unwrap()
    .exclude_range_ms(utc_ms(2026, 6, 1, 11, 0, 0), utc_ms(2026, 6, 1, 13, 0, 0))
    .unwrap() // merges into [10:00, 13:00)
    .exclude_cron(CronSchedule::parse("0 0 12 * * *").unwrap())
    .unwrap()
    .with_utc_offset_secs(9 * 3600)
    .unwrap();

  assert_eq!(cal.holidays().len(), 2);
  assert_eq!(cal.daily_windows(), &[(0, 7 * 3600), (22 * 3600, 86_400)]);
  assert_eq!(cal.ranges_ms(), &[(utc_ms(2026, 6, 1, 10, 0, 0), utc_ms(2026, 6, 1, 13, 0, 0))]);
  assert_eq!(cal.utc_offset_secs(), 9 * 3600);

  let wire = postcard::to_allocvec(&cal).unwrap();
  let rt: ExclusionCalendar = postcard::from_bytes(&wire).unwrap();
  assert_eq!(rt, cal);
  assert!(rt.validate().is_ok());
}

#[test]
fn calendar_skip_jumping_weekends_holidays_overnight_and_cron_rules() {
  // 2026-01-01 is Thursday, 2026-01-02 is Friday, 2026-01-03 Sat, 2026-01-04 Sun, 2026-01-05 Mon
  let cal = ExclusionCalendar::new()
    .exclude_weekends()
    .exclude_date(2026, 1, 2)
    .unwrap()
    .exclude_daily_window(22 * 3600, 6 * 3600)
    .unwrap()
    .exclude_cron(CronSchedule::parse("0 0 12 * * *").unwrap())
    .unwrap();

  // Thursday 2026-01-01 21:59:59 is allowed
  assert!(!cal.is_excluded_ms(utc_ms(2026, 1, 1, 21, 59, 59)));
  // Thursday 22:00:00 -> overnight blackout until Fri 06:00 -> Fri is holiday -> Sat/Sun weekend -> Mon 00:00..06:00 blackout -> Mon 2026-01-05 06:00:00!
  let start = utc_ms(2026, 1, 1, 22, 0, 0);
  let expected = utc_ms(2026, 1, 5, 6, 0, 0);
  assert_eq!(cal.next_allowed_ms(start, None), Some(expected));

  // 1-second interval starting at Thu 22:00:00 jumps straight across Fri+Sat+Sun+Mon morning in bounded iterations while preserving 1s phase!
  assert_eq!(cal.next_allowed_every_ms(start, 1_000, None), Some(expected));

  // Multi-week contiguous holiday run (30 days) crossed by 1s interval in O(log N)
  let mut long_cal = ExclusionCalendar::new();
  for d in 1..=30 {
    long_cal = long_cal.exclude_date(2026, 3, d).unwrap();
  }
  assert_eq!(long_cal.next_allowed_every_ms(utc_ms(2026, 3, 1, 0, 0, 0), 1_000, None), Some(utc_ms(2026, 3, 31, 0, 0, 0)));

  // Cron rule exclusion at 12:00:00 skips noon and lands on 13:00:00 for hourly cron
  let hourly = CronSchedule::parse("0 0 * * * *").unwrap();
  assert_eq!(cal.next_allowed_cron_ms(&hourly, utc_ms(2026, 1, 5, 11, 0, 0), None), Some(utc_ms(2026, 1, 5, 13, 0, 0)));
}

#[test]
fn calendar_bounded_exhaustion_all_excluded_and_iteration_cap() {
  let all_weekdays = ExclusionCalendar::new().with_excluded_weekdays_mask(0x7F).unwrap();
  assert!(all_weekdays.validate().is_ok());
  assert_eq!(all_weekdays.next_allowed_ms(utc_ms(2026, 1, 1, 0, 0, 0), None), None);
  assert_eq!(all_weekdays.next_allowed_every_ms(utc_ms(2026, 1, 1, 0, 0, 0), 1_000, None), None);

  let full_day = ExclusionCalendar::new().exclude_daily_window(0, 86_400).unwrap();
  assert!(full_day.validate().is_ok());
  assert_eq!(full_day.next_allowed_ms(utc_ms(2026, 1, 1, 12, 0, 0), None), None);

  // Iteration-cap exhaustion: > MAX_CALENDAR_SKIP_ITERATIONS disjoint ranges each hitting an interval tick
  let base = utc_ms(2026, 5, 1, 0, 0, 0);
  let mut cal = ExclusionCalendar::new();
  for i in 0..=(MAX_CALENDAR_SKIP_ITERATIONS + 10) {
    let s = base + (i as i64) * 10_000;
    cal = cal.exclude_range_ms(s, s + 2_000).unwrap();
  }
  assert_eq!(cal.next_allowed_every_ms(base, 10_000, None), None);
}

#[test]
fn calendar_utc_offset_evaluation() {
  // UTC+9: 2026-01-01 15:00:00 UTC is 2026-01-02 00:00:00 +09:00
  let cal = ExclusionCalendar::new().with_utc_offset_secs(9 * 3600).unwrap().exclude_date(2026, 1, 2).unwrap();
  assert!(!cal.is_excluded_ms(utc_ms(2026, 1, 1, 14, 59, 59)));
  assert!(cal.is_excluded_ms(utc_ms(2026, 1, 1, 15, 0, 0)));
  assert_eq!(cal.next_allowed_ms(utc_ms(2026, 1, 1, 15, 0, 0), None), Some(utc_ms(2026, 1, 2, 15, 0, 0)));
}

#[cfg(feature = "cron-tz")]
#[test]
fn calendar_iana_timezone_dst_handling() {
  // America/New_York spring forward: 2026-03-08 02:00 EST -> 03:00 EDT (23-hour day)
  // Exclude 2026-03-08 in America/New_York
  let tz = CronTimeZone::parse("America/New_York").unwrap();
  let cal = ExclusionCalendar::new().with_timezone(tz).unwrap().exclude_date(2026, 3, 8).unwrap();

  // 2026-03-08 04:59:59 UTC is 2026-03-07 23:59:59 EST -> allowed
  assert!(!cal.is_excluded_ms(utc_ms(2026, 3, 8, 4, 59, 59)));
  // 2026-03-08 05:00:00 UTC is 2026-03-08 00:00:00 EST -> excluded
  assert!(cal.is_excluded_ms(utc_ms(2026, 3, 8, 5, 0, 0)));
  // Holiday ends at 2026-03-09 00:00:00 EDT = 2026-03-09 04:00:00 UTC (23 hours later!)
  assert_eq!(cal.next_allowed_ms(utc_ms(2026, 3, 8, 5, 0, 0), None), Some(utc_ms(2026, 3, 9, 4, 0, 0)));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn every_job_skips_range_preserves_max_runs_and_matches_next_runs() {
  let ctx = Context::new();
  let timer = TimerService;

  let base_ms = clock_now_ms(&ctx, &timer);
  let t0 = tokio::time::Instant::now();
  // Align start_at to base_ms + 1_000; exclude [start + 500, start + 3_500)
  let start_ms = base_ms + 1_000;
  let excl_start = start_ms + 500;
  let excl_end = start_ms + 3_500;
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(excl_start, excl_end).unwrap());

  let fires = Arc::new(Mutex::new(Vec::<i64>::new()));
  let fires_cb = Arc::clone(&fires);
  let opts = JobOptions::new().with_start_at_ms(start_ms).with_max_runs(3).with_exclusion_calendar(Arc::clone(&cal));
  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Every(Duration::from_secs(1)), opts, move || {
      let fires_cb = Arc::clone(&fires_cb);
      async move {
        fires_cb.lock().unwrap().push(base_ms + t0.elapsed().as_millis() as i64);
      }
    })
    .unwrap();

  assert_eq!(handle.exclusion_calendar().as_deref(), Some(cal.as_ref()));

  // Preview next_runs(5) should be capped by max_runs=3 and skip the excluded range:
  // Run 1: start_ms (allowed)
  // Candidate 2: start_ms + 1000 (excluded), +2000 (excluded), +3000 (excluded) -> jumps to start_ms + 4000 (allowed)
  // Candidate 3: start_ms + 5000 (allowed)
  let preview = handle.next_runs(5);
  assert_eq!(preview, vec![start_ms, start_ms + 4_000, start_ms + 5_000]);

  // Phase 1: advance to start_ms -> run 1 fires.
  tokio::time::advance(Duration::from_millis(1_000)).await;
  yield_n(6).await;
  assert_eq!(handle.runs(), 1);
  assert_eq!(*fires.lock().unwrap(), vec![start_ms]);

  // Phase 2: advance across [excl_start, excl_end) up to start_ms + 3_999 -> zero fires during blackout.
  tokio::time::advance(Duration::from_millis(3_999)).await;
  yield_n(6).await;
  assert_eq!(handle.runs(), 1);
  assert_eq!(*fires.lock().unwrap(), vec![start_ms]);

  // Phase 3: advance to start_ms + 5_000 -> runs 2 and 3 fire at exact preview timestamps.
  tokio::time::advance(Duration::from_millis(1)).await;
  yield_n(6).await;
  assert_eq!(handle.runs(), 2);
  tokio::time::advance(Duration::from_millis(1_000)).await;
  yield_n(6).await;

  assert_eq!(handle.runs(), 3);
  assert!(!handle.is_active());
  assert_eq!(*fires.lock().unwrap(), preview);
  handle.cancel();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn cron_job_skips_range_and_matches_next_runs_parity() {
  let ctx = Context::new();
  let timer = TimerService;

  let base_ms = clock_now_ms(&ctx, &timer);
  let t0 = tokio::time::Instant::now();
  // Align to next whole second + 2s
  let start_ms = ((base_ms / 1_000) + 2) * 1_000;
  // Exclude [start_ms + 1_000, start_ms + 4_000) -> skips +1s, +2s, +3s
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(start_ms + 1_000, start_ms + 4_000).unwrap());

  let fires = Arc::new(Mutex::new(Vec::<i64>::new()));
  let fires_cb = Arc::clone(&fires);
  let sched = CronSchedule::parse("* * * * * *").unwrap();
  let opts = JobOptions::new().with_start_at_ms(start_ms).with_max_runs(3).with_exclusion_calendar(Arc::clone(&cal));
  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Cron(sched), opts, move || {
      let fires_cb = Arc::clone(&fires_cb);
      async move {
        fires_cb.lock().unwrap().push(base_ms + t0.elapsed().as_millis() as i64);
      }
    })
    .unwrap();

  let preview = handle.next_runs(5);
  assert_eq!(preview, vec![start_ms, start_ms + 4_000, start_ms + 5_000]);

  // Phase 1: advance to start_ms -> run 1 fires.
  tokio::time::advance(Duration::from_millis((start_ms - base_ms) as u64)).await;
  yield_n(6).await;
  assert_eq!(handle.runs(), 1);
  assert_eq!(*fires.lock().unwrap(), vec![start_ms]);

  // Phase 2: advance across [start_ms + 1_000, start_ms + 4_000) up to start_ms + 3_999 -> zero fires.
  tokio::time::advance(Duration::from_millis(3_999)).await;
  yield_n(6).await;
  assert_eq!(handle.runs(), 1);
  assert_eq!(*fires.lock().unwrap(), vec![start_ms]);

  // Phase 3: advance to start_ms + 4_000 and + 5_000 -> runs 2 and 3 fire at exact preview timestamps.
  tokio::time::advance(Duration::from_millis(1)).await;
  yield_n(6).await;
  assert_eq!(handle.runs(), 2);
  tokio::time::advance(Duration::from_millis(1_000)).await;
  yield_n(6).await;

  assert_eq!(handle.runs(), 3);
  assert!(!handle.is_active());
  assert_eq!(*fires.lock().unwrap(), preview);
  handle.cancel();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn oneshot_after_skips_excluded_window() {
  let ctx = Context::new();
  let timer = TimerService;

  let base_ms = clock_now_ms(&ctx, &timer);
  let excl_start = base_ms + 500;
  let excl_end = base_ms + 3_000;
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(excl_start, excl_end).unwrap());

  let fired = Arc::new(AtomicUsize::new(0));
  let fired_cb = Arc::clone(&fired);
  let opts = JobOptions::new().with_exclusion_calendar(Arc::clone(&cal));
  let handle = timer
    .schedule_in(&ctx, TimerSchedule::After(Duration::from_secs(1)), opts, move || {
      let fired_cb = Arc::clone(&fired_cb);
      async move {
        fired_cb.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  // Target was base_ms + 1_000 (excluded) -> jumped to excl_end
  assert_eq!(handle.next_run(), Some(excl_end));

  // Advance to base_ms + 2_000 (still inside excluded window): must not have fired
  tokio::time::advance(Duration::from_secs(2)).await;
  yield_n(6).await;
  assert_eq!(fired.load(Ordering::SeqCst), 0);

  // Advance past excl_end: must fire
  tokio::time::advance(Duration::from_secs(2)).await;
  yield_n(6).await;
  assert_eq!(fired.load(Ordering::SeqCst), 1);
  handle.cancel();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn jitter_clamped_before_excluded_window_start() {
  let ctx = Context::new();
  let timer = TimerService;

  let base_ms = clock_now_ms(&ctx, &timer);
  // Target at base_ms + 1_000, exclusion starts at base_ms + 1_200, jitter is 5_000ms!
  // Jitter MUST be clamped to < 200ms so it never enters [base_ms + 1_200, base_ms + 10_000).
  let start_ms = base_ms + 1_000;
  let excl_start = base_ms + 1_200;
  let excl_end = base_ms + 10_000;
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(excl_start, excl_end).unwrap());

  let fired = Arc::new(AtomicUsize::new(0));
  let mut handles = Vec::new();
  for _ in 0..16 {
    let fired_cb = Arc::clone(&fired);
    let opts = JobOptions::new().with_start_at_ms(start_ms).with_jitter(Duration::from_secs(5)).with_exclusion_calendar(Arc::clone(&cal));
    handles.push(
      timer
        .schedule_in(&ctx, TimerSchedule::After(Duration::from_millis(100)), opts, move || {
          let fired_cb = Arc::clone(&fired_cb);
          async move {
            fired_cb.fetch_add(1, Ordering::SeqCst);
          }
        })
        .unwrap(),
    );
  }

  yield_n(4).await;
  // Advance to base_ms + 1_199ms: ALL 16 jobs must have fired before excl_start!
  tokio::time::advance(Duration::from_millis(1_199)).await;
  yield_n(8).await;
  assert_eq!(fired.load(Ordering::SeqCst), 16, "all jittered jobs must fire before exclusion start");
  for h in handles {
    h.cancel();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn misfire_policies_never_dispatch_inside_excluded_window() {
  for policy in [MisfirePolicy::Delay, MisfirePolicy::Skip, MisfirePolicy::Burst, MisfirePolicy::FireOnceNow] {
    let ctx = Context::new();
    let timer = TimerService;

    let base_ms = clock_now_ms(&ctx, &timer);
    let start_ms = base_ms + 1_000;
    // Exclude [start_ms + 1_500, start_ms + 6_500).
    // First run at start_ms blocks on a Notify until we release it inside the excluded window!
    let excl_start = start_ms + 1_500;
    let excl_end = start_ms + 6_500;
    let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(excl_start, excl_end).unwrap());

    let runs = Arc::new(AtomicUsize::new(0));
    let runs_cb = Arc::clone(&runs);
    let gate = Arc::new(tokio::sync::Notify::new());
    let gate_cb = Arc::clone(&gate);

    let opts = JobOptions::new().with_start_at_ms(start_ms).with_misfire(policy).with_max_runs(3).with_exclusion_calendar(Arc::clone(&cal));
    let handle = timer
      .schedule_in(&ctx, TimerSchedule::Every(Duration::from_secs(1)), opts, move || {
        let runs_cb = Arc::clone(&runs_cb);
        let gate_cb = Arc::clone(&gate_cb);
        async move {
          let n = runs_cb.fetch_add(1, Ordering::SeqCst);
          if n == 0 {
            gate_cb.notified().await;
          }
        }
      })
      .unwrap();

    // Advance to start_ms + 100ms -> run 1 starts at start_ms and waits on gate
    tokio::time::advance(Duration::from_millis(1_100)).await;
    yield_n(6).await;
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // Advance into the excluded window (start_ms + 2_000), then release gate so run 1 finishes inside the blackout
    tokio::time::advance(Duration::from_millis(1_900)).await;
    yield_n(4).await;
    gate.notify_one();
    yield_n(8).await;

    // Advance to start_ms + 6_000 (still inside excluded window [start_ms + 1_500, start_ms + 6_500)):
    // Misfires occurred while run 1 was blocked, but NO run may start inside the excluded window!
    for _ in 0..30 {
      tokio::time::advance(Duration::from_millis(100)).await;
      yield_n(4).await;
    }
    assert_eq!(runs.load(Ordering::SeqCst), 1, "policy {policy:?} dispatched inside excluded window");

    // Advance past excl_end so remaining runs complete
    for _ in 0..60 {
      tokio::time::advance(Duration::from_millis(100)).await;
      yield_n(4).await;
    }
    assert_eq!(runs.load(Ordering::SeqCst), 3, "policy {policy:?} did not complete max_runs after exclusion");
    assert!(!handle.is_active());
    handle.cancel();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn all_excluded_calendar_stops_jobs_cleanly_without_hanging() {
  let ctx = Context::new();
  let timer = TimerService;

  let all_excl = Arc::new(ExclusionCalendar::new().with_excluded_weekdays_mask(0x7F).unwrap());
  let fired = Arc::new(AtomicUsize::new(0));

  let f1 = Arc::clone(&fired);
  let h_after = timer
    .schedule_in(&ctx, TimerSchedule::After(Duration::from_secs(1)), JobOptions::new().with_exclusion_calendar(Arc::clone(&all_excl)), move || {
      let f1 = Arc::clone(&f1);
      async move {
        f1.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  assert!(!h_after.is_active());
  assert_eq!(h_after.next_run(), None);
  assert!(h_after.next_runs(5).is_empty());

  let f2 = Arc::clone(&fired);
  let h_every = timer
    .schedule_in(&ctx, TimerSchedule::Every(Duration::from_secs(1)), JobOptions::new().with_exclusion_calendar(Arc::clone(&all_excl)), move || {
      let f2 = Arc::clone(&f2);
      async move {
        f2.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  assert!(!h_every.is_active());
  assert_eq!(h_every.next_run(), None);

  let f3 = Arc::clone(&fired);
  let h_cron = timer
    .schedule_in(&ctx, TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap()), JobOptions::new().with_exclusion_calendar(all_excl), move || {
      let f3 = Arc::clone(&f3);
      async move {
        f3.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  assert!(!h_cron.is_active());
  assert_eq!(h_cron.next_run(), None);

  assert_eq!(fired.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "cron-tz")]
#[test]
fn calendar_dst_spring_forward_gaps_midnight_transitions_and_fall_back() {
  // 1. America/New_York spring-forward: 2026-03-08 02:00 EST -> 03:00 EDT (07:00:00Z).
  // Daily blackout [01:00, 02:30) ends inside the nonexistent gap -> snaps to 03:00 EDT (07:00:00Z), not 07:30Z.
  let ny = CronTimeZone::parse("America/New_York").unwrap();
  let ny_gap = ExclusionCalendar::new().with_timezone(ny.clone()).unwrap().exclude_daily_window(3600, 2 * 3600 + 1800).unwrap();
  assert_eq!(ny_gap.next_allowed_ms(utc_ms(2026, 3, 8, 6, 0, 0), None), Some(utc_ms(2026, 3, 8, 7, 0, 0)));

  // 2. America/Santiago midnight spring-forward: 2026-09-06 00:00 -04 -> 01:00 -03 (04:00:00Z).
  // Excluding 2026-09-05 (Saturday) ends at 2026-09-06 00:00 (gap) -> snaps to 2026-09-06 04:00:00Z.
  let scl = CronTimeZone::parse("America/Santiago").unwrap();
  let scl_hol = ExclusionCalendar::new().with_timezone(scl.clone()).unwrap().exclude_date(2026, 9, 5).unwrap();
  assert_eq!(scl_hol.next_allowed_ms(utc_ms(2026, 9, 5, 12, 0, 0), None), Some(utc_ms(2026, 9, 6, 4, 0, 0)));
  let scl_sat = ExclusionCalendar::new().with_timezone(scl).unwrap().exclude_weekday(6).unwrap();
  assert_eq!(scl_sat.next_allowed_ms(utc_ms(2026, 9, 5, 12, 0, 0), None), Some(utc_ms(2026, 9, 6, 4, 0, 0)));

  // 3. Africa/Cairo midnight spring-forward: 2026-04-24 00:00 EET -> 01:00 EEST (2026-04-23 22:00:00Z).
  let cairo = CronTimeZone::parse("Africa/Cairo").unwrap();
  let cairo_hol = ExclusionCalendar::new().with_timezone(cairo).unwrap().exclude_date(2026, 4, 23).unwrap();
  assert_eq!(cairo_hol.next_allowed_ms(utc_ms(2026, 4, 23, 12, 0, 0), None), Some(utc_ms(2026, 4, 23, 22, 0, 0)));

  // 4. America/New_York fall-back: 2026-11-01 02:00 EDT -> 01:00 EST (06:00:00Z).
  // Daily blackout [00:30, 01:30): at first 01:00 EDT (05:00Z) ends at first 01:30 EDT (05:30Z);
  // at second 01:00 EST (06:00Z) ends at second 01:30 EST (06:30Z).
  let ny_fold = ExclusionCalendar::new().with_timezone(ny.clone()).unwrap().exclude_daily_window(1800, 5400).unwrap();
  assert_eq!(ny_fold.next_allowed_ms(utc_ms(2026, 11, 1, 5, 0, 0), None), Some(utc_ms(2026, 11, 1, 5, 30, 0)));
  assert_eq!(ny_fold.next_allowed_ms(utc_ms(2026, 11, 1, 6, 0, 0), None), Some(utc_ms(2026, 11, 1, 6, 30, 0)));

  // 25-hour holiday on fall-back day: 2026-11-01 00:00 EDT (04:00Z) -> 2026-11-02 00:00 EST (05:00Z).
  let ny_hol = ExclusionCalendar::new().with_timezone(ny).unwrap().exclude_date(2026, 11, 1).unwrap();
  assert_eq!(ny_hol.next_allowed_ms(utc_ms(2026, 11, 1, 4, 0, 0), None), Some(utc_ms(2026, 11, 2, 5, 0, 0)));
}

#[cfg(feature = "cron-tz")]
#[test]
fn calendar_dst_fall_back_exclusion_end_clamping() {
  // America/New_York fall-back: 2026-11-01 02:00 EDT -> 01:00 EST at 06:00:00Z.
  let ny = CronTimeZone::parse("America/New_York").unwrap();
  let s1_ny = utc_ms(2026, 11, 1, 6, 0, 0);
  let ts_0145_edt = utc_ms(2026, 11, 1, 5, 45, 0);
  let every_15m = CronSchedule::parse("0 */15 * * * *").unwrap();
  let every_15m_ms = 15 * 60 * 1_000;

  // 1. Window [01:30, 02:30) extends past fall-back: 01:00..01:30 EST (06:00Z..06:30Z) is allowed.
  let win_0130_0230 = ExclusionCalendar::new().with_timezone(ny.clone()).unwrap().exclude_daily_window(3600 + 1800, 2 * 3600 + 1800).unwrap();
  assert_eq!(win_0130_0230.exclusion_end_ms(ts_0145_edt), Some(s1_ny));
  assert_eq!(win_0130_0230.next_allowed_ms(ts_0145_edt, None), Some(s1_ny));
  assert_eq!(win_0130_0230.next_allowed_every_ms(ts_0145_edt, every_15m_ms, None), Some(s1_ny));
  assert_eq!(win_0130_0230.next_allowed_cron_ms(&every_15m, utc_ms(2026, 11, 1, 5, 30, 0), None), Some(s1_ny));
  // After landing at 01:00 EST (06:00Z), the next exclusion begins at 01:30 EST (06:30Z), which then skips to 02:30 EST (07:30Z).
  assert_eq!(win_0130_0230.next_exclusion_start_after(s1_ny, utc_ms(2026, 11, 1, 8, 0, 0)), Some(utc_ms(2026, 11, 1, 6, 30, 0)));
  assert_eq!(win_0130_0230.next_allowed_ms(utc_ms(2026, 11, 1, 6, 30, 0), None), Some(utc_ms(2026, 11, 1, 7, 30, 0)));

  // 2. Window [01:30, 02:00) ends at exact fall-back instant: must clamp to 06:00Z instead of overshooting to 02:00 EST (07:00Z).
  let win_0130_0200 = ExclusionCalendar::new().with_timezone(ny.clone()).unwrap().exclude_daily_window(3600 + 1800, 2 * 3600).unwrap();
  assert_eq!(win_0130_0200.exclusion_end_ms(ts_0145_edt), Some(s1_ny));
  assert_eq!(win_0130_0200.next_allowed_ms(ts_0145_edt, None), Some(s1_ny));
  assert_eq!(win_0130_0200.next_allowed_every_ms(ts_0145_edt, every_15m_ms, None), Some(s1_ny));
  assert_eq!(win_0130_0200.next_allowed_cron_ms(&every_15m, utc_ms(2026, 11, 1, 5, 30, 0), None), Some(s1_ny));
  assert_eq!(win_0130_0200.next_exclusion_start_after(s1_ny, utc_ms(2026, 11, 1, 8, 0, 0)), Some(utc_ms(2026, 11, 1, 6, 30, 0)));

  // 3. Window [00:00, 02:30) remains active after fall-back: exclusion_end_ms clamps to s1_ny and skip_excluded_loop advances to 02:30 EST (07:30Z).
  let win_0000_0230 = ExclusionCalendar::new().with_timezone(ny.clone()).unwrap().exclude_daily_window(0, 2 * 3600 + 1800).unwrap();
  assert_eq!(win_0000_0230.exclusion_end_ms(ts_0145_edt), Some(s1_ny));
  assert_eq!(win_0000_0230.next_allowed_ms(ts_0145_edt, None), Some(utc_ms(2026, 11, 1, 7, 30, 0)));
  assert_eq!(win_0000_0230.next_allowed_every_ms(ts_0145_edt, every_15m_ms, None), Some(utc_ms(2026, 11, 1, 7, 30, 0)));
  assert_eq!(win_0000_0230.next_allowed_cron_ms(&every_15m, utc_ms(2026, 11, 1, 5, 30, 0), None), Some(utc_ms(2026, 11, 1, 7, 30, 0)));

  // 4. Window [02:00, 03:00): next_exclusion_start_after must NOT clamp early to 01:00 EST (06:00Z); it starts at 02:00 EST (07:00Z).
  let win_0200_0300 = ExclusionCalendar::new().with_timezone(ny).unwrap().exclude_daily_window(2 * 3600, 3 * 3600).unwrap();
  assert_eq!(win_0200_0300.next_exclusion_start_after(utc_ms(2026, 11, 1, 5, 30, 0), utc_ms(2026, 11, 1, 8, 0, 0)), Some(utc_ms(2026, 11, 1, 7, 0, 0)));

  // 5. Midnight-crossing fall-back stepping back into previous allowed day:
  // 2026-11-01 (Sun) 00:30 +01 -> 2026-10-31 (Sat) 23:30 +00 at 2026-10-31 23:30:00Z.
  let midnight_rule =
    DstRule::new(0, 3600, DstTransition::MonthWeekDay { month: 3, week: 2, weekday: 0, time_secs: 2 * 3600 }, DstTransition::MonthWeekDay { month: 11, week: 1, weekday: 0, time_secs: 1800 }).unwrap();
  let midnight_tz = CronTimeZone::dst(midnight_rule);
  let s1_mid = utc_ms(2026, 10, 31, 23, 30, 0);
  let ts_sun_first_pass = utc_ms(2026, 10, 31, 23, 15, 0); // 2026-11-01 00:15 +01 (Sunday)

  // Excluded weekday Sunday (0): clamps to Saturday 23:30 +00 (allowed), then next exclusion starts at Sunday 00:00 +00 (2026-11-01 00:00Z).
  let mid_sun = ExclusionCalendar::new().with_timezone(midnight_tz.clone()).unwrap().exclude_weekday(0).unwrap();
  assert_eq!(mid_sun.exclusion_end_ms(ts_sun_first_pass), Some(s1_mid));
  assert_eq!(mid_sun.next_allowed_ms(ts_sun_first_pass, None), Some(s1_mid));
  assert_eq!(mid_sun.next_allowed_every_ms(ts_sun_first_pass, every_15m_ms, None), Some(s1_mid));
  assert_eq!(mid_sun.next_allowed_cron_ms(&every_15m, utc_ms(2026, 10, 31, 23, 0, 0), None), Some(s1_mid));
  assert_eq!(mid_sun.next_exclusion_start_after(s1_mid, utc_ms(2026, 11, 1, 2, 0, 0)), Some(utc_ms(2026, 11, 1, 0, 0, 0)));

  // Excluded holiday 2026-11-01: clamps to 2026-10-31 23:30 +00 (allowed), then next exclusion starts at 2026-11-01 00:00 +00.
  let mid_hol = ExclusionCalendar::new().with_timezone(midnight_tz.clone()).unwrap().exclude_date(2026, 11, 1).unwrap();
  assert_eq!(mid_hol.exclusion_end_ms(ts_sun_first_pass), Some(s1_mid));
  assert_eq!(mid_hol.next_allowed_ms(ts_sun_first_pass, None), Some(s1_mid));
  assert_eq!(mid_hol.next_allowed_every_ms(ts_sun_first_pass, every_15m_ms, None), Some(s1_mid));
  assert_eq!(mid_hol.next_allowed_cron_ms(&every_15m, utc_ms(2026, 10, 31, 23, 0, 0), None), Some(s1_mid));
  assert_eq!(mid_hol.next_exclusion_start_after(s1_mid, utc_ms(2026, 11, 1, 2, 0, 0)), Some(utc_ms(2026, 11, 1, 0, 0, 0)));

  // Both Saturday and Sunday excluded: clamps to s1_mid and re-evaluates in post-transition segment to Monday 2026-11-02 00:00:00Z.
  let mid_wknd = ExclusionCalendar::new().with_timezone(midnight_tz).unwrap().exclude_weekends();
  assert_eq!(mid_wknd.next_allowed_ms(ts_sun_first_pass, None), Some(utc_ms(2026, 11, 2, 0, 0, 0)));
}

#[test]
fn calendar_next_exclusion_start_after_non_range_and_dst_branches() {
  let limit = utc_ms(2026, 1, 15, 0, 0, 0);
  // Daily window branch
  let daily = ExclusionCalendar::new().exclude_daily_window(14 * 3600, 16 * 3600).unwrap();
  assert_eq!(daily.next_exclusion_start_after(utc_ms(2026, 1, 5, 10, 0, 0), limit), Some(utc_ms(2026, 1, 5, 14, 0, 0)));
  // Excluded weekday branch (2026-01-05 is Monday -> Saturday 2026-01-10)
  let wknd = ExclusionCalendar::new().exclude_weekends();
  assert_eq!(wknd.next_exclusion_start_after(utc_ms(2026, 1, 5, 10, 0, 0), limit), Some(utc_ms(2026, 1, 10, 0, 0, 0)));
  // Holiday branch
  let hol = ExclusionCalendar::new().exclude_date(2026, 1, 8).unwrap();
  assert_eq!(hol.next_exclusion_start_after(utc_ms(2026, 1, 5, 10, 0, 0), limit), Some(utc_ms(2026, 1, 8, 0, 0, 0)));
  // Cron rule branch
  let cron_cal = ExclusionCalendar::new().exclude_cron(CronSchedule::parse("0 0 12 * * *").unwrap()).unwrap();
  assert_eq!(cron_cal.next_exclusion_start_after(utc_ms(2026, 1, 5, 10, 0, 0), limit), Some(utc_ms(2026, 1, 5, 12, 0, 0)));

  #[cfg(feature = "cron-tz")]
  {
    // Daily window starting inside America/New_York spring-forward gap [02:30, 04:00) -> snaps to 07:00Z (03:00 EDT).
    let ny = CronTimeZone::parse("America/New_York").unwrap();
    let ny_win = ExclusionCalendar::new().with_timezone(ny).unwrap().exclude_daily_window(2 * 3600 + 1800, 4 * 3600).unwrap();
    assert_eq!(ny_win.next_exclusion_start_after(utc_ms(2026, 3, 8, 6, 0, 0), utc_ms(2026, 3, 9, 0, 0, 0)), Some(utc_ms(2026, 3, 8, 7, 0, 0)));

    // Holiday starting at midnight inside America/Santiago spring-forward gap -> snaps to 04:00Z (01:00 -03).
    let scl = CronTimeZone::parse("America/Santiago").unwrap();
    let scl_hol = ExclusionCalendar::new().with_timezone(scl).unwrap().exclude_date(2026, 9, 6).unwrap();
    assert_eq!(scl_hol.next_exclusion_start_after(utc_ms(2026, 9, 5, 12, 0, 0), utc_ms(2026, 9, 7, 0, 0, 0)), Some(utc_ms(2026, 9, 6, 4, 0, 0)));
  }
}

#[test]
fn calendar_wire_deserialization_bounds_and_bulk_normalization() {
  #[derive(serde::Serialize)]
  struct FakeWireCalendar {
    excluded_weekdays: u8,
    holidays: Vec<i64>,
    daily_windows: Vec<(u32, u32)>,
    ranges_ms: Vec<(i64, i64)>,
    cron_rules: Vec<CronSchedule>,
    #[cfg(not(feature = "cron-tz"))]
    utc_offset_secs: i32,
    #[cfg(feature = "cron-tz")]
    timezone: CronTimeZone,
  }

  let empty = || FakeWireCalendar {
    excluded_weekdays: 0,
    holidays: Vec::new(),
    daily_windows: Vec::new(),
    ranges_ms: Vec::new(),
    cron_rules: Vec::new(),
    #[cfg(not(feature = "cron-tz"))]
    utc_offset_secs: 0,
    #[cfg(feature = "cron-tz")]
    timezone: CronTimeZone::Utc,
  };

  // 1. Oversized postcard payloads (size_hint > MAX rejected before allocation).
  let mut over_hol = empty();
  over_hol.holidays = (0..=MAX_CALENDAR_HOLIDAYS as i64).collect();
  assert_eq!(postcard::from_bytes::<ExclusionCalendar>(&postcard::to_allocvec(&over_hol).unwrap()), Err(postcard::Error::SerdeDeCustom));

  let mut over_win = empty();
  over_win.daily_windows = (0..=MAX_CALENDAR_DAILY_WINDOWS as u32).map(|i| (i * 10, i * 10 + 5)).collect();
  assert_eq!(postcard::from_bytes::<ExclusionCalendar>(&postcard::to_allocvec(&over_win).unwrap()), Err(postcard::Error::SerdeDeCustom));

  let mut over_rng = empty();
  over_rng.ranges_ms = (0..=MAX_CALENDAR_RANGES as i64).map(|i| (i * 100, i * 100 + 50)).collect();
  assert_eq!(postcard::from_bytes::<ExclusionCalendar>(&postcard::to_allocvec(&over_rng).unwrap()), Err(postcard::Error::SerdeDeCustom));

  let mut over_cron = empty();
  over_cron.cron_rules = (0..=MAX_CALENDAR_CRON_RULES).map(|_| CronSchedule::parse("0 0 * * *").unwrap()).collect();
  assert_eq!(postcard::from_bytes::<ExclusionCalendar>(&postcard::to_allocvec(&over_cron).unwrap()), Err(postcard::Error::SerdeDeCustom));

  // 2. Streaming deserialization with size_hint() == None (e.g. JSON): must reject at MAX + 1 without unbounded reads.
  use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
  use std::fmt;
  #[derive(Debug)]
  struct DeErr(String);
  impl fmt::Display for DeErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.0)
    }
  }
  impl std::error::Error for DeErr {}
  impl de::Error for DeErr {
    fn custom<T: fmt::Display>(msg: T) -> Self {
      Self(msg.to_string())
    }
  }
  struct UnboundedI64Seq<'a> {
    pulled: &'a mut usize,
  }
  impl<'de> SeqAccess<'de> for UnboundedI64Seq<'_> {
    type Error = DeErr;
    fn size_hint(&self) -> Option<usize> {
      None
    }
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, DeErr> {
      *self.pulled += 1;
      seed.deserialize(de::value::I64Deserializer::<DeErr>::new(20_000 + *self.pulled as i64)).map(Some)
    }
  }
  struct StreamHolidaysDe<'a>(&'a mut usize);
  impl<'de> Deserializer<'de> for StreamHolidaysDe<'_> {
    type Error = DeErr;
    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, DeErr> {
      struct OneFieldMap<'a> {
        sent: bool,
        pulled: &'a mut usize,
      }
      impl<'de> MapAccess<'de> for OneFieldMap<'_> {
        type Error = DeErr;
        fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, DeErr> {
          if self.sent {
            return Ok(None);
          }
          self.sent = true;
          seed.deserialize(de::value::StrDeserializer::<DeErr>::new("holidays")).map(Some)
        }
        fn next_value_seed<Val: DeserializeSeed<'de>>(&mut self, seed: Val) -> Result<Val::Value, DeErr> {
          struct SeqDe<'a>(&'a mut usize);
          impl<'de> Deserializer<'de> for SeqDe<'_> {
            type Error = DeErr;
            fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, DeErr> {
              v.visit_seq(UnboundedI64Seq { pulled: self.0 })
            }
            serde::forward_to_deserialize_any! {
              bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
              bytes byte_buf option unit unit_struct newtype_struct seq tuple
              tuple_struct map struct enum identifier ignored_any
            }
          }
          seed.deserialize(SeqDe(self.pulled))
        }
      }
      v.visit_map(OneFieldMap { sent: false, pulled: self.0 })
    }
    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
      bytes byte_buf option unit unit_struct newtype_struct seq tuple
      tuple_struct map struct enum identifier ignored_any
    }
  }
  let mut pulled = 0usize;
  let err = <ExclusionCalendar as Deserialize>::deserialize(StreamHolidaysDe(&mut pulled)).unwrap_err();
  assert!(err.0.contains("maximum"), "unexpected streaming cap error: {}", err.0);
  assert_eq!(pulled, MAX_CALENDAR_HOLIDAYS + 1, "must stop immediately at MAX + 1");

  // 3. Bulk O(N log N) normalization of MAX_CALENDAR_RANGES unsorted ranges on deserialize.
  let mut bulk = empty();
  bulk.ranges_ms = (0..MAX_CALENDAR_RANGES as i64).rev().map(|i| (i * 100, i * 100 + 50)).collect();
  let decoded: ExclusionCalendar = postcard::from_bytes(&postcard::to_allocvec(&bulk).unwrap()).unwrap();
  assert_eq!(decoded.ranges_ms().len(), MAX_CALENDAR_RANGES);
  assert_eq!(decoded.ranges_ms()[0], (0, 50));
  assert_eq!(decoded.ranges_ms()[MAX_CALENDAR_RANGES - 1], ((MAX_CALENDAR_RANGES as i64 - 1) * 100, (MAX_CALENDAR_RANGES as i64 - 1) * 100 + 50));
}

#[cfg(feature = "cron-tz")]
#[test]
fn calendar_next_exclusion_start_after_dst_fall_back() {
  // 1. America/New_York 1-hour fall-back: 2026-11-01 02:00 EDT -> 01:00 EST at 06:00:00Z.
  let ny = CronTimeZone::parse("America/New_York").unwrap();
  let s1_ny = utc_ms(2026, 11, 1, 6, 0, 0);

  // Repeated daily window [01:15, 01:45): ts_ms = 01:50 EDT (05:50Z) is after first pass, must find second pass at 01:15 EST (06:15Z).
  let ny_repeat = ExclusionCalendar::new().with_timezone(ny.clone()).unwrap().exclude_daily_window(3600 + 900, 3600 + 2700).unwrap();
  assert_eq!(ny_repeat.next_exclusion_start_after(utc_ms(2026, 11, 1, 5, 50, 0), utc_ms(2026, 11, 1, 7, 0, 0)), Some(utc_ms(2026, 11, 1, 6, 15, 0)));
  // Boundary: limit_ms before or equal to s1_ms does not reach 06:15Z.
  assert_eq!(ny_repeat.next_exclusion_start_after(utc_ms(2026, 11, 1, 5, 50, 0), s1_ny - 1), None);
  assert_eq!(ny_repeat.next_exclusion_start_after(utc_ms(2026, 11, 1, 5, 50, 0), s1_ny), None);

  // Window straddling transition instant [00:30, 01:30): ts_ms = 01:45 EDT (05:45Z) -> exclusion starts at s1_ny (06:00Z).
  let ny_straddle = ExclusionCalendar::new().with_timezone(ny.clone()).unwrap().exclude_daily_window(1800, 5400).unwrap();
  assert_eq!(ny_straddle.next_exclusion_start_after(utc_ms(2026, 11, 1, 5, 45, 0), utc_ms(2026, 11, 1, 7, 0, 0)), Some(s1_ny));
  assert_eq!(ny_straddle.next_exclusion_start_after(utc_ms(2026, 11, 1, 5, 45, 0), s1_ny), Some(s1_ny));
  assert_eq!(ny_straddle.next_exclusion_start_after(utc_ms(2026, 11, 1, 5, 45, 0), s1_ny - 1), None);

  // Window starting at exact post_sod_sec [01:00, 01:30): returns s1_ny.
  let ny_exact = ExclusionCalendar::new().with_timezone(ny.clone()).unwrap().exclude_daily_window(3600, 5400).unwrap();
  assert_eq!(ny_exact.next_exclusion_start_after(utc_ms(2026, 11, 1, 5, 45, 0), utc_ms(2026, 11, 1, 7, 0, 0)), Some(s1_ny));

  // Pre-transition window earlier than post-transition window: [01:40, 01:50) at 01:30 EDT (05:30Z) returns first pass 05:40Z.
  let ny_first_wins = ExclusionCalendar::new().with_timezone(ny).unwrap().exclude_daily_window(3600 + 2400, 3600 + 3000).unwrap();
  assert_eq!(ny_first_wins.next_exclusion_start_after(utc_ms(2026, 11, 1, 5, 30, 0), utc_ms(2026, 11, 1, 7, 0, 0)), Some(utc_ms(2026, 11, 1, 5, 40, 0)));

  // 2. America/Santiago midnight fall-back: 2026-04-04 24:00 -03 -> 23:00 -04 at 2026-04-05 03:00:00Z.
  let scl = CronTimeZone::parse("America/Santiago").unwrap();
  let s1_scl = utc_ms(2026, 4, 5, 3, 0, 0);
  let scl_repeat = ExclusionCalendar::new().with_timezone(scl.clone()).unwrap().exclude_daily_window(23 * 3600 + 900, 23 * 3600 + 2700).unwrap();
  assert_eq!(scl_repeat.next_exclusion_start_after(utc_ms(2026, 4, 5, 2, 50, 0), utc_ms(2026, 4, 5, 4, 0, 0)), Some(utc_ms(2026, 4, 5, 3, 15, 0)));
  let scl_straddle = ExclusionCalendar::new().with_timezone(scl).unwrap().exclude_daily_window(22 * 3600 + 1800, 23 * 3600 + 1800).unwrap();
  assert_eq!(scl_straddle.next_exclusion_start_after(utc_ms(2026, 4, 5, 2, 50, 0), utc_ms(2026, 4, 5, 4, 0, 0)), Some(s1_scl));

  // 3. Midnight-crossing fall-back stepping back to previous calendar day:
  // Custom DstRule (std=UTC, dst=UTC+1) falling back on first Sunday of Nov at 00:30 +01 -> 23:30 +00 previous Saturday.
  // For 2026-11-01 (Sun): 00:30 +01 = 2026-10-31 23:30:00Z -> 2026-10-31 23:30:00 +00 (Sat).
  let midnight_rule =
    DstRule::new(0, 3600, DstTransition::MonthWeekDay { month: 3, week: 2, weekday: 0, time_secs: 2 * 3600 }, DstTransition::MonthWeekDay { month: 11, week: 1, weekday: 0, time_secs: 1800 }).unwrap();
  let midnight_tz = CronTimeZone::dst(midnight_rule);
  let s1_mid = utc_ms(2026, 10, 31, 23, 30, 0);
  let ts_sun_first_pass = utc_ms(2026, 10, 31, 23, 25, 0); // 2026-11-01 00:25 +01 (Sunday)
  let limit_mid = utc_ms(2026, 11, 1, 2, 0, 0);

  // Excluded weekday Saturday (6): ts is Sunday (allowed), post_day steps back to Saturday -> excluded at s1_mid.
  let mid_sat = ExclusionCalendar::new().with_timezone(midnight_tz.clone()).unwrap().exclude_weekday(6).unwrap();
  assert!(!mid_sat.is_excluded_ms(ts_sun_first_pass));
  assert_eq!(mid_sat.next_exclusion_start_after(ts_sun_first_pass, limit_mid), Some(s1_mid));

  // Excluded holiday 2026-10-31: ts is 2026-11-01 (allowed), post_day steps back to 2026-10-31 -> excluded at s1_mid.
  let mid_hol = ExclusionCalendar::new().with_timezone(midnight_tz.clone()).unwrap().exclude_date(2026, 10, 31).unwrap();
  assert!(!mid_hol.is_excluded_ms(ts_sun_first_pass));
  assert_eq!(mid_hol.next_exclusion_start_after(ts_sun_first_pass, limit_mid), Some(s1_mid));

  // Daily window [00:10, 00:20): ts is 00:25 +01 (past first pass); at s1_mid post_day is Oct 31 23:30,
  // so post_day + 1 (Nov 1 00:10 +00 = 2026-11-01 00:10:00Z) is the repeated second pass!
  let mid_wrap = ExclusionCalendar::new().with_timezone(midnight_tz).unwrap().exclude_daily_window(600, 1200).unwrap();
  assert!(!mid_wrap.is_excluded_ms(ts_sun_first_pass));
  assert_eq!(mid_wrap.next_exclusion_start_after(ts_sun_first_pass, limit_mid), Some(utc_ms(2026, 11, 1, 0, 10, 0)));

  // 4. Australia/Lord_Howe 30-minute fall-back: 2026-04-05 02:00 +11:00 -> 01:30 +10:30 at 2026-04-04 15:00:00Z.
  let lhi = CronTimeZone::parse("Australia/Lord_Howe").unwrap();
  let s1_lhi = utc_ms(2026, 4, 4, 15, 0, 0);
  let lhi_repeat = ExclusionCalendar::new().with_timezone(lhi.clone()).unwrap().exclude_daily_window(3600 + 2100, 3600 + 3000).unwrap();
  assert_eq!(lhi_repeat.next_exclusion_start_after(utc_ms(2026, 4, 4, 14, 55, 0), utc_ms(2026, 4, 4, 16, 0, 0)), Some(utc_ms(2026, 4, 4, 15, 5, 0)));
  let lhi_straddle = ExclusionCalendar::new().with_timezone(lhi).unwrap().exclude_daily_window(3600 + 900, 3600 + 2700).unwrap();
  assert_eq!(lhi_straddle.next_exclusion_start_after(utc_ms(2026, 4, 4, 14, 55, 0), utc_ms(2026, 4, 4, 16, 0, 0)), Some(s1_lhi));
}

#[cfg(all(feature = "cron-tz", not(target_arch = "wasm32")))]
#[tokio::test(start_paused = true)]
async fn jitter_clamped_before_dst_fall_back_repeated_window() {
  let ctx = Context::new();
  let timer = TimerService;
  let base_ms = clock_now_ms(&ctx, &timer);

  // Build a DstRule (std=UTC, dst=UTC+1) whose 1-hour fall-back occurs at s1_ms = base_ms + ~10s.
  let s1_sec = base_ms / 1_000 + 10;
  let s1_ms = s1_sec * 1_000;
  let s1_days = s1_sec.div_euclid(86_400);
  let s1_sod = s1_sec.rem_euclid(86_400) as i32;
  let doy = day_of_year_from_epoch_days(s1_days);

  let rule = DstRule::new(0, 3600, DstTransition::Julian0 { day: (doy + 180) % 365, time_secs: 0 }, DstTransition::Julian0 { day: doy, time_secs: s1_sod + 3600 }).unwrap();
  let tz = CronTimeZone::dst(rule);
  assert_eq!(tz.offset_at_utc(s1_sec - 1), 3600);
  assert_eq!(tz.offset_at_utc(s1_sec), 0);

  // Start at s1_ms - 5s (first pass, ~1h after the daily window); repeated window starts at s1_ms + 2s in second pass.
  let start_ms = s1_ms - 5_000;
  let excl_start = s1_ms + 2_000;
  let win_start = (s1_sod as u32 + 2) % 86_400;
  let win_end = (s1_sod as u32 + 1800) % 86_400;
  let cal = Arc::new(ExclusionCalendar::new().with_timezone(tz).unwrap().exclude_daily_window(win_start, win_end).unwrap());
  assert!(!cal.is_excluded_ms(start_ms));
  assert!(cal.is_excluded_ms(excl_start));

  let fired = Arc::new(AtomicUsize::new(0));
  let mut handles = Vec::new();
  for _ in 0..16 {
    let fired_cb = Arc::clone(&fired);
    let opts = JobOptions::new().with_start_at_ms(start_ms).with_jitter(Duration::from_secs(60)).with_exclusion_calendar(Arc::clone(&cal));
    handles.push(
      timer
        .schedule_in(&ctx, TimerSchedule::After(Duration::from_millis(100)), opts, move || {
          let fired_cb = Arc::clone(&fired_cb);
          async move {
            fired_cb.fetch_add(1, Ordering::SeqCst);
          }
        })
        .unwrap(),
    );
  }

  yield_n(4).await;
  // Advance to excl_start - 1ms: ALL 16 jobs must have been clamped to fire before the repeated post-transition window!
  tokio::time::advance(Duration::from_millis((excl_start - 1 - base_ms) as u64)).await;
  yield_n(8).await;
  assert_eq!(fired.load(Ordering::SeqCst), 16, "all jittered jobs must fire before repeated DST fall-back exclusion start");
  for h in handles {
    h.cancel();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn exclusion_calendar_after_and_every_across_long_horizons_and_end_at() {
  let ctx = Context::new();
  let timer = TimerService;

  // 1. Anchored After(70s) excluded in [base+65s, base+200s) -> anchored at base+200s across multiple 60s drift-check windows.
  let base_ms = clock_now_ms(&ctx, &timer);
  let cal1 = Arc::new(ExclusionCalendar::new().exclude_range_ms(base_ms + 65_000, base_ms + 200_000).unwrap());
  let fired1 = Arc::new(AtomicUsize::new(0));
  let f1 = Arc::clone(&fired1);
  let h1 = timer
    .schedule_in(&ctx, TimerSchedule::After(Duration::from_secs(70)), JobOptions::new().with_exclusion_calendar(cal1), move || {
      let f1 = Arc::clone(&f1);
      async move {
        f1.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  assert_eq!(h1.next_run(), Some(base_ms + 200_000));

  tokio::time::advance(Duration::from_secs(199)).await;
  yield_n(8).await;
  assert_eq!(fired1.load(Ordering::SeqCst), 0);
  assert_eq!(h1.next_run(), Some(base_ms + 200_000));

  tokio::time::advance(Duration::from_secs(1)).await;
  yield_n(8).await;
  assert_eq!(fired1.load(Ordering::SeqCst), 1);
  assert!(!h1.is_active());

  // 2. Every(80s) with exclusion covering [base2+70s, base2+150s) -> phase-preserving next_allowed_every_ms = base2+160s.
  let base2 = clock_now_ms(&ctx, &timer);
  let cal2 = Arc::new(ExclusionCalendar::new().exclude_range_ms(base2 + 70_000, base2 + 150_000).unwrap());
  let seen_scheduled = Arc::new(Mutex::new(Vec::<i64>::new()));
  let seen_cb = Arc::clone(&seen_scheduled);
  let h2 = timer
    .schedule_in_with_context(&ctx, TimerSchedule::Every(Duration::from_secs(80)), JobOptions::new().with_max_runs(2).with_exclusion_calendar(cal2), move |jctx| {
      let seen_cb = Arc::clone(&seen_cb);
      async move {
        seen_cb.lock().unwrap().push(jctx.scheduled_fire_time_ms());
      }
    })
    .unwrap();
  assert_eq!(h2.next_run(), Some(base2 + 160_000));

  tokio::time::advance(Duration::from_secs(159)).await;
  yield_n(8).await;
  assert_eq!(h2.runs(), 0);
  tokio::time::advance(Duration::from_secs(1)).await;
  yield_n(8).await;
  assert_eq!(h2.runs(), 1);
  assert_eq!(*seen_scheduled.lock().unwrap(), vec![base2 + 160_000]);
  h2.cancel();

  // 3. Exclusion covering past end_at_ms prevents scheduling without firing.
  let base3 = clock_now_ms(&ctx, &timer);
  let cal3 = Arc::new(ExclusionCalendar::new().exclude_range_ms(base3 + 70_000, base3 + 250_000).unwrap());
  let fired3 = Arc::new(AtomicUsize::new(0));
  let f3 = Arc::clone(&fired3);
  let h3 = timer
    .schedule_in(&ctx, TimerSchedule::After(Duration::from_secs(80)), JobOptions::new().with_end_at_ms(base3 + 190_000).with_exclusion_calendar(cal3), move || {
      let f3 = Arc::clone(&f3);
      async move {
        f3.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  assert_eq!(h3.next_run(), None);
  assert!(!h3.is_active());
  assert_eq!(fired3.load(Ordering::SeqCst), 0);
  assert_eq!(timer.active_count(), 0);

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn exclusion_calendar_near_i64_min_no_overflow() {
  // Daily 09:00..17:00 UTC window at i64::MIN, -9_223_372_036_828_800_001, and i64::MIN + 1_000.
  let utc_cal = ExclusionCalendar::new().exclude_daily_window(9 * 3600, 17 * 3600).unwrap();
  for ts_ms in [i64::MIN, -9_223_372_036_828_800_001, i64::MIN + 1_000] {
    let _ = utc_cal.exclusion_end_ms(ts_ms);
    let _ = utc_cal.is_excluded_ms(ts_ms);
    let _ = utc_cal.next_exclusion_start_after(ts_ms, 0);
  }
  assert_eq!(utc_cal.next_exclusion_start_after(-9_223_372_036_828_800_001, 0), Some(-9_223_372_036_796_400_000));

  // Negative-offset timezone near i64::MIN (local_ms drops below -9_223_372_036_828_800_000).
  let neg_off_cal = ExclusionCalendar::new().with_utc_offset_secs(-5 * 3600).unwrap().exclude_daily_window(9 * 3600, 17 * 3600).unwrap();
  for ts_ms in [i64::MIN, -9_223_372_036_828_800_000, -9_223_372_036_820_000_000] {
    let _ = neg_off_cal.exclusion_end_ms(ts_ms);
    let _ = neg_off_cal.is_excluded_ms(ts_ms);
    let _ = neg_off_cal.next_exclusion_start_after(ts_ms, 0);
  }

  // DST fold boundary near i64::MIN exercising post_local_ms / post_day in next_exclusion_start_after.
  #[cfg(feature = "cron-tz")]
  {
    let s1_sec: i64 = -9_223_372_036_828_800; // day -106_751_991_167 at 00:00:00 UTC
    let s1_ms = s1_sec * 1_000;
    let s1_days = s1_sec.div_euclid(86_400);
    let doy = day_of_year_from_epoch_days(s1_days);

    // Fall-back from UTC (0) to UTC-1 (-3600) at s1_sec: post_local_ms = s1_ms - 3_600_000 < -9_223_372_036_828_800_000 (23:00 local).
    let fold_rule = DstRule::new(-3600, 0, DstTransition::Julian0 { day: (doy + 180) % 365, time_secs: 0 }, DstTransition::Julian0 { day: doy, time_secs: 0 }).unwrap();
    let fold_tz = CronTimeZone::dst(fold_rule);
    assert_eq!(fold_tz.offset_at_utc(s1_sec - 1), 0);
    assert_eq!(fold_tz.offset_at_utc(s1_sec), -3600);

    let fold_cal = ExclusionCalendar::new().with_timezone(fold_tz).unwrap().exclude_daily_window(22 * 3600, 23 * 3600 + 1800).unwrap();
    assert_eq!(fold_cal.next_exclusion_start_after(s1_ms - 1_000, 0), Some(s1_ms));
    let _ = fold_cal.exclusion_end_ms(i64::MIN);
    let _ = fold_cal.is_excluded_ms(i64::MIN);
  }
}

#[test]
fn cron_exclusion_jumps_multi_minute_hour_weekend_and_all_matching_windows() {
  // 1. Multi-minute (> 512s): 15-minute blackout `* 0-14 * * * *` (900s) jumps in 1 call.
  let min_cal = ExclusionCalendar::new().exclude_cron(CronSchedule::parse("* 0-14 * * * *").unwrap()).unwrap();
  assert_eq!(min_cal.exclusion_end_ms(utc_ms(2026, 6, 1, 10, 0, 0)), Some(utc_ms(2026, 6, 1, 10, 15, 0)));
  assert_eq!(min_cal.next_allowed_every_ms(utc_ms(2026, 6, 1, 10, 0, 0), 1_000, None), Some(utc_ms(2026, 6, 1, 10, 15, 0)));
  let every_sec = CronSchedule::parse("* * * * * *").unwrap();
  assert_eq!(min_cal.next_allowed_cron_ms(&every_sec, utc_ms(2026, 6, 1, 9, 59, 59), None), Some(utc_ms(2026, 6, 1, 10, 15, 0)));

  // 2. Multi-hour: 3-hour blackout `* * 2-4 * * *` (10,800s) jumps straight to 05:00:00.
  let hour_cal = ExclusionCalendar::new().exclude_cron(CronSchedule::parse("* * 2-4 * * *").unwrap()).unwrap();
  assert_eq!(hour_cal.exclusion_end_ms(utc_ms(2026, 6, 1, 2, 0, 0)), Some(utc_ms(2026, 6, 1, 5, 0, 0)));
  assert_eq!(hour_cal.next_allowed_ms(utc_ms(2026, 6, 1, 2, 30, 15), None), Some(utc_ms(2026, 6, 1, 5, 0, 0)));

  // 3. Weekend: `* * * * * SAT,SUN` (172,800s) jumps straight from Sat 00:00 to Mon 00:00.
  // 2026-01-03 is Saturday, 2026-01-05 is Monday.
  let wknd_cal = ExclusionCalendar::new().exclude_cron(CronSchedule::parse("* * * * * SAT,SUN").unwrap()).unwrap();
  assert_eq!(wknd_cal.exclusion_end_ms(utc_ms(2026, 1, 3, 0, 0, 0)), Some(utc_ms(2026, 1, 5, 0, 0, 0)));
  assert_eq!(wknd_cal.next_allowed_every_ms(utc_ms(2026, 1, 3, 0, 0, 0), 1_000, None), Some(utc_ms(2026, 1, 5, 0, 0, 0)));

  // 4. Multi-day DOM (`* * * 1-15 * *`), multi-month (`* * * * 1-2 *`), and constrained year (`* * * * * * 2026-2027`).
  let dom_cal = ExclusionCalendar::new().exclude_cron(CronSchedule::parse("* * * 1-15 * *").unwrap()).unwrap();
  assert_eq!(dom_cal.exclusion_end_ms(utc_ms(2026, 1, 1, 0, 0, 0)), Some(utc_ms(2026, 1, 16, 0, 0, 0)));
  let mon_cal = ExclusionCalendar::new().exclude_cron(CronSchedule::parse("* * * * 1-2 *").unwrap()).unwrap();
  assert_eq!(mon_cal.exclusion_end_ms(utc_ms(2026, 1, 1, 0, 0, 0)), Some(utc_ms(2026, 3, 1, 0, 0, 0)));
  let yr_cal = ExclusionCalendar::new().exclude_cron(CronSchedule::parse("* * * * * * 2026-2027").unwrap()).unwrap();
  assert_eq!(yr_cal.exclusion_end_ms(utc_ms(2026, 1, 1, 0, 0, 0)), Some(utc_ms(2028, 1, 1, 0, 0, 0)));

  // 5. Wrap-around minute range `* 50-59,0-9 * * * *` (20 minutes across hour boundary).
  let wrap_cal = ExclusionCalendar::new().exclude_cron(CronSchedule::parse("* 50-59,0-9 * * * *").unwrap()).unwrap();
  assert_eq!(wrap_cal.next_allowed_ms(utc_ms(2026, 6, 1, 1, 50, 0), None), Some(utc_ms(2026, 6, 1, 2, 10, 0)));

  // 6. All-matching cron rules (`* * * * * *` and `* * * 1-31 * *`) return i64::MAX and stop cleanly.
  for expr in ["* * * * * *", "* * * 1-31 * *", "* * * * * 0-6"] {
    let all_cal = ExclusionCalendar::new().exclude_cron(CronSchedule::parse(expr).unwrap()).unwrap();
    assert_eq!(all_cal.exclusion_end_ms(utc_ms(2026, 6, 1, 0, 0, 0)), Some(i64::MAX), "expr {expr}");
    assert_eq!(all_cal.next_allowed_ms(utc_ms(2026, 6, 1, 0, 0, 0), None), None, "expr {expr}");
  }

  // 7. DST cron exclusion across fall-back fold with DstFoldPolicy::First / Second / Both.
  #[cfg(feature = "cron-tz")]
  {
    use cordis_timer::{DstFoldPolicy, DstPolicy};
    let ny = CronTimeZone::parse("America/New_York").unwrap();
    // 2026-11-01 01:00 EDT = 05:00Z, fall-back 02:00 EDT -> 01:00 EST at 06:00Z, 02:00 EST = 07:00Z.
    // Rule `* * 1 * * *` excludes local hour 01:00..02:00.
    let first_only = CronSchedule::parse_with_timezone("* * 1 * * *", ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
    let cal_first = ExclusionCalendar::new().exclude_cron(first_only).unwrap();
    assert_eq!(cal_first.next_allowed_ms(utc_ms(2026, 11, 1, 5, 0, 0), None), Some(utc_ms(2026, 11, 1, 6, 0, 0)));

    let both_passes = CronSchedule::parse_with_timezone("* * 1 * * *", ny.clone()).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
    let cal_both = ExclusionCalendar::new().exclude_cron(both_passes).unwrap();
    assert_eq!(cal_both.next_allowed_ms(utc_ms(2026, 11, 1, 5, 0, 0), None), Some(utc_ms(2026, 11, 1, 7, 0, 0)));

    let second_only = CronSchedule::parse_with_timezone("* * 1 * * *", ny).unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
    let cal_second = ExclusionCalendar::new().exclude_cron(second_only).unwrap();
    assert!(!cal_second.is_excluded_ms(utc_ms(2026, 11, 1, 5, 0, 0)));
    assert_eq!(cal_second.next_allowed_ms(utc_ms(2026, 11, 1, 6, 0, 0), None), Some(utc_ms(2026, 11, 1, 7, 0, 0)));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn live_jobs_survive_multi_hour_cron_exclusion_window() {
  let ctx = Context::new();
  let timer = TimerService;

  let base_ms = clock_now_ms(&ctx, &timer);
  // Pick a 2-hour blackout window starting on the next UTC hour boundary (7,200s >> 512s).
  let next_hour_sec = (base_ms.div_euclid(1_000) / 3600 + 1) * 3600;
  let h0 = ((next_hour_sec / 3600) % 24) as u32;
  let h1 = (h0 + 1) % 24;
  let rule = CronSchedule::parse(&format!("* * {h0},{h1} * * *")).unwrap();
  let cal = Arc::new(ExclusionCalendar::new().exclude_cron(rule).unwrap());

  let start_ms = next_hour_sec * 1_000;
  let expected_end_ms = (next_hour_sec + 7_200) * 1_000;

  let every_fires = Arc::new(AtomicUsize::new(0));
  let ef = Arc::clone(&every_fires);
  let h_every = timer
    .schedule_in(&ctx, TimerSchedule::Every(Duration::from_secs(1)), JobOptions::new().with_start_at_ms(start_ms).with_max_runs(2).with_exclusion_calendar(Arc::clone(&cal)), move || {
      let ef = Arc::clone(&ef);
      async move {
        ef.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  let cron_fires = Arc::new(AtomicUsize::new(0));
  let cf = Arc::clone(&cron_fires);
  let h_cron = timer
    .schedule_in(&ctx, TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap()), JobOptions::new().with_start_at_ms(start_ms).with_max_runs(2).with_exclusion_calendar(cal), move || {
      let cf = Arc::clone(&cf);
      async move {
        cf.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  // Neither job may be evicted during the 7,200s blackout; both jump straight to expected_end_ms.
  assert!(h_every.is_active());
  assert!(h_cron.is_active());
  assert_eq!(h_every.next_runs(2), vec![expected_end_ms, expected_end_ms + 1_000]);
  assert_eq!(h_cron.next_runs(2), vec![expected_end_ms, expected_end_ms + 1_000]);

  tokio::time::advance(Duration::from_millis((expected_end_ms - base_ms) as u64)).await;
  yield_n(10).await;
  assert_eq!(every_fires.load(Ordering::SeqCst), 1);
  assert_eq!(cron_fires.load(Ordering::SeqCst), 1);

  tokio::time::advance(Duration::from_millis(1_000)).await;
  yield_n(10).await;
  assert_eq!(every_fires.load(Ordering::SeqCst), 2);
  assert_eq!(cron_fires.load(Ordering::SeqCst), 2);
  assert!(!h_every.is_active());
  assert!(!h_cron.is_active());
  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn next_allowed_every_ms_wide_spans_and_overflow_bounds() {
  const DAY_MS: i64 = 86_400_000;

  // 1. excl_end - cur > i64::MAX, yet cur + steps * period_ms fits in i64:
  //    cur = i64::MIN, excl_end = 1, period_ms = DAY_MS -> 60_424_192.
  let wide_diff_cal = ExclusionCalendar::new().exclude_range_ms(i64::MIN, 1).unwrap();
  assert_eq!(wide_diff_cal.next_allowed_every_ms(i64::MIN, DAY_MS, None), Some(60_424_192));
  assert_eq!(wide_diff_cal.next_allowed_every_ms(i64::MIN, DAY_MS, Some(60_424_192)), Some(60_424_192));
  assert_eq!(wide_diff_cal.next_allowed_every_ms(i64::MIN, DAY_MS, Some(60_424_191)), None);

  // 2. excl_end - cur <= i64::MAX, but steps * period_ms > i64::MAX while final tick fits in i64:
  //    cur = -1_000_000_000, excl_end = i64::MAX - 1_000_000_000, period_ms = DAY_MS -> 9_223_372_035_915_200_000.
  let cur = -1_000_000_000_i64;
  let excl_end = i64::MAX - 1_000_000_000;
  let wide_mul_cal = ExclusionCalendar::new().exclude_range_ms(cur, excl_end).unwrap();
  assert_eq!(wide_mul_cal.next_allowed_every_ms(cur, DAY_MS, None), Some(9_223_372_035_915_200_000));

  // 3. True i64::MAX overflow returns None cleanly without wrapping.
  let near_max_cal = ExclusionCalendar::new().exclude_range_ms(i64::MAX - 10, i64::MAX - 1).unwrap();
  assert_eq!(near_max_cal.next_allowed_every_ms(i64::MAX - 10, 100, None), None);
  let full_span_cal = ExclusionCalendar::new().exclude_range_ms(i64::MIN, i64::MAX - 1).unwrap();
  assert_eq!(full_span_cal.next_allowed_every_ms(i64::MIN, i64::MAX - 1, None), None);
  assert_eq!(full_span_cal.next_allowed_every_ms(i64::MIN, i64::MAX, None), Some(i64::MAX - 1));

  // 4. Non-positive periods return None.
  assert_eq!(wide_diff_cal.next_allowed_every_ms(0, 0, None), None);
  assert_eq!(wide_diff_cal.next_allowed_every_ms(0, -1, None), None);
  assert_eq!(wide_diff_cal.next_allowed_every_ms(0, i64::MIN, None), None);
}

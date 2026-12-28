#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
use cordis_core::Context;
#[cfg(feature = "cron-tz")]
use cordis_timer::CronTimeZone;
use cordis_timer::{CronSchedule, ExclusionCalendar, MAX_CALENDAR_CRON_RULES, MAX_CALENDAR_DAILY_WINDOWS, MAX_CALENDAR_HOLIDAYS, MAX_CALENDAR_RANGES, MAX_CALENDAR_SKIP_ITERATIONS};
#[cfg(not(target_arch = "wasm32"))]
use cordis_timer::{JobOptions, MisfirePolicy, TimerSchedule, TimerService};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

fn utc_ms(year: i64, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> i64 {
  let y = year - i64::from(month <= 2);
  let era = (if y >= 0 { y } else { y - 399 }) / 400;
  let yoe = (y - era * 400) as u64;
  let doy = (153 * (if month > 2 { u64::from(month) - 3 } else { u64::from(month) + 9 }) + 2) / 5 + u64::from(day) - 1;
  let days = era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468;
  (days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec)) * 1_000
}

#[cfg(not(target_arch = "wasm32"))]
async fn yield_n(n: usize) {
  for _ in 0..n {
    tokio::task::yield_now().await;
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn clock_now_ms(ctx: &Context, timer: &TimerService) -> i64 {
  let probe = timer.after_in(ctx, Duration::ZERO, async {});
  let now = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
  probe.cancel();
  now
}

#[test]
fn calendar_validation_and_limits() {
  assert!(ExclusionCalendar::new().exclude_date(2026, 2, 29).is_err());
  assert!(ExclusionCalendar::new().exclude_date(2026, 13, 1).is_err());
  assert!(ExclusionCalendar::new().exclude_date(2024, 2, 29).is_ok());

  assert!(ExclusionCalendar::new().exclude_daily_window(86_400, 86_401).is_err());
  assert!(ExclusionCalendar::new().exclude_daily_window(3600, 3600).is_err());
  assert!(ExclusionCalendar::new().exclude_daily_window(22 * 3600, 6 * 3600).is_ok());

  assert!(ExclusionCalendar::new().exclude_range_ms(1000, 1000).is_err());
  assert!(ExclusionCalendar::new().exclude_range_ms(2000, 1000).is_err());

  assert!(ExclusionCalendar::new().with_excluded_weekdays_mask(0x80).is_err());
  assert!(ExclusionCalendar::new().exclude_weekday(7).is_err());
  assert!(ExclusionCalendar::new().with_utc_offset_secs(90_000).is_err());

  // Hard cap: holidays
  let mut cal = ExclusionCalendar::new();
  for i in 0..MAX_CALENDAR_HOLIDAYS {
    cal = cal.exclude_epoch_day(20_000 + i as i64).unwrap();
  }
  assert!(cal.exclude_date(2099, 12, 31).is_err());

  // Hard cap: daily windows (non-overlapping 60s windows)
  let mut cal = ExclusionCalendar::new();
  for i in 0..MAX_CALENDAR_DAILY_WINDOWS {
    let s = (i as u32) * 120;
    cal = cal.exclude_daily_window(s, s + 60).unwrap();
  }
  assert!(cal.exclude_daily_window(80_000, 80_060).is_err());

  // Hard cap: maintenance ranges
  let mut cal = ExclusionCalendar::new();
  for i in 0..MAX_CALENDAR_RANGES {
    let s = (i as i64) * 10_000;
    cal = cal.exclude_range_ms(s, s + 5_000).unwrap();
  }
  assert!(cal.exclude_range_ms(99_999_000, 99_999_500).is_err());

  // Hard cap: cron rules
  let mut cal = ExclusionCalendar::new();
  for i in 0..MAX_CALENDAR_CRON_RULES {
    let sched = CronSchedule::parse(&format!("0 {i} * * *")).unwrap();
    cal = cal.exclude_cron(sched).unwrap();
  }
  assert!(cal.exclude_cron(CronSchedule::parse("0 23 * * *").unwrap()).is_err());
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
        fires_cb.lock().unwrap().push(cordis_core::now_epoch_ms() as i64);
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

  for _ in 0..80 {
    tokio::time::advance(Duration::from_millis(100)).await;
    yield_n(4).await;
  }

  assert_eq!(handle.runs(), 3);
  assert!(!handle.is_active());
  assert_eq!(fires.lock().unwrap().len(), 3);
  handle.cancel();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn cron_job_skips_range_and_matches_next_runs_parity() {
  let ctx = Context::new();
  let timer = TimerService;

  let base_ms = clock_now_ms(&ctx, &timer);
  // Align to next whole second + 2s
  let start_ms = ((base_ms / 1_000) + 2) * 1_000;
  // Exclude [start_ms + 1_000, start_ms + 4_000) -> skips +1s, +2s, +3s
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(start_ms + 1_000, start_ms + 4_000).unwrap());

  let count = Arc::new(AtomicUsize::new(0));
  let count_cb = Arc::clone(&count);
  let sched = CronSchedule::parse("* * * * * *").unwrap();
  let opts = JobOptions::new().with_start_at_ms(start_ms).with_max_runs(3).with_exclusion_calendar(Arc::clone(&cal));
  let handle = timer
    .schedule_in(&ctx, TimerSchedule::Cron(sched), opts, move || {
      let count_cb = Arc::clone(&count_cb);
      async move {
        count_cb.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  let preview = handle.next_runs(5);
  assert_eq!(preview, vec![start_ms, start_ms + 4_000, start_ms + 5_000]);

  for _ in 0..80 {
    tokio::time::advance(Duration::from_millis(100)).await;
    yield_n(4).await;
  }

  assert_eq!(count.load(Ordering::SeqCst), 3);
  assert_eq!(handle.runs(), 3);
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

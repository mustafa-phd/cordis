use crate::common::utc_ms;
use cordis_timer::{CustomTrigger, DailyIntervalUnit, DailyTimeIntervalTrigger, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS, TimeOfDay, Trigger, TriggerContext};
use serde::Serialize;

fn collect_runs(trigger: &DailyTimeIntervalTrigger, start_ms: i64, max: usize) -> Vec<i64> {
  let mut out = Vec::with_capacity(max);
  let mut ctx = TriggerContext::initial(start_ms);
  for _ in 0..max {
    let Some(ts) = trigger.next_fire_ms(&ctx) else { break };
    out.push(ts);
    ctx.runs += 1;
    ctx.last_scheduled_ms = Some(ts);
    ctx.now_ms = ts;
  }
  out
}

#[test]
fn time_of_day_and_daily_trigger_validation() {
  assert_eq!(TimeOfDay::MIN, TimeOfDay::new(0, 0, 0).unwrap());
  assert_eq!(TimeOfDay::MAX, TimeOfDay::new(23, 59, 59).unwrap());
  let t = TimeOfDay::new(8, 30, 15).unwrap();
  assert_eq!((t.hour(), t.minute(), t.second()), (8, 30, 15));
  assert_eq!(t.seconds_since_midnight(), 8 * 3600 + 30 * 60 + 15);
  assert_eq!(t.ms_since_midnight(), (8 * 3600 + 30 * 60 + 15) * 1_000);
  assert_eq!(t.to_string(), "08:30:15");

  assert!(TimeOfDay::new(24, 0, 0).is_err());
  assert!(TimeOfDay::new(0, 60, 0).is_err());
  assert!(TimeOfDay::new(0, 0, 60).is_err());

  let start = TimeOfDay::new(8, 30, 0).unwrap();
  let end = TimeOfDay::new(17, 15, 0).unwrap();
  assert!(DailyTimeIntervalTrigger::new(start, end, 0, DailyIntervalUnit::Minute).is_err());
  assert!(DailyTimeIntervalTrigger::new(end, start, 15, DailyIntervalUnit::Minute).is_err());

  let make = || DailyTimeIntervalTrigger::every_minutes(start, end, 45).unwrap();
  assert!(make().with_days_of_week(0).is_err());
  assert!(make().with_days_of_week(0x80).is_err());
  assert!(make().with_days_of_week(0xFF).is_err());
  assert!(make().with_utc_offset_secs(MIN_UTC_OFFSET_SECS - 1).is_err());
  assert!(make().with_utc_offset_secs(MAX_UTC_OFFSET_SECS + 1).is_err());

  let configured = make().weekdays_only().with_repeat_count(10).with_utc_offset_secs(-5 * 3600).unwrap();
  assert_eq!(configured.start_time_of_day(), start);
  assert_eq!(configured.end_time_of_day(), end);
  assert_eq!(configured.step(), 45);
  assert_eq!(configured.unit(), DailyIntervalUnit::Minute);
  assert_eq!(configured.days_of_week(), DailyTimeIntervalTrigger::WEEKDAYS);
  assert_eq!(configured.repeat_count(), Some(10));
  assert_eq!(configured.utc_offset_secs(), -5 * 3600);
}

#[test]
fn daily_trigger_serde_roundtrip_and_invalid_deserialization() {
  let start = TimeOfDay::new(8, 30, 0).unwrap();
  let end = TimeOfDay::new(17, 15, 0).unwrap();
  let orig = DailyTimeIntervalTrigger::every_minutes(start, end, 45).unwrap().weekdays_only().with_repeat_count(5).with_utc_offset_secs(3600).unwrap();
  let bytes = postcard::to_allocvec(&orig).unwrap();
  let decoded: DailyTimeIntervalTrigger = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(decoded, orig);

  #[derive(Serialize)]
  struct RawTod {
    hour: u8,
    minute: u8,
    second: u8,
  }
  for raw in [RawTod { hour: 24, minute: 0, second: 0 }, RawTod { hour: 0, minute: 60, second: 0 }, RawTod { hour: 0, minute: 0, second: 60 }] {
    let buf = postcard::to_allocvec(&raw).unwrap();
    assert!(postcard::from_bytes::<TimeOfDay>(&buf).is_err());
  }

  #[cfg(not(feature = "cron-tz"))]
  {
    #[derive(Serialize)]
    struct RawDaily {
      start_time_of_day: TimeOfDay,
      end_time_of_day: TimeOfDay,
      step: u32,
      unit: DailyIntervalUnit,
      days_of_week: u8,
      repeat_count: Option<u64>,
      utc_offset_secs: i32,
    }
    let invalid_cases = [
      RawDaily { start_time_of_day: start, end_time_of_day: end, step: 0, unit: DailyIntervalUnit::Minute, days_of_week: 0x7F, repeat_count: None, utc_offset_secs: 0 },
      RawDaily { start_time_of_day: end, end_time_of_day: start, step: 15, unit: DailyIntervalUnit::Minute, days_of_week: 0x7F, repeat_count: None, utc_offset_secs: 0 },
      RawDaily { start_time_of_day: start, end_time_of_day: end, step: 15, unit: DailyIntervalUnit::Minute, days_of_week: 0, repeat_count: None, utc_offset_secs: 0 },
      RawDaily { start_time_of_day: start, end_time_of_day: end, step: 15, unit: DailyIntervalUnit::Minute, days_of_week: 0x81, repeat_count: None, utc_offset_secs: 0 },
      RawDaily { start_time_of_day: start, end_time_of_day: end, step: 15, unit: DailyIntervalUnit::Minute, days_of_week: 0x7F, repeat_count: None, utc_offset_secs: MAX_UTC_OFFSET_SECS + 1 },
    ];
    for raw in invalid_cases {
      let buf = postcard::to_allocvec(&raw).unwrap();
      assert!(postcard::from_bytes::<DailyTimeIntervalTrigger>(&buf).is_err());
    }
  }
}

#[test]
fn daily_trigger_unaligned_window_units_repeat_count_and_fixed_offset() {
  // Every 45 minutes from 08:30 to 17:15 Mon-Fri in UTC.
  // 2026-01-09 is Friday; 2026-01-12 is Monday.
  let start = TimeOfDay::new(8, 30, 0).unwrap();
  let end = TimeOfDay::new(17, 15, 0).unwrap();
  let trig = DailyTimeIntervalTrigger::every_minutes(start, end, 45).unwrap().weekdays_only();
  let runs = collect_runs(&trig, utc_ms(2026, 1, 9, 0, 0, 0), 14);
  assert_eq!(
    runs,
    vec![
      utc_ms(2026, 1, 9, 8, 30, 0),
      utc_ms(2026, 1, 9, 9, 15, 0),
      utc_ms(2026, 1, 9, 10, 0, 0),
      utc_ms(2026, 1, 9, 10, 45, 0),
      utc_ms(2026, 1, 9, 11, 30, 0),
      utc_ms(2026, 1, 9, 12, 15, 0),
      utc_ms(2026, 1, 9, 13, 0, 0),
      utc_ms(2026, 1, 9, 13, 45, 0),
      utc_ms(2026, 1, 9, 14, 30, 0),
      utc_ms(2026, 1, 9, 15, 15, 0),
      utc_ms(2026, 1, 9, 16, 0, 0),
      utc_ms(2026, 1, 9, 16, 45, 0),
      // 17:30 > 17:15 -> skips Saturday & Sunday to Monday 08:30.
      utc_ms(2026, 1, 12, 8, 30, 0),
      utc_ms(2026, 1, 12, 9, 15, 0),
    ]
  );

  // Mid-slot query (09:15:01 -> 10:00:00) and after-last-slot-before-end (16:45:01 -> Monday 08:30:00).
  assert_eq!(trig.next_fire_ms(&TriggerContext::initial(utc_ms(2026, 1, 9, 9, 15, 1))), Some(utc_ms(2026, 1, 9, 10, 0, 0)));
  assert_eq!(trig.next_fire_ms(&TriggerContext::initial(utc_ms(2026, 1, 9, 16, 45, 1))), Some(utc_ms(2026, 1, 12, 8, 30, 0)));

  // Second unit: every 90 seconds from 09:00:00 to 09:03:00 on weekends only (2026-01-10 is Saturday).
  let secs = DailyTimeIntervalTrigger::every_seconds(TimeOfDay::new(9, 0, 0).unwrap(), TimeOfDay::new(9, 3, 0).unwrap(), 90).unwrap().weekends_only();
  assert_eq!(collect_runs(&secs, utc_ms(2026, 1, 9, 12, 0, 0), 4), vec![utc_ms(2026, 1, 10, 9, 0, 0), utc_ms(2026, 1, 10, 9, 1, 30), utc_ms(2026, 1, 10, 9, 3, 0), utc_ms(2026, 1, 11, 9, 0, 0)]);

  // Hour unit: every 3 hours from 08:30 to 17:00, plus start == end and step > window.
  let hours = DailyTimeIntervalTrigger::every_hours(TimeOfDay::new(8, 30, 0).unwrap(), TimeOfDay::new(17, 0, 0).unwrap(), 3).unwrap();
  assert_eq!(collect_runs(&hours, utc_ms(2026, 1, 9, 0, 0, 0), 4), vec![utc_ms(2026, 1, 9, 8, 30, 0), utc_ms(2026, 1, 9, 11, 30, 0), utc_ms(2026, 1, 9, 14, 30, 0), utc_ms(2026, 1, 10, 8, 30, 0)]);

  let single_instant = DailyTimeIntervalTrigger::every_minutes(start, start, 15).unwrap();
  assert_eq!(collect_runs(&single_instant, utc_ms(2026, 1, 9, 0, 0, 0), 2), vec![utc_ms(2026, 1, 9, 8, 30, 0), utc_ms(2026, 1, 10, 8, 30, 0)]);

  let big_step = DailyTimeIntervalTrigger::every_hours(TimeOfDay::new(9, 0, 0).unwrap(), TimeOfDay::new(10, 0, 0).unwrap(), 5).unwrap();
  assert_eq!(collect_runs(&big_step, utc_ms(2026, 1, 9, 0, 0, 0), 2), vec![utc_ms(2026, 1, 9, 9, 0, 0), utc_ms(2026, 1, 10, 9, 0, 0)]);

  // repeat_count: 0 -> 1 run total, 2 -> 3 runs total.
  let once = DailyTimeIntervalTrigger::every_minutes(start, end, 30).unwrap().with_repeat_count(0);
  assert_eq!(collect_runs(&once, utc_ms(2026, 1, 9, 0, 0, 0), 5), vec![utc_ms(2026, 1, 9, 8, 30, 0)]);
  let thrice = DailyTimeIntervalTrigger::every_minutes(start, end, 30).unwrap().with_repeat_count(2);
  assert_eq!(collect_runs(&thrice, utc_ms(2026, 1, 9, 0, 0, 0), 5), vec![utc_ms(2026, 1, 9, 8, 30, 0), utc_ms(2026, 1, 9, 9, 0, 0), utc_ms(2026, 1, 9, 9, 30, 0)]);

  // Fixed UTC-05:00 offset: local 22:00 on Friday 2026-01-09 is 03:00 UTC on Saturday 2026-01-10.
  let offset = DailyTimeIntervalTrigger::every_hours(TimeOfDay::new(22, 0, 0).unwrap(), TimeOfDay::new(23, 0, 0).unwrap(), 1).unwrap().weekdays_only().with_utc_offset_secs(-5 * 3600).unwrap();
  assert_eq!(collect_runs(&offset, utc_ms(2026, 1, 10, 2, 0, 0), 3), vec![utc_ms(2026, 1, 10, 3, 0, 0), utc_ms(2026, 1, 10, 4, 0, 0), utc_ms(2026, 1, 13, 3, 0, 0)]);

  // From<DailyTimeIntervalTrigger> for CustomTrigger.
  let custom: CustomTrigger = trig.into();
  assert_eq!(custom.as_trigger().next_fire_ms(&TriggerContext::initial(utc_ms(2026, 1, 9, 8, 0, 0))), Some(utc_ms(2026, 1, 9, 8, 30, 0)));
}

#[test]
fn daily_trigger_i64_overflow_boundaries() {
  let trig = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(9, 0, 0).unwrap(), TimeOfDay::new(17, 0, 0).unwrap(), 30).unwrap().with_utc_offset_secs(-5 * 3600).unwrap();
  assert_eq!(trig.next_fire_ms(&TriggerContext::initial(i64::MAX)), None);
  assert_eq!(trig.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(i64::MAX), ..TriggerContext::initial(0) }), None);
  assert!(trig.next_fire_ms(&TriggerContext::initial(i64::MIN)).is_some());

  let pos_off = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(9, 0, 0).unwrap(), TimeOfDay::new(17, 0, 0).unwrap(), 30).unwrap().with_utc_offset_secs(5 * 3600).unwrap();
  assert_eq!(pos_off.next_fire_ms(&TriggerContext::initial(i64::MAX)), None);
  assert!(pos_off.next_fire_ms(&TriggerContext::initial(i64::MIN)).is_some());
}

#[cfg(feature = "cron-tz")]
mod tz {
  use super::*;
  use cordis_timer::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy};

  #[test]
  fn daily_trigger_reanchors_business_hours_across_dst_transitions() {
    // Every 45 min from 08:30 to 17:15 Mon-Fri in America/New_York.
    let trig = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(8, 30, 0).unwrap(), TimeOfDay::new(17, 15, 0).unwrap(), 45).unwrap().weekdays_only().in_timezone("America/New_York").unwrap();

    // Spring-forward: Sunday 2025-03-09. Friday 2025-03-07 is EST (UTC-5); Monday 2025-03-10 is EDT (UTC-4).
    // Friday slots 16:00 EST (21:00 UTC) and 16:45 EST (21:45 UTC); Monday first slots 08:30 EDT (12:30 UTC), 09:15 EDT (13:15 UTC).
    assert_eq!(collect_runs(&trig, utc_ms(2025, 3, 7, 21, 0, 0), 4), vec![utc_ms(2025, 3, 7, 21, 0, 0), utc_ms(2025, 3, 7, 21, 45, 0), utc_ms(2025, 3, 10, 12, 30, 0), utc_ms(2025, 3, 10, 13, 15, 0)]);

    // Fall-back: Sunday 2025-11-02. Friday 2025-10-31 is EDT (UTC-4); Monday 2025-11-03 is EST (UTC-5).
    // Friday slots 16:00 EDT (20:00 UTC) and 16:45 EDT (20:45 UTC); Monday first slots 08:30 EST (13:30 UTC), 09:15 EST (14:15 UTC).
    assert_eq!(
      collect_runs(&trig, utc_ms(2025, 10, 31, 20, 0, 0), 4),
      vec![utc_ms(2025, 10, 31, 20, 0, 0), utc_ms(2025, 10, 31, 20, 45, 0), utc_ms(2025, 11, 3, 13, 30, 0), utc_ms(2025, 11, 3, 14, 15, 0)]
    );

    // Serde round-trip under cron-tz preserves timezone and DST policy.
    let policy = DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::Both);
    let with_policy = trig.with_dst_policy(policy);
    let decoded: DailyTimeIntervalTrigger = postcard::from_bytes(&postcard::to_allocvec(&with_policy).unwrap()).unwrap();
    assert_eq!(decoded, with_policy);
    assert_eq!(decoded.timezone(), with_policy.timezone());
    assert_eq!(decoded.dst_policy(), policy);
  }

  #[test]
  fn daily_trigger_spring_forward_gap_shift_forward_and_skip() {
    // America/New_York 2025-03-09: 02:00 EST -> 03:00 EDT (transition at 07:00 UTC).
    let start = TimeOfDay::new(1, 30, 0).unwrap();
    let end = TimeOfDay::new(3, 30, 0).unwrap();
    let base = DailyTimeIntervalTrigger::every_minutes(start, end, 30).unwrap().in_timezone("America/New_York").unwrap();

    // ShiftForward: 01:30 (06:30 UTC), 02:00 -> shifted to 07:00 UTC, 02:30 & 03:00 also resolve to 07:00 UTC (deduplicated), 03:30 (07:30 UTC).
    let shift = base.clone().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::ShiftForward));
    assert_eq!(collect_runs(&shift, utc_ms(2025, 3, 9, 6, 0, 0), 4), vec![utc_ms(2025, 3, 9, 6, 30, 0), utc_ms(2025, 3, 9, 7, 0, 0), utc_ms(2025, 3, 9, 7, 30, 0), utc_ms(2025, 3, 10, 5, 30, 0)]);

    // Window entirely inside gap (02:15..02:45) with ShiftForward fires at exact transition 07:00 UTC even when queried at 07:00 UTC.
    let in_gap = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(2, 15, 0).unwrap(), TimeOfDay::new(2, 45, 0).unwrap(), 15)
      .unwrap()
      .in_timezone("America/New_York")
      .unwrap()
      .with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::ShiftForward));
    assert_eq!(collect_runs(&in_gap, utc_ms(2025, 3, 9, 7, 0, 0), 2), vec![utc_ms(2025, 3, 9, 7, 0, 0), utc_ms(2025, 3, 10, 6, 15, 0)]);

    // Skip: 01:30 (06:30 UTC), 02:00 & 02:30 skipped, 03:00 (07:00 UTC), 03:30 (07:30 UTC).
    let skip = base.with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
    assert_eq!(collect_runs(&skip, utc_ms(2025, 3, 9, 6, 0, 0), 4), vec![utc_ms(2025, 3, 9, 6, 30, 0), utc_ms(2025, 3, 9, 7, 0, 0), utc_ms(2025, 3, 9, 7, 30, 0), utc_ms(2025, 3, 10, 5, 30, 0)]);

    // 1-second interval with Skip jumps O(1) over the entire 3600-second gap.
    let per_sec_skip =
      DailyTimeIntervalTrigger::every_seconds(TimeOfDay::MIN, TimeOfDay::MAX, 1).unwrap().in_timezone("America/New_York").unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
    assert_eq!(per_sec_skip.next_fire_ms(&TriggerContext { last_scheduled_ms: Some(utc_ms(2025, 3, 9, 6, 59, 59)), ..TriggerContext::initial(0) }), Some(utc_ms(2025, 3, 9, 7, 0, 0)));
  }

  #[test]
  fn daily_trigger_fall_back_fold_first_second_both_and_mid_fold() {
    // America/New_York 2025-11-02: 01:00..02:00 occurs twice: EDT (05:00..06:00 UTC) and EST (06:00..07:00 UTC).
    let start = TimeOfDay::new(1, 0, 0).unwrap();
    let end = TimeOfDay::new(2, 30, 0).unwrap();
    let base = DailyTimeIntervalTrigger::every_minutes(start, end, 30).unwrap().in_timezone("America/New_York").unwrap();

    let first = base.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
    let second = base.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
    let both = base.with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));

    // From before fold (04:30 UTC):
    assert_eq!(collect_runs(&first, utc_ms(2025, 11, 2, 4, 30, 0), 4), vec![utc_ms(2025, 11, 2, 5, 0, 0), utc_ms(2025, 11, 2, 5, 30, 0), utc_ms(2025, 11, 2, 7, 0, 0), utc_ms(2025, 11, 2, 7, 30, 0)]);
    assert_eq!(collect_runs(&second, utc_ms(2025, 11, 2, 4, 30, 0), 4), vec![utc_ms(2025, 11, 2, 6, 0, 0), utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 11, 2, 7, 0, 0), utc_ms(2025, 11, 2, 7, 30, 0)]);
    assert_eq!(
      collect_runs(&both, utc_ms(2025, 11, 2, 4, 30, 0), 6),
      vec![utc_ms(2025, 11, 2, 5, 0, 0), utc_ms(2025, 11, 2, 5, 30, 0), utc_ms(2025, 11, 2, 6, 0, 0), utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 11, 2, 7, 0, 0), utc_ms(2025, 11, 2, 7, 30, 0),]
    );

    // Mid-fold first pass (05:15 UTC = 01:15 EDT):
    // First -> 05:30; Second -> 06:00 (01:00 EST precedes 01:30 EST!); Both -> 05:30 then 06:00.
    assert_eq!(collect_runs(&first, utc_ms(2025, 11, 2, 5, 15, 0), 2), vec![utc_ms(2025, 11, 2, 5, 30, 0), utc_ms(2025, 11, 2, 7, 0, 0)]);
    assert_eq!(collect_runs(&second, utc_ms(2025, 11, 2, 5, 15, 0), 3), vec![utc_ms(2025, 11, 2, 6, 0, 0), utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 11, 2, 7, 0, 0)]);
    assert_eq!(collect_runs(&both, utc_ms(2025, 11, 2, 5, 15, 0), 3), vec![utc_ms(2025, 11, 2, 5, 30, 0), utc_ms(2025, 11, 2, 6, 0, 0), utc_ms(2025, 11, 2, 6, 30, 0)]);

    // Mid-fold second pass (06:15 UTC = 01:15 EST): First jumps to 07:00; Second & Both fire 06:30 then 07:00.
    assert_eq!(collect_runs(&first, utc_ms(2025, 11, 2, 6, 15, 0), 1), vec![utc_ms(2025, 11, 2, 7, 0, 0)]);
    assert_eq!(collect_runs(&second, utc_ms(2025, 11, 2, 6, 15, 0), 2), vec![utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 11, 2, 7, 0, 0)]);
    assert_eq!(collect_runs(&both, utc_ms(2025, 11, 2, 6, 15, 0), 2), vec![utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 11, 2, 7, 0, 0)]);

    // 1-second interval under First jumps O(1) over the second pass of the fold.
    let per_sec_first = DailyTimeIntervalTrigger::every_seconds(TimeOfDay::MIN, TimeOfDay::MAX, 1)
      .unwrap()
      .in_timezone("America/New_York")
      .unwrap()
      .with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
    assert_eq!(per_sec_first.next_fire_ms(&TriggerContext::initial(utc_ms(2025, 11, 2, 6, 0, 1))), Some(utc_ms(2025, 11, 2, 7, 0, 0)));

    // apply_timezone_options & i64::MAX overflow.
    let ny = CronTimeZone::parse("America/New_York").unwrap();
    let custom: CustomTrigger = DailyTimeIntervalTrigger::every_minutes(start, end, 30).unwrap().into();
    assert_eq!(custom.apply_timezone_options(None, None).unwrap(), custom);
    let bound = custom.apply_timezone_options(Some(&ny), Some(DstPolicy::default().with_fold(DstFoldPolicy::Second))).unwrap();
    assert_eq!(bound.as_trigger().next_fire_ms(&TriggerContext::initial(utc_ms(2025, 11, 2, 4, 30, 0))), Some(utc_ms(2025, 11, 2, 6, 0, 0)));
    assert_eq!(bound.as_trigger().next_fire_ms(&TriggerContext::initial(i64::MAX)), None);
  }

  #[test]
  fn daily_trigger_summer_dst_skips_redundant_fold_probe_and_preserves_second_pass() {
    // America/New_York 2025 summer EDT segment ends at 2025-11-02 06:00:00 UTC (fall-back fold 01:00..02:00).
    let summer = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(9, 0, 0).unwrap(), TimeOfDay::new(10, 0, 0).unwrap(), 30).unwrap().in_timezone("America/New_York").unwrap();
    for fold in [DstFoldPolicy::First, DstFoldPolicy::Second, DstFoldPolicy::Both] {
      let trig = summer.clone().with_dst_policy(DstPolicy::default().with_fold(fold));
      // Mid-summer query (2025-07-15 12:30 UTC = 08:30 EDT) resolves well before init_seg.end_utc * 1_000.
      assert_eq!(collect_runs(&trig, utc_ms(2025, 7, 15, 12, 30, 0), 3), vec![utc_ms(2025, 7, 15, 13, 0, 0), utc_ms(2025, 7, 15, 13, 30, 0), utc_ms(2025, 7, 15, 14, 0, 0)]);
    }

    // Window entirely inside the fold (01:15..01:45): when queried at 05:50 UTC (01:50 EDT, late first pass),
    // Step 1 finds the next day's slot (> init_seg.end_utc * 1_000), so Step 2 must still return the second pass (06:15 UTC = 01:15 EST).
    let fold_only = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(1, 15, 0).unwrap(), TimeOfDay::new(1, 45, 0).unwrap(), 30).unwrap().in_timezone("America/New_York").unwrap();
    for fold in [DstFoldPolicy::Second, DstFoldPolicy::Both] {
      let trig = fold_only.clone().with_dst_policy(DstPolicy::default().with_fold(fold));
      assert_eq!(collect_runs(&trig, utc_ms(2025, 11, 2, 5, 50, 0), 3), vec![utc_ms(2025, 11, 2, 6, 15, 0), utc_ms(2025, 11, 2, 6, 45, 0), utc_ms(2025, 11, 3, 6, 15, 0)]);
    }
    // Under DstFoldPolicy::First, second pass is skipped and next fire is the following day (01:15 EST = 06:15 UTC).
    let fold_first = fold_only.with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::First));
    assert_eq!(collect_runs(&fold_first, utc_ms(2025, 11, 2, 5, 50, 0), 2), vec![utc_ms(2025, 11, 3, 6, 15, 0), utc_ms(2025, 11, 3, 6, 45, 0)]);

    // Exact transition boundary:
    // - At 04:45 UTC (00:45 EDT) under Second, Step 1 resolves 01:00 to 06:00 UTC (== init_seg.end_utc * 1_000) and skips Step 2.
    // - At 05:45 UTC (01:45 EDT) under Second/Both, Step 1 lands on the next day (> init_seg.end_utc * 1_000) and Step 2 returns 06:00 UTC.
    let at_boundary = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(1, 0, 0).unwrap(), TimeOfDay::new(1, 30, 0).unwrap(), 30).unwrap().in_timezone("America/New_York").unwrap();
    let boundary_second = at_boundary.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
    assert_eq!(collect_runs(&boundary_second, utc_ms(2025, 11, 2, 4, 45, 0), 3), vec![utc_ms(2025, 11, 2, 6, 0, 0), utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 11, 3, 6, 0, 0)]);
    for fold in [DstFoldPolicy::Second, DstFoldPolicy::Both] {
      let trig = at_boundary.clone().with_dst_policy(DstPolicy::default().with_fold(fold));
      assert_eq!(collect_runs(&trig, utc_ms(2025, 11, 2, 5, 45, 0), 3), vec![utc_ms(2025, 11, 2, 6, 0, 0), utc_ms(2025, 11, 2, 6, 30, 0), utc_ms(2025, 11, 3, 6, 0, 0)]);
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::*;
  use crate::common::{adv_ms, clock_now_ms};
  use cordis_core::Context;
  use cordis_timer::{DrainOutcome, ExclusionCalendar, JobOptions, TimerSchedule, TimerService};
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };
  use std::time::Duration;

  #[tokio::test(start_paused = true)]
  async fn daily_trigger_service_integration_calendar_pause_resume_reschedule() {
    let (root, timer) = (Context::new(), TimerService);
    // Use future dates (2030) so start_at_ms > real wall clock.
    // 2030-01-04 is Friday, 2030-01-07 is Monday (holiday), 2030-01-08 is Tuesday.
    let cal = ExclusionCalendar::new().exclude_date(2030, 1, 7).unwrap();
    let trig = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(8, 30, 0).unwrap(), TimeOfDay::new(17, 15, 0).unwrap(), 45).unwrap().weekdays_only();
    let opts = JobOptions::new().with_exclusion_calendar(Arc::new(cal)).with_start_at_ms(utc_ms(2030, 1, 4, 16, 0, 0)).with_end_at_ms(utc_ms(2030, 1, 8, 9, 30, 0)).with_max_runs(5);

    let handle = timer.schedule_in(&root, TimerSchedule::Custom(trig.into()), opts, || async {}).unwrap();

    // Friday 16:00, 16:45 -> skips weekend + holiday Monday 2030-01-07 -> Tuesday 08:30, 09:15 (end_at_ms caps before 10:00).
    assert_eq!(handle.next_runs(10), vec![utc_ms(2030, 1, 4, 16, 0, 0), utc_ms(2030, 1, 4, 16, 45, 0), utc_ms(2030, 1, 8, 8, 30, 0), utc_ms(2030, 1, 8, 9, 15, 0)]);

    // Pause, resume, and reschedule.
    assert!(handle.pause());
    assert!(handle.is_paused());
    assert!(handle.resume());
    assert!(!handle.is_paused());

    let resched = DailyTimeIntervalTrigger::every_hours(TimeOfDay::new(9, 0, 0).unwrap(), TimeOfDay::new(17, 0, 0).unwrap(), 4).unwrap().weekdays_only();
    handle.reschedule(TimerSchedule::Custom(resched.into())).unwrap();
    assert_eq!(handle.next_runs(4), vec![utc_ms(2030, 1, 4, 17, 0, 0), utc_ms(2030, 1, 8, 9, 0, 0)]);
    handle.cancel();

    // Verify actual firing & repeat_count completion with paused Tokio clock.
    let now_ms = clock_now_ms(&root, &timer);
    let count = Arc::new(AtomicUsize::new(0));
    let count_c = Arc::clone(&count);
    let fast_trig = DailyTimeIntervalTrigger::every_seconds(TimeOfDay::MIN, TimeOfDay::MAX, 1).unwrap().with_repeat_count(1);
    let fast_h = timer
      .schedule_in(&root, TimerSchedule::Custom(fast_trig.into()), JobOptions::new().with_start_at_ms(now_ms + 1_000), move || {
        let c = Arc::clone(&count_c);
        async move {
          c.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();
    adv_ms(1_500).await;
    adv_ms(1_500).await;
    adv_ms(1_500).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert!(!fast_h.is_active());

    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }
}

#[cfg(all(feature = "cron-tz", not(target_arch = "wasm32")))]
mod tz_native {
  use super::*;
  use cordis_core::Context;
  use cordis_timer::{CronTimeZone, DrainOutcome, DstFoldPolicy, DstGapPolicy, DstPolicy, JobOptions, TimerSchedule, TimerService};
  use std::time::Duration;

  #[tokio::test(start_paused = true)]
  async fn daily_trigger_job_options_propagate_timezone_and_dst_policy() {
    let (root, timer) = (Context::new(), TimerService);
    let ny = CronTimeZone::parse("America/New_York").unwrap();

    // 2030 America/New_York spring-forward: Sunday 2030-03-10 02:00 EST -> 03:00 EDT (07:00 UTC).
    let trig = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(1, 30, 0).unwrap(), TimeOfDay::new(3, 30, 0).unwrap(), 30).unwrap();
    let opts = JobOptions::new().with_timezone(ny).with_dst_policy(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::Both)).with_start_at_ms(utc_ms(2030, 3, 10, 6, 0, 0));
    let handle = timer.schedule_in(&root, TimerSchedule::Custom(trig.into()), opts, || async {}).unwrap();

    // 01:30 EST (06:30 UTC), 02:00 & 02:30 skipped, 03:00 EDT (07:00 UTC), 03:30 EDT (07:30 UTC).
    assert_eq!(handle.next_runs(3), vec![utc_ms(2030, 3, 10, 6, 30, 0), utc_ms(2030, 3, 10, 7, 0, 0), utc_ms(2030, 3, 10, 7, 30, 0)]);

    // Reschedule preserves JobOptions timezone & DstFoldPolicy::Both on 2030-11-03 fall-back.
    let fold_trig = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(1, 0, 0).unwrap(), TimeOfDay::new(2, 0, 0).unwrap(), 30).unwrap();
    handle.cancel();

    let fold_opts = JobOptions::new()
      .with_timezone(CronTimeZone::parse("America/New_York").unwrap())
      .with_dst_policy(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::Both))
      .with_start_at_ms(utc_ms(2030, 11, 3, 4, 30, 0));
    let fold_h = timer.schedule_in(&root, TimerSchedule::Custom(fold_trig.into()), fold_opts, || async {}).unwrap();
    assert_eq!(fold_h.next_runs(5), vec![utc_ms(2030, 11, 3, 5, 0, 0), utc_ms(2030, 11, 3, 5, 30, 0), utc_ms(2030, 11, 3, 6, 0, 0), utc_ms(2030, 11, 3, 6, 30, 0), utc_ms(2030, 11, 3, 7, 0, 0)]);

    fold_h.cancel();
    assert_eq!(timer.drain(Some(Duration::from_secs(1))).await, DrainOutcome::Idle);
    root.fiber().dispose().await.unwrap();
  }
}

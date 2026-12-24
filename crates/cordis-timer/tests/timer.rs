#![forbid(unsafe_code)]

use cordis_timer::{
  CivilDateTime, CronError, CronSchedule, DstPolicy, FixedOffset, LocalOffset, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS, TzOffsetResolver,
};

fn utc(year: i64, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> i64 {
  let y = year - i64::from(month <= 2);
  let era = (if y >= 0 { y } else { y - 399 }) / 400;
  let yoe = (y - era * 400) as u64;
  let doy = (153 * (if month > 2 { u64::from(month) - 3 } else { u64::from(month) + 9 }) + 2) / 5 + u64::from(day) - 1;
  let days = era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468;
  days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec)
}

fn upcoming(sched: &CronSchedule, mut after: i64, n: usize) -> Vec<i64> {
  (0..n)
    .map(|_| {
      let next = sched.next_utc_secs_after(after).expect("expected next run");
      after = next;
      next
    })
    .collect()
}

#[test]
fn cron_parsing_presets_names_wildcards_and_next_runs() {
  // 5-field, 6-field, presets, and case-insensitive month/weekday names.
  let every_5m: CronSchedule = "*/5 * * * *".parse().unwrap();
  assert_eq!(every_5m.expression(), "*/5 * * * *");
  assert_eq!(every_5m.to_string(), "*/5 * * * *");
  assert_eq!(upcoming(&every_5m, utc(2026, 3, 15, 10, 2, 30), 2), vec![utc(2026, 3, 15, 10, 5, 0), utc(2026, 3, 15, 10, 10, 0)]);

  let sec_step = CronSchedule::parse("*/15 0 12 * * *").unwrap();
  assert_eq!(sec_step.next_utc_millis_after(utc(2026, 3, 15, 12, 0, 0) * 1000 + 500), Some(utc(2026, 3, 15, 12, 0, 15) * 1000));

  for preset in ["@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly", "@DAILY"] {
    assert!(CronSchedule::parse(preset).is_ok(), "preset {preset} failed");
  }
  assert_eq!(CronSchedule::parse("@hourly").unwrap().next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 1, 1, 0, 0)));

  let named = CronSchedule::parse("0 0 9 * jan-dec sun,MON-fri").unwrap();
  assert_eq!(named.next_utc_secs_after(utc(2026, 6, 1, 8, 59, 59)), Some(utc(2026, 6, 1, 9, 0, 0)));

  // Question mark wildcards.
  let q_dom = CronSchedule::parse("0 0 ? * MON").unwrap();
  assert_eq!(q_dom.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 5, 0, 0, 0)));
  let q_dow = CronSchedule::parse("0 0 15 * ?").unwrap();
  assert_eq!(q_dow.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 15, 0, 0, 0)));
}

#[test]
fn cron_extended_specifiers_vixie_or_leap_years_and_pre_1970() {
  // L, L-N, LW, nW nearest-weekday boundaries (Sat 1st -> Mon 3rd; Sun 31st -> Fri 29th).
  let last_day = CronSchedule::parse("0 0 L * *").unwrap();
  assert_eq!(upcoming(&last_day, utc(2024, 1, 30, 0, 0, 0), 3), vec![utc(2024, 1, 31, 0, 0, 0), utc(2024, 2, 29, 0, 0, 0), utc(2024, 3, 31, 0, 0, 0)]);

  let l_minus = CronSchedule::parse("0 0 L-2 * *").unwrap();
  assert_eq!(l_minus.next_utc_secs_after(utc(2025, 2, 1, 0, 0, 0)), Some(utc(2025, 2, 26, 0, 0, 0)));

  let lw = CronSchedule::parse("0 0 LW * *").unwrap();
  assert_eq!(lw.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 30, 0, 0, 0))); // Jan 31 2026 is Sat -> Fri 30

  let nw1 = CronSchedule::parse("0 0 1W * *").unwrap();
  assert_eq!(nw1.next_utc_secs_after(utc(2025, 1, 31, 0, 0, 0)), Some(utc(2025, 2, 3, 0, 0, 0))); // Feb 1 2025 is Sat -> Mon 3

  let nw31 = CronSchedule::parse("0 0 31W * *").unwrap();
  assert_eq!(nw31.next_utc_secs_after(utc(2025, 8, 1, 0, 0, 0)), Some(utc(2025, 8, 29, 0, 0, 0))); // Aug 31 2025 is Sun -> Fri 29

  // dL (last Friday) and d#n (3rd Monday).
  let last_fri = CronSchedule::parse("0 0 * * 5L").unwrap();
  assert_eq!(last_fri.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 30, 0, 0, 0)));
  let third_mon = CronSchedule::parse("0 0 * * 1#3").unwrap();
  assert_eq!(third_mon.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 19, 0, 0, 0)));

  // Vixie OR semantics: impossible DOM (Feb 31) allowed when DOW is explicit, rejected when DOW is wildcard.
  assert!(CronSchedule::parse("0 0 31 2 *").is_err());
  let vixie = CronSchedule::parse("0 0 31 2 MON").unwrap();
  assert_eq!(vixie.next_utc_secs_after(utc(2026, 2, 1, 0, 0, 0)), Some(utc(2026, 2, 2, 0, 0, 0)));

  // Leap-year 8-year jump (2096 -> 2104, skipping non-leap 2100) and pre-1970 negative epoch.
  let feb29 = CronSchedule::parse("0 0 29 2 *").unwrap();
  assert_eq!(feb29.next_utc_secs_after(utc(2096, 2, 29, 0, 0, 0)), Some(utc(2104, 2, 29, 0, 0, 0)));
  assert_eq!(feb29.next_utc_secs_after(utc(1968, 1, 1, 0, 0, 0)), Some(utc(1968, 2, 29, 0, 0, 0)));

  // DOW 7 (Sunday) with step and timestamp overflow.
  let dow7 = CronSchedule::parse("0 0 * * 7/2").unwrap();
  assert_eq!(dow7.next_utc_secs_after(utc(2026, 1, 3, 0, 0, 0)), Some(utc(2026, 1, 4, 0, 0, 0)));
  assert_eq!(feb29.next_utc_secs_after(i64::MAX), None);
}

#[test]
fn cron_offsets_validation_and_postcard_wire_bounds() {
  // Fixed UTC offset + postcard round-trip.
  let sched = CronSchedule::parse_with_offset("0 9 L-1 * 5L", 9 * 3600).unwrap();
  assert_eq!(sched.utc_offset_secs(), 9 * 3600);
  let wire = postcard::to_allocvec(&sched).unwrap();
  let rt: CronSchedule = postcard::from_bytes(&wire).unwrap();
  assert_eq!(rt, sched);
  assert_eq!(rt.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), sched.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)));

  // Offset bounds.
  assert!(CronSchedule::parse_with_offset("* * * * *", MIN_UTC_OFFSET_SECS).is_ok());
  assert!(CronSchedule::parse_with_offset("* * * * *", MAX_UTC_OFFSET_SECS).is_ok());
  assert!(CronSchedule::parse_with_offset("* * * * *", MIN_UTC_OFFSET_SECS - 1).is_err());
  assert!(CronSchedule::parse_with_offset("* * * * *", MAX_UTC_OFFSET_SECS + 1).is_err());

  // Invalid expressions & extended tokens.
  for bad in [
    "", "@nope", "* * * *", "* * * * * * *", "60 * * * *", "* 24 * * *", "*/0 * * * *", "5- * * * *", "-2 * * * *", "1-2-3 * * * *", "0 0 L-0 * *", "0 0 L-31 * *", "0 0 32W * *", "0 0 * * 1#0",
    "0 0 * * 1#6", "0 0 * * 1#2#3", "0 0 * * 8L", "1,,2 * * * *", "0 0 30-31 2 *",
  ] {
    assert!(CronSchedule::parse(bad).is_err(), "expected error for {bad:?}");
  }

  // Oversized expression & excessive segments rejected in parse and postcard.
  let oversized = format!("{} * * * *", "0,".repeat(MAX_CRON_EXPR_BYTES));
  assert!(CronSchedule::parse(&oversized).is_err());
  let too_many_segs = format!("{} * * * *", vec!["0"; MAX_CRON_FIELD_SEGMENTS + 1].join(","));
  assert!(CronSchedule::parse(&too_many_segs).is_err());

  let bad_wire = postcard::to_allocvec(&(&oversized, 0i32)).unwrap();
  assert!(postcard::from_bytes::<CronSchedule>(&bad_wire).is_err());
  let bad_off_wire = postcard::to_allocvec(&("* * * * *", MAX_UTC_OFFSET_SECS + 1)).unwrap();
  assert!(postcard::from_bytes::<CronSchedule>(&bad_off_wire).is_err());

  // CronError serde round-trip & length bound.
  let err = CronSchedule::parse("").unwrap_err();
  let err_wire = postcard::to_allocvec(&err).unwrap();
  assert_eq!(postcard::from_bytes::<CronError>(&err_wire).unwrap(), err);
  let huge_err_wire = postcard::to_allocvec(&"x".repeat(4097)).unwrap();
  assert!(postcard::from_bytes::<CronError>(&huge_err_wire).is_err());
}

#[test]
fn cron_wrap_around_ranges_dow7_and_postcard_roundtrip() {
  // Hours wrap-around: 22-02 -> 22, 23, 0, 1, 2.
  let overnight = CronSchedule::parse("0 22-02 * * *").unwrap();
  assert_eq!(
    upcoming(&overnight, utc(2026, 1, 1, 21, 59, 59), 6),
    vec![utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 1, 23, 0, 0), utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 2, 1, 0, 0), utc(2026, 1, 2, 2, 0, 0), utc(2026, 1, 2, 22, 0, 0)]
  );

  // Hours wrap-around with continuous step: 22-04/2 -> 22, 0, 2, 4.
  let overnight_step = CronSchedule::parse("0 22-04/2 * * *").unwrap();
  assert_eq!(
    upcoming(&overnight_step, utc(2026, 1, 1, 21, 59, 59), 5),
    vec![utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 2, 2, 0, 0), utc(2026, 1, 2, 4, 0, 0), utc(2026, 1, 2, 22, 0, 0)]
  );

  // Seconds wrap-around with continuous step: 55-05/5 -> 55, 0, 5.
  let sec_wrap = CronSchedule::parse("55-05/5 * * * * *").unwrap();
  assert_eq!(upcoming(&sec_wrap, utc(2026, 1, 1, 0, 0, 54), 4), vec![utc(2026, 1, 1, 0, 0, 55), utc(2026, 1, 1, 0, 1, 0), utc(2026, 1, 1, 0, 1, 5), utc(2026, 1, 1, 0, 1, 55)]);

  // Minutes descending range: 5-2 -> 5..=59, 0..=2 (skips 3 and 4).
  let min_wrap = CronSchedule::parse("5-2 * * * *").unwrap();
  assert_eq!(upcoming(&min_wrap, utc(2026, 1, 1, 0, 1, 59), 3), vec![utc(2026, 1, 1, 0, 2, 0), utc(2026, 1, 1, 0, 5, 0), utc(2026, 1, 1, 0, 6, 0)]);

  // Day-of-month wrap-around: 28-2 -> 28, 29, 30, 31, 1, 2 (respecting month lengths).
  let dom_wrap = CronSchedule::parse("0 0 28-2 * *").unwrap();
  assert_eq!(upcoming(&dom_wrap, utc(2026, 2, 27, 0, 0, 0), 4), vec![utc(2026, 2, 28, 0, 0, 0), utc(2026, 3, 1, 0, 0, 0), utc(2026, 3, 2, 0, 0, 0), utc(2026, 3, 28, 0, 0, 0)]);

  // Month wrap-around: NOV-FEB -> 11, 12, 1, 2.
  let winter = CronSchedule::parse("0 0 1 NOV-FEB *").unwrap();
  assert_eq!(
    upcoming(&winter, utc(2026, 10, 31, 0, 0, 0), 5),
    vec![utc(2026, 11, 1, 0, 0, 0), utc(2026, 12, 1, 0, 0, 0), utc(2027, 1, 1, 0, 0, 0), utc(2027, 2, 1, 0, 0, 0), utc(2027, 11, 1, 0, 0, 0)]
  );

  // Weekday wrap-around: FRI-MON (2026-01-02 is Fri, 03 Sat, 04 Sun, 05 Mon).
  let fri_mon = CronSchedule::parse("0 0 * * FRI-MON").unwrap();
  assert_eq!(upcoming(&fri_mon, utc(2026, 1, 1, 0, 0, 0), 5), vec![utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 5, 0, 0, 0), utc(2026, 1, 9, 0, 0, 0)]);

  // SAT-SUN -> Sat (03), Sun (04), next Sat (10).
  let weekend = CronSchedule::parse("0 0 * * SAT-SUN").unwrap();
  assert_eq!(upcoming(&weekend, utc(2026, 1, 1, 0, 0, 0), 3), vec![utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 10, 0, 0, 0)]);

  // DOW 7 edge cases: 0-7 must match all 7 days; 5-7, FRI-7, and FRI-0 must match Fri, Sat, Sun.
  let all_days = CronSchedule::parse("0 0 * * 0-7").unwrap();
  assert_eq!(upcoming(&all_days, utc(2026, 1, 3, 0, 0, 0), 7), (4..=10).map(|d| utc(2026, 1, d, 0, 0, 0)).collect::<Vec<_>>());
  let fri_7 = CronSchedule::parse("0 0 * * FRI-7").unwrap();
  let five_7 = CronSchedule::parse("0 0 * * 5-7").unwrap();
  let fri_0 = CronSchedule::parse("0 0 * * FRI-0").unwrap();
  let expected_fri_sun = vec![utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 9, 0, 0, 0)];
  assert_eq!(upcoming(&fri_7, utc(2026, 1, 1, 0, 0, 0), 4), expected_fri_sun);
  assert_eq!(upcoming(&five_7, utc(2026, 1, 1, 0, 0, 0), 4), expected_fri_sun);
  assert_eq!(upcoming(&fri_0, utc(2026, 1, 1, 0, 0, 0), 4), expected_fri_sun);

  // 7-2 -> Sun, Mon, Tue; 7-7 -> Sun only; 1-7/2 matches 1-0/2 (Mon, Wed, Fri, Sun).
  let sun_tue = CronSchedule::parse("0 0 * * 7-2").unwrap();
  assert_eq!(upcoming(&sun_tue, utc(2026, 1, 3, 0, 0, 0), 4), vec![utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 5, 0, 0, 0), utc(2026, 1, 6, 0, 0, 0), utc(2026, 1, 11, 0, 0, 0)]);
  let sun_only = CronSchedule::parse("0 0 * * 7-7").unwrap();
  assert_eq!(upcoming(&sun_only, utc(2026, 1, 3, 0, 0, 0), 2), vec![utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 11, 0, 0, 0)]);
  let step_1_7 = CronSchedule::parse("0 0 * * 1-7/2").unwrap();
  let step_1_0 = CronSchedule::parse("0 0 * * 1-0/2").unwrap();
  assert_eq!(upcoming(&step_1_7, utc(2026, 1, 4, 0, 0, 0), 4), upcoming(&step_1_0, utc(2026, 1, 4, 0, 0, 0), 4));

  // Postcard round-trip preserves wrap-around expression and offset.
  let wire_sched = CronSchedule::parse_with_offset("0 22-02 * NOV-FEB FRI-MON", -18_000).unwrap();
  let bytes = postcard::to_allocvec(&wire_sched).unwrap();
  let decoded: CronSchedule = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(decoded, wire_sched);
  assert_eq!(decoded.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), wire_sched.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)));
}

/// Simulated America/New_York 2026 DST rules:
/// - Spring forward: 2026-03-08 02:00 EST (-5h) -> 03:00 EDT (-4h) at 07:00:00 UTC.
/// - Fall back:      2026-11-01 02:00 EDT (-4h) -> 01:00 EST (-5h) at 06:00:00 UTC.
#[derive(Clone, Copy)]
struct SimulatedNewYork2026;

impl SimulatedNewYork2026 {
  const EST: i32 = -5 * 3600;
  const EDT: i32 = -4 * 3600;
  fn spring_utc() -> i64 {
    utc(2026, 3, 8, 7, 0, 0)
  }
  fn fall_utc() -> i64 {
    utc(2026, 11, 1, 6, 0, 0)
  }
}

impl TzOffsetResolver for SimulatedNewYork2026 {
  fn offset_at_utc(&self, utc_secs: i64) -> i32 {
    if utc_secs >= Self::spring_utc() && utc_secs < Self::fall_utc() { Self::EDT } else { Self::EST }
  }
  fn resolve_local(&self, dt: CivilDateTime) -> LocalOffset {
    let local = utc(dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second);
    let u_est = local - i64::from(Self::EST);
    let u_edt = local - i64::from(Self::EDT);
    let est_ok = self.offset_at_utc(u_est) == Self::EST;
    let edt_ok = self.offset_at_utc(u_edt) == Self::EDT;
    match (edt_ok, est_ok) {
      (true, true) => LocalOffset::Ambiguous { earlier: Self::EDT, later: Self::EST },
      (true, false) => LocalOffset::Unique(Self::EDT),
      (false, true) => LocalOffset::Unique(Self::EST),
      (false, false) => LocalOffset::Skipped { transition_utc_secs: Self::spring_utc() },
    }
  }
}

fn upcoming_in<R: TzOffsetResolver>(sched: &CronSchedule, mut after: i64, resolver: &R, policy: DstPolicy, n: usize) -> Vec<i64> {
  (0..n)
    .map(|_| {
      let next = sched.next_utc_secs_after_in(after, resolver, policy).expect("expected next DST run");
      assert!(next > after, "next run must be strictly monotonic");
      after = next;
      next
    })
    .collect()
}

#[test]
fn cron_dst_fixed_offset_spring_forward_fall_back_and_guardrails() {
  // 1. FixedOffset bounds & exact parity with next_utc_secs_after / next_utc_millis_after.
  assert_eq!(FixedOffset::utc().utc_offset_secs(), 0);
  assert!(FixedOffset::new(MIN_UTC_OFFSET_SECS).is_ok());
  assert!(FixedOffset::new(MAX_UTC_OFFSET_SECS).is_ok());
  assert!(FixedOffset::new(MIN_UTC_OFFSET_SECS - 1).is_err());
  assert!(FixedOffset::new(MAX_UTC_OFFSET_SECS + 1).is_err());
  let fixed = FixedOffset::new(9 * 3600).unwrap();
  let fixed_sched = CronSchedule::parse_with_offset("0 30 9 * * *", 9 * 3600).unwrap();
  let t0 = utc(2026, 6, 1, 0, 0, 0);
  assert_eq!(fixed_sched.next_utc_secs_after_in(t0, &fixed, DstPolicy::default()), fixed_sched.next_utc_secs_after(t0));
  assert_eq!(fixed_sched.next_utc_millis_after_in(t0 * 1000 + 500, &fixed, DstPolicy::default()), fixed_sched.next_utc_millis_after(t0 * 1000 + 500));

  let ny = SimulatedNewYork2026;
  let daily_0230 = CronSchedule::parse("0 30 2 * * *").unwrap();

  // 2. Spring-forward gap (2026-03-08 02:30 does not exist):
  //    Mar 7 02:30 EST = 07:30 UTC; Mar 8 transition = 07:00 UTC (03:00 EDT); Mar 9 02:30 EDT = 06:30 UTC.
  let before_spring = utc(2026, 3, 7, 7, 0, 0);
  for shift_policy in [DstPolicy::ShiftEarlier, DstPolicy::ShiftLater, DstPolicy::ShiftBoth] {
    assert_eq!(
      upcoming_in(&daily_0230, before_spring, &ny, shift_policy, 3),
      vec![utc(2026, 3, 7, 7, 30, 0), utc(2026, 3, 8, 7, 0, 0), utc(2026, 3, 9, 6, 30, 0)],
      "spring-forward failed for {shift_policy:?}"
    );
  }
  for skip_policy in [DstPolicy::SkipEarlier, DstPolicy::SkipLater, DstPolicy::SkipBoth] {
    assert_eq!(upcoming_in(&daily_0230, before_spring, &ny, skip_policy, 2), vec![utc(2026, 3, 7, 7, 30, 0), utc(2026, 3, 9, 6, 30, 0)], "spring-forward skip failed for {skip_policy:?}");
  }

  // Multiple skipped times in the same gap coalesce to one transition fire under Shift without duplicate fire.
  let multi_gap = CronSchedule::parse("0 15,30 2 * * *").unwrap();
  assert_eq!(upcoming_in(&multi_gap, utc(2026, 3, 8, 6, 0, 0), &ny, DstPolicy::ShiftEarlier, 2), vec![utc(2026, 3, 8, 7, 0, 0), utc(2026, 3, 9, 6, 15, 0)]);

  // 3. Fall-back overlap (2026-11-01 01:30 occurs at 05:30 UTC [EDT] and 06:30 UTC [EST]):
  //    Oct 31 01:30 EDT = 05:30 UTC; Nov 2 01:30 EST = 06:30 UTC.
  let daily_0130 = CronSchedule::parse("0 30 1 * * *").unwrap();
  let before_fall = utc(2026, 10, 31, 5, 0, 0);
  for earlier_policy in [DstPolicy::ShiftEarlier, DstPolicy::SkipEarlier] {
    assert_eq!(
      upcoming_in(&daily_0130, before_fall, &ny, earlier_policy, 3),
      vec![utc(2026, 10, 31, 5, 30, 0), utc(2026, 11, 1, 5, 30, 0), utc(2026, 11, 2, 6, 30, 0)],
      "fall-back earlier failed for {earlier_policy:?}"
    );
  }
  for later_policy in [DstPolicy::ShiftLater, DstPolicy::SkipLater] {
    assert_eq!(
      upcoming_in(&daily_0130, before_fall, &ny, later_policy, 3),
      vec![utc(2026, 10, 31, 5, 30, 0), utc(2026, 11, 1, 6, 30, 0), utc(2026, 11, 2, 6, 30, 0)],
      "fall-back later failed for {later_policy:?}"
    );
  }
  for both_policy in [DstPolicy::ShiftBoth, DstPolicy::SkipBoth] {
    assert_eq!(
      upcoming_in(&daily_0130, before_fall, &ny, both_policy, 4),
      vec![utc(2026, 10, 31, 5, 30, 0), utc(2026, 11, 1, 5, 30, 0), utc(2026, 11, 1, 6, 30, 0), utc(2026, 11, 2, 6, 30, 0)],
      "fall-back both failed for {both_policy:?}"
    );
  }

  // Multi-time overlap: 01:15 and 01:30 under ShiftBoth must fire in exact UTC order:
  // 05:15 (01:15 EDT) -> 05:30 (01:30 EDT) -> 06:15 (01:15 EST) -> 06:30 (01:30 EST).
  let multi_overlap = CronSchedule::parse("0 15,30 1 * * *").unwrap();
  assert_eq!(
    upcoming_in(&multi_overlap, utc(2026, 11, 1, 5, 0, 0), &ny, DstPolicy::ShiftBoth, 4),
    vec![utc(2026, 11, 1, 5, 15, 0), utc(2026, 11, 1, 5, 30, 0), utc(2026, 11, 1, 6, 15, 0), utc(2026, 11, 1, 6, 30, 0)]
  );
  // Once-a-year Nov 1 01:15 mid-overlap under ShiftBoth still catches 06:15 UTC even though next year is 2027.
  let yearly_nov1 = CronSchedule::parse("0 15 1 1 11 *").unwrap();
  assert_eq!(yearly_nov1.next_utc_secs_after_in(utc(2026, 11, 1, 5, 30, 0), &ny, DstPolicy::ShiftBoth), Some(utc(2026, 11, 1, 6, 15, 0)));

  // 4. Guardrails: out-of-range offsets, degenerate always-skipped resolver, and i64 extremes return None cleanly.
  struct OutOfRangeResolver;
  impl TzOffsetResolver for OutOfRangeResolver {
    fn offset_at_utc(&self, _: i64) -> i32 {
      MAX_UTC_OFFSET_SECS + 1
    }
    fn resolve_local(&self, _: CivilDateTime) -> LocalOffset {
      LocalOffset::Unique(MAX_UTC_OFFSET_SECS + 1)
    }
  }
  struct AlwaysSkippedResolver;
  impl TzOffsetResolver for AlwaysSkippedResolver {
    fn offset_at_utc(&self, _: i64) -> i32 {
      0
    }
    fn resolve_local(&self, _: CivilDateTime) -> LocalOffset {
      LocalOffset::Skipped { transition_utc_secs: 0 }
    }
  }
  let every_sec = CronSchedule::parse("* * * * * *").unwrap();
  assert_eq!(every_sec.next_utc_secs_after_in(t0, &OutOfRangeResolver, DstPolicy::default()), None);
  assert_eq!(every_sec.next_utc_secs_after_in(t0, &AlwaysSkippedResolver, DstPolicy::SkipEarlier), None);
  assert_eq!(every_sec.next_utc_secs_after_in(t0, &AlwaysSkippedResolver, DstPolicy::ShiftEarlier), None);
  assert_eq!(every_sec.next_utc_secs_after_in(i64::MAX, &fixed, DstPolicy::default()), None);
  assert_eq!(every_sec.next_utc_secs_after_in(i64::MIN, &FixedOffset::new(-3600).unwrap(), DstPolicy::default()), None);
}

#[cfg(not(target_arch = "wasm32"))]
mod runtime_tests {
  use super::*;
  use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  use cordis_core::{Context, EffectOutput, ErrorEvent, Service as _};
  use cordis_timer::{TimerHandle, TimerService, cron_in_tz_with_clock, cron_with_clock};

  async fn yield_rounds(n: usize) {
    for _ in 0..n {
      tokio::task::yield_now().await;
    }
  }

  fn virtual_clock(base_ms: i64) -> impl Fn() -> i64 + Send + 'static {
    move || base_ms
  }

  #[tokio::test(start_paused = true)]
  async fn after_fires_once_handles_zero_delay_cancel_and_disposal() {
    assert_eq!(TimerService::NAME, "std:timer");
    let root = Context::new();
    let timer = TimerService;

    // 1. Normal firing + completed handle stays uncancelled after fiber disposal.
    let fired = Arc::new(AtomicUsize::new(0));
    let f1 = Arc::clone(&fired);
    let h_done = timer.after_in(&root, Duration::from_millis(50), async move {
      f1.fetch_add(1, Ordering::SeqCst);
    });
    assert!(h_done.is_active());
    tokio::time::advance(Duration::from_millis(49)).await;
    yield_rounds(3).await;
    assert_eq!(fired.load(Ordering::SeqCst), 0);
    tokio::time::advance(Duration::from_millis(1)).await;
    yield_rounds(4).await;
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    assert!(!h_done.is_active() && !h_done.is_cancelled());

    // 2. Zero duration fires promptly.
    let f2 = Arc::clone(&fired);
    let h_zero = timer.after_in(&root, Duration::ZERO, async move {
      f2.fetch_add(1, Ordering::SeqCst);
    });
    yield_rounds(4).await;
    assert_eq!(fired.load(Ordering::SeqCst), 2);
    assert!(!h_zero.is_active() && !h_zero.is_cancelled());

    // 3. Explicit cancel/dispose drops abort subscription and prevents firing.
    let cancelled_fired = Arc::new(AtomicUsize::new(0));
    let cf = Arc::clone(&cancelled_fired);
    let h_cancel = timer.after_in(&root, Duration::from_millis(100), async move {
      cf.fetch_add(1, Ordering::SeqCst);
    });
    h_cancel.dispose();
    assert!(h_cancel.is_cancelled() && !h_cancel.is_active());
    tokio::time::advance(Duration::from_millis(200)).await;
    yield_rounds(4).await;
    assert_eq!(cancelled_fired.load(Ordering::SeqCst), 0);

    // 4. Sleeping timer becomes cancelled on fiber disposal while completed timer stays uncancelled.
    let h_sleep = timer.after_in(&root, Duration::from_secs(10), async {});
    assert!(h_sleep.is_active());
    root.fiber().dispose().await.unwrap();
    assert!(h_sleep.is_cancelled() && !h_sleep.is_active());
    assert!(!h_done.is_cancelled());
  }

  #[tokio::test(start_paused = true)]
  async fn every_repeats_non_overlapping_clamps_zero_and_cancels() {
    let root = Context::new();
    let timer = TimerService;

    // Non-overlapping delay: callback takes 30ms on a 20ms period -> next tick is 20ms AFTER completion.
    let ticks = Arc::new(AtomicUsize::new(0));
    let t = Arc::clone(&ticks);
    let h = timer.every_in(&root, Duration::from_millis(20), move || {
      let t = Arc::clone(&t);
      async move {
        t.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(30)).await;
      }
    });
    tokio::time::advance(Duration::from_millis(20)).await;
    yield_rounds(4).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(30)).await; // callback finishes at t=50ms, schedules next at t=70ms
    yield_rounds(4).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(19)).await;
    yield_rounds(4).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(1)).await;
    yield_rounds(4).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 2);
    h.cancel();
    yield_rounds(4).await;
    assert!(h.is_cancelled() && !h.is_active());

    // Zero duration clamps to 1ms deterministically under paused clock.
    let zticks = Arc::new(AtomicUsize::new(0));
    let zt = Arc::clone(&zticks);
    let hz = timer.every_in(&root, Duration::ZERO, move || {
      let zt = Arc::clone(&zt);
      async move {
        zt.fetch_add(1, Ordering::SeqCst);
      }
    });
    tokio::time::advance(Duration::from_millis(5)).await;
    yield_rounds(6).await;
    let c = zticks.load(Ordering::SeqCst);
    assert!((1..=6).contains(&c), "expected 1ms clamped ticks, got {c}");
    hz.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_accuracy_missed_ticks_clock_jumps_pre_1970_and_exhaustion() {
    let root = Context::new();

    // 1. Accurate firing + skips missed ticks (no backlog burst) + stops on cancel.
    let base_ms = utc(2026, 6, 1, 0, 0, 0) * 1000;
    let sched = CronSchedule::parse("* * * * * *").unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let h = cron_with_clock(&root, sched, virtual_clock(base_ms), move || {
      let c = Arc::clone(&c);
      async move {
        c.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(2500)).await;
      }
    });
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(2500)).await; // callback finishes at t=3.5s, schedules next at t=4.0s
    yield_rounds(4).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(500)).await;
    yield_rounds(4).await;
    assert_eq!(count.load(Ordering::SeqCst), 2, "must skip missed ticks without burst");
    h.cancel();
    yield_rounds(4).await;
    assert!(h.is_cancelled());

    // 2. Forward & backward wall-clock jumps.
    let clock = Arc::new(AtomicI64::new(utc(2026, 6, 1, 0, 0, 0) * 1000));
    let c_read = Arc::clone(&clock);
    let jcount = Arc::new(AtomicUsize::new(0));
    let jc = Arc::clone(&jcount);
    let hj = cron_with_clock(
      &root,
      CronSchedule::parse("0 * * * * *").unwrap(),
      move || c_read.load(Ordering::SeqCst),
      move || {
        let jc = Arc::clone(&jc);
        async move {
          jc.fetch_add(1, Ordering::SeqCst);
        }
      },
    );
    yield_rounds(3).await;
    // Jump forward 5 minutes -> fires once (no 5-tick burst).
    clock.fetch_add(300_000, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(31)).await;
    yield_rounds(4).await;
    assert_eq!(jcount.load(Ordering::SeqCst), 1);
    // Jump backward 2 minutes -> does NOT fire early.
    clock.fetch_sub(120_000, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(31)).await;
    yield_rounds(4).await;
    assert_eq!(jcount.load(Ordering::SeqCst), 1);
    hj.cancel();

    // 3. Pre-1970 negative epoch fires deterministically.
    let pre = Arc::new(AtomicUsize::new(0));
    let pc = Arc::clone(&pre);
    let hp = cron_with_clock(&root, CronSchedule::parse("* * * * * *").unwrap(), virtual_clock(utc(1969, 12, 31, 23, 59, 58) * 1000), move || {
      let pc = Arc::clone(&pc);
      async move {
        pc.fetch_add(1, Ordering::SeqCst);
      }
    });
    tokio::time::advance(Duration::from_secs(2)).await;
    yield_rounds(4).await;
    assert!(pre.load(Ordering::SeqCst) >= 1);
    hp.cancel();

    // 4. Exhausted schedule & extreme Duration::MAX do not panic and exit cleanly.
    let he = cron_with_clock(&root, CronSchedule::parse("0 0 29 2 *").unwrap(), || i64::MAX - 1000, || async {});
    yield_rounds(4).await;
    assert!(!he.is_active() && !he.is_cancelled());
    let hmax = TimerService.after_in(&root, Duration::MAX, async {});
    yield_rounds(3).await;
    hmax.cancel();

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn panic_isolation_and_error_event_reporting() {
    let root = Context::new();
    let timer = TimerService;
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let ec = Arc::clone(&errors);
    let _sub = root.events().on::<ErrorEvent, _>(
      move |rep| {
        ec.lock().unwrap().push(rep.error.to_string());
        Ok(())
      },
      cordis_core::EventOptions::default(),
    );

    // 1. after_in panic reports to ErrorEvent without affecting concurrent timer.
    let ok_ran = Arc::new(AtomicBool::new(false));
    let okc = Arc::clone(&ok_ran);
    let hp = timer.after_in(&root, Duration::from_millis(10), async { panic!("after boom") });
    let _hok = timer.after_in(&root, Duration::from_millis(10), async move {
      okc.store(true, Ordering::SeqCst);
    });
    tokio::time::advance(Duration::from_millis(10)).await;
    yield_rounds(6).await;
    assert!(ok_ran.load(Ordering::SeqCst));
    assert!(hp.is_cancelled() && !hp.is_active());

    // 2. every_in survives sync and async panics and continues firing.
    let calls = Arc::new(AtomicUsize::new(0));
    let successes = Arc::new(AtomicUsize::new(0));
    let (cc, sc) = (Arc::clone(&calls), Arc::clone(&successes));
    let he = timer.every_in(&root, Duration::from_millis(10), move || {
      let n = cc.fetch_add(1, Ordering::SeqCst);
      if n == 0 {
        panic!("every sync boom");
      }
      let sc = Arc::clone(&sc);
      async move {
        if n == 1 {
          panic!("every async boom");
        }
        sc.fetch_add(1, Ordering::SeqCst);
      }
    });
    for _ in 0..4 {
      tokio::time::advance(Duration::from_millis(10)).await;
      yield_rounds(4).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(successes.load(Ordering::SeqCst), 2);
    he.cancel();

    // 3. cron_with_clock survives sync and async panics.
    let ccalls = Arc::new(AtomicUsize::new(0));
    let csucc = Arc::new(AtomicUsize::new(0));
    let (ccc, csc) = (Arc::clone(&ccalls), Arc::clone(&csucc));
    let hc = cron_with_clock(&root, CronSchedule::parse("* * * * * *").unwrap(), virtual_clock(utc(2026, 6, 1, 0, 0, 0) * 1000), move || {
      let n = ccc.fetch_add(1, Ordering::SeqCst);
      if n == 0 {
        panic!("cron sync boom");
      }
      let csc = Arc::clone(&csc);
      async move {
        if n == 1 {
          panic!("cron async boom");
        }
        csc.fetch_add(1, Ordering::SeqCst);
      }
    });
    for _ in 0..3 {
      tokio::time::advance(Duration::from_secs(1)).await;
      yield_rounds(4).await;
    }
    assert_eq!(ccalls.load(Ordering::SeqCst), 3);
    assert_eq!(csucc.load(Ordering::SeqCst), 1);
    hc.cancel();

    let errs = errors.lock().unwrap().clone();
    assert_eq!(errs.len(), 5, "expected 5 panic reports, got {errs:?}");
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn scoped_panic_delivers_to_matching_listener_only() {
    let root = Context::new();
    let timer = TimerService;
    let scope_a = root.with_child_scope();
    let scope_b = root.with_child_scope();

    let errors_a = Arc::new(Mutex::new(Vec::<String>::new()));
    let errors_b = Arc::new(Mutex::new(Vec::<String>::new()));
    let ea = Arc::clone(&errors_a);
    let eb = Arc::clone(&errors_b);
    let _sub_a = scope_a
      .on_error(move |rep| {
        ea.lock().unwrap().push(rep.error.to_string());
        Ok(())
      })
      .unwrap();
    let _sub_b = scope_b
      .on_error(move |rep| {
        eb.lock().unwrap().push(rep.error.to_string());
        Ok(())
      })
      .unwrap();

    let hp = timer.after_in(&scope_a, Duration::from_millis(10), async {
      panic!("scoped-a-boom");
    });
    tokio::time::advance(Duration::from_millis(10)).await;
    yield_rounds(6).await;

    assert!(hp.is_cancelled() && !hp.is_active());
    let got_a = errors_a.lock().unwrap().clone();
    let got_b = errors_b.lock().unwrap().clone();
    assert_eq!(got_a.len(), 1, "expected matching scope listener to receive panic, got {got_a:?}");
    assert!(got_a[0].contains("timer after panicked: scoped-a-boom"), "unexpected error message: {}", got_a[0]);
    assert!(got_b.is_empty(), "unrelated sibling scope listener must not receive panic, got {got_b:?}");

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn isolated_scope_panic_falls_back_to_stderr_when_only_sibling_listens() {
    const PROBE_ENV: &str = "CORDIS_TIMER_STDERR_FALLBACK_PROBE";
    const PANIC_MSG: &str = "isolated-sibling-stderr-probe";

    if std::env::var_os(PROBE_ENV).is_some() {
      let root = Context::new();
      let timer = TimerService;
      let sibling_scope = root.with_child_scope();
      let timer_scope = root.with_child_scope();

      let sibling_errors = Arc::new(Mutex::new(Vec::<String>::new()));
      let se = Arc::clone(&sibling_errors);
      let _sub = sibling_scope
        .on_error(move |rep| {
          se.lock().unwrap().push(rep.error.to_string());
          Ok(())
        })
        .unwrap();

      // Root-wide listener count is non-zero because of the sibling scope,
      // even though timer_scope itself has zero matching listeners.
      assert!(timer_scope.has_hooks_of::<ErrorEvent>());

      let hp = timer.after_in(&timer_scope, Duration::from_millis(10), async {
        panic!("{PANIC_MSG}");
      });
      tokio::time::advance(Duration::from_millis(10)).await;
      yield_rounds(6).await;

      assert!(hp.is_cancelled() && !hp.is_active());
      assert!(sibling_errors.lock().unwrap().is_empty(), "sibling scope listener must not receive timer_scope panic");
      root.fiber().dispose().await.unwrap();
      return;
    }

    let exe = std::env::current_exe().expect("current test binary path");
    let output = std::process::Command::new(exe)
      .args(["--exact", "runtime_tests::isolated_scope_panic_falls_back_to_stderr_when_only_sibling_listens", "--nocapture"])
      .env(PROBE_ENV, "1")
      .output()
      .expect("spawn stderr fallback probe subprocess");

    assert!(
      output.status.success(),
      "stderr fallback probe subprocess failed: status={:?}\nstdout={}\nstderr={}",
      output.status,
      String::from_utf8_lossy(&output.stdout),
      String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("[cordis] error in "), "expected Context::report_error stderr fallback prefix, got stderr:\n{stderr}");
    assert!(stderr.contains(&format!("timer after panicked: {PANIC_MSG}")), "expected panic message in Context::report_error stderr fallback, got stderr:\n{stderr}");
  }

  #[tokio::test(start_paused = true)]
  async fn fiber_scoping_stale_contexts_and_self_disposal_without_deadlock() {
    let root = Context::new();
    let timer = TimerService;

    // 1. Stale generation context rejects scheduling with cancelled handle.
    let ctxs = Arc::new(Mutex::new(Vec::<Context>::new()));
    let cc = Arc::clone(&ctxs);
    let child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        cc.lock().unwrap().push(ctx);
        Ok(EffectOutput::None)
      })
      .unwrap();
    child.await_active().await.unwrap();
    child.restart().unwrap();
    child.await_active().await.unwrap();
    let (stale_ctx, fresh_ctx) = {
      let g = ctxs.lock().unwrap();
      (g[0].clone(), g[1].clone())
    };

    let h_stale = timer.after_in(&stale_ctx, Duration::from_millis(1), async {});
    assert!(h_stale.is_cancelled() && !h_stale.is_active());

    // 2. Child fiber disposal cancels child timer while root timer stays active.
    let h_child = timer.every_in(&fresh_ctx, Duration::from_millis(50), || async {});
    let h_root = timer.every_in(&root, Duration::from_millis(50), || async {});
    child.dispose().await.unwrap();
    assert!(h_child.is_cancelled() && !h_child.is_active());
    assert!(h_root.is_active());
    h_root.cancel();

    // 3. Self-disposal from inside a timer callback completes without deadlock.
    let dropped = Arc::new(AtomicBool::new(false));
    let dc = Arc::clone(&dropped);
    let self_child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        let dc = Arc::clone(&dc);
        let c = ctx.clone();
        let _: TimerHandle = TimerService.after_in(&ctx, Duration::from_millis(10), async move {
          struct DropFlag(Arc<AtomicBool>);
          impl Drop for DropFlag {
            fn drop(&mut self) {
              self.0.store(true, Ordering::SeqCst);
            }
          }
          let _flag = DropFlag(dc);
          let _ = c.fiber().dispose().await;
        });
        Ok(EffectOutput::None)
      })
      .unwrap();
    self_child.await_active().await.unwrap();
    tokio::time::advance(Duration::from_millis(10)).await;
    yield_rounds(8).await;
    assert!(dropped.load(Ordering::SeqCst), "self-disposing timer callback must unwind/drop without deadlock");
    assert_eq!(self_child.state(), cordis_core::FiberState::Disposed);

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_in_tz_re_resolves_offsets_across_spring_forward_and_fall_back() {
    let root = Context::new();
    let timer = TimerService;

    // 1. Spring-forward transition: daily 02:30 in SimulatedNewYork2026 under ShiftEarlier.
    //    Start at 2026-03-07 07:29:59 UTC (02:29:59 EST).
    //    Expect fires at:
    //      t1 = 2026-03-07 07:30:00 UTC (02:30 EST, +1s)
    //      t2 = 2026-03-08 07:00:00 UTC (03:00 EDT transition, +23h30m)
    //      t3 = 2026-03-09 06:30:00 UTC (02:30 EDT, +23h30m)
    let spring_clock = Arc::new(AtomicI64::new(utc(2026, 3, 7, 7, 29, 59) * 1000));
    let sc_read = Arc::clone(&spring_clock);
    let sc_rec = Arc::clone(&spring_clock);
    let spring_fires = Arc::new(Mutex::new(Vec::<i64>::new()));
    let sf = Arc::clone(&spring_fires);
    let hs = cron_in_tz_with_clock(
      &root,
      CronSchedule::parse("0 30 2 * * *").unwrap(),
      SimulatedNewYork2026,
      DstPolicy::ShiftEarlier,
      move || sc_read.load(Ordering::SeqCst),
      move || {
        let sf = Arc::clone(&sf);
        let now = sc_rec.load(Ordering::SeqCst);
        async move {
          sf.lock().unwrap().push(now);
        }
      },
    );
    yield_rounds(3).await;
    for target in [utc(2026, 3, 7, 7, 30, 0), utc(2026, 3, 8, 7, 0, 0), utc(2026, 3, 9, 6, 30, 0)] {
      spring_clock.store(target * 1000, Ordering::SeqCst);
      tokio::time::advance(Duration::from_secs(31)).await;
      yield_rounds(4).await;
    }
    assert_eq!(*spring_fires.lock().unwrap(), vec![utc(2026, 3, 7, 7, 30, 0) * 1000, utc(2026, 3, 8, 7, 0, 0) * 1000, utc(2026, 3, 9, 6, 30, 0) * 1000]);
    hs.cancel();

    // 2. Fall-back transition: daily 01:30 in SimulatedNewYork2026 under ShiftBoth.
    //    Start at 2026-11-01 05:29:59 UTC (01:29:59 EDT).
    //    Expect fires at 05:30 UTC (01:30 EDT), 06:30 UTC (01:30 EST), and next day 06:30 UTC (01:30 EST).
    let fall_clock = Arc::new(AtomicI64::new(utc(2026, 11, 1, 5, 29, 59) * 1000));
    let fc_read = Arc::clone(&fall_clock);
    let fc_rec = Arc::clone(&fall_clock);
    let fall_fires = Arc::new(Mutex::new(Vec::<i64>::new()));
    let ff = Arc::clone(&fall_fires);
    let hf = cron_in_tz_with_clock(
      &root,
      CronSchedule::parse("0 30 1 * * *").unwrap(),
      Arc::new(SimulatedNewYork2026),
      DstPolicy::ShiftBoth,
      move || fc_read.load(Ordering::SeqCst),
      move || {
        let ff = Arc::clone(&ff);
        let now = fc_rec.load(Ordering::SeqCst);
        async move {
          ff.lock().unwrap().push(now);
        }
      },
    );
    yield_rounds(3).await;
    for target in [utc(2026, 11, 1, 5, 30, 0), utc(2026, 11, 1, 6, 30, 0), utc(2026, 11, 2, 6, 30, 0)] {
      fall_clock.store(target * 1000, Ordering::SeqCst);
      tokio::time::advance(Duration::from_secs(31)).await;
      yield_rounds(4).await;
    }
    assert_eq!(*fall_fires.lock().unwrap(), vec![utc(2026, 11, 1, 5, 30, 0) * 1000, utc(2026, 11, 1, 6, 30, 0) * 1000, utc(2026, 11, 2, 6, 30, 0) * 1000]);
    hf.cancel();

    // 3. Smoke-check TimerService::cron_in_tz API and cancellation on fiber disposal.
    let h_api = timer.cron_in_tz(&root, CronSchedule::parse("0 0 0 1 1 *").unwrap(), FixedOffset::utc(), DstPolicy::default(), || async {});
    assert!(h_api.is_active());
    root.fiber().dispose().await.unwrap();
    assert!(h_api.is_cancelled());
  }
}

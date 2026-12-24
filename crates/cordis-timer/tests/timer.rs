#![forbid(unsafe_code)]

use std::iter::FusedIterator;

use cordis_timer::{CronError, CronPrevious, CronSchedule, CronUpcoming, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};

fn utc(year: i64, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> i64 {
  let y = year - i64::from(month <= 2);
  let era = (if y >= 0 { y } else { y - 399 }) / 400;
  let yoe = (y - era * 400) as u64;
  let doy = (153 * (if month > 2 { u64::from(month) - 3 } else { u64::from(month) + 9 }) + 2) / 5 + u64::from(day) - 1;
  let days = era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468;
  days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec)
}

#[test]
fn parses_5_field_6_field_and_presets() {
  let five = CronSchedule::parse("*/15 9-17 1,15 JAN-MAR MON-FRI").unwrap();
  assert_eq!(five.expression(), "*/15 9-17 1,15 JAN-MAR MON-FRI");
  assert_eq!(five.utc_offset_secs(), 0);

  let six = CronSchedule::parse("30 */5 * * * 0,7").unwrap();
  assert_eq!(six.to_string(), "30 */5 * * * 0,7");

  for preset in ["@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"] {
    let sched: CronSchedule = preset.parse().unwrap();
    assert_eq!(sched.expression(), preset);
  }
}

#[test]
fn computes_next_utc_secs_and_millis() {
  // 2025-01-01T00:00:00Z = 1735689600
  let base = 1_735_689_600i64;
  let hourly = CronSchedule::parse("@hourly").unwrap();
  assert_eq!(hourly.next_utc_secs_after(base - 1), Some(base));
  assert_eq!(hourly.next_utc_secs_after(base), Some(base + 3600));
  assert_eq!(hourly.next_utc_millis_after(base * 1000 + 500), Some((base + 3600) * 1000));

  // 6-field every 10 seconds
  let every10 = CronSchedule::parse("*/10 * * * * *").unwrap();
  assert_eq!(every10.next_utc_secs_after(base), Some(base + 10));
  assert_eq!(every10.next_utc_secs_after(base + 9), Some(base + 10));
  assert_eq!(every10.next_utc_secs_after(base + 10), Some(base + 20));
}

#[test]
fn vixie_dom_dow_or_semantics_and_leap_year_8_year_jump() {
  // Both DOM and DOW non-wildcard -> OR semantics.
  // 2025-01-01 is Wednesday (3). Matching DOM=15 OR DOW=WED should match Jan 1 00:00:00Z.
  let or_sched = CronSchedule::parse("0 0 15 * WED").unwrap();
  assert_eq!(or_sched.next_utc_secs_after(1_735_689_599), Some(1_735_689_600));

  // Feb 29 across non-leap century boundary: 2096-02-29 -> 2104-02-29
  let leap = CronSchedule::parse("0 0 29 2 *").unwrap();
  // 2096-02-29T00:00:00Z = 3981312000
  // 2104-02-29T00:00:00Z = 4233686400
  assert_eq!(leap.next_utc_secs_after(3_981_311_999), Some(3_981_312_000));
  assert_eq!(leap.next_utc_secs_after(3_981_312_000), Some(4_233_686_400));
}

#[test]
fn vixie_dom_dow_accepts_impossible_dom_with_explicit_dow_while_rejecting_dom_only() {
  // Under Vixie OR semantics, DOM=31 in Feb with DOW=1 (Monday) matches February Mondays.
  let feb_mon = CronSchedule::parse("0 0 31 2 1").unwrap();
  let runs: Vec<i64> = feb_mon.upcoming_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)).take(4).collect();
  assert_eq!(runs, vec![utc(2025, 2, 3, 0, 0, 0), utc(2025, 2, 10, 0, 0, 0), utc(2025, 2, 17, 0, 0, 0), utc(2025, 2, 24, 0, 0, 0)]);
  assert!(feb_mon.matches_utc_secs(utc(2025, 2, 3, 0, 0, 0)));
  assert!(!feb_mon.matches_utc_secs(utc(2025, 2, 4, 0, 0, 0)));
  assert!(!feb_mon.matches_utc_secs(utc(2025, 3, 3, 0, 0, 0)));

  // DOM=31 in April with explicit DOW=MON also matches April Mondays.
  let apr_mon = CronSchedule::parse("0 0 31 4 MON").unwrap();
  let apr_runs: Vec<i64> = apr_mon.upcoming_utc_secs_after(utc(2025, 3, 31, 0, 0, 0)).take(2).collect();
  assert_eq!(apr_runs, vec![utc(2025, 4, 7, 0, 0, 0), utc(2025, 4, 14, 0, 0, 0)]);

  // Impossible DOM-only expressions (wildcard DOW) remain rejected with the existing error message.
  for expr in ["0 0 30 2 *", "0 0 31 4 *", "0 0 30 2 ?", "0 0 31 4 ?"] {
    let err = CronSchedule::parse(expr).unwrap_err();
    assert_eq!(err.to_string(), "cron month and day-of-month combination can never occur", "unexpected error for '{expr}'");
  }
}

#[test]
fn fixed_utc_offset_and_serde_round_trip() {
  // Daily at 00:00 UTC+09:00 = 15:00Z previous day.
  let sched = CronSchedule::parse_with_offset("0 0 * * *", 9 * 3600).unwrap();
  assert_eq!(sched.utc_offset_secs(), 9 * 3600);
  // 2025-01-01T15:00:00Z = 1735743600 -> 2025-01-02T00:00:00+09:00
  assert_eq!(sched.next_utc_secs_after(1_735_743_599), Some(1_735_743_600));
  assert_eq!(sched.next_utc_secs_after(1_735_689_600), Some(1_735_743_600));

  let bytes = postcard::to_allocvec(&sched).unwrap();
  let decoded: CronSchedule = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(decoded, sched);

  assert!(CronSchedule::parse_with_offset("@daily", MIN_UTC_OFFSET_SECS).is_ok());
  assert!(CronSchedule::parse_with_offset("@daily", MAX_UTC_OFFSET_SECS).is_ok());
  let err = CronSchedule::parse_with_offset("@daily", MIN_UTC_OFFSET_SECS - 1).unwrap_err();
  assert!(err.to_string().contains("out of range"));
}

#[test]
fn rejects_invalid_cron_expressions() {
  let cases = [
    ("   ", "empty"),
    ("@nope", "unknown cron preset"),
    ("* * *", "expected 5 or 6"),
    ("1,,2 * * * *", "empty segment"),
    ("*/0 * * * *", "step value must be > 0"),
    ("10-5 * * * *", "invalid range"),
    ("60 * * * *", "out of range"),
    ("0 0 30 2 *", "can never occur"),
    ("0 0 31 4 *", "can never occur"),
    ("abc * * * *", "invalid token"),
    ("1/2/3 * * * *", "invalid token"),
    ("1-2-3 * * * *", "invalid token"),
  ];
  for (expr, expected) in cases {
    let err = CronSchedule::parse(expr).unwrap_err();
    assert!(err.to_string().contains(expected), "expected '{expected}' in error '{err}' for '{expr}'");
  }
}

#[test]
fn parses_all_month_and_weekday_names_case_insensitively() {
  let months = [("jan", 1), ("Feb", 2), ("MAR", 3), ("apr", 4), ("May", 5), ("JUN", 6), ("jul", 7), ("Aug", 8), ("SEP", 9), ("oct", 10), ("Nov", 11), ("DEC", 12)];
  for (name, num) in months {
    let by_name = CronSchedule::parse(&format!("0 0 1 {name} *")).unwrap();
    let by_num = CronSchedule::parse(&format!("0 0 1 {num} *")).unwrap();
    assert_eq!(by_name.next_utc_secs_after(1_735_689_599), by_num.next_utc_secs_after(1_735_689_599), "month {name} should match {num}");
  }

  let days = [("sun", 0), ("Mon", 1), ("TUE", 2), ("wed", 3), ("Thu", 4), ("FRI", 5), ("sat", 6)];
  for (name, num) in days {
    let by_name = CronSchedule::parse(&format!("0 0 * * {name}")).unwrap();
    let by_num = CronSchedule::parse(&format!("0 0 * * {num}")).unwrap();
    assert_eq!(by_name.next_utc_secs_after(1_735_689_599), by_num.next_utc_secs_after(1_735_689_599), "weekday {name} should match {num}");
  }
}

#[test]
fn supports_question_mark_wildcards() {
  let dom_q = CronSchedule::parse("0 0 ? * WED").unwrap();
  // 2025-01-01 is Wednesday
  assert_eq!(dom_q.next_utc_secs_after(utc(2024, 12, 31, 23, 59, 59)), Some(utc(2025, 1, 1, 0, 0, 0)));
  assert_eq!(dom_q.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 8, 0, 0, 0)));

  let dow_q = CronSchedule::parse("0 0 15 * ?").unwrap();
  assert_eq!(dow_q.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 15, 0, 0, 0)));

  let both_q = CronSchedule::parse("0 0 ? * ?").unwrap();
  assert_eq!(both_q.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 2, 0, 0, 0)));
}

#[test]
fn supports_last_day_and_offsets_across_month_lengths_and_leap_years() {
  let last = CronSchedule::parse("0 0 L * ?").unwrap();
  let runs: Vec<i64> = last.upcoming_utc_secs_after(utc(2024, 1, 1, 0, 0, 0)).take(5).collect();
  assert_eq!(
    runs,
    vec![
      utc(2024, 1, 31, 0, 0, 0),
      utc(2024, 2, 29, 0, 0, 0), // leap year
      utc(2024, 3, 31, 0, 0, 0),
      utc(2024, 4, 30, 0, 0, 0),
      utc(2024, 5, 31, 0, 0, 0),
    ]
  );
  // Non-leap Feb 2025
  assert_eq!(last.next_utc_secs_after(utc(2025, 2, 1, 0, 0, 0)), Some(utc(2025, 2, 28, 0, 0, 0)));

  // L-n case-insensitive
  let minus3 = CronSchedule::parse("0 0 l-3 * ?").unwrap();
  assert_eq!(minus3.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 28, 0, 0, 0)));
  assert_eq!(minus3.next_utc_secs_after(utc(2025, 2, 1, 0, 0, 0)), Some(utc(2025, 2, 25, 0, 0, 0)));
  assert_eq!(minus3.next_utc_secs_after(utc(2024, 2, 1, 0, 0, 0)), Some(utc(2024, 2, 26, 0, 0, 0)));

  // L-28 in Feb only occurs in leap years (29 - 28 = 1)
  let feb_l28 = CronSchedule::parse("0 0 L-28 2 ?").unwrap();
  assert_eq!(feb_l28.next_utc_secs_after(utc(2024, 1, 1, 0, 0, 0)), Some(utc(2024, 2, 1, 0, 0, 0)));
  assert_eq!(feb_l28.next_utc_secs_after(utc(2024, 2, 1, 0, 0, 0)), Some(utc(2028, 2, 1, 0, 0, 0)));

  // L-30 only occurs in 31-day months (day 1)
  let l30 = CronSchedule::parse("0 0 L-30 * ?").unwrap();
  assert_eq!(l30.next_utc_secs_after(utc(2025, 1, 2, 0, 0, 0)), Some(utc(2025, 3, 1, 0, 0, 0)));
}

#[test]
fn supports_last_weekday_and_nearest_weekday_boundary_rules() {
  // LW: weekday month-end stays, Saturday shifts to Friday, Sunday shifts to Friday
  let lw = CronSchedule::parse("0 0 lw * ?").unwrap();
  // 2024-06-30 is Sunday -> Friday 2024-06-28
  assert_eq!(lw.next_utc_secs_after(utc(2024, 6, 1, 0, 0, 0)), Some(utc(2024, 6, 28, 0, 0, 0)));
  // 2024-08-31 is Saturday -> Friday 2024-08-30
  assert_eq!(lw.next_utc_secs_after(utc(2024, 8, 1, 0, 0, 0)), Some(utc(2024, 8, 30, 0, 0, 0)));
  // 2025-01-31 is Friday -> Friday 2025-01-31
  assert_eq!(lw.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 31, 0, 0, 0)));

  // 1W: Saturday 1st -> Monday 3rd; Sunday 1st -> Monday 2nd; weekday 1st -> 1st
  let first_w = CronSchedule::parse("0 0 1W * ?").unwrap();
  // 2024-06-01 is Saturday -> Monday 2024-06-03
  assert_eq!(first_w.next_utc_secs_after(utc(2024, 5, 31, 0, 0, 0)), Some(utc(2024, 6, 3, 0, 0, 0)));
  // 2024-09-01 is Sunday -> Monday 2024-09-02
  assert_eq!(first_w.next_utc_secs_after(utc(2024, 8, 31, 0, 0, 0)), Some(utc(2024, 9, 2, 0, 0, 0)));
  // 2025-01-01 is Wednesday -> Wednesday 2025-01-01
  assert_eq!(first_w.next_utc_secs_after(utc(2024, 12, 31, 0, 0, 0)), Some(utc(2025, 1, 1, 0, 0, 0)));

  // Mid-month Saturday -> Friday, mid-month Sunday -> Monday
  let sat_mid = CronSchedule::parse("0 0 18w * ?").unwrap();
  // 2025-01-18 is Saturday -> Friday 2025-01-17
  assert_eq!(sat_mid.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 17, 0, 0, 0)));
  let sun_mid = CronSchedule::parse("0 0 19W * ?").unwrap();
  // 2025-01-19 is Sunday -> Monday 2025-01-20
  assert_eq!(sun_mid.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 20, 0, 0, 0)));

  // 31W: skipped in 28/29/30-day months; Sunday month-end shifts to Friday; Saturday month-end shifts to Friday
  let w31 = CronSchedule::parse("0 0 31W * ?").unwrap();
  let w31_runs: Vec<i64> = w31.upcoming_utc_secs_after(utc(2025, 1, 31, 0, 0, 0)).take(4).collect();
  assert_eq!(
    w31_runs,
    vec![
      utc(2025, 3, 31, 0, 0, 0), // Feb skipped; Mar 31 is Mon
      utc(2025, 5, 30, 0, 0, 0), // Apr skipped; May 31 is Sat -> Fri May 30
      utc(2025, 7, 31, 0, 0, 0), // Jun skipped; Jul 31 is Thu
      utc(2025, 8, 29, 0, 0, 0), // Aug 31 is Sun -> Fri Aug 29
    ]
  );

  // 30W on Sunday month-end (2024-06-30 is Sun -> Fri 2024-06-28)
  let w30 = CronSchedule::parse("0 0 30W 6 ?").unwrap();
  assert_eq!(w30.next_utc_secs_after(utc(2024, 6, 1, 0, 0, 0)), Some(utc(2024, 6, 28, 0, 0, 0)));
}

#[test]
fn supports_dow_last_and_nth_occurrence_and_vixie_or() {
  // <dow>L with 3-letter names (case-insensitive) and numeric 0..=7
  let last_fri = CronSchedule::parse("0 0 ? * FRIL").unwrap();
  let last_fri_num = CronSchedule::parse("0 0 ? * 5l").unwrap();
  assert_eq!(last_fri.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 31, 0, 0, 0)));
  assert_eq!(last_fri_num.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 31, 0, 0, 0)));
  assert_eq!(last_fri.next_utc_secs_after(utc(2025, 1, 31, 0, 0, 0)), Some(utc(2025, 2, 28, 0, 0, 0)));

  // 7L maps to 0L (Sunday)
  let last_sun0 = CronSchedule::parse("0 0 ? * 0L").unwrap();
  let last_sun7 = CronSchedule::parse("0 0 ? * 7L").unwrap();
  let last_sun_name = CronSchedule::parse("0 0 ? * sunL").unwrap();
  assert_eq!(last_sun0.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 26, 0, 0, 0)));
  assert_eq!(last_sun7.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 26, 0, 0, 0)));
  assert_eq!(last_sun_name.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 26, 0, 0, 0)));

  // <dow>#<n> with names and numeric 0..=7
  let second_fri = CronSchedule::parse("0 0 ? * FRI#2").unwrap();
  assert_eq!(second_fri.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 10, 0, 0, 0)));
  assert_eq!(second_fri.next_utc_secs_after(utc(2025, 1, 10, 0, 0, 0)), Some(utc(2025, 2, 14, 0, 0, 0)));

  let third_sun = CronSchedule::parse("0 0 ? * 7#3").unwrap();
  // Jan 2025 Sundays: 5, 12, 19, 26
  assert_eq!(third_sun.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 19, 0, 0, 0)));

  // 5th Friday skips months without 5 Fridays (Jan 31 -> May 30, 2025)
  let fifth_fri = CronSchedule::parse("0 0 ? * fri#5").unwrap();
  assert_eq!(fifth_fri.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 31, 0, 0, 0)));
  assert_eq!(fifth_fri.next_utc_secs_after(utc(2025, 1, 31, 0, 0, 0)), Some(utc(2025, 5, 30, 0, 0, 0)));

  // 5th Thursday in February (2024-02-29 -> 2052-02-29)
  let feb_fifth_thu = CronSchedule::parse("0 0 ? 2 THU#5").unwrap();
  assert_eq!(feb_fifth_thu.next_utc_secs_after(utc(2024, 1, 1, 0, 0, 0)), Some(utc(2024, 2, 29, 0, 0, 0)));
  assert_eq!(feb_fifth_thu.next_utc_secs_after(utc(2024, 2, 29, 0, 0, 0)), Some(utc(2052, 2, 29, 0, 0, 0)));

  // Vixie OR semantics combining extended DOM and extended DOW
  let or_sched = CronSchedule::parse("0 0 L * MON#1").unwrap();
  // Jan 2025: 1st Monday is Jan 6, last day is Jan 31
  let or_runs: Vec<i64> = or_sched.upcoming_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)).take(2).collect();
  assert_eq!(or_runs, vec![utc(2025, 1, 6, 0, 0, 0), utc(2025, 1, 31, 0, 0, 0)]);
}

#[test]
fn utc_offset_and_postcard_round_trip_with_extended_specifiers() {
  // 00:00 on last day of month in UTC+09:00 = 15:00Z on the prior UTC day
  let sched = CronSchedule::parse_with_offset("0 0 L,15W * FRIL,MON#2", 9 * 3600).unwrap();
  // Jan 2025 local matches: 13 (MON#2), 15 (15W), 31 (L & FRIL)
  assert_eq!(sched.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 12, 15, 0, 0)));
  assert!(sched.matches_utc_secs(utc(2025, 1, 12, 15, 0, 0)));
  assert!(sched.matches_utc_secs(utc(2025, 1, 14, 15, 0, 0)));
  assert!(sched.matches_utc_secs(utc(2025, 1, 30, 15, 0, 0)));
  assert!(!sched.matches_utc_secs(utc(2025, 1, 31, 0, 0, 0)));

  let bytes = postcard::to_allocvec(&sched).unwrap();
  let decoded: CronSchedule = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(decoded, sched);
  assert_eq!(decoded.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2025, 1, 12, 15, 0, 0)));
}

#[test]
fn matches_utc_secs_and_millis_and_overflow_safety() {
  let sched = CronSchedule::parse("30 15 9 1W * ?").unwrap();
  // 2024-06-01 is Saturday -> 1W matches Monday 2024-06-03 09:15:30Z
  let hit = utc(2024, 6, 3, 9, 15, 30);
  assert!(sched.matches_utc_secs(hit));
  assert!(!sched.matches_utc_secs(hit - 1));
  assert!(!sched.matches_utc_secs(hit + 1));
  assert!(sched.matches_utc_millis(hit * 1_000));
  assert!(!sched.matches_utc_millis(hit * 1_000 + 1));
  assert!(!sched.matches_utc_millis(hit * 1_000 + 500));
  assert!(!sched.matches_utc_millis(hit * 1_000 - 1));

  // Overflow safety with positive/negative UTC offsets and extreme timestamps
  let pos = CronSchedule::parse_with_offset("* * * * * *", 3600).unwrap();
  assert!(!pos.matches_utc_secs(i64::MAX));
  let neg = CronSchedule::parse_with_offset("* * * * * *", -3600).unwrap();
  assert!(!neg.matches_utc_secs(i64::MIN));
  assert!(!pos.matches_utc_millis(i64::MAX));
  assert!(!neg.matches_utc_millis(i64::MIN));
}

#[test]
fn upcoming_iterators_are_lazy_consistent_and_fused() {
  fn assert_fused<T: FusedIterator>(_: &T) {}

  let sched = CronSchedule::parse("0 0 LW * ?").unwrap();
  let base = utc(2025, 1, 1, 0, 0, 0);

  let secs_iter: CronUpcoming<'_> = sched.upcoming_utc_secs_after(base);
  assert_fused(&secs_iter);
  let secs: Vec<i64> = secs_iter.take(4).collect();
  assert_eq!(secs, vec![utc(2025, 1, 31, 0, 0, 0), utc(2025, 2, 28, 0, 0, 0), utc(2025, 3, 31, 0, 0, 0), utc(2025, 4, 30, 0, 0, 0)]);
  for &ts in &secs {
    assert!(sched.matches_utc_secs(ts));
  }

  let millis: Vec<i64> = sched.upcoming_utc_millis_after(base * 1_000 + 250).take(4).collect();
  assert_eq!(millis, secs.iter().map(|&s| s * 1_000).collect::<Vec<_>>());
  for &ms in &millis {
    assert!(sched.matches_utc_millis(ms));
  }

  // Overflow returns None and remains fused
  let mut exhausted_secs = sched.upcoming_utc_secs_after(i64::MAX);
  assert_eq!(exhausted_secs.next(), None);
  assert_eq!(exhausted_secs.next(), None);

  let mut exhausted_millis = sched.upcoming_utc_millis_after(i64::MAX);
  assert_eq!(exhausted_millis.next(), None);
  assert_eq!(exhausted_millis.next(), None);
}

#[test]
fn rejects_invalid_extended_cron_tokens() {
  let cases = [
    ("? * * * * *", "invalid token"),
    ("0 ? * * * *", "invalid token"),
    ("0 0 ? * * *", "invalid token"),
    ("0 0 0 1 ? *", "invalid token"),
    ("L * * * * *", "invalid token"),
    ("0 L * * * *", "invalid token"),
    ("0 0 L * * *", "invalid token"),
    ("0 0 0 1 L *", "invalid token"),
    ("1W * * * * *", "invalid token"),
    ("0 1W * * * *", "invalid token"),
    ("0 0 1W * * *", "invalid token"),
    ("0 0 0 1 1W *", "invalid token"),
    ("1#1 * * * * *", "invalid token"),
    ("0 1#1 * * * *", "invalid token"),
    ("0 0 1#1 * * *", "invalid token"),
    ("0 0 0 1 1#1 *", "invalid token"),
    ("0 0 1#1 * *", "invalid token"),
    ("0 0 * * 15W", "invalid token"),
    ("0 0 ?,1 * *", "invalid token"),
    ("0 0 * * ?,1", "invalid token"),
    ("0 0 L-0 * *", "out of range"),
    ("0 0 L-31 * *", "out of range"),
    ("0 0 LW-1 * *", "invalid token"),
    ("0 0 0W * *", "out of range"),
    ("0 0 32W * *", "out of range"),
    ("0 0 W * *", "invalid token"),
    ("0 0 1-5W * *", "invalid token"),
    ("0 0 * * L", "invalid token"),
    ("0 0 * * 8L", "out of range"),
    ("0 0 * * FRI#0", "out of range"),
    ("0 0 * * FRI#6", "out of range"),
    ("0 0 * * #2", "invalid token"),
    ("0 0 * * FRI#", "invalid token"),
    ("0 0 * * FRI#1#2", "invalid token"),
    ("0 0 31W 2 *", "can never occur"),
    ("0 0 L-29 2 *", "can never occur"),
    ("0 0 L-30 4 *", "can never occur"),
  ];
  for (expr, expected) in cases {
    let err = CronSchedule::parse(expr).unwrap_err();
    assert!(err.to_string().contains(expected), "expected '{expected}' in error '{err}' for '{expr}'");
  }
}

#[test]
fn utc_offset_bounds_timestamp_overflow_and_dow_seven_step() {
  // Positive and negative UTC offset out-of-range rejection.
  for bad_offset in [MAX_UTC_OFFSET_SECS + 1, MIN_UTC_OFFSET_SECS - 1] {
    let err = CronSchedule::parse_with_offset("@daily", bad_offset).unwrap_err();
    assert!(err.to_string().contains("out of range"), "expected out of range for {bad_offset}, got '{err}'");
    let err2 = CronSchedule::parse("@daily").unwrap().with_utc_offset(bad_offset).unwrap_err();
    assert!(err2.to_string().contains("out of range"), "expected out of range for {bad_offset}, got '{err2}'");
  }

  // i64::MAX timestamp overflow and boundary handling.
  let every_sec = CronSchedule::parse("* * * * * *").unwrap();
  assert_eq!(every_sec.next_utc_secs_after(i64::MAX), None);
  assert_eq!(every_sec.next_utc_millis_after(i64::MAX), None);
  assert_eq!(every_sec.next_utc_secs_after(i64::MAX - 1), Some(i64::MAX));
  assert!(every_sec.matches_utc_secs(i64::MAX));
  assert!(!every_sec.matches_utc_millis(i64::MAX));

  let pos_offset = CronSchedule::parse_with_offset("* * * * * *", 3600).unwrap();
  assert_eq!(pos_offset.next_utc_secs_after(i64::MAX), None);
  assert_eq!(pos_offset.next_utc_secs_after(i64::MAX - 1), None);
  assert_eq!(pos_offset.next_utc_millis_after(i64::MAX), None);
  assert!(!pos_offset.matches_utc_secs(i64::MAX));

  // 7/2 day-of-week step expression: 7 maps to Sunday and clamps upper bound to 7 (Sunday only).
  let dow_7_step = CronSchedule::parse("0 0 * * 7/2").unwrap();
  // Jan 2025 Sundays are Jan 5, Jan 12, Jan 19.
  let runs: Vec<i64> = dow_7_step.upcoming_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)).take(3).collect();
  assert_eq!(runs, vec![utc(2025, 1, 5, 0, 0, 0), utc(2025, 1, 12, 0, 0, 0), utc(2025, 1, 19, 0, 0, 0)]);
  assert!(dow_7_step.matches_utc_secs(utc(2025, 1, 5, 0, 0, 0)));
  assert!(!dow_7_step.matches_utc_secs(utc(2025, 1, 7, 0, 0, 0)));

  // Range ending at 7 with step 2 matches Friday (5) and Sunday (7 -> 0).
  let dow_5_to_7_step = CronSchedule::parse("0 0 * * 5-7/2").unwrap();
  let fri_sun: Vec<i64> = dow_5_to_7_step.upcoming_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)).take(3).collect();
  assert_eq!(fri_sun, vec![utc(2025, 1, 3, 0, 0, 0), utc(2025, 1, 5, 0, 0, 0), utc(2025, 1, 10, 0, 0, 0)]);

  // Out-of-bounds DOW step expressions are rejected.
  assert!(CronSchedule::parse("0 0 * * 8/2").unwrap_err().to_string().contains("out of range"));
  assert!(CronSchedule::parse("0 0 * * 7/0").unwrap_err().to_string().contains("step value must be > 0"));
}

#[test]
fn rejects_malformed_postcard_cron_payloads() {
  #[derive(serde::Serialize)]
  struct WirePayload<'a> {
    expression: &'a str,
    utc_offset_secs: i32,
  }

  // Invalid expressions, out-of-range fields, and impossible calendar combinations.
  let invalid_exprs = [
    "", "   ", "@unknown", "* * *", "* * * * * * *", "60 * * * * *", "60 * * * *", "0 24 * * *", "0 0 0 * *", "0 0 32 * *", "0 0 1 0 *", "0 0 1 13 *", "0 0 * * 8", "0 0 30 2 *", "0 0 31 4 *",
    "*/0 * * * *", "10-5 * * * *", "abc * * * *",
  ];
  for expression in invalid_exprs {
    let bytes = postcard::to_allocvec(&WirePayload { expression, utc_offset_secs: 0 }).unwrap();
    assert!(postcard::from_bytes::<CronSchedule>(&bytes).is_err(), "expected deserialization error for malformed cron expression '{expression}'");
  }

  // Out-of-range UTC offsets must be rejected even with a valid expression.
  for utc_offset_secs in [MIN_UTC_OFFSET_SECS - 1, MAX_UTC_OFFSET_SECS + 1, i32::MIN, i32::MAX] {
    let bytes = postcard::to_allocvec(&WirePayload { expression: "@daily", utc_offset_secs }).unwrap();
    assert!(postcard::from_bytes::<CronSchedule>(&bytes).is_err(), "expected deserialization error for out-of-range utc_offset_secs {utc_offset_secs}");
  }

  // Truncated prefixes of a valid payload must fail cleanly without panicking.
  let valid = CronSchedule::parse_with_offset("30 */5 * * * 0,7", 9 * 3600).unwrap();
  let valid_bytes = postcard::to_allocvec(&valid).unwrap();
  for len in 0..valid_bytes.len() {
    assert!(postcard::from_bytes::<CronSchedule>(&valid_bytes[..len]).is_err(), "expected error for truncated payload of length {len}");
  }

  // Corrupt / invalid UTF-8 / oversized varint payloads must fail cleanly.
  let corrupt_payloads: &[&[u8]] = &[
    &[],
    &[2, 0xFF, 0xFE, 0],                // invalid UTF-8 expression string
    &[0xFF, 0xFF, 0xFF, 0x01],          // varint length exceeding buffer
    &[0x80, 0x80, 0x80, 0x80, 0x80, 0], // unterminated/corrupt varint
  ];
  for raw in corrupt_payloads {
    assert!(postcard::from_bytes::<CronSchedule>(raw).is_err(), "expected error for corrupt payload {raw:?}");
  }

  // Forged legacy 15-field payload with invalid month=0 bit and LW/dow_last flags must not construct invalid state.
  #[derive(serde::Serialize)]
  struct ForgedLegacySchedule<'a> {
    expression: &'a str,
    second: u64,
    minute: u64,
    hour: u32,
    day_of_month: u32,
    dom_last_offsets: u32,
    dom_last_weekday: bool,
    dom_nearest_weekday: u32,
    month: u16,
    day_of_week: u8,
    dow_last: u8,
    dow_nth: u64,
    dom_wildcard: bool,
    dow_wildcard: bool,
    utc_offset_secs: i32,
  }
  let forged = ForgedLegacySchedule {
    expression: "",
    second: 1,
    minute: 1,
    hour: 1,
    day_of_month: 0,
    dom_last_offsets: 0,
    dom_last_weekday: true,
    dom_nearest_weekday: 0,
    month: 1, // bit 0 -> month 0 -> days_in_month == 0
    day_of_week: 0,
    dow_last: 1,
    dow_nth: 0,
    dom_wildcard: false,
    dow_wildcard: false,
    utc_offset_secs: 0,
  };
  let forged_bytes = postcard::to_allocvec(&forged).unwrap();
  assert!(postcard::from_bytes::<CronSchedule>(&forged_bytes).is_err());
}

#[test]
fn postcard_round_trip_preserves_next_runs_and_compact_wire_size() {
  let base = utc(2025, 1, 1, 0, 0, 0);
  let cases = [("0 0 * * *", 0), ("30 */5 * * * 0,7", 9 * 3600), ("@hourly", MIN_UTC_OFFSET_SECS), ("0 0 L,15W * FRIL,MON#2", MAX_UTC_OFFSET_SECS)];

  for (expr, offset) in cases {
    let sched = CronSchedule::parse_with_offset(expr, offset).unwrap();
    let bytes = postcard::to_allocvec(&sched).unwrap();
    // Canonical 2-field wire format: varint len + expression bytes + zigzag varint i32 (1..=5 bytes).
    assert!(bytes.len() <= sched.expression().len() + 6, "expected compact wire payload for '{expr}', got {} bytes", bytes.len());
    let decoded: CronSchedule = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, sched);
    assert_eq!(decoded.expression(), sched.expression());
    assert_eq!(decoded.utc_offset_secs(), sched.utc_offset_secs());
    assert_eq!(decoded.next_utc_secs_after(base), sched.next_utc_secs_after(base));
    let expected_runs: Vec<i64> = sched.upcoming_utc_secs_after(base).take(5).collect();
    let actual_runs: Vec<i64> = decoded.upcoming_utc_secs_after(base).take(5).collect();
    assert_eq!(actual_runs, expected_runs);
  }

  // Concrete size check: "0 0 * * *" (9 bytes) + 1 byte length prefix + 1 byte offset(0) = 11 bytes.
  let daily = CronSchedule::parse("0 0 * * *").unwrap();
  let daily_bytes = postcard::to_allocvec(&daily).unwrap();
  assert_eq!(daily_bytes.len(), 11);
}

#[test]
fn rejects_oversized_cron_expressions_and_excessive_segments_in_parse_and_postcard() {
  #[derive(serde::Serialize)]
  struct WirePayload<'a> {
    expression: &'a str,
    utc_offset_secs: i32,
  }

  // Exact byte limit with leading whitespace padding is accepted; +1 byte is rejected before trimming.
  let base_expr = "0 0 * * *";
  let at_limit = format!("{}{base_expr}", " ".repeat(MAX_CRON_EXPR_BYTES - base_expr.len()));
  assert_eq!(at_limit.len(), MAX_CRON_EXPR_BYTES);
  assert!(CronSchedule::parse(&at_limit).is_ok());
  assert!(CronSchedule::parse_with_offset(&at_limit, 0).is_ok());

  let over_limit = format!("{}{base_expr}", " ".repeat(MAX_CRON_EXPR_BYTES + 1 - base_expr.len()));
  assert_eq!(over_limit.len(), MAX_CRON_EXPR_BYTES + 1);
  let parse_err = CronSchedule::parse(&over_limit).unwrap_err();
  assert!(parse_err.to_string().contains("exceeds maximum"), "unexpected parse error: {parse_err}");
  let offset_err = CronSchedule::parse_with_offset(&over_limit, 3600).unwrap_err();
  assert!(offset_err.to_string().contains("exceeds maximum"), "unexpected parse_with_offset error: {offset_err}");

  // Postcard deserialization rejects oversized expression payloads fail-fast.
  let oversized_bytes = postcard::to_allocvec(&WirePayload { expression: &over_limit, utc_offset_secs: 0 }).unwrap();
  assert!(postcard::from_bytes::<CronSchedule>(&oversized_bytes).is_err(), "oversized postcard cron payload must be rejected");

  // Segment cap: exactly MAX_CRON_FIELD_SEGMENTS is allowed, MAX_CRON_FIELD_SEGMENTS + 1 is rejected across fields.
  let ok_segments = std::iter::repeat_n("1", MAX_CRON_FIELD_SEGMENTS).collect::<Vec<_>>().join(",");
  let too_many_segments = std::iter::repeat_n("1", MAX_CRON_FIELD_SEGMENTS + 1).collect::<Vec<_>>().join(",");
  assert!(ok_segments.len() + 10 <= MAX_CRON_EXPR_BYTES);
  assert!(too_many_segments.len() + 10 <= MAX_CRON_EXPR_BYTES);

  assert!(CronSchedule::parse(&format!("{ok_segments} * * * *")).is_ok());
  assert!(CronSchedule::parse(&format!("0 0 {ok_segments} * *")).is_ok());
  assert!(CronSchedule::parse(&format!("0 0 * * {ok_segments}")).is_ok());

  for expr in [
    format!("{too_many_segments} * * * * *"), // second
    format!("{too_many_segments} * * * *"),   // minute
    format!("0 {too_many_segments} * * *"),   // hour
    format!("0 0 {too_many_segments} * *"),   // day-of-month
    format!("0 0 * {too_many_segments} *"),   // month
    format!("0 0 * * {too_many_segments}"),   // day-of-week
  ] {
    let err = CronSchedule::parse(&expr).unwrap_err();
    assert!(err.to_string().contains("too many segments"), "expected segment cap error for '{expr}', got '{err}'");
    let err_off = CronSchedule::parse_with_offset(&expr, 0).unwrap_err();
    assert!(err_off.to_string().contains("too many segments"), "expected segment cap error for '{expr}', got '{err_off}'");

    let wire = postcard::to_allocvec(&WirePayload { expression: &expr, utc_offset_secs: 0 }).unwrap();
    assert!(postcard::from_bytes::<CronSchedule>(&wire).is_err(), "postcard must reject excessive segments for '{expr}'");
  }

  // CronError wire deserialization also enforces a bounded string cap.
  let huge_err_wire = postcard::to_allocvec(&"x".repeat(8192)).unwrap();
  assert!(postcard::from_bytes::<CronError>(&huge_err_wire).is_err(), "oversized CronError payload must be rejected");
}

#[test]
fn cron_schedule_leap_year_rollover_and_exhaustion_boundaries() {
  // Year rollover in UTC and across positive/negative UTC offsets.
  let yearly = CronSchedule::parse("@yearly").unwrap();
  assert_eq!(yearly.next_utc_secs_after(utc(2024, 12, 31, 23, 59, 59)), Some(utc(2025, 1, 1, 0, 0, 0)));
  assert_eq!(yearly.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 1, 0, 0, 0)));

  let yearly_plus9 = CronSchedule::parse_with_offset("@yearly", 9 * 3600).unwrap();
  assert_eq!(yearly_plus9.next_utc_secs_after(utc(2024, 12, 31, 14, 59, 59)), Some(utc(2024, 12, 31, 15, 0, 0)));
  let yearly_minus5 = CronSchedule::parse_with_offset("@yearly", -5 * 3600).unwrap();
  assert_eq!(yearly_minus5.next_utc_secs_after(utc(2025, 1, 1, 4, 59, 59)), Some(utc(2025, 1, 1, 5, 0, 0)));

  // Feb 29 leap year boundaries: 4-year, 8-year non-leap century (2100), 400-year leap century (2400).
  let feb29 = CronSchedule::parse("0 0 29 2 *").unwrap();
  assert_eq!(feb29.next_utc_secs_after(utc(2024, 2, 29, 0, 0, 0)), Some(utc(2028, 2, 29, 0, 0, 0)));
  assert_eq!(feb29.next_utc_secs_after(utc(2096, 2, 29, 0, 0, 0)), Some(utc(2104, 2, 29, 0, 0, 0)));
  assert_eq!(feb29.next_utc_secs_after(utc(2396, 2, 29, 0, 0, 0)), Some(utc(2400, 2, 29, 0, 0, 0)));

  // 40-year max Gregorian gap for 5th Thursday in February across non-leap century 2100 (2080 -> 2120).
  let feb_fifth_thu = CronSchedule::parse("0 0 ? 2 THU#5").unwrap();
  assert_eq!(feb_fifth_thu.next_utc_secs_after(utc(2080, 2, 29, 0, 0, 0)), Some(utc(2120, 2, 29, 0, 0, 0)));

  // Exhaustion / overflow boundaries return None cleanly without spinning or overflowing.
  let every_sec = CronSchedule::parse("* * * * * *").unwrap();
  assert_eq!(every_sec.next_utc_secs_after(i64::MAX), None);
  assert_eq!(yearly.next_utc_secs_after(i64::MAX - 1), None);
  assert_eq!(feb29.next_utc_secs_after(i64::MAX - 86_400), None);

  // Millisecond multiplication overflow when next_utc_secs_after succeeds beyond i64::MAX / 1000.
  let near_ms_max = (i64::MAX / 1_000) * 1_000;
  assert_eq!(every_sec.next_utc_millis_after(near_ms_max), None);

  // Offset overflow near i64::MAX and i64::MIN.
  let max_off = CronSchedule::parse_with_offset("* * * * * *", MAX_UTC_OFFSET_SECS).unwrap();
  assert_eq!(max_off.next_utc_secs_after(i64::MAX - i64::from(MAX_UTC_OFFSET_SECS)), None);
  let min_off = CronSchedule::parse_with_offset("@yearly", MIN_UTC_OFFSET_SECS).unwrap();
  assert_eq!(min_off.next_utc_secs_after(i64::MAX), None);

  // Upcoming iterators remain fused after hitting exhaustion.
  let mut secs_it = yearly.upcoming_utc_secs_after(i64::MAX - 1);
  assert_eq!(secs_it.next(), None);
  assert_eq!(secs_it.next(), None);
  let mut ms_it = every_sec.upcoming_utc_millis_after(near_ms_max);
  assert_eq!(ms_it.next(), None);
  assert_eq!(ms_it.next(), None);
}

#[test]
fn pre_1970_negative_epoch_cron_schedule_calculations() {
  let every_sec = CronSchedule::parse("* * * * * *").unwrap();

  // 1969-12-31T23:59:58Z = -2_000 ms; crossing the 1970-01-01T00:00:00Z Unix epoch boundary.
  let pre_epoch_ms = utc(1969, 12, 31, 23, 59, 58) * 1_000;
  assert_eq!(pre_epoch_ms, -2_000);
  let epoch_runs: Vec<i64> = every_sec.upcoming_utc_millis_after(pre_epoch_ms).take(3).collect();
  assert_eq!(epoch_runs, vec![-1_000, 0, 1_000]);
  for &ms in &epoch_runs {
    assert!(every_sec.matches_utc_millis(ms));
  }

  // Negative sub-second timestamps floor toward -infinity via div_euclid.
  assert_eq!(every_sec.next_utc_millis_after(-1_500), Some(-1_000));
  assert_eq!(every_sec.next_utc_millis_after(-500), Some(0));
  assert_eq!(every_sec.next_utc_millis_after(-1), Some(0));
  assert!(!every_sec.matches_utc_millis(-1_500));
  assert!(!every_sec.matches_utc_millis(-500));

  // Earlier pre-1970 date: 1965-06-15 is a Tuesday (2).
  let june_1965_start = utc(1965, 6, 15, 0, 0, 0) * 1_000;
  assert!(june_1965_start < 0);
  let tuesday_midnight = CronSchedule::parse("0 0 * * TUE").unwrap();
  assert!(tuesday_midnight.matches_utc_millis(june_1965_start));
  assert_eq!(tuesday_midnight.next_utc_millis_after(june_1965_start - 1), Some(june_1965_start));
  assert_eq!(tuesday_midnight.next_utc_millis_after(june_1965_start), Some(utc(1965, 6, 22, 0, 0, 0) * 1_000));

  // Pre-1970 date with a non-zero UTC offset (00:00+09:00 on 1965-06-16 = 15:00Z on 1965-06-15).
  let daily_jst = CronSchedule::parse_with_offset("0 0 * * *", 9 * 3600).unwrap();
  let expected_jst_ms = utc(1965, 6, 15, 15, 0, 0) * 1_000;
  assert_eq!(daily_jst.next_utc_millis_after(june_1965_start), Some(expected_jst_ms));
  assert!(daily_jst.matches_utc_millis(expected_jst_ms));
}

#[test]
fn prev_same_day_jumps_month_and_year_rollbacks() {
  // Same-day second, minute, and hour jumps including s==0, m==0, h==0 underflow boundaries.
  let sched = CronSchedule::parse("15,45 10,30 8,14 * * *").unwrap();
  // Exact hit at 14:30:45 -> strictly prior is 14:30:15.
  assert_eq!(sched.prev_utc_secs_before(utc(2025, 3, 15, 14, 30, 45)), Some(utc(2025, 3, 15, 14, 30, 15)));
  // Between 14:30:15 and 14:30:45 -> 14:30:15.
  assert_eq!(sched.prev_utc_secs_before(utc(2025, 3, 15, 14, 30, 16)), Some(utc(2025, 3, 15, 14, 30, 15)));
  // Before 14:30:15 -> roll back minute to 14:10:45.
  assert_eq!(sched.prev_utc_secs_before(utc(2025, 3, 15, 14, 30, 15)), Some(utc(2025, 3, 15, 14, 10, 45)));
  // At 14:00:00 (m==0, s==0; before-1 is 13:59:59) -> roll back hour to 08:30:45.
  assert_eq!(sched.prev_utc_secs_before(utc(2025, 3, 15, 14, 0, 0)), Some(utc(2025, 3, 15, 8, 30, 45)));
  // At 14:00:01 (before-1 is 14:00:00 with m==0, s==0 on matching hour 14) -> must guard m > 0 and roll back to 08:30:45.
  assert_eq!(sched.prev_utc_secs_before(utc(2025, 3, 15, 14, 0, 1)), Some(utc(2025, 3, 15, 8, 30, 45)));
  // At 00:00:01 (before-1 is 00:00:00 with h==0, m==0, s==0) -> must guard h > 0 and roll back to previous day 14:30:45.
  assert_eq!(sched.prev_utc_secs_before(utc(2025, 3, 15, 0, 0, 1)), Some(utc(2025, 3, 14, 14, 30, 45)));
  // At 08:10:15 -> roll back to previous day 14:30:45.
  assert_eq!(sched.prev_utc_secs_before(utc(2025, 3, 15, 8, 10, 15)), Some(utc(2025, 3, 14, 14, 30, 45)));

  // Month rollback across varying month lengths (31, 28, 31, 30).
  let monthly = CronSchedule::parse("@monthly").unwrap();
  assert_eq!(monthly.prev_utc_secs_before(utc(2025, 5, 1, 0, 0, 0)), Some(utc(2025, 4, 1, 0, 0, 0)));
  assert_eq!(monthly.prev_utc_secs_before(utc(2025, 3, 1, 0, 0, 0)), Some(utc(2025, 2, 1, 0, 0, 0)));
  assert_eq!(monthly.prev_utc_secs_before(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2024, 12, 1, 0, 0, 0)));

  // Sparse months (Mar and Nov only): Jan 2025 rolls back to Nov 2024.
  let mar_nov = CronSchedule::parse("0 0 15 3,11 *").unwrap();
  assert_eq!(mar_nov.prev_utc_secs_before(utc(2025, 3, 15, 0, 0, 0)), Some(utc(2024, 11, 15, 0, 0, 0)));
  assert_eq!(mar_nov.prev_utc_secs_before(utc(2025, 1, 10, 12, 0, 0)), Some(utc(2024, 11, 15, 0, 0, 0)));

  // Year rollback with @yearly.
  let yearly = CronSchedule::parse("@yearly").unwrap();
  assert_eq!(yearly.prev_utc_secs_before(utc(2025, 1, 1, 0, 0, 1)), Some(utc(2025, 1, 1, 0, 0, 0)));
  assert_eq!(yearly.prev_utc_secs_before(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2024, 1, 1, 0, 0, 0)));
}

#[test]
fn prev_leap_year_and_40_year_gregorian_gap_boundaries() {
  // Feb 29 backward across 4-year, 8-year non-leap century (2100), and 400-year leap century (2400).
  let feb29 = CronSchedule::parse("0 0 29 2 *").unwrap();
  assert_eq!(feb29.prev_utc_secs_before(utc(2028, 2, 29, 0, 0, 1)), Some(utc(2028, 2, 29, 0, 0, 0)));
  assert_eq!(feb29.prev_utc_secs_before(utc(2028, 2, 29, 0, 0, 0)), Some(utc(2024, 2, 29, 0, 0, 0)));
  assert_eq!(feb29.prev_utc_secs_before(utc(2104, 2, 29, 0, 0, 0)), Some(utc(2096, 2, 29, 0, 0, 0)));
  assert_eq!(feb29.prev_utc_secs_before(utc(2400, 2, 29, 0, 0, 0)), Some(utc(2396, 2, 29, 0, 0, 0)));

  // 40-year max Gregorian gap backward: 5th Thursday in February across non-leap century 2100 (2120 -> 2080).
  let feb_fifth_thu = CronSchedule::parse("0 0 ? 2 THU#5").unwrap();
  assert_eq!(feb_fifth_thu.prev_utc_secs_before(utc(2120, 2, 29, 0, 0, 0)), Some(utc(2080, 2, 29, 0, 0, 0)));
  assert_eq!(feb_fifth_thu.prev_utc_secs_before(utc(2052, 2, 29, 0, 0, 0)), Some(utc(2024, 2, 29, 0, 0, 0)));
}

#[test]
fn prev_with_non_zero_utc_offsets_and_dst_style_boundaries() {
  // Daily at 00:00 UTC+09:00 = 15:00Z previous UTC day.
  let jst = CronSchedule::parse_with_offset("0 0 * * *", 9 * 3600).unwrap();
  assert_eq!(jst.prev_utc_secs_before(utc(2025, 1, 1, 15, 0, 1)), Some(utc(2025, 1, 1, 15, 0, 0)));
  assert_eq!(jst.prev_utc_secs_before(utc(2025, 1, 1, 15, 0, 0)), Some(utc(2024, 12, 31, 15, 0, 0)));

  // Yearly at 00:00 UTC-05:00 = 05:00Z on Jan 1.
  let est = CronSchedule::parse_with_offset("@yearly", -5 * 3600).unwrap();
  assert_eq!(est.prev_utc_secs_before(utc(2025, 1, 1, 5, 0, 1)), Some(utc(2025, 1, 1, 5, 0, 0)));
  assert_eq!(est.prev_utc_secs_before(utc(2025, 1, 1, 5, 0, 0)), Some(utc(2024, 1, 1, 5, 0, 0)));

  // DST-style offset boundary comparison: 02:30 local in EST (-05:00) vs EDT (-04:00) on 2025-03-09.
  let est_230 = CronSchedule::parse_with_offset("30 2 * * *", -5 * 3600).unwrap();
  let edt_230 = CronSchedule::parse_with_offset("30 2 * * *", -4 * 3600).unwrap();
  // At 2025-03-09T07:00:00Z: 02:30 EDT (06:30Z) already fired, while 02:30 EST (07:30Z) has not yet fired.
  let probe = utc(2025, 3, 9, 7, 0, 0);
  assert_eq!(edt_230.prev_utc_secs_before(probe), Some(utc(2025, 3, 9, 6, 30, 0)));
  assert_eq!(est_230.prev_utc_secs_before(probe), Some(utc(2025, 3, 8, 7, 30, 0)));

  // Extreme valid offsets: MIN_UTC_OFFSET_SECS (-12:00) and MAX_UTC_OFFSET_SECS (+14:00).
  let min_off = CronSchedule::parse_with_offset("@daily", MIN_UTC_OFFSET_SECS).unwrap();
  assert_eq!(min_off.prev_utc_secs_before(utc(2025, 1, 2, 12, 0, 0)), Some(utc(2025, 1, 1, 12, 0, 0)));
  let max_off = CronSchedule::parse_with_offset("@daily", MAX_UTC_OFFSET_SECS).unwrap();
  // 2025-01-02T00:00:00+14:00 = 2025-01-01T10:00:00Z.
  assert_eq!(max_off.prev_utc_secs_before(utc(2025, 1, 1, 10, 0, 0)), Some(utc(2024, 12, 31, 10, 0, 0)));
}

#[test]
fn prev_quartz_l_w_hash_modifiers_and_vixie_or() {
  // L across leap and non-leap February.
  let last = CronSchedule::parse("0 0 L * ?").unwrap();
  let runs: Vec<i64> = last.previous_utc_secs_before(utc(2024, 6, 1, 0, 0, 0)).take(5).collect();
  assert_eq!(runs, vec![utc(2024, 5, 31, 0, 0, 0), utc(2024, 4, 30, 0, 0, 0), utc(2024, 3, 31, 0, 0, 0), utc(2024, 2, 29, 0, 0, 0), utc(2024, 1, 31, 0, 0, 0)]);

  // L-28 in February only occurs in leap years (2028-02-01 -> 2024-02-01).
  let feb_l28 = CronSchedule::parse("0 0 L-28 2 ?").unwrap();
  assert_eq!(feb_l28.prev_utc_secs_before(utc(2028, 2, 1, 0, 0, 0)), Some(utc(2024, 2, 1, 0, 0, 0)));

  // LW: 2024-08-31 is Sat -> Fri Aug 30; 2024-06-30 is Sun -> Fri Jun 28.
  let lw = CronSchedule::parse("0 0 LW * ?").unwrap();
  assert_eq!(lw.prev_utc_secs_before(utc(2024, 9, 1, 0, 0, 0)), Some(utc(2024, 8, 30, 0, 0, 0)));
  assert_eq!(lw.prev_utc_secs_before(utc(2024, 7, 1, 0, 0, 0)), Some(utc(2024, 6, 28, 0, 0, 0)));

  // 1W and 31W nearest-weekday rules.
  let first_w = CronSchedule::parse("0 0 1W * ?").unwrap();
  // 2024-06-01 is Sat -> Mon 2024-06-03.
  assert_eq!(first_w.prev_utc_secs_before(utc(2024, 6, 4, 0, 0, 0)), Some(utc(2024, 6, 3, 0, 0, 0)));
  let w31 = CronSchedule::parse("0 0 31W * ?").unwrap();
  let w31_rev: Vec<i64> = w31.previous_utc_secs_before(utc(2025, 9, 1, 0, 0, 0)).take(4).collect();
  assert_eq!(w31_rev, vec![utc(2025, 8, 29, 0, 0, 0), utc(2025, 7, 31, 0, 0, 0), utc(2025, 5, 30, 0, 0, 0), utc(2025, 3, 31, 0, 0, 0)]);

  // <dow>L and <dow>#<n>.
  let last_fri = CronSchedule::parse("0 0 ? * FRIL").unwrap();
  assert_eq!(last_fri.prev_utc_secs_before(utc(2025, 3, 1, 0, 0, 0)), Some(utc(2025, 2, 28, 0, 0, 0)));
  assert_eq!(last_fri.prev_utc_secs_before(utc(2025, 2, 28, 0, 0, 0)), Some(utc(2025, 1, 31, 0, 0, 0)));

  let fifth_fri = CronSchedule::parse("0 0 ? * FRI#5").unwrap();
  assert_eq!(fifth_fri.prev_utc_secs_before(utc(2025, 6, 1, 0, 0, 0)), Some(utc(2025, 5, 30, 0, 0, 0)));
  assert_eq!(fifth_fri.prev_utc_secs_before(utc(2025, 5, 30, 0, 0, 0)), Some(utc(2025, 1, 31, 0, 0, 0)));

  // Vixie OR semantics combining extended DOM and extended DOW.
  let or_sched = CronSchedule::parse("0 0 L * MON#1").unwrap();
  let or_rev: Vec<i64> = or_sched.previous_utc_secs_before(utc(2025, 2, 1, 0, 0, 0)).take(2).collect();
  assert_eq!(or_rev, vec![utc(2025, 1, 31, 0, 0, 0), utc(2025, 1, 6, 0, 0, 0)]);
}

#[test]
fn prev_sub_second_millis_and_pre_epoch_negative_timestamps() {
  let every10 = CronSchedule::parse("*/10 * * * * *").unwrap();
  // Sub-second millisecond boundary: 10_001 ms -> 10_000 ms, while 10_000 ms -> 0 ms.
  assert_eq!(every10.prev_utc_millis_before(10_001), Some(10_000));
  assert_eq!(every10.prev_utc_millis_before(10_999), Some(10_000));
  assert_eq!(every10.prev_utc_millis_before(10_000), Some(0));
  assert_eq!(every10.prev_utc_millis_before(1), Some(0));
  assert_eq!(every10.prev_utc_millis_before(0), Some(-10_000));
  assert_eq!(every10.prev_utc_millis_before(-1), Some(-10_000));
  assert_eq!(every10.prev_utc_millis_before(-9_999), Some(-10_000));
  assert_eq!(every10.prev_utc_millis_before(-10_000), Some(-20_000));

  // Every second across epoch and negative sub-second boundaries.
  let every_sec = CronSchedule::parse("* * * * * *").unwrap();
  assert_eq!(every_sec.prev_utc_millis_before(1), Some(0));
  assert_eq!(every_sec.prev_utc_millis_before(0), Some(-1_000));
  assert_eq!(every_sec.prev_utc_millis_before(-1), Some(-1_000));
  assert_eq!(every_sec.prev_utc_millis_before(-999), Some(-1_000));
  assert_eq!(every_sec.prev_utc_millis_before(-1_000), Some(-2_000));
  assert_eq!(every_sec.prev_utc_millis_before(-1_001), Some(-2_000));

  let cross_epoch: Vec<i64> = every_sec.previous_utc_millis_before(2_000).take(4).collect();
  assert_eq!(cross_epoch, vec![1_000, 0, -1_000, -2_000]);

  // Pre-1970 date with non-zero UTC offset (00:00+09:00 on 1965-06-16 = 15:00Z on 1965-06-15).
  let daily_jst = CronSchedule::parse_with_offset("0 0 * * *", 9 * 3600).unwrap();
  let hit_ms = utc(1965, 6, 15, 15, 0, 0) * 1_000;
  let prev_hit_ms = utc(1965, 6, 14, 15, 0, 0) * 1_000;
  assert_eq!(daily_jst.prev_utc_millis_before(hit_ms + 1), Some(hit_ms));
  assert_eq!(daily_jst.prev_utc_millis_before(hit_ms), Some(prev_hit_ms));
}

#[test]
fn prev_exhaustion_and_fused_iterator_boundaries() {
  fn assert_fused<T: FusedIterator>(_: &T) {}

  let every_sec = CronSchedule::parse("* * * * * *").unwrap();
  let yearly = CronSchedule::parse("@yearly").unwrap();

  // i64::MIN underflow boundaries.
  assert_eq!(every_sec.prev_utc_secs_before(i64::MIN), None);
  assert_eq!(every_sec.prev_utc_millis_before(i64::MIN), None);
  assert_eq!(every_sec.prev_utc_millis_before(i64::MIN + 1), None);
  assert_eq!(yearly.prev_utc_secs_before(i64::MIN + 1), None);

  // Millisecond multiplication underflow boundary near i64::MIN / 1_000 * 1_000.
  let near_ms_min = (i64::MIN / 1_000) * 1_000;
  assert_eq!(every_sec.prev_utc_millis_before(near_ms_min), None);
  assert_eq!(every_sec.prev_utc_millis_before(near_ms_min + 1), Some(near_ms_min));

  // Offset overflow/underflow near i64::MIN and i64::MAX.
  let neg_off = CronSchedule::parse_with_offset("* * * * * *", MIN_UTC_OFFSET_SECS).unwrap();
  assert_eq!(neg_off.prev_utc_secs_before(i64::MIN), None);
  assert_eq!(neg_off.prev_utc_secs_before(i64::MIN - i64::from(MIN_UTC_OFFSET_SECS)), None);
  let pos_off = CronSchedule::parse_with_offset("* * * * * *", MAX_UTC_OFFSET_SECS).unwrap();
  assert_eq!(pos_off.prev_utc_secs_before(i64::MAX), None);

  // CronPrevious is FusedIterator and stays exhausted after returning None.
  let mut secs_it: CronPrevious<'_> = yearly.previous_utc_secs_before(i64::MIN);
  assert_fused(&secs_it);
  assert_eq!(secs_it.next(), None);
  assert_eq!(secs_it.next(), None);

  let mut ms_it = every_sec.previous_utc_millis_before(near_ms_min);
  assert_fused(&ms_it);
  assert_eq!(ms_it.next(), None);
  assert_eq!(ms_it.next(), None);
}

#[test]
fn forward_and_reverse_schedule_symmetry() {
  let cases =
    [("*/15 9-17 1,15 JAN-MAR MON-FRI", 0), ("30 */5 * * * 0,7", 9 * 3600), ("0 0 L,15W * FRIL,MON#2", -5 * 3600), ("0 0 LW * ?", 0), ("0 0 29 2 *", 0), ("15,45 0,59 0,23 * * *", 5 * 3600 + 1800)];
  let anchor = utc(2025, 1, 1, 0, 0, 0);

  for (expr, offset) in cases {
    let sched = CronSchedule::parse_with_offset(expr, offset).unwrap();
    let forward: Vec<i64> = sched.upcoming_utc_secs_after(anchor).take(12).collect();
    assert_eq!(forward.len(), 12, "expected 12 forward runs for '{expr}'");

    // Step backward from 1 second after the last forward run; reversing yields the exact forward list.
    let mut backward: Vec<i64> = sched.previous_utc_secs_before(*forward.last().unwrap() + 1).take(12).collect();
    backward.reverse();
    assert_eq!(backward, forward, "CronUpcoming vs CronPrevious secs symmetry failed for '{expr}'");

    // Pairwise next/prev symmetry and matches_utc_secs invariant.
    for pair in forward.windows(2) {
      let (a, b) = (pair[0], pair[1]);
      assert!(sched.matches_utc_secs(a));
      assert!(sched.matches_utc_secs(b));
      assert_eq!(sched.next_utc_secs_after(a), Some(b));
      assert_eq!(sched.prev_utc_secs_before(b), Some(a));
    }

    // Millisecond iterator symmetry with sub-second offset (+1 ms).
    let forward_ms: Vec<i64> = sched.upcoming_utc_millis_after(anchor * 1_000).take(12).collect();
    let mut backward_ms: Vec<i64> = sched.previous_utc_millis_before(*forward_ms.last().unwrap() + 1).take(12).collect();
    backward_ms.reverse();
    assert_eq!(backward_ms, forward_ms, "CronUpcoming vs CronPrevious millis symmetry failed for '{expr}'");
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod runtime_tests {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
  use std::time::Duration;

  use cordis_core::{Context, CoreError, EffectOutput, Service};
  use cordis_timer::{CronSchedule, TimerService, Timers, cron_with_clock};
  use tokio::sync::Notify;

  use super::utc;

  async fn yield_rounds(n: usize) {
    for _ in 0..n {
      tokio::task::yield_now().await;
    }
  }

  fn virtual_clock(base_ms: i64) -> impl Fn() -> i64 + Send + 'static {
    let os_start = std::time::Instant::now();
    move || base_ms.saturating_add(i64::try_from(os_start.elapsed().as_millis()).unwrap_or(i64::MAX))
  }

  #[tokio::test(start_paused = true)]
  async fn after_fires_once_and_respects_handle_cancel_and_fiber_disposal() {
    let root = Context::new();
    let hits = Arc::new(AtomicUsize::new(0));

    let h1 = Arc::clone(&hits);
    let _handle = root.after(Duration::from_millis(50), async move {
      h1.fetch_add(1, Ordering::SeqCst);
    });

    // Handle cancelled before deadline must never fire.
    let h2 = Arc::clone(&hits);
    let cancelled = root.after(Duration::from_millis(50), async move {
      h2.fetch_add(10, Ordering::SeqCst);
    });
    cancelled.cancel();
    assert!(cancelled.is_cancelled());

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Child fiber disposal cancels pending child timers while sibling timers continue.
    let child_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
    let slot_c = Arc::clone(&child_ctx_slot);
    let child_hits = Arc::new(AtomicUsize::new(0));
    let ch = Arc::clone(&child_hits);
    let child_fiber = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *slot_c.lock().unwrap() = Some(ctx.clone());
        let ch = Arc::clone(&ch);
        let _pending = ctx.after(Duration::from_millis(100), async move {
          ch.fetch_add(1, Ordering::SeqCst);
        });
        Ok(EffectOutput::None)
      })
      .expect("mount child plugin");
    yield_rounds(4).await;

    let sibling_hits = Arc::new(AtomicUsize::new(0));
    let sh = Arc::clone(&sibling_hits);
    let _sibling = root.after(Duration::from_millis(100), async move {
      sh.fetch_add(1, Ordering::SeqCst);
    });

    child_fiber.dispose().await.expect("dispose child");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(child_hits.load(Ordering::SeqCst), 0, "disposed child timer must not fire");
    assert_eq!(sibling_hits.load(Ordering::SeqCst), 1, "sibling timer must continue firing");

    // Scheduling on an already-disposed child context returns a cancelled handle immediately.
    let disposed_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();
    let late = disposed_ctx.after(Duration::from_millis(10), async {});
    assert!(late.is_cancelled());

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn every_repeats_non_overlapping_and_stops_on_dispose() {
    let root = Context::new();
    let ticks = Arc::new(AtomicUsize::new(0));
    let t = Arc::clone(&ticks);

    let handle = root.every(Duration::from_secs(1), move || {
      let t = Arc::clone(&t);
      async move {
        t.fetch_add(1, Ordering::SeqCst);
      }
    });

    tokio::time::sleep(Duration::from_millis(3_500)).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 3);

    handle.dispose();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 3);

    // Verify non-overlapping MissedTickBehavior::Delay when a tick body sleeps longer than the period.
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let (a, ma, c) = (Arc::clone(&active), Arc::clone(&max_active), Arc::clone(&completed));
    let slow_handle = root.every(Duration::from_millis(50), move || {
      let (a, ma, c) = (Arc::clone(&a), Arc::clone(&ma), Arc::clone(&c));
      async move {
        let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
        ma.fetch_max(cur, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(120)).await;
        a.fetch_sub(1, Ordering::SeqCst);
        c.fetch_add(1, Ordering::SeqCst);
      }
    });

    tokio::time::sleep(Duration::from_millis(400)).await;
    slow_handle.cancel();
    assert_eq!(max_active.load(Ordering::SeqCst), 1, "interval ticks must never overlap");
    assert!(completed.load(Ordering::SeqCst) >= 2);

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn concurrent_non_blocking_execution_when_one_callback_sleeps() {
    let root = Context::new();
    let slow_done = Arc::new(AtomicBool::new(false));
    let fast_hits = Arc::new(AtomicUsize::new(0));

    let sd = Arc::clone(&slow_done);
    let _slow = root.after(Duration::from_millis(10), async move {
      tokio::time::sleep(Duration::from_secs(10)).await;
      sd.store(true, Ordering::SeqCst);
    });

    let fh = Arc::clone(&fast_hits);
    let _fast = root.every(Duration::from_millis(20), move || {
      let fh = Arc::clone(&fh);
      async move {
        fh.fetch_add(1, Ordering::SeqCst);
      }
    });

    tokio::time::sleep(Duration::from_millis(105)).await;
    assert!(!slow_done.load(Ordering::SeqCst), "slow timer should still be sleeping");
    assert_eq!(fast_hits.load(Ordering::SeqCst), 5, "fast timer must not be blocked by slow callback");

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn self_disposal_from_inside_timer_callback_completes_without_deadlock() {
    struct DropFlag {
      dropped: Arc<AtomicBool>,
      notify: Arc<Notify>,
    }
    impl Drop for DropFlag {
      fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
        self.notify.notify_one();
      }
    }

    let root = Context::new();
    let disposed = Arc::new(Notify::new());
    let dropped_flag = Arc::new(AtomicBool::new(false));
    let completed_after_dispose = Arc::new(AtomicBool::new(false));
    let sibling_fired = Arc::new(AtomicBool::new(false));

    let ctx_clone = root.clone();
    let d_notify = Arc::clone(&disposed);
    let d_dropped = Arc::clone(&dropped_flag);
    let d_after = Arc::clone(&completed_after_dispose);
    let self_disposer = root.after(Duration::from_millis(20), async move {
      let _guard = DropFlag { dropped: d_dropped, notify: d_notify };
      ctx_clone.fiber().dispose().await.expect("self-disposal must not deadlock");
      d_after.store(true, Ordering::SeqCst);
    });

    let sf = Arc::clone(&sibling_fired);
    let sibling = root.after(Duration::from_millis(100), async move {
      sf.store(true, Ordering::SeqCst);
    });

    let notified = disposed.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::time::timeout(Duration::from_secs(2), notified).await.expect("self-disposal must complete promptly");
    tokio::time::timeout(Duration::from_secs(2), root.fiber().settle()).await.expect("fiber settle must complete promptly");
    assert!(dropped_flag.load(Ordering::SeqCst), "self-disposing callback must be cancelled and dropped");
    assert!(!completed_after_dispose.load(Ordering::SeqCst), "cancelled callback must not run past self-disposal");
    assert!(self_disposer.is_cancelled(), "self-disposing timer handle must report cancelled");
    assert!(sibling.is_cancelled(), "sibling timer handle must report cancelled");

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!sibling_fired.load(Ordering::SeqCst), "sibling timer must be cancelled by self-disposal");
  }

  #[tokio::test(start_paused = true)]
  async fn fiber_disposal_cancels_in_flight_callbacks_and_marks_handles_cancelled() {
    struct DropMarker(Arc<AtomicBool>);
    impl Drop for DropMarker {
      fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
      }
    }

    let root = Context::new();
    let after_started = Arc::new(Notify::new());
    let after_dropped = Arc::new(AtomicBool::new(false));
    let after_completed = Arc::new(AtomicBool::new(false));
    let every_started = Arc::new(Notify::new());
    let every_dropped = Arc::new(AtomicBool::new(false));
    let every_completed = Arc::new(AtomicBool::new(false));
    let cron_started = Arc::new(Notify::new());
    let cron_dropped = Arc::new(AtomicBool::new(false));
    let cron_completed = Arc::new(AtomicBool::new(false));

    let child_handles = Arc::new(std::sync::Mutex::new(None::<(cordis_timer::TimerHandle, cordis_timer::TimerHandle, cordis_timer::TimerHandle)>));
    let child_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));

    let (as_n, ad, ac) = (Arc::clone(&after_started), Arc::clone(&after_dropped), Arc::clone(&after_completed));
    let (es_n, ed, ec) = (Arc::clone(&every_started), Arc::clone(&every_dropped), Arc::clone(&every_completed));
    let (cs_n, cd, cc) = (Arc::clone(&cron_started), Arc::clone(&cron_dropped), Arc::clone(&cron_completed));
    let handles_slot = Arc::clone(&child_handles);
    let ctx_slot = Arc::clone(&child_ctx_slot);

    let child_fiber = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *ctx_slot.lock().unwrap() = Some(ctx.clone());

        let (as_n, ad, ac) = (Arc::clone(&as_n), Arc::clone(&ad), Arc::clone(&ac));
        let h_after = ctx.after(Duration::from_millis(10), async move {
          let _drop = DropMarker(ad);
          as_n.notify_one();
          std::future::pending::<()>().await;
          ac.store(true, Ordering::SeqCst);
        });

        let (es_n, ed, ec) = (Arc::clone(&es_n), Arc::clone(&ed), Arc::clone(&ec));
        let h_every = ctx.every(Duration::from_millis(10), move || {
          let (es_n, ed, ec) = (Arc::clone(&es_n), Arc::clone(&ed), Arc::clone(&ec));
          async move {
            let _drop = DropMarker(ed);
            es_n.notify_one();
            std::future::pending::<()>().await;
            ec.store(true, Ordering::SeqCst);
          }
        });

        let (cs_n, cd, cc) = (Arc::clone(&cs_n), Arc::clone(&cd), Arc::clone(&cc));
        let h_cron = cron_with_clock(&ctx, CronSchedule::parse("* * * * * *").unwrap(), virtual_clock(utc(2025, 1, 1, 0, 0, 0) * 1_000), move || {
          let (cs_n, cd, cc) = (Arc::clone(&cs_n), Arc::clone(&cd), Arc::clone(&cc));
          async move {
            let _drop = DropMarker(cd);
            cs_n.notify_one();
            std::future::pending::<()>().await;
            cc.store(true, Ordering::SeqCst);
          }
        });

        *handles_slot.lock().unwrap() = Some((h_after, h_every, h_cron));
        Ok(EffectOutput::None)
      })
      .expect("mount child plugin");

    let a_wait = after_started.notified();
    let e_wait = every_started.notified();
    let c_wait = cron_started.notified();
    tokio::pin!(a_wait);
    tokio::pin!(e_wait);
    tokio::pin!(c_wait);
    a_wait.as_mut().enable();
    e_wait.as_mut().enable();
    c_wait.as_mut().enable();

    yield_rounds(4).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::timeout(Duration::from_secs(2), async {
      a_wait.await;
      e_wait.await;
      c_wait.await;
    })
    .await
    .expect("all three callbacks must enter execution before disposal");

    assert!(!after_dropped.load(Ordering::SeqCst));
    assert!(!every_dropped.load(Ordering::SeqCst));
    assert!(!cron_dropped.load(Ordering::SeqCst));

    let (h_after, h_every, h_cron) = child_handles.lock().unwrap().clone().unwrap();
    assert!(!h_after.is_cancelled());
    assert!(!h_every.is_cancelled());
    assert!(!h_cron.is_cancelled());

    // Fiber disposal must cancel and drain all three in-flight callbacks before returning.
    tokio::time::timeout(Duration::from_secs(2), child_fiber.dispose()).await.expect("dispose must not hang on in-flight callbacks").expect("child dispose must succeed");

    assert!(after_dropped.load(Ordering::SeqCst), "in-flight after callback must be dropped before dispose returns");
    assert!(every_dropped.load(Ordering::SeqCst), "in-flight every callback must be dropped before dispose returns");
    assert!(cron_dropped.load(Ordering::SeqCst), "in-flight cron callback must be dropped before dispose returns");
    assert!(!after_completed.load(Ordering::SeqCst));
    assert!(!every_completed.load(Ordering::SeqCst));
    assert!(!cron_completed.load(Ordering::SeqCst));
    assert!(h_after.is_cancelled(), "disposed after handle must report is_cancelled() == true");
    assert!(h_every.is_cancelled(), "disposed every handle must report is_cancelled() == true");
    assert!(h_cron.is_cancelled(), "disposed cron handle must report is_cancelled() == true");

    // Scheduling on an already-disposed fiber must return cancelled handles without spawning work.
    let disposed_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();
    let late_ran = Arc::new(AtomicBool::new(false));
    let lr1 = Arc::clone(&late_ran);
    let lr2 = Arc::clone(&late_ran);
    let lr3 = Arc::clone(&late_ran);
    let late_after = disposed_ctx.after(Duration::from_millis(1), async move {
      lr1.store(true, Ordering::SeqCst);
    });
    let late_every = disposed_ctx.every(Duration::from_millis(1), move || {
      let lr2 = Arc::clone(&lr2);
      async move {
        lr2.store(true, Ordering::SeqCst);
      }
    });
    let late_cron = disposed_ctx.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
      let lr3 = Arc::clone(&lr3);
      async move {
        lr3.store(true, Ordering::SeqCst);
      }
    });
    assert!(late_after.is_cancelled());
    assert!(late_every.is_cancelled());
    assert!(late_cron.is_cancelled());
    tokio::time::advance(Duration::from_secs(2)).await;
    yield_rounds(4).await;
    assert!(!late_ran.load(Ordering::SeqCst), "timers on disposed fiber must never run");

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn fiber_disposal_marks_sleeping_timers_cancelled_while_completed_timer_stays_uncancelled() {
    let root = Context::new();

    let completed_hits = Arc::new(AtomicUsize::new(0));
    let ch = Arc::clone(&completed_hits);
    let completed_after = root.after(Duration::from_millis(10), async move {
      ch.fetch_add(1, Ordering::SeqCst);
    });

    let sleeping_after = root.after(Duration::from_secs(60), async {});
    let sleeping_every = root.every(Duration::from_secs(60), || async {});
    let sleeping_cron = cron_with_clock(&root, CronSchedule::parse("0 0 1 1 *").unwrap(), virtual_clock(utc(2025, 6, 1, 0, 0, 0) * 1_000), || async {});

    tokio::time::sleep(Duration::from_millis(20)).await;
    yield_rounds(4).await;
    assert_eq!(completed_hits.load(Ordering::SeqCst), 1);
    assert!(!completed_after.is_cancelled(), "naturally completed timer must not be marked cancelled");

    root.fiber().dispose().await.unwrap();

    assert!(!completed_after.is_cancelled(), "naturally completed timer must stay uncancelled after disposal");
    assert!(sleeping_after.is_cancelled(), "sleeping after timer must be marked cancelled on disposal");
    assert!(sleeping_every.is_cancelled(), "sleeping every timer must be marked cancelled on disposal");
    assert!(sleeping_cron.is_cancelled(), "sleeping cron timer must be marked cancelled on disposal");
  }

  #[tokio::test(start_paused = true)]
  async fn panic_isolation_does_not_affect_concurrent_timers() {
    let root = Context::new();
    let survivor_hits = Arc::new(AtomicUsize::new(0));

    let _panicker = root.after(Duration::from_millis(10), async move {
      panic!("intentional timer panic");
    });

    let sh = Arc::clone(&survivor_hits);
    let _survivor = root.after(Duration::from_millis(20), async move {
      sh.fetch_add(1, Ordering::SeqCst);
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(survivor_hits.load(Ordering::SeqCst), 1);

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn paused_time_cron_executes_accurately_and_stops_on_dispose() {
    let root = Context::new();
    let svc = TimerService;
    assert_eq!(std::mem::size_of::<TimerService>(), 0);
    assert_eq!(TimerService::NAME, "std:timer");
    root.provide(Arc::new(svc)).expect("provide TimerService");

    let base_ms = utc(2025, 1, 1, 0, 0, 0) * 1_000;
    let sec_hits = Arc::new(AtomicUsize::new(0));
    let sh = Arc::clone(&sec_hits);
    let h_sec = cron_with_clock(&root, CronSchedule::parse("* * * * * *").unwrap(), virtual_clock(base_ms), move || {
      let sh = Arc::clone(&sh);
      async move {
        sh.fetch_add(1, Ordering::SeqCst);
      }
    });

    for expected in 1..=5 {
      tokio::time::advance(Duration::from_secs(1)).await;
      yield_rounds(4).await;
      assert_eq!(sec_hits.load(Ordering::SeqCst), expected);
    }

    h_sec.dispose();
    tokio::time::advance(Duration::from_secs(5)).await;
    yield_rounds(4).await;
    assert_eq!(sec_hits.load(Ordering::SeqCst), 5);

    let five_sec_hits = Arc::new(AtomicUsize::new(0));
    let fsh = Arc::clone(&five_sec_hits);
    let _h_5s = cron_with_clock(&root, CronSchedule::parse("*/5 * * * * *").unwrap(), virtual_clock(base_ms), move || {
      let fsh = Arc::clone(&fsh);
      async move {
        fsh.fetch_add(1, Ordering::SeqCst);
      }
    });

    let two_min_hits = Arc::new(AtomicUsize::new(0));
    let tmh = Arc::clone(&two_min_hits);
    let _h_2m = cron_with_clock(&root, CronSchedule::parse("*/2 * * * *").unwrap(), virtual_clock(base_ms), move || {
      let tmh = Arc::clone(&tmh);
      async move {
        tmh.fetch_add(1, Ordering::SeqCst);
      }
    });

    for expected in 1..=3 {
      tokio::time::advance(Duration::from_secs(5)).await;
      yield_rounds(4).await;
      assert_eq!(five_sec_hits.load(Ordering::SeqCst), expected);
    }

    let before_2m = two_min_hits.load(Ordering::SeqCst);
    for step in 1..=3 {
      tokio::time::advance(Duration::from_secs(120)).await;
      yield_rounds(4).await;
      assert_eq!(two_min_hits.load(Ordering::SeqCst), before_2m + step);
    }

    let hits_5s_before = five_sec_hits.load(Ordering::SeqCst);
    let hits_2m_before = two_min_hits.load(Ordering::SeqCst);
    root.fiber().dispose().await.unwrap();
    yield_rounds(4).await;

    tokio::time::advance(Duration::from_secs(240)).await;
    yield_rounds(4).await;
    assert_eq!(five_sec_hits.load(Ordering::SeqCst), hits_5s_before);
    assert_eq!(two_min_hits.load(Ordering::SeqCst), hits_2m_before);
  }

  #[tokio::test(start_paused = true)]
  async fn every_and_cron_register_zero_abort_wakers_during_active_ticks() {
    let root = Context::new();
    let signal = root.fiber().signal();
    let every_ticks = Arc::new(AtomicUsize::new(0));
    let cron_ticks = Arc::new(AtomicUsize::new(0));
    let max_wakers = Arc::new(AtomicUsize::new(0));

    let (et, mw1, sig1) = (Arc::clone(&every_ticks), Arc::clone(&max_wakers), signal.clone());
    let _h_every = root.every(Duration::from_millis(250), move || {
      let (et, mw1, sig1) = (Arc::clone(&et), Arc::clone(&mw1), sig1.clone());
      async move {
        mw1.fetch_max(sig1.waker_count(), Ordering::SeqCst);
        et.fetch_add(1, Ordering::SeqCst);
      }
    });

    let (ct, mw2, sig2) = (Arc::clone(&cron_ticks), Arc::clone(&max_wakers), signal.clone());
    let _h_cron = cron_with_clock(&root, CronSchedule::parse("* * * * * *").unwrap(), virtual_clock(utc(2025, 1, 1, 0, 0, 0) * 1_000), move || {
      let (ct, mw2, sig2) = (Arc::clone(&ct), Arc::clone(&mw2), sig2.clone());
      async move {
        mw2.fetch_max(sig2.waker_count(), Ordering::SeqCst);
        ct.fetch_add(1, Ordering::SeqCst);
      }
    });

    yield_rounds(4).await;
    assert_eq!(signal.listener_count(), 0, "timers must not register AbortInner listeners via on_abort_scoped");
    assert_eq!(signal.waker_count(), 2, "each active timer should hold one bounded abort waiter");

    for _ in 0..3 {
      tokio::time::advance(Duration::from_secs(1)).await;
      yield_rounds(4).await;
      assert_eq!(signal.listener_count(), 0, "AbortInner.listeners must stay empty across ticks");
      assert_eq!(signal.waker_count(), 2, "abort waiter count must stay bounded across ticks");
    }

    assert!(every_ticks.load(Ordering::SeqCst) >= 3);
    assert!(cron_ticks.load(Ordering::SeqCst) >= 3);
    assert_eq!(max_wakers.load(Ordering::SeqCst), 2, "waker_count must stay bounded at 2 during active timer callbacks");

    root.fiber().dispose().await.unwrap();
    assert_eq!(signal.waker_count(), 0);
    assert_eq!(signal.listener_count(), 0);
  }

  #[tokio::test(start_paused = true)]
  async fn cancelling_timer_handles_drops_abort_subscriptions() {
    let root = Context::new();
    let signal = root.fiber().signal();
    assert_eq!(signal.listener_count(), 0);
    assert_eq!(signal.waker_count(), 0);

    let h_every = root.every(Duration::from_secs(10), || async {});
    let h_cron = cron_with_clock(&root, CronSchedule::parse("* * * * * *").unwrap(), || utc(2025, 1, 1, 0, 0, 0) * 1_000, || async {});
    yield_rounds(4).await;
    assert_eq!(signal.listener_count(), 0);
    assert_eq!(signal.waker_count(), 2);

    h_every.cancel();
    yield_rounds(4).await;
    assert_eq!(signal.listener_count(), 0);
    assert_eq!(signal.waker_count(), 1, "cancelling every timer must drop its abort waiter");

    h_cron.cancel();
    yield_rounds(4).await;
    assert_eq!(signal.listener_count(), 0);
    assert_eq!(signal.waker_count(), 0, "cancelling cron timer must drop its abort waiter");

    // Cancelling before the spawned task runs its first poll must also leave zero listeners and waiters.
    let h_imm_every = root.every(Duration::from_secs(10), || async {});
    let h_imm_cron = cron_with_clock(&root, CronSchedule::parse("* * * * * *").unwrap(), || utc(2025, 1, 1, 0, 0, 0) * 1_000, || async {});
    h_imm_every.cancel();
    h_imm_cron.cancel();
    yield_rounds(4).await;
    assert_eq!(signal.listener_count(), 0);
    assert_eq!(signal.waker_count(), 0);

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn fiber_disposal_stops_every_and_cron_immediately_including_pre_registration_abort() {
    let root = Context::new();

    // Active every and cron tasks stop immediately on owning fiber disposal.
    let active_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
    let slot_c = Arc::clone(&active_ctx_slot);
    let active_fiber = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *slot_c.lock().unwrap() = Some(ctx.clone());
        Ok(EffectOutput::None)
      })
      .expect("mount active child fiber");
    yield_rounds(4).await;

    let active_ctx = active_ctx_slot.lock().unwrap().clone().unwrap();
    let active_signal = active_ctx.fiber().signal();
    let active_every_hits = Arc::new(AtomicUsize::new(0));
    let active_cron_hits = Arc::new(AtomicUsize::new(0));

    let aeh = Arc::clone(&active_every_hits);
    let h_every = active_ctx.every(Duration::from_millis(200), move || {
      let aeh = Arc::clone(&aeh);
      async move {
        aeh.fetch_add(1, Ordering::SeqCst);
      }
    });
    let ach = Arc::clone(&active_cron_hits);
    let h_cron = cron_with_clock(&active_ctx, CronSchedule::parse("* * * * * *").unwrap(), virtual_clock(utc(2025, 1, 1, 0, 0, 0) * 1_000), move || {
      let ach = Arc::clone(&ach);
      async move {
        ach.fetch_add(1, Ordering::SeqCst);
      }
    });

    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;
    assert!(active_every_hits.load(Ordering::SeqCst) >= 1);
    assert!(active_cron_hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(active_signal.listener_count(), 0);
    assert_eq!(active_signal.waker_count(), 2);

    let every_before = active_every_hits.load(Ordering::SeqCst);
    let cron_before = active_cron_hits.load(Ordering::SeqCst);
    active_fiber.dispose().await.expect("dispose active child fiber");

    assert!(h_every.is_cancelled());
    assert!(h_cron.is_cancelled());
    assert_eq!(active_signal.listener_count(), 0);
    assert_eq!(active_signal.waker_count(), 0);

    tokio::time::advance(Duration::from_secs(5)).await;
    yield_rounds(4).await;
    assert_eq!(active_every_hits.load(Ordering::SeqCst), every_before);
    assert_eq!(active_cron_hits.load(Ordering::SeqCst), cron_before);

    // Disposing immediately after scheduling (before spawned tasks poll and register on_abort_scoped)
    // must stop both tasks immediately without invoking callbacks.
    let race_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
    let race_slot_c = Arc::clone(&race_ctx_slot);
    let race_fiber = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *race_slot_c.lock().unwrap() = Some(ctx.clone());
        Ok(EffectOutput::None)
      })
      .expect("mount race child fiber");
    yield_rounds(4).await;

    let race_ctx = race_ctx_slot.lock().unwrap().clone().unwrap();
    let race_signal = race_ctx.fiber().signal();
    let race_hits = Arc::new(AtomicUsize::new(0));
    let rh1 = Arc::clone(&race_hits);
    let rh2 = Arc::clone(&race_hits);

    let h_race_every = race_ctx.every(Duration::from_millis(10), move || {
      let rh1 = Arc::clone(&rh1);
      async move {
        rh1.fetch_add(1, Ordering::SeqCst);
      }
    });
    let h_race_cron = cron_with_clock(
      &race_ctx,
      CronSchedule::parse("* * * * * *").unwrap(),
      || utc(2025, 1, 1, 0, 0, 0) * 1_000 + 500,
      move || {
        let rh2 = Arc::clone(&rh2);
        async move {
          rh2.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    // Dispose without yielding first so race_signal is already aborted when the spawned tasks first poll.
    race_fiber.dispose().await.expect("dispose race child fiber");

    assert!(race_signal.is_aborted());
    assert!(h_race_every.is_cancelled());
    assert!(h_race_cron.is_cancelled());
    assert_eq!(race_signal.listener_count(), 0);
    assert_eq!(race_signal.waker_count(), 0);

    tokio::time::advance(Duration::from_secs(5)).await;
    yield_rounds(4).await;
    assert_eq!(race_hits.load(Ordering::SeqCst), 0, "pre-registration aborted timers must never run");

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn unpaused_real_time_timer_smoke() {
    let root = Context::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    let h = Arc::clone(&hits);
    let handle = root.after(Duration::from_millis(5), async move {
      h.fetch_add(1, Ordering::SeqCst);
      let _ = tx.send(());
    });

    tokio::time::timeout(Duration::from_secs(2), rx).await.expect("real-time timer must fire promptly").expect("timer sender must not drop");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(!handle.is_cancelled());

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn every_zero_duration_clamps_fires_and_cancels_cleanly() {
    let root = Context::new();
    let ticks = Arc::new(AtomicUsize::new(0));

    let t = Arc::clone(&ticks);
    let handle = root.every(Duration::ZERO, move || {
      let t = Arc::clone(&t);
      async move {
        t.fetch_add(1, Ordering::SeqCst);
      }
    });

    yield_rounds(4).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 0, "clamped zero-duration interval must not spin before time advances");

    tokio::time::advance(Duration::from_millis(1)).await;
    yield_rounds(2).await;
    let fired = ticks.load(Ordering::SeqCst);
    assert!(fired >= 1, "clamped zero-duration interval must fire once time advances");

    handle.cancel();
    assert!(handle.is_cancelled());
    yield_rounds(4).await;
    let after_cancel = ticks.load(Ordering::SeqCst);
    tokio::time::advance(Duration::from_millis(10)).await;
    yield_rounds(4).await;
    assert_eq!(ticks.load(Ordering::SeqCst), after_cancel, "cancelled zero-duration interval must not fire again");

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_skips_missed_ticks_instead_of_firing_backlog_burst() {
    let root = Context::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let first_started = Arc::new(Notify::new());
    let release_first = Arc::new(Notify::new());

    let (h, started, release) = (Arc::clone(&hits), Arc::clone(&first_started), Arc::clone(&release_first));
    let handle = cron_with_clock(&root, CronSchedule::parse("* * * * * *").unwrap(), virtual_clock(utc(2025, 1, 1, 0, 0, 0) * 1_000), move || {
      let (h, started, release) = (Arc::clone(&h), Arc::clone(&started), Arc::clone(&release));
      async move {
        if h.fetch_add(1, Ordering::SeqCst) == 0 {
          started.notify_one();
          release.notified().await;
        }
      }
    });

    let wait_started = first_started.notified();
    tokio::pin!(wait_started);
    wait_started.as_mut().enable();

    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::timeout(Duration::from_secs(2), wait_started).await.expect("first cron tick must start");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Jump past 5 scheduled 1-second occurrences while the first callback is still running.
    tokio::time::advance(Duration::from_secs(5)).await;
    release_first.notify_one();
    yield_rounds(8).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "missed cron ticks must be skipped rather than firing a backlog burst");

    // Exactly one tick should fire over the following second once normal cadence resumes.
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(8).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2, "normal cron cadence must resume without queued backlog");

    handle.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn timer_service_after_and_every_fire_repeat_and_cancel() {
    let root = Context::new();
    let svc = TimerService;
    assert_eq!(TimerService::NAME, "std:timer");

    let after_hits = Arc::new(AtomicUsize::new(0));
    let ah = Arc::clone(&after_hits);
    let h_after = svc.after_in(&root, Duration::from_millis(50), async move {
      ah.fetch_add(1, Ordering::SeqCst);
    });

    let cancelled_hits = Arc::new(AtomicUsize::new(0));
    let ch = Arc::clone(&cancelled_hits);
    let h_cancelled = svc.after_in(&root, Duration::from_millis(50), async move {
      ch.fetch_add(1, Ordering::SeqCst);
    });
    h_cancelled.cancel();
    assert!(h_cancelled.is_cancelled());

    let h_cron_in = svc.cron_in(&root, CronSchedule::parse("0 0 1 1 *").unwrap(), || async {});
    assert!(h_cron_in.is_active());
    h_cron_in.cancel();
    assert!(h_cron_in.is_cancelled());

    let every_hits = Arc::new(AtomicUsize::new(0));
    let eh = Arc::clone(&every_hits);
    let h_every = svc.every_in(&root, Duration::from_millis(100), move || {
      let eh = Arc::clone(&eh);
      async move {
        eh.fetch_add(1, Ordering::SeqCst);
      }
    });

    let fiber_every_hits = Arc::new(AtomicUsize::new(0));
    let feh = Arc::clone(&fiber_every_hits);
    let h_fiber_every = svc.every_in(&root, Duration::from_millis(100), move || {
      let feh = Arc::clone(&feh);
      async move {
        feh.fetch_add(1, Ordering::SeqCst);
      }
    });

    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(after_hits.load(Ordering::SeqCst), 1);
    assert!(!h_after.is_cancelled());
    assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
    assert_eq!(every_hits.load(Ordering::SeqCst), 3);
    assert_eq!(fiber_every_hits.load(Ordering::SeqCst), 3);

    h_every.dispose();
    assert!(h_every.is_cancelled());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(every_hits.load(Ordering::SeqCst), 3, "disposed TimerService::every_in must stop firing");
    assert_eq!(fiber_every_hits.load(Ordering::SeqCst), 5);

    let h_cron_svc = svc.cron_in(&root, CronSchedule::parse("0 0 1 1 *").unwrap(), || async {});
    assert!(h_cron_svc.is_active() && !h_cron_svc.is_cancelled());
    h_cron_svc.dispose();
    assert!(h_cron_svc.is_cancelled() && !h_cron_svc.is_active());

    root.fiber().dispose().await.unwrap();
    assert!(h_fiber_every.is_cancelled());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fiber_every_hits.load(Ordering::SeqCst), 5, "fiber disposal must stop TimerService::every_in");
  }

  #[tokio::test(start_paused = true)]
  async fn scoped_timer_service_cancels_on_child_disposal_while_provider_stays_active() {
    let root = Context::new();
    root.provide(Arc::new(TimerService)).expect("provide stateless TimerService");

    let provider_every_hits = Arc::new(AtomicUsize::new(0));
    let peh = Arc::clone(&provider_every_hits);
    let provider_scoped = root.service::<TimerService>().expect("root resolves Scoped<TimerService>");
    let provider_handle = provider_scoped.every(Duration::from_millis(100), move || {
      let peh = Arc::clone(&peh);
      async move {
        peh.fetch_add(1, Ordering::SeqCst);
      }
    });

    let child_after_hits = Arc::new(AtomicUsize::new(0));
    let child_every_hits = Arc::new(AtomicUsize::new(0));
    let child_cron_hits = Arc::new(AtomicUsize::new(0));
    let child_handles = Arc::new(std::sync::Mutex::new(None::<(cordis_timer::TimerHandle, cordis_timer::TimerHandle, cordis_timer::TimerHandle)>));

    let (cah, ceh, cch, ch_slot) = (Arc::clone(&child_after_hits), Arc::clone(&child_every_hits), Arc::clone(&child_cron_hits), Arc::clone(&child_handles));
    let child_fiber = root
      .inject(cordis_core::Inject::default(), move |child_ctx| {
        let scoped = child_ctx.service::<TimerService>().expect("child resolves Scoped<TimerService>");
        let cah = Arc::clone(&cah);
        let h_after = scoped.after(Duration::from_millis(500), async move {
          cah.fetch_add(1, Ordering::SeqCst);
        });
        let ceh = Arc::clone(&ceh);
        let h_every = scoped.every(Duration::from_millis(100), move || {
          let ceh = Arc::clone(&ceh);
          async move {
            ceh.fetch_add(1, Ordering::SeqCst);
          }
        });
        let cch = Arc::clone(&cch);
        let h_cron = scoped.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
          let cch = Arc::clone(&cch);
          async move {
            cch.fetch_add(1, Ordering::SeqCst);
          }
        });
        *ch_slot.lock().unwrap() = Some((h_after, h_every, h_cron));
        Ok(EffectOutput::None)
      })
      .expect("mount child fiber");

    yield_rounds(4).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    yield_rounds(4).await;
    assert_eq!(child_every_hits.load(Ordering::SeqCst), 2);
    assert_eq!(provider_every_hits.load(Ordering::SeqCst), 2);
    assert_eq!(child_after_hits.load(Ordering::SeqCst), 0);

    let (h_after, h_every, h_cron) = child_handles.lock().unwrap().clone().unwrap();
    child_fiber.dispose().await.expect("dispose child fiber");

    assert!(h_after.is_cancelled(), "child Scoped<TimerService>::after must cancel on child disposal");
    assert!(h_every.is_cancelled(), "child Scoped<TimerService>::every must cancel on child disposal");
    assert!(h_cron.is_cancelled(), "child Scoped<TimerService>::cron must cancel on child disposal");
    assert!(!provider_handle.is_cancelled(), "provider timer must remain active after child disposal");

    let child_every_at_dispose = child_every_hits.load(Ordering::SeqCst);
    let child_cron_at_dispose = child_cron_hits.load(Ordering::SeqCst);

    tokio::time::sleep(Duration::from_secs(2)).await;
    yield_rounds(4).await;
    assert_eq!(child_after_hits.load(Ordering::SeqCst), 0, "disposed child after timer must never fire");
    assert_eq!(child_every_hits.load(Ordering::SeqCst), child_every_at_dispose, "disposed child every timer must not fire");
    assert_eq!(child_cron_hits.load(Ordering::SeqCst), child_cron_at_dispose, "disposed child cron timer must not fire");
    assert!(provider_every_hits.load(Ordering::SeqCst) >= 20, "provider timer must keep firing while provider fiber stays active");

    root.fiber().dispose().await.unwrap();
    assert!(provider_handle.is_cancelled());
  }

  #[tokio::test(start_paused = true)]
  async fn extreme_durations_and_multi_decade_cron_do_not_panic() {
    const DAY: u64 = 86_400;
    let root = Context::new();
    let max_hits = Arc::new(AtomicUsize::new(0));
    let after_hits = Arc::new(AtomicUsize::new(0));
    let every_hits = Arc::new(AtomicUsize::new(0));

    let h1 = Arc::clone(&max_hits);
    let max_after = root.after(Duration::MAX, async move {
      h1.fetch_add(1, Ordering::SeqCst);
    });

    let h2 = Arc::clone(&max_hits);
    let max_every = root.every(Duration::MAX, move || {
      let h2 = Arc::clone(&h2);
      async move {
        h2.fetch_add(1, Ordering::SeqCst);
      }
    });

    // 65 days exceeds the 30-day MAX_SLEEP_CHUNK and spans 3 chunked sleeps (30d + 30d + 5d).
    let ah = Arc::clone(&after_hits);
    let after_65d = root.after(Duration::from_secs(65 * DAY), async move {
      ah.fetch_add(1, Ordering::SeqCst);
    });

    // 35 days exceeds MAX_SLEEP_CHUNK and exercises the slow chunked path in Timers::every.
    let eh = Arc::clone(&every_hits);
    let every_35d = root.every(Duration::from_secs(35 * DAY), move || {
      let eh = Arc::clone(&eh);
      async move {
        eh.fetch_add(1, Ordering::SeqCst);
      }
    });

    yield_rounds(4).await;

    // Day 34: crossed first 30-day chunk; neither 35-day every nor 65-day after has fired.
    tokio::time::advance(Duration::from_secs(34 * DAY)).await;
    yield_rounds(8).await;
    assert_eq!(every_hits.load(Ordering::SeqCst), 0);
    assert_eq!(after_hits.load(Ordering::SeqCst), 0);
    assert_eq!(max_hits.load(Ordering::SeqCst), 0);

    // Day 35: slow-path every fires its first tick; 65-day after still pending.
    tokio::time::advance(Duration::from_secs(DAY)).await;
    yield_rounds(8).await;
    assert_eq!(every_hits.load(Ordering::SeqCst), 1);
    assert_eq!(after_hits.load(Ordering::SeqCst), 0);
    assert_eq!(max_hits.load(Ordering::SeqCst), 0);

    // Day 64: crossed second 30-day chunk; 65-day after must not fire prematurely.
    tokio::time::advance(Duration::from_secs(29 * DAY)).await;
    yield_rounds(8).await;
    assert_eq!(after_hits.load(Ordering::SeqCst), 0);
    assert_eq!(every_hits.load(Ordering::SeqCst), 1);
    assert_eq!(max_hits.load(Ordering::SeqCst), 0);

    // Day 65: 65-day after fires exactly once.
    tokio::time::advance(Duration::from_secs(DAY)).await;
    yield_rounds(8).await;
    assert_eq!(after_hits.load(Ordering::SeqCst), 1);
    assert!(!after_65d.is_cancelled());
    assert_eq!(every_hits.load(Ordering::SeqCst), 1);
    assert_eq!(max_hits.load(Ordering::SeqCst), 0);

    // Day 70: slow-path every fires its second tick; 65-day after must not fire again.
    tokio::time::advance(Duration::from_secs(5 * DAY)).await;
    yield_rounds(8).await;
    assert_eq!(every_hits.load(Ordering::SeqCst), 2);
    assert_eq!(after_hits.load(Ordering::SeqCst), 1);
    assert_eq!(max_hits.load(Ordering::SeqCst), 0);

    // Day 105: slow-path every fires its third tick across another full 35-day chunked cycle.
    tokio::time::advance(Duration::from_secs(35 * DAY)).await;
    yield_rounds(8).await;
    assert_eq!(every_hits.load(Ordering::SeqCst), 3);
    assert_eq!(after_hits.load(Ordering::SeqCst), 1);
    assert_eq!(max_hits.load(Ordering::SeqCst), 0);

    // 5th Thursday in February jumps 28 years from 2024-02-29 to 2052-02-29.
    let multi_decade = CronSchedule::parse("0 0 ? 2 THU#5").unwrap();
    let h3 = Arc::clone(&max_hits);
    let wall = Arc::new(AtomicI64::new(utc(2024, 2, 29, 0, 0, 0) * 1_000));
    let wall_c = Arc::clone(&wall);
    let long_cron = cron_with_clock(
      &root,
      multi_decade,
      move || wall_c.load(Ordering::SeqCst),
      move || {
        let h3 = Arc::clone(&h3);
        async move {
          h3.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    // Advance past multiple 30s cron slices without panicking or firing.
    tokio::time::advance(Duration::from_secs(60 * 60)).await;
    yield_rounds(8).await;
    assert_eq!(max_hits.load(Ordering::SeqCst), 0);
    assert_eq!(after_hits.load(Ordering::SeqCst), 1);
    assert_eq!(every_hits.load(Ordering::SeqCst), 3);
    assert!(!max_after.is_cancelled());
    assert!(!max_every.is_cancelled());
    assert!(!every_35d.is_cancelled());
    assert!(!long_cron.is_cancelled());

    // Dispose cleanly cancels all active extreme-duration timers and stops future firings.
    root.fiber().dispose().await.unwrap();
    assert!(max_after.is_cancelled());
    assert!(max_every.is_cancelled());
    assert!(every_35d.is_cancelled());
    assert!(long_cron.is_cancelled());

    tokio::time::advance(Duration::from_secs(40 * DAY)).await;
    yield_rounds(8).await;
    assert_eq!(max_hits.load(Ordering::SeqCst), 0);
    assert_eq!(after_hits.load(Ordering::SeqCst), 1);
    assert_eq!(every_hits.load(Ordering::SeqCst), 3);
  }

  #[tokio::test(start_paused = true)]
  async fn cron_realigns_after_forward_wall_clock_jump_without_burst_firing() {
    let root = Context::new();
    let base_ms = utc(2025, 1, 1, 0, 0, 0) * 1_000;
    let wall = Arc::new(AtomicI64::new(base_ms));
    let hits = Arc::new(AtomicUsize::new(0));

    let wall_c = Arc::clone(&wall);
    let h = Arc::clone(&hits);
    let handle = cron_with_clock(
      &root,
      CronSchedule::parse("0 * * * * *").unwrap(),
      move || wall_c.load(Ordering::SeqCst),
      move || {
        let h = Arc::clone(&h);
        async move {
          h.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    yield_rounds(4).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Simulate a 5-minute forward wall-clock jump (e.g., host suspend or NTP step).
    wall.fetch_add(5 * 60_000, Ordering::SeqCst);

    // Advancing one bounded 30s sleep slice wakes cron, re-reads wall time (+5m30s),
    // fires once for the missed tick, and advances cursor to now without burst-firing.
    tokio::time::advance(Duration::from_secs(30)).await;
    yield_rounds(8).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "forward wall-clock jump must fire once without burst-firing");

    // Advancing 10s (effective wall +5m40s) must not trigger any backlog burst.
    tokio::time::advance(Duration::from_secs(10)).await;
    yield_rounds(8).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "no backlog ticks may fire after forward realignment");

    // Advancing 21s (effective wall +6m01s) fires the next aligned minute tick.
    tokio::time::advance(Duration::from_secs(21)).await;
    yield_rounds(8).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2, "normal aligned cadence must resume after forward jump");

    handle.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_realigns_after_backward_wall_clock_jump_without_early_firing() {
    let root = Context::new();
    let base_ms = utc(2025, 1, 1, 0, 0, 0) * 1_000;
    let wall = Arc::new(AtomicI64::new(base_ms));
    let hits = Arc::new(AtomicUsize::new(0));

    let wall_c = Arc::clone(&wall);
    let h = Arc::clone(&hits);
    let handle = cron_with_clock(
      &root,
      CronSchedule::parse("0 * * * * *").unwrap(),
      move || wall_c.load(Ordering::SeqCst),
      move || {
        let h = Arc::clone(&h);
        async move {
          h.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    yield_rounds(4).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Simulate a 2-minute backward wall-clock step while waiting for 00:01:00Z.
    wall.fetch_sub(2 * 60_000, Ordering::SeqCst);

    // Advancing 60s (when an un-reanchored timer would have fired) must NOT fire early.
    tokio::time::advance(Duration::from_secs(60)).await;
    yield_rounds(8).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0, "backward wall-clock step must prevent early firing");

    // Advancing another 115s (total 175s -> effective wall 23:59:55Z) still must not fire.
    tokio::time::advance(Duration::from_secs(115)).await;
    yield_rounds(8).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0, "cron must wait until fresh wall clock reaches target");

    // Advancing 6s (total 181s -> effective wall 00:01:01Z) reaches target and fires once.
    tokio::time::advance(Duration::from_secs(6)).await;
    yield_rounds(8).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "cron must fire once fresh wall clock reaches target");

    // Advancing another 60s fires the subsequent minute tick on schedule.
    tokio::time::advance(Duration::from_secs(60)).await;
    yield_rounds(8).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2, "normal cadence must resume after backward realignment");

    handle.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn after_panic_reports_to_error_listener_and_cleans_up_handle() {
    let root = Context::new();
    let signal = root.fiber().signal();
    let errors = Arc::new(std::sync::Mutex::new(Vec::<(u64, CoreError)>::new()));
    let errs_c = Arc::clone(&errors);
    let _sub = root
      .components()
      .on_error(move |report| {
        errs_c.lock().unwrap().push((report.fiber.id(), report.error.clone()));
        Ok(())
      })
      .expect("register error listener");

    let ok_handle = root.after(Duration::from_millis(5), async {});
    let panic_handle = root.after(Duration::from_millis(10), async move {
      tokio::task::yield_now().await;
      panic!("after callback boom");
    });

    assert!(ok_handle.is_active());
    assert!(panic_handle.is_active());

    tokio::time::sleep(Duration::from_millis(25)).await;
    yield_rounds(6).await;

    assert!(!ok_handle.is_cancelled(), "normal one-shot completion stays uncancelled");
    assert!(!ok_handle.is_active(), "completed one-shot handle must not report active");
    assert!(panic_handle.is_cancelled(), "panicking one-shot handle must be marked cancelled");
    assert!(!panic_handle.is_active(), "panicking one-shot handle must not report active");
    assert_eq!(signal.listener_count(), 0, "exited timer tasks must drop abort subscriptions");

    let recorded = errors.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1, "expected exactly one ErrorEvent report");
    assert_eq!(recorded[0].0, root.fiber().id());
    match &recorded[0].1 {
      CoreError::Panic(msg) => assert!(msg.contains("after callback boom"), "unexpected panic message: {msg}"),
      other => panic!("expected CoreError::Panic, got {other:?}"),
    }

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn every_reports_sync_and_async_panics_and_survives_subsequent_ticks() {
    let root = Context::new();
    let errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let errs_c = Arc::clone(&errors);
    let _sub = root
      .components()
      .on_error(move |report| {
        errs_c.lock().unwrap().push(report.error.to_string());
        Ok(())
      })
      .expect("register error listener");

    let calls = Arc::new(AtomicUsize::new(0));
    let successes = Arc::new(AtomicUsize::new(0));
    let (c, s) = (Arc::clone(&calls), Arc::clone(&successes));

    let handle = root.every(Duration::from_millis(50), move || {
      let tick = c.fetch_add(1, Ordering::SeqCst) + 1;
      if tick == 1 {
        panic!("every sync closure boom");
      }
      let s = Arc::clone(&s);
      async move {
        if tick == 2 {
          tokio::task::yield_now().await;
          panic!("every async future boom");
        }
        s.fetch_add(1, Ordering::SeqCst);
      }
    });

    tokio::time::sleep(Duration::from_millis(230)).await;
    yield_rounds(6).await;

    assert!(handle.is_active(), "repeating every schedule must stay active after per-tick panics");
    assert!(!handle.is_cancelled());
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(successes.load(Ordering::SeqCst), 2, "ticks 3 and 4 must execute after panics on ticks 1 and 2");

    let recorded = errors.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2, "expected both sync and async panics to be reported");
    assert!(recorded[0].contains("every sync closure boom"), "unexpected first error: {}", recorded[0]);
    assert!(recorded[1].contains("every async future boom"), "unexpected second error: {}", recorded[1]);

    handle.cancel();
    yield_rounds(4).await;
    assert!(handle.is_cancelled());
    assert!(!handle.is_active());

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_with_clock_reports_sync_and_async_panics_and_survives_subsequent_ticks() {
    let root = Context::new();
    let errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let errs_c = Arc::clone(&errors);
    let _sub = root
      .components()
      .on_error(move |report| {
        errs_c.lock().unwrap().push(report.error.to_string());
        Ok(())
      })
      .expect("register error listener");

    let base_ms = utc(2025, 1, 1, 0, 0, 0) * 1_000 + 500;
    let wall = Arc::new(AtomicI64::new(base_ms));
    let wall_c = Arc::clone(&wall);
    let calls = Arc::new(AtomicUsize::new(0));
    let successes = Arc::new(AtomicUsize::new(0));
    let (c, s) = (Arc::clone(&calls), Arc::clone(&successes));

    let handle = cron_with_clock(
      &root,
      CronSchedule::parse("* * * * * *").unwrap(),
      move || wall_c.load(Ordering::SeqCst),
      move || {
        let tick = c.fetch_add(1, Ordering::SeqCst) + 1;
        if tick == 1 {
          panic!("cron sync closure boom");
        }
        let s = Arc::clone(&s);
        async move {
          if tick == 2 {
            tokio::task::yield_now().await;
            panic!("cron async future boom");
          }
          s.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    for _ in 0..4 {
      tokio::time::advance(Duration::from_secs(1)).await;
      yield_rounds(6).await;
    }

    assert!(handle.is_active(), "repeating cron schedule must survive per-tick panics");
    assert!(!handle.is_cancelled());
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(successes.load(Ordering::SeqCst), 2, "ticks 3 and 4 must run after panics on ticks 1 and 2");

    let recorded = errors.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2, "expected both sync and async cron panics to be reported");
    assert!(recorded[0].contains("cron sync closure boom"), "unexpected first error: {}", recorded[0]);
    assert!(recorded[1].contains("cron async future boom"), "unexpected second error: {}", recorded[1]);

    handle.cancel();
    yield_rounds(4).await;
    assert!(handle.is_cancelled());
    assert!(!handle.is_active());

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn every_zero_duration_does_not_spin_loop_cpu_in_real_time() {
    let root = Context::new();
    let ticks = Arc::new(AtomicUsize::new(0));
    let t = Arc::clone(&ticks);

    let handle = root.every(Duration::ZERO, move || {
      let t = Arc::clone(&t);
      async move {
        t.fetch_add(1, Ordering::SeqCst);
      }
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    handle.cancel();
    let count = ticks.load(Ordering::SeqCst);
    assert!(count >= 1, "clamped zero-interval timer should still fire");
    assert!(count <= 50, "zero-interval timer must be clamped to >=1ms and not spin-loop CPU (observed {count} ticks in 25ms)");

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn stale_and_disposed_contexts_reject_scheduling_with_cancelled_handles_and_zero_firings() {
    let root = Context::new();
    let observed_ctxs = Arc::new(std::sync::Mutex::new(Vec::<Context>::new()));
    let obs_c = Arc::clone(&observed_ctxs);

    let child_fiber = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        obs_c.lock().unwrap().push(ctx);
        Ok(EffectOutput::None)
      })
      .expect("mount child fiber");
    child_fiber.await_active().await.expect("child fiber active at generation 1");

    // Restart child fiber so generation advances from 1 -> 2 with a fresh active signal.
    child_fiber.restart().expect("restart child fiber");
    child_fiber.await_active().await.expect("child fiber active at generation 2");

    let (stale_ctx, fresh_ctx) = {
      let list = observed_ctxs.lock().unwrap();
      assert_eq!(list.len(), 2);
      (list[0].clone(), list[1].clone())
    };
    assert_ne!(stale_ctx.generation(), fresh_ctx.generation());
    assert!(!child_fiber.signal().is_aborted(), "restarted fiber must have a live non-aborted signal");

    let stale_hits = Arc::new(AtomicUsize::new(0));
    let (sh1, sh2, sh3) = (Arc::clone(&stale_hits), Arc::clone(&stale_hits), Arc::clone(&stale_hits));
    let h_after = stale_ctx.after(Duration::from_millis(5), async move {
      sh1.fetch_add(1, Ordering::SeqCst);
    });
    let h_every = stale_ctx.every(Duration::from_millis(5), move || {
      let sh2 = Arc::clone(&sh2);
      async move {
        sh2.fetch_add(1, Ordering::SeqCst);
      }
    });
    let h_cron = stale_ctx.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
      let sh3 = Arc::clone(&sh3);
      async move {
        sh3.fetch_add(1, Ordering::SeqCst);
      }
    });

    assert!(h_after.is_cancelled() && !h_after.is_active());
    assert!(h_every.is_cancelled() && !h_every.is_active());
    assert!(h_cron.is_cancelled() && !h_cron.is_active());
    assert_eq!(child_fiber.signal().listener_count(), 0, "stale context must not spawn tasks or attach abort listeners");

    // Fresh generation-2 context continues to work normally.
    let fresh_hits = Arc::new(AtomicUsize::new(0));
    let fh = Arc::clone(&fresh_hits);
    let h_fresh = fresh_ctx.after(Duration::from_millis(10), async move {
      fh.fetch_add(1, Ordering::SeqCst);
    });
    assert!(!h_fresh.is_cancelled() && h_fresh.is_active());

    tokio::time::advance(Duration::from_secs(2)).await;
    yield_rounds(6).await;
    assert_eq!(stale_hits.load(Ordering::SeqCst), 0, "timers scheduled on stale context must never fire");
    assert_eq!(fresh_hits.load(Ordering::SeqCst), 1, "timers on fresh context must fire normally");

    // Disposed context also returns cancelled, inactive handles with zero firings.
    child_fiber.dispose().await.expect("dispose child fiber");
    let disp_after = fresh_ctx.after(Duration::from_millis(5), async move {
      stale_hits.fetch_add(1, Ordering::SeqCst);
    });
    assert!(disp_after.is_cancelled() && !disp_after.is_active());

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_with_clock_exits_cleanly_when_schedule_exhausts() {
    let root = Context::new();
    let signal = root.fiber().signal();
    let hits = Arc::new(AtomicUsize::new(0));

    let h1 = Arc::clone(&hits);
    let max_handle = cron_with_clock(
      &root,
      CronSchedule::parse("* * * * * *").unwrap(),
      || i64::MAX,
      move || {
        let h1 = Arc::clone(&h1);
        async move {
          h1.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    let near_ms_max = (i64::MAX / 1_000) * 1_000;
    let h2 = Arc::clone(&hits);
    let overflow_handle = cron_with_clock(
      &root,
      CronSchedule::parse("* * * * * *").unwrap(),
      move || near_ms_max,
      move || {
        let h2 = Arc::clone(&h2);
        async move {
          h2.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    yield_rounds(6).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0, "exhausted cron schedules must not fire");
    assert!(!max_handle.is_active(), "exhausted cron handle must become inactive");
    assert!(!max_handle.is_cancelled(), "exhausted cron handle must complete naturally without cancellation");
    assert!(!overflow_handle.is_active(), "overflow-exhausted cron handle must become inactive");
    assert!(!overflow_handle.is_cancelled(), "overflow-exhausted cron handle must complete naturally without cancellation");
    assert_eq!(signal.listener_count(), 0, "exhausted cron tasks must drop abort subscriptions");

    tokio::time::advance(Duration::from_secs(60)).await;
    yield_rounds(4).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_with_clock_exhaustion_completes_cleanly_with_zero_listeners() {
    let root = Context::new();
    let signal = root.fiber().signal();
    let schedule = CronSchedule::parse("* * * * * *").unwrap();

    // Immediate exhaustion: next_utc_millis_after(i64::MAX) returns None.
    assert_eq!(schedule.next_utc_millis_after(i64::MAX), None);
    let immediate_hits = Arc::new(AtomicUsize::new(0));
    let ih = Arc::clone(&immediate_hits);
    let immediate_handle = cron_with_clock(
      &root,
      schedule.clone(),
      || i64::MAX,
      move || {
        let ih = Arc::clone(&ih);
        async move {
          ih.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    yield_rounds(6).await;
    assert_eq!(immediate_hits.load(Ordering::SeqCst), 0, "exhausted cron schedule must not fire");
    assert!(!immediate_handle.is_active(), "exhausted cron handle must complete and report inactive");
    assert!(!immediate_handle.is_cancelled(), "naturally exhausted cron handle must not report cancelled");
    assert_eq!(signal.listener_count(), 0, "exhausted cron task must drop its abort listener");
    assert_eq!(signal.waker_count(), 0);

    // Exhaustion after a final firing: fires once at the last representable i64 second, then completes cleanly.
    let last_sec_ms = (i64::MAX / 1_000) * 1_000;
    let start_ms = last_sec_ms - 500;
    assert_eq!(schedule.next_utc_millis_after(start_ms), Some(last_sec_ms));
    assert_eq!(schedule.next_utc_millis_after(last_sec_ms), None);

    let final_hits = Arc::new(AtomicUsize::new(0));
    let fh = Arc::clone(&final_hits);
    let final_handle = cron_with_clock(
      &root,
      schedule,
      move || start_ms,
      move || {
        let fh = Arc::clone(&fh);
        async move {
          fh.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    yield_rounds(4).await;
    assert!(final_handle.is_active());
    assert_eq!(signal.listener_count(), 0);
    assert_eq!(signal.waker_count(), 1);

    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(6).await;
    assert_eq!(final_hits.load(Ordering::SeqCst), 1, "cron must fire its final representable occurrence");
    assert!(!final_handle.is_active(), "cron handle must complete after schedule exhaustion");
    assert!(!final_handle.is_cancelled(), "naturally exhausted cron handle must remain uncancelled");
    assert_eq!(signal.listener_count(), 0, "exhausted cron task must leave zero abort listeners after final firing");
    assert_eq!(signal.waker_count(), 0, "exhausted cron task must drop its abort waiter after final firing");

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn after_zero_duration_fires_promptly_and_cleans_up() {
    let root = Context::new();
    let signal = root.fiber().signal();
    let hits = Arc::new(AtomicUsize::new(0));
    let fired = Arc::new(Notify::new());

    let wait_fired = fired.notified();
    tokio::pin!(wait_fired);
    wait_fired.as_mut().enable();

    let (h, f) = (Arc::clone(&hits), Arc::clone(&fired));
    let handle = root.after(Duration::ZERO, async move {
      h.fetch_add(1, Ordering::SeqCst);
      f.notify_one();
    });

    // Fires promptly without needing to advance virtual time.
    tokio::time::timeout(Duration::from_secs(1), wait_fired).await.expect("after(Duration::ZERO) must fire promptly");
    yield_rounds(4).await;

    assert_eq!(hits.load(Ordering::SeqCst), 1, "after(Duration::ZERO) must fire exactly once");
    assert!(!handle.is_active(), "completed after(Duration::ZERO) handle must report inactive");
    assert!(!handle.is_cancelled(), "completed after(Duration::ZERO) handle must remain uncancelled");
    assert_eq!(signal.listener_count(), 0, "completed after(Duration::ZERO) task must drop its abort listener");
    assert_eq!(signal.waker_count(), 0);

    // Pre-poll cancellation of after(Duration::ZERO) prevents firing and leaves zero listeners.
    let cancelled_hits = Arc::new(AtomicUsize::new(0));
    let ch = Arc::clone(&cancelled_hits);
    let cancelled = root.after(Duration::ZERO, async move {
      ch.fetch_add(1, Ordering::SeqCst);
    });
    cancelled.cancel();
    yield_rounds(4).await;

    assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0, "cancelled after(Duration::ZERO) must not fire");
    assert!(cancelled.is_cancelled());
    assert!(!cancelled.is_active());
    assert_eq!(signal.listener_count(), 0);

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_with_clock_pre_1970_timestamps_fire_deterministically() {
    let root = Context::new();

    // Start at 1969-12-31T23:59:58.500Z (-1_500 ms) and cross the 1970-01-01T00:00:00Z epoch boundary.
    let epoch_base_ms = utc(1969, 12, 31, 23, 59, 58) * 1_000 + 500;
    assert_eq!(epoch_base_ms, -1_500);
    let epoch_hits = Arc::new(AtomicUsize::new(0));
    let eh = Arc::clone(&epoch_hits);
    let h_epoch = cron_with_clock(
      &root,
      CronSchedule::parse("* * * * * *").unwrap(),
      move || epoch_base_ms,
      move || {
        let eh = Arc::clone(&eh);
        async move {
          eh.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    // Fires at 1969-12-31T23:59:59Z (-1_000), 1970-01-01T00:00:00Z (0), and 1970-01-01T00:00:01Z (+1_000).
    for expected in 1..=3 {
      tokio::time::advance(Duration::from_secs(1)).await;
      yield_rounds(6).await;
      assert_eq!(epoch_hits.load(Ordering::SeqCst), expected);
    }
    h_epoch.cancel();

    // Earlier pre-1970 date: 1965-06-15T12:00:00.500Z with a 5-second cron cadence.
    let earlier_base_ms = utc(1965, 6, 15, 12, 0, 0) * 1_000 + 500;
    assert!(earlier_base_ms < 0);
    let earlier_hits = Arc::new(AtomicUsize::new(0));
    let lh = Arc::clone(&earlier_hits);
    let h_earlier = cron_with_clock(
      &root,
      CronSchedule::parse("*/5 * * * * *").unwrap(),
      move || earlier_base_ms,
      move || {
        let lh = Arc::clone(&lh);
        async move {
          lh.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    for expected in 1..=3 {
      tokio::time::advance(Duration::from_secs(5)).await;
      yield_rounds(6).await;
      assert_eq!(earlier_hits.load(Ordering::SeqCst), expected);
    }
    h_earlier.cancel();

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn immediate_fiber_disposal_marks_unpolled_timers_cancelled_and_inactive_with_zero_listeners() {
    let root = Context::new();
    let child_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
    let slot_c = Arc::clone(&child_ctx_slot);
    let child_fiber = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *slot_c.lock().unwrap() = Some(ctx.clone());
        Ok(EffectOutput::None)
      })
      .expect("mount child fiber");
    yield_rounds(4).await;

    let child_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();
    let child_signal = child_ctx.fiber().signal();

    // First, complete one timer naturally before disposal to ensure it stays uncancelled after disposal.
    let completed = child_ctx.after(Duration::ZERO, async {});
    yield_rounds(4).await;
    assert!(!completed.is_active());
    assert!(!completed.is_cancelled());
    assert_eq!(child_signal.listener_count(), 0);
    assert_eq!(child_signal.waker_count(), 0);

    // Schedule after/every/cron timers WITHOUT yielding so none of their spawned tasks have polled yet.
    let hits = Arc::new(AtomicUsize::new(0));
    let (h1, h2, h3) = (Arc::clone(&hits), Arc::clone(&hits), Arc::clone(&hits));
    let unpolled_after = child_ctx.after(Duration::from_secs(10), async move {
      h1.fetch_add(1, Ordering::SeqCst);
    });
    let unpolled_every = child_ctx.every(Duration::from_secs(10), move || {
      let h2 = Arc::clone(&h2);
      async move {
        h2.fetch_add(1, Ordering::SeqCst);
      }
    });
    let unpolled_cron = cron_with_clock(
      &child_ctx,
      CronSchedule::parse("* * * * * *").unwrap(),
      || utc(2025, 1, 1, 0, 0, 0) * 1_000 + 500,
      move || {
        let h3 = Arc::clone(&h3);
        async move {
          h3.fetch_add(1, Ordering::SeqCst);
        }
      },
    );

    assert!(unpolled_after.is_active() && !unpolled_after.is_cancelled());
    assert!(unpolled_every.is_active() && !unpolled_every.is_cancelled());
    assert!(unpolled_cron.is_active() && !unpolled_cron.is_cancelled());
    assert_eq!(child_signal.listener_count(), 0, "unpolled timers must not register abort listeners");
    assert_eq!(child_signal.waker_count(), 0, "unpolled timers have not polled abort waiter yet");

    // Observe handle state synchronously inside an abort hook, before any spawned timer task has polled.
    let observed_in_hook = Arc::new(AtomicBool::new(false));
    let obs = Arc::clone(&observed_in_hook);
    let (c_chk, a_chk, e_chk, cr_chk) = (completed.clone(), unpolled_after.clone(), unpolled_every.clone(), unpolled_cron.clone());
    let _hook = child_signal.on_abort_scoped(move || {
      assert!(!c_chk.is_cancelled() && !c_chk.is_active(), "completed timer must stay uncancelled when abort fires");
      assert!(a_chk.is_cancelled() && !a_chk.is_active(), "unpolled after timer must report cancelled immediately on abort");
      assert!(e_chk.is_cancelled() && !e_chk.is_active(), "unpolled every timer must report cancelled immediately on abort");
      assert!(cr_chk.is_cancelled() && !cr_chk.is_active(), "unpolled cron timer must report cancelled immediately on abort");
      obs.store(true, Ordering::SeqCst);
    });

    child_fiber.dispose().await.expect("dispose child fiber");

    assert!(observed_in_hook.load(Ordering::SeqCst), "synchronous abort hook must have verified unpolled handle state");
    assert!(!completed.is_cancelled() && !completed.is_active());
    assert!(unpolled_after.is_cancelled() && !unpolled_after.is_active());
    assert!(unpolled_every.is_cancelled() && !unpolled_every.is_active());
    assert!(unpolled_cron.is_cancelled() && !unpolled_cron.is_active());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(child_signal.listener_count(), 0);
    assert_eq!(child_signal.waker_count(), 0);

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn biased_cancellation_wins_over_ready_callbacks_with_zero_lingering_listeners() {
    let root = Context::new();
    let root_signal = root.fiber().signal();

    // 1. Handle cancellation wins over a simultaneously ready in-flight callback.
    let entered = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let resumed_after_cancel = Arc::new(AtomicBool::new(false));

    let entered_wait = entered.notified();
    tokio::pin!(entered_wait);
    entered_wait.as_mut().enable();

    let (e1, g1, r1) = (Arc::clone(&entered), Arc::clone(&gate), Arc::clone(&resumed_after_cancel));
    let handle = root.after(Duration::ZERO, async move {
      let w = g1.notified();
      tokio::pin!(w);
      w.as_mut().enable();
      e1.notify_one();
      w.await;
      r1.store(true, Ordering::SeqCst);
    });

    entered_wait.await;
    assert_eq!(root_signal.listener_count(), 0);
    assert_eq!(root_signal.waker_count(), 1);

    // Make both the callback future and handle cancellation ready before yielding.
    gate.notify_one();
    handle.cancel();
    yield_rounds(6).await;

    assert!(!resumed_after_cancel.load(Ordering::SeqCst), "biased handle cancellation must win over simultaneously ready callback");
    assert!(handle.is_cancelled() && !handle.is_active());
    assert_eq!(root_signal.listener_count(), 0);
    assert_eq!(root_signal.waker_count(), 0);

    // 2. Fiber disposal (signal.aborted()) wins over a simultaneously ready in-flight callback.
    let child_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
    let slot_c = Arc::clone(&child_ctx_slot);
    let child_fiber = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *slot_c.lock().unwrap() = Some(ctx.clone());
        Ok(EffectOutput::None)
      })
      .expect("mount child fiber");
    yield_rounds(4).await;

    let child_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();
    let child_signal = child_ctx.fiber().signal();
    let child_entered = Arc::new(Notify::new());
    let child_gate = Arc::new(Notify::new());
    let resumed_after_dispose = Arc::new(AtomicBool::new(false));

    let child_entered_wait = child_entered.notified();
    tokio::pin!(child_entered_wait);
    child_entered_wait.as_mut().enable();

    let (e2, g2, r2) = (Arc::clone(&child_entered), Arc::clone(&child_gate), Arc::clone(&resumed_after_dispose));
    let child_handle = child_ctx.after(Duration::ZERO, async move {
      let w = g2.notified();
      tokio::pin!(w);
      w.as_mut().enable();
      e2.notify_one();
      w.await;
      r2.store(true, Ordering::SeqCst);
    });

    child_entered_wait.await;
    assert_eq!(child_signal.listener_count(), 0);
    assert_eq!(child_signal.waker_count(), 1);

    // Make both the callback future and fiber abort signal ready before yielding.
    child_gate.notify_one();
    child_fiber.dispose().await.expect("dispose child fiber");

    assert!(!resumed_after_dispose.load(Ordering::SeqCst), "biased fiber disposal must win over simultaneously ready callback");
    assert!(child_handle.is_cancelled() && !child_handle.is_active());
    assert_eq!(child_signal.listener_count(), 0);
    assert_eq!(child_signal.waker_count(), 0);

    root.fiber().dispose().await.unwrap();
  }
}

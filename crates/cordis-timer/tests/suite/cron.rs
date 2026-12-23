use std::iter::FusedIterator;

use cordis_timer::{CronSchedule, CronUpcoming, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};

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
  assert_eq!(secs, vec![utc(2025, 1, 31, 0, 0, 0), utc(2025, 2, 28, 0, 0, 0), utc(2025, 3, 31, 0, 0, 0), utc(2025, 4, 30, 0, 0, 0),]);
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

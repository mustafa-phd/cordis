use crate::common::utc;
use cordis_timer::{CronError, CronSchedule, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};

fn cron(expr: &str) -> CronSchedule {
  CronSchedule::parse(expr).unwrap()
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
  let every_5m: CronSchedule = "*/5 * * * *".parse().unwrap();
  assert_eq!(every_5m.expression(), "*/5 * * * *");
  assert_eq!(every_5m.to_string(), "*/5 * * * *");
  assert_eq!(upcoming(&every_5m, utc(2026, 3, 15, 10, 2, 30), 2), vec![utc(2026, 3, 15, 10, 5, 0), utc(2026, 3, 15, 10, 10, 0)]);
  let sec_step = cron("*/15 0 12 * * *");
  assert_eq!(sec_step.next_utc_millis_after(utc(2026, 3, 15, 12, 0, 0) * 1000 + 500), Some(utc(2026, 3, 15, 12, 0, 15) * 1000));
  for preset in ["@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly", "@DAILY"] {
    assert!(CronSchedule::parse(preset).is_ok(), "preset {preset} failed");
  }
  assert_eq!(cron("@hourly").next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 1, 1, 0, 0)));
  let named = cron("0 0 9 * jan-dec sun,MON-fri");
  assert_eq!(named.next_utc_secs_after(utc(2026, 6, 1, 8, 59, 59)), Some(utc(2026, 6, 1, 9, 0, 0)));
  let q_dom = cron("0 0 ? * MON");
  assert_eq!(q_dom.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 5, 0, 0, 0)));
  let q_dow = cron("0 0 15 * ?");
  assert_eq!(q_dow.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 15, 0, 0, 0)));
}

#[test]
fn cron_extended_specifiers_vixie_or_leap_years_and_pre_1970() {
  let last_day = cron("0 0 L * *");
  assert_eq!(upcoming(&last_day, utc(2024, 1, 30, 0, 0, 0), 3), vec![utc(2024, 1, 31, 0, 0, 0), utc(2024, 2, 29, 0, 0, 0), utc(2024, 3, 31, 0, 0, 0)]);
  for (expr, after, expected) in [
    ("0 0 L-2 * *", utc(2025, 2, 1, 0, 0, 0), utc(2025, 2, 26, 0, 0, 0)),
    ("0 0 LW * *", utc(2026, 1, 1, 0, 0, 0), utc(2026, 1, 30, 0, 0, 0)),
    ("0 0 1W * *", utc(2025, 1, 31, 0, 0, 0), utc(2025, 2, 3, 0, 0, 0)),
    ("0 0 31W * *", utc(2025, 8, 1, 0, 0, 0), utc(2025, 8, 29, 0, 0, 0)),
    ("0 0 * * 5L", utc(2026, 1, 1, 0, 0, 0), utc(2026, 1, 30, 0, 0, 0)),
    ("0 0 * * 1#3", utc(2026, 1, 1, 0, 0, 0), utc(2026, 1, 19, 0, 0, 0)),
    ("0 0 31 2 MON", utc(2026, 2, 1, 0, 0, 0), utc(2026, 2, 2, 0, 0, 0)),
    ("0 0 29 2 *", utc(2096, 2, 29, 0, 0, 0), utc(2104, 2, 29, 0, 0, 0)),
    ("0 0 29 2 *", utc(1968, 1, 1, 0, 0, 0), utc(1968, 2, 29, 0, 0, 0)),
    ("0 0 * * 7/2", utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0)),
  ] {
    assert_eq!(cron(expr).next_utc_secs_after(after), Some(expected), "failed for {expr}");
  }
  assert!(CronSchedule::parse("0 0 31 2 *").unwrap_err().to_string().contains("can never occur"));
  assert_eq!(cron("0 0 29 2 *").next_utc_secs_after(i64::MAX), None);
}

#[test]
fn cron_offsets_validation_and_postcard_wire_bounds() {
  let sched = CronSchedule::parse_with_offset("0 9 L-1 * 5L", 9 * 3600).unwrap();
  assert_eq!(sched.utc_offset_secs(), 9 * 3600);
  let wire = postcard::to_allocvec(&sched).unwrap();
  let rt: CronSchedule = postcard::from_bytes(&wire).unwrap();
  assert_eq!(rt, sched);
  assert_eq!(rt.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), sched.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)));
  assert!(CronSchedule::parse_with_offset("* * * * *", MIN_UTC_OFFSET_SECS).is_ok());
  assert!(CronSchedule::parse_with_offset("* * * * *", MAX_UTC_OFFSET_SECS).is_ok());
  assert!(CronSchedule::parse_with_offset("* * * * *", MIN_UTC_OFFSET_SECS - 1).unwrap_err().to_string().contains("out of range"));
  assert!(CronSchedule::parse_with_offset("* * * * *", MAX_UTC_OFFSET_SECS + 1).unwrap_err().to_string().contains("out of range"));
  for bad in [
    "", "@nope", "* * * *", "* * * * * * * *", "60 * * * *", "* 24 * * *", "*/0 * * * *", "5- * * * *", "-2 * * * *", "1-2-3 * * * *", "0 0 L-0 * *", "0 0 L-31 * *", "0 0 32W * *", "0 0 * * 1#0",
    "0 0 * * 1#6", "0 0 * * 1#2#3", "0 0 * * 8L", "1,,2 * * * *", "0 0 30-31 2 *",
  ] {
    let err = CronSchedule::parse(bad).unwrap_err();
    assert!(!err.to_string().is_empty(), "expected descriptive error for {bad:?}");
  }
  let oversized = format!("{} * * * *", "0,".repeat(MAX_CRON_EXPR_BYTES));
  assert!(CronSchedule::parse(&oversized).unwrap_err().to_string().contains("exceeds maximum"));
  let too_many_segs = format!("{} * * * *", vec!["0"; MAX_CRON_FIELD_SEGMENTS + 1].join(","));
  assert!(CronSchedule::parse(&too_many_segs).unwrap_err().to_string().contains("too many segments"));
  let bad_wire = postcard::to_allocvec(&(&oversized, 0i32)).unwrap();
  assert_eq!(postcard::from_bytes::<CronSchedule>(&bad_wire), Err(postcard::Error::SerdeDeCustom));
  let bad_off_wire = postcard::to_allocvec(&("* * * * *", MAX_UTC_OFFSET_SECS + 1)).unwrap();
  assert_eq!(postcard::from_bytes::<CronSchedule>(&bad_off_wire), Err(postcard::Error::SerdeDeCustom));
  let err = CronSchedule::parse("").unwrap_err();
  let err_wire = postcard::to_allocvec(&err).unwrap();
  assert_eq!(postcard::from_bytes::<CronError>(&err_wire).unwrap(), err);
  let huge_err_wire = postcard::to_allocvec(&"x".repeat(4097)).unwrap();
  assert_eq!(postcard::from_bytes::<CronError>(&huge_err_wire), Err(postcard::Error::SerdeDeCustom));
}

#[test]
fn cron_quartz_7th_year_field_parsing_evaluation_and_wire_roundtrip() {
  assert_eq!(cron("0 0 12 1 1 ? 2028").next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2028, 1, 1, 12, 0, 0)));
  assert_eq!(cron("0 0 12 1 1 ? 2028").next_utc_secs_after(utc(2028, 1, 1, 12, 0, 0)), None);
  assert_eq!(upcoming(&cron("0 0 0 1 1 * 2026,2028"), utc(2025, 12, 31, 0, 0, 0), 2), vec![utc(2026, 1, 1, 0, 0, 0), utc(2028, 1, 1, 0, 0, 0)]);
  assert_eq!(cron("0 0 0 1 1 * 2026,2028").next_utc_secs_after(utc(2028, 1, 1, 0, 0, 0)), None);
  assert_eq!(upcoming(&cron("0 0 0 1 1 * 2026-2028"), utc(2025, 12, 31, 0, 0, 0), 3), vec![utc(2026, 1, 1, 0, 0, 0), utc(2027, 1, 1, 0, 0, 0), utc(2028, 1, 1, 0, 0, 0)]);
  assert_eq!(cron("0 0 0 1 1 * 2026-2028").next_utc_secs_after(utc(2028, 1, 1, 0, 0, 0)), None);
  assert_eq!(upcoming(&cron("0 0 0 1 1 * 2026/2"), utc(2025, 12, 31, 0, 0, 0), 3), vec![utc(2026, 1, 1, 0, 0, 0), utc(2028, 1, 1, 0, 0, 0), utc(2030, 1, 1, 0, 0, 0)]);
  assert_eq!(upcoming(&cron("0 0 0 1 1 * 2026-2030/2"), utc(2025, 12, 31, 0, 0, 0), 3), vec![utc(2026, 1, 1, 0, 0, 0), utc(2028, 1, 1, 0, 0, 0), utc(2030, 1, 1, 0, 0, 0)]);
  assert_eq!(cron("0 0 0 1 1 * 2026-2030/2").next_utc_secs_after(utc(2030, 1, 1, 0, 0, 0)), None);
  assert_eq!(upcoming(&cron("0 0 0 1 1 * */4"), utc(2025, 1, 1, 0, 0, 0), 2), vec![utc(2026, 1, 1, 0, 0, 0), utc(2030, 1, 1, 0, 0, 0)]);
  assert_eq!(cron("0 0 0 1 1 * *").next_utc_secs_after(utc(1968, 1, 1, 0, 0, 0)), Some(utc(1969, 1, 1, 0, 0, 0)));
  assert_eq!(cron("0 0 0 1 1 * *").next_utc_secs_after(utc(2099, 12, 31, 0, 0, 0)), Some(utc(2100, 1, 1, 0, 0, 0)));
  assert_eq!(cron("0 0 0 29 2 * 2025-2027").next_utc_secs_after(utc(2024, 1, 1, 0, 0, 0)), None);
  assert_eq!(cron("0 0 0 29 2 * 2025-2028").next_utc_secs_after(utc(2024, 1, 1, 0, 0, 0)), Some(utc(2028, 2, 29, 0, 0, 0)));
  assert_eq!(cron("0 0 0 1 1 * 1970").next_utc_secs_after(utc(1965, 6, 1, 0, 0, 0)), Some(utc(1970, 1, 1, 0, 0, 0)));
  assert_eq!(cron("0 0 0 1 1 * 2099").next_utc_secs_after(utc(2099, 1, 1, 0, 0, 0)), None);
  assert_eq!(cron("0 0 0 1 1 * 2099").next_utc_secs_after(utc(2100, 1, 1, 0, 0, 0)), None);
  for (bad, expected_substr) in [
    ("0 0 0 1 1 * 2028-2026", "cannot wrap around"),
    ("0 0 0 1 1 * ?", "invalid"),
    ("0 0 0 1 1 * */0", "step"),
    ("0 0 0 1 1 * 2026/0", "step"),
    ("0 0 0 1 1 * 1969", "out of range"),
    ("0 0 0 1 1 * 2100", "out of range"),
    ("0 0 0 1 1 * 2026 *", "expected 5, 6, or 7 cron fields"),
  ] {
    let err = CronSchedule::parse(bad).unwrap_err().to_string();
    assert!(err.contains(expected_substr), "expected {expected_substr:?} in error for {bad:?}, got {err:?}");
  }
  let sched = cron("0 0 12 1 1 ? 2026-2030/2");
  let wire = postcard::to_allocvec(&sched).unwrap();
  let rt: CronSchedule = postcard::from_bytes(&wire).unwrap();
  assert_eq!(rt, sched);
  assert_eq!(rt.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 1, 12, 0, 0)));
}

#[test]
fn cron_wrap_around_ranges_dow7_and_postcard_roundtrip() {
  let overnight = cron("0 22-02 * * *");
  assert_eq!(
    upcoming(&overnight, utc(2026, 1, 1, 21, 59, 59), 6),
    vec![utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 1, 23, 0, 0), utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 2, 1, 0, 0), utc(2026, 1, 2, 2, 0, 0), utc(2026, 1, 2, 22, 0, 0)]
  );
  let overnight_step = cron("0 22-04/2 * * *");
  assert_eq!(
    upcoming(&overnight_step, utc(2026, 1, 1, 21, 59, 59), 5),
    vec![utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 2, 2, 0, 0), utc(2026, 1, 2, 4, 0, 0), utc(2026, 1, 2, 22, 0, 0)]
  );
  let sec_wrap = cron("55-05/5 * * * * *");
  assert_eq!(upcoming(&sec_wrap, utc(2026, 1, 1, 0, 0, 54), 4), vec![utc(2026, 1, 1, 0, 0, 55), utc(2026, 1, 1, 0, 1, 0), utc(2026, 1, 1, 0, 1, 5), utc(2026, 1, 1, 0, 1, 55)]);
  let min_wrap = cron("5-2 * * * *");
  assert_eq!(upcoming(&min_wrap, utc(2026, 1, 1, 0, 1, 59), 3), vec![utc(2026, 1, 1, 0, 2, 0), utc(2026, 1, 1, 0, 5, 0), utc(2026, 1, 1, 0, 6, 0)]);
  let dom_wrap = cron("0 0 28-2 * *");
  assert_eq!(upcoming(&dom_wrap, utc(2026, 2, 27, 0, 0, 0), 4), vec![utc(2026, 2, 28, 0, 0, 0), utc(2026, 3, 1, 0, 0, 0), utc(2026, 3, 2, 0, 0, 0), utc(2026, 3, 28, 0, 0, 0)]);
  let winter = cron("0 0 1 NOV-FEB *");
  assert_eq!(
    upcoming(&winter, utc(2026, 10, 31, 0, 0, 0), 5),
    vec![utc(2026, 11, 1, 0, 0, 0), utc(2026, 12, 1, 0, 0, 0), utc(2027, 1, 1, 0, 0, 0), utc(2027, 2, 1, 0, 0, 0), utc(2027, 11, 1, 0, 0, 0)]
  );
  let fri_mon = cron("0 0 * * FRI-MON");
  assert_eq!(upcoming(&fri_mon, utc(2026, 1, 1, 0, 0, 0), 5), vec![utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 5, 0, 0, 0), utc(2026, 1, 9, 0, 0, 0)]);
  let weekend = cron("0 0 * * SAT-SUN");
  assert_eq!(upcoming(&weekend, utc(2026, 1, 1, 0, 0, 0), 3), vec![utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 10, 0, 0, 0)]);
  let all_days = cron("0 0 * * 0-7");
  assert_eq!(upcoming(&all_days, utc(2026, 1, 3, 0, 0, 0), 7), (4..=10).map(|d| utc(2026, 1, d, 0, 0, 0)).collect::<Vec<_>>());
  let fri_7 = cron("0 0 * * FRI-7");
  let five_7 = cron("0 0 * * 5-7");
  let fri_0 = cron("0 0 * * FRI-0");
  let expected_fri_sun = vec![utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 9, 0, 0, 0)];
  assert_eq!(upcoming(&fri_7, utc(2026, 1, 1, 0, 0, 0), 4), expected_fri_sun);
  assert_eq!(upcoming(&five_7, utc(2026, 1, 1, 0, 0, 0), 4), expected_fri_sun);
  assert_eq!(upcoming(&fri_0, utc(2026, 1, 1, 0, 0, 0), 4), expected_fri_sun);
  let sun_tue = cron("0 0 * * 7-2");
  assert_eq!(upcoming(&sun_tue, utc(2026, 1, 3, 0, 0, 0), 4), vec![utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 5, 0, 0, 0), utc(2026, 1, 6, 0, 0, 0), utc(2026, 1, 11, 0, 0, 0)]);
  let sun_only = cron("0 0 * * 7-7");
  assert_eq!(upcoming(&sun_only, utc(2026, 1, 3, 0, 0, 0), 2), vec![utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 11, 0, 0, 0)]);
  let step_1_7 = cron("0 0 * * 1-7/2");
  let step_1_0 = cron("0 0 * * 1-0/2");
  assert_eq!(upcoming(&step_1_7, utc(2026, 1, 4, 0, 0, 0), 4), upcoming(&step_1_0, utc(2026, 1, 4, 0, 0, 0), 4));
  let wire_sched = CronSchedule::parse_with_offset("0 22-02 * NOV-FEB FRI-MON", -18_000).unwrap();
  let bytes = postcard::to_allocvec(&wire_sched).unwrap();
  let decoded: CronSchedule = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(decoded, wire_sched);
  assert_eq!(decoded.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), wire_sched.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)));
}

#[test]
fn cron_boundary_wrap_steps_u32_overflow_and_all_days_wild_fast_path() {
  let wrap_step_cases: &[(&str, i64, &[i64])] = &[
    ("0 22-02/10 * * *", utc(2026, 1, 1, 21, 59, 59), &[utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 22, 0, 0)]),
    ("0 22-02/5 * * *", utc(2026, 1, 1, 21, 59, 59), &[utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 22, 0, 0)]),
    ("0 22-02/4 * * *", utc(2026, 1, 1, 21, 59, 59), &[utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 2, 0, 0), utc(2026, 1, 2, 22, 0, 0)]),
    ("58-3/3 * * * *", utc(2026, 1, 1, 0, 57, 59), &[utc(2026, 1, 1, 0, 58, 0), utc(2026, 1, 1, 1, 1, 0), utc(2026, 1, 1, 1, 58, 0)]),
    ("0 0 30-2/2 * *", utc(2026, 1, 29, 0, 0, 0), &[utc(2026, 1, 30, 0, 0, 0), utc(2026, 2, 1, 0, 0, 0), utc(2026, 3, 1, 0, 0, 0), utc(2026, 3, 30, 0, 0, 0)]),
    ("0 0 1 NOV-FEB/2 *", utc(2026, 10, 31, 0, 0, 0), &[utc(2026, 11, 1, 0, 0, 0), utc(2027, 1, 1, 0, 0, 0), utc(2027, 11, 1, 0, 0, 0)]),
    ("0 0 * * FRI-TUE/2", utc(2026, 1, 1, 0, 0, 0), &[utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 6, 0, 0, 0), utc(2026, 1, 9, 0, 0, 0)]),
    ("0 0 * * 7-2/2", utc(2026, 1, 3, 0, 0, 0), &[utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 6, 0, 0, 0), utc(2026, 1, 11, 0, 0, 0)]),
    ("0 22-02/4294967295 * * *", utc(2026, 1, 1, 21, 59, 59), &[utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 22, 0, 0)]),
    ("1-5/4294967295 * * * *", utc(2026, 1, 1, 0, 0, 59), &[utc(2026, 1, 1, 0, 1, 0), utc(2026, 1, 1, 1, 1, 0)]),
  ];
  for &(expr, after, expected) in wrap_step_cases {
    let sched = CronSchedule::parse(expr).unwrap_or_else(|e| panic!("expected valid cron {expr:?}: {e}"));
    assert_eq!(upcoming(&sched, after, expected.len()), expected, "wrap-step mismatch for {expr:?}");
  }
  let max_step = cron("*/4294967295 * * * *");
  assert_eq!(upcoming(&max_step, utc(2026, 1, 1, 0, 0, 0), 2), vec![utc(2026, 1, 1, 1, 0, 0), utc(2026, 1, 1, 2, 0, 0)]);
  let max_val_err = CronSchedule::parse("4294967295 * * * *").unwrap_err().to_string();
  assert!(max_val_err.contains("out of range"), "expected out-of-range error for u32::MAX value, got: {max_val_err}");
  for overflow_expr in ["*/4294967296 * * * *", "4294967296 * * * *", "*/4294967300 * * * *", "*/99999999999 * * * *", "0 0 L-4294967296 * *", "0 0 4294967296W * *", "0 0 * * 1#4294967296"] {
    let err = CronSchedule::parse(overflow_expr).unwrap_err().to_string();
    assert!(err.contains("invalid token"), "expected parse_u32 overflow rejection for {overflow_expr:?}, got: {err}");
  }
  let fast_path_cases: &[(&str, i32, i64, Option<i64>)] = &[
    ("10,30 15,45 8,20 * * *", 0, utc(2026, 6, 10, 8, 15, 9), Some(utc(2026, 6, 10, 8, 15, 10))),
    ("10,30 15,45 8,20 * * *", 0, utc(2026, 6, 10, 8, 15, 30), Some(utc(2026, 6, 10, 8, 45, 10))),
    ("10,30 15,45 8,20 * * *", 0, utc(2026, 6, 10, 8, 45, 30), Some(utc(2026, 6, 10, 20, 15, 10))),
    ("10,30 15,45 8,20 * * *", 0, utc(2026, 6, 10, 20, 45, 30), Some(utc(2026, 6, 11, 8, 15, 10))),
    ("0 0 0 ? 1-12 ?", 0, utc(2024, 2, 28, 23, 59, 59), Some(utc(2024, 2, 29, 0, 0, 0))),
    ("0 0 0 * JAN-DEC ?", 0, utc(2025, 2, 28, 23, 59, 59), Some(utc(2025, 3, 1, 0, 0, 0))),
    ("0 0 0 ? * *", 0, utc(2025, 12, 31, 23, 59, 59), Some(utc(2026, 1, 1, 0, 0, 0))),
    ("0 0 0 * * *", 0, utc(1969, 12, 31, 23, 59, 59), Some(utc(1970, 1, 1, 0, 0, 0))),
    ("0 0 0 * * *", 19_800, utc(2026, 6, 10, 18, 29, 59), Some(utc(2026, 6, 10, 18, 30, 0))),
    ("0 0 0 * * *", -18_000, utc(2026, 6, 11, 4, 59, 59), Some(utc(2026, 6, 11, 5, 0, 0))),
    ("0 0 0 * * *", 0, i64::MAX, None),
    ("0 0 0 * * *", 0, i64::MAX - 10, None),
    ("0 0 0 * * *", 3600, i64::MAX - 3600, None),
  ];
  for &(expr, offset, after, expected) in fast_path_cases {
    let sched = CronSchedule::parse_with_offset(expr, offset).unwrap_or_else(|e| panic!("failed to parse {expr:?}: {e}"));
    assert_eq!(sched.next_utc_secs_after(after), expected, "fast-path mismatch for {expr:?} offset={offset} after={after}");
  }
  let fast = cron("5 30 23 * * *");
  let slow = cron("5 30 23 1-31 * *");
  for probe in [utc(1969, 12, 31, 23, 30, 5), utc(2024, 2, 28, 23, 30, 5), utc(2025, 2, 28, 23, 30, 5), utc(2026, 12, 31, 23, 30, 5)] {
    assert_eq!(fast.next_utc_secs_after(probe), slow.next_utc_secs_after(probe), "fast vs calendar path diverged at {probe}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::*;
  use crate::common::{DropFlag, clock_now_ms, ms, recv_msg as recv_tick, spawn_child_ctx};
  use cordis_core::{Context, EffectOutput, ErrorEvent, Service as _};
  use cordis_timer::{ScheduledHandle, TimerHandle, TimerKind, TimerService};
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;
  use tokio::sync::{mpsc, oneshot};

  const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
  }
  async fn adv(n: u64) {
    tokio::time::advance(ms(n)).await;
  }
  async fn adv_s(n: u64) {
    tokio::time::advance(secs(n)).await;
  }
  async fn adv_y(n: u64) {
    adv(n).await;
    tokio::task::yield_now().await;
  }
  fn send_cb<T: Clone + Send + 'static>(tx: &mpsc::UnboundedSender<T>, v: T) -> impl FnMut() -> std::future::Ready<()> + Send + 'static {
    let tx = tx.clone();
    move || {
      let _ = tx.send(v.clone());
      std::future::ready(())
    }
  }
  async fn send_fut<T: Send + 'static>(tx: mpsc::UnboundedSender<T>, v: T) {
    let _ = tx.send(v);
  }

  #[tokio::test(start_paused = true)]
  async fn after_fires_once_handles_zero_delay_cancel_and_disposal() {
    assert_eq!(TimerService::NAME, "std:timer");
    let (root, timer) = (Context::new(), TimerService);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (tx1, fired) = (tx.clone(), Arc::new(AtomicUsize::new(0)));
    let f1 = Arc::clone(&fired);
    let h_done = timer.after_in(&root, ms(50), async move {
      f1.fetch_add(1, Ordering::SeqCst);
      let _ = tx1.send(());
    });
    assert!(h_done.is_active());
    assert_eq!(h_done.kind(), Some(TimerKind::After));
    adv(49).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(fired.load(Ordering::SeqCst), 0);
    adv(1).await;
    recv_tick(&mut rx, "after_in 50ms tick").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    tokio::task::yield_now().await;
    assert!(!h_done.is_active() && !h_done.is_cancelled());
    let (tx2, f2) = (tx.clone(), Arc::clone(&fired));
    let h_zero = timer.after_in(&root, Duration::ZERO, async move {
      f2.fetch_add(1, Ordering::SeqCst);
      let _ = tx2.send(());
    });
    recv_tick(&mut rx, "after_in zero-delay tick").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(fired.load(Ordering::SeqCst), 2);
    tokio::task::yield_now().await;
    assert!(!h_zero.is_active() && !h_zero.is_cancelled());
    let cancelled_fired = Arc::new(AtomicUsize::new(0));
    let cf = Arc::clone(&cancelled_fired);
    let h_cancel = timer.after_in(&root, ms(100), async move {
      cf.fetch_add(1, Ordering::SeqCst);
      let _ = tx.send(());
    });
    h_cancel.dispose();
    assert!(h_cancel.is_cancelled() && !h_cancel.is_active());
    adv(200).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
    assert_eq!(cancelled_fired.load(Ordering::SeqCst), 0);
    let h_sleep = timer.after_in(&root, secs(10), async {});
    assert!(h_sleep.is_active());
    root.fiber().dispose().await.unwrap();
    assert!(h_sleep.is_cancelled() && !h_sleep.is_active() && !h_done.is_cancelled());
  }

  #[tokio::test(start_paused = true)]
  async fn every_repeats_non_overlapping_clamps_zero_and_cancels() {
    let (root, timer) = (Context::new(), TimerService);
    let (tick_tx, mut tick_rx) = mpsc::unbounded_channel();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel();
    let ticks = Arc::new(AtomicUsize::new(0));
    let t = Arc::clone(&ticks);
    let h = timer.every_in(&root, ms(20), move || {
      let (t, tick_tx, done_tx) = (Arc::clone(&t), tick_tx.clone(), done_tx.clone());
      async move {
        t.fetch_add(1, Ordering::SeqCst);
        let _ = tick_tx.send(());
        tokio::time::sleep(ms(30)).await;
        let _ = done_tx.send(());
      }
    });
    assert_eq!(h.kind(), Some(TimerKind::Every));
    adv(20).await;
    recv_tick(&mut tick_rx, "every_in first tick").await;
    assert!(h.is_running());
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    adv(30).await;
    recv_tick(&mut done_rx, "every_in first callback completion").await;
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    adv(19).await;
    assert_eq!(tick_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    adv(1).await;
    recv_tick(&mut tick_rx, "every_in second tick").await;
    assert_eq!(tick_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(ticks.load(Ordering::SeqCst), 2);
    h.cancel();
    assert!(h.is_cancelled() && !h.is_active());
    let (ztick_tx, mut ztick_rx) = mpsc::unbounded_channel();
    let zticks = Arc::new(AtomicUsize::new(0));
    let zt = Arc::clone(&zticks);
    let hz = timer.every_in(&root, Duration::ZERO, move || {
      let (zt, ztick_tx) = (Arc::clone(&zt), ztick_tx.clone());
      async move {
        zt.fetch_add(1, Ordering::SeqCst);
        let _ = ztick_tx.send(());
      }
    });
    for expected in 1..=5usize {
      adv(1).await;
      recv_tick(&mut ztick_rx, "every_in 1ms clamped tick").await;
      assert_eq!(ztick_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      assert_eq!(zticks.load(Ordering::SeqCst), expected);
    }
    hz.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_in_smoke_and_extreme_duration_max() {
    let (root, timer) = (Context::new(), TimerService);
    let h_cron = timer.cron_in(&root, cron("0 0 0 1 1 *"), || async {});
    assert!(h_cron.is_active());
    let hmax = timer.after_in(&root, Duration::MAX, async {});
    adv_s(1).await;
    assert!(hmax.is_active());
    hmax.cancel();
    root.fiber().dispose().await.unwrap();
    assert!(h_cron.is_cancelled());
  }

  #[tokio::test(start_paused = true)]
  async fn panic_isolation_and_error_event_reporting() {
    let (root, timer) = (Context::new(), TimerService);
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let (err_tx, mut err_rx) = mpsc::unbounded_channel();
    let ec = Arc::clone(&errors);
    let _sub = root.on::<ErrorEvent, _>(
      move |rep| {
        let msg = rep.error.to_string();
        ec.lock().unwrap().push(msg.clone());
        let _ = err_tx.send(msg);
        Ok(())
      },
      cordis_core::EventOptions::default(),
    );
    let (ok_tx, mut ok_rx) = mpsc::unbounded_channel();
    let ok_ran = Arc::new(AtomicBool::new(false));
    let okc = Arc::clone(&ok_ran);
    let hp = timer.after_in(&root, ms(10), async { panic!("after boom") });
    let _hok = timer.after_in(&root, ms(10), async move {
      okc.store(true, Ordering::SeqCst);
      let _ = ok_tx.send(());
    });
    adv(10).await;
    recv_tick(&mut err_rx, "after_in panic report").await;
    recv_tick(&mut ok_rx, "concurrent after_in tick").await;
    tokio::task::yield_now().await;
    assert!(ok_ran.load(Ordering::SeqCst) && hp.is_cancelled() && !hp.is_active());
    let (succ_tx, mut succ_rx) = mpsc::unbounded_channel();
    let (calls, successes) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (cc, sc) = (Arc::clone(&calls), Arc::clone(&successes));
    let he = timer.every_in(&root, ms(10), move || {
      let n = cc.fetch_add(1, Ordering::SeqCst);
      if n == 0 {
        panic!("every sync boom");
      }
      let (sc, succ_tx) = (Arc::clone(&sc), succ_tx.clone());
      async move {
        if n == 1 {
          panic!("every async boom");
        }
        sc.fetch_add(1, Ordering::SeqCst);
        let _ = succ_tx.send(());
      }
    });
    for i in 0..4usize {
      adv(10).await;
      if i < 2 {
        recv_tick(&mut err_rx, "every_in panic report").await;
      } else {
        recv_tick(&mut succ_rx, "every_in success tick").await;
      }
    }
    assert_eq!((calls.load(Ordering::SeqCst), successes.load(Ordering::SeqCst)), (4, 2));
    he.cancel();
    let errs = errors.lock().unwrap().clone();
    assert_eq!(errs.len(), 3, "expected 3 panic reports, got {errs:?}");
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn scoped_panic_delivers_to_matching_listener_only() {
    let (root, timer) = (Context::new(), TimerService);
    let scope_a = root.with_child_scope();
    let scope_b = root.with_child_scope();
    let (errors_a, errors_b) = (Arc::new(Mutex::new(Vec::<String>::new())), Arc::new(Mutex::new(Vec::<String>::new())));
    let (err_a_tx, mut err_a_rx) = mpsc::unbounded_channel();
    let (ea, eb) = (Arc::clone(&errors_a), Arc::clone(&errors_b));
    let _sub_a = scope_a
      .on_error(move |rep| {
        ea.lock().unwrap().push(rep.error.to_string());
        let _ = err_a_tx.send(());
        Ok(())
      })
      .unwrap();
    let _sub_b = scope_b
      .on_error(move |rep| {
        eb.lock().unwrap().push(rep.error.to_string());
        Ok(())
      })
      .unwrap();
    let hp = timer.after_in(&scope_a, ms(10), async {
      panic!("scoped-a-boom");
    });
    adv(10).await;
    recv_tick(&mut err_a_rx, "scope_a panic delivery").await;
    tokio::task::yield_now().await;
    assert!(hp.is_cancelled() && !hp.is_active());
    let got_a = errors_a.lock().unwrap().clone();
    let got_b = errors_b.lock().unwrap().clone();
    assert_eq!(got_a.len(), 1, "expected matching scope listener to receive panic, got {got_a:?}");
    assert!(got_a[0].contains("timer after panicked: scoped-a-boom"), "unexpected error message: {}", got_a[0]);
    assert!(got_b.is_empty(), "unrelated sibling scope listener must not receive panic, got {got_b:?}");
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn fiber_scoping_stale_contexts_and_self_disposal_without_deadlock() {
    let (root, timer) = (Context::new(), TimerService);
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
    let h_stale = timer.after_in(&stale_ctx, ms(1), async {});
    assert!(h_stale.is_cancelled() && !h_stale.is_active());
    let h_child = timer.every_in(&fresh_ctx, ms(50), || async {});
    let h_root = timer.every_in(&root, ms(50), || async {});
    child.dispose().await.unwrap();
    assert!(h_child.is_cancelled() && !h_child.is_active() && h_root.is_active());
    h_root.cancel();
    let dropped = Arc::new(AtomicBool::new(false));
    let (dropped_tx, dropped_rx) = oneshot::channel::<()>();
    let (dropped_tx, dc) = (Arc::new(Mutex::new(Some(dropped_tx))), Arc::clone(&dropped));
    let self_child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        let (dc, dtx, c) = (Arc::clone(&dc), Arc::clone(&dropped_tx), ctx.clone());
        let _: TimerHandle = TimerService.after_in(&ctx, ms(10), async move {
          let _flag = DropFlag::with_signal(dc, dtx.lock().unwrap().take());
          let _ = c.fiber().dispose().await;
        });
        Ok(EffectOutput::None)
      })
      .unwrap();
    self_child.await_active().await.unwrap();
    adv(10).await;
    tokio::time::timeout(secs(5), dropped_rx).await.expect("self-disposing timer must unwind").expect("drop signal");
    self_child.dispose().await.unwrap();
    assert!(dropped.load(Ordering::SeqCst), "self-disposing timer callback must unwind/drop without deadlock");
    assert_eq!(self_child.state(), cordis_core::FiberState::Disposed);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn cancel_state_concurrent_cancel_and_finish_races() {
    let (root, timer) = (Context::new(), TimerService);
    for _ in 0..64 {
      let gate = Arc::new(std::sync::Barrier::new(2));
      let (done_tx, done_rx) = oneshot::channel::<()>();
      let g_task = Arc::clone(&gate);
      let handle = timer.after_in(&root, Duration::ZERO, async move {
        let _drop_done = done_tx;
        g_task.wait();
      });
      let h_cancel = handle.clone();
      let canceler = std::thread::spawn(move || {
        gate.wait();
        h_cancel.cancel();
      });
      let _ = tokio::time::timeout(secs(5), done_rx).await.expect("raced timer must settle");
      canceler.join().unwrap();
      assert!(!handle.is_active(), "settled handle must never remain active");
      assert!(handle.is_cancelled(), "explicitly cancelled handle must report cancelled");
    }
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_fires_accurately_over_long_interval() {
    let (root, timer) = (Context::new(), TimerService);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let sched = cron("0 * * * * *");
    let h = timer.cron_in(&root, sched, send_cb(&tx, ()));
    assert_eq!(h.kind(), Some(TimerKind::Cron));
    assert!(h.is_active() && !h.is_paused() && !h.is_running());
    assert_eq!((h.runs(), h.previous_run()), (0, None));
    let first_next = h.next_run().expect("cron must report next_run");
    let upcoming_three = h.next_runs(3);
    assert_eq!(upcoming_three, vec![first_next, first_next + 60_000, first_next + 120_000]);
    let now_ms = clock_now_ms(&root, &timer);
    let delta_ms = (first_next - now_ms).max(1) as u64;
    if delta_ms > 1 {
      adv(delta_ms - 1).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      assert_eq!(h.runs(), 0);
    }
    adv(1).await;
    recv_tick(&mut rx, "first minute-boundary cron tick").await;
    tokio::task::yield_now().await;
    assert_eq!(h.runs(), 1);
    assert!(h.previous_run().is_some());
    assert_eq!(h.next_run(), Some(first_next + 60_000));
    adv(59_999).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(h.runs(), 1);
    adv(1).await;
    recv_tick(&mut rx, "second minute-boundary cron tick").await;
    tokio::task::yield_now().await;
    assert_eq!((h.runs(), h.next_run()), (2, Some(first_next + 120_000)));
    h.cancel();
    assert_eq!(h.next_run(), None);
    assert!(h.next_runs(3).is_empty());
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn pause_resume_and_is_paused_across_timer_kinds() {
    let (root, timer) = (Context::new(), TimerService);
    let (after_tx, mut after_rx) = mpsc::unbounded_channel();
    let h_after = timer.after_in(&root, ms(100), send_fut(after_tx, ()));
    assert!(h_after.next_run().is_some());
    assert_eq!(h_after.next_runs(5).len(), 1);
    adv(40).await;
    assert!(h_after.pause());
    assert!(!h_after.pause());
    assert!(h_after.is_paused() && h_after.is_active());
    assert_eq!(h_after.next_run(), None);
    assert!(h_after.next_runs(2).is_empty());
    adv(500).await;
    assert_eq!(after_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert!(h_after.resume());
    assert!(!h_after.resume());
    assert!(!h_after.is_paused() && h_after.next_run().is_some());
    adv(59).await;
    assert_eq!(after_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    recv_tick(&mut after_rx, "resumed after_in tick").await;
    tokio::task::yield_now().await;
    assert_eq!(h_after.runs(), 1);
    assert!(!h_after.is_active() && !h_after.is_paused());
    let (every_tx, mut every_rx) = mpsc::unbounded_channel();
    let h_every = timer.every_in(&root, ms(50), send_cb(&every_tx, ()));
    assert_eq!(h_every.next_runs(3).len(), 3);
    adv(50).await;
    recv_tick(&mut every_rx, "every_in tick before pause").await;
    tokio::task::yield_now().await;
    assert_eq!(h_every.runs(), 1);
    assert!(h_every.pause());
    adv(500).await;
    assert_eq!(every_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(h_every.runs(), 1);
    assert!(h_every.resume());
    adv(50).await;
    recv_tick(&mut every_rx, "every_in tick after resume").await;
    tokio::task::yield_now().await;
    assert_eq!(h_every.runs(), 2);
    h_every.cancel();
    let (cron_tx, mut cron_rx) = mpsc::unbounded_channel();
    let h_cron = timer.cron_in(&root, cron("* * * * * *"), send_cb(&cron_tx, ()));
    assert!(h_cron.pause());
    adv_s(10).await;
    assert_eq!(cron_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(h_cron.runs(), 0);
    assert!(h_cron.resume());
    adv_s(1).await;
    recv_tick(&mut cron_rx, "resumed cron_in tick").await;
    tokio::task::yield_now().await;
    assert_eq!(h_cron.runs(), 1);
    h_cron.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn trigger_fires_on_demand_for_active_and_paused_jobs() {
    let (root, timer) = (Context::new(), TimerService);
    let (after_tx, mut after_rx) = mpsc::unbounded_channel();
    let h_after = timer.after_in(&root, secs(60), send_fut(after_tx, ()));
    assert!(h_after.trigger());
    recv_tick(&mut after_rx, "triggered after_in").await;
    tokio::task::yield_now().await;
    assert_eq!(h_after.runs(), 1);
    assert!(h_after.previous_run().is_some() && !h_after.is_active() && !h_after.is_cancelled() && !h_after.trigger());
    adv_s(60).await;
    assert_eq!(after_rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
    let (every_tx, mut every_rx) = mpsc::unbounded_channel();
    let h_every = timer.every_in(&root, ms(100), send_cb(&every_tx, ()));
    assert!(h_every.pause() && h_every.trigger());
    recv_tick(&mut every_rx, "triggered paused every_in").await;
    tokio::task::yield_now().await;
    assert_eq!(h_every.runs(), 1);
    assert!(h_every.is_paused());
    adv(500).await;
    assert_eq!(every_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    h_every.cancel();
    let (cron_tx, mut cron_rx) = mpsc::unbounded_channel();
    let h_cron = timer.cron_in(&root, cron("0 0 * * * *"), send_cb(&cron_tx, ()));
    assert!(h_cron.pause() && h_cron.trigger());
    recv_tick(&mut cron_rx, "triggered paused cron_in").await;
    tokio::task::yield_now().await;
    assert_eq!(h_cron.runs(), 1);
    assert!(h_cron.previous_run().is_some() && h_cron.is_paused());
    h_cron.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn debounce_in_coalescing_cancel_reentrancy_and_fiber_disposal() {
    let (root, timer) = (Context::new(), TimerService);
    {
      let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
      let dropped = Arc::new(AtomicUsize::new(0));
      struct DropPayload(usize, Arc<AtomicUsize>);
      impl Drop for DropPayload {
        fn drop(&mut self) {
          self.1.fetch_add(1, Ordering::SeqCst);
        }
      }
      let h: ScheduledHandle<DropPayload> = timer.debounce_in(&root, ms(100), move |p: DropPayload| {
        let _ = tx.send((p.0, tokio::time::Instant::now()));
      });
      let h_clone = h.clone();
      assert!(!h.is_disposed());
      h.call(DropPayload(1, Arc::clone(&dropped)));
      adv_y(60).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "debounce must not fire before delay");
      h_clone.call(DropPayload(2, Arc::clone(&dropped)));
      assert_eq!(dropped.load(Ordering::SeqCst), 1, "superseded payload must be dropped immediately");
      adv_y(60).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "second call must reset debounce deadline");
      let t_last = tokio::time::Instant::now();
      h.call(DropPayload(3, Arc::clone(&dropped)));
      assert_eq!(dropped.load(Ordering::SeqCst), 2);
      adv_y(99).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "debounce must not fire 1ms early");
      adv(1).await;
      let (val, fired_at) = recv_tick(&mut rx, "debounced latest payload").await;
      assert_eq!((val, fired_at.duration_since(t_last)), (3, ms(100)));
      assert_eq!(dropped.load(Ordering::SeqCst), 3);

      h.call(DropPayload(4, Arc::clone(&dropped)));
      h.cancel();
      assert!(h.is_disposed() && h_clone.is_disposed());
      assert_eq!(dropped.load(Ordering::SeqCst), 4, "cancel must drop buffered payload");
      h_clone.call(DropPayload(5, Arc::clone(&dropped)));
      adv_y(200).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "disposed debounce handle must never fire");
    }

    {
      let (tx, mut rx) = mpsc::unbounded_channel::<usize>();
      let slot: Arc<Mutex<Option<ScheduledHandle<usize>>>> = Arc::new(Mutex::new(None));
      let slot_c = Arc::clone(&slot);
      let h = timer.debounce_in(&root, ms(50), move |v: usize| {
        let _ = tx.send(v);
        if v == 1
          && let Some(handle) = slot_c.lock().unwrap().as_ref()
        {
          handle.call(2);
        }
      });
      *slot.lock().unwrap() = Some(h.clone());
      h.call(1);
      adv(50).await;
      assert_eq!(recv_tick(&mut rx, "re-entrant debounce 1").await, 1);
      adv_y(49).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "re-entrant debounce 2 must wait full delay");
      adv(1).await;
      assert_eq!(recv_tick(&mut rx, "re-entrant debounce 2").await, 2);
      slot.lock().unwrap().take();
      h.dispose();
    }

    {
      let (child, child_ctx) = spawn_child_ctx(&root).await;
      let dropped = Arc::new(AtomicUsize::new(0));
      let fired = Arc::new(AtomicUsize::new(0));
      struct GuardDrop(Arc<AtomicUsize>);
      impl Drop for GuardDrop {
        fn drop(&mut self) {
          self.0.fetch_add(1, Ordering::SeqCst);
        }
      }
      let f_c = Arc::clone(&fired);
      let h = timer.debounce_in(&child_ctx, ms(100), move |_g: GuardDrop| {
        f_c.fetch_add(1, Ordering::SeqCst);
      });
      h.call(GuardDrop(Arc::clone(&dropped)));
      child.dispose().await.unwrap();
      assert!(h.is_disposed());
      assert_eq!(dropped.load(Ordering::SeqCst), 1, "fiber disposal must drop buffered debounce payload");
      h.call(GuardDrop(Arc::clone(&dropped)));
      adv_y(200).await;
      assert_eq!(fired.load(Ordering::SeqCst), 0);

      let dead = timer.debounce_in(&child_ctx, ms(50), |_: ()| {});
      assert!(dead.is_disposed());
      dead.call(());
    }
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn throttle_in_leading_trailing_no_trailing_reentrancy_and_fiber_disposal() {
    let (root, timer) = (Context::new(), TimerService);
    {
      let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
      let h = timer.throttle_in(&root, ms(100), true, move |v: usize| {
        let _ = tx.send((v, tokio::time::Instant::now()));
      });
      let t0 = tokio::time::Instant::now();
      h.call(1);
      let (v1, at1) = rx.try_recv().expect("leading call must execute synchronously");
      assert_eq!((v1, at1.duration_since(t0)), (1, Duration::ZERO));

      adv_y(20).await;
      h.call(2);
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "call inside window must not fire immediately");
      adv_y(30).await;
      h.call(3);
      adv_y(49).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "trailing call must wait until end of window");
      adv(1).await;
      let (v2, at2) = recv_tick(&mut rx, "throttle trailing call").await;
      assert_eq!((v2, at2.duration_since(t0)), (3, ms(100)));

      adv_y(100).await;
      let t_lead2 = tokio::time::Instant::now();
      h.call(4);
      let (v3, at3) = rx.try_recv().expect("post-window call must execute synchronously on leading edge");
      assert_eq!((v3, at3.duration_since(t_lead2)), (4, Duration::ZERO));

      adv_y(10).await;
      h.call(5);
      h.dispose();
      assert!(h.is_disposed());
      h.call(6);
      adv_y(200).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    }

    {
      let (tx, mut rx) = mpsc::unbounded_channel::<usize>();
      let h = timer.throttle_in(&root, ms(100), false, move |v: usize| {
        let _ = tx.send(v);
      });
      h.call(10);
      assert_eq!(rx.try_recv().unwrap(), 10);
      adv_y(30).await;
      h.call(11);
      h.call(12);
      adv_y(100).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "dropped calls must never fire");
      h.call(13);
      assert_eq!(rx.try_recv().unwrap(), 13);
      h.cancel();
      assert!(h.is_disposed());
    }

    {
      let (tx, mut rx) = mpsc::unbounded_channel::<usize>();
      let slot: Arc<Mutex<Option<ScheduledHandle<usize>>>> = Arc::new(Mutex::new(None));
      let slot_c = Arc::clone(&slot);
      let h = timer.throttle_in(&root, ms(50), true, move |v: usize| {
        let _ = tx.send(v);
        if v < 3
          && let Some(handle) = slot_c.lock().unwrap().as_ref()
        {
          handle.call(v + 1);
        }
      });
      *slot.lock().unwrap() = Some(h.clone());
      h.call(1);
      assert_eq!(rx.try_recv().unwrap(), 1, "leading call 1 runs immediately");
      adv(50).await;
      assert_eq!(recv_tick(&mut rx, "re-entrant throttle trailing 2").await, 2);
      adv(50).await;
      assert_eq!(recv_tick(&mut rx, "re-entrant throttle trailing 3").await, 3);
      slot.lock().unwrap().take();
      h.dispose();
    }

    {
      let (child, child_ctx) = spawn_child_ctx(&root).await;
      let dropped = Arc::new(AtomicUsize::new(0));
      let calls = Arc::new(AtomicUsize::new(0));
      struct Payload(Arc<AtomicUsize>);
      impl Drop for Payload {
        fn drop(&mut self) {
          self.0.fetch_add(1, Ordering::SeqCst);
        }
      }
      let c_c = Arc::clone(&calls);
      let h = timer.throttle_in(&child_ctx, ms(100), true, move |_p: Payload| {
        c_c.fetch_add(1, Ordering::SeqCst);
      });
      h.call(Payload(Arc::clone(&dropped)));
      assert_eq!((calls.load(Ordering::SeqCst), dropped.load(Ordering::SeqCst)), (1, 1));
      h.call(Payload(Arc::clone(&dropped)));
      child.dispose().await.unwrap();
      assert!(h.is_disposed());
      assert_eq!(dropped.load(Ordering::SeqCst), 2, "fiber disposal must drop buffered throttle payload");
      h.call(Payload(Arc::clone(&dropped)));
      adv_y(200).await;
      assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
    root.fiber().dispose().await.unwrap();
  }

  #[test]
  fn scheduled_handle_and_timers_outside_tokio_runtime_do_not_panic() {
    struct DropPayload {
      drops: Arc<AtomicUsize>,
      on_drop: Option<Box<dyn FnOnce() + Send>>,
    }
    impl Drop for DropPayload {
      fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::AcqRel);
        if let Some(f) = self.on_drop.take() {
          f();
        }
      }
    }
    let (root, timer) = (Context::new(), TimerService);
    assert!(timer.after_in(&root, ms(10), async {}).is_cancelled());
    assert!(timer.every_in(&root, ms(10), || async {}).is_cancelled());
    assert!(timer.cron_in(&root, cron("* * * * *"), || async {}).is_cancelled());

    let drops = Arc::new(AtomicUsize::new(0));
    let deb = timer.debounce_in(&root, ms(50), |_p: DropPayload| {});
    let deb_clone = deb.clone();
    deb.call(DropPayload { drops: Arc::clone(&drops), on_drop: Some(Box::new(move || deb_clone.cancel())) });
    assert_eq!(drops.load(Ordering::Acquire), 1);

    let led = Arc::new(AtomicUsize::new(0));
    let led_c = Arc::clone(&led);
    let thr = timer.throttle_in(&root, secs(60), true, move |_p: DropPayload| {
      led_c.fetch_add(1, Ordering::AcqRel);
    });
    thr.call(DropPayload { drops: Arc::clone(&drops), on_drop: None });
    assert_eq!(led.load(Ordering::Acquire), 1);
    assert_eq!(drops.load(Ordering::Acquire), 2);
    let thr_clone = thr.clone();
    thr.call(DropPayload { drops: Arc::clone(&drops), on_drop: Some(Box::new(move || thr_clone.cancel())) });
    assert_eq!(drops.load(Ordering::Acquire), 3);
  }
}

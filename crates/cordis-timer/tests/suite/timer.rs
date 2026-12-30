use crate::common::utc;
use cordis_timer::{CronError, CronSchedule, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};
#[cfg(feature = "cron-tz")]
use cordis_timer::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition, MAX_TIMEZONE_BYTES};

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
    ("0 0 LW * *", utc(2026, 1, 1, 0, 0, 0), utc(2026, 1, 30, 0, 0, 0)),  // Jan 31 2026 is Sat -> Fri 30
    ("0 0 1W * *", utc(2025, 1, 31, 0, 0, 0), utc(2025, 2, 3, 0, 0, 0)),  // Feb 1 2025 is Sat -> Mon 3
    ("0 0 31W * *", utc(2025, 8, 1, 0, 0, 0), utc(2025, 8, 29, 0, 0, 0)), // Aug 31 2025 is Sun -> Fri 29
    ("0 0 * * 5L", utc(2026, 1, 1, 0, 0, 0), utc(2026, 1, 30, 0, 0, 0)),  // last Friday
    ("0 0 * * 1#3", utc(2026, 1, 1, 0, 0, 0), utc(2026, 1, 19, 0, 0, 0)), // 3rd Monday
    ("0 0 31 2 MON", utc(2026, 2, 1, 0, 0, 0), utc(2026, 2, 2, 0, 0, 0)), // Vixie OR
    ("0 0 29 2 *", utc(2096, 2, 29, 0, 0, 0), utc(2104, 2, 29, 0, 0, 0)), // 8-year leap jump skipping 2100
    ("0 0 29 2 *", utc(1968, 1, 1, 0, 0, 0), utc(1968, 2, 29, 0, 0, 0)),  // pre-1970 negative epoch
    ("0 0 * * 7/2", utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0)),  // DOW 7 with step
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
  // Single year, list, range, step, wildcard.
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
  // Wildcard 7th field is unconstrained (works pre-1970 and post-2099 like 6-field).
  assert_eq!(cron("0 0 0 1 1 * *").next_utc_secs_after(utc(1968, 1, 1, 0, 0, 0)), Some(utc(1969, 1, 1, 0, 0, 0)));
  assert_eq!(cron("0 0 0 1 1 * *").next_utc_secs_after(utc(2099, 12, 31, 0, 0, 0)), Some(utc(2100, 1, 1, 0, 0, 0)));

  // Feb 29 with only non-leap years returns None.
  assert_eq!(cron("0 0 0 29 2 * 2025-2027").next_utc_secs_after(utc(2024, 1, 1, 0, 0, 0)), None);
  assert_eq!(cron("0 0 0 29 2 * 2025-2028").next_utc_secs_after(utc(2024, 1, 1, 0, 0, 0)), Some(utc(2028, 2, 29, 0, 0, 0)));

  // Pre-1970 & post-2099 queries on year-constrained schedules.
  assert_eq!(cron("0 0 0 1 1 * 1970").next_utc_secs_after(utc(1965, 6, 1, 0, 0, 0)), Some(utc(1970, 1, 1, 0, 0, 0)));
  assert_eq!(cron("0 0 0 1 1 * 2099").next_utc_secs_after(utc(2099, 1, 1, 0, 0, 0)), None);
  assert_eq!(cron("0 0 0 1 1 * 2099").next_utc_secs_after(utc(2100, 1, 1, 0, 0, 0)), None);

  // Invalid year inputs.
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

  // Postcard round-trip.
  let sched = cron("0 0 12 1 1 ? 2026-2030/2");
  let wire = postcard::to_allocvec(&sched).unwrap();
  let rt: CronSchedule = postcard::from_bytes(&wire).unwrap();
  assert_eq!(rt, sched);
  assert_eq!(rt.next_utc_secs_after(utc(2025, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 1, 12, 0, 0)));

  #[cfg(feature = "cron-tz")]
  {
    let tz_sched = CronSchedule::parse_in_timezone("0 30 9 1 1 ? 2027", "America/New_York").unwrap();
    assert_eq!(tz_sched.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2027, 1, 1, 14, 30, 0)));
    assert_eq!(tz_sched.next_utc_secs_after(utc(2027, 1, 1, 14, 30, 0)), None);
    let tz_wire = postcard::to_allocvec(&tz_sched).unwrap();
    assert_eq!(postcard::from_bytes::<CronSchedule>(&tz_wire).unwrap(), tz_sched);
  }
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

#[cfg(feature = "cron-tz")]
#[test]
fn dst_spring_forward_gaps_northern_and_southern_hemispheres() {
  let ny_shift = CronSchedule::parse_in_timezone("30 2 * * *", "America/New_York").unwrap();
  assert_eq!(ny_shift.dst_policy(), DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::First));
  let ny_skip = ny_shift.clone().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
  assert_eq!(upcoming(&ny_shift, utc(2026, 3, 7, 7, 29, 59), 3), vec![utc(2026, 3, 7, 7, 30, 0), utc(2026, 3, 8, 7, 0, 0), utc(2026, 3, 9, 6, 30, 0)]);
  assert_eq!(ny_shift.next_utc_secs_after(utc(2026, 3, 8, 6, 59, 58)), Some(utc(2026, 3, 8, 7, 0, 0)));
  assert_eq!(ny_shift.next_utc_secs_after(utc(2026, 3, 8, 6, 59, 59)), Some(utc(2026, 3, 8, 7, 0, 0)));
  assert_eq!(ny_shift.next_utc_secs_after(utc(2026, 3, 8, 7, 0, 0)), Some(utc(2026, 3, 9, 6, 30, 0)));
  assert_eq!(upcoming(&ny_skip, utc(2026, 3, 7, 7, 29, 59), 2), vec![utc(2026, 3, 7, 7, 30, 0), utc(2026, 3, 9, 6, 30, 0)]);
  assert_eq!(ny_skip.next_utc_secs_after(utc(2026, 3, 8, 6, 59, 59)), Some(utc(2026, 3, 9, 6, 30, 0)));
  let ny_15m = CronSchedule::parse_in_timezone("*/15 * * * *", "America/New_York").unwrap();
  assert_eq!(upcoming(&ny_15m, utc(2026, 3, 8, 6, 30, 0), 4), vec![utc(2026, 3, 8, 6, 45, 0), utc(2026, 3, 8, 7, 0, 0), utc(2026, 3, 8, 7, 15, 0), utc(2026, 3, 8, 7, 30, 0)]);
  let lon_shift = CronSchedule::parse_in_timezone("30 1 * * *", "Europe/London").unwrap();
  let lon_skip = lon_shift.clone().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
  assert_eq!(lon_shift.next_utc_secs_after(utc(2026, 3, 29, 0, 59, 59)), Some(utc(2026, 3, 29, 1, 0, 0)));
  assert_eq!(lon_skip.next_utc_secs_after(utc(2026, 3, 29, 0, 59, 59)), Some(utc(2026, 3, 30, 0, 30, 0)));
  let syd_shift = CronSchedule::parse_in_timezone("30 2 * * *", "Australia/Sydney").unwrap();
  let syd_skip = syd_shift.clone().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
  assert_eq!(upcoming(&syd_shift, utc(2026, 10, 3, 15, 0, 0), 2), vec![utc(2026, 10, 3, 16, 0, 0), utc(2026, 10, 4, 15, 30, 0)]);
  assert_eq!(syd_skip.next_utc_secs_after(utc(2026, 10, 3, 15, 0, 0)), Some(utc(2026, 10, 4, 15, 30, 0)));
  let lh_shift = CronSchedule::parse_in_timezone("15 2 * * *", "Australia/Lord_Howe").unwrap();
  let lh_skip = lh_shift.clone().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
  assert_eq!(upcoming(&lh_shift, utc(2026, 10, 3, 15, 0, 0), 2), vec![utc(2026, 10, 3, 15, 30, 0), utc(2026, 10, 4, 15, 15, 0)]);
  assert_eq!(lh_skip.next_utc_secs_after(utc(2026, 10, 3, 15, 0, 0)), Some(utc(2026, 10, 4, 15, 15, 0)));
  let lh_0230 = CronSchedule::parse_in_timezone("30 2 * * *", "Australia/Lord_Howe").unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
  assert_eq!(lh_0230.next_utc_secs_after(utc(2026, 10, 3, 15, 0, 0)), Some(utc(2026, 10, 3, 15, 30, 0)));
}

#[cfg(feature = "cron-tz")]
#[test]
fn dst_fall_back_folds_first_second_and_both() {
  let ny_first = CronSchedule::parse_in_timezone("30 1 * * *", "America/New_York").unwrap();
  let ny_second = ny_first.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
  let ny_both = ny_first.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
  assert_eq!(upcoming(&ny_first, utc(2026, 11, 1, 4, 59, 59), 2), vec![utc(2026, 11, 1, 5, 30, 0), utc(2026, 11, 2, 6, 30, 0)]);
  assert_eq!(ny_first.next_utc_secs_after(utc(2026, 11, 1, 6, 0, 0)), Some(utc(2026, 11, 2, 6, 30, 0)));
  assert_eq!(upcoming(&ny_second, utc(2026, 11, 1, 4, 0, 0), 2), vec![utc(2026, 11, 1, 6, 30, 0), utc(2026, 11, 2, 6, 30, 0)]);
  assert_eq!(ny_second.next_utc_secs_after(utc(2026, 11, 1, 5, 45, 0)), Some(utc(2026, 11, 1, 6, 30, 0)));
  assert_eq!(upcoming(&ny_both, utc(2026, 11, 1, 4, 59, 59), 3), vec![utc(2026, 11, 1, 5, 30, 0), utc(2026, 11, 1, 6, 30, 0), utc(2026, 11, 2, 6, 30, 0)]);
  let ny_15_first = CronSchedule::parse_in_timezone("*/15 * * * *", "America/New_York").unwrap();
  let ny_15_second = ny_15_first.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
  let ny_15_both = ny_15_first.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
  assert_eq!(
    upcoming(&ny_15_first, utc(2026, 11, 1, 4, 45, 0), 5),
    vec![utc(2026, 11, 1, 5, 0, 0), utc(2026, 11, 1, 5, 15, 0), utc(2026, 11, 1, 5, 30, 0), utc(2026, 11, 1, 5, 45, 0), utc(2026, 11, 1, 7, 0, 0)]
  );
  assert_eq!(
    upcoming(&ny_15_second, utc(2026, 11, 1, 4, 45, 0), 5),
    vec![utc(2026, 11, 1, 6, 0, 0), utc(2026, 11, 1, 6, 15, 0), utc(2026, 11, 1, 6, 30, 0), utc(2026, 11, 1, 6, 45, 0), utc(2026, 11, 1, 7, 0, 0)]
  );
  assert_eq!(
    upcoming(&ny_15_both, utc(2026, 11, 1, 4, 45, 0), 9),
    vec![
      utc(2026, 11, 1, 5, 0, 0),
      utc(2026, 11, 1, 5, 15, 0),
      utc(2026, 11, 1, 5, 30, 0),
      utc(2026, 11, 1, 5, 45, 0),
      utc(2026, 11, 1, 6, 0, 0),
      utc(2026, 11, 1, 6, 15, 0),
      utc(2026, 11, 1, 6, 30, 0),
      utc(2026, 11, 1, 6, 45, 0),
      utc(2026, 11, 1, 7, 0, 0),
    ]
  );
  let ber_both = CronSchedule::parse_in_timezone("30 2 * * *", "Europe/Berlin").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
  assert_eq!(upcoming(&ber_both, utc(2026, 10, 24, 23, 59, 59), 2), vec![utc(2026, 10, 25, 0, 30, 0), utc(2026, 10, 25, 1, 30, 0)]);
  let syd_both = CronSchedule::parse_in_timezone("30 2 * * *", "Australia/Sydney").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
  assert_eq!(upcoming(&syd_both, utc(2026, 4, 4, 15, 0, 0), 2), vec![utc(2026, 4, 4, 15, 30, 0), utc(2026, 4, 4, 16, 30, 0)]);
  let lh_both = CronSchedule::parse_in_timezone("45 1 * * *", "Australia/Lord_Howe").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
  assert_eq!(upcoming(&lh_both, utc(2026, 4, 4, 14, 0, 0), 2), vec![utc(2026, 4, 4, 14, 45, 0), utc(2026, 4, 4, 15, 15, 0)]);
}

#[cfg(feature = "cron-tz")]
#[test]
fn dst_daily_weekly_wall_clock_invariance_and_leap_years() {
  let ny_9am = CronSchedule::parse_in_timezone("0 9 * * *", "America/New_York").unwrap();
  assert_eq!(upcoming(&ny_9am, utc(2026, 3, 7, 13, 59, 59), 3), vec![utc(2026, 3, 7, 14, 0, 0), utc(2026, 3, 8, 13, 0, 0), utc(2026, 3, 9, 13, 0, 0)]);
  assert_eq!(upcoming(&ny_9am, utc(2026, 10, 31, 12, 59, 59), 3), vec![utc(2026, 10, 31, 13, 0, 0), utc(2026, 11, 1, 14, 0, 0), utc(2026, 11, 2, 14, 0, 0)]);
  let par_mon = CronSchedule::parse_in_timezone("0 9 * * MON", "Europe/Paris").unwrap();
  assert_eq!(upcoming(&par_mon, utc(2026, 3, 23, 7, 59, 59), 2), vec![utc(2026, 3, 23, 8, 0, 0), utc(2026, 3, 30, 7, 0, 0)]);
  assert_eq!(upcoming(&par_mon, utc(2026, 10, 19, 6, 59, 59), 2), vec![utc(2026, 10, 19, 7, 0, 0), utc(2026, 10, 26, 8, 0, 0)]);
  let chatham = CronSchedule::parse_in_timezone("0 14 * * *", "Pacific/Chatham").unwrap();
  assert_eq!(chatham.next_utc_secs_after(utc(2026, 7, 1, 0, 0, 0)), Some(utc(2026, 7, 1, 1, 15, 0))); // 14:00 +12:45 = 01:15Z
  assert_eq!(chatham.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 1, 0, 15, 0))); // 14:00 +13:45 = 00:15Z
  let dublin = CronSchedule::parse_in_timezone("0 9 * * *", "Europe/Dublin").unwrap();
  assert_eq!(dublin.next_utc_secs_after(utc(2026, 1, 15, 0, 0, 0)), Some(utc(2026, 1, 15, 9, 0, 0)));
  assert_eq!(dublin.next_utc_secs_after(utc(2026, 7, 15, 0, 0, 0)), Some(utc(2026, 7, 15, 8, 0, 0)));
  let ny_leap = CronSchedule::parse_in_timezone("0 9 29 2 *", "America/New_York").unwrap();
  assert_eq!(ny_leap.next_utc_secs_after(utc(2024, 2, 29, 14, 0, 0)), Some(utc(2028, 2, 29, 14, 0, 0)));
  assert_eq!(ny_leap.next_utc_secs_after(utc(2096, 2, 29, 14, 0, 0)), Some(utc(2104, 2, 29, 14, 0, 0)));
  let syd_leap = CronSchedule::parse_in_timezone("0 9 29 2 *", "Australia/Sydney").unwrap();
  assert_eq!(syd_leap.next_utc_secs_after(utc(2024, 2, 28, 0, 0, 0)), Some(utc(2024, 2, 28, 22, 0, 0)));
  let tz_j1 = CronTimeZone::parse("TST0TDT,J60/2,J305/2").unwrap();
  let tz_j0 = CronTimeZone::parse("TST0TDT,59/2,304/2").unwrap();
  assert_eq!(tz_j1.offset_at_utc(utc(2024, 2, 29, 12, 0, 0)), 0);
  assert_eq!(tz_j1.offset_at_utc(utc(2024, 3, 1, 12, 0, 0)), 3600);
  assert_eq!(tz_j0.offset_at_utc(utc(2024, 2, 29, 12, 0, 0)), 3600);
  assert_eq!(tz_j1.offset_at_utc(utc(2025, 2, 28, 12, 0, 0)), 0);
  assert_eq!(tz_j0.offset_at_utc(utc(2025, 2, 28, 12, 0, 0)), 0);
  assert_eq!(tz_j0.offset_at_utc(utc(2025, 3, 1, 12, 0, 0)), 3600);
}

#[cfg(feature = "cron-tz")]
#[test]
fn dst_posix_tz_parsing_validation_and_postcard_roundtrip() {
  for (posix, iana) in [
    ("EST5EDT,M3.2.0,M11.1.0", "America/New_York"),
    ("CET-1CEST,M3.5.0,M10.5.0/3", "Europe/Berlin"),
    ("GMT0BST,M3.5.0/1,M10.5.0", "Europe/London"),
    ("AEST-10AEDT,M10.1.0,M4.1.0/3", "Australia/Sydney"),
    ("LHST-10:30LHDT-11,M10.1.0,M4.1.0", "Australia/Lord_Howe"),
    ("NZST-12NZDT,M9.5.0,M4.1.0/3", "Pacific/Auckland"),
  ] {
    let tz_p = CronTimeZone::parse(posix).unwrap();
    let tz_i = CronTimeZone::parse(iana).unwrap();
    for ts in [utc(2026, 1, 15, 12, 0, 0), utc(2026, 7, 15, 12, 0, 0), utc(2050, 1, 15, 12, 0, 0), utc(2050, 7, 15, 12, 0, 0)] {
      assert_eq!(tz_p.offset_at_utc(ts), tz_i.offset_at_utc(ts), "offset mismatch for {posix} vs {iana} at {ts}");
    }
  }
  assert_eq!(CronTimeZone::parse("JST-9").unwrap(), CronTimeZone::FixedOffset(9 * 3600));
  assert_eq!(CronTimeZone::parse("UTC0").unwrap(), CronTimeZone::Utc);
  assert_eq!(CronTimeZone::parse("<+0530>-5:30").unwrap(), CronTimeZone::FixedOffset(5 * 3600 + 1800));
  assert_eq!(CronTimeZone::parse("UTC").unwrap(), CronTimeZone::Utc);
  assert_eq!(CronTimeZone::parse("Etc/UTC").unwrap(), CronTimeZone::Utc);
  assert_eq!(CronTimeZone::parse("Asia/Tokyo").unwrap().offset_at_utc(utc(2026, 1, 15, 0, 0, 0)), 9 * 3600);
  assert_eq!(CronTimeZone::parse("Asia/Shanghai").unwrap().offset_at_utc(utc(2026, 1, 15, 0, 0, 0)), 8 * 3600);
  let oversized = "A".repeat(MAX_TIMEZONE_BYTES + 1);
  for bad in [
    "",
    " ",
    "UTC ",
    " UTC",
    "Mars/Olympus",
    "America/Not_A_City",
    "EST",
    "EST5EDT",
    "EST5EDT,M3.2.0",
    "EST5EDT,M13.1.0,M11.1.0",
    "EST5EDT,M0.1.0,M11.1.0",
    "EST5EDT,M3.6.0,M11.1.0",
    "EST5EDT,M3.2.7,M11.1.0",
    "EST5EDT,J0,J100",
    "EST5EDT,J366,J100",
    "EST5EDT,366,100",
    "EST5EDT,M3.2.0,M3.2.0",
    "EST5EST5,M3.2.0,M11.1.0",
    "EST25",
    "EST-25",
    "EST5EDT,M3.2.0/200,M11.1.0",
    "EST5EDT,M3.2.0,M11.1.0,extra",
    "<+1>-1",
    oversized.as_str(),
  ] {
    let err = CronTimeZone::parse(bad).unwrap_err();
    assert!(!err.to_string().is_empty(), "expected descriptive error for timezone {bad:?}");
  }
  let policy = DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::Both);
  for sched in [
    cron("0 9 * * *"),
    CronSchedule::parse_with_offset("0 9 * * *", 5 * 3600 + 1800).unwrap(),
    CronSchedule::parse_in_timezone("30 2 * * *", "America/New_York").unwrap().with_dst_policy(policy),
    CronSchedule::parse_in_timezone("15 2 * * *", "Australia/Lord_Howe").unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Second)),
    CronSchedule::parse_in_timezone("0 12 * * *", "TST0TDT,J60/2,J305/2").unwrap(),
    CronSchedule::parse_in_timezone("0 12 * * *", "TST0TDT,59/2,304/2").unwrap(),
  ] {
    let bytes = postcard::to_allocvec(&sched).unwrap();
    let decoded: CronSchedule = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, sched);
    assert_eq!(decoded.next_utc_secs_after(utc(2026, 3, 8, 6, 0, 0)), sched.next_utc_secs_after(utc(2026, 3, 8, 6, 0, 0)));
  }
  let bad_fixed_wire = postcard::to_allocvec(&CronTimeZone::FixedOffset(MAX_UTC_OFFSET_SECS + 1)).unwrap();
  assert_eq!(postcard::from_bytes::<CronTimeZone>(&bad_fixed_wire), Err(postcard::Error::SerdeDeCustom));
  let bad_rule =
    DstRule::new(0, 3600, DstTransition::MonthWeekDay { month: 3, week: 2, weekday: 0, time_secs: 7200 }, DstTransition::MonthWeekDay { month: 11, week: 1, weekday: 0, time_secs: 7200 }).unwrap();
  let mut bad_sched_wire = postcard::to_allocvec(&("0 9 * * *", CronTimeZone::FixedOffset(MIN_UTC_OFFSET_SECS - 1), DstPolicy::default())).unwrap();
  assert_eq!(postcard::from_bytes::<CronSchedule>(&bad_sched_wire), Err(postcard::Error::SerdeDeCustom));
  bad_sched_wire = postcard::to_allocvec(&("0 9 * * *", CronTimeZone::Dst(bad_rule), DstPolicy::default())).unwrap();
  assert!(postcard::from_bytes::<CronSchedule>(&bad_sched_wire).is_ok());
  #[derive(serde::Serialize)]
  enum BadTransition {
    MonthWeekDay { month: u8, week: u8, weekday: u8, time_secs: i32 },
  }
  let bad_tr_wire = postcard::to_allocvec(&BadTransition::MonthWeekDay { month: 13, week: 1, weekday: 0, time_secs: 7200 }).unwrap();
  assert_eq!(postcard::from_bytes::<DstTransition>(&bad_tr_wire), Err(postcard::Error::SerdeDeCustom));
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::*;
  use crate::common::{clock_now_ms, ms, recv_msg as recv_tick, spawn_child_ctx, wait_notified, yield_until};
  use cordis_core::{Context, CoreError, EffectOutput, ErrorEvent, Service as _};
  use cordis_timer::{DrainOutcome, FailurePolicy, JobContext, JobOptions, MisfirePolicy, OverlapPolicy, ScheduleError, TimerHandle, TimerKind, TimerSchedule, TimerService};
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;
  use tokio::sync::{mpsc, oneshot};

  async fn wait_notified_wall(notify: &tokio::sync::Notify, what: &str) {
    let (timeout_tx, timeout_rx) = oneshot::channel::<()>();
    let (cancel_tx, cancel_rx) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
      if matches!(cancel_rx.recv_timeout(Duration::from_secs(5)), Err(std::sync::mpsc::RecvTimeoutError::Timeout)) {
        let _ = timeout_tx.send(());
      }
    });
    let notified = tokio::select! {
      biased;
      () = notify.notified() => true,
      _ = timeout_rx => false,
    };
    drop(cancel_tx);
    let _ = watchdog.join();
    assert!(notified, "timed out waiting for {what}");
  }

  async fn recv_oneshot<T>(rx: oneshot::Receiver<T>, what: &str) -> Result<T, oneshot::error::RecvError> {
    tokio::time::timeout(Duration::from_secs(5), rx).await.unwrap_or_else(|_| panic!("timed out waiting for {what}"))
  }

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
  async fn adv_sy(n: u64) {
    adv_s(n).await;
    tokio::task::yield_now().await;
  }
  fn opts() -> JobOptions {
    JobOptions::new()
  }
  fn send_cb<T: Clone + Send + 'static>(tx: &mpsc::UnboundedSender<T>, v: T) -> impl FnMut() -> std::future::Ready<()> + Send + 'static {
    let tx = tx.clone();
    move || {
      let _ = tx.send(v.clone());
      std::future::ready(())
    }
  }
  fn inc_cb(c: &Arc<AtomicUsize>) -> impl FnMut() -> std::future::Ready<()> + Send + 'static {
    let c = Arc::clone(c);
    move || {
      c.fetch_add(1, Ordering::SeqCst);
      std::future::ready(())
    }
  }
  async fn send_fut<T: Send + 'static>(tx: mpsc::UnboundedSender<T>, v: T) {
    let _ = tx.send(v);
  }
  async fn inc_fut(c: Arc<AtomicUsize>) {
    c.fetch_add(1, Ordering::SeqCst);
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
    adv(49).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(fired.load(Ordering::SeqCst), 0);
    adv(1).await;
    recv_tick(&mut rx, "after_in 50ms tick").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    assert!(!h_done.is_active() && !h_done.is_cancelled());
    let (tx2, f2) = (tx.clone(), Arc::clone(&fired));
    let h_zero = timer.after_in(&root, Duration::ZERO, async move {
      f2.fetch_add(1, Ordering::SeqCst);
      let _ = tx2.send(());
    });
    recv_tick(&mut rx, "after_in zero-delay tick").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(fired.load(Ordering::SeqCst), 2);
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
    adv(20).await;
    recv_tick(&mut tick_rx, "every_in first tick").await;
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    adv(30).await; // callback finishes at t=50ms, schedules next at t=70ms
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
      let (root, timer) = (Context::new(), TimerService);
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
      assert!(!timer_scope.has_hooks_of::<ErrorEvent>());
      assert!(sibling_scope.has_hooks_of::<ErrorEvent>());
      let (done_tx, done_rx) = oneshot::channel::<()>();
      let hp = timer.after_in(&timer_scope, ms(10), async move {
        let _drop_on_unwind = done_tx;
        panic!("{PANIC_MSG}");
      });
      adv(10).await;
      let _ = tokio::time::timeout(secs(5), done_rx).await.expect("panicking timer must unwind");
      assert!(hp.is_cancelled() && !hp.is_active());
      assert!(sibling_errors.lock().unwrap().is_empty(), "sibling scope listener must not receive timer_scope panic");
      root.fiber().dispose().await.unwrap();
      return;
    }
    let exe = std::env::current_exe().expect("current test binary path");
    let output = std::process::Command::new(exe)
      .args(["--exact", "timer::native::isolated_scope_panic_falls_back_to_stderr_when_only_sibling_listens", "--nocapture"])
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
          struct DropFlag(Arc<AtomicBool>, Option<oneshot::Sender<()>>);
          impl Drop for DropFlag {
            fn drop(&mut self) {
              self.0.store(true, Ordering::SeqCst);
              if let Some(tx) = self.1.take() {
                let _ = tx.send(());
              }
            }
          }
          let _flag = DropFlag(dc, dtx.lock().unwrap().take());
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
  async fn centralized_scheduler_ordering_early_preemption_and_bulk_cancellation() {
    let (root, timer) = (Context::new(), TimerService);
    let order = Arc::new(Mutex::new(Vec::<usize>::new()));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let h_far = timer.after_in(&root, secs(3600), async {});
    let mut handles = Vec::new();
    for i in (1..=200usize).rev() {
      let (ord, tx) = (Arc::clone(&order), tx.clone());
      let h = timer.after_in(&root, ms(i as u64), async move {
        ord.lock().unwrap().push(i);
        let _ = tx.send(i);
      });
      handles.push((i, h));
    }
    assert_eq!(timer.active_count(), 201);
    for (i, h) in &handles {
      if i % 2 == 0 {
        h.cancel();
      }
    }
    assert_eq!(timer.active_count(), 101);
    let (early_tx, mut early_rx) = mpsc::unbounded_channel();
    let _h_early = timer.after_in(&root, ms(1), send_fut(early_tx, ()));
    adv(1).await;
    recv_tick(&mut early_rx, "preempting 1ms timer").await;
    let first = recv_tick(&mut rx, "first odd timer").await;
    assert_eq!(first, 1);
    adv(200).await;
    for _ in 1..100 {
      recv_tick(&mut rx, "odd bulk timer").await;
    }
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    let expected: Vec<usize> = (1..=200).filter(|i| i % 2 == 1).collect();
    assert_eq!(*order.lock().unwrap(), expected);
    h_far.cancel();
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_fires_accurately_over_long_interval_without_idle_polling() {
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
    assert_eq!(h.runs(), 1);
    assert!(h.previous_run().is_some());
    assert_eq!(h.next_run(), Some(first_next + 60_000));
    adv(59_999).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(h.runs(), 1);
    adv(1).await;
    recv_tick(&mut rx, "second minute-boundary cron tick").await;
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
    assert!(!h_after.pause()); // already paused
    assert!(h_after.is_paused() && h_after.is_active());
    assert_eq!(h_after.next_run(), None);
    assert!(h_after.next_runs(2).is_empty());
    adv(500).await;
    assert_eq!(after_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert!(h_after.resume());
    assert!(!h_after.resume()); // already resumed
    assert!(!h_after.is_paused() && h_after.next_run().is_some());
    adv(59).await;
    assert_eq!(after_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    recv_tick(&mut after_rx, "resumed after_in tick").await;
    assert_eq!(h_after.runs(), 1);
    assert!(!h_after.is_active() && !h_after.is_paused());
    let (every_tx, mut every_rx) = mpsc::unbounded_channel();
    let h_every = timer.every_in(&root, ms(50), send_cb(&every_tx, ()));
    assert_eq!(h_every.next_runs(3).len(), 3);
    adv(50).await;
    recv_tick(&mut every_rx, "every_in tick before pause").await;
    assert_eq!(h_every.runs(), 1);
    assert!(h_every.pause());
    adv(500).await;
    assert_eq!(every_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(h_every.runs(), 1);
    assert!(h_every.resume());
    adv(50).await;
    recv_tick(&mut every_rx, "every_in tick after resume").await;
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
    assert_eq!(h_after.runs(), 1);
    assert!(h_after.previous_run().is_some() && !h_after.is_active() && !h_after.is_cancelled() && !h_after.trigger());
    adv_s(60).await;
    assert_eq!(after_rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
    let (every_tx, mut every_rx) = mpsc::unbounded_channel();
    let h_every = timer.every_in(&root, ms(100), send_cb(&every_tx, ()));
    assert!(h_every.pause() && h_every.trigger());
    recv_tick(&mut every_rx, "triggered paused every_in").await;
    assert_eq!(h_every.runs(), 1);
    assert!(h_every.is_paused());
    adv(500).await;
    assert_eq!(every_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    h_every.cancel();
    let (cron_tx, mut cron_rx) = mpsc::unbounded_channel();
    let h_cron = timer.cron_in(&root, cron("0 0 * * * *"), send_cb(&cron_tx, ()));
    assert!(h_cron.pause() && h_cron.trigger());
    recv_tick(&mut cron_rx, "triggered paused cron_in").await;
    assert_eq!(h_cron.runs(), 1);
    assert!(h_cron.previous_run().is_some() && h_cron.is_paused());
    h_cron.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn service_job_lookup_listing_and_fiber_scoped_introspection() {
    let (root, timer) = (Context::new(), TimerService);
    let (child, child_ctx) = spawn_child_ctx(&root).await;
    let h_root = timer.after_in(&root, secs(30), async {});
    let h_every = timer.every_in(&child_ctx, secs(10), || async {});
    let h_cron = timer.cron_in(&child_ctx, cron("0 0 * * * *"), || async {});
    assert_ne!(h_root.id(), 0);
    assert!(h_root.id() < h_every.id() && h_every.id() < h_cron.id());
    assert_eq!((h_root.kind(), h_every.kind(), h_cron.kind(), timer.active_count()), (Some(TimerKind::After), Some(TimerKind::Every), Some(TimerKind::Cron), 3));
    let all_ids: Vec<u64> = timer.jobs().iter().map(TimerHandle::id).collect();
    assert_eq!(all_ids, vec![h_root.id(), h_every.id(), h_cron.id()]);
    assert_eq!((timer.jobs_in(&root).len(), timer.jobs_in(&child_ctx).len()), (1, 2));
    assert!(timer.job(0).is_none() && timer.job(u64::MAX).is_none());
    let looked_up = timer.job(h_every.id()).expect("job lookup should succeed");
    assert!(looked_up.pause() && h_every.is_paused() && looked_up.resume() && !h_every.is_paused());
    child.dispose().await.unwrap();
    assert!(timer.jobs_in(&child_ctx).is_empty() && timer.job(h_every.id()).is_none() && timer.job(h_cron.id()).is_none());
    assert_eq!((timer.active_count(), timer.job(h_root.id()).map(|h| h.id())), (1, Some(h_root.id())));
    root.fiber().dispose().await.unwrap();
    assert_eq!(timer.active_count(), 0);
    assert!(timer.jobs().is_empty());
  }

  #[tokio::test(start_paused = true)]
  async fn cron_in_multi_minute_and_multi_hour_virtual_clock_jumps() {
    let (root, timer) = (Context::new(), TimerService);
    const FIFTEEN_MIN_MS: i64 = 15 * 60 * 1000;
    let (min_tx, mut min_rx) = mpsc::unbounded_channel();
    let h_min = timer.cron_in(&root, cron("0 */15 * * * *"), send_cb(&min_tx, ()));
    assert_eq!((h_min.kind(), h_min.runs(), h_min.previous_run()), (Some(TimerKind::Cron), 0, None));
    let first_min = h_min.next_run().expect("15m cron must report next_run");
    assert_eq!(h_min.next_runs(3), vec![first_min, first_min + FIFTEEN_MIN_MS, first_min + 2 * FIFTEEN_MIN_MS]);
    let delta_ms = (first_min - clock_now_ms(&root, &timer)).max(1) as u64;
    if delta_ms > 5 {
      adv(delta_ms - 5).await;
      assert_eq!(min_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      assert_eq!(h_min.runs(), 0);
    }
    tokio::time::advance(ms(delta_ms.min(5))).await;
    recv_tick(&mut min_rx, "15m cron tick 1").await;
    assert_eq!(min_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(h_min.runs(), 1);
    assert!(h_min.previous_run().is_some());
    assert_eq!(h_min.next_run(), Some(first_min + FIFTEEN_MIN_MS));
    for tick in 2..=3u64 {
      let rem_ms = (h_min.next_run().unwrap() - h_min.previous_run().unwrap()).max(1) as u64;
      tokio::time::advance(ms(rem_ms.saturating_sub(5))).await;
      assert_eq!(min_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      assert_eq!(h_min.runs(), tick - 1);
      adv(5).await;
      recv_tick(&mut min_rx, "15m cron boundary tick").await;
      assert_eq!(min_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      assert_eq!((h_min.runs(), h_min.next_run()), (tick, Some(first_min + tick as i64 * FIFTEEN_MIN_MS)));
    }
    adv_s(30 * 60).await;
    recv_tick(&mut min_rx, "15m cron overshoot tick 4").await;
    assert_eq!(min_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!((h_min.runs(), h_min.next_run()), (4, Some(first_min + 5 * FIFTEEN_MIN_MS)));
    adv(FIFTEEN_MIN_MS as u64).await;
    recv_tick(&mut min_rx, "15m cron post-overshoot tick 5").await;
    assert_eq!(min_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!((h_min.runs(), h_min.next_run()), (5, Some(first_min + 6 * FIFTEEN_MIN_MS)));
    h_min.cancel();
    const TWO_HOUR_MS: i64 = 2 * 3600 * 1000;
    let (hr_tx, mut hr_rx) = mpsc::unbounded_channel();
    let h_hr = timer.cron_in(&root, cron("0 0 */2 * * *"), send_cb(&hr_tx, ()));
    let first_hr = h_hr.next_run().expect("2h cron must report next_run");
    assert_eq!(h_hr.next_runs(3), vec![first_hr, first_hr + TWO_HOUR_MS, first_hr + 2 * TWO_HOUR_MS]);
    let hr_delta = (first_hr - h_min.previous_run().unwrap()).max(1) as u64;
    if hr_delta > 5 {
      adv(hr_delta - 5).await;
      assert_eq!(hr_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      assert_eq!(h_hr.runs(), 0);
    }
    tokio::time::advance(ms(hr_delta.min(5))).await;
    recv_tick(&mut hr_rx, "2h cron tick 1").await;
    assert_eq!(hr_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!((h_hr.runs(), h_hr.next_run()), (1, Some(first_hr + TWO_HOUR_MS)));
    for tick in 2..=3u64 {
      let rem_ms = (h_hr.next_run().unwrap() - h_hr.previous_run().unwrap()).max(1) as u64;
      tokio::time::advance(ms(rem_ms.saturating_sub(5))).await;
      assert_eq!(hr_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      assert_eq!(h_hr.runs(), tick - 1);
      adv(5).await;
      recv_tick(&mut hr_rx, "2h cron boundary tick").await;
      assert_eq!(hr_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      assert_eq!((h_hr.runs(), h_hr.next_run()), (tick, Some(first_hr + tick as i64 * TWO_HOUR_MS)));
    }
    h_hr.cancel();
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_in_disposed_context_early_return_and_immediate_cancellation() {
    let (root, timer) = (Context::new(), TimerService);
    let disposed_slot = Arc::new(Mutex::new(None::<Context>));
    let slot = Arc::clone(&disposed_slot);
    let dead_child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *slot.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .unwrap();
    dead_child.await_active().await.unwrap();
    let dead_ctx = disposed_slot.lock().unwrap().clone().unwrap();
    dead_child.dispose().await.unwrap();
    let dead_fired = Arc::new(AtomicUsize::new(0));
    let df = Arc::clone(&dead_fired);
    let h_dead = timer.cron_in(&dead_ctx, cron("* * * * * *"), inc_cb(&df));
    assert_eq!((h_dead.id(), h_dead.kind()), (0, None));
    assert!(h_dead.is_cancelled() && !h_dead.is_active());
    assert_eq!(h_dead.next_run(), None);
    assert!(h_dead.next_runs(3).is_empty());
    assert_eq!(timer.active_count(), 0);
    adv_s(5).await;
    assert_eq!(dead_fired.load(Ordering::SeqCst), 0);
    let live_slot = Arc::new(Mutex::new(None::<Context>));
    let lslot = Arc::clone(&live_slot);
    let child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *lslot.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .unwrap();
    child.await_active().await.unwrap();
    let child_ctx = live_slot.lock().unwrap().clone().unwrap();
    let (child_tx, mut child_rx) = mpsc::unbounded_channel();
    let (pending_tx, mut pending_rx) = mpsc::unbounded_channel();
    let (root_tx, mut root_rx) = mpsc::unbounded_channel();
    let h_child_active = timer.cron_in(&child_ctx, cron("* * * * * *"), send_cb(&child_tx, ()));
    let h_root = timer.cron_in(&root, cron("* * * * * *"), send_cb(&root_tx, ()));
    adv_s(1).await;
    recv_tick(&mut child_rx, "child cron initial tick").await;
    recv_tick(&mut root_rx, "root cron initial tick").await;
    let h_child_pending = timer.cron_in(&child_ctx, cron("0 */5 * * * *"), send_cb(&pending_tx, ()));
    assert_eq!((h_child_active.runs(), h_child_pending.runs()), (1, 0));
    child.dispose().await.unwrap();
    assert!(h_child_active.is_cancelled() && !h_child_active.is_active() && h_child_pending.is_cancelled() && !h_child_pending.is_active());
    assert_eq!((h_child_active.next_run(), h_child_pending.next_run()), (None, None));
    assert!(timer.jobs_in(&child_ctx).is_empty() && timer.job(h_child_active.id()).is_none() && timer.job(h_child_pending.id()).is_none() && h_root.is_active());
    adv_s(1).await;
    recv_tick(&mut root_rx, "root cron tick after child disposal").await;
    adv_s(10 * 60).await;
    assert_eq!(child_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(pending_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!((h_child_active.runs(), h_child_pending.runs()), (1, 0));
    assert!(h_root.runs() >= 2);
    h_root.cancel();
    root.fiber().dispose().await.unwrap();
    assert_eq!(timer.active_count(), 0);
  }

  #[tokio::test(start_paused = true)]
  async fn cron_in_panic_isolation_reports_errors_and_keeps_scheduler_healthy() {
    let (root, timer) = (Context::new(), TimerService);
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let (err_tx, mut err_rx) = mpsc::unbounded_channel();
    let ec = Arc::clone(&errors);
    let _sub = root
      .on_error(move |rep| {
        let msg = rep.error.to_string();
        ec.lock().unwrap().push(msg.clone());
        let _ = err_tx.send(msg);
        Ok(())
      })
      .unwrap();
    const ONE_MIN_MS: i64 = 60_000;
    let (cron_ok_tx, mut cron_ok_rx) = mpsc::unbounded_channel();
    let cron_calls = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&cron_calls);
    let h_cron = timer.cron_in(&root, cron("0 * * * * *"), move || {
      let n = cc.fetch_add(1, Ordering::SeqCst);
      if n == 0 {
        panic!("cron sync boom");
      }
      let tx = cron_ok_tx.clone();
      async move {
        if n == 1 {
          panic!("cron async boom");
        }
        let _ = tx.send(n);
      }
    });
    let first_cron = h_cron.next_run().expect("cron next_run");
    let first_delta = (first_cron - clock_now_ms(&root, &timer)).max(1) as u64;
    adv(first_delta).await;
    let err_cron_sync = recv_tick(&mut err_rx, "cron_in sync panic report").await;
    assert!(err_cron_sync.contains("timer cron panicked: cron sync boom"), "unexpected error: {err_cron_sync}");
    tokio::task::yield_now().await;
    assert!(h_cron.is_active() && !h_cron.is_cancelled());
    assert_eq!(h_cron.next_run(), Some(first_cron + ONE_MIN_MS));
    let h_after_panic = timer.after_in(&root, ms(50), async {
      panic!("after concurrent boom");
    });
    let every_calls = Arc::new(AtomicUsize::new(0));
    let evc = Arc::clone(&every_calls);
    let (every_ok_tx, mut every_ok_rx) = mpsc::unbounded_channel();
    let h_every_panic = timer.every_in(&root, ms(100), move || {
      let n = evc.fetch_add(1, Ordering::SeqCst);
      let tx = every_ok_tx.clone();
      async move {
        if n == 0 {
          panic!("every concurrent boom");
        }
        let _ = tx.send(n);
      }
    });
    adv(50).await;
    let err_after = recv_tick(&mut err_rx, "after_in panic report").await;
    assert!(err_after.contains("timer after panicked: after concurrent boom"), "unexpected error: {err_after}");
    assert!(h_after_panic.is_cancelled() && !h_after_panic.is_active());
    adv(50).await;
    let err_every = recv_tick(&mut err_rx, "every_in panic report").await;
    assert!(err_every.contains("timer every panicked: every concurrent boom"), "unexpected error: {err_every}");
    assert!(h_every_panic.is_active());
    adv(100).await;
    assert_eq!(recv_tick(&mut every_ok_rx, "every_in recovery tick").await, 1);
    h_every_panic.cancel();
    tokio::time::advance(ms((ONE_MIN_MS - 200) as u64)).await;
    let err_cron_async = recv_tick(&mut err_rx, "cron_in async panic report").await;
    assert!(err_cron_async.contains("timer cron panicked: cron async boom"), "unexpected error: {err_cron_async}");
    tokio::task::yield_now().await;
    assert!(h_cron.is_active() && !h_cron.is_cancelled());
    assert_eq!(h_cron.next_run(), Some(first_cron + 2 * ONE_MIN_MS));
    adv(ONE_MIN_MS as u64).await;
    assert_eq!(recv_tick(&mut cron_ok_rx, "cron_in healthy tick 3").await, 2);
    assert_eq!(h_cron.next_run(), Some(first_cron + 3 * ONE_MIN_MS));
    adv(ONE_MIN_MS as u64).await;
    assert_eq!(recv_tick(&mut cron_ok_rx, "cron_in healthy tick 4").await, 3);
    assert_eq!((h_cron.runs(), cron_calls.load(Ordering::SeqCst)), (4, 4));
    assert_eq!(errors.lock().unwrap().len(), 4);
    h_cron.cancel();
    root.fiber().dispose().await.unwrap();
    assert_eq!(timer.active_count(), 0);
  }

  async fn wait_for_alive_tasks(metrics: &tokio::runtime::RuntimeMetrics, expected: usize, context: &str) {
    tokio::time::timeout(secs(5), async {
      while metrics.num_alive_tasks() != expected {
        tokio::task::yield_now().await;
      }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {context}: expected {expected} alive tasks, got {}", metrics.num_alive_tasks()));
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
  async fn multithreaded_driver_exit_never_spawns_duplicate_drivers() {
    let handle = tokio::runtime::Handle::current();
    let metrics = handle.metrics();
    let (root, timer) = (Context::new(), TimerService);
    let baseline = metrics.num_alive_tasks();
    const ROUNDS: usize = 60;
    const WORKERS: usize = 4;
    const OPS_PER_WORKER: usize = 8;
    let fired = Arc::new(AtomicUsize::new(0));
    for round in 0..ROUNDS {
      let barrier = Arc::new(tokio::sync::Barrier::new(WORKERS));
      let (done_tx, mut done_rx) = mpsc::unbounded_channel();
      let mut joins = Vec::with_capacity(WORKERS);
      for worker in 0..WORKERS {
        let (b, ctx, fired, tx) = (Arc::clone(&barrier), root.clone(), Arc::clone(&fired), done_tx.clone());
        joins.push(tokio::spawn(async move {
          tokio::time::timeout(secs(5), b.wait()).await.expect("timed out waiting at worker barrier");
          for i in 0..OPS_PER_WORKER {
            let ephemeral = timer.after_in(&ctx, secs(60), async {});
            ephemeral.cancel();
            let (f, tx_i) = (Arc::clone(&fired), tx.clone());
            let _h = timer.after_in(&ctx, Duration::ZERO, async move {
              f.fetch_add(1, Ordering::SeqCst);
              let _ = tx_i.send((worker, i));
            });
            if (round + worker + i) % 3 == 0 {
              let h_rep = timer.every_in(&ctx, secs(60), || async {});
              let _ = h_rep.pause();
              let _ = h_rep.resume();
              h_rep.cancel();
            }
          }
        }));
      }
      drop(done_tx);
      for j in joins {
        tokio::time::timeout(secs(5), j).await.expect("timed out joining worker task").expect("worker task must not panic");
      }
      for _ in 0..(WORKERS * OPS_PER_WORKER) {
        recv_tick(&mut done_rx, "multithreaded zero-delay after_in").await;
      }
      let sentinel = timer.after_in(&root, secs(3600), async {});
      assert!(sentinel.is_active() && timer.job(sentinel.id()).is_some() && timer.wait_idle(Some(secs(5))).await);
      wait_for_alive_tasks(&metrics, baseline + 1, "single driver task with sentinel active").await;
      assert_eq!(timer.active_count(), 1);
      sentinel.cancel();
      assert_eq!(timer.active_count(), 0);
      wait_for_alive_tasks(&metrics, baseline, "driver exit after sentinel cancel").await;
    }
    assert_eq!((fired.load(Ordering::SeqCst), timer.active_count()), (ROUNDS * WORKERS * OPS_PER_WORKER, 0));
    root.fiber().dispose().await.unwrap();
    wait_for_alive_tasks(&metrics, baseline, "clean shutdown with zero leaked drivers").await;
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
  async fn multithreaded_driver_exit_never_hides_active_jobs_from_introspection() {
    let rt_handle = tokio::runtime::Handle::current();
    let metrics = rt_handle.metrics();
    let (root, timer) = (Context::new(), TimerService);
    let baseline = metrics.num_alive_tasks();
    let stop = Arc::new(AtomicBool::new(false));
    let mut churn_threads = Vec::new();
    for _ in 0..2 {
      let (stop, ctx, h) = (Arc::clone(&stop), root.clone(), rt_handle.clone());
      churn_threads.push(std::thread::spawn(move || {
        let _guard = h.enter();
        while !stop.load(Ordering::Acquire) {
          let job = timer.after_in(&ctx, secs(60), async {});
          job.cancel();
          std::thread::yield_now();
        }
      }));
    }
    let mut churn_tasks = Vec::new();
    for _ in 0..2 {
      let (stop, ctx) = (Arc::clone(&stop), root.clone());
      churn_tasks.push(tokio::spawn(async move {
        while !stop.load(Ordering::Acquire) {
          let job = timer.after_in(&ctx, secs(60), async {});
          job.cancel();
          tokio::task::yield_now().await;
        }
      }));
    }
    let cron = cron("0 0 0 1 1 *");
    for _ in 0..300 {
      let h_after = timer.after_in(&root, secs(3600), async {});
      let h_every = timer.every_in(&root, secs(3600), || async {});
      let h_cron = timer.cron_in(&root, cron.clone(), || async {});
      let all_jobs = timer.jobs();
      let fiber_jobs = timer.jobs_in(&root);
      let count = timer.active_count();
      assert!(count >= 3, "expected at least 3 active jobs, got {count}");
      for h in [&h_after, &h_every, &h_cron] {
        assert!(h.is_active(), "newly scheduled job {} must be active", h.id());
        assert!(timer.job(h.id()).is_some(), "active job {} must not be hidden from TimerService::job", h.id());
        assert!(all_jobs.iter().any(|j| j.id() == h.id()), "active job {} must not be hidden from TimerService::jobs", h.id());
        assert!(fiber_jobs.iter().any(|j| j.id() == h.id()), "active job {} must not be hidden from TimerService::jobs_in", h.id());
      }
      h_after.cancel();
      h_every.cancel();
      h_cron.cancel();
      tokio::task::yield_now().await;
    }
    stop.store(true, Ordering::Release);
    for t in churn_threads {
      t.join().expect("churn thread must not panic");
    }
    for task in churn_tasks {
      tokio::time::timeout(secs(5), task).await.expect("timed out joining churn task").expect("churn task must not panic");
    }
    assert_eq!(timer.active_count(), 0);
    assert!(timer.jobs().is_empty() && timer.jobs_in(&root).is_empty());
    wait_for_alive_tasks(&metrics, baseline, "driver exit after introspection race test").await;
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn trigger_dedup_jobs_in_ordering_active_count_and_concurrent_disposal() {
    let (root, timer) = (Context::new(), TimerService);
    let (trig_tx, mut trig_rx) = mpsc::unbounded_channel();
    let h_trig = timer.every_in(&root, secs(3600), send_cb(&trig_tx, ()));
    assert!(h_trig.trigger(), "first manual trigger must be accepted");
    assert!(!h_trig.trigger(), "duplicate queued manual trigger must be rejected");
    recv_tick(&mut trig_rx, "first manual trigger").await;
    tokio::task::yield_now().await;
    assert!(h_trig.trigger(), "trigger after completion must be accepted again");
    recv_tick(&mut trig_rx, "second manual trigger").await;
    h_trig.cancel();
    assert_eq!(timer.active_count(), 0);
    let (c1_slot, c2_slot) = (Arc::new(Mutex::new(None::<Context>)), Arc::new(Mutex::new(None::<Context>)));
    let (c1s, c2s) = (Arc::clone(&c1_slot), Arc::clone(&c2_slot));
    let f1 = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *c1s.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .unwrap();
    let f2 = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *c2s.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .unwrap();
    f1.await_active().await.unwrap();
    f2.await_active().await.unwrap();
    let ctx1 = c1_slot.lock().unwrap().clone().unwrap();
    let ctx2 = c2_slot.lock().unwrap().clone().unwrap();
    let h1a = timer.after_in(&ctx1, secs(60), async {});
    let h2a = timer.after_in(&ctx2, secs(60), async {});
    let h1b = timer.every_in(&ctx1, secs(60), || async {});
    let (shot_tx, mut shot_rx) = mpsc::unbounded_channel();
    let h1c = timer.after_in(&ctx1, ms(10), send_fut(shot_tx, ()));
    assert_eq!(timer.active_count(), 4);
    let f1_ids: Vec<u64> = timer.jobs_in(&ctx1).into_iter().map(|h| h.id()).collect();
    assert_eq!(f1_ids, vec![h1a.id(), h1b.id(), h1c.id()]);
    let f2_ids: Vec<u64> = timer.jobs_in(&ctx2).into_iter().map(|h| h.id()).collect();
    assert_eq!(f2_ids, vec![h2a.id()]);
    adv(10).await;
    recv_tick(&mut shot_rx, "oneshot fire").await;
    assert_eq!(timer.active_count(), 3);
    assert_eq!(timer.jobs_in(&ctx1).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h1a.id(), h1b.id()]);
    f1.dispose().await.unwrap();
    assert!(timer.jobs_in(&ctx1).is_empty());
    assert_eq!((timer.active_count(), timer.jobs_in(&ctx2).into_iter().map(|h| h.id()).collect::<Vec<_>>()), (1, vec![h2a.id()]));
    let h_dead = timer.after_in(&ctx1, ms(5), async {});
    assert!(h_dead.is_cancelled() && !h_dead.is_active());
    assert_eq!(timer.active_count(), 1);
    f2.dispose().await.unwrap();
    assert_eq!(timer.active_count(), 0);
    assert!(timer.jobs().is_empty());
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn repeating_timer_completion_lock_ordering_prevents_trigger_and_resume_races() {
    let (root, timer) = (Context::new(), TimerService);
    let (entered, release, completed) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()), Arc::new(AtomicUsize::new(0)));
    let (e_cl, r_cl, c_cl) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&completed));
    let handle = timer.every_in(&root, secs(3600), move || {
      let (e, r, c) = (Arc::clone(&e_cl), Arc::clone(&r_cl), Arc::clone(&c_cl));
      async move {
        e.notify_one();
        wait_notified(&r, "repeating timer callback release").await;
        c.fetch_add(1, Ordering::AcqRel);
      }
    });
    let mut expected = 0usize;
    for round in 1..=40 {
      assert!(handle.trigger() || handle.is_running());
      wait_notified(&entered, "repeating timer callback entry").await;
      assert!(handle.is_running());
      let h_race = handle.clone();
      let racer = tokio::spawn(async move {
        for _ in 0..64 {
          if h_race.pause() {
            let _ = h_race.resume();
          }
          tokio::task::yield_now().await;
        }
      });
      expected += 1;
      release.notify_one();
      tokio::time::timeout(secs(5), racer).await.expect("timed out joining racer task").unwrap();
      yield_until(|| completed.load(Ordering::Acquire) >= expected && !handle.is_running(), "repeating timer callback completion and FLAG_RUNNING clear").await;
      assert!(handle.is_active(), "repeating timer must remain active after round {round}");
      assert!(handle.trigger(), "callback slot must be restored when FLAG_RUNNING clears (round {round})");
      wait_notified(&entered, "re-triggered repeating timer callback entry").await;
      tokio::task::yield_now().await;
      assert!(handle.is_running(), "newly triggered invocation must remain marked running (round {round})");
      expected += 1;
      release.notify_one();
      yield_until(|| completed.load(Ordering::Acquire) >= expected && !handle.is_running(), "re-triggered repeating timer callback completion and FLAG_RUNNING clear").await;
    }
    handle.cancel();
    root.fiber().dispose().await.unwrap();
    assert_eq!(timer.active_count(), 0);
  }

  #[tokio::test(start_paused = true)]
  async fn oneshot_in_flight_visibility_completion_and_pause_rejection() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline = metrics.num_alive_tasks();
    let (root, timer) = (Context::new(), TimerService);
    let (_child, child_ctx) = spawn_child_ctx(&root).await;
    let (entered, release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
    let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
    let handle = timer.after_in(&child_ctx, ms(20), async move {
      e_cl.notify_one();
      wait_notified(&r_cl, "oneshot visibility callback release").await;
    });
    adv(20).await;
    wait_notified(&entered, "oneshot visibility callback entry").await;
    assert!(handle.is_active() && handle.is_running() && !handle.is_cancelled());
    assert_eq!(timer.active_count(), 1);
    assert!(timer.job(handle.id()).is_some_and(|h| h.id() == handle.id() && h.is_running()));
    assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![handle.id()]);
    assert_eq!(timer.jobs_in(&child_ctx).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![handle.id()]);
    assert!(timer.jobs_in(&root).is_empty());
    assert!(!handle.pause(), "pause() must return false on a running one-shot timer");
    assert!(!handle.is_paused());
    assert!(!handle.trigger(), "trigger() must return false on a running one-shot timer");
    release.notify_one();
    yield_until(|| !handle.is_running(), "oneshot normal completion to clear FLAG_RUNNING").await;
    assert!(!handle.is_active() && !handle.is_running() && !handle.is_cancelled());
    assert_eq!((handle.runs(), timer.active_count()), (1, 0));
    assert!(timer.job(handle.id()).is_none() && timer.jobs().is_empty() && timer.jobs_in(&child_ctx).is_empty());
    wait_for_alive_tasks(&metrics, baseline, "driver exit after oneshot normal completion").await;
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn oneshot_in_flight_panic_and_cancellation_evict_and_wake_driver() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline = metrics.num_alive_tasks();
    let (root, timer) = (Context::new(), TimerService);
    let (err_tx, mut err_rx) = mpsc::unbounded_channel();
    let _err_sub = root
      .on_error(move |rep| {
        let _ = err_tx.send(rep.error.to_string());
        Ok(())
      })
      .unwrap();
    let (entered, release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
    let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
    let h_panic = timer.after_in(&root, ms(10), async move {
      e_cl.notify_one();
      wait_notified(&r_cl, "oneshot panic callback release").await;
      panic!("oneshot in-flight boom");
    });
    adv(10).await;
    wait_notified(&entered, "oneshot panic callback entry").await;
    assert!(h_panic.is_active() && h_panic.is_running());
    assert_eq!(timer.active_count(), 1);
    assert!(timer.job(h_panic.id()).is_some());
    assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_panic.id()]);
    assert_eq!(timer.jobs_in(&root).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_panic.id()]);
    assert!(!h_panic.pause());
    release.notify_one();
    let msg = recv_tick(&mut err_rx, "oneshot panic error event").await;
    assert!(msg.contains("oneshot in-flight boom"), "unexpected panic message: {msg}");
    yield_until(|| !h_panic.is_running(), "oneshot panic to clear FLAG_RUNNING").await;
    assert!(!h_panic.is_active() && !h_panic.is_running() && h_panic.is_cancelled());
    assert_eq!(timer.active_count(), 0);
    assert!(timer.job(h_panic.id()).is_none() && timer.jobs().is_empty() && timer.jobs_in(&root).is_empty());
    wait_for_alive_tasks(&metrics, baseline, "driver exit after oneshot panic").await;
    let sentinel = timer.after_in(&root, secs(3600), async {});
    let entered_cancel = Arc::new(tokio::sync::Notify::new());
    let ec = Arc::clone(&entered_cancel);
    let h_cancel = timer.after_in(&root, ms(10), async move {
      ec.notify_one();
      std::future::pending::<()>().await;
    });
    adv(10).await;
    wait_notified(&entered_cancel, "oneshot cancel callback entry").await;
    assert!(h_cancel.is_active() && h_cancel.is_running());
    assert_eq!(timer.active_count(), 2);
    assert!(timer.job(h_cancel.id()).is_some());
    assert_eq!(timer.jobs_in(&root).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![sentinel.id(), h_cancel.id()]);
    assert!(!h_cancel.pause());
    h_cancel.cancel();
    assert!(h_cancel.is_cancelled() && !h_cancel.is_active());
    assert_eq!(timer.active_count(), 1);
    assert!(timer.job(h_cancel.id()).is_none());
    yield_until(|| !h_cancel.is_running(), "oneshot cancellation to clear FLAG_RUNNING").await;
    assert_eq!((timer.active_count(), timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>()), (1, vec![sentinel.id()]));
    assert!(timer.job(sentinel.id()).is_some());
    sentinel.cancel();
    assert_eq!(timer.active_count(), 0);
    assert!(timer.jobs().is_empty());
    wait_for_alive_tasks(&metrics, baseline, "driver exit after oneshot cancellation").await;
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn unreachable_cron_under_paused_virtual_time_evicts_and_allows_continued_scheduling() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline = metrics.num_alive_tasks();
    let (root, timer) = (Context::new(), TimerService);
    let sentinel = timer.after_in(&root, secs(3600), async {});
    assert!(sentinel.pause());
    assert_eq!(timer.active_count(), 1);
    adv_s(10_000_000_000_000_000).await;
    let cron_fired = Arc::new(AtomicUsize::new(0));
    let cf = Arc::clone(&cron_fired);
    let h_unreachable = timer.cron_in(&root, cron("0 0 0 29 2 *"), inc_cb(&cf));
    assert!(!h_unreachable.is_active(), "unreachable cron must not remain active");
    assert!(!h_unreachable.is_cancelled(), "unreachable cron must finish cleanly rather than report cancelled");
    assert_eq!(h_unreachable.next_run(), None);
    assert!(h_unreachable.next_runs(3).is_empty());
    assert_eq!(timer.active_count(), 1, "only the sentinel job should remain counted");
    assert!(timer.job(h_unreachable.id()).is_none());
    sentinel.cancel();
    assert_eq!(timer.active_count(), 0);
    assert!(timer.jobs().is_empty());
    wait_for_alive_tasks(&metrics, baseline, "driver exit after unreachable cron and sentinel cancel").await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let before_ms = cordis_core::now_epoch_ms() as i64;
    let h_fresh = timer.after_in(&root, ms(250), send_fut(tx, ()));
    assert!(h_fresh.is_active());
    let next_run = h_fresh.next_run().expect("fresh timer must report next_run");
    assert!(next_run < before_ms + 60_000, "fresh scheduler must have reset VirtualClock instead of reusing leaked saturated scheduler (next_run={next_run}, before_ms={before_ms})");
    adv(250).await;
    recv_tick(&mut rx, "fresh after_in tick after unreachable cron").await;
    assert_eq!(cron_fired.load(Ordering::SeqCst), 0);
    assert!(!h_fresh.is_active() && !h_fresh.is_cancelled());
    assert_eq!(timer.active_count(), 0);
    wait_for_alive_tasks(&metrics, baseline, "driver exit after fresh timer completes").await;
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn concurrent_context_disposal_during_registration_prunes_idle_scheduler() {
    let rt_handle = tokio::runtime::Handle::current();
    let metrics = rt_handle.metrics();
    let (root, timer) = (Context::new(), TimerService);
    let baseline = metrics.num_alive_tasks();
    let cron = cron("0 0 0 1 1 *");
    for round in 0..80usize {
      let (child, child_ctx) = spawn_child_ctx(&root).await;
      let gate = Arc::new(std::sync::Barrier::new(2));
      let (g_reg, reg_handle, reg_cron) = (Arc::clone(&gate), rt_handle.clone(), cron.clone());
      let registrar = std::thread::spawn(move || {
        let _enter = reg_handle.enter();
        g_reg.wait();
        match round % 3 {
          0 => timer.after_in(&child_ctx, secs(3600), async {}),
          1 => timer.every_in(&child_ctx, secs(3600), || async {}),
          _ => timer.cron_in(&child_ctx, reg_cron, || async {}),
        }
      });
      gate.wait();
      child.dispose().await.unwrap();
      let h = registrar.join().expect("registrar thread must not panic");
      assert!(h.is_cancelled() && !h.is_active(), "disposed registration must settle as cancelled (round {round})");
      assert_eq!(timer.active_count(), 0);
      assert!(timer.jobs().is_empty());
      wait_for_alive_tasks(&metrics, baseline, "idle scheduler cleanup after concurrent disposal").await;
      adv_s(3600).await;
      let before_ms = cordis_core::now_epoch_ms() as i64;
      let probe = timer.after_in(&root, secs(1), async {});
      let probe_next = probe.next_run().expect("probe timer must report next_run");
      assert!(probe_next < before_ms + 60_000, "leaked idle scheduler retained stale VirtualClock lead after round {round} (probe_next={probe_next}, before_ms={before_ms})");
      probe.cancel();
      wait_for_alive_tasks(&metrics, baseline, "driver exit after probe cancel").await;
    }
    let (tx, mut rx) = mpsc::unbounded_channel();
    let h_ok = timer.after_in(&root, ms(50), send_fut(tx, ()));
    adv(50).await;
    recv_tick(&mut rx, "normal after_in tick after concurrent disposal churn").await;
    assert!(!h_ok.is_active() && !h_ok.is_cancelled());
    assert_eq!(timer.active_count(), 0);
    wait_for_alive_tasks(&metrics, baseline, "driver exit after post-churn normal timer").await;
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn sole_unreachable_cron_eviction_wakes_driver_and_prunes_scheduler() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline = metrics.num_alive_tasks();
    let (root, timer) = (Context::new(), TimerService);
    let h_resume = timer.cron_in(&root, cron("0 0 0 29 2 *"), || async {});
    assert!(h_resume.is_active());
    assert_eq!(timer.active_count(), 1);
    wait_for_alive_tasks(&metrics, baseline + 1, "single driver alive for sole cron job").await;
    assert!(h_resume.pause());
    adv_s(10_000_000_000_000_000).await;
    assert!(h_resume.resume());
    assert!(!h_resume.is_active() && !h_resume.is_cancelled(), "unreachable cron must finish cleanly on resume");
    assert_eq!(h_resume.next_run(), None);
    assert_eq!(timer.active_count(), 0);
    assert!(timer.job(h_resume.id()).is_none() && timer.jobs().is_empty());
    wait_for_alive_tasks(&metrics, baseline, "driver exit after sole unreachable cron eviction on resume").await;
    let before_ms = cordis_core::now_epoch_ms() as i64;
    let (tx1, mut rx1) = mpsc::unbounded_channel();
    let h_fresh1 = timer.after_in(&root, ms(50), send_fut(tx1, ()));
    let next1 = h_fresh1.next_run().expect("fresh timer must report next_run");
    assert!(next1 < before_ms + 60_000, "leaked saturated Scheduler after resume eviction (next1={next1}, before_ms={before_ms})");
    adv(50).await;
    recv_tick(&mut rx1, "fresh timer after resume eviction").await;
    wait_for_alive_tasks(&metrics, baseline, "driver exit after fresh timer 1").await;
    let (entered, release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
    let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
    let h_complete = timer.cron_in(&root, cron("0 0 0 29 2 *"), move || {
      let (e, r) = (Arc::clone(&e_cl), Arc::clone(&r_cl));
      async move {
        e.notify_one();
        wait_notified_wall(&r, "sole unreachable cron callback release").await;
      }
    });
    assert!(h_complete.trigger());
    wait_notified(&entered, "sole unreachable cron callback entry").await;
    assert!(h_complete.is_running());
    adv_s(10_000_000_000_000_000).await;
    release.notify_one();
    yield_until(|| !h_complete.is_running(), "sole unreachable cron callback completion").await;
    assert!(!h_complete.is_active() && !h_complete.is_cancelled(), "unreachable cron must finish cleanly on completion");
    assert_eq!(timer.active_count(), 0);
    assert!(timer.job(h_complete.id()).is_none());
    wait_for_alive_tasks(&metrics, baseline, "driver exit after sole unreachable cron eviction on completion").await;
    let before_ms2 = cordis_core::now_epoch_ms() as i64;
    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let h_fresh2 = timer.after_in(&root, ms(50), send_fut(tx2, ()));
    let next2 = h_fresh2.next_run().expect("fresh timer 2 must report next_run");
    assert!(next2 < before_ms2 + 60_000, "leaked saturated Scheduler after completion eviction (next2={next2}, before_ms2={before_ms2})");
    adv(50).await;
    recv_tick(&mut rx2, "fresh timer after completion eviction").await;
    wait_for_alive_tasks(&metrics, baseline, "driver exit after fresh timer 2").await;
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn by_fiber_swap_remove_reindexing_under_out_of_order_cancellation() {
    let (root, timer) = (Context::new(), TimerService);
    let child_slot = Arc::new(Mutex::new(None::<Context>));
    let slot = Arc::clone(&child_slot);
    let child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *slot.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .unwrap();
    child.await_active().await.unwrap();
    let child_ctx = child_slot.lock().unwrap().clone().unwrap();
    let root_sentinel = timer.after_in(&root, secs(3600), async {});
    let permutations: &[(&str, &[usize])] = &[
      ("head-then-swapped-tail", &[0, 4, 1, 3, 2]),
      ("middle-out-swapped-chain", &[2, 4, 0, 3, 1]),
      ("tail-first-no-move", &[4, 3, 2, 1, 0]),
      ("head-first-repeated-swap", &[0, 1, 2, 3, 4]),
      ("alternating-ends", &[0, 4, 3, 1, 2]),
    ];
    for &(label, order) in permutations {
      let handles: Vec<TimerHandle> = (0..5)
        .map(|i| match i % 3 {
          0 => timer.after_in(&child_ctx, secs(3600), async {}),
          1 => timer.every_in(&child_ctx, secs(3600), || async {}),
          _ => timer.cron_in(&child_ctx, cron("0 0 0 1 1 *"), || async {}),
        })
        .collect();
      let mut alive: Vec<u64> = handles.iter().map(TimerHandle::id).collect();
      assert_eq!(timer.jobs_in(&child_ctx).into_iter().map(|h| h.id()).collect::<Vec<_>>(), alive, "{label}: initial jobs_in");
      assert_eq!(timer.active_count(), 6, "{label}: initial active_count");
      for &idx in order {
        let id = handles[idx].id();
        handles[idx].cancel();
        alive.retain(|&x| x != id);
        assert!(timer.job(id).is_none(), "{label}: cancelled job {id} must be evicted");
        assert_eq!(timer.jobs_in(&child_ctx).into_iter().map(|h| h.id()).collect::<Vec<_>>(), alive, "{label}: jobs_in after cancelling idx={idx}");
        assert_eq!(timer.active_count(), 1 + alive.len(), "{label}: active_count after cancelling idx={idx}");
        assert_eq!(timer.jobs_in(&root).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![root_sentinel.id()], "{label}: root sentinel preserved");
      }
      assert!(timer.jobs_in(&child_ctx).is_empty(), "{label}: fiber list must be empty");
    }
    let h_re1 = timer.after_in(&child_ctx, secs(3600), async {});
    let h_re2 = timer.after_in(&child_ctx, secs(3600), async {});
    let h_re3 = timer.after_in(&child_ctx, secs(3600), async {});
    h_re1.cancel(); // swaps h_re3 into slot 0
    assert_eq!(timer.jobs_in(&child_ctx).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_re2.id(), h_re3.id()]);
    child.dispose().await.unwrap();
    assert!(h_re2.is_cancelled() && h_re3.is_cancelled(), "re-subscribed fiber must cancel remaining jobs on dispose");
    assert!(timer.jobs_in(&child_ctx).is_empty());
    assert_eq!(timer.active_count(), 1);
    root_sentinel.cancel();
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn restarted_fiber_preserves_new_generation_timers_and_isolates_jobs_in() {
    let (root, timer) = (Context::new(), TimerService);
    type GenRecord = (Context, TimerHandle, TimerHandle);
    let gens = Arc::new(Mutex::new(Vec::<GenRecord>::new()));
    let (tx, mut rx) = mpsc::unbounded_channel::<u64>();
    let (gens_cl, tx_cl) = (Arc::clone(&gens), tx.clone());
    let child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        let gen_id = ctx.generation();
        let (tx_after, tx_every) = (tx_cl.clone(), tx_cl.clone());
        let h_after = TimerService.after_in(&ctx, ms(40), async move {
          let _ = tx_after.send(gen_id * 10 + 1);
        });
        let h_every = TimerService.every_in(&ctx, ms(60), send_cb(&tx_every, gen_id * 10 + 2));
        gens_cl.lock().unwrap().push((ctx, h_after, h_every));
        Ok(EffectOutput::None)
      })
      .unwrap();
    child.await_active().await.unwrap();
    let (ctx1, h1_after, h1_every) = gens.lock().unwrap()[0].clone();
    assert!(h1_after.is_active() && h1_every.is_active());
    assert_eq!(timer.jobs_in(&ctx1).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h1_after.id(), h1_every.id()]);
    child.restart().unwrap();
    child.await_active().await.unwrap();
    let (ctx2, h2_after, h2_every) = gens.lock().unwrap()[1].clone();
    assert_ne!(ctx1.generation(), ctx2.generation());
    assert!(h1_after.is_cancelled() && !h1_after.is_active() && h1_every.is_cancelled() && !h1_every.is_active());
    assert!(timer.jobs_in(&ctx1).is_empty(), "stale generation context must not observe restarted fiber's live timers");
    assert!(h2_after.is_active() && !h2_after.is_cancelled() && h2_every.is_active() && !h2_every.is_cancelled());
    assert_eq!(timer.jobs_in(&ctx2).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h2_after.id(), h2_every.id()]);
    assert_eq!(timer.active_count(), 2);
    adv(40).await;
    assert_eq!(recv_tick(&mut rx, "gen2 after_in tick").await, ctx2.generation() * 10 + 1);
    adv(20).await;
    assert_eq!(recv_tick(&mut rx, "gen2 every_in tick").await, ctx2.generation() * 10 + 2);
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "cancelled gen1 timers must never fire");
    child.dispose().await.unwrap();
    assert!(h2_every.is_cancelled() && !h2_every.is_active() && timer.jobs_in(&ctx2).is_empty());
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn restarted_fiber_overlapping_old_generation_abort_preserves_live_timers() {
    let rt_handle = tokio::runtime::Handle::current();
    let (root, timer) = (Context::new(), TimerService);
    type GenSlot = (Context, TimerHandle, TimerHandle, Arc<AtomicUsize>);
    let current_gen = Arc::new(Mutex::new(None::<GenSlot>));
    let gen_slot = Arc::clone(&current_gen);
    let child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        let ticks = Arc::new(AtomicUsize::new(0));
        let t = Arc::clone(&ticks);
        let h_after = TimerService.after_in(&ctx, secs(3600), async {});
        let h_every = TimerService.every_in(&ctx, secs(3600), move || {
          let t = Arc::clone(&t);
          async move {
            t.fetch_add(1, Ordering::AcqRel);
          }
        });
        *gen_slot.lock().unwrap() = Some((ctx, h_after, h_every, ticks));
        Ok(EffectOutput::None)
      })
      .unwrap();
    child.await_active().await.unwrap();
    for round in 0..64usize {
      let (old_ctx, old_after, old_every, _) = current_gen.lock().unwrap().clone().expect("active generation slot");
      let old_gen = old_ctx.generation();
      let gate = Arc::new(std::sync::Barrier::new(2));
      let (g_race, race_handle, stale_ctx) = (Arc::clone(&gate), rt_handle.clone(), old_ctx.clone());
      let racer = std::thread::spawn(move || {
        let _enter = race_handle.enter();
        g_race.wait();
        let mut raced = Vec::with_capacity(8);
        for i in 0..8usize {
          let h = if i % 2 == 0 { TimerService.after_in(&stale_ctx, secs(3600), async {}) } else { TimerService.every_in(&stale_ctx, secs(3600), || async {}) };
          raced.push(h);
        }
        raced
      });
      gate.wait();
      child.restart().unwrap();
      child.await_active().await.unwrap();
      let raced_handles = racer.join().expect("racer thread must not panic");
      let (new_ctx, new_after, new_every, new_ticks) = current_gen.lock().unwrap().clone().expect("restarted generation slot");
      assert!(new_ctx.generation() > old_gen, "restart must advance fiber generation (round {round})");
      assert!(old_after.is_cancelled() && !old_after.is_active(), "old after timer must be cancelled (round {round})");
      assert!(old_every.is_cancelled() && !old_every.is_active(), "old every timer must be cancelled (round {round})");
      for h in &raced_handles {
        assert!(h.is_cancelled() && !h.is_active(), "raced stale-generation timer must be cancelled (round {round})");
        assert!(timer.job(h.id()).is_none(), "raced stale-generation timer must be evicted (round {round})");
      }
      assert!(timer.jobs_in(&old_ctx).is_empty(), "old generation must have no remaining jobs (round {round})");
      assert!(new_after.is_active() && !new_after.is_cancelled(), "new after timer must stay active (round {round})");
      assert!(new_every.is_active() && !new_every.is_cancelled(), "new every timer must stay active (round {round})");
      assert_eq!(timer.jobs_in(&new_ctx).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![new_after.id(), new_every.id()], "new generation jobs_in mismatch (round {round})");
      assert_eq!(timer.active_count(), 2, "only the 2 new-generation timers must remain active (round {round})");
      assert!(new_every.trigger(), "new generation repeating timer must remain triggerable (round {round})");
      yield_until(|| new_ticks.load(Ordering::Acquire) >= 1 && !new_every.is_running(), "restarted generation triggered callback completion").await;
    }
    let (final_ctx, final_after, final_every, _) = current_gen.lock().unwrap().clone().expect("final generation slot");
    child.dispose().await.unwrap();
    assert!(final_after.is_cancelled() && final_every.is_cancelled() && timer.jobs_in(&final_ctx).is_empty());
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[test]
  fn schedule_in_validates_window_and_runtime_availability() {
    let (root, timer) = (Context::new(), TimerService);
    let bad_window = opts().with_name("bad-win").with_start_at_ms(2_000).with_end_at_ms(1_000);
    let err = timer.schedule_in(&root, TimerSchedule::Every(ms(50)), bad_window, || async {}).unwrap_err();
    assert_eq!(err, ScheduleError::InvalidWindow);
    assert!(!err.to_string().is_empty());
    let err = timer.schedule_in(&root, TimerSchedule::After(ms(10)), opts().with_name("no-rt"), || async {}).unwrap_err();
    assert_eq!(err, ScheduleError::RuntimeUnavailable);
  }

  #[tokio::test(start_paused = true)]
  async fn named_timers_lookup_duplicate_rejection_cancel_completion_and_fiber_disposal() {
    let (root, timer) = (Context::new(), TimerService);
    let ticks = Arc::new(AtomicUsize::new(0));
    let t1 = Arc::clone(&ticks);
    let h1 = timer.schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_name("sync-job"), inc_cb(&t1)).unwrap();
    assert_eq!(h1.name(), Some("sync-job"));
    assert!(timer.has_job("sync-job"));
    assert_eq!(timer.job_by_name("sync-job").unwrap().id(), h1.id());
    assert!(!timer.has_job("missing"));
    assert!(timer.job_by_name("missing").is_none());
    let dup_err = timer.schedule_in(&root, TimerSchedule::Every(ms(10)), opts().with_name("sync-job"), || async {}).unwrap_err();
    assert_eq!(dup_err, ScheduleError::DuplicateName);
    assert!(h1.is_active());
    assert_eq!(timer.job_by_name("sync-job").unwrap().id(), h1.id());
    // 2. cancel_by_name evicts name immediately and allows reuse.
    assert!(timer.cancel_by_name("sync-job"));
    assert!(!timer.cancel_by_name("sync-job"));
    assert!(h1.is_cancelled() && !h1.is_active());
    assert!(!timer.has_job("sync-job"));
    assert!(timer.job_by_name("sync-job").is_none());
    let (done_tx, mut done_rx) = mpsc::unbounded_channel();
    let h2 = timer.schedule_in(&root, TimerSchedule::After(ms(25)), opts().with_name("sync-job"), send_cb(&done_tx, ())).unwrap();
    assert_ne!(h2.id(), h1.id());
    assert!(timer.has_job("sync-job"));
    adv(25).await;
    recv_tick(&mut done_rx, "named after_in completion").await;
    yield_until(|| !h2.is_active() && !timer.has_job("sync-job"), "named oneshot eviction").await;
    assert!(!h2.is_cancelled());
    let (child, cctx) = spawn_child_ctx(&root).await;
    let h_child = timer.schedule_in(&cctx, TimerSchedule::Every(secs(10)), opts().with_name("child-job"), || async {}).unwrap();
    assert!(timer.has_job("child-job"));
    child.dispose().await.unwrap();
    assert!(h_child.is_cancelled());
    assert!(!timer.has_job("child-job"));
    let stale_err = timer.schedule_in(&cctx, TimerSchedule::After(ms(10)), opts().with_name("child-job"), || async {}).unwrap_err();
    assert_eq!(stale_err, ScheduleError::InactiveContext);
    let h_reused = timer.schedule_in(&root, TimerSchedule::Every(secs(10)), opts().with_name("child-job"), || async {}).unwrap();
    assert!(timer.has_job("child-job"));
    h_reused.cancel();
    assert!(!timer.has_job("child-job"));
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn execution_bounds_max_runs_start_at_end_at_and_next_runs() {
    let (root, timer) = (Context::new(), TimerService);
    let zero_fired = Arc::new(AtomicUsize::new(0));
    let zf = Arc::clone(&zero_fired);
    let h_zero = timer.schedule_in(&root, TimerSchedule::Every(ms(10)), opts().with_name("zero-runs").with_max_runs(0), inc_cb(&zf)).unwrap();
    assert!(!h_zero.is_active() && !h_zero.is_cancelled());
    assert_eq!((h_zero.max_runs(), h_zero.next_run()), (Some(0), None));
    assert!(h_zero.next_runs(5).is_empty());
    assert!(!timer.has_job("zero-runs"));
    adv(50).await;
    assert_eq!(zero_fired.load(Ordering::SeqCst), 0);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let h_cap = timer.schedule_in(&root, TimerSchedule::Every(ms(20)), opts().with_name("capped").with_max_runs(3), send_cb(&tx, ())).unwrap();
    assert_eq!((h_cap.max_runs(), h_cap.next_runs(10).len()), (Some(3), 3));
    for expected in 1..=3u64 {
      adv(20).await;
      recv_tick(&mut rx, "capped every tick").await;
      assert_eq!(h_cap.runs(), expected);
      if expected < 3 {
        yield_until(|| !h_cap.is_running(), "capped callback settle").await;
        assert_eq!(h_cap.next_runs(10).len(), (3 - expected) as usize);
      }
    }
    yield_until(|| !h_cap.is_active() && !timer.has_job("capped"), "capped auto-finish and eviction").await;
    assert!(!h_cap.is_cancelled());
    assert_eq!(h_cap.next_run(), None);
    assert!(h_cap.next_runs(5).is_empty() && !h_cap.trigger());
    adv(100).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    let base_ms = clock_now_ms(&root, &timer);
    let start_ms = base_ms + 200;
    let end_ms = base_ms + 300;
    let (w_tx, mut w_rx) = mpsc::unbounded_channel();
    let h_win = timer.schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_name("windowed").with_start_at_ms(start_ms).with_end_at_ms(end_ms), send_cb(&w_tx, ())).unwrap();
    assert_eq!((h_win.start_at(), h_win.end_at(), h_win.next_run()), (Some(start_ms), Some(end_ms), Some(start_ms)));
    assert_eq!(h_win.next_runs(10), vec![start_ms, start_ms + 50, start_ms + 100]);
    adv(199).await;
    assert_eq!(w_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(h_win.runs(), 0);
    adv(1).await;
    recv_tick(&mut w_rx, "windowed first tick at start_at").await;
    adv(50).await;
    recv_tick(&mut w_rx, "windowed second tick").await;
    adv(50).await;
    recv_tick(&mut w_rx, "windowed third tick at end_at").await;
    yield_until(|| !h_win.is_active() && !timer.has_job("windowed"), "windowed auto-stop after end_at").await;
    assert_eq!((h_win.runs(), h_win.next_run()), (3, None));
    assert!(h_win.next_runs(5).is_empty());
    adv(200).await;
    assert_eq!(w_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    let now_ms = clock_now_ms(&root, &timer);
    let aligned_start = ((now_ms / 1_000) + 5) * 1_000;
    let aligned_end = aligned_start + 3_000;
    let (c_tx, mut c_rx) = mpsc::unbounded_channel();
    let h_cron = timer
      .schedule_in(&root, TimerSchedule::Cron(cron("* * * * * *")), opts().with_name("bounded-cron").with_start_at_ms(aligned_start).with_end_at_ms(aligned_end).with_max_runs(2), send_cb(&c_tx, ()))
      .unwrap();
    assert_eq!(h_cron.next_runs(10), vec![aligned_start, aligned_start + 1_000]);
    let wait_ms = (aligned_start - now_ms).max(1) as u64;
    if wait_ms > 1 {
      adv(wait_ms - 1).await;
      assert_eq!(c_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    }
    adv(1).await;
    recv_tick(&mut c_rx, "bounded cron tick 1").await;
    adv_s(1).await;
    recv_tick(&mut c_rx, "bounded cron tick 2").await;
    yield_until(|| !h_cron.is_active() && !timer.has_job("bounded-cron"), "bounded cron auto-finish").await;
    assert_eq!((h_cron.runs(), h_cron.next_run()), (2, None));
    let h_past = timer.schedule_in(&root, TimerSchedule::After(secs(10)), opts().with_name("past-after").with_end_at_ms(now_ms + 1_000), || async {}).unwrap();
    assert!(!h_past.is_active() && !h_past.is_cancelled());
    assert_eq!(h_past.next_run(), None);
    assert!(!timer.has_job("past-after"));
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn reschedule_in_place_idle_paused_running_and_unsupported() {
    let (root, timer) = (Context::new(), TimerService);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let h = timer.schedule_in(&root, TimerSchedule::Every(ms(500)), opts().with_name("adaptive"), send_cb(&tx, ())).unwrap();
    let orig_id = h.id();
    adv(10).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    h.reschedule(TimerSchedule::Every(ms(25))).unwrap();
    assert_eq!(h.id(), orig_id);
    assert_eq!(h.name(), Some("adaptive"));
    assert_eq!((h.runs(), h.kind()), (0, Some(TimerKind::Every)));
    adv(24).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    recv_tick(&mut rx, "rescheduled faster every tick 1").await;
    assert_eq!(h.runs(), 1);
    assert_eq!(timer.reschedule_by_name("nonexistent", TimerSchedule::Every(ms(10))), Ok(false));
    assert_eq!(timer.reschedule_by_name("adaptive", TimerSchedule::Cron(cron("* * * * * *"))), Ok(true));
    assert_eq!(h.id(), orig_id);
    assert_eq!(h.name(), Some("adaptive"));
    assert_eq!((h.runs(), h.kind()), (1, Some(TimerKind::Cron)));
    assert!(h.next_run().is_some());
    adv_s(1).await;
    recv_tick(&mut rx, "rescheduled cron tick").await;
    assert_eq!(h.runs(), 2);
    assert!(h.pause() && h.is_paused());
    h.reschedule(TimerSchedule::Every(ms(40))).unwrap();
    assert!(h.is_paused());
    assert_eq!((h.kind(), h.next_run()), (Some(TimerKind::Every), None));
    adv(200).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(h.runs(), 2);
    assert!(h.resume());
    adv(39).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    recv_tick(&mut rx, "resumed rescheduled every tick").await;
    assert_eq!(h.runs(), 3);
    h.cancel();
    let (started_tx, mut started_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let (release_rx, in_flight, max_in_flight) = (Arc::new(Mutex::new(Some(release_rx))), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (inf_c, max_c) = (Arc::clone(&in_flight), Arc::clone(&max_in_flight));
    let h_run = timer
      .schedule_in(&root, TimerSchedule::Every(ms(500)), opts().with_name("in-flight-resched"), move || {
        let (started_tx, release_rx) = (started_tx.clone(), Arc::clone(&release_rx));
        let (inf_c, max_c) = (Arc::clone(&inf_c), Arc::clone(&max_c));
        async move {
          let cur = inf_c.fetch_add(1, Ordering::SeqCst) + 1;
          max_c.fetch_max(cur, Ordering::SeqCst);
          let _ = started_tx.send(());
          let gate = release_rx.lock().unwrap().take();
          if let Some(rx) = gate {
            let _ = recv_oneshot(rx, "in-flight reschedule callback release").await;
          }
          inf_c.fetch_sub(1, Ordering::SeqCst);
        }
      })
      .unwrap();
    let run_id = h_run.id();
    adv(500).await;
    recv_tick(&mut started_rx, "first running callback start").await;
    assert!(h_run.is_running());
    assert_eq!(h_run.runs(), 1);
    h_run.reschedule(TimerSchedule::Every(ms(30))).unwrap();
    assert_eq!((h_run.id(), h_run.runs()), (run_id, 1));
    adv(100).await;
    assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);
    let _ = release_tx.send(());
    yield_until(|| !h_run.is_running(), "first callback completion after release").await;
    adv(29).await;
    assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    recv_tick(&mut started_rx, "post-completion rescheduled tick").await;
    assert_eq!((h_run.runs(), max_in_flight.load(Ordering::SeqCst)), (2, 1));
    assert_eq!(h_run.reschedule(TimerSchedule::After(ms(10))), Err(ScheduleError::UnsupportedReschedule));
    h_run.cancel();
    assert_eq!(h_run.reschedule(TimerSchedule::Every(ms(10))), Err(ScheduleError::UnsupportedReschedule));
    let (aft_start_tx, mut aft_start_rx) = mpsc::unbounded_channel();
    let (aft_rel_tx, aft_rel_rx) = oneshot::channel::<()>();
    let aft_rel_rx = Arc::new(Mutex::new(Some(aft_rel_rx)));
    let h_after = timer
      .schedule_in(&root, TimerSchedule::After(ms(20)), opts().with_name("oneshot-resched"), move || {
        let (tx, rx) = (aft_start_tx.clone(), Arc::clone(&aft_rel_rx));
        async move {
          let _ = tx.send(());
          let gate = rx.lock().unwrap().take();
          if let Some(rx) = gate {
            let _ = recv_oneshot(rx, "oneshot reschedule callback release").await;
          }
        }
      })
      .unwrap();
    assert_eq!(h_after.reschedule(TimerSchedule::Every(ms(10))), Err(ScheduleError::UnsupportedReschedule));
    adv(20).await;
    recv_tick(&mut aft_start_rx, "oneshot running start").await;
    assert!(h_after.is_running());
    assert_eq!(h_after.reschedule(TimerSchedule::After(ms(50))), Err(ScheduleError::UnsupportedReschedule));
    let _ = aft_rel_tx.send(());
    yield_until(|| !h_after.is_active(), "oneshot completion").await;
    assert_eq!(h_after.reschedule(TimerSchedule::After(ms(50))), Err(ScheduleError::UnsupportedReschedule));
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn slab_slot_reuse_after_cancel_does_not_fire_prematurely() {
    const SLOT_MASK: u64 = (1u64 << 24) - 1;
    let (root, timer) = (Context::new(), TimerService);
    let sentinel = timer.after_in(&root, secs(3600), async {});
    let h_short = timer.after_in(&root, ms(50), async {});
    let short_slot = h_short.id() & SLOT_MASK;
    h_short.cancel();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let h_long = timer.after_in(&root, ms(500), send_fut(tx, ()));
    assert_eq!(h_long.id() & SLOT_MASK, short_slot, "long timer must reuse cancelled short timer's slab slot");
    adv(50).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "reused slot must not fire at cancelled short timer's 50ms deadline");
    assert!(h_long.is_active());
    adv(449).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "reused slot must not fire before its own 500ms deadline");
    adv(1).await;
    recv_tick(&mut rx, "long timer on reused slot").await;
    assert!(!h_long.is_active() && !h_long.is_cancelled());
    sentinel.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn slab_slot_reuse_after_cancel_fiber_does_not_fire_prematurely() {
    const SLOT_MASK: u64 = (1u64 << 24) - 1;
    let (root, timer) = (Context::new(), TimerService);
    let sentinel = timer.after_in(&root, secs(3600), async {});
    let child_slot = Arc::new(Mutex::new(None::<Context>));
    let slot_ref = Arc::clone(&child_slot);
    let child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *slot_ref.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .unwrap();
    child.await_active().await.unwrap();
    let child_ctx = child_slot.lock().unwrap().clone().unwrap();
    let h_child = timer.after_in(&child_ctx, ms(50), async {});
    let recycled_slot = h_child.id() & SLOT_MASK;
    let recycled_shard = (h_child.id() >> 24) & 31;
    child.dispose().await.unwrap();
    assert!(h_child.is_cancelled());
    let mut same_shard_ctx = None;
    let mut extra_children = Vec::new();
    for _ in 0..64 {
      let (c, ctx) = spawn_child_ctx(&root).await;
      let probe = timer.after_in(&ctx, secs(3600), async {});
      let shard = (probe.id() >> 24) & 31;
      probe.cancel();
      if shard == recycled_shard {
        same_shard_ctx = Some((c, ctx));
        break;
      }
      extra_children.push(c);
    }
    let (same_child, reuse_ctx) = same_shard_ctx.expect("expected a child fiber mapping to the same shard");
    let (tx, mut rx) = mpsc::unbounded_channel();
    let h_long = timer.after_in(&reuse_ctx, ms(500), send_fut(tx, ()));
    assert_eq!(h_long.id() & SLOT_MASK, recycled_slot, "new timer must reuse cancel_fiber-evicted slab slot");
    adv(50).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "reused slot from cancel_fiber must not fire at 50ms");
    adv(449).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "reused slot from cancel_fiber must not fire before 500ms");
    adv(1).await;
    recv_tick(&mut rx, "long timer on cancel_fiber reused slot").await;
    same_child.dispose().await.unwrap();
    for c in extra_children {
      c.dispose().await.unwrap();
    }
    sentinel.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn heap_compact_marked_drops_fiber_entries_and_preserves_reused_slot() {
    const SLOT_MASK: u64 = (1u64 << 24) - 1;
    let root = Context::new();
    let (child, child_ctx) = spawn_child_ctx(&root).await;
    let timer = TimerService;
    let sentinel = timer.after_in(&root, secs(3600), async {});
    let cancelled_hits = Arc::new(AtomicUsize::new(0));
    let mut child_slots = Vec::with_capacity(100);
    for _ in 0..100 {
      let ch = Arc::clone(&cancelled_hits);
      let h = timer.after_in(&child_ctx, ms(100), inc_fut(ch));
      child_slots.push(h.id() & SLOT_MASK);
    }
    child.dispose().await.unwrap();
    assert_eq!(timer.active_count(), 1);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let h_live = timer.after_in(&root, ms(500), send_fut(tx, ()));
    assert!(child_slots.contains(&(h_live.id() & SLOT_MASK)), "live timer must reuse a slab slot freed by cancel_fiber");
    adv(100).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "heap_compact_marked must have dropped disposed 100ms entries on reused slot");
    assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
    adv(399).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "h_live must not fire before 500ms");
    adv(1).await;
    recv_tick(&mut rx, "live 500ms timer after heap_compact_marked").await;
    assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
    sentinel.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn misfire_policies_every_delay_skip_burst_and_fire_once_now() {
    let (root, timer) = (Context::new(), TimerService);
    let schedule_slow_first = |opts: JobOptions| {
      let (tx, rx) = mpsc::unbounded_channel::<u64>();
      let n = Arc::new(AtomicUsize::new(0));
      let n_cl = Arc::clone(&n);
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(100)), opts, move || {
          let idx = n_cl.fetch_add(1, Ordering::SeqCst) + 1;
          let tx = tx.clone();
          async move {
            let _ = tx.send(idx as u64);
            if idx == 1 {
              tokio::time::sleep(ms(250)).await;
            }
          }
        })
        .unwrap();
      (h, rx)
    };
    let (h_delay, mut rx_delay) = schedule_slow_first(opts().with_misfire(MisfirePolicy::Delay));
    assert_eq!((h_delay.misfire(), h_delay.run_timeout(), h_delay.jitter()), (Some(MisfirePolicy::Delay), None, None));
    adv(100).await;
    assert_eq!(recv_tick(&mut rx_delay, "delay tick 1").await, 1);
    adv(250).await;
    yield_until(|| !h_delay.is_running(), "delay tick 1 finish").await;
    adv(99).await;
    assert_eq!(rx_delay.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    assert_eq!(recv_tick(&mut rx_delay, "delay tick 2").await, 2);
    h_delay.cancel();
    let (h_skip, mut rx_skip) = schedule_slow_first(opts().with_misfire(MisfirePolicy::Skip));
    assert_eq!(h_skip.misfire(), Some(MisfirePolicy::Skip));
    adv(100).await;
    assert_eq!(recv_tick(&mut rx_skip, "skip tick 1").await, 1);
    adv(250).await;
    yield_until(|| !h_skip.is_running(), "skip tick 1 finish").await;
    adv(49).await;
    assert_eq!(rx_skip.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    assert_eq!(recv_tick(&mut rx_skip, "skip tick 2 aligned to grid").await, 2);
    h_skip.cancel();
    let (h_burst, mut rx_burst) = schedule_slow_first(opts().with_misfire(MisfirePolicy::Burst));
    adv(100).await;
    assert_eq!(recv_tick(&mut rx_burst, "burst tick 1").await, 1);
    adv(250).await;
    assert_eq!(recv_tick(&mut rx_burst, "burst catch-up tick 2").await, 2);
    assert_eq!(recv_tick(&mut rx_burst, "burst catch-up tick 3").await, 3);
    yield_until(|| !h_burst.is_running(), "burst catch-up settle").await;
    assert_eq!(rx_burst.try_recv(), Err(mpsc::error::TryRecvError::Empty), "burst must not overshoot past caught-up grid");
    adv(49).await;
    assert_eq!(rx_burst.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    assert_eq!(recv_tick(&mut rx_burst, "burst resumed grid tick 4").await, 4);
    h_burst.cancel();
    let (h_burst_cap, mut rx_burst_cap) = schedule_slow_first(opts().with_misfire(MisfirePolicy::Burst).with_max_runs(2));
    adv(100).await;
    assert_eq!(recv_tick(&mut rx_burst_cap, "burst max_runs tick 1").await, 1);
    adv(250).await;
    assert_eq!(recv_tick(&mut rx_burst_cap, "burst max_runs tick 2").await, 2);
    yield_until(|| !h_burst_cap.is_active(), "burst max_runs auto-finish").await;
    assert_eq!(rx_burst_cap.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
    assert_eq!(h_burst_cap.runs(), 2);
    let (h_once, mut rx_once) = schedule_slow_first(opts().with_misfire(MisfirePolicy::FireOnceNow));
    adv(100).await;
    assert_eq!(recv_tick(&mut rx_once, "fire_once_now tick 1").await, 1);
    adv(250).await;
    assert_eq!(recv_tick(&mut rx_once, "fire_once_now catch-up tick 2").await, 2);
    yield_until(|| !h_once.is_running(), "fire_once_now catch-up settle").await;
    assert_eq!(rx_once.try_recv(), Err(mpsc::error::TryRecvError::Empty), "fire_once_now must fire only one catch-up tick");
    adv(99).await;
    assert_eq!(rx_once.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    assert_eq!(recv_tick(&mut rx_once, "fire_once_now resumed tick 3").await, 3);
    h_once.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn misfire_policies_cron_delay_skip_burst_and_fire_once_now() {
    let (root, timer) = (Context::new(), TimerService);
    let every_sec = cron("* * * * * *");
    let schedule_slow_cron = |opts: JobOptions| {
      let (tx, rx) = mpsc::unbounded_channel::<u64>();
      let n = Arc::new(AtomicUsize::new(0));
      let n_cl = Arc::clone(&n);
      let h = timer
        .schedule_in(&root, TimerSchedule::Cron(every_sec.clone()), opts, move || {
          let idx = n_cl.fetch_add(1, Ordering::SeqCst) + 1;
          let tx = tx.clone();
          async move {
            let _ = tx.send(idx as u64);
            if idx == 1 {
              tokio::time::sleep(ms(3500)).await;
            }
          }
        })
        .unwrap();
      (h, rx)
    };
    let advance_to_first = |h: &TimerHandle| {
      let first = h.next_run().expect("cron next_run");
      let probe = timer.after_in(&root, Duration::ZERO, async {});
      let now_ms = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
      probe.cancel();
      ms(first.saturating_sub(now_ms).max(1) as u64)
    };
    for policy in [MisfirePolicy::Skip, MisfirePolicy::Delay] {
      let (h, mut rx) = schedule_slow_cron(opts().with_misfire(policy));
      tokio::time::advance(advance_to_first(&h)).await;
      assert_eq!(recv_tick(&mut rx, "cron skip/delay tick 1").await, 1);
      adv(3500).await;
      yield_until(|| !h.is_running(), "cron skip/delay tick 1 finish").await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      adv(499).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      adv(1).await;
      assert_eq!(recv_tick(&mut rx, "cron skip/delay next boundary tick 2").await, 2);
      h.cancel();
    }
    let (h_burst, mut rx_burst) = schedule_slow_cron(opts().with_misfire(MisfirePolicy::Burst));
    tokio::time::advance(advance_to_first(&h_burst)).await;
    assert_eq!(recv_tick(&mut rx_burst, "cron burst tick 1").await, 1);
    adv(3500).await;
    assert_eq!(recv_tick(&mut rx_burst, "cron burst catch-up 2").await, 2);
    assert_eq!(recv_tick(&mut rx_burst, "cron burst catch-up 3").await, 3);
    assert_eq!(recv_tick(&mut rx_burst, "cron burst catch-up 4").await, 4);
    yield_until(|| !h_burst.is_running(), "cron burst catch-up settle").await;
    assert_eq!(rx_burst.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(499).await;
    assert_eq!(rx_burst.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    assert_eq!(recv_tick(&mut rx_burst, "cron burst resumed tick 5").await, 5);
    h_burst.cancel();
    let (h_once, mut rx_once) = schedule_slow_cron(opts().with_misfire(MisfirePolicy::FireOnceNow));
    tokio::time::advance(advance_to_first(&h_once)).await;
    assert_eq!(recv_tick(&mut rx_once, "cron fire_once_now tick 1").await, 1);
    adv(3500).await;
    assert_eq!(recv_tick(&mut rx_once, "cron fire_once_now catch-up 2").await, 2);
    yield_until(|| !h_once.is_running(), "cron fire_once_now settle").await;
    assert_eq!(rx_once.try_recv(), Err(mpsc::error::TryRecvError::Empty), "cron FireOnceNow must fire only one catch-up tick");
    adv(499).await;
    assert_eq!(rx_once.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    assert_eq!(recv_tick(&mut rx_once, "cron fire_once_now resumed tick 3").await, 3);
    h_once.cancel();
    let probe = timer.after_in(&root, Duration::ZERO, async {});
    let now_ms = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
    probe.cancel();
    let end_ms = ((now_ms / 1_000) + 2) * 1_000;
    let (h_end, mut rx_end) = schedule_slow_cron(opts().with_misfire(MisfirePolicy::FireOnceNow).with_end_at_ms(end_ms));
    tokio::time::advance(advance_to_first(&h_end)).await;
    assert_eq!(recv_tick(&mut rx_end, "cron end_at tick 1").await, 1);
    adv(3500).await;
    yield_until(|| !h_end.is_active(), "cron end_at eviction").await;
    assert_eq!(rx_end.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
    assert_eq!(h_end.runs(), 1);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn run_timeout_validation_and_recovery_for_every_cron_and_after() {
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
      fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
      }
    }
    let (root, timer) = (Context::new(), TimerService);
    let err = timer.schedule_in(&root, TimerSchedule::After(ms(10)), opts().with_run_timeout(Duration::ZERO), || async {}).unwrap_err();
    assert_eq!(err, ScheduleError::InvalidTimeout);
    assert!(!err.to_string().is_empty());
    let (err_tx, mut err_rx) = mpsc::unbounded_channel::<CoreError>();
    let _err_sub = root
      .on_error(move |rep| {
        let _ = err_tx.send(rep.error.clone());
        Ok(())
      })
      .unwrap();
    let (every_dropped, every_calls) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<usize>();
    let (ed, ec) = (Arc::clone(&every_dropped), Arc::clone(&every_calls));
    let h_every = timer
      .schedule_in(&root, TimerSchedule::Every(ms(100)), opts().with_name("hung-every").with_run_timeout(ms(30)), move || {
        let n = ec.fetch_add(1, Ordering::SeqCst) + 1;
        let (ed, tx) = (Arc::clone(&ed), ev_tx.clone());
        async move {
          let _ = tx.send(n);
          if n == 1 {
            let _flag = DropFlag(ed);
            std::future::pending::<()>().await;
          }
        }
      })
      .unwrap();
    assert_eq!(h_every.run_timeout(), Some(ms(30)));
    adv(100).await;
    assert_eq!(recv_tick(&mut ev_rx, "every tick 1 start").await, 1);
    assert!(h_every.is_running());
    adv(30).await;
    let timeout_err = recv_tick(&mut err_rx, "every timeout error").await;
    assert_eq!(timeout_err, CoreError::Timeout { component: Some("hung-every".into()), phase: "timer every".into(), timeout_ms: Some(30) });
    yield_until(|| !h_every.is_running(), "every timeout clear FLAG_RUNNING").await;
    assert!(every_dropped.load(Ordering::SeqCst), "timed-out Every future must be dropped");
    assert!(h_every.is_active());
    adv(100).await;
    assert_eq!(recv_tick(&mut ev_rx, "every tick 2 recovery").await, 2);
    h_every.cancel();
    let (cron_dropped, cron_calls) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let (cr_tx, mut cr_rx) = mpsc::unbounded_channel::<usize>();
    let (cd, cc) = (Arc::clone(&cron_dropped), Arc::clone(&cron_calls));
    let h_cron = timer
      .schedule_in(&root, TimerSchedule::Cron(cron("* * * * * *")), opts().with_name("hung-cron").with_run_timeout(ms(50)), move || {
        let n = cc.fetch_add(1, Ordering::SeqCst) + 1;
        let (cd, tx) = (Arc::clone(&cd), cr_tx.clone());
        async move {
          let _ = tx.send(n);
          if n == 1 {
            let _flag = DropFlag(cd);
            std::future::pending::<()>().await;
          }
        }
      })
      .unwrap();
    let first = h_cron.next_run().expect("cron next_run");
    let probe = timer.after_in(&root, Duration::ZERO, async {});
    let now_ms = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
    probe.cancel();
    tokio::time::advance(ms(first.saturating_sub(now_ms).max(1) as u64)).await;
    assert_eq!(recv_tick(&mut cr_rx, "cron tick 1 start").await, 1);
    adv(50).await;
    let cron_err = recv_tick(&mut err_rx, "cron timeout error").await;
    assert_eq!(cron_err, CoreError::Timeout { component: Some("hung-cron".into()), phase: "timer cron".into(), timeout_ms: Some(50) });
    yield_until(|| !h_cron.is_running(), "cron timeout clear FLAG_RUNNING").await;
    assert!(cron_dropped.load(Ordering::SeqCst), "timed-out Cron future must be dropped");
    assert!(h_cron.is_active());
    adv(950).await;
    assert_eq!(recv_tick(&mut cr_rx, "cron tick 2 recovery").await, 2);
    h_cron.cancel();
    let after_dropped = Arc::new(AtomicBool::new(false));
    let ad = Arc::clone(&after_dropped);
    let (af_tx, mut af_rx) = mpsc::unbounded_channel::<()>();
    let h_after = timer
      .schedule_in(&root, TimerSchedule::After(ms(20)), opts().with_name("hung-after").with_run_timeout(ms(30)), move || {
        let (ad, tx) = (Arc::clone(&ad), af_tx.clone());
        async move {
          let _ = tx.send(());
          let _flag = DropFlag(ad);
          std::future::pending::<()>().await;
        }
      })
      .unwrap();
    adv(20).await;
    recv_tick(&mut af_rx, "after tick start").await;
    assert!(h_after.is_running());
    adv(30).await;
    let after_err = recv_tick(&mut err_rx, "after timeout error").await;
    assert_eq!(after_err, CoreError::Timeout { component: Some("hung-after".into()), phase: "timer after".into(), timeout_ms: Some(30) });
    yield_until(|| !h_after.is_active() && !h_after.is_running(), "after timeout eviction").await;
    assert!(after_dropped.load(Ordering::SeqCst), "timed-out After future must be dropped");
    assert!(timer.job(h_after.id()).is_none());
    assert!(!timer.has_job("hung-after"));
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn jitter_is_bounded_distinct_across_jobs_and_drift_free() {
    let (root, timer) = (Context::new(), TimerService);
    let base = tokio::time::Instant::now();
    let (tx, mut rx) = mpsc::unbounded_channel::<(usize, Duration)>();
    let mut handles = Vec::new();
    for i in 0..16usize {
      let tx = tx.clone();
      let tx_c = tx.clone();
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(100)), opts().with_jitter(ms(40)), move || {
          let tx = tx_c.clone();
          async move {
            let _ = tx.send((i, tokio::time::Instant::now().saturating_duration_since(base)));
          }
        })
        .unwrap();
      assert_eq!(h.jitter(), Some(ms(40)));
      handles.push(h);
    }
    let mut first_fires = vec![None; 16];
    for _ in 0..150 {
      adv_y(1).await;
      while let Ok((i, elapsed)) = rx.try_recv() {
        if first_fires[i].is_none() {
          first_fires[i] = Some(elapsed);
        }
      }
      if first_fires.iter().all(Option::is_some) {
        break;
      }
    }
    let mut distinct = std::collections::BTreeSet::new();
    for (i, fired_at) in first_fires.into_iter().enumerate() {
      let d = fired_at.unwrap_or_else(|| panic!("job {i} did not fire within jitter window"));
      assert!(d >= ms(100) && d <= ms(140), "job {i} fired outside [100ms, 140ms]: {d:?}");
      distinct.insert(d);
    }
    assert!(distinct.len() > 1, "jittered jobs should produce distinct wakeups, got {distinct:?}");
    for h in handles {
      h.cancel();
    }
    let drift_base = tokio::time::Instant::now();
    let (dtx, mut drx) = mpsc::unbounded_channel::<Duration>();
    let h_drift = timer
      .schedule_in(&root, TimerSchedule::Every(ms(100)), opts().with_jitter(ms(40)).with_max_runs(10), move || {
        let tx = dtx.clone();
        async move {
          let _ = tx.send(tokio::time::Instant::now().saturating_duration_since(drift_base));
        }
      })
      .unwrap();
    let mut tick_times = Vec::with_capacity(10);
    for _ in 0..1100 {
      adv_y(1).await;
      while let Ok(elapsed) = drx.try_recv() {
        tick_times.push(elapsed);
      }
      if tick_times.len() == 10 {
        break;
      }
    }
    assert_eq!(tick_times.len(), 10);
    for (idx, &elapsed) in tick_times.iter().enumerate() {
      let k = (idx as u64) + 1;
      let lo = ms(k * 100);
      let hi = ms(k * 100 + 40);
      assert!(elapsed >= lo && elapsed <= hi, "tick {k} drifted outside [{lo:?}, {hi:?}]: {elapsed:?}");
    }
    yield_until(|| !h_drift.is_active(), "drift test max_runs finish").await;
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn max_runs_zero_and_point_in_time_window_boundaries() {
    let (root, timer) = (Context::new(), TimerService);
    let zero_hits = Arc::new(AtomicUsize::new(0));
    for (name, sched) in [("zero-after", TimerSchedule::After(ms(10))), ("zero-every", TimerSchedule::Every(ms(10))), ("zero-cron", TimerSchedule::Cron(cron("* * * * * *")))] {
      let zh = Arc::clone(&zero_hits);
      let h = timer.schedule_in(&root, sched, opts().with_name(name).with_max_runs(0), inc_cb(&zh)).unwrap();
      assert!(!h.is_active() && !h.is_cancelled(), "{name} must finish immediately");
      assert_eq!((h.max_runs(), h.next_run()), (Some(0), None));
      assert!(h.next_runs(4).is_empty());
      assert!(!h.trigger(), "trigger() must reject max_runs=0 job {name}");
      assert!(!timer.has_job(name), "{name} must be evicted immediately");
    }
    assert_eq!(timer.active_count(), 0);
    adv_s(2).await;
    assert_eq!(zero_hits.load(Ordering::SeqCst), 0);
    let base_ms = clock_now_ms(&root, &timer);
    let exact_ms = base_ms + 100;
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
    let h_eq_every = timer.schedule_in(&root, TimerSchedule::Every(ms(25)), opts().with_name("eq-every").with_start_at_ms(exact_ms).with_end_at_ms(exact_ms), send_cb(&ev_tx, ())).unwrap();
    assert_eq!((h_eq_every.next_run(), h_eq_every.next_runs(5)), (Some(exact_ms), vec![exact_ms]));
    let (aft_tx, mut aft_rx) = mpsc::unbounded_channel();
    let h_eq_after = timer.schedule_in(&root, TimerSchedule::After(ms(50)), opts().with_name("eq-after").with_start_at_ms(exact_ms).with_end_at_ms(exact_ms), send_cb(&aft_tx, ())).unwrap();
    assert_eq!(h_eq_after.next_run(), Some(exact_ms));
    let h_eq_after_miss = timer.schedule_in(&root, TimerSchedule::After(ms(200)), opts().with_name("eq-after-miss").with_start_at_ms(exact_ms).with_end_at_ms(exact_ms), || async {}).unwrap();
    assert!(!h_eq_after_miss.is_active() && !h_eq_after_miss.is_cancelled());
    assert!(!timer.has_job("eq-after-miss"));
    adv(99).await;
    assert_eq!(ev_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(aft_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    recv_tick(&mut ev_rx, "point-in-time Every tick").await;
    recv_tick(&mut aft_rx, "point-in-time After tick").await;
    yield_until(|| !h_eq_every.is_active() && !h_eq_after.is_active(), "point-in-time Every/After finish").await;
    assert_eq!((h_eq_every.runs(), h_eq_after.runs()), (1, 1));
    assert!(!timer.has_job("eq-every") && !timer.has_job("eq-after"));
    let now_ms = clock_now_ms(&root, &timer);
    let cron_sec = ((now_ms / 1_000) + 3) * 1_000;
    let h_eq_cron_miss =
      timer.schedule_in(&root, TimerSchedule::Cron(cron("* * * * * *")), opts().with_name("eq-cron-miss").with_start_at_ms(cron_sec + 500).with_end_at_ms(cron_sec + 500), || async {}).unwrap();
    assert!(!h_eq_cron_miss.is_active() && !h_eq_cron_miss.is_cancelled());
    assert!(!timer.has_job("eq-cron-miss"));
    let (cr_tx, mut cr_rx) = mpsc::unbounded_channel();
    let h_eq_cron = timer.schedule_in(&root, TimerSchedule::Cron(cron("* * * * * *")), opts().with_name("eq-cron").with_start_at_ms(cron_sec).with_end_at_ms(cron_sec), send_cb(&cr_tx, ())).unwrap();
    assert_eq!((h_eq_cron.next_run(), h_eq_cron.next_runs(5)), (Some(cron_sec), vec![cron_sec]));
    let delta = (cron_sec - now_ms).max(1) as u64;
    adv(delta).await;
    recv_tick(&mut cr_rx, "point-in-time Cron tick").await;
    yield_until(|| !h_eq_cron.is_active() && !timer.has_job("eq-cron"), "point-in-time Cron finish").await;
    assert_eq!(h_eq_cron.runs(), 1);
    adv_s(2).await;
    assert_eq!(cr_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn four_ary_heap_compact_marked_preserves_deadline_order_and_indices() {
    let root = Context::new();
    let (child, child_ctx) = spawn_child_ctx(&root).await;
    let timer = TimerService;
    let (tx, mut rx) = mpsc::unbounded_channel::<usize>();
    let cancelled_hits = Arc::new(AtomicUsize::new(0));
    const SURVIVORS: usize = 20;
    const DISPOSED_COUNT: usize = 200;
    for i in 0..DISPOSED_COUNT / 2 {
      let ch = Arc::clone(&cancelled_hits);
      let _ = timer.after_in(&child_ctx, ms(50 + i as u64), inc_fut(ch));
    }
    for i in (0..SURVIVORS).rev() {
      let tx = tx.clone();
      let delay_ms = 100 + (i as u64) * 10;
      let _ = timer.after_in(&root, ms(delay_ms), async move {
        let _ = tx.send(i);
      });
    }
    let extra_cancel = {
      let ch = Arc::clone(&cancelled_hits);
      timer.after_in(&root, ms(155), inc_fut(ch))
    };
    for i in 0..DISPOSED_COUNT / 2 {
      let ch = Arc::clone(&cancelled_hits);
      let _ = timer.after_in(&child_ctx, ms(500 + i as u64), inc_fut(ch));
    }
    child.dispose().await.unwrap();
    assert_eq!(timer.active_count(), SURVIVORS + 1);
    extra_cancel.cancel();
    assert_eq!(timer.active_count(), SURVIVORS);
    let mut fired = Vec::with_capacity(SURVIVORS);
    adv(300).await;
    for _ in 0..SURVIVORS {
      fired.push(recv_tick(&mut rx, "post-compact_marked surviving timer").await);
    }
    assert_eq!(fired, (0..SURVIVORS).collect::<Vec<_>>());
    adv_s(2).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "cron-tz"))]
  #[tokio::test(start_paused = true)]
  async fn service_job_options_timezone_dst_policy_and_next_runs_across_transitions() {
    let (root, timer) = (Context::new(), TimerService);
    let ny = CronTimeZone::parse("America/New_York").unwrap();
    let base_cron = cron("30 2 * * *");
    let bad_res = timer.schedule_in(&root, TimerSchedule::Cron(base_cron.clone()), opts().with_timezone(CronTimeZone::FixedOffset(MAX_UTC_OFFSET_SECS + 1)), || async {});
    assert_eq!(bad_res.unwrap_err(), ScheduleError::InvalidTimezone);
    let start_spring_ms = utc(2027, 3, 13, 0, 0, 0) * 1000;
    let h_shift =
      timer.schedule_in(&root, TimerSchedule::Cron(base_cron.clone()), opts().with_name("ny-spring-shift").with_timezone(ny.clone()).with_start_at_ms(start_spring_ms), || async {}).unwrap();
    assert_eq!((h_shift.timezone(), h_shift.dst_policy()), (Some(ny.clone()), None));
    assert_eq!(h_shift.next_runs(3), vec![utc(2027, 3, 13, 7, 30, 0) * 1000, utc(2027, 3, 14, 7, 0, 0) * 1000, utc(2027, 3, 15, 6, 30, 0) * 1000]);
    let skip_policy = DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::First);
    let h_skip = timer
      .schedule_in(&root, TimerSchedule::Cron(base_cron), opts().with_name("ny-spring-skip").with_timezone(ny.clone()).with_dst_policy(skip_policy).with_start_at_ms(start_spring_ms), || async {})
      .unwrap();
    assert_eq!(h_skip.dst_policy(), Some(skip_policy));
    assert_eq!(h_skip.next_runs(2), vec![utc(2027, 3, 13, 7, 30, 0) * 1000, utc(2027, 3, 15, 6, 30, 0) * 1000]);
    let start_fall_ms = utc(2027, 11, 7, 4, 0, 0) * 1000;
    let both_policy = DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both);
    let h_fold = timer.schedule_in(&root, TimerSchedule::Cron(cron("30 1 * * *")), opts().with_timezone(ny).with_dst_policy(both_policy).with_start_at_ms(start_fall_ms), || async {}).unwrap();
    assert_eq!(h_fold.next_runs(3), vec![utc(2027, 11, 7, 5, 30, 0) * 1000, utc(2027, 11, 7, 6, 30, 0) * 1000, utc(2027, 11, 8, 6, 30, 0) * 1000]);
    let now_ms = clock_now_ms(&root, &timer);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let ny_every_min = CronSchedule::parse_in_timezone("0 * * * * *", "America/New_York").unwrap();
    let h_cron = timer.cron_in(&root, ny_every_min.clone(), send_cb(&tx, ()));
    let expected_first = ny_every_min.next_utc_millis_after(now_ms).unwrap();
    assert_eq!(h_cron.next_run(), Some(expected_first));
    let delta_ms = (expected_first - now_ms).max(1) as u64;
    adv(delta_ms).await;
    recv_tick(&mut rx, "DST-aware cron_in tick").await;
    assert_eq!(h_cron.runs(), 1);
    h_shift.cancel();
    h_skip.cancel();
    h_fold.cancel();
    h_cron.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "cron-tz"))]
  #[tokio::test(start_paused = true)]
  async fn cron_reschedule_preserves_job_options_timezone_and_dst_policy() {
    let (root, timer) = (Context::new(), TimerService);
    let ny = CronTimeZone::parse("America/New_York").unwrap();
    let skip_policy = DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::First);
    let both_policy = DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both);
    let start_spring_ms = utc(2027, 3, 13, 0, 0, 0) * 1000;
    let h_skip = timer
      .schedule_in(
        &root,
        TimerSchedule::Cron(cron("30 2 * * *")),
        opts().with_name("resched-ny-skip").with_timezone(ny.clone()).with_dst_policy(skip_policy).with_start_at_ms(start_spring_ms),
        || async {},
      )
      .unwrap();
    assert_eq!(h_skip.next_runs(2), vec![utc(2027, 3, 13, 7, 30, 0) * 1000, utc(2027, 3, 15, 6, 30, 0) * 1000]);
    h_skip.reschedule(TimerSchedule::Cron(cron("45 2 * * *"))).unwrap();
    assert_eq!((h_skip.timezone(), h_skip.dst_policy()), (Some(ny.clone()), Some(skip_policy)));
    assert_eq!(h_skip.next_runs(2), vec![utc(2027, 3, 13, 7, 45, 0) * 1000, utc(2027, 3, 15, 6, 45, 0) * 1000]);
    let start_fall_ms = utc(2027, 11, 7, 4, 0, 0) * 1000;
    let h_fold = timer
      .schedule_in(
        &root,
        TimerSchedule::Cron(cron("30 1 * * *")),
        opts().with_name("resched-ny-fold").with_timezone(ny.clone()).with_dst_policy(both_policy).with_start_at_ms(start_fall_ms),
        || async {},
      )
      .unwrap();
    assert_eq!(timer.reschedule_by_name("resched-ny-fold", TimerSchedule::Cron(cron("15 1 * * *"))), Ok(true));
    assert_eq!((h_fold.timezone(), h_fold.dst_policy()), (Some(ny.clone()), Some(both_policy)));
    assert_eq!(h_fold.next_runs(3), vec![utc(2027, 11, 7, 5, 15, 0) * 1000, utc(2027, 11, 7, 6, 15, 0) * 1000, utc(2027, 11, 8, 6, 15, 0) * 1000]);
    let h_every = timer
      .schedule_in(
        &root,
        TimerSchedule::Every(secs(3600)),
        opts().with_name("resched-every-to-cron").with_timezone(ny.clone()).with_dst_policy(skip_policy).with_start_at_ms(start_spring_ms),
        || async {},
      )
      .unwrap();
    h_every.reschedule(TimerSchedule::Cron(cron("20 2 * * *"))).unwrap();
    assert_eq!((h_every.timezone(), h_every.dst_policy()), (Some(ny), Some(skip_policy)));
    assert_eq!(h_every.next_runs(2), vec![utc(2027, 3, 13, 7, 20, 0) * 1000, utc(2027, 3, 15, 6, 20, 0) * 1000]);
    h_skip.cancel();
    h_fold.cancel();
    h_every.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn jobs_ordering_and_active_list_integrity_after_spike_and_drain() {
    let root = Context::new();
    let (child_a, ctx_a) = spawn_child_ctx(&root).await;
    let (child_b, ctx_b) = spawn_child_ctx(&root).await;
    let timer = TimerService;
    let keep_1 = timer.after_in(&root, secs(3600), async {});
    let spike_before: Vec<_> = (0..200).map(|_| timer.after_in(&ctx_b, secs(3600), async {})).collect();
    let keep_2 = timer.every_in(&ctx_a, secs(600), || async {});
    let (completed, all_done) = (Arc::new(AtomicUsize::new(0)), Arc::new(tokio::sync::Notify::new()));
    const ONESHOT_SPIKE: usize = 300;
    for _ in 0..ONESHOT_SPIKE {
      let (completed, all_done) = (Arc::clone(&completed), Arc::clone(&all_done));
      let _ = timer.after_in(&root, ms(5), async move {
        if completed.fetch_add(1, Ordering::AcqRel) + 1 == ONESHOT_SPIKE {
          all_done.notify_one();
        }
      });
    }
    let keep_3 = timer.after_in(&root, secs(3600), async {});
    let spike_after: Vec<_> = (0..500).map(|i| if i % 2 == 0 { timer.after_in(&root, secs(3600), async {}) } else { timer.after_in(&ctx_b, secs(3600), async {}) }).collect();
    let keep_4 = timer.after_in(&ctx_a, secs(3600), async {});
    const ORDERED_SURVIVORS: usize = 8;
    let (surv_tx, mut surv_rx) = mpsc::unbounded_channel::<usize>();
    let mut ordered_ids = Vec::with_capacity(ORDERED_SURVIVORS);
    for i in (0..ORDERED_SURVIVORS).rev() {
      let tx = surv_tx.clone();
      let delay_ms = 50 + (i as u64) * 15;
      let ctx = if i % 2 == 0 { &root } else { &ctx_a };
      let h = timer.after_in(ctx, ms(delay_ms), async move {
        let _ = tx.send(i);
      });
      ordered_ids.push(h.id());
    }
    for (i, h) in spike_before.iter().enumerate() {
      if i % 2 == 0 {
        h.cancel();
      }
    }
    for (i, h) in spike_after.iter().enumerate() {
      if i % 2 == 0 {
        h.cancel();
      }
    }
    child_b.dispose().await.unwrap();
    adv(10).await;
    wait_notified(&all_done, "oneshot spike completion").await;
    let mut expected_ids = vec![keep_1.id(), keep_2.id(), keep_3.id(), keep_4.id()];
    expected_ids.extend_from_slice(&ordered_ids);
    let listed_ids: Vec<u64> = timer.jobs().into_iter().map(|h| h.id()).collect();
    assert_eq!((listed_ids, timer.active_count()), (expected_ids, 4 + ORDERED_SURVIVORS));
    assert!(timer.jobs().iter().all(TimerHandle::is_active));
    let mut fired_order = Vec::with_capacity(ORDERED_SURVIVORS);
    for _ in 0..14 {
      adv(15).await;
      while let Ok(v) = surv_rx.try_recv() {
        fired_order.push(v);
      }
    }
    while fired_order.len() < ORDERED_SURVIVORS {
      fired_order.push(recv_tick(&mut surv_rx, "post-cancel_fiber surviving timer").await);
    }
    assert_eq!(fired_order, (0..ORDERED_SURVIVORS).collect::<Vec<_>>());
    assert_eq!(surv_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    let keep_ids = vec![keep_1.id(), keep_2.id(), keep_3.id(), keep_4.id()];
    assert_eq!((timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), timer.active_count()), (keep_ids, 4));
    keep_3.cancel();
    assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![keep_1.id(), keep_2.id(), keep_4.id()]);
    keep_4.cancel();
    assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![keep_1.id(), keep_2.id()]);
    keep_1.cancel();
    assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![keep_2.id()]);
    child_a.dispose().await.unwrap();
    assert!(timer.jobs().is_empty());
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn named_cancel_and_reschedule_cover_active_inactive_paused_and_running_states() {
    let (root, timer) = (Context::new(), TimerService);
    assert!(!timer.cancel_by_name("does-not-exist"));
    assert_eq!(timer.reschedule_by_name("does-not-exist", TimerSchedule::After(secs(1))), Ok(false));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let h = timer.schedule_in(&root, TimerSchedule::Every(secs(60)), opts().with_name("named-repeat"), send_cb(&tx, ())).unwrap();
    let orig_id = h.id();
    let first_next = h.next_run().unwrap();
    assert_eq!(timer.reschedule_by_name("named-repeat", TimerSchedule::Every(ms(20))), Ok(true));
    assert_eq!(h.id(), orig_id);
    assert_eq!(h.name(), Some("named-repeat"));
    assert!(h.next_run().unwrap() < first_next);
    adv(25).await;
    recv_tick(&mut rx, "rescheduled named repeat tick").await;
    assert_eq!(h.runs(), 1);
    assert!(h.pause());
    assert_eq!(timer.reschedule_by_name("named-repeat", TimerSchedule::Every(ms(15))), Ok(true));
    assert!(h.is_paused());
    assert_eq!(h.next_run(), None);
    assert!(h.resume());
    adv(20).await;
    recv_tick(&mut rx, "resumed rescheduled named repeat tick").await;
    assert_eq!(h.runs(), 2);
    assert!(timer.cancel_by_name("named-repeat"));
    assert!(!timer.cancel_by_name("named-repeat"));
    assert_eq!(timer.reschedule_by_name("named-repeat", TimerSchedule::Every(ms(10))), Ok(false));
    assert!(h.is_cancelled());
    assert!(timer.job_by_name("named-repeat").is_none());
    // Completed named oneshot: returns false / Ok(false) and allows immediate name reuse.
    let done = Arc::new(tokio::sync::Notify::new());
    let done_clone = Arc::clone(&done);
    let _oneshot = timer
      .schedule_in(&root, TimerSchedule::After(ms(5)), opts().with_name("named-oneshot"), move || {
        let done = Arc::clone(&done_clone);
        async move {
          done.notify_one();
        }
      })
      .unwrap();
    adv(10).await;
    wait_notified(&done, "named oneshot completion").await;
    tokio::task::yield_now().await;
    assert!(timer.job_by_name("named-oneshot").is_none());
    assert!(!timer.cancel_by_name("named-oneshot"));
    assert_eq!(timer.reschedule_by_name("named-oneshot", TimerSchedule::After(secs(1))), Ok(false));
    let reused = timer.schedule_in(&root, TimerSchedule::After(secs(60)), opts().with_name("named-oneshot"), || async {}).unwrap();
    assert!(reused.is_active());
    assert!(timer.cancel_by_name("named-oneshot"));
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn running_oneshot_cancellation_by_handle_name_and_fiber_preserves_exact_state() {
    struct DropSignal(Option<oneshot::Sender<()>>);
    impl Drop for DropSignal {
      fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
          let _ = tx.send(());
        }
      }
    }
    let (root, timer) = (Context::new(), TimerService);
    let (started_tx, started_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let (started_slot, dropped_slot) = (Arc::new(Mutex::new(Some(started_tx))), Arc::new(Mutex::new(Some(dropped_tx))));
    let h1 = timer
      .schedule_in(&root, TimerSchedule::After(ms(5)), opts().with_name("run-cancel-handle"), move || {
        let started = started_slot.lock().unwrap().take();
        let dropped = dropped_slot.lock().unwrap().take();
        async move {
          let _guard = DropSignal(dropped);
          if let Some(tx) = started {
            let _ = tx.send(());
          }
          std::future::pending::<()>().await;
        }
      })
      .unwrap();
    adv(5).await;
    recv_oneshot(started_rx, "h1 started").await.unwrap();
    assert!(h1.is_running());
    assert_eq!(timer.active_count(), 1);
    assert_eq!(timer.reschedule_by_name("run-cancel-handle", TimerSchedule::After(secs(5))), Err(ScheduleError::UnsupportedReschedule));
    h1.cancel();
    recv_oneshot(dropped_rx, "h1 future dropped").await.unwrap();
    assert!(h1.is_cancelled() && !h1.is_active());
    assert_eq!(timer.active_count(), 0);
    assert!(timer.jobs().is_empty());
    assert!(timer.job_by_name("run-cancel-handle").is_none());
    let (started_tx, started_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let (started_slot, dropped_slot) = (Arc::new(Mutex::new(Some(started_tx))), Arc::new(Mutex::new(Some(dropped_tx))));
    let h2 = timer
      .schedule_in(&root, TimerSchedule::After(ms(5)), opts().with_name("run-cancel-name"), move || {
        let started = started_slot.lock().unwrap().take();
        let dropped = dropped_slot.lock().unwrap().take();
        async move {
          let _guard = DropSignal(dropped);
          if let Some(tx) = started {
            let _ = tx.send(());
          }
          std::future::pending::<()>().await;
        }
      })
      .unwrap();
    adv(5).await;
    recv_oneshot(started_rx, "h2 started").await.unwrap();
    assert!(timer.cancel_by_name("run-cancel-name"));
    recv_oneshot(dropped_rx, "h2 future dropped").await.unwrap();
    assert!(h2.is_cancelled());
    assert_eq!(timer.active_count(), 0);
    assert!(timer.jobs().is_empty());
    let (child, child_ctx) = spawn_child_ctx(&root).await;
    let (started_tx, started_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let h3 = timer.after_in(&child_ctx, ms(5), async move {
      let _guard = DropSignal(Some(dropped_tx));
      let _ = started_tx.send(());
      std::future::pending::<()>().await;
    });
    adv(5).await;
    recv_oneshot(started_rx, "h3 started").await.unwrap();
    assert_eq!(timer.jobs_in(&child_ctx).len(), 1);
    child.dispose().await.unwrap();
    recv_oneshot(dropped_rx, "h3 future dropped").await.unwrap();
    assert!(h3.is_cancelled());
    assert_eq!(timer.active_count(), 0);
    assert!(timer.jobs().is_empty() && timer.jobs_in(&child_ctx).is_empty());
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn batched_oneshot_burst_evicts_and_prunes_idle_scheduler_cleanly() {
    let (root, timer) = (Context::new(), TimerService);
    const BURST: usize = 400;
    let (done, all_done) = (Arc::new(AtomicUsize::new(0)), Arc::new(tokio::sync::Notify::new()));
    for _ in 0..BURST {
      let done = Arc::clone(&done);
      let all_done = Arc::clone(&all_done);
      let _ = timer.after_in(&root, Duration::ZERO, async move {
        if done.fetch_add(1, Ordering::AcqRel) + 1 == BURST {
          all_done.notify_one();
        }
      });
    }
    wait_notified(&all_done, "oneshot burst completion").await;
    yield_until(|| timer.active_count() == 0, "oneshot burst active_count drain").await;
    assert!(timer.jobs().is_empty());
    let gate = Arc::new(tokio::sync::Notify::new());
    let (started_tx, started_rx) = oneshot::channel();
    let (finished_tx, finished_rx) = oneshot::channel();
    let gate_clone = Arc::clone(&gate);
    let _running = timer.after_in(&root, Duration::ZERO, async move {
      let _ = started_tx.send(());
      wait_notified(&gate_clone, "gated oneshot release").await;
      let _ = finished_tx.send(());
    });
    let paused = timer.after_in(&root, secs(3600), async {});
    assert!(paused.pause());
    recv_oneshot(started_rx, "gated oneshot started").await.unwrap();
    gate.notify_one();
    paused.cancel();
    recv_oneshot(finished_rx, "gated oneshot finished").await.unwrap();
    yield_until(|| timer.active_count() == 0, "gated oneshot active_count drain").await;
    assert!(timer.jobs().is_empty());
    let (after_tx, after_rx) = oneshot::channel();
    let _fresh = timer.after_in(&root, Duration::ZERO, async move {
      let _ = after_tx.send(42u32);
    });
    assert_eq!(recv_oneshot(after_rx, "post-prune fresh oneshot").await.unwrap(), 42);
    yield_until(|| timer.active_count() == 0, "post-prune fresh oneshot active_count drain").await;
    assert!(timer.jobs().is_empty());
    root.fiber().dispose().await.unwrap();
  }

  struct CustomTimerErr(&'static str);

  impl From<CustomTimerErr> for CoreError {
    fn from(err: CustomTimerErr) -> Self {
      Self::custom(err.0)
    }
  }

  #[tokio::test(start_paused = true)]
  async fn failure_policy_validation_and_inactive_handle_telemetry() {
    let (root, timer) = (Context::new(), TimerService);
    let err = timer.schedule_in(&root, TimerSchedule::Every(secs(1)), opts().with_max_consecutive_failures(0), || async {}).unwrap_err();
    assert_eq!(err, ScheduleError::InvalidFailurePolicy);
    assert!(!err.to_string().is_empty());
    let err = timer
      .schedule_in(&root, TimerSchedule::Every(secs(1)), opts().with_failure_policy(FailurePolicy::Backoff { initial_delay: Duration::ZERO, max_delay: secs(1), multiplier: 2 }), || async {})
      .unwrap_err();
    assert_eq!(err, ScheduleError::InvalidFailurePolicy);
    let err = timer
      .schedule_in(&root, TimerSchedule::Every(secs(1)), opts().with_failure_policy(FailurePolicy::Backoff { initial_delay: secs(5), max_delay: secs(1), multiplier: 2 }), || async {})
      .unwrap_err();
    assert_eq!(err, ScheduleError::InvalidFailurePolicy);
    let err = timer
      .schedule_in(&root, TimerSchedule::Every(secs(1)), opts().with_failure_policy(FailurePolicy::Backoff { initial_delay: secs(1), max_delay: secs(5), multiplier: 0 }), || async {})
      .unwrap_err();
    assert_eq!(err, ScheduleError::InvalidFailurePolicy);
    let policy = FailurePolicy::Backoff { initial_delay: ms(50), max_delay: ms(50), multiplier: 1 };
    let h = timer.try_schedule_in(&root, TimerSchedule::Every(secs(1)), opts().with_failure_policy(policy).with_max_consecutive_failures(2), || async { Ok::<(), CustomTimerErr>(()) }).unwrap();
    assert_eq!((h.failure_policy(), h.max_consecutive_failures(), h.error_count(), h.consecutive_failures()), (Some(policy), Some(2), 0, 0));
    assert_eq!((h.last_error_at(), h.last_run_duration()), (None, None));
    h.cancel();
    let (child, child_ctx) = spawn_child_ctx(&root).await;
    child.dispose().await.unwrap();
    let inactive = timer.after_in(&child_ctx, secs(1), async {});
    assert_eq!((inactive.error_count(), inactive.consecutive_failures(), inactive.last_error_at(), inactive.last_run_duration()), (0, 0, None, None));
    assert_eq!((inactive.failure_policy(), inactive.max_consecutive_failures()), (None, None));
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn failure_policy_stop_on_error_halts_on_err_panic_and_timeout() {
    let (root, timer) = (Context::new(), TimerService);
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let err_log = Arc::clone(&errors);
    let _err_sub = root.on_default::<ErrorEvent, _>(move |ev| {
      err_log.lock().unwrap().push(ev.error.to_string());
      Ok(())
    });
    let (tx1, mut rx1) = mpsc::unbounded_channel();
    let h_err = timer
      .try_schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_name("stop-err").with_failure_policy(FailurePolicy::StopOnError), move || {
        let tx = tx1.clone();
        async move {
          tokio::time::sleep(ms(12)).await;
          let _ = tx.send(());
          Err(CustomTimerErr("boom-err"))
        }
      })
      .unwrap();
    adv(50).await;
    adv(12).await;
    recv_tick(&mut rx1, "stop-err run").await;
    yield_until(|| !h_err.is_active(), "stop-err eviction").await;
    assert!(!h_err.is_active() && !h_err.is_cancelled());
    assert_eq!((h_err.runs(), h_err.error_count(), h_err.consecutive_failures()), (1, 1, 1));
    assert!(h_err.last_error_at().is_some());
    assert_eq!(h_err.last_run_duration(), Some(ms(12)));
    assert!(!timer.has_job("stop-err"));
    adv_y(200).await;
    assert_eq!(h_err.runs(), 1);
    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let h_panic = timer
      .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_name("stop-panic").with_failure_policy(FailurePolicy::StopOnError), move || {
        let tx = tx2.clone();
        async move {
          let _ = tx.send(());
          panic!("boom-panic");
        }
      })
      .unwrap();
    adv(50).await;
    recv_tick(&mut rx2, "stop-panic run").await;
    yield_until(|| !h_panic.is_active(), "stop-panic eviction").await;
    assert!(!h_panic.is_active() && !h_panic.is_cancelled());
    assert_eq!((h_panic.runs(), h_panic.error_count(), h_panic.consecutive_failures()), (1, 1, 1));
    assert!(h_panic.last_error_at().is_some());
    assert_eq!(h_panic.last_run_duration(), Some(Duration::ZERO));
    assert!(!timer.has_job("stop-panic"));
    let h_timeout = timer
      .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_name("stop-timeout").with_run_timeout(ms(20)).with_failure_policy(FailurePolicy::StopOnError), || async {
        std::future::pending::<()>().await;
      })
      .unwrap();
    adv(50).await;
    adv(20).await;
    yield_until(|| !h_timeout.is_active(), "stop-timeout eviction").await;
    assert!(!h_timeout.is_active() && !h_timeout.is_cancelled());
    assert_eq!((h_timeout.runs(), h_timeout.error_count(), h_timeout.consecutive_failures()), (1, 1, 1));
    assert!(h_timeout.last_error_at().is_some());
    assert_eq!(h_timeout.last_run_duration(), Some(ms(20)));
    assert!(!timer.has_job("stop-timeout"));
    assert_eq!(timer.active_count(), 0);
    {
      let recorded = errors.lock().unwrap();
      assert_eq!(recorded.len(), 3);
      assert!(recorded[0].contains("boom-err"));
      assert!(recorded[1].contains("boom-panic"));
      assert!(recorded[2].contains("timed out") || recorded[2].contains("timeout") || recorded[2].contains("Timeout"));
    }
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn failure_policy_backoff_progression_cap_recovery_and_circuit_breaker() {
    let (root, timer) = (Context::new(), TimerService);
    let _err_sub = root.on_default::<ErrorEvent, _>(|_| Ok(()));
    let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
    let attempt = Arc::new(AtomicUsize::new(0));
    let attempt_cl = Arc::clone(&attempt);
    let h = timer
      .try_schedule_in(&root, TimerSchedule::Every(ms(1_000)), opts().with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(100), max_delay: ms(350), multiplier: 2 }), move || {
        let n = attempt_cl.fetch_add(1, Ordering::SeqCst) + 1;
        let tx = tx.clone();
        async move {
          let _ = tx.send((n, tokio::time::Instant::now()));
          if n <= 4 { Err(CustomTimerErr("transient")) } else { Ok(()) }
        }
      })
      .unwrap();
    let t0 = tokio::time::Instant::now();
    adv(1_000).await;
    let (n1, at1) = recv_tick(&mut rx, "run 1").await;
    assert_eq!((n1, at1.duration_since(t0)), (1, ms(1_000)));
    yield_until(|| h.consecutive_failures() == 1 && !h.is_running(), "run 1 complete").await;
    adv_y(99).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "backoff 1 must not fire early");
    adv(1).await;
    let (n2, at2) = recv_tick(&mut rx, "run 2").await;
    assert_eq!((n2, at2.duration_since(at1)), (2, ms(100)));
    yield_until(|| h.consecutive_failures() == 2 && !h.is_running(), "run 2 complete").await;
    adv_y(199).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "backoff 2 must not fire early");
    adv(1).await;
    let (n3, at3) = recv_tick(&mut rx, "run 3").await;
    assert_eq!((n3, at3.duration_since(at2)), (3, ms(200)));
    yield_until(|| h.consecutive_failures() == 3 && !h.is_running(), "run 3 complete").await;
    adv_y(349).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "backoff 3 must not fire early");
    adv(1).await;
    let (n4, at4) = recv_tick(&mut rx, "run 4").await;
    assert_eq!((n4, at4.duration_since(at3)), (4, ms(350)));
    yield_until(|| h.consecutive_failures() == 4 && !h.is_running(), "run 4 complete").await;
    adv(350).await;
    let (n5, at5) = recv_tick(&mut rx, "run 5").await;
    assert_eq!((n5, at5.duration_since(at4)), (5, ms(350)));
    yield_until(|| h.consecutive_failures() == 0 && !h.is_running(), "run 5 recovery").await;
    assert_eq!((h.error_count(), h.consecutive_failures()), (4, 0));
    assert!(h.last_error_at().is_some());
    adv_y(500).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "normal cadence must not fire at backoff interval");
    adv(500).await;
    let (n6, at6) = recv_tick(&mut rx, "run 6").await;
    assert_eq!((n6, at6.duration_since(at5)), (6, ms(1_000)));
    h.cancel();
    let (tx_cb, mut rx_cb) = mpsc::unbounded_channel::<usize>();
    let cb_n = Arc::new(AtomicUsize::new(0));
    let cb_n_cl = Arc::clone(&cb_n);
    let h_cb = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Every(ms(50)),
        opts().with_name("circuit-breaker").with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(40), max_delay: ms(200), multiplier: 2 }).with_max_consecutive_failures(3),
        move || {
          let n = cb_n_cl.fetch_add(1, Ordering::SeqCst) + 1;
          let tx = tx_cb.clone();
          async move {
            let _ = tx.send(n);
            if n == 3 { Ok(()) } else { Err(CustomTimerErr("down")) }
          }
        },
      )
      .unwrap();
    adv(50).await;
    assert_eq!(recv_tick(&mut rx_cb, "cb 1").await, 1);
    adv(40).await;
    assert_eq!(recv_tick(&mut rx_cb, "cb 2").await, 2);
    adv(80).await;
    assert_eq!(recv_tick(&mut rx_cb, "cb 3").await, 3);
    yield_until(|| h_cb.consecutive_failures() == 0 && h_cb.runs() == 3 && !h_cb.is_running(), "cb 3 reset").await;
    assert!(h_cb.is_active());
    assert_eq!(h_cb.error_count(), 2);
    adv(50).await;
    assert_eq!(recv_tick(&mut rx_cb, "cb 4").await, 4);
    adv(40).await;
    assert_eq!(recv_tick(&mut rx_cb, "cb 5").await, 5);
    adv(80).await;
    assert_eq!(recv_tick(&mut rx_cb, "cb 6").await, 6);
    yield_until(|| !h_cb.is_active(), "cb eviction").await;
    assert!(!h_cb.is_active() && !h_cb.is_cancelled());
    assert_eq!((h_cb.runs(), h_cb.error_count(), h_cb.consecutive_failures()), (6, 5, 3));
    assert!(!timer.has_job("circuit-breaker"));
    assert_eq!(timer.active_count(), 0);
    adv_sy(5).await;
    assert_eq!(h_cb.runs(), 6);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn try_schedule_in_after_cron_backoff_and_end_at_bounds() {
    let (root, timer) = (Context::new(), TimerService);
    let _err_sub = root.on_default::<ErrorEvent, _>(|_| Ok(()));
    let h_after = timer
      .try_schedule_in(&root, TimerSchedule::After(ms(25)), opts(), || async {
        tokio::time::sleep(ms(5)).await;
        Err(CustomTimerErr("oneshot-fail"))
      })
      .unwrap();
    adv(25).await;
    adv(5).await;
    yield_until(|| !h_after.is_active() && timer.active_count() == 0, "after fail evict").await;
    assert_eq!((h_after.runs(), h_after.error_count(), h_after.consecutive_failures()), (1, 1, 1));
    assert!(h_after.last_error_at().is_some());
    assert_eq!(h_after.last_run_duration(), Some(ms(5)));
    let cron = cron("* * * * * *");
    let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
    let n_cron = Arc::new(AtomicUsize::new(0));
    let n_cron_cl = Arc::clone(&n_cron);
    let h_cron = timer
      .try_schedule_in(&root, TimerSchedule::Cron(cron), opts().with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(120), max_delay: ms(500), multiplier: 2 }), move || {
        let n = n_cron_cl.fetch_add(1, Ordering::SeqCst) + 1;
        let tx = tx.clone();
        async move {
          let _ = tx.send((n, tokio::time::Instant::now()));
          if n == 1 { Err(CustomTimerErr("cron-err")) } else { Ok(()) }
        }
      })
      .unwrap();
    adv_s(2).await;
    let (c1, t1) = recv_tick(&mut rx, "cron run 1").await;
    assert_eq!(c1, 1);
    yield_until(|| h_cron.consecutive_failures() == 1 && !h_cron.is_running(), "cron run 1 failed").await;
    adv(120).await;
    let (c2, t2) = recv_tick(&mut rx, "cron run 2 backoff").await;
    assert_eq!((c2, t2.duration_since(t1)), (2, ms(120)));
    yield_until(|| h_cron.consecutive_failures() == 0 && !h_cron.is_running(), "cron run 2 recovered").await;
    assert_eq!(h_cron.error_count(), 1);
    adv_s(2).await;
    let (c3, _) = recv_tick(&mut rx, "cron run 3 normal").await;
    assert_eq!(c3, 3);
    h_cron.cancel();
    let now_ms = clock_now_ms(&root, &timer);
    let h_end = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Every(ms(50)),
        opts().with_end_at_ms(now_ms + 100).with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(200), max_delay: ms(500), multiplier: 2 }),
        || async { Err(CustomTimerErr("end-at-fail")) },
      )
      .unwrap();
    adv(50).await;
    yield_until(|| !h_end.is_active(), "end_at backoff eviction").await;
    assert!(!h_end.is_active());
    assert_eq!((h_end.runs(), h_end.error_count(), timer.active_count()), (1, 1, 0));
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn reschedule_invalidates_queued_triggers_for_idle_and_paused_repeating_jobs() {
    let (root, timer) = (Context::new(), TimerService);
    let (tx_ev, mut rx_ev) = mpsc::unbounded_channel();
    let h_ev = timer.schedule_in(&root, TimerSchedule::Every(ms(500)), opts().with_name("idle-every-trig"), send_cb(&tx_ev, ())).unwrap();
    assert!(h_ev.trigger());
    h_ev.reschedule(TimerSchedule::Every(ms(80))).unwrap();
    tokio::task::yield_now().await;
    assert_eq!(rx_ev.try_recv(), Err(mpsc::error::TryRecvError::Empty), "stale manual trigger must not fire after reschedule");
    assert_eq!(h_ev.runs(), 0);
    adv_y(79).await;
    assert_eq!(rx_ev.try_recv(), Err(mpsc::error::TryRecvError::Empty), "rescheduled Every must not fire before 80ms");
    adv(1).await;
    recv_tick(&mut rx_ev, "rescheduled idle Every tick").await;
    assert_eq!(h_ev.runs(), 1);
    h_ev.cancel();
    let (tx_cr, mut rx_cr) = mpsc::unbounded_channel();
    let h_cr = timer.schedule_in(&root, TimerSchedule::Cron(cron("*/5 * * * * *")), opts().with_name("idle-cron-trig"), send_cb(&tx_cr, ())).unwrap();
    assert!(h_cr.trigger());
    h_cr.reschedule(TimerSchedule::Cron(cron("*/2 * * * * *"))).unwrap();
    tokio::task::yield_now().await;
    assert_eq!(rx_cr.try_recv(), Err(mpsc::error::TryRecvError::Empty), "stale manual trigger must not fire after Cron reschedule");
    assert_eq!(h_cr.runs(), 0);
    assert!(h_cr.next_run().is_some());
    adv_s(2).await;
    recv_tick(&mut rx_cr, "rescheduled idle Cron tick").await;
    assert_eq!(h_cr.runs(), 1);
    h_cr.cancel();
    let (tx_pe, mut rx_pe) = mpsc::unbounded_channel();
    let h_pe = timer.schedule_in(&root, TimerSchedule::Every(ms(500)), opts().with_name("paused-every-trig"), send_cb(&tx_pe, ())).unwrap();
    assert!(h_pe.pause() && h_pe.trigger());
    h_pe.reschedule(TimerSchedule::Every(ms(60))).unwrap();
    assert!(h_pe.is_paused());
    assert_eq!(h_pe.next_run(), None);
    adv_y(200).await;
    assert_eq!(rx_pe.try_recv(), Err(mpsc::error::TryRecvError::Empty), "paused Every must not fire stale trigger after reschedule");
    assert_eq!(h_pe.runs(), 0);
    assert!(h_pe.resume());
    adv_y(59).await;
    assert_eq!(rx_pe.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    recv_tick(&mut rx_pe, "resumed paused Every after trigger+reschedule").await;
    assert_eq!(h_pe.runs(), 1);
    h_pe.cancel();
    let (tx_pc, mut rx_pc) = mpsc::unbounded_channel();
    let h_pc = timer.schedule_in(&root, TimerSchedule::Cron(cron("*/5 * * * * *")), opts().with_name("paused-cron-trig"), send_cb(&tx_pc, ())).unwrap();
    assert!(h_pc.pause() && h_pc.trigger());
    h_pc.reschedule(TimerSchedule::Cron(cron("* * * * * *"))).unwrap();
    assert!(h_pc.is_paused());
    assert_eq!(h_pc.next_run(), None);
    adv_sy(3).await;
    assert_eq!(rx_pc.try_recv(), Err(mpsc::error::TryRecvError::Empty), "paused Cron must not fire stale trigger after reschedule");
    assert_eq!(h_pc.runs(), 0);
    assert!(h_pc.resume());
    adv_s(1).await;
    recv_tick(&mut rx_pc, "resumed paused Cron after trigger+reschedule").await;
    assert_eq!(h_pc.runs(), 1);
    h_pc.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn trigger_reschedule_trigger_dispatches_once_and_after_rejects_reschedule_while_triggered() {
    let (root, timer) = (Context::new(), TimerService);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let h = timer.schedule_in(&root, TimerSchedule::Every(ms(500)), opts().with_name("double-queue-trig"), send_cb(&tx, ())).unwrap();
    assert!(h.trigger());
    h.reschedule(TimerSchedule::Every(ms(90))).unwrap();
    assert!(h.trigger(), "second trigger after reschedule must succeed");
    recv_tick(&mut rx, "single manual trigger after reschedule").await;
    yield_until(|| !h.is_running(), "single trigger completion").await;
    tokio::task::yield_now().await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "duplicate queue entry must be skipped without a second dispatch");
    assert_eq!(h.runs(), 1);
    adv_y(89).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    recv_tick(&mut rx, "post-trigger rescheduled cadence tick").await;
    assert_eq!(h.runs(), 2);
    h.cancel();
    let (aft_tx, mut aft_rx) = mpsc::unbounded_channel();
    let h_after = timer.schedule_in(&root, TimerSchedule::After(ms(500)), opts().with_name("after-triggered-resched"), send_cb(&aft_tx, ())).unwrap();
    assert!(h_after.trigger());
    assert_eq!(h_after.reschedule(TimerSchedule::After(ms(100))), Err(ScheduleError::UnsupportedReschedule));
    assert_eq!(timer.reschedule_by_name("after-triggered-resched", TimerSchedule::After(ms(100))), Err(ScheduleError::UnsupportedReschedule));
    recv_tick(&mut aft_rx, "triggered After still executes after rejected reschedule").await;
    yield_until(|| !h_after.is_active(), "triggered After eviction").await;
    assert_eq!(h_after.runs(), 1);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn reschedule_while_running_clears_stale_next_run_until_completion() {
    let (root, timer) = (Context::new(), TimerService);
    let (started_tx, mut started_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));
    let h = timer
      .schedule_in(&root, TimerSchedule::Every(ms(500)), opts().with_name("running-next-run"), move || {
        let (started_tx, release_rx) = (started_tx.clone(), Arc::clone(&release_rx));
        async move {
          let _ = started_tx.send(());
          let gate = release_rx.lock().unwrap().take();
          if let Some(rx) = gate {
            let _ = recv_oneshot(rx, "running reschedule gate").await;
          }
        }
      })
      .unwrap();
    assert!(h.next_run().is_some());
    adv(500).await;
    recv_tick(&mut started_rx, "running callback started").await;
    assert!(h.is_running());
    h.reschedule(TimerSchedule::Every(ms(45))).unwrap();
    assert!(h.is_running());
    assert_eq!(h.next_run(), None, "rescheduling a running job must clear stale next_run()");
    let _ = release_tx.send(());
    yield_until(|| !h.is_running(), "running callback finished").await;
    assert!(h.next_run().is_some(), "next_run() must be repopulated after completion");
    adv_y(44).await;
    assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    recv_tick(&mut started_rx, "rescheduled tick after running completion").await;
    assert_eq!(h.runs(), 2);
    h.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn timer_ops_in_tls_destructor_do_not_panic() {
    struct TlsTeardownGuard {
      handle: tokio::runtime::Handle,
      ctx: Context,
      ran: Arc<AtomicBool>,
    }
    impl Drop for TlsTeardownGuard {
      fn drop(&mut self) {
        let _enter = self.handle.enter();
        let timer = TimerService;
        assert_eq!(timer.active_count(), 1);
        assert!(timer.cancel_by_name("tls-teardown-target"));
        let scheduled = timer.after_in(&self.ctx, secs(60), async {});
        assert_eq!(timer.active_count(), 1);
        scheduled.cancel();
        assert_eq!(timer.active_count(), 0);
        self.ran.store(true, Ordering::Release);
      }
    }
    thread_local! {
      static TEARDOWN_GUARD: std::cell::RefCell<Option<TlsTeardownGuard>> = const { std::cell::RefCell::new(None) };
    }
    let (root, timer) = (Context::new(), TimerService);
    let _target = timer.schedule_in(&root, TimerSchedule::After(secs(60)), opts().with_name("tls-teardown-target"), || async {}).unwrap();
    assert_eq!(timer.active_count(), 1);
    let handle = tokio::runtime::Handle::current();
    let (ctx, ran) = (root.clone(), Arc::new(AtomicBool::new(false)));
    let ran_in_thread = Arc::clone(&ran);
    let join = std::thread::spawn(move || {
      {
        let _enter = handle.enter();
      }
      TEARDOWN_GUARD.with(|slot| {
        *slot.borrow_mut() = Some(TlsTeardownGuard { handle: handle.clone(), ctx, ran: ran_in_thread });
      });
      let _enter = handle.enter();
      assert_eq!(TimerService.active_count(), 1);
    });
    join.join().expect("thread must exit cleanly when timer ops run in a TLS destructor");
    assert!(ran.load(Ordering::Acquire), "TLS destructor must have executed");
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn paused_cron_backoff_preserved_on_resume() {
    let (root, timer) = (Context::new(), TimerService);
    let _err_sub = root.on_default::<ErrorEvent, _>(|_| Ok(()));
    let (entered, release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
    let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
    let attempt = Arc::new(AtomicUsize::new(0));
    let (e_cl, r_cl, a_cl) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&attempt));
    let h = timer
      .try_schedule_in(&root, TimerSchedule::Cron(cron("0 * * * * *")), opts().with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(250), max_delay: secs(2), multiplier: 2 }), move || {
        let n = a_cl.fetch_add(1, Ordering::SeqCst) + 1;
        let (e, r, tx) = (Arc::clone(&e_cl), Arc::clone(&r_cl), tx.clone());
        async move {
          let _ = tx.send((n, tokio::time::Instant::now()));
          if n == 1 {
            e.notify_one();
            wait_notified(&r, "paused cron backoff release").await;
            Err(CustomTimerErr("paused-cron-err"))
          } else if n == 2 {
            Err(CustomTimerErr("mid-backoff-err"))
          } else {
            Ok(())
          }
        }
      })
      .unwrap();
    assert!(h.trigger());
    wait_notified(&entered, "cron run 1 entered").await;
    let (n1, _) = recv_tick(&mut rx, "cron run 1 start").await;
    assert_eq!(n1, 1);
    assert!(h.pause() && h.is_paused());
    release.notify_one();
    yield_until(|| !h.is_running() && h.consecutive_failures() == 1, "cron run 1 fail while paused").await;
    adv_s(10).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(h.runs(), 1);
    let resume_at = tokio::time::Instant::now();
    assert!(h.resume());
    adv(249).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    let (n2, at2) = recv_tick(&mut rx, "cron run 2 resumed backoff").await;
    assert_eq!(n2, 2);
    assert_eq!(at2.duration_since(resume_at), ms(250));
    yield_until(|| !h.is_running() && h.consecutive_failures() == 2, "cron run 2 fail into 500ms backoff").await;
    adv(150).await;
    assert!(h.pause());
    adv_s(5).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    let resume2_at = tokio::time::Instant::now();
    assert!(h.resume());
    adv(349).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv(1).await;
    let (n3, at3) = recv_tick(&mut rx, "cron run 3 resumed mid-backoff").await;
    assert_eq!(n3, 3);
    assert_eq!(at3.duration_since(resume2_at), ms(350));
    yield_until(|| !h.is_running() && h.consecutive_failures() == 0, "cron run 3 recovered").await;
    let next_cron = h.next_run().expect("recovered cron must schedule next boundary");
    assert!(next_cron % 60_000 == 0, "recovered cron must align to minute boundary, got {next_cron}");
    h.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_and_window_bounds_expire_cleanly() {
    let (root, timer) = (Context::new(), TimerService);
    let (tx_hr, mut rx_hr) = mpsc::unbounded_channel::<()>();
    let h_hr = timer.cron_in(&root, cron("0 * * * * *"), send_cb(&tx_hr, ()));
    let now_ms = clock_now_ms(&root, &timer);
    let (tx_win, mut rx_win) = mpsc::unbounded_channel::<()>();
    let h_win = timer.schedule_in(&root, TimerSchedule::Every(secs(45)), opts().with_name("suspend-window").with_end_at_ms(now_ms + 100_000), send_cb(&tx_win, ())).unwrap();
    drop(tx_win);
    assert!(h_win.is_active(), "windowed interval must remain active immediately after registration");
    assert!(timer.has_job("suspend-window"));
    adv_s(45).await;
    recv_tick(&mut rx_win, "windowed tick 1").await;
    assert_eq!(h_win.runs(), 1);
    assert!(h_win.is_active());
    adv_s(15).await;
    recv_tick(&mut rx_hr, "minute cron tick").await;
    assert_eq!(h_hr.runs(), 1);
    adv_s(30).await;
    recv_tick(&mut rx_win, "windowed tick 2").await;
    assert_eq!(h_win.runs(), 2);
    adv_s(15).await;
    yield_until(|| !h_win.is_active() && !timer.has_job("suspend-window"), "expired window eviction").await;
    assert_eq!(rx_win.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
    assert_eq!(h_win.runs(), 2);
    h_hr.cancel();
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn job_groups_bulk_list_pause_resume_cancel_and_empty_cleanup() {
    let root = Context::new();
    let (child, child_ctx) = spawn_child_ctx(&root).await;
    let timer = TimerService;
    assert!(timer.jobs_in_group("missing").is_empty());
    assert_eq!(timer.pause_group("missing"), 0);
    assert_eq!(timer.resume_group("missing"), 0);
    assert_eq!(timer.cancel_group("missing"), 0);
    let (sync_tx, mut sync_rx) = mpsc::unbounded_channel::<&'static str>();
    let (clean_tx, mut clean_rx) = mpsc::unbounded_channel::<&'static str>();
    let (solo_tx, mut solo_rx) = mpsc::unbounded_channel::<()>();
    let st1 = sync_tx.clone();
    let h_s1 = timer.schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_group("sync"), send_cb(&st1, "s1")).unwrap();
    let st2 = sync_tx.clone();
    let h_s2 = timer.schedule_in(&child_ctx, TimerSchedule::After(ms(80)), opts().with_group("sync"), send_cb(&st2, "s2")).unwrap();
    let ct1 = clean_tx.clone();
    let h_c1 = timer.schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_group("cleanup"), send_cb(&ct1, "c1")).unwrap();
    let ct2 = clean_tx.clone();
    let h_c2 = timer.schedule_in(&child_ctx, TimerSchedule::After(ms(30)), opts().with_group("cleanup"), send_cb(&ct2, "c2")).unwrap();
    let h_solo = timer.after_in(&root, ms(50), send_fut(solo_tx, ()));
    assert_eq!(h_s1.group(), Some("sync"));
    assert_eq!(h_c1.group(), Some("cleanup"));
    assert_eq!(h_solo.group(), None);
    assert_eq!(timer.jobs_in_group("sync").into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_s1.id(), h_s2.id()]);
    assert_eq!(timer.jobs_in_group("cleanup").into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_c1.id(), h_c2.id()]);
    assert_eq!(timer.pause_group("sync"), 2);
    assert_eq!(timer.pause_group("sync"), 0);
    assert!(h_s1.is_paused() && h_s2.is_paused() && !h_c1.is_paused() && !h_solo.is_paused());
    adv(50).await;
    assert_eq!(recv_tick(&mut clean_rx, "cleanup oneshot c2").await, "c2");
    assert_eq!(recv_tick(&mut clean_rx, "cleanup every c1").await, "c1");
    recv_tick(&mut solo_rx, "ungrouped solo").await;
    assert_eq!(sync_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    yield_until(|| !h_c2.is_active(), "c2 natural completion").await;
    assert_eq!(timer.jobs_in_group("cleanup").into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_c1.id()]);
    assert_eq!(timer.resume_group("sync"), 2);
    assert_eq!(timer.resume_group("sync"), 0);
    assert!(!h_s1.is_paused() && !h_s2.is_paused());
    adv(80).await;
    assert_eq!(recv_tick(&mut sync_rx, "resumed sync tick 1").await, "s1");
    assert_eq!(recv_tick(&mut sync_rx, "resumed sync tick 2").await, "s2");
    yield_until(|| !h_s2.is_active(), "s2 completion").await;
    assert_eq!(timer.cancel_group("sync"), 1);
    assert_eq!(timer.cancel_group("sync"), 0);
    assert!(h_s1.is_cancelled());
    assert!(timer.jobs_in_group("sync").is_empty());
    assert!(h_c1.is_active());
    let h_c3 = timer.schedule_in(&child_ctx, TimerSchedule::Every(secs(10)), opts().with_group("child-only"), || async {}).unwrap();
    assert_eq!(timer.jobs_in_group("child-only").len(), 1);
    child.dispose().await.unwrap();
    assert!(h_c3.is_cancelled());
    assert!(timer.jobs_in_group("child-only").is_empty());
    h_c1.cancel();
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn wait_idle_and_drain_clean_completion_and_timeout() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline = metrics.num_alive_tasks();
    let (root, timer) = (Context::new(), TimerService);
    assert!(timer.wait_idle(Some(Duration::ZERO)).await);
    assert_eq!(timer.drain(Some(Duration::ZERO)).await, DrainOutcome::Idle);
    let (entered, release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
    let (e1, r1) = (Arc::clone(&entered), Arc::clone(&release));
    let h_rep = timer.every_in(&root, ms(50), move || {
      let (e, r) = (Arc::clone(&e1), Arc::clone(&r1));
      async move {
        e.notify_one();
        wait_notified(&r, "wait_idle repeat release").await;
      }
    });
    adv(50).await;
    wait_notified(&entered, "wait_idle repeat entered").await;
    assert!(h_rep.is_running() && !timer.wait_idle(Some(ms(10))).await);
    let wait_task = tokio::spawn(async move { TimerService.wait_idle(Some(secs(5))).await });
    tokio::task::yield_now().await;
    release.notify_one();
    assert!(wait_task.await.unwrap() && h_rep.is_active());
    let (entered2, release2) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
    let (e2, r2) = (Arc::clone(&entered2), Arc::clone(&release2));
    let h_inflight = timer.after_in(&root, ms(10), async move {
      e2.notify_one();
      wait_notified(&r2, "drain in-flight release").await;
    });
    let pending_fired = Arc::new(AtomicUsize::new(0));
    let pf = Arc::clone(&pending_fired);
    let h_pending = timer.after_in(&root, ms(20), inc_fut(pf));
    adv(10).await;
    wait_notified(&entered2, "drain in-flight entered").await;
    assert!(h_inflight.is_running());
    assert!(h_pending.trigger()); // queued trigger must be dropped by drain
    let mut drain_fut = std::pin::pin!(timer.drain(Some(secs(5))));
    assert!(std::future::poll_fn(|cx| std::task::Poll::Ready(Future::poll(drain_fut.as_mut(), cx).is_pending())).await, "drain must wait while h_inflight is running");
    let err = timer.schedule_in(&root, TimerSchedule::After(ms(10)), opts(), || async {}).unwrap_err();
    assert_eq!(err, ScheduleError::Draining);
    assert!(!err.to_string().is_empty() && !h_rep.trigger() && h_pending.is_cancelled());
    release2.notify_one();
    let outcome = drain_fut.await;
    assert_eq!(outcome, DrainOutcome::Idle);
    assert!(outcome.is_idle());
    assert_eq!((pending_fired.load(Ordering::SeqCst), timer.active_count()), (0, 0));
    wait_for_alive_tasks(&metrics, baseline, "driver exit after clean drain").await;
    let (entered3, release3) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
    let (e3, r3) = (Arc::clone(&entered3), Arc::clone(&release3));
    let h_slow = timer.after_in(&root, ms(5), async move {
      e3.notify_one();
      wait_notified(&r3, "drain timeout release").await;
    });
    adv(5).await;
    wait_notified(&entered3, "drain timeout entered").await;
    assert!(h_slow.is_running());
    let timed_out = timer.drain(Some(ms(30))).await;
    assert_eq!(timed_out, DrainOutcome::TimedOut { remaining: 1 });
    assert!(!timed_out.is_idle());
    release3.notify_one();
    assert!(timer.wait_idle(Some(secs(5))).await);
    assert_eq!(timer.active_count(), 0);
    wait_for_alive_tasks(&metrics, baseline, "driver exit after timed-out drain finishes").await;
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn start_at_ms_and_end_at_only_relative_timers() {
    let (root, timer) = (Context::new(), TimerService);
    let now_ms = clock_now_ms(&root, &timer);
    let (tx_ev, mut rx_ev) = mpsc::unbounded_channel::<()>();
    let h_ev = timer.schedule_in(&root, TimerSchedule::Every(secs(5)), opts().with_end_at_ms(now_ms + 300_000), send_cb(&tx_ev, ())).unwrap();
    let (tx_af, mut rx_af) = mpsc::unbounded_channel::<()>();
    let h_af = timer.schedule_in(&root, TimerSchedule::After(secs(5)), opts().with_end_at_ms(now_ms + 300_000), send_cb(&tx_af, ())).unwrap();
    adv_s(5).await;
    recv_tick(&mut rx_ev, "end_at-only Every").await;
    recv_tick(&mut rx_af, "end_at-only After").await;
    assert_eq!((h_ev.runs(), h_af.runs()), (1, 1));
    h_ev.cancel();
    let base_ms = clock_now_ms(&root, &timer);
    let (tx_fwd, mut rx_fwd) = mpsc::unbounded_channel::<()>();
    let h_fwd = timer.schedule_in(&root, TimerSchedule::After(Duration::ZERO), opts().with_start_at_ms(base_ms + 30_000), send_cb(&tx_fwd, ())).unwrap();
    adv_sy(29).await;
    assert_eq!(rx_fwd.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    assert_eq!(h_fwd.runs(), 0);
    adv_s(1).await;
    recv_tick(&mut rx_fwd, "start_at_ms unlock").await;
    assert_eq!((h_fwd.runs(), timer.active_count()), (1, 0));
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_backoff_recovery_pause_resume_preserves_cron_schedule() {
    let (root, timer) = (Context::new(), TimerService);
    let _err_sub = root.on_error(|_| Ok(())).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::unbounded_channel::<(usize, i64)>();
    let (calls_c, tx_c, root_c) = (Arc::clone(&calls), tx.clone(), root.clone());
    // Every 10 seconds on the :00, :10, :20, :30, :40, :50 boundary.
    let h = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Cron(cron("*/10 * * * * *")),
        opts().with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(200), max_delay: secs(2), multiplier: 2 }),
        move || {
          let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
          let (tx, root_c) = (tx_c.clone(), root_c.clone());
          async move {
            let now_ms = clock_now_ms(&root_c, &timer);
            let _ = tx.send((n, now_ms));
            if n == 1 { Err(CoreError::custom("transient cron error")) } else { Ok(()) }
          }
        },
      )
      .unwrap();
    // Advance to first cron boundary -> fails and enters 200ms backoff.
    let first_target = h.next_run().expect("initial cron next_run");
    let now_ms = clock_now_ms(&root, &timer);
    adv(first_target.saturating_sub(now_ms).max(1) as u64).await;
    assert_eq!(recv_tick(&mut rx, "cron tick 1 failure").await.0, 1);
    yield_until(|| !h.is_running(), "cron tick 1 settle").await;
    assert_eq!(h.consecutive_failures(), 1);

    // Advance 200ms for backoff retry -> succeeds and recovers back to the 10s cron schedule.
    adv(200).await;
    assert_eq!(recv_tick(&mut rx, "cron tick 2 backoff recovery").await.0, 2);
    yield_until(|| !h.is_running(), "cron tick 2 settle").await;
    assert_eq!(h.consecutive_failures(), 0);
    let expected_next_boundary = h.next_run().expect("next cron boundary after recovery");
    assert_eq!(expected_next_boundary % 10_000, 0, "recovered next_run must align to 10s cron boundary");

    // Pause 1s after recovery, stay paused for 4s, then resume.
    // If backoff state leaked on the shard record, pausing would have saved ~8.8s remaining and
    // resuming 4s later would fire ~4s AFTER the cron boundary instead of on the exact boundary.
    adv_s(1).await;
    assert!(h.pause());
    adv_s(4).await;
    assert!(h.resume());
    let resumed_next = h.next_run().expect("next cron boundary after resume");
    assert_eq!(resumed_next, expected_next_boundary, "resumed cron must stay locked to exact cron boundary");

    let rem_ms = expected_next_boundary.saturating_sub(clock_now_ms(&root, &timer)).max(1) as u64;
    adv(rem_ms - 1).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "must not fire before exact cron boundary");
    adv(1).await;
    let (n, fired_ms) = recv_tick(&mut rx, "cron tick 3 exact boundary after recovery+pause+resume").await;
    assert_eq!(n, 3);
    assert_eq!(fired_ms % 10_000, 0, "tick 3 must fire on exact 10s cron boundary, got {fired_ms}");
    h.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn completed_named_oneshot_promptly_evicted_without_waking_driver() {
    let (root, timer) = (Context::new(), TimerService);
    // Keep a long-lived repeating timer active on the same shard so active_count > 0.
    let keeper = timer.every_in(&root, secs(3600), || async {});
    // Case 1: async-pending named one-shot completes while no driver wakeup occurs.
    let gate = Arc::new(tokio::sync::Notify::new());
    let started = Arc::new(tokio::sync::Notify::new());
    let (g_c, s_c) = (Arc::clone(&gate), Arc::clone(&started));
    let h1 = timer
      .schedule_in(&root, TimerSchedule::After(ms(10)), opts().with_name("evict-async"), move || {
        let (g, s) = (Arc::clone(&g_c), Arc::clone(&s_c));
        async move {
          s.notify_one();
          g.notified().await;
        }
      })
      .unwrap();
    adv(10).await;
    started.notified().await;
    // Allow driver_loop to reach its idle-exit check while h1 is in-flight.
    for _ in 0..8 {
      tokio::task::yield_now().await;
    }
    gate.notify_one();
    yield_until(|| !h1.is_active() && !h1.is_running(), "async named oneshot completion").await;
    assert!(!timer.has_job("evict-async"));
    assert_eq!(timer.jobs().len(), 1, "completed async named oneshot must be evicted from shard slots");
    let h1_reused = timer.schedule_in(&root, TimerSchedule::After(secs(60)), opts().with_name("evict-async"), || async {}).unwrap();
    assert_ne!(h1_reused.id(), h1.id());
    h1_reused.cancel();

    // Case 2: inline-ready named one-shot completes while another long-delay one-shot keeps driver sleeping.
    let sleeper = timer.after_in(&root, secs(3600), async {});
    let h2 = timer.schedule_in(&root, TimerSchedule::After(ms(10)), opts().with_name("evict-inline"), || async {}).unwrap();
    adv_y(10).await;
    yield_until(|| !h2.is_active(), "inline named oneshot completion").await;
    assert!(!timer.has_job("evict-inline"));
    assert_eq!(timer.jobs().len(), 2, "completed inline named oneshot must be evicted promptly");
    let h2_reused = timer.schedule_in(&root, TimerSchedule::After(secs(60)), opts().with_name("evict-inline"), || async {}).unwrap();
    assert_ne!(h2_reused.id(), h2.id());

    h2_reused.cancel();
    sleeper.cancel();
    keeper.cancel();
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn overlap_policy_skip_buffer_one_cancel_other_and_allow_all() {
    use cordis_timer::OverlapPolicy;
    use tokio::sync::Notify;
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
      fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
      }
    }
    let (root, timer) = (Context::new(), TimerService);

    // 1. Skip (default): overlapping ticks and manual triggers are skipped while running.
    {
      let gate = Arc::new(Notify::new());
      let started = Arc::new(AtomicUsize::new(0));
      let (g_c, s_c) = (Arc::clone(&gate), Arc::clone(&started));
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::Skip), move || {
          let (g, s) = (Arc::clone(&g_c), Arc::clone(&s_c));
          async move {
            let n = s.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
              g.notified().await;
            }
          }
        })
        .unwrap();
      assert_eq!(h.overlap(), Some(OverlapPolicy::Skip));
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "skip run 1 start").await;
      assert!(!h.trigger(), "Skip must reject manual trigger while running");
      adv_y(150).await;
      assert_eq!(started.load(Ordering::SeqCst), 1, "Skip must not overlap scheduled ticks");
      gate.notify_one();
      yield_until(|| !h.is_running(), "skip run 1 finish").await;
      assert_eq!(started.load(Ordering::SeqCst), 1, "Skip must not immediately fire skipped ticks");
      h.cancel();
    }

    // 2. BufferOne: buffers at most one overlapping tick or manual trigger, running it right after completion.
    {
      let gate = Arc::new(Notify::new());
      let started = Arc::new(AtomicUsize::new(0));
      let (g_c, s_c) = (Arc::clone(&gate), Arc::clone(&started));
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::BufferOne), move || {
          let (g, s) = (Arc::clone(&g_c), Arc::clone(&s_c));
          async move {
            let n = s.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 || n == 3 {
              g.notified().await;
            }
          }
        })
        .unwrap();
      assert_eq!(h.overlap(), Some(OverlapPolicy::BufferOne));
      // Scheduled tick overlap: advance 150ms (3 missed ticks) -> buffers exactly 1 run.
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "buffer_one run 1 start").await;
      adv_y(150).await;
      assert_eq!(started.load(Ordering::SeqCst), 1);
      gate.notify_one();
      yield_until(|| started.load(Ordering::SeqCst) == 2 && !h.is_running(), "buffer_one buffered tick run 2").await;
      assert_eq!(started.load(Ordering::SeqCst), 2, "BufferOne must run exactly one buffered tick");

      // Manual trigger overlap: first trigger while running succeeds, second is rejected.
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 3 && h.is_running(), "buffer_one run 3 start").await;
      assert!(h.trigger(), "BufferOne must accept first manual trigger while running");
      assert!(!h.trigger(), "BufferOne must reject second manual trigger while already buffered");
      gate.notify_one();
      yield_until(|| started.load(Ordering::SeqCst) == 4 && !h.is_running(), "buffer_one buffered manual trigger run 4").await;
      h.cancel();
    }

    // 3. CancelOther: cancels in-flight invocation on next tick or manual trigger without recording errors.
    {
      let run1_dropped = Arc::new(AtomicBool::new(false));
      let run2_dropped = Arc::new(AtomicBool::new(false));
      let started = Arc::new(AtomicUsize::new(0));
      let (d1, d2, s_c) = (Arc::clone(&run1_dropped), Arc::clone(&run2_dropped), Arc::clone(&started));
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::CancelOther), move || {
          let (d1, d2, s) = (Arc::clone(&d1), Arc::clone(&d2), Arc::clone(&s_c));
          async move {
            let n = s.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
              let _flag = DropFlag(d1);
              std::future::pending::<()>().await;
            } else if n == 2 {
              let _flag = DropFlag(d2);
              std::future::pending::<()>().await;
            }
          }
        })
        .unwrap();
      assert_eq!(h.overlap(), Some(OverlapPolicy::CancelOther));
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "cancel_other run 1 start").await;
      // Next scheduled tick arrives at +50ms -> drops run 1 and starts run 2.
      adv_y(50).await;
      yield_until(|| run1_dropped.load(Ordering::SeqCst) && started.load(Ordering::SeqCst) == 2, "cancel_other tick cancels run 1").await;
      assert_eq!(h.error_count(), 0, "CancelOther preemption must not count as an error");
      // Manual trigger while run 2 is in-flight -> drops run 2 and starts run 3 (which completes immediately).
      assert!(h.trigger(), "CancelOther must accept manual trigger while running");
      yield_until(|| run2_dropped.load(Ordering::SeqCst) && started.load(Ordering::SeqCst) == 3 && !h.is_running(), "cancel_other trigger cancels run 2").await;
      assert_eq!(h.error_count(), 0);
      assert!(h.is_active());
      h.cancel();
    }

    // 4. AllowAll: overlapping ticks and manual triggers execute concurrently.
    {
      struct ActiveGuard(Arc<AtomicUsize>);
      impl Drop for ActiveGuard {
        fn drop(&mut self) {
          self.0.fetch_sub(1, Ordering::SeqCst);
        }
      }
      let gate = Arc::new(Notify::new());
      let active_now = Arc::new(AtomicUsize::new(0));
      let peak_active = Arc::new(AtomicUsize::new(0));
      let started = Arc::new(AtomicUsize::new(0));
      let (g_c, a_c, p_c, s_c) = (Arc::clone(&gate), Arc::clone(&active_now), Arc::clone(&peak_active), Arc::clone(&started));
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::AllowAll), move || {
          let (g, a, p, s) = (Arc::clone(&g_c), Arc::clone(&a_c), Arc::clone(&p_c), Arc::clone(&s_c));
          async move {
            s.fetch_add(1, Ordering::SeqCst);
            let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
            let _guard = ActiveGuard(a);
            p.fetch_max(cur, Ordering::SeqCst);
            g.notified().await;
          }
        })
        .unwrap();
      assert_eq!(h.overlap(), Some(OverlapPolicy::AllowAll));
      adv_y(50).await;
      adv_y(50).await;
      yield_until(|| active_now.load(Ordering::SeqCst) == 2, "allow_all 2 concurrent ticks").await;
      assert!(h.is_running());
      // Two concurrent manual triggers on top of the two running ticks.
      assert!(h.trigger());
      assert!(h.trigger());
      yield_until(|| active_now.load(Ordering::SeqCst) == 4, "allow_all 4 concurrent runs").await;
      assert_eq!(peak_active.load(Ordering::SeqCst), 4);
      h.cancel();
      yield_until(|| active_now.load(Ordering::SeqCst) == 0 && !h.is_running(), "allow_all cancel cleans up").await;
      assert!(timer.wait_idle(Some(secs(1))).await);
    }

    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn allow_all_stop_on_error_and_max_consecutive_failures_async_and_sync_panic() {
    use cordis_timer::OverlapPolicy;
    let (root, timer) = (Context::new(), TimerService);
    let _err_sub = root.on_error(|_| Ok(())).unwrap();

    // 1. AllowAll + StopOnError halts on async error.
    {
      let calls = Arc::new(AtomicUsize::new(0));
      let calls_c = Arc::clone(&calls);
      let h = timer
        .try_schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::AllowAll).with_failure_policy(FailurePolicy::StopOnError), move || {
          let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
          async move { if n == 1 { Err(CoreError::custom("allow_all async failure")) } else { Ok(()) } }
        })
        .unwrap();
      adv_y(50).await;
      yield_until(|| !h.is_active() && !h.is_running(), "allow_all stop_on_error async halt").await;
      assert_eq!((calls.load(Ordering::SeqCst), h.error_count(), h.consecutive_failures()), (1, 1, 1));
      assert!(!h.is_cancelled());
      adv_y(250).await;
      assert_eq!(calls.load(Ordering::SeqCst), 1, "stopped AllowAll job must not fire again");
    }

    // 2. AllowAll + StopOnError halts on synchronous task-factory panic.
    {
      let calls = Arc::new(AtomicUsize::new(0));
      let calls_c = Arc::clone(&calls);
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::AllowAll).with_failure_policy(FailurePolicy::StopOnError), move || {
          calls_c.fetch_add(1, Ordering::SeqCst);
          if true {
            panic!("allow_all sync factory panic");
          }
          async {}
        })
        .unwrap();
      adv_y(50).await;
      yield_until(|| !h.is_active() && !h.is_running(), "allow_all stop_on_error sync panic halt").await;
      assert_eq!((calls.load(Ordering::SeqCst), h.error_count(), h.consecutive_failures()), (1, 1, 1));
      assert!(!h.is_cancelled());
      adv_y(250).await;
      assert_eq!(calls.load(Ordering::SeqCst), 1, "stopped AllowAll job after sync panic must not fire again");
    }

    // 3. AllowAll + max_consecutive_failures(2) halts across mixed sync factory panic + async error.
    {
      let calls = Arc::new(AtomicUsize::new(0));
      let calls_c = Arc::clone(&calls);
      let h = timer
        .try_schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::AllowAll).with_max_consecutive_failures(2), move || {
          let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
          if n == 1 {
            panic!("allow_all factory panic 1");
          }
          async move { Err::<(), CoreError>(CoreError::custom(format!("allow_all async err {n}"))) }
        })
        .unwrap();
      adv_y(50).await;
      yield_until(|| h.error_count() == 1, "allow_all streak 1").await;
      assert!(h.is_active(), "must remain active after 1 of 2 failures");
      adv_y(50).await;
      yield_until(|| !h.is_active() && !h.is_running(), "allow_all streak 2 halt").await;
      assert_eq!((calls.load(Ordering::SeqCst), h.error_count(), h.consecutive_failures()), (2, 2, 2));
      assert!(!h.is_cancelled());
      adv_y(250).await;
      assert_eq!(calls.load(Ordering::SeqCst), 2, "AllowAll job halted by max_consecutive_failures must not fire again");
    }

    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn allow_all_active_tracking_retained_while_callbacks_in_flight() {
    use cordis_timer::OverlapPolicy;
    use tokio::sync::Notify;
    let (root, timer) = (Context::new(), TimerService);
    let _err_sub = root.on_error(|_| Ok(())).unwrap();

    // 1. max_runs reached while both spawned callbacks are still in flight: must stay active/tracked until all finish.
    {
      let gate1 = Arc::new(Notify::new());
      let gate2 = Arc::new(Notify::new());
      let started = Arc::new(AtomicUsize::new(0));
      let (g1, g2, s_c) = (Arc::clone(&gate1), Arc::clone(&gate2), Arc::clone(&started));
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_name("allow-all-max").with_group("allow-grp").with_overlap(OverlapPolicy::AllowAll).with_max_runs(2), move || {
          let n = s_c.fetch_add(1, Ordering::SeqCst) + 1;
          let gate = if n == 1 { Arc::clone(&g1) } else { Arc::clone(&g2) };
          async move {
            gate.notified().await;
          }
        })
        .unwrap();
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1, "allow_all max_runs run 1").await;
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 2, "allow_all max_runs run 2").await;
      // Give repeat_loop a chance to observe max_runs == 2.
      for _ in 0..8 {
        tokio::task::yield_now().await;
      }
      assert!(h.is_active(), "job must remain active while AllowAll callbacks are in flight");
      assert!(h.is_running(), "job must remain running while AllowAll callbacks are in flight");
      assert_eq!(h.next_run(), None, "stopped AllowAll job must not expose a future next_run");
      assert!(!h.trigger(), "stopped AllowAll job must reject new manual triggers");
      assert_eq!(timer.active_count(), 1);
      assert!(timer.has_job("allow-all-max"));
      assert!(timer.job_by_name("allow-all-max").is_some());
      assert_eq!(timer.jobs_in_group("allow-grp").len(), 1);
      assert_eq!(timer.schedule_in(&root, TimerSchedule::After(secs(1)), opts().with_name("allow-all-max"), || async {}).unwrap_err(), ScheduleError::DuplicateName);

      // Finish run 1; run 2 is still in flight so tracking must stay alive.
      gate1.notify_one();
      for _ in 0..8 {
        tokio::task::yield_now().await;
      }
      assert!(h.is_active());
      assert!(h.is_running());
      assert_eq!(timer.active_count(), 1);
      assert!(timer.has_job("allow-all-max"));

      // Finish run 2; now the job must finish and evict cleanly.
      gate2.notify_one();
      yield_until(|| !h.is_active() && !h.is_running(), "allow_all max_runs clean eviction").await;
      assert!(!h.is_cancelled());
      assert_eq!(timer.active_count(), 0);
      assert!(!timer.has_job("allow-all-max"));
      assert!(timer.jobs_in_group("allow-grp").is_empty());
    }

    // 2. StopOnError while a sibling AllowAll run is still in flight: stays tracked until sibling completes.
    {
      let gate = Arc::new(Notify::new());
      let started = Arc::new(AtomicUsize::new(0));
      let (g_c, s_c) = (Arc::clone(&gate), Arc::clone(&started));
      let h = timer
        .try_schedule_in(
          &root,
          TimerSchedule::Every(ms(50)),
          opts().with_name("allow-all-err").with_group("allow-err-grp").with_overlap(OverlapPolicy::AllowAll).with_failure_policy(FailurePolicy::StopOnError),
          move || {
            let n = s_c.fetch_add(1, Ordering::SeqCst) + 1;
            let g = Arc::clone(&g_c);
            async move {
              if n == 1 {
                g.notified().await;
                Ok(())
              } else {
                Err(CoreError::custom("run 2 failed while run 1 in flight"))
              }
            }
          },
        )
        .unwrap();
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1, "allow_all sibling run 1").await;
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 2 && h.error_count() == 1, "allow_all sibling run 2 failed").await;
      adv_y(200).await;
      assert_eq!(started.load(Ordering::SeqCst), 2, "StopOnError must prevent run 3 while run 1 is still in flight");
      assert!(h.is_active(), "must remain active while run 1 is still in flight");
      assert!(h.is_running());
      assert_eq!(timer.active_count(), 1);
      assert!(timer.has_job("allow-all-err"));
      assert_eq!(timer.jobs_in_group("allow-err-grp").len(), 1);
      assert!(!h.trigger());

      gate.notify_one();
      yield_until(|| !h.is_active() && !h.is_running(), "allow_all sibling completion & eviction").await;
      assert!(!h.is_cancelled());
      assert_eq!(timer.active_count(), 0);
      assert!(!timer.has_job("allow-all-err"));
      assert!(timer.jobs_in_group("allow-err-grp").is_empty());
    }

    // 3. Graceful drain with in-flight AllowAll callbacks lets them finish cleanly before returning Idle.
    {
      let gate = Arc::new(Notify::new());
      let started = Arc::new(AtomicUsize::new(0));
      let completed = Arc::new(AtomicUsize::new(0));
      let (g_c, s_c, c_c) = (Arc::clone(&gate), Arc::clone(&started), Arc::clone(&completed));
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_name("allow-all-drain").with_overlap(OverlapPolicy::AllowAll), move || {
          let (g, s, c) = (Arc::clone(&g_c), Arc::clone(&s_c), Arc::clone(&c_c));
          async move {
            s.fetch_add(1, Ordering::SeqCst);
            g.notified().await;
            c.fetch_add(1, Ordering::SeqCst);
          }
        })
        .unwrap();
      adv_y(50).await;
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 2, "allow_all drain 2 in-flight").await;
      let mut drain_fut = std::pin::pin!(timer.drain(Some(secs(5))));
      tokio::task::yield_now().await;
      assert!(futures_poll_once(&mut drain_fut).is_pending(), "drain must wait for in-flight AllowAll runs");
      assert!(h.is_running());
      gate.notify_waiters();
      let outcome = drain_fut.await;
      assert_eq!(outcome, DrainOutcome::Idle);
      assert_eq!(completed.load(Ordering::SeqCst), 2, "both in-flight AllowAll runs must finish cleanly during drain");
      yield_until(|| !h.is_active() && timer.active_count() == 0, "allow_all drain post-eviction").await;
    }

    root.fiber().dispose().await.unwrap();
  }

  fn futures_poll_once<F: Future + Unpin>(fut: &mut F) -> std::task::Poll<F::Output> {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    std::pin::Pin::new(fut).poll(&mut cx)
  }

  #[tokio::test(start_paused = true)]
  async fn cancel_other_reschedule_pause_resume_long_timeout_and_graceful_drain() {
    use cordis_timer::OverlapPolicy;
    use tokio::sync::Notify;
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
      fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
      }
    }
    let (root, timer) = (Context::new(), TimerService);
    let _err_sub = root.on_error(|_| Ok(())).unwrap();

    // 1. Dynamic reschedule() while running updates the preemption deadline instead of using stale cached next_tick.
    {
      let run1_dropped = Arc::new(AtomicBool::new(false));
      let started = Arc::new(AtomicUsize::new(0));
      let (d1, s_c) = (Arc::clone(&run1_dropped), Arc::clone(&started));
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(secs(10)), opts().with_overlap(OverlapPolicy::CancelOther), move || {
          let (d1, s) = (Arc::clone(&d1), Arc::clone(&s_c));
          async move {
            let n = s.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
              let _flag = DropFlag(d1);
              std::future::pending::<()>().await;
            }
          }
        })
        .unwrap();
      adv_sy(10).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "cancel_other reschedule run 1").await;
      // Shorten cadence from 10s to 50ms while run 1 is in flight -> must preempt after 50ms, not 10s.
      h.reschedule(TimerSchedule::Every(ms(50))).unwrap();
      adv_y(50).await;
      yield_until(|| run1_dropped.load(Ordering::SeqCst) && started.load(Ordering::SeqCst) == 2 && !h.is_running(), "cancel_other rescheduled preemption").await;
      assert_eq!(h.error_count(), 0);
      h.cancel();
    }

    // 2. pause() suppresses preemption and resume() while still running re-enables preemption.
    {
      let run1_dropped = Arc::new(AtomicBool::new(false));
      let started = Arc::new(AtomicUsize::new(0));
      let (d1, s_c) = (Arc::clone(&run1_dropped), Arc::clone(&started));
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(OverlapPolicy::CancelOther), move || {
          let (d1, s) = (Arc::clone(&d1), Arc::clone(&s_c));
          async move {
            let n = s.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
              let _flag = DropFlag(d1);
              std::future::pending::<()>().await;
            }
          }
        })
        .unwrap();
      adv_y(100).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "cancel_other pause/resume run 1").await;
      assert!(h.pause());
      adv_y(500).await;
      assert!(!run1_dropped.load(Ordering::SeqCst), "paused CancelOther must not preempt in-flight run");
      assert_eq!(started.load(Ordering::SeqCst), 1);
      assert!(h.resume());
      adv_y(100).await;
      yield_until(|| run1_dropped.load(Ordering::SeqCst) && started.load(Ordering::SeqCst) == 2 && !h.is_running(), "cancel_other resumed preemption").await;
      assert_eq!(h.error_count(), 0);
      h.cancel();
    }

    // 3. run_timeout > 60s on a CancelOther cron job fires accurately at 90s (not reset at 60s wall-clock cap).
    {
      let started = Arc::new(AtomicUsize::new(0));
      let s_c = Arc::clone(&started);
      // Every 10 minutes -> next tick is far beyond the 90s run_timeout, so 60s wall-clock sleep cap wakes up mid-run.
      let h = timer
        .schedule_in(&root, TimerSchedule::Cron(cron("0 */10 * * * *")), opts().with_overlap(OverlapPolicy::CancelOther).with_run_timeout(secs(90)), move || {
          let s = Arc::clone(&s_c);
          async move {
            s.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
          }
        })
        .unwrap();
      let first_target = h.next_run().expect("cron next_run");
      let now_ms = clock_now_ms(&root, &timer);
      adv_y(first_target.saturating_sub(now_ms).max(1) as u64).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "cancel_other long timeout run 1").await;
      // Advance 60s (crosses WALL_CLOCK_MAX_SLEEP_CHUNK) -> still running, not timed out yet.
      adv_sy(60).await;
      assert!(h.is_running());
      assert_eq!(h.error_count(), 0);
      // Advance remaining 30s (total 90s) -> must time out now.
      adv_sy(30).await;
      yield_until(|| h.error_count() == 1 && !h.is_running(), "cancel_other 90s run_timeout fired").await;
      h.cancel();
    }

    // 4. Graceful drain while a CancelOther callback is in flight lets it finish cleanly without cancellation.
    {
      let gate = Arc::new(Notify::new());
      let started = Arc::new(AtomicBool::new(false));
      let completed = Arc::new(AtomicBool::new(false));
      let dropped_early = Arc::new(AtomicBool::new(false));
      let (g_c, s_c, c_c, d_c) = (Arc::clone(&gate), Arc::clone(&started), Arc::clone(&completed), Arc::clone(&dropped_early));
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::CancelOther), move || {
          let (g, s, c, d) = (Arc::clone(&g_c), Arc::clone(&s_c), Arc::clone(&c_c), Arc::clone(&d_c));
          async move {
            s.store(true, Ordering::SeqCst);
            let _drop_guard = DropFlag(d);
            g.notified().await;
            c.store(true, Ordering::SeqCst);
          }
        })
        .unwrap();
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) && h.is_running(), "cancel_other drain run 1").await;
      let mut drain_fut = std::pin::pin!(timer.drain(Some(secs(5))));
      tokio::task::yield_now().await;
      assert!(futures_poll_once(&mut drain_fut).is_pending(), "drain must wait for in-flight CancelOther callback");
      // Even advancing past the original 50ms cadence must not preempt or cancel the draining run.
      adv_y(200).await;
      assert!(!dropped_early.load(Ordering::SeqCst), "graceful drain must not cancel in-flight CancelOther callback");
      assert!(!completed.load(Ordering::SeqCst));
      gate.notify_one();
      let outcome = drain_fut.await;
      assert_eq!(outcome, DrainOutcome::Idle);
      assert!(completed.load(Ordering::SeqCst), "in-flight CancelOther callback must complete cleanly");
      assert_eq!(h.error_count(), 0);
      assert!(!h.is_cancelled());
      assert_eq!(timer.active_count(), 0);
    }

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn allow_all_in_flight_reschedule_and_pause_resume_continue_firing() {
    let root = Context::new();
    let timer = TimerService;
    {
      let slow_gate = Arc::new(tokio::sync::Notify::new());
      let started = Arc::new(AtomicUsize::new(0));
      let completed = Arc::new(AtomicUsize::new(0));
      let gc = Arc::clone(&slow_gate);
      let sc = Arc::clone(&started);
      let cc = Arc::clone(&completed);
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(secs(10)), opts().with_overlap(OverlapPolicy::AllowAll), move || {
          let n = sc.fetch_add(1, Ordering::SeqCst) + 1;
          let g = Arc::clone(&gc);
          let c = Arc::clone(&cc);
          async move {
            if n == 1 {
              g.notified().await;
            }
            c.fetch_add(1, Ordering::SeqCst);
          }
        })
        .unwrap();
      adv_sy(10).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "allow_all resched run 1").await;
      h.reschedule(TimerSchedule::Every(ms(50))).unwrap();
      let nr = h.next_run().expect("allow_all in-flight reschedule must populate next_run immediately");
      let now_ms = clock_now_ms(&root, &timer);
      assert!(nr >= now_ms && nr <= now_ms + 60, "expected next_run near +50ms, got delta {}", nr - now_ms);
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 2 && completed.load(Ordering::SeqCst) == 1, "allow_all resched run 2").await;
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 3 && completed.load(Ordering::SeqCst) == 2, "allow_all resched run 3").await;
      assert!(h.is_running());
      slow_gate.notify_one();
      yield_until(|| completed.load(Ordering::SeqCst) == 3 && !h.is_running(), "allow_all resched slow done").await;
      h.cancel();
    }
    {
      let slow_gate = Arc::new(tokio::sync::Notify::new());
      let started = Arc::new(AtomicUsize::new(0));
      let completed = Arc::new(AtomicUsize::new(0));
      let gc = Arc::clone(&slow_gate);
      let sc = Arc::clone(&started);
      let cc = Arc::clone(&completed);
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(OverlapPolicy::AllowAll), move || {
          let n = sc.fetch_add(1, Ordering::SeqCst) + 1;
          let g = Arc::clone(&gc);
          let c = Arc::clone(&cc);
          async move {
            if n == 1 {
              g.notified().await;
            }
            c.fetch_add(1, Ordering::SeqCst);
          }
        })
        .unwrap();
      adv_y(100).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "allow_all pause run 1").await;
      adv_y(40).await;
      assert!(h.pause());
      assert_eq!(h.next_run(), None);
      adv_y(500).await;
      assert_eq!(started.load(Ordering::SeqCst), 1, "paused AllowAll must not fire new ticks");
      assert!(h.resume());
      let nr = h.next_run().expect("allow_all in-flight resume must restore next_run immediately");
      let now_ms = clock_now_ms(&root, &timer);
      assert!(nr >= now_ms && nr <= now_ms + 70, "expected remaining ~60ms after resume, got delta {}", nr - now_ms);
      adv_y(60).await;
      yield_until(|| started.load(Ordering::SeqCst) == 2 && completed.load(Ordering::SeqCst) == 1, "allow_all resumed run 2").await;
      assert!(h.is_running());
      slow_gate.notify_one();
      yield_until(|| completed.load(Ordering::SeqCst) == 2 && !h.is_running(), "allow_all pause/resume slow done").await;
      h.cancel();
    }
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cancel_other_next_run_accuracy_and_manual_trigger_preserves_preemption() {
    struct SetBoolOnDrop(Arc<AtomicBool>);
    impl Drop for SetBoolOnDrop {
      fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
      }
    }
    struct CountOnDrop(Arc<AtomicUsize>);
    impl Drop for CountOnDrop {
      fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
      }
    }

    let root = Context::new();
    let timer = TimerService;
    {
      let started = Arc::new(AtomicUsize::new(0));
      let dropped = Arc::new(AtomicUsize::new(0));
      let sc = Arc::clone(&started);
      let dc = Arc::clone(&dropped);
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(OverlapPolicy::CancelOther), move || {
          let s = Arc::clone(&sc);
          let d = Arc::clone(&dc);
          async move {
            let n = s.fetch_add(1, Ordering::SeqCst) + 1;
            if n <= 3 {
              let _cd = CountOnDrop(d);
              std::future::pending::<()>().await;
            }
          }
        })
        .unwrap();
      let t0 = h.next_run().expect("initial next_run");
      adv_y(100).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "co nr 1").await;
      let t1 = h.next_run().expect("next_run during active CancelOther run 1");
      assert!(t1 > t0, "next_run must advance while CancelOther run 1 is active: t0={t0}, t1={t1}");
      let list1 = h.next_runs(3);
      assert_eq!(list1.len(), 3);
      assert_eq!(list1[0], t1);
      assert!(list1[1] > list1[0] && list1[2] > list1[1]);
      adv_y(100).await;
      yield_until(|| started.load(Ordering::SeqCst) == 2 && dropped.load(Ordering::SeqCst) == 1, "co nr 2").await;
      let t2 = h.next_run().expect("next_run during active CancelOther run 2");
      assert!(t2 > t1, "next_run must advance across consecutive cancellations: t1={t1}, t2={t2}");
      assert!(h.pause());
      for _ in 0..4 {
        tokio::task::yield_now().await;
      }
      assert_eq!(h.next_run(), None);
      assert!(h.next_runs(3).is_empty());
      assert!(h.resume());
      yield_until(|| h.next_run().is_some(), "co nr resumed").await;
      h.reschedule(TimerSchedule::Every(ms(40))).unwrap();
      yield_until(|| h.next_run().is_some(), "co nr resched").await;
      let nr_resched = h.next_run().expect("next_run after mid-run reschedule");
      let now_ms = clock_now_ms(&root, &timer);
      assert!(nr_resched >= now_ms && nr_resched <= now_ms + 50, "expected rescheduled next_run near +40ms, got {}", nr_resched - now_ms);
      h.cancel();
    }
    {
      let started = Arc::new(AtomicUsize::new(0));
      let sc = Arc::clone(&started);
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::CancelOther).with_max_runs(2), move || {
          let s = Arc::clone(&sc);
          async move {
            let n = s.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 2 {
              std::future::pending::<()>().await;
            }
          }
        })
        .unwrap();
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1, "co max_runs 1").await;
      assert!(h.next_run().is_some());
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 2 && h.is_running(), "co max_runs 2").await;
      assert_eq!(h.next_run(), None);
      assert!(h.next_runs(3).is_empty());
      h.cancel();
    }
    {
      let now_ms = clock_now_ms(&root, &timer);
      let started = Arc::new(AtomicUsize::new(0));
      let sc = Arc::clone(&started);
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(OverlapPolicy::CancelOther).with_end_at_ms(now_ms + 150), move || {
          let s = Arc::clone(&sc);
          async move {
            s.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
          }
        })
        .unwrap();
      adv_y(100).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "co end_at 1").await;
      assert_eq!(h.next_run(), None, "next_run must be None when end_at_ms precludes next tick");
      assert!(h.next_runs(3).is_empty());
      h.cancel();
    }
    {
      let started = Arc::new(AtomicUsize::new(0));
      let manual_dropped = Arc::new(AtomicBool::new(false));
      let sc = Arc::clone(&started);
      let dc = Arc::clone(&manual_dropped);
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(OverlapPolicy::CancelOther), move || {
          let s = Arc::clone(&sc);
          let d = Arc::clone(&dc);
          async move {
            let n = s.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
              let _drop = SetBoolOnDrop(d);
              std::future::pending::<()>().await;
            }
          }
        })
        .unwrap();
      adv_y(20).await;
      assert!(h.trigger(), "manual trigger on unpaused CancelOther must succeed");
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "co manual trigger running").await;
      assert!(h.next_run().is_some(), "periodic next_run must be preserved after manual trigger");
      adv_y(80).await;
      yield_until(|| manual_dropped.load(Ordering::SeqCst) && started.load(Ordering::SeqCst) == 2 && !h.is_running(), "co periodic preempted manual trigger").await;
      h.cancel();
    }
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn job_context_metadata_across_kinds_manual_trigger_and_allow_all_isolation() {
    let root = Context::new();
    let timer = TimerService;
    let _err_sub = root.on_error(|_| Ok(())).unwrap();
    {
      let seen = Arc::new(Mutex::new(None::<(u64, Option<String>, u64, i64, i64, bool, bool)>));
      let sc = Arc::clone(&seen);
      let h = timer.after_in_with_context(&root, ms(50), move |jctx: JobContext| {
        let s = Arc::clone(&sc);
        async move {
          *s.lock().unwrap() =
            Some((jctx.job_id(), jctx.name().map(str::to_owned), jctx.run_number(), jctx.scheduled_fire_time_ms(), jctx.fire_time_ms(), jctx.is_manual_trigger(), jctx.deadline().is_some()));
        }
      });
      let expected_sched = h.next_run().expect("after next_run");
      adv_y(50).await;
      yield_until(|| seen.lock().unwrap().is_some(), "after_in_with_context ran").await;
      let (id, name, run_num, sched_ms, fire_ms, manual, has_dl) = seen.lock().unwrap().take().unwrap();
      assert_eq!(id, h.id());
      assert_eq!(name, None);
      assert_eq!(run_num, 1);
      assert!(!manual);
      assert!(!has_dl);
      assert_eq!(sched_ms, expected_sched);
      assert!(fire_ms >= sched_ms);
    }
    {
      let runs_log = Arc::new(Mutex::new(Vec::<(u64, Option<String>, u64, bool, bool)>::new()));
      let rl = Arc::clone(&runs_log);
      let h = timer
        .try_schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), opts().with_name("ctx-every").with_run_timeout(secs(2)), move |jctx: JobContext| {
          let rl = Arc::clone(&rl);
          async move {
            rl.lock().unwrap().push((jctx.job_id(), jctx.name().map(str::to_owned), jctx.run_number(), jctx.is_manual_trigger(), jctx.deadline().is_some()));
            Ok::<(), CoreError>(())
          }
        })
        .unwrap();
      adv_y(100).await;
      yield_until(|| runs_log.lock().unwrap().len() == 1, "ctx every run 1").await;
      assert!(h.trigger());
      yield_until(|| runs_log.lock().unwrap().len() == 2, "ctx every manual trigger").await;
      let log = runs_log.lock().unwrap().clone();
      assert_eq!(log[0], (h.id(), Some("ctx-every".to_owned()), 1, false, true));
      assert_eq!(log[1], (h.id(), Some("ctx-every".to_owned()), 2, true, true));
      h.cancel();
    }
    {
      let seen = Arc::new(Mutex::new(None::<(u64, u64, i64)>));
      let sc = Arc::clone(&seen);
      let h = timer.cron_in_with_context(&root, cron("0 * * * * *"), move |jctx: JobContext| {
        let s = Arc::clone(&sc);
        async move {
          *s.lock().unwrap() = Some((jctx.job_id(), jctx.run_number(), jctx.scheduled_fire_time_ms()));
        }
      });
      let target = h.next_run().expect("cron next_run");
      let delta = target.saturating_sub(clock_now_ms(&root, &timer)).max(1) as u64;
      adv_y(delta).await;
      yield_until(|| seen.lock().unwrap().is_some(), "cron_in_with_context ran").await;
      let (id, run_num, sched_ms) = seen.lock().unwrap().take().unwrap();
      assert_eq!(id, h.id());
      assert_eq!(run_num, 1);
      assert_eq!(sched_ms, target);
      h.cancel();
    }
    {
      let g2 = Arc::new(tokio::sync::Notify::new());
      let ctxs = Arc::new(Mutex::new(Vec::<JobContext>::new()));
      let g2c = Arc::clone(&g2);
      let cc = Arc::clone(&ctxs);
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::AllowAll).with_run_timeout(ms(80)).with_max_runs(2), move |jctx: JobContext| {
          let g2 = Arc::clone(&g2c);
          cc.lock().unwrap().push(jctx.clone());
          async move {
            if jctx.run_number() == 1 {
              jctx.cancelled().await;
            } else {
              g2.notified().await;
            }
          }
        })
        .unwrap();
      adv_y(50).await;
      yield_until(|| ctxs.lock().unwrap().len() == 1, "allow_all ctx 1").await;
      adv_y(50).await;
      yield_until(|| ctxs.lock().unwrap().len() == 2, "allow_all ctx 2").await;
      adv_y(40).await;
      yield_until(|| h.error_count() == 1, "allow_all ctx 1 timed out").await;
      let snapshot = ctxs.lock().unwrap().clone();
      assert_eq!(snapshot[0].run_number(), 1);
      assert_eq!(snapshot[1].run_number(), 2);
      assert!(snapshot[0].is_cancelled(), "run 1 must be cancelled on its own timeout");
      assert!(!snapshot[1].is_cancelled(), "run 2 must remain uncancelled when run 1 times out");
      g2.notify_one();
      yield_until(|| !h.is_active() && !h.is_running(), "allow_all ctx done").await;
    }
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn job_context_group_fire_times_and_consecutive_failures() {
    let root = Context::new();
    let timer = TimerService;
    let _err_sub = root.on_error(|_| Ok(())).unwrap();

    // 1. One-shot After: group present, previous_fire_time_ms == None, next_fire_time_ms == None, consecutive_failures == 0.
    {
      let seen = Arc::new(Mutex::new(None::<(Option<String>, Option<i64>, Option<i64>, u64)>));
      let sc = Arc::clone(&seen);
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::After(ms(50)), opts().with_group("oneshots"), move |jctx: JobContext| {
          let sc = Arc::clone(&sc);
          async move {
            *sc.lock().unwrap() = Some((jctx.group().map(str::to_owned), jctx.previous_fire_time_ms(), jctx.next_fire_time_ms(), jctx.consecutive_failures()));
          }
        })
        .unwrap();
      adv_y(50).await;
      yield_until(|| seen.lock().unwrap().is_some(), "oneshot metadata").await;
      assert_eq!(seen.lock().unwrap().take().unwrap(), (Some("oneshots".to_owned()), None, None, 0));
      h.cancel();
    }

    // 2. Repeating Every(100ms) with max_runs(3): verifies initial fire, subsequent fire, and final max_runs fire.
    {
      let log = Arc::new(Mutex::new(Vec::<(Option<String>, i64, Option<i64>, Option<i64>, u64)>::new()));
      let lc = Arc::clone(&log);
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), opts().with_group("workers").with_max_runs(3), move |jctx: JobContext| {
          let lc = Arc::clone(&lc);
          async move {
            lc.lock().unwrap().push((jctx.group().map(str::to_owned), jctx.fire_time_ms(), jctx.previous_fire_time_ms(), jctx.next_fire_time_ms(), jctx.consecutive_failures()));
          }
        })
        .unwrap();
      for _ in 0..3 {
        adv_y(100).await;
      }
      yield_until(|| !h.is_active() && log.lock().unwrap().len() == 3, "every 3 runs").await;
      let entries = log.lock().unwrap().clone();
      assert_eq!(entries[0].0.as_deref(), Some("workers"));
      assert_eq!(entries[0].2, None, "initial fire must have previous_fire_time_ms == None");
      assert_eq!(entries[0].3, Some(entries[0].1 + 100), "run 1 must expose next_fire_time_ms");
      assert_eq!(entries[0].4, 0);

      assert_eq!(entries[1].2, Some(entries[0].1), "run 2 previous_fire_time_ms must equal run 1 fire_time_ms");
      assert_eq!(entries[1].3, Some(entries[1].1 + 100), "run 2 must expose next_fire_time_ms");
      assert_eq!(entries[1].4, 0);

      assert_eq!(entries[2].2, Some(entries[1].1), "run 3 previous_fire_time_ms must equal run 2 fire_time_ms");
      assert_eq!(entries[2].3, None, "final max_runs fire must have next_fire_time_ms == None");
      assert_eq!(entries[2].4, 0);
    }

    // 3. Failure retries with Backoff + recovery: consecutive_failures increments 0 -> 1 -> 2 -> 0.
    {
      let log = Arc::new(Mutex::new(Vec::<(u64, u64, Option<i64>, Option<i64>)>::new()));
      let lc = Arc::clone(&log);
      let h = timer
        .try_schedule_in_with_context(
          &root,
          TimerSchedule::Every(ms(100)),
          opts().with_group("retry-group").with_max_runs(4).with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(50), max_delay: ms(200), multiplier: 2 }),
          move |jctx: JobContext| {
            let lc = Arc::clone(&lc);
            async move {
              lc.lock().unwrap().push((jctx.run_number(), jctx.consecutive_failures(), jctx.previous_fire_time_ms(), jctx.next_fire_time_ms()));
              if jctx.run_number() <= 2 { Err(CoreError::custom("boom")) } else { Ok(()) }
            }
          },
        )
        .unwrap();
      // Run 1 at +100ms (fails) -> backoff +50ms -> Run 2 (fails) -> backoff +100ms -> Run 3 (ok) -> normal +100ms -> Run 4 (ok).
      for step in [100, 50, 100, 100] {
        adv_y(step).await;
      }
      yield_until(|| !h.is_active() && log.lock().unwrap().len() == 4, "retry 4 runs").await;
      let entries = log.lock().unwrap().clone();
      assert_eq!(entries[0].0, 1);
      assert_eq!(entries[0].1, 0, "run 1 sees 0 consecutive failures");
      assert_eq!(entries[0].2, None);
      assert!(entries[0].3.is_some());

      assert_eq!(entries[1].0, 2);
      assert_eq!(entries[1].1, 1, "run 2 retry sees 1 consecutive failure");
      assert!(entries[1].2.is_some());
      assert!(entries[1].3.is_some());

      assert_eq!(entries[2].0, 3);
      assert_eq!(entries[2].1, 2, "run 3 retry sees 2 consecutive failures");
      assert!(entries[2].2.is_some());
      assert!(entries[2].3.is_some());

      assert_eq!(entries[3].0, 4);
      assert_eq!(entries[3].1, 0, "run 4 after recovery sees 0 consecutive failures");
      assert!(entries[3].2.is_some());
      assert_eq!(entries[3].3, None, "final run has next_fire_time_ms == None");
    }

    // 4. Cron with OverlapPolicy::CancelOther exposes group, previous_fire_time_ms, and next_fire_time_ms.
    {
      let log = Arc::new(Mutex::new(Vec::<(Option<String>, i64, Option<i64>, Option<i64>)>::new()));
      let lc = Arc::clone(&log);
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::Cron(cron("* * * * * *")), opts().with_group("cron-g").with_overlap(OverlapPolicy::CancelOther).with_max_runs(2), move |jctx: JobContext| {
          let lc = Arc::clone(&lc);
          async move {
            lc.lock().unwrap().push((jctx.group().map(str::to_owned), jctx.fire_time_ms(), jctx.previous_fire_time_ms(), jctx.next_fire_time_ms()));
          }
        })
        .unwrap();
      let first = h.next_run().expect("cron first");
      let delta = first.saturating_sub(clock_now_ms(&root, &timer)).max(1) as u64;
      adv_y(delta).await;
      adv_y(1_000).await;
      yield_until(|| !h.is_active() && log.lock().unwrap().len() == 2, "cron cancel_other 2 runs").await;
      let entries = log.lock().unwrap().clone();
      assert_eq!(entries[0].0.as_deref(), Some("cron-g"));
      assert_eq!(entries[0].2, None);
      assert_eq!(entries[0].3, Some(first + 1_000));
      assert_eq!(entries[1].2, Some(entries[0].1));
      assert_eq!(entries[1].3, None);
    }

    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn job_context_cooperative_cancel_on_cancel_timeout_preempt_dispose_and_drain() {
    let root = Context::new();
    let timer = TimerService;
    let _err_sub = root.on_error(|_| Ok(())).unwrap();
    {
      let started = Arc::new(AtomicBool::new(false));
      let cleaned = Arc::new(AtomicBool::new(false));
      let sc = Arc::clone(&started);
      let cc = Arc::clone(&cleaned);
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::After(ms(10)), opts().with_cancel_grace_period(ms(50)), move |jctx: JobContext| {
          let s = Arc::clone(&sc);
          let c = Arc::clone(&cc);
          async move {
            s.store(true, Ordering::SeqCst);
            jctx.cancelled().await;
            tokio::task::yield_now().await;
            c.store(true, Ordering::SeqCst);
          }
        })
        .unwrap();
      adv_y(10).await;
      yield_until(|| started.load(Ordering::SeqCst) && h.is_running(), "coop cancel started").await;
      h.cancel();
      yield_until(|| cleaned.load(Ordering::SeqCst) && !h.is_running(), "coop cancel cleaned").await;
      assert!(h.is_cancelled());
    }
    {
      let started = Arc::new(AtomicBool::new(false));
      let cleaned = Arc::new(AtomicBool::new(false));
      let sc = Arc::clone(&started);
      let cc = Arc::clone(&cleaned);
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::After(ms(10)), opts().with_run_timeout(ms(40)), move |jctx: JobContext| {
          let s = Arc::clone(&sc);
          let c = Arc::clone(&cc);
          async move {
            s.store(true, Ordering::SeqCst);
            jctx.cancelled().await;
            c.store(true, Ordering::SeqCst);
          }
        })
        .unwrap();
      adv_y(10).await;
      yield_until(|| started.load(Ordering::SeqCst) && h.is_running(), "coop timeout started").await;
      adv_y(40).await;
      yield_until(|| cleaned.load(Ordering::SeqCst) && h.error_count() == 1 && !h.is_running(), "coop timeout cleaned").await;
    }
    {
      let started = Arc::new(AtomicUsize::new(0));
      let preempt_cleaned = Arc::new(AtomicBool::new(false));
      let sc = Arc::clone(&started);
      let pc = Arc::clone(&preempt_cleaned);
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::Every(ms(50)), opts().with_overlap(OverlapPolicy::CancelOther), move |jctx: JobContext| {
          let s = Arc::clone(&sc);
          let p = Arc::clone(&pc);
          async move {
            let n = s.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
              jctx.cancelled().await;
              p.store(true, Ordering::SeqCst);
            }
          }
        })
        .unwrap();
      adv_y(50).await;
      yield_until(|| started.load(Ordering::SeqCst) == 1 && h.is_running(), "coop preempt 1").await;
      adv_y(50).await;
      yield_until(|| preempt_cleaned.load(Ordering::SeqCst) && started.load(Ordering::SeqCst) == 2 && !h.is_running(), "coop preempt 2").await;
      h.cancel();
    }
    {
      let (child, child_ctx) = spawn_child_ctx(&root).await;
      let started = Arc::new(AtomicBool::new(false));
      let cleaned = Arc::new(AtomicBool::new(false));
      let sc = Arc::clone(&started);
      let cc = Arc::clone(&cleaned);
      let h = timer.every_in_with_context(&child_ctx, ms(20), move |jctx: JobContext| {
        let s = Arc::clone(&sc);
        let c = Arc::clone(&cc);
        async move {
          s.store(true, Ordering::SeqCst);
          jctx.cancelled().await;
          c.store(true, Ordering::SeqCst);
        }
      });
      adv_y(20).await;
      yield_until(|| started.load(Ordering::SeqCst) && h.is_running(), "coop dispose started").await;
      child.dispose().await.unwrap();
      yield_until(|| cleaned.load(Ordering::SeqCst) && !h.is_running(), "coop dispose cleaned").await;
    }
    {
      let started = Arc::new(AtomicBool::new(false));
      let cleaned = Arc::new(AtomicBool::new(false));
      let sc = Arc::clone(&started);
      let cc = Arc::clone(&cleaned);
      let h = timer.every_in_with_context(&root, ms(20), move |jctx: JobContext| {
        let s = Arc::clone(&sc);
        let c = Arc::clone(&cc);
        async move {
          s.store(true, Ordering::SeqCst);
          jctx.cancelled().await;
          tokio::task::yield_now().await;
          c.store(true, Ordering::SeqCst);
        }
      });
      adv_y(20).await;
      yield_until(|| started.load(Ordering::SeqCst) && h.is_running(), "coop drain started").await;
      assert_eq!(timer.drain(Some(secs(5))).await, DrainOutcome::Idle);
      assert!(cleaned.load(Ordering::SeqCst), "drain must wake ctx.cancelled() and wait for cooperative cleanup");
    }
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn fresh_fiber_after_in_racing_idle_scheduler_prune_preserves_jobs_in_and_disposal() {
    let rt_handle = tokio::runtime::Handle::current();
    let metrics = rt_handle.metrics();
    let (root, timer) = (Context::new(), TimerService);
    let baseline = metrics.num_alive_tasks();
    for round in 0..80usize {
      let sentinel = timer.after_in(&root, secs(3600), async {});
      assert!(sentinel.pause(), "sentinel must pause before prune race (round {round})");
      wait_for_alive_tasks(&metrics, baseline, "driver exit for paused sentinel before prune race").await;
      let mut children = Vec::with_capacity(3);
      let mut child_ctxs = Vec::with_capacity(3);
      for _ in 0..3 {
        let (child, child_ctx) = spawn_child_ctx(&root).await;
        children.push(child);
        child_ctxs.push(child_ctx);
      }
      let gate = Arc::new(std::sync::Barrier::new(4));
      let mut registrars = Vec::with_capacity(3);
      for ctx in &child_ctxs {
        let (g, h, ctx) = (Arc::clone(&gate), rt_handle.clone(), ctx.clone());
        registrars.push(std::thread::spawn(move || {
          let _enter = h.enter();
          g.wait();
          TimerService.after_in(&ctx, secs(3600), async {})
        }));
      }
      gate.wait();
      sentinel.cancel();
      let handles: Vec<TimerHandle> = registrars.into_iter().map(|t| t.join().expect("registrar thread must not panic")).collect();
      assert_eq!(timer.active_count(), handles.len(), "all fresh child timers must be counted (round {round})");
      for (i, (ctx, h)) in child_ctxs.iter().zip(&handles).enumerate() {
        assert!(h.is_active() && !h.is_cancelled(), "fresh child timer {i} must remain active (round {round})");
        assert!(timer.job(h.id()).is_some(), "fresh child timer {i} must be visible in job() (round {round})");
        let in_fiber: Vec<u64> = timer.jobs_in(ctx).into_iter().map(|j| j.id()).collect();
        assert_eq!(in_fiber, vec![h.id()], "fresh child timer {i} must be visible in jobs_in() (round {round})");
      }
      for (i, (child, (ctx, h))) in children.into_iter().zip(child_ctxs.iter().zip(&handles)).enumerate() {
        child.dispose().await.unwrap();
        assert!(h.is_cancelled() && !h.is_active(), "disposing child {i} must cancel its timer (round {round})");
        assert!(timer.jobs_in(ctx).is_empty(), "disposed child {i} must have empty jobs_in() (round {round})");
      }
      assert_eq!(timer.active_count(), 0, "disposing all child fibers must return active_count to 0 (round {round})");
      assert!(timer.jobs().is_empty(), "no leaked timers may remain after child disposal (round {round})");
      wait_for_alive_tasks(&metrics, baseline, "driver exit after prune race round").await;
    }
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn allow_all_backoff_async_failures_sync_panics_recovery_and_cron() {
    use cordis_timer::OverlapPolicy;
    use tokio::sync::Notify;
    let (root, timer) = (Context::new(), TimerService);
    let _err_sub = root.on_error(|_| Ok(())).unwrap();

    // 1. AllowAll + Backoff on spawned async failures: backoff longer than interval, cap, and recovery.
    {
      let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
      let attempt = Arc::new(AtomicUsize::new(0));
      let attempt_c = Arc::clone(&attempt);
      let h = timer
        .try_schedule_in(
          &root,
          TimerSchedule::Every(ms(50)),
          opts().with_overlap(OverlapPolicy::AllowAll).with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(120), max_delay: ms(300), multiplier: 2 }),
          move || {
            let n = attempt_c.fetch_add(1, Ordering::SeqCst) + 1;
            let tx = tx.clone();
            async move {
              let _ = tx.send((n, tokio::time::Instant::now()));
              if n <= 3 { Err(CoreError::custom(format!("allow_all backoff err {n}"))) } else { Ok(()) }
            }
          },
        )
        .unwrap();
      let t0 = tokio::time::Instant::now();
      adv(50).await;
      let (n1, at1) = recv_tick(&mut rx, "allow_all backoff run 1").await;
      assert_eq!((n1, at1.duration_since(t0)), (1, ms(50)));
      yield_until(|| h.consecutive_failures() == 1 && !h.is_running(), "run 1 failed").await;
      adv_y(119).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "AllowAll backoff 1 (120ms) must push out normal 50ms interval");
      adv(1).await;
      let (n2, at2) = recv_tick(&mut rx, "allow_all backoff run 2").await;
      assert_eq!((n2, at2.duration_since(at1)), (2, ms(120)));
      yield_until(|| h.consecutive_failures() == 2 && !h.is_running(), "run 2 failed").await;
      adv_y(239).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "AllowAll backoff 2 (240ms) must not fire early");
      adv(1).await;
      let (n3, at3) = recv_tick(&mut rx, "allow_all backoff run 3").await;
      assert_eq!((n3, at3.duration_since(at2)), (3, ms(240)));
      yield_until(|| h.consecutive_failures() == 3 && !h.is_running(), "run 3 failed").await;
      adv_y(299).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "AllowAll backoff 3 (capped 300ms) must not fire early");
      adv(1).await;
      let (n4, at4) = recv_tick(&mut rx, "allow_all backoff run 4 recovery").await;
      assert_eq!((n4, at4.duration_since(at3)), (4, ms(300)));
      yield_until(|| h.consecutive_failures() == 0 && !h.is_running(), "run 4 recovered").await;
      assert_eq!((h.error_count(), h.consecutive_failures()), (3, 0));
      adv_y(49).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "normal 50ms cadence must not fire early after recovery");
      adv(1).await;
      let (n5, at5) = recv_tick(&mut rx, "allow_all backoff run 5 normal").await;
      assert_eq!((n5, at5.duration_since(at4)), (5, ms(50)));
      h.cancel();
    }

    // 2. AllowAll + Backoff on synchronous task-factory panics + recovery.
    {
      let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
      let attempt = Arc::new(AtomicUsize::new(0));
      let attempt_c = Arc::clone(&attempt);
      let h = timer
        .schedule_in(
          &root,
          TimerSchedule::Every(ms(40)),
          opts().with_overlap(OverlapPolicy::AllowAll).with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(100), max_delay: ms(250), multiplier: 2 }),
          move || {
            let n = attempt_c.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = tx.send((n, tokio::time::Instant::now()));
            if n <= 2 {
              panic!("allow_all sync panic {n}");
            }
            async {}
          },
        )
        .unwrap();
      let t0 = tokio::time::Instant::now();
      adv(40).await;
      let (n1, at1) = recv_tick(&mut rx, "sync panic run 1").await;
      assert_eq!((n1, at1.duration_since(t0)), (1, ms(40)));
      yield_until(|| h.consecutive_failures() == 1, "sync panic 1 recorded").await;
      adv_y(99).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "sync panic backoff 1 (100ms) must not fire at 40ms interval");
      adv(1).await;
      let (n2, at2) = recv_tick(&mut rx, "sync panic run 2").await;
      assert_eq!((n2, at2.duration_since(at1)), (2, ms(100)));
      yield_until(|| h.consecutive_failures() == 2, "sync panic 2 recorded").await;
      adv_y(199).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "sync panic backoff 2 (200ms) must not fire early");
      adv(1).await;
      let (n3, at3) = recv_tick(&mut rx, "sync panic run 3 recovery").await;
      assert_eq!((n3, at3.duration_since(at2)), (3, ms(200)));
      yield_until(|| h.consecutive_failures() == 0 && !h.is_running(), "sync panic recovered").await;
      adv(40).await;
      let (n4, at4) = recv_tick(&mut rx, "sync panic run 4 normal").await;
      assert_eq!((n4, at4.duration_since(at3)), (4, ms(40)));
      h.cancel();
    }

    // 3. AllowAll + Backoff with Cron: clears cron target during backoff, restores cron cadence on recovery, respects end_at_ms.
    {
      let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
      let attempt = Arc::new(AtomicUsize::new(0));
      let attempt_c = Arc::clone(&attempt);
      let h = timer
        .try_schedule_in(
          &root,
          TimerSchedule::Cron(cron("* * * * * *")),
          opts().with_overlap(OverlapPolicy::AllowAll).with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(150), max_delay: ms(500), multiplier: 2 }),
          move || {
            let n = attempt_c.fetch_add(1, Ordering::SeqCst) + 1;
            let tx = tx.clone();
            async move {
              let _ = tx.send((n, tokio::time::Instant::now()));
              if n == 1 { Err(CoreError::custom("allow_all cron err")) } else { Ok(()) }
            }
          },
        )
        .unwrap();
      adv_s(2).await;
      let (c1, t1) = recv_tick(&mut rx, "allow_all cron 1").await;
      assert_eq!(c1, 1);
      yield_until(|| h.consecutive_failures() == 1 && !h.is_running(), "allow_all cron 1 failed").await;
      adv_y(149).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "cron backoff must not fire early");
      adv(1).await;
      let (c2, t2) = recv_tick(&mut rx, "allow_all cron 2 backoff").await;
      assert_eq!((c2, t2.duration_since(t1)), (2, ms(150)));
      yield_until(|| h.consecutive_failures() == 0 && !h.is_running(), "allow_all cron 2 recovered").await;
      adv_s(2).await;
      let (c3, _) = recv_tick(&mut rx, "allow_all cron 3 normal").await;
      assert_eq!(c3, 3);
      h.cancel();

      let now_ms = clock_now_ms(&root, &timer);
      let h_end = timer
        .try_schedule_in(
          &root,
          TimerSchedule::Every(ms(50)),
          opts().with_overlap(OverlapPolicy::AllowAll).with_end_at_ms(now_ms + 100).with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(200), max_delay: ms(500), multiplier: 2 }),
          || async { Err::<(), CoreError>(CoreError::custom("allow_all end_at fail")) },
        )
        .unwrap();
      adv(50).await;
      yield_until(|| !h_end.is_active() && !h_end.is_running(), "allow_all end_at backoff eviction").await;
      assert_eq!((h_end.runs(), h_end.error_count()), (1, 1));
    }

    // 4. Concurrent AllowAll failures reconcile backoff cleanly (higher streak wins, zero leaks).
    {
      let gate1 = Arc::new(Notify::new());
      let gate2 = Arc::new(Notify::new());
      let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
      let started = Arc::new(AtomicUsize::new(0));
      let (g1, g2, s_c) = (Arc::clone(&gate1), Arc::clone(&gate2), Arc::clone(&started));
      let h = timer
        .try_schedule_in(
          &root,
          TimerSchedule::Every(ms(50)),
          opts().with_overlap(OverlapPolicy::AllowAll).with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(100), max_delay: ms(400), multiplier: 2 }),
          move || {
            let n = s_c.fetch_add(1, Ordering::SeqCst) + 1;
            let (g1, g2, tx) = (Arc::clone(&g1), Arc::clone(&g2), tx.clone());
            async move {
              let _ = tx.send((n, tokio::time::Instant::now()));
              match n {
                1 => {
                  g1.notified().await;
                  Err(CoreError::custom("concurrent fail 1"))
                }
                2 => {
                  g2.notified().await;
                  Err(CoreError::custom("concurrent fail 2"))
                }
                _ => Ok(()),
              }
            }
          },
        )
        .unwrap();
      adv(50).await;
      assert_eq!(recv_tick(&mut rx, "concurrent run 1").await.0, 1);
      adv(50).await;
      assert_eq!(recv_tick(&mut rx, "concurrent run 2").await.0, 2);
      // Fail run 1 (streak=1, 100ms) then fail run 2 (streak=2, 200ms).
      let fail_at = tokio::time::Instant::now();
      gate1.notify_one();
      yield_until(|| h.consecutive_failures() == 1, "concurrent fail 1 recorded").await;
      gate2.notify_one();
      yield_until(|| h.consecutive_failures() == 2 && !h.is_running(), "concurrent fail 2 recorded").await;
      adv_y(199).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "streak=2 backoff (200ms) must hold before run 3");
      adv(1).await;
      let (n3, at3) = recv_tick(&mut rx, "concurrent run 3 after reconciled backoff").await;
      assert_eq!((n3, at3.duration_since(fail_at)), (3, ms(200)));
      yield_until(|| h.consecutive_failures() == 0 && !h.is_running(), "concurrent run 3 recovered").await;
      h.cancel();
    }

    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn debounce_in_coalescing_cancel_reentrancy_and_fiber_disposal() {
    use cordis_timer::ScheduledHandle;
    let (root, timer) = (Context::new(), TimerService);

    // 1. Coalescing + argument replacement + cloneable handle.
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
      assert_eq!(timer.active_count(), 0);

      h.call(DropPayload(1, Arc::clone(&dropped)));
      assert_eq!(timer.active_count(), 1);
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
      yield_until(|| timer.active_count() == 0, "debounce timer evicted after fire").await;
      assert_eq!(dropped.load(Ordering::SeqCst), 3);

      // Manual cancel / dispose cancels pending timer and turns later calls into no-ops.
      h.call(DropPayload(4, Arc::clone(&dropped)));
      assert_eq!(timer.active_count(), 1);
      h.cancel();
      assert!(h.is_disposed());
      assert!(h_clone.is_disposed());
      assert_eq!(timer.active_count(), 0);
      assert_eq!(dropped.load(Ordering::SeqCst), 4, "cancel must drop buffered payload");
      h_clone.call(DropPayload(5, Arc::clone(&dropped)));
      assert_eq!(timer.active_count(), 0);
      adv_y(200).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "disposed debounce handle must never fire");
    }

    // 2. Re-entrant trigger from inside callback preserves newly scheduled timer.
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
      yield_until(|| timer.active_count() == 0, "re-entrant debounce drained").await;
      slot.lock().unwrap().take();
      h.dispose();
    }

    // 3. Fiber disposal automatically cancels pending timer, drops buffered payload, and leaves active_count() == 0.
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
      assert_eq!(timer.active_count(), 1);
      child.dispose().await.unwrap();
      assert!(h.is_disposed());
      assert_eq!(timer.active_count(), 0);
      assert_eq!(dropped.load(Ordering::SeqCst), 1, "fiber disposal must drop buffered debounce payload");
      h.call(GuardDrop(Arc::clone(&dropped)));
      assert_eq!(timer.active_count(), 0);
      adv_y(200).await;
      assert_eq!(fired.load(Ordering::SeqCst), 0);

      // Creating debounce_in on an already-disposed context returns a disposed handle immediately.
      let dead = timer.debounce_in(&child_ctx, ms(50), |_: ()| {});
      assert!(dead.is_disposed());
      dead.call(());
      assert_eq!(timer.active_count(), 0);
    }

    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn throttle_in_leading_trailing_no_trailing_reentrancy_and_fiber_disposal() {
    use cordis_timer::ScheduledHandle;
    let (root, timer) = (Context::new(), TimerService);

    // 1. trailing = true: immediate leading edge, single trailing call with latest payload, next leading after window.
    {
      let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
      let h = timer.throttle_in(&root, ms(100), true, move |v: usize| {
        let _ = tx.send((v, tokio::time::Instant::now()));
      });
      let t0 = tokio::time::Instant::now();
      h.call(1);
      let (v1, at1) = rx.try_recv().expect("leading call must execute synchronously");
      assert_eq!((v1, at1.duration_since(t0)), (1, Duration::ZERO));
      assert_eq!(timer.active_count(), 0);

      adv_y(20).await;
      h.call(2);
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "call inside window must not fire immediately");
      assert_eq!(timer.active_count(), 1);
      adv_y(30).await;
      h.call(3);
      assert_eq!(timer.active_count(), 1, "subsequent trailing calls must reuse single pending timer");
      adv_y(49).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "trailing call must wait until end of window");
      adv(1).await;
      let (v2, at2) = recv_tick(&mut rx, "throttle trailing call").await;
      assert_eq!((v2, at2.duration_since(t0)), (3, ms(100)));
      yield_until(|| timer.active_count() == 0, "throttle trailing timer evicted").await;

      // After full window passes since trailing run, next call runs on leading edge again.
      adv_y(100).await;
      let t_lead2 = tokio::time::Instant::now();
      h.call(4);
      let (v3, at3) = rx.try_recv().expect("post-window call must execute synchronously on leading edge");
      assert_eq!((v3, at3.duration_since(t_lead2)), (4, Duration::ZERO));

      // Manual dispose cancels pending trailing call and marks handle disposed.
      adv_y(10).await;
      h.call(5);
      assert_eq!(timer.active_count(), 1);
      h.dispose();
      assert!(h.is_disposed());
      assert_eq!(timer.active_count(), 0);
      h.call(6);
      adv_y(200).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    }

    // 2. trailing = false: immediate leading edge, calls inside window are dropped with zero scheduled timers.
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
      assert_eq!(timer.active_count(), 0, "trailing=false must never schedule trailing timer");
      adv_y(100).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "dropped calls must never fire");
      h.call(13);
      assert_eq!(rx.try_recv().unwrap(), 13);
      h.cancel();
      assert!(h.is_disposed());
    }

    // 3. Re-entrant trigger from inside both leading and trailing callbacks preserves newly scheduled timer.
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
      assert_eq!(timer.active_count(), 1, "re-entrant call 2 from leading callback must be preserved");
      adv(50).await;
      assert_eq!(recv_tick(&mut rx, "re-entrant throttle trailing 2").await, 2);
      adv(50).await;
      assert_eq!(recv_tick(&mut rx, "re-entrant throttle trailing 3").await, 3);
      yield_until(|| timer.active_count() == 0, "re-entrant throttle drained").await;
      slot.lock().unwrap().take();
      h.dispose();
    }

    // 4. Fiber disposal cancels pending trailing timer, drops payload, leaves active_count() == 0.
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
      assert_eq!(timer.active_count(), 1);
      child.dispose().await.unwrap();
      assert!(h.is_disposed());
      assert_eq!(timer.active_count(), 0);
      assert_eq!(dropped.load(Ordering::SeqCst), 2, "fiber disposal must drop buffered throttle payload");
      h.call(Payload(Arc::clone(&dropped)));
      adv_y(200).await;
      assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn manual_trigger_preserves_schedule_state_without_burst_storm() {
    let (root, timer) = (Context::new(), TimerService);
    for overlap in [OverlapPolicy::AllowAll, OverlapPolicy::CancelOther] {
      // Interval job under MisfirePolicy::Burst
      {
        let (tx, mut rx) = mpsc::unbounded_channel::<(i64, bool)>();
        let h = timer
          .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(overlap).with_misfire(MisfirePolicy::Burst), move |jctx: JobContext| {
            let tx = tx.clone();
            async move {
              let _ = tx.send((jctx.scheduled_fire_time_ms(), jctx.is_manual_trigger()));
            }
          })
          .unwrap();
        for _ in 0..3 {
          adv(100).await;
          let (_, manual) = recv_tick(&mut rx, "interval pre-trigger tick").await;
          assert!(!manual);
        }
        yield_until(|| !h.is_running(), "interval settle before trigger").await;
        let before_next = h.next_run().expect("interval next_run");
        adv_y(40).await;
        assert!(h.trigger());
        let (_, manual) = recv_tick(&mut rx, "interval manual trigger").await;
        assert!(manual);
        yield_until(|| !h.is_running(), "interval manual trigger finish").await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "manual trigger must not cause burst storm");
        let (expected_next, wait_ms) = (before_next, 60);
        assert_eq!(h.next_run(), Some(expected_next), "next_run must not revert after manual trigger");
        adv_y(wait_ms - 1).await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "interval must not fire before next scheduled tick");
        adv(1).await;
        let (sched_ms, manual) = recv_tick(&mut rx, "interval post-trigger scheduled tick").await;
        assert!(!manual);
        assert_eq!(sched_ms, expected_next, "scheduled_fire_time_ms must not revert after manual trigger");
        yield_until(|| !h.is_running(), "interval post-trigger settle").await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "no catch-up burst after scheduled tick");
        h.cancel();
      }
      // Cron job under MisfirePolicy::Burst
      {
        let (tx, mut rx) = mpsc::unbounded_channel::<(i64, bool)>();
        let h = timer
          .schedule_in_with_context(&root, TimerSchedule::Cron(cron("* * * * * *")), opts().with_overlap(overlap).with_misfire(MisfirePolicy::Burst), move |jctx: JobContext| {
            let tx = tx.clone();
            async move {
              let _ = tx.send((jctx.scheduled_fire_time_ms(), jctx.is_manual_trigger()));
            }
          })
          .unwrap();
        let first = h.next_run().expect("cron first next_run");
        let delta = first.saturating_sub(clock_now_ms(&root, &timer)).max(1) as u64;
        adv(delta).await;
        let (sched_ms, manual) = recv_tick(&mut rx, "cron tick 1").await;
        assert!(!manual);
        assert_eq!(sched_ms, first);
        for step in 1..=2 {
          adv(1000).await;
          let (sched_ms, manual) = recv_tick(&mut rx, "cron pre-trigger tick").await;
          assert!(!manual);
          assert_eq!(sched_ms, first + step * 1000);
        }
        yield_until(|| !h.is_running(), "cron settle before trigger").await;
        let expected_next = h.next_run().expect("cron expected next_run");
        assert_eq!(expected_next, first + 3000);
        adv_y(400).await;
        assert!(h.trigger());
        let (_, manual) = recv_tick(&mut rx, "cron manual trigger").await;
        assert!(manual);
        yield_until(|| !h.is_running(), "cron manual trigger finish").await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "cron manual trigger must not cause burst storm");
        adv_y(599).await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "cron must not fire before next boundary");
        adv(1).await;
        let (sched_ms, manual) = recv_tick(&mut rx, "cron post-trigger scheduled tick").await;
        assert!(!manual);
        assert_eq!(sched_ms, expected_next, "cron scheduled_fire_time_ms must not revert after manual trigger");
        yield_until(|| !h.is_running(), "cron post-trigger settle").await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "cron must not emit catch-up burst after manual trigger");
        h.cancel();
      }
    }
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn reschedule_and_trigger_combined_updates_schedule_and_runs_trigger() {
    let (root, timer) = (Context::new(), TimerService);
    for overlap in [OverlapPolicy::AllowAll, OverlapPolicy::CancelOther] {
      // Interval: reschedule + trigger before repeat_loop wakes
      {
        let (tx, mut rx) = mpsc::unbounded_channel::<(i64, bool)>();
        let h = timer
          .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(overlap).with_misfire(MisfirePolicy::Burst), move |jctx: JobContext| {
            let tx = tx.clone();
            async move {
              let _ = tx.send((jctx.scheduled_fire_time_ms(), jctx.is_manual_trigger()));
            }
          })
          .unwrap();
        for _ in 0..3 {
          adv(100).await;
          let (_, manual) = recv_tick(&mut rx, "interval pre-reschedule tick").await;
          assert!(!manual);
        }
        yield_until(|| !h.is_running(), "interval settle before reschedule+trigger").await;
        adv_y(30).await;
        h.reschedule(TimerSchedule::Every(ms(250))).unwrap();
        let expected_next = h.next_run().expect("rescheduled interval next_run");
        assert!(h.trigger());
        let (_, manual) = recv_tick(&mut rx, "interval combined manual trigger").await;
        assert!(manual);
        yield_until(|| !h.is_running(), "interval combined trigger finish").await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
        adv_y(249).await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "new 250ms period must be active");
        adv(1).await;
        let (sched_ms, manual) = recv_tick(&mut rx, "interval rescheduled tick").await;
        assert!(!manual);
        assert_eq!(sched_ms, expected_next);
        yield_until(|| !h.is_running(), "interval rescheduled settle").await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
        h.cancel();
      }
      // Cron: reschedule + trigger before repeat_loop wakes
      {
        let (tx, mut rx) = mpsc::unbounded_channel::<(i64, bool)>();
        let h = timer
          .schedule_in_with_context(&root, TimerSchedule::Cron(cron("* * * * * *")), opts().with_overlap(overlap).with_misfire(MisfirePolicy::Burst), move |jctx: JobContext| {
            let tx = tx.clone();
            async move {
              let _ = tx.send((jctx.scheduled_fire_time_ms(), jctx.is_manual_trigger()));
            }
          })
          .unwrap();
        let first = h.next_run().expect("cron initial next_run");
        let delta = first.saturating_sub(clock_now_ms(&root, &timer)).max(1) as u64;
        adv(delta).await;
        let (_, manual) = recv_tick(&mut rx, "cron pre-reschedule tick 1").await;
        assert!(!manual);
        adv(1000).await;
        let (_, manual) = recv_tick(&mut rx, "cron pre-reschedule tick 2").await;
        assert!(!manual);
        yield_until(|| !h.is_running(), "cron settle before reschedule+trigger").await;
        adv_y(200).await;
        h.reschedule(TimerSchedule::Cron(cron("*/2 * * * * *"))).unwrap();
        let expected_next = h.next_run().expect("rescheduled cron next_run");
        assert!(h.trigger());
        let (_, manual) = recv_tick(&mut rx, "cron combined manual trigger").await;
        assert!(manual);
        yield_until(|| !h.is_running(), "cron combined trigger finish").await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
        let wait_ms = expected_next.saturating_sub(clock_now_ms(&root, &timer)).max(1) as u64;
        if wait_ms > 1 {
          adv_y(wait_ms - 1).await;
          assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "rescheduled cron must not fire early");
        }
        adv(1).await;
        let (sched_ms, manual) = recv_tick(&mut rx, "cron rescheduled tick").await;
        assert!(!manual);
        assert_eq!(sched_ms, expected_next);
        yield_until(|| !h.is_running(), "cron rescheduled settle").await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
        h.cancel();
      }
    }
    // CancelOther with active in-flight run: pure trigger preserves schedule, reschedule + trigger adopts new schedule
    {
      let (tx, mut rx) = mpsc::unbounded_channel::<(i64, bool)>();
      let gate = Arc::new(tokio::sync::Notify::new());
      let gate_c = Arc::clone(&gate);
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(OverlapPolicy::CancelOther).with_misfire(MisfirePolicy::Burst), move |jctx: JobContext| {
          let tx = tx.clone();
          let gate = Arc::clone(&gate_c);
          async move {
            let _ = tx.send((jctx.scheduled_fire_time_ms(), jctx.is_manual_trigger()));
            gate.notified().await;
          }
        })
        .unwrap();
      adv(100).await;
      let (first_sched, manual) = recv_tick(&mut rx, "cancel_other active run 1").await;
      assert!(!manual);
      let expected_second = h.next_run().expect("cancel_other second next_run");
      assert_eq!(expected_second, first_sched + 100);
      adv_y(20).await;
      assert!(h.trigger());
      let (_, manual) = recv_tick(&mut rx, "cancel_other pure manual trigger").await;
      assert!(manual);
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      adv_y(79).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      adv(1).await;
      let (second_sched, manual) = recv_tick(&mut rx, "cancel_other scheduled run 2").await;
      assert!(!manual);
      assert_eq!(second_sched, expected_second);
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      adv_y(20).await;
      h.reschedule(TimerSchedule::Every(ms(250))).unwrap();
      assert!(h.trigger());
      let (_, manual) = recv_tick(&mut rx, "cancel_other reschedule+trigger run").await;
      assert!(manual);
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      adv_y(249).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "cancel_other rescheduled 250ms period must apply");
      adv(1).await;
      let (_, manual) = recv_tick(&mut rx, "cancel_other rescheduled tick").await;
      assert!(!manual);
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      h.cancel();
    }
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cancel_other_manual_trigger_preserves_heap_tick_and_cron_backoff_recovers() {
    let (root, timer) = (Context::new(), TimerService);
    // 1. Early manual trigger completion preserves the upcoming periodic heap tick
    {
      let (tx, mut rx) = mpsc::unbounded_channel::<(i64, bool)>();
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(OverlapPolicy::CancelOther), move |jctx: JobContext| {
          let tx = tx.clone();
          async move {
            let _ = tx.send((jctx.scheduled_fire_time_ms(), jctx.is_manual_trigger()));
          }
        })
        .unwrap();
      adv(100).await;
      let (first_sched, manual) = recv_tick(&mut rx, "cancel_other periodic run 1").await;
      assert!(!manual);
      yield_until(|| !h.is_running(), "cancel_other periodic run 1 settle").await;
      let expected_second = h.next_run().expect("expected second periodic tick");
      assert_eq!(expected_second, first_sched + 100);
      adv_y(30).await;
      assert!(h.trigger());
      let (_, manual) = recv_tick(&mut rx, "cancel_other early manual run").await;
      assert!(manual);
      yield_until(|| !h.is_running(), "cancel_other early manual finish").await;
      assert_eq!(h.next_run(), Some(expected_second), "early manual completion must preserve scheduled heap tick");
      adv_y(69).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "scheduled tick must not fire early");
      adv(1).await;
      let (second_sched, manual) = recv_tick(&mut rx, "cancel_other periodic run 2").await;
      assert!(!manual);
      assert_eq!(second_sched, expected_second);
      yield_until(|| !h.is_running(), "cancel_other periodic run 2 settle").await;
      h.cancel();
    }
    // 2. Bounded end_at_ms job keeps its final scheduled tick after early manual completion
    {
      let (tx, mut rx) = mpsc::unbounded_channel::<(i64, bool)>();
      let end_at = clock_now_ms(&root, &timer) + 220;
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(OverlapPolicy::CancelOther).with_end_at_ms(end_at), move |jctx: JobContext| {
          let tx = tx.clone();
          async move {
            let _ = tx.send((jctx.scheduled_fire_time_ms(), jctx.is_manual_trigger()));
          }
        })
        .unwrap();
      adv(100).await;
      let (_, manual) = recv_tick(&mut rx, "bounded cancel_other run 1").await;
      assert!(!manual);
      yield_until(|| !h.is_running(), "bounded cancel_other run 1 settle").await;
      let final_tick = h.next_run().expect("bounded final tick before end_at");
      assert!(final_tick <= end_at);
      adv_y(40).await;
      assert!(h.trigger());
      let (_, manual) = recv_tick(&mut rx, "bounded cancel_other manual run").await;
      assert!(manual);
      yield_until(|| !h.is_running(), "bounded cancel_other manual finish").await;
      assert!(h.is_active(), "early manual completion must not evict bounded job before final tick");
      assert_eq!(h.next_run(), Some(final_tick));
      adv_y(59).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      adv(1).await;
      let (sched_ms, manual) = recv_tick(&mut rx, "bounded cancel_other final scheduled tick").await;
      assert!(!manual);
      assert_eq!(sched_ms, final_tick);
      yield_until(|| !h.is_active(), "bounded cancel_other terminal eviction").await;
      assert!(!h.is_running());
    }
    // 3. CancelOther cron job recovers from retry backoff back to normal cron cadence
    {
      let (tx, mut rx) = mpsc::unbounded_channel::<(i64, bool)>();
      let attempts = Arc::new(AtomicUsize::new(0));
      let attempts_c = Arc::clone(&attempts);
      let h = timer
        .try_schedule_in_with_context(
          &root,
          TimerSchedule::Cron(cron("* * * * * *")),
          opts().with_overlap(OverlapPolicy::CancelOther).with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(150), max_delay: ms(150), multiplier: 1 }),
          move |jctx: JobContext| {
            let tx = tx.clone();
            let attempts = Arc::clone(&attempts_c);
            async move {
              let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
              let _ = tx.send((jctx.scheduled_fire_time_ms(), jctx.is_manual_trigger()));
              if n == 1 { Err(CoreError::custom("transient cron error")) } else { Ok(()) }
            }
          },
        )
        .unwrap();
      let first = h.next_run().expect("cron initial next_run");
      let delta = first.saturating_sub(clock_now_ms(&root, &timer)).max(1) as u64;
      adv(delta).await;
      let (_, manual) = recv_tick(&mut rx, "cancel_other cron failing run").await;
      assert!(!manual);
      yield_until(|| !h.is_running(), "cancel_other cron failing run settle").await;
      adv_y(149).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "cron backoff must wait full 150ms");
      adv(1).await;
      let (_, manual) = recv_tick(&mut rx, "cancel_other cron backoff recovery run").await;
      assert!(!manual);
      yield_until(|| !h.is_running(), "cancel_other cron recovery settle").await;
      assert!(h.is_active());
      let recovered_next = h.next_run().expect("cron recovered next_run");
      assert_eq!(recovered_next % 1000, 0, "recovered cron tick must align to 1s boundary");
      let wait_ms = recovered_next.saturating_sub(clock_now_ms(&root, &timer)).max(1) as u64;
      if wait_ms > 1 {
        adv_y(wait_ms - 1).await;
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      }
      adv(1).await;
      let (sched_ms, manual) = recv_tick(&mut rx, "cancel_other cron post-recovery tick").await;
      assert!(!manual);
      assert_eq!(sched_ms, recovered_next);
      h.cancel();
    }
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cancel_other_cancel_during_predecessor_wind_down_clears_running_flag() {
    let (root, timer) = (Context::new(), TimerService);
    for chain_depth in [2usize, 3] {
      let (started_tx, mut started_rx) = mpsc::unbounded_channel::<u64>();
      let (cancelling_tx, mut cancelling_rx) = mpsc::unbounded_channel::<Arc<tokio::sync::Notify>>();
      let h = timer
        .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), opts().with_overlap(OverlapPolicy::CancelOther).with_cancel_grace_period(secs(5)), move |jctx: JobContext| {
          let started_tx = started_tx.clone();
          let cancelling_tx = cancelling_tx.clone();
          async move {
            let _ = started_tx.send(jctx.run_number());
            jctx.cancelled().await;
            let wind_down = Arc::new(tokio::sync::Notify::new());
            let _ = cancelling_tx.send(Arc::clone(&wind_down));
            wind_down.notified().await;
          }
        })
        .unwrap();

      // Start run 1 and wait until it is actively running.
      adv(100).await;
      assert_eq!(recv_tick(&mut started_rx, "cancel_other run 1 started").await, 1);
      assert!(h.is_running());

      // Trigger successor(s) so run 1 enters cooperative wind-down while chained run(s) wait behind it.
      adv(100).await;
      let wind_down = recv_tick(&mut cancelling_rx, "cancel_other run 1 entered wind-down").await;
      if chain_depth == 3 {
        // Queue a 3rd run that supersedes the waiting 2nd run before run 1 finishes wind-down.
        adv(100).await;
        tokio::task::yield_now().await;
      }

      // Cancel the job while predecessor wind-down is in progress and chained run(s) are waiting.
      h.cancel();
      wind_down.notify_one();

      assert!(timer.wait_idle(Some(secs(1))).await, "scheduler must become idle after cancelling {chain_depth}-deep chain");
      assert!(!h.is_running(), "is_running must be false after cancelling {chain_depth}-deep CancelOther chain during wind-down");
      assert_eq!(timer.active_count(), 0);
    }
    root.fiber().dispose().await.unwrap();
  }
}

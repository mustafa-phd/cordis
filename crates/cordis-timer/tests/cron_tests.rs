use cordis_timer::{CronSchedule, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};

#[test]
fn parses_5_field_6_field_and_presets() {
    let five = CronSchedule::parse("*/15 9-17 1,15 JAN-MAR MON-FRI").unwrap();
    assert_eq!(five.expression(), "*/15 9-17 1,15 JAN-MAR MON-FRI");
    assert_eq!(five.utc_offset_secs(), 0);

    let six = CronSchedule::parse("30 */5 * * * 0,7").unwrap();
    assert_eq!(six.to_string(), "30 */5 * * * 0,7");

    for preset in [
        "@yearly",
        "@annually",
        "@monthly",
        "@weekly",
        "@daily",
        "@midnight",
        "@hourly",
    ] {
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
    assert_eq!(
        hourly.next_utc_millis_after(base * 1000 + 500),
        Some((base + 3600) * 1000)
    );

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
    assert_eq!(
        or_sched.next_utc_secs_after(1_735_689_599),
        Some(1_735_689_600)
    );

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
    assert_eq!(
        sched.next_utc_secs_after(1_735_743_599),
        Some(1_735_743_600)
    );
    assert_eq!(
        sched.next_utc_secs_after(1_735_689_600),
        Some(1_735_743_600)
    );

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
        assert!(
            err.to_string().contains(expected),
            "expected '{expected}' in error '{err}' for '{expr}'"
        );
    }
}

#[test]
fn parses_all_month_and_weekday_names_case_insensitively() {
    let months = [
        ("jan", 1),
        ("Feb", 2),
        ("MAR", 3),
        ("apr", 4),
        ("May", 5),
        ("JUN", 6),
        ("jul", 7),
        ("Aug", 8),
        ("SEP", 9),
        ("oct", 10),
        ("Nov", 11),
        ("DEC", 12),
    ];
    for (name, num) in months {
        let by_name = CronSchedule::parse(&format!("0 0 1 {name} *")).unwrap();
        let by_num = CronSchedule::parse(&format!("0 0 1 {num} *")).unwrap();
        assert_eq!(
            by_name.next_utc_secs_after(1_735_689_599),
            by_num.next_utc_secs_after(1_735_689_599),
            "month {name} should match {num}"
        );
    }

    let days = [
        ("sun", 0),
        ("Mon", 1),
        ("TUE", 2),
        ("wed", 3),
        ("Thu", 4),
        ("FRI", 5),
        ("sat", 6),
    ];
    for (name, num) in days {
        let by_name = CronSchedule::parse(&format!("0 0 * * {name}")).unwrap();
        let by_num = CronSchedule::parse(&format!("0 0 * * {num}")).unwrap();
        assert_eq!(
            by_name.next_utc_secs_after(1_735_689_599),
            by_num.next_utc_secs_after(1_735_689_599),
            "weekday {name} should match {num}"
        );
    }
}

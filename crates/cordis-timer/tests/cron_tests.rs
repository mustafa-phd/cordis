use cordis_timer::{CronError, CronField, CronSchedule, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};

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
fn matches_and_computes_next_utc_secs_and_millis() {
    // 2025-01-01T00:00:00Z = 1735689600
    let base = 1_735_689_600i64;
    let hourly = CronSchedule::parse("@hourly").unwrap();
    assert!(hourly.matches_utc_secs(base));
    assert!(!hourly.matches_utc_secs(base + 1));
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
    // 2025-01-01 is Wednesday (3). Matching DOM=15 OR DOW=WED should match Jan 1.
    let or_sched = CronSchedule::parse("0 0 15 * WED").unwrap();
    assert!(or_sched.matches_utc_secs(1_735_689_600)); // 2025-01-01 00:00:00Z (Wed)

    // Feb 29 across non-leap century boundary: 2096-02-29 -> 2104-02-29
    let leap = CronSchedule::parse("0 0 29 2 *").unwrap();
    // 2096-02-29T00:00:00Z = 3981312000
    // 2104-02-29T00:00:00Z = 4233686400
    assert!(leap.matches_utc_secs(3_981_312_000));
    assert_eq!(leap.next_utc_secs_after(3_981_312_000), Some(4_233_686_400));
}

#[test]
fn fixed_utc_offset_and_postcard_round_trip() {
    // Daily at 00:00 UTC+09:00 = 15:00Z previous day.
    let sched = CronSchedule::parse_with_offset("0 0 * * *", 9 * 3600).unwrap();
    assert_eq!(sched.utc_offset_secs(), 9 * 3600);
    // 2025-01-01T15:00:00Z = 1735743600 -> 2025-01-02T00:00:00+09:00
    assert!(sched.matches_utc_secs(1_735_743_600));
    assert!(!sched.matches_utc_secs(1_735_689_600));

    let bytes = sched.to_postcard().unwrap();
    let decoded = CronSchedule::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, sched);

    assert!(CronSchedule::parse_with_offset("@daily", MIN_UTC_OFFSET_SECS).is_ok());
    assert!(CronSchedule::parse_with_offset("@daily", MAX_UTC_OFFSET_SECS).is_ok());
    assert_eq!(
        CronSchedule::parse_with_offset("@daily", MIN_UTC_OFFSET_SECS - 1),
        Err(CronError::UtcOffsetOutOfRange {
            offset_secs: MIN_UTC_OFFSET_SECS - 1,
            min: MIN_UTC_OFFSET_SECS,
            max: MAX_UTC_OFFSET_SECS,
        })
    );
}

#[test]
fn rejects_invalid_cron_expressions() {
    assert_eq!(CronSchedule::parse("   "), Err(CronError::EmptyExpression));
    assert_eq!(
        CronSchedule::parse("@nope"),
        Err(CronError::UnknownPreset("@nope".into()))
    );
    assert_eq!(
        CronSchedule::parse("* * *"),
        Err(CronError::InvalidFieldCount { found: 3 })
    );
    assert_eq!(
        CronSchedule::parse("1,,2 * * * *"),
        Err(CronError::EmptyField {
            field: CronField::Minute
        })
    );
    assert_eq!(
        CronSchedule::parse("*/0 * * * *"),
        Err(CronError::ZeroStep {
            field: CronField::Minute
        })
    );
    assert_eq!(
        CronSchedule::parse("10-5 * * * *"),
        Err(CronError::InvalidRange {
            field: CronField::Minute,
            start: 10,
            end: 5
        })
    );
    assert_eq!(
        CronSchedule::parse("60 * * * *"),
        Err(CronError::ValueOutOfRange {
            field: CronField::Minute,
            value: 60,
            min: 0,
            max: 59
        })
    );
    assert_eq!(
        CronSchedule::parse("0 0 30 2 *"),
        Err(CronError::ImpossibleDate)
    );
    assert_eq!(
        CronSchedule::parse("0 0 31 4 *"),
        Err(CronError::ImpossibleDate)
    );
    assert!(matches!(
        CronSchedule::parse("abc * * * *"),
        Err(CronError::InvalidToken {
            field: CronField::Minute,
            ..
        })
    ));
}

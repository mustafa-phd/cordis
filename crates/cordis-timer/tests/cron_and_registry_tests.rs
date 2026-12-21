use std::collections::BTreeMap;

use cordis_timer::{
    ConflictPolicy, CronError, CronField, CronSchedule, NamedTimerError, NamedTimerInfo,
    NamedTimerKind,
};

/// Reference civil-to-UTC-seconds helper for tests using known epoch timestamps.
fn utc_secs(year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)
}

#[test]
fn parses_5_field_6_field_ranges_lists_steps_and_names() {
    // 5-field daily at 09:00 UTC
    let daily = CronSchedule::parse("0 9 * * *").unwrap();
    assert_eq!(daily.expression(), "0 9 * * *");
    assert_eq!(
        daily.next_utc_secs_after(utc_secs(2026, 6, 15, 8, 59, 59)),
        Some(utc_secs(2026, 6, 15, 9, 0, 0))
    );
    assert_eq!(
        daily.next_utc_secs_after(utc_secs(2026, 6, 15, 9, 0, 0)),
        Some(utc_secs(2026, 6, 16, 9, 0, 0))
    );

    // 6-field with leading seconds and steps
    let every_15s = CronSchedule::parse("*/15 * * * * *").unwrap();
    assert_eq!(
        every_15s.next_utc_secs_after(utc_secs(2026, 1, 1, 0, 0, 0)),
        Some(utc_secs(2026, 1, 1, 0, 0, 15))
    );
    assert_eq!(
        every_15s.next_utc_secs_after(utc_secs(2026, 1, 1, 0, 0, 45)),
        Some(utc_secs(2026, 1, 1, 0, 1, 0))
    );

    // Ranges, lists, and a-b/n + a/n steps
    let complex = CronSchedule::parse("5/20 10,30-35/2 8-10 * * *").unwrap();
    assert_eq!(
        complex.next_utc_secs_after(utc_secs(2026, 3, 1, 8, 10, 4)),
        Some(utc_secs(2026, 3, 1, 8, 10, 5))
    );
    assert_eq!(
        complex.next_utc_secs_after(utc_secs(2026, 3, 1, 8, 10, 5)),
        Some(utc_secs(2026, 3, 1, 8, 10, 25))
    );
    assert_eq!(
        complex.next_utc_secs_after(utc_secs(2026, 3, 1, 8, 10, 45)),
        Some(utc_secs(2026, 3, 1, 8, 30, 5))
    );
    assert_eq!(
        complex.next_utc_secs_after(utc_secs(2026, 3, 1, 8, 30, 45)),
        Some(utc_secs(2026, 3, 1, 8, 32, 5))
    );
    assert_eq!(
        complex.next_utc_secs_after(utc_secs(2026, 3, 1, 8, 34, 45)),
        Some(utc_secs(2026, 3, 1, 9, 10, 5))
    );

    // 3-letter month and day-of-week names + Sunday as 7
    let named = CronSchedule::parse("0 12 * JAN,DEC MON-FRI").unwrap();
    // 2026-01-01 is Thursday
    assert_eq!(
        named.next_utc_secs_after(utc_secs(2026, 1, 1, 0, 0, 0)),
        Some(utc_secs(2026, 1, 1, 12, 0, 0))
    );
    // 2026-01-02 is Friday -> next weekday is Monday 2026-01-05
    assert_eq!(
        named.next_utc_secs_after(utc_secs(2026, 1, 2, 12, 0, 0)),
        Some(utc_secs(2026, 1, 5, 12, 0, 0))
    );

    let sun_0 = CronSchedule::parse("0 0 * * 0").unwrap();
    let sun_7 = CronSchedule::parse("0 0 * * 7").unwrap();
    let sun_name = CronSchedule::parse("0 0 * * sun").unwrap();
    let base = utc_secs(2026, 1, 1, 0, 0, 0); // Thursday
    let expected_sun = Some(utc_secs(2026, 1, 4, 0, 0, 0)); // Sunday
    assert_eq!(sun_0.next_utc_secs_after(base), expected_sun);
    assert_eq!(sun_7.next_utc_secs_after(base), expected_sun);
    assert_eq!(sun_name.next_utc_secs_after(base), expected_sun);

    // Range ending in 7 (Fri..=Sun)
    let fri_to_sun = CronSchedule::parse("0 0 * * 5-7").unwrap();
    assert_eq!(
        fri_to_sun.next_utc_secs_after(utc_secs(2026, 1, 1, 0, 0, 0)),
        Some(utc_secs(2026, 1, 2, 0, 0, 0)) // Fri
    );
    assert_eq!(
        fri_to_sun.next_utc_secs_after(utc_secs(2026, 1, 3, 0, 0, 0)),
        Some(utc_secs(2026, 1, 4, 0, 0, 0)) // Sun
    );
}

#[test]
fn parses_all_standard_presets() {
    let base = utc_secs(2026, 6, 15, 10, 30, 15);

    assert_eq!(
        CronSchedule::parse("@hourly")
            .unwrap()
            .next_utc_secs_after(base),
        Some(utc_secs(2026, 6, 15, 11, 0, 0))
    );
    assert_eq!(
        CronSchedule::parse("@daily")
            .unwrap()
            .next_utc_secs_after(base),
        Some(utc_secs(2026, 6, 16, 0, 0, 0))
    );
    assert_eq!(
        CronSchedule::parse("@midnight")
            .unwrap()
            .next_utc_secs_after(base),
        Some(utc_secs(2026, 6, 16, 0, 0, 0))
    );
    // 2026-06-15 is Monday -> next Sunday is 2026-06-21
    assert_eq!(
        CronSchedule::parse("@weekly")
            .unwrap()
            .next_utc_secs_after(base),
        Some(utc_secs(2026, 6, 21, 0, 0, 0))
    );
    assert_eq!(
        CronSchedule::parse("@monthly")
            .unwrap()
            .next_utc_secs_after(base),
        Some(utc_secs(2026, 7, 1, 0, 0, 0))
    );
    assert_eq!(
        CronSchedule::parse("@yearly")
            .unwrap()
            .next_utc_secs_after(base),
        Some(utc_secs(2027, 1, 1, 0, 0, 0))
    );
    assert_eq!(
        CronSchedule::parse("@ANNUALLY")
            .unwrap()
            .next_utc_secs_after(base),
        Some(utc_secs(2027, 1, 1, 0, 0, 0))
    );
}

#[test]
fn rejects_malformed_and_impossible_cron_expressions() {
    assert_eq!(CronSchedule::parse(""), Err(CronError::EmptyExpression));
    assert_eq!(CronSchedule::parse("   "), Err(CronError::EmptyExpression));
    assert_eq!(
        CronSchedule::parse("@every5m"),
        Err(CronError::UnknownPreset("@every5m".into()))
    );
    assert_eq!(
        CronSchedule::parse("@daily extra"),
        Err(CronError::UnknownPreset("@daily extra".into()))
    );
    assert_eq!(
        CronSchedule::parse("* * * *"),
        Err(CronError::InvalidFieldCount { found: 4 })
    );
    assert_eq!(
        CronSchedule::parse("* * * * * * *"),
        Err(CronError::InvalidFieldCount { found: 7 })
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
        CronSchedule::parse("60 * * * *"),
        Err(CronError::ValueOutOfRange {
            field: CronField::Minute,
            value: 60,
            min: 0,
            max: 59,
        })
    );
    assert_eq!(
        CronSchedule::parse("0 24 * * *"),
        Err(CronError::ValueOutOfRange {
            field: CronField::Hour,
            value: 24,
            min: 0,
            max: 23,
        })
    );
    assert_eq!(
        CronSchedule::parse("0 0 0 * *"),
        Err(CronError::ValueOutOfRange {
            field: CronField::DayOfMonth,
            value: 0,
            min: 1,
            max: 31,
        })
    );
    assert_eq!(
        CronSchedule::parse("0 0 * 13 *"),
        Err(CronError::ValueOutOfRange {
            field: CronField::Month,
            value: 13,
            min: 1,
            max: 12,
        })
    );
    assert_eq!(
        CronSchedule::parse("0 0 * * 8"),
        Err(CronError::ValueOutOfRange {
            field: CronField::DayOfWeek,
            value: 8,
            min: 0,
            max: 7,
        })
    );
    assert_eq!(
        CronSchedule::parse("10-5 * * * *"),
        Err(CronError::InvalidRange {
            field: CronField::Minute,
            start: 10,
            end: 5,
        })
    );
    assert_eq!(
        CronSchedule::parse("0 0 30 2 *"),
        Err(CronError::ImpossibleDate)
    );
    assert_eq!(
        CronSchedule::parse("0 0 31 2 *"),
        Err(CronError::ImpossibleDate)
    );
    assert_eq!(
        CronSchedule::parse("0 0 31 4 *"),
        Err(CronError::ImpossibleDate)
    );
    assert_eq!(
        CronSchedule::parse("0 0 31 4,6,9,11 *"),
        Err(CronError::ImpossibleDate)
    );
}

#[test]
fn handles_leap_years_month_boundaries_and_year_rollovers() {
    // Feb 29 skips non-leap years and century non-leap year 2100.
    let feb29 = CronSchedule::parse("0 0 29 2 *").unwrap();
    assert_eq!(
        feb29.next_utc_secs_after(utc_secs(2024, 2, 28, 23, 59, 59)),
        Some(utc_secs(2024, 2, 29, 0, 0, 0))
    );
    assert_eq!(
        feb29.next_utc_secs_after(utc_secs(2024, 2, 29, 0, 0, 0)),
        Some(utc_secs(2028, 2, 29, 0, 0, 0))
    );
    // 2100 is NOT a leap year; jumps from 2096 to 2104 (8-year gap).
    assert_eq!(
        feb29.next_utc_secs_after(utc_secs(2096, 2, 29, 0, 0, 0)),
        Some(utc_secs(2104, 2, 29, 0, 0, 0))
    );

    // 31st of the month skips 30-day months and February.
    let day31 = CronSchedule::parse("0 0 31 * *").unwrap();
    assert_eq!(
        day31.next_utc_secs_after(utc_secs(2026, 1, 31, 0, 0, 0)),
        Some(utc_secs(2026, 3, 31, 0, 0, 0))
    );
    assert_eq!(
        day31.next_utc_secs_after(utc_secs(2026, 3, 31, 0, 0, 0)),
        Some(utc_secs(2026, 5, 31, 0, 0, 0))
    );

    // Year rollover at 23:59:59 on Dec 31.
    let every_sec = CronSchedule::parse("* * * * * *").unwrap();
    assert_eq!(
        every_sec.next_utc_secs_after(utc_secs(2026, 12, 31, 23, 59, 59)),
        Some(utc_secs(2027, 1, 1, 0, 0, 0))
    );

    // Millisecond API rounds up strictly past sub-second timestamps.
    let base_ms = utc_secs(2026, 1, 1, 0, 0, 0) * 1000;
    assert_eq!(
        every_sec.next_utc_millis_after(base_ms),
        Some(base_ms + 1000)
    );
    assert_eq!(
        every_sec.next_utc_millis_after(base_ms + 500),
        Some(base_ms + 1000)
    );
    assert_eq!(
        every_sec.next_utc_millis_after(base_ms + 999),
        Some(base_ms + 1000)
    );
}

#[test]
fn implements_vixie_dom_dow_or_semantics() {
    // Both DOM (15) and DOW (Monday = 1) are restricted: matches if EITHER is true.
    // In June 2026:
    //   2026-06-01 is Monday
    //   2026-06-08 is Monday
    //   2026-06-15 is Monday (both match)
    // In July 2026:
    //   2026-07-13 is Monday (DOW match)
    //   2026-07-15 is Wednesday (DOM match)
    //   2026-07-20 is Monday (DOW match)
    let both = CronSchedule::parse("0 0 15 * 1").unwrap();
    assert_eq!(
        both.next_utc_secs_after(utc_secs(2026, 7, 12, 23, 59, 59)),
        Some(utc_secs(2026, 7, 13, 0, 0, 0))
    );
    assert_eq!(
        both.next_utc_secs_after(utc_secs(2026, 7, 13, 0, 0, 0)),
        Some(utc_secs(2026, 7, 15, 0, 0, 0))
    );
    assert_eq!(
        both.next_utc_secs_after(utc_secs(2026, 7, 15, 0, 0, 0)),
        Some(utc_secs(2026, 7, 20, 0, 0, 0))
    );
    assert!(both.matches_utc_secs(utc_secs(2026, 7, 13, 0, 0, 0)));
    assert!(both.matches_utc_secs(utc_secs(2026, 7, 15, 0, 0, 0)));
    assert!(!both.matches_utc_secs(utc_secs(2026, 7, 14, 0, 0, 0)));
}

#[test]
fn postcard_roundtrip_for_cron_and_registry_types() {
    let schedule = CronSchedule::parse("*/5 9-17 * * MON-FRI").unwrap();
    let encoded = schedule.to_postcard().unwrap();
    let decoded = CronSchedule::from_postcard(&encoded).unwrap();
    assert_eq!(decoded, schedule);

    let cron_err = CronError::ValueOutOfRange {
        field: CronField::Hour,
        value: 25,
        min: 0,
        max: 23,
    };
    let err_bytes = cron_err.to_postcard().unwrap();
    assert_eq!(CronError::from_postcard(&err_bytes).unwrap(), cron_err);

    let info = NamedTimerInfo {
        name: "daily-digest".into(),
        kind: NamedTimerKind::Cron {
            expression: "0 9 * * *".into(),
            utc_offset_secs: 0,
        },
        next_run_utc_ms: Some(1_781_514_000_000),
        paused: false,
        last_run_utc_ms: None,
        run_count: 0,
        skipped_count: 0,
        running: false,
    };
    let info_bytes = info.to_postcard().unwrap();
    assert_eq!(NamedTimerInfo::from_postcard(&info_bytes).unwrap(), info);

    let reg_err = NamedTimerError::AlreadyExists("daily-digest".into());
    let reg_err_bytes = reg_err.to_postcard().unwrap();
    assert_eq!(
        NamedTimerError::from_postcard(&reg_err_bytes).unwrap(),
        reg_err
    );

    let policy_bytes = postcard::to_allocvec(&ConflictPolicy::Replace).unwrap();
    assert_eq!(
        postcard::from_bytes::<ConflictPolicy>(&policy_bytes).unwrap(),
        ConflictPolicy::Replace
    );
}

#[cfg(not(target_arch = "wasm32"))]
mod native_registry_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use cordis_timer::{
        CancellationScope, ConflictPolicy, CronError, CronSchedule, NamedTimerError,
        NamedTimerKind, TimerService,
    };

    use super::BTreeMap;

    async fn advance(ms: u64) {
        tokio::time::advance(Duration::from_millis(ms)).await;
        tokio::task::yield_now().await;
    }

    #[tokio::test(start_paused = true)]
    async fn named_cron_fires_updates_next_run_and_supports_lookup_and_cancel() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());

        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let _handle = timer
            .named_cron_expr_cb(
                "heartbeat",
                "* * * * * *",
                ConflictPolicy::Reject,
                move || {
                    h.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();

        assert!(timer.has_named_timer("heartbeat"));
        assert_eq!(timer.named_timer_count(), 1);
        let info = timer.get_named_timer("heartbeat").unwrap();
        assert_eq!(info.name, "heartbeat");
        assert_eq!(
            info.kind,
            NamedTimerKind::Cron {
                expression: "* * * * * *".into(),
                utc_offset_secs: 0,
            }
        );
        let first_next = info.next_run_utc_ms.expect("next_run_utc_ms should be set");
        assert_eq!(timer.next_run_utc_ms("heartbeat"), Some(first_next));

        // Advance 1000ms to fire the first scheduled second.
        advance(1000).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let second_next = timer.next_run_utc_ms("heartbeat").unwrap();
        assert!(second_next > first_next);

        // Advance another 1000ms to fire the second scheduled second.
        advance(1000).await;
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Cancel by name in O(1) time.
        assert!(timer.cancel_named_timer("heartbeat"));
        assert!(!timer.cancel_named_timer("heartbeat"));
        assert!(!timer.has_named_timer("heartbeat"));
        assert_eq!(timer.named_timer_count(), 0);

        advance(3000).await;
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn conflict_policy_reject_and_replace_semantics() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope);

        let old_hits = Arc::new(AtomicUsize::new(0));
        let oh = Arc::clone(&old_hits);
        let old_handle = timer
            .named_interval_cb(
                "sync",
                Duration::from_millis(500),
                ConflictPolicy::Reject,
                move || {
                    oh.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();

        // Reject duplicate name
        let dup_err = timer
            .named_interval_cb(
                "sync",
                Duration::from_millis(200),
                ConflictPolicy::Reject,
                || {},
            )
            .err()
            .unwrap();
        assert_eq!(dup_err, NamedTimerError::AlreadyExists("sync".into()));

        // Replace existing timer in O(1) time
        let new_hits = Arc::new(AtomicUsize::new(0));
        let nh = Arc::clone(&new_hits);
        let _new_handle = timer
            .named_interval_cb(
                "sync",
                Duration::from_millis(200),
                ConflictPolicy::Replace,
                move || {
                    nh.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();

        assert_eq!(timer.named_timer_count(), 1);
        assert_eq!(
            timer.get_named_timer("sync").unwrap().kind,
            NamedTimerKind::Interval { delay_ms: 200 }
        );

        // Disposing the stale handle from the replaced timer must NOT cancel the replacement!
        old_handle.dispose();
        assert!(timer.has_named_timer("sync"));

        advance(600).await;
        assert_eq!(old_hits.load(Ordering::SeqCst), 0);
        assert_eq!(new_hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn one_shot_named_timeout_auto_removes_after_firing() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope);

        let fired = Arc::new(AtomicUsize::new(0));
        let f = Arc::clone(&fired);
        timer
            .named_timeout_cb(
                "oneshot",
                Duration::from_millis(250),
                ConflictPolicy::Reject,
                move || {
                    f.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();

        assert!(timer.has_named_timer("oneshot"));
        assert!(timer.next_run_utc_ms("oneshot").is_some());

        advance(250).await;
        assert_eq!(fired.load(Ordering::SeqCst), 1);
        assert!(!timer.has_named_timer("oneshot"));
        assert_eq!(timer.named_timer_count(), 0);
        assert!(timer.get_named_timer("oneshot").is_none());

        // Name can be reused with Reject policy after auto-removal.
        timer
            .named_timeout_cb(
                "oneshot",
                Duration::from_millis(100),
                ConflictPolicy::Reject,
                || {},
            )
            .unwrap();
        assert!(timer.has_named_timer("oneshot"));
    }

    #[tokio::test(start_paused = true)]
    async fn list_named_timers_and_scope_disposal_clears_all() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope.clone());

        let count = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&count);
        timer
            .named_timeout_cb(
                "t1",
                Duration::from_secs(10),
                ConflictPolicy::Reject,
                move || {
                    c1.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();

        let c2 = Arc::clone(&count);
        timer
            .named_interval_cb(
                "i1",
                Duration::from_secs(1),
                ConflictPolicy::Reject,
                move || {
                    c2.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();

        let c3 = Arc::clone(&count);
        timer
            .named_cron_expr_cb("c1", "0 9 * * *", ConflictPolicy::Reject, move || {
                c3.fetch_add(1, Ordering::SeqCst);
            })
            .unwrap();

        let listed: BTreeMap<String, NamedTimerKind> = timer
            .list_named_timers()
            .into_iter()
            .map(|info| (info.name, info.kind))
            .collect();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed["t1"], NamedTimerKind::Timeout { delay_ms: 10_000 });
        assert_eq!(listed["i1"], NamedTimerKind::Interval { delay_ms: 1_000 });
        assert_eq!(
            listed["c1"],
            NamedTimerKind::Cron {
                expression: "0 9 * * *".into(),
                utc_offset_secs: 0,
            }
        );

        // Dispose scope: all active tasks abort and registry becomes empty.
        scope.dispose();
        assert_eq!(timer.named_timer_count(), 0);
        assert!(timer.list_named_timers().is_empty());

        advance(15_000).await;
        assert_eq!(count.load(Ordering::SeqCst), 0);

        // Registering after disposal returns NamedTimerError::Disposed.
        assert_eq!(
            timer
                .named_timeout_cb(
                    "late",
                    Duration::from_secs(1),
                    ConflictPolicy::Reject,
                    || {}
                )
                .err(),
            Some(NamedTimerError::Disposed)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn validates_empty_name_and_invalid_cron_on_registration() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope);

        assert_eq!(
            timer
                .named_timeout_cb("", Duration::from_secs(1), ConflictPolicy::Reject, || {})
                .err(),
            Some(NamedTimerError::EmptyName)
        );
        assert_eq!(
            timer
                .named_cron_expr_cb("bad", "0 0 30 2 *", ConflictPolicy::Reject, || {})
                .err(),
            Some(NamedTimerError::InvalidCron(CronError::ImpossibleDate))
        );
        assert_eq!(timer.named_timer_count(), 0);

        // Anonymous cron_cb works and respects handle.dispose().
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let sched = CronSchedule::parse("* * * * * *").unwrap();
        let handle = timer.cron_cb(&sched, move || {
            h.fetch_add(1, Ordering::SeqCst);
        });
        advance(1000).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        handle.dispose();
        advance(3000).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn named_cron_expr_with_offset_cb_propagates_offset_and_validates_bounds() {
        let scope = CancellationScope::new();
        let timer = TimerService::new(scope);

        // Out-of-range offset is rejected without registering a timer.
        assert_eq!(
            timer
                .named_cron_expr_with_offset_cb(
                    "bad-offset",
                    "0 9 * * MON-FRI",
                    54_000,
                    ConflictPolicy::Reject,
                    || {},
                )
                .err(),
            Some(NamedTimerError::InvalidCron(
                CronError::UtcOffsetOutOfRange {
                    offset_secs: 54_000,
                    min: -43_200,
                    max: 50_400,
                }
            ))
        );
        assert_eq!(timer.named_timer_count(), 0);

        // Register a named cron job with UTC+03:00 (10_800s).
        let _handle = timer
            .named_cron_expr_with_offset_cb(
                "riyadh-digest",
                "0 9 * * MON-FRI",
                10_800,
                ConflictPolicy::Reject,
                || {},
            )
            .unwrap();

        let info = timer.get_named_timer("riyadh-digest").unwrap();
        assert_eq!(info.name, "riyadh-digest");
        assert_eq!(
            info.kind,
            NamedTimerKind::Cron {
                expression: "0 9 * * MON-FRI".into(),
                utc_offset_secs: 10_800,
            }
        );

        // Verify next_run_utc_ms matches the offset-adjusted schedule (06:00 UTC on a weekday).
        let next_ms = info.next_run_utc_ms.expect("next_run_utc_ms should be set");
        let expected_sched = CronSchedule::parse_with_offset("0 9 * * MON-FRI", 10_800).unwrap();
        assert_eq!(next_ms % 1_000, 0);
        assert!(expected_sched.matches_utc_secs(next_ms / 1_000));
        // 06:00:00 UTC -> second-of-day is 21_600.
        assert_eq!((next_ms / 1_000).rem_euclid(86_400), 6 * 3600);

        // Also verify named_cron_cb with a pre-built negative-offset CronSchedule fires and reports offset.
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let neg_sched = CronSchedule::parse("* * * * * *")
            .unwrap()
            .with_utc_offset(-18_000)
            .unwrap();
        let neg_handle = timer
            .named_cron_cb(
                "ny-heartbeat",
                neg_sched,
                ConflictPolicy::Reject,
                move || {
                    h.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();
        assert_eq!(
            timer.get_named_timer("ny-heartbeat").unwrap().kind,
            NamedTimerKind::Cron {
                expression: "* * * * * *".into(),
                utc_offset_secs: -18_000,
            }
        );
        advance(1000).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        neg_handle.dispose();
    }
}

#[test]
fn cron_schedule_fixed_utc_offset_positive_negative_and_boundaries() {
    // Default parse has offset 0.
    let utc_sched = CronSchedule::parse("0 9 * * MON-FRI").unwrap();
    assert_eq!(utc_sched.utc_offset_secs(), 0);

    // Scenario 1: UTC+03:00 (10_800s) for 09:00 MON-FRI -> fires at 06:00 UTC MON-FRI.
    // 2026-06-15 is Monday.
    let plus3 = CronSchedule::parse_with_offset("0 9 * * MON-FRI", 10_800).unwrap();
    assert_eq!(plus3.utc_offset_secs(), 10_800);
    assert!(plus3.matches_utc_secs(utc_secs(2026, 6, 15, 6, 0, 0)));
    assert!(!plus3.matches_utc_secs(utc_secs(2026, 6, 15, 9, 0, 0)));
    assert_eq!(
        plus3.next_utc_secs_after(utc_secs(2026, 6, 15, 5, 59, 59)),
        Some(utc_secs(2026, 6, 15, 6, 0, 0))
    );
    assert_eq!(
        plus3.next_utc_secs_after(utc_secs(2026, 6, 15, 6, 0, 0)),
        Some(utc_secs(2026, 6, 16, 6, 0, 0))
    );
    assert_eq!(
        plus3.next_utc_millis_after(utc_secs(2026, 6, 15, 6, 0, 0) * 1_000),
        Some(utc_secs(2026, 6, 16, 6, 0, 0) * 1_000)
    );

    // Scenario 2: UTC-05:00 (-18_000s) for @daily (00:00 local) -> fires at 05:00 UTC.
    let minus5 = CronSchedule::parse_with_offset("@daily", -18_000).unwrap();
    assert_eq!(minus5.utc_offset_secs(), -18_000);
    assert!(minus5.matches_utc_secs(utc_secs(2026, 6, 15, 5, 0, 0)));
    assert!(!minus5.matches_utc_secs(utc_secs(2026, 6, 15, 0, 0, 0)));
    assert_eq!(
        minus5.next_utc_secs_after(utc_secs(2026, 6, 15, 4, 59, 59)),
        Some(utc_secs(2026, 6, 15, 5, 0, 0))
    );
    assert_eq!(
        minus5.next_utc_secs_after(utc_secs(2026, 6, 15, 5, 0, 0)),
        Some(utc_secs(2026, 6, 16, 5, 0, 0))
    );

    // Negative offset crossing UTC midnight & weekday boundary:
    // Sunday 22:00 at UTC-05:00 is Monday 03:00 UTC.
    // 2026-06-14 is Sunday, 2026-06-15 is Monday.
    let sun_night_est = CronSchedule::parse("0 22 * * SUN")
        .unwrap()
        .with_utc_offset_minutes(-300)
        .unwrap();
    assert_eq!(sun_night_est.utc_offset_secs(), -18_000);
    assert!(sun_night_est.matches_utc_secs(utc_secs(2026, 6, 15, 3, 0, 0)));
    assert_eq!(
        sun_night_est.next_utc_secs_after(utc_secs(2026, 6, 15, 2, 0, 0)),
        Some(utc_secs(2026, 6, 15, 3, 0, 0))
    );

    // Positive offset crossing UTC midnight & weekday boundary:
    // Monday 01:00 at UTC+09:00 (32_400s) is Sunday 16:00 UTC.
    let mon_early_jst = CronSchedule::parse_with_offset_str("0 1 * * MON", "+09:00").unwrap();
    assert_eq!(mon_early_jst.utc_offset_secs(), 32_400);
    assert!(mon_early_jst.matches_utc_secs(utc_secs(2026, 6, 14, 16, 0, 0)));
    assert_eq!(
        mon_early_jst.next_utc_secs_after(utc_secs(2026, 6, 14, 15, 59, 59)),
        Some(utc_secs(2026, 6, 14, 16, 0, 0))
    );

    // Fractional-hour offset (+05:30 = 19_800s) crossing year boundary:
    // 2027-01-01 00:00:00 +05:30 is 2026-12-31 18:30:00 UTC.
    let new_year_ist = CronSchedule::parse("@yearly")
        .unwrap()
        .with_utc_offset_str("+0530")
        .unwrap();
    assert_eq!(new_year_ist.utc_offset_secs(), 19_800);
    assert!(new_year_ist.matches_utc_secs(utc_secs(2026, 12, 31, 18, 30, 0)));
    assert_eq!(
        new_year_ist.next_utc_secs_after(utc_secs(2026, 12, 31, 18, 29, 59)),
        Some(utc_secs(2026, 12, 31, 18, 30, 0))
    );

    // Extreme valid offsets: -12:00 (-43_200s) and +14:00 (50_400s).
    let min_off = CronSchedule::parse_with_offset("@daily", -43_200).unwrap();
    assert_eq!(
        min_off.next_utc_secs_after(utc_secs(2026, 6, 15, 11, 59, 59)),
        Some(utc_secs(2026, 6, 15, 12, 0, 0))
    );
    let max_off = CronSchedule::parse_with_offset("@daily", 50_400).unwrap();
    assert_eq!(
        max_off.next_utc_secs_after(utc_secs(2026, 6, 14, 9, 59, 59)),
        Some(utc_secs(2026, 6, 14, 10, 0, 0))
    );
}

#[test]
fn parses_and_validates_ascii_utc_offsets_and_rejects_invalid_values() {
    assert_eq!(CronSchedule::parse_utc_offset("Z"), Ok(0));
    assert_eq!(CronSchedule::parse_utc_offset("z"), Ok(0));
    assert_eq!(CronSchedule::parse_utc_offset("UTC"), Ok(0));
    assert_eq!(CronSchedule::parse_utc_offset(" utc "), Ok(0));
    assert_eq!(CronSchedule::parse_utc_offset("+00:00"), Ok(0));
    assert_eq!(CronSchedule::parse_utc_offset("-00:00"), Ok(0));
    assert_eq!(CronSchedule::parse_utc_offset("+03:00"), Ok(10_800));
    assert_eq!(CronSchedule::parse_utc_offset("-05:00"), Ok(-18_000));
    assert_eq!(CronSchedule::parse_utc_offset("+0530"), Ok(19_800));
    assert_eq!(CronSchedule::parse_utc_offset("-0330"), Ok(-12_600));
    assert_eq!(CronSchedule::parse_utc_offset("+09"), Ok(32_400));
    assert_eq!(CronSchedule::parse_utc_offset("-12"), Ok(-43_200));
    assert_eq!(CronSchedule::parse_utc_offset("+14:00"), Ok(50_400));
    assert_eq!(CronSchedule::parse_utc_offset("+05:45"), Ok(20_700));

    // Out-of-range numeric and string offsets
    assert_eq!(
        CronSchedule::parse_with_offset("@daily", -43_201),
        Err(CronError::UtcOffsetOutOfRange {
            offset_secs: -43_201,
            min: -43_200,
            max: 50_400,
        })
    );
    assert_eq!(
        CronSchedule::parse_with_offset("@daily", 50_401),
        Err(CronError::UtcOffsetOutOfRange {
            offset_secs: 50_401,
            min: -43_200,
            max: 50_400,
        })
    );
    assert_eq!(
        CronSchedule::parse_utc_offset("+15:00"),
        Err(CronError::UtcOffsetOutOfRange {
            offset_secs: 54_000,
            min: -43_200,
            max: 50_400,
        })
    );
    assert_eq!(
        CronSchedule::parse_utc_offset("+14:01"),
        Err(CronError::UtcOffsetOutOfRange {
            offset_secs: 50_460,
            min: -43_200,
            max: 50_400,
        })
    );
    assert_eq!(
        CronSchedule::parse_utc_offset("-12:01"),
        Err(CronError::UtcOffsetOutOfRange {
            offset_secs: -43_260,
            min: -43_200,
            max: 50_400,
        })
    );

    // Overflowing minutes conversion returns UtcOffsetOutOfRange without panicking.
    assert!(matches!(
        CronSchedule::parse("@daily")
            .unwrap()
            .with_utc_offset_minutes(i32::MAX),
        Err(CronError::UtcOffsetOutOfRange { .. })
    ));
    assert!(matches!(
        CronSchedule::parse("@daily")
            .unwrap()
            .with_utc_offset_minutes(i32::MIN),
        Err(CronError::UtcOffsetOutOfRange { .. })
    ));

    // Malformed strings
    for bad in [
        "",
        "   ",
        "bad",
        "GMT",
        "05:00",
        "+5:00",
        "+05:60",
        "+05:99",
        "+05:00:00",
        "+05_00",
        "+0a:00",
    ] {
        assert_eq!(
            CronSchedule::parse_utc_offset(bad),
            Err(CronError::InvalidUtcOffset(bad.to_owned())),
            "expected InvalidUtcOffset for {bad:?}"
        );
    }
}

#[test]
fn utc_offset_checked_arithmetic_handles_i64_overflow_boundaries() {
    let pos = CronSchedule::parse_with_offset("* * * * * *", 10_800).unwrap();
    let neg = CronSchedule::parse_with_offset("* * * * * *", -18_000).unwrap();

    // Positive offset near i64::MAX overflows checked_add -> false / None.
    assert!(!pos.matches_utc_secs(i64::MAX));
    assert!(!pos.matches_utc_secs(i64::MAX - 100));
    assert_eq!(pos.next_utc_secs_after(i64::MAX), None);
    assert_eq!(pos.next_utc_secs_after(i64::MAX - 100), None);

    // Negative offset near i64::MIN overflows checked_add -> false / None.
    assert!(!neg.matches_utc_secs(i64::MIN));
    assert!(!neg.matches_utc_secs(i64::MIN + 100));
    assert_eq!(neg.next_utc_secs_after(i64::MIN), None);
    assert_eq!(neg.next_utc_secs_after(i64::MIN + 100), None);
    assert_eq!(neg.next_utc_secs_after(i64::MAX), None);
}

#[test]
fn postcard_roundtrip_preserves_utc_offset_and_new_error_variants() {
    let schedule = CronSchedule::parse_with_offset("0 9 * * MON-FRI", 10_800).unwrap();
    let encoded = schedule.to_postcard().unwrap();
    let decoded = CronSchedule::from_postcard(&encoded).unwrap();
    assert_eq!(decoded, schedule);
    assert_eq!(decoded.utc_offset_secs(), 10_800);

    let out_of_range = CronError::UtcOffsetOutOfRange {
        offset_secs: 54_000,
        min: -43_200,
        max: 50_400,
    };
    assert_eq!(
        CronError::from_postcard(&out_of_range.to_postcard().unwrap()).unwrap(),
        out_of_range
    );

    let invalid_offset = CronError::InvalidUtcOffset("bad".into());
    assert_eq!(
        CronError::from_postcard(&invalid_offset.to_postcard().unwrap()).unwrap(),
        invalid_offset
    );

    let info = NamedTimerInfo {
        name: "offset-digest".into(),
        kind: NamedTimerKind::Cron {
            expression: "0 9 * * MON-FRI".into(),
            utc_offset_secs: -18_000,
        },
        next_run_utc_ms: Some(1_781_514_000_000),
        paused: true,
        last_run_utc_ms: Some(1_781_427_600_000),
        run_count: 12,
        skipped_count: 1,
        running: false,
    };
    assert_eq!(
        NamedTimerInfo::from_postcard(&info.to_postcard().unwrap()).unwrap(),
        info
    );
}

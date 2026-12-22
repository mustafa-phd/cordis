use std::collections::BTreeSet;

use cordis_http::config::RetryConfig;
use cordis_http::retry::{
    ResolvedRetryPolicy, compute_backoff_delay, compute_backoff_delay_with_random,
    resolve_retry_policy,
};

fn test_policy(
    delay: u64,
    max_delay: u64,
    backoff_factor: f64,
    jitter: bool,
) -> ResolvedRetryPolicy {
    resolve_retry_policy(
        Some(&RetryConfig {
            max_retries: Some(5),
            delay: Some(delay),
            max_delay: Some(max_delay),
            backoff_factor: Some(backoff_factor),
            jitter: Some(jitter),
            methods: None,
            status_codes: None,
        }),
        "GET",
        false,
    )
}

#[test]
fn jitter_defaults_to_true_and_can_be_disabled() {
    let default_policy = resolve_retry_policy(
        Some(&RetryConfig {
            max_retries: Some(2),
            delay: Some(100),
            max_delay: Some(1000),
            backoff_factor: Some(2.0),
            jitter: None,
            methods: None,
            status_codes: None,
        }),
        "GET",
        false,
    );
    assert!(default_policy.jitter);

    let no_jitter = test_policy(100, 500, 2.0, false);
    assert!(!no_jitter.jitter);
    assert_eq!(
        compute_backoff_delay_with_random(0, &no_jitter, None, 0),
        100
    );
    assert_eq!(
        compute_backoff_delay_with_random(0, &no_jitter, None, u64::MAX),
        100
    );
    assert_eq!(
        compute_backoff_delay_with_random(1, &no_jitter, None, 0),
        200
    );
    assert_eq!(
        compute_backoff_delay_with_random(2, &no_jitter, None, 0),
        400
    );
    assert_eq!(
        compute_backoff_delay_with_random(3, &no_jitter, None, 0),
        500
    );
}

#[test]
fn deterministic_decorrelated_jitter_maps_bounds_and_honors_retry_after() {
    let policy = test_policy(100, 500, 2.0, true);

    // Attempt 0: capped=100 -> decorrelated window [100, min(300, 500)] = [100, 300]
    assert_eq!(compute_backoff_delay_with_random(0, &policy, None, 0), 100);
    assert_eq!(
        compute_backoff_delay_with_random(0, &policy, None, u64::MAX),
        300
    );
    let mid = compute_backoff_delay_with_random(0, &policy, None, 1u64 << 63);
    assert!((199..=201).contains(&mid), "unexpected midpoint: {mid}");

    // Attempt 1: capped=200 -> decorrelated window [100, min(600, 500)] = [100, 500]
    assert_eq!(compute_backoff_delay_with_random(1, &policy, None, 0), 100);
    assert_eq!(
        compute_backoff_delay_with_random(1, &policy, None, u64::MAX),
        500
    );

    // Retry-After always takes precedence over jitter and is still capped by max_delay
    assert_eq!(
        compute_backoff_delay_with_random(0, &policy, Some("0"), u64::MAX),
        0
    );
    assert_eq!(
        compute_backoff_delay_with_random(0, &policy, Some("1"), 0),
        500
    );
    let large_cap = test_policy(100, 5_000, 2.0, true);
    assert_eq!(
        compute_backoff_delay_with_random(2, &large_cap, Some("2"), u64::MAX),
        2_000
    );

    // Edge cases: max_delay = 0 and delay = 0
    let zero_max = test_policy(100, 0, 2.0, true);
    assert_eq!(
        compute_backoff_delay_with_random(0, &zero_max, None, u64::MAX),
        0
    );
    let zero_delay = test_policy(0, 500, 2.0, true);
    assert_eq!(
        compute_backoff_delay_with_random(2, &zero_delay, None, u64::MAX),
        0
    );
}

#[test]
fn live_jittered_compute_backoff_delay_is_bounded_and_spread() {
    let policy = test_policy(50, 1_000, 2.0, true);
    let mut distinct = BTreeSet::new();
    for _ in 0..64 {
        let d = compute_backoff_delay(1, &policy, None);
        assert!(d <= policy.max_delay, "delay {d} exceeded max_delay");
        assert!(d >= 50, "delay {d} below base delay");
        distinct.insert(d);
    }
    assert!(
        distinct.len() > 8,
        "expected jittered delays to spread across window, got {distinct:?}"
    );
}

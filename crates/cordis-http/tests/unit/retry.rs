use std::collections::BTreeSet;
use std::time::Duration;

use cordis_http::config::RetryConfig;
use cordis_http::{
    ResolvedRetryPolicy, compute_backoff_delay, compute_backoff_delay_with_random,
    resolve_retry_policy,
};

fn test_policy(
    delay: u64,
    max_delay: u64,
    backoff_factor: f64,
    jitter: bool,
) -> ResolvedRetryPolicy {
    resolve_retry_policy(&RetryConfig {
        max_retries: Some(5),
        delay: Some(delay),
        max_delay: Some(max_delay),
        backoff_factor: Some(backoff_factor),
        jitter: Some(jitter),
        methods: None,
        status_codes: None,
    })
}

#[test]
fn jitter_defaults_to_true_and_can_be_disabled() {
    let default_policy = resolve_retry_policy(&RetryConfig {
        max_retries: Some(2),
        delay: Some(100),
        max_delay: Some(1000),
        backoff_factor: Some(2.0),
        jitter: None,
        methods: None,
        status_codes: None,
    });
    assert!(default_policy.jitter);

    let no_jitter = test_policy(100, 500, 2.0, false);
    assert!(!no_jitter.jitter);
    assert_eq!(
        compute_backoff_delay_with_random(&no_jitter, 0, 0.0),
        Duration::from_millis(100)
    );
    assert_eq!(
        compute_backoff_delay_with_random(&no_jitter, 0, 1.0),
        Duration::from_millis(100)
    );
    assert_eq!(
        compute_backoff_delay_with_random(&no_jitter, 1, 0.0),
        Duration::from_millis(200)
    );
    assert_eq!(
        compute_backoff_delay_with_random(&no_jitter, 2, 0.0),
        Duration::from_millis(400)
    );
    assert_eq!(
        compute_backoff_delay_with_random(&no_jitter, 3, 0.0),
        Duration::from_millis(500)
    );
}

#[test]
fn deterministic_jitter_bounds_and_zero_edges() {
    let policy = test_policy(100, 500, 2.0, true);
    let low = compute_backoff_delay_with_random(&policy, 0, 0.0);
    let high = compute_backoff_delay_with_random(&policy, 0, 1.0);
    assert!(low <= high);
    assert!(high <= Duration::from_millis(500));

    let zero_max = test_policy(100, 0, 2.0, true);
    assert_eq!(
        compute_backoff_delay_with_random(&zero_max, 0, 1.0),
        Duration::ZERO
    );
    let zero_delay = test_policy(0, 500, 2.0, true);
    assert_eq!(
        compute_backoff_delay_with_random(&zero_delay, 2, 1.0),
        Duration::ZERO
    );
}

#[test]
fn live_jittered_compute_backoff_delay_is_bounded_and_spread() {
    let policy = test_policy(50, 1_000, 2.0, true);
    let mut distinct = BTreeSet::new();
    for _ in 0..64 {
        let d = compute_backoff_delay(&policy, 1);
        assert!(d <= policy.max_delay);
        distinct.insert(d);
    }
    assert!(
        distinct.len() > 4,
        "expected jittered delays to spread across window, got {distinct:?}"
    );
}

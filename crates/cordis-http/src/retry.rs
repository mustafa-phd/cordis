//! Retry policy resolution, `Retry-After` parsing (delta-seconds and HTTP-date),
//! and exponential backoff calculation with decorrelated jitter.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::RetryConfig;

pub const DEFAULT_RETRY_DELAY: u64 = 200;
pub const DEFAULT_RETRY_MAX_DELAY: u64 = 10_000;
pub const DEFAULT_RETRY_BACKOFF_FACTOR: f64 = 2.0;
pub const DEFAULT_RETRY_JITTER: bool = true;
pub const DEFAULT_RETRY_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS", "PUT", "DELETE"];
pub const DEFAULT_RETRY_STATUS_CODES: &[u16] = &[408, 429, 500, 502, 503, 504];

static JITTER_COUNTER: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);

/// Resolved retry policy for a specific request attempt sequence.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedRetryPolicy {
    pub max_retries: u32,
    pub delay: u64,
    pub max_delay: u64,
    pub backoff_factor: f64,
    pub jitter: bool,
    pub status_codes: BTreeSet<u16>,
}

impl ResolvedRetryPolicy {
    /// Returns a disabled retry policy (`max_retries = 0`).
    pub fn disabled() -> Self {
        Self {
            max_retries: 0,
            delay: DEFAULT_RETRY_DELAY,
            max_delay: DEFAULT_RETRY_MAX_DELAY,
            backoff_factor: DEFAULT_RETRY_BACKOFF_FACTOR,
            jitter: DEFAULT_RETRY_JITTER,
            status_codes: BTreeSet::new(),
        }
    }
}

/// Resolves an optional [`RetryConfig`] for the given HTTP `method` and whether the request
/// body is a single-use stream (streaming bodies are never retried).
pub fn resolve_retry_policy(
    retry: Option<&RetryConfig>,
    method: &str,
    is_streaming_body: bool,
) -> ResolvedRetryPolicy {
    let Some(retry) = retry else {
        return ResolvedRetryPolicy::disabled();
    };
    if is_streaming_body {
        return ResolvedRetryPolicy::disabled();
    }

    let max_retries = retry.max_retries.unwrap_or(0);
    if max_retries == 0 {
        return ResolvedRetryPolicy::disabled();
    }

    let upper_method = method.to_ascii_uppercase();
    let method_allowed = match &retry.methods {
        None => DEFAULT_RETRY_METHODS.contains(&upper_method.as_str()),
        Some(list) => list
            .iter()
            .any(|m| m == method || m.eq_ignore_ascii_case(&upper_method)),
    };
    if !method_allowed {
        return ResolvedRetryPolicy::disabled();
    }

    let delay = retry.delay.unwrap_or(DEFAULT_RETRY_DELAY);
    let max_delay = retry.max_delay.unwrap_or(DEFAULT_RETRY_MAX_DELAY);
    let raw_factor = retry.backoff_factor.unwrap_or(DEFAULT_RETRY_BACKOFF_FACTOR);
    let backoff_factor = if raw_factor.is_finite() && raw_factor >= 1.0 {
        raw_factor
    } else {
        1.0
    };
    let jitter = retry.jitter.unwrap_or(DEFAULT_RETRY_JITTER);

    let status_codes: BTreeSet<u16> = match &retry.status_codes {
        None => DEFAULT_RETRY_STATUS_CODES.iter().copied().collect(),
        Some(list) => list.iter().copied().collect(),
    };

    ResolvedRetryPolicy {
        max_retries,
        delay,
        max_delay,
        backoff_factor,
        jitter,
        status_codes,
    }
}

/// Parses a `Retry-After` header value (delta-seconds or IMF-fixdate / HTTP-date)
/// into a wait duration in milliseconds.
pub fn parse_retry_after(value: Option<&str>) -> Option<u64> {
    parse_retry_after_at(value, current_unix_ms())
}

/// Parses a `Retry-After` header value relative to an explicit `now_ms` timestamp.
pub fn parse_retry_after_at(value: Option<&str>, now_ms: u64) -> Option<u64> {
    let trimmed = value?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let seconds = trimmed.parse::<u64>().ok()?;
        return Some(seconds.saturating_mul(1000));
    }
    if let Ok(target_time) = httpdate::parse_http_date(trimmed) {
        let target_ms = target_time
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_millis() as u64)?;
        return Some(target_ms.saturating_sub(now_ms));
    }
    None
}

/// Computes the backoff delay in milliseconds for 0-based `attempt`, honoring `Retry-After`
/// when present, applying decorrelated jitter when `policy.jitter` is enabled, and capping
/// all waits within `[0, policy.max_delay]`.
pub fn compute_backoff_delay(
    attempt: u32,
    policy: &ResolvedRetryPolicy,
    retry_after_header: Option<&str>,
) -> u64 {
    compute_backoff_delay_with_random(attempt, policy, retry_after_header, next_random_u64())
}

/// Deterministic variant of [`compute_backoff_delay`] taking an explicit 64-bit random sample
/// for repeatable unit tests.
pub fn compute_backoff_delay_with_random(
    attempt: u32,
    policy: &ResolvedRetryPolicy,
    retry_after_header: Option<&str>,
    random_u64: u64,
) -> u64 {
    if let Some(retry_after_ms) = parse_retry_after(retry_after_header) {
        return retry_after_ms.min(policy.max_delay);
    }
    if policy.max_delay == 0 {
        return 0;
    }
    let exp = (policy.delay as f64) * policy.backoff_factor.powi(attempt as i32);
    let computed = if exp.is_finite() && exp >= 0.0 {
        exp.min(u64::MAX as f64) as u64
    } else {
        policy.max_delay
    };
    let capped = computed.min(policy.max_delay);

    if !policy.jitter {
        return capped;
    }

    // Decorrelated jitter bounded within [min(delay, max_delay), min(capped * 3, max_delay)]
    // (a subset of [0, max_delay]), computed in O(1) without floating-point rounding drift.
    let low = policy.delay.min(policy.max_delay);
    let high = capped.saturating_mul(3).min(policy.max_delay);
    if low >= high {
        return low;
    }
    let span = u128::from(high - low) + 1;
    let offset = ((span * u128::from(random_u64)) >> 64) as u64;
    low + offset
}

#[inline]
fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[inline]
fn next_random_u64() -> u64 {
    let seq = JITTER_COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
    #[cfg(not(target_arch = "wasm32"))]
    let entropy = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    #[cfg(target_arch = "wasm32")]
    let entropy = 0u64;
    splitmix64(seq ^ entropy)
}

fn current_unix_ms() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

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
}

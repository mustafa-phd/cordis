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

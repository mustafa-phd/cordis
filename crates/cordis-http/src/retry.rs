//! Retry policy resolution, `Retry-After` parsing, and decorrelated jitter backoff.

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

pub fn resolve_retry_policy(
    retry: Option<&RetryConfig>,
    method: &str,
    is_streaming_body: bool,
) -> ResolvedRetryPolicy {
    let Some(retry) = retry.filter(|_| !is_streaming_body) else {
        return ResolvedRetryPolicy::disabled();
    };
    let max_retries = retry.max_retries.unwrap_or(0);
    if max_retries == 0 {
        return ResolvedRetryPolicy::disabled();
    }
    let upper = method.to_ascii_uppercase();
    let allowed = match &retry.methods {
        None => DEFAULT_RETRY_METHODS.contains(&upper.as_str()),
        Some(list) => list
            .iter()
            .any(|m| m == method || m.eq_ignore_ascii_case(&upper)),
    };
    if !allowed {
        return ResolvedRetryPolicy::disabled();
    }
    let raw_factor = retry.backoff_factor.unwrap_or(DEFAULT_RETRY_BACKOFF_FACTOR);
    ResolvedRetryPolicy {
        max_retries,
        delay: retry.delay.unwrap_or(DEFAULT_RETRY_DELAY),
        max_delay: retry.max_delay.unwrap_or(DEFAULT_RETRY_MAX_DELAY),
        backoff_factor: if raw_factor.is_finite() && raw_factor >= 1.0 {
            raw_factor
        } else {
            1.0
        },
        jitter: retry.jitter.unwrap_or(DEFAULT_RETRY_JITTER),
        status_codes: retry
            .status_codes
            .as_deref()
            .unwrap_or(DEFAULT_RETRY_STATUS_CODES)
            .iter()
            .copied()
            .collect(),
    }
}

pub fn parse_retry_after(value: Option<&str>) -> Option<u64> {
    parse_retry_after_at(value, current_unix_ms())
}

pub fn parse_retry_after_at(value: Option<&str>, now_ms: u64) -> Option<u64> {
    let trimmed = value?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Some(trimmed.parse::<u64>().ok()?.saturating_mul(1000));
    }
    let target_secs = crate::http_util::parse_http_date(trimmed)?;
    Some(
        u64::try_from(target_secs)
            .ok()?
            .saturating_mul(1000)
            .saturating_sub(now_ms),
    )
}

pub fn compute_backoff_delay(
    attempt: u32,
    policy: &ResolvedRetryPolicy,
    retry_after_header: Option<&str>,
) -> u64 {
    compute_backoff_delay_with_random(attempt, policy, retry_after_header, next_random_u64())
}

pub fn compute_backoff_delay_with_random(
    attempt: u32,
    policy: &ResolvedRetryPolicy,
    retry_after_header: Option<&str>,
    random_u64: u64,
) -> u64 {
    if let Some(ms) = parse_retry_after(retry_after_header) {
        return ms.min(policy.max_delay);
    }
    if policy.max_delay == 0 {
        return 0;
    }
    let exp = (policy.delay as f64) * policy.backoff_factor.powi(attempt as i32);
    let capped = if exp.is_finite() && exp >= 0.0 {
        (exp.min(u64::MAX as f64) as u64).min(policy.max_delay)
    } else {
        policy.max_delay
    };
    if !policy.jitter {
        return capped;
    }
    let low = policy.delay.min(policy.max_delay);
    let high = capped.saturating_mul(3).min(policy.max_delay);
    if low >= high {
        return low;
    }
    let span = u128::from(high - low) + 1;
    low + (((span * u128::from(random_u64)) >> 64) as u64)
}

#[inline]
fn next_random_u64() -> u64 {
    let seq = JITTER_COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
    #[cfg(not(target_arch = "wasm32"))]
    let entropy = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    #[cfg(target_arch = "wasm32")]
    let entropy = 0u64;
    let mut z = (seq ^ entropy).wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn current_unix_ms() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}

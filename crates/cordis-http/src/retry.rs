//! Retry policy resolution, `Retry-After` parsing (delta-seconds and HTTP-date),
//! and exponential backoff calculation.

use std::collections::BTreeSet;

use crate::config::RetryConfig;

pub const DEFAULT_RETRY_DELAY: u64 = 200;
pub const DEFAULT_RETRY_MAX_DELAY: u64 = 10_000;
pub const DEFAULT_RETRY_BACKOFF_FACTOR: f64 = 2.0;
pub const DEFAULT_RETRY_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS", "PUT", "DELETE"];
pub const DEFAULT_RETRY_STATUS_CODES: &[u16] = &[408, 429, 500, 502, 503, 504];

/// Resolved retry policy for a specific request attempt sequence.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedRetryPolicy {
    pub max_retries: u32,
    pub delay: u64,
    pub max_delay: u64,
    pub backoff_factor: f64,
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

    let status_codes: BTreeSet<u16> = match &retry.status_codes {
        None => DEFAULT_RETRY_STATUS_CODES.iter().copied().collect(),
        Some(list) => list.iter().copied().collect(),
    };

    ResolvedRetryPolicy {
        max_retries,
        delay,
        max_delay,
        backoff_factor,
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
/// when present and capping all waits at `policy.max_delay`.
pub fn compute_backoff_delay(
    attempt: u32,
    policy: &ResolvedRetryPolicy,
    retry_after_header: Option<&str>,
) -> u64 {
    if let Some(retry_after_ms) = parse_retry_after(retry_after_header) {
        return retry_after_ms.min(policy.max_delay);
    }
    let exp = (policy.delay as f64) * policy.backoff_factor.powi(attempt as i32);
    let computed = if exp.is_finite() && exp >= 0.0 {
        exp.min(u64::MAX as f64) as u64
    } else {
        policy.max_delay
    };
    computed.min(policy.max_delay)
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

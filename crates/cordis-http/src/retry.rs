use std::collections::HashSet;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::error::ConfigValidationError;
use crate::settings::duration_to_ms;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RetryConfig {
  pub max_retries: Option<u32>,
  pub delay: Option<u64>,
  pub max_delay: Option<u64>,
  pub backoff_factor: Option<f64>,
  pub jitter: Option<bool>,
  pub methods: Option<Vec<String>>,
  pub status_codes: Option<Vec<u16>>,
}
impl RetryConfig {
  crate::option_setters!(max_retries: u32, delay: u64, max_delay: u64, backoff_factor: f64, jitter: bool);
  crate::fwd_methods! {
    pub fn new() -> Self { Self::default() }
    pub fn delay_duration(self, d: Duration) -> Self { self.delay(duration_to_ms(d)) }
    pub fn max_delay_duration(self, d: Duration) -> Self { self.max_delay(duration_to_ms(d)) }
    pub fn methods(mut self, v: impl IntoIterator<Item = impl Into<String>>) -> Self { self.methods = Some(v.into_iter().map(Into::into).collect()); self }
    pub fn status_codes(mut self, v: impl IntoIterator<Item = u16>) -> Self { self.status_codes = Some(v.into_iter().collect()); self }
  }
  pub fn merge(&self, ov: &Self) -> Self {
    Self {
      max_retries: ov.max_retries.or(self.max_retries),
      delay: ov.delay.or(self.delay),
      max_delay: ov.max_delay.or(self.max_delay),
      backoff_factor: ov.backoff_factor.or(self.backoff_factor),
      jitter: ov.jitter.or(self.jitter),
      methods: ov.methods.as_ref().or(self.methods.as_ref()).cloned(),
      status_codes: ov.status_codes.as_ref().or(self.status_codes.as_ref()).cloned(),
    }
  }
}

#[derive(Debug, Clone)]
pub struct ResolvedRetryPolicy {
  pub max_retries: u32,
  pub delay: Duration,
  pub max_delay: Duration,
  pub backoff_factor: f64,
  pub jitter: bool,
  pub methods: HashSet<String>,
  pub status_codes: HashSet<u16>,
}
static DEFAULT_RETRY_METHODS: LazyLock<HashSet<String>> = LazyLock::new(|| ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"].into_iter().map(str::to_owned).collect());
static DEFAULT_RETRY_STATUSES: LazyLock<HashSet<u16>> = LazyLock::new(|| [408, 429, 500, 502, 503, 504].into_iter().collect());

impl ResolvedRetryPolicy {
  #[inline]
  pub fn allows_method(&self, m: &str) -> bool {
    if !m.bytes().any(|b| b.is_ascii_lowercase()) {
      return self.methods.contains(m);
    }
    let bytes = m.as_bytes();
    if bytes.len() <= 16 && m.is_ascii() {
      let mut buf = [0u8; 16];
      for (dst, &b) in buf.iter_mut().zip(bytes) {
        *dst = b.to_ascii_uppercase();
      }
      if let Ok(upper) = std::str::from_utf8(&buf[..bytes.len()]) {
        return self.methods.contains(upper);
      }
    }
    self.methods.iter().any(|a| a.eq_ignore_ascii_case(m))
  }
  #[inline]
  pub fn allows_status(&self, s: u16) -> bool {
    self.status_codes.contains(&s)
  }
}

pub fn resolve_retry_policy(cfg: &RetryConfig) -> ResolvedRetryPolicy {
  let methods = match cfg.methods.as_ref() {
    None => DEFAULT_RETRY_METHODS.clone(),
    Some(m) => {
      let mut set = HashSet::with_capacity(m.len());
      for s in m {
        set.insert(if s.bytes().any(|b| b.is_ascii_lowercase()) { s.to_ascii_uppercase() } else { s.clone() });
      }
      set
    }
  };
  let status_codes = match cfg.status_codes.as_ref() {
    None => DEFAULT_RETRY_STATUSES.clone(),
    Some(s) => {
      let mut set = HashSet::with_capacity(s.len());
      set.extend(s.iter().copied());
      set
    }
  };
  ResolvedRetryPolicy {
    max_retries: cfg.max_retries.unwrap_or(0),
    delay: Duration::from_millis(cfg.delay.unwrap_or(500)),
    max_delay: Duration::from_millis(cfg.max_delay.unwrap_or(30_000)),
    backoff_factor: cfg.backoff_factor.unwrap_or(2.0).max(1.0),
    jitter: cfg.jitter.unwrap_or(true),
    methods,
    status_codes,
  }
}

#[inline]
fn parse_retry_after_seconds(value: &str) -> Option<Duration> {
  let mut b = value.as_bytes();
  if b.is_empty() {
    return None;
  }
  if b[0].is_ascii() && b[b.len() - 1].is_ascii() {
    while let Some((&first, rest)) = b.split_first() {
      if first.is_ascii_whitespace() {
        b = rest;
      } else {
        break;
      }
    }
    while let Some((&last, rest)) = b.split_last() {
      if last.is_ascii_whitespace() {
        b = rest;
      } else {
        break;
      }
    }
    if b.is_empty() {
      return None;
    }
    let mut acc = 0u64;
    for &c in b {
      let d = c.wrapping_sub(b'0');
      if d > 9 {
        return None;
      }
      acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
    }
    return Some(Duration::from_secs(acc));
  }
  value.trim().parse::<u64>().ok().map(Duration::from_secs)
}

crate::fwd_methods! {
  #[inline]
  pub fn parse_retry_after_at(value: &str, now: SystemTime) -> Option<Duration> {
    if let Some(secs) = parse_retry_after_seconds(value) {
      return Some(secs);
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
      return None;
    }
    httpdate::parse_http_date(trimmed).ok().map(|target| target.duration_since(now).unwrap_or(Duration::ZERO))
  }
  #[inline]
  pub fn parse_retry_after(value: &str) -> Option<Duration> {
    if let Some(secs) = parse_retry_after_seconds(value) {
      return Some(secs);
    }
    #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
    {
      parse_retry_after_at(value, SystemTime::now())
    }
    #[cfg(not(any(not(target_arch = "wasm32"), target_os = "wasi")))]
    {
      None
    }
  }
  #[inline]
  pub fn compute_backoff_delay_with_random(p: &ResolvedRetryPolicy, attempt: u32, rand: f64) -> Duration {
    let exp = attempt.min(30);
    let scale = if p.backoff_factor == 2.0 { (1u64 << exp) as f64 } else { p.backoff_factor.powi(exp as i32) };
    let raw = (p.delay.as_millis() as f64 * scale).min(p.max_delay.as_millis() as f64);
    Duration::from_millis((if p.jitter { raw * (0.5 + 0.5 * rand.clamp(0.0, 1.0)) } else { raw }).max(0.0) as u64)
  }
  #[inline]
  pub fn compute_backoff_delay(p: &ResolvedRetryPolicy, attempt: u32) -> Duration {
    if !p.jitter {
      return compute_backoff_delay_with_random(p, attempt, 0.0);
    }
    let bits = next_jitter_u64();
    compute_backoff_delay_with_random(p, attempt, (bits >> 11) as f64 / ((1u64 << 53) as f64))
  }
}

#[inline]
fn next_jitter_u64() -> u64 {
  thread_local! {
    static RNG: std::cell::Cell<u64> = std::cell::Cell::new(seed_entropy_u64());
  }
  RNG.with(|cell| {
    let mut z = cell.get().wrapping_add(0x9e3779b97f4a7c15);
    cell.set(z);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
  })
}

fn seed_entropy_u64() -> u64 {
  static SEQ: AtomicU64 = AtomicU64::new(1);
  let mut h = cordis_integrity::Blake3Hasher::new();
  h.update(b"cordis-http:entropy:v1").update(&SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH) {
    h.update(&d.as_nanos().to_le_bytes());
  }
  #[cfg(not(target_arch = "wasm32"))]
  h.update(&std::process::id().to_le_bytes());
  u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap_or([0; 8]))
}

pub(crate) fn validate_retry_config(r: &RetryConfig) -> Result<(), ConfigValidationError> {
  if r.backoff_factor.is_some_and(|f| !f.is_finite() || f < 1.0) {
    return Err(ConfigValidationError { path: "retry.backoff_factor".into(), message: "must be finite and >= 1.0".into() });
  }
  if let (Some(d), Some(m)) = (r.delay, r.max_delay)
    && m < d
  {
    return Err(ConfigValidationError { path: "retry.max_delay".into(), message: "must be >= retry.delay".into() });
  }
  Ok(())
}

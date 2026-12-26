use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::body::HttpResponse;
use crate::error::{ConfigValidationError, HttpError};
use crate::settings::duration_to_ms;

const BUDGET_SCALE: u64 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RetryBudgetConfig {
  pub ttl_ms: u64,
  pub min_retries_per_sec: u32,
  pub retry_ratio: f64,
}
impl Default for RetryBudgetConfig {
  fn default() -> Self {
    Self { ttl_ms: 10_000, min_retries_per_sec: 10, retry_ratio: 0.2 }
  }
}
impl RetryBudgetConfig {
  fwd_methods! {
    pub fn new() -> Self => Self::default();
    pub fn ttl_ms(mut self, ms: u64) -> Self => { self.ttl_ms = ms; self };
    pub fn ttl(self, d: Duration) -> Self => self.ttl_ms(duration_to_ms(d));
    pub fn min_retries_per_sec(mut self, v: u32) -> Self => { self.min_retries_per_sec = v; self };
    pub fn retry_ratio(mut self, r: f64) -> Self => { self.retry_ratio = r; self };
  }
}

pub(crate) struct RetryBudget {
  config: RetryBudgetConfig,
  deposit_tokens: u64,
  reserve_tokens: u64,
  prev_deposits: u64,
  prev_withdrawals: u64,
  cur_deposits: u64,
  cur_withdrawals: u64,
  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  window_start: std::time::Instant,
}
impl RetryBudget {
  fwd_methods! {
    pub(crate) fn new(config: RetryBudgetConfig) -> Self => Self {
      config,
      deposit_tokens: (config.retry_ratio * BUDGET_SCALE as f64).round().clamp(0.0, BUDGET_SCALE as f64) as u64,
      reserve_tokens: (u128::from(config.min_retries_per_sec) * u128::from(config.ttl_ms)).min(u128::from(u64::MAX)) as u64,
      prev_deposits: 0, prev_withdrawals: 0, cur_deposits: 0, cur_withdrawals: 0,
      #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
      window_start: std::time::Instant::now(),
    };
    #[inline] pub(crate) fn config(&self) -> RetryBudgetConfig => self.config;
    fn advance(&mut self) -> u64 => {
      #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
      {
        let (ttl_ms, now) = (self.config.ttl_ms.max(1), std::time::Instant::now());
        let elapsed_ms = now.saturating_duration_since(self.window_start).as_millis().min(u128::from(u64::MAX)) as u64;
        if elapsed_ms >= ttl_ms.saturating_mul(2) { (self.prev_deposits, self.prev_withdrawals, self.cur_deposits, self.cur_withdrawals, self.window_start) = (0, 0, 0, 0, now); 0 }
        else if elapsed_ms >= ttl_ms { (self.prev_deposits, self.prev_withdrawals, self.cur_deposits, self.cur_withdrawals) = (self.cur_deposits, self.cur_withdrawals, 0, 0); self.window_start += Duration::from_millis(ttl_ms); elapsed_ms - ttl_ms }
        else { elapsed_ms }
      }
      #[cfg(not(any(not(target_arch = "wasm32"), target_os = "wasi")))]
      0
    };
    pub(crate) fn deposit(&mut self) => { let _ = self.advance(); self.cur_deposits = self.cur_deposits.saturating_add(self.deposit_tokens); };
    pub(crate) fn withdraw(&mut self) -> bool => {
      let ttl_ms = self.config.ttl_ms.max(1);
      let rem_weight = u128::from(ttl_ms.saturating_sub(self.advance()));
      let eff = |cur: u64, prev: u64| cur.saturating_add(((u128::from(prev) * rem_weight) / u128::from(ttl_ms)) as u64);
      let allowed = self.reserve_tokens.saturating_add(eff(self.cur_deposits, self.prev_deposits)) >= eff(self.cur_withdrawals, self.prev_withdrawals).saturating_add(BUDGET_SCALE);
      if allowed { self.cur_withdrawals = self.cur_withdrawals.saturating_add(BUDGET_SCALE); }
      allowed
    };
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
  Retry,
  NoRetry,
  Default,
}

type RetryClassifierFn = dyn Fn(&Result<HttpResponse, HttpError>) -> RetryDecision + Send + Sync;

#[derive(Clone)]
pub struct RetryClassifier(Arc<RetryClassifierFn>);
impl RetryClassifier {
  fwd_methods! {
    pub fn new[F: Fn(&Result<HttpResponse, HttpError>) -> RetryDecision + Send + Sync + 'static](f: F) -> Self => Self(Arc::new(f));
    #[inline]
    pub fn classify(&self, res: &Result<HttpResponse, HttpError>) -> RetryDecision => (self.0)(res);
  }
}
impl fmt::Debug for RetryClassifier {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("RetryClassifier(..)")
  }
}
impl PartialEq for RetryClassifier {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.0, &other.0)
  }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RetryConfig {
  pub max_retries: Option<u32>,
  pub delay: Option<u64>,
  pub max_delay: Option<u64>,
  pub backoff_factor: Option<f64>,
  pub jitter: Option<bool>,
  pub methods: Option<Vec<String>>,
  pub status_codes: Option<Vec<u16>>,
  #[serde(default)]
  pub budget: Option<RetryBudgetConfig>,
  #[serde(skip)]
  pub classifier: Option<RetryClassifier>,
}
impl RetryConfig {
  crate::option_setters!(max_retries: u32, delay: u64, max_delay: u64, backoff_factor: f64, jitter: bool, budget: RetryBudgetConfig);
  fwd_methods! {
    pub fn new() -> Self => Self::default();
    pub fn delay_duration(self, d: Duration) -> Self => self.delay(duration_to_ms(d));
    pub fn max_delay_duration(self, d: Duration) -> Self => self.max_delay(duration_to_ms(d));
    pub fn methods(mut self, v: impl IntoIterator<Item = impl Into<String>>) -> Self => { self.methods = Some(v.into_iter().map(Into::into).collect()); self };
    pub fn status_codes(mut self, v: impl IntoIterator<Item = u16>) -> Self => { self.status_codes = Some(v.into_iter().collect()); self };
    pub fn classify[F: Fn(&Result<HttpResponse, HttpError>) -> RetryDecision + Send + Sync + 'static](mut self, f: F) -> Self => { self.classifier = Some(RetryClassifier::new(f)); self };
    pub fn merge(&self, ov: &Self) -> Self => Self {
      max_retries: ov.max_retries.or(self.max_retries), delay: ov.delay.or(self.delay), max_delay: ov.max_delay.or(self.max_delay),
      backoff_factor: ov.backoff_factor.or(self.backoff_factor), jitter: ov.jitter.or(self.jitter),
      methods: ov.methods.as_ref().or(self.methods.as_ref()).cloned(), status_codes: ov.status_codes.as_ref().or(self.status_codes.as_ref()).cloned(),
      budget: ov.budget.or(self.budget), classifier: ov.classifier.as_ref().or(self.classifier.as_ref()).cloned(),
    };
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
  pub budget: Option<RetryBudgetConfig>,
  pub classifier: Option<RetryClassifier>,
  method_mask: u8,
  has_custom_methods: bool,
  status_bits: [u64; 10],
  has_high_status: bool,
}
static DEFAULT_RETRY_METHODS: LazyLock<HashSet<String>> = LazyLock::new(|| ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"].into_iter().map(str::to_owned).collect());
static DEFAULT_RETRY_STATUSES: LazyLock<HashSet<u16>> = LazyLock::new(|| [408, 429, 500, 502, 503, 504].into_iter().collect());
const DEFAULT_METHOD_MASK: u8 = 0b0001_1111;
const DEFAULT_STATUS_BITS: [u64; 10] = {
  let (mut bits, codes, mut i) = ([0u64; 10], [408u16, 429, 500, 502, 503, 504], 0usize);
  while i < codes.len() {
    let c = codes[i] as usize;
    bits[c >> 6] |= 1u64 << (c & 63);
    i += 1;
  }
  bits
};

#[inline]
fn known_method_bit(m: &str) -> Option<u8> {
  match m.len() {
    3 if m.eq_ignore_ascii_case("GET") => Some(0),
    3 if m.eq_ignore_ascii_case("PUT") => Some(3),
    4 if m.eq_ignore_ascii_case("HEAD") => Some(1),
    4 if m.eq_ignore_ascii_case("POST") => Some(5),
    5 if m.eq_ignore_ascii_case("PATCH") => Some(6),
    5 if m.eq_ignore_ascii_case("TRACE") => Some(7),
    6 if m.eq_ignore_ascii_case("DELETE") => Some(4),
    7 if m.eq_ignore_ascii_case("OPTIONS") => Some(2),
    _ => None,
  }
}

pub fn resolve_retry_policy(cfg: &RetryConfig) -> ResolvedRetryPolicy {
  let (methods, method_mask, has_custom_methods) = match cfg.methods.as_ref() {
    None => (DEFAULT_RETRY_METHODS.clone(), DEFAULT_METHOD_MASK, false),
    Some(m) => {
      let mut set = HashSet::with_capacity(m.len());
      let mut mask = 0u8;
      let mut custom = false;
      for s in m {
        if let Some(bit) = known_method_bit(s) {
          mask |= 1u8 << bit;
        } else {
          custom = true;
        }
        set.insert(if s.bytes().any(|b| b.is_ascii_lowercase()) { s.to_ascii_uppercase() } else { s.clone() });
      }
      (set, mask, custom)
    }
  };
  let (status_codes, status_bits, has_high_status) = match cfg.status_codes.as_ref() {
    None => (DEFAULT_RETRY_STATUSES.clone(), DEFAULT_STATUS_BITS, false),
    Some(s) => {
      let mut set = HashSet::with_capacity(s.len());
      let mut bits = [0u64; 10];
      let mut high = false;
      for &code in s {
        if code < 640 {
          bits[(code >> 6) as usize] |= 1u64 << (code & 63);
        } else {
          high = true;
        }
        set.insert(code);
      }
      (set, bits, high)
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
    budget: cfg.budget,
    classifier: cfg.classifier.clone(),
    method_mask,
    has_custom_methods,
    status_bits,
    has_high_status,
  }
}

#[inline]
fn parse_imf_fixdate_fast(b: &[u8]) -> Option<SystemTime> {
  bail_if!(b.len() != 29 || b[3] != b',' || b[4] != b' ' || b[7] != b' ' || b[11] != b' ' || b[16] != b' ' || b[19] != b':' || b[22] != b':' || &b[25..29] != b" GMT", None);
  let d2 = |i: usize| {
    let a = b[i].wrapping_sub(b'0');
    let c = b[i + 1].wrapping_sub(b'0');
    (a <= 9 && c <= 9).then(|| u32::from(a) * 10 + u32::from(c))
  };
  let day = d2(5)?;
  let yr_hi = d2(12)?;
  let yr_lo = d2(14)?;
  let hour = d2(17)?;
  let min = d2(20)?;
  let sec = d2(23)?;
  let year = i64::from(yr_hi * 100 + yr_lo);
  bail_if!(year < 1970 || hour > 23 || min > 59 || sec > 59 || day == 0, None);
  let month: u32 = match [b[8], b[9], b[10]] {
    [b'J', b'a', b'n'] => 1,
    [b'F', b'e', b'b'] => 2,
    [b'M', b'a', b'r'] => 3,
    [b'A', b'p', b'r'] => 4,
    [b'M', b'a', b'y'] => 5,
    [b'J', b'u', b'n'] => 6,
    [b'J', b'u', b'l'] => 7,
    [b'A', b'u', b'g'] => 8,
    [b'S', b'e', b'p'] => 9,
    [b'O', b'c', b't'] => 10,
    [b'N', b'o', b'v'] => 11,
    [b'D', b'e', b'c'] => 12,
    _ => return None,
  };
  let max_day = match month {
    2 => 28 + u32::from((year % 4 == 0 && year % 100 != 0) || year % 400 == 0),
    4 | 6 | 9 | 11 => 30,
    _ => 31,
  };
  bail_if!(day > max_day, None);
  let y = year - i64::from(month <= 2);
  let era = y.div_euclid(400);
  let doy = (153 * u64::from(if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + u64::from(day) - 1;
  let yoe = (y - era * 400) as u64;
  let days = (era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468) as u64;
  Some(std::time::UNIX_EPOCH + Duration::from_secs(days * 86_400 + u64::from(hour) * 3_600 + u64::from(min) * 60 + u64::from(sec)))
}

impl ResolvedRetryPolicy {
  fwd_methods! {
    #[inline]
    pub fn allows_method(&self, m: &str) -> bool => {
      if let Some(bit) = known_method_bit(m) { return (self.method_mask & (1u8 << bit)) != 0; }
      bail_if!(!self.has_custom_methods, false);
      bail_if!(!m.bytes().any(|b| b.is_ascii_lowercase()), self.methods.contains(m));
      let bytes = m.as_bytes();
      if bytes.len() <= 16 && m.is_ascii() {
        let mut buf = [0u8; 16];
        buf.iter_mut().zip(bytes).for_each(|(dst, &b)| *dst = b.to_ascii_uppercase());
        if let Ok(upper) = std::str::from_utf8(&buf[..bytes.len()]) { return self.methods.contains(upper); }
      }
      self.methods.iter().any(|a| a.eq_ignore_ascii_case(m))
    };
    #[inline]
    pub fn allows_status(&self, s: u16) -> bool => if s < 640 { (self.status_bits[(s >> 6) as usize] & (1u64 << (s & 63))) != 0 } else { self.has_high_status && self.status_codes.contains(&s) };
    #[inline]
    pub fn should_retry(&self, res: &Result<HttpResponse, HttpError>) -> bool => {
      if let Some(c) = &self.classifier { match c.classify(res) { RetryDecision::Retry => return true, RetryDecision::NoRetry => return false, RetryDecision::Default => {} } }
      match res { Ok(resp) => self.allows_status(resp.status), Err(e) => e.is_retryable() }
    };
  }
}

fwd_methods! {
  #[inline]
  fn parse_retry_after_seconds_trimmed(b: &[u8]) -> Option<Duration> => {
    bail_if!(b.is_empty() || b[0].wrapping_sub(b'0') > 9, None);
    b.iter().try_fold(0u64, |acc, &c| { let d = c.wrapping_sub(b'0'); (d <= 9).then(|| acc.checked_mul(10)?.checked_add(u64::from(d))).flatten() }).map(Duration::from_secs)
  };
  #[inline]
  fn trim_ascii_slice(v: &str) -> &str => { let b = v.as_bytes(); if !b.is_empty() && b[0].is_ascii() && b[b.len() - 1].is_ascii() { v.trim_ascii() } else { v.trim() } };
  #[inline]
  pub fn parse_retry_after_at(value: &str, now: SystemTime) -> Option<Duration> => {
    let trimmed = trim_ascii_slice(value);
    bail_if!(trimmed.is_empty(), None);
    if let Some(secs) = parse_retry_after_seconds_trimmed(trimmed.as_bytes()) { return Some(secs); }
    let dt = parse_imf_fixdate_fast(trimmed.as_bytes()).or_else(|| httpdate::parse_http_date(trimmed).ok())?;
    Some(dt.duration_since(now).unwrap_or(Duration::ZERO))
  };
  #[inline]
  pub fn parse_retry_after(value: &str) -> Option<Duration> => {
    #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))] { parse_retry_after_at(value, SystemTime::now()) }
    #[cfg(not(any(not(target_arch = "wasm32"), target_os = "wasi")))] { parse_retry_after_seconds_trimmed(trim_ascii_slice(value).as_bytes()) }
  };
  #[inline]
  pub fn compute_backoff_delay_with_random(p: &ResolvedRetryPolicy, attempt: u32, rand: f64) -> Duration => {
    let exp = attempt.min(30);
    if p.backoff_factor == 2.0 {
      let raw_ms = p.delay.as_millis().saturating_mul(1u128 << exp).min(p.max_delay.as_millis()).min(u128::from(u64::MAX)) as u64;
      return Duration::from_millis(if p.jitter { ((raw_ms as f64) * (0.5 + 0.5 * rand.clamp(0.0, 1.0))) as u64 } else { raw_ms });
    }
    let raw = (p.delay.as_millis() as f64 * p.backoff_factor.powi(exp as i32)).min(p.max_delay.as_millis() as f64);
    Duration::from_millis((if p.jitter { raw * (0.5 + 0.5 * rand.clamp(0.0, 1.0)) } else { raw }).max(0.0) as u64)
  };
  #[inline]
  pub fn compute_backoff_delay(p: &ResolvedRetryPolicy, attempt: u32) -> Duration => {
    const INV_2_53: f64 = 1.0 / ((1u64 << 53) as f64);
    if !p.jitter {
      compute_backoff_delay_with_random(p, attempt, 0.0)
    } else if p.backoff_factor == 2.0 {
      let raw_ms = p.delay.as_millis().saturating_mul(1u128 << attempt.min(30)).min(p.max_delay.as_millis()).min(u128::from(u64::MAX));
      let half = raw_ms >> 1;
      let jitter_part = (raw_ms.saturating_sub(half) * u128::from(next_jitter_u64() >> 32)) >> 32;
      Duration::from_millis((half + jitter_part) as u64)
    } else {
      compute_backoff_delay_with_random(p, attempt, (next_jitter_u64() >> 11) as f64 * INV_2_53)
    }
  };
  #[inline]
  fn next_jitter_u64() -> u64 => {
    thread_local! { static RNG: std::cell::Cell<u64> = std::cell::Cell::new(seed_entropy_u64()); }
    RNG.with(|cell| { let mut z = cell.get().wrapping_add(0x9e3779b97f4a7c15); cell.set(z); z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9); z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb); z ^ (z >> 31) })
  };
  fn seed_entropy_u64() -> u64 => {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let mut h = cordis_integrity::Blake3Hasher::new();
    h.update(b"cordis-http:entropy:v1").update(&SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
    if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH) { h.update(&d.as_nanos().to_le_bytes()); }
    #[cfg(not(target_arch = "wasm32"))]
    h.update(&std::process::id().to_le_bytes());
    u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap_or([0; 8]))
  };
  pub(crate) fn validate_retry_config(r: &RetryConfig) -> Result<(), ConfigValidationError> => {
    let err = |path: &str, message: &str| ConfigValidationError { path: path.into(), message: message.into() };
    ensure!(!r.backoff_factor.is_some_and(|f| !f.is_finite() || f < 1.0), err("retry.backoff_factor", "must be finite and >= 1.0"));
    ensure!(!matches!((r.delay, r.max_delay), (Some(d), Some(m)) if m < d), err("retry.max_delay", "must be >= retry.delay"));
    if let Some(b) = r.budget {
      ensure!(b.ttl_ms > 0, err("retry.budget.ttl_ms", "must be > 0"));
      ensure!(b.retry_ratio.is_finite() && (0.0..=1.0).contains(&b.retry_ratio), err("retry.budget.retry_ratio", "must be finite and in 0.0..=1.0"));
    }
    Ok(())
  };
}

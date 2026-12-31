use crate::{body::HttpResponse, error::ConfigValidationError, error::HttpError};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt, sync::Arc, sync::LazyLock, sync::Mutex, sync::atomic::AtomicU64, sync::atomic::Ordering, time::Duration, time::SystemTime};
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
  default_new!();
  value_setters!(ttl_ms: u64, min_retries_per_sec: u32, retry_ratio: f64);
  duration_setters!(ttl => ttl_ms);
}
#[derive(Debug, Clone, Copy)]
struct BudgetKeyRef<'a>(crate::AsciiStr<'a>, Option<u16>, u64);
impl PartialEq for BudgetKeyRef<'_> {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.2 == other.2 && self.1 == other.1 && self.0 == other.0
  }
}
impl Eq for BudgetKeyRef<'_> {}
impl std::hash::Hash for BudgetKeyRef<'_> {
  #[inline]
  fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
    state.write_u64(self.2);
  }
}
#[derive(Debug, Clone)]
struct BudgetKey(String, Option<u16>, u64);
impl BudgetKey {
  #[inline]
  fn as_ref(&self) -> BudgetKeyRef<'_> {
    BudgetKeyRef(crate::AsciiStr(&self.0), self.1, self.2)
  }
}
impl_key_lookup!(BudgetLookup, as_budget_ref, BudgetKey, BudgetKeyRef<'_>);
const RETRY_BUDGET_SHARDS: usize = 16;
const RETRY_BUDGET_CAPACITY: usize = 256;
#[repr(align(64))]
struct BudgetShard(Mutex<cordis_core::LruCache<BudgetKey, RetryBudget>>);
pub(crate) struct RetryBudgetMap {
  shards: [BudgetShard; RETRY_BUDGET_SHARDS],
  hasher: cordis_core::FastBuildHasher,
}
impl Default for RetryBudgetMap {
  fn default() -> Self {
    let per_shard = (RETRY_BUDGET_CAPACITY / RETRY_BUDGET_SHARDS).max(1);
    Self { shards: std::array::from_fn(|_| BudgetShard(Mutex::new(cordis_core::LruCache::with_capacity(per_shard)))), hasher: cordis_core::FastBuildHasher::new() }
  }
}
impl RetryBudgetMap {
  pub(crate) fn record(&self, host: &str, port: Option<u16>, cfg: RetryBudgetConfig, withdraw: bool) -> bool {
    let hash = std::hash::BuildHasher::hash_one(&self.hasher, (crate::AsciiStr(host), port));
    let key_ref = BudgetKeyRef(crate::AsciiStr(host), port, hash);
    let idx = (hash as usize) & (RETRY_BUDGET_SHARDS - 1);
    let Ok(mut guard) = self.shards[idx].0.lock() else { return true };
    let apply = |b: &mut RetryBudget| if withdraw { b.withdraw() } else { (b.advance(), b.cur.0 = b.cur.0.saturating_add(b.deposit_tokens), true).2 };
    if let Some(b) = guard.get_mut(&key_ref as &dyn BudgetLookup).filter(|b| b.config == cfg) {
      return apply(b);
    }
    let mut b = RetryBudget::new(cfg);
    let out = apply(&mut b);
    guard.insert(BudgetKey(host.to_ascii_lowercase(), port, hash), b);
    out
  }
}
struct RetryBudget {
  config: RetryBudgetConfig,
  deposit_tokens: u64,
  reserve_tokens: u64,
  prev: (u64, u64),
  cur: (u64, u64),
  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  window_start: std::time::Instant,
}
impl RetryBudget {
  fn new(config: RetryBudgetConfig) -> Self {
    let deposit_tokens = (config.retry_ratio * BUDGET_SCALE as f64).round().clamp(0.0, BUDGET_SCALE as f64) as u64;
    let reserve_tokens = (u128::from(config.min_retries_per_sec) * u128::from(config.ttl_ms)).min(u128::from(u64::MAX)) as u64;
    #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
    return Self { config, deposit_tokens, reserve_tokens, prev: (0, 0), cur: (0, 0), window_start: std::time::Instant::now() };
    #[cfg(not(any(not(target_arch = "wasm32"), target_os = "wasi")))]
    Self { config, deposit_tokens, reserve_tokens, prev: (0, 0), cur: (0, 0) }
  }
  fn advance(&mut self) -> u64 {
    #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
    {
      let (ttl_ms, now) = (self.config.ttl_ms.max(1), std::time::Instant::now());
      let el = now.saturating_duration_since(self.window_start).as_millis().min(u128::from(u64::MAX)) as u64;
      if el >= ttl_ms.saturating_mul(2) {
        ((self.prev, self.cur, self.window_start) = ((0, 0), (0, 0), now), 0).1
      } else if el >= ttl_ms {
        ((self.prev, self.cur) = (self.cur, (0, 0)), self.window_start += Duration::from_millis(ttl_ms), el - ttl_ms).2
      } else {
        el
      }
    }
    #[cfg(not(any(not(target_arch = "wasm32"), target_os = "wasi")))]
    0
  }
  fn withdraw(&mut self) -> bool {
    let ttl_ms = self.config.ttl_ms.max(1);
    let rem_weight = u128::from(ttl_ms.saturating_sub(self.advance()));
    let eff = |cur: u64, prev: u64| cur.saturating_add(((u128::from(prev) * rem_weight) / u128::from(ttl_ms)) as u64);
    let allowed = self.reserve_tokens.saturating_add(eff(self.cur.0, self.prev.0)) >= eff(self.cur.1, self.prev.1).saturating_add(BUDGET_SCALE);
    allowed.then(|| self.cur.1 = self.cur.1.saturating_add(BUDGET_SCALE));
    allowed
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
  pub fn new(f: impl Fn(&Result<HttpResponse, HttpError>) -> RetryDecision + Send + Sync + 'static) -> Self {
    Self(Arc::new(f))
  }
  pub fn classify(&self, res: &Result<HttpResponse, HttpError>) -> RetryDecision {
    (self.0)(res)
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
  default_new!();
  option_setters!(max_retries: u32, delay: u64, max_delay: u64, backoff_factor: f64, jitter: bool, budget: RetryBudgetConfig);
  duration_setters!(delay_duration => delay, max_delay_duration => max_delay);
  pub fn methods(mut self, v: impl IntoIterator<Item = impl Into<String>>) -> Self {
    (self.methods = Some(v.into_iter().map(Into::into).collect()), self).1
  }
  pub fn status_codes(mut self, v: impl IntoIterator<Item = u16>) -> Self {
    (self.status_codes = Some(v.into_iter().collect()), self).1
  }
  pub fn classify(mut self, f: impl Fn(&Result<HttpResponse, HttpError>) -> RetryDecision + Send + Sync + 'static) -> Self {
    (self.classifier = Some(RetryClassifier::new(f)), self).1
  }
  pub fn merge(&self, ov: &Self) -> Self {
    macro_rules! ov { (copy: [$($f:ident),*]; clone: [$($c:ident),*]) => { Self { $($f: ov.$f.or(self.$f),)* $($c: ov.$c.as_ref().or(self.$c.as_ref()).cloned(),)* } }; }
    ov!(copy: [max_retries, delay, max_delay, backoff_factor, jitter, budget]; clone: [methods, status_codes, classifier])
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
const DEFAULT_STATUS_BITS: [u64; 10] = [0, 0, 0, 0, 0, 0, (1 << 24) | (1 << 45), (1 << 52) | (1 << 54) | (1 << 55) | (1 << 56), 0, 0];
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
  let (methods, method_mask, has_custom_methods) = cfg.methods.as_ref().map_or_else(
    || (DEFAULT_RETRY_METHODS.clone(), DEFAULT_METHOD_MASK, false),
    |m| {
      m.iter().fold((HashSet::with_capacity(m.len()), 0u8, false), |(mut set, mut mask, mut custom), s| {
        if let Some(bit) = known_method_bit(s) {
          mask |= 1u8 << bit
        } else {
          custom = true
        }
        (set.insert(if s.bytes().any(|b| b.is_ascii_lowercase()) { s.to_ascii_uppercase() } else { s.clone() }), (set, mask, custom)).1
      })
    },
  );
  let (status_codes, status_bits, has_high_status) = cfg.status_codes.as_ref().map_or_else(
    || (DEFAULT_RETRY_STATUSES.clone(), DEFAULT_STATUS_BITS, false),
    |s| {
      s.iter().fold((HashSet::with_capacity(s.len()), [0u64; 10], false), |(mut set, mut bits, mut high), &code| {
        if code < 640 {
          bits[(code >> 6) as usize] |= 1u64 << (code & 63)
        } else {
          high = true
        }
        (set.insert(code), (set, bits, high)).1
      })
    },
  );
  let (max_retries, delay, max_delay) = (cfg.max_retries.unwrap_or(0), Duration::from_millis(cfg.delay.unwrap_or(500)), Duration::from_millis(cfg.max_delay.unwrap_or(30_000)));
  let (backoff_factor, jitter, budget, classifier) = (cfg.backoff_factor.unwrap_or(2.0).max(1.0), cfg.jitter.unwrap_or(true), cfg.budget, cfg.classifier.clone());
  ResolvedRetryPolicy { max_retries, delay, max_delay, backoff_factor, jitter, methods, status_codes, budget, classifier, method_mask, has_custom_methods, status_bits, has_high_status }
}
impl ResolvedRetryPolicy {
  #[inline]
  pub fn allows_method(&self, m: &str) -> bool {
    if let Some(bit) = known_method_bit(m) {
      return (self.method_mask & (1u8 << bit)) != 0;
    }
    bail_if!(!self.has_custom_methods, false);
    bail_if!(!m.bytes().any(|b| b.is_ascii_lowercase()), self.methods.contains(m));
    self.methods.iter().any(|a| a.eq_ignore_ascii_case(m))
  }
  #[inline]
  pub fn allows_status(&self, s: u16) -> bool {
    if s < 640 { (self.status_bits[(s >> 6) as usize] & (1u64 << (s & 63))) != 0 } else { self.has_high_status && self.status_codes.contains(&s) }
  }
  #[inline]
  pub fn should_retry(&self, res: &Result<HttpResponse, HttpError>) -> bool {
    match self.classifier.as_ref().map(|c| c.classify(res)) {
      Some(RetryDecision::Retry) => true,
      Some(RetryDecision::NoRetry) => false,
      _ => res.as_ref().map_or_else(HttpError::is_retryable, |r| self.allows_status(r.status)),
    }
  }
}
#[inline]
pub fn parse_retry_after_at(value: &str, now: SystemTime) -> Option<Duration> {
  let trimmed = crate::trim_ascii_fast(value);
  bail_if!(trimmed.is_empty(), None);
  cordis_integrity::parse_ascii_u64(trimmed.as_bytes()).map(Duration::from_secs).or_else(|| Some(httpdate::parse_http_date(trimmed).ok()?.duration_since(now).unwrap_or(Duration::ZERO)))
}
#[inline]
pub fn parse_retry_after(value: &str) -> Option<Duration> {
  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  return parse_retry_after_at(value, SystemTime::now());
  #[cfg(not(any(not(target_arch = "wasm32"), target_os = "wasi")))]
  cordis_integrity::parse_ascii_u64(crate::trim_ascii_fast(value).as_bytes()).map(Duration::from_secs)
}
#[inline]
fn raw_pow2_ms(p: &ResolvedRetryPolicy, attempt: u32) -> u128 {
  p.delay.as_millis().saturating_mul(1u128 << attempt.min(30)).min(p.max_delay.as_millis()).min(u128::from(u64::MAX))
}
#[inline]
pub fn compute_backoff_delay_with_random(p: &ResolvedRetryPolicy, attempt: u32, rand: f64) -> Duration {
  let factor = if p.jitter { 0.5 + 0.5 * rand.clamp(0.0, 1.0) } else { 1.0 };
  if p.backoff_factor == 2.0 {
    let raw_ms = raw_pow2_ms(p, attempt) as u64;
    return Duration::from_millis(if p.jitter { ((raw_ms as f64) * factor) as u64 } else { raw_ms });
  }
  let raw = (p.delay.as_millis() as f64 * p.backoff_factor.powi(attempt.min(30) as i32)).min(p.max_delay.as_millis() as f64);
  Duration::from_millis((raw * factor).max(0.0) as u64)
}
#[inline]
pub fn compute_backoff_delay(p: &ResolvedRetryPolicy, attempt: u32) -> Duration {
  const INV_2_53: f64 = 1.0 / ((1u64 << 53) as f64);
  if !p.jitter {
    compute_backoff_delay_with_random(p, attempt, 0.0)
  } else if p.backoff_factor == 2.0 {
    let raw_ms = raw_pow2_ms(p, attempt);
    let half = raw_ms >> 1;
    Duration::from_millis((half + ((raw_ms.saturating_sub(half) * u128::from(next_jitter_u64() >> 32)) >> 32)) as u64)
  } else {
    compute_backoff_delay_with_random(p, attempt, (next_jitter_u64() >> 11) as f64 * INV_2_53)
  }
}
#[inline]
fn next_jitter_u64() -> u64 {
  thread_local! {
    static RNG: std::cell::Cell<u64> = std::cell::Cell::new({
      static SEQ: AtomicU64 = AtomicU64::new(1);
      let mut h = cordis_integrity::Blake3Hasher::new();
      h.update(b"cordis-http:entropy:v1").update(&SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
      #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
      if let Ok(d) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        h.update(&d.as_nanos().to_le_bytes());
      }
      #[cfg(not(target_arch = "wasm32"))]
      h.update(&std::process::id().to_le_bytes());
      u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap_or([0; 8]))
    });
  }
  RNG.with(|cell| {
    let mut z = cell.get().wrapping_add(0x9e3779b97f4a7c15);
    cell.set(z);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
  })
}
pub(crate) fn validate_retry_config(r: &RetryConfig) -> Result<(), ConfigValidationError> {
  let err = |path: &str, message: &str| ConfigValidationError { path: path.into(), message: message.into() };
  ensure!(!r.backoff_factor.is_some_and(|f| !f.is_finite() || f < 1.0), err("retry.backoff_factor", "must be finite and >= 1.0"));
  ensure!(!matches!((r.delay, r.max_delay), (Some(d), Some(m)) if m < d), err("retry.max_delay", "must be >= retry.delay"));
  ensure!(!r.budget.is_some_and(|b| b.ttl_ms == 0), err("retry.budget.ttl_ms", "must be > 0"));
  ensure!(!r.budget.is_some_and(|b| !b.retry_ratio.is_finite() || !(0.0..=1.0).contains(&b.retry_ratio)), err("retry.budget.retry_ratio", "must be finite and in 0.0..=1.0"));
  Ok(())
}

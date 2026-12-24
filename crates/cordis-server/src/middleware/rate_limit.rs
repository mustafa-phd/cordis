use super::forwarded::TrustProxyConfig;
use cordis_core::lock::lock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque, hash_map::RandomState};
use std::{
  hash::BuildHasher,
  sync::{Arc, Mutex},
  time::{Duration, Instant},
};

const SHARDS: usize = 16;
const MAX_EXPIRED_POPS_PER_CHECK: usize = 4;

struct Shard {
  cap: usize,
  seq: u64,
  entries: HashMap<Arc<str>, (u64, Instant, u64)>,
  active: VecDeque<(Arc<str>, u64)>,
  throttled: VecDeque<(Arc<str>, u64)>,
  by_exp: VecDeque<(Arc<str>, Instant)>,
}
impl Shard {
  fn new(cap: usize) -> Self {
    Self { cap, seq: 0, entries: HashMap::new(), active: VecDeque::new(), throttled: VecDeque::new(), by_exp: VecDeque::new() }
  }
  fn next_gen(&mut self) -> u64 {
    self.seq = self.seq.wrapping_add(1);
    self.seq
  }
  fn pop_expired(&mut self, now: Instant, limit: usize) {
    for _ in 0..limit {
      if self.by_exp.front().is_none_or(|(_, exp)| now < *exp) {
        break;
      }
      if let Some((k, exp)) = self.by_exp.pop_front()
        && self.entries.get(&k).is_some_and(|e| e.1 == exp && now >= e.1)
      {
        self.entries.remove(&k);
      }
    }
  }
  fn compact_queues(&mut self) {
    let bound = self.cap.saturating_mul(4).max(64);
    if self.by_exp.len() > bound {
      self.by_exp.retain(|(k, e)| self.entries.get(k).is_some_and(|cur| cur.1 == *e));
    }
    if self.active.len() > bound {
      self.active.retain(|(k, g)| self.entries.get(k).is_some_and(|cur| cur.2 == *g));
    }
    if self.throttled.len() > bound {
      self.throttled.retain(|(k, g)| self.entries.get(k).is_some_and(|cur| cur.2 == *g));
    }
  }
  fn evict_one(&mut self, throttled: bool) -> bool {
    let q = if throttled { &mut self.throttled } else { &mut self.active };
    while let Some((k, g)) = q.pop_front() {
      if self.entries.get(&k).is_some_and(|e| e.2 == g) {
        self.entries.remove(&k);
        return true;
      }
    }
    false
  }
  fn init_window(&mut self, key: Arc<str>, now: Instant, max: u64, win: Duration) -> RateLimitResult {
    let (exp, allowed) = (now + win, max > 0);
    let cnt = u64::from(allowed);
    let g = self.next_gen();
    self.entries.insert(Arc::clone(&key), (cnt, exp, g));
    (if cnt >= max { &mut self.throttled } else { &mut self.active }).push_back((Arc::clone(&key), g));
    self.by_exp.push_back((key, exp));
    self.compact_queues();
    RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(cnt), reset_secs: exp.saturating_duration_since(now).as_secs().max(1) }
  }
  fn check(&mut self, key: &str, now: Instant, max: u64, win: Duration) -> RateLimitResult {
    self.pop_expired(now, MAX_EXPIRED_POPS_PER_CHECK);
    if let Some((k, e)) = self.entries.get_key_value(key) {
      let k = Arc::clone(k);
      if now >= e.1 {
        return self.init_window(k, now, max, win);
      }
      if let Some(e) = self.entries.get_mut(&k) {
        let allowed = e.0 < max;
        e.0 += u64::from(allowed);
        let res = RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(e.0), reset_secs: e.1.saturating_duration_since(now).as_secs().max(1) };
        if allowed && e.0 == max {
          let g = self.next_gen();
          if let Some(e) = self.entries.get_mut(&k) {
            e.2 = g;
          }
          self.throttled.push_back((k, g));
          self.compact_queues();
        }
        return res;
      }
    }
    if self.entries.len() >= self.cap {
      self.pop_expired(now, usize::MAX);
    }
    if self.entries.len() >= self.cap && !self.evict_one(false) {
      self.evict_one(true);
    }
    self.init_window(Arc::from(key), now, max, win)
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
  pub max: u64,
  pub window_ms: u64,
  pub max_keys: usize,
  pub add_headers: bool,
  pub error_message: String,
  pub trust_proxy: TrustProxyConfig,
}
impl Default for RateLimitConfig {
  fn default() -> Self {
    Self { max: 100, window_ms: 60_000, max_keys: 10_000, add_headers: true, error_message: "Too Many Requests".into(), trust_proxy: TrustProxyConfig::None }
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitResult {
  pub allowed: bool,
  pub limit: u64,
  pub remaining: u64,
  pub reset_secs: u64,
}
pub struct RateLimitStore {
  max: u64,
  window: Duration,
  hasher: RandomState,
  shards: [Mutex<Shard>; SHARDS],
}
impl RateLimitStore {
  pub fn new(cfg: &RateLimitConfig) -> Self {
    let t = cfg.max_keys.max(1);
    let shards = std::array::from_fn(|i| Mutex::new(Shard::new((t / SHARDS + usize::from(i < t % SHARDS)).max(1))));
    Self { max: cfg.max, window: Duration::from_millis(cfg.window_ms.max(1)), hasher: RandomState::new(), shards }
  }
  pub fn check_at(&self, key: &str, now: Instant) -> RateLimitResult {
    if self.max == 0 {
      return RateLimitResult { allowed: false, limit: 0, remaining: 0, reset_secs: self.window.as_secs().max(1) };
    }
    let i = (self.hasher.hash_one(key) as usize) & (SHARDS - 1);
    lock(&self.shards[i]).check(key, now, self.max, self.window)
  }
  pub fn check(&self, key: &str) -> RateLimitResult {
    self.check_at(key, Instant::now())
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn register(ctx: &cordis_core::Context, cfg: RateLimitConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
  use ntex::http::header::{HeaderName, HeaderValue};
  let trust_proxy = cfg.trust_proxy.compile();
  let limit_str = cfg.max.to_string();
  let limit_val = HeaderValue::from_bytes(limit_str.as_bytes()).unwrap_or_else(|_| HeaderValue::from_static("0"));
  let (h_limit, h_remaining, h_reset) = (HeaderName::from_static("x-ratelimit-limit"), HeaderName::from_static("x-ratelimit-remaining"), HeaderName::from_static("x-ratelimit-reset"));
  let st = Arc::new((RateLimitStore::new(&cfg), trust_proxy, cfg, h_limit, h_remaining, h_reset, limit_val, limit_str));
  on_request!(ctx, move |p, next| {
    let mut ip_buf = [0u8; 45];
    let key = match p.req.remote_ip() {
      Some(ip) => {
        let xff = st.1.needs_xff().then(|| p.req.headers().get_joined("x-forwarded-for")).flatten();
        std::str::from_utf8(crate::fmt_stack(st.1.resolve_client_ip(ip, xff.as_deref()), &mut ip_buf)).unwrap_or("unknown")
      }
      None => "unknown",
    };
    let r = st.0.check(key);
    if r.allowed {
      if st.2.add_headers {
        let (mut rem_buf, mut rst_buf) = ([0u8; 20], [0u8; 20]);
        let rem_val = HeaderValue::from_bytes(crate::fmt_stack(r.remaining, &mut rem_buf)).unwrap_or_else(|_| HeaderValue::from_static("0"));
        let rst_val = HeaderValue::from_bytes(crate::fmt_stack(r.reset_secs, &mut rst_buf)).unwrap_or_else(|_| HeaderValue::from_static("1"));
        p.res.with_headers(|h| {
          h.set_ntex_header(st.3.clone(), st.6.clone());
          h.set_ntex_header(st.4.clone(), rem_val);
          h.set_ntex_header(st.5.clone(), rst_val);
        });
      }
      return next();
    }
    let mut err = crate::HttpError::new(429, Some(st.2.error_message.clone())).with_code("RATE_LIMITED");
    if st.2.add_headers {
      err.headers.extend([("x-ratelimit-limit".into(), st.7.clone()), ("x-ratelimit-remaining".into(), "0".into()), ("retry-after".into(), r.reset_secs.to_string())]);
    }
    Box::pin(std::future::ready(Ok(Err(err.into()))))
  })
  .map_err(Into::into)
}

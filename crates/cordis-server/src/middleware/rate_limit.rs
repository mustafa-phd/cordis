use super::forwarded::TrustProxyConfig;
use cordis_core::lock::lock;
use serde::{Deserialize, Serialize};
use std::borrow::Borrow;
use std::collections::{HashMap, hash_map::RandomState};
use std::hash::{BuildHasher, Hash};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SHARDS: usize = 16;
const MAX_EXPIRED_POPS_PER_CHECK: usize = 4;
const NONE: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct List {
  head: u32,
  tail: u32,
}
impl List {
  const EMPTY: Self = Self { head: NONE, tail: NONE };
}

struct Entry<K> {
  key: K,
  count: u64,
  exp: Instant,
  throttled: bool,
  state_prev: u32,
  state_next: u32,
  exp_prev: u32,
  exp_next: u32,
}

enum Slot<K> {
  Occupied(Entry<K>),
  Free { next: u32 },
}

pub trait RateLimitLookup<K> {
  type Key: Hash + Eq + ?Sized;
  fn as_lookup(&self) -> &Self::Key;
  fn into_owned_key(self) -> K;
}
impl RateLimitLookup<Arc<str>> for &str {
  type Key = str;
  fn as_lookup(&self) -> &str {
    self
  }
  fn into_owned_key(self) -> Arc<str> {
    Arc::from(self)
  }
}
impl RateLimitLookup<Arc<str>> for &String {
  type Key = str;
  fn as_lookup(&self) -> &str {
    self.as_str()
  }
  fn into_owned_key(self) -> Arc<str> {
    Arc::from(self.as_str())
  }
}
impl RateLimitLookup<Option<IpAddr>> for Option<IpAddr> {
  type Key = Option<IpAddr>;
  fn as_lookup(&self) -> &Option<IpAddr> {
    self
  }
  fn into_owned_key(self) -> Option<IpAddr> {
    self
  }
}
impl RateLimitLookup<Option<IpAddr>> for &Option<IpAddr> {
  type Key = Option<IpAddr>;
  fn as_lookup(&self) -> &Option<IpAddr> {
    self
  }
  fn into_owned_key(self) -> Option<IpAddr> {
    *self
  }
}
impl RateLimitLookup<IpAddr> for IpAddr {
  type Key = IpAddr;
  fn as_lookup(&self) -> &IpAddr {
    self
  }
  fn into_owned_key(self) -> IpAddr {
    self
  }
}
impl RateLimitLookup<IpAddr> for &IpAddr {
  type Key = IpAddr;
  fn as_lookup(&self) -> &IpAddr {
    self
  }
  fn into_owned_key(self) -> IpAddr {
    *self
  }
}

struct Shard<K> {
  cap: usize,
  entries: HashMap<K, u32>,
  slots: Vec<Slot<K>>,
  free_head: u32,
  active: List,
  throttled: List,
  by_exp: List,
}
impl<K: Eq + Hash + Clone> Shard<K> {
  fn new(cap: usize) -> Self {
    Self { cap: cap.min((u32::MAX - 1) as usize), entries: HashMap::new(), slots: Vec::new(), free_head: NONE, active: List::EMPTY, throttled: List::EMPTY, by_exp: List::EMPTY }
  }
  fn entry_mut(&mut self, idx: u32) -> &mut Entry<K> {
    match &mut self.slots[idx as usize] {
      Slot::Occupied(e) => e,
      Slot::Free { .. } => unreachable!("rate limit slab index points to free slot"),
    }
  }
  fn push_state(&mut self, idx: u32, throttled: bool) {
    let tail = if throttled { self.throttled.tail } else { self.active.tail };
    {
      let e = self.entry_mut(idx);
      e.throttled = throttled;
      e.state_prev = tail;
      e.state_next = NONE;
    }
    if tail != NONE {
      self.entry_mut(tail).state_next = idx;
    } else if throttled {
      self.throttled.head = idx;
    } else {
      self.active.head = idx;
    }
    if throttled {
      self.throttled.tail = idx;
    } else {
      self.active.tail = idx;
    }
  }
  fn unlink_state(&mut self, idx: u32) {
    let (throttled, prev, next) = {
      let e = self.entry_mut(idx);
      let out = (e.throttled, e.state_prev, e.state_next);
      e.state_prev = NONE;
      e.state_next = NONE;
      out
    };
    if prev != NONE {
      self.entry_mut(prev).state_next = next;
    } else if throttled {
      self.throttled.head = next;
    } else {
      self.active.head = next;
    }
    if next != NONE {
      self.entry_mut(next).state_prev = prev;
    } else if throttled {
      self.throttled.tail = prev;
    } else {
      self.active.tail = prev;
    }
  }
  fn push_exp(&mut self, idx: u32) {
    let tail = self.by_exp.tail;
    {
      let e = self.entry_mut(idx);
      e.exp_prev = tail;
      e.exp_next = NONE;
    }
    if tail != NONE {
      self.entry_mut(tail).exp_next = idx;
    } else {
      self.by_exp.head = idx;
    }
    self.by_exp.tail = idx;
  }
  fn unlink_exp(&mut self, idx: u32) {
    let (prev, next) = {
      let e = self.entry_mut(idx);
      let out = (e.exp_prev, e.exp_next);
      e.exp_prev = NONE;
      e.exp_next = NONE;
      out
    };
    if prev != NONE {
      self.entry_mut(prev).exp_next = next;
    } else {
      self.by_exp.head = next;
    }
    if next != NONE {
      self.entry_mut(next).exp_prev = prev;
    } else {
      self.by_exp.tail = prev;
    }
  }
  fn remove_slot(&mut self, idx: u32) {
    self.unlink_state(idx);
    self.unlink_exp(idx);
    let old = std::mem::replace(&mut self.slots[idx as usize], Slot::Free { next: self.free_head });
    self.free_head = idx;
    if let Slot::Occupied(entry) = old {
      self.entries.remove(&entry.key);
    }
  }
  fn pop_expired(&mut self, now: Instant, limit: usize) -> usize {
    let mut popped = 0;
    while popped < limit {
      let idx = self.by_exp.head;
      if idx == NONE {
        break;
      }
      let Slot::Occupied(ref e) = self.slots[idx as usize] else { break };
      if now < e.exp {
        break;
      }
      self.remove_slot(idx);
      popped += 1;
    }
    popped
  }
  fn reset_slot(&mut self, idx: u32, now: Instant, max: u64, win: Duration) -> RateLimitResult {
    self.unlink_state(idx);
    self.unlink_exp(idx);
    let (exp, allowed) = (now + win, max > 0);
    let cnt = u64::from(allowed);
    let throttled = cnt >= max;
    {
      let e = self.entry_mut(idx);
      e.count = cnt;
      e.exp = exp;
    }
    self.push_state(idx, throttled);
    self.push_exp(idx);
    RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(cnt), reset_secs: exp.saturating_duration_since(now).as_secs().max(1) }
  }
  fn insert_new(&mut self, key: K, now: Instant, max: u64, win: Duration) -> RateLimitResult {
    let (exp, allowed) = (now + win, max > 0);
    let cnt = u64::from(allowed);
    let throttled = cnt >= max;
    let entry = Entry { key: key.clone(), count: cnt, exp, throttled, state_prev: NONE, state_next: NONE, exp_prev: NONE, exp_next: NONE };
    let idx = if self.free_head != NONE {
      let idx = self.free_head;
      if let Slot::Free { next } = self.slots[idx as usize] {
        self.free_head = next;
      }
      self.slots[idx as usize] = Slot::Occupied(entry);
      idx
    } else {
      let idx = self.slots.len() as u32;
      self.slots.push(Slot::Occupied(entry));
      idx
    };
    self.entries.insert(key, idx);
    self.push_state(idx, throttled);
    self.push_exp(idx);
    RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(cnt), reset_secs: exp.saturating_duration_since(now).as_secs().max(1) }
  }
  fn check<L>(&mut self, lookup: L, now: Instant, max: u64, win: Duration) -> RateLimitResult
  where
    L: RateLimitLookup<K>,
    K: Borrow<L::Key>,
  {
    self.pop_expired(now, MAX_EXPIRED_POPS_PER_CHECK);
    if let Some(&idx) = self.entries.get(lookup.as_lookup()) {
      let (expired, res, became_throttled) = {
        let e = self.entry_mut(idx);
        if now >= e.exp {
          (true, RateLimitResult { allowed: false, limit: max, remaining: 0, reset_secs: 1 }, false)
        } else {
          let allowed = e.count < max;
          e.count += u64::from(allowed);
          let became = allowed && e.count == max && !e.throttled;
          let res = RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(e.count), reset_secs: e.exp.saturating_duration_since(now).as_secs().max(1) };
          (false, res, became)
        }
      };
      if expired {
        return self.reset_slot(idx, now, max, win);
      }
      if became_throttled {
        self.unlink_state(idx);
        self.push_state(idx, true);
      }
      return res;
    }
    if self.entries.len() >= self.cap && self.pop_expired(now, 1) == 0 {
      if self.active.head != NONE {
        self.remove_slot(self.active.head);
      } else if self.throttled.head != NONE {
        self.remove_slot(self.throttled.head);
      }
    }
    self.insert_new(lookup.into_owned_key(), now, max, win)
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
pub struct RateLimitStore<K = Arc<str>> {
  max: u64,
  window: Duration,
  hasher: RandomState,
  shards: [Mutex<Shard<K>>; SHARDS],
}
impl<K: Eq + Hash + Clone> RateLimitStore<K> {
  pub fn new(cfg: &RateLimitConfig) -> Self {
    let t = cfg.max_keys.max(1);
    let shards = std::array::from_fn(|i| Mutex::new(Shard::new((t / SHARDS + usize::from(i < t % SHARDS)).max(1))));
    Self { max: cfg.max, window: Duration::from_millis(cfg.window_ms.max(1)), hasher: RandomState::new(), shards }
  }
  pub fn check_at<L>(&self, key: L, now: Instant) -> RateLimitResult
  where
    L: RateLimitLookup<K>,
    K: Borrow<L::Key>,
  {
    if self.max == 0 {
      return RateLimitResult { allowed: false, limit: 0, remaining: 0, reset_secs: self.window.as_secs().max(1) };
    }
    let i = (self.hasher.hash_one(key.as_lookup()) as usize) & (SHARDS - 1);
    lock(&self.shards[i]).check(key, now, self.max, self.window)
  }
  pub fn check<L>(&self, key: L) -> RateLimitResult
  where
    L: RateLimitLookup<K>,
    K: Borrow<L::Key>,
  {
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
  let st = Arc::new((RateLimitStore::<Option<IpAddr>>::new(&cfg), trust_proxy, cfg, h_limit, h_remaining, h_reset, limit_val, limit_str));
  on_request!(ctx, move |p, next| {
    let key = p.req.remote_ip().map(|ip| {
      let xff = st.1.needs_xff().then(|| p.req.headers().get_joined("x-forwarded-for")).flatten();
      st.1.resolve_client_ip(ip, xff.as_deref())
    });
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

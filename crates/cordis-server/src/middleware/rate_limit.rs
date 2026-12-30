use super::forwarded::TrustProxyConfig;
use cordis_core::{FastBuildHasher, FastMap, lock::lock};
use serde::{Deserialize, Serialize};
use std::hash::{BuildHasher, Hash};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{borrow::Borrow, net::IpAddr};

const SHARDS: usize = 16;
const MAX_EXPIRED_POPS_PER_CHECK: usize = 4;
const NONE: u32 = u32::MAX;
const LINK_STATE: usize = 0;
const LINK_EXP: usize = 1;
const LIST_ACTIVE: usize = 0;
const LIST_THROTTLED: usize = 1;
const LIST_EXP: usize = 2;
type List = (u32, u32);
struct Entry<K> {
  count: u64,
  exp: Instant,
  throttled: bool,
  links: [(u32, u32); 2],
  key: K,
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
macro_rules! impl_rate_limit_lookup {
  ($($for_ty:ty => $owned:ty, $key:ty: |$s:ident| $as_ref:expr, $into_owned:expr);* $(;)?) => {
    $(impl RateLimitLookup<$owned> for $for_ty {
      type Key = $key;
      #[inline]
      fn as_lookup(&$s) -> &Self::Key { $as_ref }
      #[inline]
      fn into_owned_key($s) -> $owned { $into_owned }
    })*
  };
}
impl<K: Eq + Hash> RateLimitLookup<Option<K>> for Option<K> {
  type Key = Option<K>;
  #[inline]
  fn as_lookup(&self) -> &Self::Key {
    self
  }
  #[inline]
  fn into_owned_key(self) -> Option<K> {
    self
  }
}
impl_rate_limit_lookup! {
  &str => Arc<str>, str: |self| self, Arc::from(self);
  &String => Arc<str>, str: |self| self.as_str(), Arc::from(self.as_str());
  &Option<IpAddr> => Option<IpAddr>, Option<IpAddr>: |self| self, *self;
  IpAddr => IpAddr, IpAddr: |self| self, self;
  &IpAddr => IpAddr, IpAddr: |self| self, *self;
}
pub trait KeyExtractor: Send + Sync + 'static {
  type Key: Eq + Hash + Clone + Send + Sync + 'static;
  fn extract(&self, req: &crate::Request) -> Option<Self::Key>;
}
impl<F: Fn(&crate::Request) -> Option<K> + Send + Sync + 'static, K: Eq + Hash + Clone + Send + Sync + 'static> KeyExtractor for F {
  type Key = K;
  fn extract(&self, req: &crate::Request) -> Option<Self::Key> {
    self(req)
  }
}
struct Shard<K> {
  cap: usize,
  map: FastMap<K, u32>,
  slots: Vec<Slot<K>>,
  free_head: u32,
  lists: [List; 3],
  head_exp: Option<Instant>,
}
impl<K: Eq + Hash + Clone> Shard<K> {
  fn entry_mut(&mut self, idx: u32) -> Option<&mut Entry<K>> {
    if let Slot::Occupied(e) = self.slots.get_mut(idx as usize)? { Some(e) } else { None }
  }
  fn unlink_both(&mut self, idx: u32) {
    let Some(Slot::Occupied(e)) = self.slots.get(idx as usize) else { return };
    let li = usize::from(e.throttled);
    self.unlink_list(li, LINK_STATE, idx);
    let was_head = self.lists[LIST_EXP].0 == idx;
    self.unlink_list(LIST_EXP, LINK_EXP, idx);
    if was_head {
      let h = self.lists[LIST_EXP].0;
      self.head_exp = (h != NONE).then(|| if let Some(Slot::Occupied(e)) = self.slots.get(h as usize) { Some(e.exp) } else { None }).flatten();
    }
  }
  fn finalize_window(&mut self, idx: u32, now: Instant, max: u64, exp: Instant, throttled: bool) -> RateLimitResult {
    let (allowed, cnt) = (max > 0, u64::from(max > 0));
    self.push_list(usize::from(throttled), LINK_STATE, idx);
    let was_empty = self.lists[LIST_EXP].0 == NONE;
    self.push_list(LIST_EXP, LINK_EXP, idx);
    was_empty.then(|| self.head_exp = Some(exp));
    RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(cnt), reset_secs: exp.saturating_duration_since(now).as_secs().max(1) }
  }
  fn push_list(&mut self, list_idx: usize, link: usize, idx: u32) {
    let tail = self.lists[list_idx].1;
    if let Some(e) = self.entry_mut(idx) {
      e.links[link] = (tail, NONE);
    }
    if let Some(te) = (tail != NONE).then(|| self.entry_mut(tail)).flatten() {
      te.links[link].1 = idx;
    } else if tail == NONE {
      self.lists[list_idx].0 = idx;
    }
    self.lists[list_idx].1 = idx;
  }
  fn unlink_list(&mut self, list_idx: usize, link: usize, idx: u32) {
    let Some(e) = self.entry_mut(idx) else { return };
    let (prev, next) = std::mem::replace(&mut e.links[link], (NONE, NONE));
    if let Some(pe) = (prev != NONE).then(|| self.entry_mut(prev)).flatten() {
      pe.links[link].1 = next;
    } else if prev == NONE {
      self.lists[list_idx].0 = next;
    }
    if let Some(ne) = (next != NONE).then(|| self.entry_mut(next)).flatten() {
      ne.links[link].0 = prev;
    } else if next == NONE {
      self.lists[list_idx].1 = prev;
    }
  }
  fn pop_expired(&mut self, now: Instant, limit: usize) -> usize {
    bail_if!(self.head_exp.is_none_or(|e| now < e), 0);
    let mut popped = 0;
    while popped < limit {
      let idx = self.lists[LIST_EXP].0;
      let Some(Slot::Occupied(_)) = (idx != NONE).then(|| self.slots.get(idx as usize)).flatten().filter(|s| matches!(s, Slot::Occupied(e) if now >= e.exp)) else { break };
      self.unlink_both(idx);
      if let Slot::Occupied(entry) = std::mem::replace(&mut self.slots[idx as usize], Slot::Free { next: self.free_head }) {
        self.free_head = idx;
        self.map.remove(&entry.key);
      }
      popped += 1;
    }
    popped
  }
  #[inline]
  fn check<L: RateLimitLookup<K>>(&mut self, lookup: L, now: Instant, max: u64, win: Duration) -> RateLimitResult
  where
    K: Borrow<L::Key>,
  {
    self.head_exp.is_some_and(|e| now >= e).then(|| self.pop_expired(now, MAX_EXPIRED_POPS_PER_CHECK));
    let (exp, cnt, throttled) = (now + win, u64::from(max > 0), u64::from(max > 0) >= max);
    if let Some(&idx) = self.map.get(lookup.as_lookup())
      && let Some(Slot::Occupied(e)) = self.slots.get_mut(idx as usize)
    {
      if now < e.exp {
        let allowed = e.count < max;
        e.count += u64::from(allowed);
        let res = RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(e.count), reset_secs: (e.exp - now).as_secs().max(1) };
        if allowed && e.count == max && !e.throttled {
          e.throttled = true;
          self.unlink_list(LIST_ACTIVE, LINK_STATE, idx);
          self.push_list(LIST_THROTTLED, LINK_STATE, idx);
        }
        return res;
      }
      self.unlink_both(idx);
      if let Some(e) = self.entry_mut(idx) {
        (e.count, e.exp, e.throttled) = (cnt, exp, throttled);
      }
      return self.finalize_window(idx, now, max, exp, throttled);
    }
    let key = lookup.into_owned_key();
    let entry = Entry { count: cnt, exp, throttled, links: [(NONE, NONE); 2], key: key.clone() };
    let idx = if self.map.len() >= self.cap && self.pop_expired(now, 1) == 0 && (self.lists[LIST_ACTIVE].0 != NONE || self.lists[LIST_THROTTLED].0 != NONE) {
      let victim = if self.lists[LIST_ACTIVE].0 != NONE { self.lists[LIST_ACTIVE].0 } else { self.lists[LIST_THROTTLED].0 };
      self.unlink_both(victim);
      if let Slot::Occupied(old) = std::mem::replace(&mut self.slots[victim as usize], Slot::Occupied(entry)) {
        self.map.remove::<K>(&old.key);
      }
      self.map.insert(key, victim);
      return self.finalize_window(victim, now, max, exp, throttled);
    } else if self.free_head != NONE {
      let idx = self.free_head;
      if let Slot::Free { next } = std::mem::replace(&mut self.slots[idx as usize], Slot::Occupied(entry)) {
        self.free_head = next;
      }
      idx
    } else {
      self.slots.push(Slot::Occupied(entry));
      (self.slots.len() - 1) as u32
    };
    self.map.insert(key, idx);
    self.finalize_window(idx, now, max, exp, throttled)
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
  hasher: FastBuildHasher,
  shards: [Mutex<Shard<K>>; SHARDS],
}
impl<K: Eq + Hash + Clone> RateLimitStore<K> {
  pub fn new(cfg: &RateLimitConfig) -> Self {
    let t = cfg.max_keys.max(1);
    Self {
      max: cfg.max,
      window: Duration::from_millis(cfg.window_ms.max(1)),
      hasher: FastBuildHasher::new(),
      shards: std::array::from_fn(|i| {
        let cap = (t / SHARDS + usize::from(i < t % SHARDS)).max(1).min((u32::MAX - 1) as usize);
        Mutex::new(Shard { cap, map: FastMap::default(), slots: Vec::new(), free_head: NONE, lists: [(NONE, NONE); 3], head_exp: None })
      }),
    }
  }
  #[inline]
  pub fn check_at<L: RateLimitLookup<K>>(&self, key: L, now: Instant) -> RateLimitResult
  where
    K: Borrow<L::Key>,
  {
    bail_if!(self.max == 0, RateLimitResult { allowed: false, limit: 0, remaining: 0, reset_secs: self.window.as_secs().max(1) });
    let mut hash = self.hasher.hash_one(key.as_lookup());
    hash = (hash ^ (hash >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    lock(&self.shards[(hash as usize) & (SHARDS - 1)]).check(key, now, self.max, self.window)
  }
  #[inline]
  pub fn check<L: RateLimitLookup<K>>(&self, key: L) -> RateLimitResult
  where
    K: Borrow<L::Key>,
  {
    self.check_at(key, Instant::now())
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{KeyExtractor, RateLimitConfig, RateLimitStore};
  use crate::middleware::forwarded::{TrustProxyConfig, TrustProxyMatcher};
  use ntex::http::header::{HeaderName, HeaderValue};
  use std::{net::IpAddr, sync::Arc};
  #[derive(Clone)]
  pub struct ClientIpKeyExtractor {
    trust_proxy: TrustProxyMatcher,
  }
  impl ClientIpKeyExtractor {
    pub fn new(trust_proxy: &TrustProxyConfig) -> Self {
      Self { trust_proxy: trust_proxy.compile() }
    }
  }
  impl KeyExtractor for ClientIpKeyExtractor {
    type Key = IpAddr;
    fn extract(&self, req: &crate::Request) -> Option<IpAddr> {
      req.remote_ip().map(|ip| if self.trust_proxy.needs_xff() { self.trust_proxy.resolve_client_ip(ip, req.headers().get_joined("x-forwarded-for").as_deref()) } else { ip })
    }
  }
  #[inline]
  fn u64_header_value(n: u64) -> HeaderValue {
    macro_rules! small_hv { ($($v:literal),* $(,)?) => { [$(HeaderValue::from_static(stringify!($v))),*] }; }
    const SMALL: [HeaderValue; 65] = small_hv!(
      0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
      51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64
    );
    SMALL.get(n as usize).cloned().unwrap_or_else(|| HeaderValue::from_bytes(cordis_integrity::ascii::fmt_u64(n, &mut [0u8; 20])).unwrap_or_else(|_| HeaderValue::from_static("0")))
  }
  pub fn register(ctx: &cordis_core::Context, cfg: RateLimitConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
    register_with(ctx, cfg.clone(), ClientIpKeyExtractor::new(&cfg.trust_proxy), |_| false)
  }
  pub fn register_with<E: KeyExtractor, S: Fn(&crate::Request) -> bool + Send + Sync + 'static>(
    ctx: &cordis_core::Context, cfg: RateLimitConfig, extractor: E, skip: S,
  ) -> Result<cordis_core::Disposable, crate::ServerError> {
    let limit_str = cfg.max.to_string();
    let limit_val = HeaderValue::from_bytes(limit_str.as_bytes()).unwrap_or_else(|_| HeaderValue::from_static("0"));
    let st = Arc::new((RateLimitStore::<Option<E::Key>>::new(&cfg), extractor, skip, cfg, limit_val, limit_str));
    on_request!(ctx, move |p, next| {
      bail_if!((st.2)(&p.req), next());
      let r = st.0.check(st.1.extract(&p.req));
      if r.allowed {
        st.3.add_headers.then(|| {
          let (rem_val, rst_val) = (u64_header_value(r.remaining), u64_header_value(r.reset_secs));
          p.res.with_headers(|h| {
            h.set_ntex_header(HeaderName::from_static("x-ratelimit-limit"), st.4.clone());
            h.set_ntex_header(HeaderName::from_static("x-ratelimit-remaining"), rem_val);
            h.set_ntex_header(HeaderName::from_static("x-ratelimit-reset"), rst_val);
          });
        });
        return next();
      }
      let mut err = crate::HttpError::new(429, Some(st.3.error_message.clone())).with_code("RATE_LIMITED");
      st.3.add_headers.then(|| err.headers.extend([("x-ratelimit-limit".into(), st.5.clone()), ("x-ratelimit-remaining".into(), "0".into()), ("retry-after".into(), r.reset_secs.to_string())]));
      Box::pin(std::future::ready(Ok(Err(err.into()))))
    })
    .map_err(Into::into)
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::{ClientIpKeyExtractor, register, register_with};

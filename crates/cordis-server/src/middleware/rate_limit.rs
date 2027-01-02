use super::forwarded::{ForwardedHeaderPolicy, TrustProxyConfig};
use cordis_core::{CachePadded, lock::lock};
use cordis_http::IdentityBuildHasher;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::collections::hash_map::{Entry as MapEntry, RandomState};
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
  hash: u64,
  links: [(u32, u32); 2],
  hash_next: u32,
  throttled: bool,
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
  len: usize,
  map: HashMap<u64, u32, IdentityBuildHasher>,
  slots: Vec<Slot<K>>,
  free_head: u32,
  lists: [List; 3],
  head_exp: Option<Instant>,
}
const _: () = {
  const LINE: usize = align_of::<CachePadded<()>>();
  assert!(LINE >= 64);
  assert!(align_of::<CachePadded<Mutex<Shard<()>>>>() == LINE);
  assert!(size_of::<CachePadded<Mutex<Shard<()>>>>() >= LINE);
  assert!(size_of::<CachePadded<Mutex<Shard<()>>>>().is_multiple_of(LINE));
};
impl<K: Eq + Hash> Shard<K> {
  #[inline]
  fn entry_mut(&mut self, idx: u32) -> Option<&mut Entry<K>> {
    if let Slot::Occupied(e) = self.slots.get_mut(idx as usize)? { Some(e) } else { None }
  }
  #[inline]
  fn index_insert(&mut self, hash: u64, idx: u32) {
    if let Some(prev_head) = self.map.insert(hash, idx)
      && let Some(e) = self.entry_mut(idx)
    {
      e.hash_next = prev_head;
    }
  }
  #[inline]
  fn index_remove(&mut self, hash: u64, target_idx: u32, target_next: u32) {
    let MapEntry::Occupied(mut occ) = self.map.entry(hash) else { return };
    let head = *occ.get();
    if head == target_idx {
      if target_next == NONE {
        occ.remove();
      } else {
        *occ.get_mut() = target_next;
      }
      return;
    }
    let mut cur = head;
    while cur != NONE {
      let Some(e) = self.entry_mut(cur) else { break };
      if e.hash_next == target_idx {
        e.hash_next = target_next;
        return;
      }
      cur = e.hash_next;
    }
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
  fn finalize_window(&mut self, idx: u32, now: Instant, max: std::num::NonZeroU64, exp: Instant, throttled: bool) -> RateLimitResult {
    self.push_list(usize::from(throttled), LINK_STATE, idx);
    let was_empty = self.lists[LIST_EXP].0 == NONE;
    self.push_list(LIST_EXP, LINK_EXP, idx);
    was_empty.then(|| self.head_exp = Some(exp));
    RateLimitResult { allowed: true, limit: max.get(), remaining: max.get() - 1, reset_secs: exp.saturating_duration_since(now).as_secs().max(1) }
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
        self.len -= 1;
        self.index_remove(entry.hash, idx, entry.hash_next);
      }
      popped += 1;
    }
    popped
  }
  #[inline]
  fn check<L: RateLimitLookup<K>>(&mut self, lookup: L, hash: u64, now: Instant, max: std::num::NonZeroU64, win: Duration) -> RateLimitResult
  where
    K: Borrow<L::Key>,
  {
    self.head_exp.is_some_and(|e| now >= e).then(|| self.pop_expired(now, MAX_EXPIRED_POPS_PER_CHECK));
    let (max_val, exp) = (max.get(), now + win);
    let throttled = max_val == 1;
    let lookup_key = lookup.as_lookup();
    let mut idx = self.map.get(&hash).copied().unwrap_or(NONE);
    while idx != NONE {
      let Some(Slot::Occupied(e)) = self.slots.get_mut(idx as usize) else { break };
      if e.key.borrow() == lookup_key {
        if now < e.exp {
          let allowed = e.count < max_val;
          e.count += u64::from(allowed);
          let res = RateLimitResult { allowed, limit: max_val, remaining: max_val.saturating_sub(e.count), reset_secs: (e.exp - now).as_secs().max(1) };
          if allowed && e.count == max_val && !e.throttled {
            e.throttled = true;
            self.unlink_list(LIST_ACTIVE, LINK_STATE, idx);
            self.push_list(LIST_THROTTLED, LINK_STATE, idx);
          }
          return res;
        }
        self.unlink_both(idx);
        if let Some(e) = self.entry_mut(idx) {
          (e.count, e.exp, e.throttled) = (1, exp, throttled);
        }
        return self.finalize_window(idx, now, max, exp, throttled);
      }
      idx = e.hash_next;
    }
    let entry = Entry { count: 1, exp, hash, links: [(NONE, NONE); 2], hash_next: NONE, throttled, key: lookup.into_owned_key() };
    let idx = if self.len >= self.cap && self.pop_expired(now, 1) == 0 && (self.lists[LIST_ACTIVE].0 != NONE || self.lists[LIST_THROTTLED].0 != NONE) {
      let victim = if self.lists[LIST_ACTIVE].0 != NONE { self.lists[LIST_ACTIVE].0 } else { self.lists[LIST_THROTTLED].0 };
      self.unlink_both(victim);
      if let Slot::Occupied(old) = std::mem::replace(&mut self.slots[victim as usize], Slot::Occupied(entry)) {
        self.index_remove(old.hash, victim, old.hash_next);
      }
      self.index_insert(hash, victim);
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
    self.len += 1;
    self.index_insert(hash, idx);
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
  pub forwarded_headers: ForwardedHeaderPolicy,
}
impl Default for RateLimitConfig {
  fn default() -> Self {
    Self {
      max: 100,
      window_ms: 60_000,
      max_keys: 10_000,
      add_headers: true,
      error_message: "Too Many Requests".into(),
      trust_proxy: TrustProxyConfig::None,
      forwarded_headers: ForwardedHeaderPolicy::default(),
    }
  }
}
pub(super) fn config_schema() -> cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  let (s, b, u0) = (SchemaType::string, SchemaType::boolean, super::schema_u0);
  SchemaType::object()
    .field("max", u0(), false)
    .field("window_ms", u0(), false)
    .field("max_keys", u0(), false)
    .field("add_headers", b(), false)
    .field("error_message", s(), false)
    .field("trust_proxy", super::forwarded::trust_proxy_schema(), false)
    .field("forwarded_headers", super::forwarded::forwarded_header_policy_schema(), false)
    .build()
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
  shards: [CachePadded<Mutex<Shard<K>>>; SHARDS],
}
impl<K: Eq + Hash + Clone> RateLimitStore<K> {
  pub fn new(cfg: &RateLimitConfig) -> Self {
    let t = cfg.max_keys.max(1);
    Self {
      max: cfg.max,
      window: Duration::from_millis(cfg.window_ms.max(1)),
      hasher: RandomState::new(),
      shards: std::array::from_fn(|i| {
        let cap = (t / SHARDS + usize::from(i < t % SHARDS)).max(1).min((u32::MAX - 1) as usize);
        CachePadded::new(Mutex::new(Shard { cap, len: 0, map: HashMap::with_hasher(IdentityBuildHasher), slots: Vec::new(), free_head: NONE, lists: [(NONE, NONE); 3], head_exp: None }))
      }),
    }
  }
  #[inline]
  pub fn check_at<L: RateLimitLookup<K>>(&self, key: L, now: Instant) -> RateLimitResult
  where
    K: Borrow<L::Key>,
  {
    let Some(max) = std::num::NonZeroU64::new(self.max) else {
      return RateLimitResult { allowed: false, limit: 0, remaining: 0, reset_secs: self.window.as_secs().max(1) };
    };
    let hash = self.hasher.hash_one(key.as_lookup());
    lock(&self.shards[((hash >> 32) as usize) & (SHARDS - 1)]).check(key, hash, now, max, self.window)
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
  use crate::middleware::forwarded::{ForwardedHeaderPolicy, TrustProxyConfig, TrustProxyMatcher};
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
    pub fn with_policy(trust_proxy: &TrustProxyConfig, policy: ForwardedHeaderPolicy) -> Self {
      Self { trust_proxy: trust_proxy.compile_with_policy(policy) }
    }
  }
  impl KeyExtractor for ClientIpKeyExtractor {
    type Key = IpAddr;
    fn extract(&self, req: &crate::Request) -> Option<IpAddr> {
      req.remote_ip().map(|ip| self.trust_proxy.resolve_client_ip_from_headers(ip, req.headers()))
    }
  }
  use crate::http::u64_header_value;
  struct RateLimitState<E: KeyExtractor, S> {
    store: RateLimitStore<Option<E::Key>>,
    extractor: E,
    skip: S,
    config: RateLimitConfig,
    limit_header: HeaderValue,
    limit_text: String,
  }
  impl<E: KeyExtractor, S: Fn(&crate::Request) -> bool + Send + Sync + 'static> RateLimitState<E, S> {
    fn new(cfg: RateLimitConfig, extractor: E, skip: S) -> Arc<Self> {
      let limit_text = cfg.max.to_string();
      let limit_header = HeaderValue::from_bytes(limit_text.as_bytes()).unwrap_or_else(|_| HeaderValue::from_static("0"));
      Arc::new(Self { store: RateLimitStore::<Option<E::Key>>::new(&cfg), extractor, skip, config: cfg, limit_header, limit_text })
    }
    fn check(&self, req: &crate::Request, res: &crate::Response) -> Result<(), crate::ServerError> {
      if (self.skip)(req) {
        return Ok(());
      }
      let r = self.store.check(self.extractor.extract(req));
      if r.allowed {
        self.config.add_headers.then(|| {
          let (rem_val, rst_val) = (u64_header_value(r.remaining), u64_header_value(r.reset_secs));
          res.with_headers(|h| {
            h.set_ntex_header(HeaderName::from_static("x-ratelimit-limit"), self.limit_header.clone());
            h.set_ntex_header(HeaderName::from_static("x-ratelimit-remaining"), rem_val);
            h.set_ntex_header(HeaderName::from_static("x-ratelimit-reset"), rst_val);
          });
        });
        return Ok(());
      }
      let mut err = crate::HttpError::new(429, Some(self.config.error_message.clone())).with_code("RATE_LIMITED");
      self
        .config
        .add_headers
        .then(|| err.headers.extend([("x-ratelimit-limit".into(), self.limit_text.clone()), ("x-ratelimit-remaining".into(), "0".into()), ("retry-after".into(), r.reset_secs.to_string())]));
      Err(err.into())
    }
  }
  fn register_scoped<E: KeyExtractor, S: Fn(&crate::Request) -> bool + Send + Sync + 'static>(
    ctx: &cordis_core::Context, prefix: Option<String>, cfg: RateLimitConfig, extractor: E, skip: S,
  ) -> Result<cordis_core::Disposable, crate::ServerError> {
    let st = RateLimitState::new(cfg, extractor, skip);
    on_request!(ctx, move |p, next| {
      if let Some(ref pfx) = prefix
        && !super::super::path_matches_prefix(p.req.path(), pfx)
      {
        return next();
      }
      match st.check(&p.req, &p.res) {
        Ok(()) => next(),
        Err(e) => Box::pin(std::future::ready(Ok(Err(e)))),
      }
    })
    .map_err(Into::into)
  }
  pub fn middleware(cfg: RateLimitConfig) -> crate::HttpMiddleware {
    let extractor = ClientIpKeyExtractor::with_policy(&cfg.trust_proxy, cfg.forwarded_headers);
    middleware_with(cfg, extractor, |_| false)
  }
  pub fn middleware_with<E: KeyExtractor, S: Fn(&crate::Request) -> bool + Send + Sync + 'static>(cfg: RateLimitConfig, extractor: E, skip: S) -> crate::HttpMiddleware {
    let st = RateLimitState::new(cfg, extractor, skip);
    Arc::new(move |req, res, next| {
      let st = Arc::clone(&st);
      Box::pin(async move {
        st.check(&req, &res)?;
        next.run().await
      })
    })
  }
  pub fn register(ctx: &cordis_core::Context, cfg: RateLimitConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
    let extractor = ClientIpKeyExtractor::with_policy(&cfg.trust_proxy, cfg.forwarded_headers);
    register_with(ctx, cfg, extractor, |_| false)
  }
  pub fn register_with<E: KeyExtractor, S: Fn(&crate::Request) -> bool + Send + Sync + 'static>(
    ctx: &cordis_core::Context, cfg: RateLimitConfig, extractor: E, skip: S,
  ) -> Result<cordis_core::Disposable, crate::ServerError> {
    register_scoped(ctx, super::super::resolve_scope_prefix(ctx, None), cfg, extractor, skip)
  }
  pub fn register_prefix(ctx: &cordis_core::Context, prefix: impl AsRef<str>, cfg: RateLimitConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
    let extractor = ClientIpKeyExtractor::with_policy(&cfg.trust_proxy, cfg.forwarded_headers);
    register_prefix_with(ctx, prefix, cfg, extractor, |_| false)
  }
  pub fn register_prefix_with<E: KeyExtractor, S: Fn(&crate::Request) -> bool + Send + Sync + 'static>(
    ctx: &cordis_core::Context, prefix: impl AsRef<str>, cfg: RateLimitConfig, extractor: E, skip: S,
  ) -> Result<cordis_core::Disposable, crate::ServerError> {
    register_scoped(ctx, super::super::resolve_scope_prefix(ctx, Some(prefix.as_ref())), cfg, extractor, skip)
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::{ClientIpKeyExtractor, middleware, middleware_with, register, register_prefix, register_prefix_with, register_with};

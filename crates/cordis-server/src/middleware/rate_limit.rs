use super::forwarded::TrustProxyConfig;
use cordis_core::FastBuildHasher;
use cordis_core::lock::lock;
use serde::{Deserialize, Serialize};
use std::borrow::Borrow;
use std::hash::{BuildHasher, Hash};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
  hash: u64,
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
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub struct ClientIpKeyExtractor {
  trust_proxy: super::forwarded::TrustProxyMatcher,
}
#[cfg(not(target_arch = "wasm32"))]
impl ClientIpKeyExtractor {
  pub fn new(trust_proxy: &TrustProxyConfig) -> Self {
    Self { trust_proxy: trust_proxy.compile() }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl KeyExtractor for ClientIpKeyExtractor {
  type Key = IpAddr;
  fn extract(&self, req: &crate::Request) -> Option<IpAddr> {
    req.remote_ip().map(|ip| if self.trust_proxy.needs_xff() { self.trust_proxy.resolve_client_ip(ip, req.headers().get_joined("x-forwarded-for").as_deref()) } else { ip })
  }
}
struct Shard<K> {
  cap: usize,
  len: usize,
  table: Vec<u32>,
  slots: Vec<Slot<K>>,
  free_head: u32,
  lists: [List; 3],
  head_exp: Option<Instant>,
}
impl<K: Eq + Hash + Clone> Shard<K> {
  fn new(cap: usize) -> Self {
    Self { cap: cap.min((u32::MAX - 1) as usize), len: 0, table: Vec::new(), slots: Vec::new(), free_head: NONE, lists: [(NONE, NONE); 3], head_exp: None }
  }
  #[inline]
  fn entry_mut(&mut self, idx: u32) -> Option<&mut Entry<K>> {
    if let Slot::Occupied(e) = self.slots.get_mut(idx as usize)? { Some(e) } else { None }
  }
  fn sync_head_exp(&mut self) {
    let h = self.lists[LIST_EXP].0;
    self.head_exp = (h != NONE).then(|| if let Some(Slot::Occupied(e)) = self.slots.get(h as usize) { Some(e.exp) } else { None }).flatten();
  }
  fn table_insert_into(table: &mut [u32], hash: u64, slot_idx: u32) {
    let (mask, mut pos) = (table.len() - 1, ((hash >> 4) as usize) & (table.len() - 1));
    while table[pos] != NONE {
      pos = (pos + 1) & mask;
    }
    table[pos] = slot_idx;
  }
  fn unlink_both(&mut self, idx: u32) -> Option<u64> {
    let Slot::Occupied(e) = self.slots.get(idx as usize)? else { return None };
    let (li, hash) = (usize::from(e.throttled), e.hash);
    self.unlink_list(li, LINK_STATE, idx);
    let was_head = self.lists[LIST_EXP].0 == idx;
    self.unlink_list(LIST_EXP, LINK_EXP, idx);
    if was_head {
      self.sync_head_exp();
    }
    Some(hash)
  }
  fn finalize_window(&mut self, idx: u32, now: Instant, max: u64, exp: Instant, throttled: bool) -> RateLimitResult {
    let (allowed, cnt) = (max > 0, u64::from(max > 0));
    self.push_list(usize::from(throttled), LINK_STATE, idx);
    let was_empty = self.lists[LIST_EXP].0 == NONE;
    self.push_list(LIST_EXP, LINK_EXP, idx);
    if was_empty {
      self.head_exp = Some(exp);
    }
    RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(cnt), reset_secs: exp.saturating_duration_since(now).as_secs().max(1) }
  }
  #[inline]
  fn table_find<Q: Eq + ?Sized>(&self, hash: u64, key: &Q) -> Option<u32>
  where
    K: Borrow<Q>,
  {
    let mask = self.table.len().checked_sub(1)?;
    let mut pos = ((hash >> 4) as usize) & mask;
    while self.table[pos] != NONE {
      let slot_idx = self.table[pos];
      if let Some(Slot::Occupied(e)) = self.slots.get(slot_idx as usize)
        && e.hash == hash
        && e.key.borrow() == key
      {
        return Some(slot_idx);
      }
      pos = (pos + 1) & mask;
    }
    None
  }
  fn table_remove(&mut self, hash: u64, slot_idx: u32) {
    let Some(mask) = self.table.len().checked_sub(1) else { return };
    let mut pos = ((hash >> 4) as usize) & mask;
    while self.table[pos] != NONE {
      if self.table[pos] == slot_idx {
        let (mut hole, mut cur) = (pos, (pos + 1) & mask);
        while self.table[cur] != NONE {
          let cur_slot = self.table[cur];
          let Some(Slot::Occupied(e)) = self.slots.get(cur_slot as usize) else { break };
          let home = ((e.hash >> 4) as usize) & mask;
          if (hole.wrapping_sub(home) & mask) < (cur.wrapping_sub(home) & mask) {
            (self.table[hole], hole) = (cur_slot, cur);
          }
          cur = (cur + 1) & mask;
        }
        self.table[hole] = NONE;
        return;
      }
      pos = (pos + 1) & mask;
    }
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
  #[inline]
  fn pop_expired(&mut self, now: Instant, limit: usize) -> usize {
    if self.head_exp.is_none_or(|e| now < e) {
      return 0;
    }
    let mut popped = 0;
    while popped < limit {
      let idx = self.lists[LIST_EXP].0;
      let Some(Slot::Occupied(e)) = (idx != NONE).then(|| self.slots.get(idx as usize)).flatten() else { break };
      if now < e.exp {
        break;
      }
      self.unlink_both(idx);
      if let Slot::Occupied(entry) = std::mem::replace(&mut self.slots[idx as usize], Slot::Free { next: self.free_head }) {
        (self.free_head, self.len) = (idx, self.len.saturating_sub(1));
        self.table_remove(entry.hash, idx);
      }
      popped += 1;
    }
    popped
  }
  #[inline]
  fn check<L: RateLimitLookup<K>>(&mut self, hash: u64, lookup: L, now: Instant, max: u64, win: Duration) -> RateLimitResult
  where
    K: Borrow<L::Key>,
  {
    if self.head_exp.is_some_and(|e| now >= e) {
      self.pop_expired(now, MAX_EXPIRED_POPS_PER_CHECK);
    }
    if let Some(idx) = self.table_find(hash, lookup.as_lookup())
      && let Some(Slot::Occupied(e)) = self.slots.get_mut(idx as usize)
    {
      if now < e.exp {
        let allowed = e.count < max;
        e.count += u64::from(allowed);
        let became_throttled = allowed && e.count == max && !e.throttled;
        let res = RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(e.count), reset_secs: (e.exp - now).as_secs().max(1) };
        if became_throttled {
          e.throttled = true;
          self.unlink_list(LIST_ACTIVE, LINK_STATE, idx);
          self.push_list(LIST_THROTTLED, LINK_STATE, idx);
        }
        return res;
      }
      let (exp, cnt) = (now + win, u64::from(max > 0));
      let throttled = cnt >= max;
      self.unlink_both(idx);
      if let Some(Slot::Occupied(e)) = self.slots.get_mut(idx as usize) {
        (e.count, e.exp, e.throttled) = (cnt, exp, throttled);
      }
      return self.finalize_window(idx, now, max, exp, throttled);
    }
    let (exp, cnt) = (now + win, u64::from(max > 0));
    let throttled = cnt >= max;
    let entry = Entry { hash, count: cnt, exp, throttled, links: [(NONE, NONE); 2], key: lookup.into_owned_key() };
    if self.len >= self.cap && self.pop_expired(now, 1) == 0 {
      let victim = if self.lists[LIST_ACTIVE].0 != NONE { self.lists[LIST_ACTIVE].0 } else { self.lists[LIST_THROTTLED].0 };
      if victim != NONE {
        if let Some(old_hash) = self.unlink_both(victim) {
          self.table_remove(old_hash, victim);
        }
        self.slots[victim as usize] = Slot::Occupied(entry);
        Self::table_insert_into(&mut self.table, hash, victim);
        return self.finalize_window(victim, now, max, exp, throttled);
      }
    }
    let idx = if self.free_head != NONE {
      let idx = self.free_head;
      if let Slot::Free { next } = std::mem::replace(&mut self.slots[idx as usize], Slot::Occupied(entry)) {
        self.free_head = next;
      }
      idx
    } else {
      self.slots.push(Slot::Occupied(entry));
      (self.slots.len() - 1) as u32
    };
    if self.table.is_empty() || (self.len + 1) * 10 >= self.table.len() * 7 {
      let mut new_table = vec![NONE; (self.table.len() * 2).max(16)];
      self.slots.iter().enumerate().for_each(|(i, s)| {
        if let Slot::Occupied(e) = s {
          Self::table_insert_into(&mut new_table, e.hash, i as u32);
        }
      });
      self.table = new_table;
    } else {
      Self::table_insert_into(&mut self.table, hash, idx);
    }
    self.len += 1;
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
      shards: std::array::from_fn(|i| Mutex::new(Shard::new((t / SHARDS + usize::from(i < t % SHARDS)).max(1)))),
    }
  }
  #[inline]
  pub fn check_at<L: RateLimitLookup<K>>(&self, key: L, now: Instant) -> RateLimitResult
  where
    K: Borrow<L::Key>,
  {
    if self.max == 0 {
      return RateLimitResult { allowed: false, limit: 0, remaining: 0, reset_secs: self.window.as_secs().max(1) };
    }
    let mut hash = self.hasher.hash_one(key.as_lookup());
    hash = (hash ^ (hash >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    lock(&self.shards[(hash as usize) & (SHARDS - 1)]).check(hash, key, now, self.max, self.window)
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
#[inline]
fn u64_header_value(n: u64) -> ntex::http::header::HeaderValue {
  use ntex::http::header::HeaderValue;
  macro_rules! small_hv { ($($v:literal),* $(,)?) => { [$(HeaderValue::from_static(stringify!($v))),*] }; }
  const SMALL: [HeaderValue; 65] = small_hv!(
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
    51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64
  );
  SMALL.get(n as usize).cloned().unwrap_or_else(|| HeaderValue::from_bytes(crate::fmt_u64(n, &mut [0u8; 20])).unwrap_or_else(|_| HeaderValue::from_static("0")))
}
#[cfg(not(target_arch = "wasm32"))]
pub fn register(ctx: &cordis_core::Context, cfg: RateLimitConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
  register_with(ctx, cfg.clone(), ClientIpKeyExtractor::new(&cfg.trust_proxy), |_| false)
}
#[cfg(not(target_arch = "wasm32"))]
pub fn register_with<E: KeyExtractor, S: Fn(&crate::Request) -> bool + Send + Sync + 'static>(
  ctx: &cordis_core::Context, cfg: RateLimitConfig, extractor: E, skip: S,
) -> Result<cordis_core::Disposable, crate::ServerError> {
  use ntex::http::header::{HeaderName, HeaderValue};
  const HDR_LIMIT: HeaderName = HeaderName::from_static("x-ratelimit-limit");
  const HDR_REMAINING: HeaderName = HeaderName::from_static("x-ratelimit-remaining");
  const HDR_RESET: HeaderName = HeaderName::from_static("x-ratelimit-reset");
  let limit_str = cfg.max.to_string();
  let limit_val = HeaderValue::from_bytes(limit_str.as_bytes()).unwrap_or_else(|_| HeaderValue::from_static("0"));
  let st = Arc::new((RateLimitStore::<Option<E::Key>>::new(&cfg), extractor, skip, cfg, limit_val, limit_str));
  on_request!(ctx, move |p, next| {
    if (st.2)(&p.req) {
      return next();
    }
    let r = st.0.check(st.1.extract(&p.req));
    if r.allowed {
      if st.3.add_headers {
        let (rem_val, rst_val) = (u64_header_value(r.remaining), u64_header_value(r.reset_secs));
        p.res.with_headers(|h| {
          h.set_ntex_header(HDR_LIMIT, st.4.clone());
          h.set_ntex_header(HDR_REMAINING, rem_val);
          h.set_ntex_header(HDR_RESET, rst_val);
        });
      }
      return next();
    }
    let mut err = crate::HttpError::new(429, Some(st.3.error_message.clone())).with_code("RATE_LIMITED");
    if st.3.add_headers {
      err.headers.extend([("x-ratelimit-limit".into(), st.5.clone()), ("x-ratelimit-remaining".into(), "0".into()), ("retry-after".into(), r.reset_secs.to_string())]);
    }
    Box::pin(std::future::ready(Ok(Err(err.into()))))
  })
  .map_err(Into::into)
}

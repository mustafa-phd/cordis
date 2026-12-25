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

#[derive(Clone, Copy)]
struct List {
  head: u32,
  tail: u32,
}
impl List {
  const EMPTY: Self = Self { head: NONE, tail: NONE };
}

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
      fn as_lookup(&$s) -> &Self::Key { $as_ref }
      fn into_owned_key($s) -> $owned { $into_owned }
    })*
  };
}
impl_rate_limit_lookup! {
  &str => Arc<str>, str: |self| self, Arc::from(self);
  &String => Arc<str>, str: |self| self.as_str(), Arc::from(self.as_str());
  Option<IpAddr> => Option<IpAddr>, Option<IpAddr>: |self| self, self;
  &Option<IpAddr> => Option<IpAddr>, Option<IpAddr>: |self| self, *self;
  IpAddr => IpAddr, IpAddr: |self| self, self;
  &IpAddr => IpAddr, IpAddr: |self| self, *self;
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
    Self { cap: cap.min((u32::MAX - 1) as usize), len: 0, table: Vec::new(), slots: Vec::new(), free_head: NONE, lists: [List::EMPTY; 3], head_exp: None }
  }
  #[inline]
  fn entry_mut(&mut self, idx: u32) -> Option<&mut Entry<K>> {
    match self.slots.get_mut(idx as usize)? {
      Slot::Occupied(e) => Some(e),
      Slot::Free { .. } => None,
    }
  }
  #[inline]
  fn sync_head_exp(&mut self) {
    let head = self.lists[LIST_EXP].head;
    self.head_exp = if head == NONE {
      None
    } else if let Some(Slot::Occupied(e)) = self.slots.get(head as usize) {
      Some(e.exp)
    } else {
      None
    };
  }
  fn grow_table(&mut self) {
    let new_cap = if self.table.is_empty() { 16 } else { self.table.len() * 2 };
    let mask = new_cap - 1;
    let mut new_table = vec![NONE; new_cap];
    for (idx, slot) in self.slots.iter().enumerate() {
      if let Slot::Occupied(e) = slot {
        let mut pos = ((e.hash >> 4) as usize) & mask;
        while new_table[pos] != NONE {
          pos = (pos + 1) & mask;
        }
        new_table[pos] = idx as u32;
      }
    }
    self.table = new_table;
  }
  #[inline]
  fn table_find<Q: Eq + ?Sized>(&self, hash: u64, key: &Q) -> Option<u32>
  where
    K: Borrow<Q>,
  {
    let tlen = self.table.len();
    if tlen == 0 {
      return None;
    }
    let mask = tlen - 1;
    let mut pos = ((hash >> 4) as usize) & mask;
    loop {
      let slot_idx = self.table[pos];
      if slot_idx == NONE {
        return None;
      }
      if let Some(Slot::Occupied(e)) = self.slots.get(slot_idx as usize)
        && e.hash == hash
        && e.key.borrow() == key
      {
        return Some(slot_idx);
      }
      pos = (pos + 1) & mask;
    }
  }
  #[inline]
  fn table_insert_raw(&mut self, hash: u64, slot_idx: u32) {
    let mask = self.table.len() - 1;
    let mut pos = ((hash >> 4) as usize) & mask;
    while self.table[pos] != NONE {
      pos = (pos + 1) & mask;
    }
    self.table[pos] = slot_idx;
  }
  #[inline]
  fn table_insert(&mut self, hash: u64, slot_idx: u32) {
    if self.table.is_empty() || (self.len + 1) * 10 >= self.table.len() * 7 {
      self.grow_table();
      return;
    }
    self.table_insert_raw(hash, slot_idx);
  }
  fn table_remove(&mut self, hash: u64, slot_idx: u32) {
    let tlen = self.table.len();
    if tlen == 0 {
      return;
    }
    let mask = tlen - 1;
    let mut pos = ((hash >> 4) as usize) & mask;
    while self.table[pos] != NONE {
      if self.table[pos] == slot_idx {
        let mut hole = pos;
        let mut cur = (pos + 1) & mask;
        while self.table[cur] != NONE {
          let cur_slot = self.table[cur];
          let Some(Slot::Occupied(e)) = self.slots.get(cur_slot as usize) else { break };
          let home = ((e.hash >> 4) as usize) & mask;
          if (hole.wrapping_sub(home) & mask) < (cur.wrapping_sub(home) & mask) {
            self.table[hole] = cur_slot;
            hole = cur;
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
    let tail = self.lists[list_idx].tail;
    if let Some(e) = self.entry_mut(idx) {
      e.links[link] = (tail, NONE);
    }
    if tail != NONE {
      if let Some(te) = self.entry_mut(tail) {
        te.links[link].1 = idx;
      }
    } else {
      self.lists[list_idx].head = idx;
    }
    self.lists[list_idx].tail = idx;
  }
  fn unlink_list(&mut self, list_idx: usize, link: usize, idx: u32) {
    let Some(e) = self.entry_mut(idx) else { return };
    let (prev, next) = std::mem::replace(&mut e.links[link], (NONE, NONE));
    if prev != NONE {
      if let Some(pe) = self.entry_mut(prev) {
        pe.links[link].1 = next;
      }
    } else {
      self.lists[list_idx].head = next;
    }
    if next != NONE {
      if let Some(ne) = self.entry_mut(next) {
        ne.links[link].0 = prev;
      }
    } else {
      self.lists[list_idx].tail = prev;
    }
  }
  fn push_state(&mut self, idx: u32, throttled: bool) {
    if let Some(e) = self.entry_mut(idx) {
      e.throttled = throttled;
    }
    self.push_list(usize::from(throttled), LINK_STATE, idx);
  }
  fn unlink_state(&mut self, idx: u32) {
    let Some(e) = self.entry_mut(idx) else { return };
    let list_idx = usize::from(e.throttled);
    self.unlink_list(list_idx, LINK_STATE, idx);
  }
  fn push_exp(&mut self, idx: u32) {
    let was_empty = self.lists[LIST_EXP].head == NONE;
    self.push_list(LIST_EXP, LINK_EXP, idx);
    if was_empty {
      self.sync_head_exp();
    }
  }
  fn unlink_exp(&mut self, idx: u32) {
    let was_head = self.lists[LIST_EXP].head == idx;
    self.unlink_list(LIST_EXP, LINK_EXP, idx);
    if was_head {
      self.sync_head_exp();
    }
  }
  fn remove_slot(&mut self, idx: u32) {
    self.unlink_state(idx);
    self.unlink_exp(idx);
    let old = std::mem::replace(&mut self.slots[idx as usize], Slot::Free { next: self.free_head });
    self.free_head = idx;
    if let Slot::Occupied(entry) = old {
      self.table_remove(entry.hash, idx);
      self.len = self.len.saturating_sub(1);
    }
  }
  #[inline]
  fn pop_expired(&mut self, now: Instant, limit: usize) -> usize {
    if self.head_exp.is_none_or(|e| now < e) {
      return 0;
    }
    let mut popped = 0;
    while popped < limit {
      let idx = self.lists[LIST_EXP].head;
      if idx == NONE {
        break;
      }
      let Some(Slot::Occupied(e)) = self.slots.get(idx as usize) else { break };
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
    if let Some(e) = self.entry_mut(idx) {
      e.count = cnt;
      e.exp = exp;
    }
    self.push_state(idx, throttled);
    self.push_exp(idx);
    RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(cnt), reset_secs: exp.saturating_duration_since(now).as_secs().max(1) }
  }
  fn insert_new(&mut self, hash: u64, key: K, now: Instant, max: u64, win: Duration) -> RateLimitResult {
    let (exp, allowed) = (now + win, max > 0);
    let cnt = u64::from(allowed);
    let throttled = cnt >= max;
    let entry = Entry { hash, count: cnt, exp, throttled, links: [(NONE, NONE); 2], key };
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
    self.table_insert(hash, idx);
    self.len += 1;
    self.push_state(idx, throttled);
    self.push_exp(idx);
    RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(cnt), reset_secs: exp.saturating_duration_since(now).as_secs().max(1) }
  }
  #[inline]
  fn replace_slot(&mut self, idx: u32, hash: u64, key: K, now: Instant, max: u64, win: Duration) -> RateLimitResult {
    self.unlink_state(idx);
    self.unlink_exp(idx);
    if let Some(Slot::Occupied(e)) = self.slots.get(idx as usize) {
      let old_hash = e.hash;
      self.table_remove(old_hash, idx);
    }
    let (exp, allowed) = (now + win, max > 0);
    let cnt = u64::from(allowed);
    let throttled = cnt >= max;
    self.slots[idx as usize] = Slot::Occupied(Entry { hash, count: cnt, exp, throttled, links: [(NONE, NONE); 2], key });
    self.table_insert_raw(hash, idx);
    self.push_state(idx, throttled);
    self.push_exp(idx);
    RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(cnt), reset_secs: exp.saturating_duration_since(now).as_secs().max(1) }
  }
  #[inline]
  fn check<L>(&mut self, hash: u64, lookup: L, now: Instant, max: u64, win: Duration) -> RateLimitResult
  where
    L: RateLimitLookup<K>,
    K: Borrow<L::Key>,
  {
    self.pop_expired(now, MAX_EXPIRED_POPS_PER_CHECK);
    if let Some(idx) = self.table_find(hash, lookup.as_lookup())
      && let Some(e) = self.entry_mut(idx)
    {
      if now >= e.exp {
        return self.reset_slot(idx, now, max, win);
      }
      let allowed = e.count < max;
      e.count += u64::from(allowed);
      let became_throttled = allowed && e.count == max && !e.throttled;
      let res = RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(e.count), reset_secs: e.exp.saturating_duration_since(now).as_secs().max(1) };
      if became_throttled {
        self.unlink_state(idx);
        self.push_state(idx, true);
      }
      return res;
    }
    if self.len >= self.cap && self.pop_expired(now, 1) == 0 {
      let victim = if self.lists[LIST_ACTIVE].head != NONE { self.lists[LIST_ACTIVE].head } else { self.lists[LIST_THROTTLED].head };
      if victim != NONE {
        return self.replace_slot(victim, hash, lookup.into_owned_key(), now, max, win);
      }
    }
    self.insert_new(hash, lookup.into_owned_key(), now, max, win)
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
    let shards = std::array::from_fn(|i| Mutex::new(Shard::new((t / SHARDS + usize::from(i < t % SHARDS)).max(1))));
    Self { max: cfg.max, window: Duration::from_millis(cfg.window_ms.max(1)), hasher: FastBuildHasher::new(), shards }
  }
  #[inline]
  pub fn check_at<L>(&self, key: L, now: Instant) -> RateLimitResult
  where
    L: RateLimitLookup<K>,
    K: Borrow<L::Key>,
  {
    if self.max == 0 {
      return RateLimitResult { allowed: false, limit: 0, remaining: 0, reset_secs: self.window.as_secs().max(1) };
    }
    let mut hash = self.hasher.hash_one(key.as_lookup());
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    let i = (hash as usize) & (SHARDS - 1);
    lock(&self.shards[i]).check(hash, key, now, self.max, self.window)
  }
  #[inline]
  pub fn check<L>(&self, key: L) -> RateLimitResult
  where
    L: RateLimitLookup<K>,
    K: Borrow<L::Key>,
  {
    self.check_at(key, Instant::now())
  }
}
#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn u64_header_value(n: u64) -> ntex::http::header::HeaderValue {
  use ntex::http::header::HeaderValue;
  const SMALL: [HeaderValue; 65] = [
    HeaderValue::from_static("0"),
    HeaderValue::from_static("1"),
    HeaderValue::from_static("2"),
    HeaderValue::from_static("3"),
    HeaderValue::from_static("4"),
    HeaderValue::from_static("5"),
    HeaderValue::from_static("6"),
    HeaderValue::from_static("7"),
    HeaderValue::from_static("8"),
    HeaderValue::from_static("9"),
    HeaderValue::from_static("10"),
    HeaderValue::from_static("11"),
    HeaderValue::from_static("12"),
    HeaderValue::from_static("13"),
    HeaderValue::from_static("14"),
    HeaderValue::from_static("15"),
    HeaderValue::from_static("16"),
    HeaderValue::from_static("17"),
    HeaderValue::from_static("18"),
    HeaderValue::from_static("19"),
    HeaderValue::from_static("20"),
    HeaderValue::from_static("21"),
    HeaderValue::from_static("22"),
    HeaderValue::from_static("23"),
    HeaderValue::from_static("24"),
    HeaderValue::from_static("25"),
    HeaderValue::from_static("26"),
    HeaderValue::from_static("27"),
    HeaderValue::from_static("28"),
    HeaderValue::from_static("29"),
    HeaderValue::from_static("30"),
    HeaderValue::from_static("31"),
    HeaderValue::from_static("32"),
    HeaderValue::from_static("33"),
    HeaderValue::from_static("34"),
    HeaderValue::from_static("35"),
    HeaderValue::from_static("36"),
    HeaderValue::from_static("37"),
    HeaderValue::from_static("38"),
    HeaderValue::from_static("39"),
    HeaderValue::from_static("40"),
    HeaderValue::from_static("41"),
    HeaderValue::from_static("42"),
    HeaderValue::from_static("43"),
    HeaderValue::from_static("44"),
    HeaderValue::from_static("45"),
    HeaderValue::from_static("46"),
    HeaderValue::from_static("47"),
    HeaderValue::from_static("48"),
    HeaderValue::from_static("49"),
    HeaderValue::from_static("50"),
    HeaderValue::from_static("51"),
    HeaderValue::from_static("52"),
    HeaderValue::from_static("53"),
    HeaderValue::from_static("54"),
    HeaderValue::from_static("55"),
    HeaderValue::from_static("56"),
    HeaderValue::from_static("57"),
    HeaderValue::from_static("58"),
    HeaderValue::from_static("59"),
    HeaderValue::from_static("60"),
    HeaderValue::from_static("61"),
    HeaderValue::from_static("62"),
    HeaderValue::from_static("63"),
    HeaderValue::from_static("64"),
  ];
  if let Some(v) = SMALL.get(n as usize) {
    return v.clone();
  }
  let mut buf = [0u8; 20];
  HeaderValue::from_bytes(crate::fmt_u64(n, &mut buf)).unwrap_or_else(|_| HeaderValue::from_static("0"))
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
        let rem_val = u64_header_value(r.remaining);
        let rst_val = u64_header_value(r.reset_secs);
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

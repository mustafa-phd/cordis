use crate::{fiber::Disposable, reflect::RealmId};
use futures_util::{
  FutureExt,
  future::{BoxFuture, Either, ready},
};
use serde::{Deserialize, Serialize};
use std::{
  any::Any,
  borrow::Borrow,
  collections::{HashMap, HashSet, hash_map::RandomState},
  fmt,
  future::Future,
  hash::{BuildHasher, Hash, Hasher},
  panic::AssertUnwindSafe,
  sync::{
    Arc, LazyLock, Mutex, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  time::Duration,
};
use tokio::sync::{oneshot, watch};

use lock::lock;

macro_rules! impl_default_new { ($($ty:ty),+ $(,)?) => { $(impl Default for $ty { fn default() -> Self { Self::new() } })+ }; }
macro_rules! impl_from { ($($src:ty => $dst:ty: |$v:ident| $body:expr;)+) => { $(impl From<$src> for $dst { fn from($v: $src) -> Self { $body } })+ }; }
macro_rules! impl_debug { ($($ty:ty: |$s:ident, $f:ident| $body:expr;)+) => { $(impl fmt::Debug for $ty { fn fmt(&self, $f: &mut fmt::Formatter<'_>) -> fmt::Result { let $s = self; $body } })+ }; }

#[doc(hidden)]
pub mod chain {
  const NIL: u32 = u32::MAX;
  #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
  pub struct Key {
    index: u32,
    version: u32,
  }
  impl Key {
    pub const NONE_RAW: u64 = u64::MAX;
    #[inline]
    pub const fn to_u64(self) -> u64 {
      ((self.version as u64) << 32) | (self.index as u64)
    }
    #[inline]
    pub const fn from_u64(raw: u64) -> Option<Self> {
      if raw as u32 == NIL { None } else { Some(Self { index: raw as u32, version: (raw >> 32) as u32 }) }
    }
  }
  struct Node<T> {
    version: u32,
    prev: u32,
    next: u32,
    value: Option<T>,
  }
  pub struct Chain<T> {
    nodes: Vec<Node<T>>,
    free: u32,
    head: u32,
    tail: u32,
    len: usize,
  }
  impl<T> Default for Chain<T> {
    fn default() -> Self {
      Self::new()
    }
  }
  impl<'a, T> IntoIterator for &'a Chain<T> {
    type Item = (Key, &'a T);
    type IntoIter = Iter<'a, T>;
    fn into_iter(self) -> Iter<'a, T> {
      self.iter()
    }
  }
  impl<T> Chain<T> {
    pub const fn new() -> Self {
      Self { nodes: Vec::new(), free: NIL, head: NIL, tail: NIL, len: 0 }
    }
    pub fn len(&self) -> usize {
      self.len
    }
    pub fn is_empty(&self) -> bool {
      self.len == 0
    }
    pub fn slot_count(&self) -> usize {
      self.nodes.len()
    }
    pub fn get(&self, key: Key) -> Option<&T> {
      self.nodes.get(key.index as usize).filter(|n| n.version == key.version)?.value.as_ref()
    }
    pub fn iter(&self) -> Iter<'_, T> {
      Iter { chain: self, next: self.head }
    }
    pub fn get_mut(&mut self, key: Key) -> Option<&mut T> {
      self.nodes.get_mut(key.index as usize).filter(|n| n.version == key.version)?.value.as_mut()
    }
    pub(super) fn clear(&mut self) {
      self.nodes.clear();
      (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0);
    }
    pub fn pop_front(&mut self) -> Option<T> {
      self.pop_end(self.head)
    }
    pub fn pop_back(&mut self) -> Option<T> {
      self.pop_end(self.tail)
    }
    pub fn push_back(&mut self, value: T) -> Key {
      self.push_end(value, true)
    }
    pub fn push_front(&mut self, value: T) -> Key {
      self.push_end(value, false)
    }
    pub fn drain_values(&mut self) -> Vec<T> {
      (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0);
      self.nodes.drain(..).filter_map(|n| n.value).collect()
    }
    fn pop_end(&mut self, idx: u32) -> Option<T> {
      (idx != NIL).then(|| Key { index: idx, version: self.nodes[idx as usize].version }).and_then(|k| self.remove(k))
    }
    pub(super) fn pop_front_keyed(&mut self) -> Option<(Key, T)> {
      let k = (self.head != NIL).then(|| Key { index: self.head, version: self.nodes[self.head as usize].version })?;
      self.remove(k).map(|v| (k, v))
    }
    fn push_end(&mut self, value: T, back: bool) -> Key {
      let idx = self.allocate(value);
      self.link(idx, back);
      Key { index: idx, version: self.nodes[idx as usize].version }
    }
    pub fn move_to_back(&mut self, key: Key) {
      if self.tail != key.index && self.nodes.get(key.index as usize).is_some_and(|n| n.version == key.version && n.value.is_some()) {
        self.unlink(key.index);
        self.link(key.index, true);
      }
    }
    pub fn push_back_with(&mut self, f: impl FnOnce(Key) -> T) -> Key {
      let key = if self.free != NIL { Key { index: self.free, version: self.nodes[self.free as usize].version } } else { Key { index: u32::try_from(self.nodes.len()).unwrap_or(NIL), version: 0 } };
      let val = f(key);
      self.push_end(val, true)
    }
    fn link(&mut self, idx: u32, back: bool) {
      let end = if back { self.tail } else { self.head };
      let n = &mut self.nodes[idx as usize];
      (n.prev, n.next) = if back { (end, NIL) } else { (NIL, end) };
      *(if back { &mut self.tail } else { &mut self.head }) = idx;
      match (back, end == NIL) {
        (true, true) => self.head = idx,
        (true, false) => self.nodes[end as usize].next = idx,
        (false, true) => self.tail = idx,
        (false, false) => self.nodes[end as usize].prev = idx,
      }
    }
    fn unlink(&mut self, idx: u32) {
      let (p, n) = (self.nodes[idx as usize].prev, self.nodes[idx as usize].next);
      if p == NIL {
        self.head = n;
      } else {
        self.nodes[p as usize].next = n;
      };
      if n == NIL {
        self.tail = p;
      } else {
        self.nodes[n as usize].prev = p;
      }
    }
    fn allocate(&mut self, value: T) -> u32 {
      self.len += 1;
      if self.free != NIL {
        let idx = self.free;
        let n = &mut self.nodes[idx as usize];
        (self.free, n.value) = (n.next, Some(value));
        return idx;
      }
      let idx = u32::try_from(self.nodes.len()).unwrap_or(NIL);
      assert!(idx != NIL, "a chain holds fewer than u32::MAX values");
      self.nodes.push(Node { version: 0, prev: NIL, next: NIL, value: Some(value) });
      idx
    }
    pub fn remove(&mut self, key: Key) -> Option<T> {
      let value = self.nodes.get_mut(key.index as usize).filter(|n| n.version == key.version)?.value.take()?;
      self.unlink(key.index);
      let n = &mut self.nodes[key.index as usize];
      (n.version, n.prev, n.next, self.free) = (n.version.wrapping_add(1), NIL, self.free, key.index);
      self.len -= 1;
      Some(value)
    }
  }
  pub struct Iter<'a, T> {
    chain: &'a Chain<T>,
    next: u32,
  }
  impl<'a, T> Iterator for Iter<'a, T> {
    type Item = (Key, &'a T);
    fn next(&mut self) -> Option<Self::Item> {
      let idx = (self.next != NIL).then_some(self.next)?;
      let n = &self.chain.nodes[idx as usize];
      self.next = n.next;
      n.value.as_ref().map(|v| (Key { index: idx, version: n.version }, v))
    }
  }
}

pub mod lock {
  use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
  macro_rules! unpoison { ($($f:ident($arg:ident: $in:ty) -> $out:ty => $m:ident);+ $(;)?) => { $(#[inline] pub fn $f<T>($arg: $in) -> $out { $arg.$m().unwrap_or_else(PoisonError::into_inner) })+ }; }
  unpoison!(lock(m: &Mutex<T>) -> MutexGuard<'_, T> => lock; into_inner(m: Mutex<T>) -> T => into_inner; read(l: &RwLock<T>) -> RwLockReadGuard<'_, T> => read; write(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> => write;);
}

#[inline]
pub fn now_epoch_ms() -> u64 {
  std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
pub const fn civil_from_days(z: i64) -> (i64, u8, u8) {
  let z = z + 719_468;
  let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
  let doe = (z - era * 146_097) as u64;
  let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let (d, m) = ((doy - (153 * mp + 2) / 5 + 1) as u8, (if mp < 10 { mp + 3 } else { mp - 9 }) as u8);
  (yoe as i64 + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateError {
  pub event: String,
  pub errors: Vec<String>,
  pub message: String,
}
impl AggregateError {
  pub fn new(event: impl Into<String>, errors: Vec<String>) -> Self {
    let event = event.into();
    Self { message: format!("one or more listeners of event \"{event}\" failed"), event, errors }
  }
}
impl fmt::Display for AggregateError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.message)?;
    if !self.errors.is_empty() {
      f.write_str(":")?;
      for err in &self.errors {
        write!(f, "\n  - {err}")?;
      }
    }
    Ok(())
  }
}
impl std::error::Error for AggregateError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoreError {
  NotRunning,
  Disposed,
  Pending(Vec<String>),
  AsyncDisposalRequired,
  StaleContext { expected: u64, actual: u64 },
  Timeout { component: Option<String>, phase: String, timeout_ms: Option<u64> },
  CircularDependency { component: Option<String>, cycle: Vec<String> },
  NotInjected(String),
  InactiveContext(String),
  NotProvided(String),
  CannotSetWithoutProvide(String),
  CannotSetInMultipleFibers(String),
  AlreadyRegistered { service: String, owner: String },
  TypeMismatch { service: String, expected: String },
  Aggregate(AggregateError),
  Aborted,
  Panic(String),
  Custom(String),
}
impl CoreError {
  pub fn aborted() -> Self {
    Self::Aborted
  }
  pub fn custom(msg: impl Into<String>) -> Self {
    Self::Custom(msg.into())
  }
  pub fn from_panic(payload: Box<dyn Any + Send>, ctx: &str) -> Self {
    let d = payload.downcast_ref::<&str>().map(|s| (*s).to_owned()).or_else(|| payload.downcast_ref::<String>().cloned()).unwrap_or_else(|| "non-string panic payload".to_owned());
    Self::Panic(format!("{ctx} panicked: {d}"))
  }
  pub(super) fn with_fiber(self, name: &str) -> Self {
    match self {
      Self::Custom(m) if !m.contains(" (at ") => Self::Custom(format!("{m} (at {name})")),
      other => other,
    }
  }
}
impl fmt::Display for CoreError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::NotRunning => f.write_str("fiber is not running"),
      Self::Disposed => f.write_str("fiber has been disposed"),
      Self::Pending(m) if m.is_empty() => f.write_str("fiber is pending"),
      Self::Pending(m) => write!(f, "fiber is pending: missing {}", m.join(", ")),
      Self::AsyncDisposalRequired => f.write_str("async disposal required: call dispose().await instead of dispose_sync()"),
      Self::StaleContext { expected, actual } => write!(f, "stale context: fiber is at generation {expected}, but context has generation {actual}"),
      Self::Timeout { component, phase, timeout_ms } => {
        match component.as_deref().filter(|n| !n.is_empty()) {
          Some(n) => write!(f, "fiber <{n}> {phase} timed out")?,
          None => write!(f, "fiber {phase} timed out")?,
        }
        if let Some(ms) = timeout_ms {
          write!(f, " after {ms}ms")?;
        }
        Ok(())
      }
      Self::CircularDependency { component, cycle } => {
        match component.as_deref().filter(|n| !n.is_empty()) {
          Some(n) => write!(f, "circular dependency detected for fiber <{n}>")?,
          None => f.write_str("circular dependency detected")?,
        }
        if !cycle.is_empty() {
          write!(f, ": {}", cycle.join(" -> "))?;
        }
        Ok(())
      }
      Self::NotInjected(s) => write!(f, "cannot get property \"{s}\" without inject"),
      Self::InactiveContext(s) => write!(f, "cannot get required service \"{s}\" in inactive context"),
      Self::NotProvided(s) => write!(f, "service \"{s}\" is not provided"),
      Self::CannotSetWithoutProvide(s) => write!(f, "cannot set property \"{s}\" without provide"),
      Self::CannotSetInMultipleFibers(s) => write!(f, "cannot set property \"{s}\" in multiple fibers"),
      Self::AlreadyRegistered { service, owner } => write!(f, "service \"{service}\" has been registered at <{owner}>"),
      Self::TypeMismatch { service, expected } => write!(f, "service \"{service}\" does not match expected type `{expected}`"),
      Self::Aggregate(e) => e.fmt(f),
      Self::Aborted => f.write_str("operation aborted"),
      Self::Panic(m) | Self::Custom(m) => f.write_str(m),
    }
  }
}
impl std::error::Error for CoreError {}
impl_from! { AggregateError => CoreError: |v| Self::Aggregate(v); String => CoreError: |v| Self::Custom(v); &str => CoreError: |v| Self::Custom(v.to_owned()); }

const LRU_NIL: u64 = chain::Key::NONE_RAW;
const LRU_TOMBSTONE: u64 = u64::MAX - 1;

struct LruEntry<K, V> {
  hash: u64,
  key: K,
  val: V,
}
pub struct LruCache<K, V> {
  cap: usize,
  hasher: FastBuildHasher,
  slots: Vec<u64>,
  chain: chain::Chain<LruEntry<K, V>>,
  tombstones: usize,
}
impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
  pub fn with_capacity(cap: usize) -> Self {
    let sc = if cap == 0 { 0 } else { (cap.min(64) * 2).next_power_of_two().max(8) };
    Self { cap, hasher: FastBuildHasher::default(), slots: vec![LRU_NIL; sc], chain: chain::Chain::new(), tombstones: 0 }
  }
  pub fn len(&self) -> usize {
    self.chain.len()
  }
  pub fn is_empty(&self) -> bool {
    self.chain.is_empty()
  }
  #[doc(hidden)]
  pub fn slab_len(&self) -> usize {
    self.chain.slot_count()
  }
  #[inline]
  fn find_slot<Q: ?Sized + Eq + Hash>(&self, k: &Q, hash: u64) -> Option<(usize, chain::Key)>
  where
    K: Borrow<Q>,
  {
    let mask = self.slots.len().checked_sub(1)?;
    let mut pos = (hash as usize) & mask;
    loop {
      let raw = self.slots[pos];
      if raw == LRU_NIL {
        return None;
      } else if raw != LRU_TOMBSTONE
        && let Some(key) = chain::Key::from_u64(raw)
        && let Some(e) = self.chain.get(key)
        && e.hash == hash
        && e.key.borrow() == k
      {
        return Some((pos, key));
      }
      pos = (pos + 1) & mask;
    }
  }
  #[inline]
  fn probe_slot(&self, hash: u64, pred: impl Fn(u64) -> bool) -> usize {
    let (mask, mut pos) = (self.slots.len() - 1, (hash as usize) & (self.slots.len() - 1));
    while !pred(self.slots[pos]) {
      pos = (pos + 1) & mask;
    }
    pos
  }
  pub fn clear(&mut self) {
    self.slots.fill(LRU_NIL);
    self.chain.clear();
    self.tombstones = 0;
  }
  pub fn drain_all(&mut self) -> Vec<V> {
    self.slots.fill(LRU_NIL);
    self.tombstones = 0;
    self.chain.drain_values().into_iter().map(|e| e.val).collect()
  }
  fn rehash(&mut self, new_cap: usize) {
    let new_cap = new_cap.next_power_of_two().max(8);
    let (mask, mut slots) = (new_cap - 1, vec![LRU_NIL; new_cap]);
    for (key, e) in self.chain.iter() {
      let mut pos = (e.hash as usize) & mask;
      while slots[pos] != LRU_NIL {
        pos = (pos + 1) & mask;
      }
      slots[pos] = key.to_u64();
    }
    (self.slots, self.tombstones) = (slots, 0);
  }
  fn ensure_slot_capacity(&mut self) -> bool {
    let t = if self.slots.is_empty() {
      Some((self.cap.min(64) * 2).max(8))
    } else if (self.chain.len() + self.tombstones + 1) * 4 >= self.slots.len() * 3 {
      Some(if (self.chain.len() + 1) * 2 >= self.slots.len() { self.slots.len() * 2 } else { self.slots.len() })
    } else {
      None
    };
    t.is_some_and(|t| {
      self.rehash(t);
      true
    })
  }
  #[inline]
  fn touch<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<chain::Key>
  where
    K: Borrow<Q>,
  {
    let (_, key) = self.find_slot(k, self.hasher.hash_one(k))?;
    self.chain.move_to_back(key);
    Some(key)
  }
  #[inline]
  pub fn get<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    let key = self.touch(k)?;
    self.chain.get(key).map(|e| &e.val)
  }
  #[inline]
  pub fn get_mut<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    let key = self.touch(k)?;
    self.chain.get_mut(key).map(|e| &mut e.val)
  }
  pub fn remove<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    let (pos, key) = self.find_slot(k, self.hasher.hash_one(k))?;
    (self.slots[pos], self.tombstones) = (LRU_TOMBSTONE, self.tombstones + 1);
    self.chain.remove(key).map(|e| e.val)
  }
  pub fn insert(&mut self, k: K, v: V) -> Option<V> {
    if self.cap == 0 {
      return None;
    }
    let hash = self.hasher.hash_one(&k);
    if let Some((_, key)) = self.find_slot(&k, hash) {
      self.chain.move_to_back(key);
      return self.chain.get_mut(key).map(|e| std::mem::replace(&mut e.val, v));
    }
    let evicted = (self.chain.len() >= self.cap).then(|| self.chain.pop_front_keyed()).flatten().map(|(ok, old)| {
      let raw = ok.to_u64();
      let pos = self.probe_slot(old.hash, |sl| sl == raw || sl == LRU_NIL);
      if self.slots[pos] == raw {
        self.slots[pos] = LRU_TOMBSTONE;
        self.tombstones += 1;
      }
      old.val
    });
    let key = self.chain.push_back(LruEntry { hash, key: k, val: v });
    if !self.ensure_slot_capacity() {
      let pos = self.probe_slot(hash, |sl| sl == LRU_NIL || sl == LRU_TOMBSTONE);
      if self.slots[pos] == LRU_TOMBSTONE {
        self.tombstones -= 1;
      }
      self.slots[pos] = key.to_u64();
    }
    evicted
  }
}

pub(super) type AnyArc = Arc<dyn Any + Send + Sync>;
pub(super) type Deadline = Option<(Duration, tokio::time::Instant)>;
type AbortListener = Box<dyn FnOnce(&str) + Send>;

static UNIT_ARC: LazyLock<AnyArc> = LazyLock::new(|| Arc::new(()));
static HASH_SEED: LazyLock<u64> = LazyLock::new(|| RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15_u64));
pub(super) struct DropGuard<F: FnOnce()>(pub(super) Option<F>);
impl<F: FnOnce()> Drop for DropGuard<F> {
  fn drop(&mut self) {
    if let Some(f) = self.0.take() {
      f();
    }
  }
}
pub(super) enum PollStep<T> {
  Ready(T),
  Pending(BoxFuture<'static, T>),
}

#[cold]
#[inline(never)]
fn box_pending_catch<O: Send + 'static, R: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, fut: std::pin::Pin<Box<Fut>>, map: impl FnOnce(O) -> R + Send + 'static,
) -> PollStep<Result<R, CoreError>> {
  PollStep::Pending(Box::pin(async move { AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, name))).map(map) }))
}

#[inline]
fn poll_async_map<O: Send + 'static, R: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, cx: &mut std::task::Context<'_>, f: impl FnOnce() -> Fut, map: impl FnOnce(O) -> R + Send + 'static,
) -> PollStep<Result<R, CoreError>> {
  match std::panic::catch_unwind(AssertUnwindSafe(|| {
    let mut fut = Box::pin(f());
    match fut.as_mut().poll(cx) {
      std::task::Poll::Ready(res) => PollStep::Ready(res.map(map)),
      std::task::Poll::Pending => box_pending_catch(name, fut, map),
    }
  })) {
    Ok(step) => step,
    Err(p) => PollStep::Ready(Err(CoreError::from_panic(p, name))),
  }
}

#[inline]
pub(super) fn poll_async_call<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, cx: &mut std::task::Context<'_>, f: impl FnOnce() -> Fut,
) -> PollStep<Result<O, CoreError>> {
  poll_async_map(name, cx, f, std::convert::identity)
}

#[inline]
pub(super) fn poll_async_unit<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, cx: &mut std::task::Context<'_>, f: impl FnOnce() -> Fut,
) -> PollStep<Result<(), CoreError>> {
  poll_async_map(name, cx, f, |_| ())
}

#[inline]
pub(super) fn await_poll_step<T>(f: impl FnOnce(&mut std::task::Context<'_>) -> PollStep<T>) -> impl Future<Output = T> {
  let mut init = Some(f);
  let mut pending: Option<BoxFuture<'static, T>> = None;
  std::future::poll_fn(move |cx| {
    if let Some(fut) = &mut pending {
      return fut.as_mut().poll(cx);
    }
    if let Some(f) = init.take() {
      match f(cx) {
        PollStep::Ready(v) => return std::task::Poll::Ready(v),
        PollStep::Pending(fut) => {
          pending = Some(fut);
          return std::task::Poll::Pending;
        }
      }
    }
    std::task::Poll::Pending
  })
}

#[inline]
pub(super) fn unit_arc() -> AnyArc {
  Arc::clone(&UNIT_ARC)
}
#[inline]
pub(super) fn hash_seed() -> u64 {
  *HASH_SEED
}
pub(super) fn catch_sync<T>(ctx: &str, f: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
  std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| Err(CoreError::from_panic(p, ctx)))
}
#[inline]
fn catch_async_map<O: Send + 'static, R: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, f: impl FnOnce() -> Fut, map: impl FnOnce(O) -> R + Send + 'static,
) -> BoxFuture<'static, Result<R, CoreError>> {
  match catch_sync(name, || Ok(f())) {
    Ok(fut) => Box::pin(async move { AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, name))).map(map) }),
    Err(e) => Box::pin(ready(Err(e))),
  }
}
pub(super) fn catch_async_call<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, f: impl FnOnce() -> Fut,
) -> BoxFuture<'static, Result<O, CoreError>> {
  catch_async_map(name, f, std::convert::identity)
}
pub(super) fn append_u64(base: &[u64], id: u64) -> Arc<[u64]> {
  base.iter().copied().chain([id]).collect()
}
pub(super) fn start_deadline(d: Option<Duration>) -> Deadline {
  d.filter(|d| !d.is_zero()).and_then(|d| tokio::runtime::Handle::try_current().ok().map(|_| (d, tokio::time::Instant::now() + d)))
}
pub(super) fn finish_agg<T>(event: &str, ok: T, errors: Vec<String>) -> Result<T, AggregateError> {
  if errors.is_empty() { Ok(ok) } else { Err(AggregateError::new(event, errors)) }
}
pub(super) fn into_any_arc<C: Any + Send + Sync + 'static>(config: C) -> AnyArc {
  let mut opt = Some(config);
  if let Some(a) = (&mut opt as &mut dyn Any).downcast_mut::<Option<AnyArc>>()
    && let Some(arc) = a.take()
  {
    return arc;
  }
  opt.map_or_else(unit_arc, |c| Arc::new(c))
}
pub(super) async fn catch_async_res<T, Fut: Future<Output = Result<T, CoreError>>>(ctx: &str, f: impl FnOnce() -> Fut) -> Result<T, CoreError> {
  match std::panic::catch_unwind(AssertUnwindSafe(f)) {
    Ok(fut) => AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, ctx))),
    Err(p) => Err(CoreError::from_panic(p, ctx)),
  }
}
pub async fn sleep_ms(ms: u64) {
  tokio::time::sleep(Duration::from_millis(ms)).await;
}
pub(super) async fn run_before<F: Future>(deadline: Deadline, fut: F) -> Result<F::Output, Duration> {
  match deadline {
    Some((total, at)) => tokio::time::timeout_at(at, fut).await.map_err(|_| total),
    None => Ok(fut.await),
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastBuildHasher(pub(super) u64);
impl FastBuildHasher {
  #[inline]
  pub fn new() -> Self {
    Self(RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15_u64))
  }
}
impl Default for FastBuildHasher {
  #[inline]
  fn default() -> Self {
    Self(hash_seed())
  }
}
const FAST_HASH_K: u64 = 0x517c_c1b7_2722_0a95;
#[inline]
const fn hash_mix(h: u64, v: u64) -> u64 {
  (h.rotate_left(5) ^ v).wrapping_mul(FAST_HASH_K)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastHasher(u64);
impl Default for FastHasher {
  #[inline]
  fn default() -> Self {
    Self(hash_seed())
  }
}
macro_rules! fast_hash_ints { ($($m:ident($ty:ty));+ $(;)?) => { $(#[inline] fn $m(&mut self, i: $ty) { self.0 = hash_mix(self.0, i as u64); })+ }; }
impl Hasher for FastHasher {
  #[inline]
  fn finish(&self) -> u64 {
    self.0
  }
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    let (mut h, (chunks, rem)) = (self.0, bytes.as_chunks::<8>());
    for &c in chunks {
      h = hash_mix(h, u64::from_ne_bytes(c));
    }
    if !rem.is_empty() {
      let mut buf = [0u8; 8];
      buf[..rem.len()].copy_from_slice(rem);
      h = hash_mix(h, u64::from_ne_bytes(buf));
    }
    self.0 = h;
  }
  fast_hash_ints!(write_u8(u8); write_u16(u16); write_u32(u32); write_u64(u64); write_usize(usize));
  #[inline]
  fn write_u128(&mut self, i: u128) {
    self.write_u64(i as u64);
    self.write_u64((i >> 64) as u64);
  }
}
impl BuildHasher for FastBuildHasher {
  type Hasher = FastHasher;
  #[inline]
  fn build_hasher(&self) -> FastHasher {
    FastHasher(self.0)
  }
}
pub type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;
pub type FastSet<K> = HashSet<K, FastBuildHasher>;

#[repr(align(64))]
#[derive(Default)]
pub(super) struct CachePadded<T>(pub(super) T);
impl<T> std::ops::Deref for CachePadded<T> {
  type Target = T;
  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.0
  }
}
impl<T> std::ops::DerefMut for CachePadded<T> {
  #[inline]
  fn deref_mut(&mut self) -> &mut Self::Target {
    &mut self.0
  }
}

#[inline]
pub(super) const fn hash_str_const(s: &str) -> u64 {
  let b = s.as_bytes();
  let (mut h, mut i) = (0xcbf2_9ce4_8422_2325_u64, 0);
  while i + 8 <= b.len() {
    h = hash_mix(h, u64::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3], b[i + 4], b[i + 5], b[i + 6], b[i + 7]]));
    i += 8;
  }
  let (mut tail, mut shift) = (0u64, 0);
  while i < b.len() {
    tail |= (b[i] as u64) << shift;
    shift += 8;
    i += 1;
  }
  if shift > 0 {
    h = hash_mix(h, tail);
  }
  hash_mix(h, b.len() as u64)
}

#[inline]
pub(super) const fn pack_short_name(s: &str) -> Option<(u8, [u64; 3])> {
  let b = s.as_bytes();
  if b.len() > 24 {
    return None;
  }
  let (mut words, mut i) = ([0u64; 3], 0);
  while i < b.len() {
    words[i >> 3] |= (b[i] as u64) << ((i & 7) << 3);
    i += 1;
  }
  Some((b.len() as u8, words))
}

pub(super) type EffectLabel = InlineStr;

#[derive(Clone)]
pub(super) enum InlineStr {
  Borrowed(&'static str),
  Inline { len: u8, buf: [u8; 23] },
  Shared(Arc<str>),
}
impl InlineStr {
  #[inline]
  pub(super) fn from_str(s: &str) -> Self {
    let b = s.as_bytes();
    if b.len() <= 23 {
      let mut buf = [0u8; 23];
      buf[..b.len()].copy_from_slice(b);
      Self::Inline { len: b.len() as u8, buf }
    } else {
      Self::Shared(Arc::from(s))
    }
  }
  #[inline(always)]
  pub(super) fn as_str(&self) -> &str {
    match self {
      Self::Borrowed(x) => x,
      Self::Inline { len, buf } => std::str::from_utf8(&buf[..usize::from(*len)]).unwrap_or(""),
      Self::Shared(x) => x,
    }
  }
}
impl_debug! { InlineStr: |s, f| s.as_str().fmt(f); }
impl Borrow<str> for InlineStr {
  #[inline]
  fn borrow(&self) -> &str {
    self.as_str()
  }
}
impl PartialEq for InlineStr {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.as_str() == other.as_str()
  }
}
impl Eq for InlineStr {}
impl Hash for InlineStr {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.as_str().hash(state);
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum IdPath<const N: usize = 4> {
  Inline { len: u8, ids: [u64; N] },
  Deep(Arc<[u64]>),
}
impl<const N: usize> Default for IdPath<N> {
  #[inline]
  fn default() -> Self {
    Self::Inline { len: 0, ids: [0; N] }
  }
}
impl<const N: usize> IdPath<N> {
  #[inline]
  pub(super) fn single(id: u64) -> Self {
    let mut ids = [0u64; N];
    if N > 0 {
      ids[0] = id;
      Self::Inline { len: 1, ids }
    } else {
      Self::Deep(Arc::from([id]))
    }
  }
  #[inline(always)]
  pub(super) fn is_empty(&self) -> bool {
    matches!(self, Self::Inline { len: 0, .. })
  }
  #[inline(always)]
  pub(super) fn as_slice(&self) -> &[u64] {
    match self {
      Self::Inline { len, ids } => &ids[..usize::from(*len)],
      Self::Deep(a) => a,
    }
  }
  #[inline]
  pub(super) fn push(&self, id: u64) -> Self {
    match self {
      Self::Inline { len, ids } if usize::from(*len) < N => {
        let mut next = *ids;
        next[usize::from(*len)] = id;
        Self::Inline { len: *len + 1, ids: next }
      }
      _ => Self::Deep(append_u64(self.as_slice(), id)),
    }
  }
}

pub(super) enum SmallBuf<T, const N: usize> {
  Inline { len: usize, buf: [T; N] },
  Heap(Vec<T>),
}
impl<T: Copy + Default, const N: usize> SmallBuf<T, N> {
  #[inline]
  pub(super) fn new() -> Self {
    Self::Inline { len: 0, buf: [T::default(); N] }
  }
  #[inline]
  pub(super) fn as_slice(&self) -> &[T] {
    match self {
      Self::Inline { len, buf } => &buf[..*len],
      Self::Heap(v) => v,
    }
  }
  #[inline]
  pub(super) fn push(&mut self, val: T) {
    match self {
      Self::Inline { len, buf } if *len < N => {
        buf[*len] = val;
        *len += 1;
      }
      Self::Inline { len, buf } => {
        let mut v = Vec::with_capacity((N * 2).max(4));
        v.extend_from_slice(&buf[..*len]);
        v.push(val);
        *self = Self::Heap(v);
      }
      Self::Heap(v) => v.push(val),
    }
  }
  #[inline]
  pub(super) fn pop(&mut self) -> Option<T> {
    match self {
      Self::Inline { len, buf } if *len > 0 => {
        *len -= 1;
        Some(buf[*len])
      }
      Self::Inline { .. } => None,
      Self::Heap(v) => v.pop(),
    }
  }
}

pub(super) struct SmallSet<T: Copy + Eq + Hash + Default, const N: usize> {
  inline: [T; N],
  len: usize,
  overflow: Option<FastSet<T>>,
}
impl<T: Copy + Eq + Hash + Default, const N: usize> SmallSet<T, N> {
  #[inline]
  pub(super) fn new() -> Self {
    Self { inline: [T::default(); N], len: 0, overflow: None }
  }
  #[inline]
  pub(super) fn insert(&mut self, val: T) -> bool {
    if let Some(set) = &mut self.overflow {
      set.insert(val)
    } else if self.inline[..self.len].contains(&val) {
      false
    } else if self.len < N {
      self.inline[self.len] = val;
      self.len += 1;
      true
    } else {
      let mut set = FastSet::with_capacity_and_hasher(N * 2, FastBuildHasher::default());
      set.extend(self.inline);
      let ok = set.insert(val);
      self.overflow = Some(set);
      ok
    }
  }
}

#[derive(Default)]
pub(super) enum OrderedIdSet<T> {
  #[default]
  Empty,
  One(u64, T),
  Many(chain::Chain<T>, FastMap<u64, chain::Key>),
}
impl<T: Clone> OrderedIdSet<T> {
  pub(super) fn is_empty(&self) -> bool {
    matches!(self, Self::Empty) || matches!(self, Self::Many(c, _) if c.is_empty())
  }
  pub(super) fn to_vec(&self) -> Vec<T> {
    match self {
      Self::Empty => Vec::new(),
      Self::One(_, v) => vec![v.clone()],
      Self::Many(c, _) => c.iter().map(|(_, v)| v.clone()).collect(),
    }
  }
  pub(super) fn add(&mut self, id: u64, val: T) {
    match self {
      Self::Empty => *self = Self::One(id, val),
      Self::One(eid, _) if *eid == id => {}
      Self::One(..) => {
        let Self::One(eid, e) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        let (mut c, mut m) = (chain::Chain::new(), FastMap::default());
        m.insert(eid, c.push_back(e));
        m.insert(id, c.push_back(val));
        *self = Self::Many(c, m);
      }
      Self::Many(c, m) => _ = m.entry(id).or_insert_with(|| c.push_back(val)),
    }
  }
  pub(super) fn remove(&mut self, id: u64) -> bool {
    match self {
      Self::Empty => true,
      Self::One(eid, _) if *eid == id => {
        *self = Self::Empty;
        true
      }
      Self::One(..) => false,
      Self::Many(c, m) => {
        if let Some(k) = m.remove(&id) {
          c.remove(k);
        }
        c.is_empty() && {
          *self = Self::Empty;
          true
        }
      }
    }
  }
}

enum OneOrManyIter<T, I> {
  One(Option<T>),
  Many(I),
}
impl<T, I: Iterator<Item = T>> Iterator for OneOrManyIter<T, I> {
  type Item = T;
  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    match self {
      Self::One(v) => v.take(),
      Self::Many(it) => it.next(),
    }
  }
}

pub(super) trait MapStore<K, V>: Sized {
  fn map_ref(&self) -> &FastMap<K, V>;
  fn map_mut(&mut self) -> &mut FastMap<K, V>;
  fn from_map(m: FastMap<K, V>) -> Self;
}
impl<K, V> MapStore<K, V> for FastMap<K, V> {
  #[inline(always)]
  fn map_ref(&self) -> &FastMap<K, V> {
    self
  }
  #[inline(always)]
  fn map_mut(&mut self) -> &mut FastMap<K, V> {
    self
  }
  #[inline]
  fn from_map(m: FastMap<K, V>) -> Self {
    m
  }
}
impl<K: Clone, V: Clone> MapStore<K, V> for Arc<FastMap<K, V>> {
  #[inline(always)]
  fn map_ref(&self) -> &FastMap<K, V> {
    self
  }
  #[inline]
  fn map_mut(&mut self) -> &mut FastMap<K, V> {
    Arc::make_mut(self)
  }
  #[inline]
  fn from_map(m: FastMap<K, V>) -> Self {
    Arc::new(m)
  }
}

#[derive(Clone, Default)]
pub(super) enum SingleOrMap<K, V, M = FastMap<K, V>> {
  #[default]
  Empty,
  Single(K, V),
  Map(M),
}
pub(super) type SmallArcMap<K, V> = SingleOrMap<K, V, Arc<FastMap<K, V>>>;

impl<K: Eq + Hash, V, M: MapStore<K, V>> SingleOrMap<K, V, M> {
  pub(super) fn is_empty(&self) -> bool {
    match self {
      Self::Empty => true,
      Self::Single(..) => false,
      Self::Map(m) => m.map_ref().is_empty(),
    }
  }
  #[inline(always)]
  pub(super) fn get<Q: ?Sized + Eq + Hash>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Single(k, v) => (k.borrow() == key).then_some(v),
      Self::Empty => None,
      Self::Map(m) => m.map_ref().get(key),
    }
  }
  #[inline]
  pub(super) fn get_key_value<Q: ?Sized + Eq + Hash>(&self, key: &Q) -> Option<(&K, &V)>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Single(k, v) => (k.borrow() == key).then_some((k, v)),
      Self::Empty => None,
      Self::Map(m) => m.map_ref().get_key_value(key),
    }
  }
  pub(super) fn for_each(&self, f: impl FnMut(&K, &V)) {
    let mut f = f;
    match self {
      Self::Empty => {}
      Self::Single(k, v) => f(k, v),
      Self::Map(m) => m.map_ref().iter().for_each(|(k, v)| f(k, v)),
    }
  }
  fn promote_to_map(&mut self) -> &mut FastMap<K, V> {
    if let Self::Single(k0, v0) = std::mem::replace(self, Self::Empty) {
      let mut m = FastMap::with_capacity_and_hasher(4, FastBuildHasher::default());
      m.insert(k0, v0);
      *self = Self::Map(M::from_map(m));
    }
    let Self::Map(m) = self else { unreachable!() };
    m.map_mut()
  }
  pub(super) fn insert(&mut self, key: K, val: V) -> Option<V> {
    match self {
      Self::Empty => {
        *self = Self::Single(key, val);
        None
      }
      Self::Single(k, v) if *k == key => Some(std::mem::replace(v, val)),
      Self::Single(..) => self.promote_to_map().insert(key, val),
      Self::Map(m) => m.map_mut().insert(key, val),
    }
  }
}
impl<K: Eq + Hash, V> SingleOrMap<K, V> {
  pub(super) fn values(&self) -> impl Iterator<Item = &V> {
    match self {
      Self::Empty => OneOrManyIter::One(None),
      Self::Single(_, v) => OneOrManyIter::One(Some(v)),
      Self::Map(m) => OneOrManyIter::Many(m.values()),
    }
  }
  pub(super) fn clear_keep_cap(&mut self) {
    match self {
      Self::Map(m) => m.clear(),
      _ => *self = Self::Empty,
    }
  }
  #[inline]
  pub(super) fn get_mut<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Single(k, v) => (<K as Borrow<Q>>::borrow(k) == key).then_some(v),
      Self::Empty => None,
      Self::Map(m) => m.get_mut(key),
    }
  }
  pub(super) fn entry_or_default(&mut self, key: K) -> &mut V
  where
    V: Default,
  {
    match self {
      Self::Empty => {
        *self = Self::Single(key, V::default());
        let Self::Single(_, v) = self else { unreachable!() };
        v
      }
      Self::Single(k, _) if *k == key => {
        let Self::Single(_, v) = self else { unreachable!() };
        v
      }
      Self::Single(..) => self.promote_to_map().entry(key).or_default(),
      Self::Map(m) => m.entry(key).or_default(),
    }
  }
  pub(super) fn remove<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Single(k, _) if <K as Borrow<Q>>::borrow(k) == key => {
        let Self::Single(_, v) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        Some(v)
      }
      Self::Empty | Self::Single(..) => None,
      Self::Map(m) => {
        let val = m.remove(key);
        if m.is_empty() {
          *self = Self::Empty;
        }
        val
      }
    }
  }
  #[inline]
  pub(super) fn drain_keys(&mut self, f: impl FnMut(K)) {
    let mut f = f;
    match std::mem::replace(self, Self::Empty) {
      Self::Empty => {}
      Self::Single(k, _) => f(k),
      Self::Map(mut m) => {
        m.drain().for_each(|(k, _)| f(k));
        *self = Self::Map(m);
      }
    }
  }
  pub(super) fn retain_mut(&mut self, f: impl FnMut(&mut V) -> bool) -> bool {
    let mut f = f;
    match self {
      Self::Empty => false,
      Self::Single(_, v) => {
        f(v) || {
          *self = Self::Empty;
          false
        }
      }
      Self::Map(m) => {
        m.retain(|_, v| f(v));
        !m.is_empty()
      }
    }
  }
  pub(super) fn retain_kv_mut(&mut self, f: impl FnMut(&K, &mut V) -> bool) {
    let mut f = f;
    match self {
      Self::Empty => {}
      Self::Single(k, v) => {
        if !f(k, v) {
          *self = Self::Empty;
        }
      }
      Self::Map(m) => {
        m.retain(|k, v| f(k, v));
        if m.is_empty() {
          *self = Self::Empty;
        }
      }
    }
  }
  pub(super) fn into_values(self) -> impl Iterator<Item = V> {
    match self {
      Self::Empty => OneOrManyIter::One(None),
      Self::Single(_, v) => OneOrManyIter::One(Some(v)),
      Self::Map(m) => OneOrManyIter::Many(m.into_values()),
    }
  }
}

pub(super) type DirtyKeys<K> = SingleOrMap<K, ()>;

#[derive(Clone)]
pub(super) struct RealmMap<V>(FastMap<Arc<str>, SingleOrMap<RealmId, V>>);
impl<V> Default for RealmMap<V> {
  fn default() -> Self {
    Self(FastMap::default())
  }
}
impl<V> RealmMap<V> {
  pub(super) fn is_empty(&self) -> bool {
    self.0.is_empty()
  }
  pub(super) fn len(&self) -> usize {
    self.0.len()
  }
  pub(super) fn get(&self, name: &str, realm: RealmId) -> Option<&V> {
    self.0.get(name)?.get(&realm)
  }
  pub(super) fn contains(&self, name: &str, realm: RealmId) -> bool {
    self.get(name, realm).is_some()
  }
  pub(super) fn contains_name(&self, name: &str) -> bool {
    self.0.contains_key(name)
  }
  pub(super) fn values(&self) -> impl Iterator<Item = &V> {
    self.0.values().flat_map(SingleOrMap::values)
  }
  pub(super) fn get_mut(&mut self, name: &str, realm: RealmId) -> Option<&mut V> {
    self.0.get_mut(name)?.get_mut(&realm)
  }
  pub(super) fn clear(&mut self) {
    self.0.clear()
  }
  pub(super) fn insert(&mut self, name: Arc<str>, realm: RealmId, value: V) -> Option<V> {
    match self.0.get_mut(name.as_ref()) {
      Some(slot) => slot.insert(realm, value),
      None => {
        self.0.insert(name, SingleOrMap::Single(realm, value));
        None
      }
    }
  }
  pub(super) fn remove(&mut self, name: &str, realm: RealmId) -> Option<V> {
    let slot = self.0.get_mut(name)?;
    let val = slot.remove(&realm);
    if slot.is_empty() {
      self.0.remove(name);
    }
    val
  }
  pub(super) fn entry_or_default(&mut self, name: Arc<str>, realm: RealmId) -> &mut V
  where
    V: Default,
  {
    self.0.entry(name).or_default().entry_or_default(realm)
  }
  pub(super) fn retain(&mut self, f: impl FnMut(&V) -> bool) {
    let mut f = f;
    self.0.retain(|_, sl| sl.retain_mut(|v| f(v)));
  }
  pub(super) fn into_values(self) -> impl Iterator<Item = V> {
    self.0.into_values().flat_map(SingleOrMap::into_values)
  }
}

static NEXT_ABORT_ID: AtomicU64 = AtomicU64::new(1);
fn abort_err(sig: &AbortSignal) -> CoreError {
  sig.reason().map_or(CoreError::Aborted, CoreError::Custom)
}
pub(super) fn wait_with<T: Send + 'static>(
  signal: Option<AbortSignal>, reg: impl FnOnce(Mutex<Option<oneshot::Sender<T>>>) -> Result<Disposable, CoreError>,
) -> BoxFuture<'static, Result<T, CoreError>> {
  if let Some(ref sig) = signal
    && sig.is_aborted()
  {
    return Box::pin(ready(Err(abort_err(sig))));
  }
  let (tx, rx) = oneshot::channel();
  let d = match reg(Mutex::new(Some(tx))) {
    Ok(d) => d,
    Err(e) => return Box::pin(ready(Err(e))),
  };
  let guard = DropGuard(Some(move || drop(d.dispose_sync())));
  Box::pin(async move {
    let _guard = guard;
    match signal {
      Some(sig) => match futures_util::future::select(rx, std::pin::pin!(sig.aborted())).await {
        Either::Left((res, _)) => res.map_err(|_| CoreError::Disposed),
        Either::Right(((), _)) => Err(abort_err(&sig)),
      },
      None => rx.await.map_err(|_| CoreError::Disposed),
    }
  })
}

pub(super) struct AbortInner {
  aborted: AtomicBool,
  tx: watch::Sender<Option<Option<String>>>,
  listeners: Mutex<FastMap<u64, AbortListener>>,
}
impl AbortInner {
  pub(super) fn new(aborted: bool) -> Arc<Self> {
    Arc::new(Self { aborted: AtomicBool::new(aborted), tx: watch::channel(aborted.then_some(None)).0, listeners: Mutex::new(FastMap::default()) })
  }
  fn resolved_reason(&self) -> String {
    self.tx.borrow().as_ref().and_then(Clone::clone).unwrap_or_else(|| "aborted".to_owned())
  }
  async fn wait_aborted(&self) {
    if !self.aborted.load(Ordering::SeqCst) {
      _ = self.tx.subscribe().wait_for(Option::is_some).await;
    }
  }
}

#[must_use = "dropping an AbortSubscription unregisters the abort listener; call `.detach()` to keep it registered"]
pub struct AbortSubscription {
  inner: Option<Weak<AbortInner>>,
  id: u64,
}
impl AbortSubscription {
  pub fn detach(mut self) {
    self.inner = None;
  }
}
impl Drop for AbortSubscription {
  fn drop(&mut self) {
    if let Some(i) = self.inner.take().and_then(|w| w.upgrade()) {
      lock(&i.listeners).remove(&self.id);
    }
  }
}

#[derive(Clone)]
pub struct AbortSignal {
  pub(super) inner: Arc<AbortInner>,
}
impl AbortSignal {
  pub fn is_aborted(&self) -> bool {
    self.inner.aborted.load(Ordering::SeqCst)
  }
  pub fn reason(&self) -> Option<String> {
    self.inner.tx.borrow().as_ref().and_then(Clone::clone)
  }
  pub fn listener_count(&self) -> usize {
    lock(&self.inner.listeners).len()
  }
  pub fn ptr_eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.inner, &other.inner)
  }
  pub fn on_abort_scoped<F: FnOnce() + Send + 'static>(&self, l: F) -> AbortSubscription {
    self.register(Box::new(move |_| l()))
  }
  pub fn on_abort_with_reason_scoped<F: FnOnce(&str) + Send + 'static>(&self, l: F) -> AbortSubscription {
    self.register(Box::new(l))
  }
  pub fn on_abort<F: FnOnce() + Send + 'static>(&self, l: F) {
    self.on_abort_scoped(l).detach()
  }
  pub fn aborted(&self) -> impl Future<Output = ()> + Send + 'static {
    let inner = Arc::clone(&self.inner);
    async move { inner.wait_aborted().await }
  }
  pub fn aborted_with_reason(&self) -> impl Future<Output = String> + Send + 'static {
    let inner = Arc::clone(&self.inner);
    async move {
      inner.wait_aborted().await;
      inner.resolved_reason()
    }
  }
  fn register(&self, listener: AbortListener) -> AbortSubscription {
    if !self.is_aborted() {
      let mut map = lock(&self.inner.listeners);
      if !self.is_aborted() {
        let id = NEXT_ABORT_ID.fetch_add(1, Ordering::Relaxed);
        map.insert(id, listener);
        return AbortSubscription { inner: Some(Arc::downgrade(&self.inner)), id };
      }
    }
    listener(&self.inner.resolved_reason());
    AbortSubscription { inner: None, id: 0 }
  }
  pub(super) fn trigger(&self, reason: Option<String>) {
    let mut resolved = None;
    self.inner.tx.send_if_modified(|slot| {
      slot.is_none() && {
        resolved = Some(reason.as_deref().unwrap_or("aborted").to_owned());
        *slot = Some(reason);
        self.inner.aborted.store(true, Ordering::SeqCst);
        true
      }
    });
    if let Some(r) = resolved {
      let ls: Vec<_> = lock(&self.inner.listeners).drain().collect();
      ls.into_iter().for_each(|(_, l)| _ = std::panic::catch_unwind(AssertUnwindSafe(|| l(&r))));
    }
  }
}

#[derive(Clone, Debug)]
pub struct AbortController {
  signal: AbortSignal,
}
impl_default_new!(AbortController);
impl AbortController {
  pub fn new() -> Self {
    Self { signal: AbortSignal { inner: AbortInner::new(false) } }
  }
  pub fn signal(&self) -> AbortSignal {
    self.signal.clone()
  }
  pub fn is_aborted(&self) -> bool {
    self.signal.is_aborted()
  }
  pub fn abort(&self) {
    self.signal.trigger(None)
  }
  pub fn abort_with_reason(&self, r: impl Into<String>) {
    self.signal.trigger(Some(r.into()))
  }
}

impl_debug! {
  AbortSubscription: |s, f| f.debug_struct("AbortSubscription").field("active", &s.inner.is_some()).field("id", &s.id).finish();
  AbortSignal: |s, f| f.debug_struct("AbortSignal").field("aborted", &s.is_aborted()).finish();
}

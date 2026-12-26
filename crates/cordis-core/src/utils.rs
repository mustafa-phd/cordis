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
macro_rules! getters {
  (|$s:ident| $($(#[$a:meta])* $vis:vis fn $m:ident(&self $(, $p:ident: $pt:ty)*) -> $r:ty => $e:expr;)+) => {
    $($(#[$a])* #[inline] $vis fn $m(&self $(, $p: $pt)*) -> $r { let $s = self; $e })+
  };
}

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
      let index = raw as u32;
      if index == NIL { None } else { Some(Self { index, version: (raw >> 32) as u32 }) }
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
    getters! { |s|
      pub fn len(&self) -> usize => s.len;
      pub fn is_empty(&self) -> bool => s.len == 0;
      pub fn slot_count(&self) -> usize => s.nodes.len();
      pub fn get(&self, key: Key) -> Option<&T> => s.nodes.get(key.index as usize).filter(|n| n.version == key.version)?.value.as_ref();
      pub fn iter(&self) -> Iter<'_, T> => Iter { chain: s, next: s.head };
    }
    #[inline]
    pub fn get_mut(&mut self, key: Key) -> Option<&mut T> {
      self.nodes.get_mut(key.index as usize).filter(|n| n.version == key.version)?.value.as_mut()
    }
    fn pop_end(&mut self, idx: u32) -> Option<T> {
      (idx != NIL).then(|| Key { index: idx, version: self.nodes[idx as usize].version }).and_then(|k| self.remove(k))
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
    pub fn push_back_with(&mut self, f: impl FnOnce(Key) -> T) -> Key {
      let key = if self.free != NIL { Key { index: self.free, version: self.nodes[self.free as usize].version } } else { Key { index: u32::try_from(self.nodes.len()).unwrap_or(NIL), version: 0 } };
      let value = f(key);
      self.push_end(value, true)
    }
    pub fn push_front(&mut self, value: T) -> Key {
      self.push_end(value, false)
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
    pub fn drain_values(&mut self) -> Vec<T> {
      (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0);
      self.nodes.drain(..).filter_map(|n| n.value).collect()
    }
    fn link(&mut self, idx: u32, back: bool) {
      let end = if back { self.tail } else { self.head };
      let n = &mut self.nodes[idx as usize];
      (n.prev, n.next) = if back { (end, NIL) } else { (NIL, end) };
      if back {
        self.tail = idx;
      } else {
        self.head = idx;
      }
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
      }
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
  pub(super) fn with_fiber(self, name: &str) -> Self {
    match self {
      Self::Custom(m) if !m.contains(" (at ") => Self::Custom(format!("{m} (at {name})")),
      other => other,
    }
  }
  pub fn from_panic(payload: Box<dyn Any + Send>, ctx: &str) -> Self {
    let d = payload.downcast_ref::<&str>().map(|s| (*s).to_owned()).or_else(|| payload.downcast_ref::<String>().cloned()).unwrap_or_else(|| "non-string panic payload".to_owned());
    Self::Panic(format!("{ctx} panicked: {d}"))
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
      Self::Timeout { component, phase, timeout_ms } => match (component.as_deref().filter(|n| !n.is_empty()), timeout_ms) {
        (Some(n), Some(ms)) => write!(f, "fiber <{n}> {phase} timed out after {ms}ms"),
        (None, Some(ms)) => write!(f, "fiber {phase} timed out after {ms}ms"),
        (Some(n), None) => write!(f, "fiber <{n}> {phase} timed out"),
        (None, None) => write!(f, "fiber {phase} timed out"),
      },
      Self::CircularDependency { component, cycle } => {
        if let Some(n) = component.as_deref().filter(|n| !n.is_empty()) {
          write!(f, "circular dependency detected for fiber <{n}>")?;
        } else {
          f.write_str("circular dependency detected")?;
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

const LRU_NIL: u32 = u32::MAX;
const LRU_TOMBSTONE: u32 = u32::MAX - 1;

struct LruNode<K, V> {
  hash: u64,
  prev: u32,
  next: u32,
  key: Option<K>,
  val: Option<V>,
}

pub struct LruCache<K, V> {
  cap: usize,
  hasher: FastBuildHasher,
  slots: Vec<u32>,
  nodes: Vec<LruNode<K, V>>,
  head: u32,
  tail: u32,
  free: u32,
  len: usize,
  tombstones: usize,
}
impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
  pub fn with_capacity(cap: usize) -> Self {
    let slot_cap = if cap == 0 { 0 } else { (cap.min(64) * 2).next_power_of_two().max(8) };
    Self { cap, hasher: FastBuildHasher::default(), slots: vec![LRU_NIL; slot_cap], nodes: Vec::with_capacity(cap.min(64)), head: LRU_NIL, tail: LRU_NIL, free: LRU_NIL, len: 0, tombstones: 0 }
  }
  getters! { |s|
    pub fn len(&self) -> usize => s.len;
    pub fn is_empty(&self) -> bool => s.len == 0;
    #[doc(hidden)] pub fn slab_len(&self) -> usize => s.nodes.len();
  }
  #[inline]
  fn hash_key<Q: ?Sized + Hash>(&self, k: &Q) -> u64 {
    self.hasher.hash_one(k)
  }
  #[inline]
  fn link_back(&mut self, idx: u32) {
    let prev = self.tail;
    let n = &mut self.nodes[idx as usize];
    n.prev = prev;
    n.next = LRU_NIL;
    self.tail = idx;
    if prev == LRU_NIL {
      self.head = idx;
    } else {
      self.nodes[prev as usize].next = idx;
    }
  }
  #[inline]
  fn unlink(&mut self, idx: u32) {
    let (p, n) = (self.nodes[idx as usize].prev, self.nodes[idx as usize].next);
    if p == LRU_NIL {
      self.head = n;
    } else {
      self.nodes[p as usize].next = n;
    }
    if n == LRU_NIL {
      self.tail = p;
    } else {
      self.nodes[n as usize].prev = p;
    }
  }
  #[inline]
  fn move_to_back(&mut self, idx: u32) {
    if self.tail != idx {
      self.unlink(idx);
      self.link_back(idx);
    }
  }
  #[inline]
  fn find_slot<Q: ?Sized + Eq + Hash>(&self, k: &Q, hash: u64) -> Option<(usize, u32)>
  where
    K: Borrow<Q>,
  {
    let mask = self.slots.len().checked_sub(1)?;
    let mut pos = (hash as usize) & mask;
    loop {
      let idx = self.slots[pos];
      if idx == LRU_NIL {
        return None;
      }
      if idx != LRU_TOMBSTONE {
        let node = &self.nodes[idx as usize];
        if node.hash == hash && node.key.as_ref().is_some_and(|nk| nk.borrow() == k) {
          return Some((pos, idx));
        }
      }
      pos = (pos + 1) & mask;
    }
  }
  fn rehash(&mut self, new_cap: usize) {
    let new_cap = new_cap.next_power_of_two().max(8);
    let mask = new_cap - 1;
    let mut slots = vec![LRU_NIL; new_cap];
    let mut cur = self.head;
    while cur != LRU_NIL {
      let node = &self.nodes[cur as usize];
      let mut pos = (node.hash as usize) & mask;
      while slots[pos] != LRU_NIL {
        pos = (pos + 1) & mask;
      }
      slots[pos] = cur;
      cur = node.next;
    }
    self.slots = slots;
    self.tombstones = 0;
  }
  #[inline]
  fn ensure_slot_capacity(&mut self) -> bool {
    if self.slots.is_empty() {
      self.rehash((self.cap.min(64) * 2).max(8));
      true
    } else if (self.len + self.tombstones + 1) * 4 >= self.slots.len() * 3 {
      let target = if (self.len + 1) * 2 >= self.slots.len() { self.slots.len() * 2 } else { self.slots.len() };
      self.rehash(target);
      true
    } else {
      false
    }
  }
  #[inline]
  fn remove_slot_by_idx(&mut self, idx: u32, hash: u64) {
    let mask = self.slots.len() - 1;
    let mut pos = (hash as usize) & mask;
    loop {
      let s = self.slots[pos];
      if s == idx {
        self.slots[pos] = LRU_TOMBSTONE;
        self.tombstones += 1;
        return;
      }
      if s == LRU_NIL {
        return;
      }
      pos = (pos + 1) & mask;
    }
  }
  #[inline]
  fn insert_slot(&mut self, idx: u32, hash: u64) {
    let mask = self.slots.len() - 1;
    let mut pos = (hash as usize) & mask;
    loop {
      let s = self.slots[pos];
      if s == LRU_NIL {
        self.slots[pos] = idx;
        return;
      }
      if s == LRU_TOMBSTONE {
        self.slots[pos] = idx;
        self.tombstones -= 1;
        return;
      }
      pos = (pos + 1) & mask;
    }
  }
  pub fn clear(&mut self) {
    self.slots.fill(LRU_NIL);
    self.nodes.clear();
    (self.head, self.tail, self.free, self.len, self.tombstones) = (LRU_NIL, LRU_NIL, LRU_NIL, 0, 0);
  }
  pub fn drain_all(&mut self) -> Vec<V> {
    self.slots.fill(LRU_NIL);
    (self.head, self.tail, self.free, self.len, self.tombstones) = (LRU_NIL, LRU_NIL, LRU_NIL, 0, 0);
    self.nodes.drain(..).filter_map(|n| n.val).collect()
  }
  #[inline]
  fn touch<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<usize>
  where
    K: Borrow<Q>,
  {
    let hash = self.hash_key(k);
    let (_, idx) = self.find_slot(k, hash)?;
    self.move_to_back(idx);
    Some(idx as usize)
  }
  #[inline]
  pub fn get<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    let idx = self.touch(k)?;
    self.nodes[idx].val.as_ref()
  }
  #[inline]
  pub fn get_mut<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    let idx = self.touch(k)?;
    self.nodes[idx].val.as_mut()
  }
  pub fn remove<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    let hash = self.hash_key(k);
    let (pos, idx) = self.find_slot(k, hash)?;
    self.slots[pos] = LRU_TOMBSTONE;
    self.tombstones += 1;
    self.unlink(idx);
    let node = &mut self.nodes[idx as usize];
    node.key = None;
    let val = node.val.take();
    node.prev = LRU_NIL;
    node.next = self.free;
    self.free = idx;
    self.len -= 1;
    val
  }
  pub fn insert(&mut self, k: K, v: V) -> Option<V> {
    if self.cap == 0 {
      return None;
    }
    let hash = self.hash_key(&k);
    if let Some((_, idx)) = self.find_slot(&k, hash) {
      self.move_to_back(idx);
      return self.nodes[idx as usize].val.replace(v);
    }
    if self.len >= self.cap && self.head != LRU_NIL {
      let idx = self.head;
      let old_hash = self.nodes[idx as usize].hash;
      self.remove_slot_by_idx(idx, old_hash);
      let node = &mut self.nodes[idx as usize];
      node.hash = hash;
      node.key = Some(k);
      let evicted = node.val.replace(v);
      self.move_to_back(idx);
      if !self.ensure_slot_capacity() {
        self.insert_slot(idx, hash);
      }
      return evicted;
    }
    self.ensure_slot_capacity();
    let idx = if self.free != LRU_NIL {
      let idx = self.free;
      let node = &mut self.nodes[idx as usize];
      self.free = node.next;
      node.hash = hash;
      node.key = Some(k);
      node.val = Some(v);
      idx
    } else {
      let idx = u32::try_from(self.nodes.len()).unwrap_or(LRU_NIL);
      self.nodes.push(LruNode { hash, prev: LRU_NIL, next: LRU_NIL, key: Some(k), val: Some(v) });
      idx
    };
    self.len += 1;
    self.link_back(idx);
    self.insert_slot(idx, hash);
    None
  }
}

pub(super) type AnyArc = Arc<dyn Any + Send + Sync>;
pub(super) type Deadline = Option<(Duration, tokio::time::Instant)>;
type AbortListener = Box<dyn FnOnce(&str) + Send>;

static UNIT_ARC: LazyLock<AnyArc> = LazyLock::new(|| Arc::new(()));
#[inline]
pub(super) fn unit_arc() -> AnyArc {
  Arc::clone(&UNIT_ARC)
}

pub(super) struct DropGuard<F: FnOnce()>(pub(super) Option<F>);
impl<F: FnOnce()> Drop for DropGuard<F> {
  fn drop(&mut self) {
    if let Some(f) = self.0.take() {
      f();
    }
  }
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
pub(super) fn catch_async_unit<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, f: impl FnOnce() -> Fut,
) -> BoxFuture<'static, Result<(), CoreError>> {
  catch_async_map(name, f, |_| ())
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
pub(super) fn into_any_arc<C: Any + Send + Sync + 'static>(config: C) -> AnyArc {
  let mut opt = Some(config);
  if let Some(any_arc) = (&mut opt as &mut dyn Any).downcast_mut::<Option<AnyArc>>()
    && let Some(arc) = any_arc.take()
  {
    return arc;
  }
  match opt {
    Some(c) => Arc::new(c),
    None => unit_arc(),
  }
}

static HASH_SEED: LazyLock<u64> = LazyLock::new(|| RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15_u64));
#[inline]
pub(super) fn hash_seed() -> u64 {
  *HASH_SEED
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
    for &b in rem {
      h = hash_mix(h, u64::from(b));
    }
    self.0 = h;
  }
  #[inline]
  fn write_u8(&mut self, i: u8) {
    self.0 = hash_mix(self.0, u64::from(i));
  }
  #[inline]
  fn write_u16(&mut self, i: u16) {
    self.0 = hash_mix(self.0, u64::from(i));
  }
  #[inline]
  fn write_u32(&mut self, i: u32) {
    self.0 = hash_mix(self.0, u64::from(i));
  }
  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.0 = hash_mix(self.0, i);
  }
  #[inline]
  fn write_u128(&mut self, i: u128) {
    self.write_u64(i as u64);
    self.write_u64((i >> 64) as u64);
  }
  #[inline]
  fn write_usize(&mut self, i: usize) {
    self.write_u64(i as u64);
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
  let mut h: u64 = 0xcbf2_9ce4_8422_2325;
  let mut i = 0;
  while i + 8 <= b.len() {
    let w = u64::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3], b[i + 4], b[i + 5], b[i + 6], b[i + 7]]);
    h = hash_mix(h, w);
    i += 8;
  }
  let mut tail: u64 = 0;
  let mut shift = 0;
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
  let mut words = [0u64; 3];
  let mut i = 0;
  while i < b.len() {
    words[i >> 3] |= (b[i] as u64) << ((i & 7) << 3);
    i += 1;
  }
  Some((b.len() as u8, words))
}

#[derive(Clone)]
pub(super) enum EffectLabel {
  Borrowed(&'static str),
  Shared(Arc<str>),
  Owned(String),
}
impl EffectLabel {
  #[inline]
  pub(super) fn as_str(&self) -> &str {
    match self {
      Self::Borrowed(s) => s,
      Self::Shared(s) => s,
      Self::Owned(s) => s,
    }
  }
}
impl fmt::Debug for EffectLabel {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.as_str().fmt(f)
  }
}

#[derive(Clone)]
pub(super) enum InlineStr {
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
  #[inline]
  pub(super) fn as_str(&self) -> &str {
    match self {
      Self::Inline { len, buf } => std::str::from_utf8(&buf[..usize::from(*len)]).unwrap_or(""),
      Self::Shared(s) => s,
    }
  }
}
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
  #[inline]
  pub(super) fn is_empty(&self) -> bool {
    matches!(self, Self::Inline { len: 0, .. })
  }
  #[inline]
  pub(super) fn as_slice(&self) -> &[u64] {
    match self {
      Self::Inline { len, ids } => &ids[..usize::from(*len)],
      Self::Deep(s) => s,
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

#[derive(Clone, Default)]
pub(super) enum SmallArcMap<K, V> {
  #[default]
  Empty,
  Single(K, V),
  Many(Arc<FastMap<K, V>>),
}
impl<K: Clone + Eq + Hash, V: Clone> SmallArcMap<K, V> {
  #[inline(always)]
  pub(super) fn get<Q: ?Sized + Eq + Hash>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Empty => None,
      Self::Single(k, v) => (k.borrow() == key).then_some(v),
      Self::Many(m) => m.get(key),
    }
  }
  pub(super) fn insert(&mut self, key: K, val: V) {
    match self {
      Self::Empty => *self = Self::Single(key, val),
      Self::Single(k, v) if *k == key => *v = val,
      Self::Single(..) => {
        if let Self::Single(k0, v0) = std::mem::replace(self, Self::Empty) {
          let mut m = FastMap::with_capacity_and_hasher(4, FastBuildHasher::default());
          m.insert(k0, v0);
          m.insert(key, val);
          *self = Self::Many(Arc::new(m));
        }
      }
      Self::Many(m) => {
        Arc::make_mut(m).insert(key, val);
      }
    }
  }
}

pub(super) struct SmallBuf<T: Copy + Default, const N: usize> {
  inline: [T; N],
  len: usize,
  overflow: Vec<T>,
}
impl<T: Copy + Default, const N: usize> SmallBuf<T, N> {
  #[inline]
  pub(super) fn new() -> Self {
    Self { inline: [T::default(); N], len: 0, overflow: Vec::new() }
  }
  #[inline]
  pub(super) fn push(&mut self, val: T) {
    if !self.overflow.is_empty() {
      self.overflow.push(val);
    } else if self.len < N {
      self.inline[self.len] = val;
      self.len += 1;
    } else {
      self.overflow.reserve(N * 2);
      self.overflow.extend_from_slice(&self.inline);
      self.len = 0;
      self.overflow.push(val);
    }
  }
  #[inline]
  pub(super) fn pop(&mut self) -> Option<T> {
    if !self.overflow.is_empty() {
      self.overflow.pop()
    } else if self.len > 0 {
      self.len -= 1;
      Some(self.inline[self.len])
    } else {
      None
    }
  }
  #[inline]
  pub(super) fn as_slice(&self) -> &[T] {
    if self.overflow.is_empty() { &self.inline[..self.len] } else { &self.overflow }
  }
}

pub(super) struct InlineSet<T: Copy + Eq + Hash + Default, const N: usize> {
  inline: [T; N],
  len: usize,
  overflow: Option<FastSet<T>>,
}
impl<T: Copy + Eq + Hash + Default, const N: usize> InlineSet<T, N> {
  #[inline]
  pub(super) fn new() -> Self {
    Self { inline: [T::default(); N], len: 0, overflow: None }
  }
  #[inline]
  pub(super) fn insert(&mut self, val: T) -> bool {
    if let Some(set) = &mut self.overflow {
      return set.insert(val);
    }
    if self.inline[..self.len].contains(&val) {
      return false;
    }
    if self.len < N {
      self.inline[self.len] = val;
      self.len += 1;
      return true;
    }
    let mut set = FastSet::with_capacity_and_hasher(N * 2, FastBuildHasher::default());
    set.extend(self.inline);
    let inserted = set.insert(val);
    self.overflow = Some(set);
    inserted
  }
}

#[derive(Clone, Default)]
pub(super) enum SingleOrMap<K, V> {
  #[default]
  Empty,
  Single(K, V),
  Map(FastMap<K, V>),
}
impl<K: Eq + Hash, V> SingleOrMap<K, V> {
  #[inline]
  pub(super) fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  #[inline(always)]
  pub(super) fn get<Q: ?Sized + Eq + Hash>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Single(k, v) => (k.borrow() == key).then_some(v),
      Self::Empty => None,
      Self::Map(m) => Self::get_map(m, key),
    }
  }
  #[inline(never)]
  fn get_map<'a, Q: ?Sized + Eq + Hash>(m: &'a FastMap<K, V>, key: &Q) -> Option<&'a V>
  where
    K: Borrow<Q>,
  {
    m.get(key)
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
  #[inline]
  pub(super) fn get_key_value<Q: ?Sized + Eq + Hash>(&self, key: &Q) -> Option<(&K, &V)>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Single(k, v) => (k.borrow() == key).then_some((k, v)),
      Self::Empty => None,
      Self::Map(m) => m.get_key_value(key),
    }
  }
  pub(super) fn insert(&mut self, key: K, val: V) {
    match self {
      Self::Empty => *self = Self::Single(key, val),
      Self::Single(k, v) if *k == key => *v = val,
      Self::Single(..) => {
        if let Self::Single(k0, v0) = std::mem::replace(self, Self::Empty) {
          let mut m = FastMap::with_capacity_and_hasher(4, FastBuildHasher::default());
          m.insert(k0, v0);
          m.insert(key, val);
          *self = Self::Map(m);
        }
      }
      Self::Map(m) => _ = m.insert(key, val),
    }
  }
  pub(super) fn entry_or_default(&mut self, key: K) -> &mut V
  where
    V: Default,
  {
    if let Self::Empty = self {
      *self = Self::Single(key, V::default());
      let Self::Single(_, v) = self else { unreachable!() };
      return v;
    }
    if let Self::Single(k, _) = self {
      if *k == key {
        let Self::Single(_, v) = self else { unreachable!() };
        return v;
      }
      let Self::Single(k0, v0) = std::mem::replace(self, Self::Empty) else { unreachable!() };
      let mut m = FastMap::with_capacity_and_hasher(4, FastBuildHasher::default());
      m.insert(k0, v0);
      *self = Self::Map(m);
    }
    let Self::Map(m) = self else { unreachable!() };
    m.entry(key).or_default()
  }
  pub(super) fn remove_entry<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<(K, V)>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Empty => None,
      Self::Single(k, _) if <K as Borrow<Q>>::borrow(k) == key => {
        let Self::Single(k, v) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        Some((k, v))
      }
      Self::Single(..) => None,
      Self::Map(m) => {
        let entry = m.remove_entry(key);
        if m.is_empty() {
          *self = Self::Empty;
        }
        entry
      }
    }
  }
  pub(super) fn remove<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    self.remove_entry(key).map(|(_, v)| v)
  }
}

#[derive(Default)]
pub(super) enum DirtyKeys<K> {
  #[default]
  Empty,
  One(K),
  Many(FastSet<K>),
}
impl<K: Eq + Hash> DirtyKeys<K> {
  #[inline]
  pub(super) fn insert(&mut self, key: K) {
    match self {
      Self::Empty => *self = Self::One(key),
      Self::One(k) if *k == key => {}
      Self::One(_) => {
        if let Self::One(k0) = std::mem::replace(self, Self::Empty) {
          let mut set = FastSet::with_capacity_and_hasher(4, FastBuildHasher::default());
          set.insert(k0);
          set.insert(key);
          *self = Self::Many(set);
        }
      }
      Self::Many(s) => {
        s.insert(key);
      }
    }
  }
  #[inline]
  pub(super) fn clear(&mut self) {
    match self {
      Self::Many(s) => s.clear(),
      _ => *self = Self::Empty,
    }
  }
  #[inline]
  pub(super) fn drain_each(&mut self, mut f: impl FnMut(K)) {
    match std::mem::replace(self, Self::Empty) {
      Self::Empty => {}
      Self::One(k) => f(k),
      Self::Many(mut s) => {
        for k in s.drain() {
          f(k);
        }
        *self = Self::Many(s);
      }
    }
  }
}

#[derive(Clone)]
pub(super) enum RealmSlot<V> {
  One(RealmId, V),
  Many(FastMap<RealmId, V>),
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
impl<V> RealmSlot<V> {
  #[inline]
  pub(super) fn get(&self, realm: RealmId) -> Option<&V> {
    match self {
      Self::One(r, v) => (*r == realm).then_some(v),
      Self::Many(m) => m.get(&realm),
    }
  }
  #[inline]
  pub(super) fn get_mut(&mut self, realm: RealmId) -> Option<&mut V> {
    match self {
      Self::One(r, v) => (*r == realm).then_some(v),
      Self::Many(m) => m.get_mut(&realm),
    }
  }
  fn promote_to_map(&mut self) -> &mut FastMap<RealmId, V> {
    if matches!(self, Self::One(..)) {
      let mut m = FastMap::with_capacity_and_hasher(2, FastBuildHasher::default());
      if let Self::One(r0, v0) = std::mem::replace(self, Self::Many(FastMap::default())) {
        m.insert(r0, v0);
      }
      *self = Self::Many(m);
    }
    let Self::Many(m) = self else { unreachable!() };
    m
  }
  pub(super) fn insert(&mut self, realm: RealmId, value: V) -> Option<V> {
    if let Self::One(r, v) = self
      && *r == realm
    {
      return Some(std::mem::replace(v, value));
    }
    self.promote_to_map().insert(realm, value)
  }
  fn entry_or_default(&mut self, realm: RealmId) -> &mut V
  where
    V: Default,
  {
    if let Self::One(r, _) = self
      && *r == realm
    {
      let Self::One(_, v) = self else { unreachable!() };
      return v;
    }
    self.promote_to_map().entry(realm).or_default()
  }
  pub(super) fn remove(&mut self, realm: RealmId) -> (Option<V>, bool) {
    match self {
      Self::One(r, _) if *r == realm => {
        let prev = std::mem::replace(self, Self::Many(FastMap::default()));
        match prev {
          Self::One(_, v) => (Some(v), true),
          Self::Many(_) => (None, true),
        }
      }
      Self::One(..) => (None, false),
      Self::Many(m) => {
        let v = m.remove(&realm);
        (v, m.is_empty())
      }
    }
  }
}

#[derive(Clone)]
pub(super) struct RealmMap<V>(FastMap<Arc<str>, RealmSlot<V>>);
impl<V> Default for RealmMap<V> {
  fn default() -> Self {
    Self(FastMap::default())
  }
}
impl<V> RealmMap<V> {
  getters! { |s|
    pub(super) fn is_empty(&self) -> bool => s.0.is_empty();
    pub(super) fn len(&self) -> usize => s.0.len();
    pub(super) fn get(&self, name: &str, realm: RealmId) -> Option<&V> => s.0.get(name)?.get(realm);
    pub(super) fn contains(&self, name: &str, realm: RealmId) -> bool => s.get(name, realm).is_some();
    pub(super) fn contains_name(&self, name: &str) -> bool => s.0.contains_key(name);
  }
  #[inline]
  pub(super) fn get_mut(&mut self, name: &str, realm: RealmId) -> Option<&mut V> {
    self.0.get_mut(name)?.get_mut(realm)
  }
  pub(super) fn insert(&mut self, name: Arc<str>, realm: RealmId, value: V) -> Option<V> {
    match self.0.get_mut(name.as_ref()) {
      Some(slot) => slot.insert(realm, value),
      None => {
        self.0.insert(name, RealmSlot::One(realm, value));
        None
      }
    }
  }
  pub(super) fn entry_or_default(&mut self, name: Arc<str>, realm: RealmId) -> &mut V
  where
    V: Default,
  {
    match self.0.entry(name) {
      std::collections::hash_map::Entry::Occupied(e) => e.into_mut().entry_or_default(realm),
      std::collections::hash_map::Entry::Vacant(e) => match e.insert(RealmSlot::One(realm, V::default())) {
        RealmSlot::One(_, v) => v,
        RealmSlot::Many(_) => unreachable!(),
      },
    }
  }
  pub(super) fn clear(&mut self) {
    self.0.clear();
  }
  pub(super) fn values(&self) -> impl Iterator<Item = &V> {
    self.0.values().flat_map(|s| match s {
      RealmSlot::One(_, v) => OneOrManyIter::One(Some(v)),
      RealmSlot::Many(m) => OneOrManyIter::Many(m.values()),
    })
  }
  pub(super) fn into_values(self) -> impl Iterator<Item = V> {
    self.0.into_values().flat_map(|s| match s {
      RealmSlot::One(_, v) => OneOrManyIter::One(Some(v)),
      RealmSlot::Many(m) => OneOrManyIter::Many(m.into_values()),
    })
  }
  pub(super) fn retain(&mut self, mut f: impl FnMut(&V) -> bool) {
    self.retain_mut(|v| f(v));
  }
  pub(super) fn retain_mut(&mut self, mut f: impl FnMut(&mut V) -> bool) {
    self.0.retain(|_, s| match s {
      RealmSlot::One(_, v) => f(v),
      RealmSlot::Many(m) => {
        m.retain(|_, v| f(v));
        !m.is_empty()
      }
    });
  }
  pub(super) fn remove(&mut self, name: &str, realm: RealmId) -> Option<V> {
    let slot = self.0.get_mut(name)?;
    let (val, empty) = slot.remove(realm);
    if empty {
      self.0.remove(name);
    }
    val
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
      let _ = self.tx.subscribe().wait_for(Option::is_some).await;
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
    if let Some(inner) = self.inner.take().and_then(|w| w.upgrade()) {
      lock(&inner.listeners).remove(&self.id);
    }
  }
}

#[derive(Clone)]
pub struct AbortSignal {
  pub(super) inner: Arc<AbortInner>,
}
impl AbortSignal {
  getters! { |s|
    pub fn is_aborted(&self) -> bool => s.inner.aborted.load(Ordering::SeqCst);
    pub fn reason(&self) -> Option<String> => s.inner.tx.borrow().as_ref().and_then(Clone::clone);
    pub fn listener_count(&self) -> usize => lock(&s.inner.listeners).len();
    pub fn ptr_eq(&self, other: &Self) -> bool => Arc::ptr_eq(&s.inner, &other.inner);
  }
  pub fn on_abort_scoped<F: FnOnce() + Send + 'static>(&self, l: F) -> AbortSubscription {
    self.register(Box::new(move |_| l()))
  }
  pub fn on_abort_with_reason_scoped<F: FnOnce(&str) + Send + 'static>(&self, l: F) -> AbortSubscription {
    self.register(Box::new(l))
  }
  pub fn on_abort<F: FnOnce() + Send + 'static>(&self, l: F) {
    self.on_abort_scoped(l).detach();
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
    let Some(resolved) = resolved else { return };
    let ls: Vec<_> = lock(&self.inner.listeners).drain().collect();
    ls.into_iter().for_each(|(_, l)| _ = std::panic::catch_unwind(AssertUnwindSafe(|| l(&resolved))));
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
  getters! { |s|
    pub fn signal(&self) -> AbortSignal => s.signal.clone();
    pub fn is_aborted(&self) -> bool => s.signal.is_aborted();
    pub fn abort(&self) -> () => s.signal.trigger(None);
  }
  pub fn abort_with_reason(&self, r: impl Into<String>) {
    self.signal.trigger(Some(r.into()));
  }
}

impl_debug! {
  AbortSubscription: |s, f| f.debug_struct("AbortSubscription").field("active", &s.inner.is_some()).field("id", &s.id).finish();
  AbortSignal: |s, f| f.debug_struct("AbortSignal").field("aborted", &s.is_aborted()).finish();
}

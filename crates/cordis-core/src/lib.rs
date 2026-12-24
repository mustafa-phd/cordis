#![forbid(unsafe_code)]
//! Native Rust core runtime for Cordis.

use arc_swap::{ArcSwap, ArcSwapOption};
pub use futures_util::future::BoxFuture;
use futures_util::future::{Either, ready};
use futures_util::{FutureExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId, type_name};
use std::borrow::{Borrow, Cow};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::hash::{BuildHasher, Hash, Hasher};
use std::ops::Deref;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;
use tokio::sync::{Notify, oneshot, watch};

use chain::{Chain, Key};
use lock::{lock, read, write};

macro_rules! impl_default_new {
  ($($ty:ty),+ $(,)?) => { $(impl Default for $ty { fn default() -> Self { Self::new() } })+ };
}
macro_rules! impl_from {
  ($($src:ty => $dst:ty: |$v:ident| $body:expr;)+) => { $(impl From<$src> for $dst { fn from($v: $src) -> Self { $body } })+ };
}
macro_rules! impl_debug {
  ($($ty:ty: |$s:ident, $f:ident| $body:expr;)+) => { $(impl fmt::Debug for $ty { fn fmt(&self, $f: &mut fmt::Formatter<'_>) -> fmt::Result { let $s = self; $body } })+ };
}

#[doc(hidden)]
pub mod chain {
  const NIL: u32 = u32::MAX;
  #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
  pub struct Key {
    index: u32,
    version: u32,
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
  impl<T> Chain<T> {
    pub const fn new() -> Self {
      Self { nodes: Vec::new(), free: NIL, head: NIL, tail: NIL, len: 0 }
    }
    #[inline]
    pub fn len(&self) -> usize {
      self.len
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
      self.len == 0
    }
    #[inline]
    pub fn slot_count(&self) -> usize {
      self.nodes.len()
    }
    #[inline]
    pub fn get(&self, key: Key) -> Option<&T> {
      self.nodes.get(key.index as usize).filter(|n| n.version == key.version).and_then(|n| n.value.as_ref())
    }
    #[inline]
    pub fn get_mut(&mut self, key: Key) -> Option<&mut T> {
      self.nodes.get_mut(key.index as usize).filter(|n| n.version == key.version).and_then(|n| n.value.as_mut())
    }
    pub fn pop_front(&mut self) -> Option<T> {
      (self.head != NIL).then(|| Key { index: self.head, version: self.nodes[self.head as usize].version }).and_then(|k| self.remove(k))
    }
    pub fn pop_back(&mut self) -> Option<T> {
      (self.tail != NIL).then(|| Key { index: self.tail, version: self.nodes[self.tail as usize].version }).and_then(|k| self.remove(k))
    }
    pub fn iter(&self) -> Iter<'_, T> {
      Iter { chain: self, next: self.head }
    }
    fn link_back(&mut self, idx: u32) {
      let t = self.tail;
      (self.nodes[idx as usize].prev, self.nodes[idx as usize].next, self.tail) = (t, NIL, idx);
      if t == NIL {
        self.head = idx;
      } else {
        self.nodes[t as usize].next = idx;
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
    pub fn push_back(&mut self, value: T) -> Key {
      let idx = self.allocate(value);
      self.link_back(idx);
      Key { index: idx, version: self.nodes[idx as usize].version }
    }
    pub fn push_front(&mut self, value: T) -> Key {
      let (idx, h) = (self.allocate(value), self.head);
      (self.nodes[idx as usize].prev, self.nodes[idx as usize].next, self.head) = (NIL, h, idx);
      if h == NIL {
        self.tail = idx;
      } else {
        self.nodes[h as usize].prev = idx;
      }
      Key { index: idx, version: self.nodes[idx as usize].version }
    }
    pub fn move_to_back(&mut self, key: Key) {
      if self.tail != key.index && self.nodes.get(key.index as usize).is_some_and(|n| n.version == key.version && n.value.is_some()) {
        self.unlink(key.index);
        self.link_back(key.index);
      }
    }
    pub fn drain_values(&mut self) -> Vec<T> {
      (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0);
      self.nodes.drain(..).filter_map(|n| n.value).collect()
    }
    fn allocate(&mut self, value: T) -> u32 {
      self.len += 1;
      if self.free != NIL {
        let idx = self.free;
        let n = &mut self.nodes[idx as usize];
        self.free = n.next;
        n.value = Some(value);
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
      if self.next == NIL {
        return None;
      }
      let idx = self.next;
      let n = &self.chain.nodes[idx as usize];
      self.next = n.next;
      n.value.as_ref().map(|v| (Key { index: idx, version: n.version }, v))
    }
  }
  impl<'a, T> IntoIterator for &'a Chain<T> {
    type Item = (Key, &'a T);
    type IntoIter = Iter<'a, T>;
    fn into_iter(self) -> Iter<'a, T> {
      self.iter()
    }
  }
}

pub mod lock {
  use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
  macro_rules! unpoison {
    ($($f:ident($arg:ident: $in:ty) -> $out:ty => $m:ident);+ $(;)?) => {
      $(#[inline] pub fn $f<T>($arg: $in) -> $out { $arg.$m().unwrap_or_else(PoisonError::into_inner) })+
    };
  }
  unpoison! {
    lock(m: &Mutex<T>) -> MutexGuard<'_, T> => lock;
    into_inner(m: Mutex<T>) -> T => into_inner;
    read(l: &RwLock<T>) -> RwLockReadGuard<'_, T> => read;
    write(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> => write;
  }
}

#[inline]
pub fn now_epoch_ms() -> u64 {
  std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Converts days since the Unix epoch (`1970-01-01`) to a proleptic Gregorian `(year, month, day)`.
pub const fn civil_from_days(z: i64) -> (i64, u8, u8) {
  let z = z + 719_468;
  let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
  let doe = (z - era * 146_097) as u64;
  let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
  let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
  (yoe as i64 + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

// --- Errors ---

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
}
impl fmt::Display for CoreError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::NotRunning => f.write_str("fiber is not running"),
      Self::Disposed => f.write_str("fiber has been disposed"),
      Self::Pending(missing) if missing.is_empty() => f.write_str("fiber is pending"),
      Self::Pending(missing) => write!(f, "fiber is pending: missing {}", missing.join(", ")),
      Self::AsyncDisposalRequired => f.write_str("async disposal required: call dispose().await instead of dispose_sync()"),
      Self::StaleContext { expected, actual } => write!(f, "stale context: fiber is at generation {expected}, but context has generation {actual}"),
      Self::Timeout { component, phase, timeout_ms } => match (component.as_deref().filter(|n| !n.is_empty()), timeout_ms) {
        (Some(n), Some(ms)) => write!(f, "fiber <{n}> {phase} timed out after {ms}ms"),
        (None, Some(ms)) => write!(f, "fiber {phase} timed out after {ms}ms"),
        (Some(n), None) => write!(f, "fiber <{n}> {phase} timed out"),
        (None, None) => write!(f, "fiber {phase} timed out"),
      },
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
impl_from! {
  AggregateError => CoreError: |v| Self::Aggregate(v);
  String => CoreError: |v| Self::Custom(v);
  &str => CoreError: |v| Self::Custom(v.to_owned());
}

// --- LRU Cache ---

pub struct LruCache<K, V> {
  cap: usize,
  map: FastMap<K, Key>,
  order: Chain<(K, V)>,
}
impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
  pub fn with_capacity(cap: usize) -> Self {
    Self { cap, map: FastMap::with_capacity_and_hasher(cap.min(64), FastRandomState::default()), order: Chain::new() }
  }
  pub fn len(&self) -> usize {
    self.map.len()
  }
  pub fn is_empty(&self) -> bool {
    self.map.is_empty()
  }
  #[doc(hidden)]
  pub fn slab_len(&self) -> usize {
    self.order.slot_count()
  }
  pub fn clear(&mut self) {
    let _ = self.drain_all();
  }
  pub fn drain_all(&mut self) -> Vec<V> {
    self.map.clear();
    self.order.drain_values().into_iter().map(|(_, v)| v).collect()
  }
  pub fn get<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    let key = *self.map.get(k)?;
    self.order.move_to_back(key);
    self.order.get(key).map(|(_, v)| v)
  }
  pub fn get_mut<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    let key = *self.map.get(k)?;
    self.order.move_to_back(key);
    self.order.get_mut(key).map(|(_, v)| v)
  }
  pub fn remove<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    self.map.remove(k).and_then(|key| self.order.remove(key)).map(|(_, v)| v)
  }
  pub fn insert(&mut self, k: K, v: V) -> Option<V> {
    if self.cap == 0 {
      return None;
    } else if let Some(&key) = self.map.get(&k) {
      self.order.move_to_back(key);
      return self.order.get_mut(key).map(|(_, old)| std::mem::replace(old, v));
    }
    let mut evicted = None;
    while self.map.len() >= self.cap
      && let Some((ek, ev)) = self.order.pop_front()
    {
      self.map.remove(&ek);
      evicted = Some(ev);
    }
    let key = self.order.push_back((k.clone(), v));
    self.map.insert(k, key);
    evicted
  }
}

pub mod prelude {
  //! Commonly used traits, types, and macros for authoring Cordis plugins and services.
  pub use crate::{
    AbortController, AbortSignal, AbortSubscription, AggregateError, AsyncCascadeMode, AsyncMode, AsyncNext, BoxFuture, CallableService, Component, Context, CoreError, Disposable, EffectOutput,
    ErrorEvent, EventControl, EventKey, EventListenerKind, EventOptions, EventSubscriber, EventSubscriptions, Fiber, FiberErrorReport, FiberOptions, FiberSnapshot, FiberState, Inject, ListenerInfo,
    MutAsyncMode, MutSyncMode, Plugin, RealmId, Scoped, Service, ServiceChangePayload, ServiceEvent, SyncMode, event_key, impl_service,
  };
}

// --- Runtime types & helpers ---

type AnyArc = Arc<dyn Any + Send + Sync>;
type AbortListener = Box<dyn FnOnce(&str) + Send>;
type Deadline = Option<(Duration, tokio::time::Instant)>;
pub type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedSync<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedAsync<P, O> = Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedAsyncCascade<P, O> = Arc<dyn Fn(Arc<P>, AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type ErasedSyncBox = Box<dyn Fn(&dyn Any) -> Result<(), CoreError> + Send + Sync>;
type ErasedAsyncBox = Box<dyn Fn(AnyArc) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
type ErasedSyncMutBox = Box<dyn Fn(&mut dyn Any, &mut EventControl) -> Result<(), CoreError> + Send + Sync>;
type ErasedAsyncMutBox = Box<dyn Fn(Box<dyn Any + Send>, EventControl) -> BoxFuture<'static, Result<(Box<dyn Any + Send>, EventControl), CoreError>> + Send + Sync>;
type ExecutorFn = Arc<dyn Fn(Context, AnyArc) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync>;
type UpdateHookFn = Arc<dyn Fn(AnyArc, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;

impl_debug! {
  AbortSubscription: |s, f| f.debug_struct("AbortSubscription").field("active", &s.inner.is_some()).field("id", &s.id).finish();
  AbortSignal: |s, f| f.debug_struct("AbortSignal").field("aborted", &s.is_aborted()).finish();
  Disposable: |s, f| f.debug_struct("Disposable").field("id", &s.entry.id).field("label", &s.entry.label).finish();
  Context: |s, f| f.debug_struct("Context").field("fiber_id", &s.inner.fiber.id()).field("generation", &s.inner.generation).finish();
  Fiber: |s, f| f.debug_struct("Fiber").field("id", &s.id()).field("name", &s.name()).field("state", &s.state()).finish();
  EventSubscriptions<'_>: |s, f| f.debug_struct("EventSubscriptions").field("count", &s.handles.len()).finish();
}

struct DropGuard<F: FnOnce()>(Option<F>);
impl<F: FnOnce()> Drop for DropGuard<F> {
  fn drop(&mut self) {
    if let Some(f) = self.0.take() {
      f();
    }
  }
}

fn catch_sync<T>(ctx: &str, f: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
  std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| Err(CoreError::from_panic(p, ctx)))
}
fn catch_async_call<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(name: &'static str, f: impl FnOnce() -> Fut) -> BoxFuture<'static, Result<O, CoreError>> {
  match catch_sync(name, || Ok(f())) {
    Ok(fut) => Box::pin(catch_async_res(name, move || fut)),
    Err(e) => Box::pin(ready(Err(e))),
  }
}
fn append_u64(base: &[u64], id: u64) -> Arc<[u64]> {
  base.iter().copied().chain([id]).collect()
}
fn start_deadline(d: Option<Duration>) -> Deadline {
  d.filter(|d| !d.is_zero()).and_then(|d| tokio::runtime::Handle::try_current().ok().map(|_| (d, tokio::time::Instant::now() + d)))
}
async fn catch_async_res<T, Fut: Future<Output = Result<T, CoreError>>>(ctx: &str, f: impl FnOnce() -> Fut) -> Result<T, CoreError> {
  match std::panic::catch_unwind(AssertUnwindSafe(f)) {
    Ok(fut) => AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, ctx))),
    Err(p) => Err(CoreError::from_panic(p, ctx)),
  }
}
pub async fn sleep_ms(ms: u64) {
  tokio::time::sleep(Duration::from_millis(ms)).await;
}
async fn run_before<F: Future>(deadline: Deadline, fut: F) -> Result<F::Output, Duration> {
  match deadline {
    Some((total, at)) => tokio::time::timeout_at(at, fut).await.map_err(|_| total),
    None => Ok(fut.await),
  }
}

// --- Fast per-process seeded hasher & flat maps ---

static FAST_SEED: LazyLock<(u64, u64)> = LazyLock::new(|| {
  let rs = RandomState::new();
  (rs.hash_one(HASH_K2), rs.hash_one(0xbf58_476d_1ce4_e5b9u64))
});
const HASH_K1: u64 = 0x517c_c1b7_2722_0a95;
const HASH_K2: u64 = 0x9e37_79b9_7f4a_7c15;

#[inline]
fn hash_word(state: u64, word: u64) -> u64 {
  (state.rotate_left(5) ^ word).wrapping_mul(HASH_K1)
}

#[derive(Clone, Copy)]
struct FastRandomState(u64, u64);
impl Default for FastRandomState {
  #[inline]
  fn default() -> Self {
    let (s0, s1) = *FAST_SEED;
    Self(s0, s1)
  }
}
impl BuildHasher for FastRandomState {
  type Hasher = FastHasher;
  #[inline]
  fn build_hasher(&self) -> FastHasher {
    FastHasher { state: self.0, seed: self.1 }
  }
}

struct FastHasher {
  state: u64,
  seed: u64,
}
impl Hasher for FastHasher {
  #[inline]
  fn finish(&self) -> u64 {
    let x = self.state.wrapping_mul(self.seed | 1);
    x ^ (x >> 32)
  }
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    let mut s = hash_word(self.state, bytes.len() as u64);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for c in chunks {
      s = hash_word(s, u64::from_ne_bytes(*c));
    }
    if !rem.is_empty() {
      let mut tail = 0u64;
      let mut r = rem;
      let mut shift = 0u32;
      if let Some((w, rest)) = r.split_first_chunk::<4>() {
        tail = u64::from(u32::from_ne_bytes(*w));
        r = rest;
        shift = 32;
      }
      if let Some((w, rest)) = r.split_first_chunk::<2>() {
        tail |= u64::from(u16::from_ne_bytes(*w)) << shift;
        r = rest;
        shift += 16;
      }
      if let Some(&b) = r.first() {
        tail |= u64::from(b) << shift;
      }
      s = hash_word(s, tail);
    }
    self.state = s;
  }
  #[inline]
  fn write_u8(&mut self, i: u8) {
    self.state = hash_word(self.state, u64::from(i));
  }
  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.state = hash_word(self.state, i);
  }
  #[inline]
  fn write_u32(&mut self, i: u32) {
    self.write_u64(u64::from(i));
  }
  #[inline]
  fn write_usize(&mut self, i: usize) {
    self.write_u64(i as u64);
  }
  #[inline]
  fn write_u128(&mut self, i: u128) {
    let s = hash_word(self.state, i as u64);
    self.state = hash_word(s, (i >> 64) as u64);
  }
}

type FastMap<K, V> = HashMap<K, V, FastRandomState>;
type FastSet<K> = HashSet<K, FastRandomState>;

#[inline]
fn name_shard_idx<const N: usize>(s: &str) -> usize {
  let b = s.as_bytes();
  let n = b.len();
  let h = n
    ^ (b.get(n.wrapping_sub(1)).copied().unwrap_or(0) as usize)
    ^ (b.get(n.wrapping_sub(2)).copied().unwrap_or(0) as usize).wrapping_mul(7)
    ^ (b.first().copied().unwrap_or(0) as usize).wrapping_mul(13);
  h & (N - 1)
}

struct RealmMap<V>(FastMap<Arc<str>, Vec<(RealmId, V)>>);
impl<V> Default for RealmMap<V> {
  fn default() -> Self {
    Self(FastMap::default())
  }
}
impl<V> RealmMap<V> {
  #[inline]
  fn len(&self) -> usize {
    self.0.values().map(Vec::len).sum()
  }
  #[inline]
  fn is_empty(&self) -> bool {
    self.0.is_empty()
  }
  #[inline]
  fn get(&self, name: &str, realm: RealmId) -> Option<&V> {
    self.0.get(name)?.iter().find(|(r, _)| *r == realm).map(|(_, v)| v)
  }
  #[inline]
  fn get_mut(&mut self, name: &str, realm: RealmId) -> Option<&mut V> {
    self.0.get_mut(name)?.iter_mut().find(|(r, _)| *r == realm).map(|(_, v)| v)
  }
  #[inline]
  fn contains(&self, name: &str, realm: RealmId) -> bool {
    self.get(name, realm).is_some()
  }
  fn insert(&mut self, name: Arc<str>, realm: RealmId, value: V) -> Option<V> {
    let list = self.0.entry(name).or_default();
    if let Some((_, cur)) = list.iter_mut().find(|(r, _)| *r == realm) {
      Some(std::mem::replace(cur, value))
    } else {
      list.push((realm, value));
      None
    }
  }
  fn entry_or_default(&mut self, name: Arc<str>, realm: RealmId) -> &mut V
  where
    V: Default,
  {
    let list = self.0.entry(name).or_default();
    if let Some(pos) = list.iter().position(|(r, _)| *r == realm) {
      &mut list[pos].1
    } else {
      list.push((realm, V::default()));
      &mut list.last_mut().expect("just pushed").1
    }
  }
  fn clear(&mut self) {
    self.0.clear();
  }
  fn values(&self) -> impl Iterator<Item = &V> {
    self.0.values().flat_map(|v| v.iter().map(|(_, val)| val))
  }
  fn into_values(self) -> impl Iterator<Item = V> {
    self.0.into_values().flat_map(|v| v.into_iter().map(|(_, val)| val))
  }
  #[inline]
  fn contains_name(&self, name: &str) -> bool {
    self.0.contains_key(name)
  }
  fn remove(&mut self, name: &str, realm: RealmId) -> Option<V> {
    let list = self.0.get_mut(name)?;
    let pos = list.iter().position(|(r, _)| *r == realm)?;
    let (_, val) = list.swap_remove(pos);
    if list.is_empty() {
      self.0.remove(name);
    }
    Some(val)
  }
  fn retain(&mut self, mut f: impl FnMut(&V) -> bool) {
    self.0.retain(|_, list| {
      list.retain(|(_, v)| f(v));
      !list.is_empty()
    });
  }
  fn retain_mut(&mut self, mut f: impl FnMut(&mut V) -> bool) {
    self.0.retain(|_, list| {
      list.retain_mut(|(_, v)| f(v));
      !list.is_empty()
    });
  }
}

thread_local! { static LOCAL_APPLY_STACK: std::cell::RefCell<Vec<Fiber>> = const { std::cell::RefCell::new(Vec::new()) }; }
fn in_active_apply(fiber: &Fiber) -> bool {
  LOCAL_APPLY_STACK.with(|s| s.borrow().iter().any(|cur| fiber.is_ancestor_of(cur)))
}
async fn scope_active_apply<F: Future>(fiber: &Fiber, fut: F) -> F::Output {
  let mut fut = std::pin::pin!(fut);
  futures_util::future::poll_fn(|cx| {
    LOCAL_APPLY_STACK.with(|s| s.borrow_mut().push(fiber.clone()));
    let _g = DropGuard(Some(|| LOCAL_APPLY_STACK.with(|s| drop(s.borrow_mut().pop()))));
    fut.as_mut().poll(cx)
  })
  .await
}

// --- Events ---

static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Scope(Arc<[u64]>);
impl Scope {
  fn root() -> Self {
    Self::default()
  }
  fn child(&self) -> Self {
    Self(append_u64(&self.0, NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed)))
  }
  #[inline]
  fn is_root(&self) -> bool {
    self.0.is_empty()
  }
  fn hears(&self, target: &Self) -> bool {
    let d = self.0.len();
    d == 0 || (d <= target.0.len() && target.0[d - 1] == self.0[d - 1])
  }
}

mod sealed {
  pub trait Sealed {}
}
pub trait EventMode: sealed::Sealed + 'static {}
macro_rules! event_modes {
  ($($m:ident),+ $(,)?) => { $(pub struct $m; impl sealed::Sealed for $m {} impl EventMode for $m {})+ };
}
event_modes!(SyncMode, AsyncMode, AsyncCascadeMode, MutSyncMode, MutAsyncMode);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EventControl {
  stopped: bool,
}
impl EventControl {
  #[inline]
  pub fn stop_propagation(&mut self) {
    self.stopped = true;
  }
  #[inline]
  pub fn is_propagation_stopped(&self) -> bool {
    self.stopped
  }
}

pub trait EventKey: 'static {
  const NAME: &'static str;
  type Mode: EventMode;
  type Payload: Send + Sync + 'static;
  type Output: Send + Sync + 'static;
}

#[macro_export]
macro_rules! event_key {
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal $(,)?) => {
    $crate::event_key!($(#[$meta])* $vis $name => $str_name, $crate::SyncMode, (), ());
  };
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal, $payload:ty $(,)?) => {
    $crate::event_key!($(#[$meta])* $vis $name => $str_name, $crate::SyncMode, $payload, ());
  };
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal, $mode:ty, $payload:ty $(,)?) => {
    $crate::event_key!($(#[$meta])* $vis $name => $str_name, $mode, $payload, ());
  };
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal, $mode:ty, $payload:ty, $output:ty $(,)?) => {
    $(#[$meta])*
    $vis struct $name;
    impl $crate::EventKey for $name {
      const NAME: &'static str = $str_name;
      type Mode = $mode;
      type Payload = $payload;
      type Output = $output;
    }
  };
}

#[macro_export]
macro_rules! impl_service {
  ($ty:ty => $name:expr $(,)?) => {
    impl $crate::Service for $ty {
      const NAME: &'static str = $name;
      type Metadata = ();
    }
  };
  ($ty:ty => $name:expr, $meta:ty $(,)?) => {
    impl $crate::Service for $ty {
      const NAME: &'static str = $name;
      type Metadata = $meta;
    }
  };
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventOptions {
  pub prepend: bool,
  pub global: bool,
  pub priority: i32,
  pub label: Option<Arc<str>>,
}
impl EventOptions {
  pub fn prepend() -> Self {
    Self { prepend: true, ..Self::default() }
  }
  pub fn global() -> Self {
    Self { global: true, ..Self::default() }
  }
  pub fn priority(priority: i32) -> Self {
    Self { priority, ..Self::default() }
  }
  pub fn with_prepend(mut self, prepend: bool) -> Self {
    self.prepend = prepend;
    self
  }
  pub fn with_global(mut self, global: bool) -> Self {
    self.global = global;
    self
  }
  pub fn with_priority(mut self, priority: i32) -> Self {
    self.priority = priority;
    self
  }
  pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
    self.label = Some(label.into());
    self
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventListenerKind {
  Sync,
  Async,
  Cascade,
  MutSync,
  MutAsync,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerInfo {
  pub event: String,
  pub kind: EventListenerKind,
  pub priority: i32,
  pub global: bool,
  pub once: bool,
  pub fiber_id: u64,
  pub fiber_name: String,
  pub label: Option<String>,
  pub matches_scope: bool,
  pub payload_type: String,
  pub output_type: String,
}

pub trait EventSubscriber {
  fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError>;
}

macro_rules! fwd_subs {
  (sync: $($m:ident => $md:ident),+ $(,)?) => {
    $(
      pub fn $m<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.$m::<E, F>(l, o)) }
      pub fn $md<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.$md::<E, F>(l)) }
    )+
  };
  (async: $($m:ident => $md:ident),+ $(,)?) => {
    $(
      pub fn $m<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.$m::<E, F, Fut>(l, o)) }
      pub fn $md<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.$md::<E, F, Fut>(l)) }
    )+
  };
  (mut_sync: $($m:ident => $md:ident),+ $(,)?) => {
    $(
      pub fn $m<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.$m::<E, F>(l, o)) }
      pub fn $md<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.$md::<E, F>(l)) }
    )+
  };
  (mut_async: $($m:ident => $md:ident),+ $(,)?) => {
    $(
      pub fn $m<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.$m::<E, F, Fut>(l, o)) }
      pub fn $md<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.$md::<E, F, Fut>(l)) }
    )+
  };
}

pub struct EventSubscriptions<'a> {
  ctx: &'a Context,
  handles: Vec<Disposable>,
}

impl<'a> EventSubscriptions<'a> {
  fn new(ctx: &'a Context) -> Self {
    Self { ctx, handles: Vec::new() }
  }
  fn into_handles(mut self) -> Vec<Disposable> {
    std::mem::take(&mut self.handles)
  }
  fn push(&mut self, res: Result<Disposable, CoreError>) -> Result<&mut Self, CoreError> {
    self.handles.push(res?);
    Ok(self)
  }
  pub fn add(&mut self, handle: Disposable) -> &mut Self {
    self.handles.push(handle);
    self
  }
  fwd_subs!(sync: on => on_default, once => once_default);
  fwd_subs!(async: on_async => on_async_default, once_async => once_async_default);
  pub fn on_cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &mut self, l: F, o: EventOptions,
  ) -> Result<&mut Self, CoreError> {
    self.push(self.ctx.on_cascade_async::<E, F>(l, o))
  }
  pub fn on_cascade_async_default<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &mut self, l: F,
  ) -> Result<&mut Self, CoreError> {
    self.push(self.ctx.on_cascade_async_default::<E, F>(l))
  }
  fwd_subs!(mut_sync: on_mut => on_mut_default, once_mut => once_mut_default);
  fwd_subs!(mut_async: on_mut_async => on_mut_async_default, once_mut_async => once_mut_async_default);
}
impl Drop for EventSubscriptions<'_> {
  fn drop(&mut self) {
    for handle in self.handles.drain(..).rev() {
      let _ = handle.dispose_sync();
    }
  }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HookKind {
  Sync,
  Async,
  Cascade,
  SyncMut,
  AsyncMut,
}
impl HookKind {
  fn label(self) -> &'static str {
    match self {
      Self::Sync => "sync",
      Self::Async => "async",
      Self::Cascade => "cascade",
      Self::SyncMut => "mut-sync",
      Self::AsyncMut => "mut-async",
    }
  }
  fn to_public(self) -> EventListenerKind {
    match self {
      Self::Sync => EventListenerKind::Sync,
      Self::Async => EventListenerKind::Async,
      Self::Cascade => EventListenerKind::Cascade,
      Self::SyncMut => EventListenerKind::MutSync,
      Self::AsyncMut => EventListenerKind::MutAsync,
    }
  }
}

trait HookAlive: Send + Sync {
  fn alive(&self) -> &AtomicBool;
}

#[cold]
fn push_err(errors: &mut Vec<String>, err: CoreError) {
  errors.push(err.to_string());
}

trait TypedSyncCallable<P: 'static>: HookAlive {
  fn call_fast(&self, payload: &P, errors: &mut Vec<String>) -> bool;
}

struct SyncListener<P, F> {
  alive: AtomicBool,
  func: F,
  _marker: std::marker::PhantomData<fn(&P)>,
}
impl<P, F: Send + Sync> HookAlive for SyncListener<P, F> {
  #[inline]
  fn alive(&self) -> &AtomicBool {
    &self.alive
  }
}
impl<P: 'static, F: Fn(&P) -> Result<(), CoreError> + Send + Sync + 'static> TypedSyncCallable<P> for SyncListener<P, F> {
  #[inline]
  fn call_fast(&self, payload: &P, errors: &mut Vec<String>) -> bool {
    if !self.alive.load(Ordering::Acquire) {
      return false;
    }
    if let Err(err) = (self.func)(payload) {
      push_err(errors, err);
    }
    true
  }
}

type FastSyncSlice<P> = Box<[Arc<dyn TypedSyncCallable<P>>]>;

enum AliveCell {
  Inline(AtomicBool),
  Shared(Arc<dyn HookAlive>),
}
impl AliveCell {
  #[inline]
  fn get(&self) -> &AtomicBool {
    match self {
      Self::Inline(a) => a,
      Self::Shared(s) => s.alive(),
    }
  }
}

fn pack_fast_sync<P: 'static>(entries: &[Arc<HookEntry>]) -> Option<Box<dyn Any + Send + Sync>> {
  let mut out = Vec::with_capacity(entries.len());
  for e in entries {
    if e.once || (!e.global && !e.scope.is_root()) || e.payload_ty != TypeId::of::<P>() {
      return None;
    }
    match &e.handler {
      HookHandler::Sync { typed, .. } => out.push(Arc::clone(typed.downcast_ref::<Arc<dyn TypedSyncCallable<P>>>()?)),
      _ => return None,
    }
  }
  Some(Box::new(out.into_boxed_slice()))
}

type PackFastSyncFn = fn(&[Arc<HookEntry>]) -> Option<Box<dyn Any + Send + Sync>>;
type IsolateMap = FastMap<Cow<'static, str>, (RealmId, u64)>;

enum HookHandler {
  Sync { emit: ErasedSyncBox, typed: AnyArc, pack: PackFastSyncFn, bail: Option<Box<dyn Any + Send + Sync>> },
  Async { emit: ErasedAsyncBox, bail: Option<Box<dyn Any + Send + Sync>> },
  Cascade(Box<dyn Any + Send + Sync>),
  SyncMut(ErasedSyncMutBox),
  AsyncMut(ErasedAsyncMutBox),
}
impl HookHandler {
  fn kind(&self) -> HookKind {
    match self {
      Self::Sync { .. } => HookKind::Sync,
      Self::Async { .. } => HookKind::Async,
      Self::Cascade(_) => HookKind::Cascade,
      Self::SyncMut(_) => HookKind::SyncMut,
      Self::AsyncMut(_) => HookKind::AsyncMut,
    }
  }
}

struct HookEntry {
  slot: OnceLock<(Arc<str>, i32, Key)>,
  disposable: OnceLock<Weak<EffectEntry>>,
  scope: Scope,
  global: bool,
  once: bool,
  priority: i32,
  fiber_id: u64,
  fiber_name: Arc<str>,
  label: Option<Arc<str>>,
  alive: AliveCell,
  payload_ty: TypeId,
  payload_name: &'static str,
  output_name: &'static str,
  handler: HookHandler,
}
impl HookEntry {
  fn matches(&self, scope: &Scope) -> bool {
    self.global || self.scope.hears(scope)
  }
  fn claim(self: &Arc<Self>, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope) -> bool {
    let alive = self.alive.get();
    if !self.matches(scope) || (self.once && !alive.swap(false, Ordering::AcqRel)) || (!self.once && !alive.load(Ordering::Acquire)) {
      return false;
    }
    if self.once {
      once_list.push(Arc::clone(self));
    }
    true
  }
}

fn mismatch_err<E: EventKey>(h: &HookEntry, expected: HookKind, role: &str) -> CoreError {
  let actual = h.handler.kind();
  if actual != expected {
    CoreError::custom(format!("event \"{}\" has incompatible {} listener", E::NAME, actual.label()))
  } else if h.payload_ty != TypeId::of::<E::Payload>() {
    CoreError::custom(format!("event \"{}\" payload type mismatch: expected {}", E::NAME, h.payload_name))
  } else {
    CoreError::custom(format!("event \"{}\" {role} type mismatch: expected {} (got {})", E::NAME, type_name::<E::Output>(), h.output_name))
  }
}

fn build_cascade<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  idx: usize, layers: Arc<Vec<L>>, name: &'static str, run: Arc<R>, inner: Arc<Mutex<Option<F>>>,
) -> AsyncNext<O> {
  let called = Arc::new(AtomicBool::new(false));
  Arc::new(move || {
    let (layers, run, inner, called) = (Arc::clone(&layers), Arc::clone(&run), Arc::clone(&inner), Arc::clone(&called));
    Box::pin(async move {
      if called.swap(true, Ordering::AcqRel) {
        return Err(CoreError::custom(format!("{name} next() called multiple times")));
      }
      for (off, layer) in layers[idx..].iter().enumerate() {
        let next = build_cascade(idx + off + 1, Arc::clone(&layers), name, Arc::clone(&run), Arc::clone(&inner));
        if let Some(fut) = run(layer, next) {
          return fut.await;
        }
      }
      let f = lock(&inner).take().ok_or_else(|| CoreError::custom(format!("{name} inner already consumed")))?;
      catch_async_res(name, f).await
    })
  })
}

struct HookSnapInner {
  entries: Vec<Arc<HookEntry>>,
  has_once: bool,
  fast_sync: Option<Box<dyn Any + Send + Sync>>,
}
type HookSnap = Arc<HookSnapInner>;

fn build_hook_snap(by_prio: &BTreeMap<i32, Chain<Arc<HookEntry>>>) -> HookSnap {
  let total: usize = by_prio.values().map(Chain::len).sum();
  let mut entries = Vec::with_capacity(total);
  for chain in by_prio.values() {
    entries.extend(chain.iter().map(|(_, e)| Arc::clone(e)));
  }
  let has_once = entries.iter().any(|e| e.once);
  let fast_sync = if !has_once
    && let Some(first) = entries.first()
    && let HookHandler::Sync { pack, .. } = &first.handler
  {
    pack(&entries)
  } else {
    None
  };
  Arc::new(HookSnapInner { entries, has_once, fast_sync })
}

struct OnceGuard<'a> {
  bus: &'a EventBus,
  fired: Vec<Arc<HookEntry>>,
}
impl Drop for OnceGuard<'_> {
  fn drop(&mut self) {
    if !self.fired.is_empty() {
      self.bus.cleanup_once(&self.fired);
    }
  }
}

const EVENT_SHARDS: usize = 32;

type TopicBuckets = BTreeMap<i32, Chain<Arc<HookEntry>>>;

#[repr(align(64))]
#[derive(Default)]
struct EventShard {
  count: AtomicUsize,
  buckets: Mutex<FastMap<Arc<str>, TopicBuckets>>,
  snap: ArcSwap<FastMap<Arc<str>, HookSnap>>,
}

struct EventBus {
  shards: [EventShard; EVENT_SHARDS],
}
impl Default for EventBus {
  fn default() -> Self {
    Self { shards: std::array::from_fn(|_| EventShard::default()) }
  }
}
impl EventBus {
  #[inline]
  fn shard(&self, name: &str) -> &EventShard {
    &self.shards[name_shard_idx::<EVENT_SHARDS>(name)]
  }
  #[inline]
  fn with_snap<R>(&self, name: &str, default: R, f: impl FnOnce(&HookSnapInner) -> R) -> R {
    let shard = self.shard(name);
    if shard.count.load(Ordering::Acquire) == 0 {
      return default;
    }
    match shard.snap.load().get(name) {
      Some(s) => f(s),
      None => default,
    }
  }
  #[inline]
  fn with_entries<R>(&self, name: &str, default: R, f: impl FnOnce(&[Arc<HookEntry>]) -> R) -> R {
    self.with_snap(name, default, |snap| f(&snap.entries))
  }
  #[inline]
  fn snapshot(&self, name: &str) -> Option<HookSnap> {
    let shard = self.shard(name);
    if shard.count.load(Ordering::Acquire) == 0 {
      return None;
    }
    shard.snap.load().get(name).cloned()
  }
  #[inline]
  fn count(&self, name: &str) -> usize {
    self.with_snap(name, 0, |s| s.entries.len())
  }
  fn event_names(&self) -> Vec<String> {
    let mut names = Vec::new();
    for shard in &self.shards {
      if shard.count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let dir = shard.snap.load();
      for (k, snap) in dir.iter() {
        if snap.entries.iter().any(|h| h.alive.get().load(Ordering::Acquire)) {
          names.push(k.as_ref().to_owned());
        }
      }
    }
    names.sort_unstable();
    names
  }
  fn listeners(&self, name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
    self.with_entries(name, Vec::new(), |entries| {
      entries
        .iter()
        .filter(|h| h.alive.get().load(Ordering::Acquire))
        .filter_map(|h| {
          let matches_scope = h.matches(scope);
          if only_matching && !matches_scope {
            return None;
          }
          Some(ListenerInfo {
            event: name.to_owned(),
            kind: h.handler.kind().to_public(),
            priority: h.priority,
            global: h.global,
            once: h.once,
            fiber_id: h.fiber_id,
            fiber_name: h.fiber_name.as_ref().to_owned(),
            label: h.label.as_deref().map(ToOwned::to_owned),
            matches_scope,
            payload_type: h.payload_name.to_owned(),
            output_type: h.output_name.to_owned(),
          })
        })
        .collect()
    })
  }
  fn once_guard(&self) -> OnceGuard<'_> {
    OnceGuard { bus: self, fired: Vec::new() }
  }
  fn cleanup_once(&self, fired: &[Arc<HookEntry>]) {
    for h in fired {
      if let Some((n, prio, k)) = h.slot.get() {
        self.remove(n, *prio, *k, h);
      }
      if let Some(d) = h.disposable.get().and_then(Weak::upgrade) {
        let _ = d.dispose_sync_only();
      }
    }
  }
  fn emit_in_scope_counted<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> Result<usize, AggregateError> {
    self.with_snap(E::NAME, Ok(0), |snap| {
      if let Some(fast) = snap.fast_sync.as_ref().and_then(|a| a.downcast_ref::<FastSyncSlice<E::Payload>>()) {
        let (mut claimed, mut errors, mut idx) = (0usize, Vec::new(), 0usize);
        while idx < fast.len() {
          match std::panic::catch_unwind(AssertUnwindSafe(|| {
            for item in &fast[idx..] {
              idx += 1;
              if item.call_fast(payload, &mut errors) {
                claimed += 1;
              }
            }
          })) {
            Ok(()) => break,
            Err(p) => {
              claimed += 1;
              push_err(&mut errors, CoreError::from_panic(p, E::NAME));
            }
          }
        }
        return if errors.is_empty() { Ok(claimed) } else { Err(AggregateError::new(E::NAME, errors)) };
      }
      let (mut claimed, mut errors) = (0usize, Vec::new());
      if snap.has_once {
        let mut guard = self.once_guard();
        for h in snap.entries.iter().filter(|h| h.claim(&mut guard.fired, scope)) {
          claimed += 1;
          let res = match &h.handler {
            HookHandler::Sync { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(payload),
            _ => Err(mismatch_err::<E>(h, HookKind::Sync, "output")),
          };
          if let Err(err) = res {
            errors.push(err.to_string());
          }
        }
        drop(guard);
      } else {
        for h in snap.entries.iter().filter(|h| h.matches(scope) && h.alive.get().load(Ordering::Acquire)) {
          claimed += 1;
          let res = match &h.handler {
            HookHandler::Sync { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(payload),
            _ => Err(mismatch_err::<E>(h, HookKind::Sync, "output")),
          };
          if let Err(err) = res {
            errors.push(err.to_string());
          }
        }
      }
      if errors.is_empty() { Ok(claimed) } else { Err(AggregateError::new(E::NAME, errors)) }
    })
  }
  fn emit_in_scope<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> Result<(), AggregateError> {
    self.emit_in_scope_counted::<E>(scope, payload).map(|_| ())
  }
  fn insert(&self, name: &str, priority: i32, entry: Arc<HookEntry>, prepend: bool) -> (Arc<str>, Key) {
    let shard = self.shard(name);
    let (res, old_dir) = {
      let mut map = lock(&shard.buckets);
      let (k, by_prio) = if let Some(k) = map.get_key_value(name).map(|(k, _)| Arc::clone(k))
        && let Some(b) = map.get_mut(name)
      {
        (k, b)
      } else {
        let k: Arc<str> = Arc::from(name);
        let b = map.entry(Arc::clone(&k)).or_default();
        (k, b)
      };
      let c = by_prio.entry(priority).or_default();
      let ekey = if prepend { c.push_front(Arc::clone(&entry)) } else { c.push_back(Arc::clone(&entry)) };
      let _ = entry.slot.set((Arc::clone(&k), priority, ekey));
      let mut next = (**shard.snap.load()).clone();
      next.insert(Arc::clone(&k), build_hook_snap(by_prio));
      let old_dir = shard.snap.swap(Arc::new(next));
      shard.count.fetch_add(1, Ordering::Release);
      ((k, ekey), old_dir)
    };
    drop(old_dir);
    res
  }
  fn remove(&self, name: &str, priority: i32, key: Key, entry: &HookEntry) {
    let shard = self.shard(name);
    let dropped = {
      let mut map = lock(&shard.buckets);
      let Some(by_prio) = map.get_mut(name) else { return };
      let Some(c) = by_prio.get_mut(&priority) else { return };
      if !c.get(key).is_some_and(|e| std::ptr::eq(e.as_ref(), entry)) {
        return;
      }
      let Some(removed) = c.remove(key) else { return };
      if c.is_empty() {
        by_prio.remove(&priority);
      }
      let mut next = (**shard.snap.load()).clone();
      if by_prio.is_empty() {
        map.remove(name);
        next.remove(name);
      } else {
        let k = map.get_key_value(name).map(|(k, _)| Arc::clone(k)).unwrap_or_else(|| Arc::from(name));
        next.insert(k, build_hook_snap(&map[name]));
      }
      let old_dir = shard.snap.swap(Arc::new(next));
      shard.count.fetch_sub(1, Ordering::AcqRel);
      (old_dir, removed)
    };
    drop(dropped);
  }
  fn emit_mut_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.with_entries(E::NAME, Ok(false), |entries| {
      let (mut control, mut errors, mut guard) = (EventControl::default(), Vec::new(), self.once_guard());
      for h in entries {
        if control.is_propagation_stopped() {
          break;
        }
        if !h.claim(&mut guard.fired, scope) {
          continue;
        }
        let res = match &h.handler {
          HookHandler::SyncMut(f) if h.payload_ty == TypeId::of::<E::Payload>() => f(payload, &mut control),
          _ => Err(mismatch_err::<E>(h, HookKind::SyncMut, "output")),
        };
        if let Err(err) = res {
          errors.push(err.to_string());
        }
      }
      drop(guard);
      if errors.is_empty() { Ok(control.is_propagation_stopped()) } else { Err(AggregateError::new(E::NAME, errors)) }
    })
  }
  async fn emit_mut_async_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> {
    let Some(snap) = self.snapshot(E::NAME) else { return Ok((payload, false)) };
    let (mut cur, mut control, mut guard): (Box<dyn Any + Send>, EventControl, _) = (Box::new(payload), EventControl::default(), self.once_guard());
    for h in &snap.entries {
      if control.is_propagation_stopped() {
        break;
      }
      if !h.claim(&mut guard.fired, scope) {
        continue;
      }
      match &h.handler {
        HookHandler::AsyncMut(f) if h.payload_ty == TypeId::of::<E::Payload>() => {
          (cur, control) = f(cur, control).await?;
        }
        _ => return Err(mismatch_err::<E>(h, HookKind::AsyncMut, "output")),
      }
    }
    drop(guard);
    let payload = *cur.downcast::<E::Payload>().map_err(|_| CoreError::custom(format!("event \"{}\" payload type mismatch", E::NAME)))?;
    Ok((payload, control.is_propagation_stopped()))
  }
  async fn emit_async_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    let Some(snap) = self.snapshot(E::NAME) else { return Ok(()) };
    let (payload, mut errors, mut guard): (AnyArc, Vec<String>, _) = (payload, Vec::new(), self.once_guard());
    for h in snap.entries.iter().filter(|h| h.claim(&mut guard.fired, scope)) {
      let res = match &h.handler {
        HookHandler::Async { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(Arc::clone(&payload)).await,
        _ => Err(mismatch_err::<E>(h, HookKind::Async, "output")),
      };
      if let Err(err) = res {
        errors.push(err.to_string());
      }
    }
    drop(guard);
    if errors.is_empty() { Ok(()) } else { Err(AggregateError::new(E::NAME, errors)) }
  }
  async fn emit_async_parallel_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
    let Some(snap) = self.snapshot(E::NAME) else { return Ok(()) };
    let (payload, mut errors, mut guard, mut claimed): (AnyArc, Vec<String>, _, Vec<Arc<HookEntry>>) = (payload, Vec::new(), self.once_guard(), Vec::new());
    for h in snap.entries.iter().filter(|h| h.claim(&mut guard.fired, scope)) {
      match &h.handler {
        HookHandler::Async { .. } if h.payload_ty == TypeId::of::<E::Payload>() => claimed.push(Arc::clone(h)),
        _ => errors.push(mismatch_err::<E>(h, HookKind::Async, "output").to_string()),
      }
    }
    if !claimed.is_empty() {
      let mut stream = futures_util::stream::iter(claimed.into_iter().map(|h| {
        let payload = Arc::clone(&payload);
        async move {
          match &h.handler {
            HookHandler::Async { emit, .. } => emit(payload).await,
            _ => Err(mismatch_err::<E>(&h, HookKind::Async, "output")),
          }
        }
      }))
      .buffer_unordered(concurrency.max(1));
      while let Some(res) = stream.next().await {
        if let Err(err) = res {
          errors.push(err.to_string());
        }
      }
    }
    drop(guard);
    if errors.is_empty() { Ok(()) } else { Err(AggregateError::new(E::NAME, errors)) }
  }
}

// --- AbortSignal, Effects, and RuntimeTracker ---

static NEXT_ABORT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);

fn abort_err(sig: &AbortSignal) -> CoreError {
  sig.reason().map_or(CoreError::Aborted, CoreError::Custom)
}

fn wait_with<T: Send + 'static>(signal: Option<AbortSignal>, reg: impl FnOnce(Mutex<Option<oneshot::Sender<T>>>) -> Result<Disposable, CoreError>) -> BoxFuture<'static, Result<T, CoreError>> {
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

struct AbortInner {
  aborted: AtomicBool,
  tx: watch::Sender<Option<Option<String>>>,
  listeners: Mutex<FastMap<u64, AbortListener>>,
}
impl AbortInner {
  fn new(aborted: bool) -> Arc<Self> {
    Arc::new(Self { aborted: AtomicBool::new(aborted), tx: watch::channel(aborted.then_some(None)).0, listeners: Mutex::new(FastMap::default()) })
  }
  fn resolved_reason(&self) -> String {
    self.tx.borrow().as_ref().and_then(Clone::clone).unwrap_or_else(|| "aborted".to_owned())
  }
  async fn wait_aborted(&self) {
    if !self.aborted.load(Ordering::SeqCst) {
      let mut rx = self.tx.subscribe();
      let _ = rx.wait_for(Option::is_some).await;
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
  inner: Arc<AbortInner>,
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
  #[doc(hidden)]
  pub fn waker_count(&self) -> usize {
    if self.is_aborted() { 0 } else { self.inner.tx.receiver_count() }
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
  fn trigger(&self, reason: Option<String>) {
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
  pub fn signal(&self) -> AbortSignal {
    self.signal.clone()
  }
  pub fn is_aborted(&self) -> bool {
    self.signal.is_aborted()
  }
  pub fn abort(&self) {
    self.signal.trigger(None);
  }
  pub fn abort_with_reason(&self, r: impl Into<String>) {
    self.signal.trigger(Some(r.into()));
  }
}

pub enum DisposerFn {
  Sync(Box<dyn FnOnce() -> Result<(), CoreError> + Send>),
  Async(Box<dyn FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send>),
}
#[derive(Default)]
pub enum EffectOutput {
  #[default]
  None,
  Disposer(DisposerFn),
  Children(Vec<Disposable>),
}
impl EffectOutput {
  pub fn sync<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(f: F) -> Self {
    Self::Disposer(DisposerFn::Sync(Box::new(f)))
  }
  pub fn async_disposer<F: FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static>(f: F) -> Self {
    Self::Disposer(DisposerFn::Async(Box::new(f)))
  }
  pub fn async_fn<F: FnOnce() -> Fut + Send + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(f: F) -> Self {
    Self::async_disposer(move || Box::pin(f()))
  }
  pub fn children(ds: Vec<Disposable>) -> Self {
    Self::Children(ds)
  }
}
impl_from! {
  () => EffectOutput: |_v| Self::None;
  Disposable => EffectOutput: |d| Self::Children(vec![d]);
  Vec<Disposable> => EffectOutput: |ds| Self::Children(ds);
}

enum InternalDisposer {
  User(DisposerFn),
  Provider { svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding> },
  ChildFiber(Fiber),
}
impl InternalDisposer {
  fn is_async(&self) -> bool {
    !matches!(self, Self::User(DisposerFn::Sync(_)))
  }
}

#[derive(Default)]
struct EffectState {
  children: Vec<Arc<EffectEntry>>,
  disposer: Option<InternalDisposer>,
  owner_fiber: Option<Weak<FiberInner>>,
  owner_key: Option<Key>,
}
struct EffectEntry {
  id: u64,
  label: Option<String>,
  has_async_subtree: bool,
  disposed: AtomicBool,
  state: Mutex<EffectState>,
}
type EffectStep = (u64, Option<InternalDisposer>, Option<Weak<FiberInner>>, Option<Key>);

impl EffectEntry {
  fn detach_from_owner(&self) {
    let (o, k) = {
      let mut s = lock(&self.state);
      (s.owner_fiber.take(), s.owner_key.take())
    };
    Self::detach_step(self.id, o, k);
  }
  fn detach_step(id: u64, owner: Option<Weak<FiberInner>>, key: Option<Key>) {
    if let Some((i, k)) = owner.and_then(|w| w.upgrade()).zip(key) {
      i.remove_disposable(k, id);
    }
  }
  fn from_internal(disposer: InternalDisposer, label: Option<&str>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed),
      label: label.map(str::to_owned),
      has_async_subtree: disposer.is_async(),
      disposed: AtomicBool::new(false),
      state: Mutex::new(EffectState { children: Vec::new(), disposer: Some(disposer), owner_fiber, owner_key: None }),
    })
  }
  fn from_output(output: EffectOutput, label: Option<&str>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    let (has_async_subtree, children, disposer) = match output {
      EffectOutput::None => (false, Vec::new(), None),
      EffectOutput::Disposer(d) => (matches!(d, DisposerFn::Async(_)), Vec::new(), Some(InternalDisposer::User(d))),
      EffectOutput::Children(ds) => (
        ds.iter().any(|d| d.entry.has_async_subtree),
        ds.into_iter()
          .map(|d| {
            d.entry.detach_from_owner();
            d.entry
          })
          .collect(),
        None,
      ),
    };
    Arc::new(Self {
      id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed),
      label: label.map(str::to_owned),
      has_async_subtree,
      disposed: AtomicBool::new(false),
      state: Mutex::new(EffectState { children, disposer, owner_fiber, owner_key: None }),
    })
  }
  fn has_async_disposer(self: &Arc<Self>) -> bool {
    let mut stack = if self.has_async_subtree && !self.disposed.load(Ordering::SeqCst) { vec![Arc::clone(self)] } else { Vec::new() };
    while let Some(c) = stack.pop() {
      if !c.has_async_subtree || c.disposed.load(Ordering::SeqCst) {
        continue;
      }
      let cs = lock(&c.state);
      if cs.disposer.as_ref().is_some_and(InternalDisposer::is_async) {
        return true;
      }
      stack.extend(cs.children.iter().cloned());
    }
    false
  }
  fn collect_steps(self: &Arc<Self>) -> Vec<EffectStep> {
    enum Frame {
      Visit(Arc<EffectEntry>),
      Emit(EffectStep),
    }
    let (mut stack, mut steps) = (vec![Frame::Visit(Arc::clone(self))], Vec::new());
    while let Some(frame) = stack.pop() {
      match frame {
        Frame::Emit(step) => steps.push(step),
        Frame::Visit(node) if !node.disposed.swap(true, Ordering::SeqCst) => {
          let p = std::mem::take(&mut *lock(&node.state));
          stack.push(Frame::Emit((node.id, p.disposer, p.owner_fiber, p.owner_key)));
          stack.extend(p.children.into_iter().map(Frame::Visit));
        }
        Frame::Visit(_) => {}
      }
    }
    steps
  }
  fn dispose_sync_only(self: &Arc<Self>) -> Result<(), CoreError> {
    if self.disposed.load(Ordering::SeqCst) {
      return Ok(());
    } else if self.has_async_disposer() {
      return Err(CoreError::AsyncDisposalRequired);
    }
    let mut err = None;
    for (id, disposer, owner, key) in self.collect_steps() {
      if let Some(InternalDisposer::User(DisposerFn::Sync(f))) = disposer
        && let Err(e) = catch_sync("sync disposer", f)
      {
        err.get_or_insert(e);
      }
      Self::detach_step(id, owner, key);
    }
    err.map_or(Ok(()), Err)
  }
  async fn dispose_async(self: Arc<Self>) -> Result<(), CoreError> {
    let mut err = None;
    for (id, disposer, owner, key) in self.collect_steps() {
      let res = match disposer {
        Some(InternalDisposer::User(DisposerFn::Sync(f))) => catch_sync("sync disposer", f),
        Some(InternalDisposer::User(DisposerFn::Async(f))) => catch_async_res("async disposer", f).await,
        Some(InternalDisposer::Provider { svcs, binding }) => {
          if svcs.unregister_binding(&binding, binding.ctx.fiber().is_ready()) {
            let _wake = DropGuard(Some(|| svcs.wake_contenders(&binding.name, binding.realm)));
            if !lock(&binding.dependents).map.is_empty() {
              binding.ctx.inner.root.runtime.wait_until(&binding.release_notify, || lock(&binding.dependents).map.is_empty()).await;
            }
          }
          Ok(())
        }
        Some(InternalDisposer::ChildFiber(fiber)) => {
          fiber.mark_disposed_and_cleanup().await;
          Ok(())
        }
        None => Ok(()),
      };
      if let Err(e) = res {
        err.get_or_insert(e);
      }
      Self::detach_step(id, owner, key);
    }
    err.map_or(Ok(()), Err)
  }
}

#[derive(Clone)]
pub struct Disposable {
  entry: Arc<EffectEntry>,
}
impl Disposable {
  pub fn id(&self) -> u64 {
    self.entry.id
  }
  pub fn dispose_sync(&self) -> Result<(), CoreError> {
    self.entry.dispose_sync_only()
  }
  pub async fn dispose(&self) -> Result<(), CoreError> {
    Arc::clone(&self.entry).dispose_async().await
  }
}

#[derive(Default)]
struct RuntimeTracker {
  active: AtomicUsize,
  idle: Notify,
}
impl RuntimeTracker {
  fn enter_work(&self) {
    self.active.fetch_add(1, Ordering::AcqRel);
  }
  fn exit_work(&self) {
    if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.idle.notify_waiters();
    }
  }
  fn spawn(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    if let Ok(h) = tokio::runtime::Handle::try_current() {
      self.enter_work();
      let t = Arc::clone(self);
      h.spawn(async move {
        let _g = DropGuard(Some(move || t.exit_work()));
        fut.await;
      });
    }
  }
  fn spawn_driver(&self, fut: BoxFuture<'static, ()>) -> bool {
    if let Ok(h) = tokio::runtime::Handle::try_current() {
      h.spawn(fut);
      true
    } else {
      false
    }
  }
  async fn wait_until(&self, notify: &Notify, mut pred: impl FnMut() -> bool) {
    loop {
      let notified = notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if pred() {
        return;
      }
      notified.await;
    }
  }
  async fn tick(&self) {
    if tokio::runtime::Handle::try_current().is_ok() {
      tokio::task::yield_now().await;
    }
  }
}

// --- Context, realms, and root state ---

const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_millis(10_000);
const DEFAULT_DISPOSE_TIMEOUT: Duration = Duration::from_millis(10_000);
static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ISOLATE_VER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RealmId(u64);
impl RealmId {
  pub const SHARED: Self = Self(0);
  pub fn new() -> Self {
    Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed))
  }
  pub fn raw(self) -> u64 {
    self.0
  }
  pub fn is_shared(self) -> bool {
    self.0 == 0
  }
}

#[derive(Default)]
struct RootState {
  runtime: Arc<RuntimeTracker>,
  services: Arc<ServiceRegistryInner>,
  components: Arc<ComponentRegistryInner>,
  events: Arc<EventBus>,
  root_fiber: OnceLock<Weak<FiberInner>>,
}

struct InterceptLink {
  parent: Option<Arc<InterceptLink>>,
  name: Cow<'static, str>,
  value: AnyArc,
}
impl Drop for InterceptLink {
  fn drop(&mut self) {
    let mut cur = self.parent.take();
    while let Some(arc) = cur {
      match Arc::try_unwrap(arc) {
        Ok(mut link) => cur = link.parent.take(),
        Err(_) => break,
      }
    }
  }
}

#[derive(Clone)]
struct ContextInner {
  root: Arc<RootState>,
  root_fiber: Fiber,
  fiber: Fiber,
  generation: u64,
  scope: Scope,
  isolate_named: Option<Arc<IsolateMap>>,
  intercept: Option<Arc<InterceptLink>>,
  meta: Option<Arc<FastMap<Arc<str>, AnyArc>>>,
}

#[derive(Clone)]
pub struct Context {
  inner: Arc<ContextInner>,
}
impl_default_new!(RealmId, Context);

macro_rules! ctx_ev_sub {
  (sync: $($m:ident / $md:ident => $once:expr),+ $(,)?) => {
    $(
      pub fn $m<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_sync::<E, F>(l, o, $once) }
      pub fn $md<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.$m::<E, F>(l, EventOptions::default()) }
    )+
  };
  (async: $($m:ident / $md:ident => $once:expr),+ $(,)?) => {
    $(
      pub fn $m<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_async::<E, F, Fut>(l, o, $once) }
      pub fn $md<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.$m::<E, F, Fut>(l, EventOptions::default()) }
    )+
  };
  (mut_sync: $($m:ident / $md:ident => $once:expr),+ $(,)?) => {
    $(
      pub fn $m<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_sync_mut::<E, F>(l, o, $once) }
      pub fn $md<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.$m::<E, F>(l, EventOptions::default()) }
    )+
  };
  (mut_async: $($m:ident / $md:ident => $once:expr),+ $(,)?) => {
    $(
      pub fn $m<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_async_mut::<E, F, Fut>(l, o, $once) }
      pub fn $md<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.$m::<E, F, Fut>(l, EventOptions::default()) }
    )+
  };
}

impl Context {
  pub fn new() -> Self {
    let root = Arc::new(RootState::default());
    let rf = Fiber::build(0, true, Arc::clone(&root), None, FiberOptions::default(), FiberData { state: FiberState::Active, generation: 1, config: Some(Arc::new(())), ..FiberData::default() });
    let _ = root.root_fiber.set(Arc::downgrade(&rf.inner));
    Self::root_with_fiber(root, rf)
  }
  fn root_with_fiber(root: Arc<RootState>, fiber: Fiber) -> Self {
    Self { inner: Arc::new(ContextInner { root, root_fiber: fiber.clone(), fiber, generation: 1, scope: Scope::root(), isolate_named: None, intercept: None, meta: None }) }
  }
  fn map_inner(&self, f: impl FnOnce(&mut ContextInner)) -> Self {
    let mut i = (*self.inner).clone();
    f(&mut i);
    Self { inner: Arc::new(i) }
  }
  fn isolate_cow(&self, name: Cow<'static, str>, realm: Option<RealmId>) -> Context {
    self.map_inner(|i| {
      Arc::make_mut(i.isolate_named.get_or_insert_with(|| Arc::new(FastMap::default()))).insert(name, (realm.unwrap_or_default(), NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed)));
    })
  }
  fn intercept_cow(&self, name: Cow<'static, str>, value: AnyArc) -> Context {
    self.map_inner(|i| {
      i.intercept = Some(Arc::new(InterceptLink { parent: i.intercept.take(), name, value }));
    })
  }
  fn collect_intercepts<M: Clone + Send + Sync + 'static>(&self, name: &str, leading: Option<M>) -> Vec<M> {
    let (mut rev, mut cur) = (Vec::new(), self.inner.intercept.as_deref());
    while let Some(node) = cur {
      if node.name.as_ref() == name
        && let Some(m) = node.value.downcast_ref::<M>()
      {
        rev.push(m.clone());
      }
      cur = node.parent.as_deref();
    }
    leading.into_iter().chain(rev.into_iter().rev()).collect()
  }
  pub fn isolate_named_batch<I: IntoIterator<Item = (N, Option<RealmId>)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| {
      let m = Arc::make_mut(i.isolate_named.get_or_insert_with(|| Arc::new(FastMap::default())));
      it.for_each(|(n, r)| _ = m.insert(Cow::Owned(n.into()), (r.unwrap_or_default(), NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed))));
    })
  }
  pub fn intercept_named_batch<I: IntoIterator<Item = (N, AnyArc)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| {
      it.for_each(|(n, value)| {
        i.intercept = Some(Arc::new(InterceptLink { parent: i.intercept.take(), name: Cow::Owned(n.into()), value }));
      });
    })
  }
  #[inline]
  fn realm_and_version(&self, name: &str) -> (RealmId, u64) {
    match &self.inner.isolate_named {
      None => (RealmId::SHARED, 0),
      Some(m) => m.get(name).copied().unwrap_or((RealmId::SHARED, 0)),
    }
  }
  #[inline]
  fn realm_id(&self, name: &str) -> RealmId {
    self.realm_and_version(name).0
  }
  pub fn root(&self) -> Context {
    let rf = self.inner.root.root_fiber.get().and_then(Weak::upgrade).map_or_else(|| self.inner.root_fiber.clone(), |inner| Fiber { inner });
    Self::root_with_fiber(Arc::clone(&self.inner.root), rf)
  }
  #[inline]
  pub fn fiber(&self) -> &Fiber {
    &self.inner.fiber
  }
  #[inline]
  pub fn generation(&self) -> u64 {
    self.inner.generation
  }
  pub fn with_child_scope(&self) -> Context {
    self.map_inner(|i| i.scope = i.scope.child())
  }
  // Phase 2 compatibility shims: retained for downstream callers (`cordis-cli`, `cordis-package-wasm`, `cordis-http`).
  #[doc(hidden)]
  #[inline]
  pub fn events(&self) -> &Self {
    self
  }
  #[doc(hidden)]
  #[inline]
  pub fn services(&self) -> &Self {
    self
  }
  #[doc(hidden)]
  #[inline]
  pub fn components(&self) -> &Self {
    self
  }
  #[doc(hidden)]
  #[inline]
  pub fn use_site(&self) -> Context {
    self.clone()
  }
  #[inline]
  pub fn realm_of(&self, name: &str) -> Option<RealmId> {
    Some(self.realm_id(name))
  }
  #[inline]
  pub fn ptr_eq(&self, other: &Context) -> bool {
    Arc::ptr_eq(&self.inner, &other.inner)
  }
  pub fn spawn(&self, fut: BoxFuture<'static, ()>) {
    self.inner.fiber.spawn(fut);
  }
  pub fn spawn_task<Fut: Future<Output = ()> + Send + 'static>(&self, fut: Fut) {
    self.spawn(Box::pin(fut));
  }
  pub fn extend(&self) -> Context {
    self.map_inner(|_| {})
  }
  pub fn extend_with<T: Any + Send + Sync + 'static>(&self, key: impl Into<String>, value: T) -> Context {
    self.map_inner(|i| {
      Arc::make_mut(i.meta.get_or_insert_with(|| Arc::new(FastMap::default()))).insert(Arc::from(key.into()), Arc::new(value));
    })
  }
  pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context {
    self.isolate_cow(Cow::Borrowed(S::NAME), realm)
  }
  pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context {
    self.isolate_cow(Cow::Owned(name.into()), realm)
  }
  pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context {
    self.intercept_cow(Cow::Borrowed(S::NAME), Arc::new(metadata))
  }
  #[inline]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_typed::<S>(self)
  }
  #[inline]
  pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.root.services.try_get_typed::<S>(self)
  }
  #[inline]
  pub fn service_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<T>, CoreError> {
    self.inner.root.services.resolve::<T>(self, name, None)
  }
  #[inline]
  pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
    self.inner.root.services.try_get::<T>(self, name, None)
  }
  #[inline]
  pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, CoreError> {
    self.inner.root.services.resolve_borrowed_typed::<S, R>(self, f)
  }
  #[inline]
  pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> {
    self.inner.root.services.resolve_borrowed::<T, R>(self, name, None, f)
  }
  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_inner(Arc::from(S::NAME), Some(TypeId::of::<S>()), service, Some(typed_check::<S>), true)
  }
  pub fn provide_value<S: Service>(&self, service: S) -> Result<Disposable, CoreError> {
    self.provide(Arc::new(service))
  }
  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_inner(Arc::from(name.into()), None, value, None, true)
  }
  pub fn set_service<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError> {
    self.set_inner(S::NAME, Some(TypeId::of::<S>()), value, Some(typed_check::<S>))
  }
  pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<(), CoreError> {
    let (name, val): (Arc<str>, AnyArc) = (Arc::from(name.into()), value);
    match self.set_inner(&name, None, Arc::clone(&val), None) {
      Ok(()) => Ok(()),
      Err(CoreError::CannotSetWithoutProvide(_)) => match self.provide_inner(Arc::clone(&name), None, Arc::clone(&val), None, false) {
        Ok(_) => Ok(()),
        Err(CoreError::AlreadyRegistered { .. }) => self.set_inner(&name, None, val, None),
        Err(e) => Err(e),
      },
      Err(e) => Err(e),
    }
  }
  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ServiceEvent, _>(l)
  }
  pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
    self.use_component_with(component, Arc::new(()), FiberOptions::default())
  }
  pub fn use_component_config<C: Any + Send + Sync + 'static>(&self, component: Component, config: C) -> Result<Fiber, CoreError> {
    self.use_component_with(component, into_any_arc(config), FiberOptions::default())
  }
  pub fn use_component_config_with<C: Any + Send + Sync + 'static>(&self, component: Component, config: C, options: FiberOptions) -> Result<Fiber, CoreError> {
    self.use_component_with(component, into_any_arc(config), options)
  }
  pub fn plugin<P: Plugin>(&self, plugin: P) -> Result<Fiber, CoreError>
  where
    P::Config: Default,
  {
    self.plugin_with(plugin, P::Config::default())
  }
  pub fn plugin_with<P: Plugin>(&self, plugin: P, config: P::Config) -> Result<Fiber, CoreError> {
    self.plugin_with_options(plugin, config, FiberOptions::default())
  }
  pub fn plugin_with_options<P: Plugin>(&self, plugin: P, config: P::Config, options: FiberOptions) -> Result<Fiber, CoreError> {
    self.use_component_config_with(Component::from_plugin(plugin), config, options)
  }
  pub fn inject<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(&self, deps: impl Into<Inject>, cb: F) -> Result<Fiber, CoreError> {
    self.use_component(Component::new(cb).with_inject(deps))
  }
  pub fn replace(&self, old: &Component, new_comp: Component) -> Vec<Fiber> {
    self.try_replace(old, new_comp).unwrap_or_default()
  }
  pub fn on_error<F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ErrorEvent, _>(l)
  }
  #[doc(hidden)]
  pub fn component_count(&self) -> usize {
    read(&self.inner.root.components.runtimes).len()
  }
  #[doc(hidden)]
  pub fn subscriber_bucket_count(&self) -> usize {
    read(&self.inner.root.services.watchers).len()
  }
  #[doc(hidden)]
  pub fn provider_bucket_count(&self) -> usize {
    read(&self.inner.root.components.providers).by_service.len()
  }
  #[doc(hidden)]
  pub fn contender_bucket_count(&self) -> usize {
    lock(&self.inner.root.services.contenders).len()
  }
  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.fiber().effect_in_context(self, setup, label)
  }
  pub fn on_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, f: F) -> Result<Disposable, CoreError> {
    self.effect(|| Ok(EffectOutput::sync(f)), Some("dispose"))
  }
  pub fn on_dispose_async<F: FnOnce() -> Fut + Send + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(&self, f: F) -> Result<Disposable, CoreError> {
    self.effect(|| Ok(EffectOutput::async_fn(f)), Some("dispose"))
  }
  pub fn on_update_config<C: Any + Send + Sync + 'static, F: Fn(Arc<C>, AsyncNext<()>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, l: F,
  ) -> Result<Disposable, CoreError> {
    self.fiber().on_update_config(l)
  }
  pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> {
    self.inner.meta.as_ref()?.get(key).and_then(|v| Arc::clone(v).downcast::<T>().ok())
  }
  pub fn has_hooks(&self, name: &str) -> bool {
    self.inner.root.events.count(name) > 0
  }
  pub fn listener_count(&self, name: &str) -> usize {
    self.inner.root.events.count(name)
  }
  pub fn has_hooks_of<E: EventKey>(&self) -> bool {
    self.inner.root.events.count(E::NAME) > 0
  }
  pub fn listener_count_of<E: EventKey>(&self) -> usize {
    self.inner.root.events.count(E::NAME)
  }
  pub fn event_names(&self) -> Vec<String> {
    self.inner.root.events.event_names()
  }
  pub fn listeners(&self, name: &str) -> Vec<ListenerInfo> {
    self.inner.root.events.listeners(name, &self.inner.scope, false)
  }
  pub fn listeners_of<E: EventKey>(&self) -> Vec<ListenerInfo> {
    self.listeners(E::NAME)
  }
  pub fn listeners_in_scope(&self, name: &str) -> Vec<ListenerInfo> {
    self.inner.root.events.listeners(name, &self.inner.scope, true)
  }
  pub fn listeners_in_scope_of<E: EventKey>(&self) -> Vec<ListenerInfo> {
    self.listeners_in_scope(E::NAME)
  }
  pub fn report_error(&self, err: CoreError) {
    let fiber = self.fiber();
    let err = match err {
      CoreError::Custom(m) if !m.contains(" (at ") => CoreError::Custom(format!("{m} (at {})", fiber.name())),
      other => other,
    };
    if !self.has_hooks_of::<ErrorEvent>() {
      eprintln!("[cordis] error in {} (fiber #{}): {err}", fiber.name(), fiber.id());
      return;
    }
    let report = FiberErrorReport { fiber: fiber.clone(), error: err.clone() };
    match self.inner.root.events.emit_in_scope_counted::<ErrorEvent>(&self.inner.scope, &report) {
      Ok(0) => eprintln!("[cordis] error in {} (fiber #{}): {err}", fiber.name(), fiber.id()),
      Ok(_) => {}
      Err(le) => eprintln!("[cordis] error in {} (fiber #{}): {err} (on_error listener failed: {le})", fiber.name(), fiber.id()),
    }
  }
  ctx_ev_sub!(sync: on / on_default => false, once / once_default => true);
  ctx_ev_sub!(async: on_async / on_async_default => false, once_async / once_async_default => true);
  pub fn on_cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.register::<E>(HookHandler::Cascade(Box::new(Arc::new(move |p, next| catch_async_call(E::NAME, || l(p, next))) as TypedAsyncCascade<E::Payload, E::Output>)), o, false)
  }
  pub fn on_cascade_async_default<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &self, l: F,
  ) -> Result<Disposable, CoreError> {
    self.on_cascade_async::<E, F>(l, EventOptions::default())
  }
  ctx_ev_sub!(mut_sync: on_mut / on_mut_default => false, once_mut / once_mut_default => true);
  ctx_ev_sub!(mut_async: on_mut_async / on_mut_async_default => false, once_mut_async / once_mut_async_default => true);
  pub fn subscribe<S: EventSubscriber>(&self, subscriber: S) -> Result<Disposable, CoreError> {
    self.effect(
      move || {
        let mut reg = EventSubscriptions::new(self);
        subscriber.subscribe(&mut reg)?;
        Ok(EffectOutput::children(reg.into_handles()))
      },
      Some("subscribe"),
    )
  }
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_in_scope::<E>(&self.inner.scope, payload)
  }
  pub fn emit_with<E: EventKey<Mode = SyncMode>>(&self, src: &Context, payload: &E::Payload) -> Result<(), CoreError> {
    self.inner.root.events.emit_in_scope::<E>(self.same_root_scope(src)?, payload).map_err(CoreError::from)
  }
  pub fn emit_mut<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.inner.root.events.emit_mut_in_scope::<E>(&self.inner.scope, payload)
  }
  pub fn emit_mut_with<E: EventKey<Mode = MutSyncMode>>(&self, src: &Context, payload: &mut E::Payload) -> Result<bool, CoreError> {
    self.inner.root.events.emit_mut_in_scope::<E>(self.same_root_scope(src)?, payload).map_err(CoreError::from)
  }
  pub async fn emit_mut_async<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> {
    self.inner.root.events.emit_mut_async_in_scope::<E>(&self.inner.scope, payload).await
  }
  pub async fn emit_mut_async_with<E: EventKey<Mode = MutAsyncMode>>(&self, src: &Context, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> {
    self.inner.root.events.emit_mut_async_in_scope::<E>(self.same_root_scope(src)?, payload).await
  }
  fn reg_sync_mut<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(
    &self, l: F, o: EventOptions, once: bool,
  ) -> Result<Disposable, CoreError> {
    let f: ErasedSyncMutBox = Box::new(move |p: &mut dyn Any, ctrl: &mut EventControl| {
      let p = p.downcast_mut::<E::Payload>().ok_or_else(|| CoreError::custom(format!("event \"{}\" payload type mismatch", E::NAME)))?;
      catch_sync(E::NAME, || l(p, ctrl))
    });
    self.register::<E>(HookHandler::SyncMut(f), o, once)
  }
  fn reg_async_mut<
    E: EventKey<Mode = MutAsyncMode>,
    F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static,
  >(
    &self, l: F, o: EventOptions, once: bool,
  ) -> Result<Disposable, CoreError> {
    let l = Arc::new(l);
    let f: ErasedAsyncMutBox = Box::new(move |p: Box<dyn Any + Send>, ctrl: EventControl| match p.downcast::<E::Payload>() {
      Ok(p) => {
        let l = Arc::clone(&l);
        catch_async_call(E::NAME, move || {
          let fut = l(*p, ctrl);
          async move { fut.await.map(|(p, c)| (Box::new(p) as Box<dyn Any + Send>, c)) }
        })
      }
      Err(_) => Box::pin(ready(Err(CoreError::custom(format!("event \"{}\" payload type mismatch", E::NAME))))),
    });
    self.register::<E>(HookHandler::AsyncMut(f), o, once)
  }
  fn reg_sync<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions, once: bool) -> Result<Disposable, CoreError> {
    if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      let node = Arc::new(SyncListener::<E::Payload, _> { alive: AtomicBool::new(true), func: move |p: &E::Payload| l(p).map(|_| ()), _marker: std::marker::PhantomData });
      let node_emit = Arc::clone(&node);
      let typed: AnyArc = Arc::new(Arc::clone(&node) as Arc<dyn TypedSyncCallable<E::Payload>>);
      let alive = AliveCell::Shared(node);
      let emit: ErasedSyncBox = Box::new(move |p: &dyn Any| {
        let p = p.downcast_ref::<E::Payload>().ok_or_else(|| CoreError::custom(format!("event \"{}\" payload type mismatch", E::NAME)))?;
        catch_sync(E::NAME, || (node_emit.func)(p))
      });
      return self.register_with_alive::<E>(HookHandler::Sync { emit, typed, pack: pack_fast_sync::<E::Payload>, bail: None }, alive, o, once);
    }
    let typed_fn: TypedSync<E::Payload, E::Output> = Arc::new(move |p| catch_sync(E::NAME, || l(p)));
    let t2 = Arc::clone(&typed_fn);
    let bail = Some(Box::new(typed_fn) as Box<dyn Any + Send + Sync>);
    let node = Arc::new(SyncListener::<E::Payload, _> { alive: AtomicBool::new(true), func: move |p: &E::Payload| t2(p).map(|_| ()), _marker: std::marker::PhantomData });
    let node_emit = Arc::clone(&node);
    let typed: AnyArc = Arc::new(Arc::clone(&node) as Arc<dyn TypedSyncCallable<E::Payload>>);
    let alive = AliveCell::Shared(node);
    let emit: ErasedSyncBox = Box::new(move |p: &dyn Any| {
      let p = p.downcast_ref::<E::Payload>().ok_or_else(|| CoreError::custom(format!("event \"{}\" payload type mismatch", E::NAME)))?;
      (node_emit.func)(p)
    });
    self.register_with_alive::<E>(HookHandler::Sync { emit, typed, pack: pack_fast_sync::<E::Payload>, bail }, alive, o, once)
  }
  fn reg_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, o: EventOptions, once: bool,
  ) -> Result<Disposable, CoreError> {
    let l = Arc::new(l);
    let l_emit = Arc::clone(&l);
    let emit: ErasedAsyncBox = Box::new(move |p: AnyArc| match p.downcast::<E::Payload>() {
      Ok(p) => {
        let l = Arc::clone(&l_emit);
        catch_async_call(E::NAME, move || {
          let fut = l(p);
          async move { fut.await.map(|_| ()) }
        })
      }
      Err(_) => Box::pin(ready(Err(CoreError::custom(format!("event \"{}\" payload type mismatch", E::NAME))))),
    });
    let bail = (TypeId::of::<E::Output>() != TypeId::of::<()>()).then(|| {
      let typed: TypedAsync<E::Payload, E::Output> = Arc::new(move |p| {
        let l = Arc::clone(&l);
        catch_async_call(E::NAME, move || l(p))
      });
      Box::new(typed) as Box<dyn Any + Send + Sync>
    });
    self.register::<E>(HookHandler::Async { emit, bail }, o, once)
  }
  pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
    self.inner.root.events.with_entries(E::NAME, Ok(None), |entries| {
      let mut guard = self.inner.root.events.once_guard();
      for h in entries.iter().filter(|h| h.claim(&mut guard.fired, &self.inner.scope)) {
        let typed = match &h.handler {
          HookHandler::Sync { bail: Some(b), .. } => b.downcast_ref::<TypedSync<E::Payload, Option<R>>>(),
          _ => None,
        };
        match typed {
          Some(f) => match f(payload) {
            Ok(None) => continue,
            res => return res,
          },
          None => return Err(mismatch_err::<E>(h, HookKind::Sync, "bail output")),
        }
      }
      Ok(None)
    })
  }
  fn register<E: EventKey>(&self, handler: HookHandler, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
    self.register_with_alive::<E>(handler, AliveCell::Inline(AtomicBool::new(true)), options, once)
  }
  fn register_with_alive<E: EventKey>(&self, handler: HookHandler, alive: AliveCell, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
    let (owner, bus) = (self.clone(), Arc::clone(&self.inner.root.events));
    let fiber = owner.fiber();
    let priority = options.priority;
    let entry = Arc::new(HookEntry {
      slot: OnceLock::new(),
      disposable: OnceLock::new(),
      scope: owner.inner.scope.clone(),
      global: options.global,
      once,
      priority,
      fiber_id: fiber.id(),
      fiber_name: Arc::from(fiber.name()),
      label: options.label,
      alive,
      payload_ty: TypeId::of::<E::Payload>(),
      payload_name: type_name::<E::Payload>(),
      output_name: type_name::<E::Output>(),
      handler,
    });
    let (entry_d, bus_d) = (Arc::clone(&entry), Arc::clone(&bus));
    let disp = owner.fiber().effect_in_context(
      &owner,
      move || {
        Ok(EffectOutput::sync(move || {
          if entry_d.alive.get().swap(false, Ordering::SeqCst)
            && let Some((name, prio, key)) = entry_d.slot.get()
          {
            bus_d.remove(name, *prio, *key, &entry_d);
          }
          Ok(())
        }))
      },
      Some(E::NAME),
    )?;
    let _ = entry.disposable.set(Arc::downgrade(&disp.entry));
    if entry.alive.get().load(Ordering::Acquire) {
      let (name, key) = bus.insert(E::NAME, priority, Arc::clone(&entry), options.prepend);
      std::sync::atomic::fence(Ordering::SeqCst);
      if !entry.alive.get().load(Ordering::Acquire) {
        bus.remove(&name, priority, key, &entry);
      }
    }
    Ok(disp)
  }
  fn set_inner(&self, name: &str, typed_key: Option<TypeId>, value: AnyArc, check: Option<ValueCheckFn>) -> Result<(), CoreError> {
    self.fiber().assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(name.to_owned()))?;
    let (inner, realm) = (&self.inner.root.services, self.realm_id(name));
    let old = {
      let _w = lock(&inner.write_mu);
      let Some(binding) = inner.get_named_binding(name, realm) else {
        return Err(CoreError::CannotSetWithoutProvide(name.to_owned()));
      };
      if binding.ctx.fiber().id() != self.fiber().id() {
        return Err(CoreError::CannotSetInMultipleFibers(name.to_owned()));
      } else if binding.ctx.generation() != self.generation() || self.fiber().assert_running_generation(self.generation()).is_err() {
        return Err(CoreError::InactiveContext(name.to_owned()));
      }
      let (old_val, old_tid) = {
        let mut v = write(&binding.val);
        let r = (std::mem::replace(&mut v.value, Arc::clone(&value)), v.typed_key);
        (v.typed_key, v.check) = (typed_key, check);
        r
      };
      let entry = SlotEntry { provider: binding.ctx.fiber().clone(), binding: Arc::clone(&binding), value, check };
      (old_val, inner.write_slot(&binding.name, realm, binding.id, old_tid, typed_key, entry))
    };
    drop(old);
    inner.notify_if_ready(self, name, realm);
    Ok(())
  }
  fn validate_provide(&self, owner: &Context, name: &str) -> Result<(), CoreError> {
    let (fiber, rt) = (owner.fiber(), read(&owner.fiber().inner.data).runtime.clone());
    if rt.as_ref().is_some_and(|rt| !rt.provide_set.is_empty() && !rt.provide_set.contains(name)) {
      return Err(CoreError::custom(format!("component `{}` attempted to provide undeclared service `{name}`", fiber.name())));
    }
    let inject = fiber.inject();
    if !inject.has_required() {
      return Ok(());
    }
    let mut provs = fiber.live_provisions();
    if let Some(rt) = &rt {
      provs.extend(declared_provisions(&fiber.ctx(), &rt.provide));
    }
    provs.push((name.to_owned(), owner.realm_id(name)));
    self.inner.root.components.detect_cycle_for(fiber.id(), &fiber.name(), &fiber.ctx(), &inject, &provs)
  }
  pub async fn tick(&self) {
    self.inner.root.runtime.tick().await;
  }
  pub async fn flush(&self) {
    self.inner.root.runtime.wait_until(&self.inner.root.runtime.idle, || self.inner.root.runtime.active.load(Ordering::Acquire) == 0).await;
  }
  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    let Some(snap) = self.inner.root.events.snapshot(E::NAME) else { return Ok(None) };
    let mut guard = self.inner.root.events.once_guard();
    for h in snap.entries.iter().filter(|h| h.claim(&mut guard.fired, &self.inner.scope)) {
      let typed = match &h.handler {
        HookHandler::Async { bail: Some(b), .. } => b.downcast_ref::<TypedAsync<E::Payload, Option<R>>>(),
        _ => None,
      };
      match typed {
        Some(f) => match f(Arc::clone(&payload)).await {
          Ok(None) => continue,
          res => return res,
        },
        None => return Err(mismatch_err::<E>(h, HookKind::Async, "bail output")),
      }
    }
    Ok(None)
  }
  pub fn wait_for<E: EventKey<Mode = SyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    wait_with(signal, |tx| {
      self.once::<E, _>(
        move |p| {
          let _ = lock(&tx).take().map(|tx| tx.send(p.clone()));
          Ok(E::Output::default())
        },
        o,
      )
    })
  }
  pub fn wait_for_default<E: EventKey<Mode = SyncMode>>(&self, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    self.wait_for::<E>(EventOptions::default(), signal)
  }
  pub fn wait_for_async<E: EventKey<Mode = AsyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>>
  where
    E::Output: Default,
  {
    wait_with(signal, |tx| {
      self.once_async::<E, _, _>(
        move |p| {
          let _ = lock(&tx).take().map(|tx| tx.send(p));
          ready(Ok(E::Output::default()))
        },
        o,
      )
    })
  }
  pub fn wait_for_async_default<E: EventKey<Mode = AsyncMode>>(&self, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>>
  where
    E::Output: Default,
  {
    self.wait_for_async::<E>(EventOptions::default(), signal)
  }
  fn same_root_scope<'a>(&self, src: &'a Context) -> Result<&'a Scope, CoreError> {
    Arc::ptr_eq(&self.inner.root, &src.inner.root).then_some(&src.inner.scope).ok_or_else(|| CoreError::custom("cannot emit event with source context from a different root"))
  }
  pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async_in_scope::<E>(&self.inner.scope, payload).await
  }
  pub async fn emit_async_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async_parallel_in_scope::<E>(&self.inner.scope, payload, concurrency).await
  }
  pub async fn emit_async_parallel_with<E: EventKey<Mode = AsyncMode>>(&self, src: &Context, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), CoreError> {
    self.inner.root.events.emit_async_parallel_in_scope::<E>(self.same_root_scope(src)?, payload, concurrency).await.map_err(CoreError::from)
  }
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let Some(snap) = self.inner.root.events.snapshot(E::NAME) else { return catch_async_res(E::NAME, inner).await };
    let scope = self.inner.scope.clone();
    let layers: Vec<_> = snap
      .entries
      .iter()
      .filter(|h| h.matches(&scope) && h.alive.get().load(Ordering::Acquire))
      .map(|h| match &h.handler {
        HookHandler::Cascade(c) => {
          c.downcast_ref::<TypedAsyncCascade<E::Payload, E::Output>>().map(|f| (Arc::clone(h), Arc::clone(f))).ok_or_else(|| mismatch_err::<E>(h, HookKind::Cascade, "cascade output"))
        }
        HookHandler::Sync { .. } | HookHandler::Async { .. } | HookHandler::SyncMut(_) | HookHandler::AsyncMut(_) => Err(mismatch_err::<E>(h, HookKind::Cascade, "cascade output")),
      })
      .collect::<Result<_, _>>()?;
    build_cascade(
      0,
      Arc::new(layers),
      E::NAME,
      Arc::new(move |(e, f): &(Arc<HookEntry>, TypedAsyncCascade<E::Payload, E::Output>), next| (e.matches(&scope) && e.alive.get().load(Ordering::Acquire)).then(|| f(Arc::clone(&payload), next))),
      Arc::new(Mutex::new(Some(inner))),
    )()
    .await
  }
  fn provide_inner(&self, name: Arc<str>, typed_key: Option<TypeId>, value: AnyArc, check: Option<ValueCheckFn>, register_contender: bool) -> Result<Disposable, CoreError> {
    let (inner, owner, realm) = (Arc::clone(&self.inner.root.services), self.clone(), self.realm_id(&name));
    if !owner.fiber().is_root() {
      owner.root().validate_provide(&owner, &name)?;
    }
    let binding = Arc::new(ServiceBinding {
      id: NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed),
      name: Arc::clone(&name),
      ctx: owner.clone(),
      realm,
      val: RwLock::new(BindingValue { value: Arc::clone(&value), typed_key, check }),
      dependents: Mutex::new(ServiceDependents::default()),
      release_notify: Notify::new(),
    });
    let (owner_e, label) = (owner.clone(), Arc::clone(&name));
    owner.fiber().effect_with_entry(&owner, move || {
      let conflict = {
        let _w = lock(&inner.write_mu);
        if let Some(ex) = inner.get_named_binding(&name, realm) {
          let registered = if register_contender && !owner_e.fiber().is_root() && ex.ctx.fiber().id() != owner_e.fiber().id() {
            let mut cs = lock(&inner.contenders);
            cs.retain_mut(|b| {
              b.retain(|_, w| w.strong_count() > 0);
              !b.is_empty()
            });
            cs.entry_or_default(Arc::clone(&name), realm).insert(owner_e.fiber().id(), Arc::downgrade(&owner_e.fiber().inner));
            true
          } else {
            false
          };
          Some((ex.ctx.fiber().name(), registered))
        } else {
          let entry = SlotEntry { provider: binding.ctx.fiber().clone(), binding: Arc::clone(&binding), value, check };
          drop(inner.write_slot(&name, realm, binding.id, None, typed_key, entry));
          None
        }
      };
      if let Some((owner_name, registered)) = conflict {
        if registered {
          let disposed = {
            let mut d = write(&owner_e.fiber().inner.data);
            if d.disposed {
              true
            } else {
              if !d.contender_keys.iter().any(|(n, r)| *r == realm && n.as_ref() == name.as_ref()) {
                d.contender_keys.push((Arc::clone(&name), realm));
              }
              false
            }
          };
          if disposed {
            inner.remove_contender(owner_e.fiber().id(), &[(Arc::clone(&name), realm)]);
          }
        }
        return Err(CoreError::AlreadyRegistered { service: name.as_ref().to_owned(), owner: owner_name });
      }
      owner_e.fiber().add_provision(Arc::clone(&binding));
      inner.notify_if_ready(&owner_e, &name, realm);
      Ok(EffectEntry::from_internal(InternalDisposer::Provider { svcs: Arc::clone(&inner), binding: Arc::clone(&binding) }, Some(label.as_ref()), Some(Arc::downgrade(&owner_e.fiber().inner))))
    })
  }
  pub fn try_replace(&self, old: &Component, new_comp: Component) -> Result<Vec<Fiber>, CoreError> {
    let comps = &self.inner.root.components;
    let old_id = comps.resolve_alias_id(old.id);
    let (mut overrides, mut overlay, mut replaced_ids) = (HashMap::new(), HashMap::<String, Vec<u64>>::new(), Vec::new());
    if let Some(old_rt) = read(&comps.runtimes).get(&old_id).cloned() {
      let inherit_live = new_comp.provide.is_empty() && old_rt.provide.is_empty();
      for f in old_rt.fibers() {
        let (fid, fctx) = (f.id(), f.ctx());
        let provide = if inherit_live { f.live_provisions() } else { declared_provisions(&fctx, &new_comp.provide) };
        for (svc, _) in &provide {
          let ids = overlay.entry(svc.clone()).or_default();
          if !ids.contains(&fid) {
            ids.push(fid);
          }
        }
        overrides.insert(fid, OverrideSpec { name: new_comp.name.clone().unwrap_or_else(|| f.name()), ctx: fctx, inject: &new_comp.inject, provide });
        replaced_ids.push(fid);
      }
    }
    replaced_ids.sort_unstable();
    for start_id in replaced_ids {
      let spec = &overrides[&start_id];
      if spec.inject.has_required()
        && !spec.provide.is_empty()
        && let Some(cycle) = cycle_dfs(comps, start_id, start_id, &overrides, &overlay, &mut HashMap::new(), &mut vec![start_id], &mut HashSet::from([start_id]))
      {
        return Err(CoreError::CircularDependency { component: Some(spec.name.clone()), cycle });
      }
    }
    let same_id = old_id == new_comp.id;
    let (old_rt, new_rt, dropped_comp) = {
      let mut rts = write(&comps.runtimes);
      let (prev, fresh) = if same_id {
        let Some(slot) = rts.get_mut(&old_id) else { return Ok(Vec::new()) };
        let fresh = ComponentRuntime::from_component(&new_comp);
        (std::mem::replace(slot, Arc::clone(&fresh)), fresh)
      } else {
        let Some(old_rt) = rts.get(&old_id).cloned() else { return Ok(Vec::new()) };
        let new_rt = Arc::clone(rts.entry(new_comp.id).or_insert_with(|| ComponentRuntime::from_component(&new_comp)));
        (old_rt, new_rt)
      };
      let mut aliases = write(&comps.aliases);
      let dropped = aliases.retarget(old_id, &new_comp);
      comps.alias_count.store(aliases.targets.len(), Ordering::Release);
      (prev, fresh, dropped)
    };
    drop(dropped_comp);
    let updated = old_rt.fibers();
    updated.iter().for_each(|f| f.replace_runtime(Arc::clone(&new_rt), new_comp.inject.clone()));
    if !same_id {
      comps.remove_if_drained(&old_rt);
    }
    comps.remove_if_drained(&new_rt);
    Ok(updated)
  }
  pub fn use_component_with(&self, component: Component, config: AnyArc, options: FiberOptions) -> Result<Fiber, CoreError> {
    let comps = &self.inner.root.components;
    let component = comps.resolve_alias(&component);
    let owner = self.clone();
    owner.fiber().assert_running_generation(owner.generation())?;
    if component.inject.has_required() && !component.provide.is_empty() {
      let name = component.name.clone().unwrap_or_else(|| format!("component#{}", component.id));
      comps.detect_cycle_for(0, &name, &owner, &component.inject, &declared_provisions(&owner, &component.provide))?;
    }
    let runtime = comps.get_or_insert_runtime(&component);
    let fiber = Fiber::build(
      NEXT_FIBER_ID.fetch_add(1, Ordering::Relaxed),
      false,
      Arc::clone(&owner.inner.root),
      Some(owner.clone()),
      options,
      FiberData { state: FiberState::Pending, config: Some(config), inject: component.inject, runtime: Some(Arc::clone(&runtime)), ..FiberData::default() },
    );
    write(&fiber.inner.data).ctx = Some(owner.map_inner(|i| (i.fiber, i.generation) = (fiber.clone(), 0)));
    runtime.add_fiber(fiber.clone());
    let f_disp = fiber.clone();
    let owner_weak = Arc::downgrade(&owner.fiber().inner);
    let parent_disp = owner.fiber().effect_with_entry(&owner, move || Ok(EffectEntry::from_internal(InternalDisposer::ChildFiber(f_disp), Some("fiber"), Some(owner_weak)))).inspect_err(|_| {
      runtime.remove_fiber(fiber.id());
      comps.remove_if_drained(&runtime);
      write(&fiber.inner.data).ctx = None;
    })?;
    write(&fiber.inner.data).parent_disposer = Some(parent_disp);
    if !runtime.provide.is_empty() {
      let mut idx = write(&comps.providers);
      runtime.provide.iter().for_each(|svc| idx.add(&fiber, svc));
    }
    self.inner.root.services.update_watchers(&fiber, &fiber.ctx(), &Inject::empty(), &fiber.inject());
    fiber.trigger_reevaluate();
    Ok(fiber)
  }
}

fn into_any_arc<C: Any + Send + Sync + 'static>(config: C) -> AnyArc {
  let mut opt = Some(config);
  if let Some(any_arc) = (&mut opt as &mut dyn Any).downcast_mut::<Option<AnyArc>>()
    && let Some(arc) = any_arc.take()
  {
    return arc;
  }
  Arc::new(opt.expect("config present"))
}

// --- Services, scoped handles, and registry ---

type ValueCheckFn = fn(&(dyn Any + Send + Sync), &Context) -> bool;
static NEXT_BINDING_ID: AtomicU64 = AtomicU64::new(1);

fn typed_check<S: Service>(value: &(dyn Any + Send + Sync), ctx: &Context) -> bool {
  value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))
}

fn check_admission(ctx: &Context, name: &str) -> Option<(Option<Fiber>, bool)> {
  if ctx.fiber().is_root() {
    return Some((None, false));
  }
  let ((realm, iso_ver), prefix, mut cur) = (ctx.realm_and_version(name), name.split_once('.').map(|(p, _)| p), Some(ctx));
  while let Some(cur_ctx) = cur {
    if cur_ctx.realm_and_version(name).1 != iso_ver {
      break;
    }
    let f = cur_ctx.fiber();
    let check_inject = !f.is_root() && f.inner.parent.as_ref().map_or(0, |p| p.realm_and_version(name).1) == iso_ver;
    let d = read(&f.inner.data);
    if d.provisions.contains(name, realm) {
      return Some((Some(f.clone()), false));
    }
    if check_inject && let Some(req) = d.inject.requirement(name).or_else(|| prefix.and_then(|p| d.inject.requirement(p))) {
      return Some((Some(f.clone()), !req));
    }
    drop(d);
    cur = (!f.is_root() && check_inject).then(|| f.inner.parent.as_ref()).flatten();
  }
  None
}

pub trait Service: Any + Send + Sync + 'static {
  const NAME: &'static str;
  type Metadata: Clone + Default + Send + Sync + 'static;
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.last().cloned().unwrap_or_default()
  }
  fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata {
    self.resolve_intercept_with_caller(ctx, None)
  }
  fn resolve_intercept_with_caller(&self, use_site: &Context, caller: Option<&Context>) -> Self::Metadata {
    let target = caller.unwrap_or(use_site);
    let leading = check_admission(target, Self::NAME).and_then(|(f, _)| {
      let f = f?;
      let d = read(&f.inner.data);
      (!d.provisions.contains(Self::NAME, target.realm_id(Self::NAME))).then(|| d.inject.get_metadata::<Self::Metadata>(Self::NAME))?
    });
    self.merge_intercept(&use_site.collect_intercepts::<Self::Metadata>(Self::NAME, leading))
  }
  fn filter(&self, service_ctx: &Context, target: &Context) -> bool {
    service_ctx.realm_id(Self::NAME) == target.realm_id(Self::NAME)
  }
  fn check(&self, _dependent_ctx: &Context) -> bool {
    true
  }
}

pub trait CallableService: Service {
  type Input;
  type Output;
  fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output;
}

pub struct Scoped<T: ?Sized> {
  service: Arc<T>,
  use_site: Context,
  caller: Option<Context>,
}
impl<T: ?Sized> Clone for Scoped<T> {
  fn clone(&self) -> Self {
    self.extend(Arc::clone(&self.service))
  }
}
impl<T: ?Sized> Scoped<T> {
  pub fn into_inner(self) -> Arc<T> {
    self.service
  }
  pub fn inner(&self) -> &Arc<T> {
    &self.service
  }
  pub fn caller(&self) -> &Context {
    self.caller.as_ref().unwrap_or(&self.use_site)
  }
  pub fn extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U> {
    Scoped { service: derived, use_site: self.use_site.clone(), caller: self.caller.clone() }
  }
}
impl<T: Service> Scoped<T> {
  pub fn resolve_intercept(&self) -> T::Metadata {
    self.service.resolve_intercept_with_caller(&self.use_site, Some(self.caller()))
  }
}
impl<T: CallableService> Scoped<T> {
  pub fn call(&self, input: T::Input) -> T::Output {
    self.service.invoke(self, input)
  }
}
impl<T: ?Sized> Deref for Scoped<T> {
  type Target = T;
  fn deref(&self) -> &Self::Target {
    &self.service
  }
}
impl<T: ?Sized> fmt::Debug for Scoped<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Scoped").field("service", &type_name::<T>()).field("use_site", &self.use_site).field("caller", self.caller()).finish()
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}
event_key!(pub ServiceEvent => "service", ServiceChangePayload);

struct BindingValue {
  value: AnyArc,
  typed_key: Option<TypeId>,
  check: Option<ValueCheckFn>,
}
#[derive(Default)]
struct ServiceDependents {
  unregistered: bool,
  map: FastMap<u64, Fiber>,
}
struct ServiceBinding {
  id: u64,
  name: Arc<str>,
  ctx: Context,
  realm: RealmId,
  val: RwLock<BindingValue>,
  dependents: Mutex<ServiceDependents>,
  release_notify: Notify,
}
impl ServiceBinding {
  fn try_add_dependent(&self, fiber: &Fiber, svcs: &ServiceRegistryInner) -> bool {
    let mut d = lock(&self.dependents);
    if d.unregistered || !self.ctx.fiber().is_ready() || !svcs.has_binding_id(&self.name, self.realm, self.id) {
      return false;
    }
    d.map.entry(fiber.id()).or_insert_with(|| fiber.clone());
    true
  }
  fn remove_dependent(&self, fiber_id: u64) {
    let empty = {
      let mut d = lock(&self.dependents);
      d.map.remove(&fiber_id).is_some() && d.map.is_empty()
    };
    if empty {
      self.release_notify.notify_waiters();
    }
  }
}

#[derive(Clone)]
struct SlotEntry {
  binding: Arc<ServiceBinding>,
  provider: Fiber,
  value: AnyArc,
  check: Option<ValueCheckFn>,
}
impl SlotEntry {
  #[inline]
  fn visible_to(&self, ctx: &Context) -> bool {
    self.provider.is_ready() || self.provider.is_ancestor_of(ctx.fiber())
  }
}

type WeakFiberBuckets = RealmMap<FastMap<u64, Weak<FiberInner>>>;

type AdmKey = (u64, RealmId, TypeId);
type AdmVal = (AdmTarget, bool, u64, Option<SlotEntry>);
type NamedShardMap = FastMap<Arc<str>, Vec<(RealmId, SlotEntry)>>;
type TypedShardVec = Vec<((TypeId, RealmId), SlotEntry)>;
type WriteSlotOld = (Arc<NamedShardMap>, [Option<Arc<TypedShardVec>>; 2]);

#[derive(Clone)]
enum AdmTarget {
  SelfFiber,
  Ancestor(Weak<FiberInner>),
}
#[derive(Clone)]
struct FiberAdmCache {
  epoch: u64,
  entries: Vec<(AdmKey, AdmVal)>,
}

const SVC_SHARDS: usize = 64;

#[repr(align(64))]
#[derive(Default)]
struct NamedShard {
  epoch: AtomicU64,
  map: ArcSwap<NamedShardMap>,
}
#[derive(Default)]
struct TypedShard {
  map: ArcSwap<TypedShardVec>,
}

struct ServiceRegistryInner {
  write_mu: Mutex<()>,
  global_adm_epoch: AtomicU64,
  hasher: FastRandomState,
  named_shards: [NamedShard; SVC_SHARDS],
  typed_shards: [TypedShard; SVC_SHARDS],
  watchers: RwLock<WeakFiberBuckets>,
  contenders: Mutex<WeakFiberBuckets>,
}
impl Default for ServiceRegistryInner {
  fn default() -> Self {
    Self {
      write_mu: Mutex::new(()),
      global_adm_epoch: AtomicU64::new(0),
      hasher: FastRandomState::default(),
      named_shards: std::array::from_fn(|_| NamedShard::default()),
      typed_shards: std::array::from_fn(|_| TypedShard::default()),
      watchers: RwLock::default(),
      contenders: Mutex::default(),
    }
  }
}
impl ServiceRegistryInner {
  #[inline]
  fn named_shard(&self, name: &str) -> &NamedShard {
    &self.named_shards[name_shard_idx::<SVC_SHARDS>(name)]
  }
  #[inline]
  fn typed_shard(&self, tid: TypeId, realm: RealmId) -> &TypedShard {
    &self.typed_shards[(self.hasher.hash_one((tid, realm)) as usize) & (SVC_SHARDS - 1)]
  }
  #[inline]
  fn with_named_slot<R>(&self, name: &str, realm: RealmId, f: impl FnOnce(&SlotEntry) -> R) -> Option<R> {
    let map = self.named_shard(name).map.load();
    map.get(name)?.iter().find(|(r, _)| *r == realm).map(|(_, e)| f(e))
  }
  #[inline]
  fn with_slot<R>(&self, name: &str, typed: Option<TypeId>, realm: RealmId, f: impl FnOnce(&SlotEntry) -> R) -> Option<R> {
    if let Some(tid) = typed {
      let tvec = self.typed_shard(tid, realm).map.load();
      if let Some((_, e)) = tvec.iter().find(|(k, _)| *k == (tid, realm)) {
        return Some(f(e));
      }
    }
    self.with_named_slot(name, realm, f)
  }
  fn get_named_binding(&self, name: &str, realm: RealmId) -> Option<Arc<ServiceBinding>> {
    self.with_named_slot(name, realm, |e| Arc::clone(&e.binding))
  }
  fn notify_if_ready(&self, ctx: &Context, name: &str, realm: RealmId) {
    if ctx.fiber().is_ready() {
      self.notify_service_change(ctx, name, realm);
    }
  }
  fn has_binding_id(&self, name: &str, realm: RealmId, id: u64) -> bool {
    self.with_named_slot(name, realm, |e| e.binding.id == id).unwrap_or(false)
  }
  fn lookup_slot(&self, name: &str, typed: Option<TypeId>, realm: RealmId, check_ctx: &Context, strict: bool) -> Option<Arc<ServiceBinding>> {
    let (b, v, c) = self
      .with_slot(name, typed, realm, |e| (e.provider.is_ready() || (!strict && e.provider.is_ancestor_of(check_ctx.fiber()))).then(|| (Arc::clone(&e.binding), Arc::clone(&e.value), e.check)))??;
    c.is_none_or(|f| f(v.as_ref(), check_ctx)).then_some(b)
  }
  #[inline]
  fn try_get<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, typed: Option<TypeId>) -> Option<Scoped<T>> {
    let (val, check) = self.with_slot(name, typed, ctx.realm_id(name), |e| e.visible_to(ctx).then(|| (Arc::clone(&e.value), e.check)))??;
    let service = val.downcast::<T>().ok()?;
    check.is_none_or(|c| c(service.as_ref(), ctx)).then(|| Scoped { service, use_site: ctx.clone(), caller: None })
  }
  #[inline]
  fn try_get_typed<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
    let (val, check) = self.with_slot(S::NAME, Some(TypeId::of::<S>()), ctx.realm_id(S::NAME), |e| e.visible_to(ctx).then(|| (Arc::clone(&e.value), e.check)))??;
    let service = val.downcast::<S>().ok()?;
    (check.is_none() || service.check(ctx)).then(|| Scoped { service, use_site: ctx.clone(), caller: None })
  }
  #[inline]
  fn check_err<T: Any + Send + Sync + 'static>(val: &AnyArc, ctx: &Context, name: &str, check: Option<ValueCheckFn>) -> CoreError {
    if check.is_some_and(|c| !c(val.as_ref(), ctx)) { CoreError::NotProvided(name.to_owned()) } else { CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() } }
  }
  #[inline]
  fn resolve<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, typed: Option<TypeId>) -> Result<Scoped<T>, CoreError> {
    self.resolve_slot(ctx, name, typed, |val, check| match Arc::clone(val).downcast::<T>() {
      Ok(service) if check.is_none_or(|c| c(service.as_ref(), ctx)) => Ok(Scoped { service, use_site: ctx.clone(), caller: None }),
      Ok(_) => Err(CoreError::NotProvided(name.to_owned())),
      Err(val) => Err(Self::check_err::<T>(&val, ctx, name, check)),
    })
  }
  #[inline]
  fn resolve_typed<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    self.resolve_slot(ctx, S::NAME, Some(TypeId::of::<S>()), |val, check| match Arc::clone(val).downcast::<S>() {
      Ok(service) if check.is_none() || service.check(ctx) => Ok(Scoped { service, use_site: ctx.clone(), caller: None }),
      Ok(_) => Err(CoreError::NotProvided(S::NAME.to_owned())),
      Err(val) => Err(Self::check_err::<S>(&val, ctx, S::NAME, check)),
    })
  }
  #[inline]
  fn resolve_borrowed<T: Any + Send + Sync + 'static, R>(&self, ctx: &Context, name: &str, typed: Option<TypeId>, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> {
    self.resolve_slot(ctx, name, typed, |val, check| match val.downcast_ref::<T>() {
      Some(s) if check.is_none_or(|c| c(val.as_ref(), ctx)) => Ok(f(s)),
      Some(_) => Err(CoreError::NotProvided(name.to_owned())),
      None => Err(Self::check_err::<T>(val, ctx, name, check)),
    })
  }
  #[inline]
  fn resolve_borrowed_typed<S: Service, R>(&self, ctx: &Context, f: impl FnOnce(&S) -> R) -> Result<R, CoreError> {
    self.resolve_slot(ctx, S::NAME, Some(TypeId::of::<S>()), |val, check| match val.downcast_ref::<S>() {
      Some(s) if check.is_none() || s.check(ctx) => Ok(f(s)),
      Some(_) => Err(CoreError::NotProvided(S::NAME.to_owned())),
      None => Err(Self::check_err::<S>(val, ctx, S::NAME, check)),
    })
  }
  fn wake_contenders(&self, name: &str, realm: RealmId) {
    if self.with_named_slot(name, realm, |_| ()).is_none() {
      let fibers: Vec<Fiber> = lock(&self.contenders).remove(name, realm).into_iter().flat_map(|m| m.into_values()).filter_map(|w| w.upgrade().map(|inner| Fiber { inner })).collect();
      fibers.into_iter().for_each(|f| f.retry_contender());
    }
  }
  fn remove_contender(&self, fid: u64, keys: &[(Arc<str>, RealmId)]) {
    let mut cs = lock(&self.contenders);
    for (name, realm) in keys {
      let empty = cs.get_mut(name, *realm).is_some_and(|b| {
        b.remove(&fid);
        b.retain(|_, w| w.strong_count() > 0);
        b.is_empty()
      });
      if empty {
        cs.remove(name, *realm);
      }
    }
  }
  fn write_slot(&self, name: &Arc<str>, realm: RealmId, binding_id: u64, old_tid: Option<TypeId>, typed_key: Option<TypeId>, entry: SlotEntry) -> WriteSlotOld {
    let nshard = self.named_shard(name);
    let mut nnext = (**nshard.map.load()).clone();
    let list = nnext.entry(Arc::clone(name)).or_default();
    if let Some((_, cur)) = list.iter_mut().find(|(r, _)| *r == realm) {
      *cur = entry.clone();
    } else {
      list.push((realm, entry.clone()));
    }
    let old_n = nshard.map.swap(Arc::new(nnext));
    let mut old_t = [None, None];
    if let Some(t) = old_tid.filter(|&t| Some(t) != typed_key) {
      let tshard = self.typed_shard(t, realm);
      let cur = tshard.map.load();
      if let Some(pos) = cur.iter().position(|(k, e)| *k == (t, realm) && e.binding.id == binding_id) {
        let mut tnext = (**cur).clone();
        tnext.swap_remove(pos);
        old_t[0] = Some(tshard.map.swap(Arc::new(tnext)));
      }
    }
    if let Some(tid) = typed_key {
      let tshard = self.typed_shard(tid, realm);
      let mut tnext = (**tshard.map.load()).clone();
      if let Some((_, cur)) = tnext.iter_mut().find(|(k, _)| *k == (tid, realm)) {
        *cur = entry;
      } else {
        tnext.push(((tid, realm), entry));
      }
      old_t[1] = Some(tshard.map.swap(Arc::new(tnext)));
    }
    nshard.epoch.fetch_add(1, Ordering::Release);
    (old_n, old_t)
  }
  fn remove_from_table(&self, binding: &ServiceBinding) -> bool {
    let (removed, old) = {
      let _w = lock(&self.write_mu);
      let nshard = self.named_shard(&binding.name);
      let cur = nshard.map.load();
      if cur.get(binding.name.as_ref()).and_then(|l| l.iter().find(|(r, _)| *r == binding.realm)).is_some_and(|(_, e)| e.binding.id == binding.id) {
        let tid = read(&binding.val).typed_key;
        let mut nnext = (**cur).clone();
        if let Some(list) = nnext.get_mut(binding.name.as_ref()) {
          if let Some(pos) = list.iter().position(|(r, _)| *r == binding.realm) {
            list.swap_remove(pos);
          }
          if list.is_empty() {
            nnext.remove(binding.name.as_ref());
          }
        }
        let old_n = nshard.map.swap(Arc::new(nnext));
        let old_t = tid.and_then(|t| {
          let tshard = self.typed_shard(t, binding.realm);
          let tcur = tshard.map.load();
          tcur.iter().position(|(k, e)| *k == (t, binding.realm) && e.binding.id == binding.id).map(|pos| {
            let mut tnext = (**tcur).clone();
            tnext.swap_remove(pos);
            tshard.map.swap(Arc::new(tnext))
          })
        });
        nshard.epoch.fetch_add(1, Ordering::Release);
        (true, Some((old_n, old_t)))
      } else {
        (false, None)
      }
    };
    drop(old);
    removed
  }
  #[inline]
  fn invalidate_service_admission(&self, name: &str) {
    self.named_shard(name).epoch.fetch_add(1, Ordering::AcqRel);
  }
  #[inline]
  fn invalidate_global_admission(&self) {
    self.global_adm_epoch.fetch_add(1, Ordering::AcqRel);
  }
  fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
    if old_inject.is_empty() && new_inject.is_empty() {
      return;
    }
    let (mut watchers, fid, weak) = (write(&self.watchers), fiber.id(), Arc::downgrade(&fiber.inner));
    for name in old_inject.keys().filter(|n| !new_inject.contains(n)) {
      let realm = ctx.realm_id(name);
      if watchers.get_mut(name, realm).is_some_and(|b| {
        b.remove(&fid);
        b.is_empty()
      }) {
        watchers.remove(name, realm);
      }
    }
    for name in new_inject.keys().filter(|n| !old_inject.contains(n)) {
      watchers.entry_or_default(Arc::from(name), ctx.realm_id(name)).insert(fid, Weak::clone(&weak));
    }
  }
  fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId) {
    let (mut candidates, mut has_dead) = (Vec::new(), false);
    if let Some(bucket) = read(&self.watchers).get(name, realm) {
      for w in bucket.values() {
        match w.upgrade() {
          Some(inner) => candidates.push(Fiber { inner }),
          None => has_dead = true,
        }
      }
    }
    if has_dead {
      let mut w = write(&self.watchers);
      if w.get_mut(name, realm).is_some_and(|b| {
        b.retain(|_, wk| wk.strong_count() > 0);
        b.is_empty()
      }) {
        w.remove(name, realm);
      }
    }
    candidates.into_iter().for_each(|f| f.trigger_reevaluate());
    if ctx.has_hooks_of::<ServiceEvent>() {
      let _ = ctx.emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm });
    }
  }
  fn unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool) -> bool {
    let removed = self.remove_from_table(binding);
    binding.ctx.fiber().remove_provision(binding);
    if removed {
      let deps: Vec<Fiber> = {
        let mut d = lock(&binding.dependents);
        d.unregistered = true;
        d.map.values().cloned().collect()
      };
      if notify {
        self.notify_service_change(&binding.ctx, &binding.name, binding.realm);
      }
      deps.into_iter().for_each(|dep| dep.trigger_reevaluate());
    }
    removed
  }
  #[cold]
  fn populate_adm(&self, ctx: &Context, name: &str, key: Option<AdmKey>, g_epoch: u64, s_epoch: u64) -> Result<Option<Fiber>, CoreError> {
    let (adm_f, opt) = check_admission(ctx, name).ok_or_else(|| CoreError::NotInjected(name.to_owned()))?;
    if let Some(ref f) = adm_f {
      if let Some(k @ (_, realm, tid)) = key {
        let slot = self.with_slot(name, Some(tid), realm, Clone::clone);
        let target = if f.id() == ctx.fiber().id() { AdmTarget::SelfFiber } else { AdmTarget::Ancestor(Arc::downgrade(&f.inner)) };
        let shard = self.named_shard(name);
        if self.global_adm_epoch.load(Ordering::Acquire) == g_epoch && shard.epoch.load(Ordering::Acquire) == s_epoch {
          ctx.fiber().inner.adm_cache.rcu(|cur| {
            if cur.as_ref().is_some_and(|c| c.epoch > g_epoch) {
              return cur.clone();
            }
            let mut entries = match cur.as_deref() {
              Some(c) if c.epoch == g_epoch => c.entries.clone(),
              _ => Vec::with_capacity(4),
            };
            if let Some((_, val)) = entries.iter_mut().find(|(ek, _)| *ek == k) {
              *val = (target.clone(), opt, s_epoch, slot.clone());
            } else {
              if entries.len() >= 64 {
                entries.clear();
              }
              entries.push((k, (target.clone(), opt, s_epoch, slot.clone())));
            }
            Some(Arc::new(FiberAdmCache { epoch: g_epoch, entries }))
          });
        }
      }
      if !opt && !f.is_active_or_unloading() {
        return Err(CoreError::InactiveContext(name.to_owned()));
      }
    }
    Ok(adm_f)
  }
  #[inline]
  fn resolve_slot<R>(&self, ctx: &Context, name: &str, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>) -> Result<R, CoreError> {
    if ctx.fiber().is_root() {
      return self.with_slot(name, typed, ctx.realm_id(name), |e| e.visible_to(ctx).then(|| f(&e.value, e.check))).flatten().unwrap_or_else(|| Err(CoreError::NotProvided(name.to_owned())));
    }
    let (realm, iso_ver) = ctx.realm_and_version(name);
    let g_epoch = self.global_adm_epoch.load(Ordering::Acquire);
    let s_epoch = self.named_shard(name).epoch.load(Ordering::Acquire);
    let mut cached_target: Option<AdmTarget> = None;
    let mut adm_fiber: Option<Fiber> = None;
    if let Some(tid) = typed {
      let adm = ctx.fiber().inner.adm_cache.load();
      if let Some(cache) = adm.as_ref()
        && cache.epoch == g_epoch
        && let Some((_, (target, opt, se, slot))) = cache.entries.iter().find(|(k, _)| *k == (iso_ver, realm, tid))
        && *se == s_epoch
      {
        match target {
          AdmTarget::SelfFiber => {
            if !*opt && !ctx.fiber().is_active_or_unloading() {
              return Err(CoreError::InactiveContext(name.to_owned()));
            }
            if let Some(e) = slot.as_ref().filter(|e| e.visible_to(ctx)) {
              return f(&e.value, e.check);
            }
            cached_target = Some(AdmTarget::SelfFiber);
          }
          AdmTarget::Ancestor(w) => {
            if !*opt {
              let af = w.upgrade().map(|inner| Fiber { inner });
              if !af.as_ref().is_some_and(Fiber::is_active_or_unloading) {
                return Err(CoreError::InactiveContext(name.to_owned()));
              }
              if let Some(e) = slot.as_ref().filter(|e| e.visible_to(ctx)) {
                return f(&e.value, e.check);
              }
              adm_fiber = af;
            } else {
              if let Some(e) = slot.as_ref().filter(|e| e.visible_to(ctx)) {
                return f(&e.value, e.check);
              }
              cached_target = Some(AdmTarget::Ancestor(Weak::clone(w)));
            }
          }
        }
      } else {
        drop(adm);
        adm_fiber = self.populate_adm(ctx, name, Some((iso_ver, realm, tid)), g_epoch, s_epoch)?;
      }
    } else {
      adm_fiber = self.populate_adm(ctx, name, None, g_epoch, s_epoch)?;
    }
    let mut f = Some(f);
    if let Some(res) = self.with_slot(name, typed, realm, |e| e.visible_to(ctx).then(|| f.take().expect("unused")(&e.value, e.check))).flatten() {
      return res;
    }
    let af = match (adm_fiber, cached_target) {
      (Some(af), _) => Some(af),
      (None, Some(AdmTarget::SelfFiber)) => Some(ctx.fiber().clone()),
      (None, Some(AdmTarget::Ancestor(w))) => w.upgrade().map(|inner| Fiber { inner }),
      (None, None) => None,
    };
    let bound = af.as_ref().and_then(|af| read(&af.inner.data).dependencies.get(name, realm).cloned()).ok_or_else(|| CoreError::NotProvided(name.to_owned()))?;
    let (val, check) = {
      let v = read(&bound.val);
      (Arc::clone(&v.value), v.check)
    };
    f.expect("unused")(&val, check)
  }
}

// --- Components, dependency graph, and registry ---

static NEXT_COMPONENT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct FiberErrorReport {
  pub fiber: Fiber,
  pub error: CoreError,
}
event_key!(pub ErrorEvent => "error", FiberErrorReport);

#[derive(Clone)]
struct InjectEntry {
  required: bool,
  metadata: Option<AnyArc>,
}

#[derive(Clone)]
pub struct Inject {
  entries: FastMap<String, InjectEntry>,
  required: Arc<[String]>,
  optional: Arc<[String]>,
}
impl Default for Inject {
  fn default() -> Self {
    Self { entries: FastMap::default(), required: Arc::from([]), optional: Arc::from([]) }
  }
}
impl Inject {
  fn rebuild_slices(&mut self) {
    let mut req: Vec<String> = self.entries.iter().filter(|(_, e)| e.required).map(|(k, _)| k.clone()).collect();
    let mut opt: Vec<String> = self.entries.iter().filter(|(_, e)| !e.required).map(|(k, _)| k.clone()).collect();
    req.sort();
    opt.sort();
    self.required = Arc::from(req);
    self.optional = Arc::from(opt);
  }
  pub fn empty() -> Self {
    Self::default()
  }
  pub fn of<S: Service>() -> Self {
    Self::empty().require::<S>()
  }
  pub fn from_names<I: IntoIterator<Item = S>, S: Into<String>>(names: I) -> Self {
    let mut inj = Self { entries: names.into_iter().map(|n| (n.into(), InjectEntry { required: true, metadata: None })).collect(), required: Arc::from([]), optional: Arc::from([]) };
    inj.rebuild_slices();
    inj
  }
  fn insert(mut self, name: String, required: bool, metadata: Option<AnyArc>) -> Self {
    self.entries.insert(name, InjectEntry { required, metadata });
    self.rebuild_slices();
    self
  }
  pub fn require<S: Service>(self) -> Self {
    self.insert(S::NAME.to_owned(), true, None)
  }
  pub fn require_meta<S: Service>(self, metadata: S::Metadata) -> Self {
    self.with_named_meta(S::NAME, metadata)
  }
  pub fn with_name(self, name: impl Into<String>) -> Self {
    self.insert(name.into(), true, None)
  }
  pub fn with_named_meta<M: Any + Send + Sync + 'static>(self, name: impl Into<String>, metadata: M) -> Self {
    self.insert(name.into(), true, Some(Arc::new(metadata)))
  }
  pub fn optional<S: Service>(self) -> Self {
    self.insert(S::NAME.to_owned(), false, None)
  }
  pub fn optional_meta<S: Service>(self, metadata: S::Metadata) -> Self {
    self.optional_named_meta(S::NAME, metadata)
  }
  pub fn optional_name(self, name: impl Into<String>) -> Self {
    self.insert(name.into(), false, None)
  }
  pub fn optional_named_meta<M: Any + Send + Sync + 'static>(self, name: impl Into<String>, metadata: M) -> Self {
    self.insert(name.into(), false, Some(Arc::new(metadata)))
  }
  pub fn contains(&self, name: &str) -> bool {
    self.entries.contains_key(name)
  }
  #[inline]
  fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }
  #[inline]
  fn has_required(&self) -> bool {
    !self.required.is_empty()
  }
  fn requirement(&self, name: &str) -> Option<bool> {
    self.entries.get(name).map(|e| e.required)
  }
  pub fn names(&self) -> Vec<String> {
    let mut v: Vec<_> = self.entries.keys().cloned().collect();
    v.sort();
    v
  }
  #[inline]
  fn required_arc(&self) -> Arc<[String]> {
    Arc::clone(&self.required)
  }
  #[inline]
  fn optional_arc(&self) -> Arc<[String]> {
    Arc::clone(&self.optional)
  }
  fn keys(&self) -> impl Iterator<Item = &str> {
    self.entries.keys().map(String::as_str)
  }
  fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
    self.entries.get(name)?.metadata.as_ref()?.downcast_ref::<M>().cloned()
  }
}
impl_from! {
  &str => Inject: |n| Self::empty().with_name(n);
  String => Inject: |n| Self::empty().with_name(n);
  Vec<String> => Inject: |n| Self::from_names(n);
  Vec<&str> => Inject: |n| Self::from_names(n);
  &[&str] => Inject: |n| Self::from_names(n.iter().copied());
}
impl<const N: usize> From<[&str; N]> for Inject {
  fn from(n: [&str; N]) -> Self {
    Self::from_names(n)
  }
}

struct OverrideSpec<'a> {
  name: String,
  ctx: Context,
  inject: &'a Inject,
  provide: Vec<(String, RealmId)>,
}

#[derive(Default)]
struct ProviderIndex {
  by_service: FastMap<String, FastMap<u64, u32>>,
  fibers: FastMap<u64, Weak<FiberInner>>,
}
impl ProviderIndex {
  fn add(&mut self, fiber: &Fiber, service: &str) {
    *self.by_service.entry(service.to_owned()).or_default().entry(fiber.id()).or_insert(0) += 1;
    self.fibers.entry(fiber.id()).or_insert_with(|| Arc::downgrade(&fiber.inner));
  }
  fn remove(&mut self, fiber_id: u64, service: &str) {
    if self.by_service.get_mut(service).is_some_and(|b| {
      if b.get_mut(&fiber_id).is_some_and(|c| {
        *c -= 1;
        *c == 0
      }) {
        b.remove(&fiber_id);
      }
      b.is_empty()
    }) {
      self.by_service.remove(service);
    }
  }
}

fn downcast_cfg<C: Any + Send + Sync + 'static>(name: &str, cfg: AnyArc) -> Result<Arc<C>, CoreError> {
  cfg.downcast::<C>().map_err(|_| CoreError::custom(format!("component `{name}` config type mismatch, expected `{}`", type_name::<C>())))
}
fn downcast_cfg_or_default<C: Default + Any + Send + Sync + 'static>(name: &str, cfg: AnyArc) -> Result<Arc<C>, CoreError> {
  match cfg.downcast::<C>() {
    Ok(typed) => Ok(typed),
    Err(raw) if raw.is::<()>() => Ok(Arc::new(C::default())),
    Err(_) => Err(CoreError::custom(format!("component `{name}` config type mismatch, expected `{}`", type_name::<C>()))),
  }
}
fn declared_provisions(ctx: &Context, provide: &[String]) -> Vec<(String, RealmId)> {
  provide.iter().map(|n| (n.clone(), ctx.realm_id(n))).collect()
}

#[allow(clippy::too_many_arguments)]
fn cycle_dfs(
  reg: &ComponentRegistryInner, cur_id: u64, start_id: u64, overrides: &HashMap<u64, OverrideSpec<'_>>, overlay: &HashMap<String, Vec<u64>>, live: &mut HashMap<u64, Fiber>, path: &mut Vec<u64>,
  visited: &mut HashSet<u64>,
) -> Option<Vec<String>> {
  let (ctx, req_deps) = if let Some(ov) = overrides.get(&cur_id) {
    (ov.ctx.clone(), ov.inject.required_arc())
  } else {
    let f = live.get(&cur_id)?;
    (f.ctx(), read(&f.inner.data).inject.required_arc())
  };
  for dep in req_deps.iter() {
    let realm = ctx.realm_id(dep);
    let mut next_ids: Vec<u64> = overlay.get(dep).into_iter().flatten().copied().filter(|oid| overrides[oid].provide.iter().any(|(p, r)| p == dep && *r == realm)).collect();
    {
      let idx = read(&reg.providers);
      for fid in idx.by_service.get(dep).into_iter().flat_map(|b| b.keys()).filter(|fid| !overrides.contains_key(fid)) {
        if let Some(inner) = idx.fibers.get(fid).and_then(Weak::upgrade) {
          let fiber = Fiber { inner };
          if fiber.provides_in_realm(dep, realm) {
            live.entry(*fid).or_insert(fiber);
            next_ids.push(*fid);
          }
        }
      }
    }
    next_ids.sort_unstable();
    next_ids.dedup();
    for next_id in next_ids {
      if next_id == start_id {
        return Some(path.iter().copied().chain([start_id]).map(|fid| overrides.get(&fid).map(|o| o.name.clone()).unwrap_or_else(|| live[&fid].name())).collect());
      }
      if visited.insert(next_id) {
        path.push(next_id);
        if let Some(c) = cycle_dfs(reg, next_id, start_id, overrides, overlay, live, path, visited) {
          return Some(c);
        }
        path.pop();
      }
    }
  }
  None
}

pub trait Plugin: Send + Sync + 'static {
  const NAME: &'static str;
  type Config: Any + Send + Sync + 'static;

  fn inject(&self) -> Inject {
    Inject::empty()
  }
  fn provide(&self) -> Vec<String> {
    Vec::new()
  }
  fn apply(&self, _ctx: Context, _config: Arc<Self::Config>) -> Result<EffectOutput, CoreError> {
    Ok(EffectOutput::None)
  }
  fn apply_async(&self, ctx: Context, config: Arc<Self::Config>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> {
    Box::pin(ready(self.apply(ctx, config)))
  }
}

#[derive(Clone)]
pub struct Component {
  id: u64,
  name: Option<String>,
  inject: Inject,
  provide: Vec<String>,
  executor: ExecutorFn,
}
macro_rules! fwd_inject {
  (svc: $($m:ident),+ $(,)?) => { $(pub fn $m<S: Service>(mut self) -> Self { self.inject = self.inject.$m::<S>(); self })+ };
  (meta: $($m:ident),+ $(,)?) => { $(pub fn $m<S: Service>(mut self, metadata: S::Metadata) -> Self { self.inject = self.inject.$m::<S>(metadata); self })+ };
  (name: $($m:ident => $im:ident),+ $(,)?) => { $(pub fn $m(mut self, name: impl Into<String>) -> Self { self.inject = self.inject.$im(name); self })+ };
}

impl Component {
  pub fn from_executor(executor: ExecutorFn) -> Self {
    Self { id: NEXT_COMPONENT_ID.fetch_add(1, Ordering::Relaxed), name: None, inject: Inject::empty(), provide: Vec::new(), executor }
  }
  pub fn from_plugin<P: Plugin>(plugin: P) -> Self {
    let (inject, provide, plugin) = (plugin.inject(), plugin.provide(), Arc::new(plugin));
    Self::from_executor(Arc::new(move |ctx, cfg| {
      let plugin = Arc::clone(&plugin);
      Box::pin(async move { plugin.apply_async(ctx.clone(), downcast_cfg::<P::Config>(&ctx.fiber().name(), cfg)?).await })
    }))
    .with_name(P::NAME)
    .with_inject(inject)
    .with_provide(provide)
  }
  pub fn new<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    Self::from_executor(Arc::new(move |ctx, _| Box::pin(ready(f(ctx)))))
  }
  pub fn new_async<F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static>(f: F) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, _| Box::pin(f(ctx))))
  }
  pub fn with_config<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    Self::with_config_async(move |ctx, cfg| Box::pin(ready(f(ctx, cfg))))
  }
  pub fn with_config_async<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync + 'static>(f: F) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, cfg| {
      let f = Arc::clone(&f);
      Box::pin(async move { f(ctx.clone(), downcast_cfg::<C>(&ctx.fiber().name(), cfg)?).await })
    }))
  }
  pub fn with_default_config<C: Default + Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    Self::with_default_config_async(move |ctx, cfg| ready(f(ctx, cfg)))
  }
  pub fn with_default_config_async<
    C: Default + Any + Send + Sync + 'static,
    F: Fn(Context, Arc<C>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static,
  >(
    f: F,
  ) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, cfg| {
      let f = Arc::clone(&f);
      Box::pin(async move { f(ctx.clone(), downcast_cfg_or_default::<C>(&ctx.fiber().name(), cfg)?).await })
    }))
  }
  pub fn inject_deps(&self) -> &Inject {
    &self.inject
  }
  pub fn with_name(mut self, name: impl Into<String>) -> Self {
    self.name = Some(name.into());
    self
  }
  pub fn with_inject(mut self, inject: impl Into<Inject>) -> Self {
    self.inject = inject.into();
    self
  }
  fwd_inject!(svc: require, optional);
  fwd_inject!(meta: require_meta, optional_meta);
  fwd_inject!(name: require_name => with_name, optional_name => optional_name);
  pub fn with_provide<I: IntoIterator<Item = S>, S: Into<String>>(mut self, provide: I) -> Self {
    self.provide = provide.into_iter().map(Into::into).collect();
    self
  }
  pub fn provide_service<S: Service>(mut self) -> Self {
    if !self.provide.iter().any(|p| p == S::NAME) {
      self.provide.push(S::NAME.to_owned());
    }
    self
  }
}

struct ComponentRuntime {
  id: u64,
  name: Option<String>,
  provide: Vec<String>,
  provide_set: FastSet<String>,
  executor: ExecutorFn,
  fibers: RwLock<(Chain<Fiber>, FastMap<u64, Key>)>,
}
impl ComponentRuntime {
  fn from_component(c: &Component) -> Arc<Self> {
    Arc::new(Self {
      id: c.id,
      name: c.name.clone(),
      provide_set: c.provide.iter().cloned().collect(),
      provide: c.provide.clone(),
      executor: Arc::clone(&c.executor),
      fibers: RwLock::new((Chain::new(), FastMap::default())),
    })
  }
  fn fibers(&self) -> Vec<Fiber> {
    read(&self.fibers).0.iter().map(|(_, f)| f.clone()).collect()
  }
  fn add_fiber(&self, fiber: Fiber) {
    let (c, m) = &mut *write(&self.fibers);
    if let std::collections::hash_map::Entry::Vacant(s) = m.entry(fiber.id()) {
      s.insert(c.push_back(fiber));
    }
  }
  fn remove_fiber(&self, fiber_id: u64) {
    let (c, m) = &mut *write(&self.fibers);
    if let Some(k) = m.remove(&fiber_id) {
      c.remove(k);
    }
  }
}

#[derive(Default)]
struct AliasTable {
  ids: FastMap<u64, u64>,
  rev: FastMap<u64, Vec<u64>>,
  targets: FastMap<u64, Component>,
}
impl AliasTable {
  fn retarget(&mut self, old_id: u64, new_comp: &Component) -> (Option<Component>, Option<Component>) {
    if old_id == new_comp.id {
      return (self.targets.insert(old_id, new_comp.clone()), None);
    }
    let dropped = self.targets.remove(&old_id);
    if let Some(prev_target) = self.ids.remove(&new_comp.id)
      && let Some(list) = self.rev.get_mut(&prev_target)
    {
      list.retain(|&x| x != new_comp.id);
      if list.is_empty() {
        self.rev.remove(&prev_target);
      }
    }
    let mut moved = self.rev.remove(&old_id).unwrap_or_default();
    moved.retain(|&k| {
      k != new_comp.id && {
        self.ids.insert(k, new_comp.id);
        true
      }
    });
    self.ids.insert(old_id, new_comp.id);
    moved.push(old_id);
    self.rev.entry(new_comp.id).or_default().extend(moved);
    (dropped, self.targets.insert(new_comp.id, new_comp.clone()))
  }
}

#[derive(Default)]
struct ComponentRegistryInner {
  runtimes: RwLock<FastMap<u64, Arc<ComponentRuntime>>>,
  alias_count: AtomicUsize,
  aliases: RwLock<AliasTable>,
  providers: RwLock<ProviderIndex>,
}
impl ComponentRegistryInner {
  fn get_or_insert_runtime(&self, c: &Component) -> Arc<ComponentRuntime> {
    Arc::clone(write(&self.runtimes).entry(c.id).or_insert_with(|| ComponentRuntime::from_component(c)))
  }
  fn resolve_alias(&self, c: &Component) -> Component {
    if self.alias_count.load(Ordering::Acquire) == 0 {
      c.clone()
    } else {
      let aliases = read(&self.aliases);
      let tid = aliases.ids.get(&c.id).copied().unwrap_or(c.id);
      aliases.targets.get(&tid).cloned().unwrap_or_else(|| c.clone())
    }
  }
  fn resolve_alias_id(&self, id: u64) -> u64 {
    if self.alias_count.load(Ordering::Acquire) == 0 { id } else { read(&self.aliases).ids.get(&id).copied().unwrap_or(id) }
  }
  fn remove_if_drained(&self, rt: &Arc<ComponentRuntime>) {
    if read(&rt.fibers).0.is_empty() {
      self.prune_runtime_if_empty(rt.id, Some(rt));
    }
  }
  fn detect_cycle_for(&self, id: u64, name: &str, ctx: &Context, inject: &Inject, provide: &[(String, RealmId)]) -> Result<(), CoreError> {
    if !inject.has_required() || provide.is_empty() {
      return Ok(());
    }
    let mut overlay: HashMap<String, Vec<u64>> = HashMap::new();
    provide.iter().for_each(|(svc, _)| overlay.entry(svc.clone()).or_default().push(id));
    let overrides = HashMap::from([(id, OverrideSpec { name: name.to_owned(), ctx: ctx.clone(), inject, provide: provide.to_vec() })]);
    cycle_dfs(self, id, id, &overrides, &overlay, &mut HashMap::new(), &mut vec![id], &mut HashSet::from([id]))
      .map_or(Ok(()), |cycle| Err(CoreError::CircularDependency { component: Some(name.to_owned()), cycle }))
  }
  fn prune_runtime_if_empty(&self, id: u64, expected: Option<&Arc<ComponentRuntime>>) {
    let dropped = {
      let mut rts = write(&self.runtimes);
      if !rts.get(&id).is_some_and(|cur| expected.is_none_or(|e| Arc::ptr_eq(cur, e)) && read(&cur.fibers).0.is_empty()) {
        return;
      }
      let old_rt = rts.remove(&id);
      let old_comp = if self.alias_count.load(Ordering::Acquire) == 0 {
        None
      } else {
        let mut aliases = write(&self.aliases);
        let old_comp = aliases.targets.remove(&id);
        if let Some(sources) = aliases.rev.remove(&id) {
          for src in sources {
            aliases.ids.remove(&src);
          }
        }
        self.alias_count.store(aliases.targets.len(), Ordering::Release);
        old_comp
      };
      (old_comp, old_rt)
    };
    drop(dropped);
  }
}

// --- Lifecycle fibers ---

static NEXT_FIBER_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Default)]
pub struct FiberOptions {
  pub apply_timeout: Option<Duration>,
  pub dispose_timeout: Option<Duration>,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FiberState {
  #[default]
  Pending = 0,
  Loading = 1,
  Active = 2,
  Failed = 3,
  Disposed = 4,
  Unloading = 5,
  Updating = 6,
}
impl FiberState {
  #[inline]
  fn is_ready(self) -> bool {
    matches!(self, Self::Active | Self::Updating)
  }
  #[inline]
  fn from_u8(v: u8) -> Self {
    match v & 0x0f {
      1 => Self::Loading,
      2 => Self::Active,
      3 => Self::Failed,
      4 => Self::Disposed,
      5 => Self::Unloading,
      6 => Self::Updating,
      _ => Self::Pending,
    }
  }
  #[inline]
  fn encode(self, disposed: bool) -> u8 {
    (self as u8) | (u8::from(disposed) << 4)
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FiberSnapshot {
  Pending { missing: Vec<String> },
  Loading,
  Active,
  Failed { reason: String },
  Disposed,
  Unloading,
  Updating,
}
impl FiberSnapshot {
  pub fn state(&self) -> FiberState {
    match self {
      Self::Pending { .. } => FiberState::Pending,
      Self::Loading => FiberState::Loading,
      Self::Active => FiberState::Active,
      Self::Failed { .. } => FiberState::Failed,
      Self::Disposed => FiberState::Disposed,
      Self::Unloading => FiberState::Unloading,
      Self::Updating => FiberState::Updating,
    }
  }
}

struct UpdateHookEntry {
  alive: AtomicBool,
  handler: UpdateHookFn,
}

struct PendingUpdate {
  config: AnyArc,
  reply: oneshot::Sender<Result<(), CoreError>>,
}
enum Step {
  Check,
  Start,
  Stop,
  Consider,
  Rest,
  End,
}

#[derive(Default)]
struct FiberData {
  state: FiberState,
  generation: u64,
  requested: u64,
  observed: u64,
  disposed: bool,
  driver_active: bool,
  live: bool,
  needs_restart: bool,
  needs_reeval: bool,
  contender_retry: bool,
  has_provider_entry: bool,
  config: Option<AnyArc>,
  inject: Inject,
  runtime: Option<Arc<ComponentRuntime>>,
  parent_disposer: Option<Disposable>,
  ctx: Option<Context>,
  signal: Option<AbortSignal>,
  tasks_cancel: Option<AbortSignal>,
  failure: Option<CoreError>,
  disposables: Chain<Arc<EffectEntry>>,
  update_hooks: Chain<Arc<UpdateHookEntry>>,
  provisions: RealmMap<Arc<ServiceBinding>>,
  dependencies: RealmMap<Arc<ServiceBinding>>,
  optional_ids: Vec<(String, Option<u64>)>,
  contender_keys: Vec<(Arc<str>, RealmId)>,
  pending_update: Option<PendingUpdate>,
}
impl FiberData {
  fn is_running(&self) -> bool {
    !self.disposed && matches!(self.state, FiberState::Loading | FiberState::Active | FiberState::Updating)
  }
}

struct FiberInner {
  id: u64,
  is_root: bool,
  root: Arc<RootState>,
  parent: Option<Context>,
  ancestor_ids: Arc<[u64]>,
  options: FiberOptions,
  state_bits: AtomicU8,
  active_tasks: AtomicUsize,
  adm_cache: ArcSwapOption<FiberAdmCache>,
  tasks_notify: Notify,
  settle_notify: Notify,
  data: RwLock<FiberData>,
}
impl Drop for FiberInner {
  fn drop(&mut self) {
    let keys = std::mem::take(&mut self.data.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner).contender_keys);
    if !keys.is_empty() {
      self.root.services.remove_contender(self.id, &keys);
    }
  }
}
impl FiberInner {
  fn remove_disposable(&self, key: Key, id: u64) {
    let mut d = write(&self.data);
    if d.disposables.get(key).is_some_and(|e| e.id == id) {
      d.disposables.remove(key);
    }
  }
  fn exit_task(&self) {
    if self.active_tasks.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.tasks_notify.notify_waiters();
    }
  }
}

#[derive(Clone)]
pub struct Fiber {
  inner: Arc<FiberInner>,
}
impl PartialEq for Fiber {
  fn eq(&self, other: &Self) -> bool {
    self.inner.id == other.inner.id
  }
}
impl Eq for Fiber {}

impl Fiber {
  fn build(id: u64, is_root: bool, root: Arc<RootState>, parent: Option<Context>, options: FiberOptions, data: FiberData) -> Self {
    let ancestor_ids = parent.as_ref().map_or_else(|| Arc::from([id]), |p| append_u64(&p.fiber().inner.ancestor_ids, id));
    let state_bits = AtomicU8::new(data.state.encode(data.disposed));
    Self {
      inner: Arc::new(FiberInner {
        id,
        is_root,
        root,
        parent,
        ancestor_ids,
        options,
        state_bits,
        active_tasks: AtomicUsize::new(0),
        adm_cache: ArcSwapOption::empty(),
        tasks_notify: Notify::new(),
        settle_notify: Notify::new(),
        data: RwLock::new(data),
      }),
    }
  }
  #[inline]
  pub fn id(&self) -> u64 {
    self.inner.id
  }
  #[inline]
  pub fn is_root(&self) -> bool {
    self.inner.is_root
  }
  pub fn name(&self) -> String {
    if self.inner.is_root { "root".to_owned() } else { read(&self.inner.data).runtime.as_deref().and_then(|r| r.name.clone()).unwrap_or_else(|| format!("fiber#{}", self.inner.id)) }
  }
  pub fn parent(&self) -> Option<Context> {
    self.inner.parent.clone()
  }
  pub fn config(&self) -> AnyArc {
    read(&self.inner.data).config.clone().unwrap_or_else(|| Arc::new(()))
  }
  pub fn config_as<T: Any + Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.config().downcast::<T>().ok()
  }
  pub fn inject(&self) -> Inject {
    read(&self.inner.data).inject.clone()
  }
  pub fn state(&self) -> FiberState {
    FiberState::from_u8(self.inner.state_bits.load(Ordering::Acquire))
  }
  pub fn generation(&self) -> u64 {
    read(&self.inner.data).generation
  }
  #[inline]
  pub fn is_ready(&self) -> bool {
    (self.inner.state_bits.load(Ordering::Acquire) & 0x0b) == 2
  }
  #[inline]
  fn is_active_or_unloading(&self) -> bool {
    let b = self.inner.state_bits.load(Ordering::Acquire);
    let s = b & 0x0f;
    ((b & 0x10) == 0 && (s == 1 || s == 2 || s == 6)) || s == 5
  }
  fn deadline(&self, apply: bool) -> Deadline {
    start_deadline(if apply { self.inner.options.apply_timeout.or(Some(DEFAULT_APPLY_TIMEOUT)) } else { self.inner.options.dispose_timeout.or(Some(DEFAULT_DISPOSE_TIMEOUT)) })
  }
  fn set_state_locked(&self, d: &mut FiberData, s: FiberState) -> bool {
    let (was, now) = (d.state.is_ready(), s.is_ready());
    d.state = s;
    self.inner.state_bits.store(s.encode(d.disposed), Ordering::Release);
    was != now
  }
  fn set_state(&self, s: FiberState) -> bool {
    self.set_state_locked(&mut write(&self.inner.data), s)
  }
  fn report_if_err(&self, r: Result<(), CoreError>) {
    if let Err(e) = r {
      self.report_error(e);
    }
  }
  fn notify_provisions_if(&self, notify: bool) {
    if notify {
      let provs: Vec<_> = read(&self.inner.data).provisions.values().cloned().collect();
      let svcs = &self.inner.root.services;
      for b in provs {
        if svcs.has_binding_id(&b.name, b.realm, b.id) {
          svcs.notify_service_change(&b.ctx, &b.name, b.realm);
        }
      }
    }
  }
  pub fn ctx(&self) -> Context {
    let d = read(&self.inner.data);
    d.ctx.clone().unwrap_or_else(|| self.make_ctx(d.generation))
  }
  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.effect_in_context(&self.ctx(), setup, label)
  }
  pub fn on_update<F: Fn(AnyArc, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.register_update_hook(Arc::new(l))
  }
  pub fn on_update_config<C: Any + Send + Sync + 'static, F: Fn(Arc<C>, AsyncNext<()>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, l: F,
  ) -> Result<Disposable, CoreError> {
    let (l, name) = (Arc::new(l), self.name());
    self.on_update(move |raw, next| {
      let (l, name) = (Arc::clone(&l), name.clone());
      Box::pin(async move { l(downcast_cfg::<C>(&name, raw)?, next).await })
    })
  }
  fn make_ctx(&self, g: u64) -> Context {
    self.inner.parent.as_ref().map_or_else(|| Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone()), |p| p.map_inner(|i| (i.fiber, i.generation) = (self.clone(), g)))
  }
  fn live_provisions(&self) -> Vec<(String, RealmId)> {
    read(&self.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.realm)).collect()
  }
  fn timeout_err(&self, phase: &str, d: Duration) -> CoreError {
    CoreError::Timeout { component: Some(self.name()), phase: phase.to_owned(), timeout_ms: Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX)) }
  }
  fn is_ancestor_of(&self, other: &Fiber) -> bool {
    let d = self.inner.ancestor_ids.len();
    Arc::ptr_eq(&self.inner.root, &other.inner.root) && d <= other.inner.ancestor_ids.len() && other.inner.ancestor_ids[d - 1] == self.inner.id
  }
  fn attach_disposable_locked(&self, d: &mut FiberData, gen_id: u64, entry: &Arc<EffectEntry>) -> bool {
    if d.is_running() && (self.is_root() || d.generation == gen_id) {
      lock(&entry.state).owner_key = Some(d.disposables.push_back(Arc::clone(entry)));
      true
    } else {
      false
    }
  }
  fn post_update_outcome(&self) -> Result<(), CoreError> {
    let d = read(&self.inner.data);
    if d.disposed {
      Err(CoreError::Disposed)
    } else if let Some(e) = &d.failure {
      Err(e.clone())
    } else {
      Ok(())
    }
  }
  fn assert_running_generation(&self, g: u64) -> Result<(), CoreError> {
    let d = read(&self.inner.data);
    if d.disposed {
      Err(CoreError::Disposed)
    } else if !d.is_running() {
      Err(CoreError::NotRunning)
    } else if !self.is_root() && d.generation != g {
      Err(CoreError::StaleContext { expected: d.generation, actual: g })
    } else {
      Ok(())
    }
  }
  fn trigger_reevaluate(&self) {
    if !self.inner.is_root {
      self.poke_and_notify(|d| {
        if d.disposed {
          false
        } else {
          d.needs_reeval = true;
          true
        }
      });
    }
  }
  fn retry_contender(&self) {
    if !self.inner.is_root {
      self.poke_and_notify(|d| {
        if d.disposed {
          false
        } else if matches!(d.failure, Some(CoreError::AlreadyRegistered { .. })) {
          (d.failure, d.needs_reeval, d.contender_retry) = (None, true, false);
          true
        } else if d.state == FiberState::Loading {
          d.contender_retry = true;
          false
        } else {
          false
        }
      });
    }
  }
  fn add_provision(&self, b: Arc<ServiceBinding>) {
    let (n, r) = (Arc::clone(&b.name), b.realm);
    let mut d = write(&self.inner.data);
    let added = d.provisions.insert(Arc::clone(&n), r, b).is_none();
    if added && !self.is_root() {
      d.has_provider_entry = true;
      drop(d);
      write(&self.inner.root.components.providers).add(self, &n);
    } else {
      drop(d);
    }
    self.inner.root.services.invalidate_service_admission(&n);
  }
  fn remove_provision(&self, b: &ServiceBinding) {
    let r = {
      let mut d = write(&self.inner.data);
      d.provisions.get(&b.name, b.realm).is_some_and(|c| c.id == b.id) && d.provisions.remove(&b.name, b.realm).is_some()
    };
    if r {
      if !self.is_root() {
        write(&self.inner.root.components.providers).remove(self.id(), &b.name);
      }
      self.inner.root.services.invalidate_service_admission(&b.name);
    }
  }
  fn detach_provisions_from_index(&self, provisions: &RealmMap<Arc<ServiceBinding>>) {
    if !provisions.is_empty() {
      if !self.is_root() {
        let mut idx = write(&self.inner.root.components.providers);
        provisions.values().for_each(|b| idx.remove(self.id(), &b.name));
      }
      provisions.values().for_each(|b| self.inner.root.services.invalidate_service_admission(&b.name));
    }
  }
  fn clear_dependencies(&self) {
    let deps = {
      let mut d = write(&self.inner.data);
      d.live = false;
      d.optional_ids.clear();
      std::mem::take(&mut d.dependencies)
    };
    deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
  }
  async fn wait_dependents_drain<'a>(&self, bindings: impl Iterator<Item = &'a Arc<ServiceBinding>>, get_deadline: &mut impl FnMut() -> Deadline) -> Option<CoreError> {
    for b in bindings {
      if !lock(&b.dependents).map.is_empty()
        && let Err(d) = run_before(get_deadline(), b.ctx.inner.root.runtime.wait_until(&b.release_notify, || lock(&b.dependents).map.is_empty())).await
      {
        return Some(self.timeout_err("dispose", d));
      }
    }
    None
  }
  fn provides_in_realm(&self, name: &str, realm: RealmId) -> bool {
    let ctx = {
      let d = read(&self.inner.data);
      if d.provisions.contains(name, realm) {
        return true;
      } else if !d.runtime.as_ref().is_some_and(|rt| rt.provide_set.contains(name)) {
        return false;
      }
      d.ctx.clone()
    };
    ctx.unwrap_or_else(|| self.ctx()).realm_id(name) == realm
  }
  fn poke_and_notify(&self, f: impl FnOnce(&mut FiberData) -> bool) {
    let spawn = {
      let mut d = write(&self.inner.data);
      if !f(&mut d) {
        return;
      }
      d.requested += 1;
      !std::mem::replace(&mut d.driver_active, true) && {
        self.inner.root.runtime.enter_work();
        true
      }
    };
    if spawn {
      let fiber = self.clone();
      if !self.inner.root.runtime.spawn_driver(Box::pin(async move { fiber.drive().await })) && std::mem::replace(&mut write(&self.inner.data).driver_active, false) {
        self.inner.root.runtime.exit_work();
      }
    }
  }
  fn register_update_hook(&self, handler: UpdateHookFn) -> Result<Disposable, CoreError> {
    let (ctx, inner) = (self.ctx(), Arc::clone(&self.inner));
    self.effect_in_context(
      &ctx,
      move || {
        let entry = Arc::new(UpdateHookEntry { alive: AtomicBool::new(true), handler });
        let (key, inner_d) = (write(&inner.data).update_hooks.push_back(Arc::clone(&entry)), Arc::clone(&inner));
        Ok(EffectOutput::sync(move || {
          if entry.alive.swap(false, Ordering::AcqRel) {
            write(&inner_d.data).update_hooks.remove(key);
          }
          Ok(())
        }))
      },
      Some("update"),
    )
  }
  fn report_error(&self, err: CoreError) {
    self.ctx().report_error(err);
  }
  pub fn restart(&self) -> Result<(), CoreError> {
    let mut disposed = false;
    self.poke_and_notify(|d| {
      if d.disposed {
        disposed = true;
        false
      } else {
        (d.failure, d.needs_restart, d.needs_reeval) = (None, true, true);
        true
      }
    });
    if disposed { Err(CoreError::Disposed) } else { Ok(()) }
  }
  fn spawn(&self, fut: BoxFuture<'static, ()>) {
    if self.is_root() {
      self.inner.root.runtime.spawn(fut);
      return;
    }
    let cancel = {
      let mut d = write(&self.inner.data);
      if d.disposed || d.state == FiberState::Disposed {
        return;
      }
      self.inner.active_tasks.fetch_add(1, Ordering::AcqRel);
      d.tasks_cancel.get_or_insert_with(|| AbortSignal { inner: AbortInner::new(false) }).clone()
    };
    let fiber = self.clone();
    self.inner.root.runtime.spawn(Box::pin(async move {
      let _g = DropGuard(Some(move || fiber.inner.exit_task()));
      let aborted = std::pin::pin!(cancel.aborted());
      let _ = futures_util::future::select(fut, aborted).await;
    }));
  }
  pub fn task<T: Send + 'static, Fut: Future<Output = T> + Send + 'static>(&self, fut: Fut) -> Result<BoxFuture<'static, T>, CoreError> {
    {
      let d = read(&self.inner.data);
      if d.disposed || d.state == FiberState::Disposed {
        return Err(CoreError::Disposed);
      } else if !d.is_running() {
        return Err(CoreError::NotRunning);
      }
      self.inner.active_tasks.fetch_add(1, Ordering::AcqRel);
    }
    let fiber = self.clone();
    let guard = DropGuard(Some(move || fiber.inner.exit_task()));
    Ok(Box::pin(async move {
      let _g = guard;
      fut.await
    }))
  }
  fn record_failure(&self, err: CoreError) {
    let err = match err {
      CoreError::Custom(m) if !m.contains(" (at ") => CoreError::Custom(format!("{m} (at {})", self.name())),
      other => other,
    };
    let mut d = write(&self.inner.data);
    if d.disposed {
      return;
    }
    if std::mem::take(&mut d.contender_retry) && matches!(err, CoreError::AlreadyRegistered { .. }) {
      (d.failure, d.needs_reeval) = (None, true);
      return;
    }
    d.failure = Some(err.clone());
    self.set_state_locked(&mut d, FiberState::Failed);
    drop(d);
    self.report_error(err);
  }
  pub fn signal(&self) -> AbortSignal {
    {
      let d = read(&self.inner.data);
      if !d.is_running() {
        return AbortSignal { inner: AbortInner::new(true) };
      } else if let Some(sig) = &d.signal {
        return sig.clone();
      }
    }
    let mut d = write(&self.inner.data);
    if !d.is_running() { AbortSignal { inner: AbortInner::new(true) } } else { d.signal.get_or_insert_with(|| AbortSignal { inner: AbortInner::new(false) }).clone() }
  }
  pub fn snapshot(&self) -> FiberSnapshot {
    let (state, reason) = {
      let d = read(&self.inner.data);
      (d.state, d.failure.as_ref().map(ToString::to_string))
    };
    match state {
      FiberState::Pending => {
        let base = self.ctx();
        let reqs = read(&self.inner.data).inject.required_arc();
        let missing: Vec<String> = reqs.iter().filter(|d| self.inner.root.services.lookup_slot(d, None, base.realm_id(d), &base, true).is_none()).cloned().collect();
        FiberSnapshot::Pending { missing }
      }
      FiberState::Loading => FiberSnapshot::Loading,
      FiberState::Active => FiberSnapshot::Active,
      FiberState::Failed => FiberSnapshot::Failed { reason: reason.unwrap_or_else(|| "fiber failed".to_owned()) },
      FiberState::Disposed => FiberSnapshot::Disposed,
      FiberState::Unloading => FiberSnapshot::Unloading,
      FiberState::Updating => FiberSnapshot::Updating,
    }
  }
  fn effect_with_entry<F: FnOnce() -> Result<Arc<EffectEntry>, CoreError>>(&self, ctx: &Context, setup: F) -> Result<Disposable, CoreError> {
    self.assert_running_generation(ctx.generation())?;
    let entry = setup()?;
    let stale_gen = {
      let mut d = write(&self.inner.data);
      (!self.attach_disposable_locked(&mut d, ctx.generation(), &entry)).then_some(d.generation)
    };
    if let Some(cur) = stale_gen {
      if entry.has_async_disposer() {
        let fiber = self.clone();
        self.inner.root.runtime.spawn(Box::pin(async move { fiber.report_if_err(entry.dispose_async().await) }));
      } else {
        self.report_if_err(entry.dispose_sync_only());
      }
      return Err(CoreError::StaleContext { expected: cur, actual: ctx.generation() });
    }
    Ok(Disposable { entry })
  }
  fn effect_in_context<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, ctx: &Context, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.effect_with_entry(ctx, || Ok(EffectEntry::from_output(catch_sync(label.unwrap_or("effect"), setup)?, label, Some(Arc::downgrade(&self.inner)))))
  }
  pub fn dispose(&self) -> BoxFuture<'static, Result<(), CoreError>> {
    let fiber = self.clone();
    Box::pin(async move {
      if fiber.is_root() {
        fiber.restart()?;
        if !in_active_apply(&fiber) {
          fiber.settle().await;
        }
        return Ok(());
      } else if fiber.try_dispose_sync(true) {
        return Ok(());
      }
      let _ = write(&fiber.inner.data).parent_disposer.take().map(|d| d.entry.detach_from_owner());
      fiber.mark_disposed_and_cleanup().await;
      if fiber.state() != FiberState::Disposed && !in_active_apply(&fiber) {
        fiber.inner.root.runtime.wait_until(&fiber.inner.settle_notify, || fiber.state() == FiberState::Disposed).await;
      }
      Ok(())
    })
  }
  pub fn update_config<C: Any + Send + Sync + 'static>(&self, config: C) -> BoxFuture<'static, Result<(), CoreError>> {
    self.update(into_any_arc(config))
  }
  pub fn update(&self, config: AnyArc) -> BoxFuture<'static, Result<(), CoreError>> {
    let ((tx, rx), mut disposed, mut superseded) = (oneshot::channel(), false, None);
    self.poke_and_notify(|d| {
      if d.disposed {
        disposed = true;
        false
      } else {
        superseded = d.pending_update.replace(PendingUpdate { config, reply: tx });
        true
      }
    });
    if disposed {
      return Box::pin(ready(Err(CoreError::Disposed)));
    }
    let _ = superseded.map(|prev| prev.reply.send(Err(CoreError::custom("update superseded before it was accepted"))));
    Box::pin(async move { rx.await.unwrap_or(Err(CoreError::Disposed)) })
  }
  fn complete_disposed(&self, clear_driver: bool) {
    self.inner.adm_cache.swap(None);
    let (base, declared, rt_id, old_inject, pending_update, has_prov, contender_keys) = {
      let mut d = write(&self.inner.data);
      self.set_state_locked(&mut d, FiberState::Disposed);
      (d.live, d.needs_reeval, d.needs_restart, d.observed) = (false, false, false, d.requested);
      if clear_driver {
        d.driver_active = false;
      }
      let has_prov = std::mem::take(&mut d.has_provider_entry);
      let pu = d.pending_update.take();
      let contender_keys = std::mem::take(&mut d.contender_keys);
      let (base, declared, rt_id, old_inject) = if self.is_root() {
        (None, Vec::new(), None, None)
      } else {
        let declared = d.runtime.as_ref().map(|r| r.provide.clone()).unwrap_or_default();
        let old_inject = std::mem::take(&mut d.inject);
        let base = (!old_inject.is_empty()).then(|| d.ctx.take().unwrap_or_else(|| self.make_ctx(d.generation)));
        (d.config, d.ctx, d.failure) = (None, None, None);
        let rt_id = d.runtime.take().map(|r| {
          r.remove_fiber(self.id());
          r.id
        });
        (base, declared, rt_id, (!old_inject.is_empty()).then_some(old_inject))
      };
      (base, declared, rt_id, old_inject, pu, has_prov, contender_keys)
    };
    self.inner.settle_notify.notify_waiters();
    drop(pending_update);
    if !contender_keys.is_empty() {
      self.inner.root.services.remove_contender(self.id(), &contender_keys);
    }
    if !self.is_root() {
      self.inner.root.services.invalidate_global_admission();
      if let (Some(base), Some(inj)) = (base.as_ref(), old_inject.as_ref()) {
        self.inner.root.services.update_watchers(self, base, inj, &Inject::empty());
      }
      if let Some(id) = rt_id {
        self.inner.root.components.prune_runtime_if_empty(id, None);
      }
      if has_prov || !declared.is_empty() {
        let mut idx = write(&self.inner.root.components.providers);
        declared.iter().for_each(|svc| idx.remove(self.id(), svc));
        idx.fibers.remove(&self.id());
      }
    }
  }
  fn decide_step(&self, d: &FiberData, after_update: bool) -> Step {
    match (self.is_root(), d.disposed, d.state == FiberState::Disposed, d.needs_restart, !after_update && d.pending_update.is_some(), d.failure.is_some() || !d.needs_reeval, d.live) {
      (true, _, _, true, _, _, _) | (false, true, false, _, _, _, _) | (false, false, _, true, _, _, _) => Step::Stop,
      (false, true, true, _, _, _, _) => Step::End,
      (true, _, _, false, true, _, _) | (false, false, _, false, true, _, _) => Step::Consider,
      (true, _, _, false, false, _, _) | (false, false, _, false, false, true, _) => Step::Rest,
      (false, false, _, false, false, false, true) => Step::Check,
      (false, false, _, false, false, false, false) => Step::Start,
    }
  }
  fn try_dispose_sync(&self, detach_parent: bool) -> bool {
    let (parent_disp, signal, tasks_cancel, mut disposables) = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return true;
      } else if d.driver_active || d.disposed || self.inner.active_tasks.load(Ordering::Acquire) > 0 || !d.provisions.is_empty() || d.disposables.iter().any(|(_, e)| e.has_async_disposer()) {
        return false;
      }
      (d.disposed, d.driver_active, d.needs_restart, d.needs_reeval) = (true, true, false, false);
      d.requested += 1;
      self.set_state_locked(&mut d, FiberState::Unloading);
      (if detach_parent { d.parent_disposer.take() } else { None }, d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables))
    };
    let _ = parent_disp.map(|pd| pd.entry.detach_from_owner());
    signal.into_iter().for_each(|s| s.trigger(None));
    while let Some(entry) = disposables.pop_back() {
      self.report_if_err(entry.dispose_sync_only());
    }
    drop(tasks_cancel);
    self.clear_dependencies();
    self.complete_disposed(true);
    true
  }
  fn replace_runtime(&self, runtime: Arc<ComponentRuntime>, inject: Inject) {
    let (base, new_inject) = (self.ctx(), inject.clone());
    let (old_rt, old_inject) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.has_provider_entry |= !runtime.provide.is_empty();
      (d.runtime.replace(Arc::clone(&runtime)), std::mem::replace(&mut d.inject, inject))
    };
    if let Some(old) = old_rt.as_ref().filter(|old| !Arc::ptr_eq(old, &runtime)) {
      old.remove_fiber(self.id());
      runtime.add_fiber(self.clone());
    }
    if !self.is_root() {
      let old_provs = old_rt.as_ref().map_or(&[][..], |r| r.provide.as_slice());
      if old_provs != runtime.provide.as_slice() {
        let mut idx = write(&self.inner.root.components.providers);
        old_provs.iter().for_each(|svc| idx.remove(self.id(), svc));
        runtime.provide.iter().for_each(|svc| idx.add(self, svc));
      }
      self.inner.root.services.update_watchers(self, &base, &old_inject, &new_inject);
      self.inner.root.services.invalidate_global_admission();
    }
    if read(&self.inner.data).disposed {
      runtime.remove_fiber(self.id());
      self.inner.root.components.remove_if_drained(&runtime);
      if let Some(old) = old_rt.as_ref().filter(|old| !Arc::ptr_eq(old, &runtime)) {
        self.inner.root.components.remove_if_drained(old);
      }
      if !self.is_root() {
        let mut idx = write(&self.inner.root.components.providers);
        runtime.provide.iter().for_each(|svc| idx.remove(self.id(), svc));
        idx.fibers.remove(&self.id());
        drop(idx);
        self.inner.root.services.update_watchers(self, &base, &new_inject, &Inject::empty());
        self.inner.root.services.invalidate_global_admission();
      }
      return;
    }
    let _ = self.restart();
  }
  pub async fn settle(&self) -> FiberSnapshot {
    let target = {
      let d = read(&self.inner.data);
      if !d.driver_active && !d.needs_restart && !d.needs_reeval && d.pending_update.is_none() && (!d.disposed || d.state == FiberState::Disposed) {
        return self.snapshot();
      }
      d.requested
    };
    self
      .inner
      .root
      .runtime
      .wait_until(&self.inner.settle_notify, || {
        let d = read(&self.inner.data);
        (d.observed >= target && !d.driver_active) || d.state == FiberState::Disposed
      })
      .await;
    self.snapshot()
  }
  async fn dispose_effect_entry(&self, entry: Arc<EffectEntry>, get_deadline: impl FnOnce() -> Deadline) -> Option<CoreError> {
    if !entry.has_async_disposer() {
      self.report_if_err(entry.dispose_sync_only());
      return None;
    }
    match run_before(get_deadline(), entry.dispose_async()).await {
      Ok(r) => {
        self.report_if_err(r);
        None
      }
      Err(d) => Some(self.timeout_err("dispose", d)),
    }
  }
  async fn cleanup_effects_and_deps(&self, notify: bool) -> Result<(), CoreError> {
    let (signal, tasks_cancel, mut disposables, provisions) = {
      let mut d = write(&self.inner.data);
      (d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.provisions))
    };
    self.detach_provisions_from_index(&provisions);
    signal.into_iter().for_each(|s| s.trigger(None));
    let (mut deadline, mut timeout_err): (Option<Deadline>, Option<CoreError>) = (None, None);
    let mut get_deadline = || *deadline.get_or_insert_with(|| self.deadline(false));
    if self.inner.active_tasks.load(Ordering::Acquire) > 0
      && let Err(d) = run_before(get_deadline(), self.inner.root.runtime.wait_until(&self.inner.tasks_notify, || self.inner.active_tasks.load(Ordering::Acquire) == 0)).await
    {
      tasks_cancel.into_iter().for_each(|c| c.trigger(None));
      timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
    }
    provisions.values().for_each(|b| _ = self.inner.root.services.unregister_binding(b, notify));
    if let Some(err) = self.wait_dependents_drain(provisions.values(), &mut get_deadline).await {
      timeout_err.get_or_insert(err);
    }
    provisions.values().for_each(|b| self.inner.root.services.wake_contenders(&b.name, b.realm));
    while let Some(entry) = disposables.pop_back() {
      if let Some(err) = self.dispose_effect_entry(entry, &mut get_deadline).await {
        timeout_err.get_or_insert(err);
      }
    }
    self.clear_dependencies();
    timeout_err.map_or(Ok(()), Err)
  }
  pub async fn await_active(&self) -> Result<(), CoreError> {
    match self.settle().await {
      FiberSnapshot::Active => Ok(()),
      FiberSnapshot::Failed { reason } => Err(read(&self.inner.data).failure.clone().unwrap_or(CoreError::Custom(reason))),
      FiberSnapshot::Pending { missing } => Err(CoreError::Pending(missing)),
      FiberSnapshot::Disposed => Err(CoreError::Disposed),
      _ => Err(CoreError::NotRunning),
    }
  }
  async fn mark_disposed_and_cleanup(&self) {
    if !self.is_root() && self.try_dispose_sync(false) {
      return;
    }
    let (in_apply, mut signal) = (in_active_apply(self), None);
    self.poke_and_notify(|d| {
      if d.state == FiberState::Disposed || std::mem::replace(&mut d.disposed, true) {
        return false;
      }
      self.inner.state_bits.store(d.state.encode(true), Ordering::Release);
      signal = d.signal.take();
      true
    });
    signal.into_iter().for_each(|s| s.trigger(None));
    if !in_apply {
      self.inner.root.runtime.wait_until(&self.inner.settle_notify, || self.state() == FiberState::Disposed).await;
    }
  }
  async fn drive(&self) {
    while self.run_steps(false).await {
      self.step_consider().await;
    }
  }
  async fn run_steps(&self, after_update: bool) -> bool {
    loop {
      let (step, wake_settle) = {
        let mut d = write(&self.inner.data);
        if after_update && self.is_root() {
          d.needs_reeval = false;
        }
        let step = self.decide_step(&d, after_update);
        let wake = !after_update && matches!(step, Step::Rest | Step::End);
        if wake {
          if std::mem::replace(&mut d.driver_active, false) {
            self.inner.root.runtime.exit_work();
          }
          d.observed = d.requested;
        }
        (step, wake)
      };
      if wake_settle {
        self.inner.settle_notify.notify_waiters();
      }
      match step {
        Step::Check => self.step_eval(true).await,
        Step::Start => self.step_eval(false).await,
        Step::Stop => self.step_stop().await,
        Step::Consider if !after_update => return true,
        _ => return false,
      }
    }
  }
  async fn step_stop(&self) {
    if self.is_root() {
      write(&self.inner.data).needs_restart = false;
      self.report_if_err(self.cleanup_effects_and_deps(true).await);
      write(&self.inner.data).generation += 1;
      return;
    }
    let (disposed, was_restart, was_ready) = {
      let mut d = write(&self.inner.data);
      let w = std::mem::replace(&mut d.needs_restart, false);
      d.needs_reeval = false;
      (d.disposed, w, self.set_state_locked(&mut d, FiberState::Unloading))
    };
    self.inner.adm_cache.swap(None);
    let res = self.cleanup_effects_and_deps(was_ready).await;
    if disposed || read(&self.inner.data).disposed {
      self.report_if_err(res);
      self.complete_disposed(false);
    } else if let Err(e) = res {
      if was_restart {
        self.record_failure(e);
      } else {
        self.report_error(e);
        self.set_state(FiberState::Pending);
      }
    } else {
      let mut d = write(&self.inner.data);
      self.set_state_locked(&mut d, FiberState::Pending);
      if was_restart {
        d.needs_reeval = true;
      }
    }
  }
  async fn step_eval(&self, is_live: bool) {
    enum EvalPlan {
      ApplyEmpty,
      ActivateEmpty(bool),
      Resolve(Arc<[String]>, Arc<[String]>),
    }
    let plan = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      if d.inject.is_empty() {
        if !is_live {
          EvalPlan::ApplyEmpty
        } else if d.dependencies.is_empty() && d.optional_ids.is_empty() {
          EvalPlan::ActivateEmpty(d.state == FiberState::Loading && !d.disposed && self.set_state_locked(&mut d, FiberState::Active))
        } else {
          EvalPlan::Resolve(d.inject.required_arc(), d.inject.optional_arc())
        }
      } else {
        EvalPlan::Resolve(d.inject.required_arc(), d.inject.optional_arc())
      }
    };
    let (reqs, opts) = match plan {
      EvalPlan::ApplyEmpty => return self.run_apply(Vec::new(), Vec::new()).await,
      EvalPlan::ActivateEmpty(notify) => return self.notify_provisions_if(notify),
      EvalPlan::Resolve(reqs, opts) => (reqs, opts),
    };
    let base = self.ctx();
    let resolve = |dep: &str| self.inner.root.services.lookup_slot(dep, None, base.realm_id(dep), &base, true);
    let Some(res) = reqs.iter().map(|dep| resolve(dep)).collect::<Option<Vec<_>>>() else {
      if is_live && let Err(e) = self.unload_cleanup().await {
        self.report_error(e);
      }
      let mut d = write(&self.inner.data);
      if !d.disposed {
        self.set_state_locked(&mut d, FiberState::Pending);
      }
      return;
    };
    let opt_resolved: Vec<_> = opts.iter().map(|dep| (dep.clone(), resolve(dep))).collect();
    if !is_live {
      return self.run_apply(res, opt_resolved).await;
    }
    let opt_ids: Vec<_> = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id))).collect();
    let changed = {
      let d = read(&self.inner.data);
      res.iter().any(|r| d.dependencies.get(&r.name, r.realm).is_none_or(|cur| cur.id != r.id)) || d.optional_ids != opt_ids
    };
    if changed {
      if let Err(e) = self.unload_cleanup().await {
        self.record_failure(e);
      } else {
        let mut d = write(&self.inner.data);
        if !d.disposed {
          self.set_state_locked(&mut d, FiberState::Pending);
          d.needs_reeval = true;
        }
      }
    } else {
      let keep: HashSet<u64> = res.iter().map(|i| i.id).chain(opt_resolved.iter().filter_map(|(_, o)| o.as_ref().map(|i| i.id))).collect();
      let mut dropped = Vec::new();
      let notify = {
        let mut d = write(&self.inner.data);
        d.dependencies.retain(|b| {
          keep.contains(&b.id) || {
            dropped.push(Arc::clone(b));
            false
          }
        });
        d.state == FiberState::Loading && !d.disposed && self.set_state_locked(&mut d, FiberState::Active)
      };
      dropped.into_iter().for_each(|dep| dep.remove_dependent(self.id()));
      self.notify_provisions_if(notify);
    }
  }
  async fn unload_cleanup(&self) -> Result<(), CoreError> {
    let was_ready = self.set_state(FiberState::Unloading);
    self.cleanup_effects_and_deps(was_ready).await
  }
  async fn step_consider(&self) {
    let Some(upd) = write(&self.inner.data).pending_update.take() else { return };
    let res = self.run_update(Arc::clone(&upd.config)).await;
    self.run_steps(true).await;
    let _ = upd.reply.send(res.and_then(|()| self.post_update_outcome()));
  }
  async fn run_apply(&self, mut resolved: Vec<Arc<ServiceBinding>>, opt_resolved: Vec<(String, Option<Arc<ServiceBinding>>)>) {
    if read(&self.inner.data).disposed {
      return;
    }
    let opt_ids: Vec<_> = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id))).collect();
    resolved.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
    let mut registered = Vec::with_capacity(resolved.len());
    for dep in &resolved {
      if dep.try_add_dependent(self, &self.inner.root.services) {
        registered.push(Arc::clone(dep));
      } else {
        registered.into_iter().for_each(|d| d.remove_dependent(self.id()));
        let mut d = write(&self.inner.data);
        if !d.disposed {
          self.set_state_locked(&mut d, FiberState::Pending);
          d.needs_reeval = true;
        }
        return;
      }
    }
    let committed = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        None
      } else {
        (d.generation, d.live) = (d.generation + 1, true);
        let run_ctx = self.make_ctx(d.generation);
        (d.ctx, d.signal, d.failure) = (Some(run_ctx.clone()), None, None);
        self.set_state_locked(&mut d, FiberState::Loading);
        d.optional_ids = opt_ids;
        d.dependencies.clear();
        for dep in resolved {
          let (n, r) = (Arc::clone(&dep.name), dep.realm);
          d.dependencies.insert(n, r, dep);
        }
        Some((run_ctx, d.config.clone().unwrap_or_else(|| Arc::new(())), d.runtime.clone()))
      }
    };
    let Some((run_ctx, config, runtime)) = committed else {
      registered.into_iter().for_each(|d| d.remove_dependent(self.id()));
      return;
    };
    let Some(rt) = runtime else {
      return self.notify_provisions_if(self.set_state(FiberState::Active));
    };
    let exec = Arc::clone(&rt.executor);
    let res =
      scope_active_apply(self, run_before(self.deadline(true), catch_async_res("component apply", || exec(run_ctx.clone(), config)))).await.unwrap_or_else(|d| Err(self.timeout_err("apply", d)));
    match res {
      Ok(output) => {
        if !matches!(output, EffectOutput::None) {
          let entry = EffectEntry::from_output(output, Some("component"), Some(Arc::downgrade(&self.inner)));
          if !self.attach_disposable_locked(&mut write(&self.inner.data), run_ctx.generation(), &entry) {
            if let Some(err) = self.dispose_effect_entry(entry, || self.deadline(false)).await {
              self.report_error(err);
            }
            return;
          }
        }
        if read(&self.inner.data).disposed {
          return;
        }
        let missing_provs: Vec<String> = if rt.provide.is_empty() {
          Vec::new()
        } else {
          let d = read(&self.inner.data);
          rt.provide.iter().filter(|p| !d.provisions.contains_name(p)).cloned().collect()
        };
        if !missing_provs.is_empty() {
          let _ = self.cleanup_effects_and_deps(false).await;
          return self.record_failure(CoreError::custom(format!("component `{}` did not provide declared service(s): {}", self.name(), missing_provs.join(", "))));
        }
        let notify = {
          let mut d = write(&self.inner.data);
          !d.disposed && !d.needs_restart && {
            d.contender_retry = false;
            self.set_state_locked(&mut d, FiberState::Active)
          }
        };
        self.notify_provisions_if(notify);
      }
      Err(err) if !read(&self.inner.data).disposed => {
        let _ = self.cleanup_effects_and_deps(false).await;
        self.record_failure(err);
      }
      Err(_) => {}
    }
  }
  async fn run_update(&self, to_commit: AnyArc) -> Result<(), CoreError> {
    let hooks: Vec<Arc<UpdateHookEntry>> = {
      let d = read(&self.inner.data);
      if d.disposed {
        return Err(CoreError::Disposed);
      }
      if d.state == FiberState::Active { d.update_hooks.iter().map(|(_, e)| Arc::clone(e)).collect() } else { Vec::new() }
    };
    if hooks.is_empty() {
      write(&self.inner.data).config = Some(to_commit);
      return self.execute_update_restart().await;
    }
    self.set_state(FiberState::Updating);
    let (f_in, cfg_in, restarted, cfg_run) = (self.clone(), Arc::clone(&to_commit), Arc::new(AtomicBool::new(false)), Arc::clone(&to_commit));
    let r_in = Arc::clone(&restarted);
    let cascade = build_cascade(
      0,
      Arc::new(hooks),
      "update",
      Arc::new(move |entry: &Arc<UpdateHookEntry>, next| {
        entry.alive.load(Ordering::Acquire).then(|| {
          let (entry, cfg) = (Arc::clone(entry), Arc::clone(&cfg_run));
          catch_async_call("update", move || (entry.handler)(cfg, next))
        })
      }),
      Arc::new(Mutex::new(Some(move || {
        let (f_in, cfg_in, r_in) = (f_in.clone(), Arc::clone(&cfg_in), Arc::clone(&r_in));
        Box::pin(async move {
          r_in.store(true, Ordering::SeqCst);
          write(&f_in.inner.data).config = Some(cfg_in);
          f_in.execute_update_restart().await
        }) as BoxFuture<'static, Result<(), CoreError>>
      }))),
    );
    let res = scope_active_apply(self, cascade()).await;
    if !restarted.load(Ordering::SeqCst) {
      let mut d = write(&self.inner.data);
      if res.is_ok() {
        d.config = Some(to_commit);
      }
      if !d.disposed && d.state == FiberState::Updating {
        self.set_state_locked(&mut d, FiberState::Active);
      }
    }
    res
  }
  async fn execute_update_restart(&self) -> Result<(), CoreError> {
    if self.is_root() {
      self.set_state(FiberState::Active);
      return Ok(());
    }
    {
      let mut d = write(&self.inner.data);
      (d.failure, d.needs_restart, d.needs_reeval) = (None, true, true);
    }
    self.step_stop().await;
    self.run_steps(true).await;
    self.post_update_outcome()
  }
}

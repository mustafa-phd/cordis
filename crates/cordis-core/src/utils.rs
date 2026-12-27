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
  pub struct Key(u32, u32);
  impl Key {
    pub(crate) const NONE_RAW: u64 = u64::MAX;
    #[inline(always)]
    pub(crate) const fn to_raw(self) -> u64 {
      ((self.1 as u64) << 32) | (self.0 as u64)
    }
    #[inline(always)]
    pub(crate) const fn from_raw(raw: u64) -> Option<Self> {
      if raw == Self::NONE_RAW { None } else { Some(Self(raw as u32, (raw >> 32) as u32)) }
    }
  }
  type Node<T> = (u32, u32, u32, Option<T>);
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
  macro_rules! chain_fwd {
    (ref $($m:ident($($a:ident: $t:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => { $(pub fn $m(&self $(, $a: $t)*) -> $ret { let $s = self; $body })+ };
    (mut $($m:ident($($a:ident: $t:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => { $(pub fn $m(&mut self $(, $a: $t)*) -> $ret { let $s = self; $body })+ };
  }
  impl<T> Chain<T> {
    pub const fn new() -> Self {
      Self { nodes: Vec::new(), free: NIL, head: NIL, tail: NIL, len: 0 }
    }
    chain_fwd! { ref
      len() -> usize => |s| s.len;
      is_empty() -> bool => |s| s.len == 0;
      slot_count() -> usize => |s| s.nodes.len();
      iter() -> Iter<'_, T> => |s| Iter(s, s.head);
      get(key: Key) -> Option<&T> => |s| s.nodes.get(key.0 as usize).filter(|n| n.0 == key.1)?.3.as_ref();
    }
    chain_fwd! { mut
      get_mut(key: Key) -> Option<&mut T> => |s| s.nodes.get_mut(key.0 as usize).filter(|n| n.0 == key.1)?.3.as_mut();
      pop_front() -> Option<T> => |s| s.pop_end(false);
      pop_back() -> Option<T> => |s| s.pop_end(true);
      push_back(value: T) -> Key => |s| s.push_end(value, true);
      push_front(value: T) -> Key => |s| s.push_end(value, false);
    }
    pub(super) fn clear(&mut self) {
      self.nodes.clear();
      (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0);
    }
    fn pop_end(&mut self, back: bool) -> Option<T> {
      let idx = if back { self.tail } else { self.head };
      (idx != NIL).then(|| Key(idx, self.nodes[idx as usize].0)).and_then(|k| self.remove(k))
    }
    pub fn drain_values(&mut self) -> Vec<T> {
      (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0);
      self.nodes.drain(..).filter_map(|n| n.3).collect()
    }
    fn push_end(&mut self, value: T, back: bool) -> Key {
      self.len += 1;
      let idx = if self.free != NIL {
        let idx = self.free;
        (self.free, self.nodes[idx as usize].3) = (self.nodes[idx as usize].2, Some(value));
        idx
      } else {
        let idx = u32::try_from(self.nodes.len()).unwrap_or(NIL);
        assert!(idx != NIL, "a chain holds fewer than u32::MAX values");
        self.nodes.push((0, NIL, NIL, Some(value)));
        idx
      };
      self.link(idx, back);
      Key(idx, self.nodes[idx as usize].0)
    }
    pub fn move_to_back(&mut self, key: Key) {
      if self.tail != key.0 && self.nodes.get(key.0 as usize).is_some_and(|n| n.0 == key.1 && n.3.is_some()) {
        self.unlink(key.0);
        self.link(key.0, true);
      }
    }
    pub fn push_back_with(&mut self, f: impl FnOnce(Key) -> T) -> Key {
      let key = if self.free != NIL { Key(self.free, self.nodes[self.free as usize].0) } else { Key(u32::try_from(self.nodes.len()).unwrap_or(NIL), 0) };
      let val = f(key);
      self.push_end(val, true)
    }
    fn link(&mut self, idx: u32, back: bool) {
      let end = if back { self.tail } else { self.head };
      (self.nodes[idx as usize].1, self.nodes[idx as usize].2) = if back { (end, NIL) } else { (NIL, end) };
      *(if back { &mut self.tail } else { &mut self.head }) = idx;
      *(if end == NIL {
        if back { &mut self.head } else { &mut self.tail }
      } else if back {
        &mut self.nodes[end as usize].2
      } else {
        &mut self.nodes[end as usize].1
      }) = idx;
    }
    fn unlink(&mut self, idx: u32) {
      let (p, n) = (self.nodes[idx as usize].1, self.nodes[idx as usize].2);
      *(if p == NIL { &mut self.head } else { &mut self.nodes[p as usize].2 }) = n;
      *(if n == NIL { &mut self.tail } else { &mut self.nodes[n as usize].1 }) = p;
    }
    pub fn remove(&mut self, key: Key) -> Option<T> {
      let value = self.nodes.get_mut(key.0 as usize).filter(|n| n.0 == key.1)?.3.take()?;
      self.unlink(key.0);
      let n = &mut self.nodes[key.0 as usize];
      (n.0, n.1, n.2, self.free, self.len) = (n.0.wrapping_add(1), NIL, self.free, key.0, self.len - 1);
      Some(value)
    }
  }
  pub struct Iter<'a, T>(&'a Chain<T>, u32);
  impl<'a, T> Iterator for Iter<'a, T> {
    type Item = (Key, &'a T);
    fn next(&mut self) -> Option<Self::Item> {
      let idx = (self.1 != NIL).then_some(self.1)?;
      let n = &self.0.nodes[idx as usize];
      self.1 = n.2;
      n.3.as_ref().map(|v| (Key(idx, n.0), v))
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
      self.errors.iter().try_for_each(|e| write!(f, "\n  - {e}"))?;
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
        if let Some(n) = component.as_deref().filter(|n| !n.is_empty()) {
          write!(f, "fiber <{n}> {phase} timed out")?
        } else {
          write!(f, "fiber {phase} timed out")?
        }
        timeout_ms.map_or(Ok(()), |ms| write!(f, " after {ms}ms"))
      }
      Self::CircularDependency { component, cycle } => {
        if let Some(n) = component.as_deref().filter(|n| !n.is_empty()) {
          write!(f, "circular dependency detected for fiber <{n}>")?
        } else {
          f.write_str("circular dependency detected")?
        }
        if cycle.is_empty() { Ok(()) } else { write!(f, ": {}", cycle.join(" -> ")) }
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

pub struct LruCache<K, V> {
  cap: usize,
  map: FastMap<K, chain::Key>,
  chain: chain::Chain<(K, V)>,
}
macro_rules! fwd_chain_getters {
  ($($(#[$m:meta])* $f:ident => $c:ident -> $r:ty;)+) => { $( $(#[$m])* pub fn $f(&self) -> $r { self.chain.$c() } )+ };
}
macro_rules! lru_borrow {
  ($($(#[$a:meta])* $m:ident($k:ident) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $( $(#[$a])* pub fn $m<Q: ?Sized + Eq + Hash>(&mut self, $k: &Q) -> $ret where K: Borrow<Q> { let $s = self; $body } )+
  };
}
impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
  pub fn with_capacity(cap: usize) -> Self {
    Self { cap, map: FastMap::with_capacity_and_hasher(cap.min(64), FastBuildHasher::default()), chain: chain::Chain::new() }
  }
  fwd_chain_getters! { len => len -> usize; is_empty => is_empty -> bool; #[doc(hidden)] slab_len => slot_count -> usize; }
  pub fn clear(&mut self) {
    self.map.clear();
    self.chain.clear();
  }
  pub fn drain_all(&mut self) -> Vec<V> {
    self.map.clear();
    self.chain.drain_values().into_iter().map(|(_, v)| v).collect()
  }
  #[inline]
  fn touch<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<chain::Key>
  where
    K: Borrow<Q>,
  {
    let &key = self.map.get(k)?;
    self.chain.move_to_back(key);
    Some(key)
  }
  lru_borrow! {
    #[inline] get(k) -> Option<&V> => |s| s.touch(k).and_then(|key| s.chain.get(key)).map(|(_, v)| v);
    #[inline] get_mut(k) -> Option<&mut V> => |s| s.touch(k).and_then(|key| s.chain.get_mut(key)).map(|(_, v)| v);
    remove(k) -> Option<V> => |s| s.chain.remove(s.map.remove(k)?).map(|(_, v)| v);
  }
  pub fn insert(&mut self, k: K, v: V) -> Option<V> {
    if self.cap == 0 {
      return None;
    }
    if let Some(&key) = self.map.get(&k) {
      self.chain.move_to_back(key);
      return self.chain.get_mut(key).map(|(_, old)| std::mem::replace(old, v));
    }
    let evicted = (self.chain.len() >= self.cap).then(|| self.chain.pop_front()).flatten().map(|(ok, ov)| {
      self.map.remove(&ok);
      ov
    });
    self.map.insert(k.clone(), self.chain.push_back((k, v)));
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
    self.0.take().into_iter().for_each(|f| f());
  }
}
pub(super) enum PollStep<T> {
  Ready(T),
  Pending(BoxFuture<'static, T>),
}

#[inline]
pub(super) fn poll_async_map<O: Send + 'static, R: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, cx: &mut std::task::Context<'_>, f: impl FnOnce() -> Fut, map: impl FnOnce(O) -> R + Send + 'static,
) -> PollStep<Result<R, CoreError>> {
  std::panic::catch_unwind(AssertUnwindSafe(|| {
    let mut fut = Box::pin(f());
    match fut.as_mut().poll(cx) {
      std::task::Poll::Ready(res) => PollStep::Ready(res.map(map)),
      std::task::Poll::Pending => PollStep::Pending(Box::pin(async move { AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, name))).map(map) })),
    }
  }))
  .unwrap_or_else(|p| PollStep::Ready(Err(CoreError::from_panic(p, name))))
}
#[inline]
pub(super) fn await_poll_step<T>(f: impl FnOnce(&mut std::task::Context<'_>) -> PollStep<T>) -> impl Future<Output = T> {
  let mut st: Result<Option<_>, BoxFuture<'static, T>> = Ok(Some(f));
  std::future::poll_fn(move |cx| match &mut st {
    Err(fut) => fut.as_mut().poll(cx),
    Ok(init) => match init.take().map(|f| f(cx)) {
      Some(PollStep::Ready(v)) => std::task::Poll::Ready(v),
      Some(PollStep::Pending(fut)) => {
        st = Err(fut);
        std::task::Poll::Pending
      }
      None => std::task::Poll::Pending,
    },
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
pub(super) fn catch_async_call<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, f: impl FnOnce() -> Fut,
) -> BoxFuture<'static, Result<O, CoreError>> {
  match catch_sync(name, || Ok(f())) {
    Ok(fut) => Box::pin(async move { AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, name))) }),
    Err(e) => Box::pin(ready(Err(e))),
  }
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
    chunks.iter().for_each(|&c| h = hash_mix(h, u64::from_ne_bytes(c)));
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

#[inline]
pub(super) const fn hash_str_const(s: &str) -> u64 {
  let (b, mut h, mut i) = (s.as_bytes(), 0xcbf2_9ce4_8422_2325_u64, 0);
  while i + 8 <= b.len() {
    (h, i) = (hash_mix(h, u64::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3], b[i + 4], b[i + 5], b[i + 6], b[i + 7]])), i + 8);
  }
  let (mut tail, mut shift) = (0u64, 0);
  while i < b.len() {
    (tail, shift, i) = (tail | ((b[i] as u64) << shift), shift + 8, i + 1);
  }
  if shift > 0 {
    h = hash_mix(h, tail);
  }
  hash_mix(h, b.len() as u64)
}

pub(super) type EffectLabel = std::borrow::Cow<'static, str>;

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
    ids[0] = id;
    Self::Inline { len: 1, ids }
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
      _ => Self::Deep(self.as_slice().iter().copied().chain([id]).collect()),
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
macro_rules! impl_map_store {
  ($($ty:ty [$($b:tt)*] => |$s:ident| $mut_e:expr, $from_e:expr;)+) => {
    $(impl<K $($b)*, V $($b)*> MapStore<K, V> for $ty {
      #[inline(always)] fn map_ref(&self) -> &FastMap<K, V> { self }
      #[inline(always)] fn map_mut(&mut self) -> &mut FastMap<K, V> { let $s = self; $mut_e }
      #[inline] fn from_map(m: FastMap<K, V>) -> Self { $from_e(m) }
    })+
  };
}
impl_map_store! {
  FastMap<K, V> [] => |s| s, std::convert::identity;
  Arc<FastMap<K, V>> [: Clone] => |s| Arc::make_mut(s), Arc::new;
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
    self.len() == 0
  }
  pub(super) fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::Single(..) => 1,
      Self::Map(m) => m.map_ref().len(),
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
  pub(super) fn for_each(&self, mut f: impl FnMut(&K, &V)) {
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
    if let Self::Map(m) = self { m.clear() } else { *self = Self::Empty }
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
      Self::Single(k, _) if *k != key => self.promote_to_map().entry(key).or_default(),
      Self::Single(_, v) => v,
      Self::Map(m) => m.entry(key).or_default(),
    }
  }
  pub(super) fn remove<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Single(k, _) if <K as Borrow<Q>>::borrow(k) == key => match std::mem::replace(self, Self::Empty) {
        Self::Single(_, v) => Some(v),
        _ => None,
      },
      Self::Map(m) => {
        let val = m.remove(key);
        m.is_empty().then(|| *self = Self::Empty);
        val
      }
      _ => None,
    }
  }
  #[inline]
  pub(super) fn drain_keys(&mut self, mut f: impl FnMut(K)) {
    match std::mem::replace(self, Self::Empty) {
      Self::Empty => {}
      Self::Single(k, _) => f(k),
      Self::Map(mut m) => {
        m.drain().for_each(|(k, _)| f(k));
        *self = Self::Map(m);
      }
    }
  }
  pub(super) fn retain_kv_mut(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) -> bool {
    let keep = match self {
      Self::Empty => return false,
      Self::Single(k, v) => f(k, v),
      Self::Map(m) => {
        m.retain(|k, v| f(k, v));
        !m.is_empty()
      }
    };
    (!keep).then(|| *self = Self::Empty);
    keep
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
pub(super) struct RealmMap<V>(SingleOrMap<Arc<str>, SingleOrMap<RealmId, V>>);
impl<V> Default for RealmMap<V> {
  fn default() -> Self {
    Self(SingleOrMap::Empty)
  }
}
macro_rules! realm_map_fwd {
  ($($(#[$attr:meta])* $m:ident($($a:ident: $t:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $( $(#[$attr])* pub(super) fn $m(&self $(, $a: $t)*) -> $ret { let $s = &self.0; $body } )+
  };
  (mut $($m:ident($($a:ident: $t:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $( pub(super) fn $m(&mut self $(, $a: $t)*) -> $ret { let $s = &mut self.0; $body } )+
  };
}
impl<V> RealmMap<V> {
  realm_map_fwd! {
    is_empty() -> bool => |s| s.is_empty();
    len() -> usize => |s| s.len();
    #[inline(always)] get(name: &str, realm: RealmId) -> Option<&V> => |s| s.get(name)?.get(&realm);
    contains(name: &str, realm: RealmId) -> bool => |s| s.get(name).and_then(|r| r.get(&realm)).is_some();
    contains_name(name: &str) -> bool => |s| s.get(name).is_some();
    values() -> impl Iterator<Item = &V> => |s| s.values().flat_map(SingleOrMap::values);
  }
  realm_map_fwd! { mut
    get_mut(name: &str, realm: RealmId) -> Option<&mut V> => |s| s.get_mut(name)?.get_mut(&realm);
    clear() -> () => |s| *s = SingleOrMap::Empty;
    insert(name: Arc<str>, realm: RealmId, value: V) -> Option<V> => |s| s.entry_or_default(name).insert(realm, value);
    retain(f: impl FnMut(&V) -> bool) -> () => |s| { let mut f = f; s.retain_kv_mut(|_, sl| sl.retain_kv_mut(|_, v| f(v))); };
  }
  pub(super) fn remove(&mut self, name: &str, realm: RealmId) -> Option<V> {
    let slot = self.0.get_mut(name)?;
    let val = slot.remove(&realm);
    slot.is_empty().then(|| self.0.remove(name));
    val
  }
  pub(super) fn entry_or_default(&mut self, name: Arc<str>, realm: RealmId) -> &mut V
  where
    V: Default,
  {
    self.0.entry_or_default(name).entry_or_default(realm)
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
    self.inner.take().and_then(|w| w.upgrade()).map(|i| lock(&i.listeners).remove(&self.id));
  }
}

macro_rules! abort_fwd {
  ($($m:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $(pub fn $m$(<$($g)*>)?(&self $(, $a: $t)*) -> $ret { let $s = self; $body })+
  };
}
#[derive(Clone)]
pub struct AbortSignal {
  pub(super) inner: Arc<AbortInner>,
}
impl AbortSignal {
  abort_fwd! {
    is_aborted() -> bool => |s| s.inner.aborted.load(Ordering::SeqCst);
    reason() -> Option<String> => |s| s.inner.tx.borrow().as_ref().and_then(Clone::clone);
    listener_count() -> usize => |s| lock(&s.inner.listeners).len();
    ptr_eq(other: &Self) -> bool => |s| Arc::ptr_eq(&s.inner, &other.inner);
    on_abort_scoped[F: FnOnce() + Send + 'static](l: F) -> AbortSubscription => |s| s.register(Box::new(move |_| l()));
    on_abort_with_reason_scoped[F: FnOnce(&str) + Send + 'static](l: F) -> AbortSubscription => |s| s.register(Box::new(l));
    on_abort[F: FnOnce() + Send + 'static](l: F) -> () => |s| s.on_abort_scoped(l).detach();
  }
  pub fn aborted(&self) -> impl Future<Output = ()> + Send + 'static {
    let inner = Arc::clone(&self.inner);
    async move {
      if !inner.aborted.load(Ordering::SeqCst) {
        _ = inner.tx.subscribe().wait_for(Option::is_some).await;
      }
    }
  }
  pub fn aborted_with_reason(&self) -> impl Future<Output = String> + Send + 'static {
    let (fut, sig) = (self.aborted(), self.clone());
    async move { (fut.await, sig.reason().unwrap_or_else(|| "aborted".to_owned())).1 }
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
    listener(&self.reason().unwrap_or_else(|| "aborted".to_owned()));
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
  abort_fwd! {
    signal() -> AbortSignal => |s| s.signal.clone();
    is_aborted() -> bool => |s| s.signal.is_aborted();
    abort() -> () => |s| s.signal.trigger(None);
    abort_with_reason(r: impl Into<String>) -> () => |s| s.signal.trigger(Some(r.into()));
  }
}

impl_debug! {
  AbortSubscription: |s, f| f.debug_struct("AbortSubscription").field("active", &s.inner.is_some()).field("id", &s.id).finish();
  AbortSignal: |s, f| f.debug_struct("AbortSignal").field("aborted", &s.is_aborted()).finish();
}

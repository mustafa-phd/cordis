//! Native Rust core runtime for Cordis.

macro_rules! impl_default_new {
  ($($ty:ty),+ $(,)?) => { $(impl Default for $ty { fn default() -> Self { Self::new() } })+ };
}
macro_rules! items { ($($it:item)*) => { $($it)* }; }

macro_rules! fwd_methods {
  () => {};
  ($(#[$a:meta])* $vis:vis fn $name:ident $([$($g:tt)+])? ($($args:tt)*) $(-> $ret:ty)? $(where [$($w:tt)+])? $body:block $($rest:tt)*) => {
    $(#[$a])* $vis fn $name $(<$($g)+>)? ($($args)*) $(-> $ret)? $(where $($w)+)? $body
    fwd_methods!($($rest)*);
  };
  ($(#[$a:meta])* $vis:vis async fn $name:ident $([$($g:tt)+])? ($($args:tt)*) $(-> $ret:ty)? $(where [$($w:tt)+])? $body:block $($rest:tt)*) => {
    $(#[$a])* $vis async fn $name $(<$($g)+>)? ($($args)*) $(-> $ret)? $(where $($w)+)? $body
    fwd_methods!($($rest)*);
  };
  ($(#[$a:meta])* $vis:vis const fn $name:ident $([$($g:tt)+])? ($($args:tt)*) $(-> $ret:ty)? $(where [$($w:tt)+])? $body:block $($rest:tt)*) => {
    $(#[$a])* $vis const fn $name $(<$($g)+>)? ($($args)*) $(-> $ret)? $(where $($w)+)? $body
    fwd_methods!($($rest)*);
  };
}

pub mod events;
mod runtime;

pub mod component {
  pub use crate::runtime::{Component, ComponentRegistry, ComponentRuntime, ErrorEvent, FiberErrorReport, Inject, ReplaceEvent};
}
pub mod context {
  pub use crate::runtime::{Context, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, RealmId};
}
pub mod effect {
  pub use crate::runtime::{AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn, EffectOutput, sleep_ms};
}
pub mod fiber {
  pub use crate::runtime::{
    AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState, FiberUpdateEvent,
    RuntimeObservation, UpdateNext,
  };
}
pub mod plugin {
  pub use crate::runtime::{Plugin, PluginError, PluginFiber};
}
pub mod service {
  pub use crate::runtime::{CallableService, Located, Scoped, Service, ServiceChangePayload, ServiceEvent, ServiceImpl, ServiceRegistry, locate};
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
    fwd_methods! { #[inline] pub fn as_u64(self) -> u64 { (u64::from(self.version) << 32) | u64::from(self.index) } }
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
    fwd_methods! { fn default() -> Self { Self::new() } }
  }
  impl<T> Chain<T> {
    fwd_methods! {
      pub const fn new() -> Self { Self { nodes: Vec::new(), free: NIL, head: NIL, tail: NIL, len: 0 } }
      #[inline] pub fn len(&self) -> usize { self.len }
      #[inline] pub fn is_empty(&self) -> bool { self.len == 0 }
      #[inline] pub fn slot_count(&self) -> usize { self.nodes.len() }
      fn allocate(&mut self, value: T) -> u32 {
        self.len += 1;
        if self.free != NIL { let idx = self.free; let n = &mut self.nodes[idx as usize]; self.free = n.next; n.value = Some(value); return idx; }
        let idx = u32::try_from(self.nodes.len()).unwrap_or(NIL);
        assert!(idx != NIL, "a chain holds fewer than u32::MAX values");
        self.nodes.push(Node { version: 0, prev: NIL, next: NIL, value: Some(value) });
        idx
      }
      fn link_back(&mut self, idx: u32) {
        let tail = self.tail;
        (self.nodes[idx as usize].prev, self.nodes[idx as usize].next) = (tail, NIL);
        if tail == NIL { self.head = idx; } else { self.nodes[tail as usize].next = idx; }
        self.tail = idx;
      }
      fn unlink(&mut self, idx: u32) {
        let (p, n) = (self.nodes[idx as usize].prev, self.nodes[idx as usize].next);
        if p == NIL { self.head = n; } else { self.nodes[p as usize].next = n; }
        if n == NIL { self.tail = p; } else { self.nodes[n as usize].prev = p; }
      }
      pub fn push_back(&mut self, value: T) -> Key { let idx = self.allocate(value); self.link_back(idx); Key { index: idx, version: self.nodes[idx as usize].version } }
      pub fn push_front(&mut self, value: T) -> Key {
        let (idx, head) = (self.allocate(value), self.head);
        (self.nodes[idx as usize].prev, self.nodes[idx as usize].next) = (NIL, head);
        if head == NIL { self.tail = idx; } else { self.nodes[head as usize].prev = idx; }
        self.head = idx;
        Key { index: idx, version: self.nodes[idx as usize].version }
      }
      #[cfg(not(target_arch = "wasm32"))]
      pub(crate) fn move_to_back(&mut self, key: Key) {
        if self.tail != key.index && self.nodes.get(key.index as usize).is_some_and(|n| n.version == key.version && n.value.is_some()) { self.unlink(key.index); self.link_back(key.index); }
      }
      #[inline] pub fn get(&self, key: Key) -> Option<&T> { self.nodes.get(key.index as usize).filter(|n| n.version == key.version).and_then(|n| n.value.as_ref()) }
      #[inline] pub fn get_mut(&mut self, key: Key) -> Option<&mut T> { self.nodes.get_mut(key.index as usize).filter(|n| n.version == key.version).and_then(|n| n.value.as_mut()) }
      pub fn remove(&mut self, key: Key) -> Option<T> {
        let value = self.nodes.get_mut(key.index as usize).filter(|n| n.version == key.version)?.value.take()?;
        self.unlink(key.index);
        let n = &mut self.nodes[key.index as usize];
        (n.version, n.prev, n.next, self.free) = (n.version.wrapping_add(1), NIL, self.free, key.index);
        self.len -= 1;
        Some(value)
      }
      #[cfg(not(target_arch = "wasm32"))]
      pub(crate) fn pop_front(&mut self) -> Option<T> { (self.head != NIL).then(|| Key { index: self.head, version: self.nodes[self.head as usize].version }).and_then(|k| self.remove(k)) }
      pub fn pop_back(&mut self) -> Option<T> { (self.tail != NIL).then(|| Key { index: self.tail, version: self.nodes[self.tail as usize].version }).and_then(|k| self.remove(k)) }
      #[cfg(not(target_arch = "wasm32"))]
      pub(crate) fn drain_values(&mut self) -> Vec<T> { (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0); self.nodes.drain(..).filter_map(|n| n.value).collect() }
      pub fn iter(&self) -> Iter<'_, T> { Iter { chain: self, next: self.head } }
    }
  }

  pub struct Iter<'a, T> {
    chain: &'a Chain<T>,
    next: u32,
  }
  impl<'a, T> Iterator for Iter<'a, T> {
    type Item = (Key, &'a T);
    fwd_methods! {
      fn next(&mut self) -> Option<Self::Item> {
        if self.next == NIL { return None; }
        let idx = self.next;
        let n = &self.chain.nodes[idx as usize];
        self.next = n.next;
        n.value.as_ref().map(|v| (Key { index: idx, version: n.version }, v))
      }
    }
  }
  impl<'a, T> IntoIterator for &'a Chain<T> {
    type Item = (Key, &'a T);
    type IntoIter = Iter<'a, T>;
    fwd_methods! { fn into_iter(self) -> Iter<'a, T> { self.iter() } }
  }
}

pub(crate) mod fast_hash {
  use crate::lock::{read, write};
  use std::collections::HashMap;
  use std::hash::{BuildHasherDefault, Hash, Hasher};
  use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

  #[derive(Default)]
  pub(crate) struct FastHasher(u64);
  impl Hasher for FastHasher {
    fwd_methods! {
      #[inline] fn finish(&self) -> u64 { self.0 }
      #[inline] fn write_u64(&mut self, i: u64) { self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517cc1b727220a95); }
      #[inline] fn write_u128(&mut self, i: u128) { self.write_u64(i as u64); self.write_u64((i >> 64) as u64); }
      #[inline] fn write_usize(&mut self, i: usize) { self.write_u64(i as u64); }
      #[inline] fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &c in chunks { self.write_u64(u64::from_ne_bytes(c)); }
        if !rem.is_empty() { self.write_u64(rem.iter().enumerate().fold(0u64, |t, (i, &b)| t | (u64::from(b) << (i * 8)))); }
      }
    }
  }
  pub(crate) type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;

  pub(crate) struct ShardedMap<K, V, const N: usize = 16>([RwLock<FastHashMap<K, V>>; N]);
  impl<K, V, const N: usize> Default for ShardedMap<K, V, N> {
    fn default() -> Self {
      const { assert!(N.is_power_of_two()) };
      Self(std::array::from_fn(|_| RwLock::new(FastHashMap::default())))
    }
  }
  impl<K, V, const N: usize> ShardedMap<K, V, N> {
    fwd_methods! {
      #[inline] fn shard_of[Q: Hash + ?Sized](&self, key: &Q) -> &RwLock<FastHashMap<K, V>> {
        let mut h = FastHasher::default();
        key.hash(&mut h);
        let h = h.finish();
        &self.0[((h ^ (h >> 32)) as usize) & (N - 1)]
      }
      #[inline] pub(crate) fn read_shard[Q: Hash + ?Sized](&self, key: &Q) -> RwLockReadGuard<'_, FastHashMap<K, V>> { read(self.shard_of(key)) }
      #[inline] pub(crate) fn write_shard[Q: Hash + ?Sized](&self, key: &Q) -> RwLockWriteGuard<'_, FastHashMap<K, V>> { write(self.shard_of(key)) }
    }
  }
}

fwd_methods! {
  pub(crate) fn catch_sync[T](name: &str, f: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
  }
  pub(crate) async fn catch_async_res[T, Fut: std::future::Future<Output = Result<T, CoreError>>](name: &str, f: impl FnOnce() -> Fut) -> Result<T, CoreError> {
    use futures_util::FutureExt;
    let fut = catch_sync(name, || Ok(f()))?;
    std::panic::AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
  }
  #[inline]
  pub fn hex_nibble(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
  }
}

pub use effect::sleep_ms;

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

pub mod error {
  use serde::{Deserialize, Serialize};
  use std::fmt;

  macro_rules! impl_err_traits {
    (msg: $($mty:ty),+; deref: $($dty:ty => $dtgt:ty),+; core_from: $($fty:ty => $fvar:ident),+) => {
      $(impl fmt::Display for $mty { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.message) } } impl std::error::Error for $mty {})+
      $(impl std::ops::Deref for $dty { type Target = $dtgt; #[inline] fn deref(&self) -> &$dtgt { &self.0 } })+
      $(impl From<$fty> for CoreError { fn from(v: $fty) -> Self { Self::new(CoreErrorKind::$fvar(v)) } })+
    };
  }
  macro_rules! access_err_ctor {
    ($($f:ident $(($a:ident : $t:ty))? => $k:ident, $fmt:literal);+ $(;)?) => {
      $(pub fn $f(service: impl Into<String> $(, $a: $t)?) -> Self {
        let s = service.into();
        Self(Box::new(AccessErrorInner { kind: AccessErrorKind::$k, message: format!($fmt, s $(, $a)?), service: s }))
      })+
    };
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
  pub enum FiberErrorCode {
    NotRunning,
    Disposed,
    Pending,
    AsyncDisposalRequired,
    StaleContext,
    Timeout,
    CircularDependency,
  }
  impl FiberErrorCode {
    fwd_methods! {
      pub fn default_message(self) -> &'static str {
        match self {
          Self::NotRunning => "fiber is not running",
          Self::Disposed => "fiber has been disposed",
          Self::Pending => "fiber is pending",
          Self::AsyncDisposalRequired => "async disposal required: call dispose().await instead of dispose_sync()",
          Self::StaleContext => "stale context: fiber has moved to a newer generation",
          Self::Timeout => "fiber lifecycle operation timed out",
          Self::CircularDependency => "circular dependency detected",
        }
      }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct FiberError {
    pub code: FiberErrorCode,
    pub message: String,
    pub missing: Option<Vec<String>>,
    pub component: Option<String>,
    pub cycle: Option<Vec<String>>,
    #[serde(default)]
    timeout: Option<Box<(String, Option<u64>)>>,
  }
  impl FiberError {
    fwd_methods! {
      fn base(code: FiberErrorCode, message: String) -> Self { Self { code, message, missing: None, component: None, cycle: None, timeout: None } }
      pub fn new(code: FiberErrorCode) -> Self { Self::base(code, code.default_message().to_owned()) }
      pub fn stale_context(expected: u64, actual: u64) -> Self { Self::base(FiberErrorCode::StaleContext, format!("stale context: fiber is at generation {expected}, but context has generation {actual}")) }
      pub fn timeout(phase: &str) -> Self { Self { timeout: Some(Box::new((phase.to_owned(), None))), ..Self::base(FiberErrorCode::Timeout, format!("fiber {phase} timed out")) } }
      pub fn phase(&self) -> Option<&str> { self.timeout.as_ref().map(|t| t.0.as_str()) }
      pub fn timeout_ms(&self) -> Option<u64> { self.timeout.as_ref().and_then(|t| t.1) }
      pub fn pending(missing: Vec<String>) -> Self {
        let msg = if missing.is_empty() { FiberErrorCode::Pending.default_message().to_owned() } else { format!("{}: missing {}", FiberErrorCode::Pending.default_message(), missing.join(", ")) };
        Self { missing: Some(missing), ..Self::base(FiberErrorCode::Pending, msg) }
      }
      pub fn timeout_with_details(component: Option<String>, phase: &str, timeout_ms: u64, missing: Option<Vec<String>>) -> Self {
        let missing = missing.filter(|d| !d.is_empty());
        let base = component.as_deref().filter(|n| !n.is_empty()).map_or_else(|| format!("fiber {phase} timed out after {timeout_ms}ms"), |n| format!("fiber <{n}> {phase} timed out after {timeout_ms}ms"));
        let message = missing.as_deref().map_or(base.clone(), |d| format!("{base}: missing {}", d.join(", ")));
        Self { missing, component, timeout: Some(Box::new((phase.to_owned(), Some(timeout_ms)))), ..Self::base(FiberErrorCode::Timeout, message) }
      }
      pub fn circular_dependency(component: Option<String>, cycle: Vec<String>) -> Self {
        let prefix = component.as_deref().filter(|n| !n.is_empty()).map_or_else(|| FiberErrorCode::CircularDependency.default_message().to_owned(), |n| format!("circular dependency detected for fiber <{n}>"));
        let message = if cycle.is_empty() { prefix } else { format!("{prefix}: {}", cycle.join(" -> ")) };
        Self { component, cycle: Some(cycle), ..Self::base(FiberErrorCode::CircularDependency, message) }
      }
    }
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum AccessErrorKind {
    NotInjected,
    InactiveContext,
    NotProvided,
    CannotSetWithoutProvide,
    CannotSetInMultipleFibers,
    AlreadyRegistered,
    TypeMismatch,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct AccessErrorInner {
    pub kind: AccessErrorKind,
    pub service: String,
    pub message: String,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(transparent)]
  pub struct AccessError(Box<AccessErrorInner>);
  impl AccessError {
    fwd_methods! { #[inline] pub fn into_inner(self) -> AccessErrorInner { *self.0 } }
    access_err_ctor! {
      not_injected => NotInjected, "cannot get property \"{}\" without inject";
      inactive_context => InactiveContext, "cannot get required service \"{}\" in inactive context";
      not_provided => NotProvided, "service \"{}\" is not provided";
      cannot_set_without_provide => CannotSetWithoutProvide, "cannot set property \"{}\" without provide";
      cannot_set_in_multiple_fibers => CannotSetInMultipleFibers, "cannot set property \"{}\" in multiple fibers";
      already_registered(owner: &str) => AlreadyRegistered, "service \"{}\" has been registered at <{}>";
      type_mismatch(expected: &'static str) => TypeMismatch, "service \"{}\" does not match expected type `{}`";
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct AggregateError {
    pub event: String,
    pub errors: Vec<String>,
    pub message: String,
  }
  impl AggregateError {
    fwd_methods! { pub fn new(event: impl Into<String>, errors: Vec<String>) -> Self { let event = event.into(); Self { message: format!("one or more listeners of event \"{event}\" failed"), event, errors } } }
  }
  impl fmt::Display for AggregateError {
    fwd_methods! {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if !self.errors.is_empty() { f.write_str(":")?; for err in &self.errors { write!(f, "\n  - {err}")?; } }
        Ok(())
      }
    }
  }
  impl std::error::Error for AggregateError {}

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum CoreErrorKind {
    Fiber(FiberError),
    Access(AccessError),
    Aggregate(AggregateError),
    Aborted,
    Panic(String),
    Custom(String),
  }
  impl fmt::Display for CoreErrorKind {
    fwd_methods! {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { Self::Fiber(e) => e.fmt(f), Self::Access(e) => e.fmt(f), Self::Aggregate(e) => e.fmt(f), Self::Aborted => f.write_str("operation aborted"), Self::Panic(m) | Self::Custom(m) => f.write_str(m) }
      }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(transparent)]
  pub struct CoreError(Box<CoreErrorKind>);
  impl CoreError {
    fwd_methods! {
      #[inline] pub fn new(kind: CoreErrorKind) -> Self { Self(Box::new(kind)) }
      #[inline] pub fn kind(&self) -> &CoreErrorKind { &self.0 }
      #[inline] pub fn into_kind(self) -> CoreErrorKind { *self.0 }
      pub fn aborted() -> Self { Self::new(CoreErrorKind::Aborted) }
      pub fn custom(msg: impl Into<String>) -> Self { Self::new(CoreErrorKind::Custom(msg.into())) }
      pub fn from_panic(payload: Box<dyn std::any::Any + Send>, ctx: &str) -> Self {
        let d = payload.downcast_ref::<&str>().map(|s| (*s).to_owned()).or_else(|| payload.downcast_ref::<String>().cloned()).unwrap_or_else(|| "non-string panic payload".to_owned());
        Self::new(CoreErrorKind::Panic(format!("{ctx} panicked: {d}")))
      }
    }
  }
  impl From<CoreErrorKind> for CoreError {
    fwd_methods! { fn from(kind: CoreErrorKind) -> Self { Self::new(kind) } }
  }
  impl From<&str> for CoreError {
    fwd_methods! { fn from(v: &str) -> Self { Self::custom(v) } }
  }
  impl fmt::Display for CoreError {
    fwd_methods! { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.fmt(f) } }
  }
  impl std::error::Error for CoreError {}
  impl_err_traits!(msg: FiberError, AccessError; deref: AccessError => AccessErrorInner, CoreError => CoreErrorKind; core_from: FiberError => Fiber, AccessError => Access, AggregateError => Aggregate, String => Custom);
}

#[cfg(not(target_arch = "wasm32"))]
mod lru {
  use crate::chain::{Chain, Key};
  use std::borrow::Borrow;
  use std::collections::HashMap;
  use std::hash::Hash;

  pub struct LruCache<K, V> {
    cap: usize,
    map: HashMap<K, Key>,
    order: Chain<(K, V)>,
  }
  impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
    fwd_methods! {
      pub fn with_capacity(cap: usize) -> Self { Self { cap, map: HashMap::with_capacity(cap.min(64)), order: Chain::new() } }
      pub fn len(&self) -> usize { self.map.len() }
      pub fn is_empty(&self) -> bool { self.map.is_empty() }
      #[doc(hidden)] pub fn slab_len(&self) -> usize { self.order.slot_count() }
      pub fn get[Q: ?Sized + Eq + Hash](&mut self, k: &Q) -> Option<&V> where [K: Borrow<Q>] { let key = *self.map.get(k)?; self.order.move_to_back(key); self.order.get(key).map(|(_, v)| v) }
      pub fn get_mut[Q: ?Sized + Eq + Hash](&mut self, k: &Q) -> Option<&mut V> where [K: Borrow<Q>] { let key = *self.map.get(k)?; self.order.move_to_back(key); self.order.get_mut(key).map(|(_, v)| v) }
      pub fn drain_all(&mut self) -> Vec<V> { self.map.clear(); self.order.drain_values().into_iter().map(|(_, v)| v).collect() }
      pub fn clear(&mut self) { let _ = self.drain_all(); }
      pub fn remove[Q: ?Sized + Eq + Hash](&mut self, k: &Q) -> Option<V> where [K: Borrow<Q>] { self.map.remove(k).and_then(|key| self.order.remove(key)).map(|(_, v)| v) }
      pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        if self.cap == 0 { return None; }
        if let Some(&key) = self.map.get(&k) { self.order.move_to_back(key); return self.order.get_mut(key).map(|(_, old)| std::mem::replace(old, v)); }
        let mut evicted = None;
        while self.map.len() >= self.cap && let Some((ek, ev)) = self.order.pop_front() { self.map.remove(&ek); evicted = Some(ev); }
        let key = self.order.push_back((k.clone(), v));
        self.map.insert(k, key);
        evicted
      }
    }
  }
}

pub use component::{Component, ComponentRegistry, ErrorEvent, FiberErrorReport, Inject, ReplaceEvent};
pub use context::{Context, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, RealmId};
pub use effect::{AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn, EffectOutput};
pub use error::{AccessError, AccessErrorInner, AccessErrorKind, AggregateError, CoreError, CoreErrorKind, FiberError, FiberErrorCode};
pub use events::{AsyncCascadeMode, AsyncMode, CascadeMode, EventEmitter, EventKey, EventMode, EventOptions, Scope, SyncMode};
pub use fiber::{Fiber, FiberOptions, FiberSnapshot, FiberState, FiberUpdateEvent, RuntimeObservation, UpdateNext};
#[cfg(not(target_arch = "wasm32"))]
pub use lru::LruCache;
pub use plugin::{Plugin, PluginError, PluginFiber};
pub use service::{CallableService, Located, Scoped, Service, ServiceChangePayload, ServiceEvent, ServiceImpl, ServiceRegistry, locate};

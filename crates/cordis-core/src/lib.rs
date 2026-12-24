#![forbid(unsafe_code)]
//! Native Rust core runtime for Cordis.

macro_rules! impl_default_new {
  ($($ty:ty),+ $(,)?) => { $(impl Default for $ty { fn default() -> Self { Self::new() } })+ };
}
macro_rules! impl_from {
  ($($src:ty => $dst:ty: |$v:ident| $body:expr;)+) => { $(impl From<$src> for $dst { fn from($v: $src) -> Self { $body } })+ };
}
macro_rules! fwd {
  ($($(#[$m:meta])* $vis:vis fn $name:ident $([$($g:tt)*])? ($($args:tt)*) $(-> $r:ty)? $(where [$($w:tt)*])? => $body:expr;)+) => {
    $($(#[$m])* $vis fn $name $(<$($g)*>)? ($($args)*) $(-> $r)? $(where $($w)*)? { $body })+
  };
}

mod runtime;

pub mod component {
  pub use crate::runtime::{Component, ComponentRegistry, ComponentRuntime, ErrorEvent, FiberErrorReport, Inject};
}
pub mod context {
  pub use crate::runtime::{Context, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, RealmId};
}
pub mod effect {
  pub use crate::runtime::{AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn, EffectOutput, sleep_ms};
}
pub mod events {
  pub use crate::runtime::{AsyncCascadeMode, EventEmitter, EventKey, EventMode, EventOptions, Scope, SyncMode};
}
pub mod fiber {
  pub use crate::runtime::{
    AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState, UpdateNext,
  };
}
pub mod service {
  pub use crate::runtime::{CallableService, Scoped, Service, ServiceChangePayload, ServiceEvent, ServiceRegistry};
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
    #[inline]
    pub fn as_u64(self) -> u64 {
      (u64::from(self.version) << 32) | u64::from(self.index)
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
  impl<T> Chain<T> {
    pub const fn new() -> Self {
      Self { nodes: Vec::new(), free: NIL, head: NIL, tail: NIL, len: 0 }
    }
    fwd! {
      #[inline] pub fn len(&self) -> usize => self.len;
      #[inline] pub fn is_empty(&self) -> bool => self.len == 0;
      #[inline] pub fn slot_count(&self) -> usize => self.nodes.len();
      #[inline] pub fn get(&self, key: Key) -> Option<&T> => self.nodes.get(key.index as usize).filter(|n| n.version == key.version).and_then(|n| n.value.as_ref());
      #[inline] pub fn get_mut(&mut self, key: Key) -> Option<&mut T> => self.nodes.get_mut(key.index as usize).filter(|n| n.version == key.version).and_then(|n| n.value.as_mut());
      pub fn pop_front(&mut self) -> Option<T> => (self.head != NIL).then(|| Key { index: self.head, version: self.nodes[self.head as usize].version }).and_then(|k| self.remove(k));
      pub fn pop_back(&mut self) -> Option<T> => (self.tail != NIL).then(|| Key { index: self.tail, version: self.nodes[self.tail as usize].version }).and_then(|k| self.remove(k));
      pub fn iter(&self) -> Iter<'_, T> => Iter { chain: self, next: self.head };
      fn link_back(&mut self, idx: u32) => { let t = self.tail; (self.nodes[idx as usize].prev, self.nodes[idx as usize].next, self.tail) = (t, NIL, idx); if t == NIL { self.head = idx } else { self.nodes[t as usize].next = idx } };
      fn unlink(&mut self, idx: u32) => { let (p, n) = (self.nodes[idx as usize].prev, self.nodes[idx as usize].next); if p == NIL { self.head = n } else { self.nodes[p as usize].next = n }; if n == NIL { self.tail = p } else { self.nodes[n as usize].prev = p } };
      pub fn push_back(&mut self, value: T) -> Key => { let idx = self.allocate(value); self.link_back(idx); Key { index: idx, version: self.nodes[idx as usize].version } };
      pub fn push_front(&mut self, value: T) -> Key => { let (idx, h) = (self.allocate(value), self.head); (self.nodes[idx as usize].prev, self.nodes[idx as usize].next, self.head) = (NIL, h, idx); if h == NIL { self.tail = idx } else { self.nodes[h as usize].prev = idx }; Key { index: idx, version: self.nodes[idx as usize].version } };
      pub fn move_to_back(&mut self, key: Key) => if self.tail != key.index && self.nodes.get(key.index as usize).is_some_and(|n| n.version == key.version && n.value.is_some()) { self.unlink(key.index); self.link_back(key.index); };
      pub fn drain_values(&mut self) -> Vec<T> => { (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0); self.nodes.drain(..).filter_map(|n| n.value).collect() };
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
      (self.next != NIL).then(|| {
        let idx = self.next;
        let n = &self.chain.nodes[idx as usize];
        self.next = n.next;
        n.value.as_ref().map(|v| (Key { index: idx, version: n.version }, v))
      })?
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

#[inline]
pub fn hex_nibble(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}
#[inline]
pub fn now_epoch_ms() -> u64 {
  std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
#[inline]
fn advance_char(s: &str) -> &str {
  let mut c = s.chars();
  c.next();
  c.as_str()
}

#[inline]
pub fn wildcard_match(mut pattern: &str, mut text: &str) -> bool {
  let (mut star_p, mut star_t) = (None, "");
  while !text.is_empty() {
    let mut p_chars = pattern.chars();
    match p_chars.next() {
      Some('*') => {
        pattern = p_chars.as_str().trim_start_matches('*');
        if pattern.is_empty() {
          return true;
        }
        (star_p, star_t) = (Some(pattern), text);
        continue;
      }
      Some('?') => {
        (pattern, text) = (p_chars.as_str(), advance_char(text));
        continue;
      }
      Some(pc) => {
        if let Some(rest) = text.strip_prefix(pc) {
          (pattern, text) = (p_chars.as_str(), rest);
          continue;
        }
      }
      None => {}
    }
    let Some(sp) = star_p else { return false };
    star_t = advance_char(star_t);
    (text, pattern) = (star_t, sp);
  }
  pattern.bytes().all(|b| b == b'*')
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
  pub type CoreErrorKind = CoreError;

  impl CoreError {
    fwd! {
      #[inline] pub fn kind(&self) -> &Self => self;
      #[inline] pub fn into_kind(self) -> Self => self;
      pub fn aborted() -> Self => Self::Aborted;
      pub fn custom(msg: impl Into<String>) -> Self => Self::Custom(msg.into());
    }
    pub fn from_panic(payload: Box<dyn std::any::Any + Send>, ctx: &str) -> Self {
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
}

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
    fwd! {
      pub fn with_capacity(cap: usize) -> Self => Self { cap, map: HashMap::with_capacity(cap.min(64)), order: Chain::new() };
      pub fn len(&self) -> usize => self.map.len();
      pub fn is_empty(&self) -> bool => self.map.is_empty();
      #[doc(hidden)] pub fn slab_len(&self) -> usize => self.order.slot_count();
      pub fn clear(&mut self) => { let _ = self.drain_all(); };
      pub fn drain_all(&mut self) -> Vec<V> => { self.map.clear(); self.order.drain_values().into_iter().map(|(_, v)| v).collect() };
      pub fn get[Q: ?Sized + Eq + Hash](&mut self, k: &Q) -> Option<&V> where [K: Borrow<Q>] => { let key = *self.map.get(k)?; self.order.move_to_back(key); self.order.get(key).map(|(_, v)| v) };
      pub fn get_mut[Q: ?Sized + Eq + Hash](&mut self, k: &Q) -> Option<&mut V> where [K: Borrow<Q>] => { let key = *self.map.get(k)?; self.order.move_to_back(key); self.order.get_mut(key).map(|(_, v)| v) };
      pub fn remove[Q: ?Sized + Eq + Hash](&mut self, k: &Q) -> Option<V> where [K: Borrow<Q>] => self.map.remove(k).and_then(|key| self.order.remove(key)).map(|(_, v)| v);
    }
    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
      if self.cap == 0 {
        return None;
      }
      if let Some(&key) = self.map.get(&k) {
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
}

pub use component::{Component, ComponentRegistry, ErrorEvent, FiberErrorReport, Inject};
pub use context::{Context, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, RealmId};
pub use effect::{AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn, EffectOutput};
pub use error::{AggregateError, CoreError, CoreErrorKind};
pub use events::{AsyncCascadeMode, EventEmitter, EventKey, EventMode, EventOptions, Scope, SyncMode};
pub use fiber::{Fiber, FiberOptions, FiberSnapshot, FiberState, UpdateNext};
pub use lru::LruCache;
pub use service::{CallableService, Scoped, Service, ServiceChangePayload, ServiceEvent, ServiceRegistry};

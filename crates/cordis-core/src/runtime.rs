//! Core runtime: event bus, scoped contexts, services, components, lifecycle fibers, effects, and typed plugins.

use crate::chain::{Chain, Key};
use crate::error::{AccessError, AccessErrorKind, AggregateError, CoreError, CoreErrorKind, FiberError, FiberErrorCode};
use crate::lock::{lock, read, write};
use arc_swap::{ArcSwap, ArcSwapOption};
use futures_util::future::{BoxFuture, Either, join_all, ready, select};
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId, type_name};
use std::borrow::{Borrow, Cow};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::hash::{BuildHasherDefault, Hash, Hasher};
use std::marker::PhantomData;
use std::ops::Deref;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

type AnyArc = Arc<dyn Any + Send + Sync>;

// --- Fast hashing, sharded maps, and panic boundaries ---

#[derive(Default)]
struct FastHasher(u64);
impl Hasher for FastHasher {
  #[inline]
  fn finish(&self) -> u64 {
    self.0
  }
  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517cc1b727220a95);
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
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &c in chunks {
      self.write_u64(u64::from_ne_bytes(c));
    }
    if !rem.is_empty() {
      self.write_u64(rem.iter().enumerate().fold(0u64, |t, (i, &b)| t | (u64::from(b) << (i * 8))));
    }
  }
}

type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;
type FastHashSet<T> = HashSet<T, BuildHasherDefault<FastHasher>>;

type Bucket<K, V> = Box<[(K, V)]>;

struct BucketTable<K, V> {
  buckets: Box<[ArcSwapOption<Bucket<K, V>>]>,
  mask: usize,
}

enum BucketOp<K, V> {
  Keep,
  Set(K, V),
  Remove,
}

struct BucketMap<K, V> {
  table: ArcSwap<BucketTable<K, V>>,
  len: AtomicUsize,
  write: Mutex<()>,
}

impl<K, V> Default for BucketMap<K, V> {
  fn default() -> Self {
    Self { table: ArcSwap::from_pointee(BucketTable { buckets: Box::new([]), mask: 0 }), len: AtomicUsize::new(0), write: Mutex::new(()) }
  }
}

#[inline]
fn hash_key<Q: Hash + ?Sized>(key: &Q) -> usize {
  let mut h = FastHasher::default();
  key.hash(&mut h);
  let h = h.finish();
  (h ^ (h >> 32)) as usize
}

impl<K, V> BucketMap<K, V> {
  const INITIAL_BUCKETS: usize = 16;

  #[inline]
  fn is_empty(&self) -> bool {
    self.len.load(Ordering::Acquire) == 0
  }

  #[inline]
  fn with_get<Q: Hash + Eq + ?Sized, R>(&self, key: &Q, f: impl FnOnce(&V) -> R) -> Option<R>
  where
    K: Borrow<Q>,
  {
    let table = self.table.load();
    if table.buckets.is_empty() {
      return None;
    }
    let bucket = table.buckets[hash_key(key) & table.mask].load();
    drop(table);
    let entries = bucket.as_deref()?;
    entries.iter().find(|(k, _)| k.borrow() == key).map(|(_, v)| f(v))
  }

  #[inline]
  fn contains_key<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> bool
  where
    K: Borrow<Q>,
  {
    self.with_get(key, |_| ()).is_some()
  }

  fn set_locked(&self, table: &BucketTable<K, V>, key: K, value: V) -> Option<V>
  where
    K: Eq + Hash + Clone,
    V: Clone,
  {
    let cap = table.buckets.len();
    if cap > 0 {
      let idx = hash_key(&key) & table.mask;
      let cur = table.buckets[idx].load();
      if let Some(entries) = cur.as_deref()
        && let Some(pos) = entries.iter().position(|(k, _)| *k == key)
      {
        let mut next = entries.to_vec();
        let old = std::mem::replace(&mut next[pos], (key, value)).1;
        table.buckets[idx].store(Some(Arc::new(next.into_boxed_slice())));
        return Some(old);
      }
      let cur_len = self.len.load(Ordering::Relaxed);
      if cur_len < (cap * 3) / 4 {
        let mut next = match cur.as_deref() {
          Some(entries) => {
            let mut v = Vec::with_capacity(entries.len() + 1);
            v.extend_from_slice(entries);
            v
          }
          None => Vec::with_capacity(1),
        };
        next.push((key, value));
        table.buckets[idx].store(Some(Arc::new(next.into_boxed_slice())));
        self.len.store(cur_len + 1, Ordering::Release);
        return None;
      }
    }
    let cur_len = self.len.load(Ordering::Relaxed);
    let new_cap = if cap == 0 { Self::INITIAL_BUCKETS } else { cap * 2 };
    let new_mask = new_cap - 1;
    let mut staged: Vec<Vec<(K, V)>> = (0..new_cap).map(|_| Vec::new()).collect();
    for slot in table.buckets.iter() {
      if let Some(entries) = slot.load().as_deref() {
        for (k, v) in entries.iter() {
          staged[hash_key(k) & new_mask].push((k.clone(), v.clone()));
        }
      }
    }
    staged[hash_key(&key) & new_mask].push((key, value));
    let buckets: Box<[ArcSwapOption<Bucket<K, V>>]> = staged.into_iter().map(|v| if v.is_empty() { ArcSwapOption::empty() } else { ArcSwapOption::from_pointee(v.into_boxed_slice()) }).collect();
    self.table.store(Arc::new(BucketTable { buckets, mask: new_mask }));
    self.len.store(cur_len + 1, Ordering::Release);
    None
  }

  fn remove_locked<Q: Hash + Eq + ?Sized>(&self, table: &BucketTable<K, V>, key: &Q) -> Option<V>
  where
    K: Borrow<Q> + Clone,
    V: Clone,
  {
    if table.buckets.is_empty() {
      return None;
    }
    let idx = hash_key(key) & table.mask;
    let cur = table.buckets[idx].load();
    let entries = cur.as_deref()?;
    let pos = entries.iter().position(|(k, _)| k.borrow() == key)?;
    let old = entries[pos].1.clone();
    if entries.len() == 1 {
      table.buckets[idx].store(None);
    } else {
      let mut next = Vec::with_capacity(entries.len() - 1);
      next.extend_from_slice(&entries[..pos]);
      next.extend_from_slice(&entries[pos + 1..]);
      table.buckets[idx].store(Some(Arc::new(next.into_boxed_slice())));
    }
    self.len.fetch_sub(1, Ordering::Release);
    Some(old)
  }

  fn insert(&self, key: K, value: V) -> Option<V>
  where
    K: Eq + Hash + Clone,
    V: Clone,
  {
    let _g = lock(&self.write);
    let table = self.table.load();
    self.set_locked(&table, key, value)
  }

  fn remove<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<V>
  where
    K: Borrow<Q> + Clone,
    V: Clone,
  {
    let _g = lock(&self.write);
    let table = self.table.load();
    self.remove_locked(&table, key)
  }

  fn try_update_key<Q: Hash + Eq + ?Sized, R>(&self, key: &Q, f: impl FnOnce(Option<&V>) -> (BucketOp<K, V>, R)) -> R
  where
    K: Borrow<Q> + Eq + Hash + Clone,
    V: Clone,
  {
    let _g = lock(&self.write);
    let table = self.table.load();
    let (op, res) = if table.buckets.is_empty() {
      f(None)
    } else {
      let bucket = table.buckets[hash_key(key) & table.mask].load();
      let existing = bucket.as_deref().and_then(|es| es.iter().find(|(k, _)| k.borrow() == key).map(|(_, v)| v));
      f(existing)
    };
    match op {
      BucketOp::Keep => {}
      BucketOp::Set(k, v) => {
        let _ = self.set_locked(&table, k, v);
      }
      BucketOp::Remove => {
        let _ = self.remove_locked(&table, key);
      }
    }
    res
  }
}

#[inline]
fn hash_u64<Q: Hash + ?Sized>(key: &Q) -> u64 {
  let mut h = FastHasher::default();
  key.hash(&mut h);
  let mut x = h.finish();
  x ^= x >> 33;
  x = x.wrapping_mul(0xff51afd7ed558ccd);
  x ^= x >> 33;
  x
}

enum MapNode<K, V> {
  Leaf(u64, Box<[(K, V)]>),
  Branch(u16, Box<[Arc<MapNode<K, V>>]>),
}

impl<K: Eq + Clone, V: Clone> MapNode<K, V> {
  fn insert_at(self: &Arc<Self>, shift: u32, hash: u64, key: K, value: V) -> Arc<Self> {
    match self.as_ref() {
      Self::Leaf(eh, entries) if *eh == hash || shift >= 64 => {
        let mut next = entries.to_vec();
        if let Some(pos) = next.iter().position(|(k, _)| *k == key) {
          next[pos] = (key, value);
        } else {
          next.push((key, value));
        }
        Arc::new(Self::Leaf(*eh, next.into_boxed_slice()))
      }
      Self::Leaf(eh, _) => {
        let old_nib = ((*eh >> shift) & 0xf) as u32;
        let new_nib = ((hash >> shift) & 0xf) as u32;
        if old_nib == new_nib {
          Arc::new(Self::Branch(1u16 << old_nib, Box::new([self.insert_at(shift + 4, hash, key, value)])))
        } else {
          let leaf = Arc::new(Self::Leaf(hash, Box::new([(key, value)])));
          let children = if old_nib < new_nib { [Arc::clone(self), leaf] } else { [leaf, Arc::clone(self)] };
          Arc::new(Self::Branch((1u16 << old_nib) | (1u16 << new_nib), Box::new(children)))
        }
      }
      Self::Branch(bitmap, children) => {
        let bit = 1u16 << (((hash >> shift) & 0xf) as u32);
        let idx = (*bitmap & (bit - 1)).count_ones() as usize;
        if (*bitmap & bit) != 0 {
          let mut next = children.to_vec();
          next[idx] = children[idx].insert_at(shift + 4, hash, key, value);
          Arc::new(Self::Branch(*bitmap, next.into_boxed_slice()))
        } else {
          let mut next = Vec::with_capacity(children.len() + 1);
          next.extend_from_slice(&children[..idx]);
          next.push(Arc::new(Self::Leaf(hash, Box::new([(key, value)]))));
          next.extend_from_slice(&children[idx..]);
          Arc::new(Self::Branch(*bitmap | bit, next.into_boxed_slice()))
        }
      }
    }
  }
}

struct PersistentMap<K, V>(Option<Arc<MapNode<K, V>>>);
impl<K, V> Clone for PersistentMap<K, V> {
  #[inline]
  fn clone(&self) -> Self {
    Self(self.0.clone())
  }
}
impl<K, V> Default for PersistentMap<K, V> {
  #[inline]
  fn default() -> Self {
    Self(None)
  }
}
impl<K, V> PersistentMap<K, V> {
  #[inline]
  fn is_empty(&self) -> bool {
    self.0.is_none()
  }
  #[inline]
  fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    let mut node = self.0.as_deref()?;
    let hash = hash_u64(key);
    let mut shift = 0u32;
    loop {
      match node {
        MapNode::Leaf(eh, entries) => {
          return (*eh == hash || shift >= 64).then(|| entries.iter().find(|(k, _)| k.borrow() == key).map(|(_, v)| v)).flatten();
        }
        MapNode::Branch(bitmap, children) => {
          let bit = 1u16 << (((hash >> shift) & 0xf) as u32);
          if (*bitmap & bit) == 0 {
            return None;
          }
          node = &children[(*bitmap & (bit - 1)).count_ones() as usize];
          shift += 4;
        }
      }
    }
  }
  fn insert_in_place(&mut self, key: K, value: V)
  where
    K: Hash + Eq + Clone,
    V: Clone,
  {
    let hash = hash_u64(&key);
    self.0 = Some(match &self.0 {
      Some(root) => root.insert_at(0, hash, key, value),
      None => Arc::new(MapNode::Leaf(hash, Box::new([(key, value)]))),
    });
  }
}

struct InterceptLink {
  parent: Option<Arc<InterceptLink>>,
  value: AnyArc,
}
impl Drop for InterceptLink {
  fn drop(&mut self) {
    let mut cur = self.parent.take();
    while let Some(arc) = cur {
      match Arc::try_unwrap(arc) {
        Ok(mut node) => cur = node.parent.take(),
        Err(_) => break,
      }
    }
  }
}

fn catch_sync<T>(name: &str, f: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
  std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
}

async fn catch_async_res<T, Fut: Future<Output = Result<T, CoreError>>>(name: &str, f: impl FnOnce() -> Fut) -> Result<T, CoreError> {
  use futures_util::FutureExt;
  let fut = catch_sync(name, || Ok(f()))?;
  AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
}

// --- Typed, scoped event bus ---

static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Scope(Arc<[u64]>);
impl Scope {
  pub fn root() -> Self {
    Self::default()
  }
  pub fn child(&self) -> Self {
    let mut next = Vec::with_capacity(self.0.len() + 1);
    next.extend_from_slice(&self.0);
    next.push(NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed));
    Self(next.into())
  }
  #[inline]
  pub fn hears(&self, target: &Self) -> bool {
    let d = self.0.len();
    d == 0 || (d <= target.0.len() && target.0[d - 1] == self.0[d - 1])
  }
}

mod sealed {
  pub trait Sealed {}
}
pub trait EventMode: sealed::Sealed + 'static {}
pub struct SyncMode;
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AsyncMode {
  #[default]
  Serial,
  Parallel,
}
pub struct CascadeMode;
pub struct AsyncCascadeMode;
macro_rules! impl_modes {
  ($($m:ty),+) => { $(impl sealed::Sealed for $m {} impl EventMode for $m {})+ };
}
impl_modes!(SyncMode, AsyncMode, CascadeMode, AsyncCascadeMode);

pub trait EventKey: 'static {
  const NAME: &'static str;
  type Mode: EventMode;
  type Payload: Send + Sync + 'static;
  type Output: Send + Sync + 'static;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventOptions {
  pub prepend: bool,
  pub global: bool,
}
impl EventOptions {
  pub fn prepend() -> Self {
    Self { prepend: true, global: false }
  }
  pub fn global() -> Self {
    Self { prepend: false, global: true }
  }
}

type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type SyncNext<'a, O> = &'a mut dyn FnMut() -> Result<O, CoreError>;
type TypedSync<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedAsync<P, O> = Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedCascade<P, O> = Arc<dyn Fn(&P, SyncNext<'_, O>) -> Result<O, CoreError> + Send + Sync>;
type TypedAsyncCascade<P, O> = Arc<dyn Fn(Arc<P>, AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedSlot<F> = (Arc<HookEntry>, F);
type ErasedSync = Arc<dyn Fn(&dyn Any) -> Result<(), CoreError> + Send + Sync>;
type ErasedAsync = Arc<dyn Fn(AnyArc) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;

enum HandlerKind {
  Sync(ErasedSync),
  Async(ErasedAsync),
  SyncCascade,
  AsyncCascade,
}

fn catch_async_call<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(name: &'static str, f: impl FnOnce() -> Fut) -> BoxFuture<'static, Result<O, CoreError>> {
  match catch_sync(name, || Ok(f())) {
    Ok(fut) => Box::pin(catch_async_res(name, move || fut)),
    Err(e) => Box::pin(ready(Err(e))),
  }
}

fn mismatch_err<E: EventKey>(h: &HookEntry, expected: u8, role: &str) -> CoreError {
  let (tag, label) = match h.kind {
    HandlerKind::Sync(_) => (0, "sync"),
    HandlerKind::Async(_) => (1, "async"),
    HandlerKind::SyncCascade => (2, "cascade"),
    HandlerKind::AsyncCascade => (3, "cascade"),
  };
  if tag != expected {
    CoreError::custom(format!("event \"{}\" has incompatible {label} listener", E::NAME))
  } else if h.payload_ty != TypeId::of::<E::Payload>() {
    CoreError::custom(format!("event \"{}\" payload type mismatch: expected {}", E::NAME, h.payload_name))
  } else {
    CoreError::custom(format!("event \"{}\" {role} type mismatch: expected {} (got {})", E::NAME, type_name::<E::Output>(), h.output_name))
  }
}

fn finish_emit(name: &str, errors: Vec<String>) -> Result<(), AggregateError> {
  if errors.is_empty() { Ok(()) } else { Err(AggregateError::new(name, errors)) }
}

fn collect_mixed_cascade<E: EventKey, F: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], scope: &Scope, tag: u8) -> Result<Vec<TypedSlot<F>>, CoreError> {
  entries
    .iter()
    .filter(|h| h.matches(scope) && h.alive.load(Ordering::Acquire))
    .map(|h| h.typed.downcast_ref::<F>().map(|f| (Arc::clone(h), f.clone())).ok_or_else(|| mismatch_err::<E>(h, tag, "cascade output")))
    .collect()
}

fn run_sync_cascade<P: ?Sized, O>(
  mut i: usize, layers: &[TypedSlot<TypedCascade<P, O>>], scope: &Scope, name: &str, p: &P, inner: &mut Option<impl FnOnce() -> Result<O, CoreError>>,
) -> Result<O, CoreError> {
  while let Some((e, f)) = layers.get(i) {
    i += 1;
    if !(e.matches(scope) && e.alive.load(Ordering::Acquire)) {
      continue;
    }
    let mut called = false;
    let mut next = || {
      if std::mem::replace(&mut called, true) { Err(CoreError::custom("cascade next() called multiple times")) } else { run_sync_cascade(i, layers, scope, name, p, inner) }
    };
    return f(p, &mut next);
  }
  catch_sync(name, inner.take().ok_or_else(|| CoreError::custom("cascade inner already consumed"))?)
}

fn build_async_cascade<P: Send + Sync + ?Sized + 'static, O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  idx: usize, layers: Arc<Vec<TypedSlot<TypedAsyncCascade<P, O>>>>, scope: Scope, name: &'static str, p: Arc<P>, inner: Arc<Mutex<Option<F>>>,
) -> AsyncNext<O> {
  let called = Arc::new(AtomicBool::new(false));
  Arc::new(move || {
    let (layers, scope, p, inner, called) = (Arc::clone(&layers), scope.clone(), Arc::clone(&p), Arc::clone(&inner), Arc::clone(&called));
    Box::pin(async move {
      if called.swap(true, Ordering::AcqRel) {
        return Err(CoreError::custom("cascade next() called multiple times"));
      }
      let mut i = idx;
      while let Some((e, f)) = layers.get(i) {
        i += 1;
        if e.matches(&scope) && e.alive.load(Ordering::Acquire) {
          return f(Arc::clone(&p), build_async_cascade(i, Arc::clone(&layers), scope.clone(), name, Arc::clone(&p), Arc::clone(&inner))).await;
        }
      }
      let f = lock(&inner).take().ok_or_else(|| CoreError::custom("cascade inner already consumed"))?;
      catch_async_res(name, f).await
    })
  })
}

struct HookEntry {
  slot: OnceLock<(Key, Key)>,
  disposable: OnceLock<WeakDisposable>,
  scope: Scope,
  global: bool,
  once: bool,
  alive: AtomicBool,
  payload_ty: TypeId,
  payload_name: &'static str,
  output_name: &'static str,
  kind: HandlerKind,
  typed: AnyArc,
}
impl HookEntry {
  #[inline]
  fn matches(&self, scope: &Scope) -> bool {
    self.global || self.scope.hears(scope)
  }
  #[inline]
  fn claim<'a>(&'a self, cleanup: &mut OnceCleanup<'a>, scope: &Scope) -> bool {
    if !self.matches(scope) || (self.once && !self.alive.swap(false, Ordering::AcqRel)) || (!self.once && !self.alive.load(Ordering::Acquire)) {
      return false;
    }
    if self.once {
      cleanup.1.push(self);
    }
    true
  }
}

struct OnceCleanup<'a>(&'a EventBus, Vec<&'a HookEntry>);
impl Drop for OnceCleanup<'_> {
  fn drop(&mut self) {
    if self.1.is_empty() {
      return;
    }
    let slots: Vec<_> = self.1.iter().filter_map(|e| e.slot.get().copied()).collect();
    if !slots.is_empty() {
      self.0.remove_slots(&slots);
    }
    self.1.iter().filter_map(|e| e.disposable.get()).for_each(WeakDisposable::dispose_sync);
  }
}

#[derive(Default)]
struct BucketSnapshot {
  entries: Arc<[Arc<HookEntry>]>,
  typed: Option<AnyArc>,
}
impl BucketSnapshot {
  #[inline]
  fn as_lookup<F: 'static>(&self) -> TypedLookupRef<'_, F> {
    self.typed.as_ref().and_then(|c| c.downcast_ref::<Vec<TypedSlot<F>>>()).map_or(TypedLookupRef::Mixed(&self.entries), |v| TypedLookupRef::Typed(v))
  }
}
#[derive(Default)]
struct BucketCellInner {
  count: AtomicUsize,
  snapshot: ArcSwapOption<BucketSnapshot>,
}
type BucketCell = Arc<BucketCellInner>;

#[derive(Default)]
struct TopicIndex {
  by_type: BucketMap<TypeId, BucketCell>,
  by_name: BucketMap<Arc<str>, BucketCell>,
}

struct EventBucket {
  name: Arc<str>,
  cell: BucketCell,
  entries: Chain<Arc<HookEntry>>,
  cached: Option<Arc<BucketSnapshot>>,
  types: Vec<TypeId>,
}
impl EventBucket {
  fn invalidate(&mut self) {
    if self.cached.take().is_some() {
      self.cell.snapshot.store(None);
    }
  }
}

enum TypedLookupRef<'a, F> {
  Empty,
  Typed(&'a [TypedSlot<F>]),
  Mixed(&'a [Arc<HookEntry>]),
}

macro_rules! dispatch_typed_or_mixed {
  ($lookup:expr, $scope:expr, $cleanup:expr, typed: |$f:ident| $t_arm:expr, mixed: |$h:ident| $m_arm:expr) => {
    match $lookup {
      TypedLookupRef::Empty => {}
      TypedLookupRef::Typed(es) => {
        for (e, $f) in es {
          if e.claim(&mut $cleanup, $scope) {
            $t_arm
          }
        }
      }
      TypedLookupRef::Mixed(es) => {
        for $h in es.iter().filter(|h| h.claim(&mut $cleanup, $scope)) {
          $m_arm
        }
      }
    }
  };
}

#[derive(Default)]
struct BusState {
  buckets: Chain<EventBucket>,
  by_type: FastHashMap<TypeId, Key>,
  by_name: FastHashMap<Arc<str>, Key>,
}

#[derive(Default)]
struct EventBus {
  total_hooks: AtomicUsize,
  index: TopicIndex,
  state: Mutex<BusState>,
}

impl EventBus {
  fn new() -> Self {
    Self::default()
  }
  #[inline]
  fn is_empty(&self) -> bool {
    self.total_hooks.load(Ordering::Acquire) == 0
  }
  fn index_bucket_locked(&self, bucket: &EventBucket, is_new: bool, new_tid: Option<TypeId>) {
    if is_new {
      self.index.by_name.insert(Arc::clone(&bucket.name), Arc::clone(&bucket.cell));
    }
    if let Some(tid) = new_tid {
      self.index.by_type.insert(tid, Arc::clone(&bucket.cell));
    }
  }
  fn bind_type(st: &mut BusState, tid: TypeId, k: Key) -> Option<TypeId> {
    st.by_type.insert(tid, k).is_none().then(|| {
      if let Some(b) = st.buckets.get_mut(k) {
        b.types.push(tid);
      }
      tid
    })
  }
  #[inline]
  fn listener_count_of<E: EventKey>(&self) -> usize {
    if self.is_empty() {
      return 0;
    }
    let tid = TypeId::of::<E>();
    if let Some(count) = self.index.by_type.with_get(&tid, |c| c.count.load(Ordering::Acquire)) {
      return count;
    }
    self.index.by_name.with_get(E::NAME, |c| c.count.load(Ordering::Acquire)).unwrap_or(0)
  }
  fn insert(&self, tid: TypeId, name: &str, entry: Arc<HookEntry>, prepend: bool) -> (Key, Key) {
    let mut st = lock(&self.state);
    let (mut is_new, mut new_tid) = (false, None);
    let bkey = st.by_type.get(&tid).copied().unwrap_or_else(|| {
      let k = st.by_name.get(name).copied().unwrap_or_else(|| {
        is_new = true;
        let arc_name: Arc<str> = Arc::from(name);
        let k = st.buckets.push_back(EventBucket { name: Arc::clone(&arc_name), cell: Arc::new(BucketCellInner::default()), entries: Chain::new(), cached: None, types: Vec::new() });
        st.by_name.insert(arc_name, k);
        k
      });
      new_tid = Self::bind_type(&mut st, tid, k);
      k
    });
    let b = st.buckets.get_mut(bkey).expect("bucket exists");
    let ekey = if prepend { b.entries.push_front(Arc::clone(&entry)) } else { b.entries.push_back(Arc::clone(&entry)) };
    b.invalidate();
    b.cell.count.fetch_add(1, Ordering::Release);
    let _ = entry.slot.set((bkey, ekey));
    self.index_bucket_locked(b, is_new, new_tid);
    self.total_hooks.fetch_add(1, Ordering::Release);
    (bkey, ekey)
  }
  fn remove_slots(&self, slots: &[(Key, Key)]) {
    let mut st = lock(&self.state);
    let (mut touched, mut removed) = (Vec::<(Key, usize)>::new(), 0usize);
    for &(bkey, ekey) in slots {
      if st.buckets.get_mut(bkey).and_then(|b| b.entries.remove(ekey)).is_some() {
        removed += 1;
        match touched.iter_mut().find(|(k, _)| *k == bkey) {
          Some((_, c)) => *c += 1,
          None => touched.push((bkey, 1)),
        }
      }
    }
    if removed == 0 {
      return;
    }
    let mut emptied = Vec::new();
    for (bkey, count) in touched {
      if st.buckets.get(bkey).is_some_and(|b| b.entries.is_empty()) {
        if let Some(b) = st.buckets.remove(bkey) {
          b.cell.count.fetch_sub(count, Ordering::Release);
          st.by_name.remove(&b.name);
          b.types.iter().for_each(|tid| _ = st.by_type.remove(tid));
          emptied.push(b);
        }
      } else if let Some(b) = st.buckets.get_mut(bkey) {
        b.cell.count.fetch_sub(count, Ordering::Release);
        b.invalidate();
      }
    }
    for b in emptied {
      b.cell.snapshot.store(None);
      self.index.by_name.remove(b.name.as_ref());
      b.types.into_iter().for_each(|tid| _ = self.index.by_type.remove(&tid));
    }
    self.total_hooks.fetch_sub(removed, Ordering::Release);
  }
  fn snapshot_slow<E: EventKey, F: Clone + Send + Sync + 'static>(&self) -> Option<Arc<BucketSnapshot>> {
    let tid = TypeId::of::<E>();
    let mut st = lock(&self.state);
    let mut new_tid = None;
    let bkey = st.by_type.get(&tid).copied().or_else(|| {
      let k = *st.by_name.get(E::NAME)?;
      new_tid = Self::bind_type(&mut st, tid, k);
      Some(k)
    })?;
    let b = st.buckets.get_mut(bkey)?;
    if let Some(s) = b.cached.as_ref() {
      self.index_bucket_locked(b, false, new_tid);
      return Some(Arc::clone(s));
    }
    let entries: Arc<[Arc<HookEntry>]> = b.entries.iter().map(|(_, e)| Arc::clone(e)).collect::<Vec<_>>().into();
    let typed = b.entries.iter().map(|(_, e)| e.typed.downcast_ref::<F>().map(|f| (Arc::clone(e), f.clone()))).collect::<Option<Vec<_>>>().map(|slots| Arc::new(slots) as AnyArc);
    let snap = Arc::new(BucketSnapshot { entries, typed });
    b.cell.snapshot.store(Some(Arc::clone(&snap)));
    b.cached = Some(Arc::clone(&snap));
    self.index_bucket_locked(b, false, new_tid);
    Some(snap)
  }
  #[inline]
  fn with_snapshot<E: EventKey, F: Clone + Send + Sync + 'static, R>(&self, f: impl FnOnce(Option<&Arc<BucketSnapshot>>) -> R) -> R {
    if self.is_empty() {
      return f(None);
    }
    let tid = TypeId::of::<E>();
    let mut f = Some(f);
    if let Some(res) = self.index.by_type.with_get(&tid, |cell| cell.snapshot.load().as_ref().map(|s| f.take().unwrap()(Some(s)))) {
      if let Some(res) = res {
        return res;
      }
    } else if !self.index.by_name.contains_key(E::NAME) {
      return f.take().unwrap()(None);
    }
    let snap = self.snapshot_slow::<E, F>();
    f.take().unwrap()(snap.as_ref())
  }
  #[inline]
  fn emit_in_scope<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> Result<(), AggregateError> {
    self.with_snapshot::<E, TypedSync<E::Payload, E::Output>, _>(|snap| {
      let lookup = snap.map_or(TypedLookupRef::Empty, |s| s.as_lookup::<TypedSync<E::Payload, E::Output>>());
      let (mut errors, mut cleanup) = (Vec::new(), OnceCleanup(self, Vec::new()));
      dispatch_typed_or_mixed!(lookup, scope, cleanup,
        typed: |f| if let Err(err) = f(payload) { errors.push(err.to_string()); },
        mixed: |h| {
          let res = match &h.kind { HandlerKind::Sync(f) if h.payload_ty == TypeId::of::<E::Payload>() => f(payload), _ => Err(mismatch_err::<E>(h, 0, "output")) };
          if let Err(err) = res { errors.push(err.to_string()); }
        }
      );
      finish_emit(E::NAME, errors)
    })
  }
  async fn emit_async_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    let Some(snap) = self.with_snapshot::<E, TypedAsync<E::Payload, E::Output>, _>(|s| s.cloned()) else {
      return Ok(());
    };
    let (mut errors, mut cleanup) = (Vec::new(), OnceCleanup(self, Vec::new()));
    dispatch_typed_or_mixed!(snap.as_lookup::<TypedAsync<E::Payload, E::Output>>(), scope, cleanup,
      typed: |f| if let Err(err) = f(Arc::clone(&payload)).await { errors.push(err.to_string()); },
      mixed: |h| {
        let res = match &h.kind { HandlerKind::Async(f) if h.payload_ty == TypeId::of::<E::Payload>() => f(Arc::clone(&payload) as AnyArc).await, _ => Err(mismatch_err::<E>(h, 1, "output")) };
        if let Err(err) = res { errors.push(err.to_string()); }
      }
    );
    finish_emit(E::NAME, errors)
  }
  async fn emit_parallel_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    let futs = self.with_snapshot::<E, TypedAsync<E::Payload, E::Output>, _>(|snap| {
      let lookup = snap.map_or(TypedLookupRef::Empty, |s| s.as_lookup::<TypedAsync<E::Payload, E::Output>>());
      let (mut futs, mut cleanup) = (Vec::<BoxFuture<'static, Result<(), CoreError>>>::new(), OnceCleanup(self, Vec::new()));
      dispatch_typed_or_mixed!(lookup, scope, cleanup,
        typed: |f| { let fut = f(Arc::clone(&payload)); futs.push(Box::pin(async move { fut.await.map(|_| ()) })); },
        mixed: |h| futs.push(match &h.kind {
          HandlerKind::Async(f) if h.payload_ty == TypeId::of::<E::Payload>() => f(Arc::clone(&payload) as AnyArc),
          _ => Box::pin(ready(Err(mismatch_err::<E>(h, 1, "output")))),
        })
      );
      futs
    });
    finish_emit(E::NAME, join_all(futs).await.into_iter().filter_map(|r| r.err().map(|e| e.to_string())).collect())
  }
  fn bail_in_scope<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, scope: &Scope, payload: &E::Payload) -> Result<Option<R>, CoreError> {
    self.with_snapshot::<E, TypedSync<E::Payload, Option<R>>, _>(|snap| {
      let lookup = snap.map_or(TypedLookupRef::Empty, |s| s.as_lookup::<TypedSync<E::Payload, Option<R>>>());
      let mut cleanup = OnceCleanup(self, Vec::new());
      dispatch_typed_or_mixed!(lookup, scope, cleanup,
        typed: |f| if let Some(val) = f(payload)? { return Ok(Some(val)); },
        mixed: |h| {
          let f = h.typed.downcast_ref::<TypedSync<E::Payload, Option<R>>>().ok_or_else(|| mismatch_err::<E>(h, 0, "bail output"))?;
          if let Some(val) = f(payload)? {
            return Ok(Some(val));
          }
        }
      );
      Ok(None)
    })
  }
  async fn bail_async_in_scope<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    let Some(snap) = self.with_snapshot::<E, TypedAsync<E::Payload, Option<R>>, _>(|s| s.cloned()) else {
      return Ok(None);
    };
    let mut cleanup = OnceCleanup(self, Vec::new());
    dispatch_typed_or_mixed!(snap.as_lookup::<TypedAsync<E::Payload, Option<R>>>(), scope, cleanup,
      typed: |f| if let Some(val) = f(Arc::clone(&payload)).await? { return Ok(Some(val)); },
      mixed: |h| {
        let f = h.typed.downcast_ref::<TypedAsync<E::Payload, Option<R>>>().ok_or_else(|| mismatch_err::<E>(h, 1, "bail output"))?;
        if let Some(val) = f(Arc::clone(&payload)).await? { return Ok(Some(val)); }
      }
    );
    Ok(None)
  }
  fn cascade_in_scope<E: EventKey<Mode = CascadeMode>, F: FnOnce() -> Result<E::Output, CoreError>>(&self, scope: &Scope, payload: &E::Payload, inner: F) -> Result<E::Output, CoreError> {
    self.with_snapshot::<E, TypedCascade<E::Payload, E::Output>, _>(|snap| match snap.map_or(TypedLookupRef::Empty, |s| s.as_lookup::<TypedCascade<E::Payload, E::Output>>()) {
      TypedLookupRef::Empty => catch_sync(E::NAME, inner),
      TypedLookupRef::Typed(layers) => run_sync_cascade(0, layers, scope, E::NAME, payload, &mut Some(inner)),
      TypedLookupRef::Mixed(es) => run_sync_cascade(0, &collect_mixed_cascade::<E, TypedCascade<E::Payload, E::Output>>(es, scope, 2)?, scope, E::NAME, payload, &mut Some(inner)),
    })
  }
  async fn cascade_async_in_scope<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, scope: Scope, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let Some(snap) = self.with_snapshot::<E, TypedAsyncCascade<E::Payload, E::Output>, _>(|s| s.cloned()) else {
      return catch_async_res(E::NAME, inner).await;
    };
    let layers = match snap.typed.as_ref().and_then(|c| Arc::clone(c).downcast::<Vec<TypedSlot<TypedAsyncCascade<E::Payload, E::Output>>>>().ok()) {
      Some(layers) => layers,
      None => Arc::new(collect_mixed_cascade::<E, TypedAsyncCascade<E::Payload, E::Output>>(&snap.entries, &scope, 3)?),
    };
    build_async_cascade(0, layers, scope, E::NAME, payload, Arc::new(Mutex::new(Some(inner))))().await
  }
}

#[derive(Clone)]
pub struct EventEmitter {
  ctx: Context,
  bus: Arc<EventBus>,
}

impl EventEmitter {
  fn new(ctx: Context, bus: Arc<EventBus>) -> Self {
    Self { ctx, bus }
  }
  pub fn for_context(&self, ctx: &Context) -> Self {
    Self { ctx: ctx.clone(), bus: Arc::clone(&self.bus) }
  }
  pub fn has_hooks(&self, name: &str) -> bool {
    self.listener_count(name) > 0
  }
  pub fn listener_count(&self, name: &str) -> usize {
    if self.bus.is_empty() { 0 } else { self.bus.index.by_name.with_get(name, |c| c.count.load(Ordering::Acquire)).unwrap_or(0) }
  }
  #[inline]
  pub fn has_hooks_of<E: EventKey>(&self) -> bool {
    self.bus.listener_count_of::<E>() > 0
  }
  #[inline]
  pub fn listener_count_of<E: EventKey>(&self) -> usize {
    self.bus.listener_count_of::<E>()
  }
  pub fn on<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> {
    self.reg_sync::<E, F>(l, o, false)
  }
  pub fn once<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> {
    self.reg_sync::<E, F>(l, o, true)
  }
  pub fn on_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.reg_async::<E, F, Fut>(l, o, false)
  }
  pub fn once_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.reg_async::<E, F, Fut>(l, o, true)
  }
  fn wait_with<T: Send + 'static>(signal: Option<AbortSignal>, reg: impl FnOnce(Mutex<Option<WaitSender<T>>>) -> Result<Disposable, CoreError>) -> BoxFuture<'static, Result<T, CoreError>> {
    if let Some(ref sig) = signal
      && sig.is_aborted()
    {
      return Box::pin(ready(Err(abort_err(sig))));
    }
    let (tx, rx) = wait_channel();
    match reg(Mutex::new(Some(tx))) {
      Ok(d) => wait_for_future(rx, d, signal),
      Err(e) => Box::pin(ready(Err(e))),
    }
  }
  pub fn wait_for<E: EventKey<Mode = SyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    Self::wait_with(signal, |tx| {
      self.once::<E, _>(
        move |p| {
          if let Some(tx) = lock(&tx).take() {
            tx.send(p.clone());
          }
          Ok(E::Output::default())
        },
        o,
      )
    })
  }
  pub fn wait_for_async<E: EventKey<Mode = AsyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>>
  where
    E::Output: Default,
  {
    Self::wait_with(signal, |tx| {
      self.once_async::<E, _, _>(
        move |p| {
          if let Some(tx) = lock(&tx).take() {
            tx.send(p);
          }
          ready(Ok(E::Output::default()))
        },
        o,
      )
    })
  }
  pub fn on_cascade<E: EventKey<Mode = CascadeMode>, F: Fn(&E::Payload, SyncNext<'_, E::Output>) -> Result<E::Output, CoreError> + Send + Sync + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedCascade<E::Payload, E::Output> = Arc::new(move |p, next| catch_sync(E::NAME, || l(p, next)));
    self.register::<E>(HandlerKind::SyncCascade, Arc::new(typed), o, false)
  }
  pub fn on_cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedAsyncCascade<E::Payload, E::Output> = Arc::new(move |p, next| catch_async_call(E::NAME, || l(p, next)));
    self.register::<E>(HandlerKind::AsyncCascade, Arc::new(typed), o, false)
  }
  #[inline]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.bus.emit_in_scope::<E>(self.ctx.scope_ref(), payload)
  }
  fn reg_sync<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(
    &self, listener: F, options: EventOptions, once: bool,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedSync<E::Payload, E::Output> = Arc::new(move |p| catch_sync(E::NAME, || listener(p)));
    let t2 = Arc::clone(&typed);
    let erased: ErasedSync = Arc::new(move |p: &dyn Any| t2(p.downcast_ref::<E::Payload>().expect("payload checked")).map(|_| ()));
    self.register::<E>(HandlerKind::Sync(erased), Arc::new(typed), options, once)
  }
  fn reg_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, listener: F, options: EventOptions, once: bool,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedAsync<E::Payload, E::Output> = Arc::new(move |p| catch_async_call(E::NAME, || listener(p)));
    let t2 = Arc::clone(&typed);
    let erased: ErasedAsync = Arc::new(move |p: AnyArc| {
      let fut = t2(p.downcast::<E::Payload>().expect("payload checked"));
      Box::pin(async move { fut.await.map(|_| ()) })
    });
    self.register::<E>(HandlerKind::Async(erased), Arc::new(typed), options, once)
  }
  #[inline]
  pub fn emit_with<E: EventKey<Mode = SyncMode>>(&self, source: &Context, payload: &E::Payload) -> Result<(), CoreError> {
    if !self.ctx.same_root(source) {
      return Err(CoreError::custom("cannot emit event with source context from a different root"));
    }
    self.bus.emit_in_scope::<E>(source.scope_ref(), payload).map_err(CoreError::from)
  }
  pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.bus.emit_async_in_scope::<E>(self.ctx.scope_ref(), payload).await
  }
  pub async fn emit_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.bus.emit_parallel_in_scope::<E>(self.ctx.scope_ref(), payload).await
  }
  pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
    self.bus.bail_in_scope::<E, R>(self.ctx.scope_ref(), payload)
  }
  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    self.bus.bail_async_in_scope::<E, R>(self.ctx.scope_ref(), payload).await
  }
  pub fn cascade<E: EventKey<Mode = CascadeMode>, F: FnOnce() -> Result<E::Output, CoreError>>(&self, payload: &E::Payload, inner: F) -> Result<E::Output, CoreError> {
    self.bus.cascade_in_scope::<E, F>(self.ctx.scope_ref(), payload, inner)
  }
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    self.bus.cascade_async_in_scope::<E, F>(self.ctx.scope(), payload, inner).await
  }
  fn register<E: EventKey>(&self, kind: HandlerKind, typed: AnyArc, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
    let (owner, bus) = (self.ctx.use_site(), Arc::clone(&self.bus));
    let entry = Arc::new(HookEntry {
      slot: OnceLock::new(),
      disposable: OnceLock::new(),
      scope: owner.scope(),
      global: options.global,
      once,
      alive: AtomicBool::new(true),
      payload_ty: TypeId::of::<E::Payload>(),
      payload_name: type_name::<E::Payload>(),
      output_name: type_name::<E::Output>(),
      kind,
      typed,
    });
    let (entry_reg, label) = (Arc::clone(&entry), format!("on({})", E::NAME));
    let disposable = owner.fiber().effect_in_context(
      &owner,
      move || {
        let slot = bus.insert(TypeId::of::<E>(), E::NAME, Arc::clone(&entry_reg), options.prepend);
        let (bus_d, entry_d) = (Arc::clone(&bus), Arc::clone(&entry_reg));
        Ok(EffectOutput::sync(move || {
          if entry_d.alive.swap(false, Ordering::AcqRel) {
            bus_d.remove_slots(&[slot]);
          }
          Ok(())
        }))
      },
      Some(&label),
    )?;
    if once {
      let _ = entry.disposable.set(disposable.weak());
      if !entry.alive.load(Ordering::Acquire) {
        let _ = disposable.dispose_sync();
      }
    }
    Ok(disposable)
  }
}

// --- Effects, abort signaling, and runtime tracking ---

type DisposeStep = (u64, Option<DisposerFn>, Option<Weak<FiberInner>>, Option<Key>);
type AbortListener = Box<dyn FnOnce(&str) + Send>;
type RuntimeObserverFn = Arc<dyn Fn(&RuntimeObservation) + Send + Sync>;
static NEXT_ABORT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
struct Waiters(tokio::sync::Notify);
#[cfg(target_arch = "wasm32")]
struct Waiters(Mutex<Vec<Waker>>);
impl Waiters {
  const fn new() -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      Self(tokio::sync::Notify::const_new())
    }
    #[cfg(target_arch = "wasm32")]
    {
      Self(Mutex::new(Vec::new()))
    }
  }
  fn wake_all(&self) {
    #[cfg(not(target_arch = "wasm32"))]
    self.0.notify_waiters();
    #[cfg(target_arch = "wasm32")]
    std::mem::take(&mut *lock(&self.0)).into_iter().for_each(Waker::wake);
  }
  async fn wait_until(&self, mut ready: impl FnMut(&mut TaskContext<'_>) -> bool) {
    #[cfg(not(target_arch = "wasm32"))]
    loop {
      let mut notified = std::pin::pin!(self.0.notified());
      notified.as_mut().enable();
      if futures_util::future::poll_fn(|cx| if ready(cx) { Poll::Ready(true) } else { notified.as_mut().poll(cx).map(|()| false) }).await {
        return;
      }
    }
    #[cfg(target_arch = "wasm32")]
    futures_util::future::poll_fn(|cx| {
      if ready(cx) {
        return Poll::Ready(());
      }
      let mut w = lock(&self.0);
      if !w.iter().any(|e| e.will_wake(cx.waker())) {
        w.push(cx.waker().clone());
      }
      drop(w);
      if ready(cx) { Poll::Ready(()) } else { Poll::Pending }
    })
    .await
  }
}

struct DropGuard<F: FnOnce()>(Option<F>);
impl<F: FnOnce()> Drop for DropGuard<F> {
  fn drop(&mut self) {
    if let Some(f) = self.0.take() {
      f();
    }
  }
}

struct WaitSlot<T> {
  value: Option<T>,
  closed: bool,
  waker: Option<Waker>,
}
struct WaitSender<T>(Arc<Mutex<WaitSlot<T>>>);
impl<T> WaitSender<T> {
  fn send(self, value: T) {
    let waker = {
      let mut g = lock(&self.0);
      (g.value, g.closed) = (Some(value), true);
      g.waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }
}
impl<T> Drop for WaitSender<T> {
  fn drop(&mut self) {
    let waker = {
      let mut g = lock(&self.0);
      if g.closed {
        return;
      }
      g.closed = true;
      g.waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }
}
struct WaitReceiver<T>(Arc<Mutex<WaitSlot<T>>>);
impl<T> Future for WaitReceiver<T> {
  type Output = Result<T, ()>;
  fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
    let mut g = lock(&self.0);
    if let Some(v) = g.value.take() {
      Poll::Ready(Ok(v))
    } else if g.closed {
      Poll::Ready(Err(()))
    } else {
      g.waker = Some(cx.waker().clone());
      Poll::Pending
    }
  }
}
fn wait_channel<T>() -> (WaitSender<T>, WaitReceiver<T>) {
  let slot = Arc::new(Mutex::new(WaitSlot { value: None, closed: false, waker: None }));
  (WaitSender(Arc::clone(&slot)), WaitReceiver(slot))
}

fn abort_err(signal: &AbortSignal) -> CoreError {
  match signal.reason() {
    Some(reason) => CoreError::custom(format!("aborted: {reason}")),
    None => CoreError::aborted(),
  }
}

fn wait_for_future<T: Send + 'static>(rx: WaitReceiver<T>, disposable: Disposable, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<T, CoreError>> {
  let guard = DropGuard(Some(move || {
    let _ = disposable.dispose_sync();
  }));
  Box::pin(async move {
    let _g = guard;
    match signal {
      Some(sig) => match select(rx, sig.aborted_with_reason()).await {
        Either::Left((Ok(v), _)) => Ok(v),
        Either::Left((Err(_), _)) => Err(FiberError::new(FiberErrorCode::Disposed).into()),
        Either::Right((reason, _)) => Err(if sig.reason().is_some() { CoreError::custom(format!("aborted: {reason}")) } else { CoreError::aborted() }),
      },
      None => rx.await.map_err(|_| FiberError::new(FiberErrorCode::Disposed).into()),
    }
  })
}

struct WorkCounter {
  active: AtomicUsize,
  waiters: Waiters,
}
impl WorkCounter {
  const fn new() -> Self {
    Self { active: AtomicUsize::new(0), waiters: Waiters::new() }
  }
  #[inline]
  fn enter(&self) {
    self.active.fetch_add(1, Ordering::AcqRel);
  }
  #[inline]
  fn exit(&self) {
    if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.waiters.wake_all();
    }
  }
  #[inline]
  fn is_idle(&self) -> bool {
    self.active.load(Ordering::Acquire) == 0
  }
  async fn wait_idle_with(&self, mut poll: impl FnMut(&mut TaskContext<'_>)) {
    self
      .waiters
      .wait_until(|cx| {
        poll(cx);
        self.is_idle()
      })
      .await
  }
}

pub async fn sleep_ms(ms: u64) {
  #[cfg(not(target_arch = "wasm32"))]
  tokio::time::sleep(Duration::from_millis(ms)).await;
  #[cfg(target_arch = "wasm32")]
  let _ = ms;
}

#[cfg(not(target_arch = "wasm32"))]
type Deadline = Option<(Duration, tokio::time::Instant)>;
#[cfg(target_arch = "wasm32")]
type Deadline = Option<Duration>;

fn start_deadline(duration: Option<Duration>) -> Deadline {
  #[cfg(not(target_arch = "wasm32"))]
  {
    duration.filter(|d| !d.is_zero()).and_then(|d| tokio::runtime::Handle::try_current().ok().map(|_| (d, tokio::time::Instant::now() + d)))
  }
  #[cfg(target_arch = "wasm32")]
  {
    let _ = duration;
    None
  }
}

async fn run_before<F: Future>(deadline: Deadline, fut: F) -> Result<F::Output, Duration> {
  #[cfg(not(target_arch = "wasm32"))]
  if let Some((total, at)) = deadline {
    return tokio::time::timeout_at(at, fut).await.map_err(|_| total);
  }
  #[cfg(target_arch = "wasm32")]
  let _ = deadline;
  Ok(fut.await)
}

thread_local! { static LOCAL_APPLY_STACK: std::cell::RefCell<Vec<Fiber>> = const { std::cell::RefCell::new(Vec::new()) }; }

#[derive(Clone, Copy, Default)]
struct ActiveApplyTracker;
impl ActiveApplyTracker {
  const fn new() -> Self {
    Self
  }
  fn contains_descendant_of(&self, fiber: &Fiber) -> bool {
    LOCAL_APPLY_STACK.with(|s| s.borrow().iter().any(|cur| fiber.is_ancestor_of(cur)))
  }
  async fn scope<F: Future>(&self, fiber: &Fiber, fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    futures_util::future::poll_fn(|cx| {
      LOCAL_APPLY_STACK.with(|s| s.borrow_mut().push(fiber.clone()));
      let _g = DropGuard(Some(|| LOCAL_APPLY_STACK.with(|s| drop(s.borrow_mut().pop()))));
      fut.as_mut().poll(cx)
    })
    .await
  }
}

struct RuntimeObservers {
  count: AtomicUsize,
  entries: Mutex<Chain<RuntimeObserverFn>>,
}
impl RuntimeObservers {
  const fn new() -> Self {
    Self { count: AtomicUsize::new(0), entries: Mutex::new(Chain::new()) }
  }
  #[inline]
  fn has_observers(&self) -> bool {
    self.count.load(Ordering::Acquire) > 0
  }
  fn insert(&self, observer: RuntimeObserverFn) -> Key {
    let key = lock(&self.entries).push_back(observer);
    self.count.fetch_add(1, Ordering::Release);
    key
  }
  fn remove(&self, key: Key) {
    if lock(&self.entries).remove(key).is_some() {
      self.count.fetch_sub(1, Ordering::Release);
    }
  }
  fn emit(&self, event: RuntimeObservation) {
    if self.has_observers() {
      let snap: Vec<_> = lock(&self.entries).iter().map(|(_, f)| Arc::clone(f)).collect();
      snap.into_iter().for_each(|cb| _ = std::panic::catch_unwind(AssertUnwindSafe(|| cb(&event))));
    }
  }
}

struct AbortInner {
  aborted: AtomicBool,
  #[cfg(not(target_arch = "wasm32"))]
  tx: tokio::sync::watch::Sender<Option<Option<String>>>,
  #[cfg(target_arch = "wasm32")]
  reason: Mutex<Option<String>>,
  listeners: Mutex<FastHashMap<u64, AbortListener>>,
  #[cfg(target_arch = "wasm32")]
  wakers: Mutex<Vec<Waker>>,
}
impl AbortInner {
  fn new(aborted: bool) -> Arc<Self> {
    #[cfg(not(target_arch = "wasm32"))]
    let tx = tokio::sync::watch::channel(aborted.then_some(None)).0;
    Arc::new(Self {
      aborted: AtomicBool::new(aborted),
      #[cfg(not(target_arch = "wasm32"))]
      tx,
      #[cfg(target_arch = "wasm32")]
      reason: Mutex::new(None),
      listeners: Mutex::new(FastHashMap::default()),
      #[cfg(target_arch = "wasm32")]
      wakers: Mutex::new(Vec::new()),
    })
  }
  #[inline]
  fn is_aborted(&self) -> bool {
    self.aborted.load(Ordering::SeqCst)
  }
  fn reason(&self) -> Option<String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.tx.borrow().as_ref().and_then(Clone::clone)
    }
    #[cfg(target_arch = "wasm32")]
    {
      lock(&self.reason).clone()
    }
  }
  fn resolved_reason(&self) -> String {
    self.reason().unwrap_or_else(|| "aborted".to_owned())
  }
}

#[must_use = "dropping an AbortSubscription unregisters the abort listener; call `.detach()` to keep it registered"]
pub struct AbortSubscription {
  inner: Option<Weak<AbortInner>>,
  id: u64,
}
impl fmt::Debug for AbortSubscription {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("AbortSubscription").field("active", &self.inner.is_some()).field("id", &self.id).finish()
  }
}
impl AbortSubscription {
  pub fn detach(mut self) {
    self.inner = None;
  }
}
impl Drop for AbortSubscription {
  fn drop(&mut self) {
    if let Some(inner) = self.inner.take().and_then(|w| w.upgrade()) {
      drop(lock(&inner.listeners).remove(&self.id));
    }
  }
}

#[derive(Clone)]
pub struct AbortSignal {
  inner: Arc<AbortInner>,
}
impl fmt::Debug for AbortSignal {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("AbortSignal").field("aborted", &self.is_aborted()).finish()
  }
}
impl AbortSignal {
  fn new() -> Self {
    Self { inner: AbortInner::new(false) }
  }
  fn already_aborted() -> Self {
    Self { inner: AbortInner::new(true) }
  }
  #[inline]
  pub fn is_aborted(&self) -> bool {
    self.inner.is_aborted()
  }
  pub fn reason(&self) -> Option<String> {
    self.inner.reason()
  }
  pub fn listener_count(&self) -> usize {
    lock(&self.inner.listeners).len()
  }
  #[doc(hidden)]
  pub fn waker_count(&self) -> usize {
    #[cfg(not(target_arch = "wasm32"))]
    {
      if self.is_aborted() { 0 } else { self.inner.tx.receiver_count() }
    }
    #[cfg(target_arch = "wasm32")]
    {
      lock(&self.inner.wakers).len()
    }
  }
  #[doc(hidden)]
  pub fn waker_slot_count(&self) -> usize {
    self.waker_count()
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
  pub fn aborted(&self) -> AbortedFuture {
    AbortedFuture(AbortWait::new(Arc::clone(&self.inner)))
  }
  pub fn aborted_with_reason(&self) -> AbortedReasonFuture {
    AbortedReasonFuture(AbortWait::new(Arc::clone(&self.inner)))
  }
  fn trigger(&self) {
    self.trigger_with_reason(None);
  }
  fn register(&self, listener: AbortListener) -> AbortSubscription {
    let mut slot = Some(listener);
    let sub = if self.is_aborted() {
      AbortSubscription { inner: None, id: 0 }
    } else {
      let mut map = lock(&self.inner.listeners);
      if !self.is_aborted() {
        let id = NEXT_ABORT_ID.fetch_add(1, Ordering::Relaxed);
        map.insert(id, slot.take().unwrap());
        AbortSubscription { inner: Some(Arc::downgrade(&self.inner)), id }
      } else {
        AbortSubscription { inner: None, id: 0 }
      }
    };
    if let Some(l) = slot {
      l(&self.inner.resolved_reason());
    }
    sub
  }
  fn trigger_with_reason(&self, reason: Option<String>) {
    #[cfg(not(target_arch = "wasm32"))]
    let resolved = {
      let mut resolved = None;
      self.inner.tx.send_if_modified(|slot| {
        if slot.is_some() {
          return false;
        }
        resolved = Some(reason.as_deref().unwrap_or("aborted").to_owned());
        *slot = Some(reason);
        self.inner.aborted.store(true, Ordering::SeqCst);
        true
      });
      let Some(resolved) = resolved else { return };
      resolved
    };
    #[cfg(target_arch = "wasm32")]
    let resolved = {
      let mut rg = lock(&self.inner.reason);
      if self.inner.aborted.swap(true, Ordering::SeqCst) {
        return;
      }
      reason.inspect(|r| *rg = Some(r.clone())).unwrap_or_else(|| "aborted".to_owned())
    };
    let listeners: Vec<_> = lock(&self.inner.listeners).drain().map(|(_, v)| v).collect();
    listeners.into_iter().for_each(|l| _ = std::panic::catch_unwind(AssertUnwindSafe(|| l(&resolved))));
    #[cfg(target_arch = "wasm32")]
    std::mem::take(&mut *lock(&self.inner.wakers)).into_iter().for_each(Waker::wake);
  }
}

#[derive(Clone, Debug)]
pub struct AbortController {
  signal: AbortSignal,
}
impl_default_new!(AbortController);
impl AbortController {
  pub fn new() -> Self {
    Self { signal: AbortSignal::new() }
  }
  pub fn signal(&self) -> AbortSignal {
    self.signal.clone()
  }
  pub fn is_aborted(&self) -> bool {
    self.signal.is_aborted()
  }
  pub fn abort(&self) {
    self.signal.trigger();
  }
  pub fn abort_with_reason(&self, r: impl Into<String>) {
    self.signal.trigger_with_reason(Some(r.into()));
  }
}

struct AbortWait {
  inner: Arc<AbortInner>,
  #[cfg(not(target_arch = "wasm32"))]
  waiter: Mutex<Option<BoxFuture<'static, ()>>>,
}
impl AbortWait {
  fn new(inner: Arc<AbortInner>) -> Self {
    Self {
      inner,
      #[cfg(not(target_arch = "wasm32"))]
      waiter: Mutex::new(None),
    }
  }
  fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let waiter = self.waiter.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
      if self.inner.is_aborted() {
        *waiter = None;
        return true;
      }
      let fut = waiter.get_or_insert_with(|| {
        let mut rx = self.inner.tx.subscribe();
        Box::pin(async move {
          let _ = rx.wait_for(Option::is_some).await;
        })
      });
      if fut.as_mut().poll(cx).is_ready() {
        *waiter = None;
        return true;
      }
      false
    }
    #[cfg(target_arch = "wasm32")]
    {
      if self.inner.is_aborted() {
        return true;
      }
      let mut wakers = lock(&self.inner.wakers);
      if self.inner.is_aborted() {
        return true;
      }
      if !wakers.iter().any(|w| w.will_wake(cx.waker())) {
        wakers.push(cx.waker().clone());
      }
      false
    }
  }
}

pub struct AbortedFuture(AbortWait);
impl Future for AbortedFuture {
  type Output = ();
  fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
    if self.get_mut().0.poll_ready(cx) { Poll::Ready(()) } else { Poll::Pending }
  }
}

pub struct AbortedReasonFuture(AbortWait);
impl Future for AbortedReasonFuture {
  type Output = String;
  fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<String> {
    let this = self.get_mut();
    if this.0.poll_ready(cx) { Poll::Ready(this.0.inner.resolved_reason()) } else { Poll::Pending }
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
  pub fn children(ds: Vec<Disposable>) -> Self {
    Self::Children(ds)
  }
}
macro_rules! impl_effect_from {
  ($($ty:ty => |$v:ident| $e:expr);+ $(;)?) => { $(impl From<$ty> for EffectOutput { fn from($v: $ty) -> Self { $e } })+ };
}
impl_effect_from! { () => |_v| Self::None; Disposable => |d| Self::Children(vec![d]); Vec<Disposable> => |ds| Self::Children(ds); }

#[derive(Default)]
struct EffectState {
  children: Vec<Arc<EffectEntry>>,
  disposer: Option<DisposerFn>,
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
impl EffectEntry {
  fn from_output(output: EffectOutput, label: Option<&str>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    let (has_async_subtree, children, disposer) = match output {
      EffectOutput::None => (false, Vec::new(), None),
      EffectOutput::Disposer(d) => (matches!(d, DisposerFn::Async(_)), Vec::new(), Some(d)),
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
  fn set_owner_key(&self, key: Key) {
    lock(&self.state).owner_key = Some(key);
  }
  fn detach_from_owner(&self) {
    let (o, k) = {
      let mut s = lock(&self.state);
      (s.owner_fiber.take(), s.owner_key.take())
    };
    Self::remove_from_owner(self.id, o, k);
  }
  fn remove_from_owner(id: u64, owner: Option<Weak<FiberInner>>, owner_key: Option<Key>) {
    if let (Some(inner), Some(key)) = (owner.and_then(|w| w.upgrade()), owner_key) {
      inner.remove_disposable(key, id);
    }
  }
  fn has_async_disposer(self: &Arc<Self>) -> bool {
    let mut stack = if self.has_async_subtree && !self.disposed.load(Ordering::SeqCst) { vec![Arc::clone(self)] } else { Vec::new() };
    while let Some(c) = stack.pop() {
      if !c.has_async_subtree || c.disposed.load(Ordering::SeqCst) {
        continue;
      }
      let cs = lock(&c.state);
      if matches!(cs.disposer, Some(DisposerFn::Async(_))) {
        return true;
      }
      stack.extend(cs.children.iter().cloned());
    }
    false
  }
  fn collect_dispose_steps(self: &Arc<Self>) -> Vec<DisposeStep> {
    enum Frame {
      Visit(Arc<EffectEntry>),
      Emit(DisposeStep),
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
    }
    if self.has_async_disposer() {
      return Err(FiberError::new(FiberErrorCode::AsyncDisposalRequired).into());
    }
    let mut err = None;
    for (id, disposer, owner, key) in self.collect_dispose_steps() {
      if let Some(DisposerFn::Sync(f)) = disposer
        && let Err(e) = catch_sync("sync disposer", f)
      {
        err.get_or_insert(e);
      }
      Self::remove_from_owner(id, owner, key);
    }
    err.map_or(Ok(()), Err)
  }
  async fn dispose_async(self: Arc<Self>) -> Result<(), CoreError> {
    let mut err = None;
    for (id, disposer, owner, key) in self.collect_dispose_steps() {
      if let Some(d) = disposer {
        let res = match d {
          DisposerFn::Sync(f) => catch_sync("sync disposer", f),
          DisposerFn::Async(f) => catch_async_res("async disposer", f).await,
        };
        if let Err(e) = res {
          err.get_or_insert(e);
        }
      }
      Self::remove_from_owner(id, owner, key);
    }
    err.map_or(Ok(()), Err)
  }
}

trait SyncDispose: Send + Sync {
  fn dispose_sync_erased(self: Arc<Self>);
}
impl SyncDispose for EffectEntry {
  fn dispose_sync_erased(self: Arc<Self>) {
    let _ = self.dispose_sync_only();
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
  fn weak(&self) -> WeakDisposable {
    let weak = Arc::downgrade(&self.entry);
    WeakDisposable(weak)
  }
  pub fn dispose_sync(&self) -> Result<(), CoreError> {
    self.entry.dispose_sync_only()
  }
  pub async fn dispose(&self) -> Result<(), CoreError> {
    Arc::clone(&self.entry).dispose_async().await
  }
}
impl fmt::Debug for Disposable {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Disposable").field("id", &self.entry.id).field("label", &self.entry.label).finish()
  }
}

struct RuntimeTracker {
  work: WorkCounter,
  has_deferred: AtomicBool,
  deferred: Mutex<Vec<BoxFuture<'static, ()>>>,
}
impl RuntimeTracker {
  fn new() -> Self {
    Self { work: WorkCounter::new(), has_deferred: AtomicBool::new(false), deferred: Mutex::new(Vec::new()) }
  }
  fn spawn(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    self.work.enter();
    let t = Arc::clone(self);
    self.spawn_driver(Box::pin(async move {
      let _g = DropGuard(Some(move || t.work.exit()));
      fut.await;
    }));
  }
  fn spawn_driver(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(h) = tokio::runtime::Handle::try_current() {
      h.spawn(fut);
      return;
    }
    lock(&self.deferred).push(fut);
    self.has_deferred.store(true, Ordering::Release);
    self.work.waiters.wake_all();
  }
  async fn flush(self: &Arc<Self>) {
    self.wait_until(&self.work.waiters, || self.work.is_idle()).await;
  }
  async fn wait_until(self: &Arc<Self>, waiters: &Waiters, mut pred: impl FnMut() -> bool) {
    self.drain_deferred();
    waiters
      .wait_until(|cx| {
        self.poll_deferred(cx);
        pred()
      })
      .await;
  }
  fn drain_deferred(self: &Arc<Self>) {
    #[cfg(not(target_arch = "wasm32"))]
    if self.has_deferred.load(Ordering::Acquire)
      && let Ok(h) = tokio::runtime::Handle::try_current()
    {
      let batch = {
        let mut q = lock(&self.deferred);
        self.has_deferred.store(false, Ordering::Release);
        std::mem::take(&mut *q)
      };
      batch.into_iter().for_each(|fut| drop(h.spawn(fut)));
    }
  }
  fn poll_deferred(&self, cx: &mut TaskContext<'_>) {
    while self.has_deferred.load(Ordering::Acquire) {
      let batch = {
        let mut q = lock(&self.deferred);
        let b = std::mem::take(&mut *q);
        if b.is_empty() {
          self.has_deferred.store(false, Ordering::Release);
          break;
        }
        b
      };
      let (mut pending, mut progressed) = (Vec::new(), false);
      for mut task in batch {
        match std::panic::catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(cx))) {
          Ok(Poll::Pending) => pending.push(task),
          _ => progressed = true,
        }
      }
      let has_new = {
        let mut q = lock(&self.deferred);
        let newly = std::mem::take(&mut *q);
        let h = !newly.is_empty();
        *q = pending;
        q.extend(newly);
        self.has_deferred.store(!q.is_empty(), Ordering::Release);
        h
      };
      if !progressed && !has_new {
        break;
      }
    }
  }
  async fn tick(self: &Arc<Self>) {
    self.drain_deferred();
    #[cfg(not(target_arch = "wasm32"))]
    if tokio::runtime::Handle::try_current().is_ok() {
      tokio::task::yield_now().await;
      return;
    }
    let mut yielded = false;
    futures_util::future::poll_fn(|cx| {
      self.poll_deferred(cx);
      if std::mem::replace(&mut yielded, true) {
        Poll::Ready(())
      } else {
        cx.waker().wake_by_ref();
        Poll::Pending
      }
    })
    .await;
  }
}

struct WeakDisposable(Weak<dyn SyncDispose>);
impl WeakDisposable {
  fn dispose_sync(&self) {
    if let Some(entry) = self.0.upgrade() {
      entry.dispose_sync_erased();
    }
  }
}

// --- Context, realms, and root state ---

pub const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_millis(10_000);
pub const DEFAULT_DISPOSE_TIMEOUT: Duration = Duration::from_millis(10_000);
static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ISOLATE_VER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RealmId(u64);
impl RealmId {
  pub const SHARED: Self = Self(0);
  #[inline]
  pub fn new() -> Self {
    Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed))
  }
  #[inline]
  pub fn raw(self) -> u64 {
    self.0
  }
  #[inline]
  pub fn is_shared(self) -> bool {
    self.0 == 0
  }
}

struct TimeoutConfig {
  apply_timeout: Option<Duration>,
  dispose_timeout: Option<Duration>,
}
impl Default for TimeoutConfig {
  fn default() -> Self {
    Self { apply_timeout: Some(DEFAULT_APPLY_TIMEOUT), dispose_timeout: Some(DEFAULT_DISPOSE_TIMEOUT) }
  }
}

struct RootState {
  runtime: Arc<RuntimeTracker>,
  services: Arc<ServiceRegistryInner>,
  components: Arc<ComponentRegistryInner>,
  events: Arc<EventBus>,
  observers: Arc<RuntimeObservers>,
  timeouts: RwLock<TimeoutConfig>,
  root_fiber: OnceLock<Fiber>,
  admission_epoch: AtomicU64,
  active_apply: ActiveApplyTracker,
}

#[derive(Clone)]
struct ContextInner {
  root: Arc<RootState>,
  fiber: Fiber,
  generation: u64,
  scope: Scope,
  isolate_named: PersistentMap<Cow<'static, str>, (RealmId, u64)>,
  intercept: PersistentMap<Cow<'static, str>, Arc<InterceptLink>>,
  meta: PersistentMap<Box<str>, AnyArc>,
}

#[derive(Clone)]
pub struct Context {
  inner: Arc<ContextInner>,
}
impl fmt::Debug for Context {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Context").field("fiber_id", &self.inner.fiber.id()).field("generation", &self.inner.generation).finish()
  }
}
impl_default_new!(RealmId, Context);

impl Context {
  pub fn new() -> Self {
    let root = Arc::new(RootState {
      runtime: Arc::new(RuntimeTracker::new()),
      services: Arc::new(ServiceRegistryInner::new()),
      components: Arc::new(ComponentRegistryInner::new()),
      events: Arc::new(EventBus::new()),
      observers: Arc::new(RuntimeObservers::new()),
      timeouts: RwLock::new(TimeoutConfig::default()),
      root_fiber: OnceLock::new(),
      admission_epoch: AtomicU64::new(0),
      active_apply: ActiveApplyTracker::new(),
    });
    let rf = Fiber::new_root(Arc::clone(&root));
    let _ = root.root_fiber.set(rf.clone());
    Self::root_with_fiber(root, rf)
  }
  fn root_with_fiber(root: Arc<RootState>, fiber: Fiber) -> Self {
    Self {
      inner: Arc::new(ContextInner { root, fiber, generation: 1, scope: Scope::root(), isolate_named: PersistentMap::default(), intercept: PersistentMap::default(), meta: PersistentMap::default() }),
    }
  }
  fn map_inner(&self, f: impl FnOnce(&mut ContextInner)) -> Self {
    let mut i = (*self.inner).clone();
    f(&mut i);
    Self { inner: Arc::new(i) }
  }
  fn with_intercepts<M: Clone + Default + Send + Sync + 'static, R>(&self, name: &str, leading: Option<M>, f: impl FnOnce(&[M]) -> R) -> R {
    const INLINE_CAP: usize = 16;
    let Some(head) = self.inner.intercept.get(name) else {
      return match leading {
        Some(m) => f(std::slice::from_ref(&m)),
        None => f(&[]),
      };
    };
    let mut stack_refs: [Option<&M>; INLINE_CAP] = [None; INLINE_CAP];
    let mut count = 0usize;
    let mut spill: Vec<&M> = Vec::new();
    let mut cur = Some(head.as_ref());
    while let Some(node) = cur {
      if let Some(m) = node.value.downcast_ref::<M>() {
        if count < INLINE_CAP {
          stack_refs[count] = Some(m);
        } else {
          if spill.is_empty() {
            spill.reserve(INLINE_CAP + 8);
            spill.extend(stack_refs.iter().flatten().copied());
          }
          spill.push(m);
        }
        count += 1;
      }
      cur = node.parent.as_deref();
    }
    let has_leading = leading.is_some();
    let total = count + usize::from(has_leading);
    match total {
      0 => f(&[]),
      1 => match leading {
        Some(m) => f(std::slice::from_ref(&m)),
        None => f(std::slice::from_ref(stack_refs[0].unwrap())),
      },
      2..=4 => {
        let mut lead = leading;
        let buf: [M; 4] = std::array::from_fn(|idx| {
          if idx >= total {
            M::default()
          } else if has_leading && idx == 0 {
            lead.take().unwrap()
          } else {
            stack_refs[count - 1 - (idx - usize::from(has_leading))].unwrap().clone()
          }
        });
        f(&buf[..total])
      }
      5..=INLINE_CAP => {
        let mut lead = leading;
        let buf: [M; INLINE_CAP] = std::array::from_fn(|idx| {
          if idx >= total {
            M::default()
          } else if has_leading && idx == 0 {
            lead.take().unwrap()
          } else {
            stack_refs[count - 1 - (idx - usize::from(has_leading))].unwrap().clone()
          }
        });
        f(&buf[..total])
      }
      _ => {
        let mut out = Vec::with_capacity(total);
        if let Some(m) = leading {
          out.push(m);
        }
        if spill.is_empty() {
          for i in (0..count).rev() {
            out.push(stack_refs[i].unwrap().clone());
          }
        } else {
          for &m in spill.iter().rev() {
            out.push(m.clone());
          }
        }
        f(&out)
      }
    }
  }
  pub fn observe_runtime<F: Fn(&RuntimeObservation) + Send + Sync + 'static>(&self, observer: F) -> Result<Disposable, CoreError> {
    let (owner, observers, cb): (_, _, RuntimeObserverFn) = (self.use_site(), Arc::clone(&self.inner.root.observers), Arc::new(observer));
    owner.fiber().effect_in_context(
      &owner,
      move || {
        let key = observers.insert(cb);
        let obs_d = Arc::clone(&observers);
        Ok(EffectOutput::sync(move || {
          obs_d.remove(key);
          Ok(())
        }))
      },
      Some("observe_runtime"),
    )
  }
  fn isolate_cow(&self, name: Cow<'static, str>, realm: Option<RealmId>) -> Context {
    self.map_inner(|i| {
      i.isolate_named.insert_in_place(name, (realm.unwrap_or_default(), NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed)));
    })
  }
  fn intercept_cow(&self, name: Cow<'static, str>, value: AnyArc) -> Context {
    self.map_inner(|i| {
      let parent = i.intercept.get(name.as_ref()).cloned();
      i.intercept.insert_in_place(name, Arc::new(InterceptLink { parent, value }));
    })
  }
  pub fn isolate_named_batch<I: IntoIterator<Item = (N, Option<RealmId>)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| {
      for (n, r) in it {
        i.isolate_named.insert_in_place(Cow::Owned(n.into()), (r.unwrap_or_default(), NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed)));
      }
    })
  }
  pub fn intercept_named_batch<I: IntoIterator<Item = (N, AnyArc)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| {
      for (n, value) in it {
        let name: Cow<'static, str> = Cow::Owned(n.into());
        let parent = i.intercept.get(name.as_ref()).cloned();
        i.intercept.insert_in_place(name, Arc::new(InterceptLink { parent, value }));
      }
    })
  }
  pub async fn tick(&self) {
    self.inner.root.runtime.tick().await;
  }
  pub async fn flush(&self) {
    self.inner.root.runtime.flush().await;
  }
  pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async_in_scope::<E>(self.scope_ref(), payload).await
  }
  pub async fn emit_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.inner.root.events.emit_parallel_in_scope::<E>(self.scope_ref(), payload).await
  }
  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    self.inner.root.events.bail_async_in_scope::<E, R>(self.scope_ref(), payload).await
  }
  fn child_for_fiber(&self, fiber: Fiber, generation: u64) -> Self {
    self.map_inner(|i| {
      i.fiber = fiber;
      i.generation = generation;
    })
  }
  #[inline]
  fn root_state_arc(&self) -> Arc<RootState> {
    Arc::clone(&self.inner.root)
  }
  #[inline]
  fn root_admission_epoch(&self) -> u64 {
    self.inner.root.admission_epoch.load(Ordering::Acquire)
  }
  #[inline]
  fn same_root(&self, other: &Context) -> bool {
    Arc::ptr_eq(&self.inner.root, &other.inner.root)
  }
  #[inline]
  fn scope_ref(&self) -> &Scope {
    &self.inner.scope
  }
  #[inline]
  fn realm_and_version(&self, name: &str) -> (RealmId, u64) {
    if self.inner.isolate_named.is_empty() { (RealmId::SHARED, 0) } else { self.inner.isolate_named.get(name).copied().unwrap_or((RealmId::SHARED, 0)) }
  }
  #[inline]
  fn realm_id(&self, name: &str) -> RealmId {
    self.realm_and_version(name).0
  }
  #[inline]
  fn isolate_version(&self, name: &str) -> u64 {
    self.realm_and_version(name).1
  }
  #[inline]
  pub fn def_site(&self) -> Context {
    self.clone()
  }
  pub fn root(&self) -> Context {
    Self::root_with_fiber(Arc::clone(&self.inner.root), self.inner.root.root_fiber.get().expect("root fiber").clone())
  }
  #[inline]
  pub fn fiber(&self) -> &Fiber {
    &self.inner.fiber
  }
  #[inline]
  pub fn generation(&self) -> u64 {
    self.inner.generation
  }
  #[inline]
  pub fn scope(&self) -> Scope {
    self.inner.scope.clone()
  }
  pub fn with_child_scope(&self) -> Context {
    self.map_inner(|i| i.scope = i.scope.child())
  }
  pub fn services(&self) -> ServiceRegistry {
    ServiceRegistry(self.clone())
  }
  pub fn components(&self) -> ComponentRegistry {
    ComponentRegistry(self.clone())
  }
  #[inline]
  pub fn config<T: Any + Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.fiber().config_as::<T>()
  }
  pub fn on_update<T: Any + Send + Sync + 'static, F: Fn(Arc<T>, UpdateNext<T>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, listener: F,
  ) -> Result<Disposable, CoreError> {
    self.fiber().on_update_typed::<T, F, Fut>(listener)
  }
  pub fn on_update_sync<T: Any + Send + Sync + 'static, F: Fn(Arc<T>) -> Result<Option<T>, CoreError> + Send + Sync + 'static>(&self, listener: F) -> Result<Disposable, CoreError> {
    self.fiber().on_update_typed_sync::<T, F>(listener)
  }
  pub fn events(&self) -> EventEmitter {
    EventEmitter::new(self.clone(), Arc::clone(&self.inner.root.events))
  }
  #[inline]
  pub fn ptr_eq(&self, other: &Context) -> bool {
    Arc::ptr_eq(&self.inner, &other.inner)
  }
  pub fn spawn(&self, fut: BoxFuture<'static, ()>) {
    self.inner.fiber.spawn(fut);
  }
  pub fn extend(&self) -> Context {
    self.map_inner(|_| {})
  }
  #[inline]
  pub fn use_site(&self) -> Context {
    self.clone()
  }
  pub fn extend_with<T: Any + Send + Sync + 'static>(&self, key: impl Into<String>, value: T) -> Context {
    self.map_inner(|i| {
      i.meta.insert_in_place(key.into().into_boxed_str(), Arc::new(value));
    })
  }
  pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context {
    self.isolate_cow(Cow::Borrowed(S::NAME), realm)
  }
  pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context {
    self.isolate_cow(Cow::Owned(name.into()), realm)
  }
  #[inline]
  pub fn realm_of(&self, name: &str) -> Option<RealmId> {
    Some(self.realm_id(name))
  }
  pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context {
    self.intercept_cow(Cow::Borrowed(S::NAME), Arc::new(metadata))
  }
  pub fn intercept_named<M: Any + Send + Sync + 'static>(&self, name: impl Into<String>, metadata: M) -> Context {
    self.intercept_cow(Cow::Owned(name.into()), Arc::new(metadata))
  }
  #[inline]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
    self.inner.root.services.resolve_with::<S, _>(self, S::NAME, Some(TypeId::of::<S>()), |_, val, def| wrap_checked::<S>(val, def, self))
  }
  #[inline]
  pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.root.services.try_with::<S, _>(self, S::NAME, Some(TypeId::of::<S>()), |_, val, def| wrap_checked::<S>(val, def, self))
  }
  #[inline]
  pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, AccessError> {
    self.inner.root.services.resolve_with::<S, R>(self, S::NAME, Some(TypeId::of::<S>()), |svc, _, _| f(svc))
  }
  #[inline]
  pub fn try_with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Option<R> {
    self.inner.root.services.try_with::<S, R>(self, S::NAME, Some(TypeId::of::<S>()), |svc, _, _| f(svc))
  }
  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.services().provide(service)
  }
  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.services().provide_named(name, value)
  }
  pub fn set_service<S: Service>(&self, service: Arc<S>) -> Result<(), AccessError> {
    self.services().set(service)
  }
  pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<(), CoreError> {
    self.services().set_named(name, value)
  }
  pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
    self.components().use_component(component)
  }
  pub fn use_component_with(&self, component: Component, config: AnyArc, options: FiberOptions) -> Result<Fiber, CoreError> {
    self.components().use_component_with(component, config, options)
  }
  pub fn use_plugin<P: Plugin>(&self, plugin: P, config: P::Config, options: FiberOptions) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
    admit_plugin(self, plugin, config, options)
  }
  pub fn use_plugin_default<P: Plugin>(&self, plugin: P, config: P::Config) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
    self.use_plugin(plugin, config, FiberOptions::default())
  }
  pub fn inject<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(&self, deps: impl Into<Inject>, cb: F) -> Result<Fiber, CoreError> {
    self.components().inject(deps, cb)
  }
  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.fiber().effect_in_context(self, setup, label)
  }
  #[inline]
  pub fn service_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<T>, AccessError> {
    self.inner.root.services.resolve_with::<T, _>(self, name, None, |_, val, def| wrap_checked::<T>(val, def, self))
  }
  #[inline]
  pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
    self.inner.root.services.try_with::<T, _>(self, name, None, |_, val, def| wrap_checked::<T>(val, def, self))
  }
  #[inline]
  pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, AccessError> {
    self.inner.root.services.resolve_with::<T, R>(self, name, None, |svc, _, _| f(svc))
  }
  #[inline]
  pub fn try_with_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Option<R> {
    self.inner.root.services.try_with::<T, R>(self, name, None, |svc, _, _| f(svc))
  }
  pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> {
    self.inner.meta.get(key).and_then(|v| Arc::clone(v).downcast::<T>().ok())
  }
  pub fn on<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> {
    self.events().on::<E, F>(l, o)
  }
  pub fn once<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> {
    self.events().once::<E, F>(l, o)
  }
  pub fn on_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.events().on_async::<E, F, Fut>(l, o)
  }
  pub fn once_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.events().once_async::<E, F, Fut>(l, o)
  }
  pub fn wait_for<E: EventKey<Mode = SyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    self.events().wait_for::<E>(o, signal)
  }
  pub fn wait_for_async<E: EventKey<Mode = AsyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>>
  where
    E::Output: Default,
  {
    self.events().wait_for_async::<E>(o, signal)
  }
  #[inline]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_in_scope::<E>(self.scope_ref(), payload)
  }
  #[inline]
  pub fn emit_with<E: EventKey<Mode = SyncMode>>(&self, source: &Context, payload: &E::Payload) -> Result<(), CoreError> {
    self.events().emit_with::<E>(source, payload)
  }
  #[inline]
  pub fn has_hooks_of<E: EventKey>(&self) -> bool {
    self.inner.root.events.listener_count_of::<E>() > 0
  }
  #[inline]
  pub fn listener_count_of<E: EventKey>(&self) -> usize {
    self.inner.root.events.listener_count_of::<E>()
  }
}

// --- Services, scoped handles, and registry ---

type ValueCheckFn = fn(&(dyn Any + Send + Sync), &Context) -> bool;
type ResolvedCache = (Option<Fiber>, bool);
static NEXT_IMPL_ID: AtomicU64 = AtomicU64::new(1);

fn typed_check<S: Service>(value: &(dyn Any + Send + Sync), ctx: &Context) -> bool {
  value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))
}

pub fn locate(ctx: &Context, name: &str) -> Option<Located> {
  let fiber = ctx.fiber();
  let (adm_fiber, optional) = if fiber.is_root() {
    (None, false)
  } else {
    let ((realm, iso_ver), adm_epoch) = (ctx.realm_and_version(name), ctx.root_admission_epoch());
    let name_id = ctx.inner.root.services.lookup_name_id(name);
    if let Some(nid) = name_id
      && let Some(hit) = fiber.cached_named_admission(adm_epoch, (nid, iso_ver))
    {
      hit
    } else {
      let (adm_fiber, optional) = check_admission_on_resolved(ctx, name, name_id, realm, iso_ver)?;
      if let Some(nid) = name_id {
        fiber.cache_admission(ctx, adm_epoch, AdmissionKey::Named(nid, iso_ver), adm_fiber.clone(), optional);
      }
      (adm_fiber, optional)
    }
  };
  Some(Located { fiber: adm_fiber, def_site: ctx.clone(), use_site: ctx.clone(), caller: ctx.clone(), optional })
}

#[inline]
fn wrap_checked<T: Any + Send + Sync + 'static>(value: &AnyArc, def: &Context, use_site: &Context) -> Scoped<T> {
  Scoped::from_def(Arc::clone(value).downcast::<T>().expect("type checked"), def, use_site.clone())
}

fn check_admission_on(ctx: &Context, name: &str) -> Option<(Option<Fiber>, bool)> {
  let (realm, iso_ver) = ctx.realm_and_version(name);
  let name_id = ctx.inner.root.services.lookup_name_id(name);
  check_admission_on_resolved(ctx, name, name_id, realm, iso_ver)
}

fn check_admission_on_resolved(ctx: &Context, name: &str, name_id: Option<u64>, realm: RealmId, iso_ver: u64) -> Option<(Option<Fiber>, bool)> {
  if ctx.fiber().is_root() {
    return Some((None, false));
  }
  let prefix = name.split_once('.').map(|(p, _)| p);
  let mut cur = Some(ctx);
  while let Some(cur_ctx) = cur {
    if cur_ctx.isolate_version(name) != iso_ver {
      break;
    }
    let f = cur_ctx.fiber();
    let is_root = f.is_root();
    let check_inject = !is_root && f.isolate_version(name) == iso_ver;
    if name_id.is_some() || check_inject {
      let d = read(&f.inner.data);
      if name_id.is_some_and(|nid| d.provisions.contains_key(&(nid, realm))) {
        return Some((Some(f.clone()), false));
      }
      if check_inject && let Some(req) = d.inject.requirement(name).or_else(|| prefix.and_then(|p| d.inject.requirement(p))) {
        return Some((Some(f.clone()), !req));
      }
    }
    if is_root || !check_inject {
      break;
    }
    cur = f.parent_ref();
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
    let leading = locate(caller.unwrap_or(use_site), Self::NAME).and_then(|l| {
      let f = l.fiber?;
      (!f.has_provision_in_realm(Self::NAME, l.def_site.realm_id(Self::NAME))).then(|| f.inject_metadata::<Self::Metadata>(Self::NAME))?
    });
    use_site.with_intercepts::<Self::Metadata, _>(Self::NAME, leading, |values| self.merge_intercept(values))
  }
  fn filter(&self, service_ctx: &Context, target: &Context) -> bool {
    service_ctx.realm_of(Self::NAME) == target.realm_of(Self::NAME)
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
  def_site: Option<Context>,
  use_site: Context,
  caller: Option<Context>,
}
impl<T: ?Sized> Clone for Scoped<T> {
  fn clone(&self) -> Self {
    self.extend(Arc::clone(&self.service))
  }
}
impl<T: ?Sized> Scoped<T> {
  pub fn new(service: Arc<T>, def_site: Context, use_site: Context, caller: Context) -> Self {
    Self { service, def_site: (!def_site.ptr_eq(&use_site)).then_some(def_site), caller: (!caller.ptr_eq(&use_site)).then_some(caller), use_site }
  }
  #[inline]
  fn from_def(service: Arc<T>, def: &Context, use_site: Context) -> Self {
    Self { service, def_site: (!def.ptr_eq(&use_site)).then(|| def.clone()), use_site, caller: None }
  }
  #[inline]
  pub fn inner(&self) -> &Arc<T> {
    &self.service
  }
  #[inline]
  pub fn into_inner(self) -> Arc<T> {
    self.service
  }
  #[inline]
  pub fn def_site(&self) -> &Context {
    self.def_site.as_ref().unwrap_or(&self.use_site)
  }
  #[inline]
  pub fn use_site(&self) -> &Context {
    &self.use_site
  }
  #[inline]
  pub fn caller(&self) -> &Context {
    self.caller.as_ref().unwrap_or(&self.use_site)
  }
  #[inline]
  pub fn shadow_ctx(&self) -> Context {
    self.def_site().clone()
  }
  pub fn extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U> {
    Scoped { service: derived, def_site: self.def_site.clone(), use_site: self.use_site.clone(), caller: self.caller.clone() }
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
  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.service
  }
}
impl<T: ?Sized> fmt::Debug for Scoped<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Scoped").field("service", &type_name::<T>()).field("def_site", self.def_site()).field("use_site", &self.use_site).field("caller", self.caller()).finish()
  }
}

pub struct ServiceEvent;
impl EventKey for ServiceEvent {
  const NAME: &'static str = "service";
  type Mode = SyncMode;
  type Payload = ServiceChangePayload;
  type Output = ();
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}

struct ServiceImplState {
  value: AnyArc,
  typed_key: Option<TypeId>,
}
pub struct ServiceImpl {
  id: u64,
  name: Cow<'static, str>,
  name_id: u64,
  ctx: Context,
  isolate: RealmId,
  state: ArcSwap<ServiceImplState>,
  dependents: Mutex<FastHashMap<u64, Fiber>>,
  release_waiters: Waiters,
}
impl ServiceImpl {
  fn new(name: Cow<'static, str>, name_id: u64, typed_key: Option<TypeId>, value: AnyArc, ctx: Context, isolate: RealmId) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
      name,
      name_id,
      ctx,
      isolate,
      state: ArcSwap::from_pointee(ServiceImplState { value, typed_key }),
      dependents: Mutex::new(FastHashMap::default()),
      release_waiters: Waiters::new(),
    })
  }
  fn add_dependent(&self, fiber: Fiber) {
    lock(&self.dependents).entry(fiber.id()).or_insert(fiber);
  }
  fn has_dependents(&self) -> bool {
    !lock(&self.dependents).is_empty()
  }
  async fn wait_until_released(&self) {
    self.ctx.inner.root.runtime.wait_until(&self.release_waiters, || !self.has_dependents()).await;
  }
  fn remove_dependent(&self, fiber_id: u64) -> bool {
    let (r, e) = {
      let mut deps = lock(&self.dependents);
      (deps.remove(&fiber_id).is_some(), deps.is_empty())
    };
    if r && e {
      self.release_waiters.wake_all();
    }
    r
  }
}

#[derive(Clone, Debug)]
pub struct Located {
  pub fiber: Option<Fiber>,
  pub def_site: Context,
  pub use_site: Context,
  pub caller: Context,
  pub optional: bool,
}

#[derive(Clone)]
struct ServiceSlot {
  imp: Arc<ServiceImpl>,
  value: AnyArc,
  check: Option<ValueCheckFn>,
}
impl ServiceSlot {
  #[inline]
  fn allows(&self, ctx: &Context) -> bool {
    self.check.is_none_or(|c| c(self.value.as_ref(), ctx))
  }
}

#[derive(Default)]
struct ServiceSlots {
  shared_typed: BucketMap<TypeId, ServiceSlot>,
  isolated_typed: BucketMap<(TypeId, RealmId), ServiceSlot>,
  named: BucketMap<(u64, RealmId), ServiceSlot>,
}
impl ServiceSlots {
  fn insert_typed(&self, tid: TypeId, realm: RealmId, slot: ServiceSlot) -> Option<ServiceSlot> {
    if realm.is_shared() { self.shared_typed.insert(tid, slot) } else { self.isolated_typed.insert((tid, realm), slot) }
  }
  fn remove_slot_if_id<K: Eq + Hash + Clone>(map: &BucketMap<K, ServiceSlot>, key: &K, imp_id: u64) -> Option<ServiceSlot> {
    map.try_update_key(key, |cur| if cur.is_some_and(|s| s.imp.id == imp_id) { (BucketOp::Remove, cur.cloned()) } else { (BucketOp::Keep, None) })
  }
  fn remove_typed_if_id(&self, tid: TypeId, realm: RealmId, imp_id: u64) -> Option<ServiceSlot> {
    if realm.is_shared() { Self::remove_slot_if_id(&self.shared_typed, &tid, imp_id) } else { Self::remove_slot_if_id(&self.isolated_typed, &(tid, realm), imp_id) }
  }
  fn remove_named_if_id(&self, key: (u64, RealmId), imp_id: u64) -> Option<ServiceSlot> {
    Self::remove_slot_if_id(&self.named, &key, imp_id)
  }
}

struct NameInterner {
  next_id: AtomicU64,
  count: AtomicUsize,
  to_id: BucketMap<Cow<'static, str>, u64>,
}
impl NameInterner {
  fn new() -> Self {
    Self { next_id: AtomicU64::new(1), count: AtomicUsize::new(0), to_id: BucketMap::default() }
  }
  #[inline]
  fn len(&self) -> usize {
    self.count.load(Ordering::Acquire)
  }
  #[inline]
  fn lookup(&self, name: &str) -> Option<u64> {
    self.to_id.with_get(name, |&id| id)
  }
  fn intern(&self, name: Cow<'static, str>) -> u64 {
    if let Some(id) = self.lookup(name.as_ref()) {
      return id;
    }
    let (id, inserted) = self.to_id.try_update_key(name.as_ref(), |cur| {
      if let Some(&id) = cur {
        return (BucketOp::Keep, (id, false));
      }
      let id = self.next_id.fetch_add(1, Ordering::Relaxed);
      (BucketOp::Set(name.clone(), id), (id, true))
    });
    if inserted {
      self.count.fetch_add(1, Ordering::Release);
    }
    id
  }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum AdmissionKey {
  Typed(TypeId, u64),
  Named(u64, u64),
}
#[derive(Clone)]
struct CachedAdmission {
  optional: bool,
  ancestor: Option<Fiber>,
}
impl CachedAdmission {
  #[inline]
  fn is_active(&self, owner: &Fiber) -> bool {
    if self.optional {
      !owner.inner.liveness.is_disposed() && self.ancestor.as_ref().is_none_or(|a| !a.inner.liveness.is_disposed())
    } else {
      self.ancestor.as_ref().map_or_else(|| owner.is_running_or_unloading(), |a| a.is_running_or_unloading())
    }
  }
}
#[derive(Default)]
struct FiberServiceCache {
  admission_epoch: u64,
  entries: BucketMap<AdmissionKey, CachedAdmission>,
}
type RealmWatchers = FastHashMap<RealmId, FastHashMap<u64, Weak<FiberInner>>>;
type ContenderBucket = FastHashMap<u64, (Weak<FiberInner>, u64)>;

struct ServiceRegistryInner {
  interner: NameInterner,
  slots: ServiceSlots,
  slots_write: Mutex<()>,
  contenders: Mutex<FastHashMap<(u64, RealmId), ContenderBucket>>,
  watchers: RwLock<FastHashMap<u64, RealmWatchers>>,
}
impl ServiceRegistryInner {
  fn new() -> Self {
    Self { interner: NameInterner::new(), slots: ServiceSlots::default(), slots_write: Mutex::new(()), contenders: Mutex::new(FastHashMap::default()), watchers: RwLock::new(FastHashMap::default()) }
  }
  #[inline]
  fn lookup_name_id(&self, name: &str) -> Option<u64> {
    self.interner.lookup(name)
  }
  fn watcher_bucket_count(&self) -> usize {
    read(&self.watchers).len()
  }
  fn contender_bucket_count(&self) -> usize {
    lock(&self.contenders).len()
  }
  fn register_watchers(&self, fiber: &Fiber, ctx: &Context, inject: &Inject) {
    self.update_watchers(fiber, ctx, &Inject::empty(), inject);
  }
  #[inline]
  fn with_slot<R>(&self, name: &str, name_id: Option<u64>, typed: Option<TypeId>, realm: RealmId, check_ctx: &Context, f: impl FnOnce(&ServiceSlot) -> R) -> Option<R> {
    let mut f = Some(f);
    if let Some(tid) = typed {
      if realm.is_shared() {
        if let Some(res) = self.slots.shared_typed.with_get(&tid, |s| s.allows(check_ctx).then(|| f.take().unwrap()(s))) {
          return res;
        }
      } else if let Some(res) = self.slots.isolated_typed.with_get(&(tid, realm), |s| s.allows(check_ctx).then(|| f.take().unwrap()(s))) {
        return res;
      }
    }
    let nid = name_id.or_else(|| self.interner.lookup(name))?;
    self.slots.named.with_get(&(nid, realm), |s| s.allows(check_ctx).then(|| f.take().unwrap()(s))).flatten()
  }
  #[inline]
  fn borrow_slot<T: Any + Send + Sync + 'static, R>(slot: &ServiceSlot, name: &str, f: impl FnOnce(&T, &AnyArc, &Context) -> R) -> Result<R, AccessError> {
    slot.value.downcast_ref::<T>().map(|v| f(v, &slot.value, &slot.imp.ctx)).ok_or_else(|| AccessError::type_mismatch(name, type_name::<T>()))
  }
  fn resolve_impl(&self, ctx: &Context, name: &str) -> Option<Arc<ServiceImpl>> {
    self.with_slot(name, None, None, ctx.realm_id(name), ctx, |s| Arc::clone(&s.imp))
  }
  #[inline]
  fn try_with<T: Any + Send + Sync + 'static, R>(&self, ctx: &Context, name: &str, typed: Option<TypeId>, f: impl FnOnce(&T, &AnyArc, &Context) -> R) -> Option<R> {
    self.with_slot(name, None, typed, ctx.realm_id(name), ctx, |s| s.value.downcast_ref::<T>().map(|v| f(v, &s.value, &s.imp.ctx))).flatten()
  }
  fn prune_watchers_locked(watchers: &mut FastHashMap<u64, RealmWatchers>, nid: u64, realm: RealmId, mut keep: impl FnMut(u64, &Weak<FiberInner>) -> bool) {
    if let Some(by_realm) = watchers.get_mut(&nid) {
      if let Some(b) = by_realm.get_mut(&realm) {
        b.retain(|&fid, w| keep(fid, w));
        if b.is_empty() {
          by_realm.remove(&realm);
        }
      }
      if by_realm.is_empty() {
        watchers.remove(&nid);
      }
    }
  }
  fn prune_fiber_watchers<'a>(&self, watchers: &mut FastHashMap<u64, RealmWatchers>, fiber_id: u64, ctx: &Context, names: impl Iterator<Item = &'a str>) {
    for name in names {
      if let Some(nid) = self.interner.lookup(name) {
        Self::prune_watchers_locked(watchers, nid, ctx.realm_id(name), |id, _| id != fiber_id);
      }
    }
  }
  fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
    if old_inject.is_empty() && new_inject.is_empty() {
      return;
    }
    let (mut watchers, fid) = (write(&self.watchers), fiber.id());
    self.prune_fiber_watchers(&mut watchers, fid, ctx, old_inject.keys().filter(|n| !new_inject.contains(n)));
    if !new_inject.is_empty() {
      let weak = Arc::downgrade(&fiber.inner);
      for name in new_inject.keys().filter(|n| !old_inject.contains(n)) {
        let nid = self.interner.lookup(name).unwrap_or_else(|| self.interner.intern(Cow::Owned(name.to_owned())));
        watchers.entry(nid).or_default().entry(ctx.realm_id(name)).or_default().insert(fid, Weak::clone(&weak));
      }
    }
  }
  fn unregister_watchers(&self, fiber_id: u64, ctx: &Context, inject: &Inject) {
    if !inject.is_empty() {
      self.prune_fiber_watchers(&mut write(&self.watchers), fiber_id, ctx, inject.keys());
    }
  }
  fn unregister_contenders(&self, fiber_id: u64, keys: &[(u64, RealmId)]) {
    if keys.is_empty() {
      return;
    }
    let mut contenders = lock(&self.contenders);
    for key in keys {
      if let Some(bucket) = contenders.get_mut(key) {
        bucket.remove(&fiber_id);
        if bucket.is_empty() {
          contenders.remove(key);
        }
      }
    }
  }
  fn wake_contenders_if_vacant(&self, name_id: u64, realm: RealmId) {
    let key = (name_id, realm);
    let vacant = !self.slots.named.contains_key(&key);
    if vacant && let Some(cs) = lock(&self.contenders).remove(&key) {
      for (weak, generation) in cs.into_values() {
        if let Some(inner) = weak.upgrade() {
          Fiber { inner }.wake_as_contender(generation);
        }
      }
    }
  }
  fn resolve_non_root_with<T: Any + Send + Sync + 'static, R>(
    &self, ctx: &Context, name: &str, realm: RealmId, slot: Option<&ServiceSlot>, f: impl FnOnce(&T, &AnyArc, &Context) -> R,
  ) -> Result<(R, Option<ResolvedCache>), AccessError> {
    let (adm_fiber, optional) = check_admission_on(ctx, name).ok_or_else(|| AccessError::not_injected(name))?;
    if let Some(f) = &adm_fiber
      && !optional
      && !f.is_running_or_unloading()
    {
      return Err(AccessError::inactive_context(name));
    }
    if let Some(slot) = slot {
      let val = slot.value.downcast_ref::<T>().ok_or_else(|| AccessError::type_mismatch(name, type_name::<T>()))?;
      return Ok((f(val, &slot.value, &slot.imp.ctx), Some((adm_fiber, optional))));
    }
    let bound = adm_fiber.as_ref().and_then(|f| f.bound_dependency(name, realm)).ok_or_else(|| AccessError::not_provided(name))?;
    let state = bound.state.load();
    let val = state.value.downcast_ref::<T>().ok_or_else(|| AccessError::type_mismatch(name, type_name::<T>()))?;
    Ok((f(val, &state.value, &bound.ctx), None))
  }
  fn notify_service_change(&self, ctx: &Context, name: &str, name_id: u64, realm: RealmId, force_reeval: bool) {
    let (mut candidates, mut has_dead) = (Vec::new(), false);
    if let Some(bucket) = read(&self.watchers).get(&name_id).and_then(|r| r.get(&realm)) {
      candidates.reserve(bucket.len());
      for weak in bucket.values() {
        match weak.upgrade() {
          Some(inner) => candidates.push(Fiber { inner }),
          None => has_dead = true,
        }
      }
    }
    if has_dead {
      Self::prune_watchers_locked(&mut write(&self.watchers), name_id, realm, |_, w| w.strong_count() > 0);
    }
    if !candidates.is_empty() {
      let key = (name_id, realm);
      let slot = self.slots.named.with_get(&key, Clone::clone);
      for fiber in candidates {
        fiber.on_slot_changed(name, slot.as_ref().is_some_and(|s| s.allows(&fiber.ctx())), force_reeval);
      }
    }
    if ctx.has_hooks_of::<ServiceEvent>() {
      let _ = ctx.emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm });
    }
  }
  fn unregister_impl(&self, imp: &Arc<ServiceImpl>) -> bool {
    let named_key = (imp.name_id, imp.isolate);
    let (removed, _old_named, _old_typed) = {
      let _g = lock(&self.slots_write);
      let old_named = self.slots.remove_named_if_id(named_key, imp.id);
      if old_named.is_some() {
        let old_typed = imp.state.load().typed_key.and_then(|tid| self.slots.remove_typed_if_id(tid, imp.isolate, imp.id));
        (true, old_named, old_typed)
      } else {
        (false, None, None)
      }
    };
    imp.ctx.fiber().remove_provision(imp);
    if removed {
      self.notify_service_change(&imp.ctx, &imp.name, imp.name_id, imp.isolate, false);
      let deps: Vec<_> = lock(&imp.dependents).values().cloned().collect();
      deps.into_iter().for_each(|dep| dep.trigger_reevaluate());
    }
    removed
  }
  #[inline]
  fn resolve_with<T: Any + Send + Sync + 'static, R>(&self, ctx: &Context, name: &str, typed: Option<TypeId>, f: impl FnOnce(&T, &AnyArc, &Context) -> R) -> Result<R, AccessError> {
    let fiber = ctx.fiber();
    if fiber.is_root() {
      return self.with_slot(name, None, typed, ctx.realm_id(name), ctx, |s| Self::borrow_slot::<T, R>(s, name, f)).unwrap_or_else(|| Err(AccessError::not_provided(name)));
    }
    let ((realm, iso_ver), adm_epoch) = (ctx.realm_and_version(name), ctx.root_admission_epoch());
    let (name_id, cache_key) = match typed {
      Some(tid) => (None, Some(AdmissionKey::Typed(tid, iso_ver))),
      None => {
        let nid = self.interner.lookup(name);
        (nid, nid.map(|id| AdmissionKey::Named(id, iso_ver)))
      }
    };
    let mut f = Some(f);
    if let Some(key) = cache_key
      && fiber.cached_admission_active(adm_epoch, key) == Some(true)
      && let Some(res) = self.with_slot(name, name_id, typed, realm, ctx, |s| Self::borrow_slot::<T, R>(s, name, |v, val, def| f.take().unwrap()(v, val, def)))
    {
      return res;
    }
    let slot_res = if typed.is_some() || name_id.is_some() {
      self.with_slot(name, name_id, typed, realm, ctx, |s| self.resolve_non_root_with::<T, R>(ctx, name, realm, Some(s), |v, val, def| f.take().unwrap()(v, val, def)))
    } else {
      None
    };
    let (out, cacheable) = match slot_res {
      Some(res) => res?,
      None => self.resolve_non_root_with::<T, R>(ctx, name, realm, None, |v, val, def| f.take().unwrap()(v, val, def))?,
    };
    if let (Some(key), Some((adm_fiber, optional))) = (cache_key, cacheable) {
      fiber.cache_admission(ctx, adm_epoch, key, adm_fiber, optional);
    }
    Ok(out)
  }
}

#[derive(Clone)]
pub struct ServiceRegistry(Context);
impl ServiceRegistry {
  #[inline]
  fn inner(&self) -> &Arc<ServiceRegistryInner> {
    &self.0.inner.root.services
  }
  pub fn events(&self) -> EventEmitter {
    self.0.events()
  }
  #[doc(hidden)]
  pub fn interned_name_count(&self) -> usize {
    self.inner().interner.len()
  }
  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.0.events().on::<ServiceEvent, _>(l, EventOptions::default())
  }
  #[inline]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
    self.0.service::<S>()
  }
  #[inline]
  pub fn get<S: Service>(&self) -> Option<Scoped<S>> {
    self.0.get_service::<S>()
  }
  #[inline]
  pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, AccessError> {
    self.0.with_service::<S, R>(f)
  }
  #[inline]
  pub fn try_with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Option<R> {
    self.0.try_with_service::<S, R>(f)
  }
  #[inline]
  pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
    self.0.get_named::<T>(name)
  }
  #[inline]
  pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, AccessError> {
    self.0.with_service_named::<T, R>(name, f)
  }
  #[inline]
  pub fn try_with_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Option<R> {
    self.0.try_with_named::<T, R>(name, f)
  }
  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_inner(Cow::Borrowed(S::NAME), Some(TypeId::of::<S>()), service, Some(typed_check::<S>))
  }
  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_inner(Cow::Owned(name.into()), None, value, None)
  }
  #[inline]
  pub fn service_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<T>, AccessError> {
    self.0.service_named::<T>(name)
  }
  pub fn notify(&self, names: &[&str]) {
    let inner = self.inner();
    for &n in names {
      if let Some(nid) = inner.interner.lookup(n) {
        inner.notify_service_change(&self.0, n, nid, self.0.realm_id(n), true);
      }
    }
  }
  fn set_inner(&self, name: &str, typed_key: Option<TypeId>, val: AnyArc, check: Option<ValueCheckFn>) -> Result<(), AccessError> {
    let inner = self.inner();
    let realm = self.0.realm_id(name);
    let name_id = inner.interner.lookup(name).ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
    let (_old_val, _old_named, _old_typed, _prev_typed) = {
      let _g = lock(&inner.slots_write);
      let named_key = (name_id, realm);
      let (imp, old, updated, old_named) = inner.slots.named.try_update_key(&named_key, |cur| {
        let Some(ex) = cur else {
          return (BucketOp::Keep, Err(AccessError::cannot_set_without_provide(name)));
        };
        if ex.imp.ctx.fiber().id() != self.0.fiber().id() {
          return (BucketOp::Keep, Err(AccessError::cannot_set_in_multiple_fibers(name)));
        }
        let imp = Arc::clone(&ex.imp);
        let old = imp.state.swap(Arc::new(ServiceImplState { value: Arc::clone(&val), typed_key }));
        let updated = ServiceSlot { imp: Arc::clone(&imp), value: val, check };
        let old_named = Some(ex.clone());
        (BucketOp::Set(named_key, updated.clone()), Ok((imp, old, updated, old_named)))
      })?;
      let old_typed = old.typed_key.filter(|&old_tid| Some(old_tid) != typed_key).and_then(|old_tid| inner.slots.remove_typed_if_id(old_tid, realm, imp.id));
      let prev_typed = typed_key.and_then(|tid| inner.slots.insert_typed(tid, realm, updated));
      (old, old_named, old_typed, prev_typed)
    };
    inner.notify_service_change(&self.0, name, name_id, realm, true);
    Ok(())
  }
  pub fn set<S: Service>(&self, value: Arc<S>) -> Result<(), AccessError> {
    self.set_inner(S::NAME, Some(TypeId::of::<S>()), value, Some(typed_check::<S>))
  }
  pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<(), CoreError> {
    let name = name.into();
    let val: AnyArc = value;
    match self.set_inner(&name, None, Arc::clone(&val), None) {
      Ok(()) => Ok(()),
      Err(err) if err.kind == AccessErrorKind::CannotSetWithoutProvide => match self.provide_inner(Cow::Owned(name.clone()), None, Arc::clone(&val), None) {
        Ok(_) => Ok(()),
        Err(provide_err) if matches!(provide_err.kind(), CoreErrorKind::Access(a) if a.kind == AccessErrorKind::AlreadyRegistered) => self.set_inner(&name, None, val, None).map_err(CoreError::from),
        Err(provide_err) => Err(provide_err),
      },
      Err(err) => Err(err.into()),
    }
  }
  fn provide_inner(&self, name: Cow<'static, str>, typed_key: Option<TypeId>, value: AnyArc, check: Option<ValueCheckFn>) -> Result<Disposable, CoreError> {
    let inner = Arc::clone(self.inner());
    let (owner, realm, name_id) = (self.0.clone(), self.0.realm_id(&name), inner.interner.intern(name.clone()));
    if !owner.fiber().is_root() {
      owner.root().components().validate_provide(&owner, &name)?;
    }
    let imp = ServiceImpl::new(name.clone(), name_id, typed_key, Arc::clone(&value), owner.clone(), realm);
    let (slot, owner_e, label) = (ServiceSlot { imp: Arc::clone(&imp), value, check }, owner.clone(), name.clone());
    owner.fiber().effect_in_context(
      &owner,
      move || {
        let _old_typed = {
          let _g = lock(&inner.slots_write);
          let named_key = (name_id, realm);
          let existing =
            inner.slots.named.try_update_key(&named_key, |cur| if let Some(ex) = cur { (BucketOp::Keep, Some(Arc::clone(&ex.imp))) } else { (BucketOp::Set(named_key, slot.clone()), None) });
          if let Some(ex_imp) = existing {
            let contended = (ex_imp.ctx.fiber().id() != owner_e.fiber().id() && !owner_e.fiber().is_root()).then(|| {
              let f = owner_e.fiber();
              lock(&inner.contenders).entry(named_key).or_default().insert(f.id(), (Arc::downgrade(&f.inner), owner_e.generation()));
              (f, named_key)
            });
            drop(_g);
            if let Some((f, key)) = contended
              && !f.record_contended(key)
            {
              inner.unregister_contenders(f.id(), &[key]);
            }
            return Err(AccessError::already_registered(name.as_ref(), &ex_imp.ctx.fiber().name()).into());
          }
          typed_key.and_then(|tid| inner.slots.insert_typed(tid, realm, slot))
        };
        owner_e.fiber().add_provision(Arc::clone(&imp));
        inner.notify_service_change(&owner_e, &name, name_id, realm, false);
        let (inner_d, imp_d) = (Arc::clone(&inner), Arc::clone(&imp));
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            if inner_d.unregister_impl(&imp_d) && imp_d.has_dependents() {
              imp_d.wait_until_released().await;
            }
            inner_d.wake_contenders_if_vacant(imp_d.name_id, imp_d.isolate);
            Ok(())
          })
        }))
      },
      Some(label.as_ref()),
    )
  }
}

// --- Components, dependency graph, and registry ---

static NEXT_COMPONENT_ID: AtomicU64 = AtomicU64::new(1);

macro_rules! sync_event_key {
  ($($name:ident => $str_name:literal, $payload:ty);+ $(;)?) => {
    $(pub struct $name; impl EventKey for $name { const NAME: &'static str = $str_name; type Mode = SyncMode; type Payload = $payload; type Output = (); })+
  };
}

#[derive(Clone)]
pub struct FiberErrorReport {
  pub fiber: Fiber,
  pub error: CoreError,
}

sync_event_key! {
  ReplaceEvent => "replace", Fiber;
  ErrorEvent => "error", FiberErrorReport;
}

#[derive(Clone)]
struct InjectEntry {
  required: bool,
  metadata: Option<AnyArc>,
}

#[derive(Clone, Default)]
pub struct Inject {
  entries: FastHashMap<String, InjectEntry>,
}
impl Inject {
  pub fn empty() -> Self {
    Self::default()
  }
  pub fn from_names<I: IntoIterator<Item = S>, S: Into<String>>(names: I) -> Self {
    Self { entries: names.into_iter().map(|n| (n.into(), InjectEntry { required: true, metadata: None })).collect() }
  }
  fn insert(mut self, name: String, required: bool, metadata: Option<AnyArc>) -> Self {
    self.entries.insert(name, InjectEntry { required, metadata });
    self
  }
  pub fn require<S: Service>(self) -> Self {
    self.insert(S::NAME.to_owned(), true, None)
  }
  pub fn with<S: Service>(self, metadata: S::Metadata) -> Self {
    self.insert(S::NAME.to_owned(), true, Some(Arc::new(metadata)))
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
  pub fn optional_name(self, name: impl Into<String>) -> Self {
    self.insert(name.into(), false, None)
  }
  pub fn contains(&self, name: &str) -> bool {
    self.entries.contains_key(name)
  }
  fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }
  fn has_required(&self) -> bool {
    self.entries.values().any(|e| e.required)
  }
  fn keys(&self) -> impl Iterator<Item = &str> {
    self.entries.keys().map(String::as_str)
  }
  fn requirement(&self, name: &str) -> Option<bool> {
    self.entries.get(name).map(|e| e.required)
  }
  fn sorted_keys(&self, filter: impl Fn(&InjectEntry) -> bool) -> Vec<String> {
    let mut v: Vec<_> = self.entries.iter().filter(|(_, e)| filter(e)).map(|(k, _)| k.clone()).collect();
    v.sort();
    v
  }
  pub fn names(&self) -> Vec<String> {
    self.sorted_keys(|_| true)
  }
  fn required_names(&self) -> Vec<String> {
    self.sorted_keys(|e| e.required)
  }
  fn optional_names(&self) -> Vec<String> {
    self.sorted_keys(|e| !e.required)
  }
  fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
    self.entries.get(name)?.metadata.as_ref()?.downcast_ref::<M>().cloned()
  }
}
macro_rules! impl_inject_from {
  ($($ty:ty),+ $(,)?) => { $(impl From<$ty> for Inject { fn from(n: $ty) -> Self { Self::from_names(n) } })+ };
}
impl_inject_from!(Vec<String>, Vec<&str>);
impl<const N: usize> From<[&str; N]> for Inject {
  fn from(n: [&str; N]) -> Self {
    Self::from_names(n)
  }
}
impl From<&[&str]> for Inject {
  fn from(n: &[&str]) -> Self {
    Self::from_names(n.iter().copied())
  }
}

type ExecutorFn = Arc<dyn Fn(Context, AnyArc) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync>;
struct OverrideSpec<'a> {
  name: String,
  ctx: Context,
  inject: &'a Inject,
  provide: Vec<(String, RealmId)>,
}

#[derive(Default)]
struct ProviderIndex {
  by_service: FastHashMap<String, FastHashMap<u64, u32>>,
  fibers: FastHashMap<u64, Weak<FiberInner>>,
}
impl ProviderIndex {
  fn add_provider(&mut self, fiber: &Fiber, service: &str) {
    let fid = fiber.id();
    *self.by_service.entry(service.to_owned()).or_default().entry(fid).or_insert(0) += 1;
    self.fibers.entry(fid).or_insert_with(|| Arc::downgrade(&fiber.inner));
  }
  fn remove_provider(&mut self, fiber_id: u64, service: &str) {
    if let Some(bucket) = self.by_service.get_mut(service) {
      if let Some(c) = bucket.get_mut(&fiber_id) {
        *c -= 1;
        if *c == 0 {
          bucket.remove(&fiber_id);
        }
      }
      if bucket.is_empty() {
        self.by_service.remove(service);
      }
    }
  }
}

fn downcast_cfg<C: Any + Send + Sync + 'static>(name: &str, cfg: AnyArc) -> Result<Arc<C>, CoreError> {
  cfg.downcast::<C>().map_err(|_| CoreError::custom(format!("component `{name}` config type mismatch, expected `{}`", type_name::<C>())))
}

fn declared_provisions(ctx: &Context, provide: &[String]) -> Vec<(String, RealmId)> {
  provide.iter().map(|n| (n.clone(), ctx.realm_id(n))).collect()
}

#[allow(clippy::too_many_arguments)]
fn cycle_dfs_indexed(
  registry: &ComponentRegistryInner, cur_id: u64, start_id: u64, overrides: &FastHashMap<u64, OverrideSpec<'_>>, overlay_providers: &FastHashMap<String, Vec<u64>>,
  live_fibers: &mut FastHashMap<u64, Fiber>, path: &mut Vec<u64>, visited: &mut HashSet<u64>,
) -> Option<Vec<String>> {
  let (ctx, req_deps) = if let Some(ov) = overrides.get(&cur_id) {
    (ov.ctx.clone(), ov.inject.required_names())
  } else {
    let f = live_fibers.get(&cur_id)?;
    (f.ctx(), read(&f.inner.data).inject.required_names())
  };
  for dep in req_deps {
    let realm = ctx.realm_id(&dep);
    let mut next_ids: Vec<u64> = overlay_providers.get(&dep).into_iter().flatten().copied().filter(|oid| overrides[oid].provide.iter().any(|(p, r)| p == &dep && *r == realm)).collect();
    for fiber in registry.indexed_providers_for(&dep, overrides) {
      if fiber.provides_in_realm(&dep, realm) {
        let fid = fiber.id();
        live_fibers.entry(fid).or_insert(fiber);
        next_ids.push(fid);
      }
    }
    if next_ids.len() > 1 {
      next_ids.sort_unstable();
      next_ids.dedup();
    }
    for next_id in next_ids {
      if next_id == start_id {
        return Some(path.iter().copied().chain([start_id]).map(|fid| overrides.get(&fid).map(|o| o.name.clone()).unwrap_or_else(|| live_fibers[&fid].name())).collect());
      }
      if visited.insert(next_id) {
        path.push(next_id);
        if let Some(c) = cycle_dfs_indexed(registry, next_id, start_id, overrides, overlay_providers, live_fibers, path, visited) {
          return Some(c);
        }
        path.pop();
      }
    }
  }
  None
}

type UnwrapPayloadFn = fn(&AnyArc) -> Option<AnyArc>;
#[derive(Clone, Copy, Debug)]
struct ConfigContract {
  contract_id: TypeId,
  payload_type: TypeId,
  expected_name: &'static str,
  unwrap_payload: UnwrapPayloadFn,
}

#[derive(Clone)]
pub struct Component {
  id: u64,
  name: Option<String>,
  inject: Inject,
  provide: Vec<String>,
  executor: ExecutorFn,
  config_contract: Option<ConfigContract>,
}
impl Component {
  pub fn from_executor(executor: ExecutorFn) -> Self {
    Self { id: NEXT_COMPONENT_ID.fetch_add(1, Ordering::Relaxed), name: None, inject: Inject::empty(), provide: Vec::new(), executor, config_contract: None }
  }
  pub fn new<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, _| {
      let f = Arc::clone(&f);
      Box::pin(async move { f(ctx) })
    }))
  }
  pub fn with_config<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, cfg| {
      let f = Arc::clone(&f);
      Box::pin(async move {
        let cfg = downcast_cfg::<C>(&ctx.fiber().name(), cfg)?;
        f(ctx, cfg)
      })
    }))
  }
  pub fn with_config_async<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync + 'static>(f: F) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, cfg| {
      let f = Arc::clone(&f);
      Box::pin(async move {
        let cfg = downcast_cfg::<C>(&ctx.fiber().name(), cfg)?;
        f(ctx, cfg).await
      })
    }))
  }
  pub fn id(&self) -> u64 {
    self.id
  }
  pub fn name(&self) -> Option<&str> {
    self.name.as_deref()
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
  pub fn with_provide<I: IntoIterator<Item = S>, S: Into<String>>(mut self, provide: I) -> Self {
    self.provide = provide.into_iter().map(Into::into).collect();
    self
  }
}

pub struct ComponentRuntime {
  id: u64,
  name: Option<String>,
  provide: Vec<String>,
  provide_set: FastHashSet<String>,
  executor: ExecutorFn,
  config_contract: Option<ConfigContract>,
  fibers: RwLock<(Chain<Fiber>, FastHashMap<u64, Key>)>,
}
impl ComponentRuntime {
  fn from_component(c: &Component) -> Arc<Self> {
    Arc::new(Self {
      id: c.id,
      name: c.name.clone(),
      provide_set: c.provide.iter().cloned().collect(),
      provide: c.provide.clone(),
      executor: Arc::clone(&c.executor),
      config_contract: c.config_contract,
      fibers: RwLock::new((Chain::new(), FastHashMap::default())),
    })
  }
  pub fn contract_id(&self) -> Option<TypeId> {
    self.config_contract.map(|c| c.contract_id)
  }
  pub fn fibers(&self) -> Vec<Fiber> {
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
  fn validate_and_unwrap_config(&self, fiber_name: &str, config: AnyArc) -> Result<AnyArc, CoreError> {
    let Some(c) = self.config_contract else {
      return Ok(config);
    };
    let mismatch = || CoreError::custom(format!("component `{fiber_name}` config type mismatch, expected `{}`", c.expected_name));
    if config.as_ref().type_id() != c.payload_type {
      return Err(mismatch());
    }
    (c.unwrap_payload)(&config).ok_or_else(mismatch)
  }
}

struct ComponentRegistryInner {
  runtimes: RwLock<FastHashMap<u64, Arc<ComponentRuntime>>>,
  aliases: RwLock<FastHashMap<u64, Component>>,
  providers: RwLock<ProviderIndex>,
  events: Arc<EventBus>,
}
impl ComponentRegistryInner {
  fn new() -> Self {
    Self { runtimes: RwLock::new(FastHashMap::default()), aliases: RwLock::new(FastHashMap::default()), providers: RwLock::new(ProviderIndex::default()), events: Arc::new(EventBus::new()) }
  }
  fn replace_declared_providers(&self, fiber: &Fiber, old_provides: &[String], new_provides: &[String]) {
    if old_provides == new_provides {
      return;
    }
    let (mut idx, fid) = (write(&self.providers), fiber.id());
    old_provides.iter().for_each(|svc| idx.remove_provider(fid, svc));
    new_provides.iter().for_each(|svc| idx.add_provider(fiber, svc));
  }
  fn indexed_providers_for(&self, service: &str, overrides: &FastHashMap<u64, OverrideSpec<'_>>) -> Vec<Fiber> {
    let idx = read(&self.providers);
    idx.by_service.get(service).into_iter().flat_map(|b| b.keys()).filter(|fid| !overrides.contains_key(fid)).filter_map(|fid| idx.fibers.get(fid)?.upgrade().map(|inner| Fiber { inner })).collect()
  }
  fn get_or_insert_runtime(&self, c: &Component) -> Arc<ComponentRuntime> {
    Arc::clone(write(&self.runtimes).entry(c.id).or_insert_with(|| ComponentRuntime::from_component(c)))
  }
  fn record_disposed(&self, fiber_id: u64, declared_provides: &[String], rt_id: Option<u64>) {
    if let Some(id) = rt_id {
      let mut rts = write(&self.runtimes);
      if rts.get(&id).is_some_and(|r| read(&r.fibers).0.is_empty()) {
        rts.remove(&id);
      }
    }
    let mut idx = write(&self.providers);
    declared_provides.iter().for_each(|svc| idx.remove_provider(fiber_id, svc));
    idx.fibers.remove(&fiber_id);
  }
  fn detect_cycle_for(&self, id: u64, name: &str, ctx: &Context, inject: &Inject, provide: &[(String, RealmId)]) -> Result<(), FiberError> {
    if !inject.has_required() || provide.is_empty() {
      return Ok(());
    }
    let mut overlay: FastHashMap<String, Vec<u64>> = FastHashMap::default();
    for (svc, _) in provide {
      let ids = overlay.entry(svc.clone()).or_default();
      if !ids.contains(&id) {
        ids.push(id);
      }
    }
    let mut overrides = FastHashMap::default();
    overrides.insert(id, OverrideSpec { name: name.to_owned(), ctx: ctx.clone(), inject, provide: provide.to_vec() });
    if let Some(cycle) = cycle_dfs_indexed(self, id, id, &overrides, &overlay, &mut FastHashMap::default(), &mut vec![id], &mut HashSet::from([id])) {
      Err(FiberError::circular_dependency(Some(name.to_owned()), cycle))
    } else {
      Ok(())
    }
  }
}

#[derive(Clone)]
pub struct ComponentRegistry(Context);
impl ComponentRegistry {
  #[inline]
  fn inner(&self) -> &ComponentRegistryInner {
    &self.0.inner.root.components
  }
  pub fn on_replace<F: Fn(&Fiber) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.events().on::<ReplaceEvent, _>(l, EventOptions::default())
  }
  pub fn on_error<F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.events().on::<ErrorEvent, _>(l, EventOptions::default())
  }
  pub fn events(&self) -> EventEmitter {
    EventEmitter::new(self.0.clone(), Arc::clone(&self.inner().events))
  }
  pub fn get(&self, c: &Component) -> Option<Arc<ComponentRuntime>> {
    read(&self.inner().runtimes).get(&c.id).cloned()
  }
  pub fn has(&self, c: &Component) -> bool {
    read(&self.inner().runtimes).contains_key(&c.id)
  }
  pub fn len(&self) -> usize {
    read(&self.inner().runtimes).len()
  }
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
  #[doc(hidden)]
  pub fn subscriber_bucket_count(&self) -> usize {
    self.0.inner.root.services.watcher_bucket_count()
  }
  #[doc(hidden)]
  pub fn provider_bucket_count(&self) -> usize {
    read(&self.inner().providers).by_service.len()
  }
  #[doc(hidden)]
  pub fn contender_bucket_count(&self) -> usize {
    self.0.inner.root.services.contender_bucket_count()
  }
  pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
    self.use_component_with(component, Arc::new(()), FiberOptions::default())
  }
  pub fn use_plugin<P: Plugin>(&self, plugin: P, config: P::Config, options: FiberOptions) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
    admit_plugin(&self.0, plugin, config, options)
  }
  pub fn use_plugin_default<P: Plugin>(&self, plugin: P, config: P::Config) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
    self.use_plugin(plugin, config, FiberOptions::default())
  }
  pub fn inject<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(&self, deps: impl Into<Inject>, cb: F) -> Result<Fiber, CoreError> {
    self.use_component(Component::new(cb).with_inject(deps))
  }
  pub fn replace(&self, old: &Component, new_comp: Component) -> Vec<Fiber> {
    self.try_replace(old, new_comp).unwrap_or_default()
  }
  pub fn try_replace(&self, old: &Component, new_comp: Component) -> Result<Vec<Fiber>, CoreError> {
    self.try_replace_batch([(old.clone(), new_comp)])
  }
  fn validate_provide(&self, owner: &Context, name: &str) -> Result<(), CoreError> {
    let fiber = owner.fiber();
    if let Some(rt) = fiber.runtime()
      && !rt.provide_set.is_empty()
      && !rt.provide_set.contains(name)
    {
      return Err(CoreError::custom(format!("component `{}` attempted to provide undeclared service `{name}`", fiber.name())));
    }
    if !fiber.has_required_inject() {
      return Ok(());
    }
    let mut provs = fiber.live_provisions();
    if let Some(rt) = fiber.runtime() {
      provs.extend(declared_provisions(&fiber.ctx(), &rt.provide));
    }
    provs.push((name.to_owned(), owner.realm_id(name)));
    self.inner().detect_cycle_for(fiber.id(), &fiber.name(), &fiber.ctx(), &fiber.inject(), &provs)?;
    Ok(())
  }
  pub fn use_component_with(&self, mut component: Component, config: AnyArc, options: FiberOptions) -> Result<Fiber, CoreError> {
    {
      let aliases = read(&self.inner().aliases);
      for _ in 0..32 {
        match aliases.get(&component.id) {
          Some(next) => component = next.clone(),
          None => break,
        }
      }
    }
    let owner = self.0.use_site();
    owner.fiber().assert_running_generation(owner.generation())?;
    if component.inject.has_required() && !component.provide.is_empty() {
      let name = component.name.clone().unwrap_or_else(|| format!("component#{}", component.id));
      self.inner().detect_cycle_for(0, &name, &owner, &component.inject, &declared_provisions(&owner, &component.provide))?;
    }
    let runtime = self.inner().get_or_insert_runtime(&component);
    let fiber = Fiber::new_child(owner.clone(), runtime.clone(), config, component.inject, options);
    runtime.add_fiber(fiber.clone());
    let f_disp = fiber.clone();
    let parent_disp = match owner.fiber().effect_in_context(
      &owner,
      move || {
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            f_disp.mark_disposed_and_cleanup().await;
            Ok(())
          })
        }))
      },
      Some("fiber"),
    ) {
      Ok(d) => d,
      Err(e) => {
        runtime.remove_fiber(fiber.id());
        return Err(e);
      }
    };
    fiber.set_parent_disposer(parent_disp);
    if !runtime.provide.is_empty() {
      let mut idx = write(&self.inner().providers);
      runtime.provide.iter().for_each(|svc| idx.add_provider(&fiber, svc));
    }
    fiber.init_dep_watchers();
    let root = owner.root_state_arc();
    if root.observers.has_observers() {
      root.observers.emit(RuntimeObservation::FiberAdmitted { fiber_id: fiber.id(), parent_id: owner.fiber().id(), name: fiber.name() });
    }
    fiber.trigger_reevaluate();
    Ok(fiber)
  }
  pub fn try_replace_batch<I: IntoIterator<Item = (Component, Component)>>(&self, replacements: I) -> Result<Vec<Fiber>, CoreError> {
    let pairs: Vec<_> = replacements.into_iter().collect();
    let (mut overrides, mut overlay, mut replaced_ids) = (FastHashMap::<u64, OverrideSpec<'_>>::default(), FastHashMap::<String, Vec<u64>>::default(), Vec::<u64>::new());
    for (old, new_c) in &pairs {
      let Some(old_rt) = read(&self.inner().runtimes).get(&old.id).cloned() else {
        continue;
      };
      let inherit_live = new_c.provide.is_empty() && old_rt.provide.is_empty();
      for f in old_rt.fibers() {
        let (fid, fctx) = (f.id(), f.ctx());
        let provide = if inherit_live { f.live_provisions() } else { declared_provisions(&fctx, &new_c.provide) };
        for (svc, _) in &provide {
          let ids = overlay.entry(svc.clone()).or_default();
          if !ids.contains(&fid) {
            ids.push(fid);
          }
        }
        overrides.insert(fid, OverrideSpec { name: new_c.name.clone().unwrap_or_else(|| f.name()), ctx: fctx, inject: &new_c.inject, provide });
        replaced_ids.push(fid);
      }
    }
    replaced_ids.sort_unstable();
    for start_id in replaced_ids {
      let spec = &overrides[&start_id];
      if spec.inject.has_required()
        && !spec.provide.is_empty()
        && let Some(cycle) = cycle_dfs_indexed(self.inner(), start_id, start_id, &overrides, &overlay, &mut FastHashMap::default(), &mut vec![start_id], &mut HashSet::from([start_id]))
      {
        return Err(FiberError::circular_dependency(Some(spec.name.clone()), cycle).into());
      }
    }
    let mut updated = Vec::new();
    for (old, new_comp) in pairs {
      write(&self.inner().aliases).insert(old.id, new_comp.clone());
      let Some(old_rt) = self.get(&old) else {
        continue;
      };
      let new_rt = self.inner().get_or_insert_runtime(&new_comp);
      for fiber in old_rt.fibers() {
        fiber.replace_runtime(Arc::clone(&new_rt), new_comp.inject.clone());
        updated.push(fiber);
      }
    }
    Ok(updated)
  }
}

// --- Lifecycle fibers ---

static NEXT_FIBER_ID: AtomicU64 = AtomicU64::new(1);

pub struct FiberUpdateEvent;
impl EventKey for FiberUpdateEvent {
  const NAME: &'static str = "update";
  type Mode = AsyncCascadeMode;
  type Payload = AnyArc;
  type Output = ();
}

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
  fn from_u8(v: u8) -> Self {
    match v {
      0 => Self::Pending,
      1 => Self::Loading,
      2 => Self::Active,
      3 => Self::Failed,
      4 => Self::Disposed,
      5 => Self::Unloading,
      _ => Self::Updating,
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeObservation {
  FiberAdmitted { fiber_id: u64, parent_id: u64, name: String },
  FiberStateChanged { fiber_id: u64, name: String, previous: FiberState, current: FiberState },
  FiberRemoved { fiber_id: u64, name: String },
}

pub struct UpdateNext<T: Send + Sync + 'static> {
  cell: Option<Arc<Mutex<AnyArc>>>,
  next: Arc<dyn Fn() -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>,
  _marker: PhantomData<fn(T)>,
}
impl<T: Send + Sync + 'static> UpdateNext<T> {
  pub async fn call(&self, input: T) -> Result<(), CoreError> {
    self.call_arc(Arc::new(input)).await
  }
  pub async fn call_arc(&self, input: Arc<T>) -> Result<(), CoreError> {
    self.commit_arc(input);
    (self.next)().await
  }
  pub async fn pass(&self) -> Result<(), CoreError> {
    (self.next)().await
  }
  pub fn commit(&self, input: T) {
    self.commit_arc(Arc::new(input));
  }
  pub fn commit_arc(&self, input: Arc<T>) {
    if let Some(cell) = &self.cell {
      *lock(cell) = input;
    }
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

struct PendingUpdate {
  config: AnyArc,
  reply: WaitSender<Result<(), CoreError>>,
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
  dep_seq: u64,
  retry_on_failure_gen: Option<u64>,
  missing: usize,
  dep_states: FastHashMap<String, bool>,
  config: Option<AnyArc>,
  inject: Inject,
  runtime: Option<Arc<ComponentRuntime>>,
  parent_disposer: Option<Disposable>,
  ctx: Option<Context>,
  signal: Option<AbortSignal>,
  tasks_cancel: Option<AbortSignal>,
  failure: Option<CoreError>,
  disposables: Chain<Arc<EffectEntry>>,
  provisions: FastHashMap<(u64, RealmId), Arc<ServiceImpl>>,
  dependencies: FastHashMap<(u64, RealmId), Arc<ServiceImpl>>,
  optional_ids: Vec<(String, Option<u64>)>,
  contended: Vec<(u64, RealmId)>,
  pending_update: Option<PendingUpdate>,
}
impl FiberData {
  fn is_running(&self) -> bool {
    !self.disposed && matches!(self.state, FiberState::Loading | FiberState::Active | FiberState::Updating)
  }
}

struct FiberLiveness(AtomicU8);
impl FiberLiveness {
  const DISPOSED_BIT: u8 = 0x80;
  const STATE_MASK: u8 = 0x7f;
  #[inline]
  fn state(&self) -> FiberState {
    FiberState::from_u8(self.0.load(Ordering::Acquire) & Self::STATE_MASK)
  }
  #[inline]
  fn set_state(&self, state: FiberState) {
    let _ = self.0.try_update(Ordering::Release, Ordering::Relaxed, |cur| Some((cur & Self::DISPOSED_BIT) | (state as u8)));
  }
  #[inline]
  fn is_disposed(&self) -> bool {
    (self.0.load(Ordering::Acquire) & Self::DISPOSED_BIT) != 0
  }
  #[inline]
  fn is_running_or_unloading(&self) -> bool {
    let raw = self.0.load(Ordering::Acquire);
    let state = FiberState::from_u8(raw & Self::STATE_MASK);
    ((raw & Self::DISPOSED_BIT) == 0 && matches!(state, FiberState::Loading | FiberState::Active | FiberState::Updating)) || state == FiberState::Unloading
  }
}

struct FiberInner {
  id: u64,
  is_root: bool,
  root: Arc<RootState>,
  parent: Option<Context>,
  ancestor_ids: Arc<[u64]>,
  options: FiberOptions,
  events: OnceLock<Arc<EventBus>>,
  tasks: WorkCounter,
  liveness: FiberLiveness,
  settle_waiters: Waiters,
  active_update: Mutex<Option<Arc<Mutex<AnyArc>>>>,
  service_cache: ArcSwap<FiberServiceCache>,
  data: RwLock<FiberData>,
}
impl FiberInner {
  fn remove_disposable(&self, key: Key, id: u64) {
    let mut d = write(&self.data);
    if d.disposables.get(key).is_some_and(|e| e.id == id) {
      d.disposables.remove(key);
    }
  }
}

#[derive(Clone)]
pub struct Fiber {
  inner: Arc<FiberInner>,
}
impl fmt::Debug for Fiber {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Fiber").field("id", &self.id()).field("name", &self.name()).field("state", &self.state()).finish()
  }
}
impl PartialEq for Fiber {
  fn eq(&self, other: &Self) -> bool {
    self.inner.id == other.inner.id
  }
}
impl Eq for Fiber {}

impl Fiber {
  fn build(id: u64, is_root: bool, root: Arc<RootState>, parent: Option<Context>, options: FiberOptions, data: FiberData) -> Self {
    let ancestor_ids: Arc<[u64]> = match &parent {
      Some(p) => {
        let pa = &p.fiber().inner.ancestor_ids;
        let mut ids = Vec::with_capacity(pa.len() + 1);
        ids.extend_from_slice(pa);
        ids.push(id);
        ids.into()
      }
      None => Arc::from([id]),
    };
    let st = data.state as u8;
    Self {
      inner: Arc::new(FiberInner {
        id,
        is_root,
        root,
        parent,
        ancestor_ids,
        options,
        events: OnceLock::new(),
        tasks: WorkCounter::new(),
        liveness: FiberLiveness(AtomicU8::new(st)),
        settle_waiters: Waiters::new(),
        active_update: Mutex::new(None),
        service_cache: ArcSwap::from_pointee(FiberServiceCache::default()),
        data: RwLock::new(data),
      }),
    }
  }
  #[inline]
  fn cached_admission_active(&self, admission_epoch: u64, key: AdmissionKey) -> Option<bool> {
    let cache = self.inner.service_cache.load();
    (cache.admission_epoch == admission_epoch).then(|| cache.entries.with_get(&key, |entry| entry.is_active(self))).flatten()
  }
  #[inline]
  fn cached_named_admission(&self, admission_epoch: u64, key: (u64, u64)) -> Option<(Option<Fiber>, bool)> {
    let cache = self.inner.service_cache.load();
    if cache.admission_epoch != admission_epoch || self.inner.liveness.is_disposed() {
      return None;
    }
    cache
      .entries
      .with_get(&AdmissionKey::Named(key.0, key.1), |entry| {
        if entry.ancestor.as_ref().is_some_and(|a| a.inner.liveness.is_disposed()) {
          return None;
        }
        Some((Some(entry.ancestor.clone().unwrap_or_else(|| self.clone())), entry.optional))
      })
      .flatten()
  }
  fn invalidate_service_cache(&self) {
    let cur = self.inner.service_cache.load();
    if !cur.entries.is_empty() {
      self.inner.service_cache.store(Arc::new(FiberServiceCache::default()));
    }
  }
  fn new_root(root: Arc<RootState>) -> Self {
    Self::build(0, true, root, None, FiberOptions::default(), FiberData { state: FiberState::Active, generation: 1, config: Some(Arc::new(())), ..FiberData::default() })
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
    if self.inner.is_root { "root".to_owned() } else { read(&self.inner.data).runtime.as_ref().and_then(|r| r.name.clone()).unwrap_or_else(|| format!("fiber#{}", self.inner.id)) }
  }
  #[inline]
  pub fn parent(&self) -> Option<Context> {
    self.inner.parent.clone()
  }
  #[inline]
  fn parent_ref(&self) -> Option<&Context> {
    self.inner.parent.as_ref()
  }
  #[inline]
  fn isolate_version(&self, name: &str) -> u64 {
    self.inner.parent.as_ref().map_or(0, |p| p.isolate_version(name))
  }
  fn runtime(&self) -> Option<Arc<ComponentRuntime>> {
    read(&self.inner.data).runtime.clone()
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
  fn has_required_inject(&self) -> bool {
    read(&self.inner.data).inject.has_required()
  }
  #[inline]
  pub fn state(&self) -> FiberState {
    self.inner.liveness.state()
  }
  pub fn generation(&self) -> u64 {
    read(&self.inner.data).generation
  }
  #[inline]
  fn is_running_or_unloading(&self) -> bool {
    self.inner.liveness.is_running_or_unloading()
  }
  pub fn is_ready(&self) -> bool {
    self.state() == FiberState::Active
  }
  pub fn ctx(&self) -> Context {
    let d = read(&self.inner.data);
    d.ctx.clone().unwrap_or_else(|| self.inner.parent.as_ref().map_or_else(|| Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone()), |p| p.child_for_fiber(self.clone(), d.generation)))
  }
  pub fn events(&self) -> EventEmitter {
    EventEmitter::new(self.ctx(), Arc::clone(self.inner.events.get_or_init(|| Arc::new(EventBus::new()))))
  }
  fn emit_state_change(&self, prev: Option<FiberState>, current: FiberState) {
    if let Some(previous) = prev
      && self.inner.root.observers.has_observers()
    {
      self.inner.root.observers.emit(RuntimeObservation::FiberStateChanged { fiber_id: self.id(), name: self.name(), previous, current });
    }
  }
  fn set_state(&self, new_state: FiberState) {
    let prev = self.transition_state_locked(&mut write(&self.inner.data), new_state);
    self.emit_state_change(prev, new_state);
  }
  fn notify_driver(&self, spawn: bool) {
    if spawn {
      let f = self.clone();
      self.inner.root.runtime.spawn_driver(Box::pin(async move { f.drive().await }));
    }
  }
  async fn wait_disposed(&self) {
    self.inner.root.runtime.wait_until(&self.inner.settle_waiters, || self.state() == FiberState::Disposed).await;
  }
  pub fn signal(&self) -> AbortSignal {
    let mut d = write(&self.inner.data);
    if !d.is_running() { AbortSignal::already_aborted() } else { d.signal.get_or_insert_with(AbortSignal::new).clone() }
  }
  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.effect_in_context(&self.ctx(), setup, label)
  }
  pub fn leak(&self, disposable: &Disposable) {
    disposable.entry.detach_from_owner();
  }
  fn live_provisions(&self) -> Vec<(String, RealmId)> {
    read(&self.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.isolate)).collect()
  }
  fn bound_dependency(&self, name: &str, realm: RealmId) -> Option<Arc<ServiceImpl>> {
    let nid = self.inner.root.services.lookup_name_id(name)?;
    read(&self.inner.data).dependencies.get(&(nid, realm)).cloned()
  }
  fn set_parent_disposer(&self, d: Disposable) {
    write(&self.inner.data).parent_disposer = Some(d);
  }
  fn inject_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
    read(&self.inner.data).inject.get_metadata::<M>(name)
  }
  fn has_provision_in_realm(&self, name: &str, realm: RealmId) -> bool {
    self.inner.root.services.lookup_name_id(name).is_some_and(|nid| read(&self.inner.data).provisions.contains_key(&(nid, realm)))
  }
  fn timeout_err(&self, phase: &str, d: Duration) -> CoreError {
    FiberError::timeout_with_details(Some(self.name()), phase, u64::try_from(d.as_millis()).unwrap_or(u64::MAX), None).into()
  }
  fn resolved_timeout(&self, is_apply: bool) -> Option<Duration> {
    let cfg = read(&self.inner.root.timeouts);
    if is_apply { self.inner.options.apply_timeout.or(cfg.apply_timeout) } else { self.inner.options.dispose_timeout.or(cfg.dispose_timeout) }
  }
  fn annotate_err(&self, err: CoreError) -> CoreError {
    match err.kind() {
      CoreErrorKind::Custom(m) if !m.contains(" (at ") => CoreError::custom(format!("{m} (at {})", self.name())),
      _ => err,
    }
  }
  fn attach_disposable_locked(&self, d: &mut FiberData, gen_id: u64, entry: &Arc<EffectEntry>) -> bool {
    if d.is_running() && (self.is_root() || d.generation == gen_id) {
      entry.set_owner_key(d.disposables.push_back(Arc::clone(entry)));
      true
    } else {
      false
    }
  }
  async fn unload_and_cleanup(&self) -> Result<(), CoreError> {
    self.set_state(FiberState::Unloading);
    self.cleanup_effects_and_deps().await
  }
  fn post_update_outcome(&self) -> Result<(), CoreError> {
    let d = read(&self.inner.data);
    if d.disposed {
      Err(FiberError::new(FiberErrorCode::Disposed).into())
    } else if let Some(err) = &d.failure {
      Err(err.clone())
    } else {
      Ok(())
    }
  }
  fn cache_admission(&self, ctx: &Context, admission_epoch: u64, key: AdmissionKey, adm_fiber: Option<Fiber>, optional: bool) {
    if ctx.root_admission_epoch() != admission_epoch || self.inner.liveness.is_disposed() || adm_fiber.as_ref().is_some_and(|f| f.inner.liveness.is_disposed()) {
      return;
    }
    let entry = CachedAdmission { optional, ancestor: adm_fiber.filter(|f| f.id() != self.id()) };
    loop {
      if self.inner.liveness.is_disposed() {
        return;
      }
      let cur = self.inner.service_cache.load();
      if cur.admission_epoch == admission_epoch {
        cur.entries.insert(key, entry);
        return;
      }
      if cur.admission_epoch > admission_epoch {
        return;
      }
      let fresh = Arc::new(FiberServiceCache { admission_epoch, entries: BucketMap::default() });
      let prev = self.inner.service_cache.compare_and_swap(&cur, Arc::clone(&fresh));
      if Arc::ptr_eq(&prev, &cur) {
        fresh.entries.insert(key, entry);
        return;
      }
    }
  }
  fn new_child(parent: Context, runtime: Arc<ComponentRuntime>, config: AnyArc, inject: Inject, options: FiberOptions) -> Self {
    let f = Self::build(
      NEXT_FIBER_ID.fetch_add(1, Ordering::Relaxed),
      false,
      parent.root_state_arc(),
      Some(parent.clone()),
      options,
      FiberData { state: FiberState::Pending, config: Some(config), inject, runtime: Some(runtime), ..FiberData::default() },
    );
    write(&f.inner.data).ctx = Some(parent.child_for_fiber(f.clone(), 0));
    f
  }
  fn provides_in_realm(&self, name: &str, realm: RealmId) -> bool {
    let name_id = self.inner.root.services.lookup_name_id(name);
    let ctx = {
      let d = read(&self.inner.data);
      if name_id.is_some_and(|nid| d.provisions.contains_key(&(nid, realm))) {
        return true;
      }
      if !d.runtime.as_ref().is_some_and(|rt| rt.provide_set.contains(name)) {
        return false;
      }
      d.ctx.clone()
    };
    ctx.unwrap_or_else(|| self.ctx()).realm_id(name) == realm
  }
  fn transition_state_locked(&self, d: &mut FiberData, new_state: FiberState) -> Option<FiberState> {
    (d.state != new_state).then(|| {
      let prev = std::mem::replace(&mut d.state, new_state);
      self.inner.liveness.set_state(new_state);
      prev
    })
  }
  fn poke_locked(&self, d: &mut FiberData) -> bool {
    d.requested += 1;
    if !std::mem::replace(&mut d.driver_active, true) {
      self.inner.root.runtime.work.enter();
      true
    } else {
      false
    }
  }
  #[inline]
  fn is_ancestor_of(&self, other: &Fiber) -> bool {
    let d = self.inner.ancestor_ids.len();
    Arc::ptr_eq(&self.inner.root, &other.inner.root) && d <= other.inner.ancestor_ids.len() && other.inner.ancestor_ids[d - 1] == self.inner.id
  }
  fn init_dep_watchers(&self) {
    let inject = {
      let mut d = write(&self.inner.data);
      if d.inject.is_empty() {
        d.dep_states.clear();
        d.missing = 0;
        return;
      }
      let reqs = d.inject.required_names();
      d.dep_states = reqs.into_iter().map(|dep| (dep, false)).collect();
      d.missing = d.dep_states.len();
      d.inject.clone()
    };
    let base = self.ctx();
    self.inner.root.services.register_watchers(self, &base, &inject);
    self.recompute_dep_states(&base, &inject);
  }
  fn recompute_dep_states(&self, base: &Context, inject: &Inject) {
    let reqs = inject.required_names();
    loop {
      let seq = {
        let d = read(&self.inner.data);
        if d.disposed {
          return;
        }
        d.dep_seq
      };
      let (mut dep_states, mut missing) = (FastHashMap::default(), 0usize);
      for dep in &reqs {
        let met = self.inner.root.services.resolve_impl(base, dep).is_some();
        if !met {
          missing += 1;
        }
        dep_states.insert(dep.clone(), met);
      }
      let mut d = write(&self.inner.data);
      if d.disposed || d.dep_seq == seq {
        if !d.disposed {
          (d.dep_states, d.missing) = (dep_states, missing);
        }
        return;
      }
    }
  }
  fn on_slot_changed(&self, name: &str, available: bool, force_reeval: bool) {
    if self.inner.is_root {
      return;
    }
    let wake = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.dep_seq = d.dep_seq.wrapping_add(1);
      let should_poke = if let Some(met) = d.dep_states.get_mut(name) {
        if *met != available {
          *met = available;
          d.missing = if available { d.missing.saturating_sub(1) } else { d.missing + 1 };
          d.live || d.missing == 0
        } else {
          (force_reeval || d.live) && d.missing == 0
        }
      } else {
        true
      };
      should_poke.then(|| {
        d.needs_reeval = true;
        self.poke_locked(&mut d)
      })
    };
    if let Some(spawn) = wake {
      self.notify_driver(spawn);
    }
  }
  pub async fn settle(&self) -> FiberSnapshot {
    self.inner.root.runtime.drain_deferred();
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
      .wait_until(&self.inner.settle_waiters, || {
        let d = read(&self.inner.data);
        (d.observed >= target && !d.driver_active) || d.state == FiberState::Disposed
      })
      .await;
    self.snapshot()
  }
  pub fn on_update<F: Fn(AnyArc, Arc<dyn Fn() -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync + 'static>(
    &self, l: F,
  ) -> Result<Disposable, CoreError> {
    let inner = Arc::clone(&self.inner);
    self
      .events()
      .on_cascade_async::<FiberUpdateEvent, _>(move |p, next| l(lock(&inner.active_update).as_ref().map(|c| Arc::clone(&*lock(c))).unwrap_or_else(|| Arc::clone(&*p)), next), EventOptions::default())
  }
  pub fn on_update_typed<T: Any + Send + Sync + 'static, F: Fn(Arc<T>, UpdateNext<T>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, listener: F,
  ) -> Result<Disposable, CoreError> {
    let (inner, listener) = (Arc::clone(&self.inner), Arc::new(listener));
    self.events().on_cascade_async::<FiberUpdateEvent, _>(
      move |p, next| {
        let cell = lock(&inner.active_update).clone();
        let (raw, listener) = (cell.as_ref().map(|c| Arc::clone(&*lock(c))).unwrap_or_else(|| Arc::clone(&*p)), Arc::clone(&listener));
        Box::pin(async move {
          let typed = raw.downcast::<T>().map_err(|_| CoreError::custom(format!("update hook type mismatch: expected `{}`", type_name::<T>())))?;
          listener(typed, UpdateNext { cell, next, _marker: PhantomData }).await
        })
      },
      EventOptions::default(),
    )
  }
  pub fn on_update_typed_sync<T: Any + Send + Sync + 'static, F: Fn(Arc<T>) -> Result<Option<T>, CoreError> + Send + Sync + 'static>(&self, listener: F) -> Result<Disposable, CoreError> {
    let listener = Arc::new(listener);
    self.on_update_typed::<T, _, _>(move |input, next| {
      let listener = Arc::clone(&listener);
      async move {
        if let Some(t) = listener(input)? {
          next.call(t).await?;
        }
        Ok(())
      }
    })
  }
  fn add_provision(&self, imp: Arc<ServiceImpl>) {
    let name = imp.name.clone();
    let inserted = write(&self.inner.data).provisions.insert((imp.name_id, imp.isolate), imp).is_none();
    if inserted {
      self.inner.root.admission_epoch.fetch_add(1, Ordering::Release);
      if !self.is_root() {
        write(&self.inner.root.components.providers).add_provider(self, &name);
      }
    }
  }
  fn remove_provision(&self, imp: &ServiceImpl) {
    let removed = {
      let mut d = write(&self.inner.data);
      let key = (imp.name_id, imp.isolate);
      if d.provisions.get(&key).is_some_and(|cur| cur.id == imp.id) {
        d.provisions.remove(&key);
        true
      } else {
        false
      }
    };
    if removed {
      self.inner.root.admission_epoch.fetch_add(1, Ordering::Release);
      if !self.is_root() {
        write(&self.inner.root.components.providers).remove_provider(self.id(), &imp.name);
      }
    }
  }
  fn assert_running_generation(&self, generation: u64) -> Result<(), FiberError> {
    let d = read(&self.inner.data);
    if d.disposed {
      Err(FiberError::new(FiberErrorCode::Disposed))
    } else if !d.is_running() {
      Err(FiberError::new(FiberErrorCode::NotRunning))
    } else if !self.is_root() && d.generation != generation {
      Err(FiberError::stale_context(d.generation, generation))
    } else {
      Ok(())
    }
  }
  pub fn snapshot(&self) -> FiberSnapshot {
    let (state, reason) = {
      let d = read(&self.inner.data);
      (d.state, d.failure.as_ref().map(ToString::to_string))
    };
    match state {
      FiberState::Pending => {
        let base = self.ctx();
        let mut missing: Vec<String> = read(&self.inner.data).inject.required_names().into_iter().filter(|d| self.inner.root.services.resolve_impl(&base, d).is_none()).collect();
        missing.sort();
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
  fn report_error(&self, err: CoreError) {
    let err = self.annotate_err(err);
    let emitter = EventEmitter::new(self.ctx(), Arc::clone(&self.inner.root.components.events));
    if emitter.has_hooks(ErrorEvent::NAME) {
      if let Err(le) = emitter.emit::<ErrorEvent>(&FiberErrorReport { fiber: self.clone(), error: err.clone() }) {
        eprintln!("[cordis] error in {} (fiber #{}): {err} (on_error listener failed: {le})", self.name(), self.id());
      }
    } else {
      eprintln!("[cordis] error in {} (fiber #{}): {err}", self.name(), self.id());
    }
  }
  fn trigger_reevaluate(&self) {
    if self.inner.is_root {
      return;
    }
    let spawn = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.needs_reeval = true;
      self.poke_locked(&mut d)
    };
    self.notify_driver(spawn);
  }
  fn replace_runtime(&self, runtime: Arc<ComponentRuntime>, inject: Inject) {
    let base = self.ctx();
    let (disposed, old_rt, old_inject) = {
      let mut d = write(&self.inner.data);
      (d.disposed, d.runtime.replace(Arc::clone(&runtime)), std::mem::replace(&mut d.inject, inject))
    };
    if let Some(ref old) = old_rt
      && old.id != runtime.id
    {
      old.remove_fiber(self.id());
      if !disposed {
        runtime.add_fiber(self.clone());
      }
    }
    if !self.is_root() && !disposed {
      self.inner.root.admission_epoch.fetch_add(1, Ordering::Release);
      self.inner.root.components.replace_declared_providers(self, old_rt.as_ref().map(|r| r.provide.as_slice()).unwrap_or(&[]), &runtime.provide);
      let new_inject = self.inject();
      self.inner.root.services.update_watchers(self, &base, &old_inject, &new_inject);
      self.recompute_dep_states(&base, &new_inject);
    }
    let _ = EventEmitter::new(base, Arc::clone(&self.inner.root.components.events)).emit::<ReplaceEvent>(self);
    let _ = self.restart();
  }
  fn effect_in_context<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, ctx: &Context, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.assert_running_generation(ctx.generation())?;
    let entry = EffectEntry::from_output(catch_sync(label.unwrap_or("effect"), setup)?, label, Some(Arc::downgrade(&self.inner)));
    let stale_gen = {
      let mut d = write(&self.inner.data);
      (!self.attach_disposable_locked(&mut d, ctx.generation(), &entry)).then_some(d.generation)
    };
    if let Some(cur) = stale_gen {
      if entry.has_async_disposer() {
        let fiber = self.clone();
        self.inner.root.runtime.spawn(Box::pin(async move {
          if let Err(e) = entry.dispose_async().await {
            fiber.report_error(e);
          }
        }));
      } else if let Err(e) = entry.dispose_sync_only() {
        self.report_error(e);
      }
      return Err(FiberError::stale_context(cur, ctx.generation()).into());
    }
    Ok(Disposable { entry })
  }
  pub fn dispose(&self) -> BoxFuture<'static, Result<(), CoreError>> {
    let fiber = self.clone();
    Box::pin(async move {
      if fiber.is_root() {
        fiber.restart()?;
        if !fiber.inner.root.active_apply.contains_descendant_of(&fiber) {
          fiber.settle().await;
        }
        return Ok(());
      }
      if let Some(d) = write(&fiber.inner.data).parent_disposer.take() {
        d.entry.detach_from_owner();
      }
      fiber.mark_disposed_and_cleanup().await;
      if fiber.state() != FiberState::Disposed && !fiber.inner.root.active_apply.contains_descendant_of(&fiber) {
        fiber.wait_disposed().await;
      }
      Ok(())
    })
  }
  pub fn restart(&self) -> Result<(), FiberError> {
    let spawn = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return Err(FiberError::new(FiberErrorCode::Disposed));
      }
      (d.failure, d.needs_restart, d.needs_reeval) = (None, true, true);
      self.poke_locked(&mut d)
    };
    self.notify_driver(spawn);
    Ok(())
  }
  fn record_contended(&self, key: (u64, RealmId)) -> bool {
    let mut d = write(&self.inner.data);
    if d.disposed {
      return false;
    }
    if !d.contended.contains(&key) {
      d.contended.push(key);
    }
    true
  }
  fn wake_as_contender(&self, generation: u64) {
    let spawn = {
      let mut d = write(&self.inner.data);
      if d.disposed || d.generation != generation {
        return;
      }
      match d.state {
        FiberState::Failed => {
          (d.failure, d.retry_on_failure_gen, d.needs_restart, d.needs_reeval) = (None, None, true, true);
          Some(self.poke_locked(&mut d))
        }
        FiberState::Loading => {
          d.retry_on_failure_gen = Some(generation);
          None
        }
        _ => None,
      }
    };
    if let Some(spawn) = spawn {
      self.notify_driver(spawn);
    }
  }
  pub fn update(&self, config: AnyArc) -> BoxFuture<'static, Result<(), CoreError>> {
    let (tx, mut rx) = wait_channel();
    let (spawn, superseded) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return Box::pin(async { Err(FiberError::new(FiberErrorCode::Disposed).into()) });
      }
      let config = if let Some(rt) = &d.runtime {
        let name = rt.name.clone().unwrap_or_else(|| format!("fiber#{}", self.inner.id));
        match rt.validate_and_unwrap_config(&name, config) {
          Ok(u) => u,
          Err(err) => return Box::pin(async move { Err(err) }),
        }
      } else {
        config
      };
      let superseded = d.pending_update.replace(PendingUpdate { config, reply: tx });
      (self.poke_locked(&mut d), superseded)
    };
    if let Some(prev) = superseded {
      prev.reply.send(Err(CoreError::custom("update superseded before it was accepted")));
    }
    self.notify_driver(spawn);
    let root = Arc::clone(&self.inner.root);
    Box::pin(async move {
      root.runtime.drain_deferred();
      futures_util::future::poll_fn(move |cx| {
        root.runtime.poll_deferred(cx);
        Pin::new(&mut rx).poll(cx)
      })
      .await
      .unwrap_or_else(|_| Err(FiberError::new(FiberErrorCode::Disposed).into()))
    })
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
      self.inner.tasks.enter();
      d.tasks_cancel.get_or_insert_with(AbortSignal::new).clone()
    };
    let fiber = self.clone();
    self.inner.root.runtime.spawn(Box::pin(async move {
      let _g = DropGuard(Some(move || fiber.inner.tasks.exit()));
      let _ = futures_util::future::select(fut, cancel.aborted()).await;
    }));
  }
  pub fn task<T: Send + 'static, Fut: Future<Output = T> + Send + 'static>(&self, fut: Fut) -> Result<BoxFuture<'static, T>, FiberError> {
    {
      let d = read(&self.inner.data);
      if d.disposed || d.state == FiberState::Disposed {
        return Err(FiberError::new(FiberErrorCode::Disposed));
      } else if !d.is_running() {
        return Err(FiberError::new(FiberErrorCode::NotRunning));
      }
      self.inner.tasks.enter();
    }
    let fiber = self.clone();
    let guard = DropGuard(Some(move || fiber.inner.tasks.exit()));
    Ok(Box::pin(async move {
      let _g = guard;
      fut.await
    }))
  }
  fn record_failure(&self, err: CoreError) {
    let err = self.annotate_err(err);
    let (retry_spawn, prev_state) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      if d.retry_on_failure_gen.take() == Some(d.generation) {
        (d.failure, d.needs_restart, d.needs_reeval) = (None, true, true);
        (Some(self.poke_locked(&mut d)), None)
      } else {
        d.failure = Some(err.clone());
        (None, self.transition_state_locked(&mut d, FiberState::Failed))
      }
    };
    self.emit_state_change(prev_state, FiberState::Failed);
    if let Some(spawn) = retry_spawn {
      self.notify_driver(spawn);
    } else {
      self.report_error(err);
    }
  }
  fn complete_disposed(&self) {
    let (name, base, declared) = (self.name(), self.ctx(), self.runtime().map(|r| r.provide.clone()).unwrap_or_default());
    let (prev_state, rt_id, old_inject, contended, pending_update) = {
      let mut d = write(&self.inner.data);
      let prev_state = self.transition_state_locked(&mut d, FiberState::Disposed);
      (d.live, d.needs_reeval, d.needs_restart, d.retry_on_failure_gen, d.observed) = (false, false, false, None, d.requested);
      let pending_update = d.pending_update.take();
      let contended = std::mem::take(&mut d.contended);
      let (rt_id, old_inject) = if !self.is_root() {
        (d.config, d.ctx, d.failure, d.missing) = (None, None, None, 0);
        d.dep_states.clear();
        let old_inject = std::mem::take(&mut d.inject);
        let rt_id = d.runtime.take().map(|r| {
          r.remove_fiber(self.id());
          r.id
        });
        (rt_id, Some(old_inject))
      } else {
        (None, None)
      };
      (prev_state, rt_id, old_inject, contended, pending_update)
    };
    self.invalidate_service_cache();
    self.inner.settle_waiters.wake_all();
    drop(pending_update);
    if let Some(previous) = prev_state
      && self.inner.root.observers.has_observers()
    {
      self.inner.root.observers.emit(RuntimeObservation::FiberStateChanged { fiber_id: self.id(), name: name.clone(), previous, current: FiberState::Disposed });
    }
    if !self.is_root() {
      if let Some(ref inj) = old_inject {
        self.inner.root.services.unregister_watchers(self.id(), &base, inj);
      }
      self.inner.root.services.unregister_contenders(self.id(), &contended);
      self.inner.root.components.record_disposed(self.id(), &declared, rt_id);
      if self.inner.root.observers.has_observers() {
        self.inner.root.observers.emit(RuntimeObservation::FiberRemoved { fiber_id: self.id(), name });
      }
    }
  }
  async fn dispose_effect_entry(&self, entry: Arc<EffectEntry>, get_deadline: impl FnOnce() -> Deadline) -> Option<CoreError> {
    if !entry.has_async_disposer() {
      if let Err(e) = entry.dispose_sync_only() {
        self.report_error(e);
      }
      return None;
    }
    match run_before(get_deadline(), entry.dispose_async()).await {
      Ok(Ok(())) => None,
      Ok(Err(e)) => {
        self.report_error(e);
        None
      }
      Err(d) => Some(self.timeout_err("dispose", d)),
    }
  }
  async fn cleanup_effects_and_deps(&self) -> Result<(), CoreError> {
    let (signal, tasks_cancel, mut disposables, provisions) = {
      let mut d = write(&self.inner.data);
      (d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.provisions))
    };
    self.invalidate_service_cache();
    if !provisions.is_empty() {
      self.inner.root.admission_epoch.fetch_add(1, Ordering::Release);
      if !self.is_root() {
        let mut idx = write(&self.inner.root.components.providers);
        provisions.values().for_each(|imp| idx.remove_provider(self.id(), &imp.name));
      }
    }
    if let Some(sig) = signal {
      sig.trigger();
    }
    let (mut deadline, mut timeout_err): (Option<Deadline>, Option<CoreError>) = (None, None);
    let mut get_deadline = || *deadline.get_or_insert_with(|| start_deadline(self.resolved_timeout(false)));
    if !self.inner.tasks.is_idle()
      && let Err(d) = run_before(get_deadline(), self.inner.tasks.wait_idle_with(|cx| self.inner.root.runtime.poll_deferred(cx))).await
    {
      if let Some(cancel) = tasks_cancel {
        cancel.trigger();
      }
      timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
    }
    provisions.values().for_each(|imp| _ = self.inner.root.services.unregister_impl(imp));
    for imp in provisions.values() {
      if imp.has_dependents()
        && let Err(d) = run_before(get_deadline(), imp.wait_until_released()).await
      {
        timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
        break;
      }
    }
    while let Some(entry) = disposables.pop_back() {
      if let Some(err) = self.dispose_effect_entry(entry, &mut get_deadline).await {
        timeout_err.get_or_insert(err);
      }
    }
    let deps = {
      let mut d = write(&self.inner.data);
      d.live = false;
      d.optional_ids.clear();
      std::mem::take(&mut d.dependencies)
    };
    deps.into_values().for_each(|dep| _ = dep.remove_dependent(self.id()));
    provisions.values().for_each(|imp| self.inner.root.services.wake_contenders_if_vacant(imp.name_id, imp.isolate));
    timeout_err.map_or(Ok(()), Err)
  }
  pub async fn await_active(&self) -> Result<(), CoreError> {
    match self.settle().await {
      FiberSnapshot::Active => Ok(()),
      FiberSnapshot::Failed { reason } => Err(read(&self.inner.data).failure.clone().unwrap_or_else(|| CoreError::custom(reason))),
      FiberSnapshot::Pending { missing } => Err(CoreError::from(FiberError::pending(missing))),
      FiberSnapshot::Disposed => Err(FiberError::new(FiberErrorCode::Disposed).into()),
      _ => Err(FiberError::new(FiberErrorCode::NotRunning).into()),
    }
  }
  async fn mark_disposed_and_cleanup(&self) {
    let in_apply = self.inner.root.active_apply.contains_descendant_of(self);
    let (inline, spawn, signal) = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return;
      }
      if !std::mem::replace(&mut d.disposed, true) {
        self.inner.liveness.0.fetch_or(FiberLiveness::DISPOSED_BIT, Ordering::Release);
        let signal = d.signal.take();
        if !in_apply && !d.driver_active {
          d.driver_active = true;
          d.requested += 1;
          (d.needs_restart, d.needs_reeval) = (false, false);
          self.inner.root.runtime.work.enter();
          (true, false, signal)
        } else {
          (false, self.poke_locked(&mut d), signal)
        }
      } else {
        (false, false, None)
      }
    };
    if let Some(sig) = signal {
      sig.trigger();
    }
    if inline {
      let mut guard = DropGuard(Some(|| self.notify_driver(true)));
      if let Err(e) = self.unload_and_cleanup().await {
        self.report_error(e);
      }
      self.complete_disposed();
      {
        let mut d = write(&self.inner.data);
        if std::mem::replace(&mut d.driver_active, false) {
          self.inner.root.runtime.work.exit();
        }
        d.observed = d.requested;
        guard.0 = None;
      }
      self.inner.settle_waiters.wake_all();
      return;
    }
    self.notify_driver(spawn);
    if !in_apply {
      self.wait_disposed().await;
    }
  }
  fn decide_step(&self, d: &FiberData, after_update: bool) -> Step {
    if self.is_root() {
      return if d.needs_restart {
        Step::Stop
      } else if !after_update && d.pending_update.is_some() {
        Step::Consider
      } else {
        Step::Rest
      };
    }
    if d.disposed {
      return if d.state == FiberState::Disposed { Step::End } else { Step::Stop };
    }
    if d.needs_restart {
      return Step::Stop;
    }
    if !after_update && d.pending_update.is_some() {
      return Step::Consider;
    }
    if d.failure.is_some() {
      return Step::Rest;
    }
    if d.live {
      return if d.missing > 0 {
        Step::Stop
      } else if d.needs_reeval {
        Step::Check
      } else {
        Step::Rest
      };
    }
    if d.missing > 0 || (after_update && !d.needs_reeval) { Step::Rest } else { Step::Start }
  }
  async fn drive(&self) {
    loop {
      let (step, prev_pending, wake_settle) = {
        let mut d = write(&self.inner.data);
        let step = self.decide_step(&d, false);
        let prev_pending =
          if matches!(step, Step::Rest) && !self.is_root() && !d.live && d.failure.is_none() && d.missing > 0 { self.transition_state_locked(&mut d, FiberState::Pending) } else { None };
        let wake_settle = matches!(step, Step::Rest | Step::End);
        if wake_settle {
          if std::mem::replace(&mut d.driver_active, false) {
            self.inner.root.runtime.work.exit();
          }
          d.observed = d.requested;
        }
        (step, prev_pending, wake_settle)
      };
      self.emit_state_change(prev_pending, FiberState::Pending);
      if wake_settle {
        self.inner.settle_waiters.wake_all();
      }
      match step {
        Step::Check => self.step_check().await,
        Step::Start => self.step_start().await,
        Step::Stop => self.step_stop().await,
        Step::Consider => self.step_consider().await,
        Step::Rest | Step::End => return,
      }
    }
  }
  async fn step_stop(&self) {
    if self.is_root() {
      write(&self.inner.data).needs_restart = false;
      if let Err(e) = self.cleanup_effects_and_deps().await {
        self.report_error(e);
      }
      write(&self.inner.data).generation += 1;
      return;
    }
    let (disposed, was_restart) = {
      let mut d = write(&self.inner.data);
      let w = std::mem::replace(&mut d.needs_restart, false);
      d.needs_reeval = false;
      (d.disposed, w)
    };
    let res = self.unload_and_cleanup().await;
    if disposed || read(&self.inner.data).disposed {
      if let Err(e) = res {
        self.report_error(e);
      }
      self.complete_disposed();
    } else if let Err(e) = res {
      if was_restart {
        self.record_failure(e);
      } else {
        self.report_error(e);
        self.set_state(FiberState::Pending);
      }
    } else {
      self.set_state(FiberState::Pending);
    }
  }
  async fn step_check(&self) {
    let base = self.ctx();
    let (reqs, opts) = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      (d.inject.required_names(), d.inject.optional_names())
    };
    let Some(res) = reqs.iter().map(|dep| self.inner.root.services.resolve_impl(&base, dep)).collect::<Option<Vec<_>>>() else {
      if let Err(e) = self.unload_and_cleanup().await {
        self.report_error(e);
      }
      if !read(&self.inner.data).disposed {
        self.set_state(FiberState::Pending);
      }
      return;
    };
    let opt_resolved: Vec<_> = opts.into_iter().map(|dep| (dep.clone(), self.inner.root.services.resolve_impl(&base, &dep))).collect();
    let opt_ids: Vec<_> = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id))).collect();
    let changed = {
      let d = read(&self.inner.data);
      res.iter().any(|r| d.dependencies.get(&(r.name_id, r.isolate)).is_none_or(|cur| cur.id != r.id)) || d.optional_ids != opt_ids
    };
    if changed {
      if let Err(e) = self.unload_and_cleanup().await {
        self.record_failure(e);
      } else if !read(&self.inner.data).disposed {
        self.set_state(FiberState::Pending);
      }
    } else {
      let keep: HashSet<u64> = res.iter().map(|i| i.id).chain(opt_resolved.iter().filter_map(|(_, o)| o.as_ref().map(|i| i.id))).collect();
      let dropped: Vec<_> = {
        let mut d = write(&self.inner.data);
        let mut out = Vec::new();
        d.dependencies.retain(|_, imp| {
          if keep.contains(&imp.id) {
            true
          } else {
            out.push(Arc::clone(imp));
            false
          }
        });
        out
      };
      dropped.into_iter().for_each(|dep| _ = dep.remove_dependent(self.id()));
      if self.state() == FiberState::Loading && !read(&self.inner.data).disposed {
        self.set_state(FiberState::Active);
      }
    }
  }
  async fn step_start(&self) {
    let base = self.ctx();
    let (reqs, opts, seq) = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      (d.inject.required_names(), d.inject.optional_names(), d.dep_seq)
    };
    let (mut resolved, mut states, mut missing) = (Vec::with_capacity(reqs.len()), Vec::with_capacity(reqs.len()), 0usize);
    for dep in reqs {
      if let Some(imp) = self.inner.root.services.resolve_impl(&base, &dep) {
        states.push((dep, true));
        resolved.push(imp);
      } else {
        states.push((dep, false));
        missing += 1;
      }
    }
    {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      } else if d.dep_seq == seq {
        d.dep_states.extend(states);
        d.missing = missing;
      }
    }
    if missing > 0 {
      self.set_state(FiberState::Pending);
      return;
    }
    let opt_resolved: Vec<_> = opts.into_iter().map(|dep| (dep.clone(), self.inner.root.services.resolve_impl(&base, &dep))).collect();
    self.run_apply(resolved, opt_resolved).await;
  }
  async fn step_consider(&self) {
    let Some(upd) = write(&self.inner.data).pending_update.take() else {
      return;
    };
    let mut res = self.run_update(Arc::clone(&upd.config)).await;
    self.drain_after_update().await;
    if res.is_ok() {
      res = self.post_update_outcome();
    }
    upd.reply.send(res);
  }
  async fn drain_after_update(&self) {
    loop {
      let step = {
        let mut d = write(&self.inner.data);
        if self.is_root() {
          d.needs_reeval = false;
        }
        self.decide_step(&d, true)
      };
      match step {
        Step::Stop => self.step_stop().await,
        Step::Check => self.step_check().await,
        Step::Start => self.step_start().await,
        _ => return,
      }
    }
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
    {
      let mut d = write(&self.inner.data);
      if !d.disposed && d.failure.is_none() {
        d.needs_reeval = true;
      }
    }
    self.drain_after_update().await;
    self.post_update_outcome()
  }
  async fn run_apply(&self, mut resolved: Vec<Arc<ServiceImpl>>, opt_resolved: Vec<(String, Option<Arc<ServiceImpl>>)>) {
    let (run_ctx, config, runtime, stale_contended) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      (d.generation, d.live) = (d.generation + 1, true);
      let run_ctx = self.inner.parent.as_ref().map_or_else(|| Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone()), |p| p.child_for_fiber(self.clone(), d.generation));
      (d.ctx, d.signal, d.failure, d.retry_on_failure_gen) = (Some(run_ctx.clone()), None, None, None);
      let stale_contended = std::mem::take(&mut d.contended);
      d.optional_ids = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id))).collect();
      resolved.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
      d.dependencies.clear();
      for dep in resolved {
        dep.add_dependent(self.clone());
        d.dependencies.insert((dep.name_id, dep.isolate), dep);
      }
      (run_ctx, d.config.clone().unwrap_or_else(|| Arc::new(())), d.runtime.clone(), stale_contended)
    };
    self.inner.root.services.unregister_contenders(self.id(), &stale_contended);
    self.set_state(FiberState::Loading);
    let Some(rt) = runtime else {
      self.set_state(FiberState::Active);
      return;
    };
    let exec = Arc::clone(&rt.executor);
    let res = self
      .inner
      .root
      .active_apply
      .scope(self, run_before(start_deadline(self.resolved_timeout(true)), catch_async_res("component apply", || exec(run_ctx.clone(), config))))
      .await
      .unwrap_or_else(|d| Err(self.timeout_err("apply", d)));
    match res {
      Ok(output) => {
        if !matches!(output, EffectOutput::None) {
          let entry = EffectEntry::from_output(output, Some("component"), Some(Arc::downgrade(&self.inner)));
          if !self.attach_disposable_locked(&mut write(&self.inner.data), run_ctx.generation(), &entry) {
            if let Some(err) = self.dispose_effect_entry(entry, || start_deadline(self.resolved_timeout(false))).await {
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
          let services = &self.inner.root.services;
          let d = read(&self.inner.data);
          rt.provide
            .iter()
            .filter(|p| !services.lookup_name_id(p).is_some_and(|nid| d.provisions.contains_key(&(nid, run_ctx.realm_id(p))) || d.provisions.keys().any(|&(k, _)| k == nid)))
            .cloned()
            .collect()
        };
        if !missing_provs.is_empty() {
          let _ = self.cleanup_effects_and_deps().await;
          self.record_failure(CoreError::custom(format!("component `{}` did not provide declared service(s): {}", self.name(), missing_provs.join(", "))));
          return;
        }
        let (prev, stale_contended) = {
          let mut d = write(&self.inner.data);
          d.retry_on_failure_gen = None;
          let stale_contended = std::mem::take(&mut d.contended);
          let prev = if !d.disposed && !d.needs_restart { self.transition_state_locked(&mut d, FiberState::Active) } else { None };
          (prev, stale_contended)
        };
        self.inner.root.services.unregister_contenders(self.id(), &stale_contended);
        self.emit_state_change(prev, FiberState::Active);
      }
      Err(err) => {
        if !read(&self.inner.data).disposed {
          let _ = self.cleanup_effects_and_deps().await;
          self.record_failure(err);
        }
      }
    }
  }
  async fn run_update(&self, to_commit: AnyArc) -> Result<(), CoreError> {
    if read(&self.inner.data).disposed {
      return Err(FiberError::new(FiberErrorCode::Disposed).into());
    }
    if self.state() == FiberState::Active && self.inner.events.get().is_some_and(|bus| bus.listener_count_of::<FiberUpdateEvent>() > 0) {
      self.set_state(FiberState::Updating);
      let payload_cell = Arc::new(Mutex::new(Arc::clone(&to_commit)));
      *lock(&self.inner.active_update) = Some(Arc::clone(&payload_cell));
      let inner = Arc::clone(&self.inner);
      let _guard = DropGuard(Some(move || *lock(&inner.active_update) = None));
      let (f_in, cell_in, restarted) = (self.clone(), Arc::clone(&payload_cell), Arc::new(AtomicBool::new(false)));
      let r_in = Arc::clone(&restarted);
      let res = self
        .inner
        .root
        .active_apply
        .scope(
          self,
          self.events().cascade_async::<FiberUpdateEvent, _>(Arc::new(to_commit), move || {
            let (f_in, cell_in, r_in) = (f_in.clone(), Arc::clone(&cell_in), Arc::clone(&r_in));
            Box::pin(async move {
              r_in.store(true, Ordering::SeqCst);
              write(&f_in.inner.data).config = Some(Arc::clone(&*lock(&cell_in)));
              f_in.execute_update_restart().await
            })
          }),
        )
        .await;
      if !restarted.load(Ordering::SeqCst) {
        let committed = Arc::clone(&*lock(&payload_cell));
        let prev = {
          let mut d = write(&self.inner.data);
          if res.is_ok() {
            d.config = Some(committed);
          }
          if !d.disposed && d.state == FiberState::Updating { self.transition_state_locked(&mut d, FiberState::Active) } else { None }
        };
        self.emit_state_change(prev, FiberState::Active);
      }
      res?;
    } else {
      write(&self.inner.data).config = Some(to_commit);
      self.execute_update_restart().await?;
    }
    Ok(())
  }
}

// --- Typed plugins ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginError<E> {
  Prepare(E),
  Core(CoreError),
}
impl<E: fmt::Display> fmt::Display for PluginError<E> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Prepare(e) => fmt::Display::fmt(e, f),
      Self::Core(e) => fmt::Display::fmt(e, f),
    }
  }
}
impl<E: std::error::Error + 'static> std::error::Error for PluginError<E> {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    match self {
      Self::Prepare(e) => Some(e),
      Self::Core(e) => Some(e),
    }
  }
}
impl<E> From<CoreError> for PluginError<E> {
  fn from(err: CoreError) -> Self {
    Self::Core(err)
  }
}

pub trait Plugin: Send + Sync + 'static {
  type Config;
  type Input: Send + Sync + 'static;
  type PrepareError: std::error::Error;
  type ApplyError: std::error::Error;
  fn name(&self) -> Cow<'_, str> {
    Cow::Borrowed(type_name::<Self>())
  }
  fn inject(&self) -> Inject {
    Inject::empty()
  }
  fn provide(&self) -> Vec<String> {
    Vec::new()
  }
  fn prepare(&self, config: Self::Config) -> Result<Self::Input, Self::PrepareError>;
  fn apply(&self, ctx: Context, input: &Self::Input) -> impl Future<Output = Result<EffectOutput, Self::ApplyError>> + Send;
}

struct SealedInput<P: Plugin>(TypeId, Arc<P::Input>);
impl<P: Plugin> SealedInput<P> {
  fn unwrap_any(payload: &AnyArc) -> Option<AnyArc> {
    let sealed = payload.downcast_ref::<Self>()?;
    (sealed.0 == TypeId::of::<P>()).then(|| Arc::clone(&sealed.1) as AnyArc)
  }
}

pub struct PluginFiber<P: Plugin> {
  fiber: Fiber,
  plugin: Arc<P>,
}
impl<P: Plugin> Clone for PluginFiber<P> {
  fn clone(&self) -> Self {
    Self { fiber: self.fiber.clone(), plugin: Arc::clone(&self.plugin) }
  }
}
impl<P: Plugin> fmt::Debug for PluginFiber<P> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PluginFiber").field("fiber", &self.fiber).field("plugin_type", &type_name::<P>()).finish()
  }
}
impl<P: Plugin> PartialEq for PluginFiber<P> {
  fn eq(&self, other: &Self) -> bool {
    self.fiber == other.fiber
  }
}
impl<P: Plugin> Eq for PluginFiber<P> {}
impl<P: Plugin> Deref for PluginFiber<P> {
  type Target = Fiber;
  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.fiber
  }
}
impl<P: Plugin> PluginFiber<P> {
  #[inline]
  pub fn fiber(&self) -> &Fiber {
    &self.fiber
  }
  #[inline]
  pub fn plugin(&self) -> &P {
    &self.plugin
  }
  #[inline]
  pub fn contract_id(&self) -> TypeId {
    TypeId::of::<P>()
  }
  #[inline]
  pub fn input(&self) -> Option<Arc<P::Input>> {
    self.fiber.config_as::<P::Input>()
  }
  pub fn on_update<F: Fn(Arc<P::Input>, UpdateNext<P::Input>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, l: F,
  ) -> Result<Disposable, CoreError> {
    self.fiber.on_update_typed::<P::Input, F, Fut>(l)
  }
  pub fn on_update_sync<F: Fn(Arc<P::Input>) -> Result<Option<P::Input>, CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.fiber.on_update_typed_sync::<P::Input, F>(l)
  }
  /// ```compile_fail
  /// use cordis_core::{Context, EffectOutput, Plugin};
  /// struct Demo;
  /// impl Plugin for Demo {
  ///   type Config = u16; type Input = u16; type PrepareError = std::io::Error; type ApplyError = std::io::Error;
  ///   fn prepare(&self, c: u16) -> Result<u16, std::io::Error> { Ok(c) }
  ///   async fn apply(&self, _: Context, _: &u16) -> Result<EffectOutput, std::io::Error> { Ok(EffectOutput::None) }
  /// }
  /// let _ = Context::new().use_plugin_default(Demo, "wrong-type");
  /// ```
  pub async fn update(&self, config: P::Config) -> Result<(), PluginError<P::PrepareError>> {
    let input = self.plugin.prepare(config).map_err(PluginError::Prepare)?;
    self.fiber.update(Arc::new(SealedInput::<P>(TypeId::of::<P>(), Arc::new(input)))).await.map_err(PluginError::Core)
  }
}

fn admit_plugin<P: Plugin>(ctx: &Context, plugin: P, config: P::Config, options: FiberOptions) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
  let input = Arc::new(plugin.prepare(config).map_err(PluginError::Prepare)?);
  let plugin_arc = Arc::new(plugin);
  let exec_plugin = Arc::clone(&plugin_arc);
  let mut component = Component::from_executor(Arc::new(move |apply_ctx, cfg| {
    let plugin = Arc::clone(&exec_plugin);
    Box::pin(async move {
      let input = cfg.downcast::<P::Input>().map_err(|_| CoreError::custom(format!("plugin `{}` config contract mismatch, expected `{}`", apply_ctx.fiber().name(), type_name::<P::Input>())))?;
      plugin.apply(apply_ctx, input.as_ref()).await.map_err(|err| CoreError::custom(err.to_string()))
    })
  }))
  .with_name(plugin_arc.name().into_owned())
  .with_inject(plugin_arc.inject())
  .with_provide(plugin_arc.provide());
  component.config_contract =
    Some(ConfigContract { contract_id: TypeId::of::<P>(), payload_type: TypeId::of::<SealedInput<P>>(), expected_name: type_name::<P::Input>(), unwrap_payload: SealedInput::<P>::unwrap_any });
  let fiber = ctx.components().use_component_with(component, input, options).map_err(PluginError::Core)?;
  Ok(PluginFiber { fiber, plugin: plugin_arc })
}

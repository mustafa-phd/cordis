//! Typed, scoped event bus supporting sync, async, bail, cascade, and raw modes.

use crate::catch_async_res;
use crate::chain::{Chain, Key};
use crate::context::Context;
use crate::effect::{Disposable, EffectEntry, EffectOutput};
use crate::error::{AggregateError, CoreError};
use crate::fast_hash::FastHashMap;
use crate::lock::lock;
use arc_swap::{ArcSwap, ArcSwapOption};
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, join_all, ready};
#[cfg(feature = "raw-events")]
use serde::{Serialize, de::DeserializeOwned};
use std::any::{Any, TypeId};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scope {
  path: Arc<[u64]>,
}

impl Default for Scope {
  fn default() -> Self {
    Self::root()
  }
}

impl Scope {
  pub fn root() -> Self {
    Self { path: Arc::from([]) }
  }

  pub fn child(&self) -> Self {
    let mut next = Vec::with_capacity(self.path.len() + 1);
    next.extend_from_slice(&self.path);
    next.push(NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed));
    Self { path: next.into() }
  }

  #[inline]
  pub fn hears(&self, target: &Self) -> bool {
    let d = self.path.len();
    d == 0 || (d <= target.path.len() && target.path[d - 1] == self.path[d - 1])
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
macro_rules! impl_modes { ($($m:ty),+) => { $(impl sealed::Sealed for $m {} impl EventMode for $m {})+ }; }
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

type BoxAny = Box<dyn Any + Send>;
type BoxAnySync = Box<dyn Any + Send + Sync>;
type ArcAny = Arc<dyn Any + Send + Sync>;
type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type SyncNext<'a, O> = &'a mut dyn FnMut() -> Result<O, CoreError>;
type TypedSync<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedAsync<P, O> = Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedCascade<P, O> = Arc<dyn Fn(&P, SyncNext<'_, O>) -> Result<O, CoreError> + Send + Sync>;
type TypedAsyncCascade<P, O> = Arc<dyn Fn(Arc<P>, AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type ErasedSyncFn = fn(&dyn Any, &dyn Any) -> Result<BoxAny, CoreError>;
type ErasedAsyncFn = fn(&dyn Any, ArcAny) -> BoxFuture<'static, Result<BoxAny, CoreError>>;
type ErasedSyncCascadeFn = fn(&dyn Any, &dyn Any, SyncNext<'_, BoxAny>) -> Result<BoxAny, CoreError>;
type ErasedAsyncCascadeFn = fn(&dyn Any, ArcAny, AsyncNext<BoxAny>) -> BoxFuture<'static, Result<BoxAny, CoreError>>;
#[cfg(feature = "raw-events")]
type RawFn = Arc<dyn Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync>;
#[cfg(feature = "raw-events")]
type RawEncodeFn = fn(&dyn Any) -> Result<Arc<[u8]>, CoreError>;
#[cfg(feature = "raw-events")]
type RawDecodeFn = fn(&[u8]) -> Result<ArcAny, CoreError>;
type TypedSlot<F> = (Arc<HookEntry>, F);
type SyncLayerCall<L, P, O> = fn(&L, &Scope, &P, SyncNext<'_, O>) -> Option<Result<O, CoreError>>;
type AsyncLayerCall<L, P, O> = fn(&L, &Scope, Arc<P>, AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>>;

fn catch_sync<T>(name: &str, f: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
  std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
}

fn catch_async_call<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(name: &'static str, f: impl FnOnce() -> Fut) -> BoxFuture<'static, Result<O, CoreError>> {
  match std::panic::catch_unwind(AssertUnwindSafe(f)) {
    Ok(fut) => Box::pin(AssertUnwindSafe(fut).catch_unwind().map(move |r| r.unwrap_or_else(|p| Err(CoreError::from_panic(p, name))))),
    Err(p) => Box::pin(ready(Err(CoreError::from_panic(p, name)))),
  }
}

fn type_mismatch<T>(ev: &str, role: &str) -> CoreError {
  CoreError::custom(format!("event \"{ev}\" {role} type mismatch: expected {}", std::any::type_name::<T>()))
}

fn incompatible(ev: &str, h: &Handler) -> CoreError {
  let kind = match h {
    Handler::Sync(_) => "sync",
    Handler::Async(_) => "async",
    Handler::SyncCascade(_) | Handler::AsyncCascade(_) => "cascade",
    #[cfg(feature = "raw-events")]
    Handler::Raw(_) => "raw",
  };
  CoreError::custom(format!("event \"{ev}\" has incompatible {kind} listener"))
}

fn downcast_box<T: 'static>(b: BoxAny, ev: &str, role: &str) -> Result<T, CoreError> {
  b.downcast::<T>().map(|v| *v).map_err(|_| type_mismatch::<T>(ev, role))
}

fn erased_sync<E: EventKey<Mode = SyncMode>>(typed: &dyn Any, payload: &dyn Any) -> Result<BoxAny, CoreError> {
  let f = typed.downcast_ref::<TypedSync<E::Payload, E::Output>>().expect("typed sync");
  let p = payload.downcast_ref::<E::Payload>().ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "payload"))?;
  f(p).map(|v| Box::new(v) as BoxAny)
}

fn erased_async<E: EventKey<Mode = AsyncMode>>(typed: &dyn Any, payload: ArcAny) -> BoxFuture<'static, Result<BoxAny, CoreError>> {
  let f = Arc::clone(typed.downcast_ref::<TypedAsync<E::Payload, E::Output>>().expect("typed async"));
  Box::pin(async move {
    let p = payload.downcast::<E::Payload>().map_err(|_| type_mismatch::<E::Payload>(E::NAME, "payload"))?;
    f(p).await.map(|v| Box::new(v) as BoxAny)
  })
}

fn erased_sync_cascade<E: EventKey<Mode = CascadeMode>>(typed: &dyn Any, payload: &dyn Any, next: SyncNext<'_, BoxAny>) -> Result<BoxAny, CoreError> {
  let f = typed.downcast_ref::<TypedCascade<E::Payload, E::Output>>().expect("typed cascade");
  let p = payload.downcast_ref::<E::Payload>().ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "cascade payload"))?;
  let mut tn = || downcast_box::<E::Output>(next()?, E::NAME, "cascade output");
  f(p, &mut tn).map(|v| Box::new(v) as BoxAny)
}

fn erased_async_cascade<E: EventKey<Mode = AsyncCascadeMode>>(typed: &dyn Any, payload: ArcAny, next: AsyncNext<BoxAny>) -> BoxFuture<'static, Result<BoxAny, CoreError>> {
  let f = Arc::clone(typed.downcast_ref::<TypedAsyncCascade<E::Payload, E::Output>>().expect("typed async cascade"));
  Box::pin(async move {
    let p = payload.downcast::<E::Payload>().map_err(|_| type_mismatch::<E::Payload>(E::NAME, "cascade payload"))?;
    let tn: AsyncNext<E::Output> = Arc::new(move || {
      let n = Arc::clone(&next);
      Box::pin(async move { downcast_box::<E::Output>(n().await?, E::NAME, "cascade output") })
    });
    f(p, tn).await.map(|v| Box::new(v) as BoxAny)
  })
}

fn collect_erased<T>(entries: &[Arc<HookEntry>], scope: &Scope, name: &str, extract: fn(&Arc<HookEntry>) -> Option<T>) -> Result<Vec<T>, CoreError> {
  entries.iter().filter(|h| h.matches(scope) && h.alive.load(Ordering::Acquire)).map(|h| extract(h).ok_or_else(|| incompatible(name, &h.handler))).collect()
}

fn run_sync_cascade<L, P: ?Sized, O>(
  mut i: usize, layers: &[L], scope: &Scope, name: &str, call: SyncLayerCall<L, P, O>, p: &P, inner: &mut Option<impl FnOnce() -> Result<O, CoreError>>,
) -> Result<O, CoreError> {
  while let Some(layer) = layers.get(i) {
    i += 1;
    let mut called = false;
    let mut next = || {
      if called {
        return Err(CoreError::custom("cascade next() called multiple times"));
      }
      called = true;
      run_sync_cascade(i, layers, scope, name, call, p, inner)
    };
    if let Some(res) = call(layer, scope, p, &mut next) {
      return res;
    }
  }
  catch_sync(name, inner.take().ok_or_else(|| CoreError::custom("cascade inner already consumed"))?)
}

fn build_async_cascade<L: Send + Sync + 'static, P: Send + Sync + ?Sized + 'static, O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  idx: usize, layers: Arc<Vec<L>>, scope: Scope, name: &'static str, call: AsyncLayerCall<L, P, O>, p: Arc<P>, inner: Arc<Mutex<Option<F>>>,
) -> AsyncNext<O> {
  let called = Arc::new(AtomicBool::new(false));
  Arc::new(move || {
    let (layers, scope, p, inner, called) = (Arc::clone(&layers), scope.clone(), Arc::clone(&p), Arc::clone(&inner), Arc::clone(&called));
    Box::pin(async move {
      if called.swap(true, Ordering::AcqRel) {
        return Err(CoreError::custom("cascade next() called multiple times"));
      }
      let mut i = idx;
      while let Some(layer) = layers.get(i) {
        i += 1;
        if let Some(fut) = call(layer, &scope, Arc::clone(&p), build_async_cascade(i, Arc::clone(&layers), scope.clone(), name, call, Arc::clone(&p), Arc::clone(&inner))) {
          return fut.await;
        }
      }
      let f = lock(&inner).take().ok_or_else(|| CoreError::custom("cascade inner already consumed"))?;
      catch_async_res(name, f).await
    })
  })
}

enum Handler {
  Sync(ErasedSyncFn),
  Async(ErasedAsyncFn),
  SyncCascade(ErasedSyncCascadeFn),
  AsyncCascade(ErasedAsyncCascadeFn),
  #[cfg(feature = "raw-events")]
  Raw(RawFn),
}

struct HookEntry {
  slot: OnceLock<(Key, Key)>,
  disposable: OnceLock<Weak<EffectEntry>>,
  scope: Scope,
  global: bool,
  once: bool,
  alive: AtomicBool,
  typed: Option<BoxAnySync>,
  handler: Handler,
}

impl HookEntry {
  #[inline]
  fn matches(&self, scope: &Scope) -> bool {
    self.global || self.scope.hears(scope)
  }

  #[inline]
  fn claim<'a>(&'a self, cleanup: &mut OnceCleanup<'a>, scope: &Scope) -> bool {
    if !self.matches(scope) {
      return false;
    }
    if !self.once {
      return self.alive.load(Ordering::Acquire);
    }
    if !self.alive.swap(false, Ordering::AcqRel) {
      return false;
    }
    cleanup.1.push(self);
    true
  }
}

struct OnceCleanup<'a>(&'a EventBus, Vec<&'a HookEntry>);

impl<'a> OnceCleanup<'a> {
  #[inline]
  fn new(bus: &'a EventBus) -> Self {
    Self(bus, Vec::new())
  }
}

impl Drop for OnceCleanup<'_> {
  fn drop(&mut self) {
    if !self.1.is_empty() {
      self.0.remove_once_batch(&self.1);
    }
  }
}

#[derive(Default)]
struct BucketSnapshot {
  entries: Arc<[Arc<HookEntry>]>,
  typed: Option<ArcAny>,
  mixed: bool,
}

#[inline]
fn try_cached_from<F: Clone + Send + Sync + 'static>(typed: &Option<ArcAny>, mixed: bool, entries: impl FnOnce() -> Option<Arc<[Arc<HookEntry>]>>) -> Option<TypedLookup<F>> {
  if let Some(cached) = typed {
    return Arc::clone(cached).downcast::<Vec<TypedSlot<F>>>().map(TypedLookup::Typed).ok().or_else(|| entries().map(TypedLookup::Fallback));
  }
  mixed.then(entries).flatten().map(TypedLookup::Fallback)
}

#[derive(Default)]
struct BucketCellInner {
  count: AtomicUsize,
  snapshot: ArcSwapOption<BucketSnapshot>,
}

type BucketCell = Arc<BucketCellInner>;

#[derive(Clone, Default)]
struct TopicIndex {
  by_type: FastHashMap<TypeId, BucketCell>,
  by_name: FastHashMap<Arc<str>, BucketCell>,
}

struct EventBucket {
  name: Arc<str>,
  cell: BucketCell,
  entries: Chain<Arc<HookEntry>>,
  snapshot: Option<Arc<[Arc<HookEntry>]>>,
  typed: Option<ArcAny>,
  mixed: bool,
  dirty: bool,
  types: Vec<TypeId>,
}

impl EventBucket {
  fn ensure_snapshot(&mut self) -> Arc<[Arc<HookEntry>]> {
    Arc::clone(self.snapshot.get_or_insert_with(|| self.entries.iter().map(|(_, e)| Arc::clone(e)).collect::<Vec<_>>().into()))
  }

  fn publish(&mut self) {
    let entries = self.ensure_snapshot();
    self.dirty = false;
    self.cell.snapshot.store(Some(Arc::new(BucketSnapshot { entries, typed: self.typed.clone(), mixed: self.mixed })));
  }

  fn invalidate(&mut self) {
    self.snapshot = None;
    self.typed = None;
    self.mixed = false;
    if !self.dirty {
      self.dirty = true;
      self.cell.snapshot.store(None);
    }
  }
}

enum TypedLookup<F> {
  Empty,
  Typed(Arc<Vec<TypedSlot<F>>>),
  Fallback(Arc<[Arc<HookEntry>]>),
}

#[derive(Default)]
struct BusState {
  buckets: Chain<EventBucket>,
  by_type: FastHashMap<TypeId, Key>,
  by_name: FastHashMap<Arc<str>, Key>,
}

impl BusState {
  fn bind_type(&mut self, tid: TypeId, bkey: Key) -> bool {
    if self.by_type.insert(tid, bkey).is_none() {
      if let Some(bucket) = self.buckets.get_mut(bkey) {
        bucket.types.push(tid);
      }
      true
    } else {
      false
    }
  }
}

#[cfg(feature = "raw-events")]
#[derive(Clone, Copy)]
struct CodecEntry {
  encode: RawEncodeFn,
  decode: RawDecodeFn,
}

#[derive(Default)]
pub(crate) struct EventBus {
  total_hooks: AtomicUsize,
  index: ArcSwap<TopicIndex>,
  state: Mutex<BusState>,
  #[cfg(feature = "raw-events")]
  codecs: ArcSwap<FastHashMap<String, CodecEntry>>,
  #[cfg(feature = "raw-events")]
  codecs_write: Mutex<()>,
}

impl EventBus {
  pub(crate) fn new() -> Self {
    Self::default()
  }

  #[inline]
  fn is_empty(&self) -> bool {
    self.total_hooks.load(Ordering::Acquire) == 0
  }

  fn index_bucket_locked(&self, bucket: &EventBucket, is_new: bool, new_tid: Option<TypeId>) {
    if !is_new && new_tid.is_none() {
      return;
    }
    let mut next = (**self.index.load()).clone();
    if is_new {
      next.by_name.insert(Arc::clone(&bucket.name), Arc::clone(&bucket.cell));
    }
    if let Some(tid) = new_tid {
      next.by_type.insert(tid, Arc::clone(&bucket.cell));
    }
    self.index.store(Arc::new(next));
  }

  fn insert(&self, tid: Option<TypeId>, name: &str, entry: Arc<HookEntry>, prepend: bool) -> (Key, Key) {
    let mut state = lock(&self.state);
    let (mut is_new, mut new_tid) = (false, None);
    let bkey = if let Some(t) = tid
      && let Some(&k) = state.by_type.get(&t)
    {
      k
    } else {
      let k = if let Some(&k) = state.by_name.get(name) {
        k
      } else {
        is_new = true;
        let arc_name: Arc<str> = Arc::from(name);
        let k = state.buckets.push_back(EventBucket {
          name: Arc::clone(&arc_name),
          cell: Arc::new(BucketCellInner::default()),
          entries: Chain::new(),
          snapshot: None,
          typed: None,
          mixed: false,
          dirty: true,
          types: Vec::new(),
        });
        state.by_name.insert(arc_name, k);
        k
      };
      if let Some(t) = tid
        && state.bind_type(t, k)
      {
        new_tid = Some(t);
      }
      k
    };
    let bucket = state.buckets.get_mut(bkey).expect("bucket exists");
    let ekey = if prepend { bucket.entries.push_front(Arc::clone(&entry)) } else { bucket.entries.push_back(Arc::clone(&entry)) };
    bucket.invalidate();
    bucket.cell.count.fetch_add(1, Ordering::Release);
    let _ = entry.slot.set((bkey, ekey));
    self.index_bucket_locked(bucket, is_new, new_tid);
    self.total_hooks.fetch_add(1, Ordering::Release);
    (bkey, ekey)
  }

  fn remove_slots_locked(&self, state: &mut BusState, slots: &[(Key, Key)]) {
    let (mut touched, mut removed_count): (Vec<(Key, usize)>, usize) = (Vec::new(), 0);
    for &(bkey, ekey) in slots {
      if let Some(bucket) = state.buckets.get_mut(bkey)
        && bucket.entries.remove(ekey).is_some()
      {
        removed_count += 1;
        if let Some((_, count)) = touched.iter_mut().find(|(k, _)| *k == bkey) {
          *count += 1;
        } else {
          touched.push((bkey, 1));
        }
      }
    }
    if removed_count == 0 {
      return;
    }
    let mut emptied = Vec::new();
    for (bkey, count) in touched {
      if state.buckets.get(bkey).is_some_and(|b| b.entries.is_empty()) {
        if let Some(removed) = state.buckets.remove(bkey) {
          removed.cell.count.fetch_sub(count, Ordering::Release);
          state.by_name.remove(&removed.name);
          for &tid in &removed.types {
            state.by_type.remove(&tid);
          }
          emptied.push(removed);
        }
      } else if let Some(bucket) = state.buckets.get_mut(bkey) {
        bucket.cell.count.fetch_sub(count, Ordering::Release);
        bucket.invalidate();
      }
    }
    if !emptied.is_empty() {
      let mut next = (**self.index.load()).clone();
      for bucket in emptied {
        bucket.cell.snapshot.store(None);
        next.by_name.remove(&bucket.name);
        for tid in bucket.types {
          next.by_type.remove(&tid);
        }
      }
      self.index.store(Arc::new(next));
    }
    self.total_hooks.fetch_sub(removed_count, Ordering::Release);
  }

  fn remove(&self, bkey: Key, ekey: Key) {
    self.remove_slots_locked(&mut lock(&self.state), &[(bkey, ekey)]);
  }

  fn remove_once_batch(&self, entries: &[&HookEntry]) {
    let slots: Vec<(Key, Key)> = entries.iter().filter_map(|e| e.slot.get().copied()).collect();
    if !slots.is_empty() {
      self.remove_slots_locked(&mut lock(&self.state), &slots);
    }
    for e in entries {
      if let Some(disp) = e.disposable.get().and_then(Weak::upgrade) {
        let _ = disp.dispose_sync_only();
      }
    }
  }

  #[inline]
  fn typed_snapshot<E: EventKey, F: Clone + Send + Sync + 'static>(&self) -> TypedLookup<F> {
    if self.is_empty() {
      return TypedLookup::Empty;
    }
    let tid = TypeId::of::<E>();
    {
      let index = self.index.load();
      if let Some(cell) = index.by_type.get(&tid) {
        if let Some(snap) = cell.snapshot.load().as_deref()
          && let Some(hit) = try_cached_from::<F>(&snap.typed, snap.mixed, || Some(Arc::clone(&snap.entries)))
        {
          return hit;
        }
      } else if !index.by_name.contains_key(E::NAME) {
        return TypedLookup::Empty;
      }
    }

    let mut state = lock(&self.state);
    let mut new_tid = None;
    let Some(bkey) = state.by_type.get(&tid).copied().or_else(|| {
      let k = *state.by_name.get(E::NAME)?;
      if state.bind_type(tid, k) {
        new_tid = Some(tid);
      }
      Some(k)
    }) else {
      return TypedLookup::Empty;
    };
    let Some(bucket) = state.buckets.get_mut(bkey) else {
      return TypedLookup::Empty;
    };
    let typed = bucket.typed.clone();
    let res = if let Some(hit) = try_cached_from::<F>(&typed, bucket.mixed, || Some(bucket.ensure_snapshot())) {
      hit
    } else if let Some(slots) = bucket.entries.iter().map(|(_, e)| e.typed.as_deref().and_then(|a| a.downcast_ref::<F>()).map(|f| (Arc::clone(e), f.clone()))).collect::<Option<Vec<_>>>() {
      let snap = Arc::new(slots);
      bucket.typed = Some(Arc::clone(&snap) as ArcAny);
      TypedLookup::Typed(snap)
    } else {
      bucket.mixed = true;
      TypedLookup::Fallback(bucket.ensure_snapshot())
    };
    bucket.publish();
    self.index_bucket_locked(bucket, false, new_tid);
    res
  }

  #[cfg(feature = "raw-events")]
  fn cached<T: Clone>(cache: &mut Option<T>, f: impl FnOnce() -> Option<Result<T, CoreError>>) -> Option<Result<T, CoreError>> {
    if let Some(v) = cache { Some(Ok(v.clone())) } else { Some(f()?.inspect(|v| *cache = Some(v.clone()))) }
  }

  #[cfg(feature = "raw-events")]
  fn encode_raw(&self, name: &str, cache: &mut Option<Arc<[u8]>>, payload: &dyn Any) -> Option<Result<Arc<[u8]>, CoreError>> {
    Self::cached(cache, || self.codecs.load().get(name).map(|c| (c.encode)(payload)))
  }

  #[cfg(feature = "raw-events")]
  fn call_raw(&self, name: &str, enc: &mut Option<Arc<[u8]>>, payload: &dyn Any, f: &RawFn) -> Option<Result<(), CoreError>> {
    self.encode_raw(name, enc, payload).map(|r| r.and_then(|b| f(b)))
  }

  #[cfg(feature = "raw-events")]
  fn snapshot_by_name(&self, name: &str) -> Option<Arc<[Arc<HookEntry>]>> {
    if self.is_empty() {
      return None;
    }
    {
      let index = self.index.load();
      let cell = index.by_name.get(name)?;
      if let Some(snap) = cell.snapshot.load().as_deref() {
        return Some(Arc::clone(&snap.entries));
      }
    }
    let mut state = lock(&self.state);
    let bkey = *state.by_name.get(name)?;
    let bucket = state.buckets.get_mut(bkey)?;
    let entries = bucket.ensure_snapshot();
    bucket.publish();
    Some(entries)
  }

  #[inline]
  pub(crate) fn listener_count_of<E: EventKey>(&self) -> usize {
    if self.is_empty() {
      return 0;
    }
    let index = self.index.load();
    index.by_type.get(&TypeId::of::<E>()).or_else(|| index.by_name.get(E::NAME)).map_or(0, |cell| cell.count.load(Ordering::Acquire))
  }

  #[inline]
  fn finish(name: &str, errors: Vec<String>) -> Result<(), AggregateError> {
    if errors.is_empty() { Ok(()) } else { Err(AggregateError::new(name, errors)) }
  }

  #[inline]
  pub(crate) fn emit_sync<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> Result<(), AggregateError> {
    let snapshot = self.typed_snapshot::<E, TypedSync<E::Payload, E::Output>>();
    let (mut errors, mut cleanup) = (Vec::new(), OnceCleanup::new(self));
    match &snapshot {
      TypedLookup::Empty => return Ok(()),
      TypedLookup::Typed(entries) => {
        for (entry, f) in entries.iter() {
          if entry.claim(&mut cleanup, scope)
            && let Err(e) = f(payload)
          {
            errors.push(e.to_string());
          }
        }
      }
      TypedLookup::Fallback(entries) => {
        #[cfg(feature = "raw-events")]
        let mut enc = None;
        for h in entries.iter().filter(|h| h.claim(&mut cleanup, scope)) {
          let res = match &h.handler {
            Handler::Sync(f) => f(h.typed.as_deref().expect("typed"), payload).map(|_| ()),
            #[cfg(feature = "raw-events")]
            Handler::Raw(f) => match self.call_raw(E::NAME, &mut enc, payload, f) {
              Some(r) => r,
              None => continue,
            },
            other => Err(incompatible(E::NAME, other)),
          };
          if let Err(e) = res {
            errors.push(e.to_string());
          }
        }
      }
    }
    Self::finish(E::NAME, errors)
  }

  pub(crate) async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    let snapshot = self.typed_snapshot::<E, TypedAsync<E::Payload, E::Output>>();
    let (mut errors, mut cleanup) = (Vec::new(), OnceCleanup::new(self));
    match &snapshot {
      TypedLookup::Empty => return Ok(()),
      TypedLookup::Typed(entries) => {
        for (entry, f) in entries.iter() {
          if entry.claim(&mut cleanup, scope)
            && let Err(e) = f(Arc::clone(&payload)).await
          {
            errors.push(e.to_string());
          }
        }
      }
      TypedLookup::Fallback(entries) => {
        #[cfg(feature = "raw-events")]
        let mut enc = None;
        for h in entries.iter().filter(|h| h.claim(&mut cleanup, scope)) {
          let res = match &h.handler {
            Handler::Async(f) => f(h.typed.as_deref().expect("typed"), Arc::clone(&payload) as ArcAny).await.map(|_| ()),
            #[cfg(feature = "raw-events")]
            Handler::Raw(f) => match self.call_raw(E::NAME, &mut enc, payload.as_ref(), f) {
              Some(r) => r,
              None => continue,
            },
            other => Err(incompatible(E::NAME, other)),
          };
          if let Err(e) = res {
            errors.push(e.to_string());
          }
        }
      }
    }
    Self::finish(E::NAME, errors)
  }

  pub(crate) async fn emit_parallel<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    match self.typed_snapshot::<E, TypedAsync<E::Payload, E::Output>>() {
      TypedLookup::Empty => Ok(()),
      TypedLookup::Typed(entries) => {
        let futs: Vec<_> = {
          let mut cleanup = OnceCleanup::new(self);
          entries.iter().filter(|(entry, _)| entry.claim(&mut cleanup, scope)).map(|(_, f)| f(Arc::clone(&payload))).collect()
        };
        Self::finish(E::NAME, join_all(futs).await.into_iter().filter_map(|r| r.err().map(|e| e.to_string())).collect())
      }
      TypedLookup::Fallback(entries) => {
        let futs = {
          let mut futs: Vec<BoxFuture<'static, Result<(), CoreError>>> = Vec::new();
          let mut cleanup = OnceCleanup::new(self);
          #[cfg(feature = "raw-events")]
          let mut enc = None;
          for h in entries.iter().filter(|h| h.claim(&mut cleanup, scope)) {
            match &h.handler {
              Handler::Async(f) => {
                let fut = f(h.typed.as_deref().expect("typed"), Arc::clone(&payload) as ArcAny);
                futs.push(Box::pin(async move { fut.await.map(|_| ()) }));
              }
              #[cfg(feature = "raw-events")]
              Handler::Raw(f) => match self.encode_raw(E::NAME, &mut enc, payload.as_ref()) {
                Some(Ok(b)) => {
                  let f = Arc::clone(f);
                  futs.push(Box::pin(async move { f(b) }));
                }
                Some(Err(e)) => futs.push(Box::pin(ready(Err(e)))),
                None => continue,
              },
              other => futs.push(Box::pin(ready(Err(incompatible(E::NAME, other))))),
            }
          }
          futs
        };
        Self::finish(E::NAME, join_all(futs).await.into_iter().filter_map(|r| r.err().map(|e| e.to_string())).collect())
      }
    }
  }

  pub(crate) async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    let snapshot = self.typed_snapshot::<E, TypedAsync<E::Payload, Option<R>>>();
    let mut cleanup = OnceCleanup::new(self);
    match &snapshot {
      TypedLookup::Empty => Ok(None),
      TypedLookup::Typed(entries) => {
        for (entry, f) in entries.iter() {
          if entry.claim(&mut cleanup, scope)
            && let Some(val) = f(Arc::clone(&payload)).await?
          {
            return Ok(Some(val));
          }
        }
        Ok(None)
      }
      TypedLookup::Fallback(entries) => {
        for h in entries.iter() {
          if !h.claim(&mut cleanup, scope) {
            continue;
          }
          match &h.handler {
            Handler::Async(f) => {
              let opt = downcast_box::<Option<R>>(f(h.typed.as_deref().expect("typed"), Arc::clone(&payload) as ArcAny).await?, E::NAME, "bail output")?;
              if opt.is_some() {
                return Ok(opt);
              }
            }
            other => return Err(incompatible(E::NAME, other)),
          }
        }
        Ok(None)
      }
    }
  }
}

#[derive(Clone)]
pub struct EventEmitter {
  ctx: Context,
  bus: Arc<EventBus>,
}

impl EventEmitter {
  pub(crate) fn new(ctx: Context, bus: Arc<EventBus>) -> Self {
    Self { ctx, bus }
  }
  pub fn for_context(&self, ctx: &Context) -> Self {
    Self { ctx: ctx.clone(), bus: Arc::clone(&self.bus) }
  }
  pub fn has_hooks(&self, name: &str) -> bool {
    self.listener_count(name) > 0
  }
  pub fn listener_count(&self, name: &str) -> usize {
    if self.bus.is_empty() { 0 } else { self.bus.index.load().by_name.get(name).map_or(0, |cell| cell.count.load(Ordering::Acquire)) }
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

  #[cfg(feature = "raw-events")]
  pub fn on_raw<F: Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, name: &str, l: F, o: EventOptions) -> Result<Disposable, CoreError> {
    let lbl = name.to_owned();
    self.register(None, name, Handler::Raw(Arc::new(move |b| catch_sync(&lbl, || l(b)))), None, o, false)
  }

  #[inline]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.bus.emit_sync::<E>(self.ctx.scope_ref(), payload)
  }

  #[inline]
  pub fn emit_with<E: EventKey<Mode = SyncMode>>(&self, source: &Context, payload: &E::Payload) -> Result<(), CoreError> {
    if !self.ctx.same_root(source) {
      return Err(CoreError::custom("cannot emit event with source context from a different root"));
    }
    self.bus.emit_sync::<E>(source.scope_ref(), payload).map_err(CoreError::from)
  }

  pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.bus.emit_async::<E>(self.ctx.scope_ref(), payload).await
  }
  pub async fn emit_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.bus.emit_parallel::<E>(self.ctx.scope_ref(), payload).await
  }
  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    self.bus.bail_async::<E, R>(self.ctx.scope_ref(), payload).await
  }

  fn reg_sync<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(
    &self, listener: F, options: EventOptions, once: bool,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedSync<E::Payload, E::Output> = Arc::new(move |p| catch_sync(E::NAME, || listener(p)));
    self.register(Some(TypeId::of::<E>()), E::NAME, Handler::Sync(erased_sync::<E>), Some(Box::new(typed)), options, once)
  }

  fn reg_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, listener: F, options: EventOptions, once: bool,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedAsync<E::Payload, E::Output> = Arc::new(move |p| catch_async_call(E::NAME, || listener(p)));
    self.register(Some(TypeId::of::<E>()), E::NAME, Handler::Async(erased_async::<E>), Some(Box::new(typed)), options, once)
  }

  pub fn on_cascade<E: EventKey<Mode = CascadeMode>, F: Fn(&E::Payload, SyncNext<'_, E::Output>) -> Result<E::Output, CoreError> + Send + Sync + 'static>(
    &self, listener: F, options: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedCascade<E::Payload, E::Output> = Arc::new(move |p, next| catch_sync(E::NAME, || listener(p, next)));
    self.register(Some(TypeId::of::<E>()), E::NAME, Handler::SyncCascade(erased_sync_cascade::<E>), Some(Box::new(typed)), options, false)
  }

  pub fn on_cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &self, listener: F, options: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedAsyncCascade<E::Payload, E::Output> = Arc::new(move |p, next| catch_async_call(E::NAME, || listener(p, next)));
    self.register(Some(TypeId::of::<E>()), E::NAME, Handler::AsyncCascade(erased_async_cascade::<E>), Some(Box::new(typed)), options, false)
  }

  fn register(&self, tid: Option<TypeId>, name: &str, handler: Handler, typed: Option<BoxAnySync>, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
    let owner = self.ctx.use_site();
    let bus = Arc::clone(&self.bus);
    let entry = Arc::new(HookEntry { slot: OnceLock::new(), disposable: OnceLock::new(), scope: owner.scope(), global: options.global, once, alive: AtomicBool::new(true), typed, handler });
    let entry_reg = Arc::clone(&entry);
    let name_owned = name.to_owned();
    let label = format!("on({name})");
    let disposable = owner.fiber().effect_in_context(
      &owner,
      move || {
        let (bkey, ekey) = bus.insert(tid, &name_owned, Arc::clone(&entry_reg), options.prepend);
        let (bus_d, entry_d) = (Arc::clone(&bus), Arc::clone(&entry_reg));
        Ok(EffectOutput::sync(move || {
          if entry_d.alive.swap(false, Ordering::AcqRel) {
            bus_d.remove(bkey, ekey);
          }
          Ok(())
        }))
      },
      Some(&label),
    )?;
    if once {
      let _ = entry.disposable.set(disposable.weak_entry());
      if !entry.alive.load(Ordering::Acquire) {
        let _ = disposable.dispose_sync();
      }
    }
    Ok(disposable)
  }

  #[cfg(feature = "raw-events")]
  pub fn register_codec<E: EventKey>(&self)
  where
    E::Payload: Serialize + DeserializeOwned,
  {
    let _guard = lock(&self.bus.codecs_write);
    let mut next = (**self.bus.codecs.load()).clone();
    next.insert(
      E::NAME.to_owned(),
      CodecEntry {
        encode: |p| {
          let typed = p.downcast_ref::<E::Payload>().ok_or_else(|| CoreError::custom("codec mismatch"))?;
          crate::codec::encode_postcard(typed).map(Arc::from).map_err(|e| CoreError::custom(e.to_string()))
        },
        decode: |b| crate::codec::decode_postcard::<E::Payload>(b).map(|v| Arc::new(v) as ArcAny).map_err(|e| CoreError::custom(e.to_string())),
      },
    );
    self.bus.codecs.store(Arc::new(next));
  }

  #[cfg(feature = "raw-events")]
  pub fn emit_raw(&self, name: &str, payload: Arc<[u8]>) -> Result<(), AggregateError> {
    let Some(entries) = self.bus.snapshot_by_name(name) else {
      return Ok(());
    };
    let scope = self.ctx.scope_ref();
    let mut errors = Vec::new();
    let mut cleanup = OnceCleanup::new(&self.bus);
    let mut dec = None;
    for h in entries.iter() {
      let res = match &h.handler {
        Handler::Raw(f) if h.claim(&mut cleanup, scope) => f(Arc::clone(&payload)),
        Handler::Sync(f) if h.matches(scope) && h.alive.load(Ordering::Acquire) => {
          let Some(decoded) = EventBus::cached(&mut dec, || self.bus.codecs.load().get(name).map(|c| (c.decode)(&payload))) else {
            continue;
          };
          match decoded {
            Ok(v) if h.claim(&mut cleanup, scope) => f(h.typed.as_deref().expect("typed"), v.as_ref()).map(|_| ()),
            Ok(_) => continue,
            Err(e) => Err(e),
          }
        }
        _ => continue,
      };
      if let Err(e) = res {
        errors.push(e.to_string());
      }
    }
    EventBus::finish(name, errors)
  }

  pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
    let scope = self.ctx.scope_ref();
    let snapshot = self.bus.typed_snapshot::<E, TypedSync<E::Payload, Option<R>>>();
    let mut cleanup = OnceCleanup::new(&self.bus);
    match &snapshot {
      TypedLookup::Empty => Ok(None),
      TypedLookup::Typed(entries) => {
        for (entry, f) in entries.iter() {
          if entry.claim(&mut cleanup, scope)
            && let Some(val) = f(payload)?
          {
            return Ok(Some(val));
          }
        }
        Ok(None)
      }
      TypedLookup::Fallback(entries) => {
        for h in entries.iter().filter(|h| h.claim(&mut cleanup, scope)) {
          match &h.handler {
            Handler::Sync(f) => {
              let opt = downcast_box::<Option<R>>(f(h.typed.as_deref().expect("typed"), payload)?, E::NAME, "bail output")?;
              if opt.is_some() {
                return Ok(opt);
              }
            }
            other => return Err(incompatible(E::NAME, other)),
          }
        }
        Ok(None)
      }
    }
  }

  pub fn cascade<E: EventKey<Mode = CascadeMode>, F: FnOnce() -> Result<E::Output, CoreError>>(&self, payload: &E::Payload, inner: F) -> Result<E::Output, CoreError> {
    let scope = self.ctx.scope_ref();
    match self.bus.typed_snapshot::<E, TypedCascade<E::Payload, E::Output>>() {
      TypedLookup::Empty => catch_sync(E::NAME, inner),
      TypedLookup::Typed(layers) => run_sync_cascade(0, &layers, scope, E::NAME, |(e, f), s, p, next| (e.matches(s) && e.alive.load(Ordering::Acquire)).then(|| f(p, next)), payload, &mut Some(inner)),
      TypedLookup::Fallback(entries) => {
        let layers = collect_erased(&entries, scope, E::NAME, |h| match h.handler {
          Handler::SyncCascade(f) => Some((Arc::clone(h), f)),
          _ => None,
        })?;
        let out = run_sync_cascade(
          0,
          &layers,
          scope,
          E::NAME,
          |(h, f), _, p: &dyn Any, next| Some(f(h.typed.as_deref().expect("typed"), p, next)),
          payload as &dyn Any,
          &mut Some(|| inner().map(|v| Box::new(v) as BoxAny)),
        )?;
        downcast_box::<E::Output>(out, E::NAME, "cascade output")
      }
    }
  }

  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let scope = self.ctx.scope();
    match self.bus.typed_snapshot::<E, TypedAsyncCascade<E::Payload, E::Output>>() {
      TypedLookup::Empty => catch_async_res(E::NAME, inner).await,
      TypedLookup::Typed(layers) => {
        let inner_cell = Arc::new(Mutex::new(Some(inner)));
        build_async_cascade(0, layers, scope, E::NAME, |(e, f), s, p, next| (e.matches(s) && e.alive.load(Ordering::Acquire)).then(|| f(p, next)), payload, inner_cell)().await
      }
      TypedLookup::Fallback(entries) => {
        let layers = Arc::new(collect_erased(&entries, &scope, E::NAME, |h| match h.handler {
          Handler::AsyncCascade(f) => Some((Arc::clone(h), f)),
          _ => None,
        })?);
        let inner_cell = Arc::new(Mutex::new(Some(move || Box::pin(async move { inner().await.map(|v| Box::new(v) as BoxAny) }) as BoxFuture<'static, Result<BoxAny, CoreError>>)));
        let out = build_async_cascade(0, layers, scope, E::NAME, |(h, f), _, p: ArcAny, next| Some(f(h.typed.as_deref().expect("typed"), p, next)), payload as ArcAny, inner_cell)().await?;
        downcast_box::<E::Output>(out, E::NAME, "cascade output")
      }
    }
  }
}

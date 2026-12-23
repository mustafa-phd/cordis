//! Typed, scoped event bus supporting sync, async, bail, and cascade modes.

use crate::chain::{Chain, Key};
use crate::error::{AggregateError, CoreError};
use crate::fast_hash::{FastHashMap, ShardedMap};
use crate::lock::lock;
use crate::runtime::{Context, Disposable, EffectOutput, WeakDisposable};
use crate::{catch_async_res, catch_sync};
use arc_swap::ArcSwapOption;
use futures_util::future::{BoxFuture, join_all, ready};
use std::any::{Any, TypeId, type_name};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Scope(Arc<[u64]>);
impl Scope {
  fwd_methods! {
    pub fn root() -> Self { Self::default() }
    pub fn child(&self) -> Self { let mut next = Vec::with_capacity(self.0.len() + 1); next.extend_from_slice(&self.0); next.push(NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed)); Self(next.into()) }
    #[inline] pub fn hears(&self, target: &Self) -> bool { let d = self.0.len(); d == 0 || (d <= target.0.len() && target.0[d - 1] == self.0[d - 1]) }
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
  fwd_methods! {
    pub fn prepend() -> Self { Self { prepend: true, global: false } }
    pub fn global() -> Self { Self { prepend: false, global: true } }
  }
}

type ArcAny = Arc<dyn Any + Send + Sync>;
type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type SyncNext<'a, O> = &'a mut dyn FnMut() -> Result<O, CoreError>;
type TypedSync<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedAsync<P, O> = Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedCascade<P, O> = Arc<dyn Fn(&P, SyncNext<'_, O>) -> Result<O, CoreError> + Send + Sync>;
type TypedAsyncCascade<P, O> = Arc<dyn Fn(Arc<P>, AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedSlot<F> = (Arc<HookEntry>, F);

type ErasedSync = Arc<dyn Fn(&dyn Any) -> Result<(), CoreError> + Send + Sync>;
type ErasedAsync = Arc<dyn Fn(ArcAny) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
enum HandlerKind {
  Sync(ErasedSync),
  Async(ErasedAsync),
  SyncCascade,
  AsyncCascade,
}

fwd_methods! {
  fn catch_async_call[O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static](name: &'static str, f: impl FnOnce() -> Fut) -> BoxFuture<'static, Result<O, CoreError>> {
    match catch_sync(name, || Ok(f())) { Ok(fut) => Box::pin(catch_async_res(name, move || fut)), Err(e) => Box::pin(ready(Err(e))) }
  }
  fn mismatch_err[E: EventKey](h: &HookEntry, expected: u8, role: &str) -> CoreError {
    let (tag, label) = match h.kind { HandlerKind::Sync(_) => (0, "sync"), HandlerKind::Async(_) => (1, "async"), HandlerKind::SyncCascade => (2, "cascade"), HandlerKind::AsyncCascade => (3, "cascade") };
    if tag != expected { CoreError::custom(format!("event \"{}\" has incompatible {label} listener", E::NAME)) }
    else if h.payload_ty != TypeId::of::<E::Payload>() { CoreError::custom(format!("event \"{}\" payload type mismatch: expected {}", E::NAME, h.payload_name)) }
    else { CoreError::custom(format!("event \"{}\" {role} type mismatch: expected {} (got {})", E::NAME, type_name::<E::Output>(), h.output_name)) }
  }
  fn finish_emit(name: &str, errors: Vec<String>) -> Result<(), AggregateError> { if errors.is_empty() { Ok(()) } else { Err(AggregateError::new(name, errors)) } }
  fn collect_mixed_cascade[E: EventKey, F: Clone + Send + Sync + 'static](entries: &[Arc<HookEntry>], scope: &Scope, tag: u8) -> Result<Vec<TypedSlot<F>>, CoreError> {
    entries.iter().filter(|h| h.matches(scope) && h.alive.load(Ordering::Acquire))
      .map(|h| h.typed.downcast_ref::<F>().map(|f| (Arc::clone(h), f.clone())).ok_or_else(|| mismatch_err::<E>(h, tag, "cascade output"))).collect()
  }
  fn run_sync_cascade[P: ?Sized, O](mut i: usize, layers: &[TypedSlot<TypedCascade<P, O>>], scope: &Scope, name: &str, p: &P, inner: &mut Option<impl FnOnce() -> Result<O, CoreError>>) -> Result<O, CoreError> {
    while let Some((e, f)) = layers.get(i) {
      i += 1;
      if !(e.matches(scope) && e.alive.load(Ordering::Acquire)) { continue; }
      let mut called = false;
      let mut next = || if std::mem::replace(&mut called, true) { Err(CoreError::custom("cascade next() called multiple times")) } else { run_sync_cascade(i, layers, scope, name, p, inner) };
      return f(p, &mut next);
    }
    catch_sync(name, inner.take().ok_or_else(|| CoreError::custom("cascade inner already consumed"))?)
  }
  fn build_async_cascade[P: Send + Sync + ?Sized + 'static, O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static](
    idx: usize, layers: Arc<Vec<TypedSlot<TypedAsyncCascade<P, O>>>>, scope: Scope, name: &'static str, p: Arc<P>, inner: Arc<Mutex<Option<F>>>,
  ) -> AsyncNext<O> {
    let called = Arc::new(AtomicBool::new(false));
    Arc::new(move || {
      let (layers, scope, p, inner, called) = (Arc::clone(&layers), scope.clone(), Arc::clone(&p), Arc::clone(&inner), Arc::clone(&called));
      Box::pin(async move {
        if called.swap(true, Ordering::AcqRel) { return Err(CoreError::custom("cascade next() called multiple times")); }
        let mut i = idx;
        while let Some((e, f)) = layers.get(i) {
          i += 1;
          if e.matches(&scope) && e.alive.load(Ordering::Acquire) { return f(Arc::clone(&p), build_async_cascade(i, Arc::clone(&layers), scope.clone(), name, Arc::clone(&p), Arc::clone(&inner))).await; }
        }
        let f = lock(&inner).take().ok_or_else(|| CoreError::custom("cascade inner already consumed"))?;
        catch_async_res(name, f).await
      })
    })
  }
  #[inline]
  fn try_cached[F: Clone + Send + Sync + 'static](s: &BucketSnapshot) -> Option<TypedLookup<F>> {
    if let Some(c) = &s.typed { Some(Arc::clone(c).downcast::<Vec<TypedSlot<F>>>().map(TypedLookup::Typed).unwrap_or_else(|_| TypedLookup::Mixed(Arc::clone(&s.entries)))) }
    else { s.mixed.then(|| TypedLookup::Mixed(Arc::clone(&s.entries))) }
  }
}

items! {
  struct HookEntry { slot: OnceLock<(Key, Key)>, disposable: OnceLock<WeakDisposable>, scope: Scope, global: bool, once: bool, alive: AtomicBool, payload_ty: TypeId, payload_name: &'static str, output_name: &'static str, kind: HandlerKind, typed: ArcAny }
  impl HookEntry {
    #[inline] fn matches(&self, scope: &Scope) -> bool { self.global || self.scope.hears(scope) }
    #[inline] fn claim<'a>(&'a self, cleanup: &mut OnceCleanup<'a>, scope: &Scope) -> bool {
      if !self.matches(scope) || (self.once && !self.alive.swap(false, Ordering::AcqRel)) || (!self.once && !self.alive.load(Ordering::Acquire)) { return false; }
      if self.once { cleanup.1.push(self); }
      true
    }
  }
  struct OnceCleanup<'a>(&'a EventBus, Vec<&'a HookEntry>);
  impl Drop for OnceCleanup<'_> {
    fn drop(&mut self) {
      if self.1.is_empty() { return; }
      let slots: Vec<_> = self.1.iter().filter_map(|e| e.slot.get().copied()).collect();
      if !slots.is_empty() { self.0.remove_slots(&slots); }
      self.1.iter().filter_map(|e| e.disposable.get()).for_each(WeakDisposable::dispose_sync);
    }
  }
  #[derive(Default)] struct BucketSnapshot { entries: Arc<[Arc<HookEntry>]>, typed: Option<ArcAny>, mixed: bool }
  #[derive(Default)] struct BucketCellInner { count: AtomicUsize, snapshot: ArcSwapOption<BucketSnapshot> }
  type BucketCell = Arc<BucketCellInner>;
  #[derive(Default)] struct TopicIndex { by_type: ShardedMap<TypeId, BucketCell>, by_name: ShardedMap<Arc<str>, BucketCell> }
  struct EventBucket { name: Arc<str>, cell: BucketCell, entries: Chain<Arc<HookEntry>>, cached: Option<Arc<BucketSnapshot>>, types: Vec<TypeId> }
  impl EventBucket { fn invalidate(&mut self) { if self.cached.take().is_some() { self.cell.snapshot.store(None); } } }
  enum TypedLookup<F> { Empty, Typed(Arc<Vec<TypedSlot<F>>>), Mixed(Arc<[Arc<HookEntry>]>) }
  #[derive(Default)] struct BusState { buckets: Chain<EventBucket>, by_type: FastHashMap<TypeId, Key>, by_name: FastHashMap<Arc<str>, Key> }
  #[derive(Default)] pub(crate) struct EventBus { total_hooks: AtomicUsize, index: TopicIndex, state: Mutex<BusState> }
}
impl EventBus {
  fwd_methods! {
    pub(crate) fn new() -> Self { Self::default() }
    #[inline] fn is_empty(&self) -> bool { self.total_hooks.load(Ordering::Acquire) == 0 }
    fn index_bucket_locked(&self, bucket: &EventBucket, is_new: bool, new_tid: Option<TypeId>) {
      if is_new { self.index.by_name.write_shard(bucket.name.as_ref()).insert(Arc::clone(&bucket.name), Arc::clone(&bucket.cell)); }
      if let Some(tid) = new_tid { self.index.by_type.write_shard(&tid).insert(tid, Arc::clone(&bucket.cell)); }
    }
    fn bind_type(st: &mut BusState, tid: TypeId, k: Key) -> Option<TypeId> {
      st.by_type.insert(tid, k).is_none().then(|| { if let Some(b) = st.buckets.get_mut(k) { b.types.push(tid); } tid })
    }
    #[inline] pub(crate) fn listener_count_of[E: EventKey](&self) -> usize {
      if self.is_empty() { return 0; }
      let tid = TypeId::of::<E>();
      if let Some(count) = self.index.by_type.read_shard(&tid).get(&tid).map(|c| c.count.load(Ordering::Acquire)) { return count; }
      self.index.by_name.read_shard(E::NAME).get(E::NAME).map_or(0, |c| c.count.load(Ordering::Acquire))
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
          match touched.iter_mut().find(|(k, _)| *k == bkey) { Some((_, c)) => *c += 1, None => touched.push((bkey, 1)) }
        }
      }
      if removed == 0 { return; }
      let mut emptied = Vec::new();
      for (bkey, count) in touched {
        if st.buckets.get(bkey).is_some_and(|b| b.entries.is_empty()) {
          if let Some(b) = st.buckets.remove(bkey) { b.cell.count.fetch_sub(count, Ordering::Release); st.by_name.remove(&b.name); b.types.iter().for_each(|tid| _ = st.by_type.remove(tid)); emptied.push(b); }
        } else if let Some(b) = st.buckets.get_mut(bkey) { b.cell.count.fetch_sub(count, Ordering::Release); b.invalidate(); }
      }
      for b in emptied {
        b.cell.snapshot.store(None);
        self.index.by_name.write_shard(b.name.as_ref()).remove(b.name.as_ref());
        b.types.into_iter().for_each(|tid| _ = self.index.by_type.write_shard(&tid).remove(&tid));
      }
      self.total_hooks.fetch_sub(removed, Ordering::Release);
    }
    #[inline] fn typed_snapshot[E: EventKey, F: Clone + Send + Sync + 'static](&self) -> TypedLookup<F> {
      if self.is_empty() { return TypedLookup::Empty; }
      let tid = TypeId::of::<E>();
      let fast_cell = self.index.by_type.read_shard(&tid).get(&tid).cloned();
      if let Some(cell) = fast_cell { if let Some(s) = cell.snapshot.load().as_deref() && let Some(hit) = try_cached::<F>(s) { return hit; } }
      else if !self.index.by_name.read_shard(E::NAME).contains_key(E::NAME) { return TypedLookup::Empty; }
      let mut st = lock(&self.state);
      let mut new_tid = None;
      let Some(bkey) = st.by_type.get(&tid).copied().or_else(|| { let k = *st.by_name.get(E::NAME)?; new_tid = Self::bind_type(&mut st, tid, k); Some(k) }) else { return TypedLookup::Empty; };
      let Some(b) = st.buckets.get_mut(bkey) else { return TypedLookup::Empty; };
      if let Some(s) = b.cached.as_ref() && let Some(hit) = try_cached::<F>(s) { self.index_bucket_locked(b, false, new_tid); return hit; }
      let entries: Arc<[Arc<HookEntry>]> = b.cached.as_ref().map_or_else(|| b.entries.iter().map(|(_, e)| Arc::clone(e)).collect::<Vec<_>>().into(), |s| Arc::clone(&s.entries));
      let (typed, mixed, res) = match b.entries.iter().map(|(_, e)| e.typed.downcast_ref::<F>().map(|f| (Arc::clone(e), f.clone()))).collect::<Option<Vec<_>>>() {
        Some(slots) => { let snap = Arc::new(slots); (Some(Arc::clone(&snap) as ArcAny), false, TypedLookup::Typed(snap)) }
        None => (None, true, TypedLookup::Mixed(Arc::clone(&entries))),
      };
      let snap = Arc::new(BucketSnapshot { entries, typed, mixed });
      b.cell.snapshot.store(Some(Arc::clone(&snap)));
      b.cached = Some(snap);
      self.index_bucket_locked(b, false, new_tid);
      res
    }
  }
}

#[derive(Clone)]
pub struct EventEmitter {
  ctx: Context,
  bus: Arc<EventBus>,
}

macro_rules! dispatch_typed_or_mixed {
  ($lookup:expr, $scope:expr, $cleanup:expr, typed: |$f:ident| $t_arm:expr, mixed: |$h:ident| $m_arm:expr) => {
    match &$lookup {
      TypedLookup::Empty => {}
      TypedLookup::Typed(es) => {
        for (e, $f) in es.iter() {
          if e.claim(&mut $cleanup, $scope) {
            $t_arm
          }
        }
      }
      TypedLookup::Mixed(es) => {
        for $h in es.iter().filter(|h| h.claim(&mut $cleanup, $scope)) {
          $m_arm
        }
      }
    }
  };
}

impl EventEmitter {
  fwd_methods! {
    pub(crate) fn new(ctx: Context, bus: Arc<EventBus>) -> Self { Self { ctx, bus } }
    pub fn for_context(&self, ctx: &Context) -> Self { Self { ctx: ctx.clone(), bus: Arc::clone(&self.bus) } }
    pub fn has_hooks(&self, name: &str) -> bool { self.listener_count(name) > 0 }
    pub fn listener_count(&self, name: &str) -> usize { if self.bus.is_empty() { 0 } else { self.bus.index.by_name.read_shard(name).get(name).map_or(0, |c| c.count.load(Ordering::Acquire)) } }
    #[inline] pub fn has_hooks_of[E: EventKey](&self) -> bool { self.bus.listener_count_of::<E>() > 0 }
    #[inline] pub fn listener_count_of[E: EventKey](&self) -> usize { self.bus.listener_count_of::<E>() }
    pub fn on[E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_sync::<E, F>(l, o, false) }
    pub fn once[E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_sync::<E, F>(l, o, true) }
    pub fn on_async[E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_async::<E, F, Fut>(l, o, false) }
    pub fn once_async[E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_async::<E, F, Fut>(l, o, true) }
    pub fn on_cascade[E: EventKey<Mode = CascadeMode>, F: Fn(&E::Payload, SyncNext<'_, E::Output>) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.register::<E>(HandlerKind::SyncCascade, Arc::new(Arc::new(move |p: &E::Payload, next: SyncNext<'_, E::Output>| catch_sync(E::NAME, || l(p, next))) as TypedCascade<E::Payload, E::Output>), o, false) }
    pub fn on_cascade_async[E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.register::<E>(HandlerKind::AsyncCascade, Arc::new(Arc::new(move |p, next| catch_async_call(E::NAME, || l(p, next))) as TypedAsyncCascade<E::Payload, E::Output>), o, false) }
    #[inline] pub fn emit[E: EventKey<Mode = SyncMode>](&self, payload: &E::Payload) -> Result<(), AggregateError> { self.emit_in_scope::<E>(self.ctx.scope_ref(), payload) }
    fn reg_sync[E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, listener: F, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      let typed: TypedSync<E::Payload, E::Output> = Arc::new(move |p| catch_sync(E::NAME, || listener(p)));
      let t2 = Arc::clone(&typed);
      self.register::<E>(HandlerKind::Sync(Arc::new(move |p: &dyn Any| t2(p.downcast_ref::<E::Payload>().expect("payload checked")).map(|_| ()))), Arc::new(typed), options, once)
    }
    fn reg_async[E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static](&self, listener: F, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      let typed: TypedAsync<E::Payload, E::Output> = Arc::new(move |p| catch_async_call(E::NAME, || listener(p)));
      let t2 = Arc::clone(&typed);
      self.register::<E>(HandlerKind::Async(Arc::new(move |p: ArcAny| { let fut = t2(p.downcast::<E::Payload>().expect("payload checked")); Box::pin(async move { fut.await.map(|_| ()) }) })), Arc::new(typed), options, once)
    }
    #[inline] pub fn emit_with[E: EventKey<Mode = SyncMode>](&self, source: &Context, payload: &E::Payload) -> Result<(), CoreError> {
      if !self.ctx.same_root(source) { return Err(CoreError::custom("cannot emit event with source context from a different root")); }
      self.emit_in_scope::<E>(source.scope_ref(), payload).map_err(CoreError::from)
    }
    fn emit_in_scope[E: EventKey<Mode = SyncMode>](&self, scope: &Scope, payload: &E::Payload) -> Result<(), AggregateError> {
      let lookup = self.bus.typed_snapshot::<E, TypedSync<E::Payload, E::Output>>();
      let (mut errors, mut cleanup) = (Vec::new(), OnceCleanup(&self.bus, Vec::new()));
      dispatch_typed_or_mixed!(lookup, scope, cleanup,
        typed: |f| if let Err(err) = f(payload) { errors.push(err.to_string()); },
        mixed: |h| if let Err(err) = match &h.kind { HandlerKind::Sync(f) if h.payload_ty == TypeId::of::<E::Payload>() => f(payload), _ => Err(mismatch_err::<E>(h, 0, "output")) } { errors.push(err.to_string()); }
      );
      finish_emit(E::NAME, errors)
    }
    pub async fn emit_async[E: EventKey<Mode = AsyncMode>](&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
      let lookup = self.bus.typed_snapshot::<E, TypedAsync<E::Payload, E::Output>>();
      let (scope, mut errors, mut cleanup) = (self.ctx.scope_ref(), Vec::new(), OnceCleanup(&self.bus, Vec::new()));
      dispatch_typed_or_mixed!(lookup, scope, cleanup,
        typed: |f| if let Err(err) = f(Arc::clone(&payload)).await { errors.push(err.to_string()); },
        mixed: |h| if let Err(err) = match &h.kind { HandlerKind::Async(f) if h.payload_ty == TypeId::of::<E::Payload>() => f(Arc::clone(&payload) as ArcAny).await, _ => Err(mismatch_err::<E>(h, 1, "output")) } { errors.push(err.to_string()); }
      );
      finish_emit(E::NAME, errors)
    }
    pub async fn emit_parallel[E: EventKey<Mode = AsyncMode>](&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
      let lookup = self.bus.typed_snapshot::<E, TypedAsync<E::Payload, E::Output>>();
      let (scope, mut futs, mut cleanup) = (self.ctx.scope_ref(), Vec::<BoxFuture<'static, Result<(), CoreError>>>::new(), OnceCleanup(&self.bus, Vec::new()));
      dispatch_typed_or_mixed!(lookup, scope, cleanup,
        typed: |f| { let fut = f(Arc::clone(&payload)); futs.push(Box::pin(async move { fut.await.map(|_| ()) })); },
        mixed: |h| futs.push(match &h.kind { HandlerKind::Async(f) if h.payload_ty == TypeId::of::<E::Payload>() => f(Arc::clone(&payload) as ArcAny), _ => Box::pin(ready(Err(mismatch_err::<E>(h, 1, "output")))) })
      );
      drop(cleanup);
      finish_emit(E::NAME, join_all(futs).await.into_iter().filter_map(|r| r.err().map(|e| e.to_string())).collect())
    }
    pub fn bail[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static](&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
      let lookup = self.bus.typed_snapshot::<E, TypedSync<E::Payload, Option<R>>>();
      let (scope, mut cleanup) = (self.ctx.scope_ref(), OnceCleanup(&self.bus, Vec::new()));
      dispatch_typed_or_mixed!(lookup, scope, cleanup,
        typed: |f| if let Some(val) = f(payload)? { return Ok(Some(val)); },
        mixed: |h| { let f = h.typed.downcast_ref::<TypedSync<E::Payload, Option<R>>>().ok_or_else(|| mismatch_err::<E>(h, 0, "bail output"))?; if let Some(val) = f(payload)? { return Ok(Some(val)); } }
      );
      Ok(None)
    }
    pub async fn bail_async[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static](&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
      let lookup = self.bus.typed_snapshot::<E, TypedAsync<E::Payload, Option<R>>>();
      let (scope, mut cleanup) = (self.ctx.scope_ref(), OnceCleanup(&self.bus, Vec::new()));
      dispatch_typed_or_mixed!(lookup, scope, cleanup,
        typed: |f| if let Some(val) = f(Arc::clone(&payload)).await? { return Ok(Some(val)); },
        mixed: |h| { let f = h.typed.downcast_ref::<TypedAsync<E::Payload, Option<R>>>().ok_or_else(|| mismatch_err::<E>(h, 1, "bail output"))?; if let Some(val) = f(Arc::clone(&payload)).await? { return Ok(Some(val)); } }
      );
      Ok(None)
    }
    pub fn cascade[E: EventKey<Mode = CascadeMode>, F: FnOnce() -> Result<E::Output, CoreError>](&self, payload: &E::Payload, inner: F) -> Result<E::Output, CoreError> {
      let scope = self.ctx.scope_ref();
      match self.bus.typed_snapshot::<E, TypedCascade<E::Payload, E::Output>>() {
        TypedLookup::Empty => catch_sync(E::NAME, inner),
        TypedLookup::Typed(layers) => run_sync_cascade(0, &layers, scope, E::NAME, payload, &mut Some(inner)),
        TypedLookup::Mixed(es) => run_sync_cascade(0, &collect_mixed_cascade::<E, TypedCascade<E::Payload, E::Output>>(&es, scope, 2)?, scope, E::NAME, payload, &mut Some(inner)),
      }
    }
    pub async fn cascade_async[E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static](&self, payload: Arc<E::Payload>, inner: F) -> Result<E::Output, CoreError> {
      let scope = self.ctx.scope();
      let layers = match self.bus.typed_snapshot::<E, TypedAsyncCascade<E::Payload, E::Output>>() {
        TypedLookup::Empty => return catch_async_res(E::NAME, inner).await,
        TypedLookup::Typed(layers) => layers,
        TypedLookup::Mixed(es) => Arc::new(collect_mixed_cascade::<E, TypedAsyncCascade<E::Payload, E::Output>>(&es, &scope, 3)?),
      };
      build_async_cascade(0, layers, scope, E::NAME, payload, Arc::new(Mutex::new(Some(inner))))().await
    }
    fn register[E: EventKey](&self, kind: HandlerKind, typed: ArcAny, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      let (owner, bus) = (self.ctx.use_site(), Arc::clone(&self.bus));
      let entry = Arc::new(HookEntry { slot: OnceLock::new(), disposable: OnceLock::new(), scope: owner.scope(), global: options.global, once, alive: AtomicBool::new(true), payload_ty: TypeId::of::<E::Payload>(), payload_name: type_name::<E::Payload>(), output_name: type_name::<E::Output>(), kind, typed });
      let (entry_reg, label) = (Arc::clone(&entry), format!("on({})", E::NAME));
      let disposable = owner.fiber().effect_in_context(&owner, move || {
        let slot = bus.insert(TypeId::of::<E>(), E::NAME, Arc::clone(&entry_reg), options.prepend);
        let (bus_d, entry_d) = (Arc::clone(&bus), Arc::clone(&entry_reg));
        Ok(EffectOutput::sync(move || { if entry_d.alive.swap(false, Ordering::AcqRel) { bus_d.remove_slots(&[slot]); } Ok(()) }))
      }, Some(&label))?;
      if once { let _ = entry.disposable.set(disposable.weak()); if !entry.alive.load(Ordering::Acquire) { let _ = disposable.dispose_sync(); } }
      Ok(disposable)
    }
  }
}

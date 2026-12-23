//! Typed, scoped event bus supporting sync, bail, cascade, and raw modes.

use crate::catch_async_res;
use crate::chain::{Chain, Key};
use crate::context::Context;
use crate::effect::{Disposable, EffectEntry, EffectOutput};
use crate::error::{AggregateError, CoreError};
use crate::fast_hash::FastHashMap;
use crate::lock::{lock, read, write};
use futures_util::future::BoxFuture;
#[cfg(feature = "raw-events")]
use serde::{Serialize, de::DeserializeOwned};
use std::any::{Any, TypeId};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};

mod sealed {
  pub trait Sealed {}
}

pub trait EventMode: sealed::Sealed + 'static {}
pub struct SyncMode;
pub struct CascadeMode;
pub struct AsyncCascadeMode;

macro_rules! impl_modes {
  ($($m:ty),+) => { $(impl sealed::Sealed for $m {} impl EventMode for $m {})+ };
}
impl_modes!(SyncMode, CascadeMode, AsyncCascadeMode);

pub trait EventKey: 'static {
  const NAME: &'static str;
  type Mode: EventMode;
  type Payload: Send + Sync + 'static;
  type Output: Send + Sync + 'static;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventOptions {
  pub prepend: bool,
}

impl EventOptions {
  pub fn prepend() -> Self {
    Self { prepend: true }
  }
}

type BoxAny = Box<dyn Any + Send>;
type ArcAny = Arc<dyn Any + Send + Sync>;
type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type SyncNext<'a, O> = &'a mut dyn FnMut() -> Result<O, CoreError>;
type TypedSync<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedCascade<P, O> = Arc<dyn Fn(&P, SyncNext<'_, O>) -> Result<O, CoreError> + Send + Sync>;
type TypedAsyncCascade<P, O> = Arc<dyn Fn(Arc<P>, AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type SyncFn = Arc<dyn Fn(&dyn Any) -> Result<BoxAny, CoreError> + Send + Sync>;
type SyncCascadeFn = Arc<dyn Fn(&dyn Any, SyncNext<'_, BoxAny>) -> Result<BoxAny, CoreError> + Send + Sync>;
type AsyncCascadeFn = Arc<dyn Fn(ArcAny, AsyncNext<BoxAny>) -> BoxFuture<'static, Result<BoxAny, CoreError>> + Send + Sync>;
#[cfg(feature = "raw-events")]
type RawFn = Arc<dyn Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync>;
#[cfg(feature = "raw-events")]
type RawEncodeFn = Arc<dyn Fn(&dyn Any) -> Result<Arc<[u8]>, CoreError> + Send + Sync>;
#[cfg(feature = "raw-events")]
type RawDecodeFn = Arc<dyn Fn(&[u8]) -> Result<ArcAny, CoreError> + Send + Sync>;
type TypedSlot<F> = (Arc<HookEntry>, F);
type SyncLayerCall<L, P, O> = fn(&L, &P, SyncNext<'_, O>) -> Option<Result<O, CoreError>>;
type AsyncLayerCall<L, P, O> = fn(&L, Arc<P>, AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>>;

fn catch_sync<T>(name: &str, f: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
  std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
}

fn type_mismatch<T>(ev: &str, role: &str) -> CoreError {
  CoreError::custom(format!("event \"{ev}\" {role} type mismatch: expected {}", std::any::type_name::<T>()))
}

fn incompatible(ev: &str, h: &Handler) -> CoreError {
  let kind = match h {
    Handler::Sync(_) => "sync",
    Handler::SyncCascade(_) | Handler::AsyncCascade(_) => "cascade",
    #[cfg(feature = "raw-events")]
    Handler::Raw(_) => "raw",
  };
  CoreError::custom(format!("event \"{ev}\" has incompatible {kind} listener"))
}

fn downcast_box<T: 'static>(b: BoxAny, ev: &str, role: &str) -> Result<T, CoreError> {
  b.downcast::<T>().map(|v| *v).map_err(|_| type_mismatch::<T>(ev, role))
}

fn collect_erased<T>(entries: &[Arc<HookEntry>], name: &str, extract: fn(&Handler) -> Option<T>) -> Result<Vec<T>, CoreError> {
  entries.iter().filter(|h| h.alive.load(Ordering::Acquire)).map(|h| extract(&h.handler).ok_or_else(|| incompatible(name, &h.handler))).collect()
}

fn run_sync_cascade<L, P: ?Sized, O>(idx: usize, layers: &[L], name: &str, call: SyncLayerCall<L, P, O>, p: &P, inner: &mut Option<impl FnOnce() -> Result<O, CoreError>>) -> Result<O, CoreError> {
  let mut i = idx;
  while let Some(layer) = layers.get(i) {
    i += 1;
    let mut called = false;
    let mut next = || {
      if called {
        return Err(CoreError::custom("cascade next() called multiple times"));
      }
      called = true;
      run_sync_cascade(i, layers, name, call, p, inner)
    };
    if let Some(res) = call(layer, p, &mut next) {
      return res;
    }
  }
  catch_sync(name, inner.take().ok_or_else(|| CoreError::custom("cascade inner already consumed"))?)
}

fn build_async_cascade<L, P, O, F>(idx: usize, layers: Arc<Vec<L>>, name: &'static str, call: AsyncLayerCall<L, P, O>, p: Arc<P>, inner: Arc<Mutex<Option<F>>>) -> AsyncNext<O>
where
  L: Send + Sync + 'static,
  P: Send + Sync + ?Sized + 'static,
  O: Send + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
{
  let called = Arc::new(AtomicBool::new(false));
  Arc::new(move || {
    let (layers, p, inner, called) = (Arc::clone(&layers), Arc::clone(&p), Arc::clone(&inner), Arc::clone(&called));
    Box::pin(async move {
      if called.swap(true, Ordering::AcqRel) {
        return Err(CoreError::custom("cascade next() called multiple times"));
      }
      let mut i = idx;
      while let Some(layer) = layers.get(i) {
        i += 1;
        if let Some(fut) = call(layer, Arc::clone(&p), build_async_cascade(i, Arc::clone(&layers), name, call, Arc::clone(&p), Arc::clone(&inner))) {
          return fut.await;
        }
      }
      let f = lock(&inner).take().ok_or_else(|| CoreError::custom("cascade inner already consumed"))?;
      catch_async_res(name, f).await
    })
  })
}

enum Handler {
  Sync(SyncFn),
  SyncCascade(SyncCascadeFn),
  AsyncCascade(AsyncCascadeFn),
  #[cfg(feature = "raw-events")]
  Raw(RawFn),
}

struct HookEntry {
  slot: OnceLock<(Key, Key)>,
  disposable: OnceLock<Weak<EffectEntry>>,
  once: bool,
  alive: AtomicBool,
  typed: Option<ArcAny>,
  handler: Handler,
}

impl HookEntry {
  #[inline]
  fn claim(&self, bus: &EventBus) -> bool {
    if !self.once {
      return self.alive.load(Ordering::Acquire);
    }
    if !self.alive.swap(false, Ordering::AcqRel) {
      return false;
    }
    if let Some(&(bkey, ekey)) = self.slot.get() {
      bus.remove(bkey, ekey);
    }
    if let Some(entry) = self.disposable.get().and_then(Weak::upgrade) {
      let _ = entry.dispose_sync_only();
    }
    true
  }
}

struct EventBucket {
  name: String,
  entries: Chain<Arc<HookEntry>>,
  snapshot: Option<Arc<[Arc<HookEntry>]>>,
  typed: Option<ArcAny>,
  mixed: bool,
  types: Vec<TypeId>,
}

impl EventBucket {
  fn ensure_snapshot(&mut self) -> Arc<[Arc<HookEntry>]> {
    Arc::clone(self.snapshot.get_or_insert_with(|| self.entries.iter().map(|(_, e)| Arc::clone(e)).collect::<Vec<_>>().into()))
  }

  fn try_cached<F: Clone + Send + Sync + 'static>(&self) -> Option<TypedLookup<F>> {
    if let Some(cached) = &self.typed {
      if let Ok(snap) = Arc::clone(cached).downcast::<Vec<TypedSlot<F>>>() {
        return Some(TypedLookup::Typed(snap));
      }
      return self.snapshot.as_ref().map(|s| TypedLookup::Fallback(Arc::clone(s)));
    }
    self.mixed.then(|| self.snapshot.as_ref().map(|s| TypedLookup::Fallback(Arc::clone(s)))).flatten()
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
  by_name: FastHashMap<String, Key>,
}

impl BusState {
  fn bind_type(&mut self, tid: TypeId, bkey: Key) {
    if self.by_type.insert(tid, bkey).is_none()
      && let Some(bucket) = self.buckets.get_mut(bkey)
    {
      bucket.types.push(tid);
    }
  }
}

#[cfg(feature = "raw-events")]
struct CodecEntry {
  encode: RawEncodeFn,
  decode: RawDecodeFn,
}

pub(crate) struct EventBus {
  total_hooks: AtomicUsize,
  state: RwLock<BusState>,
  #[cfg(feature = "raw-events")]
  codecs: RwLock<FastHashMap<String, CodecEntry>>,
}

impl EventBus {
  pub(crate) fn new() -> Self {
    Self {
      total_hooks: AtomicUsize::new(0),
      state: RwLock::new(BusState::default()),
      #[cfg(feature = "raw-events")]
      codecs: RwLock::new(FastHashMap::default()),
    }
  }

  #[inline]
  fn is_empty(&self) -> bool {
    self.total_hooks.load(Ordering::Acquire) == 0
  }

  fn insert(&self, tid: Option<TypeId>, name: &str, entry: Arc<HookEntry>, prepend: bool) -> (Key, Key) {
    let mut state = write(&self.state);
    let bkey = tid.and_then(|t| state.by_type.get(&t).copied()).unwrap_or_else(|| {
      let k = state.by_name.get(name).copied().unwrap_or_else(|| {
        let k = state.buckets.push_back(EventBucket { name: name.to_owned(), entries: Chain::new(), snapshot: None, typed: None, mixed: false, types: Vec::new() });
        state.by_name.insert(name.to_owned(), k);
        k
      });
      if let Some(t) = tid {
        state.bind_type(t, k);
      }
      k
    });
    let bucket = state.buckets.get_mut(bkey).expect("bucket exists");
    let ekey = if prepend { bucket.entries.push_front(Arc::clone(&entry)) } else { bucket.entries.push_back(Arc::clone(&entry)) };
    bucket.snapshot = None;
    bucket.typed = None;
    bucket.mixed = false;
    let _ = entry.slot.set((bkey, ekey));
    self.total_hooks.fetch_add(1, Ordering::Release);
    (bkey, ekey)
  }

  fn remove(&self, bkey: Key, ekey: Key) {
    let mut state = write(&self.state);
    let empty = state.buckets.get_mut(bkey).is_some_and(|bucket| {
      if bucket.entries.remove(ekey).is_some() {
        self.total_hooks.fetch_sub(1, Ordering::Release);
        bucket.snapshot = None;
        bucket.typed = None;
        bucket.mixed = false;
      }
      bucket.entries.is_empty()
    });
    if empty && let Some(removed) = state.buckets.remove(bkey) {
      state.by_name.remove(&removed.name);
      for tid in removed.types {
        state.by_type.remove(&tid);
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
      let state = read(&self.state);
      if let Some(&bkey) = state.by_type.get(&tid) {
        if let Some(hit) = state.buckets.get(bkey).and_then(EventBucket::try_cached::<F>) {
          return hit;
        }
      } else if !state.by_name.contains_key(E::NAME) {
        return TypedLookup::Empty;
      }
    }

    let mut state = write(&self.state);
    let Some(bkey) = state.by_type.get(&tid).copied().or_else(|| {
      let k = *state.by_name.get(E::NAME)?;
      state.bind_type(tid, k);
      Some(k)
    }) else {
      return TypedLookup::Empty;
    };
    let Some(bucket) = state.buckets.get_mut(bkey) else {
      return TypedLookup::Empty;
    };
    if let Some(hit) = bucket.try_cached::<F>() {
      return hit;
    }
    if bucket.typed.is_some() || bucket.mixed {
      return TypedLookup::Fallback(bucket.ensure_snapshot());
    }

    let mut slots = Vec::with_capacity(bucket.entries.len());
    for (_, entry) in &bucket.entries {
      match entry.typed.as_deref().and_then(|a| a.downcast_ref::<F>()) {
        Some(f) => slots.push((Arc::clone(entry), f.clone())),
        None => {
          bucket.mixed = entry.typed.is_none();
          return TypedLookup::Fallback(bucket.ensure_snapshot());
        }
      }
    }
    let snap = Arc::new(slots);
    bucket.typed = Some(Arc::clone(&snap) as ArcAny);
    TypedLookup::Typed(snap)
  }

  #[cfg(feature = "raw-events")]
  fn snapshot_by_name(&self, name: &str) -> Option<Arc<[Arc<HookEntry>]>> {
    if self.is_empty() {
      return None;
    }
    {
      let state = read(&self.state);
      let bkey = *state.by_name.get(name)?;
      if let Some(snap) = state.buckets.get(bkey).and_then(|b| b.snapshot.as_ref()) {
        return Some(Arc::clone(snap));
      }
    }
    let mut state = write(&self.state);
    let bkey = *state.by_name.get(name)?;
    Some(state.buckets.get_mut(bkey)?.ensure_snapshot())
  }

  #[cfg(feature = "raw-events")]
  fn cached<T: Clone>(cache: &mut Option<T>, f: impl FnOnce() -> Option<Result<T, CoreError>>) -> Option<Result<T, CoreError>> {
    if let Some(v) = cache { Some(Ok(v.clone())) } else { Some(f()?.inspect(|v| *cache = Some(v.clone()))) }
  }

  #[cold]
  fn emit_erased<E: EventKey<Mode = SyncMode>>(&self, entries: &[Arc<HookEntry>], payload: &E::Payload) -> Result<(), AggregateError> {
    let mut errors = Vec::new();
    #[cfg(feature = "raw-events")]
    let mut enc = None;
    for h in entries {
      if !h.claim(self) {
        continue;
      }
      let res: Result<(), CoreError> = match &h.handler {
        Handler::Sync(f) => f(payload).map(|_| ()),
        #[cfg(feature = "raw-events")]
        Handler::Raw(f) => match Self::cached(&mut enc, || read(&self.codecs).get(E::NAME).map(|c| (c.encode)(payload))) {
          Some(r) => r.and_then(|b| f(b)),
          None => continue,
        },
        other => Err(incompatible(E::NAME, other)),
      };
      if let Err(e) = res {
        errors.push(e.to_string());
      }
    }
    EventEmitter::finish(E::NAME, errors)
  }

  #[inline]
  pub(crate) fn emit_sync<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    match self.typed_snapshot::<E, TypedSync<E::Payload, E::Output>>() {
      TypedLookup::Empty => Ok(()),
      TypedLookup::Typed(entries) => {
        let mut errors = Vec::new();
        for (entry, f) in entries.iter() {
          if entry.claim(self)
            && let Err(e) = f(payload)
          {
            errors.push(e.to_string());
          }
        }
        EventEmitter::finish(E::NAME, errors)
      }
      TypedLookup::Fallback(entries) => self.emit_erased::<E>(&entries, payload),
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
    if self.bus.is_empty() {
      return 0;
    }
    let state = read(&self.bus.state);
    state.by_name.get(name).and_then(|&k| state.buckets.get(k)).map_or(0, |b| b.entries.len())
  }

  pub fn on<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> {
    self.reg_sync::<E, F>(l, o, false)
  }

  pub fn once<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> {
    self.reg_sync::<E, F>(l, o, true)
  }

  #[cfg(feature = "raw-events")]
  pub fn on_raw<F: Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, name: &str, l: F, o: EventOptions) -> Result<Disposable, CoreError> {
    let lbl = name.to_owned();
    self.register(None, name, Handler::Raw(Arc::new(move |b| catch_sync(&lbl, || l(b)))), None, o, false)
  }

  #[inline]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.bus.emit_sync::<E>(payload)
  }

  fn finish(name: &str, errors: Vec<String>) -> Result<(), AggregateError> {
    if errors.is_empty() { Ok(()) } else { Err(AggregateError::new(name, errors)) }
  }

  fn reg_sync<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(
    &self, listener: F, options: EventOptions, once: bool,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedSync<E::Payload, E::Output> = Arc::new(move |p| catch_sync(E::NAME, || listener(p)));
    let t = Arc::clone(&typed);
    let handler = Handler::Sync(Arc::new(move |p| {
      let p = p.downcast_ref::<E::Payload>().ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "payload"))?;
      t(p).map(|v| Box::new(v) as BoxAny)
    }));
    self.register(Some(TypeId::of::<E>()), E::NAME, handler, Some(Arc::new(typed)), options, once)
  }

  pub fn on_cascade<E: EventKey<Mode = CascadeMode>, F: Fn(&E::Payload, SyncNext<'_, E::Output>) -> Result<E::Output, CoreError> + Send + Sync + 'static>(
    &self, listener: F, options: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedCascade<E::Payload, E::Output> = Arc::new(move |p, next| catch_sync(E::NAME, || listener(p, next)));
    let t = Arc::clone(&typed);
    let handler = Handler::SyncCascade(Arc::new(move |payload, next| {
      let p = payload.downcast_ref::<E::Payload>().ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "cascade payload"))?;
      let mut tn = || downcast_box::<E::Output>(next()?, E::NAME, "cascade output");
      t(p, &mut tn).map(|v| Box::new(v) as BoxAny)
    }));
    self.register(Some(TypeId::of::<E>()), E::NAME, handler, Some(Arc::new(typed)), options, false)
  }

  pub fn on_cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &self, listener: F, options: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let l = Arc::new(listener);
    let typed: TypedAsyncCascade<E::Payload, E::Output> = Arc::new(move |p, next| {
      let l = Arc::clone(&l);
      Box::pin(async move { catch_async_res(E::NAME, || l(p, next)).await })
    });
    let t = Arc::clone(&typed);
    let handler = Handler::AsyncCascade(Arc::new(move |payload, next| {
      let t = Arc::clone(&t);
      Box::pin(async move {
        let p = payload.downcast::<E::Payload>().map_err(|_| type_mismatch::<E::Payload>(E::NAME, "cascade payload"))?;
        let tn: AsyncNext<E::Output> = Arc::new(move || {
          let n = Arc::clone(&next);
          Box::pin(async move { downcast_box::<E::Output>(n().await?, E::NAME, "cascade output") })
        });
        t(p, tn).await.map(|v| Box::new(v) as BoxAny)
      })
    }));
    self.register(Some(TypeId::of::<E>()), E::NAME, handler, Some(Arc::new(typed)), options, false)
  }

  fn register(&self, tid: Option<TypeId>, name: &str, handler: Handler, typed: Option<ArcAny>, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
    let owner = self.ctx.use_site();
    let bus = Arc::clone(&self.bus);
    let entry = Arc::new(HookEntry { slot: OnceLock::new(), disposable: OnceLock::new(), once, alive: AtomicBool::new(true), typed, handler });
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
    write(&self.bus.codecs).insert(
      E::NAME.to_owned(),
      CodecEntry {
        encode: Arc::new(|p| {
          let typed = p.downcast_ref::<E::Payload>().ok_or_else(|| CoreError::custom("codec mismatch"))?;
          crate::codec::encode_postcard(typed).map(Arc::from).map_err(|e| CoreError::custom(e.to_string()))
        }),
        decode: Arc::new(|b| crate::codec::decode_postcard::<E::Payload>(b).map(|v| Arc::new(v) as ArcAny).map_err(|e| CoreError::custom(e.to_string()))),
      },
    );
  }

  #[cfg(feature = "raw-events")]
  pub fn emit_raw(&self, name: &str, payload: Arc<[u8]>) -> Result<(), AggregateError> {
    let Some(entries) = self.bus.snapshot_by_name(name) else {
      return Ok(());
    };
    let mut errors = Vec::new();
    let mut dec = None;
    for h in entries.iter() {
      if !h.claim(&self.bus) {
        continue;
      }
      let res = match &h.handler {
        Handler::Raw(f) => f(Arc::clone(&payload)),
        Handler::Sync(f) => match EventBus::cached(&mut dec, || read(&self.bus.codecs).get(name).map(|c| (c.decode)(&payload))) {
          Some(r) => r.and_then(|v| f(v.as_ref()).map(|_| ())),
          None => continue,
        },
        _ => continue,
      };
      if let Err(e) = res {
        errors.push(e.to_string());
      }
    }
    Self::finish(name, errors)
  }

  pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
    match self.bus.typed_snapshot::<E, TypedSync<E::Payload, Option<R>>>() {
      TypedLookup::Empty => Ok(None),
      TypedLookup::Typed(entries) => {
        for (entry, f) in entries.iter() {
          if entry.claim(&self.bus)
            && let Some(val) = f(payload)?
          {
            return Ok(Some(val));
          }
        }
        Ok(None)
      }
      TypedLookup::Fallback(entries) => {
        for h in entries.iter() {
          if !h.claim(&self.bus) {
            continue;
          }
          match &h.handler {
            Handler::Sync(f) => {
              let opt = downcast_box::<Option<R>>(f(payload)?, E::NAME, "bail output")?;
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
    match self.bus.typed_snapshot::<E, TypedCascade<E::Payload, E::Output>>() {
      TypedLookup::Empty => catch_sync(E::NAME, inner),
      TypedLookup::Typed(layers) => run_sync_cascade(0, &layers, E::NAME, |(e, f), p, next| e.alive.load(Ordering::Acquire).then(|| f(p, next)), payload, &mut Some(inner)),
      TypedLookup::Fallback(entries) => {
        let layers = collect_erased(&entries, E::NAME, |h| match h {
          Handler::SyncCascade(f) => Some(Arc::clone(f)),
          _ => None,
        })?;
        let out = run_sync_cascade(0, &layers, E::NAME, |f: &SyncCascadeFn, p: &dyn Any, next| Some(f(p, next)), payload as &dyn Any, &mut Some(|| inner().map(|v| Box::new(v) as BoxAny)))?;
        downcast_box::<E::Output>(out, E::NAME, "cascade output")
      }
    }
  }

  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    match self.bus.typed_snapshot::<E, TypedAsyncCascade<E::Payload, E::Output>>() {
      TypedLookup::Empty => catch_async_res(E::NAME, inner).await,
      TypedLookup::Typed(layers) => {
        let inner_cell = Arc::new(Mutex::new(Some(inner)));
        build_async_cascade(0, layers, E::NAME, |(e, f), p, next| e.alive.load(Ordering::Acquire).then(|| f(p, next)), payload, inner_cell)().await
      }
      TypedLookup::Fallback(entries) => {
        let layers = Arc::new(collect_erased(&entries, E::NAME, |h| match h {
          Handler::AsyncCascade(f) => Some(Arc::clone(f)),
          _ => None,
        })?);
        let inner_cell = Arc::new(Mutex::new(Some(move || Box::pin(async move { inner().await.map(|v| Box::new(v) as BoxAny) }) as BoxFuture<'static, Result<BoxAny, CoreError>>)));
        let out = build_async_cascade(0, layers, E::NAME, |f: &AsyncCascadeFn, p: ArcAny, next| Some(f(p, next)), payload as ArcAny, inner_cell)().await?;
        downcast_box::<E::Output>(out, E::NAME, "cascade output")
      }
    }
  }
}

use crate::context::Context;
use crate::fiber::{Disposable, EffectEntry, EffectOutput, Fiber};
use crate::utils::chain::{Chain, Key};
use crate::utils::lock::lock;
use crate::utils::{AbortSignal, AggregateError, AnyArc, CoreError, append_u64, catch_async_call, catch_async_res, catch_sync, finish_agg, wait_with};
use arc_swap::ArcSwap;
use futures_util::StreamExt;
use futures_util::future::{BoxFuture, ready};
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId, type_name};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

pub type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedSync<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedAsync<P, O> = Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedAsyncCascade<P, O> = Arc<dyn Fn(Arc<P>, AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type ErasedSyncBox = Box<dyn Fn(&dyn Any) -> Result<(), CoreError> + Send + Sync>;
type ErasedAsyncBox = Box<dyn Fn(AnyArc) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
type ErasedSyncMutBox = Box<dyn Fn(&mut dyn Any, &mut EventControl) -> Result<(), CoreError> + Send + Sync>;
type ErasedAsyncMutBox = Box<dyn Fn(Box<dyn Any + Send>, EventControl) -> BoxFuture<'static, Result<(Box<dyn Any + Send>, EventControl), CoreError>> + Send + Sync>;

static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(super) struct Scope(Arc<[u64]>);
impl Scope {
  fns! {
    pub(super) fn root() -> Self { Self::default() }
    pub(super) fn child(&self) -> Self { Self(append_u64(&self.0, NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed))) }
    fn hears(&self, target: &Self) -> bool { let d = self.0.len(); d == 0 || (d <= target.0.len() && target.0[d - 1] == self.0[d - 1]) }
  }
}

mod sealed {
  pub trait Sealed {}
}
pub trait EventMode: sealed::Sealed + 'static {}
macro_rules! event_modes { ($($m:ident),+ $(,)?) => { $(pub struct $m; impl sealed::Sealed for $m {} impl EventMode for $m {})+ }; }
event_modes!(SyncMode, AsyncMode, AsyncCascadeMode, MutSyncMode, MutAsyncMode);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EventControl {
  stopped: bool,
}
impl EventControl {
  fns! { #[inline] pub fn stop_propagation(&mut self) { self.stopped = true; } #[inline] pub fn is_propagation_stopped(&self) -> bool { self.stopped } }
}

pub trait EventKey: 'static {
  const NAME: &'static str;
  type Mode: EventMode;
  type Payload: Send + Sync + 'static;
  type Output: Send + Sync + 'static;
}

#[macro_export]
macro_rules! event_key {
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal $(,)?) => { $crate::event_key!($(#[$meta])* $vis $name => $str_name, $crate::SyncMode, (), ()); };
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal, $payload:ty $(,)?) => { $crate::event_key!($(#[$meta])* $vis $name => $str_name, $crate::SyncMode, $payload, ()); };
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal, $mode:ty, $payload:ty $(,)?) => { $crate::event_key!($(#[$meta])* $vis $name => $str_name, $mode, $payload, ()); };
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal, $mode:ty, $payload:ty, $output:ty $(,)?) => {
    $(#[$meta])* $vis struct $name;
    impl $crate::EventKey for $name { const NAME: &'static str = $str_name; type Mode = $mode; type Payload = $payload; type Output = $output; }
  };
}

#[derive(Clone)]
pub struct FiberErrorReport {
  pub fiber: Fiber,
  pub error: CoreError,
}
crate::event_key!(pub ErrorEvent => "error", FiberErrorReport);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventOptions {
  pub prepend: bool,
  pub global: bool,
  pub priority: i32,
  pub label: Option<Arc<str>>,
}
impl EventOptions {
  fns! {
    pub fn prepend() -> Self { Self { prepend: true, ..Self::default() } }
    pub fn global() -> Self { Self { global: true, ..Self::default() } }
    pub fn priority(priority: i32) -> Self { Self { priority, ..Self::default() } }
    pub fn with_prepend(mut self, prepend: bool) -> Self { self.prepend = prepend; self }
    pub fn with_global(mut self, global: bool) -> Self { self.global = global; self }
    pub fn with_priority(mut self, priority: i32) -> Self { self.priority = priority; self }
    pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self { self.label = Some(label.into()); self }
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

macro_rules! ev_subs {
  (ctx) => {
    fns! {
      pub fn on<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_sync::<E, F>(l, o, false) }
      pub fn on_default<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.reg_sync::<E, F>(l, EventOptions::default(), false) }
      pub fn once<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_sync::<E, F>(l, o, true) }
      pub fn once_default<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.reg_sync::<E, F>(l, EventOptions::default(), true) }
      pub fn on_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_async::<E, F, Fut>(l, o, false) }
      pub fn on_async_default<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.reg_async::<E, F, Fut>(l, EventOptions::default(), false) }
      pub fn once_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_async::<E, F, Fut>(l, o, true) }
      pub fn once_async_default<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.reg_async::<E, F, Fut>(l, EventOptions::default(), true) }
      pub fn on_cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.register::<E>(HookHandler::Cascade(Box::new(Arc::new(move |p, next| catch_async_call(E::NAME, || l(p, next))) as TypedAsyncCascade<E::Payload, E::Output>)), o, false) }
      pub fn on_cascade_async_default<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.on_cascade_async::<E, F>(l, EventOptions::default()) }
      pub fn on_mut<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_sync_mut::<E, F>(l, o, false) }
      pub fn on_mut_default<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.reg_sync_mut::<E, F>(l, EventOptions::default(), false) }
      pub fn once_mut<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_sync_mut::<E, F>(l, o, true) }
      pub fn once_mut_default<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.reg_sync_mut::<E, F>(l, EventOptions::default(), true) }
      pub fn on_mut_async<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_async_mut::<E, F, Fut>(l, o, false) }
      pub fn on_mut_async_default<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.reg_async_mut::<E, F, Fut>(l, EventOptions::default(), false) }
      pub fn once_mut_async<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_async_mut::<E, F, Fut>(l, o, true) }
      pub fn once_mut_async_default<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.reg_async_mut::<E, F, Fut>(l, EventOptions::default(), true) }
    }
  };
  (reg) => {
    fns! {
      pub fn on<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.on::<E, F>(l, o)) }
      pub fn on_default<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_default::<E, F>(l)) }
      pub fn once<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.once::<E, F>(l, o)) }
      pub fn once_default<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_default::<E, F>(l)) }
      pub fn on_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_async::<E, F, Fut>(l, o)) }
      pub fn on_async_default<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_async_default::<E, F, Fut>(l)) }
      pub fn once_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_async::<E, F, Fut>(l, o)) }
      pub fn once_async_default<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_async_default::<E, F, Fut>(l)) }
      pub fn on_cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_cascade_async::<E, F>(l, o)) }
      pub fn on_cascade_async_default<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_cascade_async_default::<E, F>(l)) }
      pub fn on_mut<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_mut::<E, F>(l, o)) }
      pub fn on_mut_default<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_mut_default::<E, F>(l)) }
      pub fn once_mut<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_mut::<E, F>(l, o)) }
      pub fn once_mut_default<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_mut_default::<E, F>(l)) }
      pub fn on_mut_async<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_mut_async::<E, F, Fut>(l, o)) }
      pub fn on_mut_async_default<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_mut_async_default::<E, F, Fut>(l)) }
      pub fn once_mut_async<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_mut_async::<E, F, Fut>(l, o)) }
      pub fn once_mut_async_default<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_mut_async_default::<E, F, Fut>(l)) }
    }
  };
}

pub struct EventSubscriptions<'a> {
  ctx: &'a Context,
  handles: Vec<Disposable>,
}
impl<'a> EventSubscriptions<'a> {
  fns! {
    fn new(ctx: &'a Context) -> Self { Self { ctx, handles: Vec::new() } }
    fn into_handles(mut self) -> Vec<Disposable> { std::mem::take(&mut self.handles) }
    fn push(&mut self, res: Result<Disposable, CoreError>) -> Result<&mut Self, CoreError> { self.handles.push(res?); Ok(self) }
    pub fn add(&mut self, handle: Disposable) -> &mut Self { self.handles.push(handle); self }
  }
  ev_subs!(reg);
}
fns! { impl Drop for EventSubscriptions<'_> { fn drop(&mut self) { self.handles.drain(..).rev().for_each(|h| _ = h.dispose_sync()); } } }
impl_debug! { EventSubscriptions<'_>: |s, f| f.debug_struct("EventSubscriptions").field("count", &s.handles.len()).finish(); }

enum HookHandler {
  Sync { emit: ErasedSyncBox, bail: Option<Box<dyn Any + Send + Sync>> },
  Async { emit: ErasedAsyncBox, bail: Option<Box<dyn Any + Send + Sync>> },
  Cascade(Box<dyn Any + Send + Sync>),
  SyncMut(ErasedSyncMutBox),
  AsyncMut(ErasedAsyncMutBox),
}
fns! {
  impl HookHandler { fn kind(&self) -> EventListenerKind { match self { Self::Sync { .. } => EventListenerKind::Sync, Self::Async { .. } => EventListenerKind::Async, Self::Cascade(_) => EventListenerKind::Cascade, Self::SyncMut(_) => EventListenerKind::MutSync, Self::AsyncMut(_) => EventListenerKind::MutAsync } } }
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
  alive: AtomicBool,
  payload_ty: TypeId,
  payload_name: &'static str,
  output_name: &'static str,
  handler: HookHandler,
}
impl HookEntry {
  fns! {
    fn matches(&self, scope: &Scope) -> bool { self.global || self.scope.hears(scope) }
    fn claim(self: &Arc<Self>, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope) -> bool {
      if !self.matches(scope) || (self.once && !self.alive.swap(false, Ordering::AcqRel)) || (!self.once && !self.alive.load(Ordering::Acquire)) { return false; }
      if self.once { once_list.push(Arc::clone(self)); }
      true
    }
  }
}

fns! {
  fn payload_mismatch<E: EventKey>() -> CoreError { CoreError::custom(format!("event \"{}\" payload type mismatch", E::NAME)) }
  fn mismatch_err<E: EventKey>(h: &HookEntry, expected: EventListenerKind, role: &str) -> CoreError {
    let actual = h.handler.kind();
    if actual != expected {
      let lbl = match actual { EventListenerKind::Sync => "sync", EventListenerKind::Async => "async", EventListenerKind::Cascade => "cascade", EventListenerKind::MutSync => "mut-sync", EventListenerKind::MutAsync => "mut-async" };
      CoreError::custom(format!("event \"{}\" has incompatible {lbl} listener", E::NAME))
    } else if h.payload_ty != TypeId::of::<E::Payload>() { CoreError::custom(format!("event \"{}\" payload type mismatch: expected {}", E::NAME, h.payload_name)) }
    else { CoreError::custom(format!("event \"{}\" {role} type mismatch: expected {} (got {})", E::NAME, type_name::<E::Output>(), h.output_name)) }
  }
  pub(super) fn build_cascade<L: Send + Sync + 'static, O: Send + 'static, R: Fn(&L, AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
    idx: usize, layers: Arc<Vec<L>>, name: &'static str, run: Arc<R>, inner: Arc<Mutex<Option<F>>>,
  ) -> AsyncNext<O> {
    let called = Arc::new(AtomicBool::new(false));
    Arc::new(move || {
      let (layers, run, inner, called) = (Arc::clone(&layers), Arc::clone(&run), Arc::clone(&inner), Arc::clone(&called));
      Box::pin(async move {
        if called.swap(true, Ordering::AcqRel) { return Err(CoreError::custom(format!("{name} next() called multiple times"))); }
        for (off, layer) in layers[idx..].iter().enumerate() {
          let next = build_cascade(idx + off + 1, Arc::clone(&layers), name, Arc::clone(&run), Arc::clone(&inner));
          if let Some(fut) = run(layer, next) { return fut.await; }
        }
        let f = lock(&inner).take().ok_or_else(|| CoreError::custom(format!("{name} inner already consumed")))?;
        catch_async_res(name, f).await
      })
    })
  }
}

type HookSnap = Arc<[Arc<HookEntry>]>;
type TopicBuckets = BTreeMap<i32, Chain<Arc<HookEntry>>>;

struct OnceGuard<'a> {
  bus: &'a EventBus,
  fired: Vec<Arc<HookEntry>>,
}
fns! {
  impl Drop for OnceGuard<'_> {
    fn drop(&mut self) {
      for h in &self.fired {
        if let Some((n, prio, k)) = h.slot.get() { self.bus.remove(n, *prio, *k, h); }
        if let Some(d) = h.disposable.get().and_then(Weak::upgrade) { let _ = d.dispose_sync_only(); }
      }
    }
  }
}

#[derive(Default)]
pub(super) struct EventBus {
  buckets: Mutex<HashMap<Arc<str>, TopicBuckets>>,
  snap: ArcSwap<HashMap<Arc<str>, HookSnap>>,
}
impl EventBus {
  fns! {
    #[inline] fn with_entries<R>(&self, name: &str, default: R, f: impl FnOnce(&[Arc<HookEntry>]) -> R) -> R { self.snap.load().get(name).map_or(default, |s| f(s)) }
    #[inline] fn snapshot(&self, name: &str) -> Option<HookSnap> { self.snap.load().get(name).cloned() }
    #[inline] fn count(&self, name: &str) -> usize { self.with_entries(name, 0, <[Arc<HookEntry>]>::len) }
    fn once_guard(&self) -> OnceGuard<'_> { OnceGuard { bus: self, fired: Vec::new() } }
    fn swap_snap(&self, f: impl FnOnce(&mut HashMap<Arc<str>, HookSnap>)) -> Arc<HashMap<Arc<str>, HookSnap>> { let mut next = (**self.snap.load()).clone(); f(&mut next); self.snap.swap(Arc::new(next)) }
    fn build_snap(by_prio: &TopicBuckets) -> HookSnap { let mut v = Vec::with_capacity(by_prio.values().map(Chain::len).sum()); by_prio.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e)))); v.into() }
    fn event_names(&self) -> Vec<String> { let mut names: Vec<String> = self.snap.load().iter().filter(|(_, s)| s.iter().any(|h| h.alive.load(Ordering::Acquire))).map(|(k, _)| k.as_ref().to_owned()).collect(); names.sort_unstable(); names }
    fn listeners(&self, name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
      self.with_entries(name, Vec::new(), |entries| entries.iter().filter(|h| h.alive.load(Ordering::Acquire)).filter_map(|h| {
        let matches_scope = h.matches(scope);
        (!only_matching || matches_scope).then(|| ListenerInfo { event: name.to_owned(), kind: h.handler.kind(), priority: h.priority, global: h.global, once: h.once, fiber_id: h.fiber_id, fiber_name: h.fiber_name.as_ref().to_owned(), label: h.label.as_deref().map(ToOwned::to_owned), matches_scope, payload_type: h.payload_name.to_owned(), output_type: h.output_name.to_owned() })
      }).collect())
    }
    fn emit_in_scope_counted<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> Result<usize, AggregateError> {
      self.with_entries(E::NAME, Ok(0), |entries| {
        let (mut claimed, mut errors, mut guard) = (0usize, Vec::new(), self.once_guard());
        for h in entries.iter().filter(|h| h.claim(&mut guard.fired, scope)) {
          claimed += 1;
          let res = match &h.handler { HookHandler::Sync { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(payload), _ => Err(mismatch_err::<E>(h, EventListenerKind::Sync, "output")) };
          if let Err(err) = res { errors.push(err.to_string()); }
        }
        drop(guard);
        finish_agg(E::NAME, claimed, errors)
      })
    }
    fn insert(&self, name: &str, priority: i32, entry: Arc<HookEntry>, prepend: bool) -> (Arc<str>, Key) {
      let (res, old) = {
        let mut map = lock(&self.buckets);
        let k = map.get_key_value(name).map_or_else(|| Arc::from(name), |(k, _)| Arc::clone(k));
        let by_prio = map.entry(Arc::clone(&k)).or_default();
        let c = by_prio.entry(priority).or_default();
        let ekey = if prepend { c.push_front(Arc::clone(&entry)) } else { c.push_back(Arc::clone(&entry)) };
        let _ = entry.slot.set((Arc::clone(&k), priority, ekey));
        let snap = Self::build_snap(by_prio);
        ((Arc::clone(&k), ekey), self.swap_snap(|n| _ = n.insert(k, snap)))
      };
      drop(old);
      res
    }
    fn remove(&self, name: &str, priority: i32, key: Key, entry: &HookEntry) {
      let dropped = {
        let mut map = lock(&self.buckets);
        let Some(by_prio) = map.get_mut(name) else { return };
        let Some(c) = by_prio.get_mut(&priority) else { return };
        if !c.get(key).is_some_and(|e| std::ptr::eq(e.as_ref(), entry)) { return; }
        let Some(removed) = c.remove(key) else { return };
        if c.is_empty() { by_prio.remove(&priority); }
        let old = if by_prio.is_empty() { map.remove(name); self.swap_snap(|n| _ = n.remove(name)) }
          else { let k = map.get_key_value(name).map_or_else(|| Arc::from(name), |(k, _)| Arc::clone(k)); let snap = Self::build_snap(&map[name]); self.swap_snap(|n| _ = n.insert(k, snap)) };
        (old, removed)
      };
      drop(dropped);
    }
    fn emit_mut_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> Result<bool, AggregateError> {
      self.with_entries(E::NAME, Ok(false), |entries| {
        let (mut control, mut errors, mut guard) = (EventControl::default(), Vec::new(), self.once_guard());
        for h in entries {
          if control.is_propagation_stopped() { break; }
          if !h.claim(&mut guard.fired, scope) { continue; }
          let res = match &h.handler { HookHandler::SyncMut(f) if h.payload_ty == TypeId::of::<E::Payload>() => f(payload, &mut control), _ => Err(mismatch_err::<E>(h, EventListenerKind::MutSync, "output")) };
          if let Err(err) = res { errors.push(err.to_string()); }
        }
        drop(guard);
        finish_agg(E::NAME, control.is_propagation_stopped(), errors)
      })
    }
    async fn emit_mut_async_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> {
      let Some(snap) = self.snapshot(E::NAME) else { return Ok((payload, false)) };
      let (mut cur, mut control, mut guard): (Box<dyn Any + Send>, EventControl, _) = (Box::new(payload), EventControl::default(), self.once_guard());
      for h in snap.iter() {
        if control.is_propagation_stopped() { break; }
        if !h.claim(&mut guard.fired, scope) { continue; }
        match &h.handler { HookHandler::AsyncMut(f) if h.payload_ty == TypeId::of::<E::Payload>() => (cur, control) = f(cur, control).await?, _ => return Err(mismatch_err::<E>(h, EventListenerKind::MutAsync, "output")) }
      }
      drop(guard);
      Ok((*cur.downcast::<E::Payload>().map_err(|_| payload_mismatch::<E>())?, control.is_propagation_stopped()))
    }
    async fn emit_async_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
      let Some(snap) = self.snapshot(E::NAME) else { return Ok(()) };
      let (payload, mut errors, mut guard): (AnyArc, Vec<String>, _) = (payload, Vec::new(), self.once_guard());
      for h in snap.iter().filter(|h| h.claim(&mut guard.fired, scope)) {
        let res = match &h.handler { HookHandler::Async { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(Arc::clone(&payload)).await, _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")) };
        if let Err(err) = res { errors.push(err.to_string()); }
      }
      drop(guard);
      finish_agg(E::NAME, (), errors)
    }
    async fn emit_async_parallel_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
      let Some(snap) = self.snapshot(E::NAME) else { return Ok(()) };
      let (payload, mut errors, mut guard, mut claimed): (AnyArc, Vec<String>, _, Vec<Arc<HookEntry>>) = (payload, Vec::new(), self.once_guard(), Vec::new());
      for h in snap.iter().filter(|h| h.claim(&mut guard.fired, scope)) {
        match &h.handler { HookHandler::Async { .. } if h.payload_ty == TypeId::of::<E::Payload>() => claimed.push(Arc::clone(h)), _ => errors.push(mismatch_err::<E>(h, EventListenerKind::Async, "output").to_string()) }
      }
      let mut stream = futures_util::stream::iter(claimed.into_iter().map(|h| {
        let payload = Arc::clone(&payload);
        async move { match &h.handler { HookHandler::Async { emit, .. } => emit(payload).await, _ => Err(mismatch_err::<E>(&h, EventListenerKind::Async, "output")) } }
      })).buffer_unordered(concurrency.max(1));
      while let Some(res) = stream.next().await { if let Err(err) = res { errors.push(err.to_string()); } }
      drop(guard);
      finish_agg(E::NAME, (), errors)
    }
  }
}

impl Context {
  fns! {
    pub fn on_error<F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.on_default::<ErrorEvent, _>(l) }
    pub fn has_hooks(&self, name: &str) -> bool { self.inner.root.events.count(name) > 0 }
    pub fn listener_count(&self, name: &str) -> usize { self.inner.root.events.count(name) }
    pub fn has_hooks_of<E: EventKey>(&self) -> bool { self.inner.root.events.count(E::NAME) > 0 }
    pub fn listener_count_of<E: EventKey>(&self) -> usize { self.inner.root.events.count(E::NAME) }
    pub fn event_names(&self) -> Vec<String> { self.inner.root.events.event_names() }
    pub fn listeners(&self, name: &str) -> Vec<ListenerInfo> { self.inner.root.events.listeners(name, &self.inner.scope, false) }
    pub fn listeners_of<E: EventKey>(&self) -> Vec<ListenerInfo> { self.listeners(E::NAME) }
    pub fn listeners_in_scope(&self, name: &str) -> Vec<ListenerInfo> { self.inner.root.events.listeners(name, &self.inner.scope, true) }
    pub fn listeners_in_scope_of<E: EventKey>(&self) -> Vec<ListenerInfo> { self.listeners_in_scope(E::NAME) }
    pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> { self.inner.root.events.emit_in_scope_counted::<E>(&self.inner.scope, payload).map(|_| ()) }
    pub fn emit_mut<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> Result<bool, AggregateError> { self.inner.root.events.emit_mut_in_scope::<E>(&self.inner.scope, payload) }
    pub async fn emit_mut_async<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> { self.inner.root.events.emit_mut_async_in_scope::<E>(&self.inner.scope, payload).await }
    pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> { self.inner.root.events.emit_async_in_scope::<E>(&self.inner.scope, payload).await }
    pub async fn emit_async_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> { self.inner.root.events.emit_async_parallel_in_scope::<E>(&self.inner.scope, payload, concurrency).await }
    pub fn report_error(&self, err: CoreError) {
      let fiber = self.fiber();
      let err = match err { CoreError::Custom(m) if !m.contains(" (at ") => CoreError::Custom(format!("{m} (at {})", fiber.name())), other => other };
      if !self.has_hooks_of::<ErrorEvent>() { eprintln!("[cordis] error in {} (fiber #{}): {err}", fiber.name(), fiber.id()); return; }
      let report = FiberErrorReport { fiber: fiber.clone(), error: err.clone() };
      match self.inner.root.events.emit_in_scope_counted::<ErrorEvent>(&self.inner.scope, &report) {
        Ok(0) => eprintln!("[cordis] error in {} (fiber #{}): {err}", fiber.name(), fiber.id()),
        Ok(_) => {}
        Err(le) => eprintln!("[cordis] error in {} (fiber #{}): {err} (on_error listener failed: {le})", fiber.name(), fiber.id()),
      }
    }
    pub fn subscribe<S: EventSubscriber>(&self, subscriber: S) -> Result<Disposable, CoreError> {
      self.effect(move || { let mut reg = EventSubscriptions::new(self); subscriber.subscribe(&mut reg)?; Ok(EffectOutput::children(reg.into_handles())) }, Some("subscribe"))
    }
    fn reg_sync_mut<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      self.register::<E>(HookHandler::SyncMut(Box::new(move |p, ctrl| { let p = p.downcast_mut::<E::Payload>().ok_or_else(payload_mismatch::<E>)?; catch_sync(E::NAME, || l(p, ctrl)) })), o, once)
    }
    fn reg_async_mut<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&self, l: F, o: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      let l = Arc::new(l);
      self.register::<E>(HookHandler::AsyncMut(Box::new(move |p, ctrl| match p.downcast::<E::Payload>() {
        Ok(p) => { let l = Arc::clone(&l); catch_async_call(E::NAME, move || { let fut = l(*p, ctrl); async move { fut.await.map(|(p, c)| (Box::new(p) as Box<dyn Any + Send>, c)) } }) }
        Err(_) => Box::pin(ready(Err(payload_mismatch::<E>()))),
      })), o, once)
    }
    fn reg_sync<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      let typed: TypedSync<E::Payload, E::Output> = Arc::new(move |p| catch_sync(E::NAME, || l(p)));
      let t_emit = Arc::clone(&typed);
      let emit: ErasedSyncBox = Box::new(move |p| t_emit(p.downcast_ref::<E::Payload>().ok_or_else(payload_mismatch::<E>)?).map(|_| ()));
      let bail = (TypeId::of::<E::Output>() != TypeId::of::<()>()).then(|| Box::new(typed) as Box<dyn Any + Send + Sync>);
      self.register::<E>(HookHandler::Sync { emit, bail }, o, once)
    }
    fn reg_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(&self, l: F, o: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      let (l, l_emit) = { let a = Arc::new(l); (Arc::clone(&a), a) };
      let emit: ErasedAsyncBox = Box::new(move |p| match p.downcast::<E::Payload>() {
        Ok(p) => { let l = Arc::clone(&l_emit); catch_async_call(E::NAME, move || { let fut = l(p); async move { fut.await.map(|_| ()) } }) }
        Err(_) => Box::pin(ready(Err(payload_mismatch::<E>()))),
      });
      let bail = (TypeId::of::<E::Output>() != TypeId::of::<()>()).then(|| Box::new(Arc::new(move |p| { let l = Arc::clone(&l); catch_async_call(E::NAME, move || l(p)) }) as TypedAsync<E::Payload, E::Output>) as Box<dyn Any + Send + Sync>);
      self.register::<E>(HookHandler::Async { emit, bail }, o, once)
    }
    pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
      self.inner.root.events.with_entries(E::NAME, Ok(None), |entries| {
        let mut guard = self.inner.root.events.once_guard();
        for h in entries.iter().filter(|h| h.claim(&mut guard.fired, &self.inner.scope)) {
          match &h.handler { HookHandler::Sync { bail: Some(b), .. } if let Some(f) = b.downcast_ref::<TypedSync<E::Payload, Option<R>>>() => match f(payload) { Ok(None) => continue, res => return res }, _ => return Err(mismatch_err::<E>(h, EventListenerKind::Sync, "bail output")) }
        }
        Ok(None)
      })
    }
    pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
      let Some(snap) = self.inner.root.events.snapshot(E::NAME) else { return Ok(None) };
      let mut guard = self.inner.root.events.once_guard();
      for h in snap.iter().filter(|h| h.claim(&mut guard.fired, &self.inner.scope)) {
        match &h.handler { HookHandler::Async { bail: Some(b), .. } if let Some(f) = b.downcast_ref::<TypedAsync<E::Payload, Option<R>>>() => match f(Arc::clone(&payload)).await { Ok(None) => continue, res => return res }, _ => return Err(mismatch_err::<E>(h, EventListenerKind::Async, "bail output")) }
      }
      Ok(None)
    }
    pub fn wait_for<E: EventKey<Mode = SyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>> where E::Payload: Clone, E::Output: Default {
      wait_with(signal, |tx| self.once::<E, _>(move |p| { let _ = lock(&tx).take().map(|tx| tx.send(p.clone())); Ok(E::Output::default()) }, o))
    }
    pub fn wait_for_async<E: EventKey<Mode = AsyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where E::Output: Default {
      wait_with(signal, |tx| self.once_async::<E, _, _>(move |p| { let _ = lock(&tx).take().map(|tx| tx.send(p)); ready(Ok(E::Output::default())) }, o))
    }
    pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(&self, payload: Arc<E::Payload>, inner: F) -> Result<E::Output, CoreError> {
      let Some(snap) = self.inner.root.events.snapshot(E::NAME) else { return catch_async_res(E::NAME, inner).await };
      let scope = self.inner.scope.clone();
      let layers: Vec<_> = snap.iter().filter(|h| h.matches(&scope) && h.alive.load(Ordering::Acquire)).map(|h| match &h.handler {
        HookHandler::Cascade(c) => c.downcast_ref::<TypedAsyncCascade<E::Payload, E::Output>>().map(|f| (Arc::clone(h), Arc::clone(f))).ok_or_else(|| mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output")),
        _ => Err(mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output")),
      }).collect::<Result<_, _>>()?;
      build_cascade(0, Arc::new(layers), E::NAME, Arc::new(move |(e, f): &(Arc<HookEntry>, TypedAsyncCascade<E::Payload, E::Output>), next| (e.matches(&scope) && e.alive.load(Ordering::Acquire)).then(|| f(Arc::clone(&payload), next))), Arc::new(Mutex::new(Some(inner))))().await
    }
    fn register<E: EventKey>(&self, handler: HookHandler, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      let (owner, bus, fiber, priority) = (self.clone(), Arc::clone(&self.inner.root.events), self.fiber(), options.priority);
      let entry = Arc::new(HookEntry { slot: OnceLock::new(), disposable: OnceLock::new(), scope: owner.inner.scope.clone(), global: options.global, once, priority, fiber_id: fiber.id(), fiber_name: Arc::from(fiber.name()), label: options.label, alive: AtomicBool::new(true), payload_ty: TypeId::of::<E::Payload>(), payload_name: type_name::<E::Payload>(), output_name: type_name::<E::Output>(), handler });
      let (entry_d, bus_d) = (Arc::clone(&entry), Arc::clone(&bus));
      let disp = owner.fiber().effect_in_context(&owner, move || Ok(EffectOutput::sync(move || { if entry_d.alive.swap(false, Ordering::SeqCst) && let Some((name, prio, key)) = entry_d.slot.get() { bus_d.remove(name, *prio, *key, &entry_d); } Ok(()) })), Some(E::NAME))?;
      let _ = entry.disposable.set(Arc::downgrade(&disp.entry));
      if entry.alive.load(Ordering::Acquire) {
        let (name, key) = bus.insert(E::NAME, priority, Arc::clone(&entry), options.prepend);
        std::sync::atomic::fence(Ordering::SeqCst);
        if !entry.alive.load(Ordering::Acquire) { bus.remove(&name, priority, key, &entry); }
      }
      Ok(disp)
    }
  }
  ev_subs!(ctx);
}

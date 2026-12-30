use super::{
  bus::EventBus,
  store::{HookEntry, HookSnap},
  wildcard::{WildcardKey, parse_wildcard_pattern},
};
use crate::{
  context::{Context, PaddedLease},
  fiber::{Disposable, FiberState},
  reflect::RealmId,
  service::Service,
  utils::{AbortSignal, AggregateError, CoreError, IdPath, PollStep, finish_agg, lock::lock},
};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::{
  any::Any,
  cell::Cell,
  collections::VecDeque,
  fmt,
  future::Future,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Weak,
    atomic::{AtomicU64, Ordering},
  },
  task::Context as TaskContext,
  time::Duration,
};

pub(super) const EVENT_SHARDS: usize = 64;
pub(super) const TRACE_ACTIVE_BIT: u64 = 1 << 62;
pub(super) const WILD_ACTIVE_BIT: u64 = 1 << 61;
pub(super) const ASYNC_WILD_ACTIVE_BIT: u64 = 1 << 60;
pub(super) const SYNC_FLAG_BITS: u64 = TRACE_ACTIVE_BIT | WILD_ACTIVE_BIT;
pub(super) const ALL_FLAG_BITS: u64 = TRACE_ACTIVE_BIT | WILD_ACTIVE_BIT | ASYNC_WILD_ACTIVE_BIT;
pub(super) const SHARD_NONEMPTY_BIT: u64 = 1;
pub(super) const VERSION_MASK: u64 = !(ALL_FLAG_BITS | SHARD_NONEMPTY_BIT);
pub(super) const UNSCOPED_BIT: u64 = 1 << 63;
pub(super) const DISPOSE_EPOCH_MASK: u64 = !UNSCOPED_BIT;
pub(super) const WILD_PREFIX_SHARDS: usize = 64;
pub(super) const MAX_WILD_CACHE_PER_SHARD: usize = 64;
pub(super) const MAX_WILDCARD_PATTERN_BYTES: usize = 512;
pub(super) const MAX_WILDCARD_SEGMENTS: usize = 64;
pub(super) const MAX_WILDCARD_MULTI_SEGMENTS: usize = 16;
pub(super) const STATE_DEAD: usize = 0;
pub(super) const STATE_UNBOUNDED: usize = usize::MAX;
pub(super) const DEFAULT_MAX_TRACE_DISPATCHES: usize = 4096;
pub(super) const MAX_SYNC_EMIT_DEPTH: u16 = 64;
pub(super) static NEXT_BUS_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

pub(super) const EVENT_TLS_SIZE: usize = 16;
pub(super) static EVENT_TLS_DROP_GEN: AtomicU64 = AtomicU64::new(0);

pub(super) struct EventTlsSlot {
  pub(super) bus_and_shard: Cell<u64>,
  pub(super) drop_gen: Cell<u64>,
  pub(super) version: Cell<u64>,
  pub(super) topic: Cell<&'static str>,
  pub(super) weak: Cell<Option<Weak<PaddedLease<Arc<HookSnap>>>>>,
}
impl EventTlsSlot {
  const fn empty() -> Self {
    Self { bus_and_shard: Cell::new(0), drop_gen: Cell::new(0), version: Cell::new(0), topic: Cell::new(""), weak: Cell::new(None) }
  }
}
pub(super) const EVT_TLS_SLOTS: usize = 64;
pub(super) struct EvtTlsSlot {
  pub(super) bus_id: Cell<u64>,
  pub(super) drop_gen: Cell<u64>,
  pub(super) ver: Cell<u64>,
  pub(super) wild_ep: Cell<u64>,
  pub(super) tid: Cell<std::any::TypeId>,
  pub(super) weak: Cell<Option<Weak<dyn Any + Send + Sync>>>,
}
impl EvtTlsSlot {
  const fn empty() -> Self {
    Self { bus_id: Cell::new(0), drop_gen: Cell::new(0), ver: Cell::new(0), wild_ep: Cell::new(0), tid: Cell::new(std::any::TypeId::of::<()>()), weak: Cell::new(None) }
  }
}
#[inline(always)]
pub(super) const fn evt_tls_idx(bus_id: u64, name_hash: u64) -> usize {
  ((bus_id.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ name_hash ^ (name_hash >> 32)) as usize) & (EVT_TLS_SLOTS - 1)
}
pub(super) struct EventTlsState {
  pub(super) depth: Cell<u16>,
  lease_shard: Cell<u8>,
  pub(super) sync_drop_gen: Cell<u64>,
  pub(super) slots: [EventTlsSlot; EVENT_TLS_SIZE],
  pub(super) sync_slots: [EvtTlsSlot; EVT_TLS_SLOTS],
}
impl EventTlsState {
  const fn empty() -> Self {
    Self {
      depth: Cell::new(0),
      lease_shard: Cell::new(u8::MAX),
      sync_drop_gen: Cell::new(0),
      slots: [const { EventTlsSlot::empty() }; EVENT_TLS_SIZE],
      sync_slots: [const { EvtTlsSlot::empty() }; EVT_TLS_SLOTS],
    }
  }
  #[cold]
  #[inline(never)]
  pub(super) fn sweep_dropped_sync_slots(&self, cur_gen: u64) {
    for sl in &self.sync_slots {
      if sl.bus_id.get() != 0 && sl.drop_gen.get() != cur_gen {
        let w = sl.weak.take();
        if w.as_ref().is_some_and(|weak| weak.strong_count() > 0) {
          sl.weak.set(w);
        } else {
          sl.bus_id.set(0);
        }
        sl.drop_gen.set(cur_gen);
      }
    }
    self.sync_drop_gen.set(cur_gen);
  }
  #[inline(always)]
  pub(super) fn lease_shard(&self) -> usize {
    let s = self.lease_shard.get();
    if s != u8::MAX { s as usize } else { self.init_lease_shard() }
  }
  #[cold]
  #[inline(never)]
  fn init_lease_shard(&self) -> usize {
    let s = crate::context::next_lease_shard();
    self.lease_shard.set(s as u8);
    s
  }
}
thread_local! {
  pub(super) static EVENT_TLS: EventTlsState = const { EventTlsState::empty() };
}
pub(super) struct ResetDepth<'a>(pub(super) &'a Cell<u16>, pub(super) u16);
impl Drop for ResetDepth<'_> {
  #[inline(always)]
  fn drop(&mut self) {
    self.0.set(self.1);
  }
}
pub(super) struct SyncDepthGuard(u16);
impl SyncDepthGuard {
  #[inline(always)]
  pub(super) fn enter() -> Option<Self> {
    EVENT_TLS.with(|tls| {
      let d = tls.depth.get();
      if d >= MAX_SYNC_EMIT_DEPTH {
        return None;
      }
      tls.depth.set(d.wrapping_add(1));
      Some(Self(d))
    })
  }
  #[inline(always)]
  pub(super) fn with_depth<R>(name: &'static str, f: impl FnOnce(&EventTlsState) -> Result<R, Box<AggregateError>>) -> Result<R, Box<AggregateError>> {
    EVENT_TLS.with(|tls| {
      let d = tls.depth.get();
      if d >= MAX_SYNC_EMIT_DEPTH {
        return Err(EventBus::make_agg_err(name, vec![Self::depth_err(name)]));
      }
      tls.depth.set(d.wrapping_add(1));
      let _reset = ResetDepth(&tls.depth, d);
      f(tls)
    })
  }
  #[inline(always)]
  pub(super) fn is_at_limit() -> bool {
    EVENT_TLS.with(|tls| tls.depth.get() >= MAX_SYNC_EMIT_DEPTH)
  }
  #[cold]
  #[inline(never)]
  pub(super) fn depth_err(name: &str) -> String {
    format!("event \"{name}\" exceeded maximum sync recursion depth ({MAX_SYNC_EMIT_DEPTH})")
  }
}
impl Drop for SyncDepthGuard {
  #[inline(always)]
  fn drop(&mut self) {
    let prev = self.0;
    let _ = EVENT_TLS.try_with(|tls| tls.depth.set(prev));
  }
}

pub(super) type ErrMsg = String;
pub(super) type ErrList = Vec<String>;

pub type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
pub(super) trait SyncEmitFn<P>: Any + Send + Sync {
  fn call(&self, payload: &P) -> Option<Box<ErrMsg>>;
  fn into_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync>;
}
pub(super) struct SyncListener<F, O>(pub(super) F, pub(super) std::marker::PhantomData<fn() -> O>);
impl<P: 'static, O: 'static, F: Fn(&P) -> Result<O, CoreError> + Send + Sync + 'static> SyncEmitFn<P> for SyncListener<F, O> {
  #[inline(always)]
  fn call(&self, payload: &P) -> Option<Box<ErrMsg>> {
    Context::err_to_msg((self.0)(payload))
  }
  #[inline(always)]
  fn into_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
    self
  }
}
pub(super) trait SyncBatch<P: 'static>: Send + Sync {
  fn run_unscoped(&self, name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, payload: &P) -> Result<usize, Box<AggregateError>>;
  fn run_auto(&self, ctx: super::sync_dispatch::FastDispatchCtx<'_>, payload: &P) -> Result<usize, Box<AggregateError>>;
}
pub(super) type TypedSync<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
pub(super) type TypedSyncEmit<P> = Arc<dyn SyncEmitFn<P>>;
pub(super) type TypedAsync<P, O> = Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
pub(super) type TypedAsyncEmit<P> = Arc<dyn Fn(Arc<P>, &mut TaskContext<'_>) -> PollStep<Option<Box<str>>> + Send + Sync>;
pub(super) type TypedAsyncCascade<P, O> = Arc<dyn Fn(Arc<P>, AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
pub(super) type TypedMutSyncEmit<P> = Arc<dyn Fn(&mut P, &mut EventControl) -> Option<Box<ErrMsg>> + Send + Sync>;
pub(super) type TypedAsyncMut<P> = Arc<dyn Fn(P, EventControl, &mut TaskContext<'_>) -> PollStep<Result<(P, EventControl), Box<CoreError>>> + Send + Sync>;
pub(super) type ScopeTag = (u32, u64);
#[inline(always)]
pub(super) fn scope_tag_matches((depth, leaf): ScopeTag, target: &[u64]) -> bool {
  let d = depth as usize;
  d == 0 || (d <= target.len() && target[d - 1] == leaf)
}

#[derive(Clone)]
pub(super) enum FastSlice<F> {
  One(F),
  Two([F; 2]),
  Many(Arc<[F]>),
}
impl<F> FastSlice<F> {
  impl_ctx_fwd!(priv_inline: as_slice() -> &[F] => |s| match s { Self::One(f) => std::slice::from_ref(f), Self::Two(pair) => pair.as_slice(), Self::Many(s) => s };);
}
pub(super) enum FastSync<P: 'static> {
  One(TypedSyncEmit<P>),
  Two([TypedSyncEmit<P>; 2]),
  Many(Arc<[TypedSyncEmit<P>]>),
  Mono(Arc<dyn SyncBatch<P>>),
}
impl<P: 'static> Clone for FastSync<P> {
  #[inline(always)]
  fn clone(&self) -> Self {
    match self {
      Self::One(f) => Self::One(Arc::clone(f)),
      Self::Two(pair) => Self::Two(pair.clone()),
      Self::Many(s) => Self::Many(Arc::clone(s)),
      Self::Mono(b) => Self::Mono(Arc::clone(b)),
    }
  }
}
pub(super) type FastMutSync<P> = FastSlice<TypedMutSyncEmit<P>>;
pub(super) type FastAsync<P> = FastSlice<TypedAsyncEmit<P>>;
pub(super) type FastMutAsync<P> = FastSlice<TypedAsyncMut<P>>;
pub(super) type FastCascade<P, O> = FastSlice<TypedAsyncCascade<P, O>>;
pub(super) type WildcardFn = Box<dyn Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync>;
pub(super) type AsyncWildcardFn = Box<dyn Fn(AsyncWildcardEvent) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
pub(super) type AnyBox = Box<dyn Any + Send + Sync>;
pub(super) type PackFastFn = fn(&[Arc<HookEntry>]) -> Option<AnyBox>;

#[cfg(not(target_arch = "wasm32"))]
pub(super) use std::time::Instant as TraceTimer;
#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
pub(super) struct TraceTimer;
#[cfg(target_arch = "wasm32")]
impl TraceTimer {
  pub(super) fn now() -> Self {
    Self
  }
  pub(super) fn elapsed(&self) -> Duration {
    Duration::ZERO
  }
}

const OPT_PREPEND_SET: u8 = 1 << 0;
const OPT_GLOBAL_SET: u8 = 1 << 1;
const OPT_PRIORITY_SET: u8 = 1 << 2;

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(crate) struct Scope(pub(super) IdPath);
impl Scope {
  pub(crate) fn child(&self) -> Self {
    Self(self.0.push(NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed)))
  }
  pub(super) fn hears(&self, target: &Self) -> bool {
    let (a, b) = (self.0.as_slice(), target.0.as_slice());
    a.is_empty() || (a.len() <= b.len() && b[a.len() - 1] == a[a.len() - 1])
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
  pub(super) stopped: bool,
}
impl EventControl {
  impl_ctx_fwd!(sync: is_propagation_stopped() -> bool => |s| s.stopped;);
  pub fn stop_propagation(&mut self) {
    self.stopped = true;
  }
  pub fn stop(mut self) -> Self {
    (self.stopped = true, self).1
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
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal $(,)?) => { $crate::event_key!($(#[$meta])* $vis $name => $str_name, $crate::SyncMode, (), ()); };
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal, $payload:ty $(,)?) => { $crate::event_key!($(#[$meta])* $vis $name => $str_name, $crate::SyncMode, $payload, ()); };
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal, $mode:ty, $payload:ty $(,)?) => { $crate::event_key!($(#[$meta])* $vis $name => $str_name, $mode, $payload, ()); };
  ($(#[$meta:meta])* $vis:vis $name:ident => $str_name:literal, $mode:ty, $payload:ty, $output:ty $(,)?) => {
    $(#[$meta])* $vis struct $name;
    impl $crate::EventKey for $name { const NAME: &'static str = $str_name; type Mode = $mode; type Payload = $payload; type Output = $output; }
  };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxListenersWarning {
  pub event: String,
  pub count: usize,
  pub max: usize,
  pub fiber_id: u64,
  pub fiber_name: String,
}

pub(super) type MaxListenersHook = Box<dyn Fn(&MaxListenersWarning) + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerEvent<'a> {
  pub id: u64,
  pub event: &'a str,
  pub label: Option<&'a str>,
  pub priority: i32,
  pub fiber_id: u64,
  pub fiber_name: &'a str,
  pub kind: EventListenerKind,
  pub wildcard: bool,
}

pub trait EventListenerObserver: Send + Sync + 'static {
  fn on_enter(&self, _listener: &ListenerEvent<'_>) {}
  fn on_exit(&self, _listener: &ListenerEvent<'_>, _duration: Duration, _stopped_propagation: bool, _error: Option<&str>) {}
}

pub(super) type ListenerObserverHook = Box<dyn EventListenerObserver>;
pub(super) fn obs_call(obs: &ListenerObserverHook, f: impl FnOnce(&dyn EventListenerObserver)) {
  _ = std::panic::catch_unwind(AssertUnwindSafe(|| f(obs.as_ref())));
}

pub(super) type TraceSpanInner = (Option<Arc<ListenerObserverHook>>, Arc<HookEntry>, &'static str);
pub(super) struct TraceSpan(pub(super) TraceTimer, pub(super) Option<TraceSpanInner>);
impl TraceSpan {
  #[inline]
  pub(super) fn start(observer: &Option<Arc<ListenerObserverHook>>, entry: &Arc<HookEntry>, event: &'static str) -> Self {
    observer.as_ref().into_iter().for_each(|obs| obs_call(obs, |o| o.on_enter(&entry.to_listener_event(event))));
    Self(TraceTimer::now(), Some((observer.clone(), Arc::clone(entry), event)))
  }
  #[inline]
  pub(super) fn finish(mut self, stopped: bool, err: Option<String>) -> ListenerTrace {
    let dur = self.0.elapsed();
    let Some((obs, entry, event)) = self.1.take() else { unreachable!("TraceSpan::finish called with empty inner state") };
    obs.into_iter().for_each(|o| obs_call(&o, |o| o.on_exit(&entry.to_listener_event(event), dur, stopped, err.as_deref())));
    entry.to_trace(event, dur, stopped, err)
  }
}
impl Drop for TraceSpan {
  fn drop(&mut self) {
    if let Some((Some(obs), entry, event)) = self.1.take() {
      obs_call(&obs, |o| o.on_exit(&entry.to_listener_event(event), self.0.elapsed(), false, Some("cancelled")));
    }
  }
}

#[derive(Clone)]
pub struct FiberErrorReport {
  pub(super) ctx: Context,
  pub error: CoreError,
}
impl_debug! { FiberErrorReport: |s, f| f.debug_struct("FiberErrorReport").field("fiber_id", &s.ctx.fiber().id()).field("error", &s.error).finish(); }
impl FiberErrorReport {
  pub fn new(ctx: &Context, error: CoreError) -> Self {
    Self { ctx: ctx.clone(), error }
  }
  #[inline(always)]
  pub(super) fn fiber_path(&self) -> &IdPath {
    self.ctx.fiber().ancestor_ids()
  }
  impl_ctx_fwd!(sync:
    fiber_id() -> u64 => |s| s.ctx.fiber().id();
    fiber_name() -> String => |s| s.ctx.fiber().name();
    fiber_state() -> FiberState => |s| s.ctx.fiber().state();
    is_root() -> bool => |s| s.ctx.fiber().is_root();
    is_disposed() -> bool => |s| s.ctx.fiber().is_disposed();
    realm_id(name: &str) -> RealmId => |s| s.ctx.realm_id(name);
    resolve_intercept[S: Service](svc: &S) -> S::Metadata => |s| crate::service::resolve_intercept_internal(svc, &s.ctx, None);
  );
}
crate::event_key!(pub ErrorEvent => "error", FiberErrorReport);

pub struct WildcardEvent<'a> {
  pub name: &'a str,
  pub payload: &'a (dyn Any + Send + Sync),
}
impl<'a> WildcardEvent<'a> {
  impl_ctx_fwd!(sync: downcast_payload[T: Any + Send + Sync + 'static]() -> Option<&'a T> => |s| s.payload.downcast_ref::<T>(););
}
impl_debug! { WildcardEvent<'_>: |s, f| f.debug_struct("WildcardEvent").field("name", &s.name).finish(); }

#[derive(Clone)]
pub struct AsyncWildcardEvent {
  pub name: &'static str,
  pub payload: Arc<dyn Any + Send + Sync>,
}
impl AsyncWildcardEvent {
  impl_ctx_fwd!(sync: downcast_payload[T: Any + Send + Sync + 'static]() -> Option<&T> => |s| s.payload.downcast_ref::<T>(););
  #[inline]
  pub fn into_payload<T: Any + Send + Sync + 'static>(self) -> Option<Arc<T>> {
    self.payload.downcast::<T>().ok()
  }
}
impl_debug! { AsyncWildcardEvent: |s, f| f.debug_struct("AsyncWildcardEvent").field("name", &s.name).finish(); }

#[derive(Debug, Clone, Default)]
pub struct EventOptions {
  pub prepend: bool,
  pub global: bool,
  pub priority: i32,
  pub label: Option<Arc<str>>,
  pub max_calls: Option<usize>,
  pub signal: Option<AbortSignal>,
  pub(super) explicit: u8,
}
impl PartialEq for EventOptions {
  fn eq(&self, o: &Self) -> bool {
    (self.prepend, self.global, self.priority, &self.label, self.max_calls) == (o.prepend, o.global, o.priority, &o.label, o.max_calls)
      && self.signal.as_ref().zip(o.signal.as_ref()).map_or(self.signal.is_none() && o.signal.is_none(), |(a, b)| a.ptr_eq(b))
  }
}
impl Eq for EventOptions {}
macro_rules! impl_event_options {
  (flag: $(($ctor:ident, $with:ident, $field:ident: $ty:ty, $flag:ident $(= $def:ident)?)),+ $(,)?) => {
    $(
      pub fn $ctor($($def: $ty)?) -> Self { Self::default().$with(impl_event_options!(@arg $($def)?)) }
      pub fn $with(mut self, v: $ty) -> Self { self.$field = v; self.explicit |= $flag; self }
    )+
  };
  (@arg $v:ident) => { $v };
  (@arg) => { true };
  (opt: $(($ctor:ident, $with:ident, $field:ident, $ty:ty, $val:expr)),+ $(,)?) => {
    $(
      pub fn $ctor(v: $ty) -> Self { Self::default().$with(v) }
      pub fn $with(mut self, v: $ty) -> Self { self.$field = Some(($val)(v)); self }
    )+
  };
}
impl EventOptions {
  impl_event_options!(flag: (prepend, with_prepend, prepend: bool, OPT_PREPEND_SET), (global, with_global, global: bool, OPT_GLOBAL_SET), (priority, with_priority, priority: i32, OPT_PRIORITY_SET = v));
  impl_event_options!(opt:
    (max_calls, with_max_calls, max_calls, usize, |v| v),
    (times, with_times, max_calls, usize, |v| v),
    (signal, with_signal, signal, AbortSignal, |v| v),
    (label, with_label, label, impl Into<Arc<str>>, Into::into),
  );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventListenerKind {
  Sync,
  Async,
  Cascade,
  MutSync,
  MutAsync,
  Wildcard,
  AsyncWildcard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerInfo {
  pub id: u64,
  pub event: String,
  pub kind: EventListenerKind,
  pub priority: i32,
  pub global: bool,
  pub once: bool,
  #[serde(default)]
  pub remaining_calls: Option<usize>,
  pub fiber_id: u64,
  pub fiber_name: String,
  pub label: Option<String>,
  pub matches_scope: bool,
  #[serde(default)]
  pub wildcard: bool,
  pub payload_type: String,
  pub output_type: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkipReason {
  OutOfScope,
  PropagationStopped,
  AlreadyFiredOrDisposed,
  PriorError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerTrace {
  pub id: u64,
  pub event: String,
  pub label: Option<String>,
  pub priority: i32,
  pub fiber_id: u64,
  pub fiber_name: String,
  pub kind: EventListenerKind,
  pub wildcard: bool,
  pub duration: Duration,
  pub stopped_propagation: bool,
  pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedListener {
  pub id: u64,
  pub event: String,
  pub label: Option<String>,
  pub priority: i32,
  pub fiber_id: u64,
  pub fiber_name: String,
  pub kind: EventListenerKind,
  pub wildcard: bool,
  pub reason: SkipReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchReport {
  pub event: String,
  pub called: Vec<ListenerTrace>,
  pub skipped: Vec<SkippedListener>,
  pub stopped_by: Option<u64>,
  pub total_duration: Duration,
}
impl DispatchReport {
  impl_ctx_fwd!(sync:
    is_propagation_stopped() -> bool => |s| s.stopped_by.is_some();
    has_errors() -> bool => |s| s.called.iter().any(|t| t.error.is_some());
  );
  pub(super) fn empty(event: &str) -> Self {
    Self { event: event.to_owned(), called: Vec::new(), skipped: Vec::new(), stopped_by: None, total_duration: Duration::ZERO }
  }
  pub fn into_result(self) -> Result<Self, AggregateError> {
    let errs: Vec<String> = self.called.iter().filter_map(|t| t.error.clone()).collect();
    finish_agg(&self.event.clone(), self, errs)
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventTraceReport {
  pub dispatches: Vec<DispatchReport>,
  pub called: Vec<ListenerTrace>,
  pub not_called: Vec<ListenerInfo>,
  pub skipped: Vec<SkippedListener>,
  pub orphaned_events: Vec<String>,
  pub total_duration: Duration,
  #[serde(default)]
  pub dropped_dispatches: u64,
}
impl EventTraceReport {
  impl_ctx_fwd!(sync:
    is_empty() -> bool => |s| s.dispatches.is_empty();
    dispatch_count() -> usize => |s| s.dispatches.len();
    has_errors() -> bool => |s| s.dispatches.iter().any(DispatchReport::has_errors);
    has_orphaned_events() -> bool => |s| !s.orphaned_events.is_empty();
    is_truncated() -> bool => |s| s.dropped_dispatches > 0;
  );
}

pub struct EventTraceSession {
  pub(super) bus: Arc<EventBus>,
  pub(super) start_seq: AtomicU64,
  pub(super) scope: Scope,
}
impl EventTraceSession {
  impl_ctx_fwd!(sync:
    report() -> EventTraceReport => |s| s.bus.build_trace_report(Some(s.start_seq.load(Ordering::Acquire)), &s.scope, None);
    clear() -> () => |s| s.start_seq.store(lock(&s.bus.trace_state).next_seq(), Ordering::Release);
  );
  pub fn finish(self) -> EventTraceReport {
    self.report()
  }
}
impl Drop for EventTraceSession {
  fn drop(&mut self) {
    let mut st = lock(&self.bus.trace_state);
    st.sessions = st.sessions.saturating_sub(1);
    (!st.active()).then(|| (self.bus.sync_trace_flag(false), st.reset_buf()));
  }
}
impl_debug! { EventTraceSession: |s, f| f.debug_struct("EventTraceSession").field("start_seq", &s.start_seq.load(Ordering::Relaxed)).finish(); }

pub(super) struct TracedDispatch {
  pub(super) scope: Scope,
  pub(super) emitter: IdPath,
  pub(super) report: DispatchReport,
  pub(super) called_fibers: Vec<IdPath>,
  pub(super) skipped_fibers: Vec<IdPath>,
}

pub(super) struct TracerState {
  pub(super) manual_enabled: bool,
  pub(super) sessions: usize,
  pub(super) base_seq: u64,
  pub(super) manual_start_seq: u64,
  pub(super) max_dispatches: usize,
  pub(super) dispatches: VecDeque<TracedDispatch>,
}
impl Default for TracerState {
  fn default() -> Self {
    Self { manual_enabled: false, sessions: 0, base_seq: 0, manual_start_seq: 0, max_dispatches: DEFAULT_MAX_TRACE_DISPATCHES, dispatches: VecDeque::new() }
  }
}
impl TracerState {
  impl_ctx_fwd!(priv:
    active() -> bool => |s| s.manual_enabled || s.sessions > 0;
    next_seq() -> u64 => |s| s.base_seq + s.dispatches.len() as u64;
  );
  impl_ctx_fwd!(priv_mut:
    trim_to(cap: usize) -> () => |s| { let n = s.dispatches.len().saturating_sub(cap); s.dispatches.drain(..n); s.base_seq += n as u64; };
    reset_buf() -> () => |s| { let next = s.next_seq(); (s.base_seq, s.manual_start_seq) = (next, next); s.dispatches.clear(); };
  );
}

pub trait EventSubscriber {
  fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError>;
}
impl<F: FnOnce(&mut EventSubscriptions<'_>) -> Result<(), CoreError>> EventSubscriber for F {
  fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
    self(reg)
  }
}

pub struct EventSubscriptions<'a> {
  pub(super) ctx: &'a Context,
  pub(super) handles: Vec<Disposable>,
  pub(super) defaults: Option<EventOptions>,
}
impl<'a> EventSubscriptions<'a> {
  pub fn ctx(&self) -> &'a Context {
    self.ctx
  }
  pub(super) fn merge_options(&self, o: EventOptions) -> EventOptions {
    let Some(d) = &self.defaults else { return o };
    EventOptions {
      prepend: if (o.explicit & OPT_PREPEND_SET) != 0 { o.prepend } else { o.prepend || d.prepend },
      global: if (o.explicit & OPT_GLOBAL_SET) != 0 { o.global } else { o.global || d.global },
      priority: if (o.explicit & OPT_PRIORITY_SET) != 0 || o.priority != 0 { o.priority } else { d.priority },
      label: o.label.or_else(|| d.label.clone()),
      max_calls: o.max_calls.or(d.max_calls),
      signal: o.signal.or_else(|| d.signal.clone()),
      explicit: o.explicit | d.explicit,
    }
  }
  pub fn add(&mut self, handle: Disposable) -> &mut Self {
    (self.handles.push(handle), self).1
  }
  pub fn with_defaults(&mut self, defaults: EventOptions) -> &mut Self {
    (self.defaults = Some(defaults), self).1
  }
  pub fn on_error<F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> {
    self.on_default::<ErrorEvent, F>(l)
  }
  impl_event_registrations!(sub);
}

impl Drop for EventSubscriptions<'_> {
  fn drop(&mut self) {
    self.handles.drain(..).rev().for_each(|h| _ = h.dispose_sync());
  }
}
impl_debug! { EventSubscriptions<'_>: |s, f| f.debug_struct("EventSubscriptions").field("count", &s.handles.len()).finish(); }

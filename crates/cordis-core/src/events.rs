use crate::{
  context::{Context, RootHandle},
  fiber::{Disposable, EffectEntry, EffectOutput, Fiber, FiberState},
  reflect::RealmId,
  service::Service,
  utils::{
    AbortSignal, AbortSubscription, AggregateError, AnyArc, CachePadded, CoreError, DirtyKeys, EffectLabel, FastBuildHasher, FastMap, FastSet, IdPath, PollStep, SingleOrMap, await_poll_step,
    catch_async_call, catch_async_res, catch_future_panic, catch_sync,
    chain::{Chain, Key},
    finish_agg, hash_str_const,
    lock::lock,
    poll_async_map, run_before, start_deadline, unit_arc, wait_with,
  },
};
use arc_swap::{ArcSwap, ArcSwapOption};
use futures_util::{
  FutureExt, Stream, StreamExt,
  future::{BoxFuture, Either, ready},
};
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, TypeId, type_name},
  cell::Cell,
  collections::{BTreeMap, VecDeque},
  fmt,
  future::Future,
  hash::Hash,
  panic::AssertUnwindSafe,
  pin::Pin,
  sync::{
    Arc, LazyLock, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
  task::{Context as TaskContext, Poll, Waker},
  time::Duration,
};

const EVENT_SHARDS: usize = 64;
const WILD_ACTIVE_BIT: u64 = 1 << 63;
const TRACE_ACTIVE_BIT: u64 = 1 << 62;
const ASYNC_WILD_ACTIVE_BIT: u64 = 1 << 61;
const FLAG_BITS: u64 = WILD_ACTIVE_BIT | TRACE_ACTIVE_BIT;
const ALL_FLAG_BITS: u64 = FLAG_BITS | ASYNC_WILD_ACTIVE_BIT;
const SHARD_NONEMPTY_BIT: u64 = 1;
const VERSION_MASK: u64 = !(ALL_FLAG_BITS | SHARD_NONEMPTY_BIT);
const UNSCOPED_BIT: u64 = 1 << 63;
const DISPOSE_EPOCH_MASK: u64 = !UNSCOPED_BIT;
const WILD_PREFIX_SHARDS: usize = 64;
const MAX_WILD_CACHE_PER_SHARD: usize = 64;
const MAX_WILDCARD_PATTERN_BYTES: usize = 512;
const MAX_WILDCARD_SEGMENTS: usize = 64;
const MAX_WILDCARD_MULTI_SEGMENTS: usize = 16;
const STATE_DEAD: usize = 0;
const STATE_UNBOUNDED: usize = usize::MAX;
const DEFAULT_MAX_TRACE_DISPATCHES: usize = 4096;
const DEFAULT_EVENT_STREAM_CAPACITY: usize = 64;
const NON_ROOT_BLOCK_ASYNC_TIMEOUT: Duration = Duration::from_millis(100);
static NEXT_BUS_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

type ErrMsg = String;
type ErrList = Vec<String>;

pub type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedSync<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedSyncEmit<P> = Arc<dyn Fn(&P) -> Option<Box<ErrMsg>> + Send + Sync>;
type TypedAsync<P, O> = Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedAsyncEmit<P> = Arc<dyn Fn(Arc<P>, &mut TaskContext<'_>) -> PollStep<Result<(), CoreError>> + Send + Sync>;
type TypedAsyncCascade<P, O> = Arc<dyn Fn(Arc<P>, AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedMutSyncEmit<P> = Arc<dyn Fn(&mut P, &mut EventControl) -> Option<Box<ErrMsg>> + Send + Sync>;
type TypedAsyncMut<P> = Arc<dyn Fn(P, EventControl, &mut TaskContext<'_>) -> PollStep<Result<(P, EventControl), CoreError>> + Send + Sync>;
type ScopeTag = (u32, u64);
#[inline(always)]
fn scope_tag_matches((depth, leaf): ScopeTag, target: &[u64]) -> bool {
  let d = depth as usize;
  d == 0 || (d <= target.len() && target[d - 1] == leaf)
}

enum FastSlice<F> {
  One(F),
  Many(Arc<[F]>),
}
impl<F> FastSlice<F> {
  #[inline(always)]
  fn as_slice(&self) -> &[F] {
    match self {
      Self::One(f) => std::slice::from_ref(f),
      Self::Many(s) => s,
    }
  }
}
type FastSync<P> = FastSlice<TypedSyncEmit<P>>;
type FastMutSync<P> = FastSlice<TypedMutSyncEmit<P>>;
type FastAsync<P> = FastSlice<TypedAsyncEmit<P>>;
type FastMutAsync<P> = FastSlice<TypedAsyncMut<P>>;
type FastCascade<P, O> = FastSlice<TypedAsyncCascade<P, O>>;
type WildcardFn = Box<dyn Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync>;
type AsyncWildcardFn = Box<dyn Fn(AsyncWildcardEvent) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
type AnyBox = Box<dyn Any + Send + Sync>;
type PackFastFn = fn(&[Arc<HookEntry>]) -> Option<AnyBox>;

#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant as TraceTimer;
#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
struct TraceTimer;
#[cfg(target_arch = "wasm32")]
impl TraceTimer {
  fn now() -> Self {
    Self
  }
  fn elapsed(&self) -> Duration {
    Duration::ZERO
  }
}

const OPT_PREPEND_SET: u8 = 1 << 0;
const OPT_GLOBAL_SET: u8 = 1 << 1;
const OPT_PRIORITY_SET: u8 = 1 << 2;

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(super) struct Scope(IdPath);
impl Scope {
  pub(super) fn child(&self) -> Self {
    Self(self.0.push(NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed)))
  }
  fn hears(&self, target: &Self) -> bool {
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

macro_rules! impl_ctx_fwd {
  (sync: $($m:ident $([$($gen:tt)*])? ($($arg:ident: $ty:ty),*) -> $ret:ty $(where [$($wh:tt)*])? => |$s:ident| $body:expr;)+) => {
    $(pub fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret $(where $($wh)*)? { let $s = self; $body })+
  };
  (async: $($m:ident $([$($gen:tt)*])? ($($arg:ident: $ty:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $(pub async fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret { let $s = self; $body })+
  };
  (priv: $($m:ident $([$($gen:tt)*])? ($($arg:ident: $ty:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $(fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret { let $s = self; $body })+
  };
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EventControl {
  stopped: bool,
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

type MaxListenersHook = Box<dyn Fn(&MaxListenersWarning) + Send + Sync>;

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

type ListenerObserverHook = Box<dyn EventListenerObserver>;
fn obs_call(obs: &ListenerObserverHook, f: impl FnOnce(&dyn EventListenerObserver)) {
  _ = std::panic::catch_unwind(AssertUnwindSafe(|| f(obs.as_ref())));
}
fn obs_mismatch(obs: &ListenerObserverHook, h: &HookEntry, event: &str, err: &str) {
  let ev = h.to_listener_event(event);
  obs_call(obs, |o| o.on_enter(&ev));
  obs_call(obs, |o| o.on_exit(&ev, Duration::ZERO, false, Some(err)));
}

type TraceSpanInner = (Option<Arc<ListenerObserverHook>>, Arc<HookEntry>, &'static str);
struct TraceSpan(TraceTimer, Option<TraceSpanInner>);
impl TraceSpan {
  #[inline]
  fn start(observer: &Option<Arc<ListenerObserverHook>>, entry: &Arc<HookEntry>, event: &'static str) -> Self {
    observer.as_ref().into_iter().for_each(|obs| obs_call(obs, |o| o.on_enter(&entry.to_listener_event(event))));
    Self(TraceTimer::now(), Some((observer.clone(), Arc::clone(entry), event)))
  }
  #[inline]
  fn finish(mut self, stopped: bool, err: Option<String>) -> Option<ListenerTrace> {
    let dur = self.0.elapsed();
    self.1.take().map(|(obs, entry, event)| {
      obs.into_iter().for_each(|o| obs_call(&o, |o| o.on_exit(&entry.to_listener_event(event), dur, stopped, err.as_deref())));
      entry.to_trace(event, dur, stopped, err)
    })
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
  fiber: Fiber,
  pub error: CoreError,
}
impl_debug! { FiberErrorReport: |s, f| f.debug_struct("FiberErrorReport").field("fiber_id", &s.fiber.id()).field("error", &s.error).finish(); }
impl FiberErrorReport {
  pub fn new(ctx: &Context, error: CoreError) -> Self {
    Self { fiber: ctx.fiber().clone(), error }
  }
  #[inline(always)]
  fn fiber_path(&self) -> &IdPath {
    self.fiber.ancestor_ids()
  }
  impl_ctx_fwd!(sync:
    fiber_id() -> u64 => |s| s.fiber.id();
    fiber_name() -> String => |s| s.fiber.name();
    fiber_state() -> FiberState => |s| s.fiber.state();
    is_root() -> bool => |s| s.fiber.is_root();
    is_disposed() -> bool => |s| s.fiber.is_disposed();
    realm_id(name: &str) -> RealmId => |s| s.fiber.ctx().realm_id(name);
    resolve_intercept[S: Service](svc: &S) -> S::Metadata => |s| svc.resolve_intercept(&s.fiber.ctx());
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
  explicit: u8,
}
impl PartialEq for EventOptions {
  fn eq(&self, o: &Self) -> bool {
    (self.prepend, self.global, self.priority, &self.label, self.max_calls) == (o.prepend, o.global, o.priority, &o.label, o.max_calls)
      && self.signal.as_ref().zip(o.signal.as_ref()).map_or(self.signal.is_none() && o.signal.is_none(), |(a, b)| a.ptr_eq(b))
  }
}
impl Eq for EventOptions {}
macro_rules! impl_event_options {
  (bool_flag: $(($ctor:ident, $with:ident, $field:ident, $flag:ident)),+ $(,)?) => {
    $(
      pub fn $ctor() -> Self { Self::default().$with(true) }
      pub fn $with(mut self, v: bool) -> Self { self.$field = v; self.explicit |= $flag; self }
    )+
  };
  (val_flag: $(($ctor:ident, $with:ident, $field:ident, $ty:ty, $flag:ident)),+ $(,)?) => {
    $(
      pub fn $ctor(v: $ty) -> Self { Self::default().$with(v) }
      pub fn $with(mut self, v: $ty) -> Self { self.$field = v; self.explicit |= $flag; self }
    )+
  };
  (opt: $(($ctor:ident, $with:ident, $field:ident, $ty:ty, $val:expr)),+ $(,)?) => {
    $(
      pub fn $ctor(v: $ty) -> Self { Self::default().$with(v) }
      pub fn $with(mut self, v: $ty) -> Self { self.$field = Some(($val)(v)); self }
    )+
  };
}
impl EventOptions {
  impl_event_options!(bool_flag: (prepend, with_prepend, prepend, OPT_PREPEND_SET), (global, with_global, global, OPT_GLOBAL_SET));
  impl_event_options!(val_flag: (priority, with_priority, priority, i32, OPT_PRIORITY_SET));
  impl_event_options!(opt:
    (max_calls, with_max_calls, max_calls, usize, |v| v),
    (times, with_times, max_calls, usize, |v| v),
    (signal, with_signal, signal, AbortSignal, |v| v),
    (label, with_label, label, impl Into<Arc<str>>, Into::into),
  );
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OverflowPolicy {
  #[default]
  DropNewest,
  DropOldest,
  BlockAsync,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventStreamOptions {
  pub capacity: usize,
  pub overflow: OverflowPolicy,
  pub event: EventOptions,
}
impl Default for EventStreamOptions {
  fn default() -> Self {
    Self { capacity: DEFAULT_EVENT_STREAM_CAPACITY, overflow: OverflowPolicy::default(), event: EventOptions::default() }
  }
}
macro_rules! impl_stream_options {
  (field: $(($m:ident, $f:ident: $ty:ty)),+ $(,)?) => {
    $(pub fn $m(mut self, $f: $ty) -> Self { self.$f = $f; self })+
  };
  (event: $(($m:ident: $ty:ty)),+ $(,)?) => {
    $(pub fn $m(mut self, v: $ty) -> Self { self.event = self.event.$m(v); self })+
  };
}
impl EventStreamOptions {
  impl_stream_options!(field: (with_capacity, capacity: usize), (with_overflow, overflow: OverflowPolicy), (with_event_options, event: EventOptions));
  impl_stream_options!(event: (with_priority: i32), (with_global: bool), (with_prepend: bool), (with_max_calls: usize), (with_signal: AbortSignal), (with_label: impl Into<Arc<str>>));
}

type RingQueue<T> = (usize, OverflowPolicy, Option<Duration>, Mutex<(VecDeque<T>, bool, Option<Waker>)>, tokio::sync::Notify, AtomicU64);
fn ring_close<T>(r: &RingQueue<T>) {
  let w = {
    let mut st = lock(&r.3);
    (st.1 = true, st.2.take()).1
  };
  w.into_iter().for_each(Waker::wake);
  r.4.notify_waiters();
}
struct StreamTx<T>(Arc<RingQueue<T>>);
impl<T> Drop for StreamTx<T> {
  fn drop(&mut self) {
    ring_close(&self.0);
  }
}
impl<T: Send + 'static> StreamTx<T> {
  fn send_sync(&self, item: T) {
    let w = {
      let mut st = lock(&self.0.3);
      (!st.1).then(|| {
        if st.0.len() >= self.0.0 {
          self.0.5.fetch_add(1, Ordering::Relaxed);
          if !matches!(self.0.1, OverflowPolicy::DropOldest) {
            return None;
          }
          st.0.pop_front();
        }
        (st.0.push_back(item), st.2.take()).1
      })
    };
    w.flatten().into_iter().for_each(Waker::wake);
  }
  fn send_async(&self, item: T) -> impl Future<Output = Result<(), CoreError>> + Send + 'static + use<T> {
    if !matches!(self.0.1, OverflowPolicy::BlockAsync) {
      return Either::Right(ready((self.send_sync(item), Ok(())).1));
    }
    let deadline = match self.0.2 {
      Some(timeout) => match start_deadline(Some(timeout)) {
        Some(dl) => Some(dl),
        None => return Either::Right(ready((self.send_sync(item), Ok(())).1)),
      },
      None => None,
    };
    let r = Arc::clone(&self.0);
    Either::Left(async move {
      let mut item = Some(item);
      let wait = async {
        loop {
          let notified = r.4.notified();
          tokio::pin!(notified);
          notified.as_mut().enable();
          let done = {
            let mut st = lock(&r.3);
            (st.1 || st.0.len() < r.0).then(|| ((!st.1).then(|| item.take().map(|v| st.0.push_back(v))), st.2.take()).1)
          };
          if let Some(w) = done {
            return w.map(Waker::wake);
          }
          notified.await;
        }
      };
      if run_before(deadline, wait).await.is_err() {
        r.5.fetch_add(1, Ordering::Relaxed);
      }
      Ok(())
    })
  }
}

pub struct EventStream<T> {
  rx: Arc<RingQueue<T>>,
  disposable: Option<Disposable>,
}
impl<T> Unpin for EventStream<T> {}
impl<T: Send + 'static> EventStream<T> {
  fn build(options: EventStreamOptions, block_timeout: Option<Duration>, register: impl FnOnce(StreamTx<T>, EventOptions) -> Result<Disposable, CoreError>) -> Result<Self, CoreError> {
    let cap = options.capacity.max(1);
    let rx = Arc::new((cap, options.overflow, block_timeout, Mutex::new((VecDeque::with_capacity(cap.min(256)), false, None)), tokio::sync::Notify::new(), AtomicU64::new(0)));
    Ok(Self { disposable: Some(register(StreamTx(Arc::clone(&rx)), options.event)?), rx })
  }
}
impl<T> EventStream<T> {
  impl_ctx_fwd!(sync:
    dropped_count() -> u64 => |s| s.rx.5.load(Ordering::Relaxed);
    is_closed() -> bool => |s| lock(&s.rx.3).1;
  );
  pub fn close(&mut self) {
    self.disposable.take().into_iter().for_each(|d| _ = d.dispose_sync());
    ring_close(&self.rx);
  }
}
impl<T> Stream for EventStream<T> {
  type Item = T;
  fn poll_next(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    let mut st = lock(&self.rx.3);
    if let Some(item) = st.0.pop_front() {
      (drop(st), matches!(self.rx.1, OverflowPolicy::BlockAsync).then(|| self.rx.4.notify_one()), Poll::Ready(Some(item))).2
    } else if st.1 {
      Poll::Ready(None)
    } else {
      ((!st.2.as_ref().is_some_and(|w| w.will_wake(cx.waker()))).then(|| st.2 = Some(cx.waker().clone())), Poll::Pending).1
    }
  }
}
impl<T> Drop for EventStream<T> {
  fn drop(&mut self) {
    self.close();
  }
}
impl<T> fmt::Debug for EventStream<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("EventStream").field("dropped", &self.dropped_count()).field("open", &self.disposable.is_some()).finish()
  }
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
  fn empty(event: &str) -> Self {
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
  bus: Arc<EventBus>,
  start_seq: AtomicU64,
  scope: Scope,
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

struct TracedDispatch {
  scope: Scope,
  emitter: IdPath,
  report: DispatchReport,
  called_fibers: Vec<IdPath>,
  skipped_fibers: Vec<IdPath>,
}

struct TracerState {
  manual_enabled: bool,
  sessions: usize,
  base_seq: u64,
  manual_start_seq: u64,
  max_dispatches: usize,
  dispatches: VecDeque<TracedDispatch>,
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
  fn trim_to(&mut self, cap: usize) {
    let n = self.dispatches.len().saturating_sub(cap);
    self.dispatches.drain(..n);
    self.base_seq += n as u64;
  }
  fn reset_buf(&mut self) {
    let next = self.next_seq();
    (self.base_seq, self.manual_start_seq) = (next, next);
    self.dispatches.clear();
  }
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
  ctx: &'a Context,
  handles: Vec<Disposable>,
  defaults: Option<EventOptions>,
}
impl<'a> EventSubscriptions<'a> {
  pub fn ctx(&self) -> &'a Context {
    self.ctx
  }
  fn merge_options(&self, o: EventOptions) -> EventOptions {
    let Some(d) = &self.defaults else { return o };
    let prepend = if (o.explicit & OPT_PREPEND_SET) != 0 { o.prepend } else { o.prepend || d.prepend };
    let global = if (o.explicit & OPT_GLOBAL_SET) != 0 { o.global } else { o.global || d.global };
    let priority = if (o.explicit & OPT_PRIORITY_SET) != 0 || o.priority != 0 { o.priority } else { d.priority };
    EventOptions {
      prepend,
      global,
      priority,
      label: o.label.or_else(|| d.label.clone()),
      max_calls: o.max_calls.or(d.max_calls),
      signal: o.signal.or_else(|| d.signal.clone()),
      explicit: o.explicit | d.explicit,
    }
  }
  pub fn add(&mut self, handle: Disposable) -> &mut Self {
    self.handles.push(handle);
    self
  }
  pub fn with_defaults(&mut self, defaults: EventOptions) -> &mut Self {
    self.defaults = Some(defaults);
    self
  }
  pub fn on_error<F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> {
    self.on_default::<ErrorEvent, _>(l)
  }
  impl_event_registrations!(sub);
}

macro_rules! impl_reg_pair {
  ($mode:ident, $on:ident, $on_def:ident, $once:ident, $once_def:ident, [$($gen:tt)*], ($($arg:ident: $ty:ty),*), |$ctx:ident, $o:ident, $is_once:ident| $call:expr) => {
    impl_reg_pair!(@one $mode, $on, $on_def, [$($gen)*], ($($arg: $ty),*), |$ctx, $o| { let $is_once = false; $call });
    impl_reg_pair!(@one $mode, $once, $once_def, [$($gen)*], ($($arg: $ty),*), |$ctx, $o| { let $is_once = true; $call });
  };
  (@one ctx, $name:ident, $def:ident, [$($gen:tt)*], ($($arg:ident: $ty:ty),*), |$ctx:ident, $o:ident| $call:expr) => {
    pub fn $name<$($gen)*>(&self, $($arg: $ty,)* o: EventOptions) -> Result<Disposable, CoreError> {
      let ($ctx, $o) = (self, o);
      $call
    }
    pub fn $def<$($gen)*>(&self, $($arg: $ty),*) -> Result<Disposable, CoreError> {
      let ($ctx, $o) = (self, EventOptions::default());
      $call
    }
  };
  (@one sub, $name:ident, $def:ident, [$($gen:tt)*], ($($arg:ident: $ty:ty),*), |$ctx:ident, $o:ident| $call:expr) => {
    pub fn $name<$($gen)*>(&mut self, $($arg: $ty,)* o: EventOptions) -> Result<&mut Self, CoreError> {
      let ($ctx, $o) = (self.ctx, self.merge_options(o));
      self.handles.push($call?);
      Ok(self)
    }
    pub fn $def<$($gen)*>(&mut self, $($arg: $ty),*) -> Result<&mut Self, CoreError> {
      let ($ctx, $o) = (self.ctx, self.defaults.clone().unwrap_or_default());
      self.handles.push($call?);
      Ok(self)
    }
  };
  (@wild $mode:ident, $oa:ident, $oad:ident, $oca:ident, $ocad:ident, $op:ident, $opd:ident, $ocp:ident, $ocpd:ident, [$($gen:tt)*], $reg:ident) => {
    impl_reg_pair!($mode, $oa, $oad, $oca, $ocad, [$($gen)*], (l: F), |c, o, once| c.$reg(WildcardKey::CatchAll, l, once, o));
    impl_reg_pair!($mode, $op, $opd, $ocp, $ocpd, [$($gen)*], (pattern: impl AsRef<str>, l: F), |c, o, once| c.$reg(parse_wildcard_pattern(pattern.as_ref())?, l, once, o));
  };
}
macro_rules! impl_event_registrations {
  ($mode:ident) => {
    impl_reg_pair!(
      $mode, on, on_default, once, once_default,
      [E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static],
      (l: F), |c, o, once| c.reg_sync::<E, F>(l, once, o)
    );
    impl_reg_pair!(
      $mode, on_async, on_async_default, once_async, once_async_default,
      [E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static],
      (l: F), |c, o, once| c.reg_async::<E, F, Fut>(l, once, o)
    );
    impl_reg_pair!(
      $mode, on_cascade_async, on_cascade_async_default, once_cascade_async, once_cascade_async_default,
      [E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static],
      (l: F), |c, o, once| c.reg_cascade::<E, F>(l, once, o)
    );
    impl_reg_pair!(
      $mode, on_mut, on_mut_default, once_mut, once_mut_default,
      [E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static],
      (l: F), |c, o, once| c.reg_sync_mut::<E, F>(l, once, o)
    );
    impl_reg_pair!(
      $mode, on_mut_async, on_mut_async_default, once_mut_async, once_mut_async_default,
      [E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static],
      (l: F), |c, o, once| c.reg_async_mut::<E, F, Fut>(l, once, o)
    );
    impl_reg_pair!(@wild $mode, on_any, on_any_default, once_any, once_any_default, on_pattern, on_pattern_default, once_pattern, once_pattern_default,
      [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static], reg_wildcard);
    impl_reg_pair!(@wild $mode, on_any_async, on_any_async_default, once_any_async, once_any_async_default, on_pattern_async, on_pattern_async_default, once_pattern_async, once_pattern_async_default,
      [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static], reg_wildcard_async);
  };
}
use {impl_event_registrations, impl_reg_pair};
impl Drop for EventSubscriptions<'_> {
  fn drop(&mut self) {
    self.handles.drain(..).rev().for_each(|h| _ = h.dispose_sync());
  }
}
impl_debug! { EventSubscriptions<'_>: |s, f| f.debug_struct("EventSubscriptions").field("count", &s.handles.len()).finish(); }

#[derive(Clone, PartialEq, Eq, Hash)]
enum WildcardSeg {
  Literal(Arc<str>),
  Single,
  Multi,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum WildcardKey {
  CatchAll,
  SingleAny,
  Delimited { delim: u8, segments: Arc<[WildcardSeg]>, pattern: Arc<str> },
}
impl WildcardKey {
  fn as_str(&self) -> &str {
    match self {
      Self::CatchAll => "**",
      Self::SingleAny => "*",
      Self::Delimited { pattern, .. } => pattern,
    }
  }
  fn effect_label(&self) -> EffectLabel {
    match self {
      Self::CatchAll => EffectLabel::Borrowed("**"),
      Self::SingleAny => EffectLabel::Borrowed("*"),
      Self::Delimited { pattern, .. } => EffectLabel::Shared(Arc::clone(pattern)),
    }
  }
  fn matches_event(&self, name: &str) -> bool {
    match self {
      Self::CatchAll => true,
      Self::SingleAny => !name.is_empty() && !name.bytes().any(|b| matches!(b, b'.' | b'/' | b':')),
      Self::Delimited { delim, segments, .. } => matches_delimited(*delim, segments, name),
    }
  }
}

#[inline]
fn next_delim_seg(bytes: &[u8], delim: u8, pos: usize) -> Option<(&[u8], usize)> {
  if pos == usize::MAX {
    return None;
  }
  let mut end = pos;
  while end < bytes.len() && bytes[end] != delim {
    end += 1;
  }
  let next = if end < bytes.len() { end + 1 } else { usize::MAX };
  Some((&bytes[pos..end], next))
}

fn matches_delimited(delim: u8, segments: &[WildcardSeg], name: &str) -> bool {
  let bytes = name.as_bytes();
  if bytes.is_empty() {
    return false;
  }
  let (mut has_any_delim, mut has_my_delim) = (false, false);
  for &b in bytes {
    if b == delim {
      has_my_delim = true;
      break;
    }
    if matches!(b, b'.' | b'/' | b':') {
      has_any_delim = true;
    }
  }
  if has_any_delim && !has_my_delim {
    return false;
  }
  let (mut pos, mut si, mut star) = (0usize, 0usize, None::<(usize, usize)>);
  if !segments.iter().any(|s| matches!(s, WildcardSeg::Multi)) {
    for seg in segments {
      let Some((part, next_pos)) = next_delim_seg(bytes, delim, pos) else { return false };
      if part.is_empty() || matches!(seg, WildcardSeg::Literal(l) if l.as_bytes() != part) {
        return false;
      }
      pos = next_pos;
    }
    return pos == usize::MAX;
  }
  while let Some((part, next_pos)) = next_delim_seg(bytes, delim, pos) {
    match segments.get(si) {
      Some(WildcardSeg::Multi) => (star, si) = (Some((si, pos)), si + 1),
      Some(WildcardSeg::Single) if !part.is_empty() => (pos, si) = (next_pos, si + 1),
      Some(WildcardSeg::Literal(lit)) if !part.is_empty() && lit.as_bytes() == part => (pos, si) = (next_pos, si + 1),
      _ => {
        let Some((msi, mpos)) = star else { return false };
        let Some((_, mnext)) = next_delim_seg(bytes, delim, mpos) else { return false };
        (star, pos, si) = (Some((msi, mnext)), mnext, msi + 1);
      }
    }
  }
  segments[si..].iter().all(|s| matches!(s, WildcardSeg::Multi))
}

fn parse_wildcard_pattern(pattern: &str) -> Result<WildcardKey, CoreError> {
  match pattern {
    "**" => return Ok(WildcardKey::CatchAll),
    "*" => return Ok(WildcardKey::SingleAny),
    _ => {}
  }
  let (invalid, mut delim) = (|| CoreError::custom(format!("invalid wildcard pattern \"{pattern}\"")), None);
  if pattern.is_empty() || pattern.len() > MAX_WILDCARD_PATTERN_BYTES || pattern.bytes().filter(|b| matches!(b, b'.' | b'/' | b':')).any(|b| *delim.get_or_insert(b) != b) {
    return Err(invalid());
  }
  let (d, mut segments, mut has_wild, mut multi_count, mut collapsed) = (delim.ok_or_else(invalid)?, Vec::new(), false, 0usize, false);
  let ch = d as char;
  for raw in pattern.split(ch) {
    match raw {
      "" => return Err(invalid()),
      "*" => (has_wild, _) = (true, segments.push(WildcardSeg::Single)),
      "**" if matches!(segments.last(), Some(WildcardSeg::Multi)) => (has_wild, collapsed) = (true, true),
      "**" if multi_count < MAX_WILDCARD_MULTI_SEGMENTS => (has_wild, multi_count, _) = (true, multi_count + 1, segments.push(WildcardSeg::Multi)),
      s if s.contains('*') => return Err(invalid()),
      s => segments.push(WildcardSeg::Literal(Arc::from(s))),
    }
    if segments.len() > MAX_WILDCARD_SEGMENTS {
      return Err(invalid());
    }
  }
  if !has_wild {
    return Err(invalid());
  }
  let canonical: Arc<str> = if !collapsed {
    Arc::from(pattern)
  } else if matches!(segments.as_slice(), [WildcardSeg::Multi]) {
    Arc::from(format!("**{ch}**"))
  } else {
    Arc::from(
      segments
        .iter()
        .map(|s| match s {
          WildcardSeg::Literal(l) => l.as_ref(),
          WildcardSeg::Single => "*",
          WildcardSeg::Multi => "**",
        })
        .collect::<Vec<_>>()
        .join(&ch.to_string()),
    )
  };
  Ok(WildcardKey::Delimited { delim: d, segments: Arc::from(segments), pattern: canonical })
}

enum HookSlot {
  Exact(u64, &'static str, i32),
  Wildcard(WildcardKey, i32),
}

enum HookHandler {
  Typed { kind: EventListenerKind, typed: AnyBox, pack: PackFastFn, bail: Option<AnyBox> },
  Wildcard(ArcSwapOption<WildcardFn>),
  AsyncWildcard(ArcSwapOption<AsyncWildcardFn>),
  StreamWildcard(ArcSwapOption<StreamTx<AsyncWildcardEvent>>),
}
impl HookHandler {
  fn kind(&self) -> EventListenerKind {
    match self {
      Self::Typed { kind, .. } => *kind,
      Self::Wildcard(_) => EventListenerKind::Wildcard,
      Self::AsyncWildcard(_) | Self::StreamWildcard(_) => EventListenerKind::AsyncWildcard,
    }
  }
  #[inline(always)]
  fn wild_bits(&self) -> u8 {
    match self {
      Self::Typed { .. } => 0,
      Self::Wildcard(_) => 1,
      Self::AsyncWildcard(_) => 2,
      Self::StreamWildcard(_) => 3,
    }
  }
  fn downcast<T: 'static>(&self, expected: EventListenerKind, bail: bool) -> Option<&T> {
    match self {
      Self::Typed { kind, bail: Some(b), .. } if bail && *kind == expected => b.downcast_ref::<T>(),
      Self::Typed { kind, typed, .. } if !bail && *kind == expected => typed.downcast_ref::<T>(),
      _ => None,
    }
  }
}

pub(super) struct HookEntry {
  state: AtomicUsize,
  chain_key: AtomicU64,
  is_root: bool,
  global: bool,
  once: bool,
  capped: bool,
  priority: i32,
  id: u64,
  fiber_id: u64,
  slot: OnceLock<HookSlot>,
  disposable: OnceLock<Weak<EffectEntry>>,
  abort_sub: OnceLock<Box<Mutex<Option<AbortSubscription>>>>,
  scope: Scope,
  fiber_path: Option<IdPath>,
  fiber_name: Option<Arc<str>>,
  label: Option<Arc<str>>,
  payload_ty: TypeId,
  payload_name: &'static str,
  output_name: &'static str,
  handler: HookHandler,
}
impl HookEntry {
  impl_ctx_fwd!(priv:
    fiber_name_str() -> &str => |s| s.fiber_name.as_deref().unwrap_or("root");
    matches(scope: &Scope) -> bool => |s| s.global || s.scope.hears(scope);
    clone_fiber_path() -> IdPath => |s| s.fiber_path.clone().unwrap_or_else(|| IdPath::single(s.fiber_id));
    is_eligible(scope: Option<&Scope>) -> bool => |s| scope.map_or_else(|| s.is_alive(), |sc| s.check_eligible(sc).is_ok());
    check_eligible(scope: &Scope) -> Result<(), SkipReason> => |s| if !s.matches(scope) { Err(SkipReason::OutOfScope) } else { s.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed) };
    meta(event: &str) -> (u64, String, Option<String>, i32, u64, String, EventListenerKind, bool) => |s| (s.id, event.to_owned(), s.label.as_deref().map(str::to_owned), s.priority, s.fiber_id, s.fiber_name_str().to_owned(), s.handler.kind(), s.handler.wild_bits() != 0);
    to_skipped(event: &str, reason: SkipReason) -> SkippedListener => |s| { let (id, event, label, priority, fiber_id, fiber_name, kind, wildcard) = s.meta(event); SkippedListener { id, event, label, priority, fiber_id, fiber_name, kind, wildcard, reason } };
    to_trace(event: &str, duration: Duration, stopped_propagation: bool, error: Option<String>) -> ListenerTrace => |s| { let (id, event, label, priority, fiber_id, fiber_name, kind, wildcard) = s.meta(event); ListenerTrace { id, event, label, priority, fiber_id, fiber_name, kind, wildcard, duration, stopped_propagation, error } };
  );
  #[inline(always)]
  fn allows_payload<P: 'static>(&self, payload: &P) -> bool {
    TypeId::of::<P>() != TypeId::of::<FiberErrorReport>()
      || self.is_root
      || (payload as &dyn Any)
        .downcast_ref::<FiberErrorReport>()
        .is_none_or(|rep| self.fiber_path.as_ref().map_or_else(|| rep.fiber_path().as_slice().first() == Some(&self.fiber_id), |p| p.is_ancestor_of(rep.fiber_path())))
  }
  #[inline(always)]
  fn matches_ancestor(&self, ancestor: &IdPath) -> bool {
    self.fiber_path.as_ref().map_or_else(|| ancestor.as_slice() == [self.fiber_id], |p| ancestor.is_ancestor_of(p))
  }
  #[inline(always)]
  fn is_alive(&self) -> bool {
    self.state.load(Ordering::Acquire) != STATE_DEAD
  }
  #[inline(always)]
  fn check_eligible_for<P: 'static>(&self, scope: &Scope, payload: &P) -> Result<(), SkipReason> {
    if !self.matches(scope) || !self.allows_payload(payload) { Err(SkipReason::OutOfScope) } else { self.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed) }
  }
  fn to_info(&self, fallback_name: &str, matches_scope: bool) -> ListenerInfo {
    let ev = match self.slot.get() {
      Some(HookSlot::Wildcard(wk, _)) => wk.as_str(),
      _ => fallback_name,
    };
    let (id, event, label, priority, fiber_id, fiber_name, kind, wildcard) = self.meta(ev);
    let (global, once, remaining_calls) = (self.global, self.once, self.capped.then(|| self.state.load(Ordering::Acquire)));
    let (payload_type, output_type) = (self.payload_name.to_owned(), self.output_name.to_owned());
    ListenerInfo { id, event, kind, priority, global, once, remaining_calls, fiber_id, fiber_name, label, matches_scope, wildcard, payload_type, output_type }
  }
  #[inline]
  fn teardown(&self, dispose_effect: bool) {
    _ = self.abort_sub.get().map(|slot| lock(slot).take());
    match &self.handler {
      HookHandler::Wildcard(x) => x.store(None),
      HookHandler::AsyncWildcard(x) => x.store(None),
      HookHandler::StreamWildcard(x) => x.store(None),
      HookHandler::Typed { .. } => {}
    }
    if dispose_effect && let Some(entry) = self.disposable.get().and_then(Weak::upgrade) {
      _ = Disposable { entry }.dispose_sync();
    }
  }
  fn to_listener_event<'a>(&'a self, event: &'a str) -> ListenerEvent<'a> {
    let (id, label, priority, fiber_id, fiber_name, kind, wildcard) =
      (self.id, self.label.as_deref(), self.priority, self.fiber_id, self.fiber_name_str(), self.handler.kind(), self.handler.wild_bits() != 0);
    ListenerEvent { id, event, label, priority, fiber_id, fiber_name, kind, wildcard }
  }
  fn claim_traced<P: 'static>(self: &Arc<Self>, bus: &EventBus, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope, payload: &P) -> Result<(), SkipReason> {
    self.check_eligible_for(scope, payload)?;
    if self.capped {
      let Ok(prev) = self.state.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)) else { return Err(SkipReason::AlreadyFiredOrDisposed) };
      (prev == 1).then(|| (bus.delta_live(self.handler.wild_bits(), false), once_list.push(Arc::clone(self))));
    }
    Ok(())
  }
}

fn pack_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
  let get = |h: &Arc<HookEntry>| if let HookHandler::Typed { typed, .. } = &h.handler { typed.downcast_ref::<T>().cloned() } else { None };
  if let [h] = entries {
    return get(h).map(|f| Box::new(FastSlice::One(f)) as AnyBox);
  }
  entries.iter().map(get).collect::<Option<Arc<[_]>>>().map(|b| Box::new(FastSlice::Many(b)) as AnyBox)
}
fn mismatch_err<E: EventKey>(h: &HookEntry, expected: EventListenerKind, role: &str) -> CoreError {
  let a = h.handler.kind();
  if a != expected {
    let ks = ["sync", "async", "cascade", "mut-sync", "mut-async", "wildcard", "async-wildcard"][a as usize];
    CoreError::custom(format!("event \"{}\" has incompatible {ks} listener", E::NAME))
  } else if h.payload_ty != TypeId::of::<E::Payload>() {
    CoreError::custom(format!("event \"{}\" payload type mismatch: expected {}", E::NAME, h.payload_name))
  } else {
    CoreError::custom(format!("event \"{}\" {role} type mismatch: expected {} (got {})", E::NAME, type_name::<E::Output>(), h.output_name))
  }
}
fn merge_by_priority_filtered(exact: &[Arc<HookEntry>], wild: &[Arc<HookEntry>], sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
  if sync_only && !wild.iter().any(|h| (h.handler.wild_bits() & 1) != 0) {
    return None;
  }
  let (mut merged, mut i, mut j) = (Vec::with_capacity(exact.len() + wild.len()), 0, 0);
  while j < wild.len() {
    if sync_only && (wild[j].handler.wild_bits() & 1) == 0 {
      j += 1;
      continue;
    }
    while i < exact.len() && exact[i].priority <= wild[j].priority {
      merged.push(Arc::clone(&exact[i]));
      i += 1;
    }
    merged.push(Arc::clone(&wild[j]));
    j += 1;
  }
  merged.extend(exact[i..].iter().cloned());
  Some(Arc::from(merged))
}
type CascadeCalled = Result<AtomicU64, Box<[AtomicBool]>>;
#[inline]
fn new_cascade_called(len: usize) -> CascadeCalled {
  if len <= 64 { Ok(AtomicU64::new(0)) } else { Err((0..len).map(|_| AtomicBool::new(false)).collect()) }
}
#[inline]
fn cascade_mark_dup<O: Send + 'static>(called: &CascadeCalled, idx: usize, name: &'static str) -> Option<BoxFuture<'static, Result<O, CoreError>>> {
  let dup = idx > 0
    && match called {
      Ok(b) => (b.fetch_or(1u64 << (idx - 1), Ordering::AcqRel) & (1u64 << (idx - 1))) != 0,
      Err(a) => a[idx - 1].swap(true, Ordering::AcqRel),
    };
  dup.then(|| Box::pin(ready(Err(CoreError::custom(format!("{name} next() called multiple times"))))) as BoxFuture<'static, _>)
}
#[inline]
fn cascade_invoke_inner<O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  name: &'static str, inner_fn: Option<F>,
) -> BoxFuture<'static, Result<O, CoreError>> {
  inner_fn.map_or_else(
    || Box::pin(ready(Err(CoreError::custom(format!("{name} inner already consumed"))))) as BoxFuture<'static, _>,
    |f| catch_sync(name, || Ok(f())).unwrap_or_else(|e| Box::pin(ready(Err(e)))),
  )
}
struct CascadeState<L, O, R, F>(Arc<[L]>, &'static str, R, Mutex<Option<F>>, CascadeCalled, std::marker::PhantomData<fn() -> O>);
fn cascade_step<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  state: Arc<CascadeState<L, O, R, F>>, idx: usize,
) -> BoxFuture<'static, Result<O, CoreError>> {
  if let Some(err) = cascade_mark_dup(&state.4, idx, state.1) {
    return err;
  }
  for (off, layer) in state.0[idx..].iter().enumerate() {
    let next_idx = idx + off + 1;
    let make_next = || -> AsyncNext<O> {
      let st = Arc::clone(&state);
      Arc::new(move || cascade_step(Arc::clone(&st), next_idx))
    };
    if let Some(fut) = (state.2)(layer, &make_next) {
      return fut;
    }
  }
  let name = state.1;
  let inner_fn = Arc::try_unwrap(state).map_or_else(|s| lock(&s.3).take(), |o| crate::utils::lock::into_inner(o.3));
  cascade_invoke_inner(name, inner_fn)
}
pub(super) fn run_cascade<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  layers: Arc<[L]>, name: &'static str, run: R, inner: F,
) -> BoxFuture<'static, Result<O, CoreError>> {
  let called = new_cascade_called(layers.len());
  cascade_step(Arc::new(CascadeState(layers, name, run, Mutex::new(Some(inner)), called, std::marker::PhantomData)), 0)
}
struct FastCascadeState<P, O, F> {
  snap: Arc<HookSnap>,
  slice: Arc<[TypedAsyncCascade<P, O>]>,
  payload: Arc<P>,
  scope: Option<Scope>,
  name: &'static str,
  inner: Mutex<Option<F>>,
  called: CascadeCalled,
}
fn fast_cascade_step<P: Send + Sync + 'static, O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  state: &Arc<FastCascadeState<P, O, F>>, idx: usize,
) -> BoxFuture<'static, Result<O, CoreError>> {
  if let Some(err) = cascade_mark_dup(&state.called, idx, state.name) {
    return err;
  }
  for (off, f) in state.slice[idx..].iter().enumerate() {
    let cur_idx = idx + off;
    if let Some(sc) = &state.scope
      && !scope_tag_matches(state.snap.cold.scopes[cur_idx], sc.0.as_slice())
    {
      continue;
    }
    if !state.snap.entries[cur_idx].allows_payload(&*state.payload) || !state.snap.entries[cur_idx].is_alive() {
      continue;
    }
    let next_idx = cur_idx + 1;
    let st = Arc::clone(state);
    let next: AsyncNext<O> = Arc::new(move || fast_cascade_step(&st, next_idx));
    return f(Arc::clone(&state.payload), next);
  }
  cascade_invoke_inner(state.name, lock(&state.inner).take())
}

#[derive(Default)]
enum TopicBuckets {
  #[default]
  Empty,
  One(i32, Arc<HookEntry>),
  Multi(usize, BTreeMap<i32, Chain<Arc<HookEntry>>>),
}
impl TopicBuckets {
  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::One(..) => 1,
      Self::Multi(n, _) => *n,
    }
  }
  #[inline]
  fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  fn flatten(&self) -> Arc<[Arc<HookEntry>]> {
    match self {
      Self::Empty => Arc::clone(&EMPTY_HOOK_SLICE),
      Self::One(_, e) => Arc::from([Arc::clone(e)]),
      Self::Multi(n, m) => {
        let mut v = Vec::with_capacity(*n);
        m.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e))));
        Arc::from(v)
      }
    }
  }
  fn insert(&mut self, priority: i32, entry: Arc<HookEntry>, prepend: bool) {
    match self {
      Self::Empty => *self = Self::One(priority, entry),
      Self::One(..) => {
        if let Self::One(p0, e0) = std::mem::take(self) {
          let mut m = BTreeMap::<i32, Chain<Arc<HookEntry>>>::new();
          let k0 = m.entry(p0).or_default().push_back(Arc::clone(&e0));
          e0.chain_key.store(k0.to_raw(), Ordering::Release);
          *self = Self::Multi(1, m);
          self.insert(priority, entry, prepend);
        }
      }
      Self::Multi(n, m) => {
        let (c, e_ref) = (m.entry(priority).or_default(), Arc::clone(&entry));
        let key = if prepend { c.push_front(entry) } else { c.push_back(entry) };
        e_ref.chain_key.store(key.to_raw(), Ordering::Release);
        *n += 1;
      }
    }
  }
  fn remove(&mut self, priority: i32, entry: &HookEntry) -> Option<Arc<HookEntry>> {
    match self {
      Self::One(p, e) if *p == priority && std::ptr::eq(e.as_ref(), entry) => match std::mem::take(self) {
        Self::One(_, e) => Some(e),
        _ => None,
      },
      Self::Multi(n, m) => {
        let key = Key::from_raw(entry.chain_key.swap(Key::NONE_RAW, Ordering::AcqRel))?;
        let c = m.get_mut(&priority)?;
        let r = c.remove(key)?;
        (*n = n.saturating_sub(1), c.is_empty().then(|| m.remove(&priority)), (*n == 0).then(|| *self = Self::Empty), Some(r)).3
      }
      _ => None,
    }
  }
  fn remove_where(&mut self, mut pred: impl FnMut(&HookEntry) -> bool, out: &mut Vec<Arc<HookEntry>>) -> bool {
    let before = out.len();
    match self {
      Self::One(_, e) if pred(e) => {
        if let Self::One(_, e) = std::mem::take(self) {
          out.push(e);
        }
      }
      Self::Multi(n, m) => {
        m.retain(|_, c| {
          c.iter()
            .filter(|(_, e)| pred(e))
            .map(|(k, _)| k)
            .collect::<Vec<_>>()
            .into_iter()
            .for_each(|k| _ = c.remove(k).map(|e| (e.chain_key.store(Key::NONE_RAW, Ordering::Release), out.push(e), *n = n.saturating_sub(1))));
          !c.is_empty()
        });
        (*n == 0).then(|| *self = Self::Empty);
      }
      _ => {}
    }
    out.len() > before
  }
}
type TopicBucket = (u64, TopicBuckets);

struct WildSnapCache {
  sync_ep: u64,
  sync_entries: Option<Arc<[Arc<HookEntry>]>>,
  all_ep: u64,
  all_entries: Option<Arc<[Arc<HookEntry>]>>,
}

struct HookSnapCold {
  scopes: Box<[ScopeTag]>,
  clean_ep: [AtomicU64; 2],
  wild_cache: ArcSwapOption<WildSnapCache>,
}

struct HookSnap {
  topic: &'static str,
  dispose_epoch: u64,
  fast: Option<AnyBox>,
  entries: Arc<[Arc<HookEntry>]>,
  cold: Box<HookSnapCold>,
}
const _: () = assert!(std::mem::size_of::<HookSnap>() <= 64);

impl HookSnap {
  #[inline(always)]
  fn all_unscoped(&self) -> bool {
    (self.dispose_epoch & UNSCOPED_BIT) != 0
  }
  #[inline(always)]
  fn dispose_epoch(&self) -> u64 {
    self.dispose_epoch & DISPOSE_EPOCH_MASK
  }
  #[inline]
  fn with_wild_merged<R>(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool, f: impl FnOnce(Option<&Arc<[Arc<HookEntry>]>>) -> R) -> R {
    if !wildcards.has_any_for(sync_only) {
      return f(None);
    }
    let (mode, ep) = (usize::from(!sync_only), wildcards.epoch_for(sync_only));
    if self.cold.clean_ep[mode].load(Ordering::Acquire) == ep {
      return f(None);
    }
    let wc_guard = self.cold.wild_cache.load();
    if let Some(wc) = wc_guard.as_deref() {
      let (cached_ep, cached_entries) = if sync_only { (wc.sync_ep, &wc.sync_entries) } else { (wc.all_ep, &wc.all_entries) };
      if cached_ep == ep {
        return f(cached_entries.as_ref());
      }
    }
    drop(wc_guard);
    let merged = self.compute_and_cache_wild_merged(name, wildcards, sync_only, mode, ep);
    f(merged.as_ref())
  }
  #[cold]
  #[inline(never)]
  fn compute_and_cache_wild_merged(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool, mode: usize, ep: u64) -> Option<Arc<[Arc<HookEntry>]>> {
    let merged = wildcards.matching_entries(name).and_then(|matched| merge_by_priority_filtered(&self.entries, &matched, sync_only));
    if wildcards.epoch_for(sync_only) == ep {
      if merged.is_none() {
        self.cold.clean_ep[mode].store(ep, Ordering::Release);
      } else {
        let prev = self.cold.wild_cache.load();
        let (se, s_ent, ae, a_ent) = prev.as_deref().map_or((0, None, 0, None), |w| (w.sync_ep, w.sync_entries.clone(), w.all_ep, w.all_entries.clone()));
        let next = if sync_only {
          WildSnapCache { sync_ep: ep, sync_entries: merged.clone(), all_ep: ae, all_entries: a_ent }
        } else {
          WildSnapCache { sync_ep: se, sync_entries: s_ent, all_ep: ep, all_entries: merged.clone() }
        };
        drop(prev);
        self.cold.wild_cache.store(Some(Arc::new(next)));
      }
    }
    merged
  }
  #[inline]
  fn load_wild_merged(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    self.with_wild_merged(name, wildcards, sync_only, |m| m.cloned())
  }
}

static EMPTY_HOOK_SLICE: LazyLock<Arc<[Arc<HookEntry>]>> = LazyLock::new(|| Arc::from([]));

fn build_hook_snap(topic: &'static str, by_prio: &TopicBuckets, shard_dispose_epoch: &AtomicU64) -> HookSnap {
  let (disp_ep, v) = (shard_dispose_epoch.load(Ordering::Acquire) & DISPOSE_EPOCH_MASK, by_prio.flatten());
  let (ep, has_capped, all_unscoped) = (if v.iter().all(|h| h.is_alive()) { disp_ep } else { DISPOSE_EPOCH_MASK }, v.iter().any(|h| h.capped), v.iter().all(|h| h.global || h.scope.0.is_empty()));
  let scopes: Box<[ScopeTag]> = if all_unscoped {
    Box::from([])
  } else {
    v.iter().map(|h| if h.global || h.scope.0.is_empty() { (0, 0) } else { (h.scope.0.as_slice().len() as u32, *h.scope.0.as_slice().last().unwrap_or(&0)) }).collect()
  };
  let fast = (!v.is_empty() && !has_capped)
    .then(|| match &v[0].handler {
      HookHandler::Typed { pack, kind, .. } if v.iter().all(|h| h.payload_ty == v[0].payload_ty && h.handler.kind() == *kind) => pack(&v),
      _ => None,
    })
    .flatten();
  let cold = Box::new(HookSnapCold { scopes, clean_ep: [AtomicU64::new(0), AtomicU64::new(0)], wild_cache: ArcSwapOption::empty() });
  HookSnap { topic, dispose_epoch: ep | if all_unscoped { UNSCOPED_BIT } else { 0 }, fast, entries: v, cold }
}

const TLS_EVENT_SLOTS: usize = 16;
struct EventTlsSlot {
  bus_id: Cell<u64>,
  ver: Cell<u64>,
  topic_ptr: Cell<usize>,
  topic_len: Cell<usize>,
}
impl EventTlsSlot {
  const fn empty() -> Self {
    Self { bus_id: Cell::new(0), ver: Cell::new(0), topic_ptr: Cell::new(0), topic_len: Cell::new(0) }
  }
}
thread_local! {
  static EVENT_TLS: [EventTlsSlot; TLS_EVENT_SLOTS] = const { [const { EventTlsSlot::empty() }; TLS_EVENT_SLOTS] };
}

struct TopicSlot {
  dirty: AtomicBool,
  snap: ArcSwapOption<HookSnap>,
}

#[derive(Clone)]
enum ShardSnap {
  Empty,
  Dirty,
  Single(Arc<HookSnap>),
  Map(Box<FastMap<&'static str, Arc<TopicSlot>>>),
}
static EMPTY_SHARD_SNAP: LazyLock<Arc<ShardSnap>> = LazyLock::new(|| Arc::new(ShardSnap::Empty));
static DIRTY_SHARD_SNAP: LazyLock<Arc<ShardSnap>> = LazyLock::new(|| Arc::new(ShardSnap::Dirty));

struct ExactBucket {
  topic: &'static str,
  warn_gen: u64,
  in_snap: bool,
  buckets: TopicBuckets,
  slot: Option<Arc<TopicSlot>>,
}
#[derive(Default)]
struct ShardDrops(Vec<Arc<HookSnap>>, Vec<Arc<ShardSnap>>);
struct ShardState {
  buckets: SingleOrMap<&'static str, ExactBucket>,
  pending_keys: DirtyKeys<&'static str>,
  has_snap: bool,
}

fn bump_even_version(atom: &AtomicU64, mask: u64, flag_mask: u64) {
  _ = atom.try_update(Ordering::Release, Ordering::Relaxed, |v| {
    let next = (v & mask).wrapping_add(2) & (mask & !1);
    Some((v & flag_mask) | if next == 0 { 2 } else { next })
  });
}
fn bump_shard_version(atom: &AtomicU64, set_nonempty: Option<bool>) {
  _ = atom.try_update(Ordering::Release, Ordering::Relaxed, |v| {
    let next = (v & VERSION_MASK).wrapping_add(2) & VERSION_MASK;
    let flags = match set_nonempty {
      Some(true) => (v & ALL_FLAG_BITS) | SHARD_NONEMPTY_BIT,
      Some(false) => v & ALL_FLAG_BITS,
      None => v & (ALL_FLAG_BITS | SHARD_NONEMPTY_BIT),
    };
    Some(flags | if next == 0 { 2 } else { next })
  });
}

#[repr(align(64))]
#[repr(C)]
struct EventShard {
  fast_single: ArcSwapOption<HookSnap>,
  version: AtomicU64,
  dispose_epoch: AtomicU64,
  snap: ArcSwap<ShardSnap>,
  pending_inserts: CachePadded<AtomicBool>,
  state: Mutex<ShardState>,
}
impl EventShard {
  fn new() -> Self {
    Self {
      fast_single: ArcSwapOption::empty(),
      version: AtomicU64::new(0),
      dispose_epoch: AtomicU64::new(0),
      snap: ArcSwap::new(Arc::clone(&EMPTY_SHARD_SNAP)),
      pending_inserts: CachePadded(AtomicBool::new(false)),
      state: Mutex::new(ShardState { buckets: SingleOrMap::Empty, pending_keys: DirtyKeys::default(), has_snap: false }),
    }
  }
  fn publish_fast_single(&self, single: Option<Arc<HookSnap>>) -> Option<Arc<HookSnap>> {
    match single {
      Some(s) if s.fast.is_some() && (self.version.load(Ordering::SeqCst) & ALL_FLAG_BITS) == 0 => {
        let old = self.fast_single.swap(Some(s));
        if (self.version.load(Ordering::SeqCst) & ALL_FLAG_BITS) != 0 {
          drop(self.fast_single.swap(None));
        }
        old
      }
      _ => self.fast_single.swap(None),
    }
  }
  #[cold]
  #[inline(never)]
  fn repopulate_fast_single(&self, expected: &Arc<HookSnap>) {
    let old = {
      let _st = lock(&self.state);
      if self.fast_single.load().is_some() || self.pending_inserts.load(Ordering::Acquire) || (self.version.load(Ordering::Acquire) & ALL_FLAG_BITS) != 0 {
        return;
      }
      let cur = self.snap.load();
      match &**cur {
        ShardSnap::Single(s) if Arc::ptr_eq(s, expected) && s.fast.is_some() => self.publish_fast_single(Some(Arc::clone(s))),
        _ => None,
      }
    };
    drop(old);
  }
  impl_ctx_fwd!(priv:
    bump_version() -> () => |s| bump_shard_version(&s.version, None);
    set_version_bit(bit: u64, active: bool) -> () => |s| if active { s.version.fetch_or(bit, Ordering::SeqCst); drop(s.fast_single.swap(None)); } else { s.version.fetch_and(!bit, Ordering::SeqCst); };
  );
  #[cold]
  #[inline(never)]
  fn flush_pending(&self) -> Arc<ShardSnap> {
    let (out, old, old_fast) = {
      let mut st = lock(&self.state);
      if !self.pending_inserts.load(Ordering::Acquire) {
        return self.snap.load_full();
      }
      let ShardState { buckets, pending_keys, has_snap } = &mut *st;
      let mut pending = Vec::new();
      pending_keys.drain_keys(|topic| {
        if let Some(b) = buckets.get(topic)
          && !b.in_snap
          && !b.buckets.is_empty()
        {
          pending.push(topic);
        }
      });
      let (out, old, old_fast) = if !pending.is_empty() {
        let cur = self.snap.load_full();
        let (next, next_fast) = match &*cur {
          ShardSnap::Empty | ShardSnap::Dirty | ShardSnap::Single(..) if pending.len() == 1 && buckets.len() == 1 => {
            let topic = pending[0];
            let b = buckets.get_mut(topic).unwrap();
            let single = Arc::new(build_hook_snap(topic, &b.buckets, &self.dispose_epoch));
            b.in_snap = true;
            b.slot = None;
            (Arc::new(ShardSnap::Single(Arc::clone(&single))), Some(single))
          }
          _ => {
            let mut map = match &*cur {
              ShardSnap::Empty | ShardSnap::Dirty => FastMap::with_capacity_and_hasher(pending.len().max(4), FastBuildHasher::default()),
              ShardSnap::Single(s0) => {
                let mut m = FastMap::with_capacity_and_hasher((1 + pending.len()).max(4), FastBuildHasher::default());
                if let Some(b0) = buckets.get_mut(s0.topic) {
                  let slot0 = Arc::new(TopicSlot { dirty: AtomicBool::new(!b0.in_snap), snap: ArcSwapOption::from(Some(Arc::clone(s0))) });
                  b0.slot = Some(Arc::clone(&slot0));
                  m.insert(s0.topic, slot0);
                }
                m
              }
              ShardSnap::Map(m) => (**m).clone(),
            };
            for topic in pending {
              if let Some(b) = buckets.get_mut(topic)
                && !b.in_snap
                && !b.buckets.is_empty()
              {
                let slot = Arc::clone(b.slot.get_or_insert_with(|| Arc::new(TopicSlot { dirty: AtomicBool::new(true), snap: ArcSwapOption::empty() })));
                map.insert(topic, slot);
                b.in_snap = true;
              }
            }
            (Arc::new(ShardSnap::Map(Box::new(map))), None)
          }
        };
        let out = Arc::clone(&next);
        let old = self.snap.swap(next);
        let old_fast = self.publish_fast_single(next_fast);
        *has_snap = true;
        self.bump_version();
        (out, Some(old), old_fast)
      } else {
        (self.snap.load_full(), None, None)
      };
      self.pending_inserts.store(false, Ordering::Release);
      (out, old, old_fast)
    };
    drop((old, old_fast));
    out
  }
  #[cold]
  #[inline(never)]
  fn flush_topic(&self, name: &str, slot: &TopicSlot) -> Option<Arc<HookSnap>> {
    let (out, old_hook) = {
      let st = lock(&self.state);
      if !slot.dirty.load(Ordering::Acquire)
        && let Some(cur) = slot.snap.load_full()
      {
        return (!cur.entries.is_empty()).then_some(cur);
      }
      let next = match st.buckets.get(name) {
        Some(b) if b.slot.as_deref().is_some_and(|s| std::ptr::eq(s, slot)) && !b.buckets.is_empty() => Some(Arc::new(build_hook_snap(b.topic, &b.buckets, &self.dispose_epoch))),
        _ => None,
      };
      let out = next.clone();
      let old_hook = slot.snap.swap(next);
      slot.dirty.store(false, Ordering::Release);
      (out, old_hook)
    };
    drop(old_hook);
    out
  }
  #[inline]
  fn load_topic_snap(&self, name: &str) -> Option<Arc<HookSnap>> {
    let mut snap = if self.pending_inserts.load(Ordering::Acquire) { self.flush_pending() } else { self.snap.load_full() };
    if matches!(&*snap, ShardSnap::Dirty) {
      snap = self.flush_pending();
    }
    let slot = match &*snap {
      ShardSnap::Single(s) if EventBus::str_eq_fast(s.topic, name) => return (!s.entries.is_empty()).then(|| Arc::clone(s)),
      ShardSnap::Map(m) => m.get(name).cloned()?,
      ShardSnap::Empty | ShardSnap::Dirty | ShardSnap::Single(..) => return None,
    };
    if slot.dirty.load(Ordering::Acquire) {
      return self.flush_topic(name, &slot);
    }
    match slot.snap.load_full() {
      Some(h) => (!h.entries.is_empty()).then_some(h),
      None => self.flush_topic(name, &slot),
    }
  }
  fn visit_topics(&self, mut f: impl FnMut(&str, &[Arc<HookEntry>]) -> bool) -> bool {
    if (self.version.load(Ordering::Acquire) & SHARD_NONEMPTY_BIT) == 0 {
      return false;
    }
    let mut snap = if self.pending_inserts.load(Ordering::Acquire) { self.flush_pending() } else { self.snap.load_full() };
    if matches!(&*snap, ShardSnap::Dirty) {
      snap = self.flush_pending();
    }
    match &*snap {
      ShardSnap::Empty | ShardSnap::Dirty => false,
      ShardSnap::Single(s) => !s.entries.is_empty() && f(s.topic, &s.entries),
      ShardSnap::Map(m) => m.iter().any(|(&k, slot)| {
        let h = if slot.dirty.load(Ordering::Acquire) { self.flush_topic(k, slot) } else { slot.snap.load_full().or_else(|| self.flush_topic(k, slot)) };
        h.is_some_and(|h| !h.entries.is_empty() && f(k, &h.entries))
      }),
    }
  }
  fn insert(&self, nh: u64, name: &'static str, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    _ = entry.slot.set(HookSlot::Exact(nh, name, priority));
    let (warn, old_fast) = {
      let mut st = lock(&self.state);
      if let Some(b) = st.buckets.get_mut(name) {
        b.buckets.insert(priority, entry, prepend);
        let warn = max_guard.and_then(|(max, gen_id)| {
          let n = b.buckets.len();
          (n > max && b.warn_gen != gen_id).then(|| (b.warn_gen = gen_id, n).1)
        });
        let old = if let Some(slot) = &b.slot {
          slot.dirty.store(true, Ordering::Release);
          None
        } else if b.in_snap {
          b.in_snap = false;
          _ = st.pending_keys.insert(name, ());
          self.pending_inserts.store(true, Ordering::Release);
          let old_fast = self.fast_single.swap(None);
          self.bump_version();
          old_fast
        } else {
          None
        };
        (warn, old)
      } else {
        let mut buckets = TopicBuckets::Empty;
        buckets.insert(priority, entry, prepend);
        st.buckets.insert(name, ExactBucket { topic: name, warn_gen: 0, in_snap: false, buckets, slot: None });
        _ = st.pending_keys.insert(name, ());
        self.pending_inserts.store(true, Ordering::Release);
        (st.buckets.len() == 1).then(|| bump_shard_version(&self.version, Some(true)));
        (None, None)
      }
    };
    drop(old_fast);
    warn
  }
  fn after_bucket_remove(&self, name: &'static str, b: &mut ExactBucket, pending_keys: &mut DirtyKeys<&'static str>, has_snap: &mut bool, drops: &mut ShardDrops, rem: &mut Vec<&'static str>) -> bool {
    let empty = b.buckets.is_empty();
    let live_snap = b.slot.is_some() || b.in_snap || *has_snap;
    if live_snap {
      self.dispose_epoch.fetch_add(1, Ordering::AcqRel);
    }
    if let Some(slot) = &b.slot {
      if empty {
        drops.0.extend(slot.snap.swap(None));
        slot.dirty.store(false, Ordering::Release);
        if b.in_snap {
          rem.push(name);
        }
      } else {
        slot.dirty.store(true, Ordering::Release);
        drops.0.extend(slot.snap.swap(None));
      }
    } else if b.in_snap || (*has_snap && matches!(&**self.snap.load(), ShardSnap::Single(s) if s.topic == name)) {
      if empty {
        rem.push(name);
      } else {
        b.in_snap = false;
        _ = pending_keys.insert(name, ());
        self.pending_inserts.store(true, Ordering::Release);
        drops.0.extend(self.fast_single.swap(None));
        drops.1.push(self.snap.swap(Arc::clone(&DIRTY_SHARD_SNAP)));
        self.bump_version();
      }
    }
    empty
  }
  fn prune_shard_snap(&self, st: &mut ShardState, rem: &[&'static str], drops: &mut ShardDrops) {
    if st.buckets.is_empty() {
      st.pending_keys.clear_keep_cap();
      self.pending_inserts.store(false, Ordering::Release);
      if st.has_snap {
        drops.1.push(self.snap.swap(Arc::clone(&EMPTY_SHARD_SNAP)));
        drops.0.extend(self.fast_single.swap(None));
        st.has_snap = false;
      }
      bump_shard_version(&self.version, Some(false));
      return;
    }
    if rem.is_empty() {
      return;
    }
    let cur = self.snap.load_full();
    let (next, next_fast) = match &*cur {
      ShardSnap::Empty | ShardSnap::Dirty | ShardSnap::Single(..) => (Arc::clone(&DIRTY_SHARD_SNAP), None),
      ShardSnap::Map(m) => {
        let mut next_map = (**m).clone();
        rem.iter().for_each(|k| _ = next_map.remove(*k));
        if next_map.is_empty() {
          (Arc::clone(&DIRTY_SHARD_SNAP), None)
        } else if next_map.len() == 1
          && let Some((&rem_k, rem_slot)) = next_map.iter().next()
          && !rem_slot.dirty.load(Ordering::Acquire)
          && let Some(rem_snap) = rem_slot.snap.load_full()
          && !rem_snap.entries.is_empty()
        {
          _ = st.buckets.get_mut(rem_k).map(|b| b.slot = None);
          (Arc::new(ShardSnap::Single(Arc::clone(&rem_snap))), Some(rem_snap))
        } else {
          (Arc::new(ShardSnap::Map(Box::new(next_map))), None)
        }
      }
    };
    st.has_snap = !matches!(&*next, ShardSnap::Empty | ShardSnap::Dirty);
    drops.1.push(self.snap.swap(next));
    drops.0.extend(self.publish_fast_single(next_fast));
    self.bump_version();
  }
  fn remove_with<R>(&self, f: impl FnOnce(&mut ShardState, &mut ShardDrops, &mut Vec<&'static str>) -> (R, bool)) -> R {
    let (res, drops) = {
      let (mut st, mut drops, mut rem) = (lock(&self.state), ShardDrops::default(), Vec::new());
      let (res, changed) = f(&mut st, &mut drops, &mut rem);
      changed.then(|| self.prune_shard_snap(&mut st, &rem, &mut drops));
      (res, drops)
    };
    drop(drops);
    res
  }
  fn remove_items(&self, items: &[(&'static str, i32, &HookEntry)]) -> bool {
    self.remove_with(|st, drops, rem| {
      let ShardState { buckets, pending_keys, has_snap } = st;
      let mut hit = false;
      for &(name, prio, entry) in items {
        if let Some(b) = buckets.get_mut(name)
          && b.buckets.remove(prio, entry).is_some()
        {
          hit = true;
          self.after_bucket_remove(name, b, pending_keys, has_snap, drops, rem).then(|| buckets.remove(name));
        }
      }
      (hit, hit)
    })
  }
  fn remove_matching(&self, name: Option<&str>, mut pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    self.remove_with(|st, drops, rem| {
      let ShardState { buckets, pending_keys, has_snap } = st;
      let mut removed = Vec::new();
      if let Some(k) = name {
        if let Some(b) = buckets.get_mut(k)
          && b.buckets.remove_where(&mut pred, &mut removed)
        {
          let dk = b.topic;
          self.after_bucket_remove(dk, b, pending_keys, has_snap, drops, rem).then(|| buckets.remove(k));
        }
      } else {
        buckets.retain_kv_mut(|&k, b| !(b.buckets.remove_where(&mut pred, &mut removed) && self.after_bucket_remove(k, b, pending_keys, has_snap, drops, rem)) && !b.buckets.is_empty());
      }
      let changed = !removed.is_empty();
      (removed, changed)
    })
  }
}

const DELIMS: [u8; 3] = *b"./:";
const fn delim_idx(delim: u8) -> usize {
  match delim {
    b'.' => 0,
    b'/' => 1,
    _ => 2,
  }
}
const fn wild_seg_shard(delim: u8, h: u64) -> usize {
  let mixed = (h ^ (delim as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)).wrapping_mul(0x517c_c1b7_2722_0a95);
  ((mixed ^ (mixed >> 32)) as usize) & (WILD_PREFIX_SHARDS - 1)
}

type WildPat = (u8, Arc<[WildcardSeg]>, Arc<str>, Arc<[Arc<HookEntry>]>);
type WildSegMap = FastMap<Arc<str>, Arc<[WildPat]>>;
type WildFixedMap = FastMap<usize, Arc<[WildPat]>>;
struct WildSlice(Arc<[Arc<HookEntry>]>);

const LEAD_SUFFIX_BIT: u8 = 1 << 0;
const LEAD_INTERIOR_BIT: u8 = 1 << 1;
const LEAD_FIXED_BIT: u8 = 1 << 2;
const LEAD_MULTI_BIT: u8 = 1 << 3;

enum WildIndexKind {
  Prefix(usize, Arc<str>),
  Suffix(usize, Arc<str>),
  Interior(usize, Arc<str>),
  PureFixed(usize, usize),
  PureMulti(usize),
}
fn classify_wild(delim: u8, segments: &[WildcardSeg]) -> WildIndexKind {
  if let Some(WildcardSeg::Literal(l)) = segments.first() {
    return WildIndexKind::Prefix(wild_seg_shard(delim, hash_str_const(l)), Arc::clone(l));
  }
  if let Some(WildcardSeg::Literal(l)) = segments.last() {
    return WildIndexKind::Suffix(wild_seg_shard(delim, hash_str_const(l)), Arc::clone(l));
  }
  let di = delim_idx(delim);
  if let Some(l) = segments.iter().find_map(|s| match s {
    WildcardSeg::Literal(l) => Some(l),
    _ => None,
  }) {
    return WildIndexKind::Interior(di, Arc::clone(l));
  }
  if !segments.iter().any(|s| matches!(s, WildcardSeg::Multi)) { WildIndexKind::PureFixed(di, segments.len()) } else { WildIndexKind::PureMulti(di) }
}

#[inline]
fn visit_wild_pats(pats: &[WildPat], delim: u8, name: &str, f: &mut impl FnMut(usize, &Arc<str>, &Arc<[Arc<HookEntry>]>) -> bool) -> bool {
  pats.iter().any(|p| p.0 == delim && !p.3.is_empty() && matches_delimited(p.0, &p.1, name) && f(p.1.len(), &p.2, &p.3))
}
fn upsert_wild_pat(vec: &mut Vec<WildPat>, delim: u8, segments: &Arc<[WildcardSeg]>, pattern: &Arc<str>, entries: Arc<[Arc<HookEntry>]>) -> bool {
  if let Some(p) = vec.iter_mut().find(|p| p.0 == delim && p.1.as_ref() == segments.as_ref()) {
    p.3 = entries;
    false
  } else {
    vec.push((delim, Arc::clone(segments), Arc::clone(pattern), entries));
    true
  }
}
fn remove_wild_pat(vec: &mut Vec<WildPat>, delim: u8, segments: &[WildcardSeg]) -> bool {
  if let Some(pos) = vec.iter().position(|p| p.0 == delim && p.1.as_ref() == segments) {
    vec.swap_remove(pos);
    true
  } else {
    false
  }
}
fn update_seg_map<K: Eq + Hash>(map: &mut FastMap<K, Arc<[WildPat]>>, key: K, delim: u8, segments: &Arc<[WildcardSeg]>, pattern: &Arc<str>, entries: Option<Arc<[Arc<HookEntry>]>>) -> isize {
  match entries {
    Some(es) => {
      let mut vec = map.get(&key).map(|s| s.to_vec()).unwrap_or_else(|| Vec::with_capacity(1));
      let added = upsert_wild_pat(&mut vec, delim, segments, pattern, es);
      map.insert(key, Arc::from(vec));
      isize::from(added)
    }
    None => {
      let Some(cur) = map.get(&key) else { return 0 };
      let mut vec = cur.to_vec();
      if !remove_wild_pat(&mut vec, delim, segments) {
        return 0;
      }
      if vec.is_empty() {
        map.remove(&key);
      } else {
        map.insert(key, Arc::from(vec));
      }
      -1
    }
  }
}

type WildHooks = Arc<[Arc<HookEntry>]>;

struct WildResolveShard {
  epoch: u64,
  entries: FastMap<Arc<str>, Option<WildHooks>>,
}
static EMPTY_WILD_RESOLVE: LazyLock<Arc<WildResolveShard>> = LazyLock::new(|| Arc::new(WildResolveShard { epoch: 0, entries: FastMap::default() }));

struct WildCacheShard {
  snap: ArcSwap<WildResolveShard>,
  mu: Mutex<()>,
}
impl Default for WildCacheShard {
  fn default() -> Self {
    Self { snap: ArcSwap::new(Arc::clone(&EMPTY_WILD_RESOLVE)), mu: Mutex::new(()) }
  }
}

struct WildIndexState {
  prefix: [WildSegMap; WILD_PREFIX_SHARDS],
  suffix: [WildSegMap; WILD_PREFIX_SHARDS],
  interior: [WildSegMap; 3],
  pure_fixed: [WildFixedMap; 3],
  pure_multi: [Vec<WildPat>; 3],
}
impl Default for WildIndexState {
  fn default() -> Self {
    Self {
      prefix: std::array::from_fn(|_| FastMap::default()),
      suffix: std::array::from_fn(|_| FastMap::default()),
      interior: std::array::from_fn(|_| FastMap::default()),
      pure_fixed: std::array::from_fn(|_| FastMap::default()),
      pure_multi: std::array::from_fn(|_| Vec::new()),
    }
  }
}

struct WildcardState {
  buckets: SingleOrMap<WildcardKey, TopicBucket>,
  dirty_keys: DirtyKeys<WildcardKey>,
  prefix_mask: u64,
  suffix_mask: u64,
  interior_mask: u8,
  fixed_mask: u8,
  multi_mask: u8,
  pattern_count: usize,
  index: Option<Box<WildIndexState>>,
}
#[derive(Default)]
struct WildDrops(Vec<Arc<WildSlice>>, Vec<Arc<WildSegMap>>, Vec<Arc<WildFixedMap>>, Vec<Arc<Arc<[WildPat]>>>);

#[repr(align(64))]
struct WildcardRegistry {
  counts: [CachePadded<AtomicUsize>; 2],
  epochs: [CachePadded<AtomicU64>; 2],
  cache_mask: [AtomicU64; 2],
  locks: [Mutex<()>; 2],
  version: AtomicU64,
  pattern_count: AtomicUsize,
  leading_mask: std::sync::atomic::AtomicU8,
  catch_all: ArcSwapOption<WildSlice>,
  single_any: ArcSwapOption<WildSlice>,
  prefix_maps: [ArcSwapOption<WildSegMap>; WILD_PREFIX_SHARDS],
  suffix_maps: [ArcSwapOption<WildSegMap>; WILD_PREFIX_SHARDS],
  interior_maps: [ArcSwapOption<WildSegMap>; 3],
  pure_fixed: [ArcSwapOption<WildFixedMap>; 3],
  pure_multi: [ArcSwapOption<Arc<[WildPat]>>; 3],
  state: Mutex<WildcardState>,
  resolve_cache: [[WildCacheShard; EVENT_SHARDS]; 2],
}
impl Default for WildcardRegistry {
  fn default() -> Self {
    Self {
      counts: [CachePadded(AtomicUsize::new(0)), CachePadded(AtomicUsize::new(0))],
      epochs: [CachePadded(AtomicU64::new(1)), CachePadded(AtomicU64::new(1))],
      cache_mask: Default::default(),
      locks: Default::default(),
      version: AtomicU64::new(0),
      pattern_count: AtomicUsize::new(0),
      leading_mask: std::sync::atomic::AtomicU8::new(0),
      catch_all: ArcSwapOption::empty(),
      single_any: ArcSwapOption::empty(),
      prefix_maps: std::array::from_fn(|_| ArcSwapOption::empty()),
      suffix_maps: std::array::from_fn(|_| ArcSwapOption::empty()),
      interior_maps: std::array::from_fn(|_| ArcSwapOption::empty()),
      pure_fixed: std::array::from_fn(|_| ArcSwapOption::empty()),
      pure_multi: std::array::from_fn(|_| ArcSwapOption::empty()),
      state: Mutex::new(WildcardState {
        buckets: SingleOrMap::Empty,
        dirty_keys: DirtyKeys::default(),
        prefix_mask: 0,
        suffix_mask: 0,
        interior_mask: 0,
        fixed_mask: 0,
        multi_mask: 0,
        pattern_count: 0,
        index: None,
      }),
      resolve_cache: [std::array::from_fn(|_| WildCacheShard::default()), std::array::from_fn(|_| WildCacheShard::default())],
    }
  }
}
impl WildcardRegistry {
  impl_ctx_fwd!(priv:
    has_any_for(sync_only: bool) -> bool => |s| s.counts[0].load(Ordering::Acquire) > 0 || (!sync_only && s.counts[1].load(Ordering::Acquire) > 0);
    bump_epochs(bump_sync: bool, bump_all: bool) -> () => |s| { bump_sync.then(|| s.epochs[0].fetch_add(1, Ordering::AcqRel)); bump_all.then(|| s.epochs[1].fetch_add(1, Ordering::AcqRel)); };
    mark_clean_version() -> () => |s| bump_even_version(&s.version, !0, 0);
    mark_dirty() -> () => |s| { ((s.version.load(Ordering::Relaxed) & 1) == 0).then(|| s.version.fetch_or(1, Ordering::Release)); };
    ensure_clean() -> () => |s| { ((s.version.load(Ordering::Acquire) & 1) != 0).then(|| s.flush_dirty()); };
    finish_remove(has_sync: bool) -> () => |s| { s.bump_epochs(has_sync, true); s.clear_resolve_cache(has_sync, true); };
  );
  #[inline(always)]
  fn epoch_for(&self, sync_only: bool) -> u64 {
    self.epochs[usize::from(!sync_only)].load(Ordering::Acquire)
  }
  fn clear_resolve_cache(&self, clear_sync: bool, clear_all: bool) {
    for mode in [clear_sync.then_some(0), clear_all.then_some(1)].into_iter().flatten() {
      let mut mask = self.cache_mask[mode].swap(0, Ordering::AcqRel);
      while mask != 0 {
        let i = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        drop(self.resolve_cache[mode][i].snap.swap(Arc::clone(&EMPTY_WILD_RESOLVE)));
      }
    }
  }
  fn bucket(&self, wk: &WildcardKey) -> Option<Arc<[Arc<HookEntry>]>> {
    self.ensure_clean();
    match wk {
      WildcardKey::CatchAll => self.catch_all.load().as_deref().map(|w| Arc::clone(&w.0)),
      WildcardKey::SingleAny => self.single_any.load().as_deref().map(|w| Arc::clone(&w.0)),
      WildcardKey::Delimited { delim, segments, .. } => {
        let find_in = |pats: &[WildPat]| pats.iter().find(|p| p.0 == *delim && p.1.as_ref() == segments.as_ref()).map(|p| Arc::clone(&p.3));
        match classify_wild(*delim, segments) {
          WildIndexKind::Prefix(si, ref lit) => self.prefix_maps[si].load().as_deref().and_then(|m| m.get(lit.as_ref())).and_then(|v| find_in(v)),
          WildIndexKind::Suffix(si, ref lit) => self.suffix_maps[si].load().as_deref().and_then(|m| m.get(lit.as_ref())).and_then(|v| find_in(v)),
          WildIndexKind::Interior(di, ref lit) => self.interior_maps[di].load().as_deref().and_then(|m| m.get(lit.as_ref())).and_then(|v| find_in(v)),
          WildIndexKind::PureFixed(di, len) => self.pure_fixed[di].load().as_deref().and_then(|m| m.get(&len)).and_then(|v| find_in(v)),
          WildIndexKind::PureMulti(di) => self.pure_multi[di].load().as_deref().and_then(|v| find_in(v)),
        }
      }
    }
  }
  fn visit_all(&self, mut f: impl FnMut(&str, &[Arc<HookEntry>]) -> bool) -> bool {
    self.ensure_clean();
    if self.catch_all.load().as_deref().is_some_and(|w| !w.0.is_empty() && f("**", &w.0)) || self.single_any.load().as_deref().is_some_and(|w| !w.0.is_empty() && f("*", &w.0)) {
      return true;
    }
    if self.pattern_count.load(Ordering::Acquire) == 0 {
      return false;
    }
    let visit_seg_maps = |slots: &[ArcSwapOption<WildSegMap>], f: &mut dyn FnMut(&str, &[Arc<HookEntry>]) -> bool| -> bool {
      slots.iter().any(|slot| slot.load().as_deref().is_some_and(|m| m.values().any(|pats| pats.iter().any(|p| !p.3.is_empty() && f(&p.2, &p.3)))))
    };
    if visit_seg_maps(&self.prefix_maps, &mut f) || visit_seg_maps(&self.suffix_maps, &mut f) || visit_seg_maps(&self.interior_maps, &mut f) {
      return true;
    }
    if self.pure_fixed.iter().any(|slot| slot.load().as_deref().is_some_and(|m| m.values().any(|pats| pats.iter().any(|p| !p.3.is_empty() && f(&p.2, &p.3))))) {
      return true;
    }
    self.pure_multi.iter().any(|slot| slot.load().as_deref().is_some_and(|pats| pats.iter().any(|p| !p.3.is_empty() && f(&p.2, &p.3))))
  }
  fn visit_matching(&self, name: &str, mut f: impl FnMut(usize, &Arc<str>, &Arc<[Arc<HookEntry>]>) -> bool) {
    static CATCH_ALL_PAT: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("**"));
    static SINGLE_ANY_PAT: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("*"));
    self.ensure_clean();
    if self.catch_all.load().as_deref().is_some_and(|w| !w.0.is_empty() && f(0, &CATCH_ALL_PAT, &w.0)) {
      return;
    }
    let pat_count = self.pattern_count.load(Ordering::Acquire);
    let single = self.single_any.load();
    if single.is_none() && pat_count == 0 {
      return;
    }
    let mask = name.bytes().fold(0u8, |m, b| m | DELIMS.iter().position(|&d| d == b).map_or(0, |i| 1 << i));
    if (mask == 0 && !name.is_empty() && single.as_deref().is_some_and(|w| !w.0.is_empty() && f(1, &SINGLE_ANY_PAT, &w.0))) || pat_count == 0 || name.is_empty() {
      return;
    }
    drop(single);
    let leading = self.leading_mask.load(Ordering::Acquire);
    for (di, &delim) in DELIMS.iter().enumerate() {
      if mask != 0 && (mask & (1 << di)) == 0 {
        continue;
      }
      let ch = delim as char;
      let seg0 = name.split_once(ch).map_or(name, |(s, _)| s);
      if !seg0.is_empty() {
        let si = wild_seg_shard(delim, hash_str_const(seg0));
        if self.prefix_maps[si].load().as_deref().and_then(|m| m.get(seg0)).is_some_and(|pats| visit_wild_pats(pats, delim, name, &mut f)) {
          return;
        }
      }
      if leading == 0 {
        continue;
      }
      if (leading & LEAD_SUFFIX_BIT) != 0 {
        let last = name.rsplit_once(ch).map_or(name, |(_, s)| s);
        if !last.is_empty() {
          let si = wild_seg_shard(delim, hash_str_const(last));
          if self.suffix_maps[si].load().as_deref().and_then(|m| m.get(last)).is_some_and(|pats| visit_wild_pats(pats, delim, name, &mut f)) {
            return;
          }
        }
      }
      if (leading & LEAD_INTERIOR_BIT) != 0
        && let Some(map) = self.interior_maps[di].load().as_deref()
      {
        let mut offset = 0usize;
        for seg in name.split(ch) {
          let seg_start = offset;
          offset += seg.len() + 1;
          if seg.is_empty() || (seg_start > 0 && name[..seg_start - 1].split(ch).any(|prev| prev == seg)) {
            continue;
          }
          if map.get(seg).is_some_and(|pats| visit_wild_pats(pats, delim, name, &mut f)) {
            return;
          }
        }
      }
      if (leading & LEAD_FIXED_BIT) != 0
        && let Some(map) = self.pure_fixed[di].load().as_deref()
      {
        let seg_count = name.bytes().filter(|&b| b == delim).count() + 1;
        if map.get(&seg_count).is_some_and(|pats| visit_wild_pats(pats, delim, name, &mut f)) {
          return;
        }
      }
      if (leading & LEAD_MULTI_BIT) != 0 && self.pure_multi[di].load().as_deref().is_some_and(|pats| visit_wild_pats(pats, delim, name, &mut f)) {
        return;
      }
    }
  }
  fn matching_entries(&self, name: &str) -> Option<Arc<[Arc<HookEntry>]>> {
    let (mut first, mut multi) = (None::<(usize, Arc<str>, Arc<[Arc<HookEntry>]>)>, None::<Vec<(usize, Arc<str>, Arc<[Arc<HookEntry>]>)>>);
    self.visit_matching(name, |depth, pat, es| {
      let item = (depth, Arc::clone(pat), Arc::clone(es));
      match (&mut multi, first.take()) {
        (Some(buf), _) => buf.push(item),
        (None, Some(prev)) => multi = Some(vec![prev, item]),
        (None, None) => first = Some(item),
      }
      false
    });
    match multi {
      Some(mut parts) => {
        parts.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let total: usize = parts.iter().map(|(_, _, es)| es.len()).sum();
        let mut v = Vec::with_capacity(total);
        parts.into_iter().for_each(|(_, _, es)| v.extend(es.iter().cloned()));
        v.sort_by_key(|h| h.priority);
        Some(Arc::from(v))
      }
      None => first.map(|f| f.2),
    }
  }
  fn resolve_for(&self, name: &str, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    let matched = self.matching_entries(name)?;
    if !sync_only || matched.iter().all(|h| (h.handler.wild_bits() & 1) != 0) {
      return Some(matched);
    }
    let filtered: Vec<_> = matched.iter().filter(|h| (h.handler.wild_bits() & 1) != 0).cloned().collect();
    (!filtered.is_empty()).then(|| Arc::from(filtered))
  }
  #[cold]
  #[inline(never)]
  fn flush_dirty(&self) {
    let mut drops = WildDrops::default();
    {
      let mut st = lock(&self.state);
      if (self.version.load(Ordering::Acquire) & 1) == 0 {
        return;
      }
      let WildcardState { buckets, dirty_keys, prefix_mask, suffix_mask, interior_mask, fixed_mask, multi_mask, pattern_count, index } = &mut *st;
      let (mut dirty_prefix, mut dirty_suffix, mut dirty_interior, mut dirty_fixed, mut dirty_multi) = (0u64, 0u64, 0u8, 0u8, 0u8);
      dirty_keys.drain_keys(|wk| {
        let bucket = buckets.get(&wk).map(|b| &b.1).filter(|b| !b.is_empty());
        match &wk {
          WildcardKey::CatchAll => drops.0.extend(self.catch_all.swap(bucket.map(|b| Arc::new(WildSlice(b.flatten()))))),
          WildcardKey::SingleAny => drops.0.extend(self.single_any.swap(bucket.map(|b| Arc::new(WildSlice(b.flatten()))))),
          WildcardKey::Delimited { delim, segments, pattern } => {
            let idx = index.get_or_insert_with(|| Box::new(WildIndexState::default()));
            let entries = bucket.map(TopicBuckets::flatten);
            let delta = match classify_wild(*delim, segments) {
              WildIndexKind::Prefix(si, lit) => {
                let d = update_seg_map(&mut idx.prefix[si], lit, *delim, segments, pattern, entries);
                dirty_prefix |= 1u64 << si;
                d
              }
              WildIndexKind::Suffix(si, lit) => {
                let d = update_seg_map(&mut idx.suffix[si], lit, *delim, segments, pattern, entries);
                dirty_suffix |= 1u64 << si;
                d
              }
              WildIndexKind::Interior(di, lit) => {
                let d = update_seg_map(&mut idx.interior[di], lit, *delim, segments, pattern, entries);
                dirty_interior |= 1u8 << di;
                d
              }
              WildIndexKind::PureFixed(di, len) => {
                let d = update_seg_map(&mut idx.pure_fixed[di], len, *delim, segments, pattern, entries);
                dirty_fixed |= 1u8 << di;
                d
              }
              WildIndexKind::PureMulti(di) => {
                let d = match entries {
                  Some(es) => isize::from(upsert_wild_pat(&mut idx.pure_multi[di], *delim, segments, pattern, es)),
                  None => -isize::from(remove_wild_pat(&mut idx.pure_multi[di], *delim, segments)),
                };
                dirty_multi |= 1u8 << di;
                d
              }
            };
            *pattern_count = pattern_count.saturating_add_signed(delta);
          }
        }
      });
      if let Some(idx) = index.as_ref() {
        while dirty_prefix != 0 {
          let i = dirty_prefix.trailing_zeros() as usize;
          dirty_prefix &= dirty_prefix - 1;
          let val = (!idx.prefix[i].is_empty()).then(|| Arc::new(idx.prefix[i].clone()));
          if val.is_some() {
            *prefix_mask |= 1u64 << i;
          } else {
            *prefix_mask &= !(1u64 << i);
          }
          drops.1.extend(self.prefix_maps[i].swap(val));
        }
        while dirty_suffix != 0 {
          let i = dirty_suffix.trailing_zeros() as usize;
          dirty_suffix &= dirty_suffix - 1;
          let val = (!idx.suffix[i].is_empty()).then(|| Arc::new(idx.suffix[i].clone()));
          if val.is_some() {
            *suffix_mask |= 1u64 << i;
          } else {
            *suffix_mask &= !(1u64 << i);
          }
          drops.1.extend(self.suffix_maps[i].swap(val));
        }
        for di in 0..3 {
          let bit = 1u8 << di;
          if (dirty_interior & bit) != 0 {
            let val = (!idx.interior[di].is_empty()).then(|| Arc::new(idx.interior[di].clone()));
            if val.is_some() {
              *interior_mask |= bit;
            } else {
              *interior_mask &= !bit;
            }
            drops.1.extend(self.interior_maps[di].swap(val));
          }
          if (dirty_fixed & bit) != 0 {
            let val = (!idx.pure_fixed[di].is_empty()).then(|| Arc::new(idx.pure_fixed[di].clone()));
            if val.is_some() {
              *fixed_mask |= bit;
            } else {
              *fixed_mask &= !bit;
            }
            drops.2.extend(self.pure_fixed[di].swap(val));
          }
          if (dirty_multi & bit) != 0 {
            let val = (!idx.pure_multi[di].is_empty()).then(|| Arc::new(Arc::from(idx.pure_multi[di].as_slice())));
            if val.is_some() {
              *multi_mask |= bit;
            } else {
              *multi_mask &= !bit;
            }
            drops.3.extend(self.pure_multi[di].swap(val));
          }
        }
      }
      let lead = (u8::from(*suffix_mask != 0) * LEAD_SUFFIX_BIT)
        | (u8::from(*interior_mask != 0) * LEAD_INTERIOR_BIT)
        | (u8::from(*fixed_mask != 0) * LEAD_FIXED_BIT)
        | (u8::from(*multi_mask != 0) * LEAD_MULTI_BIT);
      self.leading_mask.store(lead, Ordering::Release);
      self.pattern_count.store(*pattern_count, Ordering::Release);
      self.mark_clean_version();
    }
    drop(drops);
  }
  fn invalidate_after_remove(&self, st: &mut WildcardState, drops: &mut WildDrops) {
    if st.buckets.is_empty() {
      st.dirty_keys.clear_keep_cap();
      drops.0.extend(self.catch_all.swap(None));
      drops.0.extend(self.single_any.swap(None));
      let mut pm = std::mem::take(&mut st.prefix_mask);
      while pm != 0 {
        let i = pm.trailing_zeros() as usize;
        pm &= pm - 1;
        drops.1.extend(self.prefix_maps[i].swap(None));
      }
      let mut sm = std::mem::take(&mut st.suffix_mask);
      while sm != 0 {
        let i = sm.trailing_zeros() as usize;
        sm &= sm - 1;
        drops.1.extend(self.suffix_maps[i].swap(None));
      }
      for di in 0..3 {
        let bit = 1u8 << di;
        if (st.interior_mask & bit) != 0 {
          drops.1.extend(self.interior_maps[di].swap(None));
        }
        if (st.fixed_mask & bit) != 0 {
          drops.2.extend(self.pure_fixed[di].swap(None));
        }
        if (st.multi_mask & bit) != 0 {
          drops.3.extend(self.pure_multi[di].swap(None));
        }
      }
      (st.interior_mask, st.fixed_mask, st.multi_mask, st.pattern_count, st.index) = (0, 0, 0, 0, None);
      self.leading_mask.store(0, Ordering::Release);
      self.pattern_count.store(0, Ordering::Release);
      self.mark_clean_version();
      return;
    }
    self.mark_dirty();
  }
  #[inline(always)]
  fn lookup_resolved<R>(&self, name_hash: u64, name: &str, sync_only: bool, f: impl FnOnce(Option<&WildHooks>) -> R) -> R {
    let mode = usize::from(!sync_only);
    let ep = self.epochs[mode].load(Ordering::Acquire);
    let shard_idx = EventBus::shard_idx(name_hash);
    let cache = &self.resolve_cache[mode][shard_idx];
    let guard = cache.snap.load();
    if guard.epoch == ep
      && let Some(hit) = guard.entries.get(name)
    {
      return f(hit.as_ref());
    }
    drop(guard);
    let resolved = self.populate_resolved(mode, shard_idx, cache, ep, name, sync_only);
    f(resolved.as_ref())
  }
  #[cold]
  #[inline(never)]
  fn populate_resolved(&self, mode: usize, shard_idx: usize, cache: &WildCacheShard, ep: u64, name: &str, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    let resolved = self.resolve_for(name, sync_only);
    if self.epoch_for(sync_only) != ep {
      return resolved;
    }
    let (old, stale) = {
      let _lk = lock(&cache.mu);
      if self.epoch_for(sync_only) != ep {
        return resolved;
      }
      let cur = cache.snap.load();
      if cur.epoch == ep && cur.entries.contains_key(name) {
        return cur.entries.get(name).cloned().flatten();
      }
      let mut next = if cur.epoch == ep { cur.entries.clone() } else { FastMap::default() };
      if next.len() >= MAX_WILD_CACHE_PER_SHARD
        && let Some(evict) = next.keys().next().cloned()
      {
        next.remove(&evict);
      }
      next.insert(Arc::from(name), resolved.clone());
      drop(cur);
      let old = cache.snap.swap(Arc::new(WildResolveShard { epoch: ep, entries: next }));
      self.cache_mask[mode].fetch_or(1u64 << shard_idx, Ordering::AcqRel);
      let stale = (self.epoch_for(sync_only) != ep).then(|| cache.snap.swap(Arc::clone(&EMPTY_WILD_RESOLVE)));
      (old, stale)
    };
    drop((old, stale));
    resolved
  }
  fn insert(&self, wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    let is_sync = (entry.handler.wild_bits() & 1) != 0;
    _ = entry.slot.set(HookSlot::Wildcard(wk.clone(), priority));
    let warn = {
      let mut st = lock(&self.state);
      let bucket = st.buckets.entry_or_default(wk.clone());
      bucket.1.insert(priority, entry, prepend);
      let warn = max_guard.and_then(|(max, gen_id)| {
        let n = bucket.1.len();
        (n > max && bucket.0 != gen_id).then(|| (bucket.0 = gen_id, n).1)
      });
      _ = st.dirty_keys.insert(wk, ());
      self.mark_dirty();
      warn
    };
    self.bump_epochs(is_sync, true);
    warn
  }
  fn remove_items(&self, items: &[(&WildcardKey, i32, &HookEntry)]) -> bool {
    let has_sync = items.iter().any(|(_, _, e)| (e.handler.wild_bits() & 1) != 0);
    let mut drops = WildDrops::default();
    let hit = {
      let (mut st, mut hit) = (lock(&self.state), false);
      for &(k, p, e) in items {
        if let Some(bp) = st.buckets.get_mut(k)
          && bp.1.remove(p, e).is_some()
        {
          let empty = bp.1.is_empty();
          (!empty || st.buckets.len() > 1).then(|| st.dirty_keys.insert(k.clone(), ()));
          empty.then(|| st.buckets.remove(k));
          hit = true;
        }
      }
      if hit {
        self.invalidate_after_remove(&mut st, &mut drops);
      }
      hit
    };
    drop(drops);
    if hit {
      self.finish_remove(has_sync);
    }
    hit
  }
  fn remove_matching(&self, key: Option<&WildcardKey>, mut pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    let (mut touched, mut removed, mut drops) = (Vec::new(), Vec::new(), WildDrops::default());
    {
      let mut st = lock(&self.state);
      if let Some(k) = key {
        if st.buckets.get_mut(k).is_some_and(|bp| bp.1.remove_where(pred, &mut removed)) {
          st.buckets.get(k).is_some_and(|bp| bp.1.is_empty()).then(|| st.buckets.remove(k));
          touched.push(k.clone());
        }
      } else {
        st.buckets.retain_kv_mut(|k, bp| (bp.1.remove_where(&mut pred, &mut removed).then(|| touched.push(k.clone())), !bp.1.is_empty()).1);
      }
      if !touched.is_empty() {
        touched.into_iter().for_each(|k| _ = st.dirty_keys.insert(k, ()));
        self.invalidate_after_remove(&mut st, &mut drops);
      }
    }
    drop(drops);
    if !removed.is_empty() {
      self.finish_remove(removed.iter().any(|e| (e.handler.wild_bits() & 1) != 0));
    }
    removed
  }
}

struct OnceGuard<'a>(&'a EventBus, Vec<Arc<HookEntry>>);
impl Drop for OnceGuard<'_> {
  fn drop(&mut self) {
    if !self.1.is_empty() {
      self.0.cleanup_once(&self.1);
      self.1.iter().for_each(|h| h.teardown(true));
    }
  }
}

struct WaitWhenState<T, P>(&'static str, P, Mutex<Option<tokio::sync::oneshot::Sender<T>>>, Arc<OnceLock<Weak<EffectEntry>>>, Arc<AtomicBool>);
impl<T, P> WaitWhenState<T, P> {
  fn handle<V, R: ?Sized>(&self, val: V, pred_ref: impl FnOnce(&V) -> &R, into_val: impl FnOnce(V) -> T) -> Result<(), CoreError>
  where
    P: Fn(&R) -> bool,
  {
    if self.4.load(Ordering::Acquire) {
      return Ok(());
    }
    let res = catch_sync(self.0, || Ok((self.1)(pred_ref(&val))));
    let send_val = match &res {
      Ok(true) => Some(into_val(val)),
      Ok(false) => return Ok(()),
      Err(_) => None,
    };
    let sender = lock(&self.2).take();
    if sender.is_some() || send_val.is_none() {
      self.4.store(true, Ordering::SeqCst);
      _ = sender.zip(send_val).map(|(s, v)| s.send(v));
      if let Some(entry) = self.3.get().and_then(Weak::upgrade) {
        _ = Disposable { entry }.dispose_sync();
      }
    }
    res.map(|_| ())
  }
}
fn wait_when<T: Send + 'static, P: Send + Sync + 'static>(
  name: &'static str, predicate: P, signal: Option<AbortSignal>, register: impl FnOnce(WaitWhenState<T, P>) -> Result<Disposable, CoreError>,
) -> BoxFuture<'static, Result<T, CoreError>> {
  wait_with(signal, |tx| {
    let (disp, matched) = (Arc::new(OnceLock::new()), Arc::new(AtomicBool::new(false)));
    let d = register(WaitWhenState(name, predicate, tx, Arc::clone(&disp), Arc::clone(&matched)))?;
    _ = disp.set(Arc::downgrade(&d.entry));
    std::sync::atomic::fence(Ordering::SeqCst);
    matched.load(Ordering::SeqCst).then(|| _ = d.dispose_sync());
    Ok(d)
  })
}

pub(super) struct EventBus {
  id: u64,
  wildcards: WildcardRegistry,
  live_hooks: CachePadded<AtomicUsize>,
  max_listeners: AtomicUsize,
  max_listeners_gen: AtomicU64,
  max_listeners_hook: ArcSwapOption<MaxListenersHook>,
  listener_observer: ArcSwapOption<ListenerObserverHook>,
  observer_active: AtomicBool,
  trace_active: CachePadded<AtomicBool>,
  trace_state: Mutex<TracerState>,
  shards: [EventShard; EVENT_SHARDS],
}
impl Default for EventBus {
  fn default() -> Self {
    Self {
      id: NEXT_BUS_ID.fetch_add(1, Ordering::Relaxed),
      wildcards: WildcardRegistry::default(),
      live_hooks: CachePadded(AtomicUsize::new(0)),
      max_listeners: AtomicUsize::new(0),
      max_listeners_gen: AtomicU64::new(1),
      max_listeners_hook: ArcSwapOption::empty(),
      listener_observer: ArcSwapOption::empty(),
      observer_active: AtomicBool::new(false),
      trace_active: CachePadded(AtomicBool::new(false)),
      trace_state: Mutex::default(),
      shards: std::array::from_fn(|_| EventShard::new()),
    }
  }
}
impl EventBus {
  impl_ctx_fwd!(priv:
    is_traced() -> bool => |s| s.trace_active.load(Ordering::Acquire) || s.observer_active.load(Ordering::Acquire);
    sync_trace_flag(enabled: bool) -> () => |s| { s.trace_active.store(enabled, Ordering::Release); s.set_shards_bit(TRACE_ACTIVE_BIT, enabled || s.observer_active.load(Ordering::Acquire)); };
    set_shards_bit(bit: u64, active: bool) -> () => |s| s.shards.iter().for_each(|sh| sh.set_version_bit(bit, active));
    has_any_hooks_in_scope(scope: &Scope) -> bool => |s| s.visit_buckets(|_, es| es.iter().any(|h| h.is_eligible(Some(scope))));
    merged_entries_hashed(name_hash: u64, name: &str) -> Option<Arc<[Arc<HookEntry>]>> => |s| s.merged_entries_hashed_for(name_hash, name, false);
    finish_traced_opt[R](scope: &Scope, emitter: &IdPath, pair: (R, Option<TraceOutput>)) -> R => |s| { if let Some(r) = pair.1 { s.record_trace(scope, emitter, r); } pair.0 };
    load_sync_entries[E: EventKey]() -> Option<Arc<[Arc<HookEntry>]>> => |s| {
      let nh = const { hash_str_const(E::NAME) };
      if s.wildcards.counts[0].load(Ordering::Acquire) == 0 { s.shard_hashed(nh).load_topic_snap(E::NAME).map(|sn| Arc::clone(&sn.entries)) } else { s.merged_entries_hashed_for(nh, E::NAME, true) }
    };
  );
  fn set_listener_observer(&self, hook: Option<Arc<ListenerObserverHook>>) {
    let (st, has_obs) = (lock(&self.trace_state), hook.is_some());
    self.listener_observer.store(hook);
    self.observer_active.store(has_obs, Ordering::Release);
    self.set_shards_bit(TRACE_ACTIVE_BIT, st.active() || has_obs);
  }
  fn set_tracing(&self, enabled: bool) {
    let mut st = lock(&self.trace_state);
    let was = st.active();
    st.manual_enabled = enabled;
    (was != st.active()).then(|| self.sync_trace_flag(st.active()));
  }
  #[inline(always)]
  fn shard_hashed(&self, name_hash: u64) -> &EventShard {
    &self.shards[Self::shard_idx(name_hash)]
  }
  fn visit_buckets(&self, mut f: impl FnMut(&str, &[Arc<HookEntry>]) -> bool) -> bool {
    self.live_hooks.load(Ordering::Acquire) != 0 && (self.shards.iter().any(|sh| sh.visit_topics(&mut f)) || (self.wildcards.has_any_for(false) && self.wildcards.visit_all(f)))
  }
  fn has_any_for_hashed(&self, nh: u64, name: &str, scope: Option<&Scope>, sync_only: bool) -> bool {
    if self.live_hooks.load(Ordering::Acquire) == 0 {
      return false;
    }
    let mut hit = false;
    self.visit_named(nh, name, sync_only, |es| {
      hit = es.iter().any(|h| (!sync_only || h.handler.wild_bits() != 2) && h.is_eligible(scope));
      hit
    });
    hit
  }
  fn count_hashed(&self, nh: u64, name: &str, scope: Option<&Scope>) -> usize {
    let mut n = 0;
    self.visit_named(nh, name, false, |es| {
      n += es.iter().filter(|h| h.is_eligible(scope)).count();
      false
    });
    n
  }
  fn remove_entry(&self, entry: &HookEntry) {
    match entry.slot.get() {
      Some(HookSlot::Exact(nh, name, prio)) => _ = self.shard_hashed(*nh).remove_items(&[(name, *prio, entry)]),
      Some(HookSlot::Wildcard(wk, prio)) => _ = self.wildcards.remove_items(&[(wk, *prio, entry)]),
      None => {}
    }
  }
  #[inline(always)]
  fn delta_live(&self, wild_bits: u8, add: bool) {
    if add {
      self.live_hooks.fetch_add(1, Ordering::AcqRel);
    } else {
      self.live_hooks.fetch_sub(1, Ordering::AcqRel);
    }
    if (wild_bits & 1) != 0 {
      self.delta_wild_count(0, WILD_ACTIVE_BIT, add);
    }
    if (wild_bits & 2) != 0 {
      self.delta_wild_count(1, ASYNC_WILD_ACTIVE_BIT, add);
    }
  }
  fn event_names(&self, scope: Option<&Scope>) -> Vec<String> {
    let mut names = Vec::new();
    self.visit_buckets(|name, entries| {
      if entries.iter().any(|h| h.is_eligible(scope)) {
        names.push(name.to_owned());
      }
      false
    });
    names.sort_unstable();
    names.dedup();
    names
  }
  #[cold]
  fn record_skipped_trace(&self, event_hash: u64, event: &str, scope: &Scope, emitter: &IdPath, sync_only: bool) {
    let (mut skipped, mut skipped_fibers) = (Vec::new(), Vec::new());
    if let Some(es) = self.merged_entries_hashed(event_hash, event) {
      for h in es.iter().filter(|h| !(sync_only && h.handler.wild_bits() == 2)) {
        if let Err(r) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(event, r));
          skipped_fibers.push(h.clone_fiber_path());
        }
      }
    }
    self.record_trace(scope, emitter, (DispatchReport { event: event.to_owned(), called: Vec::new(), skipped, stopped_by: None, total_duration: Duration::ZERO }, Vec::new(), skipped_fibers));
  }
  fn visit_named(&self, nh: u64, name: &str, sync_only: bool, mut f: impl FnMut(&[Arc<HookEntry>]) -> bool) {
    if let Some(wk) = Self::parse_wild_name(name) {
      if self.wildcards.has_any_for(sync_only)
        && let Some(es) = self.wildcards.bucket(&wk)
      {
        f(&es);
      }
    } else if !self.shard_hashed(nh).load_topic_snap(name).is_some_and(|sn| f(&sn.entries)) && self.wildcards.has_any_for(sync_only) {
      self.wildcards.visit_matching(name, |_, _, es| f(es));
    }
  }
  fn listeners(&self, name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
    match Self::parse_wild_name(name) {
      Some(wk) if self.wildcards.has_any_for(false) => self.wildcards.bucket(&wk),
      Some(_) => None,
      None => self.merged_entries_hashed(hash_str_const(name), name),
    }
    .iter()
    .flat_map(|e| e.iter())
    .filter(|h| h.is_alive())
    .filter_map(|h| {
      let m = h.matches(scope);
      (!only_matching || m).then(|| h.to_info(name, m))
    })
    .collect()
  }
  #[cold]
  fn finish_traced_sync(&self, scope: &Scope, emitter: &IdPath, trace: TraceOutput, val: impl FnOnce(&DispatchReport) -> usize) -> Result<usize, Box<AggregateError>> {
    let (out, errs): (_, Vec<_>) = (val(&trace.0), trace.0.called.iter().filter_map(|t| t.error.clone()).collect());
    let res = if errs.is_empty() { Ok(out) } else { Err(Box::new(AggregateError::new(&trace.0.event, errs))) };
    self.record_trace(scope, emitter, trace);
    res
  }
  #[cold]
  #[inline(never)]
  fn warn_max_listeners(&self, event: &str, count: usize, max: usize, fiber: &Fiber) {
    let w = MaxListenersWarning { event: event.to_owned(), count, max, fiber_id: fiber.id(), fiber_name: fiber.name() };
    if let Some(hook) = self.max_listeners_hook.load().as_deref() {
      _ = std::panic::catch_unwind(AssertUnwindSafe(|| hook(&w)));
    } else {
      eprintln!("[cordis] max listeners ({max}) exceeded for event \"{}\" ({count} listeners, fiber #{} <{}>)", w.event, w.fiber_id, w.fiber_name);
    }
  }
  #[cold]
  fn record_trace(&self, scope: &Scope, emitter: &IdPath, (report, called_fibers, skipped_fibers): TraceOutput) {
    if !self.trace_active.load(Ordering::Acquire) {
      return;
    }
    let mut st = lock(&self.trace_state);
    if !st.active() {
      return;
    }
    if st.max_dispatches == 0 {
      st.base_seq += 1;
    } else {
      let cap = st.max_dispatches - 1;
      st.trim_to(cap);
      st.dispatches.push_back(TracedDispatch { scope: scope.clone(), emitter: emitter.clone(), report, called_fibers, skipped_fibers });
    }
  }
  fn merged_entries_hashed_for(&self, name_hash: u64, name: &str, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    if let Some(snap) = self.shard_hashed(name_hash).load_topic_snap(name) {
      snap.load_wild_merged(name, &self.wildcards, sync_only).or_else(|| (!snap.entries.is_empty()).then(|| Arc::clone(&snap.entries)))
    } else if self.wildcards.has_any_for(sync_only) {
      self.wildcards.lookup_resolved(name_hash, name, sync_only, |h| h.cloned())
    } else {
      None
    }
  }
  fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> {
    handle.entry.with_event_hook(|bus, h| {
      (bus.id == self.id && h.is_alive())
        .then(|| match h.slot.get()? {
          HookSlot::Exact(_, en, prio) => (*en == name).then_some(*prio),
          HookSlot::Wildcard(wk, prio) => Self::parse_wild_name(name).map_or_else(|| wk.matches_event(name), |q| *wk == q).then_some(*prio),
        })
        .flatten()
    })?
  }
  fn cleanup_once(&self, fired: &[Arc<HookEntry>]) {
    if let [h] = fired {
      return self.remove_entry(h);
    }
    let (mut by_shard, mut wild_items) = (FastMap::<usize, Vec<_>>::default(), Vec::new());
    fired.iter().for_each(|h| match h.slot.get() {
      Some(HookSlot::Exact(nh, name, prio)) => by_shard.entry(Self::shard_idx(*nh)).or_default().push((*name, *prio, h.as_ref())),
      Some(HookSlot::Wildcard(wk, prio)) => wild_items.push((wk, *prio, h.as_ref())),
      None => {}
    });
    by_shard.into_iter().for_each(|(i, items)| _ = self.shards[i].remove_items(&items));
    (!wild_items.is_empty()).then(|| self.wildcards.remove_items(&wild_items));
  }
  fn run_traced_sync_with<E: EventKey, A>(
    &self, expected: EventListenerKind, scope: &Scope, arg: &mut A, payload_ref: impl Fn(&A) -> &E::Payload, dispatch: impl FnMut(&HookEntry, &mut A, &mut EventControl) -> Result<(), CoreError>,
  ) -> TraceOutput {
    let entries = self.load_sync_entries::<E>();
    self.run_sync_entries::<true, E, A>(entries.as_deref(), expected, scope, arg, payload_ref, dispatch).1.unwrap_or_else(|| (DispatchReport::empty(E::NAME), Vec::new(), Vec::new()))
  }
  fn all_live_listeners(&self, called_ids: Option<&FastSet<u64>>, scope: &Scope, only_matching: bool, include_all_scopes: bool, caller_fiber: Option<&IdPath>) -> Vec<ListenerInfo> {
    let mut groups: Vec<(String, Vec<ListenerInfo>)> = Vec::new();
    self.visit_buckets(|name, entries| {
      let g: Vec<_> = entries
        .iter()
        .filter(|h| h.is_alive() && called_ids.is_none_or(|ids| !ids.contains(&h.id)) && caller_fiber.is_none_or(|cf| h.matches_ancestor(cf)))
        .filter_map(|h| {
          let m = h.matches(scope);
          ((!only_matching || m) && (include_all_scopes || m || scope.hears(&h.scope))).then(|| h.to_info(name, m))
        })
        .collect();
      if !g.is_empty() {
        groups.push((name.to_owned(), g));
      }
      false
    });
    groups.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    groups.into_iter().flat_map(|(_, g)| g).collect()
  }
  fn filter_dispatch_report(report: &DispatchReport, called_fibers: &[IdPath], skipped_fibers: &[IdPath], cf: &IdPath) -> DispatchReport {
    let called: Vec<_> = report.called.iter().zip(called_fibers).filter(|(_, fp)| cf.is_ancestor_of(fp)).map(|(c, _)| c.clone()).collect();
    let skipped: Vec<_> = report.skipped.iter().zip(skipped_fibers).filter(|(_, fp)| cf.is_ancestor_of(fp)).map(|(s, _)| s.clone()).collect();
    let stopped_by = report.stopped_by.filter(|id| called.iter().any(|c| c.id == *id));
    DispatchReport { event: report.event.clone(), called, skipped, stopped_by, total_duration: report.total_duration }
  }
  fn build_trace_report(&self, start_seq: Option<u64>, scope: &Scope, caller_fiber: Option<&IdPath>) -> EventTraceReport {
    let (dispatches, dropped_dispatches): (Vec<DispatchReport>, u64) = {
      let st = lock(&self.trace_state);
      let eff = start_seq.unwrap_or(st.manual_start_seq);
      let dispatches = st
        .dispatches
        .iter()
        .skip(eff.saturating_sub(st.base_seq) as usize)
        .filter(|td| scope.hears(&td.scope) && caller_fiber.is_none_or(|cf| cf.is_ancestor_of(&td.emitter)))
        .map(|td| match caller_fiber {
          None => td.report.clone(),
          Some(cf) => Self::filter_dispatch_report(&td.report, &td.called_fibers, &td.skipped_fibers, cf),
        })
        .collect();
      (dispatches, st.base_seq.saturating_sub(eff))
    };
    let (mut called, mut skipped, mut orphaned_events, mut orphaned_seen, mut called_ids, mut total_duration) =
      (Vec::new(), Vec::new(), Vec::new(), FastSet::default(), FastSet::default(), Duration::ZERO);
    for d in &dispatches {
      total_duration += d.total_duration;
      if d.called.is_empty() && orphaned_seen.insert(d.event.clone()) {
        orphaned_events.push(d.event.clone());
      }
      for c in &d.called {
        called_ids.insert(c.id);
        called.push(c.clone());
      }
      skipped.extend(d.skipped.iter().cloned());
    }
    EventTraceReport { dispatches, called, not_called: self.all_live_listeners(Some(&called_ids), scope, false, false, caller_fiber), skipped, orphaned_events, total_duration, dropped_dispatches }
  }
  #[cold]
  #[inline(never)]
  fn push_err(errors: &mut Option<Box<ErrList>>, msg: impl fmt::Display) {
    errors.get_or_insert_with(|| Box::new(Vec::new())).push(msg.to_string());
  }
  #[cold]
  #[inline(never)]
  fn make_agg_err(name: &str, errs: ErrList) -> Box<AggregateError> {
    Box::new(AggregateError::new(name, errs))
  }
  #[cold]
  #[inline(never)]
  fn check_entry_alive_cold(entries: &[Arc<HookEntry>], i: usize) -> bool {
    entries.get(i).is_some_and(|e| e.is_alive())
  }
  #[inline(always)]
  const fn shard_idx(name_hash: u64) -> usize {
    ((name_hash ^ (name_hash >> 32)) as usize) & (EVENT_SHARDS - 1)
  }
  fn parse_wild_name(name: &str) -> Option<WildcardKey> {
    name.contains('*').then(|| parse_wildcard_pattern(name).ok()).flatten()
  }
  #[inline]
  fn dispatch_wild_or_err<E: EventKey>(h: &HookEntry, payload: &E::Payload, expected: EventListenerKind) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(slot) => slot.load().as_deref().map_or(Ok(()), |f| f(&WildcardEvent { name: E::NAME, payload })),
      HookHandler::StreamWildcard(slot) => {
        slot.load().as_deref().into_iter().for_each(|tx| tx.send_sync(AsyncWildcardEvent { name: E::NAME, payload: unit_arc() }));
        Ok(())
      }
      _ => Err(mismatch_err::<E>(h, expected, "output")),
    }
  }
  #[inline]
  fn dispatch_sync<E: EventKey>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
    if let Some(f) = h.handler.downcast::<TypedSyncEmit<E::Payload>>(EventListenerKind::Sync, false) {
      catch_sync(E::NAME, || f(payload).map_or(Ok(()), |e| Err(CoreError::custom(*e))))
    } else {
      Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::Sync)
    }
  }
  #[inline]
  fn dispatch_mut_sync<E: EventKey>(h: &HookEntry, payload: &mut E::Payload, control: &mut EventControl) -> Result<(), CoreError> {
    if let Some(f) = h.handler.downcast::<TypedMutSyncEmit<E::Payload>>(EventListenerKind::MutSync, false) {
      catch_sync(E::NAME, || f(payload, control).map_or(Ok(()), |e| Err(CoreError::custom(*e))))
    } else {
      Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::MutSync)
    }
  }
  #[inline(always)]
  fn str_eq_fast(a: &str, b: &str) -> bool {
    a.len() == b.len() && (std::ptr::eq(a.as_ptr(), b.as_ptr()) || a == b)
  }
  #[inline(always)]
  fn tls_slot_idx(&self, shard: &EventShard) -> usize {
    ((self.id as usize) ^ (std::ptr::from_ref(shard) as usize >> 6)) & (TLS_EVENT_SLOTS - 1)
  }
  #[cold]
  #[inline(never)]
  fn try_fast_snap_miss<Ctx, R>(
    &self, shard: &EventShard, ver: u64, name: &'static str, flag_mask: u64, ctx: Ctx, on_hit: impl FnOnce(&Arc<HookSnap>, Ctx) -> Result<R, Ctx>,
  ) -> Result<Option<R>, Ctx> {
    if (ver & flag_mask) != 0 {
      return Err(ctx);
    }
    if (ver & SHARD_NONEMPTY_BIT) == 0 {
      return Ok(None);
    }
    let fs_guard = shard.fast_single.load();
    if let Some(snap) = fs_guard.as_ref()
      && Self::str_eq_fast(snap.topic, name)
    {
      if (ver & ALL_FLAG_BITS) == 0 && shard.version.load(Ordering::Acquire) == ver {
        let slot_idx = self.tls_slot_idx(shard);
        EVENT_TLS.with(|c| {
          let sl = &c[slot_idx];
          sl.bus_id.set(self.id);
          sl.ver.set(ver);
          sl.topic_ptr.set(name.as_ptr() as usize);
          sl.topic_len.set(name.len());
        });
      }
      return on_hit(snap, ctx).map(Some);
    }
    drop(fs_guard);
    let guard = shard.snap.load();
    match &**guard {
      ShardSnap::Single(single) if Self::str_eq_fast(single.topic, name) => {
        if shard.pending_inserts.load(Ordering::Acquire) {
          return Err(ctx);
        }
        if (ver & ALL_FLAG_BITS) == 0 && single.fast.is_some() {
          shard.repopulate_fast_single(single);
        }
        return on_hit(single, ctx).map(Some);
      }
      ShardSnap::Map(map) => match map.get(name) {
        Some(slot) if !slot.dirty.load(Ordering::Acquire) => match slot.snap.load().as_ref() {
          Some(h) => return on_hit(h, ctx).map(Some),
          None => return Err(ctx),
        },
        Some(_) => return Err(ctx),
        None => {}
      },
      ShardSnap::Dirty => return Err(ctx),
      ShardSnap::Empty | ShardSnap::Single(..) => {}
    }
    if !shard.pending_inserts.load(Ordering::Acquire) {
      drop(guard);
      if shard.version.load(Ordering::Acquire) == ver {
        return Ok(None);
      }
    }
    Err(ctx)
  }
  #[inline(always)]
  fn try_fast_snap<Ctx, R>(&self, shard: &EventShard, name: &'static str, flag_mask: u64, ctx: Ctx, on_hit: impl FnOnce(&Arc<HookSnap>, Ctx) -> Result<R, Ctx>) -> Result<Option<R>, Ctx> {
    let ver = shard.version.load(Ordering::Acquire);
    let slot_idx = self.tls_slot_idx(shard);
    let tls_hit = EVENT_TLS.with(|c| {
      let sl = &c[slot_idx];
      sl.ver.get() == ver && sl.bus_id.get() == self.id && sl.topic_ptr.get() == name.as_ptr() as usize && sl.topic_len.get() == name.len()
    });
    if tls_hit {
      let fs_guard = shard.fast_single.load();
      if let Some(snap) = fs_guard.as_ref()
        && Self::str_eq_fast(snap.topic, name)
      {
        return on_hit(snap, ctx).map(Some);
      }
    }
    self.try_fast_snap_miss(shard, ver, name, flag_mask, ctx, on_hit)
  }
  fn start_trace_session(self: &Arc<Self>, scope: Scope) -> EventTraceSession {
    let mut st = lock(&self.trace_state);
    let was = st.active();
    st.sessions += 1;
    let start_seq = st.next_seq();
    (!was).then(|| self.sync_trace_flag(true));
    EventTraceSession { bus: Arc::clone(self), start_seq: AtomicU64::new(start_seq), scope }
  }
  #[inline(always)]
  fn delta_wild_count(&self, idx: usize, bit: u64, add: bool) {
    let (count, lock_mu) = (&self.wildcards.counts[idx], &self.wildcards.locks[idx]);
    let fast =
      if add { count.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n > 0).then_some(n + 1)) } else { count.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n > 1).then_some(n - 1)) };
    if fast.is_err() {
      let _lk = lock(lock_mu);
      if add {
        (count.load(Ordering::Acquire) == 0).then(|| self.set_shards_bit(bit, true));
        count.fetch_add(1, Ordering::AcqRel);
      } else if count.fetch_sub(1, Ordering::AcqRel) == 1 {
        self.set_shards_bit(bit, false);
      }
    }
  }
  pub(super) fn dispose_hook(&self, entry: &HookEntry) -> bool {
    if entry.state.swap(STATE_DEAD, Ordering::AcqRel) == STATE_DEAD {
      return false;
    }
    entry.teardown(false);
    self.delta_live(entry.handler.wild_bits(), false);
    self.remove_entry(entry);
    true
  }
  fn remove_all_listeners(&self, name: Option<&str>, scope: &Scope, only_matching: bool, caller_fiber: Option<&IdPath>) -> usize {
    if self.live_hooks.load(Ordering::Acquire) == 0 {
      return 0;
    }
    let pred = |h: &HookEntry| match caller_fiber {
      None => !only_matching || h.scope == *scope,
      Some(cf) => !h.is_root && !h.global && h.scope == *scope && h.matches_ancestor(cf),
    };
    let (mut removed, mut had_wild) = (Vec::new(), false);
    let rm_shard = |sh: &EventShard, key: Option<&str>, out: &mut Vec<Arc<HookEntry>>| {
      out.extend(sh.remove_matching(key, pred));
    };
    let mut rm_wild = |wk: Option<&WildcardKey>, out: &mut Vec<Arc<HookEntry>>| {
      if self.wildcards.has_any_for(false) {
        let r = self.wildcards.remove_matching(wk, pred);
        had_wild = !r.is_empty();
        out.extend(r);
      }
    };
    match name.map(|n| (n, Self::parse_wild_name(n))) {
      Some((_, Some(wk))) => rm_wild(Some(&wk), &mut removed),
      Some((n, None)) => rm_shard(self.shard_hashed(hash_str_const(n)), Some(n), &mut removed),
      None => (self.shards.iter().for_each(|sh| rm_shard(sh, None, &mut removed)), rm_wild(None, &mut removed)).0,
    }
    let count = removed.iter().filter(|h| h.state.swap(STATE_DEAD, Ordering::AcqRel) != STATE_DEAD).inspect(|h| (h.teardown(true), self.delta_live(h.handler.wild_bits(), false)).0).count();
    (had_wild.then(|| self.wildcards.ensure_clean()), count).1
  }
  async fn dispatch_async<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(_) => Self::dispatch_wild_or_err::<E>(h, payload.as_ref(), EventListenerKind::Async),
      HookHandler::AsyncWildcard(slot) => match slot.load_full() {
        Some(f) => f(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await,
        None => Ok(()),
      },
      HookHandler::StreamWildcard(slot) => match slot.load_full() {
        Some(tx) => tx.send_async(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await,
        None => Ok(()),
      },
      _ => match h.handler.downcast::<TypedAsyncEmit<E::Payload>>(EventListenerKind::Async, false) {
        Some(f) if h.payload_ty == TypeId::of::<E::Payload>() => await_poll_step(|cx| f(payload, cx)).await,
        _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
      },
    }
  }
  #[inline(always)]
  fn run_fast_auto<const STOPPABLE: bool, P: 'static, F, S>(
    ctx: FastDispatchCtx<'_>, fns: &[F], state: &mut S, allows: impl FnMut(&HookEntry, &S) -> bool, call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    if ctx.snap.all_unscoped() {
      Self::run_fast_many::<false, STOPPABLE, P, _, _>(ctx, fns, state, allows, call, stopped)
    } else {
      Self::run_fast_many::<true, STOPPABLE, P, _, _>(ctx, fns, state, allows, call, stopped)
    }
  }
  #[inline(never)]
  fn run_fast_many<const SCOPED: bool, const STOPPABLE: bool, P: 'static, F, S>(
    ctx: FastDispatchCtx<'_>, fns: &[F], state: &mut S, mut allows: impl FnMut(&HookEntry, &S) -> bool, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let FastDispatchCtx { name, snap, dispose_epoch: bus_disp_ep, scope } = ctx;
    let (scopes, snap_disp_ep, target_scope) = if SCOPED { (&snap.cold.scopes[..], snap.dispose_epoch(), scope.0.as_slice()) } else { (&[][..], snap.dispose_epoch(), &[][..]) };
    let len = if SCOPED {
      fns.len().min(scopes.len())
    } else if TypeId::of::<P>() == TypeId::of::<FiberErrorReport>() {
      fns.len().min(snap.entries.len())
    } else {
      fns.len()
    };
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while next_i < len && (!STOPPABLE || !stopped(state)) {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (off, f) in fns[start..len].iter().enumerate() {
          let idx = start + off;
          next_i = idx + 1;
          if (SCOPED && !scope_tag_matches(scopes[idx], target_scope))
            || (TypeId::of::<P>() == TypeId::of::<FiberErrorReport>() && !allows(&snap.entries[idx], state))
            || (bus_disp_ep.load(Ordering::Relaxed) != snap_disp_ep && !Self::check_entry_alive_cold(&snap.entries, idx))
          {
            skipped += 1;
            continue;
          }
          if let Some(err) = call(f, state) {
            Self::push_err(&mut errs, err);
          }
          if STOPPABLE && stopped(state) {
            return;
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut errs, CoreError::from_panic(p, name));
      }
    }
    errs.map_or(Ok(len - skipped), |e| Err(Self::make_agg_err(name, *e)))
  }
  #[inline(always)]
  fn emit_sync_core<E: EventKey, D: SyncDispatch<E>>(&self, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let shard = &self.shards[const { Self::shard_idx(hash_str_const(E::NAME)) }];
    let scope = &ctx.inner.scope;
    match self.try_fast_snap(shard, E::NAME, FLAG_BITS, (), |snap, ()| Ok(D::run_fast(shard, snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg)))) {
      Ok(Some(res)) => res,
      Ok(None) => Ok(0),
      Err(()) => self.emit_sync_miss::<E, D>(shard, ctx, arg),
    }
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_miss<E: EventKey, D: SyncDispatch<E>>(&self, shard: &EventShard, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let scope = &ctx.inner.scope;
    if self.is_traced() {
      return D::run_traced(self, scope, ctx.fiber().ancestor_ids(), arg);
    }
    let nh = const { hash_str_const(E::NAME) };
    let wild_active = (shard.version.load(Ordering::Acquire) & WILD_ACTIVE_BIT) != 0 || self.wildcards.counts[0].load(Ordering::Acquire) != 0;
    if let Some(snap) = shard.load_topic_snap(E::NAME) {
      if wild_active && let Some(res) = snap.with_wild_merged(E::NAME, &self.wildcards, true, |merged| merged.map(|m| D::run_entries(self, m, scope, arg))) {
        return res;
      }
      return D::run_fast(shard, &snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg));
    }
    if !wild_active {
      return Ok(0);
    }
    self.wildcards.lookup_resolved(nh, E::NAME, true, |matched| matched.map_or(Ok(0), |es| D::run_entries(self, es, scope, arg)))
  }
  #[inline(always)]
  fn emit_sync<E: EventKey<Mode = SyncMode>>(&self, ctx: &Context, mut payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    self.emit_sync_core::<E, SyncModeDispatch>(ctx, &mut payload)
  }
  fn run_sync_entries<const TRACED: bool, E: EventKey, A>(
    &self, entries: Option<&[Arc<HookEntry>]>, expected: EventListenerKind, scope: &Scope, arg: &mut A, payload_ref: impl Fn(&A) -> &E::Payload,
    mut dispatch: impl FnMut(&HookEntry, &mut A, &mut EventControl) -> Result<(), CoreError>,
  ) -> (Result<EventControl, AggregateError>, Option<TraceOutput>) {
    let (mut acc, mut control, mut errors, mut guard) = (TraceAcc::new::<TRACED>(E::NAME, self, scope), EventControl::default(), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      for h in entries.iter().filter(|h| h.handler.wild_bits() != 2) {
        if !TRACED && control.is_propagation_stopped() {
          break;
        }
        if !acc.prepare_entry::<TRACED, false, E>(h, payload_ref(arg), &mut guard.1, expected, control.is_propagation_stopped().then_some(SkipReason::PropagationStopped), &mut errors) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let err = dispatch(h, arg, &mut control).err().map(|e| e.to_string());
        acc.exit::<TRACED>(h, t, control.is_propagation_stopped() && acc.stopped_by.is_none(), err.clone());
        if !TRACED {
          errors.extend(err);
        }
      }
    }
    drop(guard);
    (finish_agg(E::NAME, control, errors), acc.finish())
  }
  async fn run_mut_async_entries<const TRACED: bool, E: EventKey<Mode = MutAsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: E::Payload,
  ) -> (Result<(E::Payload, bool), CoreError>, Option<TraceOutput>) {
    let (mut cur, mut control, mut acc, mut guard, mut out_err) =
      (Some(payload), EventControl::default(), TraceAcc::new::<TRACED>(E::NAME, self, scope), OnceGuard(self, Vec::new()), None::<CoreError>);
    for h in entries.into_iter().flatten().filter(|h| h.handler.wild_bits() != 2) {
      if !TRACED && control.is_propagation_stopped() {
        break;
      }
      let ov = (TRACED && out_err.is_some()).then_some(SkipReason::PriorError).or_else(|| control.is_propagation_stopped().then_some(SkipReason::PropagationStopped));
      let elig = match cur.as_ref() {
        Some(p) => h.check_eligible_for(scope, p),
        None => h.check_eligible(scope),
      };
      if let Some(r) = elig.err().or(ov) {
        acc.skip::<TRACED>(h, r);
        continue;
      }
      let typed = ((h.handler.wild_bits() & 1) == 0).then(|| h.handler.downcast::<TypedAsyncMut<E::Payload>>(EventListenerKind::MutAsync, false));
      if matches!(typed, Some(None)) {
        let err = mismatch_err::<E>(h, EventListenerKind::MutAsync, "output");
        if !TRACED {
          return (Err(err), None);
        }
        acc.record_mismatch::<TRACED>(h, err.to_string());
        (cur, out_err) = (None, Some(err));
        continue;
      }
      if let Some(p_ref) = cur.as_ref() {
        if !acc.claim_or_skip::<TRACED, E::Payload>(h, p_ref, &mut guard.1) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let (stopped_now, step_err) = if let Some(f) = typed.flatten() {
          let p = cur.take().unwrap();
          match await_poll_step(|cx| f(p, control, cx)).await {
            Ok((nc, nctrl)) => ((cur, control) = (Some(nc), nctrl), (control.is_propagation_stopped() && acc.stopped_by.is_none(), None)).1,
            Err(e) => (false, Some(e)),
          }
        } else {
          (false, Self::dispatch_wild_or_err::<E>(h, p_ref, EventListenerKind::Wildcard).err())
        };
        if let Some(err) = step_err {
          if !TRACED {
            return (Err(err), None);
          }
          acc.exit::<TRACED>(h, t, false, Some(err.to_string()));
          (cur, out_err) = (None, Some(err));
        } else {
          acc.exit::<TRACED>(h, t, stopped_now, None);
        }
      }
    }
    drop(guard);
    let res = out_err.map_or_else(|| cur.map(|p| (p, control.is_propagation_stopped())).ok_or_else(|| CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), Err);
    (res, acc.finish())
  }
  #[inline(always)]
  fn fast_entry_eligible<P: 'static>(snap: &HookSnap, shard_ep: &AtomicU64, all_unscoped: bool, target_scope: &[u64], snap_ep: u64, i: usize, payload: &P) -> bool {
    (all_unscoped || scope_tag_matches(snap.cold.scopes[i], target_scope))
      && (TypeId::of::<P>() != TypeId::of::<FiberErrorReport>() || snap.entries[i].allows_payload(payload))
      && (shard_ep.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(&snap.entries, i))
  }
  #[cold]
  #[inline(never)]
  fn start_slow_fut<'a, In, Out, Pend>(
    st: &mut FastFut<'a, In, Out, Box<Pend>>, ctx: &'a Context, inp: Option<In>, on_empty: &mut impl FnMut(Option<In>) -> Out, make_slow: &mut impl FnMut(&'a Context, In) -> BoxFuture<'a, Out>,
    cx: &mut TaskContext<'_>,
  ) -> Poll<Out> {
    match inp {
      Some(p) => {
        *st = FastFut::Slow(make_slow(ctx, p));
        match st {
          FastFut::Slow(f) => f.as_mut().poll(cx),
          _ => Poll::Pending,
        }
      }
      None => Poll::Ready(on_empty(None)),
    }
  }
  #[inline(always)]
  fn drive_fast_fut<'a, const FLAG_MASK: u64, E: EventKey, In: 'a, Out: 'a, Step: 'a, Pend: 'a>(
    ctx: &'a Context, input: In, mut on_empty: impl FnMut(Option<In>) -> Out + 'a,
    mut try_fast: impl FnMut(&'a Context, &'a EventShard, &mut TaskContext<'_>, &Arc<HookSnap>, &mut Option<In>) -> Option<Result<Out, Box<Pend>>> + 'a,
    mut poll_step: impl FnMut(&mut Pend, &mut TaskContext<'_>) -> Poll<Step> + 'a,
    mut resume: impl FnMut(&'a Context, &'a EventShard, &mut Pend, Step, &mut TaskContext<'_>) -> Result<Out, Box<Pend>> + 'a, mut make_slow: impl FnMut(&'a Context, In) -> BoxFuture<'a, Out> + 'a,
  ) -> impl Future<Output = Out> + 'a {
    let bus = &ctx.inner.root.events;
    let shard = &bus.shards[const { Self::shard_idx(hash_str_const(E::NAME)) }];
    let mut st: FastFut<'a, In, Out, Box<Pend>> = FastFut::Start(Some(input));
    std::future::poll_fn(move |cx| match &mut st {
      FastFut::Start(slot) => {
        let mut inp = slot.take();
        match bus.try_fast_snap(shard, E::NAME, FLAG_MASK, (), |snap, ()| try_fast(ctx, shard, cx, snap, &mut inp).ok_or(())).ok() {
          Some(None) => Poll::Ready(on_empty(inp)),
          Some(Some(Ok(done))) => Poll::Ready(done),
          Some(Some(Err(pm))) => {
            st = FastFut::Pending(pm);
            Poll::Pending
          }
          None => Self::start_slow_fut(&mut st, ctx, inp, &mut on_empty, &mut make_slow, cx),
        }
      }
      FastFut::Pending(pm) => {
        let Poll::Ready(step) = poll_step(pm, cx) else { return Poll::Pending };
        match resume(ctx, shard, pm, step, cx) {
          Ok(done) => Poll::Ready(done),
          Err(next) => {
            *pm = next;
            Poll::Pending
          }
        }
      }
      FastFut::Slow(f) => f.as_mut().poll(cx),
    })
  }
  #[inline(always)]
  fn poll_fast_mut_async<P: 'static>(cx: &mut TaskContext<'_>, fast_ctx: AsyncFastCtx<'_>, slice: &[TypedAsyncMut<P>], mut cur: P, mut control: EventControl) -> FastMutAsyncPoll<P> {
    let AsyncFastCtx { snap, shard_ep, scope, start_idx } = fast_ctx;
    let (all_unscoped, target_scope, snap_ep) = (snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch());
    for (off, f) in slice[start_idx..].iter().enumerate() {
      if control.is_propagation_stopped() {
        break;
      }
      let i = start_idx + off;
      if !Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, &cur) {
        continue;
      }
      match f(cur, control, cx) {
        PollStep::Ready(Ok((nc, nctrl))) => (cur, control) = (nc, nctrl),
        PollStep::Ready(Err(e)) => return Ok(Err(e)),
        PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), i + 1, fut))),
      }
    }
    Ok(Ok((cur, !slice.is_empty() && control.is_propagation_stopped())))
  }
  #[inline(always)]
  fn emit_mut_async_in_scope<'a, E: EventKey<Mode = MutAsyncMode>>(ctx: &'a Context, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + 'a {
    Self::drive_fast_fut::<FLAG_BITS, E, _, _, _, _>(
      ctx,
      payload,
      |inp| inp.map_or_else(|| Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), |p| Ok((p, false))),
      |ctx, shard, cx, snap, inp| {
        let slice = snap.fast.as_ref()?.downcast_ref::<FastMutAsync<E::Payload>>()?;
        let fast_ctx = AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 };
        Some(Self::poll_fast_mut_async(cx, fast_ctx, slice.as_slice(), inp.take()?, EventControl::default()))
      },
      |pm, cx| pm.2.as_mut().poll(cx),
      |ctx, shard, pm, res, cx| match res {
        Err(e) => Ok(Err(e)),
        Ok((cur, ctrl)) if ctrl.is_propagation_stopped() => Ok(Ok((cur, true))),
        Ok((cur, ctrl)) => match pm.0.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()) {
          Some(slice) => {
            let fast_ctx = AsyncFastCtx { snap: &pm.0, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: pm.1 };
            Self::poll_fast_mut_async(cx, fast_ctx, slice.as_slice(), cur, ctrl)
          }
          None => Ok(Ok((cur, false))),
        },
      },
      |ctx, p| ctx.inner.root.events.emit_mut_async_slow::<E>(ctx, p),
    )
  }
  #[inline(always)]
  fn poll_fast_async_seq<P: 'static>(
    cx: &mut TaskContext<'_>, name: &'static str, fast_ctx: AsyncFastCtx<'_>, fast: &[TypedAsyncEmit<P>], payload: Arc<P>, mut errors: Option<Box<ErrList>>,
  ) -> Result<Result<(), Box<AggregateError>>, Box<SeqPending<P>>> {
    let AsyncFastCtx { snap, shard_ep, scope, start_idx } = fast_ctx;
    let (all_unscoped, target_scope, snap_ep, len) = (snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch(), fast.len());
    if start_idx < len {
      let last = len - 1;
      for (off, f) in fast[start_idx..last].iter().enumerate() {
        let i = start_idx + off;
        if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, payload.as_ref()) {
          match f(Arc::clone(&payload), cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e),
            PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), i + 1, Some(payload), fut, errors))),
          }
        }
      }
      if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, last, payload.as_ref()) {
        match fast[last](payload, cx) {
          PollStep::Ready(Ok(())) => {}
          PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e),
          PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), len, None, fut, errors))),
        }
      }
    }
    Ok(errors.map_or(Ok(()), |e| Err(Self::make_agg_err(name, *e))))
  }
  #[inline(always)]
  fn emit_async_seq<'a, E: EventKey<Mode = AsyncMode>>(ctx: &'a Context, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    Self::drive_fast_fut::<ALL_FLAG_BITS, E, _, _, _, _>(
      ctx,
      payload,
      |_| Ok(()),
      |ctx, shard, cx, snap, inp| {
        let fast = snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>()?;
        let fast_ctx = AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 };
        Some(Self::poll_fast_async_seq(cx, E::NAME, fast_ctx, fast.as_slice(), inp.take()?, None))
      },
      |pm, cx| pm.3.as_mut().poll(cx),
      |ctx, shard, pm, res, cx| {
        if let Err(e) = res {
          Self::push_err(&mut pm.4, e.to_string());
        }
        match (pm.2.take(), pm.0.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>())) {
          (Some(p), Some(fast)) => {
            let fast_ctx = AsyncFastCtx { snap: &pm.0, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: pm.1 };
            Self::poll_fast_async_seq(cx, E::NAME, fast_ctx, fast.as_slice(), p, pm.4.take())
          }
          _ => Ok(pm.4.take().map_or(Ok(()), |e| Err(Self::make_agg_err(E::NAME, *e)))),
        }
      },
      |ctx, p| Box::pin(ctx.inner.root.events.emit_async_slow::<E>(ctx, p, 1).map(|r| r.map_err(Box::new))),
    )
    .map(|r| r.map_err(|e| *e))
  }
  async fn run_async_entries<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<(), AggregateError>, Option<TraceOutput>) {
    let (limit, payload_any, mut acc, mut errors, mut guard): (usize, AnyArc, _, _, _) =
      (concurrency.max(1), Arc::clone(&payload) as AnyArc, TraceAcc::new::<TRACED>(E::NAME, self, scope), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      let mut futs = futures_util::stream::FuturesUnordered::new();
      let record_done = |acc: &mut TraceAcc, errors: &mut Vec<String>, (tr, err): (Option<(ListenerTrace, IdPath)>, Option<String>)| {
        errors.extend(err);
        if let Some((tr, fp)) = tr {
          acc.push_called(tr, fp);
        }
      };
      for h in entries.iter() {
        while limit > 1 && futs.len() >= limit {
          if let Some(done) = futs.next().await {
            record_done(&mut acc, &mut errors, done);
          }
        }
        if !acc.prepare_entry::<TRACED, true, E>(h, payload.as_ref(), &mut guard.1, EventListenerKind::Async, None, &mut errors) {
          continue;
        }
        if limit <= 1 {
          let t = acc.enter::<TRACED>(h);
          let err = Self::dispatch_async::<E>(h, Arc::clone(&payload), Arc::clone(&payload_any)).await.err().map(|e| e.to_string());
          acc.exit::<TRACED>(h, t, false, err.clone());
          errors.extend(err);
        } else {
          let (h, pr, pa, obs) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any), acc.observer.clone());
          futs.push(async move {
            let span = TRACED.then(|| TraceSpan::start(&obs, &h, E::NAME));
            let err = Self::dispatch_async::<E>(&h, pr, pa).await.err().map(|e| e.to_string());
            (span.and_then(|s| s.finish(false, err.clone())).map(|tr| (tr, h.clone_fiber_path())), err)
          });
        }
      }
      while let Some(done) = futs.next().await {
        record_done(&mut acc, &mut errors, done);
      }
    }
    drop(guard);
    (finish_agg(E::NAME, (), errors), acc.finish())
  }
  fn run_sync_collect<const TRACED: bool, E: EventKey<Mode = SyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: &E::Payload,
  ) -> (Result<Vec<E::Output>, AggregateError>, Option<TraceOutput>) {
    let (mut acc, mut outputs, mut errors, mut guard) = (TraceAcc::new::<TRACED>(E::NAME, self, scope), Vec::new(), Vec::new(), OnceGuard(self, Vec::new()));
    let is_unit = TypeId::of::<E::Output>() == TypeId::of::<()>();
    if let Some(entries) = entries {
      for h in entries.iter().filter(|h| h.handler.wild_bits() != 2) {
        if !acc.prepare_entry::<TRACED, false, E>(h, payload, &mut guard.1, EventListenerKind::Sync, None, &mut errors) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let err = if h.handler.wild_bits() != 0 {
          Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::Sync).err().map(|e| e.to_string())
        } else if is_unit {
          match Self::dispatch_sync::<E>(h, payload) {
            Ok(()) => {
              outputs.push(*(Box::new(()) as Box<dyn Any>).downcast::<E::Output>().unwrap());
              None
            }
            Err(e) => Some(e.to_string()),
          }
        } else if let Some(f) = h.handler.downcast::<TypedSync<E::Payload, E::Output>>(EventListenerKind::Sync, true) {
          match catch_sync(E::NAME, || f(payload)) {
            Ok(v) => {
              outputs.push(v);
              None
            }
            Err(e) => Some(e.to_string()),
          }
        } else {
          Some(mismatch_err::<E>(h, EventListenerKind::Sync, "output").to_string())
        };
        acc.exit::<TRACED>(h, t, false, err.clone());
        errors.extend(err);
      }
    }
    drop(guard);
    (finish_agg(E::NAME, outputs, errors), acc.finish())
  }
  async fn dispatch_async_collect<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<Option<E::Output>, CoreError> {
    if h.handler.wild_bits() != 0 {
      return Self::dispatch_async::<E>(h, payload, payload_any).await.map(|()| None);
    }
    if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      return Self::dispatch_async::<E>(h, payload, payload_any).await.map(|()| Some(*(Box::new(()) as Box<dyn Any>).downcast::<E::Output>().unwrap()));
    }
    match h.handler.downcast::<TypedAsync<E::Payload, E::Output>>(EventListenerKind::Async, true) {
      Some(f) if h.payload_ty == TypeId::of::<E::Payload>() => f(payload).await.map(Some),
      _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
    }
  }
  async fn run_async_collect<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<Vec<E::Output>, AggregateError>, Option<TraceOutput>) {
    let (limit, payload_any, mut acc, mut errors, mut guard): (usize, AnyArc, _, _, _) =
      (concurrency.max(1), Arc::clone(&payload) as AnyArc, TraceAcc::new::<TRACED>(E::NAME, self, scope), Vec::new(), OnceGuard(self, Vec::new()));
    let mut ordered: Vec<Option<E::Output>> = Vec::new();
    if let Some(entries) = entries {
      type CollectDone<O> = (usize, Result<Option<O>, String>, Option<(ListenerTrace, IdPath)>);
      let mut futs = futures_util::stream::FuturesUnordered::new();
      let record_done = |acc: &mut TraceAcc, ordered: &mut Vec<Option<E::Output>>, errors: &mut Vec<String>, (slot, res, tr): CollectDone<E::Output>| {
        match res {
          Ok(Some(v)) => ordered[slot] = Some(v),
          Ok(None) => {}
          Err(e) => errors.push(e),
        }
        if let Some((tr, fp)) = tr {
          acc.push_called(tr, fp);
        }
      };
      for h in entries.iter() {
        while limit > 1 && futs.len() >= limit {
          if let Some(done) = futs.next().await {
            record_done(&mut acc, &mut ordered, &mut errors, done);
          }
        }
        if !acc.prepare_entry::<TRACED, true, E>(h, payload.as_ref(), &mut guard.1, EventListenerKind::Async, None, &mut errors) {
          continue;
        }
        let slot = ordered.len();
        ordered.push(None);
        if limit <= 1 {
          let t = acc.enter::<TRACED>(h);
          let res = Self::dispatch_async_collect::<E>(h, Arc::clone(&payload), Arc::clone(&payload_any)).await;
          let err = res.as_ref().err().map(ToString::to_string);
          acc.exit::<TRACED>(h, t, false, err.clone());
          match res {
            Ok(Some(v)) => ordered[slot] = Some(v),
            Ok(None) => {}
            Err(e) => errors.push(e.to_string()),
          }
        } else {
          let (h, pr, pa, obs) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any), acc.observer.clone());
          futs.push(async move {
            let span = TRACED.then(|| TraceSpan::start(&obs, &h, E::NAME));
            let res = Self::dispatch_async_collect::<E>(&h, pr, pa).await.map_err(|e| e.to_string());
            let err = res.as_ref().err().cloned();
            (slot, res, span.and_then(|s| s.finish(false, err)).map(|tr| (tr, h.clone_fiber_path())))
          });
        }
      }
      while let Some(done) = futs.next().await {
        record_done(&mut acc, &mut ordered, &mut errors, done);
      }
    }
    drop(guard);
    let outputs: Vec<E::Output> = ordered.into_iter().flatten().collect();
    (finish_agg(E::NAME, outputs, errors), acc.finish())
  }
  #[cold]
  fn emit_mut_async_slow<'a, E: EventKey<Mode = MutAsyncMode>>(&'a self, ctx: &'a Context, payload: E::Payload) -> BoxFuture<'a, Result<(E::Payload, bool), CoreError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed_for(const { hash_str_const(E::NAME) }, E::NAME, true));
      if self.is_traced() {
        self.finish_traced_opt(scope, ctx.fiber().ancestor_ids(), self.run_mut_async_entries::<true, E>(e.as_deref(), scope, payload).await)
      } else {
        self.run_mut_async_entries::<false, E>(e.as_deref(), scope, payload).await.0
      }
    })
  }
  #[cold]
  fn emit_async_slow<'a, E: EventKey<Mode = AsyncMode>>(&'a self, ctx: &'a Context, payload: Arc<E::Payload>, concurrency: usize) -> BoxFuture<'a, Result<(), AggregateError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME));
      if self.is_traced() {
        self.finish_traced_opt(scope, ctx.fiber().ancestor_ids(), self.run_async_entries::<true, E>(e.as_deref(), scope, payload, concurrency).await)
      } else {
        self.run_async_entries::<false, E>(e.as_deref(), scope, payload, concurrency).await.0
      }
    })
  }
}

macro_rules! impl_ctx_inspect {
  (root: $(($m:ident ($($arg:ident: $ty:ty),*) -> $ret:ty, |$s:ident| $body:expr)),+ $(,)?) => {
    $(pub fn $m(&self, $($arg: $ty),*) -> $ret { let $s = self; $body })+
  };
  (scoped: $(($all:ident, $scoped:ident, ($($arg:ident: $ty:ty),*) -> $ret:ty, |$s:ident| $body:expr)),+ $(,)?) => {
    $(
      pub fn $all(&self, $($arg: $ty),*) -> $ret { let $s = self; $body }
      pub fn $scoped(&self, $($arg: $ty),*) -> $ret { self.$all($($arg),*) }
    )+
  };
  (of_name: $(($m:ident => $target:ident -> $ret:ty)),+ $(,)?) => {
    $(pub fn $m<E: EventKey>(&self) -> $ret { self.$target(E::NAME) })+
  };
  (of_some: $(($m:ident => $target:ident -> $ret:ty)),+ $(,)?) => {
    $(pub fn $m<E: EventKey>(&self) -> $ret { self.$target(Some(E::NAME)) })+
  };
}
impl RootHandle {
  impl_ctx_inspect!(root:
    (trace_events() -> EventTraceSession, |s| s.ctx.inner.root.events.start_trace_session(s.ctx.inner.scope.clone())),
    (has_any_hooks() -> bool, |s| s.ctx.inner.root.events.live_hooks.load(Ordering::Acquire) > 0),
    (has_hooks(name: &str) -> bool, |s| s.ctx.inner.root.events.has_any_for_hashed(hash_str_const(name), name, None, false)),
    (listener_count(name: &str) -> usize, |s| s.ctx.inner.root.events.count_hashed(hash_str_const(name), name, None)),
    (event_names() -> Vec<String>, |s| s.ctx.inner.root.events.event_names(None)),
    (listeners(name: &str) -> Vec<ListenerInfo>, |s| s.ctx.inner.root.events.listeners(name, &s.ctx.inner.scope, false)),
    (all_listeners() -> Vec<ListenerInfo>, |s| s.ctx.inner.root.events.all_live_listeners(None, &s.ctx.inner.scope, false, true, None)),
    (remove_all_listeners(name: Option<&str>) -> usize, |s| s.ctx.inner.root.events.remove_all_listeners(name, &s.ctx.inner.scope, false, None)),
  );
  impl_ctx_inspect!(of_name:
    (has_hooks_of => has_hooks -> bool),
    (listener_count_of => listener_count -> usize),
    (listeners_of => listeners -> Vec<ListenerInfo>),
  );
  impl_ctx_inspect!(of_some:
    (remove_all_listeners_of => remove_all_listeners -> usize),
  );
  impl_ctx_fwd!(sync:
    set_max_listeners_hook[F: Fn(&MaxListenersWarning) + Send + Sync + 'static](hook: F) -> () => |s| s.ctx.inner.root.events.max_listeners_hook.store(Some(Arc::new(Box::new(hook))));
    clear_max_listeners_hook() -> () => |s| s.ctx.inner.root.events.max_listeners_hook.store(None);
    set_event_trace_limit(limit: usize) -> () => |s| { let mut st = lock(&s.ctx.inner.root.events.trace_state); st.max_dispatches = limit; st.trim_to(limit); };
    clear_event_trace() -> () => |s| { let mut st = lock(&s.ctx.inner.root.events.trace_state); if st.sessions == 0 { st.reset_buf(); } else { st.manual_start_seq = st.next_seq(); } };
    set_max_listeners(max: usize) -> () => |s| { let b = &s.ctx.inner.root.events; if b.max_listeners.swap(max, Ordering::Relaxed) != max { b.max_listeners_gen.fetch_add(1, Ordering::Relaxed); } };
    set_event_tracing(enabled: bool) -> () => |s| s.ctx.inner.root.events.set_tracing(enabled);
    set_event_listener_observer[O: EventListenerObserver](observer: O) -> () => |s| s.ctx.inner.root.events.set_listener_observer(Some(Arc::new(Box::new(observer))));
    clear_event_listener_observer() -> () => |s| s.ctx.inner.root.events.set_listener_observer(None);
  );
}
impl Context {
  impl_ctx_inspect!(scoped:
    (has_hooks, has_hooks_in_scope, (name: &str) -> bool, |s| s.inner.root.events.has_any_for_hashed(hash_str_const(name), name, Some(&s.inner.scope), false)),
    (listener_count, listener_count_in_scope, (name: &str) -> usize, |s| s.inner.root.events.count_hashed(hash_str_const(name), name, Some(&s.inner.scope))),
    (event_names, event_names_in_scope, () -> Vec<String>, |s| s.inner.root.events.event_names(Some(&s.inner.scope))),
    (listeners, listeners_in_scope, (name: &str) -> Vec<ListenerInfo>, |s| s.inner.root.events.listeners(name, &s.inner.scope, true)),
    (all_listeners, all_listeners_in_scope, () -> Vec<ListenerInfo>, |s| s.inner.root.events.all_live_listeners(None, &s.inner.scope, true, true, None)),
    (remove_all_listeners, remove_all_listeners_in_scope, (name: Option<&str>) -> usize, |s| {
      let caller = (!s.inner.is_root_admin).then(|| s.fiber().ancestor_ids());
      s.inner.root.events.remove_all_listeners(name, &s.inner.scope, true, caller)
    }),
  );
  impl_ctx_inspect!(of_name:
    (has_hooks_of => has_hooks -> bool),
    (has_hooks_in_scope_of => has_hooks_in_scope -> bool),
    (listener_count_of => listener_count -> usize),
    (listener_count_in_scope_of => listener_count_in_scope -> usize),
    (listeners_of => listeners -> Vec<ListenerInfo>),
    (listeners_in_scope_of => listeners_in_scope -> Vec<ListenerInfo>),
  );
  impl_ctx_inspect!(of_some:
    (remove_all_listeners_of => remove_all_listeners -> usize),
    (remove_all_listeners_in_scope_of => remove_all_listeners_in_scope -> usize),
  );
  impl_ctx_fwd!(sync:
    listener_priority(name: &str, handle: &Disposable) -> Option<i32> => |s| s.inner.root.events.listener_priority(name, handle);
    listener_priority_of[E: EventKey](handle: &Disposable) -> Option<i32> => |s| s.listener_priority(E::NAME, handle);
    event_trace_report() -> EventTraceReport => |s| s.inner.root.events.build_trace_report(None, &s.inner.scope, (!s.inner.is_root_admin).then(|| s.fiber().ancestor_ids()));
    has_any_hooks() -> bool => |s| s.inner.root.events.has_any_hooks_in_scope(&s.inner.scope);
    is_event_tracing_enabled() -> bool => |s| s.inner.root.events.trace_active.load(Ordering::Acquire);
    max_listeners() -> usize => |s| s.inner.root.events.max_listeners.load(Ordering::Relaxed);
    has_event_listener_observer() -> bool => |s| s.inner.root.events.observer_active.load(Ordering::Acquire);
    emit_traced[E: EventKey<Mode = SyncMode>](payload: &E::Payload) -> DispatchReport => |s| { let mut p = payload; s.record_if_tracing(s.inner.root.events.run_traced_sync_with::<E, _>(EventListenerKind::Sync, &s.inner.scope, &mut p, |p| *p, |h, p, _| EventBus::dispatch_sync::<E>(h, *p))) };
    emit_mut_traced[E: EventKey<Mode = MutSyncMode>](payload: &mut E::Payload) -> DispatchReport => |s| s.record_if_tracing(s.inner.root.events.run_traced_sync_with::<E, _>(EventListenerKind::MutSync, &s.inner.scope, payload, |p| p, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c)));
    stream_pattern(pattern: impl AsRef<str>, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => |s| { let wk = parse_wildcard_pattern(pattern.as_ref())?; EventStream::build(options, (!s.inner.is_root_admin).then_some(NON_ROOT_BLOCK_ASYNC_TIMEOUT), |tx, ev| s.reg_wild(wk, "AsyncWildcardEvent", false, HookHandler::StreamWildcard(ArcSwapOption::from_pointee(tx)), ev)) };
    stream_any(options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => |s| s.stream_pattern("**", options);
    stream_any_default() -> Result<EventStream<AsyncWildcardEvent>, CoreError> => |s| s.stream_any(EventStreamOptions::default());
    stream_pattern_default(pattern: impl AsRef<str>) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => |s| s.stream_pattern(pattern, EventStreamOptions::default());
    stream[E: EventKey<Mode = SyncMode>](options: EventStreamOptions) -> Result<EventStream<E::Payload>, CoreError> where [E::Payload: Clone, E::Output: Default] => |s| EventStream::build(options, None, |tx, ev| s.on::<E, _>(move |p| Ok((tx.send_sync(p.clone()), E::Output::default()).1), ev));
    stream_async[E: EventKey<Mode = AsyncMode>](options: EventStreamOptions) -> Result<EventStream<Arc<E::Payload>>, CoreError> where [E::Output: Default] => |s| EventStream::build(options, (!s.inner.is_root_admin).then_some(NON_ROOT_BLOCK_ASYNC_TIMEOUT), |tx, ev| s.on_async::<E, _, _>(move |p| tx.send_async(p).map(|r| r.map(|()| E::Output::default())), ev));
    stream_default[E: EventKey<Mode = SyncMode>]() -> Result<EventStream<E::Payload>, CoreError> where [E::Payload: Clone, E::Output: Default] => |s| s.stream::<E>(EventStreamOptions::default());
    stream_async_default[E: EventKey<Mode = AsyncMode>]() -> Result<EventStream<Arc<E::Payload>>, CoreError> where [E::Output: Default] => |s| s.stream_async::<E>(EventStreamOptions::default());
    wait_for[E: EventKey<Mode = SyncMode>](o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| wait_with(signal, |tx| s.once::<E, _>(move |p| Ok((_ = lock(&tx).take().map(|tx| tx.send(p.clone())), E::Output::default()).1), o));
    wait_for_async[E: EventKey<Mode = AsyncMode>](o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| wait_with(signal, |tx| s.once_async::<E, _, _>(move |p| ready(Ok((_ = lock(&tx).take().map(|tx| tx.send(p)), E::Output::default()).1)), o));
    wait_for_when[E: EventKey<Mode = SyncMode>, P: Fn(&E::Payload) -> bool + Send + Sync + 'static](predicate: P, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| wait_when(E::NAME, predicate, signal, |st| s.on::<E, _>(move |p| st.handle(p, |p| *p, Clone::clone).map(|()| E::Output::default()), o));
    wait_for_async_when[E: EventKey<Mode = AsyncMode>, P: Fn(&E::Payload) -> bool + Send + Sync + 'static](predicate: P, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| wait_when(E::NAME, predicate, signal, |st| s.on_async::<E, _, _>(move |p| ready(st.handle(p, |p| p.as_ref(), |p| p).map(|()| E::Output::default())), o));
    wait_for_default[E: EventKey<Mode = SyncMode>]() -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| s.wait_for::<E>(EventOptions::default(), None);
    wait_for_async_default[E: EventKey<Mode = AsyncMode>]() -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| s.wait_for_async::<E>(EventOptions::default(), None);
    on_error[F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static](l: F) -> Result<Disposable, CoreError> => |s| s.on_default::<ErrorEvent, F>(l);
    bail_traced[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) => |s| { let (r, rep) = s.bail_inner::<true, E, R>(payload); (r, s.finish_traced_report(E::NAME, rep)) };
    emitter() -> EventEmitter => |s| EventEmitter { ctx: s.clone() };
    event_trace_limit() -> usize => |s| lock(&s.inner.root.events.trace_state).max_dispatches;
    emit_with[E: EventKey<Mode = SyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => |s| if s.has_lazy::<E>(true) { s.emit::<E>(&make_payload()) } else { Ok(()) };
    emit_mut_with[E: EventKey<Mode = MutSyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> => |s| if !s.has_lazy::<E>(true) { Ok(None) } else { let mut p = make_payload(); s.emit_mut::<E>(&mut p).map(|st| Some((p, st))) };
    bail[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: &E::Payload) -> Result<Option<R>, CoreError> => |s| if s.inner.root.events.is_traced() { let (r, rep) = s.bail_inner::<true, E, R>(payload); (_ = s.finish_traced_report(E::NAME, rep), r).1 } else { s.bail_inner::<false, E, R>(payload).0 };
  );
  impl_ctx_fwd!(async:
    bail_async_traced[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: Arc<E::Payload>) -> (Result<Option<R>, CoreError>, DispatchReport) => |s| { let (r, rep) = s.bail_async_inner::<true, E, R>(payload).await; (r, s.finish_traced_report(E::NAME, rep)) };
    emit_async_traced[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>) -> DispatchReport => |s| s.emit_async_parallel_traced::<E>(payload, 1).await;
    bail_async[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> => |s| if s.inner.root.events.is_traced() { let (r, rep) = s.bail_async_inner::<true, E, R>(payload).await; (_ = s.finish_traced_report(E::NAME, rep), r).1 } else { s.bail_async_inner::<false, E, R>(payload).await.0 };
    emit_mut_async_with[E: EventKey<Mode = MutAsyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> => |s| if s.has_lazy::<E>(true) { s.emit_mut_async::<E>(make_payload()).await.map(Some) } else { Ok(None) };
    emit_async_with[E: EventKey<Mode = AsyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => |s| if s.has_lazy::<E>(false) { s.emit_async::<E>(Arc::new(make_payload())).await } else { Ok(()) };
    emit_async_parallel_with[E: EventKey<Mode = AsyncMode>](make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError> => |s| if s.has_lazy::<E>(false) { s.emit_async_parallel::<E>(Arc::new(make_payload()), concurrency).await } else { Ok(()) };
    cascade_async_traced[E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static](payload: Arc<E::Payload>, inner: F) -> (Result<E::Output, CoreError>, DispatchReport) => |s| { let (res, rep) = s.cascade_async_slow::<true, E, F>(None, payload, inner).await; (res, s.finish_traced_report(E::NAME, rep)) };
    emit_async_parallel_traced[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport => |s| { let (b, e) = (&s.inner.root.events, s.inner.root.events.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME)); s.finish_traced_report(E::NAME, b.run_async_entries::<true, E>(e.as_deref(), &s.inner.scope, payload, concurrency).await.1) };
    emit_mut_async_traced[E: EventKey<Mode = MutAsyncMode>](payload: E::Payload) -> (Option<E::Payload>, DispatchReport) => |s| { let (b, e) = (&s.inner.root.events, s.inner.root.events.merged_entries_hashed_for(const { hash_str_const(E::NAME) }, E::NAME, true)); let (r, rep) = b.run_mut_async_entries::<true, E>(e.as_deref(), &s.inner.scope, payload).await; (r.ok().map(|(p, _)| p), s.finish_traced_report(E::NAME, rep)) };
    emit_async_parallel[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> => |s| if concurrency <= 1 { EventBus::emit_async_seq::<E>(s, payload).await } else { s.inner.root.events.emit_async_slow::<E>(s, payload, concurrency).await };
  );
  pub fn subscribe<S: EventSubscriber>(&self, subscriber: S) -> Result<Disposable, CoreError> {
    self.effect(
      move || {
        let mut reg = EventSubscriptions { ctx: self, handles: Vec::new(), defaults: None };
        subscriber.subscribe(&mut reg)?;
        Ok(EffectOutput::children(std::mem::take(&mut reg.handles)))
      },
      Some("subscribe"),
    )
  }
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let bus = &self.inner.root.events;
    let shard = &bus.shards[const { EventBus::shard_idx(hash_str_const(E::NAME)) }];
    let scope = &self.inner.scope;
    let mut args = Some((payload, inner));
    let built = bus.try_fast_snap(shard, E::NAME, TRACE_ACTIVE_BIT, (), |snap, ()| {
      let fast = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()).ok_or(())?;
      let (payload, inner) = args.take().ok_or(())?;
      match fast {
        FastSlice::One(f) => {
          if !EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch(), 0, payload.as_ref()) {
            args = Some((payload, inner));
            return Ok(None);
          }
          let (inner_slot, called) = (Mutex::new(Some(inner)), new_cascade_called(1));
          let next: AsyncNext<E::Output> = Arc::new(move || cascade_mark_dup(&called, 1, E::NAME).unwrap_or_else(|| cascade_invoke_inner(E::NAME, lock(&inner_slot).take())));
          Ok(Some(f(payload, next)))
        }
        FastSlice::Many(slice) => {
          let all_unscoped = snap.all_unscoped();
          let called = new_cascade_called(slice.len());
          let state = Arc::new(FastCascadeState {
            slice: Arc::clone(slice),
            snap: Arc::clone(snap),
            payload,
            scope: (!all_unscoped).then(|| scope.clone()),
            name: E::NAME,
            inner: Mutex::new(Some(inner)),
            called,
          });
          Ok(Some(fast_cascade_step(&state, 0)))
        }
      }
    });
    match built {
      Ok(Some(Some(fut))) => catch_future_panic(E::NAME, fut).await,
      Ok(_) => match args {
        Some((_, inner)) => catch_async_res(E::NAME, inner).await,
        None => unreachable!(),
      },
      Err(()) => {
        let (payload, inner) = args.unwrap();
        if bus.is_traced() {
          return self.cascade_async_traced::<E, F>(payload, inner).await.0;
        }
        let Some(snap) = shard.load_topic_snap(E::NAME) else {
          return catch_async_res(E::NAME, inner).await;
        };
        self.cascade_async_slow::<false, E, F>(Some(snap), payload, inner).await.0
      }
    }
  }
  fn has_lazy<E: EventKey>(&self, sync_only: bool) -> bool {
    let (bus, nh) = (&self.inner.root.events, const { hash_str_const(E::NAME) });
    let has = bus.has_any_for_hashed(nh, E::NAME, Some(&self.inner.scope), sync_only);
    (!has && bus.trace_active.load(Ordering::Acquire)).then(|| bus.record_skipped_trace(nh, E::NAME, &self.inner.scope, self.fiber().ancestor_ids(), sync_only));
    has
  }
  fn finish_traced_report(&self, name: &str, rep: Option<TraceOutput>) -> DispatchReport {
    self.record_if_tracing(rep.unwrap_or_else(|| (DispatchReport::empty(name), Vec::new(), Vec::new())))
  }
  fn record_if_tracing(&self, trace: TraceOutput) -> DispatchReport {
    let tracing = self.inner.root.events.trace_active.load(Ordering::Acquire);
    let ret = if !self.inner.is_root_admin {
      EventBus::filter_dispatch_report(&trace.0, &trace.1, &trace.2, self.fiber().ancestor_ids())
    } else if tracing {
      trace.0.clone()
    } else {
      return trace.0;
    };
    tracing.then(|| self.inner.root.events.record_trace(&self.inner.scope, self.fiber().ancestor_ids(), trace));
    ret
  }
  impl_ctx_fwd!(priv:
    reg_typed[E: EventKey, T: Clone + Send + Sync + 'static](kind: EventListenerKind, typed: T, bail: Option<AnyBox>, options: EventOptions, once: bool) -> Result<Disposable, CoreError> => |s| {
      let handler = HookHandler::Typed { kind, typed: Box::new(typed), pack: pack_fast_slice::<T>, bail };
      s.register_entry(RegisterEntrySpec { effect_label: EffectLabel::Borrowed(E::NAME), target: Ok((const { hash_str_const(E::NAME) }, E::NAME)), payload_ty: TypeId::of::<E::Payload>(), payload_name: type_name::<E::Payload>(), output_name: type_name::<E::Output>(), once, handler, options })
    };
    reg_wild(wk: WildcardKey, payload_name: &'static str, once: bool, handler: HookHandler, options: EventOptions) -> Result<Disposable, CoreError> => |s| s.register_entry(RegisterEntrySpec { effect_label: wk.effect_label(), target: Err(wk), payload_ty: TypeId::of::<()>(), payload_name, output_name: "()", once, handler, options });
    reg_sync_mut[E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedMutSyncEmit<E::Payload>>(EventListenerKind::MutSync, Arc::new(move |p, c| Context::err_to_msg(l(p, c))), None, o, once);
    reg_async_mut[E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedAsyncMut<E::Payload>>(EventListenerKind::MutAsync, Arc::new(move |p, c, cx| poll_async_map(E::NAME, cx, || l(p, c), std::convert::identity)), None, o, once);
    reg_cascade[E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedAsyncCascade<E::Payload, E::Output>>(EventListenerKind::Cascade, Arc::new(move |p, n| catch_sync(E::NAME, || Ok(l(p, n))).unwrap_or_else(|e| Box::pin(ready(Err(e))))), None, o, once);
    reg_wildcard[F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static](wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_wild(wk, "WildcardEvent", once, HookHandler::Wildcard(ArcSwapOption::from_pointee(Box::new(move |ev: &WildcardEvent<'_>| catch_sync(ev.name, || l(ev))) as WildcardFn)), o);
    reg_wildcard_async[F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static](wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_wild(wk, "AsyncWildcardEvent", once, HookHandler::AsyncWildcard(ArcSwapOption::from_pointee(Box::new(move |ev: AsyncWildcardEvent| catch_async_call(ev.name, || l(ev))) as AsyncWildcardFn)), o);
  );
  #[inline(always)]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_sync::<E>(self, payload).map(|_| ()).map_err(|e| *e)
  }
  pub fn emit_collect<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<Vec<E::Output>, AggregateError> {
    let (bus, scope) = (&self.inner.root.events, &self.inner.scope);
    let entries = bus.load_sync_entries::<E>();
    if bus.is_traced() {
      bus.finish_traced_opt(scope, self.fiber().ancestor_ids(), bus.run_sync_collect::<true, E>(entries.as_deref(), scope, payload))
    } else {
      bus.run_sync_collect::<false, E>(entries.as_deref(), scope, payload).0
    }
  }
  pub async fn serial_collect<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<Vec<E::Output>, AggregateError> {
    self.parallel_collect::<E>(payload, 1).await
  }
  pub async fn parallel_collect<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<Vec<E::Output>, AggregateError> {
    let (bus, scope) = (&self.inner.root.events, &self.inner.scope);
    let entries = bus.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
    if bus.is_traced() {
      bus.finish_traced_opt(scope, self.fiber().ancestor_ids(), bus.run_async_collect::<true, E>(entries.as_deref(), scope, payload, concurrency).await)
    } else {
      bus.run_async_collect::<false, E>(entries.as_deref(), scope, payload, concurrency).await.0
    }
  }
  #[inline(always)]
  pub fn emit_mut<E: EventKey<Mode = MutSyncMode>>(&self, mut payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.inner.root.events.emit_sync_core::<E, MutSyncModeDispatch>(self, &mut payload).map(|v| v != 0).map_err(|e| *e)
  }
  #[inline(always)]
  pub fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + Send + '_ {
    EventBus::emit_async_seq::<E>(self, payload)
  }
  #[inline(always)]
  pub fn emit_mut_async<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + Send + '_ {
    EventBus::emit_mut_async_in_scope::<E>(self, payload)
  }
  pub fn report_error(&self, err: CoreError) {
    let (fiber, err) = (self.fiber(), err.with_fiber(&self.fiber().name()));
    let extra = match self.has_hooks_of::<ErrorEvent>().then(|| self.inner.root.events.emit_sync::<ErrorEvent>(self, &FiberErrorReport::new(self, err.clone()))) {
      Some(Ok(n)) if n > 0 => return,
      Some(Err(le)) => format!(" (on_error listener failed: {le})"),
      _ => String::new(),
    };
    eprintln!("[cordis] error in {} (fiber #{}): {err}{extra}", fiber.name(), fiber.id());
  }
  #[cold]
  #[inline(never)]
  fn box_err_msg(e: CoreError) -> Box<ErrMsg> {
    Box::new(e.to_string())
  }
  #[inline(always)]
  fn err_to_msg<T>(res: Result<T, CoreError>) -> Option<Box<ErrMsg>> {
    res.err().map(Self::box_err_msg)
  }
  fn reg_sync<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> {
    let (typed, bail): (TypedSyncEmit<E::Payload>, Option<AnyBox>) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      (Arc::new(move |p: &E::Payload| Context::err_to_msg(l(p))), None)
    } else {
      let l = Arc::new(l);
      let b = Arc::clone(&l);
      (Arc::new(move |p: &E::Payload| Context::err_to_msg(l(p))), Some(Box::new(Arc::new(move |p: &E::Payload| b(p)) as TypedSync<E::Payload, E::Output>) as AnyBox))
    };
    self.reg_typed::<E, _>(EventListenerKind::Sync, typed, bail, o, once)
  }
  fn reg_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let (typed, bail): (TypedAsyncEmit<E::Payload>, Option<AnyBox>) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      (Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_map(E::NAME, cx, || l(p), |_| ())), None)
    } else {
      let a = Arc::new(l);
      let le = Arc::clone(&a);
      (
        Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_map(E::NAME, cx, || le(p), |_| ())),
        Some(Box::new(Arc::new(move |p| catch_async_call(E::NAME, || a(p))) as TypedAsync<E::Payload, E::Output>)),
      )
    };
    self.reg_typed::<E, _>(EventListenerKind::Async, typed, bail, o, once)
  }
  fn run_bail_sync_entries<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, entries: &[Arc<HookEntry>], payload: &E::Payload,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    let bus = &self.inner.root.events;
    let (mut acc, mut guard, mut out, mut prior_err) = (TraceAcc::new::<TRACED>(E::NAME, bus, &self.inner.scope), OnceGuard(bus, Vec::new()), Ok(None), false);
    for h in entries.iter() {
      if let Some((f, t)) = acc.bail_prepare::<TRACED, E, TypedSync<E::Payload, Option<R>>, R>(h, payload, &mut guard.1, EventListenerKind::Sync, &mut out, &mut prior_err) {
        if let Some(early) = acc.bail_step::<TRACED, R>(h, t, catch_sync(E::NAME, || f(payload)), &mut out, &mut prior_err) {
          return (early, None);
        }
      } else if !TRACED && prior_err {
        break;
      }
    }
    drop(guard);
    (out, acc.finish())
  }
  fn bail_inner<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    let bus = &self.inner.root.events;
    let shard = &bus.shards[const { EventBus::shard_idx(hash_str_const(E::NAME)) }];
    if !TRACED && let Ok(opt) = bus.try_fast_snap(shard, E::NAME, TRACE_ACTIVE_BIT, (), |snap, ()| Ok(self.run_bail_sync_entries::<false, E, R>(&snap.entries, payload).0)) {
      return (opt.unwrap_or(Ok(None)), None);
    }
    shard.load_topic_snap(E::NAME).map_or((Ok(None), None), |s| self.run_bail_sync_entries::<TRACED, E, R>(&s.entries, payload))
  }
  async fn bail_async_inner<const TRACED: bool, E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, payload: Arc<E::Payload>,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    let bus = &self.inner.root.events;
    let Some(s) = bus.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME) else {
      return (Ok(None), None);
    };
    let (mut acc, mut guard, mut out, mut prior_err) = (TraceAcc::new::<TRACED>(E::NAME, bus, &self.inner.scope), OnceGuard(bus, Vec::new()), Ok(None), false);
    let mut payload = Some(payload);
    let last_idx = s.entries.len().saturating_sub(1);
    for (idx, h) in s.entries.iter().enumerate() {
      let p_ref = payload.as_deref().unwrap();
      if let Some((f, t)) = acc.bail_prepare::<TRACED, E, TypedAsync<E::Payload, Option<R>>, R>(h, p_ref, &mut guard.1, EventListenerKind::Async, &mut out, &mut prior_err) {
        let p_arg = if idx == last_idx { payload.take().unwrap() } else { Arc::clone(payload.as_ref().unwrap()) };
        if let Some(early) = acc.bail_step::<TRACED, R>(h, t, f(p_arg).await, &mut out, &mut prior_err) {
          out = early;
          break;
        }
      } else if !TRACED && prior_err {
        break;
      }
    }
    drop(guard);
    (out, acc.finish())
  }
  #[cold]
  fn cascade_async_slow<'a, const TRACED: bool, E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &'a self, preloaded: Option<Arc<HookSnap>>, payload: Arc<E::Payload>, inner: F,
  ) -> TracedCascadeFuture<'a, E::Output> {
    Box::pin(async move {
      let (bus, scope) = (Arc::clone(&self.inner.root.events), &self.inner.scope);
      let mut acc = TraceAcc::new::<TRACED>(E::NAME, &bus, scope);
      let Some(snap) = preloaded.or_else(|| bus.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME)) else {
        return (catch_async_res(E::NAME, inner).await, acc.finish());
      };
      let mut layers: Vec<TracedCascadeLayer<E::Payload, E::Output>> = Vec::with_capacity(snap.entries.len());
      for (idx, h) in snap.entries.iter().enumerate() {
        if h.check_eligible_for(scope, payload.as_ref()).is_err() {
          TRACED.then(|| layers.push((idx, Arc::clone(h), None)));
        } else if let Some(f) = h.handler.downcast::<TypedAsyncCascade<E::Payload, E::Output>>(EventListenerKind::Cascade, false).cloned() {
          layers.push((idx, Arc::clone(h), Some(f)));
        } else {
          let err = mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output");
          acc.record_mismatch::<TRACED>(h, err.to_string());
          if TRACED {
            snap.entries.iter().enumerate().filter(|&(i, _)| i != idx).for_each(|(_, e)| _ = acc.check_skip::<true, _>(e, payload.as_ref(), Some(SkipReason::PriorError)));
          }
          return (Err(err), acc.finish());
        }
      }
      if !TRACED && layers.is_empty() {
        return (catch_async_res(E::NAME, inner).await, None);
      }
      let layers_arc: Arc<[TracedCascadeLayer<E::Payload, E::Output>]> = Arc::from(layers);
      let (layers_tail, scope_cb, payload_tail) = (Arc::clone(&layers_arc), scope.clone(), Arc::clone(&payload));
      let fired = snap.entries.iter().any(|h| h.capped).then(|| Arc::new(Mutex::new(Vec::<Arc<HookEntry>>::new())));
      let _cleanup = fired.as_ref().map(|f| {
        let (fired_drop, bus_drop) = (Arc::clone(f), Arc::clone(&bus));
        crate::utils::DropGuard(Some(move || _ = OnceGuard(&bus_drop, std::mem::take(&mut *lock(&fired_drop)))))
      });
      let trace_st = TRACED.then(|| (Arc::new(Mutex::new((Vec::with_capacity(layers_arc.len()), Vec::new(), 0usize, None::<u64>, false))), acc.observer.clone()));
      let (fired_cb, bus_cb, trace_cb) = (fired, Arc::clone(&bus), trace_st.clone());
      let fut = run_cascade(
        layers_arc,
        E::NAME,
        move |(idx, e, f_opt), make_next| {
          if let Some((st, _)) = &trace_cb {
            let mut s = lock(st);
            s.2 = s.2.max(*idx + 1);
          }
          let claimed = match (e.capped, &fired_cb) {
            (true, Some(fired_mu)) => e.claim_traced(&bus_cb, &mut lock(fired_mu), &scope_cb, payload.as_ref()),
            _ => e.check_eligible_for(&scope_cb, payload.as_ref()),
          };
          match (claimed, f_opt) {
            (Ok(()), Some(f)) => Some(match &trace_cb {
              None => f(Arc::clone(&payload), make_next()),
              Some((st, obs)) => {
                let (next_called, raw_next, slot_idx) = (Arc::new(AtomicBool::new(false)), make_next(), {
                  let mut s = lock(st);
                  (s.0.push((Arc::clone(e), None)), s.0.len() - 1).1
                });
                let nf = Arc::clone(&next_called);
                let tracked: AsyncNext<E::Output> = Arc::new(move || {
                  let (nf, rn) = (Arc::clone(&nf), Arc::clone(&raw_next));
                  Box::pin(async move { (nf.store(true, Ordering::Release), rn().await).1 })
                });
                let (span, fut, e, st_fut) = (TraceSpan::start(obs, e, E::NAME), f(Arc::clone(&payload), tracked), Arc::clone(e), Arc::clone(st));
                Box::pin(async move {
                  let res = match AssertUnwindSafe(fut).catch_unwind().await {
                    Ok(res) => res,
                    Err(p) => {
                      let msg = p.downcast_ref::<&str>().copied().or_else(|| p.downcast_ref::<String>().map(String::as_str)).unwrap_or("non-string panic payload").to_owned();
                      let err_str = CoreError::from_panic(Box::new(msg), E::NAME).to_string();
                      let mut s = lock(&st_fut);
                      (s.4, s.0[slot_idx].1) = (true, span.finish(false, Some(err_str)));
                      drop(s);
                      std::panic::resume_unwind(p);
                    }
                  };
                  let (stopped, mut s) = (!next_called.load(Ordering::Acquire) && res.is_ok(), lock(&st_fut));
                  ((stopped && s.3.is_none()).then(|| s.3 = Some(e.id)), s.4 |= res.is_err(), s.0[slot_idx].1 = span.finish(stopped, res.as_ref().err().map(ToString::to_string)), res).3
                })
              }
            }),
            (res, _) => (trace_cb.as_ref().map(|(st, _)| lock(st).1.push((e.to_skipped(E::NAME, res.err().unwrap_or(SkipReason::OutOfScope)), e.clone_fiber_path()))), None).1,
          }
        },
        inner,
      );
      let res = catch_future_panic(E::NAME, fut).await;
      let rep = trace_st.and_then(|(st, _)| {
        let mut s = lock(&st);
        let reason = if s.4 || res.is_err() { SkipReason::PriorError } else { SkipReason::PropagationStopped };
        layers_tail[s.2..].iter().for_each(|(_, e, _)| _ = acc.check_skip::<TRACED, _>(e, payload_tail.as_ref(), Some(reason)));
        let panic_err = res.as_ref().err().map(ToString::to_string);
        std::mem::take(&mut s.0).into_iter().for_each(|(e, tr)| acc.push_called(tr.unwrap_or_else(|| e.to_trace(E::NAME, Duration::ZERO, false, panic_err.clone())), e.clone_fiber_path()));
        std::mem::take(&mut s.1).into_iter().for_each(|(sk, fp)| acc.push_skipped(sk, fp));
        acc.stopped_by = s.3;
        acc.finish()
      });
      (res, rep)
    })
  }
  fn register_entry(&self, spec: RegisterEntrySpec) -> Result<Disposable, CoreError> {
    let RegisterEntrySpec { effect_label, target, payload_ty, payload_name, output_name, once, handler, options } = spec;
    if options.global && !self.inner.is_root_admin {
      return Err(CoreError::custom("global event listener registration requires a root context"));
    }
    let effective_max = if once { Some(options.max_calls.map_or(1, |n| n.min(1))) } else { options.max_calls };
    if effective_max == Some(0) || options.signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      drop(handler);
      let disp = self.effect(|| Ok(EffectOutput::None), Some(&effect_label))?;
      return (_ = disp.dispose_sync(), Ok(disp)).1;
    }
    let (bus, fiber, priority, wild_bits) = (&self.inner.root.events, self.fiber(), options.priority, handler.wild_bits());
    let entry = Arc::new(HookEntry {
      state: AtomicUsize::new(effective_max.map_or(STATE_UNBOUNDED, |n| n.min(STATE_UNBOUNDED - 1))),
      chain_key: AtomicU64::new(Key::NONE_RAW),
      id: NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed),
      slot: OnceLock::new(),
      disposable: OnceLock::new(),
      abort_sub: OnceLock::new(),
      scope: self.inner.scope.clone(),
      global: options.global,
      is_root: self.inner.is_root_admin,
      once: effective_max == Some(1),
      capped: effective_max.is_some(),
      priority,
      fiber_id: fiber.id(),
      fiber_path: (!fiber.is_root()).then(|| fiber.ancestor_ids().clone()),
      fiber_name: (!fiber.is_root()).then(|| fiber.name_arc()),
      label: options.label,
      payload_ty,
      payload_name,
      output_name,
      handler,
    });
    bus.delta_live(wild_bits, true);
    let disp = fiber.attach_event_hook(self, Arc::clone(bus), Arc::clone(&entry), effect_label).inspect_err(|_| {
      (entry.state.swap(STATE_DEAD, Ordering::SeqCst) != STATE_DEAD).then(|| bus.delta_live(wild_bits, false));
    })?;
    let disp_weak = Arc::downgrade(&disp.entry);
    _ = entry.disposable.set(Weak::clone(&disp_weak));
    if let Some(sig) = options.signal {
      let sub = sig.on_abort_scoped(move || _ = disp_weak.upgrade().map(|entry| Disposable { entry }.dispose_sync()));
      _ = entry.abort_sub.set(Box::new(Mutex::new(Some(sub))));
      (!entry.is_alive()).then(|| entry.abort_sub.get().map(|slot| lock(slot).take()));
    }
    if entry.is_alive() {
      let max = bus.max_listeners.load(Ordering::Relaxed);
      let max_guard = (max != 0).then(|| (max, bus.max_listeners_gen.load(Ordering::Relaxed)));
      match target {
        Ok((nh, name)) => _ = bus.shard_hashed(nh).insert(nh, name, priority, Arc::clone(&entry), options.prepend, max_guard).map(|c| bus.warn_max_listeners(name, c, max, fiber)),
        Err(wk) => {
          let pat = max_guard.map(|_| wk.as_str().to_owned());
          bus.wildcards.insert(wk, priority, Arc::clone(&entry), options.prepend, max_guard).zip(pat).into_iter().for_each(|(c, p)| bus.warn_max_listeners(&p, c, max, fiber));
        }
      }
      (!entry.is_alive()).then(|| bus.remove_entry(&entry));
    }
    Ok(disp)
  }
  impl_event_registrations!(ctx);
}

macro_rules! fwd_emitter {
  (scoped: $(($all:ident, $scoped:ident ($($arg:ident: $ty:ty),*) -> $ret:ty)),+ $(,)?) => {
    $(
      #[inline] pub fn $all(&self, $($arg: $ty),*) -> $ret { self.ctx.$all($($arg),*) }
      #[inline] pub fn $scoped(&self, $($arg: $ty),*) -> $ret { self.ctx.$scoped($($arg),*) }
    )+
  };
  (sync: $($m:ident $([$($gen:tt)*] => [$($tf:ident),*])? ($($arg:ident: $ty:ty),*) -> $ret:ty;)+) => {
    $(#[inline] pub fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret { self.ctx.$m $(::<$($tf),*>)? ($($arg),*) })+
  };
  (async: $($m:ident $([$($gen:tt)*] => [$($tf:ident),*])? ($($arg:ident: $ty:ty),*) -> $ret:ty;)+) => {
    $(pub async fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret { self.ctx.$m $(::<$($tf),*>)? ($($arg),*).await })+
  };
}
#[derive(Clone)]
pub struct EventEmitter {
  ctx: Context,
}
impl_debug! { EventEmitter: |s, f| f.debug_struct("EventEmitter").field("fiber_id", &s.ctx.fiber().id()).finish(); }
impl EventEmitter {
  pub fn with_child_scope(&self) -> Self {
    Self { ctx: self.ctx.with_child_scope() }
  }
  #[inline(always)]
  pub fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + Send + '_ {
    self.ctx.emit_async::<E>(payload)
  }
  #[inline(always)]
  pub fn emit_mut_async<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + Send + '_ {
    self.ctx.emit_mut_async::<E>(payload)
  }
  fwd_emitter!(scoped:
    (event_names, event_names_in_scope () -> Vec<String>),
    (all_listeners, all_listeners_in_scope () -> Vec<ListenerInfo>),
    (has_hooks, has_hooks_in_scope (name: &str) -> bool),
    (listener_count, listener_count_in_scope (name: &str) -> usize),
    (listeners, listeners_in_scope (name: &str) -> Vec<ListenerInfo>),
  );
  impl_ctx_inspect!(of_name:
    (has_hooks_of => has_hooks -> bool),
    (has_hooks_in_scope_of => has_hooks_in_scope -> bool),
    (listener_count_of => listener_count -> usize),
    (listener_count_in_scope_of => listener_count_in_scope -> usize),
    (listeners_of => listeners -> Vec<ListenerInfo>),
    (listeners_in_scope_of => listeners_in_scope -> Vec<ListenerInfo>),
  );
  fwd_emitter!(sync:
    has_any_hooks() -> bool;
    is_event_tracing_enabled() -> bool;
    event_trace_limit() -> usize;
    event_trace_report() -> EventTraceReport;
    has_event_listener_observer() -> bool;
    max_listeners() -> usize;
    listener_priority(name: &str, handle: &Disposable) -> Option<i32>;
    listener_priority_of[E: EventKey] => [E](handle: &Disposable) -> Option<i32>;
    report_error(err: CoreError) -> ();
    emit[E: EventKey<Mode = SyncMode>] => [E](payload: &E::Payload) -> Result<(), AggregateError>;
    emit_collect[E: EventKey<Mode = SyncMode>] => [E](payload: &E::Payload) -> Result<Vec<E::Output>, AggregateError>;
    emit_with[E: EventKey<Mode = SyncMode>] => [E](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError>;
    emit_mut[E: EventKey<Mode = MutSyncMode>] => [E](payload: &mut E::Payload) -> Result<bool, AggregateError>;
    emit_mut_with[E: EventKey<Mode = MutSyncMode>] => [E](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError>;
    emit_traced[E: EventKey<Mode = SyncMode>] => [E](payload: &E::Payload) -> DispatchReport;
    emit_mut_traced[E: EventKey<Mode = MutSyncMode>] => [E](payload: &mut E::Payload) -> DispatchReport;
    bail[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static] => [E, R](payload: &E::Payload) -> Result<Option<R>, CoreError>;
    bail_traced[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static] => [E, R](payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport);
  );
  fwd_emitter!(async:
    emit_mut_async_with[E: EventKey<Mode = MutAsyncMode>] => [E](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError>;
    emit_async_with[E: EventKey<Mode = AsyncMode>] => [E](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError>;
    emit_async_parallel[E: EventKey<Mode = AsyncMode>] => [E](payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError>;
    serial_collect[E: EventKey<Mode = AsyncMode>] => [E](payload: Arc<E::Payload>) -> Result<Vec<E::Output>, AggregateError>;
    parallel_collect[E: EventKey<Mode = AsyncMode>] => [E](payload: Arc<E::Payload>, concurrency: usize) -> Result<Vec<E::Output>, AggregateError>;
    emit_async_parallel_with[E: EventKey<Mode = AsyncMode>] => [E](make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError>;
    emit_async_traced[E: EventKey<Mode = AsyncMode>] => [E](payload: Arc<E::Payload>) -> DispatchReport;
    emit_async_parallel_traced[E: EventKey<Mode = AsyncMode>] => [E](payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport;
    emit_mut_async_traced[E: EventKey<Mode = MutAsyncMode>] => [E](payload: E::Payload) -> (Option<E::Payload>, DispatchReport);
    bail_async[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static] => [E, R](payload: Arc<E::Payload>) -> Result<Option<R>, CoreError>;
    bail_async_traced[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static] => [E, R](payload: Arc<E::Payload>) -> (Result<Option<R>, CoreError>, DispatchReport);
    cascade_async[E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static] => [E, F](
      payload: Arc<E::Payload>, inner: F
    ) -> Result<E::Output, CoreError>;
    cascade_async_traced[E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static] => [E, F](
      payload: Arc<E::Payload>, inner: F
    ) -> (Result<E::Output, CoreError>, DispatchReport);
  );
}

trait SyncDispatch<E: EventKey> {
  type Arg<'a>
  where
    E::Payload: 'a;
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut Self::Arg<'_>) -> Option<Result<usize, Box<AggregateError>>>;
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<usize, Box<AggregateError>>;
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut Self::Arg<'_>) -> Result<usize, Box<AggregateError>>;
}
struct SyncModeDispatch;
impl<E: EventKey<Mode = SyncMode>> SyncDispatch<E> for SyncModeDispatch {
  type Arg<'a> = &'a E::Payload;
  #[inline(always)]
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let fast = snap.fast.as_ref()?.downcast_ref::<FastSync<E::Payload>>()?;
    let payload = *arg;
    if snap.all_unscoped()
      && let FastSlice::One(f) = fast
      && shard.dispose_epoch.load(Ordering::Relaxed) == snap.dispose_epoch()
    {
      if TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>() && !snap.entries[0].allows_payload(payload) {
        return Some(Ok(0));
      }
      return Some(match std::panic::catch_unwind(AssertUnwindSafe(|| f(payload))) {
        Ok(None) => Ok(1),
        Ok(Some(err)) => Err(EventBus::make_agg_err(E::NAME, vec![*err])),
        Err(e) => Err(EventBus::make_agg_err(E::NAME, vec![CoreError::from_panic(e, E::NAME).to_string()])),
      });
    }
    let allows = |h: &HookEntry, _: &()| h.allows_payload(payload);
    let call = |f: &TypedSyncEmit<E::Payload>, _: &mut ()| f(payload);
    let ctx = FastDispatchCtx { name: E::NAME, snap, dispose_epoch: &shard.dispose_epoch, scope };
    Some(EventBus::run_fast_auto::<false, E::Payload, _, _>(ctx, fast.as_slice(), &mut (), allows, call, |_| false))
  }
  #[cold]
  #[inline(never)]
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    let mut n = 0usize;
    bus
      .run_sync_entries::<false, E, _>(
        Some(entries),
        EventListenerKind::Sync,
        scope,
        arg,
        |p| *p,
        |h, p, _| {
          n += 1;
          EventBus::dispatch_sync::<E>(h, *p)
        },
      )
      .0
      .map(|_| n)
      .map_err(Box::new)
  }
  #[cold]
  #[inline(never)]
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.finish_traced_sync(scope, emitter, bus.run_traced_sync_with::<E, _>(EventListenerKind::Sync, scope, arg, |p| *p, |h, p, _| EventBus::dispatch_sync::<E>(h, *p)), |r| r.called.len())
  }
}
struct MutSyncModeDispatch;
impl<E: EventKey<Mode = MutSyncMode>> SyncDispatch<E> for MutSyncModeDispatch {
  type Arg<'a> = &'a mut E::Payload;
  #[inline(always)]
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &mut E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let fast = snap.fast.as_ref()?.downcast_ref::<FastMutSync<E::Payload>>()?;
    let mut state = (&mut **arg, EventControl::default());
    let allows = |h: &HookEntry, s: &(&mut E::Payload, EventControl)| h.allows_payload(&*s.0);
    let call = |f: &TypedMutSyncEmit<E::Payload>, s: &mut (&mut E::Payload, EventControl)| f(s.0, &mut s.1);
    let stopped = |s: &(&mut E::Payload, EventControl)| s.1.is_propagation_stopped();
    let ctx = FastDispatchCtx { name: E::NAME, snap, dispose_epoch: &shard.dispose_epoch, scope };
    let res = EventBus::run_fast_auto::<true, E::Payload, _, _>(ctx, fast.as_slice(), &mut state, allows, call, stopped);
    Some(res.map(|_| usize::from(state.1.is_propagation_stopped())))
  }
  #[cold]
  #[inline(never)]
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    bus
      .run_sync_entries::<false, E, _>(Some(entries), EventListenerKind::MutSync, scope, arg, |p| &**p, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c))
      .0
      .map(|c| usize::from(c.is_propagation_stopped()))
      .map_err(Box::new)
  }
  #[cold]
  #[inline(never)]
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    let trace = bus.run_traced_sync_with::<E, _>(EventListenerKind::MutSync, scope, arg, |p| &**p, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c));
    bus.finish_traced_sync(scope, emitter, trace, |r| usize::from(r.is_propagation_stopped()))
  }
}

enum FastFut<'a, In, Out, Pending> {
  Start(Option<In>),
  Pending(Pending),
  Slow(BoxFuture<'a, Out>),
}
type MutPending<P> = (Arc<HookSnap>, usize, BoxFuture<'static, Result<(P, EventControl), CoreError>>);
type FastMutAsyncPoll<P> = Result<Result<(P, bool), CoreError>, Box<MutPending<P>>>;
type SeqPending<P> = (Arc<HookSnap>, usize, Option<Arc<P>>, BoxFuture<'static, Result<(), CoreError>>, Option<Box<ErrList>>);
type TracedCascadeLayer<P, O> = (usize, Arc<HookEntry>, Option<TypedAsyncCascade<P, O>>);
type TraceOutput = (DispatchReport, Vec<IdPath>, Vec<IdPath>);
type TracedCascadeFuture<'a, O> = BoxFuture<'a, (Result<O, CoreError>, Option<TraceOutput>)>;

struct FastDispatchCtx<'a> {
  name: &'a str,
  snap: &'a HookSnap,
  dispose_epoch: &'a AtomicU64,
  scope: &'a Scope,
}
struct AsyncFastCtx<'a> {
  snap: &'a Arc<HookSnap>,
  shard_ep: &'a AtomicU64,
  scope: &'a Scope,
  start_idx: usize,
}
struct RegisterEntrySpec {
  effect_label: EffectLabel,
  target: Result<(u64, &'static str), WildcardKey>,
  payload_ty: TypeId,
  payload_name: &'static str,
  output_name: &'static str,
  once: bool,
  handler: HookHandler,
  options: EventOptions,
}

struct TraceAcc<'a> {
  event: &'static str,
  bus: &'a EventBus,
  scope: &'a Scope,
  total_t: Option<TraceTimer>,
  called: Vec<ListenerTrace>,
  called_fibers: Vec<IdPath>,
  skipped: Vec<SkippedListener>,
  skipped_fibers: Vec<IdPath>,
  stopped_by: Option<u64>,
  observer: Option<Arc<ListenerObserverHook>>,
}
impl<'a> TraceAcc<'a> {
  fn new<const TRACED: bool>(event: &'static str, bus: &'a EventBus, scope: &'a Scope) -> Self {
    let observer = (TRACED && bus.observer_active.load(Ordering::Acquire)).then(|| bus.listener_observer.load_full()).flatten();
    Self { event, bus, scope, total_t: TRACED.then(TraceTimer::now), called: Vec::new(), called_fibers: Vec::new(), skipped: Vec::new(), skipped_fibers: Vec::new(), stopped_by: None, observer }
  }
  fn finish(self) -> Option<TraceOutput> {
    self.total_t.map(|t| {
      (DispatchReport { event: self.event.to_owned(), called: self.called, skipped: self.skipped, stopped_by: self.stopped_by, total_duration: t.elapsed() }, self.called_fibers, self.skipped_fibers)
    })
  }
  fn enter<const TRACED: bool>(&self, h: &Arc<HookEntry>) -> Option<TraceSpan> {
    TRACED.then(|| TraceSpan::start(&self.observer, h, self.event))
  }
  fn check_skip<const TRACED: bool, P: 'static>(&mut self, h: &HookEntry, payload: &P, override_skip: Option<SkipReason>) -> bool {
    h.check_eligible_for(self.scope, payload).err().or(override_skip).is_none_or(|r| (self.skip::<TRACED>(h, r), false).1)
  }
  fn claim_or_skip<const TRACED: bool, P: 'static>(&mut self, h: &Arc<HookEntry>, payload: &P, fired: &mut Vec<Arc<HookEntry>>) -> bool {
    h.claim_traced(self.bus, fired, self.scope, payload).map_or_else(|r| (self.skip::<TRACED>(h, r), false).1, |()| true)
  }
  fn push_called(&mut self, tr: ListenerTrace, fp: IdPath) {
    self.called.push(tr);
    self.called_fibers.push(fp);
  }
  fn push_skipped(&mut self, sk: SkippedListener, fp: IdPath) {
    self.skipped.push(sk);
    self.skipped_fibers.push(fp);
  }
  fn skip<const TRACED: bool>(&mut self, h: &HookEntry, reason: SkipReason) {
    TRACED.then(|| self.push_skipped(h.to_skipped(self.event, reason), h.clone_fiber_path()));
  }
  fn exit<const TRACED: bool>(&mut self, h: &HookEntry, enter: Option<TraceSpan>, stopped: bool, err: Option<String>) {
    TRACED.then(|| {
      (stopped && self.stopped_by.is_none()).then(|| self.stopped_by = Some(h.id));
      self.push_called(enter.and_then(|sp| sp.finish(stopped, err.clone())).unwrap_or_else(|| h.to_trace(self.event, Duration::ZERO, stopped, err)), h.clone_fiber_path());
    });
  }
  fn record_mismatch<const TRACED: bool>(&mut self, h: &HookEntry, err: String) {
    TRACED.then(|| {
      self.observer.as_ref().into_iter().for_each(|obs| obs_mismatch(obs, h, self.event, err.as_str()));
      self.push_called(h.to_trace(self.event, Duration::ZERO, false, Some(err)), h.clone_fiber_path());
    });
  }
  fn bail_step<const TRACED: bool, R>(
    &mut self, h: &HookEntry, t: Option<TraceSpan>, res: Result<Option<R>, CoreError>, out: &mut Result<Option<R>, CoreError>, prior_err: &mut bool,
  ) -> Option<Result<Option<R>, CoreError>> {
    if !TRACED {
      return (!matches!(res, Ok(None))).then_some(res);
    }
    match res {
      Ok(None) => self.exit::<TRACED>(h, t, false, None),
      Ok(Some(v)) => (self.exit::<TRACED>(h, t, true, None), *out = Ok(Some(v))).0,
      Err(err) => (self.exit::<TRACED>(h, t, false, Some(err.to_string())), *out = Err(err), *prior_err = true).0,
    }
    None
  }
  fn prepare_entry<const TRACED: bool, const ALLOW_ASYNC_WILD: bool, E: EventKey>(
    &mut self, h: &Arc<HookEntry>, payload: &E::Payload, once_list: &mut Vec<Arc<HookEntry>>, expected: EventListenerKind, override_skip: Option<SkipReason>, errors: &mut Vec<String>,
  ) -> bool {
    if !self.check_skip::<TRACED, E::Payload>(h, payload, override_skip) {
      return false;
    }
    let wb = h.handler.wild_bits();
    let compat = (if ALLOW_ASYNC_WILD { wb != 0 } else { (wb & 1) != 0 }) || (h.handler.kind() == expected && h.payload_ty == TypeId::of::<E::Payload>());
    if !compat {
      let msg = mismatch_err::<E>(h, expected, "output").to_string();
      self.record_mismatch::<TRACED>(h, msg.clone());
      (!TRACED || ALLOW_ASYNC_WILD).then(|| errors.push(msg));
      return false;
    }
    self.claim_or_skip::<TRACED, E::Payload>(h, payload, once_list)
  }
  fn bail_prepare<'h, const TRACED: bool, E: EventKey, T: 'static, R>(
    &mut self, h: &'h Arc<HookEntry>, payload: &E::Payload, fired: &mut Vec<Arc<HookEntry>>, expected: EventListenerKind, out: &mut Result<Option<R>, CoreError>, prior_err: &mut bool,
  ) -> Option<(&'h T, Option<TraceSpan>)> {
    let ov = (TRACED && (*prior_err || self.stopped_by.is_some())).then_some(if *prior_err { SkipReason::PriorError } else { SkipReason::PropagationStopped });
    if !self.check_skip::<TRACED, E::Payload>(h, payload, ov) {
      return None;
    }
    let Some(f) = h.handler.downcast::<T>(expected, true) else {
      let err = mismatch_err::<E>(h, expected, "bail output");
      self.record_mismatch::<TRACED>(h, err.to_string());
      (*out, *prior_err) = (Err(err), true);
      return None;
    };
    self.claim_or_skip::<TRACED, E::Payload>(h, payload, fired).then(|| (f, self.enter::<TRACED>(h)))
  }
}

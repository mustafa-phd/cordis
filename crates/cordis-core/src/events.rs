use crate::{
  context::Context,
  fiber::{Disposable, EffectEntry, EffectOutput, Fiber},
  utils::{
    AbortSignal, AbortSubscription, AggregateError, AnyArc, CachePadded, CoreError, DirtyKeys, EffectLabel, FastBuildHasher, FastMap, FastSet, IdPath, PollStep, SingleOrMap, SmallBuf,
    await_poll_step, catch_async_call, catch_async_res, catch_sync,
    chain::{Chain, Key},
    finish_agg, hash_str_const,
    lock::lock,
    poll_async_call, poll_async_unit, unit_arc, wait_with,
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
  borrow::Borrow,
  cell::{Cell, RefCell},
  collections::{BTreeMap, VecDeque},
  fmt,
  future::Future,
  hash::Hash,
  ops::Deref,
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
const EVENT_TLS_SLOTS: usize = 16;
const MAX_WILD_ONLY_CACHE_ENTRIES: usize = 64;
const WILD_ACTIVE_BIT: u64 = 1 << 63;
const TRACE_ACTIVE_BIT: u64 = 1 << 62;
const ASYNC_WILD_ACTIVE_BIT: u64 = 1 << 61;
const FLAG_BITS: u64 = WILD_ACTIVE_BIT | TRACE_ACTIVE_BIT;
const ALL_FLAG_BITS: u64 = FLAG_BITS | ASYNC_WILD_ACTIVE_BIT;
const VERSION_MASK: u64 = !ALL_FLAG_BITS;
const WILD_PREFIX_SHARDS: usize = 32;
const MAX_WILDCARD_PATTERN_BYTES: usize = 512;
const MAX_WILDCARD_SEGMENTS: usize = 64;
const MAX_WILDCARD_MULTI_SEGMENTS: usize = 16;
const STATE_DEAD: usize = 0;
const STATE_UNBOUNDED: usize = usize::MAX;
const DEFAULT_MAX_TRACE_DISPATCHES: usize = 4096;
const DEFAULT_EVENT_STREAM_CAPACITY: usize = 64;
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
type TypedMutSync<P> = Arc<dyn Fn(&mut P, &mut EventControl) -> Option<Box<ErrMsg>> + Send + Sync>;
type TypedAsyncMut<P> = Arc<dyn Fn(P, EventControl, &mut TaskContext<'_>) -> PollStep<Result<(P, EventControl), CoreError>> + Send + Sync>;
#[derive(Clone, Copy)]
struct ScopeTag {
  depth: u32,
  leaf: u64,
}
impl ScopeTag {
  #[inline]
  fn from_entry(h: &HookEntry) -> Self {
    if h.global || h.scope.is_root() {
      Self { depth: 0, leaf: 0 }
    } else {
      let s = h.scope.0.as_slice();
      Self { depth: s.len() as u32, leaf: s[s.len() - 1] }
    }
  }
  #[inline(always)]
  fn matches(&self, target: &[u64]) -> bool {
    let d = self.depth as usize;
    d == 0 || (d <= target.len() && target[d - 1] == self.leaf)
  }
}

type FastSync<P> = Box<[TypedSyncEmit<P>]>;
type FastMutSync<P> = Box<[TypedMutSync<P>]>;
type FastAsync<P> = Box<[TypedAsyncEmit<P>]>;
type FastBail<P, O> = Box<[TypedSync<P, O>]>;
type FastBailAsync<P, O> = Box<[TypedAsync<P, O>]>;
type FastMutAsync<P> = Box<[(Arc<HookEntry>, TypedAsyncMut<P>)]>;
type FastCascade<P, O> = Arc<[(Arc<HookEntry>, TypedAsyncCascade<P, O>)]>;
type WildcardFn = Box<dyn Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync>;
type AsyncWildcardFn = Box<dyn Fn(AsyncWildcardEvent) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
type AnyBox = Box<dyn Any + Send + Sync>;
type PackFastFn = fn(&[Arc<HookEntry>]) -> Option<AnyBox>;

#[derive(Clone, Copy)]
struct TraceTimer(#[cfg(not(target_arch = "wasm32"))] std::time::Instant);
impl TraceTimer {
  #[cfg(not(target_arch = "wasm32"))]
  fn start() -> Self {
    Self(std::time::Instant::now())
  }
  #[cfg(target_arch = "wasm32")]
  fn start() -> Self {
    Self()
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn elapsed(&self) -> Duration {
    self.0.elapsed()
  }
  #[cfg(target_arch = "wasm32")]
  fn elapsed(&self) -> Duration {
    Duration::ZERO
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(super) struct Scope(IdPath);
impl Scope {
  pub(super) fn root() -> Self {
    Self::default()
  }
  fn is_root(&self) -> bool {
    self.0.is_empty()
  }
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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EventControl {
  stopped: bool,
}
impl EventControl {
  pub fn is_propagation_stopped(&self) -> bool {
    self.stopped
  }
  pub fn stop_propagation(&mut self) {
    self.stopped = true
  }
  pub fn stop(mut self) -> Self {
    self.stopped = true;
    self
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

struct MaxListenersHook(Box<dyn Fn(&MaxListenersWarning) + Send + Sync>);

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

struct ListenerObserverHook(Box<dyn EventListenerObserver>);
impl ListenerObserverHook {
  fn enter(&self, ev: &ListenerEvent<'_>) {
    _ = std::panic::catch_unwind(AssertUnwindSafe(|| self.0.on_enter(ev)))
  }
  fn exit(&self, ev: &ListenerEvent<'_>, duration: Duration, stopped_propagation: bool, error: Option<&str>) {
    _ = std::panic::catch_unwind(AssertUnwindSafe(|| self.0.on_exit(ev, duration, stopped_propagation, error)))
  }
}

struct ObserverExitGuard {
  active: Option<(Arc<ListenerObserverHook>, Arc<HookEntry>, &'static str, TraceTimer)>,
}
impl ObserverExitGuard {
  #[inline]
  fn enter(observer: &Option<Arc<ListenerObserverHook>>, entry: &Arc<HookEntry>, event: &'static str, timer: TraceTimer) -> Self {
    Self {
      active: observer.as_ref().map(|obs| {
        obs.enter(&entry.to_listener_event(event));
        (Arc::clone(obs), Arc::clone(entry), event, timer)
      }),
    }
  }
  #[inline(always)]
  fn disarm(&mut self) {
    self.active = None
  }
}
impl Drop for ObserverExitGuard {
  fn drop(&mut self) {
    if let Some((obs, entry, event, timer)) = self.active.take() {
      obs.exit(&entry.to_listener_event(event), timer.elapsed(), false, Some("cancelled"));
    }
  }
}

#[derive(Clone)]
pub struct FiberErrorReport {
  pub fiber: Fiber,
  pub error: CoreError,
}
crate::event_key!(pub ErrorEvent => "error", FiberErrorReport);

pub struct WildcardEvent<'a> {
  pub name: &'a str,
  pub payload: &'a (dyn Any + Send + Sync),
}
impl<'a> WildcardEvent<'a> {
  #[inline]
  pub fn downcast_payload<T: Any + Send + Sync + 'static>(&self) -> Option<&'a T> {
    self.payload.downcast_ref::<T>()
  }
}
impl_debug! { WildcardEvent<'_>: |s, f| f.debug_struct("WildcardEvent").field("name", &s.name).finish(); }

#[derive(Clone)]
pub struct AsyncWildcardEvent {
  pub name: &'static str,
  pub payload: Arc<dyn Any + Send + Sync>,
}
impl AsyncWildcardEvent {
  #[inline]
  pub fn downcast_payload<T: Any + Send + Sync + 'static>(&self) -> Option<&T> {
    self.payload.downcast_ref::<T>()
  }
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
}
impl PartialEq for EventOptions {
  fn eq(&self, other: &Self) -> bool {
    self.prepend == other.prepend
      && self.global == other.global
      && self.priority == other.priority
      && self.label == other.label
      && self.max_calls == other.max_calls
      && match (&self.signal, &other.signal) {
        (Some(a), Some(b)) => a.ptr_eq(b),
        (None, None) => true,
        _ => false,
      }
  }
}
impl Eq for EventOptions {}
macro_rules! event_options_builders {
  (flag $($ctor:ident / $setter:ident ($field:ident);)+) => {
    $(pub fn $ctor() -> Self { Self::default().$setter(true) }
      pub fn $setter(mut self, $field: bool) -> Self { self.$field = $field; self })+
  };
  ($($ctor:ident / $setter:ident ($field:ident : $ty:ty => $val:expr);)+) => {
    $(pub fn $ctor($field: $ty) -> Self { Self::default().$setter($field) }
      pub fn $setter(mut self, $field: $ty) -> Self { self.$field = $val; self })+
  };
}
impl EventOptions {
  event_options_builders! { flag prepend / with_prepend (prepend); global / with_global (global); }
  event_options_builders! {
    priority / with_priority (priority: i32 => priority);
    max_calls / with_max_calls (max_calls: usize => Some(max_calls));
    times / with_times (max_calls: usize => Some(max_calls));
    signal / with_signal (signal: AbortSignal => Some(signal));
  }
  pub fn label(label: impl Into<Arc<str>>) -> Self {
    Self::default().with_label(label)
  }
  pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
    self.label = Some(label.into());
    self
  }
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
macro_rules! stream_event_builders {
  (self { $($m:ident($field:ident: $ty:ty);)+ } event { $($em:ident($arg:ident: $ety:ty);)+ }) => {
    $(pub fn $m(mut self, $field: $ty) -> Self { self.$field = $field; self })+
    $(pub fn $em(mut self, $arg: $ety) -> Self { self.event = self.event.$em($arg); self })+
  };
}
impl EventStreamOptions {
  stream_event_builders! {
    self { with_capacity(capacity: usize); with_overflow(overflow: OverflowPolicy); with_event_options(event: EventOptions); }
    event { with_priority(priority: i32); with_global(global: bool); with_prepend(prepend: bool); with_max_calls(max_calls: usize); with_signal(signal: AbortSignal); with_label(label: impl Into<Arc<str>>); }
  }
}

struct RingState<T> {
  buf: VecDeque<T>,
  closed: bool,
  waker: Option<Waker>,
}
struct RingQueue<T> {
  cap: usize,
  state: Mutex<RingState<T>>,
  dropped: Arc<AtomicU64>,
}
impl<T> RingQueue<T> {
  fn push(&self, item: T) {
    let w = {
      let mut st = lock(&self.state);
      (!st.closed)
        .then(|| {
          if st.buf.len() >= self.cap {
            st.buf.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
          }
          st.buf.push_back(item);
          st.waker.take()
        })
        .flatten()
    };
    if let Some(w) = w {
      w.wake();
    }
  }
  fn close(&self) {
    let w = {
      let mut st = lock(&self.state);
      st.closed = true;
      st.waker.take()
    };
    if let Some(w) = w {
      w.wake();
    }
  }
  fn poll_pop(&self, cx: &mut TaskContext<'_>) -> Poll<Option<T>> {
    let mut st = lock(&self.state);
    if let Some(item) = st.buf.pop_front() {
      return Poll::Ready(Some(item));
    } else if st.closed {
      return Poll::Ready(None);
    } else if !st.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
      st.waker = Some(cx.waker().clone());
    }
    Poll::Pending
  }
}

enum StreamTx<T> {
  Mpsc { tx: tokio::sync::mpsc::Sender<T>, dropped: Arc<AtomicU64>, block_async: bool },
  DropOldest(Arc<RingQueue<T>>),
}
impl<T> Drop for StreamTx<T> {
  fn drop(&mut self) {
    if let Self::DropOldest(ring) = self {
      ring.close();
    }
  }
}
impl<T: Send + 'static> StreamTx<T> {
  fn send_sync(&self, item: T) {
    match self {
      Self::Mpsc { tx, dropped, .. } => {
        if matches!(tx.try_send(item), Err(tokio::sync::mpsc::error::TrySendError::Full(_))) {
          dropped.fetch_add(1, Ordering::Relaxed);
        }
      }
      Self::DropOldest(ring) => ring.push(item),
    }
  }
  fn send_async(&self, item: T) -> impl Future<Output = Result<(), CoreError>> + Send + 'static + use<T> {
    match self {
      Self::Mpsc { tx, block_async: true, .. } => {
        let tx = tx.clone();
        Either::Left(async move {
          _ = tx.send(item).await;
          Ok(())
        })
      }
      _ => {
        self.send_sync(item);
        Either::Right(ready(Ok(())))
      }
    }
  }
}

enum StreamRx<T> {
  Mpsc(tokio::sync::mpsc::Receiver<T>),
  Ring(Arc<RingQueue<T>>),
}

pub struct EventStream<T> {
  rx: StreamRx<T>,
  dropped: Arc<AtomicU64>,
  disposable: Option<Disposable>,
}
impl<T> Unpin for EventStream<T> {}
impl<T: Send + 'static> EventStream<T> {
  fn build(options: EventStreamOptions, register: impl FnOnce(StreamTx<T>, EventOptions) -> Result<Disposable, CoreError>) -> Result<Self, CoreError> {
    let (cap, dropped) = (options.capacity.max(1), Arc::new(AtomicU64::new(0)));
    let (tx, rx) = match options.overflow {
      OverflowPolicy::DropNewest | OverflowPolicy::BlockAsync => {
        let (tx, rx) = tokio::sync::mpsc::channel(cap);
        (StreamTx::Mpsc { tx, dropped: Arc::clone(&dropped), block_async: matches!(options.overflow, OverflowPolicy::BlockAsync) }, StreamRx::Mpsc(rx))
      }
      OverflowPolicy::DropOldest => {
        let ring = Arc::new(RingQueue { cap, state: Mutex::new(RingState { buf: VecDeque::with_capacity(cap.min(256)), closed: false, waker: None }), dropped: Arc::clone(&dropped) });
        (StreamTx::DropOldest(Arc::clone(&ring)), StreamRx::Ring(ring))
      }
    };
    Ok(Self { rx, dropped, disposable: Some(register(tx, options.event)?) })
  }
  #[inline]
  pub fn dropped_count(&self) -> u64 {
    self.dropped.load(Ordering::Relaxed)
  }
  pub fn is_closed(&self) -> bool {
    match &self.rx {
      StreamRx::Mpsc(rx) => rx.is_closed(),
      StreamRx::Ring(r) => lock(&r.state).closed,
    }
  }
  pub fn close(&mut self) {
    if let Some(d) = self.disposable.take() {
      _ = d.dispose_sync();
    }
    match &mut self.rx {
      StreamRx::Mpsc(rx) => rx.close(),
      StreamRx::Ring(r) => r.close(),
    }
  }
}
impl<T> Stream for EventStream<T> {
  type Item = T;
  fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    match &mut self.rx {
      StreamRx::Mpsc(rx) => rx.poll_recv(cx),
      StreamRx::Ring(r) => r.poll_pop(cx),
    }
  }
}
impl<T> Drop for EventStream<T> {
  fn drop(&mut self) {
    if let Some(d) = self.disposable.take() {
      _ = d.dispose_sync();
    }
    match &mut self.rx {
      StreamRx::Mpsc(rx) => rx.close(),
      StreamRx::Ring(r) => r.close(),
    }
  }
}
impl<T> fmt::Debug for EventStream<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("EventStream").field("dropped", &self.dropped.load(Ordering::Relaxed)).field("open", &self.disposable.is_some()).finish()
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
impl EventListenerKind {
  fn as_str(&self) -> &'static str {
    match self {
      Self::Sync => "sync",
      Self::Async => "async",
      Self::Cascade => "cascade",
      Self::MutSync => "mut-sync",
      Self::MutAsync => "mut-async",
      Self::Wildcard => "wildcard",
      Self::AsyncWildcard => "async-wildcard",
    }
  }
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
  pub fn is_propagation_stopped(&self) -> bool {
    self.stopped_by.is_some()
  }
  pub fn has_errors(&self) -> bool {
    self.called.iter().any(|t| t.error.is_some())
  }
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
  pub fn is_empty(&self) -> bool {
    self.dispatches.is_empty()
  }
  pub fn dispatch_count(&self) -> usize {
    self.dispatches.len()
  }
  pub fn has_errors(&self) -> bool {
    self.dispatches.iter().any(DispatchReport::has_errors)
  }
  pub fn has_orphaned_events(&self) -> bool {
    !self.orphaned_events.is_empty()
  }
  pub fn is_truncated(&self) -> bool {
    self.dropped_dispatches > 0
  }
}

pub struct EventTraceSession {
  bus: Arc<EventBus>,
  start_seq: AtomicU64,
  scope: Scope,
}
impl EventTraceSession {
  pub fn report(&self) -> EventTraceReport {
    self.bus.build_trace_report(Some(self.start_seq.load(Ordering::Acquire)), &self.scope)
  }
  pub fn clear(&self) {
    let st = lock(&self.bus.trace_state);
    self.start_seq.store(st.next_seq(), Ordering::Release);
  }
  pub fn finish(self) -> EventTraceReport {
    self.report()
  }
}
impl Drop for EventTraceSession {
  fn drop(&mut self) {
    self.bus.end_trace_session();
  }
}
impl_debug! { EventTraceSession: |s, f| f.debug_struct("EventTraceSession").field("start_seq", &s.start_seq.load(Ordering::Relaxed)).finish(); }

struct TracerState {
  manual_enabled: bool,
  sessions: usize,
  base_seq: u64,
  manual_start_seq: u64,
  max_dispatches: usize,
  dispatches: VecDeque<(Scope, DispatchReport)>,
}
impl Default for TracerState {
  fn default() -> Self {
    Self { manual_enabled: false, sessions: 0, base_seq: 0, manual_start_seq: 0, max_dispatches: DEFAULT_MAX_TRACE_DISPATCHES, dispatches: VecDeque::new() }
  }
}
impl TracerState {
  fn active(&self) -> bool {
    self.manual_enabled || self.sessions > 0
  }
  fn next_seq(&self) -> u64 {
    self.base_seq + self.dispatches.len() as u64
  }
  fn trim_to(&mut self, cap: usize) {
    while self.dispatches.len() > cap {
      self.dispatches.pop_front();
      self.base_seq += 1;
    }
  }
  fn reset_buf(&mut self) {
    self.base_seq = self.next_seq();
    self.dispatches.clear();
    self.manual_start_seq = self.base_seq;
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

macro_rules! ev_sub_method {
  (ctx $name:ident $def:ident [$($g:tt)*] ($($a:ident : $t:ty),*) => $m:ident $(::<$($tg:ty),*>)? ($($ca:expr),*)) => {
    pub fn $name<$($g)*>(&self, $($a: $t,)* o: EventOptions) -> Result<Disposable, CoreError> { self.$m$(::<$($tg),*>)?($($ca,)* o) }
    pub fn $def<$($g)*>(&self, $($a: $t),*) -> Result<Disposable, CoreError> { self.$m$(::<$($tg),*>)?($($ca,)* EventOptions::default()) }
  };
  (reg $name:ident $def:ident [$($g:tt)*] ($($a:ident : $t:ty),*) => $m:ident $(::<$($tg:ty),*>)? ($($ca:expr),*)) => {
    pub fn $name<$($g)*>(&mut self, $($a: $t,)* o: EventOptions) -> Result<&mut Self, CoreError> { let o = self.merge_options(o); self.push(self.ctx.$m$(::<$($tg),*>)?($($ca,)* o)) }
    pub fn $def<$($g)*>(&mut self, $($a: $t),*) -> Result<&mut Self, CoreError> { let o = self.default_options(); self.push(self.ctx.$m$(::<$($tg),*>)?($($ca,)* o)) }
  };
}
macro_rules! ev_subs {
  ($k:ident) => {
    ev_sub_method!($k on on_default [E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static] (l: F) => reg_sync::<E, F>(l, false));
    ev_sub_method!($k once once_default [E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static] (l: F) => reg_sync::<E, F>(l, true));
    ev_sub_method!($k on_async on_async_default [E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static] (l: F) => reg_async::<E, F, Fut>(l, false));
    ev_sub_method!($k once_async once_async_default [E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static] (l: F) => reg_async::<E, F, Fut>(l, true));
    ev_sub_method!($k on_cascade_async on_cascade_async_default [E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static] (l: F) => reg_cascade::<E, F>(l));
    ev_sub_method!($k on_mut on_mut_default [E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static] (l: F) => reg_sync_mut::<E, F>(l, false));
    ev_sub_method!($k once_mut once_mut_default [E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static] (l: F) => reg_sync_mut::<E, F>(l, true));
    ev_sub_method!($k on_mut_async on_mut_async_default [E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static] (l: F) => reg_async_mut::<E, F, Fut>(l, false));
    ev_sub_method!($k once_mut_async once_mut_async_default [E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static] (l: F) => reg_async_mut::<E, F, Fut>(l, true));
    ev_sub_method!($k on_any on_any_default [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static] (l: F) => reg_wildcard(WildcardKey::CatchAll, l, false));
    ev_sub_method!($k once_any once_any_default [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static] (l: F) => reg_wildcard(WildcardKey::CatchAll, l, true));
    ev_sub_method!($k on_pattern on_pattern_default [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static] (pattern: impl AsRef<str>, l: F) => reg_pattern(pattern.as_ref(), l, false));
    ev_sub_method!($k once_pattern once_pattern_default [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static] (pattern: impl AsRef<str>, l: F) => reg_pattern(pattern.as_ref(), l, true));
    ev_sub_method!($k on_any_async on_any_async_default [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static] (l: F) => reg_wildcard_async(WildcardKey::CatchAll, l, false));
    ev_sub_method!($k once_any_async once_any_async_default [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static] (l: F) => reg_wildcard_async(WildcardKey::CatchAll, l, true));
    ev_sub_method!($k on_pattern_async on_pattern_async_default [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static] (pattern: impl AsRef<str>, l: F) => reg_pattern_async(pattern.as_ref(), l, false));
    ev_sub_method!($k once_pattern_async once_pattern_async_default [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static] (pattern: impl AsRef<str>, l: F) => reg_pattern_async(pattern.as_ref(), l, true));
  };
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
  fn default_options(&self) -> EventOptions {
    self.defaults.clone().unwrap_or_default()
  }
  fn merge_options(&self, o: EventOptions) -> EventOptions {
    match &self.defaults {
      None => o,
      Some(d) => EventOptions {
        prepend: o.prepend || d.prepend,
        global: o.global || d.global,
        priority: if o.priority != 0 { o.priority } else { d.priority },
        label: o.label.or_else(|| d.label.clone()),
        max_calls: o.max_calls.or(d.max_calls),
        signal: o.signal.or_else(|| d.signal.clone()),
      },
    }
  }
  fn push(&mut self, res: Result<Disposable, CoreError>) -> Result<&mut Self, CoreError> {
    self.handles.push(res?);
    Ok(self)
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
  ev_subs!(reg);
}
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
  fn pattern(&self) -> String {
    match self {
      Self::CatchAll => "**".to_owned(),
      Self::SingleAny => "*".to_owned(),
      Self::Delimited { pattern, .. } => pattern.as_ref().to_owned(),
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

fn matches_delimited(delim: u8, segments: &[WildcardSeg], name: &str) -> bool {
  if name.is_empty() || (name.bytes().any(|b| matches!(b, b'.' | b'/' | b':')) && !name.as_bytes().contains(&delim)) {
    return false;
  }
  let mut parts = SmallBuf::<&str, 32>::new();
  name.split(delim as char).for_each(|seg| parts.push(seg));
  let (parts, mut pi, mut si, mut star) = (parts.as_slice(), 0usize, 0usize, None::<(usize, usize)>);
  while pi < parts.len() {
    match segments.get(si) {
      Some(WildcardSeg::Multi) => {
        star = Some((si, pi));
        si += 1;
      }
      Some(WildcardSeg::Single) if !parts[pi].is_empty() => (pi, si) = (pi + 1, si + 1),
      Some(WildcardSeg::Literal(lit)) if !parts[pi].is_empty() && lit.as_ref() == parts[pi] => (pi, si) = (pi + 1, si + 1),
      _ => {
        let Some((msi, mpi)) = star else { return false };
        (star, pi, si) = (Some((msi, mpi + 1)), mpi + 1, msi + 1);
      }
    }
  }
  while matches!(segments.get(si), Some(WildcardSeg::Multi)) {
    si += 1;
  }
  si == segments.len()
}

fn parse_wildcard_pattern(pattern: &str) -> Result<WildcardKey, CoreError> {
  if pattern == "**" {
    return Ok(WildcardKey::CatchAll);
  }
  if pattern == "*" {
    return Ok(WildcardKey::SingleAny);
  }
  let invalid = || CoreError::custom(format!("invalid wildcard pattern \"{pattern}\""));
  if pattern.is_empty() || pattern.len() > MAX_WILDCARD_PATTERN_BYTES {
    return Err(invalid());
  }
  let mut delim: Option<u8> = None;
  for &b in pattern.as_bytes().iter().filter(|b| matches!(b, b'.' | b'/' | b':')) {
    if *delim.get_or_insert(b) != b {
      return Err(invalid());
    }
  }
  let d = delim.ok_or_else(invalid)?;
  let (ch, mut segments, mut has_wild, mut multi_count, mut collapsed) = (d as char, Vec::new(), false, 0usize, false);
  for raw in pattern.split(ch) {
    match raw {
      "" => return Err(invalid()),
      "*" => {
        has_wild = true;
        segments.push(WildcardSeg::Single);
      }
      "**" => {
        has_wild = true;
        if matches!(segments.last(), Some(WildcardSeg::Multi)) {
          collapsed = true;
        } else {
          multi_count += 1;
          if multi_count > MAX_WILDCARD_MULTI_SEGMENTS {
            return Err(invalid());
          }
          segments.push(WildcardSeg::Multi);
        }
      }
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
  } else if segments.len() == 1 && matches!(segments[0], WildcardSeg::Multi) {
    Arc::from(format!("**{ch}**"))
  } else {
    let sep = ch.to_string();
    Arc::from(
      segments
        .iter()
        .map(|s| match s {
          WildcardSeg::Literal(l) => l.as_ref(),
          WildcardSeg::Single => "*",
          WildcardSeg::Multi => "**",
        })
        .collect::<Vec<_>>()
        .join(&sep),
    )
  };
  Ok(WildcardKey::Delimited { delim: d, segments: Arc::from(segments), pattern: canonical })
}

enum HookSlot {
  Exact(u64, &'static str, i32),
  Wildcard(WildcardKey, i32),
}

#[derive(Clone, Copy)]
enum WildcardKind {
  None,
  Sync,
  Async,
  Both,
}

enum HookHandler {
  Typed { kind: EventListenerKind, typed: AnyBox, pack: PackFastFn, bail: Option<(AnyBox, PackFastFn)> },
  Wildcard(ArcSwapOption<WildcardFn>),
  AsyncWildcard(ArcSwapOption<AsyncWildcardFn>),
  StreamWildcard(ArcSwapOption<StreamTx<AsyncWildcardEvent>>),
}
impl HookHandler {
  fn clear_wildcard(&self) {
    match self {
      Self::Wildcard(s) => s.store(None),
      Self::AsyncWildcard(s) => s.store(None),
      Self::StreamWildcard(s) => s.store(None),
      Self::Typed { .. } => {}
    }
  }
  fn kind(&self) -> EventListenerKind {
    match self {
      Self::Typed { kind, .. } => *kind,
      Self::Wildcard(_) => EventListenerKind::Wildcard,
      Self::AsyncWildcard(_) | Self::StreamWildcard(_) => EventListenerKind::AsyncWildcard,
    }
  }
  fn is_wildcard(&self) -> bool {
    !matches!(self, Self::Typed { .. })
  }
  fn is_sync_wildcard(&self) -> bool {
    matches!(self, Self::Wildcard(_) | Self::StreamWildcard(_))
  }
  fn is_async_only_wildcard(&self) -> bool {
    matches!(self, Self::AsyncWildcard(_))
  }
  fn wildcard_kind(&self) -> WildcardKind {
    match self {
      Self::Wildcard(_) => WildcardKind::Sync,
      Self::AsyncWildcard(_) => WildcardKind::Async,
      Self::StreamWildcard(_) => WildcardKind::Both,
      Self::Typed { .. } => WildcardKind::None,
    }
  }
  fn typed_ref(&self, expected: EventListenerKind) -> Option<&(dyn Any + Send + Sync)> {
    match self {
      Self::Typed { kind, typed, .. } if *kind == expected => Some(typed.as_ref()),
      _ => None,
    }
  }
  fn bail_ref(&self, expected: EventListenerKind) -> Option<&(dyn Any + Send + Sync)> {
    match self {
      Self::Typed { kind, bail: Some((b, _)), .. } if *kind == expected => Some(b.as_ref()),
      _ => None,
    }
  }
}

pub(super) struct HookEntry {
  state: AtomicUsize,
  chain_key: AtomicU64,
  global: bool,
  once: bool,
  capped: bool,
  priority: i32,
  id: u64,
  fiber_id: u64,
  slot: OnceLock<HookSlot>,
  disposable: OnceLock<Weak<EffectEntry>>,
  abort_sub: OnceLock<Mutex<Option<AbortSubscription>>>,
  scope: Scope,
  fiber_name: Arc<str>,
  label: Option<Arc<str>>,
  payload_ty: TypeId,
  payload_name: &'static str,
  output_name: &'static str,
  handler: HookHandler,
}
impl HookEntry {
  fn matches(&self, scope: &Scope) -> bool {
    self.global || self.scope.hears(scope)
  }
  fn is_wildcard(&self) -> bool {
    self.handler.is_wildcard()
  }
  fn is_sync_wildcard(&self) -> bool {
    self.handler.is_sync_wildcard()
  }
  fn is_async_only_wildcard(&self) -> bool {
    self.handler.is_async_only_wildcard()
  }
  fn wildcard_kind(&self) -> WildcardKind {
    self.handler.wildcard_kind()
  }
  fn is_alive(&self) -> bool {
    self.state.load(Ordering::Acquire) != STATE_DEAD
  }
  fn clear_abort_sub(&self) {
    if let Some(slot) = self.abort_sub.get() {
      lock(slot).take();
    }
  }
  fn teardown(&self, dispose_effect: bool) {
    self.clear_abort_sub();
    self.handler.clear_wildcard();
    if dispose_effect && let Some(entry) = self.disposable.get().and_then(Weak::upgrade) {
      let _ = Disposable { entry }.dispose_sync();
    }
  }
  fn check_eligible(&self, scope: &Scope) -> Result<(), SkipReason> {
    if !self.matches(scope) {
      Err(SkipReason::OutOfScope)
    } else if !self.is_alive() {
      Err(SkipReason::AlreadyFiredOrDisposed)
    } else {
      Ok(())
    }
  }
  fn stopped_skip_reason(&self, scope: &Scope) -> SkipReason {
    self.check_eligible(scope).err().unwrap_or(SkipReason::PropagationStopped)
  }
  fn to_info(&self, fallback_name: &str, matches_scope: bool) -> ListenerInfo {
    ListenerInfo {
      id: self.id,
      event: match self.slot.get() {
        Some(HookSlot::Wildcard(wk, _)) => wk.pattern(),
        _ => fallback_name.to_owned(),
      },
      kind: self.handler.kind(),
      priority: self.priority,
      global: self.global,
      once: self.once,
      remaining_calls: self.capped.then(|| self.state.load(Ordering::Acquire)),
      fiber_id: self.fiber_id,
      fiber_name: self.fiber_name.as_ref().to_owned(),
      label: self.label.as_deref().map(ToOwned::to_owned),
      matches_scope,
      wildcard: self.is_wildcard(),
      payload_type: self.payload_name.to_owned(),
      output_type: self.output_name.to_owned(),
    }
  }
  fn to_skipped(&self, event: &str, reason: SkipReason) -> SkippedListener {
    SkippedListener {
      id: self.id,
      event: event.to_owned(),
      label: self.label.as_deref().map(ToOwned::to_owned),
      priority: self.priority,
      fiber_id: self.fiber_id,
      fiber_name: self.fiber_name.as_ref().to_owned(),
      kind: self.handler.kind(),
      wildcard: self.is_wildcard(),
      reason,
    }
  }
  fn to_trace(&self, event: &str, duration: Duration, stopped_propagation: bool, error: Option<String>) -> ListenerTrace {
    ListenerTrace {
      id: self.id,
      event: event.to_owned(),
      label: self.label.as_deref().map(ToOwned::to_owned),
      priority: self.priority,
      fiber_id: self.fiber_id,
      fiber_name: self.fiber_name.as_ref().to_owned(),
      kind: self.handler.kind(),
      wildcard: self.is_wildcard(),
      duration,
      stopped_propagation,
      error,
    }
  }
  fn to_listener_event<'a>(&'a self, event: &'a str) -> ListenerEvent<'a> {
    ListenerEvent {
      id: self.id,
      event,
      label: self.label.as_deref(),
      priority: self.priority,
      fiber_id: self.fiber_id,
      fiber_name: self.fiber_name.as_ref(),
      kind: self.handler.kind(),
      wildcard: self.is_wildcard(),
    }
  }
  fn claim(self: &Arc<Self>, bus: &EventBus, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope) -> bool {
    self.claim_traced(bus, once_list, scope).is_ok()
  }
  fn claim_traced(self: &Arc<Self>, bus: &EventBus, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope) -> Result<(), SkipReason> {
    if !self.matches(scope) {
      return Err(SkipReason::OutOfScope);
    }
    if self.capped {
      let Ok(prev) = self.state.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)) else {
        return Err(SkipReason::AlreadyFiredOrDisposed);
      };
      if prev == 1 {
        bus.delta_live(self.wildcard_kind(), false);
        once_list.push(Arc::clone(self));
      }
      Ok(())
    } else if self.is_alive() {
      Ok(())
    } else {
      Err(SkipReason::AlreadyFiredOrDisposed)
    }
  }
}

fn pack_fast_pairs<T: Clone + Send + Sync + 'static, C: FromIterator<(Arc<HookEntry>, T)> + Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
  let get = |h: &HookHandler| if let HookHandler::Typed { typed, .. } = h { typed.downcast_ref::<T>().cloned() } else { None };
  Some(Box::new(entries.iter().map(|h| get(&h.handler).map(|f| (Arc::clone(h), f))).collect::<Option<C>>()?))
}
fn pack_fast_slice<T: Clone + Send + Sync + 'static, const BAIL: bool>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
  let get = |h: &Arc<HookEntry>| -> Option<T> {
    match &h.handler {
      HookHandler::Typed { bail: Some((b, _)), .. } if BAIL => b.downcast_ref::<T>().cloned(),
      HookHandler::Typed { typed, .. } if !BAIL => typed.downcast_ref::<T>().cloned(),
      _ => None,
    }
  };
  Some(Box::new(entries.iter().map(get).collect::<Option<Box<[_]>>>()?))
}
fn mismatch_err<E: EventKey>(h: &HookEntry, expected: EventListenerKind, role: &str) -> CoreError {
  let a = h.handler.kind();
  if a != expected {
    CoreError::custom(format!("event \"{}\" has incompatible {} listener", E::NAME, a.as_str()))
  } else if h.payload_ty != TypeId::of::<E::Payload>() {
    CoreError::custom(format!("event \"{}\" payload type mismatch: expected {}", E::NAME, h.payload_name))
  } else {
    CoreError::custom(format!("event \"{}\" {role} type mismatch: expected {} (got {})", E::NAME, type_name::<E::Output>(), h.output_name))
  }
}
fn merge_by_priority_filtered(exact: &[Arc<HookEntry>], wild: &[Arc<HookEntry>], sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
  if sync_only && !wild.iter().any(|h| h.is_sync_wildcard()) {
    return None;
  }
  let (mut merged, mut i, mut j) = (Vec::with_capacity(exact.len() + wild.len()), 0, 0);
  while j < wild.len() {
    if sync_only && !wild[j].is_sync_wildcard() {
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
enum CalledFlags {
  Inline(AtomicU64),
  Heap(Box<[AtomicBool]>),
}
impl CalledFlags {
  fn new(n: usize) -> Self {
    if n <= 64 { Self::Inline(AtomicU64::new(0)) } else { Self::Heap((0..n).map(|_| AtomicBool::new(false)).collect()) }
  }
  #[inline]
  fn test_and_set(&self, idx: usize) -> bool {
    match self {
      Self::Inline(b) => {
        let m = 1u64 << idx;
        (b.fetch_or(m, Ordering::AcqRel) & m) != 0
      }
      Self::Heap(a) => a[idx].swap(true, Ordering::AcqRel),
    }
  }
}
struct CascadeState<L, O, R, F> {
  layers: Arc<[L]>,
  name: &'static str,
  run: R,
  inner: Mutex<Option<F>>,
  called: CalledFlags,
  _marker: std::marker::PhantomData<fn() -> O>,
}
fn cascade_step<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  state: Arc<CascadeState<L, O, R, F>>, idx: usize,
) -> BoxFuture<'static, Result<O, CoreError>> {
  if idx > 0 && state.called.test_and_set(idx - 1) {
    return Box::pin(ready(Err(CoreError::custom(format!("{} next() called multiple times", state.name)))));
  }
  for (off, layer) in state.layers[idx..].iter().enumerate() {
    let next_idx = idx + off + 1;
    let make_next = || -> AsyncNext<O> {
      let st = Arc::clone(&state);
      Arc::new(move || cascade_step(Arc::clone(&st), next_idx))
    };
    if let Some(fut) = (state.run)(layer, &make_next) {
      return fut;
    }
  }
  let name = state.name;
  let inner_fn = match Arc::try_unwrap(state) {
    Ok(owned) => owned.inner.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner),
    Err(shared) => lock(&shared.inner).take(),
  };
  match inner_fn {
    Some(f) => catch_sync(name, || Ok(f())).unwrap_or_else(|e| Box::pin(ready(Err(e)))),
    None => Box::pin(ready(Err(CoreError::custom(format!("{name} inner already consumed"))))),
  }
}
pub(super) fn run_cascade<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  layers: Arc<[L]>, name: &'static str, run: R, inner: F,
) -> BoxFuture<'static, Result<O, CoreError>> {
  let called = CalledFlags::new(layers.len());
  cascade_step(Arc::new(CascadeState { layers, name, run, inner: Mutex::new(Some(inner)), called, _marker: std::marker::PhantomData }), 0)
}

#[derive(Default)]
enum TopicBuckets {
  #[default]
  Empty,
  Single(i32, Arc<HookEntry>),
  Multi {
    total: usize,
    map: BTreeMap<i32, Chain<Arc<HookEntry>>>,
  },
}
impl TopicBuckets {
  fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::Single(..) => 1,
      Self::Multi { total, .. } => *total,
    }
  }
  fn flatten(&self) -> Vec<Arc<HookEntry>> {
    match self {
      Self::Empty => Vec::new(),
      Self::Single(_, e) => vec![Arc::clone(e)],
      Self::Multi { total, map } => {
        let mut v = Vec::with_capacity(*total);
        map.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e))));
        v
      }
    }
  }
  #[inline]
  fn push_chain(c: &mut Chain<Arc<HookEntry>>, entry: Arc<HookEntry>, prepend: bool) {
    let k = if prepend { c.push_front(Arc::clone(&entry)) } else { c.push_back(Arc::clone(&entry)) };
    entry.chain_key.store(k.to_u64(), Ordering::Release);
  }
  fn insert(&mut self, priority: i32, entry: Arc<HookEntry>, prepend: bool) {
    match self {
      Self::Empty => {
        entry.chain_key.store(Key::NONE_RAW, Ordering::Release);
        *self = Self::Single(priority, entry);
      }
      Self::Single(..) => {
        let Self::Single(p0, e0) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        let mut c0 = Chain::new();
        Self::push_chain(&mut c0, e0, false);
        let mut map = BTreeMap::from([(p0, c0)]);
        Self::push_chain(map.entry(priority).or_default(), entry, prepend);
        *self = Self::Multi { total: 2, map };
      }
      Self::Multi { total, map } => {
        Self::push_chain(map.entry(priority).or_default(), entry, prepend);
        *total += 1;
      }
    }
  }
  fn remove(&mut self, priority: i32, entry: &HookEntry) -> Option<Arc<HookEntry>> {
    match self {
      Self::Empty => None,
      Self::Single(p, e) if *p == priority && std::ptr::eq(e.as_ref(), entry) => {
        let Self::Single(_, e) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        Some(e)
      }
      Self::Single(..) => None,
      Self::Multi { total, map } => {
        let c = map.get_mut(&priority)?;
        let k = Key::from_u64(entry.chain_key.load(Ordering::Acquire))
          .filter(|&k| c.get(k).is_some_and(|e| std::ptr::eq(e.as_ref(), entry)))
          .or_else(|| c.iter().find(|(_, e)| std::ptr::eq(e.as_ref(), entry)).map(|(k, _)| k))?;
        let r = c.remove(k)?;
        *total = total.saturating_sub(1);
        if c.is_empty() {
          map.remove(&priority);
          if map.is_empty() {
            *self = Self::Empty;
          }
        }
        Some(r)
      }
    }
  }
  fn remove_where(&mut self, mut pred: impl FnMut(&HookEntry) -> bool, out: &mut Vec<Arc<HookEntry>>) -> bool {
    let before = out.len();
    match self {
      Self::Empty => {}
      Self::Single(_, e) if pred(e) => {
        if let Self::Single(_, e) = std::mem::replace(self, Self::Empty) {
          out.push(e);
        }
      }
      Self::Single(..) => {}
      Self::Multi { total, map } => {
        let mut keys = Vec::new();
        map.retain(|_, c| {
          keys.clear();
          keys.extend(c.iter().filter(|(_, e)| pred(e)).map(|(k, _)| k));
          for k in keys.drain(..) {
            if let Some(e) = c.remove(k) {
              *total = total.saturating_sub(1);
              out.push(e);
            }
          }
          !c.is_empty()
        });
        if map.is_empty() {
          *self = Self::Empty;
        }
      }
    }
    out.len() > before
  }
}
#[derive(Default)]
struct TopicBucket {
  warned_gen: u64,
  buckets: TopicBuckets,
}
struct WildCache {
  epoch: u64,
  merged: Option<Arc<[Arc<HookEntry>]>>,
}
impl WildCache {
  fn from_merged(epoch: u64, merged: Option<Arc<[Arc<HookEntry>]>>) -> Arc<Self> {
    Arc::new(Self { epoch, merged })
  }
}
static EMPTY_WILD_CACHE: LazyLock<Arc<WildCache>> = LazyLock::new(|| Arc::new(WildCache { epoch: 0, merged: None }));
#[inline]
fn empty_wild_cache() -> Arc<WildCache> {
  Arc::clone(&EMPTY_WILD_CACHE)
}

struct HookSnap {
  fast: Option<AnyBox>,
  fast_bail: Option<AnyBox>,
  dispose_epoch: u64,
  all_unscoped: bool,
  has_capped: bool,
  sync_clean_epoch: AtomicU64,
  all_clean_epoch: AtomicU64,
  sync_wild: ArcSwap<WildCache>,
  all_wild: ArcSwap<WildCache>,
  entries: Arc<[Arc<HookEntry>]>,
  scopes: Box<[ScopeTag]>,
}
impl HookSnap {
  #[inline(always)]
  fn wild_slots(&self, sync_only: bool) -> (&AtomicU64, &ArcSwap<WildCache>) {
    if sync_only { (&self.sync_clean_epoch, &self.sync_wild) } else { (&self.all_clean_epoch, &self.all_wild) }
  }
  #[cold]
  fn refresh_wild(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool) -> Arc<WildCache> {
    let cur_epoch = wildcards.epoch_for(sync_only);
    let (clean_ep, slot) = self.wild_slots(sync_only);
    if cur_epoch != 0 && clean_ep.load(Ordering::Acquire) == cur_epoch {
      return empty_wild_cache();
    }
    let cur = slot.load_full();
    if cur.epoch == cur_epoch {
      return cur;
    }
    let merged = if cur_epoch == 0 || !wildcards.has_any_for(sync_only) {
      None
    } else {
      let idx = wildcards.load_index();
      let matched = idx.matching_entries(name);
      (!matched.is_empty()).then(|| merge_by_priority_filtered(&self.entries, &matched, sync_only)).flatten()
    };
    let now_epoch = wildcards.epoch_for(sync_only);
    if merged.is_none() {
      if cur_epoch != 0 && now_epoch == cur_epoch {
        clean_ep.store(cur_epoch, Ordering::Release);
        if cur.merged.is_some() {
          slot.store(empty_wild_cache());
        }
      }
      return empty_wild_cache();
    }
    let next = WildCache::from_merged(cur_epoch, merged);
    if now_epoch == cur_epoch {
      slot.store(Arc::clone(&next));
    }
    next
  }
  #[inline]
  fn load_wild_merged(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    if !wildcards.has_any_for(sync_only) {
      return None;
    }
    let cur_epoch = wildcards.epoch_for(sync_only);
    if cur_epoch == 0 {
      return None;
    }
    let (clean_ep, slot) = self.wild_slots(sync_only);
    if clean_ep.load(Ordering::Acquire) == cur_epoch {
      return None;
    }
    let cached = slot.load();
    if cached.epoch == cur_epoch {
      cached.merged.clone()
    } else {
      drop(cached);
      self.refresh_wild(name, wildcards, sync_only).merged.clone()
    }
  }
}

fn build_hook_snap(by_prio: &TopicBuckets, bus_dispose_epoch: &AtomicU64) -> HookSnap {
  let disp_ep = bus_dispose_epoch.load(Ordering::Acquire);
  let v = by_prio.flatten();
  let dispose_epoch = if v.iter().all(|h| h.is_alive()) { disp_ep } else { u64::MAX };
  let has_capped = v.iter().any(|h| h.capped);
  let all_unscoped = v.iter().all(|h| h.global || h.scope.is_root());
  let scopes: Box<[ScopeTag]> = if all_unscoped { Box::from([]) } else { v.iter().map(|h| ScopeTag::from_entry(h)).collect() };
  let (fast, fast_bail) = if !v.is_empty() && !has_capped {
    let (ty, kind) = (v[0].payload_ty, v[0].handler.kind());
    let same = v.iter().all(|h| h.payload_ty == ty && h.handler.kind() == kind);
    match &v[0].handler {
      HookHandler::Typed { pack, bail, .. } if same => (pack(&v), bail.as_ref().and_then(|(_, pb)| pb(&v))),
      _ => (None, None),
    }
  } else {
    (None, None)
  };
  let empty = empty_wild_cache();
  HookSnap {
    fast,
    fast_bail,
    dispose_epoch,
    all_unscoped,
    has_capped,
    sync_clean_epoch: AtomicU64::new(0),
    all_clean_epoch: AtomicU64::new(0),
    sync_wild: ArcSwap::new(Arc::clone(&empty)),
    all_wild: ArcSwap::new(empty),
    entries: v.into(),
    scopes,
  }
}

struct DirtyBuckets<K> {
  buckets: SingleOrMap<K, TopicBucket>,
  dirty_keys: DirtyKeys<K>,
}
impl<K: Eq + Hash + Clone> DirtyBuckets<K> {
  #[inline]
  fn mark_dirty(&mut self, key: K) {
    _ = self.dirty_keys.insert(key, ())
  }
  fn remove_one<Q: ?Sized + Eq + Hash>(&mut self, key: &Q, priority: i32, entry: &HookEntry) -> Option<Arc<HookEntry>>
  where
    K: Borrow<Q>,
  {
    let dk = self.buckets.get_key_value(key).map(|(k, _)| k.clone())?;
    let bp = self.buckets.get_mut(key)?;
    let r = bp.buckets.remove(priority, entry)?;
    if bp.buckets.is_empty() {
      self.buckets.remove(key);
    }
    self.mark_dirty(dk);
    Some(r)
  }
}
#[repr(C)]
struct BucketStore<K, S> {
  version: AtomicU64,
  snap: ArcSwap<S>,
  empty: Arc<S>,
  dirty: AtomicBool,
  state: Mutex<DirtyBuckets<K>>,
}
impl<K: Eq + Hash + Clone, S> BucketStore<K, S> {
  fn with_initial(initial: Arc<S>) -> Self {
    Self {
      version: AtomicU64::new(0),
      snap: ArcSwap::new(Arc::clone(&initial)),
      empty: initial,
      dirty: AtomicBool::new(false),
      state: Mutex::new(DirtyBuckets { buckets: SingleOrMap::Empty, dirty_keys: DirtyKeys::default() }),
    }
  }
  fn mark_dirty_version(&self) {
    _ = self.version.fetch_or(1, Ordering::Release)
  }
  fn mark_clean_version(&self) {
    _ = self.version.try_update(Ordering::Release, Ordering::Relaxed, |v| {
      let next = (v & VERSION_MASK).wrapping_add(2) & (VERSION_MASK & !1);
      Some((v & ALL_FLAG_BITS) | if next == 0 { 2 } else { next })
    })
  }
  fn set_version_bit(&self, bit: u64, active: bool) {
    if active {
      self.version.fetch_or(bit, Ordering::Release);
    } else {
      self.version.fetch_and(!bit, Ordering::Release);
    }
  }
  #[inline(always)]
  fn load_snap(&self, build: impl FnMut(&mut DirtyBuckets<K>, Arc<S>) -> Arc<S>) -> arc_swap::Guard<Arc<S>> {
    self.load_snap_versioned(build).0
  }
  #[inline]
  fn load_snap_versioned(&self, mut build: impl FnMut(&mut DirtyBuckets<K>, Arc<S>) -> Arc<S>) -> (arc_swap::Guard<Arc<S>>, u64) {
    loop {
      if self.dirty.load(Ordering::Acquire) {
        self.flush_dirty(&mut build);
      }
      let ver = self.version.load(Ordering::Acquire);
      let g = self.snap.load();
      if self.version.load(Ordering::Acquire) != ver || self.dirty.load(Ordering::Acquire) {
        drop(g);
        continue;
      }
      return (g, ver);
    }
  }
  #[cold]
  #[inline(never)]
  fn flush_dirty(&self, build: &mut impl FnMut(&mut DirtyBuckets<K>, Arc<S>) -> Arc<S>) {
    let old = {
      let mut st = lock(&self.state);
      if !self.dirty.load(Ordering::Acquire) {
        return;
      }
      let cur = self.snap.swap(Arc::clone(&self.empty));
      let built = build(&mut st, cur);
      let old = self.snap.swap(built);
      self.dirty.store(false, Ordering::Release);
      self.mark_clean_version();
      old
    };
    drop(old);
  }
  fn insert_with(
    &self, make_key: impl FnOnce(&SingleOrMap<K, TopicBucket>) -> K, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>, mk_slot: impl FnOnce(&K) -> HookSlot,
  ) -> Option<usize> {
    let mut st = lock(&self.state);
    let key = make_key(&st.buckets);
    let bucket = st.buckets.entry_or_default(key.clone());
    bucket.buckets.insert(priority, Arc::clone(&entry), prepend);
    let warn_count = max_guard.and_then(|(max, gen_id)| {
      let count = bucket.buckets.len();
      if count > max && bucket.warned_gen != gen_id {
        bucket.warned_gen = gen_id;
        Some(count)
      } else {
        None
      }
    });
    let _ = entry.slot.set(mk_slot(&key));
    st.mark_dirty(key);
    self.dirty.store(true, Ordering::Release);
    self.mark_dirty_version();
    warn_count
  }
  fn invalidate_after_remove(&self, st: &mut DirtyBuckets<K>, prune: impl FnOnce(&mut Arc<S>) -> bool) -> Option<Arc<S>> {
    if st.buckets.is_empty() {
      st.dirty_keys.clear_keep_cap();
      let old = (!Arc::ptr_eq(&self.snap.load(), &self.empty)).then(|| self.snap.swap(Arc::clone(&self.empty)));
      self.dirty.store(false, Ordering::Release);
      self.mark_clean_version();
      return old;
    }
    self.dirty.store(true, Ordering::Release);
    self.mark_dirty_version();
    if Arc::ptr_eq(&self.snap.load(), &self.empty) {
      return None;
    }
    let mut cur = self.snap.swap(Arc::clone(&self.empty));
    let changed = prune(&mut cur);
    let old = self.snap.swap(cur);
    changed.then_some(old)
  }
  fn remove_with<R>(&self, f: impl FnOnce(&mut DirtyBuckets<K>) -> (R, bool), prune: impl FnOnce(&mut Arc<S>) -> bool) -> R {
    let (res, old_snap) = {
      let mut st = lock(&self.state);
      let (res, changed) = f(&mut st);
      let old_snap = changed.then(|| self.invalidate_after_remove(&mut st, prune)).flatten();
      (res, old_snap)
    };
    drop(old_snap);
    res
  }
  fn remove_items<'a, Q: ?Sized + Eq + Hash>(&self, items: &[(&'a Q, i32, &'a HookEntry)], prune: impl FnOnce(&mut Arc<S>) -> bool) -> bool
  where
    K: Borrow<Q>,
  {
    self
      .remove_with(
        |st| {
          let removed: Vec<_> = items.iter().filter_map(|&(key, prio, entry)| st.remove_one(key, prio, entry)).collect();
          let hit = !removed.is_empty();
          ((removed, hit), hit)
        },
        prune,
      )
      .1
  }
  fn remove_matching_key<Q: ?Sized + Eq + Hash>(&self, key: &Q, pred: impl FnMut(&HookEntry) -> bool, prune: impl FnOnce(&mut Arc<S>) -> bool) -> Vec<Arc<HookEntry>>
  where
    K: Borrow<Q>,
  {
    self.remove_with(
      |st| {
        let mut removed = Vec::new();
        let Some(dk) = st.buckets.get_key_value(key).map(|(k, _)| k.clone()) else { return (removed, false) };
        let Some(bp) = st.buckets.get_mut(key) else { return (removed, false) };
        if !bp.buckets.remove_where(pred, &mut removed) {
          return (removed, false);
        }
        if bp.buckets.is_empty() {
          st.buckets.remove(key);
        }
        st.mark_dirty(dk);
        (removed, true)
      },
      prune,
    )
  }
  fn remove_matching_all(&self, mut pred: impl FnMut(&HookEntry) -> bool, prune: impl FnOnce(&mut Arc<S>, &[K]) -> bool) -> Vec<Arc<HookEntry>> {
    let mut removed = Vec::new();
    let old_snap = {
      let mut st = lock(&self.state);
      if st.buckets.is_empty() {
        return removed;
      }
      let mut touched = Vec::new();
      st.buckets.retain_kv_mut(|k, bp| {
        if bp.buckets.remove_where(&mut pred, &mut removed) {
          touched.push(k.clone());
        }
        !bp.buckets.is_empty()
      });
      if touched.is_empty() {
        return removed;
      }
      touched.iter().for_each(|k| st.mark_dirty(k.clone()));
      self.invalidate_after_remove(&mut st, |cur| prune(cur, &touched))
    };
    drop(old_snap);
    removed
  }
}

type ShardSnap = SingleOrMap<&'static str, Arc<HookSnap>>;
static EMPTY_SHARD_SNAP: LazyLock<Arc<ShardSnap>> = LazyLock::new(|| Arc::new(ShardSnap::Empty));

#[repr(align(64))]
#[repr(C)]
struct EventShard {
  dispose_epoch: AtomicU64,
  store: BucketStore<&'static str, ShardSnap>,
}
impl EventShard {
  fn new() -> Self {
    Self { dispose_epoch: AtomicU64::new(0), store: BucketStore::with_initial(Arc::clone(&EMPTY_SHARD_SNAP)) }
  }
  fn prune_keys(cur: &mut Arc<ShardSnap>, mut has_any: impl FnMut(&ShardSnap) -> bool, edit: impl FnOnce(&mut ShardSnap)) -> bool {
    if !has_any(cur) {
      return false;
    }
    let next = Arc::make_mut(cur);
    edit(next);
    if next.is_empty() {
      *cur = Arc::clone(&EMPTY_SHARD_SNAP);
    }
    true
  }
  fn apply_dirty(&self, st: &mut DirtyBuckets<&'static str>, mut cur: Arc<ShardSnap>) -> Arc<ShardSnap> {
    Self::prune_keys(
      &mut cur,
      |_| true,
      |next| {
        st.dirty_keys.drain_keys(|topic| match st.buckets.get(&topic) {
          Some(b) if !b.buckets.is_empty() => _ = next.insert(topic, Arc::new(build_hook_snap(&b.buckets, &self.dispose_epoch))),
          _ => _ = next.remove(topic),
        });
      },
    );
    cur
  }
  fn load_snap(&self) -> arc_swap::Guard<Arc<ShardSnap>> {
    self.store.load_snap(|st, cur| self.apply_dirty(st, cur))
  }
  fn load_snap_versioned(&self) -> (arc_swap::Guard<Arc<ShardSnap>>, u64) {
    self.store.load_snap_versioned(|st, cur| self.apply_dirty(st, cur))
  }
  fn insert(&self, name_hash: u64, name: &'static str, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    self.store.insert_with(|_| name, priority, entry, prepend, max_guard, |&k| HookSlot::Exact(name_hash, k, priority))
  }
  fn remove_items(&self, items: &[(&str, i32, &HookEntry)]) -> bool {
    self.store.remove_items(items, |cur| Self::prune_keys(cur, |c| items.iter().any(|(n, _, _)| c.get(*n).is_some()), |next| items.iter().for_each(|(n, _, _)| _ = next.remove(*n))))
  }
  fn remove_for_key(&self, name: &str, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    self.store.remove_matching_key(name, pred, |cur| Self::prune_keys(cur, |c| c.get(name).is_some(), |next| _ = next.remove(name)))
  }
  fn remove_matching(&self, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    self.store.remove_matching_all(pred, |cur, keys| Self::prune_keys(cur, |c| keys.iter().any(|k| c.get(*k).is_some()), |next| keys.iter().for_each(|k| _ = next.remove(*k))))
  }
}

const DELIMS: [u8; 3] = *b"./:";

#[inline]
fn split_segment(rest: &str, delim: u8) -> (&str, Option<&str>) {
  match rest.as_bytes().iter().position(|&b| b == delim) {
    Some(p) => (&rest[..p], Some(&rest[p + 1..])),
    None => (rest, None),
  }
}

const fn wild_prefix_shard(h: u64) -> usize {
  ((h ^ (h >> 32)) as usize) & (WILD_PREFIX_SHARDS - 1)
}

#[derive(Clone)]
struct WildPat {
  delim: u8,
  first_lit_hash: u64,
  first_lit: Option<Arc<str>>,
  segments: Arc<[WildcardSeg]>,
  pattern: Arc<str>,
  entries: Arc<[Arc<HookEntry>]>,
}

#[derive(Clone, Default)]
struct WildPatSlot(Option<Arc<Vec<WildPat>>>);
impl WildPatSlot {
  fn as_slice(&self) -> &[WildPat] {
    self.0.as_deref().map_or(&[], Vec::as_slice)
  }
  fn get_exact(&self, delim: u8, segments: &[WildcardSeg]) -> Option<&[Arc<HookEntry>]> {
    self.as_slice().iter().find(|p| p.delim == delim && p.segments.as_ref() == segments).map(|p| p.entries.as_ref())
  }
  fn for_each_pattern(&self, f: &mut impl FnMut(&Arc<str>, &Arc<[Arc<HookEntry>]>)) {
    self.as_slice().iter().for_each(|p| f(&p.pattern, &p.entries));
  }
  #[inline]
  fn visit<'a>(&'a self, delim: u8, seg0: Option<(&str, u64)>, name: &str, f: &mut impl FnMut(usize, &'a str, &'a [Arc<HookEntry>]) -> bool) -> bool {
    for p in self.as_slice() {
      if p.delim == delim
        && !p.entries.is_empty()
        && seg0.is_none_or(|(s, h)| p.first_lit_hash == h && p.first_lit.as_deref() == Some(s))
        && matches_delimited(p.delim, &p.segments, name)
        && f(p.segments.len(), p.pattern.as_ref(), &p.entries)
      {
        return true;
      }
    }
    false
  }
  fn insert(&mut self, delim: u8, segments: &Arc<[WildcardSeg]>, pattern: Arc<str>, entries: Arc<[Arc<HookEntry>]>) -> bool {
    let vec = Arc::make_mut(self.0.get_or_insert_with(|| Arc::new(Vec::with_capacity(1))));
    if let Some(p) = vec.iter_mut().find(|p| p.delim == delim && p.segments.as_ref() == segments.as_ref()) {
      p.entries = entries;
      false
    } else {
      let (first_lit, first_lit_hash) = match segments.first() {
        Some(WildcardSeg::Literal(l)) => (Some(Arc::clone(l)), hash_str_const(l)),
        _ => (None, 0),
      };
      vec.push(WildPat { delim, first_lit_hash, first_lit, segments: Arc::clone(segments), pattern, entries });
      true
    }
  }
  fn remove(&mut self, delim: u8, segments: &[WildcardSeg]) -> bool {
    let Some(arc) = self.0.as_mut() else {
      return false;
    };
    let Some(pos) = arc.iter().position(|p| p.delim == delim && p.segments.as_ref() == segments) else {
      return false;
    };
    if arc.len() == 1 {
      self.0 = None;
    } else {
      Arc::make_mut(arc).swap_remove(pos);
    }
    true
  }
}

#[derive(Clone, Default)]
struct WildcardIndex {
  catch_all: Arc<[Arc<HookEntry>]>,
  single_any: Arc<[Arc<HookEntry>]>,
  literal_tries: [WildPatSlot; WILD_PREFIX_SHARDS],
  wild_trie: WildPatSlot,
  pattern_count: usize,
}
impl WildcardIndex {
  fn slot_for(&self, segments: &[WildcardSeg]) -> &WildPatSlot {
    match segments.first() {
      Some(WildcardSeg::Literal(lit)) => &self.literal_tries[wild_prefix_shard(hash_str_const(lit))],
      _ => &self.wild_trie,
    }
  }
  fn bucket(&self, wk: &WildcardKey) -> &[Arc<HookEntry>] {
    match wk {
      WildcardKey::CatchAll => &self.catch_all,
      WildcardKey::SingleAny => &self.single_any,
      WildcardKey::Delimited { delim, segments, .. } => self.slot_for(segments).get_exact(*delim, segments).unwrap_or(&[]),
    }
  }
  fn collect_matching(&self, name: &str) -> Vec<Arc<HookEntry>> {
    self.matching_entries(name).into_owned()
  }
  fn has_match(&self, name: &str, scope: Option<&Scope>, sync_only: bool) -> bool {
    let mut hit = false;
    self.visit_matching(name, |_, _, es| {
      hit = es.iter().any(|h| (!sync_only || h.is_sync_wildcard()) && scope.map_or_else(|| h.is_alive(), |sc| h.check_eligible(sc).is_ok()));
      hit
    });
    hit
  }
  fn count_matching(&self, name: &str, scope: Option<&Scope>) -> usize {
    let mut n = 0;
    self.visit_matching(name, |_, _, es| {
      n += es
        .iter()
        .filter(|h| match scope {
          Some(sc) => h.check_eligible(sc).is_ok(),
          None => h.is_alive(),
        })
        .count();
      false
    });
    n
  }
  fn for_each_pattern(&self, f: impl FnMut(&Arc<str>, &Arc<[Arc<HookEntry>]>)) {
    let mut f = f;
    self.literal_tries.iter().for_each(|t| t.for_each_pattern(&mut f));
    self.wild_trie.for_each_pattern(&mut f);
  }
  fn slot_for_mut(&mut self, segments: &[WildcardSeg]) -> &mut WildPatSlot {
    match segments.first() {
      Some(WildcardSeg::Literal(lit)) => &mut self.literal_tries[wild_prefix_shard(hash_str_const(lit))],
      _ => &mut self.wild_trie,
    }
  }
  fn visit_matching<'a>(&'a self, name: &str, mut f: impl FnMut(usize, &'a str, &'a [Arc<HookEntry>]) -> bool) {
    if (!self.catch_all.is_empty() && f(0, "**", &self.catch_all)) || (self.single_any.is_empty() && self.pattern_count == 0) {
      return;
    }
    let mask = name.bytes().fold(0u8, |m, b| {
      m | match b {
        b'.' => 1,
        b'/' => 2,
        b':' => 4,
        _ => 0,
      }
    });
    if (mask == 0 && !name.is_empty() && !self.single_any.is_empty() && f(1, "*", &self.single_any)) || self.pattern_count == 0 || name.is_empty() {
      return;
    }
    for (di, &delim) in DELIMS.iter().enumerate() {
      if mask != 0 && (mask & (1 << di)) == 0 {
        continue;
      }
      let (seg0, _) = split_segment(name, delim);
      let h0 = if seg0.is_empty() { 0 } else { hash_str_const(seg0) };
      if (!seg0.is_empty() && self.literal_tries[wild_prefix_shard(h0)].visit(delim, Some((seg0, h0)), name, &mut f)) || self.wild_trie.visit(delim, None, name, &mut f) {
        return;
      }
    }
  }
  fn matching_entries<'a>(&'a self, name: &str) -> std::borrow::Cow<'a, [Arc<HookEntry>]> {
    type WildMatch<'b> = (usize, &'b str, &'b [Arc<HookEntry>]);
    let mut first: Option<WildMatch<'a>> = None;
    let mut multi: Option<Vec<WildMatch<'a>>> = None;
    self.visit_matching(name, |depth, pat, es| {
      if let Some(buf) = &mut multi {
        buf.push((depth, pat, es));
      } else if let Some(prev) = first {
        multi = Some(vec![prev, (depth, pat, es)]);
      } else {
        first = Some((depth, pat, es));
      }
      false
    });
    if let Some(mut parts) = multi {
      parts.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
      let mut v = Vec::with_capacity(parts.iter().map(|p| p.2.len()).sum());
      parts.into_iter().for_each(|(_, _, es)| v.extend(es.iter().cloned()));
      v.sort_by_key(|h| h.priority);
      std::borrow::Cow::Owned(v)
    } else {
      std::borrow::Cow::Borrowed(first.map_or(&[], |f| f.2))
    }
  }
}

static EMPTY_WILD_INDEX: LazyLock<Arc<WildcardIndex>> = LazyLock::new(|| Arc::new(WildcardIndex::default()));

struct WildOnlyCache {
  epoch: u64,
  entries: FastMap<&'static str, Arc<WildCache>>,
}
static EMPTY_WILD_ONLY_CACHE: LazyLock<Arc<WildOnlyCache>> = LazyLock::new(|| Arc::new(WildOnlyCache { epoch: 0, entries: FastMap::default() }));

#[repr(align(64))]
struct WildcardRegistry {
  sync_count: AtomicUsize,
  async_count: AtomicUsize,
  sync_epoch: AtomicU64,
  epoch: AtomicU64,
  sync_lock: Mutex<()>,
  async_lock: Mutex<()>,
  wild_cache_lock: Mutex<()>,
  sync_wild_cache: ArcSwap<WildOnlyCache>,
  store: BucketStore<WildcardKey, WildcardIndex>,
}
impl Default for WildcardRegistry {
  fn default() -> Self {
    Self {
      sync_count: AtomicUsize::new(0),
      async_count: AtomicUsize::new(0),
      sync_epoch: AtomicU64::new(0),
      epoch: AtomicU64::new(0),
      sync_lock: Mutex::new(()),
      async_lock: Mutex::new(()),
      wild_cache_lock: Mutex::new(()),
      sync_wild_cache: ArcSwap::new(Arc::clone(&EMPTY_WILD_ONLY_CACHE)),
      store: BucketStore::with_initial(Arc::clone(&EMPTY_WILD_INDEX)),
    }
  }
}
impl WildcardRegistry {
  fn sync_count(&self) -> usize {
    self.sync_count.load(Ordering::Acquire)
  }
  fn has_any(&self) -> bool {
    self.sync_count() > 0 || self.async_count.load(Ordering::Acquire) > 0
  }
  fn sync_epoch(&self) -> u64 {
    self.sync_epoch.load(Ordering::Acquire)
  }
  fn epoch(&self) -> u64 {
    self.epoch.load(Ordering::Acquire)
  }
  fn has_any_for(&self, sync_only: bool) -> bool {
    if sync_only { self.sync_count() > 0 } else { self.has_any() }
  }
  fn epoch_for(&self, sync_only: bool) -> u64 {
    if sync_only { self.sync_epoch() } else { self.epoch() }
  }
  #[inline]
  fn load_index(&self) -> arc_swap::Guard<Arc<WildcardIndex>> {
    self.store.load_snap(Self::apply_dirty)
  }
  #[inline]
  fn load_sync_wild_only(&self, name: &'static str) -> Arc<WildCache> {
    let ep = self.sync_epoch();
    if ep != 0 {
      let c = self.sync_wild_cache.load();
      if c.epoch == ep
        && let Some(wc) = c.entries.get(name)
      {
        return Arc::clone(wc);
      }
    }
    self.resolve_sync_wild_only(name, ep)
  }
  fn bump_epochs(&self, has_sync: bool) {
    if has_sync {
      self.sync_epoch.fetch_add(1, Ordering::Release);
      if !Arc::ptr_eq(&self.sync_wild_cache.load(), &EMPTY_WILD_ONLY_CACHE) {
        self.sync_wild_cache.store(Arc::clone(&EMPTY_WILD_ONLY_CACHE));
      }
    }
    self.epoch.fetch_add(1, Ordering::Release);
  }
  fn insert(&self, wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    let is_sync = entry.is_sync_wildcard();
    let c = self.store.insert_with(|_| wk, priority, entry, prepend, max_guard, |wk| HookSlot::Wildcard(wk.clone(), priority));
    self.bump_epochs(is_sync);
    c
  }
  fn remove_items(&self, items: &[(&WildcardKey, i32, &HookEntry)]) -> bool {
    self.store.remove_items(items, |_| false) && {
      self.bump_epochs(items.iter().any(|(_, _, e)| e.is_sync_wildcard()));
      true
    }
  }
  fn finish_remove(&self, removed: Vec<Arc<HookEntry>>) -> Vec<Arc<HookEntry>> {
    if !removed.is_empty() {
      self.bump_epochs(removed.iter().any(|e| e.is_sync_wildcard()));
    }
    removed
  }
  fn remove_for_key(&self, wk: &WildcardKey, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    self.finish_remove(self.store.remove_matching_key(wk, pred, |_| false))
  }
  fn remove_matching(&self, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    self.finish_remove(self.store.remove_matching_all(pred, |_, _| false))
  }
  fn apply_key(next: &mut WildcardIndex, wk: &WildcardKey, bucket: Option<&TopicBuckets>) {
    match wk {
      WildcardKey::CatchAll => next.catch_all = bucket.map_or_else(|| Arc::from([]), |b| b.flatten().into()),
      WildcardKey::SingleAny => next.single_any = bucket.map_or_else(|| Arc::from([]), |b| b.flatten().into()),
      WildcardKey::Delimited { delim, segments, pattern } => match bucket {
        Some(bp) => {
          if next.slot_for_mut(segments).insert(*delim, segments, Arc::clone(pattern), bp.flatten().into()) {
            next.pattern_count += 1;
          }
        }
        None => {
          if next.slot_for_mut(segments).remove(*delim, segments) {
            next.pattern_count = next.pattern_count.saturating_sub(1);
          }
        }
      },
    }
  }
  fn apply_dirty(st: &mut DirtyBuckets<WildcardKey>, cur: Arc<WildcardIndex>) -> Arc<WildcardIndex> {
    let mut cur = cur;
    let next = Arc::make_mut(&mut cur);
    st.dirty_keys.drain_keys(|wk| Self::apply_key(next, &wk, st.buckets.get(&wk).map(|b| &b.buckets).filter(|b| !b.is_empty())));
    if next.catch_all.is_empty() && next.single_any.is_empty() && next.pattern_count == 0 { Arc::clone(&EMPTY_WILD_INDEX) } else { cur }
  }
  fn filter_sync_wilds(entries: &[Arc<HookEntry>]) -> Option<Arc<[Arc<HookEntry>]>> {
    if entries.iter().all(|h| h.is_sync_wildcard()) {
      Some(Arc::from(entries))
    } else {
      let v: Vec<_> = entries.iter().filter(|h| h.is_sync_wildcard()).cloned().collect();
      (!v.is_empty()).then(|| Arc::from(v))
    }
  }
  #[cold]
  fn resolve_sync_wild_only(&self, name: &'static str, cur_epoch: u64) -> Arc<WildCache> {
    let merged = (self.sync_count() > 0)
      .then(|| {
        let idx = self.load_index();
        let m = idx.matching_entries(name);
        (!m.is_empty()).then(|| Self::filter_sync_wilds(&m)).flatten()
      })
      .flatten();
    let wc = WildCache::from_merged(cur_epoch, merged);
    if cur_epoch != 0 && self.sync_epoch() == cur_epoch {
      let _lk = lock(&self.wild_cache_lock);
      if self.sync_epoch() == cur_epoch {
        let cur = self.sync_wild_cache.load();
        let mut entries = if cur.epoch == cur_epoch {
          if let Some(existing) = cur.entries.get(name) {
            return Arc::clone(existing);
          }
          if cur.entries.len() >= MAX_WILD_ONLY_CACHE_ENTRIES {
            return wc;
          }
          cur.entries.clone()
        } else {
          FastMap::with_capacity_and_hasher(4, FastBuildHasher::default())
        };
        entries.insert(name, Arc::clone(&wc));
        self.sync_wild_cache.store(Arc::new(WildOnlyCache { epoch: cur_epoch, entries }));
        if self.sync_epoch() != cur_epoch {
          self.sync_wild_cache.store(Arc::clone(&EMPTY_WILD_ONLY_CACHE));
        }
      }
    }
    wc
  }
}

enum MergedEntries {
  Exact(Arc<HookSnap>),
  Merged(Arc<[Arc<HookEntry>]>),
  Owned(Vec<Arc<HookEntry>>),
}
impl Deref for MergedEntries {
  type Target = [Arc<HookEntry>];
  fn deref(&self) -> &Self::Target {
    match self {
      Self::Exact(s) => &s.entries,
      Self::Merged(s) => s,
      Self::Owned(v) => v,
    }
  }
}

struct OnceGuard<'a> {
  bus: &'a EventBus,
  fired: Vec<Arc<HookEntry>>,
}
impl Drop for OnceGuard<'_> {
  fn drop(&mut self) {
    if self.fired.is_empty() {
      return;
    }
    self.bus.cleanup_once(&self.fired);
    for h in &self.fired {
      h.teardown(true);
    }
  }
}

struct SharedOnceGuard<'a> {
  bus: &'a EventBus,
  fired: Arc<Mutex<Vec<Arc<HookEntry>>>>,
}
impl Drop for SharedOnceGuard<'_> {
  fn drop(&mut self) {
    let to_clean = std::mem::take(&mut *lock(&self.fired));
    if !to_clean.is_empty() {
      let mut guard = self.bus.once_guard();
      guard.fired = to_clean;
    }
  }
}

trait SyncEmitter {
  type Key: EventKey;
  type Arg<'a>;
  type Out;
  const EMPTY: Self::Out;
  fn run_snap<const CLEAN: bool>(bus: &EventBus, shard: &EventShard, snap: &HookSnap, wild: Option<&WildCache>, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, Box<AggregateError>>;
  fn run_wild_cache(bus: &EventBus, wc: &WildCache, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, Box<AggregateError>>;
  fn run_traced(bus: &EventBus, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, Box<AggregateError>>;
}
struct SyncDispatch<E>(std::marker::PhantomData<E>);
impl<E: EventKey<Mode = SyncMode>> SyncDispatch<E> {
  #[inline(never)]
  fn dispatch_fast_fallback(fast: &FastSync<E::Payload>, shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    EventBus::run_fast_sync::<E::Payload>(E::NAME, fast, snap, arg, &shard.dispose_epoch, scope)
  }
  #[cold]
  #[inline(never)]
  fn dispatch_slow_fallback(bus: &EventBus, snap: &HookSnap, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.dispatch_sync_slice::<E>(&snap.entries, scope, arg).map_err(Box::new)
  }
}
impl<E: EventKey<Mode = SyncMode>> SyncEmitter for SyncDispatch<E> {
  type Key = E;
  type Arg<'a> = &'a E::Payload;
  type Out = usize;
  const EMPTY: usize = 0;
  #[inline(always)]
  fn run_snap<const CLEAN: bool>(bus: &EventBus, shard: &EventShard, snap: &HookSnap, wild: Option<&WildCache>, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    if !CLEAN
      && let Some(wc) = wild
      && wc.merged.is_some()
    {
      return Self::run_wild_cache(bus, wc, scope, arg);
    }
    if let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastSync<E::Payload>>()) {
      if snap.all_unscoped
        && ((CLEAN && snap.dispose_epoch != u64::MAX) || shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch)
        && let [f] = fast.as_ref()
      {
        return match std::panic::catch_unwind(AssertUnwindSafe(|| f(arg))) {
          Ok(None) => Ok(1),
          Ok(Some(err)) => Err(EventBus::agg_one_box(E::NAME, *err)),
          Err(p) => Err(EventBus::agg_panic_box(E::NAME, p)),
        };
      }
      return Self::dispatch_fast_fallback(fast, shard, snap, scope, arg);
    }
    Self::dispatch_slow_fallback(bus, snap, scope, arg)
  }
  #[inline(always)]
  fn run_wild_cache(bus: &EventBus, wc: &WildCache, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    let Some(merged) = wc.merged.as_deref() else {
      return Ok(0);
    };
    bus.dispatch_sync_slice::<E>(merged, scope, arg).map_err(Box::new)
  }
  #[cold]
  fn run_traced(bus: &EventBus, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.finish_traced_sync(scope, bus.emit_traced_in_scope::<E>(scope, arg), |r| r.called.len())
  }
}
struct MutSyncDispatch<E>(std::marker::PhantomData<E>);
impl<E: EventKey<Mode = MutSyncMode>> MutSyncDispatch<E> {
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn finish_fast_two_err(
    shard: &EventShard, snap: &HookSnap, f1: &TypedMutSync<E::Payload>, arg: &mut &mut E::Payload, ctrl: &mut EventControl, ran_f1: bool, err0: Option<Box<ErrMsg>>,
    res: std::thread::Result<Option<Box<ErrMsg>>>,
  ) -> Result<usize, Box<AggregateError>> {
    let mut errs = None;
    if let Some(e) = err0 {
      EventBus::push_err(&mut errs, *e);
    }
    match res {
      Err(p) => {
        EventBus::push_err(&mut errs, CoreError::from_panic(p, E::NAME).to_string());
        if !ran_f1 && !ctrl.is_propagation_stopped() && (shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch || snap.entries[1].is_alive()) {
          match std::panic::catch_unwind(AssertUnwindSafe(|| f1(arg, ctrl))) {
            Ok(Some(e)) => EventBus::push_err(&mut errs, *e),
            Ok(None) => {}
            Err(p2) => EventBus::push_err(&mut errs, CoreError::from_panic(p2, E::NAME).to_string()),
          }
        }
      }
      Ok(Some(e)) => EventBus::push_err(&mut errs, *e),
      Ok(None) => {}
    }
    errs.map_or_else(|| Ok(usize::from(ctrl.is_propagation_stopped())), |e| Err(Box::new(EventBus::agg_many(E::NAME, *e))))
  }
  #[cold]
  #[inline(never)]
  fn dispatch_fast_fallback(fast: &FastMutSync<E::Payload>, shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    EventBus::run_fast_mut_sync::<E::Payload>(E::NAME, fast, snap, arg, &shard.dispose_epoch, scope).map(usize::from)
  }
  #[cold]
  #[inline(never)]
  fn dispatch_slow_fallback(bus: &EventBus, snap: &HookSnap, scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.dispatch_mut_sync_slice::<E>(&snap.entries, scope, arg).map(usize::from).map_err(Box::new)
  }
}
impl<E: EventKey<Mode = MutSyncMode>> SyncEmitter for MutSyncDispatch<E> {
  type Key = E;
  type Arg<'a> = &'a mut E::Payload;
  type Out = usize;
  const EMPTY: usize = 0;
  #[inline(always)]
  fn run_snap<const CLEAN: bool>(bus: &EventBus, shard: &EventShard, snap: &HookSnap, wild: Option<&WildCache>, scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    if !CLEAN
      && let Some(wc) = wild
      && wc.merged.is_some()
    {
      return Self::run_wild_cache(bus, wc, scope, arg);
    }
    if let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutSync<E::Payload>>()) {
      if CLEAN
        && snap.all_unscoped
        && snap.dispose_epoch != u64::MAX
        && let [f0, f1] = fast.as_ref()
      {
        let mut ctrl = EventControl::default();
        let (mut ran_f1, mut err0) = (false, None);
        let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
          if let Some(e) = f0(arg, &mut ctrl) {
            err0 = Some(e);
          }
          if !ctrl.is_propagation_stopped() && (shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch || EventBus::check_entry_alive_cold(&snap.entries[1])) {
            ran_f1 = true;
            return f1(arg, &mut ctrl);
          }
          None
        }));
        if let Ok(None) = res
          && err0.is_none()
        {
          return Ok(usize::from(ctrl.is_propagation_stopped()));
        }
        return Self::finish_fast_two_err(shard, snap, f1, arg, &mut ctrl, ran_f1, err0, res);
      }
      return Self::dispatch_fast_fallback(fast, shard, snap, scope, arg);
    }
    Self::dispatch_slow_fallback(bus, snap, scope, arg)
  }
  #[inline(always)]
  fn run_wild_cache(bus: &EventBus, wc: &WildCache, scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    let Some(merged) = wc.merged.as_deref() else {
      return Ok(0);
    };
    bus.dispatch_mut_sync_slice::<E>(merged, scope, arg).map(usize::from).map_err(Box::new)
  }
  #[cold]
  fn run_traced(bus: &EventBus, scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.finish_traced_sync(scope, bus.emit_mut_traced_in_scope::<E>(scope, arg), |r| usize::from(r.is_propagation_stopped()))
  }
}

struct WaitWhenState<T, P> {
  name: &'static str,
  predicate: P,
  tx: Mutex<Option<tokio::sync::oneshot::Sender<T>>>,
  disp: Arc<OnceLock<Weak<EffectEntry>>>,
  matched: Arc<AtomicBool>,
}
impl<T, P> WaitWhenState<T, P> {
  fn finish(&self, val: Option<T>) {
    let sender = lock(&self.tx).take();
    if sender.is_some() || val.is_none() {
      self.matched.store(true, Ordering::SeqCst);
      if let (Some(s), Some(v)) = (sender, val) {
        let _ = s.send(v);
      }
      if let Some(entry) = self.disp.get().and_then(Weak::upgrade) {
        let _ = Disposable { entry }.dispose_sync();
      }
    }
  }
  fn handle<V, R: ?Sized>(&self, val: V, pred_ref: impl FnOnce(&V) -> &R, into_val: impl FnOnce(V) -> T) -> Result<(), CoreError>
  where
    P: Fn(&R) -> bool,
  {
    if !self.matched.load(Ordering::Acquire) {
      match catch_sync(self.name, || Ok((self.predicate)(pred_ref(&val)))) {
        Ok(true) => self.finish(Some(into_val(val))),
        Ok(false) => {}
        Err(err) => {
          self.finish(None);
          return Err(err);
        }
      }
    }
    Ok(())
  }
}
fn wait_when<T: Send + 'static, P: Send + Sync + 'static>(
  name: &'static str, predicate: P, signal: Option<AbortSignal>, register: impl FnOnce(WaitWhenState<T, P>) -> Result<Disposable, CoreError>,
) -> BoxFuture<'static, Result<T, CoreError>> {
  wait_with(signal, |tx| {
    let disp: Arc<OnceLock<Weak<EffectEntry>>> = Arc::new(OnceLock::new());
    let matched = Arc::new(AtomicBool::new(false));
    let st = WaitWhenState { name, predicate, tx, disp: Arc::clone(&disp), matched: Arc::clone(&matched) };
    let d = register(st)?;
    let _ = disp.set(Arc::downgrade(&d.entry));
    std::sync::atomic::fence(Ordering::SeqCst);
    if matched.load(Ordering::SeqCst) {
      let _ = d.dispose_sync();
    }
    Ok(d)
  })
}

pub(super) struct EventBus {
  id: u64,
  hasher: FastBuildHasher,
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
    let hasher = FastBuildHasher::default();
    Self {
      id: NEXT_BUS_ID.fetch_add(1, Ordering::Relaxed),
      hasher,
      wildcards: WildcardRegistry::default(),
      live_hooks: CachePadded(AtomicUsize::new(0)),
      max_listeners: AtomicUsize::new(0),
      max_listeners_gen: AtomicU64::new(1),
      max_listeners_hook: ArcSwapOption::empty(),
      listener_observer: ArcSwapOption::empty(),
      observer_active: AtomicBool::new(false),
      trace_active: CachePadded(AtomicBool::new(false)),
      trace_state: Mutex::new(TracerState::default()),
      shards: std::array::from_fn(|_| EventShard::new()),
    }
  }
}
#[repr(align(64))]
struct EventTlsSlot {
  bus_id: u64,
  ver: u64,
  name: &'static str,
  snap: Option<Arc<HookSnap>>,
  shard_idx: u16,
}

const EMPTY_TLS_SLOT: EventTlsSlot = EventTlsSlot { bus_id: 0, ver: 0, name: "", snap: None, shard_idx: 0 };

thread_local! {
  static EVENT_TLS_BUS_MASK: Cell<u64> = const { Cell::new(0) };
  static EVENT_TLS_PENDING_PURGE: Cell<u64> = const { Cell::new(0) };
  static EVENT_TLS_CACHE: RefCell<[EventTlsSlot; EVENT_TLS_SLOTS]> = const { RefCell::new([const { EMPTY_TLS_SLOT }; EVENT_TLS_SLOTS]) };
}

#[cold]
#[inline(never)]
fn cold_str_eq(a: &str, b: &str) -> bool {
  a == b
}

#[inline(always)]
const fn tls_slot_idx(bus_id: u64, name_hash: u64) -> usize {
  ((bus_id ^ name_hash ^ (name_hash >> 32)) as usize) & (EVENT_TLS_SLOTS - 1)
}

#[inline(always)]
const fn bus_mask_bit(bus_id: u64) -> u64 {
  1u64 << (bus_id & 63)
}

impl EventTlsSlot {
  fn clear(&mut self) {
    (self.bus_id, self.ver, self.snap) = (0, 0, None);
  }
}

fn mutate_tls_cold(defer_bits: u64, f: impl FnOnce(&mut [EventTlsSlot; EVENT_TLS_SLOTS])) {
  let _ = EVENT_TLS_CACHE.try_with(|cell| {
    if let Ok(mut slots) = cell.try_borrow_mut() {
      f(&mut slots);
      let mask = slots.iter().filter(|s| s.snap.is_some()).fold(0u64, |m, s| m | bus_mask_bit(s.bus_id));
      EVENT_TLS_BUS_MASK.set(mask);
    } else if defer_bits != 0 {
      EVENT_TLS_PENDING_PURGE.set(EVENT_TLS_PENDING_PURGE.get() | defer_bits);
    }
  });
}

#[inline(always)]
fn purge_slot_tls_fast(bus_id: u64, name_hash: u64) {
  let bit = bus_mask_bit(bus_id);
  if (EVENT_TLS_BUS_MASK.get() & bit) != 0 {
    purge_slot_tls_cold(bus_id, tls_slot_idx(bus_id, name_hash), bit);
  }
}

#[cold]
#[inline(never)]
fn purge_slot_tls_cold(bus_id: u64, idx: usize, bit: u64) {
  mutate_tls_cold(bit, |slots| {
    let slot = &mut slots[idx & (EVENT_TLS_SLOTS - 1)];
    if slot.bus_id == bus_id {
      slot.clear();
    }
  });
}

#[inline(always)]
pub(super) fn purge_bus_tls_fast(bus_id: u64) {
  let bit = bus_mask_bit(bus_id);
  if (EVENT_TLS_BUS_MASK.get() & bit) != 0 {
    purge_bus_tls_cold(bus_id, bit);
  }
}

#[cold]
#[inline(never)]
fn purge_bus_tls_cold(bus_id: u64, bit: u64) {
  mutate_tls_cold(bit, |slots| slots.iter_mut().filter(|s| s.bus_id == bus_id).for_each(EventTlsSlot::clear));
}

#[cold]
#[inline(never)]
fn evict_tls_slot_cold(idx: usize) {
  let pending = EVENT_TLS_PENDING_PURGE.replace(0);
  mutate_tls_cold(pending, |slots| {
    if idx < EVENT_TLS_SLOTS {
      slots[idx].clear();
    }
    if pending != 0 {
      slots.iter_mut().filter(|s| s.snap.is_some() && (pending & bus_mask_bit(s.bus_id)) != 0).for_each(EventTlsSlot::clear);
    }
  });
}

impl Drop for EventBus {
  fn drop(&mut self) {
    purge_bus_tls_fast(self.id);
  }
}

impl EventBus {
  #[inline(always)]
  pub(super) fn id(&self) -> u64 {
    self.id
  }
  fn is_tracing(&self) -> bool {
    self.trace_active.load(Ordering::Acquire)
  }
  fn has_observer(&self) -> bool {
    self.observer_active.load(Ordering::Acquire)
  }
  fn is_observed_or_tracing(&self) -> bool {
    self.is_tracing() || self.has_observer()
  }
  fn load_observer(&self) -> Option<Arc<ListenerObserverHook>> {
    self.has_observer().then(|| self.listener_observer.load_full()).flatten()
  }
  fn sync_trace_flag(&self, enabled: bool) {
    self.trace_active.store(enabled, Ordering::Release);
    self.set_shards_version_bit(TRACE_ACTIVE_BIT, enabled || self.has_observer());
  }
  fn set_listener_observer(&self, hook: Option<Arc<ListenerObserverHook>>) {
    let st = lock(&self.trace_state);
    let has_obs = hook.is_some();
    self.listener_observer.store(hook);
    self.observer_active.store(has_obs, Ordering::Release);
    self.set_shards_version_bit(TRACE_ACTIVE_BIT, st.active() || has_obs);
  }
  fn set_tracing(&self, enabled: bool) {
    let mut st = lock(&self.trace_state);
    let was = st.active();
    st.manual_enabled = enabled;
    if was != st.active() {
      self.sync_trace_flag(st.active());
    }
  }
  fn end_trace_session(&self) {
    let mut st = lock(&self.trace_state);
    st.sessions = st.sessions.saturating_sub(1);
    if !st.active() {
      self.sync_trace_flag(false);
      st.reset_buf();
    }
  }
  fn set_trace_limit(&self, limit: usize) {
    let mut st = lock(&self.trace_state);
    st.max_dispatches = limit;
    st.trim_to(limit);
  }
  fn clear_manual_trace(&self) {
    let mut st = lock(&self.trace_state);
    if st.sessions == 0 {
      st.reset_buf();
    } else {
      st.manual_start_seq = st.next_seq();
    }
  }
  fn shard_idx_hashed(&self, name_hash: u64) -> usize {
    let h = name_hash ^ self.hasher.0;
    ((h ^ (h >> 32)) as usize) & (EVENT_SHARDS - 1)
  }
  fn shard_hashed(&self, name_hash: u64) -> &EventShard {
    &self.shards[self.shard_idx_hashed(name_hash)]
  }
  fn has_any_hooks(&self) -> bool {
    self.live_hooks.load(Ordering::Acquire) > 0
  }
  fn once_guard(&self) -> OnceGuard<'_> {
    OnceGuard { bus: self, fired: Vec::new() }
  }
  fn snapshot_hashed(&self, name_hash: u64, name: &str) -> Option<Arc<HookSnap>> {
    self.shard_hashed(name_hash).load_snap().get(name).cloned()
  }
  fn exact_count_hashed(&self, name_hash: u64, name: &str, scope: Option<&Scope>) -> usize {
    let shard = self.shard_hashed(name_hash);
    shard.load_snap().get(name).map_or(0, |snap| {
      if !snap.has_capped && shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch && (scope.is_none() || snap.all_unscoped) {
        snap.entries.len()
      } else {
        snap.entries.iter().filter(|h| scope.map_or_else(|| h.is_alive(), |sc| h.check_eligible(sc).is_ok())).count()
      }
    })
  }
  fn set_shards_version_bit(&self, bit: u64, active: bool) {
    self.shards.iter().for_each(|sh| sh.store.set_version_bit(bit, active))
  }
  fn with_snap_hashed<R>(&self, name_hash: u64, name: &str, default: R, f: impl FnOnce(&HookSnap) -> R) -> R {
    self.shard_hashed(name_hash).load_snap().get(name).map_or(default, |sn| f(sn))
  }
  fn has_any_for_hashed(&self, name_hash: u64, name: &str, scope: Option<&Scope>, sync_only: bool) -> bool {
    if self.live_hooks.load(Ordering::Acquire) == 0 {
      return false;
    }
    if let Some(wk) = Self::parse_wild_name(name) {
      return self.wildcards.has_any_for(sync_only)
        && self.wildcards.load_index().bucket(&wk).iter().any(|h| (!sync_only || h.is_sync_wildcard()) && scope.map_or_else(|| h.is_alive(), |sc| h.check_eligible(sc).is_ok()));
    }
    let shard = self.shard_hashed(name_hash);
    shard.load_snap().get(name).is_some_and(|snap| {
      if (scope.is_none() || snap.all_unscoped) && !snap.has_capped && shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch {
        !snap.entries.is_empty()
      } else {
        snap.entries.iter().any(|h| scope.map_or_else(|| h.is_alive(), |sc| h.check_eligible(sc).is_ok()))
      }
    }) || (self.wildcards.has_any_for(sync_only) && self.wildcards.load_index().has_match(name, scope, sync_only))
  }
  fn count_hashed(&self, name_hash: u64, name: &str, scope: Option<&Scope>) -> usize {
    if !self.wildcards.has_any() {
      return self.exact_count_hashed(name_hash, name, scope);
    }
    let idx = self.wildcards.load_index();
    Self::parse_wild_name(name).map_or_else(
      || self.exact_count_hashed(name_hash, name, scope) + idx.count_matching(name, scope),
      |wk| idx.bucket(&wk).iter().filter(|h| scope.map_or_else(|| h.is_alive(), |sc| h.check_eligible(sc).is_ok())).count(),
    )
  }
  fn listeners(&self, name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
    if let Some(wk) = Self::parse_wild_name(name) {
      if self.wildcards.has_any() { Self::map_listener_infos(self.wildcards.load_index().bucket(&wk), name, scope, only_matching) } else { Vec::new() }
    } else {
      self.merged_entries_hashed(hash_str_const(name), name).map_or_else(Vec::new, |e| Self::map_listener_infos(&e, name, scope, only_matching))
    }
  }
  fn remove_entry(&self, entry: &HookEntry) {
    match entry.slot.get() {
      Some(HookSlot::Exact(nh, name, prio)) => _ = self.shard_hashed(*nh).remove_items(&[(name, *prio, entry)]),
      Some(HookSlot::Wildcard(wk, prio)) => _ = self.wildcards.remove_items(&[(wk, *prio, entry)]),
      None => {}
    }
  }
  #[inline(always)]
  fn emit_in_scope_counted<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> Result<usize, AggregateError> {
    self.emit_sync_generic::<SyncDispatch<E>>(scope, payload).map_err(|e| *e)
  }
  #[inline(always)]
  fn emit_mut_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.emit_sync_generic::<MutSyncDispatch<E>>(scope, payload).map(|v| v != 0).map_err(|e| *e)
  }
  fn emit_traced_in_scope<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> DispatchReport {
    self.run_traced_sync::<E>(EventListenerKind::Sync, scope, |h, _| Self::dispatch_sync::<E>(h, payload))
  }
  fn emit_mut_traced_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> DispatchReport {
    self.run_traced_sync::<E>(EventListenerKind::MutSync, scope, |h, ctrl| Self::dispatch_mut_sync::<E>(h, payload, ctrl))
  }
  async fn emit_async_traced_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport {
    let entries = self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
    self.run_async_entries::<true, E>(entries.as_deref(), scope, payload, concurrency).await.1.unwrap_or_else(|| DispatchReport::empty(E::NAME))
  }
  async fn emit_mut_async_traced_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> (Option<E::Payload>, DispatchReport) {
    let entries = self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
    let (res, rep) = self.run_mut_async_entries::<true, E>(entries.as_deref(), scope, payload).await;
    (res.ok().map(|(p, _)| p), rep.unwrap_or_else(|| DispatchReport::empty(E::NAME)))
  }
  fn parse_wild_name(name: &str) -> Option<WildcardKey> {
    name.contains('*').then(|| parse_wildcard_pattern(name).ok()).flatten()
  }
  fn map_listener_infos(entries: &[Arc<HookEntry>], fallback_name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
    entries
      .iter()
      .filter(|h| h.is_alive())
      .filter_map(|h| {
        let m = h.matches(scope);
        (!only_matching || m).then(|| h.to_info(fallback_name, m))
      })
      .collect()
  }
  #[inline]
  fn is_compatible<E: EventKey>(h: &HookEntry, expected: EventListenerKind, allow_async_wild: bool) -> bool {
    (if allow_async_wild { h.is_wildcard() } else { h.is_sync_wildcard() }) || (h.handler.kind() == expected && h.payload_ty == TypeId::of::<E::Payload>())
  }
  #[inline]
  fn dispatch_wild_or_err<E: EventKey>(h: &HookEntry, payload: &E::Payload, expected: EventListenerKind) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(slot) => slot.load().as_deref().map_or(Ok(()), |f| f(&WildcardEvent { name: E::NAME, payload })),
      HookHandler::StreamWildcard(slot) => {
        if let Some(tx) = slot.load().as_deref() {
          tx.send_sync(AsyncWildcardEvent { name: E::NAME, payload: unit_arc() });
        }
        Ok(())
      }
      _ => Err(mismatch_err::<E>(h, expected, "output")),
    }
  }
  #[inline]
  fn dispatch_sync<E: EventKey<Mode = SyncMode>>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
    if h.payload_ty == TypeId::of::<E::Payload>()
      && let Some(typed) = h.handler.typed_ref(EventListenerKind::Sync)
    {
      typed
        .downcast_ref::<TypedSyncEmit<E::Payload>>()
        .map_or_else(|| Err(mismatch_err::<E>(h, EventListenerKind::Sync, "output")), |f| catch_sync(E::NAME, || f(payload).map_or(Ok(()), |e| Err(CoreError::Custom(*e)))))
    } else {
      Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::Sync)
    }
  }
  #[inline]
  fn dispatch_mut_sync<E: EventKey<Mode = MutSyncMode>>(h: &HookEntry, payload: &mut E::Payload, control: &mut EventControl) -> Result<(), CoreError> {
    if h.payload_ty == TypeId::of::<E::Payload>()
      && let Some(typed) = h.handler.typed_ref(EventListenerKind::MutSync)
    {
      typed
        .downcast_ref::<TypedMutSync<E::Payload>>()
        .map_or_else(|| Err(mismatch_err::<E>(h, EventListenerKind::MutSync, "output")), |f| catch_sync(E::NAME, || f(payload, control).map_or(Ok(()), |e| Err(CoreError::Custom(*e)))))
    } else {
      Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::MutSync)
    }
  }
  #[cold]
  fn agg_one(name: &str, err: ErrMsg) -> AggregateError {
    AggregateError::new(name, vec![err])
  }
  #[cold]
  fn push_err(errors: &mut Option<Box<ErrList>>, msg: String) {
    errors.get_or_insert_with(|| Box::new(Vec::new())).push(msg)
  }
  #[cold]
  fn agg_many(name: &str, errs: ErrList) -> AggregateError {
    AggregateError::new(name, errs)
  }
  #[inline]
  fn finish_err_list<T>(name: &str, ok: T, errs: Option<Box<ErrList>>) -> Result<T, AggregateError> {
    errs.map_or(Ok(ok), |errs| Err(Self::agg_many(name, *errs)))
  }
  #[cold]
  #[inline(never)]
  fn agg_one_box(name: &str, err: ErrMsg) -> Box<AggregateError> {
    Box::new(AggregateError::new(name, vec![err]))
  }
  #[cold]
  #[inline(never)]
  fn agg_panic_box(name: &str, payload: Box<dyn Any + Send>) -> Box<AggregateError> {
    Box::new(AggregateError::new(name, vec![CoreError::from_panic(payload, name).to_string()]))
  }
  #[inline(always)]
  fn run_fast_sync<P>(name: &str, fast: &FastSync<P>, snap: &HookSnap, payload: &P, bus_disp_ep: &AtomicU64, scope: &Scope) -> Result<usize, Box<AggregateError>> {
    Self::run_fast_slice(name, snap, bus_disp_ep, scope, fast, &mut (), |f, _| f(payload), |_| false)
  }
  #[inline(always)]
  fn run_fast_mut_sync<P>(name: &str, fast: &FastMutSync<P>, snap: &HookSnap, payload: &mut P, bus_disp_ep: &AtomicU64, scope: &Scope) -> Result<bool, Box<AggregateError>> {
    let mut c = EventControl::default();
    Self::run_fast_slice(name, snap, bus_disp_ep, scope, fast, &mut c, |f, ctrl| f(payload, ctrl), EventControl::is_propagation_stopped)?;
    Ok(c.is_propagation_stopped())
  }
  #[inline(always)]
  fn lookup_shard_snap<'a>(guard: &'a ShardSnap, name: &'static str) -> Option<&'a Arc<HookSnap>> {
    match guard {
      ShardSnap::Single(k, v) if (std::ptr::eq(k.as_ptr(), name.as_ptr()) && k.len() == name.len()) || *k == name => Some(v),
      ShardSnap::Map(m) => m.get(name),
      ShardSnap::Empty | ShardSnap::Single(..) => None,
    }
  }
  #[cold]
  fn finish_traced_sync(&self, scope: &Scope, report: DispatchReport, val: impl FnOnce(&DispatchReport) -> usize) -> Result<usize, Box<AggregateError>> {
    let out = val(&report);
    let errs: Vec<String> = report.called.iter().filter_map(|t| t.error.clone()).collect();
    let res = if errs.is_empty() { Ok(out) } else { Err(Box::new(AggregateError::new(&report.event, errs))) };
    self.record_trace(scope, report);
    res
  }
  #[cold]
  #[inline(never)]
  fn warn_max_listeners(&self, event: &str, count: usize, max: usize, fiber: &Fiber) {
    let warning = MaxListenersWarning { event: event.to_owned(), count, max, fiber_id: fiber.id(), fiber_name: fiber.name() };
    if let Some(hook) = self.max_listeners_hook.load().as_deref() {
      let _ = std::panic::catch_unwind(AssertUnwindSafe(|| (hook.0)(&warning)));
    } else {
      eprintln!("[cordis] max listeners ({max}) exceeded for event \"{}\" ({count} listeners, fiber #{} <{}>)", warning.event, warning.fiber_id, warning.fiber_name);
    }
  }
  fn start_trace_session(self: &Arc<Self>, scope: Scope) -> EventTraceSession {
    let mut st = lock(&self.trace_state);
    let was = st.active();
    st.sessions += 1;
    let start_seq = st.next_seq();
    if !was {
      self.sync_trace_flag(true);
    }
    EventTraceSession { bus: Arc::clone(self), start_seq: AtomicU64::new(start_seq), scope }
  }
  #[cold]
  fn record_trace(&self, scope: &Scope, report: DispatchReport) {
    if !self.is_tracing() {
      return;
    }
    let mut st = lock(&self.trace_state);
    if !st.active() {
      return;
    }
    if st.max_dispatches == 0 {
      st.base_seq += 1;
      return;
    }
    let cap = st.max_dispatches - 1;
    st.trim_to(cap);
    st.dispatches.push_back((scope.clone(), report));
  }
  #[cold]
  fn record_skipped_trace(&self, event_hash: u64, event: &str, scope: &Scope, sync_only: bool) {
    let skipped = self
      .merged_entries_hashed(event_hash, event)
      .map(|entries| entries.iter().filter(|h| !(sync_only && h.is_async_only_wildcard())).filter_map(|h| h.check_eligible(scope).err().map(|r| h.to_skipped(event, r))).collect())
      .unwrap_or_default();
    self.record_trace(scope, DispatchReport { event: event.to_owned(), called: Vec::new(), skipped, stopped_by: None, total_duration: Duration::ZERO });
  }
  fn for_each_bucket(&self, mut f: impl FnMut(&str, &[Arc<HookEntry>])) {
    for shard in &self.shards {
      shard.load_snap().for_each(|k, s| f(k, &s.entries));
    }
    if self.wildcards.has_any() {
      let idx = self.wildcards.load_index();
      f("**", &idx.catch_all);
      f("*", &idx.single_any);
      idx.for_each_pattern(|pattern, entries| f(pattern, entries));
    }
  }
  fn all_live_listeners(&self, called_ids: Option<&FastSet<u64>>, scope: &Scope, only_matching: bool, include_all_scopes: bool) -> Vec<ListenerInfo> {
    let mut groups: Vec<(String, Vec<ListenerInfo>)> = Vec::new();
    self.for_each_bucket(|name, entries| {
      let mut group = Vec::new();
      for h in entries.iter().filter(|h| h.is_alive() && called_ids.is_none_or(|ids| !ids.contains(&h.id))) {
        let m = h.matches(scope);
        if (!only_matching || m) && (include_all_scopes || m || scope.hears(&h.scope)) {
          group.push(h.to_info(name, m));
        }
      }
      if !group.is_empty() {
        groups.push((name.to_owned(), group));
      }
    });
    groups.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    groups.into_iter().flat_map(|(_, g)| g).collect()
  }
  fn build_trace_report(&self, start_seq: Option<u64>, scope: &Scope) -> EventTraceReport {
    let (dispatches, dropped_dispatches): (Vec<DispatchReport>, u64) = {
      let st = lock(&self.trace_state);
      let effective_start = start_seq.unwrap_or(st.manual_start_seq);
      let dropped = st.base_seq.saturating_sub(effective_start);
      let offset = effective_start.saturating_sub(st.base_seq) as usize;
      let list = if offset < st.dispatches.len() { st.dispatches.iter().skip(offset).filter(|(sc, _)| scope.hears(sc)).map(|(_, rep)| rep.clone()).collect() } else { Vec::new() };
      (list, dropped)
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
    let not_called = self.all_live_listeners(Some(&called_ids), scope, false, false);
    EventTraceReport { dispatches, called, not_called, skipped, orphaned_events, total_duration, dropped_dispatches }
  }
  #[inline(always)]
  fn delta_wild_count(&self, count: &AtomicUsize, lock_mu: &Mutex<()>, bit: u64, add: bool) {
    let fast =
      if add { count.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n > 0).then_some(n + 1)) } else { count.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n > 1).then_some(n - 1)) };
    if fast.is_err() {
      let _lk = lock(lock_mu);
      if add {
        if count.load(Ordering::Acquire) == 0 {
          self.set_shards_version_bit(bit, true);
        }
        count.fetch_add(1, Ordering::AcqRel);
      } else if count.fetch_sub(1, Ordering::AcqRel) == 1 {
        self.set_shards_version_bit(bit, false);
      }
    }
  }
  #[inline(always)]
  fn delta_live(&self, wild: WildcardKind, add: bool) {
    if add {
      self.live_hooks.fetch_add(1, Ordering::AcqRel);
    } else {
      self.live_hooks.fetch_sub(1, Ordering::AcqRel);
    }
    if matches!(wild, WildcardKind::Sync | WildcardKind::Both) {
      self.delta_wild_count(&self.wildcards.sync_count, &self.wildcards.sync_lock, WILD_ACTIVE_BIT, add);
    }
    if matches!(wild, WildcardKind::Async | WildcardKind::Both) {
      self.delta_wild_count(&self.wildcards.async_count, &self.wildcards.async_lock, ASYNC_WILD_ACTIVE_BIT, add);
    }
  }
  pub(super) fn dispose_hook(&self, entry: &HookEntry) -> bool {
    if entry.state.swap(STATE_DEAD, Ordering::AcqRel) == STATE_DEAD {
      return false;
    }
    let exact_hash = if let Some(HookSlot::Exact(name_hash, ..)) = entry.slot.get() {
      let shard = self.shard_hashed(*name_hash);
      shard.dispose_epoch.fetch_add(1, Ordering::AcqRel);
      shard.store.mark_dirty_version();
      Some(*name_hash)
    } else {
      None
    };
    entry.teardown(false);
    self.delta_live(entry.wildcard_kind(), false);
    self.remove_entry(entry);
    if let Some(nh) = exact_hash {
      purge_slot_tls_fast(self.id, nh);
    }
    true
  }
  fn finalize_bulk_removed(&self, removed: Vec<Arc<HookEntry>>) -> usize {
    let mut killed = Vec::with_capacity(removed.len());
    for h in &removed {
      if h.state.swap(STATE_DEAD, Ordering::AcqRel) != STATE_DEAD {
        killed.push(h);
      }
    }
    if killed.is_empty() {
      drop(removed);
      return 0;
    }
    for h in &killed {
      h.teardown(true);
      self.delta_live(h.wildcard_kind(), false);
    }
    purge_bus_tls_fast(self.id);
    let count = killed.len();
    drop(removed);
    count
  }
  fn remove_all_listeners(&self, name: Option<&str>, scope: &Scope, only_matching: bool) -> usize {
    if !self.has_any_hooks() {
      return 0;
    }
    if let Some(name) = name {
      if let Some(wk) = Self::parse_wild_name(name) {
        if !self.wildcards.has_any() {
          return 0;
        }
        let removed = self.wildcards.remove_for_key(&wk, |h| !only_matching || h.matches(scope));
        if removed.is_empty() {
          return 0;
        }
        let count = self.finalize_bulk_removed(removed);
        let _ = self.wildcards.load_index();
        return count;
      }
      let name_hash = hash_str_const(name);
      let shard = self.shard_hashed(name_hash);
      let removed = shard.remove_for_key(name, |h| !only_matching || h.matches(scope));
      if removed.is_empty() {
        return 0;
      }
      shard.dispose_epoch.fetch_add(1, Ordering::SeqCst);
      return self.finalize_bulk_removed(removed);
    }
    let (mut all_removed, mut had_wild) = (Vec::new(), false);
    for shard in &self.shards {
      let r = shard.remove_matching(|h| !only_matching || h.matches(scope));
      if !r.is_empty() {
        shard.dispose_epoch.fetch_add(1, Ordering::SeqCst);
        all_removed.extend(r);
      }
    }
    if self.wildcards.has_any() {
      let r = self.wildcards.remove_matching(|h| !only_matching || h.matches(scope));
      if !r.is_empty() {
        had_wild = true;
        all_removed.extend(r);
      }
    }
    if all_removed.is_empty() {
      return 0;
    }
    let count = self.finalize_bulk_removed(all_removed);
    if had_wild {
      let _ = self.wildcards.load_index();
    }
    count
  }
  fn merged_entries_hashed(&self, name_hash: u64, name: &str) -> Option<MergedEntries> {
    if let Some(s) = self.shard_hashed(name_hash).load_snap().get(name).cloned() {
      return match s.load_wild_merged(name, &self.wildcards, false) {
        Some(merged) => Some(MergedEntries::Merged(merged)),
        None => (!s.entries.is_empty()).then_some(MergedEntries::Exact(s)),
      };
    }
    let wild = if self.wildcards.has_any() { self.wildcards.load_index().collect_matching(name) } else { Vec::new() };
    (!wild.is_empty()).then_some(MergedEntries::Owned(wild))
  }
  fn event_names(&self, scope: Option<&Scope>) -> Vec<String> {
    let mut names = Vec::new();
    self.for_each_bucket(|name, entries| {
      if entries.iter().any(|h| match scope {
        Some(sc) => h.check_eligible(sc).is_ok(),
        None => h.is_alive(),
      }) {
        names.push(name.to_owned());
      }
    });
    names.sort_unstable();
    names.dedup();
    names
  }
  fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> {
    handle.entry.with_event_hook(|bus, h| {
      if bus.id != self.id || !h.is_alive() {
        return None;
      }
      match h.slot.get()? {
        HookSlot::Exact(_, event_name, prio) => (*event_name == name).then_some(*prio),
        HookSlot::Wildcard(wk, prio) => Self::parse_wild_name(name).map_or_else(|| wk.matches_event(name), |q| *wk == q).then_some(*prio),
      }
    })?
  }
  fn cleanup_once(&self, fired: &[Arc<HookEntry>]) {
    if let [h] = fired {
      return self.remove_entry(h);
    }
    let mut by_shard: FastMap<usize, Vec<(&str, i32, &HookEntry)>> = FastMap::default();
    let mut wild_items = Vec::new();
    for h in fired {
      match h.slot.get() {
        Some(HookSlot::Exact(nh, name, prio)) => by_shard.entry(self.shard_idx_hashed(*nh)).or_default().push((name, *prio, h)),
        Some(HookSlot::Wildcard(wk, prio)) => wild_items.push((wk, *prio, h.as_ref())),
        None => {}
      }
    }
    by_shard.into_iter().for_each(|(idx, items)| _ = self.shards[idx].remove_items(&items));
    if !wild_items.is_empty() {
      _ = self.wildcards.remove_items(&wild_items);
    }
  }
  async fn dispatch_async<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(_) => Self::dispatch_wild_or_err::<E>(h, payload.as_ref(), EventListenerKind::Async),
      HookHandler::AsyncWildcard(slot) => match slot.load_full() {
        Some(f) => f(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await,
        None => Ok(()),
      },
      HookHandler::StreamWildcard(slot) => {
        if let Some(tx) = slot.load_full() {
          tx.send_async(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await?;
        }
        Ok(())
      }
      HookHandler::Typed { kind: EventListenerKind::Async, typed, .. } if h.payload_ty == TypeId::of::<E::Payload>() => match typed.downcast_ref::<TypedAsyncEmit<E::Payload>>() {
        Some(f) => await_poll_step(|cx| f(payload, cx)).await,
        None => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
      },
      _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
    }
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  fn run_fast_slice<F, S>(
    name: &str, snap: &HookSnap, bus_disp_ep: &AtomicU64, scope: &Scope, fns: &[F], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    match fns {
      [f] => {
        if (!snap.all_unscoped && !snap.scopes[0].matches(scope.0.as_slice())) || (bus_disp_ep.load(Ordering::Acquire) != snap.dispose_epoch && !snap.entries[0].is_alive()) {
          return Ok(0);
        }
        match std::panic::catch_unwind(AssertUnwindSafe(|| call(f, state))) {
          Ok(None) => Ok(1),
          Ok(Some(err)) => Err(Self::agg_one_box(name, *err)),
          Err(p) => Err(Self::agg_panic_box(name, p)),
        }
      }
      _ => {
        if snap.all_unscoped {
          Self::run_fast_many::<false, F, S>(name, snap, bus_disp_ep, scope, &snap.entries, fns, state, call, stopped)
        } else {
          Self::run_fast_many::<true, F, S>(name, snap, bus_disp_ep, scope, &snap.entries, fns, state, call, stopped)
        }
      }
    }
  }
  #[cold]
  #[inline(never)]
  fn check_entry_alive_cold(entry: &HookEntry) -> bool {
    entry.is_alive()
  }
  #[inline]
  #[allow(clippy::too_many_arguments)]
  fn run_fast_many<const SCOPED: bool, F, S>(
    name: &str, snap: &HookSnap, bus_disp_ep: &AtomicU64, scope: &Scope, entries: &[Arc<HookEntry>], fns: &[F], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>,
    stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let (scopes, len, snap_disp_ep, target_scope) = (&snap.scopes, fns.len().min(entries.len()), snap.dispose_epoch, scope.0.as_slice());
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while next_i < len && !stopped(state) {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (off, f) in fns[start..len].iter().enumerate() {
          let i = start + off;
          next_i = i + 1;
          if (SCOPED && !scopes[i].matches(target_scope)) || (bus_disp_ep.load(Ordering::Relaxed) != snap_disp_ep && !Self::check_entry_alive_cold(&entries[i])) {
            skipped += 1;
            continue;
          }
          if let Some(err) = call(f, state) {
            Self::push_err(&mut errs, *err);
          }
          if stopped(state) {
            break;
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut errs, CoreError::from_panic(p, name).to_string());
      }
    }
    errs.map_or(Ok(len - skipped), |errs| Err(Box::new(Self::agg_many(name, *errs))))
  }
  #[cold]
  #[inline(never)]
  fn update_tls_on_miss(&self, idx: usize, shard_idx: usize, ver: u64, name: &'static str, snap: Option<Arc<HookSnap>>) {
    let pending = EVENT_TLS_PENDING_PURGE.replace(0);
    mutate_tls_cold(pending, |slots| {
      for slot in slots.iter_mut() {
        if slot.snap.is_some() && ((pending & bus_mask_bit(slot.bus_id)) != 0 || (slot.bus_id == self.id && self.shards[slot.shard_idx as usize].store.version.load(Ordering::Acquire) != slot.ver)) {
          slot.clear();
        }
      }
      if let Some(snap) = snap {
        let slot = &mut slots[idx & (EVENT_TLS_SLOTS - 1)];
        (slot.bus_id, slot.ver, slot.shard_idx, slot.name, slot.snap) = (self.id, ver, shard_idx as u16, name, Some(snap));
      }
    });
  }
  #[cold]
  #[inline(never)]
  fn sweep_stale_tls_cold(&self) {
    self.update_tls_on_miss(EVENT_TLS_SLOTS, 0, 0, "", None);
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_tls_miss<D: SyncEmitter>(&self, shard_idx: usize, idx: usize, ver: u64, scope: &Scope, arg: &mut D::Arg<'_>) -> Result<D::Out, Box<AggregateError>> {
    let shard = &self.shards[shard_idx];
    let guard = shard.store.snap.load();
    if let Some(snap) = Self::lookup_shard_snap(&guard, D::Key::NAME) {
      let res = D::run_snap::<true>(self, shard, snap, None, scope, arg);
      let cache_snap = (shard.store.version.load(Ordering::Acquire) == ver).then(|| Arc::clone(snap));
      drop(guard);
      self.update_tls_on_miss(idx, shard_idx, ver, D::Key::NAME, cache_snap);
      return res;
    }
    drop(guard);
    self.update_tls_on_miss(idx, shard_idx, ver, D::Key::NAME, None);
    if shard.store.version.load(Ordering::Acquire) == ver {
      return Ok(D::EMPTY);
    }
    self.emit_sync_miss::<D>(scope, arg, (ver & WILD_ACTIVE_BIT) != 0, shard)
  }
  #[inline]
  fn emit_sync_generic<D: SyncEmitter>(&self, scope: &Scope, mut arg: D::Arg<'_>) -> Result<D::Out, Box<AggregateError>> {
    let name_hash = const { hash_str_const(D::Key::NAME) };
    let shard_idx = self.shard_idx_hashed(name_hash);
    let shard = &self.shards[shard_idx];
    let ver = shard.store.version.load(Ordering::Acquire);
    if (ver & (1 | FLAG_BITS)) == 0 {
      if (ver & VERSION_MASK) == 0 {
        if (EVENT_TLS_BUS_MASK.get() & bus_mask_bit(self.id)) != 0 {
          self.sweep_stale_tls_cold();
        }
        return Ok(D::EMPTY);
      }
      let idx = tls_slot_idx(self.id, name_hash);
      let hit = EVENT_TLS_CACHE.try_with(|cell| {
        let slots = cell.try_borrow().ok()?;
        let slot = &slots[idx & (EVENT_TLS_SLOTS - 1)];
        if slot.ver == ver
          && slot.bus_id == self.id
          && (std::ptr::eq(slot.name.as_ptr(), D::Key::NAME.as_ptr()) || cold_str_eq(slot.name, D::Key::NAME))
          && let Some(snap) = slot.snap.as_ref()
        {
          return Some(D::run_snap::<true>(self, shard, snap, None, scope, &mut arg));
        }
        None
      });
      if let Ok(Some(res)) = hit {
        if EVENT_TLS_PENDING_PURGE.get() != 0 {
          evict_tls_slot_cold(EVENT_TLS_SLOTS);
        }
        return res;
      }
      return self.emit_sync_tls_miss::<D>(shard_idx, idx, ver, scope, &mut arg);
    }
    self.emit_sync_miss::<D>(scope, &mut arg, (ver & WILD_ACTIVE_BIT) != 0, shard)
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_miss<D: SyncEmitter>(&self, scope: &Scope, arg: &mut D::Arg<'_>, has_wild: bool, shard: &EventShard) -> Result<D::Out, Box<AggregateError>> {
    if (EVENT_TLS_BUS_MASK.get() & bus_mask_bit(self.id)) != 0 {
      self.sweep_stale_tls_cold();
    }
    if self.is_observed_or_tracing() {
      return D::run_traced(self, scope, arg);
    }
    let (guard, ver) = shard.load_snap_versioned();
    if let Some(snap) = Self::lookup_shard_snap(&guard, D::Key::NAME) {
      if !has_wild && (ver & WILD_ACTIVE_BIT) == 0 && self.wildcards.sync_count() == 0 {
        return D::run_snap::<false>(self, shard, snap, None, scope, arg);
      }
      let cur_epoch = self.wildcards.sync_epoch();
      if cur_epoch != 0 && snap.sync_clean_epoch.load(Ordering::Acquire) == cur_epoch {
        return D::run_snap::<false>(self, shard, snap, None, scope, arg);
      }
      let cached = snap.sync_wild.load();
      if cached.epoch == cur_epoch {
        return D::run_snap::<false>(self, shard, snap, Some(&cached), scope, arg);
      }
      let snap = Arc::clone(snap);
      drop(cached);
      drop(guard);
      let wild = snap.refresh_wild(D::Key::NAME, &self.wildcards, true);
      return D::run_snap::<false>(self, shard, &snap, Some(&wild), scope, arg);
    }
    drop(guard);
    if !has_wild && (ver & WILD_ACTIVE_BIT) == 0 && self.wildcards.sync_count() == 0 {
      return Ok(D::EMPTY);
    }
    let wc = self.wildcards.load_sync_wild_only(D::Key::NAME);
    D::run_wild_cache(self, &wc, scope, arg)
  }
  fn dispatch_sync_entries<E: EventKey, S>(
    &self, entries: &[Arc<HookEntry>], scope: &Scope, expected: EventListenerKind, mut state: S, stopped: impl Fn(&S) -> bool, mut call: impl FnMut(&HookEntry, &mut S) -> Result<(), CoreError>,
  ) -> Result<S, AggregateError> {
    let (mut errors, mut guard) = (Vec::new(), self.once_guard());
    for h in entries {
      if stopped(&state) {
        break;
      }
      if h.is_async_only_wildcard() || h.check_eligible(scope).is_err() {
        continue;
      }
      if !Self::is_compatible::<E>(h, expected, false) {
        errors.push(mismatch_err::<E>(h, expected, "output").to_string());
        continue;
      }
      if h.claim(self, &mut guard.fired, scope)
        && let Err(err) = call(h, &mut state)
      {
        errors.push(err.to_string());
      }
    }
    drop(guard);
    finish_agg(E::NAME, state, errors)
  }
  #[cold]
  fn dispatch_sync_slice<E: EventKey<Mode = SyncMode>>(&self, entries: &[Arc<HookEntry>], scope: &Scope, payload: &E::Payload) -> Result<usize, AggregateError> {
    self.dispatch_sync_entries::<E, usize>(
      entries,
      scope,
      EventListenerKind::Sync,
      0,
      |_| false,
      |h, claimed| {
        *claimed += 1;
        Self::dispatch_sync::<E>(h, payload)
      },
    )
  }
  #[cold]
  fn dispatch_mut_sync_slice<E: EventKey<Mode = MutSyncMode>>(&self, entries: &[Arc<HookEntry>], scope: &Scope, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self
      .dispatch_sync_entries::<E, EventControl>(entries, scope, EventListenerKind::MutSync, EventControl::default(), EventControl::is_propagation_stopped, |h, ctrl| {
        Self::dispatch_mut_sync::<E>(h, payload, ctrl)
      })
      .map(|ctrl| ctrl.is_propagation_stopped())
  }
  #[cold]
  #[inline(never)]
  fn try_load_fast_clean_miss<'a, T>(&'a self, shard_idx: usize, idx: usize, ver: u64, name: &'static str, extract: impl FnOnce(&'a EventShard, &Arc<HookSnap>) -> Option<T>) -> CleanSnap<T> {
    let shard = &self.shards[shard_idx];
    let guard = shard.store.snap.load();
    if let Some(snap) = Self::lookup_shard_snap(&guard, name) {
      let res = extract(shard, snap);
      let cache_snap = (shard.store.version.load(Ordering::Acquire) == ver).then(|| Arc::clone(snap));
      drop(guard);
      self.update_tls_on_miss(idx, shard_idx, ver, name, cache_snap);
      return res.map_or(CleanSnap::Miss, CleanSnap::Fast);
    }
    drop(guard);
    self.update_tls_on_miss(idx, shard_idx, ver, name, None);
    if shard.store.version.load(Ordering::Acquire) == ver { CleanSnap::Empty } else { CleanSnap::Miss }
  }
  #[inline]
  fn try_load_fast_clean<'a, T>(&'a self, name_hash: u64, name: &'static str, flag_mask: u64, extract: impl FnOnce(&'a EventShard, &Arc<HookSnap>) -> Option<T>) -> CleanSnap<T> {
    let shard_idx = self.shard_idx_hashed(name_hash);
    let shard = &self.shards[shard_idx];
    let ver = shard.store.version.load(Ordering::Acquire);
    if (ver & (1 | flag_mask)) != 0 {
      return CleanSnap::Miss;
    }
    if (ver & VERSION_MASK) == 0 {
      return CleanSnap::Empty;
    }
    let idx = tls_slot_idx(self.id, name_hash);
    let mut extract = Some(extract);
    let hit = EVENT_TLS_CACHE.try_with(|cell| {
      let slots = cell.try_borrow().ok()?;
      let slot = &slots[idx & (EVENT_TLS_SLOTS - 1)];
      if slot.ver == ver
        && slot.bus_id == self.id
        && (std::ptr::eq(slot.name.as_ptr(), name.as_ptr()) || cold_str_eq(slot.name, name))
        && let Some(snap) = slot.snap.as_ref()
      {
        return Some(extract.take()?(shard, snap));
      }
      None
    });
    if let Ok(Some(res)) = hit {
      if EVENT_TLS_PENDING_PURGE.get() != 0 {
        evict_tls_slot_cold(EVENT_TLS_SLOTS);
      }
      return res.map_or(CleanSnap::Miss, CleanSnap::Fast);
    }
    match extract {
      Some(f) => self.try_load_fast_clean_miss(shard_idx, idx, ver, name, f),
      None => CleanSnap::Miss,
    }
  }
  fn plan_async<F>(&self, name: &str, name_hash: u64, sync_only: bool, extract_fast: impl FnOnce(&Arc<HookSnap>) -> Option<F>) -> Result<F, Option<MergedEntries>> {
    let shard = self.shard_hashed(name_hash);
    let guard = shard.load_snap();
    if let Some(snap) = guard.get(name) {
      let merged = snap.load_wild_merged(name, &self.wildcards, sync_only);
      if merged.is_none()
        && let Some(fast) = extract_fast(snap)
      {
        return Ok(fast);
      }
      return Err(if let Some(m) = merged { Some(MergedEntries::Merged(m)) } else { (!snap.entries.is_empty()).then(|| MergedEntries::Exact(Arc::clone(snap))) });
    }
    drop(guard);
    if !self.wildcards.has_any_for(sync_only) {
      return Err(None);
    }
    let wild = self.wildcards.load_index().collect_matching(name);
    Err((!wild.is_empty()).then_some(MergedEntries::Owned(wild)))
  }
  async fn run_mut_async_entries<const TRACED: bool, E: EventKey<Mode = MutAsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: E::Payload,
  ) -> (Result<(E::Payload, bool), CoreError>, Option<DispatchReport>) {
    let (mut cur, mut control, mut acc, mut guard) = (Some(payload), EventControl::default(), TraceAcc::new::<TRACED>(E::NAME, self), self.once_guard());
    let mut out_err: Option<CoreError> = None;
    if let Some(entries) = entries {
      for h in entries.iter() {
        if h.is_async_only_wildcard() {
          continue;
        }
        if !TRACED && control.is_propagation_stopped() {
          break;
        }
        let skip_reason = if TRACED && out_err.is_some() {
          Some(h.check_eligible(scope).err().unwrap_or(SkipReason::PriorError))
        } else if control.is_propagation_stopped() {
          Some(h.stopped_skip_reason(scope))
        } else {
          h.check_eligible(scope).err()
        };
        if let Some(reason) = skip_reason {
          acc.skip::<TRACED>(h, reason);
          continue;
        }
        if h.is_sync_wildcard() {
          if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
            acc.skip::<TRACED>(h, reason);
            continue;
          }
          let t = acc.enter::<TRACED>(h);
          let err = cur.as_ref().and_then(|p| Self::dispatch_wild_or_err::<E>(h, p, EventListenerKind::Wildcard).err());
          acc.exit::<TRACED>(h, t, false, err.as_ref().map(ToString::to_string));
          if let Some(e) = err {
            if !TRACED {
              return (Err(e), None);
            }
            cur = None;
            out_err = Some(e);
          }
        } else if let Some(typed) = h.handler.typed_ref(EventListenerKind::MutAsync)
          && let Some(f) = typed.downcast_ref::<TypedAsyncMut<E::Payload>>()
        {
          if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
            acc.skip::<TRACED>(h, reason);
            continue;
          }
          let Some(payload_val) = cur.take() else { continue };
          let t = acc.enter::<TRACED>(h);
          match await_poll_step(|cx| f(payload_val, control, cx)).await {
            Ok((next_cur, next_ctrl)) => {
              (cur, control) = (Some(next_cur), next_ctrl);
              let stopped_now = control.is_propagation_stopped() && acc.stopped_by.is_none();
              acc.exit::<TRACED>(h, t, stopped_now, None);
            }
            Err(err) => {
              if !TRACED {
                return (Err(err), None);
              }
              acc.exit::<TRACED>(h, t, false, Some(err.to_string()));
              out_err = Some(err);
            }
          }
        } else {
          let err = mismatch_err::<E>(h, EventListenerKind::MutAsync, "output");
          if !TRACED {
            return (Err(err), None);
          }
          cur = None;
          acc.record_mismatch::<TRACED>(h, err.to_string());
          out_err = Some(err);
        }
      }
    }
    drop(guard);
    let res = match (cur, out_err) {
      (_, Some(err)) => Err(err),
      (Some(p), None) => Ok((p, control.is_propagation_stopped())),
      (None, None) => Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))),
    };
    (res, acc.finish())
  }
  #[cold]
  fn emit_mut_async_slow<'a, E: EventKey<Mode = MutAsyncMode>>(&'a self, scope: &'a Scope, payload: E::Payload) -> BoxFuture<'a, Result<(E::Payload, bool), CoreError>> {
    Box::pin(async move {
      let name_hash = const { hash_str_const(E::NAME) };
      if self.is_observed_or_tracing() {
        let entries = self.merged_entries_hashed(name_hash, E::NAME);
        let (res, report) = self.run_mut_async_entries::<true, E>(entries.as_deref(), scope, payload).await;
        if let Some(report) = report {
          self.record_trace(scope, report);
        }
        return res;
      }
      let entries = match self.plan_async(E::NAME, name_hash, true, |s| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()).map(|_| Arc::clone(s))) {
        Ok(snap) => {
          let (shard, mut st) = (self.shard_hashed(name_hash), Ok::<_, Box<MutPending<'_, E::Payload>>>(Some(payload)));
          return std::future::poll_fn(|cx| match &mut st {
            Ok(slot) => {
              let Some(p) = slot.take() else { return Poll::Pending };
              let Some(slice) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()) else { return Poll::Ready(Ok((p, false))) };
              match Self::poll_fast_mut_async(cx, shard, &snap, slice, scope, 0, p, EventControl::default()) {
                Ok(done) => Poll::Ready(done),
                Err(pm) => {
                  st = Err(pm);
                  Poll::Pending
                }
              }
            }
            Err(pm) => Self::poll_mut_pending(pm, scope, cx),
          })
          .await;
        }
        Err(Some(entries)) => entries,
        Err(None) => return Ok((payload, false)),
      };
      self.run_mut_async_entries::<false, E>(Some(&entries), scope, payload).await.0
    })
  }
  #[inline]
  #[allow(clippy::too_many_arguments, clippy::type_complexity)]
  fn poll_fast_mut_async<'a, P: 'static>(
    cx: &mut TaskContext<'_>, shard: &'a EventShard, snap: &Arc<HookSnap>, slice: &FastMutAsync<P>, scope: &Scope, start_idx: usize, mut cur: P, mut control: EventControl,
  ) -> Result<Result<(P, bool), CoreError>, Box<MutPending<'a, P>>> {
    let (shard_ep, snap_ep, target_scope, len) = (&shard.dispose_epoch, snap.dispose_epoch, scope.0.as_slice(), slice.len());
    for (off, (entry, f)) in slice[start_idx..].iter().enumerate() {
      if control.is_propagation_stopped() {
        break;
      }
      let i = start_idx + off;
      if (!snap.all_unscoped && !snap.scopes[i].matches(target_scope)) || (shard_ep.load(Ordering::Acquire) != snap_ep && !entry.is_alive()) {
        continue;
      }
      match f(cur, control, cx) {
        PollStep::Ready(Ok((nc, nctrl))) => (cur, control) = (nc, nctrl),
        PollStep::Ready(Err(e)) => return Ok(Err(e)),
        PollStep::Pending(fut) => return Err(Box::new(MutPending { shard, snap: Arc::clone(snap), next_idx: i + 1, fut })),
      }
    }
    Ok(Ok((cur, len != 0 && control.is_propagation_stopped())))
  }
  fn poll_mut_pending<'a, P: 'static>(pm: &mut MutPending<'a, P>, scope: &Scope, cx: &mut TaskContext<'_>) -> Poll<Result<(P, bool), CoreError>> {
    loop {
      let Poll::Ready(res) = pm.fut.as_mut().poll(cx) else { return Poll::Pending };
      let (cur, ctrl) = match res {
        Ok(v) => v,
        Err(e) => return Poll::Ready(Err(e)),
      };
      if ctrl.is_propagation_stopped() {
        return Poll::Ready(Ok((cur, true)));
      }
      let Some(slice) = pm.snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<P>>()) else { return Poll::Ready(Ok((cur, false))) };
      match Self::poll_fast_mut_async(cx, pm.shard, &pm.snap, slice, scope, pm.next_idx, cur, ctrl) {
        Ok(done) => return Poll::Ready(done),
        Err(next) => *pm = *next,
      }
    }
  }
  #[inline]
  #[allow(clippy::type_complexity)]
  fn emit_mut_async_in_scope<'a, E: EventKey<Mode = MutAsyncMode>>(&'a self, scope: &'a Scope, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + 'a {
    let mut st: FastFut<'a, E::Payload, Result<(E::Payload, bool), CoreError>, Box<MutPending<'a, E::Payload>>> = FastFut::Start(Some(payload));
    std::future::poll_fn(move |cx| {
      loop {
        match &mut st {
          FastFut::Start(slot) => {
            let Some(p) = slot.take() else { return Poll::Ready(Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME)))) };
            let mut inp = Some(p);
            match self.try_load_fast_clean(const { hash_str_const(E::NAME) }, E::NAME, FLAG_BITS, |shard, snap| {
              let slice = snap.fast.as_ref()?.downcast_ref::<FastMutAsync<E::Payload>>()?;
              Some(Self::poll_fast_mut_async(cx, shard, snap, slice, scope, 0, inp.take()?, EventControl::default()))
            }) {
              CleanSnap::Empty => return Poll::Ready(inp.map_or_else(|| Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), |p| Ok((p, false)))),
              CleanSnap::Fast(Ok(done)) => return Poll::Ready(done),
              CleanSnap::Fast(Err(pm)) => {
                st = FastFut::Pending(pm);
                return Poll::Pending;
              }
              CleanSnap::Miss => match inp {
                Some(p) => st = FastFut::Slow(self.emit_mut_async_slow::<E>(scope, p)),
                None => return Poll::Ready(Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME)))),
              },
            }
          }
          FastFut::Pending(pm) => return Self::poll_mut_pending(pm, scope, cx),
          FastFut::Slow(f) => return f.as_mut().poll(cx),
        }
      }
    })
  }
  fn run_fast_async_par<'a, P: Send + Sync + 'static>(
    name: &'a str, concurrency: usize, snap: &'a HookSnap, scope: &'a Scope, payload: Arc<P>, alive: impl Fn(&HookEntry) -> bool + 'a,
  ) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    let (limit, mut next_idx, mut payload, mut errors) = (concurrency.max(1), 0usize, Some(payload), None::<Box<ErrList>>);
    let mut futs: Option<futures_util::stream::FuturesUnordered<BoxFuture<'static, Result<(), CoreError>>>> = None;
    std::future::poll_fn(move |cx| {
      let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<P>>()) else { return Poll::Ready(Ok(())) };
      let (all_unscoped, scopes, target_scope, len) = (snap.all_unscoped, &snap.scopes, scope.0.as_slice(), fast.len());
      loop {
        while let Some(f) = futs.as_mut().filter(|f| f.len() >= limit) {
          match f.poll_next_unpin(cx) {
            Poll::Ready(Some(Err(e))) => Self::push_err(&mut errors, e.to_string()),
            Poll::Ready(Some(Ok(()))) => {}
            Poll::Ready(None) => break,
            Poll::Pending => return Poll::Pending,
          }
        }
        if next_idx < len {
          let i = next_idx;
          next_idx += 1;
          if (all_unscoped || scopes[i].matches(target_scope))
            && alive(&snap.entries[i])
            && let Some(p) = if next_idx == len { payload.take() } else { payload.as_ref().map(Arc::clone) }
          {
            match fast[i](p, cx) {
              PollStep::Ready(Ok(())) => {}
              PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
              PollStep::Pending(fut) => futs.get_or_insert_with(futures_util::stream::FuturesUnordered::new).push(fut),
            }
          }
          continue;
        }
        if let Some(f) = futs.as_mut() {
          match f.poll_next_unpin(cx) {
            Poll::Ready(Some(Err(e))) => {
              Self::push_err(&mut errors, e.to_string());
              continue;
            }
            Poll::Ready(Some(Ok(()))) => continue,
            Poll::Ready(None) => {}
            Poll::Pending => return Poll::Pending,
          }
        }
        return Poll::Ready(Self::finish_err_list(name, (), errors.take()));
      }
    })
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments, clippy::type_complexity)]
  fn poll_fast_async_seq<'a, P: 'static>(
    cx: &mut TaskContext<'_>, name: &'static str, shard: &'a EventShard, snap: &Arc<HookSnap>, fast: &FastAsync<P>, scope: &Scope, start_idx: usize, payload: Arc<P>, mut errors: Option<Box<ErrList>>,
  ) -> Result<Result<(), AggregateError>, Box<SeqPending<'a, P>>> {
    let (all_unscoped, scopes, target_scope, shard_ep, snap_ep, entries) = (snap.all_unscoped, &snap.scopes, scope.0.as_slice(), &shard.dispose_epoch, snap.dispose_epoch, &snap.entries);
    let mk_pend = |next_idx, payload, fut, errors| Err(Box::new(SeqPending { shard, snap: Arc::clone(snap), next_idx, payload, fut, errors }));
    match fast.as_ref() {
      [f] => {
        if start_idx == 0 && (all_unscoped || scopes[0].matches(target_scope)) && (snap_ep != u64::MAX || Self::check_entry_alive_cold(&entries[0])) {
          match f(payload, cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => return Ok(Err(Self::agg_one(name, e.to_string()))),
            PollStep::Pending(fut) => return mk_pend(1, None, fut, errors),
          }
        }
        Ok(Self::finish_err_list(name, (), errors))
      }
      [f0, f1] => {
        if start_idx == 0 && (all_unscoped || scopes[0].matches(target_scope)) && (snap_ep != u64::MAX || Self::check_entry_alive_cold(&entries[0])) {
          match f0(Arc::clone(&payload), cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
            PollStep::Pending(fut) => return mk_pend(1, Some(payload), fut, errors),
          }
        }
        if start_idx <= 1 && (all_unscoped || scopes[1].matches(target_scope)) && (shard_ep.load(Ordering::Acquire) == snap_ep || Self::check_entry_alive_cold(&entries[1])) {
          match f1(payload, cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
            PollStep::Pending(fut) => return mk_pend(2, None, fut, errors),
          }
        }
        Ok(Self::finish_err_list(name, (), errors))
      }
      fns => {
        let (len, mut payload) = (fns.len(), Some(payload));
        for i in start_idx..len {
          if (all_unscoped || scopes[i].matches(target_scope)) && (shard_ep.load(Ordering::Acquire) == snap_ep || Self::check_entry_alive_cold(&entries[i])) {
            let is_last = i + 1 == len;
            let Some(p) = (if is_last { payload.take() } else { payload.as_ref().map(Arc::clone) }) else { break };
            match fns[i](p, cx) {
              PollStep::Ready(Ok(())) => {}
              PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
              PollStep::Pending(fut) => return mk_pend(i + 1, (!is_last).then(|| payload.take()).flatten(), fut, errors),
            }
          }
        }
        Ok(Self::finish_err_list(name, (), errors))
      }
    }
  }
  fn poll_seq_pending<'a, P: 'static>(pm: &mut SeqPending<'a, P>, name: &'static str, scope: &Scope, cx: &mut TaskContext<'_>) -> Poll<Result<(), AggregateError>> {
    loop {
      let Poll::Ready(res) = pm.fut.as_mut().poll(cx) else { return Poll::Pending };
      if let Err(e) = res {
        Self::push_err(&mut pm.errors, e.to_string());
      }
      let Some(p) = pm.payload.take() else { return Poll::Ready(Self::finish_err_list(name, (), pm.errors.take())) };
      let Some(fast) = pm.snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<P>>()) else { return Poll::Ready(Self::finish_err_list(name, (), pm.errors.take())) };
      match Self::poll_fast_async_seq(cx, name, pm.shard, &pm.snap, fast, scope, pm.next_idx, p, pm.errors.take()) {
        Ok(done) => return Poll::Ready(done),
        Err(next) => *pm = *next,
      }
    }
  }
  #[inline]
  #[allow(clippy::type_complexity)]
  fn emit_async_seq<'a, E: EventKey<Mode = AsyncMode>>(&'a self, scope: &'a Scope, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    let mut st: FastFut<'a, Arc<E::Payload>, Result<(), AggregateError>, Box<SeqPending<'a, E::Payload>>> = FastFut::Start(Some(payload));
    std::future::poll_fn(move |cx| {
      loop {
        match &mut st {
          FastFut::Start(slot) => {
            let Some(p) = slot.take() else { return Poll::Ready(Ok(())) };
            let mut inp = Some(p);
            match self.try_load_fast_clean(const { hash_str_const(E::NAME) }, E::NAME, ALL_FLAG_BITS, |shard, snap| {
              let fast = snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>()?;
              Some(Self::poll_fast_async_seq(cx, E::NAME, shard, snap, fast, scope, 0, inp.take()?, None))
            }) {
              CleanSnap::Empty => return Poll::Ready(Ok(())),
              CleanSnap::Fast(Ok(done)) => return Poll::Ready(done),
              CleanSnap::Fast(Err(pm)) => {
                st = FastFut::Pending(pm);
                return Poll::Pending;
              }
              CleanSnap::Miss => match inp {
                Some(p) => st = FastFut::Slow(self.emit_async_slow::<E>(scope, p, None)),
                None => return Poll::Ready(Ok(())),
              },
            }
          }
          FastFut::Pending(pm) => return Self::poll_seq_pending(pm, E::NAME, scope, cx),
          FastFut::Slow(f) => return f.as_mut().poll(cx),
        }
      }
    })
  }
  async fn emit_async_par<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
    if concurrency <= 1 {
      return self.emit_async_seq::<E>(scope, payload).await;
    }
    match self.try_load_fast_clean(const { hash_str_const(E::NAME) }, E::NAME, ALL_FLAG_BITS, |shard, snap| {
      snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>()).map(|_| (shard, Arc::clone(snap), snap.dispose_epoch))
    }) {
      CleanSnap::Empty => Ok(()),
      CleanSnap::Fast((shard, snap, snap_ep)) => {
        let shard_ep = &shard.dispose_epoch;
        Self::run_fast_async_par(E::NAME, concurrency, &snap, scope, payload, |e: &HookEntry| shard_ep.load(Ordering::Acquire) == snap_ep || e.is_alive()).await
      }
      CleanSnap::Miss => self.emit_async_slow::<E>(scope, payload, Some(concurrency)).await,
    }
  }
  async fn drain_bounded<Fut: Future<Output = (Option<ListenerTrace>, Option<String>)>>(
    futs: &mut futures_util::stream::FuturesUnordered<Fut>, limit: usize, errors: &mut Vec<String>, called: &mut Vec<ListenerTrace>,
  ) {
    while futs.len() >= limit {
      if let Some((trace, err)) = futs.next().await {
        if let Some(e) = err {
          errors.push(e);
        }
        if let Some(t) = trace {
          called.push(t);
        }
      }
    }
  }
  async fn run_async_entries<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<(), AggregateError>, Option<DispatchReport>) {
    let (limit, payload_any, mut acc, mut errors, mut guard): (usize, AnyArc, _, _, _) =
      (concurrency.max(1), Arc::clone(&payload) as AnyArc, TraceAcc::new::<TRACED>(E::NAME, self), Vec::new(), self.once_guard());
    if let Some(entries) = entries {
      let mut futs = futures_util::stream::FuturesUnordered::new();
      for h in entries.iter() {
        if limit > 1 {
          Self::drain_bounded(&mut futs, limit, &mut errors, &mut acc.called).await;
        }
        if let Err(reason) = h.check_eligible(scope) {
          acc.skip::<TRACED>(h, reason);
          continue;
        }
        if !Self::is_compatible::<E>(h, EventListenerKind::Async, true) {
          let msg = mismatch_err::<E>(h, EventListenerKind::Async, "output").to_string();
          acc.record_mismatch::<TRACED>(h, msg.clone());
          errors.push(msg);
          continue;
        }
        if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
          acc.skip::<TRACED>(h, reason);
          continue;
        }
        if limit <= 1 {
          let t = acc.enter::<TRACED>(h);
          let err = Self::dispatch_async::<E>(h, Arc::clone(&payload), Arc::clone(&payload_any)).await.err().map(|e| e.to_string());
          acc.exit::<TRACED>(h, t, false, err.clone());
          if let Some(e) = err {
            errors.push(e);
          }
        } else {
          let (h, pr, pa, obs) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any), acc.observer.clone());
          futs.push(async move {
            let mut enter = TRACED.then(|| {
              let timer = TraceTimer::start();
              (timer, ObserverExitGuard::enter(&obs, &h, E::NAME, timer))
            });
            let err = Self::dispatch_async::<E>(&h, pr, pa).await.err().map(|e| e.to_string());
            let trace = enter.take().map(|(timer, mut guard)| {
              guard.disarm();
              let dur = timer.elapsed();
              if let Some(o) = &obs {
                o.exit(&h.to_listener_event(E::NAME), dur, false, err.as_deref());
              }
              h.to_trace(E::NAME, dur, false, err.clone())
            });
            (trace, err)
          });
        }
      }
      if limit > 1 {
        Self::drain_bounded(&mut futs, 1, &mut errors, &mut acc.called).await;
      }
    }
    drop(guard);
    (finish_agg(E::NAME, (), errors), acc.finish())
  }
  #[cold]
  fn emit_async_slow<'a, E: EventKey<Mode = AsyncMode>>(&'a self, scope: &'a Scope, payload: Arc<E::Payload>, concurrency: Option<usize>) -> BoxFuture<'a, Result<(), AggregateError>> {
    Box::pin(async move {
      let c = concurrency.unwrap_or(1);
      let name_hash = const { hash_str_const(E::NAME) };
      if self.is_observed_or_tracing() {
        let entries = self.merged_entries_hashed(name_hash, E::NAME);
        let (res, report) = self.run_async_entries::<true, E>(entries.as_deref(), scope, payload, c).await;
        if let Some(report) = report {
          self.record_trace(scope, report);
        }
        return res;
      }
      let entries = match self.plan_async(E::NAME, name_hash, false, |s| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>()).map(|_| Arc::clone(s))) {
        Ok(snap) => {
          return if let Some(conc) = concurrency.filter(|&c| c > 1) {
            Self::run_fast_async_par(E::NAME, conc, &snap, scope, payload, HookEntry::is_alive).await
          } else {
            let (shard, mut st) = (self.shard_hashed(name_hash), Ok::<_, Box<SeqPending<'_, E::Payload>>>(Some(payload)));
            std::future::poll_fn(|cx| match &mut st {
              Ok(slot) => {
                let Some(p) = slot.take() else { return Poll::Ready(Ok(())) };
                let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>()) else { return Poll::Ready(Ok(())) };
                match Self::poll_fast_async_seq(cx, E::NAME, shard, &snap, fast, scope, 0, p, None) {
                  Ok(done) => Poll::Ready(done),
                  Err(pm) => {
                    st = Err(pm);
                    Poll::Pending
                  }
                }
              }
              Err(pm) => Self::poll_seq_pending(pm, E::NAME, scope, cx),
            })
            .await
          };
        }
        Err(Some(entries)) => entries,
        Err(None) => return Ok(()),
      };
      self.run_async_entries::<false, E>(Some(&entries), scope, payload, c).await.0
    })
  }
  fn run_traced_sync<E: EventKey>(&self, expected: EventListenerKind, scope: &Scope, mut dispatch: impl FnMut(&HookEntry, &mut EventControl) -> Result<(), CoreError>) -> DispatchReport {
    let (mut acc, mut control, mut guard) = (TraceAcc::new::<true>(E::NAME, self), EventControl::default(), self.once_guard());
    let mut run_entries = |entries: &[Arc<HookEntry>]| {
      acc.called.reserve(entries.len());
      for h in entries {
        if h.is_async_only_wildcard() {
          continue;
        }
        if control.is_propagation_stopped() {
          acc.skip::<true>(h, h.stopped_skip_reason(scope));
          continue;
        }
        if let Err(r) = h.check_eligible(scope) {
          acc.skip::<true>(h, r);
          continue;
        }
        if !Self::is_compatible::<E>(h, expected, false) {
          acc.record_mismatch::<true>(h, mismatch_err::<E>(h, expected, "output").to_string());
          continue;
        }
        if let Err(r) = h.claim_traced(self, &mut guard.fired, scope) {
          acc.skip::<true>(h, r);
          continue;
        }
        let t = acc.enter::<true>(h);
        let res = dispatch(h, &mut control);
        let stopped_now = control.is_propagation_stopped() && acc.stopped_by.is_none();
        acc.exit::<true>(h, t, stopped_now, res.err().map(|e| e.to_string()));
      }
    };
    let nh = const { hash_str_const(E::NAME) };
    if self.wildcards.sync_count() == 0 {
      if let Some(snap) = self.shard_hashed(nh).load_snap().get(E::NAME) {
        run_entries(&snap.entries);
      }
    } else if let Some(entries) = self.merged_entries_hashed(nh, E::NAME) {
      run_entries(&entries);
    }
    drop(guard);
    acc.finish().unwrap_or_else(|| DispatchReport::empty(E::NAME))
  }
}

macro_rules! of_event_getters {
  ($($m:ident => $inner:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)+) => {
    $(pub fn $m<E: EventKey>(&self $(, $arg: $ty)*) -> $ret { self.$inner(E::NAME $(, $arg)*) })+
  };
}
macro_rules! ctx_ev_fwd {
  ($($m:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) -> $ret:ty $(where [$($w:tt)*])? => |$s:ident, $b:ident| $body:expr;)* $(@async $am:ident [$($ag:tt)*] ($($aa:ident: $at:ty),*) -> $aret:ty => |$as:ident, $ab:ident| $abody:expr;)*) => {
    $(pub fn $m$(<$($g)*>)?(&self $(, $a: $t)*) -> $ret $(where $($w)*)? { let ($s, $b) = (self, &self.inner.root.events); $body })*
    $(pub async fn $am<$($ag)*>(&self $(, $aa: $at)*) -> $aret { let ($as, $ab) = (self, &self.inner.root.events); $abody })*
  };
}

impl Context {
  ctx_ev_fwd! {
    has_any_hooks() -> bool => |_s, b| b.has_any_hooks();
    has_hooks(name: &str) -> bool => |_s, b| b.has_any_for_hashed(hash_str_const(name), name, None, false);
    has_hooks_in_scope(name: &str) -> bool => |s, b| b.has_any_for_hashed(hash_str_const(name), name, Some(&s.inner.scope), false);
    listener_count(name: &str) -> usize => |_s, b| b.count_hashed(hash_str_const(name), name, None);
    listener_count_in_scope(name: &str) -> usize => |s, b| b.count_hashed(hash_str_const(name), name, Some(&s.inner.scope));
    has_hooks_of[E: EventKey]() -> bool => |_s, b| b.has_any_for_hashed(const { hash_str_const(E::NAME) }, E::NAME, None, false);
    has_hooks_in_scope_of[E: EventKey]() -> bool => |s, b| b.has_any_for_hashed(const { hash_str_const(E::NAME) }, E::NAME, Some(&s.inner.scope), false);
    listener_count_of[E: EventKey]() -> usize => |_s, b| b.count_hashed(const { hash_str_const(E::NAME) }, E::NAME, None);
    listener_count_in_scope_of[E: EventKey]() -> usize => |s, b| b.count_hashed(const { hash_str_const(E::NAME) }, E::NAME, Some(&s.inner.scope));
    listener_priority(name: &str, handle: &Disposable) -> Option<i32> => |_s, b| b.listener_priority(name, handle);
    event_names() -> Vec<String> => |_s, b| b.event_names(None);
    event_names_in_scope() -> Vec<String> => |s, b| b.event_names(Some(&s.inner.scope));
    listeners(name: &str) -> Vec<ListenerInfo> => |s, b| b.listeners(name, &s.inner.scope, false);
    listeners_in_scope(name: &str) -> Vec<ListenerInfo> => |s, b| b.listeners(name, &s.inner.scope, true);
    all_listeners() -> Vec<ListenerInfo> => |s, b| b.all_live_listeners(None, &s.inner.scope, false, true);
    all_listeners_in_scope() -> Vec<ListenerInfo> => |s, b| b.all_live_listeners(None, &s.inner.scope, true, true);
    remove_all_listeners(name: Option<&str>) -> usize => |s, b| b.remove_all_listeners(name, &s.inner.scope, false);
    remove_all_listeners_in_scope(name: Option<&str>) -> usize => |s, b| b.remove_all_listeners(name, &s.inner.scope, true);
    remove_all_listeners_of[E: EventKey]() -> usize => |s, _b| s.remove_all_listeners(Some(E::NAME));
    remove_all_listeners_in_scope_of[E: EventKey]() -> usize => |s, _b| s.remove_all_listeners_in_scope(Some(E::NAME));
    emitter() -> EventEmitter => |s, _b| EventEmitter { ctx: s.clone() };
    is_event_tracing_enabled() -> bool => |_s, b| b.is_tracing();
    event_trace_limit() -> usize => |_s, b| lock(&b.trace_state).max_dispatches;
    trace_events() -> EventTraceSession => |s, b| b.start_trace_session(s.inner.scope.clone());
    set_event_tracing(enabled: bool) -> () => |_s, b| b.set_tracing(enabled);
    set_event_trace_limit(limit: usize) -> () => |_s, b| b.set_trace_limit(limit);
    event_trace_report() -> EventTraceReport => |s, b| b.build_trace_report(None, &s.inner.scope);
    clear_event_trace() -> () => |_s, b| b.clear_manual_trace();
    max_listeners() -> usize => |_s, b| b.max_listeners.load(Ordering::Relaxed);
    set_max_listeners(max: usize) -> () => |_s, b| if b.max_listeners.swap(max, Ordering::Relaxed) != max { b.max_listeners_gen.fetch_add(1, Ordering::Relaxed); };
    clear_max_listeners_hook() -> () => |_s, b| b.max_listeners_hook.store(None);
    set_max_listeners_hook[F: Fn(&MaxListenersWarning) + Send + Sync + 'static](hook: F) -> () => |_s, b| b.max_listeners_hook.store(Some(Arc::new(MaxListenersHook(Box::new(hook)))));
    has_event_listener_observer() -> bool => |_s, b| b.has_observer();
    set_event_listener_observer[O: EventListenerObserver](observer: O) -> () => |_s, b| b.set_listener_observer(Some(Arc::new(ListenerObserverHook(Box::new(observer)))));
    clear_event_listener_observer() -> () => |_s, b| b.set_listener_observer(None);
    on_error[F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static](l: F) -> Result<Disposable, CoreError> => |s, _b| s.on_default::<ErrorEvent, _>(l);
    emit_traced[E: EventKey<Mode = SyncMode>](payload: &E::Payload) -> DispatchReport => |s, b| s.record_if_tracing(b.emit_traced_in_scope::<E>(&s.inner.scope, payload));
    emit_mut_traced[E: EventKey<Mode = MutSyncMode>](payload: &mut E::Payload) -> DispatchReport => |s, b| s.record_if_tracing(b.emit_mut_traced_in_scope::<E>(&s.inner.scope, payload));
    stream_any(options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => |s, _b| s.reg_stream_wildcard(WildcardKey::CatchAll, options);
    stream_any_default() -> Result<EventStream<AsyncWildcardEvent>, CoreError> => |s, _b| s.stream_any(EventStreamOptions::default());
    stream_pattern(pattern: impl AsRef<str>, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => |s, _b| s.reg_stream_wildcard(parse_wildcard_pattern(pattern.as_ref())?, options);
    stream_pattern_default(pattern: impl AsRef<str>) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => |s, _b| s.stream_pattern(pattern, EventStreamOptions::default());
    emit_with[E: EventKey<Mode = SyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => |s, _b| if s.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, true) { s.emit::<E>(&make_payload()) } else { Ok(()) };
    emit_mut_with[E: EventKey<Mode = MutSyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> => |s, _b| if s.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, true) { let mut p = make_payload(); s.emit_mut::<E>(&mut p).map(|st| Some((p, st))) } else { Ok(None) };
    wait_for_default[E: EventKey<Mode = SyncMode>]() -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s, _b| s.wait_for::<E>(EventOptions::default(), None);
    wait_for_async_default[E: EventKey<Mode = AsyncMode>]() -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s, _b| s.wait_for_async::<E>(EventOptions::default(), None);
    stream_default[E: EventKey<Mode = SyncMode>]() -> Result<EventStream<E::Payload>, CoreError> where [E::Payload: Clone, E::Output: Default] => |s, _b| s.stream::<E>(EventStreamOptions::default());
    stream_async_default[E: EventKey<Mode = AsyncMode>]() -> Result<EventStream<Arc<E::Payload>>, CoreError> where [E::Output: Default] => |s, _b| s.stream_async::<E>(EventStreamOptions::default());
    @async emit_mut_async[E: EventKey<Mode = MutAsyncMode>](payload: E::Payload) -> Result<(E::Payload, bool), CoreError> => |s, b| b.emit_mut_async_in_scope::<E>(&s.inner.scope, payload).await;
    @async emit_mut_async_with[E: EventKey<Mode = MutAsyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> => |s, _b| if s.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, true) { s.emit_mut_async::<E>(make_payload()).await.map(Some) } else { Ok(None) };
    @async emit_async[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>) -> Result<(), AggregateError> => |s, b| b.emit_async_seq::<E>(&s.inner.scope, payload).await;
    @async emit_async_with[E: EventKey<Mode = AsyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => |s, _b| if s.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, false) { s.emit_async::<E>(Arc::new(make_payload())).await } else { Ok(()) };
    @async emit_async_parallel[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> => |s, b| b.emit_async_par::<E>(&s.inner.scope, payload, concurrency).await;
    @async emit_async_parallel_with[E: EventKey<Mode = AsyncMode>](make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError> => |s, _b| if s.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, false) { s.emit_async_parallel::<E>(Arc::new(make_payload()), concurrency).await } else { Ok(()) };
    @async emit_async_traced[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>) -> DispatchReport => |s, b| s.record_if_tracing(b.emit_async_traced_in_scope::<E>(&s.inner.scope, payload, 1).await);
    @async emit_async_parallel_traced[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport => |s, b| s.record_if_tracing(b.emit_async_traced_in_scope::<E>(&s.inner.scope, payload, concurrency).await);
    @async emit_mut_async_traced[E: EventKey<Mode = MutAsyncMode>](payload: E::Payload) -> (Option<E::Payload>, DispatchReport) => |s, b| { let (r, rep) = b.emit_mut_async_traced_in_scope::<E>(&s.inner.scope, payload).await; (r, s.record_if_tracing(rep)) };
  }
  fn lazy_emit_has_listeners(&self, name_hash: u64, name: &str, sync_only: bool) -> bool {
    let bus = &self.inner.root.events;
    let has = bus.has_any_for_hashed(name_hash, name, Some(&self.inner.scope), sync_only);
    if !has && bus.is_tracing() {
      bus.record_skipped_trace(name_hash, name, &self.inner.scope, sync_only);
    }
    has
  }
  fn record_if_tracing(&self, report: DispatchReport) -> DispatchReport {
    if self.inner.root.events.is_tracing() {
      self.inner.root.events.record_trace(&self.inner.scope, report.clone());
    }
    report
  }
  #[inline(always)]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_in_scope_counted::<E>(&self.inner.scope, payload).map(|_| ())
  }
  #[inline(always)]
  pub fn emit_mut<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.inner.root.events.emit_mut_in_scope::<E>(&self.inner.scope, payload)
  }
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
  fn reg_sync_mut<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedMutSync<E::Payload> = Arc::new(move |p, c| Self::err_to_msg(l(p, c)));
    self.register::<E>(HookHandler::Typed { kind: EventListenerKind::MutSync, typed: Box::new(typed), pack: pack_fast_slice::<TypedMutSync<E::Payload>, false>, bail: None }, o, once)
  }
  fn reg_async_mut<
    E: EventKey<Mode = MutAsyncMode>,
    F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static,
  >(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedAsyncMut<E::Payload> = Arc::new(move |p, c, cx| poll_async_call(E::NAME, cx, || l(p, c)));
    self.register::<E>(
      HookHandler::Typed { kind: EventListenerKind::MutAsync, typed: Box::new(typed), pack: pack_fast_pairs::<TypedAsyncMut<E::Payload>, FastMutAsync<E::Payload>>, bail: None },
      o,
      once,
    )
  }
  fn reg_cascade<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedAsyncCascade<E::Payload, E::Output> = Arc::new(move |p, n| catch_sync(E::NAME, || Ok(l(p, n))).unwrap_or_else(|e| Box::pin(ready(Err(e)))));
    self.register::<E>(
      HookHandler::Typed {
        kind: EventListenerKind::Cascade,
        typed: Box::new(typed),
        pack: pack_fast_pairs::<TypedAsyncCascade<E::Payload, E::Output>, FastCascade<E::Payload, E::Output>>,
        bail: None,
      },
      o,
      false,
    )
  }
  fn reg_wild_entry(&self, wk: WildcardKey, payload_name: &'static str, once: bool, handler: HookHandler, o: EventOptions) -> Result<Disposable, CoreError> {
    self.register_entry(RegisterSpec { label: wk.effect_label(), target: HookTarget::Wild(wk), payload_ty: TypeId::of::<()>(), payload_name, output_name: "()", once }, handler, o)
  }
  fn reg_pattern<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, pat: &str, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> {
    self.reg_wildcard(parse_wildcard_pattern(pat)?, l, once, o)
  }
  fn reg_wildcard<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> {
    self.reg_wild_entry(wk, "WildcardEvent", once, HookHandler::Wildcard(ArcSwapOption::from_pointee(Box::new(move |ev: &WildcardEvent<'_>| catch_sync(ev.name, || l(ev))) as WildcardFn)), o)
  }
  fn reg_pattern_async<F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, pat: &str, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.reg_wildcard_async(parse_wildcard_pattern(pat)?, l, once, o)
  }
  fn reg_wildcard_async<F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, wk: WildcardKey, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let f: AsyncWildcardFn = Box::new(move |ev: AsyncWildcardEvent| {
      let n = ev.name;
      catch_async_call(n, || l(ev))
    });
    self.reg_wild_entry(wk, "AsyncWildcardEvent", once, HookHandler::AsyncWildcard(ArcSwapOption::from_pointee(f)), o)
  }
  fn register<E: EventKey>(&self, handler: HookHandler, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
    self.register_entry(
      RegisterSpec {
        label: EffectLabel::Borrowed(E::NAME),
        target: HookTarget::Exact(const { hash_str_const(E::NAME) }, E::NAME),
        payload_ty: TypeId::of::<E::Payload>(),
        payload_name: type_name::<E::Payload>(),
        output_name: type_name::<E::Output>(),
        once,
      },
      handler,
      options,
    )
  }
  pub fn wait_for<E: EventKey<Mode = SyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    wait_with(signal, |tx| {
      self.once::<E, _>(
        move |p| {
          _ = lock(&tx).take().map(|tx| tx.send(p.clone()));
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
    wait_with(signal, |tx| {
      self.once_async::<E, _, _>(
        move |p| {
          _ = lock(&tx).take().map(|tx| tx.send(p));
          ready(Ok(E::Output::default()))
        },
        o,
      )
    })
  }
  pub fn wait_for_when<E: EventKey<Mode = SyncMode>, P: Fn(&E::Payload) -> bool + Send + Sync + 'static>(
    &self, predicate: P, o: EventOptions, signal: Option<AbortSignal>,
  ) -> BoxFuture<'static, Result<E::Payload, CoreError>>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    wait_when(E::NAME, predicate, signal, |st| self.on::<E, _>(move |p| st.handle(p, |p| *p, Clone::clone).map(|()| E::Output::default()), o))
  }
  pub fn wait_for_async_when<E: EventKey<Mode = AsyncMode>, P: Fn(&E::Payload) -> bool + Send + Sync + 'static>(
    &self, predicate: P, o: EventOptions, signal: Option<AbortSignal>,
  ) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>>
  where
    E::Output: Default,
  {
    wait_when(E::NAME, predicate, signal, |st| self.on_async::<E, _, _>(move |p| ready(st.handle(p, |p| p.as_ref(), |p| p).map(|()| E::Output::default())), o))
  }
  pub fn stream<E: EventKey<Mode = SyncMode>>(&self, options: EventStreamOptions) -> Result<EventStream<E::Payload>, CoreError>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    EventStream::build(options, |tx, ev| {
      self.on::<E, _>(
        move |p| {
          tx.send_sync(p.clone());
          Ok(E::Output::default())
        },
        ev,
      )
    })
  }
  pub fn stream_async<E: EventKey<Mode = AsyncMode>>(&self, options: EventStreamOptions) -> Result<EventStream<Arc<E::Payload>>, CoreError>
  where
    E::Output: Default,
  {
    EventStream::build(options, |tx, ev| {
      self.on_async::<E, _, _>(
        move |p| {
          let fut = tx.send_async(p);
          async move { fut.await.map(|()| E::Output::default()) }
        },
        ev,
      )
    })
  }
  fn reg_stream_wildcard(&self, wk: WildcardKey, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    EventStream::build(options, |tx, ev| self.reg_wild_entry(wk, "AsyncWildcardEvent", false, HookHandler::StreamWildcard(ArcSwapOption::from_pointee(tx)), ev))
  }
  of_event_getters! {
    listener_priority_of => listener_priority(handle: &Disposable) -> Option<i32>;
    listeners_of => listeners() -> Vec<ListenerInfo>;
    listeners_in_scope_of => listeners_in_scope() -> Vec<ListenerInfo>;
  }
  pub fn report_error(&self, err: CoreError) {
    let (fiber, err) = (self.fiber(), err.with_fiber(&self.fiber().name()));
    let extra = if self.has_hooks_of::<ErrorEvent>() {
      let report = FiberErrorReport { fiber: fiber.clone(), error: err.clone() };
      match self.inner.root.events.emit_in_scope_counted::<ErrorEvent>(&self.inner.scope, &report) {
        Ok(n) if n > 0 => return,
        Ok(_) => String::new(),
        Err(le) => format!(" (on_error listener failed: {le})"),
      }
    } else {
      String::new()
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
    let (raw_emit, bail): (TypedSyncEmit<E::Payload>, Option<(AnyBox, PackFastFn)>) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      (Arc::new(move |p: &E::Payload| Self::err_to_msg(l(p))), None)
    } else {
      let a = Arc::new(l);
      let le = Arc::clone(&a);
      (
        Arc::new(move |p: &E::Payload| Self::err_to_msg(le(p))),
        Some((Box::new(Arc::new(move |p: &E::Payload| a(p)) as TypedSync<E::Payload, E::Output>), pack_fast_slice::<TypedSync<E::Payload, E::Output>, true>)),
      )
    };
    self.register::<E>(HookHandler::Typed { kind: EventListenerKind::Sync, typed: Box::new(raw_emit), pack: pack_fast_slice::<TypedSyncEmit<E::Payload>, false>, bail }, o, once)
  }
  fn reg_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let (typed, bail): (TypedAsyncEmit<E::Payload>, Option<(AnyBox, PackFastFn)>) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      (Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_unit(E::NAME, cx, || l(p))), None)
    } else {
      let a = Arc::new(l);
      let le = Arc::clone(&a);
      (
        Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_unit(E::NAME, cx, || le(p))),
        Some((Box::new(Arc::new(move |p| catch_async_call(E::NAME, || a(p))) as TypedAsync<E::Payload, E::Output>), pack_fast_slice::<TypedAsync<E::Payload, E::Output>, true>)),
      )
    };
    self.register::<E>(HookHandler::Typed { kind: EventListenerKind::Async, typed: Box::new(typed), pack: pack_fast_slice::<TypedAsyncEmit<E::Payload>, false>, bail }, o, once)
  }
  fn run_fast_bail_sync<P, R>(name: &str, shard: &EventShard, snap: &HookSnap, fast: &FastBail<P, Option<R>>, scope: &Scope, payload: &P) -> Result<Option<R>, CoreError> {
    let (all_unscoped, scopes, target_scope, snap_ep) = (snap.all_unscoped, &snap.scopes, scope.0.as_slice(), snap.dispose_epoch);
    snap
      .entries
      .iter()
      .zip(fast.iter())
      .enumerate()
      .find_map(|(i, (entry, f))| {
        if (!all_unscoped && !scopes[i].matches(target_scope)) || (shard.dispose_epoch.load(Ordering::Acquire) != snap_ep && !entry.is_alive()) {
          return None;
        }
        let res = catch_sync(name, || f(payload));
        (!matches!(res, Ok(None))).then_some(res)
      })
      .unwrap_or(Ok(None))
  }
  async fn run_fast_bail_async<P, R>(shard: &EventShard, snap: &HookSnap, fast: &FastBailAsync<P, Option<R>>, scope: &Scope, payload: Arc<P>) -> Result<Option<R>, CoreError> {
    let (all_unscoped, scopes, target_scope, snap_ep, mut payload) = (snap.all_unscoped, &snap.scopes, scope.0.as_slice(), snap.dispose_epoch, Some(payload));
    for (i, f) in fast.iter().enumerate() {
      if (!all_unscoped && !scopes[i].matches(target_scope)) || (shard.dispose_epoch.load(Ordering::Acquire) != snap_ep && !snap.entries[i].is_alive()) {
        continue;
      }
      let Some(p) = (if i + 1 == fast.len() { payload.take() } else { payload.as_ref().map(Arc::clone) }) else { break };
      let res = f(p).await;
      if !matches!(res, Ok(None)) {
        return res;
      }
    }
    Ok(None)
  }
  fn run_bail_sync_entries<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, payload: &E::Payload,
  ) -> (Result<Option<R>, CoreError>, Option<DispatchReport>) {
    let (mut tr, mut guard) = (BailTrace::<R>::new::<TRACED>(E::NAME, bus), bus.once_guard());
    for h in entries {
      let Some((f, t)) = tr.prepare::<TRACED, E, TypedSync<E::Payload, Option<R>>>(bus, h, scope, &mut guard.fired, EventListenerKind::Sync) else {
        if !TRACED && tr.prior_error {
          return (std::mem::replace(&mut tr.out, Ok(None)), None);
        }
        continue;
      };
      if let Some(early) = tr.finish_step::<TRACED>(h, t, catch_sync(E::NAME, || f(payload))) {
        return (early, None);
      }
    }
    drop(guard);
    (tr.out, tr.acc.finish())
  }
  pub fn bail_traced<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) {
    let bus = &self.inner.root.events;
    let (res, rep) = bus.with_snap_hashed(const { hash_str_const(E::NAME) }, E::NAME, (Ok(None), None), |s| Self::run_bail_sync_entries::<true, E, R>(bus, &s.entries, &self.inner.scope, payload));
    (res, self.record_if_tracing(rep.unwrap_or_else(|| DispatchReport::empty(E::NAME))))
  }
  pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
    let (bus, scope, nh) = (&self.inner.root.events, &self.inner.scope, const { hash_str_const(E::NAME) });
    match bus.try_load_fast_clean(nh, E::NAME, TRACE_ACTIVE_BIT, |shard, snap| {
      snap.fast_bail.as_ref().and_then(|a| a.downcast_ref::<FastBail<E::Payload, Option<R>>>()).map(|fast| Self::run_fast_bail_sync(E::NAME, shard, snap, fast, scope, payload))
    }) {
      CleanSnap::Empty => Ok(None),
      CleanSnap::Fast(res) => res,
      CleanSnap::Miss if bus.is_observed_or_tracing() => self.bail_traced::<E, R>(payload).0,
      CleanSnap::Miss => bus.with_snap_hashed(nh, E::NAME, Ok(None), |s| Self::run_bail_sync_entries::<false, E, R>(bus, &s.entries, scope, payload).0),
    }
  }
  async fn run_bail_async_entries<const TRACED: bool, E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, payload: Arc<E::Payload>,
  ) -> (Result<Option<R>, CoreError>, Option<DispatchReport>) {
    let (mut tr, mut guard) = (BailTrace::<R>::new::<TRACED>(E::NAME, bus), bus.once_guard());
    for h in entries {
      let Some((f, t)) = tr.prepare::<TRACED, E, TypedAsync<E::Payload, Option<R>>>(bus, h, scope, &mut guard.fired, EventListenerKind::Async) else {
        if !TRACED && tr.prior_error {
          return (std::mem::replace(&mut tr.out, Ok(None)), None);
        }
        continue;
      };
      if let Some(early) = tr.finish_step::<TRACED>(h, t, f(Arc::clone(&payload)).await) {
        return (early, None);
      }
    }
    drop(guard);
    (tr.out, tr.acc.finish())
  }
  pub async fn bail_async_traced<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> (Result<Option<R>, CoreError>, DispatchReport) {
    let bus = &self.inner.root.events;
    let (res, rep) = match bus.snapshot_hashed(const { hash_str_const(E::NAME) }, E::NAME) {
      Some(snap) => Self::run_bail_async_entries::<true, E, R>(bus, &snap.entries, &self.inner.scope, payload).await,
      None => (Ok(None), None),
    };
    (res, self.record_if_tracing(rep.unwrap_or_else(|| DispatchReport::empty(E::NAME))))
  }
  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    let (bus, nh) = (&self.inner.root.events, const { hash_str_const(E::NAME) });
    match bus.try_load_fast_clean(nh, E::NAME, TRACE_ACTIVE_BIT, |shard, snap| {
      snap.fast_bail.as_ref().and_then(|a| a.downcast_ref::<FastBailAsync<E::Payload, Option<R>>>()).map(|_| (shard, Arc::clone(snap)))
    }) {
      CleanSnap::Empty => Ok(None),
      CleanSnap::Fast((shard, snap)) => match snap.fast_bail.as_ref().and_then(|a| a.downcast_ref::<FastBailAsync<E::Payload, Option<R>>>()) {
        Some(fast) => Self::run_fast_bail_async(shard, &snap, fast, &self.inner.scope, payload).await,
        None => Ok(None),
      },
      CleanSnap::Miss if bus.is_observed_or_tracing() => self.bail_async_traced::<E, R>(payload).await.0,
      CleanSnap::Miss => match bus.snapshot_hashed(nh, E::NAME) {
        Some(snap) => Self::run_bail_async_entries::<false, E, R>(bus, &snap.entries, &self.inner.scope, payload).await.0,
        None => Ok(None),
      },
    }
  }
  async fn run_fast_cascade<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    bus: &Arc<EventBus>, nh: u64, snap_ep: u64, layers: FastCascade<E::Payload, E::Output>, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    if layers.is_empty() {
      return catch_async_res(E::NAME, inner).await;
    }
    let (bus, shard_idx) = (Arc::clone(bus), bus.shard_idx_hashed(nh));
    let fut = run_cascade(
      layers,
      E::NAME,
      move |(e, f), make_next| (bus.shards[shard_idx].dispose_epoch.load(Ordering::Acquire) == snap_ep || EventBus::check_entry_alive_cold(e)).then(|| f(Arc::clone(&payload), make_next())),
      inner,
    );
    AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME)))
  }
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let (bus, nh) = (&self.inner.root.events, const { hash_str_const(E::NAME) });
    match bus.try_load_fast_clean(nh, E::NAME, TRACE_ACTIVE_BIT, |_, s| {
      s.all_unscoped.then(|| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()).map(|l| (Arc::clone(l), s.dispose_epoch))).flatten()
    }) {
      CleanSnap::Empty => catch_async_res(E::NAME, inner).await,
      CleanSnap::Fast((layers, snap_ep)) => Self::run_fast_cascade::<E, F>(bus, nh, snap_ep, layers, payload, inner).await,
      CleanSnap::Miss if bus.is_observed_or_tracing() => self.cascade_async_traced::<E, F>(payload, inner).await.0,
      CleanSnap::Miss => self.cascade_async_inner::<false, E, F>(payload, inner).await.0,
    }
  }
  pub async fn cascade_async_traced<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> (Result<E::Output, CoreError>, DispatchReport) {
    let (res, report) = self.cascade_async_inner::<true, E, F>(payload, inner).await;
    (res, self.record_if_tracing(report.unwrap_or_else(|| DispatchReport::empty(E::NAME))))
  }
  #[cold]
  async fn cascade_async_inner<const TRACED: bool, E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> (Result<E::Output, CoreError>, Option<DispatchReport>) {
    let (total_t, scope, bus, nh) = (TRACED.then(TraceTimer::start), &self.inner.scope, Arc::clone(&self.inner.root.events), const { hash_str_const(E::NAME) });
    let Some(snap) = bus.snapshot_hashed(nh, E::NAME) else {
      let res = catch_async_res(E::NAME, inner).await;
      return (res, total_t.map(|t| DispatchReport { event: E::NAME.to_owned(), called: Vec::new(), skipped: Vec::new(), stopped_by: None, total_duration: t.elapsed() }));
    };
    if !TRACED
      && !snap.has_capped
      && let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>())
    {
      let layers = Arc::clone(fast);
      let res = if snap.all_unscoped {
        Self::run_fast_cascade::<E, F>(&bus, nh, snap.dispose_epoch, layers, payload, inner).await
      } else if layers.is_empty() {
        catch_async_res(E::NAME, inner).await
      } else {
        let scope = scope.clone();
        let fut = run_cascade(layers, E::NAME, move |(e, f), make_next| (e.matches(&scope) && e.is_alive()).then(|| f(Arc::clone(&payload), make_next())), inner);
        AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME)))
      };
      return (res, None);
    }
    let mut layers: Vec<TracedCascadeLayer<E::Payload, E::Output>> = Vec::with_capacity(snap.entries.len());
    for (idx, h) in snap.entries.iter().enumerate() {
      if h.check_eligible(scope).is_err() {
        if TRACED {
          layers.push((idx, Arc::clone(h), None));
        }
        continue;
      }
      let Some(f) = h.handler.typed_ref(EventListenerKind::Cascade).and_then(|t| t.downcast_ref::<TypedAsyncCascade<E::Payload, E::Output>>()).cloned() else {
        let err = mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output");
        let rep = total_t.map(|t| {
          let skipped = snap.entries.iter().enumerate().filter(|&(i, _)| i != idx).map(|(_, e)| e.to_skipped(E::NAME, e.check_eligible(scope).err().unwrap_or(SkipReason::PriorError))).collect();
          DispatchReport { event: E::NAME.to_owned(), called: vec![h.to_trace(E::NAME, Duration::ZERO, false, Some(err.to_string()))], skipped, stopped_by: None, total_duration: t.elapsed() }
        });
        return (Err(err), rep);
      };
      layers.push((idx, Arc::clone(h), Some(f)));
    }
    if !TRACED && layers.is_empty() {
      return (catch_async_res(E::NAME, inner).await, None);
    }
    let layers_arc: Arc<[TracedCascadeLayer<E::Payload, E::Output>]> = Arc::from(layers);
    let (layers_tail, scope_cb, fired) = (Arc::clone(&layers_arc), scope.clone(), Arc::new(Mutex::new(Vec::<Arc<HookEntry>>::new())));
    let _cleanup = SharedOnceGuard { bus: &bus, fired: Arc::clone(&fired) };
    let trace = TRACED.then(|| CascadeTrace::new(E::NAME, layers_arc.len(), bus.load_observer()));
    let (fired_cb, bus_cb, trace_cb) = (Arc::clone(&fired), Arc::clone(&bus), trace.clone());
    let fut = run_cascade(
      layers_arc,
      E::NAME,
      move |(idx, e, f_opt), make_next| {
        if let Some(tr) = &trace_cb {
          let mut st = lock(&tr.state);
          st.high_water = st.high_water.max(*idx + 1);
        }
        let claimed = e.claim_traced(&bus_cb, &mut lock(&fired_cb), &scope_cb);
        match (claimed, f_opt) {
          (Ok(()), Some(f)) => {
            let raw_next = make_next();
            Some(match &trace_cb {
              None => f(Arc::clone(&payload), raw_next),
              Some(tr) => tr.wrap_layer(e, raw_next, |tn| f(Arc::clone(&payload), tn)),
            })
          }
          (res, _) => {
            if let Some(tr) = &trace_cb {
              lock(&tr.state).skipped.push(e.to_skipped(tr.event, res.err().unwrap_or_else(|| e.check_eligible(&scope_cb).err().unwrap_or(SkipReason::OutOfScope))));
            }
            None
          }
        }
      },
      inner,
    );
    let res = AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME)));
    let rep = trace.zip(total_t).map(|(tr, total_t)| tr.finish(&layers_tail, scope, &res, total_t));
    (res, rep)
  }
  fn register_entry(&self, spec: RegisterSpec, handler: HookHandler, options: EventOptions) -> Result<Disposable, CoreError> {
    let effective_max = if spec.once { Some(options.max_calls.map_or(1, |n| n.min(1))) } else { options.max_calls };
    if effective_max == Some(0) || options.signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      drop(handler);
      let disp = self.effect(|| Ok(EffectOutput::None), Some(spec.label.as_str()))?;
      let _ = disp.dispose_sync();
      return Ok(disp);
    }
    let (bus, fiber, priority, wild_kind) = (Arc::clone(&self.inner.root.events), self.fiber(), options.priority, handler.wildcard_kind());
    let entry = Arc::new(HookEntry {
      state: AtomicUsize::new(effective_max.map_or(STATE_UNBOUNDED, |n| n.min(STATE_UNBOUNDED - 1))),
      chain_key: AtomicU64::new(Key::NONE_RAW),
      id: NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed),
      slot: OnceLock::new(),
      disposable: OnceLock::new(),
      abort_sub: OnceLock::new(),
      scope: self.inner.scope.clone(),
      global: options.global,
      once: effective_max == Some(1),
      capped: effective_max.is_some(),
      priority,
      fiber_id: fiber.id(),
      fiber_name: fiber.name_arc(),
      label: options.label,
      payload_ty: spec.payload_ty,
      payload_name: spec.payload_name,
      output_name: spec.output_name,
      handler,
    });
    bus.delta_live(wild_kind, true);
    let disp = match fiber.attach_event_hook(self, Arc::clone(&bus), Arc::clone(&entry), spec.label) {
      Ok(d) => d,
      Err(e) => {
        if entry.state.swap(STATE_DEAD, Ordering::SeqCst) != STATE_DEAD {
          bus.delta_live(wild_kind, false);
        }
        return Err(e);
      }
    };
    let disp_weak = Arc::downgrade(&disp.entry);
    let _ = entry.disposable.set(Weak::clone(&disp_weak));
    if let Some(sig) = options.signal {
      let sub = sig.on_abort_scoped(move || {
        if let Some(entry) = disp_weak.upgrade() {
          let _ = Disposable { entry }.dispose_sync();
        }
      });
      let _ = entry.abort_sub.set(Mutex::new(Some(sub)));
      if !entry.is_alive() {
        entry.clear_abort_sub();
      }
    }
    if entry.is_alive() {
      let max = bus.max_listeners.load(Ordering::Relaxed);
      let max_guard = (max != 0).then(|| (max, bus.max_listeners_gen.load(Ordering::Relaxed)));
      match spec.target {
        HookTarget::Exact(name_hash, name) => {
          if let Some(count) = bus.shard_hashed(name_hash).insert(name_hash, name, priority, Arc::clone(&entry), options.prepend, max_guard) {
            bus.warn_max_listeners(name, count, max, fiber);
          }
        }
        HookTarget::Wild(wk) => {
          let pattern = max_guard.map(|_| wk.pattern());
          if let Some(count) = bus.wildcards.insert(wk, priority, Arc::clone(&entry), options.prepend, max_guard)
            && let Some(p) = pattern
          {
            bus.warn_max_listeners(&p, count, max, fiber);
          }
        }
      }
      if !entry.is_alive() {
        bus.remove_entry(&entry);
      }
    }
    Ok(disp)
  }
  ev_subs!(ctx);
}

#[derive(Clone)]
pub struct EventEmitter {
  ctx: Context,
}
impl_debug! { EventEmitter: |s, f| f.debug_struct("EventEmitter").field("fiber_id", &s.ctx.fiber().id()).finish(); }
macro_rules! emitter_fwd {
  ($(sync $name:ident $([$($g:tt)*])? ($($a:ident : $t:ty),*) -> $ret:ty $(=> <$($tg:ty),*>)?;)* $(async $aname:ident [$($ag:tt)*] ($($aa:ident : $at:ty),*) -> $aret:ty $(=> <$($atg:ty),*>)?;)*) => {
    $(#[inline] pub fn $name $(<$($g)*>)? (&self $(, $a: $t)*) -> $ret { self.ctx.$name$(::<$($tg),*>)?($($a),*) })*
    $(pub async fn $aname<$($ag)*>(&self $(, $aa: $at)*) -> $aret { self.ctx.$aname$(::<$($atg),*>)?($($aa),*).await })*
  };
}
impl EventEmitter {
  pub fn with_child_scope(&self) -> Self {
    Self { ctx: self.ctx.with_child_scope() }
  }
  of_event_getters! {
    listener_priority_of => listener_priority(handle: &Disposable) -> Option<i32>;
    listeners_of => listeners() -> Vec<ListenerInfo>;
    listeners_in_scope_of => listeners_in_scope() -> Vec<ListenerInfo>;
  }
  emitter_fwd! {
    sync has_any_hooks () -> bool;
    sync has_hooks (name: &str) -> bool;
    sync has_hooks_in_scope (name: &str) -> bool;
    sync listener_count (name: &str) -> usize;
    sync listener_count_in_scope (name: &str) -> usize;
    sync listener_priority (name: &str, handle: &Disposable) -> Option<i32>;
    sync event_names () -> Vec<String>;
    sync event_names_in_scope () -> Vec<String>;
    sync listeners (name: &str) -> Vec<ListenerInfo>;
    sync listeners_in_scope (name: &str) -> Vec<ListenerInfo>;
    sync all_listeners () -> Vec<ListenerInfo>;
    sync all_listeners_in_scope () -> Vec<ListenerInfo>;
    sync report_error (err: CoreError) -> ();
    sync is_event_tracing_enabled () -> bool;
    sync trace_events () -> EventTraceSession;
    sync event_trace_limit () -> usize;
    sync event_trace_report () -> EventTraceReport;
    sync has_event_listener_observer () -> bool;
    sync max_listeners () -> usize;
    sync has_hooks_of [E: EventKey] () -> bool => <E>;
    sync has_hooks_in_scope_of [E: EventKey] () -> bool => <E>;
    sync listener_count_of [E: EventKey] () -> usize => <E>;
    sync listener_count_in_scope_of [E: EventKey] () -> usize => <E>;
    sync emit [E: EventKey<Mode = SyncMode>] (payload: &E::Payload) -> Result<(), AggregateError> => <E>;
    sync emit_with [E: EventKey<Mode = SyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => <E>;
    sync emit_mut [E: EventKey<Mode = MutSyncMode>] (payload: &mut E::Payload) -> Result<bool, AggregateError> => <E>;
    sync emit_mut_with [E: EventKey<Mode = MutSyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> => <E>;
    sync emit_traced [E: EventKey<Mode = SyncMode>] (payload: &E::Payload) -> DispatchReport => <E>;
    sync emit_mut_traced [E: EventKey<Mode = MutSyncMode>] (payload: &mut E::Payload) -> DispatchReport => <E>;
    sync bail [E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static] (payload: &E::Payload) -> Result<Option<R>, CoreError> => <E, R>;
    sync bail_traced [E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static] (payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) => <E, R>;
    async emit_mut_async [E: EventKey<Mode = MutAsyncMode>] (payload: E::Payload) -> Result<(E::Payload, bool), CoreError> => <E>;
    async emit_mut_async_with [E: EventKey<Mode = MutAsyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> => <E>;
    async emit_async [E: EventKey<Mode = AsyncMode>] (payload: Arc<E::Payload>) -> Result<(), AggregateError> => <E>;
    async emit_async_with [E: EventKey<Mode = AsyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => <E>;
    async emit_async_parallel [E: EventKey<Mode = AsyncMode>] (payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> => <E>;
    async emit_async_parallel_with [E: EventKey<Mode = AsyncMode>] (make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError> => <E>;
    async emit_async_traced [E: EventKey<Mode = AsyncMode>] (payload: Arc<E::Payload>) -> DispatchReport => <E>;
    async emit_async_parallel_traced [E: EventKey<Mode = AsyncMode>] (payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport => <E>;
    async emit_mut_async_traced [E: EventKey<Mode = MutAsyncMode>] (payload: E::Payload) -> (Option<E::Payload>, DispatchReport) => <E>;
    async bail_async [E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static] (payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> => <E, R>;
    async bail_async_traced [E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static] (payload: Arc<E::Payload>) -> (Result<Option<R>, CoreError>, DispatchReport) => <E, R>;
    async cascade_async [E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static] (payload: Arc<E::Payload>, inner: F) -> Result<E::Output, CoreError> => <E, F>;
    async cascade_async_traced [E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static] (payload: Arc<E::Payload>, inner: F) -> (Result<E::Output, CoreError>, DispatchReport) => <E, F>;
  }
}

enum CleanSnap<T> {
  Empty,
  Fast(T),
  Miss,
}
enum FastFut<'a, In, Out, Pending> {
  Start(Option<In>),
  Pending(Pending),
  Slow(BoxFuture<'a, Out>),
}
struct MutPending<'a, P> {
  shard: &'a EventShard,
  snap: Arc<HookSnap>,
  next_idx: usize,
  fut: BoxFuture<'static, Result<(P, EventControl), CoreError>>,
}
struct SeqPending<'a, P> {
  shard: &'a EventShard,
  snap: Arc<HookSnap>,
  next_idx: usize,
  payload: Option<Arc<P>>,
  fut: BoxFuture<'static, Result<(), CoreError>>,
  errors: Option<Box<ErrList>>,
}
enum HookTarget {
  Exact(u64, &'static str),
  Wild(WildcardKey),
}
struct RegisterSpec {
  label: EffectLabel,
  target: HookTarget,
  payload_ty: TypeId,
  payload_name: &'static str,
  output_name: &'static str,
  once: bool,
}

struct CascadeTraceState {
  called: Vec<(Arc<HookEntry>, Option<ListenerTrace>)>,
  skipped: Vec<SkippedListener>,
  high_water: usize,
  stopped_by: Option<u64>,
  had_err: bool,
}
#[derive(Clone)]
struct CascadeTrace {
  event: &'static str,
  state: Arc<Mutex<CascadeTraceState>>,
  observer: Option<Arc<ListenerObserverHook>>,
}
impl CascadeTrace {
  fn new(event: &'static str, cap: usize, observer: Option<Arc<ListenerObserverHook>>) -> Self {
    Self { event, state: Arc::new(Mutex::new(CascadeTraceState { called: Vec::with_capacity(cap), skipped: Vec::new(), high_water: 0, stopped_by: None, had_err: false })), observer }
  }
  fn wrap_layer<O: Send + 'static>(
    &self, e: &Arc<HookEntry>, raw_next: AsyncNext<O>, run: impl FnOnce(AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>>,
  ) -> BoxFuture<'static, Result<O, CoreError>> {
    let next_called = Arc::new(AtomicBool::new(false));
    let nf = Arc::clone(&next_called);
    let tracked_next: AsyncNext<O> = Arc::new(move || {
      let (nf, rn) = (Arc::clone(&nf), Arc::clone(&raw_next));
      Box::pin(async move {
        nf.store(true, Ordering::Release);
        rn().await
      })
    });
    let slot_idx = {
      let mut s = lock(&self.state);
      s.called.push((Arc::clone(e), None));
      s.called.len() - 1
    };
    let t = TraceTimer::start();
    let (mut obs_guard, fut, e, st_fut, obs_fut, event) =
      (ObserverExitGuard::enter(&self.observer, e, self.event, t), run(tracked_next), Arc::clone(e), Arc::clone(&self.state), self.observer.clone(), self.event);
    Box::pin(async move {
      let res = fut.await;
      obs_guard.disarm();
      let (dur, stopped_now, err_msg) = (t.elapsed(), !next_called.load(Ordering::Acquire) && res.is_ok(), res.as_ref().err().map(ToString::to_string));
      if let Some(obs) = &obs_fut {
        obs.exit(&e.to_listener_event(event), dur, stopped_now, err_msg.as_deref());
      }
      let trace = e.to_trace(event, dur, stopped_now, err_msg);
      let mut s = lock(&st_fut);
      if stopped_now && s.stopped_by.is_none() {
        s.stopped_by = Some(e.id);
      }
      s.had_err |= res.is_err();
      s.called[slot_idx].1 = Some(trace);
      res
    })
  }
  fn finish<P, O>(&self, layers: &[TracedCascadeLayer<P, O>], scope: &Scope, res: &Result<O, CoreError>, total_t: TraceTimer) -> DispatchReport {
    let mut s = lock(&self.state);
    let any_err = s.had_err || res.is_err();
    for (_, e, _) in &layers[s.high_water..] {
      s.skipped.push(e.to_skipped(self.event, if any_err { e.check_eligible(scope).err().unwrap_or(SkipReason::PriorError) } else { e.stopped_skip_reason(scope) }));
    }
    let panic_err = res.as_ref().err().map(ToString::to_string);
    let called = std::mem::take(&mut s.called).into_iter().map(|(e, tr)| tr.unwrap_or_else(|| e.to_trace(self.event, Duration::ZERO, false, panic_err.clone()))).collect();
    DispatchReport { event: self.event.to_owned(), called, skipped: std::mem::take(&mut s.skipped), stopped_by: s.stopped_by, total_duration: total_t.elapsed() }
  }
}

type TracedCascadeLayer<P, O> = (usize, Arc<HookEntry>, Option<TypedAsyncCascade<P, O>>);

type TraceEnter = (TraceTimer, ObserverExitGuard);
struct TraceAcc {
  event: &'static str,
  total_t: Option<TraceTimer>,
  called: Vec<ListenerTrace>,
  skipped: Vec<SkippedListener>,
  stopped_by: Option<u64>,
  observer: Option<Arc<ListenerObserverHook>>,
}
impl TraceAcc {
  fn new<const TRACED: bool>(event: &'static str, bus: &EventBus) -> Self {
    Self { event, total_t: TRACED.then(TraceTimer::start), called: Vec::new(), skipped: Vec::new(), stopped_by: None, observer: TRACED.then(|| bus.load_observer()).flatten() }
  }
  fn enter<const TRACED: bool>(&self, h: &Arc<HookEntry>) -> Option<TraceEnter> {
    TRACED.then(|| {
      let timer = TraceTimer::start();
      (timer, ObserverExitGuard::enter(&self.observer, h, self.event, timer))
    })
  }
  fn skip<const TRACED: bool>(&mut self, h: &HookEntry, reason: SkipReason) {
    if TRACED {
      self.skipped.push(h.to_skipped(self.event, reason));
    }
  }
  fn finish(self) -> Option<DispatchReport> {
    self.total_t.map(|t| DispatchReport { event: self.event.to_owned(), called: self.called, skipped: self.skipped, stopped_by: self.stopped_by, total_duration: t.elapsed() })
  }
  fn exit<const TRACED: bool>(&mut self, h: &HookEntry, enter: Option<TraceEnter>, stopped: bool, err: Option<String>) {
    if !TRACED {
      return;
    }
    let dur = enter.map_or(Duration::ZERO, |(timer, mut guard)| {
      guard.disarm();
      timer.elapsed()
    });
    if let Some(obs) = &self.observer {
      obs.exit(&h.to_listener_event(self.event), dur, stopped, err.as_deref());
    }
    if stopped && self.stopped_by.is_none() {
      self.stopped_by = Some(h.id);
    }
    self.called.push(h.to_trace(self.event, dur, stopped, err));
  }
  fn record_mismatch<const TRACED: bool>(&mut self, h: &HookEntry, err: String) {
    if TRACED {
      if let Some(obs) = &self.observer {
        let ev = h.to_listener_event(self.event);
        obs.enter(&ev);
        obs.exit(&ev, Duration::ZERO, false, Some(err.as_str()));
      }
      self.called.push(h.to_trace(self.event, Duration::ZERO, false, Some(err)));
    }
  }
}

struct BailTrace<R> {
  acc: TraceAcc,
  prior_error: bool,
  out: Result<Option<R>, CoreError>,
}
impl<R> BailTrace<R> {
  fn new<const TRACED: bool>(event: &'static str, bus: &EventBus) -> Self {
    Self { acc: TraceAcc::new::<TRACED>(event, bus), prior_error: false, out: Ok(None) }
  }
  fn prepare<'h, const TRACED: bool, E: EventKey, T: 'static>(
    &mut self, bus: &EventBus, h: &'h Arc<HookEntry>, scope: &Scope, fired: &mut Vec<Arc<HookEntry>>, expected: EventListenerKind,
  ) -> Option<(&'h T, Option<TraceEnter>)> {
    if TRACED && (self.prior_error || self.acc.stopped_by.is_some()) {
      self.acc.skip::<TRACED>(h, if self.prior_error { h.check_eligible(scope).err().unwrap_or(SkipReason::PriorError) } else { h.stopped_skip_reason(scope) });
      return None;
    }
    if let Err(r) = h.check_eligible(scope) {
      self.acc.skip::<TRACED>(h, r);
      return None;
    }
    let Some(f) = h.handler.bail_ref(expected).and_then(|b| b.downcast_ref::<T>()) else {
      let err = mismatch_err::<E>(h, expected, "bail output");
      self.acc.record_mismatch::<TRACED>(h, err.to_string());
      (self.out, self.prior_error) = (Err(err), true);
      return None;
    };
    if let Err(r) = h.claim_traced(bus, fired, scope) {
      self.acc.skip::<TRACED>(h, r);
      return None;
    }
    Some((f, self.acc.enter::<TRACED>(h)))
  }
  fn finish_step<const TRACED: bool>(&mut self, h: &HookEntry, t: Option<TraceEnter>, res: Result<Option<R>, CoreError>) -> Option<Result<Option<R>, CoreError>> {
    if !TRACED {
      return (!matches!(res, Ok(None))).then_some(res);
    }
    match res {
      Ok(None) => self.acc.exit::<TRACED>(h, t, false, None),
      Ok(Some(v)) => {
        self.acc.exit::<TRACED>(h, t, true, None);
        self.out = Ok(Some(v));
      }
      Err(err) => {
        self.acc.exit::<TRACED>(h, t, false, Some(err.to_string()));
        (self.out, self.prior_error) = (Err(err), true);
      }
    }
    None
  }
}

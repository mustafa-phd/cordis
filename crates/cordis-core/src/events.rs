use crate::{
  context::Context,
  fiber::{Disposable, EffectEntry, EffectOutput, Fiber},
  utils::{
    AbortSignal, AbortSubscription, AggregateError, AnyArc, CachePadded, CoreError, DirtyKeys, EffectLabel, FastBuildHasher, FastMap, FastSet, IdPath, PollStep, SingleOrMap, SmallBuf, SmallSet,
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

const EVENT_SHARDS: usize = 32;
const MAX_WILD_ONLY_CACHE_ENTRIES: usize = 64;
const WILD_ACTIVE_BIT: u64 = 1 << 63;
const TRACE_ACTIVE_BIT: u64 = 1 << 62;
const ASYNC_WILD_ACTIVE_BIT: u64 = 1 << 61;
const FLAG_BITS: u64 = WILD_ACTIVE_BIT | TRACE_ACTIVE_BIT;
const ALL_FLAG_BITS: u64 = FLAG_BITS | ASYNC_WILD_ACTIVE_BIT;
const VERSION_MASK: u64 = !ALL_FLAG_BITS;
const WILD_PREFIX_SHARDS: usize = 16;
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

enum FastSlice<F> {
  One { entry: Arc<HookEntry>, f: F },
  Two { e0: Arc<HookEntry>, f0: F, e1: Arc<HookEntry>, f1: F },
  Many { entries: Box<[Arc<HookEntry>]>, fns: Box<[F]> },
}
impl<F> FastSlice<F> {
  #[inline(always)]
  fn len(&self) -> usize {
    match self {
      Self::One { .. } => 1,
      Self::Two { .. } => 2,
      Self::Many { fns, .. } => fns.len(),
    }
  }
  #[inline(always)]
  fn get(&self, i: usize) -> (&Arc<HookEntry>, &F) {
    match self {
      Self::One { entry, f } => (entry, f),
      Self::Two { e0, f0, .. } if i == 0 => (e0, f0),
      Self::Two { e1, f1, .. } => (e1, f1),
      Self::Many { entries, fns } => (&entries[i], &fns[i]),
    }
  }
}
type FastSync<P> = FastSlice<TypedSyncEmit<P>>;
type FastMutSync<P> = FastSlice<TypedMutSync<P>>;
type FastAsync<P> = FastSlice<TypedAsyncEmit<P>>;
type FastBail<P, O> = FastSlice<TypedSync<P, O>>;
type FastBailAsync<P, O> = FastSlice<TypedAsync<P, O>>;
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
  fn new(cap: usize, dropped: Arc<AtomicU64>) -> Arc<Self> {
    let cap = cap.max(1);
    Arc::new(Self { cap, state: Mutex::new(RingState { buf: VecDeque::with_capacity(cap.min(256)), closed: false, waker: None }), dropped })
  }
  fn with_wake(&self, f: impl FnOnce(&mut RingState<T>) -> Option<Waker>) {
    if let Some(w) = f(&mut lock(&self.state)) {
      w.wake();
    }
  }
  fn push(&self, item: T) {
    self.with_wake(|st| {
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
    })
  }
  fn close(&self) {
    self.with_wake(|st| {
      st.closed = true;
      st.waker.take()
    })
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
        let ring = RingQueue::new(cap, Arc::clone(&dropped));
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
    self.close_inner()
  }
}
impl<T> EventStream<T> {
  fn close_inner(&mut self) {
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
    self.close_inner();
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
    let st = lock(&self.bus.tracer.state);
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

struct RecordedDispatch {
  scope: Scope,
  report: DispatchReport,
}
struct TracerState {
  manual_enabled: bool,
  sessions: usize,
  base_seq: u64,
  manual_start_seq: u64,
  max_dispatches: usize,
  dispatches: VecDeque<RecordedDispatch>,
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
struct EventTracer {
  active: CachePadded<AtomicBool>,
  state: Mutex<TracerState>,
}
impl Default for EventTracer {
  fn default() -> Self {
    Self { active: CachePadded(AtomicBool::new(false)), state: Mutex::new(TracerState::default()) }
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
  fn new(ctx: &'a Context) -> Self {
    Self { ctx, handles: Vec::new(), defaults: None }
  }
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
  fn into_handles(mut self) -> Vec<Disposable> {
    std::mem::take(&mut self.handles)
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
  Sync { typed: Box<dyn Any + Send + Sync>, pack: PackFastFn, bail: Option<Box<dyn Any + Send + Sync>>, pack_bail: Option<PackFastFn> },
  Async { typed: Box<dyn Any + Send + Sync>, pack: PackFastFn, bail: Option<Box<dyn Any + Send + Sync>>, pack_bail: Option<PackFastFn> },
  Cascade { typed: Box<dyn Any + Send + Sync>, pack: PackFastFn },
  SyncMut { typed: Box<dyn Any + Send + Sync>, pack: PackFastFn },
  AsyncMut { typed: Box<dyn Any + Send + Sync>, pack: PackFastFn },
  Wildcard(ArcSwapOption<WildcardFn>),
  AsyncWildcard(ArcSwapOption<AsyncWildcardFn>),
  StreamWildcard(ArcSwapOption<StreamTx<AsyncWildcardEvent>>),
}
impl HookHandler {
  fn clear_wildcard(&self) {
    match self {
      Self::Wildcard(slot) => slot.store(None),
      Self::AsyncWildcard(slot) => slot.store(None),
      Self::StreamWildcard(slot) => slot.store(None),
      _ => {}
    }
  }
  fn kind(&self) -> EventListenerKind {
    match self {
      Self::Sync { .. } => EventListenerKind::Sync,
      Self::Async { .. } => EventListenerKind::Async,
      Self::Cascade { .. } => EventListenerKind::Cascade,
      Self::SyncMut { .. } => EventListenerKind::MutSync,
      Self::AsyncMut { .. } => EventListenerKind::MutAsync,
      Self::Wildcard(_) => EventListenerKind::Wildcard,
      Self::AsyncWildcard(_) | Self::StreamWildcard(_) => EventListenerKind::AsyncWildcard,
    }
  }
  fn is_wildcard(&self) -> bool {
    matches!(self, Self::Wildcard(_) | Self::AsyncWildcard(_) | Self::StreamWildcard(_))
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
      _ => WildcardKind::None,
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
  fn chain_key(&self) -> Option<Key> {
    Key::from_u64(self.chain_key.load(Ordering::Acquire))
  }
  fn set_chain_key(&self, key: Option<Key>) {
    self.chain_key.store(key.map_or(Key::NONE_RAW, Key::to_u64), Ordering::Release)
  }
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
    if dispose_effect && let Some(d) = self.disposable.get().and_then(Weak::upgrade) {
      let _ = d.dispose_sync_only();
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

fn pack_fast_pairs<T: Clone + Send + Sync + 'static, C: FromIterator<(Arc<HookEntry>, T)> + Send + Sync + 'static>(
  entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&(dyn Any + Send + Sync)>,
) -> Option<AnyBox> {
  Some(Box::new(entries.iter().map(|h| get(&h.handler)?.downcast_ref::<T>().map(|f| (Arc::clone(h), f.clone()))).collect::<Option<C>>()?))
}
fn build_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&(dyn Any + Send + Sync)>) -> Option<FastSlice<T>> {
  match entries {
    [e] => Some(FastSlice::One { entry: Arc::clone(e), f: get(&e.handler)?.downcast_ref::<T>()?.clone() }),
    [e0, e1] => Some(FastSlice::Two { e0: Arc::clone(e0), f0: get(&e0.handler)?.downcast_ref::<T>()?.clone(), e1: Arc::clone(e1), f1: get(&e1.handler)?.downcast_ref::<T>()?.clone() }),
    _ => Some(FastSlice::Many { entries: entries.iter().cloned().collect(), fns: entries.iter().map(|h| get(&h.handler)?.downcast_ref::<T>().cloned()).collect::<Option<Box<[_]>>>()? }),
  }
}
fn pack_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&(dyn Any + Send + Sync)>) -> Option<AnyBox> {
  Some(Box::new(build_fast_slice::<T>(entries, get)?))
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
macro_rules! pack_fast_fn {
  ($($name:ident [$($g:ident),+] => $helper:ident::<$($ty:ty),+> ($pat:pat => $out:expr);)+) => {
    $(fn $name<$($g: Send + Sync + 'static),+>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> { $helper::<$($ty),+>(entries, |h| match h { $pat => $out, _ => None }) })+
  };
}
pack_fast_fn! {
  pack_fast_sync [P] => pack_fast_slice::<TypedSyncEmit<P>>(HookHandler::Sync { typed, .. } => Some(typed.as_ref()));
  pack_fast_bail_sync [P, O] => pack_fast_slice::<TypedSync<P, O>>(HookHandler::Sync { bail: Some(b), .. } => Some(b.as_ref()));
  pack_fast_mut_sync [P] => pack_fast_slice::<TypedMutSync<P>>(HookHandler::SyncMut { typed, .. } => Some(typed.as_ref()));
  pack_fast_async [P] => pack_fast_slice::<TypedAsyncEmit<P>>(HookHandler::Async { typed, .. } => Some(typed.as_ref()));
  pack_fast_bail_async [P, O] => pack_fast_slice::<TypedAsync<P, O>>(HookHandler::Async { bail: Some(b), .. } => Some(b.as_ref()));
  pack_fast_mut_async [P] => pack_fast_pairs::<TypedAsyncMut<P>, FastMutAsync<P>>(HookHandler::AsyncMut { typed, .. } => Some(typed.as_ref()));
  pack_fast_cascade [P, O] => pack_fast_pairs::<TypedAsyncCascade<P, O>, FastCascade<P, O>>(HookHandler::Cascade { typed, .. } => Some(typed.as_ref()));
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
trait CascadeRunner<L, O>: Send + Sync + 'static {
  fn run(&self, layer: &L, make_next: impl Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>>;
}
struct FnCascadeRunner<R>(R);
impl<L, O, R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static> CascadeRunner<L, O> for FnCascadeRunner<R> {
  #[inline]
  fn run(&self, layer: &L, make_next: impl Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> {
    (self.0)(layer, &make_next)
  }
}
struct FastCascadeRunner<P> {
  payload: Arc<P>,
  bus: Arc<EventBus>,
  shard_idx: usize,
  snap_ep: u64,
}
impl<P: Send + Sync + 'static, O: Send + 'static> CascadeRunner<(Arc<HookEntry>, TypedAsyncCascade<P, O>), O> for FastCascadeRunner<P> {
  #[inline(always)]
  fn run(&self, (e, f): &(Arc<HookEntry>, TypedAsyncCascade<P, O>), make_next: impl Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> {
    (self.bus.shards[self.shard_idx].dispose_epoch.load(Ordering::Acquire) == self.snap_ep || EventBus::check_entry_alive_cold(e)).then(|| f(Arc::clone(&self.payload), make_next()))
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
fn cascade_step<L: Send + Sync + 'static, O: Send + 'static, R: CascadeRunner<L, O>, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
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
    if let Some(fut) = state.run.run(layer, make_next) {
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
fn run_cascade_with<L: Send + Sync + 'static, O: Send + 'static, R: CascadeRunner<L, O>, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  layers: Arc<[L]>, name: &'static str, run: R, inner: F,
) -> BoxFuture<'static, Result<O, CoreError>> {
  let called = CalledFlags::new(layers.len());
  cascade_step(Arc::new(CascadeState { layers, name, run, inner: Mutex::new(Some(inner)), called, _marker: std::marker::PhantomData }), 0)
}
pub(super) fn run_cascade<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  layers: Arc<[L]>, name: &'static str, run: R, inner: F,
) -> BoxFuture<'static, Result<O, CoreError>> {
  run_cascade_with(layers, name, FnCascadeRunner(run), inner)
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
    entry.set_chain_key(Some(k));
  }
  fn single_chain(entry: Arc<HookEntry>, prepend: bool) -> Chain<Arc<HookEntry>> {
    let mut c = Chain::new();
    Self::push_chain(&mut c, entry, prepend);
    c
  }
  fn remove_from_chain(c: &mut Chain<Arc<HookEntry>>, entry: &HookEntry) -> Option<Arc<HookEntry>> {
    if let Some(k) = entry.chain_key()
      && c.get(k).is_some_and(|e| std::ptr::eq(e.as_ref(), entry))
    {
      c.remove(k)
    } else {
      let k = c.iter().find(|(_, e)| std::ptr::eq(e.as_ref(), entry)).map(|(k, _)| k)?;
      c.remove(k)
    }
  }
  fn insert(&mut self, priority: i32, entry: Arc<HookEntry>, prepend: bool) {
    match self {
      Self::Empty => {
        entry.set_chain_key(None);
        *self = Self::Single(priority, entry);
      }
      Self::Single(..) => {
        let Self::Single(p0, e0) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        let mut map = BTreeMap::from([(p0, Self::single_chain(e0, false))]);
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
        let r = Self::remove_from_chain(c, entry)?;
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
      HookHandler::Sync { pack, pack_bail, .. } | HookHandler::Async { pack, pack_bail, .. } if same => (pack(&v), pack_bail.and_then(|pb| pb(&v))),
      HookHandler::Cascade { pack, .. } | HookHandler::SyncMut { pack, .. } | HookHandler::AsyncMut { pack, .. } if same => (pack(&v), None),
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
  fn invalidate_after_remove(&self, st: &mut DirtyBuckets<K>, should_prune: impl FnOnce(&S) -> bool, prune: impl FnOnce(Arc<S>) -> Arc<S>) -> Option<Arc<S>> {
    if st.buckets.is_empty() {
      st.dirty_keys.clear_keep_cap();
      let old = (!Arc::ptr_eq(&self.snap.load(), &self.empty)).then(|| self.snap.swap(Arc::clone(&self.empty)));
      self.dirty.store(false, Ordering::Release);
      self.mark_clean_version();
      return old;
    }
    self.dirty.store(true, Ordering::Release);
    self.mark_dirty_version();
    let needs = {
      let cur = self.snap.load();
      !Arc::ptr_eq(&cur, &self.empty) && should_prune(&cur)
    };
    if !needs {
      return None;
    }
    let cur = self.snap.swap(Arc::clone(&self.empty));
    let next = prune(cur);
    Some(self.snap.swap(next))
  }
  fn remove_with<R>(&self, f: impl FnOnce(&mut DirtyBuckets<K>) -> (R, bool), should_prune: impl FnOnce(&S) -> bool, prune: impl FnOnce(Arc<S>) -> Arc<S>) -> R {
    let (res, old_snap) = {
      let mut st = lock(&self.state);
      let (res, changed) = f(&mut st);
      let old_snap = changed.then(|| self.invalidate_after_remove(&mut st, should_prune, prune)).flatten();
      (res, old_snap)
    };
    drop(old_snap);
    res
  }
  fn remove_one_item<Q: ?Sized + Eq + Hash>(&self, key: &Q, prio: i32, entry: &HookEntry, should_prune: impl FnOnce(&S) -> bool, prune: impl FnOnce(Arc<S>) -> Arc<S>) -> bool
  where
    K: Borrow<Q>,
  {
    self
      .remove_with(
        |st| {
          let r = st.remove_one(key, prio, entry);
          let hit = r.is_some();
          ((r, hit), hit)
        },
        should_prune,
        prune,
      )
      .1
  }
  fn remove_items<'a, Q: ?Sized + Eq + Hash>(&self, items: &[(&'a Q, i32, &'a HookEntry)], should_prune: impl FnOnce(&S) -> bool, prune: impl FnOnce(Arc<S>) -> Arc<S>) -> bool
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
        should_prune,
        prune,
      )
      .1
  }
  fn remove_matching_key<Q: ?Sized + Eq + Hash>(
    &self, key: &Q, pred: impl FnMut(&HookEntry) -> bool, should_prune: impl FnOnce(&S) -> bool, prune: impl FnOnce(Arc<S>) -> Arc<S>,
  ) -> Vec<Arc<HookEntry>>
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
      should_prune,
      prune,
    )
  }
  fn remove_matching_all(&self, mut pred: impl FnMut(&HookEntry) -> bool, should_prune: impl FnOnce(&S, &[K]) -> bool, prune: impl FnOnce(Arc<S>, &[K]) -> Arc<S>) -> Vec<Arc<HookEntry>> {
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
      self.invalidate_after_remove(&mut st, |cur| should_prune(cur, &touched), |cur| prune(cur, &touched))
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
  fn prune_snap(mut cur: Arc<ShardSnap>, edit: impl FnOnce(&mut ShardSnap)) -> Arc<ShardSnap> {
    let next = Arc::make_mut(&mut cur);
    edit(next);
    if next.is_empty() { Arc::clone(&EMPTY_SHARD_SNAP) } else { cur }
  }
  fn apply_dirty(&self, st: &mut DirtyBuckets<&'static str>, cur: Arc<ShardSnap>) -> Arc<ShardSnap> {
    Self::prune_snap(cur, |next| {
      st.dirty_keys.drain_keys(|topic| match st.buckets.get(&topic) {
        Some(b) if !b.buckets.is_empty() => _ = next.insert(topic, Arc::new(build_hook_snap(&b.buckets, &self.dispose_epoch))),
        _ => _ = next.remove(topic),
      });
    })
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
  fn remove_one(&self, name: &str, prio: i32, entry: &HookEntry) -> bool {
    self.store.remove_one_item(name, prio, entry, |cur| cur.get(name).is_some(), |cur| Self::prune_snap(cur, |next| _ = next.remove(name)))
  }
  fn remove_items(&self, items: &[(&str, i32, &HookEntry)]) -> bool {
    self.store.remove_items(items, |cur| items.iter().any(|(n, _, _)| cur.get(*n).is_some()), |cur| Self::prune_snap(cur, |next| items.iter().for_each(|(n, _, _)| _ = next.remove(*n))))
  }
  fn remove_for_key(&self, name: &str, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    self.store.remove_matching_key(name, pred, |cur| cur.get(name).is_some(), |cur| Self::prune_snap(cur, |next| _ = next.remove(name)))
  }
  fn remove_matching(&self, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    self.store.remove_matching_all(pred, |cur, keys| keys.iter().any(|k| cur.get(*k).is_some()), |cur, keys| Self::prune_snap(cur, |next| keys.iter().for_each(|k| _ = next.remove(*k))))
  }
}

const TRIE_NONE: u32 = u32::MAX;
const DELIMS: [u8; 3] = *b"./:";

const fn delim_idx(delim: u8) -> usize {
  match delim {
    b'.' => 0,
    b'/' => 1,
    _ => 2,
  }
}
#[inline]
fn split_segment(rest: &str, delim: u8) -> (&str, Option<&str>) {
  match rest.as_bytes().iter().position(|&b| b == delim) {
    Some(p) => (&rest[..p], Some(&rest[p + 1..])),
    None => (rest, None),
  }
}

#[derive(Clone)]
struct TrieNode {
  literals: SingleOrMap<Arc<str>, u32>,
  single: u32,
  multi: u32,
  pattern: Option<Arc<str>>,
  entries: Option<Arc<[Arc<HookEntry>]>>,
}
impl Default for TrieNode {
  fn default() -> Self {
    Self { literals: SingleOrMap::Empty, single: TRIE_NONE, multi: TRIE_NONE, pattern: None, entries: None }
  }
}
impl TrieNode {
  #[inline]
  fn is_empty(&self) -> bool {
    self.entries.is_none() && self.single == TRIE_NONE && self.multi == TRIE_NONE && matches!(self.literals, SingleOrMap::Empty)
  }
  #[inline]
  fn child(&self, seg: &WildcardSeg) -> Option<u32> {
    match seg {
      WildcardSeg::Literal(l) => self.literals.get(l.as_ref()).copied(),
      WildcardSeg::Single => (self.single != TRIE_NONE).then_some(self.single),
      WildcardSeg::Multi => (self.multi != TRIE_NONE).then_some(self.multi),
    }
  }
}

#[derive(Clone)]
struct SegmentTrie {
  nodes: Vec<TrieNode>,
  free: Vec<u32>,
  roots: [u32; 3],
  count: usize,
  multi_count: usize,
}
impl Default for SegmentTrie {
  fn default() -> Self {
    Self { nodes: Vec::new(), free: Vec::new(), roots: [TRIE_NONE; 3], count: 0, multi_count: 0 }
  }
}
impl SegmentTrie {
  #[inline]
  fn state_key(node_idx: u32, seg_idx: usize, in_multi: bool) -> u64 {
    ((u64::from(node_idx)) << 33) | ((seg_idx as u64) << 1) | u64::from(in_multi)
  }
  fn visit_node_simple<'a>(nodes: &'a [TrieNode], node_idx: u32, rest: Option<&str>, delim: u8, f: &mut impl FnMut(&'a [Arc<HookEntry>]) -> bool) -> bool {
    let n = &nodes[node_idx as usize];
    let Some(r) = rest else {
      return n.entries.as_deref().is_some_and(|es| !es.is_empty() && f(es));
    };
    let (seg, next) = split_segment(r, delim);
    !seg.is_empty() && (n.literals.get(seg).is_some_and(|&c| Self::visit_node_simple(nodes, c, next, delim, f)) || (n.single != TRIE_NONE && Self::visit_node_simple(nodes, n.single, next, delim, f)))
  }
  fn get_exact(&self, delim: u8, segments: &[WildcardSeg]) -> Option<&[Arc<HookEntry>]> {
    let mut cur = self.roots[delim_idx(delim)];
    if cur == TRIE_NONE {
      return None;
    }
    for seg in segments {
      cur = self.nodes[cur as usize].child(seg)?;
    }
    self.nodes[cur as usize].entries.as_deref()
  }
  fn for_each_pattern(&self, f: impl FnMut(&Arc<str>, &Arc<[Arc<HookEntry>]>)) {
    let mut f = f;
    for n in &self.nodes {
      if let (Some(p), Some(e)) = (&n.pattern, &n.entries) {
        f(p, e);
      }
    }
  }
  #[inline]
  fn visit<'a>(&'a self, di: usize, delim: u8, name: &str, f: &mut impl FnMut(&'a [Arc<HookEntry>]) -> bool) -> bool {
    let root = self.roots[di];
    if root == TRIE_NONE {
      return false;
    } else if self.multi_count == 0 {
      return Self::visit_node_simple(&self.nodes, root, Some(name), delim, f);
    }
    let mut segs = SmallBuf::<&str, 32>::new();
    name.split(delim as char).for_each(|sg| segs.push(sg));
    let (mut seen, mut visited) = (SmallSet::<u32, 8>::new(), SmallSet::<u64, 32>::new());
    Self::visit_multi(&self.nodes, root, segs.as_slice(), &mut seen, &mut visited, f)
  }
  fn alloc_node(&mut self) -> u32 {
    if let Some(idx) = self.free.pop() {
      self.nodes[idx as usize] = TrieNode::default();
      idx
    } else {
      let idx = u32::try_from(self.nodes.len()).unwrap_or(TRIE_NONE);
      self.nodes.push(TrieNode::default());
      idx
    }
  }
  #[inline]
  fn ensure_edge(&mut self, cur: u32, seg: &WildcardSeg) -> u32 {
    if let Some(c) = self.nodes[cur as usize].child(seg) {
      c
    } else {
      let c = self.alloc_node();
      match seg {
        WildcardSeg::Literal(l) => _ = self.nodes[cur as usize].literals.insert(Arc::clone(l), c),
        WildcardSeg::Single => self.nodes[cur as usize].single = c,
        WildcardSeg::Multi => self.nodes[cur as usize].multi = c,
      }
      c
    }
  }
  fn insert(&mut self, delim: u8, segments: &[WildcardSeg], pattern: Arc<str>, entries: Arc<[Arc<HookEntry>]>) -> bool {
    let di = delim_idx(delim);
    let mut cur = self.roots[di];
    if cur == TRIE_NONE {
      cur = self.alloc_node();
      self.roots[di] = cur;
    }
    for seg in segments {
      cur = self.ensure_edge(cur, seg);
    }
    let is_new = self.nodes[cur as usize].entries.is_none();
    self.nodes[cur as usize].pattern = Some(pattern);
    self.nodes[cur as usize].entries = Some(entries);
    if is_new {
      self.count += 1;
      if segments.iter().any(|sg| matches!(sg, WildcardSeg::Multi)) {
        self.multi_count += 1;
      }
    }
    is_new
  }
  fn remove(&mut self, delim: u8, segments: &[WildcardSeg]) -> bool {
    let (di, root) = (delim_idx(delim), self.roots[delim_idx(delim)]);
    if root == TRIE_NONE {
      return false;
    }
    let (mut path, mut cur) = (SmallBuf::<u32, 16>::new(), root);
    path.push(cur);
    for seg in segments {
      let Some(child) = self.nodes[cur as usize].child(seg) else { return false };
      cur = child;
      path.push(cur);
    }
    if self.nodes[cur as usize].entries.is_none() {
      return false;
    }
    let path = path.as_slice();
    (self.nodes[cur as usize].entries, self.nodes[cur as usize].pattern) = (None, None);
    for depth in (0..segments.len()).rev() {
      let child = path[depth + 1];
      if !self.nodes[child as usize].is_empty() {
        break;
      }
      let p = &mut self.nodes[path[depth] as usize];
      match &segments[depth] {
        WildcardSeg::Literal(lit) => _ = p.literals.remove(lit.as_ref()),
        WildcardSeg::Single => p.single = TRIE_NONE,
        WildcardSeg::Multi => p.multi = TRIE_NONE,
      }
      self.free.push(child);
    }
    if self.nodes[root as usize].is_empty() {
      (self.roots[di], _) = (TRIE_NONE, self.free.push(root));
    }
    self.count = self.count.saturating_sub(1);
    if segments.iter().any(|s| matches!(s, WildcardSeg::Multi)) {
      self.multi_count = self.multi_count.saturating_sub(1);
    }
    if self.count == 0 {
      self.nodes.clear();
      self.free.clear();
      self.roots = [TRIE_NONE; 3];
      self.multi_count = 0;
    }
    true
  }
  fn visit_multi<'a>(nodes: &'a [TrieNode], root_idx: u32, segs: &[&str], seen: &mut SmallSet<u32, 8>, visited: &mut SmallSet<u64, 32>, f: &mut impl FnMut(&'a [Arc<HookEntry>]) -> bool) -> bool {
    let mut stack = SmallBuf::<(u32, usize, bool), 16>::new();
    stack.push((root_idx, 0, false));
    while let Some((node_idx, seg_idx, in_multi)) = stack.pop() {
      if !visited.insert(Self::state_key(node_idx, seg_idx, in_multi)) {
        continue;
      }
      if in_multi {
        if seg_idx < segs.len() {
          stack.push((node_idx, seg_idx + 1, true));
        }
        stack.push((node_idx, seg_idx, false));
        continue;
      }
      let node = &nodes[node_idx as usize];
      if seg_idx == segs.len() {
        if let Some(es) = node.entries.as_deref()
          && !es.is_empty()
          && seen.insert(node_idx)
          && f(es)
        {
          return true;
        }
        if node.multi != TRIE_NONE {
          stack.push((node.multi, seg_idx, false));
        }
        continue;
      }
      if node.multi != TRIE_NONE {
        let mn = &nodes[node.multi as usize];
        if matches!(mn.literals, SingleOrMap::Empty) && mn.single == TRIE_NONE && mn.multi == TRIE_NONE {
          if let Some(es) = mn.entries.as_deref()
            && !es.is_empty()
            && seen.insert(node.multi)
            && f(es)
          {
            return true;
          }
        } else {
          stack.push((node.multi, seg_idx, true));
        }
      }
      if !segs[seg_idx].is_empty() {
        if node.single != TRIE_NONE {
          stack.push((node.single, seg_idx + 1, false));
        }
        if let Some(&child) = node.literals.get(segs[seg_idx]) {
          stack.push((child, seg_idx + 1, false));
        }
      }
    }
    false
  }
}

const fn wild_prefix_shard(h: u64) -> usize {
  ((h ^ (h >> 32)) as usize) & (WILD_PREFIX_SHARDS - 1)
}

#[derive(Clone, Default)]
enum TrieSlot {
  #[default]
  Empty,
  Single {
    delim: u8,
    segments: Arc<[WildcardSeg]>,
    pattern: Arc<str>,
    entries: Arc<[Arc<HookEntry>]>,
  },
  Trie(Arc<SegmentTrie>),
}
impl TrieSlot {
  fn get_exact(&self, delim: u8, segments: &[WildcardSeg]) -> Option<&[Arc<HookEntry>]> {
    match self {
      Self::Empty => None,
      Self::Single { delim: d, segments: segs, entries, .. } => (*d == delim && segs.as_ref() == segments).then_some(entries.as_ref()),
      Self::Trie(t) => t.get_exact(delim, segments),
    }
  }
  fn for_each_pattern(&self, f: &mut impl FnMut(&Arc<str>, &Arc<[Arc<HookEntry>]>)) {
    match self {
      Self::Empty => {}
      Self::Single { pattern, entries, .. } => f(pattern, entries),
      Self::Trie(t) => t.for_each_pattern(f),
    }
  }
  #[inline]
  fn visit<'a>(&'a self, di: usize, delim: u8, name: &str, f: &mut impl FnMut(&'a [Arc<HookEntry>]) -> bool) -> bool {
    match self {
      Self::Empty => false,
      Self::Single { delim: d, segments, entries, .. } => *d == delim && !entries.is_empty() && matches_delimited(*d, segments, name) && f(entries),
      Self::Trie(t) => t.visit(di, delim, name, f),
    }
  }
  fn insert(&mut self, delim: u8, segments: &Arc<[WildcardSeg]>, pattern: Arc<str>, entries: Arc<[Arc<HookEntry>]>) -> bool {
    match self {
      Self::Empty => {
        *self = Self::Single { delim, segments: Arc::clone(segments), pattern, entries };
        true
      }
      Self::Single { delim: d, segments: segs, entries: e, .. } if *d == delim && segs.as_ref() == segments.as_ref() => {
        *e = entries;
        false
      }
      Self::Single { .. } => {
        let Self::Single { delim: d0, segments: s0, pattern: p0, entries: e0 } = std::mem::replace(self, Self::Empty) else { unreachable!() };
        let mut t = SegmentTrie::default();
        t.insert(d0, &s0, p0, e0);
        let is_new = t.insert(delim, segments, pattern, entries);
        *self = Self::Trie(Arc::new(t));
        is_new
      }
      Self::Trie(t) => Arc::make_mut(t).insert(delim, segments, pattern, entries),
    }
  }
  fn remove(&mut self, delim: u8, segments: &[WildcardSeg]) -> bool {
    match self {
      Self::Empty => false,
      Self::Single { delim: d, segments: segs, .. } if *d == delim && segs.as_ref() == segments => {
        *self = Self::Empty;
        true
      }
      Self::Single { .. } => false,
      Self::Trie(t) => {
        let tm = Arc::make_mut(t);
        let hit = tm.remove(delim, segments);
        if tm.count == 0 {
          *self = Self::Empty;
        }
        hit
      }
    }
  }
}

#[derive(Clone, Default)]
struct WildcardIndex {
  catch_all: Arc<[Arc<HookEntry>]>,
  single_any: Arc<[Arc<HookEntry>]>,
  literal_tries: [TrieSlot; WILD_PREFIX_SHARDS],
  wild_trie: TrieSlot,
  pattern_count: usize,
}
impl WildcardIndex {
  fn slot_for(&self, segments: &[WildcardSeg]) -> &TrieSlot {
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
  fn has_match(&self, name: &str, scope: &Scope, sync_only: bool) -> bool {
    let mut hit = false;
    self.visit_matching(name, |es| {
      hit = es.iter().any(|h| (!sync_only || h.is_sync_wildcard()) && h.check_eligible(scope).is_ok());
      hit
    });
    hit
  }
  fn has_live_match(&self, name: &str) -> bool {
    let mut hit = false;
    self.visit_matching(name, |es| {
      hit = es.iter().any(|h| h.is_alive());
      hit
    });
    hit
  }
  fn count_matching(&self, name: &str, scope: Option<&Scope>) -> usize {
    let mut n = 0;
    self.visit_matching(name, |es| {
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
  fn slot_for_mut(&mut self, segments: &[WildcardSeg]) -> &mut TrieSlot {
    match segments.first() {
      Some(WildcardSeg::Literal(lit)) => &mut self.literal_tries[wild_prefix_shard(hash_str_const(lit))],
      _ => &mut self.wild_trie,
    }
  }
  fn visit_matching<'a>(&'a self, name: &str, mut f: impl FnMut(&'a [Arc<HookEntry>]) -> bool) {
    if (!self.catch_all.is_empty() && f(&self.catch_all)) || (self.single_any.is_empty() && self.pattern_count == 0) {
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
    if (mask == 0 && !name.is_empty() && !self.single_any.is_empty() && f(&self.single_any)) || self.pattern_count == 0 || name.is_empty() {
      return;
    }
    for (di, &delim) in DELIMS.iter().enumerate() {
      if mask != 0 && (mask & (1 << di)) == 0 {
        continue;
      }
      let (seg0, _) = split_segment(name, delim);
      if (!seg0.is_empty() && self.literal_tries[wild_prefix_shard(hash_str_const(seg0))].visit(di, delim, name, &mut f)) || self.wild_trie.visit(di, delim, name, &mut f) {
        return;
      }
    }
  }
  fn matching_entries<'a>(&'a self, name: &str) -> std::borrow::Cow<'a, [Arc<HookEntry>]> {
    let mut first: Option<&'a [Arc<HookEntry>]> = None;
    let mut owned: Option<Vec<Arc<HookEntry>>> = None;
    self.visit_matching(name, |es| {
      if let Some(buf) = &mut owned {
        buf.extend(es.iter().cloned());
      } else if let Some(prev) = first {
        let mut b = Vec::with_capacity(prev.len() + es.len());
        b.extend(prev.iter().cloned());
        b.extend(es.iter().cloned());
        owned = Some(b);
      } else {
        first = Some(es);
      }
      false
    });
    if let Some(mut v) = owned {
      v.sort_by_key(|h| h.priority);
      std::borrow::Cow::Owned(v)
    } else {
      std::borrow::Cow::Borrowed(first.unwrap_or(&[]))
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
  fn remove_one(&self, wk: &WildcardKey, prio: i32, entry: &HookEntry) -> bool {
    self.store.remove_one_item(wk, prio, entry, |_| false, |c| c) && {
      self.bump_epochs(entry.is_sync_wildcard());
      true
    }
  }
  fn remove_items(&self, items: &[(&WildcardKey, i32, &HookEntry)]) -> bool {
    self.store.remove_items(items, |_| false, |c| c) && {
      self.bump_epochs(items.iter().any(|(_, _, e)| e.is_sync_wildcard()));
      true
    }
  }
  fn remove_for_key(&self, wk: &WildcardKey, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    let r = self.store.remove_matching_key(wk, pred, |_| false, |c| c);
    if !r.is_empty() {
      self.bump_epochs(r.iter().any(|e| e.is_sync_wildcard()));
    }
    r
  }
  fn remove_matching(&self, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    let r = self.store.remove_matching_all(pred, |_, _| false, |c, _| c);
    if !r.is_empty() {
      self.bump_epochs(r.iter().any(|e| e.is_sync_wildcard()));
    }
    r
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
        && let FastSlice::One { f, .. } = fast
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
      if snap.all_unscoped
        && let FastSlice::Two { e0, f0, e1, f1 } = fast
      {
        let mut ctrl = EventControl::default();
        EventBus::run_fast_two::<CLEAN, false, _, _>(
          FastSliceCtx { name: E::NAME, snap, bus_disp_ep: &shard.dispose_epoch, scope },
          (e0, f0),
          (e1, f1),
          &mut ctrl,
          |f, c| f(arg, c),
          EventControl::is_propagation_stopped,
        )?;
        return Ok(usize::from(ctrl.is_propagation_stopped()));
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
      if let Some(e) = self.disp.get().and_then(Weak::upgrade) {
        let _ = e.dispose_sync_only();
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
  tracer: EventTracer,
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
      tracer: EventTracer::default(),
      shards: std::array::from_fn(|_| EventShard::new()),
    }
  }
}
impl EventBus {
  fn set_max_listeners(&self, max: usize) {
    if self.max_listeners.swap(max, Ordering::Relaxed) != max {
      self.max_listeners_gen.fetch_add(1, Ordering::Relaxed);
    }
  }
  fn is_tracing(&self) -> bool {
    self.tracer.active.load(Ordering::Acquire)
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
    self.tracer.active.store(enabled, Ordering::Release);
    self.set_shards_version_bit(TRACE_ACTIVE_BIT, enabled || self.has_observer());
  }
  fn set_listener_observer(&self, hook: Option<Arc<ListenerObserverHook>>) {
    let st = lock(&self.tracer.state);
    let has_obs = hook.is_some();
    self.listener_observer.store(hook);
    self.observer_active.store(has_obs, Ordering::Release);
    self.set_shards_version_bit(TRACE_ACTIVE_BIT, st.active() || has_obs);
  }
  fn set_tracing(&self, enabled: bool) {
    let mut st = lock(&self.tracer.state);
    let was = st.active();
    st.manual_enabled = enabled;
    if was != st.active() {
      self.sync_trace_flag(st.active());
    }
  }
  fn end_trace_session(&self) {
    let mut st = lock(&self.tracer.state);
    st.sessions = st.sessions.saturating_sub(1);
    if !st.active() {
      self.sync_trace_flag(false);
      st.reset_buf();
    }
  }
  fn set_trace_limit(&self, limit: usize) {
    let mut st = lock(&self.tracer.state);
    st.max_dispatches = limit;
    st.trim_to(limit);
  }
  fn clear_manual_trace(&self) {
    let mut st = lock(&self.tracer.state);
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
  fn trace_limit(&self) -> usize {
    lock(&self.tracer.state).max_dispatches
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
  fn matching_wildcards(&self, name: &str) -> Vec<Arc<HookEntry>> {
    if !self.wildcards.has_any() { Vec::new() } else { self.wildcards.load_index().collect_matching(name) }
  }
  fn merged_entries(&self, name: &str) -> Option<MergedEntries> {
    self.merged_entries_hashed(hash_str_const(name), name)
  }
  fn exact_count_hashed(&self, name_hash: u64, name: &str, scope: Option<&Scope>) -> usize {
    let shard = self.shard_hashed(name_hash);
    shard.load_snap().get(name).map_or(0, |snap| {
      let clean = !snap.has_capped && shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch;
      if clean && (scope.is_none() || snap.all_unscoped) {
        snap.entries.len()
      } else {
        snap
          .entries
          .iter()
          .filter(|h| match scope {
            Some(sc) => h.check_eligible(sc).is_ok(),
            None => h.is_alive(),
          })
          .count()
      }
    })
  }
  fn has_exact_in_scope_hashed(&self, name_hash: u64, name: &str, scope: &Scope) -> bool {
    let shard = self.shard_hashed(name_hash);
    shard.load_snap().get(name).is_some_and(|snap| {
      if snap.all_unscoped && !snap.has_capped && shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch {
        !snap.entries.is_empty()
      } else {
        snap.entries.iter().any(|h| h.check_eligible(scope).is_ok())
      }
    })
  }
  fn set_shards_version_bit(&self, bit: u64, active: bool) {
    self.shards.iter().for_each(|sh| sh.store.set_version_bit(bit, active))
  }
  fn with_snap_hashed<R>(&self, name_hash: u64, name: &str, default: R, f: impl FnOnce(&HookSnap) -> R) -> R {
    self.shard_hashed(name_hash).load_snap().get(name).map_or(default, |sn| f(sn))
  }
  fn has_hooks_hashed(&self, name_hash: u64, name: &str) -> bool {
    if !self.has_any_hooks() {
      return false;
    }
    if let Some(wk) = Self::parse_wild_name(name) {
      return self.wildcards.has_any() && self.wildcards.load_index().bucket(&wk).iter().any(|h| h.is_alive());
    }
    let shard = self.shard_hashed(name_hash);
    if shard
      .load_snap()
      .get(name)
      .is_some_and(|snap| if !snap.has_capped && shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch { !snap.entries.is_empty() } else { snap.entries.iter().any(|h| h.is_alive()) })
    {
      return true;
    }
    self.wildcards.has_any() && self.wildcards.load_index().has_live_match(name)
  }
  fn has_any_for_hashed(&self, name_hash: u64, name: &str, scope: &Scope, sync_only: bool) -> bool {
    if !self.has_any_hooks() {
      return false;
    }
    if let Some(wk) = Self::parse_wild_name(name) {
      self.wildcards.has_any_for(sync_only) && self.wildcards.load_index().bucket(&wk).iter().any(|h| (!sync_only || h.is_sync_wildcard()) && h.check_eligible(scope).is_ok())
    } else {
      self.has_exact_in_scope_hashed(name_hash, name, scope) || (self.wildcards.has_any_for(sync_only) && self.wildcards.load_index().has_match(name, scope, sync_only))
    }
  }
  fn count_hashed(&self, name_hash: u64, name: &str, scope: Option<&Scope>) -> usize {
    if !self.wildcards.has_any() {
      self.exact_count_hashed(name_hash, name, scope)
    } else {
      let idx = self.wildcards.load_index();
      Self::parse_wild_name(name).map_or_else(
        || self.exact_count_hashed(name_hash, name, scope) + idx.count_matching(name, scope),
        |wk| {
          idx
            .bucket(&wk)
            .iter()
            .filter(|h| match scope {
              Some(sc) => h.check_eligible(sc).is_ok(),
              None => h.is_alive(),
            })
            .count()
        },
      )
    }
  }
  fn listeners(&self, name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
    if let Some(wk) = Self::parse_wild_name(name) {
      if self.wildcards.has_any() { Self::map_listener_infos(self.wildcards.load_index().bucket(&wk), name, scope, only_matching) } else { Vec::new() }
    } else {
      self.merged_entries(name).map_or_else(Vec::new, |e| Self::map_listener_infos(&e, name, scope, only_matching))
    }
  }
  fn remove_entry(&self, entry: &HookEntry) {
    match entry.slot.get() {
      Some(HookSlot::Exact(nh, name, prio)) => _ = self.shard_hashed(*nh).remove_one(name, *prio, entry),
      Some(HookSlot::Wildcard(wk, prio)) => _ = self.wildcards.remove_one(wk, *prio, entry),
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
    if let HookHandler::Sync { typed, .. } = &h.handler
      && h.payload_ty == TypeId::of::<E::Payload>()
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
    if let HookHandler::SyncMut { typed, .. } = &h.handler
      && h.payload_ty == TypeId::of::<E::Payload>()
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
    Self::run_fast_slice(FastSliceCtx { name, snap, bus_disp_ep, scope }, fast, &mut (), |f, _| f(payload), |_| false)
  }
  #[inline(always)]
  fn run_fast_mut_sync<P>(name: &str, fast: &FastMutSync<P>, snap: &HookSnap, payload: &mut P, bus_disp_ep: &AtomicU64, scope: &Scope) -> Result<bool, Box<AggregateError>> {
    let mut c = EventControl::default();
    Self::run_fast_slice(FastSliceCtx { name, snap, bus_disp_ep, scope }, fast, &mut c, |f, ctrl| f(payload, ctrl), EventControl::is_propagation_stopped)?;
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
    let mut st = lock(&self.tracer.state);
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
    let mut st = lock(&self.tracer.state);
    if !st.active() {
      return;
    }
    if st.max_dispatches == 0 {
      st.base_seq += 1;
      return;
    }
    let cap = st.max_dispatches - 1;
    st.trim_to(cap);
    st.dispatches.push_back(RecordedDispatch { scope: scope.clone(), report });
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
      let st = lock(&self.tracer.state);
      let effective_start = start_seq.unwrap_or(st.manual_start_seq);
      let dropped = st.base_seq.saturating_sub(effective_start);
      let offset = effective_start.saturating_sub(st.base_seq) as usize;
      let list = if offset < st.dispatches.len() { st.dispatches.iter().skip(offset).filter(|d| scope.hears(&d.scope)).map(|d| d.report.clone()).collect() } else { Vec::new() };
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
    if let Some(HookSlot::Exact(name_hash, ..)) = entry.slot.get() {
      let shard = self.shard_hashed(*name_hash);
      shard.dispose_epoch.fetch_add(1, Ordering::AcqRel);
      shard.store.mark_dirty_version();
    }
    entry.teardown(false);
    self.delta_live(entry.wildcard_kind(), false);
    self.remove_entry(entry);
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
      if let Some(merged) = s.load_wild_merged(name, &self.wildcards, false) {
        return Some(MergedEntries::Merged(merged));
      }
      return (!s.entries.is_empty()).then_some(MergedEntries::Exact(s));
    }
    let wild = self.matching_wildcards(name);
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
      HookHandler::Async { typed, .. } if h.payload_ty == TypeId::of::<E::Payload>() => match typed.downcast_ref::<TypedAsyncEmit<E::Payload>>() {
        Some(f) => await_poll_step(|cx| f(payload, cx)).await,
        None => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
      },
      _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
    }
  }
  #[inline(always)]
  fn run_fast_slice<F, S>(
    ctx: FastSliceCtx<'_>, fast: &FastSlice<F>, state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    match fast {
      FastSlice::One { entry, f } => {
        if (!ctx.snap.all_unscoped && !ctx.snap.scopes[0].matches(ctx.scope.0.as_slice())) || (ctx.bus_disp_ep.load(Ordering::Acquire) != ctx.snap.dispose_epoch && !entry.is_alive()) {
          return Ok(0);
        }
        match std::panic::catch_unwind(AssertUnwindSafe(|| call(f, state))) {
          Ok(None) => Ok(1),
          Ok(Some(err)) => Err(Self::agg_one_box(ctx.name, *err)),
          Err(p) => Err(Self::agg_panic_box(ctx.name, p)),
        }
      }
      FastSlice::Two { e0, f0, e1, f1 } => {
        if ctx.snap.all_unscoped {
          Self::run_fast_two::<false, false, F, S>(ctx, (e0, f0), (e1, f1), state, call, stopped)
        } else {
          Self::run_fast_two::<false, true, F, S>(ctx, (e0, f0), (e1, f1), state, call, stopped)
        }
      }
      FastSlice::Many { entries, fns } => {
        if ctx.snap.all_unscoped {
          Self::run_fast_many::<false, F, S>(ctx, entries, fns, state, call, stopped)
        } else {
          Self::run_fast_many::<true, F, S>(ctx, entries, fns, state, call, stopped)
        }
      }
    }
  }
  #[cold]
  #[inline(never)]
  fn check_entry_alive_cold(entry: &HookEntry) -> bool {
    entry.is_alive()
  }
  #[cold]
  #[inline(never)]
  fn run_fast_two_panic<const SCOPED: bool, F, S>(
    ctx: FastSliceCtx<'_>, (e1, f1): (&Arc<HookEntry>, &F), state: &mut S, call: &mut impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: &impl Fn(&S) -> bool,
    (idx, mut errs, mut ran, p): (u8, Option<Box<ErrList>>, usize, Box<dyn Any + Send>),
  ) -> Result<usize, Box<AggregateError>> {
    Self::push_err(&mut errs, CoreError::from_panic(p, ctx.name).to_string());
    if idx == 1 && !stopped(state) && (!SCOPED || ctx.snap.scopes[1].matches(ctx.scope.0.as_slice())) && (ctx.bus_disp_ep.load(Ordering::Acquire) == ctx.snap.dispose_epoch || e1.is_alive()) {
      match std::panic::catch_unwind(AssertUnwindSafe(|| call(f1, state))) {
        Ok(err) => {
          if let Some(e) = err {
            Self::push_err(&mut errs, *e);
          }
          ran += 1;
        }
        Err(p2) => Self::push_err(&mut errs, CoreError::from_panic(p2, ctx.name).to_string()),
      }
    }
    errs.map_or(Ok(ran), |e| Err(Box::new(Self::agg_many(ctx.name, *e))))
  }
  #[inline(always)]
  fn run_fast_two<const CLEAN: bool, const SCOPED: bool, F, S>(
    ctx: FastSliceCtx<'_>, (e0, f0): (&Arc<HookEntry>, &F), (e1, f1): (&Arc<HookEntry>, &F), state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let (bus_ep, snap_ep, target_scope, scopes) = (ctx.bus_disp_ep, ctx.snap.dispose_epoch, ctx.scope.0.as_slice(), &ctx.snap.scopes);
    let (mut errs, mut ran, mut idx): (Option<Box<ErrList>>, usize, u8) = (None, 0, 0);
    let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
      if (!SCOPED || scopes[0].matches(target_scope)) && ((CLEAN && snap_ep != u64::MAX) || bus_ep.load(Ordering::Acquire) == snap_ep || Self::check_entry_alive_cold(e0)) {
        idx = 1;
        if let Some(err) = call(f0, state) {
          Self::push_err(&mut errs, *err);
        }
        ran += 1;
      }
      if !stopped(state) && (!SCOPED || scopes[1].matches(target_scope)) && (bus_ep.load(Ordering::Acquire) == snap_ep || Self::check_entry_alive_cold(e1)) {
        idx = 2;
        if let Some(err) = call(f1, state) {
          Self::push_err(&mut errs, *err);
        }
        ran += 1;
      }
    }));
    if let Err(p) = res {
      return Self::run_fast_two_panic::<SCOPED, F, S>(ctx, (e1, f1), state, &mut call, &stopped, (idx, errs, ran, p));
    }
    errs.map_or(Ok(ran), |e| Err(Box::new(Self::agg_many(ctx.name, *e))))
  }
  #[inline]
  fn run_fast_many<const SCOPED: bool, F, S>(
    ctx: FastSliceCtx<'_>, entries: &[Arc<HookEntry>], fns: &[F], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let (scopes, len) = (&ctx.snap.scopes, fns.len().min(entries.len()));
    let (name, bus_disp_ep, snap_disp_ep, target_scope) = (ctx.name, ctx.bus_disp_ep, ctx.snap.dispose_epoch, ctx.scope.0.as_slice());
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while next_i < len && !stopped(state) {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (off, f) in fns[start..len].iter().enumerate() {
          let i = start + off;
          next_i = i + 1;
          if (SCOPED && !scopes[i].matches(target_scope)) || (bus_disp_ep.load(Ordering::Acquire) != snap_disp_ep && !Self::check_entry_alive_cold(&entries[i])) {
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
  #[inline(always)]
  fn emit_sync_generic<D: SyncEmitter>(&self, scope: &Scope, mut arg: D::Arg<'_>) -> Result<D::Out, Box<AggregateError>> {
    let name_hash = const { hash_str_const(D::Key::NAME) };
    let shard = self.shard_hashed(name_hash);
    let ver = shard.store.version.load(Ordering::Acquire);
    if (ver & (1 | FLAG_BITS)) == 0 {
      if (ver & VERSION_MASK) == 0 {
        return Ok(D::EMPTY);
      }
      let guard = shard.store.snap.load();
      if let Some(snap) = Self::lookup_shard_snap(&guard, D::Key::NAME) {
        return D::run_snap::<true>(self, shard, snap, None, scope, &mut arg);
      }
      if shard.store.version.load(Ordering::Acquire) == ver {
        return Ok(D::EMPTY);
      }
    }
    self.emit_sync_miss::<D>(scope, &mut arg, (ver & WILD_ACTIVE_BIT) != 0, shard)
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_miss<D: SyncEmitter>(&self, scope: &Scope, arg: &mut D::Arg<'_>, has_wild: bool, shard: &EventShard) -> Result<D::Out, Box<AggregateError>> {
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
  #[inline(always)]
  fn try_load_fast_clean<'a, T>(&'a self, name_hash: u64, name: &'static str, flag_mask: u64, extract: impl FnOnce(&'a EventShard, &Arc<HookSnap>) -> Option<T>) -> CleanSnap<T> {
    let shard = self.shard_hashed(name_hash);
    let ver = shard.store.version.load(Ordering::Acquire);
    if (ver & (1 | flag_mask)) != 0 {
      return CleanSnap::Miss;
    }
    if (ver & VERSION_MASK) == 0 {
      return CleanSnap::Empty;
    }
    let guard = shard.store.snap.load();
    if let Some(snap) = Self::lookup_shard_snap(&guard, name) {
      if let Some(fast) = extract(shard, snap) {
        return CleanSnap::Fast(fast);
      }
      return CleanSnap::Miss;
    }
    if shard.store.version.load(Ordering::Acquire) == ver { CleanSnap::Empty } else { CleanSnap::Miss }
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
    let wild = self.matching_wildcards(name);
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
        } else if let HookHandler::AsyncMut { typed, .. } = &h.handler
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
        Ok(snap) => return Self::drive_fast_async_snap::<MutAsyncDriver<E>>(self.shard_hashed(name_hash), snap, scope, payload).await,
        Err(Some(entries)) => entries,
        Err(None) => return Ok((payload, false)),
      };
      self.run_mut_async_entries::<false, E>(Some(&entries), scope, payload).await.0
    })
  }
  fn poll_fast_mut_async<P: 'static>(
    cx: &mut TaskContext<'_>, fctx: FastSliceCtx<'_>, slice: &[(Arc<HookEntry>, TypedAsyncMut<P>)], start_idx: usize, mut cur: P, mut control: EventControl,
  ) -> PollMutAsync<P> {
    let (shard_ep, snap_ep, target_scope) = (fctx.bus_disp_ep, fctx.snap.dispose_epoch, fctx.scope.0.as_slice());
    let len = slice.len();
    for (off, (entry, f)) in slice[start_idx..].iter().enumerate() {
      if control.is_propagation_stopped() {
        break;
      }
      let i = start_idx + off;
      if (!fctx.snap.all_unscoped && !fctx.snap.scopes[i].matches(target_scope)) || (shard_ep.load(Ordering::Acquire) != snap_ep && !entry.is_alive()) {
        continue;
      }
      match f(cur, control, cx) {
        PollStep::Ready(Ok((next_cur, next_ctrl))) => (cur, control) = (next_cur, next_ctrl),
        PollStep::Ready(Err(e)) => return PollMutAsync::Done(Err(e)),
        PollStep::Pending(fut) => return PollMutAsync::Pending(i + 1, fut),
      }
    }
    PollMutAsync::Done(Ok((cur, len != 0 && control.is_propagation_stopped())))
  }
  #[inline(always)]
  fn drive_fast_async<'a, D: FastAsyncDriver<'a> + 'a>(&'a self, scope: &'a Scope, input: D::Input) -> impl Future<Output = D::Output> + 'a {
    Self::drive_fast_async_inner::<D, _>(scope, input, move |cx, input| {
      let mut input_opt = Some(input);
      match self.try_load_fast_clean(const { hash_str_const(D::NAME) }, D::NAME, D::FLAG_MASK, |shard, snap| {
        let fast = snap.fast.as_ref().and_then(|a| a.downcast_ref::<D::Fast>())?;
        let inp = input_opt.take()?;
        let fctx = FastSliceCtx { name: D::NAME, snap, bus_disp_ep: &shard.dispose_epoch, scope };
        Some(D::into_pending(shard, snap, D::poll_slice(cx, fctx, fast, 0, inp)))
      }) {
        CleanSnap::Empty => Ok(FastStep::Done(D::empty_output(input_opt.unwrap()))),
        CleanSnap::Fast(step) => Ok(step),
        CleanSnap::Miss => Err(D::slow(self, scope, input_opt.unwrap())),
      }
    })
  }
  #[cold]
  fn drive_fast_async_snap<'a, D: FastAsyncDriver<'a> + 'a>(shard: &'a EventShard, snap: Arc<HookSnap>, scope: &'a Scope, input: D::Input) -> impl Future<Output = D::Output> + 'a {
    Self::drive_fast_async_inner::<D, _>(scope, input, move |cx, input| {
      let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<D::Fast>()) else { return Ok(FastStep::Done(D::empty_output(input))) };
      let fctx = FastSliceCtx { name: D::NAME, snap: &snap, bus_disp_ep: &shard.dispose_epoch, scope };
      Ok(D::into_pending(shard, &snap, D::poll_slice(cx, fctx, fast, 0, input)))
    })
  }
  #[inline(always)]
  fn drive_fast_async_inner<'a, D: FastAsyncDriver<'a> + 'a, S: FnOnce(&mut TaskContext<'_>, D::Input) -> Result<FastStep<D::Output, D::LastState, D::MoreState>, BoxFuture<'a, D::Output>> + 'a>(
    scope: &'a Scope, input: D::Input, start: S,
  ) -> impl Future<Output = D::Output> + 'a {
    enum State<'a, D: FastAsyncDriver<'a>> {
      Start(Option<D::Input>),
      PendingLast(D::LastState),
      PendingMore(Box<D::MoreState>),
      Slow(BoxFuture<'a, D::Output>),
    }
    let (mut state, mut start) = (State::<D>::Start(Some(input)), Some(start));
    std::future::poll_fn(move |cx| {
      loop {
        match &mut state {
          State::Start(slot) => {
            let (Some(input), Some(start)) = (slot.take(), start.take()) else { return Poll::Ready(D::missing_input()) };
            match start(cx, input) {
              Ok(FastStep::Done(out)) => return Poll::Ready(out),
              Ok(FastStep::Last(last)) => {
                state = State::PendingLast(last);
                return Poll::Pending;
              }
              Ok(FastStep::More(more)) => {
                state = State::PendingMore(more);
                return Poll::Pending;
              }
              Err(slow) => state = State::Slow(slow),
            }
          }
          State::PendingLast(last) => return D::poll_last(last, cx),
          State::PendingMore(more) => match D::poll_more(more, scope, cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(out)) => return Poll::Ready(out),
            Poll::Ready(Err(last)) => {
              state = State::PendingLast(last);
              return Poll::Pending;
            }
          },
          State::Slow(fut) => return fut.as_mut().poll(cx),
        }
      }
    })
  }
  #[inline]
  fn emit_mut_async_in_scope<'a, E: EventKey<Mode = MutAsyncMode>>(&'a self, scope: &'a Scope, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + 'a {
    self.drive_fast_async::<MutAsyncDriver<E>>(scope, payload)
  }
  fn run_fast_async_par<'a, P: Send + Sync + 'static>(
    name: &'a str, concurrency: usize, snap: &'a HookSnap, scope: &'a Scope, payload: Arc<P>, alive: impl Fn(&HookEntry) -> bool + 'a,
  ) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    let limit = concurrency.max(1);
    let mut next_idx = 0usize;
    let mut payload = Some(payload);
    let mut errors: Option<Box<ErrList>> = None;
    let mut futs: Option<futures_util::stream::FuturesUnordered<BoxFuture<'static, Result<(), CoreError>>>> = None;
    std::future::poll_fn(move |cx| {
      let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<P>>()) else {
        return Poll::Ready(Ok(()));
      };
      let (all_unscoped, scopes, target_scope) = (snap.all_unscoped, &snap.scopes, scope.0.as_slice());
      let len = match fast {
        FastSlice::One { .. } => 1,
        FastSlice::Two { .. } => 2,
        FastSlice::Many { fns, .. } => fns.len(),
      };
      loop {
        while futs.as_ref().is_some_and(|f| f.len() >= limit) {
          match futs.as_mut().unwrap().poll_next_unpin(cx) {
            Poll::Ready(Some(res)) => {
              if let Err(e) = res {
                Self::push_err(&mut errors, e.to_string());
              }
            }
            Poll::Ready(None) => break,
            Poll::Pending => return Poll::Pending,
          }
        }
        if next_idx < len {
          let i = next_idx;
          next_idx += 1;
          let (entry, f) = match fast {
            FastSlice::One { entry, f } => (entry, f),
            FastSlice::Two { e0, f0, .. } if i == 0 => (e0, f0),
            FastSlice::Two { e1, f1, .. } => (e1, f1),
            FastSlice::Many { entries, fns } => (&entries[i], &fns[i]),
          };
          if (all_unscoped || scopes[i].matches(target_scope)) && alive(entry) {
            let p = if next_idx == len { payload.take().unwrap() } else { Arc::clone(payload.as_ref().unwrap()) };
            match f(p, cx) {
              PollStep::Ready(Ok(())) => {}
              PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
              PollStep::Pending(fut) => futs.get_or_insert_with(futures_util::stream::FuturesUnordered::new).push(fut),
            }
          }
          continue;
        }
        if let Some(f) = futs.as_mut() {
          match f.poll_next_unpin(cx) {
            Poll::Ready(Some(res)) => {
              if let Err(e) = res {
                Self::push_err(&mut errors, e.to_string());
              }
              continue;
            }
            Poll::Ready(None) => {}
            Poll::Pending => return Poll::Pending,
          }
        }
        return Poll::Ready(Self::finish_err_list(name, (), errors.take()));
      }
    })
  }
  fn poll_fast_async_seq<P: 'static>(cx: &mut TaskContext<'_>, fctx: FastSliceCtx<'_>, fast: &FastAsync<P>, start_idx: usize, payload: Arc<P>, mut errors: Option<Box<ErrList>>) -> PollSeqAsync<P> {
    let (name, all_unscoped, scopes, target_scope, shard_ep, snap_ep) = (fctx.name, fctx.snap.all_unscoped, &fctx.snap.scopes, fctx.scope.0.as_slice(), fctx.bus_disp_ep, fctx.snap.dispose_epoch);
    match fast {
      FastSlice::One { entry, f } => {
        if start_idx == 0 && (all_unscoped || scopes[0].matches(target_scope)) && (shard_ep.load(Ordering::Acquire) == snap_ep || Self::check_entry_alive_cold(entry)) {
          match f(payload, cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => return PollSeqAsync::Done(Err(Self::agg_one(name, e.to_string()))),
            PollStep::Pending(fut) => return PollSeqAsync::Pending { next_idx: 1, payload: None, fut, errors },
          }
        }
        PollSeqAsync::Done(Self::finish_err_list(name, (), errors))
      }
      FastSlice::Two { e0, f0, e1, f1 } => {
        if start_idx == 0 && (all_unscoped || scopes[0].matches(target_scope)) && (shard_ep.load(Ordering::Acquire) == snap_ep || Self::check_entry_alive_cold(e0)) {
          match f0(Arc::clone(&payload), cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
            PollStep::Pending(fut) => return PollSeqAsync::Pending { next_idx: 1, payload: Some(payload), fut, errors },
          }
        }
        if start_idx <= 1 && (all_unscoped || scopes[1].matches(target_scope)) && (shard_ep.load(Ordering::Acquire) == snap_ep || Self::check_entry_alive_cold(e1)) {
          match f1(payload, cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
            PollStep::Pending(fut) => return PollSeqAsync::Pending { next_idx: 2, payload: None, fut, errors },
          }
        }
        PollSeqAsync::Done(Self::finish_err_list(name, (), errors))
      }
      FastSlice::Many { entries, fns } => {
        let len = fns.len();
        let mut payload = Some(payload);
        for i in start_idx..len {
          if (all_unscoped || scopes[i].matches(target_scope)) && (shard_ep.load(Ordering::Acquire) == snap_ep || Self::check_entry_alive_cold(&entries[i])) {
            let is_last = i + 1 == len;
            let p = if is_last { payload.take().unwrap() } else { Arc::clone(payload.as_ref().unwrap()) };
            match fns[i](p, cx) {
              PollStep::Ready(Ok(())) => {}
              PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
              PollStep::Pending(fut) => return PollSeqAsync::Pending { next_idx: i + 1, payload: (!is_last).then(|| payload.take().unwrap()), fut, errors },
            }
          }
        }
        PollSeqAsync::Done(Self::finish_err_list(name, (), errors))
      }
    }
  }
  #[inline]
  fn emit_async_seq<'a, E: EventKey<Mode = AsyncMode>>(&'a self, scope: &'a Scope, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    self.drive_fast_async::<SeqAsyncDriver<E>>(scope, payload)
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
  async fn drain_bounded<Fut: Future>(futs: &mut futures_util::stream::FuturesUnordered<Fut>, limit: usize, mut on_item: impl FnMut(Fut::Output)) {
    while futs.len() >= limit {
      if let Some(item) = futs.next().await {
        on_item(item);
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
          Self::drain_bounded(&mut futs, limit, |(trace, err): (Option<ListenerTrace>, Option<String>)| {
            if let Some(e) = err {
              errors.push(e);
            }
            if let Some(t) = trace {
              acc.called.push(t);
            }
          })
          .await;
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
              TraceEnter { timer, guard: ObserverExitGuard::enter(&obs, &h, E::NAME, timer) }
            });
            let err = Self::dispatch_async::<E>(&h, pr, pa).await.err().map(|e| e.to_string());
            let trace = enter.take().map(|mut te| {
              te.guard.disarm();
              let dur = te.timer.elapsed();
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
        Self::drain_bounded(&mut futs, 1, |(trace, err)| {
          if let Some(e) = err {
            errors.push(e);
          }
          if let Some(t) = trace {
            acc.called.push(t);
          }
        })
        .await;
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
            Self::drive_fast_async_snap::<SeqAsyncDriver<E>>(self.shard_hashed(name_hash), snap, scope, payload).await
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

impl Context {
  pub fn has_any_hooks(&self) -> bool {
    self.inner.root.events.has_any_hooks()
  }
  pub fn has_hooks(&self, name: &str) -> bool {
    self.inner.root.events.has_hooks_hashed(hash_str_const(name), name)
  }
  pub fn has_hooks_in_scope(&self, name: &str) -> bool {
    self.inner.root.events.has_any_for_hashed(hash_str_const(name), name, &self.inner.scope, false)
  }
  pub fn listener_count(&self, name: &str) -> usize {
    self.inner.root.events.count_hashed(hash_str_const(name), name, None)
  }
  pub fn listener_count_in_scope(&self, name: &str) -> usize {
    self.inner.root.events.count_hashed(hash_str_const(name), name, Some(&self.inner.scope))
  }
  pub fn has_hooks_of<E: EventKey>(&self) -> bool {
    self.inner.root.events.has_hooks_hashed(const { hash_str_const(E::NAME) }, E::NAME)
  }
  pub fn has_hooks_in_scope_of<E: EventKey>(&self) -> bool {
    self.inner.root.events.has_any_for_hashed(const { hash_str_const(E::NAME) }, E::NAME, &self.inner.scope, false)
  }
  pub fn listener_count_of<E: EventKey>(&self) -> usize {
    self.inner.root.events.count_hashed(const { hash_str_const(E::NAME) }, E::NAME, None)
  }
  pub fn listener_count_in_scope_of<E: EventKey>(&self) -> usize {
    self.inner.root.events.count_hashed(const { hash_str_const(E::NAME) }, E::NAME, Some(&self.inner.scope))
  }
  pub fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> {
    self.inner.root.events.listener_priority(name, handle)
  }
  pub fn event_names(&self) -> Vec<String> {
    self.inner.root.events.event_names(None)
  }
  pub fn event_names_in_scope(&self) -> Vec<String> {
    self.inner.root.events.event_names(Some(&self.inner.scope))
  }
  pub fn listeners(&self, name: &str) -> Vec<ListenerInfo> {
    self.inner.root.events.listeners(name, &self.inner.scope, false)
  }
  pub fn listeners_in_scope(&self, name: &str) -> Vec<ListenerInfo> {
    self.inner.root.events.listeners(name, &self.inner.scope, true)
  }
  pub fn all_listeners(&self) -> Vec<ListenerInfo> {
    self.inner.root.events.all_live_listeners(None, &self.inner.scope, false, true)
  }
  pub fn all_listeners_in_scope(&self) -> Vec<ListenerInfo> {
    self.inner.root.events.all_live_listeners(None, &self.inner.scope, true, true)
  }
  pub fn remove_all_listeners(&self, name: Option<&str>) -> usize {
    self.inner.root.events.remove_all_listeners(name, &self.inner.scope, false)
  }
  pub fn remove_all_listeners_in_scope(&self, name: Option<&str>) -> usize {
    self.inner.root.events.remove_all_listeners(name, &self.inner.scope, true)
  }
  pub fn remove_all_listeners_of<E: EventKey>(&self) -> usize {
    self.remove_all_listeners(Some(E::NAME))
  }
  pub fn remove_all_listeners_in_scope_of<E: EventKey>(&self) -> usize {
    self.remove_all_listeners_in_scope(Some(E::NAME))
  }
  pub fn emitter(&self) -> EventEmitter {
    EventEmitter { ctx: self.clone() }
  }
  pub fn is_event_tracing_enabled(&self) -> bool {
    self.inner.root.events.is_tracing()
  }
  pub fn event_trace_limit(&self) -> usize {
    self.inner.root.events.trace_limit()
  }
  pub fn trace_events(&self) -> EventTraceSession {
    self.inner.root.events.start_trace_session(self.inner.scope.clone())
  }
  pub fn set_event_tracing(&self, enabled: bool) {
    self.inner.root.events.set_tracing(enabled)
  }
  pub fn set_event_trace_limit(&self, limit: usize) {
    self.inner.root.events.set_trace_limit(limit)
  }
  pub fn event_trace_report(&self) -> EventTraceReport {
    self.inner.root.events.build_trace_report(None, &self.inner.scope)
  }
  pub fn clear_event_trace(&self) {
    self.inner.root.events.clear_manual_trace()
  }
  pub fn max_listeners(&self) -> usize {
    self.inner.root.events.max_listeners.load(Ordering::Relaxed)
  }
  pub fn set_max_listeners(&self, max: usize) {
    self.inner.root.events.set_max_listeners(max)
  }
  pub fn clear_max_listeners_hook(&self) {
    self.inner.root.events.max_listeners_hook.store(None)
  }
  pub fn set_max_listeners_hook<F: Fn(&MaxListenersWarning) + Send + Sync + 'static>(&self, hook: F) {
    self.inner.root.events.max_listeners_hook.store(Some(Arc::new(MaxListenersHook(Box::new(hook)))))
  }
  pub fn has_event_listener_observer(&self) -> bool {
    self.inner.root.events.has_observer()
  }
  pub fn set_event_listener_observer<O: EventListenerObserver>(&self, observer: O) {
    self.inner.root.events.set_listener_observer(Some(Arc::new(ListenerObserverHook(Box::new(observer)))))
  }
  pub fn clear_event_listener_observer(&self) {
    self.inner.root.events.set_listener_observer(None)
  }
  pub fn on_error<F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ErrorEvent, _>(l)
  }
  fn lazy_emit_has_listeners(&self, name_hash: u64, name: &str, sync_only: bool) -> bool {
    let bus = &self.inner.root.events;
    let has = bus.has_any_for_hashed(name_hash, name, &self.inner.scope, sync_only);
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
  pub fn emit_with<E: EventKey<Mode = SyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> {
    if self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, true) { self.emit::<E>(&make_payload()) } else { Ok(()) }
  }
  pub fn emit_mut_with<E: EventKey<Mode = MutSyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> {
    if self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, true) {
      let mut p = make_payload();
      self.emit_mut::<E>(&mut p).map(|st| Some((p, st)))
    } else {
      Ok(None)
    }
  }
  pub fn emit_traced<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> DispatchReport {
    self.record_if_tracing(self.inner.root.events.emit_traced_in_scope::<E>(&self.inner.scope, payload))
  }
  pub fn emit_mut_traced<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> DispatchReport {
    self.record_if_tracing(self.inner.root.events.emit_mut_traced_in_scope::<E>(&self.inner.scope, payload))
  }
  pub fn subscribe<S: EventSubscriber>(&self, subscriber: S) -> Result<Disposable, CoreError> {
    self.effect(
      move || {
        let mut reg = EventSubscriptions::new(self);
        subscriber.subscribe(&mut reg)?;
        Ok(EffectOutput::children(reg.into_handles()))
      },
      Some("subscribe"),
    )
  }
  fn reg_sync_mut<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.register::<E>(
      HookHandler::SyncMut { typed: Box::new(Arc::new(move |p: &mut E::Payload, c: &mut EventControl| Self::err_to_msg(l(p, c))) as TypedMutSync<E::Payload>), pack: pack_fast_mut_sync::<E::Payload> },
      o,
      once,
    )
  }
  fn reg_async_mut<
    E: EventKey<Mode = MutAsyncMode>,
    F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static,
  >(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.register::<E>(
      HookHandler::AsyncMut {
        typed: Box::new(Arc::new(move |p: E::Payload, c: EventControl, cx: &mut TaskContext<'_>| poll_async_call(E::NAME, cx, || l(p, c))) as TypedAsyncMut<E::Payload>),
        pack: pack_fast_mut_async::<E::Payload>,
      },
      o,
      once,
    )
  }
  fn reg_cascade<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.register::<E>(
      HookHandler::Cascade {
        typed: Box::new(Arc::new(move |p, n| catch_sync(E::NAME, || Ok(l(p, n))).unwrap_or_else(|e| Box::pin(ready(Err(e))))) as TypedAsyncCascade<E::Payload, E::Output>),
        pack: pack_fast_cascade::<E::Payload, E::Output>,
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
    self.reg_wild_entry(
      wk,
      "AsyncWildcardEvent",
      once,
      HookHandler::AsyncWildcard(ArcSwapOption::from_pointee(Box::new(move |ev: AsyncWildcardEvent| {
        let n = ev.name;
        catch_async_call(n, || l(ev))
      }) as AsyncWildcardFn)),
      o,
    )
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
          let _ = lock(&tx).take().map(|tx| tx.send(p.clone()));
          Ok(E::Output::default())
        },
        o,
      )
    })
  }
  pub fn wait_for_default<E: EventKey<Mode = SyncMode>>(&self) -> BoxFuture<'static, Result<E::Payload, CoreError>>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    self.wait_for::<E>(EventOptions::default(), None)
  }
  pub fn wait_for_async<E: EventKey<Mode = AsyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>>
  where
    E::Output: Default,
  {
    wait_with(signal, |tx| {
      self.once_async::<E, _, _>(
        move |p| {
          let _ = lock(&tx).take().map(|tx| tx.send(p));
          ready(Ok(E::Output::default()))
        },
        o,
      )
    })
  }
  pub fn wait_for_async_default<E: EventKey<Mode = AsyncMode>>(&self) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>>
  where
    E::Output: Default,
  {
    self.wait_for_async::<E>(EventOptions::default(), None)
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
  pub fn stream_default<E: EventKey<Mode = SyncMode>>(&self) -> Result<EventStream<E::Payload>, CoreError>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    self.stream::<E>(EventStreamOptions::default())
  }
  pub fn stream_async<E: EventKey<Mode = AsyncMode>>(&self, options: EventStreamOptions) -> Result<EventStream<Arc<E::Payload>>, CoreError>
  where
    E::Output: Default,
  {
    EventStream::build(options, |tx, ev| {
      self.on_async::<E, _, _>(
        move |p| {
          let fut = tx.send_async(p);
          async move {
            fut.await?;
            Ok(E::Output::default())
          }
        },
        ev,
      )
    })
  }
  pub fn stream_async_default<E: EventKey<Mode = AsyncMode>>(&self) -> Result<EventStream<Arc<E::Payload>>, CoreError>
  where
    E::Output: Default,
  {
    self.stream_async::<E>(EventStreamOptions::default())
  }
  fn reg_stream_wildcard(&self, wk: WildcardKey, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    EventStream::build(options, |tx, ev| self.reg_wild_entry(wk, "AsyncWildcardEvent", false, HookHandler::StreamWildcard(ArcSwapOption::from_pointee(tx)), ev))
  }
  pub fn stream_any(&self, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    self.reg_stream_wildcard(WildcardKey::CatchAll, options)
  }
  pub fn stream_any_default(&self) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    self.stream_any(EventStreamOptions::default())
  }
  pub fn stream_pattern(&self, pattern: impl AsRef<str>, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    self.reg_stream_wildcard(parse_wildcard_pattern(pattern.as_ref())?, options)
  }
  pub fn stream_pattern_default(&self, pattern: impl AsRef<str>) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    self.stream_pattern(pattern, EventStreamOptions::default())
  }
  pub async fn emit_mut_async<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> {
    self.inner.root.events.emit_mut_async_in_scope::<E>(&self.inner.scope, payload).await
  }
  pub async fn emit_mut_async_with<E: EventKey<Mode = MutAsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> {
    if self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, true) { self.emit_mut_async::<E>(make_payload()).await.map(Some) } else { Ok(None) }
  }
  pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async_seq::<E>(&self.inner.scope, payload).await
  }
  pub async fn emit_async_with<E: EventKey<Mode = AsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> {
    if self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, false) { self.emit_async::<E>(Arc::new(make_payload())).await } else { Ok(()) }
  }
  pub async fn emit_async_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async_par::<E>(&self.inner.scope, payload, concurrency).await
  }
  pub async fn emit_async_parallel_with<E: EventKey<Mode = AsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError> {
    if self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, false) { self.emit_async_parallel::<E>(Arc::new(make_payload()), concurrency).await } else { Ok(()) }
  }
  pub async fn emit_async_traced<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> DispatchReport {
    self.record_if_tracing(self.inner.root.events.emit_async_traced_in_scope::<E>(&self.inner.scope, payload, 1).await)
  }
  pub async fn emit_async_parallel_traced<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport {
    self.record_if_tracing(self.inner.root.events.emit_async_traced_in_scope::<E>(&self.inner.scope, payload, concurrency).await)
  }
  pub async fn emit_mut_async_traced<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> (Option<E::Payload>, DispatchReport) {
    let (r, rep) = self.inner.root.events.emit_mut_async_traced_in_scope::<E>(&self.inner.scope, payload).await;
    (r, self.record_if_tracing(rep))
  }
  of_event_getters! {
    listener_priority_of => listener_priority(handle: &Disposable) -> Option<i32>;
    listeners_of => listeners() -> Vec<ListenerInfo>;
    listeners_in_scope_of => listeners_in_scope() -> Vec<ListenerInfo>;
  }
  pub fn report_error(&self, err: CoreError) {
    let fiber = self.fiber();
    let err = err.with_fiber(&fiber.name());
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
    let (raw_emit, bail, pack_bail): (TypedSyncEmit<E::Payload>, Option<AnyBox>, Option<PackFastFn>) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      (Arc::new(move |p: &E::Payload| Self::err_to_msg(l(p))), None, None)
    } else {
      let a = Arc::new(l);
      let le = Arc::clone(&a);
      (
        Arc::new(move |p: &E::Payload| Self::err_to_msg(le(p))),
        Some(Box::new(Arc::new(move |p: &E::Payload| a(p)) as TypedSync<E::Payload, E::Output>)),
        Some(pack_fast_bail_sync::<E::Payload, E::Output>),
      )
    };
    self.register::<E>(HookHandler::Sync { typed: Box::new(raw_emit), pack: pack_fast_sync::<E::Payload>, bail, pack_bail }, o, once)
  }
  fn reg_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let (typed, bail, pack_bail): (TypedAsyncEmit<E::Payload>, Option<AnyBox>, Option<PackFastFn>) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      (Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_unit(E::NAME, cx, || l(p))), None, None)
    } else {
      let a = Arc::new(l);
      let le = Arc::clone(&a);
      (
        Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_unit(E::NAME, cx, || le(p))),
        Some(Box::new(Arc::new(move |p| catch_async_call(E::NAME, || a(p))) as TypedAsync<E::Payload, E::Output>)),
        Some(pack_fast_bail_async::<E::Payload, E::Output>),
      )
    };
    self.register::<E>(HookHandler::Async { typed: Box::new(typed), pack: pack_fast_async::<E::Payload>, bail, pack_bail }, o, once)
  }
  fn bail_downcast<E: EventKey, T: 'static>(h: &HookEntry, expected: EventListenerKind) -> Result<&T, CoreError> {
    match (&h.handler, expected) {
      (HookHandler::Sync { bail: Some(b), .. }, EventListenerKind::Sync) | (HookHandler::Async { bail: Some(b), .. }, EventListenerKind::Async) => b.downcast_ref::<T>(),
      _ => None,
    }
    .ok_or_else(|| mismatch_err::<E>(h, expected, "bail output"))
  }
  fn run_fast_bail_sync<P, R>(name: &str, shard: &EventShard, snap: &HookSnap, fast: &FastBail<P, Option<R>>, scope: &Scope, payload: &P) -> Result<Option<R>, CoreError> {
    let (all_unscoped, scopes, target_scope, snap_ep) = (snap.all_unscoped, &snap.scopes, scope.0.as_slice(), snap.dispose_epoch);
    let call_one = |i: usize, entry: &HookEntry, f: &TypedSync<P, Option<R>>| -> Option<Result<Option<R>, CoreError>> {
      if (!all_unscoped && !scopes[i].matches(target_scope)) || (shard.dispose_epoch.load(Ordering::Acquire) != snap_ep && !entry.is_alive()) {
        return None;
      }
      let res = catch_sync(name, || f(payload));
      (!matches!(res, Ok(None))).then_some(res)
    };
    match fast {
      FastSlice::One { entry, f } => call_one(0, entry, f).unwrap_or(Ok(None)),
      FastSlice::Two { e0, f0, e1, f1 } => call_one(0, e0, f0).or_else(|| call_one(1, e1, f1)).unwrap_or(Ok(None)),
      FastSlice::Many { entries, fns } => entries.iter().zip(fns).enumerate().find_map(|(i, (e, f))| call_one(i, e, f)).unwrap_or(Ok(None)),
    }
  }
  async fn run_fast_bail_async<P, R>(shard: &EventShard, snap: &HookSnap, fast: &FastBailAsync<P, Option<R>>, scope: &Scope, payload: Arc<P>) -> Result<Option<R>, CoreError> {
    let (all_unscoped, scopes, target_scope, snap_ep, len, mut payload) = (snap.all_unscoped, &snap.scopes, scope.0.as_slice(), snap.dispose_epoch, fast.len(), Some(payload));
    for i in 0..len {
      let (entry, f) = fast.get(i);
      if (!all_unscoped && !scopes[i].matches(target_scope)) || (shard.dispose_epoch.load(Ordering::Acquire) != snap_ep && !entry.is_alive()) {
        continue;
      }
      let res = f(if i + 1 == len { payload.take().unwrap() } else { Arc::clone(payload.as_ref().unwrap()) }).await;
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
        if let Some(early) = tr.take_early_err::<TRACED>() {
          return (early, None);
        }
        continue;
      };
      if let Some(early) = tr.finish_step::<TRACED>(h, t, catch_sync(E::NAME, || f(payload))) {
        return (early, None);
      }
    }
    drop(guard);
    tr.into_result()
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
        if let Some(early) = tr.take_early_err::<TRACED>() {
          return (early, None);
        }
        continue;
      };
      if let Some(early) = tr.finish_step::<TRACED>(h, t, f(Arc::clone(&payload)).await) {
        return (early, None);
      }
    }
    drop(guard);
    tr.into_result()
  }
  pub async fn bail_async_traced<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> (Result<Option<R>, CoreError>, DispatchReport) {
    let bus = &self.inner.root.events;
    let Some(snap) = bus.snapshot_hashed(const { hash_str_const(E::NAME) }, E::NAME) else {
      return (Ok(None), self.record_if_tracing(DispatchReport::empty(E::NAME)));
    };
    let (res, rep) = Self::run_bail_async_entries::<true, E, R>(bus, &snap.entries, &self.inner.scope, payload).await;
    (res, self.record_if_tracing(rep.unwrap_or_else(|| DispatchReport::empty(E::NAME))))
  }
  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    let (bus, nh) = (&self.inner.root.events, const { hash_str_const(E::NAME) });
    match bus.try_load_fast_clean(nh, E::NAME, TRACE_ACTIVE_BIT, |shard, snap| {
      snap.fast_bail.as_ref().and_then(|a| a.downcast_ref::<FastBailAsync<E::Payload, Option<R>>>()).map(|_| (shard, Arc::clone(snap)))
    }) {
      CleanSnap::Empty => Ok(None),
      CleanSnap::Fast((shard, snap)) => {
        let fast = snap.fast_bail.as_ref().and_then(|a| a.downcast_ref::<FastBailAsync<E::Payload, Option<R>>>()).unwrap();
        Self::run_fast_bail_async(shard, &snap, fast, &self.inner.scope, payload).await
      }
      CleanSnap::Miss if bus.is_observed_or_tracing() => self.bail_async_traced::<E, R>(payload).await.0,
      CleanSnap::Miss => match bus.snapshot_hashed(nh, E::NAME) {
        Some(snap) => Self::run_bail_async_entries::<false, E, R>(bus, &snap.entries, &self.inner.scope, payload).await.0,
        None => Ok(None),
      },
    }
  }
  async fn catch_fut_panic<O>(name: &str, fut: impl Future<Output = Result<O, CoreError>>) -> Result<O, CoreError> {
    AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
  }
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let (bus, nh) = (&self.inner.root.events, const { hash_str_const(E::NAME) });
    match bus.try_load_fast_clean(nh, E::NAME, TRACE_ACTIVE_BIT, |_, s| {
      s.all_unscoped.then(|| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()).map(|l| (Arc::clone(l), s.dispose_epoch))).flatten()
    }) {
      CleanSnap::Empty => catch_async_res(E::NAME, inner).await,
      CleanSnap::Fast((layers, snap_ep)) => {
        if layers.is_empty() {
          catch_async_res(E::NAME, inner).await
        } else {
          let runner = FastCascadeRunner { payload, bus: Arc::clone(bus), shard_idx: bus.shard_idx_hashed(nh), snap_ep };
          Self::catch_fut_panic(E::NAME, run_cascade_with(layers, E::NAME, runner, inner)).await
        }
      }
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
      if layers.is_empty() {
        return (catch_async_res(E::NAME, inner).await, None);
      }
      let fut = if snap.all_unscoped {
        let runner = FastCascadeRunner { payload, bus: Arc::clone(&bus), shard_idx: bus.shard_idx_hashed(nh), snap_ep: snap.dispose_epoch };
        run_cascade_with(layers, E::NAME, runner, inner)
      } else {
        let scope = scope.clone();
        run_cascade(layers, E::NAME, move |(e, f), make_next| (e.matches(&scope) && e.is_alive()).then(|| f(Arc::clone(&payload), make_next())), inner)
      };
      return (Self::catch_fut_panic(E::NAME, fut).await, None);
    }
    type Layer<P, O> = (usize, Arc<HookEntry>, Option<TypedAsyncCascade<P, O>>);
    let mut layers: Vec<Layer<E::Payload, E::Output>> = Vec::with_capacity(snap.entries.len());
    for (idx, h) in snap.entries.iter().enumerate() {
      if h.check_eligible(scope).is_err() {
        if TRACED {
          layers.push((idx, Arc::clone(h), None));
        }
        continue;
      }
      let Some(f) = (match &h.handler {
        HookHandler::Cascade { typed, .. } => typed.downcast_ref::<TypedAsyncCascade<E::Payload, E::Output>>().cloned(),
        _ => None,
      }) else {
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
    let layers_arc: Arc<[Layer<E::Payload, E::Output>]> = Arc::from(layers);
    let (layers_tail, scope_cb, fired) = (Arc::clone(&layers_arc), scope.clone(), Arc::new(Mutex::new(Vec::<Arc<HookEntry>>::new())));
    let _cleanup = SharedOnceGuard { bus: &bus, fired: Arc::clone(&fired) };
    let trace = TRACED.then(|| CascadeTrace::new(E::NAME, layers_arc.len(), bus.load_observer()));
    let (fired_cb, bus_cb, trace_cb) = (Arc::clone(&fired), Arc::clone(&bus), trace.clone());
    let fut = run_cascade(
      layers_arc,
      E::NAME,
      move |(idx, e, f_opt), make_next| {
        if let Some(tr) = &trace_cb {
          tr.advance(*idx);
        }
        let claimed = e.claim_traced(&bus_cb, &mut lock(&fired_cb), &scope_cb);
        match (claimed, f_opt) {
          (Ok(()), Some(f)) => {
            let raw_next = make_next();
            let Some(tr) = &trace_cb else {
              return Some(f(Arc::clone(&payload), raw_next));
            };
            Some(tr.wrap_layer(e, raw_next, |tracked_next| f(Arc::clone(&payload), tracked_next)))
          }
          (Err(reason), _) => {
            if let Some(tr) = &trace_cb {
              tr.skip(e, reason);
            }
            None
          }
          (Ok(()), None) => {
            if let Some(tr) = &trace_cb {
              tr.skip(e, e.check_eligible(&scope_cb).err().unwrap_or(SkipReason::OutOfScope));
            }
            None
          }
        }
      },
      inner,
    );
    let res = Self::catch_fut_panic(E::NAME, fut).await;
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
        if let Some(e) = disp_weak.upgrade() {
          let _ = e.dispose_sync_only();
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
  ($(sync $name:ident $([$($g:tt)*])? ($($a:ident : $t:ty),*) -> $ret:ty $(=> $m:ident $(::<$($tg:ty),*>)?)?;)* $(async $aname:ident [$($ag:tt)*] ($($aa:ident : $at:ty),*) -> $aret:ty => $am:ident $(::<$($atg:ty),*>)?;)*) => {
    $(#[inline] pub fn $name $(<$($g)*>)? (&self $(, $a: $t)*) -> $ret { emitter_fwd!(@call self, $name $(, $m $(::<$($tg),*>)?)?, ($($a),*)) })*
    $(pub async fn $aname<$($ag)*>(&self $(, $aa: $at)*) -> $aret { self.ctx.$am$(::<$($atg),*>)?($($aa),*).await })*
  };
  (@call $s:ident, $name:ident, ($($a:ident),*)) => { $s.ctx.$name($($a),*) };
  (@call $s:ident, $name:ident, $m:ident $(::<$($tg:ty),*>)?, ($($a:ident),*)) => { $s.ctx.$m$(::<$($tg),*>)?($($a),*) };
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
    sync has_hooks_of [E: EventKey] () -> bool => has_hooks_of::<E>;
    sync has_hooks_in_scope_of [E: EventKey] () -> bool => has_hooks_in_scope_of::<E>;
    sync listener_count_of [E: EventKey] () -> usize => listener_count_of::<E>;
    sync listener_count_in_scope_of [E: EventKey] () -> usize => listener_count_in_scope_of::<E>;
    sync emit [E: EventKey<Mode = SyncMode>] (payload: &E::Payload) -> Result<(), AggregateError> => emit::<E>;
    sync emit_with [E: EventKey<Mode = SyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => emit_with::<E>;
    sync emit_mut [E: EventKey<Mode = MutSyncMode>] (payload: &mut E::Payload) -> Result<bool, AggregateError> => emit_mut::<E>;
    sync emit_mut_with [E: EventKey<Mode = MutSyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> => emit_mut_with::<E>;
    sync emit_traced [E: EventKey<Mode = SyncMode>] (payload: &E::Payload) -> DispatchReport => emit_traced::<E>;
    sync emit_mut_traced [E: EventKey<Mode = MutSyncMode>] (payload: &mut E::Payload) -> DispatchReport => emit_mut_traced::<E>;
    sync bail [E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static] (payload: &E::Payload) -> Result<Option<R>, CoreError> => bail::<E, R>;
    sync bail_traced [E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static] (payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) => bail_traced::<E, R>;
    async emit_mut_async [E: EventKey<Mode = MutAsyncMode>] (payload: E::Payload) -> Result<(E::Payload, bool), CoreError> => emit_mut_async::<E>;
    async emit_mut_async_with [E: EventKey<Mode = MutAsyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> => emit_mut_async_with::<E>;
    async emit_async [E: EventKey<Mode = AsyncMode>] (payload: Arc<E::Payload>) -> Result<(), AggregateError> => emit_async::<E>;
    async emit_async_with [E: EventKey<Mode = AsyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => emit_async_with::<E>;
    async emit_async_parallel [E: EventKey<Mode = AsyncMode>] (payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> => emit_async_parallel::<E>;
    async emit_async_parallel_with [E: EventKey<Mode = AsyncMode>] (make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError> => emit_async_parallel_with::<E>;
    async emit_async_traced [E: EventKey<Mode = AsyncMode>] (payload: Arc<E::Payload>) -> DispatchReport => emit_async_traced::<E>;
    async emit_async_parallel_traced [E: EventKey<Mode = AsyncMode>] (payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport => emit_async_parallel_traced::<E>;
    async emit_mut_async_traced [E: EventKey<Mode = MutAsyncMode>] (payload: E::Payload) -> (Option<E::Payload>, DispatchReport) => emit_mut_async_traced::<E>;
    async bail_async [E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static] (payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> => bail_async::<E, R>;
    async bail_async_traced [E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static] (payload: Arc<E::Payload>) -> (Result<Option<R>, CoreError>, DispatchReport) => bail_async_traced::<E, R>;
    async cascade_async [E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static] (payload: Arc<E::Payload>, inner: F) -> Result<E::Output, CoreError> => cascade_async::<E, F>;
    async cascade_async_traced [E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static] (payload: Arc<E::Payload>, inner: F) -> (Result<E::Output, CoreError>, DispatchReport) => cascade_async_traced::<E, F>;
  }
}

enum CleanSnap<T> {
  Empty,
  Fast(T),
  Miss,
}
#[derive(Clone, Copy)]
struct FastSliceCtx<'a> {
  name: &'a str,
  snap: &'a HookSnap,
  bus_disp_ep: &'a AtomicU64,
  scope: &'a Scope,
}
enum PollMutAsync<P> {
  Done(Result<(P, bool), CoreError>),
  Pending(usize, BoxFuture<'static, Result<(P, EventControl), CoreError>>),
}
enum PollSeqAsync<P> {
  Done(Result<(), AggregateError>),
  Pending { next_idx: usize, payload: Option<Arc<P>>, fut: BoxFuture<'static, Result<(), CoreError>>, errors: Option<Box<ErrList>> },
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

enum FastStep<O, L, M> {
  Done(O),
  Last(L),
  More(Box<M>),
}
trait FastAsyncDriver<'a> {
  const NAME: &'static str;
  const FLAG_MASK: u64;
  type Input;
  type Output;
  type Fast: Any + Send + Sync + 'static;
  type Step;
  type LastState;
  type MoreState;
  fn empty_output(input: Self::Input) -> Self::Output;
  fn missing_input() -> Self::Output;
  fn poll_slice(cx: &mut TaskContext<'_>, fctx: FastSliceCtx<'_>, fast: &Self::Fast, start_idx: usize, input: Self::Input) -> Self::Step;
  fn into_pending(shard: &'a EventShard, snap: &Arc<HookSnap>, step: Self::Step) -> FastStep<Self::Output, Self::LastState, Self::MoreState>;
  fn poll_last(last: &mut Self::LastState, cx: &mut TaskContext<'_>) -> Poll<Self::Output>;
  fn poll_more(more: &mut Self::MoreState, scope: &Scope, cx: &mut TaskContext<'_>) -> Poll<Result<Self::Output, Self::LastState>>;
  fn slow(bus: &'a EventBus, scope: &'a Scope, input: Self::Input) -> BoxFuture<'a, Self::Output>;
}
struct PendingMore<'a, Fut, Extra> {
  shard: &'a EventShard,
  snap: Arc<HookSnap>,
  next_idx: usize,
  fut: Fut,
  extra: Extra,
}
struct MutAsyncDriver<E>(std::marker::PhantomData<E>);
impl<'a, E: EventKey<Mode = MutAsyncMode>> FastAsyncDriver<'a> for MutAsyncDriver<E> {
  const NAME: &'static str = E::NAME;
  const FLAG_MASK: u64 = FLAG_BITS;
  type Input = E::Payload;
  type Output = Result<(E::Payload, bool), CoreError>;
  type Fast = FastMutAsync<E::Payload>;
  type Step = (usize, PollMutAsync<E::Payload>);
  type LastState = BoxFuture<'static, Result<(E::Payload, EventControl), CoreError>>;
  type MoreState = PendingMore<'a, Self::LastState, ()>;
  #[inline(always)]
  fn empty_output(input: Self::Input) -> Self::Output {
    Ok((input, false))
  }
  #[cold]
  fn missing_input() -> Self::Output {
    Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME)))
  }
  #[inline(always)]
  fn poll_slice(cx: &mut TaskContext<'_>, fctx: FastSliceCtx<'_>, fast: &Self::Fast, start_idx: usize, input: Self::Input) -> Self::Step {
    (fast.len(), EventBus::poll_fast_mut_async(cx, fctx, fast, start_idx, input, EventControl::default()))
  }
  #[inline(always)]
  fn into_pending(shard: &'a EventShard, snap: &Arc<HookSnap>, st: Self::Step) -> FastStep<Self::Output, Self::LastState, Self::MoreState> {
    let (len, step) = st;
    match step {
      PollMutAsync::Done(res) => FastStep::Done(res),
      PollMutAsync::Pending(ni, fut) if ni >= len => FastStep::Last(fut),
      PollMutAsync::Pending(ni, fut) => FastStep::More(Box::new(PendingMore { shard, snap: Arc::clone(snap), next_idx: ni, fut, extra: () })),
    }
  }
  #[inline(always)]
  fn poll_last(last: &mut Self::LastState, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
    last.as_mut().poll(cx).map(|r| r.map(|(p, c)| (p, c.is_propagation_stopped())))
  }
  #[cold]
  fn slow(bus: &'a EventBus, scope: &'a Scope, input: Self::Input) -> BoxFuture<'a, Self::Output> {
    bus.emit_mut_async_slow::<E>(scope, input)
  }
  #[inline(always)]
  fn poll_more(pm: &mut Self::MoreState, scope: &Scope, cx: &mut TaskContext<'_>) -> Poll<Result<Self::Output, Self::LastState>> {
    let Poll::Ready(res) = pm.fut.as_mut().poll(cx) else { return Poll::Pending };
    let (cur, control) = match res {
      Ok(v) => v,
      Err(e) => return Poll::Ready(Ok(Err(e))),
    };
    if control.is_propagation_stopped() {
      return Poll::Ready(Ok(Ok((cur, true))));
    }
    let Some(slice) = pm.snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()) else { return Poll::Ready(Ok(Ok((cur, false)))) };
    let fctx = FastSliceCtx { name: E::NAME, snap: &pm.snap, bus_disp_ep: &pm.shard.dispose_epoch, scope };
    advance_pending_more(pm, Self::into_pending(pm.shard, &pm.snap, (slice.len(), EventBus::poll_fast_mut_async(cx, fctx, slice, pm.next_idx, cur, control))))
  }
}
#[inline(always)]
fn advance_pending_more<O, L, M>(pm: &mut M, step: FastStep<O, L, M>) -> Poll<Result<O, L>> {
  match step {
    FastStep::Done(res) => Poll::Ready(Ok(res)),
    FastStep::Last(last) => Poll::Ready(Err(last)),
    FastStep::More(next) => {
      *pm = *next;
      Poll::Pending
    }
  }
}
struct SeqAsyncDriver<E>(std::marker::PhantomData<E>);
impl<'a, E: EventKey<Mode = AsyncMode>> FastAsyncDriver<'a> for SeqAsyncDriver<E> {
  const NAME: &'static str = E::NAME;
  const FLAG_MASK: u64 = ALL_FLAG_BITS;
  type Input = Arc<E::Payload>;
  type Output = Result<(), AggregateError>;
  type Fast = FastAsync<E::Payload>;
  type Step = PollSeqAsync<E::Payload>;
  type LastState = (BoxFuture<'static, Result<(), CoreError>>, Option<Box<ErrList>>);
  type MoreState = PendingMore<'a, BoxFuture<'static, Result<(), CoreError>>, (Option<Arc<E::Payload>>, Option<Box<ErrList>>)>;
  #[inline(always)]
  fn empty_output(_inp: Self::Input) -> Self::Output {
    Ok(())
  }
  #[cold]
  fn missing_input() -> Self::Output {
    Ok(())
  }
  #[inline(always)]
  fn poll_slice(cx: &mut TaskContext<'_>, fctx: FastSliceCtx<'_>, fast: &Self::Fast, start_idx: usize, input: Self::Input) -> Self::Step {
    EventBus::poll_fast_async_seq(cx, fctx, fast, start_idx, input, None)
  }
  #[inline(always)]
  fn into_pending(shard: &'a EventShard, snap: &Arc<HookSnap>, step: Self::Step) -> FastStep<Self::Output, Self::LastState, Self::MoreState> {
    match step {
      PollSeqAsync::Done(res) => FastStep::Done(res),
      PollSeqAsync::Pending { payload: None, fut, errors, .. } => FastStep::Last((fut, errors)),
      PollSeqAsync::Pending { next_idx, payload: Some(payload), fut, errors } => FastStep::More(Box::new(PendingMore { shard, snap: Arc::clone(snap), next_idx, fut, extra: (Some(payload), errors) })),
    }
  }
  #[cold]
  fn slow(bus: &'a EventBus, scope: &'a Scope, input: Self::Input) -> BoxFuture<'a, Self::Output> {
    bus.emit_async_slow::<E>(scope, input, None)
  }
  #[inline(always)]
  fn poll_last((fut, errors): &mut Self::LastState, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
    let Poll::Ready(res) = fut.as_mut().poll(cx) else { return Poll::Pending };
    if let Err(e) = res {
      EventBus::push_err(errors, e.to_string());
    }
    Poll::Ready(EventBus::finish_err_list(E::NAME, (), errors.take()))
  }
  #[inline(always)]
  fn poll_more(pm: &mut Self::MoreState, scope: &Scope, cx: &mut TaskContext<'_>) -> Poll<Result<Self::Output, Self::LastState>> {
    let Poll::Ready(res) = pm.fut.as_mut().poll(cx) else { return Poll::Pending };
    if let Err(e) = res {
      EventBus::push_err(&mut pm.extra.1, e.to_string());
    }
    let Some(p) = pm.extra.0.take() else { return Poll::Ready(Ok(EventBus::finish_err_list(E::NAME, (), pm.extra.1.take()))) };
    let Some(fast) = pm.snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>()) else { return Poll::Ready(Ok(EventBus::finish_err_list(E::NAME, (), pm.extra.1.take()))) };
    let fctx = FastSliceCtx { name: E::NAME, snap: &pm.snap, bus_disp_ep: &pm.shard.dispose_epoch, scope };
    let step = Self::into_pending(pm.shard, &pm.snap, EventBus::poll_fast_async_seq(cx, fctx, fast, pm.next_idx, p, pm.extra.1.take()));
    advance_pending_more(pm, step)
  }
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
  fn advance(&self, idx: usize) {
    let mut st = lock(&self.state);
    st.high_water = st.high_water.max(idx + 1);
  }
  fn skip(&self, e: &HookEntry, reason: SkipReason) {
    lock(&self.state).skipped.push(e.to_skipped(self.event, reason))
  }
  fn wrap_layer<O: Send + 'static>(
    &self, e: &Arc<HookEntry>, raw_next: AsyncNext<O>, run: impl FnOnce(AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>>,
  ) -> BoxFuture<'static, Result<O, CoreError>> {
    let (next_called, nf) = {
      let a = Arc::new(AtomicBool::new(false));
      (Arc::clone(&a), a)
    };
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
    let obs_guard = ObserverExitGuard::enter(&self.observer, e, self.event, t);
    let (fut, e, st_fut, obs_fut, event) = (run(tracked_next), Arc::clone(e), Arc::clone(&self.state), self.observer.clone(), self.event);
    Box::pin(async move {
      let mut obs_guard = obs_guard;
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

struct TraceEnter {
  timer: TraceTimer,
  guard: ObserverExitGuard,
}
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
      TraceEnter { timer, guard: ObserverExitGuard::enter(&self.observer, h, self.event, timer) }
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
    let dur = enter.map_or(Duration::ZERO, |mut te| {
      te.guard.disarm();
      te.timer.elapsed()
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
  fn take_early_err<const TRACED: bool>(&mut self) -> Option<Result<Option<R>, CoreError>> {
    (!TRACED && self.prior_error).then(|| std::mem::replace(&mut self.out, Ok(None)))
  }
  fn into_result(mut self) -> (Result<Option<R>, CoreError>, Option<DispatchReport>) {
    (std::mem::replace(&mut self.out, Ok(None)), self.acc.finish())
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
    let f = match Context::bail_downcast::<E, T>(h, expected) {
      Ok(f) => f,
      Err(err) => {
        self.acc.record_mismatch::<TRACED>(h, err.to_string());
        self.out = Err(err);
        self.prior_error = true;
        return None;
      }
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
        self.out = Err(err);
        self.prior_error = true;
      }
    }
    None
  }
}

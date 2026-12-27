use crate::{
  context::Context,
  fiber::{Disposable, EffectEntry, EffectOutput, Fiber},
  utils::{
    AbortSignal, AbortSubscription, AggregateError, AnyArc, CachePadded, CoreError, DirtyKeys, EffectLabel, FastMap, FastSet, IdPath, PollStep, SingleOrMap, await_poll_step, catch_async_call,
    catch_async_res, catch_sync,
    chain::{Chain, Key},
    finish_agg, hash_str_const,
    lock::lock,
    poll_async_map, unit_arc, wait_with,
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
type ScopeTag = (u32, u64);
#[inline(always)]
fn scope_tag_matches((depth, leaf): ScopeTag, target: &[u64]) -> bool {
  let d = depth as usize;
  d == 0 || (d <= target.len() && target[d - 1] == leaf)
}

enum FastSlice<F> {
  One(F),
  Many(Box<[F]>),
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
type FastMutSync<P> = FastSlice<TypedMutSync<P>>;
type FastAsync<P> = FastSlice<TypedAsyncEmit<P>>;
type FastMutAsync<P> = FastSlice<TypedAsyncMut<P>>;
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

macro_rules! ev_report_getters {
  ($($(#[$a:meta])* $vis:vis $m:ident $([$($g:tt)*])? ($($p:ident: $t:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => { $( $(#[$a])* $vis fn $m$(<$($g)*>)?(&self $(, $p: $t)*) -> $ret { let $s = self; $body })+ };
  (mut $($(#[$a:meta])* $vis:vis $m:ident $([$($g:tt)*])? ($($p:ident: $t:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => { $( $(#[$a])* $vis fn $m$(<$($g)*>)?(&mut self $(, $p: $t)*) -> $ret { let $s = self; $body })+ };
  (assoc $($(#[$a:meta])* $vis:vis $m:ident $([$($g:tt)*])? ($($p:ident: $t:ty),*) -> $ret:ty => $body:expr;)+) => { $( $(#[$a])* $vis fn $m$(<$($g)*>)?($($p: $t),*) -> $ret { $body })+ };
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(super) struct Scope(IdPath);
impl Scope {
  ev_report_getters! {
    pub(super) child() -> Self => |s| Self(s.0.push(NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed)));
    hears(target: &Self) -> bool => |s| { let (a, b) = (s.0.as_slice(), target.0.as_slice()); a.is_empty() || (a.len() <= b.len() && b[a.len() - 1] == a[a.len() - 1]) };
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
  ev_report_getters! { pub is_propagation_stopped() -> bool => |s| s.stopped; }
  ev_report_getters! { mut pub stop_propagation() -> () => |s| s.stopped = true; }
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
  fn eq(&self, o: &Self) -> bool {
    (self.prepend, self.global, self.priority, &self.label, self.max_calls) == (o.prepend, o.global, o.priority, &o.label, o.max_calls)
      && self.signal.as_ref().zip(o.signal.as_ref()).map_or(self.signal.is_none() && o.signal.is_none(), |(a, b)| a.ptr_eq(b))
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
    label / with_label (label: impl Into<Arc<str>> => Some(label.into()));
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

type RingQueue<T> = (usize, OverflowPolicy, Mutex<(VecDeque<T>, bool, Option<Waker>)>, tokio::sync::Notify, AtomicU64);
fn ring_close<T>(r: &RingQueue<T>) {
  let w = {
    let mut st = lock(&r.2);
    (st.1 = true, st.2.take()).1
  };
  w.into_iter().for_each(Waker::wake);
  r.3.notify_waiters();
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
      let mut st = lock(&self.0.2);
      (!st.1).then(|| {
        if st.0.len() >= self.0.0 {
          self.0.4.fetch_add(1, Ordering::Relaxed);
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
    let r = Arc::clone(&self.0);
    Either::Left(async move {
      let mut item = Some(item);
      loop {
        let notified = r.3.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let done = {
          let mut st = lock(&r.2);
          (st.1 || st.0.len() < r.0).then(|| ((!st.1).then(|| item.take().map(|v| st.0.push_back(v))), st.2.take()).1)
        };
        if let Some(w) = done {
          return (w.map(Waker::wake), Ok(())).1;
        }
        notified.await;
      }
    })
  }
}

pub struct EventStream<T> {
  rx: Arc<RingQueue<T>>,
  disposable: Option<Disposable>,
}
impl<T> Unpin for EventStream<T> {}
impl<T: Send + 'static> EventStream<T> {
  fn build(options: EventStreamOptions, register: impl FnOnce(StreamTx<T>, EventOptions) -> Result<Disposable, CoreError>) -> Result<Self, CoreError> {
    let cap = options.capacity.max(1);
    let rx = Arc::new((cap, options.overflow, Mutex::new((VecDeque::with_capacity(cap.min(256)), false, None)), tokio::sync::Notify::new(), AtomicU64::new(0)));
    Ok(Self { disposable: Some(register(StreamTx(Arc::clone(&rx)), options.event)?), rx })
  }
}
impl<T> EventStream<T> {
  ev_report_getters! {
    pub dropped_count() -> u64 => |s| s.rx.4.load(Ordering::Relaxed);
    pub is_closed() -> bool => |s| lock(&s.rx.2).1;
  }
  ev_report_getters! { mut pub close() -> () => |s| { s.disposable.take().into_iter().for_each(|d| _ = d.dispose_sync()); ring_close(&s.rx); }; }
}
impl<T> Stream for EventStream<T> {
  type Item = T;
  fn poll_next(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    let mut st = lock(&self.rx.2);
    if let Some(item) = st.0.pop_front() {
      (drop(st), matches!(self.rx.1, OverflowPolicy::BlockAsync).then(|| self.rx.3.notify_one()), Poll::Ready(Some(item))).2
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
  ev_report_getters! {
    pub is_propagation_stopped() -> bool => |s| s.stopped_by.is_some();
    pub has_errors() -> bool => |s| s.called.iter().any(|t| t.error.is_some());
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
  ev_report_getters! {
    pub is_empty() -> bool => |s| s.dispatches.is_empty();
    pub dispatch_count() -> usize => |s| s.dispatches.len();
    pub has_errors() -> bool => |s| s.dispatches.iter().any(DispatchReport::has_errors);
    pub has_orphaned_events() -> bool => |s| !s.orphaned_events.is_empty();
    pub is_truncated() -> bool => |s| s.dropped_dispatches > 0;
  }
}

pub struct EventTraceSession {
  bus: Arc<EventBus>,
  start_seq: AtomicU64,
  scope: Scope,
}
impl EventTraceSession {
  ev_report_getters! {
    pub report() -> EventTraceReport => |s| s.bus.build_trace_report(Some(s.start_seq.load(Ordering::Acquire)), &s.scope);
    pub clear() -> () => |s| s.start_seq.store(lock(&s.bus.trace_state).next_seq(), Ordering::Release);
  }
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
  ev_report_getters! {
    active() -> bool => |s| s.manual_enabled || s.sessions > 0;
    next_seq() -> u64 => |s| s.base_seq + s.dispatches.len() as u64;
  }
  ev_report_getters! { mut
    trim_to(cap: usize) -> () => |s| { let n = s.dispatches.len().saturating_sub(cap); s.dispatches.drain(..n); s.base_seq += n as u64; };
    reset_buf() -> () => |s| { (s.base_seq, s.manual_start_seq) = (s.next_seq(), s.next_seq()); s.dispatches.clear(); };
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
    pub fn $name<$($g)*>(&mut self, $($a: $t,)* o: EventOptions) -> Result<&mut Self, CoreError> { let o = self.merge_options(o); self.handles.push(self.ctx.$m$(::<$($tg),*>)?($($ca,)* o)?); Ok(self) }
    pub fn $def<$($g)*>(&mut self, $($a: $t),*) -> Result<&mut Self, CoreError> { let o = self.defaults.clone().unwrap_or_default(); self.handles.push(self.ctx.$m$(::<$($tg),*>)?($($ca,)* o)?); Ok(self) }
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
    ev_sub_method!($k on_pattern on_pattern_default [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static] (pattern: impl AsRef<str>, l: F) => reg_wildcard(parse_wildcard_pattern(pattern.as_ref())?, l, false));
    ev_sub_method!($k once_pattern once_pattern_default [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static] (pattern: impl AsRef<str>, l: F) => reg_wildcard(parse_wildcard_pattern(pattern.as_ref())?, l, true));
    ev_sub_method!($k on_any_async on_any_async_default [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static] (l: F) => reg_wildcard_async(WildcardKey::CatchAll, l, false));
    ev_sub_method!($k once_any_async once_any_async_default [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static] (l: F) => reg_wildcard_async(WildcardKey::CatchAll, l, true));
    ev_sub_method!($k on_pattern_async on_pattern_async_default [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static] (pattern: impl AsRef<str>, l: F) => reg_wildcard_async(parse_wildcard_pattern(pattern.as_ref())?, l, false));
    ev_sub_method!($k once_pattern_async once_pattern_async_default [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static] (pattern: impl AsRef<str>, l: F) => reg_wildcard_async(parse_wildcard_pattern(pattern.as_ref())?, l, true));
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
  fn merge_options(&self, o: EventOptions) -> EventOptions {
    let Some(d) = &self.defaults else { return o };
    EventOptions {
      prepend: o.prepend || d.prepend,
      global: o.global || d.global,
      priority: if o.priority != 0 { o.priority } else { d.priority },
      label: o.label.or_else(|| d.label.clone()),
      max_calls: o.max_calls.or(d.max_calls),
      signal: o.signal.or_else(|| d.signal.clone()),
    }
  }
  ev_report_getters! { mut
    pub add(handle: Disposable) -> &mut Self => |s| (s.handles.push(handle), s).1;
    pub with_defaults(defaults: EventOptions) -> &mut Self => |s| (s.defaults = Some(defaults), s).1;
    pub on_error[F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static](l: F) -> Result<&mut Self, CoreError> => |s| s.on_default::<ErrorEvent, _>(l);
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
  ev_report_getters! {
    as_str() -> &str => |s| match s { Self::CatchAll => "**", Self::SingleAny => "*", Self::Delimited { pattern, .. } => pattern };
    effect_label() -> EffectLabel => |s| match s { Self::CatchAll => EffectLabel::Borrowed("**"), Self::SingleAny => EffectLabel::Borrowed("*"), Self::Delimited { pattern, .. } => EffectLabel::Owned(pattern.as_ref().to_owned()) };
    matches_event(name: &str) -> bool => |s| match s { Self::CatchAll => true, Self::SingleAny => !name.is_empty() && !name.bytes().any(|b| matches!(b, b'.' | b'/' | b':')), Self::Delimited { delim, segments, .. } => matches_delimited(*delim, segments, name) };
  }
}

fn matches_delimited(delim: u8, segments: &[WildcardSeg], name: &str) -> bool {
  if name.is_empty() || (name.bytes().any(|b| matches!(b, b'.' | b'/' | b':')) && !name.as_bytes().contains(&delim)) {
    return false;
  }
  let (mut parts, mut si, mut pi, mut star) = (name.split(delim as char), 0, 0, None::<(usize, usize)>);
  if !segments.iter().any(|s| matches!(s, WildcardSeg::Multi)) {
    return segments.iter().all(|seg| parts.next().is_some_and(|p| !p.is_empty() && !matches!(seg, WildcardSeg::Literal(l) if l.as_ref() != p))) && parts.next().is_none();
  }
  let parts: Vec<&str> = parts.collect();
  while pi < parts.len() {
    match segments.get(si) {
      Some(WildcardSeg::Multi) => (star, si) = (Some((si, pi)), si + 1),
      Some(WildcardSeg::Single) if !parts[pi].is_empty() => (pi, si) = (pi + 1, si + 1),
      Some(WildcardSeg::Literal(lit)) if !parts[pi].is_empty() && lit.as_ref() == parts[pi] => (pi, si) = (pi + 1, si + 1),
      _ => {
        let Some((msi, mpi)) = star else { return false };
        (star, pi, si) = (Some((msi, mpi + 1)), mpi + 1, msi + 1);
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
    fn seg_str(x: &WildcardSeg) -> &str {
      match x {
        WildcardSeg::Literal(l) => l.as_ref(),
        WildcardSeg::Single => "*",
        WildcardSeg::Multi => "**",
      }
    }
    Arc::from(segments.iter().map(seg_str).collect::<Vec<_>>().join(&ch.to_string()))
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
  ev_report_getters! {
    kind() -> EventListenerKind => |s| match s { Self::Typed { kind, .. } => *kind, Self::Wildcard(_) => EventListenerKind::Wildcard, Self::AsyncWildcard(_) | Self::StreamWildcard(_) => EventListenerKind::AsyncWildcard };
    #[inline(always)] wild_bits() -> u8 => |s| match s { Self::Typed { .. } => 0, Self::Wildcard(_) => 1, Self::AsyncWildcard(_) => 2, Self::StreamWildcard(_) => 3 };
    downcast[T: 'static](expected: EventListenerKind, bail: bool) -> Option<&T> => |s| match s { Self::Typed { kind, bail: Some(b), .. } if bail && *kind == expected => b.downcast_ref::<T>(), Self::Typed { kind, typed, .. } if !bail && *kind == expected => typed.downcast_ref::<T>(), _ => None };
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
  abort_sub: OnceLock<Box<Mutex<Option<AbortSubscription>>>>,
  scope: Scope,
  fiber_name: Option<Arc<str>>,
  label: Option<Arc<str>>,
  payload_ty: TypeId,
  payload_name: &'static str,
  output_name: &'static str,
  handler: HookHandler,
}
impl HookEntry {
  ev_report_getters! {
    fiber_name_str() -> &str => |s| s.fiber_name.as_deref().unwrap_or("root");
    matches(scope: &Scope) -> bool => |s| s.global || s.scope.hears(scope);
    #[inline(always)] is_alive() -> bool => |s| s.state.load(Ordering::Acquire) != STATE_DEAD;
    is_eligible(scope: Option<&Scope>) -> bool => |s| scope.map_or_else(|| s.is_alive(), |sc| s.check_eligible(sc).is_ok());
    check_eligible(scope: &Scope) -> Result<(), SkipReason> => |s| if !s.matches(scope) { Err(SkipReason::OutOfScope) } else { s.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed) };
    meta(event: &str) -> (u64, String, Option<String>, i32, u64, String, EventListenerKind, bool) => |s| (s.id, event.to_owned(), s.label.as_deref().map(str::to_owned), s.priority, s.fiber_id, s.fiber_name_str().to_owned(), s.handler.kind(), s.handler.wild_bits() != 0);
    to_skipped(event: &str, reason: SkipReason) -> SkippedListener => |s| { let (id, event, label, priority, fiber_id, fiber_name, kind, wildcard) = s.meta(event); SkippedListener { id, event, label, priority, fiber_id, fiber_name, kind, wildcard, reason } };
    to_trace(event: &str, duration: Duration, stopped_propagation: bool, error: Option<String>) -> ListenerTrace => |s| { let (id, event, label, priority, fiber_id, fiber_name, kind, wildcard) = s.meta(event); ListenerTrace { id, event, label, priority, fiber_id, fiber_name, kind, wildcard, duration, stopped_propagation, error } };
    to_info(fallback_name: &str, matches_scope: bool) -> ListenerInfo => |s| { let ev = match s.slot.get() { Some(HookSlot::Wildcard(wk, _)) => wk.as_str(), _ => fallback_name }; let (id, event, label, priority, fiber_id, fiber_name, kind, wildcard) = s.meta(ev); ListenerInfo { id, event, kind, priority, global: s.global, once: s.once, remaining_calls: s.capped.then(|| s.state.load(Ordering::Acquire)), fiber_id, fiber_name, label, matches_scope, wildcard, payload_type: s.payload_name.to_owned(), output_type: s.output_name.to_owned() } };
    #[inline] teardown(dispose_effect: bool) -> () => |s| _ = (s.abort_sub.get().map(|slot| lock(slot).take()), match &s.handler { HookHandler::Wildcard(x) => x.store(None), HookHandler::AsyncWildcard(x) => x.store(None), HookHandler::StreamWildcard(x) => x.store(None), HookHandler::Typed { .. } => {} }, dispose_effect.then(|| s.disposable.get().and_then(Weak::upgrade).map(|entry| _ = Disposable { entry }.dispose_sync())));
  }
  fn to_listener_event<'a>(&'a self, event: &'a str) -> ListenerEvent<'a> {
    ListenerEvent {
      id: self.id,
      event,
      label: self.label.as_deref(),
      priority: self.priority,
      fiber_id: self.fiber_id,
      fiber_name: self.fiber_name_str(),
      kind: self.handler.kind(),
      wildcard: self.handler.wild_bits() != 0,
    }
  }
  fn claim_traced(self: &Arc<Self>, bus: &EventBus, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope) -> Result<(), SkipReason> {
    if !self.matches(scope) {
      return Err(SkipReason::OutOfScope);
    }
    if !self.capped {
      return self.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed);
    }
    let Ok(prev) = self.state.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)) else { return Err(SkipReason::AlreadyFiredOrDisposed) };
    (prev == 1).then(|| (bus.delta_live(self.handler.wild_bits(), false), once_list.push(Arc::clone(self))));
    Ok(())
  }
}

fn pack_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
  let get = |h: &Arc<HookEntry>| if let HookHandler::Typed { typed, .. } = &h.handler { typed.downcast_ref::<T>().cloned() } else { None };
  if let [h] = entries {
    return get(h).map(|f| Box::new(FastSlice::One(f)) as AnyBox);
  }
  entries.iter().map(get).collect::<Option<Box<[_]>>>().map(|b| Box::new(FastSlice::Many(b)) as AnyBox)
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
struct CascadeState<L, O, R, F>(Arc<[L]>, &'static str, R, Mutex<Option<F>>, Result<AtomicU64, Box<[AtomicBool]>>, std::marker::PhantomData<fn() -> O>);
fn cascade_step<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  state: Arc<CascadeState<L, O, R, F>>, idx: usize,
) -> BoxFuture<'static, Result<O, CoreError>> {
  let dup = idx > 0
    && match &state.4 {
      Ok(b) => (b.fetch_or(1u64 << (idx - 1), Ordering::AcqRel) & (1u64 << (idx - 1))) != 0,
      Err(a) => a[idx - 1].swap(true, Ordering::AcqRel),
    };
  if dup {
    return Box::pin(ready(Err(CoreError::custom(format!("{} next() called multiple times", state.1)))));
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
  inner_fn.map_or_else(
    || Box::pin(ready(Err(CoreError::custom(format!("{name} inner already consumed"))))) as BoxFuture<'static, _>,
    |f| catch_sync(name, || Ok(f())).unwrap_or_else(|e| Box::pin(ready(Err(e)))),
  )
}
pub(super) fn run_cascade<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  layers: Arc<[L]>, name: &'static str, run: R, inner: F,
) -> BoxFuture<'static, Result<O, CoreError>> {
  let called = if layers.len() <= 64 { Ok(AtomicU64::new(0)) } else { Err((0..layers.len()).map(|_| AtomicBool::new(false)).collect()) };
  cascade_step(Arc::new(CascadeState(layers, name, run, Mutex::new(Some(inner)), called, std::marker::PhantomData)), 0)
}

#[derive(Default)]
enum TopicBuckets {
  #[default]
  Empty,
  One(i32, Arc<HookEntry>),
  Multi(usize, BTreeMap<i32, Chain<Arc<HookEntry>>>),
}
impl TopicBuckets {
  ev_report_getters! {
    #[inline] len() -> usize => |s| match s { Self::Empty => 0, Self::One(..) => 1, Self::Multi(n, _) => *n };
    #[inline] is_empty() -> bool => |s| matches!(s, Self::Empty);
  }
  fn flatten(&self) -> Vec<Arc<HookEntry>> {
    match self {
      Self::Empty => Vec::new(),
      Self::One(_, e) => vec![Arc::clone(e)],
      Self::Multi(n, m) => {
        let mut v = Vec::with_capacity(*n);
        (m.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e)))), v).1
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
type WildCache = (u64, Option<Arc<[Arc<HookEntry>]>>);
static EMPTY_WILD_CACHE: LazyLock<Arc<WildCache>> = LazyLock::new(|| Arc::new((0, None)));

struct HookSnap {
  fast: Option<AnyBox>,
  dispose_epoch: u64,
  all_unscoped: bool,
  wild: [(AtomicU64, ArcSwap<WildCache>); 2],
  entries: Arc<[Arc<HookEntry>]>,
  scopes: Box<[ScopeTag]>,
}
impl HookSnap {
  #[inline]
  fn load_wild_merged(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    let cur_epoch = if wildcards.has_any_for(sync_only) { wildcards.epoch_for(sync_only) } else { 0 };
    let (clean_ep, slot) = &self.wild[usize::from(!sync_only)];
    if cur_epoch == 0 || clean_ep.load(Ordering::Acquire) == cur_epoch {
      return None;
    }
    let cur = slot.load();
    if cur.0 == cur_epoch {
      return cur.1.clone();
    }
    let had_merged = cur.1.is_some();
    drop(cur);
    let merged = wildcards
      .has_any_for(sync_only)
      .then(|| {
        let idx = wildcards.load_index();
        let matched = idx.matching_entries(name);
        (!matched.is_empty()).then(|| merge_by_priority_filtered(&self.entries, &matched, sync_only)).flatten()
      })
      .flatten();
    if wildcards.epoch_for(sync_only) == cur_epoch {
      match &merged {
        None => (clean_ep.store(cur_epoch, Ordering::Release), had_merged.then(|| slot.store(Arc::clone(&EMPTY_WILD_CACHE)))).0,
        Some(_) => slot.store(Arc::new((cur_epoch, merged.clone()))),
      }
    }
    merged
  }
}

fn build_hook_snap(by_prio: &TopicBuckets, bus_dispose_epoch: &AtomicU64) -> HookSnap {
  let (disp_ep, v) = (bus_dispose_epoch.load(Ordering::Acquire), by_prio.flatten());
  let (dispose_epoch, has_capped, all_unscoped) = (if v.iter().all(|h| h.is_alive()) { disp_ep } else { u64::MAX }, v.iter().any(|h| h.capped), v.iter().all(|h| h.global || h.scope.0.is_empty()));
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
  let wild = [(); 2].map(|()| (AtomicU64::new(0), ArcSwap::new(Arc::clone(&EMPTY_WILD_CACHE))));
  HookSnap { fast, dispose_epoch, all_unscoped, wild, entries: v.into(), scopes }
}

struct DirtyBuckets<K> {
  buckets: SingleOrMap<K, TopicBucket>,
  dirty_keys: DirtyKeys<K>,
  snap_is_empty: bool,
}
#[repr(C)]
struct BucketStore<K, S> {
  version: AtomicU64,
  snap: ArcSwap<S>,
  empty: Arc<S>,
  state: Mutex<DirtyBuckets<K>>,
}
impl<K: Eq + Hash + Clone, S> BucketStore<K, S> {
  fn with_initial(initial: Arc<S>) -> Self {
    let state = Mutex::new(DirtyBuckets { buckets: SingleOrMap::Empty, dirty_keys: DirtyKeys::default(), snap_is_empty: true });
    Self { version: AtomicU64::new(0), snap: ArcSwap::new(Arc::clone(&initial)), empty: initial, state }
  }
  ev_report_getters! {
    mark_clean_version() -> () => |s| _ = s.version.try_update(Ordering::Release, Ordering::Relaxed, |v| { let next = (v & VERSION_MASK).wrapping_add(2) & (VERSION_MASK & !1); Some((v & ALL_FLAG_BITS) | if next == 0 { 2 } else { next }) });
    set_version_bit(bit: u64, active: bool) -> () => |s| _ = if active { s.version.fetch_or(bit, Ordering::Release) } else { s.version.fetch_and(!bit, Ordering::Release) };
  }
  #[inline]
  fn load_snap_versioned(&self, mut build: impl FnMut(&mut DirtyBuckets<K>, Arc<S>) -> Arc<S>) -> (arc_swap::Guard<Arc<S>>, u64) {
    loop {
      let ver = self.version.load(Ordering::Acquire);
      if (ver & 1) != 0 {
        self.flush_dirty(&mut build);
        continue;
      }
      let g = self.snap.load();
      if self.version.load(Ordering::Acquire) == ver {
        return (g, ver);
      }
    }
  }
  #[cold]
  #[inline(never)]
  fn flush_dirty(&self, build: &mut impl FnMut(&mut DirtyBuckets<K>, Arc<S>) -> Arc<S>) {
    let old = {
      let mut st = lock(&self.state);
      if (self.version.load(Ordering::Acquire) & 1) == 0 {
        return;
      }
      let built = build(&mut st, self.snap.swap(Arc::clone(&self.empty)));
      st.snap_is_empty = Arc::ptr_eq(&built, &self.empty);
      let old = self.snap.swap(built);
      (self.mark_clean_version(), old).1
    };
    drop(old);
  }
  fn insert_with(&self, key: K, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>, mk_slot: impl FnOnce(&K) -> HookSlot) -> Option<usize> {
    _ = entry.slot.set(mk_slot(&key));
    let mut st = lock(&self.state);
    let bucket = st.buckets.entry_or_default(key.clone());
    bucket.1.insert(priority, entry, prepend);
    let warn_count = max_guard.and_then(|(max, gen_id)| {
      let n = bucket.1.len();
      (n > max && bucket.0 != gen_id).then(|| (bucket.0 = gen_id, n).1)
    });
    _ = st.dirty_keys.insert(key, ());
    if (self.version.load(Ordering::Relaxed) & 1) == 0 {
      self.set_version_bit(1, true);
    }
    warn_count
  }
  fn invalidate_after_remove(&self, st: &mut DirtyBuckets<K>, prune: Option<impl FnOnce(&mut Arc<S>) -> bool>) -> Option<Arc<S>> {
    if st.buckets.is_empty() {
      st.dirty_keys.clear_keep_cap();
      let old = (!st.snap_is_empty).then(|| (st.snap_is_empty = true, self.snap.swap(Arc::clone(&self.empty))).1);
      return (self.mark_clean_version(), old).1;
    }
    if (self.version.load(Ordering::Relaxed) & 1) == 0 {
      self.set_version_bit(1, true);
    }
    let prune = prune.filter(|_| !st.snap_is_empty)?;
    let mut cur = self.snap.swap(Arc::clone(&self.empty));
    let changed = prune(&mut cur);
    st.snap_is_empty = Arc::ptr_eq(&cur, &self.empty);
    let old = self.snap.swap(cur);
    changed.then_some(old)
  }
  fn remove_items<'a, Q: ?Sized + Eq + Hash>(&self, items: &[(&'a Q, i32, &'a HookEntry)], prune: Option<impl FnOnce(&mut Arc<S>) -> bool>) -> bool
  where
    K: Borrow<Q>,
  {
    let (hit, old_snap) = {
      let (mut st, mut hit) = (lock(&self.state), false);
      for &(k, p, e) in items {
        if let Some(bp) = st.buckets.get_mut(k)
          && bp.1.remove(p, e).is_some()
        {
          let empty = bp.1.is_empty();
          (!empty || st.buckets.len() > 1).then(|| st.buckets.get_key_value(k).map(|(dk, _)| dk.clone()).map(|dk| st.dirty_keys.insert(dk, ())));
          empty.then(|| st.buckets.remove(k));
          hit = true;
        }
      }
      (hit, hit.then(|| self.invalidate_after_remove(&mut st, prune)).flatten())
    };
    (drop(old_snap), hit).1
  }
  fn remove_matching<Q: ?Sized + Eq + Hash>(&self, key: Option<&Q>, mut pred: impl FnMut(&HookEntry) -> bool, prune: Option<impl FnOnce(&mut Arc<S>, &[K]) -> bool>) -> Vec<Arc<HookEntry>>
  where
    K: Borrow<Q>,
  {
    let (mut touched, mut removed) = (Vec::new(), Vec::new());
    let old_snap = {
      let mut st = lock(&self.state);
      if let Some(k) = key {
        if let Some(dk) = st.buckets.get_key_value(k).map(|(dk, _)| dk.clone())
          && st.buckets.get_mut(k).is_some_and(|bp| bp.1.remove_where(pred, &mut removed))
        {
          st.buckets.get(k).is_some_and(|bp| bp.1.is_empty()).then(|| st.buckets.remove(k));
          touched.push(dk);
        }
      } else {
        st.buckets.retain_kv_mut(|k, bp| (bp.1.remove_where(&mut pred, &mut removed).then(|| touched.push(k.clone())), !bp.1.is_empty()).1);
      }
      (!touched.is_empty())
        .then(|| {
          touched.iter().for_each(|k| _ = st.dirty_keys.insert(k.clone(), ()));
          self.invalidate_after_remove(&mut st, prune.map(|p| move |cur: &mut Arc<S>| p(cur, &touched)))
        })
        .flatten()
    };
    (drop(old_snap), removed).1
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
  fn prune_keys<'a>(cur: &mut Arc<ShardSnap>, keys: impl Iterator<Item = &'a str> + Clone) -> bool {
    if !keys.clone().any(|k| cur.get(k).is_some()) {
      return false;
    }
    let next = Arc::make_mut(cur);
    keys.for_each(|k| _ = next.remove(k));
    next.is_empty().then(|| *cur = Arc::clone(&EMPTY_SHARD_SNAP));
    true
  }
  fn apply_dirty(&self, st: &mut DirtyBuckets<&'static str>, mut cur: Arc<ShardSnap>) -> Arc<ShardSnap> {
    let next = Arc::make_mut(&mut cur);
    st.dirty_keys.drain_keys(|topic| match st.buckets.get(&topic) {
      Some(b) if !b.1.is_empty() => _ = next.insert(topic, Arc::new(build_hook_snap(&b.1, &self.dispose_epoch))),
      _ => _ = next.remove(topic),
    });
    if next.is_empty() { Arc::clone(&EMPTY_SHARD_SNAP) } else { cur }
  }
  ev_report_getters! {
    load_snap() -> arc_swap::Guard<Arc<ShardSnap>> => |s| s.store.load_snap_versioned(|st, cur| s.apply_dirty(st, cur)).0;
    remove_items(items: &[(&str, i32, &HookEntry)]) -> bool => |s| s.store.remove_items(items, Some(|cur: &mut Arc<ShardSnap>| Self::prune_keys(cur, items.iter().map(|(n, _, _)| *n))));
    remove_matching(name: Option<&str>, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> => |s| s.store.remove_matching(name, pred, Some(|cur: &mut Arc<ShardSnap>, keys: &[&'static str]| Self::prune_keys(cur, keys.iter().copied())));
  }
}

const DELIMS: [u8; 3] = *b"./:";
const fn wild_prefix_shard(h: u64) -> usize {
  ((h ^ (h >> 32)) as usize) & (WILD_PREFIX_SHARDS - 1)
}

type WildPat = (u8, u64, Option<Arc<str>>, Arc<[WildcardSeg]>, Arc<str>, Arc<[Arc<HookEntry>]>);
type WildPatSlot = Option<Arc<Vec<WildPat>>>;

#[inline]
fn visit_wild_slot<'a>(slot: &'a WildPatSlot, delim: u8, seg0: Option<(&str, u64)>, name: &str, f: &mut impl FnMut(usize, &'a str, &'a [Arc<HookEntry>]) -> bool) -> bool {
  slot.as_deref().is_some_and(|v| {
    v.iter().any(|p| p.0 == delim && !p.5.is_empty() && seg0.is_none_or(|(s, h)| p.1 == h && p.2.as_deref() == Some(s)) && matches_delimited(p.0, &p.3, name) && f(p.3.len(), p.4.as_ref(), &p.5))
  })
}
fn wild_slot_idx(segments: &[WildcardSeg]) -> Option<usize> {
  match segments.first() {
    Some(WildcardSeg::Literal(lit)) => Some(wild_prefix_shard(hash_str_const(lit))),
    _ => None,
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
  fn bucket(&self, wk: &WildcardKey) -> &[Arc<HookEntry>] {
    match wk {
      WildcardKey::CatchAll => &self.catch_all,
      WildcardKey::SingleAny => &self.single_any,
      WildcardKey::Delimited { delim, segments, .. } => wild_slot_idx(segments)
        .map_or(&self.wild_trie, |i| &self.literal_tries[i])
        .as_deref()
        .and_then(|v| v.iter().find(|p| p.0 == *delim && p.3.as_ref() == segments.as_ref()).map(|p| p.5.as_ref()))
        .unwrap_or(&[]),
    }
  }
  fn visit_matching<'a>(&'a self, name: &str, mut f: impl FnMut(usize, &'a str, &'a [Arc<HookEntry>]) -> bool) {
    if (!self.catch_all.is_empty() && f(0, "**", &self.catch_all)) || (self.single_any.is_empty() && self.pattern_count == 0) {
      return;
    }
    let mask = name.bytes().fold(0u8, |m, b| m | DELIMS.iter().position(|&d| d == b).map_or(0, |i| 1 << i));
    if (mask == 0 && !name.is_empty() && !self.single_any.is_empty() && f(1, "*", &self.single_any)) || self.pattern_count == 0 || name.is_empty() {
      return;
    }
    for (di, &delim) in DELIMS.iter().enumerate() {
      if mask != 0 && (mask & (1 << di)) == 0 {
        continue;
      }
      let seg0 = name.split_once(delim as char).map_or(name, |(s, _)| s);
      let h0 = if seg0.is_empty() { 0 } else { hash_str_const(seg0) };
      if (!seg0.is_empty() && visit_wild_slot(&self.literal_tries[wild_prefix_shard(h0)], delim, Some((seg0, h0)), name, &mut f)) || visit_wild_slot(&self.wild_trie, delim, None, name, &mut f) {
        return;
      }
    }
  }
  fn matching_entries<'a>(&'a self, name: &str) -> std::borrow::Cow<'a, [Arc<HookEntry>]> {
    let (mut first, mut multi) = (None, None::<Vec<_>>);
    self.visit_matching(name, |depth, pat, es| {
      match (&mut multi, first) {
        (Some(buf), _) => buf.push((depth, pat, es)),
        (None, Some(prev)) => multi = Some(vec![prev, (depth, pat, es)]),
        (None, None) => first = Some((depth, pat, es)),
      }
      false
    });
    match multi {
      Some(mut parts) => {
        parts.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        let mut v: Vec<_> = parts.into_iter().flat_map(|(_, _, es)| es.iter().cloned()).collect();
        v.sort_by_key(|h| h.priority);
        std::borrow::Cow::Owned(v)
      }
      None => std::borrow::Cow::Borrowed(first.map_or(&[], |f| f.2)),
    }
  }
}

static EMPTY_WILD_INDEX: LazyLock<Arc<WildcardIndex>> = LazyLock::new(|| Arc::new(WildcardIndex::default()));

#[repr(align(64))]
struct WildcardRegistry {
  counts: [AtomicUsize; 2],
  epochs: [AtomicU64; 2],
  locks: [Mutex<()>; 2],
  store: BucketStore<WildcardKey, WildcardIndex>,
}
impl Default for WildcardRegistry {
  fn default() -> Self {
    Self { counts: Default::default(), epochs: Default::default(), locks: Default::default(), store: BucketStore::with_initial(Arc::clone(&EMPTY_WILD_INDEX)) }
  }
}
impl WildcardRegistry {
  ev_report_getters! {
    has_any_for(sync_only: bool) -> bool => |s| s.counts[0].load(Ordering::Acquire) > 0 || (!sync_only && s.counts[1].load(Ordering::Acquire) > 0);
    epoch_for(sync_only: bool) -> u64 => |s| s.epochs[usize::from(!sync_only)].load(Ordering::Acquire);
    #[inline] load_index() -> arc_swap::Guard<Arc<WildcardIndex>> => |s| s.store.load_snap_versioned(Self::apply_dirty).0;
    bump_epochs(has_sync: bool) -> () => |s| { has_sync.then(|| s.epochs[0].fetch_add(1, Ordering::Release)); s.epochs[1].fetch_add(1, Ordering::Release); };
    insert(wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> => |s| { let is_sync = (entry.handler.wild_bits() & 1) != 0; let c = s.store.insert_with(wk, priority, entry, prepend, max_guard, |wk| HookSlot::Wildcard(wk.clone(), priority)); (s.bump_epochs(is_sync), c).1 };
    remove_items(items: &[(&WildcardKey, i32, &HookEntry)]) -> bool => |s| s.store.remove_items(items, None::<fn(&mut Arc<WildcardIndex>) -> bool>) && (s.bump_epochs(items.iter().any(|(_, _, e)| (e.handler.wild_bits() & 1) != 0)), true).1;
    remove_matching(key: Option<&WildcardKey>, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> => |s| { let r = s.store.remove_matching(key, pred, None::<fn(&mut Arc<WildcardIndex>, &[WildcardKey]) -> bool>); (!r.is_empty()).then(|| s.bump_epochs(r.iter().any(|e| (e.handler.wild_bits() & 1) != 0))); r };
  }
  fn apply_dirty(st: &mut DirtyBuckets<WildcardKey>, mut cur: Arc<WildcardIndex>) -> Arc<WildcardIndex> {
    let next = Arc::make_mut(&mut cur);
    st.dirty_keys.drain_keys(|wk| {
      let bucket = st.buckets.get(&wk).map(|b| &b.1).filter(|b| !b.is_empty());
      match &wk {
        WildcardKey::CatchAll => next.catch_all = bucket.map_or_else(|| Arc::from([]), |b| b.flatten().into()),
        WildcardKey::SingleAny => next.single_any = bucket.map_or_else(|| Arc::from([]), |b| b.flatten().into()),
        WildcardKey::Delimited { delim, segments, pattern } => {
          let slot = wild_slot_idx(segments).map_or(&mut next.wild_trie, |i| &mut next.literal_tries[i]);
          if let Some(bp) = bucket {
            let (entries, vec): (Arc<[Arc<HookEntry>]>, _) = (bp.flatten().into(), Arc::make_mut(slot.get_or_insert_with(|| Arc::new(Vec::with_capacity(1)))));
            if let Some(p) = vec.iter_mut().find(|p| p.0 == *delim && p.3.as_ref() == segments.as_ref()) {
              p.5 = entries;
            } else {
              let (fl, fh) = match segments.first() {
                Some(WildcardSeg::Literal(l)) => (Some(Arc::clone(l)), hash_str_const(l)),
                _ => (None, 0),
              };
              vec.push((*delim, fh, fl, Arc::clone(segments), Arc::clone(pattern), entries));
              next.pattern_count += 1;
            }
          } else if let Some(arc) = slot.as_mut()
            && let Some(pos) = arc.iter().position(|p| p.0 == *delim && p.3.as_ref() == segments.as_ref())
          {
            if arc.len() == 1 {
              *slot = None
            } else {
              _ = Arc::make_mut(arc).swap_remove(pos)
            }
            next.pattern_count = next.pattern_count.saturating_sub(1);
          }
        }
      }
    });
    if next.catch_all.is_empty() && next.single_any.is_empty() && next.pattern_count == 0 { Arc::clone(&EMPTY_WILD_INDEX) } else { cur }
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
    let (id, wildcards, live_hooks) = (NEXT_BUS_ID.fetch_add(1, Ordering::Relaxed), WildcardRegistry::default(), CachePadded(AtomicUsize::new(0)));
    let (max_listeners, max_listeners_gen, max_listeners_hook, listener_observer) = (AtomicUsize::new(0), AtomicU64::new(1), ArcSwapOption::empty(), ArcSwapOption::empty());
    let (observer_active, trace_active, trace_state, shards) = (AtomicBool::new(false), CachePadded(AtomicBool::new(false)), Mutex::default(), std::array::from_fn(|_| EventShard::new()));
    Self { id, wildcards, live_hooks, max_listeners, max_listeners_gen, max_listeners_hook, listener_observer, observer_active, trace_active, trace_state, shards }
  }
}
impl EventBus {
  ev_report_getters! {
    is_traced() -> bool => |s| s.trace_active.load(Ordering::Acquire) || s.observer_active.load(Ordering::Acquire);
    sync_trace_flag(enabled: bool) -> () => |s| (s.trace_active.store(enabled, Ordering::Release), s.set_shards_bit(TRACE_ACTIVE_BIT, enabled || s.observer_active.load(Ordering::Acquire))).0;
    set_shards_bit(bit: u64, active: bool) -> () => |s| s.shards.iter().for_each(|sh| sh.store.set_version_bit(bit, active));
    set_listener_observer(hook: Option<Arc<ListenerObserverHook>>) -> () => |s| { let (st, has_obs) = (lock(&s.trace_state), hook.is_some()); s.listener_observer.store(hook); s.observer_active.store(has_obs, Ordering::Release); s.set_shards_bit(TRACE_ACTIVE_BIT, st.active() || has_obs); };
    set_tracing(enabled: bool) -> () => |s| _ = { let mut st = lock(&s.trace_state); let was = st.active(); st.manual_enabled = enabled; (was != st.active()).then(|| s.sync_trace_flag(st.active())) };
    #[inline(always)] shard_hashed(name_hash: u64) -> &EventShard => |s| &s.shards[Self::shard_idx(name_hash)];
    has_any_for_hashed(nh: u64, name: &str, scope: Option<&Scope>, sync_only: bool) -> bool => |s| s.live_hooks.load(Ordering::Acquire) != 0 && { let mut hit = false; s.visit_named(nh, name, sync_only, |es| { hit = es.iter().any(|h| (!sync_only || (h.handler.wild_bits() & 1) != 0 || h.handler.wild_bits() == 0) && h.is_eligible(scope)); hit }); hit };
    count_hashed(nh: u64, name: &str, scope: Option<&Scope>) -> usize => |s| { let mut n = 0; (s.visit_named(nh, name, false, |es| (n += es.iter().filter(|h| h.is_eligible(scope)).count(), false).1), n).1 };
    remove_entry(entry: &HookEntry) -> () => |s| match entry.slot.get() { Some(HookSlot::Exact(nh, name, prio)) => _ = s.shard_hashed(*nh).remove_items(&[(name, *prio, entry)]), Some(HookSlot::Wildcard(wk, prio)) => _ = s.wildcards.remove_items(&[(wk, *prio, entry)]), None => {} };
    #[inline(always)] delta_live(wild_bits: u8, add: bool) -> () => |s| _ = (if add { s.live_hooks.fetch_add(1, Ordering::AcqRel) } else { s.live_hooks.fetch_sub(1, Ordering::AcqRel) }, ((wild_bits & 1) != 0).then(|| s.delta_wild_count(0, WILD_ACTIVE_BIT, add)), ((wild_bits & 2) != 0).then(|| s.delta_wild_count(1, ASYNC_WILD_ACTIVE_BIT, add)));
    event_names(scope: Option<&Scope>) -> Vec<String> => |s| { let mut names = Vec::new(); s.for_each_bucket(|name, entries| _ = entries.iter().any(|h| h.is_eligible(scope)).then(|| names.push(name.to_owned()))); (names.sort_unstable(), names.dedup(), names).2 };
    #[cold] record_skipped_trace(event_hash: u64, event: &str, scope: &Scope, sync_only: bool) -> () => |s| { let skipped = s.merged_entries_hashed(event_hash, event).map(|es| es.iter().filter(|h| !(sync_only && h.handler.wild_bits() == 2)).filter_map(|h| h.check_eligible(scope).err().map(|r| h.to_skipped(event, r))).collect()).unwrap_or_default(); s.record_trace(scope, DispatchReport { event: event.to_owned(), called: Vec::new(), skipped, stopped_by: None, total_duration: Duration::ZERO }) };
    visit_named(nh: u64, name: &str, sync_only: bool, f: impl FnMut(&[Arc<HookEntry>]) -> bool) -> () => |s| { let mut f = f; if let Some(wk) = Self::parse_wild_name(name) { if s.wildcards.has_any_for(sync_only) { f(s.wildcards.load_index().bucket(&wk)); } } else if !s.shard_hashed(nh).load_snap().get(name).is_some_and(|sn| f(&sn.entries)) && s.wildcards.has_any_for(sync_only) { s.wildcards.load_index().visit_matching(name, |_, _, es| f(es)); } };
    listeners(name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> => |s| match Self::parse_wild_name(name) { Some(wk) if s.wildcards.has_any_for(false) => Some(Arc::from(s.wildcards.load_index().bucket(&wk))), Some(_) => None, None => s.merged_entries_hashed(hash_str_const(name), name) }.iter().flat_map(|e| e.iter()).filter(|h| h.is_alive()).filter_map(|h| { let m = h.matches(scope); (!only_matching || m).then(|| h.to_info(name, m)) }).collect();
    #[cold] finish_traced_sync(scope: &Scope, report: DispatchReport, val: impl FnOnce(&DispatchReport) -> usize) -> Result<usize, Box<AggregateError>> => |s| { let (out, errs): (_, Vec<_>) = (val(&report), report.called.iter().filter_map(|t| t.error.clone()).collect()); let res = if errs.is_empty() { Ok(out) } else { Err(Box::new(AggregateError::new(&report.event, errs))) }; (s.record_trace(scope, report), res).1 };
    #[cold] #[inline(never)] warn_max_listeners(event: &str, count: usize, max: usize, fiber: &Fiber) -> () => |s| { let w = MaxListenersWarning { event: event.to_owned(), count, max, fiber_id: fiber.id(), fiber_name: fiber.name() }; if let Some(hook) = s.max_listeners_hook.load().as_deref() { _ = std::panic::catch_unwind(AssertUnwindSafe(|| hook(&w))); } else { eprintln!("[cordis] max listeners ({max}) exceeded for event \"{}\" ({count} listeners, fiber #{} <{}>)", w.event, w.fiber_id, w.fiber_name); } };
    #[cold] record_trace(scope: &Scope, report: DispatchReport) -> () => |s| if s.trace_active.load(Ordering::Acquire) { let mut st = lock(&s.trace_state); if st.active() { if st.max_dispatches == 0 { st.base_seq += 1; } else { let cap = st.max_dispatches - 1; st.trim_to(cap); st.dispatches.push_back((scope.clone(), report)); } } };
    for_each_bucket(f: impl FnMut(&str, &[Arc<HookEntry>])) -> () => |s| { let mut f = f; s.shards.iter().for_each(|sh| sh.load_snap().for_each(|k, sn| f(k, &sn.entries))); if s.wildcards.has_any_for(false) { let idx = s.wildcards.load_index(); f("**", &idx.catch_all); f("*", &idx.single_any); idx.literal_tries.iter().chain([&idx.wild_trie]).flatten().flat_map(|v| v.iter()).for_each(|p| f(&p.4, &p.5)); } };
    merged_entries_hashed(name_hash: u64, name: &str) -> Option<Arc<[Arc<HookEntry>]>> => |s| if let Some(snap) = s.shard_hashed(name_hash).load_snap().get(name).cloned() { snap.load_wild_merged(name, &s.wildcards, false).or_else(|| (!snap.entries.is_empty()).then(|| Arc::clone(&snap.entries))) } else { let wild = if s.wildcards.has_any_for(false) { s.wildcards.load_index().matching_entries(name).into_owned() } else { Vec::new() }; (!wild.is_empty()).then(|| Arc::from(wild)) };
    listener_priority(name: &str, handle: &Disposable) -> Option<i32> => |s| handle.entry.with_event_hook(|bus, h| (bus.id == s.id && h.is_alive()).then(|| match h.slot.get()? { HookSlot::Exact(_, en, prio) => (*en == name).then_some(*prio), HookSlot::Wildcard(wk, prio) => Self::parse_wild_name(name).map_or_else(|| wk.matches_event(name), |q| *wk == q).then_some(*prio) }).flatten())?;
    cleanup_once(fired: &[Arc<HookEntry>]) -> () => |s| { if let [h] = fired { return s.remove_entry(h); } let (mut by_shard, mut wild_items) = (FastMap::<usize, Vec<_>>::default(), Vec::new()); fired.iter().for_each(|h| match h.slot.get() { Some(HookSlot::Exact(nh, name, prio)) => by_shard.entry(Self::shard_idx(*nh)).or_default().push((*name, *prio, h.as_ref())), Some(HookSlot::Wildcard(wk, prio)) => wild_items.push((wk, *prio, h.as_ref())), None => {} }); by_shard.into_iter().for_each(|(i, items)| _ = s.shards[i].remove_items(&items)); (!wild_items.is_empty()).then(|| s.wildcards.remove_items(&wild_items)); };
    finish_traced_opt[R](scope: &Scope, pair: (R, Option<DispatchReport>)) -> R => |s| (pair.1.into_iter().for_each(|r| s.record_trace(scope, r)), pair.0).1;
    run_traced_sync[E: EventKey](expected: EventListenerKind, scope: &Scope, dispatch: impl FnMut(&HookEntry, &mut EventControl) -> Result<(), CoreError>) -> DispatchReport => |s| { let nh = const { hash_str_const(E::NAME) }; if s.wildcards.counts[0].load(Ordering::Acquire) == 0 { s.run_sync_entries::<true, E>(s.shard_hashed(nh).load_snap().get(E::NAME).map(|sn| sn.entries.as_ref()), expected, scope, dispatch).1 } else { s.run_sync_entries::<true, E>(s.merged_entries_hashed(nh, E::NAME).as_deref(), expected, scope, dispatch).1 }.unwrap_or_else(|| DispatchReport::empty(E::NAME)) };
    all_live_listeners(called_ids: Option<&FastSet<u64>>, scope: &Scope, only_matching: bool, include_all_scopes: bool) -> Vec<ListenerInfo> => |s| { let mut groups: Vec<(String, Vec<ListenerInfo>)> = Vec::new(); s.for_each_bucket(|name, entries| { let g: Vec<_> = entries.iter().filter(|h| h.is_alive() && called_ids.is_none_or(|ids| !ids.contains(&h.id))).filter_map(|h| { let m = h.matches(scope); ((!only_matching || m) && (include_all_scopes || m || scope.hears(&h.scope))).then(|| h.to_info(name, m)) }).collect(); (!g.is_empty()).then(|| groups.push((name.to_owned(), g))); }); groups.sort_unstable_by(|a, b| a.0.cmp(&b.0)); groups.into_iter().flat_map(|(_, g)| g).collect() };
    build_trace_report(start_seq: Option<u64>, scope: &Scope) -> EventTraceReport => |s| { let (dispatches, dropped_dispatches): (Vec<DispatchReport>, u64) = { let st = lock(&s.trace_state); let eff = start_seq.unwrap_or(st.manual_start_seq); (st.dispatches.iter().skip(eff.saturating_sub(st.base_seq) as usize).filter(|(sc, _)| scope.hears(sc)).map(|(_, r)| r.clone()).collect(), st.base_seq.saturating_sub(eff)) }; let (mut called, mut skipped, mut orphaned_events, mut orphaned_seen, mut called_ids, mut total_duration) = (Vec::new(), Vec::new(), Vec::new(), FastSet::default(), FastSet::default(), Duration::ZERO); for d in &dispatches { total_duration += d.total_duration; (d.called.is_empty() && orphaned_seen.insert(d.event.clone())).then(|| orphaned_events.push(d.event.clone())); d.called.iter().for_each(|c| (called_ids.insert(c.id), called.push(c.clone())).1); skipped.extend(d.skipped.iter().cloned()); } EventTraceReport { dispatches, called, not_called: s.all_live_listeners(Some(&called_ids), scope, false, false), skipped, orphaned_events, total_duration, dropped_dispatches } };
  }
  ev_report_getters! { assoc
    #[cold] #[inline(never)] push_err(errors: &mut Option<Box<ErrList>>, msg: String) -> () => errors.get_or_insert_with(|| Box::new(Vec::new())).push(msg);
    #[cold] #[inline(never)] #[allow(clippy::boxed_local)] push_boxed_err(errors: &mut Option<Box<ErrList>>, msg: Box<ErrMsg>) -> () => Self::push_err(errors, *msg);
    #[cold] #[inline(never)] push_panic_err(errors: &mut Option<Box<ErrList>>, p: Box<dyn Any + Send>, name: &str) -> () => Self::push_err(errors, CoreError::from_panic(p, name).to_string());
    #[cold] #[inline(never)] #[allow(clippy::boxed_local)] make_agg_err(name: &str, errs: Box<ErrList>) -> Box<AggregateError> => Box::new(AggregateError::new(name, *errs));
    #[cold] #[inline(never)] #[allow(clippy::boxed_local)] single_err(name: &str, err: Box<ErrMsg>) -> Result<usize, Box<AggregateError>> => Err(Self::make_agg_err(name, Box::new(vec![*err])));
    #[cold] #[inline(never)] single_panic(name: &str, e: Box<dyn Any + Send>) -> Result<usize, Box<AggregateError>> => Err(Self::make_agg_err(name, Box::new(vec![CoreError::from_panic(e, name).to_string()])));
    #[cold] #[inline(never)] push_core_err(errs: &mut Option<Box<ErrList>>, e: CoreError) -> () => Self::push_err(errs, e.to_string());
    #[cold] #[inline(never)] check_entry_alive_cold(entries: &[Arc<HookEntry>], i: usize) -> bool => entries.get(i).is_some_and(|e| e.is_alive());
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
      f(payload).map_or(Ok(()), |e| Err(CoreError::custom(*e)))
    } else {
      Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::Sync)
    }
  }
  #[inline]
  fn dispatch_mut_sync<E: EventKey>(h: &HookEntry, payload: &mut E::Payload, control: &mut EventControl) -> Result<(), CoreError> {
    if let Some(f) = h.handler.downcast::<TypedMutSync<E::Payload>>(EventListenerKind::MutSync, false) {
      f(payload, control).map_or(Ok(()), |e| Err(CoreError::custom(*e)))
    } else {
      Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::MutSync)
    }
  }
  #[inline(always)]
  fn lookup_shard_snap<'a>(guard: &'a ShardSnap, name: &'static str) -> Option<&'a Arc<HookSnap>> {
    match guard {
      ShardSnap::Single(k, v) if (std::ptr::eq(k.as_ptr(), name.as_ptr()) && k.len() == name.len()) || *k == name => Some(v),
      ShardSnap::Map(m) => m.get(name),
      ShardSnap::Empty | ShardSnap::Single(..) => None,
    }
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
    match entry.slot.get() {
      Some(HookSlot::Exact(nh, name, prio)) => {
        let shard = self.shard_hashed(*nh);
        shard.dispose_epoch.fetch_add(1, Ordering::AcqRel);
        ((shard.store.version.load(Ordering::Relaxed) & 1) == 0).then(|| shard.store.set_version_bit(1, true));
        shard.remove_items(&[(name, *prio, entry)]);
      }
      Some(HookSlot::Wildcard(wk, prio)) => _ = self.wildcards.remove_items(&[(wk, *prio, entry)]),
      None => {}
    }
    true
  }
  fn remove_all_listeners(&self, name: Option<&str>, scope: &Scope, only_matching: bool) -> usize {
    if self.live_hooks.load(Ordering::Acquire) == 0 {
      return 0;
    }
    let (pred, mut removed, mut had_wild) = (|h: &HookEntry| !only_matching || h.matches(scope), Vec::new(), false);
    let rm_shard = |sh: &EventShard, key: Option<&str>, out: &mut Vec<Arc<HookEntry>>| {
      let r = sh.remove_matching(key, pred);
      (!r.is_empty()).then(|| (sh.dispose_epoch.fetch_add(1, Ordering::SeqCst), out.extend(r)));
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
    (had_wild.then(|| self.wildcards.load_index()), count).1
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
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn run_fast_many<const SCOPED: bool, const STOPPABLE: bool, F, S>(
    name: &str, snap: &HookSnap, bus_disp_ep: &AtomicU64, scope: &Scope, fns: &[F], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let len = fns.len().min(snap.entries.len());
    let (scopes, snap_disp_ep, target_scope) = (&snap.scopes, snap.dispose_epoch, if SCOPED { scope.0.as_slice() } else { &[] });
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while next_i < len && (!STOPPABLE || !stopped(state)) {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (off, f) in fns[start..len].iter().enumerate() {
          let idx = start + off;
          next_i = idx + 1;
          if (SCOPED && !scope_tag_matches(scopes[idx], target_scope)) || (bus_disp_ep.load(Ordering::Relaxed) != snap_disp_ep && !Self::check_entry_alive_cold(&snap.entries, idx)) {
            skipped += 1;
            continue;
          }
          if let Some(err) = call(f, state) {
            Self::push_boxed_err(&mut errs, err);
          }
          if STOPPABLE && stopped(state) {
            return;
          }
        }
      }));
      if let Err(p) = res {
        Self::push_panic_err(&mut errs, p, name);
      }
    }
    errs.map_or(Ok(len - skipped), |e| Err(Self::make_agg_err(name, e)))
  }
  #[inline(always)]
  fn emit_sync_core<E: EventKey, A>(
    &self, arg: &mut A, run_fast: impl FnOnce(&EventShard, &HookSnap, bool, &mut A) -> Option<Result<usize, Box<AggregateError>>>,
    run_entries: impl FnOnce(&[Arc<HookEntry>], &mut A) -> Result<usize, Box<AggregateError>>, run_traced: impl FnOnce(&mut A) -> Result<usize, Box<AggregateError>>,
  ) -> Result<usize, Box<AggregateError>> {
    let shard = self.shard_hashed(const { hash_str_const(E::NAME) });
    let ver = shard.store.version.load(Ordering::Acquire);
    if (ver & (1 | FLAG_BITS)) == 0 {
      if (ver & VERSION_MASK) == 0 {
        return Ok(0);
      }
      let guard = shard.store.snap.load();
      if let Some(snap) = Self::lookup_shard_snap(&guard, E::NAME) {
        return run_fast(shard, snap, true, arg).unwrap_or_else(|| run_entries(&snap.entries, arg));
      }
      drop(guard);
      if shard.store.version.load(Ordering::Acquire) == ver {
        return Ok(0);
      }
    }
    self.emit_sync_miss::<E, A>(shard, arg, run_fast, run_entries, run_traced)
  }
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn emit_sync_miss<E: EventKey, A>(
    &self, shard: &EventShard, arg: &mut A, run_fast: impl FnOnce(&EventShard, &HookSnap, bool, &mut A) -> Option<Result<usize, Box<AggregateError>>>,
    run_entries: impl FnOnce(&[Arc<HookEntry>], &mut A) -> Result<usize, Box<AggregateError>>, run_traced: impl FnOnce(&mut A) -> Result<usize, Box<AggregateError>>,
  ) -> Result<usize, Box<AggregateError>> {
    if self.is_traced() {
      return run_traced(arg);
    }
    let (guard, ver) = shard.store.load_snap_versioned(|st, cur| shard.apply_dirty(st, cur));
    let wild_active = (ver & WILD_ACTIVE_BIT) != 0 || self.wildcards.counts[0].load(Ordering::Acquire) != 0;
    if let Some(snap) = Self::lookup_shard_snap(&guard, E::NAME) {
      if let Some(merged) = wild_active.then(|| snap.load_wild_merged(E::NAME, &self.wildcards, true)).flatten() {
        return run_entries(&merged, arg);
      }
      return run_fast(shard, snap, false, arg).unwrap_or_else(|| run_entries(&snap.entries, arg));
    }
    drop(guard);
    if !wild_active {
      return Ok(0);
    }
    let idx = self.wildcards.load_index();
    let matched = idx.matching_entries(E::NAME);
    if matched.is_empty() { Ok(0) } else { run_entries(&matched, arg) }
  }
  #[inline(always)]
  fn emit_sync<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, mut payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    self.emit_sync_core::<E, _>(
      &mut payload,
      |shard, snap, clean, p| {
        let fast = snap.fast.as_ref()?.downcast_ref::<FastSync<E::Payload>>()?;
        let payload = *p;
        if snap.all_unscoped {
          if let FastSlice::One(f) = fast
            && ((clean && snap.dispose_epoch != u64::MAX) || shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch)
          {
            return Some(match std::panic::catch_unwind(AssertUnwindSafe(|| f(payload))) {
              Ok(None) => Ok(1),
              Ok(Some(err)) => Self::single_err(E::NAME, err),
              Err(e) => Self::single_panic(E::NAME, e),
            });
          }
          return Some(Self::run_fast_many::<false, false, _, _>(E::NAME, snap, &shard.dispose_epoch, scope, fast.as_slice(), &mut (), |f, _| f(payload), |_| false));
        }
        Some(Self::run_fast_many::<true, false, _, _>(E::NAME, snap, &shard.dispose_epoch, scope, fast.as_slice(), &mut (), |f, _| f(payload), |_| false))
      },
      |entries, p| {
        let mut n = 0usize;
        self
          .run_sync_entries::<false, E>(Some(entries), EventListenerKind::Sync, scope, |h, _| {
            n += 1;
            Self::dispatch_sync::<E>(h, p)
          })
          .0
          .map(|_| n)
          .map_err(Box::new)
      },
      |p| self.finish_traced_sync(scope, self.run_traced_sync::<E>(EventListenerKind::Sync, scope, |h, _| Self::dispatch_sync::<E>(h, p)), |r| r.called.len()),
    )
  }
  #[inline(always)]
  fn catch_mut_call(name: &str, errs: &mut Option<Box<ErrList>>, f: impl FnOnce() -> Option<Box<ErrMsg>>) {
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
      Ok(None) => {}
      Ok(Some(e)) => Self::push_boxed_err(errs, e),
      Err(e) => Self::push_panic_err(errs, e, name),
    }
  }
  #[inline(always)]
  fn emit_mut_sync<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, mut payload: &mut E::Payload) -> Result<bool, Box<AggregateError>> {
    self
      .emit_sync_core::<E, _>(
        &mut payload,
        |shard, snap, clean, p| {
          let fast = snap.fast.as_ref()?.downcast_ref::<FastMutSync<E::Payload>>()?;
          let mut ctrl = EventControl::default();
          if snap.all_unscoped {
            if let FastSlice::Many(slice) = fast
              && let [f0, f1] = slice.as_ref()
              && clean
              && snap.dispose_epoch != u64::MAX
            {
              let mut errs: Option<Box<ErrList>> = None;
              Self::catch_mut_call(E::NAME, &mut errs, || f0(p, &mut ctrl));
              if !ctrl.is_propagation_stopped() && (shard.dispose_epoch.load(Ordering::Relaxed) == snap.dispose_epoch || Self::check_entry_alive_cold(&snap.entries, 1)) {
                Self::catch_mut_call(E::NAME, &mut errs, || f1(p, &mut ctrl));
              }
              return Some(errs.map_or(Ok(usize::from(ctrl.is_propagation_stopped())), |e| Err(Self::make_agg_err(E::NAME, e))));
            }
            return Some(
              Self::run_fast_many::<false, true, _, _>(E::NAME, snap, &shard.dispose_epoch, scope, fast.as_slice(), &mut ctrl, |f, c| f(p, c), EventControl::is_propagation_stopped)
                .map(|_| usize::from(ctrl.is_propagation_stopped())),
            );
          }
          Some(
            Self::run_fast_many::<true, true, _, _>(E::NAME, snap, &shard.dispose_epoch, scope, fast.as_slice(), &mut ctrl, |f, c| f(p, c), EventControl::is_propagation_stopped)
              .map(|_| usize::from(ctrl.is_propagation_stopped())),
          )
        },
        |entries, p| {
          self
            .run_sync_entries::<false, E>(Some(entries), EventListenerKind::MutSync, scope, |h, c| Self::dispatch_mut_sync::<E>(h, p, c))
            .0
            .map(|c| usize::from(c.is_propagation_stopped()))
            .map_err(Box::new)
        },
        |p| self.finish_traced_sync(scope, self.run_traced_sync::<E>(EventListenerKind::MutSync, scope, |h, c| Self::dispatch_mut_sync::<E>(h, p, c)), |r| usize::from(r.is_propagation_stopped())),
      )
      .map(|v| v != 0)
  }
  fn run_sync_entries<const TRACED: bool, E: EventKey>(
    &self, entries: Option<&[Arc<HookEntry>]>, expected: EventListenerKind, scope: &Scope, mut dispatch: impl FnMut(&HookEntry, &mut EventControl) -> Result<(), CoreError>,
  ) -> (Result<EventControl, AggregateError>, Option<DispatchReport>) {
    let (mut acc, mut control, mut errors, mut guard) = (TraceAcc::new::<TRACED>(E::NAME, self), EventControl::default(), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      for h in entries.iter().filter(|h| h.handler.wild_bits() != 2) {
        if !TRACED && control.is_propagation_stopped() {
          break;
        }
        if !acc.prepare_entry::<TRACED, E>(self, h, scope, &mut guard.1, expected, false, control.is_propagation_stopped().then_some(SkipReason::PropagationStopped), &mut errors) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let err = dispatch(h, &mut control).err().map(|e| e.to_string());
        acc.exit::<TRACED>(h, t, control.is_propagation_stopped() && acc.stopped_by.is_none(), err.clone());
        if !TRACED {
          errors.extend(err);
        }
      }
    }
    drop(guard);
    (finish_agg(E::NAME, control, errors), acc.finish())
  }
  #[inline(always)]
  fn try_load_fast_clean<'a, T>(&'a self, name_hash: u64, name: &'static str, flag_mask: u64, extract: impl FnOnce(&'a EventShard, &Arc<HookSnap>) -> Option<T>) -> Option<Option<T>> {
    let shard = self.shard_hashed(name_hash);
    let ver = shard.store.version.load(Ordering::Acquire);
    if (ver & (1 | flag_mask)) != 0 {
      return None;
    }
    if (ver & VERSION_MASK) == 0 {
      return Some(None);
    }
    let guard = shard.store.snap.load();
    if let Some(snap) = Self::lookup_shard_snap(&guard, name) {
      return extract(shard, snap).map(Some);
    }
    drop(guard);
    (shard.store.version.load(Ordering::Acquire) == ver).then_some(None)
  }
  async fn run_mut_async_entries<const TRACED: bool, E: EventKey<Mode = MutAsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: E::Payload,
  ) -> (Result<(E::Payload, bool), CoreError>, Option<DispatchReport>) {
    let (mut cur, mut control, mut acc, mut guard, mut out_err) = (Some(payload), EventControl::default(), TraceAcc::new::<TRACED>(E::NAME, self), OnceGuard(self, Vec::new()), None::<CoreError>);
    for h in entries.into_iter().flatten().filter(|h| h.handler.wild_bits() != 2) {
      if !TRACED && control.is_propagation_stopped() {
        break;
      }
      let ov = (TRACED && out_err.is_some()).then_some(SkipReason::PriorError).or_else(|| control.is_propagation_stopped().then_some(SkipReason::PropagationStopped));
      if !acc.check_skip::<TRACED>(h, scope, ov) {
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
      if !acc.claim_or_skip::<TRACED>(self, h, scope, &mut guard.1) {
        continue;
      }
      let t = acc.enter::<TRACED>(h);
      let (stopped_now, step_err) = match (typed.flatten(), &mut cur) {
        (Some(f), slot) => match slot.take() {
          Some(p) => match await_poll_step(|cx| f(p, control, cx)).await {
            Ok((nc, nctrl)) => ((cur, control) = (Some(nc), nctrl), (control.is_propagation_stopped() && acc.stopped_by.is_none(), None)).1,
            Err(e) => (false, Some(e)),
          },
          None => continue,
        },
        (None, Some(p)) => (false, Self::dispatch_wild_or_err::<E>(h, p, EventListenerKind::Wildcard).err()),
        (None, None) => (false, None),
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
    drop(guard);
    let res = out_err.map_or_else(|| cur.map(|p| (p, control.is_propagation_stopped())).ok_or_else(|| CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), Err);
    (res, acc.finish())
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  fn drive_fast_fut<'a, In: 'a, Out: 'a, Step: 'a, Pend: 'a>(
    &'a self, name_hash: u64, name: &'static str, flag_mask: u64, input: In, mut on_empty: impl FnMut(Option<In>) -> Out + 'a,
    mut try_fast: impl FnMut(&mut TaskContext<'_>, &'a EventShard, &Arc<HookSnap>, &mut Option<In>) -> Option<Result<Out, Box<Pend>>> + 'a,
    mut poll_step: impl FnMut(&mut Pend, &mut TaskContext<'_>) -> Poll<Step> + 'a, mut resume: impl FnMut(&mut Pend, Step, &mut TaskContext<'_>) -> Result<Out, Box<Pend>> + 'a,
    mut make_slow: impl FnMut(In) -> BoxFuture<'a, Out> + 'a,
  ) -> impl Future<Output = Out> + 'a {
    let mut st: FastFut<'a, In, Out, Box<Pend>> = FastFut::Start(Some(input));
    std::future::poll_fn(move |cx| {
      loop {
        match &mut st {
          FastFut::Start(slot) => {
            let mut inp = slot.take();
            match self.try_load_fast_clean(name_hash, name, flag_mask, |shard, snap| try_fast(cx, shard, snap, &mut inp)) {
              Some(None) => return Poll::Ready(on_empty(inp)),
              Some(Some(Ok(done))) => return Poll::Ready(done),
              Some(Some(Err(pm))) => {
                st = FastFut::Pending(pm);
                return Poll::Pending;
              }
              None => match inp {
                Some(p) => st = FastFut::Slow(make_slow(p)),
                None => return Poll::Ready(on_empty(None)),
              },
            }
          }
          FastFut::Pending(pm) => {
            let Poll::Ready(step) = poll_step(pm, cx) else { return Poll::Pending };
            match resume(pm, step, cx) {
              Ok(done) => return Poll::Ready(done),
              Err(next) => *pm = next,
            }
          }
          FastFut::Slow(f) => return f.as_mut().poll(cx),
        }
      }
    })
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments, clippy::type_complexity)]
  fn poll_fast_mut_async<'a, P: 'static>(
    cx: &mut TaskContext<'_>, shard: &'a EventShard, snap: &Arc<HookSnap>, slice: &[TypedAsyncMut<P>], scope: &Scope, start_idx: usize, mut cur: P, mut control: EventControl,
  ) -> Result<Result<(P, bool), CoreError>, Box<MutPending<'a, P>>> {
    let (all_unscoped, scopes, target_scope, shard_ep, snap_ep, entries) = (snap.all_unscoped, &snap.scopes, scope.0.as_slice(), &shard.dispose_epoch, snap.dispose_epoch, &snap.entries);
    for (off, f) in slice[start_idx..].iter().enumerate() {
      if control.is_propagation_stopped() {
        break;
      }
      let i = start_idx + off;
      if (!all_unscoped && !scope_tag_matches(scopes[i], target_scope)) || (shard_ep.load(Ordering::Relaxed) != snap_ep && !Self::check_entry_alive_cold(entries, i)) {
        continue;
      }
      match f(cur, control, cx) {
        PollStep::Ready(Ok((nc, nctrl))) => (cur, control) = (nc, nctrl),
        PollStep::Ready(Err(e)) => return Ok(Err(e)),
        PollStep::Pending(fut) => return Err(Box::new((shard, Arc::clone(snap), i + 1, fut))),
      }
    }
    Ok(Ok((cur, !slice.is_empty() && control.is_propagation_stopped())))
  }
  #[inline]
  fn emit_mut_async_in_scope<'a, E: EventKey<Mode = MutAsyncMode>>(&'a self, scope: &'a Scope, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + 'a {
    self.drive_fast_fut(
      const { hash_str_const(E::NAME) },
      E::NAME,
      FLAG_BITS,
      payload,
      |inp| inp.map_or_else(|| Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), |p| Ok((p, false))),
      |cx, shard, snap, inp| {
        let slice = snap.fast.as_ref()?.downcast_ref::<FastMutAsync<E::Payload>>()?;
        Some(Self::poll_fast_mut_async(cx, shard, snap, slice.as_slice(), scope, 0, inp.take()?, EventControl::default()))
      },
      |pm, cx| pm.3.as_mut().poll(cx),
      |pm, res, cx| match res {
        Err(e) => Ok(Err(e)),
        Ok((cur, ctrl)) if ctrl.is_propagation_stopped() => Ok(Ok((cur, true))),
        Ok((cur, ctrl)) => match pm.1.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()) {
          Some(slice) => Self::poll_fast_mut_async(cx, pm.0, &pm.1, slice.as_slice(), scope, pm.2, cur, ctrl),
          None => Ok(Ok((cur, false))),
        },
      },
      move |p| {
        Box::pin(async move {
          let e = self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
          if self.is_traced() {
            self.finish_traced_opt(scope, self.run_mut_async_entries::<true, E>(e.as_deref(), scope, p).await)
          } else {
            self.run_mut_async_entries::<false, E>(e.as_deref(), scope, p).await.0
          }
        })
      },
    )
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments, clippy::type_complexity)]
  fn poll_fast_async_seq<'a, P: 'static>(
    cx: &mut TaskContext<'_>, name: &'static str, shard: &'a EventShard, snap: &Arc<HookSnap>, fast: &[TypedAsyncEmit<P>], scope: &Scope, start_idx: usize, payload: Arc<P>,
    mut errors: Option<Box<ErrList>>,
  ) -> Result<Result<(), Box<AggregateError>>, Box<SeqPending<'a, P>>> {
    let (all_unscoped, scopes, target_scope, shard_ep, snap_ep, entries, len) =
      (snap.all_unscoped, &snap.scopes, scope.0.as_slice(), &shard.dispose_epoch, snap.dispose_epoch, &snap.entries, fast.len());
    if start_idx < len {
      let last = len - 1;
      for (off, f) in fast[start_idx..last].iter().enumerate() {
        let i = start_idx + off;
        if (all_unscoped || scope_tag_matches(scopes[i], target_scope)) && ((i == 0 && snap_ep != u64::MAX) || shard_ep.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(entries, i))
        {
          match f(Arc::clone(&payload), cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => Self::push_core_err(&mut errors, e),
            PollStep::Pending(fut) => return Err(Box::new((shard, Arc::clone(snap), i + 1, Some(payload), fut, errors))),
          }
        }
      }
      if (all_unscoped || scope_tag_matches(scopes[last], target_scope))
        && ((last == 0 && snap_ep != u64::MAX) || shard_ep.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(entries, last))
      {
        match fast[last](payload, cx) {
          PollStep::Ready(Ok(())) => {}
          PollStep::Ready(Err(e)) => Self::push_core_err(&mut errors, e),
          PollStep::Pending(fut) => return Err(Box::new((shard, Arc::clone(snap), len, None, fut, errors))),
        }
      }
    }
    Ok(errors.map_or(Ok(()), |e| Err(Self::make_agg_err(name, e))))
  }
  #[inline(always)]
  fn emit_async_seq<'a, E: EventKey<Mode = AsyncMode>>(&'a self, scope: &'a Scope, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    self
      .drive_fast_fut(
        const { hash_str_const(E::NAME) },
        E::NAME,
        ALL_FLAG_BITS,
        payload,
        |_| Ok(()),
        move |cx, shard, snap, inp| {
          let fast = snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>()?;
          Some(Self::poll_fast_async_seq(cx, E::NAME, shard, snap, fast.as_slice(), scope, 0, inp.take()?, None))
        },
        |pm, cx| pm.4.as_mut().poll(cx),
        move |pm, res, cx| {
          if let Err(e) = res {
            Self::push_err(&mut pm.5, e.to_string());
          }
          match (pm.3.take(), pm.1.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>())) {
            (Some(p), Some(fast)) => Self::poll_fast_async_seq(cx, E::NAME, pm.0, &pm.1, fast.as_slice(), scope, pm.2, p, pm.5.take()),
            _ => Ok(pm.5.take().map_or(Ok(()), |e| Err(Self::make_agg_err(E::NAME, e)))),
          }
        },
        move |p| Box::pin(self.emit_async_slow::<E>(scope, p, 1).map(|r| r.map_err(Box::new))),
      )
      .map(|r| r.map_err(|e| *e))
  }
  async fn run_async_entries<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<(), AggregateError>, Option<DispatchReport>) {
    let (limit, payload_any, mut acc, mut errors, mut guard): (usize, AnyArc, _, _, _) =
      (concurrency.max(1), Arc::clone(&payload) as AnyArc, TraceAcc::new::<TRACED>(E::NAME, self), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      let mut futs = futures_util::stream::FuturesUnordered::new();
      for h in entries.iter() {
        while limit > 1 && futs.len() >= limit {
          if let Some((tr, err)) = futs.next().await {
            errors.extend(err);
            acc.called.extend(tr);
          }
        }
        if !acc.prepare_entry::<TRACED, E>(self, h, scope, &mut guard.1, EventListenerKind::Async, true, None, &mut errors) {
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
            (span.and_then(|s| s.finish(false, err.clone())), err)
          });
        }
      }
      while let Some((tr, err)) = futs.next().await {
        errors.extend(err);
        acc.called.extend(tr);
      }
    }
    drop(guard);
    (finish_agg(E::NAME, (), errors), acc.finish())
  }
  #[cold]
  fn emit_async_slow<'a, E: EventKey<Mode = AsyncMode>>(&'a self, scope: &'a Scope, payload: Arc<E::Payload>, concurrency: usize) -> BoxFuture<'a, Result<(), AggregateError>> {
    Box::pin(async move {
      let e = self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
      if self.is_traced() {
        self.finish_traced_opt(scope, self.run_async_entries::<true, E>(e.as_deref(), scope, payload, concurrency).await)
      } else {
        self.run_async_entries::<false, E>(e.as_deref(), scope, payload, concurrency).await.0
      }
    })
  }
}

macro_rules! of_event_getters {
  ($($m:ident => $inner:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)+) => {
    $(pub fn $m<E: EventKey>(&self $(, $arg: $ty)*) -> $ret { self.$inner(E::NAME $(, $arg)*) })+
  };
}
macro_rules! ctx_scope_pair {
  (opt $($g:ident / $s:ident ($($a:ident: $t:ty),*) -> $ret:ty => $bus_fn:ident($($ca:expr),* $(; $($tail:expr),*)?);)+) => {
    $(
      pub fn $g(&self $(, $a: $t)*) -> $ret { self.inner.root.events.$bus_fn($($ca,)* None $(, $($tail),*)?) }
      pub fn $s(&self $(, $a: $t)*) -> $ret { self.inner.root.events.$bus_fn($($ca,)* Some(&self.inner.scope) $(, $($tail),*)?) }
    )+
  };
  (flag $($g:ident / $s:ident ($($a:ident: $t:ty),*) -> $ret:ty => $bus_fn:ident($($ca:expr),* $(; $($tail:expr),*)?);)+) => {
    $(
      pub fn $g(&self $(, $a: $t)*) -> $ret { self.inner.root.events.$bus_fn($($ca,)* &self.inner.scope, false $(, $($tail),*)?) }
      pub fn $s(&self $(, $a: $t)*) -> $ret { self.inner.root.events.$bus_fn($($ca,)* &self.inner.scope, true $(, $($tail),*)?) }
    )+
  };
}
macro_rules! ctx_default_fwd {
  ($(sync $m:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) -> $ret:ty $(where [$($w:tt)*])? => $inner:ident $(::<$($tg:tt),*>)? ($($ca:expr),*);)* $(async $am:ident $([$($ag:tt)*])? ($($aa:ident: $at:ty),*) -> $aret:ty $(where [$($aw:tt)*])? => $ainner:ident $(::<$($atg:tt),*>)? ($($aca:expr),*);)*) => {
    $(pub fn $m$(<$($g)*>)?(&self $(, $a: $t)*) -> $ret $(where $($w)*)? { self.$inner$(::<$($tg),*>)?($($ca),*) })*
    $(pub async fn $am$(<$($ag)*>)?(&self $(, $aa: $at)*) -> $aret $(where $($aw)*)? { self.$ainner$(::<$($atg),*>)?($($aca),*).await })*
  };
  (expr $(sync $m:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) -> $ret:ty $(where [$($w:tt)*])? => |$s:ident| $body:expr;)* $(async $am:ident $([$($ag:tt)*])? ($($aa:ident: $at:ty),*) -> $aret:ty $(where [$($aw:tt)*])? => |$as:ident| $abody:expr;)*) => {
    $(pub fn $m$(<$($g)*>)?(&self $(, $a: $t)*) -> $ret $(where $($w)*)? { let $s = self; $body })*
    $(pub async fn $am$(<$($ag)*>)?(&self $(, $aa: $at)*) -> $aret $(where $($aw)*)? { let $as = self; $abody })*
  };
  (priv $($m:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $(fn $m$(<$($g)*>)?(&self $(, $a: $t)*) -> $ret { let $s = self; $body })+
  };
}
macro_rules! ctx_bus_fwd {
  ($($m:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) -> $ret:ty => $(|$s:ident|)? $bus_fn:ident($($ca:expr),*);)+) => {
    $(pub fn $m$(<$($g)*>)?(&self $(, $a: $t)*) -> $ret { $(let $s = self;)? self.inner.root.events.$bus_fn($($ca),*) })+
  };
  (field $($m:ident() -> $ret:ty => $f:ident.$op:ident($($ca:expr),*) $(> $z:literal)?;)+) => {
    $(pub fn $m(&self) -> $ret { self.inner.root.events.$f.$op($($ca),*) $(> $z)? })+
  };
}

impl Context {
  ctx_scope_pair! {
    opt
    has_hooks / has_hooks_in_scope(name: &str) -> bool => has_any_for_hashed(hash_str_const(name), name; false);
    listener_count / listener_count_in_scope(name: &str) -> usize => count_hashed(hash_str_const(name), name);
    event_names / event_names_in_scope() -> Vec<String> => event_names();
  }
  ctx_scope_pair! {
    flag
    listeners / listeners_in_scope(name: &str) -> Vec<ListenerInfo> => listeners(name);
    all_listeners / all_listeners_in_scope() -> Vec<ListenerInfo> => all_live_listeners(None; true);
    remove_all_listeners / remove_all_listeners_in_scope(name: Option<&str>) -> usize => remove_all_listeners(name);
  }
  of_event_getters! {
    has_hooks_of => has_hooks() -> bool;
    has_hooks_in_scope_of => has_hooks_in_scope() -> bool;
    listener_count_of => listener_count() -> usize;
    listener_count_in_scope_of => listener_count_in_scope() -> usize;
    listener_priority_of => listener_priority(handle: &Disposable) -> Option<i32>;
    listeners_of => listeners() -> Vec<ListenerInfo>;
    listeners_in_scope_of => listeners_in_scope() -> Vec<ListenerInfo>;
  }
  ctx_default_fwd! {
    sync emit_traced[E: EventKey<Mode = SyncMode>](payload: &E::Payload) -> DispatchReport => emit_traced_kind::<E>(EventListenerKind::Sync, |h, _| EventBus::dispatch_sync::<E>(h, payload));
    sync emit_mut_traced[E: EventKey<Mode = MutSyncMode>](payload: &mut E::Payload) -> DispatchReport => emit_traced_kind::<E>(EventListenerKind::MutSync, |h, c| EventBus::dispatch_mut_sync::<E>(h, payload, c));
    sync stream_pattern(pattern: impl AsRef<str>, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => stream_wild(parse_wildcard_pattern(pattern.as_ref())?, options);
    sync stream_any(options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => stream_pattern("**", options);
    sync stream_any_default() -> Result<EventStream<AsyncWildcardEvent>, CoreError> => stream_any(EventStreamOptions::default());
    sync stream_pattern_default(pattern: impl AsRef<str>) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => stream_pattern(pattern, EventStreamOptions::default());
    sync stream_default[E: EventKey<Mode = SyncMode>]() -> Result<EventStream<E::Payload>, CoreError> where [E::Payload: Clone, E::Output: Default] => stream::<E>(EventStreamOptions::default());
    sync stream_async_default[E: EventKey<Mode = AsyncMode>]() -> Result<EventStream<Arc<E::Payload>>, CoreError> where [E::Output: Default] => stream_async::<E>(EventStreamOptions::default());
    sync wait_for_default[E: EventKey<Mode = SyncMode>]() -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => wait_for::<E>(EventOptions::default(), None);
    sync wait_for_async_default[E: EventKey<Mode = AsyncMode>]() -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => wait_for_async::<E>(EventOptions::default(), None);
    sync remove_all_listeners_of[E: EventKey]() -> usize => remove_all_listeners(Some(E::NAME));
    sync remove_all_listeners_in_scope_of[E: EventKey]() -> usize => remove_all_listeners_in_scope(Some(E::NAME));
    sync on_error[F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static](l: F) -> Result<Disposable, CoreError> => on_default::<ErrorEvent, F>(l);
    sync bail_traced[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) => bail_inner::<true, E, R>(payload);
    async bail_async_traced[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: Arc<E::Payload>) -> (Result<Option<R>, CoreError>, DispatchReport) => bail_async_inner::<true, E, R>(payload);
    async emit_async_traced[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>) -> DispatchReport => emit_async_parallel_traced::<E>(payload, 1);
  }
  ctx_default_fwd! { expr
    sync set_max_listeners_hook[F: Fn(&MaxListenersWarning) + Send + Sync + 'static](hook: F) -> () => |s| s.inner.root.events.max_listeners_hook.store(Some(Arc::new(Box::new(hook))));
    sync emitter() -> EventEmitter => |s| EventEmitter { ctx: s.clone() };
    sync event_trace_limit() -> usize => |s| lock(&s.inner.root.events.trace_state).max_dispatches;
    sync set_event_trace_limit(limit: usize) -> () => |s| { let mut st = lock(&s.inner.root.events.trace_state); st.max_dispatches = limit; st.trim_to(limit); };
    sync clear_event_trace() -> () => |s| { let mut st = lock(&s.inner.root.events.trace_state); if st.sessions == 0 { st.reset_buf() } else { st.manual_start_seq = st.next_seq() } };
    sync set_max_listeners(max: usize) -> () => |s| _ = { let b = &s.inner.root.events; (b.max_listeners.swap(max, Ordering::Relaxed) != max).then(|| b.max_listeners_gen.fetch_add(1, Ordering::Relaxed)) };
    sync emit_with[E: EventKey<Mode = SyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => |s| if s.has_lazy::<E>(true) { s.emit::<E>(&make_payload()) } else { Ok(()) };
    sync emit_mut_with[E: EventKey<Mode = MutSyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> => |s| if !s.has_lazy::<E>(true) { Ok(None) } else { let mut p = make_payload(); s.emit_mut::<E>(&mut p).map(|st| Some((p, st))) };
    sync bail[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: &E::Payload) -> Result<Option<R>, CoreError> => |s| if s.inner.root.events.is_traced() { s.bail_inner::<true, E, R>(payload).0 } else { s.bail_inner::<false, E, R>(payload).0 };
    sync wait_for[E: EventKey<Mode = SyncMode>](o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| wait_with(signal, |tx| s.once::<E, _>(move |p| Ok((_ = lock(&tx).take().map(|tx| tx.send(p.clone())), E::Output::default()).1), o));
    sync wait_for_async[E: EventKey<Mode = AsyncMode>](o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| wait_with(signal, |tx| s.once_async::<E, _, _>(move |p| ready(Ok((_ = lock(&tx).take().map(|tx| tx.send(p)), E::Output::default()).1)), o));
    sync wait_for_when[E: EventKey<Mode = SyncMode>, P: Fn(&E::Payload) -> bool + Send + Sync + 'static](predicate: P, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| wait_when(E::NAME, predicate, signal, |st| s.on::<E, _>(move |p| st.handle(p, |p| *p, Clone::clone).map(|()| E::Output::default()), o));
    sync wait_for_async_when[E: EventKey<Mode = AsyncMode>, P: Fn(&E::Payload) -> bool + Send + Sync + 'static](predicate: P, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| wait_when(E::NAME, predicate, signal, |st| s.on_async::<E, _, _>(move |p| ready(st.handle(p, |p| p.as_ref(), |p| p).map(|()| E::Output::default())), o));
    sync stream[E: EventKey<Mode = SyncMode>](options: EventStreamOptions) -> Result<EventStream<E::Payload>, CoreError> where [E::Payload: Clone, E::Output: Default] => |s| EventStream::build(options, |tx, ev| s.on::<E, _>(move |p| Ok((tx.send_sync(p.clone()), E::Output::default()).1), ev));
    sync stream_async[E: EventKey<Mode = AsyncMode>](options: EventStreamOptions) -> Result<EventStream<Arc<E::Payload>>, CoreError> where [E::Output: Default] => |s| EventStream::build(options, |tx, ev| s.on_async::<E, _, _>(move |p| tx.send_async(p).map(|r| r.map(|()| E::Output::default())), ev));
    sync subscribe[S: EventSubscriber](subscriber: S) -> Result<Disposable, CoreError> => |s| s.effect(move || { let mut reg = EventSubscriptions { ctx: s, handles: Vec::new(), defaults: None }; subscriber.subscribe(&mut reg)?; Ok(EffectOutput::children(std::mem::take(&mut reg.handles))) }, Some("subscribe"));
    async bail_async[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> => |s| if s.inner.root.events.is_traced() { s.bail_async_inner::<true, E, R>(payload).await.0 } else { s.bail_async_inner::<false, E, R>(payload).await.0 };
    async cascade_async[E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static](payload: Arc<E::Payload>, inner: F) -> Result<E::Output, CoreError> => |s| if s.inner.root.events.is_traced() { s.cascade_async_traced::<E, F>(payload, inner).await.0 } else { s.cascade_async_inner::<false, E, F>(payload, inner).await.0 };
    async cascade_async_traced[E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static](payload: Arc<E::Payload>, inner: F) -> (Result<E::Output, CoreError>, DispatchReport) => |s| { let (res, report) = s.cascade_async_inner::<true, E, F>(payload, inner).await; (res, s.finish_traced_report(E::NAME, report)) };
    async emit_async_parallel_traced[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport => |s| { let (b, e) = (&s.inner.root.events, s.inner.root.events.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME)); s.finish_traced_report(E::NAME, b.run_async_entries::<true, E>(e.as_deref(), &s.inner.scope, payload, concurrency).await.1) };
    async emit_mut_async_traced[E: EventKey<Mode = MutAsyncMode>](payload: E::Payload) -> (Option<E::Payload>, DispatchReport) => |s| { let (b, e) = (&s.inner.root.events, s.inner.root.events.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME)); let (r, rep) = b.run_mut_async_entries::<true, E>(e.as_deref(), &s.inner.scope, payload).await; (r.ok().map(|(p, _)| p), s.finish_traced_report(E::NAME, rep)) };
    async emit_mut_async_with[E: EventKey<Mode = MutAsyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> => |s| if s.has_lazy::<E>(true) { s.emit_mut_async::<E>(make_payload()).await.map(Some) } else { Ok(None) };
    async emit_async_with[E: EventKey<Mode = AsyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => |s| if s.has_lazy::<E>(false) { s.emit_async::<E>(Arc::new(make_payload())).await } else { Ok(()) };
    async emit_async_parallel[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> => |s| if concurrency <= 1 { s.inner.root.events.emit_async_seq::<E>(&s.inner.scope, payload).await } else { s.inner.root.events.emit_async_slow::<E>(&s.inner.scope, payload, concurrency).await };
    async emit_async_parallel_with[E: EventKey<Mode = AsyncMode>](make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError> => |s| if s.has_lazy::<E>(false) { s.emit_async_parallel::<E>(Arc::new(make_payload()), concurrency).await } else { Ok(()) };
  }
  ctx_bus_fwd! {
    listener_priority(name: &str, handle: &Disposable) -> Option<i32> => listener_priority(name, handle);
    set_event_tracing(enabled: bool) -> () => set_tracing(enabled);
    set_event_listener_observer[O: EventListenerObserver](observer: O) -> () => set_listener_observer(Some(Arc::new(Box::new(observer))));
    clear_event_listener_observer() -> () => set_listener_observer(None);
    trace_events() -> EventTraceSession => |s| start_trace_session(s.inner.scope.clone());
    event_trace_report() -> EventTraceReport => |s| build_trace_report(None, &s.inner.scope);
  }
  ctx_bus_fwd! {
    field
    has_any_hooks() -> bool => live_hooks.load(Ordering::Acquire) > 0;
    is_event_tracing_enabled() -> bool => trace_active.load(Ordering::Acquire);
    max_listeners() -> usize => max_listeners.load(Ordering::Relaxed);
    has_event_listener_observer() -> bool => observer_active.load(Ordering::Acquire);
    clear_max_listeners_hook() -> () => max_listeners_hook.store(None);
  }
  ctx_default_fwd! { priv
    has_lazy[E: EventKey](sync_only: bool) -> bool => |s| { let (bus, nh) = (&s.inner.root.events, const { hash_str_const(E::NAME) }); let has = bus.has_any_for_hashed(nh, E::NAME, Some(&s.inner.scope), sync_only); ((!has && bus.trace_active.load(Ordering::Acquire)).then(|| bus.record_skipped_trace(nh, E::NAME, &s.inner.scope, sync_only)), has).1 };
    finish_traced_report(name: &str, rep: Option<DispatchReport>) -> DispatchReport => |s| s.record_if_tracing(rep.unwrap_or_else(|| DispatchReport::empty(name)));
    record_if_tracing(report: DispatchReport) -> DispatchReport => |s| (s.inner.root.events.trace_active.load(Ordering::Acquire).then(|| s.inner.root.events.record_trace(&s.inner.scope, report.clone())), report).1;
    emit_traced_kind[E: EventKey](kind: EventListenerKind, dispatch: impl FnMut(&HookEntry, &mut EventControl) -> Result<(), CoreError>) -> DispatchReport => |s| s.record_if_tracing(s.inner.root.events.run_traced_sync::<E>(kind, &s.inner.scope, dispatch));
    reg_typed[E: EventKey, T: Clone + Send + Sync + 'static](kind: EventListenerKind, typed: T, pack: bool, bail: Option<AnyBox>, o: EventOptions, once: bool) -> Result<Disposable, CoreError> => |s| s.register_entry(EffectLabel::Borrowed(E::NAME), Ok((const { hash_str_const(E::NAME) }, E::NAME)), TypeId::of::<E::Payload>(), type_name::<E::Payload>(), type_name::<E::Output>(), once, HookHandler::Typed { kind, typed: Box::new(typed), pack: if pack { pack_fast_slice::<T> } else { |_| None }, bail }, o);
    reg_wild(wk: WildcardKey, payload_name: &'static str, once: bool, handler: HookHandler, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.register_entry(wk.effect_label(), Err(wk), TypeId::of::<()>(), payload_name, "()", once, handler, o);
    reg_sync_mut[E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedMutSync<E::Payload>>(EventListenerKind::MutSync, Arc::new(move |p, c| Self::err_to_msg(l(p, c))), true, None, o, once);
    reg_async_mut[E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedAsyncMut<E::Payload>>(EventListenerKind::MutAsync, Arc::new(move |p, c, cx| poll_async_map(E::NAME, cx, || l(p, c), std::convert::identity)), true, None, o, once);
    reg_cascade[E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](l: F, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedAsyncCascade<E::Payload, E::Output>>(EventListenerKind::Cascade, Arc::new(move |p, n| catch_sync(E::NAME, || Ok(l(p, n))).unwrap_or_else(|e| Box::pin(ready(Err(e))))), false, None, o, false);
    reg_wildcard[F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static](wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_wild(wk, "WildcardEvent", once, HookHandler::Wildcard(ArcSwapOption::from_pointee(Box::new(move |ev: &WildcardEvent<'_>| catch_sync(ev.name, || l(ev))) as WildcardFn)), o);
    reg_wildcard_async[F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static](wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_wild(wk, "AsyncWildcardEvent", once, HookHandler::AsyncWildcard(ArcSwapOption::from_pointee(Box::new(move |ev: AsyncWildcardEvent| catch_async_call(ev.name, || l(ev))) as AsyncWildcardFn)), o);
    stream_wild(wk: WildcardKey, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => |s| EventStream::build(options, |tx, ev| s.reg_wild(wk, "AsyncWildcardEvent", false, HookHandler::StreamWildcard(ArcSwapOption::from_pointee(tx)), ev));
  }
  #[inline(always)]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_sync::<E>(&self.inner.scope, payload).map(|_| ()).map_err(|e| *e)
  }
  #[inline(always)]
  pub fn emit_mut<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.inner.root.events.emit_mut_sync::<E>(&self.inner.scope, payload).map_err(|e| *e)
  }
  #[inline(always)]
  pub fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + Send + '_ {
    self.inner.root.events.emit_async_seq::<E>(&self.inner.scope, payload)
  }
  #[inline(always)]
  pub fn emit_mut_async<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + Send + '_ {
    self.inner.root.events.emit_mut_async_in_scope::<E>(&self.inner.scope, payload)
  }
  pub fn report_error(&self, err: CoreError) {
    let (fiber, err) = (self.fiber(), err.with_fiber(&self.fiber().name()));
    let extra = match self.has_hooks_of::<ErrorEvent>().then(|| self.inner.root.events.emit_sync::<ErrorEvent>(&self.inner.scope, &FiberErrorReport { fiber: fiber.clone(), error: err.clone() })) {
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
      (Arc::new(move |p: &E::Payload| Self::err_to_msg(l(p))), None)
    } else {
      let a = Arc::new(l);
      let le = Arc::clone(&a);
      (Arc::new(move |p: &E::Payload| Self::err_to_msg(le(p))), Some(Box::new(Arc::new(move |p: &E::Payload| a(p)) as TypedSync<E::Payload, E::Output>)))
    };
    self.reg_typed::<E, _>(EventListenerKind::Sync, typed, true, bail, o, once)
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
    self.reg_typed::<E, _>(EventListenerKind::Async, typed, true, bail, o, once)
  }
  fn bail_inner<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) {
    let bus = &self.inner.root.events;
    let out = bus.shard_hashed(const { hash_str_const(E::NAME) }).load_snap().get(E::NAME).map_or((Ok(None), None), |s| {
      let (mut acc, mut guard, mut out, mut prior_err) = (TraceAcc::new::<TRACED>(E::NAME, bus), OnceGuard(bus, Vec::new()), Ok(None), false);
      for h in s.entries.iter() {
        if let Some((f, t)) = acc.bail_prepare::<TRACED, E, TypedSync<E::Payload, Option<R>>, R>(bus, h, &self.inner.scope, &mut guard.1, EventListenerKind::Sync, &mut out, &mut prior_err) {
          if let Some(early) = acc.bail_step::<TRACED, R>(h, t, catch_sync(E::NAME, || f(payload)), &mut out, &mut prior_err) {
            return (early, None);
          }
        } else if !TRACED && prior_err {
          break;
        }
      }
      drop(guard);
      (out, acc.finish())
    });
    (out.0, if TRACED { self.finish_traced_report(E::NAME, out.1) } else { DispatchReport::empty(E::NAME) })
  }
  async fn bail_async_inner<const TRACED: bool, E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, payload: Arc<E::Payload>,
  ) -> (Result<Option<R>, CoreError>, DispatchReport) {
    let bus = &self.inner.root.events;
    let mut out = (Ok(None), None);
    if let Some(s) = bus.shard_hashed(const { hash_str_const(E::NAME) }).load_snap().get(E::NAME).cloned() {
      let (mut acc, mut guard, mut res, mut prior_err) = (TraceAcc::new::<TRACED>(E::NAME, bus), OnceGuard(bus, Vec::new()), Ok(None), false);
      for h in s.entries.iter() {
        if let Some((f, t)) = acc.bail_prepare::<TRACED, E, TypedAsync<E::Payload, Option<R>>, R>(bus, h, &self.inner.scope, &mut guard.1, EventListenerKind::Async, &mut res, &mut prior_err) {
          if let Some(early) = acc.bail_step::<TRACED, R>(h, t, f(Arc::clone(&payload)).await, &mut res, &mut prior_err) {
            res = early;
            break;
          }
        } else if !TRACED && prior_err {
          break;
        }
      }
      drop(guard);
      out = (res, acc.finish());
    }
    (out.0, if TRACED { self.finish_traced_report(E::NAME, out.1) } else { DispatchReport::empty(E::NAME) })
  }
  async fn cascade_async_inner<const TRACED: bool, E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> (Result<E::Output, CoreError>, Option<DispatchReport>) {
    let (total_t, scope, bus) = (TRACED.then(TraceTimer::now), &self.inner.scope, Arc::clone(&self.inner.root.events));
    let Some(snap) = bus.shard_hashed(const { hash_str_const(E::NAME) }).load_snap().get(E::NAME).cloned() else {
      return (catch_async_res(E::NAME, inner).await, total_t.map(|t| DispatchReport { total_duration: t.elapsed(), ..DispatchReport::empty(E::NAME) }));
    };
    let mut layers: Vec<TracedCascadeLayer<E::Payload, E::Output>> = Vec::with_capacity(snap.entries.len());
    for (idx, h) in snap.entries.iter().enumerate() {
      if h.check_eligible(scope).is_err() {
        TRACED.then(|| layers.push((idx, Arc::clone(h), None)));
      } else if let Some(f) = h.handler.downcast::<TypedAsyncCascade<E::Payload, E::Output>>(EventListenerKind::Cascade, false).cloned() {
        layers.push((idx, Arc::clone(h), Some(f)));
      } else {
        let err = mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output");
        let rep = total_t.map(|t| {
          let skipped = snap.entries.iter().enumerate().filter(|&(i, _)| i != idx).map(|(_, e)| e.to_skipped(E::NAME, e.check_eligible(scope).err().unwrap_or(SkipReason::PriorError))).collect();
          DispatchReport { event: E::NAME.to_owned(), called: vec![h.to_trace(E::NAME, Duration::ZERO, false, Some(err.to_string()))], skipped, stopped_by: None, total_duration: t.elapsed() }
        });
        return (Err(err), rep);
      }
    }
    if !TRACED && layers.is_empty() {
      return (catch_async_res(E::NAME, inner).await, None);
    }
    let layers_arc: Arc<[TracedCascadeLayer<E::Payload, E::Output>]> = Arc::from(layers);
    let (layers_tail, scope_cb, fired) = (Arc::clone(&layers_arc), scope.clone(), Arc::new(Mutex::new(Vec::<Arc<HookEntry>>::new())));
    let (fired_drop, bus_drop) = (Arc::clone(&fired), Arc::clone(&bus));
    let _cleanup = crate::utils::DropGuard(Some(move || _ = OnceGuard(&bus_drop, std::mem::take(&mut *lock(&fired_drop)))));
    let trace_st = TRACED.then(|| {
      let obs = bus.observer_active.load(Ordering::Acquire).then(|| bus.listener_observer.load_full()).flatten();
      (Arc::new(Mutex::new((Vec::with_capacity(layers_arc.len()), Vec::new(), 0usize, None::<u64>, false))), obs)
    });
    let (fired_cb, bus_cb, trace_cb) = (Arc::clone(&fired), Arc::clone(&bus), trace_st.clone());
    let fut = run_cascade(
      layers_arc,
      E::NAME,
      move |(idx, e, f_opt), make_next| {
        trace_cb.as_ref().into_iter().for_each(|(st, _)| {
          let mut s = lock(st);
          s.2 = s.2.max(*idx + 1);
        });
        let claimed = e.claim_traced(&bus_cb, &mut lock(&fired_cb), &scope_cb);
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
                let res = fut.await;
                let (stopped, mut s) = (!next_called.load(Ordering::Acquire) && res.is_ok(), lock(&st_fut));
                ((stopped && s.3.is_none()).then(|| s.3 = Some(e.id)), s.4 |= res.is_err(), s.0[slot_idx].1 = span.finish(stopped, res.as_ref().err().map(ToString::to_string)), res).3
              })
            }
          }),
          (res, _) => {
            (trace_cb.as_ref().map(|(st, _)| lock(st).1.push(e.to_skipped(E::NAME, res.err().unwrap_or_else(|| e.check_eligible(&scope_cb).err().unwrap_or(SkipReason::OutOfScope))))), None).1
          }
        }
      },
      inner,
    );
    let res = AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME)));
    let rep = trace_st.zip(total_t).map(|((st, _), total_t)| {
      let mut s = lock(&st);
      let reason = if s.4 || res.is_err() { SkipReason::PriorError } else { SkipReason::PropagationStopped };
      layers_tail[s.2..].iter().for_each(|(_, e, _)| s.1.push(e.to_skipped(E::NAME, e.check_eligible(scope).err().unwrap_or(reason))));
      let panic_err = res.as_ref().err().map(ToString::to_string);
      let called = std::mem::take(&mut s.0).into_iter().map(|(e, tr)| tr.unwrap_or_else(|| e.to_trace(E::NAME, Duration::ZERO, false, panic_err.clone()))).collect();
      DispatchReport { event: E::NAME.to_owned(), called, skipped: std::mem::take(&mut s.1), stopped_by: s.3, total_duration: total_t.elapsed() }
    });
    (res, rep)
  }
  #[allow(clippy::too_many_arguments)]
  fn register_entry(
    &self, effect_label: EffectLabel, target: Result<(u64, &'static str), WildcardKey>, payload_ty: TypeId, payload_name: &'static str, output_name: &'static str, once: bool, handler: HookHandler,
    options: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let effective_max = if once { Some(options.max_calls.map_or(1, |n| n.min(1))) } else { options.max_calls };
    if effective_max == Some(0) || options.signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      drop(handler);
      let disp = self.effect(|| Ok(EffectOutput::None), Some(&effect_label))?;
      return (_ = disp.dispose_sync(), Ok(disp)).1;
    }
    let (bus, fiber, priority, wild_bits) = (&self.inner.root.events, self.fiber(), options.priority, handler.wild_bits());
    let (state, chain_key, id) = (AtomicUsize::new(effective_max.map_or(STATE_UNBOUNDED, |n| n.min(STATE_UNBOUNDED - 1))), AtomicU64::new(Key::NONE_RAW), NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed));
    let (slot, disposable, abort_sub) = (OnceLock::new(), OnceLock::new(), OnceLock::new());
    let (scope, global, once, capped, fiber_id, fiber_name, label) =
      (self.inner.scope.clone(), options.global, effective_max == Some(1), effective_max.is_some(), fiber.id(), (!fiber.is_root()).then(|| fiber.name_arc()), options.label);
    let entry =
      Arc::new(HookEntry { state, chain_key, id, slot, disposable, abort_sub, scope, global, once, capped, priority, fiber_id, fiber_name, label, payload_ty, payload_name, output_name, handler });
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
        Ok((nh, name)) => {
          _ = bus
            .shard_hashed(nh)
            .store
            .insert_with(name, priority, Arc::clone(&entry), options.prepend, max_guard, |&k| HookSlot::Exact(nh, k, priority))
            .map(|c| bus.warn_max_listeners(name, c, max, fiber))
        }
        Err(wk) => {
          let pat = max_guard.map(|_| wk.as_str().to_owned());
          bus.wildcards.insert(wk, priority, Arc::clone(&entry), options.prepend, max_guard).zip(pat).into_iter().for_each(|(c, p)| bus.warn_max_listeners(&p, c, max, fiber));
        }
      }
      (!entry.is_alive()).then(|| bus.remove_entry(&entry));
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
  (sync0 $($name:ident -> $ret:ty;)+) => { $(#[inline] pub fn $name(&self) -> $ret { self.ctx.$name() })+ };
  (sync_str $($name:ident -> $ret:ty;)+) => { $(#[inline] pub fn $name(&self, name: &str) -> $ret { self.ctx.$name(name) })+ };
  (sync_of $($name:ident -> $ret:ty;)+) => { $(#[inline] pub fn $name<E: EventKey>(&self) -> $ret { self.ctx.$name::<E>() })+ };
  ($(sync $name:ident $([$($g:tt)*])? ($($a:ident : $t:ty),*) -> $ret:ty $(=> <$($tg:ty),*>)?;)* $(async $aname:ident [$($ag:tt)*] ($($aa:ident : $at:ty),*) -> $aret:ty $(=> <$($atg:ty),*>)?;)*) => {
    $(#[inline] pub fn $name $(<$($g)*>)? (&self $(, $a: $t)*) -> $ret { self.ctx.$name$(::<$($tg),*>)?($($a),*) })*
    $(pub async fn $aname<$($ag)*>(&self $(, $aa: $at)*) -> $aret { self.ctx.$aname$(::<$($atg),*>)?($($aa),*).await })*
  };
}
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
  of_event_getters! {
    listener_priority_of => listener_priority(handle: &Disposable) -> Option<i32>;
    listeners_of => listeners() -> Vec<ListenerInfo>;
    listeners_in_scope_of => listeners_in_scope() -> Vec<ListenerInfo>;
  }
  emitter_fwd! { sync0
    has_any_hooks -> bool; event_names -> Vec<String>; event_names_in_scope -> Vec<String>; all_listeners -> Vec<ListenerInfo>; all_listeners_in_scope -> Vec<ListenerInfo>;
    is_event_tracing_enabled -> bool; trace_events -> EventTraceSession; event_trace_limit -> usize; event_trace_report -> EventTraceReport; has_event_listener_observer -> bool; max_listeners -> usize;
  }
  emitter_fwd! { sync_str has_hooks -> bool; has_hooks_in_scope -> bool; listener_count -> usize; listener_count_in_scope -> usize; listeners -> Vec<ListenerInfo>; listeners_in_scope -> Vec<ListenerInfo>; }
  emitter_fwd! { sync_of has_hooks_of -> bool; has_hooks_in_scope_of -> bool; listener_count_of -> usize; listener_count_in_scope_of -> usize; }
  emitter_fwd! {
    sync listener_priority (name: &str, handle: &Disposable) -> Option<i32>;
    sync report_error (err: CoreError) -> ();
    sync emit [E: EventKey<Mode = SyncMode>] (payload: &E::Payload) -> Result<(), AggregateError> => <E>;
    sync emit_with [E: EventKey<Mode = SyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => <E>;
    sync emit_mut [E: EventKey<Mode = MutSyncMode>] (payload: &mut E::Payload) -> Result<bool, AggregateError> => <E>;
    sync emit_mut_with [E: EventKey<Mode = MutSyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> => <E>;
    sync emit_traced [E: EventKey<Mode = SyncMode>] (payload: &E::Payload) -> DispatchReport => <E>;
    sync emit_mut_traced [E: EventKey<Mode = MutSyncMode>] (payload: &mut E::Payload) -> DispatchReport => <E>;
    sync bail [E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static] (payload: &E::Payload) -> Result<Option<R>, CoreError> => <E, R>;
    sync bail_traced [E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static] (payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) => <E, R>;
    async emit_mut_async_with [E: EventKey<Mode = MutAsyncMode>] (make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> => <E>;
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

enum FastFut<'a, In, Out, Pending> {
  Start(Option<In>),
  Pending(Pending),
  Slow(BoxFuture<'a, Out>),
}
type MutPending<'a, P> = (&'a EventShard, Arc<HookSnap>, usize, BoxFuture<'static, Result<(P, EventControl), CoreError>>);
type SeqPending<'a, P> = (&'a EventShard, Arc<HookSnap>, usize, Option<Arc<P>>, BoxFuture<'static, Result<(), CoreError>>, Option<Box<ErrList>>);
type TracedCascadeLayer<P, O> = (usize, Arc<HookEntry>, Option<TypedAsyncCascade<P, O>>);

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
    let observer = (TRACED && bus.observer_active.load(Ordering::Acquire)).then(|| bus.listener_observer.load_full()).flatten();
    Self { event, total_t: TRACED.then(TraceTimer::now), called: Vec::new(), skipped: Vec::new(), stopped_by: None, observer }
  }
  fn finish(self) -> Option<DispatchReport> {
    self.total_t.map(|t| DispatchReport { event: self.event.to_owned(), called: self.called, skipped: self.skipped, stopped_by: self.stopped_by, total_duration: t.elapsed() })
  }
  ev_report_getters! {
    enter[const TRACED: bool](h: &Arc<HookEntry>) -> Option<TraceSpan> => |s| TRACED.then(|| TraceSpan::start(&s.observer, h, s.event));
  }
  ev_report_getters! { mut
    check_skip[const TRACED: bool](h: &HookEntry, scope: &Scope, override_skip: Option<SkipReason>) -> bool => |s| h.check_eligible(scope).err().or(override_skip).is_none_or(|r| (s.skip::<TRACED>(h, r), false).1);
    claim_or_skip[const TRACED: bool](bus: &EventBus, h: &Arc<HookEntry>, scope: &Scope, fired: &mut Vec<Arc<HookEntry>>) -> bool => |s| h.claim_traced(bus, fired, scope).map_or_else(|r| (s.skip::<TRACED>(h, r), false).1, |()| true);
    skip[const TRACED: bool](h: &HookEntry, reason: SkipReason) -> () => |s| _ = TRACED.then(|| s.skipped.push(h.to_skipped(s.event, reason)));
    exit[const TRACED: bool](h: &HookEntry, enter: Option<TraceSpan>, stopped: bool, err: Option<String>) -> () => |s| if TRACED { (stopped && s.stopped_by.is_none()).then(|| s.stopped_by = Some(h.id)); s.called.push(enter.and_then(|sp| sp.finish(stopped, err.clone())).unwrap_or_else(|| h.to_trace(s.event, Duration::ZERO, stopped, err))); };
    record_mismatch[const TRACED: bool](h: &HookEntry, err: String) -> () => |s| if TRACED { s.observer.as_ref().map(|obs| { let ev = h.to_listener_event(s.event); (obs_call(obs, |o| o.on_enter(&ev)), obs_call(obs, |o| o.on_exit(&ev, Duration::ZERO, false, Some(err.as_str())))) }); s.called.push(h.to_trace(s.event, Duration::ZERO, false, Some(err))); };
    bail_step[const TRACED: bool, R](h: &HookEntry, t: Option<TraceSpan>, res: Result<Option<R>, CoreError>, out: &mut Result<Option<R>, CoreError>, prior_err: &mut bool) -> Option<Result<Option<R>, CoreError>> => |s| { if !TRACED { return (!matches!(res, Ok(None))).then_some(res); } match res { Ok(None) => s.exit::<TRACED>(h, t, false, None), Ok(Some(v)) => (s.exit::<TRACED>(h, t, true, None), *out = Ok(Some(v))).0, Err(err) => (s.exit::<TRACED>(h, t, false, Some(err.to_string())), *out = Err(err), *prior_err = true).0 } None };
  }
  #[allow(clippy::too_many_arguments)]
  fn prepare_entry<const TRACED: bool, E: EventKey>(
    &mut self, bus: &EventBus, h: &Arc<HookEntry>, scope: &Scope, once_list: &mut Vec<Arc<HookEntry>>, expected: EventListenerKind, allow_async_wild: bool, override_skip: Option<SkipReason>,
    errors: &mut Vec<String>,
  ) -> bool {
    if !self.check_skip::<TRACED>(h, scope, override_skip) {
      return false;
    }
    let wb = h.handler.wild_bits();
    let compat = (if allow_async_wild { wb != 0 } else { (wb & 1) != 0 }) || (h.handler.kind() == expected && h.payload_ty == TypeId::of::<E::Payload>());
    if !compat {
      let msg = mismatch_err::<E>(h, expected, "output").to_string();
      self.record_mismatch::<TRACED>(h, msg.clone());
      (!TRACED || allow_async_wild).then(|| errors.push(msg));
      return false;
    }
    self.claim_or_skip::<TRACED>(bus, h, scope, once_list)
  }
  #[allow(clippy::too_many_arguments)]
  fn bail_prepare<'h, const TRACED: bool, E: EventKey, T: 'static, R>(
    &mut self, bus: &EventBus, h: &'h Arc<HookEntry>, scope: &Scope, fired: &mut Vec<Arc<HookEntry>>, expected: EventListenerKind, out: &mut Result<Option<R>, CoreError>, prior_err: &mut bool,
  ) -> Option<(&'h T, Option<TraceSpan>)> {
    let ov = (TRACED && (*prior_err || self.stopped_by.is_some())).then_some(if *prior_err { SkipReason::PriorError } else { SkipReason::PropagationStopped });
    if !self.check_skip::<TRACED>(h, scope, ov) {
      return None;
    }
    let Some(f) = h.handler.downcast::<T>(expected, true) else {
      let err = mismatch_err::<E>(h, expected, "bail output");
      self.record_mismatch::<TRACED>(h, err.to_string());
      (*out, *prior_err) = (Err(err), true);
      return None;
    };
    self.claim_or_skip::<TRACED>(bus, h, scope, fired).then(|| (f, self.enter::<TRACED>(h)))
  }
}

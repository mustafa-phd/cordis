use crate::{
  context::Context,
  fiber::{Disposable, EffectEntry, EffectOutput, Fiber},
  utils::{
    AbortSignal, AbortSubscription, AggregateError, AnyArc, CachePadded, CoreError, DirtyKeys, EffectLabel, FastBuildHasher, FastMap, FastSet, IdPath, PollStep, SingleOrMap, await_poll_step,
    catch_async_call, catch_async_res, catch_sync,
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

type FastSync<P> = Box<[TypedSyncEmit<P>]>;
type FastMutSync<P> = Box<[TypedMutSync<P>]>;
type FastAsync<P> = Box<[TypedAsyncEmit<P>]>;
type FastMutAsync<P> = Box<[TypedAsyncMut<P>]>;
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

type TraceSpanMeta = (Option<Arc<ListenerObserverHook>>, Arc<HookEntry>, &'static str);
struct TraceSpan(TraceTimer, Option<TraceSpanMeta>);
impl TraceSpan {
  #[inline]
  fn start(observer: &Option<Arc<ListenerObserverHook>>, entry: &Arc<HookEntry>, event: &'static str) -> Self {
    if let Some(obs) = observer.as_ref() {
      obs_call(obs, |o| o.on_enter(&entry.to_listener_event(event)));
    }
    Self(TraceTimer::now(), Some((observer.clone(), Arc::clone(entry), event)))
  }
  #[inline]
  fn finish(mut self, stopped: bool, err: Option<String>) -> (Duration, Option<ListenerTrace>) {
    let dur = self.0.elapsed();
    let trace = self.1.take().map(|(obs, entry, event)| {
      if let Some(o) = obs {
        obs_call(&o, |o| o.on_exit(&entry.to_listener_event(event), dur, stopped, err.as_deref()));
      }
      entry.to_trace(event, dur, stopped, err)
    });
    (dur, trace)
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
    self.prepend == o.prepend
      && self.global == o.global
      && self.priority == o.priority
      && self.label == o.label
      && self.max_calls == o.max_calls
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

type RingQueue<T> = (usize, OverflowPolicy, Mutex<(VecDeque<T>, bool, Option<Waker>)>, tokio::sync::Notify, Arc<AtomicU64>);
fn ring_close<T>(r: &RingQueue<T>) {
  let w = {
    let mut st = lock(&r.2);
    st.1 = true;
    st.2.take()
  };
  if let Some(w) = w {
    w.wake();
  }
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
    let r = &self.0;
    let w = {
      let mut st = lock(&r.2);
      (!st.1).then(|| {
        if st.0.len() >= r.0 {
          r.4.fetch_add(1, Ordering::Relaxed);
          if !matches!(r.1, OverflowPolicy::DropOldest) {
            return None;
          }
          st.0.pop_front();
        }
        st.0.push_back(item);
        st.2.take()
      })
    };
    if let Some(w) = w.flatten() {
      w.wake();
    }
  }
  fn send_async(&self, item: T) -> impl Future<Output = Result<(), CoreError>> + Send + 'static + use<T> {
    if !matches!(self.0.1, OverflowPolicy::BlockAsync) {
      self.send_sync(item);
      return Either::Right(ready(Ok(())));
    }
    let r = Arc::clone(&self.0);
    Either::Left(async move {
      let mut item = Some(item);
      loop {
        let notified = r.3.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let res = {
          let mut st = lock(&r.2);
          if st.1 {
            Some(None)
          } else if st.0.len() < r.0 {
            if let Some(v) = item.take() {
              st.0.push_back(v);
            }
            Some(st.2.take())
          } else {
            None
          }
        };
        if let Some(w) = res {
          if let Some(w) = w {
            w.wake();
          }
          return Ok(());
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
    let rx = Arc::new((cap, options.overflow, Mutex::new((VecDeque::with_capacity(cap.min(256)), false, None)), tokio::sync::Notify::new(), Arc::new(AtomicU64::new(0))));
    let disposable = Some(register(StreamTx(Arc::clone(&rx)), options.event)?);
    Ok(Self { rx, disposable })
  }
}
impl<T> EventStream<T> {
  #[inline]
  pub fn dropped_count(&self) -> u64 {
    self.rx.4.load(Ordering::Relaxed)
  }
  pub fn is_closed(&self) -> bool {
    lock(&self.rx.2).1
  }
  pub fn close(&mut self) {
    if let Some(d) = self.disposable.take() {
      _ = d.dispose_sync();
    }
    ring_close(&self.rx);
  }
}
impl<T> Stream for EventStream<T> {
  type Item = T;
  fn poll_next(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    let mut st = lock(&self.rx.2);
    if let Some(item) = st.0.pop_front() {
      drop(st);
      matches!(self.rx.1, OverflowPolicy::BlockAsync).then(|| self.rx.3.notify_one());
      Poll::Ready(Some(item))
    } else if st.1 {
      Poll::Ready(None)
    } else {
      (!st.2.as_ref().is_some_and(|w| w.will_wake(cx.waker()))).then(|| st.2 = Some(cx.waker().clone()));
      Poll::Pending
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
macro_rules! ev_report_getters {
  ($($m:ident() -> $ret:ty => $f:ident $(.$op:ident($($a:expr),*))+;)+) => { $(pub fn $m(&self) -> $ret { self.$f$(.$op($($a),*))+ })+ };
}
impl EventTraceReport {
  ev_report_getters! {
    is_empty() -> bool => dispatches.is_empty();
    dispatch_count() -> usize => dispatches.len();
    has_errors() -> bool => dispatches.iter().any(DispatchReport::has_errors);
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
    let mut st = lock(&self.bus.trace_state);
    st.sessions = st.sessions.saturating_sub(1);
    if !st.active() {
      self.bus.sync_trace_flag(false);
      st.reset_buf();
    }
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
    let n = self.dispatches.len().saturating_sub(cap);
    self.dispatches.drain(..n);
    self.base_seq += n as u64;
  }
  fn reset_buf(&mut self) {
    self.base_seq = self.next_seq();
    self.manual_start_seq = self.base_seq;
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
      Self::Delimited { pattern, .. } => EffectLabel::Owned(pattern.as_ref().to_owned()),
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
  if !segments.iter().any(|s| matches!(s, WildcardSeg::Multi)) {
    let mut parts = name.split(delim as char);
    return segments.iter().all(|seg| parts.next().is_some_and(|p| !p.is_empty() && !matches!(seg, WildcardSeg::Literal(l) if l.as_ref() != p))) && parts.next().is_none();
  }
  let (parts, mut pi, mut si, mut star): (Vec<&str>, _, _, Option<(usize, usize)>) = (name.split(delim as char).collect(), 0, 0, None);
  while pi < parts.len() {
    match segments.get(si) {
      Some(WildcardSeg::Multi) => (star, si) = (Some((si, pi)), si + 1),
      Some(WildcardSeg::Single) if !parts[pi].is_empty() => (pi, si) = (pi + 1, si + 1),
      Some(WildcardSeg::Literal(lit)) if !parts[pi].is_empty() && lit.as_ref() == parts[pi] => (pi, si) = (pi + 1, si + 1),
      _ => match star {
        Some((msi, mpi)) => (star, pi, si) = (Some((msi, mpi + 1)), mpi + 1, msi + 1),
        None => return false,
      },
    }
  }
  segments[si..].iter().all(|s| matches!(s, WildcardSeg::Multi))
}

fn parse_wildcard_pattern(pattern: &str) -> Result<WildcardKey, CoreError> {
  if pattern == "**" {
    return Ok(WildcardKey::CatchAll);
  } else if pattern == "*" {
    return Ok(WildcardKey::SingleAny);
  }
  let invalid = || CoreError::custom(format!("invalid wildcard pattern \"{pattern}\""));
  let mut delim = None;
  if pattern.is_empty() || pattern.len() > MAX_WILDCARD_PATTERN_BYTES || pattern.bytes().filter(|b| matches!(b, b'.' | b'/' | b':')).any(|b| *delim.get_or_insert(b) != b) {
    return Err(invalid());
  }
  let d = delim.ok_or_else(invalid)?;
  let (ch, mut segments, mut has_wild, mut multi_count, mut collapsed) = (d as char, Vec::new(), false, 0usize, false);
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
  } else if segments.len() == 1 && matches!(segments[0], WildcardSeg::Multi) {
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
  fn is_alive(&self) -> bool {
    self.state.load(Ordering::Acquire) != STATE_DEAD
  }
  fn is_eligible(&self, scope: Option<&Scope>) -> bool {
    scope.map_or_else(|| self.is_alive(), |sc| self.check_eligible(sc).is_ok())
  }
  fn teardown(&self, dispose_effect: bool) {
    self.abort_sub.get().map(|slot| lock(slot).take());
    match &self.handler {
      HookHandler::Wildcard(s) => s.store(None),
      HookHandler::AsyncWildcard(s) => s.store(None),
      HookHandler::StreamWildcard(s) => s.store(None),
      HookHandler::Typed { .. } => {}
    }
    dispose_effect.then(|| self.disposable.get().and_then(Weak::upgrade).map(|entry| _ = Disposable { entry }.dispose_sync()));
  }
  fn check_eligible(&self, scope: &Scope) -> Result<(), SkipReason> {
    if !self.matches(scope) { Err(SkipReason::OutOfScope) } else { self.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed) }
  }
  fn meta(&self, event: &str) -> (u64, String, Option<String>, i32, u64, String, EventListenerKind, bool) {
    (self.id, event.to_owned(), self.label.as_deref().map(str::to_owned), self.priority, self.fiber_id, self.fiber_name.to_string(), self.handler.kind(), self.handler.wild_bits() != 0)
  }
  fn to_info(&self, fallback_name: &str, matches_scope: bool) -> ListenerInfo {
    let ev = match self.slot.get() {
      Some(HookSlot::Wildcard(wk, _)) => wk.as_str().to_owned(),
      _ => fallback_name.to_owned(),
    };
    let (id, _, label, priority, fiber_id, fiber_name, kind, wildcard) = self.meta("");
    let (global, once, remaining_calls, payload_type, output_type) =
      (self.global, self.once, self.capped.then(|| self.state.load(Ordering::Acquire)), self.payload_name.to_owned(), self.output_name.to_owned());
    ListenerInfo { id, event: ev, kind, priority, global, once, remaining_calls, fiber_id, fiber_name, label, matches_scope, wildcard, payload_type, output_type }
  }
  fn to_skipped(&self, event: &str, reason: SkipReason) -> SkippedListener {
    let (id, event, label, priority, fiber_id, fiber_name, kind, wildcard) = self.meta(event);
    SkippedListener { id, event, label, priority, fiber_id, fiber_name, kind, wildcard, reason }
  }
  fn to_trace(&self, event: &str, duration: Duration, stopped_propagation: bool, error: Option<String>) -> ListenerTrace {
    let (id, event, label, priority, fiber_id, fiber_name, kind, wildcard) = self.meta(event);
    ListenerTrace { id, event, label, priority, fiber_id, fiber_name, kind, wildcard, duration, stopped_propagation, error }
  }
  fn to_listener_event<'a>(&'a self, event: &'a str) -> ListenerEvent<'a> {
    let (id, label, priority, fiber_id, fiber_name, kind, wildcard) =
      (self.id, self.label.as_deref(), self.priority, self.fiber_id, self.fiber_name.as_ref(), self.handler.kind(), self.handler.wild_bits() != 0);
    ListenerEvent { id, event, label, priority, fiber_id, fiber_name, kind, wildcard }
  }
  fn claim_traced(self: &Arc<Self>, bus: &EventBus, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope) -> Result<(), SkipReason> {
    if !self.matches(scope) {
      return Err(SkipReason::OutOfScope);
    }
    if !self.capped {
      return self.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed);
    }
    let Ok(prev) = self.state.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)) else { return Err(SkipReason::AlreadyFiredOrDisposed) };
    if prev == 1 {
      bus.delta_live(self.handler.wild_bits(), false);
      once_list.push(Arc::clone(self));
    }
    Ok(())
  }
}

fn pack_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
  entries.iter().map(|h| if let HookHandler::Typed { typed, .. } = &h.handler { typed.downcast_ref::<T>().cloned() } else { None }).collect::<Option<Box<[_]>>>().map(|b| Box::new(b) as AnyBox)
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
struct CascadeState<L, O, R, F> {
  layers: Arc<[L]>,
  name: &'static str,
  run: R,
  inner: Mutex<Option<F>>,
  called: Result<AtomicU64, Box<[AtomicBool]>>,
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
  let dup = idx > 0
    && match &state.called {
      Ok(b) => {
        let m = 1u64 << (idx - 1);
        (b.fetch_or(m, Ordering::AcqRel) & m) != 0
      }
      Err(a) => a[idx - 1].swap(true, Ordering::AcqRel),
    };
  if dup {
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
  let inner_fn = Arc::try_unwrap(state).map_or_else(|s| lock(&s.inner).take(), |o| o.inner.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner));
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
  let called = if layers.len() <= 64 { Ok(AtomicU64::new(0)) } else { Err((0..layers.len()).map(|_| AtomicBool::new(false)).collect()) };
  cascade_step(Arc::new(CascadeState { layers, name, run, inner: Mutex::new(Some(inner)), called, _marker: std::marker::PhantomData }), 0)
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
  fn flatten(&self) -> Vec<Arc<HookEntry>> {
    match self {
      Self::Empty => Vec::new(),
      Self::One(_, e) => vec![Arc::clone(e)],
      Self::Multi(n, m) => {
        let mut v = Vec::with_capacity(*n);
        m.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e))));
        v
      }
    }
  }
  fn insert(&mut self, priority: i32, entry: Arc<HookEntry>, prepend: bool) {
    if matches!(self, Self::Empty) {
      *self = Self::One(priority, entry);
      return;
    }
    if matches!(self, Self::One(..))
      && let Self::One(p0, e0) = std::mem::take(self)
    {
      let mut m = BTreeMap::<i32, Chain<Arc<HookEntry>>>::new();
      let k0 = m.entry(p0).or_default().push_back(Arc::clone(&e0));
      e0.chain_key.store(k0.to_raw(), Ordering::Release);
      *self = Self::Multi(1, m);
    }
    if let Self::Multi(n, m) = self {
      let c = m.entry(priority).or_default();
      let e_ref = Arc::clone(&entry);
      let key = if prepend { c.push_front(entry) } else { c.push_back(entry) };
      e_ref.chain_key.store(key.to_raw(), Ordering::Release);
      *n += 1;
    }
  }
  fn remove(&mut self, priority: i32, entry: &HookEntry) -> Option<Arc<HookEntry>> {
    match self {
      Self::Empty => None,
      Self::One(p, e) if *p == priority && std::ptr::eq(e.as_ref(), entry) => match std::mem::take(self) {
        Self::One(_, e) => Some(e),
        _ => None,
      },
      Self::One(..) => None,
      Self::Multi(n, m) => {
        let key = Key::from_raw(entry.chain_key.swap(Key::NONE_RAW, Ordering::AcqRel))?;
        let c = m.get_mut(&priority)?;
        let r = c.remove(key)?;
        *n = n.saturating_sub(1);
        c.is_empty().then(|| m.remove(&priority));
        (*n == 0).then(|| *self = Self::Empty);
        Some(r)
      }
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
          for k in c.iter().filter(|(_, e)| pred(e)).map(|(k, _)| k).collect::<Vec<_>>() {
            if let Some(e) = c.remove(k) {
              e.chain_key.store(Key::NONE_RAW, Ordering::Release);
              out.push(e);
              *n = n.saturating_sub(1);
            }
          }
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
  has_capped: bool,
  sync_clean_epoch: AtomicU64,
  all_clean_epoch: AtomicU64,
  sync_wild: ArcSwap<WildCache>,
  all_wild: ArcSwap<WildCache>,
  entries: Arc<[Arc<HookEntry>]>,
  scopes: Box<[ScopeTag]>,
}
impl HookSnap {
  #[inline]
  fn load_wild_merged(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    let cur_epoch = if wildcards.has_any_for(sync_only) { wildcards.epoch_for(sync_only) } else { 0 };
    let (clean_ep, slot) = if sync_only { (&self.sync_clean_epoch, &self.sync_wild) } else { (&self.all_clean_epoch, &self.all_wild) };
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
        None => {
          clean_ep.store(cur_epoch, Ordering::Release);
          had_merged.then(|| slot.store(Arc::clone(&EMPTY_WILD_CACHE)));
        }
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
  let (sync_clean_epoch, all_clean_epoch, sync_wild, all_wild, entries) =
    (AtomicU64::new(0), AtomicU64::new(0), ArcSwap::new(Arc::clone(&EMPTY_WILD_CACHE)), ArcSwap::new(Arc::clone(&EMPTY_WILD_CACHE)), v.into());
  HookSnap { fast, dispose_epoch, all_unscoped, has_capped, sync_clean_epoch, all_clean_epoch, sync_wild, all_wild, entries, scopes }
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
  dirty: AtomicBool,
  state: Mutex<DirtyBuckets<K>>,
}
impl<K: Eq + Hash + Clone, S> BucketStore<K, S> {
  fn with_initial(initial: Arc<S>) -> Self {
    let state = Mutex::new(DirtyBuckets { buckets: SingleOrMap::Empty, dirty_keys: DirtyKeys::default(), snap_is_empty: true });
    Self { version: AtomicU64::new(0), snap: ArcSwap::new(Arc::clone(&initial)), empty: initial, dirty: AtomicBool::new(false), state }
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
    _ = if active { self.version.fetch_or(bit, Ordering::Release) } else { self.version.fetch_and(!bit, Ordering::Release) };
  }
  #[inline]
  fn load_snap_versioned(&self, mut build: impl FnMut(&mut DirtyBuckets<K>, Arc<S>) -> Arc<S>) -> (arc_swap::Guard<Arc<S>>, u64) {
    loop {
      if self.dirty.load(Ordering::Acquire) {
        self.flush_dirty(&mut build);
      }
      let (ver, g) = (self.version.load(Ordering::Acquire), self.snap.load());
      if self.version.load(Ordering::Acquire) == ver && !self.dirty.load(Ordering::Acquire) {
        return (g, ver);
      }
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
      let built = build(&mut st, self.snap.swap(Arc::clone(&self.empty)));
      st.snap_is_empty = Arc::ptr_eq(&built, &self.empty);
      let old = self.snap.swap(built);
      self.dirty.store(false, Ordering::Release);
      self.mark_clean_version();
      old
    };
    drop(old);
  }
  fn insert_with(&self, key: K, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>, mk_slot: impl FnOnce(&K) -> HookSlot) -> Option<usize> {
    let mut st = lock(&self.state);
    let bucket = st.buckets.entry_or_default(key.clone());
    bucket.1.insert(priority, Arc::clone(&entry), prepend);
    let warn_count = max_guard.and_then(|(max, gen_id)| {
      let n = bucket.1.len();
      (n > max && bucket.0 != gen_id).then(|| (bucket.0 = gen_id, n).1)
    });
    _ = (entry.slot.set(mk_slot(&key)), st.dirty_keys.insert(key, ()));
    self.dirty.store(true, Ordering::Release);
    self.mark_dirty_version();
    warn_count
  }
  fn invalidate_after_remove(&self, st: &mut DirtyBuckets<K>, prune: Option<impl FnOnce(&mut Arc<S>) -> bool>) -> Option<Arc<S>> {
    if st.buckets.is_empty() {
      st.dirty_keys.clear_keep_cap();
      let old = (!st.snap_is_empty).then(|| (st.snap_is_empty = true, self.snap.swap(Arc::clone(&self.empty))).1);
      self.dirty.store(false, Ordering::Release);
      self.mark_clean_version();
      return old;
    }
    self.dirty.store(true, Ordering::Release);
    self.mark_dirty_version();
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
      let mut st = lock(&self.state);
      let mut hit = false;
      for &(k, p, e) in items {
        if let Some(bp) = st.buckets.get_mut(k)
          && bp.1.remove(p, e).is_some()
        {
          let empty = bp.1.is_empty();
          let dk = st.buckets.get_key_value(k).map(|(dk, _)| dk.clone());
          if let Some(dk) = dk {
            _ = st.dirty_keys.insert(dk, ());
          }
          if empty {
            st.buckets.remove(k);
          }
          hit = true;
        }
      }
      (hit, hit.then(|| self.invalidate_after_remove(&mut st, prune)).flatten())
    };
    drop(old_snap);
    hit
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
        st.buckets.retain_kv_mut(|k, bp| {
          bp.1.remove_where(&mut pred, &mut removed).then(|| touched.push(k.clone()));
          !bp.1.is_empty()
        });
      }
      (!touched.is_empty())
        .then(|| {
          touched.iter().for_each(|k| _ = st.dirty_keys.insert(k.clone(), ()));
          self.invalidate_after_remove(&mut st, prune.map(|p| move |cur: &mut Arc<S>| p(cur, &touched)))
        })
        .flatten()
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
  fn load_snap(&self) -> arc_swap::Guard<Arc<ShardSnap>> {
    self.store.load_snap_versioned(|st, cur| self.apply_dirty(st, cur)).0
  }
  fn remove_items(&self, items: &[(&str, i32, &HookEntry)]) -> bool {
    self.store.remove_items(items, Some(|cur: &mut Arc<ShardSnap>| Self::prune_keys(cur, items.iter().map(|(n, _, _)| *n))))
  }
  fn remove_matching(&self, name: Option<&str>, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    self.store.remove_matching(name, pred, Some(|cur: &mut Arc<ShardSnap>, keys: &[&'static str]| Self::prune_keys(cur, keys.iter().copied())))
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
    type WildMatch<'b> = (usize, &'b str, &'b [Arc<HookEntry>]);
    let (mut first, mut multi): (Option<WildMatch<'a>>, Option<Vec<WildMatch<'a>>>) = (None, None);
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

#[repr(align(64))]
struct WildcardRegistry {
  sync_count: AtomicUsize,
  async_count: AtomicUsize,
  sync_epoch: AtomicU64,
  epoch: AtomicU64,
  sync_lock: Mutex<()>,
  async_lock: Mutex<()>,
  store: BucketStore<WildcardKey, WildcardIndex>,
}
impl Default for WildcardRegistry {
  fn default() -> Self {
    let (sync_count, async_count, sync_epoch, epoch) = (AtomicUsize::new(0), AtomicUsize::new(0), AtomicU64::new(0), AtomicU64::new(0));
    Self { sync_count, async_count, sync_epoch, epoch, sync_lock: Mutex::new(()), async_lock: Mutex::new(()), store: BucketStore::with_initial(Arc::clone(&EMPTY_WILD_INDEX)) }
  }
}
impl WildcardRegistry {
  fn has_any_for(&self, sync_only: bool) -> bool {
    self.sync_count.load(Ordering::Acquire) > 0 || (!sync_only && self.async_count.load(Ordering::Acquire) > 0)
  }
  fn epoch_for(&self, sync_only: bool) -> u64 {
    (if sync_only { &self.sync_epoch } else { &self.epoch }).load(Ordering::Acquire)
  }
  #[inline]
  fn load_index(&self) -> arc_swap::Guard<Arc<WildcardIndex>> {
    self.store.load_snap_versioned(Self::apply_dirty).0
  }
  fn bump_epochs(&self, has_sync: bool) {
    has_sync.then(|| self.sync_epoch.fetch_add(1, Ordering::Release));
    self.epoch.fetch_add(1, Ordering::Release);
  }
  fn insert(&self, wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    let is_sync = (entry.handler.wild_bits() & 1) != 0;
    let c = self.store.insert_with(wk, priority, entry, prepend, max_guard, |wk| HookSlot::Wildcard(wk.clone(), priority));
    self.bump_epochs(is_sync);
    c
  }
  fn remove_items(&self, items: &[(&WildcardKey, i32, &HookEntry)]) -> bool {
    self.store.remove_items(items, None::<fn(&mut Arc<WildcardIndex>) -> bool>) && {
      self.bump_epochs(items.iter().any(|(_, _, e)| (e.handler.wild_bits() & 1) != 0));
      true
    }
  }
  fn remove_matching(&self, key: Option<&WildcardKey>, pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    let removed = self.store.remove_matching(key, pred, None::<fn(&mut Arc<WildcardIndex>, &[WildcardKey]) -> bool>);
    (!removed.is_empty()).then(|| self.bump_epochs(removed.iter().any(|e| (e.handler.wild_bits() & 1) != 0)));
    removed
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
            let entries: Arc<[Arc<HookEntry>]> = bp.flatten().into();
            let vec = Arc::make_mut(slot.get_or_insert_with(|| Arc::new(Vec::with_capacity(1))));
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
              *slot = None;
            } else {
              Arc::make_mut(arc).swap_remove(pos);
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
  hasher: CachePadded<FastBuildHasher>,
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
    let (id, hasher, wildcards, live_hooks) = (NEXT_BUS_ID.fetch_add(1, Ordering::Relaxed), CachePadded(FastBuildHasher::default()), WildcardRegistry::default(), CachePadded(AtomicUsize::new(0)));
    let (max_listeners, max_listeners_gen, max_listeners_hook, listener_observer) = (AtomicUsize::new(0), AtomicU64::new(1), ArcSwapOption::empty(), ArcSwapOption::empty());
    let (observer_active, trace_active, trace_state, shards) = (AtomicBool::new(false), CachePadded(AtomicBool::new(false)), Mutex::default(), std::array::from_fn(|_| EventShard::new()));
    Self { id, hasher, wildcards, live_hooks, max_listeners, max_listeners_gen, max_listeners_hook, listener_observer, observer_active, trace_active, trace_state, shards }
  }
}
impl EventBus {
  fn is_traced(&self) -> bool {
    self.trace_active.load(Ordering::Acquire) || self.observer_active.load(Ordering::Acquire)
  }
  fn sync_trace_flag(&self, enabled: bool) {
    self.trace_active.store(enabled, Ordering::Release);
    self.shards.iter().for_each(|sh| sh.store.set_version_bit(TRACE_ACTIVE_BIT, enabled || self.observer_active.load(Ordering::Acquire)));
  }
  fn set_listener_observer(&self, hook: Option<Arc<ListenerObserverHook>>) {
    let (st, has_obs) = (lock(&self.trace_state), hook.is_some());
    self.listener_observer.store(hook);
    self.observer_active.store(has_obs, Ordering::Release);
    self.shards.iter().for_each(|sh| sh.store.set_version_bit(TRACE_ACTIVE_BIT, st.active() || has_obs));
  }
  fn set_tracing(&self, enabled: bool) {
    let mut st = lock(&self.trace_state);
    let was = st.active();
    st.manual_enabled = enabled;
    (was != st.active()).then(|| self.sync_trace_flag(st.active()));
  }
  #[inline(always)]
  fn shard_idx(&self, name_hash: u64) -> usize {
    let h = name_hash ^ self.hasher.0.0;
    ((h ^ (h >> 32)) as usize) & (EVENT_SHARDS - 1)
  }
  #[inline(always)]
  fn shard_hashed(&self, name_hash: u64) -> &EventShard {
    &self.shards[self.shard_idx(name_hash)]
  }
  fn has_any_for_hashed(&self, name_hash: u64, name: &str, scope: Option<&Scope>, sync_only: bool) -> bool {
    if self.live_hooks.load(Ordering::Acquire) == 0 {
      return false;
    }
    if let Some(wk) = Self::parse_wild_name(name) {
      return self.wildcards.has_any_for(sync_only) && self.wildcards.load_index().bucket(&wk).iter().any(|h| (!sync_only || (h.handler.wild_bits() & 1) != 0) && h.is_eligible(scope));
    }
    let shard = self.shard_hashed(name_hash);
    shard.load_snap().get(name).is_some_and(|snap| {
      if (scope.is_none() || snap.all_unscoped) && !snap.has_capped && shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch {
        !snap.entries.is_empty()
      } else {
        snap.entries.iter().any(|h| h.is_eligible(scope))
      }
    }) || (self.wildcards.has_any_for(sync_only) && {
      let mut hit = false;
      self.wildcards.load_index().visit_matching(name, |_, _, es| {
        hit = es.iter().any(|h| (!sync_only || (h.handler.wild_bits() & 1) != 0) && h.is_eligible(scope));
        hit
      });
      hit
    })
  }
  fn count_hashed(&self, name_hash: u64, name: &str, scope: Option<&Scope>) -> usize {
    let exact = || {
      let sh = self.shard_hashed(name_hash);
      sh.load_snap().get(name).map_or(0, |s| {
        if !s.has_capped && sh.dispose_epoch.load(Ordering::Acquire) == s.dispose_epoch && (scope.is_none() || s.all_unscoped) {
          s.entries.len()
        } else {
          s.entries.iter().filter(|h| h.is_eligible(scope)).count()
        }
      })
    };
    if !self.wildcards.has_any_for(false) {
      return exact();
    }
    let idx = self.wildcards.load_index();
    Self::parse_wild_name(name).map_or_else(
      || {
        let mut n = exact();
        idx.visit_matching(name, |_, _, es| {
          n += es.iter().filter(|h| h.is_eligible(scope)).count();
          false
        });
        n
      },
      |wk| idx.bucket(&wk).iter().filter(|h| h.is_eligible(scope)).count(),
    )
  }
  fn listeners(&self, name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
    let map = |es: &[Arc<HookEntry>]| {
      es.iter()
        .filter(|h| h.is_alive())
        .filter_map(|h| {
          let m = h.matches(scope);
          (!only_matching || m).then(|| h.to_info(name, m))
        })
        .collect()
    };
    match Self::parse_wild_name(name) {
      Some(wk) if self.wildcards.has_any_for(false) => map(self.wildcards.load_index().bucket(&wk)),
      Some(_) => Vec::new(),
      None => self.merged_entries_hashed(hash_str_const(name), name).map_or_else(Vec::new, |e| map(&e)),
    }
  }
  fn remove_entry(&self, entry: &HookEntry) {
    match entry.slot.get() {
      Some(HookSlot::Exact(nh, name, prio)) => _ = self.shard_hashed(*nh).remove_items(&[(name, *prio, entry)]),
      Some(HookSlot::Wildcard(wk, prio)) => _ = self.wildcards.remove_items(&[(wk, *prio, entry)]),
      None => {}
    }
  }
  fn parse_wild_name(name: &str) -> Option<WildcardKey> {
    name.contains('*').then(|| parse_wildcard_pattern(name).ok()).flatten()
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
  #[cold]
  #[inline(never)]
  fn push_err(errors: &mut Option<Box<ErrList>>, msg: String) {
    errors.get_or_insert_with(|| Box::new(Vec::new())).push(msg)
  }
  #[cold]
  #[inline(never)]
  #[allow(clippy::boxed_local)]
  fn push_boxed_err(errors: &mut Option<Box<ErrList>>, msg: Box<ErrMsg>) {
    Self::push_err(errors, *msg)
  }
  #[cold]
  #[inline(never)]
  fn agg_err_box(name: &str, err: ErrMsg) -> Box<AggregateError> {
    Box::new(AggregateError::new(name, vec![err]))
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
      _ = std::panic::catch_unwind(AssertUnwindSafe(|| hook(&warning)));
    } else {
      eprintln!("[cordis] max listeners ({max}) exceeded for event \"{}\" ({count} listeners, fiber #{} <{}>)", warning.event, warning.fiber_id, warning.fiber_name);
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
  #[cold]
  fn record_trace(&self, scope: &Scope, report: DispatchReport) {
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
      st.dispatches.push_back((scope.clone(), report));
    }
  }
  #[cold]
  fn record_skipped_trace(&self, event_hash: u64, event: &str, scope: &Scope, sync_only: bool) {
    let skipped = self
      .merged_entries_hashed(event_hash, event)
      .map(|es| es.iter().filter(|h| !(sync_only && h.handler.wild_bits() == 2)).filter_map(|h| h.check_eligible(scope).err().map(|r| h.to_skipped(event, r))).collect())
      .unwrap_or_default();
    self.record_trace(scope, DispatchReport { event: event.to_owned(), called: Vec::new(), skipped, stopped_by: None, total_duration: Duration::ZERO });
  }
  fn for_each_bucket(&self, mut f: impl FnMut(&str, &[Arc<HookEntry>])) {
    self.shards.iter().for_each(|sh| sh.load_snap().for_each(|k, s| f(k, &s.entries)));
    if self.wildcards.has_any_for(false) {
      let idx = self.wildcards.load_index();
      f("**", &idx.catch_all);
      f("*", &idx.single_any);
      idx.literal_tries.iter().chain([&idx.wild_trie]).flatten().flat_map(|v| v.iter()).for_each(|p| f(&p.4, &p.5));
    }
  }
  fn all_live_listeners(&self, called_ids: Option<&FastSet<u64>>, scope: &Scope, only_matching: bool, include_all_scopes: bool) -> Vec<ListenerInfo> {
    let mut groups: Vec<(String, Vec<ListenerInfo>)> = Vec::new();
    self.for_each_bucket(|name, entries| {
      let group: Vec<_> = entries
        .iter()
        .filter(|h| h.is_alive() && called_ids.is_none_or(|ids| !ids.contains(&h.id)))
        .filter_map(|h| {
          let m = h.matches(scope);
          ((!only_matching || m) && (include_all_scopes || m || scope.hears(&h.scope))).then(|| h.to_info(name, m))
        })
        .collect();
      (!group.is_empty()).then(|| groups.push((name.to_owned(), group)));
    });
    groups.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    groups.into_iter().flat_map(|(_, g)| g).collect()
  }
  fn build_trace_report(&self, start_seq: Option<u64>, scope: &Scope) -> EventTraceReport {
    let (dispatches, dropped_dispatches): (Vec<DispatchReport>, u64) = {
      let st = lock(&self.trace_state);
      let eff = start_seq.unwrap_or(st.manual_start_seq);
      let off = eff.saturating_sub(st.base_seq) as usize;
      (st.dispatches.iter().skip(off).filter(|(sc, _)| scope.hears(sc)).map(|(_, r)| r.clone()).collect(), st.base_seq.saturating_sub(eff))
    };
    let (mut called, mut skipped, mut orphaned_events, mut orphaned_seen, mut called_ids, mut total_duration) =
      (Vec::new(), Vec::new(), Vec::new(), FastSet::default(), FastSet::default(), Duration::ZERO);
    for d in &dispatches {
      total_duration += d.total_duration;
      (d.called.is_empty() && orphaned_seen.insert(d.event.clone())).then(|| orphaned_events.push(d.event.clone()));
      d.called.iter().for_each(|c| {
        called_ids.insert(c.id);
        called.push(c.clone());
      });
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
        (count.load(Ordering::Acquire) == 0).then(|| self.shards.iter().for_each(|sh| sh.store.set_version_bit(bit, true)));
        count.fetch_add(1, Ordering::AcqRel);
      } else if count.fetch_sub(1, Ordering::AcqRel) == 1 {
        self.shards.iter().for_each(|sh| sh.store.set_version_bit(bit, false));
      }
    }
  }
  #[inline(always)]
  fn delta_live(&self, wild_bits: u8, add: bool) {
    _ = if add { self.live_hooks.fetch_add(1, Ordering::AcqRel) } else { self.live_hooks.fetch_sub(1, Ordering::AcqRel) };
    ((wild_bits & 1) != 0).then(|| self.delta_wild_count(&self.wildcards.sync_count, &self.wildcards.sync_lock, WILD_ACTIVE_BIT, add));
    ((wild_bits & 2) != 0).then(|| self.delta_wild_count(&self.wildcards.async_count, &self.wildcards.async_lock, ASYNC_WILD_ACTIVE_BIT, add));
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
        shard.store.mark_dirty_version();
        _ = shard.remove_items(&[(name, *prio, entry)]);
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
    let mut rm_shard = |sh: &EventShard, key: Option<&str>| {
      let r = sh.remove_matching(key, pred);
      (!r.is_empty()).then(|| (sh.dispose_epoch.fetch_add(1, Ordering::SeqCst), removed.extend(r)));
    };
    match name {
      Some(n) => match Self::parse_wild_name(n) {
        Some(wk) if self.wildcards.has_any_for(false) => (removed = self.wildcards.remove_matching(Some(&wk), pred), had_wild = !removed.is_empty()).0,
        Some(_) => return 0,
        None => rm_shard(self.shard_hashed(hash_str_const(n)), Some(n)),
      },
      None => {
        self.shards.iter().for_each(|sh| rm_shard(sh, None));
        if self.wildcards.has_any_for(false) {
          let r = self.wildcards.remove_matching(None, pred);
          had_wild = !r.is_empty();
          removed.extend(r);
        }
      }
    }
    let count = removed.iter().filter(|h| h.state.swap(STATE_DEAD, Ordering::AcqRel) != STATE_DEAD).inspect(|h| (h.teardown(true), self.delta_live(h.handler.wild_bits(), false)).0).count();
    had_wild.then(|| self.wildcards.load_index());
    count
  }
  fn merged_entries_hashed(&self, name_hash: u64, name: &str) -> Option<Arc<[Arc<HookEntry>]>> {
    if let Some(snap) = self.shard_hashed(name_hash).load_snap().get(name).cloned() {
      return snap.load_wild_merged(name, &self.wildcards, false).or_else(|| (!snap.entries.is_empty()).then(|| Arc::clone(&snap.entries)));
    }
    let wild = if self.wildcards.has_any_for(false) { self.wildcards.load_index().matching_entries(name).into_owned() } else { Vec::new() };
    (!wild.is_empty()).then(|| Arc::from(wild))
  }
  fn event_names(&self, scope: Option<&Scope>) -> Vec<String> {
    let mut names = Vec::new();
    self.for_each_bucket(|name, entries| _ = entries.iter().any(|h| h.is_eligible(scope)).then(|| names.push(name.to_owned())));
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
        Some(HookSlot::Exact(nh, name, prio)) => by_shard.entry(self.shard_idx(*nh)).or_default().push((name, *prio, h)),
        Some(HookSlot::Wildcard(wk, prio)) => wild_items.push((wk, *prio, h.as_ref())),
        None => {}
      }
    }
    by_shard.into_iter().for_each(|(idx, items)| _ = self.shards[idx].remove_items(&items));
    (!wild_items.is_empty()).then(|| self.wildcards.remove_items(&wild_items));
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
  #[cold]
  #[inline(never)]
  fn check_entry_alive_cold(entry: &HookEntry) -> bool {
    entry.is_alive()
  }
  #[inline]
  #[allow(clippy::too_many_arguments)]
  fn run_fast_many<const SCOPED: bool, const STOPPABLE: bool, F, S>(
    name: &str, snap: &HookSnap, bus_disp_ep: &AtomicU64, scope: &Scope, fns: &[F], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let len = fns.len().min(snap.entries.len());
    let (entries, scopes, snap_disp_ep) = (&snap.entries[..len], &snap.scopes, snap.dispose_epoch);
    let target_scope = if SCOPED { scope.0.as_slice() } else { &[] };
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while next_i < len && (!STOPPABLE || !stopped(state)) {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let mut idx = start;
        for f in &fns[start..len] {
          let i = idx;
          idx += 1;
          next_i = idx;
          if (SCOPED && !scope_tag_matches(scopes[i], target_scope)) || (bus_disp_ep.load(Ordering::Relaxed) != snap_disp_ep && !Self::check_entry_alive_cold(&entries[i])) {
            skipped += 1;
            continue;
          }
          if let Some(err) = call(f, state) {
            Self::push_boxed_err(&mut errs, err);
          }
          if STOPPABLE && stopped(state) {
            break;
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut errs, CoreError::from_panic(p, name).to_string());
      }
    }
    errs.map_or(Ok(len - skipped), |errs| Err(Box::new(AggregateError::new(name, *errs))))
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
    self.emit_sync_miss::<E, A>((ver & WILD_ACTIVE_BIT) != 0, shard, arg, run_fast, run_entries, run_traced)
  }
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn emit_sync_miss<E: EventKey, A>(
    &self, has_wild: bool, shard: &EventShard, arg: &mut A, run_fast: impl FnOnce(&EventShard, &HookSnap, bool, &mut A) -> Option<Result<usize, Box<AggregateError>>>,
    run_entries: impl FnOnce(&[Arc<HookEntry>], &mut A) -> Result<usize, Box<AggregateError>>, run_traced: impl FnOnce(&mut A) -> Result<usize, Box<AggregateError>>,
  ) -> Result<usize, Box<AggregateError>> {
    if self.is_traced() {
      return run_traced(arg);
    }
    let (guard, ver) = shard.store.load_snap_versioned(|st, cur| shard.apply_dirty(st, cur));
    let wild_active = has_wild || (ver & WILD_ACTIVE_BIT) != 0 || self.wildcards.sync_count.load(Ordering::Acquire) != 0;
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
          if ((clean && snap.dispose_epoch != u64::MAX) || shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch)
            && let [f] = fast.as_ref()
          {
            return Some(match std::panic::catch_unwind(AssertUnwindSafe(|| f(payload))) {
              Ok(None) => Ok(1),
              Ok(Some(err)) => Err(Self::agg_err_box(E::NAME, *err)),
              Err(e) => Err(Self::agg_err_box(E::NAME, CoreError::from_panic(e, E::NAME).to_string())),
            });
          }
          return Some(Self::run_fast_many::<false, false, _, _>(E::NAME, snap, &shard.dispose_epoch, scope, fast, &mut (), |f, _| f(payload), |_| false));
        }
        Some(Self::run_fast_many::<true, false, _, _>(E::NAME, snap, &shard.dispose_epoch, scope, fast, &mut (), |f, _| f(payload), |_| false))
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
  fn emit_mut_sync<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, mut payload: &mut E::Payload) -> Result<bool, Box<AggregateError>> {
    self
      .emit_sync_core::<E, _>(
        &mut payload,
        |shard, snap, _, p| {
          let fast = snap.fast.as_ref()?.downcast_ref::<FastMutSync<E::Payload>>()?;
          let mut ctrl = EventControl::default();
          let res = if snap.all_unscoped {
            Self::run_fast_many::<false, true, _, _>(E::NAME, snap, &shard.dispose_epoch, scope, fast, &mut ctrl, |f, c| f(p, c), EventControl::is_propagation_stopped)
          } else {
            Self::run_fast_many::<true, true, _, _>(E::NAME, snap, &shard.dispose_epoch, scope, fast, &mut ctrl, |f, c| f(p, c), EventControl::is_propagation_stopped)
          };
          Some(res.map(|_| usize::from(ctrl.is_propagation_stopped())))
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
      let is_wild = (h.handler.wild_bits() & 1) != 0;
      let typed = (!is_wild).then(|| h.handler.downcast::<TypedAsyncMut<E::Payload>>(EventListenerKind::MutAsync, false)).flatten();
      if !is_wild && typed.is_none() {
        let err = mismatch_err::<E>(h, EventListenerKind::MutAsync, "output");
        if !TRACED {
          return (Err(err), None);
        }
        acc.record_mismatch::<TRACED>(h, err.to_string());
        (cur, out_err) = (None, Some(err));
        continue;
      }
      if let Err(r) = h.claim_traced(self, &mut guard.1, scope) {
        acc.skip::<TRACED>(h, r);
        continue;
      }
      let t = acc.enter::<TRACED>(h);
      let (stopped_now, step_err) = if let Some(f) = typed {
        let Some(p) = cur.take() else { continue };
        match await_poll_step(|cx| f(p, control, cx)).await {
          Ok((nc, nctrl)) => ((cur, control) = (Some(nc), nctrl), (control.is_propagation_stopped() && acc.stopped_by.is_none(), None)).1,
          Err(e) => (false, Some(e)),
        }
      } else {
        (false, cur.as_ref().and_then(|p| Self::dispatch_wild_or_err::<E>(h, p, EventListenerKind::Wildcard).err()))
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
    let res = match (cur, out_err) {
      (_, Some(err)) => Err(err),
      (Some(p), None) => Ok((p, control.is_propagation_stopped())),
      (None, None) => Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))),
    };
    (res, acc.finish())
  }
  #[inline]
  #[allow(clippy::too_many_arguments)]
  fn drive_fast_fut<'a, In: 'a, Out: 'a, Pend: 'a>(
    &'a self, name_hash: u64, name: &'static str, flag_mask: u64, input: In, mut on_empty: impl FnMut(Option<In>) -> Out + 'a,
    mut try_fast: impl FnMut(&mut TaskContext<'_>, &'a EventShard, &Arc<HookSnap>, &mut Option<In>) -> Option<Result<Out, Pend>> + 'a,
    mut poll_pend: impl FnMut(&mut Pend, &mut TaskContext<'_>) -> Poll<Out> + 'a, mut make_slow: impl FnMut(In) -> BoxFuture<'a, Out> + 'a,
  ) -> impl Future<Output = Out> + 'a {
    let mut st: FastFut<'a, In, Out, Pend> = FastFut::Start(Some(input));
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
          FastFut::Pending(pm) => return poll_pend(pm, cx),
          FastFut::Slow(f) => return f.as_mut().poll(cx),
        }
      }
    })
  }
  fn finish_traced_opt<R>(&self, scope: &Scope, (res, rep): (R, Option<DispatchReport>)) -> R {
    rep.into_iter().for_each(|r| self.record_trace(scope, r));
    res
  }
  #[cold]
  fn emit_mut_async_slow<'a, E: EventKey<Mode = MutAsyncMode>>(&'a self, scope: &'a Scope, payload: E::Payload) -> BoxFuture<'a, Result<(E::Payload, bool), CoreError>> {
    Box::pin(async move {
      let e = self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
      if self.is_traced() {
        self.finish_traced_opt(scope, self.run_mut_async_entries::<true, E>(e.as_deref(), scope, payload).await)
      } else {
        self.run_mut_async_entries::<false, E>(e.as_deref(), scope, payload).await.0
      }
    })
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments, clippy::type_complexity)]
  fn poll_fast_mut_async<'a, P: 'static>(
    cx: &mut TaskContext<'_>, shard: &'a EventShard, snap: &Arc<HookSnap>, slice: &FastMutAsync<P>, scope: &Scope, start_idx: usize, mut cur: P, mut control: EventControl,
  ) -> Result<Result<(P, bool), CoreError>, Box<MutPending<'a, P>>> {
    let (all_unscoped, scopes, target_scope, shard_ep, snap_ep, entries) = (snap.all_unscoped, &snap.scopes, scope.0.as_slice(), &shard.dispose_epoch, snap.dispose_epoch, &snap.entries);
    for (off, f) in slice[start_idx..].iter().enumerate() {
      if control.is_propagation_stopped() {
        break;
      }
      let i = start_idx + off;
      if (!all_unscoped && !scope_tag_matches(scopes[i], target_scope)) || (shard_ep.load(Ordering::Acquire) != snap_ep && !Self::check_entry_alive_cold(&entries[i])) {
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
  fn poll_mut_pending<'a, P: 'static>(pm: &mut MutPending<'a, P>, scope: &Scope, cx: &mut TaskContext<'_>) -> Poll<Result<(P, bool), CoreError>> {
    loop {
      let Poll::Ready(res) = pm.3.as_mut().poll(cx) else { return Poll::Pending };
      let (cur, ctrl) = match res {
        Ok(v) => v,
        Err(e) => return Poll::Ready(Err(e)),
      };
      if ctrl.is_propagation_stopped() {
        return Poll::Ready(Ok((cur, true)));
      }
      let Some(slice) = pm.1.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<P>>()) else { return Poll::Ready(Ok((cur, false))) };
      match Self::poll_fast_mut_async(cx, pm.0, &pm.1, slice, scope, pm.2, cur, ctrl) {
        Ok(done) => return Poll::Ready(done),
        Err(next) => *pm = *next,
      }
    }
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
        Some(Self::poll_fast_mut_async(cx, shard, snap, slice, scope, 0, inp.take()?, EventControl::default()))
      },
      |pm, cx| Self::poll_mut_pending(pm, scope, cx),
      |p| self.emit_mut_async_slow::<E>(scope, p),
    )
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments, clippy::type_complexity)]
  fn poll_fast_async_seq<'a, P: 'static>(
    cx: &mut TaskContext<'_>, name: &'static str, shard: &'a EventShard, snap: &Arc<HookSnap>, fast: &FastAsync<P>, scope: &Scope, start_idx: usize, payload: Arc<P>, mut errors: Option<Box<ErrList>>,
  ) -> Result<Result<(), AggregateError>, Box<SeqPending<'a, P>>> {
    let (all_unscoped, scopes, target_scope, shard_ep, snap_ep, entries) = (snap.all_unscoped, &snap.scopes, scope.0.as_slice(), &shard.dispose_epoch, snap.dispose_epoch, &snap.entries);
    let mk_pend = |next_idx, payload, fut, errors| Err(Box::new((shard, Arc::clone(snap), next_idx, payload, fut, errors)));
    match fast.as_ref() {
      [f0, f1] => {
        if start_idx == 0 && (all_unscoped || scope_tag_matches(scopes[0], target_scope)) && (snap_ep != u64::MAX || Self::check_entry_alive_cold(&entries[0])) {
          match f0(Arc::clone(&payload), cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
            PollStep::Pending(fut) => return mk_pend(1, Some(payload), fut, errors),
          }
        }
        if start_idx <= 1 && (all_unscoped || scope_tag_matches(scopes[1], target_scope)) && (shard_ep.load(Ordering::Acquire) == snap_ep || Self::check_entry_alive_cold(&entries[1])) {
          match f1(payload, cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
            PollStep::Pending(fut) => return mk_pend(2, None, fut, errors),
          }
        }
        Ok(errors.map_or(Ok(()), |e| Err(AggregateError::new(name, *e))))
      }
      fns => {
        let (len, mut payload) = (fns.len(), Some(payload));
        for i in start_idx..len {
          if (all_unscoped || scope_tag_matches(scopes[i], target_scope)) && (shard_ep.load(Ordering::Acquire) == snap_ep || Self::check_entry_alive_cold(&entries[i])) {
            let is_last = i + 1 == len;
            let Some(p) = (if is_last { payload.take() } else { payload.as_ref().map(Arc::clone) }) else { break };
            match fns[i](p, cx) {
              PollStep::Ready(Ok(())) => {}
              PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e.to_string()),
              PollStep::Pending(fut) => return mk_pend(i + 1, (!is_last).then(|| payload.take()).flatten(), fut, errors),
            }
          }
        }
        Ok(errors.map_or(Ok(()), |e| Err(AggregateError::new(name, *e))))
      }
    }
  }
  fn poll_seq_pending<'a, P: 'static>(pm: &mut SeqPending<'a, P>, name: &'static str, scope: &Scope, cx: &mut TaskContext<'_>) -> Poll<Result<(), AggregateError>> {
    loop {
      let Poll::Ready(res) = pm.4.as_mut().poll(cx) else { return Poll::Pending };
      if let Err(e) = res {
        Self::push_err(&mut pm.5, e.to_string());
      }
      let finish = |e: Option<Box<ErrList>>| Poll::Ready(e.map_or(Ok(()), |e| Err(AggregateError::new(name, *e))));
      let (Some(p), Some(fast)) = (pm.3.take(), pm.1.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<P>>())) else { return finish(pm.5.take()) };
      match Self::poll_fast_async_seq(cx, name, pm.0, &pm.1, fast, scope, pm.2, p, pm.5.take()) {
        Ok(done) => return Poll::Ready(done),
        Err(next) => *pm = *next,
      }
    }
  }
  #[inline(always)]
  fn emit_async_seq<'a, E: EventKey<Mode = AsyncMode>>(&'a self, scope: &'a Scope, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    self.drive_fast_fut(
      const { hash_str_const(E::NAME) },
      E::NAME,
      ALL_FLAG_BITS,
      payload,
      |_| Ok(()),
      move |cx, shard, snap, inp| {
        let fast = snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>()?;
        Some(Self::poll_fast_async_seq(cx, E::NAME, shard, snap, fast, scope, 0, inp.take()?, None))
      },
      move |pm, cx| Self::poll_seq_pending(pm, E::NAME, scope, cx),
      move |p| self.emit_async_slow::<E>(scope, p, 1),
    )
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
            (span.and_then(|s| s.finish(false, err.clone()).1), err)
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
  fn run_traced_sync<E: EventKey>(&self, expected: EventListenerKind, scope: &Scope, dispatch: impl FnMut(&HookEntry, &mut EventControl) -> Result<(), CoreError>) -> DispatchReport {
    let nh = const { hash_str_const(E::NAME) };
    let rep = if self.wildcards.sync_count.load(Ordering::Acquire) == 0 {
      let g = self.shard_hashed(nh).load_snap();
      self.run_sync_entries::<true, E>(g.get(E::NAME).map(|s| s.entries.as_ref()), expected, scope, dispatch).1
    } else {
      let e = self.merged_entries_hashed(nh, E::NAME);
      self.run_sync_entries::<true, E>(e.as_deref(), expected, scope, dispatch).1
    };
    rep.unwrap_or_else(|| DispatchReport::empty(E::NAME))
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
}
macro_rules! ctx_bus_fwd {
  ($($m:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) -> $ret:ty => $bus_fn:ident($($ca:expr),*);)+) => {
    $(pub fn $m$(<$($g)*>)?(&self $(, $a: $t)*) -> $ret { self.inner.root.events.$bus_fn($($ca),*) })+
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
    sync stream_any(options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => reg_stream_wildcard(WildcardKey::CatchAll, options);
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
  ctx_bus_fwd! {
    listener_priority(name: &str, handle: &Disposable) -> Option<i32> => listener_priority(name, handle);
    set_event_tracing(enabled: bool) -> () => set_tracing(enabled);
    set_event_listener_observer[O: EventListenerObserver](observer: O) -> () => set_listener_observer(Some(Arc::new(Box::new(observer))));
    clear_event_listener_observer() -> () => set_listener_observer(None);
  }
  pub fn trace_events(&self) -> EventTraceSession {
    self.inner.root.events.start_trace_session(self.inner.scope.clone())
  }
  pub fn event_trace_report(&self) -> EventTraceReport {
    self.inner.root.events.build_trace_report(None, &self.inner.scope)
  }
  ctx_bus_fwd! {
    field
    has_any_hooks() -> bool => live_hooks.load(Ordering::Acquire) > 0;
    is_event_tracing_enabled() -> bool => trace_active.load(Ordering::Acquire);
    max_listeners() -> usize => max_listeners.load(Ordering::Relaxed);
    has_event_listener_observer() -> bool => observer_active.load(Ordering::Acquire);
  }
  pub fn set_max_listeners_hook<F: Fn(&MaxListenersWarning) + Send + Sync + 'static>(&self, hook: F) {
    self.inner.root.events.max_listeners_hook.store(Some(Arc::new(Box::new(hook))));
  }
  pub fn clear_max_listeners_hook(&self) {
    self.inner.root.events.max_listeners_hook.store(None);
  }
  pub fn emitter(&self) -> EventEmitter {
    EventEmitter { ctx: self.clone() }
  }
  pub fn event_trace_limit(&self) -> usize {
    lock(&self.inner.root.events.trace_state).max_dispatches
  }
  pub fn set_event_trace_limit(&self, limit: usize) {
    let mut st = lock(&self.inner.root.events.trace_state);
    st.max_dispatches = limit;
    st.trim_to(limit);
  }
  pub fn clear_event_trace(&self) {
    let mut st = lock(&self.inner.root.events.trace_state);
    if st.sessions == 0 { st.reset_buf() } else { st.manual_start_seq = st.next_seq() }
  }
  pub fn set_max_listeners(&self, max: usize) {
    let b = &self.inner.root.events;
    (b.max_listeners.swap(max, Ordering::Relaxed) != max).then(|| b.max_listeners_gen.fetch_add(1, Ordering::Relaxed));
  }
  pub fn emit_traced<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> DispatchReport {
    self.record_if_tracing(self.inner.root.events.run_traced_sync::<E>(EventListenerKind::Sync, &self.inner.scope, |h, _| EventBus::dispatch_sync::<E>(h, payload)))
  }
  pub fn emit_mut_traced<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> DispatchReport {
    self.record_if_tracing(self.inner.root.events.run_traced_sync::<E>(EventListenerKind::MutSync, &self.inner.scope, |h, c| EventBus::dispatch_mut_sync::<E>(h, payload, c)))
  }
  pub fn stream_pattern(&self, pattern: impl AsRef<str>, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    self.reg_stream_wildcard(parse_wildcard_pattern(pattern.as_ref())?, options)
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
  pub fn wait_for<E: EventKey<Mode = SyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    wait_with(signal, |tx| self.once::<E, _>(move |p| Ok((_ = lock(&tx).take().map(|tx| tx.send(p.clone())), E::Output::default()).1), o))
  }
  pub fn wait_for_async<E: EventKey<Mode = AsyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>>
  where
    E::Output: Default,
  {
    wait_with(signal, |tx| self.once_async::<E, _, _>(move |p| ready(Ok((_ = lock(&tx).take().map(|tx| tx.send(p)), E::Output::default()).1)), o))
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
    EventStream::build(options, |tx, ev| self.on::<E, _>(move |p| Ok((tx.send_sync(p.clone()), E::Output::default()).1), ev))
  }
  pub fn stream_async<E: EventKey<Mode = AsyncMode>>(&self, options: EventStreamOptions) -> Result<EventStream<Arc<E::Payload>>, CoreError>
  where
    E::Output: Default,
  {
    EventStream::build(options, |tx, ev| self.on_async::<E, _, _>(move |p| tx.send_async(p).map(|r| r.map(|()| E::Output::default())), ev))
  }
  pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
    if self.inner.root.events.is_traced() { self.bail_inner::<true, E, R>(payload).0 } else { self.bail_inner::<false, E, R>(payload).0 }
  }
  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    if self.inner.root.events.is_traced() { self.bail_async_inner::<true, E, R>(payload).await.0 } else { self.bail_async_inner::<false, E, R>(payload).await.0 }
  }
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    if self.inner.root.events.is_traced() { self.cascade_async_traced::<E, F>(payload, inner).await.0 } else { self.cascade_async_inner::<false, E, F>(payload, inner).await.0 }
  }
  pub async fn cascade_async_traced<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> (Result<E::Output, CoreError>, DispatchReport) {
    let (res, report) = self.cascade_async_inner::<true, E, F>(payload, inner).await;
    (res, self.record_if_tracing(report.unwrap_or_else(|| DispatchReport::empty(E::NAME))))
  }
  pub async fn emit_mut_async_with<E: EventKey<Mode = MutAsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> {
    if self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, true) { self.emit_mut_async::<E>(make_payload()).await.map(Some) } else { Ok(None) }
  }
  pub async fn emit_async_with<E: EventKey<Mode = AsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> {
    if self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, false) { self.emit_async::<E>(Arc::new(make_payload())).await } else { Ok(()) }
  }
  pub async fn emit_async_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
    let b = &self.inner.root.events;
    if concurrency <= 1 { b.emit_async_seq::<E>(&self.inner.scope, payload).await } else { b.emit_async_slow::<E>(&self.inner.scope, payload, concurrency).await }
  }
  pub async fn emit_async_parallel_with<E: EventKey<Mode = AsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError> {
    if self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, false) { self.emit_async_parallel::<E>(Arc::new(make_payload()), concurrency).await } else { Ok(()) }
  }
  pub async fn emit_async_parallel_traced<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport {
    let b = &self.inner.root.events;
    let e = b.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
    self.record_if_tracing(b.run_async_entries::<true, E>(e.as_deref(), &self.inner.scope, payload, concurrency).await.1.unwrap_or_else(|| DispatchReport::empty(E::NAME)))
  }
  pub async fn emit_mut_async_traced<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> (Option<E::Payload>, DispatchReport) {
    let b = &self.inner.root.events;
    let e = b.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
    let (r, rep) = b.run_mut_async_entries::<true, E>(e.as_deref(), &self.inner.scope, payload).await;
    (r.ok().map(|(p, _)| p), self.record_if_tracing(rep.unwrap_or_else(|| DispatchReport::empty(E::NAME))))
  }
  fn lazy_emit_has_listeners(&self, name_hash: u64, name: &str, sync_only: bool) -> bool {
    let bus = &self.inner.root.events;
    let has = bus.has_any_for_hashed(name_hash, name, Some(&self.inner.scope), sync_only);
    (!has && bus.trace_active.load(Ordering::Acquire)).then(|| bus.record_skipped_trace(name_hash, name, &self.inner.scope, sync_only));
    has
  }
  fn record_if_tracing(&self, report: DispatchReport) -> DispatchReport {
    self.inner.root.events.trace_active.load(Ordering::Acquire).then(|| self.inner.root.events.record_trace(&self.inner.scope, report.clone()));
    report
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
  fn reg_typed<E: EventKey, T: Clone + Send + Sync + 'static>(
    &self, kind: EventListenerKind, typed: T, pack: bool, bail: Option<AnyBox>, o: EventOptions, once: bool,
  ) -> Result<Disposable, CoreError> {
    let handler = HookHandler::Typed { kind, typed: Box::new(typed), pack: if pack { pack_fast_slice::<T> } else { |_| None }, bail };
    self.register_entry(
      EffectLabel::Borrowed(E::NAME),
      Ok((const { hash_str_const(E::NAME) }, E::NAME)),
      TypeId::of::<E::Payload>(),
      type_name::<E::Payload>(),
      type_name::<E::Output>(),
      once,
      handler,
      o,
    )
  }
  fn reg_wild(&self, wk: WildcardKey, payload_name: &'static str, once: bool, handler: HookHandler, o: EventOptions) -> Result<Disposable, CoreError> {
    self.register_entry(wk.effect_label(), Err(wk), TypeId::of::<()>(), payload_name, "()", once, handler, o)
  }
  fn reg_sync_mut<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.reg_typed::<E, TypedMutSync<E::Payload>>(EventListenerKind::MutSync, Arc::new(move |p, c| Self::err_to_msg(l(p, c))), true, None, o, once)
  }
  fn reg_async_mut<
    E: EventKey<Mode = MutAsyncMode>,
    F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static,
  >(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.reg_typed::<E, TypedAsyncMut<E::Payload>>(EventListenerKind::MutAsync, Arc::new(move |p, c, cx| poll_async_map(E::NAME, cx, || l(p, c), std::convert::identity)), true, None, o, once)
  }
  fn reg_cascade<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.reg_typed::<E, TypedAsyncCascade<E::Payload, E::Output>>(
      EventListenerKind::Cascade,
      Arc::new(move |p, n| catch_sync(E::NAME, || Ok(l(p, n))).unwrap_or_else(|e| Box::pin(ready(Err(e))))),
      false,
      None,
      o,
      false,
    )
  }
  fn reg_wildcard<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> {
    self.reg_wild(wk, "WildcardEvent", once, HookHandler::Wildcard(ArcSwapOption::from_pointee(Box::new(move |ev: &WildcardEvent<'_>| catch_sync(ev.name, || l(ev))) as WildcardFn)), o)
  }
  fn reg_wildcard_async<F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, wk: WildcardKey, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.reg_wild(
      wk,
      "AsyncWildcardEvent",
      once,
      HookHandler::AsyncWildcard(ArcSwapOption::from_pointee(Box::new(move |ev: AsyncWildcardEvent| catch_async_call(ev.name, || l(ev))) as AsyncWildcardFn)),
      o,
    )
  }
  fn reg_stream_wildcard(&self, wk: WildcardKey, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    EventStream::build(options, |tx, ev| self.reg_wild(wk, "AsyncWildcardEvent", false, HookHandler::StreamWildcard(ArcSwapOption::from_pointee(tx)), ev))
  }
  pub fn report_error(&self, err: CoreError) {
    let (fiber, err) = (self.fiber(), err.with_fiber(&self.fiber().name()));
    let extra = if self.has_hooks_of::<ErrorEvent>() {
      let report = FiberErrorReport { fiber: fiber.clone(), error: err.clone() };
      match self.inner.root.events.emit_sync::<ErrorEvent>(&self.inner.scope, &report) {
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
  fn finish_bail<const TRACED: bool, E: EventKey, R>(&self, (res, rep): (Result<Option<R>, CoreError>, Option<DispatchReport>)) -> (Result<Option<R>, CoreError>, DispatchReport) {
    (res, if TRACED { self.record_if_tracing(rep.unwrap_or_else(|| DispatchReport::empty(E::NAME))) } else { DispatchReport::empty(E::NAME) })
  }
  fn bail_inner<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) {
    let bus = &self.inner.root.events;
    let out = bus.shard_hashed(const { hash_str_const(E::NAME) }).load_snap().get(E::NAME).map_or((Ok(None), None), |s| {
      let (mut acc, mut guard, mut out, mut prior_err) = (TraceAcc::new::<TRACED>(E::NAME, bus), OnceGuard(bus, Vec::new()), Ok(None), false);
      for h in s.entries.iter() {
        let Some((f, t)) = acc.bail_prepare::<TRACED, E, TypedSync<E::Payload, Option<R>>, R>(bus, h, &self.inner.scope, &mut guard.1, EventListenerKind::Sync, &mut out, &mut prior_err) else {
          if !TRACED && prior_err {
            return (out, None);
          }
          continue;
        };
        if let Some(early) = acc.bail_step::<TRACED, R>(h, t, catch_sync(E::NAME, || f(payload)), &mut out, &mut prior_err) {
          return (early, None);
        }
      }
      drop(guard);
      (out, acc.finish())
    });
    self.finish_bail::<TRACED, E, R>(out)
  }
  async fn bail_async_inner<const TRACED: bool, E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, payload: Arc<E::Payload>,
  ) -> (Result<Option<R>, CoreError>, DispatchReport) {
    let bus = &self.inner.root.events;
    let snap = bus.shard_hashed(const { hash_str_const(E::NAME) }).load_snap().get(E::NAME).cloned();
    let out = if let Some(s) = snap {
      let (mut acc, mut guard, mut out, mut prior_err) = (TraceAcc::new::<TRACED>(E::NAME, bus), OnceGuard(bus, Vec::new()), Ok(None), false);
      for h in s.entries.iter() {
        let Some((f, t)) = acc.bail_prepare::<TRACED, E, TypedAsync<E::Payload, Option<R>>, R>(bus, h, &self.inner.scope, &mut guard.1, EventListenerKind::Async, &mut out, &mut prior_err) else {
          if !TRACED && prior_err {
            return (out, DispatchReport::empty(E::NAME));
          }
          continue;
        };
        if let Some(early) = acc.bail_step::<TRACED, R>(h, t, f(Arc::clone(&payload)).await, &mut out, &mut prior_err) {
          return (early, DispatchReport::empty(E::NAME));
        }
      }
      drop(guard);
      (out, acc.finish())
    } else {
      (Ok(None), None)
    };
    self.finish_bail::<TRACED, E, R>(out)
  }
  async fn cascade_async_inner<const TRACED: bool, E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> (Result<E::Output, CoreError>, Option<DispatchReport>) {
    let (total_t, scope, bus, nh) = (TRACED.then(TraceTimer::now), &self.inner.scope, Arc::clone(&self.inner.root.events), const { hash_str_const(E::NAME) });
    let Some(snap) = bus.shard_hashed(nh).load_snap().get(E::NAME).cloned() else {
      let res = catch_async_res(E::NAME, inner).await;
      return (res, total_t.map(|t| DispatchReport { event: E::NAME.to_owned(), called: Vec::new(), skipped: Vec::new(), stopped_by: None, total_duration: t.elapsed() }));
    };
    let mut layers: Vec<TracedCascadeLayer<E::Payload, E::Output>> = Vec::with_capacity(snap.entries.len());
    for (idx, h) in snap.entries.iter().enumerate() {
      if h.check_eligible(scope).is_err() {
        if TRACED {
          layers.push((idx, Arc::clone(h), None));
        }
        continue;
      }
      let Some(f) = h.handler.downcast::<TypedAsyncCascade<E::Payload, E::Output>>(EventListenerKind::Cascade, false).cloned() else {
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
    let (fired_drop, bus_drop) = (Arc::clone(&fired), Arc::clone(&bus));
    let _cleanup = crate::utils::DropGuard(Some(move || {
      let to_clean = std::mem::take(&mut *lock(&fired_drop));
      if !to_clean.is_empty() {
        let _g = OnceGuard(&bus_drop, to_clean);
      }
    }));
    let trace_st = TRACED.then(|| {
      (
        Arc::new(Mutex::new((Vec::with_capacity(layers_arc.len()), Vec::new(), 0usize, None::<u64>, false))),
        bus.observer_active.load(Ordering::Acquire).then(|| bus.listener_observer.load_full()).flatten(),
      )
    });
    let (fired_cb, bus_cb, trace_cb) = (Arc::clone(&fired), Arc::clone(&bus), trace_st.clone());
    let fut = run_cascade(
      layers_arc,
      E::NAME,
      move |(idx, e, f_opt), make_next| {
        if let Some((st, _)) = &trace_cb {
          let mut s = lock(st);
          s.2 = s.2.max(*idx + 1);
        }
        let claimed = e.claim_traced(&bus_cb, &mut lock(&fired_cb), &scope_cb);
        match (claimed, f_opt) {
          (Ok(()), Some(f)) => {
            let raw_next = make_next();
            Some(match &trace_cb {
              None => f(Arc::clone(&payload), raw_next),
              Some((st, obs)) => {
                let next_called = Arc::new(AtomicBool::new(false));
                let nf = Arc::clone(&next_called);
                let tracked_next: AsyncNext<E::Output> = Arc::new(move || {
                  let (nf, rn) = (Arc::clone(&nf), Arc::clone(&raw_next));
                  Box::pin(async move {
                    nf.store(true, Ordering::Release);
                    rn().await
                  })
                });
                let slot_idx = {
                  let mut s = lock(st);
                  s.0.push((Arc::clone(e), None));
                  s.0.len() - 1
                };
                let (span, fut, e, st_fut) = (TraceSpan::start(obs, e, E::NAME), f(Arc::clone(&payload), tracked_next), Arc::clone(e), Arc::clone(st));
                Box::pin(async move {
                  let res = fut.await;
                  let stopped = !next_called.load(Ordering::Acquire) && res.is_ok();
                  let trace = span.finish(stopped, res.as_ref().err().map(ToString::to_string)).1;
                  let mut s = lock(&st_fut);
                  (stopped && s.3.is_none()).then(|| s.3 = Some(e.id));
                  s.4 |= res.is_err();
                  s.0[slot_idx].1 = trace;
                  res
                })
              }
            })
          }
          (res, _) => {
            if let Some((st, _)) = &trace_cb {
              lock(st).1.push(e.to_skipped(E::NAME, res.err().unwrap_or_else(|| e.check_eligible(&scope_cb).err().unwrap_or(SkipReason::OutOfScope))));
            }
            None
          }
        }
      },
      inner,
    );
    let res = AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME)));
    let rep = trace_st.zip(total_t).map(|((st, _), total_t)| {
      let mut s = lock(&st);
      let any_err = s.4 || res.is_err();
      layers_tail[s.2..]
        .iter()
        .for_each(|(_, e, _)| s.1.push(e.to_skipped(E::NAME, e.check_eligible(scope).err().unwrap_or(if any_err { SkipReason::PriorError } else { SkipReason::PropagationStopped }))));
      let panic_err = res.as_ref().err().map(ToString::to_string);
      let called = std::mem::take(&mut s.0).into_iter().map(|(e, tr)| tr.unwrap_or_else(|| e.to_trace(E::NAME, Duration::ZERO, false, panic_err.clone()))).collect();
      DispatchReport { event: E::NAME.to_owned(), called, skipped: std::mem::take(&mut s.1), stopped_by: s.3, total_duration: total_t.elapsed() }
    });
    (res, rep)
  }
  #[allow(clippy::too_many_arguments)]
  fn register_entry(
    &self, label: EffectLabel, target: Result<(u64, &'static str), WildcardKey>, payload_ty: TypeId, payload_name: &'static str, output_name: &'static str, once: bool, handler: HookHandler,
    options: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let effective_max = if once { Some(options.max_calls.map_or(1, |n| n.min(1))) } else { options.max_calls };
    if effective_max == Some(0) || options.signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      drop(handler);
      let disp = self.effect(|| Ok(EffectOutput::None), Some(&label))?;
      _ = disp.dispose_sync();
      return Ok(disp);
    }
    let (bus, fiber, priority, wild_bits) = (Arc::clone(&self.inner.root.events), self.fiber(), options.priority, handler.wild_bits());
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
      payload_ty,
      payload_name,
      output_name,
      handler,
    });
    bus.delta_live(wild_bits, true);
    let disp = fiber.attach_event_hook(self, Arc::clone(&bus), Arc::clone(&entry), label).inspect_err(|_| {
      (entry.state.swap(STATE_DEAD, Ordering::SeqCst) != STATE_DEAD).then(|| bus.delta_live(wild_bits, false));
    })?;
    let disp_weak = Arc::downgrade(&disp.entry);
    _ = entry.disposable.set(Weak::clone(&disp_weak));
    if let Some(sig) = options.signal {
      let sub = sig.on_abort_scoped(move || _ = disp_weak.upgrade().map(|entry| Disposable { entry }.dispose_sync()));
      _ = entry.abort_sub.set(Mutex::new(Some(sub)));
      (!entry.is_alive()).then(|| entry.abort_sub.get().map(|slot| lock(slot).take()));
    }
    if entry.is_alive() {
      let max = bus.max_listeners.load(Ordering::Relaxed);
      let max_guard = (max != 0).then(|| (max, bus.max_listeners_gen.load(Ordering::Relaxed)));
      match target {
        Ok((nh, name)) => {
          if let Some(c) = bus.shard_hashed(nh).store.insert_with(name, priority, Arc::clone(&entry), options.prepend, max_guard, |&k| HookSlot::Exact(nh, k, priority)) {
            bus.warn_max_listeners(name, c, max, fiber);
          }
        }
        Err(wk) => {
          let pat = max_guard.map(|_| wk.as_str().to_owned());
          if let Some((c, p)) = bus.wildcards.insert(wk, priority, Arc::clone(&entry), options.prepend, max_guard).zip(pat) {
            bus.warn_max_listeners(&p, c, max, fiber);
          }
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
  fn check_skip<const TRACED: bool>(&mut self, h: &HookEntry, scope: &Scope, override_skip: Option<SkipReason>) -> bool {
    if let Some(r) = override_skip.map(|o| h.check_eligible(scope).err().unwrap_or(o)).or_else(|| h.check_eligible(scope).err()) {
      self.skip::<TRACED>(h, r);
      false
    } else {
      true
    }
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
      if !TRACED || allow_async_wild {
        errors.push(msg);
      }
      return false;
    }
    if let Err(r) = h.claim_traced(bus, once_list, scope) {
      self.skip::<TRACED>(h, r);
      return false;
    }
    true
  }
  fn enter<const TRACED: bool>(&self, h: &Arc<HookEntry>) -> Option<TraceSpan> {
    TRACED.then(|| TraceSpan::start(&self.observer, h, self.event))
  }
  fn skip<const TRACED: bool>(&mut self, h: &HookEntry, reason: SkipReason) {
    TRACED.then(|| self.skipped.push(h.to_skipped(self.event, reason)));
  }
  fn finish(self) -> Option<DispatchReport> {
    self.total_t.map(|t| DispatchReport { event: self.event.to_owned(), called: self.called, skipped: self.skipped, stopped_by: self.stopped_by, total_duration: t.elapsed() })
  }
  fn exit<const TRACED: bool>(&mut self, h: &HookEntry, enter: Option<TraceSpan>, stopped: bool, err: Option<String>) {
    if TRACED {
      (stopped && self.stopped_by.is_none()).then(|| self.stopped_by = Some(h.id));
      self.called.push(enter.and_then(|s| s.finish(stopped, err.clone()).1).unwrap_or_else(|| h.to_trace(self.event, Duration::ZERO, stopped, err)));
    }
  }
  fn record_mismatch<const TRACED: bool>(&mut self, h: &HookEntry, err: String) {
    if TRACED {
      if let Some(obs) = &self.observer {
        let ev = h.to_listener_event(self.event);
        obs_call(obs, |o| o.on_enter(&ev));
        obs_call(obs, |o| o.on_exit(&ev, Duration::ZERO, false, Some(err.as_str())));
      }
      self.called.push(h.to_trace(self.event, Duration::ZERO, false, Some(err)));
    }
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
    if let Err(r) = h.claim_traced(bus, fired, scope) {
      self.skip::<TRACED>(h, r);
      return None;
    }
    Some((f, self.enter::<TRACED>(h)))
  }
  fn bail_step<const TRACED: bool, R>(
    &mut self, h: &HookEntry, t: Option<TraceSpan>, res: Result<Option<R>, CoreError>, out: &mut Result<Option<R>, CoreError>, prior_err: &mut bool,
  ) -> Option<Result<Option<R>, CoreError>> {
    if !TRACED {
      return (!matches!(res, Ok(None))).then_some(res);
    }
    match res {
      Ok(None) => self.exit::<TRACED>(h, t, false, None),
      Ok(Some(v)) => {
        self.exit::<TRACED>(h, t, true, None);
        *out = Ok(Some(v));
      }
      Err(err) => {
        self.exit::<TRACED>(h, t, false, Some(err.to_string()));
        (*out, *prior_err) = (Err(err), true);
      }
    }
    None
  }
}

use crate::{
  context::Context,
  fiber::{Disposable, EffectEntry, EffectOutput, Fiber, InternalDisposer},
  utils::{
    AbortSignal, AbortSubscription, AggregateError, AnyArc, CachePadded, CoreError, DirtyKeys, DropGuard, EffectLabel, FastBuildHasher, FastMap, FastSet, IdPath, SingleOrMap, catch_async_call,
    catch_async_res, catch_async_unit, catch_sync,
    chain::{Chain, Key},
    finish_agg, hash_str_const,
    lock::lock,
    wait_with,
  },
};
use arc_swap::{ArcSwap, ArcSwapOption};
use futures_util::{
  FutureExt, Stream, StreamExt,
  future::{BoxFuture, poll_fn, ready},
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
const EVENT_TLS_SLOTS: usize = 16;
const EVENT_TLS_PROMOTE_HITS: u8 = 2;
const MAX_WILD_ONLY_CACHE_ENTRIES: usize = 64;
const WILD_ACTIVE_BIT: u64 = 1 << 63;
const TRACE_ACTIVE_BIT: u64 = 1 << 62;
const FLAG_BITS: u64 = WILD_ACTIVE_BIT | TRACE_ACTIVE_BIT;
const VERSION_MASK: u64 = !FLAG_BITS;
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

enum EventTlsEntry {
  Empty,
  Exact(Weak<HookSnap>),
  Wild(Weak<WildCache>),
}
struct EventTlsSlot {
  bus_id: u64,
  shard_ver: u64,
  wild_epoch: u64,
  tid: TypeId,
  entry: EventTlsEntry,
}
impl EventTlsSlot {
  const fn empty() -> Self {
    Self { bus_id: 0, shard_ver: 0, wild_epoch: 0, tid: TypeId::of::<()>(), entry: EventTlsEntry::Empty }
  }
}
struct EventTls {
  slots: std::cell::RefCell<[EventTlsSlot; EVENT_TLS_SLOTS]>,
  hits: std::cell::Cell<[u8; EVENT_TLS_SLOTS]>,
  shard_idxs: std::cell::Cell<[u8; EVENT_TLS_SLOTS]>,
  purge_pending: std::cell::Cell<bool>,
}
impl EventTls {
  const fn new() -> Self {
    Self {
      slots: std::cell::RefCell::new([const { EventTlsSlot::empty() }; EVENT_TLS_SLOTS]),
      hits: std::cell::Cell::new([0; EVENT_TLS_SLOTS]),
      shard_idxs: std::cell::Cell::new([0; EVENT_TLS_SLOTS]),
      purge_pending: std::cell::Cell::new(false),
    }
  }
}
thread_local! {
  static EVENT_TLS_CACHE: EventTls = const { EventTls::new() };
}
#[inline]
const fn event_tls_idx(bus_id: u64, name_hash: u64) -> usize {
  ((bus_id ^ name_hash) as usize) & (EVENT_TLS_SLOTS - 1)
}
#[inline]
fn clear_event_tls_slot(bus_id: u64, name_hash: u64) {
  let idx = event_tls_idx(bus_id, name_hash);
  let _ = EVENT_TLS_CACHE.try_with(|tls| {
    if let Ok(mut slots) = tls.slots.try_borrow_mut() {
      if slots[idx].bus_id == bus_id {
        slots[idx] = EventTlsSlot::empty();
      }
    } else {
      tls.purge_pending.set(true);
    }
  });
}
#[inline]
fn clear_tls_slots(slots: &mut [EventTlsSlot; EVENT_TLS_SLOTS], bus_id: u64) {
  for slot in slots.iter_mut() {
    if slot.bus_id == bus_id {
      *slot = EventTlsSlot::empty();
    }
  }
}
fn clear_event_tls_bus(bus_id: u64) {
  let _ = EVENT_TLS_CACHE.try_with(|tls| {
    if let Ok(mut slots) = tls.slots.try_borrow_mut() {
      clear_tls_slots(&mut slots, bus_id);
    } else {
      tls.purge_pending.set(true);
    }
  });
}

struct ErrMsg(String);
struct ErrList(Vec<String>);

pub type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedSync<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedSyncEmit<P> = Arc<dyn Fn(&P) -> Option<Box<ErrMsg>> + Send + Sync>;
type TypedAsync<P, O> = Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedAsyncEmit<P> = Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
type TypedAsyncCascade<P, O> = Arc<dyn Fn(Arc<P>, AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedMutSync<P> = Arc<dyn Fn(&mut P, &mut EventControl) -> Option<Box<ErrMsg>> + Send + Sync>;
type TypedAsyncMut<P> = Arc<dyn Fn(P, EventControl) -> BoxFuture<'static, Result<(P, EventControl), CoreError>> + Send + Sync>;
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
  fn matches(self, target: &[u64]) -> bool {
    let d = self.depth as usize;
    d == 0 || (d <= target.len() && target[d - 1] == self.leaf)
  }
}

enum FastSlice<F> {
  One { entry: Arc<HookEntry>, f: F },
  Many { entries: Box<[Arc<HookEntry>]>, fns: Box<[F]> },
}
type FastSync<P> = FastSlice<TypedSyncEmit<P>>;
type FastBail<P, O> = FastSlice<TypedSync<P, O>>;
type FastMutSync<P> = FastSlice<TypedMutSync<P>>;
type FastAsync<P> = FastSlice<TypedAsyncEmit<P>>;
type FastMutAsync<P> = Arc<[(Arc<HookEntry>, TypedAsyncMut<P>)]>;
type FastCascade<P, O> = Arc<[(Arc<HookEntry>, TypedAsyncCascade<P, O>)]>;
type WildcardFn = Box<dyn Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync>;
type AsyncWildcardFn = Box<dyn Fn(AsyncWildcardEvent) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
type ErasedAsyncFn = fn(&(dyn Any + Send + Sync), AnyArc) -> BoxFuture<'static, Result<(), CoreError>>;
type PackFastFn = fn(&[Arc<HookEntry>]) -> Option<AnyArc>;

#[derive(Clone, Copy)]
struct TraceTimer(#[cfg(not(target_arch = "wasm32"))] std::time::Instant);
impl TraceTimer {
  #[inline]
  fn start() -> Self {
    Self(
      #[cfg(not(target_arch = "wasm32"))]
      std::time::Instant::now(),
    )
  }
  #[inline]
  fn elapsed(&self) -> Duration {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.0.elapsed()
    }
    #[cfg(target_arch = "wasm32")]
    {
      Duration::ZERO
    }
  }
  #[inline]
  fn duration_since(self, earlier: Self) -> Duration {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.0.saturating_duration_since(earlier.0)
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = earlier;
      Duration::ZERO
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(super) struct Scope(IdPath);
impl Scope {
  pub(super) fn root() -> Self {
    Self::default()
  }
  #[inline]
  fn is_root(&self) -> bool {
    self.0.is_empty()
  }
  pub(super) fn child(&self) -> Self {
    Self(self.0.push(NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed)))
  }
  #[inline]
  fn hears(&self, target: &Self) -> bool {
    let a = self.0.as_slice();
    if a.is_empty() {
      return true;
    }
    let b = target.0.as_slice();
    a.len() <= b.len() && b[a.len() - 1] == a[a.len() - 1]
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
  #[inline]
  pub fn stop_propagation(&mut self) {
    self.stopped = true;
  }
  #[inline]
  pub fn is_propagation_stopped(&self) -> bool {
    self.stopped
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
  ($($ctor:ident / $setter:ident ($field:ident : $ty:ty => $val:expr);)+) => {
    $(
      pub fn $ctor($field: $ty) -> Self {
        Self::default().$setter($field)
      }
      pub fn $setter(mut self, $field: $ty) -> Self {
        self.$field = $val;
        self
      }
    )+
  };
}
impl EventOptions {
  pub fn prepend() -> Self {
    Self::default().with_prepend(true)
  }
  pub fn global() -> Self {
    Self::default().with_global(true)
  }
  pub fn with_prepend(mut self, prepend: bool) -> Self {
    self.prepend = prepend;
    self
  }
  pub fn with_global(mut self, global: bool) -> Self {
    self.global = global;
    self
  }
  event_options_builders! {
    priority / with_priority (priority: i32 => priority);
    max_calls / with_max_calls (max_calls: usize => Some(max_calls));
    signal / with_signal (signal: AbortSignal => Some(signal));
  }
  pub fn times(times: usize) -> Self {
    Self::max_calls(times)
  }
  pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
    self.label = Some(label.into());
    self
  }
  pub fn with_times(self, times: usize) -> Self {
    self.with_max_calls(times)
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
impl EventStreamOptions {
  pub fn with_capacity(mut self, capacity: usize) -> Self {
    self.capacity = capacity;
    self
  }
  pub fn with_overflow(mut self, overflow: OverflowPolicy) -> Self {
    self.overflow = overflow;
    self
  }
  pub fn with_event_options(mut self, event: EventOptions) -> Self {
    self.event = event;
    self
  }
  pub fn with_priority(mut self, priority: i32) -> Self {
    self.event = self.event.with_priority(priority);
    self
  }
  pub fn with_global(mut self, global: bool) -> Self {
    self.event = self.event.with_global(global);
    self
  }
  pub fn with_prepend(mut self, prepend: bool) -> Self {
    self.event = self.event.with_prepend(prepend);
    self
  }
  pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
    self.event = self.event.with_label(label);
    self
  }
  pub fn with_max_calls(mut self, max_calls: usize) -> Self {
    self.event = self.event.with_max_calls(max_calls);
    self
  }
  pub fn with_signal(mut self, signal: AbortSignal) -> Self {
    self.event = self.event.with_signal(signal);
    self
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
  fn push(&self, item: T) {
    let waker = {
      let mut st = lock(&self.state);
      if st.closed {
        return;
      }
      if st.buf.len() >= self.cap {
        st.buf.pop_front();
        self.dropped.fetch_add(1, Ordering::Relaxed);
      }
      st.buf.push_back(item);
      st.waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }
  fn close(&self) {
    let waker = {
      let mut st = lock(&self.state);
      st.closed = true;
      st.waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }
  fn poll_pop(&self, cx: &mut TaskContext<'_>) -> Poll<Option<T>> {
    let mut st = lock(&self.state);
    if let Some(item) = st.buf.pop_front() {
      return Poll::Ready(Some(item));
    }
    if st.closed {
      return Poll::Ready(None);
    }
    st.waker = Some(cx.waker().clone());
    Poll::Pending
  }
}

enum StreamTx<T> {
  DropNewest { tx: tokio::sync::mpsc::Sender<T>, dropped: Arc<AtomicU64> },
  BlockAsync { tx: tokio::sync::mpsc::Sender<T>, dropped: Arc<AtomicU64> },
  DropOldest { ring: Arc<RingQueue<T>>, _close: DropGuard<Box<dyn FnOnce() + Send + Sync>> },
}
impl<T: Send + 'static> StreamTx<T> {
  fn send_sync(&self, item: T) {
    match self {
      Self::DropNewest { tx, dropped } | Self::BlockAsync { tx, dropped } => {
        if let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) = tx.try_send(item) {
          dropped.fetch_add(1, Ordering::Relaxed);
        }
      }
      Self::DropOldest { ring, .. } => ring.push(item),
    }
  }
  fn send_async(&self, item: T) -> BoxFuture<'static, Result<(), CoreError>> {
    match self {
      Self::BlockAsync { tx, .. } => {
        let tx = tx.clone();
        Box::pin(async move {
          let _ = tx.send(item).await;
          Ok(())
        })
      }
      _ => {
        self.send_sync(item);
        Box::pin(ready(Ok(())))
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
  fn channel(capacity: usize, overflow: OverflowPolicy) -> (StreamTx<T>, StreamRx<T>, Arc<AtomicU64>) {
    let cap = capacity.max(1);
    let dropped = Arc::new(AtomicU64::new(0));
    match overflow {
      OverflowPolicy::DropNewest => {
        let (tx, rx) = tokio::sync::mpsc::channel(cap);
        (StreamTx::DropNewest { tx, dropped: Arc::clone(&dropped) }, StreamRx::Mpsc(rx), dropped)
      }
      OverflowPolicy::BlockAsync => {
        let (tx, rx) = tokio::sync::mpsc::channel(cap);
        (StreamTx::BlockAsync { tx, dropped: Arc::clone(&dropped) }, StreamRx::Mpsc(rx), dropped)
      }
      OverflowPolicy::DropOldest => {
        let ring = RingQueue::new(cap, Arc::clone(&dropped));
        let close_ring = Arc::clone(&ring);
        let close_fn: Box<dyn FnOnce() + Send + Sync> = Box::new(move || close_ring.close());
        (StreamTx::DropOldest { ring: Arc::clone(&ring), _close: DropGuard(Some(close_fn)) }, StreamRx::Ring(ring), dropped)
      }
    }
  }
  #[inline]
  pub fn dropped_count(&self) -> u64 {
    self.dropped.load(Ordering::Relaxed)
  }
  pub fn close(&mut self) {
    if let Some(d) = self.disposable.take() {
      let _ = d.dispose_sync();
    }
    match &mut self.rx {
      StreamRx::Mpsc(rx) => rx.close(),
      StreamRx::Ring(ring) => ring.close(),
    }
  }
}
impl<T> Stream for EventStream<T> {
  type Item = T;
  fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    match &mut self.rx {
      StreamRx::Mpsc(rx) => rx.poll_recv(cx),
      StreamRx::Ring(ring) => ring.poll_pop(cx),
    }
  }
}
impl<T> Drop for EventStream<T> {
  fn drop(&mut self) {
    if let Some(d) = self.disposable.take() {
      let _ = d.dispose_sync();
    }
    if let StreamRx::Ring(ring) = &self.rx {
      ring.close();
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
  fn as_str(self) -> &'static str {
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
  pub fiber_id: u64,
  pub fiber_name: String,
  pub label: Option<String>,
  pub matches_scope: bool,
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
  #[inline]
  pub fn is_propagation_stopped(&self) -> bool {
    self.stopped_by.is_some()
  }
  #[inline]
  pub fn has_errors(&self) -> bool {
    self.called.iter().any(|t| t.error.is_some())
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
}
impl EventTraceReport {
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.dispatches.is_empty()
  }
  #[inline]
  pub fn dispatch_count(&self) -> usize {
    self.dispatches.len()
  }
  #[inline]
  pub fn has_errors(&self) -> bool {
    self.dispatches.iter().any(DispatchReport::has_errors)
  }
  #[inline]
  pub fn has_orphaned_events(&self) -> bool {
    !self.orphaned_events.is_empty()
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
    self.start_seq.store(st.base_seq + st.dispatches.len() as u64, Ordering::Release);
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
  dispatches: VecDeque<DispatchReport>,
}
impl Default for TracerState {
  fn default() -> Self {
    Self { manual_enabled: false, sessions: 0, base_seq: 0, manual_start_seq: 0, max_dispatches: DEFAULT_MAX_TRACE_DISPATCHES, dispatches: VecDeque::new() }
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

macro_rules! ev_sub_method {
  (ctx $name:ident $def:ident [$($g:tt)*] ($($a:ident : $t:ty),*) => $m:ident $(::<$($tg:ty),*>)? ($($ca:expr),*)) => {
    pub fn $name<$($g)*>(&self, $($a: $t,)* o: EventOptions) -> Result<Disposable, CoreError> { self.$m$(::<$($tg),*>)?($($ca,)* o) }
    pub fn $def<$($g)*>(&self, $($a: $t),*) -> Result<Disposable, CoreError> { self.$m$(::<$($tg),*>)?($($ca,)* EventOptions::default()) }
  };
  (reg $name:ident $def:ident [$($g:tt)*] ($($a:ident : $t:ty),*) => $m:ident $(::<$($tg:ty),*>)? ($($ca:expr),*)) => {
    pub fn $name<$($g)*>(&mut self, $($a: $t,)* o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.$m$(::<$($tg),*>)?($($ca,)* o)) }
    pub fn $def<$($g)*>(&mut self, $($a: $t),*) -> Result<&mut Self, CoreError> { self.push(self.ctx.$m$(::<$($tg),*>)?($($ca,)* EventOptions::default())) }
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
}
impl<'a> EventSubscriptions<'a> {
  fn new(ctx: &'a Context) -> Self {
    Self { ctx, handles: Vec::new() }
  }
  fn into_handles(mut self) -> Vec<Disposable> {
    std::mem::take(&mut self.handles)
  }
  fn push(&mut self, res: Result<Disposable, CoreError>) -> Result<&mut Self, CoreError> {
    self.handles.push(res?);
    Ok(self)
  }
  pub fn add(&mut self, handle: Disposable) -> &mut Self {
    self.handles.push(handle);
    self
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
  for &b in pattern.as_bytes() {
    if matches!(b, b'.' | b'/' | b':') {
      match delim {
        None => delim = Some(b),
        Some(prev) if prev != b => return Err(invalid()),
        Some(_) => {}
      }
    }
  }
  let Some(d) = delim else {
    return Err(invalid());
  };
  let ch = d as char;
  if let Some(pos) = pattern.as_bytes().iter().position(|&b| b == d)
    && !pattern.as_bytes()[pos + 1..].contains(&d)
  {
    let (a, b) = (&pattern[..pos], &pattern[pos + 1..]);
    if !a.is_empty() && !b.is_empty() && !a.contains('*') && (b == "*" || b == "**") {
      let segs: Arc<[WildcardSeg]> = Arc::from([WildcardSeg::Literal(Arc::from(a)), if b == "*" { WildcardSeg::Single } else { WildcardSeg::Multi }]);
      return Ok(WildcardKey::Delimited { delim: d, segments: segs, pattern: Arc::from(pattern) });
    }
  }
  let mut segments = Vec::new();
  let mut has_wild = false;
  let mut multi_count = 0usize;
  let mut collapsed = false;
  for raw in pattern.split(ch) {
    if raw.is_empty() {
      return Err(invalid());
    }
    if raw == "*" {
      has_wild = true;
      segments.push(WildcardSeg::Single);
    } else if raw == "**" {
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
    } else if raw.contains('*') {
      return Err(invalid());
    } else {
      segments.push(WildcardSeg::Literal(Arc::from(raw)));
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
    let mut s = String::with_capacity(pattern.len());
    for (i, seg) in segments.iter().enumerate() {
      if i > 0 {
        s.push(ch);
      }
      match seg {
        WildcardSeg::Literal(lit) => s.push_str(lit),
        WildcardSeg::Single => s.push('*'),
        WildcardSeg::Multi => s.push_str("**"),
      }
    }
    Arc::from(s)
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
}

enum HookHandler {
  Sync { typed: Box<dyn Any + Send + Sync>, pack: PackFastFn, bail: Option<Box<dyn Any + Send + Sync>>, pack_bail: Option<PackFastFn> },
  Async { emit: ErasedAsyncFn, typed: Box<dyn Any + Send + Sync>, pack: PackFastFn, bail: Option<Box<dyn Any + Send + Sync>> },
  Cascade { typed: Box<dyn Any + Send + Sync>, pack: PackFastFn },
  SyncMut { typed: Box<dyn Any + Send + Sync>, pack: PackFastFn },
  AsyncMut { typed: Box<dyn Any + Send + Sync>, pack: PackFastFn },
  Wildcard(ArcSwapOption<WildcardFn>),
  AsyncWildcard(ArcSwapOption<AsyncWildcardFn>),
}
impl HookHandler {
  fn clear_wildcard(&self) {
    match self {
      Self::Wildcard(slot) => slot.store(None),
      Self::AsyncWildcard(slot) => slot.store(None),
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
      Self::AsyncWildcard(_) => EventListenerKind::AsyncWildcard,
    }
  }
  #[inline]
  fn is_wildcard(&self) -> bool {
    matches!(self, Self::Wildcard(_) | Self::AsyncWildcard(_))
  }
  #[inline]
  fn is_sync_wildcard(&self) -> bool {
    matches!(self, Self::Wildcard(_))
  }
  #[inline]
  fn is_async_wildcard(&self) -> bool {
    matches!(self, Self::AsyncWildcard(_))
  }
  #[inline]
  fn wildcard_kind(&self) -> WildcardKind {
    match self {
      Self::Wildcard(_) => WildcardKind::Sync,
      Self::AsyncWildcard(_) => WildcardKind::Async,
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
  #[inline]
  fn chain_key(&self) -> Option<Key> {
    Key::from_u64(self.chain_key.load(Ordering::Acquire))
  }
  #[inline]
  fn set_chain_key(&self, key: Option<Key>) {
    self.chain_key.store(key.map_or(Key::NONE_RAW, Key::to_u64), Ordering::Release);
  }
  #[inline]
  fn clear_abort_sub(&self) {
    if let Some(slot) = self.abort_sub.get() {
      lock(slot).take();
    }
  }
  #[inline]
  fn matches(&self, scope: &Scope) -> bool {
    self.global || self.scope.hears(scope)
  }
  #[inline]
  fn is_wildcard(&self) -> bool {
    self.handler.is_wildcard()
  }
  #[inline]
  fn is_sync_wildcard(&self) -> bool {
    self.handler.is_sync_wildcard()
  }
  #[inline]
  fn is_async_wildcard(&self) -> bool {
    self.handler.is_async_wildcard()
  }
  #[inline]
  fn wildcard_kind(&self) -> WildcardKind {
    self.handler.wildcard_kind()
  }
  #[inline]
  fn is_alive(&self) -> bool {
    self.state.load(Ordering::Acquire) != STATE_DEAD
  }
  #[inline]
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
        bus.dec_live(self.wildcard_kind());
        once_list.push(Arc::clone(self));
      }
      Ok(())
    } else if self.is_alive() {
      Ok(())
    } else {
      Err(SkipReason::AlreadyFiredOrDisposed)
    }
  }
  fn to_info(&self, fallback_name: &str, matches_scope: bool) -> ListenerInfo {
    let event = match self.slot.get() {
      Some(HookSlot::Wildcard(wk, _)) => wk.pattern(),
      _ => fallback_name.to_owned(),
    };
    ListenerInfo {
      id: self.id,
      event,
      kind: self.handler.kind(),
      priority: self.priority,
      global: self.global,
      once: self.once,
      fiber_id: self.fiber_id,
      fiber_name: self.fiber_name.as_ref().to_owned(),
      label: self.label.as_deref().map(ToOwned::to_owned),
      matches_scope,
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
}

fn pack_fast_vec<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&(dyn Any + Send + Sync)>) -> Option<AnyArc> {
  let packed: Vec<(Arc<HookEntry>, T)> = entries.iter().map(|h| get(&h.handler)?.downcast_ref::<T>().map(|f| (Arc::clone(h), f.clone()))).collect::<Option<_>>()?;
  let slice: Arc<[(Arc<HookEntry>, T)]> = Arc::from(packed);
  Some(Arc::new(slice))
}
fn pack_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&(dyn Any + Send + Sync)>) -> Option<AnyArc> {
  if entries.len() == 1 {
    let e = &entries[0];
    let f = get(&e.handler)?.downcast_ref::<T>()?.clone();
    return Some(Arc::new(FastSlice::One { entry: Arc::clone(e), f }));
  }
  let mut hs = Vec::with_capacity(entries.len());
  let mut fns = Vec::with_capacity(entries.len());
  for h in entries {
    let f = get(&h.handler)?.downcast_ref::<T>()?.clone();
    hs.push(Arc::clone(h));
    fns.push(f);
  }
  Some(Arc::new(FastSlice::Many { entries: hs.into_boxed_slice(), fns: fns.into_boxed_slice() }))
}
macro_rules! pack_fast_fn {
  ($name:ident [$($g:ident),+] => $helper:ident::<$ty:ty> ($pat:pat => $out:expr)) => {
    fn $name<$($g: Send + Sync + 'static),+>(entries: &[Arc<HookEntry>]) -> Option<AnyArc> {
      $helper::<$ty>(entries, |h| match h { $pat => $out, _ => None })
    }
  };
}
pack_fast_fn!(pack_fast_sync [P] => pack_fast_slice::<TypedSyncEmit<P>>(HookHandler::Sync { typed, .. } => Some(typed.as_ref())));
pack_fast_fn!(pack_fast_bail [P, O] => pack_fast_slice::<TypedSync<P, O>>(HookHandler::Sync { bail: Some(b), .. } => Some(b.as_ref())));
pack_fast_fn!(pack_fast_mut_sync [P] => pack_fast_slice::<TypedMutSync<P>>(HookHandler::SyncMut { typed, .. } => Some(typed.as_ref())));
pack_fast_fn!(pack_fast_async [P] => pack_fast_slice::<TypedAsyncEmit<P>>(HookHandler::Async { typed, .. } => Some(typed.as_ref())));
pack_fast_fn!(pack_fast_mut_async [P] => pack_fast_vec::<TypedAsyncMut<P>>(HookHandler::AsyncMut { typed, .. } => Some(typed.as_ref())));
pack_fast_fn!(pack_fast_cascade [P, O] => pack_fast_vec::<TypedAsyncCascade<P, O>>(HookHandler::Cascade { typed, .. } => Some(typed.as_ref())));
fn erased_async_dispatch<E: EventKey<Mode = AsyncMode>>(typed: &(dyn Any + Send + Sync), p: AnyArc) -> BoxFuture<'static, Result<(), CoreError>> {
  match (typed.downcast_ref::<TypedAsyncEmit<E::Payload>>(), p.downcast::<E::Payload>()) {
    (Some(f), Ok(p)) => f(p),
    _ => Box::pin(ready(Err(payload_mismatch::<E>()))),
  }
}

fn payload_mismatch<E: EventKey>() -> CoreError {
  CoreError::custom(format!("event \"{}\" payload type mismatch", E::NAME))
}
fn mismatch_err<E: EventKey>(h: &HookEntry, expected: EventListenerKind, role: &str) -> CoreError {
  let actual = h.handler.kind();
  if actual != expected {
    CoreError::custom(format!("event \"{}\" has incompatible {} listener", E::NAME, actual.as_str()))
  } else if h.payload_ty != TypeId::of::<E::Payload>() {
    CoreError::custom(format!("event \"{}\" payload type mismatch: expected {}", E::NAME, h.payload_name))
  } else {
    CoreError::custom(format!("event \"{}\" {role} type mismatch: expected {} (got {})", E::NAME, type_name::<E::Output>(), h.output_name))
  }
}
fn merge_by_priority(exact: &[Arc<HookEntry>], wild: &[Arc<HookEntry>]) -> Vec<Arc<HookEntry>> {
  let (mut merged, mut i, mut j) = (Vec::with_capacity(exact.len() + wild.len()), 0, 0);
  while i < exact.len() && j < wild.len() {
    if exact[i].priority <= wild[j].priority {
      merged.push(Arc::clone(&exact[i]));
      i += 1;
    } else {
      merged.push(Arc::clone(&wild[j]));
      j += 1;
    }
  }
  merged.extend(exact[i..].iter().cloned());
  merged.extend(wild[j..].iter().cloned());
  merged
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
      Self::Inline(bits) => {
        let mask = 1u64 << idx;
        (bits.fetch_or(mask, Ordering::AcqRel) & mask) != 0
      }
      Self::Heap(arr) => arr[idx].swap(true, Ordering::AcqRel),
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
  if idx > 0 && state.called.test_and_set(idx) {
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
  let called = CalledFlags::new(layers.len() + 1);
  let state = Arc::new(CascadeState { layers, name, run, inner: Mutex::new(Some(inner)), called, _marker: std::marker::PhantomData });
  cascade_step(state, 0)
}

#[derive(Default)]
enum TopicBuckets {
  #[default]
  Empty,
  Single(i32, Arc<HookEntry>),
  OnePrio(i32, Chain<Arc<HookEntry>>),
  Multi(BTreeMap<i32, Chain<Arc<HookEntry>>>),
}
impl TopicBuckets {
  #[inline]
  fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  #[inline]
  fn push_chain(c: &mut Chain<Arc<HookEntry>>, entry: Arc<HookEntry>, prepend: bool) {
    let k = if prepend { c.push_front(Arc::clone(&entry)) } else { c.push_back(Arc::clone(&entry)) };
    entry.set_chain_key(Some(k));
  }
  fn insert(&mut self, priority: i32, entry: Arc<HookEntry>, prepend: bool) {
    match self {
      Self::Empty => {
        entry.set_chain_key(None);
        *self = Self::Single(priority, entry);
      }
      Self::Single(p0, _) if *p0 == priority => {
        let Self::Single(p, e0) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        let mut c = Chain::new();
        Self::push_chain(&mut c, e0, false);
        Self::push_chain(&mut c, entry, prepend);
        *self = Self::OnePrio(p, c);
      }
      Self::Single(..) => {
        let Self::Single(p0, e0) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        let mut m = BTreeMap::new();
        let mut c0 = Chain::new();
        Self::push_chain(&mut c0, e0, false);
        m.insert(p0, c0);
        let mut c1 = Chain::new();
        Self::push_chain(&mut c1, entry, prepend);
        m.insert(priority, c1);
        *self = Self::Multi(m);
      }
      Self::OnePrio(p0, c) if *p0 == priority => Self::push_chain(c, entry, prepend),
      Self::OnePrio(..) => {
        let Self::OnePrio(p0, c0) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        let mut m = BTreeMap::new();
        m.insert(p0, c0);
        let mut c1 = Chain::new();
        Self::push_chain(&mut c1, entry, prepend);
        m.insert(priority, c1);
        *self = Self::Multi(m);
      }
      Self::Multi(m) => Self::push_chain(m.entry(priority).or_default(), entry, prepend),
    }
  }
  fn remove_from_chain(c: &mut Chain<Arc<HookEntry>>, entry: &HookEntry) -> Option<Arc<HookEntry>> {
    if let Some(k) = entry.chain_key()
      && c.get(k).is_some_and(|e| std::ptr::eq(e.as_ref(), entry))
    {
      return c.remove(k);
    }
    let found = c.iter().find(|(_, e)| std::ptr::eq(e.as_ref(), entry)).map(|(k, _)| k)?;
    c.remove(found)
  }
  fn remove(&mut self, priority: i32, entry: &HookEntry) -> Option<Arc<HookEntry>> {
    match self {
      Self::Empty => None,
      Self::Single(p, e) if *p == priority && std::ptr::eq(e.as_ref(), entry) => {
        let Self::Single(_, e) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        Some(e)
      }
      Self::Single(..) => None,
      Self::OnePrio(p, c) if *p == priority => {
        let removed = Self::remove_from_chain(c, entry)?;
        if c.is_empty() {
          *self = Self::Empty;
        }
        Some(removed)
      }
      Self::OnePrio(..) => None,
      Self::Multi(m) => {
        let c = m.get_mut(&priority)?;
        let removed = Self::remove_from_chain(c, entry)?;
        if c.is_empty() {
          m.remove(&priority);
          if m.is_empty() {
            *self = Self::Empty;
          }
        }
        Some(removed)
      }
    }
  }
  fn flatten(&self) -> Vec<Arc<HookEntry>> {
    match self {
      Self::Empty => Vec::new(),
      Self::Single(_, e) => vec![Arc::clone(e)],
      Self::OnePrio(_, c) => c.iter().map(|(_, e)| Arc::clone(e)).collect(),
      Self::Multi(m) => {
        let mut v = Vec::with_capacity(m.values().map(Chain::len).sum());
        m.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e))));
        v
      }
    }
  }
}
type BatchItem<K> = (K, i32, Arc<HookEntry>);

struct WildCache {
  epoch: u64,
  dispose_epoch: u64,
  merged: Option<Arc<[Arc<HookEntry>]>>,
  all_unscoped: bool,
  has_capped: bool,
}
impl WildCache {
  fn from_merged(epoch: u64, disp_ep: u64, merged: Option<Arc<[Arc<HookEntry>]>>) -> Arc<Self> {
    let (all_unscoped, has_capped, dispose_epoch) = match &merged {
      Some(m) => (m.iter().all(|h| h.global || h.scope.is_root()), m.iter().any(|h| h.capped), if m.iter().all(|h| h.is_alive()) { disp_ep } else { u64::MAX }),
      None => (true, false, u64::MAX),
    };
    Arc::new(Self { epoch, dispose_epoch, merged, all_unscoped, has_capped })
  }
}
static EMPTY_WILD_CACHE: LazyLock<Arc<WildCache>> = LazyLock::new(|| Arc::new(WildCache { epoch: 0, dispose_epoch: u64::MAX, merged: None, all_unscoped: true, has_capped: false }));
#[inline]
fn empty_wild_cache() -> Arc<WildCache> {
  Arc::clone(&EMPTY_WILD_CACHE)
}

struct HookSnap {
  fast: Option<AnyArc>,
  dispose_epoch: u64,
  all_unscoped: bool,
  has_capped: bool,
  sync_clean_epoch: AtomicU64,
  all_clean_epoch: AtomicU64,
  sync_wild: ArcSwap<WildCache>,
  all_wild: ArcSwap<WildCache>,
  entries: Arc<[Arc<HookEntry>]>,
  scopes: Box<[ScopeTag]>,
  fast_bail: Option<AnyArc>,
}
impl HookSnap {
  fn merge_matched(entries: &[Arc<HookEntry>], matched: &[Arc<HookEntry>], sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    if !sync_only || matched.iter().all(|h| h.is_sync_wildcard()) {
      Some(Arc::from(merge_by_priority(entries, matched)))
    } else {
      let sync_wilds: Vec<Arc<HookEntry>> = matched.iter().filter(|h| h.is_sync_wildcard()).cloned().collect();
      (!sync_wilds.is_empty()).then(|| Arc::from(merge_by_priority(entries, &sync_wilds)))
    }
  }
  #[cold]
  fn refresh_wild(&self, name: &str, wildcards: &WildcardRegistry, bus_dispose_epoch: &AtomicU64, sync_only: bool) -> Arc<WildCache> {
    let cur_epoch = if sync_only { wildcards.sync_epoch() } else { wildcards.epoch() };
    let clean_ep = if sync_only { &self.sync_clean_epoch } else { &self.all_clean_epoch };
    if cur_epoch != 0 && clean_ep.load(Ordering::Acquire) == cur_epoch {
      return empty_wild_cache();
    }
    let slot = if sync_only { &self.sync_wild } else { &self.all_wild };
    let cur = slot.load_full();
    if cur.epoch == cur_epoch {
      return cur;
    }
    let disp_ep = bus_dispose_epoch.load(Ordering::Acquire);
    let has_wild = if sync_only { wildcards.sync_count() > 0 } else { wildcards.count() > 0 };
    let merged = if cur_epoch == 0 || !has_wild {
      None
    } else {
      let idx = wildcards.load_index();
      match idx.matching_entries(name) {
        WildMatch::Empty => None,
        WildMatch::Borrowed(w) => Self::merge_matched(&self.entries, w, sync_only),
        WildMatch::Owned(w) => Self::merge_matched(&self.entries, &w, sync_only),
      }
    };
    let now_epoch = if sync_only { wildcards.sync_epoch() } else { wildcards.epoch() };
    if merged.is_none() {
      if cur_epoch != 0 && now_epoch == cur_epoch {
        clean_ep.store(cur_epoch, Ordering::Release);
        if cur.merged.is_some() {
          slot.store(empty_wild_cache());
        }
      }
      return empty_wild_cache();
    }
    let next = WildCache::from_merged(cur_epoch, disp_ep, merged);
    if now_epoch == cur_epoch {
      slot.store(Arc::clone(&next));
    }
    next
  }
  #[inline]
  fn load_wild_merged(&self, name: &str, wildcards: &WildcardRegistry, bus_dispose_epoch: &AtomicU64, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    let has_wild = if sync_only { wildcards.sync_count() > 0 } else { wildcards.count() > 0 };
    if !has_wild {
      return None;
    }
    let cur_epoch = if sync_only { wildcards.sync_epoch() } else { wildcards.epoch() };
    if cur_epoch == 0 {
      return None;
    }
    let clean_ep = if sync_only { &self.sync_clean_epoch } else { &self.all_clean_epoch };
    if clean_ep.load(Ordering::Acquire) == cur_epoch {
      return None;
    }
    let slot = if sync_only { &self.sync_wild } else { &self.all_wild };
    let cached = slot.load();
    if cached.epoch == cur_epoch {
      cached.merged.clone()
    } else {
      drop(cached);
      self.refresh_wild(name, wildcards, bus_dispose_epoch, sync_only).merged.clone()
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
  let (mut fast, mut fast_bail) = (None, None);
  if !v.is_empty() && !has_capped {
    let ty = v[0].payload_ty;
    match &v[0].handler {
      HookHandler::Cascade { pack, .. } if v.iter().all(|h| matches!(h.handler, HookHandler::Cascade { .. }) && h.payload_ty == ty) => {
        fast = pack(&v);
      }
      HookHandler::Sync { pack, pack_bail, .. } if v.iter().all(|h| matches!(h.handler, HookHandler::Sync { .. }) && h.payload_ty == ty) => {
        fast = pack(&v);
        if let Some(pb) = pack_bail {
          fast_bail = pb(&v);
        }
      }
      HookHandler::SyncMut { pack, .. } if v.iter().all(|h| matches!(h.handler, HookHandler::SyncMut { .. }) && h.payload_ty == ty) => {
        fast = pack(&v);
      }
      HookHandler::Async { pack, .. } if all_unscoped && v.iter().all(|h| matches!(h.handler, HookHandler::Async { .. }) && h.payload_ty == ty) => {
        fast = pack(&v);
      }
      HookHandler::AsyncMut { pack, .. } if all_unscoped && v.iter().all(|h| matches!(h.handler, HookHandler::AsyncMut { .. }) && h.payload_ty == ty) => {
        fast = pack(&v);
      }
      _ => {}
    }
  }
  let empty = empty_wild_cache();
  HookSnap {
    fast,
    dispose_epoch,
    all_unscoped,
    has_capped,
    sync_clean_epoch: AtomicU64::new(0),
    all_clean_epoch: AtomicU64::new(0),
    sync_wild: ArcSwap::new(Arc::clone(&empty)),
    all_wild: ArcSwap::new(empty),
    entries: v.into(),
    scopes,
    fast_bail,
  }
}

struct DirtyBuckets<K> {
  buckets: SingleOrMap<K, TopicBuckets>,
  dirty_keys: DirtyKeys<K>,
}
impl<K: Eq + Hash + Clone> DirtyBuckets<K> {
  #[inline]
  fn mark_dirty(&mut self, key: K) {
    self.dirty_keys.insert(key);
  }
  fn remove_one<Q: ?Sized + Eq + Hash>(&mut self, key: &Q, priority: i32, entry: &HookEntry) -> Option<Arc<HookEntry>>
  where
    K: Borrow<Q>,
  {
    let dirty_key = self.buckets.get_key_value(key).map(|(k, _)| k.clone())?;
    let by_prio = self.buckets.get_mut(key)?;
    let removed = by_prio.remove(priority, entry)?;
    if by_prio.is_empty() {
      self.buckets.remove(key);
    }
    self.mark_dirty(dirty_key);
    Some(removed)
  }
}
struct BucketStore<K, S> {
  snap: ArcSwap<S>,
  empty: Arc<S>,
  dirty: AtomicBool,
  version: AtomicU64,
  state: Mutex<DirtyBuckets<K>>,
}
impl<K: Eq + Hash + Clone, S> BucketStore<K, S> {
  fn with_initial(initial: Arc<S>) -> Self {
    Self {
      snap: ArcSwap::new(Arc::clone(&initial)),
      empty: initial,
      dirty: AtomicBool::new(false),
      version: AtomicU64::new(0),
      state: Mutex::new(DirtyBuckets { buckets: SingleOrMap::Empty, dirty_keys: DirtyKeys::default() }),
    }
  }
  #[inline]
  fn mark_dirty_version(&self) {
    self.version.fetch_or(1, Ordering::Release);
  }
  #[inline]
  fn mark_clean_version(&self) {
    let _ = self.version.try_update(Ordering::Release, Ordering::Relaxed, |v| {
      let flags = v & FLAG_BITS;
      let next = (v & VERSION_MASK).wrapping_add(2) & (VERSION_MASK & !1);
      Some(flags | if next == 0 { 2 } else { next })
    });
  }
  #[inline]
  fn set_version_bit(&self, bit: u64, active: bool) {
    if active {
      self.version.fetch_or(bit, Ordering::Release);
    } else {
      self.version.fetch_and(!bit, Ordering::Release);
    }
  }
  #[inline]
  fn set_wild_active(&self, active: bool) {
    self.set_version_bit(WILD_ACTIVE_BIT, active);
  }
  #[inline]
  fn set_trace_active(&self, active: bool) {
    self.set_version_bit(TRACE_ACTIVE_BIT, active);
  }
  #[inline(always)]
  fn load_snap(&self, build: impl FnMut(&mut DirtyBuckets<K>, &S) -> Arc<S>) -> arc_swap::Guard<Arc<S>> {
    self.load_snap_versioned(build).0
  }
  #[inline]
  fn load_snap_versioned(&self, mut build: impl FnMut(&mut DirtyBuckets<K>, &S) -> Arc<S>) -> (arc_swap::Guard<Arc<S>>, u64) {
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
  fn flush_dirty(&self, build: &mut impl FnMut(&mut DirtyBuckets<K>, &S) -> Arc<S>) {
    let old = {
      let mut st = lock(&self.state);
      if !self.dirty.load(Ordering::Acquire) {
        return;
      }
      let cur = self.snap.load();
      let built = build(&mut st, &cur);
      drop(cur);
      let old = self.snap.swap(built);
      self.dirty.store(false, Ordering::Release);
      self.mark_clean_version();
      old
    };
    drop(old);
  }
  fn insert_with(&self, make_key: impl FnOnce(&SingleOrMap<K, TopicBuckets>) -> K, priority: i32, entry: Arc<HookEntry>, prepend: bool, mk_slot: impl FnOnce(&K) -> HookSlot) {
    let mut st = lock(&self.state);
    let key = make_key(&st.buckets);
    st.buckets.entry_or_default(key.clone()).insert(priority, Arc::clone(&entry), prepend);
    let _ = entry.slot.set(mk_slot(&key));
    st.mark_dirty(key);
    self.dirty.store(true, Ordering::Release);
    self.mark_dirty_version();
  }
  fn invalidate_after_remove(&self, st: &mut DirtyBuckets<K>, prune: impl FnOnce(&S) -> Option<Arc<S>>) -> Option<Arc<S>> {
    if st.buckets.is_empty() {
      st.dirty_keys.clear();
      let old = self.snap.swap(Arc::clone(&self.empty));
      self.dirty.store(false, Ordering::Release);
      self.mark_clean_version();
      return Some(old);
    }
    self.dirty.store(true, Ordering::Release);
    self.mark_dirty_version();
    let cur = self.snap.load();
    let pruned = prune(&cur);
    drop(cur);
    pruned.map(|next| self.snap.swap(next))
  }
  fn remove<Q: ?Sized + Eq + Hash>(&self, key: &Q, priority: i32, entry: &HookEntry, prune: impl FnOnce(&S) -> Option<Arc<S>>) -> bool
  where
    K: Borrow<Q>,
  {
    let (removed, old_snap) = {
      let mut st = lock(&self.state);
      let r = st.remove_one(key, priority, entry);
      let old = r.is_some().then(|| self.invalidate_after_remove(&mut st, prune)).flatten();
      (r, old)
    };
    let hit = removed.is_some();
    drop((removed, old_snap));
    hit
  }
  fn remove_batch(&self, items: &[BatchItem<K>], prune: impl FnOnce(&S) -> Option<Arc<S>>) -> bool {
    let mut removed = Vec::with_capacity(items.len());
    let old_snap = {
      let mut st = lock(&self.state);
      for (key, prio, entry) in items {
        if let Some(r) = st.remove_one(key, *prio, entry) {
          removed.push(r);
        }
      }
      (!removed.is_empty()).then(|| self.invalidate_after_remove(&mut st, prune)).flatten()
    };
    let hit = !removed.is_empty();
    drop((removed, old_snap));
    hit
  }
}

type ShardSnap = SingleOrMap<&'static str, Arc<HookSnap>>;
static EMPTY_SHARD_SNAP: LazyLock<Arc<ShardSnap>> = LazyLock::new(|| Arc::new(ShardSnap::Empty));

#[repr(align(64))]
struct EventShard {
  dispose_epoch: AtomicU64,
  store: BucketStore<&'static str, ShardSnap>,
}
impl EventShard {
  fn new() -> Self {
    Self { dispose_epoch: AtomicU64::new(0), store: BucketStore::with_initial(Arc::clone(&EMPTY_SHARD_SNAP)) }
  }
  fn apply_dirty(&self, st: &mut DirtyBuckets<&'static str>, cur: &ShardSnap) -> Arc<ShardSnap> {
    let mut next = cur.clone();
    st.dirty_keys.drain_each(|topic| match st.buckets.get(&topic) {
      Some(by_prio) if !by_prio.is_empty() => {
        next.insert(topic, Arc::new(build_hook_snap(by_prio, &self.dispose_epoch)));
      }
      _ => {
        let _ = next.remove(topic);
      }
    });
    if next.is_empty() { Arc::clone(&EMPTY_SHARD_SNAP) } else { Arc::new(next) }
  }
  #[inline]
  fn load_snap(&self) -> arc_swap::Guard<Arc<ShardSnap>> {
    self.store.load_snap(|st, cur| self.apply_dirty(st, cur))
  }
  #[inline]
  fn load_snap_versioned(&self) -> (arc_swap::Guard<Arc<ShardSnap>>, u64) {
    self.store.load_snap_versioned(|st, cur| self.apply_dirty(st, cur))
  }
  fn remove(&self, name: &str, priority: i32, entry: &HookEntry) -> bool {
    self.store.remove(name, priority, entry, |cur| {
      cur.get(name)?;
      let mut next = cur.clone();
      let _ = next.remove(name);
      Some(if next.is_empty() { Arc::clone(&EMPTY_SHARD_SNAP) } else { Arc::new(next) })
    })
  }
  fn remove_batch(&self, items: &[BatchItem<&'static str>]) -> bool {
    self.store.remove_batch(items, |cur| {
      if !items.iter().any(|(name, _, _)| cur.get(*name).is_some()) {
        return None;
      }
      let mut next = cur.clone();
      for (name, _, _) in items {
        let _ = next.remove(*name);
      }
      Some(if next.is_empty() { Arc::clone(&EMPTY_SHARD_SNAP) } else { Arc::new(next) })
    })
  }
  fn insert(&self, name_hash: u64, name: &'static str, priority: i32, entry: Arc<HookEntry>, prepend: bool) {
    self.store.insert_with(|_| name, priority, entry, prepend, |&k| HookSlot::Exact(name_hash, k, priority));
  }
}

enum WildMatch<'a> {
  Empty,
  Borrowed(&'a [Arc<HookEntry>]),
  Owned(Vec<Arc<HookEntry>>),
}

const TRIE_NONE: u32 = u32::MAX;
const DELIMS: [u8; 3] = *b"./:";

#[inline]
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
    Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
    None => (rest, None),
  }
}

struct InlineSet<T: Copy + Eq + Hash + Default, const N: usize> {
  inline: [T; N],
  len: usize,
  overflow: Option<FastSet<T>>,
}
impl<T: Copy + Eq + Hash + Default, const N: usize> InlineSet<T, N> {
  #[inline]
  fn new() -> Self {
    Self { inline: [T::default(); N], len: 0, overflow: None }
  }
  #[inline]
  fn insert(&mut self, val: T) -> bool {
    if let Some(set) = &mut self.overflow {
      return set.insert(val);
    }
    if self.inline[..self.len].contains(&val) {
      return false;
    }
    if self.len < N {
      self.inline[self.len] = val;
      self.len += 1;
      return true;
    }
    let mut set = FastSet::with_capacity_and_hasher(N * 2, FastBuildHasher::default());
    for &item in &self.inline {
      set.insert(item);
    }
    let inserted = set.insert(val);
    self.overflow = Some(set);
    inserted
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
  fn get_exact(&self, delim: u8, segments: &[WildcardSeg]) -> Option<&[Arc<HookEntry>]> {
    let mut cur = self.roots[delim_idx(delim)];
    if cur == TRIE_NONE {
      return None;
    }
    for seg in segments {
      cur = match seg {
        WildcardSeg::Literal(lit) => *self.nodes[cur as usize].literals.get(lit.as_ref())?,
        WildcardSeg::Single => {
          let c = self.nodes[cur as usize].single;
          (c != TRIE_NONE).then_some(c)?
        }
        WildcardSeg::Multi => {
          let c = self.nodes[cur as usize].multi;
          (c != TRIE_NONE).then_some(c)?
        }
      };
    }
    self.nodes[cur as usize].entries.as_deref()
  }
  fn for_each_pattern(&self, mut f: impl FnMut(&Arc<str>, &Arc<[Arc<HookEntry>]>)) {
    for node in &self.nodes {
      if let (Some(pat), Some(entries)) = (&node.pattern, &node.entries) {
        f(pat, entries);
      }
    }
  }
  #[inline]
  fn ensure_edge(&mut self, cur: u32, seg: &WildcardSeg) -> u32 {
    match seg {
      WildcardSeg::Literal(lit) => {
        if let Some(&child) = self.nodes[cur as usize].literals.get(lit.as_ref()) {
          return child;
        }
        let child = self.alloc_node();
        self.nodes[cur as usize].literals.insert(Arc::clone(lit), child);
        child
      }
      WildcardSeg::Single => {
        let child = self.nodes[cur as usize].single;
        if child != TRIE_NONE {
          return child;
        }
        let child = self.alloc_node();
        self.nodes[cur as usize].single = child;
        child
      }
      WildcardSeg::Multi => {
        let child = self.nodes[cur as usize].multi;
        if child != TRIE_NONE {
          return child;
        }
        let child = self.alloc_node();
        self.nodes[cur as usize].multi = child;
        child
      }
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
      if segments.iter().any(|s| matches!(s, WildcardSeg::Multi)) {
        self.multi_count += 1;
      }
    }
    is_new
  }
  fn remove(&mut self, delim: u8, segments: &[WildcardSeg]) -> bool {
    let di = delim_idx(delim);
    let root = self.roots[di];
    if root == TRIE_NONE {
      return false;
    }
    let mut stack = [0u32; 16];
    let mut overflow = Vec::new();
    let use_stack = segments.len() < stack.len();
    let mut cur = root;
    if use_stack {
      stack[0] = cur;
    } else {
      overflow.reserve(segments.len() + 1);
      overflow.push(cur);
    }
    for (i, seg) in segments.iter().enumerate() {
      let next = match seg {
        WildcardSeg::Literal(lit) => self.nodes[cur as usize].literals.get(lit.as_ref()).copied(),
        WildcardSeg::Single => (self.nodes[cur as usize].single != TRIE_NONE).then_some(self.nodes[cur as usize].single),
        WildcardSeg::Multi => (self.nodes[cur as usize].multi != TRIE_NONE).then_some(self.nodes[cur as usize].multi),
      };
      let Some(child) = next else { return false };
      cur = child;
      if use_stack {
        stack[i + 1] = cur;
      } else {
        overflow.push(cur);
      }
    }
    if self.nodes[cur as usize].entries.is_none() {
      return false;
    }
    let path: &[u32] = if use_stack { &stack[..=segments.len()] } else { &overflow };
    self.nodes[cur as usize].entries = None;
    self.nodes[cur as usize].pattern = None;
    for depth in (0..segments.len()).rev() {
      let child = path[depth + 1];
      if !self.nodes[child as usize].is_empty() {
        break;
      }
      let parent = path[depth];
      match &segments[depth] {
        WildcardSeg::Literal(lit) => {
          let _ = self.nodes[parent as usize].literals.remove(lit.as_ref());
        }
        WildcardSeg::Single => self.nodes[parent as usize].single = TRIE_NONE,
        WildcardSeg::Multi => self.nodes[parent as usize].multi = TRIE_NONE,
      }
      self.free.push(child);
    }
    if self.nodes[root as usize].is_empty() {
      self.roots[di] = TRIE_NONE;
      self.free.push(root);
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
  #[inline]
  fn state_key(node_idx: u32, seg_idx: usize, in_multi: bool) -> u64 {
    ((u64::from(node_idx)) << 33) | ((seg_idx as u64) << 1) | u64::from(in_multi)
  }
  fn visit_multi<'a>(nodes: &'a [TrieNode], root_idx: u32, segs: &[&str], seen: &mut InlineSet<u32, 8>, visited: &mut InlineSet<u64, 32>, f: &mut impl FnMut(&'a [Arc<HookEntry>]) -> bool) -> bool {
    let mut inline = [(0u32, 0usize, false); 16];
    let mut inline_len = 1usize;
    inline[0] = (root_idx, 0, false);
    let mut overflow: Vec<(u32, usize, bool)> = Vec::new();
    let push = |inline: &mut [(u32, usize, bool); 16], inline_len: &mut usize, overflow: &mut Vec<(u32, usize, bool)>, item: (u32, usize, bool)| {
      if *inline_len < inline.len() {
        inline[*inline_len] = item;
        *inline_len += 1;
      } else {
        overflow.push(item);
      }
    };
    while let Some((node_idx, seg_idx, in_multi)) = overflow.pop().or_else(|| {
      (inline_len > 0).then(|| {
        inline_len -= 1;
        inline[inline_len]
      })
    }) {
      if !visited.insert(Self::state_key(node_idx, seg_idx, in_multi)) {
        continue;
      }
      if in_multi {
        if seg_idx < segs.len() {
          push(&mut inline, &mut inline_len, &mut overflow, (node_idx, seg_idx + 1, true));
        }
        push(&mut inline, &mut inline_len, &mut overflow, (node_idx, seg_idx, false));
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
          push(&mut inline, &mut inline_len, &mut overflow, (node.multi, seg_idx, false));
        }
        continue;
      }
      let seg = segs[seg_idx];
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
          push(&mut inline, &mut inline_len, &mut overflow, (node.multi, seg_idx, true));
        }
      }
      if !seg.is_empty() {
        if node.single != TRIE_NONE {
          push(&mut inline, &mut inline_len, &mut overflow, (node.single, seg_idx + 1, false));
        }
        if let Some(&child) = node.literals.get(seg) {
          push(&mut inline, &mut inline_len, &mut overflow, (child, seg_idx + 1, false));
        }
      }
    }
    false
  }
  fn visit_node_simple<'a>(nodes: &'a [TrieNode], node_idx: u32, rest: Option<&str>, delim: u8, f: &mut impl FnMut(&'a [Arc<HookEntry>]) -> bool) -> bool {
    let node = &nodes[node_idx as usize];
    let Some(r) = rest else {
      return node.entries.as_deref().is_some_and(|es| !es.is_empty() && f(es));
    };
    let (seg, next_rest) = split_segment(r, delim);
    if seg.is_empty() {
      return false;
    }
    if let Some(&child) = node.literals.get(seg)
      && Self::visit_node_simple(nodes, child, next_rest, delim, f)
    {
      return true;
    }
    node.single != TRIE_NONE && Self::visit_node_simple(nodes, node.single, next_rest, delim, f)
  }
  #[inline]
  fn visit<'a>(&'a self, di: usize, delim: u8, name: &str, f: &mut impl FnMut(&'a [Arc<HookEntry>]) -> bool) -> bool {
    let root = self.roots[di];
    if root == TRIE_NONE {
      return false;
    }
    if self.multi_count == 0 {
      return Self::visit_node_simple(&self.nodes, root, Some(name), delim, f);
    }
    let mut stack = [""; 32];
    let mut overflow = Vec::new();
    let mut len = 0usize;
    for seg in name.split(delim as char) {
      if len < stack.len() {
        stack[len] = seg;
        len += 1;
      } else {
        if overflow.is_empty() {
          overflow.reserve(64);
          overflow.extend_from_slice(&stack);
        }
        overflow.push(seg);
      }
    }
    let segs: &[&str] = if overflow.is_empty() { &stack[..len] } else { &overflow };
    let mut seen = InlineSet::<u32, 8>::new();
    let mut visited = InlineSet::<u64, 32>::new();
    Self::visit_multi(&self.nodes, root, segs, &mut seen, &mut visited, f)
  }
}

#[inline]
const fn wild_prefix_shard(h: u64) -> usize {
  ((h ^ (h >> 32)) as usize) & (WILD_PREFIX_SHARDS - 1)
}

#[derive(Clone)]
struct WildcardIndex {
  catch_all: Arc<[Arc<HookEntry>]>,
  single_any: Arc<[Arc<HookEntry>]>,
  literal_tries: [Arc<SegmentTrie>; WILD_PREFIX_SHARDS],
  wild_trie: Arc<SegmentTrie>,
  pattern_count: usize,
}
impl Default for WildcardIndex {
  fn default() -> Self {
    let empty_trie = Arc::new(SegmentTrie::default());
    Self { catch_all: Arc::from([]), single_any: Arc::from([]), literal_tries: std::array::from_fn(|_| Arc::clone(&empty_trie)), wild_trie: empty_trie, pattern_count: 0 }
  }
}
impl WildcardIndex {
  #[inline]
  fn trie_for(&self, segments: &[WildcardSeg]) -> &SegmentTrie {
    match segments.first() {
      Some(WildcardSeg::Literal(lit)) => &self.literal_tries[wild_prefix_shard(hash_str_const(lit))],
      _ => &self.wild_trie,
    }
  }
  #[inline]
  fn bucket(&self, wk: &WildcardKey) -> &[Arc<HookEntry>] {
    match wk {
      WildcardKey::CatchAll => &self.catch_all,
      WildcardKey::SingleAny => &self.single_any,
      WildcardKey::Delimited { delim, segments, .. } => self.trie_for(segments).get_exact(*delim, segments).unwrap_or(&[]),
    }
  }
  fn trie_for_mut(&mut self, segments: &[WildcardSeg]) -> &mut SegmentTrie {
    match segments.first() {
      Some(WildcardSeg::Literal(lit)) => Arc::make_mut(&mut self.literal_tries[wild_prefix_shard(hash_str_const(lit))]),
      _ => Arc::make_mut(&mut self.wild_trie),
    }
  }
  fn visit_matching<'a>(&'a self, name: &str, mut f: impl FnMut(&'a [Arc<HookEntry>]) -> bool) {
    if !self.catch_all.is_empty() && f(&self.catch_all) {
      return;
    }
    if self.single_any.is_empty() && self.pattern_count == 0 {
      return;
    }
    let mut delim_mask = 0u8;
    for &b in name.as_bytes() {
      match b {
        b'.' => delim_mask |= 1,
        b'/' => delim_mask |= 2,
        b':' => delim_mask |= 4,
        _ => {}
      }
    }
    if delim_mask == 0 && !name.is_empty() && !self.single_any.is_empty() && f(&self.single_any) {
      return;
    }
    if self.pattern_count == 0 || name.is_empty() {
      return;
    }
    for (di, &delim) in DELIMS.iter().enumerate() {
      if delim_mask != 0 && (delim_mask & (1 << di)) == 0 {
        continue;
      }
      let (seg0, _) = split_segment(name, delim);
      if !seg0.is_empty() {
        let sidx = wild_prefix_shard(hash_str_const(seg0));
        if self.literal_tries[sidx].visit(di, delim, name, &mut f) {
          return;
        }
      }
      if self.wild_trie.visit(di, delim, name, &mut f) {
        return;
      }
    }
  }
  fn matching_entries<'a>(&'a self, name: &str) -> WildMatch<'a> {
    let mut first: Option<&'a [Arc<HookEntry>]> = None;
    let mut owned: Option<Vec<Arc<HookEntry>>> = None;
    self.visit_matching(name, |es| {
      if let Some(prev) = owned.as_ref() {
        owned = Some(merge_by_priority(prev, es));
      } else if let Some(prev) = first {
        owned = Some(merge_by_priority(prev, es));
      } else {
        first = Some(es);
      }
      false
    });
    if let Some(v) = owned {
      WildMatch::Owned(v)
    } else if let Some(s) = first {
      WildMatch::Borrowed(s)
    } else {
      WildMatch::Empty
    }
  }
  fn has_match(&self, name: &str, scope: &Scope) -> bool {
    let mut hit = false;
    self.visit_matching(name, |es| {
      hit = es.iter().any(|h| h.check_eligible(scope).is_ok());
      hit
    });
    hit
  }
  fn has_sync_match(&self, name: &str, scope: &Scope) -> bool {
    let mut hit = false;
    self.visit_matching(name, |es| {
      hit = es.iter().any(|h| h.is_sync_wildcard() && h.check_eligible(scope).is_ok());
      hit
    });
    hit
  }
  fn count_matching(&self, name: &str) -> usize {
    let mut total = 0;
    self.visit_matching(name, |es| {
      total += es.iter().filter(|h| h.is_alive()).count();
      false
    });
    total
  }
  fn find_matching(&self, name: &str, pred: impl Fn(&HookEntry) -> bool) -> Option<Arc<HookEntry>> {
    let mut found = None;
    self.visit_matching(name, |es| {
      found = es.iter().find(|h| pred(h)).cloned();
      found.is_some()
    });
    found
  }
  fn collect_matching(&self, name: &str) -> Vec<Arc<HookEntry>> {
    match self.matching_entries(name) {
      WildMatch::Empty => Vec::new(),
      WildMatch::Borrowed(s) => s.to_vec(),
      WildMatch::Owned(v) => v,
    }
  }
  fn for_each_pattern(&self, mut f: impl FnMut(&Arc<str>, &Arc<[Arc<HookEntry>]>)) {
    for trie in &self.literal_tries {
      trie.for_each_pattern(&mut f);
    }
    self.wild_trie.for_each_pattern(&mut f);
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
      wild_cache_lock: Mutex::new(()),
      sync_wild_cache: ArcSwap::new(Arc::clone(&EMPTY_WILD_ONLY_CACHE)),
      store: BucketStore::with_initial(Arc::clone(&EMPTY_WILD_INDEX)),
    }
  }
}
impl WildcardRegistry {
  #[inline]
  fn sync_count(&self) -> usize {
    self.sync_count.load(Ordering::Acquire)
  }
  #[inline]
  fn count(&self) -> usize {
    self.sync_count.load(Ordering::Acquire) + self.async_count.load(Ordering::Acquire)
  }
  #[inline]
  fn sync_epoch(&self) -> u64 {
    self.sync_epoch.load(Ordering::Acquire)
  }
  #[inline]
  fn epoch(&self) -> u64 {
    self.epoch.load(Ordering::Acquire)
  }
  fn apply_key(next: &mut WildcardIndex, wk: &WildcardKey, bucket: Option<&TopicBuckets>) {
    match wk {
      WildcardKey::CatchAll => {
        next.catch_all = bucket.map_or_else(|| Arc::from([]), |b| b.flatten().into());
      }
      WildcardKey::SingleAny => {
        next.single_any = bucket.map_or_else(|| Arc::from([]), |b| b.flatten().into());
      }
      WildcardKey::Delimited { delim, segments, pattern } => match bucket {
        Some(by_prio) => {
          let entries: Arc<[Arc<HookEntry>]> = by_prio.flatten().into();
          if next.trie_for_mut(segments).insert(*delim, segments, Arc::clone(pattern), entries) {
            next.pattern_count += 1;
          }
        }
        None => {
          if next.trie_for_mut(segments).remove(*delim, segments) {
            next.pattern_count = next.pattern_count.saturating_sub(1);
          }
        }
      },
    }
  }
  fn apply_dirty(st: &mut DirtyBuckets<WildcardKey>, cur: &WildcardIndex) -> Arc<WildcardIndex> {
    let mut next = cur.clone();
    st.dirty_keys.drain_each(|wk| {
      Self::apply_key(&mut next, &wk, st.buckets.get(&wk).filter(|b| !b.is_empty()));
    });
    if next.catch_all.is_empty() && next.single_any.is_empty() && next.pattern_count == 0 { Arc::clone(&EMPTY_WILD_INDEX) } else { Arc::new(next) }
  }
  #[inline]
  fn load_index(&self) -> arc_swap::Guard<Arc<WildcardIndex>> {
    self.store.load_snap(Self::apply_dirty)
  }
  fn filter_sync_wilds(entries: &[Arc<HookEntry>]) -> Option<Arc<[Arc<HookEntry>]>> {
    if entries.iter().all(|h| h.is_sync_wildcard()) {
      Some(Arc::from(entries))
    } else {
      let sync_wilds: Vec<Arc<HookEntry>> = entries.iter().filter(|h| h.is_sync_wildcard()).cloned().collect();
      (!sync_wilds.is_empty()).then(|| Arc::from(sync_wilds))
    }
  }
  #[inline]
  fn load_sync_wild_only(&self, name: &'static str, bus_dispose_epoch: &AtomicU64) -> Arc<WildCache> {
    let cur_epoch = self.sync_epoch();
    if cur_epoch != 0 {
      let cache = self.sync_wild_cache.load();
      if cache.epoch == cur_epoch
        && let Some(wc) = cache.entries.get(name)
      {
        return Arc::clone(wc);
      }
    }
    self.resolve_sync_wild_only(name, cur_epoch, bus_dispose_epoch)
  }
  #[cold]
  fn resolve_sync_wild_only(&self, name: &'static str, cur_epoch: u64, bus_dispose_epoch: &AtomicU64) -> Arc<WildCache> {
    let disp_ep = bus_dispose_epoch.load(Ordering::Acquire);
    let merged = if self.sync_count() == 0 {
      None
    } else {
      let idx = self.load_index();
      match idx.matching_entries(name) {
        WildMatch::Empty => None,
        WildMatch::Borrowed(w) => Self::filter_sync_wilds(w),
        WildMatch::Owned(w) => Self::filter_sync_wilds(&w),
      }
    };
    let wc = WildCache::from_merged(cur_epoch, disp_ep, merged);
    if cur_epoch != 0 && self.sync_epoch() == cur_epoch {
      let _lk = lock(&self.wild_cache_lock);
      if self.sync_epoch() == cur_epoch {
        let cur = self.sync_wild_cache.load();
        if cur.epoch == cur_epoch {
          if let Some(existing) = cur.entries.get(name) {
            return Arc::clone(existing);
          }
          if cur.entries.len() < MAX_WILD_ONLY_CACHE_ENTRIES {
            let mut entries = cur.entries.clone();
            entries.insert(name, Arc::clone(&wc));
            self.sync_wild_cache.store(Arc::new(WildOnlyCache { epoch: cur_epoch, entries }));
          }
        } else {
          let mut entries = FastMap::with_capacity_and_hasher(4, FastBuildHasher::default());
          entries.insert(name, Arc::clone(&wc));
          self.sync_wild_cache.store(Arc::new(WildOnlyCache { epoch: cur_epoch, entries }));
        }
        if self.sync_epoch() != cur_epoch {
          self.sync_wild_cache.store(Arc::clone(&EMPTY_WILD_ONLY_CACHE));
        }
      }
    }
    wc
  }
  fn bump_epochs(&self, has_sync: bool) {
    if has_sync {
      self.sync_epoch.fetch_add(1, Ordering::Release);
      self.sync_wild_cache.store(Arc::clone(&EMPTY_WILD_ONLY_CACHE));
    }
    self.epoch.fetch_add(1, Ordering::Release);
  }
  fn insert(&self, wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool) {
    let is_sync = entry.is_sync_wildcard();
    self.store.insert_with(|_| wk, priority, entry, prepend, |wk| HookSlot::Wildcard(wk.clone(), priority));
    self.bump_epochs(is_sync);
  }
  fn remove(&self, wk: &WildcardKey, priority: i32, entry: &HookEntry) -> bool {
    self.store.remove(wk, priority, entry, |_| None) && {
      self.bump_epochs(entry.is_sync_wildcard());
      true
    }
  }
  fn remove_batch(&self, items: &[BatchItem<WildcardKey>]) -> bool {
    self.store.remove_batch(items, |_| None) && {
      self.bump_epochs(items.iter().any(|(_, _, entry)| entry.is_sync_wildcard()));
      true
    }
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
      h.clear_abort_sub();
      h.handler.clear_wildcard();
      if let Some(d) = h.disposable.get().and_then(Weak::upgrade) {
        let _ = d.dispose_sync_only();
      }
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
  fn run_snap<const TLS_HIT: bool>(bus: &EventBus, shard: &EventShard, snap: &HookSnap, wild: Option<&WildCache>, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, AggregateError>;
  fn run_wild_cache(bus: &EventBus, wc: &WildCache, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, AggregateError>;
  fn run_traced(bus: &EventBus, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, AggregateError>;
}
struct SyncDispatch<E>(std::marker::PhantomData<E>);
impl<E: EventKey<Mode = SyncMode>> SyncEmitter for SyncDispatch<E> {
  type Key = E;
  type Arg<'a> = &'a E::Payload;
  type Out = usize;
  const EMPTY: usize = 0;
  #[inline(always)]
  fn run_snap<const TLS_HIT: bool>(bus: &EventBus, shard: &EventShard, snap: &HookSnap, wild: Option<&WildCache>, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, AggregateError> {
    if !TLS_HIT
      && let Some(wc) = wild
      && wc.merged.is_some()
    {
      return Self::run_wild_cache(bus, wc, scope, arg);
    }
    if let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastSync<E::Payload>>()) {
      return EventBus::run_fast_sync::<E::Payload, TLS_HIT>(E::NAME, fast, snap, arg, &shard.dispose_epoch, scope);
    }
    bus.dispatch_sync_slice::<E>(&snap.entries, scope, arg)
  }
  #[inline(always)]
  fn run_wild_cache(bus: &EventBus, wc: &WildCache, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, AggregateError> {
    let Some(merged) = wc.merged.as_deref() else {
      return Ok(0);
    };
    if !wc.has_capped { bus.dispatch_sync_no_once::<E>(merged, wc.dispose_epoch, wc.all_unscoped, scope, arg) } else { bus.dispatch_sync_slice::<E>(merged, scope, arg) }
  }
  #[cold]
  fn run_traced(bus: &EventBus, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, AggregateError> {
    let report = bus.emit_traced_in_scope::<E>(scope, arg);
    let count = report.called.len();
    bus.record_trace(report.clone());
    report.into_result().map(|_| count)
  }
}
struct MutSyncDispatch<E>(std::marker::PhantomData<E>);
impl<E: EventKey<Mode = MutSyncMode>> SyncEmitter for MutSyncDispatch<E> {
  type Key = E;
  type Arg<'a> = &'a mut E::Payload;
  type Out = bool;
  const EMPTY: bool = false;
  #[inline(always)]
  fn run_snap<const TLS_HIT: bool>(bus: &EventBus, shard: &EventShard, snap: &HookSnap, wild: Option<&WildCache>, scope: &Scope, arg: &mut &mut E::Payload) -> Result<bool, AggregateError> {
    let merged = if TLS_HIT { None } else { wild.and_then(|wc| wc.merged.as_deref()) };
    if merged.is_none()
      && let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutSync<E::Payload>>())
    {
      return EventBus::run_fast_mut_sync::<E::Payload, TLS_HIT>(E::NAME, fast, snap, arg, &shard.dispose_epoch, scope);
    }
    bus.dispatch_mut_sync_slice::<E>(merged.unwrap_or(&snap.entries), scope, arg)
  }
  #[inline(always)]
  fn run_wild_cache(bus: &EventBus, wc: &WildCache, scope: &Scope, arg: &mut &mut E::Payload) -> Result<bool, AggregateError> {
    let Some(merged) = wc.merged.as_deref() else {
      return Ok(false);
    };
    bus.dispatch_mut_sync_slice::<E>(merged, scope, arg)
  }
  #[cold]
  fn run_traced(bus: &EventBus, scope: &Scope, arg: &mut &mut E::Payload) -> Result<bool, AggregateError> {
    let report = bus.emit_mut_traced_in_scope::<E>(scope, arg);
    let stopped = report.is_propagation_stopped();
    bus.record_trace(report.clone());
    report.into_result().map(|_| stopped)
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
  fn handle<V, R: ?Sized>(&self, val: V, pred_ref: impl FnOnce(&V) -> &R, into_val: impl FnOnce(V) -> T) -> Result<(), CoreError>
  where
    P: Fn(&R) -> bool,
  {
    if !self.matched.load(Ordering::Acquire) {
      match catch_sync(self.name, || Ok((self.predicate)(pred_ref(&val)))) {
        Ok(true) => {
          if let Some(sender) = lock(&self.tx).take() {
            self.matched.store(true, Ordering::SeqCst);
            let _ = sender.send(into_val(val));
            if let Some(e) = self.disp.get().and_then(Weak::upgrade) {
              let _ = e.dispose_sync_only();
            }
          }
        }
        Ok(false) => {}
        Err(err) => {
          self.matched.store(true, Ordering::SeqCst);
          drop(lock(&self.tx).take());
          if let Some(e) = self.disp.get().and_then(Weak::upgrade) {
            let _ = e.dispose_sync_only();
          }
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
  dispose_epoch: CachePadded<AtomicU64>,
  wildcards: WildcardRegistry,
  live_hooks: CachePadded<AtomicUsize>,
  tracer: EventTracer,
  shards: [EventShard; EVENT_SHARDS],
}
impl Default for EventBus {
  fn default() -> Self {
    let hasher = FastBuildHasher::default();
    Self {
      id: NEXT_BUS_ID.fetch_add(1, Ordering::Relaxed),
      hasher,
      dispose_epoch: CachePadded(AtomicU64::new(0)),
      wildcards: WildcardRegistry::default(),
      live_hooks: CachePadded(AtomicUsize::new(0)),
      tracer: EventTracer::default(),
      shards: std::array::from_fn(|_| EventShard::new()),
    }
  }
}
impl Drop for EventBus {
  fn drop(&mut self) {
    clear_event_tls_bus(self.id);
  }
}
impl EventBus {
  #[inline]
  fn is_tracing(&self) -> bool {
    self.tracer.active.load(Ordering::Acquire)
  }
  fn sync_trace_flag(&self, enabled: bool) {
    self.tracer.active.store(enabled, Ordering::Release);
    for s in &self.shards {
      s.store.set_trace_active(enabled);
    }
  }
  fn set_tracing(&self, enabled: bool) {
    let mut st = lock(&self.tracer.state);
    let was = st.manual_enabled || st.sessions > 0;
    st.manual_enabled = enabled;
    let now = st.manual_enabled || st.sessions > 0;
    if was != now {
      self.sync_trace_flag(now);
    }
  }
  fn start_trace_session(self: &Arc<Self>, scope: Scope) -> EventTraceSession {
    let mut st = lock(&self.tracer.state);
    let was = st.manual_enabled || st.sessions > 0;
    st.sessions += 1;
    let start_seq = st.base_seq + st.dispatches.len() as u64;
    if !was {
      self.sync_trace_flag(true);
    }
    EventTraceSession { bus: Arc::clone(self), start_seq: AtomicU64::new(start_seq), scope }
  }
  fn end_trace_session(&self) {
    let mut st = lock(&self.tracer.state);
    st.sessions = st.sessions.saturating_sub(1);
    let now = st.manual_enabled || st.sessions > 0;
    if !now {
      self.sync_trace_flag(false);
      st.base_seq += st.dispatches.len() as u64;
      st.dispatches.clear();
      st.manual_start_seq = st.base_seq;
    }
  }
  fn trace_limit(&self) -> usize {
    lock(&self.tracer.state).max_dispatches
  }
  fn set_trace_limit(&self, limit: usize) {
    let mut st = lock(&self.tracer.state);
    st.max_dispatches = limit;
    while st.dispatches.len() > limit {
      st.dispatches.pop_front();
      st.base_seq += 1;
    }
  }
  #[cold]
  fn record_trace(&self, report: DispatchReport) {
    if !self.is_tracing() {
      return;
    }
    let mut st = lock(&self.tracer.state);
    if !(st.manual_enabled || st.sessions > 0) || st.max_dispatches == 0 {
      return;
    }
    while st.dispatches.len() >= st.max_dispatches {
      st.dispatches.pop_front();
      st.base_seq += 1;
    }
    st.dispatches.push_back(report);
  }
  #[cold]
  fn record_orphan_trace(&self, event: &str) {
    self.record_trace(DispatchReport { event: event.to_owned(), called: Vec::new(), skipped: Vec::new(), stopped_by: None, total_duration: Duration::ZERO });
  }
  #[cold]
  fn record_skipped_trace(&self, event_hash: u64, event: &str, scope: &Scope, sync_only: bool) {
    let mut skipped = Vec::new();
    if let Some(entries) = self.merged_entries_hashed(event_hash, event) {
      for h in entries.iter() {
        if sync_only && h.is_async_wildcard() {
          continue;
        }
        if let Err(reason) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(event, reason));
        }
      }
    }
    self.record_trace(DispatchReport { event: event.to_owned(), called: Vec::new(), skipped, stopped_by: None, total_duration: Duration::ZERO });
  }
  fn clear_manual_trace(&self) {
    let mut st = lock(&self.tracer.state);
    if st.sessions == 0 {
      st.base_seq += st.dispatches.len() as u64;
      st.dispatches.clear();
      st.manual_start_seq = st.base_seq;
    } else {
      st.manual_start_seq = st.base_seq + st.dispatches.len() as u64;
    }
  }
  fn all_live_listeners(&self, called_ids: Option<&FastSet<u64>>, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
    let mut out = Vec::new();
    let mut push_entries = |entries: &[Arc<HookEntry>], name: &str| {
      for h in entries {
        if h.is_alive() && called_ids.is_none_or(|ids| !ids.contains(&h.id)) {
          let matches_scope = h.matches(scope);
          if !only_matching || matches_scope {
            out.push(h.to_info(name, matches_scope));
          }
        }
      }
    };
    for shard in &self.shards {
      shard.load_snap().for_each(|k, s| push_entries(&s.entries, k));
    }
    if self.wildcards.count() > 0 {
      let idx = self.wildcards.load_index();
      push_entries(&idx.catch_all, "**");
      push_entries(&idx.single_any, "*");
      idx.for_each_pattern(|pattern, entries| push_entries(entries, pattern));
    }
    out.sort_unstable_by_key(|info| info.id);
    out
  }
  fn build_trace_report(&self, start_seq: Option<u64>, scope: &Scope) -> EventTraceReport {
    let dispatches: Vec<DispatchReport> = {
      let st = lock(&self.tracer.state);
      let effective_start = start_seq.unwrap_or(st.manual_start_seq);
      let offset = effective_start.saturating_sub(st.base_seq) as usize;
      if offset < st.dispatches.len() { st.dispatches.iter().skip(offset).cloned().collect() } else { Vec::new() }
    };
    let mut called = Vec::new();
    let mut skipped = Vec::new();
    let mut orphaned_events = Vec::new();
    let mut orphaned_seen = FastSet::default();
    let mut called_ids = FastSet::default();
    let mut total_duration = Duration::ZERO;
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
    let not_called = self.all_live_listeners(Some(&called_ids), scope, false);
    EventTraceReport { dispatches, called, not_called, skipped, orphaned_events, total_duration }
  }
  #[inline]
  fn shard_idx_hashed(&self, name_hash: u64) -> usize {
    let h = name_hash ^ self.hasher.0;
    ((h ^ (h >> 32)) as usize) & (EVENT_SHARDS - 1)
  }
  #[inline]
  fn shard_hashed(&self, name_hash: u64) -> &EventShard {
    &self.shards[self.shard_idx_hashed(name_hash)]
  }
  #[inline]
  fn has_any_hooks(&self) -> bool {
    self.live_hooks.load(Ordering::Acquire) > 0
  }
  #[inline]
  fn set_shards_wild_active(&self, active: bool) {
    for s in self.shards.iter() {
      s.store.set_wild_active(active);
    }
  }
  #[inline(always)]
  fn inc_live(&self, wild: WildcardKind) {
    self.live_hooks.fetch_add(1, Ordering::AcqRel);
    match wild {
      WildcardKind::None => {}
      WildcardKind::Sync => {
        if self.wildcards.sync_count.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n > 0).then_some(n + 1)).is_err() {
          let _lk = lock(&self.wildcards.sync_lock);
          if self.wildcards.sync_count.load(Ordering::Acquire) == 0 {
            self.set_shards_wild_active(true);
          }
          self.wildcards.sync_count.fetch_add(1, Ordering::AcqRel);
        }
      }
      WildcardKind::Async => _ = self.wildcards.async_count.fetch_add(1, Ordering::AcqRel),
    }
  }
  #[inline(always)]
  fn dec_live(&self, wild: WildcardKind) {
    self.live_hooks.fetch_sub(1, Ordering::AcqRel);
    match wild {
      WildcardKind::None => {}
      WildcardKind::Sync => {
        if self.wildcards.sync_count.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n > 1).then_some(n - 1)).is_err() {
          let _lk = lock(&self.wildcards.sync_lock);
          if self.wildcards.sync_count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.set_shards_wild_active(false);
          }
        }
      }
      WildcardKind::Async => _ = self.wildcards.async_count.fetch_sub(1, Ordering::AcqRel),
    }
  }
  pub(super) fn dispose_hook(&self, entry: &HookEntry) {
    if entry.state.swap(STATE_DEAD, Ordering::SeqCst) != STATE_DEAD {
      if let Some(HookSlot::Exact(name_hash, ..)) = entry.slot.get() {
        let shard = self.shard_hashed(*name_hash);
        shard.dispose_epoch.fetch_add(1, Ordering::SeqCst);
        clear_event_tls_slot(self.id, *name_hash);
        if self.wildcards.count() > 0 {
          self.dispose_epoch.0.fetch_add(1, Ordering::SeqCst);
        }
      } else {
        if entry.is_sync_wildcard() {
          clear_event_tls_bus(self.id);
        }
        self.dispose_epoch.0.fetch_add(1, Ordering::SeqCst);
      }
      entry.clear_abort_sub();
      entry.handler.clear_wildcard();
      self.dec_live(entry.wildcard_kind());
      self.remove_entry(entry);
    }
  }
  #[inline]
  fn once_guard(&self) -> OnceGuard<'_> {
    OnceGuard { bus: self, fired: Vec::new() }
  }
  #[inline]
  fn snapshot_hashed(&self, name_hash: u64, name: &str) -> Option<Arc<HookSnap>> {
    self.shard_hashed(name_hash).load_snap().get(name).cloned()
  }
  #[inline]
  fn with_snap_hashed<R>(&self, name_hash: u64, name: &str, default: R, f: impl FnOnce(&HookSnap) -> R) -> R {
    self.shard_hashed(name_hash).load_snap().get(name).map_or(default, |s| f(s))
  }
  #[inline]
  fn with_snap<R>(&self, name: &str, default: R, f: impl FnOnce(&HookSnap) -> R) -> R {
    self.with_snap_hashed(hash_str_const(name), name, default, f)
  }
  #[inline]
  fn matching_wildcards(&self, name: &str) -> Vec<Arc<HookEntry>> {
    if self.wildcards.count() == 0 { Vec::new() } else { self.wildcards.load_index().collect_matching(name) }
  }
  fn merged_entries_hashed(&self, name_hash: u64, name: &str) -> Option<MergedEntries> {
    let shard = self.shard_hashed(name_hash);
    let snap = shard.load_snap().get(name).cloned();
    if let Some(s) = snap {
      if let Some(merged) = s.load_wild_merged(name, &self.wildcards, &self.dispose_epoch.0, false) {
        return Some(MergedEntries::Merged(merged));
      }
      return (!s.entries.is_empty()).then_some(MergedEntries::Exact(s));
    }
    let wild = self.matching_wildcards(name);
    (!wild.is_empty()).then_some(MergedEntries::Owned(wild))
  }
  fn merged_entries(&self, name: &str) -> Option<MergedEntries> {
    self.merged_entries_hashed(hash_str_const(name), name)
  }
  #[inline]
  fn exact_count(&self, name: &str) -> usize {
    self.with_snap(name, 0, |s| if s.has_capped { s.entries.iter().filter(|h| h.is_alive()).count() } else { s.entries.len() })
  }
  #[inline]
  fn has_exact_in_scope(&self, name: &str, scope: &Scope) -> bool {
    self.with_snap(name, false, |s| s.entries.iter().any(|h| h.check_eligible(scope).is_ok()))
  }
  fn has_any_for(&self, name: &str, scope: &Scope) -> bool {
    self.has_exact_in_scope(name, scope) || (self.wildcards.count() > 0 && self.wildcards.load_index().has_match(name, scope))
  }
  fn has_any_sync_for(&self, name: &str, scope: &Scope) -> bool {
    self.has_exact_in_scope(name, scope) || (self.wildcards.sync_count() > 0 && self.wildcards.load_index().has_sync_match(name, scope))
  }
  #[inline]
  fn count(&self, name: &str) -> usize {
    if self.wildcards.count() == 0 {
      return self.exact_count(name);
    }
    let idx = self.wildcards.load_index();
    if let Ok(wk) = parse_wildcard_pattern(name) {
      return idx.bucket(&wk).iter().filter(|h| h.is_alive()).count();
    }
    self.exact_count(name) + idx.count_matching(name)
  }
  fn event_names(&self) -> Vec<String> {
    let mut names = Vec::new();
    for shard in &self.shards {
      shard.load_snap().for_each(|k, s| {
        if s.entries.iter().any(|h| h.is_alive()) {
          names.push((*k).to_owned());
        }
      });
    }
    if self.wildcards.count() > 0 {
      let idx = self.wildcards.load_index();
      if idx.catch_all.iter().any(|h| h.is_alive()) {
        names.push("**".to_owned());
      }
      if idx.single_any.iter().any(|h| h.is_alive()) {
        names.push("*".to_owned());
      }
      idx.for_each_pattern(|pattern, entries| {
        if entries.iter().any(|h| h.is_alive()) {
          names.push(pattern.as_ref().to_owned());
        }
      });
    }
    names.sort_unstable();
    names.dedup();
    names
  }
  fn map_listener_infos(entries: &[Arc<HookEntry>], fallback_name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
    entries
      .iter()
      .filter(|h| h.is_alive())
      .filter_map(|h| {
        let matches_scope = h.matches(scope);
        (!only_matching || matches_scope).then(|| h.to_info(fallback_name, matches_scope))
      })
      .collect()
  }
  fn listeners(&self, name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
    if let Ok(wk) = parse_wildcard_pattern(name) {
      if self.wildcards.count() == 0 {
        return Vec::new();
      }
      return Self::map_listener_infos(self.wildcards.load_index().bucket(&wk), name, scope, only_matching);
    }
    self.merged_entries(name).map_or_else(Vec::new, |entries| Self::map_listener_infos(&entries, name, scope, only_matching))
  }
  fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> {
    let matches_handle = |h: &HookEntry| h.is_alive() && h.disposable.get().and_then(Weak::upgrade).is_some_and(|e| Arc::ptr_eq(&e, &handle.entry));
    if let Some(p) = self.with_snap(name, None, |snap| snap.entries.iter().find(|h| matches_handle(h)).map(|h| h.priority)) {
      return Some(p);
    }
    if self.wildcards.count() > 0 {
      let idx = self.wildcards.load_index();
      if let Ok(wk) = parse_wildcard_pattern(name) {
        return idx.bucket(&wk).iter().find(|h| matches_handle(h)).map(|h| h.priority);
      }
      return idx.find_matching(name, matches_handle).map(|h| h.priority);
    }
    None
  }
  fn remove_entry(&self, entry: &HookEntry) {
    match entry.slot.get() {
      Some(HookSlot::Exact(name_hash, name, prio)) => {
        let _ = self.shard_hashed(*name_hash).remove(name, *prio, entry);
      }
      Some(HookSlot::Wildcard(wk, prio)) => {
        let _ = self.wildcards.remove(wk, *prio, entry);
      }
      None => {}
    }
  }
  fn cleanup_once(&self, fired: &[Arc<HookEntry>]) {
    if let [h] = fired {
      self.remove_entry(h);
      return;
    }
    let mut by_shard: FastMap<usize, Vec<BatchItem<&'static str>>> = FastMap::default();
    let mut wild_items = Vec::new();
    for h in fired {
      match h.slot.get() {
        Some(HookSlot::Exact(nh, name, prio)) => {
          by_shard.entry(self.shard_idx_hashed(*nh)).or_default().push((*name, *prio, Arc::clone(h)));
        }
        Some(HookSlot::Wildcard(wk, prio)) => wild_items.push((wk.clone(), *prio, Arc::clone(h))),
        None => {}
      }
    }
    for (idx, items) in by_shard {
      let _ = self.shards[idx].remove_batch(&items);
    }
    if !wild_items.is_empty() {
      let _ = self.wildcards.remove_batch(&wild_items);
    }
  }
  #[inline]
  fn is_sync_compatible<E: EventKey<Mode = SyncMode>>(h: &HookEntry) -> bool {
    h.is_sync_wildcard() || (matches!(h.handler, HookHandler::Sync { .. }) && h.payload_ty == TypeId::of::<E::Payload>())
  }
  #[inline]
  fn is_mut_sync_compatible<E: EventKey<Mode = MutSyncMode>>(h: &HookEntry) -> bool {
    h.is_sync_wildcard() || (matches!(h.handler, HookHandler::SyncMut { .. }) && h.payload_ty == TypeId::of::<E::Payload>())
  }
  #[inline]
  fn is_async_compatible<E: EventKey<Mode = AsyncMode>>(h: &HookEntry) -> bool {
    h.is_wildcard() || (matches!(h.handler, HookHandler::Async { .. }) && h.payload_ty == TypeId::of::<E::Payload>())
  }
  #[inline]
  fn dispatch_wildcard_slot<E: EventKey>(slot: &ArcSwapOption<WildcardFn>, payload: &E::Payload) -> Result<(), CoreError> {
    match slot.load().as_deref() {
      Some(f) => f(&WildcardEvent { name: E::NAME, payload }),
      None => Ok(()),
    }
  }
  fn dispatch_wildcard<E: EventKey>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(slot) => Self::dispatch_wildcard_slot::<E>(slot, payload),
      _ => Err(mismatch_err::<E>(h, EventListenerKind::Wildcard, "output")),
    }
  }
  #[inline]
  fn dispatch_sync<E: EventKey<Mode = SyncMode>>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Sync { typed, .. } if h.payload_ty == TypeId::of::<E::Payload>() => match typed.downcast_ref::<TypedSyncEmit<E::Payload>>() {
        Some(f) => catch_sync(E::NAME, || f(payload).map_or(Ok(()), |e| Err(CoreError::Custom(e.0)))),
        None => Err(mismatch_err::<E>(h, EventListenerKind::Sync, "output")),
      },
      HookHandler::Wildcard(slot) => Self::dispatch_wildcard_slot::<E>(slot, payload),
      _ => Err(mismatch_err::<E>(h, EventListenerKind::Sync, "output")),
    }
  }
  #[inline]
  fn dispatch_mut_sync<E: EventKey<Mode = MutSyncMode>>(h: &HookEntry, payload: &mut E::Payload, control: &mut EventControl) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::SyncMut { typed, .. } if h.payload_ty == TypeId::of::<E::Payload>() => match typed.downcast_ref::<TypedMutSync<E::Payload>>() {
        Some(f) => catch_sync(E::NAME, || f(payload, control).map_or(Ok(()), |e| Err(CoreError::Custom(e.0)))),
        None => Err(mismatch_err::<E>(h, EventListenerKind::MutSync, "output")),
      },
      HookHandler::Wildcard(slot) => Self::dispatch_wildcard_slot::<E>(slot, payload),
      _ => Err(mismatch_err::<E>(h, EventListenerKind::MutSync, "output")),
    }
  }
  async fn dispatch_async<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: &E::Payload, payload_any: AnyArc) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(slot) => Self::dispatch_wildcard_slot::<E>(slot, payload),
      HookHandler::AsyncWildcard(slot) => {
        let Some(f) = slot.load_full() else { return Ok(()) };
        f(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await
      }
      HookHandler::Async { emit, typed, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(typed.as_ref(), payload_any).await,
      _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
    }
  }
  #[cold]
  fn agg_one(name: &str, err: ErrMsg) -> AggregateError {
    AggregateError::new(name, vec![err.0])
  }
  #[cold]
  fn agg_panic(name: &str, payload: Box<dyn Any + Send>) -> AggregateError {
    AggregateError::new(name, vec![CoreError::from_panic(payload, name).to_string()])
  }
  #[cold]
  fn push_err(errors: &mut Option<Box<ErrList>>, msg: String) {
    errors.get_or_insert_with(|| Box::new(ErrList(Vec::new()))).0.push(msg);
  }
  #[cold]
  fn agg_many(name: &str, errs: ErrList) -> AggregateError {
    AggregateError::new(name, errs.0)
  }
  #[inline]
  fn finish_err_list<T>(name: &str, ok: T, errs: Option<Box<ErrList>>) -> Result<T, AggregateError> {
    match errs {
      None => Ok(ok),
      Some(errs) => Err(Self::agg_many(name, *errs)),
    }
  }
  #[inline(always)]
  fn run_fast_slice<const TLS_HIT: bool, F, S>(
    ctx: FastSliceCtx<'_>, fast: &FastSlice<F>, state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, AggregateError> {
    match fast {
      FastSlice::One { entry, f } => {
        if (!ctx.snap.all_unscoped && ctx.snap.scopes.first().map_or_else(|| !entry.matches(ctx.scope), |s| !s.matches(ctx.scope.0.as_slice())))
          || (ctx.bus_disp_ep.load(Ordering::Acquire) != ctx.snap.dispose_epoch && !entry.is_alive())
        {
          return Ok(0);
        }
        match std::panic::catch_unwind(AssertUnwindSafe(|| call(f, state))) {
          Ok(None) => Ok(1),
          Ok(Some(err)) => Err(Self::agg_one(ctx.name, *err)),
          Err(p) => Err(Self::agg_panic(ctx.name, p)),
        }
      }
      FastSlice::Many { entries, fns } => {
        if ctx.snap.all_unscoped {
          Self::run_fast_many_unscoped::<F, S>(ctx, entries, fns, state, call, stopped)
        } else {
          Self::run_fast_many_scoped::<F, S>(ctx, entries, fns, state, call, stopped)
        }
      }
    }
  }
  fn run_fast_many_unscoped<F, S>(
    ctx: FastSliceCtx<'_>, entries: &[Arc<HookEntry>], fns: &[F], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, AggregateError> {
    assert_eq!(entries.len(), fns.len());
    let len = fns.len();
    let (name, bus_disp_ep, snap_disp_ep) = (ctx.name, ctx.bus_disp_ep, ctx.snap.dispose_epoch);
    let mut st: (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while st.0 < len && !stopped(state) {
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (f, e) in fns[st.0..len].iter().zip(&entries[st.0..len]) {
          st.0 += 1;
          if bus_disp_ep.load(Ordering::Acquire) != snap_disp_ep && !e.is_alive() {
            st.1 += 1;
            continue;
          }
          if let Some(err) = call(f, state) {
            Self::push_err(&mut st.2, err.0);
          }
          if stopped(state) {
            break;
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut st.2, CoreError::from_panic(p, name).to_string());
      }
    }
    Self::finish_err_list(name, len - st.1, st.2)
  }
  fn run_fast_many_scoped<F, S>(
    ctx: FastSliceCtx<'_>, entries: &[Arc<HookEntry>], fns: &[F], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, AggregateError> {
    let scopes: &[ScopeTag] = &ctx.snap.scopes;
    assert_eq!(entries.len(), fns.len());
    assert_eq!(entries.len(), scopes.len());
    let len = fns.len();
    let (name, bus_disp_ep, snap_disp_ep, target_scope) = (ctx.name, ctx.bus_disp_ep, ctx.snap.dispose_epoch, ctx.scope.0.as_slice());
    let mut st: (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while st.0 < len && !stopped(state) {
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for ((f, e), &stag) in fns[st.0..len].iter().zip(&entries[st.0..len]).zip(&scopes[st.0..len]) {
          st.0 += 1;
          if !stag.matches(target_scope) || (bus_disp_ep.load(Ordering::Acquire) != snap_disp_ep && !e.is_alive()) {
            st.1 += 1;
            continue;
          }
          if let Some(err) = call(f, state) {
            Self::push_err(&mut st.2, err.0);
          }
          if stopped(state) {
            break;
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut st.2, CoreError::from_panic(p, name).to_string());
      }
    }
    Self::finish_err_list(name, len - st.1, st.2)
  }
  #[inline(always)]
  fn run_fast_sync<P, const TLS_HIT: bool>(name: &str, fast: &FastSync<P>, snap: &HookSnap, payload: &P, bus_disp_ep: &AtomicU64, scope: &Scope) -> Result<usize, AggregateError> {
    Self::run_fast_slice::<TLS_HIT, _, _>(FastSliceCtx { name, snap, bus_disp_ep, scope }, fast, &mut (), |f, _| f(payload), |_| false)
  }
  #[inline(always)]
  fn run_fast_mut_sync<P, const TLS_HIT: bool>(name: &str, fast: &FastMutSync<P>, snap: &HookSnap, payload: &mut P, bus_disp_ep: &AtomicU64, scope: &Scope) -> Result<bool, AggregateError> {
    let mut control = EventControl::default();
    Self::run_fast_slice::<TLS_HIT, _, _>(FastSliceCtx { name, snap, bus_disp_ep, scope }, fast, &mut control, |f, ctrl| f(payload, ctrl), EventControl::is_propagation_stopped)?;
    Ok(control.is_propagation_stopped())
  }
  #[cold]
  fn flush_tls_purge(tls: &EventTls, bus_id: u64) {
    tls.purge_pending.set(false);
    if let Ok(mut slots) = tls.slots.try_borrow_mut() {
      clear_tls_slots(&mut slots, bus_id);
    }
  }
  #[cold]
  fn record_event_tls(&self, tls_idx: usize, shard_idx: usize, tid: TypeId, shard_ver: u64, wild_epoch: u64, make_entry: impl FnOnce() -> EventTlsEntry) {
    if (shard_ver & (1 | TRACE_ACTIVE_BIT)) != 0 || shard_ver == 0 {
      return;
    }
    if (shard_ver & WILD_ACTIVE_BIT) != 0 && wild_epoch == 0 {
      return;
    }
    let _ = EVENT_TLS_CACHE.try_with(|tls| {
      if let Ok(mut slots) = tls.slots.try_borrow_mut() {
        let mut shard_idxs = tls.shard_idxs.get();
        for (i, s) in slots.iter_mut().enumerate() {
          if s.bus_id == self.id && !matches!(s.entry, EventTlsEntry::Empty) {
            let cur_ver = self.shards[shard_idxs[i] as usize].store.version.load(Ordering::Relaxed);
            let cur_wild = if (cur_ver & WILD_ACTIVE_BIT) != 0 { self.wildcards.sync_epoch.load(Ordering::Relaxed) } else { 0 };
            if cur_ver != s.shard_ver || cur_wild != s.wild_epoch {
              *s = EventTlsSlot::empty();
            }
          }
        }
        let slot = &mut slots[tls_idx];
        let mut hits = tls.hits.get();
        if slot.bus_id == self.id && slot.shard_ver == shard_ver && slot.wild_epoch == wild_epoch && slot.tid == tid {
          let h = hits[tls_idx].saturating_add(1);
          hits[tls_idx] = h;
          tls.hits.set(hits);
          if h >= EVENT_TLS_PROMOTE_HITS {
            slot.entry = make_entry();
          }
        } else {
          hits[tls_idx] = 1;
          shard_idxs[tls_idx] = shard_idx as u8;
          tls.hits.set(hits);
          tls.shard_idxs.set(shard_idxs);
          *slot = EventTlsSlot { bus_id: self.id, shard_ver, wild_epoch, tid, entry: EventTlsEntry::Empty };
        }
      }
    });
  }
  #[inline(always)]
  fn lookup_shard_snap<'a>(guard: &'a ShardSnap, name: &'static str) -> Option<&'a Arc<HookSnap>> {
    match guard {
      ShardSnap::Single(k, v) if (std::ptr::eq(k.as_ptr(), name.as_ptr()) && k.len() == name.len()) || *k == name => Some(v),
      ShardSnap::Map(m) => m.get(name),
      ShardSnap::Empty | ShardSnap::Single(..) => None,
    }
  }
  #[inline(always)]
  fn emit_sync_generic<D: SyncEmitter>(&self, scope: &Scope, mut arg: D::Arg<'_>) -> Result<D::Out, AggregateError> {
    let name_hash = const { hash_str_const(D::Key::NAME) };
    let shard_idx = self.shard_idx_hashed(name_hash);
    let shard = &self.shards[shard_idx];
    let ver = shard.store.version.load(Ordering::Acquire);
    if (ver & (1 | FLAG_BITS)) == 0 && ver != 0 {
      let guard = shard.store.snap.load();
      if let Some(snap) = Self::lookup_shard_snap(&guard, D::Key::NAME) {
        return D::run_snap::<true>(self, shard, snap, None, scope, &mut arg);
      }
    } else if (ver & (1 | TRACE_ACTIVE_BIT)) == 0 && (ver & WILD_ACTIVE_BIT) != 0 {
      let wild_epoch = self.wildcards.sync_epoch();
      if wild_epoch != 0 {
        let tls_idx = event_tls_idx(self.id, name_hash);
        let tid = TypeId::of::<D::Key>();
        let hit = EVENT_TLS_CACHE
          .try_with(|tls| {
            let entry = {
              let slots = tls.slots.borrow();
              let slot = &slots[tls_idx];
              if slot.bus_id == self.id && slot.shard_ver == ver && slot.wild_epoch == wild_epoch && slot.tid == tid {
                match &slot.entry {
                  EventTlsEntry::Exact(w) => w.upgrade().map(Ok),
                  EventTlsEntry::Wild(w) => w.upgrade().map(Err),
                  EventTlsEntry::Empty => None,
                }
              } else {
                None
              }
            };
            let res = match entry {
              Some(Ok(snap)) => Some(D::run_snap::<true>(self, shard, &snap, None, scope, &mut arg)),
              Some(Err(wc)) => Some(D::run_wild_cache(self, &wc, scope, &mut arg)),
              None => None,
            };
            if tls.purge_pending.get() {
              Self::flush_tls_purge(tls, self.id);
            }
            res
          })
          .ok()
          .flatten();
        if let Some(res) = hit {
          return res;
        }
      }
    }
    self.emit_sync_miss::<D>(scope, &mut arg, name_hash, shard_idx, (ver & WILD_ACTIVE_BIT) != 0, shard)
  }
  #[inline]
  fn record_snap_tls(&self, key: EventTlsKey, snap: &Arc<HookSnap>, wild: Option<&Arc<WildCache>>) {
    if (key.ver & WILD_ACTIVE_BIT) == 0 || key.wild_epoch == 0 || self.wildcards.sync_epoch() != key.wild_epoch {
      return;
    }
    match wild {
      Some(wc) if wc.merged.is_some() => {
        if wc.epoch == key.wild_epoch && !wc.has_capped {
          self.record_event_tls(key.tls_idx, key.shard_idx, key.tid, key.ver, key.wild_epoch, || EventTlsEntry::Wild(Arc::downgrade(wc)));
        }
      }
      _ => {
        if !snap.has_capped {
          self.record_event_tls(key.tls_idx, key.shard_idx, key.tid, key.ver, key.wild_epoch, || EventTlsEntry::Exact(Arc::downgrade(snap)));
        }
      }
    }
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_miss<D: SyncEmitter>(&self, scope: &Scope, arg: &mut D::Arg<'_>, name_hash: u64, shard_idx: usize, has_wild: bool, shard: &EventShard) -> Result<D::Out, AggregateError> {
    if self.is_tracing() {
      return D::run_traced(self, scope, arg);
    }
    let (guard, ver) = shard.load_snap_versioned();
    let tls_idx = event_tls_idx(self.id, name_hash);
    let tid = TypeId::of::<D::Key>();
    if let Some(snap) = Self::lookup_shard_snap(&guard, D::Key::NAME) {
      if !has_wild && (ver & WILD_ACTIVE_BIT) == 0 && self.wildcards.sync_count() == 0 {
        return D::run_snap::<false>(self, shard, snap, None, scope, arg);
      }
      let cur_epoch = self.wildcards.sync_epoch();
      let tls_key = EventTlsKey { tls_idx, shard_idx, tid, ver, wild_epoch: cur_epoch };
      if cur_epoch != 0 && snap.sync_clean_epoch.load(Ordering::Acquire) == cur_epoch {
        self.record_snap_tls(tls_key, snap, None);
        return D::run_snap::<false>(self, shard, snap, None, scope, arg);
      }
      let cached = snap.sync_wild.load();
      if cached.epoch == cur_epoch {
        self.record_snap_tls(tls_key, snap, Some(&cached));
        return D::run_snap::<false>(self, shard, snap, Some(&cached), scope, arg);
      }
      let snap = Arc::clone(snap);
      drop(cached);
      drop(guard);
      let wild = snap.refresh_wild(D::Key::NAME, &self.wildcards, &self.dispose_epoch.0, true);
      if wild.merged.is_some() {
        self.record_snap_tls(tls_key, &snap, Some(&wild));
      } else if cur_epoch != 0 && snap.sync_clean_epoch.load(Ordering::Acquire) == cur_epoch {
        self.record_snap_tls(tls_key, &snap, None);
      }
      return D::run_snap::<false>(self, shard, &snap, Some(&wild), scope, arg);
    }
    drop(guard);
    if !has_wild && (ver & WILD_ACTIVE_BIT) == 0 && self.wildcards.sync_count() == 0 {
      return Ok(D::EMPTY);
    }
    self.emit_sync_wild_only::<D>(scope, arg, tls_idx, shard_idx, tid, ver)
  }
  #[cold]
  fn emit_sync_wild_only<D: SyncEmitter>(&self, scope: &Scope, arg: &mut D::Arg<'_>, tls_idx: usize, shard_idx: usize, tid: TypeId, ver: u64) -> Result<D::Out, AggregateError> {
    let wc = self.wildcards.load_sync_wild_only(D::Key::NAME, &self.dispose_epoch.0);
    if (ver & WILD_ACTIVE_BIT) != 0 && wc.epoch != 0 && !wc.has_capped && self.wildcards.sync_epoch() == wc.epoch {
      self.record_event_tls(tls_idx, shard_idx, tid, ver, wc.epoch, || EventTlsEntry::Wild(Arc::downgrade(&wc)));
    }
    D::run_wild_cache(self, &wc, scope, arg)
  }
  #[inline]
  fn emit_in_scope_counted<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> Result<usize, AggregateError> {
    self.emit_sync_generic::<SyncDispatch<E>>(scope, payload)
  }
  fn dispatch_sync_no_once<E: EventKey<Mode = SyncMode>>(
    &self, entries: &[Arc<HookEntry>], snap_disp_ep: u64, all_unscoped: bool, scope: &Scope, payload: &E::Payload,
  ) -> Result<usize, AggregateError> {
    let mut st: (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    let len = entries.len();
    let bus_disp_ep = &self.dispose_epoch.0;
    while st.0 < len {
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for h in &entries[st.0..] {
          st.0 += 1;
          if (!all_unscoped && !h.matches(scope)) || (bus_disp_ep.load(Ordering::Acquire) != snap_disp_ep && !h.is_alive()) {
            continue;
          }
          match &h.handler {
            HookHandler::Sync { typed, .. } if h.payload_ty == TypeId::of::<E::Payload>() => {
              st.1 += 1;
              if let Some(f) = typed.downcast_ref::<TypedSyncEmit<E::Payload>>() {
                if let Some(err) = f(payload) {
                  Self::push_err(&mut st.2, err.0);
                }
              } else {
                Self::push_err(&mut st.2, mismatch_err::<E>(h, EventListenerKind::Sync, "output").to_string());
              }
            }
            HookHandler::Wildcard(slot) => {
              st.1 += 1;
              if let Some(f) = slot.load().as_deref()
                && let Err(err) = f(&WildcardEvent { name: E::NAME, payload })
              {
                Self::push_err(&mut st.2, err.to_string());
              }
            }
            HookHandler::AsyncWildcard(_) => {}
            _ => Self::push_err(&mut st.2, mismatch_err::<E>(h, EventListenerKind::Sync, "output").to_string()),
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut st.2, CoreError::from_panic(p, E::NAME).to_string());
      }
    }
    match st.2 {
      None => Ok(st.1),
      Some(errs) => Err(Self::agg_many(E::NAME, *errs)),
    }
  }
  fn dispatch_sync_slice<E: EventKey<Mode = SyncMode>>(&self, entries: &[Arc<HookEntry>], scope: &Scope, payload: &E::Payload) -> Result<usize, AggregateError> {
    let (mut claimed, mut errors, mut guard) = (0usize, Vec::new(), self.once_guard());
    for h in entries {
      if h.is_async_wildcard() || h.check_eligible(scope).is_err() {
        continue;
      }
      if !Self::is_sync_compatible::<E>(h) {
        errors.push(mismatch_err::<E>(h, EventListenerKind::Sync, "output").to_string());
        continue;
      }
      if !h.claim(self, &mut guard.fired, scope) {
        continue;
      }
      claimed += 1;
      if let Err(err) = Self::dispatch_sync::<E>(h, payload) {
        errors.push(err.to_string());
      }
    }
    drop(guard);
    finish_agg(E::NAME, claimed, errors)
  }
  #[inline]
  fn emit_mut_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.emit_sync_generic::<MutSyncDispatch<E>>(scope, payload)
  }
  fn dispatch_mut_sync_slice<E: EventKey<Mode = MutSyncMode>>(&self, entries: &[Arc<HookEntry>], scope: &Scope, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    let (mut control, mut errors, mut guard) = (EventControl::default(), Vec::new(), self.once_guard());
    for h in entries {
      if control.is_propagation_stopped() {
        break;
      }
      if h.is_async_wildcard() || h.check_eligible(scope).is_err() {
        continue;
      }
      if !Self::is_mut_sync_compatible::<E>(h) {
        errors.push(mismatch_err::<E>(h, EventListenerKind::MutSync, "output").to_string());
        continue;
      }
      if h.claim(self, &mut guard.fired, scope)
        && let Err(err) = Self::dispatch_mut_sync::<E>(h, payload, &mut control)
      {
        errors.push(err.to_string());
      }
    }
    drop(guard);
    finish_agg(E::NAME, control.is_propagation_stopped(), errors)
  }
  fn plan_async<F>(&self, name: &str, name_hash: u64, sync_only: bool, extract_fast: impl FnOnce(&HookSnap) -> Option<F>) -> Result<F, Option<MergedEntries>> {
    let shard = self.shard_hashed(name_hash);
    let guard = shard.load_snap();
    if let Some(snap) = guard.get(name) {
      let merged = snap.load_wild_merged(name, &self.wildcards, &self.dispose_epoch.0, sync_only);
      if merged.is_none()
        && let Some(fast) = extract_fast(snap)
      {
        return Ok(fast);
      }
      return Err(if let Some(m) = merged { Some(MergedEntries::Merged(m)) } else { (!snap.entries.is_empty()).then(|| MergedEntries::Exact(Arc::clone(snap))) });
    }
    drop(guard);
    let has_wild = if sync_only { self.wildcards.sync_count() > 0 } else { self.wildcards.count() > 0 };
    if !has_wild {
      return Err(None);
    }
    let wild = self.matching_wildcards(name);
    Err((!wild.is_empty()).then_some(MergedEntries::Owned(wild)))
  }
  async fn emit_mut_async_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> {
    let name_hash = const { hash_str_const(E::NAME) };
    let shard = self.shard_hashed(name_hash);
    let ver = shard.store.version.load(Ordering::Acquire);
    if (ver & (1 | FLAG_BITS)) == 0 && ver != 0 {
      let fast = {
        let guard = shard.store.snap.load();
        Self::lookup_shard_snap(&guard, E::NAME).and_then(|s| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()).map(|f| (Arc::clone(f), s.dispose_epoch)))
      };
      if let Some((slice, snap_ep)) = fast {
        let (mut cur, mut control) = (payload, EventControl::default());
        let shard_ep = &shard.dispose_epoch;
        for (entry, f) in slice.iter() {
          if control.is_propagation_stopped() {
            break;
          }
          if shard_ep.load(Ordering::Acquire) != snap_ep && !entry.is_alive() {
            continue;
          }
          (cur, control) = f(cur, control).await?;
        }
        return Ok((cur, control.is_propagation_stopped()));
      }
    }
    if self.is_tracing() {
      let (res, report) = self.run_mut_async_traced_in_scope::<E>(scope, payload).await;
      let stopped = report.is_propagation_stopped();
      self.record_trace(report);
      return res.map(|p| (p, stopped));
    }
    let entries = match self.plan_async(E::NAME, const { hash_str_const(E::NAME) }, true, |s| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()).cloned()) {
      Ok(slice) => {
        let (mut cur, mut control) = (payload, EventControl::default());
        for (entry, f) in slice.iter() {
          if control.is_propagation_stopped() {
            break;
          }
          if !entry.is_alive() {
            continue;
          }
          (cur, control) = f(cur, control).await?;
        }
        return Ok((cur, control.is_propagation_stopped()));
      }
      Err(Some(entries)) => entries,
      Err(None) => return Ok((payload, false)),
    };
    let (mut cur, mut control, mut guard) = (payload, EventControl::default(), self.once_guard());
    for h in entries.iter() {
      if control.is_propagation_stopped() {
        break;
      }
      if h.is_async_wildcard() || h.check_eligible(scope).is_err() {
        continue;
      }
      if h.is_sync_wildcard() {
        if !h.claim(self, &mut guard.fired, scope) {
          continue;
        }
        Self::dispatch_wildcard::<E>(h, &cur)?;
      } else {
        let HookHandler::AsyncMut { typed, .. } = &h.handler else {
          return Err(mismatch_err::<E>(h, EventListenerKind::MutAsync, "output"));
        };
        let Some(f) = typed.downcast_ref::<TypedAsyncMut<E::Payload>>() else {
          return Err(mismatch_err::<E>(h, EventListenerKind::MutAsync, "output"));
        };
        if !h.claim(self, &mut guard.fired, scope) {
          continue;
        }
        (cur, control) = f(cur, control).await?;
      }
    }
    drop(guard);
    Ok((cur, control.is_propagation_stopped()))
  }
  async fn run_fast_async_one<P>(name: &str, entry: &HookEntry, f: &TypedAsyncEmit<P>, payload: Arc<P>) -> Result<(), AggregateError> {
    if !entry.is_alive() {
      return Ok(());
    }
    f(payload).await.map_err(|err| Self::agg_one(name, ErrMsg(err.to_string())))
  }
  async fn emit_async_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    let name_hash = const { hash_str_const(E::NAME) };
    let shard = self.shard_hashed(name_hash);
    let ver = shard.store.version.load(Ordering::Acquire);
    if (ver & (1 | FLAG_BITS)) == 0 && ver != 0 {
      let fast = {
        let guard = shard.store.snap.load();
        Self::lookup_shard_snap(&guard, E::NAME).and_then(|s| s.fast.as_ref().and_then(|a| Arc::clone(a).downcast::<FastAsync<E::Payload>>().ok()).map(|f| (f, s.dispose_epoch)))
      };
      if let Some((fast, snap_ep)) = fast {
        let shard_ep = &shard.dispose_epoch;
        return match fast.as_ref() {
          FastSlice::One { entry, f } => {
            if shard_ep.load(Ordering::Acquire) != snap_ep && !entry.is_alive() {
              return Ok(());
            }
            f(payload).await.map_err(|err| Self::agg_one(E::NAME, ErrMsg(err.to_string())))
          }
          FastSlice::Many { entries, fns } => {
            let mut errors: Option<Box<ErrList>> = None;
            if let Some((last_f, init_fns)) = fns.split_last() {
              for (e, f) in entries.iter().zip(init_fns) {
                if shard_ep.load(Ordering::Acquire) != snap_ep && !e.is_alive() {
                  continue;
                }
                if let Err(err) = f(Arc::clone(&payload)).await {
                  Self::push_err(&mut errors, err.to_string());
                }
              }
              if (shard_ep.load(Ordering::Acquire) == snap_ep || entries[init_fns.len()].is_alive())
                && let Err(err) = last_f(payload).await
              {
                Self::push_err(&mut errors, err.to_string());
              }
            }
            Self::finish_err_list(E::NAME, (), errors)
          }
        };
      }
    }
    self.emit_async_slow::<E>(scope, payload).await
  }
  #[cold]
  fn emit_async_slow<'a, E: EventKey<Mode = AsyncMode>>(&'a self, scope: &'a Scope, payload: Arc<E::Payload>) -> BoxFuture<'a, Result<(), AggregateError>> {
    Box::pin(async move {
      if self.is_tracing() {
        let report = self.emit_async_traced_in_scope::<E>(scope, payload).await;
        self.record_trace(report.clone());
        return report.into_result().map(|_| ());
      }
      let entries = match self.plan_async(E::NAME, const { hash_str_const(E::NAME) }, false, |s| s.fast.as_ref().and_then(|a| Arc::clone(a).downcast::<FastAsync<E::Payload>>().ok())) {
        Ok(fast) => {
          return match fast.as_ref() {
            FastSlice::One { entry, f, .. } => Self::run_fast_async_one(E::NAME, entry, f, payload).await,
            FastSlice::Many { entries, fns, .. } => {
              let mut errors: Option<Box<ErrList>> = None;
              if let Some((last_f, init_fns)) = fns.split_last() {
                for (e, f) in entries.iter().zip(init_fns) {
                  if !e.is_alive() {
                    continue;
                  }
                  if let Err(err) = f(Arc::clone(&payload)).await {
                    Self::push_err(&mut errors, err.to_string());
                  }
                }
                if entries[init_fns.len()].is_alive()
                  && let Err(err) = last_f(payload).await
                {
                  Self::push_err(&mut errors, err.to_string());
                }
              }
              Self::finish_err_list(E::NAME, (), errors)
            }
          };
        }
        Err(Some(entries)) => entries,
        Err(None) => return Ok(()),
      };
      let (payload_any, mut errors, mut guard): (AnyArc, Vec<String>, _) = (Arc::clone(&payload) as AnyArc, Vec::new(), self.once_guard());
      for h in entries.iter() {
        if h.check_eligible(scope).is_err() {
          continue;
        }
        if !Self::is_async_compatible::<E>(h) {
          errors.push(mismatch_err::<E>(h, EventListenerKind::Async, "output").to_string());
          continue;
        }
        if !h.claim(self, &mut guard.fired, scope) {
          continue;
        }
        if let Err(err) = Self::dispatch_async::<E>(h, payload.as_ref(), Arc::clone(&payload_any)).await {
          errors.push(err.to_string());
        }
      }
      drop(guard);
      finish_agg(E::NAME, (), errors)
    })
  }
  async fn drain_bounded<Fut: Future>(futs: &mut futures_util::stream::FuturesUnordered<Fut>, limit: usize, mut on_item: impl FnMut(Fut::Output)) {
    while futs.len() >= limit {
      if let Some(item) = futs.next().await {
        on_item(item);
      }
    }
  }
  async fn emit_async_parallel_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
    if self.is_tracing() {
      let total_t = TraceTimer::start();
      let limit = concurrency.max(1);
      let (payload_any, mut called, mut skipped, mut errors, mut guard): (AnyArc, _, _, _, _) = (Arc::clone(&payload) as AnyArc, Vec::new(), Vec::new(), Vec::new(), self.once_guard());
      if let Some(entries) = self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME) {
        let mut futs = futures_util::stream::FuturesUnordered::new();
        let mut record = |trace: ListenerTrace| {
          if let Some(err) = &trace.error {
            errors.push(err.clone());
          }
          called.push(trace);
        };
        for h in entries.iter() {
          Self::drain_bounded(&mut futs, limit, &mut record).await;
          if let Err(reason) = h.check_eligible(scope) {
            skipped.push(h.to_skipped(E::NAME, reason));
            continue;
          }
          if !Self::is_async_compatible::<E>(h) {
            let msg = mismatch_err::<E>(h, EventListenerKind::Async, "output").to_string();
            record(h.to_trace(E::NAME, Duration::ZERO, false, Some(msg)));
            continue;
          }
          if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
            skipped.push(h.to_skipped(E::NAME, reason));
            continue;
          }
          let (h, pr, pa) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any));
          futs.push(async move {
            let t = TraceTimer::start();
            let res = Self::dispatch_async::<E>(&h, pr.as_ref(), pa).await;
            h.to_trace(E::NAME, t.elapsed(), false, res.err().map(|e| e.to_string()))
          });
        }
        Self::drain_bounded(&mut futs, 1, &mut record).await;
      }
      drop(guard);
      self.record_trace(DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by: None, total_duration: total_t.elapsed() });
      return finish_agg(E::NAME, (), errors);
    }
    let entries = match self.plan_async(E::NAME, const { hash_str_const(E::NAME) }, false, |s| s.fast.as_ref().and_then(|a| Arc::clone(a).downcast::<FastAsync<E::Payload>>().ok())) {
      Ok(fast) => {
        return match fast.as_ref() {
          FastSlice::One { entry, f, .. } => Self::run_fast_async_one(E::NAME, entry, f, payload).await,
          FastSlice::Many { entries, fns, .. } => {
            let limit = concurrency.max(1);
            let mut errors: Option<Box<ErrList>> = None;
            if limit <= 32 {
              let mut active: Vec<BoxFuture<'static, Result<(), CoreError>>> = Vec::with_capacity(limit.min(entries.len()));
              let mut next_idx = 0usize;
              poll_fn(|cx| {
                loop {
                  while active.len() < limit && next_idx < entries.len() {
                    let i = next_idx;
                    next_idx += 1;
                    if entries[i].is_alive() {
                      active.push(fns[i](Arc::clone(&payload)));
                    }
                  }
                  if active.is_empty() {
                    return Poll::Ready(());
                  }
                  let mut progressed = false;
                  let mut idx = 0;
                  while idx < active.len() {
                    match active[idx].as_mut().poll(cx) {
                      Poll::Ready(res) => {
                        if let Err(err) = res {
                          Self::push_err(&mut errors, err.to_string());
                        }
                        drop(active.swap_remove(idx));
                        progressed = true;
                      }
                      Poll::Pending => idx += 1,
                    }
                  }
                  if !progressed {
                    return Poll::Pending;
                  }
                }
              })
              .await;
              return Self::finish_err_list(E::NAME, (), errors);
            }
            let mut futs = futures_util::stream::FuturesUnordered::new();
            let mut on_res = |res: Result<(), CoreError>| {
              if let Err(err) = res {
                Self::push_err(&mut errors, err.to_string());
              }
            };
            for i in 0..entries.len() {
              if !entries[i].is_alive() {
                continue;
              }
              futs.push(fns[i](Arc::clone(&payload)));
              Self::drain_bounded(&mut futs, limit, &mut on_res).await;
            }
            Self::drain_bounded(&mut futs, 1, &mut on_res).await;
            Self::finish_err_list(E::NAME, (), errors)
          }
        };
      }
      Err(Some(entries)) => entries,
      Err(None) => return Ok(()),
    };
    let limit = concurrency.max(1);
    let (payload_any, mut errors, mut guard): (AnyArc, Vec<String>, _) = (Arc::clone(&payload) as AnyArc, Vec::new(), self.once_guard());
    let mut futs = futures_util::stream::FuturesUnordered::new();
    let mut on_res = |res: Result<(), CoreError>| {
      if let Err(err) = res {
        errors.push(err.to_string());
      }
    };
    for h in entries.iter() {
      Self::drain_bounded(&mut futs, limit, &mut on_res).await;
      if h.check_eligible(scope).is_err() {
        continue;
      }
      if !Self::is_async_compatible::<E>(h) {
        on_res(Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")));
        continue;
      }
      if !h.claim(self, &mut guard.fired, scope) {
        continue;
      }
      let (h, pr, pa) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any));
      futs.push(async move { Self::dispatch_async::<E>(&h, pr.as_ref(), pa).await });
    }
    Self::drain_bounded(&mut futs, 1, &mut on_res).await;
    drop(guard);
    finish_agg(E::NAME, (), errors)
  }
  fn run_traced_sync(
    &self, event_hash: u64, event: &str, scope: &Scope, mut check: impl FnMut(&HookEntry) -> Result<(), CoreError>, mut dispatch: impl FnMut(&HookEntry, &mut EventControl) -> Result<(), CoreError>,
  ) -> DispatchReport {
    let total_t = TraceTimer::start();
    let (mut called, mut skipped, mut control, mut stopped_by, mut guard) = (Vec::new(), Vec::new(), EventControl::default(), None, self.once_guard());
    let mut run_entries =
      |entries: &[Arc<HookEntry>], called: &mut Vec<ListenerTrace>, skipped: &mut Vec<SkippedListener>, control: &mut EventControl, stopped_by: &mut Option<u64>, fired: &mut Vec<Arc<HookEntry>>| {
        called.reserve(entries.len());
        for h in entries {
          if h.is_async_wildcard() {
            continue;
          }
          if control.is_propagation_stopped() {
            skipped.push(h.to_skipped(event, h.stopped_skip_reason(scope)));
            continue;
          }
          if let Err(reason) = h.check_eligible(scope) {
            skipped.push(h.to_skipped(event, reason));
            continue;
          }
          if let Err(err) = check(h) {
            called.push(h.to_trace(event, Duration::ZERO, false, Some(err.to_string())));
            continue;
          }
          if let Err(reason) = h.claim_traced(self, fired, scope) {
            skipped.push(h.to_skipped(event, reason));
            continue;
          }
          let t = TraceTimer::start();
          let res = dispatch(h, control);
          let stopped_now = control.is_propagation_stopped() && stopped_by.is_none();
          if stopped_now {
            *stopped_by = Some(h.id);
          }
          called.push(h.to_trace(event, t.elapsed(), stopped_now, res.err().map(|e| e.to_string())));
        }
      };
    if self.wildcards.sync_count() == 0 {
      let sguard = self.shard_hashed(event_hash).load_snap();
      if let Some(snap) = sguard.get(event) {
        run_entries(&snap.entries, &mut called, &mut skipped, &mut control, &mut stopped_by, &mut guard.fired);
      }
    } else if let Some(entries) = self.merged_entries_hashed(event_hash, event) {
      run_entries(&entries, &mut called, &mut skipped, &mut control, &mut stopped_by, &mut guard.fired);
    }
    drop(guard);
    DispatchReport { event: event.to_owned(), called, skipped, stopped_by, total_duration: total_t.elapsed() }
  }
  fn emit_traced_in_scope<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> DispatchReport {
    let event_hash = const { hash_str_const(E::NAME) };
    if self.wildcards.sync_count() == 0 {
      let total_t = TraceTimer::start();
      let sguard = self.shard_hashed(event_hash).load_snap();
      if let Some(snap) = sguard.get(E::NAME)
        && let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastSync<E::Payload>>())
      {
        let mut called = Vec::with_capacity(snap.entries.len());
        let mut skipped = Vec::new();
        let all_unscoped = snap.all_unscoped;
        let mut prev_t = total_t;
        let target_scope = scope.0.as_slice();
        let run_one = |h: &HookEntry, stag: Option<ScopeTag>, f: &TypedSyncEmit<E::Payload>, called: &mut Vec<ListenerTrace>, skipped: &mut Vec<SkippedListener>, prev_t: &mut TraceTimer| {
          if !all_unscoped && stag.map_or_else(|| !h.matches(scope), |s| !s.matches(target_scope)) {
            skipped.push(h.to_skipped(E::NAME, SkipReason::OutOfScope));
            return;
          }
          if !h.is_alive() {
            skipped.push(h.to_skipped(E::NAME, SkipReason::AlreadyFiredOrDisposed));
            return;
          }
          let err = match std::panic::catch_unwind(AssertUnwindSafe(|| f(payload))) {
            Ok(None) => None,
            Ok(Some(e)) => Some(e.0),
            Err(p) => Some(CoreError::from_panic(p, E::NAME).to_string()),
          };
          let now = TraceTimer::start();
          called.push(h.to_trace(E::NAME, now.duration_since(*prev_t), false, err));
          *prev_t = now;
        };
        match fast {
          FastSlice::One { entry, f } => run_one(entry, snap.scopes.first().copied(), f, &mut called, &mut skipped, &mut prev_t),
          FastSlice::Many { entries, fns } => {
            for (i, (h, f)) in entries.iter().zip(fns.iter()).enumerate() {
              run_one(h, snap.scopes.get(i).copied(), f, &mut called, &mut skipped, &mut prev_t);
            }
          }
        }
        let total_duration = if called.is_empty() { total_t.elapsed() } else { prev_t.duration_since(total_t) };
        return DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by: None, total_duration };
      }
    }
    self.run_traced_sync(
      event_hash,
      E::NAME,
      scope,
      |h| Self::is_sync_compatible::<E>(h).then_some(()).ok_or_else(|| mismatch_err::<E>(h, EventListenerKind::Sync, "output")),
      |h, _| Self::dispatch_sync::<E>(h, payload),
    )
  }
  fn emit_mut_traced_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> DispatchReport {
    self.run_traced_sync(
      const { hash_str_const(E::NAME) },
      E::NAME,
      scope,
      |h| Self::is_mut_sync_compatible::<E>(h).then_some(()).ok_or_else(|| mismatch_err::<E>(h, EventListenerKind::MutSync, "output")),
      |h, ctrl| Self::dispatch_mut_sync::<E>(h, payload, ctrl),
    )
  }
  async fn emit_async_traced_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> DispatchReport {
    let total_t = TraceTimer::start();
    let (payload_any, mut called, mut skipped, mut guard): (AnyArc, _, _, _) = (Arc::clone(&payload) as AnyArc, Vec::new(), Vec::new(), self.once_guard());
    if let Some(entries) = self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME) {
      for h in entries.iter() {
        if let Err(reason) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(E::NAME, reason));
          continue;
        }
        if !Self::is_async_compatible::<E>(h) {
          called.push(h.to_trace(E::NAME, Duration::ZERO, false, Some(mismatch_err::<E>(h, EventListenerKind::Async, "output").to_string())));
          continue;
        }
        if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
          skipped.push(h.to_skipped(E::NAME, reason));
          continue;
        }
        let t = TraceTimer::start();
        let res = Self::dispatch_async::<E>(h, payload.as_ref(), Arc::clone(&payload_any)).await;
        called.push(h.to_trace(E::NAME, t.elapsed(), false, res.err().map(|e| e.to_string())));
      }
    }
    drop(guard);
    DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by: None, total_duration: total_t.elapsed() }
  }
  async fn run_mut_async_traced_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> (Result<E::Payload, CoreError>, DispatchReport) {
    let total_t = TraceTimer::start();
    let (mut cur, mut control, mut called, mut skipped, mut stopped_by, mut guard) = (Some(payload), EventControl::default(), Vec::new(), Vec::new(), None, self.once_guard());
    let mut out_err: Option<CoreError> = None;
    if let Some(entries) = self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME) {
      for h in entries.iter() {
        if h.is_async_wildcard() {
          continue;
        }
        if out_err.is_some() {
          skipped.push(h.to_skipped(E::NAME, h.check_eligible(scope).err().unwrap_or(SkipReason::PriorError)));
          continue;
        }
        if control.is_propagation_stopped() {
          skipped.push(h.to_skipped(E::NAME, h.stopped_skip_reason(scope)));
          continue;
        }
        if let Err(reason) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(E::NAME, reason));
          continue;
        }
        if h.is_sync_wildcard() {
          if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
            skipped.push(h.to_skipped(E::NAME, reason));
            continue;
          }
          let t = TraceTimer::start();
          let err = cur.as_ref().and_then(|p| Self::dispatch_wildcard::<E>(h, p).err());
          let err_msg = err.as_ref().map(ToString::to_string);
          if let Some(e) = err {
            cur = None;
            out_err = Some(e);
          }
          called.push(h.to_trace(E::NAME, t.elapsed(), false, err_msg));
        } else if let HookHandler::AsyncMut { typed, .. } = &h.handler
          && let Some(f) = typed.downcast_ref::<TypedAsyncMut<E::Payload>>()
        {
          if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
            skipped.push(h.to_skipped(E::NAME, reason));
            continue;
          }
          let t = TraceTimer::start();
          let Some(payload_val) = cur.take() else { continue };
          match f(payload_val, control).await {
            Ok((next_cur, next_ctrl)) => {
              (cur, control) = (Some(next_cur), next_ctrl);
              let stopped_now = control.is_propagation_stopped() && stopped_by.is_none();
              if stopped_now {
                stopped_by = Some(h.id);
              }
              called.push(h.to_trace(E::NAME, t.elapsed(), stopped_now, None));
            }
            Err(err) => {
              called.push(h.to_trace(E::NAME, t.elapsed(), false, Some(err.to_string())));
              out_err = Some(err);
            }
          }
        } else {
          let err = mismatch_err::<E>(h, EventListenerKind::MutAsync, "output");
          cur = None;
          called.push(h.to_trace(E::NAME, Duration::ZERO, false, Some(err.to_string())));
          out_err = Some(err);
        }
      }
    }
    drop(guard);
    let report = DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by, total_duration: total_t.elapsed() };
    let res = match (cur, out_err) {
      (_, Some(err)) => Err(err),
      (Some(p), None) => Ok(p),
      (None, None) => Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))),
    };
    (res, report)
  }
  async fn emit_mut_async_traced_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> (Option<E::Payload>, DispatchReport) {
    let (res, report) = self.run_mut_async_traced_in_scope::<E>(scope, payload).await;
    (res.ok(), report)
  }
}

impl Context {
  getters! { |s|
    pub fn has_any_hooks(&self) -> bool => s.inner.root.events.has_any_hooks();
    pub fn has_hooks(&self, name: &str) -> bool => s.inner.root.events.count(name) > 0;
    pub fn has_hooks_in_scope(&self, name: &str) -> bool => s.inner.root.events.has_any_for(name, &s.inner.scope);
    pub fn listener_count(&self, name: &str) -> usize => s.inner.root.events.count(name);
    pub fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> => s.inner.root.events.listener_priority(name, handle);
    pub fn event_names(&self) -> Vec<String> => s.inner.root.events.event_names();
    pub fn listeners(&self, name: &str) -> Vec<ListenerInfo> => s.inner.root.events.listeners(name, &s.inner.scope, false);
    pub fn listeners_in_scope(&self, name: &str) -> Vec<ListenerInfo> => s.inner.root.events.listeners(name, &s.inner.scope, true);
    pub fn all_listeners(&self) -> Vec<ListenerInfo> => s.inner.root.events.all_live_listeners(None, &s.inner.scope, false);
    pub fn all_listeners_in_scope(&self) -> Vec<ListenerInfo> => s.inner.root.events.all_live_listeners(None, &s.inner.scope, true);
    pub fn is_event_tracing_enabled(&self) -> bool => s.inner.root.events.is_tracing();
    pub fn event_trace_limit(&self) -> usize => s.inner.root.events.trace_limit();
  }
  pub fn trace_events(&self) -> EventTraceSession {
    self.inner.root.events.start_trace_session(self.inner.scope.clone())
  }
  pub fn set_event_tracing(&self, enabled: bool) {
    self.inner.root.events.set_tracing(enabled);
  }
  pub fn set_event_trace_limit(&self, limit: usize) {
    self.inner.root.events.set_trace_limit(limit);
  }
  pub fn event_trace_report(&self) -> EventTraceReport {
    self.inner.root.events.build_trace_report(None, &self.inner.scope)
  }
  pub fn clear_event_trace(&self) {
    self.inner.root.events.clear_manual_trace();
  }
  pub fn on_error<F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ErrorEvent, _>(l)
  }
  pub fn has_hooks_of<E: EventKey>(&self) -> bool {
    self.has_hooks(E::NAME)
  }
  pub fn has_hooks_in_scope_of<E: EventKey>(&self) -> bool {
    self.has_hooks_in_scope(E::NAME)
  }
  pub fn listener_count_of<E: EventKey>(&self) -> usize {
    self.listener_count(E::NAME)
  }
  pub fn listener_priority_of<E: EventKey>(&self, handle: &Disposable) -> Option<i32> {
    self.listener_priority(E::NAME, handle)
  }
  pub fn listeners_of<E: EventKey>(&self) -> Vec<ListenerInfo> {
    self.listeners(E::NAME)
  }
  pub fn listeners_in_scope_of<E: EventKey>(&self) -> Vec<ListenerInfo> {
    self.listeners_in_scope(E::NAME)
  }
  #[inline]
  fn lazy_emit_has_listeners(&self, name_hash: u64, name: &str, sync_only: bool) -> bool {
    let bus = &self.inner.root.events;
    let has = if sync_only { bus.has_any_sync_for(name, &self.inner.scope) } else { bus.has_any_for(name, &self.inner.scope) };
    if !has && bus.is_tracing() {
      bus.record_skipped_trace(name_hash, name, &self.inner.scope, sync_only);
    }
    has
  }
  #[inline]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_in_scope_counted::<E>(&self.inner.scope, payload).map(|_| ())
  }
  pub fn emit_with<E: EventKey<Mode = SyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> {
    if !self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, true) {
      return Ok(());
    }
    let payload = make_payload();
    self.emit::<E>(&payload)
  }
  #[inline]
  pub fn emit_mut<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.inner.root.events.emit_mut_in_scope::<E>(&self.inner.scope, payload)
  }
  pub fn emit_mut_with<E: EventKey<Mode = MutSyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> {
    if !self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, true) {
      return Ok(None);
    }
    let mut payload = make_payload();
    let stopped = self.emit_mut::<E>(&mut payload)?;
    Ok(Some((payload, stopped)))
  }
  pub async fn emit_mut_async<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> {
    self.inner.root.events.emit_mut_async_in_scope::<E>(&self.inner.scope, payload).await
  }
  pub async fn emit_mut_async_with<E: EventKey<Mode = MutAsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> {
    if !self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, true) {
      return Ok(None);
    }
    self.emit_mut_async::<E>(make_payload()).await.map(Some)
  }
  pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async_in_scope::<E>(&self.inner.scope, payload).await
  }
  pub async fn emit_async_with<E: EventKey<Mode = AsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> {
    if !self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, false) {
      return Ok(());
    }
    self.emit_async::<E>(Arc::new(make_payload())).await
  }
  pub async fn emit_async_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async_parallel_in_scope::<E>(&self.inner.scope, payload, concurrency).await
  }
  pub fn emit_traced<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> DispatchReport {
    let report = self.inner.root.events.emit_traced_in_scope::<E>(&self.inner.scope, payload);
    if self.inner.root.events.is_tracing() {
      self.inner.root.events.record_trace(report.clone());
    }
    report
  }
  pub fn emit_mut_traced<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> DispatchReport {
    let report = self.inner.root.events.emit_mut_traced_in_scope::<E>(&self.inner.scope, payload);
    if self.inner.root.events.is_tracing() {
      self.inner.root.events.record_trace(report.clone());
    }
    report
  }
  pub async fn emit_async_traced<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> DispatchReport {
    let report = self.inner.root.events.emit_async_traced_in_scope::<E>(&self.inner.scope, payload).await;
    if self.inner.root.events.is_tracing() {
      self.inner.root.events.record_trace(report.clone());
    }
    report
  }
  pub async fn emit_mut_async_traced<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> (Option<E::Payload>, DispatchReport) {
    let (res, report) = self.inner.root.events.emit_mut_async_traced_in_scope::<E>(&self.inner.scope, payload).await;
    if self.inner.root.events.is_tracing() {
      self.inner.root.events.record_trace(report.clone());
    }
    (res, report)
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
    let raw: TypedMutSync<E::Payload> = Arc::new(move |p, ctrl| match l(p, ctrl) {
      Ok(()) => None,
      Err(e) => Some(Box::new(ErrMsg(e.to_string()))),
    });
    self.register::<E>(HookHandler::SyncMut { typed: Box::new(raw), pack: pack_fast_mut_sync::<E::Payload> }, o, once)
  }
  fn reg_async_mut<
    E: EventKey<Mode = MutAsyncMode>,
    F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static,
  >(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedAsyncMut<E::Payload> = Arc::new(move |p, ctrl| catch_async_call(E::NAME, || l(p, ctrl)));
    self.register::<E>(HookHandler::AsyncMut { typed: Box::new(typed), pack: pack_fast_mut_async::<E::Payload> }, o, once)
  }
  fn reg_cascade<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedAsyncCascade<E::Payload, E::Output> = Arc::new(move |p, next| catch_sync(E::NAME, || Ok(l(p, next))).unwrap_or_else(|e| Box::pin(ready(Err(e)))));
    self.register::<E>(HookHandler::Cascade { typed: Box::new(typed), pack: pack_fast_cascade::<E::Payload, E::Output> }, o, false)
  }
  fn reg_sync<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> {
    let (raw_emit, bail, pack_bail) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      let emit_fn: TypedSyncEmit<E::Payload> = Arc::new(move |p| match l(p) {
        Ok(_) => None,
        Err(e) => Some(Box::new(ErrMsg(e.to_string()))),
      });
      (emit_fn, None, None)
    } else {
      let l = Arc::new(l);
      let l_emit = Arc::clone(&l);
      let bail_fn: TypedSync<E::Payload, E::Output> = Arc::new(move |p: &E::Payload| l(p));
      let emit_fn: TypedSyncEmit<E::Payload> = Arc::new(move |p: &E::Payload| match l_emit(p) {
        Ok(_) => None,
        Err(e) => Some(Box::new(ErrMsg(e.to_string()))),
      });
      (emit_fn, Some(Box::new(bail_fn) as Box<dyn Any + Send + Sync>), Some(pack_fast_bail::<E::Payload, E::Output> as PackFastFn))
    };
    self.register::<E>(HookHandler::Sync { typed: Box::new(raw_emit), pack: pack_fast_sync::<E::Payload>, bail, pack_bail }, o, once)
  }
  fn reg_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let (typed, bail): (TypedAsyncEmit<E::Payload>, Option<Box<dyn Any + Send + Sync>>) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      (Arc::new(move |p| catch_async_unit(E::NAME, || l(p))), None)
    } else {
      let l = Arc::new(l);
      let l_emit = Arc::clone(&l);
      let bail_fn: TypedAsync<E::Payload, E::Output> = Arc::new(move |p| catch_async_call(E::NAME, || l(p)));
      (Arc::new(move |p| catch_async_unit(E::NAME, || l_emit(p))), Some(Box::new(bail_fn)))
    };
    self.register::<E>(HookHandler::Async { emit: erased_async_dispatch::<E>, typed: Box::new(typed), pack: pack_fast_async::<E::Payload>, bail }, o, once)
  }
  fn reg_pattern<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, pat: &str, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> {
    let wk = parse_wildcard_pattern(pat)?;
    self.reg_wildcard(wk, l, once, o)
  }
  fn reg_wildcard<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> {
    let label = wk.effect_label();
    let f: WildcardFn = Box::new(move |ev| catch_sync(ev.name, || l(ev)));
    let handler = HookHandler::Wildcard(ArcSwapOption::from_pointee(f));
    self.register_entry(RegisterSpec { label, target: HookTarget::Wild(wk), payload_ty: TypeId::of::<()>(), payload_name: "WildcardEvent", output_name: "()", once }, handler, o)
  }
  fn reg_pattern_async<F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, pat: &str, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let wk = parse_wildcard_pattern(pat)?;
    self.reg_wildcard_async(wk, l, once, o)
  }
  fn reg_wildcard_async<F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, wk: WildcardKey, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let label = wk.effect_label();
    let f: AsyncWildcardFn = Box::new(move |ev| {
      let name = ev.name;
      catch_async_call(name, || l(ev))
    });
    let handler = HookHandler::AsyncWildcard(ArcSwapOption::from_pointee(f));
    self.register_entry(RegisterSpec { label, target: HookTarget::Wild(wk), payload_ty: TypeId::of::<()>(), payload_name: "AsyncWildcardEvent", output_name: "()", once }, handler, o)
  }
  fn bail_downcast<E: EventKey, T: 'static>(h: &HookEntry, expected: EventListenerKind, get: impl FnOnce(&HookHandler) -> Option<&(dyn Any + Send + Sync)>) -> Result<&T, CoreError> {
    get(&h.handler).and_then(|b| b.downcast_ref::<T>()).ok_or_else(|| mismatch_err::<E>(h, expected, "bail output"))
  }
  pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
    let bus = &self.inner.root.events;
    let scope = &self.inner.scope;
    if bus.is_tracing() {
      let total_t = TraceTimer::start();
      let mut tr = BailTrace::<R>::new();
      let res = bus.with_snap_hashed(const { hash_str_const(E::NAME) }, E::NAME, Ok(None), |snap| {
        let mut guard = bus.once_guard();
        for h in snap.entries.iter() {
          if tr.skip_if_done(h, E::NAME, scope) {
            continue;
          }
          if let Err(reason) = h.check_eligible(scope) {
            tr.skipped.push(h.to_skipped(E::NAME, reason));
            continue;
          }
          let f = match Self::bail_downcast::<E, TypedSync<E::Payload, Option<R>>>(h, EventListenerKind::Sync, |hd| match hd {
            HookHandler::Sync { bail: Some(b), .. } => Some(b.as_ref()),
            _ => None,
          }) {
            Ok(f) => f,
            Err(err) => {
              tr.record(h, E::NAME, Duration::ZERO, Err(err));
              continue;
            }
          };
          if let Err(reason) = h.claim_traced(bus, &mut guard.fired, scope) {
            tr.skipped.push(h.to_skipped(E::NAME, reason));
            continue;
          }
          let t = TraceTimer::start();
          let res = catch_sync(E::NAME, || f(payload));
          tr.record(h, E::NAME, t.elapsed(), res);
        }
        std::mem::replace(&mut tr.out, Ok(None))
      });
      bus.record_trace(tr.into_report(E::NAME, total_t.elapsed()));
      return res;
    }
    let shard = bus.shard_hashed(const { hash_str_const(E::NAME) });
    let sguard = shard.load_snap();
    let Some(snap) = sguard.get(E::NAME) else {
      return Ok(None);
    };
    {
      if let Some(fast) = snap.fast_bail.as_ref().and_then(|a| a.downcast_ref::<FastBail<E::Payload, Option<R>>>()) {
        let bus_ep = &shard.dispose_epoch;
        let snap_ep = snap.dispose_epoch;
        let all_unscoped = snap.all_unscoped;
        let target_scope = scope.0.as_slice();
        return match fast {
          FastSlice::One { entry, f } => {
            if (!all_unscoped && snap.scopes.first().map_or_else(|| !entry.matches(scope), |s| !s.matches(target_scope))) || (bus_ep.load(Ordering::Acquire) != snap_ep && !entry.is_alive()) {
              return Ok(None);
            }
            catch_sync(E::NAME, || f(payload))
          }
          FastSlice::Many { entries, fns } => std::panic::catch_unwind(AssertUnwindSafe(|| {
            if all_unscoped {
              for (i, f) in fns.iter().enumerate() {
                if bus_ep.load(Ordering::Acquire) != snap_ep && entries.get(i).is_none_or(|e| !e.is_alive()) {
                  continue;
                }
                match f(payload) {
                  Ok(None) => continue,
                  res => return res,
                }
              }
            } else {
              for (i, (f, &stag)) in fns.iter().zip(snap.scopes.iter()).enumerate() {
                if !stag.matches(target_scope) || (bus_ep.load(Ordering::Acquire) != snap_ep && entries.get(i).is_none_or(|e| !e.is_alive())) {
                  continue;
                }
                match f(payload) {
                  Ok(None) => continue,
                  res => return res,
                }
              }
            }
            Ok(None)
          }))
          .unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME))),
        };
      }
      let mut guard = bus.once_guard();
      for h in snap.entries.iter() {
        if h.check_eligible(scope).is_err() {
          continue;
        }
        let f = Self::bail_downcast::<E, TypedSync<E::Payload, Option<R>>>(h, EventListenerKind::Sync, |hd| match hd {
          HookHandler::Sync { bail: Some(b), .. } => Some(b.as_ref()),
          _ => None,
        })?;
        if !h.claim(bus, &mut guard.fired, scope) {
          continue;
        }
        match catch_sync(E::NAME, || f(payload)) {
          Ok(None) => continue,
          res => return res,
        }
      }
      Ok(None)
    }
  }
  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    let bus = &self.inner.root.events;
    let scope = &self.inner.scope;
    let Some(snap) = bus.snapshot_hashed(const { hash_str_const(E::NAME) }, E::NAME) else {
      if bus.is_tracing() {
        bus.record_orphan_trace(E::NAME);
      }
      return Ok(None);
    };
    if bus.is_tracing() {
      let total_t = TraceTimer::start();
      let mut tr = BailTrace::<R>::new();
      let mut guard = bus.once_guard();
      for h in snap.entries.iter() {
        if tr.skip_if_done(h, E::NAME, scope) {
          continue;
        }
        if let Err(reason) = h.check_eligible(scope) {
          tr.skipped.push(h.to_skipped(E::NAME, reason));
          continue;
        }
        let f = match Self::bail_downcast::<E, TypedAsync<E::Payload, Option<R>>>(h, EventListenerKind::Async, |hd| match hd {
          HookHandler::Async { bail: Some(b), .. } => Some(b.as_ref()),
          _ => None,
        }) {
          Ok(f) => f,
          Err(err) => {
            tr.record(h, E::NAME, Duration::ZERO, Err(err));
            continue;
          }
        };
        if let Err(reason) = h.claim_traced(bus, &mut guard.fired, scope) {
          tr.skipped.push(h.to_skipped(E::NAME, reason));
          continue;
        }
        let t = TraceTimer::start();
        let res = f(Arc::clone(&payload)).await;
        tr.record(h, E::NAME, t.elapsed(), res);
      }
      drop(guard);
      let out = std::mem::replace(&mut tr.out, Ok(None));
      bus.record_trace(tr.into_report(E::NAME, total_t.elapsed()));
      return out;
    }
    let mut guard = bus.once_guard();
    for h in snap.entries.iter() {
      if h.check_eligible(scope).is_err() {
        continue;
      }
      let f = Self::bail_downcast::<E, TypedAsync<E::Payload, Option<R>>>(h, EventListenerKind::Async, |hd| match hd {
        HookHandler::Async { bail: Some(b), .. } => Some(b.as_ref()),
        _ => None,
      })?;
      if !h.claim(bus, &mut guard.fired, scope) {
        continue;
      }
      match f(Arc::clone(&payload)).await {
        Ok(None) => continue,
        res => return res,
      }
    }
    Ok(None)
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
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let scope = &self.inner.scope;
    let bus = &self.inner.root.events;
    if bus.is_tracing() {
      return self.cascade_async_traced::<E, F>(payload, inner).await;
    }
    let layers = bus.with_snap_hashed(const { hash_str_const(E::NAME) }, E::NAME, None, |snap| {
      if let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()) {
        return Some(Ok((Arc::clone(fast), false, snap.all_unscoped)));
      }
      let mut v = Vec::with_capacity(snap.entries.len());
      for h in snap.entries.iter() {
        if !h.matches(scope) || !h.is_alive() {
          continue;
        }
        let HookHandler::Cascade { typed, .. } = &h.handler else {
          return Some(Err(mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output")));
        };
        let Some(f) = typed.downcast_ref::<TypedAsyncCascade<E::Payload, E::Output>>() else {
          return Some(Err(mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output")));
        };
        v.push((Arc::clone(h), Arc::clone(f)));
      }
      Some(Ok((Arc::from(v), snap.has_capped, snap.all_unscoped)))
    });
    let (layers, has_capped, all_unscoped) = match layers {
      Some(Ok((l, capped, unscoped))) if !l.is_empty() => (l, capped, unscoped),
      Some(Err(e)) => return Err(e),
      _ => return catch_async_res(E::NAME, inner).await,
    };
    if !has_capped {
      let fut = if all_unscoped {
        run_cascade(layers, E::NAME, move |(e, f), make_next| e.is_alive().then(|| f(Arc::clone(&payload), make_next())), inner)
      } else {
        let scope = self.inner.scope.clone();
        run_cascade(layers, E::NAME, move |(e, f), make_next| (e.matches(&scope) && e.is_alive()).then(|| f(Arc::clone(&payload), make_next())), inner)
      };
      return AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME)));
    }
    let scope = self.inner.scope.clone();
    let bus = Arc::clone(&self.inner.root.events);
    let fired = Arc::new(Mutex::new(Vec::<Arc<HookEntry>>::new()));
    let _cleanup = SharedOnceGuard { bus: &bus, fired: Arc::clone(&fired) };
    let fired_cb = Arc::clone(&fired);
    let bus_cb = Arc::clone(&bus);
    let fut = run_cascade(
      layers,
      E::NAME,
      move |(e, f), make_next| {
        let ok = {
          let mut fl = lock(&fired_cb);
          e.claim(&bus_cb, &mut fl, &scope)
        };
        ok.then(|| f(Arc::clone(&payload), make_next()))
      },
      inner,
    );
    AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME)))
  }
  #[cold]
  async fn cascade_async_traced<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let total_t = TraceTimer::start();
    let scope = &self.inner.scope;
    let bus = Arc::clone(&self.inner.root.events);
    let entries: Option<Arc<[Arc<HookEntry>]>> = bus.with_snap_hashed(const { hash_str_const(E::NAME) }, E::NAME, None, |snap| Some(Arc::clone(&snap.entries)));
    let Some(entries) = entries else {
      let res = catch_async_res(E::NAME, inner).await;
      bus.record_trace(DispatchReport { event: E::NAME.to_owned(), called: Vec::new(), skipped: Vec::new(), stopped_by: None, total_duration: total_t.elapsed() });
      return res;
    };
    type TracedCascadeLayer<P, O> = (usize, Arc<HookEntry>, Option<TypedAsyncCascade<P, O>>);
    let mut layers: Vec<TracedCascadeLayer<E::Payload, E::Output>> = Vec::with_capacity(entries.len());
    for (idx, h) in entries.iter().enumerate() {
      if h.check_eligible(scope).is_err() {
        layers.push((idx, Arc::clone(h), None));
        continue;
      }
      let typed_fn = match &h.handler {
        HookHandler::Cascade { typed, .. } => typed.downcast_ref::<TypedAsyncCascade<E::Payload, E::Output>>().cloned(),
        _ => None,
      };
      let Some(f) = typed_fn else {
        let err = mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output");
        let mut skipped = Vec::new();
        for prev in &entries[..idx] {
          if let Err(reason) = prev.check_eligible(scope) {
            skipped.push(prev.to_skipped(E::NAME, reason));
          }
        }
        let called = vec![h.to_trace(E::NAME, Duration::ZERO, false, Some(err.to_string()))];
        for rem in &entries[idx + 1..] {
          skipped.push(rem.to_skipped(E::NAME, rem.check_eligible(scope).err().unwrap_or(SkipReason::PriorError)));
        }
        bus.record_trace(DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by: None, total_duration: total_t.elapsed() });
        return Err(err);
      };
      layers.push((idx, Arc::clone(h), Some(f)));
    }
    let layer_count = layers.len();
    let layers_arc: Arc<[TracedCascadeLayer<E::Payload, E::Output>]> = Arc::from(layers);
    let layers_tail = Arc::clone(&layers_arc);
    let scope_cb = scope.clone();
    let fired = Arc::new(Mutex::new(Vec::<Arc<HookEntry>>::new()));
    let _cleanup = SharedOnceGuard { bus: &bus, fired: Arc::clone(&fired) };
    type CalledSlot = (Arc<HookEntry>, Option<ListenerTrace>);
    let called_log: Arc<Mutex<Vec<CalledSlot>>> = Arc::new(Mutex::new(Vec::with_capacity(layer_count)));
    let skipped_log: Arc<Mutex<Vec<SkippedListener>>> = Arc::new(Mutex::new(Vec::new()));
    let visited_up_to = Arc::new(AtomicUsize::new(0));
    let stopped_by_id = Arc::new(AtomicU64::new(0));
    let had_error = Arc::new(AtomicBool::new(false));
    let (fired_cb, bus_cb, called_cb, skipped_cb, visited_cb, stopped_cb, err_cb) =
      (Arc::clone(&fired), Arc::clone(&bus), Arc::clone(&called_log), Arc::clone(&skipped_log), Arc::clone(&visited_up_to), Arc::clone(&stopped_by_id), Arc::clone(&had_error));
    let fut = run_cascade(
      layers_arc,
      E::NAME,
      move |(idx, e, f_opt), make_next| {
        visited_cb.fetch_max(*idx + 1, Ordering::AcqRel);
        let claim_res = {
          let mut fl = lock(&fired_cb);
          e.claim_traced(&bus_cb, &mut fl, &scope_cb)
        };
        match (claim_res, f_opt) {
          (Ok(()), Some(f)) => {
            let next_called = Arc::new(AtomicBool::new(false));
            let next_flag = Arc::clone(&next_called);
            let raw_next = make_next();
            let tracked_next: AsyncNext<E::Output> = Arc::new(move || {
              next_flag.store(true, Ordering::Release);
              raw_next()
            });
            let slot_idx = {
              let mut cl = lock(&called_cb);
              let pos = cl.len();
              cl.push((Arc::clone(e), None));
              pos
            };
            let fut = f(Arc::clone(&payload), tracked_next);
            let (e, clog, stopped_cb, err_cb) = (Arc::clone(e), Arc::clone(&called_cb), Arc::clone(&stopped_cb), Arc::clone(&err_cb));
            Some(Box::pin(async move {
              let t = TraceTimer::start();
              let res = fut.await;
              let did_call_next = next_called.load(Ordering::Acquire);
              let stopped_now = !did_call_next && res.is_ok();
              if stopped_now {
                let _ = stopped_cb.compare_exchange(0, e.id, Ordering::AcqRel, Ordering::Acquire);
              }
              if res.is_err() {
                err_cb.store(true, Ordering::Release);
              }
              let trace = e.to_trace(E::NAME, t.elapsed(), stopped_now, res.as_ref().err().map(ToString::to_string));
              lock(&clog)[slot_idx].1 = Some(trace);
              res
            }))
          }
          (Err(reason), _) => {
            lock(&skipped_cb).push(e.to_skipped(E::NAME, reason));
            None
          }
          (Ok(()), None) => {
            lock(&skipped_cb).push(e.to_skipped(E::NAME, e.check_eligible(&scope_cb).err().unwrap_or(SkipReason::OutOfScope)));
            None
          }
        }
      },
      inner,
    );
    let res = AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME)));
    let reached = visited_up_to.load(Ordering::Acquire);
    let mut skipped = std::mem::take(&mut *lock(&skipped_log));
    let any_err = had_error.load(Ordering::Acquire) || res.is_err();
    for (_, e, _) in &layers_tail[reached..] {
      let reason = if any_err { e.check_eligible(scope).err().unwrap_or(SkipReason::PriorError) } else { e.stopped_skip_reason(scope) };
      skipped.push(e.to_skipped(E::NAME, reason));
    }
    let panic_err = res.as_ref().err().map(ToString::to_string);
    let called: Vec<ListenerTrace> = std::mem::take(&mut *lock(&called_log)).into_iter().map(|(e, tr)| tr.unwrap_or_else(|| e.to_trace(E::NAME, Duration::ZERO, false, panic_err.clone()))).collect();
    let sb = stopped_by_id.load(Ordering::Acquire);
    let stopped_by = (sb != 0).then_some(sb);
    bus.record_trace(DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by, total_duration: total_t.elapsed() });
    res
  }
  pub fn stream<E: EventKey<Mode = SyncMode>>(&self, options: EventStreamOptions) -> Result<EventStream<E::Payload>, CoreError>
  where
    E::Payload: Clone,
    E::Output: Default,
  {
    let (tx, rx, dropped) = EventStream::channel(options.capacity, options.overflow);
    let disp = self.on::<E, _>(
      move |p| {
        tx.send_sync(p.clone());
        Ok(E::Output::default())
      },
      options.event,
    )?;
    Ok(EventStream { rx, dropped, disposable: Some(disp) })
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
    let (tx, rx, dropped) = EventStream::channel(options.capacity, options.overflow);
    let disp = self.on_async::<E, _, _>(
      move |p| {
        let fut = tx.send_async(p);
        async move {
          fut.await?;
          Ok(E::Output::default())
        }
      },
      options.event,
    )?;
    Ok(EventStream { rx, dropped, disposable: Some(disp) })
  }
  pub fn stream_async_default<E: EventKey<Mode = AsyncMode>>(&self) -> Result<EventStream<Arc<E::Payload>>, CoreError>
  where
    E::Output: Default,
  {
    self.stream_async::<E>(EventStreamOptions::default())
  }
  pub fn stream_any(&self, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    let (tx, rx, dropped) = EventStream::channel(options.capacity, options.overflow);
    let disp = self.on_any_async(move |ev| tx.send_async(ev), options.event)?;
    Ok(EventStream { rx, dropped, disposable: Some(disp) })
  }
  pub fn stream_any_default(&self) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    self.stream_any(EventStreamOptions::default())
  }
  pub fn stream_pattern(&self, pattern: impl AsRef<str>, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    let (tx, rx, dropped) = EventStream::channel(options.capacity, options.overflow);
    let disp = self.on_pattern_async(pattern, move |ev| tx.send_async(ev), options.event)?;
    Ok(EventStream { rx, dropped, disposable: Some(disp) })
  }
  pub fn stream_pattern_default(&self, pattern: impl AsRef<str>) -> Result<EventStream<AsyncWildcardEvent>, CoreError> {
    self.stream_pattern(pattern, EventStreamOptions::default())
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
  fn register_entry(&self, spec: RegisterSpec, handler: HookHandler, options: EventOptions) -> Result<Disposable, CoreError> {
    let effective_max = match (spec.once, options.max_calls) {
      (true, Some(n)) => Some(n.min(1)),
      (true, None) => Some(1),
      (false, max) => max,
    };
    if effective_max == Some(0) || options.signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      drop(handler);
      let disp = self.effect(|| Ok(EffectOutput::None), Some(spec.label.as_str()))?;
      let _ = disp.dispose_sync();
      return Ok(disp);
    }
    let (bus, fiber, priority, wild_kind) = (Arc::clone(&self.inner.root.events), self.fiber(), options.priority, handler.wildcard_kind());
    let initial_state = effective_max.map_or(STATE_UNBOUNDED, |n| n.min(STATE_UNBOUNDED - 1));
    let entry = Arc::new(HookEntry {
      state: AtomicUsize::new(initial_state),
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
    bus.inc_live(wild_kind);
    let (entry_d, bus_d, owner_weak) = (Arc::clone(&entry), Arc::clone(&bus), Arc::downgrade(&fiber.inner));
    let label = spec.label;
    let disp = match fiber.effect_with_entry(self, move || Ok(EffectEntry::from_internal(InternalDisposer::EventHook { bus: bus_d, entry: entry_d }, Some(label), Some(owner_weak)))) {
      Ok(d) => d,
      Err(e) => {
        if entry.state.swap(STATE_DEAD, Ordering::SeqCst) != STATE_DEAD {
          bus.dec_live(wild_kind);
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
      match spec.target {
        HookTarget::Exact(name_hash, name) => bus.shard_hashed(name_hash).insert(name_hash, name, priority, Arc::clone(&entry), options.prepend),
        HookTarget::Wild(wk) => bus.wildcards.insert(wk, priority, Arc::clone(&entry), options.prepend),
      }
      std::sync::atomic::fence(Ordering::SeqCst);
      if !entry.is_alive() {
        bus.remove_entry(&entry);
      }
    }
    Ok(disp)
  }
  ev_subs!(ctx);
}

#[derive(Clone, Copy)]
struct FastSliceCtx<'a> {
  name: &'a str,
  snap: &'a HookSnap,
  bus_disp_ep: &'a AtomicU64,
  scope: &'a Scope,
}
#[derive(Clone, Copy)]
struct EventTlsKey {
  tls_idx: usize,
  shard_idx: usize,
  tid: TypeId,
  ver: u64,
  wild_epoch: u64,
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

struct BailTrace<R> {
  called: Vec<ListenerTrace>,
  skipped: Vec<SkippedListener>,
  stopped_by: Option<u64>,
  prior_error: bool,
  out: Result<Option<R>, CoreError>,
}
impl<R> BailTrace<R> {
  fn new() -> Self {
    Self { called: Vec::new(), skipped: Vec::new(), stopped_by: None, prior_error: false, out: Ok(None) }
  }
  fn skip_if_done(&mut self, h: &HookEntry, event: &str, scope: &Scope) -> bool {
    if self.prior_error {
      self.skipped.push(h.to_skipped(event, h.check_eligible(scope).err().unwrap_or(SkipReason::PriorError)));
      true
    } else if self.stopped_by.is_some() {
      self.skipped.push(h.to_skipped(event, h.stopped_skip_reason(scope)));
      true
    } else {
      false
    }
  }
  fn record(&mut self, h: &HookEntry, event: &str, dur: Duration, res: Result<Option<R>, CoreError>) {
    match res {
      Ok(None) => self.called.push(h.to_trace(event, dur, false, None)),
      Ok(Some(v)) => {
        self.stopped_by = Some(h.id);
        self.called.push(h.to_trace(event, dur, true, None));
        self.out = Ok(Some(v));
      }
      Err(err) => {
        self.called.push(h.to_trace(event, dur, false, Some(err.to_string())));
        self.out = Err(err);
        self.prior_error = true;
      }
    }
  }
  fn into_report(self, event: &str, total_duration: Duration) -> DispatchReport {
    DispatchReport { event: event.to_owned(), called: self.called, skipped: self.skipped, stopped_by: self.stopped_by, total_duration }
  }
}

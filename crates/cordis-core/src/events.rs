use crate::{
  context::Context,
  fiber::{Disposable, EffectEntry, EffectOutput, Fiber, InternalDisposer},
  utils::{
    AbortSignal, AbortSubscription, AggregateError, AnyArc, CachePadded, CoreError, DirtyKeys, DropGuard, EffectLabel, FastBuildHasher, FastMap, FastSet, IdPath, SingleOrMap, SmallBuf,
    catch_async_call, catch_async_res, catch_async_unit, catch_sync,
    chain::{Chain, Key},
    finish_agg, hash_str_const,
    lock::lock,
    unit_arc, wait_with,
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
const EVENT_TLS_SLOTS: usize = 16;
const EVENT_TLS_PROMOTE_HITS: u8 = 2;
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

enum EventTlsEntry {
  Empty,
  Exact(Arc<HookSnap>),
  Wild(Arc<WildCache>),
}
#[repr(align(64))]
struct EventTlsSlot {
  exact_ver: u64,
  bus_id: u64,
  shard_ver: u64,
  wild_epoch: u64,
  name: &'static str,
  entry: EventTlsEntry,
}
impl EventTlsSlot {
  const fn empty() -> Self {
    Self { exact_ver: 1, bus_id: 0, shard_ver: 0, wild_epoch: 0, name: "", entry: EventTlsEntry::Empty }
  }
  #[cold]
  #[inline(never)]
  fn str_eq_cold(a: &str, b: &str) -> bool {
    a == b
  }
  #[inline(always)]
  fn name_eq(&self, name: &'static str) -> bool {
    (std::ptr::eq(self.name.as_ptr(), name.as_ptr()) && self.name.len() == name.len()) || Self::str_eq_cold(self.name, name)
  }
}
struct EventTls {
  slots: std::cell::RefCell<[EventTlsSlot; EVENT_TLS_SLOTS]>,
  bus_alive: std::cell::RefCell<[Option<Weak<()>>; EVENT_TLS_SLOTS]>,
  hits: std::cell::Cell<[u8; EVENT_TLS_SLOTS]>,
  shard_idxs: std::cell::Cell<[u8; EVENT_TLS_SLOTS]>,
  bus_mask: std::cell::Cell<u64>,
  purge_mask: std::cell::Cell<u64>,
}
impl EventTls {
  const fn new() -> Self {
    Self {
      slots: std::cell::RefCell::new([const { EventTlsSlot::empty() }; EVENT_TLS_SLOTS]),
      bus_alive: std::cell::RefCell::new([const { None }; EVENT_TLS_SLOTS]),
      hits: std::cell::Cell::new([0; EVENT_TLS_SLOTS]),
      shard_idxs: std::cell::Cell::new([0; EVENT_TLS_SLOTS]),
      bus_mask: std::cell::Cell::new(0),
      purge_mask: std::cell::Cell::new(0),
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
const fn bus_bit(bus_id: u64) -> u64 {
  1u64 << (bus_id & 63)
}
#[inline]
fn recompute_bus_mask(tls: &EventTls, slots: &[EventTlsSlot; EVENT_TLS_SLOTS]) {
  tls.bus_mask.set(slots.iter().fold(0u64, |m, s| if matches!(s.entry, EventTlsEntry::Empty) { m } else { m | bus_bit(s.bus_id) }));
}
#[inline]
fn take_tls_slot(slot: &mut EventTlsSlot, alive: &mut Option<Weak<()>>) -> Option<EventTlsEntry> {
  *alive = None;
  let prev = std::mem::replace(&mut slot.entry, EventTlsEntry::Empty);
  *slot = EventTlsSlot::empty();
  (!matches!(prev, EventTlsEntry::Empty)).then_some(prev)
}
#[cold]
fn clear_event_tls_mask(tls: &EventTls, mask: u64) {
  let mut dropped = Vec::new();
  if let (Ok(mut slots), Ok(mut alives)) = (tls.slots.try_borrow_mut(), tls.bus_alive.try_borrow_mut()) {
    for (slot, alive) in slots.iter_mut().zip(alives.iter_mut()) {
      if !matches!(slot.entry, EventTlsEntry::Empty)
        && ((bus_bit(slot.bus_id) & mask) != 0 || alive.as_ref().is_some_and(|w| w.strong_count() == 0))
        && let Some(prev) = take_tls_slot(slot, alive)
      {
        dropped.push(prev);
      }
    }
    recompute_bus_mask(tls, &slots);
  } else {
    tls.purge_mask.set(tls.purge_mask.get() | mask);
  }
  drop(dropped);
}
#[inline]
fn clear_event_tls_slot(bus_id: u64, name_hash: u64) {
  let idx = event_tls_idx(bus_id, name_hash);
  let _ = EVENT_TLS_CACHE.try_with(|tls| {
    if (tls.bus_mask.get() & bus_bit(bus_id)) == 0 {
      return;
    }
    let prev = if let (Ok(mut slots), Ok(mut alives)) = (tls.slots.try_borrow_mut(), tls.bus_alive.try_borrow_mut()) {
      (slots[idx].bus_id == bus_id).then(|| {
        let prev = take_tls_slot(&mut slots[idx], &mut alives[idx]);
        recompute_bus_mask(tls, &slots);
        prev
      })
    } else {
      tls.purge_mask.set(tls.purge_mask.get() | bus_bit(bus_id));
      None
    };
    drop(prev);
  });
}
#[inline]
fn clear_event_tls_bus(bus_id: u64) {
  let _ = EVENT_TLS_CACHE.try_with(|tls| {
    if (tls.bus_mask.get() & bus_bit(bus_id)) != 0 {
      clear_event_tls_mask(tls, bus_bit(bus_id));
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
  Two { e0: Arc<HookEntry>, f0: F, e1: Arc<HookEntry>, f1: F },
  Many { entries: Box<[Arc<HookEntry>]>, fns: Box<[F]> },
}
type FastSync<P> = FastSlice<TypedSyncEmit<P>>;
type FastBail<P, O> = FastSlice<TypedSync<P, O>>;
type FastMutSync<P> = FastSlice<TypedMutSync<P>>;
type FastAsync<P> = Arc<FastSlice<TypedAsyncEmit<P>>>;
type FastMutAsync<P> = Arc<[(Arc<HookEntry>, TypedAsyncMut<P>)]>;
type FastCascade<P, O> = Arc<[(Arc<HookEntry>, TypedAsyncCascade<P, O>)]>;
type WildcardFn = Box<dyn Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync>;
type AsyncWildcardFn = Box<dyn Fn(AsyncWildcardEvent) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
type AnyBox = Box<dyn Any + Send + Sync>;
type PackFastFn = fn(&[Arc<HookEntry>]) -> Option<AnyBox>;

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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(super) struct Scope(IdPath);
impl Scope {
  pub(super) fn root() -> Self {
    Self::default()
  }
  getters! { |s|
    fn is_root(&self) -> bool => s.0.is_empty();
    pub(super) fn child(&self) -> Self => Self(s.0.push(NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed)));
  }
  #[inline]
  fn hears(&self, target: &Self) -> bool {
    let a = self.0.as_slice();
    a.is_empty() || {
      let b = target.0.as_slice();
      a.len() <= b.len() && b[a.len() - 1] == a[a.len() - 1]
    }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxListenersWarning {
  pub event: String,
  pub count: usize,
  pub max: usize,
  pub fiber_id: u64,
  pub fiber_name: String,
}

struct MaxListenersHook(Box<dyn Fn(&MaxListenersWarning) + Send + Sync>);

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
  ($($ctor:ident / $setter:ident ($arg:ident : $ty:ty => $field:ident = $val:expr);)+) => {
    $(pub fn $ctor($arg: $ty) -> Self { Self::default().$setter($arg) }
      pub fn $setter(mut self, $arg: $ty) -> Self { self.$field = $val; self })+
  };
}
impl EventOptions {
  pub fn prepend() -> Self {
    Self::default().with_prepend(true)
  }
  pub fn global() -> Self {
    Self::default().with_global(true)
  }
  event_options_builders! {
    priority / with_priority (priority: i32 => priority = priority);
    max_calls / with_max_calls (max_calls: usize => max_calls = Some(max_calls));
    times / with_times (times: usize => max_calls = Some(times));
    signal / with_signal (signal: AbortSignal => signal = Some(signal));
  }
  pub fn with_prepend(mut self, prepend: bool) -> Self {
    self.prepend = prepend;
    self
  }
  pub fn with_global(mut self, global: bool) -> Self {
    self.global = global;
    self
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
    self {
      with_capacity(capacity: usize);
      with_overflow(overflow: OverflowPolicy);
      with_event_options(event: EventOptions);
    }
    event {
      with_priority(priority: i32);
      with_global(global: bool);
      with_prepend(prepend: bool);
      with_max_calls(max_calls: usize);
      with_signal(signal: AbortSignal);
    }
  }
  pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
    self.event = self.event.with_label(label);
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
  fn update_and_wake(&self, f: impl FnOnce(&mut RingState<T>)) {
    let waker = {
      let mut st = lock(&self.state);
      f(&mut st);
      st.waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }
  fn push(&self, item: T) {
    self.update_and_wake(|st| {
      if st.closed {
        return;
      }
      if st.buf.len() >= self.cap {
        st.buf.pop_front();
        self.dropped.fetch_add(1, Ordering::Relaxed);
      }
      st.buf.push_back(item);
    });
  }
  fn close(&self) {
    self.update_and_wake(|st| st.closed = true);
  }
  fn poll_pop(&self, cx: &mut TaskContext<'_>) -> Poll<Option<T>> {
    let mut st = lock(&self.state);
    if let Some(item) = st.buf.pop_front() {
      return Poll::Ready(Some(item));
    }
    if st.closed {
      return Poll::Ready(None);
    }
    if !st.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
      st.waker = Some(cx.waker().clone());
    }
    Poll::Pending
  }
}

enum StreamTx<T> {
  Mpsc { tx: tokio::sync::mpsc::Sender<T>, dropped: Arc<AtomicU64>, block_async: bool },
  DropOldest { ring: Arc<RingQueue<T>>, _close: DropGuard<Box<dyn FnOnce() + Send + Sync>> },
}
impl<T: Send + 'static> StreamTx<T> {
  fn send_sync(&self, item: T) {
    match self {
      Self::Mpsc { tx, dropped, .. } => {
        if let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) = tx.try_send(item) {
          dropped.fetch_add(1, Ordering::Relaxed);
        }
      }
      Self::DropOldest { ring, .. } => ring.push(item),
    }
  }
  fn send_async(&self, item: T) -> impl Future<Output = Result<(), CoreError>> + Send + 'static + use<T> {
    match self {
      Self::Mpsc { tx, block_async: true, .. } => {
        let tx = tx.clone();
        Either::Left(async move {
          let _ = tx.send(item).await;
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
  fn channel(capacity: usize, overflow: OverflowPolicy) -> (StreamTx<T>, StreamRx<T>, Arc<AtomicU64>) {
    let cap = capacity.max(1);
    let dropped = Arc::new(AtomicU64::new(0));
    match overflow {
      OverflowPolicy::DropNewest | OverflowPolicy::BlockAsync => {
        let (tx, rx) = tokio::sync::mpsc::channel(cap);
        (StreamTx::Mpsc { tx, dropped: Arc::clone(&dropped), block_async: matches!(overflow, OverflowPolicy::BlockAsync) }, StreamRx::Mpsc(rx), dropped)
      }
      OverflowPolicy::DropOldest => {
        let ring = RingQueue::new(cap, Arc::clone(&dropped));
        let close_ring = Arc::clone(&ring);
        let close_fn: Box<dyn FnOnce() + Send + Sync> = Box::new(move || close_ring.close());
        (StreamTx::DropOldest { ring: Arc::clone(&ring), _close: DropGuard(Some(close_fn)) }, StreamRx::Ring(ring), dropped)
      }
    }
  }
  fn build(options: EventStreamOptions, register: impl FnOnce(StreamTx<T>, EventOptions) -> Result<Disposable, CoreError>) -> Result<Self, CoreError> {
    let (tx, rx, dropped) = Self::channel(options.capacity, options.overflow);
    let disp = register(tx, options.event)?;
    Ok(Self { rx, dropped, disposable: Some(disp) })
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
  getters! { |s|
    pub fn is_propagation_stopped(&self) -> bool => s.stopped_by.is_some();
    pub fn has_errors(&self) -> bool => s.called.iter().any(|t| t.error.is_some());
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
  getters! { |s|
    pub fn is_empty(&self) -> bool => s.dispatches.is_empty();
    pub fn dispatch_count(&self) -> usize => s.dispatches.len();
    pub fn has_errors(&self) -> bool => s.dispatches.iter().any(DispatchReport::has_errors);
    pub fn has_orphaned_events(&self) -> bool => !s.orphaned_events.is_empty();
    pub fn is_truncated(&self) -> bool => s.dropped_dispatches > 0;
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
  pub fn finish(self) -> EventTraceReport {
    self.report()
  }
  pub fn clear(&self) {
    let st = lock(&self.bus.tracer.state);
    self.start_seq.store(st.base_seq + st.dispatches.len() as u64, Ordering::Release);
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
impl TracerState {
  fn is_active(&self) -> bool {
    self.manual_enabled || self.sessions > 0
  }
  fn clear_all(&mut self) {
    self.base_seq += self.dispatches.len() as u64;
    self.dispatches.clear();
    self.manual_start_seq = self.base_seq;
  }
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
  fn matches_event(&self, name: &str) -> bool {
    match self {
      Self::CatchAll => true,
      Self::SingleAny => !name.is_empty() && !name.bytes().any(|b| matches!(b, b'.' | b'/' | b':')),
      Self::Delimited { delim, segments, .. } => {
        if name.is_empty() || (name.bytes().any(|b| matches!(b, b'.' | b'/' | b':')) && !name.as_bytes().contains(delim)) {
          return false;
        }
        let mut parts = SmallBuf::<&str, 32>::new();
        name.split(*delim as char).for_each(|seg| parts.push(seg));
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
      if delim.is_some_and(|prev| prev != b) {
        return Err(invalid());
      }
      delim = Some(b);
    }
  }
  let d = delim.ok_or_else(invalid)?;
  let ch = d as char;
  let (mut segments, mut has_wild, mut multi_count, mut collapsed) = (Vec::new(), false, 0usize, false);
  for raw in pattern.split(ch) {
    if raw.is_empty() {
      return Err(invalid());
    }
    match raw {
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
      _ if raw.contains('*') => return Err(invalid()),
      _ => segments.push(WildcardSeg::Literal(Arc::from(raw))),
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
          WildcardSeg::Literal(lit) => lit.as_ref(),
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
  Async { typed: Box<dyn Any + Send + Sync>, pack: PackFastFn, bail: Option<Box<dyn Any + Send + Sync>> },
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
  getters! { |s|
    fn is_wildcard(&self) -> bool => matches!(s, Self::Wildcard(_) | Self::AsyncWildcard(_) | Self::StreamWildcard(_));
    fn is_sync_wildcard(&self) -> bool => matches!(s, Self::Wildcard(_) | Self::StreamWildcard(_));
    fn is_async_only_wildcard(&self) -> bool => matches!(s, Self::AsyncWildcard(_));
    fn wildcard_kind(&self) -> WildcardKind => match s {
      Self::Wildcard(_) => WildcardKind::Sync,
      Self::AsyncWildcard(_) => WildcardKind::Async,
      Self::StreamWildcard(_) => WildcardKind::Both,
      _ => WildcardKind::None,
    };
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
  getters! { |s|
    fn chain_key(&self) -> Option<Key> => Key::from_u64(s.chain_key.load(Ordering::Acquire));
    fn set_chain_key(&self, key: Option<Key>) -> () => s.chain_key.store(key.map_or(Key::NONE_RAW, Key::to_u64), Ordering::Release);
    fn matches(&self, scope: &Scope) -> bool => s.global || s.scope.hears(scope);
    fn is_wildcard(&self) -> bool => s.handler.is_wildcard();
    fn is_sync_wildcard(&self) -> bool => s.handler.is_sync_wildcard();
    fn is_async_only_wildcard(&self) -> bool => s.handler.is_async_only_wildcard();
    fn wildcard_kind(&self) -> WildcardKind => s.handler.wildcard_kind();
    fn is_alive(&self) -> bool => s.state.load(Ordering::Acquire) != STATE_DEAD;
  }
  #[inline]
  fn clear_abort_sub(&self) {
    if let Some(slot) = self.abort_sub.get() {
      lock(slot).take();
    }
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

fn pack_fast_vec<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&(dyn Any + Send + Sync)>) -> Option<AnyBox> {
  let packed: Vec<(Arc<HookEntry>, T)> = entries.iter().map(|h| get(&h.handler)?.downcast_ref::<T>().map(|f| (Arc::clone(h), f.clone()))).collect::<Option<_>>()?;
  let slice: Arc<[(Arc<HookEntry>, T)]> = Arc::from(packed);
  Some(Box::new(slice))
}
fn build_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&(dyn Any + Send + Sync)>) -> Option<FastSlice<T>> {
  match entries {
    [e] => Some(FastSlice::One { entry: Arc::clone(e), f: get(&e.handler)?.downcast_ref::<T>()?.clone() }),
    [e0, e1] => Some(FastSlice::Two { e0: Arc::clone(e0), f0: get(&e0.handler)?.downcast_ref::<T>()?.clone(), e1: Arc::clone(e1), f1: get(&e1.handler)?.downcast_ref::<T>()?.clone() }),
    _ => {
      let mut hs = Vec::with_capacity(entries.len());
      let mut fns = Vec::with_capacity(entries.len());
      for h in entries {
        fns.push(get(&h.handler)?.downcast_ref::<T>()?.clone());
        hs.push(Arc::clone(h));
      }
      Some(FastSlice::Many { entries: hs.into_boxed_slice(), fns: fns.into_boxed_slice() })
    }
  }
}
fn pack_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&(dyn Any + Send + Sync)>) -> Option<AnyBox> {
  Some(Box::new(build_fast_slice::<T>(entries, get)?))
}
fn pack_fast_arc_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&(dyn Any + Send + Sync)>) -> Option<AnyBox> {
  Some(Box::new(Arc::new(build_fast_slice::<T>(entries, get)?)))
}
macro_rules! pack_fast_fn {
  ($name:ident [$($g:ident),+] => $helper:ident::<$ty:ty> ($pat:pat => $out:expr)) => {
    fn $name<$($g: Send + Sync + 'static),+>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
      $helper::<$ty>(entries, |h| match h { $pat => $out, _ => None })
    }
  };
}
pack_fast_fn!(pack_fast_sync [P] => pack_fast_slice::<TypedSyncEmit<P>>(HookHandler::Sync { typed, .. } => Some(typed.as_ref())));
pack_fast_fn!(pack_fast_bail [P, O] => pack_fast_slice::<TypedSync<P, O>>(HookHandler::Sync { bail: Some(b), .. } => Some(b.as_ref())));
pack_fast_fn!(pack_fast_mut_sync [P] => pack_fast_slice::<TypedMutSync<P>>(HookHandler::SyncMut { typed, .. } => Some(typed.as_ref())));
pack_fast_fn!(pack_fast_async [P] => pack_fast_arc_slice::<TypedAsyncEmit<P>>(HookHandler::Async { typed, .. } => Some(typed.as_ref())));
pack_fast_fn!(pack_fast_mut_async [P] => pack_fast_vec::<TypedAsyncMut<P>>(HookHandler::AsyncMut { typed, .. } => Some(typed.as_ref())));
pack_fast_fn!(pack_fast_cascade [P, O] => pack_fast_vec::<TypedAsyncCascade<P, O>>(HookHandler::Cascade { typed, .. } => Some(typed.as_ref())));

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
struct FastCascadeRunner<P>(Arc<P>);
impl<P: Send + Sync + 'static, O: Send + 'static> CascadeRunner<(Arc<HookEntry>, TypedAsyncCascade<P, O>), O> for FastCascadeRunner<P> {
  #[inline(always)]
  fn run(&self, (e, f): &(Arc<HookEntry>, TypedAsyncCascade<P, O>), make_next: impl Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> {
    e.is_alive().then(|| f(Arc::clone(&self.0), make_next()))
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
  if idx > 0 && state.called.test_and_set(idx) {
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
  let called = CalledFlags::new(layers.len() + 1);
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
  OnePrio(i32, Chain<Arc<HookEntry>>),
  Multi {
    total: usize,
    map: BTreeMap<i32, Chain<Arc<HookEntry>>>,
  },
}
impl TopicBuckets {
  #[inline]
  fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::Single(..) => 1,
      Self::OnePrio(_, c) => c.len(),
      Self::Multi { total, .. } => *total,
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
  fn insert(&mut self, priority: i32, entry: Arc<HookEntry>, prepend: bool) {
    match self {
      Self::Empty => {
        entry.set_chain_key(None);
        *self = Self::Single(priority, entry);
      }
      Self::Single(p0, _) if *p0 == priority => {
        let Self::Single(p, e0) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        let mut c = Self::single_chain(e0, false);
        Self::push_chain(&mut c, entry, prepend);
        *self = Self::OnePrio(p, c);
      }
      Self::Single(..) => {
        let Self::Single(p0, e0) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        *self = Self::Multi { total: 2, map: BTreeMap::from([(p0, Self::single_chain(e0, false)), (priority, Self::single_chain(entry, prepend))]) };
      }
      Self::OnePrio(p0, c) if *p0 == priority => Self::push_chain(c, entry, prepend),
      Self::OnePrio(..) => {
        let Self::OnePrio(p0, c0) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        let total = c0.len() + 1;
        *self = Self::Multi { total, map: BTreeMap::from([(p0, c0), (priority, Self::single_chain(entry, prepend))]) };
      }
      Self::Multi { total, map } => {
        Self::push_chain(map.entry(priority).or_default(), entry, prepend);
        *total += 1;
      }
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
      Self::Multi { total, map } => {
        let c = map.get_mut(&priority)?;
        let removed = Self::remove_from_chain(c, entry)?;
        *total = total.saturating_sub(1);
        if c.is_empty() {
          map.remove(&priority);
          if map.is_empty() {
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
      Self::Multi { total, map } => {
        let mut v = Vec::with_capacity(*total);
        map.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e))));
        v
      }
    }
  }
}
#[derive(Default)]
struct TopicBucket {
  warned_gen: u64,
  buckets: TopicBuckets,
}
type BatchItem<K> = (K, i32, Arc<HookEntry>);

struct WildCache {
  epoch: u64,
  dispose_epoch: u64,
  merged: Option<Arc<[Arc<HookEntry>]>>,
  has_capped: bool,
}
impl WildCache {
  fn from_merged(epoch: u64, disp_ep: u64, merged: Option<Arc<[Arc<HookEntry>]>>) -> Arc<Self> {
    let (has_capped, dispose_epoch) = match &merged {
      Some(m) => (m.iter().any(|h| h.capped), if m.iter().all(|h| h.is_alive()) { disp_ep } else { u64::MAX }),
      None => (false, u64::MAX),
    };
    Arc::new(Self { epoch, dispose_epoch, merged, has_capped })
  }
}
static EMPTY_WILD_CACHE: LazyLock<Arc<WildCache>> = LazyLock::new(|| Arc::new(WildCache { epoch: 0, dispose_epoch: u64::MAX, merged: None, has_capped: false }));
#[inline]
fn empty_wild_cache() -> Arc<WildCache> {
  Arc::clone(&EMPTY_WILD_CACHE)
}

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
  fast_bail: Option<AnyBox>,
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
  #[inline(always)]
  fn wild_slots(&self, sync_only: bool) -> (&AtomicU64, &ArcSwap<WildCache>) {
    if sync_only { (&self.sync_clean_epoch, &self.sync_wild) } else { (&self.all_clean_epoch, &self.all_wild) }
  }
  #[cold]
  fn refresh_wild(&self, name: &str, wildcards: &WildcardRegistry, bus_dispose_epoch: &AtomicU64, sync_only: bool) -> Arc<WildCache> {
    let cur_epoch = wildcards.epoch_for(sync_only);
    let (clean_ep, slot) = self.wild_slots(sync_only);
    if cur_epoch != 0 && clean_ep.load(Ordering::Acquire) == cur_epoch {
      return empty_wild_cache();
    }
    let cur = slot.load_full();
    if cur.epoch == cur_epoch {
      return cur;
    }
    let disp_ep = bus_dispose_epoch.load(Ordering::Acquire);
    let merged = if cur_epoch == 0 || !wildcards.has_any_for(sync_only) {
      None
    } else {
      let idx = wildcards.load_index();
      match idx.matching_entries(name) {
        WildMatch::Empty => None,
        WildMatch::Borrowed(w) => Self::merge_matched(&self.entries, w, sync_only),
        WildMatch::Owned(w) => Self::merge_matched(&self.entries, &w, sync_only),
      }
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
    let next = WildCache::from_merged(cur_epoch, disp_ep, merged);
    if now_epoch == cur_epoch {
      slot.store(Arc::clone(&next));
    }
    next
  }
  #[inline]
  fn load_wild_merged(&self, name: &str, wildcards: &WildcardRegistry, bus_dispose_epoch: &AtomicU64, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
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
  buckets: SingleOrMap<K, TopicBucket>,
  dirty_keys: DirtyKeys<K>,
}
impl<K: Eq + Hash + Clone> DirtyBuckets<K> {
  #[inline]
  fn mark_dirty(&mut self, key: K) {
    self.dirty_keys.insert(key, ());
  }
  fn remove_one<Q: ?Sized + Eq + Hash>(&mut self, key: &Q, priority: i32, entry: &HookEntry) -> Option<Arc<HookEntry>>
  where
    K: Borrow<Q>,
  {
    let dirty_key = self.buckets.get_key_value(key).map(|(k, _)| k.clone())?;
    let by_prio = self.buckets.get_mut(key)?;
    let removed = by_prio.buckets.remove(priority, entry)?;
    if by_prio.buckets.is_empty() {
      self.buckets.remove(key);
    }
    self.mark_dirty(dirty_key);
    Some(removed)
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
  getters! { |s|
    fn mark_dirty_version(&self) -> () => { s.version.fetch_or(1, Ordering::Release); };
    fn set_version_bit(&self, bit: u64, active: bool) -> () => if active { s.version.fetch_or(bit, Ordering::Release); } else { s.version.fetch_and(!bit, Ordering::Release); };
    fn set_trace_active(&self, active: bool) -> () => s.set_version_bit(TRACE_ACTIVE_BIT, active);
  }
  #[inline]
  fn mark_clean_version(&self) {
    let _ = self.version.try_update(Ordering::Release, Ordering::Relaxed, |v| {
      let flags = v & ALL_FLAG_BITS;
      let next = (v & VERSION_MASK).wrapping_add(2) & (VERSION_MASK & !1);
      Some(flags | if next == 0 { 2 } else { next })
    });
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
  fn remove<Q: ?Sized + Eq + Hash>(&self, key: &Q, priority: i32, entry: &HookEntry, should_prune: impl FnOnce(&S) -> bool, prune: impl FnOnce(Arc<S>) -> Arc<S>) -> bool
  where
    K: Borrow<Q>,
  {
    let (removed, old_snap) = {
      let mut st = lock(&self.state);
      let r = st.remove_one(key, priority, entry);
      let old = r.is_some().then(|| self.invalidate_after_remove(&mut st, should_prune, prune)).flatten();
      (r, old)
    };
    let hit = removed.is_some();
    drop((removed, old_snap));
    hit
  }
  fn remove_batch(&self, items: &[BatchItem<K>], should_prune: impl FnOnce(&S) -> bool, prune: impl FnOnce(Arc<S>) -> Arc<S>) -> bool {
    let mut removed = Vec::with_capacity(items.len());
    let old_snap = {
      let mut st = lock(&self.state);
      for (key, prio, entry) in items {
        if let Some(r) = st.remove_one(key, *prio, entry) {
          removed.push(r);
        }
      }
      (!removed.is_empty()).then(|| self.invalidate_after_remove(&mut st, should_prune, prune)).flatten()
    };
    let hit = !removed.is_empty();
    drop((removed, old_snap));
    hit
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
  fn apply_dirty(&self, st: &mut DirtyBuckets<&'static str>, mut cur: Arc<ShardSnap>) -> Arc<ShardSnap> {
    let next = Arc::make_mut(&mut cur);
    st.dirty_keys.drain_keys(|topic| match st.buckets.get(&topic) {
      Some(b) if !b.buckets.is_empty() => {
        next.insert(topic, Arc::new(build_hook_snap(&b.buckets, &self.dispose_epoch)));
      }
      _ => {
        let _ = next.remove(topic);
      }
    });
    if next.is_empty() { Arc::clone(&EMPTY_SHARD_SNAP) } else { cur }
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
    self.store.remove(
      name,
      priority,
      entry,
      |cur| cur.get(name).is_some(),
      |mut cur| {
        let next = Arc::make_mut(&mut cur);
        let _ = next.remove(name);
        if next.is_empty() { Arc::clone(&EMPTY_SHARD_SNAP) } else { cur }
      },
    )
  }
  fn remove_batch(&self, items: &[BatchItem<&'static str>]) -> bool {
    self.store.remove_batch(
      items,
      |cur| items.iter().any(|(name, _, _)| cur.get(*name).is_some()),
      |mut cur| {
        let next = Arc::make_mut(&mut cur);
        for (name, _, _) in items {
          let _ = next.remove(*name);
        }
        if next.is_empty() { Arc::clone(&EMPTY_SHARD_SNAP) } else { cur }
      },
    )
  }
  fn insert(&self, name_hash: u64, name: &'static str, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    self.store.insert_with(|_| name, priority, entry, prepend, max_guard, |&k| HookSlot::Exact(name_hash, k, priority))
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
  #[inline]
  fn child(&self, seg: &WildcardSeg) -> Option<u32> {
    match seg {
      WildcardSeg::Literal(lit) => self.literals.get(lit.as_ref()).copied(),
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
      cur = self.nodes[cur as usize].child(seg)?;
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
    if let Some(child) = self.nodes[cur as usize].child(seg) {
      return child;
    }
    let child = self.alloc_node();
    match seg {
      WildcardSeg::Literal(lit) => {
        self.nodes[cur as usize].literals.insert(Arc::clone(lit), child);
      }
      WildcardSeg::Single => self.nodes[cur as usize].single = child,
      WildcardSeg::Multi => self.nodes[cur as usize].multi = child,
    }
    child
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
    let mut path = SmallBuf::<u32, 16>::new();
    let mut cur = root;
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
          stack.push((node.multi, seg_idx, true));
        }
      }
      if !seg.is_empty() {
        if node.single != TRIE_NONE {
          stack.push((node.single, seg_idx + 1, false));
        }
        if let Some(&child) = node.literals.get(seg) {
          stack.push((child, seg_idx + 1, false));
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
    let mut segs = SmallBuf::<&str, 32>::new();
    for seg in name.split(delim as char) {
      segs.push(seg);
    }
    let mut seen = InlineSet::<u32, 8>::new();
    let mut visited = InlineSet::<u64, 32>::new();
    Self::visit_multi(&self.nodes, root, segs.as_slice(), &mut seen, &mut visited, f)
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
      if let Some(buf) = &mut owned {
        buf.extend(es.iter().cloned());
      } else if let Some(prev) = first {
        let mut buf = Vec::with_capacity(prev.len() + es.len());
        buf.extend(prev.iter().cloned());
        buf.extend(es.iter().cloned());
        owned = Some(buf);
      } else {
        first = Some(es);
      }
      false
    });
    if let Some(mut v) = owned {
      v.sort_by_key(|h| h.priority);
      WildMatch::Owned(v)
    } else if let Some(s) = first {
      WildMatch::Borrowed(s)
    } else {
      WildMatch::Empty
    }
  }
  fn has_match(&self, name: &str, scope: &Scope, sync_only: bool) -> bool {
    let mut hit = false;
    self.visit_matching(name, |es| {
      hit = es.iter().any(|h| (!sync_only || h.is_sync_wildcard()) && h.check_eligible(scope).is_ok());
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
  getters! { |s|
    fn sync_count(&self) -> usize => s.sync_count.load(Ordering::Acquire);
    fn has_any(&self) -> bool => s.sync_count() > 0 || s.async_count.load(Ordering::Acquire) > 0;
    fn sync_epoch(&self) -> u64 => s.sync_epoch.load(Ordering::Acquire);
    fn epoch(&self) -> u64 => s.epoch.load(Ordering::Acquire);
    fn has_any_for(&self, sync_only: bool) -> bool => if sync_only { s.sync_count() > 0 } else { s.has_any() };
    fn epoch_for(&self, sync_only: bool) -> u64 => if sync_only { s.sync_epoch() } else { s.epoch() };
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
  fn apply_dirty(st: &mut DirtyBuckets<WildcardKey>, mut cur: Arc<WildcardIndex>) -> Arc<WildcardIndex> {
    let next = Arc::make_mut(&mut cur);
    st.dirty_keys.drain_keys(|wk| {
      Self::apply_key(next, &wk, st.buckets.get(&wk).map(|b| &b.buckets).filter(|b| !b.is_empty()));
    });
    if next.catch_all.is_empty() && next.single_any.is_empty() && next.pattern_count == 0 { Arc::clone(&EMPTY_WILD_INDEX) } else { cur }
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
      if !Arc::ptr_eq(&self.sync_wild_cache.load(), &EMPTY_WILD_ONLY_CACHE) {
        self.sync_wild_cache.store(Arc::clone(&EMPTY_WILD_ONLY_CACHE));
      }
    }
    self.epoch.fetch_add(1, Ordering::Release);
  }
  fn insert(&self, wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    let is_sync = entry.is_sync_wildcard();
    let warn_count = self.store.insert_with(|_| wk, priority, entry, prepend, max_guard, |wk| HookSlot::Wildcard(wk.clone(), priority));
    self.bump_epochs(is_sync);
    warn_count
  }
  fn remove(&self, wk: &WildcardKey, priority: i32, entry: &HookEntry) -> bool {
    self.store.remove(wk, priority, entry, |_| false, |c| c) && {
      self.bump_epochs(entry.is_sync_wildcard());
      true
    }
  }
  fn remove_batch(&self, items: &[BatchItem<WildcardKey>]) -> bool {
    self.store.remove_batch(items, |_| false, |c| c) && {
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
  fn run_snap<const TLS_HIT: bool>(bus: &EventBus, shard: &EventShard, snap: &HookSnap, wild: Option<&WildCache>, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, Box<AggregateError>>;
  fn dispatch_fallback(bus: &EventBus, shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, Box<AggregateError>>;
  fn run_wild_cache(bus: &EventBus, wc: &WildCache, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, Box<AggregateError>>;
  fn run_traced(bus: &EventBus, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, Box<AggregateError>>;
}
struct SyncDispatch<E>(std::marker::PhantomData<E>);
impl<E: EventKey<Mode = SyncMode>> SyncEmitter for SyncDispatch<E> {
  type Key = E;
  type Arg<'a> = &'a E::Payload;
  type Out = usize;
  const EMPTY: usize = 0;
  #[inline(always)]
  fn run_snap<const TLS_HIT: bool>(bus: &EventBus, shard: &EventShard, snap: &HookSnap, wild: Option<&WildCache>, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    if !TLS_HIT
      && let Some(wc) = wild
      && wc.merged.is_some()
    {
      return Self::run_wild_cache(bus, wc, scope, arg);
    }
    if snap.all_unscoped
      && shard.dispose_epoch.load(Ordering::Acquire) == snap.dispose_epoch
      && let Some(FastSlice::One { f, .. }) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastSync<E::Payload>>())
    {
      return match std::panic::catch_unwind(AssertUnwindSafe(|| f(arg))) {
        Ok(None) => Ok(1),
        Ok(Some(err)) => Err(EventBus::agg_one_box(E::NAME, *err)),
        Err(p) => Err(EventBus::agg_panic_box(E::NAME, p)),
      };
    }
    Self::dispatch_fallback(bus, shard, snap, scope, arg)
  }
  #[inline(never)]
  fn dispatch_fallback(bus: &EventBus, shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    if let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastSync<E::Payload>>()) {
      return EventBus::run_fast_sync::<E::Payload>(E::NAME, fast, snap, arg, &shard.dispose_epoch, scope);
    }
    bus.dispatch_sync_slice::<E>(&snap.entries, scope, arg).map_err(Box::new)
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
impl<E: EventKey<Mode = MutSyncMode>> SyncEmitter for MutSyncDispatch<E> {
  type Key = E;
  type Arg<'a> = &'a mut E::Payload;
  type Out = usize;
  const EMPTY: usize = 0;
  #[inline(always)]
  fn run_snap<const TLS_HIT: bool>(bus: &EventBus, shard: &EventShard, snap: &HookSnap, wild: Option<&WildCache>, scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    let merged = if TLS_HIT { None } else { wild.and_then(|wc| wc.merged.as_deref()) };
    if merged.is_none()
      && let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutSync<E::Payload>>())
    {
      return EventBus::run_fast_mut_sync::<E::Payload>(E::NAME, fast, snap, arg, &shard.dispose_epoch, scope).map(usize::from);
    }
    if let Some(m) = merged {
      return bus.dispatch_mut_sync_slice::<E>(m, scope, arg).map(usize::from).map_err(Box::new);
    }
    Self::dispatch_fallback(bus, shard, snap, scope, arg)
  }
  #[cold]
  #[inline(never)]
  fn dispatch_fallback(bus: &EventBus, _shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.dispatch_mut_sync_slice::<E>(&snap.entries, scope, arg).map(usize::from).map_err(Box::new)
  }
  #[inline(always)]
  fn run_wild_cache(bus: &EventBus, wc: &WildCache, scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    wc.merged.as_deref().map_or(Ok(0), |m| bus.dispatch_mut_sync_slice::<E>(m, scope, arg).map(usize::from).map_err(Box::new))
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
  tls_populated: AtomicBool,
  alive_token: Arc<()>,
  max_listeners: AtomicUsize,
  max_listeners_gen: AtomicU64,
  max_listeners_hook: ArcSwapOption<MaxListenersHook>,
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
      tls_populated: AtomicBool::new(false),
      alive_token: Arc::new(()),
      max_listeners: AtomicUsize::new(0),
      max_listeners_gen: AtomicU64::new(1),
      max_listeners_hook: ArcSwapOption::empty(),
      tracer: EventTracer::default(),
      shards: std::array::from_fn(|_| EventShard::new()),
    }
  }
}
impl Drop for EventBus {
  fn drop(&mut self) {
    self.clear_thread_cache();
  }
}
impl EventBus {
  getters! { |s|
    pub(super) fn clear_thread_cache(&self) -> () => if s.tls_populated.load(Ordering::Acquire) { clear_event_tls_bus(s.id); };
    fn set_max_listeners(&self, max: usize) -> () => if s.max_listeners.swap(max, Ordering::Relaxed) != max { s.max_listeners_gen.fetch_add(1, Ordering::Relaxed); };
    fn is_tracing(&self) -> bool => s.tracer.active.load(Ordering::Acquire);
    fn shard_idx_hashed(&self, name_hash: u64) -> usize => { let h = name_hash ^ s.hasher.0; ((h ^ (h >> 32)) as usize) & (EVENT_SHARDS - 1) };
    fn set_shards_version_bit(&self, bit: u64, active: bool) -> () => for sh in &s.shards { sh.store.set_version_bit(bit, active); };
    fn shard_hashed(&self, name_hash: u64) -> &EventShard => &s.shards[s.shard_idx_hashed(name_hash)];
    fn trace_limit(&self) -> usize => lock(&s.tracer.state).max_dispatches;
    fn has_any_hooks(&self) -> bool => s.live_hooks.load(Ordering::Acquire) > 0;
    fn once_guard(&self) -> OnceGuard<'_> => OnceGuard { bus: s, fired: Vec::new() };
    fn snapshot_hashed(&self, name_hash: u64, name: &str) -> Option<Arc<HookSnap>> => s.shard_hashed(name_hash).load_snap().get(name).cloned();
    fn matching_wildcards(&self, name: &str) -> Vec<Arc<HookEntry>> => if !s.wildcards.has_any() { Vec::new() } else { s.wildcards.load_index().collect_matching(name) };
    fn merged_entries(&self, name: &str) -> Option<MergedEntries> => s.merged_entries_hashed(hash_str_const(name), name);
    fn exact_count(&self, name: &str) -> usize => s.with_snap_hashed(hash_str_const(name), name, 0, |snap| if snap.has_capped { snap.entries.iter().filter(|h| h.is_alive()).count() } else { snap.entries.len() });
    fn has_exact_in_scope(&self, name: &str, scope: &Scope) -> bool => s.with_snap_hashed(hash_str_const(name), name, false, |snap| snap.entries.iter().any(|h| h.check_eligible(scope).is_ok()));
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
  fn sync_trace_flag(&self, enabled: bool) {
    self.tracer.active.store(enabled, Ordering::Release);
    for s in &self.shards {
      s.store.set_trace_active(enabled);
    }
  }
  fn set_tracing(&self, enabled: bool) {
    let mut st = lock(&self.tracer.state);
    let was = st.is_active();
    st.manual_enabled = enabled;
    if was != st.is_active() {
      self.sync_trace_flag(!was);
    }
  }
  fn start_trace_session(self: &Arc<Self>, scope: Scope) -> EventTraceSession {
    let mut st = lock(&self.tracer.state);
    let was = st.is_active();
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
    if !st.is_active() {
      self.sync_trace_flag(false);
      st.clear_all();
    }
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
  fn record_trace(&self, scope: &Scope, report: DispatchReport) {
    if !self.is_tracing() {
      return;
    }
    let mut st = lock(&self.tracer.state);
    if !st.is_active() {
      return;
    }
    if st.max_dispatches == 0 {
      st.base_seq += 1;
      return;
    }
    while st.dispatches.len() >= st.max_dispatches {
      st.dispatches.pop_front();
      st.base_seq += 1;
    }
    st.dispatches.push_back(RecordedDispatch { scope: scope.clone(), report });
  }
  #[cold]
  fn record_skipped_trace(&self, event_hash: u64, event: &str, scope: &Scope, sync_only: bool) {
    let mut skipped = Vec::new();
    if let Some(entries) = self.merged_entries_hashed(event_hash, event) {
      for h in entries.iter().filter(|h| !(sync_only && h.is_async_only_wildcard())) {
        if let Err(reason) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(event, reason));
        }
      }
    }
    self.record_trace(scope, DispatchReport { event: event.to_owned(), called: Vec::new(), skipped, stopped_by: None, total_duration: Duration::ZERO });
  }
  fn clear_manual_trace(&self) {
    let mut st = lock(&self.tracer.state);
    if st.sessions == 0 {
      st.clear_all();
    } else {
      st.manual_start_seq = st.base_seq + st.dispatches.len() as u64;
    }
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
      for h in entries {
        if h.is_alive() && called_ids.is_none_or(|ids| !ids.contains(&h.id)) {
          let matches_scope = h.matches(scope);
          if (!only_matching || matches_scope) && (include_all_scopes || matches_scope || scope.hears(&h.scope)) {
            group.push(h.to_info(name, matches_scope));
          }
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
    let not_called = self.all_live_listeners(Some(&called_ids), scope, false, false);
    EventTraceReport { dispatches, called, not_called, skipped, orphaned_events, total_duration, dropped_dispatches }
  }
  fn has_any_for(&self, name: &str, scope: &Scope, sync_only: bool) -> bool {
    if name.contains('*')
      && let Ok(wk) = parse_wildcard_pattern(name)
    {
      return self.wildcards.has_any_for(sync_only) && self.wildcards.load_index().bucket(&wk).iter().any(|h| (!sync_only || h.is_sync_wildcard()) && h.check_eligible(scope).is_ok());
    }
    self.has_exact_in_scope(name, scope) || (self.wildcards.has_any_for(sync_only) && self.wildcards.load_index().has_match(name, scope, sync_only))
  }
  #[inline(always)]
  fn adj_wild_count(&self, count: &AtomicUsize, lock_mu: &Mutex<()>, bit: u64, inc: bool) {
    let fast =
      if inc { count.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n > 0).then_some(n + 1)) } else { count.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n > 1).then_some(n - 1)) };
    if fast.is_err() {
      let _lk = lock(lock_mu);
      if inc {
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
  fn adj_live(&self, wild: WildcardKind, inc: bool) {
    if inc {
      self.live_hooks.fetch_add(1, Ordering::AcqRel);
    } else {
      self.live_hooks.fetch_sub(1, Ordering::AcqRel);
    }
    if matches!(wild, WildcardKind::Sync | WildcardKind::Both) {
      self.adj_wild_count(&self.wildcards.sync_count, &self.wildcards.sync_lock, WILD_ACTIVE_BIT, inc);
    }
    if matches!(wild, WildcardKind::Async | WildcardKind::Both) {
      self.adj_wild_count(&self.wildcards.async_count, &self.wildcards.async_lock, ASYNC_WILD_ACTIVE_BIT, inc);
    }
  }
  #[inline(always)]
  fn inc_live(&self, wild: WildcardKind) {
    self.adj_live(wild, true);
  }
  #[inline(always)]
  fn dec_live(&self, wild: WildcardKind) {
    self.adj_live(wild, false);
  }
  pub(super) fn dispose_hook(&self, entry: &HookEntry) {
    if entry.state.swap(STATE_DEAD, Ordering::SeqCst) != STATE_DEAD {
      let exact_hash = if let Some(HookSlot::Exact(name_hash, ..)) = entry.slot.get() {
        let shard = self.shard_hashed(*name_hash);
        shard.dispose_epoch.fetch_add(1, Ordering::SeqCst);
        if self.wildcards.has_any() {
          self.dispose_epoch.0.fetch_add(1, Ordering::SeqCst);
        }
        Some(*name_hash)
      } else {
        self.dispose_epoch.0.fetch_add(1, Ordering::SeqCst);
        None
      };
      entry.clear_abort_sub();
      entry.handler.clear_wildcard();
      self.dec_live(entry.wildcard_kind());
      self.remove_entry(entry);
      if self.tls_populated.load(Ordering::Acquire) {
        if let Some(name_hash) = exact_hash {
          clear_event_tls_slot(self.id, name_hash);
        } else if entry.is_sync_wildcard() {
          clear_event_tls_bus(self.id);
        }
      }
    }
  }
  #[inline]
  fn with_snap_hashed<R>(&self, name_hash: u64, name: &str, default: R, f: impl FnOnce(&HookSnap) -> R) -> R {
    self.shard_hashed(name_hash).load_snap().get(name).map_or(default, |s| f(s))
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
  #[inline]
  fn count(&self, name: &str) -> usize {
    if !self.wildcards.has_any() {
      return self.exact_count(name);
    }
    let idx = self.wildcards.load_index();
    if name.contains('*')
      && let Ok(wk) = parse_wildcard_pattern(name)
    {
      return idx.bucket(&wk).iter().filter(|h| h.is_alive()).count();
    }
    self.exact_count(name) + idx.count_matching(name)
  }
  fn event_names(&self) -> Vec<String> {
    let mut names = Vec::new();
    self.for_each_bucket(|name, entries| {
      if entries.iter().any(|h| h.is_alive()) {
        names.push(name.to_owned());
      }
    });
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
    if name.contains('*')
      && let Ok(wk) = parse_wildcard_pattern(name)
    {
      if !self.wildcards.has_any() {
        return Vec::new();
      }
      return Self::map_listener_infos(self.wildcards.load_index().bucket(&wk), name, scope, only_matching);
    }
    self.merged_entries(name).map_or_else(Vec::new, |entries| Self::map_listener_infos(&entries, name, scope, only_matching))
  }
  fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> {
    handle.entry.with_event_hook(|bus, h| {
      if bus.id != self.id || !h.is_alive() {
        return None;
      }
      match h.slot.get()? {
        HookSlot::Exact(_, event_name, prio) => (*event_name == name).then_some(*prio),
        HookSlot::Wildcard(wk, prio) => {
          if name.contains('*')
            && let Ok(query_wk) = parse_wildcard_pattern(name)
          {
            (*wk == query_wk).then_some(*prio)
          } else {
            wk.matches_event(name).then_some(*prio)
          }
        }
      }
    })?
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
  fn is_compatible<E: EventKey>(h: &HookEntry, expected: EventListenerKind, allow_async_wild: bool) -> bool {
    (if allow_async_wild { h.is_wildcard() } else { h.is_sync_wildcard() }) || (h.handler.kind() == expected && h.payload_ty == TypeId::of::<E::Payload>())
  }
  #[inline]
  fn dispatch_wildcard_slot<E: EventKey>(slot: &ArcSwapOption<WildcardFn>, payload: &E::Payload) -> Result<(), CoreError> {
    match slot.load().as_deref() {
      Some(f) => f(&WildcardEvent { name: E::NAME, payload }),
      None => Ok(()),
    }
  }
  #[inline]
  fn dispatch_stream_sync<E: EventKey>(slot: &ArcSwapOption<StreamTx<AsyncWildcardEvent>>) -> Result<(), CoreError> {
    if let Some(tx) = slot.load().as_deref() {
      tx.send_sync(AsyncWildcardEvent { name: E::NAME, payload: unit_arc() });
    }
    Ok(())
  }
  fn dispatch_wildcard<E: EventKey>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(slot) => Self::dispatch_wildcard_slot::<E>(slot, payload),
      HookHandler::StreamWildcard(slot) => Self::dispatch_stream_sync::<E>(slot),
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
      HookHandler::StreamWildcard(slot) => Self::dispatch_stream_sync::<E>(slot),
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
      HookHandler::StreamWildcard(slot) => Self::dispatch_stream_sync::<E>(slot),
      _ => Err(mismatch_err::<E>(h, EventListenerKind::MutSync, "output")),
    }
  }
  async fn dispatch_async<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(slot) => Self::dispatch_wildcard_slot::<E>(slot, payload.as_ref()),
      HookHandler::AsyncWildcard(slot) => {
        let Some(f) = slot.load_full() else { return Ok(()) };
        f(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await
      }
      HookHandler::StreamWildcard(slot) => {
        if let Some(tx) = slot.load_full() {
          tx.send_async(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await?;
        }
        Ok(())
      }
      HookHandler::Async { typed, .. } if h.payload_ty == TypeId::of::<E::Payload>() => match typed.downcast_ref::<TypedAsyncEmit<E::Payload>>() {
        Some(f) => f(payload).await,
        None => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
      },
      _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
    }
  }
  #[cold]
  fn agg_one(name: &str, err: ErrMsg) -> AggregateError {
    AggregateError::new(name, vec![err.0])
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
  #[cold]
  #[inline(never)]
  fn agg_one_box(name: &str, err: ErrMsg) -> Box<AggregateError> {
    Box::new(AggregateError::new(name, vec![err.0]))
  }
  #[cold]
  #[inline(never)]
  fn agg_panic_box(name: &str, payload: Box<dyn Any + Send>) -> Box<AggregateError> {
    Box::new(AggregateError::new(name, vec![CoreError::from_panic(payload, name).to_string()]))
  }
  #[cold]
  #[inline(never)]
  fn one_scope_matches(snap: &HookSnap, entry: &HookEntry, scope: &Scope) -> bool {
    snap.scopes.first().map_or_else(|| entry.matches(scope), |s| s.matches(scope.0.as_slice()))
  }
  #[inline(always)]
  fn run_fast_slice<F, S>(
    ctx: FastSliceCtx<'_>, fast: &FastSlice<F>, state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    match fast {
      FastSlice::One { entry, f } => {
        if (!ctx.snap.all_unscoped && !Self::one_scope_matches(ctx.snap, entry, ctx.scope)) || (ctx.bus_disp_ep.load(Ordering::Acquire) != ctx.snap.dispose_epoch && !entry.is_alive()) {
          return Ok(0);
        }
        match std::panic::catch_unwind(AssertUnwindSafe(|| call(f, state))) {
          Ok(None) => Ok(1),
          Ok(Some(err)) => Err(Self::agg_one_box(ctx.name, *err)),
          Err(p) => Err(Self::agg_panic_box(ctx.name, p)),
        }
      }
      FastSlice::Two { e0, f0, e1, f1 } => Self::run_fast_two(ctx, (e0, f0), (e1, f1), state, call, stopped),
      FastSlice::Many { entries, fns } => {
        if ctx.snap.all_unscoped {
          Self::run_fast_many::<false, F, S>(ctx, entries, fns, state, call, stopped)
        } else {
          Self::run_fast_many::<true, F, S>(ctx, entries, fns, state, call, stopped)
        }
      }
    }
  }
  #[inline]
  fn run_fast_two<F, S>(
    ctx: FastSliceCtx<'_>, (e0, f0): (&Arc<HookEntry>, &F), (e1, f1): (&Arc<HookEntry>, &F), state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    if !ctx.snap.all_unscoped {
      return Self::run_fast_many::<true, &F, S>(ctx, &ctx.snap.entries, &[f0, f1], state, |f, s| call(*f, s), stopped);
    }
    let (bus_ep, snap_ep) = (ctx.bus_disp_ep, ctx.snap.dispose_epoch);
    let mut errs: Option<Box<ErrList>> = None;
    let mut ran = 0usize;
    let mut idx = 0u8;
    let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
      if bus_ep.load(Ordering::Acquire) == snap_ep || e0.is_alive() {
        idx = 1;
        if let Some(err) = call(f0, state) {
          Self::push_err(&mut errs, err.0);
        }
        ran += 1;
      }
      if !stopped(state) && (bus_ep.load(Ordering::Acquire) == snap_ep || e1.is_alive()) {
        idx = 2;
        if let Some(err) = call(f1, state) {
          Self::push_err(&mut errs, err.0);
        }
        ran += 1;
      }
    }));
    if let Err(p) = res {
      Self::push_err(&mut errs, CoreError::from_panic(p, ctx.name).to_string());
      if idx == 1 && !stopped(state) && (bus_ep.load(Ordering::Acquire) == snap_ep || e1.is_alive()) {
        match std::panic::catch_unwind(AssertUnwindSafe(|| call(f1, state))) {
          Ok(err) => {
            if let Some(e) = err {
              Self::push_err(&mut errs, e.0);
            }
            ran += 1;
          }
          Err(p2) => Self::push_err(&mut errs, CoreError::from_panic(p2, ctx.name).to_string()),
        }
      }
    }
    match errs {
      None => Ok(ran),
      Some(e) => Err(Box::new(Self::agg_many(ctx.name, *e))),
    }
  }
  #[inline(never)]
  fn run_fast_many<const SCOPED: bool, F, S>(
    ctx: FastSliceCtx<'_>, entries: &[Arc<HookEntry>], fns: &[F], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let scopes: &[ScopeTag] = &ctx.snap.scopes;
    let len = fns.len();
    assert_eq!(entries.len(), len);
    if SCOPED {
      assert_eq!(scopes.len(), len);
    }
    let (name, bus_disp_ep, snap_disp_ep, target_scope) = (ctx.name, ctx.bus_disp_ep, ctx.snap.dispose_epoch, ctx.scope.0.as_slice());
    let mut st: (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while st.0 < len && !stopped(state) {
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let start = st.0;
        for i in start..len {
          st.0 = i + 1;
          if (SCOPED && !scopes[i].matches(target_scope)) || (bus_disp_ep.load(Ordering::Acquire) != snap_disp_ep && !entries[i].is_alive()) {
            st.1 += 1;
            continue;
          }
          if let Some(err) = call(&fns[i], state) {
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
    match st.2 {
      None => Ok(len - st.1),
      Some(errs) => Err(Box::new(Self::agg_many(name, *errs))),
    }
  }
  #[inline(always)]
  fn run_fast_sync<P>(name: &str, fast: &FastSync<P>, snap: &HookSnap, payload: &P, bus_disp_ep: &AtomicU64, scope: &Scope) -> Result<usize, Box<AggregateError>> {
    Self::run_fast_slice(FastSliceCtx { name, snap, bus_disp_ep, scope }, fast, &mut (), |f, _| f(payload), |_| false)
  }
  #[inline(always)]
  fn run_fast_mut_sync<P>(name: &str, fast: &FastMutSync<P>, snap: &HookSnap, payload: &mut P, bus_disp_ep: &AtomicU64, scope: &Scope) -> Result<bool, Box<AggregateError>> {
    let mut control = EventControl::default();
    Self::run_fast_slice(FastSliceCtx { name, snap, bus_disp_ep, scope }, fast, &mut control, |f, ctrl| f(payload, ctrl), EventControl::is_propagation_stopped)?;
    Ok(control.is_propagation_stopped())
  }
  #[cold]
  #[inline(never)]
  fn flush_tls_purge(tls: &EventTls) {
    let mask = tls.purge_mask.replace(0);
    if mask != 0 {
      clear_event_tls_mask(tls, mask);
    }
  }
  #[cold]
  fn record_event_tls(&self, key: EventTlsKey, disp_ep: u64, make_entry: impl FnOnce() -> EventTlsEntry) {
    if (key.ver & (1 | TRACE_ACTIVE_BIT)) != 0 || (key.ver & VERSION_MASK) == 0 || disp_ep == u64::MAX {
      return;
    }
    if (key.ver & WILD_ACTIVE_BIT) != 0 && key.wild_epoch == 0 {
      return;
    }
    let _ = EVENT_TLS_CACHE.try_with(|tls| {
      let mut dropped = Vec::new();
      if let (Ok(mut slots), Ok(mut alives)) = (tls.slots.try_borrow_mut(), tls.bus_alive.try_borrow_mut()) {
        let mut shard_idxs = tls.shard_idxs.get();
        if tls.bus_mask.get() != 0 {
          let mut evicted_any = false;
          for (i, (s, alive)) in slots.iter_mut().zip(alives.iter_mut()).enumerate() {
            if matches!(s.entry, EventTlsEntry::Empty) {
              continue;
            }
            let stale = if s.bus_id == self.id {
              let cur_ver = self.shards[shard_idxs[i] as usize].store.version.load(Ordering::Relaxed);
              let cur_wild = if (cur_ver & WILD_ACTIVE_BIT) != 0 { self.wildcards.sync_epoch.load(Ordering::Relaxed) } else { 0 };
              cur_ver != s.shard_ver || cur_wild != s.wild_epoch
            } else {
              alive.as_ref().is_some_and(|w| w.strong_count() == 0)
            };
            if stale {
              dropped.extend(take_tls_slot(s, alive));
              evicted_any = true;
            }
          }
          if evicted_any {
            recompute_bus_mask(tls, &slots);
          }
        }
        let slot = &mut slots[key.tls_idx];
        let mut hits = tls.hits.get();
        if slot.bus_id == self.id && slot.shard_ver == key.ver && slot.wild_epoch == key.wild_epoch && slot.name_eq(key.name) {
          let h = hits[key.tls_idx].saturating_add(1);
          hits[key.tls_idx] = h;
          tls.hits.set(hits);
          if h >= EVENT_TLS_PROMOTE_HITS {
            let entry = make_entry();
            slot.exact_ver = match &entry {
              EventTlsEntry::Exact(snap) if key.wild_epoch == 0 && (key.ver & (1 | FLAG_BITS)) == 0 && snap.all_unscoped => key.ver,
              _ => 1,
            };
            alives[key.tls_idx] = Some(Arc::downgrade(&self.alive_token));
            let prev = std::mem::replace(&mut slot.entry, entry);
            if !matches!(prev, EventTlsEntry::Empty) {
              dropped.push(prev);
            }
            tls.bus_mask.set(tls.bus_mask.get() | bus_bit(self.id));
            if !self.tls_populated.load(Ordering::Relaxed) {
              self.tls_populated.store(true, Ordering::Release);
            }
          }
        } else {
          hits[key.tls_idx] = 1;
          shard_idxs[key.tls_idx] = key.shard_idx as u8;
          tls.hits.set(hits);
          tls.shard_idxs.set(shard_idxs);
          let had = take_tls_slot(slot, &mut alives[key.tls_idx]);
          *slot = EventTlsSlot { exact_ver: 1, bus_id: self.id, shard_ver: key.ver, wild_epoch: key.wild_epoch, name: key.name, entry: EventTlsEntry::Empty };
          if let Some(prev) = had {
            dropped.push(prev);
            recompute_bus_mask(tls, &slots);
          }
        }
      }
      drop(dropped);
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
  #[inline]
  fn emit_sync_generic<D: SyncEmitter>(&self, scope: &Scope, mut arg: D::Arg<'_>) -> Result<D::Out, Box<AggregateError>> {
    let name_hash = const { hash_str_const(D::Key::NAME) };
    let shard_idx = self.shard_idx_hashed(name_hash);
    let shard = &self.shards[shard_idx];
    let ver = shard.store.version.load(Ordering::Acquire);
    let tls_idx = event_tls_idx(self.id, name_hash);
    let hit = EVENT_TLS_CACHE
      .try_with(|tls| {
        let res = if let Ok(slots) = tls.slots.try_borrow() {
          let slot = &slots[tls_idx & (EVENT_TLS_SLOTS - 1)];
          if slot.exact_ver == ver && slot.bus_id == self.id && slot.name_eq(D::Key::NAME) {
            if let EventTlsEntry::Exact(snap) = &slot.entry { Some(D::run_snap::<true>(self, shard, snap, None, scope, &mut arg)) } else { None }
          } else {
            None
          }
        } else {
          None
        };
        if tls.purge_mask.get() != 0 {
          Self::flush_tls_purge(tls);
        }
        res
      })
      .ok()
      .flatten();
    if let Some(res) = hit {
      return res;
    }
    self.emit_sync_slow::<D>(scope, &mut arg, name_hash, shard_idx, ver, shard)
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_slow<D: SyncEmitter>(&self, scope: &Scope, arg: &mut D::Arg<'_>, name_hash: u64, shard_idx: usize, ver: u64, shard: &EventShard) -> Result<D::Out, Box<AggregateError>> {
    let tls_idx = event_tls_idx(self.id, name_hash);
    if (ver & (1 | FLAG_BITS)) == 0 && (ver & VERSION_MASK) != 0 {
      let guard = shard.store.snap.load();
      if let Some(snap) = Self::lookup_shard_snap(&guard, D::Key::NAME) {
        if snap.all_unscoped && !snap.has_capped && snap.dispose_epoch != u64::MAX {
          self.record_event_tls(EventTlsKey { tls_idx, shard_idx, name: D::Key::NAME, ver, wild_epoch: 0 }, snap.dispose_epoch, || EventTlsEntry::Exact(Arc::clone(snap)));
        }
        return D::run_snap::<false>(self, shard, snap, None, scope, arg);
      }
    } else if (ver & (1 | TRACE_ACTIVE_BIT)) == 0 && (ver & WILD_ACTIVE_BIT) != 0 {
      let wild_epoch = self.wildcards.sync_epoch();
      if wild_epoch != 0 {
        let hit = EVENT_TLS_CACHE
          .try_with(|tls| {
            let res = if let Ok(slots) = tls.slots.try_borrow() {
              let slot = &slots[tls_idx];
              if slot.bus_id == self.id && slot.shard_ver == ver && slot.wild_epoch == wild_epoch && slot.name_eq(D::Key::NAME) {
                match &slot.entry {
                  EventTlsEntry::Exact(snap) => Some(D::run_snap::<false>(self, shard, snap, None, scope, arg)),
                  EventTlsEntry::Wild(wc) => Some(D::run_wild_cache(self, wc, scope, arg)),
                  EventTlsEntry::Empty => None,
                }
              } else {
                None
              }
            } else {
              None
            };
            if tls.purge_mask.get() != 0 {
              Self::flush_tls_purge(tls);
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
    self.emit_sync_miss::<D>(scope, arg, name_hash, shard_idx, (ver & WILD_ACTIVE_BIT) != 0, shard)
  }
  #[inline]
  fn record_snap_tls(&self, key: EventTlsKey, snap: &Arc<HookSnap>, wild: Option<&Arc<WildCache>>) {
    if (key.ver & WILD_ACTIVE_BIT) == 0 || key.wild_epoch == 0 || self.wildcards.sync_epoch() != key.wild_epoch {
      return;
    }
    match wild {
      Some(wc) if wc.merged.is_some() => {
        if wc.epoch == key.wild_epoch && !wc.has_capped {
          self.record_event_tls(key, wc.dispose_epoch, || EventTlsEntry::Wild(Arc::clone(wc)));
        }
      }
      _ => {
        if !snap.has_capped {
          self.record_event_tls(key, snap.dispose_epoch, || EventTlsEntry::Exact(Arc::clone(snap)));
        }
      }
    }
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_miss<D: SyncEmitter>(&self, scope: &Scope, arg: &mut D::Arg<'_>, name_hash: u64, shard_idx: usize, has_wild: bool, shard: &EventShard) -> Result<D::Out, Box<AggregateError>> {
    if self.is_tracing() {
      return D::run_traced(self, scope, arg);
    }
    let (guard, ver) = shard.load_snap_versioned();
    let tls_idx = event_tls_idx(self.id, name_hash);
    if let Some(snap) = Self::lookup_shard_snap(&guard, D::Key::NAME) {
      if !has_wild && (ver & WILD_ACTIVE_BIT) == 0 && self.wildcards.sync_count() == 0 {
        if snap.all_unscoped && !snap.has_capped && snap.dispose_epoch != u64::MAX {
          self.record_event_tls(EventTlsKey { tls_idx, shard_idx, name: D::Key::NAME, ver, wild_epoch: 0 }, snap.dispose_epoch, || EventTlsEntry::Exact(Arc::clone(snap)));
        }
        return D::run_snap::<false>(self, shard, snap, None, scope, arg);
      }
      let cur_epoch = self.wildcards.sync_epoch();
      let tls_key = EventTlsKey { tls_idx, shard_idx, name: D::Key::NAME, ver, wild_epoch: cur_epoch };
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
    clear_event_tls_slot(self.id, name_hash);
    if !has_wild && (ver & WILD_ACTIVE_BIT) == 0 && self.wildcards.sync_count() == 0 {
      return Ok(D::EMPTY);
    }
    self.emit_sync_wild_only::<D>(scope, arg, tls_idx, shard_idx, ver)
  }
  #[cold]
  fn emit_sync_wild_only<D: SyncEmitter>(&self, scope: &Scope, arg: &mut D::Arg<'_>, tls_idx: usize, shard_idx: usize, ver: u64) -> Result<D::Out, Box<AggregateError>> {
    let wc = self.wildcards.load_sync_wild_only(D::Key::NAME, &self.dispose_epoch.0);
    if (ver & WILD_ACTIVE_BIT) != 0 && wc.epoch != 0 && !wc.has_capped && self.wildcards.sync_epoch() == wc.epoch {
      self.record_event_tls(EventTlsKey { tls_idx, shard_idx, name: D::Key::NAME, ver, wild_epoch: wc.epoch }, wc.dispose_epoch, || EventTlsEntry::Wild(Arc::clone(&wc)));
    }
    D::run_wild_cache(self, &wc, scope, arg)
  }
  #[inline(always)]
  fn emit_in_scope_counted<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> Result<usize, AggregateError> {
    self.emit_sync_generic::<SyncDispatch<E>>(scope, payload).map_err(|e| *e)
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
  #[inline(always)]
  fn emit_mut_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.emit_sync_generic::<MutSyncDispatch<E>>(scope, payload).map(|v| v != 0).map_err(|e| *e)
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
  fn try_with_fast_clean<'a, R>(&'a self, name_hash: u64, name: &'static str, flag_mask: u64, f: impl FnOnce(&'a EventShard, &HookSnap) -> Option<R>) -> Option<R> {
    let shard = self.shard_hashed(name_hash);
    let ver = shard.store.version.load(Ordering::Acquire);
    if (ver & (1 | flag_mask)) != 0 || (ver & VERSION_MASK) == 0 {
      return None;
    }
    let guard = shard.store.snap.load();
    let snap = Self::lookup_shard_snap(&guard, name)?;
    f(shard, snap)
  }
  #[inline(always)]
  fn try_load_fast_clean<T>(&self, name_hash: u64, name: &'static str, flag_mask: u64, extract: impl FnOnce(&HookSnap) -> Option<T>) -> Option<(&EventShard, T, u64)> {
    self.try_with_fast_clean(name_hash, name, flag_mask, |shard, snap| extract(snap).map(|fast| (shard, fast, snap.dispose_epoch)))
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
    if !self.wildcards.has_any_for(sync_only) {
      return Err(None);
    }
    let wild = self.matching_wildcards(name);
    Err((!wild.is_empty()).then_some(MergedEntries::Owned(wild)))
  }
  async fn run_mut_async_entries<const TRACED: bool, E: EventKey<Mode = MutAsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: E::Payload,
  ) -> (Result<(E::Payload, bool), CoreError>, Option<DispatchReport>) {
    let total_t = TRACED.then(TraceTimer::start);
    let (mut cur, mut control, mut called, mut skipped, mut stopped_by, mut guard) = (Some(payload), EventControl::default(), Vec::new(), Vec::new(), None, self.once_guard());
    let mut out_err: Option<CoreError> = None;
    for h in entries.into_iter().flatten().filter(|h| !h.is_async_only_wildcard()) {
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
        if TRACED {
          skipped.push(h.to_skipped(E::NAME, reason));
        }
        continue;
      }
      let async_fn = match &h.handler {
        HookHandler::AsyncMut { typed, .. } => typed.downcast_ref::<TypedAsyncMut<E::Payload>>(),
        _ => None,
      };
      if !h.is_sync_wildcard() && async_fn.is_none() {
        let err = mismatch_err::<E>(h, EventListenerKind::MutAsync, "output");
        if !TRACED {
          return (Err(err), None);
        }
        cur = None;
        called.push(h.to_trace(E::NAME, Duration::ZERO, false, Some(err.to_string())));
        out_err = Some(err);
        continue;
      }
      if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
        if TRACED {
          skipped.push(h.to_skipped(E::NAME, reason));
        }
        continue;
      }
      let t = TRACED.then(TraceTimer::start);
      if let Some(f) = async_fn {
        let Some(payload_val) = cur.take() else { continue };
        match f(payload_val, control).await {
          Ok((next_cur, next_ctrl)) => {
            (cur, control) = (Some(next_cur), next_ctrl);
            if TRACED {
              let stopped_now = control.is_propagation_stopped() && stopped_by.is_none();
              if stopped_now {
                stopped_by = Some(h.id);
              }
              called.push(h.to_trace(E::NAME, t.map_or(Duration::ZERO, |t| t.elapsed()), stopped_now, None));
            }
          }
          Err(err) => {
            if !TRACED {
              return (Err(err), None);
            }
            called.push(h.to_trace(E::NAME, t.map_or(Duration::ZERO, |t| t.elapsed()), false, Some(err.to_string())));
            out_err = Some(err);
          }
        }
      } else {
        let err = cur.as_ref().and_then(|p| Self::dispatch_wildcard::<E>(h, p).err());
        if TRACED {
          called.push(h.to_trace(E::NAME, t.map_or(Duration::ZERO, |t| t.elapsed()), false, err.as_ref().map(ToString::to_string)));
        }
        if let Some(e) = err {
          if !TRACED {
            return (Err(e), None);
          }
          cur = None;
          out_err = Some(e);
        }
      }
    }
    drop(guard);
    let report = total_t.map(|t| DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by, total_duration: t.elapsed() });
    let res = match (cur, out_err) {
      (_, Some(err)) => Err(err),
      (Some(p), None) => Ok((p, control.is_propagation_stopped())),
      (None, None) => Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))),
    };
    (res, report)
  }
  async fn emit_mut_async_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> {
    macro_rules! run_slice {
      ($slice:expr, $payload:expr, $alive:expr) => {{
        let (mut cur, mut control) = ($payload, EventControl::default());
        for (entry, f) in $slice.iter() {
          if control.is_propagation_stopped() {
            break;
          }
          if !$alive(entry) {
            continue;
          }
          (cur, control) = f(cur, control).await?;
        }
        return Ok((cur, control.is_propagation_stopped()));
      }};
    }
    if let Some((shard, slice, snap_ep)) =
      self.try_load_fast_clean(const { hash_str_const(E::NAME) }, E::NAME, FLAG_BITS, |s| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()).cloned())
    {
      let shard_ep = &shard.dispose_epoch;
      run_slice!(slice, payload, |e: &HookEntry| shard_ep.load(Ordering::Acquire) == snap_ep || e.is_alive());
    }
    if self.is_tracing() {
      let entries = self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
      let (res, report) = self.run_mut_async_entries::<true, E>(entries.as_deref(), scope, payload).await;
      if let Some(report) = report {
        self.record_trace(scope, report);
      }
      return res;
    }
    let entries = match self.plan_async(E::NAME, const { hash_str_const(E::NAME) }, true, |s| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()).cloned()) {
      Ok(slice) => run_slice!(slice, payload, HookEntry::is_alive),
      Err(Some(entries)) => entries,
      Err(None) => return Ok((payload, false)),
    };
    self.run_mut_async_entries::<false, E>(Some(&entries), scope, payload).await.0
  }
  async fn run_fast_async_pairs<'a, P: 'a>(
    name: &str, concurrency: Option<usize>, pairs: impl Iterator<Item = (&'a HookEntry, &'a TypedAsyncEmit<P>)>, payload: Arc<P>, alive: impl Fn(&HookEntry) -> bool,
  ) -> Result<(), AggregateError> {
    let mut errors: Option<Box<ErrList>> = None;
    if let Some(concurrency) = concurrency {
      let limit = concurrency.max(1);
      let mut futs = futures_util::stream::FuturesUnordered::new();
      let mut on_res = |res: Result<(), CoreError>| {
        if let Err(err) = res {
          Self::push_err(&mut errors, err.to_string());
        }
      };
      for (e, f) in pairs {
        if alive(e) {
          futs.push(f(Arc::clone(&payload)));
          Self::drain_bounded(&mut futs, limit, &mut on_res).await;
        }
      }
      Self::drain_bounded(&mut futs, 1, &mut on_res).await;
    } else {
      for (e, f) in pairs {
        if alive(e)
          && let Err(err) = f(Arc::clone(&payload)).await
        {
          Self::push_err(&mut errors, err.to_string());
        }
      }
    }
    Self::finish_err_list(name, (), errors)
  }
  async fn run_fast_async_slice<P>(name: &str, concurrency: Option<usize>, fast: &FastSlice<TypedAsyncEmit<P>>, payload: Arc<P>, alive: impl Fn(&HookEntry) -> bool) -> Result<(), AggregateError> {
    match fast {
      FastSlice::One { entry, f } => {
        if !alive(entry) {
          Ok(())
        } else {
          f(payload).await.map_err(|err| Self::agg_one(name, ErrMsg(err.to_string())))
        }
      }
      FastSlice::Two { e0, f0, e1, f1 } => Self::run_fast_async_pairs(name, concurrency, [(e0.as_ref(), f0), (e1.as_ref(), f1)].into_iter(), payload, alive).await,
      FastSlice::Many { entries, fns } => Self::run_fast_async_pairs(name, concurrency, entries.iter().map(Arc::as_ref).zip(fns.iter()), payload, alive).await,
    }
  }
  async fn emit_async_mode<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>, concurrency: Option<usize>) -> Result<(), AggregateError> {
    if let Some((shard, fast, snap_ep)) =
      self.try_load_fast_clean(const { hash_str_const(E::NAME) }, E::NAME, ALL_FLAG_BITS, |s| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>()).cloned())
    {
      let shard_ep = &shard.dispose_epoch;
      return Self::run_fast_async_slice(E::NAME, concurrency, fast.as_ref(), payload, |e: &HookEntry| shard_ep.load(Ordering::Acquire) == snap_ep || e.is_alive()).await;
    }
    self.emit_async_slow::<E>(scope, payload, concurrency).await
  }
  fn prepare_async_entry<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, h: &Arc<HookEntry>, scope: &Scope, fired: &mut Vec<Arc<HookEntry>>, called: &mut Vec<ListenerTrace>, skipped: &mut Vec<SkippedListener>, errors: &mut Vec<String>,
  ) -> bool {
    if let Err(reason) = h.check_eligible(scope) {
      if TRACED {
        skipped.push(h.to_skipped(E::NAME, reason));
      }
      return false;
    }
    if !Self::is_compatible::<E>(h, EventListenerKind::Async, true) {
      let msg = mismatch_err::<E>(h, EventListenerKind::Async, "output").to_string();
      if TRACED {
        called.push(h.to_trace(E::NAME, Duration::ZERO, false, Some(msg.clone())));
      }
      errors.push(msg);
      return false;
    }
    if let Err(reason) = h.claim_traced(self, fired, scope) {
      if TRACED {
        skipped.push(h.to_skipped(E::NAME, reason));
      }
      return false;
    }
    true
  }
  async fn run_async_entries<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>,
  ) -> (Result<(), AggregateError>, Option<DispatchReport>) {
    let total_t = TRACED.then(TraceTimer::start);
    let (payload_any, mut called, mut skipped, mut errors, mut guard): (AnyArc, _, _, _, _) = (Arc::clone(&payload) as AnyArc, Vec::new(), Vec::new(), Vec::new(), self.once_guard());
    for h in entries.into_iter().flatten() {
      if !self.prepare_async_entry::<TRACED, E>(h, scope, &mut guard.fired, &mut called, &mut skipped, &mut errors) {
        continue;
      }
      let t = TRACED.then(TraceTimer::start);
      let err = Self::dispatch_async::<E>(h, Arc::clone(&payload), Arc::clone(&payload_any)).await.err().map(|e| e.to_string());
      if TRACED {
        called.push(h.to_trace(E::NAME, t.map_or(Duration::ZERO, |t| t.elapsed()), false, err.clone()));
      }
      if let Some(msg) = err {
        errors.push(msg);
      }
    }
    drop(guard);
    let report = total_t.map(|t| DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by: None, total_duration: t.elapsed() });
    (finish_agg(E::NAME, (), errors), report)
  }
  #[cold]
  fn emit_async_slow<'a, E: EventKey<Mode = AsyncMode>>(&'a self, scope: &'a Scope, payload: Arc<E::Payload>, concurrency: Option<usize>) -> BoxFuture<'a, Result<(), AggregateError>> {
    Box::pin(async move {
      if self.is_tracing() {
        let entries = self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
        let (res, report) = match concurrency {
          Some(c) => self.run_async_parallel_entries::<true, E>(entries.as_deref(), scope, payload, c).await,
          None => self.run_async_entries::<true, E>(entries.as_deref(), scope, payload).await,
        };
        if let Some(report) = report {
          self.record_trace(scope, report);
        }
        return res;
      }
      let entries = match self.plan_async(E::NAME, const { hash_str_const(E::NAME) }, false, |s| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>()).cloned()) {
        Ok(fast) => return Self::run_fast_async_slice(E::NAME, concurrency, fast.as_ref(), payload, HookEntry::is_alive).await,
        Err(Some(entries)) => entries,
        Err(None) => return Ok(()),
      };
      match concurrency {
        Some(c) => self.run_async_parallel_entries::<false, E>(Some(&entries), scope, payload, c).await.0,
        None => self.run_async_entries::<false, E>(Some(&entries), scope, payload).await.0,
      }
    })
  }
  async fn drain_bounded<Fut: Future>(futs: &mut futures_util::stream::FuturesUnordered<Fut>, limit: usize, mut on_item: impl FnMut(Fut::Output)) {
    while futs.len() >= limit {
      if let Some(item) = futs.next().await {
        on_item(item);
      }
    }
  }
  fn record_async_item(called: &mut Vec<ListenerTrace>, errors: &mut Vec<String>, res: (Option<ListenerTrace>, Option<String>)) {
    if let Some(err) = res.1 {
      errors.push(err);
    }
    if let Some(trace) = res.0 {
      called.push(trace);
    }
  }
  async fn run_async_parallel_entries<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<(), AggregateError>, Option<DispatchReport>) {
    let total_t = TRACED.then(TraceTimer::start);
    let limit = concurrency.max(1);
    let (payload_any, mut called, mut skipped, mut errors, mut guard): (AnyArc, _, _, _, _) = (Arc::clone(&payload) as AnyArc, Vec::new(), Vec::new(), Vec::new(), self.once_guard());
    if let Some(entries) = entries {
      let mut futs = futures_util::stream::FuturesUnordered::new();
      for h in entries.iter() {
        Self::drain_bounded(&mut futs, limit, |res| Self::record_async_item(&mut called, &mut errors, res)).await;
        if !self.prepare_async_entry::<TRACED, E>(h, scope, &mut guard.fired, &mut called, &mut skipped, &mut errors) {
          continue;
        }
        let (h, pr, pa) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any));
        futs.push(async move {
          let t = TRACED.then(TraceTimer::start);
          let err = Self::dispatch_async::<E>(&h, pr, pa).await.err().map(|e| e.to_string());
          (t.map(|t| h.to_trace(E::NAME, t.elapsed(), false, err.clone())), err)
        });
      }
      Self::drain_bounded(&mut futs, 1, |res| Self::record_async_item(&mut called, &mut errors, res)).await;
    }
    drop(guard);
    let report = total_t.map(|t| DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by: None, total_duration: t.elapsed() });
    (finish_agg(E::NAME, (), errors), report)
  }
  fn run_traced_sync(
    &self, event_hash: u64, event: &str, scope: &Scope, mut check: impl FnMut(&HookEntry) -> Result<(), CoreError>, mut dispatch: impl FnMut(&HookEntry, &mut EventControl) -> Result<(), CoreError>,
  ) -> DispatchReport {
    let total_t = TraceTimer::start();
    let (mut called, mut skipped, mut control, mut stopped_by, mut guard) = (Vec::new(), Vec::new(), EventControl::default(), None, self.once_guard());
    let entries = if self.wildcards.sync_count() == 0 { self.snapshot_hashed(event_hash, event).map(MergedEntries::Exact) } else { self.merged_entries_hashed(event_hash, event) };
    if let Some(entries) = entries {
      called.reserve(entries.len());
      for h in entries.iter().filter(|h| !h.is_async_only_wildcard()) {
        if control.is_propagation_stopped() {
          skipped.push(h.to_skipped(event, h.stopped_skip_reason(scope)));
        } else if let Err(reason) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(event, reason));
        } else if let Err(err) = check(h) {
          called.push(h.to_trace(event, Duration::ZERO, false, Some(err.to_string())));
        } else if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
          skipped.push(h.to_skipped(event, reason));
        } else {
          let t = TraceTimer::start();
          let res = dispatch(h, &mut control);
          let stopped_now = control.is_propagation_stopped() && stopped_by.is_none();
          if stopped_now {
            stopped_by = Some(h.id);
          }
          called.push(h.to_trace(event, t.elapsed(), stopped_now, res.err().map(|e| e.to_string())));
        }
      }
    }
    drop(guard);
    DispatchReport { event: event.to_owned(), called, skipped, stopped_by, total_duration: total_t.elapsed() }
  }
  fn emit_traced_in_scope<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> DispatchReport {
    self.run_traced_sync(
      const { hash_str_const(E::NAME) },
      E::NAME,
      scope,
      |h| Self::is_compatible::<E>(h, EventListenerKind::Sync, false).then_some(()).ok_or_else(|| mismatch_err::<E>(h, EventListenerKind::Sync, "output")),
      |h, _| Self::dispatch_sync::<E>(h, payload),
    )
  }
  fn emit_mut_traced_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> DispatchReport {
    self.run_traced_sync(
      const { hash_str_const(E::NAME) },
      E::NAME,
      scope,
      |h| Self::is_compatible::<E>(h, EventListenerKind::MutSync, false).then_some(()).ok_or_else(|| mismatch_err::<E>(h, EventListenerKind::MutSync, "output")),
      |h, ctrl| Self::dispatch_mut_sync::<E>(h, payload, ctrl),
    )
  }
}

macro_rules! bail_entries {
  ($traced:ident, $bus:ident, $entries:ident, $scope:ident, $E:ident, $ty:ty, $kind:expr, |$f:ident| $call:expr) => {{
    let total_t = $traced.then(TraceTimer::start);
    let (mut tr, mut guard) = (BailTrace::new(), $bus.once_guard());
    for h in $entries {
      if $traced {
        if let Some($f) = tr.prepare::<$E, $ty>($bus, h, $scope, &mut guard.fired, $kind) {
          let t = TraceTimer::start();
          let res = $call;
          tr.record(h, $E::NAME, t.elapsed(), res);
        }
      } else {
        let $f = match Self::prepare_untraced_bail::<$E, $ty>($bus, h, $scope, &mut guard.fired, $kind) {
          Ok(Some(f)) => f,
          Ok(None) => continue,
          Err(e) => return (Err(e), None),
        };
        match $call {
          Ok(None) => continue,
          res => return (res, None),
        }
      }
    }
    drop(guard);
    (std::mem::replace(&mut tr.out, Ok(None)), total_t.map(|t| tr.into_report($E::NAME, t.elapsed())))
  }};
}

macro_rules! of_event_getters {
  ($($m:ident => $inner:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)+) => {
    $(pub fn $m<E: EventKey>(&self $(, $arg: $ty)*) -> $ret { self.$inner(E::NAME $(, $arg)*) })+
  };
}
impl Context {
  getters! { |s|
    pub fn has_any_hooks(&self) -> bool => s.inner.root.events.has_any_hooks();
    pub fn has_hooks(&self, name: &str) -> bool => s.inner.root.events.count(name) > 0;
    pub fn has_hooks_in_scope(&self, name: &str) -> bool => s.inner.root.events.has_any_for(name, &s.inner.scope, false);
    pub fn listener_count(&self, name: &str) -> usize => s.inner.root.events.count(name);
    pub fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> => s.inner.root.events.listener_priority(name, handle);
    pub fn event_names(&self) -> Vec<String> => s.inner.root.events.event_names();
    pub fn listeners(&self, name: &str) -> Vec<ListenerInfo> => s.inner.root.events.listeners(name, &s.inner.scope, false);
    pub fn listeners_in_scope(&self, name: &str) -> Vec<ListenerInfo> => s.inner.root.events.listeners(name, &s.inner.scope, true);
    pub fn all_listeners(&self) -> Vec<ListenerInfo> => s.inner.root.events.all_live_listeners(None, &s.inner.scope, false, true);
    pub fn all_listeners_in_scope(&self) -> Vec<ListenerInfo> => s.inner.root.events.all_live_listeners(None, &s.inner.scope, true, true);
    pub fn emitter(&self) -> EventEmitter => EventEmitter { ctx: s.clone() };
    pub fn is_event_tracing_enabled(&self) -> bool => s.inner.root.events.is_tracing();
    pub fn event_trace_limit(&self) -> usize => s.inner.root.events.trace_limit();
    pub fn trace_events(&self) -> EventTraceSession => s.inner.root.events.start_trace_session(s.inner.scope.clone());
    pub fn set_event_tracing(&self, enabled: bool) -> () => s.inner.root.events.set_tracing(enabled);
    pub fn set_event_trace_limit(&self, limit: usize) -> () => s.inner.root.events.set_trace_limit(limit);
    pub fn event_trace_report(&self) -> EventTraceReport => s.inner.root.events.build_trace_report(None, &s.inner.scope);
    pub fn clear_event_trace(&self) -> () => s.inner.root.events.clear_manual_trace();
    pub fn max_listeners(&self) -> usize => s.inner.root.events.max_listeners.load(Ordering::Relaxed);
    pub fn set_max_listeners(&self, max: usize) -> () => s.inner.root.events.set_max_listeners(max);
    pub fn clear_max_listeners_hook(&self) -> () => s.inner.root.events.max_listeners_hook.store(None);
  }
  pub fn set_max_listeners_hook<F: Fn(&MaxListenersWarning) + Send + Sync + 'static>(&self, hook: F) {
    self.inner.root.events.max_listeners_hook.store(Some(Arc::new(MaxListenersHook(Box::new(hook)))));
  }
  pub fn on_error<F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ErrorEvent, _>(l)
  }
  of_event_getters! {
    has_hooks_of => has_hooks() -> bool;
    has_hooks_in_scope_of => has_hooks_in_scope() -> bool;
    listener_count_of => listener_count() -> usize;
    listener_priority_of => listener_priority(handle: &Disposable) -> Option<i32>;
    listeners_of => listeners() -> Vec<ListenerInfo>;
    listeners_in_scope_of => listeners_in_scope() -> Vec<ListenerInfo>;
  }
  #[inline]
  fn lazy_emit_has_listeners(&self, name_hash: u64, name: &str, sync_only: bool) -> bool {
    let bus = &self.inner.root.events;
    let has = bus.has_any_for(name, &self.inner.scope, sync_only);
    if !has && bus.is_tracing() {
      bus.record_skipped_trace(name_hash, name, &self.inner.scope, sync_only);
    }
    has
  }
  #[inline(always)]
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
  #[inline(always)]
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
    self.inner.root.events.emit_async_mode::<E>(&self.inner.scope, payload, None).await
  }
  pub async fn emit_async_with<E: EventKey<Mode = AsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> {
    if !self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, false) {
      return Ok(());
    }
    self.emit_async::<E>(Arc::new(make_payload())).await
  }
  pub async fn emit_async_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async_mode::<E>(&self.inner.scope, payload, Some(concurrency)).await
  }
  pub async fn emit_async_parallel_with<E: EventKey<Mode = AsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError> {
    if !self.lazy_emit_has_listeners(const { hash_str_const(E::NAME) }, E::NAME, false) {
      return Ok(());
    }
    self.emit_async_parallel::<E>(Arc::new(make_payload()), concurrency).await
  }
  #[inline]
  fn record_if_tracing(&self, report: DispatchReport) -> DispatchReport {
    if self.inner.root.events.is_tracing() {
      self.inner.root.events.record_trace(&self.inner.scope, report.clone());
    }
    report
  }
  pub fn emit_traced<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> DispatchReport {
    self.record_if_tracing(self.inner.root.events.emit_traced_in_scope::<E>(&self.inner.scope, payload))
  }
  pub fn emit_mut_traced<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> DispatchReport {
    self.record_if_tracing(self.inner.root.events.emit_mut_traced_in_scope::<E>(&self.inner.scope, payload))
  }
  pub async fn emit_async_traced<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> DispatchReport {
    let entries = self.inner.root.events.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
    let report = self.inner.root.events.run_async_entries::<true, E>(entries.as_deref(), &self.inner.scope, payload).await.1;
    self.record_if_tracing(report.unwrap_or_else(|| DispatchReport::empty(E::NAME)))
  }
  pub async fn emit_async_parallel_traced<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport {
    let entries = self.inner.root.events.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
    let report = self.inner.root.events.run_async_parallel_entries::<true, E>(entries.as_deref(), &self.inner.scope, payload, concurrency).await.1;
    self.record_if_tracing(report.unwrap_or_else(|| DispatchReport::empty(E::NAME)))
  }
  pub async fn emit_mut_async_traced<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> (Option<E::Payload>, DispatchReport) {
    let entries = self.inner.root.events.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
    let (res, report) = self.inner.root.events.run_mut_async_entries::<true, E>(entries.as_deref(), &self.inner.scope, payload).await;
    (res.ok().map(|(p, _)| p), self.record_if_tracing(report.unwrap_or_else(|| DispatchReport::empty(E::NAME))))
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
  #[cold]
  #[inline(never)]
  fn box_err_msg(e: CoreError) -> Box<ErrMsg> {
    Box::new(ErrMsg(e.to_string()))
  }
  #[inline(always)]
  fn err_to_msg<T>(res: Result<T, CoreError>) -> Option<Box<ErrMsg>> {
    match res {
      Ok(_) => None,
      Err(e) => Some(Self::box_err_msg(e)),
    }
  }
  fn reg_sync_mut<E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let raw: TypedMutSync<E::Payload> = Arc::new(move |p, ctrl| Self::err_to_msg(l(p, ctrl)));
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
      let emit_fn: TypedSyncEmit<E::Payload> = Arc::new(move |p| Self::err_to_msg(l(p)));
      (emit_fn, None, None)
    } else {
      let l = Arc::new(l);
      let l_emit = Arc::clone(&l);
      let bail_fn: TypedSync<E::Payload, E::Output> = Arc::new(move |p: &E::Payload| l(p));
      let emit_fn: TypedSyncEmit<E::Payload> = Arc::new(move |p: &E::Payload| Self::err_to_msg(l_emit(p)));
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
    self.register::<E>(HookHandler::Async { typed: Box::new(typed), pack: pack_fast_async::<E::Payload>, bail }, o, once)
  }
  fn reg_wildcard<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> {
    let label = wk.effect_label();
    let f: WildcardFn = Box::new(move |ev| catch_sync(ev.name, || l(ev)));
    self.register_entry(
      RegisterSpec { label, target: HookTarget::Wild(wk), payload_ty: TypeId::of::<()>(), payload_name: "WildcardEvent", output_name: "()", once },
      HookHandler::Wildcard(ArcSwapOption::from_pointee(f)),
      o,
    )
  }
  fn reg_wildcard_async<F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, wk: WildcardKey, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let label = wk.effect_label();
    let f: AsyncWildcardFn = Box::new(move |ev| catch_async_call(ev.name, || l(ev)));
    self.register_entry(
      RegisterSpec { label, target: HookTarget::Wild(wk), payload_ty: TypeId::of::<()>(), payload_name: "AsyncWildcardEvent", output_name: "()", once },
      HookHandler::AsyncWildcard(ArcSwapOption::from_pointee(f)),
      o,
    )
  }
  fn bail_downcast<E: EventKey, T: 'static>(h: &HookEntry, expected: EventListenerKind) -> Result<&T, CoreError> {
    let any = match (&h.handler, expected) {
      (HookHandler::Sync { bail: Some(b), .. }, EventListenerKind::Sync) | (HookHandler::Async { bail: Some(b), .. }, EventListenerKind::Async) => Some(b.as_ref()),
      _ => None,
    };
    any.and_then(|b| b.downcast_ref::<T>()).ok_or_else(|| mismatch_err::<E>(h, expected, "bail output"))
  }
  fn run_fast_bail_iter<'a, P: 'a, R: 'a>(
    name: &str, pairs: impl Iterator<Item = (&'a HookEntry, &'a TypedSync<P, Option<R>>)>, snap: &HookSnap, target_scope: &[u64], bus_ep: &AtomicU64, payload: &P,
  ) -> Result<Option<R>, CoreError> {
    std::panic::catch_unwind(AssertUnwindSafe(|| {
      for (i, (e, f)) in pairs.enumerate() {
        if (!snap.all_unscoped && snap.scopes.get(i).is_some_and(|s| !s.matches(target_scope))) || (bus_ep.load(Ordering::Acquire) != snap.dispose_epoch && !e.is_alive()) {
          continue;
        }
        match f(payload) {
          Ok(None) => continue,
          res => return res,
        }
      }
      Ok(None)
    }))
    .unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
  }
  fn run_fast_bail<P, R>(name: &str, fast: &FastBail<P, Option<R>>, snap: &HookSnap, scope: &Scope, bus_ep: &AtomicU64, payload: &P) -> Result<Option<R>, CoreError> {
    let target_scope = scope.0.as_slice();
    match fast {
      FastSlice::One { entry, f } => {
        if (!snap.all_unscoped && !EventBus::one_scope_matches(snap, entry, scope)) || (bus_ep.load(Ordering::Acquire) != snap.dispose_epoch && !entry.is_alive()) {
          return Ok(None);
        }
        catch_sync(name, || f(payload))
      }
      FastSlice::Two { e0, f0, e1, f1 } => Self::run_fast_bail_iter(name, [(e0.as_ref(), f0), (e1.as_ref(), f1)].into_iter(), snap, target_scope, bus_ep, payload),
      FastSlice::Many { entries, fns } => Self::run_fast_bail_iter(name, entries.iter().map(Arc::as_ref).zip(fns.iter()), snap, target_scope, bus_ep, payload),
    }
  }
  fn prepare_untraced_bail<'h, E: EventKey, T: 'static>(
    bus: &EventBus, h: &'h Arc<HookEntry>, scope: &Scope, fired: &mut Vec<Arc<HookEntry>>, expected: EventListenerKind,
  ) -> Result<Option<&'h T>, CoreError> {
    if h.check_eligible(scope).is_err() {
      return Ok(None);
    }
    let f = Self::bail_downcast::<E, T>(h, expected)?;
    Ok(h.claim(bus, fired, scope).then_some(f))
  }
  fn run_bail_sync_entries<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, payload: &E::Payload,
  ) -> (Result<Option<R>, CoreError>, Option<DispatchReport>) {
    bail_entries!(TRACED, bus, entries, scope, E, TypedSync<E::Payload, Option<R>>, EventListenerKind::Sync, |f| catch_sync(E::NAME, || f(payload)))
  }
  pub fn bail_traced<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) {
    let bus = &self.inner.root.events;
    let (res, report) =
      bus.with_snap_hashed(const { hash_str_const(E::NAME) }, E::NAME, (Ok(None), None), |snap| Self::run_bail_sync_entries::<true, E, R>(bus, &snap.entries, &self.inner.scope, payload));
    (res, self.record_if_tracing(report.unwrap_or_else(|| DispatchReport::empty(E::NAME))))
  }
  pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
    let (bus, scope) = (&self.inner.root.events, &self.inner.scope);
    if let Some(res) = bus.try_with_fast_clean(const { hash_str_const(E::NAME) }, E::NAME, TRACE_ACTIVE_BIT, |shard, snap| {
      snap.fast_bail.as_ref().and_then(|a| a.downcast_ref::<FastBail<E::Payload, Option<R>>>()).map(|fast| Self::run_fast_bail(E::NAME, fast, snap, scope, &shard.dispose_epoch, payload))
    }) {
      return res;
    }
    if bus.is_tracing() {
      return self.bail_traced::<E, R>(payload).0;
    }
    let shard = bus.shard_hashed(const { hash_str_const(E::NAME) });
    let sguard = shard.load_snap();
    let Some(snap) = sguard.get(E::NAME) else { return Ok(None) };
    if let Some(fast) = snap.fast_bail.as_ref().and_then(|a| a.downcast_ref::<FastBail<E::Payload, Option<R>>>()) {
      return Self::run_fast_bail(E::NAME, fast, snap, scope, &shard.dispose_epoch, payload);
    }
    Self::run_bail_sync_entries::<false, E, R>(bus, &snap.entries, scope, payload).0
  }
  async fn run_bail_async_entries<const TRACED: bool, E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, payload: Arc<E::Payload>,
  ) -> (Result<Option<R>, CoreError>, Option<DispatchReport>) {
    bail_entries!(TRACED, bus, entries, scope, E, TypedAsync<E::Payload, Option<R>>, EventListenerKind::Async, |f| f(Arc::clone(&payload)).await)
  }
  pub async fn bail_async_traced<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> (Result<Option<R>, CoreError>, DispatchReport) {
    let bus = &self.inner.root.events;
    let Some(snap) = bus.snapshot_hashed(const { hash_str_const(E::NAME) }, E::NAME) else {
      return (Ok(None), self.record_if_tracing(DispatchReport::empty(E::NAME)));
    };
    let (res, report) = Self::run_bail_async_entries::<true, E, R>(bus, &snap.entries, &self.inner.scope, payload).await;
    (res, self.record_if_tracing(report.unwrap_or_else(|| DispatchReport::empty(E::NAME))))
  }
  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    let bus = &self.inner.root.events;
    if bus.is_tracing() {
      return self.bail_async_traced::<E, R>(payload).await.0;
    }
    let Some(snap) = bus.snapshot_hashed(const { hash_str_const(E::NAME) }, E::NAME) else { return Ok(None) };
    Self::run_bail_async_entries::<false, E, R>(bus, &snap.entries, &self.inner.scope, payload).await.0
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
  #[inline]
  fn downcast_cascade<E: EventKey<Mode = AsyncCascadeMode>>(h: &HookEntry) -> Result<TypedAsyncCascade<E::Payload, E::Output>, CoreError> {
    match &h.handler {
      HookHandler::Cascade { typed, .. } => typed.downcast_ref::<TypedAsyncCascade<E::Payload, E::Output>>().cloned().ok_or_else(|| mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output")),
      _ => Err(mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output")),
    }
  }
  #[inline]
  async fn catch_cascade_fut<O>(name: &str, fut: BoxFuture<'static, Result<O, CoreError>>) -> Result<O, CoreError> {
    AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
  }
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let bus = &self.inner.root.events;
    if let Some((_, layers, _)) = bus.try_load_fast_clean(const { hash_str_const(E::NAME) }, E::NAME, TRACE_ACTIVE_BIT, |s| {
      s.all_unscoped.then(|| s.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()).cloned()).flatten()
    }) {
      if layers.is_empty() {
        return catch_async_res(E::NAME, inner).await;
      }
      return Self::catch_cascade_fut(E::NAME, run_cascade_with(layers, E::NAME, FastCascadeRunner(payload), inner)).await;
    }
    if bus.is_tracing() {
      return self.cascade_async_traced::<E, F>(payload, inner).await.0;
    }
    let scope = &self.inner.scope;
    let layers = bus.with_snap_hashed(const { hash_str_const(E::NAME) }, E::NAME, None, |snap| {
      if let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()) {
        return Some(Ok((Arc::clone(fast), false, snap.all_unscoped)));
      }
      let mut v = Vec::with_capacity(snap.entries.len());
      for h in snap.entries.iter() {
        if !h.matches(scope) || !h.is_alive() {
          continue;
        }
        match Self::downcast_cascade::<E>(h) {
          Ok(f) => v.push((Arc::clone(h), f)),
          Err(e) => return Some(Err(e)),
        }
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
        run_cascade_with(layers, E::NAME, FastCascadeRunner(payload), inner)
      } else {
        let scope = self.inner.scope.clone();
        run_cascade(layers, E::NAME, move |(e, f), make_next| (e.matches(&scope) && e.is_alive()).then(|| f(Arc::clone(&payload), make_next())), inner)
      };
      return Self::catch_cascade_fut(E::NAME, fut).await;
    }
    let (scope, bus, fired) = (self.inner.scope.clone(), Arc::clone(&self.inner.root.events), Arc::new(Mutex::new(Vec::<Arc<HookEntry>>::new())));
    let _cleanup = SharedOnceGuard { bus: &bus, fired: Arc::clone(&fired) };
    let (fired_cb, bus_cb) = (Arc::clone(&fired), Arc::clone(&bus));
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
    Self::catch_cascade_fut(E::NAME, fut).await
  }
  pub async fn cascade_async_traced<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> (Result<E::Output, CoreError>, DispatchReport) {
    let (res, report) = self.cascade_async_traced_inner::<E, F>(payload, inner).await;
    (res, self.record_if_tracing(report))
  }
  #[cold]
  async fn cascade_async_traced_inner<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> (Result<E::Output, CoreError>, DispatchReport) {
    let (total_t, scope, bus) = (TraceTimer::start(), &self.inner.scope, Arc::clone(&self.inner.root.events));
    let Some(entries) = bus.with_snap_hashed(const { hash_str_const(E::NAME) }, E::NAME, None, |s| Some(Arc::clone(&s.entries))) else {
      let res = catch_async_res(E::NAME, inner).await;
      return (res, DispatchReport { event: E::NAME.to_owned(), called: Vec::new(), skipped: Vec::new(), stopped_by: None, total_duration: total_t.elapsed() });
    };
    type TracedCascadeLayer<P, O> = (usize, Arc<HookEntry>, Option<TypedAsyncCascade<P, O>>);
    let mut layers: Vec<TracedCascadeLayer<E::Payload, E::Output>> = Vec::with_capacity(entries.len());
    for (idx, h) in entries.iter().enumerate() {
      if h.check_eligible(scope).is_err() {
        layers.push((idx, Arc::clone(h), None));
      } else {
        match Self::downcast_cascade::<E>(h) {
          Ok(f) => layers.push((idx, Arc::clone(h), Some(f))),
          Err(err) => {
            let skipped = entries[..idx].iter().chain(&entries[idx + 1..]).map(|e| e.to_skipped(E::NAME, e.check_eligible(scope).err().unwrap_or(SkipReason::PriorError))).collect();
            return (
              Err(err.clone()),
              DispatchReport {
                event: E::NAME.to_owned(),
                called: vec![h.to_trace(E::NAME, Duration::ZERO, false, Some(err.to_string()))],
                skipped,
                stopped_by: None,
                total_duration: total_t.elapsed(),
              },
            );
          }
        }
      }
    }
    let layers_arc: Arc<[TracedCascadeLayer<E::Payload, E::Output>]> = Arc::from(layers);
    let (layers_tail, scope_cb, fired) = (Arc::clone(&layers_arc), scope.clone(), Arc::new(Mutex::new(Vec::<Arc<HookEntry>>::new())));
    let _cleanup = SharedOnceGuard { bus: &bus, fired: Arc::clone(&fired) };
    struct CascadeTraceState {
      called: Vec<(Arc<HookEntry>, Option<ListenerTrace>)>,
      skipped: Vec<SkippedListener>,
      visited: usize,
      stopped_by: Option<u64>,
      had_error: bool,
    }
    let st = Arc::new(Mutex::new(CascadeTraceState { called: Vec::with_capacity(layers_arc.len()), skipped: Vec::new(), visited: 0, stopped_by: None, had_error: false }));
    let (fired_cb, bus_cb, st_cb) = (Arc::clone(&fired), Arc::clone(&bus), Arc::clone(&st));
    let fut = run_cascade(
      layers_arc,
      E::NAME,
      move |(idx, e, f_opt), make_next| {
        {
          let mut s = lock(&st_cb);
          s.visited = s.visited.max(*idx + 1);
        }
        let claim = {
          let mut fl = lock(&fired_cb);
          e.claim_traced(&bus_cb, &mut fl, &scope_cb)
        };
        match (claim, f_opt) {
          (Ok(()), Some(f)) => {
            let next_called = Arc::new(AtomicBool::new(false));
            let (next_flag, raw_next) = (Arc::clone(&next_called), make_next());
            let tracked_next: AsyncNext<E::Output> = Arc::new(move || {
              let (nf, rn) = (Arc::clone(&next_flag), Arc::clone(&raw_next));
              Box::pin(async move {
                nf.store(true, Ordering::Release);
                rn().await
              })
            });
            let slot_idx = {
              let mut s = lock(&st_cb);
              s.called.push((Arc::clone(e), None));
              s.called.len() - 1
            };
            let (fut, e, st_fut) = (f(Arc::clone(&payload), tracked_next), Arc::clone(e), Arc::clone(&st_cb));
            Some(Box::pin(async move {
              let t = TraceTimer::start();
              let res = fut.await;
              let stopped_now = !next_called.load(Ordering::Acquire) && res.is_ok();
              let trace = e.to_trace(E::NAME, t.elapsed(), stopped_now, res.as_ref().err().map(ToString::to_string));
              let mut s = lock(&st_fut);
              if stopped_now && s.stopped_by.is_none() {
                s.stopped_by = Some(e.id);
              }
              s.had_error |= res.is_err();
              s.called[slot_idx].1 = Some(trace);
              res
            }))
          }
          (Err(reason), _) => {
            lock(&st_cb).skipped.push(e.to_skipped(E::NAME, reason));
            None
          }
          (Ok(()), None) => {
            lock(&st_cb).skipped.push(e.to_skipped(E::NAME, e.check_eligible(&scope_cb).err().unwrap_or(SkipReason::OutOfScope)));
            None
          }
        }
      },
      inner,
    );
    let res = Self::catch_cascade_fut(E::NAME, fut).await;
    let mut s = lock(&st);
    let any_err = s.had_error || res.is_err();
    for (_, e, _) in &layers_tail[s.visited..] {
      let reason = if any_err { e.check_eligible(scope).err().unwrap_or(SkipReason::PriorError) } else { e.stopped_skip_reason(scope) };
      s.skipped.push(e.to_skipped(E::NAME, reason));
    }
    let panic_err = res.as_ref().err().map(ToString::to_string);
    let called = std::mem::take(&mut s.called).into_iter().map(|(e, tr)| tr.unwrap_or_else(|| e.to_trace(E::NAME, Duration::ZERO, false, panic_err.clone()))).collect();
    (res, DispatchReport { event: E::NAME.to_owned(), called, skipped: std::mem::take(&mut s.skipped), stopped_by: s.stopped_by, total_duration: total_t.elapsed() })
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
    EventStream::build(options, |tx, ev| {
      let label = wk.effect_label();
      let handler = HookHandler::StreamWildcard(ArcSwapOption::from_pointee(tx));
      self.register_entry(RegisterSpec { label, target: HookTarget::Wild(wk), payload_ty: TypeId::of::<()>(), payload_name: "AsyncWildcardEvent", output_name: "()", once: false }, handler, ev)
    })
  }
  getters! { |s|
    pub fn stream_any(&self, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => s.reg_stream_wildcard(WildcardKey::CatchAll, options);
    pub fn stream_any_default(&self) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => s.stream_any(EventStreamOptions::default());
    pub fn stream_pattern(&self, pattern: impl AsRef<str>, options: EventStreamOptions) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => s.reg_stream_wildcard(parse_wildcard_pattern(pattern.as_ref())?, options);
    pub fn stream_pattern_default(&self, pattern: impl AsRef<str>) -> Result<EventStream<AsyncWildcardEvent>, CoreError> => s.stream_pattern(pattern, EventStreamOptions::default());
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
      std::sync::atomic::fence(Ordering::SeqCst);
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
  ($(sync $name:ident [$($g:tt)*] ($($a:ident : $t:ty),*) -> $ret:ty => $m:ident $(::<$($tg:ty),*>)?;)* $(async $aname:ident [$($ag:tt)*] ($($aa:ident : $at:ty),*) -> $aret:ty => $am:ident $(::<$($atg:ty),*>)?;)*) => {
    $(#[inline] pub fn $name<$($g)*>(&self $(, $a: $t)*) -> $ret { self.ctx.$m$(::<$($tg),*>)?($($a),*) })*
    $(pub async fn $aname<$($ag)*>(&self $(, $aa: $at)*) -> $aret { self.ctx.$am$(::<$($atg),*>)?($($aa),*).await })*
  };
}
impl EventEmitter {
  getters! { |s|
    pub fn with_child_scope(&self) -> Self => Self { ctx: s.ctx.with_child_scope() };
    pub fn has_any_hooks(&self) -> bool => s.ctx.has_any_hooks();
    pub fn has_hooks(&self, name: &str) -> bool => s.ctx.has_hooks(name);
    pub fn has_hooks_in_scope(&self, name: &str) -> bool => s.ctx.has_hooks_in_scope(name);
    pub fn listener_count(&self, name: &str) -> usize => s.ctx.listener_count(name);
    pub fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> => s.ctx.listener_priority(name, handle);
    pub fn event_names(&self) -> Vec<String> => s.ctx.event_names();
    pub fn listeners(&self, name: &str) -> Vec<ListenerInfo> => s.ctx.listeners(name);
    pub fn listeners_in_scope(&self, name: &str) -> Vec<ListenerInfo> => s.ctx.listeners_in_scope(name);
    pub fn all_listeners(&self) -> Vec<ListenerInfo> => s.ctx.all_listeners();
    pub fn all_listeners_in_scope(&self) -> Vec<ListenerInfo> => s.ctx.all_listeners_in_scope();
  }
  of_event_getters! {
    has_hooks_of => has_hooks() -> bool;
    has_hooks_in_scope_of => has_hooks_in_scope() -> bool;
    listener_count_of => listener_count() -> usize;
    listener_priority_of => listener_priority(handle: &Disposable) -> Option<i32>;
    listeners_of => listeners() -> Vec<ListenerInfo>;
    listeners_in_scope_of => listeners_in_scope() -> Vec<ListenerInfo>;
  }
  emitter_fwd! {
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
  name: &'static str,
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
  fn prepare<'h, E: EventKey, T: 'static>(&mut self, bus: &EventBus, h: &'h Arc<HookEntry>, scope: &Scope, fired: &mut Vec<Arc<HookEntry>>, expected: EventListenerKind) -> Option<&'h T> {
    if self.skip_if_done(h, E::NAME, scope) {
      return None;
    }
    if let Err(reason) = h.check_eligible(scope) {
      self.skipped.push(h.to_skipped(E::NAME, reason));
      return None;
    }
    let f = match Context::bail_downcast::<E, T>(h, expected) {
      Ok(f) => f,
      Err(err) => {
        self.record(h, E::NAME, Duration::ZERO, Err(err));
        return None;
      }
    };
    if let Err(reason) = h.claim_traced(bus, fired, scope) {
      self.skipped.push(h.to_skipped(E::NAME, reason));
      return None;
    }
    Some(f)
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

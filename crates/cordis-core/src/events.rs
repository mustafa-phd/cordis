use crate::{
  context::Context,
  fiber::{Disposable, EffectEntry, EffectOutput, Fiber},
  utils::{
    AbortSignal, AggregateError, AnyArc, CachePadded, CoreError, FastBuildHasher, FastMap, SingleOrMap, append_u64, catch_async_call, catch_async_res, catch_async_unit, catch_sync,
    chain::{Chain, Key},
    finish_agg, hash_str_const,
    lock::lock,
    wait_with,
  },
};
use arc_swap::ArcSwap;
use futures_util::{
  StreamExt,
  future::{BoxFuture, ready},
};
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, TypeId, type_name},
  borrow::Borrow,
  collections::{BTreeMap, HashMap, HashSet},
  fmt,
  future::Future,
  hash::{BuildHasher, Hash},
  ops::Deref,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
  time::Duration,
};

const EVENT_SHARDS: usize = 32;
static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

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
enum FastSlice<F> {
  One(Arc<HookEntry>, F),
  Many(Box<[(Arc<HookEntry>, F)]>),
}
type FastSync<P> = FastSlice<TypedSyncEmit<P>>;
type FastMutSync<P> = FastSlice<TypedMutSync<P>>;
type FastAsync<P> = FastSlice<TypedAsyncEmit<P>>;
type FastMutAsync<P> = Arc<[(Arc<HookEntry>, TypedAsyncMut<P>)]>;
type FastCascade<P, O> = Arc<[(Arc<HookEntry>, TypedAsyncCascade<P, O>)]>;
type WildcardFn = Box<dyn Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync>;
type AsyncWildcardFn = Box<dyn Fn(AsyncWildcardEvent) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
type ErasedSyncBox = Box<dyn Fn(&dyn Any) -> Result<(), CoreError> + Send + Sync>;
type ErasedAsyncBox = Box<dyn Fn(AnyArc) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
type ErasedSyncMutBox = Box<dyn Fn(&mut dyn Any, &mut EventControl) -> Result<(), CoreError> + Send + Sync>;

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
pub(super) struct Scope(Arc<[u64]>);
impl Scope {
  pub(super) fn root() -> Self {
    Self::default()
  }
  #[inline]
  fn is_root(&self) -> bool {
    self.0.is_empty()
  }
  pub(super) fn child(&self) -> Self {
    Self(append_u64(&self.0, NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed)))
  }
  fn hears(&self, target: &Self) -> bool {
    let d = self.0.len();
    d == 0 || (d <= target.0.len() && target.0[d - 1] == self.0[d - 1])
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventOptions {
  pub prepend: bool,
  pub global: bool,
  pub priority: i32,
  pub label: Option<Arc<str>>,
}
impl EventOptions {
  pub fn prepend() -> Self {
    Self { prepend: true, ..Self::default() }
  }
  pub fn global() -> Self {
    Self { global: true, ..Self::default() }
  }
  pub fn priority(priority: i32) -> Self {
    Self { priority, ..Self::default() }
  }
  pub fn with_prepend(mut self, prepend: bool) -> Self {
    self.prepend = prepend;
    self
  }
  pub fn with_global(mut self, global: bool) -> Self {
    self.global = global;
    self
  }
  pub fn with_priority(mut self, priority: i32) -> Self {
    self.priority = priority;
    self
  }
  pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
    self.label = Some(label.into());
    self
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
    ev_sub_method!($k on_any on_any_default [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static] (l: F) => reg_wildcard("*", WildcardKey::CatchAll, l, false));
    ev_sub_method!($k once_any once_any_default [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static] (l: F) => reg_wildcard("*", WildcardKey::CatchAll, l, true));
    ev_sub_method!($k on_pattern on_pattern_default [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static] (pattern: impl AsRef<str>, l: F) => reg_pattern(pattern.as_ref(), l, false));
    ev_sub_method!($k once_pattern once_pattern_default [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static] (pattern: impl AsRef<str>, l: F) => reg_pattern(pattern.as_ref(), l, true));
    ev_sub_method!($k on_any_async on_any_async_default [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static] (l: F) => reg_wildcard_async("*", WildcardKey::CatchAll, l, false));
    ev_sub_method!($k once_any_async once_any_async_default [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static] (l: F) => reg_wildcard_async("*", WildcardKey::CatchAll, l, true));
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
enum WildcardKey {
  CatchAll,
  Prefix(Arc<str>),
}
impl WildcardKey {
  fn pattern(&self) -> String {
    match self {
      Self::CatchAll => "*".to_owned(),
      Self::Prefix(p) => format!("{p}*"),
    }
  }
}

fn parse_wildcard_pattern(pattern: &str) -> Result<WildcardKey, CoreError> {
  if pattern == "*" || pattern == "**" {
    return Ok(WildcardKey::CatchAll);
  }
  if let Some(prefix) = pattern.strip_suffix("**").or_else(|| pattern.strip_suffix('*'))
    && !prefix.is_empty()
    && matches!(prefix.as_bytes().last(), Some(b'.' | b'/' | b':'))
    && !prefix.contains('*')
  {
    return Ok(WildcardKey::Prefix(Arc::from(prefix)));
  }
  Err(CoreError::custom(format!("invalid wildcard pattern \"{pattern}\"")))
}

enum HookSlot {
  Exact(Arc<str>, i32, Key),
  Wildcard(WildcardKey, i32, Key),
}

#[derive(Clone, Copy)]
enum WildcardKind {
  None,
  Sync,
  Async,
}

enum HookHandler {
  Sync { emit: ErasedSyncBox, typed: AnyArc, pack: fn(&[Arc<HookEntry>]) -> Option<AnyArc>, bail: Option<Box<dyn Any + Send + Sync>> },
  Async { emit: ErasedAsyncBox, typed: AnyArc, pack: fn(&[Arc<HookEntry>]) -> Option<AnyArc>, bail: Option<Box<dyn Any + Send + Sync>> },
  Cascade { typed: AnyArc, pack: fn(&[Arc<HookEntry>]) -> Option<AnyArc> },
  SyncMut { erased: ErasedSyncMutBox, typed: AnyArc, pack: fn(&[Arc<HookEntry>]) -> Option<AnyArc> },
  AsyncMut { typed: AnyArc, pack: fn(&[Arc<HookEntry>]) -> Option<AnyArc> },
  Wildcard(WildcardFn),
  AsyncWildcard(AsyncWildcardFn),
}
impl HookHandler {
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

struct HookEntry {
  alive: AtomicBool,
  global: bool,
  once: bool,
  priority: i32,
  id: u64,
  fiber_id: u64,
  slot: OnceLock<HookSlot>,
  disposable: OnceLock<Weak<EffectEntry>>,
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
    self.alive.load(Ordering::Acquire)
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
    if self.once {
      if !self.alive.swap(false, Ordering::AcqRel) {
        return Err(SkipReason::AlreadyFiredOrDisposed);
      }
      bus.dec_live(self.wildcard_kind());
      once_list.push(Arc::clone(self));
      Ok(())
    } else if self.is_alive() {
      Ok(())
    } else {
      Err(SkipReason::AlreadyFiredOrDisposed)
    }
  }
  fn to_skipped(&self, reason: SkipReason) -> SkippedListener {
    SkippedListener {
      id: self.id,
      label: self.label.as_deref().map(ToOwned::to_owned),
      priority: self.priority,
      fiber_id: self.fiber_id,
      fiber_name: self.fiber_name.as_ref().to_owned(),
      kind: self.handler.kind(),
      wildcard: self.is_wildcard(),
      reason,
    }
  }
  fn to_trace(&self, duration: Duration, stopped_propagation: bool, error: Option<String>) -> ListenerTrace {
    ListenerTrace {
      id: self.id,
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

fn pack_fast_vec<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&AnyArc>) -> Option<Vec<(Arc<HookEntry>, T)>> {
  entries.iter().map(|h| get(&h.handler)?.downcast_ref::<T>().map(|f| (Arc::clone(h), f.clone()))).collect()
}
fn pack_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&HookHandler) -> Option<&AnyArc>) -> Option<AnyArc> {
  let mut packed = pack_fast_vec::<T>(entries, get)?;
  if packed.len() == 1 {
    let (e, f) = packed.pop()?;
    Some(Arc::new(FastSlice::One(e, f)))
  } else {
    Some(Arc::new(FastSlice::Many(packed.into_boxed_slice())))
  }
}
fn pack_fast_sync<P: Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyArc> {
  pack_fast_slice::<TypedSyncEmit<P>>(entries, |h| match h {
    HookHandler::Sync { typed, .. } => Some(typed),
    _ => None,
  })
}
fn pack_fast_mut_sync<P: Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyArc> {
  pack_fast_slice::<TypedMutSync<P>>(entries, |h| match h {
    HookHandler::SyncMut { typed, .. } => Some(typed),
    _ => None,
  })
}
fn pack_fast_async<P: Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyArc> {
  pack_fast_slice::<TypedAsyncEmit<P>>(entries, |h| match h {
    HookHandler::Async { typed, .. } => Some(typed),
    _ => None,
  })
}
fn pack_fast_mut_async<P: Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyArc> {
  let packed = pack_fast_vec::<TypedAsyncMut<P>>(entries, |h| match h {
    HookHandler::AsyncMut { typed, .. } => Some(typed),
    _ => None,
  })?;
  let slice: FastMutAsync<P> = Arc::from(packed);
  Some(Arc::new(slice))
}
fn pack_fast_cascade<P: Send + Sync + 'static, O: Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyArc> {
  let packed = pack_fast_vec::<TypedAsyncCascade<P, O>>(entries, |h| match h {
    HookHandler::Cascade { typed, .. } => Some(typed),
    _ => None,
  })?;
  let slice: FastCascade<P, O> = Arc::from(packed);
  Some(Arc::new(slice))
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
struct CascadeState<L, O, R, F> {
  layers: Arc<[L]>,
  name: &'static str,
  run: R,
  inner: Mutex<Option<F>>,
  called: Box<[AtomicBool]>,
  _marker: std::marker::PhantomData<fn() -> O>,
}
fn cascade_step<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  state: Arc<CascadeState<L, O, R, F>>, idx: usize,
) -> BoxFuture<'static, Result<O, CoreError>> {
  Box::pin(async move {
    if state.called[idx].swap(true, Ordering::AcqRel) {
      return Err(CoreError::custom(format!("{} next() called multiple times", state.name)));
    }
    for (off, layer) in state.layers[idx..].iter().enumerate() {
      let next_idx = idx + off + 1;
      let st = Arc::clone(&state);
      let next: AsyncNext<O> = Arc::new(move || cascade_step(Arc::clone(&st), next_idx));
      if let Some(fut) = (state.run)(layer, next) {
        return fut.await;
      }
    }
    let f = lock(&state.inner).take().ok_or_else(|| CoreError::custom(format!("{} inner already consumed", state.name)))?;
    catch_async_res(state.name, f).await
  })
}
pub(super) fn run_cascade<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  layers: Arc<[L]>, name: &'static str, run: R, inner: F,
) -> BoxFuture<'static, Result<O, CoreError>> {
  let called = (0..=layers.len()).map(|_| AtomicBool::new(false)).collect();
  let state = Arc::new(CascadeState { layers, name, run, inner: Mutex::new(Some(inner)), called, _marker: std::marker::PhantomData });
  cascade_step(state, 0)
}

type TopicBuckets = BTreeMap<i32, Chain<Arc<HookEntry>>>;
type BatchItem<K> = (K, i32, Key, Arc<HookEntry>);

struct WildCache {
  epoch: u64,
  merged: Option<Arc<[Arc<HookEntry>]>>,
}
static EMPTY_WILD_CACHE: OnceLock<Arc<WildCache>> = OnceLock::new();
#[inline]
fn empty_wild_cache() -> Arc<WildCache> {
  Arc::clone(EMPTY_WILD_CACHE.get_or_init(|| Arc::new(WildCache { epoch: 0, merged: None })))
}

struct HookSnap {
  entries: Arc<[Arc<HookEntry>]>,
  has_once: bool,
  dispose_epoch: u64,
  fast_sync: Option<AnyArc>,
  fast_mut_sync: Option<AnyArc>,
  fast_async: Option<AnyArc>,
  fast_mut_async: Option<AnyArc>,
  fast_cascade: Option<AnyArc>,
  sync_wild: ArcSwap<WildCache>,
  all_wild: ArcSwap<WildCache>,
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
  fn refresh_wild(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool) -> Arc<WildCache> {
    let cur_epoch = if sync_only { wildcards.sync_epoch() } else { wildcards.epoch() };
    let slot = if sync_only { &self.sync_wild } else { &self.all_wild };
    let cur = slot.load_full();
    if cur.epoch == cur_epoch {
      return cur;
    }
    let merged = if cur_epoch == 0 {
      None
    } else {
      let idx = wildcards.load_index();
      match idx.matching_entries(name) {
        WildMatch::Empty => None,
        WildMatch::Borrowed(w) => Self::merge_matched(&self.entries, w, sync_only),
        WildMatch::Owned(w) => Self::merge_matched(&self.entries, &w, sync_only),
      }
    };
    let next = Arc::new(WildCache { epoch: cur_epoch, merged });
    let now_epoch = if sync_only { wildcards.sync_epoch() } else { wildcards.epoch() };
    if now_epoch == cur_epoch {
      slot.store(Arc::clone(&next));
      std::sync::atomic::fence(Ordering::SeqCst);
      let after_epoch = if sync_only { wildcards.sync_epoch() } else { wildcards.epoch() };
      if after_epoch != cur_epoch {
        slot.store(empty_wild_cache());
      }
    }
    next
  }
  #[inline]
  fn load_wild_merged(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    let cur_epoch = if sync_only { wildcards.sync_epoch() } else { wildcards.epoch() };
    if cur_epoch == 0 {
      return None;
    }
    let slot = if sync_only { &self.sync_wild } else { &self.all_wild };
    let cached = slot.load();
    if cached.epoch == cur_epoch {
      cached.merged.clone()
    } else {
      drop(cached);
      self.refresh_wild(name, wildcards, sync_only).merged.clone()
    }
  }
}

fn flatten_buckets(by_prio: &TopicBuckets) -> Vec<Arc<HookEntry>> {
  let mut v = Vec::with_capacity(by_prio.values().map(Chain::len).sum());
  by_prio.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e))));
  v
}

fn build_hook_snap(by_prio: &TopicBuckets, bus_dispose_epoch: &AtomicU64) -> HookSnap {
  let disp_ep = bus_dispose_epoch.load(Ordering::Acquire);
  let v = flatten_buckets(by_prio);
  let dispose_epoch = if v.iter().all(|h| h.is_alive()) { disp_ep } else { u64::MAX };
  let has_once = v.iter().any(|h| h.once);
  let (mut fast_sync, mut fast_mut_sync, mut fast_async, mut fast_mut_async, mut fast_cascade) = (None, None, None, None, None);
  if !v.is_empty() {
    let ty = v[0].payload_ty;
    if let HookHandler::Cascade { pack, .. } = &v[0].handler
      && v.iter().all(|h| matches!(h.handler, HookHandler::Cascade { .. }) && h.payload_ty == ty)
    {
      fast_cascade = pack(&v);
    } else if !has_once && v.iter().all(|h| h.global || h.scope.is_root()) {
      match &v[0].handler {
        HookHandler::Sync { pack, .. } => fast_sync = v.iter().all(|h| matches!(h.handler, HookHandler::Sync { .. }) && h.payload_ty == ty).then(|| pack(&v)).flatten(),
        HookHandler::SyncMut { pack, .. } => fast_mut_sync = v.iter().all(|h| matches!(h.handler, HookHandler::SyncMut { .. }) && h.payload_ty == ty).then(|| pack(&v)).flatten(),
        HookHandler::Async { pack, .. } => fast_async = v.iter().all(|h| matches!(h.handler, HookHandler::Async { .. }) && h.payload_ty == ty).then(|| pack(&v)).flatten(),
        HookHandler::AsyncMut { pack, .. } => fast_mut_async = v.iter().all(|h| matches!(h.handler, HookHandler::AsyncMut { .. }) && h.payload_ty == ty).then(|| pack(&v)).flatten(),
        _ => {}
      }
    }
  }
  let empty = empty_wild_cache();
  HookSnap {
    entries: v.into(),
    has_once,
    dispose_epoch,
    fast_sync,
    fast_mut_sync,
    fast_async,
    fast_mut_async,
    fast_cascade,
    sync_wild: ArcSwap::new(Arc::clone(&empty)),
    all_wild: ArcSwap::new(empty),
  }
}

fn remove_from_buckets(by_prio: &mut TopicBuckets, priority: i32, key: Key, entry: &HookEntry) -> Option<Arc<HookEntry>> {
  let c = by_prio.get_mut(&priority)?;
  if !c.get(key).is_some_and(|e| std::ptr::eq(e.as_ref(), entry)) {
    return None;
  }
  let removed = c.remove(key)?;
  if c.is_empty() {
    by_prio.remove(&priority);
  }
  Some(removed)
}

struct DirtyBuckets<K, H> {
  buckets: HashMap<K, TopicBuckets, H>,
  dirty_keys: HashSet<K>,
}
impl<K: Eq + Hash + Clone, H: BuildHasher> DirtyBuckets<K, H> {
  fn remove_one<Q: ?Sized + Eq + Hash>(&mut self, key: &Q, priority: i32, ekey: Key, entry: &HookEntry, track_dirty: bool) -> Option<Arc<HookEntry>>
  where
    K: Borrow<Q>,
  {
    let dirty_key = track_dirty.then(|| self.buckets.get_key_value(key).map(|(k, _)| k.clone())).flatten();
    let by_prio = self.buckets.get_mut(key)?;
    let removed = remove_from_buckets(by_prio, priority, ekey, entry)?;
    if by_prio.is_empty() {
      self.buckets.remove(key);
    }
    if let Some(k) = dirty_key {
      self.dirty_keys.insert(k);
    }
    Some(removed)
  }
}
struct BucketStore<K, S, H = FastBuildHasher> {
  dirty: AtomicBool,
  state: Mutex<DirtyBuckets<K, H>>,
  snap: ArcSwap<S>,
}
impl<K: Eq + Hash + Clone, S: Default, H: BuildHasher + Clone> BucketStore<K, S, H> {
  fn with_hasher(hasher: H) -> Self {
    Self { dirty: AtomicBool::new(false), state: Mutex::new(DirtyBuckets { buckets: HashMap::with_hasher(hasher), dirty_keys: HashSet::new() }), snap: ArcSwap::from_pointee(S::default()) }
  }
  #[inline]
  fn load_snap(&self, build: impl FnOnce(&mut DirtyBuckets<K, H>, &S) -> S) -> arc_swap::Guard<Arc<S>> {
    if self.dirty.load(Ordering::Acquire) {
      self.flush_dirty(build);
    }
    self.snap.load()
  }
  #[cold]
  fn flush_dirty(&self, build: impl FnOnce(&mut DirtyBuckets<K, H>, &S) -> S) {
    let old = {
      let mut st = lock(&self.state);
      if !self.dirty.load(Ordering::Acquire) {
        return;
      }
      let built = build(&mut st, &self.snap.load());
      let old = self.snap.swap(Arc::new(built));
      self.dirty.store(false, Ordering::Release);
      old
    };
    drop(old);
  }
  fn insert_with(
    &self, make_key: impl FnOnce(&HashMap<K, TopicBuckets, H>) -> K, priority: i32, entry: Arc<HookEntry>, prepend: bool, track_dirty: bool, mk_slot: impl FnOnce(&K, Key) -> HookSlot,
  ) -> Key {
    let mut st = lock(&self.state);
    let key = make_key(&st.buckets);
    let c = st.buckets.entry(key.clone()).or_default().entry(priority).or_default();
    let ekey = if prepend { c.push_front(Arc::clone(&entry)) } else { c.push_back(Arc::clone(&entry)) };
    let _ = entry.slot.set(mk_slot(&key, ekey));
    if track_dirty {
      st.dirty_keys.insert(key);
    }
    self.dirty.store(true, Ordering::Release);
    ekey
  }
  fn remove<Q: ?Sized + Eq + Hash>(&self, key: &Q, priority: i32, ekey: Key, entry: &HookEntry, track_dirty: bool, build: impl FnOnce(&mut DirtyBuckets<K, H>, &S) -> S) -> bool
  where
    K: Borrow<Q>,
  {
    let (removed, old_snap) = {
      let mut st = lock(&self.state);
      let r = st.remove_one(key, priority, ekey, entry, track_dirty);
      let old = r.is_some().then(|| {
        let built = build(&mut st, &self.snap.load());
        let old = self.snap.swap(Arc::new(built));
        self.dirty.store(false, Ordering::Release);
        old
      });
      (r, old)
    };
    let hit = removed.is_some();
    drop((removed, old_snap));
    hit
  }
  fn remove_batch(&self, items: &[BatchItem<K>], track_dirty: bool, build: impl FnOnce(&mut DirtyBuckets<K, H>, &S) -> S) -> bool {
    let mut removed = Vec::with_capacity(items.len());
    let old_snap = {
      let mut st = lock(&self.state);
      for (key, prio, ekey, entry) in items {
        if let Some(r) = st.remove_one(key, *prio, *ekey, entry, track_dirty) {
          removed.push(r);
        }
      }
      (!removed.is_empty()).then(|| {
        let built = build(&mut st, &self.snap.load());
        let old = self.snap.swap(Arc::new(built));
        self.dirty.store(false, Ordering::Release);
        old
      })
    };
    let hit = !removed.is_empty();
    drop((removed, old_snap));
    hit
  }
}

type ShardSnap = SingleOrMap<Arc<str>, Arc<HookSnap>>;

#[repr(align(64))]
struct EventShard {
  hasher: FastBuildHasher,
  store: BucketStore<Arc<str>, ShardSnap, FastBuildHasher>,
}
impl EventShard {
  fn new(hasher: FastBuildHasher) -> Self {
    Self { hasher, store: BucketStore::with_hasher(hasher) }
  }
  fn apply_dirty(&self, st: &mut DirtyBuckets<Arc<str>, FastBuildHasher>, cur: &ShardSnap, dispose_epoch: &AtomicU64) -> ShardSnap {
    let dirty = std::mem::take(&mut st.dirty_keys);
    let mut next = match cur {
      ShardSnap::Empty => HashMap::with_hasher(self.hasher),
      ShardSnap::Single(k, v) => {
        let mut m = HashMap::with_capacity_and_hasher(2, self.hasher);
        m.insert(Arc::clone(k), Arc::clone(v));
        m
      }
      ShardSnap::Map(m) => m.clone(),
    };
    for topic in dirty {
      match st.buckets.get(&topic) {
        Some(by_prio) if !by_prio.is_empty() => {
          next.insert(topic, Arc::new(build_hook_snap(by_prio, dispose_epoch)));
        }
        _ => {
          next.remove(&topic);
        }
      }
    }
    match next.len() {
      0 => ShardSnap::Empty,
      1 => next.into_iter().next().map_or(ShardSnap::Empty, |(k, v)| ShardSnap::Single(k, v)),
      _ => ShardSnap::Map(next),
    }
  }
  #[inline]
  fn load_snap(&self, dispose_epoch: &AtomicU64) -> arc_swap::Guard<Arc<ShardSnap>> {
    self.store.load_snap(|st, cur| self.apply_dirty(st, cur, dispose_epoch))
  }
  fn remove(&self, name: &str, priority: i32, ekey: Key, entry: &HookEntry, dispose_epoch: &AtomicU64) -> bool {
    self.store.remove(name, priority, ekey, entry, true, |st, cur| self.apply_dirty(st, cur, dispose_epoch))
  }
  fn remove_batch(&self, items: &[BatchItem<Arc<str>>], dispose_epoch: &AtomicU64) -> bool {
    self.store.remove_batch(items, true, |st, cur| self.apply_dirty(st, cur, dispose_epoch))
  }
  fn clear_merged_wildcards(&self) {
    let snap = self.store.snap.load();
    if matches!(**snap, ShardSnap::Empty) {
      return;
    }
    let empty = empty_wild_cache();
    snap.for_each(|_, s| {
      if s.sync_wild.load().merged.is_some() {
        s.sync_wild.store(Arc::clone(&empty));
      }
      if s.all_wild.load().merged.is_some() {
        s.all_wild.store(Arc::clone(&empty));
      }
    });
  }
  fn insert(&self, name: &str, priority: i32, entry: Arc<HookEntry>, prepend: bool) -> Key {
    self.store.insert_with(
      |buckets| buckets.get_key_value(name).map_or_else(|| Arc::from(name), |(k, _)| Arc::clone(k)),
      priority,
      entry,
      prepend,
      true,
      |k, ek| HookSlot::Exact(Arc::clone(k), priority, ek),
    )
  }
}

enum WildMatch<'a> {
  Empty,
  Borrowed(&'a [Arc<HookEntry>]),
  Owned(Vec<Arc<HookEntry>>),
}

#[derive(Default)]
struct WildcardIndex {
  catch_all: Arc<[Arc<HookEntry>]>,
  prefixes: FastMap<Arc<str>, Arc<[Arc<HookEntry>]>>,
  min_prefix_len: usize,
  max_prefix_len: usize,
}
impl WildcardIndex {
  #[inline]
  fn bucket(&self, wk: &WildcardKey) -> &[Arc<HookEntry>] {
    match wk {
      WildcardKey::CatchAll => &self.catch_all,
      WildcardKey::Prefix(p) => self.prefixes.get(p).map_or(&[], |s| s),
    }
  }
  fn visit_matching(&self, name: &str, mut f: impl FnMut(&[Arc<HookEntry>]) -> bool) {
    if !self.catch_all.is_empty() && f(&self.catch_all) {
      return;
    }
    if !self.prefixes.is_empty() && name.len() >= self.min_prefix_len {
      let limit = name.len().min(self.max_prefix_len);
      for (i, &b) in name.as_bytes()[..limit].iter().enumerate() {
        if matches!(b, b'.' | b'/' | b':')
          && let Some(es) = self.prefixes.get(&name[..=i])
          && f(es)
        {
          return;
        }
      }
    }
  }
  fn matching_entries<'a>(&'a self, name: &str) -> WildMatch<'a> {
    let mut first: Option<&'a [Arc<HookEntry>]> = (!self.catch_all.is_empty()).then_some(&self.catch_all);
    let mut owned: Option<Vec<Arc<HookEntry>>> = None;
    if !self.prefixes.is_empty() && name.len() >= self.min_prefix_len {
      let limit = name.len().min(self.max_prefix_len);
      for (i, &b) in name.as_bytes()[..limit].iter().enumerate() {
        if matches!(b, b'.' | b'/' | b':')
          && let Some(es) = self.prefixes.get(&name[..=i])
        {
          if let Some(prev) = owned.as_ref() {
            owned = Some(merge_by_priority(prev, es));
          } else if let Some(prev) = first {
            owned = Some(merge_by_priority(prev, es));
          } else {
            first = Some(es);
          }
        }
      }
    }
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
}

#[repr(align(64))]
struct WildcardRegistry {
  sync_count: AtomicUsize,
  async_count: AtomicUsize,
  sync_epoch: AtomicU64,
  epoch: AtomicU64,
  store: BucketStore<WildcardKey, WildcardIndex, FastBuildHasher>,
}
impl Default for WildcardRegistry {
  fn default() -> Self {
    Self { sync_count: AtomicUsize::new(0), async_count: AtomicUsize::new(0), sync_epoch: AtomicU64::new(0), epoch: AtomicU64::new(0), store: BucketStore::with_hasher(FastBuildHasher::default()) }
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
  fn build_index(st: &mut DirtyBuckets<WildcardKey, FastBuildHasher>, _: &WildcardIndex) -> WildcardIndex {
    let (mut catch_all, mut prefixes): (Arc<[Arc<HookEntry>]>, FastMap<_, _>) = (Arc::from([]), FastMap::default());
    let (mut min_prefix_len, mut max_prefix_len) = (usize::MAX, 0usize);
    for (wk, by_prio) in &st.buckets {
      if by_prio.is_empty() {
        continue;
      }
      let slice: Arc<[Arc<HookEntry>]> = flatten_buckets(by_prio).into();
      match wk {
        WildcardKey::CatchAll => catch_all = slice,
        WildcardKey::Prefix(p) => {
          min_prefix_len = min_prefix_len.min(p.len());
          max_prefix_len = max_prefix_len.max(p.len());
          let _ = prefixes.insert(Arc::clone(p), slice);
        }
      }
    }
    WildcardIndex { catch_all, prefixes, min_prefix_len, max_prefix_len }
  }
  #[inline]
  fn load_index(&self) -> arc_swap::Guard<Arc<WildcardIndex>> {
    self.store.load_snap(Self::build_index)
  }
  fn bump_epochs(&self, has_sync: bool) {
    if has_sync {
      self.sync_epoch.fetch_add(1, Ordering::SeqCst);
    }
    self.epoch.fetch_add(1, Ordering::SeqCst);
  }
  fn insert(&self, wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool) -> Key {
    let is_sync = entry.is_sync_wildcard();
    let key = self.store.insert_with(|_| wk, priority, entry, prepend, false, |wk, ek| HookSlot::Wildcard(wk.clone(), priority, ek));
    self.bump_epochs(is_sync);
    key
  }
  fn remove(&self, wk: &WildcardKey, priority: i32, ekey: Key, entry: &HookEntry) -> bool {
    self.store.remove(wk, priority, ekey, entry, false, Self::build_index) && {
      self.bump_epochs(entry.is_sync_wildcard());
      true
    }
  }
  fn remove_batch(&self, items: &[BatchItem<WildcardKey>]) -> bool {
    self.store.remove_batch(items, false, Self::build_index) && {
      self.bump_epochs(items.iter().any(|(_, _, _, entry)| entry.is_sync_wildcard()));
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
      if let Some(d) = h.disposable.get().and_then(Weak::upgrade) {
        let _ = d.dispose_sync_only();
      }
    }
  }
}

trait SyncEmitter {
  type Key: EventKey;
  type Arg<'a>;
  type Out;
  const EMPTY: Self::Out;
  fn run_snap(bus: &EventBus, snap: &HookSnap, merged: Option<&[Arc<HookEntry>]>, scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, AggregateError>;
  fn run_slice(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<Self::Out, AggregateError>;
}
struct SyncDispatch<E>(std::marker::PhantomData<E>);
impl<E: EventKey<Mode = SyncMode>> SyncEmitter for SyncDispatch<E> {
  type Key = E;
  type Arg<'a> = &'a E::Payload;
  type Out = usize;
  const EMPTY: usize = 0;
  #[inline(always)]
  fn run_snap(bus: &EventBus, snap: &HookSnap, merged: Option<&[Arc<HookEntry>]>, scope: &Scope, arg: &mut &E::Payload) -> Result<usize, AggregateError> {
    if merged.is_none()
      && let Some(fast) = snap.fast_sync.as_ref().and_then(|a| a.downcast_ref::<FastSync<E::Payload>>())
    {
      return EventBus::run_fast_sync(E::NAME, fast, arg, &bus.dispose_epoch.0, snap.dispose_epoch);
    }
    bus.dispatch_sync_slice::<E>(merged.unwrap_or(&snap.entries), scope, arg)
  }
  #[inline]
  fn run_slice(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut &E::Payload) -> Result<usize, AggregateError> {
    bus.dispatch_sync_slice::<E>(entries, scope, arg)
  }
}
struct MutSyncDispatch<E>(std::marker::PhantomData<E>);
impl<E: EventKey<Mode = MutSyncMode>> SyncEmitter for MutSyncDispatch<E> {
  type Key = E;
  type Arg<'a> = &'a mut E::Payload;
  type Out = bool;
  const EMPTY: bool = false;
  #[inline(always)]
  fn run_snap(bus: &EventBus, snap: &HookSnap, merged: Option<&[Arc<HookEntry>]>, scope: &Scope, arg: &mut &mut E::Payload) -> Result<bool, AggregateError> {
    if merged.is_none()
      && let Some(fast) = snap.fast_mut_sync.as_ref().and_then(|a| a.downcast_ref::<FastMutSync<E::Payload>>())
    {
      return EventBus::run_fast_mut_sync(E::NAME, fast, arg, &bus.dispose_epoch.0, snap.dispose_epoch);
    }
    bus.dispatch_mut_sync_slice::<E>(merged.unwrap_or(&snap.entries), scope, arg)
  }
  #[inline]
  fn run_slice(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut &mut E::Payload) -> Result<bool, AggregateError> {
    bus.dispatch_mut_sync_slice::<E>(entries, scope, arg)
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
  hasher: FastBuildHasher,
  shards: [EventShard; EVENT_SHARDS],
  wildcards: WildcardRegistry,
  live_hooks: CachePadded<AtomicUsize>,
  dispose_epoch: CachePadded<AtomicU64>,
}
impl Default for EventBus {
  fn default() -> Self {
    let hasher = FastBuildHasher::default();
    Self {
      hasher,
      shards: std::array::from_fn(|_| EventShard::new(hasher)),
      wildcards: WildcardRegistry::default(),
      live_hooks: CachePadded(AtomicUsize::new(0)),
      dispose_epoch: CachePadded(AtomicU64::new(0)),
    }
  }
}
impl EventBus {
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
  fn shard(&self, name: &str) -> &EventShard {
    self.shard_hashed(hash_str_const(name))
  }
  #[inline]
  fn has_any_hooks(&self) -> bool {
    self.live_hooks.load(Ordering::Acquire) > 0
  }
  #[inline]
  fn inc_live(&self, wild: WildcardKind) {
    self.live_hooks.fetch_add(1, Ordering::AcqRel);
    match wild {
      WildcardKind::None => {}
      WildcardKind::Sync => _ = self.wildcards.sync_count.fetch_add(1, Ordering::AcqRel),
      WildcardKind::Async => _ = self.wildcards.async_count.fetch_add(1, Ordering::AcqRel),
    }
  }
  #[inline]
  fn dec_live(&self, wild: WildcardKind) {
    self.live_hooks.fetch_sub(1, Ordering::AcqRel);
    match wild {
      WildcardKind::None => {}
      WildcardKind::Sync => _ = self.wildcards.sync_count.fetch_sub(1, Ordering::AcqRel),
      WildcardKind::Async => _ = self.wildcards.async_count.fetch_sub(1, Ordering::AcqRel),
    }
  }
  #[inline]
  fn once_guard(&self) -> OnceGuard<'_> {
    OnceGuard { bus: self, fired: Vec::new() }
  }
  #[inline]
  fn snapshot(&self, name: &str) -> Option<Arc<HookSnap>> {
    self.shard(name).load_snap(&self.dispose_epoch.0).get(name).cloned()
  }
  #[inline]
  fn with_snap<R>(&self, name: &str, default: R, f: impl FnOnce(&HookSnap) -> R) -> R {
    self.shard(name).load_snap(&self.dispose_epoch.0).get(name).map_or(default, |s| f(s))
  }
  #[inline]
  fn matching_wildcards(&self, name: &str) -> Vec<Arc<HookEntry>> {
    if self.wildcards.count() == 0 { Vec::new() } else { self.wildcards.load_index().collect_matching(name) }
  }
  fn merged_entries(&self, name: &str) -> Option<MergedEntries> {
    let shard = self.shard(name);
    let snap = shard.load_snap(&self.dispose_epoch.0).get(name).cloned();
    if let Some(s) = snap {
      if let Some(merged) = s.load_wild_merged(name, &self.wildcards, false) {
        return Some(MergedEntries::Merged(merged));
      }
      return (!s.entries.is_empty()).then_some(MergedEntries::Exact(s));
    }
    let wild = self.matching_wildcards(name);
    (!wild.is_empty()).then_some(MergedEntries::Owned(wild))
  }
  #[inline]
  fn exact_count(&self, name: &str) -> usize {
    self.with_snap(name, 0, |s| if s.has_once { s.entries.iter().filter(|h| h.is_alive()).count() } else { s.entries.len() })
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
      shard.load_snap(&self.dispose_epoch.0).for_each(|k, s| {
        if s.entries.iter().any(|h| h.is_alive()) {
          names.push(k.as_ref().to_owned());
        }
      });
    }
    if self.wildcards.count() > 0 {
      let idx = self.wildcards.load_index();
      if idx.catch_all.iter().any(|h| h.is_alive()) {
        names.push("*".to_owned());
      }
      for (prefix, entries) in &idx.prefixes {
        if entries.iter().any(|h| h.is_alive()) {
          names.push(format!("{prefix}*"));
        }
      }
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
        (!only_matching || matches_scope).then(|| {
          let event = match h.slot.get() {
            Some(HookSlot::Wildcard(wk, _, _)) => wk.pattern(),
            _ => fallback_name.to_owned(),
          };
          ListenerInfo {
            id: h.id,
            event,
            kind: h.handler.kind(),
            priority: h.priority,
            global: h.global,
            once: h.once,
            fiber_id: h.fiber_id,
            fiber_name: h.fiber_name.as_ref().to_owned(),
            label: h.label.as_deref().map(ToOwned::to_owned),
            matches_scope,
            payload_type: h.payload_name.to_owned(),
            output_type: h.output_name.to_owned(),
          }
        })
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
  fn clear_merged_wildcards(&self) {
    for shard in &self.shards {
      shard.clear_merged_wildcards();
    }
  }
  fn remove_entry(&self, entry: &HookEntry) {
    match entry.slot.get() {
      Some(HookSlot::Exact(name, prio, key)) => {
        let h = hash_str_const(name);
        let _ = self.shard_hashed(h).remove(name.as_ref(), *prio, *key, entry, &self.dispose_epoch.0);
      }
      Some(HookSlot::Wildcard(wk, prio, key)) if self.wildcards.remove(wk, *prio, *key, entry) => self.clear_merged_wildcards(),
      Some(HookSlot::Wildcard(..)) | None => {}
    }
  }
  fn cleanup_once(&self, fired: &[Arc<HookEntry>]) {
    let mut by_shard: FastMap<usize, Vec<BatchItem<Arc<str>>>> = FastMap::default();
    let mut wild_items = Vec::new();
    for h in fired {
      match h.slot.get() {
        Some(HookSlot::Exact(name, prio, key)) => {
          let nh = hash_str_const(name);
          by_shard.entry(self.shard_idx_hashed(nh)).or_default().push((Arc::clone(name), *prio, *key, Arc::clone(h)));
        }
        Some(HookSlot::Wildcard(wk, prio, key)) => wild_items.push((wk.clone(), *prio, *key, Arc::clone(h))),
        None => {}
      }
    }
    for (idx, items) in by_shard {
      let _ = self.shards[idx].remove_batch(&items, &self.dispose_epoch.0);
    }
    if !wild_items.is_empty() && self.wildcards.remove_batch(&wild_items) {
      self.clear_merged_wildcards();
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
  fn dispatch_wildcard<E: EventKey>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(f) => f(&WildcardEvent { name: E::NAME, payload }),
      _ => Err(mismatch_err::<E>(h, EventListenerKind::Wildcard, "output")),
    }
  }
  fn dispatch_sync<E: EventKey<Mode = SyncMode>>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
    if h.is_sync_wildcard() {
      Self::dispatch_wildcard::<E>(h, payload)
    } else {
      match &h.handler {
        HookHandler::Sync { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(payload),
        _ => Err(mismatch_err::<E>(h, EventListenerKind::Sync, "output")),
      }
    }
  }
  fn dispatch_mut_sync<E: EventKey<Mode = MutSyncMode>>(h: &HookEntry, payload: &mut E::Payload, control: &mut EventControl) -> Result<(), CoreError> {
    if h.is_sync_wildcard() {
      Self::dispatch_wildcard::<E>(h, payload)
    } else {
      match &h.handler {
        HookHandler::SyncMut { erased, .. } if h.payload_ty == TypeId::of::<E::Payload>() => erased(payload, control),
        _ => Err(mismatch_err::<E>(h, EventListenerKind::MutSync, "output")),
      }
    }
  }
  async fn dispatch_async<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: &E::Payload, payload_any: AnyArc) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(f) => f(&WildcardEvent { name: E::NAME, payload }),
      HookHandler::AsyncWildcard(f) => f(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await,
      HookHandler::Async { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(payload_any).await,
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
  #[inline(always)]
  fn run_fast_slice<F, S>(
    name: &str, fast: &FastSlice<F>, bus_disp_ep: &AtomicU64, snap_disp_ep: u64, state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, AggregateError> {
    match fast {
      FastSlice::One(entry, f) => {
        if !entry.is_alive() {
          return Ok(0);
        }
        match std::panic::catch_unwind(AssertUnwindSafe(|| call(f, state))) {
          Ok(None) => Ok(1),
          Ok(Some(err)) => Err(Self::agg_one(name, *err)),
          Err(p) => Err(Self::agg_panic(name, p)),
        }
      }
      FastSlice::Many(slice) => {
        let mut st: (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
        while st.0 < slice.len() && !stopped(state) {
          let rest = &slice[st.0..];
          let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
            for (entry, f) in rest {
              st.0 += 1;
              if bus_disp_ep.load(Ordering::Acquire) != snap_disp_ep && !entry.is_alive() {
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
        match st.2 {
          None => Ok(slice.len() - st.1),
          Some(errs) => Err(Self::agg_many(name, *errs)),
        }
      }
    }
  }
  #[inline(always)]
  fn run_fast_sync<P>(name: &str, fast: &FastSync<P>, payload: &P, bus_disp_ep: &AtomicU64, snap_disp_ep: u64) -> Result<usize, AggregateError> {
    Self::run_fast_slice(name, fast, bus_disp_ep, snap_disp_ep, &mut (), |f, _| f(payload), |_| false)
  }
  #[inline(always)]
  fn run_fast_mut_sync<P>(name: &str, fast: &FastMutSync<P>, payload: &mut P, bus_disp_ep: &AtomicU64, snap_disp_ep: u64) -> Result<bool, AggregateError> {
    let mut control = EventControl::default();
    Self::run_fast_slice(name, fast, bus_disp_ep, snap_disp_ep, &mut control, |f, ctrl| f(payload, ctrl), EventControl::is_propagation_stopped)?;
    Ok(control.is_propagation_stopped())
  }
  #[inline(always)]
  fn emit_sync_generic<D: SyncEmitter>(&self, scope: &Scope, mut arg: D::Arg<'_>) -> Result<D::Out, AggregateError> {
    let name_hash = const { hash_str_const(D::Key::NAME) };
    let cur_epoch = self.wildcards.sync_epoch();
    let guard = self.shard_hashed(name_hash).load_snap(&self.dispose_epoch.0);
    if let Some(snap) = guard.get(D::Key::NAME) {
      if cur_epoch == 0 {
        return D::run_snap(self, snap, None, scope, &mut arg);
      }
      let cached = snap.sync_wild.load();
      if cached.epoch == cur_epoch {
        return D::run_snap(self, snap, cached.merged.as_deref(), scope, &mut arg);
      }
      let snap = Arc::clone(snap);
      drop(cached);
      drop(guard);
      let wild = snap.refresh_wild(D::Key::NAME, &self.wildcards, true);
      return D::run_snap(self, &snap, wild.merged.as_deref(), scope, &mut arg);
    }
    drop(guard);
    if self.wildcards.sync_count() == 0 {
      return Ok(D::EMPTY);
    }
    self.emit_sync_wild_only::<D>(scope, &mut arg)
  }
  #[cold]
  fn emit_sync_wild_only<D: SyncEmitter>(&self, scope: &Scope, arg: &mut D::Arg<'_>) -> Result<D::Out, AggregateError> {
    let idx = self.wildcards.load_index();
    match idx.matching_entries(D::Key::NAME) {
      WildMatch::Empty => Ok(D::EMPTY),
      WildMatch::Borrowed(entries) => D::run_slice(self, entries, scope, arg),
      WildMatch::Owned(entries) => D::run_slice(self, &entries, scope, arg),
    }
  }
  #[inline]
  fn emit_in_scope_counted<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> Result<usize, AggregateError> {
    self.emit_sync_generic::<SyncDispatch<E>>(scope, payload)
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
    let guard = self.shard_hashed(name_hash).load_snap(&self.dispose_epoch.0);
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
    let has_wild = if sync_only { self.wildcards.sync_count() > 0 } else { self.wildcards.count() > 0 };
    if !has_wild {
      return Err(None);
    }
    let wild = self.matching_wildcards(name);
    Err((!wild.is_empty()).then_some(MergedEntries::Owned(wild)))
  }
  async fn emit_mut_async_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> {
    let entries = match self.plan_async(E::NAME, const { hash_str_const(E::NAME) }, true, |s| s.fast_mut_async.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()).cloned()) {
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
  async fn emit_async_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    let entries = match self.plan_async(E::NAME, const { hash_str_const(E::NAME) }, false, |s| s.fast_async.as_ref().and_then(|a| Arc::clone(a).downcast::<FastAsync<E::Payload>>().ok())) {
      Ok(fast) => {
        return match fast.as_ref() {
          FastSlice::One(e, f) => {
            if !e.is_alive() {
              return Ok(());
            }
            match f(payload).await {
              Ok(()) => Ok(()),
              Err(err) => Err(Self::agg_one(E::NAME, ErrMsg(err.to_string()))),
            }
          }
          FastSlice::Many(slice) => {
            let mut errors: Option<Box<ErrList>> = None;
            for (e, f) in slice.iter() {
              if !e.is_alive() {
                continue;
              }
              if let Err(err) = f(Arc::clone(&payload)).await {
                Self::push_err(&mut errors, err.to_string());
              }
            }
            match errors {
              None => Ok(()),
              Some(errs) => Err(Self::agg_many(E::NAME, *errs)),
            }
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
  }
  async fn emit_async_parallel_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
    let Some(entries) = self.merged_entries(E::NAME) else { return Ok(()) };
    let (payload_any, mut errors, mut guard, mut claimed): (AnyArc, Vec<String>, _, Vec<Arc<HookEntry>>) = (Arc::clone(&payload) as AnyArc, Vec::new(), self.once_guard(), Vec::new());
    for h in entries.iter() {
      if h.check_eligible(scope).is_err() {
        continue;
      }
      if !Self::is_async_compatible::<E>(h) {
        errors.push(mismatch_err::<E>(h, EventListenerKind::Async, "output").to_string());
        continue;
      }
      if h.claim(self, &mut guard.fired, scope) {
        claimed.push(Arc::clone(h));
      }
    }
    let mut stream = futures_util::stream::iter(claimed.into_iter().map(|h| {
      let (pa, pr) = (Arc::clone(&payload_any), Arc::clone(&payload));
      async move { Self::dispatch_async::<E>(&h, pr.as_ref(), pa).await }
    }))
    .buffer_unordered(concurrency.max(1));
    while let Some(res) = stream.next().await {
      if let Err(err) = res {
        errors.push(err.to_string());
      }
    }
    drop(guard);
    finish_agg(E::NAME, (), errors)
  }
  fn run_traced_sync(
    &self, event: &str, scope: &Scope, mut check: impl FnMut(&HookEntry) -> Result<(), CoreError>, mut dispatch: impl FnMut(&HookEntry, &mut EventControl) -> Result<(), CoreError>,
  ) -> DispatchReport {
    let total_t = TraceTimer::start();
    let (mut called, mut skipped, mut control, mut stopped_by, mut guard) = (Vec::new(), Vec::new(), EventControl::default(), None, self.once_guard());
    if let Some(entries) = self.merged_entries(event) {
      for h in entries.iter() {
        if h.is_async_wildcard() {
          continue;
        }
        if control.is_propagation_stopped() {
          skipped.push(h.to_skipped(h.stopped_skip_reason(scope)));
          continue;
        }
        if let Err(reason) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(reason));
          continue;
        }
        if let Err(err) = check(h) {
          called.push(h.to_trace(Duration::ZERO, false, Some(err.to_string())));
          continue;
        }
        if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
          skipped.push(h.to_skipped(reason));
          continue;
        }
        let t = TraceTimer::start();
        let res = dispatch(h, &mut control);
        let stopped_now = control.is_propagation_stopped() && stopped_by.is_none();
        if stopped_now {
          stopped_by = Some(h.id);
        }
        called.push(h.to_trace(t.elapsed(), stopped_now, res.err().map(|e| e.to_string())));
      }
    }
    drop(guard);
    DispatchReport { event: event.to_owned(), called, skipped, stopped_by, total_duration: total_t.elapsed() }
  }
  fn emit_traced_in_scope<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> DispatchReport {
    self.run_traced_sync(
      E::NAME,
      scope,
      |h| Self::is_sync_compatible::<E>(h).then_some(()).ok_or_else(|| mismatch_err::<E>(h, EventListenerKind::Sync, "output")),
      |h, _| Self::dispatch_sync::<E>(h, payload),
    )
  }
  fn emit_mut_traced_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> DispatchReport {
    self.run_traced_sync(
      E::NAME,
      scope,
      |h| Self::is_mut_sync_compatible::<E>(h).then_some(()).ok_or_else(|| mismatch_err::<E>(h, EventListenerKind::MutSync, "output")),
      |h, ctrl| Self::dispatch_mut_sync::<E>(h, payload, ctrl),
    )
  }
  async fn emit_async_traced_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> DispatchReport {
    let total_t = TraceTimer::start();
    let (payload_any, mut called, mut skipped, mut guard): (AnyArc, _, _, _) = (Arc::clone(&payload) as AnyArc, Vec::new(), Vec::new(), self.once_guard());
    if let Some(entries) = self.merged_entries(E::NAME) {
      for h in entries.iter() {
        if let Err(reason) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(reason));
          continue;
        }
        if !Self::is_async_compatible::<E>(h) {
          called.push(h.to_trace(Duration::ZERO, false, Some(mismatch_err::<E>(h, EventListenerKind::Async, "output").to_string())));
          continue;
        }
        if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
          skipped.push(h.to_skipped(reason));
          continue;
        }
        let t = TraceTimer::start();
        let res = Self::dispatch_async::<E>(h, payload.as_ref(), Arc::clone(&payload_any)).await;
        called.push(h.to_trace(t.elapsed(), false, res.err().map(|e| e.to_string())));
      }
    }
    drop(guard);
    DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by: None, total_duration: total_t.elapsed() }
  }
  async fn emit_mut_async_traced_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> (Option<E::Payload>, DispatchReport) {
    let total_t = TraceTimer::start();
    let (mut cur, mut control, mut called, mut skipped, mut stopped_by, mut guard) = (Some(payload), EventControl::default(), Vec::new(), Vec::new(), None, self.once_guard());
    if let Some(entries) = self.merged_entries(E::NAME) {
      for h in entries.iter() {
        if h.is_async_wildcard() {
          continue;
        }
        if cur.is_none() {
          skipped.push(h.to_skipped(h.check_eligible(scope).err().unwrap_or(SkipReason::PriorError)));
          continue;
        }
        if control.is_propagation_stopped() {
          skipped.push(h.to_skipped(h.stopped_skip_reason(scope)));
          continue;
        }
        if let Err(reason) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(reason));
          continue;
        }
        if h.is_sync_wildcard() {
          if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
            skipped.push(h.to_skipped(reason));
            continue;
          }
          let t = TraceTimer::start();
          let err = Self::dispatch_wildcard::<E>(h, cur.as_ref().expect("payload present")).err().map(|e| e.to_string());
          if err.is_some() {
            cur = None;
          }
          called.push(h.to_trace(t.elapsed(), false, err));
        } else if let HookHandler::AsyncMut { typed, .. } = &h.handler
          && let Some(f) = typed.downcast_ref::<TypedAsyncMut<E::Payload>>()
        {
          if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) {
            skipped.push(h.to_skipped(reason));
            continue;
          }
          let t = TraceTimer::start();
          match f(cur.take().expect("payload present"), control).await {
            Ok((next_cur, next_ctrl)) => {
              (cur, control) = (Some(next_cur), next_ctrl);
              let stopped_now = control.is_propagation_stopped() && stopped_by.is_none();
              if stopped_now {
                stopped_by = Some(h.id);
              }
              called.push(h.to_trace(t.elapsed(), stopped_now, None));
            }
            Err(err) => {
              called.push(h.to_trace(t.elapsed(), false, Some(err.to_string())));
            }
          }
        } else {
          called.push(h.to_trace(Duration::ZERO, false, Some(mismatch_err::<E>(h, EventListenerKind::MutAsync, "output").to_string())));
        }
      }
    }
    drop(guard);
    (cur, DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by, total_duration: total_t.elapsed() })
  }
}

impl Context {
  getters! { |s|
    pub fn has_any_hooks(&self) -> bool => s.inner.root.events.has_any_hooks();
    pub fn has_hooks(&self, name: &str) -> bool => s.inner.root.events.count(name) > 0;
    pub fn listener_count(&self, name: &str) -> usize => s.inner.root.events.count(name);
    pub fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> => s.inner.root.events.listener_priority(name, handle);
    pub fn event_names(&self) -> Vec<String> => s.inner.root.events.event_names();
    pub fn listeners(&self, name: &str) -> Vec<ListenerInfo> => s.inner.root.events.listeners(name, &s.inner.scope, false);
    pub fn listeners_in_scope(&self, name: &str) -> Vec<ListenerInfo> => s.inner.root.events.listeners(name, &s.inner.scope, true);
  }
  pub fn on_error<F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ErrorEvent, _>(l)
  }
  pub fn has_hooks_of<E: EventKey>(&self) -> bool {
    self.has_hooks(E::NAME)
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
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_in_scope_counted::<E>(&self.inner.scope, payload).map(|_| ())
  }
  #[inline]
  pub fn emit_mut<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.inner.root.events.emit_mut_in_scope::<E>(&self.inner.scope, payload)
  }
  pub fn emit_mut_with<E: EventKey<Mode = MutSyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> {
    if !self.inner.root.events.has_any_sync_for(E::NAME, &self.inner.scope) {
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
    if !self.inner.root.events.has_any_sync_for(E::NAME, &self.inner.scope) {
      return Ok(None);
    }
    self.emit_mut_async::<E>(make_payload()).await.map(Some)
  }
  pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async_in_scope::<E>(&self.inner.scope, payload).await
  }
  pub async fn emit_async_with<E: EventKey<Mode = AsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> {
    if !self.inner.root.events.has_any_for(E::NAME, &self.inner.scope) {
      return Ok(());
    }
    self.emit_async::<E>(Arc::new(make_payload())).await
  }
  pub async fn emit_async_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async_parallel_in_scope::<E>(&self.inner.scope, payload, concurrency).await
  }
  pub fn emit_traced<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> DispatchReport {
    self.inner.root.events.emit_traced_in_scope::<E>(&self.inner.scope, payload)
  }
  pub fn emit_mut_traced<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> DispatchReport {
    self.inner.root.events.emit_mut_traced_in_scope::<E>(&self.inner.scope, payload)
  }
  pub async fn emit_async_traced<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> DispatchReport {
    self.inner.root.events.emit_async_traced_in_scope::<E>(&self.inner.scope, payload).await
  }
  pub async fn emit_mut_async_traced<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> (Option<E::Payload>, DispatchReport) {
    self.inner.root.events.emit_mut_async_traced_in_scope::<E>(&self.inner.scope, payload).await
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
    let r_erased = Arc::clone(&raw);
    let erased: ErasedSyncMutBox = Box::new(move |p, ctrl| {
      let p = p.downcast_mut::<E::Payload>().ok_or_else(payload_mismatch::<E>)?;
      catch_sync(E::NAME, || r_erased(p, ctrl).map_or(Ok(()), |e| Err(CoreError::Custom(e.0))))
    });
    self.register::<E>(HookHandler::SyncMut { erased, typed: Arc::new(raw), pack: pack_fast_mut_sync::<E::Payload> }, o, once)
  }
  fn reg_async_mut<
    E: EventKey<Mode = MutAsyncMode>,
    F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static,
  >(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedAsyncMut<E::Payload> = Arc::new(move |p, ctrl| catch_async_call(E::NAME, || l(p, ctrl)));
    self.register::<E>(HookHandler::AsyncMut { typed: Arc::new(typed), pack: pack_fast_mut_async::<E::Payload> }, o, once)
  }
  fn reg_cascade<E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static>(
    &self, l: F, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let typed: TypedAsyncCascade<E::Payload, E::Output> = Arc::new(move |p, next| catch_async_call(E::NAME, || l(p, next)));
    self.register::<E>(HookHandler::Cascade { typed: Arc::new(typed), pack: pack_fast_cascade::<E::Payload, E::Output> }, o, false)
  }
  fn reg_sync<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> {
    let (raw_emit, bail): (TypedSyncEmit<E::Payload>, Option<Box<dyn Any + Send + Sync>>) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      (
        Arc::new(move |p| match l(p) {
          Ok(_) => None,
          Err(e) => Some(Box::new(ErrMsg(e.to_string()))),
        }),
        None,
      )
    } else {
      let l = Arc::new(l);
      let l_emit = Arc::clone(&l);
      let bail_fn: TypedSync<E::Payload, E::Output> = Arc::new(move |p: &E::Payload| catch_sync(E::NAME, || l(p)));
      (
        Arc::new(move |p: &E::Payload| match l_emit(p) {
          Ok(_) => None,
          Err(e) => Some(Box::new(ErrMsg(e.to_string()))),
        }),
        Some(Box::new(bail_fn)),
      )
    };
    let r_erased = Arc::clone(&raw_emit);
    let emit: ErasedSyncBox = Box::new(move |p| {
      let p = p.downcast_ref::<E::Payload>().ok_or_else(payload_mismatch::<E>)?;
      catch_sync(E::NAME, || r_erased(p).map_or(Ok(()), |e| Err(CoreError::Custom(e.0))))
    });
    self.register::<E>(HookHandler::Sync { emit, typed: Arc::new(raw_emit), pack: pack_fast_sync::<E::Payload>, bail }, o, once)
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
    let t_erased = Arc::clone(&typed);
    let emit: ErasedAsyncBox = Box::new(move |p| match p.downcast::<E::Payload>() {
      Ok(p) => t_erased(p),
      Err(_) => Box::pin(ready(Err(payload_mismatch::<E>()))),
    });
    self.register::<E>(HookHandler::Async { emit, typed: Arc::new(typed), pack: pack_fast_async::<E::Payload>, bail }, o, once)
  }
  fn reg_pattern<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, pat: &str, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> {
    self.reg_wildcard(pat, parse_wildcard_pattern(pat)?, l, once, o)
  }
  fn reg_wildcard<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(
    &self, pattern: &str, wk: WildcardKey, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let handler = HookHandler::Wildcard(Box::new(move |ev| catch_sync(ev.name, || l(ev))));
    self.register_entry(pattern, None, Some(wk), TypeId::of::<()>(), "WildcardEvent", "()", handler, o, once)
  }
  fn reg_pattern_async<F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, pat: &str, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.reg_wildcard_async(pat, parse_wildcard_pattern(pat)?, l, once, o)
  }
  fn reg_wildcard_async<F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(
    &self, pattern: &str, wk: WildcardKey, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let handler = HookHandler::AsyncWildcard(Box::new(move |ev| {
      let name = ev.name;
      catch_async_call(name, || l(ev))
    }));
    self.register_entry(pattern, None, Some(wk), TypeId::of::<()>(), "AsyncWildcardEvent", "()", handler, o, once)
  }
  pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
    self.inner.root.events.with_snap(E::NAME, Ok(None), |snap| {
      let mut guard = self.inner.root.events.once_guard();
      for h in snap.entries.iter() {
        if h.check_eligible(&self.inner.scope).is_err() {
          continue;
        }
        let HookHandler::Sync { bail: Some(b), .. } = &h.handler else {
          return Err(mismatch_err::<E>(h, EventListenerKind::Sync, "bail output"));
        };
        let Some(f) = b.downcast_ref::<TypedSync<E::Payload, Option<R>>>() else {
          return Err(mismatch_err::<E>(h, EventListenerKind::Sync, "bail output"));
        };
        if !h.claim(&self.inner.root.events, &mut guard.fired, &self.inner.scope) {
          continue;
        }
        match f(payload) {
          Ok(None) => continue,
          res => return res,
        }
      }
      Ok(None)
    })
  }
  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    let Some(snap) = self.inner.root.events.snapshot(E::NAME) else { return Ok(None) };
    let mut guard = self.inner.root.events.once_guard();
    for h in snap.entries.iter() {
      if h.check_eligible(&self.inner.scope).is_err() {
        continue;
      }
      let HookHandler::Async { bail: Some(b), .. } = &h.handler else {
        return Err(mismatch_err::<E>(h, EventListenerKind::Async, "bail output"));
      };
      let Some(f) = b.downcast_ref::<TypedAsync<E::Payload, Option<R>>>() else {
        return Err(mismatch_err::<E>(h, EventListenerKind::Async, "bail output"));
      };
      if !h.claim(&self.inner.root.events, &mut guard.fired, &self.inner.scope) {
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
    let Some(snap) = self.inner.root.events.snapshot(E::NAME) else { return catch_async_res(E::NAME, inner).await };
    let scope = self.inner.scope.clone();
    let layers: FastCascade<E::Payload, E::Output> = if let Some(fast) = snap.fast_cascade.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()) {
      Arc::clone(fast)
    } else {
      let mut v = Vec::with_capacity(snap.entries.len());
      for h in snap.entries.iter() {
        if !h.matches(&scope) || !h.is_alive() {
          continue;
        }
        let HookHandler::Cascade { typed, .. } = &h.handler else {
          return Err(mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output"));
        };
        let Some(f) = typed.downcast_ref::<TypedAsyncCascade<E::Payload, E::Output>>() else {
          return Err(mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output"));
        };
        v.push((Arc::clone(h), Arc::clone(f)));
      }
      Arc::from(v)
    };
    if layers.is_empty() {
      return catch_async_res(E::NAME, inner).await;
    }
    run_cascade(layers, E::NAME, move |(e, f), next| (e.matches(&scope) && e.is_alive()).then(|| f(Arc::clone(&payload), next)), inner).await
  }
  fn register<E: EventKey>(&self, handler: HookHandler, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
    self.register_entry(E::NAME, Some(E::NAME), None, TypeId::of::<E::Payload>(), type_name::<E::Payload>(), type_name::<E::Output>(), handler, options, once)
  }
  #[allow(clippy::too_many_arguments)]
  fn register_entry(
    &self, label: &str, exact_name: Option<&str>, wild_key: Option<WildcardKey>, payload_ty: TypeId, payload_name: &'static str, output_name: &'static str, handler: HookHandler,
    options: EventOptions, once: bool,
  ) -> Result<Disposable, CoreError> {
    let (owner, bus, fiber, priority, wild_kind) = (self.clone(), Arc::clone(&self.inner.root.events), self.fiber(), options.priority, handler.wildcard_kind());
    let entry = Arc::new(HookEntry {
      id: NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed),
      slot: OnceLock::new(),
      disposable: OnceLock::new(),
      scope: owner.inner.scope.clone(),
      global: options.global,
      once,
      priority,
      fiber_id: fiber.id(),
      fiber_name: Arc::from(fiber.name()),
      label: options.label,
      alive: AtomicBool::new(true),
      payload_ty,
      payload_name,
      output_name,
      handler,
    });
    bus.inc_live(wild_kind);
    let (entry_d, bus_d) = (Arc::clone(&entry), Arc::clone(&bus));
    let disp = match owner.fiber().effect_in_context(
      &owner,
      move || {
        Ok(EffectOutput::sync(move || {
          if entry_d.alive.swap(false, Ordering::SeqCst) {
            bus_d.dispose_epoch.0.fetch_add(1, Ordering::SeqCst);
            bus_d.dec_live(wild_kind);
            bus_d.remove_entry(&entry_d);
          }
          Ok(())
        }))
      },
      Some(label),
    ) {
      Ok(d) => d,
      Err(e) => {
        if entry.alive.swap(false, Ordering::SeqCst) {
          bus.dec_live(wild_kind);
        }
        return Err(e);
      }
    };
    let _ = entry.disposable.set(Arc::downgrade(&disp.entry));
    if entry.is_alive() {
      if let Some(name) = exact_name {
        let _ = bus.shard(name).insert(name, priority, Arc::clone(&entry), options.prepend);
      } else if let Some(wk) = wild_key {
        let _ = bus.wildcards.insert(wk, priority, Arc::clone(&entry), options.prepend);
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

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
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::hash::BuildHasher;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

const EVENT_SHARDS: usize = 32;
static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

pub type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedSync<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedAsync<P, O> = Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedAsyncCascade<P, O> = Arc<dyn Fn(Arc<P>, AsyncNext<O>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type TypedMutSync<P> = Arc<dyn Fn(&mut P, &mut EventControl) -> Result<(), CoreError> + Send + Sync>;
type TypedAsyncMut<P> = Arc<dyn Fn(P, EventControl) -> BoxFuture<'static, Result<(P, EventControl), CoreError>> + Send + Sync>;
type FastMutSyncSlice<P> = Arc<[(Arc<HookEntry>, TypedMutSync<P>)]>;
type WildcardFn = Box<dyn Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync>;
type ErasedSyncBox = Box<dyn Fn(&dyn Any) -> Result<(), CoreError> + Send + Sync>;
type ErasedAsyncBox = Box<dyn Fn(AnyArc) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;
type ErasedSyncMutBox = Box<dyn Fn(&mut dyn Any, &mut EventControl) -> Result<(), CoreError> + Send + Sync>;

#[cfg(not(target_arch = "wasm32"))]
struct TraceTimer(std::time::Instant);
#[cfg(target_arch = "wasm32")]
struct TraceTimer;

impl TraceTimer {
  #[inline]
  fn start() -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      Self(std::time::Instant::now())
    }
    #[cfg(target_arch = "wasm32")]
    {
      Self
    }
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
  fns! {
    pub(super) fn root() -> Self { Self::default() }
    #[inline] fn is_root(&self) -> bool { self.0.is_empty() }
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
  Wildcard,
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
  fns! {
    #[inline] pub fn is_propagation_stopped(&self) -> bool { self.stopped_by.is_some() }
    #[inline] pub fn has_errors(&self) -> bool { self.called.iter().any(|t| t.error.is_some()) }
    pub fn into_result(self) -> Result<Self, AggregateError> {
      let errs: Vec<String> = self.called.iter().filter_map(|t| t.error.clone()).collect();
      if errs.is_empty() { Ok(self) } else { Err(AggregateError::new(self.event, errs)) }
    }
  }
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
      pub fn on_any<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_wildcard("*", WildcardKey::CatchAll, l, o, false) }
      pub fn on_any_default<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.on_any(l, EventOptions::default()) }
      pub fn once_any<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> { self.reg_wildcard("*", WildcardKey::CatchAll, l, o, true) }
      pub fn once_any_default<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.once_any(l, EventOptions::default()) }
      pub fn on_pattern<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, pattern: impl AsRef<str>, l: F, o: EventOptions) -> Result<Disposable, CoreError> { let pat = pattern.as_ref(); self.reg_wildcard(pat, parse_wildcard_pattern(pat)?, l, o, false) }
      pub fn on_pattern_default<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, pattern: impl AsRef<str>, l: F) -> Result<Disposable, CoreError> { self.on_pattern(pattern, l, EventOptions::default()) }
      pub fn once_pattern<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, pattern: impl AsRef<str>, l: F, o: EventOptions) -> Result<Disposable, CoreError> { let pat = pattern.as_ref(); self.reg_wildcard(pat, parse_wildcard_pattern(pat)?, l, o, true) }
      pub fn once_pattern_default<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, pattern: impl AsRef<str>, l: F) -> Result<Disposable, CoreError> { self.once_pattern(pattern, l, EventOptions::default()) }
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
      pub fn on_any<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_any(l, o)) }
      pub fn on_any_default<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_any_default(l)) }
      pub fn once_any<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_any(l, o)) }
      pub fn once_any_default<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_any_default(l)) }
      pub fn on_pattern<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, pattern: impl AsRef<str>, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_pattern(pattern, l, o)) }
      pub fn on_pattern_default<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, pattern: impl AsRef<str>, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.on_pattern_default(pattern, l)) }
      pub fn once_pattern<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, pattern: impl AsRef<str>, l: F, o: EventOptions) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_pattern(pattern, l, o)) }
      pub fn once_pattern_default<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&mut self, pattern: impl AsRef<str>, l: F) -> Result<&mut Self, CoreError> { self.push(self.ctx.once_pattern_default(pattern, l)) }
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

#[derive(Clone, PartialEq, Eq, Hash)]
enum WildcardKey {
  CatchAll,
  Prefix(Arc<str>),
}

fn parse_wildcard_pattern(pattern: &str) -> Result<WildcardKey, CoreError> {
  if pattern == "*" || pattern == "**" {
    return Ok(WildcardKey::CatchAll);
  }
  let stripped = pattern.strip_suffix("**").or_else(|| pattern.strip_suffix('*'));
  if let Some(prefix) = stripped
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

enum HookHandler {
  Sync { emit: ErasedSyncBox, bail: Option<Box<dyn Any + Send + Sync>> },
  Async { emit: ErasedAsyncBox, bail: Option<Box<dyn Any + Send + Sync>> },
  Cascade(Box<dyn Any + Send + Sync>),
  SyncMut { erased: ErasedSyncMutBox, typed: AnyArc, pack: fn(&[Arc<HookEntry>]) -> Option<AnyArc> },
  AsyncMut(Box<dyn Any + Send + Sync>),
  Wildcard(WildcardFn),
}
fns! {
  impl HookHandler {
    fn kind(&self) -> EventListenerKind {
      match self {
        Self::Sync { .. } => EventListenerKind::Sync,
        Self::Async { .. } => EventListenerKind::Async,
        Self::Cascade(_) => EventListenerKind::Cascade,
        Self::SyncMut { .. } => EventListenerKind::MutSync,
        Self::AsyncMut(_) => EventListenerKind::MutAsync,
        Self::Wildcard(_) => EventListenerKind::Wildcard,
      }
    }
    #[inline] fn is_wildcard(&self) -> bool { matches!(self, Self::Wildcard(_)) }
  }
}

struct HookEntry {
  id: u64,
  slot: OnceLock<HookSlot>,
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
    #[inline] fn matches(&self, scope: &Scope) -> bool { self.global || self.scope.hears(scope) }
    #[inline] fn is_wildcard(&self) -> bool { self.handler.is_wildcard() }
    fn claim(self: &Arc<Self>, bus: &EventBus, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope) -> bool {
      if !self.matches(scope) { return false; }
      if self.once {
        if !self.alive.swap(false, Ordering::AcqRel) { return false; }
        bus.dec_live(self.is_wildcard());
        once_list.push(Arc::clone(self));
        true
      } else {
        self.alive.load(Ordering::Acquire)
      }
    }
    fn claim_traced(self: &Arc<Self>, bus: &EventBus, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope) -> Result<(), SkipReason> {
      if !self.matches(scope) { return Err(SkipReason::OutOfScope); }
      if self.once {
        if !self.alive.swap(false, Ordering::AcqRel) { return Err(SkipReason::AlreadyFiredOrDisposed); }
        bus.dec_live(self.is_wildcard());
        once_list.push(Arc::clone(self));
        Ok(())
      } else if self.alive.load(Ordering::Acquire) {
        Ok(())
      } else {
        Err(SkipReason::AlreadyFiredOrDisposed)
      }
    }
    fn to_skipped(&self, reason: SkipReason) -> SkippedListener {
      SkippedListener { id: self.id, label: self.label.as_deref().map(ToOwned::to_owned), priority: self.priority, fiber_id: self.fiber_id, fiber_name: self.fiber_name.as_ref().to_owned(), kind: self.handler.kind(), wildcard: self.is_wildcard(), reason }
    }
    fn to_trace(&self, duration: Duration, stopped_propagation: bool, error: Option<String>) -> ListenerTrace {
      ListenerTrace { id: self.id, label: self.label.as_deref().map(ToOwned::to_owned), priority: self.priority, fiber_id: self.fiber_id, fiber_name: self.fiber_name.as_ref().to_owned(), kind: self.handler.kind(), wildcard: self.is_wildcard(), duration, stopped_propagation, error }
    }
  }
}

fn pack_fast_mut_sync<P: Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyArc> {
  let mut packed = Vec::with_capacity(entries.len());
  for h in entries {
    let HookHandler::SyncMut { typed, .. } = &h.handler else { return None };
    let f = typed.downcast_ref::<TypedMutSync<P>>()?;
    packed.push((Arc::clone(h), Arc::clone(f)));
  }
  let slice: FastMutSyncSlice<P> = Arc::from(packed);
  Some(Arc::new(slice))
}

fns! {
  fn payload_mismatch<E: EventKey>() -> CoreError { CoreError::custom(format!("event \"{}\" payload type mismatch", E::NAME)) }
  fn mismatch_err<E: EventKey>(h: &HookEntry, expected: EventListenerKind, role: &str) -> CoreError {
    let actual = h.handler.kind();
    if actual != expected {
      let lbl = match actual { EventListenerKind::Sync => "sync", EventListenerKind::Async => "async", EventListenerKind::Cascade => "cascade", EventListenerKind::MutSync => "mut-sync", EventListenerKind::MutAsync => "mut-async", EventListenerKind::Wildcard => "wildcard" };
      CoreError::custom(format!("event \"{}\" has incompatible {lbl} listener", E::NAME))
    } else if h.payload_ty != TypeId::of::<E::Payload>() { CoreError::custom(format!("event \"{}\" payload type mismatch: expected {}", E::NAME, h.payload_name)) }
    else { CoreError::custom(format!("event \"{}\" {role} type mismatch: expected {} (got {})", E::NAME, type_name::<E::Output>(), h.output_name)) }
  }
  fn merge_by_priority(exact: &[Arc<HookEntry>], wild: &[Arc<HookEntry>]) -> Vec<Arc<HookEntry>> {
    let mut merged = Vec::with_capacity(exact.len() + wild.len());
    let (mut i, mut j) = (0, 0);
    while i < exact.len() && j < wild.len() {
      if exact[i].priority <= wild[j].priority { merged.push(Arc::clone(&exact[i])); i += 1; } else { merged.push(Arc::clone(&wild[j])); j += 1; }
    }
    merged.extend(exact[i..].iter().cloned());
    merged.extend(wild[j..].iter().cloned());
    merged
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

type TopicBuckets = BTreeMap<i32, Chain<Arc<HookEntry>>>;
type ExactBatchItem = (Arc<str>, i32, Key, Arc<HookEntry>);
type WildBatchItem = (WildcardKey, i32, Key, Arc<HookEntry>);

struct HookSnap {
  entries: Arc<[Arc<HookEntry>]>,
  has_once: bool,
  fast_mut_sync: Option<AnyArc>,
}

fn flatten_buckets(by_prio: &TopicBuckets) -> Vec<Arc<HookEntry>> {
  let mut v = Vec::with_capacity(by_prio.values().map(Chain::len).sum());
  by_prio.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e))));
  v
}

fn build_hook_snap(by_prio: &TopicBuckets) -> HookSnap {
  let v = flatten_buckets(by_prio);
  let has_once = v.iter().any(|h| h.once);
  let fast_mut_sync = if !v.is_empty() && !has_once && v.iter().all(|h| h.global || h.scope.is_root()) {
    if let HookHandler::SyncMut { pack, .. } = &v[0].handler {
      let ty = v[0].payload_ty;
      v.iter().all(|h| matches!(h.handler, HookHandler::SyncMut { .. }) && h.payload_ty == ty).then(|| pack(&v)).flatten()
    } else {
      None
    }
  } else {
    None
  };
  HookSnap { entries: v.into(), has_once, fast_mut_sync }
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

#[derive(Default)]
struct ShardState {
  buckets: HashMap<Arc<str>, TopicBuckets>,
  dirty_topics: HashSet<Arc<str>>,
}

#[derive(Default)]
struct EventShard {
  dirty: AtomicBool,
  state: Mutex<ShardState>,
  snap: ArcSwap<HashMap<Arc<str>, Arc<HookSnap>>>,
}
impl EventShard {
  fns! {
    #[inline] fn load_snap(&self) -> arc_swap::Guard<Arc<HashMap<Arc<str>, Arc<HookSnap>>>> {
      if self.dirty.load(Ordering::Acquire) { self.flush_dirty(); }
      self.snap.load()
    }
    #[cold] fn flush_dirty(&self) {
      let old = {
        let mut st = lock(&self.state);
        if !self.dirty.load(Ordering::Acquire) { return; }
        let dirty = std::mem::take(&mut st.dirty_topics);
        let mut next = (**self.snap.load()).clone();
        for topic in dirty {
          match st.buckets.get(&topic) {
            Some(by_prio) if !by_prio.is_empty() => { next.insert(topic, Arc::new(build_hook_snap(by_prio))); }
            _ => { next.remove(&topic); }
          }
        }
        let old = self.snap.swap(Arc::new(next));
        self.dirty.store(false, Ordering::Release);
        old
      };
      drop(old);
    }
    fn insert(&self, name: &str, priority: i32, entry: Arc<HookEntry>, prepend: bool) -> (Arc<str>, Key) {
      let mut st = lock(&self.state);
      let k = st.buckets.get_key_value(name).map_or_else(|| Arc::from(name), |(k, _)| Arc::clone(k));
      let c = st.buckets.entry(Arc::clone(&k)).or_default().entry(priority).or_default();
      let ekey = if prepend { c.push_front(Arc::clone(&entry)) } else { c.push_back(Arc::clone(&entry)) };
      let _ = entry.slot.set(HookSlot::Exact(Arc::clone(&k), priority, ekey));
      st.dirty_topics.insert(Arc::clone(&k));
      self.dirty.store(true, Ordering::Release);
      (k, ekey)
    }
    fn remove(&self, name: &str, priority: i32, key: Key, entry: &HookEntry) {
      let removed = {
        let mut st = lock(&self.state);
        let Some((k, by_prio)) = st.buckets.get_key_value(name).map(|(k, _)| Arc::clone(k)).and_then(|k| st.buckets.get_mut(&k).map(|b| (k, b))) else { return };
        let Some(removed) = remove_from_buckets(by_prio, priority, key, entry) else { return };
        if by_prio.is_empty() { st.buckets.remove(&k); }
        st.dirty_topics.insert(k);
        self.dirty.store(true, Ordering::Release);
        removed
      };
      drop(removed);
    }
    fn remove_batch(&self, items: &[ExactBatchItem]) {
      let mut removed = Vec::with_capacity(items.len());
      {
        let mut st = lock(&self.state);
        let mut changed = false;
        for (name, prio, key, entry) in items {
          if let Some(by_prio) = st.buckets.get_mut(name) && let Some(r) = remove_from_buckets(by_prio, *prio, *key, entry) {
            if by_prio.is_empty() { st.buckets.remove(name); }
            st.dirty_topics.insert(Arc::clone(name));
            removed.push(r);
            changed = true;
          }
        }
        if changed { self.dirty.store(true, Ordering::Release); }
      }
      drop(removed);
    }
  }
}

#[derive(Default)]
struct WildcardIndex {
  catch_all: Arc<[Arc<HookEntry>]>,
  prefixes: HashMap<Arc<str>, Arc<[Arc<HookEntry>]>>,
}
impl WildcardIndex {
  fns! {
    fn has_match(&self, name: &str) -> bool {
      if self.catch_all.iter().any(|h| h.alive.load(Ordering::Acquire)) { return true; }
      if self.prefixes.is_empty() { return false; }
      name.as_bytes().iter().enumerate().any(|(i, &b)| matches!(b, b'.' | b'/' | b':') && self.prefixes.get(&name[..=i]).is_some_and(|es| es.iter().any(|h| h.alive.load(Ordering::Acquire))))
    }
    fn collect_matching(&self, name: &str) -> Vec<Arc<HookEntry>> {
      let (mut out, mut slices) = (Vec::new(), 0usize);
      if !self.catch_all.is_empty() { out.extend(self.catch_all.iter().cloned()); slices += 1; }
      if !self.prefixes.is_empty() {
        for (i, &b) in name.as_bytes().iter().enumerate() {
          if matches!(b, b'.' | b'/' | b':') && let Some(entries) = self.prefixes.get(&name[..=i]) {
            out.extend(entries.iter().cloned());
            slices += 1;
          }
        }
      }
      if slices > 1 { out.sort_by_key(|h| h.priority); }
      out
    }
  }
}

#[derive(Default)]
struct WildcardRegistry {
  count: AtomicUsize,
  dirty: AtomicBool,
  buckets: Mutex<HashMap<WildcardKey, TopicBuckets>>,
  index: ArcSwap<WildcardIndex>,
}
impl WildcardRegistry {
  fns! {
    #[inline] fn count(&self) -> usize { self.count.load(Ordering::Acquire) }
    #[inline] fn load_index(&self) -> arc_swap::Guard<Arc<WildcardIndex>> {
      if self.dirty.load(Ordering::Acquire) { self.flush_dirty(); }
      self.index.load()
    }
    #[cold] fn flush_dirty(&self) {
      let old = {
        let map = lock(&self.buckets);
        if !self.dirty.load(Ordering::Acquire) { return; }
        let mut catch_all: Arc<[Arc<HookEntry>]> = Arc::from([]);
        let mut prefixes = HashMap::new();
        for (wk, by_prio) in map.iter() {
          if by_prio.is_empty() { continue; }
          let slice: Arc<[Arc<HookEntry>]> = flatten_buckets(by_prio).into();
          match wk {
            WildcardKey::CatchAll => catch_all = slice,
            WildcardKey::Prefix(p) => { prefixes.insert(Arc::clone(p), slice); }
          }
        }
        let old = self.index.swap(Arc::new(WildcardIndex { catch_all, prefixes }));
        self.dirty.store(false, Ordering::Release);
        old
      };
      drop(old);
    }
    fn insert(&self, wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool) -> Key {
      let mut map = lock(&self.buckets);
      let c = map.entry(wk.clone()).or_default().entry(priority).or_default();
      let ekey = if prepend { c.push_front(Arc::clone(&entry)) } else { c.push_back(Arc::clone(&entry)) };
      let _ = entry.slot.set(HookSlot::Wildcard(wk, priority, ekey));
      self.dirty.store(true, Ordering::Release);
      ekey
    }
    fn remove(&self, wk: &WildcardKey, priority: i32, key: Key, entry: &HookEntry) {
      let removed = {
        let mut map = lock(&self.buckets);
        let Some(by_prio) = map.get_mut(wk) else { return };
        let Some(removed) = remove_from_buckets(by_prio, priority, key, entry) else { return };
        if by_prio.is_empty() { map.remove(wk); }
        self.dirty.store(true, Ordering::Release);
        removed
      };
      drop(removed);
    }
    fn remove_batch(&self, items: &[WildBatchItem]) {
      let mut removed = Vec::with_capacity(items.len());
      {
        let mut map = lock(&self.buckets);
        let mut changed = false;
        for (wk, prio, key, entry) in items {
          if let Some(by_prio) = map.get_mut(wk) && let Some(r) = remove_from_buckets(by_prio, *prio, *key, entry) {
            if by_prio.is_empty() { map.remove(wk); }
            removed.push(r);
            changed = true;
          }
        }
        if changed { self.dirty.store(true, Ordering::Release); }
      }
      drop(removed);
    }
  }
}

struct OnceGuard<'a> {
  bus: &'a EventBus,
  fired: Vec<Arc<HookEntry>>,
}
fns! {
  impl Drop for OnceGuard<'_> {
    fn drop(&mut self) {
      if self.fired.is_empty() { return; }
      self.bus.cleanup_once(&self.fired);
      for h in &self.fired {
        if let Some(d) = h.disposable.get().and_then(Weak::upgrade) { let _ = d.dispose_sync_only(); }
      }
    }
  }
}

pub(super) struct EventBus {
  hasher: RandomState,
  shards: [EventShard; EVENT_SHARDS],
  wildcards: WildcardRegistry,
  live_hooks: AtomicUsize,
}
impl Default for EventBus {
  fn default() -> Self {
    Self { hasher: RandomState::new(), shards: std::array::from_fn(|_| EventShard::default()), wildcards: WildcardRegistry::default(), live_hooks: AtomicUsize::new(0) }
  }
}
impl EventBus {
  fns! {
    #[inline] fn shard_idx(&self, name: &str) -> usize { (self.hasher.hash_one(name) as usize) & (EVENT_SHARDS - 1) }
    #[inline] fn shard(&self, name: &str) -> &EventShard { &self.shards[self.shard_idx(name)] }
    #[inline] fn has_any_hooks(&self) -> bool { self.live_hooks.load(Ordering::Acquire) > 0 }
    #[inline] fn inc_live(&self, wildcard: bool) { self.live_hooks.fetch_add(1, Ordering::AcqRel); if wildcard { self.wildcards.count.fetch_add(1, Ordering::AcqRel); } }
    #[inline] fn dec_live(&self, wildcard: bool) { self.live_hooks.fetch_sub(1, Ordering::AcqRel); if wildcard { self.wildcards.count.fetch_sub(1, Ordering::AcqRel); } }
    #[inline] fn once_guard(&self) -> OnceGuard<'_> { OnceGuard { bus: self, fired: Vec::new() } }
    #[inline] fn snapshot(&self, name: &str) -> Option<Arc<HookSnap>> { self.shard(name).load_snap().get(name).cloned() }
    #[inline] fn with_snap<R>(&self, name: &str, default: R, f: impl FnOnce(&HookSnap) -> R) -> R { self.shard(name).load_snap().get(name).map_or(default, |s| f(s)) }
    #[inline] fn matching_wildcards(&self, name: &str) -> Vec<Arc<HookEntry>> {
      if self.wildcards.count() == 0 { Vec::new() } else { self.wildcards.load_index().collect_matching(name) }
    }
    fn has_any_for(&self, name: &str) -> bool {
      self.count(name) > 0 || (self.wildcards.count() > 0 && self.wildcards.load_index().has_match(name))
    }
    #[inline] fn count(&self, name: &str) -> usize {
      self.with_snap(name, 0, |s| if s.has_once { s.entries.iter().filter(|h| h.alive.load(Ordering::Acquire)).count() } else { s.entries.len() })
    }
    fn event_names(&self) -> Vec<String> {
      let mut names = Vec::new();
      for shard in &self.shards {
        for (k, s) in shard.load_snap().iter() {
          if s.entries.iter().any(|h| h.alive.load(Ordering::Acquire)) { names.push(k.as_ref().to_owned()); }
        }
      }
      names.sort_unstable();
      names
    }
    fn listeners(&self, name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
      self.with_snap(name, Vec::new(), |snap| snap.entries.iter().filter(|h| h.alive.load(Ordering::Acquire)).filter_map(|h| {
        let matches_scope = h.matches(scope);
        (!only_matching || matches_scope).then(|| ListenerInfo { id: h.id, event: name.to_owned(), kind: h.handler.kind(), priority: h.priority, global: h.global, once: h.once, fiber_id: h.fiber_id, fiber_name: h.fiber_name.as_ref().to_owned(), label: h.label.as_deref().map(ToOwned::to_owned), matches_scope, payload_type: h.payload_name.to_owned(), output_type: h.output_name.to_owned() })
      }).collect())
    }
    fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> {
      let matches_handle = |h: &HookEntry| h.alive.load(Ordering::Acquire) && h.disposable.get().and_then(Weak::upgrade).is_some_and(|e| Arc::ptr_eq(&e, &handle.entry));
      if let Some(p) = self.with_snap(name, None, |snap| snap.entries.iter().find(|h| matches_handle(h)).map(|h| h.priority)) { return Some(p); }
      if self.wildcards.count() > 0 && let Ok(wk) = parse_wildcard_pattern(name) {
        let idx = self.wildcards.load_index();
        let slice: &[Arc<HookEntry>] = match &wk { WildcardKey::CatchAll => &idx.catch_all, WildcardKey::Prefix(p) => idx.prefixes.get(p).map_or(&[], |s| s) };
        return slice.iter().find(|h| matches_handle(h)).map(|h| h.priority);
      }
      None
    }
    fn insert(&self, name: &str, priority: i32, entry: Arc<HookEntry>, prepend: bool) -> (Arc<str>, Key) { self.shard(name).insert(name, priority, entry, prepend) }
    fn insert_wildcard(&self, wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool) -> Key { self.wildcards.insert(wk, priority, entry, prepend) }
    fn remove_entry(&self, entry: &HookEntry) {
      match entry.slot.get() {
        Some(HookSlot::Exact(name, prio, key)) => self.shard(name).remove(name, *prio, *key, entry),
        Some(HookSlot::Wildcard(wk, prio, key)) => self.wildcards.remove(wk, *prio, *key, entry),
        None => {}
      }
    }
    fn cleanup_once(&self, fired: &[Arc<HookEntry>]) {
      let mut by_shard: HashMap<usize, Vec<ExactBatchItem>> = HashMap::new();
      let mut wild_items: Vec<WildBatchItem> = Vec::new();
      for h in fired {
        match h.slot.get() {
          Some(HookSlot::Exact(name, prio, key)) => by_shard.entry(self.shard_idx(name)).or_default().push((Arc::clone(name), *prio, *key, Arc::clone(h))),
          Some(HookSlot::Wildcard(wk, prio, key)) => wild_items.push((wk.clone(), *prio, *key, Arc::clone(h))),
          None => {}
        }
      }
      for (idx, items) in by_shard { self.shards[idx].remove_batch(&items); }
      if !wild_items.is_empty() { self.wildcards.remove_batch(&wild_items); }
    }
    fn dispatch_wildcard<E: EventKey>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
      match &h.handler { HookHandler::Wildcard(f) => f(&WildcardEvent { name: E::NAME, payload }), _ => Err(mismatch_err::<E>(h, EventListenerKind::Wildcard, "output")) }
    }
    fn emit_in_scope_counted<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> Result<usize, AggregateError> {
      let wild = self.matching_wildcards(E::NAME);
      if wild.is_empty() {
        return self.with_snap(E::NAME, Ok(0), |snap| {
          let (mut claimed, mut errors, mut guard) = (0usize, Vec::new(), self.once_guard());
          for h in snap.entries.iter().filter(|h| h.claim(self, &mut guard.fired, scope)) {
            claimed += 1;
            let res = match &h.handler { HookHandler::Sync { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(payload), _ => Err(mismatch_err::<E>(h, EventListenerKind::Sync, "output")) };
            if let Err(err) = res { errors.push(err.to_string()); }
          }
          drop(guard);
          finish_agg(E::NAME, claimed, errors)
        });
      }
      let snap = self.snapshot(E::NAME);
      let exact = snap.as_ref().map_or(&[][..], |s| &s.entries);
      let merged = if exact.is_empty() { wild } else { merge_by_priority(exact, &wild) };
      let (mut claimed, mut errors, mut guard) = (0usize, Vec::new(), self.once_guard());
      for h in merged.iter().filter(|h| h.claim(self, &mut guard.fired, scope)) {
        claimed += 1;
        let res = if h.is_wildcard() { Self::dispatch_wildcard::<E>(h, payload) } else {
          match &h.handler { HookHandler::Sync { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(payload), _ => Err(mismatch_err::<E>(h, EventListenerKind::Sync, "output")) }
        };
        if let Err(err) = res { errors.push(err.to_string()); }
      }
      drop(guard);
      finish_agg(E::NAME, claimed, errors)
    }
    fn emit_mut_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> Result<bool, AggregateError> {
      let wild = self.matching_wildcards(E::NAME);
      if wild.is_empty() {
        return self.with_snap(E::NAME, Ok(false), |snap| {
          if let Some(fast) = snap.fast_mut_sync.as_ref().and_then(|a| a.downcast_ref::<FastMutSyncSlice<E::Payload>>()) {
            let (mut control, mut errors, mut idx) = (EventControl::default(), Vec::new(), 0usize);
            while idx < fast.len() && !control.is_propagation_stopped() {
              let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
                while idx < fast.len() && !control.is_propagation_stopped() {
                  let (entry, f) = &fast[idx];
                  idx += 1;
                  if !entry.alive.load(Ordering::Acquire) { continue; }
                  if let Err(err) = f(payload, &mut control) { errors.push(err.to_string()); }
                }
              }));
              if let Err(p) = res { errors.push(CoreError::from_panic(p, E::NAME).to_string()); }
            }
            return finish_agg(E::NAME, control.is_propagation_stopped(), errors);
          }
          let (mut control, mut errors, mut guard) = (EventControl::default(), Vec::new(), self.once_guard());
          for h in snap.entries.iter() {
            if control.is_propagation_stopped() { break; }
            if !h.claim(self, &mut guard.fired, scope) { continue; }
            let res = match &h.handler { HookHandler::SyncMut { erased, .. } if h.payload_ty == TypeId::of::<E::Payload>() => erased(payload, &mut control), _ => Err(mismatch_err::<E>(h, EventListenerKind::MutSync, "output")) };
            if let Err(err) = res { errors.push(err.to_string()); }
          }
          drop(guard);
          finish_agg(E::NAME, control.is_propagation_stopped(), errors)
        });
      }
      let snap = self.snapshot(E::NAME);
      let exact = snap.as_ref().map_or(&[][..], |s| &s.entries);
      let merged = if exact.is_empty() { wild } else { merge_by_priority(exact, &wild) };
      let (mut control, mut errors, mut guard) = (EventControl::default(), Vec::new(), self.once_guard());
      for h in &merged {
        if control.is_propagation_stopped() { break; }
        if !h.claim(self, &mut guard.fired, scope) { continue; }
        let res = if h.is_wildcard() { Self::dispatch_wildcard::<E>(h, payload) } else {
          match &h.handler { HookHandler::SyncMut { erased, .. } if h.payload_ty == TypeId::of::<E::Payload>() => erased(payload, &mut control), _ => Err(mismatch_err::<E>(h, EventListenerKind::MutSync, "output")) }
        };
        if let Err(err) = res { errors.push(err.to_string()); }
      }
      drop(guard);
      finish_agg(E::NAME, control.is_propagation_stopped(), errors)
    }
    async fn emit_mut_async_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> {
      let (snap, wild) = (self.snapshot(E::NAME), self.matching_wildcards(E::NAME));
      let exact = snap.as_ref().map_or(&[][..], |s| &s.entries);
      if exact.is_empty() && wild.is_empty() { return Ok((payload, false)); }
      let merged;
      let entries: &[Arc<HookEntry>] = if wild.is_empty() { exact } else if exact.is_empty() { &wild } else { merged = merge_by_priority(exact, &wild); &merged };
      let (mut cur, mut control, mut guard) = (payload, EventControl::default(), self.once_guard());
      for h in entries {
        if control.is_propagation_stopped() { break; }
        if !h.claim(self, &mut guard.fired, scope) { continue; }
        if h.is_wildcard() { Self::dispatch_wildcard::<E>(h, &cur)?; } else {
          match &h.handler {
            HookHandler::AsyncMut(b) if let Some(f) = b.downcast_ref::<TypedAsyncMut<E::Payload>>() => (cur, control) = f(cur, control).await?,
            _ => return Err(mismatch_err::<E>(h, EventListenerKind::MutAsync, "output")),
          }
        }
      }
      drop(guard);
      Ok((cur, control.is_propagation_stopped()))
    }
    async fn emit_async_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
      let (snap, wild) = (self.snapshot(E::NAME), self.matching_wildcards(E::NAME));
      let exact = snap.as_ref().map_or(&[][..], |s| &s.entries);
      if exact.is_empty() && wild.is_empty() { return Ok(()); }
      let merged;
      let entries: &[Arc<HookEntry>] = if wild.is_empty() { exact } else if exact.is_empty() { &wild } else { merged = merge_by_priority(exact, &wild); &merged };
      let (payload_any, mut errors, mut guard): (AnyArc, Vec<String>, _) = (Arc::clone(&payload) as AnyArc, Vec::new(), self.once_guard());
      for h in entries.iter().filter(|h| h.claim(self, &mut guard.fired, scope)) {
        let res = if h.is_wildcard() { Self::dispatch_wildcard::<E>(h, payload.as_ref()) } else {
          match &h.handler { HookHandler::Async { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(Arc::clone(&payload_any)).await, _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")) }
        };
        if let Err(err) = res { errors.push(err.to_string()); }
      }
      drop(guard);
      finish_agg(E::NAME, (), errors)
    }
    async fn emit_async_parallel_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> {
      let (snap, wild) = (self.snapshot(E::NAME), self.matching_wildcards(E::NAME));
      let exact = snap.as_ref().map_or(&[][..], |s| &s.entries);
      if exact.is_empty() && wild.is_empty() { return Ok(()); }
      let merged;
      let entries: &[Arc<HookEntry>] = if wild.is_empty() { exact } else if exact.is_empty() { &wild } else { merged = merge_by_priority(exact, &wild); &merged };
      let (payload_any, mut errors, mut guard, mut claimed): (AnyArc, Vec<String>, _, Vec<Arc<HookEntry>>) = (Arc::clone(&payload) as AnyArc, Vec::new(), self.once_guard(), Vec::new());
      for h in entries.iter().filter(|h| h.claim(self, &mut guard.fired, scope)) {
        if h.is_wildcard() || (matches!(h.handler, HookHandler::Async { .. }) && h.payload_ty == TypeId::of::<E::Payload>()) {
          claimed.push(Arc::clone(h));
        } else {
          errors.push(mismatch_err::<E>(h, EventListenerKind::Async, "output").to_string());
        }
      }
      let mut stream = futures_util::stream::iter(claimed.into_iter().map(|h| {
        let (payload_any, payload_ref) = (Arc::clone(&payload_any), Arc::clone(&payload));
        async move {
          if h.is_wildcard() { Self::dispatch_wildcard::<E>(&h, payload_ref.as_ref()) } else {
            match &h.handler { HookHandler::Async { emit, .. } => emit(payload_any).await, _ => Err(mismatch_err::<E>(&h, EventListenerKind::Async, "output")) }
          }
        }
      })).buffer_unordered(concurrency.max(1));
      while let Some(res) = stream.next().await { if let Err(err) = res { errors.push(err.to_string()); } }
      drop(guard);
      finish_agg(E::NAME, (), errors)
    }
    fn emit_traced_in_scope<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, payload: &E::Payload) -> DispatchReport {
      let total_t = TraceTimer::start();
      let (snap, wild) = (self.snapshot(E::NAME), self.matching_wildcards(E::NAME));
      let exact = snap.as_ref().map_or(&[][..], |s| &s.entries);
      let merged;
      let entries: &[Arc<HookEntry>] = if wild.is_empty() { exact } else if exact.is_empty() { &wild } else { merged = merge_by_priority(exact, &wild); &merged };
      let (mut called, mut skipped, mut guard) = (Vec::new(), Vec::new(), self.once_guard());
      for h in entries {
        if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) { skipped.push(h.to_skipped(reason)); continue; }
        let t = TraceTimer::start();
        let res = if h.is_wildcard() { Self::dispatch_wildcard::<E>(h, payload) } else {
          match &h.handler { HookHandler::Sync { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(payload), _ => Err(mismatch_err::<E>(h, EventListenerKind::Sync, "output")) }
        };
        called.push(h.to_trace(t.elapsed(), false, res.err().map(|e| e.to_string())));
      }
      drop(guard);
      DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by: None, total_duration: total_t.elapsed() }
    }
    fn emit_mut_traced_in_scope<E: EventKey<Mode = MutSyncMode>>(&self, scope: &Scope, payload: &mut E::Payload) -> DispatchReport {
      let total_t = TraceTimer::start();
      let (snap, wild) = (self.snapshot(E::NAME), self.matching_wildcards(E::NAME));
      let exact = snap.as_ref().map_or(&[][..], |s| &s.entries);
      let merged;
      let entries: &[Arc<HookEntry>] = if wild.is_empty() { exact } else if exact.is_empty() { &wild } else { merged = merge_by_priority(exact, &wild); &merged };
      let (mut called, mut skipped, mut control, mut stopped_by, mut guard) = (Vec::new(), Vec::new(), EventControl::default(), None, self.once_guard());
      for h in entries {
        if control.is_propagation_stopped() { skipped.push(h.to_skipped(SkipReason::PropagationStopped)); continue; }
        if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) { skipped.push(h.to_skipped(reason)); continue; }
        let t = TraceTimer::start();
        let res = if h.is_wildcard() { Self::dispatch_wildcard::<E>(h, payload) } else {
          match &h.handler { HookHandler::SyncMut { erased, .. } if h.payload_ty == TypeId::of::<E::Payload>() => erased(payload, &mut control), _ => Err(mismatch_err::<E>(h, EventListenerKind::MutSync, "output")) }
        };
        let stopped_now = control.is_propagation_stopped() && stopped_by.is_none();
        if stopped_now { stopped_by = Some(h.id); }
        called.push(h.to_trace(t.elapsed(), stopped_now, res.err().map(|e| e.to_string())));
      }
      drop(guard);
      DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by, total_duration: total_t.elapsed() }
    }
    async fn emit_async_traced_in_scope<E: EventKey<Mode = AsyncMode>>(&self, scope: &Scope, payload: Arc<E::Payload>) -> DispatchReport {
      let total_t = TraceTimer::start();
      let (snap, wild) = (self.snapshot(E::NAME), self.matching_wildcards(E::NAME));
      let exact = snap.as_ref().map_or(&[][..], |s| &s.entries);
      let merged;
      let entries: &[Arc<HookEntry>] = if wild.is_empty() { exact } else if exact.is_empty() { &wild } else { merged = merge_by_priority(exact, &wild); &merged };
      let (payload_any, mut called, mut skipped, mut guard): (AnyArc, _, _, _) = (Arc::clone(&payload) as AnyArc, Vec::new(), Vec::new(), self.once_guard());
      for h in entries {
        if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) { skipped.push(h.to_skipped(reason)); continue; }
        let t = TraceTimer::start();
        let res = if h.is_wildcard() { Self::dispatch_wildcard::<E>(h, payload.as_ref()) } else {
          match &h.handler { HookHandler::Async { emit, .. } if h.payload_ty == TypeId::of::<E::Payload>() => emit(Arc::clone(&payload_any)).await, _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")) }
        };
        called.push(h.to_trace(t.elapsed(), false, res.err().map(|e| e.to_string())));
      }
      drop(guard);
      DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by: None, total_duration: total_t.elapsed() }
    }
    async fn emit_mut_async_traced_in_scope<E: EventKey<Mode = MutAsyncMode>>(&self, scope: &Scope, payload: E::Payload) -> Result<(E::Payload, DispatchReport), CoreError> {
      let total_t = TraceTimer::start();
      let (snap, wild) = (self.snapshot(E::NAME), self.matching_wildcards(E::NAME));
      let exact = snap.as_ref().map_or(&[][..], |s| &s.entries);
      let merged;
      let entries: &[Arc<HookEntry>] = if wild.is_empty() { exact } else if exact.is_empty() { &wild } else { merged = merge_by_priority(exact, &wild); &merged };
      let (mut cur, mut control, mut called, mut skipped, mut stopped_by, mut guard) = (payload, EventControl::default(), Vec::new(), Vec::new(), None, self.once_guard());
      for h in entries {
        if control.is_propagation_stopped() { skipped.push(h.to_skipped(SkipReason::PropagationStopped)); continue; }
        if let Err(reason) = h.claim_traced(self, &mut guard.fired, scope) { skipped.push(h.to_skipped(reason)); continue; }
        let t = TraceTimer::start();
        if h.is_wildcard() { Self::dispatch_wildcard::<E>(h, &cur)?; } else {
          match &h.handler {
            HookHandler::AsyncMut(b) if let Some(f) = b.downcast_ref::<TypedAsyncMut<E::Payload>>() => (cur, control) = f(cur, control).await?,
            _ => return Err(mismatch_err::<E>(h, EventListenerKind::MutAsync, "output")),
          }
        }
        let stopped_now = control.is_propagation_stopped() && stopped_by.is_none();
        if stopped_now { stopped_by = Some(h.id); }
        called.push(h.to_trace(t.elapsed(), stopped_now, None));
      }
      drop(guard);
      Ok((cur, DispatchReport { event: E::NAME.to_owned(), called, skipped, stopped_by, total_duration: total_t.elapsed() }))
    }
  }
}

impl Context {
  fns! {
    pub fn on_error<F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.on_default::<ErrorEvent, _>(l) }
    pub fn has_any_hooks(&self) -> bool { self.inner.root.events.has_any_hooks() }
    pub fn has_hooks(&self, name: &str) -> bool { self.inner.root.events.count(name) > 0 }
    pub fn listener_count(&self, name: &str) -> usize { self.inner.root.events.count(name) }
    pub fn has_hooks_of<E: EventKey>(&self) -> bool { self.inner.root.events.count(E::NAME) > 0 }
    pub fn listener_count_of<E: EventKey>(&self) -> usize { self.inner.root.events.count(E::NAME) }
    pub fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> { self.inner.root.events.listener_priority(name, handle) }
    pub fn listener_priority_of<E: EventKey>(&self, handle: &Disposable) -> Option<i32> { self.listener_priority(E::NAME, handle) }
    pub fn event_names(&self) -> Vec<String> { self.inner.root.events.event_names() }
    pub fn listeners(&self, name: &str) -> Vec<ListenerInfo> { self.inner.root.events.listeners(name, &self.inner.scope, false) }
    pub fn listeners_of<E: EventKey>(&self) -> Vec<ListenerInfo> { self.listeners(E::NAME) }
    pub fn listeners_in_scope(&self, name: &str) -> Vec<ListenerInfo> { self.inner.root.events.listeners(name, &self.inner.scope, true) }
    pub fn listeners_in_scope_of<E: EventKey>(&self) -> Vec<ListenerInfo> { self.listeners_in_scope(E::NAME) }
    pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> { self.inner.root.events.emit_in_scope_counted::<E>(&self.inner.scope, payload).map(|_| ()) }
    pub fn emit_mut<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> Result<bool, AggregateError> { self.inner.root.events.emit_mut_in_scope::<E>(&self.inner.scope, payload) }
    pub fn emit_mut_with<E: EventKey<Mode = MutSyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> {
      if !self.inner.root.events.has_any_for(E::NAME) { return Ok(None); }
      let mut payload = make_payload();
      let stopped = self.emit_mut::<E>(&mut payload)?;
      Ok(Some((payload, stopped)))
    }
    pub async fn emit_mut_async<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> Result<(E::Payload, bool), CoreError> { self.inner.root.events.emit_mut_async_in_scope::<E>(&self.inner.scope, payload).await }
    pub async fn emit_mut_async_with<E: EventKey<Mode = MutAsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> {
      if !self.inner.root.events.has_any_for(E::NAME) { return Ok(None); }
      self.emit_mut_async::<E>(make_payload()).await.map(Some)
    }
    pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> { self.inner.root.events.emit_async_in_scope::<E>(&self.inner.scope, payload).await }
    pub async fn emit_async_with<E: EventKey<Mode = AsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> {
      if !self.inner.root.events.has_any_for(E::NAME) { return Ok(()); }
      self.emit_async::<E>(Arc::new(make_payload())).await
    }
    pub async fn emit_async_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> { self.inner.root.events.emit_async_parallel_in_scope::<E>(&self.inner.scope, payload, concurrency).await }
    pub fn emit_traced<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> DispatchReport { self.inner.root.events.emit_traced_in_scope::<E>(&self.inner.scope, payload) }
    pub fn emit_mut_traced<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> DispatchReport { self.inner.root.events.emit_mut_traced_in_scope::<E>(&self.inner.scope, payload) }
    pub async fn emit_async_traced<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> DispatchReport { self.inner.root.events.emit_async_traced_in_scope::<E>(&self.inner.scope, payload).await }
    pub async fn emit_mut_async_traced<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> Result<(E::Payload, DispatchReport), CoreError> { self.inner.root.events.emit_mut_async_traced_in_scope::<E>(&self.inner.scope, payload).await }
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
      let raw: TypedMutSync<E::Payload> = Arc::new(l);
      let r_erased = Arc::clone(&raw);
      let erased: ErasedSyncMutBox = Box::new(move |p, ctrl| { let p = p.downcast_mut::<E::Payload>().ok_or_else(payload_mismatch::<E>)?; catch_sync(E::NAME, || r_erased(p, ctrl)) });
      self.register::<E>(HookHandler::SyncMut { erased, typed: Arc::new(raw), pack: pack_fast_mut_sync::<E::Payload> }, o, once)
    }
    fn reg_async_mut<E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static>(&self, l: F, o: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      let l = Arc::new(l);
      let typed: TypedAsyncMut<E::Payload> = Arc::new(move |p, ctrl| { let l = Arc::clone(&l); catch_async_call(E::NAME, move || l(p, ctrl)) });
      self.register::<E>(HookHandler::AsyncMut(Box::new(typed)), o, once)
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
    fn reg_wildcard<F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static>(&self, pattern: &str, wk: WildcardKey, l: F, o: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      let handler = HookHandler::Wildcard(Box::new(move |ev| catch_sync(ev.name, || l(ev))));
      self.register_entry(pattern, None, Some(wk), TypeId::of::<()>(), "WildcardEvent", "()", handler, o, once)
    }
    pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError> {
      self.inner.root.events.with_snap(E::NAME, Ok(None), |snap| {
        let mut guard = self.inner.root.events.once_guard();
        for h in snap.entries.iter().filter(|h| h.claim(&self.inner.root.events, &mut guard.fired, &self.inner.scope)) {
          match &h.handler { HookHandler::Sync { bail: Some(b), .. } if let Some(f) = b.downcast_ref::<TypedSync<E::Payload, Option<R>>>() => match f(payload) { Ok(None) => continue, res => return res }, _ => return Err(mismatch_err::<E>(h, EventListenerKind::Sync, "bail output")) }
        }
        Ok(None)
      })
    }
    pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
      let Some(snap) = self.inner.root.events.snapshot(E::NAME) else { return Ok(None) };
      let mut guard = self.inner.root.events.once_guard();
      for h in snap.entries.iter().filter(|h| h.claim(&self.inner.root.events, &mut guard.fired, &self.inner.scope)) {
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
      let layers: Vec<_> = snap.entries.iter().filter(|h| h.matches(&scope) && h.alive.load(Ordering::Acquire)).map(|h| match &h.handler {
        HookHandler::Cascade(c) => c.downcast_ref::<TypedAsyncCascade<E::Payload, E::Output>>().map(|f| (Arc::clone(h), Arc::clone(f))).ok_or_else(|| mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output")),
        _ => Err(mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output")),
      }).collect::<Result<_, _>>()?;
      build_cascade(0, Arc::new(layers), E::NAME, Arc::new(move |(e, f): &(Arc<HookEntry>, TypedAsyncCascade<E::Payload, E::Output>), next| (e.matches(&scope) && e.alive.load(Ordering::Acquire)).then(|| f(Arc::clone(&payload), next))), Arc::new(Mutex::new(Some(inner))))().await
    }
    fn register<E: EventKey>(&self, handler: HookHandler, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      self.register_entry(E::NAME, Some(E::NAME), None, TypeId::of::<E::Payload>(), type_name::<E::Payload>(), type_name::<E::Output>(), handler, options, once)
    }
    #[allow(clippy::too_many_arguments)]
    fn register_entry(&self, label: &str, exact_name: Option<&str>, wild_key: Option<WildcardKey>, payload_ty: TypeId, payload_name: &'static str, output_name: &'static str, handler: HookHandler, options: EventOptions, once: bool) -> Result<Disposable, CoreError> {
      let (owner, bus, fiber, priority, is_wild) = (self.clone(), Arc::clone(&self.inner.root.events), self.fiber(), options.priority, wild_key.is_some());
      let entry = Arc::new(HookEntry { id: NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed), slot: OnceLock::new(), disposable: OnceLock::new(), scope: owner.inner.scope.clone(), global: options.global, once, priority, fiber_id: fiber.id(), fiber_name: Arc::from(fiber.name()), label: options.label, alive: AtomicBool::new(true), payload_ty, payload_name, output_name, handler });
      bus.inc_live(is_wild);
      let (entry_d, bus_d) = (Arc::clone(&entry), Arc::clone(&bus));
      let disp = match owner.fiber().effect_in_context(&owner, move || Ok(EffectOutput::sync(move || {
        if entry_d.alive.swap(false, Ordering::SeqCst) {
          bus_d.dec_live(is_wild);
          bus_d.remove_entry(&entry_d);
        }
        Ok(())
      })), Some(label)) {
        Ok(d) => d,
        Err(e) => {
          if entry.alive.swap(false, Ordering::SeqCst) { bus.dec_live(is_wild); }
          return Err(e);
        }
      };
      let _ = entry.disposable.set(Arc::downgrade(&disp.entry));
      if entry.alive.load(Ordering::Acquire) {
        if let Some(name) = exact_name { let _ = bus.insert(name, priority, Arc::clone(&entry), options.prepend); }
        else if let Some(wk) = wild_key { let _ = bus.insert_wildcard(wk, priority, Arc::clone(&entry), options.prepend); }
        std::sync::atomic::fence(Ordering::SeqCst);
        if !entry.alive.load(Ordering::Acquire) { bus.remove_entry(&entry); }
      }
      Ok(disp)
    }
  }
  ev_subs!(ctx);
}

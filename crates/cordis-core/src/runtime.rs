//! Core runtime: scoped contexts, services, components, lifecycle fibers, effects, and typed plugins.

use crate::chain::{Chain, Key};
use crate::diagnostics::{DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot};
use crate::error::{AccessError, AggregateError, CoreError, CoreErrorKind, FiberError, FiberErrorCode};
use crate::events::{AsyncCascadeMode, AsyncMode, EventBus, EventEmitter, EventKey, EventOptions, Scope, SyncMode};
use crate::fast_hash::FastHashMap;
use crate::lock::{lock, read, write};
use crate::{catch_async_res, catch_sync};
use arc_swap::ArcSwap;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::ops::Deref;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

type AnyArc = Arc<dyn Any + Send + Sync>;

// --- Effects, abort signaling, and runtime tracking ---

type DisposeStep = (u64, Option<DisposerFn>, Option<Weak<FiberInner>>, Option<Key>);
type AbortListener = Box<dyn FnOnce(&str) + Send>;
type RuntimeObserverFn = Arc<dyn Fn(&RuntimeObservation) + Send + Sync>;

static NEXT_ABORT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);

/// Executor-agnostic waker list usable across Tokio, non-Tokio native executors, and `wasm32`.
struct Waiters(Mutex<Vec<Waker>>);

impl Waiters {
  const fn new() -> Self {
    Self(Mutex::new(Vec::new()))
  }

  fn register(&self, waker: &Waker) {
    let mut w = lock(&self.0);
    if !w.iter().any(|existing| existing.will_wake(waker)) {
      w.push(waker.clone());
    }
  }

  fn wake_all(&self) {
    let wakers = std::mem::take(&mut *lock(&self.0));
    for w in wakers {
      w.wake();
    }
  }

  async fn wait_until(&self, mut ready: impl FnMut(&mut TaskContext<'_>) -> bool) {
    futures_util::future::poll_fn(|cx| {
      if ready(cx) {
        return Poll::Ready(());
      }
      self.register(cx.waker());
      if ready(cx) { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
  }
}

/// Runs a closure on drop.
struct DropGuard<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> DropGuard<F> {
  #[inline]
  fn new(f: F) -> Self {
    Self(Some(f))
  }
}

impl<F: FnOnce()> Drop for DropGuard<F> {
  fn drop(&mut self) {
    if let Some(f) = self.0.take() {
      f();
    }
  }
}

/// Shared active-work counter + waiter list for `TaskTracker` and `RuntimeTracker`.
struct WorkCounter {
  active: AtomicUsize,
  waiters: Waiters,
}

impl WorkCounter {
  const fn new() -> Self {
    Self { active: AtomicUsize::new(0), waiters: Waiters::new() }
  }

  #[inline]
  fn enter(&self) {
    self.active.fetch_add(1, Ordering::AcqRel);
  }

  #[inline]
  fn exit(&self) {
    if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.waiters.wake_all();
    }
  }

  #[inline]
  fn is_idle(&self) -> bool {
    self.active.load(Ordering::Acquire) == 0
  }

  async fn wait_idle_with(&self, mut poll: impl FnMut(&mut TaskContext<'_>)) {
    self
      .waiters
      .wait_until(|cx| {
        poll(cx);
        self.is_idle()
      })
      .await;
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod platform {
  use super::{DropGuard, Fiber};
  use crate::fast_hash::FastHashMap;
  use crate::lock::lock;
  use futures_util::future::BoxFuture;
  use std::cell::RefCell;
  use std::future::Future;
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  thread_local! {
    static LOCAL_APPLY_STACK: RefCell<Vec<Fiber>> = const { RefCell::new(Vec::new()) };
  }

  pub async fn sleep_ms(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
  }

  pub(super) fn try_spawn(fut: BoxFuture<'static, ()>) -> Result<(), BoxFuture<'static, ()>> {
    match tokio::runtime::Handle::try_current() {
      Ok(h) => {
        h.spawn(fut);
        Ok(())
      }
      Err(_) => Err(fut),
    }
  }

  pub(super) fn has_tokio_runtime() -> bool {
    tokio::runtime::Handle::try_current().is_ok()
  }

  pub(super) async fn yield_tokio() {
    tokio::task::yield_now().await;
  }

  pub(super) struct ActiveApplyTracker(Mutex<FastHashMap<tokio::task::Id, Fiber>>);

  impl ActiveApplyTracker {
    pub(super) fn new() -> Self {
      Self(Mutex::new(FastHashMap::default()))
    }

    pub(super) async fn scope<F: Future>(self: &Arc<Self>, fiber: &Fiber, fut: F) -> F::Output {
      let mut fut = std::pin::pin!(fut);
      futures_util::future::poll_fn(|cx| {
        if let Some(id) = tokio::task::try_id() {
          let prev = lock(&self.0).insert(id, fiber.clone());
          let tracker = Arc::clone(self);
          let _guard = DropGuard::new(move || {
            let mut map = lock(&tracker.0);
            if let Some(prev) = prev {
              map.insert(id, prev);
            } else {
              map.remove(&id);
            }
          });
          fut.as_mut().poll(cx)
        } else {
          LOCAL_APPLY_STACK.with(|s| s.borrow_mut().push(fiber.clone()));
          let _guard = DropGuard::new(|| {
            LOCAL_APPLY_STACK.with(|s| {
              let _ = s.borrow_mut().pop();
            });
          });
          fut.as_mut().poll(cx)
        }
      })
      .await
    }

    pub(super) fn contains_descendant_of(&self, fiber: &Fiber) -> bool {
      if let Some(tid) = tokio::task::try_id() {
        lock(&self.0).get(&tid).cloned().is_some_and(|cur| fiber.is_ancestor_of(cur))
      } else {
        LOCAL_APPLY_STACK.with(|s| s.borrow().iter().any(|cur| fiber.is_ancestor_of(cur.clone())))
      }
    }
  }

  #[derive(Clone, Copy)]
  pub(super) struct SharedDeadline {
    total: Option<Duration>,
    deadline: Option<tokio::time::Instant>,
  }

  impl SharedDeadline {
    pub(super) fn start(duration: Option<Duration>) -> Self {
      let total = duration.filter(|d| !d.is_zero());
      let deadline = total.and_then(|d| has_tokio_runtime().then(|| tokio::time::Instant::now() + d));
      Self { total, deadline }
    }

    pub(super) async fn run<F: Future>(&self, fut: F) -> Result<F::Output, Duration> {
      match self.deadline {
        Some(dl) => tokio::time::timeout_at(dl, fut).await.map_err(|_| self.total.unwrap_or_default()),
        None => Ok(fut.await),
      }
    }
  }
}

#[cfg(target_arch = "wasm32")]
mod platform {
  use super::{DropGuard, Fiber};
  use crate::lock::lock;
  use futures_util::future::BoxFuture;
  use std::future::Future;
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  pub async fn sleep_ms(_ms: u64) {}

  pub(super) fn try_spawn(fut: BoxFuture<'static, ()>) -> Result<(), BoxFuture<'static, ()>> {
    Err(fut)
  }

  pub(super) fn has_tokio_runtime() -> bool {
    false
  }

  pub(super) async fn yield_tokio() {}

  pub(super) struct ActiveApplyTracker(Mutex<Vec<Fiber>>);

  impl ActiveApplyTracker {
    pub(super) fn new() -> Self {
      Self(Mutex::new(Vec::new()))
    }

    pub(super) async fn scope<F: Future>(self: &Arc<Self>, fiber: &Fiber, fut: F) -> F::Output {
      let mut fut = std::pin::pin!(fut);
      futures_util::future::poll_fn(|cx| {
        lock(&self.0).push(fiber.clone());
        let tracker = Arc::clone(self);
        let _guard = DropGuard::new(move || {
          let _ = lock(&tracker.0).pop();
        });
        fut.as_mut().poll(cx)
      })
      .await
    }

    pub(super) fn contains_descendant_of(&self, fiber: &Fiber) -> bool {
      lock(&self.0).clone().into_iter().any(|cur| fiber.is_ancestor_of(cur))
    }
  }

  #[derive(Clone, Copy)]
  pub(super) struct SharedDeadline;

  impl SharedDeadline {
    pub(super) fn start(_duration: Option<Duration>) -> Self {
      Self
    }

    pub(super) async fn run<F: Future>(&self, fut: F) -> Result<F::Output, Duration> {
      Ok(fut.await)
    }
  }
}

pub use platform::sleep_ms;
use platform::{ActiveApplyTracker, SharedDeadline};

/// O(1) push-based runtime lifecycle observer registry with zero overhead when empty.
struct RuntimeObservers {
  count: AtomicUsize,
  entries: Mutex<Chain<RuntimeObserverFn>>,
}

impl RuntimeObservers {
  const fn new() -> Self {
    Self { count: AtomicUsize::new(0), entries: Mutex::new(Chain::new()) }
  }

  #[inline]
  fn has_observers(&self) -> bool {
    self.count.load(Ordering::Acquire) > 0
  }

  fn insert(&self, observer: RuntimeObserverFn) -> Key {
    let key = lock(&self.entries).push_back(observer);
    self.count.fetch_add(1, Ordering::Release);
    key
  }

  fn remove(&self, key: Key) {
    if lock(&self.entries).remove(key).is_some() {
      self.count.fetch_sub(1, Ordering::Release);
    }
  }

  fn emit(&self, event: RuntimeObservation) {
    if !self.has_observers() {
      return;
    }
    let snapshot: Vec<RuntimeObserverFn> = lock(&self.entries).iter().map(|(_, f)| Arc::clone(f)).collect();
    for cb in snapshot {
      let _ = std::panic::catch_unwind(AssertUnwindSafe(|| cb(&event)));
    }
  }
}

struct AbortInner {
  aborted: AtomicBool,
  reason: Mutex<Option<String>>,
  listeners: Mutex<FastHashMap<u64, AbortListener>>,
  wakers: Mutex<Chain<Waker>>,
}

impl AbortInner {
  fn new(aborted: bool) -> Arc<Self> {
    Arc::new(Self { aborted: AtomicBool::new(aborted), reason: Mutex::new(None), listeners: Mutex::new(FastHashMap::default()), wakers: Mutex::new(Chain::new()) })
  }

  fn resolved_reason(&self) -> String {
    lock(&self.reason).clone().unwrap_or_else(|| "aborted".to_owned())
  }

  fn poll_aborted(&self, waker_key: &mut Option<Key>, cx: &mut TaskContext<'_>) -> bool {
    if self.aborted.load(Ordering::SeqCst) {
      if let Some(key) = waker_key.take() {
        lock(&self.wakers).remove(key);
      }
      return true;
    }
    let mut wakers = lock(&self.wakers);
    if self.aborted.load(Ordering::SeqCst) {
      if let Some(key) = waker_key.take() {
        wakers.remove(key);
      }
      return true;
    }
    if let Some(key) = *waker_key
      && let Some(slot) = wakers.get_mut(key)
    {
      if !slot.will_wake(cx.waker()) {
        *slot = cx.waker().clone();
      }
    } else {
      *waker_key = Some(wakers.push_back(cx.waker().clone()));
    }
    false
  }

  fn remove_waker(&self, waker_key: &mut Option<Key>) {
    if let Some(key) = waker_key.take()
      && !self.aborted.load(Ordering::SeqCst)
    {
      lock(&self.wakers).remove(key);
    }
  }
}

#[must_use = "dropping an AbortSubscription unregisters the abort listener; call `.detach()` to keep it registered"]
pub struct AbortSubscription {
  inner: Option<Weak<AbortInner>>,
  id: u64,
}

impl std::fmt::Debug for AbortSubscription {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("AbortSubscription").field("active", &self.inner.is_some()).field("id", &self.id).finish()
  }
}

impl AbortSubscription {
  pub fn detach(mut self) {
    self.inner = None;
  }
}

impl Drop for AbortSubscription {
  fn drop(&mut self) {
    if let Some(inner) = self.inner.take().and_then(|w| w.upgrade()) {
      drop(lock(&inner.listeners).remove(&self.id));
    }
  }
}

#[derive(Clone)]
pub struct AbortSignal {
  inner: Arc<AbortInner>,
}

impl std::fmt::Debug for AbortSignal {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("AbortSignal").field("aborted", &self.is_aborted()).finish()
  }
}

impl AbortSignal {
  fn new() -> Self {
    Self { inner: AbortInner::new(false) }
  }

  fn already_aborted() -> Self {
    Self { inner: AbortInner::new(true) }
  }

  #[inline]
  pub fn is_aborted(&self) -> bool {
    self.inner.aborted.load(Ordering::SeqCst)
  }

  pub fn reason(&self) -> Option<String> {
    lock(&self.inner.reason).clone()
  }

  pub fn listener_count(&self) -> usize {
    lock(&self.inner.listeners).len()
  }

  #[doc(hidden)]
  pub fn waker_count(&self) -> usize {
    lock(&self.inner.wakers).len()
  }

  #[doc(hidden)]
  pub fn waker_slot_count(&self) -> usize {
    lock(&self.inner.wakers).slot_count()
  }

  pub fn ptr_eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.inner, &other.inner)
  }

  pub fn on_abort_scoped<F: FnOnce() + Send + 'static>(&self, l: F) -> AbortSubscription {
    self.register(Box::new(move |_| l()))
  }

  pub fn on_abort_with_reason_scoped<F: FnOnce(&str) + Send + 'static>(&self, l: F) -> AbortSubscription {
    self.register(Box::new(l))
  }

  pub fn on_abort<F: FnOnce() + Send + 'static>(&self, l: F) {
    self.on_abort_scoped(l).detach();
  }

  pub fn aborted(&self) -> AbortedFuture {
    AbortedFuture { inner: Arc::clone(&self.inner), waker_key: None }
  }

  pub fn aborted_with_reason(&self) -> AbortedReasonFuture {
    AbortedReasonFuture { inner: Arc::clone(&self.inner), waker_key: None }
  }

  fn trigger(&self) {
    self.trigger_with_reason(None);
  }

  fn register(&self, listener: AbortListener) -> AbortSubscription {
    if self.is_aborted() {
      listener(&self.inner.resolved_reason());
      return AbortSubscription { inner: None, id: 0 };
    }
    let mut slot = Some(listener);
    let sub = {
      let mut map = lock(&self.inner.listeners);
      if !self.is_aborted() {
        let id = NEXT_ABORT_ID.fetch_add(1, Ordering::Relaxed);
        map.insert(id, slot.take().unwrap());
        AbortSubscription { inner: Some(Arc::downgrade(&self.inner)), id }
      } else {
        AbortSubscription { inner: None, id: 0 }
      }
    };
    if let Some(l) = slot {
      l(&self.inner.resolved_reason());
    }
    sub
  }

  fn trigger_with_reason(&self, reason: Option<String>) {
    let resolved = {
      let mut rg = lock(&self.inner.reason);
      if self.inner.aborted.swap(true, Ordering::SeqCst) {
        return;
      }
      match reason {
        Some(r) => {
          *rg = Some(r.clone());
          r
        }
        None => "aborted".to_owned(),
      }
    };
    let listeners: Vec<_> = lock(&self.inner.listeners).drain().map(|(_, v)| v).collect();
    let mut wakers = std::mem::take(&mut *lock(&self.inner.wakers));
    for l in listeners {
      let _ = std::panic::catch_unwind(AssertUnwindSafe(|| l(&resolved)));
    }
    while let Some(w) = wakers.pop_back() {
      w.wake();
    }
  }
}

#[derive(Clone, Debug)]
pub struct AbortController {
  signal: AbortSignal,
}
impl_default_new!(AbortController);

impl AbortController {
  pub fn new() -> Self {
    Self { signal: AbortSignal::new() }
  }

  pub fn signal(&self) -> AbortSignal {
    self.signal.clone()
  }

  pub fn is_aborted(&self) -> bool {
    self.signal.is_aborted()
  }

  pub fn abort(&self) {
    self.signal.trigger();
  }

  pub fn abort_with_reason(&self, r: impl Into<String>) {
    self.signal.trigger_with_reason(Some(r.into()));
  }
}

pub struct AbortedFuture {
  inner: Arc<AbortInner>,
  waker_key: Option<Key>,
}

impl Future for AbortedFuture {
  type Output = ();

  fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
    let this = self.get_mut();
    if this.inner.poll_aborted(&mut this.waker_key, cx) { Poll::Ready(()) } else { Poll::Pending }
  }
}

impl Drop for AbortedFuture {
  fn drop(&mut self) {
    self.inner.remove_waker(&mut self.waker_key);
  }
}

pub struct AbortedReasonFuture {
  inner: Arc<AbortInner>,
  waker_key: Option<Key>,
}

impl Future for AbortedReasonFuture {
  type Output = String;

  fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<String> {
    let this = self.get_mut();
    if this.inner.poll_aborted(&mut this.waker_key, cx) { Poll::Ready(this.inner.resolved_reason()) } else { Poll::Pending }
  }
}

impl Drop for AbortedReasonFuture {
  fn drop(&mut self) {
    self.inner.remove_waker(&mut self.waker_key);
  }
}

pub enum DisposerFn {
  Sync(Box<dyn FnOnce() -> Result<(), CoreError> + Send>),
  Async(Box<dyn FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send>),
}

#[derive(Default)]
pub enum EffectOutput {
  #[default]
  None,
  Disposer(DisposerFn),
  Children(Vec<Disposable>),
}

impl EffectOutput {
  pub fn sync<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(f: F) -> Self {
    Self::Disposer(DisposerFn::Sync(Box::new(f)))
  }

  pub fn async_disposer<F: FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static>(f: F) -> Self {
    Self::Disposer(DisposerFn::Async(Box::new(f)))
  }

  pub fn children(ds: Vec<Disposable>) -> Self {
    Self::Children(ds)
  }
}

macro_rules! impl_effect_from {
  ($($ty:ty => |$v:ident| $e:expr);+ $(;)?) => {
    $(
      impl From<$ty> for EffectOutput {
        fn from($v: $ty) -> Self {
          $e
        }
      }
    )+
  };
}
impl_effect_from! {
  () => |_v| Self::None;
  Disposable => |d| Self::Children(vec![d]);
  Vec<Disposable> => |ds| Self::Children(ds);
}

#[derive(Default)]
struct EffectState {
  children: Vec<Arc<EffectEntry>>,
  disposer: Option<DisposerFn>,
  owner_fiber: Option<Weak<FiberInner>>,
  owner_key: Option<Key>,
}

struct EffectEntry {
  id: u64,
  label: Option<String>,
  has_async_subtree: bool,
  disposed: AtomicBool,
  state: Mutex<EffectState>,
}

impl EffectEntry {
  fn from_output(output: EffectOutput, label: Option<&str>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    let (has_async_subtree, children, disposer) = match output {
      EffectOutput::None => (false, Vec::new(), None),
      EffectOutput::Disposer(d) => (matches!(d, DisposerFn::Async(_)), Vec::new(), Some(d)),
      EffectOutput::Children(ds) => {
        let a = ds.iter().any(|d| d.entry.has_async_subtree);
        let entries = ds
          .into_iter()
          .map(|d| {
            d.entry.detach_from_owner();
            d.entry
          })
          .collect();
        (a, entries, None)
      }
    };
    Arc::new(Self {
      id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed),
      label: label.map(str::to_owned),
      has_async_subtree,
      disposed: AtomicBool::new(false),
      state: Mutex::new(EffectState { children, disposer, owner_fiber, owner_key: None }),
    })
  }

  fn set_owner_key(&self, key: Key) {
    lock(&self.state).owner_key = Some(key);
  }

  fn has_async_disposer(self: &Arc<Self>) -> bool {
    if !self.has_async_subtree || self.disposed.load(Ordering::SeqCst) {
      return false;
    }
    let mut stack = vec![Arc::clone(self)];
    while let Some(c) = stack.pop() {
      if !c.has_async_subtree || c.disposed.load(Ordering::SeqCst) {
        continue;
      }
      let cs = lock(&c.state);
      if matches!(cs.disposer, Some(DisposerFn::Async(_))) {
        return true;
      }
      stack.extend(cs.children.iter().cloned());
    }
    false
  }

  fn detach_from_owner(&self) {
    let (owner, key) = {
      let mut s = lock(&self.state);
      (s.owner_fiber.take(), s.owner_key.take())
    };
    Self::remove_from_owner(self.id, owner, key);
  }

  fn collect_dispose_steps(self: &Arc<Self>) -> Vec<DisposeStep> {
    enum Frame {
      Visit(Arc<EffectEntry>),
      Emit(DisposeStep),
    }
    let mut stack = vec![Frame::Visit(Arc::clone(self))];
    let mut steps = Vec::new();
    while let Some(frame) = stack.pop() {
      match frame {
        Frame::Emit(step) => steps.push(step),
        Frame::Visit(node) if !node.disposed.swap(true, Ordering::SeqCst) => {
          let parts = std::mem::take(&mut *lock(&node.state));
          stack.push(Frame::Emit((node.id, parts.disposer, parts.owner_fiber, parts.owner_key)));
          stack.extend(parts.children.into_iter().map(Frame::Visit));
        }
        Frame::Visit(_) => {}
      }
    }
    steps
  }

  fn remove_from_owner(id: u64, owner: Option<Weak<FiberInner>>, owner_key: Option<Key>) {
    if let (Some(inner), Some(key)) = (owner.and_then(|w| w.upgrade()), owner_key) {
      inner.remove_disposable(key, id);
    }
  }

  fn dispose_sync_only(self: &Arc<Self>) -> Result<(), CoreError> {
    if self.disposed.load(Ordering::SeqCst) {
      return Ok(());
    }
    if self.has_async_disposer() {
      return Err(FiberError::new(FiberErrorCode::AsyncDisposalRequired).into());
    }
    let mut err: Option<CoreError> = None;
    for (id, disposer, owner, owner_key) in self.collect_dispose_steps() {
      if let Some(DisposerFn::Sync(f)) = disposer
        && let Err(e) = catch_sync("sync disposer", f)
      {
        err.get_or_insert(e);
      }
      Self::remove_from_owner(id, owner, owner_key);
    }
    err.map_or(Ok(()), Err)
  }

  async fn dispose_async(self: Arc<Self>) -> Result<(), CoreError> {
    let mut err: Option<CoreError> = None;
    for (id, disposer, owner, owner_key) in self.collect_dispose_steps() {
      if let Some(d) = disposer {
        let res = match d {
          DisposerFn::Sync(f) => catch_sync("sync disposer", f),
          DisposerFn::Async(f) => catch_async_res("async disposer", f).await,
        };
        if let Err(e) = res {
          err.get_or_insert(e);
        }
      }
      Self::remove_from_owner(id, owner, owner_key);
    }
    err.map_or(Ok(()), Err)
  }
}

#[derive(Clone)]
pub struct Disposable {
  entry: Arc<EffectEntry>,
}

impl Disposable {
  pub fn id(&self) -> u64 {
    self.entry.id
  }

  pub(crate) fn weak(&self) -> WeakDisposable {
    WeakDisposable(Arc::downgrade(&self.entry))
  }

  pub fn dispose_sync(&self) -> Result<(), CoreError> {
    self.entry.dispose_sync_only()
  }

  pub async fn dispose(&self) -> Result<(), CoreError> {
    Arc::clone(&self.entry).dispose_async().await
  }
}

impl std::fmt::Debug for Disposable {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Disposable").field("id", &self.entry.id).field("label", &self.entry.label).finish()
  }
}

/// Tracks in-flight `Fiber::task` futures for deterministic drain during unload.
type TaskTracker = WorkCounter;

/// Tracks active fiber drivers and spawned background tasks for `Context::flush` / `Context::tick`.
struct RuntimeTracker {
  work: WorkCounter,
  has_deferred: AtomicBool,
  deferred: Mutex<Vec<BoxFuture<'static, ()>>>,
}

impl RuntimeTracker {
  fn new() -> Self {
    Self { work: WorkCounter::new(), has_deferred: AtomicBool::new(false), deferred: Mutex::new(Vec::new()) }
  }

  fn begin_work(&self) {
    self.work.enter();
  }

  fn end_work(&self) {
    self.work.exit();
  }

  fn push_deferred(&self, fut: BoxFuture<'static, ()>) {
    {
      let mut q = lock(&self.deferred);
      q.push(fut);
      self.has_deferred.store(true, Ordering::Release);
    }
    self.work.waiters.wake_all();
  }

  fn spawn(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    self.begin_work();
    let tracker = Arc::clone(self);
    self.spawn_driver(Box::pin(async move {
      let _g = DropGuard::new(move || tracker.end_work());
      fut.await;
    }));
  }

  fn spawn_driver(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    if let Err(fut) = platform::try_spawn(fut) {
      self.push_deferred(fut);
    }
  }

  fn take_deferred(&self) -> Vec<BoxFuture<'static, ()>> {
    let mut q = lock(&self.deferred);
    let b = std::mem::take(&mut *q);
    if b.is_empty() {
      self.has_deferred.store(false, Ordering::Release);
    }
    b
  }

  fn drain_deferred(self: &Arc<Self>) {
    if self.has_deferred.load(Ordering::Acquire) && platform::has_tokio_runtime() {
      let batch = {
        let mut q = lock(&self.deferred);
        self.has_deferred.store(false, Ordering::Release);
        std::mem::take(&mut *q)
      };
      for fut in batch {
        self.spawn_driver(fut);
      }
    }
  }

  fn poll_deferred(&self, cx: &mut TaskContext<'_>) {
    if !self.has_deferred.load(Ordering::Acquire) {
      return;
    }
    loop {
      let batch = self.take_deferred();
      if batch.is_empty() {
        break;
      }
      let mut pending = Vec::new();
      let mut progressed = false;
      for mut task in batch {
        match std::panic::catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(cx))) {
          Ok(Poll::Pending) => pending.push(task),
          _ => progressed = true,
        }
      }
      let has_new = {
        let mut q = lock(&self.deferred);
        let newly = std::mem::take(&mut *q);
        let h = !newly.is_empty();
        *q = pending;
        q.extend(newly);
        self.has_deferred.store(!q.is_empty(), Ordering::Release);
        h
      };
      if !progressed && !has_new {
        break;
      }
    }
  }

  async fn tick(self: &Arc<Self>) {
    self.drain_deferred();
    if platform::has_tokio_runtime() {
      platform::yield_tokio().await;
      return;
    }
    let mut yielded = false;
    futures_util::future::poll_fn(|cx| {
      self.poll_deferred(cx);
      if !yielded {
        yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
      } else {
        Poll::Ready(())
      }
    })
    .await;
  }

  async fn flush(self: &Arc<Self>) {
    self.drain_deferred();
    self.work.wait_idle_with(|cx| self.poll_deferred(cx)).await;
  }
}

async fn run_with_deadline<F: Future>(duration: Option<Duration>, fut: F) -> Result<F::Output, Duration> {
  SharedDeadline::start(duration).run(fut).await
}

pub(crate) struct WeakDisposable(Weak<EffectEntry>);

impl WeakDisposable {
  pub(crate) fn dispose_sync(&self) {
    if let Some(entry) = self.0.upgrade() {
      let _ = entry.dispose_sync_only();
    }
  }
}

// --- Context, realms, and root state ---

pub const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_millis(10_000);
pub const DEFAULT_DISPOSE_TIMEOUT: Duration = Duration::from_millis(10_000);

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ISOLATE_VER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RealmId(u64);
impl_default_new!(RealmId);

impl RealmId {
  pub const SHARED: Self = Self(0);

  #[inline]
  pub fn new() -> Self {
    Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed))
  }

  #[inline]
  pub fn raw(self) -> u64 {
    self.0
  }

  #[inline]
  pub fn is_shared(self) -> bool {
    self.0 == 0
  }
}

struct TimeoutConfig {
  apply_timeout: Option<Duration>,
  dispose_timeout: Option<Duration>,
}

impl Default for TimeoutConfig {
  fn default() -> Self {
    Self { apply_timeout: Some(DEFAULT_APPLY_TIMEOUT), dispose_timeout: Some(DEFAULT_DISPOSE_TIMEOUT) }
  }
}

struct RootState {
  runtime: Arc<RuntimeTracker>,
  services: Arc<ServiceRegistryInner>,
  components: Arc<ComponentRegistryInner>,
  events: Arc<EventBus>,
  observers: Arc<RuntimeObservers>,
  timeouts: RwLock<TimeoutConfig>,
  root_fiber: OnceLock<Fiber>,
  admission_epoch: AtomicU64,
  active_apply: Arc<ActiveApplyTracker>,
}

#[derive(Clone)]
struct ContextInner {
  root: Arc<RootState>,
  fiber: Fiber,
  generation: u64,
  scope: Scope,
  isolate_named: Arc<FastHashMap<String, (RealmId, u64)>>,
  intercept: Arc<FastHashMap<String, Vec<Arc<dyn Any + Send + Sync>>>>,
  meta: Arc<FastHashMap<String, Arc<dyn Any + Send + Sync>>>,
}

#[derive(Clone)]
pub struct Context {
  inner: Arc<ContextInner>,
}
impl_default_new!(Context);

impl std::fmt::Debug for Context {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Context").field("fiber_id", &self.inner.fiber.id()).field("generation", &self.inner.generation).finish()
  }
}

impl Context {
  pub fn new() -> Self {
    let root = Arc::new(RootState {
      runtime: Arc::new(RuntimeTracker::new()),
      services: Arc::new(ServiceRegistryInner::new()),
      components: Arc::new(ComponentRegistryInner::new()),
      events: Arc::new(EventBus::new()),
      observers: Arc::new(RuntimeObservers::new()),
      timeouts: RwLock::new(TimeoutConfig::default()),
      root_fiber: OnceLock::new(),
      admission_epoch: AtomicU64::new(0),
      active_apply: Arc::new(ActiveApplyTracker::new()),
    });
    let rf = Fiber::new_root(Arc::clone(&root));
    let _ = root.root_fiber.set(rf.clone());
    Self::root_with_fiber(root, rf)
  }

  fn root_with_fiber(root: Arc<RootState>, fiber: Fiber) -> Self {
    Self {
      inner: Arc::new(ContextInner {
        root,
        fiber,
        generation: 1,
        scope: Scope::root(),
        isolate_named: Arc::new(FastHashMap::default()),
        intercept: Arc::new(FastHashMap::default()),
        meta: Arc::new(FastHashMap::default()),
      }),
    }
  }

  fn map_inner(&self, f: impl FnOnce(&mut ContextInner)) -> Self {
    let mut i = (*self.inner).clone();
    f(&mut i);
    Self { inner: Arc::new(i) }
  }

  fn child_for_fiber(&self, fiber: Fiber, generation: u64) -> Self {
    self.map_inner(|i| {
      i.fiber = fiber;
      i.generation = generation;
    })
  }

  #[inline]
  fn root_state_arc(&self) -> Arc<RootState> {
    Arc::clone(&self.inner.root)
  }

  #[inline]
  fn root_admission_epoch(&self) -> u64 {
    self.inner.root.admission_epoch.load(Ordering::Acquire)
  }

  #[inline]
  pub(crate) fn same_root(&self, other: &Context) -> bool {
    Arc::ptr_eq(&self.inner.root, &other.inner.root)
  }

  #[inline]
  pub(crate) fn scope_ref(&self) -> &Scope {
    &self.inner.scope
  }

  #[inline]
  fn realm_and_version(&self, name: &str) -> (RealmId, u64) {
    if self.inner.isolate_named.is_empty() { (RealmId::SHARED, 0) } else { self.inner.isolate_named.get(name).copied().unwrap_or((RealmId::SHARED, 0)) }
  }

  #[inline]
  fn realm_id(&self, name: &str) -> RealmId {
    self.realm_and_version(name).0
  }

  fn collect_intercepts_with_leading<M: Clone + Send + Sync + 'static>(&self, name: &str, leading: Option<M>) -> Vec<M> {
    let mut out: Vec<M> = leading.into_iter().collect();
    if let Some(stack) = self.inner.intercept.get(name) {
      out.extend(stack.iter().filter_map(|item| item.downcast_ref::<M>().cloned()));
    }
    out
  }

  #[inline]
  pub fn def_site(&self) -> Context {
    self.clone()
  }

  pub fn root(&self) -> Context {
    Self::root_with_fiber(Arc::clone(&self.inner.root), self.inner.root.root_fiber.get().expect("root fiber").clone())
  }

  #[inline]
  pub fn fiber(&self) -> &Fiber {
    &self.inner.fiber
  }

  #[inline]
  pub fn generation(&self) -> u64 {
    self.inner.generation
  }

  #[inline]
  pub fn scope(&self) -> Scope {
    self.inner.scope.clone()
  }

  pub fn with_child_scope(&self) -> Context {
    self.map_inner(|i| i.scope = i.scope.child())
  }

  pub fn services(&self) -> ServiceRegistry {
    ServiceRegistry::new(self.clone(), Arc::clone(&self.inner.root.services))
  }

  pub fn components(&self) -> ComponentRegistry {
    ComponentRegistry::new(self.clone(), Arc::clone(&self.inner.root.components))
  }

  pub fn dependency_graph(&self) -> DependencyGraphSnapshot {
    self.components().dependency_graph()
  }

  /// Subscribes to push-based runtime lifecycle observations (fiber admission, state transitions, and removal).
  ///
  /// Callbacks are always invoked outside internal runtime locks. Disposing the returned [`Disposable`]
  /// (or disposing the owning fiber) unregisters the observer in O(1).
  pub fn observe_runtime<F: Fn(&RuntimeObservation) + Send + Sync + 'static>(&self, observer: F) -> Result<Disposable, CoreError> {
    let owner = self.use_site();
    let observers = Arc::clone(&self.inner.root.observers);
    let cb: Arc<dyn Fn(&RuntimeObservation) + Send + Sync> = Arc::new(observer);
    owner.fiber().effect_in_context(
      &owner,
      move || {
        let key = observers.insert(cb);
        let obs_d = Arc::clone(&observers);
        Ok(EffectOutput::sync(move || {
          obs_d.remove(key);
          Ok(())
        }))
      },
      Some("observe_runtime"),
    )
  }

  /// Reads the current fiber's committed configuration downcast to `T`.
  #[inline]
  pub fn config<T: Any + Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.fiber().config_as::<T>()
  }

  /// Registers a typed async update hook on this context's fiber without manual downcasting or `Box::pin`.
  pub fn on_update<T, F, Fut>(&self, listener: F) -> Result<Disposable, CoreError>
  where
    T: Any + Send + Sync + 'static,
    F: Fn(Arc<T>, UpdateNext<T>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
  {
    self.fiber().on_update_typed::<T, F, Fut>(listener)
  }

  /// Registers a typed synchronous update hook on this context's fiber.
  pub fn on_update_sync<T, F>(&self, listener: F) -> Result<Disposable, CoreError>
  where
    T: Any + Send + Sync + 'static,
    F: Fn(Arc<T>) -> Result<Option<T>, CoreError> + Send + Sync + 'static,
  {
    self.fiber().on_update_typed_sync::<T, F>(listener)
  }

  pub fn events(&self) -> EventEmitter {
    EventEmitter::new(self.clone(), Arc::clone(&self.inner.root.events))
  }

  #[inline]
  pub fn ptr_eq(&self, other: &Context) -> bool {
    Arc::ptr_eq(&self.inner, &other.inner)
  }

  pub fn spawn(&self, fut: BoxFuture<'static, ()>) {
    self.inner.fiber.spawn(fut);
  }

  pub async fn tick(&self) {
    self.inner.root.runtime.tick().await;
  }

  pub async fn flush(&self) {
    self.inner.root.runtime.flush().await;
  }

  pub fn extend(&self) -> Context {
    self.map_inner(|_| {})
  }

  #[inline]
  pub fn use_site(&self) -> Context {
    self.clone()
  }

  pub fn extend_with<T: Any + Send + Sync + 'static>(&self, key: impl Into<String>, value: T) -> Context {
    self.map_inner(|i| {
      let mut m = (*i.meta).clone();
      m.insert(key.into(), Arc::new(value));
      i.meta = Arc::new(m);
    })
  }

  pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context {
    self.isolate_named(S::NAME, realm)
  }

  pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context {
    self.isolate_named_batch([(name.into(), realm)])
  }

  pub fn isolate_named_batch<I: IntoIterator<Item = (N, Option<RealmId>)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| {
      let mut m = (*i.isolate_named).clone();
      for (n, r) in it {
        m.insert(n.into(), (r.unwrap_or_default(), NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed)));
      }
      i.isolate_named = Arc::new(m);
    })
  }

  #[inline]
  fn isolate_version(&self, name: &str) -> u64 {
    if self.inner.isolate_named.is_empty() { 0 } else { self.inner.isolate_named.get(name).map_or(0, |(_, v)| *v) }
  }

  #[inline]
  pub fn realm_of(&self, name: &str) -> Option<RealmId> {
    Some(self.realm_id(name))
  }

  pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context {
    self.intercept_named(S::NAME, metadata)
  }

  pub fn intercept_named<M: Any + Send + Sync + 'static>(&self, name: impl Into<String>, metadata: M) -> Context {
    self.intercept_named_batch([(name.into(), Arc::new(metadata) as Arc<dyn Any + Send + Sync>)])
  }

  pub fn intercept_named_batch<I: IntoIterator<Item = (N, Arc<dyn Any + Send + Sync>)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| {
      let mut m = (*i.intercept).clone();
      for (n, v) in it {
        m.entry(n.into()).or_default().push(v);
      }
      i.intercept = Arc::new(m);
    })
  }

  #[inline]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
    self.inner.root.services.service_for::<S>(self)
  }

  #[inline]
  pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.root.services.get_for::<S>(self)
  }

  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.services().provide(service)
  }

  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.services().provide_named(name, value)
  }

  pub fn set_service<S: Service>(&self, service: Arc<S>) -> Result<(), AccessError> {
    self.services().set(service)
  }

  pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
    self.components().use_component(component)
  }

  pub fn use_component_with(&self, component: Component, config: Arc<dyn Any + Send + Sync>, options: FiberOptions) -> Result<Fiber, CoreError> {
    self.components().use_component_with(component, config, options)
  }

  pub fn use_plugin<P: Plugin>(&self, plugin: P, config: P::Config, options: FiberOptions) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
    admit_plugin(self, plugin, config, options)
  }

  pub fn use_plugin_default<P: Plugin>(&self, plugin: P, config: P::Config) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
    self.use_plugin(plugin, config, FiberOptions::default())
  }

  pub fn inject<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(&self, deps: impl Into<Inject>, cb: F) -> Result<Fiber, CoreError> {
    self.components().inject(deps, cb)
  }

  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    let o = self.use_site();
    o.fiber().effect_in_context(&o, setup, label)
  }

  pub fn service_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<T>, AccessError> {
    self.services().service_named::<T>(name)
  }

  pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
    self.services().get_named::<T>(name)
  }

  pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> {
    self.inner.meta.get(key).and_then(|v| Arc::clone(v).downcast::<T>().ok())
  }

  pub fn on<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError> {
    self.events().on::<E, F>(listener, options)
  }

  pub fn once<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError> {
    self.events().once::<E, F>(listener, options)
  }

  pub fn on_async<E, F, Fut>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
  where
    E: EventKey<Mode = AsyncMode>,
    F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static,
  {
    self.events().on_async::<E, F, Fut>(listener, options)
  }

  pub fn once_async<E, F, Fut>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
  where
    E: EventKey<Mode = AsyncMode>,
    F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static,
  {
    self.events().once_async::<E, F, Fut>(listener, options)
  }

  #[inline]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_sync::<E>(self.scope_ref(), payload)
  }

  #[inline]
  pub fn emit_with<E: EventKey<Mode = SyncMode>>(&self, source: &Context, payload: &E::Payload) -> Result<(), CoreError> {
    if !self.same_root(source) {
      return Err(CoreError::custom("cannot emit event with source context from a different root"));
    }
    self.inner.root.events.emit_sync::<E>(source.scope_ref(), payload).map_err(CoreError::from)
  }

  pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async::<E>(self.scope_ref(), payload).await
  }

  pub async fn emit_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.inner.root.events.emit_parallel::<E>(self.scope_ref(), payload).await
  }

  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    self.inner.root.events.bail_async::<E, R>(self.scope_ref(), payload).await
  }

  #[inline]
  pub fn has_hooks_of<E: EventKey>(&self) -> bool {
    self.inner.root.events.listener_count_of::<E>() > 0
  }

  #[inline]
  pub fn listener_count_of<E: EventKey>(&self) -> usize {
    self.inner.root.events.listener_count_of::<E>()
  }
}

// --- Services, scoped handles, and registry ---

type ValueCheckFn = fn(&(dyn Any + Send + Sync), &Context) -> bool;
type ResolvedCache = (Option<Fiber>, bool);

fn typed_check<S: Service>(value: &(dyn Any + Send + Sync), ctx: &Context) -> bool {
  value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))
}

static NEXT_IMPL_ID: AtomicU64 = AtomicU64::new(1);

pub trait Service: Any + Send + Sync + 'static {
  const NAME: &'static str;
  type Metadata: Clone + Default + Send + Sync + 'static;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.last().cloned().unwrap_or_default()
  }

  fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata {
    self.resolve_intercept_with_caller(ctx, None)
  }

  fn resolve_intercept_with_caller(&self, use_site: &Context, caller: Option<&Context>) -> Self::Metadata {
    let leading = locate(caller.unwrap_or(use_site), Self::NAME).and_then(|l| {
      let f = l.fiber?;
      (!f.has_provision_in_realm(Self::NAME, l.def_site.realm_id(Self::NAME))).then(|| f.inject_metadata::<Self::Metadata>(Self::NAME))?
    });
    self.merge_intercept(&use_site.collect_intercepts_with_leading::<Self::Metadata>(Self::NAME, leading))
  }

  fn filter(&self, service_ctx: &Context, target: &Context) -> bool {
    service_ctx.realm_of(Self::NAME) == target.realm_of(Self::NAME)
  }

  fn check(&self, _dependent_ctx: &Context) -> bool {
    true
  }
}

pub trait CallableService: Service {
  type Input;
  type Output;
  fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output;
}

pub struct Scoped<T: ?Sized> {
  service: Arc<T>,
  def_site: Option<Context>,
  use_site: Context,
  caller: Option<Context>,
}

impl<T: ?Sized> Clone for Scoped<T> {
  fn clone(&self) -> Self {
    self.extend(Arc::clone(&self.service))
  }
}

impl<T: ?Sized> Scoped<T> {
  pub fn new(service: Arc<T>, def_site: Context, use_site: Context, caller: Context) -> Self {
    let use_site = use_site.use_site();
    let def_site = def_site.def_site();
    let caller = caller.def_site();
    Self { service, def_site: (!def_site.ptr_eq(&use_site)).then_some(def_site), caller: (!caller.ptr_eq(&use_site)).then_some(caller), use_site }
  }

  #[inline]
  fn from_parts(service: Arc<T>, def_site: Option<Context>, use_site: Context, caller: Option<Context>) -> Self {
    Self { service, def_site, use_site, caller }
  }

  #[inline]
  pub fn inner(&self) -> &Arc<T> {
    &self.service
  }

  #[inline]
  pub fn into_inner(self) -> Arc<T> {
    self.service
  }

  #[inline]
  pub fn def_site(&self) -> &Context {
    self.def_site.as_ref().unwrap_or(&self.use_site)
  }

  #[inline]
  pub fn use_site(&self) -> &Context {
    &self.use_site
  }

  #[inline]
  pub fn caller(&self) -> &Context {
    self.caller.as_ref().unwrap_or(&self.use_site)
  }

  #[inline]
  pub fn shadow_ctx(&self) -> Context {
    self.def_site().clone()
  }

  pub fn extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U> {
    Scoped { service: derived, def_site: self.def_site.clone(), use_site: self.use_site.clone(), caller: self.caller.clone() }
  }
}

impl<T: Service> Scoped<T> {
  pub fn resolve_intercept(&self) -> T::Metadata {
    self.service.resolve_intercept_with_caller(&self.use_site, Some(self.caller()))
  }
}

impl<T: CallableService> Scoped<T> {
  pub fn call(&self, input: T::Input) -> T::Output {
    self.service.invoke(self, input)
  }
}

impl<T: ?Sized> Deref for Scoped<T> {
  type Target = T;

  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.service
  }
}

impl<T: ?Sized> std::fmt::Debug for Scoped<T> {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Scoped").field("service", &std::any::type_name::<T>()).field("def_site", self.def_site()).field("use_site", &self.use_site).field("caller", self.caller()).finish()
  }
}

pub struct ServiceEvent;
impl EventKey for ServiceEvent {
  const NAME: &'static str = "service";
  type Mode = SyncMode;
  type Payload = ServiceChangePayload;
  type Output = ();
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}

struct ServiceImplState {
  value: AnyArc,
  typed_key: Option<TypeId>,
}

pub struct ServiceImpl {
  id: u64,
  name: Cow<'static, str>,
  name_id: u64,
  ctx: Context,
  isolate: RealmId,
  state: ArcSwap<ServiceImplState>,
  dependents: Mutex<FastHashMap<u64, Fiber>>,
  release_waiters: Waiters,
}

impl ServiceImpl {
  fn new(name: Cow<'static, str>, name_id: u64, typed_key: Option<TypeId>, value: AnyArc, ctx: Context, isolate: RealmId) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
      name,
      name_id,
      ctx,
      isolate,
      state: ArcSwap::from_pointee(ServiceImplState { value, typed_key }),
      dependents: Mutex::new(FastHashMap::default()),
      release_waiters: Waiters::new(),
    })
  }

  fn typed_key(&self) -> Option<TypeId> {
    self.state.load().typed_key
  }

  fn to_slot(self: &Arc<Self>, value: AnyArc, check: Option<ValueCheckFn>) -> ServiceSlot {
    ServiceSlot { imp: Arc::clone(self), value, check }
  }

  fn replace_state(&self, value: AnyArc, typed_key: Option<TypeId>) -> (Option<TypeId>, AnyArc) {
    let old = self.state.swap(Arc::new(ServiceImplState { value, typed_key }));
    (old.typed_key, Arc::clone(&old.value))
  }

  fn owner_fiber_id(&self) -> u64 {
    self.ctx.fiber().id()
  }

  fn add_dependent(&self, fiber: Fiber) {
    lock(&self.dependents).entry(fiber.id()).or_insert(fiber);
  }

  fn has_dependents(&self) -> bool {
    !lock(&self.dependents).is_empty()
  }

  fn dependents_snapshot(&self) -> Vec<Fiber> {
    lock(&self.dependents).values().cloned().collect()
  }

  fn remove_dependent(&self, fiber_id: u64) -> bool {
    let (removed, empty) = {
      let mut deps = lock(&self.dependents);
      (deps.remove(&fiber_id).is_some(), deps.is_empty())
    };
    if removed && empty {
      self.release_waiters.wake_all();
    }
    removed
  }

  async fn wait_until_released(&self) {
    self.release_waiters.wait_until(|_| !self.has_dependents()).await;
  }
}

#[derive(Clone, Debug)]
pub struct Located {
  pub fiber: Option<Fiber>,
  pub def_site: Context,
  pub use_site: Context,
  pub caller: Context,
  pub optional: bool,
}

fn check_admission_on(ctx: &Context, name: &str) -> Option<(Option<Fiber>, bool)> {
  let fiber = ctx.fiber();
  if fiber.is_root() {
    return Some((None, false));
  }
  let (realm, iso_ver) = ctx.realm_and_version(name);
  if fiber.has_provision_in_realm(name, realm) {
    return Some((Some(fiber.clone()), false));
  }
  if iso_ver == fiber.ctx().isolate_version(name) {
    for key in std::iter::once(name).chain(name.split_once('.').map(|(p, _)| p)) {
      if let Some(required) = fiber.inject_requirement(key) {
        return Some((Some(fiber.clone()), !required));
      }
    }
    if let Some((f, opt)) = fiber.inherited_admission(name, iso_ver, realm) {
      return Some((Some(f), opt));
    }
    if let Some((f, opt)) = fiber.live_ancestor_admission(name, iso_ver, realm) {
      return Some((Some(f), opt));
    }
  }
  None
}

pub fn locate(ctx: &Context, name: &str) -> Option<Located> {
  let (fiber, optional) = check_admission_on(ctx, name)?;
  Some(Located { fiber, def_site: ctx.clone(), use_site: ctx.clone(), caller: ctx.clone(), optional })
}

#[derive(Clone)]
struct ServiceSlot {
  imp: Arc<ServiceImpl>,
  value: AnyArc,
  check: Option<ValueCheckFn>,
}

impl ServiceSlot {
  #[inline]
  fn allows(&self, ctx: &Context) -> bool {
    self.check.is_none_or(|c| c(self.value.as_ref(), ctx))
  }
}

#[derive(Clone, Default)]
struct ServiceSlots {
  shared_typed: FastHashMap<TypeId, ServiceSlot>,
  isolated_typed: FastHashMap<(TypeId, RealmId), ServiceSlot>,
  named: FastHashMap<(u64, RealmId), ServiceSlot>,
}

impl ServiceSlots {
  fn insert_typed(&mut self, tid: TypeId, realm: RealmId, slot: ServiceSlot) {
    if realm.is_shared() {
      self.shared_typed.insert(tid, slot);
    } else {
      self.isolated_typed.insert((tid, realm), slot);
    }
  }

  fn remove_typed_if_id(&mut self, tid: TypeId, realm: RealmId, imp_id: u64) {
    if realm.is_shared() {
      if self.shared_typed.get(&tid).is_some_and(|s| s.imp.id == imp_id) {
        self.shared_typed.remove(&tid);
      }
    } else if self.isolated_typed.get(&(tid, realm)).is_some_and(|s| s.imp.id == imp_id) {
      self.isolated_typed.remove(&(tid, realm));
    }
  }
}

struct NameInterner {
  next_id: AtomicU64,
  to_id: ArcSwap<FastHashMap<Cow<'static, str>, u64>>,
  write_lock: Mutex<()>,
}

impl NameInterner {
  fn new() -> Self {
    Self { next_id: AtomicU64::new(1), to_id: ArcSwap::from_pointee(FastHashMap::default()), write_lock: Mutex::new(()) }
  }

  #[inline]
  fn lookup(&self, name: &str) -> Option<u64> {
    self.to_id.load().get(name).copied()
  }

  fn intern(&self, name: Cow<'static, str>) -> u64 {
    if let Some(&id) = self.to_id.load().get(name.as_ref()) {
      return id;
    }
    let _g = lock(&self.write_lock);
    let cur = self.to_id.load();
    if let Some(&id) = cur.get(name.as_ref()) {
      return id;
    }
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let mut next = (**cur).clone();
    next.insert(name, id);
    self.to_id.store(Arc::new(next));
    id
  }

  fn intern_str(&self, name: &str) -> u64 {
    self.lookup(name).unwrap_or_else(|| self.intern(Cow::Owned(name.to_owned())))
  }
}

#[derive(Clone)]
struct CachedServiceEntry {
  optional: bool,
  ancestor: Option<Arc<FiberLiveness>>,
}

#[derive(Clone, Default)]
struct FiberServiceCache {
  service_epoch: u64,
  admission_epoch: u64,
  entries: FastHashMap<(TypeId, u64), CachedServiceEntry>,
}

#[inline]
fn wrap_slot<T: Any + Send + Sync + 'static>(name: &str, slot: &ServiceSlot, use_site: Context) -> Result<Scoped<T>, AccessError> {
  let service = Arc::clone(&slot.value).downcast::<T>().map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
  let def_site = (!slot.imp.ctx.ptr_eq(&use_site)).then(|| slot.imp.ctx.clone());
  Ok(Scoped::from_parts(service, def_site, use_site, None))
}

#[inline]
fn wrap_slot_typed<S: Service>(slot: &ServiceSlot, use_site: Context) -> Option<Result<Scoped<S>, AccessError>> {
  match Arc::clone(&slot.value).downcast::<S>() {
    Ok(service) => {
      if slot.check.is_some() && !service.check(&use_site) {
        return None;
      }
      let def_site = (!slot.imp.ctx.ptr_eq(&use_site)).then(|| slot.imp.ctx.clone());
      Some(Ok(Scoped::from_parts(service, def_site, use_site, None)))
    }
    Err(val) => {
      if slot.check.is_some_and(|c| !c(val.as_ref(), &use_site)) {
        return None;
      }
      Some(Err(AccessError::type_mismatch(S::NAME, std::any::type_name::<S>())))
    }
  }
}

#[inline]
fn wrap_impl<T: Any + Send + Sync + 'static>(name: &str, imp: &ServiceImpl, state: &ServiceImplState, use_site: Context) -> Result<Scoped<T>, AccessError> {
  let service = Arc::clone(&state.value).downcast::<T>().map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
  let def_site = (!imp.ctx.ptr_eq(&use_site)).then(|| imp.ctx.clone());
  Ok(Scoped::from_parts(service, def_site, use_site, None))
}

type RealmWatchers = FastHashMap<RealmId, FastHashMap<u64, Weak<FiberInner>>>;
type ContenderBucket = FastHashMap<u64, (Fiber, u64)>;

struct ServiceRegistryInner {
  interner: NameInterner,
  slots: ArcSwap<ServiceSlots>,
  slots_write: Mutex<()>,
  service_epoch: AtomicU64,
  contenders: Mutex<FastHashMap<(u64, RealmId), ContenderBucket>>,
  watchers: RwLock<FastHashMap<u64, RealmWatchers>>,
}

impl ServiceRegistryInner {
  fn new() -> Self {
    Self {
      interner: NameInterner::new(),
      slots: ArcSwap::from_pointee(ServiceSlots::default()),
      slots_write: Mutex::new(()),
      service_epoch: AtomicU64::new(1),
      contenders: Mutex::new(FastHashMap::default()),
      watchers: RwLock::new(FastHashMap::default()),
    }
  }

  #[inline]
  fn bump_epoch(&self) {
    self.service_epoch.fetch_add(1, Ordering::Release);
  }

  #[inline]
  fn lookup_name_id(&self, name: &str) -> Option<u64> {
    self.interner.lookup(name)
  }

  fn watcher_bucket_count(&self) -> usize {
    read(&self.watchers).len()
  }

  fn register_watchers(&self, fiber: &Fiber, ctx: &Context, inject: &Inject) {
    if inject.is_empty() {
      return;
    }
    let mut watchers = write(&self.watchers);
    let fid = fiber.id();
    let weak = Arc::downgrade(&fiber.inner);
    for name in inject.keys() {
      let nid = self.interner.intern_str(name);
      let realm = ctx.realm_id(name);
      watchers.entry(nid).or_default().entry(realm).or_default().insert(fid, Weak::clone(&weak));
    }
  }

  fn remove_watcher_locked(watchers: &mut FastHashMap<u64, RealmWatchers>, nid: u64, realm: RealmId, fid: u64) {
    if let Some(by_realm) = watchers.get_mut(&nid) {
      if let Some(bucket) = by_realm.get_mut(&realm) {
        bucket.remove(&fid);
        if bucket.is_empty() {
          by_realm.remove(&realm);
        }
      }
      if by_realm.is_empty() {
        watchers.remove(&nid);
      }
    }
  }

  fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
    if old_inject.is_empty() && new_inject.is_empty() {
      return;
    }
    let mut watchers = write(&self.watchers);
    let fid = fiber.id();
    for name in old_inject.keys() {
      if !new_inject.contains(name)
        && let Some(nid) = self.interner.lookup(name)
      {
        Self::remove_watcher_locked(&mut watchers, nid, ctx.realm_id(name), fid);
      }
    }
    if !new_inject.is_empty() {
      let weak = Arc::downgrade(&fiber.inner);
      for name in new_inject.keys() {
        if !old_inject.contains(name) {
          let nid = self.interner.intern_str(name);
          watchers.entry(nid).or_default().entry(ctx.realm_id(name)).or_default().insert(fid, Weak::clone(&weak));
        }
      }
    }
  }

  fn unregister_watchers(&self, fiber_id: u64, ctx: &Context, inject: &Inject) {
    if inject.is_empty() {
      return;
    }
    let mut watchers = write(&self.watchers);
    for name in inject.keys() {
      if let Some(nid) = self.interner.lookup(name) {
        Self::remove_watcher_locked(&mut watchers, nid, ctx.realm_id(name), fiber_id);
      }
    }
  }

  #[inline]
  fn find_slot_typed<'a, S: Service>(table: &'a ServiceSlots, interner: &NameInterner, realm: RealmId) -> Option<&'a ServiceSlot> {
    let primary = if realm.is_shared() { table.shared_typed.get(&TypeId::of::<S>()) } else { table.isolated_typed.get(&(TypeId::of::<S>(), realm)) };
    primary.or_else(|| {
      let nid = interner.lookup(S::NAME)?;
      table.named.get(&(nid, realm))
    })
  }

  #[inline]
  fn get_slot_typed<S: Service>(&self, realm: RealmId, check_ctx: &Context) -> Option<ServiceSlot> {
    let table = self.slots.load();
    let slot = Self::find_slot_typed::<S>(&table, &self.interner, realm)?;
    slot.allows(check_ctx).then(|| slot.clone())
  }

  #[inline]
  fn get_slot_named(&self, name: &str, realm: RealmId, check_ctx: &Context) -> Option<ServiceSlot> {
    let nid = self.interner.lookup(name)?;
    let table = self.slots.load();
    let slot = table.named.get(&(nid, realm))?;
    slot.allows(check_ctx).then(|| slot.clone())
  }

  fn resolve_impl(&self, ctx: &Context, name: &str) -> Option<Arc<ServiceImpl>> {
    let nid = self.interner.lookup(name)?;
    let table = self.slots.load();
    let slot = table.named.get(&(nid, ctx.realm_id(name)))?;
    slot.allows(ctx).then(|| Arc::clone(&slot.imp))
  }

  fn notify_service_change(&self, ctx: &Context, name: &str, name_id: u64, realm: RealmId, force_reeval: bool) {
    let mut candidates = Vec::new();
    let mut has_dead = false;
    {
      let watchers = read(&self.watchers);
      if let Some(by_realm) = watchers.get(&name_id)
        && let Some(bucket) = by_realm.get(&realm)
      {
        candidates.reserve(bucket.len());
        for weak in bucket.values() {
          if let Some(inner) = weak.upgrade() {
            candidates.push(Fiber::from_inner(inner));
          } else {
            has_dead = true;
          }
        }
      }
    }
    if has_dead {
      let mut watchers = write(&self.watchers);
      if let Some(by_realm) = watchers.get_mut(&name_id) {
        if let Some(bucket) = by_realm.get_mut(&realm) {
          bucket.retain(|_, w| w.strong_count() > 0);
          if bucket.is_empty() {
            by_realm.remove(&realm);
          }
        }
        if by_realm.is_empty() {
          watchers.remove(&name_id);
        }
      }
    }
    if !candidates.is_empty() {
      let slot = self.slots.load().named.get(&(name_id, realm)).cloned();
      for fiber in candidates {
        let available = slot.as_ref().is_some_and(|s| s.allows(&fiber.ctx()));
        fiber.on_slot_changed(name, available, force_reeval);
      }
    }
    if ctx.has_hooks_of::<ServiceEvent>() {
      let _ = ctx.events().emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm });
    }
  }

  fn unregister_impl(&self, imp: &Arc<ServiceImpl>) -> bool {
    let named_key = (imp.name_id, imp.isolate);
    let (removed, _old_table) = {
      let _g = lock(&self.slots_write);
      let cur = self.slots.load();
      if cur.named.get(&named_key).is_some_and(|s| s.imp.id == imp.id) {
        let mut next = (**cur).clone();
        next.named.remove(&named_key);
        if let Some(tid) = imp.typed_key() {
          next.remove_typed_if_id(tid, imp.isolate, imp.id);
        }
        let old_table = self.slots.swap(Arc::new(next));
        self.bump_epoch();
        (true, Some(old_table))
      } else {
        (false, None)
      }
    };
    imp.ctx.fiber().remove_provision(imp.id);
    if removed {
      self.notify_service_change(&imp.ctx, &imp.name, imp.name_id, imp.isolate, false);
      for dep in imp.dependents_snapshot() {
        dep.trigger_reevaluate();
      }
    }
    removed
  }

  fn wake_contenders_if_vacant(&self, name_id: u64, realm: RealmId) {
    let vacant = !self.slots.load().named.contains_key(&(name_id, realm));
    if vacant && let Some(contenders) = lock(&self.contenders).remove(&(name_id, realm)) {
      for (fiber, generation) in contenders.into_values() {
        fiber.wake_as_contender(generation);
      }
    }
  }

  fn resolve_non_root<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, realm: RealmId, slot: Option<ServiceSlot>) -> Result<(Scoped<T>, Option<ResolvedCache>), AccessError> {
    let (adm_fiber, optional) = check_admission_on(ctx, name).ok_or_else(|| AccessError::not_injected(name))?;
    if let Some(f) = &adm_fiber
      && !optional
      && !f.is_running_or_unloading()
    {
      return Err(AccessError::inactive_context(name));
    }
    if let Some(slot) = slot {
      let scoped = wrap_slot::<T>(name, &slot, ctx.clone())?;
      return Ok((scoped, Some((adm_fiber, optional))));
    }
    let bound = adm_fiber.as_ref().and_then(|f| f.bound_dependency(name, realm)).ok_or_else(|| AccessError::not_provided(name))?;
    let scoped = wrap_impl::<T>(name, &bound, &bound.state.load(), ctx.clone())?;
    Ok((scoped, None))
  }

  #[inline]
  fn service_for<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, AccessError> {
    let fiber = ctx.fiber();
    if fiber.is_root() {
      let realm = ctx.realm_id(S::NAME);
      let table = self.slots.load();
      let slot = Self::find_slot_typed::<S>(&table, &self.interner, realm).ok_or_else(|| AccessError::not_provided(S::NAME))?;
      return wrap_slot_typed::<S>(slot, ctx.clone()).unwrap_or_else(|| Err(AccessError::not_provided(S::NAME)));
    }

    let (realm, iso_ver) = ctx.realm_and_version(S::NAME);
    let svc_epoch = self.service_epoch.load(Ordering::Acquire);
    let adm_epoch = ctx.root_admission_epoch();
    let cache_key = (TypeId::of::<S>(), iso_ver);

    let cache = fiber.service_cache_load();
    if cache.service_epoch == svc_epoch
      && cache.admission_epoch == adm_epoch
      && let Some(entry) = cache.entries.get(&cache_key)
    {
      let active = if entry.optional {
        true
      } else if let Some(ancestor) = &entry.ancestor {
        ancestor.is_running_or_unloading()
      } else {
        fiber.is_running_or_unloading()
      };
      drop(cache);
      if active {
        let table = self.slots.load();
        if let Some(slot) = Self::find_slot_typed::<S>(&table, &self.interner, realm)
          && let Some(res) = wrap_slot_typed::<S>(slot, ctx.clone())
        {
          return res;
        }
      }
    } else {
      drop(cache);
    }

    let (scoped, cacheable) = self.resolve_non_root::<S>(ctx, S::NAME, realm, self.get_slot_typed::<S>(realm, ctx))?;
    if let Some((adm_fiber, optional)) = cacheable
      && self.service_epoch.load(Ordering::Acquire) == svc_epoch
      && ctx.root_admission_epoch() == adm_epoch
    {
      let ancestor = adm_fiber.filter(|f| f.id() != fiber.id()).map(|f| f.liveness_handle());
      fiber.store_service_cache(svc_epoch, adm_epoch, cache_key, CachedServiceEntry { optional, ancestor });
    }
    Ok(scoped)
  }

  #[inline]
  fn get_for<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
    let realm = ctx.realm_id(S::NAME);
    let table = self.slots.load();
    let slot = Self::find_slot_typed::<S>(&table, &self.interner, realm)?;
    wrap_slot_typed::<S>(slot, ctx.clone())?.ok()
  }
}

#[derive(Clone)]
pub struct ServiceRegistry {
  ctx: Context,
  inner: Arc<ServiceRegistryInner>,
}

impl ServiceRegistry {
  fn new(ctx: Context, inner: Arc<ServiceRegistryInner>) -> Self {
    Self { ctx, inner }
  }

  pub fn events(&self) -> EventEmitter {
    self.ctx.events()
  }

  #[doc(hidden)]
  pub fn interned_name_count(&self) -> usize {
    self.inner.interner.to_id.load().len()
  }

  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, listener: F) -> Result<Disposable, CoreError> {
    self.ctx.events().on::<ServiceEvent, _>(listener, EventOptions::default())
  }

  #[inline]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
    self.inner.service_for::<S>(&self.ctx)
  }

  pub fn service_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<T>, AccessError> {
    let realm = self.ctx.realm_id(name);
    if self.ctx.fiber().is_root() {
      let nid = self.inner.interner.lookup(name).ok_or_else(|| AccessError::not_provided(name))?;
      let table = self.inner.slots.load();
      let slot = table.named.get(&(nid, realm)).filter(|s| s.allows(&self.ctx)).ok_or_else(|| AccessError::not_provided(name))?;
      return wrap_slot::<T>(name, slot, self.ctx.clone());
    }
    let slot = self.inner.get_slot_named(name, realm, &self.ctx);
    self.inner.resolve_non_root::<T>(&self.ctx, name, realm, slot).map(|(s, _)| s)
  }

  #[inline]
  pub fn get<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.get_for::<S>(&self.ctx)
  }

  pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
    let realm = self.ctx.realm_id(name);
    let nid = self.inner.interner.lookup(name)?;
    let table = self.inner.slots.load();
    let slot = table.named.get(&(nid, realm))?;
    slot.allows(&self.ctx).then(|| wrap_slot::<T>(name, slot, self.ctx.clone()).ok())?
  }

  pub fn set<S: Service>(&self, value: Arc<S>) -> Result<(), AccessError> {
    let name = S::NAME;
    let tid = TypeId::of::<S>();
    let realm = self.ctx.realm_id(name);
    let name_id = self.inner.interner.lookup(name).ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
    let val: AnyArc = value;
    let check: Option<ValueCheckFn> = Some(typed_check::<S>);
    let (_old_val, _old_table) = {
      let _g = lock(&self.inner.slots_write);
      let cur = self.inner.slots.load();
      let named_key = (name_id, realm);
      let ex = cur.named.get(&named_key).ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
      if ex.imp.owner_fiber_id() != self.ctx.fiber().id() {
        return Err(AccessError::cannot_set_in_multiple_fibers(name));
      }
      let imp = Arc::clone(&ex.imp);
      let (old_tid, old_val) = imp.replace_state(Arc::clone(&val), Some(tid));
      let updated = imp.to_slot(val, check);
      let mut next = (**cur).clone();
      next.named.insert(named_key, updated.clone());
      if let Some(old_tid) = old_tid
        && old_tid != tid
      {
        next.remove_typed_if_id(old_tid, realm, imp.id);
      }
      next.insert_typed(tid, realm, updated);
      let old_table = self.inner.slots.swap(Arc::new(next));
      self.inner.bump_epoch();
      (old_val, old_table)
    };
    self.inner.notify_service_change(&self.ctx, name, name_id, realm, true);
    Ok(())
  }

  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_inner(Cow::Borrowed(S::NAME), Some(TypeId::of::<S>()), service, Some(typed_check::<S>))
  }

  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_inner(Cow::Owned(name.into()), None, value, None)
  }

  pub fn notify(&self, names: &[&str]) {
    if !names.is_empty() {
      self.inner.bump_epoch();
    }
    for &n in names {
      if let Some(nid) = self.inner.interner.lookup(n) {
        self.inner.notify_service_change(&self.ctx, n, nid, self.ctx.realm_id(n), true);
      }
    }
  }

  fn provide_inner(&self, name: Cow<'static, str>, typed_key: Option<TypeId>, value: AnyArc, check: Option<ValueCheckFn>) -> Result<Disposable, CoreError> {
    let owner = self.ctx.clone();
    let realm = owner.realm_id(&name);
    let name_id = self.inner.interner.intern(name.clone());
    if !owner.fiber().is_root() {
      owner.root().components().validate_provide(&owner, &name)?;
    }
    let imp = ServiceImpl::new(name.clone(), name_id, typed_key, Arc::clone(&value), owner.clone(), realm);
    let slot = imp.to_slot(value, check);
    let inner = Arc::clone(&self.inner);
    let owner_e = owner.clone();
    let label = name.clone();
    owner.fiber().effect_in_context(
      &owner,
      move || {
        {
          let _g = lock(&inner.slots_write);
          let cur = inner.slots.load();
          let named_key = (name_id, realm);
          if let Some(ex) = cur.named.get(&named_key) {
            if ex.imp.owner_fiber_id() != owner_e.fiber().id() && !owner_e.fiber().is_root() {
              let fiber = owner_e.fiber().clone();
              let fid = fiber.id();
              let generation = owner_e.generation();
              lock(&inner.contenders).entry((name_id, realm)).or_default().insert(fid, (fiber, generation));
            }
            return Err(AccessError::already_registered(name.as_ref(), &ex.imp.ctx.fiber().name()).into());
          }
          let mut next = (**cur).clone();
          next.named.insert(named_key, slot.clone());
          if let Some(tid) = typed_key {
            next.insert_typed(tid, realm, slot);
          }
          inner.slots.store(Arc::new(next));
          inner.bump_epoch();
        }
        owner_e.fiber().add_provision(Arc::clone(&imp));
        inner.notify_service_change(&owner_e, &name, name_id, realm, false);
        let inner_d = Arc::clone(&inner);
        let imp_d = Arc::clone(&imp);
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            if inner_d.unregister_impl(&imp_d) && imp_d.has_dependents() {
              imp_d.wait_until_released().await;
            }
            inner_d.wake_contenders_if_vacant(imp_d.name_id, imp_d.isolate);
            Ok(())
          })
        }))
      },
      Some(label.as_ref()),
    )
  }
}

// --- Components, dependency graph, and registry ---

static NEXT_COMPONENT_ID: AtomicU64 = AtomicU64::new(1);

macro_rules! sync_event_key {
    ($($name:ident => $str_name:literal, $payload:ty);+ $(;)?) => {
        $(
            pub struct $name;
            impl EventKey for $name {
                const NAME: &'static str = $str_name;
                type Mode = SyncMode;
                type Payload = $payload;
                type Output = ();
            }
        )+
    };
}

#[derive(Clone)]
pub struct FiberErrorReport {
  pub fiber: Fiber,
  pub error: CoreError,
}

sync_event_key! {
    ReplaceEvent => "replace", Fiber;
    ErrorEvent => "error", FiberErrorReport;
}

#[derive(Clone)]
struct InjectEntry {
  required: bool,
  metadata: Option<Arc<dyn Any + Send + Sync>>,
}

#[derive(Clone, Default)]
pub struct Inject {
  entries: FastHashMap<String, InjectEntry>,
}

impl Inject {
  pub fn empty() -> Self {
    Self::default()
  }

  pub fn from_names<I: IntoIterator<Item = S>, S: Into<String>>(names: I) -> Self {
    Self { entries: names.into_iter().map(|n| (n.into(), InjectEntry { required: true, metadata: None })).collect() }
  }

  fn insert(mut self, name: String, required: bool, metadata: Option<Arc<dyn Any + Send + Sync>>) -> Self {
    self.entries.insert(name, InjectEntry { required, metadata });
    self
  }

  pub fn require<S: Service>(self) -> Self {
    self.insert(S::NAME.to_owned(), true, None)
  }

  pub fn with<S: Service>(self, metadata: S::Metadata) -> Self {
    self.insert(S::NAME.to_owned(), true, Some(Arc::new(metadata)))
  }

  pub fn with_name(self, name: impl Into<String>) -> Self {
    self.insert(name.into(), true, None)
  }

  pub fn with_named_meta<M: Any + Send + Sync + 'static>(self, name: impl Into<String>, metadata: M) -> Self {
    self.insert(name.into(), true, Some(Arc::new(metadata)))
  }

  pub fn optional<S: Service>(self) -> Self {
    self.insert(S::NAME.to_owned(), false, None)
  }

  pub fn optional_name(self, name: impl Into<String>) -> Self {
    self.insert(name.into(), false, None)
  }

  pub fn contains(&self, name: &str) -> bool {
    self.entries.contains_key(name)
  }

  fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  fn has_required(&self) -> bool {
    self.entries.values().any(|e| e.required)
  }

  fn keys(&self) -> impl Iterator<Item = &str> {
    self.entries.keys().map(String::as_str)
  }

  fn requirement(&self, name: &str) -> Option<bool> {
    self.entries.get(name).map(|e| e.required)
  }

  fn is_optional(&self, name: &str) -> bool {
    self.entries.get(name).is_some_and(|e| !e.required)
  }

  fn sorted_keys(&self, filter: impl Fn(&InjectEntry) -> bool) -> Vec<String> {
    let mut v: Vec<_> = self.entries.iter().filter(|(_, e)| filter(e)).map(|(k, _)| k.clone()).collect();
    v.sort();
    v
  }

  pub fn names(&self) -> Vec<String> {
    self.sorted_keys(|_| true)
  }

  fn required_names(&self) -> Vec<String> {
    self.sorted_keys(|e| e.required)
  }

  fn optional_names(&self) -> Vec<String> {
    self.sorted_keys(|e| !e.required)
  }

  fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
    self.entries.get(name)?.metadata.as_ref()?.downcast_ref::<M>().cloned()
  }
}

macro_rules! impl_inject_from {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl From<$ty> for Inject {
                fn from(n: $ty) -> Self {
                    Self::from_names(n)
                }
            }
        )+
    };
}
impl_inject_from!(Vec<String>, Vec<&str>);

impl<const N: usize> From<[&str; N]> for Inject {
  fn from(n: [&str; N]) -> Self {
    Self::from_names(n)
  }
}

impl From<&[&str]> for Inject {
  fn from(n: &[&str]) -> Self {
    Self::from_names(n.iter().copied())
  }
}

type ExecutorFn = Arc<dyn Fn(Context, Arc<dyn Any + Send + Sync>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync>;
struct OverrideSpec<'a> {
  name: String,
  ctx: Context,
  inject: &'a Inject,
  provide: Vec<(String, RealmId)>,
}

#[derive(Default)]
struct ProviderIndex {
  by_service: FastHashMap<String, FastHashMap<u64, u32>>,
  fibers: FastHashMap<u64, Weak<FiberInner>>,
}

impl ProviderIndex {
  fn add_provider(&mut self, fiber: &Fiber, service: &str) {
    let fid = fiber.id();
    let bucket = self.by_service.entry(service.to_owned()).or_default();
    *bucket.entry(fid).or_insert(0) += 1;
    self.fibers.entry(fid).or_insert_with(|| Arc::downgrade(&fiber.inner));
  }

  fn remove_provider(&mut self, fiber_id: u64, service: &str) {
    if let Some(bucket) = self.by_service.get_mut(service) {
      if let Some(count) = bucket.get_mut(&fiber_id) {
        *count -= 1;
        if *count == 0 {
          bucket.remove(&fiber_id);
        }
      }
      if bucket.is_empty() {
        self.by_service.remove(service);
      }
    }
  }

  fn unregister_fiber(&mut self, fiber_id: u64, declared_provides: &[String]) {
    for svc in declared_provides {
      self.remove_provider(fiber_id, svc);
    }
    self.fibers.remove(&fiber_id);
  }
}

fn downcast_cfg<C: Any + Send + Sync + 'static>(name: &str, cfg: Arc<dyn Any + Send + Sync>) -> Result<Arc<C>, CoreError> {
  cfg.downcast::<C>().map_err(|_| CoreError::custom(format!("component `{name}` config type mismatch, expected `{}`", std::any::type_name::<C>())))
}

fn declared_provisions(ctx: &Context, provide: &[String]) -> Vec<(String, RealmId)> {
  provide.iter().map(|n| (n.clone(), ctx.realm_id(n))).collect()
}

fn fiber_provisions(f: &Fiber) -> Vec<(String, RealmId)> {
  let mut provs = f.live_provisions();
  if let Some(rt) = f.runtime() {
    provs.extend(declared_provisions(&f.ctx(), rt.provide()));
  }
  provs
}

#[allow(clippy::too_many_arguments)]
fn cycle_dfs_indexed(
  registry: &ComponentRegistryInner, cur_id: u64, start_id: u64, overrides: &FastHashMap<u64, OverrideSpec<'_>>, overlay_providers: &FastHashMap<String, Vec<u64>>,
  live_fibers: &mut FastHashMap<u64, Fiber>, path: &mut Vec<u64>, visited: &mut HashSet<u64>,
) -> Option<Vec<String>> {
  let (ctx, req_deps) = if let Some(ov) = overrides.get(&cur_id) {
    (ov.ctx.clone(), ov.inject.required_names())
  } else {
    let f = live_fibers.get(&cur_id)?;
    (f.ctx(), f.required_inject_names())
  };
  for dep in req_deps {
    let realm = ctx.realm_id(&dep);
    let mut next_ids: Vec<u64> = Vec::new();
    if let Some(ov_ids) = overlay_providers.get(&dep) {
      for &oid in ov_ids {
        if overrides[&oid].provide.iter().any(|(p, r)| p == &dep && *r == realm) {
          next_ids.push(oid);
        }
      }
    }
    for fiber in registry.indexed_providers_for(&dep, overrides) {
      if fiber.provides_in_realm(&dep, realm) {
        let fid = fiber.id();
        live_fibers.entry(fid).or_insert(fiber);
        next_ids.push(fid);
      }
    }
    if next_ids.len() > 1 {
      next_ids.sort_unstable();
      next_ids.dedup();
    }
    for next_id in next_ids {
      if next_id == start_id {
        return Some(path.iter().copied().chain([start_id]).map(|fid| overrides.get(&fid).map(|o| o.name.clone()).unwrap_or_else(|| live_fibers[&fid].name())).collect());
      }
      if visited.insert(next_id) {
        path.push(next_id);
        if let Some(c) = cycle_dfs_indexed(registry, next_id, start_id, overrides, overlay_providers, live_fibers, path, visited) {
          return Some(c);
        }
        path.pop();
      }
    }
  }
  None
}

type UnwrapPayloadFn = fn(&AnyArc) -> Option<AnyArc>;

#[derive(Clone, Copy, Debug)]
struct ConfigContract {
  contract_id: TypeId,
  payload_type: TypeId,
  expected_name: &'static str,
  unwrap_payload: UnwrapPayloadFn,
}

#[derive(Clone)]
pub struct Component {
  id: u64,
  name: Option<String>,
  inject: Inject,
  provide: Vec<String>,
  executor: ExecutorFn,
  config_contract: Option<ConfigContract>,
}

impl Component {
  pub fn from_executor(executor: ExecutorFn) -> Self {
    Self { id: NEXT_COMPONENT_ID.fetch_add(1, Ordering::Relaxed), name: None, inject: Inject::empty(), provide: Vec::new(), executor, config_contract: None }
  }

  pub fn new<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, _| {
      let f = Arc::clone(&f);
      Box::pin(async move { f(ctx) })
    }))
  }

  pub fn with_config<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, cfg| {
      let f = Arc::clone(&f);
      Box::pin(async move {
        let c = downcast_cfg::<C>(&ctx.fiber().name(), cfg)?;
        f(ctx, c)
      })
    }))
  }

  pub fn with_config_async<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync + 'static>(f: F) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, cfg| {
      let f = Arc::clone(&f);
      Box::pin(async move {
        let c = downcast_cfg::<C>(&ctx.fiber().name(), cfg)?;
        f(ctx, c).await
      })
    }))
  }

  pub fn id(&self) -> u64 {
    self.id
  }

  pub fn name(&self) -> Option<&str> {
    self.name.as_deref()
  }

  pub fn inject_deps(&self) -> &Inject {
    &self.inject
  }

  pub fn with_name(mut self, name: impl Into<String>) -> Self {
    self.name = Some(name.into());
    self
  }

  pub fn with_inject(mut self, inject: impl Into<Inject>) -> Self {
    self.inject = inject.into();
    self
  }

  pub fn with_provide<I: IntoIterator<Item = S>, S: Into<String>>(mut self, provide: I) -> Self {
    self.provide = provide.into_iter().map(Into::into).collect();
    self
  }

  fn with_config_contract(mut self, contract: ConfigContract) -> Self {
    self.config_contract = Some(contract);
    self
  }
}

struct ComponentFibers {
  chain: Chain<Fiber>,
  by_id: FastHashMap<u64, Key>,
}

impl ComponentFibers {
  fn new() -> Self {
    Self { chain: Chain::new(), by_id: FastHashMap::default() }
  }
}

pub struct ComponentRuntime {
  id: u64,
  name: Option<String>,
  provide: Vec<String>,
  executor: ExecutorFn,
  config_contract: Option<ConfigContract>,
  fibers: RwLock<ComponentFibers>,
}

impl ComponentRuntime {
  fn from_component(c: &Component) -> Arc<Self> {
    Arc::new(Self { id: c.id, name: c.name.clone(), provide: c.provide.clone(), executor: Arc::clone(&c.executor), config_contract: c.config_contract, fibers: RwLock::new(ComponentFibers::new()) })
  }

  pub fn contract_id(&self) -> Option<TypeId> {
    self.config_contract.map(|c| c.contract_id)
  }

  fn validate_and_unwrap_config(&self, fiber_name: &str, config: Arc<dyn Any + Send + Sync>) -> Result<Arc<dyn Any + Send + Sync>, CoreError> {
    if let Some(contract) = self.config_contract {
      if config.as_ref().type_id() != contract.payload_type {
        return Err(CoreError::custom(format!("component `{fiber_name}` config type mismatch, expected `{}`", contract.expected_name)));
      }
      return (contract.unwrap_payload)(&config).ok_or_else(|| CoreError::custom(format!("component `{fiber_name}` config type mismatch, expected `{}`", contract.expected_name)));
    }
    Ok(config)
  }

  fn id(&self) -> u64 {
    self.id
  }

  fn name(&self) -> Option<&str> {
    self.name.as_deref()
  }

  fn provide(&self) -> &[String] {
    &self.provide
  }

  pub fn fibers(&self) -> Vec<Fiber> {
    read(&self.fibers).chain.iter().map(|(_, f)| f.clone()).collect()
  }

  fn is_empty_fibers(&self) -> bool {
    read(&self.fibers).chain.is_empty()
  }

  fn executor(&self) -> ExecutorFn {
    Arc::clone(&self.executor)
  }

  fn add_fiber(&self, fiber: Fiber) {
    let fs = &mut *write(&self.fibers);
    if let std::collections::hash_map::Entry::Vacant(slot) = fs.by_id.entry(fiber.id()) {
      let key = fs.chain.push_back(fiber);
      slot.insert(key);
    }
  }

  fn remove_fiber(&self, fiber_id: u64) {
    let fs = &mut *write(&self.fibers);
    if let Some(key) = fs.by_id.remove(&fiber_id) {
      fs.chain.remove(key);
    }
  }
}

const DISPOSED_RETENTION_CAP: usize = 256;

struct ComponentRegistryInner {
  runtimes: RwLock<FastHashMap<u64, Arc<ComponentRuntime>>>,
  aliases: RwLock<FastHashMap<u64, Component>>,
  disposed_nodes: RwLock<VecDeque<DependencyGraphNode>>,
  providers: RwLock<ProviderIndex>,
  events: Arc<EventBus>,
}

impl ComponentRegistryInner {
  fn new() -> Self {
    Self {
      runtimes: RwLock::new(FastHashMap::default()),
      aliases: RwLock::new(FastHashMap::default()),
      disposed_nodes: RwLock::new(VecDeque::new()),
      providers: RwLock::new(ProviderIndex::default()),
      events: Arc::new(EventBus::new()),
    }
  }

  fn register_declared_providers(&self, fiber: &Fiber, provides: &[String]) {
    if provides.is_empty() {
      return;
    }
    let mut idx = write(&self.providers);
    for svc in provides {
      idx.add_provider(fiber, svc);
    }
  }

  fn add_live_provider(&self, fiber: &Fiber, service: &str) {
    write(&self.providers).add_provider(fiber, service);
  }

  fn remove_live_provider(&self, fiber_id: u64, service: &str) {
    write(&self.providers).remove_provider(fiber_id, service);
  }

  fn remove_live_providers<'a>(&self, fiber_id: u64, services: impl IntoIterator<Item = &'a str>) {
    let mut idx = write(&self.providers);
    for svc in services {
      idx.remove_provider(fiber_id, svc);
    }
  }

  fn replace_declared_providers(&self, fiber: &Fiber, old_provides: &[String], new_provides: &[String]) {
    if old_provides == new_provides {
      return;
    }
    let mut idx = write(&self.providers);
    let fid = fiber.id();
    for svc in old_provides {
      idx.remove_provider(fid, svc);
    }
    for svc in new_provides {
      idx.add_provider(fiber, svc);
    }
  }

  fn indexed_providers_for(&self, service: &str, overrides: &FastHashMap<u64, OverrideSpec<'_>>) -> Vec<Fiber> {
    let idx = read(&self.providers);
    let Some(bucket) = idx.by_service.get(service) else {
      return Vec::new();
    };
    let mut out = Vec::with_capacity(bucket.len());
    for &fid in bucket.keys() {
      if overrides.contains_key(&fid) {
        continue;
      }
      if let Some(weak) = idx.fibers.get(&fid)
        && let Some(inner) = weak.upgrade()
      {
        out.push(Fiber::from_inner(inner));
      }
    }
    out
  }

  fn events_for(&self, ctx: &Context) -> EventEmitter {
    EventEmitter::new(ctx.clone(), Arc::clone(&self.events))
  }

  fn runtimes_snapshot(&self) -> Vec<Arc<ComponentRuntime>> {
    read(&self.runtimes).values().cloned().collect()
  }

  fn get_or_insert_runtime(&self, c: &Component) -> Arc<ComponentRuntime> {
    Arc::clone(write(&self.runtimes).entry(c.id).or_insert_with(|| ComponentRuntime::from_component(c)))
  }

  fn record_disposed(&self, fiber_id: u64, name: String, declared_provides: Vec<String>, rt_id: Option<u64>) {
    if let Some(id) = rt_id {
      let mut rts = write(&self.runtimes);
      if rts.get(&id).is_some_and(|r| r.is_empty_fibers()) {
        rts.remove(&id);
      }
    }
    write(&self.providers).unregister_fiber(fiber_id, &declared_provides);
    let mut disp = write(&self.disposed_nodes);
    disp.push_back(DependencyGraphNode { fiber_id, name, state: FiberState::Disposed, realms: Vec::new(), declared_provides, live_provides: Vec::new() });
    while disp.len() > DISPOSED_RETENTION_CAP {
      disp.pop_front();
    }
  }

  fn resolve_alias(&self, mut c: Component) -> Component {
    let aliases = read(&self.aliases);
    for _ in 0..32 {
      match aliases.get(&c.id) {
        Some(next) => c = next.clone(),
        None => break,
      }
    }
    c
  }

  fn all_fibers(&self) -> Vec<Fiber> {
    let mut out: Vec<Fiber> = self.runtimes_snapshot().into_iter().flat_map(|r| r.fibers()).collect();
    out.sort_by_key(Fiber::id);
    out
  }

  fn detect_cycle_for(&self, id: u64, name: &str, ctx: &Context, inject: &Inject, provide: &[(String, RealmId)]) -> Result<(), FiberError> {
    if !inject.has_required() || provide.is_empty() {
      return Ok(());
    }
    let mut overlay_providers: FastHashMap<String, Vec<u64>> = FastHashMap::default();
    for (svc, _) in provide {
      let ids = overlay_providers.entry(svc.clone()).or_default();
      if !ids.contains(&id) {
        ids.push(id);
      }
    }
    let mut overrides: FastHashMap<u64, OverrideSpec<'_>> = FastHashMap::default();
    overrides.insert(id, OverrideSpec { name: name.to_owned(), ctx: ctx.clone(), inject, provide: provide.to_vec() });
    let mut live_fibers = FastHashMap::default();
    let mut path = vec![id];
    let mut visited = HashSet::from([id]);
    if let Some(cycle) = cycle_dfs_indexed(self, id, id, &overrides, &overlay_providers, &mut live_fibers, &mut path, &mut visited) {
      Err(FiberError::circular_dependency(Some(name.to_owned()), cycle))
    } else {
      Ok(())
    }
  }

  fn snapshot_graph(&self, root_fiber: &Fiber) -> DependencyGraphSnapshot {
    let mut fibers = vec![root_fiber.clone()];
    fibers.extend(self.all_fibers().into_iter().filter(|f| f.state() != FiberState::Disposed));
    let mut providers: FastHashMap<String, FastHashMap<RealmId, u64>> = FastHashMap::default();
    for f in &fibers {
      for (svc, realm) in f.live_provisions() {
        providers.entry(svc).or_default().insert(realm, f.id());
      }
    }
    let mut nodes = Vec::with_capacity(fibers.len());
    let mut edges = Vec::new();
    for f in &fibers {
      let ctx = f.ctx();
      let live = f.live_provisions();
      let mut realms: BTreeSet<RealmId> = live.iter().map(|(_, r)| *r).collect();
      let inject = f.inject();
      for dep in inject.names() {
        let realm_id = ctx.realm_id(&dep);
        realms.insert(realm_id);
        let to_fiber_id = providers.get(dep.as_str()).and_then(|by_realm| by_realm.get(&realm_id)).copied();
        edges.push(DependencyGraphEdge { from_fiber_id: f.id(), to_fiber_id, optional: inject.is_optional(&dep), service: dep, realm_id, resolved: to_fiber_id.is_some() });
      }
      nodes.push(DependencyGraphNode {
        fiber_id: f.id(),
        name: f.name(),
        state: f.state(),
        realms: realms.into_iter().collect(),
        declared_provides: f.runtime().map(|r| r.provide().to_vec()).unwrap_or_default(),
        live_provides: live.into_iter().map(|(n, _)| n).collect(),
      });
    }
    nodes.extend(read(&self.disposed_nodes).iter().cloned());
    nodes.sort_by_key(|n| n.fiber_id);
    DependencyGraphSnapshot { nodes, edges }
  }
}

#[derive(Clone)]
pub struct ComponentRegistry {
  ctx: Context,
  inner: Arc<ComponentRegistryInner>,
}

macro_rules! component_event_hook {
    ($($method:ident => $ev:ty, $payload:ty);+ $(;)?) => {
        $(
            pub fn $method<F: Fn(&$payload) -> Result<(), CoreError> + Send + Sync + 'static>(
                &self,
                listener: F,
            ) -> Result<Disposable, CoreError> {
                self.events().on::<$ev, _>(listener, EventOptions::default())
            }
        )+
    };
}

impl ComponentRegistry {
  component_event_hook! {
      on_replace => ReplaceEvent, Fiber;
      on_error => ErrorEvent, FiberErrorReport;
  }

  fn new(ctx: Context, inner: Arc<ComponentRegistryInner>) -> Self {
    Self { ctx, inner }
  }

  pub fn events(&self) -> EventEmitter {
    self.inner.events_for(&self.ctx)
  }

  pub fn get(&self, c: &Component) -> Option<Arc<ComponentRuntime>> {
    read(&self.inner.runtimes).get(&c.id).cloned()
  }

  pub fn has(&self, c: &Component) -> bool {
    read(&self.inner.runtimes).contains_key(&c.id)
  }

  pub fn len(&self) -> usize {
    read(&self.inner.runtimes).len()
  }

  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  #[doc(hidden)]
  pub fn subscriber_bucket_count(&self) -> usize {
    self.ctx.root_state_arc().services.watcher_bucket_count()
  }

  #[doc(hidden)]
  pub fn provider_bucket_count(&self) -> usize {
    read(&self.inner.providers).by_service.len()
  }

  pub fn dependency_graph(&self) -> DependencyGraphSnapshot {
    self.inner.snapshot_graph(self.ctx.root().fiber())
  }

  pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
    self.use_component_with(component, Arc::new(()), FiberOptions::default())
  }

  pub fn use_plugin<P: Plugin>(&self, plugin: P, config: P::Config, options: FiberOptions) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
    admit_plugin(&self.ctx, plugin, config, options)
  }

  pub fn use_plugin_default<P: Plugin>(&self, plugin: P, config: P::Config) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
    self.use_plugin(plugin, config, FiberOptions::default())
  }

  pub fn inject<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError> {
    self.use_component(Component::new(callback).with_inject(deps))
  }

  pub fn replace(&self, old: &Component, new_comp: Component) -> Vec<Fiber> {
    self.try_replace(old, new_comp).unwrap_or_default()
  }

  pub fn try_replace(&self, old: &Component, new_comp: Component) -> Result<Vec<Fiber>, CoreError> {
    self.try_replace_batch([(old.clone(), new_comp)])
  }

  fn validate_provide(&self, owner: &Context, name: &str) -> Result<(), CoreError> {
    let fiber = owner.fiber();
    if let Some(rt) = fiber.runtime() {
      let decl = rt.provide();
      if !decl.is_empty() && !decl.iter().any(|p| p == name) {
        return Err(CoreError::custom(format!("component `{}` attempted to provide undeclared service `{name}`", fiber.name())));
      }
    }
    if !fiber.has_required_inject() {
      return Ok(());
    }
    let mut provs = fiber_provisions(fiber);
    provs.push((name.to_owned(), owner.realm_id(name)));
    self.inner.detect_cycle_for(fiber.id(), &fiber.name(), &fiber.ctx(), &fiber.inject(), &provs)?;
    Ok(())
  }

  pub fn use_component_with(&self, component: Component, config: Arc<dyn Any + Send + Sync>, options: FiberOptions) -> Result<Fiber, CoreError> {
    let component = self.inner.resolve_alias(component);
    let owner = self.ctx.use_site();
    owner.fiber().assert_running_generation(owner.generation())?;
    if component.inject.has_required() && !component.provide.is_empty() {
      let name = component.name.clone().unwrap_or_else(|| format!("component#{}", component.id));
      let provs = declared_provisions(&owner, &component.provide);
      self.inner.detect_cycle_for(0, &name, &owner, &component.inject, &provs)?;
    }
    let runtime = self.inner.get_or_insert_runtime(&component);
    let fiber = Fiber::new_child(owner.clone(), runtime.clone(), config, component.inject, options);
    runtime.add_fiber(fiber.clone());
    let f_disp = fiber.clone();
    let parent_disp = match owner.fiber().effect_in_context(
      &owner,
      move || {
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            f_disp.mark_disposed_and_cleanup().await;
            Ok(())
          })
        }))
      },
      Some("fiber"),
    ) {
      Ok(d) => d,
      Err(e) => {
        runtime.remove_fiber(fiber.id());
        return Err(e);
      }
    };
    fiber.set_parent_disposer(parent_disp);
    self.inner.register_declared_providers(&fiber, runtime.provide());
    fiber.init_dep_watchers();
    let root = owner.root_state_arc();
    if root.observers.has_observers() {
      root.observers.emit(RuntimeObservation::FiberAdmitted { fiber_id: fiber.id(), parent_id: owner.fiber().id(), name: fiber.name() });
    }
    fiber.trigger_reevaluate();
    Ok(fiber)
  }

  pub fn try_replace_batch<I: IntoIterator<Item = (Component, Component)>>(&self, replacements: I) -> Result<Vec<Fiber>, CoreError> {
    let pairs: Vec<(Component, Component)> = replacements.into_iter().collect();
    let by_old_id: FastHashMap<u64, &Component> = pairs.iter().map(|(o, n)| (o.id, n)).collect();
    let mut overrides: FastHashMap<u64, OverrideSpec<'_>> = FastHashMap::default();
    let mut overlay_providers: FastHashMap<String, Vec<u64>> = FastHashMap::default();
    let mut replaced_ids: Vec<u64> = Vec::new();
    for (&old_id, &new_c) in &by_old_id {
      let Some(old_rt) = read(&self.inner.runtimes).get(&old_id).cloned() else {
        continue;
      };
      let inherit_live = new_c.provide.is_empty() && old_rt.provide().is_empty();
      for f in old_rt.fibers() {
        let fid = f.id();
        let fctx = f.ctx();
        let provide = if inherit_live { f.live_provisions() } else { declared_provisions(&fctx, &new_c.provide) };
        for (svc, _) in &provide {
          let ids = overlay_providers.entry(svc.clone()).or_default();
          if !ids.contains(&fid) {
            ids.push(fid);
          }
        }
        overrides.insert(fid, OverrideSpec { name: new_c.name.clone().unwrap_or_else(|| f.name()), ctx: fctx, inject: &new_c.inject, provide });
        replaced_ids.push(fid);
      }
    }
    replaced_ids.sort_unstable();
    for start_id in replaced_ids {
      let spec = &overrides[&start_id];
      if !spec.inject.has_required() || spec.provide.is_empty() {
        continue;
      }
      let mut live_fibers = FastHashMap::default();
      let mut path = vec![start_id];
      let mut visited = HashSet::from([start_id]);
      if let Some(cycle) = cycle_dfs_indexed(&self.inner, start_id, start_id, &overrides, &overlay_providers, &mut live_fibers, &mut path, &mut visited) {
        return Err(FiberError::circular_dependency(Some(spec.name.clone()), cycle).into());
      }
    }
    let mut updated = Vec::new();
    for (old, new_comp) in pairs {
      write(&self.inner.aliases).insert(old.id, new_comp.clone());
      let Some(old_rt) = self.get(&old) else {
        continue;
      };
      let new_rt = self.inner.get_or_insert_runtime(&new_comp);
      for fiber in old_rt.fibers() {
        fiber.replace_runtime(Arc::clone(&new_rt), new_comp.inject.clone());
        updated.push(fiber);
      }
    }
    Ok(updated)
  }
}

// --- Lifecycle fibers ---

static NEXT_FIBER_ID: AtomicU64 = AtomicU64::new(1);

pub struct FiberUpdateEvent;
impl EventKey for FiberUpdateEvent {
  const NAME: &'static str = "update";
  type Mode = AsyncCascadeMode;
  type Payload = AnyArc;
  type Output = ();
}

#[derive(Clone, Default)]
pub struct FiberOptions {
  pub apply_timeout: Option<Duration>,
  pub dispose_timeout: Option<Duration>,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FiberState {
  #[default]
  Pending = 0,
  Loading = 1,
  Active = 2,
  Failed = 3,
  Disposed = 4,
  Unloading = 5,
  Updating = 6,
}

impl FiberState {
  #[inline]
  fn from_u8(v: u8) -> Self {
    match v {
      0 => Self::Pending,
      1 => Self::Loading,
      2 => Self::Active,
      3 => Self::Failed,
      4 => Self::Disposed,
      5 => Self::Unloading,
      _ => Self::Updating,
    }
  }
}

/// Push-based runtime lifecycle observation delivered to [`Context::observe_runtime`] subscribers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeObservation {
  FiberAdmitted { fiber_id: u64, parent_id: u64, name: String },
  FiberStateChanged { fiber_id: u64, name: String, previous: FiberState, current: FiberState },
  FiberRemoved { fiber_id: u64, name: String },
}

/// Typed continuation passed to [`PluginFiber::on_update`] and [`Context::on_update`] hooks.
pub struct UpdateNext<T: Send + Sync + 'static> {
  cell: Option<Arc<Mutex<AnyArc>>>,
  next: Arc<dyn Fn() -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>,
  _marker: PhantomData<fn(T)>,
}

impl<T: Send + Sync + 'static> UpdateNext<T> {
  /// Commits `input` as the active update payload and invokes the next hook (or default restart).
  pub async fn call(&self, input: T) -> Result<(), CoreError> {
    self.call_arc(Arc::new(input)).await
  }

  /// Commits `input` as the active update payload and invokes the next hook (or default restart).
  pub async fn call_arc(&self, input: Arc<T>) -> Result<(), CoreError> {
    self.commit_arc(input);
    (self.next)().await
  }

  /// Invokes the next hook (or default restart) with the unmodified current input.
  pub async fn pass(&self) -> Result<(), CoreError> {
    (self.next)().await
  }

  /// Updates the payload to be committed if this hook handles the update in-place without calling `next`.
  pub fn commit(&self, input: T) {
    self.commit_arc(Arc::new(input));
  }

  /// Updates the payload to be committed if this hook handles the update in-place without calling `next`.
  pub fn commit_arc(&self, input: Arc<T>) {
    if let Some(cell) = &self.cell {
      *lock(cell) = input;
    }
  }
}

#[derive(Clone)]
struct InheritedAdmission {
  fiber: Weak<FiberInner>,
  iso_ver: u64,
  from_provision: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FiberSnapshot {
  Pending { missing: Vec<String> },
  Loading,
  Active,
  Failed { reason: String },
  Disposed,
  Unloading,
  Updating,
}

impl FiberSnapshot {
  pub fn state(&self) -> FiberState {
    match self {
      Self::Pending { .. } => FiberState::Pending,
      Self::Loading => FiberState::Loading,
      Self::Active => FiberState::Active,
      Self::Failed { .. } => FiberState::Failed,
      Self::Disposed => FiberState::Disposed,
      Self::Unloading => FiberState::Unloading,
      Self::Updating => FiberState::Updating,
    }
  }
}

type UpdateReply = Arc<Mutex<(Option<Result<(), CoreError>>, Option<Waker>)>>;

struct PendingUpdate {
  config: AnyArc,
  reply: Option<UpdateReply>,
}

impl Drop for PendingUpdate {
  fn drop(&mut self) {
    if let Some(reply) = self.reply.take() {
      send_update_reply(reply, Err(FiberError::new(FiberErrorCode::Disposed).into()));
    }
  }
}

fn send_update_reply(reply: UpdateReply, res: Result<(), CoreError>) {
  let waker = {
    let mut g = lock(&reply);
    g.0 = Some(res);
    g.1.take()
  };
  if let Some(w) = waker {
    w.wake();
  }
}

/// 6-variant driver state machine modeled on `rusts/20.html`.
enum Step {
  Check,
  Start,
  Stop,
  Consider,
  Rest,
  End,
}

#[derive(Default)]
struct FiberData {
  state: FiberState,
  generation: u64,
  requested: u64,
  observed: u64,
  disposed: bool,
  driver_active: bool,
  driver_spawned: bool,
  live: bool,
  needs_restart: bool,
  needs_reeval: bool,
  dep_seq: u64,
  retry_on_failure_gen: Option<u64>,
  missing: usize,
  dep_states: FastHashMap<String, bool>,
  config: Option<AnyArc>,
  inject: Inject,
  runtime: Option<Arc<ComponentRuntime>>,
  parent: Option<Context>,
  parent_disposer: Option<Disposable>,
  ctx: Option<Context>,
  signal: Option<AbortSignal>,
  tasks_cancel: Option<AbortSignal>,
  failure: Option<CoreError>,
  disposables: Chain<Arc<EffectEntry>>,
  provisions: FastHashMap<u64, Arc<ServiceImpl>>,
  inherited_admissions: Option<Arc<FastHashMap<String, InheritedAdmission>>>,
  dependencies: FastHashMap<u64, Arc<ServiceImpl>>,
  optional_ids: Vec<(String, Option<u64>)>,
  pending_update: Option<PendingUpdate>,
}

impl FiberData {
  fn new(
    state: FiberState, generation: u64, config: AnyArc, inject: Inject, runtime: Option<Arc<ComponentRuntime>>, parent: Option<Context>,
    inherited_admissions: Option<Arc<FastHashMap<String, InheritedAdmission>>>,
  ) -> Self {
    Self { state, generation, config: Some(config), inject, runtime, parent, inherited_admissions, ..Self::default() }
  }

  fn is_running(&self) -> bool {
    !self.disposed && matches!(self.state, FiberState::Loading | FiberState::Active | FiberState::Updating)
  }
}

struct FiberLiveness {
  bits: AtomicU8,
}

impl FiberLiveness {
  const DISPOSED_BIT: u8 = 0x80;
  const STATE_MASK: u8 = 0x7f;

  fn new(state: FiberState) -> Self {
    Self { bits: AtomicU8::new(state as u8) }
  }

  #[inline]
  fn state(&self) -> FiberState {
    FiberState::from_u8(self.bits.load(Ordering::Acquire) & Self::STATE_MASK)
  }

  #[inline]
  fn set_state(&self, state: FiberState) {
    let mut cur = self.bits.load(Ordering::Relaxed);
    loop {
      let next = (cur & Self::DISPOSED_BIT) | (state as u8);
      match self.bits.compare_exchange_weak(cur, next, Ordering::Release, Ordering::Relaxed) {
        Ok(_) => break,
        Err(actual) => cur = actual,
      }
    }
  }

  #[inline]
  fn mark_disposed(&self) {
    self.bits.fetch_or(Self::DISPOSED_BIT, Ordering::Release);
  }

  #[inline]
  fn is_running_or_unloading(&self) -> bool {
    let raw = self.bits.load(Ordering::Acquire);
    let state = FiberState::from_u8(raw & Self::STATE_MASK);
    let disposed = (raw & Self::DISPOSED_BIT) != 0;
    (!disposed && matches!(state, FiberState::Loading | FiberState::Active | FiberState::Updating)) || state == FiberState::Unloading
  }
}

struct FiberInner {
  id: u64,
  is_root: bool,
  inherited_epoch: u64,
  root: Arc<RootState>,
  options: FiberOptions,
  events: OnceLock<Arc<EventBus>>,
  tasks: TaskTracker,
  liveness: Arc<FiberLiveness>,
  wake: Waiters,
  settle_waiters: Waiters,
  active_update: Mutex<Option<Arc<Mutex<AnyArc>>>>,
  service_cache: ArcSwap<FiberServiceCache>,
  service_cache_write: Mutex<()>,
  data: RwLock<FiberData>,
}

impl FiberInner {
  fn remove_disposable(&self, key: Key, id: u64) {
    let mut d = write(&self.data);
    if d.disposables.get(key).is_some_and(|e| e.id == id) {
      d.disposables.remove(key);
    }
  }
}

#[derive(Clone)]
pub struct Fiber {
  inner: Arc<FiberInner>,
}

impl std::fmt::Debug for Fiber {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Fiber").field("id", &self.id()).field("name", &self.name()).field("state", &self.state()).finish()
  }
}

impl PartialEq for Fiber {
  fn eq(&self, other: &Self) -> bool {
    self.inner.id == other.inner.id
  }
}

impl Eq for Fiber {}

impl Fiber {
  fn build(id: u64, is_root: bool, inherited_epoch: u64, root: Arc<RootState>, options: FiberOptions, data: FiberData) -> Self {
    let state = data.state;
    Self {
      inner: Arc::new(FiberInner {
        id,
        is_root,
        inherited_epoch,
        root,
        options,
        events: OnceLock::new(),
        tasks: TaskTracker::new(),
        liveness: Arc::new(FiberLiveness::new(state)),
        wake: Waiters::new(),
        settle_waiters: Waiters::new(),
        active_update: Mutex::new(None),
        service_cache: ArcSwap::from_pointee(FiberServiceCache::default()),
        service_cache_write: Mutex::new(()),
        data: RwLock::new(data),
      }),
    }
  }

  #[inline]
  fn liveness_handle(&self) -> Arc<FiberLiveness> {
    Arc::clone(&self.inner.liveness)
  }

  #[inline]
  fn service_cache_load(&self) -> arc_swap::Guard<Arc<FiberServiceCache>> {
    self.inner.service_cache.load()
  }

  fn store_service_cache(&self, service_epoch: u64, admission_epoch: u64, key: (TypeId, u64), entry: CachedServiceEntry) {
    let _g = lock(&self.inner.service_cache_write);
    let cur = self.inner.service_cache.load();
    let mut next = if cur.service_epoch == service_epoch && cur.admission_epoch == admission_epoch {
      (**cur).clone()
    } else {
      FiberServiceCache { service_epoch, admission_epoch, entries: FastHashMap::default() }
    };
    next.entries.insert(key, entry);
    self.inner.service_cache.store(Arc::new(next));
  }

  fn invalidate_service_cache(&self) {
    if !self.inner.service_cache.load().entries.is_empty() {
      let _g = lock(&self.inner.service_cache_write);
      self.inner.service_cache.store(Arc::new(FiberServiceCache::default()));
    }
  }

  fn new_root(root: Arc<RootState>) -> Self {
    Self::build(0, true, 0, root, FiberOptions::default(), FiberData::new(FiberState::Active, 1, Arc::new(()), Inject::empty(), None, None, None))
  }

  fn build_inherited_admissions(parent: &Context) -> Option<Arc<FastHashMap<String, InheritedAdmission>>> {
    let pf = parent.fiber();
    let pf_ctx = pf.ctx();
    let p_weak = Arc::downgrade(&pf.inner);
    let pd = read(&pf.inner.data);
    if !pf.is_root() && pd.inject.is_empty() && pd.provisions.is_empty() {
      return pd.inherited_admissions.clone();
    }
    if pf.is_root() && pd.provisions.is_empty() {
      return None;
    }
    let mut map = if pf.is_root() { FastHashMap::default() } else { pd.inherited_admissions.as_ref().map(|m| (**m).clone()).unwrap_or_default() };
    if !pf.is_root() {
      for name in pd.inject.keys() {
        let iso_ver = parent.isolate_version(name);
        if iso_ver == pf_ctx.isolate_version(name) && pd.inject.requirement(name).is_some() {
          map.insert(name.to_owned(), InheritedAdmission { fiber: Weak::clone(&p_weak), iso_ver, from_provision: false });
        }
      }
    }
    for imp in pd.provisions.values() {
      if imp.isolate == parent.realm_id(&imp.name) {
        map.insert(imp.name.as_ref().to_owned(), InheritedAdmission { fiber: Weak::clone(&p_weak), iso_ver: parent.isolate_version(&imp.name), from_provision: true });
      }
    }
    (!map.is_empty()).then(|| Arc::new(map))
  }

  fn new_child(parent: Context, runtime: Arc<ComponentRuntime>, config: AnyArc, inject: Inject, options: FiberOptions) -> Self {
    let root = parent.root_state_arc();
    let inherited_epoch = root.admission_epoch.load(Ordering::Acquire);
    let inherited = Self::build_inherited_admissions(&parent);
    let f = Self::build(
      NEXT_FIBER_ID.fetch_add(1, Ordering::Relaxed),
      false,
      inherited_epoch,
      root,
      options,
      FiberData::new(FiberState::Pending, 0, config, inject, Some(runtime), Some(parent.clone()), inherited),
    );
    write(&f.inner.data).ctx = Some(parent.child_for_fiber(f.clone(), 0));
    f
  }

  #[inline]
  pub fn id(&self) -> u64 {
    self.inner.id
  }

  #[inline]
  pub fn is_root(&self) -> bool {
    self.inner.is_root
  }

  pub fn name(&self) -> String {
    if self.inner.is_root { "root".to_owned() } else { read(&self.inner.data).runtime.as_ref().and_then(|r| r.name().map(str::to_owned)).unwrap_or_else(|| format!("fiber#{}", self.inner.id)) }
  }

  pub fn parent(&self) -> Option<Context> {
    read(&self.inner.data).parent.clone()
  }

  fn runtime(&self) -> Option<Arc<ComponentRuntime>> {
    read(&self.inner.data).runtime.clone()
  }

  pub fn config(&self) -> AnyArc {
    read(&self.inner.data).config.clone().unwrap_or_else(|| Arc::new(()))
  }

  /// Reads the fiber's committed configuration downcast to `T`, or `None` if the type does not match (or after disposal).
  pub fn config_as<T: Any + Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.config().downcast::<T>().ok()
  }

  fn from_inner(inner: Arc<FiberInner>) -> Self {
    Self { inner }
  }

  pub fn inject(&self) -> Inject {
    read(&self.inner.data).inject.clone()
  }

  fn inject_requirement(&self, name: &str) -> Option<bool> {
    read(&self.inner.data).inject.requirement(name)
  }

  fn has_required_inject(&self) -> bool {
    read(&self.inner.data).inject.has_required()
  }

  fn required_inject_names(&self) -> Vec<String> {
    read(&self.inner.data).inject.required_names()
  }

  fn provides_in_realm(&self, name: &str, realm: RealmId) -> bool {
    let name_id = self.inner.root.services.lookup_name_id(name);
    let ctx = {
      let d = read(&self.inner.data);
      if let Some(nid) = name_id
        && d.provisions.values().any(|p| p.name_id == nid && p.isolate == realm)
      {
        return true;
      }
      if !d.runtime.as_ref().is_some_and(|rt| rt.provide().iter().any(|p| p == name)) {
        return false;
      }
      d.ctx.clone()
    };
    ctx.unwrap_or_else(|| self.ctx()).realm_id(name) == realm
  }

  #[inline]
  pub fn state(&self) -> FiberState {
    self.inner.liveness.state()
  }

  pub fn generation(&self) -> u64 {
    read(&self.inner.data).generation
  }

  #[inline]
  fn is_running_or_unloading(&self) -> bool {
    self.inner.liveness.is_running_or_unloading()
  }

  fn live_ancestor_admission(&self, name: &str, iso_ver: u64, realm: RealmId) -> Option<(Fiber, bool)> {
    if self.inner.root.admission_epoch.load(Ordering::Acquire) == self.inner.inherited_epoch {
      return None;
    }
    let mut cur_parent = self.parent();
    while let Some(parent_ctx) = cur_parent {
      if parent_ctx.isolate_version(name) != iso_ver {
        break;
      }
      let pf = parent_ctx.fiber();
      if pf.has_provision_in_realm(name, realm) {
        return Some((pf.clone(), false));
      }
      if pf.is_root() {
        break;
      }
      if pf.ctx().isolate_version(name) == iso_ver {
        for key in std::iter::once(name).chain(name.split_once('.').map(|(p, _)| p)) {
          if let Some(required) = pf.inject_requirement(key) {
            return Some((pf.clone(), !required));
          }
        }
      }
      cur_parent = pf.parent();
    }
    None
  }

  fn inherited_admission(&self, name: &str, iso_ver: u64, realm: RealmId) -> Option<(Fiber, bool)> {
    let inherited = read(&self.inner.data).inherited_admissions.clone()?;
    for key in std::iter::once(name).chain(name.split_once('.').map(|(p, _)| p)) {
      if let Some(entry) = inherited.get(key)
        && entry.iso_ver == iso_ver
        && (!entry.from_provision || key == name)
        && let Some(inner) = entry.fiber.upgrade()
      {
        let f = Fiber::from_inner(inner);
        if entry.from_provision {
          if f.has_provision_in_realm(name, realm) {
            return Some((f, false));
          }
        } else if let Some(required) = f.inject_requirement(key) {
          return Some((f, !required));
        }
      }
    }
    None
  }

  pub fn is_ready(&self) -> bool {
    self.state() == FiberState::Active
  }

  pub fn ctx(&self) -> Context {
    let d = read(&self.inner.data);
    if let Some(c) = &d.ctx {
      c.clone()
    } else if let Some(p) = &d.parent {
      p.child_for_fiber(self.clone(), d.generation)
    } else {
      Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone())
    }
  }

  pub fn events(&self) -> EventEmitter {
    EventEmitter::new(self.ctx(), Arc::clone(self.inner.events.get_or_init(|| Arc::new(EventBus::new()))))
  }

  fn transition_state_locked(&self, d: &mut FiberData, new_state: FiberState) -> Option<FiberState> {
    let prev = d.state;
    if prev == new_state {
      return None;
    }
    d.state = new_state;
    self.inner.liveness.set_state(new_state);
    Some(prev)
  }

  fn emit_state_change(&self, prev: Option<FiberState>, current: FiberState) {
    if let Some(previous) = prev
      && self.inner.root.observers.has_observers()
    {
      self.inner.root.observers.emit(RuntimeObservation::FiberStateChanged { fiber_id: self.id(), name: self.name(), previous, current });
    }
  }

  fn set_state(&self, new_state: FiberState) {
    let prev = self.transition_state_locked(&mut write(&self.inner.data), new_state);
    self.emit_state_change(prev, new_state);
  }

  fn poke_locked(&self, d: &mut FiberData) -> bool {
    d.requested += 1;
    let mut spawn = false;
    if !d.driver_active {
      d.driver_active = true;
      self.inner.root.runtime.begin_work();
    }
    if !d.driver_spawned {
      d.driver_spawned = true;
      spawn = true;
    }
    spawn
  }

  fn notify_driver(&self, spawn: bool) {
    if spawn {
      let f = self.clone();
      self.inner.root.runtime.spawn_driver(Box::pin(async move { f.drive().await }));
    }
    self.inner.wake.wake_all();
  }

  fn is_ancestor_of(&self, mut cur: Fiber) -> bool {
    loop {
      if cur.id() == self.id() {
        return true;
      }
      let Some(p) = cur.parent() else {
        return false;
      };
      let pf = p.fiber().clone();
      if pf.id() == cur.id() {
        return false;
      }
      cur = pf;
    }
  }

  fn is_in_apply_subtree(&self) -> bool {
    self.inner.root.active_apply.contains_descendant_of(self)
  }

  fn init_dep_watchers(&self) {
    let inject = {
      let d = read(&self.inner.data);
      if d.inject.is_empty() {
        if d.dep_states.is_empty() && d.missing == 0 {
          return;
        }
        drop(d);
        let mut d = write(&self.inner.data);
        if d.inject.is_empty() {
          d.dep_states.clear();
          d.missing = 0;
          return;
        }
        d.inject.clone()
      } else {
        d.inject.clone()
      }
    };
    let base = self.ctx();
    {
      let reqs = inject.required_names();
      let mut d = write(&self.inner.data);
      d.dep_states.clear();
      d.dep_states.reserve(reqs.len());
      for dep in reqs {
        d.dep_states.insert(dep, false);
      }
      d.missing = d.dep_states.len();
    }
    self.inner.root.services.register_watchers(self, &base, &inject);
    self.recompute_dep_states(&base, &inject);
  }

  fn recompute_dep_states(&self, base: &Context, inject: &Inject) {
    let reqs = inject.required_names();
    loop {
      let seq = {
        let d = read(&self.inner.data);
        if d.disposed {
          return;
        }
        d.dep_seq
      };
      let mut dep_states = FastHashMap::default();
      dep_states.reserve(reqs.len());
      let mut missing = 0usize;
      for dep in &reqs {
        let met = self.inner.root.services.resolve_impl(base, dep).is_some();
        if !met {
          missing += 1;
        }
        dep_states.insert(dep.clone(), met);
      }
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      if d.dep_seq == seq {
        d.dep_states = dep_states;
        d.missing = missing;
        return;
      }
    }
  }

  fn on_slot_changed(&self, name: &str, available: bool, force_reeval: bool) {
    if self.inner.is_root {
      return;
    }
    let wake = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.dep_seq = d.dep_seq.wrapping_add(1);
      let mut should_poke = false;
      if let Some(met) = d.dep_states.get_mut(name) {
        if *met != available {
          *met = available;
          if available {
            d.missing = d.missing.saturating_sub(1);
          } else {
            d.missing += 1;
          }
          if d.live || d.missing == 0 {
            d.needs_reeval = true;
            should_poke = true;
          }
        } else if (force_reeval || d.live) && d.missing == 0 {
          d.needs_reeval = true;
          should_poke = true;
        }
      } else {
        // Optional dependency changed.
        d.needs_reeval = true;
        should_poke = true;
      }
      should_poke.then(|| self.poke_locked(&mut d))
    };
    if let Some(spawn) = wake {
      self.notify_driver(spawn);
    }
  }

  pub async fn settle(&self) -> FiberSnapshot {
    self.inner.root.runtime.drain_deferred();
    let target = {
      let d = read(&self.inner.data);
      if !d.driver_active && !d.needs_restart && !d.needs_reeval && d.pending_update.is_none() && (!d.disposed || d.state == FiberState::Disposed) {
        return self.snapshot();
      }
      d.requested
    };
    self
      .inner
      .settle_waiters
      .wait_until(|cx| {
        self.inner.root.runtime.poll_deferred(cx);
        let d = read(&self.inner.data);
        (d.observed >= target && !d.driver_active) || d.state == FiberState::Disposed
      })
      .await;
    self.snapshot()
  }

  async fn wait_disposed(&self) {
    self.inner.root.runtime.drain_deferred();
    self
      .inner
      .settle_waiters
      .wait_until(|cx| {
        self.inner.root.runtime.poll_deferred(cx);
        self.state() == FiberState::Disposed
      })
      .await;
  }

  pub fn signal(&self) -> AbortSignal {
    let mut d = write(&self.inner.data);
    if !d.is_running() { AbortSignal::already_aborted() } else { d.signal.get_or_insert_with(AbortSignal::new).clone() }
  }

  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.effect_in_context(&self.ctx(), setup, label)
  }

  pub fn leak(&self, disposable: &Disposable) {
    disposable.entry.detach_from_owner();
  }

  pub fn on_update<F: Fn(AnyArc, Arc<dyn Fn() -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync + 'static>(
    &self, l: F,
  ) -> Result<Disposable, CoreError> {
    let inner = Arc::clone(&self.inner);
    self.events().on_cascade_async::<FiberUpdateEvent, _>(
      move |p, next| {
        let current = lock(&inner.active_update).as_ref().map(|c| Arc::clone(&*lock(c))).unwrap_or_else(|| Arc::clone(&*p));
        l(current, next)
      },
      EventOptions::default(),
    )
  }

  /// Registers a typed async update hook without requiring manual downcasting or `Box::pin`.
  pub fn on_update_typed<T, F, Fut>(&self, listener: F) -> Result<Disposable, CoreError>
  where
    T: Any + Send + Sync + 'static,
    F: Fn(Arc<T>, UpdateNext<T>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
  {
    let inner = Arc::clone(&self.inner);
    let listener = Arc::new(listener);
    self.events().on_cascade_async::<FiberUpdateEvent, _>(
      move |p, next| {
        let cell = lock(&inner.active_update).clone();
        let raw = cell.as_ref().map(|c| Arc::clone(&*lock(c))).unwrap_or_else(|| Arc::clone(&*p));
        let listener = Arc::clone(&listener);
        Box::pin(async move {
          let typed = raw.downcast::<T>().map_err(|_| CoreError::custom(format!("update hook type mismatch: expected `{}`", std::any::type_name::<T>())))?;
          let update_next = UpdateNext { cell, next, _marker: PhantomData };
          listener(typed, update_next).await
        })
      },
      EventOptions::default(),
    )
  }

  /// Registers a typed synchronous update hook.
  ///
  /// Returning `Ok(Some(transformed))` forwards `transformed` downstream (to subsequent hooks or restart);
  /// returning `Ok(None)` handles the update in-place without restarting.
  pub fn on_update_typed_sync<T, F>(&self, listener: F) -> Result<Disposable, CoreError>
  where
    T: Any + Send + Sync + 'static,
    F: Fn(Arc<T>) -> Result<Option<T>, CoreError> + Send + Sync + 'static,
  {
    let listener = Arc::new(listener);
    self.on_update_typed::<T, _, _>(move |input, next| {
      let listener = Arc::clone(&listener);
      async move {
        if let Some(transformed) = listener(input)? {
          next.call(transformed).await?;
        }
        Ok(())
      }
    })
  }

  fn live_provisions(&self) -> Vec<(String, RealmId)> {
    read(&self.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.isolate)).collect()
  }

  fn bound_dependency(&self, name: &str, realm: RealmId) -> Option<Arc<ServiceImpl>> {
    read(&self.inner.data).dependencies.values().find(|d| d.name.as_ref() == name && d.isolate == realm).cloned()
  }

  fn set_parent_disposer(&self, d: Disposable) {
    write(&self.inner.data).parent_disposer = Some(d);
  }

  fn inject_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
    read(&self.inner.data).inject.get_metadata::<M>(name)
  }

  fn add_provision(&self, imp: Arc<ServiceImpl>) {
    let added_name = {
      let mut d = write(&self.inner.data);
      let name = imp.name.clone();
      d.provisions.insert(imp.id, imp).is_none().then_some(name)
    };
    if let Some(name) = added_name {
      self.inner.root.admission_epoch.fetch_add(1, Ordering::Release);
      if !self.is_root() {
        self.inner.root.components.add_live_provider(self, &name);
      }
    }
  }

  fn remove_provision(&self, id: u64) {
    let removed_name = write(&self.inner.data).provisions.remove(&id).map(|imp| imp.name.clone());
    if let Some(name) = removed_name {
      self.inner.root.admission_epoch.fetch_add(1, Ordering::Release);
      if !self.is_root() {
        self.inner.root.components.remove_live_provider(self.id(), &name);
      }
    }
  }

  fn has_provision_in_realm(&self, name: &str, realm: RealmId) -> bool {
    let Some(nid) = self.inner.root.services.lookup_name_id(name) else {
      return false;
    };
    read(&self.inner.data).provisions.values().any(|p| p.name_id == nid && p.isolate == realm)
  }

  fn missing_required(&self) -> Vec<String> {
    let base = self.ctx();
    let reqs = read(&self.inner.data).inject.required_names();
    let mut m: Vec<String> = reqs.into_iter().filter(|d| self.inner.root.services.resolve_impl(&base, d).is_none()).collect();
    m.sort();
    m
  }

  fn timeout_err(&self, phase: &str, d: Duration) -> CoreError {
    FiberError::timeout_with_details(Some(self.name()), phase, u64::try_from(d.as_millis()).unwrap_or(u64::MAX), None).into()
  }

  fn resolved_timeout(&self, is_apply: bool) -> Option<Duration> {
    let cfg = read(&self.inner.root.timeouts);
    if is_apply { self.inner.options.apply_timeout.or(cfg.apply_timeout) } else { self.inner.options.dispose_timeout.or(cfg.dispose_timeout) }
  }

  fn annotate_err(&self, err: CoreError) -> CoreError {
    match err.kind() {
      CoreErrorKind::Custom(m) if !m.contains(" (at ") => CoreError::custom(format!("{m} (at {})", self.name())),
      _ => err,
    }
  }

  fn assert_running_generation(&self, generation: u64) -> Result<(), FiberError> {
    let d = read(&self.inner.data);
    if d.disposed {
      Err(FiberError::new(FiberErrorCode::Disposed))
    } else if !d.is_running() {
      Err(FiberError::new(FiberErrorCode::NotRunning))
    } else if !self.is_root() && d.generation != generation {
      Err(FiberError::stale_context(d.generation, generation))
    } else {
      Ok(())
    }
  }

  pub fn snapshot(&self) -> FiberSnapshot {
    let (state, reason) = {
      let d = read(&self.inner.data);
      (d.state, d.failure.as_ref().map(ToString::to_string))
    };
    match state {
      FiberState::Pending => FiberSnapshot::Pending { missing: self.missing_required() },
      FiberState::Loading => FiberSnapshot::Loading,
      FiberState::Active => FiberSnapshot::Active,
      FiberState::Failed => FiberSnapshot::Failed { reason: reason.unwrap_or_else(|| "fiber failed".to_owned()) },
      FiberState::Disposed => FiberSnapshot::Disposed,
      FiberState::Unloading => FiberSnapshot::Unloading,
      FiberState::Updating => FiberSnapshot::Updating,
    }
  }

  fn report_error(&self, err: CoreError) {
    let err = self.annotate_err(err);
    let emitter = self.inner.root.components.events_for(&self.ctx());
    if emitter.has_hooks(ErrorEvent::NAME) {
      if let Err(le) = emitter.emit::<ErrorEvent>(&FiberErrorReport { fiber: self.clone(), error: err.clone() }) {
        eprintln!("[cordis] error in {} (fiber #{}): {err} (on_error listener failed: {le})", self.name(), self.id());
      }
    } else {
      eprintln!("[cordis] error in {} (fiber #{}): {err}", self.name(), self.id());
    }
  }

  fn trigger_reevaluate(&self) {
    if self.inner.is_root {
      return;
    }
    let spawn = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.needs_reeval = true;
      self.poke_locked(&mut d)
    };
    self.notify_driver(spawn);
  }

  fn replace_runtime(&self, runtime: Arc<ComponentRuntime>, inject: Inject) {
    let base = self.ctx();
    let (disposed, old_rt, old_inject) = {
      let mut d = write(&self.inner.data);
      let disposed = d.disposed;
      let old_rt = d.runtime.replace(Arc::clone(&runtime));
      let old_inject = std::mem::replace(&mut d.inject, inject);
      (disposed, old_rt, old_inject)
    };
    if let Some(ref old) = old_rt
      && old.id() != runtime.id()
    {
      old.remove_fiber(self.id());
      if !disposed {
        runtime.add_fiber(self.clone());
      }
    }
    if !self.is_root() && !disposed {
      self.inner.root.admission_epoch.fetch_add(1, Ordering::Release);
      let old_provides = old_rt.as_ref().map(|r| r.provide()).unwrap_or(&[]);
      self.inner.root.components.replace_declared_providers(self, old_provides, runtime.provide());
      let new_inject = self.inject();
      self.inner.root.services.update_watchers(self, &base, &old_inject, &new_inject);
      self.recompute_dep_states(&base, &new_inject);
    }
    let _ = self.inner.root.components.events_for(&base).emit::<ReplaceEvent>(self);
    let _ = self.restart();
  }

  fn attach_disposable_locked(&self, d: &mut FiberData, gen_id: u64, entry: &Arc<EffectEntry>) -> bool {
    if d.is_running() && (self.is_root() || d.generation == gen_id) {
      let key = d.disposables.push_back(Arc::clone(entry));
      entry.set_owner_key(key);
      true
    } else {
      false
    }
  }

  pub(crate) fn effect_in_context<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, ctx: &Context, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.assert_running_generation(ctx.generation())?;
    let output = catch_sync(label.unwrap_or("effect"), setup)?;
    let entry = EffectEntry::from_output(output, label, Some(Arc::downgrade(&self.inner)));
    let stale_gen = {
      let mut d = write(&self.inner.data);
      if self.attach_disposable_locked(&mut d, ctx.generation(), &entry) { None } else { Some(d.generation) }
    };
    if let Some(cur) = stale_gen {
      if entry.has_async_disposer() {
        let fiber = self.clone();
        self.inner.root.runtime.spawn(Box::pin(async move {
          if let Err(e) = entry.dispose_async().await {
            fiber.report_error(e);
          }
        }));
      } else if let Err(e) = entry.dispose_sync_only() {
        self.report_error(e);
      }
      return Err(FiberError::stale_context(cur, ctx.generation()).into());
    }
    Ok(Disposable { entry })
  }

  pub fn dispose(&self) -> BoxFuture<'static, Result<(), CoreError>> {
    let fiber = self.clone();
    Box::pin(async move {
      if fiber.is_root() {
        fiber.restart()?;
        fiber.settle().await;
        return Ok(());
      }
      let pd = write(&fiber.inner.data).parent_disposer.take();
      if let Some(d) = pd {
        d.dispose().await?;
      } else {
        fiber.mark_disposed_and_cleanup().await;
      }
      if !fiber.is_in_apply_subtree() {
        fiber.wait_disposed().await;
      }
      Ok(())
    })
  }

  pub fn restart(&self) -> Result<(), FiberError> {
    let spawn = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return Err(FiberError::new(FiberErrorCode::Disposed));
      }
      d.failure = None;
      d.needs_restart = true;
      d.needs_reeval = true;
      self.poke_locked(&mut d)
    };
    self.notify_driver(spawn);
    Ok(())
  }

  fn wake_as_contender(&self, generation: u64) {
    let spawn = {
      let mut d = write(&self.inner.data);
      if d.disposed || d.generation != generation {
        return;
      }
      match d.state {
        FiberState::Failed => {
          d.failure = None;
          d.retry_on_failure_gen = None;
          d.needs_restart = true;
          d.needs_reeval = true;
          Some(self.poke_locked(&mut d))
        }
        FiberState::Loading => {
          d.retry_on_failure_gen = Some(generation);
          None
        }
        _ => None,
      }
    };
    if let Some(spawn) = spawn {
      self.notify_driver(spawn);
    }
  }

  pub fn update(&self, config: AnyArc) -> BoxFuture<'static, Result<(), CoreError>> {
    let reply: UpdateReply = Arc::new(Mutex::new((None, None)));
    let rx = Arc::clone(&reply);

    let (spawn, superseded) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return Box::pin(async { Err(FiberError::new(FiberErrorCode::Disposed).into()) });
      }
      let config = if let Some(rt) = &d.runtime {
        let fiber_name = rt.name().map(str::to_owned).unwrap_or_else(|| format!("fiber#{}", self.inner.id));
        match rt.validate_and_unwrap_config(&fiber_name, config) {
          Ok(unwrapped) => unwrapped,
          Err(err) => return Box::pin(async move { Err(err) }),
        }
      } else {
        config
      };
      let superseded = d.pending_update.replace(PendingUpdate { config, reply: Some(reply) });
      (self.poke_locked(&mut d), superseded)
    };
    if let Some(mut prev) = superseded
      && let Some(prev_reply) = prev.reply.take()
    {
      send_update_reply(prev_reply, Err(CoreError::custom("update superseded before it was accepted")));
    }
    self.notify_driver(spawn);

    let root = Arc::clone(&self.inner.root);
    Box::pin(async move {
      root.runtime.drain_deferred();
      futures_util::future::poll_fn(move |cx| {
        root.runtime.poll_deferred(cx);
        let mut g = lock(&rx);
        if let Some(res) = g.0.take() {
          Poll::Ready(res)
        } else {
          g.1 = Some(cx.waker().clone());
          Poll::Pending
        }
      })
      .await
    })
  }

  fn spawn(&self, fut: BoxFuture<'static, ()>) {
    if self.is_root() {
      self.inner.root.runtime.spawn(fut);
      return;
    }
    let cancel = {
      let mut d = write(&self.inner.data);
      if d.disposed || d.state == FiberState::Disposed {
        return;
      }
      self.inner.tasks.enter();
      d.tasks_cancel.get_or_insert_with(AbortSignal::new).clone()
    };
    let fiber = self.clone();
    self.inner.root.runtime.spawn(Box::pin(async move {
      let _g = DropGuard::new(move || fiber.inner.tasks.exit());
      let _ = futures_util::future::select(fut, cancel.aborted()).await;
    }));
  }

  pub fn task<T: Send + 'static, Fut: Future<Output = T> + Send + 'static>(&self, fut: Fut) -> Result<BoxFuture<'static, T>, FiberError> {
    {
      let d = read(&self.inner.data);
      if d.state == FiberState::Disposed {
        return Err(FiberError::new(FiberErrorCode::Disposed));
      }
      if !d.is_running() {
        return Err(FiberError::new(FiberErrorCode::NotRunning));
      }
      self.inner.tasks.enter();
    }
    let fiber = self.clone();
    Ok(Box::pin(async move {
      let _g = DropGuard::new(move || fiber.inner.tasks.exit());
      fut.await
    }))
  }

  fn record_failure(&self, err: CoreError) {
    let err = self.annotate_err(err);
    let (retry_spawn, prev_state) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      if d.retry_on_failure_gen.take() == Some(d.generation) {
        d.failure = None;
        d.needs_restart = true;
        d.needs_reeval = true;
        (Some(self.poke_locked(&mut d)), None)
      } else {
        d.failure = Some(err.clone());
        (None, self.transition_state_locked(&mut d, FiberState::Failed))
      }
    };
    self.emit_state_change(prev_state, FiberState::Failed);
    if let Some(spawn) = retry_spawn {
      self.notify_driver(spawn);
      return;
    }
    self.report_error(err);
  }

  fn complete_disposed(&self) {
    let name = self.name();
    let base = self.ctx();
    let declared = self.runtime().map(|r| r.provide().to_vec()).unwrap_or_default();
    let (prev_state, rt_id, old_inject, pending_update) = {
      let mut d = write(&self.inner.data);
      let prev_state = self.transition_state_locked(&mut d, FiberState::Disposed);
      d.live = false;
      d.needs_reeval = false;
      d.needs_restart = false;
      d.retry_on_failure_gen = None;
      d.observed = d.requested;
      let pending_update = d.pending_update.take();
      let (rt_id, old_inject) = if !self.is_root() {
        d.config = None;
        d.ctx = None;
        d.failure = None;
        d.dep_states.clear();
        d.missing = 0;
        d.inherited_admissions = None;
        let old_inject = std::mem::take(&mut d.inject);
        let rt_id = d.runtime.take().map(|r| {
          r.remove_fiber(self.id());
          r.id()
        });
        (rt_id, Some(old_inject))
      } else {
        (None, None)
      };
      (prev_state, rt_id, old_inject, pending_update)
    };
    self.invalidate_service_cache();
    self.inner.settle_waiters.wake_all();
    if let Some(mut upd) = pending_update
      && let Some(reply) = upd.reply.take()
    {
      send_update_reply(reply, Err(FiberError::new(FiberErrorCode::Disposed).into()));
    }
    if let Some(previous) = prev_state
      && self.inner.root.observers.has_observers()
    {
      self.inner.root.observers.emit(RuntimeObservation::FiberStateChanged { fiber_id: self.id(), name: name.clone(), previous, current: FiberState::Disposed });
    }
    if !self.is_root() {
      if let Some(ref inj) = old_inject {
        self.inner.root.services.unregister_watchers(self.id(), &base, inj);
      }
      self.inner.root.components.record_disposed(self.id(), name.clone(), declared, rt_id);
      if self.inner.root.observers.has_observers() {
        self.inner.root.observers.emit(RuntimeObservation::FiberRemoved { fiber_id: self.id(), name });
      }
    }
  }

  async fn dispose_effect_entry(&self, entry: Arc<EffectEntry>, get_deadline: impl FnOnce() -> SharedDeadline) -> Option<CoreError> {
    if !entry.has_async_disposer() {
      if let Err(e) = entry.dispose_sync_only() {
        self.report_error(e);
      }
      return None;
    }
    match get_deadline().run(entry.dispose_async()).await {
      Ok(Ok(())) => None,
      Ok(Err(e)) => {
        self.report_error(e);
        None
      }
      Err(d) => Some(self.timeout_err("dispose", d)),
    }
  }

  async fn cleanup_effects_and_deps(&self) -> Result<(), CoreError> {
    let (signal, tasks_cancel, mut disposables, provisions) = {
      let mut d = write(&self.inner.data);
      (d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.provisions))
    };
    self.invalidate_service_cache();
    if !provisions.is_empty() {
      self.inner.root.admission_epoch.fetch_add(1, Ordering::Release);
      if !self.is_root() {
        self.inner.root.components.remove_live_providers(self.id(), provisions.values().map(|imp| imp.name.as_ref()));
      }
    }
    if let Some(sig) = signal {
      sig.trigger();
    }
    let mut deadline: Option<SharedDeadline> = None;
    let mut get_deadline = || *deadline.get_or_insert_with(|| SharedDeadline::start(self.resolved_timeout(false)));
    let mut timeout_err = None;
    if !self.inner.tasks.is_idle()
      && let Err(d) = get_deadline().run(self.inner.tasks.wait_idle_with(|cx| self.inner.root.runtime.poll_deferred(cx))).await
    {
      if let Some(cancel) = tasks_cancel {
        cancel.trigger();
      }
      timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
    }
    for imp in provisions.values() {
      self.inner.root.services.unregister_impl(imp);
    }
    for imp in provisions.values() {
      if imp.has_dependents()
        && let Err(d) = get_deadline().run(imp.wait_until_released()).await
      {
        timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
        break;
      }
    }
    while let Some(entry) = disposables.pop_back() {
      if let Some(err) = self.dispose_effect_entry(entry, &mut get_deadline).await {
        timeout_err.get_or_insert(err);
      }
    }
    let deps = {
      let mut d = write(&self.inner.data);
      d.live = false;
      d.optional_ids.clear();
      std::mem::take(&mut d.dependencies)
    };
    for (_, dep) in deps {
      dep.remove_dependent(self.id());
    }
    for imp in provisions.values() {
      self.inner.root.services.wake_contenders_if_vacant(imp.name_id, imp.isolate);
    }
    timeout_err.map_or(Ok(()), Err)
  }

  async fn unload_and_cleanup(&self) -> Result<(), CoreError> {
    self.set_state(FiberState::Unloading);
    self.cleanup_effects_and_deps().await
  }

  async fn fail_with(&self, err: CoreError) {
    let _ = self.cleanup_effects_and_deps().await;
    self.record_failure(err);
  }

  pub async fn await_active(&self) -> Result<(), CoreError> {
    match self.settle().await {
      FiberSnapshot::Active => Ok(()),
      FiberSnapshot::Failed { reason } => Err(read(&self.inner.data).failure.clone().unwrap_or_else(|| CoreError::custom(reason))),
      FiberSnapshot::Pending { missing } => Err(CoreError::from(FiberError::pending(missing))),
      FiberSnapshot::Disposed => Err(FiberError::new(FiberErrorCode::Disposed).into()),
      _ => Err(FiberError::new(FiberErrorCode::NotRunning).into()),
    }
  }

  async fn mark_disposed_and_cleanup(&self) {
    let (spawn, signal) = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return;
      }
      if !d.disposed {
        d.disposed = true;
        self.inner.liveness.mark_disposed();
        (Some(self.poke_locked(&mut d)), d.signal.take())
      } else {
        (None, None)
      }
    };
    if let Some(sig) = signal {
      sig.trigger();
    }
    if let Some(spawn) = spawn {
      self.notify_driver(spawn);
    }
    if !self.is_in_apply_subtree() {
      self.wait_disposed().await;
    }
  }

  fn decide_step(&self, d: &FiberData, after_update: bool) -> Step {
    if self.is_root() {
      return if d.needs_restart {
        Step::Stop
      } else if !after_update && d.pending_update.is_some() {
        Step::Consider
      } else {
        Step::Rest
      };
    }
    if d.disposed {
      return if d.state == FiberState::Disposed { Step::End } else { Step::Stop };
    }
    if d.needs_restart {
      return Step::Stop;
    }
    if !after_update && d.pending_update.is_some() {
      return Step::Consider;
    }
    if d.failure.is_some() {
      return Step::Rest;
    }
    if d.live {
      return if d.missing > 0 {
        Step::Stop
      } else if d.needs_reeval {
        Step::Check
      } else {
        Step::Rest
      };
    }
    if d.missing > 0 || (after_update && !d.needs_reeval) { Step::Rest } else { Step::Start }
  }

  fn plan(&self) -> Step {
    let (step, prev_pending, wake_settle) = {
      let mut d = write(&self.inner.data);
      let step = self.decide_step(&d, false);
      let prev_pending =
        if matches!(step, Step::Rest) && !self.is_root() && !d.live && d.failure.is_none() && d.missing > 0 { self.transition_state_locked(&mut d, FiberState::Pending) } else { None };
      let wake_settle = matches!(step, Step::Rest | Step::End);
      if wake_settle {
        if d.driver_active {
          d.driver_active = false;
          self.inner.root.runtime.end_work();
        }
        d.observed = d.requested;
      }
      (step, prev_pending, wake_settle)
    };
    self.emit_state_change(prev_pending, FiberState::Pending);
    if wake_settle {
      self.inner.settle_waiters.wake_all();
    }
    step
  }

  async fn drive(&self) {
    loop {
      match self.plan() {
        Step::Check => self.step_check().await,
        Step::Start => self.step_start().await,
        Step::Stop => self.step_stop().await,
        Step::Consider => self.step_consider().await,
        Step::Rest => self.inner.wake.wait_until(|_| read(&self.inner.data).driver_active).await,
        Step::End => return,
      }
    }
  }

  async fn step_stop(&self) {
    if self.is_root() {
      write(&self.inner.data).needs_restart = false;
      if let Err(e) = self.cleanup_effects_and_deps().await {
        self.report_error(e);
      }
      write(&self.inner.data).generation += 1;
      return;
    }
    let (disposed, was_restart) = {
      let mut d = write(&self.inner.data);
      let was_restart = d.needs_restart;
      d.needs_restart = false;
      d.needs_reeval = false;
      (d.disposed, was_restart)
    };
    if disposed {
      if let Err(e) = self.unload_and_cleanup().await {
        self.report_error(e);
      }
      self.complete_disposed();
      return;
    }
    let res = self.unload_and_cleanup().await;
    if read(&self.inner.data).disposed {
      if let Err(e) = res {
        self.report_error(e);
      }
      self.complete_disposed();
    } else if let Err(e) = res {
      if was_restart {
        self.record_failure(e);
      } else {
        self.report_error(e);
        self.set_state(FiberState::Pending);
      }
    } else {
      self.set_state(FiberState::Pending);
    }
  }

  fn resolve_optional(&self, base: &Context, opts: Vec<String>) -> Vec<(String, Option<Arc<ServiceImpl>>)> {
    opts.into_iter().map(|dep| (dep.clone(), self.inner.root.services.resolve_impl(base, &dep))).collect()
  }

  async fn step_check(&self) {
    let base = self.ctx();
    let (reqs, opts) = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      (d.inject.required_names(), d.inject.optional_names())
    };
    let resolved: Option<Vec<_>> = reqs.iter().map(|dep| self.inner.root.services.resolve_impl(&base, dep)).collect();
    let Some(res) = resolved else {
      if let Err(e) = self.unload_and_cleanup().await {
        self.report_error(e);
      }
      if !read(&self.inner.data).disposed {
        self.set_state(FiberState::Pending);
      }
      return;
    };
    let opt_resolved = self.resolve_optional(&base, opts);
    let opt_ids: Vec<_> = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id))).collect();
    let changed = {
      let d = read(&self.inner.data);
      res.iter().any(|r| !d.dependencies.contains_key(&r.id)) || d.optional_ids != opt_ids
    };
    if changed {
      if let Err(e) = self.unload_and_cleanup().await {
        self.record_failure(e);
      } else if !read(&self.inner.data).disposed {
        self.set_state(FiberState::Pending);
      }
    } else {
      let mut keep: FastHashMap<u64, ()> = FastHashMap::default();
      keep.reserve(res.len() + opt_resolved.len());
      for i in &res {
        keep.insert(i.id, ());
      }
      for (_, o) in &opt_resolved {
        if let Some(i) = o {
          keep.insert(i.id, ());
        }
      }
      let dropped: Vec<Arc<ServiceImpl>> = {
        let mut d = write(&self.inner.data);
        let mut dropped = Vec::new();
        d.dependencies.retain(|id, imp| {
          if keep.contains_key(id) {
            true
          } else {
            dropped.push(Arc::clone(imp));
            false
          }
        });
        dropped
      };
      for dep in dropped {
        dep.remove_dependent(self.id());
      }
      if self.state() == FiberState::Loading && !read(&self.inner.data).disposed {
        self.set_state(FiberState::Active);
      }
    }
  }

  async fn step_start(&self) {
    let base = self.ctx();
    let (reqs, opts, seq) = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      (d.inject.required_names(), d.inject.optional_names(), d.dep_seq)
    };
    let mut resolved = Vec::with_capacity(reqs.len());
    let mut states = Vec::with_capacity(reqs.len());
    let mut missing = 0usize;
    for dep in reqs {
      if let Some(imp) = self.inner.root.services.resolve_impl(&base, &dep) {
        states.push((dep, true));
        resolved.push(imp);
      } else {
        states.push((dep, false));
        missing += 1;
      }
    }
    let any_missing = missing > 0;
    {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      if d.dep_seq == seq {
        for (dep, met) in states {
          d.dep_states.insert(dep, met);
        }
        d.missing = missing;
      }
    }
    if any_missing {
      self.set_state(FiberState::Pending);
      return;
    }
    let opt_resolved = self.resolve_optional(&base, opts);
    self.run_apply(resolved, opt_resolved).await;
  }

  async fn step_consider(&self) {
    let Some(mut upd) = write(&self.inner.data).pending_update.take() else {
      return;
    };
    let mut res = self.run_update(Arc::clone(&upd.config)).await;
    self.drain_after_update().await;
    if res.is_ok() {
      res = self.post_update_outcome();
    }
    if let Some(reply) = upd.reply.take() {
      send_update_reply(reply, res);
    }
  }

  fn post_update_outcome(&self) -> Result<(), CoreError> {
    let d = read(&self.inner.data);
    if d.disposed {
      return Err(FiberError::new(FiberErrorCode::Disposed).into());
    }
    if let Some(err) = &d.failure {
      return Err(err.clone());
    }
    Ok(())
  }

  async fn drain_after_update(&self) {
    loop {
      let step = {
        let mut d = write(&self.inner.data);
        if self.is_root() {
          d.needs_reeval = false;
        }
        self.decide_step(&d, true)
      };
      match step {
        Step::Stop => self.step_stop().await,
        Step::Check => self.step_check().await,
        Step::Start => self.step_start().await,
        Step::Consider | Step::Rest | Step::End => return,
      }
    }
  }

  async fn execute_update_restart(&self) -> Result<(), CoreError> {
    if self.is_root() {
      self.set_state(FiberState::Active);
      return Ok(());
    }
    {
      let mut d = write(&self.inner.data);
      d.failure = None;
      d.needs_restart = true;
      d.needs_reeval = true;
    }
    self.step_stop().await;
    {
      let mut d = write(&self.inner.data);
      if !d.disposed && d.failure.is_none() {
        d.needs_reeval = true;
      }
    }
    self.drain_after_update().await;
    self.post_update_outcome()
  }

  async fn run_apply(&self, mut resolved: Vec<Arc<ServiceImpl>>, opt_resolved: Vec<(String, Option<Arc<ServiceImpl>>)>) {
    let (run_ctx, config, runtime) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.generation += 1;
      d.live = true;
      let run_ctx = d.parent.clone().unwrap_or_else(|| self.ctx()).child_for_fiber(self.clone(), d.generation);
      d.ctx = Some(run_ctx.clone());
      d.signal = None;
      d.failure = None;
      d.retry_on_failure_gen = None;
      d.optional_ids = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id))).collect();
      resolved.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
      d.dependencies.clear();
      for dep in resolved {
        dep.add_dependent(self.clone());
        d.dependencies.insert(dep.id, dep);
      }
      (run_ctx, d.config.clone().unwrap_or_else(|| Arc::new(())), d.runtime.clone())
    };
    self.set_state(FiberState::Loading);
    let Some(rt) = runtime else {
      self.set_state(FiberState::Active);
      return;
    };
    let exec = rt.executor();
    let exec_ctx = run_ctx.clone();
    let res = self
      .inner
      .root
      .active_apply
      .scope(self, run_with_deadline(self.resolved_timeout(true), catch_async_res("component apply", || exec(exec_ctx, config))))
      .await
      .unwrap_or_else(|d| Err(self.timeout_err("apply", d)));
    match res {
      Ok(output) => {
        if !matches!(output, EffectOutput::None) {
          let entry = EffectEntry::from_output(output, Some("component"), Some(Arc::downgrade(&self.inner)));
          let attached = self.attach_disposable_locked(&mut write(&self.inner.data), run_ctx.generation(), &entry);
          if !attached {
            if let Some(err) = self.dispose_effect_entry(entry, || SharedDeadline::start(self.resolved_timeout(false))).await {
              self.report_error(err);
            }
            return;
          }
        }
        if read(&self.inner.data).disposed {
          return;
        }
        let missing_provs: Vec<String> = {
          let d = read(&self.inner.data);
          rt.provide().iter().filter(|p| !d.provisions.values().any(|imp| imp.name.as_ref() == p.as_str())).cloned().collect()
        };
        if !missing_provs.is_empty() {
          self.fail_with(CoreError::custom(format!("component `{}` did not provide declared service(s): {}", self.name(), missing_provs.join(", ")))).await;
          return;
        }
        let prev = {
          let mut d = write(&self.inner.data);
          d.retry_on_failure_gen = None;
          if !d.disposed && !d.needs_restart { self.transition_state_locked(&mut d, FiberState::Active) } else { None }
        };
        self.emit_state_change(prev, FiberState::Active);
      }
      Err(err) => {
        if !read(&self.inner.data).disposed {
          self.fail_with(err).await;
        }
      }
    }
  }

  async fn run_update(&self, to_commit: AnyArc) -> Result<(), CoreError> {
    if read(&self.inner.data).disposed {
      return Err(FiberError::new(FiberErrorCode::Disposed).into());
    }
    let has_update_hooks = self.inner.events.get().is_some_and(|bus| bus.listener_count_of::<FiberUpdateEvent>() > 0);
    if self.state() == FiberState::Active && has_update_hooks {
      self.set_state(FiberState::Updating);
      let payload_cell = Arc::new(Mutex::new(Arc::clone(&to_commit)));
      *lock(&self.inner.active_update) = Some(Arc::clone(&payload_cell));
      let inner = Arc::clone(&self.inner);
      let _guard = DropGuard::new(move || *lock(&inner.active_update) = None);

      let f_in = self.clone();
      let cell_in = Arc::clone(&payload_cell);
      let restarted = Arc::new(AtomicBool::new(false));
      let r_in = Arc::clone(&restarted);
      let res = self
        .events()
        .cascade_async::<FiberUpdateEvent, _>(Arc::new(to_commit), move || {
          let f_in = f_in.clone();
          let cell_in = Arc::clone(&cell_in);
          let r_in = Arc::clone(&r_in);
          Box::pin(async move {
            r_in.store(true, Ordering::SeqCst);
            let committed = Arc::clone(&*lock(&cell_in));
            write(&f_in.inner.data).config = Some(committed);
            f_in.execute_update_restart().await
          })
        })
        .await;
      if !restarted.load(Ordering::SeqCst) {
        let committed = Arc::clone(&*lock(&payload_cell));
        let prev = {
          let mut d = write(&self.inner.data);
          if res.is_ok() {
            d.config = Some(committed);
          }
          if !d.disposed && d.state == FiberState::Updating { self.transition_state_locked(&mut d, FiberState::Active) } else { None }
        };
        self.emit_state_change(prev, FiberState::Active);
      }
      res?;
    } else {
      write(&self.inner.data).config = Some(to_commit);
      self.execute_update_restart().await?;
    }
    Ok(())
  }
}

// --- Typed plugins ---

/// Error returned when admitting or updating a typed [`Plugin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginError<E> {
  /// Synchronous [`Plugin::prepare`] validation failed before admission or update.
  Prepare(E),
  /// Underlying core runtime admission or update failed.
  Core(CoreError),
}

impl<E: fmt::Display> fmt::Display for PluginError<E> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Prepare(e) => fmt::Display::fmt(e, f),
      Self::Core(e) => fmt::Display::fmt(e, f),
    }
  }
}

impl<E: std::error::Error + 'static> std::error::Error for PluginError<E> {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    match self {
      Self::Prepare(e) => Some(e),
      Self::Core(e) => Some(e),
    }
  }
}

impl<E> From<CoreError> for PluginError<E> {
  fn from(err: CoreError) -> Self {
    Self::Core(err)
  }
}

/// Typed Rust plugin with synchronous pre-admission [`prepare`](Self::prepare) validation
/// and native async [`apply`](Self::apply).
pub trait Plugin: Send + Sync + 'static {
  type Config;
  type Input: Send + Sync + 'static;
  type PrepareError: std::error::Error;
  type ApplyError: std::error::Error;

  fn name(&self) -> Cow<'_, str> {
    Cow::Borrowed(std::any::type_name::<Self>())
  }

  fn inject(&self) -> Inject {
    Inject::empty()
  }

  fn provide(&self) -> Vec<String> {
    Vec::new()
  }

  fn prepare(&self, config: Self::Config) -> Result<Self::Input, Self::PrepareError>;

  fn apply(&self, ctx: Context, input: &Self::Input) -> impl Future<Output = Result<EffectOutput, Self::ApplyError>> + Send;
}

/// Sealed prepared input bound to a specific plugin type `P` via [`TypeId::of::<P>()`].
struct SealedInput<P: Plugin> {
  contract: TypeId,
  input: Arc<P::Input>,
}

impl<P: Plugin> SealedInput<P> {
  fn new(input: P::Input) -> Self {
    Self { contract: TypeId::of::<P>(), input: Arc::new(input) }
  }

  fn contract(&self) -> TypeId {
    self.contract
  }

  fn unwrap_any(payload: &Arc<dyn Any + Send + Sync>) -> Option<Arc<dyn Any + Send + Sync>> {
    let sealed = payload.downcast_ref::<Self>()?;
    (sealed.contract() == TypeId::of::<P>()).then(|| Arc::clone(&sealed.input) as Arc<dyn Any + Send + Sync>)
  }
}

struct PreparedPlugin<P: Plugin> {
  plugin: Arc<P>,
  input: Arc<P::Input>,
  contract: ConfigContract,
}

impl<P: Plugin> PreparedPlugin<P> {
  fn prepare(plugin: P, config: P::Config) -> Result<Self, P::PrepareError> {
    let input = Arc::new(plugin.prepare(config)?);
    Ok(Self {
      plugin: Arc::new(plugin),
      input,
      contract: ConfigContract {
        contract_id: TypeId::of::<P>(),
        payload_type: TypeId::of::<SealedInput<P>>(),
        expected_name: std::any::type_name::<P::Input>(),
        unwrap_payload: SealedInput::<P>::unwrap_any,
      },
    })
  }
}

struct PreparedUpdate<P: Plugin> {
  sealed: Arc<SealedInput<P>>,
}

impl<P: Plugin> PreparedUpdate<P> {
  fn prepare(plugin: &P, config: P::Config) -> Result<Self, P::PrepareError> {
    let input = plugin.prepare(config)?;
    Ok(Self { sealed: Arc::new(SealedInput::new(input)) })
  }

  fn into_any(self) -> Arc<dyn Any + Send + Sync> {
    self.sealed
  }
}

/// Typed handle to a running [`Plugin`] fiber that derefs to [`Fiber`] and provides
/// compile-time checked [`update`](Self::update) with synchronous [`Plugin::prepare`] validation.
pub struct PluginFiber<P: Plugin> {
  fiber: Fiber,
  plugin: Arc<P>,
}

impl<P: Plugin> Clone for PluginFiber<P> {
  fn clone(&self) -> Self {
    Self { fiber: self.fiber.clone(), plugin: Arc::clone(&self.plugin) }
  }
}

impl<P: Plugin> fmt::Debug for PluginFiber<P> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PluginFiber").field("fiber", &self.fiber).field("plugin_type", &std::any::type_name::<P>()).finish()
  }
}

impl<P: Plugin> PartialEq for PluginFiber<P> {
  fn eq(&self, other: &Self) -> bool {
    self.fiber == other.fiber
  }
}

impl<P: Plugin> Eq for PluginFiber<P> {}

impl<P: Plugin> Deref for PluginFiber<P> {
  type Target = Fiber;

  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.fiber
  }
}

impl<P: Plugin> PluginFiber<P> {
  #[inline]
  pub fn fiber(&self) -> &Fiber {
    &self.fiber
  }

  #[inline]
  pub fn plugin(&self) -> &P {
    &self.plugin
  }

  #[inline]
  pub fn contract_id(&self) -> TypeId {
    TypeId::of::<P>()
  }

  /// Reads the currently committed prepared input without manual downcasting.
  /// Returns `None` after the fiber has been disposed.
  #[inline]
  pub fn input(&self) -> Option<Arc<P::Input>> {
    self.fiber.config_as::<P::Input>()
  }

  /// Registers a typed async update hook on this plugin fiber without manual downcasting or `Box::pin`.
  pub fn on_update<F, Fut>(&self, listener: F) -> Result<Disposable, CoreError>
  where
    F: Fn(Arc<P::Input>, UpdateNext<P::Input>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
  {
    self.fiber.on_update_typed::<P::Input, F, Fut>(listener)
  }

  /// Registers a typed synchronous update hook on this plugin fiber.
  pub fn on_update_sync<F>(&self, listener: F) -> Result<Disposable, CoreError>
  where
    F: Fn(Arc<P::Input>) -> Result<Option<P::Input>, CoreError> + Send + Sync + 'static,
  {
    self.fiber.on_update_typed_sync::<P::Input, F>(listener)
  }

  /// Validates `config` synchronously via [`Plugin::prepare`] before scheduling [`Fiber::update`].
  /// If preparation fails, returns [`PluginError::Prepare`] without restarting or mutating the active fiber.
  ///
  /// Passing a mismatched config type fails to compile:
  ///
  /// ```compile_fail
  /// use cordis_core::{Context, EffectOutput, Plugin};
  ///
  /// struct Demo;
  /// impl Plugin for Demo {
  ///   type Config = u16;
  ///   type Input = u16;
  ///   type PrepareError = std::io::Error;
  ///   type ApplyError = std::io::Error;
  ///   fn prepare(&self, config: u16) -> Result<u16, std::io::Error> { Ok(config) }
  ///   async fn apply(&self, _ctx: Context, _input: &u16) -> Result<EffectOutput, std::io::Error> {
  ///     Ok(EffectOutput::None)
  ///   }
  /// }
  ///
  /// let ctx = Context::new();
  /// let _ = ctx.use_plugin_default(Demo, "wrong-type");
  /// ```
  pub async fn update(&self, config: P::Config) -> Result<(), PluginError<P::PrepareError>> {
    let prepared = PreparedUpdate::<P>::prepare(self.plugin.as_ref(), config).map_err(PluginError::Prepare)?;
    self.fiber.update(prepared.into_any()).await.map_err(PluginError::Core)
  }
}

fn admit_plugin<P: Plugin>(ctx: &Context, plugin: P, config: P::Config, options: FiberOptions) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
  let prepared = PreparedPlugin::prepare(plugin, config).map_err(PluginError::Prepare)?;
  let plugin_arc = Arc::clone(&prepared.plugin);
  let exec_plugin = Arc::clone(&prepared.plugin);
  let component = Component::from_executor(Arc::new(move |apply_ctx, cfg| {
    let plugin = Arc::clone(&exec_plugin);
    Box::pin(async move {
      let input =
        cfg.downcast::<P::Input>().map_err(|_| CoreError::custom(format!("plugin `{}` config contract mismatch, expected `{}`", apply_ctx.fiber().name(), std::any::type_name::<P::Input>())))?;
      plugin.apply(apply_ctx, input.as_ref()).await.map_err(|err| CoreError::custom(err.to_string()))
    })
  }))
  .with_name(plugin_arc.name().into_owned())
  .with_inject(plugin_arc.inject())
  .with_provide(plugin_arc.provide())
  .with_config_contract(prepared.contract);

  let fiber = ctx.components().use_component_with(component, prepared.input, options).map_err(PluginError::Core)?;
  Ok(PluginFiber { fiber, plugin: plugin_arc })
}

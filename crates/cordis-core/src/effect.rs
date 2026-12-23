//! Cooperative abort signaling, iterative LIFO effect disposal, task tracking, and runtime work tracking.

use crate::catch_async_res;
use crate::chain::{Chain, Key};
use crate::error::{CoreError, FiberError, FiberErrorCode};
use crate::fast_hash::FastHashMap;
use crate::fiber::{FiberInner, RuntimeObservation};
use crate::lock::lock;
use futures_util::future::BoxFuture;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

type DisposeStep = (u64, Option<DisposerFn>, Option<Weak<FiberInner>>, Option<Key>);
type AbortListener = Box<dyn FnOnce(&str) + Send>;
type RuntimeObserverFn = Arc<dyn Fn(&RuntimeObservation) + Send + Sync>;

static NEXT_ABORT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);

/// Executor-agnostic waker list usable across Tokio, non-Tokio native executors, and `wasm32`.
pub(crate) struct Waiters(Mutex<Vec<Waker>>);

impl Waiters {
  pub(crate) const fn new() -> Self {
    Self(Mutex::new(Vec::new()))
  }

  pub(crate) fn register(&self, waker: &Waker) {
    let mut w = lock(&self.0);
    if !w.iter().any(|existing| existing.will_wake(waker)) {
      w.push(waker.clone());
    }
  }

  pub(crate) fn wake_all(&self) {
    let wakers = std::mem::take(&mut *lock(&self.0));
    for w in wakers {
      w.wake();
    }
  }

  pub(crate) async fn wait_until(&self, mut ready: impl FnMut(&mut TaskContext<'_>) -> bool) {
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
pub(crate) struct DropGuard<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> DropGuard<F> {
  #[inline]
  pub(crate) fn new(f: F) -> Self {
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
pub(crate) struct WorkCounter {
  active: AtomicUsize,
  waiters: Waiters,
}

impl WorkCounter {
  pub(crate) const fn new() -> Self {
    Self { active: AtomicUsize::new(0), waiters: Waiters::new() }
  }

  #[inline]
  pub(crate) fn enter(&self) {
    self.active.fetch_add(1, Ordering::AcqRel);
  }

  #[inline]
  pub(crate) fn exit(&self) {
    if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.waiters.wake_all();
    }
  }

  #[inline]
  pub(crate) fn is_idle(&self) -> bool {
    self.active.load(Ordering::Acquire) == 0
  }

  pub(crate) async fn wait_idle_with(&self, mut poll: impl FnMut(&mut TaskContext<'_>)) {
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
  use crate::fast_hash::FastHashMap;
  use crate::fiber::Fiber;
  use crate::lock::lock;
  use futures_util::future::BoxFuture;
  use std::future::Future;
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  pub async fn sleep_ms(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
  }

  pub(crate) fn try_spawn(fut: BoxFuture<'static, ()>) -> Result<(), BoxFuture<'static, ()>> {
    match tokio::runtime::Handle::try_current() {
      Ok(h) => {
        h.spawn(fut);
        Ok(())
      }
      Err(_) => Err(fut),
    }
  }

  pub(crate) fn has_tokio_runtime() -> bool {
    tokio::runtime::Handle::try_current().is_ok()
  }

  pub(crate) async fn yield_tokio() {
    tokio::task::yield_now().await;
  }

  pub(crate) struct ActiveApplyTracker(Mutex<FastHashMap<tokio::task::Id, Fiber>>);

  impl ActiveApplyTracker {
    pub(crate) fn new() -> Self {
      Self(Mutex::new(FastHashMap::default()))
    }

    pub(crate) fn enter(self: &Arc<Self>, fiber: &Fiber) -> ApplyScopeGuard {
      let task_id = tokio::task::try_id();
      if let Some(id) = task_id {
        lock(&self.0).insert(id, fiber.clone());
      }
      ApplyScopeGuard { tracker: Arc::clone(self), task_id }
    }

    pub(crate) fn contains_descendant_of(&self, fiber: &Fiber) -> bool {
      tokio::task::try_id().and_then(|tid| lock(&self.0).get(&tid).cloned()).is_some_and(|cur| fiber.is_ancestor_of(cur))
    }
  }

  pub(crate) struct ApplyScopeGuard {
    tracker: Arc<ActiveApplyTracker>,
    task_id: Option<tokio::task::Id>,
  }

  impl Drop for ApplyScopeGuard {
    fn drop(&mut self) {
      if let Some(id) = self.task_id {
        lock(&self.tracker.0).remove(&id);
      }
    }
  }

  #[derive(Clone, Copy)]
  pub(crate) struct SharedDeadline {
    total: Option<Duration>,
    deadline: Option<tokio::time::Instant>,
  }

  impl SharedDeadline {
    pub(crate) fn start(duration: Option<Duration>) -> Self {
      let total = duration.filter(|d| !d.is_zero());
      let deadline = total.and_then(|d| has_tokio_runtime().then(|| tokio::time::Instant::now() + d));
      Self { total, deadline }
    }

    pub(crate) async fn run<F: Future>(&self, fut: F) -> Result<F::Output, Duration> {
      match self.deadline {
        Some(dl) => tokio::time::timeout_at(dl, fut).await.map_err(|_| self.total.unwrap_or_default()),
        None => Ok(fut.await),
      }
    }
  }
}

#[cfg(target_arch = "wasm32")]
mod platform {
  use crate::fiber::Fiber;
  use crate::lock::lock;
  use futures_util::future::BoxFuture;
  use std::future::Future;
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  pub async fn sleep_ms(_ms: u64) {}

  pub(crate) fn try_spawn(fut: BoxFuture<'static, ()>) -> Result<(), BoxFuture<'static, ()>> {
    Err(fut)
  }

  pub(crate) fn has_tokio_runtime() -> bool {
    false
  }

  pub(crate) async fn yield_tokio() {}

  pub(crate) struct ActiveApplyTracker(Mutex<Vec<Fiber>>);

  impl ActiveApplyTracker {
    pub(crate) fn new() -> Self {
      Self(Mutex::new(Vec::new()))
    }

    pub(crate) fn enter(self: &Arc<Self>, fiber: &Fiber) -> ApplyScopeGuard {
      lock(&self.0).push(fiber.clone());
      ApplyScopeGuard { tracker: Arc::clone(self), fiber_id: fiber.id() }
    }

    pub(crate) fn contains_descendant_of(&self, fiber: &Fiber) -> bool {
      lock(&self.0).clone().into_iter().any(|cur| fiber.is_ancestor_of(cur))
    }
  }

  pub(crate) struct ApplyScopeGuard {
    tracker: Arc<ActiveApplyTracker>,
    fiber_id: u64,
  }

  impl Drop for ApplyScopeGuard {
    fn drop(&mut self) {
      let mut stack = lock(&self.tracker.0);
      if let Some(pos) = stack.iter().rposition(|f| f.id() == self.fiber_id) {
        stack.remove(pos);
      }
    }
  }

  #[derive(Clone, Copy)]
  pub(crate) struct SharedDeadline;

  impl SharedDeadline {
    pub(crate) fn start(_duration: Option<Duration>) -> Self {
      Self
    }

    pub(crate) async fn run<F: Future>(&self, fut: F) -> Result<F::Output, Duration> {
      Ok(fut.await)
    }
  }
}

pub use platform::sleep_ms;
pub(crate) use platform::{ActiveApplyTracker, SharedDeadline};

/// O(1) push-based runtime lifecycle observer registry with zero overhead when empty.
pub(crate) struct RuntimeObservers {
  count: AtomicUsize,
  entries: Mutex<Chain<RuntimeObserverFn>>,
}

impl RuntimeObservers {
  pub(crate) const fn new() -> Self {
    Self { count: AtomicUsize::new(0), entries: Mutex::new(Chain::new()) }
  }

  #[inline]
  pub(crate) fn has_observers(&self) -> bool {
    self.count.load(Ordering::Acquire) > 0
  }

  pub(crate) fn insert(&self, observer: RuntimeObserverFn) -> Key {
    let key = lock(&self.entries).push_back(observer);
    self.count.fetch_add(1, Ordering::Release);
    key
  }

  pub(crate) fn remove(&self, key: Key) {
    if lock(&self.entries).remove(key).is_some() {
      self.count.fetch_sub(1, Ordering::Release);
    }
  }

  pub(crate) fn emit(&self, event: RuntimeObservation) {
    if !self.has_observers() {
      return;
    }
    let snapshot: Vec<RuntimeObserverFn> = lock(&self.entries).iter().map(|(_, f)| Arc::clone(f)).collect();
    for cb in snapshot {
      let _ = std::panic::catch_unwind(AssertUnwindSafe(|| cb(&event)));
    }
  }
}

fn catch_sync_disposer(f: Box<dyn FnOnce() -> Result<(), CoreError> + Send>) -> Result<(), CoreError> {
  std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| Err(CoreError::from_panic(p, "sync disposer")))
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
  pub(crate) fn new() -> Self {
    Self { inner: AbortInner::new(false) }
  }

  pub(crate) fn already_aborted() -> Self {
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

  pub fn on_abort_with_reason<F: FnOnce(&str) + Send + 'static>(&self, l: F) {
    self.on_abort_with_reason_scoped(l).detach();
  }

  pub fn aborted(&self) -> AbortedFuture {
    AbortedFuture { inner: Arc::clone(&self.inner), waker_key: None }
  }

  pub fn aborted_with_reason(&self) -> AbortedReasonFuture {
    AbortedReasonFuture { inner: Arc::clone(&self.inner), waker_key: None }
  }

  pub(crate) fn trigger(&self) {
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

  pub(crate) fn trigger_with_reason(&self, reason: Option<String>) {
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

pub(crate) struct EffectEntry {
  pub(crate) id: u64,
  label: Option<String>,
  has_async_subtree: bool,
  disposed: AtomicBool,
  state: Mutex<EffectState>,
}

impl EffectEntry {
  pub(crate) fn from_output(output: EffectOutput, label: Option<&str>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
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

  pub(crate) fn set_owner_key(&self, key: Key) {
    lock(&self.state).owner_key = Some(key);
  }

  pub(crate) fn has_async_disposer(self: &Arc<Self>) -> bool {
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

  pub(crate) fn detach_from_owner(&self) {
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

  pub(crate) fn dispose_sync_only(self: &Arc<Self>) -> Result<(), CoreError> {
    if self.disposed.load(Ordering::SeqCst) {
      return Ok(());
    }
    if self.has_async_disposer() {
      return Err(FiberError::new(FiberErrorCode::AsyncDisposalRequired).into());
    }
    let mut err: Option<CoreError> = None;
    for (id, disposer, owner, owner_key) in self.collect_dispose_steps() {
      if let Some(DisposerFn::Sync(f)) = disposer
        && let Err(e) = catch_sync_disposer(f)
      {
        err.get_or_insert(e);
      }
      Self::remove_from_owner(id, owner, owner_key);
    }
    err.map_or(Ok(()), Err)
  }

  pub(crate) async fn dispose_async(self: Arc<Self>) -> Result<(), CoreError> {
    let mut err: Option<CoreError> = None;
    for (id, disposer, owner, owner_key) in self.collect_dispose_steps() {
      if let Some(d) = disposer {
        let res = match d {
          DisposerFn::Sync(f) => catch_sync_disposer(f),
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
  pub(crate) entry: Arc<EffectEntry>,
}

impl Disposable {
  pub fn id(&self) -> u64 {
    self.entry.id
  }

  pub(crate) fn weak_entry(&self) -> Weak<EffectEntry> {
    Arc::downgrade(&self.entry)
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
pub(crate) type TaskTracker = WorkCounter;

/// Tracks active fiber drivers and spawned background tasks for `Context::flush` / `Context::tick`.
pub(crate) struct RuntimeTracker {
  work: WorkCounter,
  has_deferred: AtomicBool,
  deferred: Mutex<Vec<BoxFuture<'static, ()>>>,
}

impl RuntimeTracker {
  pub(crate) fn new() -> Self {
    Self { work: WorkCounter::new(), has_deferred: AtomicBool::new(false), deferred: Mutex::new(Vec::new()) }
  }

  pub(crate) fn begin_work(&self) {
    self.work.enter();
  }

  pub(crate) fn end_work(&self) {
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

  pub(crate) fn spawn(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    self.begin_work();
    let tracker = Arc::clone(self);
    self.spawn_driver(Box::pin(async move {
      let _g = DropGuard::new(move || tracker.end_work());
      fut.await;
    }));
  }

  pub(crate) fn spawn_driver(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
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

  pub(crate) fn drain_deferred(self: &Arc<Self>) {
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

  pub(crate) fn poll_deferred(&self, cx: &mut TaskContext<'_>) {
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

  pub(crate) async fn tick(self: &Arc<Self>) {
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

  pub(crate) async fn flush(self: &Arc<Self>) {
    self.drain_deferred();
    self.work.wait_idle_with(|cx| self.poll_deferred(cx)).await;
  }
}

pub(crate) async fn run_with_deadline<F: Future>(duration: Option<Duration>, fut: F) -> Result<F::Output, Duration> {
  SharedDeadline::start(duration).run(fut).await
}

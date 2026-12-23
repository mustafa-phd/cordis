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

  pub(crate) async fn wait_idle(&self) {
    self.waiters.wait_until(|_| self.is_idle()).await;
  }
}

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
  fn new(label: Option<String>, has_async_subtree: bool, children: Vec<Arc<EffectEntry>>, disposer: Option<DisposerFn>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed),
      label,
      has_async_subtree,
      disposed: AtomicBool::new(false),
      state: Mutex::new(EffectState { children, disposer, owner_fiber, owner_key: None }),
    })
  }

  pub(crate) fn from_output(output: EffectOutput, label: Option<&str>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    let (children, disposer, has_async) = match output {
      EffectOutput::None => (Vec::new(), None, false),
      EffectOutput::Disposer(d) => {
        let a = matches!(d, DisposerFn::Async(_));
        (Vec::new(), Some(d), a)
      }
      EffectOutput::Children(ds) => {
        let a = ds.iter().any(|d| d.entry.has_async_subtree);
        let entries = ds
          .into_iter()
          .map(|d| {
            d.entry.detach_from_owner();
            d.entry
          })
          .collect();
        (entries, None, a)
      }
    };
    Self::new(label.map(str::to_owned), has_async, children, disposer, owner_fiber)
  }

  pub(crate) fn set_owner_key(&self, key: Key) {
    lock(&self.state).owner_key = Some(key);
  }

  pub(crate) fn has_async_disposer(&self) -> bool {
    if !self.has_async_subtree || self.disposed.load(Ordering::SeqCst) {
      return false;
    }
    let s = lock(&self.state);
    if matches!(s.disposer, Some(DisposerFn::Async(_))) {
      return true;
    }
    let mut stack = s.children.clone();
    drop(s);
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

  fn take_parts(&self) -> EffectState {
    std::mem::take(&mut *lock(&self.state))
  }

  pub(crate) fn detach_from_owner(&self) {
    let (owner, key) = {
      let mut s = lock(&self.state);
      (s.owner_fiber.take(), s.owner_key.take())
    };
    if let (Some(inner), Some(key)) = (owner.and_then(|w| w.upgrade()), key) {
      inner.remove_disposable(key, self.id);
    }
  }

  fn collect_dispose_steps(self: &Arc<Self>) -> Vec<DisposeStep> {
    struct Frame {
      node: Arc<EffectEntry>,
      disposer: Option<DisposerFn>,
      owner: Option<Weak<FiberInner>>,
      owner_key: Option<Key>,
      expanded: bool,
    }
    let mut stack = vec![Frame { node: Arc::clone(self), disposer: None, owner: None, owner_key: None, expanded: false }];
    let mut steps = Vec::new();
    while let Some(frame) = stack.pop() {
      if frame.expanded {
        steps.push((frame.node.id, frame.disposer, frame.owner, frame.owner_key));
        continue;
      }
      if frame.node.disposed.swap(true, Ordering::SeqCst) {
        continue;
      }
      let parts = frame.node.take_parts();
      stack.push(Frame { node: frame.node, disposer: parts.disposer, owner: parts.owner_fiber, owner_key: parts.owner_key, expanded: true });
      for c in parts.children {
        stack.push(Frame { node: c, disposer: None, owner: None, owner_key: None, expanded: false });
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
    let wrapped: BoxFuture<'static, ()> = Box::pin(async move {
      struct Guard(Arc<RuntimeTracker>);
      impl Drop for Guard {
        fn drop(&mut self) {
          self.0.end_work();
        }
      }
      let _g = Guard(tracker);
      fut.await;
    });
    self.spawn_driver(wrapped);
  }

  pub(crate) fn spawn_driver(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
      handle.spawn(fut);
      return;
    }
    self.push_deferred(fut);
  }

  pub(crate) fn drain_deferred(self: &Arc<Self>) {
    #[cfg(not(target_arch = "wasm32"))]
    if self.has_deferred.load(Ordering::Acquire)
      && let Ok(handle) = tokio::runtime::Handle::try_current()
    {
      let batch = {
        let mut q = lock(&self.deferred);
        let b = std::mem::take(&mut *q);
        self.has_deferred.store(false, Ordering::Release);
        b
      };
      for fut in batch {
        handle.spawn(fut);
      }
    }
  }

  pub(crate) fn poll_deferred(&self, cx: &mut TaskContext<'_>) {
    if !self.has_deferred.load(Ordering::Acquire) {
      return;
    }
    loop {
      let batch = {
        let mut q = lock(&self.deferred);
        let b = std::mem::take(&mut *q);
        if b.is_empty() {
          self.has_deferred.store(false, Ordering::Release);
        }
        b
      };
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
    #[cfg(not(target_arch = "wasm32"))]
    if tokio::runtime::Handle::try_current().is_ok() {
      tokio::task::yield_now().await;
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
    self
      .work
      .waiters
      .wait_until(|cx| {
        self.poll_deferred(cx);
        self.work.is_idle()
      })
      .await;
  }
}

pub(crate) async fn run_with_deadline<F: Future>(duration: Option<Duration>, fut: F) -> Result<F::Output, Duration> {
  SharedDeadline::start(duration).run(fut).await
}

#[derive(Clone, Copy)]
pub(crate) struct SharedDeadline {
  #[cfg(not(target_arch = "wasm32"))]
  total: Option<Duration>,
  #[cfg(not(target_arch = "wasm32"))]
  deadline: Option<tokio::time::Instant>,
}

impl SharedDeadline {
  pub(crate) fn start(duration: Option<Duration>) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let total = duration.filter(|d| !d.is_zero());
      let deadline = total.and_then(|d| tokio::runtime::Handle::try_current().ok().map(|_| tokio::time::Instant::now() + d));
      Self { total, deadline }
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = duration;
      Self {}
    }
  }

  pub(crate) async fn run<F: Future>(&self, fut: F) -> Result<F::Output, Duration> {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(deadline) = self.deadline {
      return tokio::time::timeout_at(deadline, fut).await.map_err(|_| self.total.unwrap_or_default());
    }
    Ok(fut.await)
  }
}

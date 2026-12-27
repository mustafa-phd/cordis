use crate::{
  component::{ComponentExecutor, ComponentRuntime},
  context::{Context, RootState},
  events::{AsyncNext, EventBus, HookEntry, run_cascade},
  reflect::{FiberAdmCache, Inject, RealmId},
  service::{BindingChain, BindingChainIds, ServiceBinding, ServiceRegistryInner},
  utils::{
    AbortInner, AbortSignal, AnyArc, CoreError, Deadline, DropGuard, EffectLabel, FastSet, IdPath, RealmMap, catch_async_call, catch_async_res, catch_sync,
    chain::{Chain, Key},
    lock::{lock, read, write},
    run_before, start_deadline, unit_arc,
  },
};
use arc_swap::ArcSwapOption;
use futures_util::{
  FutureExt,
  future::{BoxFuture, ready},
};
use serde::{Deserialize, Serialize};
use std::{
  fmt,
  future::Future,
  panic::AssertUnwindSafe,
  sync::{
    Arc, LazyLock, Mutex, RwLock, Weak,
    atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
  },
  task::{Context as TaskContext, Poll, Waker},
  time::Duration,
};
use tokio::sync::{Notify, oneshot};

const DEFAULT_TIMEOUT: Duration = Duration::from_millis(10_000);
static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_FIBER_ID: AtomicU64 = AtomicU64::new(1);
static ROOT_NAME: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("root"));

type ResolvedDep = (Arc<str>, RealmId, BindingChain);
type UpdateHookFn = Arc<dyn Fn(AnyArc, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;

thread_local! { static LOCAL_APPLY_STACK: std::cell::RefCell<Vec<Fiber>> = const { std::cell::RefCell::new(Vec::new()) }; }

fn in_active_apply(fiber: &Fiber) -> bool {
  LOCAL_APPLY_STACK.try_with(|s| s.borrow().iter().any(|cur| fiber.is_ancestor_of(cur))).unwrap_or(false)
}
fn push_active_apply(fiber: &Fiber) -> DropGuard<impl FnOnce()> {
  let pushed = LOCAL_APPLY_STACK.try_with(|s| s.borrow_mut().push(fiber.clone())).is_ok();
  DropGuard(pushed.then_some(|| _ = LOCAL_APPLY_STACK.try_with(|s| drop(s.borrow_mut().pop()))))
}
async fn scope_active_apply<F: Future>(fiber: &Fiber, fut: F) -> F::Output {
  let mut fut = std::pin::pin!(fut);
  futures_util::future::poll_fn(|cx| {
    let _g = push_active_apply(fiber);
    fut.as_mut().poll(cx)
  })
  .await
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
  pub fn async_fn<F: FnOnce() -> Fut + Send + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(f: F) -> Self {
    Self::async_disposer(move || Box::pin(f()))
  }
  pub fn children(ds: Vec<Disposable>) -> Self {
    Self::Children(ds)
  }
}
impl_from! { () => EffectOutput: |_v| Self::None; Disposable => EffectOutput: |d| Self::Children(vec![d]); Vec<Disposable> => EffectOutput: |ds| Self::Children(ds); }

pub(super) enum InternalDisposer {
  User(DisposerFn),
  Provider { svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding> },
  ChildFiber(Fiber),
  EventHook { bus: Arc<EventBus>, entry: Arc<HookEntry> },
}
impl InternalDisposer {
  fn is_async(&self) -> bool {
    !matches!(self, Self::User(DisposerFn::Sync(_)) | Self::EventHook { .. })
  }
}

#[derive(Default)]
struct EffectState {
  children: Vec<Arc<EffectEntry>>,
  disposer: Option<InternalDisposer>,
  owner_fiber: Option<Weak<FiberInner>>,
  owner_key: Option<Key>,
}
pub(super) struct EffectEntry {
  id: u64,
  label: Option<EffectLabel>,
  has_async_subtree: bool,
  disposed: AtomicBool,
  state: Mutex<EffectState>,
}
type EffectStep = (u64, Option<InternalDisposer>, Option<Weak<FiberInner>>, Option<Key>);

enum SyncMode<'a> {
  Strict,
  Defer(&'a mut Vec<Fiber>),
  Fallback,
}
impl EffectEntry {
  #[inline]
  pub(super) fn with_event_hook<R>(&self, f: impl FnOnce(&EventBus, &HookEntry) -> R) -> Option<R> {
    if self.disposed.load(Ordering::Acquire) {
      return None;
    }
    match &lock(&self.state).disposer {
      Some(InternalDisposer::EventHook { bus, entry }) => Some(f(bus, entry)),
      _ => None,
    }
  }
  fn detach_from_owner(&self) {
    let (o, k) = {
      let mut st = lock(&self.state);
      (st.owner_fiber.take(), st.owner_key.take())
    };
    Self::detach_step(self.id, o, k);
  }
  fn detach_step(id: u64, owner: Option<Weak<FiberInner>>, key: Option<Key>) {
    if let Some((i, k)) = owner.and_then(|w| w.upgrade()).zip(key) {
      i.remove_disposable(k, id);
    }
  }
  fn new(
    has_async_subtree: bool, children: Vec<Arc<Self>>, disposer: Option<InternalDisposer>, label: Option<EffectLabel>, owner_fiber: Option<Weak<FiberInner>>, owner_key: Option<Key>,
  ) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed),
      label,
      has_async_subtree,
      disposed: AtomicBool::new(false),
      state: Mutex::new(EffectState { children, disposer, owner_fiber, owner_key }),
    })
  }
  pub(super) fn from_internal(disposer: InternalDisposer, label: Option<EffectLabel>, owner_fiber: Option<Weak<FiberInner>>, owner_key: Option<Key>) -> Arc<Self> {
    Self::new(disposer.is_async(), Vec::new(), Some(disposer), label, owner_fiber, owner_key)
  }
  fn from_output(output: EffectOutput, label: Option<EffectLabel>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    match output {
      EffectOutput::None => Self::new(false, Vec::new(), None, label, owner_fiber, None),
      EffectOutput::Disposer(d) => Self::new(matches!(d, DisposerFn::Async(_)), Vec::new(), Some(InternalDisposer::User(d)), label, owner_fiber, None),
      EffectOutput::Children(ds) => Self::new(
        ds.iter().any(|d| d.entry.has_async_subtree),
        ds.into_iter()
          .map(|d| {
            d.entry.detach_from_owner();
            d.entry
          })
          .collect(),
        None,
        label,
        owner_fiber,
        None,
      ),
    }
  }
  fn run_sync_disposer(disposer: Option<InternalDisposer>, mode: &mut SyncMode<'_>) -> Result<(), CoreError> {
    match disposer {
      Some(InternalDisposer::User(DisposerFn::Sync(f))) => catch_sync("sync disposer", f),
      Some(InternalDisposer::EventHook { bus, entry }) => {
        bus.dispose_hook(&entry);
        Ok(())
      }
      Some(InternalDisposer::Provider { svcs, binding }) if matches!(mode, SyncMode::Fallback) => {
        if svcs.unregister_binding(&binding, false).0 {
          svcs.wake_contenders(&binding.name, binding.realm);
        }
        Ok(())
      }
      Some(InternalDisposer::ChildFiber(child)) => {
        match mode {
          SyncMode::Defer(deferred) if !child.try_dispose_sync_into(false, true) => deferred.push(child),
          SyncMode::Fallback => child.dispose_sync_fallback(),
          _ => {}
        }
        Ok(())
      }
      _ => Ok(()),
    }
  }
  fn run_sync_steps(id: u64, p: EffectState, detach: bool, mode: &mut SyncMode<'_>) -> Result<(), CoreError> {
    if p.children.is_empty() {
      let res = Self::run_sync_disposer(p.disposer, mode);
      if detach {
        Self::detach_step(id, p.owner_fiber, p.owner_key);
      }
      return res;
    }
    let mut err = None;
    for (sid, disposer, owner, key) in Self::collect_steps_from((id, p.disposer, p.owner_fiber, p.owner_key), p.children) {
      if let Err(e) = Self::run_sync_disposer(disposer, mode) {
        err.get_or_insert(e);
      };
      if detach {
        Self::detach_step(sid, owner, key);
      }
    }
    err.map_or(Ok(()), Err)
  }
  pub(super) fn dispose_sync_only(self: &Arc<Self>) -> Result<(), CoreError> {
    self.dispose_sync_inner(true, &mut SyncMode::Strict)
  }
  fn is_sync_disposable(self: &Arc<Self>, child_depth: Option<Option<usize>>) -> bool {
    if !self.has_async_subtree || self.disposed.load(Ordering::SeqCst) {
      return true;
    }
    if let Some(depth) = child_depth {
      if depth.is_some_and(|d| d > 64) {
        return false;
      }
      let cs = lock(&self.state);
      return cs.children.is_empty()
        && match &cs.disposer {
          Some(InternalDisposer::ChildFiber(child)) => depth.is_none_or(|d| child.can_dispose_sync_tree(d + 1)),
          Some(d) => !d.is_async(),
          None => true,
        };
    }
    let mut stack = vec![Arc::clone(self)];
    while let Some(c) = stack.pop() {
      if !c.has_async_subtree || c.disposed.load(Ordering::SeqCst) {
        continue;
      }
      let cs = lock(&c.state);
      if cs.disposer.as_ref().is_some_and(InternalDisposer::is_async) {
        return false;
      }
      stack.extend(cs.children.iter().cloned());
    }
    true
  }
  fn collect_steps_from(root_step: EffectStep, children: Vec<Arc<Self>>) -> Vec<EffectStep> {
    let mut stack: Vec<Result<Arc<EffectEntry>, EffectStep>> = Vec::with_capacity(children.len() + 1);
    stack.push(Err(root_step));
    stack.extend(children.into_iter().map(Ok));
    let mut steps = Vec::with_capacity(stack.len());
    while let Some(frame) = stack.pop() {
      match frame {
        Err(step) => steps.push(step),
        Ok(node) if !node.disposed.swap(true, Ordering::SeqCst) => {
          let p = std::mem::take(&mut *lock(&node.state));
          stack.push(Err((node.id, p.disposer, p.owner_fiber, p.owner_key)));
          stack.extend(p.children.into_iter().map(Ok));
        }
        Ok(_) => {}
      }
    }
    steps
  }
  fn dispose_owned_sync(self: Arc<Self>, mode: &mut SyncMode<'_>) -> Result<(), CoreError> {
    match Arc::try_unwrap(self) {
      Ok(owned) if owned.disposed.load(Ordering::Relaxed) => Ok(()),
      Ok(owned) => Self::run_sync_steps(owned.id, crate::utils::lock::into_inner(owned.state), false, mode),
      Err(shared) => shared.dispose_sync_inner(false, mode),
    }
  }
  fn dispose_sync_inner(self: &Arc<Self>, detach: bool, mode: &mut SyncMode<'_>) -> Result<(), CoreError> {
    if self.has_async_subtree && (self.disposed.load(Ordering::SeqCst) || (matches!(mode, SyncMode::Strict) && !self.is_sync_disposable(None))) {
      return if self.disposed.load(Ordering::SeqCst) { Ok(()) } else { Err(CoreError::AsyncDisposalRequired) };
    }
    if self.disposed.swap(true, if self.has_async_subtree { Ordering::SeqCst } else { Ordering::AcqRel }) {
      return Ok(());
    }
    Self::run_sync_steps(self.id, std::mem::take(&mut *lock(&self.state)), detach, mode)
  }
  async fn run_async_step(id: u64, disposer: Option<InternalDisposer>, owner: Option<Weak<FiberInner>>, key: Option<Key>, detach: bool) -> Result<(), CoreError> {
    let res = match disposer {
      Some(InternalDisposer::User(DisposerFn::Async(f))) => catch_async_res("async disposer", f).await,
      Some(InternalDisposer::Provider { svcs, binding }) => {
        let (removed, had_deps) = svcs.unregister_binding(&binding, binding.ctx.fiber().is_ready());
        if removed {
          let _wake = DropGuard(Some(|| svcs.wake_contenders(&binding.name, binding.realm)));
          if had_deps {
            binding.wait_dependents_empty().await;
          }
        }
        Ok(())
      }
      Some(InternalDisposer::ChildFiber(fiber)) => {
        fiber.mark_disposed_and_cleanup().await;
        Ok(())
      }
      other => Self::run_sync_disposer(other, &mut SyncMode::Strict),
    };
    if detach {
      Self::detach_step(id, owner, key);
    }
    res
  }
  async fn run_async_parts(id: u64, p: EffectState, detach: bool) -> Result<(), CoreError> {
    if p.children.is_empty() {
      return Self::run_async_step(id, p.disposer, p.owner_fiber, p.owner_key, detach).await;
    }
    let mut err = None;
    for (sid, disposer, owner, key) in Self::collect_steps_from((id, p.disposer, p.owner_fiber, p.owner_key), p.children) {
      if let Err(e) = Self::run_async_step(sid, disposer, owner, key, detach).await {
        err.get_or_insert(e);
      }
    }
    err.map_or(Ok(()), Err)
  }
  async fn dispose_async(self: Arc<Self>, detach: bool) -> Result<(), CoreError> {
    if self.disposed.swap(true, Ordering::SeqCst) {
      return Ok(());
    }
    let p = std::mem::take(&mut *lock(&self.state));
    Self::run_async_parts(self.id, p, detach).await
  }
}

#[derive(Clone)]
pub struct Disposable {
  pub(super) entry: Arc<EffectEntry>,
}
impl Disposable {
  pub fn id(&self) -> u64 {
    self.entry.id
  }
  pub fn dispose_sync(&self) -> Result<(), CoreError> {
    self.entry.dispose_sync_only()
  }
  pub async fn dispose(&self) -> Result<(), CoreError> {
    if !self.entry.has_async_subtree {
      return self.entry.dispose_sync_only();
    }
    if self.entry.disposed.swap(true, Ordering::SeqCst) {
      return Ok(());
    }
    let p = std::mem::take(&mut *lock(&self.entry.state));
    if p.children.is_empty()
      && let Some(InternalDisposer::Provider { svcs, binding }) = p.disposer
    {
      let same_owner = p.owner_fiber.as_ref().is_some_and(|w| std::ptr::eq(w.as_ptr(), Arc::as_ptr(&binding.ctx.fiber().inner)));
      let inline_detach = same_owner.then(|| p.owner_key.map(|k| (k, self.entry.id))).flatten();
      let (removed, had_deps) = svcs.unregister_binding_with_detach(&binding, binding.ctx.fiber().is_ready(), inline_detach);
      if removed {
        if had_deps {
          let _wake = DropGuard(Some(|| svcs.wake_contenders(&binding.name, binding.realm)));
          binding.wait_dependents_empty().await;
        } else {
          svcs.wake_contenders(&binding.name, binding.realm);
        }
      }
      if inline_detach.is_none() {
        EffectEntry::detach_step(self.entry.id, p.owner_fiber, p.owner_key);
      }
      return Ok(());
    }
    Self::dispose_async_parts(self.entry.id, p).await
  }
  #[cold]
  fn dispose_async_parts(id: u64, p: EffectState) -> BoxFuture<'static, Result<(), CoreError>> {
    Box::pin(EffectEntry::run_async_parts(id, p, true))
  }
}

#[derive(Default)]
pub(super) struct RuntimeTracker {
  pub(super) active: AtomicUsize,
  pub(super) idle: Notify,
}
impl RuntimeTracker {
  fn enter_work(&self) {
    _ = self.active.fetch_add(1, Ordering::AcqRel)
  }
  fn exit_work(&self) {
    if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.idle.notify_waiters();
    }
  }
  fn spawn_driver<F: Future<Output = ()> + Send + 'static>(&self, fut: F) -> bool {
    tokio::runtime::Handle::try_current().map(|h| h.spawn(fut)).is_ok()
  }
  fn try_spawn_work<F: Future<Output = ()> + Send + 'static>(&self, make: impl FnOnce() -> F) -> bool {
    tokio::runtime::Handle::try_current()
      .map(|h| {
        self.enter_work();
        h.spawn(make());
      })
      .is_ok()
  }
  fn spawn(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    let t = Arc::clone(self);
    let _ = self.try_spawn_work(|| async move {
      let _g = DropGuard(Some(move || t.exit_work()));
      fut.await;
    });
  }
  pub(super) async fn wait_until(&self, notify: &Notify, pred: impl FnMut() -> bool) {
    let mut pred = pred;
    loop {
      let notified = notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if pred() {
        return;
      }
      notified.await;
    }
  }
  pub(super) async fn tick(&self) {
    if tokio::runtime::Handle::try_current().is_ok() {
      tokio::task::yield_now().await;
    }
  }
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
  fn is_ready(&self) -> bool {
    matches!(self, Self::Active | Self::Updating)
  }
  #[inline]
  fn encode(&self, disposed: bool, busy: bool) -> u8 {
    (*self as u8) | (u8::from(disposed) << 4) | (u8::from(busy) << 5)
  }
  #[inline]
  fn from_u8(v: u8) -> Self {
    [Self::Pending, Self::Loading, Self::Active, Self::Failed, Self::Disposed, Self::Unloading, Self::Updating].get((v & 0x0f) as usize).copied().unwrap_or(Self::Pending)
  }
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

struct UpdateHookEntry {
  alive: AtomicBool,
  handler: UpdateHookFn,
}
struct PendingUpdate {
  config: AnyArc,
  reply: oneshot::Sender<Result<(), CoreError>>,
}
enum ApplyOutcome {
  Done,
  DisposeEntry(Arc<EffectEntry>),
  Fail { err: CoreError, needs_cleanup: bool },
}
enum SyncFinish {
  Idle,
  Drive,
  DisposeFallback,
}
struct DisposedCleanup {
  base: Option<Context>,
  declared: Vec<String>,
  rt_id: Option<u64>,
  old_inject: Option<Arc<Inject>>,
  pending_update: Option<PendingUpdate>,
  has_prov: bool,
  contender_keys: Vec<(Arc<str>, RealmId)>,
  withheld_contender_keys: Vec<(Arc<str>, RealmId)>,
}

#[derive(Default)]
pub(super) struct FiberData {
  state: FiberState,
  generation: u64,
  requested: u64,
  observed: u64,
  pub(super) disposed: bool,
  driver_active: bool,
  live: bool,
  needs_restart: bool,
  needs_reeval: bool,
  contender_retry: bool,
  has_provider_entry: bool,
  config: Option<AnyArc>,
  pub(super) inject: Arc<Inject>,
  pub(super) runtime: Option<Arc<ComponentRuntime>>,
  pub(super) parent_disposer: Option<Disposable>,
  pub(super) ctx: Option<Context>,
  signal: Option<AbortSignal>,
  tasks_cancel: Option<AbortSignal>,
  failure: Option<CoreError>,
  disposables: Chain<Arc<EffectEntry>>,
  update_hooks: Chain<Arc<UpdateHookEntry>>,
  pub(super) provisions: RealmMap<Arc<ServiceBinding>>,
  pub(super) dependencies: RealmMap<BindingChain>,
  optional_ids: Vec<(String, Option<BindingChainIds>)>,
  pub(super) contender_keys: Vec<(Arc<str>, RealmId)>,
  withheld_contender_keys: Vec<(Arc<str>, RealmId)>,
  pending_update: Option<PendingUpdate>,
}
struct CleanupParts {
  signal: Option<AbortSignal>,
  tasks_cancel: Option<AbortSignal>,
  disposables: Chain<Arc<EffectEntry>>,
  provisions: RealmMap<Arc<ServiceBinding>>,
  deps: RealmMap<BindingChain>,
}
impl FiberData {
  fn is_running(&self) -> bool {
    !self.disposed && matches!(self.state, FiberState::Loading | FiberState::Active | FiberState::Updating)
  }
  fn is_busy(&self) -> bool {
    self.driver_active || self.needs_restart || self.needs_reeval || self.pending_update.is_some()
  }
  fn take_cleanup_parts(&mut self) -> CleanupParts {
    self.live = false;
    self.optional_ids.clear();
    CleanupParts {
      signal: self.signal.take(),
      tasks_cancel: self.tasks_cancel.take(),
      disposables: std::mem::take(&mut self.disposables),
      provisions: std::mem::take(&mut self.provisions),
      deps: std::mem::take(&mut self.dependencies),
    }
  }
}
impl Drop for FiberInner {
  fn drop(&mut self) {
    let keys = std::mem::take(&mut self.data.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner).contender_keys);
    if !keys.is_empty() {
      self.root.services.remove_contender(self.id, &keys);
    }
  }
}
impl PartialEq for Fiber {
  fn eq(&self, other: &Self) -> bool {
    self.inner.id == other.inner.id
  }
}
impl Eq for Fiber {}

pub(super) struct FiberInner {
  id: u64,
  is_root: bool,
  root: Arc<RootState>,
  pub(super) parent: Option<Context>,
  ancestor_ids: IdPath,
  options: FiberOptions,
  state_bits: AtomicU8,
  generation: AtomicU64,
  active_tasks: AtomicUsize,
  settle_waiters: AtomicUsize,
  tasks_notify: Notify,
  settle_notify: Notify,
  pub(super) data: RwLock<FiberData>,
  pub(super) adm_cache: ArcSwapOption<FiberAdmCache>,
}
impl FiberInner {
  fn remove_disposable(&self, key: Key, id: u64) {
    let mut d = write(&self.data);
    if d.disposables.get(key).is_some_and(|e| e.id == id) {
      d.disposables.remove(key);
    }
  }
  fn exit_task(&self) {
    if self.active_tasks.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.tasks_notify.notify_waiters();
    }
  }
}

#[derive(Clone)]
pub struct Fiber {
  pub(super) inner: Arc<FiberInner>,
}
impl_debug! {
  Disposable: |s, f| f.debug_struct("Disposable").field("id", &s.entry.id).field("label", &s.entry.label).finish();
  Fiber: |s, f| f.debug_struct("Fiber").field("id", &s.id()).field("name", &s.name()).field("state", &s.state()).finish();
}

impl Fiber {
  fn build(id: u64, is_root: bool, root: Arc<RootState>, parent: Option<Context>, options: FiberOptions, data: FiberData) -> Self {
    let ancestor_ids = parent.as_ref().map_or_else(|| IdPath::single(id), |p| p.fiber().inner.ancestor_ids.push(id));
    let (state_bits, generation) = (AtomicU8::new(data.state.encode(data.disposed, data.is_busy())), AtomicU64::new(data.generation));
    Self {
      inner: Arc::new(FiberInner {
        id,
        is_root,
        root,
        parent,
        ancestor_ids,
        options,
        state_bits,
        generation,
        active_tasks: AtomicUsize::new(0),
        settle_waiters: AtomicUsize::new(0),
        tasks_notify: Notify::new(),
        settle_notify: Notify::new(),
        data: RwLock::new(data),
        adm_cache: ArcSwapOption::empty(),
      }),
    }
  }
  pub(super) fn new_root(root: Arc<RootState>) -> Self {
    Self::build(0, true, root, None, FiberOptions::default(), FiberData { state: FiberState::Active, generation: 1, config: Some(unit_arc()), ..FiberData::default() })
  }
  pub(super) fn new_child(root: Arc<RootState>, parent: Context, options: FiberOptions, config: AnyArc, inject: Arc<Inject>, runtime: Arc<ComponentRuntime>) -> Self {
    Self::build(
      NEXT_FIBER_ID.fetch_add(1, Ordering::Relaxed),
      false,
      root,
      Some(parent),
      options,
      FiberData { state: FiberState::Pending, config: Some(config), inject, runtime: Some(runtime), ..FiberData::default() },
    )
  }
  pub fn id(&self) -> u64 {
    self.inner.id
  }
  pub fn is_root(&self) -> bool {
    self.inner.is_root
  }
  pub fn name(&self) -> String {
    if self.inner.is_root { "root".to_owned() } else { read(&self.inner.data).runtime.as_deref().and_then(|r| r.name.as_deref()).map_or_else(|| format!("fiber#{}", self.inner.id), str::to_owned) }
  }
  pub(super) fn name_arc(&self) -> Arc<str> {
    if self.inner.is_root { Arc::clone(&ROOT_NAME) } else { read(&self.inner.data).runtime.as_deref().and_then(|r| r.name.clone()).unwrap_or_else(|| Arc::from(format!("fiber#{}", self.inner.id))) }
  }
  pub fn parent(&self) -> Option<Context> {
    self.inner.parent.clone()
  }
  pub fn config(&self) -> AnyArc {
    read(&self.inner.data).config.clone().unwrap_or_else(unit_arc)
  }
  pub fn inject(&self) -> Inject {
    (*read(&self.inner.data).inject).clone()
  }
  pub fn state(&self) -> FiberState {
    FiberState::from_u8(self.inner.state_bits.load(Ordering::Acquire))
  }
  pub fn generation(&self) -> u64 {
    self.inner.generation.load(Ordering::Acquire)
  }
  pub fn is_ready(&self) -> bool {
    (self.inner.state_bits.load(Ordering::Acquire) & 0x0b) == 2
  }
  pub fn is_disposed(&self) -> bool {
    (self.inner.state_bits.load(Ordering::Acquire) & 0x10) != 0
  }
  pub fn begin_dispose(&self) {
    if self.is_root() {
      return;
    }
    let mut d = write(&self.inner.data);
    if !d.disposed {
      d.disposed = true;
      self.sync_bits(&d);
    }
  }
  pub fn ctx(&self) -> Context {
    let d = read(&self.inner.data);
    d.ctx.clone().unwrap_or_else(|| self.make_ctx(d.generation))
  }
  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.effect_in_context(&self.ctx(), setup, label)
  }
  pub(super) fn effect_in_context<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, ctx: &Context, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.effect_with_label(ctx, setup, label.map(EffectLabel::from_str))
  }
  pub(super) fn effect_with_label<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, ctx: &Context, setup: F, label: Option<EffectLabel>) -> Result<Disposable, CoreError> {
    self.effect_with_entry(ctx, || Ok(EffectEntry::from_output(catch_sync(label.as_ref().map_or("effect", EffectLabel::as_str), setup)?, label, Some(Arc::downgrade(&self.inner)))))
  }
  pub(super) fn attach_child_fiber(&self, ctx: &Context, child: Fiber) -> Result<Disposable, CoreError> {
    let mut d = write(&self.inner.data);
    self.ensure_running_gen_locked(&d, ctx.generation(), false)?;
    Ok(self.push_internal_disposable(&mut d, InternalDisposer::ChildFiber(child), Some(EffectLabel::Borrowed("fiber"))))
  }
  pub(super) fn attach_event_hook(&self, ctx: &Context, bus: Arc<EventBus>, entry: Arc<HookEntry>, label: EffectLabel) -> Result<Disposable, CoreError> {
    self.assert_running_generation(ctx.generation())?;
    let mut d = write(&self.inner.data);
    self.ensure_running_gen_locked(&d, ctx.generation(), true)?;
    Ok(self.push_internal_disposable(&mut d, InternalDisposer::EventHook { bus, entry }, Some(label)))
  }
  pub(super) fn effect_sync_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, ctx: &Context, f: F) -> Result<Disposable, CoreError> {
    self.assert_running_generation(ctx.generation())?;
    let mut d = write(&self.inner.data);
    self.ensure_running_gen_locked(&d, ctx.generation(), true)?;
    Ok(self.push_internal_disposable(&mut d, InternalDisposer::User(DisposerFn::Sync(Box::new(f))), Some(EffectLabel::Borrowed("dispose"))))
  }
  pub(super) fn trigger_reevaluate(&self) {
    if !self.inner.is_root {
      self.poke_and_notify(|d| {
        !d.disposed && {
          d.needs_reeval = true;
          true
        }
      });
    }
  }
  pub(super) fn is_ancestor_of(&self, other: &Fiber) -> bool {
    let (a, b) = (self.inner.ancestor_ids.as_slice(), other.inner.ancestor_ids.as_slice());
    Arc::ptr_eq(&self.inner.root, &other.inner.root) && a.len() <= b.len() && b[a.len() - 1] == self.inner.id
  }
  pub(super) fn is_active_or_unloading(&self) -> bool {
    let b = self.inner.state_bits.load(Ordering::Acquire);
    let st = b & 0x0f;
    ((b & 0x10) == 0 && (st == 1 || st == 2 || st == 6)) || st == 5
  }
  fn sync_bits(&self, d: &FiberData) {
    self.inner.state_bits.store(d.state.encode(d.disposed, d.is_busy()), Ordering::Release)
  }
  fn deadline(&self, apply: bool) -> Deadline {
    start_deadline(if apply { self.inner.options.apply_timeout } else { self.inner.options.dispose_timeout }.or(Some(DEFAULT_TIMEOUT)))
  }
  fn set_state(&self, st: FiberState) -> bool {
    self.set_state_locked(&mut write(&self.inner.data), st)
  }
  fn set_state_locked(&self, d: &mut FiberData, st: FiberState) -> bool {
    let ch = d.state.is_ready() != st.is_ready();
    d.state = st;
    self.sync_bits(d);
    ch
  }
  fn set_pending_reeval(&self, reeval: bool) {
    let mut d = write(&self.inner.data);
    if !d.disposed {
      d.needs_reeval |= reeval;
      self.set_state_locked(&mut d, FiberState::Pending);
    }
  }
  fn report_if_err(&self, r: Result<(), CoreError>) {
    if let Err(e) = r {
      self.ctx().report_error(e);
    }
  }
  fn notify_settle(&self) {
    if self.inner.settle_waiters.load(Ordering::Acquire) > 0 {
      self.inner.settle_notify.notify_waiters();
    }
  }
  fn make_ctx(&self, g: u64) -> Context {
    self.inner.parent.as_ref().map_or_else(|| Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone()), |p| p.set_child_fiber(self.clone(), g))
  }
  fn timeout_err(&self, phase: &str, d: Duration) -> CoreError {
    CoreError::Timeout { component: Some(self.name()), phase: phase.to_owned(), timeout_ms: Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX)) }
  }
  fn post_update_outcome(&self) -> Result<(), CoreError> {
    let d = read(&self.inner.data);
    if d.disposed { Err(CoreError::Disposed) } else { d.failure.clone().map_or(Ok(()), Err) }
  }
  fn attach_disposable_locked(&self, d: &mut FiberData, gen_id: u64, entry: &Arc<EffectEntry>) -> bool {
    d.is_running() && (self.is_root() || d.generation == gen_id) && {
      lock(&entry.state).owner_key = Some(d.disposables.push_back(Arc::clone(entry)));
      true
    }
  }
  fn complete_disposed(&self, clear_driver: bool) {
    let c = self.extract_disposed_locked(&mut write(&self.inner.data), clear_driver);
    self.finish_disposed_cleanup(c);
  }
  fn clear_dependencies(&self) {
    let deps = {
      let mut d = write(&self.inner.data);
      d.live = false;
      d.optional_ids.clear();
      std::mem::take(&mut d.dependencies)
    };
    deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
  }
  fn notify_provisions_if(&self, notify: bool) {
    if notify {
      let (provs, svcs): (Vec<_>, _) = (read(&self.inner.data).provisions.values().cloned().collect(), &self.inner.root.services);
      provs.into_iter().filter(|b| svcs.has_binding_id(&b.name, b.realm, b.id)).for_each(|b| svcs.notify_service_change(&b.ctx, &b.name, b.realm));
    }
  }
  fn detach_provisions_from_providers(&self, provisions: &RealmMap<Arc<ServiceBinding>>) {
    if !provisions.is_empty() {
      provisions.values().for_each(|b| self.inner.root.bump_adm_service_hashed(b.name_hash));
      if !self.is_root() {
        let mut idx = write(&self.inner.root.components.providers);
        provisions.values().for_each(|b| idx.remove(self.id(), &b.name));
      }
    }
  }
  fn enter_task(&self) -> DropGuard<impl FnOnce() + 'static> {
    self.inner.active_tasks.fetch_add(1, Ordering::AcqRel);
    let f = self.clone();
    DropGuard(Some(move || f.inner.exit_task()))
  }
  fn can_dispose_sync_tree(&self, depth: usize) -> bool {
    depth <= 64 && {
      let d = read(&self.inner.data);
      d.state == FiberState::Disposed
        || (!d.driver_active
          && !d.disposed
          && self.inner.active_tasks.load(Ordering::Acquire) == 0
          && d.provisions.is_empty()
          && d.disposables.iter().all(|(_, e)| e.is_sync_disposable(Some(Some(depth + 1)))))
    }
  }
  fn reuse_or_make_ctx(&self, d: &mut FiberData, gen_id: u64) -> Context {
    if let Some(ex) = d.ctx.as_mut() {
      if ex.generation() == gen_id {
        return ex.clone();
      } else if let Some(inner) = Arc::get_mut(&mut ex.inner) {
        inner.generation = gen_id;
        return ex.clone();
      }
    }
    let ctx = self.make_ctx(gen_id);
    d.ctx = Some(ctx.clone());
    ctx
  }
  fn spawn_driver_or_rollback<F: Future<Output = ()> + Send + 'static>(&self, fut: F) -> bool {
    self.inner.root.runtime.spawn_driver(fut) || {
      let mut d = write(&self.inner.data);
      let was = std::mem::replace(&mut d.driver_active, false);
      self.sync_bits(&d);
      drop(d);
      if was {
        self.inner.root.runtime.exit_work();
      }
      false
    }
  }
  fn run_sync_fallback_cleanup(&self, p: CleanupParts, complete: bool) {
    let mut p = p;
    if !p.provisions.is_empty() {
      self.detach_provisions_from_providers(&p.provisions);
      p.provisions.values().for_each(|b| _ = self.inner.root.services.unregister_binding(b, false));
    }
    p.signal.into_iter().chain(p.tasks_cancel).for_each(|sig| sig.trigger(None));
    while let Some(entry) = p.disposables.pop_back() {
      self.report_if_err(entry.dispose_sync_inner(false, &mut SyncMode::Fallback));
    }
    p.deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
    if !p.provisions.is_empty() {
      p.provisions.values().for_each(|b| self.inner.root.services.wake_contenders(&b.name, b.realm));
    }
    if complete {
      self.complete_disposed(true);
    }
  }
  fn dispose_sync_fallback(&self) {
    let parts = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return;
      } else if d.driver_active {
        d.disposed = true;
        d.requested += 1;
        self.sync_bits(&d);
        return;
      }
      (d.disposed, d.needs_restart, d.needs_reeval, d.driver_active, d.parent_disposer) = (true, false, false, true, None);
      d.requested += 1;
      self.set_state_locked(&mut d, FiberState::Unloading);
      d.take_cleanup_parts()
    };
    self.run_sync_fallback_cleanup(parts, true);
  }
  fn finish_sync_driver_locked(&self, d: &mut FiberData) -> SyncFinish {
    let has_work = d.needs_restart || d.needs_reeval || d.pending_update.is_some() || (d.disposed && d.state != FiberState::Disposed);
    if has_work && tokio::runtime::Handle::try_current().is_ok() {
      self.inner.root.runtime.enter_work();
      SyncFinish::Drive
    } else if d.disposed && d.state != FiberState::Disposed {
      self.set_state_locked(d, FiberState::Unloading);
      SyncFinish::DisposeFallback
    } else {
      (d.driver_active, d.observed) = (false, d.requested);
      self.sync_bits(d);
      SyncFinish::Idle
    }
  }
  fn complete_sync_finish(&self, finish: SyncFinish) {
    match finish {
      SyncFinish::Drive => {
        let f = self.clone();
        let _ = self.spawn_driver_or_rollback(async move { f.drive().await });
      }
      SyncFinish::DisposeFallback => {
        let p = write(&self.inner.data).take_cleanup_parts();
        self.run_sync_fallback_cleanup(p, true);
      }
      SyncFinish::Idle => self.notify_settle(),
    }
  }
  fn begin_apply_run(&self, d: &mut FiberData) -> (Context, AnyArc, Option<Arc<ComponentRuntime>>) {
    d.generation += 1;
    d.live = true;
    self.inner.generation.store(d.generation, Ordering::Release);
    let run_ctx = self.reuse_or_make_ctx(d, d.generation);
    (d.signal, d.failure) = (None, None);
    self.set_state_locked(d, FiberState::Loading);
    (run_ctx, d.config.clone().unwrap_or_else(unit_arc), d.runtime.clone())
  }
  fn push_internal_disposable(&self, d: &mut FiberData, disposer: InternalDisposer, label: Option<EffectLabel>) -> Disposable {
    let (ow, mut out) = (Some(Arc::downgrade(&self.inner)), None);
    d.disposables.push_back_with(|key| {
      let e = EffectEntry::from_internal(disposer, label, ow, Some(key));
      out = Some(Arc::clone(&e));
      e
    });
    Disposable { entry: out.unwrap_or_else(|| EffectEntry::from_output(EffectOutput::None, None, None)) }
  }
  fn ensure_running_gen_locked(&self, d: &FiberData, gen_id: u64, stale_on_stopped: bool) -> Result<(), CoreError> {
    if !d.is_running() {
      Err(if stale_on_stopped {
        CoreError::StaleContext { expected: d.generation, actual: gen_id }
      } else if d.disposed {
        CoreError::Disposed
      } else {
        CoreError::NotRunning
      })
    } else if !self.is_root() && d.generation != gen_id {
      Err(CoreError::StaleContext { expected: d.generation, actual: gen_id })
    } else {
      Ok(())
    }
  }
  #[inline]
  pub(super) fn assert_running_generation(&self, g: u64) -> Result<(), CoreError> {
    let bits = self.inner.state_bits.load(Ordering::Acquire);
    if (bits & 0x10) != 0 {
      return Err(CoreError::Disposed);
    }
    if !matches!(bits & 0x0f, 1 | 2 | 6) {
      return Err(CoreError::NotRunning);
    }
    if !self.is_root() {
      let cur = self.inner.generation.load(Ordering::Acquire);
      if cur != g {
        return Err(CoreError::StaleContext { expected: cur, actual: g });
      }
    }
    Ok(())
  }
  pub(super) fn retry_contender(&self) {
    if !self.inner.is_root {
      self.poke_and_notify(|d| {
        if d.disposed {
          false
        } else if matches!(d.failure, Some(CoreError::AlreadyRegistered { .. })) {
          (d.failure, d.needs_reeval, d.contender_retry) = (None, true, false);
          true
        } else {
          d.contender_retry |= d.state == FiberState::Loading;
          false
        }
      });
    }
  }
  pub(super) fn remove_provision(&self, b: &ServiceBinding, detach: Option<(Key, u64)>) {
    let removed = {
      let mut d = write(&self.inner.data);
      if let Some((key, id)) = detach
        && d.disposables.get(key).is_some_and(|e| e.id == id)
      {
        d.disposables.remove(key);
      }
      d.provisions.get(&b.name, b.realm).is_some_and(|c| c.id == b.id) && d.provisions.remove(&b.name, b.realm).is_some()
    };
    if removed {
      self.inner.root.bump_adm_service_hashed(b.name_hash);
      if !self.is_root() {
        write(&self.inner.root.components.providers).remove(self.id(), &b.name);
      }
    }
  }
  fn unregister_providers_and_watchers(&self, declared: &[String], rm: bool, base: Option<&Context>, old_inj: Option<&Inject>) {
    if !self.is_root() {
      if let (Some(base), Some(inj)) = (base, old_inj) {
        self.inner.root.services.update_watchers(self, base, inj, &Inject::empty());
      }
      if rm || !declared.is_empty() {
        let mut idx = write(&self.inner.root.components.providers);
        declared.iter().for_each(|svc| idx.remove(self.id(), svc));
        idx.fibers.remove(&self.id());
      }
    }
  }
  pub(super) fn provides_in_realm(&self, name: &str, realm: RealmId) -> bool {
    let ctx = {
      let d = read(&self.inner.data);
      if d.provisions.contains(name, realm) {
        return true;
      } else if !d.runtime.as_ref().is_some_and(|rt| rt.provide_set.contains(name)) {
        return false;
      }
      d.ctx.clone()
    };
    ctx.unwrap_or_else(|| self.ctx()).realm_id(name) == realm
  }
  fn poke_and_notify(&self, f: impl FnOnce(&mut FiberData) -> bool) {
    let spawn = {
      let mut d = write(&self.inner.data);
      if !f(&mut d) {
        return;
      }
      d.requested += 1;
      let start = !std::mem::replace(&mut d.driver_active, true);
      self.sync_bits(&d);
      start && {
        self.inner.root.runtime.enter_work();
        true
      }
    };
    if spawn {
      let fiber = self.clone();
      let _ = self.spawn_driver_or_rollback(async move { fiber.drive().await });
    }
  }
  pub fn restart(&self) -> Result<(), CoreError> {
    let mut disposed = false;
    self.poke_and_notify(|d| {
      disposed = d.disposed;
      !disposed && {
        (d.failure, d.needs_restart, d.needs_reeval) = (None, true, true);
        true
      }
    });
    if disposed { Err(CoreError::Disposed) } else { Ok(()) }
  }
  pub(super) fn spawn(&self, fut: BoxFuture<'static, ()>) {
    if self.is_root() {
      return self.inner.root.runtime.spawn(fut);
    }
    let (cancel, guard) = {
      let mut d = write(&self.inner.data);
      if d.disposed || d.state == FiberState::Disposed {
        return;
      }
      (d.tasks_cancel.get_or_insert_with(|| AbortSignal { inner: AbortInner::new(false) }).clone(), self.enter_task())
    };
    self.inner.root.runtime.spawn(Box::pin(async move {
      let _g = guard;
      let _ = futures_util::future::select(fut, std::pin::pin!(cancel.aborted())).await;
    }));
  }
  pub fn task<T: Send + 'static, Fut: Future<Output = T> + Send + 'static>(&self, fut: Fut) -> Result<BoxFuture<'static, T>, CoreError> {
    let guard = {
      let d = read(&self.inner.data);
      if d.disposed || d.state == FiberState::Disposed {
        return Err(CoreError::Disposed);
      } else if !d.is_running() {
        return Err(CoreError::NotRunning);
      }
      self.enter_task()
    };
    Ok(Box::pin(async move {
      let _g = guard;
      fut.await
    }))
  }
  fn record_failure(&self, err: CoreError) {
    let err = err.with_fiber(&self.name());
    let mut d = write(&self.inner.data);
    if d.disposed {
      return;
    }
    if std::mem::take(&mut d.contender_retry) && matches!(err, CoreError::AlreadyRegistered { .. }) {
      (d.failure, d.needs_reeval) = (None, true);
      return;
    }
    d.failure = Some(err.clone());
    self.set_state_locked(&mut d, FiberState::Failed);
    drop(d);
    self.ctx().report_error(err);
  }
  pub fn signal(&self) -> AbortSignal {
    {
      let d = read(&self.inner.data);
      if !d.is_running() {
        return AbortSignal { inner: AbortInner::new(true) };
      } else if let Some(sig) = &d.signal {
        return sig.clone();
      }
    }
    let mut d = write(&self.inner.data);
    if !d.is_running() { AbortSignal { inner: AbortInner::new(true) } } else { d.signal.get_or_insert_with(|| AbortSignal { inner: AbortInner::new(false) }).clone() }
  }
  pub fn snapshot(&self) -> FiberSnapshot {
    let (state, reason, pi) = {
      let d = read(&self.inner.data);
      (d.state, d.failure.as_ref().map(ToString::to_string), (d.state == FiberState::Pending).then(|| (d.ctx.clone(), d.generation, Arc::clone(&d.inject))))
    };
    match state {
      FiberState::Pending => {
        let (ctx_opt, gid, inj) = pi.unwrap_or_else(|| (None, self.generation(), Arc::default()));
        let base = ctx_opt.unwrap_or_else(|| self.make_ctx(gid));
        FiberSnapshot::Pending { missing: inj.required_names().filter(|dep| self.inner.root.services.lookup_slot(dep, base.realm_id(dep), &base, true).is_none()).map(str::to_owned).collect() }
      }
      FiberState::Loading => FiberSnapshot::Loading,
      FiberState::Active => FiberSnapshot::Active,
      FiberState::Failed => FiberSnapshot::Failed { reason: reason.unwrap_or_else(|| "fiber failed".to_owned()) },
      FiberState::Disposed => FiberSnapshot::Disposed,
      FiberState::Unloading => FiberSnapshot::Unloading,
      FiberState::Updating => FiberSnapshot::Updating,
    }
  }
  pub(super) fn effect_with_entry<F: FnOnce() -> Result<Arc<EffectEntry>, CoreError>>(&self, ctx: &Context, setup: F) -> Result<Disposable, CoreError> {
    self.assert_running_generation(ctx.generation())?;
    let entry = setup()?;
    let stale_gen = {
      let mut d = write(&self.inner.data);
      (!self.attach_disposable_locked(&mut d, ctx.generation(), &entry)).then_some(d.generation)
    };
    if let Some(cur) = stale_gen {
      if !entry.is_sync_disposable(None) {
        let f = self.clone();
        self.inner.root.runtime.spawn(Box::pin(async move { f.report_if_err(entry.dispose_async(true).await) }));
      } else {
        self.report_if_err(entry.dispose_sync_only());
      }
      return Err(CoreError::StaleContext { expected: cur, actual: ctx.generation() });
    }
    Ok(Disposable { entry })
  }
  pub fn dispose(&self) -> impl Future<Output = Result<(), CoreError>> + Send + 'static {
    let f = self.clone();
    async move { if !f.is_root() && f.try_dispose_sync_into(true, false) { Ok(()) } else { f.dispose_async_slow().await } }
  }
  fn extract_disposed_locked(&self, d: &mut FiberData, clear_driver: bool) -> DisposedCleanup {
    (d.live, d.needs_reeval, d.needs_restart, d.observed) = (false, false, false, d.requested);
    if clear_driver {
      d.driver_active = false;
    }
    let (has_prov, pending_update, contender_keys, withheld_contender_keys) =
      (std::mem::take(&mut d.has_provider_entry), d.pending_update.take(), std::mem::take(&mut d.contender_keys), std::mem::take(&mut d.withheld_contender_keys));
    self.set_state_locked(d, FiberState::Disposed);
    let (base, declared, rt_id, old_inject) = if self.is_root() {
      (None, Vec::new(), None, None)
    } else {
      let (decl, old_inj) = (d.runtime.as_ref().map(|r| r.provide.clone()).unwrap_or_default(), std::mem::take(&mut d.inject));
      let base = (!old_inj.is_empty()).then(|| d.ctx.take().unwrap_or_else(|| self.make_ctx(d.generation)));
      (d.config, d.ctx, d.failure) = (None, None, None);
      let rt_id = d.runtime.take().and_then(|r| r.remove_fiber(self.id()).then_some(r.id));
      (base, decl, rt_id, (!old_inj.is_empty()).then_some(old_inj))
    };
    DisposedCleanup { base, declared, rt_id, old_inject, pending_update, has_prov, contender_keys, withheld_contender_keys }
  }
  fn finish_disposed_cleanup(&self, c: DisposedCleanup) {
    if c.old_inject.is_some() || c.has_prov {
      self.inner.root.bump_adm_structural();
    }
    drop(c.pending_update);
    if !c.contender_keys.is_empty() {
      self.inner.root.services.remove_contender(self.id(), &c.contender_keys);
    }
    if let Some(id) = c.rt_id {
      self.inner.root.components.prune_runtime_if_empty(id, None);
    }
    self.unregister_providers_and_watchers(&c.declared, c.has_prov, c.base.as_ref(), c.old_inject.as_deref());
    if !c.withheld_contender_keys.is_empty() {
      c.withheld_contender_keys.iter().for_each(|(name, realm)| self.inner.root.services.wake_contenders(name, *realm));
    }
    self.notify_settle();
  }
  fn take_inline_driver(&self) -> Option<BoxFuture<'_, ()>> {
    let bits = self.inner.state_bits.load(Ordering::Acquire);
    if (bits & 0x20) == 0 && (self.is_root() || (bits & 0x10) == 0 || (bits & 0x0f) == FiberState::Disposed as u8) {
      return None;
    }
    let ok = {
      let mut d = write(&self.inner.data);
      let hw = d.needs_restart || d.needs_reeval || d.pending_update.is_some() || (!self.is_root() && d.disposed && d.state != FiberState::Disposed);
      !d.driver_active && hw && {
        d.driver_active = true;
        self.sync_bits(&d);
        self.inner.root.runtime.enter_work();
        true
      }
    };
    ok.then(|| Box::pin(self.drive()) as BoxFuture<'_, ()>)
  }
  async fn wait_settle(&self, pred: impl FnMut() -> bool) {
    let w = &self.inner.settle_waiters;
    w.fetch_add(1, Ordering::AcqRel);
    let _g = DropGuard(Some(|| _ = w.fetch_sub(1, Ordering::AcqRel)));
    self.inner.root.runtime.wait_until(&self.inner.settle_notify, pred).await;
  }
  pub async fn await_active(&self) -> Result<(), CoreError> {
    if (self.inner.state_bits.load(Ordering::Acquire) & 0x3f) == FiberState::Active as u8 { Ok(()) } else { self.await_active_slow().await }
  }
  async fn handle_apply_outcome(&self, run_gen: u64, rt: &ComponentRuntime, res: Result<EffectOutput, CoreError>) {
    match self.commit_apply_result(run_gen, rt, res, false).0 {
      ApplyOutcome::DisposeEntry(entry) => {
        if let Some(err) = self.dispose_effect_entry(entry, || self.deadline(false)).await {
          self.ctx().report_error(err);
        }
      }
      ApplyOutcome::Fail { err, needs_cleanup } => {
        if needs_cleanup {
          let _ = self.cleanup_effects_and_deps(false).await;
        }
        self.record_failure(err);
      }
      ApplyOutcome::Done => {}
    }
  }
  async fn execute_committed_apply(&self, run_ctx: Context, config: AnyArc, runtime: Option<Arc<ComponentRuntime>>) {
    let Some(rt) = runtime else { return self.notify_provisions_if(self.set_state(FiberState::Active)) };
    let run_gen = run_ctx.generation();
    let res = match &rt.executor {
      ComponentExecutor::Sync(f) => {
        let (f, _g) = (Arc::clone(f), push_active_apply(self));
        catch_sync("component apply", move || f(run_ctx, config))
      }
      ComponentExecutor::Async(exec) => {
        let exec = Arc::clone(exec);
        scope_active_apply(self, run_before(self.deadline(true), catch_async_res("component apply", || exec(run_ctx.clone(), config)))).await.unwrap_or_else(|d| Err(self.timeout_err("apply", d)))
      }
    };
    self.handle_apply_outcome(run_gen, &rt, res).await;
  }
  async fn execute_update_restart(&self) -> Result<(), CoreError> {
    if self.is_root() {
      self.set_state(FiberState::Active);
      return Ok(());
    }
    {
      let mut d = write(&self.inner.data);
      (d.failure, d.needs_restart, d.needs_reeval) = (None, true, true);
    }
    self.step_stop().await;
    self.run_steps(true).await;
    self.post_update_outcome()
  }
  fn commit_apply_result(&self, run_gen: u64, rt: &ComponentRuntime, res: Result<EffectOutput, CoreError>, finish_sync: bool) -> (ApplyOutcome, SyncFinish) {
    match res {
      Ok(output) => {
        if !matches!(output, EffectOutput::None) {
          let entry = EffectEntry::from_output(output, Some(EffectLabel::Borrowed("component")), Some(Arc::downgrade(&self.inner)));
          if !self.attach_disposable_locked(&mut write(&self.inner.data), run_gen, &entry) {
            return (ApplyOutcome::DisposeEntry(entry), SyncFinish::Idle);
          }
        }
        if !rt.provide.is_empty() {
          let d = read(&self.inner.data);
          let missing: Vec<_> = if d.disposed { Vec::new() } else { rt.provide.iter().filter(|p| !d.provisions.contains_name(p)).cloned().collect() };
          drop(d);
          if !missing.is_empty() {
            return (
              ApplyOutcome::Fail { err: CoreError::custom(format!("component `{}` did not provide declared service(s): {}", self.name(), missing.join(", "))), needs_cleanup: true },
              SyncFinish::Idle,
            );
          }
        }
        let (notify, finish) = {
          let mut d = write(&self.inner.data);
          let became_active = !d.disposed && !d.needs_restart && {
            d.contender_retry = false;
            d.withheld_contender_keys.clear();
            self.set_state_locked(&mut d, FiberState::Active)
          };
          (became_active && !d.provisions.is_empty(), if finish_sync { self.finish_sync_driver_locked(&mut d) } else { SyncFinish::Idle })
        };
        self.notify_provisions_if(notify);
        (ApplyOutcome::Done, finish)
      }
      Err(err) => {
        let (disposed, needs_cleanup, finish) = {
          let mut d = write(&self.inner.data);
          let cleanup = !d.disposables.is_empty()
            || d.signal.is_some()
            || d.tasks_cancel.is_some()
            || !d.provisions.is_empty()
            || !d.dependencies.is_empty()
            || self.inner.active_tasks.load(Ordering::Acquire) > 0;
          if !d.disposed && !cleanup {
            d.live = false;
          }
          let finish = if d.disposed && finish_sync { self.finish_sync_driver_locked(&mut d) } else { SyncFinish::Idle };
          (d.disposed, cleanup, finish)
        };
        if disposed { (ApplyOutcome::Done, finish) } else { (ApplyOutcome::Fail { err, needs_cleanup }, SyncFinish::Idle) }
      }
    }
  }
  pub(super) fn finish_mount(&self, fiber_ctx: Context, parent_disposer: Disposable) {
    let fast_setup = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      (d.ctx, d.parent_disposer) = (Some(fiber_ctx), Some(parent_disposer));
      if d.inject.is_empty() && !d.driver_active && d.runtime.is_some() {
        d.driver_active = true;
        let (run_ctx, config, rt) = self.begin_apply_run(&mut d);
        rt.map(|rt| (run_ctx, config, rt))
      } else {
        None
      }
    };
    let Some((run_ctx, config, rt)) = fast_setup else {
      return self.poke_and_notify(|d| {
        !d.disposed && {
          d.needs_reeval = true;
          true
        }
      });
    };
    let run_gen = run_ctx.generation();
    let res = match &rt.executor {
      ComponentExecutor::Sync(f) => {
        let _g = push_active_apply(self);
        catch_sync("component apply", || f(run_ctx, config))
      }
      ComponentExecutor::Async(_) => return self.finish_mount_async(run_ctx, config, rt, run_gen),
    };
    if let Some(finish) = self.finish_apply_outcome(run_gen, &rt, res) {
      self.complete_sync_finish(finish);
    }
  }
  #[inline(never)]
  fn finish_mount_async(&self, run_ctx: Context, config: AnyArc, rt: Arc<ComponentRuntime>, run_gen: u64) {
    let ComponentExecutor::Async(exec) = &rt.executor else { return };
    let _g = push_active_apply(self);
    let res = match catch_sync("component apply", || Ok(exec(run_ctx, config))) {
      Err(e) => {
        drop(_g);
        Err(e)
      }
      Ok(mut fut) => {
        let poll_res = std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(&mut TaskContext::from_waker(Waker::noop()))));
        drop(_g);
        match poll_res {
          Ok(Poll::Ready(res)) => res,
          Err(p) => Err(CoreError::from_panic(p, "component apply")),
          Ok(Poll::Pending) => {
            let (fiber, rt_c) = (self.clone(), Arc::clone(&rt));
            if self.inner.root.runtime.try_spawn_work(move || async move {
              let res = match scope_active_apply(&fiber, run_before(fiber.deadline(true), AssertUnwindSafe(fut).catch_unwind())).await {
                Ok(Ok(r)) => r,
                Ok(Err(p)) => Err(CoreError::from_panic(p, "component apply")),
                Err(d) => Err(fiber.timeout_err("apply", d)),
              };
              fiber.handle_apply_outcome(run_gen, &rt_c, res).await;
              fiber.drive().await;
            }) {
              return;
            }
            Err(CoreError::custom("async component apply requires an active Tokio runtime"))
          }
        }
      }
    };
    if let Some(finish) = self.finish_apply_outcome(run_gen, &rt, res) {
      self.complete_sync_finish(finish);
    }
  }
  fn finish_apply_outcome(&self, run_gen: u64, rt: &ComponentRuntime, res: Result<EffectOutput, CoreError>) -> Option<SyncFinish> {
    match self.commit_apply_result(run_gen, rt, res, true) {
      (ApplyOutcome::Done, finish) => return Some(finish),
      (ApplyOutcome::DisposeEntry(entry), _) => {
        let (fiber, e_spawn) = (self.clone(), Arc::clone(&entry));
        if self.inner.root.runtime.try_spawn_work(move || async move {
          if let Some(err) = fiber.dispose_effect_entry(e_spawn, || fiber.deadline(false)).await {
            fiber.ctx().report_error(err);
          }
          fiber.drive().await;
        }) {
          return None;
        }
        self.report_if_err(entry.dispose_sync_inner(true, &mut SyncMode::Fallback));
      }
      (ApplyOutcome::Fail { err, needs_cleanup }, _) => {
        if !needs_cleanup {
          self.record_failure(err);
        } else {
          let (fiber, err_c) = (self.clone(), err.clone());
          if self.inner.root.runtime.try_spawn_work(move || async move {
            let _ = fiber.cleanup_effects_and_deps(false).await;
            fiber.record_failure(err_c);
            fiber.drive().await;
          }) {
            return None;
          }
          let parts = write(&self.inner.data).take_cleanup_parts();
          self.run_sync_fallback_cleanup(parts, false);
          self.record_failure(err);
        }
      }
    }
    Some(self.finish_sync_driver_locked(&mut write(&self.inner.data)))
  }
  pub(super) fn attach_provider(&self, ctx: &Context, svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding>, label: EffectLabel) -> Result<Disposable, CoreError> {
    let (n, r, h) = (Arc::clone(&binding.name), binding.realm, binding.name_hash);
    let (inserted, disp) = {
      let mut d = write(&self.inner.data);
      self.ensure_running_gen_locked(&d, ctx.generation(), true)?;
      let inserted = d.provisions.insert(Arc::clone(&n), r, Arc::clone(&binding)).is_none();
      if !d.withheld_contender_keys.is_empty() {
        d.withheld_contender_keys.retain(|(kn, kr)| !(*kr == r && kn.as_ref() == n.as_ref()));
      }
      if inserted && !self.is_root() {
        d.has_provider_entry = true;
      }
      (inserted, self.push_internal_disposable(&mut d, InternalDisposer::Provider { svcs, binding }, Some(label)))
    };
    if inserted {
      if !self.is_root() {
        write(&self.inner.root.components.providers).add(self, &n);
      }
      self.inner.root.bump_adm_service_hashed(h);
    }
    Ok(disp)
  }
  pub fn on_update<F: Fn(AnyArc, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    let (ctx, inner, handler): (_, _, UpdateHookFn) = (self.ctx(), Arc::clone(&self.inner), Arc::new(l));
    self.effect_in_context(
      &ctx,
      move || {
        let entry = Arc::new(UpdateHookEntry { alive: AtomicBool::new(true), handler });
        let (key, inner_d) = (write(&inner.data).update_hooks.push_back(Arc::clone(&entry)), Arc::clone(&inner));
        Ok(EffectOutput::sync(move || {
          if entry.alive.swap(false, Ordering::AcqRel) {
            write(&inner_d.data).update_hooks.remove(key);
          }
          Ok(())
        }))
      },
      Some("update"),
    )
  }
  #[cold]
  fn dispose_async_slow(self) -> BoxFuture<'static, Result<(), CoreError>> {
    Box::pin(async move {
      if self.is_root() {
        self.restart()?;
        if !in_active_apply(&self) {
          self.settle().await;
        }
        return Ok(());
      }
      let _ = write(&self.inner.data).parent_disposer.take().map(|d| d.entry.detach_from_owner());
      self.mark_disposed_and_cleanup().await;
      if self.state() != FiberState::Disposed && !in_active_apply(&self) {
        self.wait_settle(|| self.state() == FiberState::Disposed).await;
      }
      Ok(())
    })
  }
  pub fn update(&self, config: AnyArc) -> BoxFuture<'static, Result<(), CoreError>> {
    let ((tx, rx), mut disposed, mut superseded) = (oneshot::channel(), false, None);
    self.poke_and_notify(|d| {
      disposed = d.disposed;
      !disposed && {
        superseded = d.pending_update.replace(PendingUpdate { config, reply: tx });
        true
      }
    });
    if disposed {
      return Box::pin(ready(Err(CoreError::Disposed)));
    }
    let _ = superseded.map(|prev| prev.reply.send(Err(CoreError::custom("update superseded before it was accepted"))));
    let fiber = self.clone();
    Box::pin(async move {
      if let Some(fut) = fiber.take_inline_driver() {
        fut.await;
      }
      rx.await.unwrap_or(Err(CoreError::Disposed))
    })
  }
  fn try_dispose_sync_into(&self, detach_parent: bool, prechecked: bool) -> bool {
    let (parent_disp, signal, tasks_cancel, mut disposables, deps, fast_cleanup) = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return true;
      }
      let depth = (!prechecked).then_some(0);
      if d.driver_active || d.disposed || self.inner.active_tasks.load(Ordering::Acquire) > 0 || !d.provisions.is_empty() || !d.disposables.iter().all(|(_, e)| e.is_sync_disposable(Some(depth))) {
        return false;
      }
      (d.disposed, d.needs_restart, d.needs_reeval, d.live) = (true, false, false, false);
      d.requested += 1;
      d.optional_ids.clear();
      let parent_disp = detach_parent.then(|| d.parent_disposer.take()).flatten();
      let (signal, tasks_cancel, disposables, deps) = (d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.dependencies));
      if disposables.is_empty() && signal.is_none() {
        let cleanup = self.extract_disposed_locked(&mut d, true);
        (parent_disp, None, tasks_cancel, disposables, deps, Some(cleanup))
      } else {
        d.driver_active = true;
        self.set_state_locked(&mut d, FiberState::Unloading);
        (parent_disp, signal, tasks_cancel, disposables, deps, None)
      }
    };
    let _ = parent_disp.map(|pd| pd.entry.detach_from_owner());
    drop(tasks_cancel);
    deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
    if let Some(cleanup) = fast_cleanup {
      self.finish_disposed_cleanup(cleanup);
      return true;
    }
    signal.into_iter().for_each(|s| s.trigger(None));
    let mut deferred = Vec::new();
    let mut mode = SyncMode::Defer(&mut deferred);
    while let Some(entry) = disposables.pop_back() {
      self.report_if_err(entry.dispose_owned_sync(&mut mode));
    }
    if !deferred.is_empty() {
      if let Ok(handle) = tokio::runtime::Handle::try_current() {
        self.inner.root.runtime.enter_work();
        let fiber = self.clone();
        let guard = DropGuard(Some(move || {
          fiber.complete_disposed(true);
          fiber.inner.root.runtime.exit_work();
        }));
        handle.spawn(async move {
          let _guard = guard;
          for child in deferred {
            child.mark_disposed_and_cleanup().await;
          }
        });
        return false;
      }
      deferred.into_iter().for_each(|c| c.dispose_sync_fallback());
    }
    self.complete_disposed(true);
    true
  }
  pub(super) fn replace_runtime(&self, runtime: Arc<ComponentRuntime>, inject: Arc<Inject>) {
    let (base, new_inject) = (self.ctx(), Arc::clone(&inject));
    let (old_rt, old_inject) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.has_provider_entry |= !runtime.provide.is_empty();
      (d.runtime.replace(Arc::clone(&runtime)), std::mem::replace(&mut d.inject, inject))
    };
    self.inner.root.bump_adm_structural();
    if let Some(old) = old_rt.as_ref().filter(|old| !Arc::ptr_eq(old, &runtime)) {
      old.remove_fiber(self.id());
      runtime.add_fiber(self.clone());
    }
    if !self.is_root() {
      let old_provs = old_rt.as_ref().map_or(&[][..], |r| r.provide.as_slice());
      if old_provs != runtime.provide.as_slice() {
        let mut idx = write(&self.inner.root.components.providers);
        old_provs.iter().for_each(|svc| idx.remove(self.id(), svc));
        runtime.provide.iter().for_each(|svc| idx.add(self, svc));
      }
      self.inner.root.services.update_watchers(self, &base, &old_inject, &new_inject);
    }
    if read(&self.inner.data).disposed {
      runtime.remove_fiber(self.id());
      self.inner.root.components.remove_if_drained(&runtime);
      if let Some(old) = old_rt.as_ref().filter(|old| !Arc::ptr_eq(old, &runtime)) {
        self.inner.root.components.remove_if_drained(old);
      }
      return self.unregister_providers_and_watchers(&runtime.provide, true, Some(&base), Some(&new_inject));
    }
    let _ = self.restart();
  }
  pub async fn settle(&self) -> FiberSnapshot {
    if let Some(fut) = self.take_inline_driver() {
      fut.await;
    }
    let target = {
      let d = read(&self.inner.data);
      if !d.is_busy() && (!d.disposed || d.state == FiberState::Disposed) {
        return self.snapshot();
      }
      d.requested
    };
    self
      .wait_settle(|| {
        let d = read(&self.inner.data);
        (d.observed >= target && !d.driver_active) || d.state == FiberState::Disposed
      })
      .await;
    self.snapshot()
  }
  async fn dispose_effect_entry(&self, entry: Arc<EffectEntry>, get_deadline: impl FnOnce() -> Deadline) -> Option<CoreError> {
    if entry.is_sync_disposable(None) {
      self.report_if_err(entry.dispose_sync_inner(false, &mut SyncMode::Strict));
      return None;
    }
    match run_before(get_deadline(), entry.dispose_async(false)).await {
      Ok(r) => {
        self.report_if_err(r);
        None
      }
      Err(d) => Some(self.timeout_err("dispose", d)),
    }
  }
  async fn cleanup_effects_and_deps(&self, notify: bool) -> Result<(), CoreError> {
    let (signal, tasks_cancel, mut disposables, provisions, fast_deps) = {
      let mut d = write(&self.inner.data);
      let (signal, tasks_cancel, disposables, provisions) = (d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.provisions));
      let fast_deps = (signal.is_none() && tasks_cancel.is_none() && disposables.is_empty() && provisions.is_empty() && self.inner.active_tasks.load(Ordering::Acquire) == 0).then(|| {
        d.live = false;
        d.optional_ids.clear();
        std::mem::take(&mut d.dependencies)
      });
      (signal, tasks_cancel, disposables, provisions, fast_deps)
    };
    if let Some(deps) = fast_deps {
      deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
      return Ok(());
    }
    self.detach_provisions_from_providers(&provisions);
    signal.into_iter().for_each(|s| s.trigger(None));
    let (mut deadline, mut timeout_err): (Option<Deadline>, Option<CoreError>) = (None, None);
    let mut get_deadline = || *deadline.get_or_insert_with(|| self.deadline(false));
    if self.inner.active_tasks.load(Ordering::Acquire) > 0
      && let Err(d) = run_before(get_deadline(), self.inner.root.runtime.wait_until(&self.inner.tasks_notify, || self.inner.active_tasks.load(Ordering::Acquire) == 0)).await
    {
      tasks_cancel.into_iter().for_each(|c| c.trigger(None));
      timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
    }
    provisions.values().for_each(|b| _ = self.inner.root.services.unregister_binding(b, notify));
    for b in provisions.values() {
      if let Err(d) = run_before(get_deadline(), b.wait_dependents_empty()).await {
        timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
        break;
      }
    }
    while let Some(entry) = disposables.pop_back() {
      if let Some(err) = self.dispose_effect_entry(entry, &mut get_deadline).await {
        timeout_err.get_or_insert(err);
      }
    }
    self.clear_dependencies();
    if !provisions.is_empty() {
      if (self.inner.state_bits.load(Ordering::Acquire) & 0x10) != 0 {
        provisions.values().for_each(|b| self.inner.root.services.wake_contenders(&b.name, b.realm));
      } else {
        let mut d = write(&self.inner.data);
        if d.disposed {
          drop(d);
          provisions.values().for_each(|b| self.inner.root.services.wake_contenders(&b.name, b.realm));
        } else {
          for b in provisions.values() {
            let key = (Arc::clone(&b.name), b.realm);
            if !d.withheld_contender_keys.contains(&key) {
              d.withheld_contender_keys.push(key);
            }
          }
        }
      }
    }
    timeout_err.map_or(Ok(()), Err)
  }
  #[cold]
  fn await_active_slow(&self) -> BoxFuture<'_, Result<(), CoreError>> {
    Box::pin(async move {
      match self.settle().await {
        FiberSnapshot::Active => Ok(()),
        FiberSnapshot::Failed { reason } => Err(read(&self.inner.data).failure.clone().unwrap_or(CoreError::Custom(reason))),
        FiberSnapshot::Pending { missing } => Err(CoreError::Pending(missing)),
        FiberSnapshot::Disposed => Err(CoreError::Disposed),
        _ => Err(CoreError::NotRunning),
      }
    })
  }
  async fn mark_disposed_and_cleanup(&self) {
    if !self.is_root() && self.try_dispose_sync_into(false, false) {
      return;
    }
    let (in_apply, mut signal) = (in_active_apply(self), None);
    self.poke_and_notify(|d| {
      if d.state == FiberState::Disposed {
        return false;
      }
      if std::mem::replace(&mut d.disposed, true) && d.driver_active {
        return false;
      }
      self.sync_bits(d);
      signal = d.signal.take();
      true
    });
    signal.into_iter().for_each(|s| s.trigger(None));
    if !in_apply {
      if let Some(fut) = self.take_inline_driver() {
        fut.await;
      }
      self.wait_settle(|| self.state() == FiberState::Disposed).await;
    }
  }
  async fn drive(&self) {
    let fiber = self.clone();
    let mut guard = DropGuard(Some(move || {
      let was = {
        let mut d = write(&fiber.inner.data);
        let was = std::mem::replace(&mut d.driver_active, false);
        fiber.sync_bits(&d);
        was
      };
      if was {
        fiber.inner.root.runtime.exit_work();
        fiber.notify_settle();
      }
    }));
    while self.run_steps(false).await {
      let upd = write(&self.inner.data).pending_update.take();
      if let Some(upd) = upd {
        let res = self.run_update(Arc::clone(&upd.config)).await;
        self.run_steps(true).await;
        let _ = upd.reply.send(res.and_then(|()| self.post_update_outcome()));
      }
    }
    guard.0 = None;
  }
  async fn run_steps(&self, after_update: bool) -> bool {
    loop {
      let (action, wake_settle) = {
        let mut d = write(&self.inner.data);
        if after_update && self.is_root() {
          d.needs_reeval = false;
        }
        let action = if d.needs_restart || (!self.is_root() && d.disposed && d.state != FiberState::Disposed) {
          0
        } else if !self.is_root() && d.disposed {
          4
        } else if !after_update && d.pending_update.is_some() {
          3
        } else if self.is_root() || d.failure.is_some() || !d.needs_reeval {
          4
        } else if d.live {
          1
        } else {
          2
        };
        let wake = !after_update && action == 4;
        if wake {
          if std::mem::replace(&mut d.driver_active, false) {
            self.inner.root.runtime.exit_work();
          }
          d.observed = d.requested;
          self.sync_bits(&d);
        }
        (action, wake)
      };
      if wake_settle {
        self.notify_settle();
      }
      match action {
        0 => self.step_stop().await,
        1 => self.step_eval(true).await,
        2 => self.step_eval(false).await,
        3 => return true,
        _ => return false,
      }
    }
  }
  async fn step_stop(&self) {
    if self.is_root() {
      write(&self.inner.data).needs_restart = false;
      self.report_if_err(self.cleanup_effects_and_deps(true).await);
      let mut d = write(&self.inner.data);
      d.generation += 1;
      self.inner.generation.store(d.generation, Ordering::Release);
      return;
    }
    let (disposed, was_restart, was_ready) = {
      let mut d = write(&self.inner.data);
      let w = std::mem::replace(&mut d.needs_restart, false);
      d.needs_reeval = false;
      (d.disposed, w, self.set_state_locked(&mut d, FiberState::Unloading))
    };
    let res = self.cleanup_effects_and_deps(was_ready).await;
    if disposed || read(&self.inner.data).disposed {
      self.report_if_err(res);
      self.complete_disposed(false);
    } else if let Err(e) = res {
      if was_restart {
        self.record_failure(e);
      } else {
        self.ctx().report_error(e);
        self.set_state(FiberState::Pending);
      }
    } else {
      self.set_pending_reeval(was_restart);
    }
  }
  async fn step_eval(&self, is_live: bool) {
    let resolved_inj = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      if d.inject.is_empty() && !is_live {
        Err((!d.disposed).then(|| {
          d.optional_ids.clear();
          d.dependencies.clear();
          self.begin_apply_run(&mut d)
        }))
      } else if d.inject.is_empty() && d.dependencies.is_empty() && d.optional_ids.is_empty() {
        let notify = d.state == FiberState::Loading && !d.disposed && self.set_state_locked(&mut d, FiberState::Active);
        drop(d);
        return self.notify_provisions_if(notify);
      } else {
        Ok(Arc::clone(&d.inject))
      }
    };
    let inject = match resolved_inj {
      Err(None) => return,
      Err(Some((run_ctx, config, runtime))) => return self.execute_committed_apply(run_ctx, config, runtime).await,
      Ok(inj) => inj,
    };
    let base = self.ctx();
    let resolve = |dep: &str| {
      let realm = base.realm_id(dep);
      self.inner.root.services.lookup_slot(dep, realm, &base, true).map(|b| (Arc::from(dep), realm, b))
    };
    let Some(res) = inject.required_names().map(resolve).collect::<Option<Vec<_>>>() else {
      if is_live {
        let w = self.set_state(FiberState::Unloading);
        self.report_if_err(self.cleanup_effects_and_deps(w).await);
      }
      return self.set_pending_reeval(false);
    };
    let opt_resolved: Vec<_> = inject.optional_names().map(|dep| (dep.to_owned(), resolve(dep))).collect();
    if !is_live {
      return self.run_apply(res, opt_resolved).await;
    }
    let opt_ids: Vec<_> = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|(_, _, c)| c.ids()))).collect();
    let changed = {
      let d = read(&self.inner.data);
      res.iter().any(|(n, r, c)| d.dependencies.get(n, *r).is_none_or(|cur| !cur.same_ids(c))) || d.optional_ids != opt_ids
    };
    if changed {
      let w = self.set_state(FiberState::Unloading);
      if let Err(e) = self.cleanup_effects_and_deps(w).await {
        self.record_failure(e);
      } else {
        self.set_pending_reeval(true);
      }
    } else {
      let keep: FastSet<u64> =
        res.iter().flat_map(|(_, _, c)| c.iter().map(|b| b.id)).chain(opt_resolved.iter().filter_map(|(_, o)| o.as_ref()).flat_map(|(_, _, c)| c.iter().map(|b| b.id))).collect();
      let mut dropped = Vec::new();
      let notify = {
        let mut d = write(&self.inner.data);
        d.dependencies.retain(|chain| {
          chain.iter().all(|b| keep.contains(&b.id)) || {
            dropped.push(chain.clone());
            false
          }
        });
        d.state == FiberState::Loading && !d.disposed && self.set_state_locked(&mut d, FiberState::Active)
      };
      dropped.into_iter().for_each(|chain| {
        for dep in chain.iter() {
          if !keep.contains(&dep.id) {
            dep.remove_dependent(self.id());
          }
        }
      });
      self.notify_provisions_if(notify);
    }
  }
  async fn run_apply(&self, mut resolved: Vec<ResolvedDep>, opt_resolved: Vec<(String, Option<ResolvedDep>)>) {
    if (self.inner.state_bits.load(Ordering::Acquire) & 0x10) != 0 {
      return;
    }
    let opt_ids: Vec<_> = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|(_, _, c)| c.ids()))).collect();
    resolved.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
    for (i, (_, _, chain)) in resolved.iter().enumerate() {
      for (j, dep) in chain.iter().enumerate() {
        if !dep.try_add_dependent(self, &self.inner.root.services) {
          for prev_hop in chain.iter().take(j) {
            prev_hop.remove_dependent(self.id());
          }
          resolved[..i].iter().for_each(|(_, _, c)| c.remove_dependent(self.id()));
          return self.set_pending_reeval(true);
        }
      }
    }
    let committed = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        Err(resolved)
      } else {
        d.optional_ids = opt_ids;
        d.dependencies.clear();
        for (dep_name, dep_realm, dep) in resolved {
          d.dependencies.insert(dep_name, dep_realm, dep);
        }
        Ok(self.begin_apply_run(&mut d))
      }
    };
    match committed {
      Ok((run_ctx, config, runtime)) => self.execute_committed_apply(run_ctx, config, runtime).await,
      Err(resolved) => resolved.into_iter().for_each(|(_, _, c)| c.remove_dependent(self.id())),
    }
  }
  async fn run_update(&self, to_commit: AnyArc) -> Result<(), CoreError> {
    let hooks: Vec<Arc<UpdateHookEntry>> = {
      let d = read(&self.inner.data);
      if d.disposed {
        return Err(CoreError::Disposed);
      }
      if d.state == FiberState::Active { d.update_hooks.iter().map(|(_, e)| Arc::clone(e)).collect() } else { Vec::new() }
    };
    if hooks.is_empty() {
      write(&self.inner.data).config = Some(to_commit);
      return self.execute_update_restart().await;
    }
    self.set_state(FiberState::Updating);
    let (f_in, cfg_in, restarted, cfg_run) = (self.clone(), Arc::clone(&to_commit), Arc::new(AtomicBool::new(false)), Arc::clone(&to_commit));
    let r_in = Arc::clone(&restarted);
    let cascade = run_cascade(
      Arc::from(hooks),
      "update",
      move |entry: &Arc<UpdateHookEntry>, make_next| {
        entry.alive.load(Ordering::Acquire).then(|| {
          let (entry, cfg, next) = (Arc::clone(entry), Arc::clone(&cfg_run), make_next());
          catch_async_call("update", move || (entry.handler)(cfg, next))
        })
      },
      move || {
        let (f_in, cfg_in, r_in) = (f_in.clone(), Arc::clone(&cfg_in), Arc::clone(&r_in));
        Box::pin(async move {
          r_in.store(true, Ordering::SeqCst);
          write(&f_in.inner.data).config = Some(cfg_in);
          f_in.execute_update_restart().await
        }) as BoxFuture<'static, Result<(), CoreError>>
      },
    );
    let res = scope_active_apply(self, cascade).await;
    if !restarted.load(Ordering::SeqCst) {
      let mut d = write(&self.inner.data);
      if res.is_ok() {
        d.config = Some(to_commit);
      }
      if !d.disposed && d.state == FiberState::Updating {
        self.set_state_locked(&mut d, FiberState::Active);
      }
    }
    res
  }
}

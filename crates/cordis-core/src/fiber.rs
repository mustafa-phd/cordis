use crate::{
  component::{ComponentExecutor, ComponentRuntime},
  context::{Context, RootState},
  events::{AsyncNext, EventBus, HookEntry, run_cascade},
  reflect::{FastAdmSlot, FiberAdmCache, Inject, RealmId},
  service::{ServiceBinding, ServiceRegistryInner},
  utils::{
    AbortInner, AbortSignal, AnyArc, CoreError, Deadline, DropGuard, EffectLabel, IdPath, RealmMap, catch_async_call, catch_async_res, catch_sync,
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
  collections::HashSet,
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

type UpdateHookFn = Arc<dyn Fn(AnyArc, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;

thread_local! { static LOCAL_APPLY_STACK: std::cell::RefCell<Vec<Fiber>> = const { std::cell::RefCell::new(Vec::new()) }; }

fn in_active_apply(fiber: &Fiber) -> bool {
  LOCAL_APPLY_STACK.with(|s| s.borrow().iter().any(|cur| fiber.is_ancestor_of(cur)))
}
async fn scope_active_apply<F: Future>(fiber: &Fiber, fut: F) -> F::Output {
  let mut fut = std::pin::pin!(fut);
  futures_util::future::poll_fn(|cx| {
    LOCAL_APPLY_STACK.with(|s| s.borrow_mut().push(fiber.clone()));
    let _g = DropGuard(Some(|| LOCAL_APPLY_STACK.with(|s| drop(s.borrow_mut().pop()))));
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
  fn detach_from_owner(&self) {
    let (o, k) = {
      let mut s = lock(&self.state);
      (s.owner_fiber.take(), s.owner_key.take())
    };
    Self::detach_step(self.id, o, k);
  }
  fn detach_step(id: u64, owner: Option<Weak<FiberInner>>, key: Option<Key>) {
    if let Some((i, k)) = owner.and_then(|w| w.upgrade()).zip(key) {
      i.remove_disposable(k, id);
    }
  }
  fn new(has_async_subtree: bool, children: Vec<Arc<Self>>, disposer: Option<InternalDisposer>, label: Option<EffectLabel>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed),
      label,
      has_async_subtree,
      disposed: AtomicBool::new(false),
      state: Mutex::new(EffectState { children, disposer, owner_fiber, owner_key: None }),
    })
  }
  pub(super) fn from_internal(disposer: InternalDisposer, label: Option<EffectLabel>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    Self::new(disposer.is_async(), Vec::new(), Some(disposer), label, owner_fiber)
  }
  fn from_internal_with_key(disposer: InternalDisposer, label: Option<EffectLabel>, owner_fiber: Option<Weak<FiberInner>>, owner_key: Key) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed),
      label,
      has_async_subtree: disposer.is_async(),
      disposed: AtomicBool::new(false),
      state: Mutex::new(EffectState { children: Vec::new(), disposer: Some(disposer), owner_fiber, owner_key: Some(owner_key) }),
    })
  }
  fn from_output(output: EffectOutput, label: Option<EffectLabel>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    match output {
      EffectOutput::None => Self::new(false, Vec::new(), None, label, owner_fiber),
      EffectOutput::Disposer(d) => Self::new(matches!(d, DisposerFn::Async(_)), Vec::new(), Some(InternalDisposer::User(d)), label, owner_fiber),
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
      ),
    }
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
      if cs.disposer.as_ref().is_some_and(InternalDisposer::is_async) {
        return true;
      }
      stack.extend(cs.children.iter().cloned());
    }
    false
  }
  fn collect_steps_from(root_step: EffectStep, children: Vec<Arc<Self>>) -> Vec<EffectStep> {
    enum Frame {
      Visit(Arc<EffectEntry>),
      Emit(EffectStep),
    }
    let mut stack = Vec::with_capacity(children.len() + 1);
    stack.push(Frame::Emit(root_step));
    stack.extend(children.into_iter().map(Frame::Visit));
    let mut steps = Vec::with_capacity(stack.len());
    while let Some(frame) = stack.pop() {
      match frame {
        Frame::Emit(step) => steps.push(step),
        Frame::Visit(node) if !node.disposed.swap(true, Ordering::SeqCst) => {
          let p = std::mem::take(&mut *lock(&node.state));
          stack.push(Frame::Emit((node.id, p.disposer, p.owner_fiber, p.owner_key)));
          stack.extend(p.children.into_iter().map(Frame::Visit));
        }
        Frame::Visit(_) => {}
      }
    }
    steps
  }
  fn can_dispose_sync_tree(self: &Arc<Self>, depth: usize) -> bool {
    if !self.has_async_subtree || self.disposed.load(Ordering::SeqCst) {
      return true;
    }
    if depth > 64 {
      return false;
    }
    let cs = lock(&self.state);
    if !cs.children.is_empty() {
      return false;
    }
    match &cs.disposer {
      Some(InternalDisposer::ChildFiber(child)) => child.can_dispose_sync_tree(depth + 1),
      Some(d) => !d.is_async(),
      None => true,
    }
  }
  fn can_dispose_sync_shallow(self: &Arc<Self>) -> bool {
    if !self.has_async_subtree || self.disposed.load(Ordering::Acquire) {
      return true;
    }
    let cs = lock(&self.state);
    if !cs.children.is_empty() {
      return false;
    }
    match &cs.disposer {
      Some(InternalDisposer::ChildFiber(_)) => true,
      Some(d) => !d.is_async(),
      None => true,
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
          SyncMode::Defer(deferred) => {
            if !child.try_dispose_sync_into(false, true, deferred) {
              deferred.push(child);
            }
          }
          SyncMode::Fallback => child.dispose_sync_fallback(),
          _ => {}
        }
        Ok(())
      }
      _ => Ok(()),
    }
  }
  pub(super) fn dispose_sync_only(self: &Arc<Self>) -> Result<(), CoreError> {
    self.dispose_sync_inner(true, SyncMode::Strict)
  }
  fn dispose_owned_sync(self: Arc<Self>, mode: &mut SyncMode<'_>) -> Result<(), CoreError> {
    match Arc::try_unwrap(self) {
      Ok(owned) => {
        if owned.disposed.into_inner() {
          return Ok(());
        }
        let p = owned.state.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
        if p.children.is_empty() {
          return Self::run_sync_disposer(p.disposer, mode);
        }
        let mut err = None;
        for (_, disposer, _, _) in Self::collect_steps_from((owned.id, p.disposer, p.owner_fiber, p.owner_key), p.children) {
          if let Err(e) = Self::run_sync_disposer(disposer, mode) {
            err.get_or_insert(e);
          }
        }
        err.map_or(Ok(()), Err)
      }
      Err(shared) => shared.dispose_sync_inner(
        false,
        match mode {
          SyncMode::Strict => SyncMode::Strict,
          SyncMode::Defer(d) => SyncMode::Defer(d),
          SyncMode::Fallback => SyncMode::Fallback,
        },
      ),
    }
  }
  fn dispose_sync_inner(self: &Arc<Self>, detach: bool, mut mode: SyncMode<'_>) -> Result<(), CoreError> {
    if !self.has_async_subtree {
      if self.disposed.swap(true, Ordering::AcqRel) {
        return Ok(());
      }
    } else {
      if self.disposed.load(Ordering::SeqCst) {
        return Ok(());
      }
      if matches!(mode, SyncMode::Strict) && self.has_async_disposer() {
        return Err(CoreError::AsyncDisposalRequired);
      }
      if self.disposed.swap(true, Ordering::SeqCst) {
        return Ok(());
      }
    }
    let p = std::mem::take(&mut *lock(&self.state));
    if p.children.is_empty() {
      let res = Self::run_sync_disposer(p.disposer, &mut mode);
      if detach {
        Self::detach_step(self.id, p.owner_fiber, p.owner_key);
      }
      return res;
    }
    let mut err = None;
    for (id, disposer, owner, key) in Self::collect_steps_from((self.id, p.disposer, p.owner_fiber, p.owner_key), p.children) {
      if let Err(e) = Self::run_sync_disposer(disposer, &mut mode) {
        err.get_or_insert(e);
      }
      if detach {
        Self::detach_step(id, owner, key);
      }
    }
    err.map_or(Ok(()), Err)
  }
  async fn run_async_step(id: u64, disposer: Option<InternalDisposer>, owner: Option<Weak<FiberInner>>, key: Option<Key>, detach: bool) -> Result<(), CoreError> {
    let res = match disposer {
      Some(InternalDisposer::User(DisposerFn::Sync(f))) => catch_sync("sync disposer", f),
      Some(InternalDisposer::EventHook { bus, entry }) => {
        bus.dispose_hook(&entry);
        Ok(())
      }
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
      None => Ok(()),
    };
    if detach {
      Self::detach_step(id, owner, key);
    }
    res
  }
  async fn dispose_async(self: Arc<Self>, detach: bool) -> Result<(), CoreError> {
    if self.disposed.swap(true, Ordering::SeqCst) {
      return Ok(());
    }
    let p = std::mem::take(&mut *lock(&self.state));
    if p.children.is_empty() {
      return Self::run_async_step(self.id, p.disposer, p.owner_fiber, p.owner_key, detach).await;
    }
    let mut err = None;
    for (id, disposer, owner, key) in Self::collect_steps_from((self.id, p.disposer, p.owner_fiber, p.owner_key), p.children) {
      if let Err(e) = Self::run_async_step(id, disposer, owner, key, detach).await {
        err.get_or_insert(e);
      }
    }
    err.map_or(Ok(()), Err)
  }
}

#[derive(Clone)]
pub struct Disposable {
  pub(super) entry: Arc<EffectEntry>,
}
impl Disposable {
  getters! { |s|
    pub fn id(&self) -> u64 => s.entry.id;
    pub fn dispose_sync(&self) -> Result<(), CoreError> => s.entry.dispose_sync_only();
  }
  pub async fn dispose(&self) -> Result<(), CoreError> {
    if !self.entry.has_async_subtree {
      return self.entry.dispose_sync_only();
    }
    Self::dispose_async_slow(Arc::clone(&self.entry)).await
  }
  #[cold]
  fn dispose_async_slow(entry: Arc<EffectEntry>) -> BoxFuture<'static, Result<(), CoreError>> {
    Box::pin(async move { entry.dispose_async(true).await })
  }
}

#[derive(Default)]
pub(super) struct RuntimeTracker {
  pub(super) active: AtomicUsize,
  pub(super) idle: Notify,
}
impl RuntimeTracker {
  fn enter_work(&self) {
    self.active.fetch_add(1, Ordering::AcqRel);
  }
  fn exit_work(&self) {
    if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.idle.notify_waiters();
    }
  }
  fn spawn_driver<F: Future<Output = ()> + Send + 'static>(&self, fut: F) -> bool {
    tokio::runtime::Handle::try_current().map(|h| h.spawn(fut)).is_ok()
  }
  fn spawn(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    if let Ok(h) = tokio::runtime::Handle::try_current() {
      self.enter_work();
      let t = Arc::clone(self);
      h.spawn(async move {
        let _g = DropGuard(Some(move || t.exit_work()));
        fut.await;
      });
    }
  }
  pub(super) async fn wait_until(&self, notify: &Notify, mut pred: impl FnMut() -> bool) {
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
  fn is_ready(self) -> bool {
    matches!(self, Self::Active | Self::Updating)
  }
  #[inline]
  fn from_u8(v: u8) -> Self {
    const ALL: [FiberState; 7] = [FiberState::Pending, FiberState::Loading, FiberState::Active, FiberState::Failed, FiberState::Disposed, FiberState::Unloading, FiberState::Updating];
    ALL.get((v & 0x0f) as usize).copied().unwrap_or(Self::Pending)
  }
  #[inline]
  fn encode(self, disposed: bool, busy: bool) -> u8 {
    (self as u8) | (u8::from(disposed) << 4) | (u8::from(busy) << 5)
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
  pub(super) dependencies: RealmMap<Arc<ServiceBinding>>,
  optional_ids: Vec<(String, Option<u64>)>,
  pub(super) contender_keys: Vec<(Arc<str>, RealmId)>,
  pending_update: Option<PendingUpdate>,
}
impl FiberData {
  fn is_running(&self) -> bool {
    !self.disposed && matches!(self.state, FiberState::Loading | FiberState::Active | FiberState::Updating)
  }
  #[inline]
  fn is_busy(&self) -> bool {
    self.driver_active || self.needs_restart || self.needs_reeval || self.pending_update.is_some()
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
  pub(super) fast_adm: FastAdmSlot,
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
    let state_bits = AtomicU8::new(data.state.encode(data.disposed, data.is_busy()));
    let generation = AtomicU64::new(data.generation);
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
        fast_adm: FastAdmSlot::new(),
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
  pub(super) fn name_arc(&self) -> Arc<str> {
    if self.inner.is_root {
      return Arc::clone(&ROOT_NAME);
    }
    read(&self.inner.data).runtime.as_deref().and_then(|r| r.name.clone()).unwrap_or_else(|| Arc::from(format!("fiber#{}", self.inner.id)))
  }
  getters! { |s|
    pub fn id(&self) -> u64 => s.inner.id;
    pub fn is_root(&self) -> bool => s.inner.is_root;
    pub fn name(&self) -> String => if s.inner.is_root { "root".to_owned() } else { read(&s.inner.data).runtime.as_deref().and_then(|r| r.name.as_deref()).map_or_else(|| format!("fiber#{}", s.inner.id), str::to_owned) };
    pub fn parent(&self) -> Option<Context> => s.inner.parent.clone();
    pub fn config(&self) -> AnyArc => read(&s.inner.data).config.clone().unwrap_or_else(unit_arc);
    pub fn inject(&self) -> Inject => (*read(&s.inner.data).inject).clone();
    pub fn state(&self) -> FiberState => FiberState::from_u8(s.inner.state_bits.load(Ordering::Acquire));
    pub fn generation(&self) -> u64 => s.inner.generation.load(Ordering::Acquire);
    pub fn is_ready(&self) -> bool => (s.inner.state_bits.load(Ordering::Acquire) & 0x0b) == 2;
    pub fn ctx(&self) -> Context => { let d = read(&s.inner.data); d.ctx.clone().unwrap_or_else(|| s.make_ctx(d.generation)) };
    pub(super) fn is_ancestor_of(&self, other: &Fiber) -> bool => {
      let a = s.inner.ancestor_ids.as_slice();
      let b = other.inner.ancestor_ids.as_slice();
      Arc::ptr_eq(&s.inner.root, &other.inner.root) && a.len() <= b.len() && b[a.len() - 1] == s.inner.id
    };
  }
  #[inline]
  fn sync_bits(&self, d: &FiberData) {
    self.inner.state_bits.store(d.state.encode(d.disposed, d.is_busy()), Ordering::Release);
  }
  #[inline]
  pub(super) fn is_active_or_unloading(&self) -> bool {
    let b = self.inner.state_bits.load(Ordering::Acquire);
    let s = b & 0x0f;
    ((b & 0x10) == 0 && (s == 1 || s == 2 || s == 6)) || s == 5
  }
  fn deadline(&self, apply: bool) -> Deadline {
    start_deadline(if apply { self.inner.options.apply_timeout } else { self.inner.options.dispose_timeout }.or(Some(DEFAULT_TIMEOUT)))
  }
  fn set_state_locked(&self, d: &mut FiberData, s: FiberState) -> bool {
    let (was, now) = (d.state.is_ready(), s.is_ready());
    d.state = s;
    self.sync_bits(d);
    was != now
  }
  fn set_state(&self, s: FiberState) -> bool {
    self.set_state_locked(&mut write(&self.inner.data), s)
  }
  fn set_pending_reeval(&self, reeval: bool) {
    let mut d = write(&self.inner.data);
    if !d.disposed {
      if reeval {
        d.needs_reeval = true;
      }
      self.set_state_locked(&mut d, FiberState::Pending);
    }
  }
  fn report_if_err(&self, r: Result<(), CoreError>) {
    if let Err(e) = r {
      self.ctx().report_error(e);
    }
  }
  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.effect_in_context(&self.ctx(), setup, label)
  }
  #[inline]
  fn notify_settle(&self) {
    if self.inner.settle_waiters.load(Ordering::Acquire) > 0 {
      self.inner.settle_notify.notify_waiters();
    }
  }
  async fn wait_settle(&self, pred: impl FnMut() -> bool) {
    let waiters = &self.inner.settle_waiters;
    waiters.fetch_add(1, Ordering::AcqRel);
    let _g = DropGuard(Some(|| {
      waiters.fetch_sub(1, Ordering::AcqRel);
    }));
    self.inner.root.runtime.wait_until(&self.inner.settle_notify, pred).await;
  }
  fn make_ctx(&self, g: u64) -> Context {
    self.inner.parent.as_ref().map_or_else(|| Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone()), |p| p.set_child_fiber(self.clone(), g))
  }
  fn reuse_or_make_ctx(&self, d: &mut FiberData, gen_id: u64) -> Context {
    if let Some(existing) = d.ctx.as_mut() {
      if existing.generation() == gen_id {
        return existing.clone();
      }
      if let Some(inner) = Arc::get_mut(&mut existing.inner) {
        inner.generation = gen_id;
        return existing.clone();
      }
    }
    let ctx = self.make_ctx(gen_id);
    d.ctx = Some(ctx.clone());
    ctx
  }
  fn timeout_err(&self, phase: &str, d: Duration) -> CoreError {
    CoreError::Timeout { component: Some(self.name()), phase: phase.to_owned(), timeout_ms: Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX)) }
  }
  fn attach_disposable_locked(&self, d: &mut FiberData, gen_id: u64, entry: &Arc<EffectEntry>) -> bool {
    d.is_running() && (self.is_root() || d.generation == gen_id) && {
      lock(&entry.state).owner_key = Some(d.disposables.push_back(Arc::clone(entry)));
      true
    }
  }
  fn post_update_outcome(&self) -> Result<(), CoreError> {
    let d = read(&self.inner.data);
    if d.disposed { Err(CoreError::Disposed) } else { d.failure.clone().map_or(Ok(()), Err) }
  }
  fn spawn_driver_or_rollback<F: Future<Output = ()> + Send + 'static>(&self, fut: F) -> bool {
    if self.inner.root.runtime.spawn_driver(fut) {
      true
    } else {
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
  fn cleanup_provisions_sync(&self, provisions: &RealmMap<Arc<ServiceBinding>>, notify: bool) {
    if !provisions.is_empty() {
      provisions.values().for_each(|b| self.inner.root.bump_adm_service_hashed(b.name_hash));
      if !self.is_root() {
        let mut idx = write(&self.inner.root.components.providers);
        provisions.values().for_each(|b| idx.remove(self.id(), &b.name));
      }
      provisions.values().for_each(|b| _ = self.inner.root.services.unregister_binding(b, notify));
      provisions.values().for_each(|b| self.inner.root.services.wake_contenders(&b.name, b.realm));
    }
  }
  fn run_sync_fallback_cleanup(
    &self, signal: Option<AbortSignal>, tasks_cancel: Option<AbortSignal>, mut disposables: Chain<Arc<EffectEntry>>, provisions: &RealmMap<Arc<ServiceBinding>>, deps: RealmMap<Arc<ServiceBinding>>,
  ) {
    self.cleanup_provisions_sync(provisions, false);
    signal.into_iter().for_each(|s| s.trigger(None));
    tasks_cancel.into_iter().for_each(|c| c.trigger(None));
    while let Some(entry) = disposables.pop_back() {
      self.report_if_err(entry.dispose_sync_inner(false, SyncMode::Fallback));
    }
    deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
  }
  fn cleanup_sync_fallback(&self) {
    let (signal, tasks_cancel, disposables, provisions, deps) = {
      let mut d = write(&self.inner.data);
      d.live = false;
      d.optional_ids.clear();
      (d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.provisions), std::mem::take(&mut d.dependencies))
    };
    self.run_sync_fallback_cleanup(signal, tasks_cancel, disposables, &provisions, deps);
  }
  fn dispose_sync_fallback(&self) {
    let (signal, tasks_cancel, disposables, provisions, deps) = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return;
      }
      if d.driver_active {
        d.disposed = true;
        d.requested += 1;
        self.sync_bits(&d);
        return;
      }
      (d.disposed, d.needs_restart, d.needs_reeval, d.live, d.driver_active) = (true, false, false, false, true);
      d.requested += 1;
      d.optional_ids.clear();
      d.parent_disposer = None;
      self.set_state_locked(&mut d, FiberState::Unloading);
      (d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.provisions), std::mem::take(&mut d.dependencies))
    };
    self.run_sync_fallback_cleanup(signal, tasks_cancel, disposables, &provisions, deps);
    self.complete_disposed(true);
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
      d.driver_active = false;
      d.observed = d.requested;
      self.sync_bits(d);
      SyncFinish::Idle
    }
  }
  fn complete_sync_finish(&self, finish: SyncFinish) {
    match finish {
      SyncFinish::Drive => {
        let fiber = self.clone();
        let _ = self.spawn_driver_or_rollback(async move { fiber.drive().await });
      }
      SyncFinish::DisposeFallback => {
        self.cleanup_sync_fallback();
        self.complete_disposed(true);
      }
      SyncFinish::Idle => self.notify_settle(),
    }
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
        let missing_provs: Vec<String> = if rt.provide.is_empty() {
          Vec::new()
        } else {
          let d = read(&self.inner.data);
          if d.disposed { Vec::new() } else { rt.provide.iter().filter(|p| !d.provisions.contains_name(p)).cloned().collect() }
        };
        if !missing_provs.is_empty() {
          return (
            ApplyOutcome::Fail { err: CoreError::custom(format!("component `{}` did not provide declared service(s): {}", self.name(), missing_provs.join(", "))), needs_cleanup: true },
            SyncFinish::Idle,
          );
        }
        let (notify, finish) = {
          let mut d = write(&self.inner.data);
          let became_active = !d.disposed && !d.needs_restart && {
            d.contender_retry = false;
            self.set_state_locked(&mut d, FiberState::Active)
          };
          let notify = became_active && !d.provisions.is_empty();
          let finish = if finish_sync { self.finish_sync_driver_locked(&mut d) } else { SyncFinish::Idle };
          (notify, finish)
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
      d.ctx = Some(fiber_ctx);
      d.parent_disposer = Some(parent_disposer);
      if d.inject.is_empty()
        && !d.driver_active
        && let Some(rt) = d.runtime.clone()
      {
        d.driver_active = true;
        d.generation += 1;
        d.live = true;
        let gen_id = d.generation;
        self.inner.generation.store(gen_id, Ordering::Release);
        let run_ctx = self.reuse_or_make_ctx(&mut d, gen_id);
        (d.signal, d.failure) = (None, None);
        self.set_state_locked(&mut d, FiberState::Loading);
        Some((run_ctx, d.config.clone().unwrap_or_else(unit_arc), rt))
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
        LOCAL_APPLY_STACK.with(|s| s.borrow_mut().push(self.clone()));
        let _g = DropGuard(Some(|| LOCAL_APPLY_STACK.with(|s| drop(s.borrow_mut().pop()))));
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
    let ComponentExecutor::Async(exec) = &rt.executor else {
      return;
    };
    LOCAL_APPLY_STACK.with(|s| s.borrow_mut().push(self.clone()));
    let _g = DropGuard(Some(|| LOCAL_APPLY_STACK.with(|s| drop(s.borrow_mut().pop()))));
    let mut fut = match catch_sync("component apply", || Ok(exec(run_ctx, config))) {
      Ok(fut) => fut,
      Err(e) => {
        drop(_g);
        if let Some(finish) = self.finish_apply_outcome(run_gen, &rt, Err(e)) {
          self.complete_sync_finish(finish);
        }
        return;
      }
    };
    let waker = Waker::noop();
    let mut cx = TaskContext::from_waker(waker);
    let poll_res = std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(&mut cx)));
    drop(_g);
    let res = match poll_res {
      Ok(Poll::Ready(res)) => res,
      Err(p) => Err(CoreError::from_panic(p, "component apply")),
      Ok(Poll::Pending) => {
        let fiber = self.clone();
        self.inner.root.runtime.enter_work();
        let _ = self.spawn_driver_or_rollback(async move {
          let res = scope_active_apply(&fiber, run_before(fiber.deadline(true), AssertUnwindSafe(fut).catch_unwind())).await;
          let res = match res {
            Ok(Ok(r)) => r,
            Ok(Err(p)) => Err(CoreError::from_panic(p, "component apply")),
            Err(d) => Err(fiber.timeout_err("apply", d)),
          };
          match fiber.commit_apply_result(run_gen, &rt, res, false).0 {
            ApplyOutcome::DisposeEntry(entry) => {
              if let Some(err) = fiber.dispose_effect_entry(entry, || fiber.deadline(false)).await {
                fiber.ctx().report_error(err);
              }
            }
            ApplyOutcome::Fail { err, needs_cleanup } => {
              if needs_cleanup {
                let _ = fiber.cleanup_effects_and_deps(false).await;
              }
              fiber.record_failure(err);
            }
            ApplyOutcome::Done => {}
          }
          fiber.drive().await;
        });
        return;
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
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
          let fiber = self.clone();
          self.inner.root.runtime.enter_work();
          handle.spawn(async move {
            if let Some(err) = fiber.dispose_effect_entry(entry, || fiber.deadline(false)).await {
              fiber.ctx().report_error(err);
            }
            fiber.drive().await;
          });
          return None;
        }
        self.report_if_err(entry.dispose_sync_inner(true, SyncMode::Fallback));
      }
      (ApplyOutcome::Fail { err, needs_cleanup }, _) => {
        if !needs_cleanup {
          self.record_failure(err);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
          let fiber = self.clone();
          self.inner.root.runtime.enter_work();
          handle.spawn(async move {
            let _ = fiber.cleanup_effects_and_deps(false).await;
            fiber.record_failure(err);
            fiber.drive().await;
          });
          return None;
        } else {
          self.cleanup_sync_fallback();
          self.record_failure(err);
        }
      }
    }
    Some(self.finish_sync_driver_locked(&mut write(&self.inner.data)))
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
  pub(super) fn effect_in_context<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, ctx: &Context, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.effect_with_label(ctx, setup, label.map(|s| EffectLabel::Owned(s.to_owned())))
  }
  pub(super) fn attach_provider(&self, ctx: &Context, svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding>, label: EffectLabel) -> Result<Disposable, CoreError> {
    let (n, r, h) = (Arc::clone(&binding.name), binding.realm, binding.name_hash);
    let owner_weak = Some(Arc::downgrade(&self.inner));
    let (inserted, out) = {
      let mut d = write(&self.inner.data);
      if !d.is_running() || (!self.is_root() && d.generation != ctx.generation()) {
        return Err(CoreError::StaleContext { expected: d.generation, actual: ctx.generation() });
      }
      let inserted = d.provisions.insert(Arc::clone(&n), r, Arc::clone(&binding)).is_none();
      if inserted && !self.is_root() {
        d.has_provider_entry = true;
      }
      let mut out = None;
      d.disposables.push_back_with(|key| {
        let entry = EffectEntry::from_internal_with_key(InternalDisposer::Provider { svcs, binding }, Some(label), owner_weak, key);
        out = Some(Arc::clone(&entry));
        entry
      });
      (inserted, out)
    };
    if inserted {
      if !self.is_root() {
        write(&self.inner.root.components.providers).add(self, &n);
      }
      self.inner.root.bump_adm_service_hashed(h);
    }
    Ok(Disposable { entry: out.unwrap_or_else(|| EffectEntry::from_output(EffectOutput::None, None, None)) })
  }
  pub(super) fn attach_child_fiber(&self, ctx: &Context, child: Fiber) -> Result<Disposable, CoreError> {
    let mut d = write(&self.inner.data);
    if !d.is_running() {
      return Err(if d.disposed { CoreError::Disposed } else { CoreError::NotRunning });
    }
    if !self.is_root() && d.generation != ctx.generation() {
      return Err(CoreError::StaleContext { expected: d.generation, actual: ctx.generation() });
    }
    let owner_weak = Some(Arc::downgrade(&self.inner));
    let mut out = None;
    d.disposables.push_back_with(|key| {
      let entry = EffectEntry::from_internal_with_key(InternalDisposer::ChildFiber(child), Some(EffectLabel::Borrowed("fiber")), owner_weak, key);
      out = Some(Arc::clone(&entry));
      entry
    });
    Ok(Disposable { entry: out.unwrap_or_else(|| EffectEntry::from_output(EffectOutput::None, None, None)) })
  }
  pub(super) fn effect_sync_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, ctx: &Context, f: F) -> Result<Disposable, CoreError> {
    self.assert_running_generation(ctx.generation())?;
    let mut d = write(&self.inner.data);
    if !d.is_running() || (!self.is_root() && d.generation != ctx.generation()) {
      return Err(CoreError::StaleContext { expected: d.generation, actual: ctx.generation() });
    }
    let owner_weak = Some(Arc::downgrade(&self.inner));
    let mut out = None;
    d.disposables.push_back_with(|key| {
      let entry = EffectEntry::from_internal_with_key(InternalDisposer::User(DisposerFn::Sync(Box::new(f))), Some(EffectLabel::Borrowed("dispose")), owner_weak, key);
      out = Some(Arc::clone(&entry));
      entry
    });
    Ok(Disposable { entry: out.unwrap_or_else(|| EffectEntry::from_output(EffectOutput::None, None, None)) })
  }
  pub(super) fn effect_with_label<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, ctx: &Context, setup: F, label: Option<EffectLabel>) -> Result<Disposable, CoreError> {
    self.effect_with_entry(ctx, || {
      let ctx_name = label.as_ref().map_or("effect", EffectLabel::as_str);
      Ok(EffectEntry::from_output(catch_sync(ctx_name, setup)?, label, Some(Arc::downgrade(&self.inner))))
    })
  }
  fn notify_provisions_if(&self, notify: bool) {
    if notify {
      let (provs, svcs): (Vec<_>, _) = (read(&self.inner.data).provisions.values().cloned().collect(), &self.inner.root.services);
      provs.into_iter().filter(|b| svcs.has_binding_id(&b.name, b.realm, b.id)).for_each(|b| svcs.notify_service_change(&b.ctx, &b.name, b.realm));
    }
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
        } else if d.state == FiberState::Loading {
          d.contender_retry = true;
          false
        } else {
          false
        }
      });
    }
  }
  pub(super) fn remove_provision(&self, b: &ServiceBinding) {
    let removed = {
      let mut d = write(&self.inner.data);
      d.provisions.get(&b.name, b.realm).is_some_and(|c| c.id == b.id) && d.provisions.remove(&b.name, b.realm).is_some()
    };
    if removed {
      self.inner.root.bump_adm_service_hashed(b.name_hash);
      if !self.is_root() {
        write(&self.inner.root.components.providers).remove(self.id(), &b.name);
      }
    }
  }
  fn unregister_providers_and_watchers(&self, declared: &[String], remove_fiber_entry: bool, base: Option<&Context>, old_inject: Option<&Inject>) {
    if self.is_root() {
      return;
    }
    if let (Some(base), Some(inj)) = (base, old_inject) {
      self.inner.root.services.update_watchers(self, base, inj, &Inject::empty());
    }
    if remove_fiber_entry || !declared.is_empty() {
      let mut idx = write(&self.inner.root.components.providers);
      declared.iter().for_each(|svc| idx.remove(self.id(), svc));
      idx.fibers.remove(&self.id());
    }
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
  pub(super) fn provides_in_realm(&self, name: &str, realm: RealmId) -> bool {
    let ctx = {
      let d = read(&self.inner.data);
      if d.provisions.contains(name, realm) {
        return true;
      }
      if !d.runtime.as_ref().is_some_and(|rt| rt.provide_set.contains(name)) {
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
      if d.disposed {
        disposed = true;
        false
      } else {
        (d.failure, d.needs_restart, d.needs_reeval) = (None, true, true);
        true
      }
    });
    if disposed { Err(CoreError::Disposed) } else { Ok(()) }
  }
  fn enter_task(&self) -> DropGuard<impl FnOnce() + 'static> {
    self.inner.active_tasks.fetch_add(1, Ordering::AcqRel);
    let fiber = self.clone();
    DropGuard(Some(move || fiber.inner.exit_task()))
  }
  pub(super) fn spawn(&self, fut: BoxFuture<'static, ()>) {
    if self.is_root() {
      self.inner.root.runtime.spawn(fut);
      return;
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
      }
      if !d.is_running() {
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
      }
      if let Some(sig) = &d.signal {
        return sig.clone();
      }
    }
    let mut d = write(&self.inner.data);
    if !d.is_running() { AbortSignal { inner: AbortInner::new(true) } } else { d.signal.get_or_insert_with(|| AbortSignal { inner: AbortInner::new(false) }).clone() }
  }
  pub fn snapshot(&self) -> FiberSnapshot {
    let (state, reason, pending_info) = {
      let d = read(&self.inner.data);
      let pending = (d.state == FiberState::Pending).then(|| (d.ctx.clone(), d.generation, Arc::clone(&d.inject)));
      (d.state, d.failure.as_ref().map(ToString::to_string), pending)
    };
    match state {
      FiberState::Pending => {
        let (ctx_opt, gen_id, inj) = pending_info.unwrap_or_else(|| (None, self.generation(), Arc::default()));
        let base = ctx_opt.unwrap_or_else(|| self.make_ctx(gen_id));
        FiberSnapshot::Pending { missing: inj.required_names().filter(|d| self.inner.root.services.lookup_slot(d, base.realm_id(d), &base, true).is_none()).map(str::to_owned).collect() }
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
      if entry.has_async_disposer() {
        let fiber = self.clone();
        self.inner.root.runtime.spawn(Box::pin(async move { fiber.report_if_err(entry.dispose_async(true).await) }));
      } else {
        self.report_if_err(entry.dispose_sync_only());
      }
      return Err(CoreError::StaleContext { expected: cur, actual: ctx.generation() });
    }
    Ok(Disposable { entry })
  }
  pub fn dispose(&self) -> impl Future<Output = Result<(), CoreError>> + Send + 'static {
    let fiber = self.clone();
    async move {
      if !fiber.is_root() {
        let mut deferred = Vec::new();
        if fiber.try_dispose_sync_into(true, false, &mut deferred) {
          if deferred.is_empty() {
            return Ok(());
          }
          return Self::dispose_deferred_async(deferred).await;
        }
      }
      fiber.dispose_async_slow().await
    }
  }
  #[cold]
  fn dispose_deferred_async(deferred: Vec<Fiber>) -> BoxFuture<'static, Result<(), CoreError>> {
    Box::pin(async move {
      for child in deferred {
        child.mark_disposed_and_cleanup().await;
      }
      Ok(())
    })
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
      let inline = {
        let mut d = write(&self.inner.data);
        if d.state == FiberState::Disposed {
          return Ok(());
        }
        if !d.driver_active && !d.disposed {
          (d.disposed, d.needs_restart, d.needs_reeval, d.driver_active) = (true, false, false, true);
          d.requested += 1;
          let parent_disp = d.parent_disposer.take();
          let was_ready = self.set_state_locked(&mut d, FiberState::Unloading);
          Some((parent_disp, was_ready))
        } else {
          None
        }
      };
      if let Some((parent_disp, was_ready)) = inline {
        let _ = parent_disp.map(|pd| pd.entry.detach_from_owner());
        let res = self.cleanup_effects_and_deps(was_ready).await;
        self.report_if_err(res);
        self.complete_disposed(true);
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
      if d.disposed {
        disposed = true;
        false
      } else {
        superseded = d.pending_update.replace(PendingUpdate { config, reply: tx });
        true
      }
    });
    if disposed {
      return Box::pin(ready(Err(CoreError::Disposed)));
    }
    let _ = superseded.map(|prev| prev.reply.send(Err(CoreError::custom("update superseded before it was accepted"))));
    Box::pin(async move { rx.await.unwrap_or(Err(CoreError::Disposed)) })
  }
  fn extract_disposed_locked(&self, d: &mut FiberData, clear_driver: bool) -> DisposedCleanup {
    (d.live, d.needs_reeval, d.needs_restart, d.observed) = (false, false, false, d.requested);
    if clear_driver {
      d.driver_active = false;
    }
    let (has_prov, pending_update, contender_keys) = (std::mem::take(&mut d.has_provider_entry), d.pending_update.take(), std::mem::take(&mut d.contender_keys));
    self.set_state_locked(d, FiberState::Disposed);
    let (base, declared, rt_id, old_inject) = if self.is_root() {
      (None, Vec::new(), None, None)
    } else {
      let (declared, old_inject) = (d.runtime.as_ref().map(|r| r.provide.clone()).unwrap_or_default(), std::mem::take(&mut d.inject));
      let base = (!old_inject.is_empty()).then(|| d.ctx.take().unwrap_or_else(|| self.make_ctx(d.generation)));
      (d.config, d.ctx, d.failure) = (None, None, None);
      let rt_id = d.runtime.take().and_then(|r| r.remove_fiber(self.id()).then_some(r.id));
      (base, declared, rt_id, (!old_inject.is_empty()).then_some(old_inject))
    };
    DisposedCleanup { base, declared, rt_id, old_inject, pending_update, has_prov, contender_keys }
  }
  fn finish_disposed_cleanup(&self, c: DisposedCleanup) {
    if c.old_inject.is_some() || c.has_prov {
      self.inner.root.bump_adm_structural();
    }
    self.notify_settle();
    drop(c.pending_update);
    if !c.contender_keys.is_empty() {
      self.inner.root.services.remove_contender(self.id(), &c.contender_keys);
    }
    if let Some(id) = c.rt_id {
      self.inner.root.components.prune_runtime_if_empty(id, None);
    }
    self.unregister_providers_and_watchers(&c.declared, c.has_prov, c.base.as_ref(), c.old_inject.as_deref());
  }
  fn complete_disposed(&self, clear_driver: bool) {
    let cleanup = self.extract_disposed_locked(&mut write(&self.inner.data), clear_driver);
    self.finish_disposed_cleanup(cleanup);
  }
  fn can_dispose_sync_tree(&self, depth: usize) -> bool {
    if depth > 64 {
      return false;
    }
    let d = read(&self.inner.data);
    if d.state == FiberState::Disposed {
      return true;
    }
    if d.driver_active || d.disposed || self.inner.active_tasks.load(Ordering::Acquire) > 0 || !d.provisions.is_empty() {
      return false;
    }
    d.disposables.iter().all(|(_, e)| e.can_dispose_sync_tree(depth + 1))
  }
  fn try_dispose_sync_into(&self, detach_parent: bool, prechecked: bool, deferred: &mut Vec<Fiber>) -> bool {
    let (parent_disp, signal, tasks_cancel, mut disposables, deps, fast_cleanup) = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return true;
      }
      let sync_ok = if prechecked { d.disposables.iter().all(|(_, e)| e.can_dispose_sync_shallow()) } else { d.disposables.iter().all(|(_, e)| e.can_dispose_sync_tree(0)) };
      if d.driver_active || d.disposed || self.inner.active_tasks.load(Ordering::Acquire) > 0 || !d.provisions.is_empty() || !sync_ok {
        return false;
      }
      (d.disposed, d.needs_restart, d.needs_reeval, d.live) = (true, false, false, false);
      d.requested += 1;
      d.optional_ids.clear();
      let parent_disp = if detach_parent { d.parent_disposer.take() } else { None };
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
    if !deps.is_empty() {
      deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
    }
    if let Some(cleanup) = fast_cleanup {
      self.finish_disposed_cleanup(cleanup);
      return true;
    }
    signal.into_iter().for_each(|s| s.trigger(None));
    let mut mode = SyncMode::Defer(deferred);
    while let Some(entry) = disposables.pop_back() {
      self.report_if_err(entry.dispose_owned_sync(&mut mode));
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
      self.unregister_providers_and_watchers(&runtime.provide, true, Some(&base), Some(&new_inject));
      return;
    }
    let _ = self.restart();
  }
  pub async fn settle(&self) -> FiberSnapshot {
    let target = {
      let d = read(&self.inner.data);
      if !d.driver_active && !d.needs_restart && !d.needs_reeval && d.pending_update.is_none() && (!d.disposed || d.state == FiberState::Disposed) {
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
    if !entry.has_async_disposer() {
      self.report_if_err(entry.dispose_sync_inner(false, SyncMode::Strict));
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
      let signal = d.signal.take();
      let tasks_cancel = d.tasks_cancel.take();
      let disposables = std::mem::take(&mut d.disposables);
      let provisions = std::mem::take(&mut d.provisions);
      let fast_deps = if signal.is_none() && tasks_cancel.is_none() && disposables.is_empty() && provisions.is_empty() && self.inner.active_tasks.load(Ordering::Acquire) == 0 {
        d.live = false;
        d.optional_ids.clear();
        Some(std::mem::take(&mut d.dependencies))
      } else {
        None
      };
      (signal, tasks_cancel, disposables, provisions, fast_deps)
    };
    if let Some(deps) = fast_deps {
      deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
      return Ok(());
    }
    if !provisions.is_empty() {
      provisions.values().for_each(|b| self.inner.root.bump_adm_service_hashed(b.name_hash));
      if !self.is_root() {
        let mut idx = write(&self.inner.root.components.providers);
        provisions.values().for_each(|b| idx.remove(self.id(), &b.name));
      }
    }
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
    provisions.values().for_each(|b| self.inner.root.services.wake_contenders(&b.name, b.realm));
    while let Some(entry) = disposables.pop_back() {
      if let Some(err) = self.dispose_effect_entry(entry, &mut get_deadline).await {
        timeout_err.get_or_insert(err);
      }
    }
    self.clear_dependencies();
    timeout_err.map_or(Ok(()), Err)
  }
  pub async fn await_active(&self) -> Result<(), CoreError> {
    if (self.inner.state_bits.load(Ordering::Acquire) & 0x3f) == FiberState::Active as u8 {
      return Ok(());
    }
    self.await_active_slow().await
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
    if !self.is_root() {
      let mut deferred = Vec::new();
      if self.try_dispose_sync_into(false, false, &mut deferred) {
        for child in deferred {
          Box::pin(child.mark_disposed_and_cleanup()).await;
        }
        return;
      }
    }
    let (in_apply, mut signal) = (in_active_apply(self), None);
    self.poke_and_notify(|d| {
      if d.state == FiberState::Disposed || std::mem::replace(&mut d.disposed, true) {
        return false;
      }
      self.sync_bits(d);
      signal = d.signal.take();
      true
    });
    signal.into_iter().for_each(|s| s.trigger(None));
    if !in_apply {
      self.wait_settle(|| self.state() == FiberState::Disposed).await;
    }
  }
  async fn drive(&self) {
    while self.run_steps(false).await {
      let upd = write(&self.inner.data).pending_update.take();
      if let Some(upd) = upd {
        let res = self.run_update(Arc::clone(&upd.config)).await;
        self.run_steps(true).await;
        let _ = upd.reply.send(res.and_then(|()| self.post_update_outcome()));
      }
    }
  }
  async fn run_steps(&self, after_update: bool) -> bool {
    loop {
      let (action, wake_settle) = {
        let mut d = write(&self.inner.data);
        if after_update && self.is_root() {
          d.needs_reeval = false;
        }
        // 0 = stop, 1 = eval(live), 2 = eval(start), 3 = update, 4 = done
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
    enum EvalAction {
      Done,
      ApplyEmpty(Context, AnyArc, Option<Arc<ComponentRuntime>>),
      Resolve(Arc<Inject>),
    }
    let action = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      if d.inject.is_empty() && !is_live {
        if d.disposed {
          EvalAction::Done
        } else {
          (d.generation, d.live) = (d.generation + 1, true);
          let gen_id = d.generation;
          self.inner.generation.store(gen_id, Ordering::Release);
          let run_ctx = self.reuse_or_make_ctx(&mut d, gen_id);
          (d.signal, d.failure) = (None, None);
          d.optional_ids.clear();
          self.set_state_locked(&mut d, FiberState::Loading);
          d.dependencies.clear();
          EvalAction::ApplyEmpty(run_ctx, d.config.clone().unwrap_or_else(unit_arc), d.runtime.clone())
        }
      } else if d.inject.is_empty() && d.dependencies.is_empty() && d.optional_ids.is_empty() {
        let notify = d.state == FiberState::Loading && !d.disposed && self.set_state_locked(&mut d, FiberState::Active);
        drop(d);
        return self.notify_provisions_if(notify);
      } else {
        EvalAction::Resolve(Arc::clone(&d.inject))
      }
    };
    let inject = match action {
      EvalAction::Done => return,
      EvalAction::ApplyEmpty(run_ctx, config, runtime) => return self.execute_committed_apply(run_ctx, config, runtime).await,
      EvalAction::Resolve(inj) => inj,
    };
    let base = self.ctx();
    let resolve = |dep: &str| self.inner.root.services.lookup_slot(dep, base.realm_id(dep), &base, true);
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
    let opt_ids: Vec<_> = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id))).collect();
    let changed = {
      let d = read(&self.inner.data);
      res.iter().any(|r| d.dependencies.get(&r.name, r.realm).is_none_or(|cur| cur.id != r.id)) || d.optional_ids != opt_ids
    };
    if changed {
      let w = self.set_state(FiberState::Unloading);
      if let Err(e) = self.cleanup_effects_and_deps(w).await {
        self.record_failure(e);
      } else {
        self.set_pending_reeval(true);
      }
    } else {
      let keep: HashSet<u64> = res.iter().map(|i| i.id).chain(opt_resolved.iter().filter_map(|(_, o)| o.as_ref().map(|i| i.id))).collect();
      let mut dropped = Vec::new();
      let notify = {
        let mut d = write(&self.inner.data);
        d.dependencies.retain(|b| {
          keep.contains(&b.id) || {
            dropped.push(Arc::clone(b));
            false
          }
        });
        d.state == FiberState::Loading && !d.disposed && self.set_state_locked(&mut d, FiberState::Active)
      };
      dropped.into_iter().for_each(|dep| dep.remove_dependent(self.id()));
      self.notify_provisions_if(notify);
    }
  }
  async fn run_apply(&self, mut resolved: Vec<Arc<ServiceBinding>>, opt_resolved: Vec<(String, Option<Arc<ServiceBinding>>)>) {
    if (self.inner.state_bits.load(Ordering::Acquire) & 0x10) != 0 {
      return;
    }
    let opt_ids: Vec<_> = if opt_resolved.is_empty() { Vec::new() } else { opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id))).collect() };
    resolved.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
    for (i, dep) in resolved.iter().enumerate() {
      if !dep.try_add_dependent(self, &self.inner.root.services) {
        resolved[..i].iter().for_each(|d| d.remove_dependent(self.id()));
        return self.set_pending_reeval(true);
      }
    }
    let committed = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        Err(resolved)
      } else {
        (d.generation, d.live) = (d.generation + 1, true);
        let gen_id = d.generation;
        self.inner.generation.store(gen_id, Ordering::Release);
        let run_ctx = self.reuse_or_make_ctx(&mut d, gen_id);
        (d.signal, d.failure, d.optional_ids) = (None, None, opt_ids);
        self.set_state_locked(&mut d, FiberState::Loading);
        d.dependencies.clear();
        for dep in resolved {
          let (n, r) = (Arc::clone(&dep.name), dep.realm);
          d.dependencies.insert(n, r, dep);
        }
        Ok((run_ctx, d.config.clone().unwrap_or_else(unit_arc), d.runtime.clone()))
      }
    };
    let (run_ctx, config, runtime) = match committed {
      Ok(v) => v,
      Err(resolved) => {
        resolved.into_iter().for_each(|d| d.remove_dependent(self.id()));
        return;
      }
    };
    self.execute_committed_apply(run_ctx, config, runtime).await;
  }
  async fn execute_committed_apply(&self, run_ctx: Context, config: AnyArc, runtime: Option<Arc<ComponentRuntime>>) {
    let Some(rt) = runtime else { return self.notify_provisions_if(self.set_state(FiberState::Active)) };
    let run_gen = run_ctx.generation();
    let res = match &rt.executor {
      ComponentExecutor::Sync(f) => {
        let f = Arc::clone(f);
        LOCAL_APPLY_STACK.with(|s| s.borrow_mut().push(self.clone()));
        let _g = DropGuard(Some(|| LOCAL_APPLY_STACK.with(|s| drop(s.borrow_mut().pop()))));
        catch_sync("component apply", move || f(run_ctx, config))
      }
      ComponentExecutor::Async(exec) => {
        let exec = Arc::clone(exec);
        scope_active_apply(self, run_before(self.deadline(true), catch_async_res("component apply", || exec(run_ctx.clone(), config)))).await.unwrap_or_else(|d| Err(self.timeout_err("apply", d)))
      }
    };
    match self.commit_apply_result(run_gen, &rt, res, false).0 {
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
}

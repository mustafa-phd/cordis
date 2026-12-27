use crate::{
  component::{ComponentExecutor, ComponentRuntime},
  context::{Context, RootState},
  events::{AsyncNext, EventBus, HookEntry, run_cascade},
  reflect::{FiberAdmCache, Inject, RealmId, empty_inject},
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
type UpdateHookFn = Arc<dyn Fn(AnyArc, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;

thread_local! { static LOCAL_APPLY_STACK: std::cell::RefCell<Vec<Fiber>> = const { std::cell::RefCell::new(Vec::new()) }; }

fn in_active_apply(fiber: &Fiber) -> bool {
  LOCAL_APPLY_STACK.try_with(|s| s.borrow().iter().any(|cur| fiber.is_ancestor_of(cur))).unwrap_or(false)
}
fn push_active_apply(fiber: &Fiber) -> DropGuard<impl FnOnce()> {
  let ok = LOCAL_APPLY_STACK.try_with(|s| s.borrow_mut().push(fiber.clone())).is_ok();
  DropGuard(ok.then_some(|| _ = LOCAL_APPLY_STACK.try_with(|s| drop(s.borrow_mut().pop()))))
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

type EffectState = (Vec<Arc<EffectEntry>>, Option<InternalDisposer>, Option<Weak<FiberInner>>, Option<Key>);
type EffectStep = (u64, Option<InternalDisposer>, Option<Weak<FiberInner>>, Option<Key>);
pub(super) struct EffectEntry {
  id: u64,
  label: Option<EffectLabel>,
  has_async_subtree: bool,
  disposed: AtomicBool,
  state: Mutex<EffectState>,
}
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
    match &lock(&self.state).1 {
      Some(InternalDisposer::EventHook { bus, entry }) => Some(f(bus, entry)),
      _ => None,
    }
  }
  fn detach_step(id: u64, owner: Option<Weak<FiberInner>>, key: Option<Key>) {
    if let Some((i, k)) = owner.and_then(|w| w.upgrade()).zip(key) {
      let mut d = write(&i.data);
      d.disposables.get(k).is_some_and(|e| e.id == id).then(|| d.disposables.remove(k));
    }
  }
  fn detach_from_owner(&self) {
    let (o, k) = {
      let mut st = lock(&self.state);
      (st.2.take(), st.3.take())
    };
    Self::detach_step(self.id, o, k);
  }
  fn mk(has_async_subtree: bool, children: Vec<Arc<Self>>, disposer: Option<InternalDisposer>, label: Option<EffectLabel>, owner: Option<Weak<FiberInner>>, key: Option<Key>) -> Arc<Self> {
    Arc::new(Self { id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed), label, has_async_subtree, disposed: AtomicBool::new(false), state: Mutex::new((children, disposer, owner, key)) })
  }
  fn from_output(output: EffectOutput, label: Option<EffectLabel>, owner: Option<Weak<FiberInner>>) -> Arc<Self> {
    match output {
      EffectOutput::None => Self::mk(false, Vec::new(), None, label, owner, None),
      EffectOutput::Disposer(d) => Self::mk(matches!(d, DisposerFn::Async(_)), Vec::new(), Some(InternalDisposer::User(d)), label, owner, None),
      EffectOutput::Children(ds) => {
        Self::mk(ds.iter().any(|d| d.entry.has_async_subtree), ds.into_iter().inspect(|d| d.entry.detach_from_owner()).map(|d| d.entry).collect(), None, label, owner, None)
      }
    }
  }
  fn run_sync_disposer(disposer: Option<InternalDisposer>, mode: &mut SyncMode<'_>) -> Result<(), CoreError> {
    match disposer {
      Some(InternalDisposer::User(DisposerFn::Sync(f))) => catch_sync("sync disposer", f),
      Some(InternalDisposer::EventHook { bus, entry }) => Ok(_ = bus.dispose_hook(&entry)),
      Some(InternalDisposer::Provider { svcs, binding }) if matches!(mode, SyncMode::Fallback) => {
        svcs.unregister_binding(&binding, false).0.then(|| svcs.wake_contenders(&binding.name, binding.realm));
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
  fn collect_steps(id: u64, (ch, d, o, k): EffectState) -> Vec<EffectStep> {
    if ch.is_empty() {
      return vec![(id, d, o, k)];
    }
    let (mut stack, mut steps): (Vec<Result<Arc<EffectEntry>, EffectStep>>, _) = (std::iter::once(Err((id, d, o, k))).chain(ch.into_iter().map(Ok)).collect(), Vec::new());
    while let Some(frame) = stack.pop() {
      match frame {
        Err(step) => steps.push(step),
        Ok(node) if !node.disposed.swap(true, Ordering::SeqCst) => {
          let (c, d, o, k) = std::mem::take(&mut *lock(&node.state));
          stack.push(Err((node.id, d, o, k)));
          stack.extend(c.into_iter().map(Ok));
        }
        Ok(_) => {}
      }
    }
    steps
  }
  fn run_sync_steps(id: u64, state: EffectState, detach: bool, mode: &mut SyncMode<'_>) -> Result<(), CoreError> {
    let mut err = None;
    for (sid, disposer, owner, key) in Self::collect_steps(id, state) {
      err = err.or_else(|| Self::run_sync_disposer(disposer, mode).err());
      detach.then(|| Self::detach_step(sid, owner, key));
    }
    err.map_or(Ok(()), Err)
  }
  fn is_sync_disposable(self: &Arc<Self>, child_depth: Option<Option<usize>>) -> bool {
    if !self.has_async_subtree || self.disposed.load(Ordering::SeqCst) {
      return true;
    }
    let mut stack = vec![Arc::clone(self)];
    while let Some(c) = stack.pop() {
      if !c.has_async_subtree || c.disposed.load(Ordering::SeqCst) {
        continue;
      }
      let cs = lock(&c.state);
      let ok = match (&cs.1, child_depth) {
        (Some(InternalDisposer::User(DisposerFn::Sync(_)) | InternalDisposer::EventHook { .. }) | None, _) => true,
        (Some(InternalDisposer::ChildFiber(child)), Some(depth)) => !depth.is_some_and(|d| d > 64) && cs.0.is_empty() && depth.is_none_or(|d| child.can_dispose_sync_tree(d + 1)),
        _ => false,
      };
      if !ok || (child_depth.is_some() && !cs.0.is_empty()) {
        return false;
      }
      stack.extend(cs.0.iter().cloned());
    }
    true
  }
  fn dispose_sync_inner(self: &Arc<Self>, detach: bool, mode: &mut SyncMode<'_>) -> Result<(), CoreError> {
    if self.has_async_subtree && matches!(mode, SyncMode::Strict) && !self.is_sync_disposable(None) {
      return Err(CoreError::AsyncDisposalRequired);
    }
    if self.disposed.swap(true, if self.has_async_subtree { Ordering::SeqCst } else { Ordering::AcqRel }) {
      return Ok(());
    }
    Self::run_sync_steps(self.id, std::mem::take(&mut *lock(&self.state)), detach, mode)
  }
  async fn dispose_provider(svcs: &ServiceRegistryInner, binding: &Arc<ServiceBinding>, inline_detach: Option<(Key, u64)>) {
    let (removed, had_deps) = svcs.unregister_binding_with_detach(binding, binding.ctx.fiber().is_ready(), inline_detach);
    if removed {
      let _wake = DropGuard(Some(|| svcs.wake_contenders(&binding.name, binding.realm)));
      if had_deps {
        binding.wait_dependents_empty().await;
      }
    }
  }
  async fn run_async_parts(id: u64, state: EffectState, detach: bool) -> Result<(), CoreError> {
    let mut err = None;
    for (sid, disposer, owner, key) in Self::collect_steps(id, state) {
      let res = match disposer {
        Some(InternalDisposer::User(DisposerFn::Async(f))) => catch_async_res("async disposer", f).await,
        Some(InternalDisposer::Provider { svcs, binding }) => {
          Self::dispose_provider(&svcs, &binding, None).await;
          Ok(())
        }
        Some(InternalDisposer::ChildFiber(fiber)) => {
          fiber.mark_disposed_and_cleanup().await;
          Ok(())
        }
        other => Self::run_sync_disposer(other, &mut SyncMode::Strict),
      };
      detach.then(|| Self::detach_step(sid, owner, key));
      err = err.or_else(|| res.err());
    }
    err.map_or(Ok(()), Err)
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
    self.entry.dispose_sync_inner(true, &mut SyncMode::Strict)
  }
  pub async fn dispose(&self) -> Result<(), CoreError> {
    if !self.entry.has_async_subtree {
      return self.dispose_sync();
    }
    if self.entry.disposed.swap(true, Ordering::SeqCst) {
      return Ok(());
    }
    let p = std::mem::take(&mut *lock(&self.entry.state));
    if p.0.is_empty()
      && let Some(InternalDisposer::Provider { svcs, binding }) = p.1
    {
      let inline_detach = p.2.as_ref().is_some_and(|w| std::ptr::eq(w.as_ptr(), Arc::as_ptr(&binding.ctx.fiber().inner))).then(|| p.3.map(|k| (k, self.entry.id))).flatten();
      EffectEntry::dispose_provider(&svcs, &binding, inline_detach).await;
      inline_detach.is_none().then(|| EffectEntry::detach_step(self.entry.id, p.2, p.3));
      return Ok(());
    }
    Box::pin(EffectEntry::run_async_parts(self.entry.id, p, true)).await
  }
}

#[derive(Default)]
pub(super) struct RuntimeTracker {
  pub(super) active: AtomicUsize,
  pub(super) idle: Notify,
}
impl RuntimeTracker {
  fn exit_work(&self) {
    (self.active.fetch_sub(1, Ordering::AcqRel) == 1).then(|| self.idle.notify_waiters());
  }
  fn try_spawn_work<F: Future<Output = ()> + Send + 'static>(&self, make: impl FnOnce() -> F) -> bool {
    tokio::runtime::Handle::try_current()
      .map(|h| {
        self.active.fetch_add(1, Ordering::AcqRel);
        h.spawn(make());
      })
      .is_ok()
  }
  fn spawn(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    let t = Arc::clone(self);
    _ = self.try_spawn_work(|| async move {
      let _g = DropGuard(Some(move || t.exit_work()));
      fut.await;
    });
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

type UpdateHookEntry = (AtomicBool, UpdateHookFn);
type PendingUpdate = (AnyArc, oneshot::Sender<Result<(), CoreError>>);
type ApplyOutcome = Option<Result<Arc<EffectEntry>, (CoreError, bool)>>;
type DisposedCleanup = (Option<Context>, Vec<String>, Option<u64>, Option<Arc<Inject>>, Option<PendingUpdate>, bool, Vec<(Arc<str>, RealmId)>, Vec<(Arc<str>, RealmId)>);
type CleanupParts = (Option<AbortSignal>, Option<AbortSignal>, Chain<Arc<EffectEntry>>, RealmMap<Arc<ServiceBinding>>, RealmMap<BindingChain>);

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
  pub(super) inject: Option<Arc<Inject>>,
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
    (self.signal.take(), self.tasks_cancel.take(), std::mem::take(&mut self.disposables), std::mem::take(&mut self.provisions), std::mem::take(&mut self.dependencies))
  }
}
impl Drop for FiberInner {
  fn drop(&mut self) {
    let keys = std::mem::take(&mut self.data.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner).contender_keys);
    (!keys.is_empty()).then(|| self.root.services.remove_contender(self.id, &keys));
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

#[derive(Clone)]
pub struct Fiber {
  pub(super) inner: Arc<FiberInner>,
}
impl_debug! {
  Disposable: |s, f| f.debug_struct("Disposable").field("id", &s.entry.id).field("label", &s.entry.label).finish();
  Fiber: |s, f| f.debug_struct("Fiber").field("id", &s.id()).field("name", &s.name()).field("state", &s.state()).finish();
}

macro_rules! fiber_getters {
  ($($m:ident() -> $ret:ty => $f:ident;)+) => { $(pub fn $m(&self) -> $ret { self.inner.$f })+ };
  (bits $($m:ident() -> bool => $mask:literal $op:tt $val:literal;)+) => { $(pub fn $m(&self) -> bool { (self.inner.state_bits.load(Ordering::Acquire) & $mask) $op $val })+ };
}
impl Fiber {
  fn build(id: u64, is_root: bool, root: Arc<RootState>, parent: Option<Context>, options: FiberOptions, data: FiberData) -> Self {
    let ancestor_ids = parent.as_ref().map_or_else(|| IdPath::single(id), |p| p.fiber().inner.ancestor_ids.push(id));
    let (state_bits, generation, active_tasks, settle_waiters) =
      (AtomicU8::new(data.state.encode(data.disposed, data.is_busy())), AtomicU64::new(data.generation), AtomicUsize::new(0), AtomicUsize::new(0));
    let (tasks_notify, settle_notify, data, adm_cache) = (Notify::new(), Notify::new(), RwLock::new(data), ArcSwapOption::empty());
    Self { inner: Arc::new(FiberInner { id, is_root, root, parent, ancestor_ids, options, state_bits, generation, active_tasks, settle_waiters, tasks_notify, settle_notify, data, adm_cache }) }
  }
  pub(super) fn new_root(root: Arc<RootState>) -> Self {
    Self::build(0, true, root, None, FiberOptions::default(), FiberData { state: FiberState::Active, generation: 1, config: Some(unit_arc()), ..Default::default() })
  }
  pub(super) fn new_child(root: Arc<RootState>, parent: Context, options: FiberOptions, config: AnyArc, inject: Arc<Inject>, runtime: Arc<ComponentRuntime>) -> Self {
    Self::build(
      NEXT_FIBER_ID.fetch_add(1, Ordering::Relaxed),
      false,
      root,
      Some(parent),
      options,
      FiberData { state: FiberState::Pending, config: Some(config), inject: (!inject.is_empty()).then_some(inject), runtime: Some(runtime), ..Default::default() },
    )
  }
  fiber_getters! { id() -> u64 => id; is_root() -> bool => is_root; }
  fiber_getters! { bits is_ready() -> bool => 0x0b == 2; is_disposed() -> bool => 0x10 != 0; }
  pub fn name(&self) -> String {
    self.name_arc().to_string()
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
    read(&self.inner.data).inject.as_deref().cloned().unwrap_or_default()
  }
  pub fn state(&self) -> FiberState {
    use FiberState::*;
    [Pending, Loading, Active, Failed, Disposed, Unloading, Updating].get((self.inner.state_bits.load(Ordering::Acquire) & 0x0f) as usize).copied().unwrap_or(Pending)
  }
  pub fn generation(&self) -> u64 {
    self.inner.generation.load(Ordering::Acquire)
  }
  pub fn begin_dispose(&self) {
    if !self.inner.is_root {
      let mut d = write(&self.inner.data);
      (!std::mem::replace(&mut d.disposed, true)).then(|| self.sync_bits(&d));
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
    self.effect_with_entry(ctx, || Ok(EffectEntry::from_output(catch_sync(label.unwrap_or("effect"), setup)?, label.map(|s| EffectLabel::Owned(s.to_owned())), Some(Arc::downgrade(&self.inner)))))
  }
  pub(super) fn attach_child_fiber(&self, ctx: &Context, child: Fiber) -> Result<Disposable, CoreError> {
    let mut d = write(&self.inner.data);
    self.ensure_running_gen_locked(&d, ctx.generation(), false)?;
    Ok(self.push_internal_disposable(&mut d, InternalDisposer::ChildFiber(child), Some(EffectLabel::Borrowed("fiber"))))
  }
  fn attach_running_disposable(&self, ctx: &Context, disposer: InternalDisposer, label: EffectLabel) -> Result<Disposable, CoreError> {
    self.assert_running_generation(ctx.generation())?;
    let mut d = write(&self.inner.data);
    self.ensure_running_gen_locked(&d, ctx.generation(), true)?;
    Ok(self.push_internal_disposable(&mut d, disposer, Some(label)))
  }
  pub(super) fn attach_event_hook(&self, ctx: &Context, bus: Arc<EventBus>, entry: Arc<HookEntry>, label: EffectLabel) -> Result<Disposable, CoreError> {
    self.attach_running_disposable(ctx, InternalDisposer::EventHook { bus, entry }, label)
  }
  pub(super) fn effect_sync_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, ctx: &Context, f: F) -> Result<Disposable, CoreError> {
    self.attach_running_disposable(ctx, InternalDisposer::User(DisposerFn::Sync(Box::new(f))), EffectLabel::Borrowed("dispose"))
  }
  pub(super) fn trigger_reevaluate(&self) {
    (!self.inner.is_root).then(|| self.poke_and_notify(|d| !d.disposed && (d.needs_reeval = true, true).1));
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
  fn notify_settle(&self) {
    (self.inner.settle_waiters.load(Ordering::Acquire) > 0).then(|| self.inner.settle_notify.notify_waiters());
  }
  fn sync_bits(&self, d: &FiberData) {
    self.inner.state_bits.store(d.state.encode(d.disposed, d.is_busy()), Ordering::Release)
  }
  fn deadline(&self, apply: bool) -> Deadline {
    start_deadline(if apply { self.inner.options.apply_timeout } else { self.inner.options.dispose_timeout }.or(Some(DEFAULT_TIMEOUT)))
  }
  fn set_state_locked(&self, d: &mut FiberData, st: FiberState) -> bool {
    let ch = matches!(d.state, FiberState::Active | FiberState::Updating) != matches!(st, FiberState::Active | FiberState::Updating);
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
  fn make_ctx(&self, g: u64) -> Context {
    self.inner.parent.as_ref().map_or_else(|| Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone()), |p| p.set_child_fiber(self.clone(), g))
  }
  fn timeout_err(&self, phase: &str, d: Duration) -> CoreError {
    CoreError::Timeout { component: Some(self.name()), phase: phase.to_owned(), timeout_ms: Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX)) }
  }
  fn attach_disposable_locked(&self, d: &mut FiberData, gen_id: u64, entry: &Arc<EffectEntry>) -> bool {
    d.is_running() && (self.inner.is_root || d.generation == gen_id) && {
      lock(&entry.state).3 = Some(d.disposables.push_back(Arc::clone(entry)));
      true
    }
  }
  fn complete_disposed(&self, clear_driver: bool) {
    let c = self.extract_disposed_locked(&mut write(&self.inner.data), clear_driver);
    self.finish_disposed_cleanup(c);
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
      if !self.inner.is_root {
        let mut idx = write(&self.inner.root.components.providers);
        provisions.values().for_each(|b| idx.remove(self.id(), &b.name));
      }
    }
  }
  fn enter_task(&self) -> DropGuard<impl FnOnce() + 'static> {
    self.inner.active_tasks.fetch_add(1, Ordering::AcqRel);
    let inner = Arc::clone(&self.inner);
    DropGuard(Some(move || _ = (inner.active_tasks.fetch_sub(1, Ordering::AcqRel) == 1).then(|| inner.tasks_notify.notify_waiters())))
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
  fn clear_driver_active(&self) -> bool {
    let mut d = write(&self.inner.data);
    let was = std::mem::replace(&mut d.driver_active, false);
    self.sync_bits(&d);
    was
  }
  fn spawn_driver_or_rollback<F: Future<Output = ()> + Send + 'static>(&self, fut: F) -> bool {
    tokio::runtime::Handle::try_current().map(|h| h.spawn(fut)).is_ok() || {
      self.clear_driver_active().then(|| self.inner.root.runtime.exit_work());
      false
    }
  }
  fn run_sync_fallback_cleanup(&self, (signal, tasks_cancel, mut disposables, provisions, deps): CleanupParts, complete: bool) {
    if !provisions.is_empty() {
      self.detach_provisions_from_providers(&provisions);
      provisions.values().for_each(|b| _ = self.inner.root.services.unregister_binding(b, false));
    }
    signal.into_iter().chain(tasks_cancel).for_each(|sig| sig.trigger(None));
    while let Some(entry) = disposables.pop_back() {
      self.report_if_err(entry.dispose_sync_inner(false, &mut SyncMode::Fallback));
    }
    deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
    provisions.values().for_each(|b| self.inner.root.services.wake_contenders(&b.name, b.realm));
    complete.then(|| self.complete_disposed(true));
  }
  fn dispose_sync_fallback(&self) {
    let parts = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return;
      } else if d.driver_active {
        (d.disposed, d.requested) = (true, d.requested + 1);
        return self.sync_bits(&d);
      }
      (d.disposed, d.needs_restart, d.needs_reeval, d.driver_active, d.parent_disposer) = (true, false, false, true, None);
      d.requested += 1;
      self.set_state_locked(&mut d, FiberState::Unloading);
      d.take_cleanup_parts()
    };
    self.run_sync_fallback_cleanup(parts, true);
  }
  fn finish_sync_driver_locked(&self, d: &mut FiberData) -> Option<bool> {
    let has_work = d.needs_restart || d.needs_reeval || d.pending_update.is_some() || (d.disposed && d.state != FiberState::Disposed);
    if has_work && tokio::runtime::Handle::try_current().is_ok() {
      self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
      Some(true)
    } else if d.disposed && d.state != FiberState::Disposed {
      self.set_state_locked(d, FiberState::Unloading);
      Some(false)
    } else {
      (d.driver_active, d.observed) = (false, d.requested);
      self.sync_bits(d);
      None
    }
  }
  fn begin_apply_run(&self, d: &mut FiberData) -> (Context, AnyArc, Option<Arc<ComponentRuntime>>) {
    (d.generation, d.live, d.signal, d.failure) = (d.generation + 1, true, None, None);
    self.inner.generation.store(d.generation, Ordering::Release);
    let run_ctx = match d.ctx.as_mut() {
      Some(ex) if ex.generation() == d.generation => ex.clone(),
      Some(ex) => {
        if let Some(i) = Arc::get_mut(&mut ex.inner) {
          i.generation = d.generation;
          ex.clone()
        } else {
          d.ctx.insert(self.make_ctx(d.generation)).clone()
        }
      }
      None => d.ctx.insert(self.make_ctx(d.generation)).clone(),
    };
    self.set_state_locked(d, FiberState::Loading);
    (run_ctx, d.config.clone().unwrap_or_else(unit_arc), d.runtime.clone())
  }
  fn push_internal_disposable(&self, d: &mut FiberData, disposer: InternalDisposer, label: Option<EffectLabel>) -> Disposable {
    let (ow, mut out, is_async) = (Some(Arc::downgrade(&self.inner)), None, !matches!(disposer, InternalDisposer::User(DisposerFn::Sync(_)) | InternalDisposer::EventHook { .. }));
    d.disposables.push_back_with(|key| {
      let e = EffectEntry::mk(is_async, Vec::new(), Some(disposer), label, ow, Some(key));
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
    } else if !self.inner.is_root && d.generation != gen_id {
      Err(CoreError::StaleContext { expected: d.generation, actual: gen_id })
    } else {
      Ok(())
    }
  }
  #[inline]
  pub(super) fn assert_running_generation(&self, g: u64) -> Result<(), CoreError> {
    let b = self.inner.state_bits.load(Ordering::Acquire);
    if (b & 0x10) != 0 {
      Err(CoreError::Disposed)
    } else if !matches!(b & 0x0f, 1 | 2 | 6) {
      Err(CoreError::NotRunning)
    } else if !self.inner.is_root && self.inner.generation.load(Ordering::Acquire) != g {
      Err(CoreError::StaleContext { expected: self.inner.generation.load(Ordering::Acquire), actual: g })
    } else {
      Ok(())
    }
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
      detach.filter(|&(k, id)| d.disposables.get(k).is_some_and(|e| e.id == id)).map(|(k, _)| d.disposables.remove(k));
      d.provisions.get(&b.name, b.realm).is_some_and(|c| c.id == b.id) && d.provisions.remove(&b.name, b.realm).is_some()
    };
    if removed {
      self.inner.root.bump_adm_service_hashed(b.name_hash);
      (!self.inner.is_root).then(|| write(&self.inner.root.components.providers).remove(self.id(), &b.name));
    }
  }
  fn unregister_providers_and_watchers(&self, declared: &[String], rm: bool, base: Option<&Context>, old_inj: Option<&Inject>) {
    if !self.inner.is_root {
      if let Some((b, i)) = base.zip(old_inj) {
        self.inner.root.services.update_watchers(self, b, i, &Inject::empty());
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
      } else if !d.runtime.as_ref().is_some_and(|rt| rt.provide.iter().any(|p| p == name)) {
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
      start && (self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel), true).1
    };
    if spawn {
      let fiber = self.clone();
      _ = self.spawn_driver_or_rollback(async move { fiber.drive().await });
    }
  }
  pub fn restart(&self) -> Result<(), CoreError> {
    let mut disposed = false;
    self.poke_and_notify(|d| {
      disposed = d.disposed;
      !disposed && ((d.failure, d.needs_restart, d.needs_reeval) = (None, true, true), true).1
    });
    if disposed { Err(CoreError::Disposed) } else { Ok(()) }
  }
  pub(super) fn spawn(&self, fut: BoxFuture<'static, ()>) {
    if self.inner.is_root {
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
      _ = futures_util::future::select(fut, std::pin::pin!(cancel.aborted())).await;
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
      (d.state, d.failure.as_ref().map(ToString::to_string), (d.state == FiberState::Pending).then(|| (d.ctx.clone(), d.generation, d.inject.clone())))
    };
    match state {
      FiberState::Pending => {
        let (ctx_opt, gid, inj) = pi.unwrap_or((None, self.generation(), None));
        let base = ctx_opt.unwrap_or_else(|| self.make_ctx(gid));
        let missing =
          inj.as_deref().map_or_else(Vec::new, |i| i.names_by(true).filter(|dep| self.inner.root.services.lookup_slot(dep, base.realm_id(dep), &base, true).is_none()).map(str::to_owned).collect());
        FiberSnapshot::Pending { missing }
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
        self.inner.root.runtime.spawn(Box::pin(async move {
          if !entry.disposed.swap(true, Ordering::SeqCst) {
            let p = std::mem::take(&mut *lock(&entry.state));
            f.report_if_err(EffectEntry::run_async_parts(entry.id, p, true).await);
          }
        }));
      } else {
        self.report_if_err(entry.dispose_sync_inner(true, &mut SyncMode::Strict));
      }
      return Err(CoreError::StaleContext { expected: cur, actual: ctx.generation() });
    }
    Ok(Disposable { entry })
  }
  pub fn dispose(&self) -> impl Future<Output = Result<(), CoreError>> + Send + 'static {
    let f = self.clone();
    async move {
      if f.inner.is_root {
        f.restart()?;
        if !in_active_apply(&f) {
          f.settle().await;
        }
      } else if !f.try_dispose_sync_into(true, false) {
        write(&f.inner.data).parent_disposer.take().into_iter().for_each(|pd| pd.entry.detach_from_owner());
        f.mark_disposed_and_cleanup().await;
        if f.state() != FiberState::Disposed && !in_active_apply(&f) {
          f.wait_settle(|| f.state() == FiberState::Disposed).await;
        }
      }
      Ok(())
    }
  }
  fn extract_disposed_locked(&self, d: &mut FiberData, clear_driver: bool) -> DisposedCleanup {
    (d.live, d.needs_reeval, d.needs_restart, d.observed) = (false, false, false, d.requested);
    clear_driver.then(|| d.driver_active = false);
    let (has_prov, pending_update, contender_keys, withheld_contender_keys) =
      (std::mem::take(&mut d.has_provider_entry), d.pending_update.take(), std::mem::take(&mut d.contender_keys), std::mem::take(&mut d.withheld_contender_keys));
    self.set_state_locked(d, FiberState::Disposed);
    let (base, declared, rt_id, old_inject) = if self.inner.is_root {
      (None, Vec::new(), None, None)
    } else {
      let (decl, old_inj) = (d.runtime.as_ref().map(|r| r.provide.clone()).unwrap_or_default(), d.inject.take().filter(|i| !i.is_empty()));
      let base = old_inj.as_ref().map(|_| d.ctx.take().unwrap_or_else(|| self.make_ctx(d.generation)));
      (d.config, d.ctx, d.failure) = (None, None, None);
      let rt_id = d.runtime.take().and_then(|r| r.remove_fiber(self.id()).then_some(r.id));
      (base, decl, rt_id, old_inj)
    };
    (base, declared, rt_id, old_inject, pending_update, has_prov, contender_keys, withheld_contender_keys)
  }
  fn finish_disposed_cleanup(&self, (base, declared, rt_id, old_inject, pending_update, has_prov, contender_keys, withheld_contender_keys): DisposedCleanup) {
    (old_inject.is_some() || has_prov).then(|| self.inner.root.bump_adm_structural());
    drop(pending_update);
    (!contender_keys.is_empty()).then(|| self.inner.root.services.remove_contender(self.id(), &contender_keys));
    rt_id.into_iter().for_each(|id| self.inner.root.components.prune_runtime_if_empty(id, None));
    self.unregister_providers_and_watchers(&declared, has_prov, base.as_ref(), old_inject.as_deref());
    withheld_contender_keys.iter().for_each(|(name, realm)| self.inner.root.services.wake_contenders(name, *realm));
    self.notify_settle();
  }
  fn take_inline_driver(&self) -> Option<BoxFuture<'_, ()>> {
    let bits = self.inner.state_bits.load(Ordering::Acquire);
    if (bits & 0x20) == 0 && (self.inner.is_root || (bits & 0x10) == 0 || (bits & 0x0f) == FiberState::Disposed as u8) {
      return None;
    }
    let ok = {
      let mut d = write(&self.inner.data);
      let hw = d.needs_restart || d.needs_reeval || d.pending_update.is_some() || (!self.inner.is_root && d.disposed && d.state != FiberState::Disposed);
      !d.driver_active && hw && {
        d.driver_active = true;
        self.sync_bits(&d);
        self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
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
    if (self.inner.state_bits.load(Ordering::Acquire) & 0x3f) == FiberState::Active as u8 {
      return Ok(());
    }
    match self.settle().await {
      FiberSnapshot::Active => Ok(()),
      FiberSnapshot::Failed { reason } => Err(read(&self.inner.data).failure.clone().unwrap_or(CoreError::Custom(reason))),
      FiberSnapshot::Pending { missing } => Err(CoreError::Pending(missing)),
      FiberSnapshot::Disposed => Err(CoreError::Disposed),
      _ => Err(CoreError::NotRunning),
    }
  }
  async fn handle_apply_outcome(&self, run_gen: u64, rt: &ComponentRuntime, res: Result<EffectOutput, CoreError>) {
    match self.commit_apply_result(run_gen, rt, res, false).0 {
      Some(Ok(entry)) => self.dispose_effect_entry(entry, || self.deadline(false)).await.into_iter().for_each(|e| self.ctx().report_error(e)),
      Some(Err((err, cleanup))) => {
        if cleanup {
          _ = self.cleanup_effects_and_deps(false).await;
        }
        self.record_failure(err);
      }
      None => {}
    }
  }
  async fn execute_committed_apply(&self, run_ctx: Context, config: AnyArc, runtime: Option<Arc<ComponentRuntime>>) {
    let Some(rt) = runtime else {
      return self.notify_provisions_if(self.set_state_locked(&mut write(&self.inner.data), FiberState::Active));
    };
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
  fn commit_apply_result(&self, run_gen: u64, rt: &ComponentRuntime, res: Result<EffectOutput, CoreError>, finish_sync: bool) -> (ApplyOutcome, Option<bool>) {
    match res {
      Ok(output) => {
        if !matches!(output, EffectOutput::None) {
          let entry = EffectEntry::from_output(output, Some(EffectLabel::Borrowed("component")), Some(Arc::downgrade(&self.inner)));
          if !self.attach_disposable_locked(&mut write(&self.inner.data), run_gen, &entry) {
            return (Some(Ok(entry)), None);
          }
        }
        if !rt.provide.is_empty() {
          let missing: Vec<_> = {
            let d = read(&self.inner.data);
            if d.disposed { Vec::new() } else { rt.provide.iter().filter(|p| !d.provisions.contains_name(p)).cloned().collect() }
          };
          if !missing.is_empty() {
            return (Some(Err((CoreError::custom(format!("component `{}` did not provide declared service(s): {}", self.name(), missing.join(", "))), true))), None);
          }
        }
        let (notify, finish) = {
          let mut d = write(&self.inner.data);
          let active = !d.disposed && !d.needs_restart && {
            (d.contender_retry, d.withheld_contender_keys) = (false, Vec::new());
            self.set_state_locked(&mut d, FiberState::Active)
          };
          (active && !d.provisions.is_empty(), if finish_sync { self.finish_sync_driver_locked(&mut d) } else { None })
        };
        self.notify_provisions_if(notify);
        (None, finish)
      }
      Err(err) => {
        let (disposed, cleanup, finish) = {
          let mut d = write(&self.inner.data);
          let c = !(d.disposables.is_empty() && d.signal.is_none() && d.tasks_cancel.is_none() && d.provisions.is_empty() && d.dependencies.is_empty())
            || self.inner.active_tasks.load(Ordering::Acquire) > 0;
          (!d.disposed && !c).then(|| d.live = false);
          (d.disposed, c, (d.disposed && finish_sync).then(|| self.finish_sync_driver_locked(&mut d)).flatten())
        };
        if disposed { (None, finish) } else { (Some(Err((err, cleanup))), None) }
      }
    }
  }
  fn spawn_then_drive<F: Future<Output = ()> + Send + 'static>(&self, make: impl FnOnce(Fiber) -> F) -> bool {
    let f = self.clone();
    self.inner.root.runtime.try_spawn_work(move || {
      let (f2, fut) = (f.clone(), make(f));
      async move {
        fut.await;
        f2.drive().await;
      }
    })
  }
  pub(super) fn finish_mount(&self, fiber_ctx: Context, parent_disposer: Disposable) {
    let fast_setup = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      (d.ctx, d.parent_disposer) = (Some(fiber_ctx), Some(parent_disposer));
      (d.inject.is_none() && !d.driver_active && d.runtime.is_some())
        .then(|| {
          d.driver_active = true;
          let (run_ctx, config, rt) = self.begin_apply_run(&mut d);
          rt.map(|rt| (run_ctx, config, rt))
        })
        .flatten()
    };
    let Some((run_ctx, config, rt)) = fast_setup else {
      return self.poke_and_notify(|d| !d.disposed && (d.needs_reeval = true, true).1);
    };
    let run_gen = run_ctx.generation();
    let res = match &rt.executor {
      ComponentExecutor::Sync(f) => {
        let _g = push_active_apply(self);
        catch_sync("component apply", || f(run_ctx, config))
      }
      ComponentExecutor::Async(exec) => {
        let _g = push_active_apply(self);
        match catch_sync("component apply", || Ok(exec(run_ctx, config))) {
          Err(e) => Err(e),
          Ok(mut fut) => {
            let polled = std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(&mut TaskContext::from_waker(Waker::noop()))));
            drop(_g);
            match polled {
              Ok(Poll::Ready(res)) => res,
              Err(p) => Err(CoreError::from_panic(p, "component apply")),
              Ok(Poll::Pending) => {
                let rt_c = Arc::clone(&rt);
                if self.spawn_then_drive(move |f| async move {
                  let r = scope_active_apply(&f, run_before(f.deadline(true), AssertUnwindSafe(fut).catch_unwind()))
                    .await
                    .map_or_else(|d| Err(f.timeout_err("apply", d)), |r| r.unwrap_or_else(|p| Err(CoreError::from_panic(p, "component apply"))));
                  f.handle_apply_outcome(run_gen, &rt_c, r).await;
                }) {
                  return;
                }
                Err(CoreError::custom("async component apply requires an active Tokio runtime"))
              }
            }
          }
        }
      }
    };
    let finish = match self.commit_apply_result(run_gen, &rt, res, true) {
      (None, finish) => finish,
      (Some(Ok(entry)), _) => {
        let e = Arc::clone(&entry);
        if self.spawn_then_drive(move |f| async move { f.dispose_effect_entry(e, || f.deadline(false)).await.into_iter().for_each(|e| f.ctx().report_error(e)) }) {
          return;
        }
        self.report_if_err(entry.dispose_sync_inner(true, &mut SyncMode::Fallback));
        self.finish_sync_driver_locked(&mut write(&self.inner.data))
      }
      (Some(Err((err, cleanup))), _) => {
        if cleanup {
          let ec = err.clone();
          if self.spawn_then_drive(move |f| async move {
            _ = f.cleanup_effects_and_deps(false).await;
            f.record_failure(ec);
          }) {
            return;
          }
          let parts = write(&self.inner.data).take_cleanup_parts();
          self.run_sync_fallback_cleanup(parts, false);
        }
        self.record_failure(err);
        self.finish_sync_driver_locked(&mut write(&self.inner.data))
      }
    };
    match finish {
      Some(true) => {
        _ = self.spawn_driver_or_rollback({
          let f = self.clone();
          async move { f.drive().await }
        })
      }
      Some(false) => {
        let parts = write(&self.inner.data).take_cleanup_parts();
        self.run_sync_fallback_cleanup(parts, true);
      }
      None => self.notify_settle(),
    }
  }
  pub(super) fn attach_provider(&self, ctx: &Context, svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding>, label: EffectLabel) -> Result<Disposable, CoreError> {
    let (n, r, h) = (Arc::clone(&binding.name), binding.realm, binding.name_hash);
    let (inserted, disp) = {
      let mut d = write(&self.inner.data);
      self.ensure_running_gen_locked(&d, ctx.generation(), true)?;
      let inserted = d.provisions.insert(Arc::clone(&n), r, Arc::clone(&binding)).is_none();
      (!d.withheld_contender_keys.is_empty()).then(|| d.withheld_contender_keys.retain(|(kn, kr)| !(*kr == r && kn.as_ref() == n.as_ref())));
      d.has_provider_entry |= inserted && !self.inner.is_root;
      (inserted, self.push_internal_disposable(&mut d, InternalDisposer::Provider { svcs, binding }, Some(label)))
    };
    if inserted {
      (!self.inner.is_root).then(|| write(&self.inner.root.components.providers).add(self, &n));
      self.inner.root.bump_adm_service_hashed(h);
    }
    Ok(disp)
  }
  pub fn on_update<F: Fn(AnyArc, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    let (ctx, inner, handler): (_, _, UpdateHookFn) = (self.ctx(), Arc::clone(&self.inner), Arc::new(l));
    self.effect_in_context(
      &ctx,
      move || {
        let entry = Arc::new((AtomicBool::new(true), handler));
        let (key, inner_d) = (write(&inner.data).update_hooks.push_back(Arc::clone(&entry)), Arc::clone(&inner));
        Ok(EffectOutput::sync(move || Ok(_ = entry.0.swap(false, Ordering::AcqRel).then(|| write(&inner_d.data).update_hooks.remove(key)))))
      },
      Some("update"),
    )
  }
  pub fn update(&self, config: AnyArc) -> BoxFuture<'static, Result<(), CoreError>> {
    let ((tx, rx), mut disposed, mut superseded) = (oneshot::channel(), false, None);
    self.poke_and_notify(|d| {
      disposed = d.disposed;
      !disposed && (superseded = d.pending_update.replace((config, tx)), true).1
    });
    if disposed {
      return Box::pin(ready(Err(CoreError::Disposed)));
    }
    _ = superseded.map(|(_, reply)| reply.send(Err(CoreError::custom("update superseded before it was accepted"))));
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
    parent_disp.into_iter().for_each(|pd| pd.entry.detach_from_owner());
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
      self.report_if_err(match Arc::try_unwrap(entry) {
        Ok(owned) if owned.disposed.load(Ordering::Relaxed) => Ok(()),
        Ok(owned) => EffectEntry::run_sync_steps(owned.id, crate::utils::lock::into_inner(owned.state), false, &mut mode),
        Err(shared) => shared.dispose_sync_inner(false, &mut mode),
      });
    }
    if !deferred.is_empty() {
      if let Ok(handle) = tokio::runtime::Handle::try_current() {
        self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
        let fiber = self.clone();
        handle.spawn(async move {
          let _guard = DropGuard(Some(move || {
            fiber.complete_disposed(true);
            fiber.inner.root.runtime.exit_work();
          }));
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
      (d.runtime.replace(Arc::clone(&runtime)), std::mem::replace(&mut d.inject, (!inject.is_empty()).then_some(inject)))
    };
    self.inner.root.bump_adm_structural();
    if let Some(old) = old_rt.as_ref().filter(|old| !Arc::ptr_eq(old, &runtime)) {
      old.remove_fiber(self.id());
      runtime.add_fiber(self.clone());
    }
    if !self.inner.is_root {
      let old_provs = old_rt.as_ref().map_or(&[][..], |r| r.provide.as_slice());
      if old_provs != runtime.provide.as_slice() {
        let mut idx = write(&self.inner.root.components.providers);
        old_provs.iter().for_each(|svc| idx.remove(self.id(), svc));
        runtime.provide.iter().for_each(|svc| idx.add(self, svc));
      }
      let empty = empty_inject();
      self.inner.root.services.update_watchers(self, &base, old_inject.as_deref().unwrap_or(&empty), &new_inject);
    }
    if read(&self.inner.data).disposed {
      runtime.remove_fiber(self.id()).then(|| self.inner.root.components.prune_runtime_if_empty(runtime.id, Some(&runtime)));
      if let Some(old) = old_rt.as_ref().filter(|old| !Arc::ptr_eq(old, &runtime)) {
        self.inner.root.components.prune_runtime_if_empty(old.id, Some(old));
      }
      return self.unregister_providers_and_watchers(&runtime.provide, true, Some(&base), Some(&new_inject));
    }
    _ = self.restart();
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
    if entry.disposed.swap(true, Ordering::SeqCst) {
      return None;
    }
    let p = std::mem::take(&mut *lock(&entry.state));
    match run_before(get_deadline(), EffectEntry::run_async_parts(entry.id, p, false)).await {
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
      self.dispose_effect_entry(entry, &mut get_deadline).await.map(|err| timeout_err.get_or_insert(err));
    }
    let deps = {
      let mut d = write(&self.inner.data);
      (d.live, d.optional_ids) = (false, Vec::new());
      std::mem::take(&mut d.dependencies)
    };
    deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
    if !provisions.is_empty() {
      let wake_now = (self.inner.state_bits.load(Ordering::Acquire) & 0x10) != 0 || {
        let mut d = write(&self.inner.data);
        d.disposed || {
          for b in provisions.values() {
            let key = (Arc::clone(&b.name), b.realm);
            (!d.withheld_contender_keys.contains(&key)).then(|| d.withheld_contender_keys.push(key));
          }
          false
        }
      };
      wake_now.then(|| provisions.values().for_each(|b| self.inner.root.services.wake_contenders(&b.name, b.realm)));
    }
    timeout_err.map_or(Ok(()), Err)
  }
  async fn mark_disposed_and_cleanup(&self) {
    if !self.inner.is_root && self.try_dispose_sync_into(false, false) {
      return;
    }
    let (in_apply, mut signal) = (in_active_apply(self), None);
    self.poke_and_notify(|d| {
      if d.state == FiberState::Disposed || (std::mem::replace(&mut d.disposed, true) && d.driver_active) {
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
      if fiber.clear_driver_active() {
        fiber.inner.root.runtime.exit_work();
        fiber.notify_settle();
      }
    }));
    while self.run_steps(false).await {
      let pending = write(&self.inner.data).pending_update.take();
      if let Some((config, reply)) = pending {
        let res = self.run_update(config).await;
        self.run_steps(true).await;
        let out = res.and_then(|()| {
          let d = read(&self.inner.data);
          if d.disposed { Err(CoreError::Disposed) } else { d.failure.clone().map_or(Ok(()), Err) }
        });
        _ = reply.send(out);
      }
    }
    guard.0 = None;
  }
  async fn run_steps(&self, after_update: bool) -> bool {
    loop {
      let (action, wake) = {
        let mut d = write(&self.inner.data);
        if after_update && self.inner.is_root {
          d.needs_reeval = false;
        }
        let action = if d.needs_restart || (!self.inner.is_root && d.disposed && d.state != FiberState::Disposed) {
          0u8
        } else if !self.inner.is_root && d.disposed {
          4
        } else if !after_update && d.pending_update.is_some() {
          3
        } else if self.inner.is_root || d.failure.is_some() || !d.needs_reeval {
          4
        } else {
          1 + u8::from(!d.live)
        };
        let wake = !after_update && action == 4;
        if wake {
          std::mem::replace(&mut d.driver_active, false).then(|| self.inner.root.runtime.exit_work());
          d.observed = d.requested;
          self.sync_bits(&d);
        }
        (action, wake)
      };
      wake.then(|| self.notify_settle());
      match action {
        0 => self.step_stop().await,
        1 | 2 => self.step_eval(action == 1).await,
        3 => return true,
        _ => return false,
      }
    }
  }
  async fn step_stop(&self) {
    if self.inner.is_root {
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
        self.set_state_locked(&mut write(&self.inner.data), FiberState::Pending);
      }
    } else {
      self.set_pending_reeval(was_restart);
    }
  }
  async fn step_eval(&self, is_live: bool) {
    let resolved_inj = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      if d.inject.is_none() && !is_live {
        Err((!d.disposed).then(|| {
          d.optional_ids.clear();
          d.dependencies.clear();
          self.begin_apply_run(&mut d)
        }))
      } else if d.inject.is_none() && d.dependencies.is_empty() && d.optional_ids.is_empty() {
        let notify = d.state == FiberState::Loading && !d.disposed && self.set_state_locked(&mut d, FiberState::Active);
        drop(d);
        return self.notify_provisions_if(notify);
      } else {
        Ok(d.inject.clone().unwrap_or_else(empty_inject))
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
    let Some(res) = inject.names_by(true).map(resolve).collect::<Option<Vec<_>>>() else {
      if is_live {
        let w = self.set_state_locked(&mut write(&self.inner.data), FiberState::Unloading);
        self.report_if_err(self.cleanup_effects_and_deps(w).await);
      }
      return self.set_pending_reeval(false);
    };
    let opt_resolved: Vec<_> = inject.names_by(false).map(|dep| (dep.to_owned(), resolve(dep))).collect();
    let opt_ids: Vec<_> = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|(_, _, c)| c.ids()))).collect();
    if !is_live {
      if (self.inner.state_bits.load(Ordering::Acquire) & 0x10) != 0 {
        return;
      }
      let mut resolved = res;
      resolved.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
      for (i, (_, _, chain)) in resolved.iter().enumerate() {
        for (j, dep) in chain.iter().enumerate() {
          if !dep.try_add_dependent(self, &self.inner.root.services) {
            chain.iter().take(j).for_each(|h| h.remove_dependent(self.id()));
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
          (d.optional_ids, d.dependencies) = (opt_ids, RealmMap::default());
          resolved.into_iter().for_each(|(n, r, dep)| _ = d.dependencies.insert(n, r, dep));
          Ok(self.begin_apply_run(&mut d))
        }
      };
      return match committed {
        Ok((run_ctx, config, runtime)) => self.execute_committed_apply(run_ctx, config, runtime).await,
        Err(resolved) => resolved.into_iter().for_each(|(_, _, c)| c.remove_dependent(self.id())),
      };
    }
    let changed = {
      let d = read(&self.inner.data);
      res.iter().any(|(n, r, c)| d.dependencies.get(n, *r).is_none_or(|cur| cur.ids() != c.ids())) || d.optional_ids != opt_ids
    };
    if changed {
      let w = self.set_state_locked(&mut write(&self.inner.data), FiberState::Unloading);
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
      dropped.into_iter().flat_map(|c| c.iter().cloned().collect::<Vec<_>>()).filter(|dep| !keep.contains(&dep.id)).for_each(|dep| dep.remove_dependent(self.id()));
      self.notify_provisions_if(notify);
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
    let restart = |f: Fiber, cfg: AnyArc| async move {
      write(&f.inner.data).config = Some(cfg);
      if f.inner.is_root {
        f.set_state_locked(&mut write(&f.inner.data), FiberState::Active);
        return Ok(());
      }
      {
        let mut d = write(&f.inner.data);
        (d.failure, d.needs_restart, d.needs_reeval) = (None, true, true);
      }
      f.step_stop().await;
      f.run_steps(true).await;
      let d = read(&f.inner.data);
      if d.disposed { Err(CoreError::Disposed) } else { d.failure.clone().map_or(Ok(()), Err) }
    };
    if hooks.is_empty() {
      return restart(self.clone(), to_commit).await;
    }
    self.set_state_locked(&mut write(&self.inner.data), FiberState::Updating);
    let (f_in, cfg_in, restarted, cfg_run) = (self.clone(), Arc::clone(&to_commit), Arc::new(AtomicBool::new(false)), Arc::clone(&to_commit));
    let r_in = Arc::clone(&restarted);
    let cascade = run_cascade(
      Arc::from(hooks),
      "update",
      move |entry: &Arc<UpdateHookEntry>, make_next| {
        entry.0.load(Ordering::Acquire).then(|| {
          let (entry, cfg, next) = (Arc::clone(entry), Arc::clone(&cfg_run), make_next());
          catch_async_call("update", move || (entry.1)(cfg, next))
        })
      },
      move || {
        let (f_in, cfg_in, r_in) = (f_in.clone(), Arc::clone(&cfg_in), Arc::clone(&r_in));
        Box::pin(async move {
          r_in.store(true, Ordering::SeqCst);
          restart(f_in, cfg_in).await
        }) as BoxFuture<'static, Result<(), CoreError>>
      },
    );
    let res = scope_active_apply(self, cascade).await;
    if !restarted.load(Ordering::SeqCst) {
      let mut d = write(&self.inner.data);
      res.is_ok().then(|| d.config = Some(to_commit));
      (!d.disposed && d.state == FiberState::Updating).then(|| self.set_state_locked(&mut d, FiberState::Active));
    }
    res
  }
}

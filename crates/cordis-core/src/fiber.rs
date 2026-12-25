use crate::{
  component::{ComponentExecutor, ComponentRuntime},
  context::{Context, RootState},
  events::{AsyncNext, build_cascade},
  reflect::{FastAdmSlot, FiberAdmCache, Inject, RealmId},
  service::{ServiceBinding, ServiceRegistryInner},
  utils::{
    AbortInner, AbortSignal, AnyArc, CoreError, Deadline, DropGuard, RealmMap, append_u64, catch_async_call, catch_async_res, catch_sync,
    chain::{Chain, Key},
    lock::{lock, read, write},
    run_before, start_deadline,
  },
};
use arc_swap::ArcSwapOption;
use futures_util::future::{BoxFuture, ready};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::HashSet,
  fmt,
  future::Future,
  sync::{
    Arc, Mutex, RwLock, Weak,
    atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
  },
  time::Duration,
};
use tokio::sync::{Notify, oneshot};

const DEFAULT_TIMEOUT: Duration = Duration::from_millis(10_000);
static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_FIBER_ID: AtomicU64 = AtomicU64::new(1);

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
}
impl InternalDisposer {
  fn is_async(&self) -> bool {
    !matches!(self, Self::User(DisposerFn::Sync(_)))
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
  label: Option<Cow<'static, str>>,
  has_async_subtree: bool,
  disposed: AtomicBool,
  state: Mutex<EffectState>,
}
type EffectStep = (u64, Option<InternalDisposer>, Option<Weak<FiberInner>>, Option<Key>);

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
  fn new(has_async_subtree: bool, children: Vec<Arc<Self>>, disposer: Option<InternalDisposer>, label: Option<Cow<'static, str>>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed),
      label,
      has_async_subtree,
      disposed: AtomicBool::new(false),
      state: Mutex::new(EffectState { children, disposer, owner_fiber, owner_key: None }),
    })
  }
  pub(super) fn from_internal(disposer: InternalDisposer, label: Option<Cow<'static, str>>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
    Self::new(disposer.is_async(), Vec::new(), Some(disposer), label, owner_fiber)
  }
  fn from_output(output: EffectOutput, label: Option<Cow<'static, str>>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> {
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
    let mut stack = if self.has_async_subtree && !self.disposed.load(Ordering::SeqCst) { vec![Arc::clone(self)] } else { Vec::new() };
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
  fn collect_steps(self: &Arc<Self>) -> Vec<EffectStep> {
    enum Frame {
      Visit(Arc<EffectEntry>),
      Emit(EffectStep),
    }
    let (mut stack, mut steps) = (vec![Frame::Visit(Arc::clone(self))], Vec::new());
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
  pub(super) fn dispose_sync_only(self: &Arc<Self>) -> Result<(), CoreError> {
    if self.disposed.load(Ordering::SeqCst) {
      return Ok(());
    }
    if self.has_async_subtree && self.has_async_disposer() {
      return Err(CoreError::AsyncDisposalRequired);
    }
    if !self.has_async_subtree {
      if self.disposed.swap(true, Ordering::SeqCst) {
        return Ok(());
      }
      let p = std::mem::take(&mut *lock(&self.state));
      if p.children.is_empty() {
        let err = match p.disposer {
          Some(InternalDisposer::User(DisposerFn::Sync(f))) => catch_sync("sync disposer", f).err(),
          _ => None,
        };
        Self::detach_step(self.id, p.owner_fiber, p.owner_key);
        return err.map_or(Ok(()), Err);
      }
      let mut err = None;
      for child in p.children.into_iter().rev() {
        if let Err(e) = child.dispose_sync_only() {
          err.get_or_insert(e);
        }
      }
      if let Some(InternalDisposer::User(DisposerFn::Sync(f))) = p.disposer
        && let Err(e) = catch_sync("sync disposer", f)
      {
        err.get_or_insert(e);
      }
      Self::detach_step(self.id, p.owner_fiber, p.owner_key);
      return err.map_or(Ok(()), Err);
    }
    let mut err = None;
    for (id, disposer, owner, key) in self.collect_steps() {
      if let Some(InternalDisposer::User(DisposerFn::Sync(f))) = disposer
        && let Err(e) = catch_sync("sync disposer", f)
      {
        err.get_or_insert(e);
      }
      Self::detach_step(id, owner, key);
    }
    err.map_or(Ok(()), Err)
  }
  async fn run_disposer_async(disposer: Option<InternalDisposer>) -> Result<(), CoreError> {
    match disposer {
      Some(InternalDisposer::User(DisposerFn::Sync(f))) => catch_sync("sync disposer", f),
      Some(InternalDisposer::User(DisposerFn::Async(f))) => catch_async_res("async disposer", f).await,
      Some(InternalDisposer::Provider { svcs, binding }) => {
        let (removed, has_deps) = svcs.unregister_binding(&binding, binding.ctx.fiber().is_ready());
        if removed {
          let _wake = DropGuard(Some(|| svcs.wake_contenders(&binding.name, binding.realm)));
          if has_deps {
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
    }
  }
  async fn dispose_async(self: Arc<Self>) -> Result<(), CoreError> {
    if self.disposed.swap(true, Ordering::SeqCst) {
      return Ok(());
    }
    let p = std::mem::take(&mut *lock(&self.state));
    if p.children.is_empty() {
      let res = Self::run_disposer_async(p.disposer).await;
      Self::detach_step(self.id, p.owner_fiber, p.owner_key);
      return res;
    }
    let mut err = None;
    for child in p.children.into_iter().rev() {
      for (id, disposer, owner, key) in child.collect_steps() {
        if let Err(e) = Self::run_disposer_async(disposer).await {
          err.get_or_insert(e);
        }
        Self::detach_step(id, owner, key);
      }
    }
    if let Err(e) = Self::run_disposer_async(p.disposer).await {
      err.get_or_insert(e);
    }
    Self::detach_step(self.id, p.owner_fiber, p.owner_key);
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
    Arc::clone(&self.entry).dispose_async().await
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
  fn encode(self, disposed: bool) -> u8 {
    (self as u8) | (u8::from(disposed) << 4)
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
  ancestor_ids: Arc<[u64]>,
  options: FiberOptions,
  state_bits: AtomicU8,
  generation: AtomicU64,
  active_tasks: AtomicUsize,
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
    let ancestor_ids = parent.as_ref().map_or_else(|| Arc::from([id]), |p| append_u64(&p.fiber().inner.ancestor_ids, id));
    let state_bits = AtomicU8::new(data.state.encode(data.disposed));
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
        tasks_notify: Notify::new(),
        settle_notify: Notify::new(),
        data: RwLock::new(data),
        fast_adm: FastAdmSlot::new(),
        adm_cache: ArcSwapOption::empty(),
      }),
    }
  }
  pub(super) fn new_root(root: Arc<RootState>) -> Self {
    Self::build(0, true, root, None, FiberOptions::default(), FiberData { state: FiberState::Active, generation: 1, config: Some(Arc::new(())), ..FiberData::default() })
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
  getters! { |s|
    pub fn id(&self) -> u64 => s.inner.id;
    pub fn is_root(&self) -> bool => s.inner.is_root;
    pub fn name(&self) -> String => if s.inner.is_root { "root".to_owned() } else { read(&s.inner.data).runtime.as_deref().and_then(|r| r.name.clone()).unwrap_or_else(|| format!("fiber#{}", s.inner.id)) };
    pub fn parent(&self) -> Option<Context> => s.inner.parent.clone();
    pub fn config(&self) -> AnyArc => read(&s.inner.data).config.clone().unwrap_or_else(|| Arc::new(()));
    pub fn inject(&self) -> Inject => (*read(&s.inner.data).inject).clone();
    pub fn state(&self) -> FiberState => FiberState::from_u8(s.inner.state_bits.load(Ordering::Acquire));
    pub fn generation(&self) -> u64 => s.inner.generation.load(Ordering::Acquire);
    pub fn is_ready(&self) -> bool => (s.inner.state_bits.load(Ordering::Acquire) & 0x0b) == 2;
    pub fn ctx(&self) -> Context => { let d = read(&s.inner.data); d.ctx.clone().unwrap_or_else(|| s.make_ctx(d.generation)) };
    pub(super) fn is_ancestor_of(&self, other: &Fiber) -> bool => { let d = s.inner.ancestor_ids.len(); Arc::ptr_eq(&s.inner.root, &other.inner.root) && d <= other.inner.ancestor_ids.len() && other.inner.ancestor_ids[d - 1] == s.inner.id };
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
    self.inner.state_bits.store(s.encode(d.disposed), Ordering::Release);
    was != now
  }
  fn set_state(&self, s: FiberState) -> bool {
    self.set_state_locked(&mut write(&self.inner.data), s)
  }
  fn set_pending_reeval(&self, reeval: bool) {
    let mut d = write(&self.inner.data);
    if !d.disposed {
      self.set_state_locked(&mut d, FiberState::Pending);
      if reeval {
        d.needs_reeval = true;
      }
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
  fn make_ctx(&self, g: u64) -> Context {
    self.inner.parent.as_ref().map_or_else(
      || Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone()),
      |p| {
        p.map_inner(|i| {
          (i.fiber, i.generation, i.is_root) = (self.clone(), g, self.is_root());
        })
      },
    )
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
  pub(super) fn finish_mount(&self, parent_disposer: Disposable) {
    let sync_setup = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.parent_disposer = Some(parent_disposer);
      if d.inject.is_empty() && !d.driver_active && d.runtime.as_ref().is_some_and(|rt| matches!(rt.executor, ComponentExecutor::Sync(_))) {
        let rt = Arc::clone(d.runtime.as_ref().expect("runtime present"));
        d.driver_active = true;
        d.generation += 1;
        d.live = true;
        let gen_id = d.generation;
        self.inner.generation.store(gen_id, Ordering::Release);
        let run_ctx = if let Some(existing) = d.ctx.as_mut()
          && let Some(inner) = Arc::get_mut(&mut existing.inner)
        {
          inner.generation = gen_id;
          existing.clone()
        } else {
          let ctx = self.make_ctx(gen_id);
          d.ctx = Some(ctx.clone());
          ctx
        };
        (d.signal, d.failure) = (None, None);
        self.set_state_locked(&mut d, FiberState::Loading);
        Some((run_ctx, d.config.clone().unwrap_or_else(|| Arc::new(())), rt))
      } else {
        None
      }
    };
    let Some((run_ctx, config, rt)) = sync_setup else {
      return self.poke_and_notify(|d| {
        !d.disposed && {
          d.needs_reeval = true;
          true
        }
      });
    };
    let ComponentExecutor::Sync(f) = &rt.executor else { unreachable!() };
    let res = {
      LOCAL_APPLY_STACK.with(|s| s.borrow_mut().push(self.clone()));
      let _g = DropGuard(Some(|| LOCAL_APPLY_STACK.with(|s| drop(s.borrow_mut().pop()))));
      catch_sync("component apply", || f(run_ctx.clone(), config))
    };
    let mut async_fallback: Option<Arc<EffectEntry>> = None;
    let mut async_err: Option<CoreError> = None;
    let mut notify_provs = false;
    match res {
      Ok(output) => {
        if !matches!(output, EffectOutput::None) {
          let entry = EffectEntry::from_output(output, Some(Cow::Borrowed("component")), Some(Arc::downgrade(&self.inner)));
          if !self.attach_disposable_locked(&mut write(&self.inner.data), run_ctx.generation(), &entry) {
            async_fallback = Some(entry);
          }
        }
        if async_fallback.is_none() {
          let missing_provs: Vec<String> = if rt.provide.is_empty() {
            Vec::new()
          } else {
            let d = read(&self.inner.data);
            if d.disposed { Vec::new() } else { rt.provide.iter().filter(|p| !d.provisions.contains_name(p)).cloned().collect() }
          };
          if !missing_provs.is_empty() {
            async_err = Some(CoreError::custom(format!("component `{}` did not provide declared service(s): {}", self.name(), missing_provs.join(", "))));
          } else {
            let mut d = write(&self.inner.data);
            notify_provs = !d.disposed && !d.needs_restart && {
              d.contender_retry = false;
              self.set_state_locked(&mut d, FiberState::Active)
            };
          }
        }
      }
      Err(err) => {
        let (disposed, has_disposables) = {
          let mut d = write(&self.inner.data);
          let has_disp = !d.disposables.is_empty() || d.signal.is_some();
          if !d.disposed && !has_disp {
            d.live = false;
          }
          (d.disposed, has_disp)
        };
        if !disposed {
          if has_disposables {
            async_err = Some(err);
          } else {
            self.record_failure(err);
          }
        }
      }
    }
    if notify_provs {
      self.notify_provisions_if(true);
    }
    if let Some(entry) = async_fallback {
      let fiber = self.clone();
      self.inner.root.runtime.enter_work();
      if !self.inner.root.runtime.spawn_driver(async move {
        if let Some(err) = fiber.dispose_effect_entry(entry, || fiber.deadline(false)).await {
          fiber.ctx().report_error(err);
        }
        fiber.drive().await;
      }) && std::mem::replace(&mut write(&self.inner.data).driver_active, false)
      {
        self.inner.root.runtime.exit_work();
      }
      return;
    }
    if let Some(err) = async_err {
      let fiber = self.clone();
      self.inner.root.runtime.enter_work();
      if !self.inner.root.runtime.spawn_driver(async move {
        let _ = fiber.cleanup_effects_and_deps(false).await;
        fiber.record_failure(err);
        fiber.drive().await;
      }) && std::mem::replace(&mut write(&self.inner.data).driver_active, false)
      {
        self.inner.root.runtime.exit_work();
      }
      return;
    }
    let need_drive = {
      let mut d = write(&self.inner.data);
      let has_work = d.needs_restart || d.needs_reeval || d.pending_update.is_some() || (d.disposed && d.state != FiberState::Disposed);
      if has_work {
        self.inner.root.runtime.enter_work();
        true
      } else {
        d.driver_active = false;
        d.observed = d.requested;
        false
      }
    };
    if need_drive {
      let fiber = self.clone();
      if !self.inner.root.runtime.spawn_driver(async move { fiber.drive().await }) && std::mem::replace(&mut write(&self.inner.data).driver_active, false) {
        self.inner.root.runtime.exit_work();
      }
    } else {
      self.inner.settle_notify.notify_waiters();
    }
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
    self.effect_with_entry(ctx, || Ok(EffectEntry::from_output(catch_sync(label.unwrap_or("effect"), setup)?, label.map(|s| Cow::Owned(s.to_owned())), Some(Arc::downgrade(&self.inner)))))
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
  pub(super) fn add_provision(&self, b: Arc<ServiceBinding>) {
    let (n, r) = (Arc::clone(&b.name), b.realm);
    let mut d = write(&self.inner.data);
    let inserted = d.provisions.insert(Arc::clone(&n), r, b).is_none();
    if inserted && !self.is_root() {
      d.has_provider_entry = true;
      drop(d);
      write(&self.inner.root.components.providers).add(self, &n);
    } else {
      drop(d);
    }
    if inserted {
      self.inner.root.bump_adm_service(&n);
    }
  }
  pub(super) fn remove_provision(&self, b: &ServiceBinding) {
    let removed = {
      let mut d = write(&self.inner.data);
      d.provisions.get(&b.name, b.realm).is_some_and(|c| c.id == b.id) && d.provisions.remove(&b.name, b.realm).is_some()
    };
    if removed {
      self.inner.root.bump_adm_service(&b.name);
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
      !std::mem::replace(&mut d.driver_active, true) && {
        self.inner.root.runtime.enter_work();
        true
      }
    };
    if spawn {
      let fiber = self.clone();
      if !self.inner.root.runtime.spawn_driver(async move { fiber.drive().await }) && std::mem::replace(&mut write(&self.inner.data).driver_active, false) {
        self.inner.root.runtime.exit_work();
      }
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
    let (state, reason) = {
      let d = read(&self.inner.data);
      (d.state, d.failure.as_ref().map(ToString::to_string))
    };
    match state {
      FiberState::Pending => {
        let (base, reqs) = (self.ctx(), Arc::clone(&read(&self.inner.data).inject.required));
        FiberSnapshot::Pending { missing: reqs.iter().filter(|d| self.inner.root.services.lookup_slot(d, base.realm_id(d), &base, true).is_none()).cloned().collect() }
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
        self.inner.root.runtime.spawn(Box::pin(async move { fiber.report_if_err(entry.dispose_async().await) }));
      } else {
        self.report_if_err(entry.dispose_sync_only());
      }
      return Err(CoreError::StaleContext { expected: cur, actual: ctx.generation() });
    }
    Ok(Disposable { entry })
  }
  pub fn dispose(&self) -> BoxFuture<'static, Result<(), CoreError>> {
    let fiber = self.clone();
    Box::pin(async move {
      if fiber.is_root() {
        fiber.restart()?;
        if !in_active_apply(&fiber) {
          fiber.settle().await;
        }
        return Ok(());
      }
      if fiber.try_dispose_sync(true) {
        return Ok(());
      }
      let _ = write(&fiber.inner.data).parent_disposer.take().map(|d| d.entry.detach_from_owner());
      fiber.mark_disposed_and_cleanup().await;
      if fiber.state() != FiberState::Disposed && !in_active_apply(&fiber) {
        fiber.inner.root.runtime.wait_until(&fiber.inner.settle_notify, || fiber.state() == FiberState::Disposed).await;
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
  fn take_disposed_cleanup(&self, d: &mut FiberData) -> DisposedCleanup {
    let (has_prov, pending_update, contender_keys) = (std::mem::take(&mut d.has_provider_entry), d.pending_update.take(), std::mem::take(&mut d.contender_keys));
    let (base, declared, rt_id, old_inject) = if self.is_root() {
      (None, Vec::new(), None, None)
    } else {
      let (declared, old_inject) = (d.runtime.as_ref().map(|r| r.provide.clone()).unwrap_or_default(), std::mem::take(&mut d.inject));
      let base = (!old_inject.is_empty()).then(|| d.ctx.take().unwrap_or_else(|| self.make_ctx(d.generation)));
      (d.config, d.ctx, d.failure) = (None, None, None);
      let rt_id = d.runtime.take().map(|r| {
        r.remove_fiber(self.id());
        r.id
      });
      (base, declared, rt_id, (!old_inject.is_empty()).then_some(old_inject))
    };
    DisposedCleanup { base, declared, rt_id, old_inject, pending_update, has_prov, contender_keys }
  }
  fn finish_disposed_cleanup(&self, c: DisposedCleanup) {
    if c.old_inject.is_some() || c.has_prov {
      self.inner.root.bump_adm_structural();
    }
    self.inner.settle_notify.notify_waiters();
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
    let cleanup = {
      let mut d = write(&self.inner.data);
      self.set_state_locked(&mut d, FiberState::Disposed);
      (d.live, d.needs_reeval, d.needs_restart, d.observed) = (false, false, false, d.requested);
      if clear_driver {
        d.driver_active = false;
      }
      self.take_disposed_cleanup(&mut d)
    };
    self.finish_disposed_cleanup(cleanup);
  }
  fn try_dispose_sync(&self, detach_parent: bool) -> bool {
    let (parent_disp, signal, tasks_cancel, mut disposables) = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return true;
      }
      if d.driver_active || d.disposed || self.inner.active_tasks.load(Ordering::Acquire) > 0 || !d.provisions.is_empty() || d.disposables.iter().any(|(_, e)| e.has_async_disposer()) {
        return false;
      }
      if d.disposables.is_empty() && d.signal.is_none() && d.dependencies.is_empty() {
        (d.disposed, d.live, d.needs_restart, d.needs_reeval) = (true, false, false, false);
        d.requested += 1;
        d.observed = d.requested;
        d.optional_ids.clear();
        self.set_state_locked(&mut d, FiberState::Disposed);
        let parent_disp = if detach_parent { d.parent_disposer.take() } else { None };
        let tasks_cancel = d.tasks_cancel.take();
        let cleanup = self.take_disposed_cleanup(&mut d);
        drop(d);
        let _ = parent_disp.map(|pd| pd.entry.detach_from_owner());
        drop(tasks_cancel);
        self.finish_disposed_cleanup(cleanup);
        return true;
      }
      (d.disposed, d.driver_active, d.needs_restart, d.needs_reeval) = (true, true, false, false);
      d.requested += 1;
      self.set_state_locked(&mut d, FiberState::Unloading);
      (if detach_parent { d.parent_disposer.take() } else { None }, d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables))
    };
    let _ = parent_disp.map(|pd| pd.entry.detach_from_owner());
    signal.into_iter().for_each(|s| s.trigger(None));
    while let Some(entry) = disposables.pop_back() {
      self.report_if_err(entry.dispose_sync_only());
    }
    drop(tasks_cancel);
    self.clear_dependencies();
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
      .inner
      .root
      .runtime
      .wait_until(&self.inner.settle_notify, || {
        let d = read(&self.inner.data);
        (d.observed >= target && !d.driver_active) || d.state == FiberState::Disposed
      })
      .await;
    self.snapshot()
  }
  async fn dispose_effect_entry(&self, entry: Arc<EffectEntry>, get_deadline: impl FnOnce() -> Deadline) -> Option<CoreError> {
    if !entry.has_async_disposer() {
      self.report_if_err(entry.dispose_sync_only());
      return None;
    }
    match run_before(get_deadline(), entry.dispose_async()).await {
      Ok(r) => {
        self.report_if_err(r);
        None
      }
      Err(d) => Some(self.timeout_err("dispose", d)),
    }
  }
  async fn cleanup_effects_and_deps(&self, notify: bool) -> Result<(), CoreError> {
    let (signal, tasks_cancel, mut disposables, provisions) = {
      let mut d = write(&self.inner.data);
      (d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.provisions))
    };
    if !provisions.is_empty() {
      provisions.values().for_each(|b| self.inner.root.bump_adm_service(&b.name));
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
    {
      let d = read(&self.inner.data);
      if !d.driver_active && !d.needs_restart && !d.needs_reeval && d.pending_update.is_none() && !d.disposed && d.state == FiberState::Active {
        return Ok(());
      }
    }
    match self.settle().await {
      FiberSnapshot::Active => Ok(()),
      FiberSnapshot::Failed { reason } => Err(read(&self.inner.data).failure.clone().unwrap_or(CoreError::Custom(reason))),
      FiberSnapshot::Pending { missing } => Err(CoreError::Pending(missing)),
      FiberSnapshot::Disposed => Err(CoreError::Disposed),
      _ => Err(CoreError::NotRunning),
    }
  }
  async fn mark_disposed_and_cleanup(&self) {
    if !self.is_root() && self.try_dispose_sync(false) {
      return;
    }
    let (in_apply, mut signal) = (in_active_apply(self), None);
    self.poke_and_notify(|d| {
      if d.state == FiberState::Disposed || std::mem::replace(&mut d.disposed, true) {
        return false;
      }
      self.inner.state_bits.store(d.state.encode(true), Ordering::Release);
      signal = d.signal.take();
      true
    });
    signal.into_iter().for_each(|s| s.trigger(None));
    if !in_apply {
      self.inner.root.runtime.wait_until(&self.inner.settle_notify, || self.state() == FiberState::Disposed).await;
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
        }
        (action, wake)
      };
      if wake_settle {
        self.inner.settle_notify.notify_waiters();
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
    let (reqs, opts) = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      if d.inject.is_empty() && !is_live {
        (None, None)
      } else if d.inject.is_empty() && d.dependencies.is_empty() && d.optional_ids.is_empty() {
        let notify = d.state == FiberState::Loading && !d.disposed && self.set_state_locked(&mut d, FiberState::Active);
        drop(d);
        return self.notify_provisions_if(notify);
      } else {
        (Some(Arc::clone(&d.inject.required)), Some(Arc::clone(&d.inject.optional)))
      }
    };
    let (Some(reqs), Some(opts)) = (reqs, opts) else { return self.run_apply(Vec::new(), Vec::new()).await };
    let base = self.ctx();
    let resolve = |dep: &str| self.inner.root.services.lookup_slot(dep, base.realm_id(dep), &base, true);
    let Some(res) = reqs.iter().map(|dep| resolve(dep)).collect::<Option<Vec<_>>>() else {
      if is_live {
        let w = self.set_state(FiberState::Unloading);
        self.report_if_err(self.cleanup_effects_and_deps(w).await);
      }
      return self.set_pending_reeval(false);
    };
    let opt_resolved: Vec<_> = opts.iter().map(|dep| (dep.clone(), resolve(dep))).collect();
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
    let (opt_ids, registered) = if resolved.is_empty() && opt_resolved.is_empty() {
      (Vec::new(), Vec::new())
    } else {
      if read(&self.inner.data).disposed {
        return;
      }
      let opt_ids: Vec<_> = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id))).collect();
      resolved.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
      let mut registered = Vec::with_capacity(resolved.len());
      for dep in &resolved {
        if dep.try_add_dependent(self, &self.inner.root.services) {
          registered.push(Arc::clone(dep));
        } else {
          registered.into_iter().for_each(|d| d.remove_dependent(self.id()));
          return self.set_pending_reeval(true);
        }
      }
      (opt_ids, registered)
    };
    let committed = {
      let mut d = write(&self.inner.data);
      (!d.disposed).then(|| {
        (d.generation, d.live) = (d.generation + 1, true);
        let gen_id = d.generation;
        self.inner.generation.store(gen_id, Ordering::Release);
        let run_ctx = if let Some(existing) = d.ctx.as_mut()
          && let Some(inner) = Arc::get_mut(&mut existing.inner)
        {
          inner.generation = gen_id;
          existing.clone()
        } else {
          let ctx = self.make_ctx(gen_id);
          d.ctx = Some(ctx.clone());
          ctx
        };
        (d.signal, d.failure, d.optional_ids) = (None, None, opt_ids);
        self.set_state_locked(&mut d, FiberState::Loading);
        d.dependencies.clear();
        for dep in resolved {
          let (n, r) = (Arc::clone(&dep.name), dep.realm);
          d.dependencies.insert(n, r, dep);
        }
        (run_ctx, d.config.clone().unwrap_or_else(|| Arc::new(())), d.runtime.clone())
      })
    };
    let Some((run_ctx, config, runtime)) = committed else {
      registered.into_iter().for_each(|d| d.remove_dependent(self.id()));
      return;
    };
    let Some(rt) = runtime else { return self.notify_provisions_if(self.set_state(FiberState::Active)) };
    let res = match &rt.executor {
      ComponentExecutor::Sync(f) => {
        LOCAL_APPLY_STACK.with(|s| s.borrow_mut().push(self.clone()));
        let _g = DropGuard(Some(|| LOCAL_APPLY_STACK.with(|s| drop(s.borrow_mut().pop()))));
        catch_sync("component apply", || f(run_ctx.clone(), config))
      }
      ComponentExecutor::Async(exec) => {
        let exec = Arc::clone(exec);
        scope_active_apply(self, run_before(self.deadline(true), catch_async_res("component apply", || exec(run_ctx.clone(), config)))).await.unwrap_or_else(|d| Err(self.timeout_err("apply", d)))
      }
    };
    match res {
      Ok(output) => {
        if !matches!(output, EffectOutput::None) {
          let entry = EffectEntry::from_output(output, Some(Cow::Borrowed("component")), Some(Arc::downgrade(&self.inner)));
          if !self.attach_disposable_locked(&mut write(&self.inner.data), run_ctx.generation(), &entry) {
            if let Some(err) = self.dispose_effect_entry(entry, || self.deadline(false)).await {
              self.ctx().report_error(err);
            }
            return;
          }
        }
        let missing_provs: Vec<String> = if rt.provide.is_empty() {
          Vec::new()
        } else {
          let d = read(&self.inner.data);
          if d.disposed {
            return;
          }
          rt.provide.iter().filter(|p| !d.provisions.contains_name(p)).cloned().collect()
        };
        if !missing_provs.is_empty() {
          let _ = self.cleanup_effects_and_deps(false).await;
          return self.record_failure(CoreError::custom(format!("component `{}` did not provide declared service(s): {}", self.name(), missing_provs.join(", "))));
        }
        let notify = {
          let mut d = write(&self.inner.data);
          !d.disposed && !d.needs_restart && {
            d.contender_retry = false;
            self.set_state_locked(&mut d, FiberState::Active)
          }
        };
        self.notify_provisions_if(notify);
      }
      Err(err) if !read(&self.inner.data).disposed => {
        let _ = self.cleanup_effects_and_deps(false).await;
        self.record_failure(err);
      }
      Err(_) => {}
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
    let cascade = build_cascade(
      0,
      Arc::new(hooks),
      "update",
      Arc::new(move |entry: &Arc<UpdateHookEntry>, next| {
        entry.alive.load(Ordering::Acquire).then(|| {
          let (entry, cfg) = (Arc::clone(entry), Arc::clone(&cfg_run));
          catch_async_call("update", move || (entry.handler)(cfg, next))
        })
      }),
      Arc::new(Mutex::new(Some(move || {
        let (f_in, cfg_in, r_in) = (f_in.clone(), Arc::clone(&cfg_in), Arc::clone(&r_in));
        Box::pin(async move {
          r_in.store(true, Ordering::SeqCst);
          write(&f_in.inner.data).config = Some(cfg_in);
          f_in.execute_update_restart().await
        }) as BoxFuture<'static, Result<(), CoreError>>
      }))),
    );
    let res = scope_active_apply(self, cascade()).await;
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

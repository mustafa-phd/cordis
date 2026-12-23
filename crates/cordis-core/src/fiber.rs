//! Component lifecycle `Fiber` with Tokio-backed `Step` drivers, `watch`/`Notify` status publication, and O(1) watcher counters.

use crate::catch_async_res;
use crate::chain::{Chain, Key};
use crate::component::{ComponentRuntime, ErrorEvent, FiberErrorReport, Inject, ReplaceEvent};
use crate::context::{Context, RealmId, RootState};
pub use crate::effect::{AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn, EffectOutput};
use crate::effect::{EffectEntry, SharedDeadline, TaskTracker, Waiters, run_with_deadline};
use crate::error::{CoreError, CoreErrorKind, FiberError, FiberErrorCode};
use crate::events::{AsyncCascadeMode, EventBus, EventEmitter, EventKey, EventOptions};
use crate::fast_hash::FastHashMap;
use crate::lock::{lock, read, write};
use crate::service::ServiceImpl;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::borrow::Cow;
use std::future::Future;
use std::marker::PhantomData;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Poll, Waker};
use std::time::Duration;

type AnyArc = Arc<dyn Any + Send + Sync>;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FiberState {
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
  config: AnyArc,
  inject: Inject,
  runtime: Option<Arc<ComponentRuntime>>,
  parent: Option<Context>,
  parent_disposer: Option<Disposable>,
  ctx: Option<Context>,
  signal: Option<AbortSignal>,
  failure: Option<CoreError>,
  disposables: Chain<Arc<EffectEntry>>,
  provisions: FastHashMap<u64, Arc<ServiceImpl>>,
  provision_realms: FastHashMap<(u64, RealmId), usize>,
  provision_names: FastHashMap<Cow<'static, str>, usize>,
  inherited_admissions: Option<Arc<FastHashMap<String, InheritedAdmission>>>,
  dependencies: FastHashMap<u64, Arc<ServiceImpl>>,
  dependencies_by_name: FastHashMap<String, Arc<ServiceImpl>>,
  optional_ids: Vec<(String, Option<u64>)>,
  pending_update: Option<PendingUpdate>,
}

impl FiberData {
  fn new(
    state: FiberState, generation: u64, config: AnyArc, inject: Inject, runtime: Option<Arc<ComponentRuntime>>, parent: Option<Context>,
    inherited_admissions: Option<Arc<FastHashMap<String, InheritedAdmission>>>,
  ) -> Self {
    Self {
      state,
      generation,
      requested: 0,
      observed: 0,
      disposed: false,
      driver_active: false,
      driver_spawned: false,
      live: false,
      needs_restart: false,
      needs_reeval: false,
      dep_seq: 0,
      retry_on_failure_gen: None,
      missing: 0,
      dep_states: FastHashMap::default(),
      config,
      inject,
      runtime,
      parent,
      parent_disposer: None,
      ctx: None,
      signal: None,
      failure: None,
      disposables: Chain::new(),
      provisions: FastHashMap::default(),
      provision_realms: FastHashMap::default(),
      provision_names: FastHashMap::default(),
      inherited_admissions,
      dependencies: FastHashMap::default(),
      dependencies_by_name: FastHashMap::default(),
      optional_ids: Vec::new(),
      pending_update: None,
    }
  }

  fn is_running(&self) -> bool {
    !self.disposed && matches!(self.state, FiberState::Loading | FiberState::Active | FiberState::Updating)
  }
}

pub(crate) struct FiberInner {
  id: u64,
  is_root: bool,
  inherited_epoch: u64,
  root: Arc<RootState>,
  options: FiberOptions,
  events: Arc<EventBus>,
  tasks: TaskTracker,
  state: AtomicU8,
  disposed: AtomicBool,
  wake: Waiters,
  settle_waiters: Waiters,
  active_update: Mutex<Option<Arc<Mutex<AnyArc>>>>,
  data: RwLock<FiberData>,
}

impl FiberInner {
  pub(crate) fn remove_disposable(&self, key: Key, id: u64) {
    let mut d = write(&self.data);
    if d.disposables.get(key).is_some_and(|e| e.id == id) {
      d.disposables.remove(key);
    }
  }
}

struct ApplyScopeGuard {
  root: Arc<RootState>,
  #[cfg(not(target_arch = "wasm32"))]
  task_id: Option<tokio::task::Id>,
  #[cfg(target_arch = "wasm32")]
  fiber_id: u64,
}

impl ApplyScopeGuard {
  fn enter(fiber: &Fiber) -> Self {
    let root = Arc::clone(&fiber.inner.root);
    #[cfg(not(target_arch = "wasm32"))]
    {
      let task_id = tokio::task::try_id();
      if let Some(id) = task_id {
        lock(&root.active_apply_tasks).insert(id, fiber.clone());
      }
      Self { root, task_id }
    }
    #[cfg(target_arch = "wasm32")]
    {
      lock(&root.active_apply_fibers).push(fiber.clone());
      Self { root, fiber_id: fiber.id() }
    }
  }
}

impl Drop for ApplyScopeGuard {
  fn drop(&mut self) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(id) = self.task_id {
      lock(&self.root.active_apply_tasks).remove(&id);
    }
    #[cfg(target_arch = "wasm32")]
    {
      let mut stack = lock(&self.root.active_apply_fibers);
      if let Some(pos) = stack.iter().rposition(|f| f.id() == self.fiber_id) {
        stack.remove(pos);
      }
    }
  }
}

#[derive(Clone)]
pub struct Fiber {
  pub(crate) inner: Arc<FiberInner>,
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
        events: Arc::new(EventBus::new()),
        tasks: TaskTracker::new(),
        state: AtomicU8::new(state as u8),
        disposed: AtomicBool::new(false),
        wake: Waiters::new(),
        settle_waiters: Waiters::new(),
        active_update: Mutex::new(None),
        data: RwLock::new(data),
      }),
    }
  }

  pub(crate) fn new_root(root: Arc<RootState>) -> Self {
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

  pub(crate) fn new_child(parent: Context, runtime: Arc<ComponentRuntime>, config: AnyArc, inject: Inject, options: FiberOptions) -> Self {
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

  pub(crate) fn runtime(&self) -> Option<Arc<ComponentRuntime>> {
    read(&self.inner.data).runtime.clone()
  }

  pub fn config(&self) -> AnyArc {
    Arc::clone(&read(&self.inner.data).config)
  }

  /// Reads the fiber's committed configuration downcast to `T`, or `None` if the type does not match (or after disposal).
  pub fn config_as<T: Any + Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.config().downcast::<T>().ok()
  }

  pub(crate) fn from_inner(inner: Arc<FiberInner>) -> Self {
    Self { inner }
  }

  pub fn inject(&self) -> Inject {
    read(&self.inner.data).inject.clone()
  }

  pub(crate) fn inject_requirement(&self, name: &str) -> Option<bool> {
    read(&self.inner.data).inject.requirement(name)
  }

  pub(crate) fn has_required_inject(&self) -> bool {
    read(&self.inner.data).inject.has_required()
  }

  pub(crate) fn required_inject_names(&self) -> Vec<String> {
    read(&self.inner.data).inject.required_names()
  }

  pub(crate) fn provides_in_realm(&self, name: &str, realm: RealmId) -> bool {
    let name_id = self.inner.root.services.lookup_name_id(name);
    let ctx = {
      let d = read(&self.inner.data);
      if let Some(nid) = name_id
        && !d.provision_realms.is_empty()
        && d.provision_realms.get(&(nid, realm)).is_some_and(|&c| c > 0)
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
    FiberState::from_u8(self.inner.state.load(Ordering::Acquire))
  }

  pub fn generation(&self) -> u64 {
    read(&self.inner.data).generation
  }

  #[inline]
  pub(crate) fn is_running_or_unloading(&self) -> bool {
    let state = self.state();
    let disposed = self.inner.disposed.load(Ordering::Acquire);
    (!disposed && matches!(state, FiberState::Loading | FiberState::Active | FiberState::Updating)) || state == FiberState::Unloading
  }

  pub(crate) fn live_ancestor_admission(&self, name: &str, iso_ver: u64, realm: RealmId) -> Option<(Fiber, bool)> {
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

  pub(crate) fn inherited_admission(&self, name: &str, iso_ver: u64, realm: RealmId) -> Option<(Fiber, bool)> {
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
    EventEmitter::new(self.ctx(), Arc::clone(&self.inner.events))
  }

  fn transition_state_locked(&self, d: &mut FiberData, new_state: FiberState) -> Option<FiberState> {
    let prev = d.state;
    if prev == new_state {
      return None;
    }
    d.state = new_state;
    self.inner.state.store(new_state as u8, Ordering::Release);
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
    #[cfg(not(target_arch = "wasm32"))]
    {
      tokio::task::try_id().and_then(|tid| lock(&self.inner.root.active_apply_tasks).get(&tid).cloned()).is_some_and(|cur| self.is_ancestor_of(cur))
    }
    #[cfg(target_arch = "wasm32")]
    {
      lock(&self.inner.root.active_apply_fibers).clone().into_iter().any(|cur| self.is_ancestor_of(cur))
    }
  }

  pub(crate) fn init_dep_watchers(&self) {
    let base = self.ctx();
    let inject = self.inject();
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

  pub(crate) fn on_slot_changed(&self, name: &str, available: bool, force_reeval: bool) {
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

  pub(crate) fn live_provisions(&self) -> Vec<(String, RealmId)> {
    read(&self.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.isolate)).collect()
  }

  pub(crate) fn bound_dependency(&self, name: &str, realm: RealmId) -> Option<Arc<ServiceImpl>> {
    read(&self.inner.data).dependencies_by_name.get(name).filter(|d| d.isolate == realm).cloned()
  }

  pub(crate) fn set_parent_disposer(&self, d: Disposable) {
    write(&self.inner.data).parent_disposer = Some(d);
  }

  pub(crate) fn inject_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
    read(&self.inner.data).inject.get_metadata::<M>(name)
  }

  pub(crate) fn add_provision(&self, imp: Arc<ServiceImpl>) {
    let added_name = {
      let mut d = write(&self.inner.data);
      let key = (imp.name_id, imp.isolate);
      let name = imp.name.clone();
      if d.provisions.insert(imp.id, imp).is_none() {
        *d.provision_realms.entry(key).or_insert(0) += 1;
        *d.provision_names.entry(name.clone()).or_insert(0) += 1;
        Some(name)
      } else {
        None
      }
    };
    if let Some(name) = added_name {
      self.inner.root.admission_epoch.fetch_add(1, Ordering::Release);
      if !self.is_root() {
        self.inner.root.components.add_live_provider(self, &name);
      }
    }
  }

  pub(crate) fn remove_provision(&self, id: u64) {
    fn dec_count<K: Eq + std::hash::Hash>(map: &mut FastHashMap<K, usize>, key: &K) {
      if let Some(c) = map.get_mut(key) {
        *c -= 1;
        if *c == 0 {
          map.remove(key);
        }
      }
    }
    let removed_name = {
      let mut d = write(&self.inner.data);
      d.provisions.remove(&id).map(|imp| {
        dec_count(&mut d.provision_realms, &(imp.name_id, imp.isolate));
        dec_count(&mut d.provision_names, &imp.name);
        imp.name.clone()
      })
    };
    if !self.is_root()
      && let Some(name) = removed_name
    {
      self.inner.root.components.remove_live_provider(self.id(), &name);
    }
  }

  pub(crate) fn has_provision_in_realm(&self, name: &str, realm: RealmId) -> bool {
    let Some(nid) = self.inner.root.services.lookup_name_id(name) else {
      return false;
    };
    let d = read(&self.inner.data);
    !d.provision_realms.is_empty() && d.provision_realms.get(&(nid, realm)).is_some_and(|&c| c > 0)
  }

  pub(crate) fn missing_required(&self) -> Vec<String> {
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

  pub(crate) fn assert_running_generation(&self, generation: u64) -> Result<(), FiberError> {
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

  pub(crate) fn report_error(&self, err: CoreError) {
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

  pub(crate) fn trigger_reevaluate(&self) {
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

  pub(crate) fn replace_runtime(&self, runtime: Arc<ComponentRuntime>, inject: Inject) {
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
    let output = std::panic::catch_unwind(AssertUnwindSafe(setup)).map_err(|p| CoreError::from_panic(p, label.unwrap_or("effect")))??;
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

  pub(crate) fn wake_as_contender(&self, generation: u64) {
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
      struct Guard(Fiber);
      impl Drop for Guard {
        fn drop(&mut self) {
          self.0.inner.tasks.exit();
        }
      }
      let _g = Guard(fiber);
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
        d.config = Arc::new(());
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

  async fn cleanup_effects_and_deps(&self) -> Result<(), CoreError> {
    let (signal, mut disposables, provisions) = {
      let mut d = write(&self.inner.data);
      d.provision_realms.clear();
      d.provision_names.clear();
      (d.signal.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.provisions))
    };
    if !self.is_root() && !provisions.is_empty() {
      self.inner.root.components.remove_live_providers(self.id(), provisions.values().map(|imp| imp.name.as_ref()));
    }
    if let Some(sig) = signal {
      sig.trigger();
    }
    let deadline = SharedDeadline::start(self.resolved_timeout(false));
    let mut timeout_err = None;
    if let Err(d) = deadline.run(self.inner.tasks.wait_idle()).await {
      timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
    }
    for imp in provisions.values() {
      self.inner.root.services.unregister_impl(imp);
    }
    for imp in provisions.values() {
      if imp.has_dependents()
        && let Err(d) = deadline.run(imp.wait_until_released()).await
      {
        timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
        break;
      }
    }
    while let Some(entry) = disposables.pop_back() {
      match deadline.run(entry.dispose_async()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => self.report_error(e),
        Err(d) => {
          timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
        }
      }
    }
    let deps = {
      let mut d = write(&self.inner.data);
      d.live = false;
      d.optional_ids.clear();
      d.dependencies_by_name.clear();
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

  pub(crate) async fn mark_disposed_and_cleanup(&self) {
    let spawn = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return;
      }
      if !d.disposed {
        d.disposed = true;
        self.inner.disposed.store(true, Ordering::Release);
        Some(self.poke_locked(&mut d))
      } else {
        None
      }
    };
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
        if !dropped.is_empty() {
          d.dependencies_by_name.retain(|_, imp| keep.contains_key(&imp.id));
        }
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
      d.signal = Some(AbortSignal::new());
      d.failure = None;
      d.retry_on_failure_gen = None;
      d.optional_ids = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id))).collect();
      resolved.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
      d.dependencies.clear();
      d.dependencies_by_name.clear();
      for dep in resolved {
        dep.add_dependent(self.clone());
        d.dependencies_by_name.insert(dep.name.as_ref().to_owned(), Arc::clone(&dep));
        d.dependencies.insert(dep.id, dep);
      }
      (run_ctx, Arc::clone(&d.config), d.runtime.clone())
    };
    self.set_state(FiberState::Loading);
    let Some(rt) = runtime else {
      self.set_state(FiberState::Active);
      return;
    };
    let exec = rt.executor();
    let exec_ctx = run_ctx.clone();
    let res = {
      let _apply_guard = ApplyScopeGuard::enter(self);
      run_with_deadline(self.resolved_timeout(true), catch_async_res("component apply", || exec(exec_ctx, config))).await.unwrap_or_else(|d| Err(self.timeout_err("apply", d)))
    };
    match res {
      Ok(output) => {
        if !matches!(output, EffectOutput::None) {
          let entry = EffectEntry::from_output(output, Some("component"), Some(Arc::downgrade(&self.inner)));
          let attached = self.attach_disposable_locked(&mut write(&self.inner.data), run_ctx.generation(), &entry);
          if !attached {
            let deadline = SharedDeadline::start(self.resolved_timeout(false));
            match deadline.run(entry.dispose_async()).await {
              Ok(Ok(())) => {}
              Ok(Err(e)) => self.report_error(e),
              Err(d) => self.report_error(self.timeout_err("dispose", d)),
            }
            return;
          }
        }
        if read(&self.inner.data).disposed {
          return;
        }
        let missing_provs: Vec<String> = {
          let d = read(&self.inner.data);
          rt.provide().iter().filter(|p| !d.provision_names.contains_key(p.as_str())).cloned().collect()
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
    if self.state() == FiberState::Active && self.events().has_hooks(FiberUpdateEvent::NAME) {
      self.set_state(FiberState::Updating);
      let payload_cell = Arc::new(Mutex::new(Arc::clone(&to_commit)));
      struct ActiveUpdateGuard(Arc<FiberInner>);
      impl Drop for ActiveUpdateGuard {
        fn drop(&mut self) {
          *lock(&self.0.active_update) = None;
        }
      }
      *lock(&self.inner.active_update) = Some(Arc::clone(&payload_cell));
      let _guard = ActiveUpdateGuard(Arc::clone(&self.inner));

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
            write(&f_in.inner.data).config = committed;
            f_in.execute_update_restart().await
          })
        })
        .await;
      if !restarted.load(Ordering::SeqCst) {
        let committed = Arc::clone(&*lock(&payload_cell));
        let prev = {
          let mut d = write(&self.inner.data);
          if res.is_ok() {
            d.config = committed;
          }
          if !d.disposed && d.state == FiberState::Updating { self.transition_state_locked(&mut d, FiberState::Active) } else { None }
        };
        self.emit_state_change(prev, FiberState::Active);
      }
      res?;
    } else {
      write(&self.inner.data).config = to_commit;
      self.execute_update_restart().await?;
    }
    Ok(())
  }
}

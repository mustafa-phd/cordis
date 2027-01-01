use super::disposable::{DEFAULT_TIMEOUT, Deadline, Disposable, DisposerFn, EffectEntry, EffectOutput, InternalDisposer, NEXT_FIBER_ID, UpdateHookFn, start_deadline, timeout_err_for};
use crate::{
  component::ComponentRuntime,
  context::{Context, RootState},
  events::{EventBus, HookEntry},
  inspect::{DependencyEdge, FiberInfo},
  reflect::{Inject, RealmId, declared_provisions, empty_inject},
  service::{BindingChain, BindingChainIds, ReservedSlot, ServiceBinding, ServiceRegistryInner},
  utils::{
    AbortSignal, AnyArc, Chain, CoreError, EffectLabel, IdPath, Key, RealmMap, catch_sync,
    lock::{read, write},
    unit_arc,
  },
};
use arc_swap::ArcSwapOption;
use serde::{Deserialize, Serialize};
use std::{
  any::Any,
  fmt,
  sync::{
    Arc, OnceLock, RwLock, Weak,
    atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
  },
  time::Duration,
};
use tokio::sync::{Notify, oneshot};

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
  pub(super) const STATE_MASK: u8 = 0x0f;
  const DISPOSED_BIT: u8 = 0x10;
  pub(super) const BUSY_BIT: u8 = 0x20;
  pub(super) const DERIVED_UNATTACHED_BIT: u8 = 0x40;
  const READY_MASK: u8 = 0x0b | Self::DISPOSED_BIT;
  #[inline(always)]
  fn encode(self, disposed: bool, busy: bool, derived_unattached: bool) -> u8 {
    (self as u8) | (u8::from(disposed) << 4) | (u8::from(busy) << 5) | (u8::from(derived_unattached) << 6)
  }
  #[inline(always)]
  fn decode(bits: u8) -> Self {
    const STATES: [FiberState; 7] = [FiberState::Pending, FiberState::Loading, FiberState::Active, FiberState::Failed, FiberState::Disposed, FiberState::Unloading, FiberState::Updating];
    STATES.get((bits & Self::STATE_MASK) as usize).copied().unwrap_or(FiberState::Pending)
  }
  #[inline(always)]
  fn is_ready_bits(bits: u8) -> bool {
    (bits & Self::READY_MASK) == Self::Active as u8
  }
  #[inline(always)]
  pub(super) fn is_disposed_bits(bits: u8) -> bool {
    (bits & Self::DISPOSED_BIT) != 0
  }
  #[inline(always)]
  pub(super) fn is_running_bits(bits: u8) -> bool {
    !Self::is_disposed_bits(bits) && matches!(bits & Self::STATE_MASK, 1 | 2 | 6)
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FiberSnapshot {
  Pending { missing: Vec<String>, contended: Vec<String> },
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

pub(super) type UpdateHookEntry = (AtomicBool, UpdateHookFn);
pub(super) type DrainHookEntry = (AtomicBool, std::sync::Mutex<Option<DisposerFn>>);
pub(super) type PendingUpdate = (AnyArc, oneshot::Sender<Result<(), CoreError>>);
pub(super) type ApplyOutcome = Option<Result<Arc<EffectEntry>, (CoreError, bool)>>;
pub(super) type ChildLeaseCleanup = (Weak<dyn Any + Send + Sync>, Box<dyn FnOnce() + Send + Sync>);
pub(super) type CombinedLeaseBackrefs = Vec<ChildLeaseCleanup>;

#[inline]
pub(super) fn valid_fiber_name(name: Option<&str>) -> Option<&str> {
  name.filter(|n| !n.is_empty() && *n != "apply")
}

pub(super) fn release_combined_lease_backrefs(backrefs: CombinedLeaseBackrefs) {
  for (_, cleanup) in backrefs {
    cleanup();
  }
}

pub(super) struct DisposedCleanup {
  pub(super) old_state: FiberState,
  pub(super) base_ctx: Option<Context>,
  pub(super) declared_provisions: Vec<String>,
  pub(super) runtime_id: Option<u64>,
  pub(super) old_inject: Option<Arc<Inject>>,
  pub(super) pending_update: Option<PendingUpdate>,
  pub(super) has_provider_entry: bool,
  pub(super) contender_keys: Vec<(Arc<str>, RealmId)>,
  pub(super) withheld_contender_keys: Vec<(Arc<str>, RealmId)>,
  pub(super) reserved_provisions: Vec<ReservedSlot>,
  pub(super) dependencies: RealmMap<BindingChain>,
  pub(super) combined_leases: CombinedLeaseBackrefs,
}
pub(super) enum DisposableSlot {
  Entry(Arc<EffectEntry>),
  Child(Fiber),
}

pub(super) enum ParentDisposer {
  Direct(Key),
  Entry(Disposable),
}
impl ParentDisposer {
  #[inline]
  pub(super) fn detach(&self, child: &Fiber) {
    match self {
      Self::Direct(key) => {
        if let Some(parent) = &child.inner.parent {
          Fiber::detach_direct_child(&parent.fiber().inner, child.id(), *key);
        }
      }
      Self::Entry(pd) => {
        if let Some(parent) = &child.inner.parent {
          pd.entry.detach_from_known_owner(&parent.fiber().inner);
        } else {
          pd.entry.detach_from_owner();
        }
      }
    }
  }
}

pub(super) struct CleanupParts {
  pub(super) signal: Option<AbortSignal>,
  pub(super) tasks_cancel: Option<AbortSignal>,
  pub(super) disposables: Chain<DisposableSlot>,
  pub(super) provisions: RealmMap<Arc<ServiceBinding>>,
  pub(super) reserved_provisions: Vec<ReservedSlot>,
  pub(super) combined_leases: CombinedLeaseBackrefs,
}

#[derive(Default)]
pub(super) struct FiberCold {
  pub(super) signal: Option<AbortSignal>,
  pub(super) tasks_cancel: Option<AbortSignal>,
  pub(super) failure: Option<CoreError>,
  pub(super) update_hooks: Chain<Arc<UpdateHookEntry>>,
  pub(super) drain_hooks: Chain<Arc<DrainHookEntry>>,
  pub(super) provisions: RealmMap<Arc<ServiceBinding>>,
  pub(super) overrides: Vec<Arc<ServiceBinding>>,
  pub(super) reserved_provisions: Vec<ReservedSlot>,
  pub(super) dependencies: RealmMap<BindingChain>,
  pub(super) optional_ids: Vec<(String, Option<BindingChainIds>)>,
  pub(super) contender_keys: Vec<(Arc<str>, RealmId)>,
  pub(super) withheld_contender_keys: Vec<(Arc<str>, RealmId)>,
  pub(super) pending_update: Option<PendingUpdate>,
  pub(super) combined_leases: CombinedLeaseBackrefs,
  pub(super) combined_leases_prune_at: usize,
  pub(super) committed_inject: Option<Arc<Inject>>,
}
#[derive(Default)]
pub(super) struct FiberData {
  pub(super) state: FiberState,
  pub(super) generation: u64,
  pub(super) epoch: u64,
  pub(super) requested: u64,
  pub(super) observed: u64,
  pub(super) disposed: bool,
  pub(super) driver_active: bool,
  pub(super) live: bool,
  pub(super) needs_restart: bool,
  pub(super) needs_reeval: bool,
  pub(super) contender_retry: bool,
  pub(super) has_provider_entry: bool,
  pub(super) config: Option<AnyArc>,
  pub(super) inject: Option<Arc<Inject>>,
  pub(super) runtime: Option<Arc<ComponentRuntime>>,
  pub(super) parent_disposer: Option<ParentDisposer>,
  pub(super) ctx: Option<Context>,
  pub(super) disposables: Chain<DisposableSlot>,
  pub(super) cold: Option<Box<FiberCold>>,
}
impl FiberData {
  #[inline]
  pub(super) fn cold_mut(&mut self) -> &mut FiberCold {
    self.cold.get_or_insert_with(Box::default)
  }
  #[inline]
  pub(super) fn has_provisions(&self) -> bool {
    self.cold.as_deref().is_some_and(|c| !c.provisions.is_empty())
  }
  #[inline]
  pub(super) fn has_overrides(&self) -> bool {
    self.cold.as_deref().is_some_and(|c| !c.overrides.is_empty())
  }
  #[inline]
  pub(super) fn has_reserved_provisions(&self) -> bool {
    self.cold.as_deref().is_some_and(|c| !c.reserved_provisions.is_empty())
  }
  #[inline]
  pub(super) fn has_pending_update(&self) -> bool {
    self.cold.as_deref().is_some_and(|c| c.pending_update.is_some())
  }
  #[inline]
  fn effective_inject(&self) -> Option<&Inject> {
    if self.live { self.cold.as_deref().and_then(|c| c.committed_inject.as_deref()) } else { self.inject.as_deref() }
  }
  #[inline]
  pub(super) fn failure(&self) -> Option<&CoreError> {
    self.cold.as_deref().and_then(|c| c.failure.as_ref())
  }
  pub(super) fn is_running(&self) -> bool {
    !self.disposed && matches!(self.state, FiberState::Loading | FiberState::Active | FiberState::Updating)
  }
  pub(super) fn is_busy(&self) -> bool {
    self.driver_active || self.needs_restart || self.needs_reeval || self.has_pending_update()
  }
  #[inline]
  pub(super) fn attach_mount(&mut self, mount_attach: Option<(Context, ParentDisposer)>) -> Option<ParentDisposer> {
    let (fctx, pd) = mount_attach?;
    if self.disposed {
      Some(pd)
    } else {
      (self.ctx, self.parent_disposer) = (Some(fctx), Some(pd));
      None
    }
  }
  pub(super) fn take_cleanup_parts(&mut self) -> CleanupParts {
    let (signal, tasks_cancel, provisions, reserved_provisions, combined_leases) = match self.cold.as_deref_mut() {
      Some(c) => {
        c.overrides.clear();
        drop(std::mem::take(&mut c.drain_hooks));
        (c.signal.take(), c.tasks_cancel.take(), std::mem::take(&mut c.provisions), std::mem::take(&mut c.reserved_provisions), std::mem::take(&mut c.combined_leases))
      }
      None => (None, None, RealmMap::default(), Vec::new(), Vec::new()),
    };
    CleanupParts { signal, tasks_cancel, disposables: std::mem::take(&mut self.disposables), provisions, reserved_provisions, combined_leases }
  }
  pub(super) fn provision_keys(&self) -> Vec<(String, RealmId)> {
    self.cold.as_deref().map_or_else(Vec::new, |c| {
      c.provisions
        .values()
        .map(|p| {
          let key = p.key_info();
          (key.name.as_ref().to_owned(), key.realm)
        })
        .collect()
    })
  }
}
impl Drop for FiberInner {
  fn drop(&mut self) {
    if self.is_root {
      self.root.root_generation.store(0, Ordering::Release);
    }
    if let Some(c) = self.data.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner).cold.as_deref_mut() {
      let keys = std::mem::take(&mut c.contender_keys);
      (!keys.is_empty()).then(|| self.root.services.remove_contender(self.id, &keys));
      let reserved = std::mem::take(&mut c.reserved_provisions);
      (!reserved.is_empty()).then(|| _ = self.root.services.release_reservations(&reserved, true));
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
  pub(super) id: u64,
  pub(super) is_root: bool,
  pub(super) root: Arc<RootState>,
  pub(super) parent: Option<Context>,
  pub(super) derived_root: Option<(Weak<FiberInner>, u64)>,
  ancestor_ids: IdPath,
  pub(super) options: FiberOptions,
  pub(super) derived_attached: AtomicBool,
  pub(super) draining: AtomicBool,
  pub(super) explicit_name: ArcSwapOption<Arc<str>>,
  pub(super) state_bits: AtomicU8,
  pub(super) generation: AtomicU64,
  pub(super) active_tasks: AtomicUsize,
  pub(super) settle_waiters: AtomicUsize,
  pub(super) tasks_notify: OnceLock<Box<Notify>>,
  pub(super) settle_notify: OnceLock<Box<Notify>>,
  pub(super) data: RwLock<FiberData>,
}

#[derive(Clone)]
pub(crate) struct WeakFiber(Weak<FiberInner>);
impl WeakFiber {
  #[inline]
  pub(crate) fn upgrade(&self) -> Option<Fiber> {
    self.0.upgrade().map(|inner| Fiber { inner })
  }
  #[inline]
  pub(crate) fn is_alive(&self) -> bool {
    self.0.strong_count() > 0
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
  fn build(ident: (u64, bool, IdPath), root: Arc<RootState>, parent: Option<Context>, derived_root: Option<(Weak<FiberInner>, u64)>, options: FiberOptions, data: FiberData) -> Self {
    let (id, is_root, ancestor_ids) = ident;
    let unattached = derived_root.is_some();
    let explicit_name = ArcSwapOption::new(data.runtime.as_deref().and_then(|r| valid_fiber_name(r.name.as_deref())).map(|n| Arc::new(Arc::<str>::from(n))));
    let (state_bits, generation, active_tasks, settle_waiters) =
      (AtomicU8::new(data.state.encode(data.disposed, data.is_busy(), unattached)), AtomicU64::new(data.generation), AtomicUsize::new(0), AtomicUsize::new(0));
    let (tasks_notify, settle_notify, data) = (OnceLock::new(), OnceLock::new(), RwLock::new(data));
    Self {
      inner: Arc::new(FiberInner {
        id,
        is_root,
        root,
        parent,
        derived_attached: AtomicBool::new(derived_root.is_none()),
        draining: AtomicBool::new(false),
        explicit_name,
        derived_root,
        ancestor_ids,
        options,
        state_bits,
        generation,
        active_tasks,
        settle_waiters,
        tasks_notify,
        settle_notify,
        data,
      }),
    }
  }
  #[inline]
  pub(crate) fn new_root(root: Arc<RootState>, derived_from: Option<&Fiber>) -> Self {
    let (id, is_root, derived_root, ancestor_ids) = match derived_from {
      Some(rf) => {
        let id = NEXT_FIBER_ID.fetch_add(1, Ordering::Relaxed);
        (id, false, Some((Arc::downgrade(&rf.inner), rf.generation())), IdPath::from(0).push(id))
      }
      None => (0, true, None, IdPath::from(0)),
    };
    Self::build((id, is_root, ancestor_ids), root, None, derived_root, FiberOptions::default(), FiberData { state: FiberState::Active, generation: 1, config: Some(unit_arc()), ..Default::default() })
  }
  #[inline]
  pub(crate) fn new_child(root: Arc<RootState>, parent: Context, options: FiberOptions, config: AnyArc, inject: Arc<Inject>, runtime: Arc<ComponentRuntime>, fast_loading: bool) -> Self {
    let id = NEXT_FIBER_ID.fetch_add(1, Ordering::Relaxed);
    let ancestor_ids = parent.fiber().inner.ancestor_ids.push(id);
    let data = if fast_loading {
      FiberData { state: FiberState::Loading, generation: 1, live: true, driver_active: true, config: Some(config), inject: None, runtime: Some(runtime), ..Default::default() }
    } else {
      FiberData { state: FiberState::Pending, config: Some(config), inject: (!inject.is_empty()).then_some(inject), runtime: Some(runtime), ..Default::default() }
    };
    Self::build((id, false, ancestor_ids), root, Some(parent), None, options, data)
  }
  #[inline(always)]
  pub(super) fn is_derived_root_expired_slow(&self) -> bool {
    self.inner.derived_root.as_ref().is_some_and(|(_, gen_id)| self.inner.root.root_generation.load(Ordering::Acquire) != *gen_id)
  }
  #[inline(always)]
  pub(super) fn is_derived_root_expired(&self) -> bool {
    (self.inner.state_bits.load(Ordering::Acquire) & FiberState::DERIVED_UNATTACHED_BIT) != 0 && self.is_derived_root_expired_slow()
  }
  pub fn id(&self) -> u64 {
    self.inner.id
  }
  pub fn is_root(&self) -> bool {
    self.inner.is_root
  }
  #[inline]
  pub fn is_ready(&self) -> bool {
    let b = self.inner.state_bits.load(Ordering::Acquire);
    ((b & FiberState::DERIVED_UNATTACHED_BIT) == 0 || !self.is_derived_root_expired_slow()) && FiberState::is_ready_bits(b)
  }
  #[inline]
  pub fn is_disposed(&self) -> bool {
    let b = self.inner.state_bits.load(Ordering::Acquire);
    FiberState::is_disposed_bits(b) || ((b & FiberState::DERIVED_UNATTACHED_BIT) != 0 && self.is_derived_root_expired_slow())
  }
  #[inline(always)]
  pub(crate) fn ancestor_ids(&self) -> &IdPath {
    &self.inner.ancestor_ids
  }
  pub fn name(&self) -> String {
    self.inherited_name().map_or_else(|| "root".to_owned(), |n| n.as_ref().to_owned())
  }
  #[inline]
  pub(crate) fn inherited_name(&self) -> Option<Arc<str>> {
    let mut cur = self;
    while !cur.inner.is_root {
      if let Some(name) = cur.inner.explicit_name.load().as_deref() {
        return Some(Arc::clone(name));
      }
      let Some(parent) = cur.inner.parent.as_ref() else { break };
      cur = parent.fiber();
    }
    None
  }
  pub fn parent(&self) -> Option<Fiber> {
    self.inner.parent.as_ref().map(|p| p.fiber().clone())
  }
  pub fn config(&self) -> AnyArc {
    read(&self.inner.data).config.clone().unwrap_or_else(unit_arc)
  }
  pub fn inject(&self) -> Inject {
    read(&self.inner.data).inject.as_deref().cloned().unwrap_or_default()
  }
  pub fn generation(&self) -> u64 {
    self.inner.generation.load(Ordering::Acquire)
  }
  pub fn is_draining(&self) -> bool {
    self.inner.draining.load(Ordering::Acquire)
  }
  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.effect_in_context(&self.ctx(), setup, label)
  }
  #[inline]
  pub(crate) fn effect_in_context<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, ctx: &Context, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    let owner = (!ctx.inner.scope_owned_disposables).then(|| Arc::downgrade(&self.inner));
    self.effect_with_entry(ctx, || Ok(EffectEntry::from_output(catch_sync(label.unwrap_or("effect"), setup)?, label.map(|l| EffectLabel::Shared(Arc::from(l))), owner)))
  }
  #[inline]
  pub(crate) fn attach_event_hook(&self, ctx: &Context, bus: Arc<EventBus>, entry: Arc<HookEntry>, label: EffectLabel) -> Result<Disposable, CoreError> {
    self.attach_running_disposable(ctx, InternalDisposer::EventHook { bus, entry }, label, true)
  }
  #[inline]
  pub(crate) fn attach_multi_service(&self, ctx: &Context, svcs: Arc<ServiceRegistryInner>, name: Arc<str>, realm: RealmId, id: u64) -> Result<Disposable, CoreError> {
    self.attach_running_disposable(ctx, InternalDisposer::MultiService { svcs, name, realm, id }, EffectLabel::Borrowed("dispose"), true)
  }
  #[inline]
  pub(crate) fn attach_keyed_service(&self, ctx: &Context, svcs: Arc<ServiceRegistryInner>, name: Arc<str>, realm: RealmId, key: Arc<str>, id: u64) -> Result<Disposable, CoreError> {
    self.attach_running_disposable(ctx, InternalDisposer::KeyedService(Box::new(super::disposable::KeyedDisposer { svcs, name, realm, key, id })), EffectLabel::Borrowed("dispose"), true)
  }
  #[inline]
  pub(crate) fn attach_decorator(&self, ctx: &Context, svcs: Arc<ServiceRegistryInner>, name: Arc<str>, realm: RealmId, id: u64) -> Result<Disposable, CoreError> {
    self.attach_running_disposable(ctx, InternalDisposer::Decorator { svcs, name, realm, id, ctx: ctx.clone() }, EffectLabel::Borrowed("dispose"), true)
  }
  #[inline]
  fn detach_direct_child(parent: &FiberInner, child_id: u64, key: Key) {
    if FiberState::is_disposed_bits(parent.state_bits.load(Ordering::Acquire)) {
      return;
    }
    let mut d = write(&parent.data);
    if matches!(d.disposables.get(key), Some(DisposableSlot::Child(c)) if c.id() == child_id) {
      d.disposables.remove(key);
    }
  }
  #[cold]
  #[inline(never)]
  fn attach_child_fiber_scoped(&self, ctx: &Context, child: Fiber) -> Result<ParentDisposer, CoreError> {
    self.attach_running_disposable(ctx, InternalDisposer::ChildFiber(child), EffectLabel::Borrowed("fiber"), false).map(ParentDisposer::Entry)
  }
  #[inline]
  pub(super) fn attach_child_fiber(&self, ctx: &Context, child: Fiber) -> Result<ParentDisposer, CoreError> {
    if ctx.inner.scoped_instances.is_some() {
      return self.attach_child_fiber_scoped(ctx, child);
    }
    self.ensure_derived_root_attached()?;
    let mut d = write(&self.inner.data);
    self.ensure_running_gen_locked(&d, ctx.generation(), false)?;
    Ok(ParentDisposer::Direct(d.disposables.push_back(DisposableSlot::Child(child))))
  }
  #[inline]
  pub(crate) fn effect_sync_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, ctx: &Context, f: F) -> Result<Disposable, CoreError> {
    self.attach_running_disposable(ctx, InternalDisposer::User(DisposerFn::Sync(Box::new(f))), EffectLabel::Borrowed("dispose"), true)
  }
  pub(super) fn notify_settle(&self) {
    if self.inner.settle_waiters.load(Ordering::Acquire) > 0
      && let Some(n) = self.inner.settle_notify.get()
    {
      n.notify_waiters();
    }
  }
  #[inline]
  pub(super) fn sync_bits(&self, d: &FiberData) {
    let unattached = !self.inner.derived_attached.load(Ordering::Relaxed);
    self.inner.state_bits.store(d.state.encode(d.disposed, d.is_busy(), unattached), Ordering::Release);
  }
  pub(super) fn deadline(&self, apply: bool) -> Deadline {
    start_deadline(if apply { self.inner.options.apply_timeout } else { self.inner.options.dispose_timeout }.or(Some(DEFAULT_TIMEOUT)))
  }
  pub(super) fn report_if_err(&self, r: Result<(), CoreError>) {
    if let Err(e) = r {
      self.ctx().report_error(e);
    }
  }
  pub(super) fn make_ctx(&self, g: u64) -> Context {
    self.inner.parent.as_ref().map_or_else(|| Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone(), false), |p| p.set_child_fiber(self.clone(), g))
  }
  pub(super) fn timeout_err(&self, phase: &str, d: Duration) -> CoreError {
    timeout_err_for(Some(self), phase, d)
  }
  pub fn state(&self) -> FiberState {
    if self.is_derived_root_expired() {
      return FiberState::Disposed;
    }
    FiberState::decode(self.inner.state_bits.load(Ordering::Acquire))
  }
  #[inline]
  pub(crate) fn ctx(&self) -> Context {
    let d = read(&self.inner.data);
    d.ctx.clone().unwrap_or_else(|| self.make_ctx(d.generation))
  }
  #[inline]
  pub(crate) fn same_runtime(&self, root: &Arc<RootState>) -> bool {
    Arc::ptr_eq(&self.inner.root, root)
  }
  #[inline]
  pub(crate) fn is_ancestor_of(&self, other: &Fiber) -> bool {
    Arc::ptr_eq(&self.inner.root, &other.inner.root) && self.inner.ancestor_ids.is_ancestor_of(&other.inner.ancestor_ids)
  }
  #[inline(always)]
  pub(crate) fn is_derived_root(&self) -> bool {
    self.inner.derived_root.is_some()
  }
  #[inline(always)]
  pub(crate) fn is_active_or_unloading(&self) -> bool {
    let b = self.inner.state_bits.load(Ordering::Acquire);
    if (b & FiberState::DERIVED_UNATTACHED_BIT) != 0 && self.is_derived_root_expired_slow() {
      return false;
    }
    FiberState::is_running_bits(b) || (b & FiberState::STATE_MASK) == FiberState::Unloading as u8
  }
  #[inline(always)]
  pub(crate) fn is_active_or_unloading_fast(&self) -> bool {
    let b = self.inner.state_bits.load(Ordering::Relaxed);
    if (b & FiberState::DERIVED_UNATTACHED_BIT) != 0 && self.inner.derived_root.as_ref().is_some_and(|(_, gen_id)| self.inner.root.root_generation.load(Ordering::Relaxed) != *gen_id) {
      return false;
    }
    FiberState::is_running_bits(b) || (b & FiberState::STATE_MASK) == FiberState::Unloading as u8
  }
  #[inline]
  pub(crate) fn downgrade(&self) -> WeakFiber {
    WeakFiber(Arc::downgrade(&self.inner))
  }
  #[inline]
  pub(crate) fn inject_or_empty(&self) -> Arc<Inject> {
    read(&self.inner.data).inject.clone().unwrap_or_else(empty_inject)
  }
  #[inline]
  pub(crate) fn live_provisions(&self) -> Vec<(String, RealmId)> {
    read(&self.inner.data).provision_keys()
  }
  #[inline]
  pub(crate) fn validate_provide(&self, name: &str, realm: RealmId) -> Result<(), CoreError> {
    let snap = {
      let d = read(&self.inner.data);
      if d.runtime.as_ref().is_some_and(|rt| !rt.provide.is_empty() && !rt.provide.iter().any(|p| p == name)) {
        drop(d);
        return Err(CoreError::custom(format!("component `{}` attempted to provide undeclared service `{name}`", self.name())));
      }
      let Some(inject) = d.inject.as_ref().filter(|i| !i.is_empty()).cloned() else {
        return Ok(());
      };
      let ctx = d.ctx.clone().unwrap_or_else(|| self.make_ctx(d.generation));
      let mut provs = d.provision_keys();
      if let Some(rt) = &d.runtime {
        provs.extend(declared_provisions(&ctx, &rt.provide));
      }
      provs.push((name.to_owned(), realm));
      (ctx, inject, provs)
    };
    self.inner.root.components.detect_cycle_for(self.id(), &self.name(), &snap.0, &snap.1, &snap.2)
  }
  #[inline]
  pub(crate) fn record_contender_key(&self, name: &Arc<str>, realm: RealmId) -> bool {
    self.record_contender_keys(&[(Arc::clone(name), realm)])
  }
  #[inline]
  pub(crate) fn record_contender_keys(&self, new_keys: &[(Arc<str>, RealmId)]) -> bool {
    let mut d = write(&self.inner.data);
    if d.disposed {
      return false;
    }
    let keys = &mut d.cold_mut().contender_keys;
    for (name, realm) in new_keys {
      if !keys.iter().any(|(n, r)| *r == *realm && n.as_ref() == name.as_ref()) {
        keys.push((Arc::clone(name), *realm));
      }
    }
    true
  }
  #[inline]
  pub(crate) fn check_admission_step(&self, name: &str, prefix: Option<&str>, realm: RealmId, iso_ver: u64) -> (Option<bool>, Option<&Context>) {
    let check_inject = !self.inner.is_root && self.inner.parent.as_ref().map_or(0, |p| p.realm_and_version(name).1) == iso_ver;
    let adm = {
      let d = read(&self.inner.data);
      if d.cold.as_deref().is_some_and(|c| c.provisions.get(name, realm).is_some()) {
        Some(false)
      } else if check_inject {
        d.effective_inject().and_then(|i| i.requirement(name).or_else(|| prefix.and_then(|p| i.requirement(p)))).map(|req| !req)
      } else {
        None
      }
    };
    let next = (adm.is_none() && !self.inner.is_root && check_inject).then(|| self.inner.parent.as_ref()).flatten();
    (adm, next)
  }
  #[inline]
  pub(crate) fn intercept_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str, realm: RealmId) -> Option<M> {
    let d = read(&self.inner.data);
    (!d.cold.as_deref().is_some_and(|c| c.provisions.get(name, realm).is_some())).then(|| d.effective_inject().and_then(|i| i.get_metadata::<M>(name)))?
  }
  #[inline]
  pub(crate) fn bound_dependency_chain(&self, name: &str, realm: RealmId) -> Option<BindingChain> {
    read(&self.inner.data).cold.as_deref()?.dependencies.get(name, realm).cloned()
  }
  #[inline]
  pub(crate) fn inspect_info(&self) -> (FiberInfo, Vec<DependencyEdge>) {
    let snapshot = self.snapshot();
    let (inject, mut provisions, bound_deps, ctx) = {
      let d = read(&self.inner.data);
      let mut provs: Vec<String> = d.runtime.as_deref().map_or_else(Vec::new, |r| r.provide.clone());
      let mut deps = Vec::new();
      if let Some(c) = d.cold.as_deref() {
        provs.extend(c.provisions.values().map(|b| b.key_info().name.as_ref().to_owned()));
        for ch in c.dependencies.values() {
          let (edge_name, edge_realm, provider_id) = ch.inspect_edge();
          deps.push((edge_name.to_owned(), edge_realm, provider_id));
        }
      }
      (d.inject.clone(), provs, deps, d.ctx.clone())
    };
    let name = self.name();
    provisions.sort_unstable();
    provisions.dedup();
    let (mut required, mut optional, mut edges) = (Vec::new(), Vec::new(), Vec::new());
    if let Some(inj) = inject {
      for (is_req, target) in [(true, &mut required), (false, &mut optional)] {
        for dep_name in inj.names_by(is_req) {
          target.push(dep_name.to_owned());
          let realm = ctx.as_ref().map_or(RealmId::SHARED, |c| c.realm_id(dep_name));
          let provider_fiber_id =
            bound_deps.iter().find(|(n, r, _)| n == dep_name && *r == realm).map(|(_, _, pid)| *pid).or_else(|| self.inner.root.services.resolve_provider_fiber_id(dep_name, realm));
          edges.push(DependencyEdge { consumer_fiber_id: self.inner.id, service_name: dep_name.to_owned(), realm, required: is_req, provider_fiber_id });
        }
      }
    }
    required.sort_unstable();
    optional.sort_unstable();
    let is_scoped = ctx.as_ref().or(self.inner.parent.as_ref()).is_some_and(|c| c.inner.scoped_instances.is_some());
    (FiberInfo { id: self.inner.id, name, is_scoped, snapshot, provisions, required, optional }, edges)
  }
  #[inline]
  pub(crate) fn attach_child_lease<R>(&self, ctx: &Context, insert: impl FnOnce() -> (R, Option<ChildLeaseCleanup>)) -> Option<R> {
    if self.inner.is_root {
      return None;
    }
    let is_derived = self.is_derived_root();
    if is_derived && self.is_derived_root_expired() {
      return None;
    }
    let can_attach = |d: &FiberData| !d.disposed && d.state != FiberState::Disposed && (is_derived || d.ctx.as_ref().is_some_and(|c| c.ptr_eq(ctx)));
    if !can_attach(&read(&self.inner.data)) {
      return None;
    }
    let mut d = write(&self.inner.data);
    if !can_attach(&d) {
      return None;
    }
    let (res, cleanup) = insert();
    if let Some(item) = cleanup {
      let cold = d.cold_mut();
      let backrefs = &mut cold.combined_leases;
      if backrefs.len() >= cold.combined_leases_prune_at.max(8) {
        backrefs.retain(|(w, _)| w.strong_count() > 0);
        cold.combined_leases_prune_at = backrefs.len().saturating_mul(2).max(8);
      }
      backrefs.push(item);
    }
    Some(res)
  }
}

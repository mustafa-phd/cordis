//! Fiber lifecycle machine, effect tracking, abort signals, and admission overlays.

use crate::component::{
    ComponentRuntime, FiberLifecycleEvent, Inject, ReplaceEvent, StatusChange, StatusEvent,
};
use crate::context::{BaseContextScope, Context, RealmId, RootState, track_active_shutdown};
use crate::diagnostics::{Place, Timestamp};
use crate::disposable::EffectEntry;
use crate::error::{CoreError, FiberError, FiberErrorCode, UpdateSupersededError};
use crate::events::{
    AsyncCascadeMode, EventEmitter, EventEmitterInner, EventKey, EventOptions, SyncMode,
};
use crate::lock::{FastHashMap, IntrusiveList, read, write};
use crate::reflect::{
    AdmissionCache, AdmissionEntry, LocalAdmission, NamedCacheEntry, ServiceImpl, ServiceRegistry,
    TypedAdmissionHit, TypedCacheEntry,
};
use crate::scheduler::{OneshotReceiver, OneshotSender, YieldNow, oneshot, push_waker_dedup};
use crate::service::Service;
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, join_all};
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::collections::BTreeMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

pub use crate::abort::{
    AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture,
};
pub use crate::disposable::{
    Disposable, DisposeEffectFuture, DisposerFn, EffectMetadata, EffectOutput,
};

type AnyArc = Arc<dyn Any + Send + Sync>;

/// Event dispatched on a fiber's emitter when a validated config update is accepted.
pub struct FiberUpdateEvent;

impl EventKey for FiberUpdateEvent {
    const NAME: &'static str = "update";
    type Mode = AsyncCascadeMode;
    type Payload = AnyArc;
    type Output = ();
}

/// Async validator callback passed into [`FiberConfigHook`].
pub type ValidateFn =
    Arc<dyn Fn(AnyArc) -> BoxFuture<'static, Result<AnyArc, CoreError>> + Send + Sync>;

/// Custom configuration validator hook for [`FiberOptions`].
pub type FiberConfigHook = Arc<
    dyn Fn(Fiber, AnyArc, ValidateFn) -> BoxFuture<'static, Result<AnyArc, CoreError>>
        + Send
        + Sync,
>;

/// Commit hook invoked synchronously when a validated update is accepted.
pub type FiberCommitHook = Arc<dyn Fn(&Fiber, &AnyArc) + Send + Sync>;

/// Dispose hook invoked synchronously during fiber disposal.
pub type FiberDisposeHook = Arc<dyn Fn(&Fiber) + Send + Sync>;

/// Runtime-agnostic sleep factory returning a future that resolves after [`Duration`].
pub type SleepFn = Arc<dyn Fn(Duration) -> BoxFuture<'static, ()> + Send + Sync>;

/// Per-fiber timeout override policy for [`FiberOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeoutPolicy {
    #[default]
    Inherit,
    Duration(Duration),
    Disabled,
}

impl TimeoutPolicy {
    fn into_option(self) -> Option<Duration> {
        match self {
            Self::Inherit => None,
            Self::Duration(d) => Some(d),
            Self::Disabled => Some(Duration::ZERO),
        }
    }
}

/// Lifecycle hooks and optional timeout configuration for a [`Fiber`].
#[derive(Clone, Default)]
pub struct FiberOptions {
    pub config: Option<FiberConfigHook>,
    pub commit: Option<FiberCommitHook>,
    pub dispose: Option<FiberDisposeHook>,
    pub apply_timeout: Option<Duration>,
    pub dispose_timeout: Option<Duration>,
    pub sleep: Option<SleepFn>,
}

impl FiberOptions {
    pub fn with_apply_timeout(mut self, timeout: Duration, sleep: SleepFn) -> Self {
        self.apply_timeout = Some(timeout);
        self.sleep = Some(sleep);
        self
    }

    pub fn with_dispose_timeout(mut self, timeout: Duration, sleep: SleepFn) -> Self {
        self.dispose_timeout = Some(timeout);
        self.sleep = Some(sleep);
        self
    }

    pub fn with_apply_timeout_duration(mut self, timeout: Duration) -> Self {
        self.apply_timeout = Some(timeout);
        self
    }

    pub fn with_dispose_timeout_duration(mut self, timeout: Duration) -> Self {
        self.dispose_timeout = Some(timeout);
        self
    }

    pub fn with_apply_timeout_policy(mut self, policy: TimeoutPolicy) -> Self {
        self.apply_timeout = policy.into_option();
        self
    }

    pub fn with_dispose_timeout_policy(mut self, policy: TimeoutPolicy) -> Self {
        self.dispose_timeout = policy.into_option();
        self
    }

    pub fn without_apply_timeout(mut self) -> Self {
        self.apply_timeout = Some(Duration::ZERO);
        self
    }

    pub fn without_dispose_timeout(mut self) -> Self {
        self.dispose_timeout = Some(Duration::ZERO);
        self
    }

    pub fn without_timeouts(mut self) -> Self {
        self.apply_timeout = Some(Duration::ZERO);
        self.dispose_timeout = Some(Duration::ZERO);
        self
    }

    pub fn with_sleep(mut self, sleep: SleepFn) -> Self {
        self.sleep = Some(sleep);
        self
    }
}

async fn run_with_timeout<T, F: Future<Output = Result<T, CoreError>>>(
    fiber: &Fiber,
    fut: F,
    timeout: Option<Duration>,
    sleep: Option<&SleepFn>,
    use_root_deadlines: bool,
    phase: &'static str,
) -> Result<T, CoreError> {
    match crate::shutdown::run_with_lazy_deadline(
        &fiber.inner.root,
        timeout,
        sleep,
        use_root_deadlines,
        fut,
    )
    .await
    {
        Ok(res) => res,
        Err(duration) => Err(CoreError::Fiber(FiberError::timeout_with_details(
            Some(fiber.name()),
            phase,
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
            fiber.collect_timeout_missing(),
        ))),
    }
}

/// Future returned by [`Fiber::settle`].
pub struct SettleFuture {
    fiber: Fiber,
}

impl Future for SettleFuture {
    type Output = FiberSnapshot;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<FiberSnapshot> {
        self.fiber.inner.root.scheduler.poll_pending(cx);
        if !self.fiber.has_inertia() {
            return Poll::Ready(self.fiber.snapshot());
        }
        {
            let mut data = write(&self.fiber.inner.data);
            if !data.has_inertia {
                return Poll::Ready(self.fiber.snapshot());
            }
            push_waker_dedup(&mut data.inertia_waiters, cx.waker());
        }
        self.fiber.inner.root.scheduler.register_waker(cx.waker());
        self.fiber.inner.root.scheduler.poll_pending(cx);
        if !self.fiber.has_inertia() {
            Poll::Ready(self.fiber.snapshot())
        } else {
            Poll::Pending
        }
    }
}

#[doc(hidden)]
pub struct WaitInertia {
    fiber: Fiber,
}

impl Future for WaitInertia {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        self.fiber.inner.root.scheduler.poll_pending(cx);
        if !self.fiber.has_inertia() {
            return Poll::Ready(());
        }
        {
            let mut data = write(&self.fiber.inner.data);
            if !data.has_inertia {
                return Poll::Ready(());
            }
            push_waker_dedup(&mut data.inertia_waiters, cx.waker());
        }
        self.fiber.inner.root.scheduler.register_waker(cx.waker());
        Poll::Pending
    }
}

/// Future returned by [`Fiber::update`].
pub struct UpdateFuture {
    rx: OneshotReceiver<Result<(), CoreError>>,
    root: Arc<RootState>,
}

impl Future for UpdateFuture {
    type Output = Result<(), CoreError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        self.root.scheduler.poll_pending(cx);
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Ready(Ok(res)) => Poll::Ready(res),
            Poll::Ready(Err(_)) => Poll::Ready(Err(CoreError::UpdateSuperseded(
                UpdateSupersededError::new(),
            ))),
            Poll::Pending => {
                self.root.scheduler.register_waker(cx.waker());
                Poll::Pending
            }
        }
    }
}

struct WaitConfigWaker {
    fiber: Fiber,
}

impl Future for WaitConfigWaker {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let mut data = write(&self.fiber.inner.data);
        let ready = data.pending_updates.last().map_or_else(
            || !matches!(data.validation, ValidationState::Pending { .. }),
            |last| !matches!(last.validation, ValidationState::Pending { .. }),
        );
        if ready {
            Poll::Ready(())
        } else {
            data.config_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

#[doc(hidden)]
pub struct WaitRelease {
    fiber: Fiber,
}

impl Future for WaitRelease {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        if !self.fiber.has_provision_dependents() {
            return Poll::Ready(());
        }
        push_waker_dedup(
            &mut write(&self.fiber.inner.data).release_waiters,
            cx.waker(),
        );
        if !self.fiber.has_provision_dependents() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[doc(hidden)]
pub struct WaitTasks {
    fiber: Fiber,
}

impl Future for WaitTasks {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let mut data = write(&self.fiber.inner.data);
        if data.active_tasks == 0 {
            Poll::Ready(())
        } else {
            push_waker_dedup(&mut data.task_waiters, cx.waker());
            Poll::Pending
        }
    }
}

/// Lifecycle state of a [`Fiber`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FiberState {
    Pending,
    Loading,
    Active,
    Failed,
    Disposed,
    Unloading,
    Updating,
}

impl FiberState {
    #[doc(hidden)]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    #[doc(hidden)]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Pending,
            1 => Self::Loading,
            2 => Self::Active,
            3 => Self::Failed,
            4 => Self::Disposed,
            5 => Self::Unloading,
            6 => Self::Updating,
            _ => Self::Disposed,
        }
    }
}

#[doc(hidden)]
pub struct AtomicFiberState(AtomicU8);

impl AtomicFiberState {
    #[doc(hidden)]
    pub fn new(state: FiberState) -> Self {
        Self(AtomicU8::new(state.to_u8()))
    }

    #[doc(hidden)]
    pub fn load(&self) -> FiberState {
        FiberState::from_u8(self.0.load(Ordering::Acquire))
    }

    #[doc(hidden)]
    pub fn store(&self, state: FiberState) {
        self.0.store(state.to_u8(), Ordering::Release);
    }
}

/// Snapshot of a fiber's lifecycle state and associated diagnostic data.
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

#[derive(Clone)]
enum ValidationState {
    Pending { raw: AnyArc, generation: u64 },
    Fulfilled { raw: AnyArc, value: AnyArc },
    Rejected { raw: AnyArc, reason: CoreError },
}

impl ValidationState {
    fn raw(&self) -> AnyArc {
        match self {
            Self::Pending { raw, .. }
            | Self::Fulfilled { raw, .. }
            | Self::Rejected { raw, .. } => Arc::clone(raw),
        }
    }
}

struct PendingUpdate {
    id: u64,
    validation: ValidationState,
    tx: Option<OneshotSender<Result<(), CoreError>>>,
}

struct PendingUpdateList {
    list: IntrusiveList<PendingUpdate>,
    by_id: FastHashMap<u64, (usize, u64)>,
}

impl PendingUpdateList {
    fn new() -> Self {
        Self {
            list: IntrusiveList::new(),
            by_id: FastHashMap::default(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    fn push(&mut self, item: PendingUpdate) {
        let id = item.id;
        let handle = self.list.insert_back(item);
        self.by_id.insert(id, handle);
    }

    #[inline]
    fn last(&self) -> Option<&PendingUpdate> {
        self.list.last()
    }

    fn pop(&mut self) -> Option<PendingUpdate> {
        let item = self.list.pop_back()?;
        self.by_id.remove(&item.id);
        Some(item)
    }

    #[inline]
    fn get_mut(&mut self, id: u64) -> Option<&mut PendingUpdate> {
        let &(idx, generation) = self.by_id.get(&id)?;
        self.list.get_mut(idx, generation)
    }

    fn remove_by_id(&mut self, id: u64) -> Option<PendingUpdate> {
        let (idx, generation) = self.by_id.remove(&id)?;
        self.list.remove(idx, generation)
    }

    fn drain_ordered(&mut self) -> Vec<PendingUpdate> {
        self.by_id.clear();
        self.list.drain_front()
    }

    fn for_each_mut(&mut self, f: impl FnMut(&mut PendingUpdate)) {
        self.list.for_each_mut(f);
    }
}

struct FiberData {
    disposed: bool,
    state: FiberState,
    has_inertia: bool,
    inertia_waiters: Vec<Waker>,
    failure: Option<CoreError>,
    epoch: u64,
    generation: u64,
    runtime: Option<Arc<ComponentRuntime>>,
    validation: ValidationState,
    validation_gen: u64,
    pending_updates: PendingUpdateList,
    config_waker: Option<Waker>,
    inject: Inject,
    staged: FastHashMap<String, Arc<ServiceImpl>>,
    committed: Option<Arc<FastHashMap<String, Arc<ServiceImpl>>>>,
    provisions: FastHashMap<String, FastHashMap<RealmId, BTreeMap<u64, Arc<ServiceImpl>>>>,
    release_waiters: Vec<Waker>,
    disposables: BTreeMap<u64, Arc<EffectEntry>>,
    signal: Option<AbortSignal>,
    active_tasks: usize,
    task_waiters: Vec<Waker>,
    ctx: Option<Context>,
    root_ctx: Option<Context>,
    parent_disposer: Option<Disposable>,
}

impl FiberData {
    fn new(
        state: FiberState,
        generation: u64,
        runtime: Option<Arc<ComponentRuntime>>,
        validation: ValidationState,
        validation_gen: u64,
        committed: Option<Arc<FastHashMap<String, Arc<ServiceImpl>>>>,
        root_ctx: Option<Context>,
    ) -> Self {
        Self {
            disposed: false,
            state,
            has_inertia: false,
            inertia_waiters: Vec::new(),
            failure: None,
            epoch: 0,
            generation,
            runtime,
            validation,
            validation_gen,
            pending_updates: PendingUpdateList::new(),
            config_waker: None,
            inject: Inject::empty(),
            staged: FastHashMap::default(),
            committed,
            provisions: FastHashMap::default(),
            release_waiters: Vec::new(),
            disposables: BTreeMap::new(),
            signal: None,
            active_tasks: 0,
            task_waiters: Vec::new(),
            ctx: None,
            root_ctx,
            parent_disposer: None,
        }
    }

    fn missing_required_inject(&self) -> Vec<String> {
        let mut missing: Vec<String> = self
            .inject
            .entries
            .iter()
            .filter(|(name, entry)| entry.required && !self.staged.contains_key(*name))
            .map(|(name, _)| name.clone())
            .collect();
        missing.sort();
        missing
    }

    fn compute_update_wake(&mut self) -> (Option<Waker>, bool) {
        if let Some(last) = self.pending_updates.last() {
            if matches!(last.validation, ValidationState::Pending { .. }) {
                (None, false)
            } else if let Some(w) = self.config_waker.take() {
                (Some(w), false)
            } else {
                (None, true)
            }
        } else if !matches!(self.validation, ValidationState::Pending { .. }) {
            (self.config_waker.take(), false)
        } else {
            (None, false)
        }
    }

    fn all_provisions(&self) -> Vec<Arc<ServiceImpl>> {
        self.provisions
            .values()
            .flat_map(|r| r.values())
            .flat_map(|m| m.values().cloned())
            .collect()
    }
}

struct CachedFiberName {
    epoch: u64,
    name: Arc<str>,
}

pub(crate) struct FiberInner {
    id: u64,
    root: Arc<RootState>,
    events: Arc<EventEmitterInner>,
    options: FiberOptions,
    use_root_deadlines: bool,
    base_scope: OnceLock<BaseContextScope>,
    parent: OnceLock<Context>,
    isolated_from_parent: FastHashMap<String, RealmId>,
    state_cell: Arc<AtomicFiberState>,
    generation: AtomicU64,
    disposed: AtomicBool,
    name_cache: RwLock<CachedFiberName>,
    local_admission: RwLock<LocalAdmission>,
    admission_cache: RwLock<AdmissionCache>,
    self_epoch: AtomicU64,
    child_count: AtomicUsize,
    child_registered: AtomicBool,
    data: RwLock<FiberData>,
    local_admission_rebuilds: AtomicUsize,
    local_admission_reads: AtomicUsize,
    name_cache_misses: AtomicUsize,
}

impl FiberInner {
    #[inline]
    pub(crate) fn remove_disposable(&self, id: u64) {
        write(&self.data).disposables.remove(&id);
    }
}

impl Drop for FiberInner {
    fn drop(&mut self) {
        if self.child_registered.swap(false, Ordering::AcqRel)
            && let Some(parent_ctx) = self.parent.get()
        {
            parent_ctx
                .fiber()
                .inner
                .child_count
                .fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Component instantiation managing its 7-state lifecycle, dependencies, effects,
/// configuration updates, abort signal, and active tasks.
#[derive(Clone)]
pub struct Fiber {
    inner: Arc<FiberInner>,
}

static NEXT_UPDATE_ID: AtomicU64 = AtomicU64::new(1);

macro_rules! fiber_hidden_data_len {
    ($($name:ident => $field:ident),+ $(,)?) => {
        $(
            #[doc(hidden)]
            pub fn $name(&self) -> usize {
                read(&self.inner.data).$field.len()
            }
        )+
    };
}

macro_rules! fiber_hidden_atomic_load {
    ($($name:ident => $field:ident : $ty:ty, $ord:ident),+ $(,)?) => {
        $(
            #[doc(hidden)]
            pub fn $name(&self) -> $ty {
                self.inner.$field.load(Ordering::$ord)
            }
        )+
    };
}

impl Fiber {
    // ---- Effects ----

    #[track_caller]
    pub fn effect<F>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError>
    where
        F: FnOnce() -> Result<EffectOutput, CoreError>,
    {
        self.assert_running()?;
        self.run_effect_setup(setup, label.map(str::to_owned))
    }

    #[track_caller]
    pub fn effect_in_context<F>(
        &self,
        ctx: &Context,
        setup: F,
        label: Option<&str>,
    ) -> Result<Disposable, CoreError>
    where
        F: FnOnce() -> Result<EffectOutput, CoreError>,
    {
        self.effect_in_context_owned(ctx, setup, label.map(str::to_owned))
    }

    #[track_caller]
    pub(crate) fn effect_in_context_owned<F>(
        &self,
        ctx: &Context,
        setup: F,
        label: Option<String>,
    ) -> Result<Disposable, CoreError>
    where
        F: FnOnce() -> Result<EffectOutput, CoreError>,
    {
        self.assert_running_generation(ctx.generation())?;
        self.run_effect_setup(setup, label)
    }

    #[track_caller]
    fn run_effect_setup<F>(&self, setup: F, label: Option<String>) -> Result<Disposable, CoreError>
    where
        F: FnOnce() -> Result<EffectOutput, CoreError>,
    {
        let output = match std::panic::catch_unwind(AssertUnwindSafe(setup)) {
            Ok(res) => res?,
            Err(payload) => return Err(CoreError::from_panic(payload, "effect setup")),
        };
        Ok(self.register_effect_output(output, label))
    }

    #[track_caller]
    fn register_effect_output(&self, output: EffectOutput, label: Option<String>) -> Disposable {
        let (place, registered_at) = (Place::caller(), Timestamp::now());
        let (disposer, children, child_ids, has_async_subtree) = match output {
            EffectOutput::None => (None, Vec::new(), Vec::new(), false),
            EffectOutput::Disposer(d) => {
                let is_async = matches!(d, DisposerFn::Async(_));
                (Some(d), Vec::new(), Vec::new(), is_async)
            }
            EffectOutput::Children(list) => {
                let (mut entries, mut ids, mut has_async) = (
                    Vec::with_capacity(list.len()),
                    Vec::with_capacity(list.len()),
                    false,
                );
                for d in list {
                    let entry = d.into_entry();
                    has_async |= entry.has_async_subtree();
                    ids.push(entry.id());
                    entries.push(entry);
                }
                (None, entries, ids, has_async)
            }
        };
        let entry = EffectEntry::new(
            label,
            place,
            registered_at,
            has_async_subtree,
            children,
            disposer,
            Some(Arc::downgrade(&self.inner)),
        );
        let id = entry.id();
        {
            let mut data = write(&self.inner.data);
            for cid in child_ids {
                data.disposables.remove(&cid);
            }
            data.disposables.insert(id, Arc::clone(&entry));
        }
        Disposable::from_parts(entry, Arc::clone(&self.inner.root))
    }

    pub fn leak(&self, disposable: &Disposable) {
        write(&self.inner.data).disposables.remove(&disposable.id());
        disposable.entry().detach_owner();
    }

    pub fn get_effects(&self) -> Vec<EffectMetadata> {
        let entries: Vec<Arc<EffectEntry>> = read(&self.inner.data)
            .disposables
            .values()
            .cloned()
            .collect();
        entries.iter().map(|e| e.metadata()).collect()
    }

    // ---- Admission Overlay & Provisions ----

    #[inline]
    fn admission_entry_eq(a: Option<&AdmissionEntry>, b: Option<&AdmissionEntry>) -> bool {
        match (a, b) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.fiber.as_ref().map(Fiber::id) == b.fiber.as_ref().map(Fiber::id)
                    && a.impl_.as_ref().map(|i| i.id) == b.impl_.as_ref().map(|i| i.id)
                    && a.optional_absent == b.optional_absent
            }
            _ => false,
        }
    }

    #[inline]
    fn service_epoch_counter(&self, name: &str) -> Arc<AtomicU64> {
        let realm = self.base_scope().realm_of_or_init(&self.inner.root, name);
        self.inner.root.service_epoch_counter(name, realm)
    }

    #[inline]
    fn invalidate_service_epoch(&self, name: &str, realm: RealmId, matches_own_realm: bool) {
        self.inner.self_epoch.fetch_add(1, Ordering::Release);
        if !matches_own_realm || self.inner.child_count.load(Ordering::Acquire) > 0 {
            self.inner.root.bump_service_epoch(name, realm);
        }
    }

    #[inline]
    fn register_child(&self, child: &Fiber) {
        self.inner.child_count.fetch_add(1, Ordering::AcqRel);
        child.inner.child_registered.store(true, Ordering::Release);
    }

    #[inline]
    fn unregister_from_parent(&self) {
        if self.inner.child_registered.swap(false, Ordering::AcqRel)
            && let Some(parent_fiber) = self.parent_fiber()
        {
            parent_fiber
                .inner
                .child_count
                .fetch_sub(1, Ordering::AcqRel);
        }
    }

    #[inline]
    fn read_cached_named(&self, name: &str) -> Option<Option<AdmissionEntry>> {
        let cache = read(&self.inner.admission_cache);
        let cached = cache.named.get(name)?;
        (cached.realm_counter.load(Ordering::Acquire) == cached.realm_epoch
            && self.inner.self_epoch.load(Ordering::Acquire) == cached.self_epoch)
            .then(|| cached.entry.clone())
    }

    #[inline]
    fn try_cache_named(
        &self,
        name: &str,
        realm_counter: Arc<AtomicU64>,
        realm_epoch: u64,
        self_epoch: u64,
        entry: Option<AdmissionEntry>,
    ) {
        if realm_counter.load(Ordering::Acquire) == realm_epoch
            && self.inner.self_epoch.load(Ordering::Acquire) == self_epoch
        {
            let mut cache = write(&self.inner.admission_cache);
            if realm_counter.load(Ordering::Acquire) == realm_epoch
                && self.inner.self_epoch.load(Ordering::Acquire) == self_epoch
            {
                cache.named.insert(
                    name.to_owned(),
                    NamedCacheEntry {
                        realm_counter,
                        realm_epoch,
                        self_epoch,
                        entry,
                    },
                );
            }
        }
    }

    fn resolve_admission_named(&self, name: &str) -> Option<AdmissionEntry> {
        let mut visited: Vec<(&Fiber, Arc<AtomicU64>, u64, u64)> = Vec::new();
        let (mut cursor, mut is_self) = (self, true);

        let resolved = loop {
            let ancestor_epoch = if !is_self {
                if let Some(hit) = cursor.read_cached_named(name) {
                    break hit;
                }
                let rc = cursor.service_epoch_counter(name);
                let re = rc.load(Ordering::Acquire);
                let se = cursor.inner.self_epoch.load(Ordering::Acquire);
                Some((rc, re, se))
            } else {
                None
            };

            let (local_hit, needs_inject_fallback) = {
                cursor
                    .inner
                    .local_admission_reads
                    .fetch_add(1, Ordering::Relaxed);
                let local = read(&cursor.inner.local_admission);
                if let Some(e) = local
                    .own_provisions
                    .get(name)
                    .or_else(|| local.own_inject.get(name))
                {
                    (Some(e.clone()), false)
                } else {
                    (None, !local.initialized)
                }
            };

            if let Some(entry) = local_hit {
                if let Some((rc, re, se)) = ancestor_epoch {
                    visited.push((cursor, rc, re, se));
                }
                break Some(entry);
            }
            if needs_inject_fallback {
                let data = read(&cursor.inner.data);
                if !data.disposed && data.inject.contains(name) {
                    return Some(AdmissionEntry {
                        fiber: Some(cursor.clone()),
                        impl_: None,
                        optional_absent: false,
                    });
                }
            }
            if let Some(&realm) = cursor.inner.isolated_from_parent.get(name) {
                let entry = cursor.parent_fiber().and_then(|pf| {
                    pf.find_provision(name, Some(realm))
                        .map(|prov| AdmissionEntry {
                            fiber: None,
                            impl_: Some(prov),
                            optional_absent: false,
                        })
                });
                if let Some((rc, re, se)) = ancestor_epoch {
                    visited.push((cursor, rc, re, se));
                }
                break entry;
            }
            if let Some((rc, re, se)) = ancestor_epoch {
                visited.push((cursor, rc, re, se));
            }
            let Some(parent_fiber) = cursor.parent_fiber() else {
                break None;
            };
            cursor = parent_fiber;
            is_self = false;
        };

        for (ancestor, rc, re, se) in visited {
            ancestor.try_cache_named(name, rc, re, se, resolved.clone());
        }
        resolved
    }

    #[inline]
    pub(crate) fn lookup_admission_entry_named(&self, name: &str) -> Option<AdmissionEntry> {
        if let Some(hit) = self.read_cached_named(name) {
            return hit;
        }
        let rc = self.service_epoch_counter(name);
        let re = rc.load(Ordering::Acquire);
        let se = self.inner.self_epoch.load(Ordering::Acquire);
        let resolved = self.resolve_admission_named(name);
        self.try_cache_named(name, rc, re, se, resolved.clone());
        resolved
    }

    #[inline]
    pub(crate) fn lookup_admission_typed_value<S: Service>(
        &self,
        def_site: &Context,
    ) -> Option<TypedAdmissionHit> {
        let type_id = TypeId::of::<S>();
        let mut stale_value: Option<(Option<RealmId>, Arc<ServiceImpl>)> = None;
        {
            let cache = read(&self.inner.admission_cache);
            if let Some(cached) = cache.typed.get(&type_id)
                && cached.realm_counter.load(Ordering::Acquire) == cached.realm_epoch
                && self.inner.self_epoch.load(Ordering::Acquire) == cached.self_epoch
            {
                let entry = cached.entry.as_ref()?;
                match &entry.impl_ {
                    None => {
                        return Some(TypedAdmissionHit {
                            realm: cached.realm,
                            impl_: None,
                            value: None,
                            optional_absent: entry.optional_absent,
                        });
                    }
                    Some(impl_) => {
                        if let Some((v_epoch, val)) = &cached.cached_value
                            && impl_.value_epoch() == *v_epoch
                        {
                            return Some(TypedAdmissionHit {
                                realm: cached.realm,
                                impl_: Some(Arc::clone(impl_)),
                                value: Some(Arc::clone(val)),
                                optional_absent: false,
                            });
                        }
                        stale_value = Some((cached.realm, Arc::clone(impl_)));
                    }
                }
            }
        }
        if let Some((realm, impl_)) = stale_value {
            let (fresh_val, fresh_epoch) = impl_.value_with_epoch();
            {
                let mut cache = write(&self.inner.admission_cache);
                if let Some(cached) = cache.typed.get_mut(&type_id)
                    && cached
                        .entry
                        .as_ref()
                        .and_then(|e| e.impl_.as_ref())
                        .is_some_and(|cur| cur.id == impl_.id)
                {
                    cached.cached_value = Some((fresh_epoch, Arc::clone(&fresh_val)));
                }
            }
            return Some(TypedAdmissionHit {
                realm,
                impl_: Some(impl_),
                value: Some(fresh_val),
                optional_absent: false,
            });
        }

        let rc = self.service_epoch_counter(S::NAME);
        let re = rc.load(Ordering::Acquire);
        let se = self.inner.self_epoch.load(Ordering::Acquire);
        let realm = def_site.realm_of_typed::<S>();
        let resolved = self.resolve_admission_named(S::NAME);
        let cached_value = resolved
            .as_ref()
            .and_then(|e| e.impl_.as_ref())
            .map(|impl_| {
                let (val, v_epoch) = impl_.value_with_epoch();
                (v_epoch, val)
            });
        let hit = resolved.as_ref().map(|entry| TypedAdmissionHit {
            realm,
            impl_: entry.impl_.clone(),
            value: cached_value.as_ref().map(|(_, v)| Arc::clone(v)),
            optional_absent: entry.optional_absent,
        });
        if rc.load(Ordering::Acquire) == re && self.inner.self_epoch.load(Ordering::Acquire) == se {
            let mut cache = write(&self.inner.admission_cache);
            if rc.load(Ordering::Acquire) == re
                && self.inner.self_epoch.load(Ordering::Acquire) == se
            {
                cache.typed.insert(
                    type_id,
                    TypedCacheEntry {
                        realm_counter: rc,
                        realm_epoch: re,
                        self_epoch: se,
                        realm,
                        entry: resolved,
                        cached_value,
                    },
                );
            }
        }
        hit
    }

    fn compute_isolated_from_parent(parent_ctx: &Context) -> FastHashMap<String, RealmId> {
        let child_isolate = &parent_ctx.inner.isolate_named;
        let parent_base = parent_ctx.fiber().base_scope();
        if Arc::ptr_eq(child_isolate, parent_base.isolate_named()) {
            return FastHashMap::default();
        }
        child_isolate
            .iter()
            .filter(|(name, fe)| {
                parent_base.isolate_named().get(*name).map(|e| e.version) != Some(fe.version)
            })
            .map(|(name, fe)| (name.clone(), fe.realm))
            .collect()
    }

    fn ensure_local_admission_initialized(&self) {
        if !read(&self.inner.local_admission).initialized {
            self.rebuild_local_admission();
        }
    }

    fn rebuild_local_admission(&self) {
        self.inner
            .local_admission_rebuilds
            .fetch_add(1, Ordering::Relaxed);
        let base_scope = self.base_scope();
        let (committed, inject_entries, own_provisions_raw) = {
            let data = read(&self.inner.data);
            let committed = data.committed.as_ref().map(Arc::clone);
            let inject_entries: Vec<(String, bool)> = data
                .inject
                .entries
                .iter()
                .map(|(n, e)| (n.clone(), e.required))
                .collect();
            let own_provisions_raw: Vec<(String, RealmId, Arc<ServiceImpl>)> = data
                .provisions
                .iter()
                .flat_map(|(name, rm)| {
                    rm.iter().filter_map(move |(&realm, m)| {
                        m.last_key_value()
                            .map(|(_, i)| (name.clone(), realm, Arc::clone(i)))
                    })
                })
                .collect();
            (committed, inject_entries, own_provisions_raw)
        };

        let mut own_inject = FastHashMap::default();
        if let Some(committed_map) = committed {
            own_inject.reserve(committed_map.len().max(inject_entries.len()));
            for (name, impl_) in committed_map.iter() {
                own_inject.insert(
                    name.clone(),
                    AdmissionEntry {
                        fiber: Some(self.clone()),
                        impl_: Some(Arc::clone(impl_)),
                        optional_absent: false,
                    },
                );
            }
            for (name, required) in inject_entries {
                own_inject.entry(name).or_insert_with(|| AdmissionEntry {
                    fiber: Some(self.clone()),
                    impl_: None,
                    optional_absent: !required,
                });
            }
        } else {
            own_inject.reserve(inject_entries.len());
            for (name, _) in inject_entries {
                own_inject.insert(
                    name,
                    AdmissionEntry {
                        fiber: Some(self.clone()),
                        impl_: None,
                        optional_absent: false,
                    },
                );
            }
        }

        let mut own_provisions = FastHashMap::default();
        for (name, realm, impl_) in own_provisions_raw {
            if base_scope.realm_of(&self.inner.root, &name) == Some(realm) {
                own_provisions.insert(
                    name,
                    AdmissionEntry {
                        fiber: None,
                        impl_: Some(impl_),
                        optional_absent: false,
                    },
                );
            }
        }

        let changed: Vec<String> = {
            let mut local = write(&self.inner.local_admission);
            let mut changed = Vec::new();
            for (name, old_e) in &local.own_provisions {
                if !Self::admission_entry_eq(
                    Some(old_e),
                    own_provisions.get(name).or_else(|| own_inject.get(name)),
                ) {
                    changed.push(name.clone());
                }
            }
            for (name, old_e) in &local.own_inject {
                if !local.own_provisions.contains_key(name)
                    && !Self::admission_entry_eq(
                        Some(old_e),
                        own_provisions.get(name).or_else(|| own_inject.get(name)),
                    )
                {
                    changed.push(name.clone());
                }
            }
            for name in own_provisions.keys().chain(own_inject.keys()) {
                if !local.own_provisions.contains_key(name)
                    && !local.own_inject.contains_key(name)
                    && !changed.contains(name)
                {
                    changed.push(name.clone());
                }
            }
            local.initialized = true;
            local.own_provisions = own_provisions;
            local.own_inject = own_inject;
            changed
        };
        if !changed.is_empty() {
            self.inner.self_epoch.fetch_add(1, Ordering::Release);
            if self.inner.child_count.load(Ordering::Acquire) > 0 {
                for name in &changed {
                    let realm = base_scope.realm_of_or_init(&self.inner.root, name);
                    self.inner.root.bump_service_epoch(name, realm);
                }
            }
        }
    }

    #[doc(hidden)]
    pub fn add_provision(&self, impl_: Arc<ServiceImpl>) {
        let (realm, name) = (impl_.isolate, impl_.name.clone());
        let latest = {
            let mut data = write(&self.inner.data);
            let map = data
                .provisions
                .entry(name.clone())
                .or_default()
                .entry(realm)
                .or_default();
            map.insert(impl_.id, Arc::clone(&impl_));
            map.last_key_value()
                .map(|(_, v)| Arc::clone(v))
                .unwrap_or(impl_)
        };
        let matches_own_realm = self.base_scope().realm_of(&self.inner.root, &name) == Some(realm);
        if matches_own_realm {
            write(&self.inner.local_admission).own_provisions.insert(
                name.clone(),
                AdmissionEntry {
                    fiber: None,
                    impl_: Some(latest),
                    optional_absent: false,
                },
            );
        }
        self.invalidate_service_epoch(&name, realm, matches_own_realm);
        self.inner
            .root
            .components
            .add_fiber_live_provision(self.id(), realm, name);
    }

    #[doc(hidden)]
    pub fn remove_provision(&self, impl_id: u64, name: &str, isolate: RealmId) {
        let (changed, remaining) = {
            let mut data = write(&self.inner.data);
            let (mut prev_last_id, mut next_last) = (None, None);
            if let Some(rm) = data.provisions.get_mut(name) {
                if let Some(m) = rm.get_mut(&isolate) {
                    prev_last_id = m.last_key_value().map(|(&id, _)| id);
                    m.remove(&impl_id);
                    next_last = m.last_key_value().map(|(_, i)| Arc::clone(i));
                    if m.is_empty() {
                        rm.remove(&isolate);
                    }
                }
                if rm.is_empty() {
                    data.provisions.remove(name);
                }
            }
            (prev_last_id != next_last.as_ref().map(|i| i.id), next_last)
        };
        if changed {
            let matches_own_realm =
                self.base_scope().realm_of(&self.inner.root, name) == Some(isolate);
            if matches_own_realm {
                let mut local = write(&self.inner.local_admission);
                if let Some(impl_) = remaining {
                    local.own_provisions.insert(
                        name.to_owned(),
                        AdmissionEntry {
                            fiber: None,
                            impl_: Some(impl_),
                            optional_absent: false,
                        },
                    );
                } else {
                    local.own_provisions.remove(name);
                }
            }
            self.invalidate_service_epoch(name, isolate, matches_own_realm);
        }
        self.inner
            .root
            .components
            .remove_fiber_live_provision(self.id(), isolate, name);
    }

    #[doc(hidden)]
    pub fn find_provision(&self, name: &str, key: Option<RealmId>) -> Option<Arc<ServiceImpl>> {
        let key = key?;
        read(&self.inner.data)
            .provisions
            .get(name)?
            .get(&key)?
            .last_key_value()
            .map(|(_, impl_)| Arc::clone(impl_))
    }

    pub(crate) fn live_provisions(&self) -> Vec<(String, RealmId)> {
        let data = read(&self.inner.data);
        data.provisions
            .iter()
            .flat_map(|(name, rm)| {
                rm.iter()
                    .filter(|(_, m)| !m.is_empty())
                    .map(move |(&realm, _)| (name.clone(), realm))
            })
            .collect()
    }

    pub(crate) fn registered_services_snapshot(&self) -> Vec<(String, RealmId)> {
        let mut out: Vec<(String, RealmId)> = read(&self.inner.root.services.store)
            .values()
            .map(|i| (i.name.clone(), i.isolate))
            .collect();
        if let Some(overrides) = &self.inner.root.services.test_overrides {
            out.extend(overrides.snapshot_keys());
        }
        out
    }

    pub(crate) fn pending_missing(&self) -> Option<Vec<String>> {
        let data = read(&self.inner.data);
        (data.state == FiberState::Pending).then(|| data.missing_required_inject())
    }

    pub(crate) fn collect_timeout_missing(&self) -> Option<Vec<String>> {
        if let Some(diag) =
            crate::diagnostics::collect_pending_diagnostic(&self.inner.root.components, self)
            && !diag.missing.is_empty()
        {
            return Some(diag.missing);
        }
        let missing = read(&self.inner.data).missing_required_inject();
        (!missing.is_empty()).then_some(missing)
    }

    #[doc(hidden)]
    pub fn has_provision_dependents(&self) -> bool {
        let provisions = read(&self.inner.data).all_provisions();
        provisions.iter().any(|p| p.has_dependents())
    }

    pub(crate) fn wake_release_waiters(&self) {
        let waiters = std::mem::take(&mut write(&self.inner.data).release_waiters);
        for w in waiters {
            w.wake();
        }
    }

    pub(crate) fn notify<F: Fn(&Context, &str) -> bool>(&self, names: &[&str], filter: &F) {
        let (disposed, inject, ctx) = {
            let data = read(&self.inner.data);
            (data.disposed, data.inject.clone(), data.ctx.clone())
        };
        if disposed {
            return;
        }
        let Some(ctx) = ctx else { return };
        let mut changed = false;
        for &name in names {
            if inject.contains(name) && filter(&ctx, name) && self.stage(name) {
                changed = true;
            }
        }
        if changed {
            self.advance(None);
        }
    }

    fn init_inject_internal(&self, inject: Inject) {
        let names = inject.names();
        {
            let mut data = write(&self.inner.data);
            data.inject = inject;
            data.staged.clear();
        }
        for name in names {
            self.inner.root.services.track(self, &name);
            self.stage(&name);
        }
    }

    fn set_inject_internal(&self, inject: Inject) {
        let prev_names = {
            let mut data = write(&self.inner.data);
            let prev = data.inject.names();
            data.inject = inject.clone();
            data.staged.clear();
            prev
        };
        for name in &prev_names {
            if !inject.contains(name) {
                self.inner.root.services.untrack(self.id(), name);
            }
        }
        for name in inject.names() {
            if !prev_names.contains(&name) {
                self.inner.root.services.track(self, &name);
            }
            self.stage(&name);
        }
        if !self.is_root() {
            self.inner
                .root
                .components
                .update_fiber_injects(self, &inject);
        }
        self.rebuild_local_admission();
    }

    fn stage(&self, name: &str) -> bool {
        let resolved = self.resolve_impl(name);
        let mut data = write(&self.inner.data);
        if data.staged.get(name).map(|i| i.id) == resolved.as_ref().map(|i| i.id) {
            return false;
        }
        if let Some(impl_) = resolved {
            data.staged.insert(name.to_owned(), impl_);
        } else {
            data.staged.remove(name);
        }
        true
    }

    fn resolve_impl(&self, name: &str) -> Option<Arc<ServiceImpl>> {
        let ctx = self.ctx();
        let impl_ = self.inner.root.services.get_impl(&ctx, name, true)?;
        if impl_.check.as_ref().is_some_and(|c| !c(&ctx)) {
            return None;
        }
        Some(impl_)
    }

    fn try_commit(&self) -> bool {
        let (next_opt, prev_opt) = {
            let mut data = write(&self.inner.data);
            for (name, entry) in &data.inject.entries {
                let staged_id = data.staged.get(name).map(|i| i.id);
                if (entry.required && staged_id.is_none())
                    || data
                        .committed
                        .as_ref()
                        .is_some_and(|c| c.get(name).map(|i| i.id) != staged_id)
                {
                    return false;
                }
            }
            if data
                .committed
                .as_ref()
                .is_some_and(|c| c.len() == data.staged.len())
            {
                return true;
            }
            let next = Arc::new(data.staged.clone());
            let prev = data.committed.replace(Arc::clone(&next));
            (Some(next), prev)
        };
        self.apply_commit_diff(prev_opt, next_opt);
        self.rebuild_local_admission();
        true
    }

    fn clear_commit(&self) {
        let prev = write(&self.inner.data).committed.take();
        self.apply_commit_diff(prev, None);
        self.rebuild_local_admission();
    }

    fn apply_commit_diff(
        &self,
        prev: Option<Arc<FastHashMap<String, Arc<ServiceImpl>>>>,
        next: Option<Arc<FastHashMap<String, Arc<ServiceImpl>>>>,
    ) {
        if let Some(prev_map) = &prev {
            for (name, impl_) in prev_map.iter() {
                if !next
                    .as_ref()
                    .and_then(|n| n.get(name))
                    .is_some_and(|n| n.id == impl_.id)
                {
                    impl_.remove_dependent(self.id());
                }
            }
            return;
        }
        if let Some(next_map) = &next {
            for impl_ in next_map.values() {
                if impl_.ctx.fiber().id() != self.id() {
                    impl_.add_dependent(self.clone());
                }
            }
        }
    }

    // ---- State Machine Core ----

    fn bump(&self) {
        let (old_epoch, waker) = {
            let mut data = write(&self.inner.data);
            let old = data.epoch;
            data.epoch += 1;
            (old, data.config_waker.take())
        };
        if let Some(w) = waker {
            w.wake();
        }
        self.advance(Some(old_epoch));
    }

    fn advance(&self, epoch_override: Option<u64>) {
        let (has_inertia, has_committed, epoch) = {
            let data = read(&self.inner.data);
            (
                data.has_inertia,
                data.committed.is_some(),
                epoch_override.unwrap_or(data.epoch),
            )
        };
        if has_inertia {
            return;
        }
        if has_committed {
            self.advance_active(epoch);
        } else {
            self.advance_inactive();
        }
    }

    fn advance_active(&self, epoch: u64) {
        let needs_unload = {
            let data = read(&self.inner.data);
            data.epoch != epoch || data.failure.is_some()
        };
        if needs_unload || !self.try_commit() {
            self.transition_state(Some(FiberState::Unloading), true);
            let fiber = self.clone();
            self.inner
                .root
                .scheduler
                .spawn(Box::pin(async move { fiber.run_unload().await }));
        } else if self.accept_update() {
            self.update_active();
        } else {
            self.transition_state(None, false);
        }
    }

    fn advance_inactive(&self) {
        let can_load = {
            let data = read(&self.inner.data);
            !data.disposed && data.failure.is_none()
        };
        if can_load && self.try_commit() {
            self.advance_generation();
            self.transition_state(Some(FiberState::Loading), true);
            let fiber = self.clone();
            self.inner
                .root
                .scheduler
                .spawn(Box::pin(async move { fiber.run_load().await }));
        } else if self.accept_update() {
            write(&self.inner.data).failure = None;
            self.advance_inactive();
        } else {
            self.transition_state(None, false);
        }
    }

    fn transition_state(&self, explicit_state: Option<FiberState>, has_inertia: bool) {
        let (old_state, new_state, was_ready, is_ready, waiters, provisions) = {
            let mut data = write(&self.inner.data);
            let old_state = data.state;
            let was_ready = matches!(old_state, FiberState::Active | FiberState::Updating);
            data.has_inertia = has_inertia;
            let new_state = explicit_state.unwrap_or_else(|| {
                if data.disposed {
                    FiberState::Disposed
                } else if data.failure.is_some() {
                    FiberState::Failed
                } else if data.committed.is_some() {
                    FiberState::Active
                } else {
                    FiberState::Pending
                }
            });
            data.state = new_state;
            self.inner.state_cell.store(new_state);
            let is_ready = matches!(new_state, FiberState::Active | FiberState::Updating);
            let waiters = if !has_inertia {
                std::mem::take(&mut data.inertia_waiters)
            } else {
                Vec::new()
            };
            let provisions = if was_ready != is_ready {
                data.all_provisions()
            } else {
                Vec::new()
            };
            (
                old_state, new_state, was_ready, is_ready, waiters, provisions,
            )
        };
        for w in waiters {
            w.wake();
        }
        if !has_inertia {
            self.inner.root.scheduler.wake_all();
        }
        if old_state == new_state {
            return;
        }
        self.emit_component_event::<StatusEvent>(&StatusChange {
            fiber: self.clone(),
            old_state,
        });
        if was_ready == is_ready {
            return;
        }
        for impl_ in provisions {
            let still_active = read(&self.inner.root.services.store)
                .get(&impl_.isolate)
                .is_some_and(|cur| cur.id == impl_.id);
            if still_active {
                let isolated = self.ctx().isolate_named(&impl_.name, Some(impl_.isolate));
                ServiceRegistry::new(isolated, Arc::clone(&self.inner.root.services))
                    .notify(&[impl_.name.as_str()]);
            }
        }
    }

    async fn run_load(&self) {
        let old_epoch = read(&self.inner.data).epoch;
        let result: Result<(), CoreError> = async {
            YieldNow::new().await;
            loop {
                if read(&self.inner.data).epoch != old_epoch {
                    break;
                }
                self.accept_update();
                let (has_pending, runtime_opt, validation) = {
                    let data = read(&self.inner.data);
                    (
                        !data.pending_updates.is_empty(),
                        data.runtime.clone(),
                        data.validation.clone(),
                    )
                };
                if !has_pending {
                    let Some(runtime) = runtime_opt else { break };
                    match validation {
                        ValidationState::Rejected { reason, .. } => return Err(reason),
                        ValidationState::Fulfilled { value, .. } => {
                            let ctx = self.ctx();
                            let exec_fut =
                                std::panic::catch_unwind(AssertUnwindSafe(|| {
                                    (runtime.spec.executor)(ctx, value)
                                }))
                                .map_err(|p| CoreError::from_panic(p, "plugin executor"))?;
                            let guarded = async move {
                                AssertUnwindSafe(exec_fut)
                                    .catch_unwind()
                                    .await
                                    .unwrap_or_else(|p| {
                                        Err(CoreError::from_panic(p, "plugin executor"))
                                    })
                            };
                            let output = run_with_timeout(
                                self,
                                guarded,
                                self.inner.options.apply_timeout,
                                self.inner.options.sleep.as_ref(),
                                self.inner.use_root_deadlines,
                                "apply",
                            )
                            .await?;
                            if !matches!(output, EffectOutput::None) {
                                self.register_effect_output(output, Some("apply".to_owned()));
                            }
                            let declared = runtime.provide();
                            if !declared.is_empty() {
                                let missing_declared: Vec<String> = {
                                    let data = read(&self.inner.data);
                                    declared
                                        .iter()
                                        .filter(|svc| {
                                            !data
                                                .provisions
                                                .get(svc.as_str())
                                                .is_some_and(|r| !r.is_empty())
                                        })
                                        .cloned()
                                        .collect()
                                };
                                if !missing_declared.is_empty() {
                                    return Err(CoreError::custom(format!(
                                        "component <{}> finished activation without providing declared services: {}",
                                        self.name_arc(),
                                        missing_declared.join(", ")
                                    )));
                                }
                            }
                            break;
                        }
                        ValidationState::Pending { .. } => {}
                    }
                }
                WaitConfigWaker {
                    fiber: self.clone(),
                }
                .await;
            }
            Ok(())
        }
        .await;

        if let Err(reason) = result {
            self.report_error(reason.clone());
            let mut data = write(&self.inner.data);
            if data.epoch == old_epoch {
                data.failure = Some(reason);
            }
        }
        self.advance_active(old_epoch);
    }

    async fn run_unload(&self) {
        track_active_shutdown(&self.inner.root, async {
            YieldNow::new().await;
            if let Some(sig) = write(&self.inner.data).signal.take() {
                sig.trigger();
            }
            let (dispose_timeout, sleep_owned, use_root_deadlines) = if self.is_root() {
                let cfg = read(&self.inner.root.timeouts);
                let sleep = (!cfg.using_default_sleep)
                    .then(|| cfg.sleep.clone())
                    .flatten();
                (cfg.dispose_timeout, sleep, cfg.using_default_sleep)
            } else {
                (
                    self.inner.options.dispose_timeout,
                    self.inner.options.sleep.clone(),
                    self.inner.use_root_deadlines,
                )
            };
            let fiber_u = self.clone();
            let unload_fut = async move {
                while fiber_u.has_provision_dependents() {
                    WaitRelease {
                        fiber: fiber_u.clone(),
                    }
                    .await;
                }
                WaitTasks {
                    fiber: fiber_u.clone(),
                }
                .await;
                let disposables: Vec<Arc<EffectEntry>> =
                    std::mem::take(&mut write(&fiber_u.inner.data).disposables)
                        .into_values()
                        .rev()
                        .collect();
                if !disposables.is_empty() {
                    join_all(disposables.into_iter().map(|entry| {
                        let f = fiber_u.clone();
                        async move {
                            if let Err(err) = entry.dispose_async().await {
                                f.report_error(err);
                            }
                        }
                    }))
                    .await;
                }
                Ok(())
            };
            if let Err(err) = run_with_timeout(
                self,
                unload_fut,
                dispose_timeout,
                sleep_owned.as_ref(),
                use_root_deadlines,
                "dispose",
            )
            .await
            {
                self.report_error(err.clone());
                let mut data = write(&self.inner.data);
                data.disposables.clear();
                if !data.disposed && data.failure.is_none() {
                    data.failure = Some(err);
                }
            }
            self.clear_commit();
            self.advance_inactive();
        })
        .await;
    }

    fn update_active(&self) {
        let (value, epoch) = {
            let data = read(&self.inner.data);
            let value = match &data.validation {
                ValidationState::Fulfilled { value, .. } => Arc::clone(value),
                _ => Arc::new(()),
            };
            (value, data.epoch)
        };
        self.transition_state(Some(FiberState::Updating), true);
        let fiber = self.clone();
        self.inner.root.scheduler.spawn(Box::pin(async move {
            let fiber_tail = fiber.clone();
            let res = fiber
                .events()
                .cascade_async::<FiberUpdateEvent, _>(Arc::new(value), move || {
                    Box::pin(async move {
                        if read(&fiber_tail.inner.data).epoch == epoch {
                            fiber_tail.bump();
                        }
                        Ok(())
                    })
                })
                .await;
            if let Err(reason) = res {
                fiber.report_error(reason.clone());
                let mut data = write(&fiber.inner.data);
                if data.epoch == epoch {
                    data.failure = Some(reason);
                }
            }
            fiber.advance_active(epoch);
        }));
    }

    fn accept_update(&self) -> bool {
        let (superseded, winning_tx, committed_raw) = {
            let mut data = write(&self.inner.data);
            if !matches!(
                data.pending_updates.last(),
                Some(PendingUpdate {
                    validation: ValidationState::Fulfilled { .. },
                    ..
                })
            ) {
                return false;
            }
            let mut winning = data.pending_updates.pop().unwrap();
            let superseded = data.pending_updates.drain_ordered();
            data.validation = winning.validation.clone();
            (superseded, winning.tx.take(), data.validation.raw())
        };
        for mut earlier in superseded {
            if let Some(tx) = earlier.tx.take() {
                let _ = tx.send(Err(CoreError::UpdateSuperseded(
                    UpdateSupersededError::new(),
                )));
            }
        }
        if let Some(cb) = &self.inner.options.commit
            && let Err(p) = std::panic::catch_unwind(AssertUnwindSafe(|| cb(self, &committed_raw)))
        {
            self.report_error(CoreError::from_panic(p, "fiber commit hook"));
        }
        if let Some(tx) = winning_tx {
            let _ = tx.send(Ok(()));
        }
        true
    }

    #[inline]
    fn needs_async_validation(&self) -> bool {
        self.inner.options.config.is_some()
            || self
                .runtime()
                .is_some_and(|rt| rt.spec.config_validator.is_some())
    }

    fn finish_config_validation(&self, generation: Option<u64>, result: Result<AnyArc, CoreError>) {
        let waker = {
            let mut data = write(&self.inner.data);
            if data.disposed {
                return;
            }
            let raw = match &data.validation {
                ValidationState::Pending { raw, generation: g }
                    if generation.is_none_or(|want| *g == want) =>
                {
                    Arc::clone(raw)
                }
                _ => return,
            };
            data.validation = match result {
                Ok(value) => ValidationState::Fulfilled { raw, value },
                Err(reason) => ValidationState::Rejected { raw, reason },
            };
            data.pending_updates
                .is_empty()
                .then(|| data.config_waker.take())
                .flatten()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn finish_update_validation(
        &self,
        update_id: u64,
        generation: u64,
        raw: AnyArc,
        result: Result<AnyArc, CoreError>,
    ) {
        let (rejected_tx, should_wake, should_advance) = {
            let mut data = write(&self.inner.data);
            if data.disposed {
                return;
            }
            let Some(entry) = data.pending_updates.get_mut(update_id) else {
                return;
            };
            if !matches!(entry.validation, ValidationState::Pending { generation: g, .. } if g == generation)
            {
                return;
            }
            let rejected_tx = match result {
                Ok(value) => {
                    entry.validation = ValidationState::Fulfilled { raw, value };
                    None
                }
                Err(reason) => data
                    .pending_updates
                    .remove_by_id(update_id)
                    .and_then(|mut removed| removed.tx.take().map(|tx| (tx, reason))),
            };
            let (should_wake, should_advance) = data.compute_update_wake();
            (rejected_tx, should_wake, should_advance)
        };
        if let Some((tx, reason)) = rejected_tx {
            let _ = tx.send(Err(reason));
        }
        if let Some(w) = should_wake {
            w.wake();
        }
        if should_advance {
            self.advance(None);
        }
    }

    fn validate_config(&self) {
        let (raw, generation) = {
            let data = read(&self.inner.data);
            match &data.validation {
                ValidationState::Pending { raw, generation } => (Arc::clone(raw), *generation),
                _ => return,
            }
        };
        if !self.needs_async_validation() {
            self.finish_config_validation(None, Ok(raw));
            return;
        }
        let fiber = self.clone();
        self.inner.root.scheduler.spawn(Box::pin(async move {
            let result = fiber.run_validation(raw).await;
            fiber.finish_config_validation(Some(generation), result);
        }));
    }

    fn validate_update(&self, update_id: u64, generation: u64, raw: AnyArc) {
        if !self.needs_async_validation() {
            self.finish_update_validation(update_id, generation, Arc::clone(&raw), Ok(raw));
            return;
        }
        let fiber = self.clone();
        self.inner.root.scheduler.spawn(Box::pin(async move {
            let result = fiber.run_validation(Arc::clone(&raw)).await;
            fiber.finish_update_validation(update_id, generation, raw, result);
        }));
    }

    async fn run_validation(&self, raw: AnyArc) -> Result<AnyArc, CoreError> {
        let Some(runtime) = self.runtime() else {
            return Ok(raw);
        };
        let validator = runtime.spec.config_validator.clone();
        let validate: ValidateFn = Arc::new(move |cfg| match &validator {
            Some(v) => v(cfg),
            None => Box::pin(async move { Ok(cfg) }),
        });
        let fut = std::panic::catch_unwind(AssertUnwindSafe(|| {
            if let Some(hook) = &self.inner.options.config {
                hook(self.clone(), raw, validate)
            } else {
                validate(raw)
            }
        }))
        .map_err(|p| CoreError::from_panic(p, "config validator"))?;
        AssertUnwindSafe(fut)
            .catch_unwind()
            .await
            .unwrap_or_else(|p| Err(CoreError::from_panic(p, "config validator")))
    }

    fn emit_component_event<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) {
        if let Err(err) = self.ctx().components().events().emit::<E>(payload) {
            self.report_error(CoreError::Aggregate(err));
        }
    }

    fn report_error(&self, error: CoreError) {
        self.ctx().components().report_error(self, error);
    }

    // ---- Hidden Test/Diagnostic Hooks ----

    #[doc(hidden)]
    pub fn wait_inertia(&self) -> WaitInertia {
        WaitInertia {
            fiber: self.clone(),
        }
    }

    #[doc(hidden)]
    pub fn wait_tasks(&self) -> WaitTasks {
        WaitTasks {
            fiber: self.clone(),
        }
    }

    #[doc(hidden)]
    pub fn wait_release(&self) -> WaitRelease {
        WaitRelease {
            fiber: self.clone(),
        }
    }

    #[doc(hidden)]
    pub fn parent_disposer(&self) -> Option<Disposable> {
        read(&self.inner.data).parent_disposer.clone()
    }

    fiber_hidden_data_len!(
        inertia_waiter_count => inertia_waiters,
        task_waiter_count => task_waiters,
        release_waiter_count => release_waiters,
        disposable_count => disposables,
    );

    #[doc(hidden)]
    pub fn active_task_count(&self) -> usize {
        read(&self.inner.data).active_tasks
    }

    #[doc(hidden)]
    pub fn with_data_write_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = write(&self.inner.data);
        f()
    }

    #[doc(hidden)]
    pub fn is_data_poisoned(&self) -> bool {
        self.inner.data.is_poisoned()
    }

    fiber_hidden_atomic_load!(
        local_admission_rebuilds => local_admission_rebuilds: usize, Relaxed,
        local_admission_reads => local_admission_reads: usize, Relaxed,
        name_cache_misses => name_cache_misses: usize, Relaxed,
        child_count => child_count: usize, Acquire,
        self_epoch => self_epoch: u64, Acquire,
    );

    #[doc(hidden)]
    pub fn has_cached_named_admission(&self, name: &str) -> bool {
        read(&self.inner.admission_cache).named.contains_key(name)
    }

    #[doc(hidden)]
    pub fn service_epoch(&self, name: &str) -> u64 {
        self.service_epoch_counter(name).load(Ordering::Acquire)
    }

    // ---- Construction & Disposal ----

    #[allow(clippy::too_many_arguments)]
    fn build_inner(
        id: u64,
        root: Arc<RootState>,
        options: FiberOptions,
        use_root_deadlines: bool,
        parent: OnceLock<Context>,
        isolated_from_parent: FastHashMap<String, RealmId>,
        state: FiberState,
        generation: u64,
        name_cache: CachedFiberName,
        local_admission: LocalAdmission,
        data: FiberData,
    ) -> Self {
        Self {
            inner: Arc::new(FiberInner {
                id,
                root,
                events: Arc::new(EventEmitterInner::new("ctx.fiber")),
                options,
                use_root_deadlines,
                base_scope: OnceLock::new(),
                parent,
                isolated_from_parent,
                state_cell: Arc::new(AtomicFiberState::new(state)),
                generation: AtomicU64::new(generation),
                disposed: AtomicBool::new(false),
                name_cache: RwLock::new(name_cache),
                local_admission: RwLock::new(local_admission),
                admission_cache: RwLock::new(AdmissionCache::default()),
                self_epoch: AtomicU64::new(1),
                child_count: AtomicUsize::new(0),
                child_registered: AtomicBool::new(false),
                data: RwLock::new(data),
                local_admission_rebuilds: AtomicUsize::new(0),
                local_admission_reads: AtomicUsize::new(0),
                name_cache_misses: AtomicUsize::new(0),
            }),
        }
    }

    pub(crate) fn new_root(root: Arc<RootState>) -> Self {
        static UNIT_CFG: OnceLock<AnyArc> = OnceLock::new();
        static ROOT_NAME: OnceLock<Arc<str>> = OnceLock::new();
        static EMPTY_COMMITTED: OnceLock<Arc<FastHashMap<String, Arc<ServiceImpl>>>> =
            OnceLock::new();
        let initial_cfg = Arc::clone(UNIT_CFG.get_or_init(|| Arc::new(())));
        let root_name = Arc::clone(ROOT_NAME.get_or_init(|| Arc::from("root")));
        let empty_committed =
            Arc::clone(EMPTY_COMMITTED.get_or_init(|| Arc::new(FastHashMap::default())));
        let name_epoch = root.runtime_name_epoch.load(Ordering::Acquire);
        Self::build_inner(
            0,
            root,
            FiberOptions::default(),
            cfg!(not(target_arch = "wasm32")),
            OnceLock::new(),
            FastHashMap::default(),
            FiberState::Active,
            1,
            CachedFiberName {
                epoch: name_epoch,
                name: root_name,
            },
            LocalAdmission {
                initialized: true,
                own_provisions: FastHashMap::default(),
                own_inject: FastHashMap::default(),
            },
            FiberData::new(
                FiberState::Active,
                1,
                None,
                ValidationState::Fulfilled {
                    raw: Arc::clone(&initial_cfg),
                    value: initial_cfg,
                },
                0,
                Some(empty_committed),
                None,
            ),
        )
    }

    pub(crate) fn attach_root_ctx(&self, ctx: Context) {
        let _ = self
            .inner
            .base_scope
            .set(BaseContextScope::from_context(&ctx));
        let mut data = write(&self.inner.data);
        data.ctx = Some(ctx.clone());
        data.root_ctx = Some(ctx);
    }

    pub(crate) fn new_child(
        parent: Context,
        config: AnyArc,
        inject: Inject,
        runtime: Arc<ComponentRuntime>,
        options: FiberOptions,
    ) -> Result<Self, CoreError> {
        let root = Arc::clone(&parent.inner.root);
        let (options, use_root_deadlines) = root.resolve_fiber_options(options);
        let id = root.components.allocate_id();
        let name_epoch = root.runtime_name_epoch.load(Ordering::Acquire);
        let cached_name = runtime
            .name()
            .map(Arc::from)
            .unwrap_or_else(|| parent.fiber().name_arc());
        let parent_cell = OnceLock::new();
        let _ = parent_cell.set(parent.clone());
        let fiber = Self::build_inner(
            id,
            root,
            options,
            use_root_deadlines,
            parent_cell,
            Self::compute_isolated_from_parent(&parent),
            FiberState::Pending,
            0,
            CachedFiberName {
                epoch: name_epoch,
                name: cached_name,
            },
            LocalAdmission::default(),
            FiberData::new(
                FiberState::Pending,
                0,
                Some(Arc::clone(&runtime)),
                ValidationState::Pending {
                    raw: config,
                    generation: 1,
                },
                1,
                None,
                parent.fiber().root_ctx(),
            ),
        );

        let fiber_ctx = parent.with_fiber(fiber.clone());
        let _ = fiber
            .inner
            .base_scope
            .set(BaseContextScope::from_context(&fiber_ctx));
        write(&fiber.inner.data).ctx = Some(fiber_ctx);

        let fiber_setup = fiber.clone();
        let parent_fiber = parent.fiber().clone();
        let disposer = parent.fiber().effect_in_context(
            &parent,
            move || {
                parent_fiber.register_child(&fiber_setup);
                runtime.add_fiber(fiber_setup.clone());
                fiber_setup.inner.root.components.register_fiber_deps(
                    &fiber_setup,
                    &inject,
                    &runtime,
                );
                fiber_setup.init_inject_internal(inject);
                fiber_setup.emit_component_event::<FiberLifecycleEvent>(&fiber_setup);
                fiber_setup.validate_config();
                fiber_setup.advance_inactive();
                fiber_setup.ensure_local_admission_initialized();

                let fiber_dispose = fiber_setup.clone();
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        fiber_dispose.perform_child_dispose().await;
                        Ok(())
                    })
                }))
            },
            Some("ctx.use()"),
        )?;
        write(&fiber.inner.data).parent_disposer = Some(disposer);
        Ok(fiber)
    }

    async fn perform_child_dispose(&self) {
        let (pending, inject_names, runtime_opt) = {
            let mut data = write(&self.inner.data);
            if data.disposed {
                (Vec::new(), Vec::new(), None)
            } else {
                data.disposed = true;
                self.inner.disposed.store(true, Ordering::Release);
                (
                    data.pending_updates.drain_ordered(),
                    data.inject.names(),
                    data.runtime.clone(),
                )
            }
        };
        for mut upd in pending {
            if let Some(tx) = upd.tx.take() {
                let _ = tx.send(Err(CoreError::UpdateSuperseded(
                    UpdateSupersededError::new(),
                )));
            }
        }
        if let Some(runtime) = runtime_opt {
            self.inner.root.components.unregister_fiber_deps(self.id());
            let empty = runtime.remove_fiber(self.id());
            for name in &inject_names {
                self.inner.root.services.untrack(self.id(), name);
            }
            if empty {
                self.inner.root.components.unregister(runtime.id());
            }
            self.emit_component_event::<FiberLifecycleEvent>(self);
            self.bump();
            if let Some(cb) = &self.inner.options.dispose
                && let Err(p) = std::panic::catch_unwind(AssertUnwindSafe(|| cb(self)))
            {
                self.report_error(CoreError::from_panic(p, "fiber dispose hook"));
            }
        }

        self.wait_inertia().await;
        let dropped_data = {
            let unit: AnyArc = Arc::new(());
            let mut data = write(&self.inner.data);
            (
                data.ctx.take(),
                data.root_ctx.take(),
                data.runtime.take(),
                data.parent_disposer.take(),
                std::mem::take(&mut data.staged),
                data.committed.take(),
                std::mem::take(&mut data.provisions),
                std::mem::take(&mut data.disposables),
                data.signal.take(),
                data.failure.take(),
                std::mem::replace(
                    &mut data.validation,
                    ValidationState::Fulfilled {
                        raw: Arc::clone(&unit),
                        value: unit,
                    },
                ),
            )
        };
        self.unregister_from_parent();
        let dropped_local = {
            let mut local = write(&self.inner.local_admission);
            let prev = std::mem::take(&mut *local);
            local.initialized = true;
            prev
        };
        let dropped_cache = std::mem::take(&mut *write(&self.inner.admission_cache));
        drop((dropped_cache, dropped_local, dropped_data));
        if let Some(scope) = self.inner.base_scope.get() {
            self.inner
                .root
                .prune_dead_service_epochs(scope.isolate_named());
        }
    }

    // ---- Public Inspection & Control API ----

    pub fn id(&self) -> u64 {
        self.inner.id
    }

    pub fn is_root(&self) -> bool {
        self.inner.id == 0
    }

    #[inline]
    pub(crate) fn base_scope(&self) -> &BaseContextScope {
        self.inner
            .base_scope
            .get()
            .expect("fiber base_scope not initialized")
    }

    #[inline]
    pub(crate) fn root_state(&self) -> &RootState {
        &self.inner.root
    }

    pub fn ctx(&self) -> Context {
        let data = read(&self.inner.data);
        if let Some(ctx) = &data.ctx {
            return ctx.clone();
        }
        let generation = data.generation;
        drop(data);
        Context::from_base_scope(
            self.base_scope(),
            Arc::clone(&self.inner.root),
            self.clone(),
            generation,
        )
    }

    pub(crate) fn root_ctx(&self) -> Option<Context> {
        read(&self.inner.data).root_ctx.clone()
    }

    #[inline]
    pub fn parent(&self) -> Option<Context> {
        self.inner.parent.get().cloned()
    }

    #[inline]
    pub(crate) fn parent_fiber(&self) -> Option<&Fiber> {
        self.inner.parent.get().map(Context::fiber)
    }

    pub fn runtime(&self) -> Option<Arc<ComponentRuntime>> {
        read(&self.inner.data).runtime.clone()
    }

    pub(crate) fn name_arc(&self) -> Arc<str> {
        let current_epoch = self.inner.root.runtime_name_epoch.load(Ordering::Acquire);
        {
            let cache = read(&self.inner.name_cache);
            if cache.epoch == current_epoch {
                return Arc::clone(&cache.name);
            }
        }
        self.resolve_and_cache_name(current_epoch)
    }

    fn resolve_and_cache_name(&self, current_epoch: u64) -> Arc<str> {
        self.inner.name_cache_misses.fetch_add(1, Ordering::Relaxed);
        let (mut cursor, mut stale_chain) = (&*self.inner, Vec::new());
        let resolved: Arc<str> = loop {
            if !stale_chain.is_empty() {
                let cache = read(&cursor.name_cache);
                if cache.epoch == current_epoch {
                    break Arc::clone(&cache.name);
                }
            }
            if let Some(name) = read(&cursor.data)
                .runtime
                .as_deref()
                .and_then(ComponentRuntime::name)
            {
                stale_chain.push(cursor);
                break Arc::from(name);
            }
            stale_chain.push(cursor);
            match cursor.parent.get() {
                Some(parent_ctx) => cursor = &parent_ctx.fiber().inner,
                None => break Arc::from("root"),
            }
        };
        for node in stale_chain {
            let mut cache = write(&node.name_cache);
            if cache.epoch < current_epoch {
                cache.epoch = current_epoch;
                cache.name = Arc::clone(&resolved);
            }
        }
        resolved
    }

    pub fn name(&self) -> String {
        self.name_arc().to_string()
    }

    pub fn config(&self) -> AnyArc {
        read(&self.inner.data).validation.raw()
    }

    pub fn inject(&self) -> Inject {
        read(&self.inner.data).inject.clone()
    }

    pub(crate) fn inject_metadata<M: Clone + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Option<M> {
        read(&self.inner.data).inject.get_metadata::<M>(name)
    }

    pub(crate) fn state_cell(&self) -> Arc<AtomicFiberState> {
        Arc::clone(&self.inner.state_cell)
    }

    pub fn state(&self) -> FiberState {
        self.inner.state_cell.load()
    }

    pub fn snapshot(&self) -> FiberSnapshot {
        let data = read(&self.inner.data);
        match data.state {
            FiberState::Pending => FiberSnapshot::Pending {
                missing: data.missing_required_inject(),
            },
            FiberState::Loading => FiberSnapshot::Loading,
            FiberState::Active => FiberSnapshot::Active,
            FiberState::Updating => FiberSnapshot::Updating,
            FiberState::Failed => FiberSnapshot::Failed {
                reason: data
                    .failure
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
            },
            FiberState::Unloading => FiberSnapshot::Unloading,
            FiberState::Disposed => FiberSnapshot::Disposed,
        }
    }

    pub fn has_inertia(&self) -> bool {
        read(&self.inner.data).has_inertia
    }

    #[inline]
    pub fn is_running(&self) -> bool {
        !self.inner.disposed.load(Ordering::Acquire)
            && matches!(
                self.inner.state_cell.load(),
                FiberState::Loading | FiberState::Active | FiberState::Updating
            )
    }

    #[inline]
    pub fn is_ready(&self) -> bool {
        matches!(self.state(), FiberState::Active | FiberState::Updating)
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    #[inline]
    pub fn assert_running(&self) -> Result<(), FiberError> {
        self.is_running()
            .then_some(())
            .ok_or_else(|| FiberError::new(FiberErrorCode::NotRunning))
    }

    #[inline]
    pub fn assert_running_generation(&self, generation: u64) -> Result<(), FiberError> {
        self.assert_running()?;
        let current = self.inner.generation.load(Ordering::Acquire);
        if current != generation {
            return Err(FiberError::stale_context(current, generation));
        }
        Ok(())
    }

    fn advance_generation(&self) {
        let mut data = write(&self.inner.data);
        data.generation += 1;
        let next_gen = data.generation;
        self.inner.generation.store(next_gen, Ordering::Release);
        if let Some(ctx) = data.ctx.take() {
            let fresh = ctx.with_generation(next_gen);
            if self.is_root() {
                data.root_ctx = Some(fresh.clone());
            }
            data.ctx = Some(fresh);
        }
    }

    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.ctx(), Arc::clone(&self.inner.events))
    }

    pub fn on_update<F>(&self, listener: F) -> Result<Disposable, CoreError>
    where
        F: Fn(
                AnyArc,
                Arc<dyn Fn() -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>,
            ) -> BoxFuture<'static, Result<(), CoreError>>
            + Send
            + Sync
            + 'static,
    {
        self.events().on_cascade_async::<FiberUpdateEvent, _>(
            move |payload, next| listener(Arc::clone(&*payload), next),
            EventOptions::default(),
        )
    }

    pub fn settle(&self) -> SettleFuture {
        SettleFuture {
            fiber: self.clone(),
        }
    }

    pub async fn await_active(&self) -> Result<(), CoreError> {
        match self.settle().await {
            FiberSnapshot::Active => Ok(()),
            FiberSnapshot::Failed { reason } => Err(read(&self.inner.data)
                .failure
                .clone()
                .unwrap_or(CoreError::Custom(reason))),
            FiberSnapshot::Pending { missing } => {
                let err = match crate::diagnostics::collect_pending_diagnostic(
                    &self.inner.root.components,
                    self,
                ) {
                    Some(d) => FiberError::pending_with_details(
                        Some(d.name),
                        d.missing,
                        d.suggestions,
                        d.cycle,
                    ),
                    None => FiberError::pending(missing),
                };
                Err(CoreError::Fiber(err))
            }
            FiberSnapshot::Disposed => {
                Err(CoreError::Fiber(FiberError::new(FiberErrorCode::Disposed)))
            }
            _ => unreachable!("settle() always returns a settled snapshot"),
        }
    }

    pub fn dispose(&self) -> BoxFuture<'static, Result<(), CoreError>> {
        let fiber = self.clone();
        Box::pin(async move {
            if fiber.is_root() {
                fiber.restart()?;
                fiber.settle().await;
                return Ok(());
            }
            let disposer = read(&fiber.inner.data).parent_disposer.clone();
            if let Some(d) = disposer {
                d.dispose().await?;
            } else {
                fiber.perform_child_dispose().await;
            }
            fiber.settle().await;
            Ok(())
        })
    }

    pub fn restart(&self) -> Result<(), FiberError> {
        {
            let mut data = write(&self.inner.data);
            if data.disposed {
                return Err(FiberError::new(FiberErrorCode::Disposed));
            }
            data.failure = None;
        }
        self.bump();
        Ok(())
    }

    pub fn update(&self, config: AnyArc) -> UpdateFuture {
        let (tx, rx) = oneshot();
        if read(&self.inner.data).disposed {
            let _ = tx.send(Err(CoreError::Fiber(FiberError::new(
                FiberErrorCode::Disposed,
            ))));
            return UpdateFuture {
                rx,
                root: Arc::clone(&self.inner.root),
            };
        }
        let update_id = NEXT_UPDATE_ID.fetch_add(1, Ordering::Relaxed);
        let generation = {
            let mut data = write(&self.inner.data);
            data.validation_gen += 1;
            let generation = data.validation_gen;
            data.pending_updates.push(PendingUpdate {
                id: update_id,
                validation: ValidationState::Pending {
                    raw: Arc::clone(&config),
                    generation,
                },
                tx: Some(tx),
            });
            generation
        };
        self.validate_update(update_id, generation, config);
        UpdateFuture {
            rx,
            root: Arc::clone(&self.inner.root),
        }
    }

    pub fn set_inject(&self, inject: impl Into<Inject>) -> Result<(), FiberError> {
        if read(&self.inner.data).disposed {
            return Err(FiberError::new(FiberErrorCode::Disposed));
        }
        let inject = inject.into();
        if !self.is_root() {
            self.inner
                .root
                .components
                .validate_set_inject(self, &inject)?;
        }
        self.set_inject_internal(inject);
        self.advance(None);
        Ok(())
    }

    pub(crate) fn replace_runtime(&self, runtime: Arc<ComponentRuntime>, inject: Inject) {
        let old_runtime = write(&self.inner.data)
            .runtime
            .replace(Arc::clone(&runtime));
        if old_runtime.as_deref().and_then(ComponentRuntime::name) != runtime.name() {
            self.inner
                .root
                .runtime_name_epoch
                .fetch_add(1, Ordering::AcqRel);
            let _ = self.name_arc();
        }
        if let Some(old) = old_runtime
            && old.id() != runtime.id()
        {
            old.remove_fiber(self.id());
            runtime.add_fiber(self.clone());
        }
        self.inner
            .root
            .components
            .update_fiber_runtime(self, &runtime);
        self.set_inject_internal(inject);
        self.emit_component_event::<ReplaceEvent>(self);

        let pending_to_revalidate = {
            let mut data = write(&self.inner.data);
            let raw_cfg = data.validation.raw();
            data.validation_gen += 1;
            let cfg_gen = data.validation_gen;
            data.validation = ValidationState::Pending {
                raw: raw_cfg,
                generation: cfg_gen,
            };
            let mut list = Vec::new();
            let mut next_gen = data.validation_gen;
            data.pending_updates.for_each_mut(|upd| {
                next_gen += 1;
                let uraw = upd.validation.raw();
                upd.validation = ValidationState::Pending {
                    raw: Arc::clone(&uraw),
                    generation: next_gen,
                };
                list.push((upd.id, next_gen, uraw));
            });
            data.validation_gen = next_gen;
            data.failure = None;
            list
        };
        self.validate_config();
        for (uid, ugen, uraw) in pending_to_revalidate {
            self.validate_update(uid, ugen, uraw);
        }
        self.bump();
    }

    pub fn signal(&self) -> AbortSignal {
        let mut data = write(&self.inner.data);
        let running = !data.disposed
            && matches!(
                data.state,
                FiberState::Loading | FiberState::Active | FiberState::Updating
            );
        if !running {
            return AbortSignal::already_aborted();
        }
        data.signal.get_or_insert_with(AbortSignal::new).clone()
    }

    pub fn task<T: Send + 'static, Fut: Future<Output = T> + Send + 'static>(
        &self,
        fut: Fut,
    ) -> Result<BoxFuture<'static, T>, FiberError> {
        self.assert_running()?;
        write(&self.inner.data).active_tasks += 1;
        let fiber = self.clone();
        Ok(Box::pin(async move {
            struct TaskGuard(Fiber);
            impl Drop for TaskGuard {
                fn drop(&mut self) {
                    let waiters = {
                        let mut data = write(&self.0.inner.data);
                        data.active_tasks = data.active_tasks.saturating_sub(1);
                        if data.active_tasks == 0 {
                            std::mem::take(&mut data.task_waiters)
                        } else {
                            Vec::new()
                        }
                    };
                    for w in waiters {
                        w.wake();
                    }
                    self.0.inner.root.scheduler.wake_all();
                }
            }
            let _guard = TaskGuard(fiber);
            fut.await
        }))
    }
}

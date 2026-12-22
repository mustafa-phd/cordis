//! Fiber lifecycle machine, effect tracking, abort signals, and admission overlays.

use crate::component::{
    ComponentRuntime, FiberLifecycleEvent, Inject, ReplaceEvent, StatusChange, StatusEvent,
};
use crate::context::{BaseContextScope, Context, RealmId, RootState, track_active_shutdown};
use crate::diagnostics::{Place, Timestamp};
use crate::error::{CoreError, FiberError, FiberErrorCode, UpdateSupersededError};
use crate::events::{AsyncCascadeMode, EventEmitter, EventEmitterInner, EventKey, EventOptions};
use crate::lock::{FastHashMap, read, write};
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
use crate::disposable::EffectEntry;
pub use crate::disposable::{
    Disposable, DisposeEffectFuture, DisposerFn, EffectMetadata, EffectOutput,
};

/// Event dispatched on a fiber's own emitter when a validated configuration update is accepted.
///
/// Calling `next()` marks the execution for restart; omitting `next()` applies the update in place.
pub struct FiberUpdateEvent;

impl EventKey for FiberUpdateEvent {
    const NAME: &'static str = "update";
    type Mode = AsyncCascadeMode;
    type Payload = Arc<dyn Any + Send + Sync>;
    type Output = ();
}

/// Async validator callback passed into [`FiberConfigHook`].
pub type ValidateFn = Arc<
    dyn Fn(
            Arc<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<Arc<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

/// Custom configuration validator hook for [`FiberOptions`].
pub type FiberConfigHook = Arc<
    dyn Fn(
            Fiber,
            Arc<dyn Any + Send + Sync>,
            ValidateFn,
        ) -> BoxFuture<'static, Result<Arc<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

/// Commit hook invoked synchronously when a validated update is accepted.
pub type FiberCommitHook = Arc<dyn Fn(&Fiber, &Arc<dyn Any + Send + Sync>) + Send + Sync>;

/// Dispose hook invoked synchronously during fiber disposal.
pub type FiberDisposeHook = Arc<dyn Fn(&Fiber) + Send + Sync>;

/// Runtime-agnostic sleep factory returning a future that resolves after the given [`Duration`].
///
/// On non-`wasm32` targets, root [`Context`] provides a default Tokio-backed adapter when a Tokio
/// runtime is active. On `wasm32` targets (or custom runtimes), callers can provide a platform
/// `SleepFn` via [`Context::set_sleep`] or [`FiberOptions::with_sleep`].
pub type SleepFn = Arc<dyn Fn(Duration) -> BoxFuture<'static, ()> + Send + Sync>;

/// Per-fiber timeout override policy for [`FiberOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeoutPolicy {
    /// Inherit the timeout configured on the root [`Context`].
    #[default]
    Inherit,
    /// Enforce a specific bounded timeout duration (a zero duration disables the timeout).
    Duration(Duration),
    /// Explicitly disable timeout enforcement for this fiber.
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
    /// Custom configuration validator wrapping the component's default validation step.
    pub config: Option<FiberConfigHook>,
    /// Callback invoked synchronously when a validated update is accepted.
    pub commit: Option<FiberCommitHook>,
    /// Callback invoked synchronously during fiber disposal.
    pub dispose: Option<FiberDisposeHook>,
    /// Optional deadline for component activation (`apply`).
    ///
    /// - `None` inherits the root [`Context`] default (`10_000ms` by default).
    /// - `Some(Duration::ZERO)` explicitly disables the `apply` timeout for this fiber.
    /// - `Some(d)` overrides the deadline to `d`.
    pub apply_timeout: Option<Duration>,
    /// Optional deadline for effect teardown (`dispose`).
    ///
    /// - `None` inherits the root [`Context`] default (`10_000ms` by default).
    /// - `Some(Duration::ZERO)` explicitly disables the `dispose` timeout for this fiber.
    /// - `Some(d)` overrides the deadline to `d`.
    pub dispose_timeout: Option<Duration>,
    /// Runtime-agnostic sleep factory used to enforce `apply_timeout` and `dispose_timeout`.
    /// When `None`, inherits the root [`Context`] default timer adapter.
    pub sleep: Option<SleepFn>,
}

impl FiberOptions {
    /// Configures a bounded deadline for component activation using `sleep`.
    pub fn with_apply_timeout(mut self, timeout: Duration, sleep: SleepFn) -> Self {
        self.apply_timeout = Some(timeout);
        self.sleep = Some(sleep);
        self
    }

    /// Configures a bounded deadline for fiber teardown/disposal using `sleep`.
    pub fn with_dispose_timeout(mut self, timeout: Duration, sleep: SleepFn) -> Self {
        self.dispose_timeout = Some(timeout);
        self.sleep = Some(sleep);
        self
    }

    /// Overrides the component activation (`apply`) timeout while inheriting the root [`SleepFn`].
    pub fn with_apply_timeout_duration(mut self, timeout: Duration) -> Self {
        self.apply_timeout = Some(timeout);
        self
    }

    /// Overrides the fiber teardown (`dispose`) timeout while inheriting the root [`SleepFn`].
    pub fn with_dispose_timeout_duration(mut self, timeout: Duration) -> Self {
        self.dispose_timeout = Some(timeout);
        self
    }

    /// Applies an explicit [`TimeoutPolicy`] for component activation (`apply`).
    pub fn with_apply_timeout_policy(mut self, policy: TimeoutPolicy) -> Self {
        self.apply_timeout = policy.into_option();
        self
    }

    /// Applies an explicit [`TimeoutPolicy`] for fiber teardown (`dispose`).
    pub fn with_dispose_timeout_policy(mut self, policy: TimeoutPolicy) -> Self {
        self.dispose_timeout = policy.into_option();
        self
    }

    /// Explicitly disables the `apply` timeout for this fiber, overriding the root default.
    pub fn without_apply_timeout(mut self) -> Self {
        self.apply_timeout = Some(Duration::ZERO);
        self
    }

    /// Explicitly disables the `dispose` timeout for this fiber, overriding the root default.
    pub fn without_dispose_timeout(mut self) -> Self {
        self.dispose_timeout = Some(Duration::ZERO);
        self
    }

    /// Explicitly disables both `apply` and `dispose` timeouts for this fiber.
    pub fn without_timeouts(mut self) -> Self {
        self.apply_timeout = Some(Duration::ZERO);
        self.dispose_timeout = Some(Duration::ZERO);
        self
    }

    /// Overrides the [`SleepFn`] timer factory used by this fiber.
    pub fn with_sleep(mut self, sleep: SleepFn) -> Self {
        self.sleep = Some(sleep);
        self
    }
}

impl Fiber {
    /// Registers a revertible effect on this fiber.
    #[track_caller]
    pub fn effect<F>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError>
    where
        F: FnOnce() -> Result<EffectOutput, CoreError>,
    {
        self.assert_running()?;
        let output = match std::panic::catch_unwind(AssertUnwindSafe(setup)) {
            Ok(res) => res?,
            Err(payload) => return Err(CoreError::from_panic(payload, "effect setup")),
        };
        Ok(self.register_effect_output(output, label.map(str::to_owned)))
    }

    /// Registers a revertible effect on this fiber after validating that `ctx` matches
    /// the fiber's current activation generation.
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
        let output = match std::panic::catch_unwind(AssertUnwindSafe(setup)) {
            Ok(res) => res?,
            Err(payload) => return Err(CoreError::from_panic(payload, "effect setup")),
        };
        Ok(self.register_effect_output(output, label))
    }

    #[track_caller]
    fn register_effect_output(&self, output: EffectOutput, label: Option<String>) -> Disposable {
        let place = Place::caller();
        let registered_at = Timestamp::now();
        let (disposer, children, child_ids, has_async_subtree) = match output {
            EffectOutput::None => (None, Vec::new(), Vec::new(), false),
            EffectOutput::Disposer(d) => {
                let is_async = matches!(d, DisposerFn::Async(_));
                (Some(d), Vec::new(), Vec::new(), is_async)
            }
            EffectOutput::Children(list) => {
                let mut entries = Vec::with_capacity(list.len());
                let mut ids = Vec::with_capacity(list.len());
                let mut has_async = false;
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
            for child_id in child_ids {
                data.disposables.remove(&child_id);
            }
            data.disposables.insert(id, Arc::clone(&entry));
        }

        Disposable::from_parts(entry, Arc::clone(&self.inner.root))
    }

    /// Detaches an effect disposer from this fiber's automatic disposal.
    pub fn leak(&self, disposable: &Disposable) {
        write(&self.inner.data).disposables.remove(&disposable.id());
        disposable.entry().detach_owner();
    }

    /// Returns diagnostic [`EffectMetadata`] trees for all effects currently registered on this fiber.
    pub fn get_effects(&self) -> Vec<EffectMetadata> {
        let entries: Vec<Arc<EffectEntry>> = read(&self.inner.data)
            .disposables
            .values()
            .cloned()
            .collect();
        entries.iter().map(|e| e.metadata()).collect()
    }
}

enum ArmedTimer {
    Unarmed,
    #[cfg(not(target_arch = "wasm32"))]
    Coordinator(crate::context::DeadlineRegistration),
    Custom(BoxFuture<'static, ()>),
    Disabled,
}

struct LazyTimeoutFuture<'a, F> {
    fiber: &'a Fiber,
    fut: Pin<Box<F>>,
    duration: Duration,
    sleep: Option<&'a SleepFn>,
    use_root_deadlines: bool,
    phase: &'static str,
    timer: ArmedTimer,
}

impl<F, T> Future for LazyTimeoutFuture<'_, F>
where
    F: Future<Output = Result<T, CoreError>>,
{
    type Output = Result<T, CoreError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        // Poll the inner future first: if it completes on its first poll, never arm a timer.
        if let Poll::Ready(res) = self.fut.as_mut().poll(cx) {
            return Poll::Ready(res);
        }

        if matches!(self.timer, ArmedTimer::Unarmed) {
            self.timer = if let Some(sleep_fn) = self.sleep {
                ArmedTimer::Custom(sleep_fn(self.duration))
            } else if self.use_root_deadlines {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    match self.fiber.inner.root.deadlines.arm(self.duration) {
                        Some(reg) => ArmedTimer::Coordinator(reg),
                        None => ArmedTimer::Disabled,
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    ArmedTimer::Disabled
                }
            } else {
                ArmedTimer::Disabled
            };
        }

        let timed_out = match &mut self.timer {
            ArmedTimer::Unarmed | ArmedTimer::Disabled => false,
            #[cfg(not(target_arch = "wasm32"))]
            ArmedTimer::Coordinator(reg) => Pin::new(reg).poll(cx).is_ready(),
            ArmedTimer::Custom(timer_fut) => timer_fut.as_mut().poll(cx).is_ready(),
        };

        if timed_out {
            let timeout_ms = u64::try_from(self.duration.as_millis()).unwrap_or(u64::MAX);
            let missing = self.fiber.collect_timeout_missing();
            return Poll::Ready(Err(CoreError::Fiber(FiberError::timeout_with_details(
                Some(self.fiber.name()),
                self.phase,
                timeout_ms,
                missing,
            ))));
        }

        Poll::Pending
    }
}

async fn run_with_timeout<T, F>(
    fiber: &Fiber,
    fut: F,
    timeout: Option<Duration>,
    sleep: Option<&SleepFn>,
    use_root_deadlines: bool,
    phase: &'static str,
) -> Result<T, CoreError>
where
    F: Future<Output = Result<T, CoreError>>,
{
    let Some(duration) = timeout else {
        return fut.await;
    };
    if duration.is_zero() || (sleep.is_none() && !use_root_deadlines) {
        return fut.await;
    }
    LazyTimeoutFuture {
        fiber,
        fut: Box::pin(fut),
        duration,
        sleep,
        use_root_deadlines,
        phase,
        timer: ArmedTimer::Unarmed,
    }
    .await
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
        let ready = if let Some(last) = data.pending_updates.last() {
            !matches!(last.validation, ValidationState::Pending { .. })
        } else {
            !matches!(data.validation, ValidationState::Pending { .. })
        };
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
///
/// Mirrors the 7-state machine in `packages/core/src/fiber.ts:L54-L69`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FiberState {
    /// Waiting for required services in `inject` to become ready.
    Pending,
    /// Executing the component and its initialization effect.
    Loading,
    /// Loaded and providing its services.
    Active,
    /// Failed during loading or updating.
    Failed,
    /// Permanently disposed.
    Disposed,
    /// Waiting for dependent fibers and active tasks, and then reverting registered effects.
    Unloading,
    /// Applying a configuration update while continuing to provide its services.
    Updating,
}

impl FiberState {
    #[doc(hidden)]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Pending => 0,
            Self::Loading => 1,
            Self::Active => 2,
            Self::Failed => 3,
            Self::Disposed => 4,
            Self::Unloading => 5,
            Self::Updating => 6,
        }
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

/// Lock-free atomic cell storing a [`FiberState`], shared between [`Fiber`] and
/// the dependency graph so state transitions avoid acquiring `dep_graph` write locks.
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
    Pending {
        raw: Arc<dyn Any + Send + Sync>,
        generation: u64,
    },
    Fulfilled {
        raw: Arc<dyn Any + Send + Sync>,
        value: Arc<dyn Any + Send + Sync>,
    },
    Rejected {
        raw: Arc<dyn Any + Send + Sync>,
        reason: CoreError,
    },
}

impl ValidationState {
    fn raw(&self) -> Arc<dyn Any + Send + Sync> {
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

struct PendingUpdateNode {
    generation: u64,
    item: Option<PendingUpdate>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Safe O(1) indexed generational doubly-linked list for pending config updates,
/// backed by a [`FastHashMap`] ID index for O(1) lookup and rejection removal.
struct PendingUpdateList {
    nodes: Vec<PendingUpdateNode>,
    free: Vec<usize>,
    by_id: FastHashMap<u64, (usize, u64)>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
    next_generation: u64,
}

impl PendingUpdateList {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free: Vec::new(),
            by_id: FastHashMap::default(),
            head: None,
            tail: None,
            len: 0,
            next_generation: 1,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn push(&mut self, item: PendingUpdate) {
        let id = item.id;
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        let old_tail = self.tail;

        let idx = if let Some(slot) = self.free.pop() {
            let node = &mut self.nodes[slot];
            node.generation = generation;
            node.item = Some(item);
            node.prev = old_tail;
            node.next = None;
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(PendingUpdateNode {
                generation,
                item: Some(item),
                prev: old_tail,
                next: None,
            });
            slot
        };

        if let Some(prev_tail) = old_tail {
            self.nodes[prev_tail].next = Some(idx);
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
        self.len += 1;
        self.by_id.insert(id, (idx, generation));
    }

    #[inline]
    fn last(&self) -> Option<&PendingUpdate> {
        let idx = self.tail?;
        self.nodes[idx].item.as_ref()
    }

    fn pop(&mut self) -> Option<PendingUpdate> {
        let idx = self.tail?;
        let node = &mut self.nodes[idx];
        let prev = node.prev.take();
        node.next = None;
        let item = node.item.take()?;

        if let Some(p) = prev {
            self.nodes[p].next = None;
        } else {
            self.head = None;
        }
        self.tail = prev;
        self.len -= 1;
        self.free.push(idx);
        self.by_id.remove(&item.id);
        Some(item)
    }

    #[inline]
    fn get_mut(&mut self, id: u64) -> Option<&mut PendingUpdate> {
        let &(idx, generation) = self.by_id.get(&id)?;
        let node = self.nodes.get_mut(idx)?;
        if node.generation != generation {
            return None;
        }
        node.item.as_mut()
    }

    fn remove_by_id(&mut self, id: u64) -> Option<PendingUpdate> {
        let (idx, generation) = self.by_id.remove(&id)?;
        let node = self.nodes.get_mut(idx)?;
        if node.generation != generation {
            return None;
        }
        let item = node.item.take()?;
        let prev = node.prev.take();
        let next = node.next.take();

        if let Some(p) = prev {
            self.nodes[p].next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        } else {
            self.tail = prev;
        }
        self.len -= 1;
        self.free.push(idx);
        Some(item)
    }

    fn drain_ordered(&mut self) -> Vec<PendingUpdate> {
        let mut out = Vec::with_capacity(self.len);
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let node = &mut self.nodes[idx];
            let next = node.next.take();
            node.prev = None;
            if let Some(item) = node.item.take() {
                out.push(item);
            }
            self.free.push(idx);
            cursor = next;
        }
        self.head = None;
        self.tail = None;
        self.len = 0;
        self.by_id.clear();
        out
    }

    fn for_each_mut(&mut self, mut f: impl FnMut(&mut PendingUpdate)) {
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let next = self.nodes[idx].next;
            if let Some(item) = self.nodes[idx].item.as_mut() {
                f(item);
            }
            cursor = next;
        }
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

    // Configuration & updates
    validation: ValidationState,
    validation_gen: u64,
    pending_updates: PendingUpdateList,
    config_waker: Option<Waker>,

    // Injected services
    inject: Inject,
    staged: FastHashMap<String, Arc<ServiceImpl>>,
    committed: Option<Arc<FastHashMap<String, Arc<ServiceImpl>>>>,

    // Provided services indexed by (name, RealmId, impl_id) for sub-linear removal and O(1) latest lookup
    provisions: FastHashMap<String, FastHashMap<RealmId, BTreeMap<u64, Arc<ServiceImpl>>>>,
    release_waiters: Vec<Waker>,

    // Effects, tasks & abort controller
    disposables: BTreeMap<u64, Arc<EffectEntry>>,
    signal: Option<AbortSignal>,
    active_tasks: usize,
    task_waiters: Vec<Waker>,

    // Contexts & disposal hook
    ctx: Option<Context>,
    root_ctx: Option<Context>,
    parent_disposer: Option<Disposable>,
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

/// Represents an instantiation of a component, managing its 7-state lifecycle,
/// dependency tracking, effects, configuration updates, abort signal, and active tasks.
#[derive(Clone)]
pub struct Fiber {
    inner: Arc<FiberInner>,
}

impl Fiber {
    // ---- Lazy Epoch-Validated Admission Overlay & Provision / Dependency Helpers ----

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

    /// Resolves `name` by walking up per-fiber `LocalAdmission` overlays by borrowed
    /// parent reference, consulting and populating intermediate ancestor `admission_cache`
    /// entries with strict epoch re-validation.
    fn resolve_admission_named(&self, name: &str) -> Option<AdmissionEntry> {
        let mut visited: Vec<(&Fiber, Arc<AtomicU64>, u64, u64)> = Vec::new();
        let mut cursor: &Fiber = self;
        let mut is_self = true;

        let resolved = loop {
            let ancestor_epoch = if !is_self {
                {
                    let cache = read(&cursor.inner.admission_cache);
                    if let Some(cached) = cache.named.get(name)
                        && cached.realm_counter.load(Ordering::Acquire) == cached.realm_epoch
                        && cursor.inner.self_epoch.load(Ordering::Acquire) == cached.self_epoch
                    {
                        break cached.entry.clone();
                    }
                }
                let realm_counter = cursor.service_epoch_counter(name);
                let realm_epoch_before = realm_counter.load(Ordering::Acquire);
                let self_epoch_before = cursor.inner.self_epoch.load(Ordering::Acquire);
                Some((realm_counter, realm_epoch_before, self_epoch_before))
            } else {
                None
            };

            let (local_hit, needs_inject_fallback) = {
                cursor
                    .inner
                    .local_admission_reads
                    .fetch_add(1, Ordering::Relaxed);
                let local = read(&cursor.inner.local_admission);
                if let Some(entry) = local.own_provisions.get(name) {
                    (Some(entry.clone()), false)
                } else if let Some(entry) = local.own_inject.get(name) {
                    (Some(entry.clone()), false)
                } else {
                    (None, !local.initialized)
                }
            };

            if let Some(entry) = local_hit {
                if let Some((realm_counter, realm_epoch_before, self_epoch_before)) = ancestor_epoch
                {
                    visited.push((cursor, realm_counter, realm_epoch_before, self_epoch_before));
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
                let entry = cursor.parent_fiber().and_then(|parent_fiber| {
                    parent_fiber
                        .find_provision(name, Some(realm))
                        .map(|prov| AdmissionEntry {
                            fiber: None,
                            impl_: Some(prov),
                            optional_absent: false,
                        })
                });
                if let Some((realm_counter, realm_epoch_before, self_epoch_before)) = ancestor_epoch
                {
                    visited.push((cursor, realm_counter, realm_epoch_before, self_epoch_before));
                }
                break entry;
            }

            if let Some((realm_counter, realm_epoch_before, self_epoch_before)) = ancestor_epoch {
                visited.push((cursor, realm_counter, realm_epoch_before, self_epoch_before));
            }

            let Some(parent_fiber) = cursor.parent_fiber() else {
                break None;
            };
            cursor = parent_fiber;
            is_self = false;
        };

        for (ancestor, realm_counter, realm_epoch_before, self_epoch_before) in visited {
            if realm_counter.load(Ordering::Acquire) == realm_epoch_before
                && ancestor.inner.self_epoch.load(Ordering::Acquire) == self_epoch_before
            {
                let mut cache = write(&ancestor.inner.admission_cache);
                if realm_counter.load(Ordering::Acquire) == realm_epoch_before
                    && ancestor.inner.self_epoch.load(Ordering::Acquire) == self_epoch_before
                {
                    cache.named.insert(
                        name.to_owned(),
                        NamedCacheEntry {
                            realm_counter,
                            realm_epoch: realm_epoch_before,
                            self_epoch: self_epoch_before,
                            entry: resolved.clone(),
                        },
                    );
                }
            }
        }

        resolved
    }

    #[inline]
    pub(crate) fn lookup_admission_entry_named(&self, name: &str) -> Option<AdmissionEntry> {
        {
            let cache = read(&self.inner.admission_cache);
            if let Some(cached) = cache.named.get(name)
                && cached.realm_counter.load(Ordering::Acquire) == cached.realm_epoch
                && self.inner.self_epoch.load(Ordering::Acquire) == cached.self_epoch
            {
                return cached.entry.clone();
            }
        }

        let realm_counter = self.service_epoch_counter(name);
        let realm_epoch_before = realm_counter.load(Ordering::Acquire);
        let self_epoch_before = self.inner.self_epoch.load(Ordering::Acquire);
        let resolved = self.resolve_admission_named(name);
        if realm_counter.load(Ordering::Acquire) == realm_epoch_before
            && self.inner.self_epoch.load(Ordering::Acquire) == self_epoch_before
        {
            let mut cache = write(&self.inner.admission_cache);
            if realm_counter.load(Ordering::Acquire) == realm_epoch_before
                && self.inner.self_epoch.load(Ordering::Acquire) == self_epoch_before
            {
                cache.named.insert(
                    name.to_owned(),
                    NamedCacheEntry {
                        realm_counter,
                        realm_epoch: realm_epoch_before,
                        self_epoch: self_epoch_before,
                        entry: resolved.clone(),
                    },
                );
            }
        }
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
                    && let Some(entry) = &cached.entry
                    && entry.impl_.as_ref().is_some_and(|cur| cur.id == impl_.id)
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

        let realm_counter = self.service_epoch_counter(S::NAME);
        let realm_epoch_before = realm_counter.load(Ordering::Acquire);
        let self_epoch_before = self.inner.self_epoch.load(Ordering::Acquire);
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
        if realm_counter.load(Ordering::Acquire) == realm_epoch_before
            && self.inner.self_epoch.load(Ordering::Acquire) == self_epoch_before
        {
            let mut cache = write(&self.inner.admission_cache);
            if realm_counter.load(Ordering::Acquire) == realm_epoch_before
                && self.inner.self_epoch.load(Ordering::Acquire) == self_epoch_before
            {
                cache.typed.insert(
                    type_id,
                    TypedCacheEntry {
                        realm_counter,
                        realm_epoch: realm_epoch_before,
                        self_epoch: self_epoch_before,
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
        let mut isolated = FastHashMap::default();
        for (name, f_entry) in child_isolate.iter() {
            let p_ver = parent_base.isolate_named().get(name).map(|e| e.version);
            if p_ver != Some(f_entry.version) {
                isolated.insert(name.clone(), f_entry.realm);
            }
        }
        isolated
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
                .map(|(name, entry)| (name.clone(), entry.required))
                .collect();
            let own_provisions_raw: Vec<(String, RealmId, Arc<ServiceImpl>)> =
                if data.provisions.is_empty() {
                    Vec::new()
                } else {
                    data.provisions
                        .iter()
                        .flat_map(|(name, realm_map)| {
                            realm_map.iter().filter_map(move |(&realm, map)| {
                                map.last_key_value()
                                    .map(|(_, impl_)| (name.clone(), realm, Arc::clone(impl_)))
                            })
                        })
                        .collect()
                };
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
            for (name, old_entry) in &local.own_provisions {
                let new_eff = own_provisions.get(name).or_else(|| own_inject.get(name));
                if !Self::admission_entry_eq(Some(old_entry), new_eff) {
                    changed.push(name.clone());
                }
            }
            for (name, old_entry) in &local.own_inject {
                if local.own_provisions.contains_key(name) {
                    continue;
                }
                let new_eff = own_provisions.get(name).or_else(|| own_inject.get(name));
                if !Self::admission_entry_eq(Some(old_entry), new_eff) {
                    changed.push(name.clone());
                }
            }
            for name in own_provisions.keys() {
                if !local.own_provisions.contains_key(name) && !local.own_inject.contains_key(name)
                {
                    changed.push(name.clone());
                }
            }
            for name in own_inject.keys() {
                if !own_provisions.contains_key(name)
                    && !local.own_provisions.contains_key(name)
                    && !local.own_inject.contains_key(name)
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
        let realm = impl_.isolate;
        let name = impl_.name.clone();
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
            let mut local = write(&self.inner.local_admission);
            local.own_provisions.insert(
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
            let mut prev_last_id = None;
            let mut next_last = None;
            if let Some(realm_map) = data.provisions.get_mut(name) {
                if let Some(map) = realm_map.get_mut(&isolate) {
                    prev_last_id = map.last_key_value().map(|(&id, _)| id);
                    map.remove(&impl_id);
                    next_last = map.last_key_value().map(|(_, impl_)| Arc::clone(impl_));
                    if map.is_empty() {
                        realm_map.remove(&isolate);
                    }
                }
                if realm_map.is_empty() {
                    data.provisions.remove(name);
                }
            }
            let next_last_id = next_last.as_ref().map(|i| i.id);
            (prev_last_id != next_last_id, next_last)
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
        let data = read(&self.inner.data);
        data.provisions
            .get(name)?
            .get(&key)?
            .last_key_value()
            .map(|(_, impl_)| Arc::clone(impl_))
    }

    /// Collects all live `(service_name, RealmId)` provision pairs under a single read lock.
    pub(crate) fn live_provisions(&self) -> Vec<(String, RealmId)> {
        let data = read(&self.inner.data);
        let mut out = Vec::new();
        for (name, realm_map) in &data.provisions {
            for (&realm, map) in realm_map {
                if !map.is_empty() {
                    out.push((name.clone(), realm));
                }
            }
        }
        out
    }

    /// Snapshots all registered `(service_name, RealmId)` pairs from the root service store
    /// under a single read lock.
    pub(crate) fn registered_services_snapshot(&self) -> Vec<(String, RealmId)> {
        let mut out: Vec<(String, RealmId)> = {
            let store = read(&self.inner.root.services.store);
            store
                .values()
                .map(|impl_| (impl_.name.clone(), impl_.isolate))
                .collect()
        };
        if let Some(overrides) = &self.inner.root.services.test_overrides {
            out.extend(overrides.snapshot_keys());
        }
        out
    }

    /// Returns sorted missing required service names if this fiber is currently `Pending`.
    pub(crate) fn pending_missing(&self) -> Option<Vec<String>> {
        let data = read(&self.inner.data);
        if data.state != FiberState::Pending {
            return None;
        }
        let mut missing: Vec<String> = data
            .inject
            .entries
            .iter()
            .filter(|(name, entry)| entry.required && !data.staged.contains_key(*name))
            .map(|(name, _)| name.clone())
            .collect();
        missing.sort();
        Some(missing)
    }

    /// Collects any missing required dependencies for timeout diagnostics using
    /// `collect_pending_diagnostic`, falling back to unstaged required `inject` entries
    /// if the fiber is mid-transition (`Loading` / `Unloading`).
    pub(crate) fn collect_timeout_missing(&self) -> Option<Vec<String>> {
        if let Some(diag) =
            crate::diagnostics::collect_pending_diagnostic(&self.inner.root.components, self)
            && !diag.missing.is_empty()
        {
            return Some(diag.missing);
        }
        let data = read(&self.inner.data);
        let mut missing: Vec<String> = data
            .inject
            .entries
            .iter()
            .filter(|(name, entry)| entry.required && !data.staged.contains_key(*name))
            .map(|(name, _)| name.clone())
            .collect();
        if missing.is_empty() {
            None
        } else {
            missing.sort();
            Some(missing)
        }
    }

    #[doc(hidden)]
    pub fn has_provision_dependents(&self) -> bool {
        let provisions: Vec<Arc<ServiceImpl>> = {
            let data = read(&self.inner.data);
            data.provisions
                .values()
                .flat_map(|realm_map| realm_map.values())
                .flat_map(|map| map.values().cloned())
                .collect()
        };
        provisions.iter().any(|p| p.has_dependents())
    }

    pub(crate) fn wake_release_waiters(&self) {
        let waiters = {
            let mut data = write(&self.inner.data);
            std::mem::take(&mut data.release_waiters)
        };
        for w in waiters {
            w.wake();
        }
    }

    pub(crate) fn notify<F>(&self, names: &[&str], filter: &F)
    where
        F: Fn(&Context, &str) -> bool,
    {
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
            if !inject.contains(name) || !filter(&ctx, name) {
                continue;
            }
            if self.stage(name) {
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
        let current_id = data.staged.get(name).map(|i| i.id);
        let new_id = resolved.as_ref().map(|i| i.id);
        if current_id == new_id {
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
        if let Some(check) = &impl_.check
            && !check(&ctx)
        {
            return None;
        }
        Some(impl_)
    }

    fn try_commit(&self) -> bool {
        let (next_opt, prev_opt) = {
            let mut data = write(&self.inner.data);
            for (name, entry) in &data.inject.entries {
                let staged_id = data.staged.get(name).map(|i| i.id);
                if entry.required && staged_id.is_none() {
                    return false;
                }
                if let Some(committed) = &data.committed
                    && committed.get(name).map(|c| c.id) != staged_id
                {
                    return false;
                }
            }
            if data
                .committed
                .as_ref()
                .is_some_and(|committed| committed.len() == data.staged.len())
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
                let kept = next
                    .as_ref()
                    .and_then(|n| n.get(name))
                    .is_some_and(|n| n.id == impl_.id);
                if !kept {
                    impl_.remove_dependent(self.id());
                }
            }
        }
        // Only a new execution acquires implementations.
        if prev.is_some() {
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
}

impl Fiber {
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
                data.provisions
                    .values()
                    .flat_map(|realm_map| realm_map.values())
                    .flat_map(|map| map.values().cloned())
                    .collect()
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

        self.emit_status_event(old_state);

        if was_ready == is_ready {
            return;
        }

        for impl_ in provisions {
            let still_active = {
                let store = read(&self.inner.root.services.store);
                store
                    .get(&impl_.isolate)
                    .is_some_and(|cur| cur.id == impl_.id)
            };
            if !still_active {
                continue;
            }
            let isolated = self.ctx().isolate_named(&impl_.name, Some(impl_.isolate));
            ServiceRegistry::new(isolated, Arc::clone(&self.inner.root.services))
                .notify(&[impl_.name.as_str()]);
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
                    let Some(runtime) = runtime_opt else {
                        break;
                    };
                    match validation {
                        ValidationState::Rejected { reason, .. } => return Err(reason),
                        ValidationState::Fulfilled { value, .. } => {
                            let ctx = self.ctx();
                            let exec_fut = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                (runtime.spec.executor)(ctx, value)
                            })) {
                                Ok(fut) => fut,
                                Err(payload) => {
                                    return Err(CoreError::from_panic(payload, "plugin executor"));
                                }
                            };
                            let guarded = async move {
                                match AssertUnwindSafe(exec_fut).catch_unwind().await {
                                    Ok(res) => res,
                                    Err(payload) => {
                                        Err(CoreError::from_panic(payload, "plugin executor"))
                                    }
                                }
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
                                                .is_some_and(|realms| !realms.is_empty())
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

            let signal = write(&self.inner.data).signal.take();
            if let Some(sig) = signal {
                sig.trigger();
            }

            let (dispose_timeout, sleep_owned, use_root_deadlines) = if self.is_root() {
                let cfg = read(&self.inner.root.timeouts);
                let sleep = if cfg.using_default_sleep {
                    None
                } else {
                    cfg.sleep.clone()
                };
                (cfg.dispose_timeout, sleep, cfg.using_default_sleep)
            } else {
                (
                    self.inner.options.dispose_timeout,
                    self.inner.options.sleep.clone(),
                    self.inner.use_root_deadlines,
                )
            };
            let sleep = sleep_owned.as_ref();

            // Consolidate waiting for dependents/tasks and reverting effects under a single
            // timeout budget so at most one deadline is armed across both unload phases.
            let fiber_for_unload = self.clone();
            let unload_fut = async move {
                while fiber_for_unload.has_provision_dependents() {
                    WaitRelease {
                        fiber: fiber_for_unload.clone(),
                    }
                    .await;
                }
                WaitTasks {
                    fiber: fiber_for_unload.clone(),
                }
                .await;

                // Disposers are started in reverse registration order (LIFO) and run concurrently.
                let disposables: Vec<Arc<EffectEntry>> = {
                    let mut data = write(&fiber_for_unload.inner.data);
                    std::mem::take(&mut data.disposables)
                        .into_values()
                        .rev()
                        .collect()
                };
                if !disposables.is_empty() {
                    let futs = disposables.into_iter().map(|entry| {
                        let fiber = fiber_for_unload.clone();
                        async move {
                            if let Err(err) = entry.dispose_async().await {
                                fiber.report_error(err);
                            }
                        }
                    });
                    join_all(futs).await;
                }
                Ok(())
            };

            if let Err(err) = run_with_timeout(
                self,
                unload_fut,
                dispose_timeout,
                sleep,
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
            let is_fulfilled = matches!(
                data.pending_updates.last(),
                Some(PendingUpdate {
                    validation: ValidationState::Fulfilled { .. },
                    ..
                })
            );
            if !is_fulfilled {
                return false;
            }
            let mut winning = data.pending_updates.pop().unwrap();
            let superseded = data.pending_updates.drain_ordered();
            data.validation = winning.validation.clone();
            let raw = data.validation.raw();
            (superseded, winning.tx.take(), raw)
        };

        for mut earlier in superseded {
            if let Some(tx) = earlier.tx.take() {
                let _ = tx.send(Err(CoreError::UpdateSuperseded(
                    UpdateSupersededError::new(),
                )));
            }
        }
        if let Some(cb) = &self.inner.options.commit
            && let Err(payload) =
                std::panic::catch_unwind(AssertUnwindSafe(|| cb(self, &committed_raw)))
        {
            self.report_error(CoreError::from_panic(payload, "fiber commit hook"));
        }
        if let Some(tx) = winning_tx {
            let _ = tx.send(Ok(()));
        }
        true
    }

    #[inline]
    fn needs_async_validation(&self) -> bool {
        if self.inner.options.config.is_some() {
            return true;
        }
        self.runtime()
            .is_some_and(|rt| rt.spec.config_validator.is_some())
    }

    fn validate_config(&self) {
        if !self.needs_async_validation() {
            let waker = {
                let mut data = write(&self.inner.data);
                if data.disposed {
                    return;
                }
                let raw = match &data.validation {
                    ValidationState::Pending { raw, .. } => Arc::clone(raw),
                    _ => return,
                };
                data.validation = ValidationState::Fulfilled {
                    raw: Arc::clone(&raw),
                    value: raw,
                };
                if data.pending_updates.is_empty() {
                    data.config_waker.take()
                } else {
                    None
                }
            };
            if let Some(w) = waker {
                w.wake();
            }
            return;
        }
        let (raw, generation) = {
            let data = read(&self.inner.data);
            match &data.validation {
                ValidationState::Pending { raw, generation } => (Arc::clone(raw), *generation),
                _ => return,
            }
        };
        let fiber = self.clone();
        self.inner.root.scheduler.spawn(Box::pin(async move {
            let result = fiber.run_validation(Arc::clone(&raw)).await;
            let waker = {
                let mut data = write(&fiber.inner.data);
                let still_same = !data.disposed
                    && matches!(data.validation, ValidationState::Pending { generation: g, .. } if g == generation);
                if !still_same {
                    return;
                }
                data.validation = match result {
                    Ok(value) => ValidationState::Fulfilled { raw, value },
                    Err(reason) => ValidationState::Rejected { raw, reason },
                };
                if data.pending_updates.is_empty() {
                    data.config_waker.take()
                } else {
                    None
                }
            };
            if let Some(w) = waker {
                w.wake();
            }
        }));
    }

    fn validate_update(&self, update_id: u64, generation: u64, raw: Arc<dyn Any + Send + Sync>) {
        if !self.needs_async_validation() {
            let (should_wake, should_advance) = {
                let mut data = write(&self.inner.data);
                if data.disposed {
                    return;
                }
                let Some(entry) = data.pending_updates.get_mut(update_id) else {
                    return;
                };
                let same_gen = matches!(
                    entry.validation,
                    ValidationState::Pending { generation: g, .. } if g == generation
                );
                if !same_gen {
                    return;
                }
                entry.validation = ValidationState::Fulfilled {
                    raw: Arc::clone(&raw),
                    value: raw,
                };

                if let Some(last) = data.pending_updates.last() {
                    if matches!(last.validation, ValidationState::Pending { .. }) {
                        (None, false)
                    } else if let Some(w) = data.config_waker.take() {
                        (Some(w), false)
                    } else {
                        (None, true)
                    }
                } else if !matches!(data.validation, ValidationState::Pending { .. }) {
                    (data.config_waker.take(), false)
                } else {
                    (None, false)
                }
            };
            if let Some(w) = should_wake {
                w.wake();
            }
            if should_advance {
                self.advance(None);
            }
            return;
        }
        let fiber = self.clone();
        self.inner.root.scheduler.spawn(Box::pin(async move {
            let result = fiber.run_validation(Arc::clone(&raw)).await;
            let (rejected_tx, should_wake, should_advance) = {
                let mut data = write(&fiber.inner.data);
                if data.disposed {
                    return;
                }
                let Some(entry) = data.pending_updates.get_mut(update_id) else {
                    return;
                };
                let same_gen = matches!(
                    entry.validation,
                    ValidationState::Pending { generation: g, .. } if g == generation
                );
                if !same_gen {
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

                let (should_wake, should_advance) = if let Some(last) = data.pending_updates.last()
                {
                    if matches!(last.validation, ValidationState::Pending { .. }) {
                        (None, false)
                    } else if let Some(w) = data.config_waker.take() {
                        (Some(w), false)
                    } else {
                        (None, true)
                    }
                } else if !matches!(data.validation, ValidationState::Pending { .. }) {
                    (data.config_waker.take(), false)
                } else {
                    (None, false)
                };

                (rejected_tx, should_wake, should_advance)
            };

            if let Some((tx, reason)) = rejected_tx {
                let _ = tx.send(Err(reason));
            }
            if let Some(w) = should_wake {
                w.wake();
            }
            if should_advance {
                fiber.advance(None);
            }
        }));
    }

    async fn run_validation(
        &self,
        raw: Arc<dyn Any + Send + Sync>,
    ) -> Result<Arc<dyn Any + Send + Sync>, CoreError> {
        let runtime = self.runtime();
        let Some(runtime) = runtime else {
            return Ok(raw);
        };
        let validator = runtime.spec.config_validator.clone();
        let validate: ValidateFn = Arc::new(move |cfg| match &validator {
            Some(v) => v(cfg),
            None => Box::pin(async move { Ok(cfg) }),
        });

        let fut = match std::panic::catch_unwind(AssertUnwindSafe(|| {
            if let Some(hook) = &self.inner.options.config {
                hook(self.clone(), raw, validate)
            } else {
                validate(raw)
            }
        })) {
            Ok(fut) => fut,
            Err(payload) => return Err(CoreError::from_panic(payload, "config validator")),
        };
        match AssertUnwindSafe(fut).catch_unwind().await {
            Ok(res) => res,
            Err(payload) => Err(CoreError::from_panic(payload, "config validator")),
        }
    }

    fn emit_fiber_event(&self) {
        if let Err(err) = self
            .ctx()
            .components()
            .events()
            .emit::<FiberLifecycleEvent>(self)
        {
            self.report_error(CoreError::Aggregate(err));
        }
    }

    fn emit_replace_event(&self) {
        if let Err(err) = self.ctx().components().events().emit::<ReplaceEvent>(self) {
            self.report_error(CoreError::Aggregate(err));
        }
    }

    fn emit_status_event(&self, old_state: FiberState) {
        let change = StatusChange {
            fiber: self.clone(),
            old_state,
        };
        if let Err(err) = self
            .ctx()
            .components()
            .events()
            .emit::<StatusEvent>(&change)
        {
            self.report_error(CoreError::Aggregate(err));
        }
    }

    fn report_error(&self, error: CoreError) {
        self.ctx().components().report_error(self, error);
    }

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

    #[doc(hidden)]
    pub fn inertia_waiter_count(&self) -> usize {
        read(&self.inner.data).inertia_waiters.len()
    }

    #[doc(hidden)]
    pub fn task_waiter_count(&self) -> usize {
        read(&self.inner.data).task_waiters.len()
    }

    #[doc(hidden)]
    pub fn release_waiter_count(&self) -> usize {
        read(&self.inner.data).release_waiters.len()
    }

    #[doc(hidden)]
    pub fn disposable_count(&self) -> usize {
        read(&self.inner.data).disposables.len()
    }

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

    #[doc(hidden)]
    pub fn local_admission_rebuilds(&self) -> usize {
        self.inner.local_admission_rebuilds.load(Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn local_admission_reads(&self) -> usize {
        self.inner.local_admission_reads.load(Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn name_cache_misses(&self) -> usize {
        self.inner.name_cache_misses.load(Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn has_cached_named_admission(&self, name: &str) -> bool {
        read(&self.inner.admission_cache).named.contains_key(name)
    }

    #[doc(hidden)]
    pub fn service_epoch(&self, name: &str) -> u64 {
        self.service_epoch_counter(name).load(Ordering::Acquire)
    }

    #[doc(hidden)]
    pub fn child_count(&self) -> usize {
        self.inner.child_count.load(Ordering::Acquire)
    }

    #[doc(hidden)]
    pub fn self_epoch(&self) -> u64 {
        self.inner.self_epoch.load(Ordering::Acquire)
    }
}

static NEXT_UPDATE_ID: AtomicU64 = AtomicU64::new(1);

impl Fiber {
    pub(crate) fn new_root(root: Arc<RootState>) -> Self {
        static UNIT_CFG: OnceLock<Arc<dyn Any + Send + Sync>> = OnceLock::new();
        static ROOT_NAME: OnceLock<Arc<str>> = OnceLock::new();
        static EMPTY_COMMITTED: OnceLock<Arc<FastHashMap<String, Arc<ServiceImpl>>>> =
            OnceLock::new();

        let initial_cfg = Arc::clone(UNIT_CFG.get_or_init(|| Arc::new(())));
        let root_name = Arc::clone(ROOT_NAME.get_or_init(|| Arc::from("root")));
        let empty_committed =
            Arc::clone(EMPTY_COMMITTED.get_or_init(|| Arc::new(FastHashMap::default())));
        let name_epoch = root.runtime_name_epoch.load(Ordering::Acquire);
        let inner = Arc::new(FiberInner {
            id: 0,
            root,
            events: Arc::new(EventEmitterInner::new("ctx.fiber")),
            options: FiberOptions::default(),
            use_root_deadlines: cfg!(not(target_arch = "wasm32")),
            base_scope: OnceLock::new(),
            parent: OnceLock::new(),
            isolated_from_parent: FastHashMap::default(),
            state_cell: Arc::new(AtomicFiberState::new(FiberState::Active)),
            generation: AtomicU64::new(1),
            disposed: AtomicBool::new(false),
            name_cache: RwLock::new(CachedFiberName {
                epoch: name_epoch,
                name: root_name,
            }),
            local_admission: RwLock::new(LocalAdmission {
                initialized: true,
                own_provisions: FastHashMap::default(),
                own_inject: FastHashMap::default(),
            }),
            admission_cache: RwLock::new(AdmissionCache::default()),
            self_epoch: AtomicU64::new(1),
            child_count: AtomicUsize::new(0),
            child_registered: AtomicBool::new(false),
            data: RwLock::new(FiberData {
                disposed: false,
                state: FiberState::Active,
                has_inertia: false,
                inertia_waiters: Vec::new(),
                failure: None,
                epoch: 0,
                generation: 1,
                runtime: None,
                validation: ValidationState::Fulfilled {
                    raw: Arc::clone(&initial_cfg),
                    value: initial_cfg,
                },
                validation_gen: 0,
                pending_updates: PendingUpdateList::new(),
                config_waker: None,
                inject: Inject::empty(),
                staged: FastHashMap::default(),
                committed: Some(empty_committed),
                provisions: FastHashMap::default(),
                release_waiters: Vec::new(),
                disposables: BTreeMap::new(),
                signal: None,
                active_tasks: 0,
                task_waiters: Vec::new(),
                ctx: None,
                root_ctx: None,
                parent_disposer: None,
            }),
            local_admission_rebuilds: AtomicUsize::new(0),
            local_admission_reads: AtomicUsize::new(0),
            name_cache_misses: AtomicUsize::new(0),
        });
        Self { inner }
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
        config: Arc<dyn Any + Send + Sync>,
        inject: Inject,
        runtime: Arc<ComponentRuntime>,
        options: FiberOptions,
    ) -> Result<Self, CoreError> {
        let root = Arc::clone(&parent.inner.root);
        let (options, use_root_deadlines) = root.resolve_fiber_options(options);
        let id = root.components.allocate_id();
        let name_epoch = root.runtime_name_epoch.load(Ordering::Acquire);
        let cached_name = match runtime.name() {
            Some(name) => Arc::from(name),
            None => parent.fiber().name_arc(),
        };
        let parent_cell = OnceLock::new();
        let _ = parent_cell.set(parent.clone());
        let isolated_from_parent = Self::compute_isolated_from_parent(&parent);
        let fiber = Self {
            inner: Arc::new(FiberInner {
                id,
                root: Arc::clone(&root),
                events: Arc::new(EventEmitterInner::new("ctx.fiber")),
                options,
                use_root_deadlines,
                base_scope: OnceLock::new(),
                parent: parent_cell,
                isolated_from_parent,
                state_cell: Arc::new(AtomicFiberState::new(FiberState::Pending)),
                generation: AtomicU64::new(0),
                disposed: AtomicBool::new(false),
                name_cache: RwLock::new(CachedFiberName {
                    epoch: name_epoch,
                    name: cached_name,
                }),
                local_admission: RwLock::new(LocalAdmission::default()),
                admission_cache: RwLock::new(AdmissionCache::default()),
                self_epoch: AtomicU64::new(1),
                child_count: AtomicUsize::new(0),
                child_registered: AtomicBool::new(false),
                data: RwLock::new(FiberData {
                    disposed: false,
                    state: FiberState::Pending,
                    has_inertia: false,
                    inertia_waiters: Vec::new(),
                    failure: None,
                    epoch: 0,
                    generation: 0,
                    runtime: Some(Arc::clone(&runtime)),
                    validation: ValidationState::Pending {
                        raw: Arc::clone(&config),
                        generation: 1,
                    },
                    validation_gen: 1,
                    pending_updates: PendingUpdateList::new(),
                    config_waker: None,
                    inject: Inject::empty(),
                    staged: FastHashMap::default(),
                    committed: None,
                    provisions: FastHashMap::default(),
                    release_waiters: Vec::new(),
                    disposables: BTreeMap::new(),
                    signal: None,
                    active_tasks: 0,
                    task_waiters: Vec::new(),
                    ctx: None,
                    root_ctx: parent.fiber().root_ctx(),
                    parent_disposer: None,
                }),
                local_admission_rebuilds: AtomicUsize::new(0),
                local_admission_reads: AtomicUsize::new(0),
                name_cache_misses: AtomicUsize::new(0),
            }),
        };

        let fiber_ctx = parent.with_fiber(fiber.clone());
        let _ = fiber
            .inner
            .base_scope
            .set(BaseContextScope::from_context(&fiber_ctx));
        write(&fiber.inner.data).ctx = Some(fiber_ctx);

        let fiber_for_setup = fiber.clone();
        let parent_fiber_for_setup = parent.fiber().clone();
        let disposer = parent.fiber().effect_in_context(
            &parent,
            move || {
                parent_fiber_for_setup.register_child(&fiber_for_setup);
                runtime.add_fiber(fiber_for_setup.clone());
                fiber_for_setup.inner.root.components.register_fiber_deps(
                    &fiber_for_setup,
                    &inject,
                    &runtime,
                );
                fiber_for_setup.init_inject_internal(inject);
                fiber_for_setup.emit_fiber_event();
                fiber_for_setup.validate_config();
                fiber_for_setup.advance_inactive();
                fiber_for_setup.ensure_local_admission_initialized();

                let fiber_for_dispose = fiber_for_setup.clone();
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        fiber_for_dispose.perform_child_dispose().await;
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
                // Still wait for inertia if already marked disposed.
                (Vec::new(), Vec::new(), None)
            } else {
                data.disposed = true;
                self.inner.disposed.store(true, Ordering::Release);
                let pending = data.pending_updates.drain_ordered();
                let inject_names = data.inject.names();
                let runtime_opt = data.runtime.clone();
                (pending, inject_names, runtime_opt)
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
            self.emit_fiber_event();
            self.bump();
            if let Some(cb) = &self.inner.options.dispose
                && let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| cb(self)))
            {
                self.report_error(CoreError::from_panic(payload, "fiber dispose hook"));
            }
        }

        self.wait_inertia().await;
        let dropped_data = {
            let initial_cfg: Arc<dyn Any + Send + Sync> = Arc::new(());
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
                        raw: Arc::clone(&initial_cfg),
                        value: initial_cfg,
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
        let dropped_cache = {
            let mut cache = write(&self.inner.admission_cache);
            std::mem::take(&mut *cache)
        };
        drop(dropped_cache);
        drop(dropped_local);
        drop(dropped_data);
        if let Some(scope) = self.inner.base_scope.get() {
            self.inner
                .root
                .prune_dead_service_epochs(scope.isolate_named());
        }
    }

    /// Unique identifier within the component registry (`0` for the root fiber).
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Returns whether this is the root fiber (`id == 0`).
    pub fn is_root(&self) -> bool {
        self.inner.id == 0
    }

    /// Returns the immutable acyclic base scope of this fiber without locking.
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

    /// Returns the context owned by this fiber.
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

    /// Returns the parent context on which this fiber was instantiated (`None` for root).
    #[inline]
    pub fn parent(&self) -> Option<Context> {
        self.inner.parent.get().cloned()
    }

    #[inline]
    pub(crate) fn parent_fiber(&self) -> Option<&Fiber> {
        self.inner.parent.get().map(Context::fiber)
    }

    /// Returns the shared [`ComponentRuntime`], or `None` for the root fiber.
    pub fn runtime(&self) -> Option<Arc<ComponentRuntime>> {
        read(&self.inner.data).runtime.clone()
    }

    /// Cached display name inherited from the nearest named ancestor fiber, or `"root"`,
    /// returned as a cheap `Arc<str>` clone without allocating a `String`.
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

        let mut cursor: &FiberInner = &self.inner;
        let mut stale_chain: Vec<&FiberInner> = Vec::new();
        let resolved: Arc<str> = loop {
            if !stale_chain.is_empty() {
                let cache = read(&cursor.name_cache);
                if cache.epoch == current_epoch {
                    break Arc::clone(&cache.name);
                }
            }
            {
                let data = read(&cursor.data);
                if let Some(name) = data.runtime.as_deref().and_then(ComponentRuntime::name) {
                    stale_chain.push(cursor);
                    break Arc::from(name);
                }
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

    /// Display name inherited from the nearest named ancestor fiber, or `"root"`.
    pub fn name(&self) -> String {
        self.name_arc().to_string()
    }

    /// Returns the current raw configuration retained for this fiber.
    pub fn config(&self) -> Arc<dyn Any + Send + Sync> {
        read(&self.inner.data).validation.raw()
    }

    /// Returns the current [`Inject`] declaration of this fiber.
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

    /// Current [`FiberState`] of this fiber.
    pub fn state(&self) -> FiberState {
        self.inner.state_cell.load()
    }

    /// Snapshot of the current lifecycle state and associated data.
    pub fn snapshot(&self) -> FiberSnapshot {
        let data = read(&self.inner.data);
        match data.state {
            FiberState::Pending => {
                let mut missing: Vec<String> = data
                    .inject
                    .entries
                    .iter()
                    .filter(|(name, entry)| entry.required && !data.staged.contains_key(*name))
                    .map(|(name, _)| name.clone())
                    .collect();
                missing.sort();
                FiberSnapshot::Pending { missing }
            }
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

    /// Returns whether this fiber has a lifecycle phase in flight (`Loading`, `Updating`, or `Unloading`).
    pub fn has_inertia(&self) -> bool {
        read(&self.inner.data).has_inertia
    }

    /// Whether this fiber is in a running state (`Loading`, `Active`, or `Updating`) and not disposed.
    #[inline]
    pub fn is_running(&self) -> bool {
        !self.inner.disposed.load(Ordering::Acquire)
            && matches!(
                self.inner.state_cell.load(),
                FiberState::Loading | FiberState::Active | FiberState::Updating
            )
    }

    /// Whether this fiber is in a ready state that provides services (`Active` or `Updating`).
    #[inline]
    pub fn is_ready(&self) -> bool {
        matches!(self.state(), FiberState::Active | FiberState::Updating)
    }

    /// Returns the monotonic activation generation counter of this fiber.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// Returns `Err(FiberError::new(FiberErrorCode::NotRunning))` if this fiber is not running.
    #[inline]
    pub fn assert_running(&self) -> Result<(), FiberError> {
        if self.is_running() {
            Ok(())
        } else {
            Err(FiberError::new(FiberErrorCode::NotRunning))
        }
    }

    /// Verifies that this fiber is running AND its active generation matches `generation`.
    #[inline]
    pub fn assert_running_generation(&self, generation: u64) -> Result<(), FiberError> {
        if !self.is_running() {
            return Err(FiberError::new(FiberErrorCode::NotRunning));
        }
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

    /// Returns the [`EventEmitter`] for fiber-local events (`update`).
    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.ctx(), Arc::clone(&self.inner.events))
    }

    /// Subscribes an async cascade listener to this fiber's `update` event.
    /// Calling `next()` marks the fiber for restart; omitting `next()` applies the update in place.
    pub fn on_update<F>(&self, listener: F) -> Result<Disposable, CoreError>
    where
        F: Fn(
                Arc<dyn Any + Send + Sync>,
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

    /// Waits for all in-flight lifecycle phases to finish and returns the settled [`FiberSnapshot`].
    pub fn settle(&self) -> SettleFuture {
        SettleFuture {
            fiber: self.clone(),
        }
    }

    /// Waits until the fiber settles and checks that it reached [`FiberState::Active`],
    /// matching `await fiber` in JavaScript Cordis.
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
                    Some(diag) => FiberError::pending_with_details(
                        Some(diag.name),
                        diag.missing,
                        diag.suggestions,
                        diag.cycle,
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

    /// Disposes this fiber (or restarts the root fiber) and resolves once teardown completes.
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

    /// Schedules a reload of this fiber with its current configuration.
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

    /// Queues a configuration update for this fiber and returns a future that settles
    /// when the update is accepted, rejected by validation, or superseded (`UpdateSupersededError`).
    pub fn update(&self, config: Arc<dyn Any + Send + Sync>) -> UpdateFuture {
        let (tx, rx) = oneshot();
        let disposed = {
            let data = read(&self.inner.data);
            data.disposed
        };
        if disposed {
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

    /// Replaces the dependency declaration of this fiber.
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
        let old_runtime = {
            let mut data = write(&self.inner.data);
            data.runtime.replace(Arc::clone(&runtime))
        };
        let old_name = old_runtime.as_deref().and_then(ComponentRuntime::name);
        let new_name = runtime.name();
        if old_name != new_name {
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
        self.emit_replace_event();

        let (raw_cfg, pending_to_revalidate) = {
            let mut data = write(&self.inner.data);
            let raw_cfg = data.validation.raw();
            data.validation_gen += 1;
            let cfg_gen = data.validation_gen;
            data.validation = ValidationState::Pending {
                raw: Arc::clone(&raw_cfg),
                generation: cfg_gen,
            };
            let mut list = Vec::new();
            let mut next_gen = data.validation_gen;
            data.pending_updates.for_each_mut(|upd| {
                next_gen += 1;
                let ugen = next_gen;
                let uraw = upd.validation.raw();
                upd.validation = ValidationState::Pending {
                    raw: Arc::clone(&uraw),
                    generation: ugen,
                };
                list.push((upd.id, ugen, uraw));
            });
            data.validation_gen = next_gen;
            data.failure = None;
            (raw_cfg, list)
        };
        let _ = raw_cfg;
        self.validate_config();
        for (uid, ugen, uraw) in pending_to_revalidate {
            self.validate_update(uid, ugen, uraw);
        }
        self.bump();
    }

    /// Returns the [`AbortSignal`] for the current execution of this fiber,
    /// aborted as soon as the fiber leaves its running state.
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

    /// Runs `fut` as an active task on this fiber, delaying effect disposal during
    /// unloading until the task settles.
    pub fn task<T, Fut>(&self, fut: Fut) -> Result<BoxFuture<'static, T>, FiberError>
    where
        T: Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
    {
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

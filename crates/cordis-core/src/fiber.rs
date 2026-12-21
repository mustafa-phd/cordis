//! Fiber lifecycle machine, effect tracking, abort signals, and admission overlays.

use crate::component::{
    ComponentRuntime, FiberLifecycleEvent, Inject, ReplaceEvent, StatusChange, StatusEvent,
};
use crate::context::{BaseContextScope, Context, RealmId, RootState, track_active_shutdown};
use crate::diagnostics::{Place, Timestamp};
use crate::error::{CoreError, FiberError, FiberErrorCode, UpdateSupersededError};
use crate::events::{AsyncCascadeMode, EventEmitter, EventEmitterInner, EventKey, EventOptions};
use crate::lock::{lock, read, write};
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
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

enum AbortListener {
    Plain(Box<dyn FnOnce() + Send>),
    WithReason(Box<dyn FnOnce(&str) + Send>),
}

impl AbortListener {
    fn invoke(self, reason: &str) {
        match self {
            Self::Plain(f) => f(),
            Self::WithReason(f) => f(reason),
        }
    }
}

enum ListenerSlot {
    Occupied {
        generation: u64,
        listener: AbortListener,
    },
    Vacant {
        generation: u64,
        next_free: Option<usize>,
    },
}

struct AbortListenerSlab {
    slots: Vec<ListenerSlot>,
    free_head: Option<usize>,
    len: usize,
}

impl AbortListenerSlab {
    fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_head: None,
            len: 0,
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn insert(&mut self, listener: AbortListener) -> (usize, u64) {
        if let Some(index) = self.free_head {
            let (generation, next_free) = match &self.slots[index] {
                ListenerSlot::Vacant {
                    generation,
                    next_free,
                } => (*generation, *next_free),
                ListenerSlot::Occupied { .. } => {
                    unreachable!("free_head must point to a vacant slab slot")
                }
            };
            self.free_head = next_free;
            self.slots[index] = ListenerSlot::Occupied {
                generation,
                listener,
            };
            self.len += 1;
            (index, generation)
        } else {
            let index = self.slots.len();
            let generation = 1;
            self.slots.push(ListenerSlot::Occupied {
                generation,
                listener,
            });
            self.len += 1;
            (index, generation)
        }
    }

    fn remove(&mut self, index: usize, generation: u64) -> Option<AbortListener> {
        let slot = self.slots.get_mut(index)?;
        match slot {
            ListenerSlot::Occupied {
                generation: slot_gen,
                ..
            } if *slot_gen == generation => {
                let next_gen = slot_gen.wrapping_add(1);
                let prev = std::mem::replace(
                    slot,
                    ListenerSlot::Vacant {
                        generation: next_gen,
                        next_free: self.free_head,
                    },
                );
                self.free_head = Some(index);
                self.len -= 1;
                match prev {
                    ListenerSlot::Occupied { listener, .. } => Some(listener),
                    ListenerSlot::Vacant { .. } => None,
                }
            }
            _ => None,
        }
    }

    fn drain(&mut self) -> Vec<AbortListener> {
        self.free_head = None;
        let count = self.len;
        self.len = 0;
        let slots = std::mem::take(&mut self.slots);
        let mut listeners = Vec::with_capacity(count);
        for slot in slots {
            if let ListenerSlot::Occupied { listener, .. } = slot {
                listeners.push(listener);
            }
        }
        listeners
    }
}

struct AbortInner {
    aborted: AtomicBool,
    reason: Mutex<Option<String>>,
    listeners: Mutex<AbortListenerSlab>,
    wakers: Mutex<Vec<Waker>>,
}

/// RAII guard returned by scoped [`AbortSignal`] listener registration APIs.
///
/// Dropping an [`AbortSubscription`] unregisters the associated abort listener
/// in O(1) time. Call [`AbortSubscription::detach`] to keep the listener
/// registered for the lifetime of the [`AbortSignal`].
#[must_use = "dropping an AbortSubscription unregisters the abort listener; call `.detach()` to keep it registered"]
pub struct AbortSubscription {
    inner: Option<Weak<AbortInner>>,
    slot: usize,
    generation: u64,
}

impl std::fmt::Debug for AbortSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbortSubscription")
            .field("active", &self.inner.is_some())
            .field("slot", &self.slot)
            .field("generation", &self.generation)
            .finish()
    }
}

impl AbortSubscription {
    fn new(inner: Weak<AbortInner>, slot: usize, generation: u64) -> Self {
        Self {
            inner: Some(inner),
            slot,
            generation,
        }
    }

    fn inert() -> Self {
        Self {
            inner: None,
            slot: 0,
            generation: 0,
        }
    }

    /// Detaches this subscription so the listener remains registered until the
    /// [`AbortSignal`] aborts or is dropped.
    pub fn detach(mut self) {
        self.inner = None;
    }
}

impl Drop for AbortSubscription {
    fn drop(&mut self) {
        let Some(weak) = self.inner.take() else {
            return;
        };
        let Some(inner) = weak.upgrade() else {
            return;
        };
        // Drop any removed listener outside the slab mutex to avoid re-entrant deadlocks.
        let removed = lock(&inner.listeners).remove(self.slot, self.generation);
        drop(removed);
    }
}

/// Abort signal for a single execution of a [`Fiber`] or standalone [`AbortController`],
/// aborted as soon as the fiber leaves its running state or the controller is triggered.
#[derive(Clone)]
pub struct AbortSignal {
    inner: Arc<AbortInner>,
}

impl std::fmt::Debug for AbortSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbortSignal")
            .field("aborted", &self.is_aborted())
            .finish()
    }
}

impl AbortSignal {
    fn new() -> Self {
        Self {
            inner: Arc::new(AbortInner {
                aborted: AtomicBool::new(false),
                reason: Mutex::new(None),
                listeners: Mutex::new(AbortListenerSlab::new()),
                wakers: Mutex::new(Vec::new()),
            }),
        }
    }

    fn already_aborted() -> Self {
        Self {
            inner: Arc::new(AbortInner {
                aborted: AtomicBool::new(true),
                reason: Mutex::new(None),
                listeners: Mutex::new(AbortListenerSlab::new()),
                wakers: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Returns whether this signal has been aborted.
    pub fn is_aborted(&self) -> bool {
        self.inner.aborted.load(Ordering::SeqCst)
    }

    /// Returns the optional abort reason string recorded when this signal was aborted.
    pub fn reason(&self) -> Option<String> {
        lock(&self.inner.reason).clone()
    }

    /// Returns the number of currently registered active abort listeners.
    pub fn listener_count(&self) -> usize {
        lock(&self.inner.listeners).len()
    }

    /// Checks whether two signals refer to the exact same execution controller.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Registers a scoped listener invoked when this signal aborts (or immediately if already aborted).
    ///
    /// Dropping the returned [`AbortSubscription`] unregisters the listener in O(1) time.
    pub fn on_abort_scoped<F>(&self, listener: F) -> AbortSubscription
    where
        F: FnOnce() + Send + 'static,
    {
        if self.is_aborted() {
            listener();
            return AbortSubscription::inert();
        }
        let mut listener = Some(listener);
        let subscription = {
            let mut listeners = lock(&self.inner.listeners);
            if !self.is_aborted() {
                let (slot, generation) =
                    listeners.insert(AbortListener::Plain(Box::new(listener.take().unwrap())));
                AbortSubscription::new(Arc::downgrade(&self.inner), slot, generation)
            } else {
                AbortSubscription::inert()
            }
        };
        if let Some(f) = listener {
            f();
        }
        subscription
    }

    /// Registers a scoped one-shot listener receiving the abort reason (defaulting to `"aborted"`),
    /// invoked immediately if already aborted or when aborted.
    ///
    /// Dropping the returned [`AbortSubscription`] unregisters the listener in O(1) time.
    pub fn on_abort_with_reason_scoped<F>(&self, listener: F) -> AbortSubscription
    where
        F: FnOnce(&str) + Send + 'static,
    {
        if self.is_aborted() {
            let reason = lock(&self.inner.reason)
                .clone()
                .unwrap_or_else(|| "aborted".to_owned());
            listener(&reason);
            return AbortSubscription::inert();
        }
        let mut listener = Some(listener);
        let subscription = {
            let mut listeners = lock(&self.inner.listeners);
            if !self.is_aborted() {
                let (slot, generation) = listeners.insert(AbortListener::WithReason(Box::new(
                    listener.take().unwrap(),
                )));
                AbortSubscription::new(Arc::downgrade(&self.inner), slot, generation)
            } else {
                AbortSubscription::inert()
            }
        };
        if let Some(f) = listener {
            let reason = lock(&self.inner.reason)
                .clone()
                .unwrap_or_else(|| "aborted".to_owned());
            f(&reason);
        }
        subscription
    }

    /// Registers a listener invoked when this signal aborts (or immediately if already aborted).
    pub fn on_abort<F>(&self, listener: F)
    where
        F: FnOnce() + Send + 'static,
    {
        self.on_abort_scoped(listener).detach();
    }

    /// Registers a one-shot listener receiving the abort reason (defaulting to `"aborted"`),
    /// invoked immediately if already aborted or when aborted.
    pub fn on_abort_with_reason<F>(&self, listener: F)
    where
        F: FnOnce(&str) + Send + 'static,
    {
        self.on_abort_with_reason_scoped(listener).detach();
    }

    /// Returns a future that resolves once this signal is aborted.
    pub fn aborted(&self) -> AbortedFuture {
        AbortedFuture {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Returns a future that resolves with the abort reason (defaulting to `"aborted"`)
    /// once this signal is aborted.
    pub fn aborted_with_reason(&self) -> AbortedReasonFuture {
        AbortedReasonFuture {
            inner: Arc::clone(&self.inner),
        }
    }

    fn trigger(&self) {
        self.trigger_with_reason(None);
    }

    fn trigger_with_reason(&self, reason: Option<String>) {
        let resolved_reason = {
            let mut reason_guard = lock(&self.inner.reason);
            if self.inner.aborted.swap(true, Ordering::SeqCst) {
                return;
            }
            if let Some(reason_str) = reason {
                *reason_guard = Some(reason_str.clone());
                reason_str
            } else {
                "aborted".to_owned()
            }
        };
        let listeners = lock(&self.inner.listeners).drain();
        let wakers = std::mem::take(&mut *lock(&self.inner.wakers));
        for listener in listeners {
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
                listener.invoke(&resolved_reason);
            }));
        }
        for waker in wakers {
            waker.wake();
        }
    }
}

/// Controller that creates and triggers a standalone [`AbortSignal`].
///
/// Useful for request-scoped timeouts or manual cancellation alongside
/// fiber-scoped signals returned by [`Fiber::signal`].
#[derive(Clone, Debug)]
pub struct AbortController {
    signal: AbortSignal,
}

impl AbortController {
    /// Creates a new unaborted [`AbortController`].
    pub fn new() -> Self {
        Self {
            signal: AbortSignal::new(),
        }
    }

    /// Returns a clone of the [`AbortSignal`] controlled by this controller.
    pub fn signal(&self) -> AbortSignal {
        self.signal.clone()
    }

    /// Returns whether this controller has already been aborted.
    pub fn is_aborted(&self) -> bool {
        self.signal.is_aborted()
    }

    /// Aborts the associated [`AbortSignal`], invoking registered listeners
    /// and waking pending [`AbortSignal::aborted`] futures. Calling `abort()`
    /// more than once is idempotent.
    pub fn abort(&self) {
        self.signal.trigger();
    }

    /// Aborts the associated [`AbortSignal`] with an explicit human-readable reason.
    pub fn abort_with_reason(&self, reason: impl Into<String>) {
        self.signal.trigger_with_reason(Some(reason.into()));
    }
}

impl Default for AbortController {
    fn default() -> Self {
        Self::new()
    }
}

/// Future returned by [`AbortSignal::aborted`].
pub struct AbortedFuture {
    inner: Arc<AbortInner>,
}

impl Future for AbortedFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        if self.inner.aborted.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }
        push_waker_dedup(&mut lock(&self.inner.wakers), cx.waker());
        if self.inner.aborted.load(Ordering::SeqCst) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// Future returned by [`AbortSignal::aborted_with_reason`].
pub struct AbortedReasonFuture {
    inner: Arc<AbortInner>,
}

impl Future for AbortedReasonFuture {
    type Output = String;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<String> {
        if self.inner.aborted.load(Ordering::SeqCst) {
            let reason = lock(&self.inner.reason)
                .clone()
                .unwrap_or_else(|| "aborted".to_owned());
            return Poll::Ready(reason);
        }
        push_waker_dedup(&mut lock(&self.inner.wakers), cx.waker());
        if self.inner.aborted.load(Ordering::SeqCst) {
            let reason = lock(&self.inner.reason)
                .clone()
                .unwrap_or_else(|| "aborted".to_owned());
            Poll::Ready(reason)
        } else {
            Poll::Pending
        }
    }
}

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

static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);

/// Diagnostic metadata tree describing registered effects on a [`Fiber`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectMetadata {
    pub label: Option<String>,
    pub children: Vec<EffectMetadata>,
    /// Source call-site location (`file:line:col`) where this effect was registered.
    #[serde(default)]
    pub place: Option<String>,
    /// Timestamp when this effect was registered.
    #[serde(default)]
    pub registered_at: Option<Timestamp>,
}

/// Disposer callback invoked during effect teardown.
pub enum DisposerFn {
    Sync(Box<dyn FnOnce() -> Result<(), CoreError> + Send>),
    Async(Box<dyn FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send>),
}

/// Output returned by a component or `fiber.effect(...)` setup closure.
#[derive(Default)]
pub enum EffectOutput {
    /// No teardown work required.
    #[default]
    None,
    /// A single synchronous or asynchronous disposer.
    Disposer(DisposerFn),
    /// A sequence of child [`Disposable`] handles whose ownership is collected by this effect.
    Children(Vec<Disposable>),
}

impl EffectOutput {
    /// Creates a synchronous disposer effect output.
    pub fn sync<F>(f: F) -> Self
    where
        F: FnOnce() -> Result<(), CoreError> + Send + 'static,
    {
        Self::Disposer(DisposerFn::Sync(Box::new(f)))
    }

    /// Creates an asynchronous disposer effect output.
    pub fn async_disposer<F>(f: F) -> Self
    where
        F: FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static,
    {
        Self::Disposer(DisposerFn::Async(Box::new(f)))
    }

    /// Creates a composite effect output from a list of child [`Disposable`] handles.
    pub fn children(disposables: Vec<Disposable>) -> Self {
        Self::Children(disposables)
    }
}

impl From<()> for EffectOutput {
    fn from(_: ()) -> Self {
        Self::None
    }
}

impl From<Disposable> for EffectOutput {
    fn from(d: Disposable) -> Self {
        Self::Children(vec![d])
    }
}

impl From<Vec<Disposable>> for EffectOutput {
    fn from(ds: Vec<Disposable>) -> Self {
        Self::Children(ds)
    }
}

struct EffectState {
    children: Vec<Arc<EffectEntry>>,
    disposer: Option<DisposerFn>,
    owner_fiber: Option<Weak<FiberInner>>,
}

struct EffectEntry {
    id: u64,
    label: Option<String>,
    place: Place,
    registered_at: Timestamp,
    has_async_subtree: bool,
    disposed: AtomicBool,
    state: Mutex<EffectState>,
}

impl EffectEntry {
    #[inline]
    fn finalize_owner(id: u64, owner_fiber: Option<Weak<FiberInner>>) {
        if let Some(weak_fiber) = owner_fiber
            && let Some(inner) = weak_fiber.upgrade()
        {
            write(&inner.data).disposables.remove(&id);
        }
    }

    #[inline]
    fn run_sync_disposer_fn(disposer: Option<DisposerFn>) -> Result<(), CoreError> {
        if let Some(DisposerFn::Sync(f)) = disposer {
            match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                Ok(res) => res,
                Err(payload) => Err(CoreError::from_panic(payload, "sync disposer")),
            }
        } else {
            Ok(())
        }
    }

    fn metadata(&self) -> EffectMetadata {
        let children = lock(&self.state)
            .children
            .iter()
            .map(|c| c.metadata())
            .collect();
        EffectMetadata {
            label: self.label.clone(),
            children,
            place: Some(self.place.to_string()),
            registered_at: Some(self.registered_at),
        }
    }

    fn has_async_disposer(&self) -> bool {
        if !self.has_async_subtree || self.disposed.load(Ordering::SeqCst) {
            return false;
        }
        let mut stack: Vec<Arc<EffectEntry>> = Vec::new();
        {
            let state = lock(&self.state);
            if matches!(state.disposer.as_ref(), Some(DisposerFn::Async(_))) {
                return true;
            }
            for child in &state.children {
                if child.has_async_subtree && !child.disposed.load(Ordering::SeqCst) {
                    stack.push(Arc::clone(child));
                }
            }
        }
        while let Some(node) = stack.pop() {
            if node.disposed.load(Ordering::SeqCst) {
                continue;
            }
            let state = lock(&node.state);
            if matches!(state.disposer.as_ref(), Some(DisposerFn::Async(_))) {
                return true;
            }
            for child in &state.children {
                if child.has_async_subtree && !child.disposed.load(Ordering::SeqCst) {
                    stack.push(Arc::clone(child));
                }
            }
        }
        false
    }

    fn dispose_sync_only(&self) -> Result<(), CoreError> {
        if self.disposed.load(Ordering::SeqCst) {
            return Ok(());
        }
        if self.has_async_disposer() {
            return Err(CoreError::Fiber(FiberError::new(
                FiberErrorCode::AsyncDisposalRequired,
            )));
        }
        self.dispose_sync_unchecked()
    }

    fn dispose_sync_unchecked(&self) -> Result<(), CoreError> {
        struct DisposeFrame {
            id: u64,
            children: Vec<Arc<EffectEntry>>,
            disposer: Option<DisposerFn>,
            owner_fiber: Option<Weak<FiberInner>>,
        }

        if self.disposed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let (mut root_children, root_disposer, root_owner) = {
            let mut state = lock(&self.state);
            (
                std::mem::take(&mut state.children),
                state.disposer.take(),
                state.owner_fiber.take(),
            )
        };
        let mut first_err: Option<CoreError> = None;

        if !root_children.is_empty() {
            let mut stack: Vec<DisposeFrame> = Vec::new();
            while let Some(child) = root_children.pop() {
                if child.disposed.swap(true, Ordering::SeqCst) {
                    continue;
                }
                let (child_children, child_disposer, child_owner) = {
                    let mut state = lock(&child.state);
                    (
                        std::mem::take(&mut state.children),
                        state.disposer.take(),
                        state.owner_fiber.take(),
                    )
                };
                if child_children.is_empty() {
                    if let Err(err) = Self::run_sync_disposer_fn(child_disposer)
                        && first_err.is_none()
                    {
                        first_err = Some(err);
                    }
                    Self::finalize_owner(child.id, child_owner);
                    continue;
                }
                stack.push(DisposeFrame {
                    id: child.id,
                    children: child_children,
                    disposer: child_disposer,
                    owner_fiber: child_owner,
                });

                while let Some(frame) = stack.last_mut() {
                    if let Some(next_child) = frame.children.pop() {
                        if next_child.disposed.swap(true, Ordering::SeqCst) {
                            continue;
                        }
                        let (next_children, next_disposer, next_owner) = {
                            let mut state = lock(&next_child.state);
                            (
                                std::mem::take(&mut state.children),
                                state.disposer.take(),
                                state.owner_fiber.take(),
                            )
                        };
                        if next_children.is_empty() {
                            if let Err(err) = Self::run_sync_disposer_fn(next_disposer)
                                && first_err.is_none()
                            {
                                first_err = Some(err);
                            }
                            Self::finalize_owner(next_child.id, next_owner);
                        } else {
                            stack.push(DisposeFrame {
                                id: next_child.id,
                                children: next_children,
                                disposer: next_disposer,
                                owner_fiber: next_owner,
                            });
                        }
                    } else if let Some(done) = stack.pop() {
                        if let Err(err) = Self::run_sync_disposer_fn(done.disposer)
                            && first_err.is_none()
                        {
                            first_err = Some(err);
                        }
                        Self::finalize_owner(done.id, done.owner_fiber);
                    }
                }
            }
        }

        if let Err(err) = Self::run_sync_disposer_fn(root_disposer)
            && first_err.is_none()
        {
            first_err = Some(err);
        }
        Self::finalize_owner(self.id, root_owner);
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn dispose_async(self: Arc<Self>) -> BoxFuture<'static, Result<(), CoreError>> {
        Box::pin(async move {
            if self.disposed.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let (children, disposer, owner_fiber) = {
                let mut state = lock(&self.state);
                (
                    std::mem::take(&mut state.children),
                    state.disposer.take(),
                    state.owner_fiber.take(),
                )
            };
            let mut first_err: Option<CoreError> = None;
            // Dispose children in reverse registration order (LIFO).
            for child in children.into_iter().rev() {
                if let Err(err) = child.dispose_async().await
                    && first_err.is_none()
                {
                    first_err = Some(err);
                }
            }
            if let Some(d) = disposer {
                let res = match d {
                    DisposerFn::Sync(f) => match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                        Ok(res) => res,
                        Err(payload) => Err(CoreError::from_panic(payload, "sync disposer")),
                    },
                    DisposerFn::Async(f) => match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                        Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                            Ok(res) => res,
                            Err(payload) => Err(CoreError::from_panic(payload, "async disposer")),
                        },
                        Err(payload) => Err(CoreError::from_panic(payload, "async disposer")),
                    },
                };
                if let Err(err) = res
                    && first_err.is_none()
                {
                    first_err = Some(err);
                }
            }
            Self::finalize_owner(self.id, owner_fiber);
            match first_err {
                Some(err) => Err(err),
                None => Ok(()),
            }
        })
    }
}

/// Handle to a registered effect on a [`Fiber`] that can revert the effect
/// synchronously or asynchronously.
#[derive(Clone)]
pub struct Disposable {
    entry: Arc<EffectEntry>,
    root: Arc<RootState>,
}

impl Disposable {
    /// Returns the unique effect ID.
    pub fn id(&self) -> u64 {
        self.entry.id
    }

    /// Reverts a synchronous effect immediately.
    ///
    /// Returns [`FiberErrorCode::AsyncDisposalRequired`] without mutating the
    /// effect's disposed state if this effect or any undisposed child effect has
    /// an asynchronous disposer, allowing a subsequent [`Disposable::dispose`]
    /// call to perform full teardown.
    pub fn dispose_sync(&self) -> Result<(), CoreError> {
        self.entry.dispose_sync_only()
    }

    /// Reverts the effect asynchronously, driving the root scheduler until complete.
    pub fn dispose(&self) -> DisposeEffectFuture {
        DisposeEffectFuture {
            fut: Arc::clone(&self.entry).dispose_async(),
            root: Arc::clone(&self.root),
        }
    }
}

impl std::fmt::Debug for Disposable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Disposable")
            .field("id", &self.entry.id)
            .field("label", &self.entry.label)
            .finish()
    }
}

/// Future returned by [`Disposable::dispose`].
pub struct DisposeEffectFuture {
    fut: BoxFuture<'static, Result<(), CoreError>>,
    root: Arc<RootState>,
}

impl Future for DisposeEffectFuture {
    type Output = Result<(), CoreError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        self.root.scheduler.poll_pending(cx);
        let res = self.fut.as_mut().poll(cx);
        self.root.scheduler.poll_pending(cx);
        res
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
                    has_async |= d.entry.has_async_subtree;
                    ids.push(d.entry.id);
                    entries.push(d.entry);
                }
                (None, entries, ids, has_async)
            }
        };

        let id = NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed);
        let entry = Arc::new(EffectEntry {
            id,
            label,
            place,
            registered_at,
            has_async_subtree,
            disposed: AtomicBool::new(false),
            state: Mutex::new(EffectState {
                children,
                disposer,
                owner_fiber: Some(Arc::downgrade(&self.inner)),
            }),
        });

        {
            let mut data = write(&self.inner.data);
            for child_id in child_ids {
                data.disposables.remove(&child_id);
            }
            data.disposables.insert(id, Arc::clone(&entry));
        }

        Disposable {
            entry,
            root: Arc::clone(&self.inner.root),
        }
    }

    /// Detaches an effect disposer from this fiber's automatic disposal.
    pub fn leak(&self, disposable: &Disposable) {
        write(&self.inner.data)
            .disposables
            .remove(&disposable.entry.id);
        let _ = lock(&disposable.entry.state).owner_fiber.take();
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

struct WaitInertia {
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

struct WaitRelease {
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

struct WaitTasks {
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
    pub(crate) const fn to_u8(self) -> u8 {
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

    pub(crate) const fn from_u8(raw: u8) -> Self {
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
pub(crate) struct AtomicFiberState(AtomicU8);

impl AtomicFiberState {
    pub(crate) fn new(state: FiberState) -> Self {
        Self(AtomicU8::new(state.to_u8()))
    }

    pub(crate) fn load(&self) -> FiberState {
        FiberState::from_u8(self.0.load(Ordering::Acquire))
    }

    pub(crate) fn store(&self, state: FiberState) {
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
    pending_updates: Vec<PendingUpdate>,
    config_waker: Option<Waker>,

    // Injected services
    inject: Inject,
    staged: HashMap<String, Arc<ServiceImpl>>,
    committed: Option<Arc<HashMap<String, Arc<ServiceImpl>>>>,

    // Provided services indexed by (name, RealmId, impl_id) for sub-linear removal and O(1) latest lookup
    provisions: HashMap<String, HashMap<RealmId, BTreeMap<u64, Arc<ServiceImpl>>>>,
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
    isolated_from_parent: HashMap<String, RealmId>,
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
    #[cfg(test)]
    local_admission_rebuilds: AtomicUsize,
    #[cfg(test)]
    local_admission_reads: AtomicUsize,
    #[cfg(test)]
    name_cache_misses: AtomicUsize,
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
                #[cfg(test)]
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

    fn compute_isolated_from_parent(parent_ctx: &Context) -> HashMap<String, RealmId> {
        let child_isolate = &parent_ctx.inner.isolate_named;
        let parent_base = parent_ctx.fiber().base_scope();
        if Arc::ptr_eq(child_isolate, parent_base.isolate_named()) {
            return HashMap::new();
        }
        let mut isolated = HashMap::new();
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
        #[cfg(test)]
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

        let mut own_inject = HashMap::new();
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

        let mut own_provisions = HashMap::new();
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

    pub(crate) fn add_provision(&self, impl_: Arc<ServiceImpl>) {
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

    pub(crate) fn remove_provision(&self, impl_id: u64, name: &str, isolate: RealmId) {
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

    pub(crate) fn find_provision(
        &self,
        name: &str,
        key: Option<RealmId>,
    ) -> Option<Arc<ServiceImpl>> {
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

    fn has_provision_dependents(&self) -> bool {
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
        prev: Option<Arc<HashMap<String, Arc<ServiceImpl>>>>,
        next: Option<Arc<HashMap<String, Arc<ServiceImpl>>>>,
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
            let superseded = std::mem::take(&mut data.pending_updates);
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
                let Some(pos) = data.pending_updates.iter().position(|u| u.id == update_id) else {
                    return;
                };
                let same_gen = matches!(
                    data.pending_updates[pos].validation,
                    ValidationState::Pending { generation: g, .. } if g == generation
                );
                if !same_gen {
                    return;
                }
                data.pending_updates[pos].validation = ValidationState::Fulfilled {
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
                let Some(pos) = data.pending_updates.iter().position(|u| u.id == update_id) else {
                    return;
                };
                let same_gen = matches!(
                    data.pending_updates[pos].validation,
                    ValidationState::Pending { generation: g, .. } if g == generation
                );
                if !same_gen {
                    return;
                }
                let rejected_tx = match result {
                    Ok(value) => {
                        data.pending_updates[pos].validation =
                            ValidationState::Fulfilled { raw, value };
                        None
                    }
                    Err(reason) => {
                        let mut removed = data.pending_updates.remove(pos);
                        removed.tx.take().map(|tx| (tx, reason))
                    }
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

    fn wait_inertia(&self) -> WaitInertia {
        WaitInertia {
            fiber: self.clone(),
        }
    }
}

static NEXT_UPDATE_ID: AtomicU64 = AtomicU64::new(1);

impl Fiber {
    pub(crate) fn new_root(root: Arc<RootState>) -> Self {
        static UNIT_CFG: OnceLock<Arc<dyn Any + Send + Sync>> = OnceLock::new();
        static ROOT_NAME: OnceLock<Arc<str>> = OnceLock::new();
        static EMPTY_COMMITTED: OnceLock<Arc<HashMap<String, Arc<ServiceImpl>>>> = OnceLock::new();

        let initial_cfg = Arc::clone(UNIT_CFG.get_or_init(|| Arc::new(())));
        let root_name = Arc::clone(ROOT_NAME.get_or_init(|| Arc::from("root")));
        let empty_committed = Arc::clone(EMPTY_COMMITTED.get_or_init(|| Arc::new(HashMap::new())));
        let name_epoch = root.runtime_name_epoch.load(Ordering::Acquire);
        let inner = Arc::new(FiberInner {
            id: 0,
            root,
            events: Arc::new(EventEmitterInner::new("ctx.fiber")),
            options: FiberOptions::default(),
            use_root_deadlines: cfg!(not(target_arch = "wasm32")),
            base_scope: OnceLock::new(),
            parent: OnceLock::new(),
            isolated_from_parent: HashMap::new(),
            state_cell: Arc::new(AtomicFiberState::new(FiberState::Active)),
            generation: AtomicU64::new(1),
            disposed: AtomicBool::new(false),
            name_cache: RwLock::new(CachedFiberName {
                epoch: name_epoch,
                name: root_name,
            }),
            local_admission: RwLock::new(LocalAdmission {
                initialized: true,
                own_provisions: HashMap::new(),
                own_inject: HashMap::new(),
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
                pending_updates: Vec::new(),
                config_waker: None,
                inject: Inject::empty(),
                staged: HashMap::new(),
                committed: Some(empty_committed),
                provisions: HashMap::new(),
                release_waiters: Vec::new(),
                disposables: BTreeMap::new(),
                signal: None,
                active_tasks: 0,
                task_waiters: Vec::new(),
                ctx: None,
                root_ctx: None,
                parent_disposer: None,
            }),
            #[cfg(test)]
            local_admission_rebuilds: AtomicUsize::new(0),
            #[cfg(test)]
            local_admission_reads: AtomicUsize::new(0),
            #[cfg(test)]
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
                    pending_updates: Vec::new(),
                    config_waker: None,
                    inject: Inject::empty(),
                    staged: HashMap::new(),
                    committed: None,
                    provisions: HashMap::new(),
                    release_waiters: Vec::new(),
                    disposables: BTreeMap::new(),
                    signal: None,
                    active_tasks: 0,
                    task_waiters: Vec::new(),
                    ctx: None,
                    root_ctx: parent.fiber().root_ctx(),
                    parent_disposer: None,
                }),
                #[cfg(test)]
                local_admission_rebuilds: AtomicUsize::new(0),
                #[cfg(test)]
                local_admission_reads: AtomicUsize::new(0),
                #[cfg(test)]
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
                let pending = std::mem::take(&mut data.pending_updates);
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
        #[cfg(test)]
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
            for upd in &mut data.pending_updates {
                next_gen += 1;
                let ugen = next_gen;
                let uraw = upd.validation.raw();
                upd.validation = ValidationState::Pending {
                    raw: Arc::clone(&uraw),
                    generation: ugen,
                };
                list.push((upd.id, ugen, uraw));
            }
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::component::Component;
    use crate::context::Context;
    use crate::error::{AccessErrorKind, CoreError, FiberErrorCode};
    use crate::lock::{lock, read, write};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context as TaskContext, Poll, Waker};

    #[tokio::test]
    async fn child_fiber_handle_rejects_dispose_sync_and_recovers_with_dispose_await() {
        let root = Context::new();
        let cleaned = Arc::new(AtomicBool::new(false));
        let cleaned_cb = Arc::clone(&cleaned);

        let child = root
            .use_component(
                Component::new(move |_ctx| {
                    let c = Arc::clone(&cleaned_cb);
                    Ok(EffectOutput::sync(move || {
                        c.store(true, Ordering::SeqCst);
                        Ok(())
                    }))
                })
                .with_name("child-plugin"),
            )
            .unwrap();
        child.await_active().await.unwrap();

        let parent_disposer = read(&child.inner.data)
            .parent_disposer
            .clone()
            .expect("child fiber must have a parent_disposer");

        let err = parent_disposer
            .dispose_sync()
            .expect_err("child fiber parent_disposer must reject dispose_sync");
        match err {
            CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::AsyncDisposalRequired),
            other => panic!("expected Fiber(AsyncDisposalRequired), got {other:?}"),
        }

        // Child fiber remains active and undisposed after rejected dispose_sync.
        assert_eq!(child.state(), FiberState::Active);
        assert!(!cleaned.load(Ordering::SeqCst));
        assert!(!parent_disposer.entry.disposed.load(Ordering::SeqCst));

        // Subsequent async dispose runs full teardown.
        parent_disposer.dispose().await.unwrap();
        assert_eq!(child.state(), FiberState::Disposed);
        assert!(cleaned.load(Ordering::SeqCst));
    }

    struct CountingWake(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn custom_futures_deduplicate_repeated_waker_polls() {
        let waker = Waker::from(Arc::new(CountingWake(std::sync::atomic::AtomicUsize::new(
            0,
        ))));
        let mut cx = TaskContext::from_waker(&waker);

        // 1. AbortedFuture
        let signal = AbortSignal::new();
        let mut aborted_fut = signal.aborted();
        for _ in 0..100 {
            assert!(Pin::new(&mut aborted_fut).poll(&mut cx).is_pending());
        }
        assert_eq!(lock(&signal.inner.wakers).len(), 1);

        // 2. SettleFuture & 3. WaitInertia (fiber with inertia)
        let root = Context::new();
        let child = root
            .use_component(Component::new_async(|_ctx| {
                Box::pin(futures_util::future::pending::<
                    Result<EffectOutput, CoreError>,
                >())
            }))
            .unwrap();
        // Drive initial YieldNow so the fiber is actively Loading with inertia.
        let mut settle_fut = child.settle();
        for _ in 0..100 {
            assert!(Pin::new(&mut settle_fut).poll(&mut cx).is_pending());
        }
        assert_eq!(read(&child.inner.data).inertia_waiters.len(), 1);

        let mut wait_inertia = child.wait_inertia();
        for _ in 0..100 {
            assert!(Pin::new(&mut wait_inertia).poll(&mut cx).is_pending());
        }
        assert_eq!(read(&child.inner.data).inertia_waiters.len(), 1);

        // 4. WaitTasks (fiber with an active task)
        let _task = child
            .task(futures_util::future::pending::<()>())
            .expect("loading fiber accepts task");
        let mut wait_tasks = WaitTasks {
            fiber: child.clone(),
        };
        for _ in 0..100 {
            assert!(Pin::new(&mut wait_tasks).poll(&mut cx).is_pending());
        }
        assert_eq!(read(&child.inner.data).task_waiters.len(), 1);

        // 5. WaitRelease (provider fiber with a dependent fiber)
        let provider_root = Context::new();
        provider_root
            .provide_named("dep_svc", Arc::new(1u32))
            .unwrap();
        let consumer = provider_root
            .inject(["dep_svc"], |_ctx| Ok(EffectOutput::None))
            .unwrap();
        // Poll consumer's settle until active so it attaches as a dependent on `dep_svc`.
        let mut consumer_settle = consumer.settle();
        let mut settled = false;
        for _ in 0..10 {
            if Pin::new(&mut consumer_settle).poll(&mut cx).is_ready() {
                settled = true;
                break;
            }
        }
        assert!(settled);
        assert!(provider_root.fiber().has_provision_dependents());
        let mut wait_release = WaitRelease {
            fiber: provider_root.fiber().clone(),
        };
        for _ in 0..100 {
            assert!(Pin::new(&mut wait_release).poll(&mut cx).is_pending());
        }
        assert_eq!(
            read(&provider_root.fiber().inner.data)
                .release_waiters
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn fiber_disposables_btree_preserves_lifo_after_out_of_order_removals() {
        let root = Context::new();
        let order = Arc::new(Mutex::new(Vec::<usize>::new()));

        let mut handles = Vec::new();
        for i in 1..=6 {
            let ord = Arc::clone(&order);
            let d = root
                .effect(
                    move || {
                        Ok(EffectOutput::sync(move || {
                            lock(&ord).push(i);
                            Ok(())
                        }))
                    },
                    Some("item"),
                )
                .unwrap();
            handles.push(d);
        }

        // Remove entries out of order: dispose #3 early, leak #5, dispose #1 early.
        handles[2].dispose_sync().unwrap();
        root.fiber().leak(&handles[4]);
        handles[0].dispose_sync().unwrap();

        // Early disposals recorded 3 then 1; remaining keys in BTreeMap are 2, 4, 6.
        assert_eq!(*lock(&order), vec![3, 1]);
        assert_eq!(read(&root.fiber().inner.data).disposables.len(), 3);

        // Unloading root must dispose remaining entries in strict LIFO order: 6, 4, 2.
        root.fiber().dispose().await.unwrap();
        assert_eq!(*lock(&order), vec![3, 1, 6, 4, 2]);
    }

    #[tokio::test]
    async fn task_guard_drop_and_fiber_ops_recover_from_poisoned_data_lock() {
        let root = Context::new();
        let fiber = root.fiber().clone();

        // Start a fiber task that yields Pending once so TaskGuard is constructed and live.
        let mut task_fut = fiber
            .task(async {
                std::future::pending::<()>().await;
            })
            .unwrap();
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(matches!(task_fut.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(read(&fiber.inner.data).active_tasks, 1);

        // Deliberately poison fiber.inner.data RwLock.
        let poison_fiber = fiber.clone();
        let poison_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = write(&poison_fiber.inner.data);
            panic!("simulated plugin panic while holding fiber data lock");
        }));
        assert!(poison_res.is_err());
        assert!(fiber.inner.data.is_poisoned());

        // Drop the live TaskGuard during panic unwinding: must not double-panic abort.
        let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _live_task = task_fut;
            panic!("unwind while dropping TaskGuard on poisoned fiber lock");
        }));
        assert!(unwind_res.is_err());

        // TaskGuard::drop recovered the poisoned lock and decremented active_tasks.
        assert_eq!(read(&fiber.inner.data).active_tasks, 0);

        // Subsequent fiber operations continue to work normally.
        assert_eq!(fiber.state(), FiberState::Active);
        let ran = Arc::new(AtomicBool::new(false));
        let ran_clone = Arc::clone(&ran);
        let next_task = fiber
            .task(async move {
                ran_clone.store(true, Ordering::SeqCst);
                42_u32
            })
            .unwrap();
        assert_eq!(next_task.await, 42);
        assert!(ran.load(Ordering::SeqCst));

        let disposed = Arc::new(AtomicBool::new(false));
        let disposed_clone = Arc::clone(&disposed);
        root.effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    disposed_clone.store(true, Ordering::SeqCst);
                    Ok(())
                }))
            },
            Some("post-poison-effect"),
        )
        .unwrap();

        fiber.dispose().await.unwrap();
        assert!(disposed.load(Ordering::SeqCst));
    }

    #[test]
    fn abort_slab_reuses_slots_for_10000_scoped_listeners() {
        let controller = AbortController::new();
        let signal = controller.signal();
        let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        for i in 0..10_000usize {
            let fired_clone = Arc::clone(&fired);
            if i % 2 == 0 {
                let sub = signal.on_abort_scoped(move || {
                    fired_clone.fetch_add(1, Ordering::SeqCst);
                });
                assert_eq!(signal.listener_count(), 1);
                drop(sub);
            } else {
                let sub = signal.on_abort_with_reason_scoped(move |_reason| {
                    fired_clone.fetch_add(1, Ordering::SeqCst);
                });
                assert_eq!(signal.listener_count(), 1);
                drop(sub);
            }
            assert_eq!(signal.listener_count(), 0);
        }

        // Sequential register/drop must reuse slot 0 in O(1) without growing the backing vec.
        assert_eq!(lock(&signal.inner.listeners).slots.len(), 1);

        // Batch register, interleaved drop, re-register, then drop all: backing vec stays bounded.
        let mut subs: Vec<Option<AbortSubscription>> = (0..64)
            .map(|_| {
                let fired_clone = Arc::clone(&fired);
                Some(signal.on_abort_scoped(move || {
                    fired_clone.fetch_add(1, Ordering::SeqCst);
                }))
            })
            .collect();
        assert_eq!(signal.listener_count(), 64);
        assert_eq!(lock(&signal.inner.listeners).slots.len(), 64);

        for idx in (0..64).step_by(2) {
            subs[idx].take();
        }
        assert_eq!(signal.listener_count(), 32);

        let mut replacement = Vec::new();
        for _ in 0..32 {
            let fired_clone = Arc::clone(&fired);
            replacement.push(signal.on_abort_with_reason_scoped(move |_| {
                fired_clone.fetch_add(1, Ordering::SeqCst);
            }));
        }
        assert_eq!(signal.listener_count(), 64);
        assert_eq!(lock(&signal.inner.listeners).slots.len(), 64);

        drop(subs);
        drop(replacement);
        assert_eq!(signal.listener_count(), 0);

        controller.abort_with_reason("done");
        assert_eq!(fired.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn abort_slab_stale_generation_guard_never_removes_reused_slot() {
        let controller = AbortController::new();
        let signal = controller.signal();

        let sub_a = signal.on_abort_scoped(|| {});
        let slot_a = sub_a.slot;
        let gen_a = sub_a.generation;
        drop(sub_a);
        assert_eq!(signal.listener_count(), 0);

        let received = Arc::new(Mutex::new(None::<String>));
        let received_clone = Arc::clone(&received);
        let sub_b = signal.on_abort_with_reason_scoped(move |reason| {
            *lock(&received_clone) = Some(reason.to_owned());
        });
        assert_eq!(sub_b.slot, slot_a);
        assert_ne!(sub_b.generation, gen_a);
        assert_eq!(signal.listener_count(), 1);

        // Dropping a stale guard with the old generation must NOT remove sub_b.
        let stale = AbortSubscription::new(Arc::downgrade(&signal.inner), slot_a, gen_a);
        drop(stale);
        assert_eq!(signal.listener_count(), 1);

        controller.abort_with_reason("expected-reason");
        assert_eq!(lock(&received).as_deref(), Some("expected-reason"));
        assert_eq!(signal.listener_count(), 0);
        drop(sub_b);
    }

    #[test]
    fn abort_subscription_drop_inside_callback_is_lock_safe() {
        let controller = AbortController::new();
        let signal = controller.signal();

        let other_slot: Arc<Mutex<Option<AbortSubscription>>> = Arc::new(Mutex::new(None));
        let other_for_cb = Arc::clone(&other_slot);
        let ran = Arc::new(Mutex::new(None::<String>));
        let ran_clone = Arc::clone(&ran);

        let sub1 = signal.on_abort_with_reason_scoped(move |reason| {
            // Dropping another subscription on the same AbortSignal inside the callback must not deadlock.
            let _ = lock(&other_for_cb).take();
            *lock(&ran_clone) = Some(reason.to_owned());
        });
        let sub2 = signal.on_abort_scoped(|| {});
        *lock(&other_slot) = Some(sub2);
        assert_eq!(signal.listener_count(), 2);

        controller.abort_with_reason("reentrant-cancel");
        assert_eq!(lock(&ran).as_deref(), Some("reentrant-cancel"));
        assert_eq!(signal.listener_count(), 0);
        drop(sub1);
    }

    #[test]
    fn abort_on_abort_with_reason_has_no_reference_cycle() {
        let controller = AbortController::new();
        let signal = controller.signal();
        let weak = Arc::downgrade(&signal.inner);

        signal.on_abort_with_reason(|_reason| {});
        signal.on_abort_with_reason_scoped(|_reason| {}).detach();
        assert_eq!(signal.listener_count(), 2);
        assert!(weak.upgrade().is_some());

        drop(signal);
        drop(controller);

        // No strong Arc<AbortInner> cycle exists inside listeners, so AbortInner frees immediately.
        assert_eq!(weak.strong_count(), 0);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn abort_subscription_detach_and_already_aborted_behavior() {
        let controller = AbortController::new();
        let signal = controller.signal();

        let got = Arc::new(Mutex::new(None::<String>));
        let got_clone = Arc::clone(&got);
        signal
            .on_abort_with_reason_scoped(move |reason| {
                *lock(&got_clone) = Some(reason.to_owned());
            })
            .detach();
        assert_eq!(signal.listener_count(), 1);

        controller.abort_with_reason("shutdown");
        assert_eq!(lock(&got).as_deref(), Some("shutdown"));
        assert_eq!(signal.listener_count(), 0);

        let immediate = Arc::new(Mutex::new(None::<String>));
        let immediate_clone = Arc::clone(&immediate);
        let sub = signal.on_abort_with_reason_scoped(move |reason| {
            *lock(&immediate_clone) = Some(reason.to_owned());
        });
        assert_eq!(lock(&immediate).as_deref(), Some("shutdown"));
        assert_eq!(signal.listener_count(), 0);
        drop(sub);
    }

    #[test]
    fn atomic_fiber_state_round_trips_all_seven_variants() {
        let variants = [
            FiberState::Pending,
            FiberState::Loading,
            FiberState::Active,
            FiberState::Failed,
            FiberState::Disposed,
            FiberState::Unloading,
            FiberState::Updating,
        ];
        let cell = AtomicFiberState::new(FiberState::Pending);
        for state in variants {
            cell.store(state);
            assert_eq!(cell.load(), state);
            assert_eq!(FiberState::from_u8(state.to_u8()), state);
        }
    }

    #[tokio::test]
    async fn mount_and_dispose_cycle_uses_at_most_two_dep_graph_writes_and_one_admission_rebuild() {
        let root = Context::new();
        root.provide_named("dep_a", Arc::new(1u32)).unwrap();

        // Reset counter after root setup and initial provision.
        root.inner.root.components.reset_dep_graph_write_count();

        // 1. Satisfied inject path: new_child + load + active + dispose.
        let comp = Component::new(|_ctx| Ok(EffectOutput::None))
            .with_name("single-pass-child")
            .with_inject(["dep_a"]);
        let fiber = root.use_component(comp).unwrap();

        // Registering the child acquires dep_graph write lock exactly once (no duplicate update_fiber_injects)
        // and coalesces initial inject + commit into a single local_admission rebuild.
        assert_eq!(root.inner.root.components.dep_graph_write_count(), 1);
        assert_eq!(
            fiber.inner.local_admission_rebuilds.load(Ordering::Relaxed),
            1
        );

        // Transitioning Loading -> Active does not acquire dep_graph write lock, yet snapshot sees Active.
        fiber.await_active().await.unwrap();
        assert_eq!(root.inner.root.components.dep_graph_write_count(), 1);
        let snap_active = root.dependency_graph();
        let active_node = snap_active
            .nodes
            .iter()
            .find(|n| n.fiber_id == fiber.id())
            .expect("active fiber should be in snapshot");
        assert_eq!(active_node.state, FiberState::Active);

        // Disposing acquires dep_graph write lock once more (dispose_fiber); Unloading -> Disposed
        // transitions do not acquire dep_graph write lock, yet snapshot sees Disposed.
        fiber.dispose().await.unwrap();
        assert_eq!(root.inner.root.components.dep_graph_write_count(), 2);
        let snap_disposed = root.dependency_graph();
        let disposed_node = snap_disposed
            .nodes
            .iter()
            .find(|n| n.fiber_id == fiber.id())
            .expect("disposed fiber should be in snapshot");
        assert_eq!(disposed_node.state, FiberState::Disposed);

        // 2. Pending inject path: new_child still acquires dep_graph write lock once and rebuilds
        // local_admission exactly once.
        root.inner.root.components.reset_dep_graph_write_count();
        let pending_comp = Component::new(|_ctx| Ok(EffectOutput::None))
            .with_name("pending-child")
            .with_inject(["missing_dep"]);
        let pending_fiber = root.use_component(pending_comp).unwrap();
        assert_eq!(root.inner.root.components.dep_graph_write_count(), 1);
        assert_eq!(
            pending_fiber
                .inner
                .local_admission_rebuilds
                .load(Ordering::Relaxed),
            1
        );
        let snap_pending = root.dependency_graph();
        let pending_node = snap_pending
            .nodes
            .iter()
            .find(|n| n.fiber_id == pending_fiber.id())
            .expect("pending fiber should be in snapshot");
        assert_eq!(pending_node.state, FiberState::Pending);

        pending_fiber.dispose().await.unwrap();
        assert_eq!(root.inner.root.components.dep_graph_write_count(), 2);
    }

    #[tokio::test]
    async fn fiber_lifecycle_listener_does_not_observe_uncommitted_injected_dependency() {
        struct InjectedSvc(u32);
        impl Service for InjectedSvc {
            const NAME: &'static str = "injected_svc";
            type Metadata = ();
        }

        let root = Context::new();
        root.provide_named("dep_a", Arc::new(42u32)).unwrap();
        root.provide(Arc::new(InjectedSvc(7))).unwrap();

        let observed = Arc::new(Mutex::new(Vec::<(
            FiberState,
            Result<u32, AccessErrorKind>,
            Result<u32, AccessErrorKind>,
        )>::new()));
        let observed_clone = Arc::clone(&observed);
        let _sub = root
            .components()
            .on_fiber(move |fiber| {
                let ctx = fiber.ctx();
                let named = ctx
                    .service_named::<u32>("dep_a")
                    .map(|v| *v)
                    .map_err(|e| e.kind);
                let typed = ctx
                    .service::<InjectedSvc>()
                    .map(|v| v.0)
                    .map_err(|e| e.kind);
                lock(&observed_clone).push((fiber.state(), named, typed));
                Ok(())
            })
            .unwrap();

        // Even when all injected dependencies are already provided on the parent, the synchronous
        // FiberLifecycleEvent runs before advance_inactive/try_commit and must not leak them.
        let satisfied_comp = Component::new(|_ctx| Ok(EffectOutput::None))
            .with_name("satisfied-inject-child")
            .with_inject(["dep_a", InjectedSvc::NAME]);
        let satisfied_fiber = root.use_component(satisfied_comp).unwrap();

        assert_eq!(
            *lock(&observed),
            vec![(
                FiberState::Pending,
                Err(AccessErrorKind::InactiveContext),
                Err(AccessErrorKind::InactiveContext),
            )]
        );

        satisfied_fiber.await_active().await.unwrap();
        assert_eq!(
            satisfied_fiber
                .ctx()
                .service_named::<u32>("dep_a")
                .map(|v| *v),
            Ok(42)
        );
        assert_eq!(
            satisfied_fiber.ctx().service::<InjectedSvc>().map(|v| v.0),
            Ok(7)
        );

        // When another dependency is missing, the child stays pending and never leaks dep_a.
        lock(&observed).clear();
        let pending_comp = Component::new(|_ctx| Ok(EffectOutput::None))
            .with_name("pending-inject-child")
            .with_inject(["dep_a", "missing_dep"]);
        let pending_fiber = root.use_component(pending_comp).unwrap();

        assert_eq!(
            *lock(&observed),
            vec![(
                FiberState::Pending,
                Err(AccessErrorKind::InactiveContext),
                Ok(7),
            )]
        );
        assert_eq!(
            pending_fiber
                .ctx()
                .service_named::<u32>("dep_a")
                .map(|v| *v)
                .map_err(|e| e.kind),
            Err(AccessErrorKind::InactiveContext)
        );

        pending_fiber.dispose().await.unwrap();
        satisfied_fiber.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn fiber_lifecycle_listener_does_not_observe_isolated_parent_service() {
        struct IsolatedSvc;
        impl Service for IsolatedSvc {
            const NAME: &'static str = "isolated_svc";
            type Metadata = ();
        }

        let root = Context::new();
        root.provide_named("iso_named", Arc::new(99u32)).unwrap();
        root.provide(Arc::new(IsolatedSvc)).unwrap();

        let observed = Arc::new(Mutex::new(Vec::<(
            FiberState,
            Result<u32, AccessErrorKind>,
            Result<(), AccessErrorKind>,
            bool,
            bool,
        )>::new()));
        let observed_clone = Arc::clone(&observed);
        let _sub = root
            .components()
            .on_fiber(move |fiber| {
                let ctx = fiber.ctx();
                let named = ctx
                    .service_named::<u32>("iso_named")
                    .map(|v| *v)
                    .map_err(|e| e.kind);
                let typed = ctx.service::<IsolatedSvc>().map(|_| ()).map_err(|e| e.kind);
                let get_named = ctx.get_named::<u32>("iso_named").is_some();
                let get_typed = ctx.get_service::<IsolatedSvc>().is_some();
                lock(&observed_clone).push((fiber.state(), named, typed, get_named, get_typed));
                Ok(())
            })
            .unwrap();

        let isolated = root
            .isolate_named("iso_named", None)
            .isolate::<IsolatedSvc>(None);
        let comp = Component::new(|_ctx| Ok(EffectOutput::None)).with_name("isolated-child");
        let fiber = isolated.use_component(comp).unwrap();

        assert_eq!(
            *lock(&observed),
            vec![(
                FiberState::Pending,
                Err(AccessErrorKind::NotInjected),
                Err(AccessErrorKind::NotInjected),
                false,
                false,
            )]
        );

        fiber.await_active().await.unwrap();
        assert_eq!(
            fiber
                .ctx()
                .service_named::<u32>("iso_named")
                .map(|v| *v)
                .map_err(|e| e.kind),
            Err(AccessErrorKind::NotInjected)
        );
        assert_eq!(
            fiber
                .ctx()
                .service::<IsolatedSvc>()
                .map(|_| ())
                .map_err(|e| e.kind),
            Err(AccessErrorKind::NotInjected)
        );
        assert!(fiber.ctx().get_named::<u32>("iso_named").is_none());
        assert!(fiber.ctx().get_service::<IsolatedSvc>().is_none());

        fiber.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn unrelated_sibling_injection_causes_zero_cross_subtree_invalidation() {
        struct DbSvc(u32);
        impl Service for DbSvc {
            const NAME: &'static str = "db_typed";
            type Metadata = ();
        }

        let root = Context::new();
        root.provide_named("db", Arc::new(100u32)).unwrap();
        root.provide(Arc::new(DbSvc(200))).unwrap();

        // Build a deep chain of depth 16 and attach multiple leaves.
        let mut cursor_ctx = root.clone();
        let mut chain = Vec::new();
        for i in 0..16 {
            let f = cursor_ctx
                .use_component(
                    Component::new(|_ctx| Ok(EffectOutput::None)).with_name(format!("chain-{i}")),
                )
                .unwrap();
            f.await_active().await.unwrap();
            cursor_ctx = f.ctx();
            chain.push(f);
        }

        let mut leaves = Vec::new();
        for i in 0..8 {
            let leaf = cursor_ctx
                .use_component(
                    Component::new(|_ctx| Ok(EffectOutput::None)).with_name(format!("leaf-{i}")),
                )
                .unwrap();
            leaf.await_active().await.unwrap();
            leaves.push(leaf);
        }

        // Warm up named and typed admission caches on all leaves.
        for leaf in &leaves {
            let ctx = leaf.ctx();
            assert_eq!(*ctx.service_named::<u32>("db").unwrap(), 100);
            assert_eq!(ctx.service::<DbSvc>().unwrap().0, 200);
        }

        let named_epochs_before: Vec<u64> = leaves
            .iter()
            .map(|leaf| leaf.service_epoch_counter("db").load(Ordering::Acquire))
            .collect();
        let typed_epochs_before: Vec<u64> = leaves
            .iter()
            .map(|leaf| {
                leaf.service_epoch_counter(DbSvc::NAME)
                    .load(Ordering::Acquire)
            })
            .collect();
        let reads_before: Vec<usize> = leaves
            .iter()
            .map(|leaf| leaf.inner.local_admission_reads.load(Ordering::Relaxed))
            .collect();

        // Create an unrelated sibling fiber off root that injects both services.
        let sibling = root
            .use_component(
                Component::new(|_ctx| Ok(EffectOutput::None))
                    .with_name("unrelated-sibling")
                    .with_inject(["db", DbSvc::NAME]),
            )
            .unwrap();
        sibling.await_active().await.unwrap();
        assert_eq!(
            sibling
                .inner
                .local_admission_rebuilds
                .load(Ordering::Relaxed),
            1
        );

        // Unrelated sibling mutation must not bump epochs or cause cache misses on deep leaves.
        for (idx, leaf) in leaves.iter().enumerate() {
            assert_eq!(
                leaf.service_epoch_counter("db").load(Ordering::Acquire),
                named_epochs_before[idx]
            );
            assert_eq!(
                leaf.service_epoch_counter(DbSvc::NAME)
                    .load(Ordering::Acquire),
                typed_epochs_before[idx]
            );
            let ctx = leaf.ctx();
            assert_eq!(*ctx.service_named::<u32>("db").unwrap(), 100);
            assert_eq!(ctx.service::<DbSvc>().unwrap().0, 200);
            assert_eq!(
                leaf.inner.local_admission_reads.load(Ordering::Relaxed),
                reads_before[idx]
            );
        }

        // Mutating an ancestor of the deep leaves (providing a new isolated value on chain[0])
        // invalidates the subtree and is observed immediately without affecting the sibling.
        let sibling_epoch_before = sibling.service_epoch_counter("db").load(Ordering::Acquire);
        let isolated_ctx = chain[0].ctx().isolate_named("db", None);
        let child_under_iso = isolated_ctx
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("iso-sub-child"))
            .unwrap();
        child_under_iso.await_active().await.unwrap();
        assert!(child_under_iso.ctx().get_named::<u32>("db").is_none());
        isolated_ctx.provide_named("db", Arc::new(300u32)).unwrap();
        assert_eq!(
            *child_under_iso.ctx().service_named::<u32>("db").unwrap(),
            300
        );
        assert_eq!(
            sibling.service_epoch_counter("db").load(Ordering::Acquire),
            sibling_epoch_before
        );

        sibling.dispose().await.unwrap();
        chain[0].dispose().await.unwrap();
    }

    #[tokio::test]
    async fn cold_fanout_populates_intermediate_ancestor_caches_in_o_depth_plus_leaves() {
        let root = Context::new();
        root.provide_named("db", Arc::new(42u32)).unwrap();

        let depth = 16usize;
        let fanout = 32usize;

        let mut cursor_ctx = root.clone();
        let mut ancestors = Vec::with_capacity(depth);
        for i in 0..depth {
            let f = cursor_ctx
                .use_component(
                    Component::new(|_ctx| Ok(EffectOutput::None))
                        .with_name(format!("ancestor-{i}")),
                )
                .unwrap();
            f.await_active().await.unwrap();
            cursor_ctx = f.ctx();
            ancestors.push(f);
        }

        let mut leaves = Vec::with_capacity(fanout);
        for i in 0..fanout {
            let leaf = cursor_ctx
                .use_component(
                    Component::new(|_ctx| Ok(EffectOutput::None)).with_name(format!("leaf-{i}")),
                )
                .unwrap();
            leaf.await_active().await.unwrap();
            leaves.push(leaf);
        }

        // Before any leaf resolves "db", intermediate ancestors have empty named caches.
        for anc in &ancestors {
            assert!(!read(&anc.inner.admission_cache).named.contains_key("db"));
            assert_eq!(anc.inner.local_admission_reads.load(Ordering::Relaxed), 0);
        }

        // First leaf walks up the full depth and populates every intermediate ancestor's cache.
        assert_eq!(*leaves[0].ctx().service_named::<u32>("db").unwrap(), 42);
        for anc in &ancestors {
            assert!(read(&anc.inner.admission_cache).named.contains_key("db"));
            assert_eq!(anc.inner.local_admission_reads.load(Ordering::Relaxed), 1);
        }

        // Remaining M - 1 leaves hit the immediate parent's memoized cache without reading
        // `local_admission` on any ancestor again: total ancestor local reads stay O(D).
        for leaf in &leaves[1..] {
            assert_eq!(*leaf.ctx().service_named::<u32>("db").unwrap(), 42);
            assert_eq!(leaf.inner.local_admission_reads.load(Ordering::Relaxed), 1);
        }
        for anc in &ancestors {
            assert_eq!(anc.inner.local_admission_reads.load(Ordering::Relaxed), 1);
        }

        ancestors[0].dispose().await.unwrap();
    }

    #[tokio::test]
    async fn deep_anonymous_fiber_chain_caches_inherited_name_in_o1_with_root_fallback() {
        let depth = 512usize;

        // 1. Deep anonymous chain under root falls back to "root" with zero cache misses.
        let root_anon = Context::new();
        assert_eq!(root_anon.fiber().name(), "root");
        assert_eq!(
            root_anon
                .inner
                .root
                .runtime_name_epoch
                .load(Ordering::Acquire),
            1
        );

        let mut cursor = root_anon.clone();
        let mut anon_fibers = Vec::with_capacity(depth);
        for _ in 0..depth {
            let child = cursor
                .use_component(Component::new(|_ctx| Ok(EffectOutput::None)))
                .unwrap();
            cursor = child.ctx();
            anon_fibers.push(child);
        }
        let anon_leaf = anon_fibers.last().unwrap();
        assert_eq!(anon_leaf.name(), "root");
        assert_eq!(format!("{:?}", anon_leaf.ctx()), "Context <root>");
        assert_eq!(anon_leaf.inner.name_cache_misses.load(Ordering::Relaxed), 0);
        assert_eq!(
            root_anon
                .inner
                .root
                .runtime_name_epoch
                .load(Ordering::Acquire),
            1
        );
        anon_fibers[0].dispose().await.unwrap();

        // 2. Deep anonymous chain under a named ancestor inherits that name in O(1).
        let root_named = Context::new();
        let named_ancestor = root_named
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("service-root"))
            .unwrap();
        let mut cursor = named_ancestor.ctx();
        let mut named_chain = Vec::with_capacity(depth);
        for _ in 0..depth {
            let child = cursor
                .use_component(Component::new(|_ctx| Ok(EffectOutput::None)))
                .unwrap();
            cursor = child.ctx();
            named_chain.push(child);
        }
        let named_leaf = named_chain.last().unwrap();
        assert_eq!(named_leaf.name(), "service-root");
        assert_eq!(format!("{:?}", named_leaf.ctx()), "Context <service-root>");
        for fiber in &named_chain {
            assert_eq!(fiber.inner.name_cache_misses.load(Ordering::Relaxed), 0);
        }
        assert_eq!(
            root_named
                .inner
                .root
                .runtime_name_epoch
                .load(Ordering::Acquire),
            1
        );
        named_ancestor.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn replace_runtime_updates_descendant_names_and_skips_epoch_bump_when_unchanged() {
        let root = Context::new();
        let epoch = || root.inner.root.runtime_name_epoch.load(Ordering::Acquire);
        assert_eq!(epoch(), 1);

        let comp_v1 = Component::new(|_ctx| Ok(EffectOutput::None)).with_name("alpha");
        let ancestor = root.use_component(comp_v1.clone()).unwrap();
        ancestor.await_active().await.unwrap();

        let mut cursor = ancestor.ctx();
        let mut descendants = Vec::new();
        for _ in 0..16 {
            let child = cursor
                .use_component(Component::new(|_ctx| Ok(EffectOutput::None)))
                .unwrap();
            child.await_active().await.unwrap();
            cursor = child.ctx();
            descendants.push(child);
        }
        let leaf = descendants.last().unwrap();
        assert_eq!(ancestor.name(), "alpha");
        assert_eq!(leaf.name(), "alpha");
        assert_eq!(leaf.inner.name_cache_misses.load(Ordering::Relaxed), 0);
        assert_eq!(epoch(), 1);

        // Replacing with the same display name must NOT bump runtime_name_epoch.
        let comp_same_name = Component::new(|_ctx| Ok(EffectOutput::None)).with_name("alpha");
        let replaced = root.components().replace(&comp_v1, comp_same_name.clone());
        assert_eq!(replaced.len(), 1);
        assert_eq!(epoch(), 1);
        assert_eq!(ancestor.name(), "alpha");
        assert_eq!(leaf.name(), "alpha");
        assert_eq!(leaf.inner.name_cache_misses.load(Ordering::Relaxed), 0);

        // Replacing with a new display name bumps runtime_name_epoch once and refreshes descendants.
        let comp_renamed = Component::new(|_ctx| Ok(EffectOutput::None)).with_name("beta");
        let replaced = root
            .components()
            .replace(&comp_same_name, comp_renamed.clone());
        assert_eq!(replaced.len(), 1);
        assert_eq!(epoch(), 2);
        assert_eq!(ancestor.name(), "beta");
        assert_eq!(leaf.name(), "beta");
        assert_eq!(format!("{:?}", leaf.ctx()), "Context <beta>");
        // Subsequent lookups hit the refreshed cache without additional misses.
        let misses_after_refresh = leaf.inner.name_cache_misses.load(Ordering::Relaxed);
        assert_eq!(misses_after_refresh, 1);
        assert_eq!(leaf.name(), "beta");
        assert_eq!(
            leaf.inner.name_cache_misses.load(Ordering::Relaxed),
            misses_after_refresh
        );
        // Intermediate descendants populated during leaf refresh also hit O(1) cache.
        for mid in &descendants[..descendants.len() - 1] {
            assert_eq!(mid.name(), "beta");
            assert_eq!(mid.inner.name_cache_misses.load(Ordering::Relaxed), 0);
        }

        // Replacing named ancestor with an anonymous component falls back to "root".
        let comp_anon = Component::new(|_ctx| Ok(EffectOutput::None));
        let replaced = root.components().replace(&comp_renamed, comp_anon.clone());
        assert_eq!(replaced.len(), 1);
        assert_eq!(epoch(), 3);
        assert_eq!(ancestor.name(), "root");
        assert_eq!(leaf.name(), "root");

        // Replacing anonymous component with another anonymous component does NOT bump epoch.
        let comp_anon_2 = Component::new(|_ctx| Ok(EffectOutput::None));
        let replaced = root.components().replace(&comp_anon, comp_anon_2);
        assert_eq!(replaced.len(), 1);
        assert_eq!(epoch(), 3);
        assert_eq!(ancestor.name(), "root");
        assert_eq!(leaf.name(), "root");

        ancestor.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn isolated_realm_mutations_do_not_invalidate_other_realms() {
        #[derive(Debug)]
        struct IsoSvc(u32);
        impl Service for IsoSvc {
            const NAME: &'static str = "iso_svc";
            type Metadata = ();
        }

        let root = Context::new();
        let root_db_disp = root.provide_named("db", Arc::new(10u32)).unwrap();
        let root_svc_disp = root.provide(Arc::new(IsoSvc(100))).unwrap();

        let iso_a = root.isolate_named("db", None).isolate::<IsoSvc>(None);
        let iso_b = root.isolate_named("db", None).isolate::<IsoSvc>(None);

        let child_a = iso_a
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("tenant-a"))
            .unwrap();
        let child_b = iso_b
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("tenant-b"))
            .unwrap();
        child_a.await_active().await.unwrap();
        child_b.await_active().await.unwrap();

        let child_a_db_disp = child_a.ctx().provide_named("db", Arc::new(20u32)).unwrap();
        let _child_a_svc_disp = child_a.ctx().provide(Arc::new(IsoSvc(200))).unwrap();
        let _child_b_db_disp = child_b.ctx().provide_named("db", Arc::new(30u32)).unwrap();
        let _child_b_svc_disp = child_b.ctx().provide(Arc::new(IsoSvc(300))).unwrap();

        // Warm caches in root and both isolated tenant realms.
        assert_eq!(*root.service_named::<u32>("db").unwrap(), 10);
        assert_eq!(root.service::<IsoSvc>().unwrap().0, 100);
        assert_eq!(*child_a.ctx().service_named::<u32>("db").unwrap(), 20);
        assert_eq!(child_a.ctx().service::<IsoSvc>().unwrap().0, 200);
        assert_eq!(*child_b.ctx().service_named::<u32>("db").unwrap(), 30);
        assert_eq!(child_b.ctx().service::<IsoSvc>().unwrap().0, 300);

        let a_db_epoch = child_a.service_epoch_counter("db").load(Ordering::Acquire);
        let a_svc_epoch = child_a
            .service_epoch_counter(IsoSvc::NAME)
            .load(Ordering::Acquire);
        let b_db_epoch = child_b.service_epoch_counter("db").load(Ordering::Acquire);
        let b_svc_epoch = child_b
            .service_epoch_counter(IsoSvc::NAME)
            .load(Ordering::Acquire);
        let a_reads = child_a.inner.local_admission_reads.load(Ordering::Relaxed);
        let b_reads = child_b.inner.local_admission_reads.load(Ordering::Relaxed);

        // Mutating root realm must not bump isolated realm counters or cause cache misses.
        root_db_disp.dispose().await.unwrap();
        let _root_db_v2 = root.provide_named("db", Arc::new(11u32)).unwrap();
        root_svc_disp.dispose().await.unwrap();
        let _root_svc_v2 = root.provide(Arc::new(IsoSvc(101))).unwrap();

        assert_eq!(*root.service_named::<u32>("db").unwrap(), 11);
        assert_eq!(root.service::<IsoSvc>().unwrap().0, 101);
        assert_eq!(
            child_a.service_epoch_counter("db").load(Ordering::Acquire),
            a_db_epoch
        );
        assert_eq!(
            child_a
                .service_epoch_counter(IsoSvc::NAME)
                .load(Ordering::Acquire),
            a_svc_epoch
        );
        assert_eq!(
            child_b.service_epoch_counter("db").load(Ordering::Acquire),
            b_db_epoch
        );
        assert_eq!(
            child_b
                .service_epoch_counter(IsoSvc::NAME)
                .load(Ordering::Acquire),
            b_svc_epoch
        );
        assert_eq!(*child_a.ctx().service_named::<u32>("db").unwrap(), 20);
        assert_eq!(child_a.ctx().service::<IsoSvc>().unwrap().0, 200);
        assert_eq!(*child_b.ctx().service_named::<u32>("db").unwrap(), 30);
        assert_eq!(child_b.ctx().service::<IsoSvc>().unwrap().0, 300);
        assert_eq!(
            child_a.inner.local_admission_reads.load(Ordering::Relaxed),
            a_reads
        );
        assert_eq!(
            child_b.inner.local_admission_reads.load(Ordering::Relaxed),
            b_reads
        );

        // Mutating tenant-a's isolated realm must not affect root or tenant-b.
        let root_db_epoch = root
            .fiber()
            .service_epoch_counter("db")
            .load(Ordering::Acquire);
        let root_reads = root
            .fiber()
            .inner
            .local_admission_reads
            .load(Ordering::Relaxed);
        child_a_db_disp.dispose().await.unwrap();
        let _child_a_db_v2 = child_a.ctx().provide_named("db", Arc::new(21u32)).unwrap();

        assert_eq!(*child_a.ctx().service_named::<u32>("db").unwrap(), 21);
        assert_eq!(
            root.fiber()
                .service_epoch_counter("db")
                .load(Ordering::Acquire),
            root_db_epoch
        );
        assert_eq!(
            child_b.service_epoch_counter("db").load(Ordering::Acquire),
            b_db_epoch
        );
        assert_eq!(*root.service_named::<u32>("db").unwrap(), 11);
        assert_eq!(*child_b.ctx().service_named::<u32>("db").unwrap(), 30);
        assert_eq!(
            root.fiber()
                .inner
                .local_admission_reads
                .load(Ordering::Relaxed),
            root_reads
        );
        assert_eq!(
            child_b.inner.local_admission_reads.load(Ordering::Relaxed),
            b_reads
        );

        child_a.dispose().await.unwrap();
        child_b.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn childless_sibling_mutation_only_bumps_self_epoch_and_keeps_siblings_hot() {
        let root = Context::new();
        let _root_db = root.provide_named("db", Arc::new(1u32)).unwrap();

        let sib_a = root
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("sib-a"))
            .unwrap();
        let sib_b = root
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("sib-b"))
            .unwrap();
        sib_a.await_active().await.unwrap();
        sib_b.await_active().await.unwrap();

        assert_eq!(sib_b.inner.child_count.load(Ordering::Acquire), 0);
        assert_eq!(*sib_a.ctx().service_named::<u32>("db").unwrap(), 1);
        assert_eq!(*sib_b.ctx().service_named::<u32>("db").unwrap(), 1);

        let root_epoch_before = sib_a.service_epoch_counter("db").load(Ordering::Acquire);
        let sib_a_reads_before = sib_a.inner.local_admission_reads.load(Ordering::Relaxed);
        let sib_b_self_before = sib_b.inner.self_epoch.load(Ordering::Acquire);

        // Childless sibling provides a local override: bumps only self_epoch, not root realm epoch.
        let sib_b_iso = sib_b.ctx().provide_named("db", Arc::new(2u32));
        // Root already holds "db" in the root realm, so test via local inject + own provision on a new service.
        drop(sib_b_iso);
        let _root_cache = root.provide_named("cache", Arc::new(10u32)).unwrap();
        assert_eq!(*sib_a.ctx().service_named::<u32>("cache").unwrap(), 10);
        assert_eq!(*sib_b.ctx().service_named::<u32>("cache").unwrap(), 10);

        let cache_epoch_before = sib_a.service_epoch_counter("cache").load(Ordering::Acquire);
        let sib_a_reads_cache = sib_a.inner.local_admission_reads.load(Ordering::Relaxed);
        let sib_b_self_cache = sib_b.inner.self_epoch.load(Ordering::Acquire);

        // Providing a brand-new service on childless sib_b bumps only sib_b.self_epoch.
        let local_disp = sib_b
            .ctx()
            .provide_named("local_only", Arc::new(77u32))
            .unwrap();
        assert_eq!(*sib_b.ctx().service_named::<u32>("local_only").unwrap(), 77);
        assert!(sib_b.inner.self_epoch.load(Ordering::Acquire) > sib_b_self_cache);
        assert_eq!(
            sib_a.service_epoch_counter("cache").load(Ordering::Acquire),
            cache_epoch_before
        );
        assert_eq!(
            sib_a.service_epoch_counter("db").load(Ordering::Acquire),
            root_epoch_before
        );

        // Disposing the childless provision also leaves root realm counters untouched.
        let local_epoch_before = sib_b
            .service_epoch_counter("local_only")
            .load(Ordering::Acquire);
        local_disp.dispose().await.unwrap();
        assert_eq!(
            sib_b
                .service_epoch_counter("local_only")
                .load(Ordering::Acquire),
            local_epoch_before
        );
        assert!(sib_b.ctx().get_named::<u32>("local_only").is_none());
        assert_eq!(*sib_a.ctx().service_named::<u32>("db").unwrap(), 1);
        assert_eq!(*sib_a.ctx().service_named::<u32>("cache").unwrap(), 10);
        assert_eq!(
            sib_a.inner.local_admission_reads.load(Ordering::Relaxed),
            sib_a_reads_cache
        );
        assert!(sib_a_reads_before <= sib_a_reads_cache);
        assert!(sib_b.inner.self_epoch.load(Ordering::Acquire) > sib_b_self_before);

        // Mounting and then disposing a child under sib_b returns child_count to 0.
        let grandchild = sib_b
            .ctx()
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("grandchild"))
            .unwrap();
        grandchild.await_active().await.unwrap();
        assert_eq!(sib_b.inner.child_count.load(Ordering::Acquire), 1);
        grandchild.dispose().await.unwrap();
        assert_eq!(sib_b.inner.child_count.load(Ordering::Acquire), 0);

        let local_epoch_after_gc = sib_b
            .service_epoch_counter("local_only")
            .load(Ordering::Acquire);
        let disp2 = sib_b
            .ctx()
            .provide_named("local_only", Arc::new(88u32))
            .unwrap();
        assert_eq!(*sib_b.ctx().service_named::<u32>("local_only").unwrap(), 88);
        assert_eq!(
            sib_b
                .service_epoch_counter("local_only")
                .load(Ordering::Acquire),
            local_epoch_after_gc
        );
        disp2.dispose().await.unwrap();

        sib_a.dispose().await.unwrap();
        sib_b.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn non_leaf_mutation_is_immediately_visible_to_cached_descendants() {
        #[derive(Debug)]
        struct DynSvc(u32);
        impl Service for DynSvc {
            const NAME: &'static str = "dyn_svc";
            type Metadata = ();
        }

        let root = Context::new();
        let mid = root
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("mid"))
            .unwrap();
        mid.await_active().await.unwrap();
        let leaf = mid
            .ctx()
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("leaf"))
            .unwrap();
        leaf.await_active().await.unwrap();

        assert_eq!(mid.inner.child_count.load(Ordering::Acquire), 1);

        // Populate negative caches on leaf for both named and typed services.
        assert!(leaf.ctx().get_named::<u32>("dyn_named").is_none());
        assert!(leaf.ctx().service::<DynSvc>().is_err());

        // Non-leaf `mid` provides both services -> leaf must observe them immediately.
        let named_disp = mid
            .ctx()
            .provide_named("dyn_named", Arc::new(42u32))
            .unwrap();
        let typed_disp = mid.ctx().provide(Arc::new(DynSvc(99))).unwrap();
        assert_eq!(*leaf.ctx().service_named::<u32>("dyn_named").unwrap(), 42);
        assert_eq!(leaf.ctx().service::<DynSvc>().unwrap().0, 99);

        // Disposing on non-leaf `mid` invalidates leaf's positive caches immediately.
        named_disp.dispose().await.unwrap();
        typed_disp.dispose().await.unwrap();
        assert!(leaf.ctx().get_named::<u32>("dyn_named").is_none());
        assert!(leaf.ctx().service::<DynSvc>().is_err());

        // Re-providing on `root` (also non-leaf) invalidates leaf's negative caches immediately.
        let root_named = root.provide_named("dyn_named", Arc::new(77u32)).unwrap();
        let root_typed = root.provide(Arc::new(DynSvc(123))).unwrap();
        assert_eq!(*leaf.ctx().service_named::<u32>("dyn_named").unwrap(), 77);
        assert_eq!(leaf.ctx().service::<DynSvc>().unwrap().0, 123);

        root_named.dispose().await.unwrap();
        root_typed.dispose().await.unwrap();
        mid.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn remove_provision_btreemap_preserves_latest_impl_id_precedence() {
        let root = Context::new();
        let realm = root.realm_of_or_init("multi_prov");
        let fiber = root.fiber();

        let make_impl = |id: u64, val: u32| {
            Arc::new(ServiceImpl {
                id,
                name: "multi_prov".to_owned(),
                type_id: TypeId::of::<u32>(),
                ctx: root.clone(),
                isolate: realm,
                place: Place::caller(),
                registered_at: Timestamp::now(),
                value: RwLock::new(Arc::new(val)),
                value_epoch: AtomicU64::new(1),
                check: None,
                dependents: Mutex::new(HashMap::new()),
                contenders: Mutex::new(HashMap::new()),
                release_waiters: Mutex::new(Vec::new()),
            })
        };

        let impl1 = make_impl(10, 1);
        let impl2 = make_impl(20, 2);
        let impl3 = make_impl(30, 3);

        fiber.add_provision(Arc::clone(&impl1));
        fiber.add_provision(Arc::clone(&impl2));
        fiber.add_provision(Arc::clone(&impl3));

        assert_eq!(
            fiber.find_provision("multi_prov", Some(realm)).unwrap().id,
            30
        );

        // Removing an older impl_id does not change the active latest provision or bump self_epoch.
        let self_before = fiber.inner.self_epoch.load(Ordering::Acquire);
        fiber.remove_provision(10, "multi_prov", realm);
        assert_eq!(
            fiber.find_provision("multi_prov", Some(realm)).unwrap().id,
            30
        );
        assert_eq!(fiber.inner.self_epoch.load(Ordering::Acquire), self_before);

        // Removing the latest impl_id falls back to the next highest impl_id (20) and bumps self_epoch.
        fiber.remove_provision(30, "multi_prov", realm);
        assert_eq!(
            fiber.find_provision("multi_prov", Some(realm)).unwrap().id,
            20
        );
        assert!(fiber.inner.self_epoch.load(Ordering::Acquire) > self_before);

        // Removing the last remaining impl_id clears the provision entry.
        fiber.remove_provision(20, "multi_prov", realm);
        assert!(fiber.find_provision("multi_prov", Some(realm)).is_none());
    }

    #[tokio::test]
    async fn service_mutation_scales_o1_with_large_descendant_tree() {
        const ITERS: u32 = 200;
        const FANOUT: usize = 1_500;

        // Baseline: N = 0 children.
        let small_root = Context::new();
        let small_start = std::time::Instant::now();
        for i in 0..ITERS {
            let d = small_root.provide_named("bench_svc", Arc::new(i)).unwrap();
            d.dispose().await.unwrap();
        }
        let small_ns = small_start.elapsed().as_nanos() / u128::from(ITERS);

        // Large tree: N = 1,500 isolated child fibers under root.
        let large_root = Context::new();
        let mut children = Vec::with_capacity(FANOUT);
        for _ in 0..FANOUT {
            let iso = large_root.isolate_named("bench_svc", None);
            let f = iso
                .use_component(Component::new(|_ctx| Ok(EffectOutput::None)))
                .unwrap();
            children.push(f);
        }
        large_root.flush().await;
        assert_eq!(
            large_root.fiber().inner.child_count.load(Ordering::Acquire),
            FANOUT
        );

        let large_start = std::time::Instant::now();
        for i in 0..ITERS {
            let d = large_root.provide_named("bench_svc", Arc::new(i)).unwrap();
            d.dispose().await.unwrap();
        }
        let large_ns = large_start.elapsed().as_nanos() / u128::from(ITERS);

        // O(1) root realm epoch invalidation must not degrade linearly with descendant count.
        // An unpruned subtree DFS over 1,500 fibers would be >100x slower.
        let max_allowed_ns = small_ns.saturating_mul(20).max(200_000);
        assert!(
            large_ns <= max_allowed_ns,
            "service mutation regressed from O(1): small_ns={small_ns}, large_ns={large_ns}, max_allowed_ns={max_allowed_ns}"
        );

        for f in children {
            f.dispose().await.unwrap();
        }
        assert_eq!(
            large_root.fiber().inner.child_count.load(Ordering::Acquire),
            0
        );
    }

    #[tokio::test]
    async fn isolated_child_disposal_prunes_dead_service_epochs_and_preserves_live_realms() {
        let root = Context::new();
        let _root_db = root.provide_named("db", Arc::new(1u32)).unwrap();
        let root_child = root
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("root-child"))
            .unwrap();
        root_child.await_active().await.unwrap();
        assert_eq!(*root_child.ctx().service_named::<u32>("db").unwrap(), 1);
        let root_realm = root.realm_of_or_init("db");

        // Keep one live isolated realm to verify epoch invalidation continues working.
        let live_iso_ctx = root.isolate_named("db", None);
        let live_iso_realm = live_iso_ctx.realm_of_or_init("db");
        let live_child = live_iso_ctx
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("live-iso"))
            .unwrap();
        live_child.await_active().await.unwrap();
        let live_db_v1 = live_child
            .ctx()
            .provide_named("db", Arc::new(10u32))
            .unwrap();
        assert_eq!(*live_child.ctx().service_named::<u32>("db").unwrap(), 10);

        // Keep two sibling fibers sharing one isolated realm to verify shared counters stay alive
        // until the last holder disposes.
        let shared_iso_ctx = root.isolate_named("db", None);
        let shared_iso_realm = shared_iso_ctx.realm_of_or_init("db");
        let shared_a = shared_iso_ctx
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("shared-a"))
            .unwrap();
        let shared_b = shared_iso_ctx
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("shared-b"))
            .unwrap();
        shared_a.await_active().await.unwrap();
        shared_b.await_active().await.unwrap();
        let _shared_db = shared_iso_ctx.provide_named("db", Arc::new(20u32)).unwrap();
        assert_eq!(*shared_a.ctx().service_named::<u32>("db").unwrap(), 20);
        assert_eq!(*shared_b.ctx().service_named::<u32>("db").unwrap(), 20);

        // Mount and dispose 500 ephemeral isolated child fibers resolving "db".
        for i in 0..500u32 {
            let iso = root.isolate_named("db", None);
            let child = iso
                .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("ephemeral"))
                .unwrap();
            child.await_active().await.unwrap();
            let _db = child.ctx().provide_named("db", Arc::new(i + 100)).unwrap();
            assert_eq!(*child.ctx().service_named::<u32>("db").unwrap(), i + 100);
            child.dispose().await.unwrap();
        }

        // Dead isolated realm entries must not be retained in RootState::service_epochs.
        {
            let epochs = read(&root.fiber().root_state().service_epochs);
            let db_realms = epochs.get("db").expect("live db realms must remain");
            assert_eq!(
                db_realms.len(),
                3,
                "only root, live_iso, and shared_iso realms should remain; got {}",
                db_realms.len()
            );
            assert!(db_realms.contains_key(&root_realm));
            assert!(db_realms.contains_key(&live_iso_realm));
            assert!(db_realms.contains_key(&shared_iso_realm));
        }

        // Disposing one sibling of a shared isolated realm preserves its counter for the other.
        shared_a.dispose().await.unwrap();
        {
            let epochs = read(&root.fiber().root_state().service_epochs);
            let db_realms = epochs.get("db").expect("db realms must remain");
            assert_eq!(db_realms.len(), 3);
            assert!(db_realms.contains_key(&shared_iso_realm));
        }

        // Disposing the last sibling prunes the shared isolated realm counter.
        shared_b.dispose().await.unwrap();
        {
            let epochs = read(&root.fiber().root_state().service_epochs);
            let db_realms = epochs.get("db").expect("db realms must remain");
            assert_eq!(db_realms.len(), 2);
            assert!(!db_realms.contains_key(&shared_iso_realm));
        }

        // Epoch invalidation still works for the live isolated realm without affecting root.
        let root_epoch_before = root
            .fiber()
            .service_epoch_counter("db")
            .load(Ordering::Acquire);
        let live_sub = live_child
            .ctx()
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("live-sub"))
            .unwrap();
        live_sub.await_active().await.unwrap();
        assert_eq!(*live_sub.ctx().service_named::<u32>("db").unwrap(), 10);
        let live_epoch_before = live_sub.service_epoch_counter("db").load(Ordering::Acquire);

        live_db_v1.dispose().await.unwrap();
        let _live_db_v2 = live_child
            .ctx()
            .provide_named("db", Arc::new(11u32))
            .unwrap();
        assert!(live_sub.service_epoch_counter("db").load(Ordering::Acquire) > live_epoch_before);
        assert_eq!(*live_sub.ctx().service_named::<u32>("db").unwrap(), 11);
        assert_eq!(*root.service_named::<u32>("db").unwrap(), 1);
        assert_eq!(
            root.fiber()
                .service_epoch_counter("db")
                .load(Ordering::Acquire),
            root_epoch_before
        );

        live_child.dispose().await.unwrap();
        {
            let epochs = read(&root.fiber().root_state().service_epochs);
            let db_realms = epochs.get("db").expect("root db realm must remain");
            assert_eq!(db_realms.len(), 1);
            assert!(db_realms.contains_key(&root_realm));
        }

        // Bumping a dead weak counter prunes both the dead realm and its empty service map.
        let orphan_realm = RealmId::new();
        {
            let _tmp = root
                .fiber()
                .root_state()
                .service_epoch_counter("orphan_svc", orphan_realm);
        }
        assert!(read(&root.fiber().root_state().service_epochs).contains_key("orphan_svc"));
        root.fiber()
            .root_state()
            .bump_service_epoch("orphan_svc", orphan_realm);
        assert!(!read(&root.fiber().root_state().service_epochs).contains_key("orphan_svc"));
    }
}

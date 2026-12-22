//! Immutable `Arc`-linked context scopes, isolation realms, deadlines, and graceful shutdown.

use crate::component::{Component, ComponentRegistry, ComponentRegistryInner, Inject};
use crate::diagnostics::DependencyGraphSnapshot;
use crate::error::{AccessError, CoreError};
use crate::events::{
    EventEmitter, EventEmitterInner, EventKey, EventOptions, SupportsSyncListener, SyncMode,
};
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberOptions, SleepFn};
use crate::lock::{FastHashMap, read, write};
use crate::reflect::{ServiceRegistry, ServiceRegistryInner};
use crate::scheduler::{FlushFuture, Scheduler, Spawner, TickFuture};
use crate::scoped::Scoped;
use crate::service::Service;
pub(crate) use crate::shutdown::{ShutdownState, track_active_shutdown};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

/// Default deadline for component activation (`apply`), matching Fastify `pluginTimeout`.
pub const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_millis(10_000);

/// Default deadline for fiber teardown (`dispose`).
pub const DEFAULT_DISPOSE_TIMEOUT: Duration = Duration::from_millis(10_000);

#[cfg(not(target_arch = "wasm32"))]
struct DeadlineState {
    next_id: u64,
    entries: std::collections::BTreeMap<(tokio::time::Instant, u64), Option<std::task::Waker>>,
    driver_running: bool,
    driver_deadline: Option<tokio::time::Instant>,
    driver_waker: Option<std::task::Waker>,
}

#[cfg(not(target_arch = "wasm32"))]
struct DeadlineDriverFuture {
    state: Arc<std::sync::Mutex<DeadlineState>>,
    sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    sleep_target: Option<tokio::time::Instant>,
}

#[cfg(not(target_arch = "wasm32"))]
impl std::future::Future for DeadlineDriverFuture {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        use std::task::Poll;
        let this = self.get_mut();
        loop {
            let now = tokio::time::Instant::now();
            let (to_wake, earliest) = {
                let mut state = crate::lock::lock(&this.state);
                let mut to_wake = Vec::new();
                while let Some((&(deadline, _), _)) = state.entries.first_key_value() {
                    if deadline <= now {
                        if let Some((_, Some(w))) = state.entries.pop_first() {
                            to_wake.push(w);
                        }
                    } else {
                        break;
                    }
                }
                if let Some(&(earliest, _)) = state.entries.keys().next() {
                    state.driver_deadline = Some(earliest);
                    state.driver_waker = Some(cx.waker().clone());
                    (to_wake, Some(earliest))
                } else {
                    state.driver_running = false;
                    state.driver_deadline = None;
                    state.driver_waker = None;
                    (to_wake, None)
                }
            };

            for w in to_wake {
                w.wake();
            }

            let Some(earliest) = earliest else {
                return Poll::Ready(());
            };

            if let Some(sleep) = this.sleep.as_mut() {
                if this.sleep_target != Some(earliest) {
                    sleep.as_mut().reset(earliest);
                    this.sleep_target = Some(earliest);
                }
            } else {
                match std::panic::catch_unwind(|| tokio::time::sleep_until(earliest)) {
                    Ok(sleep) => {
                        this.sleep = Some(Box::pin(sleep));
                        this.sleep_target = Some(earliest);
                    }
                    Err(_) => {
                        let mut state = crate::lock::lock(&this.state);
                        state.driver_running = false;
                        state.driver_deadline = None;
                        state.driver_waker = None;
                        return Poll::Ready(());
                    }
                }
            }

            if this
                .sleep
                .as_mut()
                .expect("sleep initialized above")
                .as_mut()
                .poll(cx)
                .is_pending()
            {
                return Poll::Pending;
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct DeadlineRegistration {
    state: Arc<std::sync::Mutex<DeadlineState>>,
    key: (tokio::time::Instant, u64),
    completed: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl std::future::Future for DeadlineRegistration {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        use std::task::Poll;
        let this = self.get_mut();
        if this.completed {
            return Poll::Ready(());
        }
        let mut state = crate::lock::lock(&this.state);
        if let Some(slot) = state.entries.get_mut(&this.key) {
            if tokio::time::Instant::now() >= this.key.0 {
                state.entries.remove(&this.key);
                this.completed = true;
                return Poll::Ready(());
            }
            *slot = Some(cx.waker().clone());
            Poll::Pending
        } else {
            this.completed = true;
            Poll::Ready(())
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for DeadlineRegistration {
    fn drop(&mut self) {
        if !self.completed {
            let wake_driver = {
                let mut state = crate::lock::lock(&self.state);
                state.entries.remove(&self.key);
                if state.entries.is_empty() {
                    state.driver_waker.take()
                } else {
                    None
                }
            };
            if let Some(w) = wake_driver {
                w.wake();
            }
        }
    }
}

/// Shared per-root deadline coordinator that multiplexes default Tokio fiber timeouts
/// onto a single lazily-spawned `tokio::time::Sleep` driver.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct RootDeadlineCoordinator {
    state: Arc<std::sync::Mutex<DeadlineState>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl RootDeadlineCoordinator {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(std::sync::Mutex::new(DeadlineState {
                next_id: 1,
                entries: std::collections::BTreeMap::new(),
                driver_running: false,
                driver_deadline: None,
                driver_waker: None,
            })),
        }
    }

    pub(crate) fn arm(&self, duration: Duration) -> Option<DeadlineRegistration> {
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let deadline = tokio::time::Instant::now() + duration;
        let (key, should_spawn, wake_driver) = {
            let mut state = crate::lock::lock(&self.state);
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            let key = (deadline, id);
            state.entries.insert(key, None);
            if !state.driver_running {
                state.driver_running = true;
                state.driver_deadline = Some(deadline);
                (key, true, None)
            } else if state.driver_deadline.is_none_or(|d| deadline < d) {
                state.driver_deadline = Some(deadline);
                (key, false, state.driver_waker.take())
            } else {
                (key, false, None)
            }
        };
        if should_spawn {
            handle.spawn(DeadlineDriverFuture {
                state: Arc::clone(&self.state),
                sleep: None,
                sleep_target: None,
            });
        } else if let Some(w) = wake_driver {
            w.wake();
        }
        Some(DeadlineRegistration {
            state: Arc::clone(&self.state),
            key,
            completed: false,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn default_sleep_fn() -> Option<SleepFn> {
    static DEFAULT_SLEEP: OnceLock<SleepFn> = OnceLock::new();
    Some(Arc::clone(DEFAULT_SLEEP.get_or_init(|| {
        Arc::new(|duration: Duration| {
            if tokio::runtime::Handle::try_current().is_ok()
                && let Ok(sleep) = std::panic::catch_unwind(|| tokio::time::sleep(duration))
            {
                return Box::pin(sleep);
            }
            Box::pin(futures_util::future::pending())
        })
    })))
}

#[cfg(target_arch = "wasm32")]
fn default_sleep_fn() -> Option<SleepFn> {
    None
}

fn normalize_timeout(timeout: Option<Duration>) -> Option<Duration> {
    timeout.filter(|d| !d.is_zero())
}

pub(crate) struct TimeoutConfig {
    pub(crate) apply_timeout: Option<Duration>,
    pub(crate) dispose_timeout: Option<Duration>,
    pub(crate) sleep: Option<SleepFn>,
    pub(crate) using_default_sleep: bool,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            apply_timeout: Some(DEFAULT_APPLY_TIMEOUT),
            dispose_timeout: Some(DEFAULT_DISPOSE_TIMEOUT),
            sleep: default_sleep_fn(),
            using_default_sleep: cfg!(not(target_arch = "wasm32")),
        }
    }
}

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);

/// Unique identifier for a service isolation realm (equivalent to a JS `Symbol`
/// in `ctx[Context.isolate]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RealmId(u64);

impl RealmId {
    /// Allocates a fresh globally unique [`RealmId`].
    pub fn new() -> Self {
        Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed))
    }

    /// Returns the raw numeric identifier.
    pub fn raw(self) -> u64 {
        self.0
    }
}

impl Default for RealmId {
    fn default() -> Self {
        Self::new()
    }
}

/// Filter predicate attached to a [`Context`] for event dispatch filtering.
pub type ContextFilter = Arc<dyn Fn(&Context) -> bool + Send + Sync>;

/// Isolation realm entry tracking both the effective [`RealmId`] and a unique
/// boundary version allocated on every `isolate` / `isolate_named` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IsolateEntry {
    pub(crate) realm: RealmId,
    pub(crate) version: u64,
}

pub(crate) type TypedIsolateMap = FastHashMap<TypeId, (&'static str, RealmId)>;
pub(crate) type NamedIsolateMap = FastHashMap<String, IsolateEntry>;
pub(crate) type InterceptMap = FastHashMap<String, Arc<Vec<Arc<dyn Any + Send + Sync>>>>;
pub(crate) type MetaMap = FastHashMap<String, Arc<dyn Any + Send + Sync>>;

#[inline]
fn empty_typed_isolate_map() -> Arc<TypedIsolateMap> {
    static EMPTY: OnceLock<Arc<TypedIsolateMap>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(FastHashMap::default())))
}

#[inline]
fn empty_named_isolate_map() -> Arc<NamedIsolateMap> {
    static EMPTY: OnceLock<Arc<NamedIsolateMap>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(FastHashMap::default())))
}

#[inline]
fn empty_intercept_map() -> Arc<InterceptMap> {
    static EMPTY: OnceLock<Arc<InterceptMap>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(FastHashMap::default())))
}

#[inline]
fn empty_meta_map() -> Arc<MetaMap> {
    static EMPTY: OnceLock<Arc<MetaMap>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(FastHashMap::default())))
}

/// Shared state owned by the root [`Context`] and referenced by all derived contexts.
pub(crate) struct RootState {
    pub(crate) scheduler: Scheduler,
    pub(crate) has_root_realms: AtomicBool,
    pub(crate) has_root_realms_typed: AtomicBool,
    pub(crate) root_realms: RwLock<FastHashMap<String, RealmId>>,
    pub(crate) root_realms_typed: RwLock<FastHashMap<TypeId, RealmId>>,
    pub(crate) service_epochs: RwLock<FastHashMap<String, FastHashMap<RealmId, Weak<AtomicU64>>>>,
    pub(crate) services: Arc<ServiceRegistryInner>,
    pub(crate) components: Arc<ComponentRegistryInner>,
    pub(crate) events: Arc<EventEmitterInner>,
    pub(crate) timeouts: RwLock<TimeoutConfig>,
    pub(crate) shutdown: Mutex<ShutdownState>,
    pub(crate) runtime_name_epoch: AtomicU64,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) deadlines: RootDeadlineCoordinator,
}

impl RootState {
    #[inline]
    pub(crate) fn service_epoch_counter(&self, name: &str, realm: RealmId) -> Arc<AtomicU64> {
        {
            let epochs = read(&self.service_epochs);
            if let Some(counter) = epochs
                .get(name)
                .and_then(|realms| realms.get(&realm))
                .and_then(Weak::upgrade)
            {
                return counter;
            }
        }
        let mut epochs = write(&self.service_epochs);
        let realms = epochs.entry(name.to_owned()).or_default();
        if let Some(counter) = realms.get(&realm).and_then(Weak::upgrade) {
            return counter;
        }
        let counter = Arc::new(AtomicU64::new(1));
        realms.insert(realm, Arc::downgrade(&counter));
        counter
    }

    #[inline]
    pub(crate) fn bump_service_epoch(&self, name: &str, realm: RealmId) {
        {
            let epochs = read(&self.service_epochs);
            let Some(weak) = epochs.get(name).and_then(|realms| realms.get(&realm)) else {
                return;
            };
            if let Some(counter) = weak.upgrade() {
                counter.fetch_add(1, Ordering::Release);
                return;
            }
        }
        let mut epochs = write(&self.service_epochs);
        let remove_service = if let Some(realms) = epochs.get_mut(name) {
            if let Some(weak) = realms.get(&realm) {
                if let Some(counter) = weak.upgrade() {
                    counter.fetch_add(1, Ordering::Release);
                } else {
                    realms.remove(&realm);
                }
            }
            realms.is_empty()
        } else {
            false
        };
        if remove_service {
            epochs.remove(name);
        }
    }

    pub(crate) fn prune_dead_service_epochs(&self, isolates: &NamedIsolateMap) {
        if isolates.is_empty() {
            return;
        }
        let has_dead = {
            let epochs = read(&self.service_epochs);
            isolates.iter().any(|(name, entry)| {
                epochs
                    .get(name.as_str())
                    .and_then(|realms| realms.get(&entry.realm))
                    .is_some_and(|weak| weak.strong_count() == 0)
            })
        };
        if !has_dead {
            return;
        }
        let mut epochs = write(&self.service_epochs);
        for (name, entry) in isolates {
            let remove_service = if let Some(realms) = epochs.get_mut(name.as_str()) {
                if realms
                    .get(&entry.realm)
                    .is_some_and(|weak| weak.strong_count() == 0)
                {
                    realms.remove(&entry.realm);
                }
                realms.is_empty()
            } else {
                false
            };
            if remove_service {
                epochs.remove(name.as_str());
            }
        }
    }

    pub(crate) fn get_or_create_root_realm(&self, name: &str) -> RealmId {
        if self.has_root_realms.load(Ordering::Acquire) {
            let realms = read(&self.root_realms);
            if let Some(&realm) = realms.get(name) {
                return realm;
            }
        }
        let mut realms = write(&self.root_realms);
        let realm = *realms.entry(name.to_owned()).or_default();
        self.has_root_realms.store(true, Ordering::Release);
        realm
    }

    #[inline]
    pub(crate) fn get_root_realm(&self, name: &str) -> Option<RealmId> {
        if !self.has_root_realms.load(Ordering::Acquire) {
            return None;
        }
        let realms = read(&self.root_realms);
        realms.get(name).copied()
    }

    pub(crate) fn get_or_create_root_realm_typed<S: Service>(&self) -> RealmId {
        let type_id = TypeId::of::<S>();
        if self.has_root_realms_typed.load(Ordering::Acquire) {
            let typed = read(&self.root_realms_typed);
            if let Some(&realm) = typed.get(&type_id) {
                return realm;
            }
        }
        let realm = self.get_or_create_root_realm(S::NAME);
        let mut typed = write(&self.root_realms_typed);
        typed.insert(type_id, realm);
        self.has_root_realms_typed.store(true, Ordering::Release);
        realm
    }

    #[inline]
    pub(crate) fn get_root_realm_typed<S: Service>(&self) -> Option<RealmId> {
        if !self.has_root_realms.load(Ordering::Acquire) {
            return None;
        }
        let type_id = TypeId::of::<S>();
        if self.has_root_realms_typed.load(Ordering::Acquire) {
            let typed = read(&self.root_realms_typed);
            if let Some(&realm) = typed.get(&type_id) {
                return Some(realm);
            }
        }
        self.get_root_realm(S::NAME)
    }

    /// Resolves per-fiber timeout options against this root's defaults.
    ///
    /// - `None` inherits the root default.
    /// - `Some(Duration::ZERO)` explicitly disables the timeout for this fiber.
    /// - `Some(d)` with `d > 0` overrides the root default.
    pub(crate) fn resolve_fiber_options(&self, mut options: FiberOptions) -> (FiberOptions, bool) {
        let cfg = read(&self.timeouts);
        options.apply_timeout = match options.apply_timeout {
            None => cfg.apply_timeout,
            Some(d) if d.is_zero() => None,
            Some(d) => Some(d),
        };
        options.dispose_timeout = match options.dispose_timeout {
            None => cfg.dispose_timeout,
            Some(d) if d.is_zero() => None,
            Some(d) => Some(d),
        };
        let use_root_deadlines = if options.sleep.is_none() {
            if cfg.using_default_sleep {
                true
            } else {
                options.sleep = cfg.sleep.clone();
                false
            }
        } else {
            false
        };
        (options, use_root_deadlines)
    }
}

/// Acyclic base scope captured by a [`Fiber`] without retaining a strong back-pointer
/// to the fiber itself.
pub(crate) struct BaseContextScope {
    pub(crate) isolate_typed: Arc<TypedIsolateMap>,
    pub(crate) isolate_named: Arc<NamedIsolateMap>,
    pub(crate) intercept: Arc<InterceptMap>,
    pub(crate) filter: Option<ContextFilter>,
    pub(crate) meta: Arc<MetaMap>,
}

impl BaseContextScope {
    pub(crate) fn from_context(ctx: &Context) -> Self {
        Self {
            isolate_typed: Arc::clone(&ctx.inner.isolate_typed),
            isolate_named: Arc::clone(&ctx.inner.isolate_named),
            intercept: Arc::clone(&ctx.inner.intercept),
            filter: ctx.inner.filter.clone(),
            meta: Arc::clone(&ctx.inner.meta),
        }
    }

    #[inline]
    pub(crate) fn isolate_named(&self) -> &Arc<NamedIsolateMap> {
        &self.isolate_named
    }

    #[inline]
    pub(crate) fn isolate_version(&self, name: &str) -> Option<u64> {
        if self.isolate_named.is_empty() {
            return None;
        }
        self.isolate_named.get(name).map(|entry| entry.version)
    }

    #[inline]
    pub(crate) fn realm_of(&self, root: &RootState, name: &str) -> Option<RealmId> {
        if !self.isolate_named.is_empty()
            && let Some(entry) = self.isolate_named.get(name)
        {
            return Some(entry.realm);
        }
        root.get_root_realm(name)
    }

    #[inline]
    pub(crate) fn realm_of_or_init(&self, root: &RootState, name: &str) -> RealmId {
        if !self.isolate_named.is_empty()
            && let Some(entry) = self.isolate_named.get(name)
        {
            return entry.realm;
        }
        root.get_or_create_root_realm(name)
    }
}

pub(crate) struct ContextNode {
    pub(crate) root: Arc<RootState>,
    pub(crate) fiber: Fiber,
    pub(crate) generation: u64,
    pub(crate) isolate_typed: Arc<TypedIsolateMap>,
    pub(crate) isolate_named: Arc<NamedIsolateMap>,
    pub(crate) intercept: Arc<InterceptMap>,
    pub(crate) shadow: Option<Arc<ContextNode>>,
    pub(crate) filter: Option<ContextFilter>,
    pub(crate) meta: Arc<MetaMap>,
}

/// Immutable, `Arc`-linked scope chain through which a component interacts with
/// services, isolation realms, interception metadata, events, and child fibers.
///
/// Cloning a `Context` is an inexpensive `Arc` bump. All derivation methods
/// (`extend`, `isolate`, `intercept`, `with_filter`) return a new child
/// `Context` without mutating the parent.
#[derive(Clone)]
pub struct Context {
    pub(crate) inner: Arc<ContextNode>,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Context <{}>", self.inner.fiber.name_arc())
    }
}

static NEXT_ISOLATE_VERSION: AtomicU64 = AtomicU64::new(1);

impl Context {
    /// Creates a new root [`Context`] with the built-in cooperative scheduler.
    pub fn new() -> Self {
        Self::create(None)
    }

    /// Creates a new root [`Context`] backed by an external [`Spawner`].
    pub fn with_spawner(spawner: Arc<dyn Spawner>) -> Self {
        Self::create(Some(spawner))
    }

    /// Creates a new root [`Context`] configured with O(1) test-scoped service overrides.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn new_for_testing(spawner: Option<Arc<dyn Spawner>>) -> Self {
        Self::create_with_services(spawner, Arc::new(ServiceRegistryInner::new_for_testing()))
    }

    fn create(spawner: Option<Arc<dyn Spawner>>) -> Self {
        Self::create_with_services(spawner, Arc::new(ServiceRegistryInner::new()))
    }

    fn create_with_services(
        spawner: Option<Arc<dyn Spawner>>,
        services: Arc<ServiceRegistryInner>,
    ) -> Self {
        let root = Arc::new(RootState {
            scheduler: Scheduler::new(spawner),
            has_root_realms: AtomicBool::new(false),
            has_root_realms_typed: AtomicBool::new(false),
            root_realms: RwLock::new(FastHashMap::default()),
            root_realms_typed: RwLock::new(FastHashMap::default()),
            service_epochs: RwLock::new(FastHashMap::default()),
            services,
            components: Arc::new(ComponentRegistryInner::new()),
            events: Arc::new(EventEmitterInner::new("ctx")),
            timeouts: RwLock::new(TimeoutConfig::default()),
            shutdown: Mutex::new(ShutdownState::new()),
            runtime_name_epoch: AtomicU64::new(1),
            #[cfg(not(target_arch = "wasm32"))]
            deadlines: RootDeadlineCoordinator::new(),
        });

        let root_fiber = Fiber::new_root(Arc::clone(&root));
        root.components.register_root_fiber(
            root_fiber.id(),
            root_fiber.name_arc(),
            root_fiber.state_cell(),
        );
        let root_gen = root_fiber.generation();
        let ctx = Self {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&root),
                fiber: root_fiber.clone(),
                generation: root_gen,
                isolate_typed: empty_typed_isolate_map(),
                isolate_named: empty_named_isolate_map(),
                intercept: empty_intercept_map(),
                shadow: None,
                filter: None,
                meta: empty_meta_map(),
            }),
        };
        root_fiber.attach_root_ctx(ctx.clone());
        let weak_ctx = Arc::downgrade(&ctx.inner);
        root.scheduler.set_panic_hook(Arc::new(move |err| {
            if let Some(inner) = weak_ctx.upgrade() {
                let root_ctx = Context { inner };
                root_ctx.components().report_error(root_ctx.fiber(), err);
            }
        }));
        ctx
    }

    /// Returns a fresh root [`Context`] handle sharing the same root state.
    pub fn root(&self) -> Context {
        self.inner.fiber.root_ctx().unwrap_or_else(|| self.clone())
    }

    /// Returns the [`Fiber`] associated with this context.
    pub fn fiber(&self) -> &Fiber {
        &self.inner.fiber
    }

    /// Returns the activation generation of the owning fiber when this context was stamped.
    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    /// Returns the root default component activation (`apply`) timeout, or `None` if disabled.
    pub fn apply_timeout(&self) -> Option<Duration> {
        read(&self.inner.root.timeouts).apply_timeout
    }

    /// Sets the root default component activation (`apply`) timeout for newly spawned fibers.
    /// Passing `None` or `Some(Duration::ZERO)` disables the default `apply` timeout.
    pub fn set_apply_timeout(&self, timeout: Option<Duration>) {
        write(&self.inner.root.timeouts).apply_timeout = normalize_timeout(timeout);
    }

    /// Returns the root default fiber teardown (`dispose`) timeout, or `None` if disabled.
    pub fn dispose_timeout(&self) -> Option<Duration> {
        read(&self.inner.root.timeouts).dispose_timeout
    }

    /// Sets the root default fiber teardown (`dispose`) timeout for newly spawned fibers.
    /// Passing `None` or `Some(Duration::ZERO)` disables the default `dispose` timeout.
    pub fn set_dispose_timeout(&self, timeout: Option<Duration>) {
        write(&self.inner.root.timeouts).dispose_timeout = normalize_timeout(timeout);
    }

    /// Returns the root default [`SleepFn`] timer factory, if configured.
    pub fn sleep(&self) -> Option<SleepFn> {
        read(&self.inner.root.timeouts).sleep.clone()
    }

    /// Sets the root default [`SleepFn`] timer factory inherited by child fibers.
    pub fn set_sleep(&self, sleep: Option<SleepFn>) {
        let mut cfg = write(&self.inner.root.timeouts);
        cfg.sleep = sleep;
        cfg.using_default_sleep = false;
    }

    /// Disables both default `apply` and `dispose` timeouts on this root context.
    pub fn disable_timeouts(&self) {
        let mut cfg = write(&self.inner.root.timeouts);
        cfg.apply_timeout = None;
        cfg.dispose_timeout = None;
    }

    /// Returns the [`ServiceRegistry`] bound to this context.
    pub fn services(&self) -> ServiceRegistry {
        ServiceRegistry::new(self.clone(), Arc::clone(&self.inner.root.services))
    }

    /// Returns the [`ComponentRegistry`] bound to this context.
    pub fn components(&self) -> ComponentRegistry {
        ComponentRegistry::new(self.clone(), Arc::clone(&self.inner.root.components))
    }

    /// Returns a complete, deterministically sorted read-only snapshot of all fibers
    /// and service dependency edges in this context's component registry.
    pub fn dependency_graph(&self) -> DependencyGraphSnapshot {
        self.inner.root.components.collect_dependency_graph()
    }

    /// Returns the [`EventEmitter`] bound to this context's use site.
    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.use_site(), Arc::clone(&self.inner.root.events))
    }

    /// Returns the use-site context (stripping any shadow def-site).
    pub fn use_site(&self) -> Context {
        if self.inner.shadow.is_none() {
            return self.clone();
        }
        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation: self.inner.generation,
                isolate_typed: Arc::clone(&self.inner.isolate_typed),
                isolate_named: Arc::clone(&self.inner.isolate_named),
                intercept: Arc::clone(&self.inner.intercept),
                shadow: None,
                filter: self.inner.filter.clone(),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Returns the def-site context (the shadow context if present, otherwise `self`).
    pub fn def_site(&self) -> Context {
        match &self.inner.shadow {
            Some(shadow) => Context {
                inner: Arc::clone(shadow),
            },
            None => self.clone(),
        }
    }

    /// Returns the shadow depth of this context (0 for ordinary contexts, 1 for a shadow).
    pub fn shadow_depth(&self) -> usize {
        let mut depth = 0;
        let mut cursor = self.inner.shadow.as_ref();
        while let Some(node) = cursor {
            depth += 1;
            cursor = node.shadow.as_ref();
        }
        depth
    }

    /// Returns a derived context whose use-site is `self` and whose shadow def-site
    /// is `def_site.def_site()` (maintaining a maximum shadow depth of 1).
    pub(crate) fn with_shadow(&self, def_site: &Context) -> Context {
        let resolved_def = def_site.def_site();
        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation: self.inner.generation,
                isolate_typed: Arc::clone(&self.inner.isolate_typed),
                isolate_named: Arc::clone(&self.inner.isolate_named),
                intercept: Arc::clone(&self.inner.intercept),
                shadow: Some(Arc::clone(&resolved_def.inner)),
                filter: self.inner.filter.clone(),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Creates a child context bound to a new [`Fiber`] (stripping any shadow).
    pub(crate) fn with_fiber(&self, fiber: Fiber) -> Context {
        let generation = fiber.generation();
        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber,
                generation,
                isolate_typed: Arc::clone(&self.inner.isolate_typed),
                isolate_named: Arc::clone(&self.inner.isolate_named),
                intercept: Arc::clone(&self.inner.intercept),
                shadow: None,
                filter: self.inner.filter.clone(),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Constructs a transient [`Context`] from a fiber's [`BaseContextScope`].
    pub(crate) fn from_base_scope(
        scope: &BaseContextScope,
        root: Arc<RootState>,
        fiber: Fiber,
        generation: u64,
    ) -> Context {
        Context {
            inner: Arc::new(ContextNode {
                root,
                fiber,
                generation,
                isolate_typed: Arc::clone(&scope.isolate_typed),
                isolate_named: Arc::clone(&scope.isolate_named),
                intercept: Arc::clone(&scope.intercept),
                shadow: None,
                filter: scope.filter.clone(),
                meta: Arc::clone(&scope.meta),
            }),
        }
    }

    /// Returns a clone of this context stamped with a new activation generation.
    pub(crate) fn with_generation(&self, generation: u64) -> Context {
        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation,
                isolate_typed: Arc::clone(&self.inner.isolate_typed),
                isolate_named: Arc::clone(&self.inner.isolate_named),
                intercept: Arc::clone(&self.inner.intercept),
                shadow: self.inner.shadow.clone(),
                filter: self.inner.filter.clone(),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Creates a child context without mutating the parent, preserving any shadow def-site.
    pub fn extend(&self) -> Context {
        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation: self.inner.generation,
                isolate_typed: Arc::clone(&self.inner.isolate_typed),
                isolate_named: Arc::clone(&self.inner.isolate_named),
                intercept: Arc::clone(&self.inner.intercept),
                shadow: self.inner.shadow.clone(),
                filter: self.inner.filter.clone(),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Creates a child context attaching a typed metadata key-value entry without mutating the parent.
    pub fn extend_with<T: Any + Send + Sync + 'static>(
        &self,
        key: impl Into<String>,
        value: T,
    ) -> Context {
        let mut meta = (*self.inner.meta).clone();
        meta.insert(key.into(), Arc::new(value));
        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation: self.inner.generation,
                isolate_typed: Arc::clone(&self.inner.isolate_typed),
                isolate_named: Arc::clone(&self.inner.isolate_named),
                intercept: Arc::clone(&self.inner.intercept),
                shadow: self.inner.shadow.clone(),
                filter: self.inner.filter.clone(),
                meta: Arc::new(meta),
            }),
        }
    }

    /// Looks up a typed metadata entry attached via [`Context::extend_with`].
    pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> {
        self.inner
            .meta
            .get(key)
            .and_then(|value| Arc::clone(value).downcast::<T>().ok())
    }

    /// Creates a child context with an event filter predicate without mutating the parent.
    pub fn with_filter<F>(&self, filter: F) -> Context
    where
        F: Fn(&Context) -> bool + Send + Sync + 'static,
    {
        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation: self.inner.generation,
                isolate_typed: Arc::clone(&self.inner.isolate_typed),
                isolate_named: Arc::clone(&self.inner.isolate_named),
                intercept: Arc::clone(&self.inner.intercept),
                shadow: self.inner.shadow.clone(),
                filter: Some(Arc::new(filter)),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Returns the filter predicate attached to this context, if any.
    pub fn filter_predicate(&self) -> Option<&ContextFilter> {
        self.inner.filter.as_ref()
    }

    /// Creates a child context with an isolated realm for typed service `S`.
    /// Passing `Some(realm)` joins the specified realm; `None` allocates a fresh unique [`RealmId`].
    pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context {
        let realm = realm.unwrap_or_default();
        let version = NEXT_ISOLATE_VERSION.fetch_add(1, Ordering::Relaxed);
        let mut isolate_typed = (*self.inner.isolate_typed).clone();
        isolate_typed.insert(TypeId::of::<S>(), (S::NAME, realm));
        let mut isolate_named = (*self.inner.isolate_named).clone();
        isolate_named.insert(S::NAME.to_owned(), IsolateEntry { realm, version });
        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation: self.inner.generation,
                isolate_typed: Arc::new(isolate_typed),
                isolate_named: Arc::new(isolate_named),
                intercept: Arc::clone(&self.inner.intercept),
                shadow: self.inner.shadow.clone(),
                filter: self.inner.filter.clone(),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Creates a child context with an isolated realm for service `name`.
    pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context {
        let name = name.into();
        let realm = realm.unwrap_or_default();
        let version = NEXT_ISOLATE_VERSION.fetch_add(1, Ordering::Relaxed);
        let isolate_typed = if self
            .inner
            .isolate_typed
            .values()
            .any(|(svc_name, _)| *svc_name == name.as_str())
        {
            let mut next = (*self.inner.isolate_typed).clone();
            for (svc_name, existing_realm) in next.values_mut() {
                if *svc_name == name.as_str() {
                    *existing_realm = realm;
                }
            }
            Arc::new(next)
        } else {
            Arc::clone(&self.inner.isolate_typed)
        };
        let mut isolate_named = (*self.inner.isolate_named).clone();
        isolate_named.insert(name, IsolateEntry { realm, version });
        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation: self.inner.generation,
                isolate_typed,
                isolate_named: Arc::new(isolate_named),
                intercept: Arc::clone(&self.inner.intercept),
                shadow: self.inner.shadow.clone(),
                filter: self.inner.filter.clone(),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Creates a child context with isolated realms for all `(name, realm)` entries
    /// in a single pass, avoiding quadratic map cloning.
    ///
    /// Returns `self.clone()` without allocating when `entries` yields no items.
    pub fn isolate_named_batch<I, N>(&self, entries: I) -> Context
    where
        I: IntoIterator<Item = (N, Option<RealmId>)>,
        N: Into<String>,
    {
        let mut iter = entries.into_iter();
        let Some((first_name, first_realm)) = iter.next() else {
            return self.clone();
        };

        let (lower_bound, _) = iter.size_hint();
        let mut isolate_named = FastHashMap::with_capacity_and_hasher(
            self.inner
                .isolate_named
                .len()
                .saturating_add(1)
                .saturating_add(lower_bound),
            Default::default(),
        );
        for (k, v) in self.inner.isolate_named.iter() {
            isolate_named.insert(k.clone(), *v);
        }

        let insert_entry = |map: &mut NamedIsolateMap, name: N, realm: Option<RealmId>| {
            let name = name.into();
            let realm = realm.unwrap_or_default();
            let version = NEXT_ISOLATE_VERSION.fetch_add(1, Ordering::Relaxed);
            map.insert(name, IsolateEntry { realm, version });
        };
        insert_entry(&mut isolate_named, first_name, first_realm);
        for (name, realm) in iter {
            insert_entry(&mut isolate_named, name, realm);
        }

        let isolate_typed = if !self.inner.isolate_typed.is_empty()
            && self
                .inner
                .isolate_typed
                .values()
                .any(|(svc_name, existing_realm)| {
                    isolate_named
                        .get(*svc_name)
                        .is_some_and(|entry| entry.realm != *existing_realm)
                }) {
            let mut next = (*self.inner.isolate_typed).clone();
            for (svc_name, existing_realm) in next.values_mut() {
                if let Some(entry) = isolate_named.get(*svc_name) {
                    *existing_realm = entry.realm;
                }
            }
            Arc::new(next)
        } else {
            Arc::clone(&self.inner.isolate_typed)
        };

        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation: self.inner.generation,
                isolate_typed,
                isolate_named: Arc::new(isolate_named),
                intercept: Arc::clone(&self.inner.intercept),
                shadow: self.inner.shadow.clone(),
                filter: self.inner.filter.clone(),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Returns the isolation boundary version for `name` on this context, if explicitly isolated.
    #[inline]
    #[doc(hidden)]
    pub fn isolate_version(&self, name: &str) -> Option<u64> {
        if self.inner.isolate_named.is_empty() {
            return None;
        }
        self.inner
            .isolate_named
            .get(name)
            .map(|entry| entry.version)
    }

    /// Returns the effective [`RealmId`] for service `name` in this context, if any.
    #[inline]
    pub fn realm_of(&self, name: &str) -> Option<RealmId> {
        if !self.inner.isolate_named.is_empty()
            && let Some(entry) = self.inner.isolate_named.get(name)
        {
            return Some(entry.realm);
        }
        self.inner.root.get_root_realm(name)
    }

    /// Returns the effective [`RealmId`] for typed service `S` in this context, if any.
    #[inline]
    #[doc(hidden)]
    pub fn realm_of_typed<S: Service>(&self) -> Option<RealmId> {
        if !self.inner.isolate_typed.is_empty()
            && let Some(&(_, realm)) = self.inner.isolate_typed.get(&TypeId::of::<S>())
        {
            return Some(realm);
        }
        if !self.inner.isolate_named.is_empty()
            && let Some(entry) = self.inner.isolate_named.get(S::NAME)
        {
            return Some(entry.realm);
        }
        self.inner.root.get_root_realm_typed::<S>()
    }

    /// Returns the effective [`RealmId`] for service `name`, allocating a root realm if none exists yet.
    pub(crate) fn realm_of_or_init(&self, name: &str) -> RealmId {
        if !self.inner.isolate_named.is_empty()
            && let Some(entry) = self.inner.isolate_named.get(name)
        {
            return entry.realm;
        }
        self.inner.root.get_or_create_root_realm(name)
    }

    /// Returns the effective [`RealmId`] for typed service `S`, allocating a root realm if none exists yet.
    pub(crate) fn realm_of_or_init_typed<S: Service>(&self) -> RealmId {
        if !self.inner.isolate_typed.is_empty()
            && let Some(&(_, realm)) = self.inner.isolate_typed.get(&TypeId::of::<S>())
        {
            return realm;
        }
        if !self.inner.isolate_named.is_empty()
            && let Some(entry) = self.inner.isolate_named.get(S::NAME)
        {
            return entry.realm;
        }
        self.inner.root.get_or_create_root_realm_typed::<S>()
    }

    /// Creates a child context adding interception metadata for typed service `S`
    /// without mutating the parent.
    pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context {
        self.intercept_named(S::NAME, metadata)
    }

    /// Creates a child context adding interception metadata for service `name`
    /// without mutating the parent.
    pub fn intercept_named<M: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        metadata: M,
    ) -> Context {
        let name = name.into();
        let mut intercept = (*self.inner.intercept).clone();
        let mut stack = intercept
            .get(&name)
            .map(|existing| (**existing).clone())
            .unwrap_or_default();
        stack.push(Arc::new(metadata));
        intercept.insert(name, Arc::new(stack));
        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation: self.inner.generation,
                isolate_typed: Arc::clone(&self.inner.isolate_typed),
                isolate_named: Arc::clone(&self.inner.isolate_named),
                intercept: Arc::new(intercept),
                shadow: self.inner.shadow.clone(),
                filter: self.inner.filter.clone(),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Creates a child context adding multiple interception metadata entries in a
    /// single pass, avoiding quadratic map and stack cloning.
    ///
    /// Entries for the same service are appended in iterator order after any
    /// ancestor intercepts inherited from `self`. Returns `self.clone()` without
    /// allocating when `entries` yields no items.
    pub fn intercept_named_batch<I, N>(&self, entries: I) -> Context
    where
        I: IntoIterator<Item = (N, Arc<dyn Any + Send + Sync>)>,
        N: Into<String>,
    {
        let mut iter = entries.into_iter();
        let Some((first_name, first_meta)) = iter.next() else {
            return self.clone();
        };

        let (lower_bound, _) = iter.size_hint();
        let mut grouped: FastHashMap<String, Vec<Arc<dyn Any + Send + Sync>>> =
            FastHashMap::with_capacity_and_hasher(
                1usize.saturating_add(lower_bound),
                Default::default(),
            );
        let push_item = |grouped: &mut FastHashMap<String, Vec<Arc<dyn Any + Send + Sync>>>,
                         name: N,
                         meta: Arc<dyn Any + Send + Sync>| {
            let name = name.into();
            let stack = grouped.entry(name).or_insert_with_key(|key| {
                self.inner
                    .intercept
                    .get(key)
                    .map(|existing| (**existing).clone())
                    .unwrap_or_default()
            });
            stack.push(meta);
        };
        push_item(&mut grouped, first_name, first_meta);
        for (name, meta) in iter {
            push_item(&mut grouped, name, meta);
        }

        let mut intercept = FastHashMap::with_capacity_and_hasher(
            self.inner.intercept.len().saturating_add(grouped.len()),
            Default::default(),
        );
        for (k, v) in self.inner.intercept.iter() {
            if !grouped.contains_key(k) {
                intercept.insert(k.clone(), Arc::clone(v));
            }
        }
        for (k, stack) in grouped {
            intercept.insert(k, Arc::new(stack));
        }

        Context {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&self.inner.root),
                fiber: self.inner.fiber.clone(),
                generation: self.inner.generation,
                isolate_typed: Arc::clone(&self.inner.isolate_typed),
                isolate_named: Arc::clone(&self.inner.isolate_named),
                intercept: Arc::new(intercept),
                shadow: self.inner.shadow.clone(),
                filter: self.inner.filter.clone(),
                meta: Arc::clone(&self.inner.meta),
            }),
        }
    }

    /// Collects all typed interception metadata values for `name` ordered from
    /// outermost ancestor to innermost context.
    #[doc(hidden)]
    pub fn collect_intercepts<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Vec<M> {
        self.collect_intercepts_with_leading(name, None)
    }

    /// Collects all typed interception metadata values for `name` ordered from
    /// outermost ancestor to innermost context, optionally preceded by a leading
    /// declaring-fiber metadata entry without shifting elements.
    pub(crate) fn collect_intercepts_with_leading<M: Clone + Send + Sync + 'static>(
        &self,
        name: &str,
        leading: Option<M>,
    ) -> Vec<M> {
        let Some(stack) = self.inner.intercept.get(name) else {
            return match leading {
                Some(meta) => vec![meta],
                None => Vec::new(),
            };
        };
        let mut values = Vec::with_capacity(stack.len() + usize::from(leading.is_some()));
        if let Some(meta) = leading {
            values.push(meta);
        }
        for value in stack.iter() {
            if let Some(typed) = value.downcast_ref::<M>() {
                values.push(typed.clone());
            }
        }
        values
    }

    /// Checks whether two contexts point to the exact same underlying `ContextNode`.
    pub fn ptr_eq(&self, other: &Context) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Enqueues a background future on this context's root scheduler.
    ///
    /// When an external [`Spawner`] is configured, the task is handed to it immediately;
    /// otherwise it is queued for cooperative execution via [`Context::tick`],
    /// [`Context::flush`], or fiber lifecycle futures.
    pub fn spawn(&self, fut: BoxFuture<'static, ()>) {
        self.inner.root.scheduler.spawn(fut);
    }

    /// Polls all queued fiber lifecycle tasks until quiescent (analogous to `await setImmediate()`).
    pub fn tick(&self) -> TickFuture {
        self.inner.root.scheduler.tick()
    }

    /// Polls all queued fiber lifecycle tasks to completion.
    pub fn flush(&self) -> FlushFuture {
        self.inner.root.scheduler.flush()
    }
}

impl Context {
    /// Resolves a typed service enforcing `inject` permissions, returning `Result<Scoped<S>, AccessError>`.
    #[inline]
    pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
        self.inner.root.services.resolve_service_typed::<S>(self)
    }

    /// Resolves a service by name enforcing `inject` permissions, downcasting to `T`.
    pub fn service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.services().service_named::<T>(name)
    }

    /// Resolves an optionally declared typed service enforcing `inject` permissions.
    ///
    /// Returns `Ok(Some(Scoped<S>))` when present, `Ok(None)` when declared optional and absent,
    /// and `Err(AccessError)` when undeclared, inactive, or mismatched in type.
    #[inline]
    pub fn optional_service<S: Service>(&self) -> Result<Option<Scoped<S>>, AccessError> {
        self.inner
            .root
            .services
            .resolve_optional_service_typed::<S>(self)
    }

    /// Resolves an optionally declared service by name enforcing `inject` permissions, downcasting to `T`.
    ///
    /// Returns `Ok(Some(Scoped<T>))` when present, `Ok(None)` when declared optional and absent,
    /// and `Err(AccessError)` when undeclared, inactive, or mismatched in type.
    pub fn optional_service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Option<Scoped<T>>, AccessError> {
        self.services().optional_service_named::<T>(name)
    }

    /// Resolves a service inside a namespace (e.g. `namespace = "std"`, `key = "foo"` -> `"std:foo"`).
    pub fn service_in_namespace<T: Any + Send + Sync + 'static>(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.services().service_in_namespace::<T>(namespace, key)
    }

    /// Gets a typed service without requiring `inject`, returning `Option<Scoped<S>>`.
    #[inline]
    pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
        self.inner.root.services.get_typed::<S>(self)
    }

    /// Gets a service by name without requiring `inject`.
    pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
        self.services().get_named::<T>(name)
    }

    /// Registers a typed [`Service`] implementation on this context, automatically
    /// withdrawing it when the owning fiber unloads.
    #[track_caller]
    pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
        self.inner.root.services.provide_typed::<S>(self, service)
    }

    /// Registers a named service value on this context.
    #[track_caller]
    pub fn provide_named<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        value: Arc<T>,
    ) -> Result<Disposable, CoreError> {
        self.services().provide_named(name, value)
    }

    /// Replaces the value of a typed service provided by the current fiber.
    pub fn set_service<S: Service>(&self, service: Arc<S>) -> Result<(), AccessError> {
        self.services().set::<S>(service)
    }

    /// Replaces the value of a named service provided by the current fiber.
    pub fn set_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
        value: Arc<T>,
    ) -> Result<(), AccessError> {
        self.services().set_named(name, value)
    }

    /// Instantiates a [`Component`] in this context and returns its [`Fiber`].
    pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
        self.components().use_component(component)
    }

    /// Instantiates a [`Component`] with explicit configuration and [`FiberOptions`].
    pub fn use_component_with(
        &self,
        component: Component,
        config: Arc<dyn Any + Send + Sync>,
        options: FiberOptions,
    ) -> Result<Fiber, CoreError> {
        self.components()
            .use_component_with(component, config, options)
    }

    /// Shorthand for registering a child component with required dependencies `deps`.
    pub fn inject<F>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError>
    where
        F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
    {
        self.components().inject(deps, callback)
    }

    /// Shorthand for registering an async child component with required dependencies `deps`.
    pub fn inject_async<F>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError>
    where
        F: Fn(Context) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        self.components().inject_async(deps, callback)
    }

    /// Registers a revertible effect on this context's fiber.
    #[track_caller]
    pub fn effect<F>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError>
    where
        F: FnOnce() -> Result<EffectOutput, CoreError>,
    {
        if self.inner.shadow.is_none() {
            return self.inner.fiber.effect_in_context(self, setup, label);
        }
        let owner = self.use_site();
        owner.fiber().effect_in_context(&owner, setup, label)
    }

    /// Subscribes a synchronous typed event listener automatically cleaned up when this context's fiber unloads.
    ///
    /// Accepted for both [`SyncMode`] and [`AsyncMode`](crate::AsyncMode) events.
    pub fn on<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        self.events().on::<E, F>(listener, options)
    }

    /// Subscribes a one-shot synchronous typed event listener.
    ///
    /// Accepted for both [`SyncMode`] and [`AsyncMode`](crate::AsyncMode) events.
    pub fn once<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        self.events().once::<E, F>(listener, options)
    }

    /// Dispatches a [`SyncMode`] typed event synchronously to all matching listeners.
    #[inline]
    pub fn emit<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> Result<(), crate::error::AggregateError> {
        self.inner
            .root
            .events
            .emit_sync_filtered::<E>(None, None, payload)
    }

    /// Dispatches a [`SyncMode`] typed event synchronously with a filtering context.
    #[inline]
    pub fn emit_with<E: EventKey<Mode = SyncMode>>(
        &self,
        source: &Context,
        payload: &E::Payload,
    ) -> Result<(), crate::error::AggregateError> {
        self.inner
            .root
            .events
            .emit_sync_filtered::<E>(Some(source), None, payload)
    }

    #[doc(hidden)]
    pub fn isolate_named_ptr_eq(&self, other: &Context) -> bool {
        Arc::ptr_eq(&self.inner.isolate_named, &other.inner.isolate_named)
    }

    #[doc(hidden)]
    pub fn isolate_typed_ptr_eq(&self, other: &Context) -> bool {
        Arc::ptr_eq(&self.inner.isolate_typed, &other.inner.isolate_typed)
    }

    #[doc(hidden)]
    pub fn intercept_map_ptr_eq(&self, other: &Context) -> bool {
        Arc::ptr_eq(&self.inner.intercept, &other.inner.intercept)
    }

    #[doc(hidden)]
    pub fn intercept_stack_ptr_eq(&self, name: &str, other: &Context) -> bool {
        match (
            self.inner.intercept.get(name),
            other.inner.intercept.get(name),
        ) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    #[doc(hidden)]
    pub fn runtime_name_epoch(&self) -> u64 {
        self.inner.root.runtime_name_epoch.load(Ordering::Acquire)
    }

    #[doc(hidden)]
    pub fn realm_of_or_init_for_test(&self, name: &str) -> RealmId {
        self.realm_of_or_init(name)
    }

    #[doc(hidden)]
    pub fn service_epoch_realms(&self, name: &str) -> Option<Vec<RealmId>> {
        let epochs = read(&self.inner.root.service_epochs);
        epochs
            .get(name)
            .map(|realms| realms.keys().copied().collect())
    }

    #[doc(hidden)]
    pub fn touch_service_epoch_counter(&self, name: &str, realm: RealmId) {
        let _ = self.inner.root.service_epoch_counter(name, realm);
    }

    #[doc(hidden)]
    pub fn bump_service_epoch_for_test(&self, name: &str, realm: RealmId) {
        self.inner.root.bump_service_epoch(name, realm);
    }
}

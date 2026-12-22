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

pub const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_millis(10_000);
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
    state: Arc<Mutex<DeadlineState>>,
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
                .expect("sleep initialized")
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
    state: Arc<Mutex<DeadlineState>>,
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
                state
                    .entries
                    .is_empty()
                    .then(|| state.driver_waker.take())
                    .flatten()
            };
            if let Some(w) = wake_driver {
                w.wake();
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct RootDeadlineCoordinator {
    state: Arc<Mutex<DeadlineState>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl RootDeadlineCoordinator {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(DeadlineState {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RealmId(u64);

impl RealmId {
    pub fn new() -> Self {
        Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed))
    }

    pub fn raw(self) -> u64 {
        self.0
    }
}

impl Default for RealmId {
    fn default() -> Self {
        Self::new()
    }
}

pub type ContextFilter = Arc<dyn Fn(&Context) -> bool + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IsolateEntry {
    pub(crate) realm: RealmId,
    pub(crate) version: u64,
}

pub(crate) type TypedIsolateMap = FastHashMap<TypeId, (&'static str, RealmId)>;
pub(crate) type NamedIsolateMap = FastHashMap<String, IsolateEntry>;
pub(crate) type InterceptMap = FastHashMap<String, Arc<Vec<Arc<dyn Any + Send + Sync>>>>;
pub(crate) type MetaMap = FastHashMap<String, Arc<dyn Any + Send + Sync>>;

macro_rules! empty_arc_map {
    ($fn_name:ident => $ty:ty) => {
        #[inline]
        fn $fn_name() -> Arc<$ty> {
            static EMPTY: OnceLock<Arc<$ty>> = OnceLock::new();
            Arc::clone(EMPTY.get_or_init(|| Arc::new(FastHashMap::default())))
        }
    };
}

empty_arc_map!(empty_typed_isolate_map => TypedIsolateMap);
empty_arc_map!(empty_named_isolate_map => NamedIsolateMap);
empty_arc_map!(empty_intercept_map => InterceptMap);
empty_arc_map!(empty_meta_map => MetaMap);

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
        if let Some(counter) = read(&self.service_epochs)
            .get(name)
            .and_then(|r| r.get(&realm))
            .and_then(Weak::upgrade)
        {
            return counter;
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
            let Some(weak) = epochs.get(name).and_then(|r| r.get(&realm)) else {
                return;
            };
            if let Some(counter) = weak.upgrade() {
                counter.fetch_add(1, Ordering::Release);
                return;
            }
        }
        let mut epochs = write(&self.service_epochs);
        if let Some(realms) = epochs.get_mut(name) {
            if let Some(weak) = realms.get(&realm) {
                if let Some(counter) = weak.upgrade() {
                    counter.fetch_add(1, Ordering::Release);
                } else {
                    realms.remove(&realm);
                }
            }
            if realms.is_empty() {
                epochs.remove(name);
            }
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
                    .and_then(|r| r.get(&entry.realm))
                    .is_some_and(|w| w.strong_count() == 0)
            })
        };
        if !has_dead {
            return;
        }
        let mut epochs = write(&self.service_epochs);
        for (name, entry) in isolates {
            if let Some(realms) = epochs.get_mut(name.as_str()) {
                if realms
                    .get(&entry.realm)
                    .is_some_and(|w| w.strong_count() == 0)
                {
                    realms.remove(&entry.realm);
                }
                if realms.is_empty() {
                    epochs.remove(name.as_str());
                }
            }
        }
    }

    pub(crate) fn get_or_create_root_realm(&self, name: &str) -> RealmId {
        if self.has_root_realms.load(Ordering::Acquire)
            && let Some(&realm) = read(&self.root_realms).get(name)
        {
            return realm;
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
        read(&self.root_realms).get(name).copied()
    }

    pub(crate) fn get_or_create_root_realm_typed<S: Service>(&self) -> RealmId {
        let type_id = TypeId::of::<S>();
        if self.has_root_realms_typed.load(Ordering::Acquire)
            && let Some(&realm) = read(&self.root_realms_typed).get(&type_id)
        {
            return realm;
        }
        let realm = self.get_or_create_root_realm(S::NAME);
        write(&self.root_realms_typed).insert(type_id, realm);
        self.has_root_realms_typed.store(true, Ordering::Release);
        realm
    }

    #[inline]
    pub(crate) fn get_root_realm_typed<S: Service>(&self) -> Option<RealmId> {
        if !self.has_root_realms.load(Ordering::Acquire) {
            return None;
        }
        if self.has_root_realms_typed.load(Ordering::Acquire)
            && let Some(&realm) = read(&self.root_realms_typed).get(&TypeId::of::<S>())
        {
            return Some(realm);
        }
        self.get_root_realm(S::NAME)
    }

    pub(crate) fn resolve_fiber_options(&self, mut options: FiberOptions) -> (FiberOptions, bool) {
        let cfg = read(&self.timeouts);
        let resolve = |opt: Option<Duration>, default: Option<Duration>| match opt {
            None => default,
            Some(d) if d.is_zero() => None,
            Some(d) => Some(d),
        };
        options.apply_timeout = resolve(options.apply_timeout, cfg.apply_timeout);
        options.dispose_timeout = resolve(options.dispose_timeout, cfg.dispose_timeout);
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
        (!self.isolate_named.is_empty())
            .then(|| self.isolate_named.get(name).map(|e| e.version))
            .flatten()
    }

    #[inline]
    pub(crate) fn realm_of(&self, root: &RootState, name: &str) -> Option<RealmId> {
        if !self.isolate_named.is_empty()
            && let Some(e) = self.isolate_named.get(name)
        {
            return Some(e.realm);
        }
        root.get_root_realm(name)
    }

    #[inline]
    pub(crate) fn realm_of_or_init(&self, root: &RootState, name: &str) -> RealmId {
        if !self.isolate_named.is_empty()
            && let Some(e) = self.isolate_named.get(name)
        {
            return e.realm;
        }
        root.get_or_create_root_realm(name)
    }
}

#[derive(Clone)]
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
    pub fn new() -> Self {
        Self::create(None)
    }

    pub fn with_spawner(spawner: Arc<dyn Spawner>) -> Self {
        Self::create(Some(spawner))
    }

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

    #[inline]
    fn derive(&self, f: impl FnOnce(&mut ContextNode)) -> Context {
        let mut node = (*self.inner).clone();
        f(&mut node);
        Context {
            inner: Arc::new(node),
        }
    }

    pub fn root(&self) -> Context {
        self.inner.fiber.root_ctx().unwrap_or_else(|| self.clone())
    }

    pub fn fiber(&self) -> &Fiber {
        &self.inner.fiber
    }

    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    pub fn apply_timeout(&self) -> Option<Duration> {
        read(&self.inner.root.timeouts).apply_timeout
    }

    pub fn set_apply_timeout(&self, timeout: Option<Duration>) {
        write(&self.inner.root.timeouts).apply_timeout = normalize_timeout(timeout);
    }

    pub fn dispose_timeout(&self) -> Option<Duration> {
        read(&self.inner.root.timeouts).dispose_timeout
    }

    pub fn set_dispose_timeout(&self, timeout: Option<Duration>) {
        write(&self.inner.root.timeouts).dispose_timeout = normalize_timeout(timeout);
    }

    pub fn sleep(&self) -> Option<SleepFn> {
        read(&self.inner.root.timeouts).sleep.clone()
    }

    pub fn set_sleep(&self, sleep: Option<SleepFn>) {
        let mut cfg = write(&self.inner.root.timeouts);
        cfg.sleep = sleep;
        cfg.using_default_sleep = false;
    }

    pub fn disable_timeouts(&self) {
        let mut cfg = write(&self.inner.root.timeouts);
        cfg.apply_timeout = None;
        cfg.dispose_timeout = None;
    }

    pub fn services(&self) -> ServiceRegistry {
        ServiceRegistry::new(self.clone(), Arc::clone(&self.inner.root.services))
    }

    pub fn components(&self) -> ComponentRegistry {
        ComponentRegistry::new(self.clone(), Arc::clone(&self.inner.root.components))
    }

    pub fn dependency_graph(&self) -> DependencyGraphSnapshot {
        self.inner.root.components.collect_dependency_graph()
    }

    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.use_site(), Arc::clone(&self.inner.root.events))
    }

    pub fn use_site(&self) -> Context {
        if self.inner.shadow.is_none() {
            self.clone()
        } else {
            self.derive(|n| n.shadow = None)
        }
    }

    pub fn def_site(&self) -> Context {
        match &self.inner.shadow {
            Some(shadow) => Context {
                inner: Arc::clone(shadow),
            },
            None => self.clone(),
        }
    }

    pub fn shadow_depth(&self) -> usize {
        let mut depth = 0;
        let mut cursor = self.inner.shadow.as_ref();
        while let Some(node) = cursor {
            depth += 1;
            cursor = node.shadow.as_ref();
        }
        depth
    }

    pub(crate) fn with_shadow(&self, def_site: &Context) -> Context {
        let resolved = def_site.def_site();
        self.derive(|n| n.shadow = Some(Arc::clone(&resolved.inner)))
    }

    pub(crate) fn with_fiber(&self, fiber: Fiber) -> Context {
        let generation = fiber.generation();
        self.derive(|n| {
            n.fiber = fiber;
            n.generation = generation;
            n.shadow = None;
        })
    }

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

    pub(crate) fn with_generation(&self, generation: u64) -> Context {
        self.derive(|n| n.generation = generation)
    }

    pub fn extend(&self) -> Context {
        self.derive(|_| {})
    }

    pub fn extend_with<T: Any + Send + Sync + 'static>(
        &self,
        key: impl Into<String>,
        value: T,
    ) -> Context {
        let mut meta = (*self.inner.meta).clone();
        meta.insert(key.into(), Arc::new(value));
        self.derive(|n| n.meta = Arc::new(meta))
    }

    pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> {
        self.inner
            .meta
            .get(key)
            .and_then(|v| Arc::clone(v).downcast::<T>().ok())
    }

    pub fn with_filter<F: Fn(&Context) -> bool + Send + Sync + 'static>(
        &self,
        filter: F,
    ) -> Context {
        self.derive(|n| n.filter = Some(Arc::new(filter)))
    }

    pub fn filter_predicate(&self) -> Option<&ContextFilter> {
        self.inner.filter.as_ref()
    }

    pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context {
        let realm = realm.unwrap_or_default();
        let version = NEXT_ISOLATE_VERSION.fetch_add(1, Ordering::Relaxed);
        let mut isolate_typed = (*self.inner.isolate_typed).clone();
        isolate_typed.insert(TypeId::of::<S>(), (S::NAME, realm));
        let mut isolate_named = (*self.inner.isolate_named).clone();
        isolate_named.insert(S::NAME.to_owned(), IsolateEntry { realm, version });
        self.derive(|n| {
            n.isolate_typed = Arc::new(isolate_typed);
            n.isolate_named = Arc::new(isolate_named);
        })
    }

    pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context {
        self.isolate_named_batch([(name.into(), realm)])
    }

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
        let mut insert_entry = |name: N, realm: Option<RealmId>| {
            let realm = realm.unwrap_or_default();
            let version = NEXT_ISOLATE_VERSION.fetch_add(1, Ordering::Relaxed);
            isolate_named.insert(name.into(), IsolateEntry { realm, version });
        };
        insert_entry(first_name, first_realm);
        for (name, realm) in iter {
            insert_entry(name, realm);
        }
        let isolate_typed = if !self.inner.isolate_typed.is_empty()
            && self
                .inner
                .isolate_typed
                .values()
                .any(|(svc_name, existing)| {
                    isolate_named
                        .get(*svc_name)
                        .is_some_and(|e| e.realm != *existing)
                }) {
            let mut next = (*self.inner.isolate_typed).clone();
            for (svc_name, existing) in next.values_mut() {
                if let Some(e) = isolate_named.get(*svc_name) {
                    *existing = e.realm;
                }
            }
            Arc::new(next)
        } else {
            Arc::clone(&self.inner.isolate_typed)
        };
        self.derive(|n| {
            n.isolate_typed = isolate_typed;
            n.isolate_named = Arc::new(isolate_named);
        })
    }

    #[inline]
    #[doc(hidden)]
    pub fn isolate_version(&self, name: &str) -> Option<u64> {
        (!self.inner.isolate_named.is_empty())
            .then(|| self.inner.isolate_named.get(name).map(|e| e.version))
            .flatten()
    }

    #[inline]
    pub fn realm_of(&self, name: &str) -> Option<RealmId> {
        if !self.inner.isolate_named.is_empty()
            && let Some(e) = self.inner.isolate_named.get(name)
        {
            return Some(e.realm);
        }
        self.inner.root.get_root_realm(name)
    }

    #[inline]
    #[doc(hidden)]
    pub fn realm_of_typed<S: Service>(&self) -> Option<RealmId> {
        if !self.inner.isolate_typed.is_empty()
            && let Some(&(_, realm)) = self.inner.isolate_typed.get(&TypeId::of::<S>())
        {
            return Some(realm);
        }
        if !self.inner.isolate_named.is_empty()
            && let Some(e) = self.inner.isolate_named.get(S::NAME)
        {
            return Some(e.realm);
        }
        self.inner.root.get_root_realm_typed::<S>()
    }

    pub(crate) fn realm_of_or_init(&self, name: &str) -> RealmId {
        if !self.inner.isolate_named.is_empty()
            && let Some(e) = self.inner.isolate_named.get(name)
        {
            return e.realm;
        }
        self.inner.root.get_or_create_root_realm(name)
    }

    pub(crate) fn realm_of_or_init_typed<S: Service>(&self) -> RealmId {
        if !self.inner.isolate_typed.is_empty()
            && let Some(&(_, realm)) = self.inner.isolate_typed.get(&TypeId::of::<S>())
        {
            return realm;
        }
        if !self.inner.isolate_named.is_empty()
            && let Some(e) = self.inner.isolate_named.get(S::NAME)
        {
            return e.realm;
        }
        self.inner.root.get_or_create_root_realm_typed::<S>()
    }

    pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context {
        self.intercept_named(S::NAME, metadata)
    }

    pub fn intercept_named<M: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        metadata: M,
    ) -> Context {
        self.intercept_named_batch([(
            name.into(),
            Arc::new(metadata) as Arc<dyn Any + Send + Sync>,
        )])
    }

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
        let mut push_item = |name: N, meta: Arc<dyn Any + Send + Sync>| {
            grouped
                .entry(name.into())
                .or_insert_with_key(|k| {
                    self.inner
                        .intercept
                        .get(k)
                        .map(|existing| (**existing).clone())
                        .unwrap_or_default()
                })
                .push(meta);
        };
        push_item(first_name, first_meta);
        for (name, meta) in iter {
            push_item(name, meta);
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
        self.derive(|n| n.intercept = Arc::new(intercept))
    }

    #[doc(hidden)]
    pub fn collect_intercepts<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Vec<M> {
        self.collect_intercepts_with_leading(name, None)
    }

    pub(crate) fn collect_intercepts_with_leading<M: Clone + Send + Sync + 'static>(
        &self,
        name: &str,
        leading: Option<M>,
    ) -> Vec<M> {
        let Some(stack) = self.inner.intercept.get(name) else {
            return leading.into_iter().collect();
        };
        let mut values = Vec::with_capacity(stack.len() + usize::from(leading.is_some()));
        if let Some(meta) = leading {
            values.push(meta);
        }
        for v in stack.iter() {
            if let Some(typed) = v.downcast_ref::<M>() {
                values.push(typed.clone());
            }
        }
        values
    }

    pub fn ptr_eq(&self, other: &Context) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub fn spawn(&self, fut: BoxFuture<'static, ()>) {
        self.inner.root.scheduler.spawn(fut);
    }

    pub fn tick(&self) -> TickFuture {
        self.inner.root.scheduler.tick()
    }

    pub fn flush(&self) -> FlushFuture {
        self.inner.root.scheduler.flush()
    }

    #[inline]
    pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
        self.inner.root.services.resolve_service_typed::<S>(self)
    }

    pub fn service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.services().service_named::<T>(name)
    }

    #[inline]
    pub fn optional_service<S: Service>(&self) -> Result<Option<Scoped<S>>, AccessError> {
        self.inner
            .root
            .services
            .resolve_optional_service_typed::<S>(self)
    }

    pub fn optional_service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Option<Scoped<T>>, AccessError> {
        self.services().optional_service_named::<T>(name)
    }

    pub fn service_in_namespace<T: Any + Send + Sync + 'static>(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.services().service_in_namespace::<T>(namespace, key)
    }

    #[inline]
    pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
        self.inner.root.services.get_typed::<S>(self)
    }

    pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
        self.services().get_named::<T>(name)
    }

    #[track_caller]
    pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
        self.inner.root.services.provide_typed::<S>(self, service)
    }

    #[track_caller]
    pub fn provide_named<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        value: Arc<T>,
    ) -> Result<Disposable, CoreError> {
        self.services().provide_named(name, value)
    }

    pub fn set_service<S: Service>(&self, service: Arc<S>) -> Result<(), AccessError> {
        self.services().set::<S>(service)
    }

    pub fn set_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
        value: Arc<T>,
    ) -> Result<(), AccessError> {
        self.services().set_named(name, value)
    }

    pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
        self.components().use_component(component)
    }

    pub fn use_component_with(
        &self,
        component: Component,
        config: Arc<dyn Any + Send + Sync>,
        options: FiberOptions,
    ) -> Result<Fiber, CoreError> {
        self.components()
            .use_component_with(component, config, options)
    }

    pub fn inject<F>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError>
    where
        F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
    {
        self.components().inject(deps, callback)
    }

    pub fn inject_async<F>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError>
    where
        F: Fn(Context) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        self.components().inject_async(deps, callback)
    }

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

    pub fn on<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        self.events().on::<E, F>(listener, options)
    }

    pub fn once<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        self.events().once::<E, F>(listener, options)
    }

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
        matches!(
            (
                self.inner.intercept.get(name),
                other.inner.intercept.get(name),
            ),
            (Some(a), Some(b)) if Arc::ptr_eq(a, b)
        )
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
        read(&self.inner.root.service_epochs)
            .get(name)
            .map(|r| r.keys().copied().collect())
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

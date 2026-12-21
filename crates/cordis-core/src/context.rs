use crate::component::{Component, ComponentRegistry, ComponentRegistryInner, Inject};
use crate::error::{AccessError, CoreError};
use crate::events::{
    EventEmitter, EventEmitterInner, EventKey, EventOptions, SupportsSyncListener, SyncMode,
};
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberOptions, SleepFn};
use crate::lock::{read, write};
use crate::reflect::{ServiceRegistry, ServiceRegistryInner};
use crate::scheduler::{FlushFuture, Scheduler, Spawner, TickFuture};
use crate::scoped::Scoped;
use crate::service::Service;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Default deadline for component activation (`apply`), matching Fastify `pluginTimeout`.
pub const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_millis(10_000);

/// Default deadline for fiber teardown (`dispose`).
pub const DEFAULT_DISPOSE_TIMEOUT: Duration = Duration::from_millis(10_000);

#[cfg(not(target_arch = "wasm32"))]
fn default_sleep_fn() -> Option<SleepFn> {
    Some(Arc::new(|duration: Duration| {
        if tokio::runtime::Handle::try_current().is_ok()
            && let Ok(sleep) = std::panic::catch_unwind(|| tokio::time::sleep(duration))
        {
            return Box::pin(sleep);
        }
        Box::pin(futures_util::future::pending())
    }))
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
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            apply_timeout: Some(DEFAULT_APPLY_TIMEOUT),
            dispose_timeout: Some(DEFAULT_DISPOSE_TIMEOUT),
            sleep: default_sleep_fn(),
        }
    }
}

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ISOLATE_VERSION: AtomicU64 = AtomicU64::new(1);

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

pub(crate) type TypedIsolateMap = HashMap<TypeId, (&'static str, RealmId)>;
pub(crate) type NamedIsolateMap = HashMap<String, IsolateEntry>;
pub(crate) type InterceptMap = HashMap<String, Arc<Vec<Arc<dyn Any + Send + Sync>>>>;
pub(crate) type MetaMap = HashMap<String, Arc<dyn Any + Send + Sync>>;

/// Shared state owned by the root [`Context`] and referenced by all derived contexts.
pub(crate) struct RootState {
    pub(crate) scheduler: Scheduler,
    pub(crate) admission_epoch: AtomicU64,
    pub(crate) root_realms: RwLock<HashMap<String, RealmId>>,
    pub(crate) root_realms_typed: RwLock<HashMap<TypeId, RealmId>>,
    pub(crate) services: Arc<ServiceRegistryInner>,
    pub(crate) components: Arc<ComponentRegistryInner>,
    pub(crate) events: Arc<EventEmitterInner>,
    pub(crate) timeouts: RwLock<TimeoutConfig>,
}

impl RootState {
    #[inline]
    pub(crate) fn bump_admission_epoch(&self) {
        self.admission_epoch.fetch_add(1, Ordering::Release);
    }

    #[inline]
    pub(crate) fn admission_epoch(&self) -> u64 {
        self.admission_epoch.load(Ordering::Acquire)
    }
    pub(crate) fn get_or_create_root_realm(&self, name: &str) -> RealmId {
        {
            let realms = read(&self.root_realms);
            if let Some(&realm) = realms.get(name) {
                return realm;
            }
        }
        let mut realms = write(&self.root_realms);
        *realms.entry(name.to_owned()).or_default()
    }

    pub(crate) fn get_root_realm(&self, name: &str) -> Option<RealmId> {
        let realms = read(&self.root_realms);
        realms.get(name).copied()
    }

    pub(crate) fn get_or_create_root_realm_typed<S: Service>(&self) -> RealmId {
        let type_id = TypeId::of::<S>();
        {
            let typed = read(&self.root_realms_typed);
            if let Some(&realm) = typed.get(&type_id) {
                return realm;
            }
        }
        let realm = self.get_or_create_root_realm(S::NAME);
        let mut typed = write(&self.root_realms_typed);
        typed.insert(type_id, realm);
        realm
    }

    pub(crate) fn get_root_realm_typed<S: Service>(&self) -> Option<RealmId> {
        let type_id = TypeId::of::<S>();
        {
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
    pub(crate) fn resolve_fiber_options(&self, mut options: FiberOptions) -> FiberOptions {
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
        if options.sleep.is_none() {
            options.sleep = cfg.sleep.clone();
        }
        options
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
            admission_epoch: AtomicU64::new(1),
            root_realms: RwLock::new(HashMap::new()),
            root_realms_typed: RwLock::new(HashMap::new()),
            services,
            components: Arc::new(ComponentRegistryInner::new()),
            events: Arc::new(EventEmitterInner::new("ctx")),
            timeouts: RwLock::new(TimeoutConfig::default()),
        });

        let root_fiber = Fiber::new_root(Arc::clone(&root));
        let root_gen = root_fiber.generation();
        let ctx = Self {
            inner: Arc::new(ContextNode {
                root: Arc::clone(&root),
                fiber: root_fiber.clone(),
                generation: root_gen,
                isolate_typed: Arc::new(HashMap::new()),
                isolate_named: Arc::new(HashMap::new()),
                intercept: Arc::new(HashMap::new()),
                shadow: None,
                filter: None,
                meta: Arc::new(HashMap::new()),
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
        // Register the built-in `std` namespace and clear initial root disposables
        // (mirrors `packages/core/src/context.ts:L97-L98`).
        let _ = ctx.services().namespace("std");
        root_fiber.clear_disposables();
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
        write(&self.inner.root.timeouts).sleep = sleep;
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

    /// Returns the isolation boundary version for `name` on this context, if explicitly isolated.
    #[inline]
    pub(crate) fn isolate_version(&self, name: &str) -> Option<u64> {
        if self.inner.isolate_named.is_empty() {
            return None;
        }
        self.inner
            .isolate_named
            .get(name)
            .map(|entry| entry.version)
    }

    /// Returns the effective [`RealmId`] for service `name` in this context, if any.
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
    pub(crate) fn realm_of_typed<S: Service>(&self) -> Option<RealmId> {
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

    /// Collects all typed interception metadata values for `name` ordered from
    /// outermost ancestor to innermost context.
    pub(crate) fn collect_intercepts<M: Clone + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Vec<M> {
        let Some(stack) = self.inner.intercept.get(name) else {
            return Vec::new();
        };
        stack
            .iter()
            .filter_map(|value| value.downcast_ref::<M>().cloned())
            .collect()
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

    // ---- Convenience delegators matching Cordis Context mixins ----

    /// Resolves a typed service enforcing `inject` permissions, returning `Result<Scoped<S>, AccessError>`.
    pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
        self.services().service::<S>()
    }

    /// Resolves a service by name enforcing `inject` permissions, downcasting to `T`.
    pub fn service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.services().service_named::<T>(name)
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
    pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
        self.services().get::<S>()
    }

    /// Gets a service by name without requiring `inject`.
    pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
        self.services().get_named::<T>(name)
    }

    /// Registers a typed [`Service`] implementation on this context, automatically
    /// withdrawing it when the owning fiber unloads.
    #[track_caller]
    pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
        self.services().provide::<S>(service)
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
    pub fn emit<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> Result<(), crate::error::AggregateError> {
        self.events().emit::<E>(payload)
    }

    /// Dispatches a [`SyncMode`] typed event synchronously with a filtering context.
    pub fn emit_with<E: EventKey<Mode = SyncMode>>(
        &self,
        source: &Context,
        payload: &E::Payload,
    ) -> Result<(), crate::error::AggregateError> {
        self.events().emit_with::<E>(source, payload)
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Context <{}>", self.inner.fiber.name())
    }
}

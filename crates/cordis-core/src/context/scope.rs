#[cfg(not(target_arch = "wasm32"))]
use super::deadline::RootDeadlineCoordinator;
use super::deadline::{TimeoutConfig, normalize_timeout};
use super::shutdown::ShutdownState;
use super::state::{
    BaseContextScope, Context, ContextFilter, ContextNode, IsolateEntry, RealmId, RootState,
};
use crate::component::{ComponentRegistry, ComponentRegistryInner};
use crate::diagnostics::DependencyGraphSnapshot;
use crate::events::{EventEmitter, EventEmitterInner};
use crate::fiber::{Fiber, SleepFn};
use crate::lock::{read, write};
use crate::reflect::{ServiceRegistry, ServiceRegistryInner};
use crate::scheduler::{FlushFuture, Scheduler, Spawner, TickFuture};
use crate::service::Service;
use futures_util::future::BoxFuture;
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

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
            service_epochs: RwLock::new(HashMap::new()),
            root_realms: RwLock::new(HashMap::new()),
            root_realms_typed: RwLock::new(HashMap::new()),
            services,
            components: Arc::new(ComponentRegistryInner::new()),
            events: Arc::new(EventEmitterInner::new("ctx")),
            timeouts: RwLock::new(TimeoutConfig::default()),
            shutdown: Mutex::new(ShutdownState::new()),
            #[cfg(not(target_arch = "wasm32"))]
            deadlines: RootDeadlineCoordinator::new(),
        });

        let root_fiber = Fiber::new_root(Arc::clone(&root));
        root.components
            .register_root_fiber(root_fiber.id(), root_fiber.name());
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
}

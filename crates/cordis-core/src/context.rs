//! Scoped `Context`, isolation realms, intercept stacks, and graceful 3-phase shutdown.

use crate::catch_async_res;
use crate::component::{Component, ComponentRegistry, ComponentRegistryInner, Inject};
use crate::diagnostics::DependencyGraphSnapshot;
use crate::error::{AccessError, AggregateError, CoreError, FiberError};
use crate::events::{EventBus, EventEmitter, EventKey, EventOptions, SyncMode};
use crate::fast_hash::FastHashMap;
use crate::fiber::{
    Disposable, EffectOutput, Fiber, FiberOptions, FlushFuture, Scheduler, TickFuture,
    push_waker_dedup, run_with_deadline,
};
use crate::lock::{lock, read};
use crate::service::{Scoped, Service, ServiceRegistry, ServiceRegistryInner};
use arc_swap::ArcSwap;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll, Waker};
use std::thread::LocalKey;
use std::time::Duration;

pub const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_millis(10_000);
pub const DEFAULT_DISPOSE_TIMEOUT: Duration = Duration::from_millis(10_000);

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ISOLATE_VER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RealmId(u64);
impl_default_new!(RealmId);

impl RealmId {
    #[inline]
    pub fn new() -> Self {
        Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed))
    }

    #[inline]
    pub fn raw(self) -> u64 {
        self.0
    }
}

pub(crate) struct TimeoutConfig {
    pub(crate) apply_timeout: Option<Duration>,
    pub(crate) dispose_timeout: Option<Duration>,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            apply_timeout: Some(DEFAULT_APPLY_TIMEOUT),
            dispose_timeout: Some(DEFAULT_DISPOSE_TIMEOUT),
        }
    }
}

struct HookList<F> {
    slots: Vec<(u64, u64, Option<F>)>,
    free: Vec<usize>,
    next_seq: u64,
}

impl<F> Default for HookList<F> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            free: Vec::new(),
            next_seq: 0,
        }
    }
}

impl<F> HookList<F> {
    fn insert(&mut self, hook: F) -> (usize, u64) {
        let seq = self.next_seq;
        self.next_seq += 1;
        if let Some(idx) = self.free.pop() {
            let s = &mut self.slots[idx];
            s.0 = s.0.wrapping_add(1);
            s.1 = seq;
            s.2 = Some(hook);
            (idx, s.0)
        } else {
            let idx = self.slots.len();
            self.slots.push((1, seq, Some(hook)));
            (idx, 1)
        }
    }

    fn remove(&mut self, idx: usize, generation: u64) -> bool {
        if let Some(s) = self.slots.get_mut(idx)
            && s.0 == generation
            && s.2.is_some()
        {
            s.2 = None;
            s.0 = s.0.wrapping_add(1);
            self.free.push(idx);
            true
        } else {
            false
        }
    }

    fn drain_ordered(&mut self, fifo: bool) -> Vec<F> {
        let mut items: Vec<(u64, F)> = self
            .slots
            .iter_mut()
            .enumerate()
            .filter_map(|(idx, s)| {
                s.2.take().map(|h| {
                    s.0 = s.0.wrapping_add(1);
                    self.free.push(idx);
                    (s.1, h)
                })
            })
            .collect();
        if fifo {
            items.sort_unstable_by_key(|(seq, _)| *seq);
        } else {
            items.sort_unstable_by(|(a, _), (b, _)| b.cmp(a));
        }
        items.into_iter().map(|(_, f)| f).collect()
    }
}

type ShutdownHookFn =
    Box<dyn FnOnce(Option<&str>) -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static>;
type BootstrapHookFn =
    Box<dyn FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static>;

enum PhaseRunState {
    Idle,
    Running { waiters: Vec<Waker> },
    Completed(Result<(), CoreError>),
}

pub(crate) struct ShutdownState {
    before_shutdown: HookList<ShutdownHookFn>,
    on_shutdown: HookList<ShutdownHookFn>,
    run_state: PhaseRunState,
}

pub(crate) struct BootstrapState {
    hooks: HookList<BootstrapHookFn>,
    run_state: PhaseRunState,
}

#[derive(Clone, Default)]
pub(crate) struct DefaultRealmsSnapshot {
    by_name: HashMap<String, RealmId>,
    by_type: FastHashMap<TypeId, RealmId>,
}

pub(crate) struct RootState {
    pub(crate) scheduler: Scheduler,
    pub(crate) services: Arc<ServiceRegistryInner>,
    pub(crate) components: Arc<ComponentRegistryInner>,
    pub(crate) events: Arc<EventBus>,
    pub(crate) timeouts: RwLock<TimeoutConfig>,
    pub(crate) default_realms: ArcSwap<DefaultRealmsSnapshot>,
    pub(crate) default_realms_write: Mutex<()>,
    pub(crate) shutdown: Mutex<ShutdownState>,
    pub(crate) bootstrap: Mutex<BootstrapState>,
    pub(crate) root_fiber: OnceLock<Fiber>,
}

#[derive(Clone)]
struct ContextInner {
    root: Arc<RootState>,
    fiber: Fiber,
    generation: u64,
    shadow: Option<Arc<ContextInner>>,
    isolate_named: Arc<FastHashMap<String, (RealmId, u64)>>,
    intercept: Arc<HashMap<String, Vec<Arc<dyn Any + Send + Sync>>>>,
    meta: Arc<HashMap<String, Arc<dyn Any + Send + Sync>>>,
}

#[derive(Clone)]
pub struct Context {
    inner: Arc<ContextInner>,
}
impl_default_new!(Context);

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("fiber_id", &self.inner.fiber.id())
            .field("generation", &self.inner.generation)
            .finish()
    }
}

impl Context {
    pub fn new() -> Self {
        let root = Arc::new(RootState {
            scheduler: Scheduler::new(),
            services: Arc::new(ServiceRegistryInner::new()),
            components: Arc::new(ComponentRegistryInner::new()),
            events: Arc::new(EventBus::new()),
            timeouts: RwLock::new(TimeoutConfig::default()),
            default_realms: ArcSwap::from_pointee(DefaultRealmsSnapshot::default()),
            default_realms_write: Mutex::new(()),
            shutdown: Mutex::new(ShutdownState {
                before_shutdown: HookList::default(),
                on_shutdown: HookList::default(),
                run_state: PhaseRunState::Idle,
            }),
            bootstrap: Mutex::new(BootstrapState {
                hooks: HookList::default(),
                run_state: PhaseRunState::Idle,
            }),
            root_fiber: OnceLock::new(),
        });
        let rf = Fiber::new_root(Arc::clone(&root));
        let _ = root.root_fiber.set(rf.clone());
        Self::root_with_fiber(root, rf)
    }

    pub(crate) fn root_with_fiber(root: Arc<RootState>, fiber: Fiber) -> Self {
        Self {
            inner: Arc::new(ContextInner {
                root,
                fiber,
                generation: 1,
                shadow: None,
                isolate_named: Arc::new(FastHashMap::default()),
                intercept: Arc::new(HashMap::new()),
                meta: Arc::new(HashMap::new()),
            }),
        }
    }

    fn map_inner(&self, f: impl FnOnce(&mut ContextInner)) -> Self {
        let mut i = (*self.inner).clone();
        f(&mut i);
        Self { inner: Arc::new(i) }
    }

    pub(crate) fn child_for_fiber(&self, fiber: Fiber, generation: u64) -> Self {
        self.use_site().map_inner(|i| {
            i.fiber = fiber;
            i.generation = generation;
        })
    }

    #[inline]
    pub(crate) fn root_state_arc(&self) -> Arc<RootState> {
        Arc::clone(&self.inner.root)
    }

    #[inline]
    pub(crate) fn has_shadow(&self) -> bool {
        self.inner.shadow.is_some()
    }

    #[inline]
    pub(crate) fn isolated_realm(&self, name: &str) -> Option<RealmId> {
        if self.inner.isolate_named.is_empty() {
            None
        } else {
            self.inner.isolate_named.get(name).map(|(r, _)| *r)
        }
    }

    #[inline]
    pub(crate) fn is_root_realm(&self, name: &str, realm: RealmId) -> bool {
        self.inner.root.default_realms.load().by_name.get(name) == Some(&realm)
    }

    pub(crate) fn with_shadow(&self, def_site: &Context) -> Context {
        self.use_site()
            .map_inner(|i| i.shadow = Some(Arc::clone(&def_site.def_site().inner)))
    }

    pub(crate) fn realm_of_or_init(&self, name: &str) -> RealmId {
        self.realm_of_or_init_opt(name, None)
    }

    pub(crate) fn realm_of_or_init_typed(&self, name: &str, type_id: TypeId) -> RealmId {
        self.realm_of_or_init_opt(name, Some(type_id))
    }

    fn realm_of_or_init_opt(&self, name: &str, type_id: Option<TypeId>) -> RealmId {
        if !self.inner.isolate_named.is_empty()
            && let Some((r, _)) = self.inner.isolate_named.get(name)
        {
            return *r;
        }
        {
            let s = self.inner.root.default_realms.load();
            if let Some(&r) = s.by_name.get(name)
                && type_id.is_none_or(|t| s.by_type.get(&t) == Some(&r))
            {
                return r;
            }
        }
        let _g = lock(&self.inner.root.default_realms_write);
        let cur = self.inner.root.default_realms.load();
        let existing = cur.by_name.get(name).copied();
        if let Some(r) = existing
            && type_id.is_none_or(|t| cur.by_type.get(&t) == Some(&r))
        {
            return r;
        }
        let mut next = (**cur).clone();
        let realm = existing.unwrap_or_default();
        next.by_name.entry(name.to_owned()).or_insert(realm);
        if let Some(t) = type_id {
            next.by_type.insert(t, realm);
        }
        self.inner.root.default_realms.store(Arc::new(next));
        realm
    }

    pub(crate) fn collect_intercepts_with_leading<M: Clone + Send + Sync + 'static>(
        &self,
        name: &str,
        leading: Option<M>,
    ) -> Vec<M> {
        let mut out: Vec<M> = leading.into_iter().collect();
        if let Some(stack) = self.inner.intercept.get(name) {
            out.extend(
                stack
                    .iter()
                    .filter_map(|item| item.downcast_ref::<M>().cloned()),
            );
        }
        out
    }

    pub fn def_site(&self) -> Context {
        let mut cur = &self.inner;
        while let Some(next) = &cur.shadow {
            cur = next;
        }
        Self {
            inner: Arc::clone(cur),
        }
    }

    pub fn root(&self) -> Context {
        Self::root_with_fiber(
            Arc::clone(&self.inner.root),
            self.inner
                .root
                .root_fiber
                .get()
                .expect("root fiber")
                .clone(),
        )
    }

    #[inline]
    pub fn fiber(&self) -> &Fiber {
        &self.inner.fiber
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    pub fn services(&self) -> ServiceRegistry {
        ServiceRegistry::new(self.clone(), Arc::clone(&self.inner.root.services))
    }

    pub fn components(&self) -> ComponentRegistry {
        ComponentRegistry::new(self.clone(), Arc::clone(&self.inner.root.components))
    }

    pub fn dependency_graph(&self) -> DependencyGraphSnapshot {
        self.components().dependency_graph()
    }

    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.clone(), Arc::clone(&self.inner.root.events))
    }

    #[inline]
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

    pub fn extend(&self) -> Context {
        self.map_inner(|_| {})
    }

    pub fn use_site(&self) -> Context {
        if self.inner.shadow.is_none() {
            self.clone()
        } else {
            self.map_inner(|i| i.shadow = None)
        }
    }

    pub fn extend_with<T: Any + Send + Sync + 'static>(
        &self,
        key: impl Into<String>,
        value: T,
    ) -> Context {
        self.map_inner(|i| {
            let mut m = (*i.meta).clone();
            m.insert(key.into(), Arc::new(value));
            i.meta = Arc::new(m);
        })
    }

    pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context {
        self.isolate_named(S::NAME, realm)
    }

    pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context {
        self.isolate_named_batch([(name.into(), realm)])
    }

    pub fn isolate_named_batch<I: IntoIterator<Item = (N, Option<RealmId>)>, N: Into<String>>(
        &self,
        entries: I,
    ) -> Context {
        let mut it = entries.into_iter().peekable();
        if it.peek().is_none() {
            return self.clone();
        }
        self.map_inner(|i| {
            let mut m = (*i.isolate_named).clone();
            for (n, r) in it {
                m.insert(
                    n.into(),
                    (
                        r.unwrap_or_default(),
                        NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed),
                    ),
                );
            }
            i.isolate_named = Arc::new(m);
        })
    }

    #[inline]
    pub(crate) fn isolate_version(&self, name: &str) -> u64 {
        if self.inner.isolate_named.is_empty() {
            0
        } else {
            self.inner.isolate_named.get(name).map_or(0, |(_, v)| *v)
        }
    }

    pub fn realm_of(&self, name: &str) -> Option<RealmId> {
        if !self.inner.isolate_named.is_empty()
            && let Some((r, _)) = self.inner.isolate_named.get(name)
        {
            Some(*r)
        } else {
            self.inner
                .root
                .default_realms
                .load()
                .by_name
                .get(name)
                .copied()
        }
    }

    #[inline]
    pub(crate) fn realm_of_typed<S: Service>(&self) -> Option<RealmId> {
        if !self.inner.isolate_named.is_empty()
            && let Some((r, _)) = self.inner.isolate_named.get(S::NAME)
        {
            Some(*r)
        } else {
            let snap = self.inner.root.default_realms.load();
            snap.by_type
                .get(&TypeId::of::<S>())
                .copied()
                .or_else(|| snap.by_name.get(S::NAME).copied())
        }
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

    pub fn intercept_named_batch<
        I: IntoIterator<Item = (N, Arc<dyn Any + Send + Sync>)>,
        N: Into<String>,
    >(
        &self,
        entries: I,
    ) -> Context {
        let mut it = entries.into_iter().peekable();
        if it.peek().is_none() {
            return self.clone();
        }
        self.map_inner(|i| {
            let mut m = (*i.intercept).clone();
            for (n, v) in it {
                m.entry(n.into()).or_default().push(v);
            }
            i.intercept = Arc::new(m);
        })
    }

    #[inline]
    pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
        self.inner.root.services.service_for::<S>(self)
    }

    #[inline]
    pub fn optional_service<S: Service>(&self) -> Result<Option<Scoped<S>>, AccessError> {
        self.inner.root.services.optional_service_for::<S>(self)
    }

    #[inline]
    pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
        self.inner.root.services.get_for::<S>(self)
    }

    pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
        self.services().provide(service)
    }

    pub fn provide_named<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        value: Arc<T>,
    ) -> Result<Disposable, CoreError> {
        self.services().provide_named(name, value)
    }

    pub fn provide_factory<S: Service, F: FnOnce(&Context) -> Arc<S> + Send + 'static>(
        &self,
        factory: F,
    ) -> Result<Disposable, CoreError> {
        self.services().provide_factory(factory)
    }

    pub fn provide_factory_named<
        T: Any + Send + Sync + 'static,
        F: FnOnce(&Context) -> Arc<T> + Send + 'static,
    >(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<Disposable, CoreError> {
        self.services().provide_factory_named(name, factory)
    }

    pub fn provide_transient<S: Service, F: Fn(&Context) -> Arc<S> + Send + Sync + 'static>(
        &self,
        factory: F,
    ) -> Result<Disposable, CoreError> {
        self.services().provide_transient(factory)
    }

    pub fn provide_transient_named<
        T: Any + Send + Sync + 'static,
        F: Fn(&Context) -> Arc<T> + Send + Sync + 'static,
    >(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<Disposable, CoreError> {
        self.services().provide_transient_named(name, factory)
    }

    pub fn set_service<S: Service>(&self, service: Arc<S>) -> Result<(), AccessError> {
        self.services().set(service)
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

    pub fn inject<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(
        &self,
        deps: impl Into<Inject>,
        cb: F,
    ) -> Result<Fiber, CoreError> {
        self.components().inject(deps, cb)
    }

    pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(
        &self,
        setup: F,
        label: Option<&str>,
    ) -> Result<Disposable, CoreError> {
        let o = self.use_site();
        o.fiber().effect_in_context(&o, setup, label)
    }

    pub fn service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.services().service_named::<T>(name)
    }

    pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
        self.services().get_named::<T>(name)
    }

    pub fn set_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
        value: Arc<T>,
    ) -> Result<(), AccessError> {
        self.services().set_named(name, value)
    }

    pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> {
        self.inner
            .meta
            .get(key)
            .and_then(|v| Arc::clone(v).downcast::<T>().ok())
    }

    pub fn on<
        E: EventKey<Mode = SyncMode>,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    >(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError> {
        self.events().on::<E, F>(listener, options)
    }

    pub fn once<
        E: EventKey<Mode = SyncMode>,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    >(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError> {
        self.events().once::<E, F>(listener, options)
    }

    #[inline]
    pub fn emit<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.inner.root.events.emit_sync::<E>(payload)
    }

    #[inline]
    pub fn emit_with<E: EventKey<Mode = SyncMode>>(
        &self,
        _source: &Context,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.inner.root.events.emit_sync::<E>(payload)
    }

    pub fn on_bootstrap<
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
    >(
        &self,
        hook: F,
    ) -> Result<Disposable, CoreError> {
        let owner = self.use_site();
        let root = Arc::clone(&owner.inner.root);
        owner.fiber().effect_in_context(
            &owner,
            move || {
                let mut st = lock(&root.bootstrap);
                if matches!(st.run_state, PhaseRunState::Completed(_)) {
                    return Err(CoreError::custom(
                        "cannot register on_bootstrap hook after bootstrap has completed",
                    ));
                }
                let (idx, generation) = st.hooks.insert(Box::new(move || Box::pin(hook())));
                let root_d = Arc::clone(&root);
                Ok(EffectOutput::sync(move || {
                    lock(&root_d.bootstrap).hooks.remove(idx, generation);
                    Ok(())
                }))
            },
            Some("ctx.on_bootstrap()"),
        )
    }

    pub fn before_shutdown<
        F: FnOnce(Option<&str>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
    >(
        &self,
        hook: F,
    ) -> Result<Disposable, CoreError> {
        self.register_shutdown_hook(true, Box::new(move |s| Box::pin(hook(s))))
    }

    pub fn on_shutdown<
        F: FnOnce(Option<&str>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
    >(
        &self,
        hook: F,
    ) -> Result<Disposable, CoreError> {
        self.register_shutdown_hook(false, Box::new(move |s| Box::pin(hook(s))))
    }

    fn register_shutdown_hook(
        &self,
        before: bool,
        hook: ShutdownHookFn,
    ) -> Result<Disposable, CoreError> {
        let owner = self.use_site();
        let root = Arc::clone(&owner.inner.root);
        let label = if before {
            "ctx.before_shutdown()"
        } else {
            "ctx.on_shutdown()"
        };
        owner.fiber().effect_in_context(
            &owner,
            move || {
                let (idx, generation) = {
                    let mut st = lock(&root.shutdown);
                    let list = if before {
                        &mut st.before_shutdown
                    } else {
                        &mut st.on_shutdown
                    };
                    list.insert(hook)
                };
                let root_d = Arc::clone(&root);
                Ok(EffectOutput::sync(move || {
                    let mut st = lock(&root_d.shutdown);
                    let list = if before {
                        &mut st.before_shutdown
                    } else {
                        &mut st.on_shutdown
                    };
                    list.remove(idx, generation);
                    Ok(())
                }))
            },
            Some(label),
        )
    }

    pub async fn bootstrap(&self) -> Result<(), CoreError> {
        let dur = read(&self.inner.root.timeouts).apply_timeout;
        self.bootstrap_with_timeout(dur).await
    }

    pub async fn bootstrap_with_timeout(&self, timeout: Option<Duration>) -> Result<(), CoreError> {
        let root = Arc::clone(&self.inner.root);
        let root_c = Arc::clone(&self.inner.root);
        let ctx = self.clone();
        run_single_flight(
            &root,
            &root.bootstrap,
            |s| &mut s.run_state,
            &ACTIVE_BOOTSTRAP_ROOTS,
            "bootstrap",
            async move {
                ctx.flush().await;
                let errs = Arc::new(Mutex::new(Vec::new()));
                let errs_c = Arc::clone(&errs);
                let timed_out = run_with_deadline(timeout, async move {
                    loop {
                        let hooks = lock(&root_c.bootstrap).hooks.drain_ordered(true);
                        if hooks.is_empty() {
                            break;
                        }
                        for h in hooks {
                            if let Err(e) = catch_async_res("bootstrap", h).await {
                                lock(&errs_c).push(e.to_string());
                            }
                        }
                    }
                })
                .await
                .err();
                let mut errors = std::mem::take(&mut *lock(&errs));
                if let Some(d) = timed_out {
                    errors.push(root_timeout_msg("bootstrap", d));
                }
                errors
            },
        )
        .await
    }

    pub async fn shutdown(&self, signal: Option<&str>) -> Result<(), CoreError> {
        let rf = self.root().fiber().clone();
        self.shutdown_with_teardown(signal, move || async move { rf.dispose().await })
            .await
    }

    pub async fn shutdown_with_teardown<
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), CoreError>>,
    >(
        &self,
        signal: Option<&str>,
        teardown: F,
    ) -> Result<(), CoreError> {
        let root = Arc::clone(&self.inner.root);
        let root_c = Arc::clone(&self.inner.root);
        run_single_flight(
            &root,
            &root.shutdown,
            |s| &mut s.run_state,
            &ACTIVE_SHUTDOWN_ROOTS,
            "shutdown",
            async move {
                let dur = read(&root_c.timeouts).dispose_timeout;
                let mut errors = Vec::new();
                let before = lock(&root_c.shutdown).before_shutdown.drain_ordered(false);
                run_shutdown_phase("before_shutdown", signal, before, dur, &mut errors).await;
                let staged = lock(&root_c.shutdown).on_shutdown.drain_ordered(false);
                match run_with_deadline(dur, teardown()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => errors.push(e.to_string()),
                    Err(d) => errors.push(root_timeout_msg("teardown", d)),
                }
                let mut on_hooks = lock(&root_c.shutdown).on_shutdown.drain_ordered(false);
                on_hooks.extend(staged);
                run_shutdown_phase("on_shutdown", signal, on_hooks, dur, &mut errors).await;
                errors
            },
        )
        .await
    }
}

thread_local! {
    static ACTIVE_SHUTDOWN_ROOTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    static ACTIVE_BOOTSTRAP_ROOTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

struct ActivePhaseGuard {
    key: &'static LocalKey<RefCell<Vec<usize>>>,
    _not_send: PhantomData<*const ()>,
}

impl Drop for ActivePhaseGuard {
    fn drop(&mut self) {
        let _ = self.key.try_with(|r| {
            r.borrow_mut().pop();
        });
    }
}

struct WithActivePhase<Fut> {
    active_key: &'static LocalKey<RefCell<Vec<usize>>>,
    root_id: usize,
    inner: Pin<Box<Fut>>,
}

impl<Fut> WithActivePhase<Fut> {
    fn new(active_key: &'static LocalKey<RefCell<Vec<usize>>>, root_id: usize, fut: Fut) -> Self {
        Self {
            active_key,
            root_id,
            inner: Box::pin(fut),
        }
    }
}

impl<Fut: Future> Future for WithActivePhase<Fut> {
    type Output = Fut::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _ = this
            .active_key
            .try_with(|r| r.borrow_mut().push(this.root_id));
        let _guard = ActivePhaseGuard {
            key: this.active_key,
            _not_send: PhantomData,
        };
        this.inner.as_mut().poll(cx)
    }
}

fn root_timeout_msg(phase: &str, d: Duration) -> String {
    FiberError::timeout_with_details(
        Some("root".into()),
        phase,
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
        None,
    )
    .to_string()
}

async fn run_single_flight<S, Fut: Future<Output = Vec<String>>>(
    root: &Arc<RootState>,
    state_lock: &Mutex<S>,
    get_state: impl Fn(&mut S) -> &mut PhaseRunState,
    active_key: &'static LocalKey<RefCell<Vec<usize>>>,
    event_name: &'static str,
    body: Fut,
) -> Result<(), CoreError> {
    let root_id = std::ptr::from_ref(root.as_ref()) as usize;
    let should_run = {
        let mut st = lock(state_lock);
        let rs = get_state(&mut st);
        match rs {
            PhaseRunState::Idle => {
                *rs = PhaseRunState::Running {
                    waiters: Vec::new(),
                };
                true
            }
            PhaseRunState::Running { .. } => false,
            PhaseRunState::Completed(res) => return res.clone(),
        }
    };
    if !should_run {
        if active_key
            .try_with(|r| r.borrow().contains(&root_id))
            .unwrap_or(false)
        {
            return Ok(());
        }
        return futures_util::future::poll_fn(|cx| {
            root.scheduler.poll_pending(cx);
            match get_state(&mut lock(state_lock)) {
                PhaseRunState::Completed(res) => Poll::Ready(res.clone()),
                PhaseRunState::Running { waiters } => {
                    push_waker_dedup(waiters, cx.waker());
                    Poll::Pending
                }
                PhaseRunState::Idle => Poll::Ready(Ok(())),
            }
        })
        .await;
    }
    let errors = WithActivePhase::new(active_key, root_id, body).await;
    let result = if errors.is_empty() {
        Ok(())
    } else {
        Err(CoreError::from(AggregateError::new(event_name, errors)))
    };
    let waiters = match std::mem::replace(
        get_state(&mut lock(state_lock)),
        PhaseRunState::Completed(result.clone()),
    ) {
        PhaseRunState::Running { waiters } => waiters,
        _ => Vec::new(),
    };
    for w in waiters {
        w.wake();
    }
    result
}

async fn run_shutdown_phase(
    phase: &'static str,
    signal: Option<&str>,
    hooks: Vec<ShutdownHookFn>,
    dur: Option<Duration>,
    errors: &mut Vec<String>,
) {
    if hooks.is_empty() {
        return;
    }
    let phase_errors = Arc::new(Mutex::new(Vec::new()));
    let sig_owned = signal.map(str::to_owned);
    let errs_c = Arc::clone(&phase_errors);
    let timed_out = run_with_deadline(dur, async move {
        let s = sig_owned.as_deref();
        for h in hooks {
            if let Err(e) = catch_async_res(phase, move || h(s)).await {
                lock(&errs_c).push(e.to_string());
            }
        }
    })
    .await
    .err();
    errors.extend(std::mem::take(&mut *lock(&phase_errors)));
    if let Some(d) = timed_out {
        errors.push(root_timeout_msg(phase, d));
    }
}

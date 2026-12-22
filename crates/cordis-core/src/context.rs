//! Scoped `Context`, isolation realms, intercept stacks, and graceful 3-phase shutdown.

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
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Poll, Waker};
use std::time::Duration;

pub const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_millis(10_000);
pub const DEFAULT_DISPOSE_TIMEOUT: Duration = Duration::from_millis(10_000);

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SHUTDOWN_HOOK_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ISOLATE_VER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RealmId(u64);
impl_default_new!(RealmId);
impl RealmId {
    methods! {
        pub fn new() -> Self => Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed));
        pub fn raw(self) -> u64 => self.0;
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

type ShutdownHookFn =
    Box<dyn FnOnce(Option<&str>) -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static>;
enum ShutdownRunState {
    Idle,
    Running { waiters: Vec<Waker> },
    Completed(Result<(), CoreError>),
}

pub(crate) struct ShutdownState {
    before_shutdown: Vec<(u64, ShutdownHookFn)>,
    on_shutdown: Vec<(u64, ShutdownHookFn)>,
    run_state: ShutdownRunState,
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
    pub(crate) root_fiber: OnceLock<Fiber>,
}

#[derive(Clone)]
struct ContextInner {
    root: Arc<RootState>,
    fiber: Fiber,
    generation: u64,
    shadow: Option<Arc<ContextInner>>,
    isolate_named: Arc<HashMap<String, (RealmId, u64)>>,
    intercept: Arc<HashMap<String, Vec<Arc<dyn Any + Send + Sync>>>>,
    meta: Arc<HashMap<String, Arc<dyn Any + Send + Sync>>>,
}

#[derive(Clone)]
pub struct Context {
    inner: Arc<ContextInner>,
}
impl_default_new!(Context);
impl_debug_fmt!(Context, |self, f| f
    .debug_struct("Context")
    .field("fiber_id", &self.inner.fiber.id())
    .field("generation", &self.inner.generation)
    .finish());

impl Context {
    methods! {
        pub fn new() -> Self => { let root = Arc::new(RootState { scheduler: Scheduler::new(), services: Arc::new(ServiceRegistryInner::new()), components: Arc::new(ComponentRegistryInner::new()), events: Arc::new(EventBus::new()), timeouts: RwLock::new(TimeoutConfig::default()), default_realms: ArcSwap::from_pointee(DefaultRealmsSnapshot::default()), default_realms_write: Mutex::new(()), shutdown: Mutex::new(ShutdownState { before_shutdown: Vec::new(), on_shutdown: Vec::new(), run_state: ShutdownRunState::Idle }), root_fiber: OnceLock::new() }); let rf = Fiber::new_root(Arc::clone(&root)); let _ = root.root_fiber.set(rf.clone()); Self::root_with_fiber(root, rf) };
        pub(crate) fn root_with_fiber(root: Arc<RootState>, fiber: Fiber) -> Self => Self { inner: Arc::new(ContextInner { root, fiber, generation: 1, shadow: None, isolate_named: Arc::new(HashMap::new()), intercept: Arc::new(HashMap::new()), meta: Arc::new(HashMap::new()) }) };
        fn map_inner(&self, f: impl FnOnce(&mut ContextInner)) -> Self => { let mut i = (*self.inner).clone(); f(&mut i); Self { inner: Arc::new(i) } };
        pub(crate) fn child_for_fiber(&self, fiber: Fiber, generation: u64) -> Self => self.use_site().map_inner(|i| { i.fiber = fiber; i.generation = generation; });
        pub(crate) fn root_state_arc(&self) -> Arc<RootState> => Arc::clone(&self.inner.root);
        pub(crate) fn has_shadow(&self) -> bool => self.inner.shadow.is_some();
        pub(crate) fn is_unisolated(&self) -> bool => self.inner.isolate_named.is_empty();
        pub(crate) fn is_root_realm(&self, name: &str, realm: RealmId) -> bool => self.inner.root.default_realms.load().by_name.get(name) == Some(&realm);
        pub(crate) fn with_shadow(&self, def_site: &Context) -> Context => self.use_site().map_inner(|i| i.shadow = Some(Arc::clone(&def_site.def_site().inner)));
        pub(crate) fn realm_of_or_init(&self, name: &str) -> RealmId => self.realm_of_or_init_opt(name, None);
        pub(crate) fn realm_of_or_init_typed(&self, name: &str, type_id: TypeId) -> RealmId => self.realm_of_or_init_opt(name, Some(type_id));
        fn realm_of_or_init_opt(&self, name: &str, type_id: Option<TypeId>) -> RealmId => {
            if !self.inner.isolate_named.is_empty() && let Some((r, _)) = self.inner.isolate_named.get(name) { return *r; }
            {
                let snap = self.inner.root.default_realms.load();
                if let Some(&r) = snap.by_name.get(name) && type_id.is_none_or(|tid| snap.by_type.get(&tid) == Some(&r)) { return r; }
            }
            let _guard = lock(&self.inner.root.default_realms_write);
            let cur = self.inner.root.default_realms.load();
            let existing = cur.by_name.get(name).copied();
            if let Some(r) = existing && type_id.is_none_or(|tid| cur.by_type.get(&tid) == Some(&r)) { return r; }
            let mut next = (**cur).clone();
            let realm = existing.unwrap_or_default();
            next.by_name.entry(name.to_owned()).or_insert(realm);
            if let Some(tid) = type_id { next.by_type.insert(tid, realm); }
            self.inner.root.default_realms.store(Arc::new(next));
            realm
        };
        pub(crate) fn collect_intercepts_with_leading[M: Clone + Send + Sync + 'static](&self, name: &str, leading: Option<M>) -> Vec<M> => { let mut out: Vec<M> = leading.into_iter().collect(); if let Some(stack) = self.inner.intercept.get(name) { out.extend(stack.iter().filter_map(|item| item.downcast_ref::<M>().cloned())); } out };
        pub fn def_site(&self) -> Context => { let mut cur = &self.inner; while let Some(next) = &cur.shadow { cur = next; } Self { inner: Arc::clone(cur) } };
        pub fn root(&self) -> Context => Self::root_with_fiber(Arc::clone(&self.inner.root), self.inner.root.root_fiber.get().expect("root fiber").clone());
        pub fn fiber(&self) -> &Fiber => &self.inner.fiber;
        pub fn generation(&self) -> u64 => self.inner.generation;
        pub fn services(&self) -> ServiceRegistry => ServiceRegistry::new(self.clone(), Arc::clone(&self.inner.root.services));
        pub fn components(&self) -> ComponentRegistry => ComponentRegistry::new(self.clone(), Arc::clone(&self.inner.root.components));
        pub fn dependency_graph(&self) -> DependencyGraphSnapshot => self.components().dependency_graph();
        pub fn events(&self) -> EventEmitter => EventEmitter::new(self.clone(), Arc::clone(&self.inner.root.events));
        pub fn ptr_eq(&self, other: &Context) -> bool => Arc::ptr_eq(&self.inner, &other.inner);
        pub fn spawn(&self, fut: BoxFuture<'static, ()>) => self.inner.root.scheduler.spawn(fut);
        pub fn tick(&self) -> TickFuture => self.inner.root.scheduler.tick();
        pub fn flush(&self) -> FlushFuture => self.inner.root.scheduler.flush();
        pub fn extend(&self) -> Context => self.map_inner(|_| {});
        pub fn use_site(&self) -> Context => if self.inner.shadow.is_none() { self.clone() } else { self.map_inner(|i| i.shadow = None) };
        pub fn extend_with[T: Any + Send + Sync + 'static](&self, key: impl Into<String>, value: T) -> Context => self.map_inner(|i| { let mut m = (*i.meta).clone(); m.insert(key.into(), Arc::new(value)); i.meta = Arc::new(m); });
        pub fn isolate[S: Service](&self, realm: Option<RealmId>) -> Context => self.isolate_named(S::NAME, realm);
        pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context => self.isolate_named_batch([(name.into(), realm)]);
        pub fn isolate_named_batch[I: IntoIterator<Item = (N, Option<RealmId>)>, N: Into<String>](&self, entries: I) -> Context => { let mut it = entries.into_iter().peekable(); if it.peek().is_none() { return self.clone(); } self.map_inner(|i| { let mut m = (*i.isolate_named).clone(); for (n, r) in it { m.insert(n.into(), (r.unwrap_or_default(), NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed))); } i.isolate_named = Arc::new(m); }) };
        pub(crate) fn isolate_version(&self, name: &str) -> u64 => if self.inner.isolate_named.is_empty() { 0 } else { self.inner.isolate_named.get(name).map_or(0, |(_, v)| *v) };
        pub fn realm_of(&self, name: &str) -> Option<RealmId> => if !self.inner.isolate_named.is_empty() && let Some((r, _)) = self.inner.isolate_named.get(name) { Some(*r) } else { self.inner.root.default_realms.load().by_name.get(name).copied() };
        pub(crate) fn realm_of_typed[S: Service](&self) -> Option<RealmId> => if !self.inner.isolate_named.is_empty() && let Some((r, _)) = self.inner.isolate_named.get(S::NAME) { Some(*r) } else { let snap = self.inner.root.default_realms.load(); snap.by_type.get(&TypeId::of::<S>()).copied().or_else(|| snap.by_name.get(S::NAME).copied()) };
        pub fn intercept[S: Service](&self, metadata: S::Metadata) -> Context => self.intercept_named(S::NAME, metadata);
        pub fn intercept_named[M: Any + Send + Sync + 'static](&self, name: impl Into<String>, metadata: M) -> Context => self.intercept_named_batch([(name.into(), Arc::new(metadata) as Arc<dyn Any + Send + Sync>)]);
        pub fn intercept_named_batch[I: IntoIterator<Item = (N, Arc<dyn Any + Send + Sync>)>, N: Into<String>](&self, entries: I) -> Context => { let mut it = entries.into_iter().peekable(); if it.peek().is_none() { return self.clone(); } self.map_inner(|i| { let mut m = (*i.intercept).clone(); for (n, v) in it { m.entry(n.into()).or_default().push(v); } i.intercept = Arc::new(m); }) };
        pub fn service[S: Service](&self) -> Result<Scoped<S>, AccessError> => self.inner.root.services.service_for::<S>(self);
        pub fn optional_service[S: Service](&self) -> Result<Option<Scoped<S>>, AccessError> => self.inner.root.services.optional_service_for::<S>(self);
        pub fn get_service[S: Service](&self) -> Option<Scoped<S>> => self.inner.root.services.get_for::<S>(self);
        pub fn provide[S: Service](&self, service: Arc<S>) -> Result<Disposable, CoreError> => self.services().provide(service);
        pub fn provide_named[T: Any + Send + Sync + 'static](&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> => self.services().provide_named(name, value);
        pub fn set_service[S: Service](&self, service: Arc<S>) -> Result<(), AccessError> => self.services().set(service);
        pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> => self.components().use_component(component);
        pub fn use_component_with(&self, component: Component, config: Arc<dyn Any + Send + Sync>, options: FiberOptions) -> Result<Fiber, CoreError> => self.components().use_component_with(component, config, options);
        pub fn inject[F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static](&self, deps: impl Into<Inject>, cb: F) -> Result<Fiber, CoreError> => self.components().inject(deps, cb);
        pub fn effect[F: FnOnce() -> Result<EffectOutput, CoreError>](&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> => { let o = self.use_site(); o.fiber().effect_in_context(&o, setup, label) };
        pub fn service_named[T: Any + Send + Sync + 'static](&self, name: &str) -> Result<Scoped<T>, AccessError> => self.services().service_named::<T>(name);
        pub fn get_named[T: Any + Send + Sync + 'static](&self, name: &str) -> Option<Scoped<T>> => self.services().get_named::<T>(name);
        pub fn set_named[T: Any + Send + Sync + 'static](&self, name: &str, value: Arc<T>) -> Result<(), AccessError> => self.services().set_named(name, value);
        pub fn meta[T: Any + Send + Sync + 'static](&self, key: &str) -> Option<Arc<T>> => self.inner.meta.get(key).and_then(|v| Arc::clone(v).downcast::<T>().ok());
        pub fn on[E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError> => self.events().on::<E, F>(listener, options);
        pub fn once[E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError> => self.events().once::<E, F>(listener, options);
        pub fn emit[E: EventKey<Mode = SyncMode>](&self, payload: &E::Payload) -> Result<(), AggregateError> => self.inner.root.events.emit_sync::<E>(payload);
        pub fn emit_with[E: EventKey<Mode = SyncMode>](&self, _source: &Context, payload: &E::Payload) -> Result<(), AggregateError> => self.inner.root.events.emit_sync::<E>(payload);
        pub fn before_shutdown[F: FnOnce(Option<&str>) -> Fut + Send + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static](&self, hook: F) -> Result<Disposable, CoreError> => self.register_shutdown_hook(true, Box::new(move |s| Box::pin(hook(s))));
        pub fn on_shutdown[F: FnOnce(Option<&str>) -> Fut + Send + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static](&self, hook: F) -> Result<Disposable, CoreError> => self.register_shutdown_hook(false, Box::new(move |s| Box::pin(hook(s))));
        fn register_shutdown_hook(&self, before: bool, hook: ShutdownHookFn) -> Result<Disposable, CoreError> => { let (owner, id) = (self.use_site(), NEXT_SHUTDOWN_HOOK_ID.fetch_add(1, Ordering::Relaxed)); let root = Arc::clone(&owner.inner.root); let label = if before { "ctx.before_shutdown()" } else { "ctx.on_shutdown()" }; owner.fiber().effect_in_context(&owner, move || { let mut st = lock(&root.shutdown); (if before { &mut st.before_shutdown } else { &mut st.on_shutdown }).push((id, hook)); let root_d = Arc::clone(&root); Ok(EffectOutput::sync(move || { let mut st = lock(&root_d.shutdown); (if before { &mut st.before_shutdown } else { &mut st.on_shutdown }).retain(|(k, _)| *k != id); Ok(()) })) }, Some(label)) };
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
        let root_id = std::ptr::from_ref(root.as_ref()) as usize;
        let should_run = {
            let mut st = lock(&root.shutdown);
            match &st.run_state {
                ShutdownRunState::Idle => {
                    st.run_state = ShutdownRunState::Running {
                        waiters: Vec::new(),
                    };
                    true
                }
                ShutdownRunState::Running { .. } => false,
                ShutdownRunState::Completed(res) => return res.clone(),
            }
        };
        if !should_run {
            if ACTIVE_SHUTDOWN_ROOTS
                .try_with(|r| r.borrow().contains(&root_id))
                .unwrap_or(false)
            {
                return Ok(());
            }
            return futures_util::future::poll_fn(|cx| {
                root.scheduler.poll_pending(cx);
                match &mut lock(&root.shutdown).run_state {
                    ShutdownRunState::Completed(res) => Poll::Ready(res.clone()),
                    ShutdownRunState::Running { waiters } => {
                        push_waker_dedup(waiters, cx.waker());
                        Poll::Pending
                    }
                    ShutdownRunState::Idle => Poll::Ready(Ok(())),
                }
            })
            .await;
        }
        let dur = read(&root.timeouts).dispose_timeout;
        let _active = ActiveShutdownGuard::enter(root_id);
        let mut errors = Vec::new();
        let drain_rev = |v: &mut Vec<(u64, ShutdownHookFn)>| {
            v.drain(..).rev().map(|(_, f)| f).collect::<Vec<_>>()
        };
        let before = drain_rev(&mut lock(&root.shutdown).before_shutdown);
        run_shutdown_phase("before_shutdown", signal, before, dur, &mut errors).await;
        let staged = drain_rev(&mut lock(&root.shutdown).on_shutdown);
        match run_with_deadline(dur, teardown()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => errors.push(e.to_string()),
            Err(d) => errors.push(
                FiberError::timeout_with_details(
                    Some("root".into()),
                    "teardown",
                    u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
                    None,
                )
                .to_string(),
            ),
        }
        let mut on_hooks = drain_rev(&mut lock(&root.shutdown).on_shutdown);
        on_hooks.extend(staged);
        run_shutdown_phase("on_shutdown", signal, on_hooks, dur, &mut errors).await;
        let result = if errors.is_empty() {
            Ok(())
        } else {
            Err(CoreError::from(AggregateError::new("shutdown", errors)))
        };
        let waiters = match std::mem::replace(
            &mut lock(&root.shutdown).run_state,
            ShutdownRunState::Completed(result.clone()),
        ) {
            ShutdownRunState::Running { waiters } => waiters,
            _ => Vec::new(),
        };
        for w in waiters {
            w.wake();
        }
        result
    }
}

thread_local! { static ACTIVE_SHUTDOWN_ROOTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) }; }
struct ActiveShutdownGuard;
impl ActiveShutdownGuard {
    methods! { fn enter(id: usize) -> Self => { let _ = ACTIVE_SHUTDOWN_ROOTS.try_with(|r| r.borrow_mut().push(id)); Self }; }
}
impl Drop for ActiveShutdownGuard {
    fn drop(&mut self) {
        let _ = ACTIVE_SHUTDOWN_ROOTS.try_with(|r| {
            r.borrow_mut().pop();
        });
    }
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
    let (phase_errors, sig_owned) = (
        Arc::new(Mutex::new(Vec::<String>::new())),
        signal.map(str::to_owned),
    );
    let errs_c = Arc::clone(&phase_errors);
    let fut = async move {
        let s = sig_owned.as_deref();
        for h in hooks {
            let res = match std::panic::catch_unwind(AssertUnwindSafe(move || h(s))) {
                Ok(f) => AssertUnwindSafe(f)
                    .catch_unwind()
                    .await
                    .unwrap_or_else(|p| Err(CoreError::from_panic(p, phase))),
                Err(p) => Err(CoreError::from_panic(p, phase)),
            };
            if let Err(e) = res {
                lock(&errs_c).push(e.to_string());
            }
        }
    };
    let timed_out = run_with_deadline(dur, fut).await.err();
    errors.extend(std::mem::take(&mut *lock(&phase_errors)));
    if let Some(d) = timed_out {
        errors.push(
            FiberError::timeout_with_details(
                Some("root".into()),
                phase,
                u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
                None,
            )
            .to_string(),
        );
    }
}

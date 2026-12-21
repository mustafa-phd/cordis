use crate::context::{Context, RealmId};
use crate::diagnostics::{Place, Timestamp};
use crate::error::{AccessError, CoreError, FiberErrorCode};
use crate::events::{EventEmitter, EventEmitterInner, EventKey, EventOptions, SyncMode};
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberState};
use crate::scheduler::push_waker_dedup;
use crate::scoped::Scoped;
use crate::service::Service;
use std::any::{Any, TypeId};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll, Waker};

static NEXT_IMPL_ID: AtomicU64 = AtomicU64::new(1);

/// Availability predicate evaluated in a dependent fiber's context before admitting it.
pub type CheckFn = Arc<dyn Fn(&Context) -> bool + Send + Sync>;

/// Event emitted on [`ServiceRegistry`] when a service binding is refreshed in a realm.
pub struct ServiceEvent;
impl EventKey for ServiceEvent {
    const NAME: &'static str = "service";
    type Mode = SyncMode;
    type Payload = ServiceChangePayload;
    type Output = ();
}

/// Payload for [`ServiceEvent`].
#[derive(Clone)]
pub struct ServiceChangePayload {
    pub name: String,
    pub realm: Option<RealmId>,
    pub present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PropertyKind {
    Service,
    Accessor,
}

impl PropertyKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Accessor => "accessor",
        }
    }
}

/// Active service implementation record stored in `ServiceRegistry`.
pub struct ServiceImpl {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) type_id: TypeId,
    pub(crate) ctx: Context,
    pub(crate) isolate: RealmId,
    pub(crate) place: Place,
    pub(crate) registered_at: Timestamp,
    pub(crate) value: RwLock<Arc<dyn Any + Send + Sync>>,
    pub(crate) check: Option<CheckFn>,
    pub(crate) dependents: Mutex<HashMap<u64, Fiber>>,
    pub(crate) contenders: Mutex<HashMap<u64, Fiber>>,
    pub(crate) release_waiters: Mutex<Vec<Waker>>,
}

impl ServiceImpl {
    /// Returns the source call-site location where this service was registered.
    #[inline]
    pub fn place(&self) -> Place {
        self.place
    }

    /// Returns the timestamp when this service was registered.
    #[inline]
    pub fn registered_at(&self) -> Timestamp {
        self.registered_at
    }
    pub(crate) fn value(&self) -> Arc<dyn Any + Send + Sync> {
        Arc::clone(&self.value.read().unwrap())
    }

    pub(crate) fn set_value(&self, val: Arc<dyn Any + Send + Sync>) {
        *self.value.write().unwrap() = val;
    }

    pub(crate) fn add_dependent(&self, fiber: Fiber) {
        let mut deps = self.dependents.lock().unwrap();
        deps.entry(fiber.id()).or_insert(fiber);
    }

    pub(crate) fn remove_dependent(&self, fiber_id: u64) -> bool {
        let (removed, now_empty, waiters) = {
            let mut deps = self.dependents.lock().unwrap();
            let removed = deps.remove(&fiber_id).is_some();
            let now_empty = deps.is_empty();
            let waiters = if removed && now_empty {
                std::mem::take(&mut *self.release_waiters.lock().unwrap())
            } else {
                Vec::new()
            };
            (removed, now_empty, waiters)
        };
        if removed && now_empty {
            for waker in waiters {
                waker.wake();
            }
            self.ctx.fiber().wake_release_waiters();
            self.ctx.inner.root.scheduler.wake_all();
        }
        removed && now_empty
    }

    pub(crate) fn has_dependents(&self) -> bool {
        !self.dependents.lock().unwrap().is_empty()
    }

    pub(crate) fn wait_until_released(self: &Arc<Self>) -> WaitImplReleased {
        WaitImplReleased {
            impl_: Arc::clone(self),
        }
    }
}

pub(crate) struct WaitImplReleased {
    impl_: Arc<ServiceImpl>,
}

impl Future for WaitImplReleased {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        if !self.impl_.has_dependents() {
            return Poll::Ready(());
        }
        {
            let mut waiters = self.impl_.release_waiters.lock().unwrap();
            push_waker_dedup(&mut waiters, cx.waker());
        }
        if !self.impl_.has_dependents() {
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

/// Result of [`locate`], identifying the admitting fiber and/or resolved service implementation.
pub struct Located {
    /// The fiber declaring `name` in its `inject`/committed view (`None` for own provisions).
    pub fiber: Option<Fiber>,
    /// The active [`ServiceImpl`] reached by this access (`None` if the declaring fiber is inactive).
    pub impl_: Option<Arc<ServiceImpl>>,
}

/// Precomputed admission entry cached per fiber for O(1) service resolution.
#[derive(Clone)]
pub(crate) struct AdmissionEntry {
    pub(crate) fiber: Option<Fiber>,
    pub(crate) impl_: Option<Arc<ServiceImpl>>,
}

impl AdmissionEntry {
    #[inline]
    pub(crate) fn to_located(&self) -> Located {
        Located {
            fiber: self.fiber.clone(),
            impl_: self.impl_.clone(),
        }
    }
}

/// Per-fiber local admission overrides (no inherited ancestor entries).
#[derive(Default)]
pub(crate) struct LocalAdmission {
    /// Own provisions matching `base_ctx.realm_of(name)`.
    pub(crate) own_provisions: HashMap<String, AdmissionEntry>,
    /// Own `committed` (when active) or `inject` (when inactive) entries.
    pub(crate) own_inject: HashMap<String, AdmissionEntry>,
    /// Service names where this fiber introduced an isolation boundary relative to its parent,
    /// mapping `service_name -> isolated RealmId`.
    pub(crate) isolated_from_parent: HashMap<String, RealmId>,
}

/// Lazy epoch-validated per-fiber admission lookup cache (including negative hits).
#[derive(Default)]
pub(crate) struct AdmissionCache {
    pub(crate) epoch: u64,
    pub(crate) named: HashMap<String, Option<AdmissionEntry>>,
    pub(crate) typed: HashMap<(TypeId, RealmId), Option<AdmissionEntry>>,
}

/// Resolves an access to service `name` from the def-site `ctx` in O(1) time.
///
/// Mirrors `packages/core/src/reflect.ts:L119-L142`:
/// - `Some(Located { fiber: None, impl_: Some(impl_) })`: a fiber provides the impl itself in the same isolation realm.
/// - `Some(Located { fiber: Some(fiber), impl_: Some(impl_) })`: the impl comes from the committed view of `fiber`.
/// - `Some(Located { fiber: Some(fiber), impl_: None })`: `fiber` declares the service but has no active execution.
/// - `None`: no fiber declares the service, or the walk crosses an isolation boundary for `name`.
pub fn locate(ctx: &Context, name: &str) -> Option<Located> {
    let fiber = ctx.fiber();
    let base_ctx = fiber.base_ctx();
    let same_isolate = Arc::ptr_eq(&ctx.inner.isolate_named, &base_ctx.inner.isolate_named)
        || ctx.isolate_version(name) == base_ctx.isolate_version(name);

    if same_isolate {
        return fiber.lookup_admission_named(name);
    }

    // `ctx` introduced an isolation boundary for `name` relative to its own fiber:
    // only own provisions matching `ctx`'s realm are visible; `inject` and ancestors are blocked.
    let key = ctx.realm_of(name);
    fiber.find_provision(name, key).map(|provision| Located {
        fiber: None,
        impl_: Some(provision),
    })
}

pub(crate) struct ServiceRegistryInner {
    pub(crate) store: RwLock<HashMap<RealmId, Arc<ServiceImpl>>>,
    pub(crate) typed_store: RwLock<HashMap<(TypeId, RealmId), Arc<ServiceImpl>>>,
    pub(crate) props: RwLock<HashMap<String, PropertyKind>>,
    pub(crate) dependents: Mutex<HashMap<String, HashMap<u64, Fiber>>>,
    pub(crate) events: Arc<EventEmitterInner>,
}

impl ServiceRegistryInner {
    pub(crate) fn new() -> Self {
        Self {
            store: RwLock::new(HashMap::new()),
            typed_store: RwLock::new(HashMap::new()),
            props: RwLock::new(HashMap::new()),
            dependents: Mutex::new(HashMap::new()),
            events: Arc::new(EventEmitterInner::new("ctx[Context.services]")),
        }
    }

    pub(crate) fn get_impl(
        &self,
        ctx: &Context,
        name: &str,
        strict: bool,
    ) -> Option<Arc<ServiceImpl>> {
        let key = ctx.realm_of(name)?;
        let impl_ = {
            let store = self.store.read().unwrap();
            store.get(&key).cloned()?
        };
        if strict && !impl_.ctx.fiber().is_ready() {
            return None;
        }
        Some(impl_)
    }

    pub(crate) fn get_impl_typed<S: Service>(
        &self,
        ctx: &Context,
        strict: bool,
    ) -> Option<Arc<ServiceImpl>> {
        let key = ctx.realm_of_typed::<S>()?;
        let impl_ = {
            let typed = self.typed_store.read().unwrap();
            typed.get(&(TypeId::of::<S>(), key)).cloned()
        }
        .or_else(|| {
            let store = self.store.read().unwrap();
            store.get(&key).cloned()
        })?;
        if strict && !impl_.ctx.fiber().is_ready() {
            return None;
        }
        Some(impl_)
    }

    pub(crate) fn track(&self, fiber: &Fiber, name: &str) {
        let mut deps = self.dependents.lock().unwrap();
        deps.entry(name.to_owned())
            .or_default()
            .entry(fiber.id())
            .or_insert_with(|| fiber.clone());
    }

    pub(crate) fn untrack(&self, fiber_id: u64, name: &str) {
        let mut deps = self.dependents.lock().unwrap();
        if let Some(map) = deps.get_mut(name) {
            map.remove(&fiber_id);
            if map.is_empty() {
                deps.remove(name);
            }
        }
    }
}

/// Service registry bound to a [`Context`], managing service registration,
/// typed permission-checked resolution, isolation realms, namespaces, and notifications.
#[derive(Clone)]
pub struct ServiceRegistry {
    ctx: Context,
    inner: Arc<ServiceRegistryInner>,
}

impl ServiceRegistry {
    pub(crate) fn new(ctx: Context, inner: Arc<ServiceRegistryInner>) -> Self {
        Self { ctx, inner }
    }

    /// Returns the [`EventEmitter`] for service registry events (`service`).
    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.ctx.use_site(), Arc::clone(&self.inner.events))
    }

    /// Subscribes to [`ServiceEvent`] notifications on this registry.
    pub fn on_service<F>(&self, listener: F) -> Result<Disposable, CoreError>
    where
        F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        self.events()
            .on::<ServiceEvent, F>(listener, EventOptions::default())
    }

    /// Resolves typed service `S` enforcing `inject` permissions, returning `Result<Scoped<S>, AccessError>`.
    pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
        let def_site = self.ctx.def_site();
        let use_site = self.ctx.use_site();

        if def_site.fiber().is_root() {
            let impl_ = self
                .inner
                .get_impl_typed::<S>(&self.ctx, false)
                .ok_or_else(|| AccessError::not_provided(S::NAME))?;
            let typed = impl_
                .value()
                .downcast::<S>()
                .map_err(|_| AccessError::type_mismatch(S::NAME, std::any::type_name::<S>()))?;
            return Ok(Scoped::new(typed, impl_.ctx.clone(), use_site, def_site));
        }

        let fiber = def_site.fiber();
        let base_ctx = fiber.base_ctx();
        let same_isolate =
            Arc::ptr_eq(&def_site.inner.isolate_named, &base_ctx.inner.isolate_named)
                || def_site.isolate_version(S::NAME) == base_ctx.isolate_version(S::NAME);

        let located = if same_isolate {
            fiber.lookup_admission_typed::<S>(&def_site)
        } else {
            let key = def_site.realm_of_typed::<S>();
            fiber.find_provision(S::NAME, key).map(|provision| Located {
                fiber: None,
                impl_: Some(provision),
            })
        };

        let located = located.ok_or_else(|| AccessError::not_injected(S::NAME))?;
        let impl_ = located
            .impl_
            .ok_or_else(|| AccessError::inactive_context(S::NAME))?;
        let typed = impl_
            .value()
            .downcast::<S>()
            .map_err(|_| AccessError::type_mismatch(S::NAME, std::any::type_name::<S>()))?;
        Ok(Scoped::new(typed, impl_.ctx.clone(), use_site, def_site))
    }

    /// Resolves service `name` enforcing `inject` permissions and downcasting to `T`.
    pub fn service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Scoped<T>, AccessError> {
        let def_site = self.ctx.def_site();
        let use_site = self.ctx.use_site();

        // A fiber-less (root) def site cannot declare `inject`, so it keeps unchecked root access.
        if def_site.fiber().is_root() {
            let impl_ = self
                .inner
                .get_impl(&self.ctx, name, false)
                .ok_or_else(|| AccessError::not_provided(name))?;
            let typed = impl_
                .value()
                .downcast::<T>()
                .map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
            return Ok(Scoped::new(typed, impl_.ctx.clone(), use_site, def_site));
        }

        let located = locate(&def_site, name).ok_or_else(|| AccessError::not_injected(name))?;
        let impl_ = located
            .impl_
            .ok_or_else(|| AccessError::inactive_context(name))?;
        let typed = impl_
            .value()
            .downcast::<T>()
            .map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
        Ok(Scoped::new(typed, impl_.ctx.clone(), use_site, def_site))
    }

    /// Resolves a service inside a declared namespace (e.g. `namespace = "std"`, `key = "foo"` -> `"std:foo"`).
    pub fn service_in_namespace<T: Any + Send + Sync + 'static>(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Scoped<T>, AccessError> {
        if !self.has_property(namespace) {
            return Err(AccessError::not_injected(format!("{namespace}:{key}")));
        }
        self.service_named::<T>(&format!("{namespace}:{key}"))
    }

    /// Gets typed service `S` without requiring `inject`, returning `Option<Scoped<S>>`.
    pub fn get<S: Service>(&self) -> Option<Scoped<S>> {
        let impl_ = self.inner.get_impl_typed::<S>(&self.ctx, false)?;
        let def_site = self.ctx.def_site();
        let use_site = self.ctx.use_site();
        if !impl_.ctx.fiber().is_ready() {
            let located = locate(&def_site, S::NAME)?;
            if located.impl_.as_ref().map(|i| i.id) != Some(impl_.id) {
                return None;
            }
        }
        let typed = impl_.value().downcast::<S>().ok()?;
        Some(Scoped::new(typed, impl_.ctx.clone(), use_site, def_site))
    }

    /// Gets service `name` without requiring `inject`.
    pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
        let impl_ = self.inner.get_impl(&self.ctx, name, false)?;
        let def_site = self.ctx.def_site();
        let use_site = self.ctx.use_site();
        if !impl_.ctx.fiber().is_ready() {
            let located = locate(&def_site, name)?;
            if located.impl_.as_ref().map(|i| i.id) != Some(impl_.id) {
                return None;
            }
        }
        let typed = impl_.value().downcast::<T>().ok()?;
        Some(Scoped::new(typed, impl_.ctx.clone(), use_site, def_site))
    }

    /// Returns whether a property or service `name` is declared on the registry.
    pub fn has_property(&self, name: &str) -> bool {
        let props = self.inner.props.read().unwrap();
        props.contains_key(name)
    }

    /// Replaces the value of typed service `S` provided by the current fiber.
    pub fn set<S: Service>(&self, value: Arc<S>) -> Result<(), AccessError> {
        self.set_named(S::NAME, value)
    }

    /// Replaces the value of service `name` provided by the current fiber.
    pub fn set_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
        value: Arc<T>,
    ) -> Result<(), AccessError> {
        let key = self
            .ctx
            .realm_of(name)
            .ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
        let impl_ = {
            let store = self.inner.store.read().unwrap();
            store
                .get(&key)
                .cloned()
                .ok_or_else(|| AccessError::cannot_set_without_provide(name))?
        };
        if impl_.ctx.fiber().id() != self.ctx.fiber().id() {
            return Err(AccessError::cannot_set_in_multiple_fibers(name));
        }
        impl_.set_value(value);
        Ok(())
    }

    /// Registers a typed [`Service`] implementation (automatically using [`Service::check`]).
    #[track_caller]
    pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
        let svc_for_check = Arc::clone(&service);
        let check: CheckFn = Arc::new(move |dep_ctx: &Context| svc_for_check.check(dep_ctx));
        let owner_ctx = self.ctx.use_site();
        let key = owner_ctx.realm_of_or_init_typed::<S>();
        self.provide_internal(S::NAME.to_owned(), service, Some(check), Some(key))
    }

    /// Registers a named service value without a custom availability check.
    #[track_caller]
    pub fn provide_named<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        value: Arc<T>,
    ) -> Result<Disposable, CoreError> {
        self.provide_named_with_check(name, value, None)
    }

    /// Registers a named service value with an optional availability predicate.
    #[track_caller]
    pub fn provide_named_with_check<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        value: Arc<T>,
        check: Option<CheckFn>,
    ) -> Result<Disposable, CoreError> {
        self.provide_internal(name.into(), value, check, None)
    }

    #[track_caller]
    fn provide_internal<T: Any + Send + Sync + 'static>(
        &self,
        name: String,
        value: Arc<T>,
        check: Option<CheckFn>,
        resolved_key: Option<RealmId>,
    ) -> Result<Disposable, CoreError> {
        let caller_place = Place::caller();
        let registered_at = Timestamp::now();
        let owner_ctx = self.ctx.use_site();
        let label = format!("ctx.provide({name:?})");
        let inner = Arc::clone(&self.inner);
        let type_id = TypeId::of::<T>();

        let owner_for_check = owner_ctx.clone();
        owner_for_check.fiber().effect_in_context(
            &owner_for_check,
            move || {
                if let Some(runtime) = owner_ctx.fiber().runtime() {
                    let declared = runtime.provide();
                    if !declared.is_empty() && !declared.iter().any(|p| p == &name) {
                        return Err(CoreError::custom(format!(
                            "component <{}> attempted to provide undeclared service \"{name}\" (declared: {})",
                            owner_ctx.fiber().name(),
                            declared.join(", ")
                        )));
                    }
                }

                {
                    let mut props = inner.props.write().unwrap();
                    if let Some(existing) = props.get(&name) {
                        if *existing != PropertyKind::Service {
                            return Err(
                                AccessError::already_declared(&name, existing.as_str()).into()
                            );
                        }
                    } else {
                        props.insert(name.clone(), PropertyKind::Service);
                    }
                }

                let key = resolved_key.unwrap_or_else(|| owner_ctx.realm_of_or_init(&name));
                owner_ctx
                    .inner
                    .root
                    .components
                    .validate_provide(owner_ctx.fiber(), key, &name)?;

                let impl_ = Arc::new(ServiceImpl {
                    id: NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
                    name: name.clone(),
                    type_id,
                    ctx: owner_ctx.clone(),
                    isolate: key,
                    place: caller_place,
                    registered_at,
                    value: RwLock::new(value),
                    check,
                    dependents: Mutex::new(HashMap::new()),
                    contenders: Mutex::new(HashMap::new()),
                    release_waiters: Mutex::new(Vec::new()),
                });

                let stale_typed = {
                    let mut store = inner.store.write().unwrap();
                    let stale = if let Some(existing) = store.get(&key) {
                        let holder_state = existing.ctx.fiber().state();
                        if matches!(holder_state, FiberState::Unloading | FiberState::Disposed) {
                            let mut transferred =
                                std::mem::take(&mut *existing.contenders.lock().unwrap());
                            transferred.remove(&owner_ctx.fiber().id());
                            if !transferred.is_empty() {
                                impl_.contenders.lock().unwrap().extend(transferred);
                            }
                            (existing.type_id != type_id).then_some((existing.type_id, existing.id))
                        } else {
                            if existing.ctx.fiber().id() != owner_ctx.fiber().id() {
                                existing
                                    .contenders
                                    .lock()
                                    .unwrap()
                                    .entry(owner_ctx.fiber().id())
                                    .or_insert_with(|| owner_ctx.fiber().clone());
                            }
                            return Err(AccessError::already_registered_at(
                                &name,
                                &existing.ctx.fiber().name(),
                                existing.place,
                                existing.registered_at,
                            )
                            .with_place(caller_place)
                            .into());
                        }
                    } else {
                        None
                    };
                    store.insert(key, Arc::clone(&impl_));
                    stale
                };
                {
                    let mut typed_store = inner.typed_store.write().unwrap();
                    if let Some((stale_type_id, stale_id)) = stale_typed {
                        if typed_store
                            .get(&(stale_type_id, key))
                            .is_some_and(|cur| cur.id == stale_id)
                        {
                            typed_store.remove(&(stale_type_id, key));
                        }
                    }
                    typed_store.insert((type_id, key), Arc::clone(&impl_));
                }

                owner_ctx.fiber().add_provision(Arc::clone(&impl_));
                if owner_ctx.fiber().is_ready() {
                    let registry = ServiceRegistry::new(owner_ctx.clone(), Arc::clone(&inner));
                    registry.notify(&[name.as_str()]);
                }

                let inner_dispose = Arc::clone(&inner);
                let owner_dispose = owner_ctx.clone();
                let impl_dispose = Arc::clone(&impl_);
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        let removed_from_store = {
                            let mut store = inner_dispose.store.write().unwrap();
                            if store
                                .get(&impl_dispose.isolate)
                                .is_some_and(|cur| cur.id == impl_dispose.id)
                            {
                                store.remove(&impl_dispose.isolate);
                                true
                            } else {
                                false
                            }
                        };
                        {
                            let mut typed_store = inner_dispose.typed_store.write().unwrap();
                            if typed_store
                                .get(&(impl_dispose.type_id, impl_dispose.isolate))
                                .is_some_and(|cur| cur.id == impl_dispose.id)
                            {
                                typed_store.remove(&(impl_dispose.type_id, impl_dispose.isolate));
                            }
                        }
                        let isolated = owner_dispose
                            .isolate_named(&impl_dispose.name, Some(impl_dispose.isolate));
                        ServiceRegistry::new(isolated, Arc::clone(&inner_dispose))
                            .notify(&[impl_dispose.name.as_str()]);
                        impl_dispose.wait_until_released().await;
                        owner_dispose.fiber().remove_provision(
                            impl_dispose.id,
                            &impl_dispose.name,
                            impl_dispose.isolate,
                        );
                        if removed_from_store {
                            let contenders: Vec<Fiber> = {
                                let mut map = impl_dispose.contenders.lock().unwrap();
                                map.drain().map(|(_, fiber)| fiber).collect()
                            };
                            for contender in contenders {
                                if contender.state() == FiberState::Failed {
                                    if let Err(err) = contender.restart() {
                                        debug_assert_eq!(err.code, FiberErrorCode::Disposed);
                                    }
                                }
                            }
                        }
                        Ok(())
                    })
                }))
            },
            Some(&label),
        )
    }

    /// Declares a namespace accessor (such as `"std"` or `"tools"`), removed when the fiber unloads.
    pub fn namespace(&self, name: impl Into<String>) -> Result<Disposable, CoreError> {
        let name = name.into();
        let owner_ctx = self.ctx.use_site();
        let label = format!("ctx.namespace({name:?})");
        let inner = Arc::clone(&self.inner);

        owner_ctx.fiber().effect_in_context(
            &owner_ctx,
            move || {
                {
                    let mut props = inner.props.write().unwrap();
                    if let Some(existing) = props.get(&name) {
                        return Err(AccessError::already_declared(&name, existing.as_str()).into());
                    }
                    props.insert(name.clone(), PropertyKind::Accessor);
                }
                let inner_dispose = Arc::clone(&inner);
                let name_dispose = name.clone();
                Ok(EffectOutput::sync(move || {
                    inner_dispose.props.write().unwrap().remove(&name_dispose);
                    Ok(())
                }))
            },
            Some(&label),
        )
    }

    /// Re-evaluates all fibers depending on `names` within isolation realms matching this context.
    pub fn notify(&self, names: &[&str]) {
        let origin_ctx = self.ctx.clone();
        self.notify_with_filter(names, |target_ctx, name| {
            target_ctx.realm_of(name) == origin_ctx.realm_of(name)
        });
    }

    /// Re-evaluates fibers depending on `names` whose context matches `filter`.
    pub fn notify_with_filter<F>(&self, names: &[&str], filter: F)
    where
        F: Fn(&Context, &str) -> bool,
    {
        let mut fibers: Vec<Fiber> = Vec::new();
        {
            let deps = self.inner.dependents.lock().unwrap();
            let mut seen = HashSet::new();
            for &name in names {
                if let Some(map) = deps.get(name) {
                    for (&fiber_id, fiber) in map {
                        if seen.insert(fiber_id) {
                            fibers.push(fiber.clone());
                        }
                    }
                }
            }
        }

        for fiber in fibers {
            fiber.notify(names, &filter);
        }

        let emitter = self.events();
        for &name in names {
            let present = self.inner.get_impl(&self.ctx, name, false).is_some();
            let payload = ServiceChangePayload {
                name: name.to_owned(),
                realm: self.ctx.realm_of(name),
                present,
            };
            let filter_fn = |target: &Context| filter(target, name);
            if let Err(err) =
                emitter.emit_filtered::<ServiceEvent>(None, Some(&filter_fn), &payload)
            {
                self.ctx
                    .components()
                    .report_error(self.ctx.fiber(), CoreError::Aggregate(err));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CountingWake(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn wait_impl_released_deduplicates_wakers() {
        let root = Context::new();
        root.provide_named("svc", Arc::new(1u32)).unwrap();
        let impl_ = root
            .inner
            .root
            .services
            .get_impl(&root, "svc", false)
            .expect("service must be registered");

        let dep = root
            .use_component(crate::component::Component::new(|_| Ok(EffectOutput::None)))
            .unwrap();
        impl_.add_dependent(dep);

        let waker = Waker::from(Arc::new(CountingWake(std::sync::atomic::AtomicUsize::new(
            0,
        ))));
        let mut cx = TaskContext::from_waker(&waker);
        let mut fut = impl_.wait_until_released();
        for _ in 0..100 {
            assert!(Pin::new(&mut fut).poll(&mut cx).is_pending());
        }
        assert_eq!(impl_.release_waiters.lock().unwrap().len(), 1);
    }
}

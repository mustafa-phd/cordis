use super::inner::ServiceRegistryInner;
use super::types::{
    CheckFn, PropertyKind, ServiceChangePayload, ServiceEvent, ServiceImpl, locate,
};
use crate::context::{Context, RealmId};
use crate::diagnostics::{Place, Timestamp};
use crate::error::{AccessError, CoreError, FiberErrorCode};
use crate::events::{EventEmitter, EventOptions};
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberState};
use crate::lock::{lock, read, write};
use crate::scoped::Scoped;
use crate::service::Service;
use std::any::{Any, TypeId};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

static NEXT_IMPL_ID: AtomicU64 = AtomicU64::new(1);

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
    #[inline]
    pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
        self.inner.resolve_service_typed::<S>(&self.ctx)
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
        let mut impl_ = located
            .impl_
            .ok_or_else(|| AccessError::inactive_context(name))?;
        if let Some(overrides) = &self.inner.test_overrides
            && let Some(overridden) = overrides.get_by_realm(impl_.isolate)
        {
            impl_ = overridden;
        }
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
        let props = read(&self.inner.props);
        props.contains_key(name)
    }

    /// Replaces the value of typed service `S` provided by the current fiber.
    #[track_caller]
    pub fn set<S: Service>(&self, value: Arc<S>) -> Result<(), AccessError> {
        self.set_named(S::NAME, value)
    }

    /// Replaces the value of service `name` provided by the current fiber.
    #[track_caller]
    pub fn set_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
        value: Arc<T>,
    ) -> Result<(), AccessError> {
        let key = self
            .ctx
            .realm_of(name)
            .ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
        if let Some(overrides) = &self.inner.test_overrides {
            let existing = overrides.get_by_realm(key).or_else(|| {
                let store = read(&self.inner.store);
                store.get(&key).cloned()
            });
            let Some(existing) = existing else {
                return Err(AccessError::cannot_set_without_provide(name));
            };
            let impl_ = Arc::new(ServiceImpl {
                id: NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
                name: name.to_owned(),
                type_id: TypeId::of::<T>(),
                ctx: self.ctx.root(),
                isolate: key,
                place: Place::caller(),
                registered_at: Timestamp::now(),
                value: RwLock::new(value),
                value_epoch: AtomicU64::new(1),
                check: existing.check.clone(),
                dependents: Mutex::new(HashMap::new()),
                contenders: Mutex::new(HashMap::new()),
                release_waiters: Mutex::new(Vec::new()),
            });
            overrides.set_override(key, TypeId::of::<T>(), impl_);
            return Ok(());
        }
        let impl_ = {
            let store = read(&self.inner.store);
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

    /// Registers or replaces a test-scoped typed [`Service`] override in O(1) time.
    #[track_caller]
    pub(crate) fn set_test_override_typed<S: Service>(&self, service: Arc<S>) {
        let svc_for_check = Arc::clone(&service);
        let check: CheckFn = Arc::new(move |dep_ctx: &Context| svc_for_check.check(dep_ctx));
        let owner_ctx = self.ctx.use_site();
        let key = owner_ctx.realm_of_or_init_typed::<S>();
        self.set_test_override_internal(S::NAME.to_owned(), service, Some(check), key);
    }

    /// Registers or replaces a test-scoped named service override in O(1) time.
    #[track_caller]
    pub(crate) fn set_test_override_named<T: Any + Send + Sync + 'static>(
        &self,
        name: String,
        value: Arc<T>,
    ) {
        let owner_ctx = self.ctx.use_site();
        let key = owner_ctx.realm_of_or_init(&name);
        self.set_test_override_internal(name, value, None, key);
    }

    #[track_caller]
    fn set_test_override_internal<T: Any + Send + Sync + 'static>(
        &self,
        name: String,
        value: Arc<T>,
        check: Option<CheckFn>,
        key: RealmId,
    ) {
        let Some(overrides) = &self.inner.test_overrides else {
            return;
        };
        {
            let mut props = write(&self.inner.props);
            props.entry(name.clone()).or_insert(PropertyKind::Service);
        }
        let was_present =
            overrides.get_by_realm(key).is_some() || read(&self.inner.store).contains_key(&key);
        let owner_ctx = self.ctx.use_site();
        let type_id = TypeId::of::<T>();
        let impl_ = Arc::new(ServiceImpl {
            id: NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
            name: name.clone(),
            type_id,
            ctx: owner_ctx,
            isolate: key,
            place: Place::caller(),
            registered_at: Timestamp::now(),
            value: RwLock::new(value),
            value_epoch: AtomicU64::new(1),
            check,
            dependents: Mutex::new(HashMap::new()),
            contenders: Mutex::new(HashMap::new()),
            release_waiters: Mutex::new(Vec::new()),
        });
        overrides.set_override(key, type_id, impl_);
        if !was_present {
            self.notify(&[name.as_str()]);
        }
    }

    /// Removes a test-scoped typed service override, returning whether one was present.
    pub(crate) fn clear_test_override_typed<S: Service>(&self) -> bool {
        let Some(key) = self.ctx.realm_of_typed::<S>() else {
            return false;
        };
        self.clear_test_override_by_key(S::NAME, key)
    }

    /// Removes a test-scoped named service override, returning whether one was present.
    pub(crate) fn clear_test_override_named(&self, name: &str) -> bool {
        let Some(key) = self.ctx.realm_of(name) else {
            return false;
        };
        self.clear_test_override_by_key(name, key)
    }

    fn clear_test_override_by_key(&self, name: &str, key: RealmId) -> bool {
        let Some(overrides) = &self.inner.test_overrides else {
            return false;
        };
        if overrides.remove(key).is_none() {
            return false;
        }
        let still_present = read(&self.inner.store).contains_key(&key);
        if !still_present {
            self.notify(&[name]);
        }
        true
    }

    /// Clears all test-scoped service overrides without triggering fiber restarts.
    pub(crate) fn clear_all_test_overrides(&self) {
        if let Some(overrides) = &self.inner.test_overrides {
            overrides.clear();
        }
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
                    let mut props = write(&inner.props);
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
                    value_epoch: AtomicU64::new(1),
                    check,
                    dependents: Mutex::new(HashMap::new()),
                    contenders: Mutex::new(HashMap::new()),
                    release_waiters: Mutex::new(Vec::new()),
                });

                let stale_typed = {
                    let mut store = write(&inner.store);
                    let stale = if let Some(existing) = store.get(&key) {
                        let holder_state = existing.ctx.fiber().state();
                        if matches!(holder_state, FiberState::Unloading | FiberState::Disposed) {
                            let mut transferred =
                                std::mem::take(&mut *lock(&existing.contenders));
                            transferred.remove(&owner_ctx.fiber().id());
                            if !transferred.is_empty() {
                                lock(&impl_.contenders).extend(transferred);
                            }
                            (existing.type_id != type_id).then_some((existing.type_id, existing.id))
                        } else {
                            if existing.ctx.fiber().id() != owner_ctx.fiber().id() {
                                lock(&existing.contenders)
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
                    let mut typed_store = write(&inner.typed_store);
                    if let Some((stale_type_id, stale_id)) = stale_typed
                        && typed_store
                            .get(&(stale_type_id, key))
                            .is_some_and(|cur| cur.id == stale_id)
                    {
                        typed_store.remove(&(stale_type_id, key));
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
                            let mut store = write(&inner_dispose.store);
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
                            let mut typed_store = write(&inner_dispose.typed_store);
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
                                let mut map = lock(&impl_dispose.contenders);
                                map.drain().map(|(_, fiber)| fiber).collect()
                            };
                            for contender in contenders {
                                if contender.state() == FiberState::Failed
                                    && let Err(err) = contender.restart()
                                {
                                    debug_assert_eq!(err.code, FiberErrorCode::Disposed);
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
                    let mut props = write(&inner.props);
                    if let Some(existing) = props.get(&name) {
                        return Err(AccessError::already_declared(&name, existing.as_str()).into());
                    }
                    props.insert(name.clone(), PropertyKind::Accessor);
                }
                let inner_dispose = Arc::clone(&inner);
                let name_dispose = name.clone();
                Ok(EffectOutput::sync(move || {
                    write(&inner_dispose.props).remove(&name_dispose);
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
            let deps = lock(&self.inner.dependents);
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

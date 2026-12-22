//! Service registry, admission caches, isolation-aware resolution, and reflection helpers.

use crate::context::{Context, RealmId};
use crate::diagnostics::{Place, Timestamp};
use crate::error::{AccessError, CoreError, FiberErrorCode};
use crate::events::{EventEmitter, EventEmitterInner, EventKey, EventOptions, SyncMode};
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberState};
use crate::lock::{FastHashMap, lock, read, write};
use crate::scheduler::push_waker_dedup;
use crate::scoped::Scoped;
use crate::service::Service;
use std::any::{Any, TypeId};
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll, Waker};

pub type CheckFn = Arc<dyn Fn(&Context) -> bool + Send + Sync>;

pub struct ServiceEvent;
impl EventKey for ServiceEvent {
    const NAME: &'static str = "service";
    type Mode = SyncMode;
    type Payload = ServiceChangePayload;
    type Output = ();
}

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

pub struct ServiceImpl {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) type_id: TypeId,
    pub(crate) ctx: Context,
    pub(crate) isolate: RealmId,
    pub(crate) place: Place,
    pub(crate) registered_at: Timestamp,
    pub(crate) value: RwLock<Arc<dyn Any + Send + Sync>>,
    pub(crate) value_epoch: AtomicU64,
    pub(crate) check: Option<CheckFn>,
    pub(crate) dependents: Mutex<FastHashMap<u64, Fiber>>,
    pub(crate) contenders: Mutex<FastHashMap<u64, Fiber>>,
    pub(crate) release_waiters: Mutex<Vec<Waker>>,
}

impl ServiceImpl {
    #[allow(clippy::too_many_arguments)]
    fn make(
        id: u64,
        name: String,
        type_id: TypeId,
        ctx: Context,
        isolate: RealmId,
        place: Place,
        registered_at: Timestamp,
        value: Arc<dyn Any + Send + Sync>,
        check: Option<CheckFn>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            name,
            type_id,
            ctx,
            isolate,
            place,
            registered_at,
            value: RwLock::new(value),
            value_epoch: AtomicU64::new(1),
            check,
            dependents: Mutex::new(FastHashMap::default()),
            contenders: Mutex::new(FastHashMap::default()),
            release_waiters: Mutex::new(Vec::new()),
        })
    }

    #[inline]
    pub fn place(&self) -> Place {
        self.place
    }

    #[inline]
    pub fn registered_at(&self) -> Timestamp {
        self.registered_at
    }

    pub(crate) fn value(&self) -> Arc<dyn Any + Send + Sync> {
        Arc::clone(&read(&self.value))
    }

    #[inline]
    pub(crate) fn value_epoch(&self) -> u64 {
        self.value_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn value_with_epoch(&self) -> (Arc<dyn Any + Send + Sync>, u64) {
        let guard = read(&self.value);
        (Arc::clone(&guard), self.value_epoch.load(Ordering::Acquire))
    }

    pub(crate) fn set_value(&self, val: Arc<dyn Any + Send + Sync>) {
        *write(&self.value) = val;
        self.value_epoch.fetch_add(1, Ordering::Release);
    }

    #[doc(hidden)]
    pub fn id(&self) -> u64 {
        self.id
    }

    #[doc(hidden)]
    #[track_caller]
    pub fn new_for_test(
        id: u64,
        name: impl Into<String>,
        type_id: TypeId,
        ctx: Context,
        isolate: RealmId,
        value: Arc<dyn Any + Send + Sync>,
    ) -> Arc<Self> {
        Self::make(
            id,
            name.into(),
            type_id,
            ctx,
            isolate,
            Place::caller(),
            Timestamp::now(),
            value,
            None,
        )
    }

    #[doc(hidden)]
    pub fn add_dependent(&self, fiber: Fiber) {
        lock(&self.dependents).entry(fiber.id()).or_insert(fiber);
    }

    pub(crate) fn remove_dependent(&self, fiber_id: u64) -> bool {
        let (released, waiters) = {
            let mut deps = lock(&self.dependents);
            let released = deps.remove(&fiber_id).is_some() && deps.is_empty();
            let waiters = if released {
                std::mem::take(&mut *lock(&self.release_waiters))
            } else {
                Vec::new()
            };
            (released, waiters)
        };
        if released {
            for w in waiters {
                w.wake();
            }
            self.ctx.fiber().wake_release_waiters();
            self.ctx.inner.root.scheduler.wake_all();
        }
        released
    }

    pub(crate) fn has_dependents(&self) -> bool {
        !lock(&self.dependents).is_empty()
    }

    #[doc(hidden)]
    pub fn wait_until_released(self: &Arc<Self>) -> WaitImplReleased {
        WaitImplReleased {
            impl_: Arc::clone(self),
        }
    }

    #[doc(hidden)]
    pub fn release_waiter_count(&self) -> usize {
        lock(&self.release_waiters).len()
    }
}

#[doc(hidden)]
pub struct WaitImplReleased {
    impl_: Arc<ServiceImpl>,
}

impl Future for WaitImplReleased {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        if !self.impl_.has_dependents() {
            return Poll::Ready(());
        }
        push_waker_dedup(&mut lock(&self.impl_.release_waiters), cx.waker());
        if !self.impl_.has_dependents() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

pub struct Located {
    pub fiber: Option<Fiber>,
    pub impl_: Option<Arc<ServiceImpl>>,
}

#[derive(Clone)]
pub(crate) struct AdmissionEntry {
    pub(crate) fiber: Option<Fiber>,
    pub(crate) impl_: Option<Arc<ServiceImpl>>,
    pub(crate) optional_absent: bool,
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

#[derive(Default)]
pub(crate) struct LocalAdmission {
    pub(crate) initialized: bool,
    pub(crate) own_provisions: FastHashMap<String, AdmissionEntry>,
    pub(crate) own_inject: FastHashMap<String, AdmissionEntry>,
}

pub(crate) struct NamedCacheEntry {
    pub(crate) realm_counter: Arc<AtomicU64>,
    pub(crate) realm_epoch: u64,
    pub(crate) self_epoch: u64,
    pub(crate) entry: Option<AdmissionEntry>,
}

pub(crate) struct TypedCacheEntry {
    pub(crate) realm_counter: Arc<AtomicU64>,
    pub(crate) realm_epoch: u64,
    pub(crate) self_epoch: u64,
    pub(crate) realm: Option<RealmId>,
    pub(crate) entry: Option<AdmissionEntry>,
    pub(crate) cached_value: Option<(u64, Arc<dyn Any + Send + Sync>)>,
}

pub(crate) struct TypedAdmissionHit {
    pub(crate) realm: Option<RealmId>,
    pub(crate) impl_: Option<Arc<ServiceImpl>>,
    pub(crate) value: Option<Arc<dyn Any + Send + Sync>>,
    pub(crate) optional_absent: bool,
}

#[derive(Default)]
pub(crate) struct AdmissionCache {
    pub(crate) named: FastHashMap<String, NamedCacheEntry>,
    pub(crate) typed: FastHashMap<TypeId, TypedCacheEntry>,
}

pub(crate) fn locate_entry(ctx: &Context, name: &str) -> Option<AdmissionEntry> {
    let fiber = ctx.fiber();
    let base_scope = fiber.base_scope();
    let same_isolate = Arc::ptr_eq(&ctx.inner.isolate_named, base_scope.isolate_named())
        || ctx.isolate_version(name) == base_scope.isolate_version(name);
    if same_isolate {
        return fiber.lookup_admission_entry_named(name);
    }
    fiber
        .find_provision(name, ctx.realm_of(name))
        .map(|provision| AdmissionEntry {
            fiber: None,
            impl_: Some(provision),
            optional_absent: false,
        })
}

pub fn locate(ctx: &Context, name: &str) -> Option<Located> {
    locate_entry(ctx, name).map(|e| e.to_located())
}

fn remove_if_id<K: Eq + std::hash::Hash>(
    map: &mut FastHashMap<K, Arc<ServiceImpl>>,
    key: &K,
    id: u64,
) -> bool {
    if map.get(key).is_some_and(|cur| cur.id == id) {
        map.remove(key);
        true
    } else {
        false
    }
}

#[derive(Default)]
pub(crate) struct TestOverrides {
    by_realm: RwLock<FastHashMap<RealmId, Arc<ServiceImpl>>>,
    by_typed: RwLock<FastHashMap<(TypeId, RealmId), Arc<ServiceImpl>>>,
}

impl TestOverrides {
    #[inline]
    pub(crate) fn get_by_realm(&self, key: RealmId) -> Option<Arc<ServiceImpl>> {
        read(&self.by_realm).get(&key).cloned()
    }

    #[inline]
    pub(crate) fn get_by_typed<S: Service>(&self, key: RealmId) -> Option<Arc<ServiceImpl>> {
        if let Some(impl_) = read(&self.by_typed).get(&(TypeId::of::<S>(), key)) {
            return Some(Arc::clone(impl_));
        }
        self.get_by_realm(key)
    }

    pub(crate) fn set_override(&self, key: RealmId, type_id: TypeId, impl_: Arc<ServiceImpl>) {
        let stale_typed = {
            let mut by_realm = write(&self.by_realm);
            let stale = by_realm
                .get(&key)
                .and_then(|e| (e.type_id != type_id).then_some((e.type_id, e.id)));
            by_realm.insert(key, Arc::clone(&impl_));
            stale
        };
        let mut by_typed = write(&self.by_typed);
        if let Some((stale_type_id, stale_id)) = stale_typed {
            remove_if_id(&mut by_typed, &(stale_type_id, key), stale_id);
        }
        by_typed.insert((type_id, key), impl_);
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn remove(&self, key: RealmId) -> Option<Arc<ServiceImpl>> {
        let removed = write(&self.by_realm).remove(&key)?;
        remove_if_id(
            &mut write(&self.by_typed),
            &(removed.type_id, key),
            removed.id,
        );
        Some(removed)
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn clear(&self) {
        write(&self.by_realm).clear();
        write(&self.by_typed).clear();
    }

    pub(crate) fn snapshot_keys(&self) -> Vec<(String, RealmId)> {
        read(&self.by_realm)
            .values()
            .map(|i| (i.name.clone(), i.isolate))
            .collect()
    }
}

pub(crate) struct ServiceRegistryInner {
    pub(crate) store: RwLock<FastHashMap<RealmId, Arc<ServiceImpl>>>,
    pub(crate) typed_store: RwLock<FastHashMap<(TypeId, RealmId), Arc<ServiceImpl>>>,
    pub(crate) props: RwLock<FastHashMap<String, PropertyKind>>,
    pub(crate) dependents: Mutex<FastHashMap<String, FastHashMap<u64, Fiber>>>,
    pub(crate) dependent_count: AtomicUsize,
    pub(crate) events: Arc<EventEmitterInner>,
    pub(crate) test_overrides: Option<TestOverrides>,
}

impl ServiceRegistryInner {
    fn with_overrides(test_overrides: Option<TestOverrides>) -> Self {
        let mut props = FastHashMap::with_capacity_and_hasher(4, Default::default());
        props.insert("std".to_owned(), PropertyKind::Accessor);
        Self {
            store: RwLock::new(FastHashMap::default()),
            typed_store: RwLock::new(FastHashMap::default()),
            props: RwLock::new(props),
            dependents: Mutex::new(FastHashMap::default()),
            dependent_count: AtomicUsize::new(0),
            events: Arc::new(EventEmitterInner::new("ctx[Context.services]")),
            test_overrides,
        }
    }

    pub(crate) fn new() -> Self {
        Self::with_overrides(None)
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn new_for_testing() -> Self {
        Self::with_overrides(Some(TestOverrides::default()))
    }

    pub(crate) fn get_impl(
        &self,
        ctx: &Context,
        name: &str,
        strict: bool,
    ) -> Option<Arc<ServiceImpl>> {
        let key = ctx.realm_of(name)?;
        let impl_ = self
            .test_overrides
            .as_ref()
            .and_then(|o| o.get_by_realm(key))
            .or_else(|| read(&self.store).get(&key).cloned())?;
        (!strict || impl_.ctx.fiber().is_ready()).then_some(impl_)
    }

    pub(crate) fn get_impl_typed<S: Service>(
        &self,
        ctx: &Context,
        strict: bool,
    ) -> Option<Arc<ServiceImpl>> {
        let key = ctx.realm_of_typed::<S>()?;
        let impl_ = self
            .test_overrides
            .as_ref()
            .and_then(|o| o.get_by_typed::<S>(key))
            .or_else(|| {
                read(&self.typed_store)
                    .get(&(TypeId::of::<S>(), key))
                    .cloned()
            })
            .or_else(|| read(&self.store).get(&key).cloned())?;
        (!strict || impl_.ctx.fiber().is_ready()).then_some(impl_)
    }

    #[inline]
    fn resolve_typed_inner<S: Service>(
        &self,
        ctx: &Context,
        optional: bool,
    ) -> Result<Option<Scoped<S>>, AccessError> {
        let shadow_opt = ctx.inner.shadow.as_ref();
        let def_fiber = shadow_opt.map_or(&ctx.inner.fiber, |s| &s.fiber);
        if def_fiber.is_root() {
            let Some(impl_) = self.get_impl_typed::<S>(ctx, false) else {
                return if optional {
                    Ok(None)
                } else {
                    Err(AccessError::not_provided(S::NAME))
                };
            };
            let typed = impl_
                .value()
                .downcast::<S>()
                .map_err(|_| AccessError::type_mismatch(S::NAME, std::any::type_name::<S>()))?;
            let (use_site, def_site) = if shadow_opt.is_none() {
                (ctx.clone(), ctx.clone())
            } else {
                (ctx.use_site(), ctx.def_site())
            };
            return Ok(Some(Scoped::new_normalized(
                typed,
                impl_.ctx.clone(),
                use_site,
                def_site,
            )));
        }

        let base_scope = def_fiber.base_scope();
        let def_ctx_owned = shadow_opt.map(|_| ctx.def_site());
        let def_ref = def_ctx_owned.as_ref().unwrap_or(ctx);
        let same_isolate = Arc::ptr_eq(&def_ref.inner.isolate_named, base_scope.isolate_named())
            || def_ref.isolate_version(S::NAME) == base_scope.isolate_version(S::NAME);

        let hit = if same_isolate {
            def_fiber.lookup_admission_typed_value::<S>(def_ref)
        } else {
            let key = def_ref.realm_of_typed::<S>();
            def_fiber.find_provision(S::NAME, key).map(|p| {
                let value = p.value();
                TypedAdmissionHit {
                    realm: key,
                    impl_: Some(p),
                    value: Some(value),
                    optional_absent: false,
                }
            })
        }
        .ok_or_else(|| AccessError::not_injected(S::NAME))?;

        let mut impl_ = match hit.impl_ {
            Some(i) => i,
            None if hit.optional_absent => {
                return if optional {
                    Ok(None)
                } else {
                    Err(AccessError::not_provided(S::NAME))
                };
            }
            None => return Err(AccessError::inactive_context(S::NAME)),
        };
        let override_realm = hit.realm.unwrap_or(impl_.isolate);
        let raw_value = if let Some(overrides) = &self.test_overrides
            && let Some(overridden) = overrides.get_by_typed::<S>(override_realm)
        {
            let val = overridden.value();
            impl_ = overridden;
            val
        } else {
            hit.value.unwrap_or_else(|| impl_.value())
        };
        let typed = raw_value
            .downcast::<S>()
            .map_err(|_| AccessError::type_mismatch(S::NAME, std::any::type_name::<S>()))?;
        let (use_site, def_site) = match def_ctx_owned {
            Some(def_ctx) => (ctx.use_site(), def_ctx),
            None => (ctx.clone(), ctx.clone()),
        };
        Ok(Some(Scoped::new_normalized(
            typed,
            impl_.ctx.clone(),
            use_site,
            def_site,
        )))
    }

    #[inline]
    pub(crate) fn resolve_service_typed<S: Service>(
        &self,
        ctx: &Context,
    ) -> Result<Scoped<S>, AccessError> {
        self.resolve_typed_inner::<S>(ctx, false)
            .map(|opt| opt.expect("required typed service must be Some"))
    }

    #[inline]
    pub(crate) fn resolve_optional_service_typed<S: Service>(
        &self,
        ctx: &Context,
    ) -> Result<Option<Scoped<S>>, AccessError> {
        self.resolve_typed_inner::<S>(ctx, true)
    }

    #[inline]
    pub(crate) fn get_typed<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
        let impl_ = self.get_impl_typed::<S>(ctx, false)?;
        let (use_site, def_site) = if !impl_.ctx.fiber().is_ready() {
            let def_site = ctx.def_site();
            if locate(&def_site, S::NAME)?.impl_.as_ref().map(|i| i.id) != Some(impl_.id) {
                return None;
            }
            (ctx.use_site(), def_site)
        } else if ctx.inner.shadow.is_none() {
            (ctx.clone(), ctx.clone())
        } else {
            (ctx.use_site(), ctx.def_site())
        };
        let typed = impl_.value().downcast::<S>().ok()?;
        Some(Scoped::new_normalized(
            typed,
            impl_.ctx.clone(),
            use_site,
            def_site,
        ))
    }

    #[track_caller]
    pub(crate) fn provide_typed<S: Service>(
        self: &Arc<Self>,
        ctx: &Context,
        service: Arc<S>,
    ) -> Result<Disposable, CoreError> {
        let svc_for_check = Arc::clone(&service);
        let check: CheckFn = Arc::new(move |dep_ctx: &Context| svc_for_check.check(dep_ctx));
        let owner_ctx = ctx.use_site();
        let key = owner_ctx.realm_of_or_init_typed::<S>();
        self.provide_internal(
            owner_ctx,
            S::NAME.to_owned(),
            service,
            Some(check),
            Some(key),
        )
    }

    #[track_caller]
    pub(crate) fn provide_internal<T: Any + Send + Sync + 'static>(
        self: &Arc<Self>,
        owner_ctx: Context,
        name: String,
        value: Arc<T>,
        check: Option<CheckFn>,
        resolved_key: Option<RealmId>,
    ) -> Result<Disposable, CoreError> {
        let caller_place = Place::caller();
        let registered_at = Timestamp::now();
        let label = format!("ctx.provide({name:?})");
        let inner = Arc::clone(self);
        let type_id = TypeId::of::<T>();
        let owner_for_check = owner_ctx.clone();

        owner_for_check.fiber().effect_in_context_owned(
            &owner_for_check,
            move || {
                if !owner_ctx.fiber().is_root()
                    && let Some(runtime) = owner_ctx.fiber().runtime()
                {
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

                let impl_ = ServiceImpl::make(
                    NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
                    name.clone(),
                    type_id,
                    owner_ctx.clone(),
                    key,
                    caller_place,
                    registered_at,
                    value,
                    check,
                );

                let stale_typed = {
                    let mut store = write(&inner.store);
                    let stale = if let Some(existing) = store.get(&key) {
                        if matches!(
                            existing.ctx.fiber().state(),
                            FiberState::Unloading | FiberState::Disposed
                        ) {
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
                    if let Some((stale_type_id, stale_id)) = stale_typed {
                        remove_if_id(&mut typed_store, &(stale_type_id, key), stale_id);
                    }
                    typed_store.insert((type_id, key), Arc::clone(&impl_));
                }

                owner_ctx.fiber().add_provision(Arc::clone(&impl_));
                if owner_ctx.fiber().is_ready() {
                    inner.notify_for_context(&owner_ctx, &[name.as_str()]);
                }

                let inner_dispose = Arc::clone(&inner);
                let owner_dispose = owner_ctx.clone();
                let impl_dispose = Arc::clone(&impl_);
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        let removed_from_store = remove_if_id(
                            &mut write(&inner_dispose.store),
                            &impl_dispose.isolate,
                            impl_dispose.id,
                        );
                        remove_if_id(
                            &mut write(&inner_dispose.typed_store),
                            &(impl_dispose.type_id, impl_dispose.isolate),
                            impl_dispose.id,
                        );
                        let isolated = owner_dispose
                            .isolate_named(&impl_dispose.name, Some(impl_dispose.isolate));
                        inner_dispose.notify_for_context(&isolated, &[impl_dispose.name.as_str()]);
                        impl_dispose.wait_until_released().await;
                        owner_dispose.fiber().remove_provision(
                            impl_dispose.id,
                            &impl_dispose.name,
                            impl_dispose.isolate,
                        );
                        if removed_from_store {
                            let contenders: Vec<Fiber> = lock(&impl_dispose.contenders)
                                .drain()
                                .map(|(_, f)| f)
                                .collect();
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
            Some(label),
        )
    }

    #[inline]
    pub(crate) fn notify_for_context(&self, origin_ctx: &Context, names: &[&str]) {
        if self.dependent_count.load(Ordering::Acquire) == 0 && !self.events.has_any_hooks() {
            return;
        }
        self.notify_with_filter_for_context(origin_ctx, names, |target_ctx, name| {
            target_ctx.realm_of(name) == origin_ctx.realm_of(name)
        });
    }

    pub(crate) fn notify_with_filter_for_context<F>(&self, ctx: &Context, names: &[&str], filter: F)
    where
        F: Fn(&Context, &str) -> bool,
    {
        if self.dependent_count.load(Ordering::Acquire) > 0 {
            let fibers: Vec<Fiber> = {
                let deps = lock(&self.dependents);
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                for &name in names {
                    if let Some(map) = deps.get(name) {
                        for (&id, fiber) in map {
                            if seen.insert(id) {
                                out.push(fiber.clone());
                            }
                        }
                    }
                }
                out
            };
            for fiber in fibers {
                fiber.notify(names, &filter);
            }
        }
        if !self.events.has_any_hooks() {
            return;
        }
        for &name in names {
            let payload = ServiceChangePayload {
                name: name.to_owned(),
                realm: ctx.realm_of(name),
                present: self.get_impl(ctx, name, false).is_some(),
            };
            let filter_fn = |target: &Context| filter(target, name);
            if let Err(err) =
                self.events
                    .emit_sync_filtered::<ServiceEvent>(None, Some(&filter_fn), &payload)
            {
                ctx.components()
                    .report_error(ctx.fiber(), CoreError::Aggregate(err));
            }
        }
    }

    pub(crate) fn track(&self, fiber: &Fiber, name: &str) {
        let mut deps = lock(&self.dependents);
        if let std::collections::hash_map::Entry::Vacant(slot) =
            deps.entry(name.to_owned()).or_default().entry(fiber.id())
        {
            slot.insert(fiber.clone());
            self.dependent_count.fetch_add(1, Ordering::Release);
        }
    }

    pub(crate) fn untrack(&self, fiber_id: u64, name: &str) {
        let mut deps = lock(&self.dependents);
        if let Some(map) = deps.get_mut(name) {
            if map.remove(&fiber_id).is_some() {
                self.dependent_count.fetch_sub(1, Ordering::Release);
            }
            if map.is_empty() {
                deps.remove(name);
            }
        }
    }
}

static NEXT_IMPL_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct ServiceRegistry {
    ctx: Context,
    inner: Arc<ServiceRegistryInner>,
}

impl ServiceRegistry {
    pub(crate) fn new(ctx: Context, inner: Arc<ServiceRegistryInner>) -> Self {
        Self { ctx, inner }
    }

    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.ctx.use_site(), Arc::clone(&self.inner.events))
    }

    pub fn on_service<F>(&self, listener: F) -> Result<Disposable, CoreError>
    where
        F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        self.events()
            .on::<ServiceEvent, F>(listener, EventOptions::default())
    }

    #[inline]
    pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
        self.inner.resolve_service_typed::<S>(&self.ctx)
    }

    fn resolve_named_inner<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
        optional: bool,
    ) -> Result<Option<Scoped<T>>, AccessError> {
        let def_site = self.ctx.def_site();
        let use_site = self.ctx.use_site();
        let impl_ = if def_site.fiber().is_root() {
            match self.inner.get_impl(&self.ctx, name, false) {
                Some(i) => i,
                None if optional => return Ok(None),
                None => return Err(AccessError::not_provided(name)),
            }
        } else {
            let located =
                locate_entry(&def_site, name).ok_or_else(|| AccessError::not_injected(name))?;
            let i = match located.impl_ {
                Some(i) => i,
                None if located.optional_absent => {
                    return if optional {
                        Ok(None)
                    } else {
                        Err(AccessError::not_provided(name))
                    };
                }
                None => return Err(AccessError::inactive_context(name)),
            };
            self.inner
                .test_overrides
                .as_ref()
                .and_then(|o| o.get_by_realm(i.isolate))
                .unwrap_or(i)
        };
        let typed = impl_
            .value()
            .downcast::<T>()
            .map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
        let def_ctx = impl_.ctx.clone();
        Ok(Some(Scoped::new(typed, def_ctx, use_site, def_site)))
    }

    pub fn service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.resolve_named_inner::<T>(name, false)
            .map(|opt| opt.expect("required named service must be Some"))
    }

    #[inline]
    pub fn optional_service<S: Service>(&self) -> Result<Option<Scoped<S>>, AccessError> {
        self.inner.resolve_optional_service_typed::<S>(&self.ctx)
    }

    pub fn optional_service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Option<Scoped<T>>, AccessError> {
        self.resolve_named_inner::<T>(name, true)
    }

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

    #[inline]
    pub fn get<S: Service>(&self) -> Option<Scoped<S>> {
        self.inner.get_typed::<S>(&self.ctx)
    }

    pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
        let impl_ = self.inner.get_impl(&self.ctx, name, false)?;
        let def_site = self.ctx.def_site();
        let use_site = self.ctx.use_site();
        if !impl_.ctx.fiber().is_ready()
            && locate(&def_site, name)?.impl_.as_ref().map(|i| i.id) != Some(impl_.id)
        {
            return None;
        }
        let typed = impl_.value().downcast::<T>().ok()?;
        Some(Scoped::new(typed, impl_.ctx.clone(), use_site, def_site))
    }

    pub fn has_property(&self, name: &str) -> bool {
        read(&self.inner.props).contains_key(name)
    }

    #[track_caller]
    pub fn set<S: Service>(&self, value: Arc<S>) -> Result<(), AccessError> {
        self.set_named(S::NAME, value)
    }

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
            let existing = overrides
                .get_by_realm(key)
                .or_else(|| read(&self.inner.store).get(&key).cloned())
                .ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
            let impl_ = ServiceImpl::make(
                NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
                name.to_owned(),
                TypeId::of::<T>(),
                self.ctx.root(),
                key,
                Place::caller(),
                Timestamp::now(),
                value,
                existing.check.clone(),
            );
            overrides.set_override(key, TypeId::of::<T>(), impl_);
            return Ok(());
        }
        let impl_ = read(&self.inner.store)
            .get(&key)
            .cloned()
            .ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
        if impl_.ctx.fiber().id() != self.ctx.fiber().id() {
            return Err(AccessError::cannot_set_in_multiple_fibers(name));
        }
        impl_.set_value(value);
        Ok(())
    }

    #[cfg(any(test, feature = "testing"))]
    #[track_caller]
    pub(crate) fn set_test_override_typed<S: Service>(&self, service: Arc<S>) {
        let svc_for_check = Arc::clone(&service);
        let check: CheckFn = Arc::new(move |dep_ctx: &Context| svc_for_check.check(dep_ctx));
        let key = self.ctx.use_site().realm_of_or_init_typed::<S>();
        self.set_test_override_internal(S::NAME.to_owned(), service, Some(check), key);
    }

    #[cfg(any(test, feature = "testing"))]
    #[track_caller]
    pub(crate) fn set_test_override_named<T: Any + Send + Sync + 'static>(
        &self,
        name: String,
        value: Arc<T>,
    ) {
        let key = self.ctx.use_site().realm_of_or_init(&name);
        self.set_test_override_internal(name, value, None, key);
    }

    #[cfg(any(test, feature = "testing"))]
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
        write(&self.inner.props)
            .entry(name.clone())
            .or_insert(PropertyKind::Service);
        let was_present =
            overrides.get_by_realm(key).is_some() || read(&self.inner.store).contains_key(&key);
        let type_id = TypeId::of::<T>();
        let impl_ = ServiceImpl::make(
            NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
            name.clone(),
            type_id,
            self.ctx.use_site(),
            key,
            Place::caller(),
            Timestamp::now(),
            value,
            check,
        );
        overrides.set_override(key, type_id, impl_);
        if !was_present {
            self.notify(&[name.as_str()]);
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn clear_test_override_typed<S: Service>(&self) -> bool {
        self.ctx
            .realm_of_typed::<S>()
            .is_some_and(|key| self.clear_test_override_by_key(S::NAME, key))
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn clear_test_override_named(&self, name: &str) -> bool {
        self.ctx
            .realm_of(name)
            .is_some_and(|key| self.clear_test_override_by_key(name, key))
    }

    #[cfg(any(test, feature = "testing"))]
    fn clear_test_override_by_key(&self, name: &str, key: RealmId) -> bool {
        let Some(overrides) = &self.inner.test_overrides else {
            return false;
        };
        if overrides.remove(key).is_none() {
            return false;
        }
        if !read(&self.inner.store).contains_key(&key) {
            self.notify(&[name]);
        }
        true
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn clear_all_test_overrides(&self) {
        if let Some(overrides) = &self.inner.test_overrides {
            overrides.clear();
        }
    }

    #[track_caller]
    pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
        self.inner.provide_typed::<S>(&self.ctx, service)
    }

    #[track_caller]
    pub fn provide_named<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        value: Arc<T>,
    ) -> Result<Disposable, CoreError> {
        self.provide_named_with_check(name, value, None)
    }

    #[track_caller]
    pub fn provide_named_with_check<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        value: Arc<T>,
        check: Option<CheckFn>,
    ) -> Result<Disposable, CoreError> {
        self.inner
            .provide_internal(self.ctx.use_site(), name.into(), value, check, None)
    }

    pub fn namespace(&self, name: impl Into<String>) -> Result<Disposable, CoreError> {
        let name = name.into();
        let owner_ctx = self.ctx.use_site();
        let label = format!("ctx.namespace({name:?})");
        let inner = Arc::clone(&self.inner);
        owner_ctx.fiber().effect_in_context_owned(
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
            Some(label),
        )
    }

    pub fn notify(&self, names: &[&str]) {
        self.inner.notify_for_context(&self.ctx, names);
    }

    pub fn notify_with_filter<F: Fn(&Context, &str) -> bool>(&self, names: &[&str], filter: F) {
        self.inner
            .notify_with_filter_for_context(&self.ctx, names, filter);
    }

    #[doc(hidden)]
    pub fn get_impl_for_test(&self, name: &str, own_only: bool) -> Option<Arc<ServiceImpl>> {
        self.inner.get_impl(&self.ctx, name, own_only)
    }
}

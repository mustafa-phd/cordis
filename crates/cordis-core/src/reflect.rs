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
    pub(crate) value_epoch: AtomicU64,
    pub(crate) check: Option<CheckFn>,
    pub(crate) dependents: Mutex<FastHashMap<u64, Fiber>>,
    pub(crate) contenders: Mutex<FastHashMap<u64, Fiber>>,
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
        Arc::clone(&read(&self.value))
    }

    #[inline]
    pub(crate) fn value_epoch(&self) -> u64 {
        self.value_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn value_with_epoch(&self) -> (Arc<dyn Any + Send + Sync>, u64) {
        let guard = read(&self.value);
        let epoch = self.value_epoch.load(Ordering::Acquire);
        (Arc::clone(&guard), epoch)
    }

    pub(crate) fn set_value(&self, val: Arc<dyn Any + Send + Sync>) {
        let mut guard = write(&self.value);
        *guard = val;
        self.value_epoch.fetch_add(1, Ordering::Release);
    }

    #[doc(hidden)]
    pub fn id(&self) -> u64 {
        self.id
    }

    #[doc(hidden)]
    pub fn new_for_test(
        id: u64,
        name: impl Into<String>,
        type_id: TypeId,
        ctx: Context,
        isolate: RealmId,
        value: Arc<dyn Any + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            name: name.into(),
            type_id,
            ctx,
            isolate,
            place: Place::caller(),
            registered_at: Timestamp::now(),
            value: RwLock::new(value),
            value_epoch: AtomicU64::new(1),
            check: None,
            dependents: Mutex::new(FastHashMap::default()),
            contenders: Mutex::new(FastHashMap::default()),
            release_waiters: Mutex::new(Vec::new()),
        })
    }

    #[doc(hidden)]
    pub fn add_dependent(&self, fiber: Fiber) {
        let mut deps = lock(&self.dependents);
        deps.entry(fiber.id()).or_insert(fiber);
    }

    pub(crate) fn remove_dependent(&self, fiber_id: u64) -> bool {
        let (removed, now_empty, waiters) = {
            let mut deps = lock(&self.dependents);
            let removed = deps.remove(&fiber_id).is_some();
            let now_empty = deps.is_empty();
            let waiters = if removed && now_empty {
                std::mem::take(&mut *lock(&self.release_waiters))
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
        {
            let mut waiters = lock(&self.impl_.release_waiters);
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

/// Per-fiber local admission overrides (no inherited ancestor entries).
#[derive(Default)]
pub(crate) struct LocalAdmission {
    /// Whether `rebuild_local_admission` has populated this fiber's local admission at least once.
    pub(crate) initialized: bool,
    /// Own provisions matching `base_scope.realm_of(root, name)`.
    pub(crate) own_provisions: FastHashMap<String, AdmissionEntry>,
    /// Own `committed` (when active) or `inject` (when inactive) entries.
    pub(crate) own_inject: FastHashMap<String, AdmissionEntry>,
}

/// Per-service epoch-validated cached named admission entry.
pub(crate) struct NamedCacheEntry {
    pub(crate) realm_counter: Arc<AtomicU64>,
    pub(crate) realm_epoch: u64,
    pub(crate) self_epoch: u64,
    pub(crate) entry: Option<AdmissionEntry>,
}

/// Per-service epoch-validated cached typed admission entry, including resolved realm
/// and value snapshot validated by `ServiceImpl::value_epoch`.
pub(crate) struct TypedCacheEntry {
    pub(crate) realm_counter: Arc<AtomicU64>,
    pub(crate) realm_epoch: u64,
    pub(crate) self_epoch: u64,
    pub(crate) realm: Option<RealmId>,
    pub(crate) entry: Option<AdmissionEntry>,
    pub(crate) cached_value: Option<(u64, Arc<dyn Any + Send + Sync>)>,
}

/// Result of a fast typed admission lookup returning the resolved implementation and
/// already-validated value snapshot without acquiring `ServiceImpl::value` in steady state.
pub(crate) struct TypedAdmissionHit {
    pub(crate) realm: Option<RealmId>,
    pub(crate) impl_: Option<Arc<ServiceImpl>>,
    pub(crate) value: Option<Arc<dyn Any + Send + Sync>>,
    pub(crate) optional_absent: bool,
}

/// Lazy per-service epoch-validated per-fiber admission lookup cache (including negative hits).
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

    // `ctx` introduced an isolation boundary for `name` relative to its own fiber:
    // only own provisions matching `ctx`'s realm are visible; `inject` and ancestors are blocked.
    let key = ctx.realm_of(name);
    fiber
        .find_provision(name, key)
        .map(|provision| AdmissionEntry {
            fiber: None,
            impl_: Some(provision),
            optional_absent: false,
        })
}

/// Resolves an access to service `name` from the def-site `ctx` in O(1) time.
///
/// Mirrors `packages/core/src/reflect.ts:L119-L142`:
/// - `Some(Located { fiber: None, impl_: Some(impl_) })`: a fiber provides the impl itself in the same isolation realm.
/// - `Some(Located { fiber: Some(fiber), impl_: Some(impl_) })`: the impl comes from the committed view of `fiber`.
/// - `Some(Located { fiber: Some(fiber), impl_: None })`: `fiber` declares the service but has no active execution or an optional dependency is absent.
/// - `None`: no fiber declares the service, or the walk crosses an isolation boundary for `name`.
pub fn locate(ctx: &Context, name: &str) -> Option<Located> {
    locate_entry(ctx, name).map(|entry| entry.to_located())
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
        {
            let typed = read(&self.by_typed);
            if let Some(impl_) = typed.get(&(TypeId::of::<S>(), key)) {
                return Some(Arc::clone(impl_));
            }
        }
        read(&self.by_realm).get(&key).cloned()
    }

    pub(crate) fn set_override(&self, key: RealmId, type_id: TypeId, impl_: Arc<ServiceImpl>) {
        let stale_typed = {
            let mut by_realm = write(&self.by_realm);
            let stale = by_realm.get(&key).and_then(|existing| {
                (existing.type_id != type_id).then_some((existing.type_id, existing.id))
            });
            by_realm.insert(key, Arc::clone(&impl_));
            stale
        };
        {
            let mut by_typed = write(&self.by_typed);
            if let Some((stale_type_id, stale_id)) = stale_typed
                && by_typed
                    .get(&(stale_type_id, key))
                    .is_some_and(|cur| cur.id == stale_id)
            {
                by_typed.remove(&(stale_type_id, key));
            }
            by_typed.insert((type_id, key), impl_);
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn remove(&self, key: RealmId) -> Option<Arc<ServiceImpl>> {
        let removed = write(&self.by_realm).remove(&key)?;
        {
            let mut by_typed = write(&self.by_typed);
            if by_typed
                .get(&(removed.type_id, key))
                .is_some_and(|cur| cur.id == removed.id)
            {
                by_typed.remove(&(removed.type_id, key));
            }
        }
        Some(removed)
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn clear(&self) {
        write(&self.by_realm).clear();
        write(&self.by_typed).clear();
    }

    pub(crate) fn snapshot_keys(&self) -> Vec<(String, RealmId)> {
        let by_realm = read(&self.by_realm);
        by_realm
            .values()
            .map(|impl_| (impl_.name.clone(), impl_.isolate))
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
    fn initial_props() -> FastHashMap<String, PropertyKind> {
        let mut props = FastHashMap::with_capacity_and_hasher(4, Default::default());
        // Register the built-in `std` namespace directly (mirrors `packages/core/src/context.ts:L97-L98`).
        props.insert("std".to_owned(), PropertyKind::Accessor);
        props
    }

    pub(crate) fn new() -> Self {
        Self {
            store: RwLock::new(FastHashMap::default()),
            typed_store: RwLock::new(FastHashMap::default()),
            props: RwLock::new(Self::initial_props()),
            dependents: Mutex::new(FastHashMap::default()),
            dependent_count: AtomicUsize::new(0),
            events: Arc::new(EventEmitterInner::new("ctx[Context.services]")),
            test_overrides: None,
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn new_for_testing() -> Self {
        Self {
            store: RwLock::new(FastHashMap::default()),
            typed_store: RwLock::new(FastHashMap::default()),
            props: RwLock::new(Self::initial_props()),
            dependents: Mutex::new(FastHashMap::default()),
            dependent_count: AtomicUsize::new(0),
            events: Arc::new(EventEmitterInner::new("ctx[Context.services]")),
            test_overrides: Some(TestOverrides::default()),
        }
    }

    pub(crate) fn get_impl(
        &self,
        ctx: &Context,
        name: &str,
        strict: bool,
    ) -> Option<Arc<ServiceImpl>> {
        let key = ctx.realm_of(name)?;
        if let Some(overrides) = &self.test_overrides
            && let Some(impl_) = overrides.get_by_realm(key)
        {
            if strict && !impl_.ctx.fiber().is_ready() {
                return None;
            }
            return Some(impl_);
        }
        let impl_ = {
            let store = read(&self.store);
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
        if let Some(overrides) = &self.test_overrides
            && let Some(impl_) = overrides.get_by_typed::<S>(key)
        {
            if strict && !impl_.ctx.fiber().is_ready() {
                return None;
            }
            return Some(impl_);
        }
        let impl_ = {
            let typed = read(&self.typed_store);
            typed.get(&(TypeId::of::<S>(), key)).cloned()
        }
        .or_else(|| {
            let store = read(&self.store);
            store.get(&key).cloned()
        })?;
        if strict && !impl_.ctx.fiber().is_ready() {
            return None;
        }
        Some(impl_)
    }

    /// Direct typed service lookup path used by both `Context::service` and `ServiceRegistry::service`
    /// without intermediate `ServiceRegistry` cloning or redundant `Context` normalization.
    #[inline]
    pub(crate) fn resolve_service_typed<S: Service>(
        &self,
        ctx: &Context,
    ) -> Result<Scoped<S>, AccessError> {
        let shadow_opt = ctx.inner.shadow.as_ref();
        let def_fiber = match shadow_opt {
            Some(shadow) => &shadow.fiber,
            None => &ctx.inner.fiber,
        };

        if def_fiber.is_root() {
            let impl_ = self
                .get_impl_typed::<S>(ctx, false)
                .ok_or_else(|| AccessError::not_provided(S::NAME))?;
            let typed = impl_
                .value()
                .downcast::<S>()
                .map_err(|_| AccessError::type_mismatch(S::NAME, std::any::type_name::<S>()))?;
            let (use_site, def_site) = if shadow_opt.is_none() {
                (ctx.clone(), ctx.clone())
            } else {
                (ctx.use_site(), ctx.def_site())
            };
            return Ok(Scoped::new_normalized(
                typed,
                impl_.ctx.clone(),
                use_site,
                def_site,
            ));
        }

        let base_scope = def_fiber.base_scope();
        let (same_isolate, def_ctx_owned) = match shadow_opt {
            None => {
                let same = Arc::ptr_eq(&ctx.inner.isolate_named, base_scope.isolate_named())
                    || ctx.isolate_version(S::NAME) == base_scope.isolate_version(S::NAME);
                (same, None)
            }
            Some(_) => {
                let def_ctx = ctx.def_site();
                let same = Arc::ptr_eq(&def_ctx.inner.isolate_named, base_scope.isolate_named())
                    || def_ctx.isolate_version(S::NAME) == base_scope.isolate_version(S::NAME);
                (same, Some(def_ctx))
            }
        };
        let def_ref = def_ctx_owned.as_ref().unwrap_or(ctx);

        let hit = if same_isolate {
            def_fiber.lookup_admission_typed_value::<S>(def_ref)
        } else {
            let key = def_ref.realm_of_typed::<S>();
            def_fiber.find_provision(S::NAME, key).map(|provision| {
                let value = provision.value();
                TypedAdmissionHit {
                    realm: key,
                    impl_: Some(provision),
                    value: Some(value),
                    optional_absent: false,
                }
            })
        };

        let hit = hit.ok_or_else(|| AccessError::not_injected(S::NAME))?;
        let mut impl_ = match hit.impl_ {
            Some(impl_) => impl_,
            None if hit.optional_absent => return Err(AccessError::not_provided(S::NAME)),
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
        Ok(Scoped::new_normalized(
            typed,
            impl_.ctx.clone(),
            use_site,
            def_site,
        ))
    }

    /// Direct typed optional service lookup path used by both `Context::optional_service`
    /// and `ServiceRegistry::optional_service`.
    #[inline]
    pub(crate) fn resolve_optional_service_typed<S: Service>(
        &self,
        ctx: &Context,
    ) -> Result<Option<Scoped<S>>, AccessError> {
        let shadow_opt = ctx.inner.shadow.as_ref();
        let def_fiber = match shadow_opt {
            Some(shadow) => &shadow.fiber,
            None => &ctx.inner.fiber,
        };

        if def_fiber.is_root() {
            let Some(impl_) = self.get_impl_typed::<S>(ctx, false) else {
                return Ok(None);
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
        let (same_isolate, def_ctx_owned) = match shadow_opt {
            None => {
                let same = Arc::ptr_eq(&ctx.inner.isolate_named, base_scope.isolate_named())
                    || ctx.isolate_version(S::NAME) == base_scope.isolate_version(S::NAME);
                (same, None)
            }
            Some(_) => {
                let def_ctx = ctx.def_site();
                let same = Arc::ptr_eq(&def_ctx.inner.isolate_named, base_scope.isolate_named())
                    || def_ctx.isolate_version(S::NAME) == base_scope.isolate_version(S::NAME);
                (same, Some(def_ctx))
            }
        };
        let def_ref = def_ctx_owned.as_ref().unwrap_or(ctx);

        let hit = if same_isolate {
            def_fiber.lookup_admission_typed_value::<S>(def_ref)
        } else {
            let key = def_ref.realm_of_typed::<S>();
            def_fiber.find_provision(S::NAME, key).map(|provision| {
                let value = provision.value();
                TypedAdmissionHit {
                    realm: key,
                    impl_: Some(provision),
                    value: Some(value),
                    optional_absent: false,
                }
            })
        };

        let hit = hit.ok_or_else(|| AccessError::not_injected(S::NAME))?;
        let mut impl_ = match hit.impl_ {
            Some(impl_) => impl_,
            None if hit.optional_absent => return Ok(None),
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

    /// Direct typed `get` lookup without intermediate `ServiceRegistry` cloning or redundant normalization.
    #[inline]
    pub(crate) fn get_typed<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
        let impl_ = self.get_impl_typed::<S>(ctx, false)?;
        let shadow_opt = ctx.inner.shadow.as_ref();
        if !impl_.ctx.fiber().is_ready() {
            let def_site = ctx.def_site();
            let located = locate(&def_site, S::NAME)?;
            if located.impl_.as_ref().map(|i| i.id) != Some(impl_.id) {
                return None;
            }
            let typed = impl_.value().downcast::<S>().ok()?;
            return Some(Scoped::new_normalized(
                typed,
                impl_.ctx.clone(),
                ctx.use_site(),
                def_site,
            ));
        }
        let typed = impl_.value().downcast::<S>().ok()?;
        let (use_site, def_site) = if shadow_opt.is_none() {
            (ctx.clone(), ctx.clone())
        } else {
            (ctx.use_site(), ctx.def_site())
        };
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
                    dependents: Mutex::new(FastHashMap::default()),
                    contenders: Mutex::new(FastHashMap::default()),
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
                    inner.notify_for_context(&owner_ctx, &[name.as_str()]);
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
                        inner_dispose.notify_for_context(&isolated, &[impl_dispose.name.as_str()]);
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
            let mut fibers: Vec<Fiber> = Vec::new();
            {
                let deps = lock(&self.dependents);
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
        }

        if !self.events.has_any_hooks() {
            return;
        }

        for &name in names {
            let present = self.get_impl(ctx, name, false).is_some();
            let payload = ServiceChangePayload {
                name: name.to_owned(),
                realm: ctx.realm_of(name),
                present,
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
        let map = deps.entry(name.to_owned()).or_default();
        if let std::collections::hash_map::Entry::Vacant(slot) = map.entry(fiber.id()) {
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

        let located =
            locate_entry(&def_site, name).ok_or_else(|| AccessError::not_injected(name))?;
        let mut impl_ = match located.impl_ {
            Some(impl_) => impl_,
            None if located.optional_absent => return Err(AccessError::not_provided(name)),
            None => return Err(AccessError::inactive_context(name)),
        };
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

    /// Resolves optionally declared typed service `S` enforcing `inject` permissions.
    #[inline]
    pub fn optional_service<S: Service>(&self) -> Result<Option<Scoped<S>>, AccessError> {
        self.inner.resolve_optional_service_typed::<S>(&self.ctx)
    }

    /// Resolves optionally declared service `name` enforcing `inject` permissions and downcasting to `T`.
    pub fn optional_service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Option<Scoped<T>>, AccessError> {
        let def_site = self.ctx.def_site();
        let use_site = self.ctx.use_site();

        if def_site.fiber().is_root() {
            let Some(impl_) = self.inner.get_impl(&self.ctx, name, false) else {
                return Ok(None);
            };
            let typed = impl_
                .value()
                .downcast::<T>()
                .map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
            return Ok(Some(Scoped::new(
                typed,
                impl_.ctx.clone(),
                use_site,
                def_site,
            )));
        }

        let located =
            locate_entry(&def_site, name).ok_or_else(|| AccessError::not_injected(name))?;
        let mut impl_ = match located.impl_ {
            Some(impl_) => impl_,
            None if located.optional_absent => return Ok(None),
            None => return Err(AccessError::inactive_context(name)),
        };
        if let Some(overrides) = &self.inner.test_overrides
            && let Some(overridden) = overrides.get_by_realm(impl_.isolate)
        {
            impl_ = overridden;
        }
        let typed = impl_
            .value()
            .downcast::<T>()
            .map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
        Ok(Some(Scoped::new(
            typed,
            impl_.ctx.clone(),
            use_site,
            def_site,
        )))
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
    #[inline]
    pub fn get<S: Service>(&self) -> Option<Scoped<S>> {
        self.inner.get_typed::<S>(&self.ctx)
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
                dependents: Mutex::new(FastHashMap::default()),
                contenders: Mutex::new(FastHashMap::default()),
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
    #[cfg(any(test, feature = "testing"))]
    #[track_caller]
    pub(crate) fn set_test_override_typed<S: Service>(&self, service: Arc<S>) {
        let svc_for_check = Arc::clone(&service);
        let check: CheckFn = Arc::new(move |dep_ctx: &Context| svc_for_check.check(dep_ctx));
        let owner_ctx = self.ctx.use_site();
        let key = owner_ctx.realm_of_or_init_typed::<S>();
        self.set_test_override_internal(S::NAME.to_owned(), service, Some(check), key);
    }

    /// Registers or replaces a test-scoped named service override in O(1) time.
    #[cfg(any(test, feature = "testing"))]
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
            dependents: Mutex::new(FastHashMap::default()),
            contenders: Mutex::new(FastHashMap::default()),
            release_waiters: Mutex::new(Vec::new()),
        });
        overrides.set_override(key, type_id, impl_);
        if !was_present {
            self.notify(&[name.as_str()]);
        }
    }

    /// Removes a test-scoped typed service override, returning whether one was present.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn clear_test_override_typed<S: Service>(&self) -> bool {
        let Some(key) = self.ctx.realm_of_typed::<S>() else {
            return false;
        };
        self.clear_test_override_by_key(S::NAME, key)
    }

    /// Removes a test-scoped named service override, returning whether one was present.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn clear_test_override_named(&self, name: &str) -> bool {
        let Some(key) = self.ctx.realm_of(name) else {
            return false;
        };
        self.clear_test_override_by_key(name, key)
    }

    #[cfg(any(test, feature = "testing"))]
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
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn clear_all_test_overrides(&self) {
        if let Some(overrides) = &self.inner.test_overrides {
            overrides.clear();
        }
    }

    /// Registers a typed [`Service`] implementation (automatically using [`Service::check`]).
    #[track_caller]
    pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
        self.inner.provide_typed::<S>(&self.ctx, service)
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
        let owner_ctx = self.ctx.use_site();
        self.inner
            .provide_internal(owner_ctx, name.into(), value, check, None)
    }

    /// Declares a namespace accessor (such as `"std"` or `"tools"`), removed when the fiber unloads.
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

    /// Re-evaluates all fibers depending on `names` within isolation realms matching this context.
    pub fn notify(&self, names: &[&str]) {
        self.inner.notify_for_context(&self.ctx, names);
    }

    /// Re-evaluates fibers depending on `names` whose context matches `filter`.
    pub fn notify_with_filter<F>(&self, names: &[&str], filter: F)
    where
        F: Fn(&Context, &str) -> bool,
    {
        self.inner
            .notify_with_filter_for_context(&self.ctx, names, filter);
    }

    #[doc(hidden)]
    pub fn get_impl_for_test(&self, name: &str, own_only: bool) -> Option<Arc<ServiceImpl>> {
        self.inner.get_impl(&self.ctx, name, own_only)
    }
}

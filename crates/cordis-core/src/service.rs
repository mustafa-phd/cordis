//! Typed service trait, explicit `Scoped<T>` handles, admission, and `ServiceRegistry`.

use crate::context::{Context, RealmId};
use crate::error::{AccessError, CoreError};
use crate::events::{EventEmitter, EventKey, EventOptions, SyncMode};
use crate::fiber::{Disposable, EffectOutput, Fiber, push_waker_dedup};
use crate::lock::{lock, read, write};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::future::Future;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll, Waker};

static NEXT_IMPL_ID: AtomicU64 = AtomicU64::new(1);

pub type CheckFn = Arc<dyn Fn(&Context) -> bool + Send + Sync>;

pub trait Service: Any + Send + Sync + 'static {
    const NAME: &'static str;
    type Metadata: Clone + Default + Send + Sync + 'static;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        values.last().cloned().unwrap_or_default()
    }
    fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata {
        self.resolve_intercept_with_caller(ctx, None)
    }
    fn resolve_intercept_with_caller(
        &self,
        use_site: &Context,
        caller: Option<&Context>,
    ) -> Self::Metadata {
        let leading = locate(caller.unwrap_or(use_site), Self::NAME).and_then(|l| {
            let f = l.fiber?;
            if f.has_provision_in_realm(Self::NAME, l.def_site.realm_of(Self::NAME)) {
                return None;
            }
            f.inject_metadata::<Self::Metadata>(Self::NAME)
        });
        self.merge_intercept(
            &use_site.collect_intercepts_with_leading::<Self::Metadata>(Self::NAME, leading),
        )
    }
    fn filter(&self, service_ctx: &Context, target: &Context) -> bool {
        service_ctx.realm_of(Self::NAME) == target.realm_of(Self::NAME)
    }
    fn check(&self, _dependent_ctx: &Context) -> bool {
        true
    }
}

pub trait CallableService: Service {
    type Input;
    type Output;
    fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output;
}

pub struct Scoped<T: ?Sized> {
    service: Arc<T>,
    def_site: Context,
    use_site: Context,
    caller: Context,
}

impl<T: ?Sized> Clone for Scoped<T> {
    fn clone(&self) -> Self {
        self.extend(Arc::clone(&self.service))
    }
}
impl<T: ?Sized> Scoped<T> {
    methods! {
        pub fn new(service: Arc<T>, def_site: Context, use_site: Context, caller: Context) -> Self => Self { service, def_site: def_site.def_site(), use_site: use_site.use_site(), caller: caller.def_site() };
        pub fn inner(&self) -> &Arc<T> => &self.service;
        pub fn into_inner(self) -> Arc<T> => self.service;
        pub fn def_site(&self) -> &Context => &self.def_site;
        pub fn use_site(&self) -> &Context => &self.use_site;
        pub fn caller(&self) -> &Context => &self.caller;
        pub fn shadow_ctx(&self) -> Context => self.use_site.with_shadow(&self.def_site);
        pub fn extend[U: ?Sized](&self, derived: Arc<U>) -> Scoped<U> => Scoped { service: derived, def_site: self.def_site.clone(), use_site: self.use_site.clone(), caller: self.caller.clone() };
    }
}
impl<T: Service> Scoped<T> {
    methods! { pub fn resolve_intercept(&self) -> T::Metadata => self.service.resolve_intercept_with_caller(&self.use_site, Some(&self.caller)); }
}
impl<T: CallableService> Scoped<T> {
    methods! { pub fn call(&self, input: T::Input) -> T::Output => self.service.invoke(self, input); }
}
impl<T: ?Sized> Deref for Scoped<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.service
    }
}
impl<T: ?Sized> std::fmt::Debug for Scoped<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scoped")
            .field("service", &std::any::type_name::<T>())
            .field("def_site", &self.def_site)
            .field("use_site", &self.use_site)
            .field("caller", &self.caller)
            .finish()
    }
}

pub struct ServiceEvent;
impl EventKey for ServiceEvent {
    const NAME: &'static str = "service";
    type Mode = SyncMode;
    type Payload = ServiceChangePayload;
    type Output = ();
}

#[derive(Debug, Clone)]
pub struct ServiceChangePayload {
    pub name: String,
    pub realm: RealmId,
}

pub struct ServiceImpl {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) type_id: TypeId,
    pub(crate) ctx: Context,
    pub(crate) isolate: RealmId,
    pub(crate) check: Option<CheckFn>,
    value: RwLock<Arc<dyn Any + Send + Sync>>,
    dependents: Mutex<HashMap<u64, Fiber>>,
    release_waiters: Mutex<Vec<Waker>>,
}

impl ServiceImpl {
    fn new(
        name: String,
        type_id: TypeId,
        value: Arc<dyn Any + Send + Sync>,
        ctx: Context,
        isolate: RealmId,
        check: Option<CheckFn>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
            name,
            type_id,
            ctx,
            isolate,
            check,
            value: RwLock::new(value),
            dependents: Mutex::new(HashMap::new()),
            release_waiters: Mutex::new(Vec::new()),
        })
    }
    methods! {
        pub(crate) fn value(&self) -> Arc<dyn Any + Send + Sync> => Arc::clone(&read(&self.value));
        pub(crate) fn set_value(&self, val: Arc<dyn Any + Send + Sync>) => *write(&self.value) = val;
        pub(crate) fn owner_fiber_id(&self) -> u64 => self.ctx.fiber().id();
        pub(crate) fn add_dependent(&self, fiber: Fiber) => { lock(&self.dependents).entry(fiber.id()).or_insert(fiber); };
        pub(crate) fn has_dependents(&self) -> bool => !lock(&self.dependents).is_empty();
        pub(crate) fn dependents_snapshot(&self) -> Vec<Fiber> => lock(&self.dependents).values().cloned().collect();
        pub(crate) fn wait_until_released(self: &Arc<Self>) -> WaitReleased => WaitReleased { impl_: Arc::clone(self) };
    }
    pub(crate) fn remove_dependent(&self, fiber_id: u64) -> bool {
        let (removed, empty) = {
            let mut deps = lock(&self.dependents);
            (deps.remove(&fiber_id).is_some(), deps.is_empty())
        };
        if removed && empty {
            for w in std::mem::take(&mut *lock(&self.release_waiters)) {
                w.wake();
            }
        }
        removed
    }
}

pub(crate) struct WaitReleased {
    impl_: Arc<ServiceImpl>,
}
impl Future for WaitReleased {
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

#[derive(Clone, Debug)]
pub struct Located {
    pub fiber: Option<Fiber>,
    pub def_site: Context,
    pub use_site: Context,
    pub caller: Context,
    pub optional: bool,
}

fn check_admission_on(ctx: &Context, name: &str) -> Option<(Option<Fiber>, bool)> {
    let fiber = ctx.fiber();
    if fiber.is_root() {
        return Some((None, false));
    }
    let realm = ctx.realm_of(name);
    if fiber.has_provision_in_realm(name, realm) {
        return Some((Some(fiber.clone()), false));
    }
    if ctx.isolate_version(name) == fiber.ctx().isolate_version(name) {
        let inject = fiber.inject();
        for key in std::iter::once(name).chain(name.split_once('.').map(|(p, _)| p)) {
            if inject.is_required(key) {
                return Some((Some(fiber.clone()), false));
            }
            if inject.is_optional(key) {
                return Some((Some(fiber.clone()), true));
            }
        }
    }
    None
}

pub fn locate(ctx: &Context, name: &str) -> Option<Located> {
    let (use_site, def_site) = (ctx.use_site(), ctx.def_site());
    let caller = def_site.clone();
    let iso_ver = def_site.isolate_version(name);
    let mk = |fiber, ds, optional| Located {
        fiber,
        def_site: ds,
        use_site: use_site.clone(),
        caller: caller.clone(),
        optional,
    };
    if let Some((f, opt)) = check_admission_on(&def_site, name) {
        return Some(mk(f, def_site, opt));
    }
    if iso_ver != def_site.fiber().ctx().isolate_version(name) {
        return None;
    }
    let mut cur = def_site.fiber().parent();
    while let Some(p) = cur {
        let p_def = p.def_site();
        if p_def.isolate_version(name) != iso_ver {
            break;
        }
        if p_def.fiber().is_root() {
            if p_def
                .fiber()
                .has_provision_in_realm(name, p_def.realm_of(name))
            {
                return Some(mk(Some(p_def.fiber().clone()), p_def, false));
            }
            break;
        }
        if let Some((f, opt)) = check_admission_on(&p_def, name) {
            return Some(mk(f, p_def, opt));
        }
        cur = p_def.fiber().parent();
    }
    None
}

pub(crate) struct ServiceRegistryInner {
    by_realm: RwLock<HashMap<(String, RealmId), Arc<ServiceImpl>>>,
    by_typed: RwLock<HashMap<(TypeId, RealmId), Arc<ServiceImpl>>>,
    contenders: Mutex<HashMap<(String, RealmId), Vec<Fiber>>>,
}

impl ServiceRegistryInner {
    methods! {
        pub(crate) fn new() -> Self => Self { by_realm: RwLock::new(HashMap::new()), by_typed: RwLock::new(HashMap::new()), contenders: Mutex::new(HashMap::new()) };
        pub(crate) fn registered_snapshot(&self) -> Vec<(String, RealmId)> => read(&self.by_realm).keys().cloned().collect();
        pub(crate) fn lookup_in_realm(&self, name: &str, realm: RealmId) -> Option<Arc<ServiceImpl>> => read(&self.by_realm).get(&(name.to_owned(), realm)).cloned();
        fn lookup_typed[S: Service](&self, realm: RealmId) -> Option<Arc<ServiceImpl>> => read(&self.by_typed).get(&(TypeId::of::<S>(), realm)).cloned().or_else(|| self.lookup_in_realm(S::NAME, realm));
        pub(crate) fn resolve_impl(&self, ctx: &Context, name: &str) -> Option<Arc<ServiceImpl>> => self.lookup_in_realm(name, ctx.realm_of(name)?).filter(|i| i.check.as_ref().is_none_or(|c| c(ctx)));
        pub(crate) fn resolve_typed_impl[S: Service](&self, ctx: &Context) -> Option<Arc<ServiceImpl>> => self.lookup_typed::<S>(ctx.realm_of(S::NAME)?).filter(|i| i.check.as_ref().is_none_or(|c| c(ctx)));
        pub(crate) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId) => { ctx.root().components().on_service_changed(name, realm); let _ = ctx.events().emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm }); };
    }
    pub(crate) fn unregister_impl(&self, imp: &Arc<ServiceImpl>) -> bool {
        let key = (imp.name.clone(), imp.isolate);
        let removed = {
            let mut by_realm = write(&self.by_realm);
            if by_realm.get(&key).is_some_and(|e| e.id == imp.id) {
                by_realm.remove(&key);
                let mut by_typed = write(&self.by_typed);
                if by_typed
                    .get(&(imp.type_id, imp.isolate))
                    .is_some_and(|e| e.id == imp.id)
                {
                    by_typed.remove(&(imp.type_id, imp.isolate));
                }
                true
            } else {
                false
            }
        };
        imp.ctx
            .fiber()
            .remove_provision(imp.id, &imp.name, imp.isolate);
        if removed {
            self.notify_service_change(&imp.ctx, &imp.name, imp.isolate);
            for dep in imp.dependents_snapshot() {
                dep.trigger_reevaluate();
            }
        }
        removed
    }
    pub(crate) fn wake_contenders_if_vacant(&self, name: &str, realm: RealmId) {
        if read(&self.by_realm).contains_key(&(name.to_owned(), realm)) {
            return;
        }
        let Some(list) = lock(&self.contenders).remove(&(name.to_owned(), realm)) else {
            return;
        };
        for f in list {
            if f.state() == crate::fiber::FiberState::Failed {
                let _ = f.restart();
            }
        }
    }
}

#[derive(Clone)]
pub struct ServiceRegistry {
    ctx: Context,
    inner: Arc<ServiceRegistryInner>,
}

impl ServiceRegistry {
    methods! {
        pub(crate) fn new(ctx: Context, inner: Arc<ServiceRegistryInner>) -> Self => Self { ctx, inner };
        pub fn events(&self) -> EventEmitter => self.ctx.events();
        pub fn on_service[F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static](&self, listener: F) -> Result<Disposable, CoreError> => self.ctx.events().on::<ServiceEvent, _>(listener, EventOptions::default());
        pub fn service[S: Service](&self) -> Result<Scoped<S>, AccessError> => { let l = locate(&self.ctx, S::NAME).ok_or_else(|| AccessError::not_injected(S::NAME))?; self.finish_service::<S>(S::NAME, self.inner.resolve_typed_impl::<S>(&l.def_site), l) };
        pub fn service_named[T: Any + Send + Sync + 'static](&self, name: &str) -> Result<Scoped<T>, AccessError> => { let l = locate(&self.ctx, name).ok_or_else(|| AccessError::not_injected(name))?; self.finish_service::<T>(name, self.inner.resolve_impl(&l.def_site, name), l) };
        pub fn optional_service[S: Service](&self) -> Result<Option<Scoped<S>>, AccessError> => { let l = locate(&self.ctx, S::NAME).ok_or_else(|| AccessError::not_injected(S::NAME))?; self.inner.resolve_typed_impl::<S>(&l.def_site).map(|i| Self::wrap_scoped(S::NAME, i, l.use_site, l.caller)).transpose() };
        pub fn get[S: Service](&self) -> Option<Scoped<S>> => Self::wrap_scoped(S::NAME, self.inner.resolve_typed_impl::<S>(&self.ctx.def_site())?, self.ctx.use_site(), self.ctx.def_site()).ok();
        pub fn get_named[T: Any + Send + Sync + 'static](&self, name: &str) -> Option<Scoped<T>> => Self::wrap_scoped(name, self.inner.resolve_impl(&self.ctx.def_site(), name)?, self.ctx.use_site(), self.ctx.def_site()).ok();
        pub fn set[S: Service](&self, value: Arc<S>) -> Result<(), AccessError> => self.set_named(S::NAME, value);
        pub fn provide[S: Service](&self, service: Arc<S>) -> Result<Disposable, CoreError> => { let s = Arc::clone(&service); self.provide_inner(S::NAME.to_owned(), TypeId::of::<S>(), service, Some(Arc::new(move |c| s.check(c)))) };
        pub fn provide_named[T: Any + Send + Sync + 'static](&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> => self.provide_inner(name.into(), TypeId::of::<T>(), value, None);
        pub fn notify(&self, names: &[&str]) => for &n in names { if let Some(r) = self.ctx.realm_of(n) { self.inner.notify_service_change(&self.ctx, n, r); } };
        fn wrap_scoped[T: Any + Send + Sync + 'static](name: &str, imp: Arc<ServiceImpl>, use_site: Context, caller: Context) -> Result<Scoped<T>, AccessError> => Ok(Scoped::new(imp.value().downcast::<T>().map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?, imp.ctx.clone(), use_site, caller));
        fn finish_service[T: Any + Send + Sync + 'static](&self, name: &str, imp: Option<Arc<ServiceImpl>>, l: Located) -> Result<Scoped<T>, AccessError> => { if let Some(f) = &l.fiber && !l.optional && !f.is_running() && f.state() != crate::fiber::FiberState::Unloading { return Err(AccessError::inactive_context(name)); } let resolved = imp.or_else(|| l.fiber.as_ref().and_then(|f| f.bound_dependency(name, l.def_site.realm_of(name)))); Self::wrap_scoped(name, resolved.ok_or_else(|| AccessError::not_provided(name))?, l.use_site, l.caller) };
    }

    pub fn set_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
        value: Arc<T>,
    ) -> Result<(), AccessError> {
        let owner = self.ctx.use_site();
        let realm = owner
            .realm_of(name)
            .ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
        let imp = self
            .inner
            .lookup_in_realm(name, realm)
            .ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
        if imp.owner_fiber_id() != owner.fiber().id() {
            return Err(AccessError::cannot_set_in_multiple_fibers(name));
        }
        imp.set_value(value);
        self.inner.notify_service_change(&owner, name, realm);
        Ok(())
    }

    fn provide_inner(
        &self,
        name: String,
        type_id: TypeId,
        value: Arc<dyn Any + Send + Sync>,
        check: Option<CheckFn>,
    ) -> Result<Disposable, CoreError> {
        let owner = self.ctx.use_site();
        let realm = owner.realm_of_or_init(&name);
        if !owner.fiber().is_root() {
            owner.root().components().validate_provide(&owner, &name)?;
        }
        let imp = ServiceImpl::new(name.clone(), type_id, value, owner.clone(), realm, check);
        let (inner, owner_e, label) = (
            Arc::clone(&self.inner),
            owner.clone(),
            format!("provide({name})"),
        );
        owner.fiber().effect_in_context(
            &owner,
            move || {
                {
                    let mut by_realm = write(&inner.by_realm);
                    if let Some(ex) = by_realm.get(&(name.clone(), realm)) {
                        if ex.owner_fiber_id() != owner_e.fiber().id() && !owner_e.fiber().is_root()
                        {
                            let mut c = lock(&inner.contenders);
                            let entry = c.entry((name.clone(), realm)).or_default();
                            if !entry.iter().any(|f| f.id() == owner_e.fiber().id()) {
                                entry.push(owner_e.fiber().clone());
                            }
                        }
                        return Err(
                            AccessError::already_registered(&name, &ex.ctx.fiber().name()).into(),
                        );
                    }
                    by_realm.insert((name.clone(), realm), Arc::clone(&imp));
                    write(&inner.by_typed).insert((type_id, realm), Arc::clone(&imp));
                }
                owner_e.fiber().add_provision(Arc::clone(&imp));
                inner.notify_service_change(&owner_e, &name, realm);
                let (inner_d, imp_d) = (Arc::clone(&inner), Arc::clone(&imp));
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        let removed = inner_d.unregister_impl(&imp_d);
                        if removed && imp_d.has_dependents() {
                            imp_d.wait_until_released().await;
                        }
                        inner_d.wake_contenders_if_vacant(&imp_d.name, imp_d.isolate);
                        Ok(())
                    })
                }))
            },
            Some(&label),
        )
    }
}

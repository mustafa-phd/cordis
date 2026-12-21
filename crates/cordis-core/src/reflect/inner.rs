use super::types::{PropertyKind, ServiceImpl, TestOverrides, TypedAdmissionHit};
use crate::context::{Context, RealmId};
use crate::error::AccessError;
use crate::events::EventEmitterInner;
use crate::fiber::Fiber;
use crate::lock::{lock, read};
use crate::scoped::Scoped;
use crate::service::Service;
use std::any::TypeId;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

pub(crate) struct ServiceRegistryInner {
    pub(crate) store: RwLock<HashMap<RealmId, Arc<ServiceImpl>>>,
    pub(crate) typed_store: RwLock<HashMap<(TypeId, RealmId), Arc<ServiceImpl>>>,
    pub(crate) props: RwLock<HashMap<String, PropertyKind>>,
    pub(crate) dependents: Mutex<HashMap<String, HashMap<u64, Fiber>>>,
    pub(crate) events: Arc<EventEmitterInner>,
    pub(crate) test_overrides: Option<TestOverrides>,
}

impl ServiceRegistryInner {
    pub(crate) fn new() -> Self {
        Self {
            store: RwLock::new(HashMap::new()),
            typed_store: RwLock::new(HashMap::new()),
            props: RwLock::new(HashMap::new()),
            dependents: Mutex::new(HashMap::new()),
            events: Arc::new(EventEmitterInner::new("ctx[Context.services]")),
            test_overrides: None,
        }
    }

    pub(crate) fn new_for_testing() -> Self {
        Self {
            store: RwLock::new(HashMap::new()),
            typed_store: RwLock::new(HashMap::new()),
            props: RwLock::new(HashMap::new()),
            dependents: Mutex::new(HashMap::new()),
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
                }
            })
        };

        let hit = hit.ok_or_else(|| AccessError::not_injected(S::NAME))?;
        let mut impl_ = hit
            .impl_
            .ok_or_else(|| AccessError::inactive_context(S::NAME))?;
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

    pub(crate) fn track(&self, fiber: &Fiber, name: &str) {
        let mut deps = lock(&self.dependents);
        deps.entry(name.to_owned())
            .or_default()
            .entry(fiber.id())
            .or_insert_with(|| fiber.clone());
    }

    pub(crate) fn untrack(&self, fiber_id: u64, name: &str) {
        let mut deps = lock(&self.dependents);
        if let Some(map) = deps.get_mut(name) {
            map.remove(&fiber_id);
            if map.is_empty() {
                deps.remove(name);
            }
        }
    }
}

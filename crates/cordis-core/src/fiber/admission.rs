use crate::component::Inject;
use crate::context::{Context, RealmId};
use crate::lock::{read, write};
use crate::reflect::{
    AdmissionEntry, Located, NamedCacheEntry, ServiceImpl, TypedAdmissionHit, TypedCacheEntry,
};
use crate::service::Service;
use std::any::TypeId;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::state::{Fiber, FiberState};

impl Fiber {
    // ---- Lazy Epoch-Validated Admission Overlay & Provision / Dependency Helpers ----

    /// Resolves `name` by walking up per-fiber `LocalAdmission` overlays, stopping at the
    /// first matching own provision, own `committed`/`inject` entry, or isolation boundary.
    fn resolve_admission_named(&self, name: &str) -> Option<AdmissionEntry> {
        let mut cursor = self.clone();
        loop {
            let boundary_realm = {
                let local = read(&cursor.inner.local_admission);
                if let Some(entry) = local.own_provisions.get(name) {
                    return Some(entry.clone());
                }
                if let Some(entry) = local.own_inject.get(name) {
                    return Some(entry.clone());
                }
                local.isolated_from_parent.get(name).copied()
            };

            let parent_ctx = cursor.parent()?;
            let parent_fiber = parent_ctx.fiber();
            if let Some(realm) = boundary_realm {
                return parent_fiber
                    .find_provision(name, Some(realm))
                    .map(|prov| AdmissionEntry {
                        fiber: None,
                        impl_: Some(prov),
                    });
            }
            cursor = parent_fiber.clone();
        }
    }

    #[inline]
    pub(crate) fn lookup_admission_named(&self, name: &str) -> Option<Located> {
        {
            let cache = read(&self.inner.admission_cache);
            if let Some(cached) = cache.named.get(name)
                && cached.counter.load(Ordering::Acquire) == cached.epoch
            {
                return cached.entry.as_ref().map(AdmissionEntry::to_located);
            }
        }

        let counter = self.inner.root.service_epoch_counter(name);
        let epoch_before = counter.load(Ordering::Acquire);
        let resolved = self.resolve_admission_named(name);
        let located = resolved.as_ref().map(AdmissionEntry::to_located);
        if counter.load(Ordering::Acquire) == epoch_before {
            let mut cache = write(&self.inner.admission_cache);
            if counter.load(Ordering::Acquire) == epoch_before {
                cache.named.insert(
                    name.to_owned(),
                    NamedCacheEntry {
                        counter,
                        epoch: epoch_before,
                        entry: resolved,
                    },
                );
            }
        }
        located
    }

    #[inline]
    pub(crate) fn lookup_admission_typed_value<S: Service>(
        &self,
        def_site: &Context,
    ) -> Option<TypedAdmissionHit> {
        let type_id = TypeId::of::<S>();
        let mut stale_value: Option<(Option<RealmId>, Arc<ServiceImpl>)> = None;
        {
            let cache = read(&self.inner.admission_cache);
            if let Some(cached) = cache.typed.get(&type_id)
                && cached.counter.load(Ordering::Acquire) == cached.epoch
            {
                let entry = cached.entry.as_ref()?;
                match &entry.impl_ {
                    None => {
                        return Some(TypedAdmissionHit {
                            realm: cached.realm,
                            impl_: None,
                            value: None,
                        });
                    }
                    Some(impl_) => {
                        if let Some((v_epoch, val)) = &cached.cached_value
                            && impl_.value_epoch() == *v_epoch
                        {
                            return Some(TypedAdmissionHit {
                                realm: cached.realm,
                                impl_: Some(Arc::clone(impl_)),
                                value: Some(Arc::clone(val)),
                            });
                        }
                        stale_value = Some((cached.realm, Arc::clone(impl_)));
                    }
                }
            }
        }

        if let Some((realm, impl_)) = stale_value {
            let (fresh_val, fresh_epoch) = impl_.value_with_epoch();
            {
                let mut cache = write(&self.inner.admission_cache);
                if let Some(cached) = cache.typed.get_mut(&type_id)
                    && let Some(entry) = &cached.entry
                    && entry.impl_.as_ref().is_some_and(|cur| cur.id == impl_.id)
                {
                    cached.cached_value = Some((fresh_epoch, Arc::clone(&fresh_val)));
                }
            }
            return Some(TypedAdmissionHit {
                realm,
                impl_: Some(impl_),
                value: Some(fresh_val),
            });
        }

        let counter = self.inner.root.service_epoch_counter(S::NAME);
        let epoch_before = counter.load(Ordering::Acquire);
        let realm = def_site.realm_of_typed::<S>();
        let resolved = self.resolve_admission_named(S::NAME);
        let cached_value = resolved
            .as_ref()
            .and_then(|e| e.impl_.as_ref())
            .map(|impl_| {
                let (val, v_epoch) = impl_.value_with_epoch();
                (v_epoch, val)
            });
        let hit = resolved.as_ref().map(|entry| TypedAdmissionHit {
            realm,
            impl_: entry.impl_.clone(),
            value: cached_value.as_ref().map(|(_, v)| Arc::clone(v)),
        });
        if counter.load(Ordering::Acquire) == epoch_before {
            let mut cache = write(&self.inner.admission_cache);
            if counter.load(Ordering::Acquire) == epoch_before {
                cache.typed.insert(
                    type_id,
                    TypedCacheEntry {
                        counter,
                        epoch: epoch_before,
                        realm,
                        entry: resolved,
                        cached_value,
                    },
                );
            }
        }
        hit
    }

    fn compute_isolated_from_parent(&self) -> HashMap<String, RealmId> {
        let Some(parent_ctx) = self.parent() else {
            return HashMap::new();
        };
        let base_scope = self.base_scope();
        let parent_base = parent_ctx.fiber().base_scope();
        if Arc::ptr_eq(base_scope.isolate_named(), parent_base.isolate_named()) {
            return HashMap::new();
        }
        let mut isolated = HashMap::new();
        for (name, f_entry) in base_scope.isolate_named().iter() {
            let p_ver = parent_base.isolate_named().get(name).map(|e| e.version);
            if p_ver != Some(f_entry.version) {
                isolated.insert(name.clone(), f_entry.realm);
            }
        }
        isolated
    }

    pub(super) fn rebuild_local_admission(&self) {
        let base_scope = self.base_scope();
        let isolated_from_parent = self.compute_isolated_from_parent();

        let (committed, inject_names, own_provisions_raw) = {
            let data = read(&self.inner.data);
            let committed = data.committed.clone();
            let inject_names = if committed.is_none() {
                data.inject.names()
            } else {
                Vec::new()
            };
            let own_provisions_raw: Vec<(String, RealmId, Arc<ServiceImpl>)> = data
                .provisions
                .iter()
                .flat_map(|(name, realm_map)| {
                    realm_map.iter().filter_map(move |(&realm, list)| {
                        list.last()
                            .map(|impl_| (name.clone(), realm, Arc::clone(impl_)))
                    })
                })
                .collect();
            (committed, inject_names, own_provisions_raw)
        };

        let mut own_inject = HashMap::new();
        if let Some(committed_map) = committed {
            own_inject.reserve(committed_map.len());
            for (name, impl_) in committed_map {
                own_inject.insert(
                    name,
                    AdmissionEntry {
                        fiber: Some(self.clone()),
                        impl_: Some(impl_),
                    },
                );
            }
        } else {
            own_inject.reserve(inject_names.len());
            for name in inject_names {
                own_inject.insert(
                    name,
                    AdmissionEntry {
                        fiber: Some(self.clone()),
                        impl_: None,
                    },
                );
            }
        }

        let mut own_provisions = HashMap::new();
        for (name, realm, impl_) in own_provisions_raw {
            if base_scope.realm_of(&self.inner.root, &name) == Some(realm) {
                own_provisions.insert(
                    name,
                    AdmissionEntry {
                        fiber: None,
                        impl_: Some(impl_),
                    },
                );
            }
        }

        let affected: std::collections::HashSet<String> = {
            let mut local = write(&self.inner.local_admission);
            let mut affected = std::collections::HashSet::new();
            affected.extend(local.own_provisions.keys().cloned());
            affected.extend(local.own_inject.keys().cloned());
            affected.extend(local.isolated_from_parent.keys().cloned());
            affected.extend(own_provisions.keys().cloned());
            affected.extend(own_inject.keys().cloned());
            affected.extend(isolated_from_parent.keys().cloned());
            local.own_provisions = own_provisions;
            local.own_inject = own_inject;
            local.isolated_from_parent = isolated_from_parent;
            affected
        };
        if !affected.is_empty() {
            self.inner
                .root
                .bump_service_epochs(affected.iter().map(String::as_str));
        }
    }

    pub(crate) fn add_provision(&self, impl_: Arc<ServiceImpl>) {
        let realm = impl_.isolate;
        let name = impl_.name.clone();
        {
            let mut data = write(&self.inner.data);
            data.provisions
                .entry(name.clone())
                .or_default()
                .entry(realm)
                .or_default()
                .push(Arc::clone(&impl_));
        }
        if self.base_scope().realm_of(&self.inner.root, &name) == Some(realm) {
            let mut local = write(&self.inner.local_admission);
            local.own_provisions.insert(
                name.clone(),
                AdmissionEntry {
                    fiber: None,
                    impl_: Some(impl_),
                },
            );
        }
        self.inner.root.bump_service_epoch(&name);
        self.inner
            .root
            .components
            .add_fiber_live_provision(self.id(), realm, name);
    }

    pub(crate) fn remove_provision(&self, impl_id: u64, name: &str, isolate: RealmId) {
        let remaining = {
            let mut data = write(&self.inner.data);
            let mut next_last = None;
            if let Some(realm_map) = data.provisions.get_mut(name) {
                if let Some(list) = realm_map.get_mut(&isolate) {
                    list.retain(|i| i.id != impl_id);
                    next_last = list.last().cloned();
                    if list.is_empty() {
                        realm_map.remove(&isolate);
                    }
                }
                if realm_map.is_empty() {
                    data.provisions.remove(name);
                }
            }
            next_last
        };
        if self.base_scope().realm_of(&self.inner.root, name) == Some(isolate) {
            let mut local = write(&self.inner.local_admission);
            if let Some(impl_) = remaining {
                local.own_provisions.insert(
                    name.to_owned(),
                    AdmissionEntry {
                        fiber: None,
                        impl_: Some(impl_),
                    },
                );
            } else {
                local.own_provisions.remove(name);
            }
        }
        self.inner.root.bump_service_epoch(name);
        self.inner
            .root
            .components
            .remove_fiber_live_provision(self.id(), isolate, name);
    }

    pub(crate) fn find_provision(
        &self,
        name: &str,
        key: Option<RealmId>,
    ) -> Option<Arc<ServiceImpl>> {
        let key = key?;
        let data = read(&self.inner.data);
        data.provisions.get(name)?.get(&key)?.last().cloned()
    }

    /// Collects all live `(service_name, RealmId)` provision pairs under a single read lock.
    pub(crate) fn live_provisions(&self) -> Vec<(String, RealmId)> {
        let data = read(&self.inner.data);
        let mut out = Vec::new();
        for (name, realm_map) in &data.provisions {
            for (&realm, list) in realm_map {
                if !list.is_empty() {
                    out.push((name.clone(), realm));
                }
            }
        }
        out
    }

    /// Snapshots all registered `(service_name, RealmId)` pairs from the root service store
    /// under a single read lock.
    pub(crate) fn registered_services_snapshot(&self) -> Vec<(String, RealmId)> {
        let mut out: Vec<(String, RealmId)> = {
            let store = read(&self.inner.root.services.store);
            store
                .values()
                .map(|impl_| (impl_.name.clone(), impl_.isolate))
                .collect()
        };
        if let Some(overrides) = &self.inner.root.services.test_overrides {
            out.extend(overrides.snapshot_keys());
        }
        out
    }

    /// Returns sorted missing required service names if this fiber is currently `Pending`.
    pub(crate) fn pending_missing(&self) -> Option<Vec<String>> {
        let data = read(&self.inner.data);
        if data.state != FiberState::Pending {
            return None;
        }
        let mut missing: Vec<String> = data
            .inject
            .names()
            .into_iter()
            .filter(|name| !data.staged.contains_key(name))
            .collect();
        missing.sort();
        Some(missing)
    }

    /// Collects any missing required dependencies for timeout diagnostics using
    /// `collect_pending_diagnostic`, falling back to unstaged `inject` entries
    /// if the fiber is mid-transition (`Loading` / `Unloading`).
    pub(crate) fn collect_timeout_missing(&self) -> Option<Vec<String>> {
        if let Some(diag) =
            crate::diagnostics::collect_pending_diagnostic(&self.inner.root.components, self)
            && !diag.missing.is_empty()
        {
            return Some(diag.missing);
        }
        let data = read(&self.inner.data);
        let mut missing: Vec<String> = data
            .inject
            .names()
            .into_iter()
            .filter(|name| !data.staged.contains_key(name))
            .collect();
        if missing.is_empty() {
            None
        } else {
            missing.sort();
            Some(missing)
        }
    }

    pub(super) fn has_provision_dependents(&self) -> bool {
        let provisions: Vec<Arc<ServiceImpl>> = {
            let data = read(&self.inner.data);
            data.provisions
                .values()
                .flat_map(|realm_map| realm_map.values())
                .flat_map(|v| v.iter().cloned())
                .collect()
        };
        provisions.iter().any(|p| p.has_dependents())
    }

    pub(crate) fn wake_release_waiters(&self) {
        let waiters = {
            let mut data = write(&self.inner.data);
            std::mem::take(&mut data.release_waiters)
        };
        for w in waiters {
            w.wake();
        }
    }

    pub(crate) fn notify<F>(&self, names: &[&str], filter: &F)
    where
        F: Fn(&Context, &str) -> bool,
    {
        let (disposed, inject, ctx) = {
            let data = read(&self.inner.data);
            (data.disposed, data.inject.clone(), data.ctx.clone())
        };
        if disposed {
            return;
        }
        let Some(ctx) = ctx else { return };
        let mut changed = false;
        for &name in names {
            if !inject.contains(name) || !filter(&ctx, name) {
                continue;
            }
            if self.stage(name) {
                changed = true;
            }
        }
        if changed {
            self.advance(None);
        }
    }

    pub(super) fn set_inject_internal(&self, inject: Inject) {
        let prev_names = {
            let mut data = write(&self.inner.data);
            let prev = data.inject.names();
            data.inject = inject.clone();
            data.staged.clear();
            prev
        };
        for name in &prev_names {
            if !inject.contains(name) {
                self.inner.root.services.untrack(self.id(), name);
            }
        }
        for name in inject.names() {
            if !prev_names.contains(&name) {
                self.inner.root.services.track(self, &name);
            }
            self.stage(&name);
        }
        if !self.is_root() {
            self.inner
                .root
                .components
                .update_fiber_injects(self, &inject);
        }
        self.rebuild_local_admission();
    }

    fn stage(&self, name: &str) -> bool {
        let resolved = self.resolve_impl(name);
        let mut data = write(&self.inner.data);
        let current_id = data.staged.get(name).map(|i| i.id);
        let new_id = resolved.as_ref().map(|i| i.id);
        if current_id == new_id {
            return false;
        }
        if let Some(impl_) = resolved {
            data.staged.insert(name.to_owned(), impl_);
        } else {
            data.staged.remove(name);
        }
        true
    }

    fn resolve_impl(&self, name: &str) -> Option<Arc<ServiceImpl>> {
        let ctx = self.ctx();
        let impl_ = self.inner.root.services.get_impl(&ctx, name, true)?;
        if let Some(check) = &impl_.check
            && !check(&ctx)
        {
            return None;
        }
        Some(impl_)
    }

    pub(super) fn try_commit(&self) -> bool {
        let (next_opt, prev_opt) = {
            let mut data = write(&self.inner.data);
            for name in data.inject.names() {
                let Some(impl_) = data.staged.get(&name) else {
                    return false;
                };
                if let Some(committed) = &data.committed
                    && committed.get(&name).map(|c| c.id) != Some(impl_.id)
                {
                    return false;
                }
            }
            let next = data.staged.clone();
            let prev = data.committed.replace(next.clone());
            (Some(next), prev)
        };
        self.apply_commit_diff(prev_opt, next_opt);
        self.rebuild_local_admission();
        true
    }

    pub(super) fn clear_commit(&self) {
        let prev = write(&self.inner.data).committed.take();
        self.apply_commit_diff(prev, None);
        self.rebuild_local_admission();
    }

    fn apply_commit_diff(
        &self,
        prev: Option<HashMap<String, Arc<ServiceImpl>>>,
        next: Option<HashMap<String, Arc<ServiceImpl>>>,
    ) {
        if let Some(prev_map) = &prev {
            for (name, impl_) in prev_map {
                let kept = next
                    .as_ref()
                    .and_then(|n| n.get(name))
                    .is_some_and(|n| n.id == impl_.id);
                if !kept {
                    impl_.remove_dependent(self.id());
                }
            }
        }
        // Only a new execution acquires implementations.
        if prev.is_some() {
            return;
        }
        if let Some(next_map) = &next {
            for impl_ in next_map.values() {
                if impl_.ctx.fiber().id() != self.id() {
                    impl_.add_dependent(self.clone());
                }
            }
        }
    }
}

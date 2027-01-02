use super::{
  disposable::{Disposable, EffectEntry, EffectOutput, InternalDisposer, SyncMode},
  state::{DisposableSlot, Fiber, FiberData, FiberState},
};
use crate::{
  context::Context,
  reflect::RealmId,
  service::{BindingChain, ScopeStore, ServiceBinding, ServiceRegistryInner},
  utils::{
    AbortSignal, CoreError, DropGuard, EffectLabel, Key, RealmMap,
    lock::{lock, read, write},
  },
};
use futures_util::future::BoxFuture;
use std::{
  future::Future,
  sync::{Arc, atomic::Ordering},
};

impl Fiber {
  #[inline]
  pub(crate) fn attach_scope_store(&self, store: Arc<ScopeStore>) -> Result<Disposable, CoreError> {
    self.ensure_derived_root_attached()?;
    let mut d = write(&self.inner.data);
    if !d.is_running() {
      return Err(CoreError::Disposed);
    }
    Ok(self.push_internal_disposable(&mut d, InternalDisposer::ScopeStore(store), Some(EffectLabel::Borrowed("scope"))))
  }
  fn attach_to_scope_store(&self, store: &Arc<ScopeStore>, disp: Disposable, owned: bool) -> Result<Disposable, CoreError> {
    store.attach_disposable(disp.clone(), owned).inspect_err(|_| self.cleanup_detached_entry(&disp.entry)).map(|()| disp)
  }
  fn check_scope_owned<'a>(&self, ctx: &'a Context) -> Result<Option<&'a Arc<ScopeStore>>, CoreError> {
    let Some(store) = ctx.inner.scoped_instances.as_ref() else { return Ok(None) };
    if store.is_disposed() {
      return Err(CoreError::Disposed);
    }
    Ok(ctx.inner.scope_owned_disposables.then_some(store))
  }
  #[cold]
  #[inline(never)]
  fn attach_running_disposable_scoped(&self, ctx: &Context, store: &Arc<ScopeStore>, disposer: InternalDisposer, label: EffectLabel, stale: bool) -> Result<Disposable, CoreError> {
    let owned = self.check_scope_owned(ctx)?.is_some();
    let disp = if owned {
      self.ensure_running_gen_locked(&read(&self.inner.data), ctx.generation(), stale)?;
      Disposable { entry: EffectEntry::mk(!disposer.is_sync(), Vec::new(), Some(disposer), Some(label), None, None) }
    } else {
      self.ensure_derived_root_attached()?;
      let mut d = write(&self.inner.data);
      self.ensure_running_gen_locked(&d, ctx.generation(), stale)?;
      self.push_internal_disposable(&mut d, disposer, Some(label))
    };
    self.attach_to_scope_store(store, disp, owned)
  }
  #[inline]
  pub(super) fn attach_running_disposable(&self, ctx: &Context, disposer: InternalDisposer, label: EffectLabel, stale: bool) -> Result<Disposable, CoreError> {
    if let Some(store) = ctx.inner.scoped_instances.as_ref() {
      return self.attach_running_disposable_scoped(ctx, store, disposer, label, stale);
    }
    self.ensure_derived_root_attached()?;
    let mut d = write(&self.inner.data);
    self.ensure_running_gen_locked(&d, ctx.generation(), stale)?;
    Ok(self.push_internal_disposable(&mut d, disposer, Some(label)))
  }
  pub(super) fn attach_disposable_locked(&self, d: &mut FiberData, gen_id: u64, entry: &Arc<EffectEntry>) -> bool {
    if d.is_running() && (self.inner.is_root || d.generation == gen_id) {
      lock(&entry.state).key = Some(d.disposables.push_back(DisposableSlot::Entry(Arc::clone(entry))));
      true
    } else {
      false
    }
  }
  #[inline]
  pub(super) fn push_internal_disposable(&self, d: &mut FiberData, disposer: InternalDisposer, label: Option<EffectLabel>) -> Disposable {
    let (ow, mut out, is_async) = (Some(Arc::downgrade(&self.inner)), None, !disposer.is_sync());
    d.disposables.push_back_with(|key| {
      let e = EffectEntry::mk(is_async, Vec::new(), Some(disposer), label, ow, Some(key));
      out = Some(Arc::clone(&e));
      DisposableSlot::Entry(e)
    });
    Disposable { entry: out.unwrap_or_else(|| EffectEntry::from_output(EffectOutput::None, None, None)) }
  }
  fn cleanup_detached_entry(&self, entry: &Arc<EffectEntry>) {
    if entry.is_sync_disposable(None) {
      match entry.dispose_sync_inner(true, &mut SyncMode::Strict) {
        Err(CoreError::AsyncDisposalRequired) => {}
        res => return self.report_if_err(res),
      }
    }
    let (f, entry) = (self.clone(), Arc::clone(entry));
    self.inner.root.runtime.spawn(Box::pin(async move {
      let p = loop {
        if let Some(p) = entry.take_if_undisposed(true) {
          break p;
        }
        if entry.wait_done_or_rollback().await {
          return;
        }
      };
      let _done = entry.done_guard();
      f.report_if_err(EffectEntry::run_async_parts(entry.id, p, true, None).await);
    }));
  }
  pub(super) fn effect_with_entry<F: FnOnce() -> Result<Arc<EffectEntry>, CoreError>>(&self, ctx: &Context, setup: F) -> Result<Disposable, CoreError> {
    if let Some(store) = self.check_scope_owned(ctx)? {
      self.assert_running_generation(ctx.generation())?;
      return self.attach_to_scope_store(store, Disposable { entry: setup()? }, true);
    }
    self.ensure_derived_root_attached()?;
    self.assert_running_generation(ctx.generation())?;
    let entry = setup()?;
    let stale_gen = {
      let mut d = write(&self.inner.data);
      (!self.attach_disposable_locked(&mut d, ctx.generation(), &entry)).then_some(d.generation)
    };
    if let Some(cur) = stale_gen {
      self.cleanup_detached_entry(&entry);
      return Err(CoreError::StaleContext { expected: cur, actual: ctx.generation() });
    }
    let disp = Disposable { entry };
    if let Some(store) = ctx.inner.scoped_instances.as_ref() { self.attach_to_scope_store(store, disp, false) } else { Ok(disp) }
  }
  #[inline]
  pub(crate) fn attach_override(&self, ctx: &Context, svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding>) -> Result<Disposable, CoreError> {
    if let Some(store) = ctx.inner.scoped_instances.as_ref() {
      let owned = ctx.inner.scope_owned_disposables;
      let disposer = InternalDisposer::Override { svcs, binding: Arc::clone(&binding) };
      let disp = if owned {
        {
          let mut d = write(&self.inner.data);
          self.ensure_running_gen_locked(&d, ctx.generation(), true)?;
          d.cold_mut().overrides.push(binding);
        }
        Disposable { entry: EffectEntry::mk(true, Vec::new(), Some(disposer), Some(EffectLabel::Borrowed("override")), None, None) }
      } else {
        self.ensure_derived_root_attached()?;
        let mut d = write(&self.inner.data);
        self.ensure_running_gen_locked(&d, ctx.generation(), true)?;
        d.cold_mut().overrides.push(binding);
        self.push_internal_disposable(&mut d, disposer, Some(EffectLabel::Borrowed("override")))
      };
      return self.attach_to_scope_store(store, disp, owned);
    }
    self.ensure_derived_root_attached()?;
    let mut d = write(&self.inner.data);
    self.ensure_running_gen_locked(&d, ctx.generation(), true)?;
    d.cold_mut().overrides.push(Arc::clone(&binding));
    Ok(self.push_internal_disposable(&mut d, InternalDisposer::Override { svcs, binding }, Some(EffectLabel::Borrowed("override"))))
  }
  #[inline]
  pub(crate) fn attach_provider(&self, ctx: &Context, svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding>, label: EffectLabel) -> Result<Disposable, CoreError> {
    self.ensure_derived_root_attached()?;
    let key = binding.key_info();
    let (n, realm, name_hash) = (Arc::clone(key.name), key.realm, key.name_hash);
    let (inserted, disp) = {
      let mut d = write(&self.inner.data);
      self.ensure_running_gen_locked(&d, ctx.generation(), true)?;
      let cold = d.cold_mut();
      let inserted = cold.provisions.insert(Arc::clone(&n), realm, Arc::clone(&binding)).is_none();
      (!cold.withheld_contender_keys.is_empty()).then(|| cold.withheld_contender_keys.retain(|(kn, kr)| !(*kr == realm && kn.as_ref() == n.as_ref())));
      d.has_provider_entry |= inserted && !self.inner.is_root;
      (inserted, self.push_internal_disposable(&mut d, InternalDisposer::Provider { svcs, binding }, Some(label)))
    };
    if inserted {
      (!self.inner.is_root).then(|| self.inner.root.components.add_provider(self, &n));
      self.inner.root.bump_adm_service_hashed(name_hash);
    }
    Ok(disp)
  }
  pub(super) fn notify_provisions_if(&self, notify: bool) {
    if notify {
      let (provs, ovs) = read(&self.inner.data).cold.as_deref().map_or_else(|| (Vec::new(), Vec::new()), |c| (c.provisions.values().cloned().collect(), c.overrides.clone()));
      let svcs = &self.inner.root.services;
      for b in provs {
        svcs.notify_if_active_binding(&b);
      }
      for b in ovs {
        svcs.notify_if_active_override(&b);
      }
    }
  }
  pub(super) fn detach_provisions_from_providers(&self, provisions: &RealmMap<Arc<ServiceBinding>>) {
    if !provisions.is_empty() {
      provisions.values().for_each(|b| self.inner.root.bump_adm_service_hashed(b.key_info().name_hash));
      if !self.inner.is_root {
        self.inner.root.components.detach_provisions(self.id(), provisions);
      }
    }
  }
  #[inline]
  pub(super) fn take_dependencies_locked(d: &mut FiberData) -> (RealmMap<BindingChain>, bool) {
    let was_live = std::mem::replace(&mut d.live, false);
    let (had_committed, deps) = d.cold.as_deref_mut().map_or_else(
      || (false, RealmMap::default()),
      |c| {
        c.optional_ids.clear();
        (c.committed_inject.take().is_some(), std::mem::take(&mut c.dependencies))
      },
    );
    (deps, was_live && (had_committed || d.inject.is_some()))
  }
  pub(super) fn detach_dependencies(&self) {
    let (deps, bump_adm) = Self::take_dependencies_locked(&mut write(&self.inner.data));
    if bump_adm {
      self.inner.root.bump_adm_structural();
    }
    deps.into_iter().for_each(|dep| dep.remove_dependent(self.id()));
  }
  #[inline]
  pub(crate) fn remove_override_binding(&self, id: u64) {
    if let Some(c) = write(&self.inner.data).cold.as_deref_mut() {
      c.overrides.retain(|b| b.key_info().id != id);
    }
  }
  #[inline]
  pub(crate) fn remove_provision(&self, b: &ServiceBinding, detach: Option<(Key, u64)>) {
    let key = b.key_info();
    let removed = {
      let mut d = write(&self.inner.data);
      if let Some((k, _)) = detach.filter(|&(k, did)| matches!(d.disposables.get(k), Some(DisposableSlot::Entry(e)) if e.id == did)) {
        d.disposables.remove(k);
      }
      d.cold.as_deref_mut().is_some_and(|c| c.provisions.get(key.name, key.realm).is_some_and(|cur| cur.key_info().id == key.id) && c.provisions.remove(key.name, key.realm).is_some())
    };
    if removed {
      self.inner.root.bump_adm_service_hashed(key.name_hash);
      if !self.inner.is_root {
        self.inner.root.components.remove_provider(self.id(), key.name);
      }
    }
  }
  pub(super) fn unregister_providers(&self, declared: &[String], rm: bool) {
    if !self.inner.is_root && (rm || !declared.is_empty()) {
      self.inner.root.components.unregister_fiber_providers(self.id(), declared);
    }
  }
  #[inline]
  pub(crate) fn provides_in_realm(&self, name: &str, realm: RealmId) -> bool {
    let ctx = {
      let d = read(&self.inner.data);
      if d.cold.as_deref().is_some_and(|c| c.provisions.get(name, realm).is_some()) {
        return true;
      } else if !d.runtime.as_ref().is_some_and(|rt| rt.provide.iter().any(|p| p == name)) {
        return false;
      }
      d.ctx.clone()
    };
    ctx.unwrap_or_else(|| self.ctx()).realm_id(name) == realm
  }
  fn enter_task(&self) -> DropGuard<impl FnOnce() + 'static> {
    self.inner.active_tasks.fetch_add(1, Ordering::AcqRel);
    let inner = Arc::clone(&self.inner);
    DropGuard(Some(move || {
      if inner.active_tasks.fetch_sub(1, Ordering::AcqRel) == 1
        && let Some(n) = inner.tasks_notify.get()
      {
        n.notify_waiters();
      }
    }))
  }
  #[inline]
  pub(crate) fn spawn(&self, fut: BoxFuture<'static, ()>) {
    if self.inner.is_root {
      return self.inner.root.runtime.spawn(fut);
    }
    if self.ensure_derived_root_attached().is_err() {
      return;
    }
    let (cancel, guard) = {
      let mut d = write(&self.inner.data);
      if !d.is_running() {
        return;
      }
      (d.cold_mut().tasks_cancel.get_or_insert_with(|| AbortSignal::new(false)).clone(), self.enter_task())
    };
    self.inner.root.runtime.spawn(Box::pin(async move {
      let _g = guard;
      _ = futures_util::future::select(fut, std::pin::pin!(cancel.aborted())).await;
    }));
  }
  pub fn task<T: Send + 'static, Fut: Future<Output = T> + Send + 'static>(&self, fut: Fut) -> Result<BoxFuture<'static, T>, CoreError> {
    self.ensure_derived_root_attached()?;
    let guard = {
      let d = read(&self.inner.data);
      match (d.disposed || d.state == FiberState::Disposed, d.is_running()) {
        (true, _) => return Err(CoreError::Disposed),
        (_, false) => return Err(CoreError::NotRunning),
        _ => self.enter_task(),
      }
    };
    Ok(Box::pin(async move {
      let _g = guard;
      fut.await
    }))
  }
}

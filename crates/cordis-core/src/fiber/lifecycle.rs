use super::{
  disposable::{DEFAULT_TIMEOUT, DeferredCleanup, Disposable, DisposerFn, EffectEntry, EffectOutput, InternalDisposer, SyncMode, UpdateHookFn, in_active_apply, run_before, start_deadline},
  state::{DisposableSlot, DisposedCleanup, Fiber, FiberData, FiberSnapshot, FiberState, ParentDisposer, release_combined_lease_backrefs, valid_fiber_name},
};
use crate::{
  component::ComponentRuntime,
  context::Context,
  events::AsyncNext,
  reflect::{Inject, RealmId, declared_provisions, empty_inject},
  service::{BindingChain, ScopeStore, ServiceBinding, ServiceRegistryInner},
  utils::{
    AbortSignal, AggregateError, AnyArc, CoreError, DropGuard, EffectLabel, FastSet, Key, RealmMap, catch_async_res, catch_sync,
    lock::{lock, read, write},
  },
};
use futures_util::future::{BoxFuture, ready};
use std::{
  future::Future,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};
use tokio::sync::oneshot;

#[derive(Clone, Copy)]
pub(super) struct StateTransition {
  pub(super) old: FiberState,
  pub(super) new: FiberState,
  pub(super) ready_changed: bool,
}
impl StateTransition {
  #[inline(always)]
  pub(super) fn emit(self, fiber: &Fiber) {
    fiber.emit_internal_status(self.old, self.new);
  }
}

impl Fiber {
  pub(super) fn complete_disposed(&self, clear_driver: bool) {
    let c = self.extract_disposed_locked(&mut write(&self.inner.data), clear_driver);
    self.finish_disposed_cleanup(c);
  }
  #[inline]
  fn can_dispose_sync_locked(&self, d: &FiberData, depth: Option<usize>) -> bool {
    !d.driver_active
      && !d.disposed
      && self.inner.active_tasks.load(Ordering::Acquire) == 0
      && !d.has_provisions()
      && !d.has_reserved_provisions()
      && d.disposables.iter().all(|(_, slot)| match slot {
        DisposableSlot::Entry(e) => e.is_sync_disposable(Some(depth)),
        DisposableSlot::Child(child) => !depth.is_some_and(|d| d > 64) && depth.is_none_or(|d| child.can_dispose_sync_tree(d + 1)),
      })
  }
  pub(super) fn can_dispose_sync_tree(&self, depth: usize) -> bool {
    depth <= 64 && {
      let d = read(&self.inner.data);
      d.state == FiberState::Disposed || self.can_dispose_sync_locked(&d, Some(depth + 1))
    }
  }
  pub(super) fn fiber_outcome(&self) -> Result<(), CoreError> {
    let d = read(&self.inner.data);
    if d.disposed { Err(CoreError::Disposed) } else { d.failure().cloned().map_or(Ok(()), Err) }
  }
  #[inline]
  pub(super) fn has_pending_work(&self, d: &FiberData) -> bool {
    d.needs_restart || d.needs_reeval || d.has_pending_update() || (!self.inner.is_root && d.disposed && d.state != FiberState::Disposed)
  }
  pub fn begin_dispose(&self) {
    if !self.inner.is_root {
      let mut d = write(&self.inner.data);
      if !std::mem::replace(&mut d.disposed, true) {
        self.sync_bits(&d);
      }
    }
  }
  #[inline]
  fn mark_derived_root_disposed(&self) {
    let tr = {
      let mut d = write(&self.inner.data);
      if !d.disposed || d.state != FiberState::Disposed {
        d.disposed = true;
        Some(self.set_state_locked(&mut d, FiberState::Disposed))
      } else {
        None
      }
    };
    if let Some(tr) = tr {
      tr.emit(self);
    }
  }
  #[inline]
  pub(super) fn ensure_derived_root_attached(&self) -> Result<(), CoreError> {
    if self.inner.derived_attached.load(Ordering::Acquire) {
      return Ok(());
    }
    let Some((ref root_weak, root_gen)) = self.inner.derived_root else {
      return Ok(());
    };
    self.ensure_derived_root_attached_slow(root_weak, root_gen)
  }
  #[cold]
  #[inline(never)]
  fn ensure_derived_root_attached_slow(&self, root_weak: &std::sync::Weak<super::state::FiberInner>, root_gen: u64) -> Result<(), CoreError> {
    if FiberState::is_disposed_bits(self.inner.state_bits.load(Ordering::Acquire)) {
      return Err(CoreError::Disposed);
    }
    let Some(root_inner) = root_weak.upgrade() else {
      self.mark_derived_root_disposed();
      return Err(CoreError::Disposed);
    };
    if root_inner.generation.load(Ordering::Acquire) != root_gen {
      self.mark_derived_root_disposed();
      return Err(CoreError::Disposed);
    }
    let root_fiber = Fiber { inner: root_inner };
    let pd = {
      let mut rd = write(&root_fiber.inner.data);
      if rd.generation != root_gen || rd.needs_restart {
        drop(rd);
        self.mark_derived_root_disposed();
        return Err(CoreError::Disposed);
      }
      root_fiber.push_internal_disposable(&mut rd, InternalDisposer::ChildFiber(self.clone()), Some(EffectLabel::Borrowed("fiber")))
    };
    let (detach, err) = {
      let mut d = write(&self.inner.data);
      if d.disposed || d.state == FiberState::Disposed {
        (true, true)
      } else if d.parent_disposer.is_some() {
        (true, false)
      } else {
        d.parent_disposer = Some(ParentDisposer::Entry(pd.clone()));
        self.inner.derived_attached.store(true, Ordering::Release);
        self.sync_bits(&d);
        (false, false)
      }
    };
    if detach {
      pd.entry.detach_from_owner();
    }
    if err { Err(CoreError::Disposed) } else { Ok(()) }
  }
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
  #[inline]
  pub(super) fn emit_internal_status(&self, old_state: FiberState, new_state: FiberState) {
    if old_state != new_state && self.inner.root.events.live_hooks.load(Ordering::Acquire) != 0 {
      if let Some(parent) = &self.inner.parent {
        parent.emit_internal_with::<crate::events::InternalStatusEvent>(|| crate::events::InternalStatusPayload { fiber: self.clone(), old_state, new_state });
      } else {
        self.ctx().emit_internal_with::<crate::events::InternalStatusEvent>(|| crate::events::InternalStatusPayload { fiber: self.clone(), old_state, new_state });
      }
    }
  }
  #[inline]
  pub(super) fn emit_internal_fiber_disposed(&self) {
    if self.inner.root.events.live_hooks.load(Ordering::Acquire) != 0 {
      if let Some(parent) = &self.inner.parent {
        parent.emit_internal_with::<crate::events::InternalFiberEvent>(|| crate::events::InternalFiberPayload { fiber: self.clone(), disposed: true });
      } else {
        self.ctx().emit_internal_with::<crate::events::InternalFiberEvent>(|| crate::events::InternalFiberPayload { fiber: self.clone(), disposed: true });
      }
    }
  }
  pub(super) fn set_state_locked(&self, d: &mut FiberData, st: FiberState) -> StateTransition {
    let old = d.state;
    let ready_changed = matches!(old, FiberState::Active | FiberState::Updating) != matches!(st, FiberState::Active | FiberState::Updating);
    d.state = st;
    self.sync_bits(d);
    StateTransition { old, new: st, ready_changed }
  }
  pub(super) fn wake_withheld_contenders(&self, keys: &[(Arc<str>, RealmId)]) {
    keys.iter().for_each(|(name, realm)| self.inner.root.services.wake_contenders(name, *realm));
  }
  pub(super) fn set_pending_reeval(&self, reeval: bool) {
    let (withheld, tr) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.needs_reeval |= reeval;
      let tr = self.set_state_locked(&mut d, FiberState::Pending);
      let withheld = if reeval { Vec::new() } else { d.cold.as_deref_mut().map_or_else(Vec::new, |c| std::mem::take(&mut c.withheld_contender_keys)) };
      (withheld, tr)
    };
    tr.emit(self);
    self.wake_withheld_contenders(&withheld);
  }
  pub(super) fn attach_disposable_locked(&self, d: &mut FiberData, gen_id: u64, entry: &Arc<EffectEntry>) -> bool {
    if d.is_running() && (self.inner.is_root || d.generation == gen_id) {
      lock(&entry.state).key = Some(d.disposables.push_back(DisposableSlot::Entry(Arc::clone(entry))));
      true
    } else {
      false
    }
  }
  pub(super) fn clear_driver_active(&self) -> bool {
    let mut d = write(&self.inner.data);
    let was = std::mem::replace(&mut d.driver_active, false);
    self.sync_bits(&d);
    was
  }
  pub(super) fn spawn_drive_on(&self, handle: &tokio::runtime::Handle) {
    let (f, mut guard) = (self.clone(), self.driver_guard());
    handle.spawn(async move {
      f.drive_with_guard(&mut guard).await;
    });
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
  pub(super) fn ensure_running_gen_locked(&self, d: &FiberData, gen_id: u64, stale_on_stopped: bool) -> Result<(), CoreError> {
    match (d.is_running(), self.inner.is_root || d.generation == gen_id) {
      (false, _) if stale_on_stopped => Err(CoreError::StaleContext { expected: d.generation, actual: gen_id }),
      (false, _) if d.disposed => Err(CoreError::Disposed),
      (false, _) => Err(CoreError::NotRunning),
      (true, false) => Err(CoreError::StaleContext { expected: d.generation, actual: gen_id }),
      (true, true) => Ok(()),
    }
  }
  #[inline]
  pub(crate) fn assert_running_generation(&self, g: u64) -> Result<(), CoreError> {
    let b = self.inner.state_bits.load(Ordering::Acquire);
    if (b & FiberState::DERIVED_UNATTACHED_BIT) != 0 && self.is_derived_root_expired_slow() {
      self.mark_derived_root_disposed();
      return Err(CoreError::Disposed);
    }
    if FiberState::is_disposed_bits(b) {
      Err(CoreError::Disposed)
    } else if !FiberState::is_running_bits(b) {
      Err(CoreError::NotRunning)
    } else if !self.inner.is_root && self.inner.generation.load(Ordering::Acquire) != g {
      Err(CoreError::StaleContext { expected: self.inner.generation.load(Ordering::Acquire), actual: g })
    } else {
      Ok(())
    }
  }
  #[inline]
  pub(crate) fn wake_for_service(&self, retry_contender: bool) {
    if !self.inner.is_root {
      self.poke_and_notify(|d| {
        if d.disposed {
          return false;
        }
        if !retry_contender {
          d.needs_reeval = true;
          return true;
        }
        if d.state == FiberState::Pending {
          (d.needs_reeval, d.contender_retry) = (true, false);
          true
        } else if matches!(d.failure(), Some(CoreError::AlreadyRegistered { .. })) {
          if let Some(c) = d.cold.as_deref_mut() {
            c.failure = None;
          }
          (d.needs_reeval, d.contender_retry) = (true, false);
          true
        } else {
          d.contender_retry |= d.state == FiberState::Loading;
          false
        }
      });
    }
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
  fn unregister_providers(&self, declared: &[String], rm: bool) {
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
  pub(super) fn poke_and_notify(&self, f: impl FnOnce(&mut FiberData) -> bool) {
    let handle = self.inner.root.runtime.handle();
    let start = {
      let mut d = write(&self.inner.data);
      if !f(&mut d) {
        return;
      }
      d.requested += 1;
      let start = handle.is_some() && !std::mem::replace(&mut d.driver_active, true);
      self.sync_bits(&d);
      if start {
        self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
      }
      start
    };
    if start && let Some(h) = handle {
      self.spawn_drive_on(&h);
    }
  }
  #[inline]
  pub(super) fn is_superseded_locked(d: &FiberData, run_epoch: u64) -> bool {
    d.epoch != run_epoch || d.needs_restart
  }
  #[inline]
  pub(super) fn is_aborted_cancellation_locked(d: &FiberData, run_epoch: u64, err: &CoreError) -> bool {
    matches!(err, CoreError::Aborted) && (d.disposed || Self::is_superseded_locked(d, run_epoch) || d.cold.as_deref().and_then(|c| c.signal.as_ref()).is_some_and(AbortSignal::is_aborted))
  }
  pub fn restart(&self) -> Result<(), CoreError> {
    self.ensure_derived_root_attached()?;
    let (mut disp, mut signal) = (false, None);
    self.poke_and_notify(|d| {
      disp = d.disposed;
      if disp {
        return false;
      }
      d.epoch += 1;
      if let Some(c) = d.cold.as_deref_mut() {
        c.failure = None;
        signal = c.signal.take();
      }
      (d.needs_restart, d.needs_reeval) = (true, true);
      true
    });
    signal.into_iter().for_each(|s| s.trigger(None));
    if disp { Err(CoreError::Disposed) } else { Ok(()) }
  }
  pub fn signal(&self) -> AbortSignal {
    if self.ensure_derived_root_attached().is_err() {
      return AbortSignal::new(true);
    }
    let existing = {
      let d = read(&self.inner.data);
      if !d.is_running() || d.needs_restart { Some(AbortSignal::new(true)) } else { d.cold.as_deref().and_then(|c| c.signal.clone()) }
    };
    if let Some(sig) = existing {
      return sig;
    }
    let mut d = write(&self.inner.data);
    if !d.is_running() || d.needs_restart { AbortSignal::new(true) } else { d.cold_mut().signal.get_or_insert_with(|| AbortSignal::new(false)).clone() }
  }
  #[inline]
  fn finish_disposed_cleanup(&self, cleanup: DisposedCleanup) {
    let DisposedCleanup {
      old_state,
      base_ctx,
      declared_provisions,
      runtime_id,
      old_inject,
      pending_update,
      has_provider_entry,
      contender_keys,
      withheld_contender_keys,
      reserved_provisions,
      dependencies,
      combined_leases,
    } = cleanup;
    release_combined_lease_backrefs(combined_leases);
    if old_inject.is_some() || has_provider_entry {
      self.inner.root.bump_adm_structural();
    }
    drop(pending_update);
    if !reserved_provisions.is_empty() {
      _ = self.inner.root.services.release_reservations(&reserved_provisions, true);
    }
    if !contender_keys.is_empty() {
      self.inner.root.services.remove_contender(self.id(), &contender_keys);
    }
    let removed_component = if let Some(id) = runtime_id {
      self.inner.root.components.remove_fiber_and_prune(id, self.id());
      true
    } else {
      false
    };
    self.unregister_providers(&declared_provisions, has_provider_entry);
    drop(base_ctx);
    self.wake_withheld_contenders(&withheld_contender_keys);
    dependencies.into_iter().for_each(|dep| dep.remove_dependent(self.id()));
    self.emit_internal_status(old_state, FiberState::Disposed);
    if removed_component {
      self.emit_internal_fiber_disposed();
    }
    self.notify_settle();
  }
  #[inline]
  fn push_internal_disposable(&self, d: &mut FiberData, disposer: InternalDisposer, label: Option<EffectLabel>) -> Disposable {
    let (ow, mut out, is_async) = (Some(Arc::downgrade(&self.inner)), None, !disposer.is_sync());
    d.disposables.push_back_with(|key| {
      let e = EffectEntry::mk(is_async, Vec::new(), Some(disposer), label, ow, Some(key));
      out = Some(Arc::clone(&e));
      DisposableSlot::Entry(e)
    });
    Disposable { entry: out.unwrap_or_else(|| EffectEntry::from_output(EffectOutput::None, None, None)) }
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
  pub(super) fn record_failure(&self, err: CoreError, run_epoch: Option<u64>) {
    let err = err.with_fiber(&self.name());
    let mut d = write(&self.inner.data);
    if d.disposed {
      return;
    }
    if let Some(epoch) = run_epoch {
      if Self::is_aborted_cancellation_locked(&d, epoch, &err) {
        return;
      }
      if Self::is_superseded_locked(&d, epoch) {
        drop(d);
        self.ctx().report_error(err);
        return;
      }
    }
    if std::mem::take(&mut d.contender_retry) && matches!(err, CoreError::AlreadyRegistered { .. }) {
      if let Some(c) = d.cold.as_deref_mut() {
        c.failure = None;
      }
      d.needs_reeval = true;
      return;
    }
    let cold = d.cold_mut();
    cold.failure = Some(err.clone());
    let withheld = std::mem::take(&mut cold.withheld_contender_keys);
    let tr = self.set_state_locked(&mut d, FiberState::Failed);
    drop(d);
    tr.emit(self);
    self.wake_withheld_contenders(&withheld);
    self.ctx().report_error(err);
  }
  pub fn snapshot(&self) -> FiberSnapshot {
    if self.is_derived_root_expired() {
      return FiberSnapshot::Disposed;
    }
    let (state, reason, pi) = {
      let d = read(&self.inner.data);
      (
        d.state,
        d.failure().map(ToString::to_string),
        (d.state == FiberState::Pending).then(|| (d.ctx.clone(), d.generation, d.inject.clone(), d.runtime.as_deref().map_or_else(Vec::new, |rt| rt.provide.clone()))),
      )
    };
    match state {
      FiberState::Pending => {
        let (ctx_opt, gid, inj, provide) = pi.unwrap_or((None, self.generation(), None, Vec::new()));
        let base = ctx_opt.unwrap_or_else(|| self.make_ctx(gid));
        FiberSnapshot::Pending {
          missing: inj
            .as_deref()
            .map_or_else(Vec::new, |i| i.names_by(true).filter(|dep| self.inner.root.services.lookup_slot(dep, base.realm_id(dep), &base, true).is_none()).map(str::to_owned).collect()),
          contended: provide.into_iter().filter(|name| self.inner.root.services.is_slot_occupied_by_other(name, base.realm_id(name), self.id())).collect(),
        }
      }
      FiberState::Failed => FiberSnapshot::Failed { reason: reason.unwrap_or_else(|| "fiber failed".to_owned()) },
      FiberState::Loading => FiberSnapshot::Loading,
      FiberState::Active => FiberSnapshot::Active,
      FiberState::Disposed => FiberSnapshot::Disposed,
      FiberState::Unloading => FiberSnapshot::Unloading,
      FiberState::Updating => FiberSnapshot::Updating,
    }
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
  pub fn dispose(&self) -> impl Future<Output = Result<(), CoreError>> + Send + 'static {
    let f = self.clone();
    async move {
      if f.inner.is_root {
        f.restart()?;
        if !in_active_apply(&f) {
          f.settle().await;
        }
      } else if !f.try_dispose_sync_into(true, false) {
        if let Some(pd) = write(&f.inner.data).parent_disposer.take() {
          pd.detach(&f);
        }
        f.mark_disposed_and_cleanup().await;
        if f.state() != FiberState::Disposed && !in_active_apply(&f) {
          f.wait_settle(|| f.state() == FiberState::Disposed).await;
        }
      }
      Ok(())
    }
  }
  fn extract_disposed_locked(&self, d: &mut FiberData, clear_driver: bool) -> DisposedCleanup {
    (d.live, d.needs_reeval, d.needs_restart, d.observed) = (false, false, false, d.requested);
    clear_driver.then(|| d.driver_active = false);
    let has_provider_entry = std::mem::take(&mut d.has_provider_entry);
    let (pending_update, contender_keys, withheld_contender_keys, reserved_provisions, dependencies, combined_leases, committed_inject) = match d.cold.as_deref_mut() {
      Some(c) => {
        c.optional_ids.clear();
        c.overrides.clear();
        drop(std::mem::take(&mut c.drain_hooks));
        if !self.inner.is_root {
          c.failure = None;
        }
        (
          c.pending_update.take(),
          std::mem::take(&mut c.contender_keys),
          std::mem::take(&mut c.withheld_contender_keys),
          std::mem::take(&mut c.reserved_provisions),
          std::mem::take(&mut c.dependencies),
          std::mem::take(&mut c.combined_leases),
          c.committed_inject.take(),
        )
      }
      None => (None, Vec::new(), Vec::new(), Vec::new(), RealmMap::default(), Vec::new(), None),
    };
    let old_state = self.set_state_locked(d, FiberState::Disposed).old;
    let (base_ctx, declared_provisions, runtime_id, old_inject) = if self.inner.is_root {
      (None, Vec::new(), None, None)
    } else {
      let (decl, old_inj) = (d.runtime.as_ref().map_or_default(|r| r.provide.clone()), d.inject.take().filter(|i| !i.is_empty()));
      let base = old_inj.as_ref().map(|_| d.ctx.take().unwrap_or_else(|| self.make_ctx(d.generation)));
      if let Some((b, i)) = base.as_ref().zip(old_inj.as_deref()) {
        self.inner.root.services.update_watchers(self, b, i, &Inject::empty());
      }
      (d.config, d.ctx) = (None, None);
      let rt_id = d.runtime.take().map(|r| r.id);
      (base, decl, rt_id, old_inj.or(committed_inject))
    };
    DisposedCleanup {
      old_state,
      base_ctx,
      declared_provisions,
      runtime_id,
      old_inject,
      pending_update,
      has_provider_entry,
      contender_keys,
      withheld_contender_keys,
      reserved_provisions,
      dependencies,
      combined_leases,
    }
  }
  pub(super) fn take_inline_driver(&self) -> Option<BoxFuture<'_, ()>> {
    let bits = self.inner.state_bits.load(Ordering::Acquire);
    if (bits & FiberState::BUSY_BIT) == 0 && (self.inner.is_root || !FiberState::is_disposed_bits(bits) || (bits & FiberState::STATE_MASK) == FiberState::Disposed as u8) {
      return None;
    }
    let ok = {
      let mut d = write(&self.inner.data);
      !d.driver_active && self.has_pending_work(&d) && {
        d.driver_active = true;
        self.sync_bits(&d);
        self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
        true
      }
    };
    ok.then(|| {
      let mut guard = self.driver_guard();
      Box::pin(async move { self.drive_with_guard(&mut guard).await }) as BoxFuture<'_, ()>
    })
  }
  pub(super) async fn wait_settle(&self, pred: impl FnMut() -> bool) {
    let w = &self.inner.settle_waiters;
    w.fetch_add(1, Ordering::AcqRel);
    let _g = DropGuard(Some(|| _ = w.fetch_sub(1, Ordering::AcqRel)));
    let notify = self.inner.settle_notify.get_or_init(|| Box::new(tokio::sync::Notify::new()));
    crate::utils::wait_notify_until(notify, pred).await;
  }
  pub async fn await_active(&self) -> Result<(), CoreError> {
    let b = self.inner.state_bits.load(Ordering::Acquire);
    if (b & 0x7f) == FiberState::Active as u8 {
      return Ok(());
    }
    if (b & FiberState::DERIVED_UNATTACHED_BIT) != 0 && self.is_derived_root_expired_slow() {
      self.mark_derived_root_disposed();
      return Err(CoreError::Disposed);
    }
    match self.settle().await {
      FiberSnapshot::Active => Ok(()),
      FiberSnapshot::Failed { reason } => Err(read(&self.inner.data).failure().cloned().unwrap_or(CoreError::Custom(reason))),
      FiberSnapshot::Pending { missing, contended } => Err(CoreError::Pending { missing, contended }),
      FiberSnapshot::Disposed => Err(CoreError::Disposed),
      _ => Err(CoreError::NotRunning),
    }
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
  pub fn on_update<F: Fn(AnyArc, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    let (ctx, inner, handler): (_, _, UpdateHookFn) = (self.ctx(), Arc::clone(&self.inner), Arc::new(l));
    self.effect_in_context(
      &ctx,
      move || {
        let entry = Arc::new((AtomicBool::new(true), handler));
        let (key, inner_d) = (write(&inner.data).cold_mut().update_hooks.push_back(Arc::clone(&entry)), Arc::clone(&inner));
        Ok(EffectOutput::sync(move || Ok(_ = entry.0.swap(false, Ordering::AcqRel).then(|| write(&inner_d.data).cold.as_deref_mut().and_then(|c| c.update_hooks.remove(key))))))
      },
      Some("update"),
    )
  }
  pub(crate) fn attach_drain_hook(&self, ctx: &Context, hook: DisposerFn) -> Result<Disposable, CoreError> {
    let inner = Arc::clone(&self.inner);
    self.effect_in_context(
      ctx,
      move || {
        let entry = Arc::new((AtomicBool::new(true), std::sync::Mutex::new(Some(hook))));
        let key = write(&inner.data).cold_mut().drain_hooks.push_back(Arc::clone(&entry));
        let inner_d = Arc::clone(&inner);
        Ok(EffectOutput::sync(move || {
          if entry.0.swap(false, Ordering::AcqRel) {
            drop(lock(&entry.1).take());
            _ = write(&inner_d.data).cold.as_deref_mut().and_then(|c| c.drain_hooks.remove(key));
          }
          Ok(())
        }))
      },
      Some("drain"),
    )
  }
  pub fn on_drain<F, Fut>(&self, f: F) -> Result<Disposable, CoreError>
  where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
  {
    self.attach_drain_hook(&self.ctx(), DisposerFn::Async(Box::new(move || Box::pin(f()))))
  }
  pub fn on_drain_sync<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, f: F) -> Result<Disposable, CoreError> {
    self.attach_drain_hook(&self.ctx(), DisposerFn::Sync(Box::new(f)))
  }
  fn collect_subtree_post_order(&self) -> Vec<Fiber> {
    let mut visited = FastSet::default();
    let mut out = Vec::new();
    let mut stack: Vec<(Fiber, bool)> = vec![(self.clone(), false)];
    while let Some((fiber, expanded)) = stack.pop() {
      if expanded {
        out.push(fiber);
        continue;
      }
      if !visited.insert(fiber.id()) {
        continue;
      }
      stack.push((fiber.clone(), true));
      let mut children = Vec::new();
      {
        let d = read(&fiber.inner.data);
        for (_, slot) in d.disposables.iter() {
          match slot {
            DisposableSlot::Child(child) => children.push(child.clone()),
            DisposableSlot::Entry(entry) => entry.collect_child_fibers(&mut children),
          }
        }
      }
      for child in children {
        stack.push((child, false));
      }
    }
    out
  }
  pub async fn shutdown(&self) -> Result<(), CoreError> {
    self.shutdown_with_timeout(self.inner.options.dispose_timeout.or(Some(DEFAULT_TIMEOUT))).await
  }
  pub async fn shutdown_with_timeout(&self, drain_timeout: Option<Duration>) -> Result<(), CoreError> {
    struct DrainGuard(Vec<Fiber>);
    impl Drop for DrainGuard {
      fn drop(&mut self) {
        for fiber in &self.0 {
          if fiber.inner.is_root || !fiber.is_disposed() {
            fiber.inner.draining.store(false, Ordering::Release);
          }
        }
      }
    }
    let subtree = self.collect_subtree_post_order();
    for fiber in &subtree {
      fiber.inner.draining.store(true, Ordering::Release);
    }
    let guard = DrainGuard(subtree);
    let dl = start_deadline(drain_timeout);
    let mut errors: Vec<CoreError> = Vec::new();
    let mut timed_out = false;
    for fiber in &guard.0 {
      let mut hooks = write(&fiber.inner.data).cold.as_deref_mut().map_or_else(Default::default, |c| std::mem::take(&mut c.drain_hooks));
      while let Some(entry) = hooks.pop_back() {
        if !entry.0.swap(false, Ordering::AcqRel) {
          continue;
        }
        let Some(hook) = lock(&entry.1).take() else { continue };
        if timed_out {
          continue;
        }
        let res = match hook {
          DisposerFn::Sync(f) => catch_sync("drain", f),
          DisposerFn::Async(f) => match run_before(dl, catch_async_res("drain", f)).await {
            Ok(r) => r,
            Err(d) => {
              timed_out = true;
              Err(fiber.timeout_err("drain", d))
            }
          },
        };
        if let Err(e) = res {
          errors.push(e);
        }
      }
    }
    if let Err(e) = self.dispose().await {
      errors.push(e);
    }
    match errors.len() {
      0 => Ok(()),
      1 => Err(errors.pop().unwrap()),
      _ => {
        let mut errs = Vec::with_capacity(errors.len());
        for e in errors {
          match e {
            CoreError::Aggregate(agg) if !agg.errors.is_empty() => errs.extend(agg.errors),
            other => errs.push(other.to_string()),
          }
        }
        Err(CoreError::Aggregate(AggregateError::new("shutdown", errs)))
      }
    }
  }
  pub fn update(&self, config: AnyArc) -> BoxFuture<'static, Result<(), CoreError>> {
    if self.ensure_derived_root_attached().is_err() {
      return Box::pin(ready(Err(CoreError::Disposed)));
    }
    let ((tx, rx), mut disposed, mut superseded) = (oneshot::channel(), false, None);
    self.poke_and_notify(|d| {
      disposed = d.disposed;
      !disposed && (superseded = d.cold_mut().pending_update.replace((config, tx)), true).1
    });
    if disposed {
      return Box::pin(ready(Err(CoreError::Disposed)));
    }
    _ = superseded.map(|(_, reply)| reply.send(Err(CoreError::custom("update superseded before it was accepted"))));
    let fiber = self.clone();
    Box::pin(async move {
      fiber.inner.root.runtime.capture_current();
      let mut rx = rx;
      loop {
        if let Some(fut) = fiber.take_inline_driver() {
          fut.await;
        }
        match rx.try_recv() {
          Ok(res) => return res,
          Err(oneshot::error::TryRecvError::Closed) => return Err(CoreError::Disposed),
          Err(oneshot::error::TryRecvError::Empty) => {}
        }
        let w = &fiber.inner.settle_waiters;
        w.fetch_add(1, Ordering::AcqRel);
        let _g = DropGuard(Some(|| _ = w.fetch_sub(1, Ordering::AcqRel)));
        let notify = fiber.inner.settle_notify.get_or_init(|| Box::new(tokio::sync::Notify::new()));
        let mut notified = std::pin::pin!(notify.notified());
        notified.as_mut().enable();
        if !read(&fiber.inner.data).driver_active {
          continue;
        }
        match futures_util::future::select(&mut rx, notified).await {
          futures_util::future::Either::Left((res, _)) => return res.unwrap_or(Err(CoreError::Disposed)),
          futures_util::future::Either::Right(((), _)) => {}
        }
      }
    })
  }
  pub(super) fn try_dispose_sync_into(&self, detach_parent: bool, prechecked: bool) -> bool {
    let (parent_disp, signal, tasks_cancel, mut disposables, fast_cleanup, unloading_tr) = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return true;
      }
      if !self.can_dispose_sync_locked(&d, (!prechecked).then_some(0)) {
        return false;
      }
      (d.disposed, d.needs_restart, d.needs_reeval, d.requested, d.epoch) = (true, false, false, d.requested + 1, d.epoch + 1);
      let parent_disp = detach_parent.then(|| d.parent_disposer.take()).flatten();
      let (signal, tasks_cancel) = match d.cold.as_deref_mut() {
        Some(c) => (c.signal.take(), c.tasks_cancel.take()),
        None => (None, None),
      };
      let disposables = std::mem::take(&mut d.disposables);
      let (fast, unloading_tr) = if disposables.is_empty() && signal.is_none() {
        (Some(self.extract_disposed_locked(&mut d, true)), None)
      } else {
        d.driver_active = true;
        (None, Some(self.set_state_locked(&mut d, FiberState::Unloading)))
      };
      (parent_disp, signal, tasks_cancel, disposables, fast, unloading_tr)
    };
    if let Some(tr) = unloading_tr {
      tr.emit(self);
    }
    if let Some(pd) = parent_disp {
      pd.detach(self);
    }
    drop(tasks_cancel);
    if let Some(cleanup) = fast_cleanup {
      return (self.finish_disposed_cleanup(cleanup), true).1;
    }
    signal.into_iter().for_each(|s| s.trigger(None));
    let mut deferred = Vec::new();
    self.drain_disposables_sync(&mut disposables, &mut SyncMode::Defer(&mut deferred));
    if !deferred.is_empty() {
      if let Some(h) = self.inner.root.runtime.handle() {
        self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
        let (fiber, guard_fiber) = (self.clone(), self.clone());
        let rem = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(deferred)));
        let rem_guard = Arc::clone(&rem);
        let guard = DropGuard(Some(move || {
          let leftover: Vec<_> = lock(&rem_guard).drain(..).collect();
          for item in leftover {
            match item {
              DeferredCleanup::Fiber(child) => child.dispose_sync_fallback(),
              DeferredCleanup::ScopeStore(store) => guard_fiber.report_if_err(store.dispose_sync()),
            }
          }
          guard_fiber.complete_disposed(true);
          guard_fiber.inner.root.runtime.exit_work();
        }));
        h.spawn(async move {
          let _guard = guard;
          loop {
            let next = lock(&rem).pop_front();
            let Some(item) = next else { break };
            match item {
              DeferredCleanup::Fiber(child) => child.mark_disposed_and_cleanup().await,
              DeferredCleanup::ScopeStore(store) => fiber.report_if_err(store.dispose().await),
            }
          }
        });
        return false;
      }
      for item in deferred {
        match item {
          DeferredCleanup::Fiber(child) => child.dispose_sync_fallback(),
          DeferredCleanup::ScopeStore(store) => self.report_if_err(store.dispose_sync()),
        }
      }
    }
    (self.complete_disposed(true), true).1
  }
  #[inline]
  pub(crate) fn replace_runtime(&self, runtime: &Arc<ComponentRuntime>, inject: Arc<Inject>) {
    let (base, new_inject) = (self.ctx(), Arc::clone(&inject));
    let (old_rt, stale_contenders, stale_reserved) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        drop(d);
        self.inner.root.components.remove_fiber_and_prune(runtime.id, self.id());
        return;
      }
      d.has_provider_entry |= !runtime.provide.is_empty();
      self.inner.explicit_name.store(valid_fiber_name(runtime.name.as_deref()).map(|n| Arc::new(Arc::<str>::from(n))));
      let (stale, stale_reserved) = d.cold.as_deref_mut().map_or_else(|| (Vec::new(), Vec::new()), |c| (std::mem::take(&mut c.contender_keys), std::mem::take(&mut c.reserved_provisions)));
      let old_inject = std::mem::replace(&mut d.inject, (!inject.is_empty()).then_some(inject));
      if !self.inner.is_root {
        let empty = empty_inject();
        self.inner.root.services.update_watchers(self, &base, old_inject.as_deref().unwrap_or(&empty), &new_inject);
      }
      (d.runtime.replace(Arc::clone(runtime)), stale, stale_reserved)
    };
    if !stale_contenders.is_empty() {
      self.inner.root.services.remove_contender(self.id(), &stale_contenders);
    }
    if !stale_reserved.is_empty() {
      _ = self.inner.root.services.release_reservations(&stale_reserved, true);
    }
    self.inner.root.bump_adm_structural();
    if !self.inner.is_root {
      let old_provs = old_rt.as_ref().map_or(&[][..], |r| r.provide.as_slice());
      if old_provs != runtime.provide.as_slice() {
        self.inner.root.components.replace_declared_providers(self, old_provs, &runtime.provide);
      }
    }
    if read(&self.inner.data).disposed {
      self.inner.root.components.remove_fiber_and_prune(runtime.id, self.id());
      return self.unregister_providers(&runtime.provide, true);
    }
    _ = self.restart();
  }
  pub fn set_inject(&self, inject: impl Into<Inject>) -> Result<(), CoreError> {
    if self.is_derived_root_expired() {
      self.mark_derived_root_disposed();
      return Err(CoreError::Disposed);
    }
    if self.inner.is_root || self.is_derived_root() {
      return Err(CoreError::custom("cannot call set_inject on a root fiber"));
    }
    let new_inject = Arc::new(inject.into());
    let (base, provs) = {
      let d = read(&self.inner.data);
      if d.disposed {
        return Err(CoreError::Disposed);
      }
      let ctx = d.ctx.clone().unwrap_or_else(|| self.make_ctx(d.generation));
      let mut provs = d.provision_keys();
      if let Some(rt) = &d.runtime {
        provs.extend(declared_provisions(&ctx, &rt.provide));
      }
      (ctx, provs)
    };
    if !new_inject.is_empty() && !provs.is_empty() {
      self.inner.root.components.detect_cycle_for(self.id(), &self.name(), &base, &new_inject, &provs)?;
    }
    let handle = self.inner.root.runtime.handle();
    let (bump_adm, start) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return Err(CoreError::Disposed);
      }
      let old_inject = std::mem::replace(&mut d.inject, (!new_inject.is_empty()).then(|| Arc::clone(&new_inject)));
      let empty = empty_inject();
      self.inner.root.services.update_watchers(self, &base, old_inject.as_deref().unwrap_or(&empty), &new_inject);
      let start = if d.failure().is_none() {
        d.needs_reeval = true;
        d.requested += 1;
        let start = handle.is_some() && !std::mem::replace(&mut d.driver_active, true);
        self.sync_bits(&d);
        if start {
          self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
        }
        start
      } else {
        false
      };
      (!d.live, start)
    };
    if bump_adm {
      self.inner.root.bump_adm_structural();
    }
    if start && let Some(h) = handle {
      self.spawn_drive_on(&h);
    }
    Ok(())
  }
  pub async fn settle(&self) -> FiberSnapshot {
    self.inner.root.runtime.capture_current();
    let target = read(&self.inner.data).requested;
    loop {
      if let Some(fut) = self.take_inline_driver() {
        fut.await;
      }
      {
        let d = read(&self.inner.data);
        if (!d.is_busy() && (!d.disposed || d.state == FiberState::Disposed)) || (d.observed >= target && !d.driver_active) || d.state == FiberState::Disposed {
          return self.snapshot();
        }
      }
      self
        .wait_settle(|| {
          let d = read(&self.inner.data);
          !d.driver_active || d.state == FiberState::Disposed
        })
        .await;
    }
  }
}

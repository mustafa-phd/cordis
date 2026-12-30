use super::{
  disposable::{Disposable, DisposerFn, EffectEntry, EffectOutput, InternalDisposer, SyncMode, UpdateHookFn, in_active_apply, push_active_apply, scope_active_apply},
  state::{ApplyOutcome, CleanupParts, DisposedCleanup, Fiber, FiberData, FiberSnapshot, FiberState, UpdateHookEntry},
};
use crate::{
  component::{ComponentExecutor, ComponentRuntime},
  context::Context,
  events::{AsyncNext, run_cascade},
  reflect::{Inject, RealmId, empty_inject},
  service::{ServiceBinding, ServiceRegistryInner},
  utils::{
    AbortInner, AbortSignal, AnyArc, CoreError, Deadline, DropGuard, EffectLabel, FastSet, RealmMap, catch_async_call, catch_async_res, catch_sync,
    chain::{Chain, Key},
    lock::{lock, read, write},
    run_before, unit_arc,
  },
};
use futures_util::{
  FutureExt,
  future::{BoxFuture, ready},
};
use std::{
  future::Future,
  panic::AssertUnwindSafe,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context as TaskContext, Poll, Waker},
};
use tokio::sync::oneshot;

impl Fiber {
  fn complete_disposed(&self, clear_driver: bool) {
    let c = self.extract_disposed_locked(&mut write(&self.inner.data), clear_driver);
    self.finish_disposed_cleanup(c);
  }
  #[inline]
  fn can_dispose_sync_locked(&self, d: &FiberData, depth: Option<usize>) -> bool {
    !d.driver_active && !d.disposed && self.inner.active_tasks.load(Ordering::Acquire) == 0 && d.provisions.is_empty() && d.disposables.iter().all(|(_, e)| e.is_sync_disposable(Some(depth)))
  }
  pub(super) fn can_dispose_sync_tree(&self, depth: usize) -> bool {
    depth <= 64 && {
      let d = read(&self.inner.data);
      d.state == FiberState::Disposed || self.can_dispose_sync_locked(&d, Some(depth + 1))
    }
  }
  fn fiber_outcome(&self) -> Result<(), CoreError> {
    let d = read(&self.inner.data);
    if d.disposed { Err(CoreError::Disposed) } else { d.failure.clone().map_or(Ok(()), Err) }
  }
  fn run_sync_fallback_locked(&self, complete: bool) {
    let p = write(&self.inner.data).take_cleanup_parts();
    self.run_sync_fallback_cleanup(p, complete);
  }
  #[inline]
  fn has_pending_work(&self, d: &FiberData) -> bool {
    d.needs_restart || d.needs_reeval || d.pending_update.is_some() || (!self.inner.is_root && d.disposed && d.state != FiberState::Disposed)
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
    let mut d = write(&self.inner.data);
    if !d.disposed || d.state != FiberState::Disposed {
      d.disposed = true;
      self.set_state_locked(&mut d, FiberState::Disposed);
    }
  }
  #[inline]
  pub(super) fn ensure_derived_root_attached(&self) -> Result<(), CoreError> {
    let Some((ref root_weak, root_gen)) = self.inner.derived_root else {
      return Ok(());
    };
    if self.inner.derived_attached.load(Ordering::Acquire) {
      return Ok(());
    }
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
        d.parent_disposer = Some(pd.clone());
        self.inner.derived_attached.store(true, Ordering::Release);
        (false, false)
      }
    };
    if detach {
      pd.entry.detach_from_owner();
    }
    if err { Err(CoreError::Disposed) } else { Ok(()) }
  }
  #[inline]
  pub(super) fn attach_running_disposable(&self, ctx: &Context, disposer: InternalDisposer, label: EffectLabel, stale: bool) -> Result<Disposable, CoreError> {
    self.ensure_derived_root_attached()?;
    let mut d = write(&self.inner.data);
    self.ensure_running_gen_locked(&d, ctx.generation(), stale)?;
    Ok(self.push_internal_disposable(&mut d, disposer, Some(label)))
  }
  fn set_state_locked(&self, d: &mut FiberData, st: FiberState) -> bool {
    let ch = matches!(d.state, FiberState::Active | FiberState::Updating) != matches!(st, FiberState::Active | FiberState::Updating);
    d.state = st;
    self.sync_bits(d);
    ch
  }
  fn wake_withheld_contenders(&self, keys: Vec<(Arc<str>, RealmId)>) {
    keys.iter().for_each(|(name, realm)| self.inner.root.services.wake_contenders(name, *realm));
  }
  fn set_pending_reeval(&self, reeval: bool) {
    let withheld = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.needs_reeval |= reeval;
      self.set_state_locked(&mut d, FiberState::Pending);
      if reeval { Vec::new() } else { std::mem::take(&mut d.withheld_contender_keys) }
    };
    self.wake_withheld_contenders(withheld);
  }
  fn attach_disposable_locked(&self, d: &mut FiberData, gen_id: u64, entry: &Arc<EffectEntry>) -> bool {
    if d.is_running() && (self.inner.is_root || d.generation == gen_id) {
      lock(&entry.state).3 = Some(d.disposables.push_back(Arc::clone(entry)));
      true
    } else {
      false
    }
  }
  fn clear_driver_active(&self) -> bool {
    let mut d = write(&self.inner.data);
    let was = std::mem::replace(&mut d.driver_active, false);
    self.sync_bits(&d);
    was
  }
  fn spawn_drive(&self) {
    let f = self.clone();
    if tokio::runtime::Handle::try_current().map(|h| h.spawn(async move { f.drive().await })).is_err() && self.clear_driver_active() {
      self.inner.root.runtime.exit_work();
    }
  }
  fn notify_provisions_if(&self, notify: bool) {
    if notify {
      let provs: Vec<_> = read(&self.inner.data).provisions.values().cloned().collect();
      let svcs = &self.inner.root.services;
      for b in provs {
        if svcs.has_binding_id(&b.name, b.realm, b.id) {
          svcs.notify_service_change(&b.ctx, &b.name, b.realm);
        }
      }
    }
  }
  fn detach_provisions_from_providers(&self, provisions: &RealmMap<Arc<ServiceBinding>>) {
    if !provisions.is_empty() {
      provisions.values().for_each(|b| self.inner.root.bump_adm_service_hashed(b.name_hash));
      if !self.inner.is_root {
        let mut idx = write(&self.inner.root.components.providers);
        provisions.values().for_each(|b| idx.remove(self.id(), &b.name));
      }
    }
  }
  fn enter_task(&self) -> DropGuard<impl FnOnce() + 'static> {
    self.inner.active_tasks.fetch_add(1, Ordering::AcqRel);
    let inner = Arc::clone(&self.inner);
    DropGuard(Some(move || {
      if inner.active_tasks.fetch_sub(1, Ordering::AcqRel) == 1 {
        inner.tasks_notify.notify_waiters();
      }
    }))
  }
  #[inline]
  fn ensure_running_gen_locked(&self, d: &FiberData, gen_id: u64, stale_on_stopped: bool) -> Result<(), CoreError> {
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
    if self.is_derived_root_expired() {
      self.mark_derived_root_disposed();
      return Err(CoreError::Disposed);
    }
    let b = self.inner.state_bits.load(Ordering::Acquire);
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
  pub(crate) fn retry_contender(&self) {
    if !self.inner.is_root {
      self.poke_and_notify(|d| {
        if !d.disposed && matches!(d.failure, Some(CoreError::AlreadyRegistered { .. })) {
          (d.failure, d.needs_reeval, d.contender_retry) = (None, true, false);
          true
        } else {
          if !d.disposed {
            d.contender_retry |= d.state == FiberState::Loading;
          }
          false
        }
      });
    }
  }
  pub(crate) fn remove_provision(&self, b: &ServiceBinding, detach: Option<(Key, u64)>) {
    let removed = {
      let mut d = write(&self.inner.data);
      if let Some((k, _)) = detach.filter(|&(k, id)| d.disposables.get(k).is_some_and(|e| e.id == id)) {
        d.disposables.remove(k);
      }
      d.provisions.get(&b.name, b.realm).is_some_and(|c| c.id == b.id) && d.provisions.remove(&b.name, b.realm).is_some()
    };
    if removed {
      self.inner.root.bump_adm_service_hashed(b.name_hash);
      if !self.inner.is_root {
        write(&self.inner.root.components.providers).remove(self.id(), &b.name);
      }
    }
  }
  fn unregister_providers_and_watchers(&self, declared: &[String], rm: bool, base: Option<&Context>, old_inj: Option<&Inject>) {
    if !self.inner.is_root {
      if let Some((b, i)) = base.zip(old_inj) {
        self.inner.root.services.update_watchers(self, b, i, &Inject::empty());
      }
      if rm || !declared.is_empty() {
        let mut idx = write(&self.inner.root.components.providers);
        declared.iter().for_each(|svc| idx.remove(self.id(), svc));
        idx.fibers.remove(&self.id());
      }
    }
  }
  pub(crate) fn provides_in_realm(&self, name: &str, realm: RealmId) -> bool {
    let ctx = {
      let d = read(&self.inner.data);
      if d.provisions.contains(name, realm) {
        return true;
      } else if !d.runtime.as_ref().is_some_and(|rt| rt.provide.iter().any(|p| p == name)) {
        return false;
      }
      d.ctx.clone()
    };
    ctx.unwrap_or_else(|| self.ctx()).realm_id(name) == realm
  }
  pub(super) fn poke_and_notify(&self, f: impl FnOnce(&mut FiberData) -> bool) {
    let start = {
      let mut d = write(&self.inner.data);
      if !f(&mut d) {
        return;
      }
      d.requested += 1;
      let start = !std::mem::replace(&mut d.driver_active, true);
      self.sync_bits(&d);
      if start {
        self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
      }
      start
    };
    if start {
      self.spawn_drive();
    }
  }
  pub fn restart(&self) -> Result<(), CoreError> {
    let mut disp = false;
    self.poke_and_notify(|d| {
      disp = d.disposed;
      if disp {
        return false;
      }
      (d.failure, d.needs_restart, d.needs_reeval) = (None, true, true);
      true
    });
    if disp { Err(CoreError::Disposed) } else { Ok(()) }
  }
  pub fn signal(&self) -> AbortSignal {
    if self.ensure_derived_root_attached().is_err() {
      return AbortSignal { inner: AbortInner::new(true) };
    }
    let existing = {
      let d = read(&self.inner.data);
      if !d.is_running() { Some(AbortSignal { inner: AbortInner::new(true) }) } else { d.signal.clone() }
    };
    if let Some(sig) = existing {
      return sig;
    }
    let mut d = write(&self.inner.data);
    if !d.is_running() { AbortSignal { inner: AbortInner::new(true) } } else { d.signal.get_or_insert_with(|| AbortSignal { inner: AbortInner::new(false) }).clone() }
  }
  #[inline]
  fn finish_disposed_cleanup(&self, c: DisposedCleanup) {
    let (base, declared, rt_id, old_inject, pending_update, has_prov, contender_keys, withheld_contender_keys) = c;
    if old_inject.is_some() || has_prov {
      self.inner.root.bump_adm_structural();
    }
    drop(pending_update);
    if !contender_keys.is_empty() {
      self.inner.root.services.remove_contender(self.id(), &contender_keys);
    }
    if let Some(id) = rt_id {
      self.inner.root.components.prune_runtime_if_empty(id, None);
    }
    self.unregister_providers_and_watchers(&declared, has_prov, base.as_ref(), old_inject.as_deref());
    self.wake_withheld_contenders(withheld_contender_keys);
    self.notify_settle();
  }
  fn spawn_then_drive<F: Future<Output = ()> + Send + 'static>(&self, make: impl FnOnce(Fiber) -> F) -> bool {
    let f = self.clone();
    self.inner.root.runtime.try_spawn_work(move || {
      let (f2, fut) = (f.clone(), make(f));
      async move {
        fut.await;
        f2.drive().await;
      }
    })
  }
  #[inline(always)]
  fn drain_disposables_sync(&self, disposables: &mut Chain<Arc<EffectEntry>>, mode: &mut SyncMode<'_>) {
    while let Some(entry) = disposables.pop_back() {
      self.report_if_err(match Arc::try_unwrap(entry) {
        Ok(owned) if owned.disposed.load(Ordering::Relaxed) => Ok(()),
        Ok(owned) => EffectEntry::run_sync_steps(owned.id, crate::utils::lock::into_inner(owned.state), false, mode),
        Err(shared) => shared.dispose_sync_inner(false, mode),
      });
    }
  }
  fn run_sync_fallback_cleanup(&self, (signal, tasks_cancel, mut disposables, provisions, deps): CleanupParts, complete: bool) {
    if !provisions.is_empty() {
      self.detach_provisions_from_providers(&provisions);
      provisions.values().for_each(|b| _ = self.inner.root.services.unregister_binding(b, false));
    }
    signal.into_iter().chain(tasks_cancel).for_each(|sig| sig.trigger(None));
    self.drain_disposables_sync(&mut disposables, &mut SyncMode::Fallback);
    deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
    provisions.values().for_each(|b| self.inner.root.services.wake_contenders(&b.name, b.realm));
    complete.then(|| self.complete_disposed(true));
  }
  pub(super) fn dispose_sync_fallback(&self) {
    let parts = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return;
      } else if d.driver_active {
        (d.disposed, d.requested) = (true, d.requested + 1);
        return self.sync_bits(&d);
      }
      (d.disposed, d.needs_restart, d.needs_reeval, d.driver_active, d.parent_disposer) = (true, false, false, true, None);
      (d.requested += 1, self.set_state_locked(&mut d, FiberState::Unloading), d.take_cleanup_parts()).2
    };
    self.run_sync_fallback_cleanup(parts, true);
  }
  #[inline]
  fn finish_sync_driver_locked(&self, d: &mut FiberData) -> Option<bool> {
    if self.has_pending_work(d) && tokio::runtime::Handle::try_current().is_ok() {
      (self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel), Some(true)).1
    } else if d.disposed && d.state != FiberState::Disposed {
      (self.set_state_locked(d, FiberState::Unloading), Some(false)).1
    } else {
      ((d.driver_active, d.observed) = (false, d.requested), self.sync_bits(d), None).2
    }
  }
  #[inline]
  fn begin_apply_run(&self, d: &mut FiberData) -> (Context, AnyArc, Option<Arc<ComponentRuntime>>) {
    (d.generation, d.live, d.signal, d.failure) = (d.generation + 1, true, None, None);
    self.inner.generation.store(d.generation, Ordering::Release);
    let run_ctx = match d.ctx.as_mut() {
      Some(ex) if ex.generation() == d.generation => ex.clone(),
      Some(ex) => match Arc::get_mut(&mut ex.inner) {
        Some(i) => (i.generation = d.generation, ex.clone()).1,
        None => d.ctx.insert(self.make_ctx(d.generation)).clone(),
      },
      None => d.ctx.insert(self.make_ctx(d.generation)).clone(),
    };
    (self.set_state_locked(d, FiberState::Loading), (run_ctx, d.config.clone().unwrap_or_else(unit_arc), d.runtime.clone())).1
  }
  #[inline]
  fn push_internal_disposable(&self, d: &mut FiberData, disposer: InternalDisposer, label: Option<EffectLabel>) -> Disposable {
    let (ow, mut out, is_async) = (Some(Arc::downgrade(&self.inner)), None, !matches!(disposer, InternalDisposer::User(DisposerFn::Sync(_)) | InternalDisposer::EventHook { .. }));
    d.disposables.push_back_with(|key| {
      let e = EffectEntry::mk(is_async, Vec::new(), Some(disposer), label, ow, Some(key));
      (out = Some(Arc::clone(&e)), e).1
    });
    Disposable { entry: out.unwrap_or_else(|| EffectEntry::from_output(EffectOutput::None, None, None)) }
  }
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
      (d.tasks_cancel.get_or_insert_with(|| AbortSignal { inner: AbortInner::new(false) }).clone(), self.enter_task())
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
  fn record_failure(&self, err: CoreError) {
    let err = err.with_fiber(&self.name());
    let mut d = write(&self.inner.data);
    if d.disposed {
      return;
    }
    if std::mem::take(&mut d.contender_retry) && matches!(err, CoreError::AlreadyRegistered { .. }) {
      return (d.failure, d.needs_reeval) = (None, true);
    }
    d.failure = Some(err.clone());
    let withheld = std::mem::take(&mut d.withheld_contender_keys);
    self.set_state_locked(&mut d, FiberState::Failed);
    drop(d);
    self.wake_withheld_contenders(withheld);
    self.ctx().report_error(err);
  }
  pub fn snapshot(&self) -> FiberSnapshot {
    if self.is_derived_root_expired() {
      return FiberSnapshot::Disposed;
    }
    let (state, reason, pi) = {
      let d = read(&self.inner.data);
      (d.state, d.failure.as_ref().map(ToString::to_string), (d.state == FiberState::Pending).then(|| (d.ctx.clone(), d.generation, d.inject.clone())))
    };
    match state {
      FiberState::Pending => {
        let (ctx_opt, gid, inj) = pi.unwrap_or((None, self.generation(), None));
        let base = ctx_opt.unwrap_or_else(|| self.make_ctx(gid));
        FiberSnapshot::Pending {
          missing: inj
            .as_deref()
            .map_or_else(Vec::new, |i| i.names_by(true).filter(|dep| self.inner.root.services.lookup_slot(dep, base.realm_id(dep), &base, true).is_none()).map(str::to_owned).collect()),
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
  pub(super) fn effect_with_entry<F: FnOnce() -> Result<Arc<EffectEntry>, CoreError>>(&self, ctx: &Context, setup: F) -> Result<Disposable, CoreError> {
    self.ensure_derived_root_attached()?;
    self.assert_running_generation(ctx.generation())?;
    let entry = setup()?;
    let stale_gen = {
      let mut d = write(&self.inner.data);
      (!self.attach_disposable_locked(&mut d, ctx.generation(), &entry)).then_some(d.generation)
    };
    if let Some(cur) = stale_gen {
      if !entry.is_sync_disposable(None) {
        let f = self.clone();
        self.inner.root.runtime.spawn(Box::pin(async move {
          if let Some(p) = entry.take_if_undisposed(true) {
            let _done = entry.done_guard();
            f.report_if_err(EffectEntry::run_async_parts(entry.id, p, true, None).await);
          }
        }));
      } else {
        self.report_if_err(entry.dispose_sync_inner(true, &mut SyncMode::Strict));
      }
      return Err(CoreError::StaleContext { expected: cur, actual: ctx.generation() });
    }
    Ok(Disposable { entry })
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
        write(&f.inner.data).parent_disposer.take().into_iter().for_each(|pd| pd.entry.detach_from_owner());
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
    let (has_prov, pending_update, contender_keys, withheld_contender_keys) =
      (std::mem::take(&mut d.has_provider_entry), d.pending_update.take(), std::mem::take(&mut d.contender_keys), std::mem::take(&mut d.withheld_contender_keys));
    self.set_state_locked(d, FiberState::Disposed);
    let (base, declared, rt_id, old_inject) = if self.inner.is_root {
      (None, Vec::new(), None, None)
    } else {
      let (decl, old_inj) = (d.runtime.as_ref().map(|r| r.provide.clone()).unwrap_or_default(), d.inject.take().filter(|i| !i.is_empty()));
      let base = old_inj.as_ref().map(|_| d.ctx.take().unwrap_or_else(|| self.make_ctx(d.generation)));
      (d.config, d.ctx, d.failure) = (None, None, None);
      let rt_id = d.runtime.take().and_then(|r| r.remove_fiber(self.id()).then_some(r.id));
      (base, decl, rt_id, old_inj)
    };
    (base, declared, rt_id, old_inject, pending_update, has_prov, contender_keys, withheld_contender_keys)
  }
  fn take_inline_driver(&self) -> Option<BoxFuture<'_, ()>> {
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
    ok.then(|| Box::pin(self.drive()) as BoxFuture<'_, ()>)
  }
  async fn wait_settle(&self, pred: impl FnMut() -> bool) {
    let w = &self.inner.settle_waiters;
    w.fetch_add(1, Ordering::AcqRel);
    let _g = DropGuard(Some(|| _ = w.fetch_sub(1, Ordering::AcqRel)));
    self.inner.root.runtime.wait_until(&self.inner.settle_notify, pred).await;
  }
  pub async fn await_active(&self) -> Result<(), CoreError> {
    if (self.inner.state_bits.load(Ordering::Acquire) & 0x3f) == FiberState::Active as u8 {
      return Ok(());
    }
    match self.settle().await {
      FiberSnapshot::Active => Ok(()),
      FiberSnapshot::Failed { reason } => Err(read(&self.inner.data).failure.clone().unwrap_or(CoreError::Custom(reason))),
      FiberSnapshot::Pending { missing } => Err(CoreError::Pending(missing)),
      FiberSnapshot::Disposed => Err(CoreError::Disposed),
      _ => Err(CoreError::NotRunning),
    }
  }
  async fn handle_apply_outcome(&self, run_gen: u64, rt: &ComponentRuntime, res: Result<EffectOutput, CoreError>) {
    match self.commit_apply_result(run_gen, rt, res, false).0 {
      Some(Ok(entry)) => self.dispose_effect_entry(entry, || self.deadline(false)).await.into_iter().for_each(|e| self.ctx().report_error(e)),
      Some(Err((err, cleanup))) => {
        if cleanup {
          _ = self.cleanup_effects_and_deps(false).await;
        }
        self.record_failure(err);
      }
      None => {}
    }
  }
  async fn execute_committed_apply(&self, run_ctx: Context, config: AnyArc, runtime: Option<Arc<ComponentRuntime>>) {
    let Some(rt) = runtime else {
      return self.notify_provisions_if(self.set_state_locked(&mut write(&self.inner.data), FiberState::Active));
    };
    let run_gen = run_ctx.generation();
    let res = match &rt.executor {
      ComponentExecutor::Sync(f) => {
        let _g = push_active_apply(self);
        catch_sync("component apply", || f(run_ctx, config))
      }
      ComponentExecutor::Async(exec) => {
        scope_active_apply(self, run_before(self.deadline(true), catch_async_res("component apply", || exec(run_ctx.clone(), config)))).await.unwrap_or_else(|d| Err(self.timeout_err("apply", d)))
      }
    };
    self.handle_apply_outcome(run_gen, &rt, res).await;
  }
  fn commit_apply_result(&self, run_gen: u64, rt: &ComponentRuntime, res: Result<EffectOutput, CoreError>, finish_sync: bool) -> (ApplyOutcome, Option<bool>) {
    match res {
      Ok(output) => {
        if !matches!(output, EffectOutput::None) {
          let entry = EffectEntry::from_output(output, Some(EffectLabel::Borrowed("component")), Some(Arc::downgrade(&self.inner)));
          if !self.attach_disposable_locked(&mut write(&self.inner.data), run_gen, &entry) {
            return (Some(Ok(entry)), None);
          }
        }
        if !rt.provide.is_empty() {
          let missing: Vec<_> = {
            let d = read(&self.inner.data);
            if d.disposed { Vec::new() } else { rt.provide.iter().filter(|p| !d.provisions.contains_name(p)).cloned().collect() }
          };
          if !missing.is_empty() {
            return (Some(Err((CoreError::custom(format!("component `{}` did not provide declared service(s): {}", self.name(), missing.join(", "))), true))), None);
          }
        }
        let (notify, finish, withheld) = {
          let mut d = write(&self.inner.data);
          let mut withheld = Vec::new();
          let active = !d.disposed && !d.needs_restart && {
            d.contender_retry = false;
            withheld = std::mem::take(&mut d.withheld_contender_keys);
            self.set_state_locked(&mut d, FiberState::Active)
          };
          (active && !d.provisions.is_empty(), if finish_sync { self.finish_sync_driver_locked(&mut d) } else { None }, withheld)
        };
        self.wake_withheld_contenders(withheld);
        self.notify_provisions_if(notify);
        (None, finish)
      }
      Err(err) => {
        let (disposed, cleanup, finish) = {
          let mut d = write(&self.inner.data);
          let c = !(d.disposables.is_empty() && d.signal.is_none() && d.tasks_cancel.is_none() && d.provisions.is_empty() && d.dependencies.is_empty())
            || self.inner.active_tasks.load(Ordering::Acquire) > 0;
          (!d.disposed && !c).then(|| d.live = false);
          (d.disposed, c, (d.disposed && finish_sync).then(|| self.finish_sync_driver_locked(&mut d)).flatten())
        };
        if disposed { (None, finish) } else { (Some(Err((err, cleanup))), None) }
      }
    }
  }
  pub(crate) fn finish_mount(&self, fiber_ctx: Context, parent_disposer: Disposable) {
    let fast_setup = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      (d.ctx, d.parent_disposer) = (Some(fiber_ctx), Some(parent_disposer));
      (d.inject.is_none() && !d.driver_active && d.runtime.is_some())
        .then(|| {
          d.driver_active = true;
          let (run_ctx, config, rt) = self.begin_apply_run(&mut d);
          rt.map(|rt| (run_ctx, config, rt))
        })
        .flatten()
    };
    let Some((run_ctx, config, rt)) = fast_setup else {
      return self.poke_and_notify(|d| !d.disposed && (d.needs_reeval = true, true).1);
    };
    let run_gen = run_ctx.generation();
    let res = match &rt.executor {
      ComponentExecutor::Sync(f) => {
        let _g = push_active_apply(self);
        catch_sync("component apply", || f(run_ctx, config))
      }
      ComponentExecutor::Async(exec) => {
        let polled = {
          let _g = push_active_apply(self);
          catch_sync("component apply", || Ok(exec(run_ctx, config))).and_then(|mut fut| {
            match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(&mut TaskContext::from_waker(Waker::noop())))) {
              Ok(Poll::Ready(r)) => Ok(Ok(r)),
              Ok(Poll::Pending) => Ok(Err(fut)),
              Err(p) => Err(CoreError::from_panic(p, "component apply")),
            }
          })
        };
        match polled {
          Err(e) => Err(e),
          Ok(Ok(r)) => r,
          Ok(Err(fut)) => {
            let rt_c = Arc::clone(&rt);
            if self.spawn_then_drive(move |f| async move {
              let r = scope_active_apply(&f, run_before(f.deadline(true), AssertUnwindSafe(fut).catch_unwind()))
                .await
                .map_or_else(|d| Err(f.timeout_err("apply", d)), |r| r.unwrap_or_else(|p| Err(CoreError::from_panic(p, "component apply"))));
              f.handle_apply_outcome(run_gen, &rt_c, r).await;
            }) {
              return;
            }
            Err(CoreError::custom("async component apply requires an active Tokio runtime"))
          }
        }
      }
    };
    let finish = match self.commit_apply_result(run_gen, &rt, res, true) {
      (None, finish) => finish,
      (Some(Ok(entry)), _) => {
        let e = Arc::clone(&entry);
        if self.spawn_then_drive(move |f| async move { f.dispose_effect_entry(e, || f.deadline(false)).await.into_iter().for_each(|e| f.ctx().report_error(e)) }) {
          return;
        }
        self.report_if_err(entry.dispose_sync_inner(true, &mut SyncMode::Fallback));
        self.finish_sync_driver_locked(&mut write(&self.inner.data))
      }
      (Some(Err((err, cleanup))), _) => {
        if cleanup {
          let ec = err.clone();
          if self.spawn_then_drive(move |f| async move { (_ = f.cleanup_effects_and_deps(false).await, f.record_failure(ec)).0 }) {
            return;
          }
          self.run_sync_fallback_locked(false);
        }
        self.record_failure(err);
        self.finish_sync_driver_locked(&mut write(&self.inner.data))
      }
    };
    match finish {
      Some(true) => self.spawn_drive(),
      Some(false) => self.run_sync_fallback_locked(true),
      None => self.notify_settle(),
    }
  }
  pub(crate) fn attach_provider(&self, ctx: &Context, svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding>, label: EffectLabel) -> Result<Disposable, CoreError> {
    self.ensure_derived_root_attached()?;
    let (n, r, h) = (Arc::clone(&binding.name), binding.realm, binding.name_hash);
    let (inserted, disp) = {
      let mut d = write(&self.inner.data);
      self.ensure_running_gen_locked(&d, ctx.generation(), true)?;
      let inserted = d.provisions.insert(Arc::clone(&n), r, Arc::clone(&binding)).is_none();
      (!d.withheld_contender_keys.is_empty()).then(|| d.withheld_contender_keys.retain(|(kn, kr)| !(*kr == r && kn.as_ref() == n.as_ref())));
      d.has_provider_entry |= inserted && !self.inner.is_root;
      (inserted, self.push_internal_disposable(&mut d, InternalDisposer::Provider { svcs, binding }, Some(label)))
    };
    if inserted {
      (!self.inner.is_root).then(|| write(&self.inner.root.components.providers).add(self, &n));
      self.inner.root.bump_adm_service_hashed(h);
    }
    Ok(disp)
  }
  pub fn on_update<F: Fn(AnyArc, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    let (ctx, inner, handler): (_, _, UpdateHookFn) = (self.ctx(), Arc::clone(&self.inner), Arc::new(l));
    self.effect_in_context(
      &ctx,
      move || {
        let entry = Arc::new((AtomicBool::new(true), handler));
        let (key, inner_d) = (write(&inner.data).update_hooks.push_back(Arc::clone(&entry)), Arc::clone(&inner));
        Ok(EffectOutput::sync(move || Ok(_ = entry.0.swap(false, Ordering::AcqRel).then(|| write(&inner_d.data).update_hooks.remove(key)))))
      },
      Some("update"),
    )
  }
  pub fn update(&self, config: AnyArc) -> BoxFuture<'static, Result<(), CoreError>> {
    let ((tx, rx), mut disposed, mut superseded) = (oneshot::channel(), false, None);
    self.poke_and_notify(|d| {
      disposed = d.disposed;
      !disposed && (superseded = d.pending_update.replace((config, tx)), true).1
    });
    if disposed {
      return Box::pin(ready(Err(CoreError::Disposed)));
    }
    _ = superseded.map(|(_, reply)| reply.send(Err(CoreError::custom("update superseded before it was accepted"))));
    let fiber = self.clone();
    Box::pin(async move {
      if let Some(fut) = fiber.take_inline_driver() {
        fut.await;
      }
      rx.await.unwrap_or(Err(CoreError::Disposed))
    })
  }
  pub(super) fn try_dispose_sync_into(&self, detach_parent: bool, prechecked: bool) -> bool {
    let (parent_disp, signal, tasks_cancel, mut disposables, deps, fast_cleanup) = {
      let mut d = write(&self.inner.data);
      if d.state == FiberState::Disposed {
        return true;
      }
      if !self.can_dispose_sync_locked(&d, (!prechecked).then_some(0)) {
        return false;
      }
      (d.disposed, d.needs_restart, d.needs_reeval, d.live, d.requested) = (true, false, false, false, d.requested + 1);
      d.optional_ids.clear();
      let parent_disp = detach_parent.then(|| d.parent_disposer.take()).flatten();
      let (signal, tasks_cancel, disposables, deps) = (d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.dependencies));
      let fast = if disposables.is_empty() && signal.is_none() {
        Some(self.extract_disposed_locked(&mut d, true))
      } else {
        (d.driver_active = true, self.set_state_locked(&mut d, FiberState::Unloading), None).2
      };
      (parent_disp, signal, tasks_cancel, disposables, deps, fast)
    };
    parent_disp.into_iter().for_each(|pd| pd.entry.detach_from_owner());
    drop(tasks_cancel);
    deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
    if let Some(cleanup) = fast_cleanup {
      return (self.finish_disposed_cleanup(cleanup), true).1;
    }
    signal.into_iter().for_each(|s| s.trigger(None));
    let mut deferred = Vec::new();
    self.drain_disposables_sync(&mut disposables, &mut SyncMode::Defer(&mut deferred));
    if !deferred.is_empty() {
      if let Ok(h) = tokio::runtime::Handle::try_current() {
        self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
        h.spawn({
          let fiber = self.clone();
          async move {
            let _guard = DropGuard(Some(move || (fiber.complete_disposed(true), fiber.inner.root.runtime.exit_work()).0));
            for child in deferred {
              child.mark_disposed_and_cleanup().await;
            }
          }
        });
        return false;
      }
      deferred.into_iter().for_each(|c| c.dispose_sync_fallback());
    }
    (self.complete_disposed(true), true).1
  }
  pub(crate) fn replace_runtime(&self, runtime: Arc<ComponentRuntime>, inject: Arc<Inject>) {
    let (base, new_inject) = (self.ctx(), Arc::clone(&inject));
    let (old_rt, old_inject) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        return;
      }
      d.has_provider_entry |= !runtime.provide.is_empty();
      (d.runtime.replace(Arc::clone(&runtime)), std::mem::replace(&mut d.inject, (!inject.is_empty()).then_some(inject)))
    };
    self.inner.root.bump_adm_structural();
    if let Some(old) = old_rt.as_ref().filter(|old| !Arc::ptr_eq(old, &runtime)) {
      old.remove_fiber(self.id());
      runtime.add_fiber(self.clone());
    }
    if !self.inner.is_root {
      let old_provs = old_rt.as_ref().map_or(&[][..], |r| r.provide.as_slice());
      if old_provs != runtime.provide.as_slice() {
        let mut idx = write(&self.inner.root.components.providers);
        old_provs.iter().for_each(|svc| idx.remove(self.id(), svc));
        runtime.provide.iter().for_each(|svc| idx.add(self, svc));
      }
      let empty = empty_inject();
      self.inner.root.services.update_watchers(self, &base, old_inject.as_deref().unwrap_or(&empty), &new_inject);
    }
    if read(&self.inner.data).disposed {
      runtime.remove_fiber(self.id()).then(|| self.inner.root.components.prune_runtime_if_empty(runtime.id, Some(&runtime)));
      old_rt.as_ref().filter(|old| !Arc::ptr_eq(old, &runtime)).into_iter().for_each(|old| self.inner.root.components.prune_runtime_if_empty(old.id, Some(old)));
      return self.unregister_providers_and_watchers(&runtime.provide, true, Some(&base), Some(&new_inject));
    }
    _ = self.restart();
  }
  pub async fn settle(&self) -> FiberSnapshot {
    if let Some(fut) = self.take_inline_driver() {
      fut.await;
    }
    let target = {
      let d = read(&self.inner.data);
      if !d.is_busy() && (!d.disposed || d.state == FiberState::Disposed) {
        return self.snapshot();
      }
      d.requested
    };
    self
      .wait_settle(|| {
        let d = read(&self.inner.data);
        (d.observed >= target && !d.driver_active) || d.state == FiberState::Disposed
      })
      .await;
    self.snapshot()
  }
  async fn dispose_effect_entry(&self, entry: Arc<EffectEntry>, get_deadline: impl FnOnce() -> Deadline) -> Option<CoreError> {
    if entry.is_sync_disposable(None) {
      self.report_if_err(entry.dispose_sync_inner(false, &mut SyncMode::Strict));
      return None;
    }
    let Some(p) = entry.take_if_undisposed(true) else {
      return run_before(get_deadline(), entry.wait_done()).await.err().map(|d| self.timeout_err("dispose", d));
    };
    let _done = entry.done_guard();
    match run_before(get_deadline(), EffectEntry::run_async_parts(entry.id, p, false, None)).await {
      Ok(r) => {
        self.report_if_err(r);
        None
      }
      Err(d) => Some(self.timeout_err("dispose", d)),
    }
  }
  async fn cleanup_effects_and_deps(&self, notify: bool) -> Result<(), CoreError> {
    let (signal, tasks_cancel, mut disposables, provisions, fast_deps) = {
      let mut d = write(&self.inner.data);
      if !self.inner.is_root {
        self.set_state_locked(&mut d, FiberState::Unloading);
      }
      let (signal, tasks_cancel, disposables, provisions) = (d.signal.take(), d.tasks_cancel.take(), std::mem::take(&mut d.disposables), std::mem::take(&mut d.provisions));
      let fast_deps = (signal.is_none() && tasks_cancel.is_none() && disposables.is_empty() && provisions.is_empty() && self.inner.active_tasks.load(Ordering::Acquire) == 0)
        .then(|| ((d.live = false, d.optional_ids.clear()), std::mem::take(&mut d.dependencies)).1);
      (signal, tasks_cancel, disposables, provisions, fast_deps)
    };
    if let Some(deps) = fast_deps {
      return (deps.into_values().for_each(|dep| dep.remove_dependent(self.id())), Ok(())).1;
    }
    self.detach_provisions_from_providers(&provisions);
    signal.into_iter().for_each(|s| s.trigger(None));
    let (mut deadline, mut timeout_err): (Option<Deadline>, Option<CoreError>) = (None, None);
    let mut get_deadline = || *deadline.get_or_insert_with(|| self.deadline(false));
    if self.inner.active_tasks.load(Ordering::Acquire) > 0
      && let Err(d) = run_before(get_deadline(), self.inner.root.runtime.wait_until(&self.inner.tasks_notify, || self.inner.active_tasks.load(Ordering::Acquire) == 0)).await
    {
      tasks_cancel.into_iter().for_each(|c| c.trigger(None));
      timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
    }
    provisions.values().for_each(|b| _ = self.inner.root.services.unregister_binding(b, notify));
    for b in provisions.values() {
      if let Err(d) = run_before(get_deadline(), b.wait_dependents_empty()).await {
        timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
        break;
      }
    }
    while let Some(entry) = disposables.pop_back() {
      self.dispose_effect_entry(entry, &mut get_deadline).await.map(|err| timeout_err.get_or_insert(err));
    }
    let deps = {
      let mut d = write(&self.inner.data);
      ((d.live, d.optional_ids) = (false, Vec::new()), std::mem::take(&mut d.dependencies)).1
    };
    deps.into_values().for_each(|dep| dep.remove_dependent(self.id()));
    if !provisions.is_empty() {
      let wake_now = FiberState::is_disposed_bits(self.inner.state_bits.load(Ordering::Acquire)) || {
        let mut d = write(&self.inner.data);
        d.disposed || (provisions.values().map(|b| (Arc::clone(&b.name), b.realm)).for_each(|k| _ = (!d.withheld_contender_keys.contains(&k)).then(|| d.withheld_contender_keys.push(k))), false).1
      };
      wake_now.then(|| provisions.values().for_each(|b| self.inner.root.services.wake_contenders(&b.name, b.realm)));
    }
    timeout_err.map_or(Ok(()), Err)
  }
  pub(super) async fn mark_disposed_and_cleanup(&self) {
    if !self.inner.is_root && self.try_dispose_sync_into(false, false) {
      return;
    }
    let (in_apply, mut signal) = (in_active_apply(self), None);
    self.poke_and_notify(|d| {
      if d.state == FiberState::Disposed || (std::mem::replace(&mut d.disposed, true) && d.driver_active) {
        return false;
      }
      self.sync_bits(d);
      signal = d.signal.take();
      true
    });
    signal.into_iter().for_each(|s| s.trigger(None));
    if !in_apply {
      if let Some(fut) = self.take_inline_driver() {
        fut.await;
      }
      self.wait_settle(|| self.state() == FiberState::Disposed).await;
    }
  }
  async fn drive(&self) {
    let fiber = self.clone();
    let mut guard = DropGuard(Some(move || _ = fiber.clear_driver_active().then(|| (fiber.inner.root.runtime.exit_work(), fiber.notify_settle()))));
    while self.run_steps(false).await {
      if let Some((config, reply)) = { write(&self.inner.data).pending_update.take() } {
        let res = self.run_update(config).await;
        self.run_steps(true).await;
        _ = reply.send(res.and_then(|()| self.fiber_outcome()));
      }
    }
    guard.0 = None;
  }
  async fn run_steps(&self, after_update: bool) -> bool {
    loop {
      let (action, wake) = {
        let mut d = write(&self.inner.data);
        (after_update && self.inner.is_root).then(|| d.needs_reeval = false);
        let action = match (d.needs_restart || (!self.inner.is_root && d.disposed && d.state != FiberState::Disposed), !self.inner.is_root && d.disposed, !after_update && d.pending_update.is_some()) {
          (true, _, _) => 0u8,
          (_, true, _) => 4,
          (_, _, true) => 3,
          _ if self.inner.is_root || d.failure.is_some() || !d.needs_reeval => 4,
          _ => 1 + u8::from(!d.live),
        };
        let wake = !after_update && action == 4;
        if wake {
          std::mem::replace(&mut d.driver_active, false).then(|| self.inner.root.runtime.exit_work());
          d.observed = d.requested;
          self.sync_bits(&d);
        }
        (action, wake)
      };
      wake.then(|| self.notify_settle());
      match action {
        0 => self.step_stop().await,
        1 | 2 => self.step_eval(action == 1).await,
        3 => return true,
        _ => return false,
      }
    }
  }
  async fn step_stop(&self) {
    if self.inner.is_root {
      write(&self.inner.data).needs_restart = false;
      self.report_if_err(self.cleanup_effects_and_deps(true).await);
      let mut d = write(&self.inner.data);
      d.generation += 1;
      return self.inner.generation.store(d.generation, Ordering::Release);
    }
    let (disposed, was_restart, was_ready) = {
      let mut d = write(&self.inner.data);
      let w = std::mem::replace(&mut d.needs_restart, false);
      d.needs_reeval = false;
      (d.disposed, w, self.set_state_locked(&mut d, FiberState::Unloading))
    };
    match (self.cleanup_effects_and_deps(was_ready).await, disposed || read(&self.inner.data).disposed) {
      (res, true) => (self.report_if_err(res), self.complete_disposed(false)).0,
      (Err(e), false) if was_restart => self.record_failure(e),
      (Err(e), false) => (self.ctx().report_error(e), self.set_pending_reeval(false)).0,
      (Ok(()), false) => self.set_pending_reeval(was_restart),
    }
  }
  async fn unload_cleanup(&self) -> Result<(), CoreError> {
    let w = self.set_state_locked(&mut write(&self.inner.data), FiberState::Unloading);
    self.cleanup_effects_and_deps(w).await
  }
  async fn step_eval(&self, is_live: bool) {
    let resolved_inj = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      match (&d.inject, is_live) {
        (None, false) => Err((!d.disposed).then(|| ((d.optional_ids.clear(), d.dependencies.clear()), self.begin_apply_run(&mut d)).1)),
        (None, true) if d.dependencies.is_empty() && d.optional_ids.is_empty() => {
          let notify = d.state == FiberState::Loading && !d.disposed && self.set_state_locked(&mut d, FiberState::Active);
          drop(d);
          return self.notify_provisions_if(notify);
        }
        (inj, _) => Ok(inj.clone().unwrap_or_else(empty_inject)),
      }
    };
    let inject = match resolved_inj {
      Err(None) => return,
      Err(Some((c, cfg, rt))) => return self.execute_committed_apply(c, cfg, rt).await,
      Ok(inj) => inj,
    };
    let base = self.ctx();
    let resolve = |dep: &str| {
      let realm = base.realm_id(dep);
      self.inner.root.services.lookup_slot(dep, realm, &base, true).map(|b| (Arc::from(dep), realm, b))
    };
    let Some(mut res) = inject.names_by(true).map(resolve).collect::<Option<Vec<_>>>() else {
      if is_live {
        self.report_if_err(self.unload_cleanup().await);
      }
      return self.set_pending_reeval(false);
    };
    let opt_resolved: Vec<_> = inject.names_by(false).map(|dep| (dep.to_owned(), resolve(dep))).collect();
    let opt_ids: Vec<_> = opt_resolved.iter().map(|(n, o)| (n.clone(), o.as_ref().map(|(_, _, c)| c.ids()))).collect();
    if !is_live {
      if FiberState::is_disposed_bits(self.inner.state_bits.load(Ordering::Acquire)) {
        return;
      }
      res.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
      for (i, (_, _, chain)) in res.iter().enumerate() {
        for (j, dep) in chain.iter().enumerate() {
          if !dep.try_add_dependent(self, &self.inner.root.services) {
            chain.iter().take(j).for_each(|h| h.remove_dependent(self.id()));
            res[..i].iter().for_each(|(_, _, c)| c.remove_dependent(self.id()));
            return self.set_pending_reeval(true);
          }
        }
      }
      let committed = {
        let mut d = write(&self.inner.data);
        (!d.disposed).then(|| {
          (d.optional_ids, d.dependencies) = (opt_ids, RealmMap::default());
          res.drain(..).for_each(|(n, r, dep)| _ = d.dependencies.insert(n, r, dep));
          self.begin_apply_run(&mut d)
        })
      };
      return match committed {
        Some((c, cfg, rt)) => self.execute_committed_apply(c, cfg, rt).await,
        None => res.into_iter().for_each(|(_, _, c)| c.remove_dependent(self.id())),
      };
    }
    let changed = {
      let d = read(&self.inner.data);
      res.iter().any(|(n, r, c)| d.dependencies.get(n, *r).is_none_or(|cur| cur.ids() != c.ids())) || d.optional_ids != opt_ids
    };
    if changed {
      match self.unload_cleanup().await {
        Err(e) => self.record_failure(e),
        Ok(()) => self.set_pending_reeval(true),
      }
    } else {
      let keep: FastSet<u64> =
        res.iter().flat_map(|(_, _, c)| c.iter().map(|b| b.id)).chain(opt_resolved.iter().filter_map(|(_, o)| o.as_ref()).flat_map(|(_, _, c)| c.iter().map(|b| b.id))).collect();
      let mut dropped = Vec::new();
      let notify = {
        let mut d = write(&self.inner.data);
        d.dependencies.retain(|chain| chain.iter().all(|b| keep.contains(&b.id)) || (dropped.push(chain.clone()), false).1);
        d.state == FiberState::Loading && !d.disposed && self.set_state_locked(&mut d, FiberState::Active)
      };
      dropped.into_iter().flat_map(|c| c.iter().cloned().collect::<Vec<_>>()).filter(|dep| !keep.contains(&dep.id)).for_each(|dep| dep.remove_dependent(self.id()));
      self.notify_provisions_if(notify);
    }
  }
  async fn run_update(&self, to_commit: AnyArc) -> Result<(), CoreError> {
    let hooks: Vec<Arc<UpdateHookEntry>> = {
      let d = read(&self.inner.data);
      if d.disposed {
        return Err(CoreError::Disposed);
      }
      if d.state == FiberState::Active { d.update_hooks.iter().map(|(_, e)| Arc::clone(e)).collect() } else { Vec::new() }
    };
    let restart = |f: Fiber, cfg: AnyArc| async move {
      {
        let mut d = write(&f.inner.data);
        d.config = Some(cfg);
        if f.inner.is_root {
          return (f.set_state_locked(&mut d, FiberState::Active), Ok(())).1;
        }
        (d.failure, d.needs_restart, d.needs_reeval) = (None, true, true);
      }
      f.step_stop().await;
      f.run_steps(true).await;
      f.fiber_outcome()
    };
    if hooks.is_empty() {
      return restart(self.clone(), to_commit).await;
    }
    self.set_state_locked(&mut write(&self.inner.data), FiberState::Updating);
    let (f_in, cfg_in, restarted, cfg_run) = (self.clone(), Arc::clone(&to_commit), Arc::new(AtomicBool::new(false)), Arc::clone(&to_commit));
    let r_in = Arc::clone(&restarted);
    let cascade = run_cascade(
      Arc::from(hooks),
      "update",
      move |entry: &Arc<UpdateHookEntry>, make_next| {
        entry.0.load(Ordering::Acquire).then(|| {
          let (entry, cfg, next) = (Arc::clone(entry), Arc::clone(&cfg_run), make_next());
          catch_async_call("update", move || (entry.1)(cfg, next))
        })
      },
      move || {
        let (f_in, cfg_in, r_in) = (f_in.clone(), Arc::clone(&cfg_in), Arc::clone(&r_in));
        Box::pin(async move { (r_in.store(true, Ordering::SeqCst), restart(f_in, cfg_in).await).1 }) as BoxFuture<'static, Result<(), CoreError>>
      },
    );
    let res = scope_active_apply(self, cascade).await;
    if !restarted.load(Ordering::SeqCst) {
      let mut d = write(&self.inner.data);
      res.is_ok().then(|| d.config = Some(to_commit));
      (!d.disposed && d.state == FiberState::Updating).then(|| self.set_state_locked(&mut d, FiberState::Active));
    }
    res
  }
}

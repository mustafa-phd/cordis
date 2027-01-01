use super::{
  disposable::{Deadline, DeferredCleanup, EffectEntry, EffectOutput, SyncMode, in_active_apply, push_active_apply, run_before, scope_active_apply},
  state::{ApplyOutcome, CleanupParts, DisposableSlot, Fiber, FiberData, FiberState, ParentDisposer, UpdateHookEntry, release_combined_lease_backrefs},
};
use crate::{
  component::{ComponentExecutor, ComponentRuntime},
  context::Context,
  events::run_cascade,
  reflect::{Inject, RealmId, empty_inject},
  service::{BindingChain, BindingChainIds, ReservedSlot, ServiceBinding},
  utils::{
    AbortSignal, AnyArc, Chain, CoreError, DropGuard, RealmMap, catch_async_call, catch_async_res, catch_sync,
    lock::{read, write},
    unit_arc,
  },
};
use futures_util::future::BoxFuture;
use std::{
  future::Future,
  sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
  },
};

struct ApplyRun {
  ctx: Context,
  config: AnyArc,
  runtime: Option<Arc<ComponentRuntime>>,
  epoch: u64,
}

enum SyncDriverFinish {
  Spawn(tokio::runtime::Handle),
  SyncFallbackDispose,
  NotifySettle,
}

impl Fiber {
  #[inline]
  pub(crate) fn mount_child_on(&self, parent_ctx: &Context, fiber_ctx: Context, fast_loading: Option<(AnyArc, Arc<ComponentRuntime>)>, on_attached: impl FnOnce(&Context)) -> Result<(), CoreError> {
    let parent_disposer = parent_ctx.fiber().attach_child_fiber(parent_ctx, self.clone())?;
    on_attached(&fiber_ctx);
    self.finish_mount(fiber_ctx, parent_disposer, fast_loading);
    Ok(())
  }
  fn dispatch_sync_driver_finish(&self, finish: SyncDriverFinish) {
    match finish {
      SyncDriverFinish::Spawn(h) => self.spawn_drive_on(&h),
      SyncDriverFinish::SyncFallbackDispose => self.run_sync_fallback_locked(true),
      SyncDriverFinish::NotifySettle => self.notify_settle(),
    }
  }
  fn wake_provision_contenders(&self, provisions: &RealmMap<Arc<ServiceBinding>>, released_res: &[(Arc<str>, RealmId)]) {
    provisions.values().for_each(|b| {
      let key = b.key_info();
      self.inner.root.services.wake_contenders(key.name, key.realm);
    });
    released_res.iter().for_each(|(name, realm)| self.inner.root.services.wake_contenders(name, *realm));
  }
  fn run_sync_fallback_locked(&self, complete: bool) {
    let p = write(&self.inner.data).take_cleanup_parts();
    self.run_sync_fallback_cleanup(p, complete);
  }
  fn spawn_then_drive<F: Future<Output = ()> + Send + 'static>(&self, make: impl FnOnce(Fiber) -> F) -> bool {
    let f = self.clone();
    self.inner.root.runtime.try_spawn_work(move || {
      let (f2, mut guard, fut) = (f.clone(), f.driver_guard(), make(f));
      async move {
        fut.await;
        f2.drive_with_guard(&mut guard).await;
      }
    })
  }
  #[inline(always)]
  pub(super) fn drain_disposables_sync(&self, disposables: &mut Chain<DisposableSlot>, mode: &mut SyncMode<'_>) {
    while let Some(slot) = disposables.pop_back() {
      match slot {
        DisposableSlot::Entry(entry) => self.report_if_err(match Arc::try_unwrap(entry) {
          Ok(owned) if owned.disposed.load(Ordering::Relaxed) => Ok(()),
          Ok(owned) => EffectEntry::run_sync_steps(owned.id, crate::utils::lock::into_inner(owned.state), false, mode, None, &mut None),
          Err(shared) => shared.dispose_sync_inner(false, mode),
        }),
        DisposableSlot::Child(child) => match mode {
          SyncMode::Defer(deferred) if !child.try_dispose_sync_into(false, true) => deferred.push(DeferredCleanup::Fiber(child)),
          SyncMode::Fallback => child.dispose_sync_fallback(),
          _ => {}
        },
      }
    }
  }
  fn run_sync_fallback_cleanup(&self, CleanupParts { signal, tasks_cancel, mut disposables, provisions, reserved_provisions, combined_leases }: CleanupParts, complete: bool) {
    release_combined_lease_backrefs(combined_leases);
    if !provisions.is_empty() {
      self.detach_provisions_from_providers(&provisions);
      provisions.values().for_each(|b| _ = self.inner.root.services.unregister_binding(b, false, None));
    }
    let released_res = if reserved_provisions.is_empty() { Vec::new() } else { self.inner.root.services.release_reservations(&reserved_provisions, false) };
    signal.into_iter().chain(tasks_cancel).for_each(|sig| sig.trigger(None));
    self.drain_disposables_sync(&mut disposables, &mut SyncMode::Fallback);
    self.wake_provision_contenders(&provisions, &released_res);
    if complete {
      self.complete_disposed(true);
    } else {
      self.detach_dependencies();
    }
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
      d.epoch += 1;
      d.requested += 1;
      (self.set_state_locked(&mut d, FiberState::Unloading), d.take_cleanup_parts())
    };
    parts.0.emit(self);
    self.run_sync_fallback_cleanup(parts.1, true);
  }
  #[inline]
  fn finish_sync_driver_locked(&self, d: &mut FiberData) -> (SyncDriverFinish, Option<super::lifecycle::StateTransition>) {
    if self.has_pending_work(d) {
      if let Some(h) = self.inner.root.runtime.handle() {
        self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
        (SyncDriverFinish::Spawn(h), None)
      } else if d.disposed && d.state != FiberState::Disposed {
        (SyncDriverFinish::SyncFallbackDispose, Some(self.set_state_locked(d, FiberState::Unloading)))
      } else {
        d.driver_active = false;
        self.sync_bits(d);
        (SyncDriverFinish::NotifySettle, None)
      }
    } else {
      (d.driver_active, d.observed) = (false, d.requested);
      self.sync_bits(d);
      (SyncDriverFinish::NotifySettle, None)
    }
  }
  #[inline]
  fn begin_apply_run(&self, d: &mut FiberData) -> (ApplyRun, super::lifecycle::StateTransition) {
    (d.generation, d.live) = (d.generation + 1, true);
    if let Some(c) = d.cold.as_deref_mut() {
      (c.signal, c.failure) = (None, None);
    }
    self.inner.generation.store(d.generation, Ordering::Release);
    let run_ctx = match d.ctx.as_mut() {
      Some(ex) if ex.generation() == d.generation => ex.clone(),
      Some(ex) => match Arc::get_mut(&mut ex.inner) {
        Some(i) => (i.generation = d.generation, ex.clone()).1,
        None => d.ctx.insert(self.make_ctx(d.generation)).clone(),
      },
      None => d.ctx.insert(self.make_ctx(d.generation)).clone(),
    };
    let tr = self.set_state_locked(d, FiberState::Loading);
    (ApplyRun { ctx: run_ctx, config: d.config.clone().unwrap_or_else(unit_arc), runtime: d.runtime.clone(), epoch: d.epoch }, tr)
  }
  async fn handle_apply_outcome(&self, run_gen: u64, run_epoch: u64, rt: &ComponentRuntime, res: Result<EffectOutput, CoreError>) {
    match self.commit_apply_result(run_gen, run_epoch, rt, res, false, None).0 {
      Some(Ok(entry)) => self.dispose_effect_entry(entry, || self.deadline(false)).await.into_iter().for_each(|e| self.ctx().report_error(e)),
      Some(Err((err, cleanup))) => {
        if cleanup {
          _ = self.cleanup_effects_and_deps(false).await;
        }
        self.record_failure(err, Some(run_epoch));
      }
      None => {}
    }
  }
  async fn execute_committed_apply(&self, run_ctx: Context, config: AnyArc, runtime: Option<Arc<ComponentRuntime>>, run_epoch: u64) {
    let Some(rt) = runtime else {
      let tr = self.set_state_locked(&mut write(&self.inner.data), FiberState::Active);
      tr.emit(self);
      return self.notify_provisions_if(tr.ready_changed);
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
    self.handle_apply_outcome(run_gen, run_epoch, &rt, res).await;
  }
  fn commit_apply_result(
    &self, run_gen: u64, run_epoch: u64, rt: &ComponentRuntime, res: Result<EffectOutput, CoreError>, finish_sync: bool, mount_attach: Option<(Context, ParentDisposer)>,
  ) -> (ApplyOutcome, SyncDriverFinish) {
    let detach_pd;
    let out = match res {
      Ok(output) => {
        let entry = (!matches!(output, EffectOutput::None)).then(|| EffectEntry::from_output(output, Some(crate::utils::EffectLabel::Borrowed("component")), Some(Arc::downgrade(&self.inner))));
        let (notify, finish, tr1, tr2, withheld, reserved) = {
          let mut d = write(&self.inner.data);
          detach_pd = d.attach_mount(mount_attach);
          if let Some(entry) = entry
            && !self.attach_disposable_locked(&mut d, run_gen, &entry)
          {
            drop(d);
            if let Some(pd) = detach_pd {
              pd.detach(self);
            }
            return (Some(Ok(entry)), SyncDriverFinish::NotifySettle);
          }
          if !rt.provide.is_empty() && !d.disposed && !Self::is_superseded_locked(&d, run_epoch) {
            let missing: Vec<_> = rt
              .provide
              .iter()
              .filter(|p| {
                let realm = d.ctx.as_ref().map_or(RealmId::SHARED, |ctx| ctx.realm_id(p));
                !d.cold.as_deref().is_some_and(|c| c.provisions.get(p.as_str(), realm).is_some())
              })
              .cloned()
              .collect();
            if !missing.is_empty() {
              drop(d);
              return (Some(Err((CoreError::custom(format!("component `{}` did not provide declared service(s): {}", self.name(), missing.join(", "))), true))), SyncDriverFinish::NotifySettle);
            }
          }
          let mut withheld = Vec::new();
          let mut reserved = Vec::new();
          let tr1 = (!d.disposed && !d.needs_restart).then(|| {
            d.contender_retry = false;
            if let Some(c) = d.cold.as_deref_mut() {
              reserved = std::mem::take(&mut c.reserved_provisions);
              withheld = std::mem::take(&mut c.withheld_contender_keys);
            }
            self.set_state_locked(&mut d, FiberState::Active)
          });
          let active = tr1.is_some_and(|t| t.ready_changed);
          let (finish, tr2) = if finish_sync { self.finish_sync_driver_locked(&mut d) } else { (SyncDriverFinish::NotifySettle, None) };
          (active && (d.has_provisions() || d.has_overrides()), finish, tr1, tr2, withheld, reserved)
        };
        if let Some(tr) = tr1 {
          tr.emit(self);
        }
        if let Some(tr) = tr2 {
          tr.emit(self);
        }
        if !reserved.is_empty() {
          _ = self.inner.root.services.release_reservations(&reserved, true);
        }
        self.wake_withheld_contenders(&withheld);
        self.notify_provisions_if(notify);
        (None, finish)
      }
      Err(err) => {
        let (disposed, cleanup, finish, tr, bump_adm) = {
          let mut d = write(&self.inner.data);
          detach_pd = d.attach_mount(mount_attach);
          let cold_clean = d.cold.as_deref().is_none_or(|c| c.signal.is_none() && c.tasks_cancel.is_none() && c.provisions.is_empty() && c.reserved_provisions.is_empty() && c.dependencies.is_empty());
          let c = !(d.disposables.is_empty() && cold_clean) || self.inner.active_tasks.load(Ordering::Acquire) > 0;
          let bump_adm = !d.disposed && !c && {
            let was_live = std::mem::replace(&mut d.live, false);
            let had_committed = d.cold.as_deref_mut().is_some_and(|co| co.committed_inject.take().is_some());
            was_live && (had_committed || d.inject.is_some())
          };
          let (finish, tr) = if d.disposed && finish_sync { self.finish_sync_driver_locked(&mut d) } else { (SyncDriverFinish::NotifySettle, None) };
          (d.disposed, c, finish, tr, bump_adm)
        };
        if let Some(tr) = tr {
          tr.emit(self);
        }
        if bump_adm {
          self.inner.root.bump_adm_structural();
        }
        if disposed { (None, finish) } else { (Some(Err((err, cleanup))), SyncDriverFinish::NotifySettle) }
      }
    };
    if let Some(pd) = detach_pd {
      pd.detach(self);
    }
    out
  }
  fn finish_mount(&self, fiber_ctx: Context, parent_disposer: ParentDisposer, fast_loading: Option<(AnyArc, Arc<ComponentRuntime>)>) {
    let (run_ctx, config, rt, mut mount_attach, run_epoch) = if let Some((config, rt)) = fast_loading {
      (fiber_ctx.clone(), config, rt, Some((fiber_ctx, parent_disposer)), 0)
    } else {
      let (provide, fast_setup) = {
        let mut d = write(&self.inner.data);
        if d.disposed {
          return;
        }
        (d.ctx, d.parent_disposer) = (Some(fiber_ctx.clone()), Some(parent_disposer));
        if d.inject.is_none() && !d.driver_active && d.runtime.is_some() {
          let prov = d.runtime.as_deref().map_or_else(Vec::new, |rt| rt.provide.clone());
          d.driver_active = true;
          if prov.is_empty() {
            let (run, tr) = self.begin_apply_run(&mut d);
            (prov, run.runtime.map(|rt| (run.ctx, run.config, rt, run.epoch, Some(tr))))
          } else {
            self.sync_bits(&d);
            (prov, None)
          }
        } else {
          (Vec::new(), None)
        }
      };
      let fast_setup = if let Some(setup) = fast_setup {
        Some(setup)
      } else if !provide.is_empty() {
        match self.inner.root.services.reserve_slots(self, &fiber_ctx, &provide) {
          Err(_) => {
            let (finish, tr) = self.finish_sync_driver_locked(&mut write(&self.inner.data));
            if let Some(tr) = tr {
              tr.emit(self);
            }
            return self.dispatch_sync_driver_finish(finish);
          }
          Ok(reserved) => {
            let setup = {
              let mut d = write(&self.inner.data);
              if !d.disposed && d.inject.is_none() && d.runtime.is_some() {
                d.cold_mut().reserved_provisions = reserved;
                let (run, tr) = self.begin_apply_run(&mut d);
                Ok(run.runtime.map(|rt| (run.ctx, run.config, rt, run.epoch, Some(tr))))
              } else {
                Err((reserved, self.finish_sync_driver_locked(&mut d)))
              }
            };
            match setup {
              Ok(s) => s,
              Err((reserved, (finish, tr))) => {
                if let Some(tr) = tr {
                  tr.emit(self);
                }
                _ = self.inner.root.services.release_reservations(&reserved, true);
                return self.dispatch_sync_driver_finish(finish);
              }
            }
          }
        }
      } else {
        None
      };
      let Some((run_ctx, config, rt, run_epoch, tr)) = fast_setup else {
        return self.poke_and_notify(|d| !d.disposed && (d.needs_reeval = true, true).1);
      };
      if let Some(tr) = tr {
        tr.emit(self);
      }
      (run_ctx, config, rt, None, run_epoch)
    };
    let run_gen = run_ctx.generation();
    let res = match &rt.executor {
      ComponentExecutor::Sync(f) => {
        let _g = push_active_apply(self);
        catch_sync("component apply", || f(run_ctx, config))
      }
      ComponentExecutor::Async(_) => {
        if let Some(pd) = write(&self.inner.data).attach_mount(mount_attach.take()) {
          pd.detach(self);
        }
        let rt_c = Arc::clone(&rt);
        if self.spawn_then_drive(move |f| async move {
          f.execute_committed_apply(run_ctx, config, Some(rt_c), run_epoch).await;
        }) {
          return;
        }
        Err(CoreError::custom("async component apply requires an active Tokio runtime"))
      }
    };
    let (finish, tr) = match self.commit_apply_result(run_gen, run_epoch, &rt, res, true, mount_attach) {
      (None, finish) => (finish, None),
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
          if self.spawn_then_drive(move |f| async move { (_ = f.cleanup_effects_and_deps(false).await, f.record_failure(ec, Some(run_epoch))).0 }) {
            return;
          }
          self.run_sync_fallback_locked(false);
        }
        self.record_failure(err, Some(run_epoch));
        self.finish_sync_driver_locked(&mut write(&self.inner.data))
      }
    };
    if let Some(tr) = tr {
      tr.emit(self);
    }
    self.dispatch_sync_driver_finish(finish);
  }
  async fn dispose_effect_entry(&self, entry: Arc<EffectEntry>, get_deadline: impl FnOnce() -> Deadline) -> Option<CoreError> {
    if entry.is_sync_disposable(None) {
      match entry.dispose_sync_inner(false, &mut SyncMode::Strict) {
        Err(CoreError::AsyncDisposalRequired) => {}
        res => {
          self.report_if_err(res);
          return None;
        }
      }
    }
    let mut deadline: Option<Deadline> = None;
    let mut get_deadline = Some(get_deadline);
    let p = loop {
      if let Some(p) = entry.take_if_undisposed(true) {
        break p;
      }
      let dl = *deadline.get_or_insert_with(|| get_deadline.take().and_then(|f| f()));
      match run_before(dl, entry.wait_done_or_rollback()).await {
        Ok(true) => return None,
        Ok(false) => continue,
        Err(d) => return Some(self.timeout_err("dispose", d)),
      }
    };
    let _done = entry.done_guard();
    let dl = *deadline.get_or_insert_with(|| get_deadline.take().and_then(|f| f()));
    match run_before(dl, EffectEntry::run_async_parts(entry.id, p, false, None)).await {
      Ok(r) => {
        self.report_if_err(r);
        None
      }
      Err(d) => Some(self.timeout_err("dispose", d)),
    }
  }
  async fn cleanup_effects_and_deps(&self, notify: bool) -> Result<(), CoreError> {
    let (signal, tasks_cancel, disposables, provisions, reserved_provisions, combined_leases, fast_deps, tr) = {
      let mut d = write(&self.inner.data);
      let tr = (!self.inner.is_root).then(|| self.set_state_locked(&mut d, FiberState::Unloading));
      let CleanupParts { signal, tasks_cancel, disposables, provisions, reserved_provisions, combined_leases } = d.take_cleanup_parts();
      let fast_deps =
        (signal.is_none() && tasks_cancel.is_none() && disposables.is_empty() && provisions.is_empty() && reserved_provisions.is_empty() && self.inner.active_tasks.load(Ordering::Acquire) == 0)
          .then(|| Self::take_dependencies_locked(&mut d));
      (signal, tasks_cancel, disposables, provisions, reserved_provisions, combined_leases, fast_deps, tr)
    };
    if let Some(tr) = tr {
      tr.emit(self);
    }
    release_combined_lease_backrefs(combined_leases);
    if let Some((deps, bump_adm)) = fast_deps {
      if bump_adm {
        self.inner.root.bump_adm_structural();
      }
      return (deps.into_iter().for_each(|dep| dep.remove_dependent(self.id())), Ok(())).1;
    }
    self.detach_provisions_from_providers(&provisions);
    signal.into_iter().for_each(|s| s.trigger(None));
    struct CleanupGuard<'a> {
      fiber: &'a Fiber,
      tasks_cancel: Option<AbortSignal>,
      disposables: Chain<DisposableSlot>,
      provisions: RealmMap<Arc<ServiceBinding>>,
      reserved_provisions: Vec<ReservedSlot>,
      finished: bool,
    }
    impl CleanupGuard<'_> {
      fn finalize(&mut self, from_drop: bool) {
        if self.finished {
          return;
        }
        self.finished = true;
        if from_drop {
          if let Some(c) = self.tasks_cancel.take() {
            c.trigger(None);
          }
          self.fiber.drain_disposables_sync(&mut self.disposables, &mut SyncMode::Fallback);
        }
        self.provisions.values().for_each(|b| _ = self.fiber.inner.root.services.finish_unregister_binding(b, None));
        let released_res = if self.reserved_provisions.is_empty() { Vec::new() } else { self.fiber.inner.root.services.release_reservations(&self.reserved_provisions, false) };
        self.fiber.detach_dependencies();
        if !self.provisions.is_empty() || !released_res.is_empty() {
          let wake_now = FiberState::is_disposed_bits(self.fiber.inner.state_bits.load(Ordering::Acquire)) || {
            let mut d = write(&self.fiber.inner.data);
            d.disposed || {
              let withheld = &mut d.cold_mut().withheld_contender_keys;
              self
                .provisions
                .values()
                .map(|b| {
                  let key = b.key_info();
                  (Arc::clone(key.name), key.realm)
                })
                .chain(released_res.iter().cloned())
                .for_each(|k| _ = (!withheld.contains(&k)).then(|| withheld.push(k)));
              false
            }
          };
          wake_now.then(|| self.fiber.wake_provision_contenders(&self.provisions, &released_res));
        }
      }
    }
    impl Drop for CleanupGuard<'_> {
      fn drop(&mut self) {
        self.finalize(true);
      }
    }
    let mut guard = CleanupGuard { fiber: self, tasks_cancel, disposables, provisions, reserved_provisions, finished: false };
    let (mut deadline, mut timeout_err): (Option<Deadline>, Option<CoreError>) = (None, None);
    let mut get_deadline = || *deadline.get_or_insert_with(|| self.deadline(false));
    guard.provisions.values().for_each(|b| _ = self.inner.root.services.begin_unregister_binding(b, notify));
    for b in guard.provisions.values() {
      if let Err(d) = run_before(get_deadline(), b.wait_dependents_empty()).await {
        timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
        break;
      }
    }
    if self.inner.active_tasks.load(Ordering::Acquire) > 0
      && let Err(d) = run_before(
        get_deadline(),
        crate::utils::wait_notify_until(self.inner.tasks_notify.get_or_init(|| Box::new(tokio::sync::Notify::new())), || self.inner.active_tasks.load(Ordering::Acquire) == 0),
      )
      .await
    {
      if let Some(c) = guard.tasks_cancel.take() {
        c.trigger(None);
      }
      timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
    }
    while let Some(slot) = guard.disposables.pop_back() {
      match slot {
        DisposableSlot::Entry(entry) => {
          self.dispose_effect_entry(entry, &mut get_deadline).await.map(|err| timeout_err.get_or_insert(err));
        }
        DisposableSlot::Child(child) => {
          if let Err(d) = run_before(get_deadline(), child.mark_disposed_and_cleanup()).await {
            timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
          }
        }
      }
    }
    guard.finalize(false);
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
      d.epoch += 1;
      self.sync_bits(d);
      signal = d.cold.as_deref_mut().and_then(|c| c.signal.take());
      true
    });
    signal.into_iter().for_each(|s| s.trigger(None));
    if !in_apply {
      self.inner.root.runtime.capture_current();
      loop {
        if let Some(fut) = self.take_inline_driver() {
          fut.await;
        }
        if self.state() == FiberState::Disposed {
          break;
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
  pub(super) fn driver_guard(&self) -> DropGuard<impl FnOnce() + 'static + use<>> {
    let fiber = self.clone();
    DropGuard(Some(move || {
      if fiber.clear_driver_active() {
        fiber.inner.root.runtime.exit_work();
        fiber.notify_settle();
      }
    }))
  }
  pub(super) async fn drive_with_guard<F: FnOnce()>(&self, guard: &mut DropGuard<F>) {
    self.inner.root.runtime.capture_current();
    while self.run_steps(false).await {
      if let Some((config, reply)) = { write(&self.inner.data).cold.as_deref_mut().and_then(|c| c.pending_update.take()) } {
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
        if d.failure().is_some() {
          d.needs_reeval = false;
        }
        let action = match (d.needs_restart || (!self.inner.is_root && d.disposed && d.state != FiberState::Disposed), !self.inner.is_root && d.disposed, !after_update && d.has_pending_update()) {
          (true, _, _) => 0u8,
          (_, true, _) => 4,
          (_, _, true) => 3,
          _ if self.inner.is_root || d.failure().is_some() || !d.needs_reeval => 4,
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
      {
        let mut d = write(&self.inner.data);
        d.generation += 1;
        self.inner.root.root_generation.store(d.generation, Ordering::Release);
        self.inner.generation.store(d.generation, Ordering::Release);
        d.needs_restart = false;
      }
      self.report_if_err(self.cleanup_effects_and_deps(true).await);
      return;
    }
    let (disposed, was_restart, tr) = {
      let mut d = write(&self.inner.data);
      let w = std::mem::replace(&mut d.needs_restart, false);
      d.needs_reeval = false;
      (d.disposed, w, self.set_state_locked(&mut d, FiberState::Unloading))
    };
    tr.emit(self);
    let was_ready = tr.ready_changed;
    match (self.cleanup_effects_and_deps(was_ready).await, disposed || read(&self.inner.data).disposed) {
      (res, true) => (self.report_if_err(res), self.complete_disposed(false)).0,
      (Err(e), false) if was_restart => self.record_failure(e, None),
      (Err(e), false) => (self.ctx().report_error(e), self.set_pending_reeval(false)).0,
      (Ok(()), false) => self.set_pending_reeval(was_restart),
    }
  }
  async fn unload_cleanup(&self) -> Result<(), CoreError> {
    let tr = self.set_state_locked(&mut write(&self.inner.data), FiberState::Unloading);
    tr.emit(self);
    self.cleanup_effects_and_deps(tr.ready_changed).await
  }
  async fn commit_and_apply(
    &self, reserved: Vec<ReservedSlot>, opt_ids: Vec<(String, Option<BindingChainIds>)>, mut deps: Vec<(Arc<str>, RealmId, BindingChain)>, committed_inject: Option<Arc<Inject>>,
  ) {
    let (committed, stale_contenders, bump_adm) = {
      let mut d = write(&self.inner.data);
      if d.disposed {
        (Err(reserved), Vec::new(), false)
      } else {
        let c = d.cold_mut();
        let bump_adm = c.committed_inject.is_some() || committed_inject.is_some();
        (c.optional_ids, c.dependencies, c.reserved_provisions, c.committed_inject) = (opt_ids, RealmMap::default(), reserved, committed_inject);
        let stale = std::mem::take(&mut c.contender_keys);
        deps.drain(..).for_each(|(n, r, dep)| _ = c.dependencies.insert(n, r, dep));
        (Ok(self.begin_apply_run(&mut d)), stale, bump_adm)
      }
    };
    if bump_adm {
      self.inner.root.bump_adm_structural();
    }
    if !stale_contenders.is_empty() {
      self.inner.root.services.remove_contender(self.id(), &stale_contenders);
    }
    match committed {
      Ok((run, tr)) => {
        tr.emit(self);
        self.execute_committed_apply(run.ctx, run.config, run.runtime, run.epoch).await;
      }
      Err(reserved) => {
        if !reserved.is_empty() {
          _ = self.inner.root.services.release_reservations(&reserved, true);
        }
        deps.into_iter().for_each(|(_, _, c)| c.remove_dependent(self.id()));
      }
    }
  }
  async fn step_eval(&self, is_live: bool) {
    let (resolved_inj, provide, bump_adm) = {
      let mut d = write(&self.inner.data);
      d.needs_reeval = false;
      let provide = d.runtime.as_deref().map_or_else(Vec::new, |rt| rt.provide.clone());
      let mut bump_adm = false;
      let resolved = match (&d.inject, is_live) {
        (None, false) if provide.is_empty() => Err((!d.disposed).then(|| {
          if let Some(c) = d.cold.as_deref_mut() {
            c.optional_ids.clear();
            c.dependencies = RealmMap::default();
            bump_adm = c.committed_inject.take().is_some();
          }
          self.begin_apply_run(&mut d)
        })),
        (None, false) => Ok(None),
        (None, true) if d.cold.as_deref().is_none_or(|c| c.dependencies.is_empty() && c.optional_ids.is_empty()) => {
          let had_committed = d.cold.as_deref_mut().is_some_and(|c| c.committed_inject.take().is_some());
          let tr = (d.state == FiberState::Loading && !d.disposed).then(|| self.set_state_locked(&mut d, FiberState::Active));
          drop(d);
          if let Some(tr) = tr {
            tr.emit(self);
          }
          if had_committed {
            self.inner.root.bump_adm_structural();
          }
          return self.notify_provisions_if(tr.is_some_and(|t| t.ready_changed));
        }
        (inj, _) => Ok(Some(inj.clone().unwrap_or_else(empty_inject))),
      };
      (resolved, provide, bump_adm)
    };
    if bump_adm {
      self.inner.root.bump_adm_structural();
    }
    let inject = match resolved_inj {
      Err(None) => return,
      Err(Some((run, tr))) => {
        tr.emit(self);
        return self.execute_committed_apply(run.ctx, run.config, run.runtime, run.epoch).await;
      }
      Ok(inj) => inj,
    };
    let base = self.ctx();
    let Some(inject) = inject else {
      if FiberState::is_disposed_bits(self.inner.state_bits.load(Ordering::Acquire)) {
        return;
      }
      let Ok(reserved) = self.inner.root.services.reserve_slots(self, &base, &provide) else {
        return self.set_pending_reeval(false);
      };
      return self.commit_and_apply(reserved, Vec::new(), Vec::new(), None).await;
    };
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
      let reserved = if !provide.is_empty() {
        match self.inner.root.services.reserve_slots(self, &base, &provide) {
          Ok(r) => r,
          Err(_) => return self.set_pending_reeval(false),
        }
      } else {
        Vec::new()
      };
      res.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
      for (i, (_, _, chain)) in res.iter().enumerate() {
        if !chain.try_add_dependent(self, &self.inner.root.services) {
          if !reserved.is_empty() {
            _ = self.inner.root.services.release_reservations(&reserved, true);
          }
          res[..i].iter().for_each(|(_, _, c)| c.remove_dependent(self.id()));
          return self.set_pending_reeval(true);
        }
      }
      return self.commit_and_apply(reserved, opt_ids, res, (!inject.is_empty()).then_some(inject)).await;
    }
    let changed = {
      let d = read(&self.inner.data);
      let deps = d.cold.as_deref().map(|co| &co.dependencies);
      res.iter().any(|(n, r, c)| deps.and_then(|m| m.get(n, *r)).is_none_or(|cur| cur.ids() != c.ids()))
        || opt_resolved.iter().any(|(n, o)| match o {
          Some((on, r, c)) => deps.and_then(|m| m.get(on, *r)).is_none_or(|cur| cur.ids() != c.ids()),
          None => deps.is_some_and(|m| m.get(n.as_str(), base.realm_id(n)).is_some()),
        })
    };
    if changed {
      match self.unload_cleanup().await {
        Err(e) => self.record_failure(e, None),
        Ok(()) => self.set_pending_reeval(true),
      }
    } else {
      let keep_iter = res.iter().map(|(_, _, c)| c).chain(opt_resolved.iter().filter_map(|(_, o)| o.as_ref()).map(|(_, _, c)| c));
      let new_committed = (!inject.is_empty()).then_some(inject);
      let tr = BindingChain::reconcile_dependents(keep_iter, self.id(), |retain_deps| {
        let mut d = write(&self.inner.data);
        if let Some(c) = d.cold.as_deref_mut() {
          retain_deps(&mut c.dependencies);
          c.optional_ids = opt_ids;
          c.committed_inject = new_committed;
        } else if !opt_ids.is_empty() || new_committed.is_some() {
          let c = d.cold_mut();
          c.optional_ids = opt_ids;
          c.committed_inject = new_committed;
        }
        (d.state == FiberState::Loading && !d.disposed).then(|| self.set_state_locked(&mut d, FiberState::Active))
      });
      if let Some(tr) = tr {
        tr.emit(self);
      }
      self.inner.root.bump_adm_structural();
      self.notify_provisions_if(tr.is_some_and(|t| t.ready_changed));
    }
  }
  async fn run_update(&self, to_commit: AnyArc) -> Result<(), CoreError> {
    let (hooks, run_epoch) = {
      let d = read(&self.inner.data);
      if d.disposed {
        return Err(CoreError::Disposed);
      }
      let hooks = if d.state == FiberState::Active { d.cold.as_deref().map_or_else(Vec::new, |c| c.update_hooks.iter().map(|(_, e)| Arc::clone(e)).collect()) } else { Vec::new() };
      (hooks, d.epoch)
    };
    let restart = |f: Fiber, cfg: AnyArc| async move {
      let root_tr = {
        let mut d = write(&f.inner.data);
        d.config = Some(cfg);
        if f.inner.is_root {
          Some(f.set_state_locked(&mut d, FiberState::Active))
        } else {
          if let Some(c) = d.cold.as_deref_mut() {
            c.failure = None;
          }
          (d.needs_restart, d.needs_reeval) = (true, true);
          None
        }
      };
      if let Some(tr) = root_tr {
        tr.emit(&f);
        return Ok(());
      }
      f.step_stop().await;
      f.run_steps(true).await;
      f.fiber_outcome()
    };
    if hooks.is_empty() {
      return restart(self.clone(), to_commit).await;
    }
    let tr = self.set_state_locked(&mut write(&self.inner.data), FiberState::Updating);
    tr.emit(self);
    let (f_in, cfg_in, restart_state, cfg_run) = (self.clone(), Arc::clone(&to_commit), Arc::new(AtomicU8::new(0)), Arc::clone(&to_commit));
    let r_in = Arc::clone(&restart_state);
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
        Box::pin(async move {
          let res = restart(f_in, cfg_in).await;
          r_in.store(if res.is_ok() { 1 } else { 2 }, Ordering::SeqCst);
          res
        }) as BoxFuture<'static, Result<(), CoreError>>
      },
    );
    let res = scope_active_apply(self, cascade).await;
    match (restart_state.load(Ordering::SeqCst), &res) {
      (0, Ok(())) => {
        let tr = {
          let mut d = write(&self.inner.data);
          d.config = Some(to_commit);
          (!d.disposed && d.state == FiberState::Updating).then(|| self.set_state_locked(&mut d, FiberState::Active))
        };
        if let Some(tr) = tr {
          tr.emit(self);
        }
      }
      (0, Err(err)) => {
        if self.inner.is_root {
          let (cancelled, tr) = {
            let mut d = write(&self.inner.data);
            let tr = (d.state == FiberState::Updating).then(|| self.set_state_locked(&mut d, FiberState::Active));
            (Self::is_aborted_cancellation_locked(&d, run_epoch, err), tr)
          };
          if let Some(tr) = tr {
            tr.emit(self);
          }
          if !cancelled {
            self.ctx().report_error(err.clone());
          }
        } else {
          let (disposed, cancelled) = {
            let d = read(&self.inner.data);
            (d.disposed, Self::is_aborted_cancellation_locked(&d, run_epoch, err))
          };
          if disposed {
            if !cancelled {
              self.ctx().report_error(err.clone());
            }
          } else {
            self.report_if_err(self.unload_cleanup().await);
            self.record_failure(err.clone(), Some(run_epoch));
          }
        }
      }
      (1, Err(err)) => self.ctx().report_error(err.clone()),
      _ => {}
    }
    res
  }
}

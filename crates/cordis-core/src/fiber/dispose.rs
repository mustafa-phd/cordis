use super::{
  disposable::{DEFAULT_TIMEOUT, DeferredCleanup, Disposable, DisposerFn, EffectOutput, SyncMode, in_active_apply, run_before, start_deadline},
  state::{DisposableSlot, DisposedCleanup, Fiber, FiberData, FiberState, release_combined_lease_backrefs},
};
use crate::{
  context::Context,
  reflect::Inject,
  utils::{
    AggregateError, CoreError, DropGuard, FastSet, RealmMap, catch_async_res, catch_sync,
    lock::{lock, read, write},
  },
};
use std::{
  collections::VecDeque,
  future::Future,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};

impl Fiber {
  pub fn begin_dispose(&self) {
    if !self.inner.is_root {
      let mut d = write(&self.inner.data);
      if !std::mem::replace(&mut d.disposed, true) {
        self.sync_bits(&d);
      }
    }
  }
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
  fn dispose_deferred_sync(&self, item: DeferredCleanup) {
    match item {
      DeferredCleanup::Fiber(child) => child.dispose_sync_fallback(),
      DeferredCleanup::ScopeStore(store) => self.report_if_err(store.dispose_sync()),
    }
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
        let rem = Arc::new(Mutex::new(VecDeque::from(deferred)));
        let rem_guard = Arc::clone(&rem);
        let guard = DropGuard(Some(move || {
          let leftover: Vec<_> = lock(&rem_guard).drain(..).collect();
          for item in leftover {
            guard_fiber.dispose_deferred_sync(item);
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
        self.dispose_deferred_sync(item);
      }
    }
    (self.complete_disposed(true), true).1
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
  pub(crate) fn attach_drain_hook(&self, ctx: &Context, hook: DisposerFn) -> Result<Disposable, CoreError> {
    let inner = Arc::clone(&self.inner);
    self.effect_in_context(
      ctx,
      move || {
        let entry = Arc::new((AtomicBool::new(true), Mutex::new(Some(hook))));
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
}

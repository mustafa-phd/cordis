use super::{
  disposable::{Disposable, EffectOutput, UpdateHookFn},
  state::{Fiber, FiberSnapshot, FiberState, valid_fiber_name},
};
use crate::{
  component::ComponentRuntime,
  events::AsyncNext,
  reflect::{Inject, declared_provisions, empty_inject},
  utils::{
    AnyArc, CoreError, DropGuard,
    lock::{read, write},
  },
};
use futures_util::future::{BoxFuture, ready};
use std::sync::{
  Arc,
  atomic::{AtomicBool, Ordering},
};
use tokio::sync::oneshot;

impl Fiber {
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
        self.schedule_driver_locked(&mut d, handle.is_some())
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
}

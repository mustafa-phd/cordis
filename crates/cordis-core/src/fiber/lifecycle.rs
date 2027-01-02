use super::{
  disposable::InternalDisposer,
  state::{Fiber, FiberData, FiberInner, FiberSnapshot, FiberState, ParentDisposer},
};
use crate::{
  reflect::RealmId,
  utils::{
    AbortSignal, CoreError, DropGuard, EffectLabel,
    lock::{read, write},
  },
};
use futures_util::future::BoxFuture;
use std::sync::{Arc, Weak, atomic::Ordering};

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
  pub(super) fn fiber_outcome(&self) -> Result<(), CoreError> {
    let d = read(&self.inner.data);
    if d.disposed { Err(CoreError::Disposed) } else { d.failure().cloned().map_or(Ok(()), Err) }
  }
  #[inline]
  pub(super) fn has_pending_work(&self, d: &FiberData) -> bool {
    d.needs_restart || d.needs_reeval || d.has_pending_update() || (!self.inner.is_root && d.disposed && d.state != FiberState::Disposed)
  }
  #[inline]
  pub(super) fn mark_derived_root_disposed(&self) {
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
  fn ensure_derived_root_attached_slow(&self, root_weak: &Weak<FiberInner>, root_gen: u64) -> Result<(), CoreError> {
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
  fn emit_internal_from_parent<E: crate::events::EventKey<Mode = crate::events::SyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) {
    if self.inner.root.events.live_hooks.load(Ordering::Acquire) != 0 {
      match &self.inner.parent {
        Some(parent) => parent.emit_internal_with::<E>(make_payload),
        None => self.ctx().emit_internal_with::<E>(make_payload),
      }
    }
  }
  #[inline]
  pub(super) fn emit_internal_status(&self, old_state: FiberState, new_state: FiberState) {
    if old_state != new_state {
      self.emit_internal_from_parent::<crate::events::InternalStatusEvent>(|| crate::events::InternalStatusPayload { fiber: self.clone(), old_state, new_state });
    }
  }
  #[inline]
  pub(super) fn emit_internal_fiber_disposed(&self) {
    self.emit_internal_from_parent::<crate::events::InternalFiberEvent>(|| crate::events::InternalFiberPayload { fiber: self.clone(), disposed: true });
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
  #[inline]
  pub(super) fn request_driver_locked(&self, d: &mut FiberData, can_start: bool) -> bool {
    let start = can_start && !std::mem::replace(&mut d.driver_active, true);
    self.sync_bits(d);
    if start {
      self.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
    }
    start
  }
  #[inline]
  pub(super) fn schedule_driver_locked(&self, d: &mut FiberData, has_handle: bool) -> bool {
    d.requested += 1;
    self.request_driver_locked(d, has_handle)
  }
  pub(super) fn poke_and_notify(&self, f: impl FnOnce(&mut FiberData) -> bool) {
    let handle = self.inner.root.runtime.handle();
    let start = {
      let mut d = write(&self.inner.data);
      if !f(&mut d) {
        return;
      }
      self.schedule_driver_locked(&mut d, handle.is_some())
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
  pub(super) fn take_inline_driver(&self) -> Option<BoxFuture<'_, ()>> {
    let bits = self.inner.state_bits.load(Ordering::Acquire);
    if (bits & FiberState::BUSY_BIT) == 0 && (self.inner.is_root || !FiberState::is_disposed_bits(bits) || (bits & FiberState::STATE_MASK) == FiberState::Disposed as u8) {
      return None;
    }
    let ok = {
      let mut d = write(&self.inner.data);
      self.has_pending_work(&d) && self.request_driver_locked(&mut d, true)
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

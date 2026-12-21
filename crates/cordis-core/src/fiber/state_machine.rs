use crate::component::{FiberLifecycleEvent, ReplaceEvent, StatusChange, StatusEvent};
use crate::context::track_active_shutdown;
use crate::error::{CoreError, UpdateSupersededError};
use crate::lock::{read, write};
use crate::reflect::ServiceRegistry;
use crate::scheduler::YieldNow;
use futures_util::FutureExt;
use futures_util::future::join_all;
use std::any::Any;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use super::disposable::{EffectEntry, EffectOutput};
use super::futures::{WaitConfigWaker, WaitInertia, WaitRelease, WaitTasks, run_with_timeout};
use super::options::{FiberUpdateEvent, ValidateFn};
use super::state::{Fiber, FiberState, PendingUpdate, ValidationState};

impl Fiber {
    // ---- State Machine Core ----

    pub(super) fn bump(&self) {
        let (old_epoch, waker) = {
            let mut data = write(&self.inner.data);
            let old = data.epoch;
            data.epoch += 1;
            (old, data.config_waker.take())
        };
        if let Some(w) = waker {
            w.wake();
        }
        self.advance(Some(old_epoch));
    }

    pub(super) fn advance(&self, epoch_override: Option<u64>) {
        let (has_inertia, has_committed, epoch) = {
            let data = read(&self.inner.data);
            (
                data.has_inertia,
                data.committed.is_some(),
                epoch_override.unwrap_or(data.epoch),
            )
        };
        if has_inertia {
            return;
        }
        if has_committed {
            self.advance_active(epoch);
        } else {
            self.advance_inactive();
        }
    }

    fn advance_active(&self, epoch: u64) {
        let needs_unload = {
            let data = read(&self.inner.data);
            data.epoch != epoch || data.failure.is_some()
        };
        if needs_unload || !self.try_commit() {
            self.transition_state(Some(FiberState::Unloading), true);
            let fiber = self.clone();
            self.inner
                .root
                .scheduler
                .spawn(Box::pin(async move { fiber.run_unload().await }));
        } else if self.accept_update() {
            self.update_active();
        } else {
            self.transition_state(None, false);
        }
    }

    pub(super) fn advance_inactive(&self) {
        let can_load = {
            let data = read(&self.inner.data);
            !data.disposed && data.failure.is_none()
        };
        if can_load && self.try_commit() {
            self.advance_generation();
            self.transition_state(Some(FiberState::Loading), true);
            let fiber = self.clone();
            self.inner
                .root
                .scheduler
                .spawn(Box::pin(async move { fiber.run_load().await }));
        } else if self.accept_update() {
            write(&self.inner.data).failure = None;
            self.advance_inactive();
        } else {
            self.transition_state(None, false);
        }
    }

    fn transition_state(&self, explicit_state: Option<FiberState>, has_inertia: bool) {
        let (old_state, new_state, was_ready, is_ready, waiters, provisions) = {
            let mut data = write(&self.inner.data);
            let old_state = data.state;
            let was_ready = matches!(old_state, FiberState::Active | FiberState::Updating);
            data.has_inertia = has_inertia;
            let new_state = explicit_state.unwrap_or_else(|| {
                if data.disposed {
                    FiberState::Disposed
                } else if data.failure.is_some() {
                    FiberState::Failed
                } else if data.committed.is_some() {
                    FiberState::Active
                } else {
                    FiberState::Pending
                }
            });
            data.state = new_state;
            let is_ready = matches!(new_state, FiberState::Active | FiberState::Updating);
            let waiters = if !has_inertia {
                std::mem::take(&mut data.inertia_waiters)
            } else {
                Vec::new()
            };
            let provisions = if was_ready != is_ready {
                data.provisions
                    .values()
                    .flat_map(|realm_map| realm_map.values())
                    .flat_map(|v| v.iter().cloned())
                    .collect()
            } else {
                Vec::new()
            };
            (
                old_state, new_state, was_ready, is_ready, waiters, provisions,
            )
        };

        for w in waiters {
            w.wake();
        }
        if !has_inertia {
            self.inner.root.scheduler.wake_all();
        }

        if old_state == new_state {
            return;
        }

        self.inner
            .root
            .components
            .update_fiber_state(self.id(), new_state);

        self.emit_status_event(old_state);

        if was_ready == is_ready {
            return;
        }

        for impl_ in provisions {
            let still_active = {
                let store = read(&self.inner.root.services.store);
                store
                    .get(&impl_.isolate)
                    .is_some_and(|cur| cur.id == impl_.id)
            };
            if !still_active {
                continue;
            }
            let isolated = self.ctx().isolate_named(&impl_.name, Some(impl_.isolate));
            ServiceRegistry::new(isolated, Arc::clone(&self.inner.root.services))
                .notify(&[impl_.name.as_str()]);
        }
    }

    async fn run_load(&self) {
        let old_epoch = read(&self.inner.data).epoch;
        let result: Result<(), CoreError> = async {
            YieldNow::new().await;
            loop {
                if read(&self.inner.data).epoch != old_epoch {
                    break;
                }
                self.accept_update();
                let (has_pending, runtime_opt, validation) = {
                    let data = read(&self.inner.data);
                    (
                        !data.pending_updates.is_empty(),
                        data.runtime.clone(),
                        data.validation.clone(),
                    )
                };
                if !has_pending {
                    let Some(runtime) = runtime_opt else {
                        break;
                    };
                    match validation {
                        ValidationState::Rejected { reason, .. } => return Err(reason),
                        ValidationState::Fulfilled { value, .. } => {
                            let ctx = self.ctx();
                            let exec_fut = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                (runtime.spec.executor)(ctx, value)
                            })) {
                                Ok(fut) => fut,
                                Err(payload) => {
                                    return Err(CoreError::from_panic(payload, "plugin executor"));
                                }
                            };
                            let guarded = async move {
                                match AssertUnwindSafe(exec_fut).catch_unwind().await {
                                    Ok(res) => res,
                                    Err(payload) => {
                                        Err(CoreError::from_panic(payload, "plugin executor"))
                                    }
                                }
                            };
                            let output = run_with_timeout(
                                self,
                                guarded,
                                self.inner.options.apply_timeout,
                                self.inner.options.sleep.as_ref(),
                                self.inner.use_root_deadlines,
                                "apply",
                            )
                            .await?;
                            if !matches!(output, EffectOutput::None) {
                                self.register_effect_output(output, Some("apply".to_owned()));
                            }
                            let declared = runtime.provide();
                            if !declared.is_empty() {
                                let missing_declared: Vec<String> = {
                                    let data = read(&self.inner.data);
                                    declared
                                        .iter()
                                        .filter(|svc| {
                                            !data
                                                .provisions
                                                .get(svc.as_str())
                                                .is_some_and(|realms| !realms.is_empty())
                                        })
                                        .cloned()
                                        .collect()
                                };
                                if !missing_declared.is_empty() {
                                    return Err(CoreError::custom(format!(
                                        "component <{}> finished activation without providing declared services: {}",
                                        self.name(),
                                        missing_declared.join(", ")
                                    )));
                                }
                            }
                            break;
                        }
                        ValidationState::Pending { .. } => {}
                    }
                }
                WaitConfigWaker {
                    fiber: self.clone(),
                }
                .await;
            }
            Ok(())
        }
        .await;

        if let Err(reason) = result {
            self.report_error(reason.clone());
            let mut data = write(&self.inner.data);
            if data.epoch == old_epoch {
                data.failure = Some(reason);
            }
        }
        self.advance_active(old_epoch);
    }

    async fn run_unload(&self) {
        track_active_shutdown(&self.inner.root, async {
            YieldNow::new().await;

            let signal = write(&self.inner.data).signal.take();
            if let Some(sig) = signal {
                sig.trigger();
            }

            let (dispose_timeout, sleep_owned, use_root_deadlines) = if self.is_root() {
                let cfg = read(&self.inner.root.timeouts);
                let sleep = if cfg.using_default_sleep {
                    None
                } else {
                    cfg.sleep.clone()
                };
                (cfg.dispose_timeout, sleep, cfg.using_default_sleep)
            } else {
                (
                    self.inner.options.dispose_timeout,
                    self.inner.options.sleep.clone(),
                    self.inner.use_root_deadlines,
                )
            };
            let sleep = sleep_owned.as_ref();

            // Consolidate waiting for dependents/tasks and reverting effects under a single
            // timeout budget so at most one deadline is armed across both unload phases.
            let fiber_for_unload = self.clone();
            let unload_fut = async move {
                while fiber_for_unload.has_provision_dependents() {
                    WaitRelease {
                        fiber: fiber_for_unload.clone(),
                    }
                    .await;
                }
                WaitTasks {
                    fiber: fiber_for_unload.clone(),
                }
                .await;

                // Disposers are started in reverse registration order (LIFO) and run concurrently.
                let disposables: Vec<Arc<EffectEntry>> = {
                    let mut data = write(&fiber_for_unload.inner.data);
                    std::mem::take(&mut data.disposables)
                        .into_values()
                        .rev()
                        .collect()
                };
                if !disposables.is_empty() {
                    let futs = disposables.into_iter().map(|entry| {
                        let fiber = fiber_for_unload.clone();
                        async move {
                            if let Err(err) = entry.dispose_async().await {
                                fiber.report_error(err);
                            }
                        }
                    });
                    join_all(futs).await;
                }
                Ok(())
            };

            if let Err(err) = run_with_timeout(
                self,
                unload_fut,
                dispose_timeout,
                sleep,
                use_root_deadlines,
                "dispose",
            )
            .await
            {
                self.report_error(err.clone());
                let mut data = write(&self.inner.data);
                data.disposables.clear();
                if !data.disposed && data.failure.is_none() {
                    data.failure = Some(err);
                }
            }

            self.clear_commit();
            self.advance_inactive();
        })
        .await;
    }

    fn update_active(&self) {
        let (value, epoch) = {
            let data = read(&self.inner.data);
            let value = match &data.validation {
                ValidationState::Fulfilled { value, .. } => Arc::clone(value),
                _ => Arc::new(()),
            };
            (value, data.epoch)
        };
        self.transition_state(Some(FiberState::Updating), true);
        let fiber = self.clone();
        self.inner.root.scheduler.spawn(Box::pin(async move {
            let fiber_tail = fiber.clone();
            let res = fiber
                .events()
                .cascade_async::<FiberUpdateEvent, _>(Arc::new(value), move || {
                    Box::pin(async move {
                        if read(&fiber_tail.inner.data).epoch == epoch {
                            fiber_tail.bump();
                        }
                        Ok(())
                    })
                })
                .await;
            if let Err(reason) = res {
                fiber.report_error(reason.clone());
                let mut data = write(&fiber.inner.data);
                if data.epoch == epoch {
                    data.failure = Some(reason);
                }
            }
            fiber.advance_active(epoch);
        }));
    }

    fn accept_update(&self) -> bool {
        let (superseded, winning_tx, committed_raw) = {
            let mut data = write(&self.inner.data);
            let is_fulfilled = matches!(
                data.pending_updates.last(),
                Some(PendingUpdate {
                    validation: ValidationState::Fulfilled { .. },
                    ..
                })
            );
            if !is_fulfilled {
                return false;
            }
            let mut winning = data.pending_updates.pop().unwrap();
            let superseded = std::mem::take(&mut data.pending_updates);
            data.validation = winning.validation.clone();
            let raw = data.validation.raw();
            (superseded, winning.tx.take(), raw)
        };

        for mut earlier in superseded {
            if let Some(tx) = earlier.tx.take() {
                let _ = tx.send(Err(CoreError::UpdateSuperseded(
                    UpdateSupersededError::new(),
                )));
            }
        }
        if let Some(cb) = &self.inner.options.commit
            && let Err(payload) =
                std::panic::catch_unwind(AssertUnwindSafe(|| cb(self, &committed_raw)))
        {
            self.report_error(CoreError::from_panic(payload, "fiber commit hook"));
        }
        if let Some(tx) = winning_tx {
            let _ = tx.send(Ok(()));
        }
        true
    }

    #[inline]
    fn needs_async_validation(&self) -> bool {
        if self.inner.options.config.is_some() {
            return true;
        }
        self.runtime()
            .is_some_and(|rt| rt.spec.config_validator.is_some())
    }

    pub(super) fn validate_config(&self) {
        if !self.needs_async_validation() {
            let waker = {
                let mut data = write(&self.inner.data);
                if data.disposed {
                    return;
                }
                let raw = match &data.validation {
                    ValidationState::Pending { raw, .. } => Arc::clone(raw),
                    _ => return,
                };
                data.validation = ValidationState::Fulfilled {
                    raw: Arc::clone(&raw),
                    value: raw,
                };
                if data.pending_updates.is_empty() {
                    data.config_waker.take()
                } else {
                    None
                }
            };
            if let Some(w) = waker {
                w.wake();
            }
            return;
        }
        let (raw, generation) = {
            let data = read(&self.inner.data);
            match &data.validation {
                ValidationState::Pending { raw, generation } => (Arc::clone(raw), *generation),
                _ => return,
            }
        };
        let fiber = self.clone();
        self.inner.root.scheduler.spawn(Box::pin(async move {
            let result = fiber.run_validation(Arc::clone(&raw)).await;
            let waker = {
                let mut data = write(&fiber.inner.data);
                let still_same = !data.disposed
                    && matches!(data.validation, ValidationState::Pending { generation: g, .. } if g == generation);
                if !still_same {
                    return;
                }
                data.validation = match result {
                    Ok(value) => ValidationState::Fulfilled { raw, value },
                    Err(reason) => ValidationState::Rejected { raw, reason },
                };
                if data.pending_updates.is_empty() {
                    data.config_waker.take()
                } else {
                    None
                }
            };
            if let Some(w) = waker {
                w.wake();
            }
        }));
    }

    pub(super) fn validate_update(
        &self,
        update_id: u64,
        generation: u64,
        raw: Arc<dyn Any + Send + Sync>,
    ) {
        if !self.needs_async_validation() {
            let (should_wake, should_advance) = {
                let mut data = write(&self.inner.data);
                if data.disposed {
                    return;
                }
                let Some(pos) = data.pending_updates.iter().position(|u| u.id == update_id) else {
                    return;
                };
                let same_gen = matches!(
                    data.pending_updates[pos].validation,
                    ValidationState::Pending { generation: g, .. } if g == generation
                );
                if !same_gen {
                    return;
                }
                data.pending_updates[pos].validation = ValidationState::Fulfilled {
                    raw: Arc::clone(&raw),
                    value: raw,
                };

                if let Some(last) = data.pending_updates.last() {
                    if matches!(last.validation, ValidationState::Pending { .. }) {
                        (None, false)
                    } else if let Some(w) = data.config_waker.take() {
                        (Some(w), false)
                    } else {
                        (None, true)
                    }
                } else if !matches!(data.validation, ValidationState::Pending { .. }) {
                    (data.config_waker.take(), false)
                } else {
                    (None, false)
                }
            };
            if let Some(w) = should_wake {
                w.wake();
            }
            if should_advance {
                self.advance(None);
            }
            return;
        }
        let fiber = self.clone();
        self.inner.root.scheduler.spawn(Box::pin(async move {
            let result = fiber.run_validation(Arc::clone(&raw)).await;
            let (rejected_tx, should_wake, should_advance) = {
                let mut data = write(&fiber.inner.data);
                if data.disposed {
                    return;
                }
                let Some(pos) = data.pending_updates.iter().position(|u| u.id == update_id) else {
                    return;
                };
                let same_gen = matches!(
                    data.pending_updates[pos].validation,
                    ValidationState::Pending { generation: g, .. } if g == generation
                );
                if !same_gen {
                    return;
                }
                let rejected_tx = match result {
                    Ok(value) => {
                        data.pending_updates[pos].validation =
                            ValidationState::Fulfilled { raw, value };
                        None
                    }
                    Err(reason) => {
                        let mut removed = data.pending_updates.remove(pos);
                        removed.tx.take().map(|tx| (tx, reason))
                    }
                };

                let (should_wake, should_advance) = if let Some(last) = data.pending_updates.last()
                {
                    if matches!(last.validation, ValidationState::Pending { .. }) {
                        (None, false)
                    } else if let Some(w) = data.config_waker.take() {
                        (Some(w), false)
                    } else {
                        (None, true)
                    }
                } else if !matches!(data.validation, ValidationState::Pending { .. }) {
                    (data.config_waker.take(), false)
                } else {
                    (None, false)
                };

                (rejected_tx, should_wake, should_advance)
            };

            if let Some((tx, reason)) = rejected_tx {
                let _ = tx.send(Err(reason));
            }
            if let Some(w) = should_wake {
                w.wake();
            }
            if should_advance {
                fiber.advance(None);
            }
        }));
    }

    async fn run_validation(
        &self,
        raw: Arc<dyn Any + Send + Sync>,
    ) -> Result<Arc<dyn Any + Send + Sync>, CoreError> {
        let runtime = self.runtime();
        let Some(runtime) = runtime else {
            return Ok(raw);
        };
        let validator = runtime.spec.config_validator.clone();
        let validate: ValidateFn = Arc::new(move |cfg| match &validator {
            Some(v) => v(cfg),
            None => Box::pin(async move { Ok(cfg) }),
        });

        let fut = match std::panic::catch_unwind(AssertUnwindSafe(|| {
            if let Some(hook) = &self.inner.options.config {
                hook(self.clone(), raw, validate)
            } else {
                validate(raw)
            }
        })) {
            Ok(fut) => fut,
            Err(payload) => return Err(CoreError::from_panic(payload, "config validator")),
        };
        match AssertUnwindSafe(fut).catch_unwind().await {
            Ok(res) => res,
            Err(payload) => Err(CoreError::from_panic(payload, "config validator")),
        }
    }

    pub(super) fn emit_fiber_event(&self) {
        if let Err(err) = self
            .ctx()
            .components()
            .events()
            .emit::<FiberLifecycleEvent>(self)
        {
            self.report_error(CoreError::Aggregate(err));
        }
    }

    pub(super) fn emit_replace_event(&self) {
        if let Err(err) = self.ctx().components().events().emit::<ReplaceEvent>(self) {
            self.report_error(CoreError::Aggregate(err));
        }
    }

    fn emit_status_event(&self, old_state: FiberState) {
        let change = StatusChange {
            fiber: self.clone(),
            old_state,
        };
        if let Err(err) = self
            .ctx()
            .components()
            .events()
            .emit::<StatusEvent>(&change)
        {
            self.report_error(CoreError::Aggregate(err));
        }
    }

    pub(super) fn report_error(&self, error: CoreError) {
        self.ctx().components().report_error(self, error);
    }

    pub(super) fn wait_inertia(&self) -> WaitInertia {
        WaitInertia {
            fiber: self.clone(),
        }
    }
}

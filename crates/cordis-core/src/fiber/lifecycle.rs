use crate::component::{ComponentRuntime, Inject};
use crate::context::{BaseContextScope, Context, RootState};
use crate::error::{CoreError, FiberError, FiberErrorCode, UpdateSupersededError};
use crate::events::{EventEmitter, EventEmitterInner, EventOptions};
use crate::lock::{read, write};
use crate::reflect::{AdmissionCache, LocalAdmission};
use crate::scheduler::oneshot;
use futures_util::future::BoxFuture;
use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use super::abort::AbortSignal;
use super::disposable::{Disposable, EffectOutput};
use super::futures::{SettleFuture, UpdateFuture};
use super::options::{FiberOptions, FiberUpdateEvent};
use super::state::{
    Fiber, FiberData, FiberInner, FiberSnapshot, FiberState, PendingUpdate, ValidationState,
};

static NEXT_UPDATE_ID: AtomicU64 = AtomicU64::new(1);

impl Fiber {
    pub(crate) fn new_root(root: Arc<RootState>) -> Self {
        let initial_cfg: Arc<dyn Any + Send + Sync> = Arc::new(());
        let inner = Arc::new(FiberInner {
            id: 0,
            root,
            events: Arc::new(EventEmitterInner::new("ctx.fiber")),
            options: FiberOptions::default(),
            use_root_deadlines: cfg!(not(target_arch = "wasm32")),
            base_scope: OnceLock::new(),
            parent: OnceLock::new(),
            local_admission: RwLock::new(LocalAdmission::default()),
            admission_cache: RwLock::new(AdmissionCache::default()),
            data: RwLock::new(FiberData {
                disposed: false,
                state: FiberState::Active,
                has_inertia: false,
                inertia_waiters: Vec::new(),
                failure: None,
                epoch: 0,
                generation: 1,
                runtime: None,
                validation: ValidationState::Fulfilled {
                    raw: Arc::clone(&initial_cfg),
                    value: initial_cfg,
                },
                validation_gen: 0,
                pending_updates: Vec::new(),
                config_waker: None,
                inject: Inject::empty(),
                staged: HashMap::new(),
                committed: Some(HashMap::new()),
                provisions: HashMap::new(),
                release_waiters: Vec::new(),
                disposables: BTreeMap::new(),
                signal: None,
                active_tasks: 0,
                task_waiters: Vec::new(),
                ctx: None,
                root_ctx: None,
                parent_disposer: None,
            }),
        });
        Self { inner }
    }

    pub(crate) fn attach_root_ctx(&self, ctx: Context) {
        let _ = self
            .inner
            .base_scope
            .set(BaseContextScope::from_context(&ctx));
        {
            let mut data = write(&self.inner.data);
            data.ctx = Some(ctx.clone());
            data.root_ctx = Some(ctx);
        }
        self.rebuild_local_admission();
    }

    pub(crate) fn clear_disposables(&self) {
        write(&self.inner.data).disposables.clear();
    }

    pub(crate) fn new_child(
        parent: Context,
        config: Arc<dyn Any + Send + Sync>,
        inject: Inject,
        runtime: Arc<ComponentRuntime>,
        options: FiberOptions,
    ) -> Result<Self, CoreError> {
        let root = Arc::clone(&parent.inner.root);
        let (options, use_root_deadlines) = root.resolve_fiber_options(options);
        let id = root.components.allocate_id();
        let parent_cell = OnceLock::new();
        let _ = parent_cell.set(parent.clone());
        let fiber = Self {
            inner: Arc::new(FiberInner {
                id,
                root: Arc::clone(&root),
                events: Arc::new(EventEmitterInner::new("ctx.fiber")),
                options,
                use_root_deadlines,
                base_scope: OnceLock::new(),
                parent: parent_cell,
                local_admission: RwLock::new(LocalAdmission::default()),
                admission_cache: RwLock::new(AdmissionCache::default()),
                data: RwLock::new(FiberData {
                    disposed: false,
                    state: FiberState::Pending,
                    has_inertia: false,
                    inertia_waiters: Vec::new(),
                    failure: None,
                    epoch: 0,
                    generation: 0,
                    runtime: Some(Arc::clone(&runtime)),
                    validation: ValidationState::Pending {
                        raw: Arc::clone(&config),
                        generation: 1,
                    },
                    validation_gen: 1,
                    pending_updates: Vec::new(),
                    config_waker: None,
                    inject: Inject::empty(),
                    staged: HashMap::new(),
                    committed: None,
                    provisions: HashMap::new(),
                    release_waiters: Vec::new(),
                    disposables: BTreeMap::new(),
                    signal: None,
                    active_tasks: 0,
                    task_waiters: Vec::new(),
                    ctx: None,
                    root_ctx: parent.fiber().root_ctx(),
                    parent_disposer: None,
                }),
            }),
        };

        let fiber_ctx = parent.with_fiber(fiber.clone());
        let _ = fiber
            .inner
            .base_scope
            .set(BaseContextScope::from_context(&fiber_ctx));
        write(&fiber.inner.data).ctx = Some(fiber_ctx);

        let fiber_for_setup = fiber.clone();
        let disposer = parent.fiber().effect_in_context(
            &parent,
            move || {
                runtime.add_fiber(fiber_for_setup.clone());
                fiber_for_setup.inner.root.components.register_fiber_deps(
                    &fiber_for_setup,
                    &inject,
                    &runtime,
                );
                fiber_for_setup.set_inject_internal(inject);
                fiber_for_setup.emit_fiber_event();
                fiber_for_setup.validate_config();
                fiber_for_setup.advance_inactive();

                let fiber_for_dispose = fiber_for_setup.clone();
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        fiber_for_dispose.perform_child_dispose().await;
                        Ok(())
                    })
                }))
            },
            Some("ctx.use()"),
        )?;

        write(&fiber.inner.data).parent_disposer = Some(disposer);
        Ok(fiber)
    }

    async fn perform_child_dispose(&self) {
        let (pending, inject_names, runtime_opt) = {
            let mut data = write(&self.inner.data);
            if data.disposed {
                // Still wait for inertia if already marked disposed.
                (Vec::new(), Vec::new(), None)
            } else {
                data.disposed = true;
                let pending = std::mem::take(&mut data.pending_updates);
                let inject_names = data.inject.names();
                let runtime_opt = data.runtime.clone();
                (pending, inject_names, runtime_opt)
            }
        };

        for mut upd in pending {
            if let Some(tx) = upd.tx.take() {
                let _ = tx.send(Err(CoreError::UpdateSuperseded(
                    UpdateSupersededError::new(),
                )));
            }
        }

        if let Some(runtime) = runtime_opt {
            self.inner.root.components.unregister_fiber_deps(self.id());
            let empty = runtime.remove_fiber(self.id());
            for name in &inject_names {
                self.inner.root.services.untrack(self.id(), name);
            }
            if empty {
                self.inner.root.components.unregister(runtime.id());
            }
            self.emit_fiber_event();
            self.bump();
            if let Some(cb) = &self.inner.options.dispose
                && let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| cb(self)))
            {
                self.report_error(CoreError::from_panic(payload, "fiber dispose hook"));
            }
        }

        self.wait_inertia().await;
        let dropped_data = {
            let initial_cfg: Arc<dyn Any + Send + Sync> = Arc::new(());
            let mut data = write(&self.inner.data);
            (
                data.ctx.take(),
                data.root_ctx.take(),
                data.runtime.take(),
                data.parent_disposer.take(),
                std::mem::take(&mut data.staged),
                data.committed.take(),
                std::mem::take(&mut data.provisions),
                std::mem::take(&mut data.disposables),
                data.signal.take(),
                data.failure.take(),
                std::mem::replace(
                    &mut data.validation,
                    ValidationState::Fulfilled {
                        raw: Arc::clone(&initial_cfg),
                        value: initial_cfg,
                    },
                ),
            )
        };
        let dropped_local = {
            let mut local = write(&self.inner.local_admission);
            std::mem::take(&mut *local)
        };
        let dropped_cache = {
            let mut cache = write(&self.inner.admission_cache);
            std::mem::take(&mut *cache)
        };
        drop(dropped_cache);
        drop(dropped_local);
        drop(dropped_data);
    }

    /// Unique identifier within the component registry (`0` for the root fiber).
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Returns whether this is the root fiber (`id == 0`).
    pub fn is_root(&self) -> bool {
        self.inner.id == 0
    }

    /// Returns the immutable acyclic base scope of this fiber without locking.
    #[inline]
    pub(crate) fn base_scope(&self) -> &BaseContextScope {
        self.inner
            .base_scope
            .get()
            .expect("fiber base_scope not initialized")
    }

    #[inline]
    pub(crate) fn root_state(&self) -> &RootState {
        &self.inner.root
    }

    /// Returns the context owned by this fiber.
    pub fn ctx(&self) -> Context {
        let data = read(&self.inner.data);
        if let Some(ctx) = &data.ctx {
            return ctx.clone();
        }
        let generation = data.generation;
        drop(data);
        Context::from_base_scope(
            self.base_scope(),
            Arc::clone(&self.inner.root),
            self.clone(),
            generation,
        )
    }

    pub(crate) fn root_ctx(&self) -> Option<Context> {
        read(&self.inner.data).root_ctx.clone()
    }

    /// Returns the parent context on which this fiber was instantiated (`None` for root).
    #[inline]
    pub fn parent(&self) -> Option<Context> {
        self.inner.parent.get().cloned()
    }

    /// Returns the shared [`ComponentRuntime`], or `None` for the root fiber.
    pub fn runtime(&self) -> Option<Arc<ComponentRuntime>> {
        read(&self.inner.data).runtime.clone()
    }

    /// Display name inherited from the nearest named ancestor fiber, or `"root"`.
    pub fn name(&self) -> String {
        let mut cursor = self.clone();
        loop {
            if let Some(rt) = cursor.runtime()
                && let Some(name) = rt.name()
            {
                return name.to_owned();
            }
            match cursor.parent() {
                Some(parent) => cursor = parent.fiber().clone(),
                None => return "root".to_owned(),
            }
        }
    }

    /// Returns the current raw configuration retained for this fiber.
    pub fn config(&self) -> Arc<dyn Any + Send + Sync> {
        read(&self.inner.data).validation.raw()
    }

    /// Returns the current [`Inject`] declaration of this fiber.
    pub fn inject(&self) -> Inject {
        read(&self.inner.data).inject.clone()
    }

    pub(crate) fn inject_metadata<M: Clone + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Option<M> {
        read(&self.inner.data).inject.get_metadata::<M>(name)
    }

    /// Current [`FiberState`] of this fiber.
    pub fn state(&self) -> FiberState {
        read(&self.inner.data).state
    }

    /// Snapshot of the current lifecycle state and associated data.
    pub fn snapshot(&self) -> FiberSnapshot {
        let data = read(&self.inner.data);
        match data.state {
            FiberState::Pending => {
                let mut missing: Vec<String> = data
                    .inject
                    .names()
                    .into_iter()
                    .filter(|name| !data.staged.contains_key(name))
                    .collect();
                missing.sort();
                FiberSnapshot::Pending { missing }
            }
            FiberState::Loading => FiberSnapshot::Loading,
            FiberState::Active => FiberSnapshot::Active,
            FiberState::Updating => FiberSnapshot::Updating,
            FiberState::Failed => FiberSnapshot::Failed {
                reason: data
                    .failure
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
            },
            FiberState::Unloading => FiberSnapshot::Unloading,
            FiberState::Disposed => FiberSnapshot::Disposed,
        }
    }

    /// Returns whether this fiber has a lifecycle phase in flight (`Loading`, `Updating`, or `Unloading`).
    pub fn has_inertia(&self) -> bool {
        read(&self.inner.data).has_inertia
    }

    /// Whether this fiber is in a running state (`Loading`, `Active`, or `Updating`) and not disposed.
    pub fn is_running(&self) -> bool {
        let data = read(&self.inner.data);
        !data.disposed
            && matches!(
                data.state,
                FiberState::Loading | FiberState::Active | FiberState::Updating
            )
    }

    /// Whether this fiber is in a ready state that provides services (`Active` or `Updating`).
    pub fn is_ready(&self) -> bool {
        matches!(self.state(), FiberState::Active | FiberState::Updating)
    }

    /// Returns the monotonic activation generation counter of this fiber.
    pub fn generation(&self) -> u64 {
        read(&self.inner.data).generation
    }

    /// Returns `Err(FiberError::new(FiberErrorCode::NotRunning))` if this fiber is not running.
    pub fn assert_running(&self) -> Result<(), FiberError> {
        if self.is_running() {
            Ok(())
        } else {
            Err(FiberError::new(FiberErrorCode::NotRunning))
        }
    }

    /// Verifies that this fiber is running AND its active generation matches `generation`.
    pub fn assert_running_generation(&self, generation: u64) -> Result<(), FiberError> {
        let data = read(&self.inner.data);
        let running = !data.disposed
            && matches!(
                data.state,
                FiberState::Loading | FiberState::Active | FiberState::Updating
            );
        if !running {
            return Err(FiberError::new(FiberErrorCode::NotRunning));
        }
        if data.generation != generation {
            return Err(FiberError::stale_context(data.generation, generation));
        }
        Ok(())
    }

    pub(super) fn advance_generation(&self) {
        let mut data = write(&self.inner.data);
        data.generation += 1;
        let next_gen = data.generation;
        if let Some(ctx) = data.ctx.take() {
            let fresh = ctx.with_generation(next_gen);
            if self.is_root() {
                data.root_ctx = Some(fresh.clone());
            }
            data.ctx = Some(fresh);
        }
    }

    /// Returns the [`EventEmitter`] for fiber-local events (`update`).
    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.ctx(), Arc::clone(&self.inner.events))
    }

    /// Subscribes an async cascade listener to this fiber's `update` event.
    /// Calling `next()` marks the fiber for restart; omitting `next()` applies the update in place.
    pub fn on_update<F>(&self, listener: F) -> Result<Disposable, CoreError>
    where
        F: Fn(
                Arc<dyn Any + Send + Sync>,
                Arc<dyn Fn() -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>,
            ) -> BoxFuture<'static, Result<(), CoreError>>
            + Send
            + Sync
            + 'static,
    {
        self.events().on_cascade_async::<FiberUpdateEvent, _>(
            move |payload, next| listener(Arc::clone(&*payload), next),
            EventOptions::default(),
        )
    }

    /// Waits for all in-flight lifecycle phases to finish and returns the settled [`FiberSnapshot`].
    pub fn settle(&self) -> SettleFuture {
        SettleFuture {
            fiber: self.clone(),
        }
    }

    /// Waits until the fiber settles and checks that it reached [`FiberState::Active`],
    /// matching `await fiber` in JavaScript Cordis.
    pub async fn await_active(&self) -> Result<(), CoreError> {
        match self.settle().await {
            FiberSnapshot::Active => Ok(()),
            FiberSnapshot::Failed { reason } => Err(read(&self.inner.data)
                .failure
                .clone()
                .unwrap_or(CoreError::Custom(reason))),
            FiberSnapshot::Pending { missing } => {
                let err = match crate::diagnostics::collect_pending_diagnostic(
                    &self.inner.root.components,
                    self,
                ) {
                    Some(diag) => FiberError::pending_with_details(
                        Some(diag.name),
                        diag.missing,
                        diag.suggestions,
                        diag.cycle,
                    ),
                    None => FiberError::pending(missing),
                };
                Err(CoreError::Fiber(err))
            }
            FiberSnapshot::Disposed => {
                Err(CoreError::Fiber(FiberError::new(FiberErrorCode::Disposed)))
            }
            _ => unreachable!("settle() always returns a settled snapshot"),
        }
    }

    /// Disposes this fiber (or restarts the root fiber) and resolves once teardown completes.
    pub fn dispose(&self) -> BoxFuture<'static, Result<(), CoreError>> {
        let fiber = self.clone();
        Box::pin(async move {
            if fiber.is_root() {
                fiber.restart()?;
                fiber.settle().await;
                return Ok(());
            }
            let disposer = read(&fiber.inner.data).parent_disposer.clone();
            if let Some(d) = disposer {
                d.dispose().await?;
            } else {
                fiber.perform_child_dispose().await;
            }
            fiber.settle().await;
            Ok(())
        })
    }

    /// Schedules a reload of this fiber with its current configuration.
    pub fn restart(&self) -> Result<(), FiberError> {
        {
            let mut data = write(&self.inner.data);
            if data.disposed {
                return Err(FiberError::new(FiberErrorCode::Disposed));
            }
            data.failure = None;
        }
        self.bump();
        Ok(())
    }

    /// Queues a configuration update for this fiber and returns a future that settles
    /// when the update is accepted, rejected by validation, or superseded (`UpdateSupersededError`).
    pub fn update(&self, config: Arc<dyn Any + Send + Sync>) -> UpdateFuture {
        let (tx, rx) = oneshot();
        let disposed = {
            let data = read(&self.inner.data);
            data.disposed
        };
        if disposed {
            let _ = tx.send(Err(CoreError::Fiber(FiberError::new(
                FiberErrorCode::Disposed,
            ))));
            return UpdateFuture {
                rx,
                root: Arc::clone(&self.inner.root),
            };
        }

        let update_id = NEXT_UPDATE_ID.fetch_add(1, Ordering::Relaxed);
        let generation = {
            let mut data = write(&self.inner.data);
            data.validation_gen += 1;
            let generation = data.validation_gen;
            data.pending_updates.push(PendingUpdate {
                id: update_id,
                validation: ValidationState::Pending {
                    raw: Arc::clone(&config),
                    generation,
                },
                tx: Some(tx),
            });
            generation
        };
        self.validate_update(update_id, generation, config);
        UpdateFuture {
            rx,
            root: Arc::clone(&self.inner.root),
        }
    }

    /// Replaces the dependency declaration of this fiber.
    pub fn set_inject(&self, inject: impl Into<Inject>) -> Result<(), FiberError> {
        if read(&self.inner.data).disposed {
            return Err(FiberError::new(FiberErrorCode::Disposed));
        }
        let inject = inject.into();
        if !self.is_root() {
            self.inner
                .root
                .components
                .validate_set_inject(self, &inject)?;
        }
        self.set_inject_internal(inject);
        self.advance(None);
        Ok(())
    }

    pub(crate) fn replace_runtime(&self, runtime: Arc<ComponentRuntime>, inject: Inject) {
        let old_runtime = {
            let mut data = write(&self.inner.data);
            data.runtime.replace(Arc::clone(&runtime))
        };
        if let Some(old) = old_runtime
            && old.id() != runtime.id()
        {
            old.remove_fiber(self.id());
            runtime.add_fiber(self.clone());
        }
        self.inner
            .root
            .components
            .update_fiber_runtime(self, &runtime);
        self.set_inject_internal(inject);
        self.emit_replace_event();

        let (raw_cfg, pending_to_revalidate) = {
            let mut data = write(&self.inner.data);
            let raw_cfg = data.validation.raw();
            data.validation_gen += 1;
            let cfg_gen = data.validation_gen;
            data.validation = ValidationState::Pending {
                raw: Arc::clone(&raw_cfg),
                generation: cfg_gen,
            };
            let mut list = Vec::new();
            let mut next_gen = data.validation_gen;
            for upd in &mut data.pending_updates {
                next_gen += 1;
                let ugen = next_gen;
                let uraw = upd.validation.raw();
                upd.validation = ValidationState::Pending {
                    raw: Arc::clone(&uraw),
                    generation: ugen,
                };
                list.push((upd.id, ugen, uraw));
            }
            data.validation_gen = next_gen;
            data.failure = None;
            (raw_cfg, list)
        };
        let _ = raw_cfg;
        self.validate_config();
        for (uid, ugen, uraw) in pending_to_revalidate {
            self.validate_update(uid, ugen, uraw);
        }
        self.bump();
    }

    /// Returns the [`AbortSignal`] for the current execution of this fiber,
    /// aborted as soon as the fiber leaves its running state.
    pub fn signal(&self) -> AbortSignal {
        let mut data = write(&self.inner.data);
        let running = !data.disposed
            && matches!(
                data.state,
                FiberState::Loading | FiberState::Active | FiberState::Updating
            );
        if !running {
            return AbortSignal::already_aborted();
        }
        data.signal.get_or_insert_with(AbortSignal::new).clone()
    }

    /// Runs `fut` as an active task on this fiber, delaying effect disposal during
    /// unloading until the task settles.
    pub fn task<T, Fut>(&self, fut: Fut) -> Result<BoxFuture<'static, T>, FiberError>
    where
        T: Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
    {
        self.assert_running()?;
        write(&self.inner.data).active_tasks += 1;
        let fiber = self.clone();
        Ok(Box::pin(async move {
            struct TaskGuard(Fiber);
            impl Drop for TaskGuard {
                fn drop(&mut self) {
                    let waiters = {
                        let mut data = write(&self.0.inner.data);
                        data.active_tasks = data.active_tasks.saturating_sub(1);
                        if data.active_tasks == 0 {
                            std::mem::take(&mut data.task_waiters)
                        } else {
                            Vec::new()
                        }
                    };
                    for w in waiters {
                        w.wake();
                    }
                    self.0.inner.root.scheduler.wake_all();
                }
            }
            let _guard = TaskGuard(fiber);
            fut.await
        }))
    }
}

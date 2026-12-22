use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_core::{
    AggregateError, Component, Context, CoreError, EffectOutput, Fiber, FiberError, FiberErrorCode,
    FiberSnapshot,
};
use cordis_spec::{ConfigValue, GroupAction, diff_group};
use futures_util::future::{Either, join_all, select};

use super::signal::CompletionSignal;
use super::validation::{decl_id, ensure_valid_group_config};

/// Metadata key used to store a [`Group`] handle on its owning [`Context`].
pub const GROUP_META_KEY: &str = "cordis.group";

/// Write-back callback invoked by a child spec fiber when its configuration mutates at runtime.
pub type CommitHook = Arc<dyn Fn(&Fiber, ConfigValue) + Send + Sync>;

/// Notification callback invoked by [`Group`] when a child spec commits a runtime mutation.
pub type GroupCommitCallback = Arc<dyn Fn(&str, &ConfigValue) + Send + Sync>;

/// Factory callback responsible for instantiating a child spec [`Fiber`] for a declaration.
pub type SpecSpawner = Arc<
    dyn Fn(&Context, ConfigValue, CommitHook) -> Result<Fiber, CoreError> + Send + Sync + 'static,
>;

pub(crate) struct GroupState {
    pub(crate) config: Vec<ConfigValue>,
    pub(crate) config_index: HashMap<String, usize>,
    children: HashMap<String, Fiber>,
    dying: HashMap<u64, CompletionSignal>,
    next_dying_id: u64,
    pending_updates: HashMap<u64, CompletionSignal>,
    next_update_id: u64,
    update_errors: Vec<String>,
    revision: u64,
    disposed: bool,
    on_commit: Option<GroupCommitCallback>,
}

/// Native Rust `Group` managing keyed child spec fibers on a [`Context`].
#[derive(Clone)]
pub struct Group {
    ctx: Context,
    spawner: SpecSpawner,
    pub(crate) state: Arc<Mutex<GroupState>>,
}

enum ConfigCommit {
    Replace {
        next: Vec<ConfigValue>,
        next_index: HashMap<String, usize>,
    },
    Patch,
}

impl Group {
    /// Creates a new [`Group`] bound to `ctx` using `spawner` to instantiate child fibers.
    pub fn new(ctx: Context, spawner: SpecSpawner) -> Self {
        Self {
            ctx,
            spawner,
            state: Arc::new(Mutex::new(GroupState {
                config: Vec::new(),
                config_index: HashMap::new(),
                children: HashMap::new(),
                dying: HashMap::new(),
                next_dying_id: 1,
                pending_updates: HashMap::new(),
                next_update_id: 1,
                update_errors: Vec::new(),
                revision: 0,
                disposed: false,
                on_commit: None,
            })),
        }
    }

    /// Attaches a [`GroupCommitCallback`] invoked whenever a child spec commits a runtime mutation.
    pub fn with_on_commit(self, callback: GroupCommitCallback) -> Self {
        lock(&self.state).on_commit = Some(callback);
        self
    }

    /// Replaces the [`GroupCommitCallback`] invoked when a child spec commits a runtime mutation.
    pub fn set_on_commit(&self, callback: Option<GroupCommitCallback>) {
        lock(&self.state).on_commit = callback;
    }

    /// Creates a [`cordis_core::Component`] that instantiates a [`Group`] from a
    /// `Vec<ConfigValue>` configuration, handles in-place `update` events, and waits
    /// for dying children on teardown.
    pub fn component(spawner: SpecSpawner) -> Component {
        Component::with_config::<Vec<ConfigValue>, _>(move |ctx, initial_config| {
            let group = Group::new(ctx.clone(), Arc::clone(&spawner));
            ensure_valid_group_config(&initial_config)?;

            group.reconcile((*initial_config).clone())?;

            let update_group = group.clone();
            let _update_sub = ctx.fiber().on_update(move |next_cfg, _next| {
                let update_group = update_group.clone();
                Box::pin(async move {
                    let next_list = next_cfg
                        .downcast::<Vec<ConfigValue>>()
                        .map_err(|_| CoreError::custom("group update config type mismatch"))?;
                    ensure_valid_group_config(&next_list)?;
                    update_group.reconcile((*next_list).clone())?;
                    Ok(())
                })
            })?;

            let teardown_group = group.clone();
            Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                    teardown_group.dispose().await;
                    Ok(())
                })
            }))
        })
        .with_name("@cordisjs/group")
    }

    /// Returns the context owned by this group.
    pub fn ctx(&self) -> &Context {
        &self.ctx
    }

    /// Returns the current reconciliation / write-back revision counter.
    pub fn revision(&self) -> u64 {
        lock(&self.state).revision
    }

    /// Returns a snapshot of the current declarations managed by this group.
    pub fn config(&self) -> Vec<ConfigValue> {
        lock(&self.state).config.clone()
    }

    /// Returns the live child [`Fiber`] for `id`, if present.
    pub fn child(&self, id: &str) -> Option<Fiber> {
        lock(&self.state).children.get(id).cloned()
    }

    /// Returns all currently managed child `(id, Fiber)` pairs.
    pub fn children(&self) -> Vec<(String, Fiber)> {
        lock(&self.state)
            .children
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Returns the number of currently active child declarations.
    pub fn len(&self) -> usize {
        lock(&self.state).children.len()
    }

    /// Returns whether this group currently has no child declarations.
    pub fn is_empty(&self) -> bool {
        lock(&self.state).children.is_empty()
    }

    /// Returns the number of child disposals currently in flight.
    pub fn dying_count(&self) -> usize {
        lock(&self.state).dying.len()
    }

    #[doc(hidden)]
    #[must_use]
    pub fn config_index_snapshot(&self) -> (Vec<ConfigValue>, HashMap<String, usize>) {
        let state = lock(&self.state);
        (state.config.clone(), state.config_index.clone())
    }

    /// Diff `next` against the current declarations via [`cordis_spec::diff_group`]
    /// and apply the resulting lifecycle actions.
    pub fn reconcile(&self, next: Vec<ConfigValue>) -> Result<Vec<GroupAction>, CoreError> {
        ensure_valid_group_config(&next)?;

        let mut next_index = HashMap::with_capacity(next.len());
        for (idx, item) in next.iter().enumerate() {
            if let Some(id) = decl_id(item) {
                next_index.insert(id.to_owned(), idx);
            }
        }

        let prev = {
            let state = lock(&self.state);
            if state.disposed {
                return Err(CoreError::Fiber(FiberError::new(FiberErrorCode::Disposed)));
            }
            state.config.clone()
        };

        let actions = diff_group(&prev, &next);
        self.apply_actions_staged(&actions, ConfigCommit::Replace { next, next_index })?;
        Ok(actions)
    }

    /// Apply a pre-computed slice of [`GroupAction`]s (e.g., emitted by
    /// `crate::ConfigEngine::load_and_reconcile`).
    pub fn apply_actions(&self, actions: &[GroupAction]) -> Result<(), CoreError> {
        if lock(&self.state).disposed {
            return Err(CoreError::Fiber(FiberError::new(FiberErrorCode::Disposed)));
        }
        if actions.is_empty() {
            return Ok(());
        }
        self.apply_actions_staged(actions, ConfigCommit::Patch)
    }

    fn apply_actions_staged(
        &self,
        actions: &[GroupAction],
        config_commit: ConfigCommit,
    ) -> Result<(), CoreError> {
        // Phase 1 (staging): spawn every `Create` fiber into a temporary buffer
        // without mutating `GroupState`. On any spawn error, roll back all
        // previously staged fibers via `track_disposal`.
        let mut staged: Vec<Fiber> = Vec::new();
        for action in actions {
            if let GroupAction::Create { id, config } = action {
                let commit_hook = self.make_commit_hook(id.clone());
                match (self.spawner)(&self.ctx, config.clone(), commit_hook) {
                    Ok(fiber) => staged.push(fiber),
                    Err(err) => {
                        for fiber in staged {
                            self.track_disposal(fiber);
                        }
                        return Err(err);
                    }
                }
            }
        }

        // Phase 2 (atomic commit): all `Create` spawns succeeded. Commit config,
        // index, children, and revision under a single lock, collecting replaced/
        // removed fibers for disposal and live targets for updates.
        let mut staged_iter = staged.into_iter();
        let mut to_dispose: Vec<Fiber> = Vec::new();
        let mut updates_to_dispatch: Vec<(String, Fiber, ConfigValue)> = Vec::new();

        let committed = {
            let mut state = lock(&self.state);
            if state.disposed {
                false
            } else {
                match config_commit {
                    ConfigCommit::Replace { next, next_index } => {
                        state.config = next;
                        state.config_index = next_index;
                    }
                    ConfigCommit::Patch => {
                        for action in actions {
                            match action {
                                GroupAction::Create { id, config }
                                | GroupAction::Update { id, config } => {
                                    if let Some(&idx) = state.config_index.get(id) {
                                        state.config[idx] = config.clone();
                                    } else {
                                        let idx = state.config.len();
                                        state.config.push(config.clone());
                                        state.config_index.insert(id.clone(), idx);
                                    }
                                }
                                GroupAction::Remove { id } => {
                                    if let Some(idx) = state.config_index.remove(id) {
                                        state.config.swap_remove(idx);
                                        if idx < state.config.len()
                                            && let Some(moved_id) =
                                                decl_id(&state.config[idx]).map(str::to_owned)
                                        {
                                            state.config_index.insert(moved_id, idx);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                state.revision += 1;

                for action in actions {
                    match action {
                        GroupAction::Create { id, .. } => {
                            if let Some(fiber) = staged_iter.next()
                                && let Some(old_fiber) = state.children.insert(id.clone(), fiber)
                            {
                                to_dispose.push(old_fiber);
                            }
                        }
                        GroupAction::Remove { id } => {
                            if let Some(removed) = state.children.remove(id) {
                                to_dispose.push(removed);
                            }
                        }
                        GroupAction::Update { .. } => {}
                    }
                }

                for action in actions {
                    if let GroupAction::Update { id, config } = action
                        && let Some(fiber) = state.children.get(id).cloned()
                    {
                        updates_to_dispatch.push((id.clone(), fiber, config.clone()));
                    }
                }

                true
            }
        };

        if !committed {
            for fiber in staged_iter {
                self.track_disposal(fiber);
            }
            return Err(CoreError::Fiber(FiberError::new(FiberErrorCode::Disposed)));
        }

        for (id, fiber, config) in updates_to_dispatch {
            self.dispatch_update(id, fiber, config);
        }

        for fiber in to_dispose {
            self.track_disposal(fiber);
        }

        Ok(())
    }

    fn dispatch_update(&self, child_id: String, fiber: Fiber, config: ConfigValue) {
        let boxed: Arc<dyn Any + Send + Sync> = Arc::new(config);
        let update_fut = fiber.update(boxed);
        let signal = CompletionSignal::new();
        let update_id = {
            let mut state = lock(&self.state);
            let uid = state.next_update_id;
            state.next_update_id += 1;
            state.pending_updates.insert(uid, signal.clone());
            uid
        };
        let update_state = Arc::clone(&self.state);
        self.ctx.spawn(Box::pin(async move {
            let result = update_fut.await;
            {
                let mut guard = lock(&update_state);
                guard.pending_updates.remove(&update_id);
                if let Err(err) = result
                    && !matches!(err, CoreError::UpdateSuperseded(_))
                {
                    guard.update_errors.push(format!("{child_id}: {err}"));
                }
            }
            signal.complete();
        }));
    }

    fn make_commit_hook(&self, id: String) -> CommitHook {
        let state = Arc::clone(&self.state);
        Arc::new(move |caller: &Fiber, next: ConfigValue| {
            let on_commit = {
                let mut guard = lock(&state);
                // A disposed group or a child that has not yet been committed to
                // `state.children` (such as a fiber staged in Phase 1), or has been
                // removed or replaced, must not write back to `state.config`.
                if guard.disposed {
                    return;
                }
                let Some(current) = guard.children.get(&id) else {
                    return;
                };
                if current.id() != caller.id() {
                    return;
                }
                let Some(&index) = guard.config_index.get(&id) else {
                    return;
                };
                if guard.config[index] == next {
                    return;
                }
                guard.config[index] = next.clone();
                guard.revision += 1;
                guard.on_commit.clone()
            };
            if let Some(cb) = on_commit {
                cb(&id, &next);
            }
        })
    }

    fn track_disposal(&self, fiber: Fiber) {
        let signal = CompletionSignal::new();
        let dying_id = {
            let mut guard = lock(&self.state);
            let id = guard.next_dying_id;
            guard.next_dying_id += 1;
            guard.dying.insert(id, signal.clone());
            id
        };

        let cleanup_state = Arc::clone(&self.state);
        self.ctx.spawn(Box::pin(async move {
            let _ = fiber.dispose().await;
            lock(&cleanup_state).dying.remove(&dying_id);
            signal.complete();
        }));
    }

    async fn drive_signals(&self, signals: Vec<CompletionSignal>) {
        if signals.is_empty() {
            return;
        }
        let wait = join_all(signals.into_iter().map(|s| s.wait()));
        let flush = self.ctx.flush();
        match select(wait, flush).await {
            Either::Left((_done, _flush)) => {}
            Either::Right(((), remaining_wait)) => {
                remaining_wait.await;
            }
        }
    }

    /// Dispose all currently managed children and wait for every in-flight disposal to complete.
    pub async fn dispose(&self) {
        let children: Vec<Fiber> = {
            let mut state = lock(&self.state);
            state.disposed = true;
            state.children.drain().map(|(_, f)| f).collect()
        };
        for child in children {
            self.track_disposal(child);
        }
        loop {
            let (dying, updates): (Vec<CompletionSignal>, Vec<CompletionSignal>) = {
                let state = lock(&self.state);
                (
                    state.dying.values().cloned().collect(),
                    state.pending_updates.values().cloned().collect(),
                )
            };
            if dying.is_empty() && updates.is_empty() {
                break;
            }
            self.drive_signals(dying).await;
            self.drive_signals(updates).await;
        }
    }

    /// Wait until the group has realized its current declarations and every child has settled.
    /// Returns [`AggregateError`] if one or more child fibers or updates failed.
    pub async fn settle(&self) -> Result<(), AggregateError> {
        loop {
            let group_fiber = self.ctx.fiber();
            if group_fiber.has_inertia() {
                group_fiber.settle().await;
                continue;
            }

            let dying: Vec<CompletionSignal> = lock(&self.state).dying.values().cloned().collect();
            if !dying.is_empty() {
                self.drive_signals(dying).await;
                continue;
            }

            let pending_updates: Vec<CompletionSignal> = lock(&self.state)
                .pending_updates
                .values()
                .cloned()
                .collect();
            if !pending_updates.is_empty() {
                self.drive_signals(pending_updates).await;
                continue;
            }

            let (revision, children): (u64, Vec<Fiber>) = {
                let state = lock(&self.state);
                (state.revision, state.children.values().cloned().collect())
            };

            let snapshots: Vec<(Fiber, FiberSnapshot)> =
                join_all(children.iter().cloned().map(|fiber| async move {
                    let snap = fiber.settle().await;
                    (fiber, snap)
                }))
                .await;

            // Check whether the group changed while awaiting child convergence.
            let changed = {
                let state = lock(&self.state);
                if group_fiber.has_inertia()
                    || state.revision != revision
                    || !state.dying.is_empty()
                    || !state.pending_updates.is_empty()
                    || state.children.len() != children.len()
                {
                    true
                } else {
                    let prev_ids: HashSet<u64> = children.iter().map(Fiber::id).collect();
                    state
                        .children
                        .values()
                        .any(|fiber| !prev_ids.contains(&fiber.id()) || fiber.has_inertia())
                }
            };
            if changed {
                continue;
            }

            let mut errors: Vec<String> = Vec::new();
            for (_fiber, snap) in snapshots {
                if let FiberSnapshot::Failed { reason } = snap {
                    errors.push(reason);
                }
            }
            let update_errors = std::mem::take(&mut lock(&self.state).update_errors);
            errors.extend(update_errors);
            if !errors.is_empty() {
                return Err(AggregateError::new(
                    format!("{} of {} specs failed", errors.len(), children.len()),
                    errors,
                ));
            }
            return Ok(());
        }
    }
}

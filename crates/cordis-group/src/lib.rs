#![forbid(unsafe_code)]

//! Native Rust `Group` component for Cordis.
//!
//! Realizes a list of keyed [`ConfigValue`] declarations as child [`Fiber`] instances
//! on a [`cordis_core::Context`], reconciling changes via [`cordis_config_core::diff_group`],
//! tracking revisions, write-back commit hooks, in-flight child disposals, and `settle()`
//! convergence.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};

use cordis_config_core::{diff_group, ConfigValue, GroupAction};
use cordis_core::{
    AggregateError, Component, Context, CoreError, EffectOutput, Fiber, FiberError, FiberErrorCode,
    FiberSnapshot,
};
use futures_util::future::{join_all, select, Either};
use serde::{Deserialize, Serialize};

fn decl_id(decl: &ConfigValue) -> Option<&str> {
    decl.get("id").and_then(ConfigValue::as_str)
}

/// Metadata key used to store a [`Group`] handle on its owning [`Context`].
pub const GROUP_META_KEY: &str = "cordis.group";

/// Validation issue reported for a group's declaration list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupValidationIssue {
    pub message: String,
    pub path: Vec<String>,
}

impl fmt::Display for GroupValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{} (at {})", self.message, self.path.join("."))
        }
    }
}

/// Validate a list of group declarations, ensuring every entry is an object with
/// a non-empty, unique string `id`.
pub fn validate_group_config(declarations: &[ConfigValue]) -> Vec<GroupValidationIssue> {
    let mut issues = Vec::new();
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(declarations.len());

    for decl in declarations {
        if let Some(id) = decl_id(decl) {
            if !id.is_empty() {
                *counts.entry(id).or_insert(0) += 1;
            }
        }
    }

    for (index, decl) in declarations.iter().enumerate() {
        let idx_str = index.to_string();
        if decl.as_object().is_none() {
            issues.push(GroupValidationIssue {
                message: "declaration must be an object".to_owned(),
                path: vec![idx_str],
            });
            continue;
        }
        match decl_id(decl) {
            None | Some("") => {
                issues.push(GroupValidationIssue {
                    message: "id is required".to_owned(),
                    path: vec![idx_str, "id".to_owned()],
                });
            }
            Some(id) => {
                if counts.get(id).copied().unwrap_or(0) > 1 {
                    issues.push(GroupValidationIssue {
                        message: format!("duplicate id {id}"),
                        path: vec![idx_str, "id".to_owned()],
                    });
                }
            }
        }
    }

    issues
}

fn ensure_valid_group_config(declarations: &[ConfigValue]) -> Result<(), CoreError> {
    let issues = validate_group_config(declarations);
    if !issues.is_empty() {
        let message = issues
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(CoreError::custom(format!(
            "invalid group config: {message}"
        )));
    }
    Ok(())
}

/// Write-back callback invoked by a child spec fiber when its configuration mutates at runtime.
pub type CommitHook = Arc<dyn Fn(&Fiber, ConfigValue) + Send + Sync>;

/// Factory callback responsible for instantiating a child spec [`Fiber`] for a declaration.
pub type SpecSpawner = Arc<
    dyn Fn(&Context, ConfigValue, CommitHook) -> Result<Fiber, CoreError> + Send + Sync + 'static,
>;

struct CompletionState {
    done: bool,
    waiters: Vec<Waker>,
}

/// Lightweight shared completion signal allowing multiple waiters to observe
/// a single spawned background task without double-polling its future.
#[derive(Clone)]
struct CompletionSignal {
    inner: Arc<Mutex<CompletionState>>,
}

impl CompletionSignal {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(CompletionState {
                done: false,
                waiters: Vec::new(),
            })),
        }
    }

    fn complete(&self) {
        let waiters = {
            let mut state = self.inner.lock().unwrap();
            if state.done {
                return;
            }
            state.done = true;
            std::mem::take(&mut state.waiters)
        };
        for waker in waiters {
            waker.wake();
        }
    }

    fn wait(&self) -> CompletionWait {
        CompletionWait {
            inner: Arc::clone(&self.inner),
        }
    }
}

struct CompletionWait {
    inner: Arc<Mutex<CompletionState>>,
}

impl Future for CompletionWait {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let mut state = self.inner.lock().unwrap();
        if state.done {
            Poll::Ready(())
        } else {
            if !state.waiters.iter().any(|w| w.will_wake(cx.waker())) {
                state.waiters.push(cx.waker().clone());
            }
            Poll::Pending
        }
    }
}

struct GroupState {
    config: Vec<ConfigValue>,
    config_index: HashMap<String, usize>,
    children: HashMap<String, Fiber>,
    dying: HashMap<u64, CompletionSignal>,
    next_dying_id: u64,
    pending_updates: HashMap<u64, CompletionSignal>,
    next_update_id: u64,
    update_errors: Vec<String>,
    revision: u64,
    disposed: bool,
}

/// Native Rust `Group` managing keyed child spec fibers on a [`Context`].
#[derive(Clone)]
pub struct Group {
    ctx: Context,
    spawner: SpecSpawner,
    state: Arc<Mutex<GroupState>>,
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
            })),
        }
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
        self.state.lock().unwrap().revision
    }

    /// Returns a snapshot of the current declarations managed by this group.
    pub fn config(&self) -> Vec<ConfigValue> {
        self.state.lock().unwrap().config.clone()
    }

    /// Returns the live child [`Fiber`] for `id`, if present.
    pub fn child(&self, id: &str) -> Option<Fiber> {
        self.state.lock().unwrap().children.get(id).cloned()
    }

    /// Returns all currently managed child `(id, Fiber)` pairs.
    pub fn children(&self) -> Vec<(String, Fiber)> {
        self.state
            .lock()
            .unwrap()
            .children
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Returns the number of currently active child declarations.
    pub fn len(&self) -> usize {
        self.state.lock().unwrap().children.len()
    }

    /// Returns whether this group currently has no child declarations.
    pub fn is_empty(&self) -> bool {
        self.state.lock().unwrap().children.is_empty()
    }

    /// Returns the number of child disposals currently in flight.
    pub fn dying_count(&self) -> usize {
        self.state.lock().unwrap().dying.len()
    }

    /// Diff `next` against the current declarations via [`cordis_config_core::diff_group`]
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
            let mut state = self.state.lock().unwrap();
            if state.disposed {
                return Err(CoreError::Fiber(FiberError::new(FiberErrorCode::Disposed)));
            }
            state.revision += 1;
            state.config_index = next_index;
            std::mem::replace(&mut state.config, next.clone())
        };

        let actions = diff_group(&prev, &next);
        self.apply_actions_inner(&actions, false)?;
        Ok(actions)
    }

    /// Apply a pre-computed slice of [`GroupAction`]s (e.g., emitted by
    /// `cordis_config_core::ConfigEngine::load_and_reconcile`).
    pub fn apply_actions(&self, actions: &[GroupAction]) -> Result<(), CoreError> {
        self.apply_actions_inner(actions, true)
    }

    fn apply_actions_inner(
        &self,
        actions: &[GroupAction],
        sync_config: bool,
    ) -> Result<(), CoreError> {
        if actions.is_empty() {
            return Ok(());
        }

        if sync_config {
            let mut state = self.state.lock().unwrap();
            if state.disposed {
                return Err(CoreError::Fiber(FiberError::new(FiberErrorCode::Disposed)));
            }
            state.revision += 1;
            for action in actions {
                match action {
                    GroupAction::Create { id, config } | GroupAction::Update { id, config } => {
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
                            if idx < state.config.len() {
                                if let Some(moved_id) =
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

        for action in actions {
            match action {
                GroupAction::Create { id, config } => {
                    let commit_hook = self.make_commit_hook(id.clone());
                    let fiber = (self.spawner)(&self.ctx, config.clone(), commit_hook)?;
                    let previous = self
                        .state
                        .lock()
                        .unwrap()
                        .children
                        .insert(id.clone(), fiber);
                    if let Some(old_fiber) = previous {
                        self.track_disposal(old_fiber);
                    }
                }
                GroupAction::Update { id, config } => {
                    let child = self.state.lock().unwrap().children.get(id).cloned();
                    if let Some(fiber) = child {
                        let boxed: Arc<dyn Any + Send + Sync> = Arc::new(config.clone());
                        let update_fut = fiber.update(boxed);
                        let signal = CompletionSignal::new();
                        let update_id = {
                            let mut state = self.state.lock().unwrap();
                            let uid = state.next_update_id;
                            state.next_update_id += 1;
                            state.pending_updates.insert(uid, signal.clone());
                            uid
                        };
                        let update_state = Arc::clone(&self.state);
                        let child_id = id.clone();
                        self.ctx.spawn(Box::pin(async move {
                            let result = update_fut.await;
                            {
                                let mut guard = update_state.lock().unwrap();
                                guard.pending_updates.remove(&update_id);
                                if let Err(err) = result {
                                    if !matches!(err, CoreError::UpdateSuperseded(_)) {
                                        guard.update_errors.push(format!("{child_id}: {err}"));
                                    }
                                }
                            }
                            signal.complete();
                        }));
                    }
                }
                GroupAction::Remove { id } => {
                    let removed = self.state.lock().unwrap().children.remove(id);
                    if let Some(fiber) = removed {
                        self.track_disposal(fiber);
                    }
                }
            }
        }

        Ok(())
    }

    fn make_commit_hook(&self, id: String) -> CommitHook {
        let state = Arc::clone(&self.state);
        Arc::new(move |caller: &Fiber, next: ConfigValue| {
            let mut guard = state.lock().unwrap();
            // A child that has been removed or replaced is not written back.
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
            guard.config[index] = next;
            guard.revision += 1;
        })
    }

    fn track_disposal(&self, fiber: Fiber) {
        let signal = CompletionSignal::new();
        let dying_id = {
            let mut guard = self.state.lock().unwrap();
            let id = guard.next_dying_id;
            guard.next_dying_id += 1;
            guard.dying.insert(id, signal.clone());
            id
        };

        let cleanup_state = Arc::clone(&self.state);
        self.ctx.spawn(Box::pin(async move {
            let _ = fiber.dispose().await;
            cleanup_state.lock().unwrap().dying.remove(&dying_id);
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
            let mut state = self.state.lock().unwrap();
            state.disposed = true;
            state.children.drain().map(|(_, f)| f).collect()
        };
        for child in children {
            self.track_disposal(child);
        }
        loop {
            let (dying, updates): (Vec<CompletionSignal>, Vec<CompletionSignal>) = {
                let state = self.state.lock().unwrap();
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

            let dying: Vec<CompletionSignal> =
                self.state.lock().unwrap().dying.values().cloned().collect();
            if !dying.is_empty() {
                self.drive_signals(dying).await;
                continue;
            }

            let pending_updates: Vec<CompletionSignal> = self
                .state
                .lock()
                .unwrap()
                .pending_updates
                .values()
                .cloned()
                .collect();
            if !pending_updates.is_empty() {
                self.drive_signals(pending_updates).await;
                continue;
            }

            let (revision, children): (u64, Vec<Fiber>) = {
                let state = self.state.lock().unwrap();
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
                let state = self.state.lock().unwrap();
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
            let update_errors = std::mem::take(&mut self.state.lock().unwrap().update_errors);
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

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_core::FiberOptions;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn make_decl(id: &str, name: &str, value: i64) -> ConfigValue {
        ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String(id.to_owned())),
            ("name".to_owned(), ConfigValue::String(name.to_owned())),
            (
                "config".to_owned(),
                ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(value))]),
            ),
        ])
    }

    #[test]
    fn validates_group_declarations() {
        let ok = vec![make_decl("a", "comp", 1), make_decl("b", "comp", 2)];
        assert!(validate_group_config(&ok).is_empty());

        let bad = vec![
            ConfigValue::Int(42),
            ConfigValue::object(vec![(
                "name".to_owned(),
                ConfigValue::String("x".to_owned()),
            )]),
            make_decl("dup", "comp", 1),
            make_decl("dup", "comp", 2),
        ];
        let issues = validate_group_config(&bad);
        assert_eq!(issues.len(), 4);
        assert!(issues[0].message.contains("object"));
        assert!(issues[1].message.contains("id is required"));
        assert!(issues[2].message.contains("duplicate id dup"));
        assert!(issues[3].message.contains("duplicate id dup"));
    }

    #[tokio::test]
    async fn manages_keyed_children_revisions_and_settle() {
        let ctx = Context::new();
        let started = Arc::new(AtomicUsize::new(0));
        let updated = Arc::new(AtomicUsize::new(0));
        let disposed = Arc::new(AtomicUsize::new(0));

        let s = Arc::clone(&started);
        let u = Arc::clone(&updated);
        let d = Arc::clone(&disposed);

        let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
            let s = Arc::clone(&s);
            let u = Arc::clone(&u);
            let d = Arc::clone(&d);
            let comp = Component::with_config::<ConfigValue, _>(move |child_ctx, _cfg| {
                s.fetch_add(1, Ordering::SeqCst);
                let u = Arc::clone(&u);
                child_ctx.fiber().on_update(move |_next, _restart| {
                    u.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { Ok(()) })
                })?;
                let d = Arc::clone(&d);
                Ok(EffectOutput::sync(move || {
                    d.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            })
            .with_name("test-spec");

            parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
        });

        let group = Group::new(ctx.clone(), spawner);
        assert_eq!(group.revision(), 0);

        let actions = group
            .reconcile(vec![make_decl("a", "comp", 1), make_decl("b", "comp", 2)])
            .unwrap();
        assert_eq!(actions.len(), 2);
        assert_eq!(group.revision(), 1);
        group.settle().await.unwrap();
        assert_eq!(started.load(Ordering::SeqCst), 2);
        assert_eq!(group.len(), 2);

        // Update "a", remove "b", create "c"
        let actions = group
            .reconcile(vec![make_decl("a", "comp", 10), make_decl("c", "comp", 3)])
            .unwrap();
        assert_eq!(actions.len(), 3);
        assert_eq!(group.revision(), 2);
        group.settle().await.unwrap();

        assert_eq!(started.load(Ordering::SeqCst), 3);
        assert_eq!(updated.load(Ordering::SeqCst), 1);
        assert_eq!(disposed.load(Ordering::SeqCst), 1);
        assert!(group.child("a").is_some());
        assert!(group.child("b").is_none());
        assert!(group.child("c").is_some());
        assert_eq!(group.dying_count(), 0);

        group.dispose().await;
        assert_eq!(disposed.load(Ordering::SeqCst), 3);
        assert!(group.is_empty());
    }

    #[tokio::test]
    async fn write_back_commit_hook_updates_active_child_and_ignores_stale() {
        let ctx = Context::new();
        let hooks: Arc<Mutex<HashMap<String, (Fiber, CommitHook)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let hooks_ref = Arc::clone(&hooks);

        let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, commit| {
            let id = decl_id(&decl).unwrap().to_owned();
            let comp =
                Component::with_config::<ConfigValue, _>(|_child_ctx, _cfg| Ok(EffectOutput::None));
            let fiber =
                parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())?;
            hooks_ref
                .lock()
                .unwrap()
                .insert(id, (fiber.clone(), commit));
            Ok(fiber)
        });

        let group = Group::new(ctx, spawner);
        group.reconcile(vec![make_decl("a", "comp", 1)]).unwrap();
        group.settle().await.unwrap();
        let rev_before = group.revision();

        let (fiber_a, hook_a) = hooks.lock().unwrap().get("a").cloned().unwrap();
        let mutated = make_decl("a", "comp", 99);
        hook_a(&fiber_a, mutated.clone());
        assert_eq!(group.revision(), rev_before + 1);
        assert_eq!(group.config(), vec![mutated]);

        // Removing "a" makes the old commit hook stale; calling it must be a no-op.
        group.reconcile(vec![]).unwrap();
        group.settle().await.unwrap();
        let rev_after_remove = group.revision();
        hook_a(&fiber_a, make_decl("a", "comp", 123));
        assert_eq!(group.revision(), rev_after_remove);
        assert!(group.config().is_empty());
    }

    #[tokio::test]
    async fn settle_aggregates_child_failures() {
        let ctx = Context::new();
        let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
            let should_fail = decl_id(&decl) == Some("bad");
            let comp = Component::with_config::<ConfigValue, _>(move |_child_ctx, _cfg| {
                if should_fail {
                    Err(CoreError::custom("boom"))
                } else {
                    Ok(EffectOutput::None)
                }
            });
            parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
        });

        let group = Group::new(ctx, spawner);
        group
            .reconcile(vec![
                make_decl("ok", "comp", 1),
                make_decl("bad", "comp", 2),
            ])
            .unwrap();
        let err = group.settle().await.unwrap_err();
        assert_eq!(err.errors.len(), 1);
        assert!(err.message.contains("1 of 2 specs failed"));
    }

    #[tokio::test]
    async fn eager_disposal_runs_without_settle_and_never_double_polls() {
        use cordis_core::Spawner;
        use futures_util::future::BoxFuture;

        // 1. Cooperative mode: `ctx.flush()` runs disposal without calling `group.settle()`.
        let ctx = Context::new();
        let disposed = Arc::new(AtomicUsize::new(0));
        let d = Arc::clone(&disposed);

        let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
            let d = Arc::clone(&d);
            let comp = Component::with_config::<ConfigValue, _>(move |_child_ctx, _cfg| {
                let d = Arc::clone(&d);
                Ok(EffectOutput::sync(move || {
                    d.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            });
            parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
        });

        let group = Group::new(ctx.clone(), spawner);
        group.reconcile(vec![make_decl("a", "comp", 1)]).unwrap();
        ctx.flush().await;
        assert_eq!(disposed.load(Ordering::SeqCst), 0);

        // Removing "a" schedules disposal eagerly on `ctx.spawn`.
        group.reconcile(vec![]).unwrap();
        ctx.flush().await;
        assert_eq!(disposed.load(Ordering::SeqCst), 1);
        assert_eq!(group.dying_count(), 0);

        // Calling `settle()` afterwards must not re-poll disposal.
        group.settle().await.unwrap();
        assert_eq!(disposed.load(Ordering::SeqCst), 1);

        // 2. External Spawner mode: removal disposes in the background without `settle()`.
        struct TokioSpawner(tokio::runtime::Handle);
        impl Spawner for TokioSpawner {
            fn spawn(&self, fut: BoxFuture<'static, ()>) {
                self.0.spawn(fut);
            }
        }

        let ext_ctx =
            Context::with_spawner(Arc::new(TokioSpawner(tokio::runtime::Handle::current())));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tx = Arc::new(Mutex::new(Some(tx)));
        let ext_disposed = Arc::new(AtomicUsize::new(0));
        let ed = Arc::clone(&ext_disposed);
        let ext_spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
            let ed = Arc::clone(&ed);
            let tx = Arc::clone(&tx);
            let comp = Component::with_config::<ConfigValue, _>(move |_child_ctx, _cfg| {
                let ed = Arc::clone(&ed);
                let tx = Arc::clone(&tx);
                Ok(EffectOutput::sync(move || {
                    ed.fetch_add(1, Ordering::SeqCst);
                    if let Some(sender) = tx.lock().unwrap().take() {
                        let _ = sender.send(());
                    }
                    Ok(())
                }))
            });
            parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
        });

        let ext_group = Group::new(ext_ctx, ext_spawner);
        ext_group
            .reconcile(vec![make_decl("x", "comp", 1)])
            .unwrap();
        ext_group.child("x").unwrap().await_active().await.unwrap();

        ext_group.reconcile(vec![]).unwrap();
        rx.await
            .expect("background disposal must run without settle()");
        assert_eq!(ext_disposed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn update_failures_surface_in_settle_and_benign_supersession_is_ignored() {
        let ctx = Context::new();
        let applied = Arc::new(Mutex::new(Vec::<i64>::new()));
        let applied_cb = Arc::clone(&applied);

        let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
            let applied = Arc::clone(&applied_cb);
            let comp = Component::with_config::<ConfigValue, _>(move |child_ctx, _cfg| {
                let applied = Arc::clone(&applied);
                child_ctx.fiber().on_update(move |next, _restart| {
                    let applied = Arc::clone(&applied);
                    Box::pin(async move {
                        let val = match next
                            .downcast_ref::<ConfigValue>()
                            .and_then(|c| c.get("config"))
                            .and_then(|c| c.get("value"))
                        {
                            Some(ConfigValue::Int(v)) => *v,
                            _ => 0,
                        };
                        applied.lock().unwrap().push(val);
                        Ok(())
                    })
                })?;
                Ok(EffectOutput::None)
            })
            .with_validator(Arc::new(|raw: Arc<dyn Any + Send + Sync>| {
                Box::pin(async move {
                    let val = match raw
                        .downcast_ref::<ConfigValue>()
                        .and_then(|c| c.get("config"))
                        .and_then(|c| c.get("value"))
                    {
                        Some(ConfigValue::Int(v)) => *v,
                        _ => 0,
                    };
                    if val < 0 {
                        Err(CoreError::custom("negative value rejected"))
                    } else {
                        Ok(raw)
                    }
                })
            }));
            parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
        });

        let group = Group::new(ctx, spawner);
        group.reconcile(vec![make_decl("a", "comp", 1)]).unwrap();
        group.settle().await.unwrap();

        // Failing update must be surfaced in `settle()` via `AggregateError`.
        group.reconcile(vec![make_decl("a", "comp", -5)]).unwrap();
        let err = group.settle().await.unwrap_err();
        assert_eq!(err.errors.len(), 1);
        assert!(err.errors[0].contains("negative value rejected"));

        // Rapid consecutive valid updates supersede the earlier update without spurious errors.
        group.reconcile(vec![make_decl("a", "comp", 10)]).unwrap();
        group.reconcile(vec![make_decl("a", "comp", 20)]).unwrap();
        group.reconcile(vec![make_decl("a", "comp", 30)]).unwrap();
        group.settle().await.unwrap();
        assert!(applied.lock().unwrap().contains(&30));
    }

    #[tokio::test]
    async fn reconcile_validates_before_mutating_state() {
        let ctx = Context::new();
        let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
            let comp =
                Component::with_config::<ConfigValue, _>(|_child_ctx, _cfg| Ok(EffectOutput::None));
            parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
        });

        let group = Group::new(ctx, spawner);
        let initial = vec![make_decl("a", "comp", 1)];
        group.reconcile(initial.clone()).unwrap();
        group.settle().await.unwrap();
        let rev = group.revision();

        // Duplicate IDs
        let err = group
            .reconcile(vec![
                make_decl("dup", "comp", 1),
                make_decl("dup", "comp", 2),
            ])
            .unwrap_err();
        assert!(err.to_string().contains("duplicate id dup"));
        assert_eq!(group.revision(), rev);
        assert_eq!(group.config(), initial);
        assert_eq!(group.len(), 1);
        assert!(group.child("a").is_some());

        // Missing ID
        let err = group
            .reconcile(vec![ConfigValue::object(vec![(
                "name".to_owned(),
                ConfigValue::String("x".to_owned()),
            )])])
            .unwrap_err();
        assert!(err.to_string().contains("id is required"));
        assert_eq!(group.revision(), rev);
        assert_eq!(group.config(), initial);

        // Non-object entry
        let err = group.reconcile(vec![ConfigValue::Int(7)]).unwrap_err();
        assert!(err.to_string().contains("declaration must be an object"));
        assert_eq!(group.revision(), rev);
        assert_eq!(group.config(), initial);
    }

    #[tokio::test]
    async fn config_index_stays_consistent_across_swap_remove_updates_and_commit_hooks() {
        let ctx = Context::new();
        let hooks: Arc<Mutex<HashMap<String, (Fiber, CommitHook)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let hooks_ref = Arc::clone(&hooks);

        let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, commit| {
            let id = decl_id(&decl).unwrap().to_owned();
            let comp = Component::with_config::<ConfigValue, _>(|child_ctx, _cfg| {
                child_ctx
                    .fiber()
                    .on_update(|_next, _restart| Box::pin(async { Ok(()) }))?;
                Ok(EffectOutput::None)
            });
            let fiber =
                parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())?;
            hooks_ref
                .lock()
                .unwrap()
                .insert(id, (fiber.clone(), commit));
            Ok(fiber)
        });

        let group = Group::new(ctx, spawner);
        group
            .apply_actions(&[
                GroupAction::Create {
                    id: "a".to_owned(),
                    config: make_decl("a", "comp", 1),
                },
                GroupAction::Create {
                    id: "b".to_owned(),
                    config: make_decl("b", "comp", 2),
                },
                GroupAction::Create {
                    id: "c".to_owned(),
                    config: make_decl("c", "comp", 3),
                },
                GroupAction::Create {
                    id: "d".to_owned(),
                    config: make_decl("d", "comp", 4),
                },
            ])
            .unwrap();
        group.settle().await.unwrap();

        // Remove middle element "b" (swap_remove moves "d" into index 1), then remove "a" (moves "c" into index 0).
        group
            .apply_actions(&[
                GroupAction::Remove { id: "b".to_owned() },
                GroupAction::Remove { id: "a".to_owned() },
                GroupAction::Update {
                    id: "d".to_owned(),
                    config: make_decl("d", "comp", 40),
                },
            ])
            .unwrap();
        group.settle().await.unwrap();

        // Commit hook on moved elements "c" and "d" must update their exact slots in O(1).
        let (fiber_c, hook_c) = hooks.lock().unwrap().get("c").cloned().unwrap();
        let (fiber_d, hook_d) = hooks.lock().unwrap().get("d").cloned().unwrap();
        hook_c(&fiber_c, make_decl("c", "comp", 300));
        hook_d(&fiber_d, make_decl("d", "comp", 400));

        let cfg = group.config();
        assert_eq!(cfg.len(), 2);
        assert!(cfg.contains(&make_decl("c", "comp", 300)));
        assert!(cfg.contains(&make_decl("d", "comp", 400)));

        // Verify internal index matches config positions exactly.
        let state = group.state.lock().unwrap();
        assert_eq!(state.config_index.len(), state.config.len());
        for (id, &idx) in &state.config_index {
            assert_eq!(decl_id(&state.config[idx]), Some(id.as_str()));
        }
    }
}

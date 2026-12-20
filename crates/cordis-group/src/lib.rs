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
use std::sync::{Arc, Mutex};

use cordis_config_core::{diff_group, ConfigValue, GroupAction};
use cordis_core::{
    AggregateError, Component, Context, CoreError, EffectOutput, Fiber, FiberError, FiberErrorCode,
    FiberSnapshot,
};
use futures_util::future::{join_all, BoxFuture, Shared};
use futures_util::FutureExt;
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

/// Write-back callback invoked by a child spec fiber when its configuration mutates at runtime.
pub type CommitHook = Arc<dyn Fn(&Fiber, ConfigValue) + Send + Sync>;

/// Factory callback responsible for instantiating a child spec [`Fiber`] for a declaration.
pub type SpecSpawner = Arc<
    dyn Fn(&Context, ConfigValue, CommitHook) -> Result<Fiber, CoreError> + Send + Sync + 'static,
>;

type DyingTask = Shared<BoxFuture<'static, ()>>;

struct GroupState {
    config: Vec<ConfigValue>,
    children: HashMap<String, Fiber>,
    dying: HashMap<u64, DyingTask>,
    next_dying_id: u64,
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
                children: HashMap::new(),
                dying: HashMap::new(),
                next_dying_id: 1,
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
            let issues = validate_group_config(&initial_config);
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

            group.reconcile((*initial_config).clone())?;

            let update_group = group.clone();
            let _update_sub = ctx.fiber().on_update(move |next_cfg, _next| {
                let update_group = update_group.clone();
                Box::pin(async move {
                    let next_list = next_cfg
                        .downcast::<Vec<ConfigValue>>()
                        .map_err(|_| CoreError::custom("group update config type mismatch"))?;
                    let issues = validate_group_config(&next_list);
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
        let prev = {
            let mut state = self.state.lock().unwrap();
            if state.disposed {
                return Err(CoreError::Fiber(FiberError::new(FiberErrorCode::Disposed)));
            }
            state.revision += 1;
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
                    GroupAction::Create { config, .. } => {
                        state.config.push(config.clone());
                    }
                    GroupAction::Update { id, config } => {
                        if let Some(slot) = state
                            .config
                            .iter_mut()
                            .find(|item| decl_id(item) == Some(id.as_str()))
                        {
                            *slot = config.clone();
                        } else {
                            state.config.push(config.clone());
                        }
                    }
                    GroupAction::Remove { id } => {
                        state
                            .config
                            .retain(|item| decl_id(item) != Some(id.as_str()));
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
                        drop(fiber.update(boxed));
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
            let Some(index) = guard
                .config
                .iter()
                .position(|item| decl_id(item) == Some(id.as_str()))
            else {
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
        let state = Arc::clone(&self.state);
        let dying_id = {
            let mut guard = state.lock().unwrap();
            let id = guard.next_dying_id;
            guard.next_dying_id += 1;
            id
        };

        let cleanup_state = Arc::clone(&state);
        let fut: BoxFuture<'static, ()> = Box::pin(async move {
            let _ = fiber.dispose().await;
            cleanup_state.lock().unwrap().dying.remove(&dying_id);
        });
        let shared = fut.shared();
        state.lock().unwrap().dying.insert(dying_id, shared);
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
            let dying: Vec<DyingTask> =
                self.state.lock().unwrap().dying.values().cloned().collect();
            if dying.is_empty() {
                break;
            }
            join_all(dying).await;
        }
    }

    /// Wait until the group has realized its current declarations and every child has settled.
    /// Returns [`AggregateError`] if one or more child fibers failed.
    pub async fn settle(&self) -> Result<(), AggregateError> {
        loop {
            let group_fiber = self.ctx.fiber();
            if group_fiber.has_inertia() {
                group_fiber.settle().await;
                continue;
            }

            let dying: Vec<DyingTask> =
                self.state.lock().unwrap().dying.values().cloned().collect();
            if !dying.is_empty() {
                join_all(dying).await;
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
        ConfigValue::Object(vec![
            ("id".to_owned(), ConfigValue::String(id.to_owned())),
            ("name".to_owned(), ConfigValue::String(name.to_owned())),
            (
                "config".to_owned(),
                ConfigValue::Object(vec![("value".to_owned(), ConfigValue::Int(value))]),
            ),
        ])
    }

    #[test]
    fn validates_group_declarations() {
        let ok = vec![make_decl("a", "comp", 1), make_decl("b", "comp", 2)];
        assert!(validate_group_config(&ok).is_empty());

        let bad = vec![
            ConfigValue::Int(42),
            ConfigValue::Object(vec![(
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
}

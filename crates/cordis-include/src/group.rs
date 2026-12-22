use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};

use crate::{GroupAction, diff_group};
use cordis_core::lock::lock;
use cordis_core::{
    AggregateError, Component, Context, CoreError, EffectOutput, Fiber, FiberError, FiberErrorCode,
    FiberSnapshot,
};
use cordis_spec::ConfigValue;
use futures_util::future::{Either, join_all, select};
use serde::{Deserialize, Serialize};

pub const GROUP_META_KEY: &str = "cordis.group";
pub type CommitHook = Arc<dyn Fn(&Fiber, ConfigValue) + Send + Sync>;
pub type GroupCommitCallback = Arc<dyn Fn(&str, &ConfigValue) + Send + Sync>;
pub type SpecSpawner = Arc<
    dyn Fn(&Context, ConfigValue, CommitHook) -> Result<Fiber, CoreError> + Send + Sync + 'static,
>;

#[doc(hidden)]
pub fn decl_id(decl: &ConfigValue) -> Option<&str> {
    decl.get("id").and_then(ConfigValue::as_str)
}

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

pub fn validate_group_config(declarations: &[ConfigValue]) -> Vec<GroupValidationIssue> {
    let mut issues = Vec::new();
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(declarations.len());
    for decl in declarations {
        if let Some(id) = decl_id(decl).filter(|id| !id.is_empty()) {
            *counts.entry(id).or_insert(0) += 1;
        }
    }
    for (index, decl) in declarations.iter().enumerate() {
        let idx = index.to_string();
        if decl.as_object().is_none() {
            issues.push(GroupValidationIssue {
                message: "declaration must be an object".to_owned(),
                path: vec![idx],
            });
            continue;
        }
        match decl_id(decl) {
            None | Some("") => issues.push(GroupValidationIssue {
                message: "id is required".to_owned(),
                path: vec![idx, "id".to_owned()],
            }),
            Some(id) if counts.get(id).copied().unwrap_or(0) > 1 => {
                issues.push(GroupValidationIssue {
                    message: format!("duplicate id {id}"),
                    path: vec![idx, "id".to_owned()],
                });
            }
            Some(_) => {}
        }
    }
    issues
}

fn ensure_valid_group_config(declarations: &[ConfigValue]) -> Result<(), CoreError> {
    let issues = validate_group_config(declarations);
    if !issues.is_empty() {
        let msg = issues
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(CoreError::custom(format!("invalid group config: {msg}")));
    }
    Ok(())
}

struct CompletionState {
    done: bool,
    waiters: Vec<Waker>,
}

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
            let mut state = lock(&self.inner);
            if state.done {
                return;
            }
            state.done = true;
            std::mem::take(&mut state.waiters)
        };
        for w in waiters {
            w.wake();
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
        let mut state = lock(&self.inner);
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

    pub fn with_on_commit(self, callback: GroupCommitCallback) -> Self {
        lock(&self.state).on_commit = Some(callback);
        self
    }

    pub fn set_on_commit(&self, callback: Option<GroupCommitCallback>) {
        lock(&self.state).on_commit = callback;
    }

    pub fn component(spawner: SpecSpawner) -> Component {
        Component::with_config::<Vec<ConfigValue>, _>(move |ctx, initial_config| {
            let group = Group::new(ctx.clone(), Arc::clone(&spawner));
            ensure_valid_group_config(&initial_config)?;
            group.reconcile((*initial_config).clone())?;
            let ug = group.clone();
            let _sub = ctx.fiber().on_update(move |next_cfg, _| {
                let ug = ug.clone();
                Box::pin(async move {
                    let next_list = next_cfg
                        .downcast::<Vec<ConfigValue>>()
                        .map_err(|_| CoreError::custom("group update config type mismatch"))?;
                    ensure_valid_group_config(&next_list)?;
                    ug.reconcile((*next_list).clone())?;
                    Ok(())
                })
            })?;
            Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                    group.dispose().await;
                    Ok(())
                })
            }))
        })
        .with_name("@cordisjs/group")
    }

    pub fn ctx(&self) -> &Context {
        &self.ctx
    }
    pub fn revision(&self) -> u64 {
        lock(&self.state).revision
    }
    pub fn config(&self) -> Vec<ConfigValue> {
        lock(&self.state).config.clone()
    }
    pub fn child(&self, id: &str) -> Option<Fiber> {
        lock(&self.state).children.get(id).cloned()
    }
    pub fn children(&self) -> Vec<(String, Fiber)> {
        lock(&self.state)
            .children
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
    pub fn len(&self) -> usize {
        lock(&self.state).children.len()
    }
    pub fn is_empty(&self) -> bool {
        lock(&self.state).children.is_empty()
    }
    pub fn dying_count(&self) -> usize {
        lock(&self.state).dying.len()
    }

    #[doc(hidden)]
    #[must_use]
    pub fn config_index_snapshot(&self) -> (Vec<ConfigValue>, HashMap<String, usize>) {
        let s = lock(&self.state);
        (s.config.clone(), s.config_index.clone())
    }

    pub fn reconcile(&self, next: Vec<ConfigValue>) -> Result<Vec<GroupAction>, CoreError> {
        ensure_valid_group_config(&next)?;
        let next_index = next
            .iter()
            .enumerate()
            .filter_map(|(i, item)| decl_id(item).map(|id| (id.to_owned(), i)))
            .collect();
        let prev = {
            let state = lock(&self.state);
            if state.disposed {
                return Err(CoreError::from(FiberError::new(FiberErrorCode::Disposed)));
            }
            state.config.clone()
        };
        let actions = diff_group(&prev, &next);
        self.apply_actions_staged(&actions, ConfigCommit::Replace { next, next_index })?;
        Ok(actions)
    }

    pub fn apply_actions(&self, actions: &[GroupAction]) -> Result<(), CoreError> {
        if lock(&self.state).disposed {
            return Err(CoreError::from(FiberError::new(FiberErrorCode::Disposed)));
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
        let mut staged = Vec::new();
        for action in actions {
            if let GroupAction::Create { id, config } = action {
                match (self.spawner)(&self.ctx, config.clone(), self.make_commit_hook(id.clone())) {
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

        let mut staged_iter = staged.into_iter();
        let mut to_dispose = Vec::new();
        let mut updates = Vec::new();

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
                                            && let Some(moved) =
                                                decl_id(&state.config[idx]).map(str::to_owned)
                                        {
                                            state.config_index.insert(moved, idx);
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
                                && let Some(old) = state.children.insert(id.clone(), fiber)
                            {
                                to_dispose.push(old);
                            }
                        }
                        GroupAction::Remove { id } => {
                            if let Some(old) = state.children.remove(id) {
                                to_dispose.push(old);
                            }
                        }
                        GroupAction::Update { .. } => {}
                    }
                }
                for action in actions {
                    if let GroupAction::Update { id, config } = action
                        && let Some(fiber) = state.children.get(id).cloned()
                    {
                        updates.push((id.clone(), fiber, config.clone()));
                    }
                }
                true
            }
        };

        if !committed {
            for fiber in staged_iter {
                self.track_disposal(fiber);
            }
            return Err(CoreError::from(FiberError::new(FiberErrorCode::Disposed)));
        }
        for (id, fiber, config) in updates {
            self.dispatch_update(id, fiber, config);
        }
        for fiber in to_dispose {
            self.track_disposal(fiber);
        }
        Ok(())
    }

    fn dispatch_update(&self, child_id: String, fiber: Fiber, config: ConfigValue) {
        let update_fut = fiber.update(Arc::new(config) as Arc<dyn Any + Send + Sync>);
        let signal = CompletionSignal::new();
        let uid = {
            let mut s = lock(&self.state);
            let uid = s.next_update_id;
            s.next_update_id += 1;
            s.pending_updates.insert(uid, signal.clone());
            uid
        };
        let state = Arc::clone(&self.state);
        self.ctx.spawn(Box::pin(async move {
            let res = update_fut.await;
            {
                let mut g = lock(&state);
                g.pending_updates.remove(&uid);
                if let Err(err) = res
                    && !matches!(err.kind(), cordis_core::CoreErrorKind::UpdateSuperseded(_))
                {
                    g.update_errors.push(format!("{child_id}: {err}"));
                }
            }
            signal.complete();
        }));
    }

    fn make_commit_hook(&self, id: String) -> CommitHook {
        let state = Arc::clone(&self.state);
        Arc::new(move |caller: &Fiber, next: ConfigValue| {
            let on_commit = {
                let mut g = lock(&state);
                if g.disposed || g.children.get(&id).map(Fiber::id) != Some(caller.id()) {
                    return;
                }
                let Some(&idx) = g.config_index.get(&id) else {
                    return;
                };
                if g.config[idx] == next {
                    return;
                }
                g.config[idx] = next.clone();
                g.revision += 1;
                g.on_commit.clone()
            };
            if let Some(cb) = on_commit {
                cb(&id, &next);
            }
        })
    }

    fn track_disposal(&self, fiber: Fiber) {
        let signal = CompletionSignal::new();
        let did = {
            let mut g = lock(&self.state);
            let id = g.next_dying_id;
            g.next_dying_id += 1;
            g.dying.insert(id, signal.clone());
            id
        };
        let state = Arc::clone(&self.state);
        self.ctx.spawn(Box::pin(async move {
            let _ = fiber.dispose().await;
            lock(&state).dying.remove(&did);
            signal.complete();
        }));
    }

    async fn drive_signals(&self, signals: Vec<CompletionSignal>) {
        if signals.is_empty() {
            return;
        }
        let wait = join_all(signals.into_iter().map(|s| s.wait()));
        if let Either::Right(((), rem)) = select(wait, self.ctx.flush()).await {
            rem.await;
        }
    }

    pub async fn dispose(&self) {
        let children: Vec<Fiber> = {
            let mut s = lock(&self.state);
            s.disposed = true;
            s.children.drain().map(|(_, f)| f).collect()
        };
        for child in children {
            self.track_disposal(child);
        }
        loop {
            let (dying, updates): (Vec<_>, Vec<_>) = {
                let s = lock(&self.state);
                (
                    s.dying.values().cloned().collect(),
                    s.pending_updates.values().cloned().collect(),
                )
            };
            if dying.is_empty() && updates.is_empty() {
                break;
            }
            self.drive_signals(dying).await;
            self.drive_signals(updates).await;
        }
    }

    pub async fn settle(&self) -> Result<(), AggregateError> {
        loop {
            let group_fiber = self.ctx.fiber();
            if group_fiber.has_inertia() {
                group_fiber.settle().await;
                continue;
            }
            let dying: Vec<_> = lock(&self.state).dying.values().cloned().collect();
            if !dying.is_empty() {
                self.drive_signals(dying).await;
                continue;
            }
            let updates: Vec<_> = lock(&self.state)
                .pending_updates
                .values()
                .cloned()
                .collect();
            if !updates.is_empty() {
                self.drive_signals(updates).await;
                continue;
            }
            let (revision, children): (u64, Vec<Fiber>) = {
                let s = lock(&self.state);
                (s.revision, s.children.values().cloned().collect())
            };
            let snapshots = join_all(children.iter().cloned().map(|f| async move {
                let snap = f.settle().await;
                (f, snap)
            }))
            .await;

            let changed = {
                let s = lock(&self.state);
                if group_fiber.has_inertia()
                    || s.revision != revision
                    || !s.dying.is_empty()
                    || !s.pending_updates.is_empty()
                    || s.children.len() != children.len()
                {
                    true
                } else {
                    let prev_ids: HashSet<u64> = children.iter().map(Fiber::id).collect();
                    s.children
                        .values()
                        .any(|f| !prev_ids.contains(&f.id()) || f.has_inertia())
                }
            };
            if changed {
                continue;
            }
            let mut errors: Vec<String> = snapshots
                .into_iter()
                .filter_map(|(_, snap)| match snap {
                    FiberSnapshot::Failed { reason } => Some(reason),
                    _ => None,
                })
                .collect();
            errors.extend(std::mem::take(&mut lock(&self.state).update_errors));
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

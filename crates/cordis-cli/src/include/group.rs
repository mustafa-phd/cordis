use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_core::{AggregateError, Component, Context, CoreError, EffectOutput, Fiber};
use cordis_spec::value::{ConfigValue, deep_equal};
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};

const GROUP_META_KEY: &str = "cordis.group";
pub type SpecSpawner =
    Arc<dyn Fn(&Context, ConfigValue) -> Result<Fiber, CoreError> + Send + Sync + 'static>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GroupAction {
    Create { id: String, config: ConfigValue },
    Update { id: String, config: ConfigValue },
    Remove { id: String },
}

pub(crate) fn diff_group(prev: &[ConfigValue], next: &[ConfigValue]) -> Vec<GroupAction> {
    let prev_map: HashMap<&str, &ConfigValue> = prev
        .iter()
        .filter_map(|d| d.spec_id().map(|id| (id, d)))
        .collect();
    let mut actions = Vec::new();
    let mut next_ids = HashSet::with_capacity(next.len());
    for d in next {
        let Some(id) = d.spec_id() else { continue };
        next_ids.insert(id);
        match prev_map.get(id) {
            None => actions.push(GroupAction::Create {
                id: id.to_owned(),
                config: d.clone(),
            }),
            Some(o) if !deep_equal(o, d) => {
                actions.push(GroupAction::Update {
                    id: id.to_owned(),
                    config: d.clone(),
                });
            }
            Some(_) => {}
        }
    }
    actions.extend(
        prev.iter()
            .filter_map(ConfigValue::spec_id)
            .filter(|id| !next_ids.contains(id))
            .map(|id| GroupAction::Remove { id: id.to_owned() }),
    );
    actions
}

fn decl_id(decl: &ConfigValue) -> Option<&str> {
    decl.get("id").and_then(ConfigValue::as_str)
}

fn ensure_valid(decls: &[ConfigValue]) -> Result<(), CoreError> {
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(decls.len());
    for id in decls.iter().filter_map(decl_id).filter(|s| !s.is_empty()) {
        *counts.entry(id).or_default() += 1;
    }
    let mut issues = Vec::new();
    for (i, d) in decls.iter().enumerate() {
        if d.as_object().is_none() {
            issues.push(format!("declaration must be an object (at {i})"));
        } else if let Some(msg) = match decl_id(d) {
            None | Some("") => Some(format!("id is required (at {i}.id)")),
            Some(id) if counts.get(id).copied().unwrap_or(0) > 1 => {
                Some(format!("duplicate id {id} (at {i}.id)"))
            }
            _ => None,
        } {
            issues.push(msg);
        }
    }
    if issues.is_empty() {
        return Ok(());
    }
    Err(CoreError::custom(format!(
        "invalid group config: {}",
        issues.join("; ")
    )))
}

#[derive(Default)]
struct GroupState {
    config: Vec<ConfigValue>,
    config_index: HashMap<String, usize>,
    children: HashMap<String, Fiber>,
    disposed: bool,
}

impl GroupState {
    fn rebuild_config_index(&mut self) {
        self.config_index.clear();
        self.config_index.reserve(self.config.len());
        for (idx, decl) in self.config.iter().enumerate() {
            if let Some(id) = decl_id(decl) {
                self.config_index.insert(id.to_owned(), idx);
            }
        }
    }

    fn upsert_cfg(&mut self, id: &str, cfg: &ConfigValue) {
        if let Some(&idx) = self.config_index.get(id) {
            self.config[idx] = cfg.clone();
        } else {
            let idx = self.config.len();
            self.config.push(cfg.clone());
            self.config_index.insert(id.to_owned(), idx);
        }
    }

    fn compact_removed(&mut self, removed_slots: &HashSet<usize>) {
        let mut write = 0;
        for read in 0..self.config.len() {
            if !removed_slots.contains(&read) {
                if write != read {
                    self.config.swap(write, read);
                }
                write += 1;
            }
        }
        self.config.truncate(write);
        self.rebuild_config_index();
    }
}

#[derive(Clone)]
pub struct Group {
    ctx: Context,
    spawner: SpecSpawner,
    state: Arc<Mutex<GroupState>>,
}

impl Group {
    pub fn new(ctx: Context, spawner: SpecSpawner) -> Self {
        Self {
            ctx,
            spawner,
            state: Arc::new(Mutex::new(GroupState::default())),
        }
    }

    pub fn component(spawner: SpecSpawner) -> Component {
        Component::with_config::<Vec<ConfigValue>, _>(move |ctx, init| {
            let group = Group::new(ctx.clone(), Arc::clone(&spawner));
            group.reconcile((*init).clone())?;
            let ug = group.clone();
            let _sub = ctx.fiber().on_update(move |next_cfg, _| {
                let ug = ug.clone();
                Box::pin(async move {
                    let list = next_cfg
                        .downcast::<Vec<ConfigValue>>()
                        .map_err(|_| CoreError::custom("group update config type mismatch"))?;
                    ug.reconcile((*list).clone()).map(|_| ())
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

    pub fn child(&self, id: &str) -> Option<Fiber> {
        lock(&self.state).children.get(id).cloned()
    }
    pub fn children(&self) -> Vec<(String, Fiber)> {
        let st = lock(&self.state);
        st.config
            .iter()
            .filter_map(decl_id)
            .filter_map(|id| st.children.get(id).map(|f| (id.to_owned(), f.clone())))
            .collect()
    }

    pub fn reconcile(&self, next: Vec<ConfigValue>) -> Result<Vec<GroupAction>, CoreError> {
        ensure_valid(&next)?;
        let prev = lock(&self.state).config.clone();
        let actions = diff_group(&prev, &next);
        self.apply_actions_inner(&actions, Some(next))?;
        Ok(actions)
    }

    pub fn apply_actions(&self, actions: &[GroupAction]) -> Result<(), CoreError> {
        self.apply_actions_inner(actions, None)
    }

    pub fn apply_actions_with_config(
        &self,
        actions: &[GroupAction],
        next_config: Vec<ConfigValue>,
    ) -> Result<(), CoreError> {
        self.apply_actions_inner(actions, Some(next_config))
    }

    fn dispose_fibers_bg(&self, fibers: Vec<Fiber>) {
        for f in fibers {
            self.ctx.spawn(Box::pin(async move {
                let _ = f.dispose().await;
            }));
        }
    }

    fn apply_actions_inner(
        &self,
        actions: &[GroupAction],
        next_config: Option<Vec<ConfigValue>>,
    ) -> Result<(), CoreError> {
        if lock(&self.state).disposed {
            return Ok(());
        }

        let create_count = actions
            .iter()
            .filter(|a| matches!(a, GroupAction::Create { .. }))
            .count();
        let mut spawned = Vec::with_capacity(create_count);
        if create_count > 0 {
            let child_ctx = self.ctx.extend_with(GROUP_META_KEY, self.clone());
            for action in actions {
                if let GroupAction::Create { config, .. } = action {
                    match (self.spawner)(&child_ctx, config.clone()) {
                        Ok(f) => spawned.push(f),
                        Err(err) => {
                            self.dispose_fibers_bg(spawned);
                            return Err(err);
                        }
                    }
                }
            }
        }

        let (mut to_dispose, mut to_update) = (Vec::new(), Vec::new());
        {
            let mut st = lock(&self.state);
            if st.disposed {
                drop(st);
                self.dispose_fibers_bg(spawned);
                return Ok(());
            }
            let track_config = next_config.is_none();
            let mut removed_slots: HashSet<usize> = HashSet::new();
            let mut spawned_iter = spawned.into_iter();
            for action in actions {
                match action {
                    GroupAction::Remove { id } => {
                        to_dispose.extend(st.children.remove(id));
                        if track_config && let Some(idx) = st.config_index.remove(id) {
                            removed_slots.insert(idx);
                        }
                    }
                    GroupAction::Update { id, config } => {
                        if track_config {
                            st.upsert_cfg(id, config);
                        }
                        if let Some(f) = st.children.get(id).cloned() {
                            to_update.push((f, config.clone()));
                        }
                    }
                    GroupAction::Create { id, config } => {
                        let f = spawned_iter
                            .next()
                            .expect("pre-spawned fiber for GroupAction::Create");
                        to_dispose.extend(st.children.remove(id));
                        st.children.insert(id.clone(), f);
                        if track_config {
                            st.upsert_cfg(id, config);
                        }
                    }
                }
            }
            if let Some(next) = next_config {
                st.config = next;
                st.rebuild_config_index();
            } else if !removed_slots.is_empty() {
                st.compact_removed(&removed_slots);
            }
        }
        self.dispose_fibers_bg(to_dispose);
        for (f, cfg) in to_update {
            self.ctx.spawn(Box::pin(async move {
                let _ = f.update(Arc::new(cfg)).await;
            }));
        }
        Ok(())
    }

    pub async fn settle(&self) -> Result<(), AggregateError> {
        let (mut errors, mut seen) = (Vec::new(), HashSet::new());
        loop {
            self.ctx.flush().await;
            let fibers: Vec<Fiber> = lock(&self.state).children.values().cloned().collect();
            let mut progressed = false;
            for f in fibers {
                if seen.insert(f.id()) {
                    progressed = true;
                    if let Err(err) = f.await_active().await {
                        errors.push(err.to_string());
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        self.ctx.flush().await;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new("group/settle", errors))
        }
    }

    pub async fn dispose(&self) {
        let fibers: Vec<Fiber> = {
            let mut st = lock(&self.state);
            if st.disposed {
                return;
            }
            st.disposed = true;
            st.config.clear();
            st.config_index.clear();
            st.children.drain().map(|(_, f)| f).collect()
        };
        let _ = join_all(fibers.into_iter().map(|f| async move {
            let _ = f.dispose().await;
        }))
        .await;
    }
}

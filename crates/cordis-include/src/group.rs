use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_core::{AggregateError, Component, Context, CoreError, EffectOutput, Fiber};
use cordis_spec::{ConfigValue, GroupAction, diff_group};
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};

pub const GROUP_META_KEY: &str = "cordis.group";
pub type SpecSpawner =
    Arc<dyn Fn(&Context, ConfigValue) -> Result<Fiber, CoreError> + Send + Sync + 'static>;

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
            f.write_str(&self.message)
        } else {
            write!(f, "{} (at {})", self.message, self.path.join("."))
        }
    }
}

pub fn validate_group_config(decls: &[ConfigValue]) -> Vec<GroupValidationIssue> {
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(decls.len());
    for id in decls.iter().filter_map(decl_id).filter(|s| !s.is_empty()) {
        *counts.entry(id).or_default() += 1;
    }
    let mut issues = Vec::new();
    for (i, d) in decls.iter().enumerate() {
        let idx = i.to_string();
        if d.as_object().is_none() {
            issues.push(GroupValidationIssue {
                message: "declaration must be an object".into(),
                path: vec![idx],
            });
        } else if let Some(message) = match decl_id(d) {
            None | Some("") => Some("id is required".into()),
            Some(id) if counts.get(id).copied().unwrap_or(0) > 1 => {
                Some(format!("duplicate id {id}"))
            }
            _ => None,
        } {
            issues.push(GroupValidationIssue {
                message,
                path: vec![idx, "id".into()],
            });
        }
    }
    issues
}

fn ensure_valid(decls: &[ConfigValue]) -> Result<(), CoreError> {
    let issues = validate_group_config(decls);
    if issues.is_empty() {
        return Ok(());
    }
    let msg = issues
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ");
    Err(CoreError::custom(format!("invalid group config: {msg}")))
}

#[derive(Default)]
struct GroupState {
    config: Vec<ConfigValue>,
    children: HashMap<String, Fiber>,
    disposed: bool,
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
                    ug.reconcile((*list).clone())?;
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
        self.apply_actions(&actions)?;
        lock(&self.state).config = next;
        Ok(actions)
    }

    pub fn apply_actions(&self, actions: &[GroupAction]) -> Result<(), CoreError> {
        let (mut to_dispose, mut to_update) = (Vec::new(), Vec::new());
        {
            let mut st = lock(&self.state);
            if st.disposed {
                return Ok(());
            }
            for action in actions {
                match action {
                    GroupAction::Remove { id } => {
                        to_dispose.extend(st.children.remove(id));
                        st.config.retain(|d| decl_id(d) != Some(id.as_str()));
                    }
                    GroupAction::Update { id, config } => {
                        upsert_cfg(&mut st.config, id, config);
                        if let Some(f) = st.children.get(id).cloned() {
                            to_update.push((f, config.clone()));
                        }
                    }
                    GroupAction::Create { id, config } => {
                        to_dispose.extend(st.children.remove(id));
                        let child_ctx = self.ctx.extend_with(GROUP_META_KEY, self.clone());
                        let f = (self.spawner)(&child_ctx, config.clone())?;
                        st.children.insert(id.clone(), f);
                        upsert_cfg(&mut st.config, id, config);
                    }
                }
            }
        }
        for f in to_dispose {
            self.ctx.spawn(Box::pin(async move {
                let _ = f.dispose().await;
            }));
        }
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
            st.children.drain().map(|(_, f)| f).collect()
        };
        let _ = join_all(fibers.into_iter().map(|f| async move {
            let _ = f.dispose().await;
        }))
        .await;
    }
}

fn upsert_cfg(list: &mut Vec<ConfigValue>, id: &str, cfg: &ConfigValue) {
    if let Some(slot) = list.iter_mut().find(|d| decl_id(d) == Some(id)) {
        *slot = cfg.clone();
    } else {
        list.push(cfg.clone());
    }
}

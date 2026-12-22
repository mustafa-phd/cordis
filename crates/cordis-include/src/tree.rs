use std::sync::Arc;

use crate::{DiagnosticWarning, GroupAction};
use cordis_spec::ConfigValue;

use crate::journal::{ChangeValue, ParentTarget, TreeIndex, apply_changes};

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq)]
pub enum IncrementalOutcome {
    Applied {
        actions: Vec<GroupAction>,
        warnings: Vec<DiagnosticWarning>,
    },
    Fallback,
}

#[doc(hidden)]
#[derive(Debug, Default)]
pub struct ActiveTree {
    entries: Arc<Vec<ConfigValue>>,
    index: TreeIndex,
}

impl ActiveTree {
    #[doc(hidden)]
    pub fn new() -> Self {
        Self::default()
    }

    #[doc(hidden)]
    pub fn rebuild(&mut self, data: Arc<Vec<ConfigValue>>) {
        self.entries = data;
        self.index.clear();
        self.index.index_list(&self.entries, None);
    }

    #[doc(hidden)]
    pub fn entries(&self) -> &[ConfigValue] {
        &self.entries
    }

    #[doc(hidden)]
    pub fn entries_arc(&self) -> &Arc<Vec<ConfigValue>> {
        &self.entries
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.index.contains(id)
    }

    fn update_root_action(&self, root_id: String) -> Option<GroupAction> {
        let pos = self.index.root_pos(&root_id, self.entries.len())?;
        Some(GroupAction::Update {
            id: root_id,
            config: self.entries[pos].clone(),
        })
    }

    #[doc(hidden)]
    pub fn diff_entry_changes(
        &self,
        id: &str,
        next: &ConfigValue,
    ) -> Option<Vec<(String, ChangeValue)>> {
        let next_entries = next.as_object()?;
        let prev = self.index.get_entry(&self.entries, id)?;
        let prev_entries = prev.as_object()?;

        let mut changes = Vec::new();
        for (k, v) in next_entries {
            if k != "id" && prev.get(k) != Some(v) {
                changes.push((k.clone(), ChangeValue::Set(v.clone())));
            }
        }
        for (k, _) in prev_entries {
            if k != "id" && next.get(k).is_none() {
                changes.push((k.clone(), ChangeValue::Delete));
            }
        }
        Some(changes)
    }

    pub(crate) fn root_decl_name(&self, id: &str) -> Option<&str> {
        if let Some(pos) = self.index.root_pos(id, self.entries.len()) {
            return self.entries.get(pos)?.spec_name();
        }
        self.index.has_unindexed_groups().then(|| {
            self.entries
                .iter()
                .find(|e| e.spec_id() == Some(id))
                .and_then(ConfigValue::spec_name)
        })?
    }

    #[doc(hidden)]
    pub fn apply_upsert(
        &mut self,
        id: &str,
        changes: &[(String, ChangeValue)],
        parent: &ParentTarget,
        position: Option<usize>,
    ) -> IncrementalOutcome {
        if self.index.has_unindexed_groups() || changes.iter().any(|(k, _)| k == "id") {
            return IncrementalOutcome::Fallback;
        }
        if self.index.contains(id) {
            self.apply_update_existing(id, changes, parent, position)
        } else {
            self.apply_insert_new(id, changes, parent, position)
        }
    }

    #[doc(hidden)]
    pub fn apply_remove(&mut self, id: &str) -> IncrementalOutcome {
        if self.index.has_unindexed_groups() {
            return IncrementalOutcome::Fallback;
        }
        let Some((old_root_id, _)) = self.index.root_ancestor(id) else {
            return IncrementalOutcome::Applied {
                actions: Vec::new(),
                warnings: Vec::new(),
            };
        };
        let entries = Arc::make_mut(&mut self.entries);
        let Some((_, old_parent, _)) = self.index.detach(entries, id) else {
            return IncrementalOutcome::Fallback;
        };
        let actions = if old_parent.is_none() {
            vec![GroupAction::Remove { id: id.to_owned() }]
        } else {
            let Some(act) = self.update_root_action(old_root_id) else {
                return IncrementalOutcome::Fallback;
            };
            vec![act]
        };
        IncrementalOutcome::Applied {
            actions,
            warnings: Vec::new(),
        }
    }

    fn apply_update_existing(
        &mut self,
        id: &str,
        changes: &[(String, ChangeValue)],
        parent: &ParentTarget,
        position: Option<usize>,
    ) -> IncrementalOutcome {
        let Some((old_root_id, _)) = self.index.root_ancestor(id) else {
            return IncrementalOutcome::Fallback;
        };
        let Some(current_parent) = self.index.parent_of(id).map(|p| p.map(str::to_owned)) else {
            return IncrementalOutcome::Fallback;
        };
        let may_change_members = changes.iter().any(|(k, _)| k == "config" || k == "name");

        let entries = Arc::make_mut(&mut self.entries);
        let fields_changed = {
            let Some(entry) = self.index.get_entry_mut(entries, id) else {
                return IncrementalOutcome::Fallback;
            };
            if may_change_members && let Some(old_c) = entry.group_members() {
                self.index.unindex_list(old_c, Some(id));
            }
            let changed = apply_changes_checked(entry, changes);
            if may_change_members && let Some(new_c) = entry.group_members() {
                self.index.index_list(new_c, Some(id));
            }
            changed
        };

        let target_parent = parent.as_option().unwrap_or(current_parent.as_deref());
        let parent_changed = current_parent.as_deref() != target_parent;
        let position_changed =
            matches!((position, self.index.position_of(id)), (Some(p), Some(c)) if p != c);

        let mut warnings = Vec::new();
        let (mut transferred, mut reordered_inside_group) = (false, false);

        if parent_changed || position_changed {
            let Some((detached, old_parent, old_pos)) = self.index.detach(entries, id) else {
                return IncrementalOutcome::Fallback;
            };
            match self.index.place(entries, detached, target_parent, position) {
                Ok(new_pos) => {
                    if parent_changed {
                        transferred = true;
                    } else if new_pos != old_pos && old_parent.is_some() {
                        reordered_inside_group = true;
                    }
                }
                Err(detached) => {
                    warnings.push(DiagnosticWarning::new(
                        "cannot transfer entry %C: group %C not found",
                        vec![id.to_owned(), target_parent.unwrap_or("null").to_owned()],
                    ));
                    if self
                        .index
                        .place(entries, detached, old_parent.as_deref(), Some(old_pos))
                        .is_err()
                    {
                        return IncrementalOutcome::Fallback;
                    }
                }
            }
        }

        let mut actions = Vec::new();
        if transferred {
            let Some((new_root_id, new_root_pos)) = self.index.root_ancestor(id) else {
                return IncrementalOutcome::Fallback;
            };
            match (current_parent.as_deref(), target_parent) {
                (None, Some(_)) => {
                    actions.push(GroupAction::Update {
                        id: new_root_id,
                        config: self.entries[new_root_pos].clone(),
                    });
                    actions.push(GroupAction::Remove { id: id.to_owned() });
                }
                (Some(_), None) => {
                    actions.push(GroupAction::Create {
                        id: id.to_owned(),
                        config: self.entries[new_root_pos].clone(),
                    });
                    let Some(act) = self.update_root_action(old_root_id) else {
                        return IncrementalOutcome::Fallback;
                    };
                    actions.push(act);
                }
                (Some(_), Some(_)) => {
                    actions.push(GroupAction::Update {
                        id: new_root_id.clone(),
                        config: self.entries[new_root_pos].clone(),
                    });
                    if old_root_id != new_root_id {
                        let Some(act) = self.update_root_action(old_root_id) else {
                            return IncrementalOutcome::Fallback;
                        };
                        actions.push(act);
                    }
                }
                (None, None) => {}
            }
        } else if fields_changed || reordered_inside_group {
            let Some(act) = self.update_root_action(old_root_id) else {
                return IncrementalOutcome::Fallback;
            };
            actions.push(act);
        }

        IncrementalOutcome::Applied { actions, warnings }
    }

    fn apply_insert_new(
        &mut self,
        id: &str,
        changes: &[(String, ChangeValue)],
        parent: &ParentTarget,
        position: Option<usize>,
    ) -> IncrementalOutcome {
        let mut options =
            ConfigValue::object(vec![("id".to_owned(), ConfigValue::String(id.to_owned()))]);
        apply_changes(&mut options, changes, |_| true);
        let target_parent = match parent {
            ParentTarget::Unchanged | ParentTarget::Root => None,
            ParentTarget::Group(g) => Some(g.as_str()),
        };

        let (mut warnings, mut actions) = (Vec::new(), Vec::new());
        let entries = Arc::make_mut(&mut self.entries);
        match self.index.place(entries, options, target_parent, position) {
            Ok(pos) if target_parent.is_none() => actions.push(GroupAction::Create {
                id: id.to_owned(),
                config: self.entries[pos].clone(),
            }),
            Ok(_) => {
                let Some((root_id, root_pos)) = self.index.root_ancestor(id) else {
                    return IncrementalOutcome::Fallback;
                };
                actions.push(GroupAction::Update {
                    id: root_id,
                    config: self.entries[root_pos].clone(),
                });
            }
            Err(_) => warnings.push(DiagnosticWarning::new(
                "cannot place entry %C: group %C not found",
                vec![id.to_owned(), target_parent.unwrap_or("null").to_owned()],
            )),
        }
        IncrementalOutcome::Applied { actions, warnings }
    }
}

fn apply_changes_checked(options: &mut ConfigValue, changes: &[(String, ChangeValue)]) -> bool {
    let mut changed = false;
    for (key, value) in changes {
        match value {
            ChangeValue::Delete => changed |= options.remove_field(key).is_some(),
            ChangeValue::Set(v) if options.get(key) != Some(v) => {
                options.set_field(key.clone(), v.clone());
                changed = true;
            }
            ChangeValue::Set(_) => {}
        }
    }
    changed
}

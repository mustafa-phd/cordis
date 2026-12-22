use std::sync::Arc;

use cordis_spec::{ConfigValue, DiagnosticWarning, GroupAction};

use crate::journal::{ChangeValue, ParentTarget, TreeIndex, apply_changes};

/// Outcome of an incremental mutation against [`ActiveTree`].
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq)]
pub enum IncrementalOutcome {
    /// Mutation was applied incrementally, producing 0-2 root [`GroupAction`] items
    /// and any diagnostic warnings.
    Applied {
        actions: Vec<GroupAction>,
        warnings: Vec<DiagnosticWarning>,
    },
    /// Incremental application cannot safely handle this case; caller must perform
    /// a full rebuild from `base_data` + `patches` + `journal`.
    Fallback,
}

/// Incrementally maintained indexed view of the active effective declaration tree.
///
/// Supports O(1) id lookup and O(depth) root ancestor resolution so single-entry
/// `create`, `update`, and `remove` mutations update the effective tree in place
/// and emit only the 0-2 affected root [`GroupAction`] items without cloning the
/// entire tree or running `diff_group`.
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

    /// Replace the active tree with `data` and rebuild the index in a single O(N) pass.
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

    /// Compute field-level [`ChangeValue`] differences between the current entry for `id`
    /// and `next` in O(1) lookup time (excluding `"id"`). Returns `None` if `id` is not
    /// present or `next` is not an object.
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
        for (key, next_val) in next_entries {
            if key == "id" {
                continue;
            }
            if prev.get(key) != Some(next_val) {
                changes.push((key.clone(), ChangeValue::Set(next_val.clone())));
            }
        }
        for (key, _) in prev_entries {
            if key == "id" {
                continue;
            }
            if next.get(key).is_none() {
                changes.push((key.clone(), ChangeValue::Delete));
            }
        }
        Some(changes)
    }

    /// Look up the declared component `name` for a top-level entry by `id` in O(1) time
    /// (falling back to a linear scan only if `has_unindexed_groups` is set).
    pub(crate) fn root_decl_name(&self, id: &str) -> Option<&str> {
        if let Some(pos) = self.index.root_pos(id, self.entries.len()) {
            return self.entries.get(pos)?.spec_name();
        }
        if self.index.has_unindexed_groups() {
            return self
                .entries
                .iter()
                .find(|entry| entry.spec_id() == Some(id))
                .and_then(ConfigValue::spec_name);
        }
        None
    }

    /// Apply a single `Upsert` mutation incrementally, returning the 0-2 affected root
    /// [`GroupAction`] items or [`IncrementalOutcome::Fallback`] if a full rebuild is required.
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

    /// Apply a single `Remove` mutation incrementally, returning the 0-1 affected root
    /// [`GroupAction`] items or [`IncrementalOutcome::Fallback`] if a full rebuild is required.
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
        let Some((_removed, old_parent, _old_pos)) = self.index.detach(entries, id) else {
            return IncrementalOutcome::Fallback;
        };

        let actions = if old_parent.is_none() {
            vec![GroupAction::Remove { id: id.to_owned() }]
        } else {
            let Some(root_pos) = self.index.root_pos(&old_root_id, self.entries.len()) else {
                return IncrementalOutcome::Fallback;
            };
            vec![GroupAction::Update {
                id: old_root_id,
                config: self.entries[root_pos].clone(),
            }]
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
        let current_parent = match self.index.parent_of(id) {
            Some(parent) => parent.map(str::to_owned),
            None => return IncrementalOutcome::Fallback,
        };
        let may_change_members = changes.iter().any(|(k, _)| k == "config" || k == "name");

        let entries = Arc::make_mut(&mut self.entries);
        let fields_changed = {
            let Some(entry) = self.index.get_entry_mut(entries, id) else {
                return IncrementalOutcome::Fallback;
            };
            if may_change_members && let Some(old_children) = entry.group_members() {
                self.index.unindex_list(old_children, Some(id));
            }
            let changed = apply_changes_checked(entry, changes);
            if may_change_members && let Some(new_children) = entry.group_members() {
                self.index.index_list(new_children, Some(id));
            }
            changed
        };

        let target_parent = parent.as_option().unwrap_or(current_parent.as_deref());
        let parent_changed = current_parent.as_deref() != target_parent;
        let current_pos = self.index.position_of(id);
        let position_changed =
            matches!((position, current_pos), (Some(pos), Some(cur)) if pos != cur);

        let mut warnings = Vec::new();
        let mut transferred = false;
        let mut reordered_inside_group = false;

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
                // Root -> Group: update new root group, remove old root entry.
                (None, Some(_)) => {
                    actions.push(GroupAction::Update {
                        id: new_root_id,
                        config: self.entries[new_root_pos].clone(),
                    });
                    actions.push(GroupAction::Remove { id: id.to_owned() });
                }
                // Group -> Root: create new root entry, update old root group.
                (Some(_), None) => {
                    actions.push(GroupAction::Create {
                        id: id.to_owned(),
                        config: self.entries[new_root_pos].clone(),
                    });
                    if let Some(old_root_pos) =
                        self.index.root_pos(&old_root_id, self.entries.len())
                    {
                        actions.push(GroupAction::Update {
                            id: old_root_id,
                            config: self.entries[old_root_pos].clone(),
                        });
                    } else {
                        return IncrementalOutcome::Fallback;
                    }
                }
                // Group -> Group: update 1 root group if same ancestor, or 2 if different.
                (Some(_), Some(_)) => {
                    actions.push(GroupAction::Update {
                        id: new_root_id.clone(),
                        config: self.entries[new_root_pos].clone(),
                    });
                    if old_root_id != new_root_id {
                        if let Some(old_root_pos) =
                            self.index.root_pos(&old_root_id, self.entries.len())
                        {
                            actions.push(GroupAction::Update {
                                id: old_root_id,
                                config: self.entries[old_root_pos].clone(),
                            });
                        } else {
                            return IncrementalOutcome::Fallback;
                        }
                    }
                }
                (None, None) => {}
            }
        } else if fields_changed || reordered_inside_group {
            let Some(root_pos) = self.index.root_pos(&old_root_id, self.entries.len()) else {
                return IncrementalOutcome::Fallback;
            };
            actions.push(GroupAction::Update {
                id: old_root_id,
                config: self.entries[root_pos].clone(),
            });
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

        let mut warnings = Vec::new();
        let mut actions = Vec::new();

        let entries = Arc::make_mut(&mut self.entries);
        match self.index.place(entries, options, target_parent, position) {
            Ok(pos) => {
                if target_parent.is_none() {
                    actions.push(GroupAction::Create {
                        id: id.to_owned(),
                        config: self.entries[pos].clone(),
                    });
                } else {
                    let Some((root_id, root_pos)) = self.index.root_ancestor(id) else {
                        return IncrementalOutcome::Fallback;
                    };
                    actions.push(GroupAction::Update {
                        id: root_id,
                        config: self.entries[root_pos].clone(),
                    });
                }
            }
            Err(_) => {
                warnings.push(DiagnosticWarning::new(
                    "cannot place entry %C: group %C not found",
                    vec![id.to_owned(), target_parent.unwrap_or("null").to_owned()],
                ));
            }
        }

        IncrementalOutcome::Applied { actions, warnings }
    }
}

/// Apply key changes to `options` in place, returning `true` if any key actually changed.
fn apply_changes_checked(options: &mut ConfigValue, changes: &[(String, ChangeValue)]) -> bool {
    let mut changed = false;
    for (key, value) in changes {
        match value {
            ChangeValue::Delete => {
                if options.remove_field(key).is_some() {
                    changed = true;
                }
            }
            ChangeValue::Set(v) => {
                if options.get(key) != Some(v) {
                    options.set_field(key.clone(), v.clone());
                    changed = true;
                }
            }
        }
    }
    changed
}

use std::collections::HashMap;

use cordis_config_core::{
    apply_changes, ChangeValue, ConfigValue, DiagnosticWarning, GroupAction, ParentTarget,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeLoc {
    /// Parent group id, or `None` for the root list.
    parent: Option<String>,
    /// Index within the parent list.
    pos: usize,
}

/// Outcome of an incremental mutation against [`ActiveTree`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum IncrementalOutcome {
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

#[derive(Debug, Default)]
struct TreeIndex {
    nodes: HashMap<String, NodeLoc>,
    has_unindexed_groups: bool,
}

impl TreeIndex {
    fn clear(&mut self) {
        self.nodes.clear();
        self.has_unindexed_groups = false;
    }

    fn set_node(&mut self, id: &str, parent: Option<&str>, pos: usize) {
        self.nodes.insert(
            id.to_owned(),
            NodeLoc {
                parent: parent.map(str::to_owned),
                pos,
            },
        );
    }

    fn remove_node(&mut self, id: &str, parent: Option<&str>) {
        if let Some(loc) = self.nodes.get(id) {
            if loc.parent.as_deref() == parent {
                self.nodes.remove(id);
            }
        }
    }

    fn index_list(&mut self, list: &[ConfigValue], parent: Option<&str>) {
        for (pos, item) in list.iter().enumerate() {
            self.index_subtree(item, parent, pos);
        }
    }

    fn index_subtree(&mut self, item: &ConfigValue, parent: Option<&str>, pos: usize) {
        let id = item.spec_id();
        if let Some(id_str) = id {
            self.set_node(id_str, parent, pos);
        }
        if let Some(children) = item.group_members() {
            if id.is_some() {
                self.index_list(children, id);
            } else {
                self.has_unindexed_groups = true;
            }
        }
    }

    fn unindex_list(&mut self, list: &[ConfigValue], parent: Option<&str>) {
        for item in list {
            self.unindex_subtree(item, parent);
        }
    }

    fn unindex_subtree(&mut self, item: &ConfigValue, parent: Option<&str>) {
        let id = item.spec_id();
        if let Some(id_str) = id {
            self.remove_node(id_str, parent);
        }
        if let Some(children) = item.group_members() {
            if id.is_some() {
                self.unindex_list(children, id);
            }
        }
    }

    fn update_sibling_positions(
        &mut self,
        siblings: &[ConfigValue],
        parent: Option<&str>,
        start_pos: usize,
    ) {
        for (offset, sib) in siblings.iter().enumerate() {
            if let Some(sib_id) = sib.spec_id() {
                if let Some(loc) = self.nodes.get_mut(sib_id) {
                    if loc.parent.as_deref() == parent {
                        loc.pos = start_pos + offset;
                    }
                }
            }
        }
    }

    fn root_ancestor(&self, id: &str) -> Option<(String, usize)> {
        let mut current = id;
        let max_depth = self.nodes.len();
        let mut steps = 0usize;
        while let Some(loc) = self.nodes.get(current) {
            steps += 1;
            if steps > max_depth {
                return None;
            }
            match loc.parent.as_deref() {
                Some(parent_id) => current = parent_id,
                None => return Some((current.to_owned(), loc.pos)),
            }
        }
        None
    }

    fn root_pos(&self, root_id: &str, entries_len: usize) -> Option<usize> {
        let loc = self.nodes.get(root_id)?;
        if loc.parent.is_none() && loc.pos < entries_len {
            Some(loc.pos)
        } else {
            None
        }
    }

    fn path_to(&self, id: &str) -> Option<Vec<usize>> {
        let mut rev_path = Vec::new();
        let mut current = id;
        let max_depth = self.nodes.len();
        while let Some(loc) = self.nodes.get(current) {
            rev_path.push(loc.pos);
            if rev_path.len() > max_depth {
                return None;
            }
            match loc.parent.as_deref() {
                Some(parent_id) => current = parent_id,
                None => {
                    rev_path.reverse();
                    return Some(rev_path);
                }
            }
        }
        None
    }

    fn navigate_list_mut<'a>(
        entries: &'a mut Vec<ConfigValue>,
        path: &[usize],
    ) -> Option<&'a mut Vec<ConfigValue>> {
        let mut list = entries;
        for &idx in path {
            list = list.get_mut(idx)?.group_members_mut()?;
        }
        Some(list)
    }

    fn get_mut<'a>(&self, entries: &'a mut [ConfigValue], id: &str) -> Option<&'a mut ConfigValue> {
        let path = self.path_to(id)?;
        let mut list = entries;
        for &idx in &path[..path.len() - 1] {
            list = list.get_mut(idx)?.group_members_mut()?.as_mut_slice();
        }
        let item = list.get_mut(*path.last()?)?;
        (item.spec_id() == Some(id)).then_some(item)
    }

    fn detach(
        &mut self,
        entries: &mut Vec<ConfigValue>,
        id: &str,
    ) -> Option<(ConfigValue, Option<String>, usize)> {
        let path = self.path_to(id)?;
        let parent = self.nodes.get(id)?.parent.clone();
        let pos = *path.last()?;
        let target_list = Self::navigate_list_mut(entries, &path[..path.len() - 1])?;
        if target_list.get(pos).and_then(ConfigValue::spec_id) != Some(id) {
            return None;
        }
        let removed = target_list.remove(pos);
        self.update_sibling_positions(&target_list[pos..], parent.as_deref(), pos);
        self.unindex_subtree(&removed, parent.as_deref());
        Some((removed, parent, pos))
    }

    fn place(
        &mut self,
        entries: &mut Vec<ConfigValue>,
        options: ConfigValue,
        parent: Option<&str>,
        position: Option<usize>,
    ) -> Result<usize, ConfigValue> {
        let target_list = match parent {
            None => entries,
            Some(group_id) => match self
                .get_mut(entries, group_id)
                .and_then(ConfigValue::group_members_mut)
            {
                Some(list) => list,
                None => return Err(options),
            },
        };
        let pos = position.map_or(target_list.len(), |p| p.min(target_list.len()));
        target_list.insert(pos, options);
        if pos + 1 < target_list.len() {
            self.update_sibling_positions(&target_list[pos + 1..], parent, pos + 1);
        }
        self.index_subtree(&target_list[pos], parent, pos);
        Ok(pos)
    }
}

/// Incrementally maintained indexed view of the active effective declaration tree.
///
/// Supports O(1) id lookup and O(depth) root ancestor resolution so single-entry
/// `create`, `update`, and `remove` mutations update the effective tree in place
/// and emit only the 0-2 affected root [`GroupAction`] items without cloning the
/// entire tree or running `diff_group`.
#[derive(Debug, Default)]
pub(crate) struct ActiveTree {
    entries: Vec<ConfigValue>,
    index: TreeIndex,
}

impl ActiveTree {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Replace the active tree with `data` and rebuild the index in a single O(N) pass.
    pub(crate) fn rebuild(&mut self, data: Vec<ConfigValue>) {
        self.entries = data;
        self.index.clear();
        self.index.index_list(&self.entries, None);
    }

    pub(crate) fn entries(&self) -> &[ConfigValue] {
        &self.entries
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.index.nodes.contains_key(id)
    }

    /// Look up the declared component `name` for a top-level entry by `id` in O(1) time
    /// (falling back to a linear scan only if `has_unindexed_groups` is set).
    pub(crate) fn root_decl_name(&self, id: &str) -> Option<&str> {
        if let Some(loc) = self.index.nodes.get(id) {
            if loc.parent.is_none() {
                return self.entries.get(loc.pos)?.spec_name();
            }
        }
        if self.index.has_unindexed_groups {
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
    pub(crate) fn apply_upsert(
        &mut self,
        id: &str,
        changes: &[(String, ChangeValue)],
        parent: &ParentTarget,
        position: Option<usize>,
    ) -> IncrementalOutcome {
        if self.index.has_unindexed_groups || changes.iter().any(|(k, _)| k == "id") {
            return IncrementalOutcome::Fallback;
        }

        if self.index.nodes.contains_key(id) {
            self.apply_update_existing(id, changes, parent, position)
        } else {
            self.apply_insert_new(id, changes, parent, position)
        }
    }

    /// Apply a single `Remove` mutation incrementally, returning the 0-1 affected root
    /// [`GroupAction`] items or [`IncrementalOutcome::Fallback`] if a full rebuild is required.
    pub(crate) fn apply_remove(&mut self, id: &str) -> IncrementalOutcome {
        if self.index.has_unindexed_groups {
            return IncrementalOutcome::Fallback;
        }
        let Some((old_root_id, _)) = self.index.root_ancestor(id) else {
            return IncrementalOutcome::Applied {
                actions: Vec::new(),
                warnings: Vec::new(),
            };
        };

        let Some((_removed, old_parent, _old_pos)) = self.index.detach(&mut self.entries, id)
        else {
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
        let current_parent = match self.index.nodes.get(id) {
            Some(loc) => loc.parent.clone(),
            None => return IncrementalOutcome::Fallback,
        };
        let may_change_members = changes.iter().any(|(k, _)| k == "config" || k == "name");

        let fields_changed = {
            let Some(entry) = self.index.get_mut(&mut self.entries, id) else {
                return IncrementalOutcome::Fallback;
            };
            if may_change_members {
                if let Some(old_children) = entry.group_members() {
                    self.index.unindex_list(old_children, Some(id));
                }
            }
            let changed = apply_changes_checked(entry, changes);
            if may_change_members {
                if let Some(new_children) = entry.group_members() {
                    self.index.index_list(new_children, Some(id));
                }
            }
            changed
        };

        let target_parent = parent.as_option().unwrap_or(current_parent.as_deref());
        let parent_changed = current_parent.as_deref() != target_parent;
        let current_pos = self.index.nodes.get(id).map(|loc| loc.pos);
        let position_changed =
            matches!((position, current_pos), (Some(pos), Some(cur)) if pos != cur);

        let mut warnings = Vec::new();
        let mut transferred = false;
        let mut reordered_inside_group = false;

        if parent_changed || position_changed {
            let Some((detached, old_parent, old_pos)) = self.index.detach(&mut self.entries, id)
            else {
                return IncrementalOutcome::Fallback;
            };
            match self
                .index
                .place(&mut self.entries, detached, target_parent, position)
            {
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
                        .place(
                            &mut self.entries,
                            detached,
                            old_parent.as_deref(),
                            Some(old_pos),
                        )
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

        match self
            .index
            .place(&mut self.entries, options, target_parent, position)
        {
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

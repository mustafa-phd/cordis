use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::value::{ConfigValue, PathSegment};

/// Flattened snapshot of an entry in a tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlatEntry {
    /// The id of the parent group, or `None` for the root list.
    pub parent: Option<String>,
    pub position: usize,
    pub options: ConfigValue,
}

/// Index every entry, group members included, by id.
pub fn flatten(data: &[ConfigValue]) -> HashMap<String, FlatEntry> {
    let mut result = HashMap::new();
    flatten_into(data, None, &mut result);
    result
}

pub fn flatten_into(
    data: &[ConfigValue],
    parent: Option<&str>,
    result: &mut HashMap<String, FlatEntry>,
) {
    for (position, options) in data.iter().enumerate() {
        let id = options.spec_id().map(|s| s.to_string());
        if let Some(ref entry_id) = id {
            result.insert(
                entry_id.clone(),
                FlatEntry {
                    parent: parent.map(|s| s.to_string()),
                    position,
                    options: options.clone(),
                },
            );
        }
        if let Some(children) = options.group_members() {
            flatten_into(children, id.as_deref(), result);
        }
    }
}

/// The index path of an entry in a list, entering group entries only.
pub fn find_entry(list: &[ConfigValue], id: &str) -> Option<Vec<PathSegment>> {
    for (index, options) in list.iter().enumerate() {
        if options.spec_id() == Some(id) {
            return Some(vec![PathSegment::Index(index)]);
        }
        if let Some(children) = options.group_members()
            && let Some(mut sub) = find_entry(children, id)
        {
            let mut path = Vec::with_capacity(sub.len() + 2);
            path.push(PathSegment::Index(index));
            path.push(PathSegment::Key("config".to_string()));
            path.append(&mut sub);
            return Some(path);
        }
    }
    None
}

/// Detach an entry by `id` from `data` (searching root and nested group members).
pub fn detach(
    data: &mut Vec<ConfigValue>,
    id: &str,
) -> Option<(ConfigValue, Option<String>, usize)> {
    detach_in_list(data, id, None)
}

fn detach_in_list(
    list: &mut Vec<ConfigValue>,
    id: &str,
    parent: Option<&str>,
) -> Option<(ConfigValue, Option<String>, usize)> {
    for idx in 0..list.len() {
        if list[idx].spec_id() == Some(id) {
            let removed = list.remove(idx);
            return Some((removed, parent.map(|s| s.to_string()), idx));
        }
        let child_parent = list[idx].spec_id().map(|s| s.to_string());
        if let Some(children) = list[idx].group_members_mut()
            && let Some(found) = detach_in_list(children, id, child_parent.as_deref())
        {
            return Some(found);
        }
    }
    None
}

/// Find a mutable reference to an entry by `id`, along with its parent group id.
pub fn find_entry_mut<'a>(
    list: &'a mut [ConfigValue],
    id: &str,
    parent: Option<&str>,
) -> Option<(&'a mut ConfigValue, Option<String>)> {
    for item in list.iter_mut() {
        if item.spec_id() == Some(id) {
            return Some((item, parent.map(|s| s.to_string())));
        }
        let child_parent = item.spec_id().map(|s| s.to_string());
        if let Some(children) = item.group_members_mut()
            && let Some(found) = find_entry_mut(children, id, child_parent.as_deref())
        {
            return Some(found);
        }
    }
    None
}

/// Find a mutable reference to the members vec of group `group_id`.
pub fn find_group_members_mut<'a>(
    list: &'a mut [ConfigValue],
    group_id: &str,
) -> Option<&'a mut Vec<ConfigValue>> {
    for item in list.iter_mut() {
        if item.spec_id() == Some(group_id) {
            return item.group_members_mut();
        }
        if let Some(children) = item.group_members_mut()
            && let Some(found) = find_group_members_mut(children, group_id)
        {
            return Some(found);
        }
    }
    None
}

/// Insert `options` under `parent` (a group id, or `None` for the root list)
/// at `position`, clamped to the length of the list. Returns `false` when
/// `parent` does not exist or is not a group.
pub fn place(
    data: &mut Vec<ConfigValue>,
    options: ConfigValue,
    parent: Option<&str>,
    position: Option<usize>,
) -> bool {
    let target_list = match parent {
        None => data,
        Some(group_id) => match find_group_members_mut(data, group_id) {
            Some(list) => list,
            None => return false,
        },
    };
    let pos = position.map_or(target_list.len(), |p| p.min(target_list.len()));
    target_list.insert(pos, options);
    true
}

/// Location of a tree node identified by its `spec_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NodeLoc {
    /// Parent group id, or `None` for the root list.
    parent: Option<String>,
    /// Index within the parent list.
    pos: usize,
}

/// Single-pass index mapping each `spec_id` to its parent group id and child position,
/// enabling O(depth) lookups, updates, removals, and transfers without full-tree DFS scans.
#[derive(Debug, Clone, Default)]
pub struct TreeIndex {
    pub(super) nodes: HashMap<String, NodeLoc>,
    has_unindexed_groups: bool,
}

fn find_entry_ref<'a>(list: &'a [ConfigValue], id: &str) -> Option<&'a ConfigValue> {
    for item in list {
        if item.spec_id() == Some(id) {
            return Some(item);
        }
        if let Some(children) = item.group_members()
            && let Some(found) = find_entry_ref(children, id)
        {
            return Some(found);
        }
    }
    None
}

impl TreeIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn build(data: &[ConfigValue]) -> Self {
        let mut index = Self::new();
        index.index_list(data, None);
        index
    }

    /// Clear all indexed nodes while retaining `HashMap` capacity and resetting unindexed-group tracking.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.has_unindexed_groups = false;
    }

    pub fn contains(&self, id: &str) -> bool {
        self.nodes.contains_key(id)
    }

    pub fn has_unindexed_groups(&self) -> bool {
        self.has_unindexed_groups
    }

    pub fn parent_of(&self, id: &str) -> Option<Option<&str>> {
        self.nodes.get(id).map(|loc| loc.parent.as_deref())
    }

    pub fn position_of(&self, id: &str) -> Option<usize> {
        self.nodes.get(id).map(|loc| loc.pos)
    }

    /// Walk up the indexed parent chain for `id` and return `(root_id, root_pos)`.
    pub fn root_ancestor(&self, id: &str) -> Option<(String, usize)> {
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

    /// Return the root-list position of `root_id` if it is a top-level entry within `entries_len`.
    pub fn root_pos(&self, root_id: &str, entries_len: usize) -> Option<usize> {
        let loc = self.nodes.get(root_id)?;
        if loc.parent.is_none() && loc.pos < entries_len {
            Some(loc.pos)
        } else {
            None
        }
    }

    pub fn ids(&self) -> impl Iterator<Item = &String> {
        self.nodes.keys()
    }

    pub(crate) fn mark_unindexed_group(&mut self) {
        self.has_unindexed_groups = true;
    }

    pub(crate) fn set_node(&mut self, id: &str, parent: Option<&str>, pos: usize) {
        self.nodes.insert(
            id.to_string(),
            NodeLoc {
                parent: parent.map(str::to_string),
                pos,
            },
        );
    }

    pub(crate) fn remove_node(&mut self, id: &str, parent: Option<&str>) {
        if let Some(loc) = self.nodes.get(id)
            && loc.parent.as_deref() == parent
        {
            self.nodes.remove(id);
        }
    }

    pub fn index_list(&mut self, list: &[ConfigValue], parent: Option<&str>) {
        for (pos, item) in list.iter().enumerate() {
            self.index_subtree(item, parent, pos);
        }
    }

    pub fn index_subtree(&mut self, item: &ConfigValue, parent: Option<&str>, pos: usize) {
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

    pub fn unindex_list(&mut self, list: &[ConfigValue], parent: Option<&str>) {
        for item in list {
            self.unindex_subtree(item, parent);
        }
    }

    pub fn unindex_subtree(&mut self, item: &ConfigValue, parent: Option<&str>) {
        let id = item.spec_id();
        if let Some(id_str) = id {
            self.remove_node(id_str, parent);
        }
        if let Some(children) = item.group_members()
            && id.is_some()
        {
            self.unindex_list(children, id);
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
        data: &'a mut Vec<ConfigValue>,
        path: &[usize],
    ) -> Option<&'a mut Vec<ConfigValue>> {
        let mut list = data;
        for &idx in path {
            list = list.get_mut(idx)?.group_members_mut()?;
        }
        Some(list)
    }

    pub fn get_entry<'a>(&self, data: &'a [ConfigValue], id: &str) -> Option<&'a ConfigValue> {
        if let Some(path) = self.path_to(id) {
            let mut list = data;
            for &idx in &path[..path.len() - 1] {
                list = list.get(idx)?.group_members()?;
            }
            let item = list.get(*path.last()?)?;
            if item.spec_id() == Some(id) {
                return Some(item);
            }
        }
        if self.has_unindexed_groups {
            return find_entry_ref(data, id);
        }
        None
    }

    pub fn get_entry_mut<'a>(
        &self,
        data: &'a mut [ConfigValue],
        id: &str,
    ) -> Option<&'a mut ConfigValue> {
        if let Some(path) = self.path_to(id) {
            let mut list = data;
            for &idx in &path[..path.len() - 1] {
                list = list.get_mut(idx)?.group_members_mut()?.as_mut_slice();
            }
            let item = list.get_mut(*path.last()?)?;
            return (item.spec_id() == Some(id)).then_some(item);
        }
        if self.has_unindexed_groups {
            return find_entry_mut(data, id, None).map(|(entry, _)| entry);
        }
        None
    }

    pub fn get_group_members_mut<'a>(
        &self,
        data: &'a mut [ConfigValue],
        group_id: &str,
    ) -> Option<&'a mut Vec<ConfigValue>> {
        self.get_entry_mut(data, group_id)?.group_members_mut()
    }

    fn update_sibling_positions(
        &mut self,
        siblings: &[ConfigValue],
        parent: Option<&str>,
        start_pos: usize,
    ) {
        for (offset, sib) in siblings.iter().enumerate() {
            if let Some(sib_id) = sib.spec_id()
                && let Some(loc) = self.nodes.get_mut(sib_id)
                && loc.parent.as_deref() == parent
            {
                loc.pos = start_pos + offset;
            }
        }
    }

    pub fn detach(
        &mut self,
        data: &mut Vec<ConfigValue>,
        id: &str,
    ) -> Option<(ConfigValue, Option<String>, usize)> {
        if let Some(path) = self.path_to(id) {
            let parent = self.nodes.get(id)?.parent.clone();
            let pos = *path.last()?;
            let target_list = Self::navigate_list_mut(data, &path[..path.len() - 1])?;
            if target_list.get(pos).and_then(|v| v.spec_id()) == Some(id) {
                let removed = target_list.remove(pos);
                self.update_sibling_positions(&target_list[pos..], parent.as_deref(), pos);
                self.unindex_subtree(&removed, parent.as_deref());
                return Some((removed, parent, pos));
            }
        }
        if self.has_unindexed_groups {
            return detach_in_list(data, id, None);
        }
        None
    }

    pub fn place(
        &mut self,
        data: &mut Vec<ConfigValue>,
        options: ConfigValue,
        parent: Option<&str>,
        position: Option<usize>,
    ) -> Result<usize, ConfigValue> {
        let target_list = match parent {
            None => data,
            Some(group_id) => match self.get_group_members_mut(data, group_id) {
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

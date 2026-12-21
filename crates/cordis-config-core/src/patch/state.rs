use std::collections::{BTreeMap, HashMap, HashSet};

use crate::journal::TreeIndex;
use crate::value::ConfigValue;

use super::apply::apply_patches_with_index;
use super::types::{
    EmbeddedKey, EntryOwner, OverrideIndex, PatchIndex, PatchOptions, embedded_list_indexed,
    embedded_list_mut_indexed,
};

/// Destination container for placing or transferring an entry in `route_journal`.
pub(super) enum Destination {
    FileRoot,
    FileGroup(String),
    PatchConfig(usize),
    EmbeddedGroup {
        index: usize,
        key: EmbeddedKey,
        group_id: String,
    },
}

impl Destination {
    pub(super) fn is_embedded(&self) -> bool {
        !matches!(self, Destination::FileRoot | Destination::FileGroup(_))
    }

    pub(super) fn entry_owner(&self) -> EntryOwner {
        match self {
            Destination::FileRoot | Destination::FileGroup(_) => EntryOwner::File,
            Destination::PatchConfig(index) => EntryOwner::Embedded {
                index: *index,
                key: EmbeddedKey::Config,
            },
            Destination::EmbeddedGroup { index, key, .. } => EntryOwner::Embedded {
                index: *index,
                key: *key,
            },
        }
    }
}

pub(super) struct RouteState {
    pub(super) tree: Vec<ConfigValue>,
    pub(super) index: PatchIndex,
    pub(super) data_index: TreeIndex,
    pub(super) tree_index: TreeIndex,
    pub(super) embedded_indexes: HashMap<(usize, EmbeddedKey), TreeIndex>,
    pub(super) patch_target_ids: HashSet<String>,
    pub(super) patch_referenced_ids: HashSet<String>,
    pub(super) dirty: bool,
}

impl RouteState {
    pub(super) fn build(
        data: &[ConfigValue],
        patches: &[PatchOptions],
        override_indexes: &[OverrideIndex],
    ) -> Self {
        let (patched_state, tree_index) = apply_patches_with_index(data, patches);
        let data_index = TreeIndex::build(data);
        let mut embedded_indexes = HashMap::new();
        let mut patch_target_ids = HashSet::new();
        let mut patch_referenced_ids = HashSet::new();

        for (p_idx, patch) in patches.iter().enumerate() {
            if let Some(ref id) = patch.id {
                patch_target_ids.insert(id.clone());
                patch_referenced_ids.insert(id.clone());
            }
            if let Some(ref list) = patch.insert {
                let idx = TreeIndex::build(list);
                for id in idx.ids() {
                    patch_referenced_ids.insert(id.clone());
                }
                embedded_indexes.insert((p_idx, EmbeddedKey::Insert), idx);
            }
            if let Some(list) =
                embedded_list_indexed(patches, override_indexes, p_idx, EmbeddedKey::Config)
            {
                let idx = TreeIndex::build(list);
                for id in idx.ids() {
                    patch_referenced_ids.insert(id.clone());
                }
                embedded_indexes.insert((p_idx, EmbeddedKey::Config), idx);
            }
        }

        Self {
            tree: patched_state.data,
            index: patched_state.index,
            data_index,
            tree_index,
            embedded_indexes,
            patch_target_ids,
            patch_referenced_ids,
            dirty: false,
        }
    }

    pub(super) fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub(super) fn ensure_fresh(
        &mut self,
        data: &[ConfigValue],
        patches: &[PatchOptions],
        override_indexes: &[OverrideIndex],
    ) {
        if self.dirty {
            *self = Self::build(data, patches, override_indexes);
        }
    }

    pub(super) fn subtree_collides_other_containers(
        &self,
        options: &ConfigValue,
        exclude_embedded: Option<(usize, EmbeddedKey)>,
        check_data: bool,
    ) -> bool {
        if let Some(id) = options.spec_id() {
            if check_data && self.data_index.contains(id) {
                return true;
            }
            for (&emb_key, idx) in &self.embedded_indexes {
                if Some(emb_key) != exclude_embedded && idx.contains(id) {
                    return true;
                }
            }
        }
        if let Some(children) = options.group_members() {
            return children.iter().any(|child| {
                self.subtree_collides_other_containers(child, exclude_embedded, check_data)
            });
        }
        false
    }

    pub(super) fn subtree_collides_tree(&self, options: &ConfigValue) -> bool {
        if let Some(id) = options.spec_id()
            && self.tree_index.contains(id)
        {
            return true;
        }
        if let Some(children) = options.group_members() {
            return children
                .iter()
                .any(|child| self.subtree_collides_tree(child));
        }
        false
    }
}

pub(super) fn mount_subtree_owners(
    options: &ConfigValue,
    owner: EntryOwner,
    owners: &mut BTreeMap<String, EntryOwner>,
    keys: &mut BTreeMap<String, BTreeMap<String, usize>>,
) {
    if let Some(id) = options.spec_id() {
        owners.insert(id.to_string(), owner);
        keys.remove(id);
    }
    if let Some(children) = options.group_members() {
        for child in children {
            mount_subtree_owners(child, owner, owners, keys);
        }
    }
}

pub(super) fn unmount_subtree_owners(
    options: &ConfigValue,
    owners: &mut BTreeMap<String, EntryOwner>,
    keys: &mut BTreeMap<String, BTreeMap<String, usize>>,
) {
    if let Some(id) = options.spec_id() {
        owners.remove(id);
        keys.remove(id);
    }
    if let Some(children) = options.group_members() {
        for child in children {
            unmount_subtree_owners(child, owners, keys);
        }
    }
}

pub(super) fn insert_subtree_ids(options: &ConfigValue, ids: &mut HashSet<String>) {
    if let Some(id) = options.spec_id() {
        ids.insert(id.to_string());
    }
    if let Some(children) = options.group_members() {
        for child in children {
            insert_subtree_ids(child, ids);
        }
    }
}

pub(super) fn remove_subtree_ids(
    options: &ConfigValue,
    ids: &mut HashSet<String>,
    keep: &HashSet<String>,
) {
    if let Some(id) = options.spec_id()
        && !keep.contains(id)
    {
        ids.remove(id);
    }
    if let Some(children) = options.group_members() {
        for child in children {
            remove_subtree_ids(child, ids, keep);
        }
    }
}

pub(super) fn subtree_touches(options: &ConfigValue, ids: &HashSet<String>) -> bool {
    if let Some(id) = options.spec_id()
        && ids.contains(id)
    {
        return true;
    }
    if let Some(children) = options.group_members() {
        return list_touches(children, ids);
    }
    false
}

pub(super) fn list_touches(list: &[ConfigValue], ids: &HashSet<String>) -> bool {
    list.iter().any(|item| subtree_touches(item, ids))
}

pub(super) fn resolve_destination(
    parent: Option<&str>,
    state: &RouteState,
    data: &[ConfigValue],
    patches: &[PatchOptions],
    override_indexes: &[OverrideIndex],
) -> Option<Destination> {
    let Some(parent_id) = parent else {
        return Some(Destination::FileRoot);
    };
    state
        .tree_index
        .get_entry(&state.tree, parent_id)
        .and_then(|e| e.group_members())?;
    match state.index.key(parent_id, "config") {
        EntryOwner::Patch { index: patch_idx } => {
            if embedded_list_indexed(patches, override_indexes, patch_idx, EmbeddedKey::Config)
                .is_some()
            {
                Some(Destination::PatchConfig(patch_idx))
            } else {
                None
            }
        }
        EntryOwner::Embedded {
            index: patch_idx,
            key,
        } => {
            let list = embedded_list_indexed(patches, override_indexes, patch_idx, key)?;
            let emb_idx = state.embedded_indexes.get(&(patch_idx, key))?;
            if emb_idx
                .get_entry(list, parent_id)
                .and_then(|e| e.group_members())
                .is_some()
            {
                Some(Destination::EmbeddedGroup {
                    index: patch_idx,
                    key,
                    group_id: parent_id.to_string(),
                })
            } else {
                None
            }
        }
        EntryOwner::File => {
            if state
                .data_index
                .get_entry(data, parent_id)
                .and_then(|e| e.group_members())
                .is_some()
            {
                Some(Destination::FileGroup(parent_id.to_string()))
            } else {
                None
            }
        }
    }
}

pub(super) fn insert_at_destination(
    dest: &Destination,
    options: ConfigValue,
    position: Option<usize>,
    data: &mut Vec<ConfigValue>,
    patches: &mut [PatchOptions],
    override_indexes: &[OverrideIndex],
    state: &mut RouteState,
) -> Option<usize> {
    match dest {
        Destination::FileRoot => state.data_index.place(data, options, None, position).ok(),
        Destination::FileGroup(group_id) => state
            .data_index
            .place(data, options, Some(group_id.as_str()), position)
            .ok(),
        Destination::PatchConfig(patch_idx) => {
            let list = embedded_list_mut_indexed(
                patches,
                override_indexes,
                *patch_idx,
                EmbeddedKey::Config,
            )?;
            if let Some(emb_idx) = state
                .embedded_indexes
                .get_mut(&(*patch_idx, EmbeddedKey::Config))
            {
                emb_idx.place(list, options, None, position).ok()
            } else {
                let pos = position.map_or(list.len(), |p| p.min(list.len()));
                list.insert(pos, options);
                Some(pos)
            }
        }
        Destination::EmbeddedGroup {
            index: patch_idx,
            key,
            group_id,
        } => {
            let list = embedded_list_mut_indexed(patches, override_indexes, *patch_idx, *key)?;
            let emb_idx = state.embedded_indexes.get_mut(&(*patch_idx, *key))?;
            emb_idx
                .place(list, options, Some(group_id.as_str()), position)
                .ok()
        }
    }
}

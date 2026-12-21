use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::journal::{ChangeValue, Journal, JournalRecord, ParentTarget, TreeIndex, apply_changes};
use crate::value::{ConfigValue, DiagnosticWarning, GROUP_NAME};

/// A declarative patch entry matching `PatchOptions` in `packages/include/src/patch.ts`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PatchOptions {
    pub id: Option<String>,
    pub insert: Option<Vec<ConfigValue>>,
    pub name: Option<String>,
    /// All other keys overriding keys of the target entry.
    pub overrides: Vec<(String, ConfigValue)>,
}

/// O(1) key-to-slot index over `PatchOptions::overrides` that preserves override key order.
#[derive(Debug, Clone, Default)]
pub struct OverrideIndex {
    slots: HashMap<String, usize>,
}

impl OverrideIndex {
    pub fn from_patch(patch: &PatchOptions) -> Self {
        let mut slots = HashMap::with_capacity(patch.overrides.len());
        for (pos, (key, _)) in patch.overrides.iter().enumerate() {
            slots.insert(key.clone(), pos);
        }
        Self { slots }
    }

    #[inline]
    pub fn contains_key(&self, key: &str) -> bool {
        self.slots.contains_key(key)
    }

    #[inline]
    pub fn get<'a>(&self, patch: &'a PatchOptions, key: &str) -> Option<&'a ConfigValue> {
        let &pos = self.slots.get(key)?;
        patch.overrides.get(pos).map(|(_, v)| v)
    }

    #[inline]
    pub fn get_mut<'a>(
        &self,
        patch: &'a mut PatchOptions,
        key: &str,
    ) -> Option<&'a mut ConfigValue> {
        let &pos = self.slots.get(key)?;
        patch.overrides.get_mut(pos).map(|(_, v)| v)
    }

    #[inline]
    pub fn set(&mut self, patch: &mut PatchOptions, key: impl Into<String>, value: ConfigValue) {
        let key = key.into();
        if let Some(&pos) = self.slots.get(&key) {
            patch.overrides[pos].1 = value;
        } else {
            let pos = patch.overrides.len();
            self.slots.insert(key.clone(), pos);
            patch.overrides.push((key, value));
        }
    }

    pub fn remove(&mut self, patch: &mut PatchOptions, key: &str) -> Option<ConfigValue> {
        let pos = self.slots.remove(key)?;
        let removed = patch.overrides.remove(pos).1;
        for (idx, (k, _)) in patch.overrides.iter().enumerate().skip(pos) {
            if let Some(slot) = self.slots.get_mut(k) {
                *slot = idx;
            }
        }
        Some(removed)
    }
}

impl PatchOptions {
    /// Build an O(1) lookup and mutation index over `self.overrides`.
    pub fn override_index(&self) -> OverrideIndex {
        OverrideIndex::from_patch(self)
    }

    pub fn get_override(&self, key: &str) -> Option<&ConfigValue> {
        self.overrides
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn get_override_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
        self.overrides
            .iter_mut()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn set_override(&mut self, key: impl Into<String>, value: ConfigValue) {
        let key = key.into();
        if let Some((_, existing)) = self.overrides.iter_mut().find(|(k, _)| k == &key) {
            *existing = value;
        } else {
            self.overrides.push((key, value));
        }
    }

    pub fn remove_override(&mut self, key: &str) -> Option<ConfigValue> {
        let pos = self.overrides.iter().position(|(k, _)| k == key)?;
        Some(self.overrides.remove(pos).1)
    }
}

/// Which field of a patch embeds entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EmbeddedKey {
    Insert,
    Config,
}

/// Who supplies an entry, or one key of it, in the patched tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EntryOwner {
    File,
    Patch { index: usize },
    Embedded { index: usize, key: EmbeddedKey },
}

/// Where every entry and key of a patched tree comes from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchIndex {
    pub owners: HashMap<String, EntryOwner>,
    pub keys: HashMap<String, HashMap<String, usize>>,
}

impl PatchIndex {
    /// Owner of the entry as a whole.
    #[inline]
    pub fn entry(&self, id: Option<&str>) -> EntryOwner {
        let Some(id) = id else {
            return EntryOwner::File;
        };
        self.owners.get(id).copied().unwrap_or(EntryOwner::File)
    }

    /// Owner of one key of an entry.
    #[inline]
    pub fn key(&self, id: &str, key: &str) -> EntryOwner {
        if let Some(&index) = self.keys.get(id).and_then(|m| m.get(key)) {
            EntryOwner::Patch { index }
        } else {
            self.entry(Some(id))
        }
    }

    /// Whether the entry (when `key` is `None`) or specific key is owned by the file.
    #[inline]
    pub fn file_owned(&self, id: &str, key: Option<&str>) -> bool {
        let owner = match key {
            None => self.entry(Some(id)),
            Some(k) => self.key(id, k),
        };
        matches!(owner, EntryOwner::File)
    }
}

/// Result of `apply_patches`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchResult {
    pub data: Vec<ConfigValue>,
    pub index: PatchIndex,
    pub warnings: Vec<DiagnosticWarning>,
}

/// Result of `route_journal`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteResult {
    pub data: Vec<ConfigValue>,
    pub patches: Vec<PatchOptions>,
    pub patched: bool,
    pub warnings: Vec<DiagnosticWarning>,
}

/// Returns the embedded entry slice in `patches[index][key]`.
pub fn embedded_list(
    patches: &[PatchOptions],
    index: usize,
    key: EmbeddedKey,
) -> Option<&[ConfigValue]> {
    let patch = patches.get(index)?;
    match key {
        EmbeddedKey::Insert => patch.insert.as_deref(),
        EmbeddedKey::Config => match patch.get_override("config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array(),
            _ => None,
        },
    }
}

/// Returns a mutable reference to the embedded entry vec in `patches[index][key]`.
pub fn embedded_list_mut(
    patches: &mut [PatchOptions],
    index: usize,
    key: EmbeddedKey,
) -> Option<&mut Vec<ConfigValue>> {
    let patch = patches.get_mut(index)?;
    match key {
        EmbeddedKey::Insert => patch.insert.as_mut(),
        EmbeddedKey::Config => match patch.get_override_mut("config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array_mut(),
            _ => None,
        },
    }
}

#[inline]
fn embedded_list_indexed<'a>(
    patches: &'a [PatchOptions],
    override_indexes: &[OverrideIndex],
    index: usize,
    key: EmbeddedKey,
) -> Option<&'a [ConfigValue]> {
    let patch = patches.get(index)?;
    match key {
        EmbeddedKey::Insert => patch.insert.as_deref(),
        EmbeddedKey::Config => match override_indexes.get(index)?.get(patch, "config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array(),
            _ => None,
        },
    }
}

#[inline]
fn embedded_list_mut_indexed<'a>(
    patches: &'a mut [PatchOptions],
    override_indexes: &[OverrideIndex],
    index: usize,
    key: EmbeddedKey,
) -> Option<&'a mut Vec<ConfigValue>> {
    let patch = patches.get_mut(index)?;
    match key {
        EmbeddedKey::Insert => patch.insert.as_mut(),
        EmbeddedKey::Config => match override_indexes.get(index)?.get_mut(patch, "config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array_mut(),
            _ => None,
        },
    }
}

fn mount_list_owners_only(
    list: &[ConfigValue],
    owner: EntryOwner,
    owners: &mut HashMap<String, EntryOwner>,
    keys: &mut HashMap<String, HashMap<String, usize>>,
) {
    for options in list {
        if let Some(id) = options.spec_id() {
            owners.insert(id.to_string(), owner);
            keys.remove(id);
        }
        if let Some(children) = options.group_members() {
            mount_list_owners_only(children, owner, owners, keys);
        }
    }
}

fn mount_list(
    list: &[ConfigValue],
    parent: Option<&str>,
    start_pos: usize,
    owner: EntryOwner,
    owners: &mut HashMap<String, EntryOwner>,
    keys: &mut HashMap<String, HashMap<String, usize>>,
    tree_index: &mut TreeIndex,
) {
    for (offset, options) in list.iter().enumerate() {
        let pos = start_pos + offset;
        let id = options.spec_id();
        if let Some(id_str) = id {
            owners.insert(id_str.to_string(), owner);
            keys.remove(id_str);
            tree_index.set_node(id_str, parent, pos);
        }
        if let Some(children) = options.group_members() {
            if id.is_some() {
                mount_list(children, id, 0, owner, owners, keys, tree_index);
            } else {
                tree_index.mark_unindexed_group();
                mount_list_owners_only(children, owner, owners, keys);
            }
        }
    }
}

fn unmount_list(
    list: &[ConfigValue],
    parent: Option<&str>,
    owners: &mut HashMap<String, EntryOwner>,
    keys: &mut HashMap<String, HashMap<String, usize>>,
    tree_index: &mut TreeIndex,
) {
    for options in list {
        let id = options.spec_id();
        if let Some(id_str) = id {
            owners.remove(id_str);
            keys.remove(id_str);
            tree_index.remove_node(id_str, parent);
        }
        if let Some(children) = options.group_members() {
            unmount_list(children, id, owners, keys, tree_index);
        }
    }
}

fn apply_patches_with_index(
    data: &[ConfigValue],
    patches: &[PatchOptions],
) -> (PatchResult, TreeIndex) {
    let mut data = data.to_vec();
    let mut owners = HashMap::with_capacity(data.len());
    let mut keys: HashMap<String, HashMap<String, usize>> = HashMap::with_capacity(patches.len());
    let mut warnings = Vec::new();
    let mut tree_index = TreeIndex::new();

    mount_list(
        &data,
        None,
        0,
        EntryOwner::File,
        &mut owners,
        &mut keys,
        &mut tree_index,
    );

    for (index, patch) in patches.iter().enumerate() {
        if let Some(ref insert_items) = patch.insert {
            if let Some(ref id) = patch.id {
                let Some(target) = tree_index.get_entry_mut(&mut data, id) else {
                    warnings.push(DiagnosticWarning::new(
                        "patch insert: entry %C not found",
                        vec![id.clone()],
                    ));
                    continue;
                };
                if let Some(ref expected_name) = patch.name {
                    let actual_name = target.spec_name().unwrap_or("");
                    if actual_name != expected_name.as_str() {
                        warnings.push(DiagnosticWarning::new(
                            "patch: name mismatch for %C (expected %C, got %C), skipping",
                            vec![id.clone(), expected_name.clone(), actual_name.to_string()],
                        ));
                        continue;
                    }
                }
                let Some(list) = target.group_members_mut() else {
                    warnings.push(DiagnosticWarning::new(
                        "patch insert: entry %C is not a group",
                        vec![id.clone()],
                    ));
                    continue;
                };
                let start_pos = list.len();
                mount_list(
                    insert_items,
                    Some(id.as_str()),
                    start_pos,
                    EntryOwner::Embedded {
                        index,
                        key: EmbeddedKey::Insert,
                    },
                    &mut owners,
                    &mut keys,
                    &mut tree_index,
                );
                list.extend_from_slice(insert_items);
            } else {
                let start_pos = data.len();
                mount_list(
                    insert_items,
                    None,
                    start_pos,
                    EntryOwner::Embedded {
                        index,
                        key: EmbeddedKey::Insert,
                    },
                    &mut owners,
                    &mut keys,
                    &mut tree_index,
                );
                data.extend_from_slice(insert_items);
            }
            continue;
        }

        let Some(ref id) = patch.id else {
            warnings.push(DiagnosticWarning::new(
                "patch: id is required for non-insert patches",
                vec![],
            ));
            continue;
        };

        let Some(target) = tree_index.get_entry_mut(&mut data, id) else {
            warnings.push(DiagnosticWarning::new(
                "patch: entry %C not found",
                vec![id.clone()],
            ));
            continue;
        };

        if let Some(ref expected_name) = patch.name {
            let actual_name = target.spec_name().unwrap_or("");
            if actual_name != expected_name.as_str() {
                warnings.push(DiagnosticWarning::new(
                    "patch: name mismatch for %C (expected %C, got %C), skipping",
                    vec![id.clone(), expected_name.clone(), actual_name.to_string()],
                ));
                continue;
            }
        }

        let overrides_config = patch.overrides.iter().any(|(k, _)| k == "config");
        if overrides_config && let Some(replaced) = target.group_members() {
            unmount_list(
                replaced,
                Some(id.as_str()),
                &mut owners,
                &mut keys,
                &mut tree_index,
            );
        }

        let overridden = keys.entry(id.clone()).or_default();
        for (key, value) in &patch.overrides {
            target.set_field(key.clone(), value.clone());
            overridden.insert(key.clone(), index);
        }

        if overrides_config && let Some(supplied) = target.group_members() {
            mount_list(
                supplied,
                Some(id.as_str()),
                0,
                EntryOwner::Embedded {
                    index,
                    key: EmbeddedKey::Config,
                },
                &mut owners,
                &mut keys,
                &mut tree_index,
            );
        }
    }

    (
        PatchResult {
            data,
            index: PatchIndex { owners, keys },
            warnings,
        },
        tree_index,
    )
}

/// Overlay `patches` onto a fresh clone of `data`, building the `PatchIndex`
/// in the same pass. Matches `applyPatches` in `packages/include/src/patch.ts`.
pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
    apply_patches_with_index(data, patches).0
}

/// Destination container for placing or transferring an entry in `route_journal`.
enum Destination {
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
    #[inline]
    fn is_embedded(&self) -> bool {
        !matches!(self, Destination::FileRoot | Destination::FileGroup(_))
    }

    #[inline]
    fn entry_owner(&self) -> EntryOwner {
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

#[inline]
fn is_structural_patch(
    patches: &[PatchOptions],
    override_indexes: &[OverrideIndex],
    p_idx: usize,
) -> bool {
    patches.get(p_idx).is_some_and(|p| p.insert.is_some())
        || override_indexes
            .get(p_idx)
            .is_some_and(|ov| ov.contains_key("config") || ov.contains_key("name"))
}

enum DirtyState {
    Clean,
    /// Structural mutations occurred on a known set of IDs and parent containers.
    /// Rebuilding is deferred until a subsequent journal entry touches one of them.
    Scoped {
        affected_ids: HashSet<String>,
        affected_parents: HashSet<Option<String>>,
    },
    /// Unscoped structural change; rebuild before the next journal entry.
    Full,
}

struct RouteState {
    tree: Vec<ConfigValue>,
    index: PatchIndex,
    data_index: TreeIndex,
    tree_index: TreeIndex,
    embedded_indexes: HashMap<(usize, EmbeddedKey), TreeIndex>,
    patches_by_target: HashMap<String, Vec<usize>>,
    patch_target_ids: HashSet<String>,
    patch_referenced_ids: HashSet<String>,
    dirty: DirtyState,
}

impl RouteState {
    fn build(
        data: &[ConfigValue],
        patches: &[PatchOptions],
        override_indexes: &[OverrideIndex],
    ) -> Self {
        let (patched_state, tree_index) = apply_patches_with_index(data, patches);
        let data_index = TreeIndex::build(data);
        let mut embedded_indexes = HashMap::with_capacity(patches.len());
        let mut patches_by_target: HashMap<String, Vec<usize>> =
            HashMap::with_capacity(patches.len());
        let mut patch_target_ids = HashSet::with_capacity(patches.len());
        let mut patch_referenced_ids = HashSet::with_capacity(patches.len());

        for (p_idx, patch) in patches.iter().enumerate() {
            if let Some(ref id) = patch.id {
                patch_target_ids.insert(id.clone());
                patch_referenced_ids.insert(id.clone());
                patches_by_target.entry(id.clone()).or_default().push(p_idx);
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
            patches_by_target,
            patch_target_ids,
            patch_referenced_ids,
            dirty: DirtyState::Clean,
        }
    }

    #[inline]
    fn mark_full_dirty(&mut self) {
        self.dirty = DirtyState::Full;
    }

    fn collect_ancestors(&self, id: &str, out: &mut HashSet<String>) {
        let mut current = id;
        let max_depth = self.tree_index.ids().count();
        let mut steps = 0usize;
        while let Some(Some(parent_id)) = self.tree_index.parent_of(current) {
            steps += 1;
            if steps > max_depth {
                break;
            }
            out.insert(parent_id.to_string());
            current = parent_id;
        }
    }

    fn mark_scoped_dirty(
        &mut self,
        ids: HashSet<String>,
        parents: impl IntoIterator<Item = Option<String>>,
        patches: &[PatchOptions],
        override_indexes: &[OverrideIndex],
    ) {
        if matches!(self.dirty, DirtyState::Full) {
            return;
        }
        let mut expanded = ids;
        let mut queue: Vec<String> = expanded.iter().cloned().collect();
        while let Some(cur) = queue.pop() {
            if let Some(indices) = self.patches_by_target.get(&cur) {
                for &p_idx in indices {
                    if let Some(list) = patches[p_idx].insert.as_deref() {
                        let mut emb_ids = HashSet::new();
                        insert_list_ids(list, &mut emb_ids);
                        for eid in emb_ids {
                            if expanded.insert(eid.clone()) {
                                queue.push(eid);
                            }
                        }
                    }
                    if let Some(list) =
                        embedded_list_indexed(patches, override_indexes, p_idx, EmbeddedKey::Config)
                    {
                        let mut emb_ids = HashSet::new();
                        insert_list_ids(list, &mut emb_ids);
                        for eid in emb_ids {
                            if expanded.insert(eid.clone()) {
                                queue.push(eid);
                            }
                        }
                    }
                }
            }
        }
        let seed: Vec<String> = expanded.iter().cloned().collect();
        for id in &seed {
            self.collect_ancestors(id, &mut expanded);
        }
        match &mut self.dirty {
            DirtyState::Clean => {
                self.dirty = DirtyState::Scoped {
                    affected_ids: expanded,
                    affected_parents: parents.into_iter().collect(),
                };
            }
            DirtyState::Scoped {
                affected_ids,
                affected_parents,
            } => {
                affected_ids.extend(expanded);
                affected_parents.extend(parents);
            }
            DirtyState::Full => {}
        }
    }

    fn compact_outputs(
        &mut self,
        data: &mut Vec<ConfigValue>,
        patches: &mut [PatchOptions],
        override_indexes: &[OverrideIndex],
    ) {
        self.data_index.compact(data);
        for (&(p_idx, key), emb_idx) in &mut self.embedded_indexes {
            if emb_idx.has_tombstones()
                && let Some(list) = embedded_list_mut_indexed(patches, override_indexes, p_idx, key)
            {
                emb_idx.compact(list);
            }
        }
    }

    fn compact_all(
        &mut self,
        data: &mut Vec<ConfigValue>,
        patches: &mut [PatchOptions],
        override_indexes: &[OverrideIndex],
    ) {
        self.compact_outputs(data, patches, override_indexes);
        self.tree_index.compact(&mut self.tree);
    }

    fn needs_rebuild_for(&self, id: &str, record: &JournalRecord) -> bool {
        match &self.dirty {
            DirtyState::Clean => false,
            DirtyState::Full => true,
            DirtyState::Scoped {
                affected_ids,
                affected_parents,
            } => {
                if affected_ids.contains(id) {
                    return true;
                }
                if let JournalRecord::Upsert {
                    parent,
                    position,
                    changes,
                    ..
                } = record
                {
                    match parent {
                        ParentTarget::Group(g) => {
                            if affected_ids.contains(g.as_str())
                                || affected_parents.contains(&Some(g.clone()))
                            {
                                return true;
                            }
                        }
                        ParentTarget::Root => {
                            if affected_parents.contains(&None) {
                                return true;
                            }
                        }
                        ParentTarget::Unchanged => {
                            if position.is_some()
                                && let Some(cur_parent) = self.tree_index.parent_of(id)
                                && affected_parents.contains(&cur_parent.map(str::to_string))
                            {
                                return true;
                            }
                        }
                    }
                    for (k, v) in changes {
                        if k == "config"
                            && let ChangeValue::Set(val) = v
                            && config_value_touches(val, affected_ids)
                        {
                            return true;
                        }
                    }
                }
                false
            }
        }
    }

    #[inline]
    fn ensure_fresh_for_entry(
        &mut self,
        id: &str,
        record: &JournalRecord,
        data: &mut Vec<ConfigValue>,
        patches: &mut [PatchOptions],
        override_indexes: &[OverrideIndex],
    ) {
        if self.needs_rebuild_for(id, record) {
            self.compact_outputs(data, patches, override_indexes);
            *self = Self::build(data, patches, override_indexes);
        }
    }

    #[inline]
    fn ensure_fresh_all(
        &mut self,
        data: &mut Vec<ConfigValue>,
        patches: &mut [PatchOptions],
        override_indexes: &[OverrideIndex],
    ) {
        if !matches!(self.dirty, DirtyState::Clean) {
            self.compact_outputs(data, patches, override_indexes);
            *self = Self::build(data, patches, override_indexes);
        }
    }

    #[inline]
    fn has_structural_patch_for(
        &self,
        id: &str,
        patches: &[PatchOptions],
        override_indexes: &[OverrideIndex],
    ) -> bool {
        self.patches_by_target.get(id).is_some_and(|indices| {
            indices
                .iter()
                .any(|&p_idx| is_structural_patch(patches, override_indexes, p_idx))
        })
    }

    fn subtree_has_structural_patch(
        &self,
        options: &ConfigValue,
        patches: &[PatchOptions],
        override_indexes: &[OverrideIndex],
    ) -> bool {
        if let Some(id) = options.spec_id()
            && self.has_structural_patch_for(id, patches, override_indexes)
        {
            return true;
        }
        if let Some(children) = options.group_members() {
            return children
                .iter()
                .any(|child| self.subtree_has_structural_patch(child, patches, override_indexes));
        }
        false
    }

    fn apply_non_structural_patches_to(
        &mut self,
        id: &str,
        tree_entry: &mut ConfigValue,
        patches: &[PatchOptions],
    ) {
        self.index.keys.remove(id);
        let Some(indices) = self.patches_by_target.get(id) else {
            return;
        };
        let mut overridden: Option<HashMap<String, usize>> = None;
        for &p_idx in indices {
            let Some(patch) = patches.get(p_idx) else {
                continue;
            };
            if patch.insert.is_some() {
                continue;
            }
            if let Some(ref expected_name) = patch.name {
                let actual_name = tree_entry.spec_name().unwrap_or("");
                if actual_name != expected_name.as_str() {
                    continue;
                }
            }
            let map =
                overridden.get_or_insert_with(|| HashMap::with_capacity(patch.overrides.len()));
            for (key, value) in &patch.overrides {
                tree_entry.set_field(key.clone(), value.clone());
                map.insert(key.clone(), p_idx);
            }
        }
        if let Some(map) = overridden {
            self.index.keys.insert(id.to_string(), map);
        }
    }

    fn subtree_collides_other_containers(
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

    fn subtree_collides_tree(&self, options: &ConfigValue) -> bool {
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

fn mount_subtree_owners(
    options: &ConfigValue,
    owner: EntryOwner,
    owners: &mut HashMap<String, EntryOwner>,
    keys: &mut HashMap<String, HashMap<String, usize>>,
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

fn unmount_subtree_owners(
    options: &ConfigValue,
    owners: &mut HashMap<String, EntryOwner>,
    keys: &mut HashMap<String, HashMap<String, usize>>,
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

fn insert_subtree_ids(options: &ConfigValue, ids: &mut HashSet<String>) {
    if let Some(id) = options.spec_id() {
        ids.insert(id.to_string());
    }
    if let Some(children) = options.group_members() {
        for child in children {
            insert_subtree_ids(child, ids);
        }
    }
}

fn insert_list_ids(list: &[ConfigValue], ids: &mut HashSet<String>) {
    for item in list {
        insert_subtree_ids(item, ids);
    }
}

fn remove_subtree_ids(options: &ConfigValue, ids: &mut HashSet<String>, keep: &HashSet<String>) {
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

fn subtree_touches(options: &ConfigValue, ids: &HashSet<String>) -> bool {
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

fn descendants_touch(options: &ConfigValue, ids: &HashSet<String>) -> bool {
    options
        .group_members()
        .is_some_and(|children| list_touches(children, ids))
}

fn list_touches(list: &[ConfigValue], ids: &HashSet<String>) -> bool {
    list.iter().any(|item| subtree_touches(item, ids))
}

fn config_value_touches(val: &ConfigValue, ids: &HashSet<String>) -> bool {
    match val {
        ConfigValue::RawValue(inner) => config_value_touches(inner, ids),
        ConfigValue::Array(items) => list_touches(items, ids),
        _ => subtree_touches(val, ids),
    }
}

fn resolve_destination(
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

fn insert_at_destination(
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

/// Route a journal to its owners: file-owned changes are applied to `data`,
/// patch-owned ones to `patches`. Matches `routeJournal` in `packages/include/src/patch.ts`.
pub fn route_journal(
    journal: &Journal,
    data: &[ConfigValue],
    patches: &[PatchOptions],
) -> RouteResult {
    let mut data = data.to_vec();
    let mut patches = patches.to_vec();
    let mut override_indexes: Vec<OverrideIndex> =
        patches.iter().map(OverrideIndex::from_patch).collect();
    let mut state = RouteState::build(&data, &patches, &override_indexes);
    let mut warnings = Vec::new();
    let mut patched = false;

    for (id, record) in journal.entries() {
        state.ensure_fresh_for_entry(id, record, &mut data, &mut patches, &override_indexes);

        let owner = state.index.entry(Some(id));
        let embedded = matches!(owner, EntryOwner::Embedded { .. });
        let base_parent = match owner {
            EntryOwner::Embedded { index: p_idx, .. } => {
                patches.get(p_idx).and_then(|p| p.id.clone())
            }
            _ => None,
        };

        match record {
            JournalRecord::Remove => {
                match owner {
                    EntryOwner::Embedded { index: p_idx, key } => {
                        let parent_for_dirty =
                            state.tree_index.parent_of(id).flatten().map(str::to_string);
                        let detached =
                            embedded_list_mut_indexed(&mut patches, &override_indexes, p_idx, key)
                                .and_then(|list| {
                                    state
                                        .embedded_indexes
                                        .get_mut(&(p_idx, key))
                                        .and_then(|emb_idx| emb_idx.detach_deferred(list, id))
                                })
                                .map(|(entry, _, _)| entry);
                        patched = true;
                        if let Some(removed) = detached {
                            if !state.subtree_has_structural_patch(
                                &removed,
                                &patches,
                                &override_indexes,
                            ) && !state.subtree_collides_other_containers(
                                &removed,
                                Some((p_idx, key)),
                                true,
                            ) {
                                state.tree_index.detach_deferred(&mut state.tree, id);
                                unmount_subtree_owners(
                                    &removed,
                                    &mut state.index.owners,
                                    &mut state.index.keys,
                                );
                                remove_subtree_ids(
                                    &removed,
                                    &mut state.patch_referenced_ids,
                                    &state.patch_target_ids,
                                );
                            } else {
                                let mut affected = HashSet::new();
                                affected.insert(id.clone());
                                insert_subtree_ids(&removed, &mut affected);
                                if let Some(tree_entry) =
                                    state.tree_index.get_entry(&state.tree, id)
                                {
                                    insert_subtree_ids(tree_entry, &mut affected);
                                }
                                state.mark_scoped_dirty(
                                    affected,
                                    [parent_for_dirty],
                                    &patches,
                                    &override_indexes,
                                );
                            }
                        } else {
                            state.mark_full_dirty();
                        }
                    }
                    _ => {
                        let parent_for_dirty =
                            state.tree_index.parent_of(id).flatten().map(str::to_string);
                        let removed = state
                            .data_index
                            .detach_deferred(&mut data, id)
                            .map(|(e, _, _)| e);
                        if let Some(ref removed) = removed {
                            if !state.subtree_has_structural_patch(
                                removed,
                                &patches,
                                &override_indexes,
                            ) && !state.subtree_collides_other_containers(removed, None, false)
                            {
                                state.tree_index.detach_deferred(&mut state.tree, id);
                                unmount_subtree_owners(
                                    removed,
                                    &mut state.index.owners,
                                    &mut state.index.keys,
                                );
                            } else {
                                let mut affected = HashSet::new();
                                affected.insert(id.clone());
                                insert_subtree_ids(removed, &mut affected);
                                if let Some(tree_entry) =
                                    state.tree_index.get_entry(&state.tree, id)
                                {
                                    insert_subtree_ids(tree_entry, &mut affected);
                                }
                                state.mark_scoped_dirty(
                                    affected,
                                    [parent_for_dirty],
                                    &patches,
                                    &override_indexes,
                                );
                            }
                        } else {
                            state.tree_index.detach_deferred(&mut state.tree, id);
                        }
                    }
                }
                continue;
            }
            JournalRecord::Upsert {
                parent,
                position,
                changes,
                ..
            } => {
                let exists_in_container = match owner {
                    EntryOwner::Embedded { index: p_idx, key } => state
                        .embedded_indexes
                        .get(&(p_idx, key))
                        .is_some_and(|idx| idx.contains(id)),
                    _ => state.data_index.contains(id),
                };

                if !exists_in_container {
                    let mut options = ConfigValue::object(vec![(
                        "id".to_string(),
                        ConfigValue::String(id.clone()),
                    )]);
                    apply_changes(&mut options, changes, |_| true);
                    let target_parent = match parent {
                        ParentTarget::Unchanged | ParentTarget::Root => None,
                        ParentTarget::Group(g) => Some(g.as_str()),
                    };
                    if let Some(dest) = resolve_destination(
                        target_parent,
                        &state,
                        &data,
                        &patches,
                        &override_indexes,
                    ) {
                        let has_structural =
                            state.has_structural_patch_for(id, &patches, &override_indexes)
                                || descendants_touch(&options, &state.patch_target_ids);
                        let collides = state.subtree_collides_tree(&options);
                        let needs_rebuild = has_structural || collides;
                        if needs_rebuild {
                            let mut affected = HashSet::new();
                            if !collides {
                                affected.insert(id.clone());
                                insert_subtree_ids(&options, &mut affected);
                                if let Some(tp) = target_parent {
                                    affected.insert(tp.to_string());
                                }
                                if let Some(indices) = state.patches_by_target.get(id.as_str()) {
                                    for &p_idx in indices {
                                        if let Some(list) = patches[p_idx].insert.as_deref() {
                                            insert_list_ids(list, &mut affected);
                                        }
                                        if let Some(list) = embedded_list_indexed(
                                            &patches,
                                            &override_indexes,
                                            p_idx,
                                            EmbeddedKey::Config,
                                        ) {
                                            insert_list_ids(list, &mut affected);
                                        }
                                    }
                                }
                            }
                            if insert_at_destination(
                                &dest,
                                options,
                                *position,
                                &mut data,
                                &mut patches,
                                &override_indexes,
                                &mut state,
                            )
                            .is_some()
                                && dest.is_embedded()
                            {
                                patched = true;
                            }
                            if collides {
                                state.mark_full_dirty();
                            } else {
                                state.mark_scoped_dirty(
                                    affected,
                                    [target_parent.map(str::to_string)],
                                    &patches,
                                    &override_indexes,
                                );
                            }
                        } else {
                            // Compact target_parent in destination and tree_index if tombstones
                            // exist so `inserted_pos` matches logical sibling indices.
                            match &dest {
                                Destination::FileRoot => {
                                    state.data_index.compact_parent(&mut data, None);
                                }
                                Destination::FileGroup(group_id) => {
                                    state
                                        .data_index
                                        .compact_parent(&mut data, Some(group_id.as_str()));
                                }
                                Destination::PatchConfig(patch_idx) => {
                                    if let Some(list) = embedded_list_mut_indexed(
                                        &mut patches,
                                        &override_indexes,
                                        *patch_idx,
                                        EmbeddedKey::Config,
                                    ) && let Some(emb_idx) = state
                                        .embedded_indexes
                                        .get_mut(&(*patch_idx, EmbeddedKey::Config))
                                    {
                                        emb_idx.compact_parent(list, None);
                                    }
                                }
                                Destination::EmbeddedGroup {
                                    index: patch_idx,
                                    key,
                                    group_id,
                                } => {
                                    if let Some(list) = embedded_list_mut_indexed(
                                        &mut patches,
                                        &override_indexes,
                                        *patch_idx,
                                        *key,
                                    ) && let Some(emb_idx) =
                                        state.embedded_indexes.get_mut(&(*patch_idx, *key))
                                    {
                                        emb_idx.compact_parent(list, Some(group_id.as_str()));
                                    }
                                }
                            }
                            state
                                .tree_index
                                .compact_parent(&mut state.tree, target_parent);

                            let mut tree_copy = options.clone();
                            if let Some(inserted_pos) = insert_at_destination(
                                &dest,
                                options,
                                *position,
                                &mut data,
                                &mut patches,
                                &override_indexes,
                                &mut state,
                            ) {
                                if dest.is_embedded() {
                                    patched = true;
                                    insert_subtree_ids(&tree_copy, &mut state.patch_referenced_ids);
                                }
                                mount_subtree_owners(
                                    &tree_copy,
                                    dest.entry_owner(),
                                    &mut state.index.owners,
                                    &mut state.index.keys,
                                );
                                if state.patches_by_target.contains_key(id.as_str()) {
                                    state.apply_non_structural_patches_to(
                                        id,
                                        &mut tree_copy,
                                        &patches,
                                    );
                                }
                                let _ = state.tree_index.place(
                                    &mut state.tree,
                                    tree_copy,
                                    target_parent,
                                    Some(inserted_pos),
                                );
                            }
                        }
                    } else {
                        warnings.push(DiagnosticWarning::new(
                            "cannot place entry %C: group %C not found",
                            vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                        ));
                    }
                    continue;
                }

                // Partition changes between the entry's own container and patch overrides.
                let mut patch_changes: HashMap<usize, Vec<(String, ChangeValue)>> = HashMap::new();
                let mut container_changes: Vec<(String, ChangeValue)> = Vec::new();
                for (key, value) in changes {
                    match state.index.key(id, key) {
                        EntryOwner::Patch { index: p_idx } => {
                            patch_changes
                                .entry(p_idx)
                                .or_default()
                                .push((key.clone(), value.clone()));
                        }
                        _ => {
                            container_changes.push((key.clone(), value.clone()));
                        }
                    }
                }

                let may_change_members = container_changes
                    .iter()
                    .any(|(k, _)| k == "config" || k == "name");
                let mut members_changed = false;
                let mut old_members_touch_patch = false;
                let mut new_members_touch_patch = false;
                let mut changed_member_ids: HashSet<String> = HashSet::new();

                // Apply container changes to the entry in its owning container.
                let current_parent = match owner {
                    EntryOwner::Embedded { index: p_idx, key } => {
                        let parent_id = state
                            .embedded_indexes
                            .get(&(p_idx, key))
                            .and_then(|idx| idx.parent_of(id))
                            .flatten()
                            .map(str::to_string);
                        if let Some(list) =
                            embedded_list_mut_indexed(&mut patches, &override_indexes, p_idx, key)
                            && let Some(emb_idx) = state.embedded_indexes.get_mut(&(p_idx, key))
                        {
                            if may_change_members && emb_idx.has_tombstones_in(Some(id)) {
                                emb_idx.compact_parent(list, Some(id));
                            }
                            if let Some(entry) = emb_idx.get_entry_mut(list, id) {
                                let had_members = if may_change_members {
                                    if let Some(old_m) = entry.group_members() {
                                        old_members_touch_patch =
                                            list_touches(old_m, &state.patch_referenced_ids);
                                        if old_members_touch_patch || embedded {
                                            insert_list_ids(old_m, &mut changed_member_ids);
                                        }
                                        emb_idx.unindex_list(old_m, Some(id));
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };
                                apply_changes(entry, &container_changes, |_| true);
                                if may_change_members {
                                    let has_members = if let Some(new_m) = entry.group_members() {
                                        new_members_touch_patch =
                                            list_touches(new_m, &state.patch_referenced_ids);
                                        if new_members_touch_patch || embedded {
                                            insert_list_ids(new_m, &mut changed_member_ids);
                                        }
                                        emb_idx.index_list(new_m, Some(id));
                                        true
                                    } else {
                                        false
                                    };
                                    members_changed = had_members || has_members;
                                }
                            }
                        }
                        parent_id
                    }
                    _ => {
                        let parent_id =
                            state.data_index.parent_of(id).flatten().map(str::to_string);
                        if may_change_members && state.data_index.has_tombstones_in(Some(id)) {
                            state.data_index.compact_parent(&mut data, Some(id));
                        }
                        if let Some(entry) = state.data_index.get_entry_mut(&mut data, id) {
                            let had_members = if may_change_members {
                                if let Some(old_m) = entry.group_members() {
                                    old_members_touch_patch =
                                        list_touches(old_m, &state.patch_referenced_ids);
                                    if old_members_touch_patch
                                        || state.patch_referenced_ids.contains(id.as_str())
                                    {
                                        insert_list_ids(old_m, &mut changed_member_ids);
                                    }
                                    state.data_index.unindex_list(old_m, Some(id));
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            apply_changes(entry, &container_changes, |_| true);
                            if may_change_members {
                                let has_members = if let Some(new_m) = entry.group_members() {
                                    new_members_touch_patch =
                                        list_touches(new_m, &state.patch_referenced_ids);
                                    if new_members_touch_patch
                                        || state.patch_referenced_ids.contains(id.as_str())
                                    {
                                        insert_list_ids(new_m, &mut changed_member_ids);
                                    }
                                    state.data_index.index_list(new_m, Some(id));
                                    true
                                } else {
                                    false
                                };
                                members_changed = had_members || has_members;
                            }
                        }
                        parent_id
                    }
                };
                if embedded {
                    patched = true;
                }

                // Apply patch-owned key changes to their respective patches.
                let mut patch_config_changed = false;
                let mut patch_config_affected_ids: HashSet<String> = HashSet::new();
                for (p_idx, p_changes) in patch_changes {
                    if let Some(target_patch) = patches.get_mut(p_idx)
                        && let Some(ov_idx) = override_indexes.get_mut(p_idx)
                    {
                        let had_raw_config = matches!(
                            ov_idx.get(target_patch, "config"),
                            Some(ConfigValue::RawValue(inner)) if inner.as_array().is_some()
                        );
                        let mut touched_config = false;
                        for (k, v) in p_changes {
                            if k == "config" {
                                touched_config = true;
                            }
                            match v {
                                ChangeValue::Delete => {
                                    ov_idx.remove(target_patch, &k);
                                }
                                ChangeValue::Set(val) => {
                                    ov_idx.set(target_patch, k, val);
                                }
                            }
                        }
                        let has_raw_config = matches!(
                            ov_idx.get(target_patch, "config"),
                            Some(ConfigValue::RawValue(inner)) if inner.as_array().is_some()
                        );
                        if touched_config && (had_raw_config || has_raw_config) {
                            patch_config_changed = true;
                            patch_config_affected_ids.insert(id.clone());
                            // Remove the now-stale embedded index so compact_outputs will never
                            // apply old tombstones to the replaced config array.
                            if let Some(old_emb) =
                                state.embedded_indexes.remove(&(p_idx, EmbeddedKey::Config))
                            {
                                for old_id in old_emb.ids() {
                                    patch_config_affected_ids.insert(old_id.clone());
                                }
                            }
                            if let Some(ConfigValue::RawValue(inner)) =
                                ov_idx.get(target_patch, "config")
                                && let Some(new_items) = inner.as_array()
                            {
                                insert_list_ids(new_items, &mut patch_config_affected_ids);
                            }
                        }
                        patched = true;
                    }
                }

                // Incremental update or deferred scoped reconciliation.
                let name_changed = changes.iter().any(|(k, _)| k == "name");
                if patch_config_changed {
                    if let Some(tree_entry) = state.tree_index.get_entry(&state.tree, id) {
                        insert_subtree_ids(tree_entry, &mut patch_config_affected_ids);
                    }
                    if let Some(data_entry) = state.data_index.get_entry(&data, id) {
                        insert_subtree_ids(data_entry, &mut patch_config_affected_ids);
                    }
                    state.mark_scoped_dirty(
                        patch_config_affected_ids,
                        [Some(id.clone())],
                        &patches,
                        &override_indexes,
                    );
                } else if members_changed {
                    let touches_patch = embedded
                        || state.patch_referenced_ids.contains(id.as_str())
                        || old_members_touch_patch
                        || new_members_touch_patch;
                    if touches_patch {
                        changed_member_ids.insert(id.clone());
                        if let Some(tree_entry) = state.tree_index.get_entry(&state.tree, id) {
                            insert_subtree_ids(tree_entry, &mut changed_member_ids);
                        }
                        state.mark_scoped_dirty(
                            changed_member_ids,
                            [Some(id.clone())],
                            &patches,
                            &override_indexes,
                        );
                    } else {
                        if state.tree_index.has_tombstones_in(Some(id)) {
                            state.tree_index.compact_parent(&mut state.tree, Some(id));
                        }
                        if let Some(tree_entry) =
                            state.tree_index.get_entry_mut(&mut state.tree, id)
                        {
                            if let Some(old_tree_members) = tree_entry.group_members() {
                                state.tree_index.unindex_list(old_tree_members, Some(id));
                            }
                            apply_changes(tree_entry, changes, |_| true);
                            if let Some(new_tree_members) = tree_entry.group_members() {
                                state.tree_index.index_list(new_tree_members, Some(id));
                            }
                        }
                    }
                } else if name_changed && state.patch_referenced_ids.contains(id.as_str()) {
                    if state.has_structural_patch_for(id, &patches, &override_indexes) {
                        let mut affected = HashSet::new();
                        affected.insert(id.clone());
                        if let Some(tree_entry) = state.tree_index.get_entry(&state.tree, id) {
                            insert_subtree_ids(tree_entry, &mut affected);
                        }
                        if let Some(indices) = state.patches_by_target.get(id.as_str()) {
                            for &p_idx in indices {
                                if let Some(list) = patches[p_idx].insert.as_deref() {
                                    insert_list_ids(list, &mut affected);
                                }
                                if let Some(list) = embedded_list_indexed(
                                    &patches,
                                    &override_indexes,
                                    p_idx,
                                    EmbeddedKey::Config,
                                ) {
                                    insert_list_ids(list, &mut affected);
                                }
                            }
                        }
                        state.mark_scoped_dirty(
                            affected,
                            [Some(id.clone())],
                            &patches,
                            &override_indexes,
                        );
                    } else {
                        // O(1) incremental re-evaluation of non-structural patches for `id`.
                        let base_entry_opt = match owner {
                            EntryOwner::Embedded { index: p_idx, key } => {
                                embedded_list_indexed(&patches, &override_indexes, p_idx, key)
                                    .and_then(|list| {
                                        state
                                            .embedded_indexes
                                            .get(&(p_idx, key))
                                            .and_then(|emb_idx| emb_idx.get_entry(list, id))
                                    })
                                    .cloned()
                            }
                            _ => state.data_index.get_entry(&data, id).cloned(),
                        };
                        if let Some(mut next_tree_entry) = base_entry_opt {
                            let old_was_group = state
                                .tree_index
                                .get_entry(&state.tree, id)
                                .is_some_and(|e| e.spec_name() == Some(GROUP_NAME));
                            state.apply_non_structural_patches_to(
                                id,
                                &mut next_tree_entry,
                                &patches,
                            );
                            let new_is_group = next_tree_entry.spec_name() == Some(GROUP_NAME);
                            if old_was_group || new_is_group {
                                let mut affected = HashSet::new();
                                affected.insert(id.clone());
                                if let Some(tree_entry) =
                                    state.tree_index.get_entry(&state.tree, id)
                                {
                                    insert_subtree_ids(tree_entry, &mut affected);
                                }
                                insert_subtree_ids(&next_tree_entry, &mut affected);
                                state.mark_scoped_dirty(
                                    affected,
                                    [Some(id.clone())],
                                    &patches,
                                    &override_indexes,
                                );
                            } else if let Some(tree_entry) =
                                state.tree_index.get_entry_mut(&mut state.tree, id)
                            {
                                *tree_entry = next_tree_entry;
                            }
                        } else {
                            let mut affected = HashSet::new();
                            affected.insert(id.clone());
                            state.mark_scoped_dirty(affected, [], &patches, &override_indexes);
                        }
                    }
                }

                // Handle transfer or same-parent sibling reorder.
                let effective_parent = current_parent.or(base_parent);
                let target_parent = parent.as_option().unwrap_or(effective_parent.as_deref());
                let parent_changed = effective_parent.as_deref() != target_parent;
                let position_changed = if position.is_some() {
                    state.ensure_fresh_all(&mut data, &mut patches, &override_indexes);
                    if state.tree_index.has_tombstones() {
                        state.tree_index.compact(&mut state.tree);
                    }
                    matches!(
                        (*position, state.tree_index.position_of(id)),
                        (Some(pos), Some(cur)) if pos != cur
                    )
                } else {
                    false
                };
                if parent_changed || position_changed {
                    state.ensure_fresh_all(&mut data, &mut patches, &override_indexes);
                    state.compact_all(&mut data, &mut patches, &override_indexes);

                    let Some(dest) = resolve_destination(
                        target_parent,
                        &state,
                        &data,
                        &patches,
                        &override_indexes,
                    ) else {
                        warnings.push(DiagnosticWarning::new(
                            "cannot transfer entry %C: group %C not found",
                            vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                        ));
                        continue;
                    };

                    let current_owner = state.index.entry(Some(id));
                    let detached = match current_owner {
                        EntryOwner::Embedded { index: p_idx, key } => {
                            patched = true;
                            embedded_list_mut_indexed(&mut patches, &override_indexes, p_idx, key)
                                .and_then(|list| {
                                    state
                                        .embedded_indexes
                                        .get_mut(&(p_idx, key))
                                        .and_then(|emb_idx| emb_idx.detach(list, id))
                                })
                                .map(|(entry, _, _)| entry)
                        }
                        _ => state.data_index.detach(&mut data, id).map(|(e, _, _)| e),
                    };

                    if let Some(entry) = detached {
                        let needs_rebuild = subtree_touches(&entry, &state.patch_target_ids)
                            || state.subtree_collides_other_containers(&entry, None, true);
                        if needs_rebuild {
                            if insert_at_destination(
                                &dest,
                                entry,
                                *position,
                                &mut data,
                                &mut patches,
                                &override_indexes,
                                &mut state,
                            )
                            .is_some()
                                && dest.is_embedded()
                            {
                                patched = true;
                            }
                            state.mark_full_dirty();
                        } else {
                            let tree_copy = entry.clone();
                            if let Some(inserted_pos) = insert_at_destination(
                                &dest,
                                entry,
                                *position,
                                &mut data,
                                &mut patches,
                                &override_indexes,
                                &mut state,
                            ) {
                                if dest.is_embedded() {
                                    patched = true;
                                    insert_subtree_ids(&tree_copy, &mut state.patch_referenced_ids);
                                } else if matches!(current_owner, EntryOwner::Embedded { .. }) {
                                    remove_subtree_ids(
                                        &tree_copy,
                                        &mut state.patch_referenced_ids,
                                        &state.patch_target_ids,
                                    );
                                }
                                let _ = state.tree_index.detach(&mut state.tree, id);
                                mount_subtree_owners(
                                    &tree_copy,
                                    dest.entry_owner(),
                                    &mut state.index.owners,
                                    &mut state.index.keys,
                                );
                                let _ = state.tree_index.place(
                                    &mut state.tree,
                                    tree_copy,
                                    target_parent,
                                    Some(inserted_pos),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    state.compact_outputs(&mut data, &mut patches, &override_indexes);

    RouteResult {
        data,
        patches,
        patched,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_entry(id: &str, name: &str, extra: Vec<(&str, ConfigValue)>) -> ConfigValue {
        let mut entries = vec![
            ("id".to_string(), ConfigValue::String(id.to_string())),
            ("name".to_string(), ConfigValue::String(name.to_string())),
        ];
        for (k, v) in extra {
            entries.push((k.to_string(), v));
        }
        ConfigValue::object(entries)
    }

    fn make_group(id: &str, members: Vec<ConfigValue>) -> ConfigValue {
        make_entry(
            id,
            GROUP_NAME,
            vec![(
                "config",
                ConfigValue::RawValue(Box::new(ConfigValue::Array(members))),
            )],
        )
    }

    fn route_step_by_step(
        journal: &Journal,
        data: &[ConfigValue],
        patches: &[PatchOptions],
    ) -> RouteResult {
        let mut cur_data = data.to_vec();
        let mut cur_patches = patches.to_vec();
        let mut any_patched = false;
        let mut all_warnings = Vec::new();
        for (id, record) in journal.entries() {
            let mut single = Journal::new();
            single.set(id.clone(), record.clone());
            let res = route_journal(&single, &cur_data, &cur_patches);
            cur_data = res.data;
            cur_patches = res.patches;
            any_patched |= res.patched;
            all_warnings.extend(res.warnings);
        }
        RouteResult {
            data: cur_data,
            patches: cur_patches,
            patched: any_patched,
            warnings: all_warnings,
        }
    }

    #[test]
    fn is_structural_patch_detects_insert_config_and_name_overrides() {
        let patches = vec![
            PatchOptions {
                id: Some("g1".into()),
                insert: Some(vec![make_entry("c1", "plugin-a", vec![])]),
                ..Default::default()
            },
            PatchOptions {
                id: Some("g1".into()),
                overrides: vec![("config".into(), ConfigValue::Array(vec![]))],
                ..Default::default()
            },
            PatchOptions {
                id: Some("g1".into()),
                overrides: vec![("config".into(), ConfigValue::Null)],
                ..Default::default()
            },
            PatchOptions {
                id: Some("g1".into()),
                overrides: vec![("name".into(), ConfigValue::String(GROUP_NAME.into()))],
                ..Default::default()
            },
            PatchOptions {
                id: Some("g1".into()),
                overrides: vec![("name".into(), ConfigValue::String("plugin-a".into()))],
                ..Default::default()
            },
            PatchOptions {
                id: Some("g1".into()),
                overrides: vec![("enabled".into(), ConfigValue::Bool(false))],
                ..Default::default()
            },
        ];
        let indexes: Vec<OverrideIndex> = patches.iter().map(OverrideIndex::from_patch).collect();

        assert!(is_structural_patch(&patches, &indexes, 0));
        assert!(is_structural_patch(&patches, &indexes, 1));
        assert!(is_structural_patch(&patches, &indexes, 2));
        assert!(is_structural_patch(&patches, &indexes, 3));
        assert!(is_structural_patch(&patches, &indexes, 4));
        // Non-structural overrides remain on the fast path.
        assert!(!is_structural_patch(&patches, &indexes, 5));
    }

    #[test]
    fn new_entry_with_non_raw_config_override_unmounts_children_and_syncs_owners() {
        for override_val in [
            ConfigValue::Null,
            ConfigValue::Array(vec![]),
            ConfigValue::Array(vec![make_entry("ignored", "plugin-x", vec![])]),
        ] {
            // Host group is embedded in patch 0's insert list so new children inserted into it
            // receive EntryOwner::Embedded { index: 0, key: Insert } unless unmounted by patch 1.
            let data = vec![make_group("root_grp", vec![])];
            let patches = vec![
                PatchOptions {
                    id: Some("root_grp".into()),
                    insert: Some(vec![make_group("emb_host", vec![])]),
                    ..Default::default()
                },
                PatchOptions {
                    id: Some("new_grp".into()),
                    overrides: vec![("config".into(), override_val.clone())],
                    ..Default::default()
                },
            ];

            let mut journal = Journal::new();
            // Insert new_grp (with child c1) into emb_host. Patch 1 overrides new_grp.config
            // with a non-raw value, so c1 is NOT mounted in the patched tree.
            journal.set(
                "new_grp",
                JournalRecord::Upsert {
                    created: true,
                    parent: ParentTarget::Group("emb_host".into()),
                    position: None,
                    changes: vec![
                        (
                            "name".into(),
                            ChangeValue::Set(ConfigValue::String(GROUP_NAME.into())),
                        ),
                        (
                            "config".into(),
                            ChangeValue::Set(ConfigValue::RawValue(Box::new(ConfigValue::Array(
                                vec![make_entry("c1", "plugin-a", vec![])],
                            )))),
                        ),
                    ],
                },
            );
            // Subsequent record upserts c1 at root. Because patch 1 unmounted c1 from
            // PatchIndex.owners, c1 must be treated as File-owned and inserted at root.
            journal.set(
                "c1",
                JournalRecord::Upsert {
                    created: true,
                    parent: ParentTarget::Root,
                    position: None,
                    changes: vec![(
                        "name".into(),
                        ChangeValue::Set(ConfigValue::String("plugin-b".into())),
                    )],
                },
            );

            let batched = route_journal(&journal, &data, &patches);
            let oracle = route_step_by_step(&journal, &data, &patches);
            assert_eq!(
                batched, oracle,
                "mismatch for config override {override_val:?}"
            );

            let final_patched = apply_patches(&batched.data, &batched.patches);
            assert_eq!(final_patched.index.entry(Some("c1")), EntryOwner::File);
            assert_eq!(
                final_patched.index.entry(Some("new_grp")),
                EntryOwner::Embedded {
                    index: 0,
                    key: EmbeddedKey::Insert,
                }
            );
            assert!(
                final_patched
                    .data
                    .iter()
                    .any(|e| e.spec_id() == Some("c1") && e.spec_name() == Some("plugin-b"))
            );
        }
    }

    #[test]
    fn new_entry_with_name_override_to_and_from_group_syncs_tree_and_owners() {
        // Case 1: Patch overrides name TO "@cordisjs/group" on a newly inserted non-group entry
        // that already carries a RawValue array config.
        let data = vec![];
        let patches_to_group = vec![PatchOptions {
            id: Some("morph_to_group".into()),
            overrides: vec![("name".into(), ConfigValue::String(GROUP_NAME.into()))],
            ..Default::default()
        }];

        let mut journal_to = Journal::new();
        journal_to.set(
            "morph_to_group",
            JournalRecord::Upsert {
                created: true,
                parent: ParentTarget::Root,
                position: None,
                changes: vec![
                    (
                        "name".into(),
                        ChangeValue::Set(ConfigValue::String("plain-plugin".into())),
                    ),
                    (
                        "config".into(),
                        ChangeValue::Set(ConfigValue::RawValue(Box::new(ConfigValue::Array(
                            vec![make_entry("inner_child", "plugin-a", vec![])],
                        )))),
                    ),
                ],
            },
        );
        // Subsequent record tries to place a child inside morph_to_group; must match oracle.
        journal_to.set(
            "added_child",
            JournalRecord::Upsert {
                created: true,
                parent: ParentTarget::Group("morph_to_group".into()),
                position: None,
                changes: vec![(
                    "name".into(),
                    ChangeValue::Set(ConfigValue::String("plugin-b".into())),
                )],
            },
        );

        let batched_to = route_journal(&journal_to, &data, &patches_to_group);
        let oracle_to = route_step_by_step(&journal_to, &data, &patches_to_group);
        assert_eq!(batched_to, oracle_to);

        // Case 2: Patch overrides name FROM "@cordisjs/group" to "plain-plugin".
        let patches_from_group = vec![PatchOptions {
            id: Some("morph_from_group".into()),
            overrides: vec![("name".into(), ConfigValue::String("plain-plugin".into()))],
            ..Default::default()
        }];

        let mut journal_from = Journal::new();
        journal_from.set(
            "morph_from_group",
            JournalRecord::Upsert {
                created: true,
                parent: ParentTarget::Root,
                position: None,
                changes: vec![
                    (
                        "name".into(),
                        ChangeValue::Set(ConfigValue::String(GROUP_NAME.into())),
                    ),
                    (
                        "config".into(),
                        ChangeValue::Set(ConfigValue::RawValue(Box::new(ConfigValue::Array(
                            vec![make_entry("member1", "plugin-a", vec![])],
                        )))),
                    ),
                ],
            },
        );
        // Subsequent record tries to place a child inside morph_from_group (no longer a group).
        journal_from.set(
            "rejected_child",
            JournalRecord::Upsert {
                created: true,
                parent: ParentTarget::Group("morph_from_group".into()),
                position: None,
                changes: vec![(
                    "name".into(),
                    ChangeValue::Set(ConfigValue::String("plugin-b".into())),
                )],
            },
        );

        let batched_from = route_journal(&journal_from, &data, &patches_from_group);
        let oracle_from = route_step_by_step(&journal_from, &data, &patches_from_group);
        assert_eq!(batched_from, oracle_from);
        assert_eq!(batched_from.warnings.len(), 1);

        let patched_from = apply_patches(&batched_from.data, &batched_from.patches);
        assert_eq!(
            patched_from.data[0].spec_name(),
            Some("plain-plugin"),
            "patched tree entry should have overridden name"
        );
        assert_eq!(
            patched_from.index.entry(Some("morph_from_group")),
            EntryOwner::File
        );
        assert_eq!(
            patched_from.index.key("morph_from_group", "name"),
            EntryOwner::Patch { index: 0 }
        );
    }
}

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::journal::{apply_changes, ChangeValue, Journal, JournalRecord, ParentTarget, TreeIndex};
use crate::value::{ConfigValue, DiagnosticWarning};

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

    pub fn contains_key(&self, key: &str) -> bool {
        self.slots.contains_key(key)
    }

    pub fn get<'a>(&self, patch: &'a PatchOptions, key: &str) -> Option<&'a ConfigValue> {
        let &pos = self.slots.get(key)?;
        patch.overrides.get(pos).map(|(_, v)| v)
    }

    pub fn get_mut<'a>(
        &self,
        patch: &'a mut PatchOptions,
        key: &str,
    ) -> Option<&'a mut ConfigValue> {
        let &pos = self.slots.get(key)?;
        patch.overrides.get_mut(pos).map(|(_, v)| v)
    }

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
    pub owners: BTreeMap<String, EntryOwner>,
    pub keys: BTreeMap<String, BTreeMap<String, usize>>,
}

impl PatchIndex {
    /// Owner of the entry as a whole.
    pub fn entry(&self, id: Option<&str>) -> EntryOwner {
        let Some(id) = id else {
            return EntryOwner::File;
        };
        self.owners.get(id).copied().unwrap_or(EntryOwner::File)
    }

    /// Owner of one key of an entry.
    pub fn key(&self, id: &str, key: &str) -> EntryOwner {
        if let Some(&index) = self.keys.get(id).and_then(|m| m.get(key)) {
            EntryOwner::Patch { index }
        } else {
            self.entry(Some(id))
        }
    }

    /// Whether the entry (when `key` is `None`) or specific key is owned by the file.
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
    owners: &mut BTreeMap<String, EntryOwner>,
    keys: &mut BTreeMap<String, BTreeMap<String, usize>>,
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
    owners: &mut BTreeMap<String, EntryOwner>,
    keys: &mut BTreeMap<String, BTreeMap<String, usize>>,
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
    owners: &mut BTreeMap<String, EntryOwner>,
    keys: &mut BTreeMap<String, BTreeMap<String, usize>>,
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
    let mut owners = BTreeMap::new();
    let mut keys = BTreeMap::new();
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
                let cloned = insert_items.clone();
                mount_list(
                    &cloned,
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
                list.extend(cloned);
            } else {
                let start_pos = data.len();
                let cloned = insert_items.clone();
                mount_list(
                    &cloned,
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
                data.extend(cloned);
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
        if overrides_config {
            if let Some(replaced) = target.group_members() {
                unmount_list(
                    replaced,
                    Some(id.as_str()),
                    &mut owners,
                    &mut keys,
                    &mut tree_index,
                );
            }
        }

        let overridden = keys.entry(id.clone()).or_default();
        for (key, value) in &patch.overrides {
            target.set_field(key.clone(), value.clone());
            overridden.insert(key.clone(), index);
        }

        if overrides_config {
            if let Some(supplied) = target.group_members() {
                let cloned = supplied.to_vec();
                mount_list(
                    &cloned,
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
                target.set_field(
                    "config",
                    ConfigValue::RawValue(Box::new(ConfigValue::Array(cloned))),
                );
            }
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
    fn is_embedded(&self) -> bool {
        !matches!(self, Destination::FileRoot | Destination::FileGroup(_))
    }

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

struct RouteState {
    tree: Vec<ConfigValue>,
    index: PatchIndex,
    data_index: TreeIndex,
    tree_index: TreeIndex,
    embedded_indexes: HashMap<(usize, EmbeddedKey), TreeIndex>,
    patch_target_ids: HashSet<String>,
    patch_referenced_ids: HashSet<String>,
    dirty: bool,
}

impl RouteState {
    fn build(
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

    fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    fn ensure_fresh(
        &mut self,
        data: &[ConfigValue],
        patches: &[PatchOptions],
        override_indexes: &[OverrideIndex],
    ) {
        if self.dirty {
            *self = Self::build(data, patches, override_indexes);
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
        if let Some(id) = options.spec_id() {
            if self.tree_index.contains(id) {
                return true;
            }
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

fn unmount_subtree_owners(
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

fn remove_subtree_ids(options: &ConfigValue, ids: &mut HashSet<String>, keep: &HashSet<String>) {
    if let Some(id) = options.spec_id() {
        if !keep.contains(id) {
            ids.remove(id);
        }
    }
    if let Some(children) = options.group_members() {
        for child in children {
            remove_subtree_ids(child, ids, keep);
        }
    }
}

fn subtree_touches(options: &ConfigValue, ids: &HashSet<String>) -> bool {
    if let Some(id) = options.spec_id() {
        if ids.contains(id) {
            return true;
        }
    }
    if let Some(children) = options.group_members() {
        return list_touches(children, ids);
    }
    false
}

fn list_touches(list: &[ConfigValue], ids: &HashSet<String>) -> bool {
    list.iter().any(|item| subtree_touches(item, ids))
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

    for (id, record) in &journal.entries {
        state.ensure_fresh(&data, &patches, &override_indexes);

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
                        let detached =
                            embedded_list_mut_indexed(&mut patches, &override_indexes, p_idx, key)
                                .and_then(|list| {
                                    state
                                        .embedded_indexes
                                        .get_mut(&(p_idx, key))
                                        .and_then(|emb_idx| emb_idx.detach(list, id))
                                })
                                .map(|(entry, _, _)| entry);
                        patched = true;
                        if let Some(removed) = detached {
                            if !subtree_touches(&removed, &state.patch_target_ids)
                                && !state.subtree_collides_other_containers(
                                    &removed,
                                    Some((p_idx, key)),
                                    true,
                                )
                            {
                                state.tree_index.detach(&mut state.tree, id);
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
                                state.mark_dirty();
                            }
                        } else {
                            state.mark_dirty();
                        }
                    }
                    _ => {
                        let removed = state.data_index.detach(&mut data, id).map(|(e, _, _)| e);
                        if removed
                            .as_ref()
                            .is_some_and(|e| subtree_touches(e, &state.patch_referenced_ids))
                        {
                            state.mark_dirty();
                        } else {
                            state.tree_index.detach(&mut state.tree, id);
                            if let Some(ref removed) = removed {
                                unmount_subtree_owners(
                                    removed,
                                    &mut state.index.owners,
                                    &mut state.index.keys,
                                );
                            }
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
                        let needs_rebuild = subtree_touches(&options, &state.patch_target_ids)
                            || state.subtree_collides_tree(&options);
                        if needs_rebuild {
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
                            state.mark_dirty();
                        } else {
                            let tree_copy = options.clone();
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
                        {
                            if let Some(emb_idx) = state.embedded_indexes.get_mut(&(p_idx, key)) {
                                if let Some(entry) = emb_idx.get_entry_mut(list, id) {
                                    let had_members = if may_change_members {
                                        if let Some(old_m) = entry.group_members() {
                                            old_members_touch_patch =
                                                list_touches(old_m, &state.patch_referenced_ids);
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
                                        let has_members = if let Some(new_m) = entry.group_members()
                                        {
                                            new_members_touch_patch =
                                                list_touches(new_m, &state.patch_referenced_ids);
                                            emb_idx.index_list(new_m, Some(id));
                                            true
                                        } else {
                                            false
                                        };
                                        members_changed = had_members || has_members;
                                    }
                                }
                            }
                        }
                        parent_id
                    }
                    _ => {
                        let parent_id =
                            state.data_index.parent_of(id).flatten().map(str::to_string);
                        if let Some(entry) = state.data_index.get_entry_mut(&mut data, id) {
                            let had_members = if may_change_members {
                                if let Some(old_m) = entry.group_members() {
                                    old_members_touch_patch =
                                        list_touches(old_m, &state.patch_referenced_ids);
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
                for (p_idx, p_changes) in patch_changes {
                    if let Some(target_patch) = patches.get_mut(p_idx) {
                        let ov_idx = &mut override_indexes[p_idx];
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
                        }
                        patched = true;
                    }
                }

                // Conditional reindex matching TypeScript `routeJournal`.
                let name_changed = changes.iter().any(|(k, _)| k == "name");
                if patch_config_changed
                    || (state.patch_referenced_ids.contains(id.as_str()) && name_changed)
                {
                    state.mark_dirty();
                } else if members_changed {
                    let touches_patch = embedded
                        || state.patch_referenced_ids.contains(id.as_str())
                        || old_members_touch_patch
                        || new_members_touch_patch;
                    if touches_patch {
                        state.mark_dirty();
                    } else if let Some(tree_entry) =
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

                // Handle transfer or same-parent sibling reorder.
                let effective_parent = current_parent.or(base_parent);
                let target_parent = parent.as_option().unwrap_or(effective_parent.as_deref());
                let parent_changed = effective_parent.as_deref() != target_parent;
                let position_changed = if position.is_some() {
                    if state.dirty {
                        state.ensure_fresh(&data, &patches, &override_indexes);
                    }
                    matches!(
                        (*position, state.tree_index.position_of(id)),
                        (Some(pos), Some(cur)) if pos != cur
                    )
                } else {
                    false
                };
                if parent_changed || position_changed {
                    state.ensure_fresh(&data, &patches, &override_indexes);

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
                            state.mark_dirty();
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

    RouteResult {
        data,
        patches,
        patched,
        warnings,
    }
}

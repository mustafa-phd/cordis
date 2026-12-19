use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::journal::{
    apply_changes, detach, find_entry_mut, find_group_members_mut, flatten, ChangeValue, Journal,
    JournalRecord, ParentTarget,
};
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

impl PatchOptions {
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

fn mount_list(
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
            mount_list(children, owner, owners, keys);
        }
    }
}

fn unmount_list(
    list: &[ConfigValue],
    owners: &mut BTreeMap<String, EntryOwner>,
    keys: &mut BTreeMap<String, BTreeMap<String, usize>>,
) {
    for options in list {
        if let Some(id) = options.spec_id() {
            owners.remove(id);
            keys.remove(id);
        }
        if let Some(children) = options.group_members() {
            unmount_list(children, owners, keys);
        }
    }
}

/// Overlay `patches` onto a fresh clone of `data`, building the `PatchIndex`
/// in the same pass. Matches `applyPatches` in `packages/include/src/patch.ts`.
pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
    let mut data = data.to_vec();
    let mut owners = BTreeMap::new();
    let mut keys = BTreeMap::new();
    let mut warnings = Vec::new();

    mount_list(&data, EntryOwner::File, &mut owners, &mut keys);

    for (index, patch) in patches.iter().enumerate() {
        if let Some(ref insert_items) = patch.insert {
            if let Some(ref id) = patch.id {
                if !owners.contains_key(id.as_str()) {
                    warnings.push(DiagnosticWarning::new(
                        "patch insert: entry %C not found",
                        vec![id.clone()],
                    ));
                    continue;
                }
                let Some(list) = find_group_members_mut(&mut data, id) else {
                    warnings.push(DiagnosticWarning::new(
                        "patch insert: entry %C is not a group",
                        vec![id.clone()],
                    ));
                    continue;
                };
                let cloned = insert_items.clone();
                mount_list(
                    &cloned,
                    EntryOwner::Embedded {
                        index,
                        key: EmbeddedKey::Insert,
                    },
                    &mut owners,
                    &mut keys,
                );
                list.extend(cloned);
            } else {
                let cloned = insert_items.clone();
                mount_list(
                    &cloned,
                    EntryOwner::Embedded {
                        index,
                        key: EmbeddedKey::Insert,
                    },
                    &mut owners,
                    &mut keys,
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

        let Some((target, _)) = find_entry_mut(&mut data, id, None) else {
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
                    vec![id.clone(), actual_name.to_string(), expected_name.clone()],
                ));
                continue;
            }
        }

        let overrides_config = patch.overrides.iter().any(|(k, _)| k == "config");
        if overrides_config {
            if let Some(replaced) = target.group_members() {
                unmount_list(replaced, &mut owners, &mut keys);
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
                    EntryOwner::Embedded {
                        index,
                        key: EmbeddedKey::Config,
                    },
                    &mut owners,
                    &mut keys,
                );
                target.set_field(
                    "config",
                    ConfigValue::RawValue(Box::new(ConfigValue::Array(cloned))),
                );
            }
        }
    }

    PatchResult {
        data,
        index: PatchIndex { owners, keys },
        warnings,
    }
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
}

fn resolve_destination(
    parent: Option<&str>,
    tree_is_group: &HashSet<String>,
    index: &PatchIndex,
    data: &[ConfigValue],
    patches: &[PatchOptions],
) -> Option<Destination> {
    let Some(parent_id) = parent else {
        return Some(Destination::FileRoot);
    };
    if !tree_is_group.contains(parent_id) {
        return None;
    }
    match index.key(parent_id, "config") {
        EntryOwner::Patch { index: patch_idx } => {
            if embedded_list(patches, patch_idx, EmbeddedKey::Config).is_some() {
                Some(Destination::PatchConfig(patch_idx))
            } else {
                None
            }
        }
        EntryOwner::Embedded {
            index: patch_idx,
            key,
        } => {
            let list = embedded_list(patches, patch_idx, key)?;
            let flat = flatten(list);
            if flat
                .get(parent_id)
                .and_then(|e| e.options.group_members())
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
            let flat = flatten(data);
            if flat
                .get(parent_id)
                .and_then(|e| e.options.group_members())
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
) -> bool {
    let target_list: Option<&mut Vec<ConfigValue>> = match dest {
        Destination::FileRoot => Some(data),
        Destination::FileGroup(group_id) => find_group_members_mut(data, group_id),
        Destination::PatchConfig(patch_idx) => {
            embedded_list_mut(patches, *patch_idx, EmbeddedKey::Config)
        }
        Destination::EmbeddedGroup {
            index: patch_idx,
            key,
            group_id,
        } => embedded_list_mut(patches, *patch_idx, *key)
            .and_then(|list| find_group_members_mut(list, group_id)),
    };
    let Some(list) = target_list else {
        return false;
    };
    let pos = position.map_or(list.len(), |p| p.min(list.len()));
    list.insert(pos, options);
    true
}

fn collect_group_ids(tree: &[ConfigValue]) -> HashSet<String> {
    let flat = flatten(tree);
    flat.into_iter()
        .filter_map(|(id, entry)| entry.options.group_members().map(|_| id))
        .collect()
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
    let mut warnings = Vec::new();
    let mut patched = false;

    for (id, record) in &journal.entries {
        let patched_state = apply_patches(&data, &patches);
        let index = patched_state.index;
        let tree_groups = collect_group_ids(&patched_state.data);

        let owner = index.entry(Some(id));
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
                        if let Some(list) = embedded_list_mut(&mut patches, p_idx, key) {
                            detach(list, id);
                        }
                        patched = true;
                    }
                    _ => {
                        detach(&mut data, id);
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
                    EntryOwner::Embedded { index: p_idx, key } => {
                        embedded_list(&patches, p_idx, key)
                            .is_some_and(|list| flatten(list).contains_key(id.as_str()))
                    }
                    _ => flatten(&data).contains_key(id.as_str()),
                };

                if !exists_in_container {
                    let mut options = ConfigValue::Object(vec![(
                        "id".to_string(),
                        ConfigValue::String(id.clone()),
                    )]);
                    apply_changes(&mut options, changes, |_| true);
                    let target_parent = match parent {
                        ParentTarget::Unchanged | ParentTarget::Root => None,
                        ParentTarget::Group(g) => Some(g.as_str()),
                    };
                    if let Some(dest) =
                        resolve_destination(target_parent, &tree_groups, &index, &data, &patches)
                    {
                        if insert_at_destination(&dest, options, *position, &mut data, &mut patches)
                            && dest.is_embedded()
                        {
                            patched = true;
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
                    match index.key(id, key) {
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

                // Apply container changes to the entry in its owning container.
                let current_parent = match owner {
                    EntryOwner::Embedded { index: p_idx, key } => {
                        if let Some(list) = embedded_list_mut(&mut patches, p_idx, key) {
                            if let Some((entry, entry_parent)) = find_entry_mut(list, id, None) {
                                apply_changes(entry, &container_changes, |_| true);
                                entry_parent
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    _ => {
                        if let Some((entry, entry_parent)) = find_entry_mut(&mut data, id, None) {
                            apply_changes(entry, &container_changes, |_| true);
                            entry_parent
                        } else {
                            None
                        }
                    }
                };
                if embedded {
                    patched = true;
                }

                // Apply patch-owned key changes to their respective patches.
                for (p_idx, p_changes) in patch_changes {
                    if let Some(target_patch) = patches.get_mut(p_idx) {
                        for (k, v) in p_changes {
                            match v {
                                ChangeValue::Delete => {
                                    target_patch.remove_override(&k);
                                }
                                ChangeValue::Set(val) => {
                                    target_patch.set_override(k, val);
                                }
                            }
                        }
                        patched = true;
                    }
                }

                // Handle transfer if `parent` changed.
                let effective_parent = current_parent.or(base_parent);
                if let Some(target_parent) = parent.as_option() {
                    if effective_parent.as_deref() != target_parent {
                        // Recompute patched state after key updates so destination resolution sees updated groups.
                        let updated_state = apply_patches(&data, &patches);
                        let updated_groups = collect_group_ids(&updated_state.data);
                        let updated_index = updated_state.index;

                        let Some(dest) = resolve_destination(
                            target_parent,
                            &updated_groups,
                            &updated_index,
                            &data,
                            &patches,
                        ) else {
                            warnings.push(DiagnosticWarning::new(
                                "cannot transfer entry %C: group %C not found",
                                vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                            ));
                            continue;
                        };

                        let current_owner = updated_index.entry(Some(id));
                        let detached = match current_owner {
                            EntryOwner::Embedded { index: p_idx, key } => {
                                patched = true;
                                embedded_list_mut(&mut patches, p_idx, key)
                                    .and_then(|list| detach(list, id))
                                    .map(|(entry, _, _)| entry)
                            }
                            _ => detach(&mut data, id).map(|(entry, _, _)| entry),
                        };

                        if let Some(entry) = detached {
                            if insert_at_destination(
                                &dest,
                                entry,
                                *position,
                                &mut data,
                                &mut patches,
                            ) && dest.is_embedded()
                            {
                                patched = true;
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

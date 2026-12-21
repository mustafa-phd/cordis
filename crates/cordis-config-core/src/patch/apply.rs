use std::collections::BTreeMap;

use crate::journal::TreeIndex;
use crate::value::{ConfigValue, DiagnosticWarning};

use super::types::{EmbeddedKey, EntryOwner, PatchIndex, PatchOptions, PatchResult};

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

pub(super) fn apply_patches_with_index(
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

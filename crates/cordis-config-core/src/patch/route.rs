use std::collections::HashMap;

use crate::journal::{ChangeValue, Journal, JournalRecord, ParentTarget, apply_changes};
use crate::value::{ConfigValue, DiagnosticWarning};

use super::state::{
    RouteState, insert_at_destination, insert_subtree_ids, list_touches, mount_subtree_owners,
    remove_subtree_ids, resolve_destination, subtree_touches, unmount_subtree_owners,
};
use super::types::{
    EntryOwner, OverrideIndex, PatchOptions, RouteResult, embedded_list_mut_indexed,
};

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
                            && let Some(emb_idx) = state.embedded_indexes.get_mut(&(p_idx, key))
                            && let Some(entry) = emb_idx.get_entry_mut(list, id)
                        {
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
                                let has_members = if let Some(new_m) = entry.group_members() {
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

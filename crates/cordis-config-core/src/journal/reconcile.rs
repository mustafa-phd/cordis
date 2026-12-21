use std::collections::HashMap;

use cordis_core::integrity::IntegrityError;
use serde::{Deserialize, Serialize};

use crate::value::{ConfigValue, DiagnosticWarning, deep_equal};

use super::store::{ChangeValue, Journal, JournalRecord, ParentTarget};
use super::tree::{FlatEntry, TreeIndex, find_entry_mut};

/// Conflict reported during 3-way reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub id: String,
    pub reason: String,
}

/// The changed keys of `options` relative to `legacy`, excluding `id`.
pub fn diff_options(legacy: &ConfigValue, options: &ConfigValue) -> Vec<(String, ChangeValue)> {
    let mut changes = Vec::new();
    if let Some(legacy_entries) = legacy.as_object_ref() {
        for (k, old_val) in legacy_entries {
            if k == "id" {
                continue;
            }
            match options.get(k) {
                Some(new_val) if deep_equal(old_val, new_val) => {}
                Some(new_val) => changes.push((k.clone(), ChangeValue::Set(new_val.clone()))),
                None => changes.push((k.clone(), ChangeValue::Delete)),
            }
        }
    }
    if let Some(option_entries) = options.as_object_ref() {
        for (k, new_val) in option_entries {
            if k == "id" || legacy.has_field(k) {
                continue;
            }
            changes.push((k.clone(), ChangeValue::Set(new_val.clone())));
        }
    }
    changes
}

/// Fold a later record into an earlier one for the same entry.
pub fn merge_records(older: Option<JournalRecord>, newer: JournalRecord) -> Option<JournalRecord> {
    let Some(older) = older else {
        return Some(newer);
    };
    match (older, newer) {
        (JournalRecord::Upsert { created: true, .. }, JournalRecord::Remove) => None,
        (_, JournalRecord::Remove) => Some(JournalRecord::Remove),
        (
            JournalRecord::Remove,
            JournalRecord::Upsert {
                parent,
                position,
                changes,
                ..
            },
        ) => Some(JournalRecord::Upsert {
            created: false,
            parent,
            position,
            changes,
        }),
        (
            JournalRecord::Upsert {
                created: older_created,
                parent: older_parent,
                position: older_position,
                changes: mut older_changes,
            },
            JournalRecord::Upsert {
                parent: newer_parent,
                position: newer_position,
                changes: newer_changes,
                ..
            },
        ) => {
            let relocated = newer_parent != ParentTarget::Unchanged;
            if older_changes.is_empty() {
                older_changes = newer_changes;
            } else if older_changes.len() <= 8 && newer_changes.len() <= 8 {
                for (k, v) in newer_changes {
                    if let Some((_, existing)) = older_changes.iter_mut().find(|(ek, _)| ek == &k) {
                        *existing = v;
                    } else {
                        older_changes.push((k, v));
                    }
                }
            } else {
                let mut index: HashMap<String, usize> =
                    HashMap::with_capacity(older_changes.len() + newer_changes.len());
                for (pos, (k, _)) in older_changes.iter().enumerate() {
                    index.entry(k.clone()).or_insert(pos);
                }
                for (k, v) in newer_changes {
                    if let Some(&pos) = index.get(&k) {
                        older_changes[pos].1 = v;
                    } else {
                        let pos = older_changes.len();
                        index.insert(k.clone(), pos);
                        older_changes.push((k, v));
                    }
                }
            }
            Some(JournalRecord::Upsert {
                created: older_created,
                parent: if relocated {
                    newer_parent
                } else {
                    older_parent
                },
                position: if relocated || newer_position.is_some() {
                    newer_position
                } else {
                    older_position
                },
                changes: older_changes,
            })
        }
    }
}

/// Merge a record into `journal` for `id`.
pub fn merge_journal(journal: &mut Journal, id: &str, record: JournalRecord) {
    let older = journal.get(id).cloned();
    match merge_records(older, record) {
        Some(merged) => journal.set(id.to_string(), merged),
        None => {
            journal.delete(id);
        }
    }
}

/// Apply key changes to `options`, respecting an optional key filter.
pub fn apply_changes<F>(options: &mut ConfigValue, changes: &[(String, ChangeValue)], mut filter: F)
where
    F: FnMut(&str) -> bool,
{
    for (key, value) in changes {
        if !filter(key) {
            continue;
        }
        match value {
            ChangeValue::Delete => {
                options.remove_field(key);
            }
            ChangeValue::Set(v) => {
                options.set_field(key.clone(), v.clone());
            }
        }
    }
}

/// Overlay a journal onto `data` in place, returning any warnings emitted.
/// `filter(id, key)` restricts which changes apply; `key` is `None` when asking
/// about the entry as a whole (creation, removal, transfer).
pub fn apply_journal<F>(
    data: &mut Vec<ConfigValue>,
    journal: &Journal,
    mut filter: F,
) -> Vec<DiagnosticWarning>
where
    F: FnMut(&str, Option<&str>) -> bool,
{
    let mut warnings = Vec::new();
    let mut tree_index = TreeIndex::build(data);

    for (id, record) in journal.entries() {
        if !filter(id, None) {
            continue;
        }
        match record {
            JournalRecord::Remove => {
                tree_index.detach(data, id);
            }
            JournalRecord::Upsert {
                parent,
                position,
                changes,
                ..
            } => {
                let current_parent = tree_index.parent_of(id).map(|p| p.map(str::to_string));
                let entry_opt = if current_parent.is_some() {
                    tree_index
                        .get_entry_mut(data, id)
                        .map(|entry| (entry, current_parent.flatten()))
                } else if tree_index.has_unindexed_groups() {
                    find_entry_mut(data, id, None)
                } else {
                    None
                };

                if let Some((entry, current_parent)) = entry_opt {
                    let may_change_members =
                        changes.iter().any(|(k, _)| k == "config" || k == "name");
                    if may_change_members && let Some(old_children) = entry.group_members() {
                        tree_index.unindex_list(old_children, Some(id));
                    }
                    apply_changes(entry, changes, |key| filter(id, Some(key)));
                    if may_change_members && let Some(new_children) = entry.group_members() {
                        tree_index.index_list(new_children, Some(id));
                    }
                    let target_parent = parent.as_option().unwrap_or(current_parent.as_deref());
                    let parent_changed = current_parent.as_deref() != target_parent;
                    let position_changed = matches!(
                        (*position, tree_index.position_of(id)),
                        (Some(pos), Some(cur)) if pos != cur
                    );
                    if (parent_changed || position_changed)
                        && let Some((detached, old_parent, old_pos)) = tree_index.detach(data, id)
                        && let Err(detached) =
                            tree_index.place(data, detached, target_parent, *position)
                    {
                        warnings.push(DiagnosticWarning::new(
                            "cannot transfer entry %C: group %C not found",
                            vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                        ));
                        let _ =
                            tree_index.place(data, detached, old_parent.as_deref(), Some(old_pos));
                    }
                } else {
                    let mut options = ConfigValue::object(vec![(
                        "id".to_string(),
                        ConfigValue::String(id.clone()),
                    )]);
                    apply_changes(&mut options, changes, |key| filter(id, Some(key)));
                    let target_parent = match parent {
                        ParentTarget::Unchanged | ParentTarget::Root => None,
                        ParentTarget::Group(g) => Some(g.as_str()),
                    };
                    if tree_index
                        .place(data, options, target_parent, *position)
                        .is_err()
                    {
                        warnings.push(DiagnosticWarning::new(
                            "cannot place entry %C: group %C not found",
                            vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                        ));
                    }
                }
            }
        }
    }
    warnings
}

/// Overlay `journal` onto `data` in place, verifying the journal's integrity ledger first
/// and appending a BLAKE3 hash-chained `"journal.apply"` transition to the ledger in O(1).
pub fn apply_journal_with_ledger<F>(
    data: &mut Vec<ConfigValue>,
    journal: &mut Journal,
    filter: F,
) -> Result<Vec<DiagnosticWarning>, IntegrityError>
where
    F: FnMut(&str, Option<&str>) -> bool,
{
    journal.verify_ledger()?;
    let warnings = apply_journal(data, journal, filter);
    journal.append_ledger_state("journal.apply");
    Ok(warnings)
}

/// Three-way reconciliation of a journal against a new file state. The file
/// wins every conflict: conflicting keys are dropped from the journal so that
/// the tree follows the file, and each drop is reported.
pub fn reconcile<F>(
    journal: &mut Journal,
    base: &HashMap<String, FlatEntry>,
    theirs: &HashMap<String, FlatEntry>,
    mut file_owned: F,
) -> Vec<Conflict>
where
    F: FnMut(&str, Option<&str>) -> bool,
{
    let mut conflicts = Vec::new();
    let old_entries = journal.take_entries();
    let mut next_entries = Vec::with_capacity(old_entries.len());

    for (id, record) in old_entries {
        if !file_owned(&id, None) {
            next_entries.push((id, record));
            continue;
        }
        let b = base.get(&id);
        let t = theirs.get(&id);

        match record {
            JournalRecord::Remove => match t {
                None => {
                    // Already removed in file; drop from journal without conflict.
                }
                Some(t_entry) => {
                    if b.is_none_or(|b_entry| !deep_equal(&t_entry.options, &b_entry.options)) {
                        conflicts.push(Conflict {
                            id: id.clone(),
                            reason: if b.is_some() {
                                "modified in file, removed at runtime".to_string()
                            } else {
                                "added in file, removed at runtime".to_string()
                            },
                        });
                    } else {
                        next_entries.push((id, JournalRecord::Remove));
                    }
                }
            },
            JournalRecord::Upsert {
                mut created,
                mut parent,
                mut position,
                mut changes,
            } => {
                let Some(t_entry) = t else {
                    if b.is_some() {
                        conflicts.push(Conflict {
                            id: id.clone(),
                            reason: "removed in file, modified at runtime".to_string(),
                        });
                    } else {
                        // Created at runtime; nothing in the file to conflict with.
                        next_entries.push((
                            id,
                            JournalRecord::Upsert {
                                created,
                                parent,
                                position,
                                changes,
                            },
                        ));
                    }
                    continue;
                };

                if created {
                    created = false;
                }

                changes.retain(|(key, change_val)| {
                    if !file_owned(&id, Some(key)) {
                        return true;
                    }
                    let bv = b.and_then(|entry| entry.options.get(key));
                    let tv = t_entry.options.get(key);
                    let bv_eq_tv = match (bv, tv) {
                        (None, None) => true,
                        (Some(x), Some(y)) => deep_equal(x, y),
                        _ => false,
                    };
                    let tv_eq_ours = match (tv, change_val) {
                        (None, ChangeValue::Delete) => true,
                        (Some(x), ChangeValue::Set(y)) => deep_equal(x, y),
                        _ => false,
                    };
                    if bv_eq_tv || tv_eq_ours {
                        return true;
                    }
                    conflicts.push(Conflict {
                        id: id.clone(),
                        reason: format!("key \"{key}\" modified both in file and at runtime"),
                    });
                    false
                });

                if let Some(target_parent) = parent.as_option()
                    && let Some(b_entry) = b
                    && t_entry.parent != b_entry.parent
                    && t_entry.parent.as_deref() != target_parent
                {
                    conflicts.push(Conflict {
                        id: id.clone(),
                        reason: "transferred both in file and at runtime".to_string(),
                    });
                    parent = ParentTarget::Unchanged;
                    position = None;
                }

                let transferred = match parent.as_option() {
                    Some(target_parent) => target_parent != t_entry.parent.as_deref(),
                    None => false,
                };

                if !transferred
                    && let Some(target_pos) = position
                    && let Some(b_entry) = b
                    && (t_entry.parent != b_entry.parent || t_entry.position != b_entry.position)
                    && t_entry.position != target_pos
                {
                    conflicts.push(Conflict {
                        id: id.clone(),
                        reason: "reordered both in file and at runtime".to_string(),
                    });
                    position = None;
                }

                let reordered = position.is_some_and(|target_pos| target_pos != t_entry.position);
                if !changes.is_empty() || transferred || reordered {
                    next_entries.push((
                        id,
                        JournalRecord::Upsert {
                            created,
                            parent,
                            position,
                            changes,
                        },
                    ));
                }
            }
        }
    }

    journal
        .load_entries(next_entries)
        .expect("journal entry postcard serialization failed");
    journal.append_ledger_state("journal.reconcile");
    conflicts
}

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::value::{deep_equal, ConfigValue, DiagnosticWarning, PathSegment};

/// Target parent group for an upsert journal record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParentTarget {
    /// Entry stays in its current parent (`undefined` in JS).
    Unchanged,
    /// Root list (`null` in JS).
    Root,
    /// Specific group id (`string` in JS).
    Group(String),
}

impl ParentTarget {
    pub fn as_option(&self) -> Option<Option<&str>> {
        match self {
            ParentTarget::Unchanged => None,
            ParentTarget::Root => Some(None),
            ParentTarget::Group(id) => Some(Some(id.as_str())),
        }
    }
}

/// A single key mutation in a journal upsert record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ChangeValue {
    /// Key is deleted (`undefined` in JS).
    Delete,
    /// Key is set to the given value.
    Set(ConfigValue),
}

/// One change that has not reached the file yet, keyed by entry id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum JournalRecord {
    Remove,
    Upsert {
        /// The entry was created at runtime and is not in the file yet.
        created: bool,
        /// The group to place the entry in, or `Unchanged` when it stays in place.
        parent: ParentTarget,
        /// The index within `parent` (`None` represents `Infinity` / append at end).
        position: Option<usize>,
        /// Ordered changed keys.
        changes: Vec<(String, ChangeValue)>,
    },
}

/// Insertion-ordered journal mapping entry id -> `JournalRecord`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Journal {
    pub entries: Vec<(String, JournalRecord)>,
}

impl Journal {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn get(&self, id: &str) -> Option<&JournalRecord> {
        self.entries.iter().find(|(k, _)| k == id).map(|(_, v)| v)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut JournalRecord> {
        self.entries
            .iter_mut()
            .find(|(k, _)| k == id)
            .map(|(_, v)| v)
    }

    pub fn set(&mut self, id: impl Into<String>, record: JournalRecord) {
        let id = id.into();
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k == &id) {
            *existing = record;
        } else {
            self.entries.push((id, record));
        }
    }

    pub fn delete(&mut self, id: &str) -> bool {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == id) {
            self.entries.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Flattened snapshot of an entry in a tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlatEntry {
    /// The id of the parent group, or `None` for the root list.
    pub parent: Option<String>,
    pub position: usize,
    pub options: ConfigValue,
}

/// Conflict reported during 3-way reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub id: String,
    pub reason: String,
}

/// The changed keys of `options` relative to `legacy`, excluding `id`.
pub fn diff_options(legacy: &ConfigValue, options: &ConfigValue) -> Vec<(String, ChangeValue)> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    if let Some(entries) = legacy.as_object() {
        for (k, _) in entries {
            if k != "id" && seen.insert(k.as_str()) {
                keys.push(k.as_str());
            }
        }
    }
    if let Some(entries) = options.as_object() {
        for (k, _) in entries {
            if k != "id" && seen.insert(k.as_str()) {
                keys.push(k.as_str());
            }
        }
    }

    let mut changes = Vec::new();
    for key in keys {
        let old_val = legacy.get(key);
        let new_val = options.get(key);
        match (old_val, new_val) {
            (None, None) => {}
            (Some(a), Some(b)) if deep_equal(a, b) => {}
            (_, None) => changes.push((key.to_string(), ChangeValue::Delete)),
            (_, Some(b)) => changes.push((key.to_string(), ChangeValue::Set(b.clone()))),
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
            for (k, v) in newer_changes {
                if let Some((_, existing)) = older_changes.iter_mut().find(|(ek, _)| ek == &k) {
                    *existing = v;
                } else {
                    older_changes.push((k, v));
                }
            }
            Some(JournalRecord::Upsert {
                created: older_created,
                parent: if relocated {
                    newer_parent
                } else {
                    older_parent
                },
                position: if relocated {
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
        if let Some(children) = options.group_members() {
            if let Some(mut sub) = find_entry(children, id) {
                let mut path = Vec::with_capacity(sub.len() + 2);
                path.push(PathSegment::Index(index));
                path.push(PathSegment::Key("config".to_string()));
                path.append(&mut sub);
                return Some(path);
            }
        }
    }
    None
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
        if let Some(children) = list[idx].group_members_mut() {
            if let Some(found) = detach_in_list(children, id, child_parent.as_deref()) {
                return Some(found);
            }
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
        if let Some(children) = item.group_members_mut() {
            if let Some(found) = find_entry_mut(children, id, child_parent.as_deref()) {
                return Some(found);
            }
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
        if let Some(children) = item.group_members_mut() {
            if let Some(found) = find_group_members_mut(children, group_id) {
                return Some(found);
            }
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
    for (id, record) in &journal.entries {
        if !filter(id, None) {
            continue;
        }
        match record {
            JournalRecord::Remove => {
                detach(data, id);
            }
            JournalRecord::Upsert {
                parent,
                position,
                changes,
                ..
            } => {
                if let Some((entry, current_parent)) = find_entry_mut(data, id, None) {
                    apply_changes(entry, changes, |key| filter(id, Some(key)));
                    if let Some(target_parent) = parent.as_option() {
                        if current_parent.as_deref() != target_parent {
                            if let Some((detached, old_parent, old_pos)) = detach(data, id) {
                                if !place(data, detached.clone(), target_parent, *position) {
                                    warnings.push(DiagnosticWarning::new(
                                        "cannot transfer entry %C: group %C not found",
                                        vec![
                                            id.clone(),
                                            target_parent.unwrap_or("null").to_string(),
                                        ],
                                    ));
                                    place(data, detached, old_parent.as_deref(), Some(old_pos));
                                }
                            }
                        }
                    }
                } else {
                    let mut options = ConfigValue::Object(vec![(
                        "id".to_string(),
                        ConfigValue::String(id.clone()),
                    )]);
                    apply_changes(&mut options, changes, |key| filter(id, Some(key)));
                    let target_parent = match parent {
                        ParentTarget::Unchanged | ParentTarget::Root => None,
                        ParentTarget::Group(g) => Some(g.as_str()),
                    };
                    if !place(data, options, target_parent, *position) {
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
    let mut next_entries = Vec::with_capacity(journal.entries.len());

    for (id, record) in std::mem::take(&mut journal.entries) {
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
                position,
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

                if let Some(target_parent) = parent.as_option() {
                    if let Some(b_entry) = b {
                        if t_entry.parent != b_entry.parent
                            && t_entry.parent.as_deref() != target_parent
                        {
                            conflicts.push(Conflict {
                                id: id.clone(),
                                reason: "transferred both in file and at runtime".to_string(),
                            });
                            parent = ParentTarget::Unchanged;
                        }
                    }
                }

                let transferred = match parent.as_option() {
                    Some(target_parent) => target_parent != t_entry.parent.as_deref(),
                    None => false,
                };
                if !changes.is_empty() || transferred {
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

    journal.entries = next_entries;
    conflicts
}

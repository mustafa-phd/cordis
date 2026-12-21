use std::collections::HashMap;

use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, blake3_hash_postcard,
};
use serde::{Deserialize, Serialize};

use crate::value::{ConfigValue, DiagnosticWarning, PathSegment, deep_equal};

const JOURNAL_PAYLOAD_DOMAIN: &[u8] = b"cordis:config:journal:v1\0";

fn hash_journal_payload<T: Serialize>(
    kind: &str,
    payload: &T,
) -> Result<Blake3Hash, IntegrityError> {
    let digest = blake3_hash_postcard(payload)?;
    let mut hasher = Blake3Hasher::new();
    hasher
        .update(JOURNAL_PAYLOAD_DOMAIN)
        .update_len_prefixed(kind.as_bytes())
        .update(digest.as_bytes());
    Ok(hasher.finalize())
}

fn hash_journal_state(entries: &[(String, JournalRecord)]) -> Result<Blake3Hash, IntegrityError> {
    hash_journal_payload("journal.state", &entries)
}

fn verify_journal_state(
    entries: &[(String, JournalRecord)],
    ledger: &IntegrityLedger,
) -> Result<(), IntegrityError> {
    ledger.verify()?;
    match ledger.head_entry() {
        None => {
            if !entries.is_empty() {
                return Err(IntegrityError::Serialization(
                    "non-empty journal has empty integrity ledger".to_string(),
                ));
            }
        }
        Some(head) => {
            let actual = hash_journal_state(entries)?;
            if actual != head.payload_hash {
                return Err(IntegrityError::DigestMismatch {
                    label: "journal entries".to_string(),
                    expected: head.payload_hash,
                    actual,
                });
            }
        }
    }
    Ok(())
}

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
        /// The group to place the entry in, or `Unchanged` when it stays in its current parent.
        parent: ParentTarget,
        /// Target sibling index within `parent`.
        ///
        /// When `parent` is `ParentTarget::Unchanged` (or matches the entry's current parent),
        /// `None` means no position change, while `Some(pos)` triggers a same-parent sibling
        /// reorder to index `pos` (clamped to the sibling list; use `Some(usize::MAX)` to move
        /// to the end). When transferring to a different parent or creating a new entry, `None`
        /// appends at the end.
        position: Option<usize>,
        /// Ordered changed keys.
        changes: Vec<(String, ChangeValue)>,
    },
}

/// Insertion-ordered journal mapping entry id -> `JournalRecord`, backed by a
/// BLAKE3 hash-chained [`IntegrityLedger`] of transitions.
#[derive(Debug, Clone, Default)]
pub struct Journal {
    entries: Vec<(String, JournalRecord)>,
    index: HashMap<String, usize>,
    ledger: IntegrityLedger,
}

#[derive(Deserialize)]
#[serde(rename = "Journal")]
struct JournalWire {
    entries: Vec<(String, JournalRecord)>,
    ledger: IntegrityLedger,
}

impl PartialEq for Journal {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Serialize for Journal {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("Journal", 2)?;
        state.serialize_field("entries", &self.entries)?;
        state.serialize_field("ledger", &self.ledger)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Journal {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = JournalWire::deserialize(deserializer)?;
        verify_journal_state(&wire.entries, &wire.ledger).map_err(|err| {
            serde::de::Error::custom(format!(
                "journal integrity ledger verification failed: {err}"
            ))
        })?;
        let mut journal = Self {
            entries: wire.entries,
            index: HashMap::new(),
            ledger: wire.ledger,
        };
        journal.rebuild_index();
        Ok(journal)
    }
}

impl Journal {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            index: HashMap::new(),
            ledger: IntegrityLedger::new(),
        }
    }

    /// Borrow the verifiable BLAKE3 hash-chain ledger recording journal transitions.
    #[inline]
    pub fn ledger(&self) -> &IntegrityLedger {
        &self.ledger
    }

    /// Return the current BLAKE3 head digest of the journal's integrity ledger in O(1) time.
    #[inline]
    pub fn ledger_head(&self) -> Blake3Hash {
        self.ledger.head()
    }

    /// Borrow all journal entries in insertion order.
    #[inline]
    pub fn entries(&self) -> &[(String, JournalRecord)] {
        &self.entries
    }

    /// Consume the journal and return its insertion-ordered entries.
    #[inline]
    pub fn into_entries(self) -> Vec<(String, JournalRecord)> {
        self.entries
    }

    /// Verify the journal's BLAKE3 hash-chain ledger and canonical entries state digest in O(n) time.
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        verify_journal_state(&self.entries, &self.ledger)
    }

    /// Serialize this journal (including its BLAKE3 hash-chain ledger) to binary `postcard`.
    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        postcard::to_allocvec(self).map_err(|err| IntegrityError::Serialization(err.to_string()))
    }

    /// Deserialize a journal from binary `postcard` bytes, rejecting trailing bytes or
    /// any tampered/broken BLAKE3 hash chain or state digest mismatch.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
        let (wire, trailing): (JournalWire, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|err| IntegrityError::Serialization(err.to_string()))?;
        if !trailing.is_empty() {
            return Err(IntegrityError::Serialization(
                "unexpected trailing bytes after journal".to_string(),
            ));
        }
        verify_journal_state(&wire.entries, &wire.ledger)?;
        let mut journal = Self {
            entries: wire.entries,
            index: HashMap::new(),
            ledger: wire.ledger,
        };
        journal.rebuild_index();
        Ok(journal)
    }

    fn rebuild_index(&mut self) {
        self.index.clear();
        self.index.reserve(self.entries.len());
        for (pos, (id, _)) in self.entries.iter().enumerate() {
            self.index.insert(id.clone(), pos);
        }
    }

    pub fn get(&self, id: &str) -> Option<&JournalRecord> {
        let &pos = self.index.get(id)?;
        self.entries.get(pos).map(|(_, v)| v)
    }

    pub fn set(&mut self, id: impl Into<String>, record: JournalRecord) {
        let id = id.into();
        if let Some(&pos) = self.index.get(&id) {
            self.entries[pos].1 = record;
        } else {
            let pos = self.entries.len();
            self.index.insert(id.clone(), pos);
            self.entries.push((id, record));
        }
        let payload_hash =
            hash_journal_state(&self.entries).expect("journal state postcard serialization failed");
        self.ledger.append("journal.set", payload_hash);
    }

    pub fn delete(&mut self, id: &str) -> bool {
        let Some(pos) = self.index.remove(id) else {
            return false;
        };
        self.entries.remove(pos);
        for (idx, (k, _)) in self.entries.iter().enumerate().skip(pos) {
            if let Some(slot) = self.index.get_mut(k) {
                *slot = idx;
            }
        }
        let payload_hash =
            hash_journal_state(&self.entries).expect("journal state postcard serialization failed");
        self.ledger.append("journal.delete", payload_hash);
        true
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
struct NodeLoc {
    /// Parent group id, or `None` for the root list.
    parent: Option<String>,
    /// Index within the parent list.
    pos: usize,
}

/// Single-pass index mapping each `spec_id` to its parent group id and child position,
/// enabling O(depth) lookups, updates, removals, and transfers without full-tree DFS scans.
#[derive(Debug, Clone, Default)]
pub struct TreeIndex {
    nodes: HashMap<String, NodeLoc>,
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

    for (id, record) in &journal.entries {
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
                } else if tree_index.has_unindexed_groups {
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
    let payload_hash = hash_journal_state(&journal.entries)?;
    journal.ledger.append("journal.apply", payload_hash);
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

    journal.entries = next_entries;
    journal.rebuild_index();
    let payload_hash =
        hash_journal_state(&journal.entries).expect("journal state postcard serialization failed");
    journal.ledger.append("journal.reconcile", payload_hash);
    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_core::integrity::LedgerEntry;

    fn sample_entry(id: &str, port: i64) -> ConfigValue {
        ConfigValue::object(vec![
            ("id".to_string(), ConfigValue::String(id.to_string())),
            ("name".to_string(), ConfigValue::String(format!("./{id}"))),
            (
                "config".to_string(),
                ConfigValue::object(vec![("port".to_string(), ConfigValue::Int(port))]),
            ),
        ])
    }

    #[test]
    fn journal_records_hash_chained_transitions_and_round_trips() {
        let mut journal = Journal::new();
        assert!(journal.ledger().is_empty());
        assert_eq!(journal.ledger_head(), Blake3Hash::ZERO);

        journal.set(
            "a",
            JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Unchanged,
                position: None,
                changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
            },
        );
        let h0 = journal.ledger_head();
        assert_ne!(h0, Blake3Hash::ZERO);
        assert_eq!(journal.ledger().len(), 1);
        assert_eq!(journal.ledger().get(0).unwrap().kind, "journal.set");

        journal.set("b", JournalRecord::Remove);
        let h1 = journal.ledger_head();
        assert_ne!(h1, h0);
        assert_eq!(journal.ledger().len(), 2);
        assert_eq!(journal.ledger().get(1).unwrap().prev_hash, h0);

        assert!(journal.delete("b"));
        let h2 = journal.ledger_head();
        assert_eq!(journal.ledger().len(), 3);
        assert_eq!(journal.ledger().get(2).unwrap().kind, "journal.delete");
        assert_eq!(journal.ledger().get(2).unwrap().prev_hash, h1);

        // Deleting a non-existent entry does not append a ledger entry.
        assert!(!journal.delete("missing"));
        assert_eq!(journal.ledger().len(), 3);
        assert_eq!(journal.ledger_head(), h2);

        // apply_journal_with_ledger appends a hash-chained apply transition.
        let mut data = vec![sample_entry("a", 80)];
        let warnings = apply_journal_with_ledger(&mut data, &mut journal, |_, _| true).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(journal.ledger().len(), 4);
        assert_eq!(journal.ledger().get(3).unwrap().kind, "journal.apply");
        assert_eq!(journal.ledger().get(3).unwrap().prev_hash, h2);
        let h3 = journal.ledger_head();

        // reconcile appends a hash-chained reconcile transition.
        let base_flat = flatten(&[sample_entry("a", 80)]);
        let theirs_flat = flatten(&[sample_entry("a", 80)]);
        let conflicts = reconcile(&mut journal, &base_flat, &theirs_flat, |_, _| true);
        assert!(conflicts.is_empty());
        assert_eq!(journal.ledger().len(), 5);
        assert_eq!(journal.ledger().get(4).unwrap().kind, "journal.reconcile");
        assert_eq!(journal.ledger().get(4).unwrap().prev_hash, h3);

        assert!(journal.verify_ledger().is_ok());

        // Postcard round-trip preserves entries and verified ledger.
        let bytes = journal.to_postcard().unwrap();
        let restored = Journal::from_postcard(&bytes).unwrap();
        assert_eq!(restored, journal);
        assert_eq!(restored.ledger(), journal.ledger());
        assert_eq!(restored.ledger_head(), journal.ledger_head());

        // Standard postcard::from_bytes also verifies the chain.
        let restored_std: Journal = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(restored_std.ledger_head(), journal.ledger_head());
    }

    #[test]
    fn journal_deserialization_rejects_tampered_or_broken_chains() {
        #[derive(Serialize)]
        struct RawJournalWire {
            entries: Vec<(String, JournalRecord)>,
            ledger: IntegrityLedger,
        }

        let mut journal = Journal::new();
        journal.set("a", JournalRecord::Remove);
        journal.set("b", JournalRecord::Remove);

        // 1. Tampered entry_hash
        let mut bad_entries = journal.ledger().entries().to_vec();
        bad_entries[0].entry_hash = Blake3Hash::from_bytes([0xFF; 32]);
        let wire = RawJournalWire {
            entries: journal.entries.clone(),
            ledger: IntegrityLedger::from_entries_unverified(bad_entries),
        };
        let raw = postcard::to_allocvec(&wire).unwrap();
        assert!(postcard::from_bytes::<Journal>(&raw).is_err());
        assert!(Journal::from_postcard(&raw).is_err());

        // 2. Tampered payload_hash with recomputed entry_hash (breaks link at entry 1)
        let mut broken_link = journal.ledger().entries().to_vec();
        broken_link[0].payload_hash = Blake3Hash::from_bytes([0xAA; 32]);
        broken_link[0].entry_hash = LedgerEntry::compute_entry_hash(
            broken_link[0].seq,
            &broken_link[0].prev_hash,
            &broken_link[0].payload_hash,
            &broken_link[0].kind,
        );
        let wire = RawJournalWire {
            entries: journal.entries.clone(),
            ledger: IntegrityLedger::from_entries_unverified(broken_link),
        };
        let raw = postcard::to_allocvec(&wire).unwrap();
        assert!(postcard::from_bytes::<Journal>(&raw).is_err());

        // 3. Stripped ledger on non-empty journal
        let wire = RawJournalWire {
            entries: journal.entries.clone(),
            ledger: IntegrityLedger::new(),
        };
        let raw = postcard::to_allocvec(&wire).unwrap();
        assert!(postcard::from_bytes::<Journal>(&raw).is_err());

        // 4. Trailing bytes rejected by from_postcard
        let mut valid_bytes = journal.to_postcard().unwrap();
        valid_bytes.push(0x42);
        assert!(Journal::from_postcard(&valid_bytes).is_err());
    }

    #[test]
    fn journal_rejects_tampered_entries_with_valid_ledger() {
        #[derive(Serialize)]
        struct RawJournalWire {
            entries: Vec<(String, JournalRecord)>,
            ledger: IntegrityLedger,
        }

        #[derive(Serialize)]
        struct RawApplyJournalRequest {
            data: Vec<ConfigValue>,
            journal: RawJournalWire,
            patch_index: Option<crate::patch::PatchIndex>,
            file_owned_only: bool,
        }

        let mut legitimate = Journal::new();
        legitimate.set("original-entry", JournalRecord::Remove);
        let valid_ledger = legitimate.ledger().clone();

        let assert_tampered_rejected = |tampered_entries: Vec<(String, JournalRecord)>| {
            let tampered_wire = RawJournalWire {
                entries: tampered_entries.clone(),
                ledger: valid_ledger.clone(),
            };
            let tampered_bytes = postcard::to_allocvec(&tampered_wire).unwrap();

            assert!(postcard::from_bytes::<Journal>(&tampered_bytes).is_err());
            assert!(matches!(
                Journal::from_postcard(&tampered_bytes),
                Err(IntegrityError::DigestMismatch { .. })
            ));

            // Direct verify_ledger check on an in-memory tampered Journal.
            let tampered_journal = Journal {
                entries: tampered_entries,
                index: HashMap::new(),
                ledger: valid_ledger.clone(),
            };
            assert!(matches!(
                tampered_journal.verify_ledger(),
                Err(IntegrityError::DigestMismatch { .. })
            ));

            // Wire endpoint rejects tampered journal payload.
            let apply_req = RawApplyJournalRequest {
                data: vec![sample_entry("original-entry", 80)],
                journal: tampered_wire,
                patch_index: None,
                file_owned_only: false,
            };
            let apply_bytes = postcard::to_allocvec(&apply_req).unwrap();
            assert!(crate::wire::apply_journal_bytes(&apply_bytes).is_err());
        };

        // 1. Replacing an entry while keeping a valid ledger
        assert_tampered_rejected(vec![(
            "tampered-marker-entry".into(),
            JournalRecord::Remove,
        )]);

        // 2. Adding an extra entry while keeping a valid ledger
        assert_tampered_rejected(vec![
            ("original-entry".into(), JournalRecord::Remove),
            ("injected-entry".into(), JournalRecord::Remove),
        ]);

        // 3. Deleting all entries while keeping a valid ledger from a non-empty state
        assert_tampered_rejected(Vec::new());
    }

    #[test]
    fn empty_journal_and_all_deleted_journal_verify_and_round_trip() {
        // Fresh empty journal with empty ledger
        let empty = Journal::new();
        assert!(empty.verify_ledger().is_ok());
        let empty_bytes = empty.to_postcard().unwrap();
        let restored_empty = Journal::from_postcard(&empty_bytes).unwrap();
        assert!(restored_empty.is_empty());
        assert!(restored_empty.ledger().is_empty());

        // Journal where entries were set and then all deleted (empty entries, non-empty ledger)
        let mut emptied = Journal::new();
        emptied.set("a", JournalRecord::Remove);
        assert!(emptied.delete("a"));
        assert!(emptied.is_empty());
        assert_eq!(emptied.ledger().len(), 2);
        assert!(emptied.verify_ledger().is_ok());

        let emptied_bytes = emptied.to_postcard().unwrap();
        let restored_emptied = Journal::from_postcard(&emptied_bytes).unwrap();
        assert!(restored_emptied.is_empty());
        assert_eq!(restored_emptied.ledger(), emptied.ledger());
        let restored_std: Journal = postcard::from_bytes(&emptied_bytes).unwrap();
        assert_eq!(restored_std, emptied);
    }

    #[test]
    fn tree_index_helpers_clear_unindexed_groups_root_ancestor_and_root_pos() {
        fn group_entry(id: Option<&str>, members: Vec<ConfigValue>) -> ConfigValue {
            let mut fields = vec![
                (
                    "name".to_string(),
                    ConfigValue::String(crate::value::GROUP_NAME.to_string()),
                ),
                (
                    "config".to_string(),
                    ConfigValue::RawValue(Box::new(ConfigValue::Array(members))),
                ),
            ];
            if let Some(id_str) = id {
                fields.insert(
                    0,
                    ("id".to_string(), ConfigValue::String(id_str.to_string())),
                );
            }
            ConfigValue::object(fields)
        }

        let tree = vec![
            sample_entry("r0", 80),
            group_entry(
                Some("g1"),
                vec![group_entry(Some("g2"), vec![sample_entry("leaf", 81)])],
            ),
            group_entry(None, vec![sample_entry("unindexed_leaf", 82)]),
        ];

        let mut index = TreeIndex::build(&tree);
        assert!(index.has_unindexed_groups());
        assert!(index.contains("r0"));
        assert!(index.contains("g1"));
        assert!(index.contains("g2"));
        assert!(index.contains("leaf"));
        assert!(!index.contains("unindexed_leaf"));

        // root_ancestor resolves root and deeply nested descendants
        assert_eq!(index.root_ancestor("r0"), Some(("r0".to_string(), 0)));
        assert_eq!(index.root_ancestor("g1"), Some(("g1".to_string(), 1)));
        assert_eq!(index.root_ancestor("g2"), Some(("g1".to_string(), 1)));
        assert_eq!(index.root_ancestor("leaf"), Some(("g1".to_string(), 1)));
        assert_eq!(index.root_ancestor("missing"), None);

        // root_pos returns position only for top-level entries within bounds
        assert_eq!(index.root_pos("r0", tree.len()), Some(0));
        assert_eq!(index.root_pos("g1", tree.len()), Some(1));
        assert_eq!(index.root_pos("g1", 1), None);
        assert_eq!(index.root_pos("g2", tree.len()), None);
        assert_eq!(index.root_pos("leaf", tree.len()), None);
        assert_eq!(index.root_pos("missing", tree.len()), None);

        // clear resets nodes and has_unindexed_groups while retaining HashMap capacity
        let capacity_before = index.nodes.capacity();
        assert!(capacity_before > 0);
        index.clear();
        assert!(!index.has_unindexed_groups());
        assert!(!index.contains("r0"));
        assert!(!index.contains("leaf"));
        assert_eq!(index.root_ancestor("r0"), None);
        assert_eq!(index.root_pos("r0", tree.len()), None);
        assert_eq!(index.nodes.capacity(), capacity_before);
    }
}

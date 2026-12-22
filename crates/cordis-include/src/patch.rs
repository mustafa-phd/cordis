use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::DiagnosticWarning;
use crate::journal::{ChangeValue, Journal, JournalRecord, ParentTarget, TreeIndex, apply_changes};
use cordis_spec::value::{ConfigValue, GROUP_NAME};

/// Order-preserving, O(1) tombstoned map for [`PatchOptions::overrides`].
#[derive(Debug, Clone, Default)]
pub struct OverrideMap {
    entries: Vec<Option<(String, ConfigValue)>>,
    slots: HashMap<String, usize>,
    live_len: usize,
}

/// Iterator over live `(String, ConfigValue)` references in insertion order.
#[derive(Debug, Clone)]
pub struct OverrideMapIter<'a> {
    inner: std::slice::Iter<'a, Option<(String, ConfigValue)>>,
    remaining: usize,
}

impl<'a> Iterator for OverrideMapIter<'a> {
    type Item = &'a (String, ConfigValue);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let e = self.inner.by_ref().flatten().next()?;
        self.remaining -= 1;
        Some(e)
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for OverrideMapIter<'_> {}
impl std::iter::FusedIterator for OverrideMapIter<'_> {}

/// Owning iterator over live `(String, ConfigValue)` entries in insertion order.
#[derive(Debug)]
pub struct OverrideMapIntoIter {
    inner: std::vec::IntoIter<Option<(String, ConfigValue)>>,
    remaining: usize,
}

impl Iterator for OverrideMapIntoIter {
    type Item = (String, ConfigValue);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let e = self.inner.by_ref().flatten().next()?;
        self.remaining -= 1;
        Some(e)
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for OverrideMapIntoIter {}
impl std::iter::FusedIterator for OverrideMapIntoIter {}

impl OverrideMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            slots: HashMap::with_capacity(capacity),
            live_len: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.live_len
    }

    #[doc(hidden)]
    #[inline]
    pub fn slot_count(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.live_len == 0
    }

    #[inline]
    pub fn contains_key(&self, key: &str) -> bool {
        self.slots.contains_key(key)
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        self.entries
            .get(*self.slots.get(key)?)?
            .as_ref()
            .map(|(_, v)| v)
    }

    #[inline]
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
        self.entries
            .get_mut(*self.slots.get(key)?)?
            .as_mut()
            .map(|(_, v)| v)
    }

    #[inline]
    pub fn set(&mut self, key: impl Into<String>, value: ConfigValue) {
        let key = key.into();
        if let Some(&pos) = self.slots.get(&key) {
            if let Some((_, existing)) = &mut self.entries[pos] {
                *existing = value;
            }
        } else {
            let pos = self.entries.len();
            self.slots.insert(key.clone(), pos);
            self.entries.push(Some((key, value)));
            self.live_len += 1;
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
        let pos = self.slots.remove(key)?;
        let removed = self.entries[pos].take().map(|(_, v)| v)?;
        self.live_len -= 1;
        if self.entries.len() - self.live_len > self.entries.len() / 2 {
            self.compact();
        }
        Some(removed)
    }

    pub fn compact(&mut self) {
        if self.live_len == self.entries.len() {
            return;
        }
        let mut write = 0usize;
        for read in 0..self.entries.len() {
            if let Some(entry) = self.entries[read].take() {
                if let Some(slot) = self.slots.get_mut(&entry.0) {
                    *slot = write;
                }
                self.entries[write] = Some(entry);
                write += 1;
            }
        }
        self.entries.truncate(write);
        debug_assert_eq!(write, self.live_len);
    }

    #[inline]
    pub fn iter(&self) -> OverrideMapIter<'_> {
        OverrideMapIter {
            inner: self.entries.iter(),
            remaining: self.live_len,
        }
    }
}

impl From<Vec<(String, ConfigValue)>> for OverrideMap {
    fn from(entries: Vec<(String, ConfigValue)>) -> Self {
        entries.into_iter().collect()
    }
}

impl FromIterator<(String, ConfigValue)> for OverrideMap {
    fn from_iter<T: IntoIterator<Item = (String, ConfigValue)>>(iter: T) -> Self {
        let iter = iter.into_iter();
        let mut map = Self::with_capacity(iter.size_hint().0);
        for (k, v) in iter {
            map.set(k, v);
        }
        map
    }
}

impl IntoIterator for OverrideMap {
    type Item = (String, ConfigValue);
    type IntoIter = OverrideMapIntoIter;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        OverrideMapIntoIter {
            inner: self.entries.into_iter(),
            remaining: self.live_len,
        }
    }
}

impl<'a> IntoIterator for &'a OverrideMap {
    type Item = &'a (String, ConfigValue);
    type IntoIter = OverrideMapIter<'a>;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl PartialEq for OverrideMap {
    fn eq(&self, other: &Self) -> bool {
        self.live_len == other.live_len && self.iter().eq(other.iter())
    }
}

impl Serialize for OverrideMap {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.live_len))?;
        for entry in self.iter() {
            seq.serialize_element(entry)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for OverrideMap {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::from(Vec::<(String, ConfigValue)>::deserialize(
            deserializer,
        )?))
    }
}

/// A declarative patch entry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PatchOptions {
    pub id: Option<String>,
    pub insert: Option<Vec<ConfigValue>>,
    pub name: Option<String>,
    pub overrides: OverrideMap,
}

impl PatchOptions {
    #[inline]
    pub fn get_override(&self, key: &str) -> Option<&ConfigValue> {
        self.overrides.get(key)
    }
    #[inline]
    pub fn get_override_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
        self.overrides.get_mut(key)
    }
    #[inline]
    pub fn set_override(&mut self, key: impl Into<String>, value: ConfigValue) {
        self.overrides.set(key, value);
    }
    #[inline]
    pub fn remove_override(&mut self, key: &str) -> Option<ConfigValue> {
        self.overrides.remove(key)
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
    #[inline]
    pub fn entry(&self, id: Option<&str>) -> EntryOwner {
        id.and_then(|id| self.owners.get(id).copied())
            .unwrap_or(EntryOwner::File)
    }

    #[inline]
    pub fn key(&self, id: &str, key: &str) -> EntryOwner {
        self.keys.get(id).and_then(|m| m.get(key)).map_or_else(
            || self.entry(Some(id)),
            |&index| EntryOwner::Patch { index },
        )
    }

    #[inline]
    pub fn file_owned(&self, id: &str, key: Option<&str>) -> bool {
        matches!(
            key.map_or_else(|| self.entry(Some(id)), |k| self.key(id, k)),
            EntryOwner::File
        )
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
    let p = patches.get(index)?;
    match key {
        EmbeddedKey::Insert => p.insert.as_deref(),
        EmbeddedKey::Config => match p.get_override("config") {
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
    let p = patches.get_mut(index)?;
    match key {
        EmbeddedKey::Insert => p.insert.as_mut(),
        EmbeddedKey::Config => match p.get_override_mut("config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array_mut(),
            _ => None,
        },
    }
}

fn walk_subtree(options: &ConfigValue, f: &mut impl FnMut(&str)) {
    if let Some(id) = options.spec_id() {
        f(id);
    }
    if let Some(children) = options.group_members() {
        for c in children {
            walk_subtree(c, f);
        }
    }
}

fn walk_list(list: &[ConfigValue], f: &mut impl FnMut(&str)) {
    for item in list {
        walk_subtree(item, f);
    }
}

fn any_subtree(options: &ConfigValue, f: &impl Fn(&str) -> bool) -> bool {
    if options.spec_id().is_some_and(f) {
        return true;
    }
    options
        .group_members()
        .is_some_and(|cs| cs.iter().any(|c| any_subtree(c, f)))
}

fn any_list(list: &[ConfigValue], f: &impl Fn(&str) -> bool) -> bool {
    list.iter().any(|item| any_subtree(item, f))
}

fn config_value_touches(val: &ConfigValue, ids: &HashSet<String>) -> bool {
    match val {
        ConfigValue::RawValue(inner) => config_value_touches(inner, ids),
        ConfigValue::Array(items) => any_list(items, &|id| ids.contains(id)),
        _ => any_subtree(val, &|id| ids.contains(id)),
    }
}

fn insert_list_ids(list: &[ConfigValue], ids: &mut HashSet<String>) {
    walk_list(list, &mut |id| {
        ids.insert(id.to_string());
    });
}

fn insert_subtree_ids(options: &ConfigValue, ids: &mut HashSet<String>) {
    walk_subtree(options, &mut |id| {
        ids.insert(id.to_string());
    });
}

fn insert_patch_embedded_ids(
    patches: &[PatchOptions],
    indices: &[usize],
    ids: &mut HashSet<String>,
) {
    for &p_idx in indices {
        for key in [EmbeddedKey::Insert, EmbeddedKey::Config] {
            if let Some(list) = embedded_list(patches, p_idx, key) {
                insert_list_ids(list, ids);
            }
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
        let id = options.spec_id();
        if let Some(id_str) = id {
            owners.insert(id_str.to_string(), owner);
            keys.remove(id_str);
            tree_index.set_node(id_str, parent, start_pos + offset);
        }
        if let Some(children) = options.group_members() {
            if id.is_some() {
                mount_list(children, id, 0, owner, owners, keys, tree_index);
            } else {
                tree_index.mark_unindexed_group();
                walk_list(children, &mut |cid| {
                    owners.insert(cid.to_string(), owner);
                    keys.remove(cid);
                });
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

fn check_name_mismatch(
    target: &ConfigValue,
    id: &str,
    expected: Option<&String>,
    warnings: &mut Vec<DiagnosticWarning>,
) -> bool {
    if let Some(expected_name) = expected {
        let actual = target.spec_name().unwrap_or("");
        if actual != expected_name.as_str() {
            warnings.push(DiagnosticWarning::new(
                "patch: name mismatch for %C (expected %C, got %C), skipping",
                vec![id.to_string(), expected_name.clone(), actual.to_string()],
            ));
            return true;
        }
    }
    false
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
            let owner = EntryOwner::Embedded {
                index,
                key: EmbeddedKey::Insert,
            };
            if let Some(ref id) = patch.id {
                let Some(target) = tree_index.get_entry_mut(&mut data, id) else {
                    warnings.push(DiagnosticWarning::new(
                        "patch insert: entry %C not found",
                        vec![id.clone()],
                    ));
                    continue;
                };
                if check_name_mismatch(target, id, patch.name.as_ref(), &mut warnings) {
                    continue;
                }
                let Some(list) = target.group_members_mut() else {
                    warnings.push(DiagnosticWarning::new(
                        "patch insert: entry %C is not a group",
                        vec![id.clone()],
                    ));
                    continue;
                };
                let start = list.len();
                mount_list(
                    insert_items,
                    Some(id),
                    start,
                    owner,
                    &mut owners,
                    &mut keys,
                    &mut tree_index,
                );
                list.extend_from_slice(insert_items);
            } else {
                let start = data.len();
                mount_list(
                    insert_items,
                    None,
                    start,
                    owner,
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
        if check_name_mismatch(target, id, patch.name.as_ref(), &mut warnings) {
            continue;
        }

        let overrides_config = patch.overrides.contains_key("config");
        if overrides_config && let Some(replaced) = target.group_members() {
            unmount_list(replaced, Some(id), &mut owners, &mut keys, &mut tree_index);
        }
        let overridden = keys.entry(id.clone()).or_default();
        for (key, value) in &patch.overrides {
            target.set_field(key.clone(), value.clone());
            overridden.insert(key.clone(), index);
        }
        if overrides_config && let Some(supplied) = target.group_members() {
            mount_list(
                supplied,
                Some(id),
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

/// Overlay `patches` onto a fresh clone of `data`, building the `PatchIndex` in the same pass.
pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
    apply_patches_with_index(data, patches).0
}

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
        !matches!(self, Self::FileRoot | Self::FileGroup(_))
    }

    #[inline]
    fn entry_owner(&self) -> EntryOwner {
        match self {
            Self::FileRoot | Self::FileGroup(_) => EntryOwner::File,
            Self::PatchConfig(index) => EntryOwner::Embedded {
                index: *index,
                key: EmbeddedKey::Config,
            },
            Self::EmbeddedGroup { index, key, .. } => EntryOwner::Embedded {
                index: *index,
                key: *key,
            },
        }
    }
}

#[inline]
#[doc(hidden)]
pub fn is_structural_patch(patches: &[PatchOptions], p_idx: usize) -> bool {
    patches.get(p_idx).is_some_and(|p| {
        p.insert.is_some() || p.overrides.contains_key("config") || p.overrides.contains_key("name")
    })
}

enum DirtyState {
    Clean,
    Scoped {
        affected_ids: HashSet<String>,
        affected_parents: HashSet<Option<String>>,
    },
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
    fn build(data: &[ConfigValue], patches: &[PatchOptions]) -> Self {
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
            for key in [EmbeddedKey::Insert, EmbeddedKey::Config] {
                if let Some(list) = embedded_list(patches, p_idx, key) {
                    let idx = TreeIndex::build(list);
                    patch_referenced_ids.extend(idx.ids().cloned());
                    embedded_indexes.insert((p_idx, key), idx);
                }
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

    fn mark_scoped_dirty(
        &mut self,
        mut expanded: HashSet<String>,
        parents: impl IntoIterator<Item = Option<String>>,
        patches: &[PatchOptions],
    ) {
        if matches!(self.dirty, DirtyState::Full) {
            return;
        }
        let mut queue: Vec<String> = expanded.iter().cloned().collect();
        while let Some(cur) = queue.pop() {
            if let Some(indices) = self.patches_by_target.get(&cur) {
                let mut emb_ids = HashSet::new();
                insert_patch_embedded_ids(patches, indices, &mut emb_ids);
                for eid in emb_ids {
                    if expanded.insert(eid.clone()) {
                        queue.push(eid);
                    }
                }
            }
        }
        let max_depth = self.tree_index.ids().count();
        for id in expanded.iter().cloned().collect::<Vec<_>>() {
            let mut cur = id.as_str();
            for _ in 0..max_depth {
                let Some(Some(parent_id)) = self.tree_index.parent_of(cur) else {
                    break;
                };
                expanded.insert(parent_id.to_string());
                cur = parent_id;
            }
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

    fn compact_outputs(&mut self, data: &mut Vec<ConfigValue>, patches: &mut [PatchOptions]) {
        self.data_index.compact(data);
        for (&(p_idx, key), emb_idx) in &mut self.embedded_indexes {
            if emb_idx.has_tombstones()
                && let Some(list) = embedded_list_mut(patches, p_idx, key)
            {
                emb_idx.compact(list);
            }
        }
    }

    fn compact_destination(
        &mut self,
        dest: &Destination,
        data: &mut Vec<ConfigValue>,
        patches: &mut [PatchOptions],
    ) {
        match dest {
            Destination::FileRoot => self.data_index.compact_parent(data, None),
            Destination::FileGroup(g) => self.data_index.compact_parent(data, Some(g)),
            Destination::PatchConfig(p_idx) => {
                if let Some(list) = embedded_list_mut(patches, *p_idx, EmbeddedKey::Config)
                    && let Some(idx) = self
                        .embedded_indexes
                        .get_mut(&(*p_idx, EmbeddedKey::Config))
                {
                    idx.compact_parent(list, None);
                }
            }
            Destination::EmbeddedGroup {
                index,
                key,
                group_id,
            } => {
                if let Some(list) = embedded_list_mut(patches, *index, *key)
                    && let Some(idx) = self.embedded_indexes.get_mut(&(*index, *key))
                {
                    idx.compact_parent(list, Some(group_id));
                }
            }
        }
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
                let JournalRecord::Upsert {
                    parent,
                    position,
                    changes,
                    ..
                } = record
                else {
                    return false;
                };
                let parent_hit = match parent {
                    ParentTarget::Group(g) => {
                        affected_ids.contains(g.as_str())
                            || affected_parents.contains(&Some(g.clone()))
                    }
                    ParentTarget::Root => affected_parents.contains(&None),
                    ParentTarget::Unchanged => {
                        position.is_some()
                            && self
                                .tree_index
                                .parent_of(id)
                                .is_some_and(|p| affected_parents.contains(&p.map(str::to_string)))
                    }
                };
                parent_hit
                    || changes.iter().any(|(k, v)| {
                        k == "config"
                            && matches!(v, ChangeValue::Set(val) if config_value_touches(val, affected_ids))
                    })
            }
        }
    }

    fn ensure_fresh_for_entry(
        &mut self,
        id: &str,
        record: &JournalRecord,
        data: &mut Vec<ConfigValue>,
        patches: &mut [PatchOptions],
    ) {
        if self.needs_rebuild_for(id, record) {
            self.compact_outputs(data, patches);
            *self = Self::build(data, patches);
        }
    }

    fn ensure_fresh_all(&mut self, data: &mut Vec<ConfigValue>, patches: &mut [PatchOptions]) {
        if !matches!(self.dirty, DirtyState::Clean) {
            self.compact_outputs(data, patches);
            *self = Self::build(data, patches);
        }
    }

    #[inline]
    fn has_structural_patch_for(&self, id: &str, patches: &[PatchOptions]) -> bool {
        self.patches_by_target.get(id).is_some_and(|indices| {
            indices
                .iter()
                .any(|&p_idx| is_structural_patch(patches, p_idx))
        })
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
            if patch.insert.is_some()
                || patch
                    .name
                    .as_deref()
                    .is_some_and(|n| tree_entry.spec_name().unwrap_or("") != n)
            {
                continue;
            }
            let map =
                overridden.get_or_insert_with(|| HashMap::with_capacity(patch.overrides.len()));
            for (k, v) in &patch.overrides {
                tree_entry.set_field(k.clone(), v.clone());
                map.insert(k.clone(), p_idx);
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
        any_subtree(options, &|id| {
            (check_data && self.data_index.contains(id))
                || self
                    .embedded_indexes
                    .iter()
                    .any(|(&k, idx)| Some(k) != exclude_embedded && idx.contains(id))
        })
    }

    fn detach_from_owner(
        &mut self,
        owner: EntryOwner,
        id: &str,
        data: &mut Vec<ConfigValue>,
        patches: &mut [PatchOptions],
        deferred: bool,
    ) -> Option<ConfigValue> {
        let do_detach = |idx: &mut TreeIndex, list: &mut Vec<ConfigValue>| {
            if deferred {
                idx.detach_deferred(list, id)
            } else {
                idx.detach(list, id)
            }
            .map(|(e, _, _)| e)
        };
        match owner {
            EntryOwner::Embedded { index, key } => {
                let list = embedded_list_mut(patches, index, key)?;
                do_detach(self.embedded_indexes.get_mut(&(index, key))?, list)
            }
            _ => do_detach(&mut self.data_index, data),
        }
    }
}

fn mount_subtree_owners(
    options: &ConfigValue,
    owner: EntryOwner,
    owners: &mut HashMap<String, EntryOwner>,
    keys: &mut HashMap<String, HashMap<String, usize>>,
) {
    walk_subtree(options, &mut |id| {
        owners.insert(id.to_string(), owner);
        keys.remove(id);
    });
}

fn unmount_subtree_owners(
    options: &ConfigValue,
    owners: &mut HashMap<String, EntryOwner>,
    keys: &mut HashMap<String, HashMap<String, usize>>,
) {
    walk_subtree(options, &mut |id| {
        owners.remove(id);
        keys.remove(id);
    });
}

fn remove_subtree_ids(options: &ConfigValue, ids: &mut HashSet<String>, keep: &HashSet<String>) {
    walk_subtree(options, &mut |id| {
        if !keep.contains(id) {
            ids.remove(id);
        }
    });
}

fn resolve_destination(
    parent: Option<&str>,
    state: &RouteState,
    data: &[ConfigValue],
    patches: &[PatchOptions],
) -> Option<Destination> {
    let Some(parent_id) = parent else {
        return Some(Destination::FileRoot);
    };
    state
        .tree_index
        .get_entry(&state.tree, parent_id)
        .and_then(|e| e.group_members())?;
    match state.index.key(parent_id, "config") {
        EntryOwner::Patch { index } => embedded_list(patches, index, EmbeddedKey::Config)
            .is_some()
            .then_some(Destination::PatchConfig(index)),
        EntryOwner::Embedded { index, key } => {
            let list = embedded_list(patches, index, key)?;
            state
                .embedded_indexes
                .get(&(index, key))?
                .get_entry(list, parent_id)
                .and_then(|e| e.group_members())
                .map(|_| Destination::EmbeddedGroup {
                    index,
                    key,
                    group_id: parent_id.to_string(),
                })
        }
        EntryOwner::File => state
            .data_index
            .get_entry(data, parent_id)
            .and_then(|e| e.group_members())
            .map(|_| Destination::FileGroup(parent_id.to_string())),
    }
}

fn insert_at_destination(
    dest: &Destination,
    options: ConfigValue,
    position: Option<usize>,
    data: &mut Vec<ConfigValue>,
    patches: &mut [PatchOptions],
    state: &mut RouteState,
) -> Option<usize> {
    match dest {
        Destination::FileRoot => state.data_index.place(data, options, None, position).ok(),
        Destination::FileGroup(g) => state
            .data_index
            .place(data, options, Some(g), position)
            .ok(),
        Destination::PatchConfig(p_idx) => {
            let list = embedded_list_mut(patches, *p_idx, EmbeddedKey::Config)?;
            if let Some(idx) = state
                .embedded_indexes
                .get_mut(&(*p_idx, EmbeddedKey::Config))
            {
                idx.place(list, options, None, position).ok()
            } else {
                let pos = position.map_or(list.len(), |p| p.min(list.len()));
                list.insert(pos, options);
                Some(pos)
            }
        }
        Destination::EmbeddedGroup {
            index,
            key,
            group_id,
        } => {
            let list = embedded_list_mut(patches, *index, *key)?;
            state
                .embedded_indexes
                .get_mut(&(*index, *key))?
                .place(list, options, Some(group_id), position)
                .ok()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_container_mutation(
    idx: &mut TreeIndex,
    list: &mut Vec<ConfigValue>,
    id: &str,
    changes: &[(String, ChangeValue)],
    may_change_members: bool,
    record_ids_unconditionally: bool,
    patch_referenced_ids: &HashSet<String>,
    changed_member_ids: &mut HashSet<String>,
) -> (bool, bool, bool) {
    if may_change_members && idx.has_tombstones_in(Some(id)) {
        idx.compact_parent(list, Some(id));
    }
    let Some(entry) = idx.get_entry_mut(list, id) else {
        return (false, false, false);
    };
    let (mut old_touches, mut new_touches, mut had_members) = (false, false, false);
    if may_change_members && let Some(old_m) = entry.group_members() {
        old_touches = any_list(old_m, &|cid| patch_referenced_ids.contains(cid));
        if old_touches || record_ids_unconditionally {
            insert_list_ids(old_m, changed_member_ids);
        }
        idx.unindex_list(old_m, Some(id));
        had_members = true;
    }
    apply_changes(entry, changes, |_| true);
    let mut has_members = false;
    if may_change_members && let Some(new_m) = entry.group_members() {
        new_touches = any_list(new_m, &|cid| patch_referenced_ids.contains(cid));
        if new_touches || record_ids_unconditionally {
            insert_list_ids(new_m, changed_member_ids);
        }
        idx.index_list(new_m, Some(id));
        has_members = true;
    }
    (had_members || has_members, old_touches, new_touches)
}

/// Route a journal to its owners: file-owned changes to `data`, patch-owned ones to `patches`.
pub fn route_journal(
    journal: &Journal,
    data: &[ConfigValue],
    patches: &[PatchOptions],
) -> RouteResult {
    let mut data = data.to_vec();
    let mut patches = patches.to_vec();
    let mut state = RouteState::build(&data, &patches);
    let mut warnings = Vec::new();
    let mut patched = false;

    for (id, record) in journal.entries() {
        state.ensure_fresh_for_entry(id, record, &mut data, &mut patches);
        let owner = state.index.entry(Some(id));
        let embedded = matches!(owner, EntryOwner::Embedded { .. });
        let base_parent = match owner {
            EntryOwner::Embedded { index, .. } => patches.get(index).and_then(|p| p.id.clone()),
            _ => None,
        };

        match record {
            JournalRecord::Remove => {
                let parent_for_dirty = state.tree_index.parent_of(id).flatten().map(str::to_string);
                if embedded {
                    patched = true;
                }
                let detached = state.detach_from_owner(owner, id, &mut data, &mut patches, true);
                let (exclude_emb, check_data) = match owner {
                    EntryOwner::Embedded { index, key } => (Some((index, key)), true),
                    _ => (None, false),
                };
                if let Some(removed) = detached {
                    let has_struct = any_subtree(&removed, &|cid| {
                        state.has_structural_patch_for(cid, &patches)
                    });
                    if !has_struct
                        && !state.subtree_collides_other_containers(
                            &removed,
                            exclude_emb,
                            check_data,
                        )
                    {
                        state.tree_index.detach_deferred(&mut state.tree, id);
                        unmount_subtree_owners(
                            &removed,
                            &mut state.index.owners,
                            &mut state.index.keys,
                        );
                        if embedded {
                            remove_subtree_ids(
                                &removed,
                                &mut state.patch_referenced_ids,
                                &state.patch_target_ids,
                            );
                        }
                    } else {
                        let mut affected = HashSet::from([id.clone()]);
                        insert_subtree_ids(&removed, &mut affected);
                        if let Some(te) = state.tree_index.get_entry(&state.tree, id) {
                            insert_subtree_ids(te, &mut affected);
                        }
                        state.mark_scoped_dirty(affected, [parent_for_dirty], &patches);
                    }
                } else if embedded {
                    state.dirty = DirtyState::Full;
                } else {
                    state.tree_index.detach_deferred(&mut state.tree, id);
                }
                continue;
            }
            JournalRecord::Upsert {
                parent,
                position,
                changes,
                ..
            } => {
                let exists = match owner {
                    EntryOwner::Embedded { index, key } => state
                        .embedded_indexes
                        .get(&(index, key))
                        .is_some_and(|idx| idx.contains(id)),
                    _ => state.data_index.contains(id),
                };

                if !exists {
                    let mut options = ConfigValue::object(vec![(
                        "id".to_string(),
                        ConfigValue::String(id.clone()),
                    )]);
                    apply_changes(&mut options, changes, |_| true);
                    let target_parent = match parent {
                        ParentTarget::Unchanged | ParentTarget::Root => None,
                        ParentTarget::Group(g) => Some(g.as_str()),
                    };
                    let Some(dest) = resolve_destination(target_parent, &state, &data, &patches)
                    else {
                        warnings.push(DiagnosticWarning::new(
                            "cannot place entry %C: group %C not found",
                            vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                        ));
                        continue;
                    };
                    let has_structural = state.has_structural_patch_for(id, &patches)
                        || options.group_members().is_some_and(|cs| {
                            any_list(cs, &|cid| state.patch_target_ids.contains(cid))
                        });
                    let collides = any_subtree(&options, &|cid| state.tree_index.contains(cid));
                    if has_structural || collides {
                        let mut affected = HashSet::new();
                        if !collides {
                            affected.insert(id.clone());
                            insert_subtree_ids(&options, &mut affected);
                            if let Some(tp) = target_parent {
                                affected.insert(tp.to_string());
                            }
                            if let Some(indices) = state.patches_by_target.get(id.as_str()) {
                                insert_patch_embedded_ids(&patches, indices, &mut affected);
                            }
                        }
                        if insert_at_destination(
                            &dest,
                            options,
                            *position,
                            &mut data,
                            &mut patches,
                            &mut state,
                        )
                        .is_some()
                            && dest.is_embedded()
                        {
                            patched = true;
                        }
                        if collides {
                            state.dirty = DirtyState::Full;
                        } else {
                            state.mark_scoped_dirty(
                                affected,
                                [target_parent.map(str::to_string)],
                                &patches,
                            );
                        }
                    } else {
                        state.compact_destination(&dest, &mut data, &mut patches);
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
                                state.apply_non_structural_patches_to(id, &mut tree_copy, &patches);
                            }
                            let _ = state.tree_index.place(
                                &mut state.tree,
                                tree_copy,
                                target_parent,
                                Some(inserted_pos),
                            );
                        }
                    }
                    continue;
                }

                // Partition changes between entry's own container and patch overrides.
                let mut patch_changes: HashMap<usize, Vec<(String, ChangeValue)>> = HashMap::new();
                let mut container_changes = Vec::new();
                for (k, v) in changes {
                    match state.index.key(id, k) {
                        EntryOwner::Patch { index } => patch_changes
                            .entry(index)
                            .or_default()
                            .push((k.clone(), v.clone())),
                        _ => container_changes.push((k.clone(), v.clone())),
                    }
                }

                let may_change_members = container_changes
                    .iter()
                    .any(|(k, _)| k == "config" || k == "name");
                let mut changed_member_ids = HashSet::new();
                let (current_parent, (members_changed, old_touches, new_touches)) = match owner {
                    EntryOwner::Embedded { index, key } => {
                        let pid = state
                            .embedded_indexes
                            .get(&(index, key))
                            .and_then(|idx| idx.parent_of(id))
                            .flatten()
                            .map(str::to_string);
                        let res = if let Some(list) = embedded_list_mut(&mut patches, index, key)
                            && let Some(emb_idx) = state.embedded_indexes.get_mut(&(index, key))
                        {
                            apply_container_mutation(
                                emb_idx,
                                list,
                                id,
                                &container_changes,
                                may_change_members,
                                true,
                                &state.patch_referenced_ids,
                                &mut changed_member_ids,
                            )
                        } else {
                            (false, false, false)
                        };
                        (pid, res)
                    }
                    _ => {
                        let pid = state.data_index.parent_of(id).flatten().map(str::to_string);
                        let record_all = state.patch_referenced_ids.contains(id.as_str());
                        let res = apply_container_mutation(
                            &mut state.data_index,
                            &mut data,
                            id,
                            &container_changes,
                            may_change_members,
                            record_all,
                            &state.patch_referenced_ids,
                            &mut changed_member_ids,
                        );
                        (pid, res)
                    }
                };
                if embedded {
                    patched = true;
                }

                // Apply patch-owned key changes.
                let mut patch_config_changed = false;
                let mut patch_config_affected = HashSet::new();
                for (p_idx, p_changes) in patch_changes {
                    let Some(tp) = patches.get_mut(p_idx) else {
                        continue;
                    };
                    let has_raw_arr = |p: &PatchOptions| matches!(p.get_override("config"), Some(ConfigValue::RawValue(inner)) if inner.as_array().is_some());
                    let had_raw = has_raw_arr(tp);
                    let mut touched_cfg = false;
                    for (k, v) in p_changes {
                        touched_cfg |= k == "config";
                        match v {
                            ChangeValue::Delete => {
                                tp.remove_override(&k);
                            }
                            ChangeValue::Set(val) => tp.set_override(k, val),
                        }
                    }
                    if touched_cfg && (had_raw || has_raw_arr(tp)) {
                        patch_config_changed = true;
                        patch_config_affected.insert(id.clone());
                        if let Some(old_emb) =
                            state.embedded_indexes.remove(&(p_idx, EmbeddedKey::Config))
                        {
                            patch_config_affected.extend(old_emb.ids().cloned());
                        }
                        if let Some(ConfigValue::RawValue(inner)) = tp.get_override("config")
                            && let Some(new_items) = inner.as_array()
                        {
                            insert_list_ids(new_items, &mut patch_config_affected);
                        }
                    }
                    patched = true;
                }

                // Incremental update or deferred scoped reconciliation.
                let name_changed = changes.iter().any(|(k, _)| k == "name");
                if patch_config_changed {
                    if let Some(e) = state.tree_index.get_entry(&state.tree, id) {
                        insert_subtree_ids(e, &mut patch_config_affected);
                    }
                    if let Some(e) = state.data_index.get_entry(&data, id) {
                        insert_subtree_ids(e, &mut patch_config_affected);
                    }
                    state.mark_scoped_dirty(patch_config_affected, [Some(id.clone())], &patches);
                } else if members_changed {
                    if embedded
                        || state.patch_referenced_ids.contains(id.as_str())
                        || old_touches
                        || new_touches
                    {
                        changed_member_ids.insert(id.clone());
                        if let Some(e) = state.tree_index.get_entry(&state.tree, id) {
                            insert_subtree_ids(e, &mut changed_member_ids);
                        }
                        state.mark_scoped_dirty(changed_member_ids, [Some(id.clone())], &patches);
                    } else {
                        state.tree_index.compact_parent(&mut state.tree, Some(id));
                        if let Some(te) = state.tree_index.get_entry_mut(&mut state.tree, id) {
                            if let Some(old) = te.group_members() {
                                state.tree_index.unindex_list(old, Some(id));
                            }
                            apply_changes(te, changes, |_| true);
                            if let Some(new) = te.group_members() {
                                state.tree_index.index_list(new, Some(id));
                            }
                        }
                    }
                } else if name_changed && state.patch_referenced_ids.contains(id.as_str()) {
                    if state.has_structural_patch_for(id, &patches) {
                        let mut affected = HashSet::from([id.clone()]);
                        if let Some(e) = state.tree_index.get_entry(&state.tree, id) {
                            insert_subtree_ids(e, &mut affected);
                        }
                        if let Some(indices) = state.patches_by_target.get(id.as_str()) {
                            insert_patch_embedded_ids(&patches, indices, &mut affected);
                        }
                        state.mark_scoped_dirty(affected, [Some(id.clone())], &patches);
                    } else {
                        let base_entry = match owner {
                            EntryOwner::Embedded { index, key } => {
                                embedded_list(&patches, index, key)
                                    .and_then(|list| {
                                        state
                                            .embedded_indexes
                                            .get(&(index, key))?
                                            .get_entry(list, id)
                                    })
                                    .cloned()
                            }
                            _ => state.data_index.get_entry(&data, id).cloned(),
                        };
                        if let Some(mut next_te) = base_entry {
                            let old_grp = state
                                .tree_index
                                .get_entry(&state.tree, id)
                                .is_some_and(|e| e.spec_name() == Some(GROUP_NAME));
                            state.apply_non_structural_patches_to(id, &mut next_te, &patches);
                            if old_grp || next_te.spec_name() == Some(GROUP_NAME) {
                                let mut affected = HashSet::from([id.clone()]);
                                if let Some(e) = state.tree_index.get_entry(&state.tree, id) {
                                    insert_subtree_ids(e, &mut affected);
                                }
                                insert_subtree_ids(&next_te, &mut affected);
                                state.mark_scoped_dirty(affected, [Some(id.clone())], &patches);
                            } else if let Some(te) =
                                state.tree_index.get_entry_mut(&mut state.tree, id)
                            {
                                *te = next_te;
                            }
                        } else {
                            state.mark_scoped_dirty(HashSet::from([id.clone()]), [], &patches);
                        }
                    }
                }

                // Handle transfer or same-parent sibling reorder.
                let effective_parent = current_parent.or(base_parent);
                let target_parent = parent.as_option().unwrap_or(effective_parent.as_deref());
                let parent_changed = effective_parent.as_deref() != target_parent;
                let pos_changed = if let Some(pos) = *position {
                    state.ensure_fresh_all(&mut data, &mut patches);
                    state.tree_index.compact(&mut state.tree);
                    state.tree_index.position_of(id).is_some_and(|c| pos != c)
                } else {
                    false
                };
                if parent_changed || pos_changed {
                    state.ensure_fresh_all(&mut data, &mut patches);
                    state.compact_outputs(&mut data, &mut patches);
                    state.tree_index.compact(&mut state.tree);

                    let Some(dest) = resolve_destination(target_parent, &state, &data, &patches)
                    else {
                        warnings.push(DiagnosticWarning::new(
                            "cannot transfer entry %C: group %C not found",
                            vec![id.clone(), target_parent.unwrap_or("null").to_string()],
                        ));
                        continue;
                    };
                    let cur_owner = state.index.entry(Some(id));
                    if matches!(cur_owner, EntryOwner::Embedded { .. }) {
                        patched = true;
                    }
                    if let Some(entry) =
                        state.detach_from_owner(cur_owner, id, &mut data, &mut patches, false)
                    {
                        let needs_rebuild =
                            any_subtree(&entry, &|cid| state.patch_target_ids.contains(cid))
                                || state.subtree_collides_other_containers(&entry, None, true);
                        if needs_rebuild {
                            if insert_at_destination(
                                &dest,
                                entry,
                                *position,
                                &mut data,
                                &mut patches,
                                &mut state,
                            )
                            .is_some()
                                && dest.is_embedded()
                            {
                                patched = true;
                            }
                            state.dirty = DirtyState::Full;
                        } else {
                            let tree_copy = entry.clone();
                            if let Some(inserted_pos) = insert_at_destination(
                                &dest,
                                entry,
                                *position,
                                &mut data,
                                &mut patches,
                                &mut state,
                            ) {
                                if dest.is_embedded() {
                                    patched = true;
                                    insert_subtree_ids(&tree_copy, &mut state.patch_referenced_ids);
                                } else if matches!(cur_owner, EntryOwner::Embedded { .. }) {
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

    state.compact_outputs(&mut data, &mut patches);
    for patch in &mut patches {
        patch.overrides.compact();
    }
    RouteResult {
        data,
        patches,
        patched,
        warnings,
    }
}

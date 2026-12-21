use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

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

pub(super) fn embedded_list_indexed<'a>(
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

pub(super) fn embedded_list_mut_indexed<'a>(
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

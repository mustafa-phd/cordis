//! Package manifest validation, dependency updates, and format-preserving serialization.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

/// The dependency fields that an installation reads. `peerDependencies` is not one of them.
pub const FIELDS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];

/// Target dependency section in `package.json`, aligned with [`FIELDS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DependencySection {
    #[default]
    Dependencies,
    DevDependencies,
    OptionalDependencies,
}

impl DependencySection {
    /// Return the O(1) index into [`FIELDS`].
    pub const fn index(self) -> usize {
        match self {
            Self::Dependencies => 0,
            Self::DevDependencies => 1,
            Self::OptionalDependencies => 2,
        }
    }

    /// Return the `package.json` object field name for this section.
    pub const fn field_name(self) -> &'static str {
        FIELDS[self.index()]
    }
}

/// A single dependency addition, update, or removal targeting a specific [`DependencySection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyChange {
    pub name: String,
    pub spec: Option<String>,
    pub section: DependencySection,
}

impl DependencyChange {
    /// Create a change that adds or updates `name` with `spec` in `section`.
    pub fn add(
        name: impl Into<String>,
        spec: impl Into<String>,
        section: DependencySection,
    ) -> Self {
        Self {
            name: name.into(),
            spec: Some(spec.into()),
            section,
        }
    }

    /// Create a change that removes `name` from all dependency sections in [`FIELDS`].
    pub fn remove(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            spec: None,
            section: DependencySection::Dependencies,
        }
    }
}

/// Typed `serde` representation of a JSON manifest value preserving object key order.
///
/// Used both for binary `postcard` transport across the WASM boundary and direct
/// native manifest editing/formatting without `serde_json::Value` round-trips.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ManifestValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<ManifestValue>),
    Object(Vec<(String, ManifestValue)>),
}

impl ManifestValue {
    /// Parse a JSON string directly into a [`ManifestValue`] preserving object key order.
    pub fn parse_json(text: &str) -> Result<Self, ManifestError> {
        #[cfg(not(target_arch = "wasm32"))]
        let parsed: JsonManifestValue = sonic_rs::from_str(text).map_err(ManifestError::Json)?;
        #[cfg(target_arch = "wasm32")]
        let parsed: JsonManifestValue = serde_json::from_str(text).map_err(ManifestError::Json)?;
        Ok(parsed.0)
    }

    /// Returns a reference to the object entries if this value is an object.
    pub fn as_object(&self) -> Option<&[(String, ManifestValue)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    /// Returns a mutable reference to the object entries if this value is an object.
    pub fn as_object_mut(&mut self) -> Option<&mut Vec<(String, ManifestValue)>> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    /// Returns a string slice if this value is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// Looks up a field on an object by key (last occurrence wins, matching JSON semantics).
    pub fn get(&self, key: &str) -> Option<&ManifestValue> {
        self.as_object()?
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    /// Looks up a mutable field on an object by key (last occurrence wins).
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ManifestValue> {
        self.as_object_mut()?
            .iter_mut()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
}

/// Objects at or below this size use a linear deduplication scan to avoid `HashMap` allocation.
#[doc(hidden)]
pub const SMALL_OBJECT_DEDUP_THRESHOLD: usize = 16;

struct JsonManifestValue(ManifestValue);

impl<'de> Deserialize<'de> for JsonManifestValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ManifestVisitor;

        impl<'de> serde::de::Visitor<'de> for ManifestVisitor {
            type Value = JsonManifestValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a valid JSON value")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(JsonManifestValue(ManifestValue::Null))
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(JsonManifestValue(ManifestValue::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(JsonManifestValue(ManifestValue::Int(v)))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                match i64::try_from(v) {
                    Ok(i) => Ok(JsonManifestValue(ManifestValue::Int(i))),
                    Err(_) => Ok(JsonManifestValue(ManifestValue::Float(v as f64))),
                }
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(JsonManifestValue(ManifestValue::Float(v)))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(JsonManifestValue(ManifestValue::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(JsonManifestValue(ManifestValue::String(v)))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(item) = seq.next_element::<JsonManifestValue>()? {
                    items.push(item.0);
                }
                Ok(JsonManifestValue(ManifestValue::Array(items)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut entries: Vec<(String, ManifestValue)> =
                    Vec::with_capacity(map.size_hint().unwrap_or(0));
                let mut index: Option<HashMap<String, usize>> = None;
                while let Some((key, value)) = map.next_entry::<String, JsonManifestValue>()? {
                    if let Some(seen) = index.as_mut() {
                        match seen.entry(key) {
                            Entry::Occupied(entry) => {
                                entries[*entry.get()].1 = value.0;
                            }
                            Entry::Vacant(entry) => {
                                let key_clone = entry.key().clone();
                                entry.insert(entries.len());
                                entries.push((key_clone, value.0));
                            }
                        }
                    } else if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == &key)
                    {
                        *existing = value.0;
                    } else {
                        entries.push((key, value.0));
                        if entries.len() > SMALL_OBJECT_DEDUP_THRESHOLD {
                            let mut seen = HashMap::with_capacity(entries.len() * 2);
                            for (idx, (k, _)) in entries.iter().enumerate() {
                                seen.insert(k.clone(), idx);
                            }
                            index = Some(seen);
                        }
                    }
                }
                Ok(JsonManifestValue(ManifestValue::Object(entries)))
            }
        }

        deserializer.deserialize_any(ManifestVisitor)
    }
}

fn write_json_string(s: &str, out: &mut String) {
    #[cfg(not(target_arch = "wasm32"))]
    let escaped = sonic_rs::to_string(s).expect("JSON string serialization is infallible");
    #[cfg(target_arch = "wasm32")]
    let escaped = serde_json::to_string(s).expect("JSON string serialization is infallible");
    out.push_str(&escaped);
}

/// Change batches at or below this size use a direct linear scan instead of building hash indices.
const SMALL_CHANGES_THRESHOLD: usize = 4;

/// Combined section entry + change count at or below this threshold avoids hash index setup.
const SMALL_INDEXED_WORK_THRESHOLD: usize = 256;

fn write_indent(out: &mut String, indent: &str, depth: usize) {
    for _ in 0..depth {
        out.push_str(indent);
    }
}

fn write_manifest_value(
    value: &ManifestValue,
    indent: &str,
    eol: &str,
    depth: usize,
    out: &mut String,
) {
    match value {
        ManifestValue::Null => out.push_str("null"),
        ManifestValue::Bool(true) => out.push_str("true"),
        ManifestValue::Bool(false) => out.push_str("false"),
        ManifestValue::Int(i) => {
            let _ = write!(out, "{i}");
        }
        ManifestValue::Float(f) => {
            if !f.is_finite() {
                out.push_str("null");
            } else if f.fract() == 0.0 && *f >= -(1i64 << 53) as f64 && *f <= (1i64 << 53) as f64 {
                let _ = write!(out, "{}", *f as i64);
            } else {
                let _ = write!(out, "{f}");
            }
        }
        ManifestValue::String(s) => write_json_string(s, out),
        ManifestValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            out.push_str(eol);
            for (idx, item) in items.iter().enumerate() {
                write_indent(out, indent, depth + 1);
                write_manifest_value(item, indent, eol, depth + 1, out);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push_str(eol);
            }
            write_indent(out, indent, depth);
            out.push(']');
        }
        ManifestValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            // Deduplicate keys (last occurrence wins, keeping first position like JS objects)
            let mut deduped: Vec<(&str, &ManifestValue)> = Vec::with_capacity(entries.len());
            if entries.len() <= SMALL_OBJECT_DEDUP_THRESHOLD {
                for (k, v) in entries {
                    if let Some((_, existing)) = deduped.iter_mut().find(|(ek, _)| *ek == k) {
                        *existing = v;
                    } else {
                        deduped.push((k.as_str(), v));
                    }
                }
            } else {
                let mut seen: HashMap<&str, usize> = HashMap::with_capacity(entries.len());
                for (k, v) in entries {
                    match seen.entry(k.as_str()) {
                        Entry::Occupied(entry) => {
                            deduped[*entry.get()].1 = v;
                        }
                        Entry::Vacant(entry) => {
                            entry.insert(deduped.len());
                            deduped.push((k.as_str(), v));
                        }
                    }
                }
            }
            out.push('{');
            out.push_str(eol);
            for (idx, (k, v)) in deduped.iter().enumerate() {
                write_indent(out, indent, depth + 1);
                write_json_string(k, out);
                out.push_str(": ");
                write_manifest_value(v, indent, eol, depth + 1, out);
                if idx + 1 < deduped.len() {
                    out.push(',');
                }
                out.push_str(eol);
            }
            write_indent(out, indent, depth);
            out.push('}');
        }
    }
}

fn is_scope_first(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'*' | b'~')
}

fn is_scope_rest(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'*' | b'.' | b'_' | b'~')
}

fn is_pkg_first(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'~')
}

fn is_pkg_rest(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Matches `^(?:@[a-z0-9-*~][a-z0-9-*._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$` (case-insensitive).
pub fn is_valid_package_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    let bytes = name.as_bytes();
    let rest = if bytes[0] == b'@' {
        let Some(slash) = bytes.iter().position(|&b| b == b'/') else {
            return false;
        };
        if slash < 2 {
            return false;
        }
        if !is_scope_first(bytes[1]) || !bytes[2..slash].iter().all(|&b| is_scope_rest(b)) {
            return false;
        }
        &bytes[slash + 1..]
    } else {
        bytes
    };
    if rest.is_empty() {
        return false;
    }
    is_pkg_first(rest[0]) && rest[1..].iter().all(|&b| is_pkg_rest(b))
}

/// Validate and normalize dependency change entries.
pub fn normalize_changes(
    entries: Vec<(String, Option<String>)>,
) -> Result<Vec<(String, Option<String>)>, String> {
    let mut result = Vec::with_capacity(entries.len());
    for (name, spec) in entries {
        if !is_valid_package_name(&name) {
            return Err(format!("invalid package name \"{name}\""));
        }
        if let Some(ref s) = spec
            && s.trim().is_empty()
        {
            return Err(format!(
                "invalid spec for \"{name}\", expected a non-empty string or null"
            ));
        }
        result.push((name, spec));
    }
    Ok(result)
}

/// Validate and normalize section-targeted dependency change entries.
pub fn normalize_sectioned_changes(
    entries: Vec<DependencyChange>,
) -> Result<Vec<DependencyChange>, String> {
    let mut result = Vec::with_capacity(entries.len());
    for entry in entries {
        if !is_valid_package_name(&entry.name) {
            return Err(format!("invalid package name \"{}\"", entry.name));
        }
        if let Some(ref s) = entry.spec
            && s.trim().is_empty()
        {
            return Err(format!(
                "invalid spec for \"{}\", expected a non-empty string or null",
                entry.name
            ));
        }
        result.push(entry);
    }
    Ok(result)
}

/// Primary weight approximating ICU `en` collation for ASCII package-name characters:
/// `_-:.@*/~0123456789aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVwWxXyYzZ`.
fn en_primary_weight(c: char) -> u32 {
    match c {
        '_' => 1,
        '-' => 2,
        ':' => 3,
        '.' => 4,
        '@' => 5,
        '*' => 6,
        '/' => 7,
        '~' => 8,
        '0'..='9' => 10 + (c as u32 - '0' as u32),
        'a'..='z' => 30 + (c as u32 - 'a' as u32),
        'A'..='Z' => 30 + (c as u32 - 'A' as u32),
        other => 1000 + (other.to_ascii_lowercase() as u32),
    }
}

/// Tertiary weight: lowercase before uppercase (`a` < `A`) matching `localeCompare(b, 'en')`.
fn en_tertiary_weight(c: char) -> u8 {
    if c.is_ascii_uppercase() { 1 } else { 0 }
}

/// Compare two dependency keys in `en` locale order.
pub fn en_locale_cmp(a: &str, b: &str) -> Ordering {
    let mut ca = a.chars();
    let mut cb = b.chars();
    loop {
        match (ca.next(), cb.next()) {
            (Some(x), Some(y)) => {
                let ord = en_primary_weight(x).cmp(&en_primary_weight(y));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => break,
        }
    }
    for (x, y) in a.chars().zip(b.chars()) {
        let ord = en_tertiary_weight(x).cmp(&en_tertiary_weight(y));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.cmp(b)
}

#[doc(hidden)]
pub fn is_sorted(entries: &[(String, ManifestValue)]) -> bool {
    let mut prev: Option<&str> = None;
    for (key, _) in entries {
        if let Some(p) = prev
            && en_locale_cmp(p, key) == Ordering::Greater
        {
            return false;
        }
        prev = Some(key.as_str());
    }
    true
}

fn obj_remove(entries: &mut Vec<(String, ManifestValue)>, key: &str) {
    entries.retain(|(k, _)| k != key);
}

#[doc(hidden)]
pub fn obj_insert(entries: &mut Vec<(String, ManifestValue)>, key: String, value: ManifestValue) {
    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == &key) {
        *existing = value;
    } else {
        entries.push((key, value));
    }
}

fn ensure_section(
    root: &mut Vec<(String, ManifestValue)>,
    section: DependencySection,
) -> Option<usize> {
    let field = section.field_name();
    obj_insert(root, field.to_string(), ManifestValue::Object(Vec::new()));
    root.iter()
        .rposition(|(k, _)| k == field)
        .filter(|&idx| root[idx].1.as_object().is_some())
}

struct IndexedSection {
    entries: Vec<(String, ManifestValue)>,
    tombstones: Vec<bool>,
    /// Maps each active key to its first occurrence index in `entries`.
    index: HashMap<String, usize>,
    /// Tracks additional occurrence indices when the input section contains duplicate keys.
    duplicate_indices: HashMap<String, Vec<usize>>,
    has_removals: bool,
}

impl IndexedSection {
    fn new(entries: Vec<(String, ManifestValue)>) -> Self {
        let len = entries.len();
        let mut index = HashMap::with_capacity(len);
        let mut duplicate_indices: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, (k, _)) in entries.iter().enumerate() {
            match index.entry(k.clone()) {
                Entry::Occupied(_) => {
                    duplicate_indices.entry(k.clone()).or_default().push(idx);
                }
                Entry::Vacant(entry) => {
                    entry.insert(idx);
                }
            }
        }
        Self {
            entries,
            tombstones: vec![false; len],
            index,
            duplicate_indices,
            has_removals: false,
        }
    }

    fn update_if_present(&mut self, name: &str, spec: &str) -> bool {
        if let Some(&idx) = self.index.get(name) {
            self.entries[idx].1 = ManifestValue::String(spec.to_owned());
            true
        } else {
            false
        }
    }

    fn insert_or_update(&mut self, name: &str, spec: &str) {
        if !self.update_if_present(name, spec) {
            let idx = self.entries.len();
            self.entries
                .push((name.to_owned(), ManifestValue::String(spec.to_owned())));
            self.tombstones.push(false);
            self.index.insert(name.to_owned(), idx);
        }
    }

    fn remove(&mut self, name: &str) {
        if let Some(idx) = self.index.remove(name) {
            self.tombstones[idx] = true;
            self.has_removals = true;
            if let Some(dups) = self.duplicate_indices.remove(name) {
                for dup_idx in dups {
                    self.tombstones[dup_idx] = true;
                }
            }
        }
    }

    fn into_compacted_entries(mut self) -> Vec<(String, ManifestValue)> {
        if self.has_removals {
            let mut idx = 0;
            self.entries.retain(|_| {
                let keep = !self.tombstones[idx];
                idx += 1;
                keep
            });
        }
        self.entries
    }
}

/// Apply the changes directly to a [`ManifestValue`] object. A dependency is updated in every
/// field of `FIELDS` that declares it (`peerDependencies` is omitted), and is added to
/// `dependencies` otherwise. A removed dependency is removed from every field of `FIELDS`.
/// A field whose keys were sorted stays sorted.
pub fn apply_changes(manifest: &mut ManifestValue, changes: &[(String, Option<String>)]) {
    apply_changes_with_default_section(manifest, changes, DependencySection::Dependencies);
}

/// Apply the changes directly to a [`ManifestValue`] object, inserting newly added packages
/// into `default_section` when they are not already declared in any field of [`FIELDS`].
/// A removed dependency is removed from every field of [`FIELDS`], and sorted sections stay sorted.
pub fn apply_changes_with_default_section(
    manifest: &mut ManifestValue,
    changes: &[(String, Option<String>)],
    default_section: DependencySection,
) {
    if changes.is_empty() {
        return;
    }
    let Some(root) = manifest.as_object_mut() else {
        return;
    };

    let (mut section_root_idx, sorted, total_entries) = scan_sections(root);
    let default_idx = default_section.index();

    let use_indexed = changes.len() > SMALL_CHANGES_THRESHOLD
        && total_entries.saturating_add(changes.len()) > SMALL_INDEXED_WORK_THRESHOLD;

    if use_indexed {
        let mut sections = build_indexed_sections(root, section_root_idx);

        for (name, spec) in changes {
            let Some(spec) = spec else {
                for section in sections.iter_mut().flatten() {
                    section.remove(name);
                }
                continue;
            };

            let mut updated = false;
            for section in sections.iter_mut().flatten() {
                if section.update_if_present(name, spec) {
                    updated = true;
                }
            }

            if !updated {
                if sections[default_idx].is_none()
                    && let Some(sec_idx) = ensure_section(root, default_section)
                {
                    section_root_idx[default_idx] = Some(sec_idx);
                    sections[default_idx] = Some(IndexedSection::new(Vec::new()));
                }
                if let Some(target) = sections[default_idx].as_mut() {
                    target.insert_or_update(name, spec);
                }
            }
        }

        commit_indexed_sections(root, section_root_idx, sorted, sections);
    } else {
        for (name, spec) in changes {
            let Some(spec) = spec else {
                for root_idx in section_root_idx.into_iter().flatten() {
                    if let Some(obj) = root[root_idx].1.as_object_mut() {
                        obj_remove(obj, name);
                    }
                }
                continue;
            };

            let mut updated = false;
            for root_idx in section_root_idx.into_iter().flatten() {
                if let Some(obj) = root[root_idx].1.as_object_mut()
                    && let Some((_, existing)) = obj.iter_mut().find(|(k, _)| k == name)
                {
                    *existing = ManifestValue::String(spec.clone());
                    updated = true;
                }
            }

            if !updated {
                if section_root_idx[default_idx].is_none() {
                    section_root_idx[default_idx] = ensure_section(root, default_section);
                }
                if let Some(sec_idx) = section_root_idx[default_idx]
                    && let Some(obj) = root[sec_idx].1.as_object_mut()
                {
                    obj_insert(obj, name.clone(), ManifestValue::String(spec.clone()));
                }
            }
        }

        sort_sections(root, section_root_idx, sorted);
    }
}

/// Apply section-targeted dependency changes directly to a [`ManifestValue`] object.
///
/// Additions and updates write into each change's explicit [`DependencyChange::section`],
/// creating missing sections on demand. Removals (`spec: None`) remove the package from
/// every field of [`FIELDS`] while leaving `peerDependencies` untouched. Sorted sections
/// stay sorted and both indexed and linear fast paths are preserved.
pub fn apply_sectioned_changes(manifest: &mut ManifestValue, changes: &[DependencyChange]) {
    if changes.is_empty() {
        return;
    }
    let Some(root) = manifest.as_object_mut() else {
        return;
    };

    let (mut section_root_idx, sorted, total_entries) = scan_sections(root);

    let use_indexed = changes.len() > SMALL_CHANGES_THRESHOLD
        && total_entries.saturating_add(changes.len()) > SMALL_INDEXED_WORK_THRESHOLD;

    if use_indexed {
        let mut sections = build_indexed_sections(root, section_root_idx);

        for change in changes {
            let Some(ref spec) = change.spec else {
                for section in sections.iter_mut().flatten() {
                    section.remove(&change.name);
                }
                continue;
            };

            let target_idx = change.section.index();
            if sections[target_idx].is_none()
                && let Some(sec_idx) = ensure_section(root, change.section)
            {
                section_root_idx[target_idx] = Some(sec_idx);
                sections[target_idx] = Some(IndexedSection::new(Vec::new()));
            }
            if let Some(target) = sections[target_idx].as_mut() {
                target.insert_or_update(&change.name, spec);
            }
        }

        commit_indexed_sections(root, section_root_idx, sorted, sections);
    } else {
        for change in changes {
            let Some(ref spec) = change.spec else {
                for root_idx in section_root_idx.into_iter().flatten() {
                    if let Some(obj) = root[root_idx].1.as_object_mut() {
                        obj_remove(obj, &change.name);
                    }
                }
                continue;
            };

            let target_idx = change.section.index();
            if section_root_idx[target_idx].is_none() {
                section_root_idx[target_idx] = ensure_section(root, change.section);
            }
            if let Some(sec_idx) = section_root_idx[target_idx]
                && let Some(obj) = root[sec_idx].1.as_object_mut()
            {
                obj_insert(
                    obj,
                    change.name.clone(),
                    ManifestValue::String(spec.clone()),
                );
            }
        }

        sort_sections(root, section_root_idx, sorted);
    }
}

fn scan_sections(root: &[(String, ManifestValue)]) -> ([Option<usize>; 3], [bool; 3], usize) {
    let mut section_root_idx: [Option<usize>; 3] = [None; 3];
    for (idx, (k, _)) in root.iter().enumerate() {
        for (field_idx, &field) in FIELDS.iter().enumerate() {
            if k == field {
                section_root_idx[field_idx] = Some(idx);
            }
        }
    }

    let mut sorted = [false; 3];
    let mut total_entries = 0usize;
    for (i, slot) in section_root_idx.iter_mut().enumerate() {
        if let Some(root_idx) = *slot {
            if let Some(obj) = root[root_idx].1.as_object() {
                sorted[i] = is_sorted(obj);
                total_entries += obj.len();
            } else {
                *slot = None;
            }
        }
    }
    (section_root_idx, sorted, total_entries)
}

fn build_indexed_sections(
    root: &mut [(String, ManifestValue)],
    section_root_idx: [Option<usize>; 3],
) -> [Option<IndexedSection>; 3] {
    let mut sections: [Option<IndexedSection>; 3] = [None, None, None];
    for (i, &slot) in section_root_idx.iter().enumerate() {
        if let Some(root_idx) = slot
            && let Some(obj) = root[root_idx].1.as_object_mut()
        {
            sections[i] = Some(IndexedSection::new(std::mem::take(obj)));
        }
    }
    sections
}

fn commit_indexed_sections(
    root: &mut [(String, ManifestValue)],
    section_root_idx: [Option<usize>; 3],
    sorted: [bool; 3],
    mut sections: [Option<IndexedSection>; 3],
) {
    for (i, slot) in section_root_idx.iter().enumerate() {
        if let (Some(root_idx), Some(section)) = (*slot, sections[i].take())
            && let Some(obj) = root[root_idx].1.as_object_mut()
        {
            let mut entries = section.into_compacted_entries();
            if sorted[i] {
                entries.sort_by(|(a, _), (b, _)| en_locale_cmp(a, b));
            }
            *obj = entries;
        }
    }
}

fn sort_sections(
    root: &mut [(String, ManifestValue)],
    section_root_idx: [Option<usize>; 3],
    sorted: [bool; 3],
) {
    for (i, slot) in section_root_idx.iter().enumerate() {
        if !sorted[i] {
            continue;
        }
        if let Some(root_idx) = *slot
            && let Some(obj) = root[root_idx].1.as_object_mut()
        {
            obj.sort_by(|(a, _), (b, _)| en_locale_cmp(a, b));
        }
    }
}

fn detect_indent(original: &str) -> &str {
    let bytes = original.as_bytes();
    if bytes.is_empty() || (bytes[0] != b'{' && bytes[0] != b'[') {
        return "  ";
    }
    let after_open = if bytes.get(1) == Some(&b'\r') && bytes.get(2) == Some(&b'\n') {
        &original[3..]
    } else if bytes.get(1) == Some(&b'\n') {
        &original[2..]
    } else {
        return "  ";
    };
    let indent_len = after_open
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    if indent_len > 0 {
        &after_open[..indent_len]
    } else {
        "  "
    }
}

/// Error returned when parsing a package manifest fails.
#[derive(Debug)]
pub enum ManifestError {
    #[cfg(not(target_arch = "wasm32"))]
    Json(sonic_rs::Error),
    #[cfg(target_arch = "wasm32")]
    Json(serde_json::Error),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(err) => write!(f, "manifest JSON parse failed: {err}"),
        }
    }
}

impl std::error::Error for ManifestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(err) => Some(err),
        }
    }
}

/// Serialize a [`ManifestValue`] directly to JSON with the indentation and line endings of
/// its original text.
pub fn stringify_manifest(
    manifest: &ManifestValue,
    original: &str,
) -> Result<String, ManifestError> {
    let indent = detect_indent(original);
    let eol = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut out = String::with_capacity(original.len().max(64));
    write_manifest_value(manifest, indent, eol, 0, &mut out);
    if original.ends_with('\n') {
        out.push_str(eol);
    }
    Ok(out)
}

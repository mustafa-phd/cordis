use std::collections::HashMap;

use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Single operation in a [`HeaderPatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderPatchOp {
    /// Replaces all existing values for this header name with a single value.
    Set(String),
    /// Appends a value without removing existing values for this header name.
    Append(String),
    /// Marks a header for removal/omission during merging (mirrors `null`/`undefined` in JS).
    Omit,
}

/// Ordered, case-insensitive HTTP header collection supporting set, append, and explicit
/// omission during config/intercept merging.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderPatch {
    entries: Vec<(String, HeaderPatchOp)>,
}

impl HeaderPatch {
    /// Creates an empty header patch.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Inserts or overrides a header value, replacing any previous values for `name`.
    pub fn set(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.entries
            .push((name.into(), HeaderPatchOp::Set(value.into())));
        self
    }

    /// Appends a header value without removing existing values for `name`.
    pub fn append(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.entries
            .push((name.into(), HeaderPatchOp::Append(value.into())));
        self
    }

    /// Marks a header for removal/omission during merging (mirrors `null`/`undefined` in JS).
    pub fn omit(mut self, name: impl Into<String>) -> Self {
        self.entries.push((name.into(), HeaderPatchOp::Omit));
        self
    }

    /// Inserts an optional header value (`Some` sets, `None` omits).
    pub fn insert(&mut self, name: impl Into<String>, value: Option<String>) {
        let op = match value {
            Some(v) => HeaderPatchOp::Set(v),
            None => HeaderPatchOp::Omit,
        };
        self.entries.push((name.into(), op));
    }

    /// Appends a header value in place without removing existing values for `name`.
    pub fn push_append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.entries
            .push((name.into(), HeaderPatchOp::Append(value.into())));
    }

    /// Returns true if no entries are present.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the raw patch entries in insertion order.
    pub fn entries(&self) -> &[(String, HeaderPatchOp)] {
        &self.entries
    }
}

impl<K, V> FromIterator<(K, V)> for HeaderPatch
where
    K: Into<String>,
    V: Into<Option<String>>,
{
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        Self {
            entries: iter
                .into_iter()
                .map(|(k, v)| {
                    let op = match v.into() {
                        Some(val) => HeaderPatchOp::Set(val),
                        None => HeaderPatchOp::Omit,
                    };
                    (k.into(), op)
                })
                .collect(),
        }
    }
}

#[doc(hidden)]
pub const STACK_HEADER_KEY_LEN: usize = 64;

#[inline]
fn with_lower_header_key<R>(name: &str, f: impl FnOnce(&str) -> R) -> R {
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return f(name);
    }
    let bytes = name.as_bytes();
    if bytes.len() <= STACK_HEADER_KEY_LEN {
        let mut buf = [0u8; STACK_HEADER_KEY_LEN];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        let lower =
            std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII lowercasing preserves UTF-8");
        f(lower)
    } else {
        let lower = name.to_ascii_lowercase();
        f(&lower)
    }
}

type HeaderEntries = HashMap<String, (String, Vec<String>)>;

fn serialize_header_entries<S>(entries: &HeaderEntries, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let mut sorted: Vec<(&String, &(String, Vec<String>))> = entries.iter().collect();
    sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let mut map = serializer.serialize_map(Some(sorted.len()))?;
    for (k, v) in sorted {
        map.serialize_entry(k, v)?;
    }
    map.end()
}

fn deserialize_header_entries<'de, D>(deserializer: D) -> Result<HeaderEntries, D::Error>
where
    D: Deserializer<'de>,
{
    HeaderEntries::deserialize(deserializer)
}

/// Resolved case-insensitive multi-value HTTP header map preserving insertion order
/// per header name and original casing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeaders {
    /// Keyed by lowercase header name -> `(original_name, values)` (values is always non-empty).
    #[serde(
        serialize_with = "serialize_header_entries",
        deserialize_with = "deserialize_header_entries"
    )]
    entries: HeaderEntries,
}

impl HttpHeaders {
    /// Creates an empty header map.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Sets a header (case-insensitively replacing any previous values for `name`).
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        let updated = with_lower_header_key(&name, |lower| {
            if let Some((orig, values)) = self.entries.get_mut(lower) {
                *orig = name.clone();
                values.clear();
                values.push(value.clone());
                true
            } else {
                false
            }
        });
        if !updated {
            let lower = name.to_ascii_lowercase();
            self.entries.insert(lower, (name, vec![value]));
        }
    }

    /// Appends a header value without removing existing values for `name`.
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        let appended = with_lower_header_key(&name, |lower| {
            if let Some((_, values)) = self.entries.get_mut(lower) {
                values.push(value.clone());
                true
            } else {
                false
            }
        });
        if !appended {
            let lower = name.to_ascii_lowercase();
            self.entries.insert(lower, (name, vec![value]));
        }
    }

    /// Builder-style header setter (replaces any previous values for `name`).
    pub fn with(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.set(name, value);
        self
    }

    /// Builder-style header appender (preserves any previous values for `name`).
    pub fn with_append(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.append(name, value);
        self
    }

    /// Removes all values for `name` case-insensitively, returning the first removed value if present.
    pub fn remove(&mut self, name: &str) -> Option<String> {
        with_lower_header_key(name, |lower| {
            self.entries
                .remove(lower)
                .and_then(|(_, values)| values.into_iter().next())
        })
    }

    /// Looks up the first header value case-insensitively in O(1) time.
    pub fn get(&self, name: &str) -> Option<&str> {
        with_lower_header_key(name, |lower| {
            self.entries
                .get(lower)
                .and_then(|(_, values)| values.first().map(String::as_str))
        })
    }

    /// Looks up all header values case-insensitively in O(1) time.
    pub fn get_all(&self, name: &str) -> &[String] {
        with_lower_header_key(name, |lower| {
            self.entries
                .get(lower)
                .map_or(&[][..], |(_, values)| values.as_slice())
        })
    }

    /// Returns true if a header exists (case-insensitive) in O(1) time.
    pub fn contains(&self, name: &str) -> bool {
        with_lower_header_key(name, |lower| self.entries.contains_key(lower))
    }

    /// Returns true if no headers are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of distinct header names stored.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Iterates over all `(original_name, value)` pairs, yielding repeated headers in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .values()
            .flat_map(|(k, values)| values.iter().map(move |v| (k.as_str(), v.as_str())))
    }

    /// Iterates over `(original_name, values)` groups per distinct header name.
    pub fn iter_grouped(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.entries
            .values()
            .map(|(k, values)| (k.as_str(), values.as_slice()))
    }

    /// Converts into a [`HeaderPatch`], emitting `Set` for the first value and `Append`
    /// for subsequent values of each header name in deterministic sorted key order.
    pub fn to_patch(&self) -> HeaderPatch {
        let mut keys: Vec<&String> = self.entries.keys().collect();
        keys.sort_unstable();
        let mut patch = HeaderPatch::new();
        for key in keys {
            if let Some((k, values)) = self.entries.get(key) {
                let mut iter = values.iter();
                if let Some(first) = iter.next() {
                    patch.insert(k.clone(), Some(first.clone()));
                    for extra in iter {
                        patch.push_append(k.clone(), extra.clone());
                    }
                }
            }
        }
        patch
    }
}

/// Applies a single [`HeaderPatch`] onto `headers` in place.
pub(crate) fn apply_header_patch(headers: &mut HttpHeaders, patch: &HeaderPatch) {
    for (key, op) in &patch.entries {
        match op {
            HeaderPatchOp::Set(v) => headers.set(key.clone(), v.clone()),
            HeaderPatchOp::Append(v) => headers.append(key.clone(), v.clone()),
            HeaderPatchOp::Omit => {
                headers.remove(key);
            }
        }
    }
}

/// Merges a sequence of [`HeaderPatch`] sources case-insensitively from lowest to highest
/// precedence, honoring `Set`, `Append`, and `Omit` operations and fast-pathing 0 and 1 sources.
pub fn merge_headers<'a>(sources: impl IntoIterator<Item = &'a HeaderPatch>) -> HttpHeaders {
    let mut non_empty: Vec<&'a HeaderPatch> = Vec::new();
    for src in sources {
        if !src.is_empty() {
            non_empty.push(src);
        }
    }

    if non_empty.is_empty() {
        return HttpHeaders::new();
    }

    if non_empty.len() == 1 {
        let single = non_empty[0];
        if single.entries.len() == 1 {
            let mut result = HttpHeaders::new();
            let (ref k, ref op) = single.entries[0];
            match op {
                HeaderPatchOp::Set(val) => result.set(k.clone(), val.clone()),
                HeaderPatchOp::Append(val) => result.append(k.clone(), val.clone()),
                HeaderPatchOp::Omit => {}
            }
            return result;
        }
    }

    let mut result = HttpHeaders::new();
    for src in non_empty {
        for (key, op) in &src.entries {
            match op {
                HeaderPatchOp::Set(v) => result.set(key.clone(), v.clone()),
                HeaderPatchOp::Append(v) => result.append(key.clone(), v.clone()),
                HeaderPatchOp::Omit => {
                    result.remove(key);
                }
            }
        }
    }
    result
}

use std::collections::HashMap;

use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

// ---------------------------------------------------------------------------
// HeaderPatch & HttpHeaders
// ---------------------------------------------------------------------------

/// Single operation in a [`HeaderPatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderPatchOp {
    Set(String),
    Append(String),
    Omit,
}

/// Ordered, case-insensitive HTTP header collection supporting set, append, and explicit omission.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderPatch {
    entries: Vec<(String, HeaderPatchOp)>,
}

impl HeaderPatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.entries
            .push((name.into(), HeaderPatchOp::Set(value.into())));
        self
    }

    pub fn append(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.entries
            .push((name.into(), HeaderPatchOp::Append(value.into())));
        self
    }

    pub fn omit(mut self, name: impl Into<String>) -> Self {
        self.entries.push((name.into(), HeaderPatchOp::Omit));
        self
    }

    pub fn insert(&mut self, name: impl Into<String>, value: Option<String>) {
        self.entries.push((
            name.into(),
            value.map_or(HeaderPatchOp::Omit, HeaderPatchOp::Set),
        ));
    }

    pub fn push_append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.entries
            .push((name.into(), HeaderPatchOp::Append(value.into())));
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn entries(&self) -> &[(String, HeaderPatchOp)] {
        &self.entries
    }
}

impl<K: Into<String>, V: Into<Option<String>>> FromIterator<(K, V)> for HeaderPatch {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        Self {
            entries: iter
                .into_iter()
                .map(|(k, v)| {
                    (
                        k.into(),
                        v.into().map_or(HeaderPatchOp::Omit, HeaderPatchOp::Set),
                    )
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
        f(std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII lowercasing preserves UTF-8"))
    } else {
        f(&name.to_ascii_lowercase())
    }
}

type HeaderEntries = HashMap<String, (String, Vec<String>)>;

fn serialize_header_entries<S: Serializer>(
    entries: &HeaderEntries,
    s: S,
) -> Result<S::Ok, S::Error> {
    let mut sorted: Vec<_> = entries.iter().collect();
    sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let mut map = s.serialize_map(Some(sorted.len()))?;
    for (k, v) in sorted {
        map.serialize_entry(k, v)?;
    }
    map.end()
}

fn deserialize_header_entries<'de, D: Deserializer<'de>>(d: D) -> Result<HeaderEntries, D::Error> {
    HeaderEntries::deserialize(d)
}

/// Resolved case-insensitive multi-value HTTP header map preserving insertion order and casing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeaders {
    #[serde(
        serialize_with = "serialize_header_entries",
        deserialize_with = "deserialize_header_entries"
    )]
    entries: HeaderEntries,
}

impl HttpHeaders {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let (name, value) = (name.into(), value.into());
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
            self.entries
                .insert(name.to_ascii_lowercase(), (name, vec![value]));
        }
    }

    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let (name, value) = (name.into(), value.into());
        let appended = with_lower_header_key(&name, |lower| {
            if let Some((_, values)) = self.entries.get_mut(lower) {
                values.push(value.clone());
                true
            } else {
                false
            }
        });
        if !appended {
            self.entries
                .insert(name.to_ascii_lowercase(), (name, vec![value]));
        }
    }

    pub fn with(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.set(name, value);
        self
    }

    pub fn with_append(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.append(name, value);
        self
    }

    pub fn remove(&mut self, name: &str) -> Option<String> {
        with_lower_header_key(name, |lower| {
            self.entries
                .remove(lower)
                .and_then(|(_, values)| values.into_iter().next())
        })
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        with_lower_header_key(name, |lower| {
            self.entries
                .get(lower)
                .and_then(|(_, v)| v.first().map(String::as_str))
        })
    }

    pub fn get_all(&self, name: &str) -> &[String] {
        with_lower_header_key(name, |lower| {
            self.entries
                .get(lower)
                .map_or(&[][..], |(_, v)| v.as_slice())
        })
    }

    pub fn contains(&self, name: &str) -> bool {
        with_lower_header_key(name, |lower| self.entries.contains_key(lower))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .values()
            .flat_map(|(k, vals)| vals.iter().map(move |v| (k.as_str(), v.as_str())))
    }

    pub fn iter_grouped(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.entries
            .values()
            .map(|(k, vals)| (k.as_str(), vals.as_slice()))
    }

    pub fn to_patch(&self) -> HeaderPatch {
        let mut keys: Vec<&String> = self.entries.keys().collect();
        keys.sort_unstable();
        let mut patch = HeaderPatch::new();
        for key in keys {
            if let Some((k, values)) = self.entries.get(key)
                && let Some((first, rest)) = values.split_first()
            {
                patch.insert(k.clone(), Some(first.clone()));
                for extra in rest {
                    patch.push_append(k.clone(), extra.clone());
                }
            }
        }
        patch
    }
}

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

/// Merges [`HeaderPatch`] sources case-insensitively from lowest to highest precedence.
pub fn merge_headers<'a>(sources: impl IntoIterator<Item = &'a HeaderPatch>) -> HttpHeaders {
    let mut result = HttpHeaders::new();
    for src in sources {
        if !src.is_empty() {
            apply_header_patch(&mut result, src);
        }
    }
    result
}

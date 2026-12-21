use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Generates a unique monotonic request ID without external dependencies.
pub fn generate_request_id() -> String {
    let seq = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    format!("req-{seq:016x}")
}

const STACK_HEADER_KEY_LEN: usize = 64;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HeaderValues {
    One(String),
    Many(Vec<String>),
}

impl HeaderValues {
    pub(super) fn push(&mut self, value: String) {
        match self {
            Self::One(first) => {
                let first = std::mem::take(first);
                *self = Self::Many(vec![first, value]);
            }
            Self::Many(values) => values.push(value),
        }
    }

    fn as_slice(&self) -> &[String] {
        match self {
            Self::One(v) => std::slice::from_ref(v),
            Self::Many(vs) => vs.as_slice(),
        }
    }
}

/// Case-insensitive HTTP header map preserving multiple values (such as `set-cookie`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    pub(super) entries: HashMap<String, HeaderValues>,
}

impl Headers {
    /// Creates an empty [`Headers`] map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`Headers`] map with at least the specified capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: HashMap::with_capacity(capacity),
        }
    }

    /// Creates a [`Headers`] map from an iterator of `(name, value)` pairs.
    pub fn from_pairs<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let iter = iter.into_iter();
        let mut h = Self::with_capacity(iter.size_hint().0);
        for (k, v) in iter {
            h.append(k, v);
        }
        h
    }

    /// Sets `name` to `value`, replacing any existing values for `name`.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let mut lower = name.into();
        lower.make_ascii_lowercase();
        self.entries.insert(lower, HeaderValues::One(value.into()));
    }

    /// Appends a `(name, value)` entry without removing existing values for `name`.
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let mut lower = name.into();
        lower.make_ascii_lowercase();
        let value = value.into();
        match self.entries.get_mut(&lower) {
            Some(existing) => existing.push(value),
            None => {
                self.entries.insert(lower, HeaderValues::One(value));
            }
        }
    }

    /// Appends a `(name, value)` entry where `lower_name` is already ASCII-lowercase
    /// (for example `ntex::http::header::HeaderName::as_str()`).
    ///
    /// Avoids allocating a duplicate key `String` when appending to an existing header entry.
    #[cfg(any(not(target_arch = "wasm32"), test))]
    pub(crate) fn append_lowercase(&mut self, lower_name: &str, value: impl Into<String>) {
        debug_assert!(
            !lower_name.bytes().any(|b| b.is_ascii_uppercase()),
            "append_lowercase requires an already ASCII-lowercase header name"
        );
        let value = value.into();
        match self.entries.get_mut(lower_name) {
            Some(existing) => existing.push(value),
            None => {
                self.entries
                    .insert(lower_name.to_owned(), HeaderValues::One(value));
            }
        }
    }

    /// Deletes all values for `name`.
    pub fn delete(&mut self, name: &str) {
        with_lower_header_key(name, |lower| {
            self.entries.remove(lower);
        });
    }

    /// Returns whether any value is present for `name`.
    pub fn has(&self, name: &str) -> bool {
        with_lower_header_key(name, |lower| self.entries.contains_key(lower))
    }

    /// Returns a borrowed or comma-joined value for `name` without allocating for single-value headers.
    pub fn get_cow(&self, name: &str) -> Option<Cow<'_, str>> {
        with_lower_header_key(name, |lower| {
            self.entries.get(lower).map(|vals| match vals {
                HeaderValues::One(v) => Cow::Borrowed(v.as_str()),
                HeaderValues::Many(vs) => Cow::Owned(vs.join(", ")),
            })
        })
    }

    /// Returns the combined value for `name` (comma-joined for multiple values, matching Fetch `Headers.get`).
    pub fn get(&self, name: &str) -> Option<String> {
        self.get_cow(name).map(Cow::into_owned)
    }

    /// Returns all `set-cookie` header values in insertion order.
    pub fn get_set_cookie(&self) -> Vec<String> {
        match self.entries.get("set-cookie") {
            Some(HeaderValues::One(v)) => vec![v.clone()],
            Some(HeaderValues::Many(vs)) => vs.clone(),
            None => Vec::new(),
        }
    }

    pub(crate) fn get_all_slice(&self, name: &str) -> &[String] {
        with_lower_header_key(name, |lower| match self.entries.get(lower) {
            Some(vals) => vals.as_slice(),
            None => &[],
        })
    }

    /// Returns an iterator over all `(lowercase_name, value)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().flat_map(|(k, vals)| {
            vals.as_slice()
                .iter()
                .map(move |v| (k.as_str(), v.as_str()))
        })
    }

    /// Returns all entries as a cloned vector of `(name, value)` pairs.
    pub fn to_vec(&self) -> Vec<(String, String)> {
        let mut out = Vec::with_capacity(self.entries.len());
        for (k, v) in self.iter() {
            out.push((k.to_owned(), v.to_owned()));
        }
        out
    }
}

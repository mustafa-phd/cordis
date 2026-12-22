use std::collections::HashMap;
use std::ops::Deref;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::extract::ConfigExtractError;

/// Entry count threshold above which [`ConfigObject`] builds an internal
/// `HashMap<String, usize>` index for O(1) lookups.
const OBJECT_INDEX_THRESHOLD: usize = 8;

/// Insertion-ordered object map backing [`ConfigValue::Object`].
///
/// Small objects (up to 8 entries) avoid allocating a `HashMap` index and use
/// linear scans over the flat `Vec`. Once the entry count exceeds the
/// threshold, an internal `HashMap<String, usize>` index is maintained so
/// lookups, updates, removals, and deep equality run in O(1) average time per
/// key while preserving insertion order.
#[derive(Debug, Clone, Default)]
pub struct ConfigObject {
    entries: Vec<(String, ConfigValue)>,
    index: Option<HashMap<String, usize>>,
}

impl ConfigObject {
    /// Creates an empty [`ConfigObject`].
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            index: None,
        }
    }

    /// Creates an empty [`ConfigObject`] with pre-allocated entry capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            index: None,
        }
    }

    /// Constructs a [`ConfigObject`] from ordered key-value pairs, building
    /// the hash index automatically if the entry count exceeds the threshold.
    pub fn from_entries(entries: Vec<(String, ConfigValue)>) -> Self {
        let mut obj = Self {
            entries,
            index: None,
        };
        if obj.entries.len() > OBJECT_INDEX_THRESHOLD {
            obj.rebuild_index();
        }
        obj
    }

    /// Returns the underlying ordered key-value entries as a slice.
    pub fn as_slice(&self) -> &[(String, ConfigValue)] {
        &self.entries
    }

    /// Consumes the object and returns the underlying ordered entries.
    pub fn into_entries(self) -> Vec<(String, ConfigValue)> {
        self.entries
    }

    /// Returns the number of entries in this object.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if this object has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over entries in insertion order.
    pub fn iter(&self) -> std::slice::Iter<'_, (String, ConfigValue)> {
        self.entries.iter()
    }

    fn rebuild_index(&mut self) {
        let mut map = HashMap::with_capacity(self.entries.len());
        for (pos, (k, _)) in self.entries.iter().enumerate() {
            map.entry(k.clone()).or_insert(pos);
        }
        self.index = Some(map);
    }

    /// Looks up a field value by key in O(1) average time when indexed.
    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        if let Some(ref map) = self.index {
            let &pos = map.get(key)?;
            self.entries.get(pos).map(|(_, v)| v)
        } else {
            self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        }
    }

    /// Looks up a mutable field value by key in O(1) average time when indexed.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
        if let Some(ref map) = self.index {
            let &pos = map.get(key)?;
            self.entries.get_mut(pos).map(|(_, v)| v)
        } else {
            self.entries
                .iter_mut()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
        }
    }

    /// Returns `true` if the object contains a field named `key`.
    pub fn contains_key(&self, key: &str) -> bool {
        if let Some(ref map) = self.index {
            map.contains_key(key)
        } else {
            self.entries.iter().any(|(k, _)| k == key)
        }
    }

    /// Sets `key` to `value`, updating in place if the key already exists or
    /// appending at the end to preserve insertion order.
    pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
        let key = key.into();
        if let Some(ref mut map) = self.index {
            if let Some(&pos) = map.get(&key) {
                self.entries[pos].1 = value;
            } else {
                let pos = self.entries.len();
                map.insert(key.clone(), pos);
                self.entries.push((key, value));
            }
            return;
        }

        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k == &key) {
            *existing = value;
        } else {
            self.entries.push((key, value));
            if self.entries.len() > OBJECT_INDEX_THRESHOLD {
                self.rebuild_index();
            }
        }
    }

    /// Returns `(spec_id, group_members)` in a single pass for unindexed small
    /// objects (`<= 8` entries), or via O(1) indexed lookups for larger objects.
    #[inline]
    pub fn spec_id_and_group_members(&self) -> (Option<&str>, Option<&[ConfigValue]>) {
        if let Some(ref map) = self.index {
            let id = map
                .get("id")
                .and_then(|&pos| self.entries.get(pos))
                .and_then(|(_, v)| v.as_str())
                .filter(|s| !s.is_empty());
            let is_group = map
                .get("name")
                .and_then(|&pos| self.entries.get(pos))
                .and_then(|(_, v)| v.as_str())
                == Some(GROUP_NAME);
            let members = if is_group {
                map.get("config")
                    .and_then(|&pos| self.entries.get(pos))
                    .and_then(|(_, v)| match v {
                        ConfigValue::RawValue(inner) => inner.as_array(),
                        _ => None,
                    })
            } else {
                None
            };
            return (id, members);
        }

        let mut id: Option<&str> = None;
        let mut seen_id = false;
        let mut is_group = false;
        let mut seen_name = false;
        let mut config_members: Option<&[ConfigValue]> = None;
        let mut seen_config = false;

        for (k, v) in &self.entries {
            match k.as_str() {
                "id" if !seen_id => {
                    seen_id = true;
                    if let ConfigValue::String(s) = v
                        && !s.is_empty()
                    {
                        id = Some(s.as_str());
                    }
                }
                "name" if !seen_name => {
                    seen_name = true;
                    is_group = matches!(v, ConfigValue::String(s) if s == GROUP_NAME);
                }
                "config" if !seen_config => {
                    seen_config = true;
                    if let ConfigValue::RawValue(inner) = v {
                        config_members = inner.as_array();
                    }
                }
                _ => {}
            }
        }

        (id, if is_group { config_members } else { None })
    }

    /// Removes `key` from the object, returning its previous value if present
    /// and updating stored index offsets above the removed position.
    pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
        if let Some(ref mut map) = self.index {
            let pos = map.remove(key)?;
            let removed = self.entries.remove(pos).1;
            if self.entries.is_empty() {
                self.index = None;
            } else {
                for (idx, (k, _)) in self.entries.iter().enumerate().skip(pos) {
                    if let Some(slot) = map.get_mut(k) {
                        if *slot > pos {
                            *slot = idx;
                        }
                    } else {
                        map.insert(k.clone(), idx);
                    }
                }
            }
            Some(removed)
        } else {
            let pos = self.entries.iter().position(|(k, _)| k == key)?;
            Some(self.entries.remove(pos).1)
        }
    }

    /// Deserializes this object directly into a typed value without intermediate serialization.
    pub fn extract<T: DeserializeOwned>(&self) -> Result<T, ConfigExtractError> {
        T::deserialize(self)
    }

    /// Looks up `key` in O(1) average time when indexed and deserializes its value into `T`.
    pub fn extract_key<T: DeserializeOwned>(&self, key: &str) -> Result<T, ConfigExtractError> {
        let value = self
            .get(key)
            .ok_or_else(|| ConfigExtractError::missing_key(key))?;
        T::deserialize(value).map_err(|err| err.with_key(key))
    }
}

impl PartialEq for ConfigObject {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        self.entries
            .iter()
            .all(|(k, v)| other.get(k).is_some_and(|ov| deep_equal(v, ov)))
    }
}

impl Deref for ConfigObject {
    type Target = [(String, ConfigValue)];

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl AsRef<[(String, ConfigValue)]> for ConfigObject {
    fn as_ref(&self) -> &[(String, ConfigValue)] {
        &self.entries
    }
}

impl From<Vec<(String, ConfigValue)>> for ConfigObject {
    fn from(entries: Vec<(String, ConfigValue)>) -> Self {
        Self::from_entries(entries)
    }
}

impl FromIterator<(String, ConfigValue)> for ConfigObject {
    fn from_iter<T: IntoIterator<Item = (String, ConfigValue)>>(iter: T) -> Self {
        Self::from_entries(iter.into_iter().collect())
    }
}

impl IntoIterator for ConfigObject {
    type Item = (String, ConfigValue);
    type IntoIter = std::vec::IntoIter<(String, ConfigValue)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<'a> IntoIterator for &'a ConfigObject {
    type Item = &'a (String, ConfigValue);
    type IntoIter = std::slice::Iter<'a, (String, ConfigValue)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl Serialize for ConfigObject {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.entries.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ConfigObject {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let entries = Vec::<(String, ConfigValue)>::deserialize(deserializer)?;
        Ok(Self::from_entries(entries))
    }
}

/// The component name that identifies a group declaration entry.
pub const GROUP_NAME: &str = "@cordisjs/group";

/// A segment in a configuration path (object key or array index).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathSegment {
    Key(String),
    Index(usize),
}

impl PathSegment {
    pub fn as_str_key(&self) -> String {
        match self {
            PathSegment::Key(k) => k.clone(),
            PathSegment::Index(i) => i.to_string(),
        }
    }
}

/// 1-based source location (columns in UTF-16 code units).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub filename: String,
    pub line: usize,
    pub column: usize,
}

/// A structured warning emitted during patching, journaling, or isolation planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticWarning {
    pub format: String,
    pub args: Vec<String>,
}

impl DiagnosticWarning {
    pub fn new(format: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            format: format.into(),
            args,
        }
    }
}

/// Core serializable configuration value used across YAML/JSON AST, journaling,
/// patching, group diffing, and the WASM/postcard host boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConfigValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<ConfigValue>),
    /// Ordered key-value pairs so serialization round-trips preserve key order.
    Object(ConfigObject),
    /// YAML `!!js` expression node (`{ __jsExpr: string }`).
    JsExpr(String),
    /// YAML `!!raw` literal wrapper (`{ __rawValue: value }`).
    RawValue(Box<ConfigValue>),
    /// Ephemeral opaque handle for non-JSON JS host values (functions, symbols, etc.).
    Opaque(u64),
}

impl PartialEq for ConfigValue {
    fn eq(&self, other: &Self) -> bool {
        deep_equal(self, other)
    }
}

impl ConfigValue {
    /// Returns a human-readable type name for schema validation diagnostics.
    pub fn kind(&self) -> &'static str {
        match self {
            ConfigValue::Null => "null",
            ConfigValue::Bool(_) => "boolean",
            ConfigValue::Int(_) | ConfigValue::Float(_) => "number",
            ConfigValue::String(_) => "string",
            ConfigValue::Array(_) => "array",
            ConfigValue::Object(_) => "object",
            ConfigValue::JsExpr(_) => "js_expr",
            ConfigValue::RawValue(_) => "raw_value",
            ConfigValue::Opaque(_) => "opaque",
        }
    }

    /// Constructs a [`ConfigValue::Object`] from any value convertible into [`ConfigObject`].
    pub fn object(entries: impl Into<ConfigObject>) -> Self {
        ConfigValue::Object(entries.into())
    }

    pub fn as_object(&self) -> Option<&[(String, ConfigValue)]> {
        match self {
            ConfigValue::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn as_object_ref(&self) -> Option<&ConfigObject> {
        match self {
            ConfigValue::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut ConfigObject> {
        match self {
            ConfigValue::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[ConfigValue]> {
        match self {
            ConfigValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> {
        match self {
            ConfigValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            ConfigValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        self.as_object_ref()?.get(key)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
        self.as_object_mut()?.get_mut(key)
    }

    pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) {
        if let Some(entries) = self.as_object_mut() {
            entries.insert(key, value);
        }
    }

    pub fn remove_field(&mut self, key: &str) -> Option<ConfigValue> {
        self.as_object_mut()?.remove(key)
    }

    pub fn has_field(&self, key: &str) -> bool {
        self.as_object_ref()
            .is_some_and(|entries| entries.contains_key(key))
    }

    /// Returns the `id` field of a spec object if it is a non-empty string.
    pub fn spec_id(&self) -> Option<&str> {
        self.get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    }

    /// Returns the `name` field of a spec object if it is a string.
    pub fn spec_name(&self) -> Option<&str> {
        self.get("name").and_then(|v| v.as_str())
    }

    /// Returns `(spec_id, group_members)` in a single pass over the object fields.
    #[inline]
    pub fn spec_id_and_group_members(&self) -> (Option<&str>, Option<&[ConfigValue]>) {
        match self.as_object_ref() {
            Some(obj) => obj.spec_id_and_group_members(),
            None => (None, None),
        }
    }

    /// Returns the members slice if this value is a `@cordisjs/group` entry with a `!!raw` array config.
    pub fn group_members(&self) -> Option<&[ConfigValue]> {
        if self.spec_name() != Some(GROUP_NAME) {
            return None;
        }
        match self.get("config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array(),
            _ => None,
        }
    }

    /// Returns a mutable reference to the members vec if this value is a `@cordisjs/group` entry.
    pub fn group_members_mut(&mut self) -> Option<&mut Vec<ConfigValue>> {
        if self.spec_name() != Some(GROUP_NAME) {
            return None;
        }
        match self.get_mut("config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array_mut(),
            _ => None,
        }
    }

    /// Deserializes this configuration value directly into a typed value without intermediate serialization.
    pub fn extract<T: DeserializeOwned>(&self) -> Result<T, ConfigExtractError> {
        T::deserialize(self)
    }

    /// Looks up `key` on an object value (unwrapping any `RawValue` wrapper) in O(1) average time
    /// when indexed and deserializes its value into `T`.
    pub fn extract_key<T: DeserializeOwned>(&self, key: &str) -> Result<T, ConfigExtractError> {
        let mut current = self;
        while let ConfigValue::RawValue(inner) = current {
            current = inner;
        }
        let Some(obj) = current.as_object_ref() else {
            return Err(ConfigExtractError::new(format!(
                "cannot extract key `{key}` from non-object value ({})",
                current.kind()
            )));
        };
        obj.extract_key(key)
    }
}

/// Structural deep equality matching `cosmokit`'s `deepEqual` semantics.
pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
    match (a, b) {
        (ConfigValue::Null, ConfigValue::Null) => true,
        (ConfigValue::Bool(x), ConfigValue::Bool(y)) => x == y,
        (ConfigValue::Int(x), ConfigValue::Int(y)) => x == y,
        (ConfigValue::Float(x), ConfigValue::Float(y)) => {
            if x.is_nan() && y.is_nan() {
                true
            } else {
                x == y
            }
        }
        (ConfigValue::Int(x), ConfigValue::Float(y))
        | (ConfigValue::Float(y), ConfigValue::Int(x)) => (*x as f64) == *y,
        (ConfigValue::String(x), ConfigValue::String(y)) => x == y,
        (ConfigValue::JsExpr(x), ConfigValue::JsExpr(y)) => x == y,
        (ConfigValue::RawValue(x), ConfigValue::RawValue(y)) => deep_equal(x, y),
        (ConfigValue::Opaque(x), ConfigValue::Opaque(y)) => x == y,
        (ConfigValue::Array(xs), ConfigValue::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| deep_equal(x, y))
        }
        (ConfigValue::Object(xs), ConfigValue::Object(ys)) => {
            if xs.len() != ys.len() {
                return false;
            }
            xs.iter()
                .all(|(k, v)| ys.get(k).is_some_and(|yv| deep_equal(v, yv)))
        }
        _ => false,
    }
}

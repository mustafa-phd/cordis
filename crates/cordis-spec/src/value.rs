use std::collections::HashMap;
use std::ops::Deref;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::extract::ConfigExtractError;

const OBJECT_INDEX_THRESHOLD: usize = 8;

/// Insertion-ordered object map backing [`ConfigValue::Object`].
///
/// Uses linear scans for small objects (`<= 8` entries) and maintains an internal
/// `HashMap<String, usize>` index above the threshold for O(1) average lookups.
#[derive(Debug, Clone, Default)]
pub struct ConfigObject {
    entries: Vec<(String, ConfigValue)>,
    index: Option<HashMap<String, usize>>,
}

impl ConfigObject {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            index: None,
        }
    }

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

    pub fn as_slice(&self) -> &[(String, ConfigValue)] {
        &self.entries
    }

    pub fn into_entries(self) -> Vec<(String, ConfigValue)> {
        self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, (String, ConfigValue)> {
        self.entries.iter()
    }

    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut ConfigValue> {
        self.entries.iter_mut().map(|(_, v)| v)
    }

    fn rebuild_index(&mut self) {
        let mut map = HashMap::with_capacity(self.entries.len());
        for (pos, (k, _)) in self.entries.iter().enumerate() {
            map.entry(k.clone()).or_insert(pos);
        }
        self.index = Some(map);
    }

    #[inline]
    fn pos(&self, key: &str) -> Option<usize> {
        match &self.index {
            Some(map) => map.get(key).copied(),
            None => self.entries.iter().position(|(k, _)| k == key),
        }
    }

    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        self.entries.get(self.pos(key)?).map(|(_, v)| v)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
        let pos = self.pos(key)?;
        self.entries.get_mut(pos).map(|(_, v)| v)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.pos(key).is_some()
    }

    pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
        let key = key.into();
        if let Some(pos) = self.pos(&key) {
            self.entries[pos].1 = value;
            return;
        }
        let pos = self.entries.len();
        if let Some(ref mut map) = self.index {
            map.insert(key.clone(), pos);
            self.entries.push((key, value));
        } else {
            self.entries.push((key, value));
            if self.entries.len() > OBJECT_INDEX_THRESHOLD {
                self.rebuild_index();
            }
        }
    }

    /// Returns `(spec_id, group_members)` in a single pass for small objects or O(1) when indexed.
    #[inline]
    pub fn spec_id_and_group_members(&self) -> (Option<&str>, Option<&[ConfigValue]>) {
        if self.index.is_some() {
            let id = self
                .get("id")
                .and_then(ConfigValue::as_str)
                .filter(|s| !s.is_empty());
            let members = (self.get("name").and_then(ConfigValue::as_str) == Some(GROUP_NAME))
                .then(|| match self.get("config") {
                    Some(ConfigValue::RawValue(inner)) => inner.as_array(),
                    _ => None,
                })
                .flatten();
            return (id, members);
        }

        let (mut id, mut seen_id) = (None, false);
        let (mut is_group, mut seen_name) = (false, false);
        let (mut members, mut seen_cfg) = (None, false);

        for (k, v) in &self.entries {
            match k.as_str() {
                "id" if !seen_id => {
                    seen_id = true;
                    id = v.as_str().filter(|s| !s.is_empty());
                }
                "name" if !seen_name => {
                    seen_name = true;
                    is_group = v.as_str() == Some(GROUP_NAME);
                }
                "config" if !seen_cfg => {
                    seen_cfg = true;
                    if let ConfigValue::RawValue(inner) = v {
                        members = inner.as_array();
                    }
                }
                _ => {}
            }
        }
        (id, if is_group { members } else { None })
    }

    pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
        let pos = self.pos(key)?;
        let removed = self.entries.remove(pos).1;
        if let Some(ref mut map) = self.index {
            map.remove(key);
            if self.entries.is_empty() {
                self.index = None;
            } else {
                for (idx, (k, _)) in self.entries.iter().enumerate().skip(pos) {
                    match map.get_mut(k) {
                        Some(slot) if *slot > pos => *slot = idx,
                        Some(_) => {}
                        None => {
                            map.insert(k.clone(), idx);
                        }
                    }
                }
            }
        }
        Some(removed)
    }

    pub fn extract<T: DeserializeOwned>(&self) -> Result<T, ConfigExtractError> {
        T::deserialize(self)
    }

    pub fn extract_key<T: DeserializeOwned>(&self, key: &str) -> Result<T, ConfigExtractError> {
        let value = self
            .get(key)
            .ok_or_else(|| ConfigExtractError::missing_key(key))?;
        T::deserialize(value).map_err(|err| err.with_key(key))
    }
}

impl PartialEq for ConfigObject {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self
                .entries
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
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.entries.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ConfigObject {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<(String, ConfigValue)>::deserialize(deserializer).map(Self::from_entries)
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
    Object(ConfigObject),
    /// YAML `!!js` expression node (`{ __jsExpr: string }`).
    JsExpr(String),
    /// YAML `!!raw` literal wrapper (`{ __rawValue: value }`).
    RawValue(Box<ConfigValue>),
    /// Ephemeral opaque handle for non-JSON JS host values.
    Opaque(u64),
}

impl PartialEq for ConfigValue {
    fn eq(&self, other: &Self) -> bool {
        deep_equal(self, other)
    }
}

impl ConfigValue {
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

    pub fn object(entries: impl Into<ConfigObject>) -> Self {
        ConfigValue::Object(entries.into())
    }

    pub fn as_object(&self) -> Option<&[(String, ConfigValue)]> {
        self.as_object_ref().map(ConfigObject::as_slice)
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
        self.as_object_ref().is_some_and(|e| e.contains_key(key))
    }

    pub fn spec_id(&self) -> Option<&str> {
        self.get("id")
            .and_then(Self::as_str)
            .filter(|s| !s.is_empty())
    }

    pub fn spec_name(&self) -> Option<&str> {
        self.get("name").and_then(Self::as_str)
    }

    #[inline]
    pub fn spec_id_and_group_members(&self) -> (Option<&str>, Option<&[ConfigValue]>) {
        self.as_object_ref()
            .map_or((None, None), ConfigObject::spec_id_and_group_members)
    }

    pub fn group_members(&self) -> Option<&[ConfigValue]> {
        if self.spec_name() != Some(GROUP_NAME) {
            return None;
        }
        match self.get("config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array(),
            _ => None,
        }
    }

    pub fn group_members_mut(&mut self) -> Option<&mut Vec<ConfigValue>> {
        if self.spec_name() != Some(GROUP_NAME) {
            return None;
        }
        match self.get_mut("config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array_mut(),
            _ => None,
        }
    }

    pub fn extract<T: DeserializeOwned>(&self) -> Result<T, ConfigExtractError> {
        T::deserialize(self)
    }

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
        (ConfigValue::Float(x), ConfigValue::Float(y)) => (x.is_nan() && y.is_nan()) || x == y,
        (ConfigValue::Int(x), ConfigValue::Float(y))
        | (ConfigValue::Float(y), ConfigValue::Int(x)) => (*x as f64) == *y,
        (ConfigValue::String(x), ConfigValue::String(y))
        | (ConfigValue::JsExpr(x), ConfigValue::JsExpr(y)) => x == y,
        (ConfigValue::RawValue(x), ConfigValue::RawValue(y)) => deep_equal(x, y),
        (ConfigValue::Opaque(x), ConfigValue::Opaque(y)) => x == y,
        (ConfigValue::Array(xs), ConfigValue::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| deep_equal(x, y))
        }
        (ConfigValue::Object(xs), ConfigValue::Object(ys)) => xs == ys,
        _ => false,
    }
}

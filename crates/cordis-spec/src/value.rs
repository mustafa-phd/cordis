use std::collections::HashMap;
use std::ops::Deref;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::Ser;
use crate::extract::{ConfigExtractError, roundtrip};

const OBJECT_INDEX_THRESHOLD: usize = 8;
pub const GROUP_NAME: &str = "@cordisjs/group";

#[derive(Debug, Clone, Default)]
pub struct ConfigObject {
    entries: Vec<(String, ConfigValue)>,
    index: Option<HashMap<String, usize>>,
}

impl ConfigObject {
    pub fn new() -> Self {
        Self::default()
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
        self.pos(key).map(|p| &self.entries[p].1)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
        self.pos(key).map(|p| &mut self.entries[p].1)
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
        }
        self.entries.push((key, value));
        if self.index.is_none() && self.entries.len() > OBJECT_INDEX_THRESHOLD {
            self.rebuild_index();
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
        let removed = self.entries.remove(self.pos(key)?).1;
        if self.index.take().is_some() && self.entries.len() > OBJECT_INDEX_THRESHOLD {
            self.rebuild_index();
        }
        Some(removed)
    }

    pub fn extract<T: DeserializeOwned>(&self) -> Result<T, ConfigExtractError> {
        roundtrip(&Ser::Obj(self, true))
    }

    pub fn extract_key<T: DeserializeOwned>(&self, key: &str) -> Result<T, ConfigExtractError> {
        let v = self
            .get(key)
            .ok_or_else(|| ConfigExtractError::missing_key(key))?;
        roundtrip(&Ser::Val(v, true)).map_err(|err| err.with_key(key))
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

impl From<Vec<(String, ConfigValue)>> for ConfigObject {
    fn from(entries: Vec<(String, ConfigValue)>) -> Self {
        Self::from_entries(entries)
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
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.entries.serialize(s)
    }
}

impl<'de> Deserialize<'de> for ConfigObject {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Vec::<(String, ConfigValue)>::deserialize(d).map(Self::from_entries)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathSegment {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConfigValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<ConfigValue>),
    Object(ConfigObject),
    JsExpr(String),
    RawValue(Box<ConfigValue>),
    Opaque(u64),
}

impl PartialEq for ConfigValue {
    fn eq(&self, other: &Self) -> bool {
        deep_equal(self, other)
    }
}

macro_rules! variant_access {
    (ref: $($fn:ident => $var:ident : $ret:ty),*; mut: $($mfn:ident => $mvar:ident : $mret:ty),*) => {
        $(pub fn $fn(&self) -> Option<$ret> { match self { Self::$var(v) => Some(v), _ => None } })*
        $(pub fn $mfn(&mut self) -> Option<$mret> { match self { Self::$mvar(v) => Some(v), _ => None } })*
    };
}

impl ConfigValue {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Int(_) | Self::Float(_) => "number",
            Self::String(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
            Self::JsExpr(_) => "js_expr",
            Self::RawValue(_) => "raw_value",
            Self::Opaque(_) => "opaque",
        }
    }

    pub fn object(entries: impl Into<ConfigObject>) -> Self {
        Self::Object(entries.into())
    }

    variant_access!(
        ref: as_object_ref => Object: &ConfigObject, as_array => Array: &[ConfigValue], as_str => String: &str;
        mut: as_object_mut => Object: &mut ConfigObject, as_array_mut => Array: &mut Vec<ConfigValue>
    );

    pub fn as_object(&self) -> Option<&[(String, ConfigValue)]> {
        self.as_object_ref().map(|o| &**o)
    }
    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        self.as_object_ref()?.get(key)
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
        self.as_object_mut()?.get_mut(key)
    }
    pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) {
        if let Some(e) = self.as_object_mut() {
            e.insert(key, value);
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

    pub fn group_members(&self) -> Option<&[ConfigValue]> {
        match self
            .get("config")
            .filter(|_| self.spec_name() == Some(GROUP_NAME))
        {
            Some(Self::RawValue(i)) => i.as_array(),
            _ => None,
        }
    }

    pub fn group_members_mut(&mut self) -> Option<&mut Vec<ConfigValue>> {
        if self.spec_name() != Some(GROUP_NAME) {
            return None;
        }
        match self.get_mut("config") {
            Some(Self::RawValue(i)) => i.as_array_mut(),
            _ => None,
        }
    }

    pub fn extract<T: DeserializeOwned>(&self) -> Result<T, ConfigExtractError> {
        roundtrip(&Ser::Val(self, true))
    }

    pub fn extract_key<T: DeserializeOwned>(&self, key: &str) -> Result<T, ConfigExtractError> {
        let mut cur = self;
        while let Self::RawValue(i) = cur {
            cur = i;
        }
        let err = || {
            ConfigExtractError::new(format!(
                "cannot extract key `{key}` from non-object ({})",
                cur.kind()
            ))
        };
        cur.as_object_ref().ok_or_else(err)?.extract_key(key)
    }
}

pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
    use ConfigValue as V;
    match (a, b) {
        (V::Null, V::Null) => true,
        (V::Bool(x), V::Bool(y)) => x == y,
        (V::Int(x), V::Int(y)) => x == y,
        (V::Float(x), V::Float(y)) => (x.is_nan() && y.is_nan()) || x == y,
        (V::Int(x), V::Float(y)) | (V::Float(y), V::Int(x)) => (*x as f64) == *y,
        (V::String(x), V::String(y)) | (V::JsExpr(x), V::JsExpr(y)) => x == y,
        (V::RawValue(x), V::RawValue(y)) => deep_equal(x, y),
        (V::Opaque(x), V::Opaque(y)) => x == y,
        (V::Array(xs), V::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| deep_equal(x, y))
        }
        (V::Object(xs), V::Object(ys)) => xs == ys,
        _ => false,
    }
}

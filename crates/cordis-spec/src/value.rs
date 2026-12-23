use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;

use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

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
  pub fn from_entries(mut entries: Vec<(String, ConfigValue)>) -> Self {
    if entries.len() <= OBJECT_INDEX_THRESHOLD {
      let mut len = 0;
      for i in 0..entries.len() {
        if let Some(pos) = entries[..len].iter().position(|(k, _)| k == &entries[i].0) {
          entries.swap(pos, i);
        } else {
          if len != i {
            entries.swap(len, i);
          }
          len += 1;
        }
      }
      entries.truncate(len);
      return Self { entries, index: None };
    }
    let mut map = HashMap::with_capacity(entries.len());
    let mut len = 0;
    for i in 0..entries.len() {
      if let Some(&pos) = map.get(&entries[i].0) {
        entries.swap(pos, i);
      } else {
        map.insert(entries[i].0.clone(), len);
        if len != i {
          entries.swap(len, i);
        }
        len += 1;
      }
    }
    entries.truncate(len);
    let index = (entries.len() > OBJECT_INDEX_THRESHOLD).then_some(map);
    Self { entries, index }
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
      map.insert(k.clone(), pos);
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
    let idx = self.pos(key)?;
    let removed = self.entries.swap_remove(idx).1;
    if let Some(ref mut map) = self.index {
      if self.entries.len() <= OBJECT_INDEX_THRESHOLD {
        self.index = None;
      } else {
        map.remove(key);
        if let Some((moved_key, _)) = self.entries.get(idx)
          && let Some(slot) = map.get_mut(moved_key)
        {
          *slot = idx;
        }
      }
    }
    Some(removed)
  }
}

impl PartialEq for ConfigObject {
  fn eq(&self, other: &Self) -> bool {
    self.len() == other.len() && self.entries.iter().all(|(k, v)| other.get(k).is_some_and(|ov| deep_equal(v, ov)))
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
    (ref: $($fn:ident => $var:ident : $ret:ty),*; mut: $($mfn:ident => $mvar:ident : $mret:ty),*; fwd: $($f:ident($($p:tt)*) -> $r:ty { $b:expr })*) => {
        $(pub fn $fn(&self) -> Option<$ret> { match self { Self::$var(v) => Some(v), _ => None } })*
        $(pub fn $mfn(&mut self) -> Option<$mret> { match self { Self::$mvar(v) => Some(v), _ => None } })*
        $(pub fn $f($($p)*) -> $r { $b })*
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
      mut: as_object_mut => Object: &mut ConfigObject, as_array_mut => Array: &mut Vec<ConfigValue>;
      fwd:
          as_object(&self) -> Option<&[(String, ConfigValue)]> { self.as_object_ref().map(|o| &**o) }
          get(&self, key: &str) -> Option<&ConfigValue> { self.as_object_ref()?.get(key) }
          get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> { self.as_object_mut()?.get_mut(key) }
          remove_field(&mut self, key: &str) -> Option<ConfigValue> { self.as_object_mut()?.remove(key) }
          has_field(&self, key: &str) -> bool { self.as_object_ref().is_some_and(|e| e.contains_key(key)) }
          spec_id(&self) -> Option<&str> { self.get("id").and_then(Self::as_str).filter(|s| !s.is_empty()) }
          spec_name(&self) -> Option<&str> { self.get("name").and_then(Self::as_str) }
          set_field(&mut self, key: impl Into<String>, value: ConfigValue) -> () { if let Some(e) = self.as_object_mut() { e.insert(key, value); } }
  );

  pub fn group_members(&self) -> Option<&[ConfigValue]> {
    match (self.spec_name() == Some(GROUP_NAME)).then(|| self.get("config"))?? {
      Self::RawValue(i) => i.as_array(),
      _ => None,
    }
  }
  pub fn group_members_mut(&mut self) -> Option<&mut Vec<ConfigValue>> {
    match (self.spec_name() == Some(GROUP_NAME)).then(|| self.get_mut("config"))?? {
      Self::RawValue(i) => i.as_array_mut(),
      _ => None,
    }
  }

  pub fn from_value<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
    serde_json::from_value(serde_json::to_value(crate::Ser::Val(self))?)
  }

  pub fn to_value<T: Serialize>(value: &T) -> Result<Self, serde_json::Error> {
    let json = serde_json::to_string(value)?;
    serde_json::from_str::<JsonVal>(&json).map(|v| v.0)
  }
}

struct JsonVal(ConfigValue);

impl<'de> Deserialize<'de> for JsonVal {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct JsonValVisitor;
    impl<'de> Visitor<'de> for JsonValVisitor {
      type Value = ConfigValue;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
      }
      fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(ConfigValue::Null)
      }
      fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(ConfigValue::Bool(v))
      }
      fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(ConfigValue::Int(v))
      }
      fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(i64::try_from(v).map_or(ConfigValue::Float(v as f64), ConfigValue::Int))
      }
      fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Ok(ConfigValue::Float(v))
      }
      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(ConfigValue::String(v.to_owned()))
      }
      fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(ConfigValue::String(v))
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(JsonVal(v)) = seq.next_element()? {
          items.push(v);
        }
        Ok(ConfigValue::Array(items))
      }
      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
        while let Some((k, JsonVal(v))) = map.next_entry::<String, JsonVal>()? {
          entries.push((k, v));
        }
        Ok(ConfigValue::Object(ConfigObject::from_entries(entries)))
      }
    }
    d.deserialize_any(JsonValVisitor).map(JsonVal)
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
    (V::Array(xs), V::Array(ys)) => xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| deep_equal(x, y)),
    (V::Object(xs), V::Object(ys)) => xs == ys,
    _ => false,
  }
}

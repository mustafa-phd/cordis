use hashbrown::{DefaultHashBuilder, HashTable};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::hash::BuildHasher;
use std::ops::Deref;

pub mod schema;
pub mod value {
  pub use crate::{ConfigObject, ConfigValue, PathSegment, deep_equal};
}
pub use schema::{CompiledSchema, Field, ObjectBuilder, Schema, SchemaError, SchemaType};

#[inline]
fn hash_key(hasher: &DefaultHashBuilder, key: &str) -> u64 {
  hasher.hash_one(key)
}

#[derive(Debug, Clone, Default)]
pub struct ConfigObject {
  entries: Vec<(String, ConfigValue)>,
  index: HashTable<usize>,
  hasher: DefaultHashBuilder,
}
impl ConfigObject {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn as_slice(&self) -> &[(String, ConfigValue)] {
    &self.entries
  }
  pub fn into_entries(self) -> Vec<(String, ConfigValue)> {
    self.entries
  }
  #[inline]
  pub(crate) fn pos(&self, key: &str) -> Option<usize> {
    let hash = hash_key(&self.hasher, key);
    self.index.find(hash, |&idx| self.entries[idx].0 == key).copied()
  }
  #[inline]
  pub(crate) fn with_entries_like(&self, entries: Vec<(String, ConfigValue)>) -> Self {
    debug_assert_eq!(entries.len(), self.entries.len());
    Self { entries, index: self.index.clone(), hasher: self.hasher.clone() }
  }
  pub(crate) fn with_updates_and_appends(&self, updates: Option<Vec<Option<ConfigValue>>>, appends: Vec<(String, ConfigValue)>) -> Self {
    let mut entries = Vec::with_capacity(self.entries.len() + appends.len());
    match updates {
      Some(slots) => {
        for ((k, v), upd) in self.entries.iter().zip(slots) {
          entries.push((k.clone(), upd.unwrap_or_else(|| v.clone())));
        }
      }
      None => entries.extend_from_slice(&self.entries),
    }
    let hasher = self.hasher.clone();
    let mut index = self.index.clone();
    if !appends.is_empty() {
      index.reserve(appends.len(), |&idx| hash_key(&hasher, &entries[idx].0));
      for (k, v) in appends {
        let hash = hash_key(&hasher, &k);
        let pos = entries.len();
        entries.push((k, v));
        index.insert_unique(hash, pos, |&idx| hash_key(&hasher, &entries[idx].0));
      }
    }
    Self { entries, index, hasher }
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
  pub fn from_entries(mut entries: Vec<(String, ConfigValue)>) -> Self {
    let hasher = DefaultHashBuilder::default();
    let mut index: HashTable<usize> = HashTable::with_capacity(entries.len());
    let mut len = 0;
    for i in 0..entries.len() {
      let hash = hash_key(&hasher, &entries[i].0);
      if let Some(&pos) = index.find(hash, |&idx| entries[idx].0 == entries[i].0) {
        entries.swap(pos, i);
      } else {
        if len != i {
          entries.swap(len, i);
        }
        index.insert_unique(hash, len, |&idx| hash_key(&hasher, &entries[idx].0));
        len += 1;
      }
    }
    entries.truncate(len);
    Self { entries, index, hasher }
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    let hash = hash_key(&self.hasher, &key);
    if let Some(&pos) = self.index.find(hash, |&idx| self.entries[idx].0 == key) {
      self.entries[pos].1 = value;
      return;
    }
    let pos = self.entries.len();
    self.entries.push((key, value));
    self.index.insert_unique(hash, pos, |&idx| hash_key(&self.hasher, &self.entries[idx].0));
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let hash = hash_key(&self.hasher, key);
    let entry = self.index.find_entry(hash, |&idx| self.entries[idx].0 == key).ok()?;
    let (idx, _) = entry.remove();
    let removed = self.entries.swap_remove(idx).1;
    if let Some((moved_key, _)) = self.entries.get(idx) {
      let moved_hash = hash_key(&self.hasher, moved_key);
      let old_pos = self.entries.len();
      if let Some(slot) = self.index.find_mut(moved_hash, |&i| i == old_pos) {
        *slot = idx;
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
}

const I64_MIN_F64: f64 = i64::MIN as f64;
const I64_UPPER_F64: f64 = -I64_MIN_F64;

#[inline]
pub(crate) fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  if f.is_nan() {
    return None;
  }
  if f < I64_MIN_F64 {
    return Some(Ordering::Greater);
  }
  if f >= I64_UPPER_F64 {
    return Some(Ordering::Less);
  }
  let trunc = f.trunc();
  match i.cmp(&(trunc as i64)) {
    Ordering::Equal => 0.0_f64.partial_cmp(&(f - trunc)),
    ord => Some(ord),
  }
}

pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
  use ConfigValue as V;
  match (a, b) {
    (V::Null, V::Null) => true,
    (V::Bool(x), V::Bool(y)) => x == y,
    (V::Int(x), V::Int(y)) => x == y,
    (V::Float(x), V::Float(y)) => (x.is_nan() && y.is_nan()) || x == y,
    (V::Int(x), V::Float(y)) | (V::Float(y), V::Int(x)) => cmp_i64_f64(*x, *y) == Some(Ordering::Equal),
    (V::String(x), V::String(y)) => x == y,
    (V::Array(xs), V::Array(ys)) => xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| deep_equal(x, y)),
    (V::Object(xs), V::Object(ys)) => xs == ys,
    _ => false,
  }
}

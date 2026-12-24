#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::borrow::{Cow, ToOwned};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt::{self, Write as _};
use core::hash::{BuildHasher as _, Hash, Hasher};
use core::mem;
use core::num::NonZeroUsize;
use core::ops::Deref;
use core::ptr;
use core::slice;
use serde::{Deserialize, Serialize};

#[cfg(feature = "std")]
type KeyHasher = std::hash::RandomState;
#[cfg(feature = "std")]
type ValueHasher = std::hash::DefaultHasher;
#[cfg(feature = "std")]
type StrSet<'a> = std::collections::HashSet<&'a str>;
#[cfg(feature = "std")]
type BucketMap = std::collections::HashMap<u64, Vec<usize>>;
#[cfg(feature = "std")]
fn new_bucket_map(cap: usize) -> BucketMap {
  BucketMap::with_capacity(cap)
}

#[cfg(not(feature = "std"))]
#[derive(Debug, Clone, Default)]
struct KeyHasher;
#[cfg(not(feature = "std"))]
impl KeyHasher {
  fn new() -> Self {
    Self
  }
}
#[cfg(not(feature = "std"))]
impl core::hash::BuildHasher for KeyHasher {
  type Hasher = ValueHasher;
  fn build_hasher(&self) -> ValueHasher {
    ValueHasher::new()
  }
}
#[cfg(not(feature = "std"))]
struct ValueHasher(u64);
#[cfg(not(feature = "std"))]
impl ValueHasher {
  fn new() -> Self {
    Self(0xcbf2_9ce4_8422_2325)
  }
}
#[cfg(not(feature = "std"))]
impl Hasher for ValueHasher {
  fn finish(&self) -> u64 {
    self.0
  }
  fn write(&mut self, bytes: &[u8]) {
    for &b in bytes {
      self.0 ^= u64::from(b);
      self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
    }
  }
}
#[cfg(not(feature = "std"))]
type StrSet<'a> = alloc::collections::BTreeSet<&'a str>;
#[cfg(not(feature = "std"))]
type BucketMap = BTreeMap<u64, Vec<usize>>;
#[cfg(not(feature = "std"))]
fn new_bucket_map(_: usize) -> BucketMap {
  BucketMap::new()
}

pub mod value {
  pub use crate::{ConfigObject, ConfigValue, PathSegment, UntaggedConfigValue, UntaggedConfigValueRef, deep_equal};
}
pub mod schema {
  #[doc(hidden)]
  pub const MAX_SCHEMA_DEPTH: usize = 128;
  pub use crate::{ArrayBuilder, Field, ObjectBuilder, SchemaError, SchemaType};
}

const OBJECT_INDEX_THRESHOLD: usize = 12;
const ONE_OF_INDEX_THRESHOLD: usize = 8;
const MAX_PREALLOC_CAPACITY: usize = 256;
const I64_MIN_F64: f64 = i64::MIN as f64;

macro_rules! fwd {
  ($($vis:vis fn $name:ident $(<$($lt:lifetime),*>)? ($($args:tt)*) $(-> $r:ty)? => $body:expr;)+) => {
    $($vis fn $name $(<$($lt),*>)? ($($args)*) $(-> $r)? { $body })+
  };
}
macro_rules! visit_val {
  ($($m:ident($($v:ident: $t:ty)?) => $e:expr;)+) => {
    $(fn $m<E: serde::de::Error>(self $(, $v: $t)?) -> Result<Self::Value, E> { Ok(UntaggedConfigValue($e)) })+
  };
}

#[derive(Debug, Clone)]
struct KeyIndex {
  slots: Vec<Option<NonZeroUsize>>,
  hasher: KeyHasher,
}
impl KeyIndex {
  fn build(entries: &[(String, ConfigValue)]) -> Box<Self> {
    let mut ix = Box::new(Self { slots: Vec::new(), hasher: KeyHasher::new() });
    ix.rebuild(entries);
    ix
  }
  fn find_slot(&self, entries: &[(String, ConfigValue)], key: &str) -> Option<(usize, usize)> {
    let mask = self.slots.len() - 1;
    let mut slot = (self.hasher.hash_one(key) as usize) & mask;
    while let Some(nz) = self.slots[slot] {
      let i = nz.get() - 1;
      if entries[i].0 == key {
        return Some((i, slot));
      }
      slot = (slot + 1) & mask;
    }
    None
  }
  fn insert_slot(&mut self, key: &str, idx: usize) {
    let mask = self.slots.len() - 1;
    let mut slot = (self.hasher.hash_one(key) as usize) & mask;
    while self.slots[slot].is_some() {
      slot = (slot + 1) & mask;
    }
    self.slots[slot] = Some(NonZeroUsize::MIN.saturating_add(idx));
  }
  fn rebuild(&mut self, entries: &[(String, ConfigValue)]) {
    self.slots.clear();
    self.slots.resize((entries.len() * 2).next_power_of_two().max(32), None);
    entries.iter().enumerate().for_each(|(i, (k, _))| self.insert_slot(k, i));
  }
  fn remove_swap(&mut self, entries: &[(String, ConfigValue)], idx: usize, del_slot: usize) {
    let mask = self.slots.len() - 1;
    if idx < entries.len() {
      let old_nz = NonZeroUsize::MIN.saturating_add(entries.len());
      let mut slot = (self.hasher.hash_one(&entries[idx].0) as usize) & mask;
      while let Some(nz) = self.slots[slot] {
        if nz == old_nz {
          self.slots[slot] = Some(NonZeroUsize::MIN.saturating_add(idx));
          break;
        }
        slot = (slot + 1) & mask;
      }
    }
    let (mut hole, mut cur) = (del_slot, (del_slot + 1) & mask);
    while let Some(nz) = self.slots[cur] {
      let ideal = (self.hasher.hash_one(&entries[nz.get() - 1].0) as usize) & mask;
      if cur.wrapping_sub(ideal) & mask >= cur.wrapping_sub(hole) & mask {
        self.slots[hole] = Some(nz);
        hole = cur;
      }
      cur = (cur + 1) & mask;
    }
    self.slots[hole] = None;
  }
}

#[derive(Debug, Clone, Default)]
pub struct ConfigObject {
  entries: Vec<(String, ConfigValue)>,
  index: Option<Box<KeyIndex>>,
}
impl ConfigObject {
  fwd! {
    pub fn new() -> Self => Self::default();
    pub fn into_entries(self) -> Vec<(String, ConfigValue)> => self.entries;
    pub fn as_slice(&self) -> &[(String, ConfigValue)] => &self.entries;
    fn pos(&self, key: &str) -> Option<usize> => match &self.index { None => self.entries.iter().position(|(k, _)| k == key), Some(ix) => ix.find_slot(&self.entries, key).map(|(i, _)| i) };
    pub fn get(&self, key: &str) -> Option<&ConfigValue> => self.pos(key).map(|i| &self.entries[i].1);
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> => self.pos(key).map(|i| &mut self.entries[i].1);
    pub fn contains_key(&self, key: &str) -> bool => self.pos(key).is_some();
    fn from_unique_entries(entries: Vec<(String, ConfigValue)>) -> Self => Self { index: (entries.len() > OBJECT_INDEX_THRESHOLD).then(|| KeyIndex::build(&entries)), entries };
    pub fn from_entries(entries: Vec<(String, ConfigValue)>) -> Self => { let mut o = Self { entries: Vec::with_capacity(entries.len()), index: None }; entries.into_iter().for_each(|(k, v)| o.insert(k, v)); o };
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    if let Some(pos) = self.pos(&key) {
      self.entries[pos].1 = value;
      return;
    }
    let idx = self.entries.len();
    self.entries.push((key, value));
    if self.entries.len() > OBJECT_INDEX_THRESHOLD {
      match &mut self.index {
        Some(ix) if self.entries.len() * 2 <= ix.slots.len() => ix.insert_slot(&self.entries[idx].0, idx),
        Some(ix) => ix.rebuild(&self.entries),
        None => self.index = Some(KeyIndex::build(&self.entries)),
      }
    }
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let (idx, del_slot) = match &self.index {
      None => (self.entries.iter().position(|(k, _)| k == key)?, 0),
      Some(ix) => ix.find_slot(&self.entries, key)?,
    };
    let removed = self.entries.swap_remove(idx).1;
    if self.entries.len() <= OBJECT_INDEX_THRESHOLD {
      self.index = None;
    } else if let Some(ix) = &mut self.index {
      ix.remove_swap(&self.entries, idx, del_slot);
    }
    Some(removed)
  }
}
impl PartialEq for ConfigObject {
  fn eq(&self, other: &Self) -> bool {
    objects_equal(self, other)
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
  type IntoIter = slice::Iter<'a, (String, ConfigValue)>;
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
impl ConfigValue {
  fwd! {
    pub fn object(entries: impl Into<ConfigObject>) -> Self => Self::Object(entries.into());
    pub fn kind(&self) -> &'static str => match self { Self::Null => "null", Self::Bool(_) => "boolean", Self::Int(_) | Self::Float(_) => "number", Self::String(_) => "string", Self::Array(_) => "array", Self::Object(_) => "object" };
    pub fn as_object_ref(&self) -> Option<&ConfigObject> => if let Self::Object(v) = self { Some(v) } else { None };
    pub fn as_object_mut(&mut self) -> Option<&mut ConfigObject> => if let Self::Object(v) = self { Some(v) } else { None };
    pub fn as_object(&self) -> Option<&[(String, ConfigValue)]> => self.as_object_ref().map(|o| &**o);
    pub fn as_array(&self) -> Option<&[ConfigValue]> => if let Self::Array(v) = self { Some(v) } else { None };
    pub fn as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> => if let Self::Array(v) = self { Some(v) } else { None };
    pub fn as_str(&self) -> Option<&str> => if let Self::String(v) = self { Some(v) } else { None };
    pub fn get(&self, key: &str) -> Option<&ConfigValue> => self.as_object_ref()?.get(key);
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> => self.as_object_mut()?.get_mut(key);
    pub fn spec_id(&self) -> Option<&str> => self.get("id").and_then(Self::as_str).filter(|s| !s.is_empty());
    pub fn spec_name(&self) -> Option<&str> => self.get("name").and_then(Self::as_str);
    pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) => if let Some(e) = self.as_object_mut() { e.insert(key, value); };
    pub fn as_untagged(&self) -> UntaggedConfigValueRef<'_> => UntaggedConfigValueRef(self);
  }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UntaggedConfigValueRef<'a>(pub &'a ConfigValue);
impl Serialize for UntaggedConfigValueRef<'_> {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::{SerializeMap as _, SerializeSeq as _};
    match self.0 {
      ConfigValue::Null => s.serialize_unit(),
      ConfigValue::Bool(b) => s.serialize_bool(*b),
      ConfigValue::Int(i) => s.serialize_i64(*i),
      ConfigValue::Float(f) if f.is_finite() => s.serialize_f64(*f),
      ConfigValue::Float(_) => s.serialize_unit(),
      ConfigValue::String(st) => s.serialize_str(st),
      ConfigValue::Array(items) => {
        let mut seq = s.serialize_seq(Some(items.len()))?;
        for item in items {
          seq.serialize_element(&Self(item))?;
        }
        seq.end()
      }
      ConfigValue::Object(obj) => {
        let mut map = s.serialize_map(Some(obj.len()))?;
        for (k, v) in obj {
          map.serialize_entry(k.as_str(), &Self(v))?;
        }
        map.end()
      }
    }
  }
}

#[derive(Debug, Clone, PartialEq)]
pub struct UntaggedConfigValue<const STRICT_KEYS: bool = false>(pub ConfigValue);
impl<const STRICT_KEYS: bool> From<ConfigValue> for UntaggedConfigValue<STRICT_KEYS> {
  fn from(value: ConfigValue) -> Self {
    Self(value)
  }
}
impl<const STRICT_KEYS: bool> Serialize for UntaggedConfigValue<STRICT_KEYS> {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    UntaggedConfigValueRef(&self.0).serialize(s)
  }
}
struct UntaggedSeed<const STRICT_KEYS: bool>(usize);
impl<'de, const STRICT_KEYS: bool> serde::de::DeserializeSeed<'de> for UntaggedSeed<STRICT_KEYS> {
  type Value = UntaggedConfigValue<STRICT_KEYS>;
  fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    deserializer.deserialize_any(self)
  }
}
impl<'de, const STRICT_KEYS: bool> serde::de::Visitor<'de> for UntaggedSeed<STRICT_KEYS> {
  type Value = UntaggedConfigValue<STRICT_KEYS>;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("any config value")
  }
  visit_val! {
    visit_unit() => ConfigValue::Null;
    visit_none() => ConfigValue::Null;
    visit_bool(v: bool) => ConfigValue::Bool(v);
    visit_i64(v: i64) => ConfigValue::Int(v);
    visit_f64(v: f64) => ConfigValue::Float(v);
    visit_str(v: &str) => ConfigValue::String(v.to_owned());
    visit_string(v: String) => ConfigValue::String(v);
  }
  fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
    i64::try_from(v).map(|i| UntaggedConfigValue(ConfigValue::Int(i))).map_err(|_| E::custom(format!("unsigned integer {v} exceeds i64::MAX")))
  }
  fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
    let Some(next_depth) = self.0.checked_sub(1) else {
      return Err(serde::de::Error::custom(format!("config value nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH)));
    };
    let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_PREALLOC_CAPACITY));
    while let Some(v) = seq.next_element_seed(UntaggedSeed::<STRICT_KEYS>(next_depth))? {
      items.push(v.0);
    }
    Ok(UntaggedConfigValue(ConfigValue::Array(items)))
  }
  fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
    let Some(next_depth) = self.0.checked_sub(1) else {
      return Err(serde::de::Error::custom(format!("config value nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH)));
    };
    let mut obj = ConfigObject { entries: Vec::with_capacity(map.size_hint().unwrap_or(0).min(MAX_PREALLOC_CAPACITY)), index: None };
    while let Some(k) = map.next_key::<String>()? {
      if STRICT_KEYS && (k.is_empty() || obj.contains_key(&k)) {
        return Err(serde::de::Error::custom(if k.is_empty() { "empty config field key".into() } else { format!("duplicate config field `{k}`") }));
      }
      obj.insert(k, map.next_value_seed(UntaggedSeed::<STRICT_KEYS>(next_depth))?.0);
    }
    Ok(UntaggedConfigValue(ConfigValue::Object(obj)))
  }
}
impl<'de, const STRICT_KEYS: bool> Deserialize<'de> for UntaggedConfigValue<STRICT_KEYS> {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    use serde::de::DeserializeSeed as _;
    UntaggedSeed::<STRICT_KEYS>(schema::MAX_SCHEMA_DEPTH).deserialize(deserializer)
  }
}

fwd! {
  fn is_whole_f64(f: f64) -> bool => !(I64_MIN_F64..-I64_MIN_F64).contains(&f) || (f as i64) as f64 == f;
  fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> => if f.is_nan() { None } else if f < I64_MIN_F64 { Some(Ordering::Greater) } else if f >= -I64_MIN_F64 { Some(Ordering::Less) } else { let ti = f as i64; match i.cmp(&ti) { Ordering::Equal => 0.0_f64.partial_cmp(&(f - ti as f64)), ord => Some(ord) } };
  fn objects_equal(a: &ConfigObject, b: &ConfigObject) -> bool => { let mut st = Vec::new(); a.len() == b.len() && a.entries.iter().all(|(k, v)| b.get(k).is_some_and(|ov| eq_step(v, ov, &mut st))) && eq_stack(st) };
  pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool => eq_flat(a, b).unwrap_or_else(|| eq_stack(vec![(a, b)]));
  fn val_bit(v: &ConfigValue) -> u8 => match v { ConfigValue::Null => 1, ConfigValue::Bool(_) => 2, ConfigValue::Int(_) | ConfigValue::Float(_) => 4, ConfigValue::String(_) => 8, ConfigValue::Array(_) => 16, ConfigValue::Object(_) => 32 };
  fn err(segs: &[Seg<'_>], message: String) -> SchemaError => SchemaError { path: format_path(segs), message };
  fn num_str(v: &ConfigValue) -> String => match v { ConfigValue::Int(i) => i.to_string(), ConfigValue::Float(f) => f.to_string(), _ => String::new() };
  fn cmp_f64_bound(v: &ConfigValue, b: f64) -> (Option<Ordering>, f64) => (match *v { ConfigValue::Int(i) => cmp_i64_f64(i, b), ConfigValue::Float(f) => f.partial_cmp(&b), _ => None }, b);
  fn cmp_i64_bound(v: &ConfigValue, b: i64) -> (Option<Ordering>, i64) => (match *v { ConfigValue::Int(i) => Some(i.cmp(&b)), ConfigValue::Float(f) => cmp_i64_f64(b, f).map(Ordering::reverse), _ => None }, b);
  fn push_opt(out: &mut Vec<(String, ConfigValue)>, k: &str, v: Option<ConfigValue>) => if let Some(v) = v { out.push((k.into(), v)); };
  fn eq_step<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool => eq_flat(a, b).unwrap_or_else(|| { st.push((a, b)); true });
  fn format_path(segs: &[Seg<'_>]) -> String => { let mut out = String::from("$"); segs.iter().for_each(|&s| match s { Seg::Field(k) => _ = write!(out, ".{k}"), Seg::Index(i) => _ = write!(out, "[{i}]") }); out };
  fn schema_kind_mask(s: &SchemaType, d: usize) -> u8 => if d >= schema::MAX_SCHEMA_DEPTH { 63 } else { match s { SchemaType::Boolean => 2, SchemaType::Number { .. } | SchemaType::Integer { .. } => 4, SchemaType::String { .. } => 8, SchemaType::Array { .. } | SchemaType::BoundedArray { .. } => 16, SchemaType::Object { .. } | SchemaType::Map { .. } => 32, SchemaType::Optional { inner } => 1 | schema_kind_mask(inner, d + 1), SchemaType::Union { variants } => variants.iter().fold(0, |m, v| m | schema_kind_mask(v, d + 1)) } };
}
fn eq_flat(a: &ConfigValue, b: &ConfigValue) -> Option<bool> {
  use ConfigValue as V;
  match (a, b) {
    (V::Null, V::Null) => Some(true),
    (V::Bool(x), V::Bool(y)) => Some(x == y),
    (V::Int(x), V::Int(y)) => Some(x == y),
    (V::Float(x), V::Float(y)) => Some((x.is_nan() && y.is_nan()) || x == y),
    (V::Int(x), V::Float(y)) | (V::Float(y), V::Int(x)) => Some(cmp_i64_f64(*x, *y) == Some(Ordering::Equal)),
    (V::String(x), V::String(y)) => Some(x == y),
    (V::Array(x), V::Array(y)) => (x.len() != y.len() || x.is_empty()).then_some(x.is_empty() && y.is_empty()),
    (V::Object(x), V::Object(y)) => (x.len() != y.len() || x.is_empty()).then_some(x.is_empty() && y.is_empty()),
    _ => Some(false),
  }
}
fn eq_stack<'a>(mut stack: Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  while let Some((a, b)) = stack.pop() {
    if !match (a, b) {
      (ConfigValue::Array(x), ConfigValue::Array(y)) => x.iter().zip(y).all(|(a, b)| eq_step(a, b, &mut stack)),
      (ConfigValue::Object(x), ConfigValue::Object(y)) => x.entries.iter().all(|(k, v)| y.get(k).is_some_and(|ov| eq_step(v, ov, &mut stack))),
      _ => false,
    } {
      return false;
    }
  }
  true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
  Boolean,
  Number { min: Option<f64>, max: Option<f64>, integer: bool },
  String { min_len: Option<usize>, max_len: Option<usize>, one_of: Option<Vec<String>> },
  Array { items: Box<SchemaType>, max_items: Option<usize> },
  Object { fields: BTreeMap<String, Field>, strict: bool },
  Union { variants: Vec<SchemaType> },
  Optional { inner: Box<SchemaType> },
  Map { values: Box<SchemaType> },
  Integer { min: Option<i64>, max: Option<i64> },
  BoundedArray { items: Box<SchemaType>, min_items: Option<usize>, max_items: Option<usize>, unique_items: bool },
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Field {
  pub schema: SchemaType,
  pub required: bool,
  #[serde(default)]
  pub default: Option<ConfigValue>,
  #[serde(default)]
  pub description: Option<String>,
}
impl Field {
  fwd! {
    pub fn new(schema: SchemaType, required: bool) -> Self => Self { schema, required, default: None, description: None };
    pub fn with_default(mut self, default: ConfigValue) -> Self => { self.default = Some(default); self };
  }
}
impl Serialize for Field {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct as _;
    let hr = s.is_human_readable();
    let (ed, es) = (!hr || self.default.is_some(), !hr || self.description.is_some());
    let mut st = s.serialize_struct("Field", 2 + usize::from(ed) + usize::from(es))?;
    st.serialize_field("schema", &self.schema)?;
    st.serialize_field("required", &self.required)?;
    if ed {
      st.serialize_field("default", &self.default)?;
    }
    if es {
      st.serialize_field("description", &self.description)?;
    }
    st.end()
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
  pub path: String,
  pub message: String,
}
impl fmt::Display for SchemaError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}: {}", self.path, self.message)
  }
}
impl core::error::Error for SchemaError {}

#[derive(Debug, Clone)]
pub struct ArrayBuilder {
  items: SchemaType,
  min_items: Option<usize>,
  max_items: Option<usize>,
  unique_items: bool,
}
impl ArrayBuilder {
  fwd! {
    pub fn min_items(mut self, min: usize) -> Self => { self.min_items = Some(min); self };
    pub fn max_items(mut self, max: usize) -> Self => { self.max_items = Some(max); self };
    pub fn unique_items(mut self, unique: bool) -> Self => { self.unique_items = unique; self };
    pub fn build(self) -> SchemaType => if self.min_items.is_none() && !self.unique_items { SchemaType::Array { items: Box::new(self.items), max_items: self.max_items } } else { SchemaType::BoundedArray { items: Box::new(self.items), min_items: self.min_items, max_items: self.max_items, unique_items: self.unique_items } };
  }
}

#[derive(Debug, Clone)]
pub struct ObjectBuilder {
  fields: BTreeMap<String, Field>,
  strict: bool,
  last: Option<String>,
}
impl ObjectBuilder {
  fwd! {
    fn last_field(&mut self) -> Option<&mut Field> => self.last.as_deref().and_then(|k| self.fields.get_mut(k));
    pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self => { self.fields.insert(name.into(), Field::new(schema, required)); self.last = Some(name.into()); self };
    pub fn field_with_default(self, name: &str, schema: SchemaType, default: ConfigValue) -> Self => self.field(name, schema, false).with_default(default);
    pub fn with_default(mut self, default: ConfigValue) -> Self => { if let Some(f) = self.last_field() { f.default = Some(default); } self };
    pub fn with_description(mut self, description: impl Into<String>) -> Self => { if let Some(f) = self.last_field() { f.description = Some(description.into()); } self };
    pub fn lenient(mut self) -> Self => { self.strict = false; self };
    pub fn build(self) -> SchemaType => SchemaType::Object { fields: self.fields, strict: self.strict };
  }
}

#[derive(Clone, Copy)]
enum Seg<'a> {
  Field(&'a str),
  Index(usize),
}

fn check_number<T: fmt::Display>(val: &ConfigValue, min: Option<(Option<Ordering>, T)>, max: Option<(Option<Ordering>, T)>, integer: bool, segs: &[Seg<'_>]) -> Result<(), SchemaError> {
  if let ConfigValue::Float(f) = *val {
    if !f.is_finite() {
      return Err(err(segs, format!("expected finite number, got {f}")));
    } else if integer && !is_whole_f64(f) {
      return Err(err(segs, format!("expected integer, got {f}")));
    } else if integer && !(I64_MIN_F64..-I64_MIN_F64).contains(&f) {
      return Err(err(segs, format!("{f} is outside 64-bit signed integer range")));
    }
  }
  for (bound, bad, label, kind) in [(min, Ordering::Less, "below the minimum", "minimum"), (max, Ordering::Greater, "above the maximum", "maximum")] {
    if let Some((ord, m)) = bound {
      if ord == Some(bad) {
        return Err(err(segs, format!("{} is {label} {m}", num_str(val))));
      } else if ord.is_none() {
        return Err(err(segs, format!("invalid {kind} bound {m}")));
      }
    }
  }
  Ok(())
}

type FieldSetCache<'a> = Vec<(&'a BTreeMap<String, Field>, Option<StrSet<'a>>)>;
#[derive(Default)]
struct EvalCtx<'a> {
  segs: Vec<Seg<'a>>,
  one_of: Vec<(&'a [String], Option<StrSet<'a>>)>,
  field_sets: FieldSetCache<'a>,
}
fn check_one_of<'a>(cache: &mut Vec<(&'a [String], Option<StrSet<'a>>)>, a: &'a [String], s: &str) -> bool {
  if a.len() <= ONE_OF_INDEX_THRESHOLD {
    return a.iter().any(|x| x == s);
  }
  if let Some((_, slot)) = cache.iter_mut().find(|(k, _)| ptr::eq(*k, a)) {
    return slot.get_or_insert_with(|| a.iter().map(String::as_str).collect()).contains(s);
  }
  if cache.len() < 16 {
    cache.push((a, None));
  }
  a.iter().any(|x| x == s)
}
fn find_unknown_field<'a>(cache: &mut FieldSetCache<'a>, fields: &'a BTreeMap<String, Field>, entries: &'a ConfigObject) -> Option<&'a str> {
  if fields.len() > OBJECT_INDEX_THRESHOLD {
    if let Some((_, slot)) = cache.iter_mut().find(|(k, _)| ptr::eq(*k, fields)) {
      let set = slot.get_or_insert_with(|| fields.keys().map(String::as_str).collect());
      return entries.iter().find_map(|(u, _)| (!set.contains(u.as_str())).then_some(u.as_str()));
    }
    if entries.len() > OBJECT_INDEX_THRESHOLD {
      let set: StrSet<'a> = fields.keys().map(String::as_str).collect();
      let unknown = entries.iter().find_map(|(u, _)| (!set.contains(u.as_str())).then_some(u.as_str()));
      if cache.len() < 16 {
        cache.push((fields, Some(set)));
      }
      return unknown;
    }
    if cache.len() < 16 {
      cache.push((fields, None));
    }
  }
  entries.iter().find_map(|(u, _)| (!fields.contains_key(u)).then_some(u.as_str()))
}

fn hash_config_value(v: &ConfigValue, h: &mut ValueHasher, d: usize) {
  use ConfigValue as V;
  if d >= schema::MAX_SCHEMA_DEPTH {
    val_bit(v).hash(h);
    return;
  }
  match v {
    V::Null => 0u8.hash(h),
    V::Bool(b) => {
      1u8.hash(h);
      b.hash(h);
    }
    V::Int(i) => {
      2u8.hash(h);
      i.hash(h);
    }
    V::Float(f) if f.is_nan() => 3u8.hash(h),
    V::Float(f) if (I64_MIN_F64..-I64_MIN_F64).contains(f) && (*f as i64) as f64 == *f => {
      2u8.hash(h);
      (*f as i64).hash(h);
    }
    V::Float(f) => {
      4u8.hash(h);
      (if *f == 0.0 { 0.0_f64.to_bits() } else { f.to_bits() }).hash(h);
    }
    V::String(s) => {
      5u8.hash(h);
      s.hash(h);
    }
    V::Array(items) => {
      6u8.hash(h);
      items.len().hash(h);
      for item in items {
        hash_config_value(item, h, d + 1);
      }
    }
    V::Object(obj) => {
      7u8.hash(h);
      obj.len().hash(h);
      let mut acc = 0u64;
      for (k, val) in obj {
        let mut eh = ValueHasher::new();
        k.hash(&mut eh);
        hash_config_value(val, &mut eh, d + 1);
        acc ^= eh.finish();
      }
      acc.hash(h);
    }
  }
}

fn find_duplicate_item(items: &[ConfigValue]) -> Option<(usize, usize)> {
  if items.len() <= 1 {
    return None;
  }
  if items.len() <= 16 {
    for i in 1..items.len() {
      for j in 0..i {
        if deep_equal(&items[j], &items[i]) {
          return Some((j, i));
        }
      }
    }
    return None;
  }
  let mut buckets = new_bucket_map(items.len());
  for (i, item) in items.iter().enumerate() {
    let mut h = ValueHasher::new();
    hash_config_value(item, &mut h, 0);
    let bucket = buckets.entry(h.finish()).or_default();
    if let Some(&first) = bucket.iter().find(|&&j| deep_equal(&items[j], item)) {
      return Some((first, i));
    }
    bucket.push(i);
  }
  None
}

#[derive(Clone, Copy)]
struct ArrayRules {
  min: Option<usize>,
  max: Option<usize>,
  unique: bool,
}

fn eval_array<'a, const RESOLVE: bool>(
  items: &'a SchemaType, rules: ArrayRules, arr: &'a [ConfigValue], val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  if let Some(m) = rules.min
    && arr.len() < m
  {
    return Err(err(&ctx.segs, format!("fewer than {m} items")));
  }
  if let Some(m) = rules.max
    && arr.len() > m
  {
    return Err(err(&ctx.segs, format!("more than {m} items")));
  }
  let mut out: Option<Vec<ConfigValue>> = None;
  for (i, item) in arr.iter().enumerate() {
    let res = eval_at::<RESOLVE>(Seg::Index(i), items, item, ctx, d + 1)?;
    if let Some(vec) = &mut out {
      vec.push(res.into_owned());
    } else if let Cow::Owned(u) = res {
      let mut vec = Vec::with_capacity(arr.len());
      vec.extend_from_slice(&arr[..i]);
      vec.push(u);
      out = Some(vec);
    }
  }
  if rules.unique
    && let Some((first, dup)) = find_duplicate_item(out.as_deref().unwrap_or(arr))
  {
    return Err(err(&ctx.segs, format!("duplicate item at index {dup} (matches index {first})")));
  }
  Ok(out.map_or(Cow::Borrowed(val), |a| Cow::Owned(ConfigValue::Array(a))))
}

fn resolve_default<'a>(k: &'a str, f: &'a Field, def: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<ConfigValue, SchemaError> {
  eval_at::<true>(Seg::Field(k), &f.schema, def, ctx, d).map(Cow::into_owned)
}
fn eval_at<'a, const RESOLVE: bool>(seg: Seg<'a>, schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  ctx.segs.push(seg);
  let res = eval::<RESOLVE>(schema, val, ctx, d);
  ctx.segs.pop();
  res
}

fn eval_object<'a, const RESOLVE: bool>(
  fields: &'a BTreeMap<String, Field>, strict: bool, entries: &'a ConfigObject, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let (mut updates, mut appends) = (Vec::new(), Vec::new());
  let mut matched = 0usize;
  for (k, f) in fields {
    match if matched < entries.len() { entries.pos(k) } else { None } {
      Some(i) => {
        matched += 1;
        if let Cow::Owned(u) = eval_at::<RESOLVE>(Seg::Field(k), &f.schema, &entries.entries[i].1, ctx, d + 1)? {
          updates.push((i, u));
        }
      }
      None if RESOLVE && let Some(def) = &f.default => appends.push((k.as_str(), resolve_default(k, f, def, ctx, d + 1)?)),
      None if f.required => return Err(err(&ctx.segs, format!("missing required field \"{k}\""))),
      None => {}
    }
  }
  if strict
    && matched != entries.len()
    && let Some(u) = find_unknown_field(&mut ctx.field_sets, fields, entries)
  {
    return Err(err(&ctx.segs, format!("unknown field \"{u}\"")));
  }
  if updates.is_empty() && appends.is_empty() {
    return Ok(Cow::Borrowed(val));
  }
  let mut out = Vec::with_capacity(entries.len() + appends.len());
  if updates.is_empty() {
    out.extend_from_slice(&entries.entries);
  } else {
    updates.sort_unstable_by_key(|(i, _)| *i);
    let mut upd = updates.into_iter().peekable();
    for (i, (k, v)) in entries.entries.iter().enumerate() {
      let val = upd.next_if(|(idx, _)| *idx == i).map_or_else(|| v.clone(), |(_, u)| u);
      out.push((k.clone(), val));
    }
  }
  out.extend(appends.into_iter().map(|(k, v)| (k.to_owned(), v)));
  Ok(Cow::Owned(ConfigValue::Object(ConfigObject::from_unique_entries(out))))
}

fn eval_union<'a, const RESOLVE: bool>(variants: &'a [SchemaType], v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let (vbit, mut sub) = (val_bit(v), Vec::new());
  for var in variants {
    if (schema_kind_mask(var, 0) & vbit) == 0 {
      continue;
    }
    sub.clear();
    mem::swap(&mut ctx.segs, &mut sub);
    let res = eval::<RESOLVE>(var, v, ctx, d + 1);
    mem::swap(&mut ctx.segs, &mut sub);
    if let Ok(ok) = res {
      return Ok(ok);
    }
  }
  let (mut base, mut reasons) = (None, Vec::with_capacity(variants.len()));
  for var in variants {
    sub.clear();
    mem::swap(&mut ctx.segs, &mut sub);
    let res = eval::<RESOLVE>(var, v, ctx, d + 1);
    mem::swap(&mut ctx.segs, &mut sub);
    if let Err(e) = res {
      reasons.push(if e.path == "$" { e.message } else { format!("{}{}: {}", base.get_or_insert_with(|| format_path(&ctx.segs)), &e.path[1..], e.message) });
    }
  }
  let s = if reasons.is_empty() { String::new() } else { format!(" ({})", reasons.join("; ")) };
  Err(err(&ctx.segs, format!("no union variant matched a {}{s}", v.kind())))
}

fn eval<'a, const RESOLVE: bool>(schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  use ConfigValue as V;
  if d >= schema::MAX_SCHEMA_DEPTH {
    return Err(err(&ctx.segs, format!("schema validation nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH)));
  }
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
      check_number(val, min.map(|b| cmp_f64_bound(val, b)), max.map(|b| cmp_f64_bound(val, b)), *integer, &ctx.segs).map(|()| Cow::Borrowed(val))
    }
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => {
      check_number(val, min.map(|b| cmp_i64_bound(val, b)), max.map(|b| cmp_i64_bound(val, b)), true, &ctx.segs).map(|()| Cow::Borrowed(val))
    }
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      if min_len.is_some() || max_len.is_some() {
        let len = if s.is_ascii() { s.len() } else { s.chars().count() };
        if min_len.is_some_and(|m| len < m) {
          return Err(err(&ctx.segs, format!("string shorter than {} chars", min_len.unwrap_or(0))));
        } else if max_len.is_some_and(|m| len > m) {
          return Err(err(&ctx.segs, format!("string longer than {} chars", max_len.unwrap_or(0))));
        }
      }
      if one_of.as_ref().is_some_and(|a| !check_one_of(&mut ctx.one_of, a, s)) {
        return Err(err(&ctx.segs, format!("value must be one of {:?}", one_of.as_deref().unwrap_or(&[]))));
      }
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => eval_array::<RESOLVE>(items, ArrayRules { min: None, max: *max_items, unique: false }, arr, val, ctx, d),
    (SchemaType::BoundedArray { items, min_items, max_items, unique_items }, V::Array(arr)) => {
      eval_array::<RESOLVE>(items, ArrayRules { min: *min_items, max: *max_items, unique: *unique_items }, arr, val, ctx, d)
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => eval_object::<RESOLVE>(fields, *strict, entries, val, ctx, d),
    (SchemaType::Map { values }, V::Object(entries)) => {
      let mut out: Option<Vec<(String, ConfigValue)>> = None;
      for (i, (k, v)) in entries.iter().enumerate() {
        let res = eval_at::<RESOLVE>(Seg::Field(k), values, v, ctx, d + 1)?;
        if let Some(vec) = &mut out {
          vec.push((k.clone(), res.into_owned()));
        } else if let Cow::Owned(u) = res {
          let mut vec = Vec::with_capacity(entries.len());
          vec.extend_from_slice(&entries[..i]);
          vec.push((k.clone(), u));
          out = Some(vec);
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
    }
    (SchemaType::Optional { inner }, v) => eval::<RESOLVE>(inner, v, ctx, d + 1),
    (SchemaType::Union { variants }, v) => eval_union::<RESOLVE>(variants, v, ctx, d),
    (_, got) => Err(err(&ctx.segs, format!("expected {}, got {}", schema.name(), got.kind()))),
  }
}

impl SchemaType {
  fwd! {
    pub fn array(items: SchemaType) -> ArrayBuilder => ArrayBuilder { items, min_items: None, max_items: None, unique_items: false };
    pub fn object() -> ObjectBuilder => ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None };
    pub fn name(&self) -> &'static str => match self { Self::Boolean => "boolean", Self::Number { .. } | Self::Integer { .. } => "number", Self::String { .. } => "string", Self::Array { .. } | Self::BoundedArray { .. } => "array", Self::Object { .. } => "object", Self::Union { .. } => "union", Self::Optional { .. } => "optional", Self::Map { .. } => "map" };
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> => eval::<false>(self, value, &mut EvalCtx::default(), 0).map(|_| ());
    pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> => eval::<true>(self, value, &mut EvalCtx::default(), 0).map(Cow::into_owned);
    pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue => { let mut e = vec![("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into()))]; push_opt(&mut e, "title", title.map(|s| ConfigValue::String(s.into()))); push_opt(&mut e, "description", description.map(|s| ConfigValue::String(s.into()))); self.write_json_schema(0, &mut e); ConfigValue::object(e) };
    pub fn to_json_schema_document(&self, title: Option<&str>, description: Option<&str>) -> UntaggedConfigValue => UntaggedConfigValue(self.to_json_schema(title, description));
  }
  fn write_json_schema(&self, depth: usize, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    if depth >= schema::MAX_SCHEMA_DEPTH {
      return;
    }
    let (int_len, ty) = (|n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX)), |s: &str| V::String(s.into()));
    let node = |s: &Self| {
      let mut e = Vec::new();
      s.write_json_schema(depth + 1, &mut e);
      V::object(e)
    };
    let type_name = match self {
      Self::Union { .. } | Self::Optional { .. } => None,
      Self::Number { integer: true, .. } | Self::Integer { .. } => Some("integer"),
      Self::Map { .. } => Some("object"),
      _ => Some(self.name()),
    };
    push_opt(out, "type", type_name.map(ty));
    match self {
      Self::Boolean => {}
      Self::Number { min, max, .. } => {
        push_opt(out, "minimum", min.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "maximum", max.filter(|v| v.is_finite()).map(V::Float));
      }
      Self::Integer { min, max } => {
        push_opt(out, "minimum", min.map(V::Int));
        push_opt(out, "maximum", max.map(V::Int));
      }
      Self::String { min_len, max_len, one_of } => {
        push_opt(out, "minLength", min_len.map(int_len));
        push_opt(out, "maxLength", max_len.map(int_len));
        push_opt(out, "enum", one_of.as_ref().map(|vals| V::Array(vals.iter().cloned().map(V::String).collect())));
      }
      Self::Array { items, max_items } => {
        out.push(("items".into(), node(items)));
        push_opt(out, "maxItems", max_items.map(int_len));
      }
      Self::BoundedArray { items, min_items, max_items, unique_items } => {
        out.push(("items".into(), node(items)));
        push_opt(out, "minItems", min_items.map(int_len));
        push_opt(out, "maxItems", max_items.map(int_len));
        push_opt(out, "uniqueItems", (*unique_items).then_some(V::Bool(true)));
      }
      Self::Object { fields, strict } => {
        let (mut props, mut req) = (Vec::with_capacity(fields.len()), Vec::new());
        for (name, field) in fields {
          let mut prop = Vec::new();
          field.schema.write_json_schema(depth + 1, &mut prop);
          push_opt(&mut prop, "description", field.description.clone().map(V::String));
          push_opt(&mut prop, "default", field.default.clone());
          props.push((name.clone(), V::object(prop)));
          if field.required {
            req.push(V::String(name.clone()));
          }
        }
        out.push(("properties".into(), V::object(props)));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        push_opt(out, "additionalProperties", (*strict).then_some(V::Bool(false)));
      }
      Self::Union { variants } => out.push(("anyOf".into(), V::Array(variants.iter().map(node).collect()))),
      Self::Optional { inner } => out.push(("anyOf".into(), V::Array(vec![node(inner), V::object(vec![("type".into(), ty("null"))])]))),
      Self::Map { values } => out.push(("additionalProperties".into(), node(values))),
    }
  }
}

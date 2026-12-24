#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::borrow::{Cow, ToOwned};
#[cfg(not(feature = "std"))]
use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::{boxed::Box, collections::BTreeMap, format, vec, vec::Vec};
use core::fmt::{self, Write as _};
use core::hash::{BuildHasher as _, Hash, Hasher};
#[cfg(not(feature = "std"))]
use core::ptr;
use core::{cmp::Ordering, ops::Deref, slice};
use serde::{Deserialize, Serialize};

static HASH_SEED_COUNTER: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(1);
#[inline]
fn mix64(a: u64, b: u64) -> u64 {
  let p = u128::from(a) * u128::from(b);
  (p as u64) ^ ((p >> 64) as u64)
}
#[derive(Debug, Clone, Copy)]
struct KeyHasher(u64, u64);
impl Default for KeyHasher {
  fn default() -> Self {
    let seq = HASH_SEED_COUNTER.fetch_add(1, core::sync::atomic::Ordering::Relaxed) as u64;
    #[cfg(feature = "std")]
    let (b0, b1) = (SHARED_HASHER.0, SHARED_HASHER.1);
    #[cfg(not(feature = "std"))]
    let (b0, b1) = (ptr::from_ref(&seq) as usize as u64, ptr::from_ref(&HASH_SEED_COUNTER) as usize as u64);
    let k0 = mix64(seq ^ b0.rotate_left(17) ^ b1, 0x9e37_79b9_7f4a_7c15);
    let k1 = mix64(k0 ^ b1.rotate_left(31), 0xbf58_476d_1ce4_e5b9);
    Self(k0, k1 | 1)
  }
}
impl core::hash::BuildHasher for KeyHasher {
  type Hasher = ValueHasher;
  #[inline]
  fn build_hasher(&self) -> ValueHasher {
    ValueHasher(self.0, self.1)
  }
}
#[derive(Clone, Copy)]
struct ValueHasher(u64, u64);
impl Hasher for ValueHasher {
  #[inline]
  fn finish(&self) -> u64 {
    mix64(self.0, self.1)
  }
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    let mut s = self.0 ^ (bytes.len() as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for c in chunks {
      s = mix64(s ^ u64::from_le_bytes(*c), 0x9e37_79b9_7f4a_7c15);
    }
    if !rem.is_empty() {
      let mut tail = 0u64;
      for (i, &b) in rem.iter().enumerate() {
        tail |= u64::from(b) << (i * 8);
      }
      s = mix64(s ^ tail, 0x9e37_79b9_7f4a_7c15);
    }
    self.0 = s;
  }
  #[inline]
  fn write_u8(&mut self, i: u8) {
    self.write_u64(u64::from(i));
  }
  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.0 = mix64(self.0 ^ i, 0x9e37_79b9_7f4a_7c15);
  }
  #[inline]
  fn write_i64(&mut self, i: i64) {
    self.write_u64(i as u64);
  }
  #[inline]
  fn write_usize(&mut self, i: usize) {
    self.write_u64(i as u64);
  }
}

#[cfg(feature = "std")]
static SHARED_HASHER: std::sync::LazyLock<KeyHasher> = std::sync::LazyLock::new(|| {
  let rs = std::hash::RandomState::new();
  KeyHasher(rs.hash_one(0x9e37_79b9_7f4a_7c15u64), rs.hash_one(0xbf58_476d_1ce4_e5b9u64) | 1)
});
#[cfg(feature = "std")]
#[derive(Default, Clone, Copy)]
struct SharedFastBuildHasher;
#[cfg(feature = "std")]
impl core::hash::BuildHasher for SharedFastBuildHasher {
  type Hasher = ValueHasher;
  #[inline]
  fn build_hasher(&self) -> ValueHasher {
    SHARED_HASHER.build_hasher()
  }
}
#[cfg(feature = "std")]
type FastMap<K, V> = std::collections::HashMap<K, V, SharedFastBuildHasher>;
#[cfg(not(feature = "std"))]
type FastMap<K, V> = BTreeMap<K, V>;
#[cfg(feature = "std")]
type FastSet<T> = std::collections::HashSet<T, SharedFastBuildHasher>;
#[cfg(not(feature = "std"))]
type FastSet<T> = BTreeSet<T>;
type KeyIndex = FastMap<String, usize>;

#[doc(hidden)]
pub fn hash_key_once(key: &str) -> u64 {
  KeyHasher::default().hash_one(key)
}

pub mod value {
  pub use crate::{ConfigObject, ConfigValue, PathSegment, UntaggedConfigValue, UntaggedConfigValueRef, deep_equal};
}
pub mod schema {
  #[doc(hidden)]
  pub const MAX_SCHEMA_DEPTH: usize = 128;
  pub const MAX_VALIDATION_ERRORS: usize = 64;
  pub use crate::{ArrayBuilder, CompiledSchema, DiscriminatedUnionBuilder, Field, ObjectBuilder, SchemaError, SchemaType, VariantMap};
}

const OBJECT_INDEX_THRESHOLD: usize = 12;
const VARIANT_INDEX_THRESHOLD: usize = 4;
const ONE_OF_INDEX_THRESHOLD: usize = 8;
const MAX_PREALLOC_CAPACITY: usize = 256;
const MAX_UNION_REASONS: usize = 8;
const I64_MIN_F64: f64 = i64::MIN as f64;

#[cfg(feature = "std")]
std::thread_local! { static SERDE_DEPTH: core::cell::Cell<usize> = const { core::cell::Cell::new(0) }; }
#[cfg(not(feature = "std"))]
static SERDE_DEPTH: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

struct DepthGuard;
impl DepthGuard {
  fn enter<E>(kind: &str, err_fn: impl FnOnce(String) -> E) -> Result<Self, E> {
    #[cfg(feature = "std")]
    let ok = SERDE_DEPTH.with(|d| (d.get() < schema::MAX_SCHEMA_DEPTH).then(|| d.set(d.get() + 1)).is_some());
    #[cfg(not(feature = "std"))]
    let ok = SERDE_DEPTH.try_update(core::sync::atomic::Ordering::Relaxed, core::sync::atomic::Ordering::Relaxed, |d| (d < schema::MAX_SCHEMA_DEPTH).then_some(d + 1)).is_ok();
    if ok { Ok(Self) } else { Err(err_fn(format!("{kind} nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH))) }
  }
}
impl Drop for DepthGuard {
  fn drop(&mut self) {
    #[cfg(feature = "std")]
    SERDE_DEPTH.with(|d| d.set(d.get() - 1));
    #[cfg(not(feature = "std"))]
    SERDE_DEPTH.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
  }
}

fn ser_guarded<T: Serialize + ?Sized, S: serde::Serializer>(kind: &str, v: &T, s: S) -> Result<S::Ok, S::Error> {
  let _g = DepthGuard::enter(kind, serde::ser::Error::custom)?;
  v.serialize(s)
}
fn de_guarded<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(kind: &str, d: D) -> Result<T, D::Error> {
  let _g = DepthGuard::enter(kind, serde::de::Error::custom)?;
  T::deserialize(d)
}
fn de_seq_with<'de, T: Deserialize<'de>, Out, D: serde::Deserializer<'de>>(kind: &str, init: impl FnOnce(usize) -> Out, push: impl FnMut(&mut Out, T), d: D) -> Result<Out, D::Error> {
  struct V<T, Out, I, P>(I, P, core::marker::PhantomData<(T, Out)>);
  impl<'de, T: Deserialize<'de>, Out, I: FnOnce(usize) -> Out, P: FnMut(&mut Out, T)> serde::de::Visitor<'de> for V<T, Out, I, P> {
    type Value = Out;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("sequence")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(mut self, mut seq: A) -> Result<Out, A::Error> {
      let mut out = (self.0)(seq.size_hint().unwrap_or(0).min(MAX_PREALLOC_CAPACITY));
      while let Some(v) = seq.next_element()? {
        (self.1)(&mut out, v);
      }
      Ok(out)
    }
  }
  let _g = DepthGuard::enter(kind, serde::de::Error::custom)?;
  d.deserialize_seq(V(init, push, core::marker::PhantomData))
}
fn de_guarded_seq<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(kind: &str, d: D) -> Result<Vec<T>, D::Error> {
  de_seq_with(kind, Vec::with_capacity, Vec::push, d)
}

macro_rules! guarded_mod {
  ($m:ident, $k:literal, $st:ty, $dt:ty, $de:ident) => {
    mod $m {
      use super::*;
      pub fn serialize<S: serde::Serializer>(v: &$st, s: S) -> Result<S::Ok, S::Error> {
        ser_guarded($k, v, s)
      }
      pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<$dt, D::Error> {
        $de($k, d)
      }
    }
  };
}
guarded_mod!(guarded_val_seq, "config value", [ConfigValue], Vec<ConfigValue>, de_guarded_seq);
guarded_mod!(guarded_schema_box, "schema", SchemaType, Box<SchemaType>, de_guarded);
guarded_mod!(guarded_schema_seq, "schema", [SchemaType], Vec<SchemaType>, de_guarded_seq);
guarded_mod!(guarded_schema_map, "schema", BTreeMap<String, Field>, BTreeMap<String, Field>, de_guarded);

fn build_key_index<V>(entries: &[(String, V)]) -> KeyIndex {
  entries.iter().enumerate().map(|(i, (k, _))| (k.clone(), i)).collect()
}

#[derive(Debug, Clone)]
struct IndexedEntries<V, const THRESHOLD: usize> {
  entries: Vec<(String, V)>,
  index: Option<KeyIndex>,
}
impl<V, const THRESHOLD: usize> Default for IndexedEntries<V, THRESHOLD> {
  fn default() -> Self {
    Self { entries: Vec::new(), index: None }
  }
}
impl<V, const THRESHOLD: usize> IndexedEntries<V, THRESHOLD> {
  fn with_capacity(cap: usize) -> Self {
    #[cfg(feature = "std")]
    let index = (cap > THRESHOLD).then(|| KeyIndex::with_capacity_and_hasher(cap, SharedFastBuildHasher));
    #[cfg(not(feature = "std"))]
    let index = (cap > THRESHOLD).then(KeyIndex::new);
    Self { entries: Vec::with_capacity(cap), index }
  }
  fn from_unique(entries: Vec<(String, V)>) -> Self {
    Self { index: (entries.len() > THRESHOLD).then(|| build_key_index(&entries)), entries }
  }
  fn pos(&self, key: &str) -> Option<usize> {
    match &self.index {
      None => self.entries.iter().position(|(k, _)| k == key),
      Some(ix) => ix.get(key).copied(),
    }
  }
  fn shrink_index_if_small(&mut self) {
    if self.entries.len() <= THRESHOLD {
      self.index = None;
    }
  }
  fn push_new(&mut self, key: String, value: V) {
    let idx = self.entries.len();
    if let Some(ix) = &mut self.index {
      ix.insert(key.clone(), idx);
    }
    self.entries.push((key, value));
    if self.index.is_none() && self.entries.len() > THRESHOLD {
      self.index = Some(build_key_index(&self.entries));
    }
  }
  fn insert(&mut self, key: String, value: V) {
    if let Some(pos) = self.pos(&key) {
      self.entries[pos].1 = value;
    } else {
      self.push_new(key, value);
    }
  }
  fn from_entries(entries: Vec<(String, V)>) -> Self {
    let mut m = Self::with_capacity(entries.len());
    entries.into_iter().for_each(|(k, v)| m.insert(k, v));
    m.shrink_index_if_small();
    m
  }
  fn remove(&mut self, key: &str) -> Option<V> {
    let idx = self.pos(key)?;
    let removed = self.entries.swap_remove(idx).1;
    self.shrink_index_if_small();
    if let Some(ix) = &mut self.index {
      ix.remove(key);
      if idx < self.entries.len() {
        ix.insert(self.entries[idx].0.clone(), idx);
      }
    }
    Some(removed)
  }
}

macro_rules! impl_indexed_map {
  ($($name:ident, $val:ty, $thresh:ident, $kind:literal;)+) => {
    $(
      #[derive(Debug, Clone, Default)]
      pub struct $name(IndexedEntries<$val, $thresh>);
      impl $name {
        pub fn new() -> Self { Self::default() }
        pub fn with_capacity(cap: usize) -> Self { Self(IndexedEntries::with_capacity(cap)) }
        pub fn as_slice(&self) -> &[(String, $val)] { &self.0.entries }
        pub fn get(&self, key: &str) -> Option<&$val> { self.0.pos(key).map(|i| &self.0.entries[i].1) }
        pub fn contains_key(&self, key: &str) -> bool { self.0.pos(key).is_some() }
        pub fn from_entries(entries: Vec<(String, $val)>) -> Self { Self(IndexedEntries::from_entries(entries)) }
        pub fn insert(&mut self, key: impl Into<String>, value: $val) { self.0.insert(key.into(), value); }
      }
      impl Deref for $name { type Target = [(String, $val)]; fn deref(&self) -> &Self::Target { &self.0.entries } }
      impl From<Vec<(String, $val)>> for $name { fn from(entries: Vec<(String, $val)>) -> Self { Self::from_entries(entries) } }
      impl<'a> IntoIterator for &'a $name { type Item = &'a (String, $val); type IntoIter = slice::Iter<'a, (String, $val)>; fn into_iter(self) -> Self::IntoIter { self.0.entries.iter() } }
      impl Serialize for $name { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { ser_guarded($kind, &self.0.entries, s) } }
      impl<'de> Deserialize<'de> for $name {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
          let mut m = de_seq_with($kind, Self::with_capacity, |o, (k, v): (String, $val)| o.insert(k, v), d)?;
          m.0.shrink_index_if_small();
          Ok(m)
        }
      }
    )+
  };
}

impl_indexed_map! {
  ConfigObject, ConfigValue, OBJECT_INDEX_THRESHOLD, "config value";
  VariantMap, SchemaType, VARIANT_INDEX_THRESHOLD, "schema";
}
impl ConfigObject {
  pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
    self.0.pos(key).map(|i| &mut self.0.entries[i].1)
  }
  fn from_unique_entries(entries: Vec<(String, ConfigValue)>) -> Self {
    Self(IndexedEntries::from_unique(entries))
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    self.0.remove(key)
  }
}
impl PartialEq for ConfigObject {
  fn eq(&self, other: &Self) -> bool {
    let mut st = Vec::new();
    self.len() == other.len() && self.0.entries.iter().all(|(k, v)| other.get(k).is_some_and(|ov| eq_step(v, ov, &mut st))) && eq_stack(st)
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
  Array(#[serde(with = "guarded_val_seq")] Vec<ConfigValue>),
  Object(ConfigObject),
}
impl PartialEq for ConfigValue {
  fn eq(&self, other: &Self) -> bool {
    deep_equal(self, other)
  }
}
macro_rules! cv_accessors {
  ($($m:ident(&self) -> Option<$t:ty> => $p:pat => $e:expr;)+) => {
    $(pub fn $m(&self) -> Option<$t> { match self { $p => Some($e), _ => None } })+
  };
  (mut $($m:ident(&mut self) -> Option<$t:ty> => $p:pat => $e:expr;)+) => {
    $(pub fn $m(&mut self) -> Option<$t> { match self { $p => Some($e), _ => None } })+
  };
}
impl ConfigValue {
  pub fn object(entries: impl Into<ConfigObject>) -> Self {
    Self::Object(entries.into())
  }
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
  pub fn is_null(&self) -> bool {
    matches!(self, Self::Null)
  }
  pub fn as_f64(&self) -> Option<f64> {
    match *self {
      Self::Float(v) => Some(v),
      Self::Int(v) => Some(v as f64),
      _ => None,
    }
  }
  cv_accessors! {
    as_bool(&self) -> Option<bool> => Self::Bool(v) => *v;
    as_i64(&self) -> Option<i64> => Self::Int(v) => *v;
    as_object_ref(&self) -> Option<&ConfigObject> => Self::Object(v) => v;
    as_object(&self) -> Option<&[(String, ConfigValue)]> => Self::Object(v) => &**v;
    as_array(&self) -> Option<&[ConfigValue]> => Self::Array(v) => v;
    as_str(&self) -> Option<&str> => Self::String(v) => v;
  }
  cv_accessors! {
    mut
    as_object_mut(&mut self) -> Option<&mut ConfigObject> => Self::Object(v) => v;
    as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> => Self::Array(v) => v;
  }
  pub fn get(&self, key: &str) -> Option<&ConfigValue> {
    self.as_object_ref()?.get(key)
  }
  pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
    self.as_object_mut()?.get_mut(key)
  }
  pub fn get_path(&self, path: &[PathSegment]) -> Option<&ConfigValue> {
    path.iter().try_fold(self, |cur, seg| match seg {
      PathSegment::Key(k) => cur.get(k),
      PathSegment::Index(i) => cur.as_array()?.get(*i),
    })
  }
  pub fn get_path_mut(&mut self, path: &[PathSegment]) -> Option<&mut ConfigValue> {
    path.iter().try_fold(self, |cur, seg| match seg {
      PathSegment::Key(k) => cur.get_mut(k),
      PathSegment::Index(i) => cur.as_array_mut()?.get_mut(*i),
    })
  }
  pub fn spec_id(&self) -> Option<&str> {
    self.get("id").and_then(Self::as_str).filter(|s| !s.is_empty())
  }
  pub fn spec_name(&self) -> Option<&str> {
    self.get("name").and_then(Self::as_str)
  }
  pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) {
    if let Some(e) = self.as_object_mut() {
      e.insert(key, value);
    }
  }
  pub fn as_untagged(&self) -> UntaggedConfigValueRef<'_> {
    UntaggedConfigValueRef(self)
  }
}

macro_rules! impl_from_cv {
  ($($t:ty => $v:ident $(.$m:ident())?),+ $(,)?) => {
    $(impl From<$t> for ConfigValue { fn from(v: $t) -> Self { Self::$v(v $(.$m())?) } })+
  };
}
impl_from_cv!(bool => Bool, i64 => Int, f64 => Float, String => String, &str => String.into(), Vec<ConfigValue> => Array, ConfigObject => Object);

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
        let _g = DepthGuard::enter("config value", serde::ser::Error::custom)?;
        let mut seq = s.serialize_seq(Some(items.len()))?;
        for item in items {
          seq.serialize_element(&Self(item))?;
        }
        seq.end()
      }
      ConfigValue::Object(obj) => {
        let _g = DepthGuard::enter("config value", serde::ser::Error::custom)?;
        let mut map = s.serialize_map(Some(obj.len()))?;
        for (k, v) in obj {
          map.serialize_entry(k.as_str(), &Self(v))?;
        }
        map.end()
      }
    }
  }
}

macro_rules! visit_val {
  ($($m:ident($($v:ident: $t:ty)?) => $e:expr;)+) => {
    $(fn $m<E: serde::de::Error>(self $(, $v: $t)?) -> Result<Self::Value, E> { Ok(UntaggedConfigValue($e)) })+
  };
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
impl<'de, const STRICT_KEYS: bool> Deserialize<'de> for UntaggedConfigValue<STRICT_KEYS> {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct V<const STRICT_KEYS: bool>;
    impl<'de, const STRICT_KEYS: bool> serde::de::Visitor<'de> for V<STRICT_KEYS> {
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
        let _g = DepthGuard::enter("config value", serde::de::Error::custom)?;
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_PREALLOC_CAPACITY));
        while let Some(v) = seq.next_element::<UntaggedConfigValue<STRICT_KEYS>>()? {
          items.push(v.0);
        }
        Ok(UntaggedConfigValue(ConfigValue::Array(items)))
      }
      fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let _g = DepthGuard::enter("config value", serde::de::Error::custom)?;
        let mut obj = ConfigObject::with_capacity(map.size_hint().unwrap_or(0).min(MAX_PREALLOC_CAPACITY));
        while let Some(k) = map.next_key::<String>()? {
          if STRICT_KEYS {
            if k.is_empty() {
              return Err(serde::de::Error::custom("empty config field key"));
            }
            if obj.contains_key(&k) {
              return Err(serde::de::Error::custom(format!("duplicate config field `{k}`")));
            }
          }
          let v = map.next_value::<UntaggedConfigValue<STRICT_KEYS>>()?.0;
          if STRICT_KEYS { obj.0.push_new(k, v) } else { obj.insert(k, v) }
        }
        obj.0.shrink_index_if_small();
        Ok(UntaggedConfigValue(ConfigValue::Object(obj)))
      }
    }
    deserializer.deserialize_any(V::<STRICT_KEYS>)
  }
}

fn is_whole_f64(f: f64) -> bool {
  !(I64_MIN_F64..-I64_MIN_F64).contains(&f) || (f as i64) as f64 == f
}
pub fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  if f.is_nan() {
    None
  } else if f < I64_MIN_F64 {
    Some(Ordering::Greater)
  } else if f >= -I64_MIN_F64 {
    Some(Ordering::Less)
  } else {
    let ti = f as i64;
    match i.cmp(&ti) {
      Ordering::Equal => 0.0_f64.partial_cmp(&(f - ti as f64)),
      ord => Some(ord),
    }
  }
}
pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
  eq_flat(a, b).unwrap_or_else(|| eq_stack(vec![(a, b)]))
}
fn val_bit(v: &ConfigValue) -> u8 {
  match v {
    ConfigValue::Null => 1,
    ConfigValue::Bool(_) => 2,
    ConfigValue::Int(_) | ConfigValue::Float(_) => 4,
    ConfigValue::String(_) => 8,
    ConfigValue::Array(_) => 16,
    ConfigValue::Object(_) => 32,
  }
}
fn format_path(segs: &[Seg<'_>], from: usize) -> String {
  let mut out = String::from("$");
  for s in &segs[from.min(segs.len())..] {
    let _ = match s {
      Seg::Field(k) => write!(out, ".{k}"),
      Seg::Index(i) => write!(out, "[{i}]"),
    };
  }
  out
}
fn push_opt(out: &mut Vec<(String, ConfigValue)>, k: &str, v: Option<ConfigValue>) {
  if let Some(v) = v {
    out.push((k.into(), v));
  }
}
fn eq_step<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  eq_flat(a, b).unwrap_or_else(|| {
    st.push((a, b));
    true
  })
}

fn compute_kind_mask(s: &SchemaType, d: usize) -> u8 {
  if d >= schema::MAX_SCHEMA_DEPTH {
    return 63;
  }
  match s {
    SchemaType::Boolean => 2,
    SchemaType::Number { .. } | SchemaType::Integer { .. } => 4,
    SchemaType::String { .. } => 8,
    SchemaType::Array { .. } | SchemaType::BoundedArray { .. } => 16,
    SchemaType::Object { .. } | SchemaType::Map { .. } | SchemaType::DiscriminatedUnion { .. } => 32,
    SchemaType::Const { value } => val_bit(value),
    SchemaType::Optional { inner } => 1 | compute_kind_mask(inner, d + 1),
    SchemaType::Union { variants } => variants.iter().fold(0u8, |acc, v| acc | compute_kind_mask(v, d + 1)),
  }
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
      (ConfigValue::Object(x), ConfigValue::Object(y)) => x.0.entries.iter().all(|(k, v)| y.get(k).is_some_and(|ov| eq_step(v, ov, &mut stack))),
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
  Number {
    min: Option<f64>,
    max: Option<f64>,
    integer: bool,
  },
  String {
    min_len: Option<usize>,
    max_len: Option<usize>,
    one_of: Option<Vec<String>>,
  },
  Array {
    #[serde(with = "guarded_schema_box")]
    items: Box<SchemaType>,
    max_items: Option<usize>,
  },
  Object {
    #[serde(with = "guarded_schema_map")]
    fields: BTreeMap<String, Field>,
    strict: bool,
  },
  Union {
    #[serde(with = "guarded_schema_seq")]
    variants: Vec<SchemaType>,
  },
  Optional {
    #[serde(with = "guarded_schema_box")]
    inner: Box<SchemaType>,
  },
  Map {
    #[serde(with = "guarded_schema_box")]
    values: Box<SchemaType>,
  },
  Integer {
    min: Option<i64>,
    max: Option<i64>,
  },
  BoundedArray {
    #[serde(with = "guarded_schema_box")]
    items: Box<SchemaType>,
    min_items: Option<usize>,
    max_items: Option<usize>,
    unique_items: bool,
  },
  Const {
    value: ConfigValue,
  },
  DiscriminatedUnion {
    discriminator: String,
    variants: VariantMap,
  },
}

macro_rules! setters {
  ($($m:ident($v:ident: $t:ty) => $f:ident = $e:expr;)+) => {
    $(pub fn $m(mut self, $v: $t) -> Self { self.$f = $e; self })+
  };
}
macro_rules! schema_ctors {
  ($(pub const fn $cm:ident($($cp:tt)*) -> $cr:ty { $($ce:tt)* })* $(pub fn $m:ident($($p:tt)*) -> $r:ty { $($e:tt)* })*) => {
    $(pub const fn $cm($($cp)*) -> $cr { $($ce)* })*
    $(pub fn $m($($p)*) -> $r { $($e)* })*
  };
}

impl PartialEq for VariantMap {
  fn eq(&self, other: &Self) -> bool {
    self.len() == other.len() && self.0.entries.iter().all(|(k, v)| other.get(k).is_some_and(|ov| v == ov))
  }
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
  pub fn new(schema: SchemaType, required: bool) -> Self {
    Self { schema, required, default: None, description: None }
  }
  setters! {
    with_default(default: ConfigValue) => default = Some(default);
    with_description(description: impl Into<String>) => description = Some(description.into());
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
  setters! {
    min_items(min: usize) => min_items = Some(min);
    max_items(max: usize) => max_items = Some(max);
    unique_items(unique: bool) => unique_items = unique;
  }
  pub fn build(self) -> SchemaType {
    if self.min_items.is_none() && !self.unique_items {
      SchemaType::Array { items: Box::new(self.items), max_items: self.max_items }
    } else {
      SchemaType::BoundedArray { items: Box::new(self.items), min_items: self.min_items, max_items: self.max_items, unique_items: self.unique_items }
    }
  }
}

#[derive(Debug, Clone)]
pub struct ObjectBuilder {
  fields: BTreeMap<String, Field>,
  strict: bool,
  last: Option<String>,
}
impl ObjectBuilder {
  fn last_field(&mut self) -> Option<&mut Field> {
    self.last.as_deref().and_then(|k| self.fields.get_mut(k))
  }
  pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self {
    self.fields.insert(name.into(), Field::new(schema, required));
    self.last = Some(name.into());
    self
  }
  schema_ctors! {
    pub fn required_field(self, name: &str, schema: SchemaType) -> Self { self.field(name, schema, true) }
    pub fn optional_field(self, name: &str, schema: SchemaType) -> Self { self.field(name, schema, false) }
    pub fn field_with_default(self, name: &str, schema: SchemaType, default: ConfigValue) -> Self { self.field(name, schema, false).with_default(default) }
    pub fn with_default(mut self, default: ConfigValue) -> Self { if let Some(f) = self.last_field() { f.default = Some(default); } self }
    pub fn with_description(mut self, description: impl Into<String>) -> Self { if let Some(f) = self.last_field() { f.description = Some(description.into()); } self }
    pub fn lenient(mut self) -> Self { self.strict = false; self }
    pub fn build(self) -> SchemaType { SchemaType::Object { fields: self.fields, strict: self.strict } }
  }
}

#[derive(Debug, Clone)]
pub struct DiscriminatedUnionBuilder {
  discriminator: String,
  variants: VariantMap,
}
impl DiscriminatedUnionBuilder {
  pub fn variant(mut self, tag: impl Into<String>, mut schema: SchemaType) -> Self {
    let tag = tag.into();
    if let SchemaType::Object { fields, .. } = &mut schema {
      fields.entry(self.discriminator.clone()).or_insert_with(|| Field::new(SchemaType::const_value(tag.clone()), true));
    }
    self.variants.insert(tag, schema);
    self
  }
  pub fn variants<K: Into<String>>(mut self, variants: impl IntoIterator<Item = (K, SchemaType)>) -> Self {
    for (tag, schema) in variants {
      self = self.variant(tag, schema);
    }
    self
  }
  pub fn build(self) -> SchemaType {
    SchemaType::DiscriminatedUnion { discriminator: self.discriminator, variants: self.variants }
  }
}

#[derive(Debug, Clone)]
struct TagDispatch {
  discriminator: String,
  by_tag: FastMap<String, Vec<usize>>,
  untagged_obj: Vec<usize>,
}

#[derive(Debug, Clone)]
enum Plan {
  Leaf,
  OneOf(FastSet<String>),
  Inner(Box<Plan>),
  Object(BTreeMap<String, Plan>),
  Union { masks: Vec<u8>, plans: Vec<Plan>, dispatch: Option<TagDispatch> },
  Discriminated(Vec<Plan>),
}
static LEAF_PLAN: Plan = Plan::Leaf;

fn static_string_tags(schema: &SchemaType) -> Option<&[String]> {
  match schema {
    SchemaType::Const { value: ConfigValue::String(s) } => Some(slice::from_ref(s)),
    SchemaType::String { one_of: Some(vals), .. } if !vals.is_empty() => Some(vals),
    _ => None,
  }
}

fn detect_tag_dispatch(variants: &[SchemaType], masks: &[u8]) -> Option<TagDispatch> {
  let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
  for var in variants {
    if let SchemaType::Object { fields, .. } = var {
      for (k, _) in fields.iter().filter(|(_, f)| f.required && static_string_tags(&f.schema).is_some()) {
        *counts.entry(k.as_str()).or_default() += 1;
      }
    }
  }
  let (&disc, _) = counts.iter().max_by_key(|&(_, &c)| c).filter(|&(_, &c)| c >= 2)?;
  let (mut by_tag, mut untagged_obj) = (FastMap::<String, Vec<usize>>::default(), Vec::new());
  for (i, var) in variants.iter().enumerate() {
    if let SchemaType::Object { fields, .. } = var
      && let Some(tags) = fields.get(disc).filter(|f| f.required).and_then(|f| static_string_tags(&f.schema))
    {
      for tag in tags {
        let list = by_tag.entry(tag.clone()).or_default();
        if list.last() != Some(&i) {
          list.push(i);
        }
      }
    } else if (masks[i] & 32) != 0 {
      untagged_obj.push(i);
    }
  }
  Some(TagDispatch { discriminator: disc.to_owned(), by_tag, untagged_obj })
}

impl Plan {
  fn build(schema: &SchemaType, d: usize) -> Self {
    if d >= schema::MAX_SCHEMA_DEPTH {
      return Self::Leaf;
    }
    match schema {
      SchemaType::String { one_of: Some(vals), .. } if vals.len() >= ONE_OF_INDEX_THRESHOLD => Self::OneOf(vals.iter().cloned().collect()),
      SchemaType::Array { items: s, .. } | SchemaType::BoundedArray { items: s, .. } | SchemaType::Optional { inner: s } | SchemaType::Map { values: s } => match Self::build(s, d + 1) {
        Self::Leaf => Self::Leaf,
        p => Self::Inner(Box::new(p)),
      },
      SchemaType::Object { fields, .. } => {
        let map: BTreeMap<_, _> = fields
          .iter()
          .filter_map(|(k, f)| match Self::build(&f.schema, d + 1) {
            Self::Leaf => None,
            p => Some((k.clone(), p)),
          })
          .collect();
        if map.is_empty() { Self::Leaf } else { Self::Object(map) }
      }
      SchemaType::Union { variants } => {
        let masks: Vec<u8> = variants.iter().map(|v| compute_kind_mask(v, d + 1)).collect();
        let plans = variants.iter().map(|v| Self::build(v, d + 1)).collect();
        let dispatch = detect_tag_dispatch(variants, &masks);
        Self::Union { masks, plans, dispatch }
      }
      SchemaType::DiscriminatedUnion { variants, .. } => {
        let plans: Vec<Plan> = variants.iter().map(|(_, s)| Self::build(s, d + 1)).collect();
        if plans.iter().all(|p| matches!(p, Self::Leaf)) { Self::Leaf } else { Self::Discriminated(plans) }
      }
      _ => Self::Leaf,
    }
  }
  fn inner(&self) -> &Plan {
    if let Self::Inner(p) = self { p } else { &LEAF_PLAN }
  }
}

fn eval_all<const RESOLVE: bool>(schema: &SchemaType, plan: &Plan, value: &ConfigValue) -> Result<ConfigValue, Vec<SchemaError>> {
  let mut ctx = EvalCtx { max_errors: schema::MAX_VALIDATION_ERRORS, ..EvalCtx::default() };
  match eval::<RESOLVE, true, false>(schema, plan, value, &mut ctx, 0) {
    Ok(v) if ctx.errors.is_empty() => Ok(if RESOLVE { v.into_owned() } else { ConfigValue::Null }),
    Ok(_) => Err(ctx.errors),
    Err(e) => {
      ctx.push_error(e);
      Err(ctx.errors)
    }
  }
}

macro_rules! impl_eval_api {
  ($($ty:ty => |$s:ident| ($schema:expr, $plan:expr);)+) => {
    $(impl $ty {
      pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> { let $s = self; eval::<false, false, false>($schema, $plan, value, &mut EvalCtx::default(), 0).map(|_| ()) }
      pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> { let $s = self; eval::<true, false, false>($schema, $plan, value, &mut EvalCtx::default(), 0).map(Cow::into_owned) }
      pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> { let $s = self; eval_all::<false>($schema, $plan, value).map(|_| ()) }
      pub fn resolve_all(&self, value: &ConfigValue) -> Result<ConfigValue, Vec<SchemaError>> { let $s = self; eval_all::<true>($schema, $plan, value) }
    })+
  };
}

#[derive(Debug, Clone)]
pub struct CompiledSchema {
  schema: SchemaType,
  plan: Plan,
}
impl CompiledSchema {
  schema_ctors! {
    pub fn new(schema: SchemaType) -> Self { let plan = Plan::build(&schema, 0); Self { schema, plan } }
    pub fn schema(&self) -> &SchemaType { &self.schema }
  }
}
impl_eval_api! {
  CompiledSchema => |s| (&s.schema, &s.plan);
  SchemaType => |s| (s, &LEAF_PLAN);
}

#[derive(Clone, Copy)]
enum Seg<'a> {
  Field(&'a str),
  Index(usize),
}

fn check_number<const COLLECT: bool, const PROBE: bool, T: fmt::Display>(
  val: &ConfigValue, min: Option<(Option<Ordering>, T)>, max: Option<(Option<Ordering>, T)>, integer: bool, ctx: &mut EvalCtx<'_>,
) -> Result<(), SchemaError> {
  if let ConfigValue::Float(f) = *val {
    if !f.is_finite() {
      return record_msg::<COLLECT, PROBE>(ctx, || format!("expected finite number, got {f}"));
    } else if integer && !is_whole_f64(f) {
      return record_msg::<COLLECT, PROBE>(ctx, || format!("expected integer, got {f}"));
    } else if integer && !(I64_MIN_F64..-I64_MIN_F64).contains(&f) {
      return record_msg::<COLLECT, PROBE>(ctx, || format!("{f} is outside 64-bit signed integer range"));
    }
  }
  for (bound, bad, label, kind) in [(min, Ordering::Less, "below the minimum", "minimum"), (max, Ordering::Greater, "above the maximum", "maximum")] {
    if let Some((ord, m)) = bound {
      if ord == Some(bad) {
        return record_msg::<COLLECT, PROBE>(ctx, || format!("{} is {label} {m}", format_value_brief(val)));
      } else if ord.is_none() {
        return record_msg::<COLLECT, PROBE>(ctx, || format!("invalid {kind} bound {m}"));
      }
    }
  }
  Ok(())
}

#[derive(Default)]
struct EvalCtx<'a> {
  segs: Vec<Seg<'a>>,
  base_len: usize,
  errors: Vec<SchemaError>,
  max_errors: usize,
}
impl EvalCtx<'_> {
  fn is_full(&self) -> bool {
    self.errors.len() >= self.max_errors
  }
  fn push_error(&mut self, e: SchemaError) {
    if !self.is_full() {
      self.errors.push(e);
    }
  }
}
fn probe_err() -> SchemaError {
  SchemaError { path: String::new(), message: String::new() }
}
fn record_msg<const COLLECT: bool, const PROBE: bool>(ctx: &mut EvalCtx<'_>, msg: impl FnOnce() -> String) -> Result<(), SchemaError> {
  if PROBE {
    return Err(probe_err());
  }
  let e = SchemaError { path: format_path(&ctx.segs, ctx.base_len), message: msg() };
  if !COLLECT {
    return Err(e);
  }
  ctx.push_error(e);
  Ok(())
}
fn fail_msg<'a, const COLLECT: bool, const PROBE: bool>(ctx: &mut EvalCtx<'a>, val: &'a ConfigValue, msg: impl FnOnce() -> String) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  record_msg::<COLLECT, PROBE>(ctx, msg).map(|()| Cow::Borrowed(val))
}

fn hash_config_value(v: &ConfigValue, state: &KeyHasher, h: &mut ValueHasher, d: usize) {
  use ConfigValue as V;
  if d >= schema::MAX_SCHEMA_DEPTH {
    val_bit(v).hash(h);
    return;
  }
  match v {
    V::Null => 0u8.hash(h),
    V::Bool(b) => (1u8, b).hash(h),
    V::Int(i) => (2u8, i).hash(h),
    V::Float(f) if f.is_nan() => 3u8.hash(h),
    V::Float(f) if (I64_MIN_F64..-I64_MIN_F64).contains(f) && (*f as i64) as f64 == *f => (2u8, *f as i64).hash(h),
    V::Float(f) => (4u8, if *f == 0.0 { 0.0_f64.to_bits() } else { f.to_bits() }).hash(h),
    V::String(s) => (5u8, s).hash(h),
    V::Array(items) => {
      (6u8, items.len()).hash(h);
      items.iter().for_each(|item| hash_config_value(item, state, h, d + 1));
    }
    V::Object(obj) => {
      (7u8, obj.len()).hash(h);
      let mut acc = 0u64;
      for (k, val) in obj {
        let mut eh = state.build_hasher();
        k.hash(&mut eh);
        hash_config_value(val, state, &mut eh, d + 1);
        acc ^= eh.finish();
      }
      acc.hash(h);
    }
  }
}

fn check_unique_items<const COLLECT: bool, const PROBE: bool>(items: &[ConfigValue], ctx: &mut EvalCtx<'_>) -> Result<(), SchemaError> {
  if items.len() <= 1 || (COLLECT && ctx.is_full()) {
    return Ok(());
  }
  if items.len() <= 16 {
    for i in 1..items.len() {
      if COLLECT && ctx.is_full() {
        return Ok(());
      }
      if let Some(j) = (0..i).find(|&j| deep_equal(&items[j], &items[i])) {
        record_msg::<COLLECT, PROBE>(ctx, || format!("duplicate item at index {i} (matches index {j})"))?;
      }
    }
    return Ok(());
  }
  #[cfg(feature = "std")]
  let state: &KeyHasher = &SHARED_HASHER;
  #[cfg(not(feature = "std"))]
  let state = &KeyHasher::default();
  let mut buckets = FastMap::<u64, Vec<usize>>::default();
  for (i, item) in items.iter().enumerate() {
    if COLLECT && ctx.is_full() {
      return Ok(());
    }
    let mut h = state.build_hasher();
    hash_config_value(item, state, &mut h, 0);
    let list = buckets.entry(h.finish()).or_default();
    if let Some(&first) = list.iter().find(|&&j| deep_equal(&items[j], item)) {
      record_msg::<COLLECT, PROBE>(ctx, || format!("duplicate item at index {i} (matches index {first})"))?;
    } else {
      list.push(i);
    }
  }
  Ok(())
}

fn cow_push<T: Clone>(out: &mut Option<Vec<T>>, prefix: &[T], i: usize, val: T) {
  if let Some(vec) = out {
    vec.push(val);
  } else {
    let mut vec = Vec::with_capacity(prefix.len());
    vec.extend_from_slice(&prefix[..i]);
    vec.push(val);
    *out = Some(vec);
  }
}

fn eval_array<'a, const RESOLVE: bool, const COLLECT: bool, const PROBE: bool>(
  items: &'a SchemaType, plan: &'a Plan, (min, max, unique): (Option<usize>, Option<usize>, bool), arr: &'a [ConfigValue], val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  if let Some(m) = min
    && arr.len() < m
  {
    record_msg::<COLLECT, PROBE>(ctx, || format!("fewer than {m} items"))?;
  }
  let mut bounded = arr;
  if let Some(m) = max
    && arr.len() > m
  {
    record_msg::<COLLECT, PROBE>(ctx, || format!("more than {m} items"))?;
    bounded = &arr[..m];
  }
  let mut out: Option<Vec<ConfigValue>> = None;
  for (i, item) in bounded.iter().enumerate() {
    if COLLECT && ctx.is_full() {
      break;
    }
    let res = eval_at::<RESOLVE, COLLECT, PROBE>(Seg::Index(i), items, plan, item, ctx, d + 1)?;
    if RESOLVE && (!COLLECT || ctx.errors.is_empty()) && (out.is_some() || matches!(res, Cow::Owned(_))) {
      cow_push(&mut out, bounded, i, res.into_owned());
    }
  }
  if unique && (!COLLECT || !ctx.is_full()) {
    let slice = if COLLECT && !ctx.errors.is_empty() {
      out = None;
      bounded
    } else {
      out.as_deref().unwrap_or(bounded)
    };
    check_unique_items::<COLLECT, PROBE>(slice, ctx)?;
  }
  if COLLECT && !ctx.errors.is_empty() {
    return Ok(Cow::Borrowed(val));
  }
  Ok(out.map_or(Cow::Borrowed(val), |a| Cow::Owned(ConfigValue::Array(a))))
}

fn eval_at<'a, const RESOLVE: bool, const COLLECT: bool, const PROBE: bool>(
  seg: Seg<'a>, schema: &'a SchemaType, plan: &'a Plan, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  if !PROBE {
    ctx.segs.push(seg);
  }
  let res = eval::<RESOLVE, COLLECT, PROBE>(schema, plan, val, ctx, d);
  if !PROBE {
    ctx.segs.pop();
  }
  res
}

fn eval_object<'a, const RESOLVE: bool, const COLLECT: bool, const PROBE: bool>(
  fields: &'a BTreeMap<String, Field>, plan: &'a Plan, strict: bool, entries: &'a ConfigObject, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let field_plans = match plan {
    Plan::Object(m) => Some(m),
    _ => None,
  };
  let (mut updates, mut appends) = (Vec::new(), Vec::new());
  let mut matched = 0usize;
  for (k, f) in fields {
    if COLLECT && ctx.is_full() {
      break;
    }
    let fp = field_plans.and_then(|m| m.get(k)).unwrap_or(&LEAF_PLAN);
    match if matched < entries.len() { entries.0.pos(k) } else { None } {
      Some(i) => {
        matched += 1;
        let res = eval_at::<RESOLVE, COLLECT, PROBE>(Seg::Field(k), &f.schema, fp, &entries.0.entries[i].1, ctx, d + 1)?;
        if RESOLVE
          && (!COLLECT || ctx.errors.is_empty())
          && let Cow::Owned(u) = res
        {
          updates.push((i, u));
        }
      }
      None if RESOLVE && let Some(def) = &f.default => {
        let res = eval_at::<true, COLLECT, PROBE>(Seg::Field(k), &f.schema, fp, def, ctx, d + 1)?;
        if !COLLECT || ctx.errors.is_empty() {
          appends.push((k.as_str(), res.into_owned()));
        }
      }
      None if f.required => record_msg::<COLLECT, PROBE>(ctx, || format!("missing required field \"{k}\""))?,
      None => {}
    }
  }
  if strict && matched != entries.len() {
    for (u, _) in entries {
      if COLLECT && ctx.is_full() {
        break;
      }
      if !fields.contains_key(u) {
        record_msg::<COLLECT, PROBE>(ctx, || format!("unknown field \"{u}\""))?;
      }
    }
  }
  if (COLLECT && !ctx.errors.is_empty()) || (updates.is_empty() && appends.is_empty()) {
    return Ok(Cow::Borrowed(val));
  }
  let mut out = Vec::with_capacity(entries.len() + appends.len());
  if updates.is_empty() {
    out.extend_from_slice(&entries.0.entries);
  } else {
    updates.sort_unstable_by_key(|(i, _)| *i);
    let mut upd = updates.into_iter().peekable();
    for (i, (k, v)) in entries.0.entries.iter().enumerate() {
      let val = upd.next_if(|(idx, _)| *idx == i).map_or_else(|| v.clone(), |(_, u)| u);
      out.push((k.clone(), val));
    }
  }
  out.extend(appends.into_iter().map(|(k, v)| (k.to_owned(), v)));
  Ok(Cow::Owned(ConfigValue::Object(ConfigObject::from_unique_entries(out))))
}

fn next_merged(a: &[usize], b: &[usize], ia: &mut usize, ib: &mut usize) -> Option<usize> {
  if *ia < a.len() && (*ib >= b.len() || a[*ia] < b[*ib]) {
    *ia += 1;
    Some(a[*ia - 1])
  } else if *ib < b.len() {
    *ib += 1;
    Some(b[*ib - 1])
  } else {
    None
  }
}

fn eval_union<'a, const RESOLVE: bool, const COLLECT: bool, const PROBE: bool>(
  variants: &'a [SchemaType], plan: &'a Plan, v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let (vbit, saved_len, saved_base) = (val_bit(v), ctx.segs.len(), ctx.base_len);
  let (masks, plans, dispatch) = match plan {
    Plan::Union { masks, plans, dispatch } => (Some(masks.as_slice()), Some(plans.as_slice()), dispatch.as_ref()),
    _ => (None, None, None),
  };
  let sub_plan = |i: usize| plans.map_or(&LEAF_PLAN, |p| &p[i]);
  let var_mask = |i: usize| masks.map_or_else(|| compute_kind_mask(&variants[i], d + 1), |m| m[i]);
  let run_branch = |ctx: &mut EvalCtx<'a>, i: usize, probe: bool| {
    ctx.base_len = saved_len;
    let res = if probe { eval::<RESOLVE, false, true>(&variants[i], sub_plan(i), v, ctx, d + 1) } else { eval::<false, false, false>(&variants[i], sub_plan(i), v, ctx, d + 1) };
    ctx.segs.truncate(saved_len);
    ctx.base_len = saved_base;
    res
  };

  let dispatched = if let (Some(td), ConfigValue::Object(entries)) = (dispatch, v) {
    let tagged = entries.get(&td.discriminator).and_then(ConfigValue::as_str).and_then(|t| td.by_tag.get(t)).map_or(&[][..], Vec::as_slice);
    let untagged = td.untagged_obj.as_slice();
    let (mut ti, mut ui) = (0, 0);
    while let Some(idx) = next_merged(tagged, untagged, &mut ti, &mut ui) {
      if let Ok(ok) = run_branch(ctx, idx, true) {
        return Ok(ok);
      }
    }
    Some((tagged, untagged))
  } else {
    for i in 0..variants.len() {
      if (var_mask(i) & vbit) != 0
        && let Ok(ok) = run_branch(ctx, i, true)
      {
        return Ok(ok);
      }
    }
    None
  };
  if PROBE {
    return Err(probe_err());
  }
  let (mut base, mut reasons) = (None, Vec::new());
  let mut reason_for = |i: usize| {
    if (var_mask(i) & vbit) == 0 {
      let (mut leaf, mut ld) = (&variants[i], d + 1);
      while let SchemaType::Optional { inner } = leaf
        && ld < schema::MAX_SCHEMA_DEPTH
      {
        (leaf, ld) = (inner, ld + 1);
      }
      return Some(format!("expected {}, got {}", leaf.name(), v.kind()));
    }
    run_branch(ctx, i, false).err().map(|e| if e.path == "$" { e.message } else { format!("{}{}: {}", base.get_or_insert_with(|| format_path(&ctx.segs, ctx.base_len)), &e.path[1..], e.message) })
  };
  let extra = if let Some((tagged, untagged)) = dispatched
    && (!tagged.is_empty() || !untagged.is_empty())
  {
    let (mut ti, mut ui) = (0, 0);
    while reasons.len() < MAX_UNION_REASONS
      && let Some(idx) = next_merged(tagged, untagged, &mut ti, &mut ui)
    {
      reasons.extend(reason_for(idx));
    }
    (tagged.len() + untagged.len()).saturating_sub(MAX_UNION_REASONS)
  } else {
    (0..variants.len().min(MAX_UNION_REASONS)).for_each(|i| reasons.extend(reason_for(i)));
    variants.len().saturating_sub(MAX_UNION_REASONS)
  };
  let s = match (reasons.is_empty(), extra) {
    (true, _) => String::new(),
    (false, 0) => format!(" ({})", reasons.join("; ")),
    (false, n) => format!(" ({}; ... and {n} more)", reasons.join("; ")),
  };
  fail_msg::<COLLECT, PROBE>(ctx, v, || format!("no union variant matched a {}{s}", v.kind()))
}

fn format_value_brief(v: &ConfigValue) -> String {
  match v {
    ConfigValue::Null => "null".into(),
    ConfigValue::Bool(b) => if *b { "true" } else { "false" }.into(),
    ConfigValue::Int(i) => i.to_string(),
    ConfigValue::Float(f) => f.to_string(),
    ConfigValue::String(s) => format!("{s:?}"),
    ConfigValue::Array(_) => "array".into(),
    ConfigValue::Object(_) => "object".into(),
  }
}

fn eval_discriminated_union<'a, const RESOLVE: bool, const COLLECT: bool, const PROBE: bool>(
  discriminator: &'a str, variants: &'a VariantMap, plan: &'a Plan, entries: &'a ConfigObject, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let Some(tag_val) = entries.get(discriminator) else {
    return fail_msg::<COLLECT, PROBE>(ctx, val, || format!("missing discriminator field \"{discriminator}\""));
  };
  if let ConfigValue::String(tag) = tag_val
    && let Some(idx) = variants.0.pos(tag)
  {
    let bp = if let Plan::Discriminated(ps) = plan { &ps[idx] } else { &LEAF_PLAN };
    return eval::<RESOLVE, COLLECT, PROBE>(&variants.0.entries[idx].1, bp, val, ctx, d + 1);
  }
  if PROBE {
    return Err(probe_err());
  }
  ctx.segs.push(Seg::Field(discriminator));
  let res = fail_msg::<COLLECT, PROBE>(ctx, val, || match tag_val {
    ConfigValue::String(tag) => {
      let expected = if variants.is_empty() {
        String::from("(no variants defined)")
      } else {
        let mut names = variants.iter().take(MAX_UNION_REASONS).map(|(k, _)| format!("{k:?}")).collect::<Vec<_>>().join(", ");
        if variants.len() > MAX_UNION_REASONS {
          let _ = write!(names, ", ... and {} more", variants.len() - MAX_UNION_REASONS);
        }
        format!("(expected one of: {names})")
      };
      format!("unknown discriminator value {tag:?} for field \"{discriminator}\" {expected}")
    }
    other => format!("expected string for discriminator field \"{discriminator}\", got {}", other.kind()),
  });
  ctx.segs.pop();
  res
}

fn eval<'a, const RESOLVE: bool, const COLLECT: bool, const PROBE: bool>(
  schema: &'a SchemaType, plan: &'a Plan, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  use ConfigValue as V;
  if COLLECT && ctx.is_full() {
    return Ok(Cow::Borrowed(val));
  }
  if d >= schema::MAX_SCHEMA_DEPTH {
    return fail_msg::<COLLECT, PROBE>(ctx, val, || format!("schema validation nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH));
  }
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
    (SchemaType::Const { value }, got) => {
      if deep_equal(got, value) {
        Ok(Cow::Borrowed(val))
      } else {
        fail_msg::<COLLECT, PROBE>(ctx, val, || {
          if val_bit(got) != val_bit(value) {
            format!("expected const {}, got {}", format_value_brief(value), got.kind())
          } else if matches!(value, V::Array(_) | V::Object(_)) {
            format!("expected const {} value", value.kind())
          } else {
            format!("expected const {}, got {}", format_value_brief(value), format_value_brief(got))
          }
        })
      }
    }
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
      let cmp = |b: f64| {
        (
          if let V::Int(i) = *val {
            cmp_i64_f64(i, b)
          } else if let V::Float(f) = *val {
            f.partial_cmp(&b)
          } else {
            None
          },
          b,
        )
      };
      check_number::<COLLECT, PROBE, _>(val, min.map(cmp), max.map(cmp), *integer, ctx).map(|()| Cow::Borrowed(val))
    }
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => {
      let cmp = |b: i64| {
        (
          if let V::Int(i) = *val {
            Some(i.cmp(&b))
          } else if let V::Float(f) = *val {
            cmp_i64_f64(b, f).map(Ordering::reverse)
          } else {
            None
          },
          b,
        )
      };
      check_number::<COLLECT, PROBE, _>(val, min.map(cmp), max.map(cmp), true, ctx).map(|()| Cow::Borrowed(val))
    }
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      if min_len.is_some() || max_len.is_some() {
        let len = if s.is_ascii() { s.len() } else { s.chars().count() };
        if let Some(m) = (*min_len).filter(|&m| len < m) {
          return fail_msg::<COLLECT, PROBE>(ctx, val, || format!("string shorter than {m} chars"));
        } else if let Some(m) = (*max_len).filter(|&m| len > m) {
          return fail_msg::<COLLECT, PROBE>(ctx, val, || format!("string longer than {m} chars"));
        }
      }
      if let Some(a) = one_of
        && !match plan {
          Plan::OneOf(set) => set.contains(s),
          _ => a.iter().any(|x| x == s),
        }
      {
        return fail_msg::<COLLECT, PROBE>(ctx, val, || format!("value must be one of {a:?}"));
      }
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => eval_array::<RESOLVE, COLLECT, PROBE>(items, plan.inner(), (None, *max_items, false), arr, val, ctx, d),
    (SchemaType::BoundedArray { items, min_items, max_items, unique_items }, V::Array(arr)) => {
      eval_array::<RESOLVE, COLLECT, PROBE>(items, plan.inner(), (*min_items, *max_items, *unique_items), arr, val, ctx, d)
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => eval_object::<RESOLVE, COLLECT, PROBE>(fields, plan, *strict, entries, val, ctx, d),
    (SchemaType::DiscriminatedUnion { discriminator, variants }, V::Object(entries)) => eval_discriminated_union::<RESOLVE, COLLECT, PROBE>(discriminator, variants, plan, entries, val, ctx, d),
    (SchemaType::Map { values }, V::Object(entries)) => {
      let mut out: Option<Vec<(String, ConfigValue)>> = None;
      for (i, (k, v)) in entries.iter().enumerate() {
        if COLLECT && ctx.is_full() {
          break;
        }
        let res = eval_at::<RESOLVE, COLLECT, PROBE>(Seg::Field(k), values, plan.inner(), v, ctx, d + 1)?;
        if RESOLVE && (!COLLECT || ctx.errors.is_empty()) && (out.is_some() || matches!(res, Cow::Owned(_))) {
          cow_push(&mut out, entries, i, (k.clone(), res.into_owned()));
        }
      }
      if COLLECT && !ctx.errors.is_empty() {
        return Ok(Cow::Borrowed(val));
      }
      Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
    }
    (SchemaType::Optional { inner }, v) => eval::<RESOLVE, COLLECT, PROBE>(inner, plan.inner(), v, ctx, d + 1),
    (SchemaType::Union { variants }, v) => eval_union::<RESOLVE, COLLECT, PROBE>(variants, plan, v, ctx, d),
    (_, got) => fail_msg::<COLLECT, PROBE>(ctx, val, || format!("expected {}, got {}", schema.name(), got.kind())),
  }
}

impl SchemaType {
  schema_ctors! {
    pub const fn boolean() -> Self { Self::Boolean }
    pub const fn string() -> Self { Self::String { min_len: None, max_len: None, one_of: None } }
    pub const fn number() -> Self { Self::Number { min: None, max: None, integer: false } }
    pub const fn integer() -> Self { Self::Integer { min: None, max: None } }
    pub const fn integer_range(min: Option<i64>, max: Option<i64>) -> Self { Self::Integer { min, max } }
    pub const fn number_range(min: Option<f64>, max: Option<f64>) -> Self { Self::Number { min, max, integer: false } }
    pub fn one_of(values: impl IntoIterator<Item = impl Into<String>>) -> Self { Self::String { min_len: None, max_len: None, one_of: Some(values.into_iter().map(Into::into).collect()) } }
    pub fn optional(self) -> Self { Self::Optional { inner: Box::new(self) } }
    pub fn array(items: SchemaType) -> ArrayBuilder { ArrayBuilder { items, min_items: None, max_items: None, unique_items: false } }
    pub fn map(values: SchemaType) -> Self { Self::Map { values: Box::new(values) } }
    pub fn union(variants: impl Into<Vec<SchemaType>>) -> Self { Self::Union { variants: variants.into() } }
    pub fn const_value(value: impl Into<ConfigValue>) -> Self { Self::Const { value: value.into() } }
    pub fn discriminated_union(discriminator: impl Into<String>) -> DiscriminatedUnionBuilder { DiscriminatedUnionBuilder { discriminator: discriminator.into(), variants: VariantMap::new() } }
    pub fn object() -> ObjectBuilder { ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None } }
    pub fn compile(&self) -> CompiledSchema { CompiledSchema::new(self.clone()) }
  }
  pub fn name(&self) -> &'static str {
    match self {
      Self::Boolean => "boolean",
      Self::Number { .. } | Self::Integer { .. } => "number",
      Self::String { .. } => "string",
      Self::Array { .. } | Self::BoundedArray { .. } => "array",
      Self::Object { .. } | Self::DiscriminatedUnion { .. } => "object",
      Self::Union { .. } => "union",
      Self::Optional { .. } => "optional",
      Self::Map { .. } => "map",
      Self::Const { .. } => "const",
    }
  }
  pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue {
    let mut e = vec![("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into()))];
    push_opt(&mut e, "title", title.map(|s| ConfigValue::String(s.into())));
    push_opt(&mut e, "description", description.map(|s| ConfigValue::String(s.into())));
    self.write_json_schema(0, &mut e);
    ConfigValue::Object(ConfigObject::from_unique_entries(e))
  }
  pub fn to_json_schema_document(&self, title: Option<&str>, description: Option<&str>) -> UntaggedConfigValue {
    UntaggedConfigValue(self.to_json_schema(title, description))
  }
  fn write_json_schema(&self, depth: usize, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    if depth >= schema::MAX_SCHEMA_DEPTH {
      return;
    }
    let (int_len, ty, obj) = (|n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX)), |s: &str| V::String(s.into()), |e| V::Object(ConfigObject::from_unique_entries(e)));
    let node = |s: &Self| {
      let mut e = Vec::new();
      s.write_json_schema(depth + 1, &mut e);
      obj(e)
    };
    let type_name = match self {
      Self::Union { .. } | Self::Optional { .. } | Self::Const { .. } => None,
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
      Self::Array { items, max_items } | Self::BoundedArray { items, max_items, .. } => {
        out.push(("items".into(), node(items)));
        if let Self::BoundedArray { min_items, .. } = self {
          push_opt(out, "minItems", min_items.map(int_len));
        }
        push_opt(out, "maxItems", max_items.map(int_len));
        if let Self::BoundedArray { unique_items: true, .. } = self {
          out.push(("uniqueItems".into(), V::Bool(true)));
        }
      }
      Self::Object { fields, strict } => {
        let (mut props, mut req) = (Vec::with_capacity(fields.len()), Vec::new());
        for (name, field) in fields {
          let mut prop = Vec::new();
          field.schema.write_json_schema(depth + 1, &mut prop);
          push_opt(&mut prop, "description", field.description.clone().map(V::String));
          push_opt(&mut prop, "default", field.default.clone());
          props.push((name.clone(), obj(prop)));
          if field.required {
            req.push(V::String(name.clone()));
          }
        }
        out.push(("properties".into(), obj(props)));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        push_opt(out, "additionalProperties", (*strict).then_some(V::Bool(false)));
      }
      Self::Union { variants } => out.push(("anyOf".into(), V::Array(variants.iter().map(node).collect()))),
      Self::Optional { inner } => out.push(("anyOf".into(), V::Array(vec![node(inner), obj(vec![("type".into(), ty("null"))])]))),
      Self::Map { values } => out.push(("additionalProperties".into(), node(values))),
      Self::Const { value } => out.push(("const".into(), value.clone())),
      Self::DiscriminatedUnion { discriminator, variants } => {
        out.push(("discriminator".into(), obj(vec![("propertyName".into(), ty(discriminator))])));
        out.push(("oneOf".into(), V::Array(variants.iter().map(|(_, s)| node(s)).collect())));
      }
    }
  }
}

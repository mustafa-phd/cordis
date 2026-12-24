#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::borrow::{Cow, ToOwned};
use alloc::string::{String, ToString};
use alloc::{boxed::Box, collections::BTreeMap, format, vec, vec::Vec};
use core::fmt::{self, Write as _};
use core::hash::{BuildHasher as _, Hash, Hasher};
use core::{cmp::Ordering, num::NonZeroUsize, ops::Deref, ptr, slice};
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
    let (b0, b1) = {
      let s = shared_hasher();
      (s.0, s.1)
    };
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
    self.0 = mix64(self.0 ^ u64::from(i), 0x9e37_79b9_7f4a_7c15);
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
fn shared_hasher() -> &'static KeyHasher {
  static HASH_STATE: std::sync::OnceLock<KeyHasher> = std::sync::OnceLock::new();
  HASH_STATE.get_or_init(|| {
    let rs = std::hash::RandomState::new();
    KeyHasher(rs.hash_one(0x9e37_79b9_7f4a_7c15u64), rs.hash_one(0xbf58_476d_1ce4_e5b9u64) | 1)
  })
}
#[cfg(feature = "std")]
#[derive(Default, Clone, Copy)]
struct SharedFastBuildHasher;
#[cfg(feature = "std")]
impl core::hash::BuildHasher for SharedFastBuildHasher {
  type Hasher = ValueHasher;
  #[inline]
  fn build_hasher(&self) -> ValueHasher {
    shared_hasher().build_hasher()
  }
}
#[cfg(feature = "std")]
type StrSet<'a> = std::collections::HashSet<&'a str, SharedFastBuildHasher>;
#[cfg(feature = "std")]
type KindMaskCache = std::collections::HashMap<usize, (u8, u8), SharedFastBuildHasher>;
#[cfg(not(feature = "std"))]
type StrSet<'a> = alloc::collections::BTreeSet<&'a str>;
#[cfg(not(feature = "std"))]
type KindMaskCache = BTreeMap<usize, (u8, u8)>;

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
  pub use crate::{ArrayBuilder, DiscriminatedUnionBuilder, Field, ObjectBuilder, SchemaError, SchemaType, VariantMap};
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

#[derive(Debug, Clone)]
struct KeyIndex {
  slots: Box<[Option<NonZeroUsize>]>,
  #[cfg(not(feature = "std"))]
  hasher: KeyHasher,
}
impl KeyIndex {
  fn slot_cap(len: usize) -> usize {
    len.saturating_mul(2).next_power_of_two().max(32)
  }
  fn with_capacity(cap: usize) -> Self {
    Self {
      slots: vec![None; Self::slot_cap(cap)].into_boxed_slice(),
      #[cfg(not(feature = "std"))]
      hasher: KeyHasher::default(),
    }
  }
  fn build<T>(entries: &[(String, T)]) -> Self {
    let mut ix = Self::with_capacity(entries.len());
    entries.iter().enumerate().for_each(|(i, (k, _))| ix.insert_slot(k, i));
    ix
  }
  #[inline]
  fn hash(&self, key: &str) -> usize {
    #[cfg(feature = "std")]
    let mut h = shared_hasher().build_hasher();
    #[cfg(not(feature = "std"))]
    let mut h = self.hasher.build_hasher();
    h.write(key.as_bytes());
    h.finish() as usize
  }
  fn find_or_empty<T>(&self, entries: &[(String, T)], key: &str) -> Result<(usize, usize), usize> {
    let mask = self.slots.len() - 1;
    let mut slot = self.hash(key) & mask;
    while let Some(nz) = self.slots[slot] {
      let i = nz.get() - 1;
      if entries[i].0 == key {
        return Ok((i, slot));
      }
      slot = (slot + 1) & mask;
    }
    Err(slot)
  }
  fn insert_slot(&mut self, key: &str, idx: usize) {
    let mask = self.slots.len() - 1;
    let mut slot = self.hash(key) & mask;
    while self.slots[slot].is_some() {
      slot = (slot + 1) & mask;
    }
    self.slots[slot] = Some(NonZeroUsize::MIN.saturating_add(idx));
  }
  fn rebuild<T>(&mut self, entries: &[(String, T)]) {
    self.slots = vec![None; Self::slot_cap(entries.len())].into_boxed_slice();
    entries.iter().enumerate().for_each(|(i, (k, _))| self.insert_slot(k, i));
  }
  fn remove_swap<T>(&mut self, entries: &[(String, T)], idx: usize, del_slot: usize) {
    let mask = self.slots.len() - 1;
    if idx < entries.len() {
      let old_nz = NonZeroUsize::MIN.saturating_add(entries.len());
      let mut slot = self.hash(&entries[idx].0) & mask;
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
      let ideal = self.hash(&entries[nz.get() - 1].0) & mask;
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
  index: Option<KeyIndex>,
}
impl ConfigObject {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_capacity(cap: usize) -> Self {
    Self { entries: Vec::with_capacity(cap), index: (cap > OBJECT_INDEX_THRESHOLD).then(|| KeyIndex::with_capacity(cap)) }
  }
  pub fn as_slice(&self) -> &[(String, ConfigValue)] {
    &self.entries
  }
  fn lookup_slot(&self, key: &str) -> Result<usize, Option<usize>> {
    match &self.index {
      None => self.entries.iter().position(|(k, _)| k == key).ok_or(None),
      Some(ix) => ix.find_or_empty(&self.entries, key).map(|(i, _)| i).map_err(Some),
    }
  }
  fn pos(&self, key: &str) -> Option<usize> {
    self.lookup_slot(key).ok()
  }
  pub fn get(&self, key: &str) -> Option<&ConfigValue> {
    self.pos(key).map(|i| &self.entries[i].1)
  }
  pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
    self.pos(key).map(|i| &mut self.entries[i].1)
  }
  pub fn contains_key(&self, key: &str) -> bool {
    self.pos(key).is_some()
  }
  fn from_unique_entries(entries: Vec<(String, ConfigValue)>) -> Self {
    Self { index: (entries.len() > OBJECT_INDEX_THRESHOLD).then(|| KeyIndex::build(&entries)), entries }
  }
  fn shrink_index_if_small(&mut self) {
    if self.entries.len() <= OBJECT_INDEX_THRESHOLD {
      self.index = None;
    }
  }
  pub fn from_entries(entries: Vec<(String, ConfigValue)>) -> Self {
    let mut o = Self::with_capacity(entries.len());
    entries.into_iter().for_each(|(k, v)| o.insert(k, v));
    o.shrink_index_if_small();
    o
  }
  fn push_new_at(&mut self, key: String, value: ConfigValue, empty_slot: Option<usize>) {
    let idx = self.entries.len();
    self.entries.push((key, value));
    match (&mut self.index, empty_slot) {
      (Some(ix), Some(slot)) if self.entries.len() * 2 <= ix.slots.len() => ix.slots[slot] = Some(NonZeroUsize::MIN.saturating_add(idx)),
      (Some(ix), _) => ix.rebuild(&self.entries),
      (None, _) if self.entries.len() > OBJECT_INDEX_THRESHOLD => self.index = Some(KeyIndex::build(&self.entries)),
      (None, _) => {}
    }
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    match self.lookup_slot(&key) {
      Ok(pos) => self.entries[pos].1 = value,
      Err(empty_slot) => self.push_new_at(key, value, empty_slot),
    }
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let (idx, del_slot) = match &self.index {
      None => (self.entries.iter().position(|(k, _)| k == key)?, 0),
      Some(ix) => ix.find_or_empty(&self.entries, key).ok()?,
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
    let mut st = Vec::new();
    self.len() == other.len() && self.entries.iter().all(|(k, v)| other.get(k).is_some_and(|ov| eq_step(v, ov, &mut st))) && eq_stack(st)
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
    ser_guarded("config value", &self.entries, s)
  }
}
impl<'de> Deserialize<'de> for ConfigObject {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let mut obj = de_seq_with("config value", Self::with_capacity, |o, (k, v): (String, ConfigValue)| o.insert(k, v), d)?;
    obj.shrink_index_if_small();
    Ok(obj)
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
  pub fn as_bool(&self) -> Option<bool> {
    if let Self::Bool(v) = *self { Some(v) } else { None }
  }
  pub fn as_i64(&self) -> Option<i64> {
    if let Self::Int(v) = *self { Some(v) } else { None }
  }
  pub fn as_f64(&self) -> Option<f64> {
    match *self {
      Self::Float(v) => Some(v),
      Self::Int(v) => Some(v as f64),
      _ => None,
    }
  }
  pub fn as_object_ref(&self) -> Option<&ConfigObject> {
    if let Self::Object(v) = self { Some(v) } else { None }
  }
  pub fn as_object_mut(&mut self) -> Option<&mut ConfigObject> {
    if let Self::Object(v) = self { Some(v) } else { None }
  }
  pub fn as_object(&self) -> Option<&[(String, ConfigValue)]> {
    self.as_object_ref().map(|o| &**o)
  }
  pub fn as_array(&self) -> Option<&[ConfigValue]> {
    if let Self::Array(v) = self { Some(v) } else { None }
  }
  pub fn as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> {
    if let Self::Array(v) = self { Some(v) } else { None }
  }
  pub fn as_str(&self) -> Option<&str> {
    if let Self::String(v) = self { Some(v) } else { None }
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
            match obj.lookup_slot(&k) {
              Ok(_) => return Err(serde::de::Error::custom(format!("duplicate config field `{k}`"))),
              Err(empty_slot) => {
                let v = map.next_value::<UntaggedConfigValue<STRICT_KEYS>>()?.0;
                obj.push_new_at(k, v, empty_slot);
              }
            }
          } else {
            obj.insert(k, map.next_value::<UntaggedConfigValue<STRICT_KEYS>>()?.0);
          }
        }
        obj.shrink_index_if_small();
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
  if let Some(eq) = eq_flat(a, b) {
    return eq;
  }
  let mut st = Vec::new();
  let ok = match (a, b) {
    (ConfigValue::Array(x), ConfigValue::Array(y)) => x.iter().zip(y).all(|(a, b)| eq_step(a, b, &mut st)),
    (ConfigValue::Object(x), ConfigValue::Object(y)) => x.entries.iter().all(|(k, v)| y.get(k).is_some_and(|ov| eq_step(v, ov, &mut st))),
    _ => false,
  };
  ok && (st.is_empty() || eq_stack(st))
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
fn format_path(segs: &SegStack<'_>, from: usize) -> String {
  let mut out = String::from("$");
  for s in segs.iter_from(from) {
    let _ = match s {
      Seg::Field(k) => write!(out, ".{k}"),
      Seg::Index(i) => write!(out, "[{i}]"),
    };
  }
  out
}
fn err(segs: &SegStack<'_>, from: usize, message: String) -> SchemaError {
  SchemaError { path: format_path(segs, from), message }
}
fn num_str(v: &ConfigValue) -> String {
  match v {
    ConfigValue::Int(i) => i.to_string(),
    ConfigValue::Float(f) => f.to_string(),
    _ => String::new(),
  }
}
fn cmp_f64_bound(v: &ConfigValue, b: f64) -> (Option<Ordering>, f64) {
  let ord = match *v {
    ConfigValue::Int(i) => cmp_i64_f64(i, b),
    ConfigValue::Float(f) => f.partial_cmp(&b),
    _ => None,
  };
  (ord, b)
}
fn cmp_i64_bound(v: &ConfigValue, b: i64) -> (Option<Ordering>, i64) {
  let ord = match *v {
    ConfigValue::Int(i) => Some(i.cmp(&b)),
    ConfigValue::Float(f) => cmp_i64_f64(b, f).map(Ordering::reverse),
    _ => None,
  };
  (ord, b)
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

fn compute_kind_mask(s: &SchemaType, d: usize, cache: &mut KindMaskCache) -> (u8, u8, bool) {
  if d >= schema::MAX_SCHEMA_DEPTH {
    return (63, 0, false);
  }
  match s {
    SchemaType::Boolean => (2, 0, true),
    SchemaType::Number { .. } | SchemaType::Integer { .. } => (4, 0, true),
    SchemaType::String { .. } => (8, 0, true),
    SchemaType::Array { .. } | SchemaType::BoundedArray { .. } => (16, 0, true),
    SchemaType::Object { .. } | SchemaType::Map { .. } | SchemaType::DiscriminatedUnion { .. } => (32, 0, true),
    SchemaType::Const { value } => (val_bit(value), 0, true),
    SchemaType::Optional { .. } | SchemaType::Union { .. } => {
      let key = ptr::from_ref(s) as usize;
      if let Some(&(mask, rel_depth)) = cache.get(&key) {
        return if d + usize::from(rel_depth) < schema::MAX_SCHEMA_DEPTH { (mask, rel_depth, true) } else { (63, rel_depth, false) };
      }
      let (mask, rel_depth, exact) = match s {
        SchemaType::Optional { inner } => {
          let (im, id, ex) = compute_kind_mask(inner, d + 1, cache);
          (1 | im, id.saturating_add(1), ex)
        }
        SchemaType::Union { variants } => {
          let (mut mask, mut max_rel, mut exact) = (0u8, 0u8, true);
          for v in variants {
            let (vm, vd, vex) = compute_kind_mask(v, d + 1, cache);
            mask |= vm;
            max_rel = max_rel.max(vd.saturating_add(1));
            if !vex {
              exact = false;
              break;
            }
          }
          (mask, max_rel, exact)
        }
        _ => unreachable!(),
      };
      if exact {
        cache.insert(key, (mask, rel_depth));
      }
      (mask, rel_depth, exact)
    }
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

#[derive(Debug, Clone, Default)]
pub struct VariantMap {
  entries: Vec<(String, SchemaType)>,
  index: Option<KeyIndex>,
}
impl VariantMap {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_capacity(cap: usize) -> Self {
    Self { entries: Vec::with_capacity(cap), index: (cap > VARIANT_INDEX_THRESHOLD).then(|| KeyIndex::with_capacity(cap)) }
  }
  pub fn as_slice(&self) -> &[(String, SchemaType)] {
    &self.entries
  }
  fn lookup_slot(&self, key: &str) -> Result<usize, Option<usize>> {
    match &self.index {
      None => self.entries.iter().position(|(k, _)| k == key).ok_or(None),
      Some(ix) => ix.find_or_empty(&self.entries, key).map(|(i, _)| i).map_err(Some),
    }
  }
  pub fn get(&self, key: &str) -> Option<&SchemaType> {
    self.lookup_slot(key).ok().map(|i| &self.entries[i].1)
  }
  pub fn contains_key(&self, key: &str) -> bool {
    self.lookup_slot(key).is_ok()
  }
  fn shrink_index_if_small(&mut self) {
    if self.entries.len() <= VARIANT_INDEX_THRESHOLD {
      self.index = None;
    }
  }
  pub fn from_entries(entries: Vec<(String, SchemaType)>) -> Self {
    let mut map = Self::with_capacity(entries.len());
    entries.into_iter().for_each(|(k, v)| map.insert(k, v));
    map.shrink_index_if_small();
    map
  }
  pub fn insert(&mut self, key: impl Into<String>, schema: SchemaType) {
    let key = key.into();
    match self.lookup_slot(&key) {
      Ok(pos) => self.entries[pos].1 = schema,
      Err(empty_slot) => {
        let idx = self.entries.len();
        self.entries.push((key, schema));
        match (&mut self.index, empty_slot) {
          (Some(ix), Some(slot)) if self.entries.len() * 2 <= ix.slots.len() => ix.slots[slot] = Some(NonZeroUsize::MIN.saturating_add(idx)),
          (Some(ix), _) => ix.rebuild(&self.entries),
          (None, _) if self.entries.len() > VARIANT_INDEX_THRESHOLD => self.index = Some(KeyIndex::build(&self.entries)),
          (None, _) => {}
        }
      }
    }
  }
}
impl PartialEq for VariantMap {
  fn eq(&self, other: &Self) -> bool {
    self.len() == other.len() && self.entries.iter().all(|(k, v)| other.get(k).is_some_and(|ov| v == ov))
  }
}
impl Deref for VariantMap {
  type Target = [(String, SchemaType)];
  fn deref(&self) -> &Self::Target {
    &self.entries
  }
}
impl From<Vec<(String, SchemaType)>> for VariantMap {
  fn from(entries: Vec<(String, SchemaType)>) -> Self {
    Self::from_entries(entries)
  }
}
impl<'a> IntoIterator for &'a VariantMap {
  type Item = &'a (String, SchemaType);
  type IntoIter = slice::Iter<'a, (String, SchemaType)>;
  fn into_iter(self) -> Self::IntoIter {
    self.entries.iter()
  }
}
impl Serialize for VariantMap {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    ser_guarded("schema", &self.entries, s)
  }
}
impl<'de> Deserialize<'de> for VariantMap {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let mut map = de_seq_with("schema", Self::with_capacity, |m, (k, v): (String, SchemaType)| m.insert(k, v), d)?;
    map.shrink_index_if_small();
    Ok(map)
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
  pub fn with_default(mut self, default: ConfigValue) -> Self {
    self.default = Some(default);
    self
  }
  pub fn with_description(mut self, description: impl Into<String>) -> Self {
    self.description = Some(description.into());
    self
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
  pub fn min_items(mut self, min: usize) -> Self {
    self.min_items = Some(min);
    self
  }
  pub fn max_items(mut self, max: usize) -> Self {
    self.max_items = Some(max);
    self
  }
  pub fn unique_items(mut self, unique: bool) -> Self {
    self.unique_items = unique;
    self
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
  pub fn required_field(self, name: &str, schema: SchemaType) -> Self {
    self.field(name, schema, true)
  }
  pub fn optional_field(self, name: &str, schema: SchemaType) -> Self {
    self.field(name, schema, false)
  }
  pub fn field_with_default(self, name: &str, schema: SchemaType, default: ConfigValue) -> Self {
    self.field(name, schema, false).with_default(default)
  }
  pub fn with_default(mut self, default: ConfigValue) -> Self {
    if let Some(f) = self.last_field() {
      f.default = Some(default);
    }
    self
  }
  pub fn with_description(mut self, description: impl Into<String>) -> Self {
    if let Some(f) = self.last_field() {
      f.description = Some(description.into());
    }
    self
  }
  pub fn lenient(mut self) -> Self {
    self.strict = false;
    self
  }
  pub fn build(self) -> SchemaType {
    SchemaType::Object { fields: self.fields, strict: self.strict }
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

#[derive(Clone, Copy)]
enum Seg<'a> {
  Field(&'a str),
  Index(usize),
}

const INLINE_SEGS: usize = 16;
struct SegStack<'a> {
  inline: [Seg<'a>; INLINE_SEGS],
  len: usize,
  extra: Vec<Seg<'a>>,
}
impl Default for SegStack<'_> {
  #[inline]
  fn default() -> Self {
    Self { inline: [Seg::Index(0); INLINE_SEGS], len: 0, extra: Vec::new() }
  }
}
impl<'a> SegStack<'a> {
  #[inline]
  fn len(&self) -> usize {
    self.len
  }
  #[inline]
  fn push(&mut self, seg: Seg<'a>) {
    if self.len < INLINE_SEGS {
      self.inline[self.len] = seg;
    } else {
      self.extra.push(seg);
    }
    self.len += 1;
  }
  #[inline]
  fn pop(&mut self) {
    if self.len > INLINE_SEGS {
      self.extra.pop();
    }
    self.len = self.len.saturating_sub(1);
  }
  #[inline]
  fn truncate(&mut self, n: usize) {
    if n < self.len {
      if self.len > INLINE_SEGS {
        self.extra.truncate(n.saturating_sub(INLINE_SEGS));
      }
      self.len = n;
    }
  }
  fn iter_from(&self, from: usize) -> impl Iterator<Item = Seg<'a>> + '_ {
    let in_start = from.min(INLINE_SEGS).min(self.len);
    let in_end = self.len.min(INLINE_SEGS);
    let ex_start = from.saturating_sub(INLINE_SEGS);
    self.inline[in_start..in_end].iter().copied().chain(self.extra.get(ex_start..).unwrap_or(&[]).iter().copied())
  }
}

fn check_number<T: fmt::Display>(
  val: &ConfigValue, min: Option<(Option<Ordering>, T)>, max: Option<(Option<Ordering>, T)>, integer: bool, segs: &SegStack<'_>, base: usize,
) -> Result<(), SchemaError> {
  if let ConfigValue::Float(f) = *val {
    if !f.is_finite() {
      return Err(err(segs, base, format!("expected finite number, got {f}")));
    } else if integer && !is_whole_f64(f) {
      return Err(err(segs, base, format!("expected integer, got {f}")));
    } else if integer && !(I64_MIN_F64..-I64_MIN_F64).contains(&f) {
      return Err(err(segs, base, format!("{f} is outside 64-bit signed integer range")));
    }
  }
  for (bound, bad, label, kind) in [(min, Ordering::Less, "below the minimum", "minimum"), (max, Ordering::Greater, "above the maximum", "maximum")] {
    if let Some((ord, m)) = bound {
      if ord == Some(bad) {
        return Err(err(segs, base, format!("{} is {label} {m}", num_str(val))));
      } else if ord.is_none() {
        return Err(err(segs, base, format!("invalid {kind} bound {m}")));
      }
    }
  }
  Ok(())
}

type FieldSetCache<'a> = Vec<(&'a BTreeMap<String, Field>, Option<StrSet<'a>>)>;
#[derive(Default)]
struct EvalCtx<'a> {
  segs: SegStack<'a>,
  base_len: usize,
  one_of: Vec<(&'a [String], Option<StrSet<'a>>)>,
  field_sets: FieldSetCache<'a>,
  kind_masks: KindMaskCache,
  errors: Vec<SchemaError>,
  max_errors: usize,
}
impl EvalCtx<'_> {
  fn collecting(max_errors: usize) -> Self {
    Self { max_errors, ..Self::default() }
  }
  fn is_full(&self) -> bool {
    self.errors.len() >= self.max_errors
  }
  fn push_error(&mut self, e: SchemaError) {
    if self.errors.len() < self.max_errors {
      self.errors.push(e);
    }
  }
}
fn record<const COLLECT: bool>(ctx: &mut EvalCtx<'_>, e: SchemaError) -> Result<(), SchemaError> {
  if !COLLECT {
    return Err(e);
  }
  ctx.push_error(e);
  Ok(())
}
fn fail<'a, const COLLECT: bool>(ctx: &mut EvalCtx<'a>, val: &'a ConfigValue, e: SchemaError) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  record::<COLLECT>(ctx, e).map(|()| Cow::Borrowed(val))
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
fn emit_unknown<const COLLECT: bool>(
  entries: &ConfigObject, segs: &SegStack<'_>, base: usize, errors: &mut Vec<SchemaError>, max_errors: usize, is_known: impl Fn(&str) -> bool,
) -> Result<(), SchemaError> {
  for (u, _) in entries {
    if COLLECT && errors.len() >= max_errors {
      break;
    }
    if !is_known(u) {
      let e = err(segs, base, format!("unknown field \"{u}\""));
      if !COLLECT {
        return Err(e);
      }
      errors.push(e);
    }
  }
  Ok(())
}
fn check_unknown_fields<'a, const COLLECT: bool>(ctx: &mut EvalCtx<'a>, fields: &'a BTreeMap<String, Field>, entries: &'a ConfigObject) -> Result<(), SchemaError> {
  let EvalCtx { segs, base_len, field_sets, errors, max_errors, .. } = ctx;
  let base = *base_len;
  if fields.len() > OBJECT_INDEX_THRESHOLD {
    if let Some((_, slot)) = field_sets.iter_mut().find(|(k, _)| ptr::eq(*k, fields)) {
      let set = slot.get_or_insert_with(|| fields.keys().map(String::as_str).collect());
      return emit_unknown::<COLLECT>(entries, segs, base, errors, *max_errors, |u| set.contains(u));
    }
    if entries.len() > OBJECT_INDEX_THRESHOLD {
      let set: StrSet<'a> = fields.keys().map(String::as_str).collect();
      let res = emit_unknown::<COLLECT>(entries, segs, base, errors, *max_errors, |u| set.contains(u));
      if field_sets.len() < 16 {
        field_sets.push((fields, Some(set)));
      }
      return res;
    }
    if field_sets.len() < 16 {
      field_sets.push((fields, None));
    }
  }
  emit_unknown::<COLLECT>(entries, segs, base, errors, *max_errors, |u| fields.contains_key(u))
}

fn hash_config_value(v: &ConfigValue, state: &KeyHasher, h: &mut ValueHasher, d: usize) {
  use ConfigValue as V;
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
      for item in items {
        if d >= schema::MAX_SCHEMA_DEPTH {
          val_bit(item).hash(h);
        } else {
          hash_config_value(item, state, h, d + 1);
        }
      }
    }
    V::Object(obj) => {
      (7u8, obj.len()).hash(h);
      let mut acc = 0u64;
      for (k, val) in obj {
        let mut eh = state.build_hasher();
        k.hash(&mut eh);
        if d >= schema::MAX_SCHEMA_DEPTH {
          val_bit(val).hash(&mut eh);
        } else {
          hash_config_value(val, state, &mut eh, d + 1);
        }
        acc ^= eh.finish();
      }
      acc.hash(h);
    }
  }
}

fn check_unique_items<const COLLECT: bool>(items: &[ConfigValue], ctx: &mut EvalCtx<'_>) -> Result<(), SchemaError> {
  if items.len() <= 1 || (COLLECT && ctx.is_full()) {
    return Ok(());
  }
  if items.len() <= 16 {
    for i in 1..items.len() {
      if COLLECT && ctx.is_full() {
        return Ok(());
      }
      if let Some(j) = (0..i).find(|&j| deep_equal(&items[j], &items[i])) {
        record::<COLLECT>(ctx, err(&ctx.segs, ctx.base_len, format!("duplicate item at index {i} (matches index {j})")))?;
      }
    }
    return Ok(());
  }
  #[cfg(feature = "std")]
  let state = shared_hasher();
  #[cfg(not(feature = "std"))]
  let state = &KeyHasher::default();
  let cap = (items.len() * 2).next_power_of_two().max(32);
  let mask = cap - 1;
  let mut table: Vec<(u64, Option<NonZeroUsize>)> = vec![(0, None); cap];
  for (i, item) in items.iter().enumerate() {
    if COLLECT && ctx.is_full() {
      return Ok(());
    }
    let mut h = state.build_hasher();
    hash_config_value(item, state, &mut h, 0);
    let hash = h.finish();
    let mut slot = (hash as usize) & mask;
    loop {
      match table[slot] {
        (stored_hash, Some(nz)) => {
          let first = nz.get() - 1;
          if stored_hash == hash && deep_equal(&items[first], item) {
            record::<COLLECT>(ctx, err(&ctx.segs, ctx.base_len, format!("duplicate item at index {i} (matches index {first})")))?;
            break;
          }
          slot = (slot + 1) & mask;
        }
        (_, None) => {
          table[slot] = (hash, Some(NonZeroUsize::MIN.saturating_add(i)));
          break;
        }
      }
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

fn eval_array<'a, const RESOLVE: bool, const COLLECT: bool>(
  items: &'a SchemaType, (min, max, unique): (Option<usize>, Option<usize>, bool), arr: &'a [ConfigValue], val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  if let Some(m) = min
    && arr.len() < m
  {
    record::<COLLECT>(ctx, err(&ctx.segs, ctx.base_len, format!("fewer than {m} items")))?;
  }
  let mut bounded = arr;
  if let Some(m) = max
    && arr.len() > m
  {
    record::<COLLECT>(ctx, err(&ctx.segs, ctx.base_len, format!("more than {m} items")))?;
    bounded = &arr[..m];
  }
  let mut out: Option<Vec<ConfigValue>> = None;
  for (i, item) in bounded.iter().enumerate() {
    if COLLECT && ctx.is_full() {
      break;
    }
    let res = eval_at::<RESOLVE, COLLECT>(Seg::Index(i), items, item, ctx, d + 1)?;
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
    check_unique_items::<COLLECT>(slice, ctx)?;
  }
  if COLLECT && !ctx.errors.is_empty() {
    return Ok(Cow::Borrowed(val));
  }
  Ok(out.map_or(Cow::Borrowed(val), |a| Cow::Owned(ConfigValue::Array(a))))
}

fn eval_at<'a, const RESOLVE: bool, const COLLECT: bool>(seg: Seg<'a>, schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  ctx.segs.push(seg);
  let res = eval::<RESOLVE, COLLECT>(schema, val, ctx, d);
  ctx.segs.pop();
  res
}

fn eval_object<'a, const RESOLVE: bool, const COLLECT: bool>(
  fields: &'a BTreeMap<String, Field>, strict: bool, entries: &'a ConfigObject, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let (mut updates, mut appends) = (Vec::new(), Vec::new());
  let mut matched = 0usize;
  for (k, f) in fields {
    if COLLECT && ctx.is_full() {
      break;
    }
    match if matched < entries.len() { entries.pos(k) } else { None } {
      Some(i) => {
        matched += 1;
        let res = eval_at::<RESOLVE, COLLECT>(Seg::Field(k), &f.schema, &entries.entries[i].1, ctx, d + 1)?;
        if RESOLVE
          && (!COLLECT || ctx.errors.is_empty())
          && let Cow::Owned(u) = res
        {
          updates.push((i, u));
        }
      }
      None if RESOLVE && let Some(def) = &f.default => {
        let res = eval_at::<true, COLLECT>(Seg::Field(k), &f.schema, def, ctx, d + 1)?;
        if !COLLECT || ctx.errors.is_empty() {
          appends.push((k.as_str(), res.into_owned()));
        }
      }
      None if f.required => record::<COLLECT>(ctx, err(&ctx.segs, ctx.base_len, format!("missing required field \"{k}\"")))?,
      None => {}
    }
  }
  if strict && matched != entries.len() && (!COLLECT || !ctx.is_full()) {
    check_unknown_fields::<COLLECT>(ctx, fields, entries)?;
  }
  if (COLLECT && !ctx.errors.is_empty()) || (updates.is_empty() && appends.is_empty()) {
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

enum UnionFail<'a> {
  Skipped(&'a SchemaType),
  Err(SchemaError),
}

fn eval_union<'a, const RESOLVE: bool, const COLLECT: bool>(variants: &'a [SchemaType], v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let (vbit, saved_len, saved_base) = (val_bit(v), ctx.segs.len(), ctx.base_len);
  let mut fails: [Option<UnionFail<'a>>; MAX_UNION_REASONS] = [const { None }; MAX_UNION_REASONS];
  let mut fail_len = 0usize;
  for var in variants {
    if (compute_kind_mask(var, d + 1, &mut ctx.kind_masks).0 & vbit) == 0 {
      if fail_len < MAX_UNION_REASONS {
        fails[fail_len] = Some(UnionFail::Skipped(var));
        fail_len += 1;
      }
      continue;
    }
    ctx.base_len = saved_len;
    let res = eval::<RESOLVE, false>(var, v, ctx, d + 1);
    ctx.segs.truncate(saved_len);
    ctx.base_len = saved_base;
    match res {
      Ok(ok) => return Ok(ok),
      Err(e) if fail_len < MAX_UNION_REASONS => {
        fails[fail_len] = Some(UnionFail::Err(e));
        fail_len += 1;
      }
      Err(_) => {}
    }
  }
  let mut base = None;
  let mut reasons = Vec::with_capacity(fail_len);
  for fail in fails[..fail_len].iter_mut().filter_map(Option::take) {
    match fail {
      UnionFail::Skipped(mut leaf) => {
        let mut ld = d + 1;
        while let SchemaType::Optional { inner } = leaf {
          if ld >= schema::MAX_SCHEMA_DEPTH {
            break;
          }
          leaf = inner;
          ld += 1;
        }
        reasons.push(format!("expected {}, got {}", leaf.name(), v.kind()));
      }
      UnionFail::Err(e) => {
        reasons.push(if e.path == "$" { e.message } else { format!("{}{}: {}", base.get_or_insert_with(|| format_path(&ctx.segs, ctx.base_len)), &e.path[1..], e.message) });
      }
    }
  }
  let s = if reasons.is_empty() {
    String::new()
  } else if variants.len() > MAX_UNION_REASONS {
    format!(" ({}; ... and {} more)", reasons.join("; "), variants.len() - MAX_UNION_REASONS)
  } else {
    format!(" ({})", reasons.join("; "))
  };
  fail::<COLLECT>(ctx, v, err(&ctx.segs, ctx.base_len, format!("no union variant matched a {}{s}", v.kind())))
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

fn eval_discriminated_union<'a, const RESOLVE: bool, const COLLECT: bool>(
  discriminator: &'a str, variants: &'a VariantMap, entries: &'a ConfigObject, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  match entries.get(discriminator) {
    None => fail::<COLLECT>(ctx, val, err(&ctx.segs, ctx.base_len, format!("missing discriminator field \"{discriminator}\""))),
    Some(ConfigValue::String(tag)) => {
      if let Some(branch) = variants.get(tag) {
        return eval::<RESOLVE, COLLECT>(branch, val, ctx, d + 1);
      }
      let expected = if variants.is_empty() {
        String::from("(no variants defined)")
      } else {
        let mut names = String::from("(expected one of: ");
        for (i, (k, _)) in variants.iter().take(MAX_UNION_REASONS).enumerate() {
          if i > 0 {
            names.push_str(", ");
          }
          let _ = write!(names, "{k:?}");
        }
        if variants.len() > MAX_UNION_REASONS {
          let _ = write!(names, ", ... and {} more", variants.len() - MAX_UNION_REASONS);
        }
        names.push(')');
        names
      };
      ctx.segs.push(Seg::Field(discriminator));
      let e = err(&ctx.segs, ctx.base_len, format!("unknown discriminator value {tag:?} for field \"{discriminator}\" {expected}"));
      ctx.segs.pop();
      fail::<COLLECT>(ctx, val, e)
    }
    Some(other) => {
      ctx.segs.push(Seg::Field(discriminator));
      let e = err(&ctx.segs, ctx.base_len, format!("expected string for discriminator field \"{discriminator}\", got {}", other.kind()));
      ctx.segs.pop();
      fail::<COLLECT>(ctx, val, e)
    }
  }
}

fn eval<'a, const RESOLVE: bool, const COLLECT: bool>(schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  use ConfigValue as V;
  if COLLECT && ctx.is_full() {
    return Ok(Cow::Borrowed(val));
  }
  if d >= schema::MAX_SCHEMA_DEPTH {
    return fail::<COLLECT>(ctx, val, err(&ctx.segs, ctx.base_len, format!("schema validation nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH)));
  }
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
    (SchemaType::Const { value }, got) => {
      if deep_equal(got, value) {
        Ok(Cow::Borrowed(val))
      } else {
        let msg = if val_bit(got) != val_bit(value) {
          format!("expected const {}, got {}", format_value_brief(value), got.kind())
        } else if matches!(value, V::Array(_) | V::Object(_)) {
          format!("expected const {} value", value.kind())
        } else {
          format!("expected const {}, got {}", format_value_brief(value), format_value_brief(got))
        };
        fail::<COLLECT>(ctx, val, err(&ctx.segs, ctx.base_len, msg))
      }
    }
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => check_number(val, min.map(|b| cmp_f64_bound(val, b)), max.map(|b| cmp_f64_bound(val, b)), *integer, &ctx.segs, ctx.base_len)
      .map(|()| Cow::Borrowed(val))
      .or_else(|e| fail::<COLLECT>(ctx, val, e)),
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => {
      check_number(val, min.map(|b| cmp_i64_bound(val, b)), max.map(|b| cmp_i64_bound(val, b)), true, &ctx.segs, ctx.base_len).map(|()| Cow::Borrowed(val)).or_else(|e| fail::<COLLECT>(ctx, val, e))
    }
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      if min_len.is_some() || max_len.is_some() {
        let byte_len = s.len();
        if let Some(m) = *min_len
          && byte_len < m
        {
          return fail::<COLLECT>(ctx, val, err(&ctx.segs, ctx.base_len, format!("string shorter than {m} chars")));
        }
        let need_count = min_len.is_some() || max_len.is_some_and(|m| byte_len > m);
        if need_count {
          let len = if s.is_ascii() { byte_len } else { s.chars().count() };
          if let Some(m) = *min_len
            && len < m
          {
            return fail::<COLLECT>(ctx, val, err(&ctx.segs, ctx.base_len, format!("string shorter than {m} chars")));
          } else if let Some(m) = *max_len
            && len > m
          {
            return fail::<COLLECT>(ctx, val, err(&ctx.segs, ctx.base_len, format!("string longer than {m} chars")));
          }
        }
      }
      if let Some(a) = one_of
        && !check_one_of(&mut ctx.one_of, a, s)
      {
        return fail::<COLLECT>(ctx, val, err(&ctx.segs, ctx.base_len, format!("value must be one of {a:?}")));
      }
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => eval_array::<RESOLVE, COLLECT>(items, (None, *max_items, false), arr, val, ctx, d),
    (SchemaType::BoundedArray { items, min_items, max_items, unique_items }, V::Array(arr)) => eval_array::<RESOLVE, COLLECT>(items, (*min_items, *max_items, *unique_items), arr, val, ctx, d),
    (SchemaType::Object { fields, strict }, V::Object(entries)) => eval_object::<RESOLVE, COLLECT>(fields, *strict, entries, val, ctx, d),
    (SchemaType::DiscriminatedUnion { discriminator, variants }, V::Object(entries)) => eval_discriminated_union::<RESOLVE, COLLECT>(discriminator, variants, entries, val, ctx, d),
    (SchemaType::Map { values }, V::Object(entries)) => {
      let mut out: Option<Vec<(String, ConfigValue)>> = None;
      for (i, (k, v)) in entries.iter().enumerate() {
        if COLLECT && ctx.is_full() {
          break;
        }
        let res = eval_at::<RESOLVE, COLLECT>(Seg::Field(k), values, v, ctx, d + 1)?;
        if RESOLVE && (!COLLECT || ctx.errors.is_empty()) && (out.is_some() || matches!(res, Cow::Owned(_))) {
          cow_push(&mut out, entries, i, (k.clone(), res.into_owned()));
        }
      }
      if COLLECT && !ctx.errors.is_empty() {
        return Ok(Cow::Borrowed(val));
      }
      Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
    }
    (SchemaType::Optional { inner }, v) => eval::<RESOLVE, COLLECT>(inner, v, ctx, d + 1),
    (SchemaType::Union { variants }, v) => eval_union::<RESOLVE, COLLECT>(variants, v, ctx, d),
    (_, got) => fail::<COLLECT>(ctx, val, err(&ctx.segs, ctx.base_len, format!("expected {}, got {}", schema.name(), got.kind()))),
  }
}

impl SchemaType {
  pub const fn boolean() -> Self {
    Self::Boolean
  }
  pub const fn string() -> Self {
    Self::String { min_len: None, max_len: None, one_of: None }
  }
  pub fn one_of(values: impl IntoIterator<Item = impl Into<String>>) -> Self {
    Self::String { min_len: None, max_len: None, one_of: Some(values.into_iter().map(Into::into).collect()) }
  }
  pub const fn number() -> Self {
    Self::Number { min: None, max: None, integer: false }
  }
  pub const fn integer() -> Self {
    Self::Integer { min: None, max: None }
  }
  pub const fn integer_range(min: Option<i64>, max: Option<i64>) -> Self {
    Self::Integer { min, max }
  }
  pub const fn number_range(min: Option<f64>, max: Option<f64>) -> Self {
    Self::Number { min, max, integer: false }
  }
  pub fn optional(self) -> Self {
    Self::Optional { inner: Box::new(self) }
  }
  pub fn array(items: SchemaType) -> ArrayBuilder {
    ArrayBuilder { items, min_items: None, max_items: None, unique_items: false }
  }
  pub fn map(values: SchemaType) -> Self {
    Self::Map { values: Box::new(values) }
  }
  pub fn union(variants: impl Into<Vec<SchemaType>>) -> Self {
    Self::Union { variants: variants.into() }
  }
  pub fn const_value(value: impl Into<ConfigValue>) -> Self {
    Self::Const { value: value.into() }
  }
  pub fn discriminated_union(discriminator: impl Into<String>) -> DiscriminatedUnionBuilder {
    DiscriminatedUnionBuilder { discriminator: discriminator.into(), variants: VariantMap::new() }
  }
  pub fn object() -> ObjectBuilder {
    ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None }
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
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    eval::<false, false>(self, value, &mut EvalCtx::default(), 0).map(|_| ())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    eval::<true, false>(self, value, &mut EvalCtx::default(), 0).map(Cow::into_owned)
  }
  pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> {
    let mut ctx = EvalCtx::collecting(schema::MAX_VALIDATION_ERRORS);
    let _ = eval::<false, true>(self, value, &mut ctx, 0);
    if ctx.errors.is_empty() { Ok(()) } else { Err(ctx.errors) }
  }
  pub fn resolve_all(&self, value: &ConfigValue) -> Result<ConfigValue, Vec<SchemaError>> {
    let mut ctx = EvalCtx::collecting(schema::MAX_VALIDATION_ERRORS);
    match eval::<true, true>(self, value, &mut ctx, 0) {
      Ok(v) if ctx.errors.is_empty() => Ok(v.into_owned()),
      Ok(_) => Err(ctx.errors),
      Err(e) => {
        ctx.push_error(e);
        Err(ctx.errors)
      }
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
    let (int_len, ty) = (|n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX)), |s: &str| V::String(s.into()));
    let node = |s: &Self| {
      let mut e = Vec::new();
      s.write_json_schema(depth + 1, &mut e);
      V::Object(ConfigObject::from_unique_entries(e))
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
          props.push((name.clone(), V::Object(ConfigObject::from_unique_entries(prop))));
          if field.required {
            req.push(V::String(name.clone()));
          }
        }
        out.push(("properties".into(), V::Object(ConfigObject::from_unique_entries(props))));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        push_opt(out, "additionalProperties", (*strict).then_some(V::Bool(false)));
      }
      Self::Union { variants } => out.push(("anyOf".into(), V::Array(variants.iter().map(node).collect()))),
      Self::Optional { inner } => out.push(("anyOf".into(), V::Array(vec![node(inner), V::Object(ConfigObject::from_unique_entries(vec![("type".into(), ty("null"))]))]))),
      Self::Map { values } => out.push(("additionalProperties".into(), node(values))),
      Self::Const { value } => out.push(("const".into(), value.clone())),
      Self::DiscriminatedUnion { discriminator, variants } => {
        out.push(("discriminator".into(), V::Object(ConfigObject::from_unique_entries(vec![("propertyName".into(), ty(discriminator))]))));
        out.push(("oneOf".into(), V::Array(variants.iter().map(|(_, s)| node(s)).collect())));
      }
    }
  }
}

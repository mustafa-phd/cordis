use crate::schema::MAX_SCHEMA_DEPTH;
use serde::{Deserialize, Serialize};
use std::{cell::Cell, cmp::Ordering, fmt, ops::Deref, slice};

const OBJECT_INDEX_THRESHOLD: usize = 6;
const MAX_PREALLOC_CAPACITY: usize = 256;
const EMPTY_SLOT: u32 = u32::MAX;
pub(super) const I64_MIN_F64: f64 = i64::MIN as f64;
thread_local! { static SERDE_DEPTH: Cell<usize> = const { Cell::new(0) }; }

#[inline]
pub(super) fn hash_str(s: &str) -> u64 {
  let bytes = s.as_bytes();
  let mut h: u64 = 0xcbf29ce484222325 ^ (bytes.len() as u64);
  let mut i = 0;
  while i + 8 <= bytes.len() {
    let chunk = u64::from_ne_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]);
    h = (h ^ chunk).wrapping_mul(0x9e3779b97f4a7c15);
    i += 8;
  }
  while i < bytes.len() {
    h = (h ^ u64::from(bytes[i])).wrapping_mul(0x100000001b3);
    i += 1;
  }
  h ^ (h >> 33)
}

#[derive(Debug, Clone)]
struct KeyIndex {
  slots: Vec<u32>,
  mask: usize,
}
impl KeyIndex {
  fn table_len(entries: usize) -> usize {
    entries.saturating_mul(10).div_ceil(7).max(8).next_power_of_two()
  }
  fn with_capacity(entries: usize) -> Self {
    let len = Self::table_len(entries);
    Self { slots: vec![EMPTY_SLOT; len], mask: len - 1 }
  }
  fn build(entries: &[(String, ConfigValue)]) -> Self {
    let mut idx = Self::with_capacity(entries.len());
    for (i, (k, _)) in entries.iter().enumerate() {
      idx.insert_new_hashed(hash_str(k), i);
    }
    idx
  }
  #[inline]
  fn get_hashed(&self, entries: &[(String, ConfigValue)], key: &str, hash: u64) -> Option<usize> {
    let mut pos = (hash as usize) & self.mask;
    loop {
      let slot = self.slots[pos];
      if slot == EMPTY_SLOT {
        return None;
      }
      let i = slot as usize;
      if entries[i].0 == key {
        return Some(i);
      }
      pos = (pos + 1) & self.mask;
    }
  }
  #[inline]
  fn insert_new_hashed(&mut self, hash: u64, entry_idx: usize) {
    let mut pos = (hash as usize) & self.mask;
    while self.slots[pos] != EMPTY_SLOT {
      pos = (pos + 1) & self.mask;
    }
    self.slots[pos] = entry_idx as u32;
  }
  #[inline]
  fn lookup_or_empty(&self, entries: &[(String, ConfigValue)], key: &str, hash: u64) -> Result<usize, usize> {
    let mut pos = (hash as usize) & self.mask;
    loop {
      let slot = self.slots[pos];
      if slot == EMPTY_SLOT {
        return Err(pos);
      }
      let i = slot as usize;
      if entries[i].0 == key {
        return Ok(i);
      }
      pos = (pos + 1) & self.mask;
    }
  }
  fn ensure_capacity(&mut self, entries: &[(String, ConfigValue)], next_len: usize) {
    if next_len * 10 > self.slots.len() * 7 {
      *self = Self::build(entries);
    }
  }
  fn remove(&mut self, entries: &[(String, ConfigValue)], key: &str, removed_idx: usize) {
    let mut pos = (hash_str(key) as usize) & self.mask;
    loop {
      let slot = self.slots[pos];
      if slot == EMPTY_SLOT {
        return;
      }
      if slot as usize == removed_idx {
        break;
      }
      pos = (pos + 1) & self.mask;
    }
    let mut hole = pos;
    let mut cur = (hole + 1) & self.mask;
    loop {
      let slot = self.slots[cur];
      if slot == EMPTY_SLOT {
        self.slots[hole] = EMPTY_SLOT;
        return;
      }
      let ideal = (hash_str(&entries[slot as usize].0) as usize) & self.mask;
      let dist_cur = cur.wrapping_sub(ideal) & self.mask;
      let dist_hole = cur.wrapping_sub(hole) & self.mask;
      if dist_cur >= dist_hole {
        self.slots[hole] = slot;
        hole = cur;
      }
      cur = (cur + 1) & self.mask;
    }
  }
  fn remap_slot(&mut self, key: &str, old_idx: usize, new_idx: usize) {
    let mut pos = (hash_str(key) as usize) & self.mask;
    loop {
      let slot = self.slots[pos];
      if slot == EMPTY_SLOT {
        return;
      }
      if slot as usize == old_idx {
        self.slots[pos] = new_idx as u32;
        return;
      }
      pos = (pos + 1) & self.mask;
    }
  }
}

struct DepthGuard;
impl DepthGuard {
  #[inline]
  fn enter<E>(kind: &str, err: impl FnOnce(String) -> E) -> Result<Self, E> {
    if SERDE_DEPTH.with(|d| (d.get() < MAX_SCHEMA_DEPTH).then(|| d.set(d.get() + 1)).is_some()) { Ok(Self) } else { Err(err(format!("{kind} nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"))) }
  }
}
impl Drop for DepthGuard {
  #[inline]
  fn drop(&mut self) {
    SERDE_DEPTH.with(|d| d.set(d.get() - 1));
  }
}
pub(super) fn ser_guarded<T: Serialize + ?Sized, S: serde::Serializer>(kind: &str, v: &T, s: S) -> Result<S::Ok, S::Error> {
  let _g = DepthGuard::enter(kind, serde::ser::Error::custom)?;
  v.serialize(s)
}
pub(super) fn de_guarded<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(kind: &str, d: D) -> Result<T, D::Error> {
  let _g = DepthGuard::enter(kind, serde::de::Error::custom)?;
  T::deserialize(d)
}
pub(super) fn de_guarded_seq<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(kind: &str, d: D) -> Result<Vec<T>, D::Error> {
  de_seq_with(kind, Vec::with_capacity, Vec::push, d)
}
mod guarded_val_seq {
  use super::*;
  pub fn serialize<S: serde::Serializer>(v: &[ConfigValue], s: S) -> Result<S::Ok, S::Error> {
    ser_guarded("config value", v, s)
  }
  pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ConfigValue>, D::Error> {
    de_guarded_seq("config value", d)
  }
}
fn de_seq_with<'de, T: Deserialize<'de>, Out, D: serde::Deserializer<'de>>(kind: &str, init: impl FnOnce(usize) -> Out, push: impl FnMut(&mut Out, T), d: D) -> Result<Out, D::Error> {
  struct V<T, Out, I, P>(I, P, std::marker::PhantomData<(T, Out)>);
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
  d.deserialize_seq(V(init, push, std::marker::PhantomData))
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
  #[inline]
  pub(super) fn pos(&self, key: &str) -> Option<usize> {
    match &self.index {
      None => self.entries.iter().position(|(k, _)| k == key),
      Some(m) => m.get_hashed(&self.entries, key, hash_str(key)),
    }
  }
  #[inline]
  pub(super) fn pos_hashed(&self, key: &str, hash: u64) -> Option<usize> {
    match &self.index {
      None => self.entries.iter().position(|(k, _)| k == key),
      Some(m) => m.get_hashed(&self.entries, key, hash),
    }
  }
  #[inline]
  pub fn get(&self, key: &str) -> Option<&ConfigValue> {
    self.pos(key).map(|i| &self.entries[i].1)
  }
  #[inline]
  pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
    self.pos(key).map(|i| &mut self.entries[i].1)
  }
  #[inline]
  pub fn contains_key(&self, key: &str) -> bool {
    self.pos(key).is_some()
  }
  pub(super) fn from_unique_entries(entries: Vec<(String, ConfigValue)>) -> Self {
    Self { index: (entries.len() > OBJECT_INDEX_THRESHOLD).then(|| KeyIndex::build(&entries)), entries }
  }
  pub fn from_entries(entries: Vec<(String, ConfigValue)>) -> Self {
    let mut m = Self::with_capacity(entries.len());
    for (k, v) in entries {
      m.insert(k, v);
    }
    if m.entries.len() <= OBJECT_INDEX_THRESHOLD {
      m.index = None;
    }
    m
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    if let Some(m) = &mut self.index {
      let h = hash_str(&key);
      match m.lookup_or_empty(&self.entries, &key, h) {
        Ok(pos) => {
          self.entries[pos].1 = value;
          return;
        }
        Err(slot_pos) => {
          let idx = self.entries.len();
          self.entries.push((key, value));
          if self.entries.len() * 10 > m.slots.len() * 7 {
            m.ensure_capacity(&self.entries, self.entries.len());
          } else {
            m.slots[slot_pos] = idx as u32;
          }
          return;
        }
      }
    }
    if let Some(pos) = self.entries.iter().position(|(k, _)| k == &key) {
      self.entries[pos].1 = value;
      return;
    }
    self.entries.push((key, value));
    if self.entries.len() > OBJECT_INDEX_THRESHOLD {
      self.index = Some(KeyIndex::build(&self.entries));
    }
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let idx = self.pos(key)?;
    let last_idx = self.entries.len() - 1;
    if let Some(m) = &mut self.index {
      if self.entries.len() - 1 <= OBJECT_INDEX_THRESHOLD {
        self.index = None;
      } else {
        m.remove(&self.entries, key, idx);
        if idx != last_idx {
          m.remap_slot(&self.entries[last_idx].0, last_idx, idx);
        }
      }
    }
    Some(self.entries.swap_remove(idx).1)
  }
}
impl Deref for ConfigObject {
  type Target = [(String, ConfigValue)];
  fn deref(&self) -> &Self::Target {
    &self.entries
  }
}
impl From<Vec<(String, ConfigValue)>> for ConfigObject {
  fn from(e: Vec<(String, ConfigValue)>) -> Self {
    Self::from_entries(e)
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
    let mut m = de_seq_with("config value", Self::with_capacity, |o, (k, v): (String, ConfigValue)| o.insert(k, v), d)?;
    if m.entries.len() <= OBJECT_INDEX_THRESHOLD {
      m.index = None;
    }
    Ok(m)
  }
}
impl PartialEq for ConfigObject {
  fn eq(&self, other: &Self) -> bool {
    if self.len() != other.len() {
      return false;
    }
    let mut st = Vec::new();
    for (k, v) in &self.entries {
      let Some(ov) = other.get(k) else { return false };
      if !eq_step(v, ov, &mut st) {
        return false;
      }
    }
    st.is_empty() || eq_stack(st)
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
  ($($m:ident(&self) -> Option<$t:ty> => $p:pat => $e:expr;)+) => { $(pub fn $m(&self) -> Option<$t> { match self { $p => Some($e), _ => None } })+ };
  (mut $($m:ident(&mut self) -> Option<$t:ty> => $p:pat => $e:expr;)+) => { $(pub fn $m(&mut self) -> Option<$t> { match self { $p => Some($e), _ => None } })+ };
}
impl ConfigValue {
  pub fn object(entries: impl Into<ConfigObject>) -> Self {
    Self::Object(entries.into())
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
  pub fn get(&self, key: &str) -> Option<&ConfigValue> {
    self.as_object_ref()?.get(key)
  }
  pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
    self.as_object_mut()?.get_mut(key)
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
  pub fn get_path(&self, path: &[PathSegment]) -> Option<&ConfigValue> {
    path.iter().try_fold(self, |cur, seg| match seg {
      PathSegment::Key(k) => cur.get(k),
      PathSegment::Index(i) => cur.as_array()?.get(*i),
    })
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
}
macro_rules! impl_from_cv {
  ($($t:ty => $v:ident $(.$m:ident())?),+ $(,)?) => { $(impl From<$t> for ConfigValue { fn from(v: $t) -> Self { Self::$v(v $(.$m())?) } })+ };
}
impl_from_cv!(bool => Bool, i64 => Int, f64 => Float, String => String, &str => String.into(), Vec<ConfigValue> => Array, ConfigObject => Object);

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
  if let Some(res) = eq_flat(a, b) {
    return res;
  }
  let mut st = Vec::new();
  let ok = match (a, b) {
    (ConfigValue::Array(x), ConfigValue::Array(y)) => x.iter().zip(y).all(|(a, b)| eq_step(a, b, &mut st)),
    (ConfigValue::Object(x), ConfigValue::Object(y)) => x.entries.iter().all(|(k, v)| y.get(k).is_some_and(|ov| eq_step(v, ov, &mut st))),
    _ => false,
  };
  ok && (st.is_empty() || eq_stack(st))
}
fn eq_step<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  eq_flat(a, b).unwrap_or_else(|| {
    st.push((a, b));
    true
  })
}
fn eq_stack<'a>(mut st: Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  while let Some((a, b)) = st.pop() {
    let ok = match (a, b) {
      (ConfigValue::Array(x), ConfigValue::Array(y)) => x.iter().zip(y).all(|(a, b)| eq_step(a, b, &mut st)),
      (ConfigValue::Object(x), ConfigValue::Object(y)) => x.entries.iter().all(|(k, v)| y.get(k).is_some_and(|ov| eq_step(v, ov, &mut st))),
      _ => false,
    };
    if !ok {
      return false;
    }
  }
  true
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

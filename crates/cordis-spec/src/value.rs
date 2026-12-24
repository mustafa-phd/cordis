use crate::schema::MAX_SCHEMA_DEPTH;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::num::NonZeroUsize;
use std::ops::Deref;
use std::slice;

const OBJECT_INDEX_THRESHOLD: usize = 12;
const MAX_PREALLOC_CAPACITY: usize = 256;
pub(super) const I64_MIN_F64: f64 = i64::MIN as f64;

thread_local! { static SERDE_DEPTH: Cell<usize> = const { Cell::new(0) }; }

struct DepthGuard;
impl DepthGuard {
  fn enter<E>(kind: &str, err: impl FnOnce(String) -> E) -> Result<Self, E> {
    if SERDE_DEPTH.with(|d| (d.get() < MAX_SCHEMA_DEPTH).then(|| d.set(d.get() + 1)).is_some()) { Ok(Self) } else { Err(err(format!("{kind} nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"))) }
  }
}
impl Drop for DepthGuard {
  fn drop(&mut self) {
    SERDE_DEPTH.with(|d| d.set(d.get() - 1));
  }
}

fns! {
  pub(super) fn ser_guarded<T: Serialize + ?Sized, S: serde::Serializer>(kind: &str, v: &T, s: S) -> Result<S::Ok, S::Error> { let _g = DepthGuard::enter(kind, serde::ser::Error::custom)?; v.serialize(s) }
  pub(super) fn de_guarded<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(kind: &str, d: D) -> Result<T, D::Error> { let _g = DepthGuard::enter(kind, serde::de::Error::custom)?; T::deserialize(d) }
  pub(super) fn de_guarded_seq<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(kind: &str, d: D) -> Result<Vec<T>, D::Error> { de_seq_with(kind, Vec::with_capacity, Vec::push, d) }
  pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool { eq_flat(a, b).unwrap_or_else(|| { let mut st = Vec::new(); eq_container(a, b, &mut st) && eq_stack(st) }) }
  fn eq_step<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool { eq_flat(a, b).unwrap_or_else(|| { st.push((a, b)); true }) }
  fn eq_stack<'a>(mut stack: Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool { while let Some((a, b)) = stack.pop() { if !eq_container(a, b, &mut stack) { return false; } } true }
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

#[derive(Debug, Clone)]
struct KeyIndex {
  hasher: RandomState,
  slots: Vec<Option<NonZeroUsize>>,
}
impl KeyIndex {
  fn with_capacity(cap: usize) -> Self {
    Self { hasher: RandomState::new(), slots: vec![None; (cap.saturating_mul(2)).next_power_of_two().max(32)] }
  }
  fn build(entries: &[(String, ConfigValue)]) -> Self {
    let mut ix = Self::with_capacity(entries.len());
    for i in 0..entries.len() {
      ix.place(entries, i);
    }
    ix
  }
  fn hash(&self, key: &str) -> usize {
    self.hasher.hash_one(key) as usize
  }
  fn place(&mut self, entries: &[(String, ConfigValue)], idx: usize) {
    let mask = self.slots.len() - 1;
    let mut s = self.hash(&entries[idx].0) & mask;
    while self.slots[s].is_some() {
      s = (s + 1) & mask;
    }
    self.slots[s] = NonZeroUsize::new(idx + 1);
  }
  fn get(&self, entries: &[(String, ConfigValue)], key: &str) -> Option<usize> {
    let mask = self.slots.len() - 1;
    let mut s = self.hash(key) & mask;
    while let Some(nz) = self.slots[s] {
      let idx = nz.get() - 1;
      if entries[idx].0 == key {
        return Some(idx);
      }
      s = (s + 1) & mask;
    }
    None
  }
  fn insert(&mut self, entries: &[(String, ConfigValue)], idx: usize) {
    if entries.len().saturating_mul(2) > self.slots.len() {
      *self = Self::build(entries);
    } else {
      self.place(entries, idx);
    }
  }
  fn remove(&mut self, entries: &[(String, ConfigValue)], key: &str, idx: usize) {
    let mask = self.slots.len() - 1;
    let target = NonZeroUsize::new(idx + 1);
    let mut hole = self.hash(key) & mask;
    while self.slots[hole] != target {
      hole = (hole + 1) & mask;
    }
    let mut cur = (hole + 1) & mask;
    while let Some(nz) = self.slots[cur] {
      let home = self.hash(&entries[nz.get() - 1].0) & mask;
      if (cur.wrapping_sub(home) & mask) > (hole.wrapping_sub(home) & mask) {
        self.slots[hole] = Some(nz);
        hole = cur;
      }
      cur = (cur + 1) & mask;
    }
    self.slots[hole] = None;
    let last = entries.len() - 1;
    if idx < last {
      let old = NonZeroUsize::new(last + 1);
      let mut s = self.hash(&entries[last].0) & mask;
      while self.slots[s] != old {
        s = (s + 1) & mask;
      }
      self.slots[s] = target;
    }
  }
}

#[derive(Debug, Clone, Default)]
pub struct ConfigObject {
  entries: Vec<(String, ConfigValue)>,
  index: Option<KeyIndex>,
}
impl ConfigObject {
  fns! {
    pub fn new() -> Self { Self::default() }
    pub fn with_capacity(cap: usize) -> Self { Self { entries: Vec::with_capacity(cap), index: (cap > OBJECT_INDEX_THRESHOLD).then(|| KeyIndex::with_capacity(cap)) } }
    pub fn as_slice(&self) -> &[(String, ConfigValue)] { &self.entries }
    pub(super) fn pos(&self, key: &str) -> Option<usize> { match &self.index { None => self.entries.iter().position(|(k, _)| k == key), Some(ix) => ix.get(&self.entries, key) } }
    pub fn get(&self, key: &str) -> Option<&ConfigValue> { self.pos(key).map(|i| &self.entries[i].1) }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> { self.pos(key).map(|i| &mut self.entries[i].1) }
    pub fn contains_key(&self, key: &str) -> bool { self.pos(key).is_some() }
    pub(super) fn from_unique_entries(entries: Vec<(String, ConfigValue)>) -> Self { Self { index: (entries.len() > OBJECT_INDEX_THRESHOLD).then(|| KeyIndex::build(&entries)), entries } }
    pub fn from_entries(entries: Vec<(String, ConfigValue)>) -> Self { let mut m = Self::with_capacity(entries.len()); entries.into_iter().for_each(|(k, v)| m.insert(k, v)); if m.entries.len() <= OBJECT_INDEX_THRESHOLD { m.index = None; } m }
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    if let Some(pos) = self.pos(&key) {
      self.entries[pos].1 = value;
      return;
    }
    let idx = self.entries.len();
    self.entries.push((key, value));
    if let Some(ix) = &mut self.index {
      ix.insert(&self.entries, idx);
    } else if self.entries.len() > OBJECT_INDEX_THRESHOLD {
      self.index = Some(KeyIndex::build(&self.entries));
    }
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let idx = self.pos(key)?;
    if self.entries.len() - 1 <= OBJECT_INDEX_THRESHOLD {
      self.index = None;
    } else if let Some(ix) = &mut self.index {
      ix.remove(&self.entries, key, idx);
    }
    Some(self.entries.swap_remove(idx).1)
  }
}
fns! {
  impl Deref for ConfigObject { type Target = [(String, ConfigValue)]; fn deref(&self) -> &Self::Target { &self.entries } }
  impl From<Vec<(String, ConfigValue)>> for ConfigObject { fn from(e: Vec<(String, ConfigValue)>) -> Self { Self::from_entries(e) } }
  impl<'a> IntoIterator for &'a ConfigObject { type Item = &'a (String, ConfigValue); type IntoIter = slice::Iter<'a, (String, ConfigValue)>; fn into_iter(self) -> Self::IntoIter { self.entries.iter() } }
  impl Serialize for ConfigObject { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { ser_guarded("config value", &self.entries, s) } }
  impl<'de> Deserialize<'de> for ConfigObject { fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let mut m = de_seq_with("config value", Self::with_capacity, |o, (k, v): (String, ConfigValue)| o.insert(k, v), d)?; if m.entries.len() <= OBJECT_INDEX_THRESHOLD { m.index = None; } Ok(m) } }
  impl PartialEq for ConfigObject { fn eq(&self, other: &Self) -> bool { let mut st = Vec::new(); self.len() == other.len() && self.entries.iter().all(|(k, v)| other.get(k).is_some_and(|ov| eq_step(v, ov, &mut st))) && eq_stack(st) } }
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
  fns! {
    pub fn object(entries: impl Into<ConfigObject>) -> Self { Self::Object(entries.into()) }
    pub fn is_null(&self) -> bool { matches!(self, Self::Null) }
    pub fn as_f64(&self) -> Option<f64> { match *self { Self::Float(v) => Some(v), Self::Int(v) => Some(v as f64), _ => None } }
    pub fn get(&self, key: &str) -> Option<&ConfigValue> { self.as_object_ref()?.get(key) }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> { self.as_object_mut()?.get_mut(key) }
    pub fn spec_id(&self) -> Option<&str> { self.get("id").and_then(Self::as_str).filter(|s| !s.is_empty()) }
    pub fn spec_name(&self) -> Option<&str> { self.get("name").and_then(Self::as_str) }
    pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) { if let Some(e) = self.as_object_mut() { e.insert(key, value); } }
    pub fn kind(&self) -> &'static str { match self { Self::Null => "null", Self::Bool(_) => "boolean", Self::Int(_) | Self::Float(_) => "number", Self::String(_) => "string", Self::Array(_) => "array", Self::Object(_) => "object" } }
    pub fn get_path(&self, path: &[PathSegment]) -> Option<&ConfigValue> { path.iter().try_fold(self, |cur, seg| match seg { PathSegment::Key(k) => cur.get(k), PathSegment::Index(i) => cur.as_array()?.get(*i) }) }
  }
  cv_accessors! {
    as_bool(&self) -> Option<bool> => Self::Bool(v) => *v;
    as_i64(&self) -> Option<i64> => Self::Int(v) => *v;
    as_object_ref(&self) -> Option<&ConfigObject> => Self::Object(v) => v;
    as_object(&self) -> Option<&[(String, ConfigValue)]> => Self::Object(v) => &**v;
    as_array(&self) -> Option<&[ConfigValue]> => Self::Array(v) => v;
    as_str(&self) -> Option<&str> => Self::String(v) => v;
  }
  cv_accessors! { mut as_object_mut(&mut self) -> Option<&mut ConfigObject> => Self::Object(v) => v; as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> => Self::Array(v) => v; }
}

macro_rules! impl_from_cv { ($($t:ty => $v:ident $(.$m:ident())?),+ $(,)?) => { $(impl From<$t> for ConfigValue { fn from(v: $t) -> Self { Self::$v(v $(.$m())?) } })+ }; }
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

fn eq_container<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  match (a, b) {
    (ConfigValue::Array(x), ConfigValue::Array(y)) => x.iter().zip(y).all(|(a, b)| eq_step(a, b, st)),
    (ConfigValue::Object(x), ConfigValue::Object(y)) => x.entries.iter().all(|(k, v)| y.get(k).is_some_and(|ov| eq_step(v, ov, st))),
    _ => false,
  }
}

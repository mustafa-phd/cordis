use crate::schema::MAX_SCHEMA_DEPTH;
use serde::{Deserialize, Serialize};
use std::{cell::Cell, cmp::Ordering, fmt, ops::Deref, slice};

const OBJECT_INDEX_THRESHOLD: usize = 6;
const MAX_PREALLOC_CAPACITY: usize = 256;
const EMPTY_SLOT: u32 = u32::MAX;
const SLOT_IDX_MASK: u32 = 0x00FF_FFFF;
const SLOT_TAG_MASK: u32 = 0x7F00_0000;
pub(super) const I64_MIN_F64: f64 = i64::MIN as f64;
thread_local! { static SERDE_DEPTH: Cell<usize> = const { Cell::new(0) }; }

#[cfg(feature = "std")]
static HASH_SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(feature = "std")]
#[cold]
#[inline(never)]
fn init_hash_seed() -> u64 {
  use std::hash::{BuildHasher, RandomState};
  use std::sync::atomic::Ordering::Relaxed;
  let s = RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15_u64) | 1;
  match HASH_SEED.compare_exchange(0, s, Relaxed, Relaxed) {
    Ok(_) => s,
    Err(existing) => existing,
  }
}

#[inline(always)]
fn hash_seed() -> u64 {
  #[cfg(feature = "std")]
  {
    let s = HASH_SEED.load(std::sync::atomic::Ordering::Relaxed);
    if s != 0 { s } else { init_hash_seed() }
  }
  #[cfg(not(feature = "std"))]
  {
    0xcbf2_9ce4_8422_2325
  }
}

#[inline(always)]
fn wymix(a: u64, b: u64) -> u64 {
  let r = u128::from(a).wrapping_mul(u128::from(b));
  (r as u64) ^ ((r >> 64) as u64)
}

#[inline(always)]
fn read_u32(b: &[u8]) -> u64 {
  u64::from(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline(always)]
fn read_u64(b: &[u8]) -> u64 {
  u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[cold]
#[inline(never)]
fn hash_str_long(b: &[u8], seed: u64) -> u64 {
  const P0: u64 = 0xa076_1d64_78bd_642f;
  const P1: u64 = 0xe703_7ed1_a0b4_28db;
  let len = b.len();
  let mut h = seed ^ P0;
  let (chunks, _) = b[..len - 1].as_chunks::<16>();
  for chunk in chunks {
    h = wymix(read_u64(&chunk[..8]) ^ P1, read_u64(&chunk[8..]) ^ h);
  }
  wymix(read_u64(&b[len - 16..len - 8]) ^ P1, read_u64(&b[len - 8..]) ^ h ^ (len as u64))
}

#[inline(always)]
pub(super) fn hash_str(s: &str) -> u64 {
  const P1: u64 = 0xe703_7ed1_a0b4_28db;
  const P2: u64 = 0x8ebc_6af0_9c88_c6e3;
  let b = s.as_bytes();
  let len = b.len();
  let seed = hash_seed();
  if len > 16 {
    return hash_str_long(b, seed);
  }
  let (a, c) = if len >= 8 {
    (read_u64(&b[..8]), read_u64(&b[len - 8..]))
  } else if len >= 4 {
    (read_u32(&b[..4]), read_u32(&b[len - 4..]))
  } else if len > 0 {
    ((u64::from(b[0]) << 16) | (u64::from(b[len >> 1]) << 8) | u64::from(b[len - 1]), 0)
  } else {
    (0, 0)
  };
  wymix(a ^ P1, c ^ seed ^ P2 ^ (len as u64))
}

#[inline(always)]
fn slot_tag(hash: u64) -> u32 {
  ((hash >> 57) as u32) << 24
}

#[derive(Debug, Clone)]
pub(super) struct SlotTable {
  slots: Vec<u32>,
  mask: usize,
}
impl SlotTable {
  pub(super) fn with_capacity(entries: usize) -> Self {
    let len = entries.saturating_mul(10).div_ceil(7).max(8).next_power_of_two();
    Self { slots: vec![EMPTY_SLOT; len], mask: len - 1 }
  }
  pub(super) fn build(len: usize, mut hash_at: impl FnMut(usize) -> u64) -> Self {
    let mut table = Self::with_capacity(len);
    for i in 0..len {
      table.insert_new_hashed(hash_at(i), i);
    }
    table
  }
  #[inline]
  pub(super) fn needs_grow(&self, next_len: usize) -> bool {
    next_len * 10 > self.slots.len() * 7
  }
  #[inline]
  pub(super) fn set_slot(&mut self, slot_pos: usize, hash: u64, entry_idx: usize) {
    self.slots[slot_pos] = slot_tag(hash) | (entry_idx as u32 & SLOT_IDX_MASK);
  }
  #[inline]
  pub(super) fn insert_new_hashed(&mut self, hash: u64, entry_idx: usize) {
    let mut pos = (hash as usize) & self.mask;
    while self.slots[pos] != EMPTY_SLOT {
      pos = (pos + 1) & self.mask;
    }
    self.slots[pos] = slot_tag(hash) | (entry_idx as u32 & SLOT_IDX_MASK);
  }
  #[inline]
  pub(super) fn get_hashed(&self, hash: u64, mut eq: impl FnMut(usize) -> bool) -> Option<usize> {
    let tag = slot_tag(hash);
    let mut pos = (hash as usize) & self.mask;
    loop {
      let slot = self.slots[pos];
      if slot == EMPTY_SLOT {
        return None;
      }
      if (slot & SLOT_TAG_MASK) == tag {
        let i = (slot & SLOT_IDX_MASK) as usize;
        if eq(i) {
          return Some(i);
        }
      }
      pos = (pos + 1) & self.mask;
    }
  }
  #[inline]
  pub(super) fn lookup_or_empty(&self, hash: u64, mut eq: impl FnMut(usize) -> bool) -> Result<usize, usize> {
    let tag = slot_tag(hash);
    let mut pos = (hash as usize) & self.mask;
    loop {
      let slot = self.slots[pos];
      if slot == EMPTY_SLOT {
        return Err(pos);
      }
      if (slot & SLOT_TAG_MASK) == tag {
        let i = (slot & SLOT_IDX_MASK) as usize;
        if eq(i) {
          return Ok(i);
        }
      }
      pos = (pos + 1) & self.mask;
    }
  }
  pub(super) fn remove(&mut self, hash: u64, removed_idx: usize, mut hash_at: impl FnMut(usize) -> u64) {
    let mut pos = (hash as usize) & self.mask;
    loop {
      let slot = self.slots[pos];
      if slot == EMPTY_SLOT {
        return;
      }
      if (slot & SLOT_IDX_MASK) as usize == removed_idx {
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
      let ideal = (hash_at((slot & SLOT_IDX_MASK) as usize) as usize) & self.mask;
      let dist_cur = cur.wrapping_sub(ideal) & self.mask;
      let dist_hole = cur.wrapping_sub(hole) & self.mask;
      if dist_cur >= dist_hole {
        self.slots[hole] = slot;
        hole = cur;
      }
      cur = (cur + 1) & self.mask;
    }
  }
  pub(super) fn remap_slot(&mut self, hash: u64, old_idx: usize, new_idx: usize) {
    let mut pos = (hash as usize) & self.mask;
    loop {
      let slot = self.slots[pos];
      if slot == EMPTY_SLOT {
        return;
      }
      if (slot & SLOT_IDX_MASK) as usize == old_idx {
        self.slots[pos] = (slot & SLOT_TAG_MASK) | (new_idx as u32 & SLOT_IDX_MASK);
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
  index: Option<SlotTable>,
}
impl ConfigObject {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_capacity(cap: usize) -> Self {
    Self { entries: Vec::with_capacity(cap), index: (cap > OBJECT_INDEX_THRESHOLD).then(|| SlotTable::with_capacity(cap)) }
  }
  pub fn as_slice(&self) -> &[(String, ConfigValue)] {
    &self.entries
  }
  #[inline]
  pub(super) fn pos(&self, key: &str) -> Option<usize> {
    match &self.index {
      None => self.entries.iter().position(|(k, _)| k == key),
      Some(m) => m.get_hashed(hash_str(key), |i| self.entries[i].0 == key),
    }
  }
  #[inline]
  pub(super) fn pos_hashed(&self, key: &str, hash: u64) -> Option<usize> {
    match &self.index {
      None => self.entries.iter().position(|(k, _)| k == key),
      Some(m) => m.get_hashed(hash, |i| self.entries[i].0 == key),
    }
  }
  #[inline]
  pub fn get(&self, key: &str) -> Option<&ConfigValue> {
    match &self.index {
      None => {
        let kb = key.as_bytes();
        for (k, v) in &self.entries {
          if k.as_bytes() == kb {
            return Some(v);
          }
        }
        None
      }
      Some(m) => self.get_indexed(m, key),
    }
  }
  #[inline]
  fn get_indexed(&self, m: &SlotTable, key: &str) -> Option<&ConfigValue> {
    let kb = key.as_bytes();
    m.get_hashed(hash_str(key), |i| self.entries[i].0.as_bytes() == kb).map(|i| &self.entries[i].1)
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
    let index = (entries.len() > OBJECT_INDEX_THRESHOLD).then(|| SlotTable::build(entries.len(), |i| hash_str(&entries[i].0)));
    Self { entries, index }
  }
  pub fn from_entries(entries: Vec<(String, ConfigValue)>) -> Self {
    if entries.len() <= OBJECT_INDEX_THRESHOLD {
      let mut out: Vec<(String, ConfigValue)> = Vec::with_capacity(entries.len());
      for (k, v) in entries {
        if let Some(pos) = out.iter().position(|(ek, _)| ek == &k) {
          out[pos].1 = v;
        } else {
          out.push((k, v));
        }
      }
      return Self { entries: out, index: None };
    }
    let mut table = SlotTable::with_capacity(entries.len());
    let mut out: Vec<(String, ConfigValue)> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
      let h = hash_str(&k);
      match table.lookup_or_empty(h, |i| out[i].0 == k) {
        Ok(pos) => out[pos].1 = v,
        Err(slot_pos) => {
          table.set_slot(slot_pos, h, out.len());
          out.push((k, v));
        }
      }
    }
    let index = (out.len() > OBJECT_INDEX_THRESHOLD).then_some(table);
    Self { entries: out, index }
  }
  #[cold]
  #[inline(never)]
  fn rebuild_index(entries: &[(String, ConfigValue)]) -> SlotTable {
    SlotTable::build(entries.len(), |i| hash_str(&entries[i].0))
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    if let Some(m) = &mut self.index {
      let h = hash_str(&key);
      match m.lookup_or_empty(h, |i| self.entries[i].0 == key) {
        Ok(pos) => {
          self.entries[pos].1 = value;
          return;
        }
        Err(slot_pos) => {
          let idx = self.entries.len();
          self.entries.push((key, value));
          if m.needs_grow(self.entries.len()) {
            *m = Self::rebuild_index(&self.entries);
          } else {
            m.set_slot(slot_pos, h, idx);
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
      self.index = Some(Self::rebuild_index(&self.entries));
    }
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let idx = self.pos(key)?;
    let last_idx = self.entries.len() - 1;
    if let Some(m) = &mut self.index {
      if self.entries.len() - 1 <= OBJECT_INDEX_THRESHOLD {
        self.index = None;
      } else {
        m.remove(hash_str(key), idx, |i| hash_str(&self.entries[i].0));
        if idx != last_idx {
          m.remap_slot(hash_str(&self.entries[last_idx].0), last_idx, idx);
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
    eq_objects(self, other, &mut st) && (st.is_empty() || eq_stack(st))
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
#[inline]
fn eq_objects<'a>(x: &'a ConfigObject, y: &'a ConfigObject, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  for (i, (k, v)) in x.entries.iter().enumerate() {
    let ov = if y.entries[i].0 == *k {
      &y.entries[i].1
    } else {
      let Some(ov) = y.get(k) else { return false };
      ov
    };
    if !eq_step(v, ov, st) {
      return false;
    }
  }
  true
}
pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
  if let Some(res) = eq_flat(a, b) {
    return res;
  }
  let mut st = Vec::new();
  let ok = match (a, b) {
    (ConfigValue::Array(x), ConfigValue::Array(y)) => x.iter().zip(y).all(|(a, b)| eq_step(a, b, &mut st)),
    (ConfigValue::Object(x), ConfigValue::Object(y)) => eq_objects(x, y, &mut st),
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
      (ConfigValue::Object(x), ConfigValue::Object(y)) => eq_objects(x, y, &mut st),
      _ => false,
    };
    if !ok {
      return false;
    }
  }
  true
}
#[inline(always)]
fn hash_int_val(i: i64) -> u64 {
  wymix(0x3002 ^ hash_seed(), i as u64)
}

fn hash_val_depth(v: &ConfigValue, depth: usize) -> u64 {
  if depth >= MAX_SCHEMA_DEPTH {
    return 0x7001;
  }
  match v {
    ConfigValue::Null => 0x1001,
    ConfigValue::Bool(b) => 0x2000 | u64::from(*b),
    ConfigValue::Int(i) => hash_int_val(*i),
    ConfigValue::Float(f) => {
      if f.is_nan() {
        0x3001
      } else if *f == 0.0 {
        hash_int_val(0)
      } else if (I64_MIN_F64..-I64_MIN_F64).contains(f) && (*f as i64) as f64 == *f {
        hash_int_val(*f as i64)
      } else {
        wymix(0x3003 ^ hash_seed(), f.to_bits())
      }
    }
    ConfigValue::String(s) => wymix(0x4001, hash_str(s)),
    ConfigValue::Array(items) => {
      let mut h = wymix(0x5001, items.len() as u64);
      for item in items {
        h = wymix(h ^ 0x9e37_79b9_7f4a_7c15, hash_val_depth(item, depth + 1));
      }
      h
    }
    ConfigValue::Object(obj) => {
      let mut acc = 0u64;
      for (k, val) in obj.as_slice() {
        let entry_h = wymix(hash_str(k) ^ 0x6001, hash_val_depth(val, depth + 1));
        acc = acc.wrapping_add(entry_h);
      }
      wymix(0x6002 ^ (obj.len() as u64), acc)
    }
  }
}

#[inline]
pub(super) fn hash_config_value(v: &ConfigValue) -> u64 {
  hash_val_depth(v, 0)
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

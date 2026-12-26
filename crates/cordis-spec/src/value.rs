use crate::schema::{MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES};
use serde::{Deserialize, Serialize};
use std::{cell::Cell, cmp::Ordering, fmt, ops::Deref, slice, sync::Arc};

const OBJECT_INDEX_THRESHOLD: usize = 8;
const MAX_PREALLOC_CAPACITY: usize = 256;
const EMPTY_SLOT: u32 = u32::MAX;
const SLOT_IDX_MASK: u32 = 0x00FF_FFFF;
const SLOT_TAG_MASK: u32 = 0x7F00_0000;
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
pub(super) const I64_MIN_F64: f64 = i64::MIN as f64;

#[inline(always)]
pub(super) fn f64_as_exact_i64(f: f64) -> Option<i64> {
  (f.is_finite() && (I64_MIN_F64..-I64_MIN_F64).contains(&f) && (f as i64) as f64 == f).then_some(f as i64)
}

#[inline(always)]
pub(super) fn wymix(a: u64, b: u64) -> u64 {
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

#[inline(always)]
pub(super) fn hash_str(s: &str) -> u64 {
  hash_str_with_seed(s, hash_seed())
}

#[inline(always)]
pub(super) fn key_fp(b: &[u8]) -> u8 {
  if b.is_empty() { 0 } else { (b.len() as u8).wrapping_mul(31) ^ b[b.len() - 1] }
}

#[inline(always)]
pub(super) fn swar_match_mask(fps: u64, fp: u8, len: usize) -> u64 {
  let x = fps ^ SWAR_LO.wrapping_mul(u64::from(fp));
  x.wrapping_sub(SWAR_LO) & !x & SWAR_HI & if len >= 8 { u64::MAX } else { (1u64 << (len << 3)) - 1 }
}

#[inline(always)]
fn slot_tag(hash: u64) -> u32 {
  ((hash >> 57) as u32) << 24
}

pub(super) fn ser_guarded<T: Serialize + ?Sized, S: serde::Serializer>(kind: &str, v: &T, s: S) -> Result<S::Ok, S::Error> {
  let _g = DepthGuard::enter(kind, serde::ser::Error::custom)?;
  v.serialize(s)
}

pub(super) fn de_guarded<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(kind: &str, d: D) -> Result<T, D::Error> {
  let _g = DepthGuard::enter(kind, serde::de::Error::custom)?;
  T::deserialize(d)
}

pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
  eq_flat(a, b).unwrap_or_else(|| eq_root(a, b))
}

pub(super) fn hash_config_value(v: &ConfigValue) -> u64 {
  hash_val_depth(v, 0)
}

fn small_mut(arc: &mut Arc<[(String, ConfigValue)]>) -> Option<&mut [(String, ConfigValue)]> {
  if Arc::get_mut(arc).is_none() {
    *arc = Arc::from(arc.to_vec());
  }
  Arc::get_mut(arc)
}

fn take_small_entries(arc: &mut Arc<[(String, ConfigValue)]>, extra: usize) -> Vec<(String, ConfigValue)> {
  let mut e = Vec::with_capacity(arc.len() + extra);
  match Arc::get_mut(arc) {
    Some(s) => e.extend(s.iter_mut().map(|(k, v)| (std::mem::take(k), std::mem::replace(v, ConfigValue::Null)))),
    None => e.extend_from_slice(arc),
  }
  e
}

#[inline]
fn eq_step<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  eq_flat(a, b).unwrap_or_else(|| {
    st.push((a, b));
    true
  })
}

#[inline(always)]
fn eq_container<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  match (a, b) {
    (ConfigValue::Array(x), ConfigValue::Array(y)) => x.iter().zip(y).all(|(a, b)| eq_step(a, b, st)),
    (ConfigValue::Object(x), ConfigValue::Object(y)) => eq_objects(x, y, st),
    _ => false,
  }
}

#[inline(never)]
fn eq_root(a: &ConfigValue, b: &ConfigValue) -> bool {
  let mut st = Vec::new();
  eq_container(a, b, &mut st) && (st.is_empty() || eq_stack(st))
}

fn eq_stack<'a>(mut st: Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  while let Some((a, b)) = st.pop() {
    if !eq_container(a, b, &mut st) {
      return false;
    }
  }
  true
}
thread_local! {
  static SERDE_DEPTH: Cell<usize> = const { Cell::new(0) };
  static SERDE_SCHEMA_NODES: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

#[cfg(feature = "std")]
static HASH_SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "std")]
#[cold]
#[inline(never)]
fn init_hash_seed() -> u64 {
  use std::{
    hash::{BuildHasher, RandomState},
    sync::atomic::Ordering::Relaxed,
  };
  let s = RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15_u64) | 1;
  HASH_SEED.compare_exchange(0, s, Relaxed, Relaxed).map_or_else(|e| e, |_| s)
}
#[inline(always)]
pub(super) fn hash_seed() -> u64 {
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

#[cold]
#[inline(never)]
fn hash_str_long(b: &[u8], seed: u64) -> u64 {
  const P1: u64 = 0xe703_7ed1_a0b4_28db;
  let (len, mut h) = (b.len(), seed ^ 0xa076_1d64_78bd_642f);
  for chunk in b[..len - 1].as_chunks::<16>().0 {
    h = wymix(read_u64(&chunk[..8]) ^ P1, read_u64(&chunk[8..]) ^ h);
  }
  wymix(read_u64(&b[len - 16..len - 8]) ^ P1, read_u64(&b[len - 8..]) ^ h ^ (len as u64))
}
#[inline(always)]
pub(super) fn hash_str_with_seed(s: &str, seed: u64) -> u64 {
  let (b, len) = (s.as_bytes(), s.len());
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
  wymix(a ^ 0xe703_7ed1_a0b4_28db, c ^ seed ^ 0x8ebc_6af0_9c88_c6e3 ^ (len as u64))
}

#[derive(Debug, Clone)]
pub(super) struct SlotTable(Box<[u32]>);
impl SlotTable {
  pub(super) fn with_capacity(entries: usize) -> Self {
    Self(vec![EMPTY_SLOT; entries.saturating_mul(10).div_ceil(7).max(8).next_power_of_two()].into_boxed_slice())
  }
  pub(super) fn needs_grow(&self, next_len: usize) -> bool {
    next_len * 10 > self.0.len() * 7
  }
  pub(super) fn set_slot(&mut self, pos: usize, hash: u64, idx: usize) {
    self.0[pos] = slot_tag(hash) | (idx as u32 & SLOT_IDX_MASK);
  }
  #[inline(always)]
  pub(super) fn get_hashed(&self, hash: u64, eq: impl FnMut(usize) -> bool) -> Option<usize> {
    self.lookup_or_empty(hash, eq).ok()
  }
  pub(super) fn build(len: usize, mut hash_at: impl FnMut(usize) -> u64) -> Self {
    let mut t = Self::with_capacity(len);
    let (mask, slots) = (t.0.len().wrapping_sub(1), &mut *t.0);
    for i in 0..len {
      let h = hash_at(i);
      let mut pos = (h as usize) & mask;
      while slots[pos] != EMPTY_SLOT {
        pos = pos.wrapping_add(1) & mask;
      }
      slots[pos] = slot_tag(h) | (i as u32 & SLOT_IDX_MASK);
    }
    t
  }
  #[inline(always)]
  pub(super) fn lookup_or_empty(&self, hash: u64, mut eq: impl FnMut(usize) -> bool) -> Result<usize, usize> {
    let (slots, mask, tag) = (&*self.0, self.0.len().wrapping_sub(1), slot_tag(hash));
    let mut pos = (hash as usize) & mask;
    loop {
      let slot = slots[pos];
      if slot == EMPTY_SLOT {
        return Err(pos);
      }
      let i = (slot & SLOT_IDX_MASK) as usize;
      if (slot & SLOT_TAG_MASK) == tag && eq(i) {
        return Ok(i);
      }
      pos = pos.wrapping_add(1) & mask;
    }
  }
  fn find_slot_by_idx(&self, hash: u64, target_idx: usize) -> Option<usize> {
    let (slots, mask) = (&*self.0, self.0.len().checked_sub(1)?);
    let mut pos = (hash as usize) & mask;
    while slots[pos] != EMPTY_SLOT {
      if (slots[pos] & SLOT_IDX_MASK) as usize == target_idx {
        return Some(pos);
      }
      pos = pos.wrapping_add(1) & mask;
    }
    None
  }
  pub(super) fn remove(&mut self, hash: u64, removed_idx: usize, mut hash_at: impl FnMut(usize) -> u64) {
    let Some(mut hole) = self.find_slot_by_idx(hash, removed_idx) else { return };
    let (mask, slots) = (self.0.len() - 1, &mut *self.0);
    let mut cur = (hole + 1) & mask;
    while slots[cur] != EMPTY_SLOT {
      let ideal = (hash_at((slots[cur] & SLOT_IDX_MASK) as usize) as usize) & mask;
      if (cur.wrapping_sub(ideal) & mask) >= (cur.wrapping_sub(hole) & mask) {
        slots[hole] = slots[cur];
        hole = cur;
      }
      cur = (cur + 1) & mask;
    }
    slots[hole] = EMPTY_SLOT;
  }
  pub(super) fn remap_slot(&mut self, hash: u64, old_idx: usize, new_idx: usize) {
    if let Some(pos) = self.find_slot_by_idx(hash, old_idx) {
      self.0[pos] = (self.0[pos] & SLOT_TAG_MASK) | (new_idx as u32 & SLOT_IDX_MASK);
    }
  }
}

struct DepthGuard(bool);

impl DepthGuard {
  fn enter<E>(kind: &str, err: impl FnOnce(String) -> E) -> Result<Self, E> {
    match SERDE_DEPTH.try_with(|d| (d.get() < MAX_SCHEMA_DEPTH).then(|| d.set(d.get() + 1)).is_some()) {
      Ok(true) => Ok(Self(true)),
      Ok(false) => Err(err(format!("{kind} nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"))),
      Err(_) => Ok(Self(false)),
    }
  }
}

impl Drop for DepthGuard {
  fn drop(&mut self) {
    if self.0 {
      let _ = SERDE_DEPTH.try_with(|d| d.set(d.get().saturating_sub(1)));
    }
  }
}

pub(super) struct SchemaNodeGuard(bool);

impl SchemaNodeGuard {
  pub(super) fn enter<E>(err: impl FnOnce(String) -> E) -> Result<Self, E> {
    match SERDE_SCHEMA_NODES.try_with(|c| {
      let (active, count) = c.get();
      let next = count + 1;
      if next > MAX_SCHEMA_NODES {
        return false;
      }
      c.set((active + 1, next));
      true
    }) {
      Ok(true) => Ok(Self(true)),
      Ok(false) => Err(err(format!("schema node limit exceeded (limit: {MAX_SCHEMA_NODES})"))),
      Err(_) => Ok(Self(false)),
    }
  }
}

impl Drop for SchemaNodeGuard {
  fn drop(&mut self) {
    if self.0 {
      let _ = SERDE_SCHEMA_NODES.try_with(|c| {
        let (active, count) = c.get();
        let next_active = active.saturating_sub(1);
        c.set((next_active, if next_active == 0 { 0 } else { count }));
      });
    }
  }
}

pub(super) fn de_guarded_seq<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(kind: &str, d: D) -> Result<Vec<T>, D::Error> {
  struct V<T>(std::marker::PhantomData<T>);
  impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for V<T> {
    type Value = Vec<T>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("sequence")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
      let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_PREALLOC_CAPACITY));
      while let Some(v) = seq.next_element()? {
        out.push(v);
      }
      Ok(out)
    }
  }
  let _g = DepthGuard::enter(kind, serde::de::Error::custom)?;
  d.deserialize_seq(V(std::marker::PhantomData))
}

pub(super) mod guarded_val_seq {
  use super::*;
  pub fn serialize<S: serde::Serializer>(v: &[ConfigValue], s: S) -> Result<S::Ok, S::Error> {
    ser_guarded("config value", v, s)
  }
  pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ConfigValue>, D::Error> {
    de_guarded_seq("config value", d)
  }
}

#[derive(Debug, Clone)]
struct IndexedObject {
  entries: Vec<(String, ConfigValue)>,
  index: SlotTable,
}

impl IndexedObject {
  #[inline(always)]
  fn pos_hashed(&self, key: &str, hash: u64) -> Option<usize> {
    self.index.get_hashed(hash, |i| self.entries[i].0.as_bytes() == key.as_bytes())
  }
  #[cold]
  #[inline(never)]
  fn rebuild_index(entries: &[(String, ConfigValue)]) -> SlotTable {
    let seed = hash_seed();
    SlotTable::build(entries.len(), |i| hash_str_with_seed(&entries[i].0, seed))
  }
  fn insert(&mut self, key: String, value: ConfigValue) {
    let h = hash_str(&key);
    match self.index.lookup_or_empty(h, |i| self.entries[i].0.as_bytes() == key.as_bytes()) {
      Ok(pos) => self.entries[pos].1 = value,
      Err(slot_pos) => {
        let idx = self.entries.len();
        self.entries.push((key, value));
        if self.index.needs_grow(self.entries.len()) {
          self.index = Self::rebuild_index(&self.entries);
        } else {
          self.index.set_slot(slot_pos, h, idx);
        }
      }
    }
  }
}

#[derive(Debug, Clone, Default)]
enum ObjectRepr {
  #[default]
  Empty,
  Small(Arc<[(String, ConfigValue)]>),
  Indexed(Arc<IndexedObject>),
}

impl ObjectRepr {
  fn from_small_vec(entries: Vec<(String, ConfigValue)>) -> Self {
    if entries.is_empty() { Self::Empty } else { Self::Small(Arc::from(entries)) }
  }
}

#[derive(Debug, Clone, Default)]
pub struct ConfigObject(ObjectRepr);
impl ConfigObject {
  pub fn new() -> Self {
    Self(ObjectRepr::Empty)
  }
  pub fn with_capacity(cap: usize) -> Self {
    if cap > OBJECT_INDEX_THRESHOLD { Self(ObjectRepr::Indexed(Arc::new(IndexedObject { entries: Vec::with_capacity(cap), index: SlotTable::with_capacity(cap) }))) } else { Self(ObjectRepr::Empty) }
  }
  #[inline(always)]
  pub fn as_slice(&self) -> &[(String, ConfigValue)] {
    match &self.0 {
      ObjectRepr::Empty => &[],
      ObjectRepr::Small(s) => s,
      ObjectRepr::Indexed(i) => &i.entries,
    }
  }
  #[inline(always)]
  pub(super) fn pos(&self, key: &str) -> Option<usize> {
    match &self.0 {
      ObjectRepr::Empty => None,
      ObjectRepr::Small(s) => s.iter().position(|(k, _)| k.as_bytes() == key.as_bytes()),
      ObjectRepr::Indexed(i) => i.pos_hashed(key, hash_str(key)),
    }
  }
  #[inline(always)]
  pub(super) fn pos_hashed(&self, key: &str, hash: u64) -> Option<usize> {
    match &self.0 {
      ObjectRepr::Empty => None,
      ObjectRepr::Small(s) => s.iter().position(|(k, _)| k.as_bytes() == key.as_bytes()),
      ObjectRepr::Indexed(i) => i.pos_hashed(key, hash),
    }
  }
  #[inline(always)]
  pub(super) fn get_hashed(&self, key: &str, hash: u64) -> Option<&ConfigValue> {
    match &self.0 {
      ObjectRepr::Empty => None,
      ObjectRepr::Small(s) => s.iter().find_map(|(k, v)| (k.as_bytes() == key.as_bytes()).then_some(v)),
      ObjectRepr::Indexed(i) => i.pos_hashed(key, hash).map(|idx| &i.entries[idx].1),
    }
  }
  #[inline(always)]
  pub fn get(&self, key: &str) -> Option<&ConfigValue> {
    match &self.0 {
      ObjectRepr::Empty => None,
      ObjectRepr::Small(s) => s.iter().find_map(|(k, v)| (k.as_bytes() == key.as_bytes()).then_some(v)),
      ObjectRepr::Indexed(i) => i.pos_hashed(key, hash_str(key)).map(|idx| &i.entries[idx].1),
    }
  }
  pub fn contains_key(&self, key: &str) -> bool {
    self.pos(key).is_some()
  }
  pub(super) fn from_small_array<const N: usize>(entries: [(String, ConfigValue); N]) -> Self {
    if N == 0 { Self(ObjectRepr::Empty) } else { Self(ObjectRepr::Small(Arc::from(entries))) }
  }
  fn ptr_eq(&self, other: &Self) -> bool {
    matches!((&self.0, &other.0), (ObjectRepr::Empty, ObjectRepr::Empty))
      || matches!((&self.0, &other.0), (ObjectRepr::Small(a), ObjectRepr::Small(b)) if Arc::ptr_eq(a, b))
      || matches!((&self.0, &other.0), (ObjectRepr::Indexed(a), ObjectRepr::Indexed(b)) if Arc::ptr_eq(a, b))
  }
  pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
    let idx = self.pos(key)?;
    match &mut self.0 {
      ObjectRepr::Empty => None,
      ObjectRepr::Small(arc) => small_mut(arc).map(|s| &mut s[idx].1),
      ObjectRepr::Indexed(arc) => Some(&mut Arc::make_mut(arc).entries[idx].1),
    }
  }
  pub(super) fn from_unique_entries(entries: Vec<(String, ConfigValue)>) -> Self {
    if entries.len() <= OBJECT_INDEX_THRESHOLD {
      return Self(ObjectRepr::from_small_vec(entries));
    }
    let index = IndexedObject::rebuild_index(&entries);
    Self(ObjectRepr::Indexed(Arc::new(IndexedObject { entries, index })))
  }
  pub fn from_entries(mut entries: Vec<(String, ConfigValue)>) -> Self {
    if entries.is_empty() {
      return Self(ObjectRepr::Empty);
    }
    let mut write = 0usize;
    if entries.len() <= OBJECT_INDEX_THRESHOLD {
      let mut fps = 0u64;
      for read in 0..entries.len() {
        let (kb, fp) = (entries[read].0.as_bytes(), key_fp(entries[read].0.as_bytes()));
        let (mut m, mut dup) = (swar_match_mask(fps, fp, write), None);
        while m != 0 && dup.is_none() {
          let i = (m.trailing_zeros() >> 3) as usize;
          if entries[i].0.as_bytes() == kb {
            dup = Some(i);
          }
          m &= m - 1;
        }
        if let Some(pos) = dup {
          entries[pos].1 = std::mem::replace(&mut entries[read].1, ConfigValue::Null);
        } else {
          if write != read {
            entries.swap(write, read);
          }
          fps |= u64::from(fp) << (write << 3);
          write += 1;
        }
      }
      entries.truncate(write);
      return Self(ObjectRepr::Small(Arc::from(entries)));
    }
    let (seed, mut table) = (hash_seed(), SlotTable::with_capacity(entries.len()));
    for read in 0..entries.len() {
      let (h, kb) = (hash_str_with_seed(&entries[read].0, seed), entries[read].0.as_bytes());
      match table.lookup_or_empty(h, |i| entries[i].0.as_bytes() == kb) {
        Ok(pos) => entries[pos].1 = std::mem::replace(&mut entries[read].1, ConfigValue::Null),
        Err(slot_pos) => {
          entries.swap(write, read);
          table.set_slot(slot_pos, h, write);
          write += 1;
        }
      }
    }
    entries.truncate(write);
    if write <= OBJECT_INDEX_THRESHOLD { Self(ObjectRepr::Small(Arc::from(entries))) } else { Self(ObjectRepr::Indexed(Arc::new(IndexedObject { entries, index: table }))) }
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    match &mut self.0 {
      ObjectRepr::Empty => self.0 = ObjectRepr::Small(Arc::from([(key, value)])),
      ObjectRepr::Small(arc) => {
        if let Some(pos) = arc.iter().position(|(k, _)| k.as_bytes() == key.as_bytes()) {
          if let Some(s) = small_mut(arc) {
            s[pos].1 = value;
          }
          return;
        }
        let mut entries = take_small_entries(arc, 1);
        entries.push((key, value));
        self.0 = Self::from_unique_entries(entries).0;
      }
      ObjectRepr::Indexed(arc) => Arc::make_mut(arc).insert(key, value),
    }
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let idx = self.pos(key)?;
    match &mut self.0 {
      ObjectRepr::Empty => None,
      ObjectRepr::Small(arc) => {
        let mut entries = take_small_entries(arc, 0);
        let removed = entries.remove(idx).1;
        self.0 = ObjectRepr::from_small_vec(entries);
        Some(removed)
      }
      ObjectRepr::Indexed(arc) => {
        let inner = Arc::make_mut(arc);
        let last = inner.entries.len() - 1;
        if last <= OBJECT_INDEX_THRESHOLD {
          let removed = inner.entries.swap_remove(idx).1;
          self.0 = ObjectRepr::from_small_vec(std::mem::take(&mut inner.entries));
          return Some(removed);
        }
        let seed = hash_seed();
        inner.index.remove(hash_str_with_seed(key, seed), idx, |i| hash_str_with_seed(&inner.entries[i].0, seed));
        if idx != last {
          inner.index.remap_slot(hash_str_with_seed(&inner.entries[last].0, seed), last, idx);
        }
        Some(inner.entries.swap_remove(idx).1)
      }
    }
  }
}
impl Deref for ConfigObject {
  type Target = [(String, ConfigValue)];
  #[inline(always)]
  fn deref(&self) -> &Self::Target {
    self.as_slice()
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
    self.as_slice().iter()
  }
}

impl Serialize for ConfigObject {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    ser_guarded("config value", self.as_slice(), s)
  }
}

impl<'de> Deserialize<'de> for ConfigObject {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    de_guarded_seq("config value", d).map(Self::from_entries)
  }
}

impl PartialEq for ConfigObject {
  fn eq(&self, other: &Self) -> bool {
    if self.ptr_eq(other) {
      return true;
    }
    let mut st = Vec::new();
    self.len() == other.len() && eq_objects(self, other, &mut st) && eq_stack(st)
  }
}

impl PartialEq for ConfigValue {
  fn eq(&self, other: &Self) -> bool {
    deep_equal(self, other)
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
impl ConfigValue {
  pub fn object(entries: impl Into<ConfigObject>) -> Self {
    Self::Object(entries.into())
  }
  pub fn is_null(&self) -> bool {
    matches!(self, Self::Null)
  }
  pub fn get(&self, key: &str) -> Option<&ConfigValue> {
    self.as_object_ref()?.get(key)
  }
  pub fn spec_id(&self) -> Option<&str> {
    self.get("id").and_then(Self::as_str).filter(|s| !s.is_empty())
  }
  pub fn spec_name(&self) -> Option<&str> {
    self.get("name").and_then(Self::as_str)
  }
  pub fn as_f64(&self) -> Option<f64> {
    match *self {
      Self::Float(v) => Some(v),
      Self::Int(v) => Some(v as f64),
      _ => None,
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
  pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
    self.as_object_mut()?.get_mut(key)
  }
  pub fn as_object_mut(&mut self) -> Option<&mut ConfigObject> {
    match self {
      Self::Object(v) => Some(v),
      _ => None,
    }
  }
  pub fn as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> {
    match self {
      Self::Array(v) => Some(v),
      _ => None,
    }
  }
  pub fn as_bool(&self) -> Option<bool> {
    match self {
      Self::Bool(v) => Some(*v),
      _ => None,
    }
  }
  pub fn as_i64(&self) -> Option<i64> {
    match self {
      Self::Int(v) => Some(*v),
      _ => None,
    }
  }
  pub fn as_object_ref(&self) -> Option<&ConfigObject> {
    match self {
      Self::Object(v) => Some(v),
      _ => None,
    }
  }
  pub fn as_object(&self) -> Option<&[(String, ConfigValue)]> {
    match self {
      Self::Object(v) => Some(v),
      _ => None,
    }
  }
  pub fn as_array(&self) -> Option<&[ConfigValue]> {
    match self {
      Self::Array(v) => Some(v),
      _ => None,
    }
  }
  pub fn as_str(&self) -> Option<&str> {
    match self {
      Self::String(v) => Some(v),
      _ => None,
    }
  }
  pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) {
    if let Some(e) = self.as_object_mut() {
      e.insert(key, value);
    }
  }
}

macro_rules! impl_from_cv {
  ($($t:ty => $v:ident $(.$m:ident())?),+ $(,)?) => {
    $(
      impl From<$t> for ConfigValue {
        fn from(v: $t) -> Self {
          Self::$v(v $(.$m())?)
        }
      }
    )+
  };
}

impl_from_cv!(
  bool => Bool,
  i64 => Int,
  f64 => Float,
  String => String,
  &str => String.into(),
  Vec<ConfigValue> => Array,
  ConfigObject => Object,
);

pub fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  if f.is_nan() {
    None
  } else if f < I64_MIN_F64 {
    Some(Ordering::Greater)
  } else if f >= -I64_MIN_F64 {
    Some(Ordering::Less)
  } else {
    match i.cmp(&(f as i64)) {
      Ordering::Equal => 0.0_f64.partial_cmp(&(f - (f as i64) as f64)),
      ord => Some(ord),
    }
  }
}

#[inline]
fn eq_objects<'a>(x: &'a ConfigObject, y: &'a ConfigObject, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  let (xs, ys) = (x.as_slice(), y.as_slice());
  let seed = if matches!(y.0, ObjectRepr::Indexed(_)) { hash_seed() } else { 0 };
  xs.iter().enumerate().all(|(i, (k, v))| {
    let ov = if ys[i].0 == *k {
      Some(&ys[i].1)
    } else if let ObjectRepr::Indexed(yi) = &y.0 {
      yi.pos_hashed(k, hash_str_with_seed(k, seed)).map(|idx| &yi.entries[idx].1)
    } else {
      y.get(k)
    };
    ov.is_some_and(|ov| eq_step(v, ov, st))
  })
}
#[inline(always)]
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
    (V::Object(x), V::Object(y)) => x.ptr_eq(y).then_some(true).or_else(|| (x.len() != y.len() || x.is_empty()).then_some(x.is_empty() && y.is_empty())),
    _ => Some(false),
  }
}

fn hash_val_depth(v: &ConfigValue, depth: usize) -> u64 {
  if depth >= MAX_SCHEMA_DEPTH {
    return 0x7001;
  }
  let hi = |i: i64| wymix(0x3002 ^ hash_seed(), i as u64);
  match v {
    ConfigValue::Null => 0x1001,
    ConfigValue::Bool(b) => 0x2000 | u64::from(*b),
    ConfigValue::Int(i) => hi(*i),
    ConfigValue::Float(f) if f.is_nan() => 0x3001,
    ConfigValue::Float(f) if *f == 0.0 => hi(0),
    ConfigValue::Float(f) => f64_as_exact_i64(*f).map_or_else(|| wymix(0x3003 ^ hash_seed(), f.to_bits()), hi),
    ConfigValue::String(s) => wymix(0x4001, hash_str(s)),
    ConfigValue::Array(items) => items.iter().fold(wymix(0x5001, items.len() as u64), |h, it| wymix(h ^ 0x9e37_79b9_7f4a_7c15, hash_val_depth(it, depth + 1))),
    ConfigValue::Object(obj) => wymix(0x6002 ^ (obj.len() as u64), obj.as_slice().iter().fold(0u64, |acc, (k, val)| acc.wrapping_add(wymix(hash_str(k) ^ 0x6001, hash_val_depth(val, depth + 1))))),
  }
}

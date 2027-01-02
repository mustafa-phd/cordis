use super::{ConfigValue, eq_child, eq_objects};
use crate::schema::{MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES};
use serde::{Deserialize, Serialize};
use std::{cell::Cell, ops::Deref, slice, sync::Arc};
const OBJECT_INDEX_THRESHOLD: usize = 8;
pub(crate) const EMPTY_SLOT: u32 = u32::MAX;
const SLOT_IDX_MASK: u32 = 0x00FF_FFFF;
const SLOT_TAG_MASK: u32 = 0x7F00_0000;
pub(crate) const I64_MIN_F64: f64 = i64::MIN as f64;
#[inline(always)]
pub(crate) fn f64_as_exact_i64(f: f64) -> Option<i64> {
  (f.is_finite() && (I64_MIN_F64..-I64_MIN_F64).contains(&f) && (f as i64) as f64 == f).then_some(f as i64)
}
#[inline(always)]
pub(super) fn wymix(a: u64, b: u64) -> u64 {
  let r = u128::from(a).wrapping_mul(u128::from(b));
  (r as u64) ^ ((r >> 64) as u64)
}
static HASH_SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cold]
#[inline(never)]
fn init_hash_seed() -> u64 {
  use std::sync::atomic::Ordering::Relaxed;
  let s = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0x9e37_79b9_7f4a_7c15_u64) | 1;
  HASH_SEED.compare_exchange(0, s, Relaxed, Relaxed).map_or_else(|e| e, |_| s)
}
#[inline(always)]
pub(crate) fn hash_seed() -> u64 {
  let s = HASH_SEED.load(std::sync::atomic::Ordering::Relaxed);
  if s != 0 { s } else { init_hash_seed() }
}
#[cold]
#[inline(never)]
fn hash_str_long(b: &[u8], seed: u64) -> u64 {
  const P1: u64 = 0xe703_7ed1_a0b4_28db;
  let mix16 = |c: &[u8; 16], h: u64| wymix(u64::from_ne_bytes(*c.first_chunk::<8>().unwrap_or(&[0; 8])) ^ P1, u64::from_ne_bytes(*c.last_chunk::<8>().unwrap_or(&[0; 8])) ^ h);
  let h = b[..b.len() - 1].as_chunks::<16>().0.iter().fold(seed ^ 0xa076_1d64_78bd_642f, |h, c| mix16(c, h));
  b.last_chunk::<16>().map_or(h, |c| mix16(c, h ^ (b.len() as u64)))
}
#[inline(always)]
pub(crate) fn hash_str_with_seed(s: &str, seed: u64) -> u64 {
  let (b, len) = (s.as_bytes(), s.len());
  if len > 16 {
    return hash_str_long(b, seed);
  }
  let (a, c) = if let (Some(h), Some(t)) = (b.first_chunk::<8>(), b.last_chunk::<8>()) {
    (u64::from_ne_bytes(*h), u64::from_ne_bytes(*t))
  } else if let (Some(h), Some(t)) = (b.first_chunk::<4>(), b.last_chunk::<4>()) {
    (u64::from(u32::from_ne_bytes(*h)), u64::from(u32::from_ne_bytes(*t)))
  } else if len > 0 {
    ((u64::from(b[0]) << 16) | (u64::from(b[len >> 1]) << 8) | u64::from(b[len - 1]), 0)
  } else {
    (0, 0)
  };
  wymix(a ^ 0xe703_7ed1_a0b4_28db, c ^ seed ^ 0x8ebc_6af0_9c88_c6e3 ^ (len as u64))
}
#[inline(always)]
pub(crate) fn slot_table_cap(entries: usize) -> usize {
  entries.saturating_mul(10).div_ceil(7).max(8).next_power_of_two()
}
#[inline(always)]
pub(crate) fn set_slot_in(slots: &mut [u32], pos: usize, hash: u64, idx: usize) {
  slots[pos] = (((hash >> 57) as u32) << 24) | (idx as u32 & SLOT_IDX_MASK);
}
#[inline(always)]
fn probe_slice<S, E>(
  slots: &[u32], hash: u64, state: &mut S, mut on_step: impl FnMut(&mut S) -> Result<(), E>, mut eq: impl FnMut(usize, &mut S) -> Result<bool, E>,
) -> Result<Result<(usize, usize), usize>, E> {
  let (tag, Some(mask)) = (((hash >> 57) as u32) << 24, slots.len().checked_sub(1)) else { return Ok(Err(0)) };
  let mut pos = (hash as usize) & mask;
  loop {
    on_step(state)?;
    match slots[pos] {
      EMPTY_SLOT => return Ok(Err(pos)),
      s if (s & SLOT_TAG_MASK) == tag && eq((s & SLOT_IDX_MASK) as usize, state)? => return Ok(Ok((pos, (s & SLOT_IDX_MASK) as usize))),
      _ => pos = (pos + 1) & mask,
    }
  }
}
#[inline(always)]
pub(crate) fn try_lookup_or_empty_slice<E>(
  slots: &[u32], hash: u64, steps: &mut usize, mut step_err: impl FnMut() -> E, eq: impl FnMut(usize, &mut usize) -> Result<bool, E>,
) -> Result<Result<usize, usize>, E> {
  probe_slice(
    slots,
    hash,
    steps,
    |s| {
      if *s == 0 {
        return Err(step_err());
      }
      *s -= 1;
      Ok(())
    },
    eq,
  )
  .map(|r| r.map(|(_, i)| i))
}
#[derive(Debug, Clone, Default)]
pub(crate) struct SlotTable(pub(crate) Box<[u32]>);
impl SlotTable {
  pub(crate) fn with_capacity(entries: usize) -> Self {
    Self(vec![EMPTY_SLOT; slot_table_cap(entries)].into_boxed_slice())
  }
  #[inline(always)]
  pub(crate) fn set_slot(&mut self, pos: usize, hash: u64, idx: usize) {
    set_slot_in(&mut self.0, pos, hash, idx);
  }
  #[inline(always)]
  pub(crate) fn get_hashed(&self, hash: u64, eq: impl FnMut(usize) -> bool) -> Option<usize> {
    self.lookup_or_empty(hash, eq).ok()
  }
  #[inline(always)]
  fn insert_unique(&mut self, h: u64, idx: usize) {
    let mask = self.0.len() - 1;
    let mut pos = (h as usize) & mask;
    while self.0[pos] != EMPTY_SLOT {
      pos = (pos + 1) & mask;
    }
    self.set_slot(pos, h, idx);
  }
  pub(crate) fn build(len: usize, mut hash_at: impl FnMut(usize) -> u64) -> Self {
    let mut t = Self::with_capacity(len);
    for i in 0..len {
      t.insert_unique(hash_at(i), i);
    }
    t
  }
  #[inline(always)]
  fn probe_infallible(&self, hash: u64, mut eq: impl FnMut(usize) -> bool) -> Result<(usize, usize), usize> {
    let Ok(res) = probe_slice::<(), std::convert::Infallible>(&self.0, hash, &mut (), |_| Ok(()), |i, ()| Ok(eq(i)));
    res
  }
  fn replace_index(&mut self, hash: u64, old_idx: usize, new_idx: usize) {
    let Some(mask) = self.0.len().checked_sub(1) else { return };
    let slots = &mut *self.0;
    let mut pos = (hash as usize) & mask;
    while slots[pos] != EMPTY_SLOT {
      if (slots[pos] & SLOT_IDX_MASK) as usize == old_idx {
        slots[pos] = (slots[pos] & SLOT_TAG_MASK) | (new_idx as u32 & SLOT_IDX_MASK);
        return;
      }
      pos = (pos + 1) & mask;
    }
  }
  fn remove_slot(&mut self, rem_pos: usize, mut hash_at: impl FnMut(usize) -> u64) {
    let Some(mask) = self.0.len().checked_sub(1) else { return };
    let slots = &mut *self.0;
    let (mut hole, mut cur) = (rem_pos, (rem_pos + 1) & mask);
    while slots[cur] != EMPTY_SLOT {
      let ideal = (hash_at((slots[cur] & SLOT_IDX_MASK) as usize) as usize) & mask;
      if (hole.wrapping_sub(ideal) & mask) < (cur.wrapping_sub(ideal) & mask) {
        slots[hole] = slots[cur];
        hole = cur;
      }
      cur = (cur + 1) & mask;
    }
    slots[hole] = EMPTY_SLOT;
  }
  #[inline(always)]
  pub(crate) fn lookup_or_empty(&self, hash: u64, eq: impl FnMut(usize) -> bool) -> Result<usize, usize> {
    self.probe_infallible(hash, eq).map(|(_, i)| i)
  }
}
thread_local! { static SERDE_STATE: Cell<(usize, usize, usize)> = const { Cell::new((0, 0, 0)) }; }
pub(crate) struct SerdeGuard(bool);
impl Drop for SerdeGuard {
  fn drop(&mut self) {
    _ = SERDE_STATE.try_with(|c| {
      let (d, a, n) = c.get();
      c.set(if self.0 { (d, a.saturating_sub(1), if a <= 1 { 0 } else { n }) } else { (d.saturating_sub(1), a, n) });
    });
  }
}
impl SerdeGuard {
  #[inline(always)]
  pub(crate) fn enter<E>(node: bool, err: impl FnOnce(String) -> E) -> Result<Self, E> {
    match SERDE_STATE.try_with(|c| {
      let (d, a, n) = c.get();
      if node { (n < MAX_SCHEMA_NODES).then(|| c.set((d, a + 1, n + 1))).is_some() } else { (d < MAX_SCHEMA_DEPTH).then(|| c.set((d + 1, a, n))).is_some() }
    }) {
      Ok(true) => Ok(Self(node)),
      Err(_) => Err(err("serde guard state unavailable".to_owned())),
      Ok(false) => Err(err(if node { format!("schema node limit exceeded (limit: {MAX_SCHEMA_NODES})") } else { format!("nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})") })),
    }
  }
}
pub(crate) mod guarded {
  use super::*;
  pub(crate) fn serialize<T: Serialize + ?Sized, S: serde::Serializer>(v: &T, s: S) -> Result<S::Ok, S::Error> {
    SerdeGuard::enter(false, serde::ser::Error::custom).and_then(|_g| v.serialize(s))
  }
  pub(crate) fn deserialize<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    SerdeGuard::enter(false, serde::de::Error::custom).and_then(|_g| T::deserialize(d))
  }
}
#[derive(Debug, Clone)]
pub(super) struct ObjectData(pub(super) Vec<(String, ConfigValue)>, pub(super) SlotTable);
fn rebuild_index(entries: &[(String, ConfigValue)]) -> SlotTable {
  let seed = hash_seed();
  SlotTable::build(entries.len(), |i| hash_str_with_seed(&entries[i].0, seed))
}
#[derive(Debug, Clone, Default)]
pub struct ConfigObject(pub(super) Option<Arc<ObjectData>>);
impl ConfigObject {
  pub fn new() -> Self {
    Self(None)
  }
  pub fn with_capacity(cap: usize) -> Self {
    Self((cap > 0).then(|| Arc::new(ObjectData(Vec::with_capacity(cap), if cap > OBJECT_INDEX_THRESHOLD { SlotTable::with_capacity(cap) } else { SlotTable::default() }))))
  }
  #[inline(always)]
  pub fn as_slice(&self) -> &[(String, ConfigValue)] {
    self.0.as_deref().map_or(&[], |d| &d.0)
  }
  #[inline(always)]
  fn pos_slot(&self, key: &str, hash: Option<u64>) -> Option<(usize, usize)> {
    let d = self.0.as_deref()?;
    if d.1.0.is_empty() {
      d.0.iter().position(|(k, _)| k.as_bytes() == key.as_bytes()).map(|i| (0, i))
    } else {
      d.1.probe_infallible(hash.unwrap_or_else(|| hash_str_with_seed(key, hash_seed())), |i| d.0[i].0.as_bytes() == key.as_bytes()).ok()
    }
  }
  #[inline(always)]
  pub(crate) fn pos(&self, key: &str, hash: Option<u64>) -> Option<usize> {
    self.pos_slot(key, hash).map(|(_, i)| i)
  }
  #[inline(always)]
  pub fn get(&self, key: &str) -> Option<&ConfigValue> {
    Some(&self.as_slice()[self.pos(key, None)?].1)
  }
  #[inline(always)]
  pub fn contains_key(&self, key: &str) -> bool {
    self.pos(key, None).is_some()
  }
  #[inline(always)]
  pub(crate) fn ptr_eq(&self, other: &Self) -> bool {
    matches!((&self.0, &other.0), (None, None)) || self.0.as_ref().zip(other.0.as_ref()).is_some_and(|(a, b)| Arc::ptr_eq(a, b))
  }
  #[inline(always)]
  pub(crate) fn is_unique(&self) -> bool {
    self.0.as_ref().is_none_or(|a| Arc::strong_count(a) == 1)
  }
  #[inline(always)]
  pub(crate) fn entries_mut(&mut self) -> &mut [(String, ConfigValue)] {
    match &mut self.0 {
      Some(a) => &mut Arc::make_mut(a).0,
      None => &mut [],
    }
  }
  pub(crate) fn truncate_and_reindex(&mut self, len: usize) {
    let Some(a) = &mut self.0 else { return };
    if len == 0 {
      self.0 = None;
      return;
    }
    let d = Arc::make_mut(a);
    d.0.truncate(len);
    d.1 = if len > OBJECT_INDEX_THRESHOLD { rebuild_index(&d.0) } else { SlotTable::default() };
  }
  pub(crate) fn extend_new_entries(&mut self, extra: usize) -> &mut Vec<(String, ConfigValue)> {
    let d = Arc::make_mut(self.0.get_or_insert_with(|| Arc::new(ObjectData(Vec::with_capacity(extra), SlotTable::default()))));
    d.0.reserve(extra);
    &mut d.0
  }
  pub(crate) fn sync_index_after_append(&mut self, old_len: usize) {
    let Some(a) = &mut self.0 else { return };
    let d = Arc::make_mut(a);
    let (len, cap) = (d.0.len(), d.1.0.len());
    if len <= old_len {
      return;
    }
    if (cap == 0 && len > OBJECT_INDEX_THRESHOLD) || (cap > 0 && len * 10 > cap * 7) {
      d.1 = rebuild_index(&d.0);
    } else if cap > 0 {
      let seed = hash_seed();
      for (i, (k, _)) in d.0.iter().enumerate().skip(old_len) {
        d.1.insert_unique(hash_str_with_seed(k, seed), i);
      }
    }
  }
  fn data_mut(&mut self) -> &mut ObjectData {
    Arc::make_mut(self.0.get_or_insert_with(|| Arc::new(ObjectData(Vec::with_capacity(4), SlotTable::default()))))
  }
  #[inline(always)]
  pub(crate) fn clone_index_for(&self, entries: &[(String, ConfigValue)], old_len: usize) -> Option<SlotTable> {
    let d = self.0.as_deref()?;
    let cap = d.1.0.len();
    if cap == 0 || entries.len() * 10 > cap * 7 {
      return None;
    }
    let mut idx = d.1.clone();
    if entries.len() > old_len {
      let seed = hash_seed();
      for (i, (k, _)) in entries.iter().enumerate().skip(old_len) {
        idx.insert_unique(hash_str_with_seed(k, seed), i);
      }
    }
    Some(idx)
  }
  #[inline(always)]
  pub(crate) fn from_deduped(entries: Vec<(String, ConfigValue)>, index: Option<SlotTable>) -> Self {
    if entries.is_empty() {
      Self(None)
    } else {
      let idx = index.unwrap_or_else(|| if entries.len() > OBJECT_INDEX_THRESHOLD { rebuild_index(&entries) } else { SlotTable::default() });
      Self(Some(Arc::new(ObjectData(entries, idx))))
    }
  }
  pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
    let idx = self.pos(key, None)?;
    Some(&mut self.data_mut().0[idx].1)
  }
  #[inline]
  fn lookup_entry(entries: &[(String, ConfigValue)], key: &str, indexed: Option<(u64, &SlotTable)>) -> (u64, Result<usize, usize>) {
    let kb = key.as_bytes();
    match indexed {
      None => (0, entries.iter().position(|(k, _)| k.as_bytes() == kb).ok_or(0)),
      Some((seed, tbl)) => {
        let h = hash_str_with_seed(key, seed);
        (h, tbl.lookup_or_empty(h, |i| entries[i].0.as_bytes() == kb))
      }
    }
  }
  pub fn from_entries(mut entries: Vec<(String, ConfigValue)>) -> Self {
    let mut write = 0usize;
    let mut indexed = (entries.len() > OBJECT_INDEX_THRESHOLD).then(|| (hash_seed(), SlotTable::with_capacity(entries.len())));
    for read in 0..entries.len() {
      let (h, found) = Self::lookup_entry(&entries[..write], &entries[read].0, indexed.as_ref().map(|(s, t)| (*s, t)));
      match found {
        Ok(pos) => entries[pos].1 = std::mem::replace(&mut entries[read].1, ConfigValue::Null),
        Err(sp) => {
          if write != read {
            entries.swap(write, read);
          }
          if let Some((_, tbl)) = &mut indexed {
            tbl.set_slot(sp, h, write);
          }
          write += 1;
        }
      }
    }
    entries.truncate(write);
    Self::from_deduped(entries, indexed.and_then(|(_, t)| (write > OBJECT_INDEX_THRESHOLD).then_some(t)))
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let (key, inner) = (key.into(), self.data_mut());
    let (h, found) = Self::lookup_entry(&inner.0, &key, (!inner.1.0.is_empty()).then(|| (hash_seed(), &inner.1)));
    match found {
      Ok(pos) => inner.0[pos].1 = value,
      Err(sp) => {
        inner.0.push((key, value));
        let (len, cap) = (inner.0.len(), inner.1.0.len());
        if (cap == 0 && len > OBJECT_INDEX_THRESHOLD) || (cap > 0 && len * 10 > cap * 7) {
          inner.1 = rebuild_index(&inner.0)
        } else if cap > 0 {
          inner.1.set_slot(sp, h, len - 1)
        }
      }
    }
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let (rem_pos, idx) = self.pos_slot(key, None)?;
    let inner = self.data_mut();
    let indexed = !inner.1.0.is_empty();
    let last_idx = inner.0.len() - 1;
    let removed = if indexed { inner.0.swap_remove(idx).1 } else { inner.0.remove(idx).1 };
    let len = inner.0.len();
    if len == 0 {
      self.0 = None;
    } else if indexed {
      if len <= OBJECT_INDEX_THRESHOLD {
        inner.1 = SlotTable::default();
      } else {
        let seed = hash_seed();
        if idx != last_idx {
          inner.1.replace_index(hash_str_with_seed(&inner.0[idx].0, seed), last_idx, idx);
        }
        inner.1.remove_slot(rem_pos, |i| hash_str_with_seed(&inner.0[i].0, seed));
      }
    }
    Some(removed)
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
    guarded::serialize(self.as_slice(), s)
  }
}
impl<'de> Deserialize<'de> for ConfigObject {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    guarded::deserialize(d).map(Self::from_entries)
  }
}
impl PartialEq for ConfigObject {
  fn eq(&self, other: &Self) -> bool {
    self.ptr_eq(other) || (self.len() == other.len() && eq_objects(self, other, |p, q| eq_child::<false>(p, q, 1, &mut 0)) == Ok(true))
  }
}

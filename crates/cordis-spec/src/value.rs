use crate::schema::{MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES};
use serde::{Deserialize, Serialize};
use std::{cell::Cell, cmp::Ordering, ops::Deref, slice, sync::Arc};
const OBJECT_INDEX_THRESHOLD: usize = 8;
const EMPTY_SLOT: u32 = u32::MAX;
const SLOT_IDX_MASK: u32 = 0x00FF_FFFF;
const SLOT_TAG_MASK: u32 = 0x7F00_0000;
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
static HASH_SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cold]
#[inline(never)]
fn init_hash_seed() -> u64 {
  use std::sync::atomic::Ordering::Relaxed;
  #[cfg(feature = "std")]
  let s = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0x9e37_79b9_7f4a_7c15_u64) | 1;
  #[cfg(not(feature = "std"))]
  let s = {
    let stack = 0u64;
    wymix(0xcbf2_9ce4_8422_2325 ^ (std::ptr::from_ref(&HASH_SEED) as usize as u64), (std::ptr::from_ref(&stack) as usize as u64) ^ 0x9e37_79b9_7f4a_7c15) | 1
  };
  HASH_SEED.compare_exchange(0, s, Relaxed, Relaxed).unwrap_or_else(|e| e)
}
#[inline(always)]
pub(super) fn hash_seed() -> u64 {
  let s = HASH_SEED.load(std::sync::atomic::Ordering::Relaxed);
  if s != 0 { s } else { init_hash_seed() }
}
pub(super) fn unique_hash_seed() -> u64 {
  #[cfg(feature = "std")]
  {
    std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), hash_seed()) | 1
  }
  #[cfg(not(feature = "std"))]
  {
    static SALT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = SALT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    wymix(hash_seed(), n.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xa076_1d64_78bd_642f) | 1
  }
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
pub(super) fn hash_str_with_seed(s: &str, seed: u64) -> u64 {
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
#[derive(Debug, Clone, Default)]
pub(super) struct SlotTable(Box<[u32]>);
impl SlotTable {
  pub(super) fn with_capacity(entries: usize) -> Self {
    Self(vec![EMPTY_SLOT; entries.saturating_mul(10).div_ceil(7).max(8).next_power_of_two()].into_boxed_slice())
  }
  #[inline(always)]
  pub(super) fn set_slot(&mut self, pos: usize, hash: u64, idx: usize) {
    self.0[pos] = (((hash >> 57) as u32) << 24) | (idx as u32 & SLOT_IDX_MASK);
  }
  #[inline(always)]
  pub(super) fn get_hashed(&self, hash: u64, eq: impl FnMut(usize) -> bool) -> Option<usize> {
    self.lookup_or_empty(hash, eq).ok()
  }
  pub(super) fn build(len: usize, mut hash_at: impl FnMut(usize) -> u64) -> Self {
    let mut t = Self::with_capacity(len);
    let (mask, slots) = (t.0.len() - 1, &mut *t.0);
    for i in 0..len {
      let h = hash_at(i);
      let mut pos = (h as usize) & mask;
      while slots[pos] != EMPTY_SLOT {
        pos = (pos + 1) & mask;
      }
      slots[pos] = (((h >> 57) as u32) << 24) | (i as u32 & SLOT_IDX_MASK);
    }
    t
  }
  #[inline(always)]
  pub(super) fn lookup_slot(&self, hash: u64, mut eq: impl FnMut(usize) -> bool) -> Option<(usize, usize)> {
    let (slots, tag, Some(mask)) = (&*self.0, ((hash >> 57) as u32) << 24, self.0.len().checked_sub(1)) else { return None };
    let mut pos = (hash as usize) & mask;
    loop {
      match slots[pos] {
        EMPTY_SLOT => return None,
        s if (s & SLOT_TAG_MASK) == tag && eq((s & SLOT_IDX_MASK) as usize) => return Some((pos, (s & SLOT_IDX_MASK) as usize)),
        _ => pos = (pos + 1) & mask,
      }
    }
  }
  pub(super) fn replace_index(&mut self, hash: u64, old_idx: usize, new_idx: usize) {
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
  pub(super) fn remove_slot(&mut self, rem_pos: usize, mut hash_at: impl FnMut(usize) -> u64) {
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
  pub(super) fn lookup_or_empty(&self, hash: u64, mut eq: impl FnMut(usize) -> bool) -> Result<usize, usize> {
    let (slots, tag, Some(mask)) = (&*self.0, ((hash >> 57) as u32) << 24, self.0.len().checked_sub(1)) else { return Err(0) };
    let mut pos = (hash as usize) & mask;
    loop {
      match slots[pos] {
        EMPTY_SLOT => return Err(pos),
        s if (s & SLOT_TAG_MASK) == tag && eq((s & SLOT_IDX_MASK) as usize) => return Ok((s & SLOT_IDX_MASK) as usize),
        _ => pos = (pos + 1) & mask,
      }
    }
  }
  #[inline(always)]
  pub(super) fn try_lookup_or_empty<E>(&self, hash: u64, steps: &mut usize, step_err: impl FnOnce() -> E, mut eq: impl FnMut(usize, &mut usize) -> Result<bool, E>) -> Result<Result<usize, usize>, E> {
    let (slots, tag, Some(mask)) = (&*self.0, ((hash >> 57) as u32) << 24, self.0.len().checked_sub(1)) else { return Ok(Err(0)) };
    let mut pos = (hash as usize) & mask;
    loop {
      if *steps == 0 {
        return Err(step_err());
      }
      *steps -= 1;
      match slots[pos] {
        EMPTY_SLOT => return Ok(Err(pos)),
        s if (s & SLOT_TAG_MASK) == tag && eq((s & SLOT_IDX_MASK) as usize, steps)? => return Ok(Ok((s & SLOT_IDX_MASK) as usize)),
        _ => pos = (pos + 1) & mask,
      }
    }
  }
}
thread_local! { static SERDE_STATE: Cell<(usize, usize, usize)> = const { Cell::new((0, 0, 0)) }; }
pub(super) struct SerdeGuard(bool);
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
  pub(super) fn enter<E>(node: bool, err: impl FnOnce(String) -> E) -> Result<Self, E> {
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
pub(super) mod guarded {
  use super::*;
  pub fn serialize<T: Serialize + ?Sized, S: serde::Serializer>(v: &T, s: S) -> Result<S::Ok, S::Error> {
    SerdeGuard::enter(false, serde::ser::Error::custom).and_then(|_g| v.serialize(s))
  }
  pub fn deserialize<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    SerdeGuard::enter(false, serde::de::Error::custom).and_then(|_g| T::deserialize(d))
  }
}
#[derive(Debug, Clone)]
struct ObjectData(Vec<(String, ConfigValue)>, SlotTable);
fn rebuild_index(entries: &[(String, ConfigValue)]) -> SlotTable {
  let seed = hash_seed();
  SlotTable::build(entries.len(), |i| hash_str_with_seed(&entries[i].0, seed))
}
#[derive(Debug, Clone, Default)]
pub struct ConfigObject(Option<Arc<ObjectData>>);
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
      d.1.lookup_slot(hash.unwrap_or_else(|| hash_str_with_seed(key, hash_seed())), |i| d.0[i].0.as_bytes() == key.as_bytes())
    }
  }
  #[inline(always)]
  pub(super) fn pos(&self, key: &str, hash: Option<u64>) -> Option<usize> {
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
  fn ptr_eq(&self, other: &Self) -> bool {
    matches!((&self.0, &other.0), (None, None)) || self.0.as_ref().zip(other.0.as_ref()).is_some_and(|(a, b)| Arc::ptr_eq(a, b))
  }
  fn data_mut(&mut self) -> &mut ObjectData {
    Arc::make_mut(self.0.get_or_insert_with(|| Arc::new(ObjectData(Vec::with_capacity(4), SlotTable::default()))))
  }
  #[inline(always)]
  pub(super) fn from_deduped(entries: Vec<(String, ConfigValue)>, index: Option<SlotTable>) -> Self {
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
  pub fn from_entries(mut entries: Vec<(String, ConfigValue)>) -> Self {
    let mut write = 0usize;
    if entries.len() <= OBJECT_INDEX_THRESHOLD {
      for read in 0..entries.len() {
        let kb = entries[read].0.as_bytes();
        match entries[..write].iter().position(|(k, _)| k.as_bytes() == kb) {
          Some(pos) => entries[pos].1 = std::mem::replace(&mut entries[read].1, ConfigValue::Null),
          None => (_ = (write != read).then(|| entries.swap(write, read)), write += 1).1,
        }
      }
      entries.truncate(write);
      return Self::from_deduped(entries, None);
    }
    let (seed, mut t) = (hash_seed(), SlotTable::with_capacity(entries.len()));
    for read in 0..entries.len() {
      let (kb, h) = (entries[read].0.as_bytes(), hash_str_with_seed(&entries[read].0, seed));
      match t.lookup_or_empty(h, |i| entries[i].0.as_bytes() == kb) {
        Ok(pos) => entries[pos].1 = std::mem::replace(&mut entries[read].1, ConfigValue::Null),
        Err(sp) => (_ = (write != read).then(|| entries.swap(write, read)), t.set_slot(sp, h, write), write += 1).2,
      }
    }
    entries.truncate(write);
    Self(Some(Arc::new(ObjectData(entries, if write > OBJECT_INDEX_THRESHOLD { t } else { SlotTable::default() }))))
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let (key, inner) = (key.into(), self.data_mut());
    let (h, found) = if inner.1.0.is_empty() {
      (0, inner.0.iter().position(|(k, _)| k.as_bytes() == key.as_bytes()).ok_or(0))
    } else {
      let h = hash_str_with_seed(&key, hash_seed());
      (h, inner.1.lookup_or_empty(h, |i| inner.0[i].0.as_bytes() == key.as_bytes()))
    };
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
    self.ptr_eq(other) || (self.len() == other.len() && eq_with_stack(|st| eq_objects(self, other, st)))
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
  Array(#[serde(with = "guarded")] Vec<ConfigValue>),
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
    if let Self::Float(v) = *self { Some(v) } else { self.as_i64().map(|v| v as f64) }
  }
  #[inline]
  pub(super) fn kind_idx(&self) -> usize {
    match self {
      Self::Null => 0,
      Self::Bool(_) => 1,
      Self::Int(_) | Self::Float(_) => 2,
      Self::String(_) => 3,
      Self::Array(_) => 4,
      Self::Object(_) => 5,
    }
  }
  pub fn kind(&self) -> &'static str {
    ["null", "boolean", "number", "string", "array", "object"][self.kind_idx()]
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
  pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) {
    _ = self.as_object_mut().map(|e| e.insert(key, value));
  }
}
macro_rules! impl_cv_accessors {
  ($(ref $m:ident -> $r:ty => $v:ident;)* $(copy $cm:ident -> $cr:ty => $cv:ident;)* $(mut $mm:ident -> $mr:ty => $mv:ident;)*) => {
    impl ConfigValue {
      $(pub fn $m(&self) -> Option<$r> { match self { Self::$v(v) => Some(v), _ => None } })*
      $(pub fn $cm(&self) -> Option<$cr> { match self { Self::$cv(v) => Some(*v), _ => None } })*
      $(pub fn $mm(&mut self) -> Option<$mr> { match self { Self::$mv(v) => Some(v), _ => None } })*
    }
  };
}
impl_cv_accessors! {
  ref as_object_ref -> &ConfigObject => Object;
  ref as_object -> &[(String, ConfigValue)] => Object;
  ref as_array -> &[ConfigValue] => Array;
  ref as_str -> &str => String;
  copy as_bool -> bool => Bool;
  copy as_i64 -> i64 => Int;
  mut as_object_mut -> &mut ConfigObject => Object;
  mut as_array_mut -> &mut Vec<ConfigValue> => Array;
}
macro_rules! impl_from_cv {
  ($($t:ty => $v:ident $(.$m:ident())?),+ $(,)?) => {
    $(impl From<$t> for ConfigValue { fn from(v: $t) -> Self { Self::$v(v $(.$m())?) } })+
  };
}
impl_from_cv!(bool => Bool, i64 => Int, f64 => Float, String => String, &str => String.into(), Vec<ConfigValue> => Array, ConfigObject => Object);
pub fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  match f {
    f if f.is_nan() => None,
    f if f < I64_MIN_F64 => Some(Ordering::Greater),
    f if f >= -I64_MIN_F64 => Some(Ordering::Less),
    f => Some(i.cmp(&(f as i64))).filter(|&o| o != Ordering::Equal).or_else(|| 0.0_f64.partial_cmp(&(f - (f as i64) as f64))),
  }
}
pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
  eq_flat(a, b).unwrap_or_else(|| eq_with_stack(|st| (st.push((a, b)), true).1))
}
pub(super) fn deep_equal_budgeted<'a>(a: &'a ConfigValue, b: &'a ConfigValue, steps: &mut usize) -> Result<bool, bool> {
  if *steps == 0 {
    return Err(true);
  }
  *steps -= 1;
  if let Some(eq) = eq_flat(a, b) {
    return Ok(eq);
  }
  let mut st: Vec<(&'a ConfigValue, &'a ConfigValue, usize)> = vec![(a, b, 0)];
  while let Some((x, y, depth)) = st.pop() {
    if depth >= MAX_SCHEMA_DEPTH {
      return Err(false);
    }
    let next_d = depth + 1;
    let mut push = |p: &'a ConfigValue, q: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue, usize)>| -> Result<bool, bool> {
      if *steps == 0 {
        return Err(true);
      }
      *steps -= 1;
      match eq_flat(p, q) {
        Some(eq) => Ok(eq),
        None => {
          if next_d >= MAX_SCHEMA_DEPTH {
            return Err(false);
          }
          st.push((p, q, next_d));
          Ok(true)
        }
      }
    };
    match (x, y) {
      (ConfigValue::Array(xa), ConfigValue::Array(ya)) => {
        for (p, q) in xa.iter().zip(ya) {
          if !push(p, q, &mut st)? {
            return Ok(false);
          }
        }
      }
      (ConfigValue::Object(xo), ConfigValue::Object(yo)) => {
        let (xs, ys, mut i) = (xo.as_slice(), yo.as_slice(), 0);
        while i < xs.len() && ys[i].0.as_bytes() == xs[i].0.as_bytes() {
          if !push(&xs[i].1, &ys[i].1, &mut st)? {
            return Ok(false);
          }
          i += 1;
        }
        if i < xs.len() {
          let seed = hash_seed();
          for (k, v) in &xs[i..] {
            let found = match yo.0.as_deref() {
              Some(yd) if !yd.1.0.is_empty() => yd.1.get_hashed(hash_str_with_seed(k, seed), |j| yd.0[j].0.as_bytes() == k.as_bytes()).map(|j| &yd.0[j].1),
              _ => ys.iter().find(|(yk, _)| yk.as_bytes() == k.as_bytes()).map(|(_, yv)| yv),
            };
            let Some(yv) = found else { return Ok(false) };
            if !push(v, yv, &mut st)? {
              return Ok(false);
            }
          }
        }
      }
      _ => return Ok(false),
    }
  }
  Ok(true)
}
#[inline(always)]
fn eq_or_push<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  eq_flat(a, b).unwrap_or_else(|| (st.push((a, b)), true).1)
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
#[inline]
fn eq_objects<'a>(x: &'a ConfigObject, y: &'a ConfigObject, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  let (xs, ys, mut i) = (x.as_slice(), y.as_slice(), 0);
  while i < xs.len() && ys[i].0.as_bytes() == xs[i].0.as_bytes() && eq_or_push(&xs[i].1, &ys[i].1, st) {
    i += 1;
  }
  match y.0.as_deref() {
    _ if i == xs.len() => true,
    Some(yd) if !yd.1.0.is_empty() => {
      let seed = hash_seed();
      xs[i..].iter().all(|(k, v)| yd.1.get_hashed(hash_str_with_seed(k, seed), |j| yd.0[j].0.as_bytes() == k.as_bytes()).is_some_and(|j| eq_or_push(v, &yd.0[j].1, st)))
    }
    _ => xs[i..].iter().all(|(k, v)| ys.iter().position(|(yk, _)| yk.as_bytes() == k.as_bytes()).is_some_and(|j| eq_or_push(v, &ys[j].1, st))),
  }
}
#[inline(never)]
fn eq_with_stack<'a>(first: impl FnOnce(&mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool) -> bool {
  let mut st = Vec::new();
  let mut ok = first(&mut st);
  while ok && let Some((a, b)) = st.pop() {
    ok = match (a, b) {
      (ConfigValue::Array(x), ConfigValue::Array(y)) => x.iter().zip(y).all(|(a, b)| eq_or_push(a, b, &mut st)),
      (ConfigValue::Object(x), ConfigValue::Object(y)) => eq_objects(x, y, &mut st),
      _ => false,
    };
  }
  ok
}
pub(super) fn hash_config_value(v: &ConfigValue) -> u64 {
  hash_val_budgeted(v, 0, hash_seed(), &mut { usize::MAX }).unwrap_or(0x7001)
}
pub(super) fn hash_config_value_budgeted(v: &ConfigValue, seed: u64, steps: &mut usize) -> Result<u64, bool> {
  hash_val_budgeted(v, 0, seed, steps)
}
fn hash_val_budgeted(v: &ConfigValue, depth: usize, seed: u64, steps: &mut usize) -> Result<u64, bool> {
  if depth >= MAX_SCHEMA_DEPTH {
    return Err(false);
  }
  if *steps == 0 {
    return Err(true);
  }
  *steps -= 1;
  let hi = |i: i64| wymix(0x3002 ^ seed, i as u64);
  Ok(match v {
    ConfigValue::Null => wymix(0x1001, seed),
    ConfigValue::Bool(b) => wymix(0x2000 | u64::from(*b), seed),
    ConfigValue::Int(i) => hi(*i),
    ConfigValue::Float(f) if f.is_nan() => wymix(0x3001, seed),
    ConfigValue::Float(f) => f64_as_exact_i64(*f).map_or_else(|| wymix(0x3003 ^ seed, f.to_bits()), hi),
    ConfigValue::String(s) => wymix(0x4001, hash_str_with_seed(s, seed)),
    ConfigValue::Array(items) => {
      let mut h = wymix(0x5001 ^ seed, items.len() as u64);
      for it in items {
        h = wymix(h ^ 0x9e37_79b9_7f4a_7c15, hash_val_budgeted(it, depth + 1, seed, steps)?);
      }
      h
    }
    ConfigValue::Object(o) => {
      let mut acc = 0u64;
      for (k, val) in o.as_slice() {
        acc = acc.wrapping_add(wymix(hash_str_with_seed(k, seed) ^ 0x6001, hash_val_budgeted(val, depth + 1, seed, steps)?));
      }
      wymix(0x6002 ^ seed ^ (o.len() as u64), acc)
    }
  })
}

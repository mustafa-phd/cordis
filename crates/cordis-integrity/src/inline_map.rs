//! `#![no_std]` + `alloc` small inline-to-heap map and open-addressing FxHash table.

use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::hash::Hash;

use crate::fxhash::{FxHasher, fx_process_seed};

#[inline]
fn hash_key<Q: Hash + ?Sized>(seed: u64, key: &Q) -> u64 {
  let mut hasher = FxHasher::with_seed(seed);
  key.hash(&mut hasher);
  hasher.finish_avalanching()
}

#[derive(Clone)]
struct Slot<K, V> {
  hash: u64,
  key: K,
  val: V,
}

/// `#![no_std]` + `alloc` open-addressing FxHash table with backward-shift deletion (no tombstones).
#[derive(Clone)]
pub struct HeapTable<K, V> {
  slots: Vec<Option<Slot<K, V>>>,
  len: usize,
  seed: u64,
}

impl<K, V> HeapTable<K, V> {
  /// Creates an empty [`HeapTable`] with zero initial allocation and the process-randomized seed.
  #[inline]
  pub fn new() -> Self {
    Self { slots: Vec::new(), len: 0, seed: fx_process_seed() }
  }
  /// Creates an empty [`HeapTable`] with zero initial allocation and an explicit deterministic `seed`.
  #[inline]
  pub const fn with_seed(seed: u64) -> Self {
    Self { slots: Vec::new(), len: 0, seed }
  }
  /// Creates an empty [`HeapTable`] preallocated for at least `min_slots` slots with `seed`.
  pub fn with_capacity(min_slots: usize, seed: u64) -> Self {
    let cap = min_slots.max(16).next_power_of_two();
    let mut slots = Vec::with_capacity(cap);
    slots.resize_with(cap, || None);
    Self { slots, len: 0, seed }
  }
  #[inline]
  pub const fn len(&self) -> usize {
    self.len
  }
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }
  #[inline]
  pub const fn seed(&self) -> u64 {
    self.seed
  }
  #[inline]
  pub fn clear(&mut self) {
    self.slots.fill_with(|| None);
    self.len = 0;
  }

  fn grow(&mut self) {
    let new_cap = (self.slots.len() * 2).max(16);
    let mask = new_cap - 1;
    let mut next: Vec<Option<Slot<K, V>>> = Vec::with_capacity(new_cap);
    next.resize_with(new_cap, || None);
    for slot in self.slots.drain(..).flatten() {
      let mut idx = (slot.hash as usize) & mask;
      while next[idx].is_some() {
        idx = (idx + 1) & mask;
      }
      next[idx] = Some(slot);
    }
    self.slots = next;
  }

  #[inline]
  fn find_slot_by_hash(&self, hash: u64, mut eq: impl FnMut(&K) -> bool) -> (usize, bool) {
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &self.slots[idx] {
      if slot.hash == hash && eq(&slot.key) {
        return (idx, true);
      }
      idx = (idx + 1) & mask;
    }
    (idx, false)
  }

  #[inline]
  fn prepare_upsert(&mut self, hash: u64, eq: impl FnMut(&K) -> bool) -> (usize, bool) {
    if (self.len + 1) * 2 > self.slots.len() {
      self.grow();
    }
    self.find_slot_by_hash(hash, eq)
  }

  #[inline]
  fn finish_upsert(&mut self, idx: usize, found: bool, hash: u64, make_key: impl FnOnce() -> K, val: V, overwrite: bool) -> (Option<V>, bool) {
    if found {
      if overwrite && let Some(slot) = &mut self.slots[idx] {
        return (Some(core::mem::replace(&mut slot.val, val)), false);
      }
      return (None, false);
    }
    self.slots[idx] = Some(Slot { hash, key: make_key(), val });
    self.len += 1;
    (None, true)
  }

  #[inline]
  pub fn get_by_hash(&self, hash: u64, eq: impl FnMut(&K) -> bool) -> Option<&V> {
    if self.len == 0 {
      return None;
    }
    let (idx, found) = self.find_slot_by_hash(hash, eq);
    found.then(|| self.slots[idx].as_ref().map(|s| &s.val)).flatten()
  }
  #[inline]
  pub fn get_mut_by_hash(&mut self, hash: u64, eq: impl FnMut(&K) -> bool) -> Option<&mut V> {
    if self.len == 0 {
      return None;
    }
    let (idx, found) = self.find_slot_by_hash(hash, eq);
    found.then(|| self.slots[idx].as_mut().map(|s| &mut s.val)).flatten()
  }
  pub fn upsert_by_hash(&mut self, hash: u64, eq: impl FnMut(&K) -> bool, make_key: impl FnOnce() -> K, val: V, overwrite: bool) -> (Option<V>, bool) {
    let (idx, found) = self.prepare_upsert(hash, eq);
    self.finish_upsert(idx, found, hash, make_key, val, overwrite)
  }
  pub fn remove_by_hash(&mut self, hash: u64, eq: impl FnMut(&K) -> bool) -> Option<V> {
    if self.len == 0 {
      return None;
    }
    let (idx, found) = self.find_slot_by_hash(hash, eq);
    if !found {
      return None;
    }
    let mask = self.slots.len() - 1;
    let removed = self.slots[idx].take().map(|s| s.val);
    self.len -= 1;
    let (mut hole, mut cur) = (idx, (idx + 1) & mask);
    while let Some(cand) = &self.slots[cur] {
      let ideal = (cand.hash as usize) & mask;
      if (hole.wrapping_sub(ideal) & mask) < (cur.wrapping_sub(ideal) & mask) {
        self.slots[hole] = self.slots[cur].take();
        hole = cur;
      }
      cur = (cur + 1) & mask;
    }
    removed
  }
  #[inline]
  pub fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    self.get_by_hash(hash_key(self.seed, key), |k| k.borrow() == key)
  }
  #[inline]
  pub fn get_mut<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    self.get_mut_by_hash(hash_key(self.seed, key), |k| k.borrow() == key)
  }
  #[inline]
  pub fn contains_key<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> bool
  where
    K: Borrow<Q>,
  {
    self.get(key).is_some()
  }
  fn upsert_owned(&mut self, key: K, val: V, overwrite: bool) -> (Option<V>, bool)
  where
    K: Eq + Hash,
  {
    let hash = hash_key(self.seed, &key);
    let (idx, found) = self.prepare_upsert(hash, |k| *k == key);
    self.finish_upsert(idx, found, hash, || key, val, overwrite)
  }
  #[inline]
  pub fn insert(&mut self, key: K, val: V) -> Option<V>
  where
    K: Eq + Hash,
  {
    self.upsert_owned(key, val, true).0
  }
  #[inline]
  pub fn insert_if_absent(&mut self, key: K, val: V) -> bool
  where
    K: Eq + Hash,
  {
    self.upsert_owned(key, val, false).1
  }
  #[inline]
  pub fn remove<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    self.remove_by_hash(hash_key(self.seed, key), |k| k.borrow() == key)
  }
  #[inline]
  pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
    self.slots.iter().flatten().map(|s| (&s.key, &s.val))
  }
  #[inline]
  pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
    self.slots.iter_mut().flatten().map(|s| (&s.key, &mut s.val))
  }
}

macro_rules! impl_map_traits {
  ($ty:ident < K, V $(, const $n:ident: usize)? >) => {
    impl<K, V $(, const $n: usize)?> Default for $ty<K, V $(, $n)?> {
      #[inline]
      fn default() -> Self { Self::new() }
    }
    impl<K: Eq + Hash, V $(, const $n: usize)?> FromIterator<(K, V)> for $ty<K, V $(, $n)?> {
      fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut m = Self::new();
        m.extend(iter);
        m
      }
    }
    impl<K: Eq + Hash, V $(, const $n: usize)?> Extend<(K, V)> for $ty<K, V $(, $n)?> {
      fn extend<T: IntoIterator<Item = (K, V)>>(&mut self, iter: T) {
        for (k, v) in iter { self.insert(k, v); }
      }
    }
    impl<K: fmt::Debug, V: fmt::Debug $(, const $n: usize)?> fmt::Debug for $ty<K, V $(, $n)?> {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_map().entries(self.iter()).finish() }
    }
    impl<K: Eq + Hash, V: PartialEq $(, const $n: usize)?> PartialEq for $ty<K, V $(, $n)?> {
      fn eq(&self, other: &Self) -> bool { self.len() == other.len() && self.iter().all(|(k, v)| other.get(k) == Some(v)) }
    }
    impl<K: Eq + Hash, V: Eq $(, const $n: usize)?> Eq for $ty<K, V $(, $n)?> {}
  };
}
impl_map_traits!(HeapTable<K, V>);

#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum Storage<K, V, const N: usize> {
  Inline { entries: [Option<(K, V)>; N], len: usize, seed: Option<u64> },
  Heap(HeapTable<K, V>),
}

/// Small inline-to-heap map supporting up to `N` entries without heap allocation
/// before automatically spilling to an O(1) FxHash open-addressing table.
#[derive(Clone)]
pub struct InlineMap<K, V, const N: usize = 8>(Storage<K, V, N>);
impl_map_traits!(InlineMap<K, V, const N: usize>);

fn spill_inline<K: Eq + Hash, V>(entries: &mut [Option<(K, V)>], len: usize, seed: Option<u64>, key: K, val: V, min_slots: usize) -> HeapTable<K, V> {
  let mut table = HeapTable::with_capacity(min_slots, seed.unwrap_or_else(fx_process_seed));
  for slot in &mut entries[..len] {
    if let Some((ek, ev)) = slot.take() {
      table.insert(ek, ev);
    }
  }
  table.insert(key, val);
  table
}

impl<K, V, const N: usize> InlineMap<K, V, N> {
  #[inline]
  pub const fn new() -> Self {
    Self(Storage::Inline { entries: [const { None }; N], len: 0, seed: None })
  }

  #[inline]
  pub const fn with_seed(seed: u64) -> Self {
    Self(Storage::Inline { entries: [const { None }; N], len: 0, seed: Some(seed) })
  }

  #[inline]
  pub fn len(&self) -> usize {
    match &self.0 {
      Storage::Inline { len, .. } => *len,
      Storage::Heap(t) => t.len,
    }
  }

  #[inline]
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  #[inline]
  pub fn is_spilled(&self) -> bool {
    matches!(self.0, Storage::Heap(_))
  }

  #[inline]
  pub fn clear(&mut self) {
    match &mut self.0 {
      Storage::Inline { entries, len, .. } => {
        entries[..*len].fill_with(|| None);
        *len = 0;
      }
      Storage::Heap(t) => t.clear(),
    }
  }

  #[inline]
  pub fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    match &self.0 {
      Storage::Inline { entries, len, .. } => entries[..*len].iter().flatten().find_map(|(k, v)| (k.borrow() == key).then_some(v)),
      Storage::Heap(t) => t.get(key),
    }
  }

  #[inline]
  pub fn get_mut<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    match &mut self.0 {
      Storage::Inline { entries, len, .. } => entries[..*len].iter_mut().flatten().find_map(|(k, v)| (Borrow::<Q>::borrow(&*k) == key).then_some(v)),
      Storage::Heap(t) => t.get_mut(key),
    }
  }

  #[inline]
  pub fn contains_key<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> bool
  where
    K: Borrow<Q>,
  {
    self.get(key).is_some()
  }

  fn insert_inner(&mut self, key: K, val: V, overwrite: bool) -> (Option<V>, bool)
  where
    K: Eq + Hash,
  {
    match &mut self.0 {
      Storage::Inline { entries, len, seed } => {
        for (k, v) in entries[..*len].iter_mut().flatten() {
          if *k == key {
            return if overwrite { (Some(core::mem::replace(v, val)), false) } else { (None, false) };
          }
        }
        if *len < N {
          entries[*len] = Some((key, val));
          *len += 1;
        } else {
          let table = spill_inline(entries, *len, *seed, key, val, N.saturating_mul(2));
          self.0 = Storage::Heap(table);
        }
        (None, true)
      }
      Storage::Heap(t) => t.upsert_owned(key, val, overwrite),
    }
  }

  #[inline]
  pub fn insert(&mut self, key: K, val: V) -> Option<V>
  where
    K: Eq + Hash,
  {
    self.insert_inner(key, val, true).0
  }

  #[inline]
  pub fn insert_if_absent(&mut self, key: K, val: V) -> bool
  where
    K: Eq + Hash,
  {
    self.insert_inner(key, val, false).1
  }

  pub fn remove<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    match &mut self.0 {
      Storage::Inline { entries, len, .. } => {
        let pos = entries[..*len].iter().position(|slot| slot.as_ref().is_some_and(|(k, _)| k.borrow() == key))?;
        let last = *len - 1;
        let replacement = if pos == last { None } else { entries[last].take() };
        let removed = core::mem::replace(&mut entries[pos], replacement);
        *len = last;
        removed.map(|(_, v)| v)
      }
      Storage::Heap(t) => t.remove(key),
    }
  }

  #[inline]
  pub fn iter(&self) -> Iter<'_, K, V> {
    match &self.0 {
      Storage::Inline { entries, len, .. } => Iter(IterInner::Inline(entries[..*len].iter())),
      Storage::Heap(t) => Iter(IterInner::Heap(t.slots.iter())),
    }
  }

  #[inline]
  pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
    match &mut self.0 {
      Storage::Inline { entries, len, .. } => IterMut(IterMutInner::Inline(entries[..*len].iter_mut())),
      Storage::Heap(t) => IterMut(IterMutInner::Heap(t.slots.iter_mut())),
    }
  }

  #[inline]
  pub fn keys(&self) -> impl Iterator<Item = &K> {
    self.iter().map(|(k, _)| k)
  }

  #[inline]
  pub fn values(&self) -> impl Iterator<Item = &V> {
    self.iter().map(|(_, v)| v)
  }

  #[inline]
  pub fn for_each(self, mut f: impl FnMut(K, V)) {
    for (k, v) in self {
      f(k, v);
    }
  }
}

macro_rules! define_inline_map_iter {
  (
    $(#[$enum_attr:meta])*
    enum $inner:ident < $($lt:lifetime,)? K, V $(, const $n:ident: usize)? > {
      Inline($inline_ty:ty),
      Heap($heap_ty:ty),
    }
    $(#[$struct_attr:meta])*
    pub struct $name:ident < $($slt:lifetime,)? K, V $(, const $sn:ident: usize = $sdef:literal)? >;
    type Item = $item:ty;
    inline = |$is:ident| $inline_map:expr;
    heap = |$hs:ident| $heap_map:expr;
  ) => {
    $(#[$enum_attr])*
    enum $inner<$($lt,)? K, V $(, const $n: usize)?> {
      Inline($inline_ty),
      Heap($heap_ty),
    }
    $(#[$struct_attr])*
    pub struct $name<$($slt,)? K, V $(, const $sn: usize = $sdef)?>($inner<$($slt,)? K, V $(, $sn)?>);
    impl<$($lt,)? K, V $(, const $n: usize)?> Iterator for $name<$($lt,)? K, V $(, $n)?> {
      type Item = $item;
      #[inline]
      fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
          $inner::Inline(it) => it.find_map(|$is| $inline_map),
          $inner::Heap(it) => it.find_map(|$hs| $heap_map),
        }
      }
    }
  };
}

define_inline_map_iter!(
  enum IterInner<'a, K, V> {
    Inline(core::slice::Iter<'a, Option<(K, V)>>),
    Heap(core::slice::Iter<'a, Option<Slot<K, V>>>),
  }
  /// Borrowing iterator over entries of an [`InlineMap`].
  pub struct Iter<'a, K, V>;
  type Item = (&'a K, &'a V);
  inline = |s| s.as_ref().map(|(k, v)| (k, v));
  heap = |s| s.as_ref().map(|s| (&s.key, &s.val));
);

define_inline_map_iter!(
  enum IterMutInner<'a, K, V> {
    Inline(core::slice::IterMut<'a, Option<(K, V)>>),
    Heap(core::slice::IterMut<'a, Option<Slot<K, V>>>),
  }
  /// Mutably borrowing iterator over entries of an [`InlineMap`].
  pub struct IterMut<'a, K, V>;
  type Item = (&'a K, &'a mut V);
  inline = |s| s.as_mut().map(|(k, v)| (&*k, v));
  heap = |s| s.as_mut().map(|s| (&s.key, &mut s.val));
);

define_inline_map_iter!(
  #[allow(clippy::large_enum_variant)]
  enum IntoIterInner<K, V, const N: usize> {
    Inline(core::array::IntoIter<Option<(K, V)>, N>),
    Heap(alloc::vec::IntoIter<Option<Slot<K, V>>>),
  }
  /// Owning iterator over entries of an [`InlineMap`].
  pub struct IntoIter<K, V, const N: usize = 8>;
  type Item = (K, V);
  inline = |s| s;
  heap = |s| s.map(|s| (s.key, s.val));
);

impl<K, V, const N: usize> IntoIterator for InlineMap<K, V, N> {
  type Item = (K, V);
  type IntoIter = IntoIter<K, V, N>;
  #[inline]
  fn into_iter(self) -> Self::IntoIter {
    match self.0 {
      Storage::Inline { entries, .. } => IntoIter(IntoIterInner::Inline(entries.into_iter())),
      Storage::Heap(t) => IntoIter(IntoIterInner::Heap(t.slots.into_iter())),
    }
  }
}
impl<'a, K, V, const N: usize> IntoIterator for &'a InlineMap<K, V, N> {
  type Item = (&'a K, &'a V);
  type IntoIter = Iter<'a, K, V>;
  #[inline]
  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}
impl<'a, K, V, const N: usize> IntoIterator for &'a mut InlineMap<K, V, N> {
  type Item = (&'a K, &'a mut V);
  type IntoIter = IterMut<'a, K, V>;
  #[inline]
  fn into_iter(self) -> Self::IntoIter {
    self.iter_mut()
  }
}

//! `#![no_std]` + `alloc` small inline-to-heap map backed by inline array storage
//! and an open-addressing FxHash table on spill.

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

#[derive(Clone)]
struct HeapTable<K, V> {
  slots: Vec<Option<Slot<K, V>>>,
  len: usize,
  seed: u64,
}

impl<K, V> HeapTable<K, V> {
  fn with_capacity(min_slots: usize, seed: u64) -> Self {
    let cap = min_slots.max(16).next_power_of_two();
    let mut slots = Vec::with_capacity(cap);
    slots.resize_with(cap, || None);
    Self { slots, len: 0, seed }
  }

  #[inline]
  fn clear(&mut self) {
    for slot in &mut self.slots {
      *slot = None;
    }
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
  fn find_slot<Q>(&self, key: &Q) -> (u64, usize, bool)
  where
    K: Borrow<Q>,
    Q: Hash + Eq + ?Sized,
  {
    let hash = hash_key(self.seed, key);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &self.slots[idx] {
      if slot.hash == hash && slot.key.borrow() == key {
        return (hash, idx, true);
      }
      idx = (idx + 1) & mask;
    }
    (hash, idx, false)
  }

  #[inline]
  fn get<Q>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
    Q: Hash + Eq + ?Sized,
  {
    if self.len == 0 {
      return None;
    }
    let (_, idx, found) = self.find_slot(key);
    if found { self.slots[idx].as_ref().map(|s| &s.val) } else { None }
  }

  #[inline]
  fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
    Q: Hash + Eq + ?Sized,
  {
    if self.len == 0 {
      return None;
    }
    let (_, idx, found) = self.find_slot(key);
    if found { self.slots[idx].as_mut().map(|s| &mut s.val) } else { None }
  }

  fn insert(&mut self, key: K, val: V) -> Option<V>
  where
    K: Eq + Hash,
  {
    if (self.len + 1) * 2 > self.slots.len() {
      self.grow();
    }
    let (hash, idx, found) = self.find_slot(&key);
    if found && let Some(slot) = &mut self.slots[idx] {
      return Some(core::mem::replace(&mut slot.val, val));
    }
    self.slots[idx] = Some(Slot { hash, key, val });
    self.len += 1;
    None
  }

  fn insert_if_absent(&mut self, key: K, val: V) -> bool
  where
    K: Eq + Hash,
  {
    if (self.len + 1) * 2 > self.slots.len() {
      self.grow();
    }
    let (hash, idx, found) = self.find_slot(&key);
    if found {
      return false;
    }
    self.slots[idx] = Some(Slot { hash, key, val });
    self.len += 1;
    true
  }

  fn remove<Q>(&mut self, key: &Q) -> Option<V>
  where
    K: Borrow<Q>,
    Q: Hash + Eq + ?Sized,
  {
    if self.len == 0 {
      return None;
    }
    let (_, idx, found) = self.find_slot(key);
    if !found {
      return None;
    }
    let mask = self.slots.len() - 1;
    let removed = self.slots[idx].take().map(|s| s.val);
    self.len -= 1;
    // Backward-shift deletion preserves open-addressing probe chains without tombstones.
    let mut hole = idx;
    let mut cur = (idx + 1) & mask;
    while let Some(cand) = &self.slots[cur] {
      let ideal = (cand.hash as usize) & mask;
      let dist_cur = cur.wrapping_sub(ideal) & mask;
      let dist_hole = hole.wrapping_sub(ideal) & mask;
      if dist_hole < dist_cur {
        self.slots[hole] = self.slots[cur].take();
        hole = cur;
      }
      cur = (cur + 1) & mask;
    }
    removed
  }
}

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

impl<K, V, const N: usize> Default for InlineMap<K, V, N> {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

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
  /// Creates an empty [`InlineMap`] with zero heap allocation, using the process-randomized seed on spill.
  #[inline]
  pub const fn new() -> Self {
    Self(Storage::Inline { entries: [const { None }; N], len: 0, seed: None })
  }

  /// Creates an empty [`InlineMap`] with zero heap allocation and an explicit deterministic hash `seed` on spill.
  #[inline]
  pub const fn with_seed(seed: u64) -> Self {
    Self(Storage::Inline { entries: [const { None }; N], len: 0, seed: Some(seed) })
  }

  /// Returns the number of entries stored in the map.
  #[inline]
  pub fn len(&self) -> usize {
    match &self.0 {
      Storage::Inline { len, .. } => *len,
      Storage::Heap(table) => table.len,
    }
  }

  /// Returns `true` if the map contains no entries.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// Returns `true` if the map has spilled from inline array storage to heap table storage.
  #[inline]
  pub fn is_spilled(&self) -> bool {
    matches!(self.0, Storage::Heap(_))
  }

  /// Removes all entries from the map.
  #[inline]
  pub fn clear(&mut self) {
    match &mut self.0 {
      Storage::Inline { entries, len, .. } => {
        for slot in &mut entries[..*len] {
          *slot = None;
        }
        *len = 0;
      }
      Storage::Heap(table) => table.clear(),
    }
  }

  /// Returns a shared reference to the value corresponding to `key`.
  #[inline]
  pub fn get<Q>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
    Q: Hash + Eq + ?Sized,
  {
    match &self.0 {
      Storage::Inline { entries, len, .. } => entries[..*len].iter().flatten().find_map(|(k, v)| (k.borrow() == key).then_some(v)),
      Storage::Heap(table) => table.get(key),
    }
  }

  /// Returns a mutable reference to the value corresponding to `key`.
  #[inline]
  pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
    Q: Hash + Eq + ?Sized,
  {
    match &mut self.0 {
      Storage::Inline { entries, len, .. } => entries[..*len].iter_mut().flatten().find_map(|(k, v)| (Borrow::<Q>::borrow(&*k) == key).then_some(v)),
      Storage::Heap(table) => table.get_mut(key),
    }
  }

  /// Returns `true` if the map contains a value for `key`.
  #[inline]
  pub fn contains_key<Q>(&self, key: &Q) -> bool
  where
    K: Borrow<Q>,
    Q: Hash + Eq + ?Sized,
  {
    self.get(key).is_some()
  }

  /// Inserts `(key, val)` into the map, returning the previous value if `key` was already present.
  pub fn insert(&mut self, key: K, val: V) -> Option<V>
  where
    K: Eq + Hash,
  {
    match &mut self.0 {
      Storage::Inline { entries, len, seed } => {
        for (k, v) in entries[..*len].iter_mut().flatten() {
          if *k == key {
            return Some(core::mem::replace(v, val));
          }
        }
        if *len < N {
          entries[*len] = Some((key, val));
          *len += 1;
          return None;
        }
        let table = spill_inline(entries, *len, *seed, key, val, N.saturating_mul(2));
        self.0 = Storage::Heap(table);
        None
      }
      Storage::Heap(table) => table.insert(key, val),
    }
  }

  /// Inserts `(key, val)` only if `key` is not already present.
  /// Returns `true` if inserted, or `false` if `key` already existed (leaving its value unchanged).
  pub fn insert_if_absent(&mut self, key: K, val: V) -> bool
  where
    K: Eq + Hash,
  {
    match &mut self.0 {
      Storage::Inline { entries, len, seed } => {
        if entries[..*len].iter().flatten().any(|(k, _)| *k == key) {
          return false;
        }
        if *len < N {
          entries[*len] = Some((key, val));
          *len += 1;
          return true;
        }
        let table = spill_inline(entries, *len, *seed, key, val, N.saturating_mul(2));
        self.0 = Storage::Heap(table);
        true
      }
      Storage::Heap(table) => table.insert_if_absent(key, val),
    }
  }

  /// Removes `key` from the map, returning its value if it was present.
  pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
  where
    K: Borrow<Q>,
    Q: Hash + Eq + ?Sized,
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
      Storage::Heap(table) => table.remove(key),
    }
  }

  /// Returns an iterator visiting all `(&K, &V)` pairs in arbitrary order.
  #[inline]
  pub fn iter(&self) -> Iter<'_, K, V> {
    match &self.0 {
      Storage::Inline { entries, len, .. } => Iter(IterInner::Inline(entries[..*len].iter())),
      Storage::Heap(table) => Iter(IterInner::Heap(table.slots.iter())),
    }
  }

  /// Returns an iterator visiting all `(&K, &mut V)` pairs in arbitrary order.
  #[inline]
  pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
    match &mut self.0 {
      Storage::Inline { entries, len, .. } => IterMut(IterMutInner::Inline(entries[..*len].iter_mut())),
      Storage::Heap(table) => IterMut(IterMutInner::Heap(table.slots.iter_mut())),
    }
  }

  /// Returns an iterator over references to all keys.
  #[inline]
  pub fn keys(&self) -> impl Iterator<Item = &K> {
    self.iter().map(|(k, _)| k)
  }

  /// Returns an iterator over references to all values.
  #[inline]
  pub fn values(&self) -> impl Iterator<Item = &V> {
    self.iter().map(|(_, v)| v)
  }

  /// Consumes the map and invokes `f` for each `(K, V)` entry.
  #[inline]
  pub fn for_each(self, mut f: impl FnMut(K, V)) {
    for (k, v) in self {
      f(k, v);
    }
  }
}

enum IterInner<'a, K, V> {
  Inline(core::slice::Iter<'a, Option<(K, V)>>),
  Heap(core::slice::Iter<'a, Option<Slot<K, V>>>),
}

/// Borrowing iterator over entries of an [`InlineMap`].
pub struct Iter<'a, K, V>(IterInner<'a, K, V>);

impl<'a, K, V> Iterator for Iter<'a, K, V> {
  type Item = (&'a K, &'a V);

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    match &mut self.0 {
      IterInner::Inline(it) => it.find_map(|slot| slot.as_ref().map(|(k, v)| (k, v))),
      IterInner::Heap(it) => it.find_map(|slot| slot.as_ref().map(|s| (&s.key, &s.val))),
    }
  }
}

enum IterMutInner<'a, K, V> {
  Inline(core::slice::IterMut<'a, Option<(K, V)>>),
  Heap(core::slice::IterMut<'a, Option<Slot<K, V>>>),
}

/// Mutably borrowing iterator over entries of an [`InlineMap`].
pub struct IterMut<'a, K, V>(IterMutInner<'a, K, V>);

impl<'a, K, V> Iterator for IterMut<'a, K, V> {
  type Item = (&'a K, &'a mut V);

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    match &mut self.0 {
      IterMutInner::Inline(it) => it.find_map(|slot| slot.as_mut().map(|(k, v)| (&*k, v))),
      IterMutInner::Heap(it) => it.find_map(|slot| slot.as_mut().map(|s| (&s.key, &mut s.val))),
    }
  }
}

#[allow(clippy::large_enum_variant)]
enum IntoIterInner<K, V, const N: usize> {
  Inline(core::array::IntoIter<Option<(K, V)>, N>),
  Heap(alloc::vec::IntoIter<Option<Slot<K, V>>>),
}

/// Owning iterator over entries of an [`InlineMap`].
pub struct IntoIter<K, V, const N: usize = 8>(IntoIterInner<K, V, N>);

impl<K, V, const N: usize> Iterator for IntoIter<K, V, N> {
  type Item = (K, V);

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    match &mut self.0 {
      IntoIterInner::Inline(it) => it.find_map(|slot| slot),
      IntoIterInner::Heap(it) => it.find_map(|slot| slot.map(|s| (s.key, s.val))),
    }
  }
}

impl<K, V, const N: usize> IntoIterator for InlineMap<K, V, N> {
  type Item = (K, V);
  type IntoIter = IntoIter<K, V, N>;

  #[inline]
  fn into_iter(self) -> Self::IntoIter {
    match self.0 {
      Storage::Inline { entries, .. } => IntoIter(IntoIterInner::Inline(entries.into_iter())),
      Storage::Heap(table) => IntoIter(IntoIterInner::Heap(table.slots.into_iter())),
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

impl<K: Eq + Hash, V, const N: usize> FromIterator<(K, V)> for InlineMap<K, V, N> {
  fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
    let mut map = Self::new();
    for (k, v) in iter {
      map.insert(k, v);
    }
    map
  }
}

impl<K: Eq + Hash, V, const N: usize> Extend<(K, V)> for InlineMap<K, V, N> {
  fn extend<T: IntoIterator<Item = (K, V)>>(&mut self, iter: T) {
    for (k, v) in iter {
      self.insert(k, v);
    }
  }
}

impl<K: fmt::Debug, V: fmt::Debug, const N: usize> fmt::Debug for InlineMap<K, V, N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_map().entries(self.iter()).finish()
  }
}

impl<K: Eq + Hash, V: PartialEq, const N: usize> PartialEq for InlineMap<K, V, N> {
  fn eq(&self, other: &Self) -> bool {
    self.len() == other.len() && self.iter().all(|(k, v)| other.get(k) == Some(v))
  }
}

impl<K: Eq + Hash, V: Eq, const N: usize> Eq for InlineMap<K, V, N> {}

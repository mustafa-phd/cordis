//! `#![no_std]` + `alloc` small inline-to-heap map and open-addressing FxHash table.

use crate::fxhash::{FxHasher, fx_process_seed};
use alloc::vec::Vec;
use core::{borrow::Borrow, fmt, hash::Hash};

fn hash_key<Q: Hash + ?Sized>(seed: u64, key: &Q) -> u64 {
  let mut hasher = FxHasher::with_seed(seed);
  key.hash(&mut hasher);
  hasher.finish_avalanching()
}
type Slot<K, V> = (u64, K, V);
/// `#![no_std]` + `alloc` open-addressing FxHash table with backward-shift deletion (no tombstones).
#[derive(Clone)]
pub struct HeapTable<K, V> {
  slots: Vec<Option<Slot<K, V>>>,
  len: usize,
  seed: u64,
}
impl<K, V> HeapTable<K, V> {
  pub fn new() -> Self {
    Self { slots: Vec::new(), len: 0, seed: fx_process_seed() }
  }
  pub const fn with_seed(seed: u64) -> Self {
    Self { slots: Vec::new(), len: 0, seed }
  }
  pub fn with_capacity(min_slots: usize, seed: u64) -> Self {
    Self { slots: core::iter::repeat_with(|| None).take(min_slots.max(16).next_power_of_two()).collect(), len: 0, seed }
  }
  pub const fn len(&self) -> usize {
    self.len
  }
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }
  pub const fn seed(&self) -> u64 {
    self.seed
  }
  pub fn clear(&mut self) {
    self.slots.fill_with(|| None);
    self.len = 0;
  }
  fn grow(&mut self) {
    let new_cap = (self.slots.len() * 2).max(16);
    let (mask, mut next) = (new_cap - 1, core::iter::repeat_with(|| None).take(new_cap).collect::<Vec<Option<Slot<K, V>>>>());
    for slot in self.slots.drain(..).flatten() {
      let mut idx = (slot.0 as usize) & mask;
      while next[idx].is_some() {
        idx = (idx + 1) & mask;
      }
      next[idx] = Some(slot);
    }
    self.slots = next;
  }
  fn find_slot_by_hash(&self, hash: u64, mut eq: impl FnMut(&K) -> bool) -> (usize, bool) {
    let (mask, mut idx) = (self.slots.len() - 1, (hash as usize) & (self.slots.len() - 1));
    while let Some((h, k, _)) = &self.slots[idx] {
      if *h == hash && eq(k) {
        return (idx, true);
      }
      idx = (idx + 1) & mask;
    }
    (idx, false)
  }
  fn finish_upsert(&mut self, hash: u64, idx: usize, found: bool, make_key: impl FnOnce() -> K, val: V, overwrite: bool) -> (Option<V>, bool) {
    if found {
      return (overwrite.then(|| self.slots[idx].as_mut().map(|(_, _, v)| core::mem::replace(v, val))).flatten(), false);
    }
    self.slots[idx] = Some((hash, make_key(), val));
    self.len += 1;
    (None, true)
  }
  pub fn upsert_by_hash(&mut self, hash: u64, eq: impl FnMut(&K) -> bool, make_key: impl FnOnce() -> K, val: V, overwrite: bool) -> (Option<V>, bool) {
    ((self.len + 1) * 2 > self.slots.len()).then(|| self.grow());
    let (idx, found) = self.find_slot_by_hash(hash, eq);
    self.finish_upsert(hash, idx, found, make_key, val, overwrite)
  }
  fn finish_get_or_insert(&mut self, hash: u64, probe: Option<(usize, bool)>, make_key: impl FnOnce() -> K, make_val: impl FnOnce() -> V) -> &mut V {
    let idx = match probe {
      Some((idx, true)) => idx,
      Some((idx, false)) if (self.len + 1) * 2 <= self.slots.len() => {
        self.slots[idx] = Some((hash, make_key(), make_val()));
        self.len += 1;
        idx
      }
      _ => {
        self.grow();
        let (idx, _) = self.find_slot_by_hash(hash, |_| false);
        self.slots[idx] = Some((hash, make_key(), make_val()));
        self.len += 1;
        idx
      }
    };
    &mut self.slots[idx].as_mut().expect("slot occupied").2
  }
  pub fn get_or_insert_by_hash(&mut self, hash: u64, eq: impl FnMut(&K) -> bool, make_key: impl FnOnce() -> K, make_val: impl FnOnce() -> V) -> &mut V {
    let probe = (!self.slots.is_empty()).then(|| self.find_slot_by_hash(hash, eq));
    self.finish_get_or_insert(hash, probe, make_key, make_val)
  }
  pub fn get_by_hash(&self, hash: u64, eq: impl FnMut(&K) -> bool) -> Option<&V> {
    (self.len != 0).then(|| self.find_slot_by_hash(hash, eq)).and_then(|(i, ok)| ok.then(|| self.slots[i].as_ref().map(|s| &s.2)).flatten())
  }
  pub fn get_mut_by_hash(&mut self, hash: u64, eq: impl FnMut(&K) -> bool) -> Option<&mut V> {
    (self.len != 0).then(|| self.find_slot_by_hash(hash, eq)).and_then(|(i, ok)| ok.then(|| self.slots[i].as_mut().map(|s| &mut s.2)).flatten())
  }
  pub fn remove_by_hash(&mut self, hash: u64, eq: impl FnMut(&K) -> bool) -> Option<V> {
    let (idx, true) = (self.len != 0).then(|| self.find_slot_by_hash(hash, eq))? else { return None };
    let (mask, removed) = (self.slots.len() - 1, self.slots[idx].take().map(|s| s.2));
    self.len -= 1;
    let (mut hole, mut cur) = (idx, (idx + 1) & mask);
    while let Some((h, ..)) = &self.slots[cur] {
      let ideal = (*h as usize) & mask;
      if (hole.wrapping_sub(ideal) & mask) < (cur.wrapping_sub(ideal) & mask) {
        self.slots[hole] = self.slots[cur].take();
        hole = cur;
      }
      cur = (cur + 1) & mask;
    }
    removed
  }
  pub fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    self.get_by_hash(hash_key(self.seed, key), |k| k.borrow() == key)
  }
  pub fn get_mut<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    self.get_mut_by_hash(hash_key(self.seed, key), |k| k.borrow() == key)
  }
  pub fn contains_key<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> bool
  where
    K: Borrow<Q>,
  {
    self.get(key).is_some()
  }
  pub fn remove<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    self.remove_by_hash(hash_key(self.seed, key), |k| k.borrow() == key)
  }
  pub fn get_or_insert_with_key<Q: Hash + Eq + ?Sized>(&mut self, key: &Q, make_key: impl FnOnce() -> K, make_val: impl FnOnce() -> V) -> &mut V
  where
    K: Borrow<Q>,
  {
    self.get_or_insert_by_hash(hash_key(self.seed, key), |k| k.borrow() == key, make_key, make_val)
  }
  pub fn map_values<V2>(self, mut f: impl FnMut(V) -> V2) -> HeapTable<K, V2> {
    HeapTable { slots: self.slots.into_iter().map(|s| s.map(|(h, k, v)| (h, k, f(v)))).collect(), len: self.len, seed: self.seed }
  }
  pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
    self.slots.iter().flatten().map(|s| (&s.1, &s.2))
  }
  pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
    self.slots.iter_mut().flatten().map(|s| (&s.1, &mut s.2))
  }
}
impl<K: Eq + Hash, V> HeapTable<K, V> {
  fn upsert_owned(&mut self, key: K, val: V, overwrite: bool) -> (Option<V>, bool) {
    let hash = hash_key(self.seed, &key);
    ((self.len + 1) * 2 > self.slots.len()).then(|| self.grow());
    let (idx, found) = self.find_slot_by_hash(hash, |k| *k == key);
    self.finish_upsert(hash, idx, found, || key, val, overwrite)
  }
  pub fn insert(&mut self, key: K, val: V) -> Option<V> {
    self.upsert_owned(key, val, true).0
  }
  pub fn insert_if_absent(&mut self, key: K, val: V) -> bool {
    self.upsert_owned(key, val, false).1
  }
  pub fn get_or_insert_with(&mut self, key: K, make_val: impl FnOnce() -> V) -> &mut V {
    let hash = hash_key(self.seed, &key);
    let probe = (!self.slots.is_empty()).then(|| self.find_slot_by_hash(hash, |k| *k == key));
    self.finish_get_or_insert(hash, probe, || key, make_val)
  }
}
pub struct HeapTableIntoIter<K, V> {
  inner: alloc::vec::IntoIter<Option<Slot<K, V>>>,
  remaining: usize,
}
impl<K, V> Iterator for HeapTableIntoIter<K, V> {
  type Item = (K, V);
  fn next(&mut self) -> Option<Self::Item> {
    let item = self.inner.find_map(|s| s.map(|(_, k, v)| (k, v)))?;
    self.remaining -= 1;
    Some(item)
  }
  fn size_hint(&self) -> (usize, Option<usize>) {
    (self.remaining, Some(self.remaining))
  }
}
impl<K, V> ExactSizeIterator for HeapTableIntoIter<K, V> {}
impl<K, V> core::iter::FusedIterator for HeapTableIntoIter<K, V> {}
impl<K, V> IntoIterator for HeapTable<K, V> {
  type Item = (K, V);
  type IntoIter = HeapTableIntoIter<K, V>;
  fn into_iter(self) -> Self::IntoIter {
    HeapTableIntoIter { inner: self.slots.into_iter(), remaining: self.len }
  }
}
macro_rules! impl_map_traits {
  ($ty:ident < K, V $(, const $n:ident: usize)? >) => {
    impl<K, V $(, const $n: usize)?> Default for $ty<K, V $(, $n)?> { fn default() -> Self { Self::new() } }
    impl<K: Eq + Hash, V $(, const $n: usize)?> FromIterator<(K, V)> for $ty<K, V $(, $n)?> {
      fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self { let mut m = Self::new(); m.extend(iter); m }
    }
    impl<K: Eq + Hash, V $(, const $n: usize)?> Extend<(K, V)> for $ty<K, V $(, $n)?> {
      fn extend<T: IntoIterator<Item = (K, V)>>(&mut self, iter: T) { for (k, v) in iter { self.insert(k, v); } }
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
impl<K, V, const N: usize> InlineMap<K, V, N> {
  pub const fn new() -> Self {
    Self(Storage::Inline { entries: [const { None }; N], len: 0, seed: None })
  }
  pub const fn with_seed(seed: u64) -> Self {
    Self(Storage::Inline { entries: [const { None }; N], len: 0, seed: Some(seed) })
  }
  pub fn len(&self) -> usize {
    match &self.0 {
      Storage::Inline { len, .. } => *len,
      Storage::Heap(t) => t.len,
    }
  }
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
  pub fn is_spilled(&self) -> bool {
    matches!(self.0, Storage::Heap(_))
  }
  pub fn clear(&mut self) {
    match &mut self.0 {
      Storage::Inline { entries, len, .. } => {
        entries[..*len].fill_with(|| None);
        *len = 0;
      }
      Storage::Heap(t) => t.clear(),
    }
  }
  pub fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    match &self.0 {
      Storage::Inline { entries, len, .. } => entries[..*len].iter().flatten().find_map(|(k, v)| (k.borrow() == key).then_some(v)),
      Storage::Heap(t) => t.get(key),
    }
  }
  pub fn get_mut<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    match &mut self.0 {
      Storage::Inline { entries, len, .. } => entries[..*len].iter_mut().flatten().find_map(|(k, v)| (Borrow::<Q>::borrow(&*k) == key).then_some(v)),
      Storage::Heap(t) => t.get_mut(key),
    }
  }
  pub fn contains_key<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> bool
  where
    K: Borrow<Q>,
  {
    self.get(key).is_some()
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
        *len = last;
        core::mem::replace(&mut entries[pos], replacement).map(|(_, v)| v)
      }
      Storage::Heap(t) => t.remove(key),
    }
  }
  pub fn iter(&self) -> Iter<'_, K, V> {
    match &self.0 {
      Storage::Inline { entries, len, .. } => Iter(IterInner::Inline(entries[..*len].iter())),
      Storage::Heap(t) => Iter(IterInner::Heap(t.slots.iter())),
    }
  }
  pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
    match &mut self.0 {
      Storage::Inline { entries, len, .. } => IterMut(IterMutInner::Inline(entries[..*len].iter_mut())),
      Storage::Heap(t) => IterMut(IterMutInner::Heap(t.slots.iter_mut())),
    }
  }
  pub fn keys(&self) -> impl Iterator<Item = &K> {
    self.iter().map(|(k, _)| k)
  }
  pub fn values(&self) -> impl Iterator<Item = &V> {
    self.iter().map(|(_, v)| v)
  }
  pub fn for_each(self, mut f: impl FnMut(K, V)) {
    self.into_iter().for_each(|(k, v)| f(k, v));
  }
}
impl<K: Eq + Hash, V, const N: usize> InlineMap<K, V, N> {
  fn insert_inner(&mut self, key: K, val: V, overwrite: bool) -> (Option<V>, bool) {
    match &mut self.0 {
      Storage::Inline { entries, len, seed } => {
        if let Some((_, v)) = entries[..*len].iter_mut().flatten().find(|(k, _)| *k == key) {
          return (overwrite.then(|| core::mem::replace(v, val)), false);
        }
        if *len < N {
          (entries[*len], *len) = (Some((key, val)), *len + 1);
        } else {
          let mut t = HeapTable::with_capacity(N.saturating_mul(2), seed.unwrap_or_else(fx_process_seed));
          entries[..*len].iter_mut().filter_map(Option::take).for_each(|(ek, ev)| _ = t.insert(ek, ev));
          t.insert(key, val);
          self.0 = Storage::Heap(t);
        }
        (None, true)
      }
      Storage::Heap(t) => t.upsert_owned(key, val, overwrite),
    }
  }
  pub fn insert(&mut self, key: K, val: V) -> Option<V> {
    self.insert_inner(key, val, true).0
  }
  pub fn insert_if_absent(&mut self, key: K, val: V) -> bool {
    self.insert_inner(key, val, false).1
  }
}
macro_rules! define_inline_map_iter {
  (
    $(#[$ea:meta])*
    enum $inner:ident<$($lt:lifetime,)? K, V $(, const $n:ident: usize)?> {
      Inline($it:ty),
      Heap($ht:ty),
    }
    pub struct $name:ident<$($slt:lifetime,)? K, V $(, const $sn:ident: usize = $sdef:literal)?>;
    type Item = $item:ty;
    |$is:ident| $im:expr;
    |$hs:ident| $hm:expr;
  ) => {
    $(#[$ea])*
    enum $inner<$($lt,)? K, V $(, const $n: usize)?> {
      Inline($it),
      Heap($ht),
    }
    pub struct $name<$($slt,)? K, V $(, const $sn: usize = $sdef)?>($inner<$($slt,)? K, V $(, $sn)?>);
    impl<$($lt,)? K, V $(, const $n: usize)?> Iterator for $name<$($lt,)? K, V $(, $n)?> {
      type Item = $item;
      fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
          $inner::Inline(it) => it.find_map(|$is| $im),
          $inner::Heap(it) => it.find_map(|$hs| $hm),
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
  pub struct Iter<'a, K, V>;
  type Item = (&'a K, &'a V);
  |s| s.as_ref().map(|(k, v)| (k, v));
  |s| s.as_ref().map(|s| (&s.1, &s.2));
);
define_inline_map_iter!(
  enum IterMutInner<'a, K, V> {
    Inline(core::slice::IterMut<'a, Option<(K, V)>>),
    Heap(core::slice::IterMut<'a, Option<Slot<K, V>>>),
  }
  pub struct IterMut<'a, K, V>;
  type Item = (&'a K, &'a mut V);
  |s| s.as_mut().map(|(k, v)| (&*k, v));
  |s| s.as_mut().map(|s| (&s.1, &mut s.2));
);
define_inline_map_iter!(
  enum IntoIterInner<K, V, const N: usize> {
    Inline(core::array::IntoIter<Option<(K, V)>, N>),
    Heap(alloc::vec::IntoIter<Option<Slot<K, V>>>),
  }
  pub struct IntoIter<K, V, const N: usize = 8>;
  type Item = (K, V);
  |s| s;
  |s| s.map(|s| (s.1, s.2));
);
impl<K, V, const N: usize> IntoIterator for InlineMap<K, V, N> {
  type Item = (K, V);
  type IntoIter = IntoIter<K, V, N>;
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
  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}
impl<'a, K, V, const N: usize> IntoIterator for &'a mut InlineMap<K, V, N> {
  type Item = (&'a K, &'a mut V);
  type IntoIter = IterMut<'a, K, V>;
  fn into_iter(self) -> Self::IntoIter {
    self.iter_mut()
  }
}

use super::{FAST_HASH_K, hash_seed, random_hash_seed};
use crate::reflect::RealmId;
use std::{
  borrow::Borrow,
  collections::{HashMap, HashSet},
  fmt,
  hash::{BuildHasher, Hash, Hasher},
  sync::Arc,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastBuildHasher(u64);
impl FastBuildHasher {
  #[inline]
  pub fn new() -> Self {
    Self(random_hash_seed())
  }
}
impl Default for FastBuildHasher {
  #[inline]
  fn default() -> Self {
    Self(hash_seed())
  }
}
#[inline]
const fn hash_mix(h: u64, v: u64) -> u64 {
  (h.rotate_left(5) ^ v).wrapping_mul(FAST_HASH_K)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastHasher(u64);
impl Default for FastHasher {
  #[inline]
  fn default() -> Self {
    Self(hash_seed())
  }
}
macro_rules! fast_hash_ints { ($($m:ident($ty:ty));+ $(;)?) => { $(#[inline] fn $m(&mut self, i: $ty) { self.0 = hash_mix(self.0, i as u64); })+ }; }
impl Hasher for FastHasher {
  #[inline]
  fn finish(&self) -> u64 {
    self.0
  }
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    let (mut h, (chunks, rem)) = (self.0, bytes.as_chunks::<8>());
    chunks.iter().for_each(|&c| h = hash_mix(h, u64::from_ne_bytes(c)));
    if !rem.is_empty() {
      let mut buf = [0u8; 8];
      buf[..rem.len()].copy_from_slice(rem);
      h = hash_mix(h, u64::from_ne_bytes(buf));
    }
    self.0 = h;
  }
  fast_hash_ints!(write_u8(u8); write_u16(u16); write_u32(u32); write_u64(u64); write_usize(usize));
}
impl BuildHasher for FastBuildHasher {
  type Hasher = FastHasher;
  #[inline]
  fn build_hasher(&self) -> FastHasher {
    FastHasher(self.0)
  }
}
pub type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;
pub type FastSet<K> = HashSet<K, FastBuildHasher>;

#[cfg_attr(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "powerpc64"), repr(align(128)))]
#[cfg_attr(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "powerpc64")), repr(align(64)))]
#[derive(Debug, Default)]
pub struct CachePadded<T>(pub T);
impl<T> CachePadded<T> {
  #[inline]
  pub const fn new(value: T) -> Self {
    Self(value)
  }
}
impl<T> std::ops::Deref for CachePadded<T> {
  type Target = T;
  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.0
  }
}
impl<T> std::ops::DerefMut for CachePadded<T> {
  #[inline]
  fn deref_mut(&mut self) -> &mut Self::Target {
    &mut self.0
  }
}

#[inline]
pub(crate) const fn hash_str_const(s: &str) -> u64 {
  let (b, mut h, mut i) = (s.as_bytes(), 0xcbf2_9ce4_8422_2325_u64, 0);
  while i + 8 <= b.len() {
    (h, i) = (hash_mix(h, u64::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3], b[i + 4], b[i + 5], b[i + 6], b[i + 7]])), i + 8);
  }
  let (mut tail, mut shift) = (0u64, 0);
  while i < b.len() {
    (tail, shift, i) = (tail | ((b[i] as u64) << shift), shift + 8, i + 1);
  }
  if shift > 0 {
    h = hash_mix(h, tail);
  }
  hash_mix(h, b.len() as u64)
}

#[derive(Clone)]
pub(crate) enum EffectLabel {
  Borrowed(&'static str),
  Shared(Arc<str>),
}
impl EffectLabel {
  #[inline(always)]
  fn as_str(&self) -> &str {
    match self {
      Self::Borrowed(s) => s,
      Self::Shared(s) => s,
    }
  }
}
impl From<&EffectLabel> for Arc<str> {
  #[inline]
  fn from(label: &EffectLabel) -> Self {
    match label {
      EffectLabel::Borrowed(s) => Arc::from(*s),
      EffectLabel::Shared(s) => Arc::clone(s),
    }
  }
}
impl std::ops::Deref for EffectLabel {
  type Target = str;
  #[inline(always)]
  fn deref(&self) -> &str {
    self.as_str()
  }
}
impl_debug! { EffectLabel: |s, f| fmt::Debug::fmt(s.as_str(), f); }

#[derive(Debug, Clone, Default)]
pub(crate) enum IdPath {
  #[default]
  Empty,
  One(u64),
  Two([u64; 2]),
  Many(Arc<[u64]>),
}
impl PartialEq for IdPath {
  #[inline(always)]
  fn eq(&self, other: &Self) -> bool {
    **self == **other
  }
}
impl Eq for IdPath {}
impl Hash for IdPath {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    (**self).hash(state);
  }
}
impl From<u64> for IdPath {
  #[inline(always)]
  fn from(id: u64) -> Self {
    Self::One(id)
  }
}
impl std::ops::Deref for IdPath {
  type Target = [u64];
  #[inline(always)]
  fn deref(&self) -> &[u64] {
    match self {
      Self::Empty => &[],
      Self::One(a) => std::slice::from_ref(a),
      Self::Two(ab) => ab.as_slice(),
      Self::Many(s) => s,
    }
  }
}
impl IdPath {
  #[inline]
  pub(crate) fn push(&self, id: u64) -> Self {
    match self {
      Self::Empty => Self::One(id),
      Self::One(a) => Self::Two([*a, id]),
      Self::Two([a, b]) => Self::Many(Arc::from([*a, *b, id])),
      Self::Many(s) => Self::Many(s.iter().copied().chain([id]).collect()),
    }
  }
  #[inline]
  pub(crate) fn parent(&self) -> Self {
    match self {
      Self::Empty | Self::One(_) => Self::Empty,
      Self::Two([a, _]) => Self::One(*a),
      Self::Many(s) => match &s[..s.len() - 1] {
        [] => Self::Empty,
        [a] => Self::One(*a),
        [a, b] => Self::Two([*a, *b]),
        rest => Self::Many(Arc::from(rest)),
      },
    }
  }
  #[inline(always)]
  pub(crate) fn is_ancestor_of(&self, other: &Self) -> bool {
    let (a, b): (&[u64], &[u64]) = (self, other);
    !a.is_empty() && a.len() <= b.len() && b[a.len() - 1] == a[a.len() - 1]
  }
}

enum OneOrManyIter<T, I> {
  One(Option<T>),
  Many(I),
}
impl<T, I: Iterator<Item = T>> Iterator for OneOrManyIter<T, I> {
  type Item = T;
  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    match self {
      Self::One(v) => v.take(),
      Self::Many(it) => it.next(),
    }
  }
}

pub(crate) trait MapStore<K, V>: Sized {
  fn map_ref(&self) -> &FastMap<K, V>;
  fn map_mut(&mut self) -> &mut FastMap<K, V>;
  fn from_map(m: FastMap<K, V>) -> Self;
}
impl<K, V> MapStore<K, V> for FastMap<K, V> {
  #[inline(always)]
  fn map_ref(&self) -> &FastMap<K, V> {
    self
  }
  #[inline(always)]
  fn map_mut(&mut self) -> &mut FastMap<K, V> {
    self
  }
  #[inline]
  fn from_map(m: FastMap<K, V>) -> Self {
    m
  }
}
impl<K: Clone, V: Clone> MapStore<K, V> for Arc<FastMap<K, V>> {
  #[inline(always)]
  fn map_ref(&self) -> &FastMap<K, V> {
    self
  }
  #[inline(always)]
  fn map_mut(&mut self) -> &mut FastMap<K, V> {
    Arc::make_mut(self)
  }
  #[inline]
  fn from_map(m: FastMap<K, V>) -> Self {
    Arc::new(m)
  }
}

#[derive(Clone, Default)]
pub(crate) enum SingleOrMap<K, V, M = FastMap<K, V>> {
  #[default]
  Empty,
  Single(K, V),
  Map(M),
}

impl<K: Eq + Hash, V, M: MapStore<K, V>> SingleOrMap<K, V, M> {
  pub(crate) fn is_empty(&self) -> bool {
    self.len() == 0
  }
  pub(crate) fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::Single(..) => 1,
      Self::Map(m) => m.map_ref().len(),
    }
  }
  #[inline(always)]
  pub(crate) fn get<Q: ?Sized + Eq + Hash>(&self, key: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Single(k, v) => (k.borrow() == key).then_some(v),
      Self::Empty => None,
      Self::Map(m) => m.map_ref().get(key),
    }
  }
  fn promote_single_to_map(&mut self) -> FastMap<K, V> {
    let mut m = FastMap::with_capacity_and_hasher(4, FastBuildHasher::default());
    if let Self::Single(k0, v0) = std::mem::replace(self, Self::Empty) {
      m.insert(k0, v0);
    }
    m
  }
  fn insert_promoted(&mut self, key: K, val: V) -> Option<V> {
    let mut m = self.promote_single_to_map();
    let prev = m.insert(key, val);
    *self = Self::Map(M::from_map(m));
    prev
  }
  pub(crate) fn insert(&mut self, key: K, val: V) -> Option<V> {
    match self {
      Self::Empty => (*self = Self::Single(key, val), None).1,
      Self::Single(k, v) if *k == key => Some(std::mem::replace(v, val)),
      Self::Single(..) => self.insert_promoted(key, val),
      Self::Map(m) => m.map_mut().insert(key, val),
    }
  }
}
impl<K: Eq + Hash, V> SingleOrMap<K, V> {
  pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
    match self {
      Self::Empty => OneOrManyIter::One(None),
      Self::Single(_, v) => OneOrManyIter::One(Some(v)),
      Self::Map(m) => OneOrManyIter::Many(m.values()),
    }
  }
  #[inline]
  pub(crate) fn get_mut<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Single(k, v) => (<K as Borrow<Q>>::borrow(k) == key).then_some(v),
      Self::Empty => None,
      Self::Map(m) => m.get_mut(key),
    }
  }
  pub(crate) fn with_entry_or_default<R>(&mut self, key: K, f: impl FnOnce(&mut V) -> R) -> R
  where
    V: Default,
  {
    match self {
      Self::Empty => {
        let mut v = V::default();
        let r = f(&mut v);
        *self = Self::Single(key, v);
        r
      }
      Self::Single(k, v) if *k == key => f(v),
      Self::Single(..) => {
        let mut m = self.promote_single_to_map();
        let r = f(m.entry(key).or_default());
        *self = Self::Map(m);
        r
      }
      Self::Map(m) => f(m.entry(key).or_default()),
    }
  }
  pub(crate) fn remove<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    match self {
      Self::Single(k, _) if <K as Borrow<Q>>::borrow(k) == key => match std::mem::replace(self, Self::Empty) {
        Self::Single(_, v) => Some(v),
        _ => None,
      },
      Self::Map(m) => {
        let val = m.remove(key);
        (m.is_empty().then(|| *self = Self::Empty), val).1
      }
      _ => None,
    }
  }
  pub(crate) fn retain_kv_mut(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) -> bool {
    let keep = match self {
      Self::Empty => return false,
      Self::Single(k, v) => f(k, v),
      Self::Map(m) => (m.retain(|k, v| f(k, v)), !m.is_empty()).1,
    };
    ((!keep).then(|| *self = Self::Empty), keep).1
  }
}

#[derive(Clone)]
pub(crate) struct RealmMap<V>(SingleOrMap<Arc<str>, SingleOrMap<RealmId, V>>);
impl<V> Default for RealmMap<V> {
  fn default() -> Self {
    Self(SingleOrMap::Empty)
  }
}
impl<V> RealmMap<V> {
  pub(crate) fn is_empty(&self) -> bool {
    self.0.is_empty()
  }
  pub(crate) fn len(&self) -> usize {
    self.0.len()
  }
  #[inline(always)]
  pub(crate) fn get(&self, name: &str, realm: RealmId) -> Option<&V> {
    self.0.get(name)?.get(&realm)
  }
  pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
    self.0.values().flat_map(SingleOrMap::values)
  }
  pub(crate) fn get_mut(&mut self, name: &str, realm: RealmId) -> Option<&mut V> {
    self.0.get_mut(name)?.get_mut(&realm)
  }
  pub(crate) fn insert(&mut self, name: Arc<str>, realm: RealmId, value: V) -> Option<V> {
    self.0.with_entry_or_default(name, |sl| sl.insert(realm, value))
  }
  pub(crate) fn retain(&mut self, mut f: impl FnMut(&V) -> bool) {
    self.0.retain_kv_mut(|_, sl| sl.retain_kv_mut(|_, v| f(v)));
  }
  pub(crate) fn remove(&mut self, name: &str, realm: RealmId) -> Option<V> {
    let sl = self.0.get_mut(name)?;
    let v = sl.remove(&realm);
    if sl.is_empty() {
      self.0.remove(name);
    }
    v
  }
  pub(crate) fn with_entry_or_default<R>(&mut self, name: Arc<str>, realm: RealmId, f: impl FnOnce(&mut V) -> R) -> R
  where
    V: Default,
  {
    self.0.with_entry_or_default(name, |sl| sl.with_entry_or_default(realm, f))
  }
}
type RealmInnerIter<V> = OneOrManyIter<V, std::collections::hash_map::IntoValues<RealmId, V>>;
type RealmOuterIter<V> = OneOrManyIter<SingleOrMap<RealmId, V>, std::collections::hash_map::IntoValues<Arc<str>, SingleOrMap<RealmId, V>>>;
pub(crate) struct RealmMapIntoIter<V> {
  outer: RealmOuterIter<V>,
  cur: Option<RealmInnerIter<V>>,
}
impl<V> Iterator for RealmMapIntoIter<V> {
  type Item = V;
  #[inline]
  fn next(&mut self) -> Option<V> {
    loop {
      if let Some(v) = self.cur.as_mut().and_then(Iterator::next) {
        return Some(v);
      }
      self.cur = Some(match self.outer.next()? {
        SingleOrMap::Empty => OneOrManyIter::One(None),
        SingleOrMap::Single(_, v) => OneOrManyIter::One(Some(v)),
        SingleOrMap::Map(m) => OneOrManyIter::Many(m.into_values()),
      });
    }
  }
}
impl<V> IntoIterator for RealmMap<V> {
  type Item = V;
  type IntoIter = RealmMapIntoIter<V>;
  fn into_iter(self) -> Self::IntoIter {
    let outer = match self.0 {
      SingleOrMap::Empty => OneOrManyIter::One(None),
      SingleOrMap::Single(_, v) => OneOrManyIter::One(Some(v)),
      SingleOrMap::Map(m) => OneOrManyIter::Many(m.into_values()),
    };
    RealmMapIntoIter { outer, cur: None }
  }
}

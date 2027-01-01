use super::{FastBuildHasher, FastMap};
use std::{borrow::Borrow, hash::Hash};

const NIL: u32 = u32::MAX;

struct Node<K, V> {
  prev: u32,
  next: u32,
  entry: Option<(K, V)>,
}

/// Fixed-capacity O(1) least-recently-used cache backed by an arena-linked list and [`FastMap`].
pub struct LruCache<K, V> {
  cap: usize,
  map: FastMap<K, u32>,
  nodes: Vec<Node<K, V>>,
  free: u32,
  head: u32,
  tail: u32,
  len: usize,
}

impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
  pub fn with_capacity(cap: usize) -> Self {
    let cap = cap.min(NIL as usize);
    Self { cap, map: FastMap::with_capacity_and_hasher(cap.min(64), FastBuildHasher::default()), nodes: Vec::new(), free: NIL, head: NIL, tail: NIL, len: 0 }
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.len
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.len == 0
  }
  pub fn clear(&mut self) {
    self.map.clear();
    self.nodes.clear();
    (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0);
  }
  pub fn drain_all(&mut self) -> Vec<V> {
    self.map.clear();
    (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0);
    self.nodes.drain(..).filter_map(|n| n.entry.map(|(_, v)| v)).collect()
  }
  fn unlink(&mut self, idx: u32) {
    let (p, n) = (self.nodes[idx as usize].prev, self.nodes[idx as usize].next);
    *(if p == NIL { &mut self.head } else { &mut self.nodes[p as usize].next }) = n;
    *(if n == NIL { &mut self.tail } else { &mut self.nodes[n as usize].prev }) = p;
  }
  fn link_back(&mut self, idx: u32) {
    let end = self.tail;
    (self.nodes[idx as usize].prev, self.nodes[idx as usize].next) = (end, NIL);
    self.tail = idx;
    if end == NIL {
      self.head = idx;
    } else {
      self.nodes[end as usize].next = idx;
    }
  }
  fn move_to_back(&mut self, idx: u32) {
    if self.tail != idx {
      self.unlink(idx);
      self.link_back(idx);
    }
  }
  fn remove_idx(&mut self, idx: u32) -> Option<(K, V)> {
    let entry = self.nodes[idx as usize].entry.take()?;
    self.unlink(idx);
    let n = &mut self.nodes[idx as usize];
    (n.prev, n.next, self.free, self.len) = (NIL, self.free, idx, self.len - 1);
    Some(entry)
  }
  #[inline]
  pub fn get<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    let &idx = self.map.get(k)?;
    self.move_to_back(idx);
    self.nodes[idx as usize].entry.as_ref().map(|(_, v)| v)
  }
  #[inline]
  pub fn get_mut<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    let &idx = self.map.get(k)?;
    self.move_to_back(idx);
    self.nodes[idx as usize].entry.as_mut().map(|(_, v)| v)
  }
  pub fn remove<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    let idx = self.map.remove(k)?;
    self.remove_idx(idx).map(|(_, v)| v)
  }
  fn insert_new(&mut self, k: K, v: V) -> Option<(K, V)> {
    let evicted = (self.len >= self.cap && self.head != NIL).then(|| self.remove_idx(self.head)).flatten().inspect(|(ok, _)| _ = self.map.remove(ok));
    let idx = if self.free != NIL {
      let i = self.free;
      self.free = self.nodes[i as usize].next;
      self.nodes[i as usize].entry = Some((k.clone(), v));
      i
    } else {
      let i = self.nodes.len() as u32;
      self.nodes.push(Node { prev: NIL, next: NIL, entry: Some((k.clone(), v)) });
      i
    };
    self.len += 1;
    self.link_back(idx);
    self.map.insert(k, idx);
    evicted
  }
  pub fn insert(&mut self, k: K, v: V) -> Option<V> {
    if self.cap == 0 {
      return None;
    }
    if let Some(&idx) = self.map.get(&k) {
      self.move_to_back(idx);
      return self.nodes[idx as usize].entry.as_mut().map(|(_, old)| std::mem::replace(old, v));
    }
    self.insert_new(k, v).map(|(_, ov)| ov)
  }
  pub fn insert_with_evicted(&mut self, key: K, value: V) -> Option<(K, V)> {
    if self.cap == 0 {
      return None;
    }
    if let Some(&idx) = self.map.get(&key) {
      self.move_to_back(idx);
      if let Some((_, old)) = self.nodes[idx as usize].entry.as_mut() {
        *old = value;
      }
      return None;
    }
    self.insert_new(key, value)
  }
}

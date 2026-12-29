use cordis_core::{FastBuildHasher, FastMap};
use std::{borrow::Borrow, hash::Hash};

const NIL: u32 = u32::MAX;

struct Node<K, V> {
  prev: u32,
  next: u32,
  entry: Option<(K, V)>,
}

pub(crate) struct LruCache<K, V> {
  cap: usize,
  map: FastMap<K, u32>,
  nodes: Vec<Node<K, V>>,
  free: u32,
  head: u32,
  tail: u32,
  len: usize,
}

impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
  pub(crate) fn with_capacity(cap: usize) -> Self {
    Self { cap, map: FastMap::with_capacity_and_hasher(cap.min(64), FastBuildHasher::default()), nodes: Vec::new(), free: NIL, head: NIL, tail: NIL, len: 0 }
  }
  #[allow(dead_code)]
  pub(crate) fn len(&self) -> usize {
    self.len
  }
  #[allow(dead_code)]
  pub(crate) fn is_empty(&self) -> bool {
    self.len == 0
  }
  #[allow(dead_code)]
  pub(crate) fn clear(&mut self) {
    self.map.clear();
    self.nodes.clear();
    (self.free, self.head, self.tail, self.len) = (NIL, NIL, NIL, 0);
  }
  #[allow(dead_code)]
  pub(crate) fn drain_all(&mut self) -> Vec<V> {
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
  pub(crate) fn get<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&V>
  where
    K: Borrow<Q>,
  {
    let &idx = self.map.get(k)?;
    self.move_to_back(idx);
    self.nodes[idx as usize].entry.as_ref().map(|(_, v)| v)
  }
  #[inline]
  #[allow(dead_code)]
  pub(crate) fn get_mut<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&mut V>
  where
    K: Borrow<Q>,
  {
    let &idx = self.map.get(k)?;
    self.move_to_back(idx);
    self.nodes[idx as usize].entry.as_mut().map(|(_, v)| v)
  }
  #[allow(dead_code)]
  pub(crate) fn remove<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<V>
  where
    K: Borrow<Q>,
  {
    let idx = self.map.remove(k)?;
    self.remove_idx(idx).map(|(_, v)| v)
  }
  pub(crate) fn insert(&mut self, k: K, v: V) -> Option<V> {
    if self.cap == 0 {
      return None;
    }
    if let Some(&idx) = self.map.get(&k) {
      self.move_to_back(idx);
      return self.nodes[idx as usize].entry.as_mut().map(|(_, old)| std::mem::replace(old, v));
    }
    let evicted = (self.len >= self.cap && self.head != NIL).then(|| self.remove_idx(self.head)).flatten().map(|(ok, ov)| (self.map.remove(&ok), ov).1);
    let idx = if self.free != NIL {
      let i = self.free;
      self.free = self.nodes[i as usize].next;
      self.nodes[i as usize].entry = Some((k.clone(), v));
      i
    } else {
      let i = u32::try_from(self.nodes.len()).expect("lru capacity exceeds u32::MAX");
      self.nodes.push(Node { prev: NIL, next: NIL, entry: Some((k.clone(), v)) });
      i
    };
    self.len += 1;
    self.link_back(idx);
    self.map.insert(k, idx);
    evicted
  }
}

const NIL: u32 = u32::MAX;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key(u32, u32);
impl From<Key> for u64 {
  #[inline(always)]
  fn from(k: Key) -> Self {
    ((k.1 as u64) << 32) | (k.0 as u64)
  }
}
impl TryFrom<u64> for Key {
  type Error = ();
  #[inline(always)]
  fn try_from(raw: u64) -> Result<Self, Self::Error> {
    if raw == u64::MAX { Err(()) } else { Ok(Self(raw as u32, (raw >> 32) as u32)) }
  }
}
struct Node<T> {
  generation: u32,
  prev: u32,
  next: u32,
  value: Option<T>,
}
impl<T> Node<T> {
  const EMPTY: Self = Self { generation: 0, prev: NIL, next: NIL, value: None };
}
enum ChainStore<T> {
  Inline(u8, [Node<T>; 2]),
  Heap(Vec<Node<T>>),
}
impl<T> ChainStore<T> {
  const fn new() -> Self {
    Self::Inline(0, [Node::EMPTY, Node::EMPTY])
  }
  #[inline(always)]
  fn as_slice(&self) -> &[Node<T>] {
    match self {
      Self::Inline(n, arr) => &arr[..*n as usize],
      Self::Heap(v) => v.as_slice(),
    }
  }
  #[inline(always)]
  fn as_mut_slice(&mut self) -> &mut [Node<T>] {
    match self {
      Self::Inline(n, arr) => &mut arr[..*n as usize],
      Self::Heap(v) => v.as_mut_slice(),
    }
  }
  #[inline(always)]
  fn len(&self) -> usize {
    match self {
      Self::Inline(n, _) => *n as usize,
      Self::Heap(v) => v.len(),
    }
  }
  #[inline]
  fn push(&mut self, node: Node<T>) {
    match self {
      Self::Inline(n, arr) if (*n as usize) < 2 => {
        arr[*n as usize] = node;
        *n += 1;
      }
      Self::Inline(_, arr) => {
        let [a, b] = std::mem::replace(arr, [Node::EMPTY, Node::EMPTY]);
        let mut v = Vec::with_capacity(4);
        v.push(a);
        v.push(b);
        v.push(node);
        *self = Self::Heap(v);
      }
      Self::Heap(v) => v.push(node),
    }
  }
}
pub(crate) struct Chain<T> {
  nodes: ChainStore<T>,
  free: u32,
  head: u32,
  tail: u32,
  len: usize,
}
impl<T> Default for Chain<T> {
  fn default() -> Self {
    Self::new()
  }
}
impl<T> Chain<T> {
  const fn new() -> Self {
    Self { nodes: ChainStore::new(), free: NIL, head: NIL, tail: NIL, len: 0 }
  }
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.len == 0
  }
  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.len
  }
  pub(crate) fn iter(&self) -> impl Iterator<Item = (Key, &T)> {
    Iter(self.nodes.as_slice(), self.head)
  }
  #[inline]
  pub(crate) fn get(&self, key: Key) -> Option<&T> {
    self.nodes.as_slice().get(key.0 as usize).filter(|n| n.generation == key.1)?.value.as_ref()
  }
  #[inline]
  pub(crate) fn pop_front(&mut self) -> Option<T> {
    let i = self.head;
    (i != NIL).then(|| self.remove(Key(i, self.nodes.as_slice()[i as usize].generation))).flatten()
  }
  #[inline]
  pub(crate) fn pop_back(&mut self) -> Option<T> {
    let i = self.tail;
    (i != NIL).then(|| self.remove(Key(i, self.nodes.as_slice()[i as usize].generation))).flatten()
  }
  #[inline]
  pub(crate) fn push_back(&mut self, value: T) -> Key {
    self.push_end(value, true)
  }
  #[inline]
  pub(crate) fn push_front(&mut self, value: T) -> Key {
    self.push_end(value, false)
  }
  pub(crate) fn push_back_with(&mut self, f: impl FnOnce(Key) -> T) -> Key {
    let key = if self.free != NIL { Key(self.free, self.nodes.as_slice()[self.free as usize].generation) } else { Key(u32::try_from(self.nodes.len()).unwrap_or(NIL), 0) };
    self.push_end(f(key), true)
  }
  fn unlink(&mut self, idx: u32) {
    let nodes = self.nodes.as_mut_slice();
    let (p, n) = (nodes[idx as usize].prev, nodes[idx as usize].next);
    *(if p == NIL { &mut self.head } else { &mut nodes[p as usize].next }) = n;
    *(if n == NIL { &mut self.tail } else { &mut nodes[n as usize].prev }) = p;
  }
  fn push_end(&mut self, value: T, back: bool) -> Key {
    self.len += 1;
    let idx = if self.free != NIL {
      let i = self.free;
      let nodes = self.nodes.as_mut_slice();
      self.free = nodes[i as usize].next;
      nodes[i as usize].value = Some(value);
      i
    } else {
      let i = u32::try_from(self.nodes.len()).unwrap_or(NIL);
      assert!(i != NIL, "a chain holds fewer than u32::MAX values");
      self.nodes.push(Node { generation: 0, prev: NIL, next: NIL, value: Some(value) });
      i
    };
    self.link(idx, back);
    Key(idx, self.nodes.as_slice()[idx as usize].generation)
  }
  fn link(&mut self, idx: u32, back: bool) {
    let end = if back { self.tail } else { self.head };
    let nodes = self.nodes.as_mut_slice();
    (nodes[idx as usize].prev, nodes[idx as usize].next) = if back { (end, NIL) } else { (NIL, end) };
    *(if back { &mut self.tail } else { &mut self.head }) = idx;
    let slot = match (end == NIL, back) {
      (true, true) => &mut self.head,
      (true, false) => &mut self.tail,
      (false, true) => &mut nodes[end as usize].next,
      (false, false) => &mut nodes[end as usize].prev,
    };
    *slot = idx;
  }
  pub(crate) fn remove(&mut self, key: Key) -> Option<T> {
    let value = self.nodes.as_mut_slice().get_mut(key.0 as usize).filter(|n| n.generation == key.1)?.value.take()?;
    self.unlink(key.0);
    let n = &mut self.nodes.as_mut_slice()[key.0 as usize];
    (n.generation, n.prev, n.next, self.free, self.len) = (n.generation.wrapping_add(1), NIL, self.free, key.0, self.len - 1);
    Some(value)
  }
}
struct Iter<'a, T>(&'a [Node<T>], u32);
impl<'a, T> Iterator for Iter<'a, T> {
  type Item = (Key, &'a T);
  fn next(&mut self) -> Option<Self::Item> {
    let idx = (self.1 != NIL).then_some(self.1)?;
    let n = &self.0[idx as usize];
    self.1 = n.next;
    n.value.as_ref().map(|v| (Key(idx, n.generation), v))
  }
}

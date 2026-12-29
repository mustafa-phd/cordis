const NIL: u32 = u32::MAX;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key(u32, u32);
impl Key {
  pub(crate) const NONE_RAW: u64 = u64::MAX;
  #[inline(always)]
  pub(crate) const fn to_raw(self) -> u64 {
    ((self.1 as u64) << 32) | (self.0 as u64)
  }
  #[inline(always)]
  pub(crate) const fn from_raw(raw: u64) -> Option<Self> {
    if raw == Self::NONE_RAW { None } else { Some(Self(raw as u32, (raw >> 32) as u32)) }
  }
}
type Node<T> = (u32, u32, u32, Option<T>);
pub(crate) struct Chain<T> {
  nodes: Vec<Node<T>>,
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
impl<'a, T> IntoIterator for &'a Chain<T> {
  type Item = (Key, &'a T);
  type IntoIter = Iter<'a, T>;
  fn into_iter(self) -> Iter<'a, T> {
    self.iter()
  }
}
impl<T> Chain<T> {
  pub(crate) const fn new() -> Self {
    Self { nodes: Vec::new(), free: NIL, head: NIL, tail: NIL, len: 0 }
  }
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.len == 0
  }
  pub(crate) fn iter(&self) -> Iter<'_, T> {
    Iter(self, self.head)
  }
  #[inline]
  pub(crate) fn get(&self, key: Key) -> Option<&T> {
    self.nodes.get(key.0 as usize).filter(|n| n.0 == key.1)?.3.as_ref()
  }
  #[inline]
  pub(crate) fn pop_back(&mut self) -> Option<T> {
    let i = self.tail;
    (i != NIL).then(|| self.remove(Key(i, self.nodes[i as usize].0))).flatten()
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
    let key = if self.free != NIL { Key(self.free, self.nodes[self.free as usize].0) } else { Key(u32::try_from(self.nodes.len()).unwrap_or(NIL), 0) };
    self.push_end(f(key), true)
  }
  fn unlink(&mut self, idx: u32) {
    let (p, n) = (self.nodes[idx as usize].1, self.nodes[idx as usize].2);
    *(if p == NIL { &mut self.head } else { &mut self.nodes[p as usize].2 }) = n;
    *(if n == NIL { &mut self.tail } else { &mut self.nodes[n as usize].1 }) = p;
  }
  fn push_end(&mut self, value: T, back: bool) -> Key {
    self.len += 1;
    let idx = if self.free != NIL {
      let i = self.free;
      self.free = self.nodes[i as usize].2;
      self.nodes[i as usize].3 = Some(value);
      i
    } else {
      let i = u32::try_from(self.nodes.len()).unwrap_or(NIL);
      assert!(i != NIL, "a chain holds fewer than u32::MAX values");
      self.nodes.push((0, NIL, NIL, Some(value)));
      i
    };
    self.link(idx, back);
    Key(idx, self.nodes[idx as usize].0)
  }
  fn link(&mut self, idx: u32, back: bool) {
    let end = if back { self.tail } else { self.head };
    (self.nodes[idx as usize].1, self.nodes[idx as usize].2) = if back { (end, NIL) } else { (NIL, end) };
    *(if back { &mut self.tail } else { &mut self.head }) = idx;
    let slot = match (end == NIL, back) {
      (true, true) => &mut self.head,
      (true, false) => &mut self.tail,
      (false, true) => &mut self.nodes[end as usize].2,
      (false, false) => &mut self.nodes[end as usize].1,
    };
    *slot = idx;
  }
  pub(crate) fn remove(&mut self, key: Key) -> Option<T> {
    let value = self.nodes.get_mut(key.0 as usize).filter(|n| n.0 == key.1)?.3.take()?;
    self.unlink(key.0);
    let n = &mut self.nodes[key.0 as usize];
    (n.0, n.1, n.2, self.free, self.len) = (n.0.wrapping_add(1), NIL, self.free, key.0, self.len - 1);
    Some(value)
  }
}
pub(crate) struct Iter<'a, T>(&'a Chain<T>, u32);
impl<'a, T> Iterator for Iter<'a, T> {
  type Item = (Key, &'a T);
  fn next(&mut self) -> Option<Self::Item> {
    let idx = (self.1 != NIL).then_some(self.1)?;
    let n = &self.0.nodes[idx as usize];
    self.1 = n.2;
    n.3.as_ref().map(|v| (Key(idx, n.0), v))
  }
}

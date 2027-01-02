use std::path::{Path, PathBuf};

struct PendingSlot {
  path: PathBuf,
  prev: Option<usize>,
  next: Option<usize>,
}

struct PendingList {
  slots: Vec<Option<PendingSlot>>,
  free: Vec<usize>,
  head: Option<usize>,
  tail: Option<usize>,
  len: usize,
}

impl PendingList {
  fn new() -> Self {
    Self { slots: Vec::new(), free: Vec::new(), head: None, tail: None, len: 0 }
  }

  fn clear(&mut self) {
    self.slots.clear();
    self.free.clear();
    self.head = None;
    self.tail = None;
    self.len = 0;
  }

  fn peek_next_idx(&self) -> usize {
    self.free.last().copied().unwrap_or(self.slots.len())
  }

  fn push_back(&mut self, path: PathBuf) -> usize {
    let idx = self.free.pop().unwrap_or_else(|| {
      let i = self.slots.len();
      self.slots.push(None);
      i
    });
    let prev = self.tail;
    self.slots[idx] = Some(PendingSlot { path, prev, next: None });
    if let Some(p) = prev {
      if let Some(slot) = self.slots[p].as_mut() {
        slot.next = Some(idx);
      }
    } else {
      self.head = Some(idx);
    }
    self.tail = Some(idx);
    self.len += 1;
    idx
  }

  fn unlink(&mut self, idx: usize) -> Option<PathBuf> {
    let slot = self.slots.get_mut(idx)?.take()?;
    if let Some(p) = slot.prev {
      if let Some(ps) = self.slots[p].as_mut() {
        ps.next = slot.next;
      }
    } else {
      self.head = slot.next;
    }
    if let Some(n) = slot.next {
      if let Some(ns) = self.slots[n].as_mut() {
        ns.prev = slot.prev;
      }
    } else {
      self.tail = slot.prev;
    }
    self.len -= 1;
    if self.len == 0 {
      self.slots.clear();
      self.free.clear();
    } else {
      self.free.push(idx);
    }
    Some(slot.path)
  }
}

pub(super) struct PendingWatchQueue {
  trie: crate::local::path_trie::PathTrie<usize>,
  list: PendingList,
}

impl PendingWatchQueue {
  pub(super) fn new() -> Self {
    Self { trie: crate::local::path_trie::PathTrie::new(), list: PendingList::new() }
  }

  pub(super) fn is_empty(&self) -> bool {
    self.list.len == 0
  }

  pub(super) fn len(&self) -> usize {
    self.list.len
  }

  pub(super) fn clear(&mut self) {
    self.trie.clear();
    self.list.clear();
  }

  pub(super) fn push(&mut self, path: PathBuf) -> bool {
    let next_idx = self.list.peek_next_idx();
    if self.trie.insert_if_absent(&path, next_idx) {
      let actual = self.list.push_back(path);
      debug_assert_eq!(actual, next_idx);
      true
    } else {
      false
    }
  }

  pub(super) fn pop_front(&mut self) -> Option<PathBuf> {
    let idx = self.list.head?;
    let path = self.list.unlink(idx)?;
    self.trie.remove(&path);
    Some(path)
  }

  pub(super) fn overlaps(&self, path: &Path) -> bool {
    !self.is_empty() && self.trie.has_overlap(path)
  }

  fn drain_subtree_with(&mut self, prefix: &Path, mut on_removed: impl FnMut(PathBuf)) {
    if self.is_empty() {
      return;
    }
    let list = &mut self.list;
    self.trie.drain_subtree(prefix, |idx| {
      if let Some(p) = list.unlink(idx) {
        on_removed(p);
      }
    });
  }

  pub(super) fn drain_subtree(&mut self, prefix: &Path, out: &mut Vec<PathBuf>) {
    self.drain_subtree_with(prefix, |p| out.push(p));
  }

  pub(super) fn remove_subtree(&mut self, prefix: &Path) {
    self.drain_subtree_with(prefix, |_| {});
  }

  pub(super) fn remove_subtree_except(&mut self, prefix: &Path, skip_subtree: impl FnMut(&Path) -> bool) {
    if self.is_empty() {
      return;
    }
    let list = &mut self.list;
    self.trie.drain_subtree_except(prefix, skip_subtree, |idx| {
      let _ = list.unlink(idx);
    });
  }
}

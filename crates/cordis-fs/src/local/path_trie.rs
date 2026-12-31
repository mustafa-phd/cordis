//! Shared path-component prefix trie for O(depth + matched) ancestor and descendant queries.

use cordis_core::FastMap as FastHashMap;
use std::{ffi::OsString, path::Path};

struct TrieNode<V> {
  children: FastHashMap<OsString, usize>,
  value: Option<V>,
}

impl<V> Default for TrieNode<V> {
  fn default() -> Self {
    Self { children: FastHashMap::default(), value: None }
  }
}

pub(in crate::local) struct PathTrie<V> {
  nodes: Vec<TrieNode<V>>,
  free: Vec<usize>,
}

impl<V> Default for PathTrie<V> {
  fn default() -> Self {
    Self::new()
  }
}

impl<V> PathTrie<V> {
  pub(in crate::local) fn new() -> Self {
    Self { nodes: vec![TrieNode::default()], free: Vec::new() }
  }

  pub(in crate::local) fn clear(&mut self) {
    self.nodes.truncate(1);
    self.nodes[0].children.clear();
    self.nodes[0].value = None;
    self.free.clear();
  }

  fn alloc(&mut self) -> usize {
    if let Some(idx) = self.free.pop() {
      self.nodes[idx].children.clear();
      self.nodes[idx].value = None;
      idx
    } else {
      let idx = self.nodes.len();
      self.nodes.push(TrieNode::default());
      idx
    }
  }

  fn walk(&self, path: &Path) -> Option<usize> {
    let mut cur = 0usize;
    for comp in path.components() {
      cur = *self.nodes[cur].children.get(comp.as_os_str())?;
    }
    Some(cur)
  }

  fn walk_or_insert(&mut self, path: &Path) -> usize {
    let mut cur = 0usize;
    for comp in path.components() {
      let key = comp.as_os_str();
      if let Some(&next) = self.nodes[cur].children.get(key) {
        cur = next;
      } else {
        let next = self.alloc();
        self.nodes[cur].children.insert(key.to_os_string(), next);
        cur = next;
      }
    }
    cur
  }

  fn prune(&mut self, mut trail: Vec<(usize, OsString, usize)>) {
    while let Some((parent, key, child)) = trail.pop() {
      if self.nodes[child].value.is_none() && self.nodes[child].children.is_empty() {
        self.nodes[parent].children.remove(&key);
        self.free.push(child);
      } else {
        break;
      }
    }
    if self.nodes[0].value.is_none() && self.nodes[0].children.is_empty() {
      self.nodes.truncate(1);
      self.free.clear();
    }
  }

  pub(in crate::local) fn insert(&mut self, path: &Path, value: V) {
    let idx = self.walk_or_insert(path);
    self.nodes[idx].value = Some(value);
  }

  pub(in crate::local) fn get_or_insert_with(&mut self, path: &Path, init: impl FnOnce() -> V) -> &mut V {
    let idx = self.walk_or_insert(path);
    self.nodes[idx].value.get_or_insert_with(init)
  }

  pub(in crate::local) fn get_mut(&mut self, path: &Path) -> Option<&mut V> {
    let idx = self.walk(path)?;
    self.nodes[idx].value.as_mut()
  }

  pub(in crate::local) fn remove(&mut self, path: &Path) {
    let mut cur = 0usize;
    let mut trail = Vec::new();
    for comp in path.components() {
      let key = comp.as_os_str();
      let Some(&next) = self.nodes[cur].children.get(key) else { return };
      trail.push((cur, key.to_os_string(), next));
      cur = next;
    }
    self.nodes[cur].value = None;
    self.prune(trail);
  }

  pub(in crate::local) fn mutate_or_remove(&mut self, path: &Path, f: impl FnOnce(&mut V) -> bool) {
    let mut cur = 0usize;
    let mut trail = Vec::new();
    for comp in path.components() {
      let key = comp.as_os_str();
      let Some(&next) = self.nodes[cur].children.get(key) else { return };
      trail.push((cur, key.to_os_string(), next));
      cur = next;
    }
    let should_remove = self.nodes[cur].value.as_mut().is_some_and(f);
    if should_remove {
      self.nodes[cur].value = None;
      self.prune(trail);
    }
  }

  pub(in crate::local) fn any_strict_ancestor(&self, path: &Path, mut pred: impl FnMut(&V) -> bool) -> bool {
    let mut cur = 0usize;
    for comp in path.components() {
      if self.nodes[cur].value.as_ref().is_some_and(&mut pred) {
        return true;
      }
      let Some(&next) = self.nodes[cur].children.get(comp.as_os_str()) else { return false };
      cur = next;
    }
    false
  }

  #[cfg(target_os = "linux")]
  pub(in crate::local) fn find_deepest_ancestor<R>(&self, path: &Path, mut extract: impl FnMut(&V) -> Option<R>) -> Option<R> {
    let mut cur = 0usize;
    let mut found = None;
    for comp in path.components() {
      if let Some(res) = self.nodes[cur].value.as_ref().and_then(&mut extract) {
        found = Some(res);
      }
      let Some(&next) = self.nodes[cur].children.get(comp.as_os_str()) else { return found };
      cur = next;
    }
    if let Some(res) = self.nodes[cur].value.as_ref().and_then(&mut extract) {
      found = Some(res);
    }
    found
  }

  pub(in crate::local) fn visit_subtree(&self, prefix: &Path, include_self: bool, mut f: impl FnMut(&V)) {
    let Some(cur) = self.walk(prefix) else { return };
    if include_self && let Some(v) = &self.nodes[cur].value {
      f(v);
    }
    let mut stack: Vec<usize> = self.nodes[cur].children.values().copied().collect();
    while let Some(idx) = stack.pop() {
      let node = &self.nodes[idx];
      if let Some(v) = &node.value {
        f(v);
      }
      stack.extend(node.children.values().copied());
    }
  }

  #[cfg(not(target_os = "linux"))]
  pub(in crate::local) fn visit_maximal_descendants(&self, root: &Path, mut f: impl FnMut(&V) -> bool) {
    let Some(cur) = self.walk(root) else { return };
    let mut stack: Vec<usize> = self.nodes[cur].children.values().copied().collect();
    while let Some(idx) = stack.pop() {
      let node = &self.nodes[idx];
      if let Some(v) = &node.value
        && f(v)
      {
        continue;
      }
      stack.extend(node.children.values().copied());
    }
  }
}

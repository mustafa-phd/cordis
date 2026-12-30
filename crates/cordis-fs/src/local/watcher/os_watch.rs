//! Reference-counted OS watch table with O(1) exact lookups and O(depth + D) trie descendant reassertion.

use super::*;

struct OsWatchRef {
  non_recursive: usize,
  recursive: usize,
}

#[derive(Default)]
struct TrieNode {
  children: FastHashMap<OsString, usize>,
  watch: Option<(PathBuf, bool)>,
}

struct PathTrie {
  nodes: Vec<TrieNode>,
  free: Vec<usize>,
}

impl PathTrie {
  fn new() -> Self {
    Self { nodes: vec![TrieNode::default()], free: Vec::new() }
  }

  fn alloc(&mut self) -> usize {
    if let Some(idx) = self.free.pop() {
      self.nodes[idx].children.clear();
      self.nodes[idx].watch = None;
      idx
    } else {
      let idx = self.nodes.len();
      self.nodes.push(TrieNode::default());
      idx
    }
  }

  fn insert(&mut self, path: &Path, recursive: bool) {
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
    self.nodes[cur].watch = Some((path.to_path_buf(), recursive));
  }

  fn set_recursive(&mut self, path: &Path, recursive: bool) {
    let mut cur = 0usize;
    for comp in path.components() {
      let Some(&next) = self.nodes[cur].children.get(comp.as_os_str()) else { return };
      cur = next;
    }
    if let Some((_, rec)) = &mut self.nodes[cur].watch {
      *rec = recursive;
    }
  }

  fn remove(&mut self, path: &Path) {
    let mut cur = 0usize;
    let mut trail = Vec::new();
    for comp in path.components() {
      let key = comp.as_os_str();
      let Some(&next) = self.nodes[cur].children.get(key) else { return };
      trail.push((cur, key.to_os_string(), next));
      cur = next;
    }
    self.nodes[cur].watch = None;
    while let Some((parent, key, child)) = trail.pop() {
      if self.nodes[child].watch.is_none() && self.nodes[child].children.is_empty() {
        self.nodes[parent].children.remove(&key);
        self.free.push(child);
      } else {
        break;
      }
    }
    if self.nodes[0].watch.is_none() && self.nodes[0].children.is_empty() {
      self.nodes.truncate(1);
      self.free.clear();
    }
  }

  fn has_recursive_ancestor(&self, path: &Path) -> bool {
    let mut cur = 0usize;
    for comp in path.components() {
      if matches!(self.nodes[cur].watch, Some((_, true))) {
        return true;
      }
      let Some(&next) = self.nodes[cur].children.get(comp.as_os_str()) else { return false };
      cur = next;
    }
    false
  }

  #[cfg(target_os = "linux")]
  fn has_descendants(&self, root: &Path) -> bool {
    let mut cur = 0usize;
    for comp in root.components() {
      let Some(&next) = self.nodes[cur].children.get(comp.as_os_str()) else { return false };
      cur = next;
    }
    !self.nodes[cur].children.is_empty()
  }

  #[cfg(not(target_os = "linux"))]
  fn maximal_descendants(&self, root: &Path, out: &mut Vec<(PathBuf, bool)>) {
    let mut cur = 0usize;
    for comp in root.components() {
      let Some(&next) = self.nodes[cur].children.get(comp.as_os_str()) else { return };
      cur = next;
    }
    let mut stack: Vec<usize> = self.nodes[cur].children.values().copied().collect();
    while let Some(idx) = stack.pop() {
      let node = &self.nodes[idx];
      if let Some((p, rec)) = &node.watch {
        out.push((p.clone(), *rec));
        if *rec {
          continue;
        }
      }
      stack.extend(node.children.values().copied());
    }
  }
}

pub(super) struct OsWatchTable {
  nw: RecommendedWatcher,
  watches: FastHashMap<PathBuf, OsWatchRef>,
  trie: PathTrie,
}

impl OsWatchTable {
  pub(super) fn new(nw: RecommendedWatcher) -> Self {
    Self { nw, watches: FastHashMap::default(), trie: PathTrie::new() }
  }

  fn remove_entry(&mut self, root: &Path) {
    if self.watches.remove(root).is_some() {
      self.trie.remove(root);
    }
  }

  pub(super) fn add(&mut self, root: &Path, recursive: bool) -> notify::Result<()> {
    let covered = self.trie.has_recursive_ancestor(root);
    if let Some(rc) = self.watches.get_mut(root) {
      if recursive && rc.recursive == 0 {
        if !covered {
          self.nw.watch(root, RecursiveMode::Recursive)?;
        }
        self.trie.set_recursive(root, true);
      }
      if recursive {
        rc.recursive += 1;
      } else {
        rc.non_recursive += 1;
      }
      return Ok(());
    }
    if !covered {
      self.nw.watch(root, if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive })?;
    }
    self.watches.insert(root.to_path_buf(), OsWatchRef { non_recursive: usize::from(!recursive), recursive: usize::from(recursive) });
    self.trie.insert(root, recursive);
    Ok(())
  }

  #[cfg(target_os = "linux")]
  fn prune_uncovered_linux(&mut self, dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
      if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
        continue;
      }
      let child = entry.path();
      if let Some(rc) = self.watches.get(&child) {
        if rc.recursive > 0 {
          let _ = self.nw.watch(&child, RecursiveMode::Recursive);
        } else {
          let _ = self.nw.watch(&child, RecursiveMode::NonRecursive);
          self.prune_uncovered_linux(&child);
        }
      } else if self.trie.has_descendants(&child) {
        let _ = self.nw.watch(&child, RecursiveMode::NonRecursive);
        let _ = self.nw.unwatch(&child);
        self.prune_uncovered_linux(&child);
      } else {
        let _ = self.nw.unwatch(&child);
      }
    }
  }

  #[cfg(not(target_os = "linux"))]
  fn reassert_descendants(&mut self, root: &Path) {
    let mut descendants = Vec::new();
    self.trie.maximal_descendants(root, &mut descendants);
    for (p, rec) in descendants {
      let mode = if rec { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
      let _ = self.nw.watch(&p, mode);
    }
  }

  pub(super) fn remove(&mut self, root: &Path, recursive: bool) -> notify::Result<()> {
    enum Action {
      None,
      Unwatch,
      Downgrade,
    }
    let action = if let Some(rc) = self.watches.get_mut(root) {
      if recursive {
        let was_rec = rc.recursive > 0;
        rc.recursive = rc.recursive.saturating_sub(1);
        if rc.recursive == 0 && rc.non_recursive == 0 {
          Action::Unwatch
        } else if was_rec && rc.recursive == 0 && rc.non_recursive > 0 {
          Action::Downgrade
        } else {
          Action::None
        }
      } else {
        rc.non_recursive = rc.non_recursive.saturating_sub(1);
        if rc.recursive == 0 && rc.non_recursive == 0 { Action::Unwatch } else { Action::None }
      }
    } else {
      Action::None
    };
    let covered = self.trie.has_recursive_ancestor(root);
    match action {
      Action::None => Ok(()),
      Action::Unwatch => {
        self.remove_entry(root);
        if covered {
          return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
          if recursive && self.trie.has_descendants(root) {
            let _ = self.nw.watch(root, RecursiveMode::NonRecursive);
            let _ = self.nw.unwatch(root);
            self.prune_uncovered_linux(root);
          } else {
            let _ = self.nw.unwatch(root);
          }
        }
        #[cfg(not(target_os = "linux"))]
        {
          let _ = self.nw.unwatch(root);
          if recursive {
            self.reassert_descendants(root);
          }
        }
        Ok(())
      }
      Action::Downgrade => {
        self.trie.set_recursive(root, false);
        if covered {
          return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
          let res = self.nw.watch(root, RecursiveMode::NonRecursive);
          if res.is_err() {
            self.remove_entry(root);
          }
          self.prune_uncovered_linux(root);
          res
        }
        #[cfg(not(target_os = "linux"))]
        {
          let _ = self.nw.unwatch(root);
          let res = self.nw.watch(root, RecursiveMode::NonRecursive);
          if res.is_err() {
            self.remove_entry(root);
          }
          self.reassert_descendants(root);
          res
        }
      }
    }
  }
}

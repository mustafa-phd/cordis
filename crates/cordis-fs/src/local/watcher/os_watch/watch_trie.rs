use cordis_core::FastMap as FastHashMap;
use notify::{RecursiveMode, Watcher as NotifyWatcher};
use std::{
  collections::BTreeMap,
  path::{Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RemoveAction {
  None,
  Unwatch,
  Downgrade,
}

pub(super) struct OsWatchRef {
  pub(super) non_recursive: usize,
  pub(super) recursive: usize,
}

impl OsWatchRef {
  fn decrement(&mut self, recursive: bool) -> RemoveAction {
    if recursive {
      let was_rec = self.recursive > 0;
      self.recursive = self.recursive.saturating_sub(1);
      if self.recursive == 0 && self.non_recursive == 0 {
        RemoveAction::Unwatch
      } else if was_rec && self.recursive == 0 && self.non_recursive > 0 {
        RemoveAction::Downgrade
      } else {
        RemoveAction::None
      }
    } else {
      self.non_recursive = self.non_recursive.saturating_sub(1);
      if self.recursive == 0 && self.non_recursive == 0 { RemoveAction::Unwatch } else { RemoveAction::None }
    }
  }
}

pub(super) fn reassert_descendants<W: NotifyWatcher>(refs: &WatchRefSet, watcher: &mut W, root: &Path) {
  let mut descendants = Vec::new();
  refs.maximal_descendants(root, &mut descendants);
  for (p, rec) in descendants {
    let mode = if rec { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
    let _ = watcher.watch(&p, mode);
  }
}

#[derive(Default)]
struct ConfineRootSet(BTreeMap<(usize, PathBuf), usize>);

impl ConfineRootSet {
  fn add(&mut self, root: &Path) {
    let key = (root.components().count(), root.to_path_buf());
    *self.0.entry(key).or_insert(0) += 1;
  }

  fn remove(&mut self, root: &Path) {
    let key = (root.components().count(), root.to_path_buf());
    if let Some(cnt) = self.0.get_mut(&key) {
      *cnt = cnt.saturating_sub(1);
      if *cnt == 0 {
        self.0.remove(&key);
      }
    }
  }

  fn widest(&self) -> Option<&Path> {
    self.0.first_key_value().map(|((_, p), _)| p.as_path())
  }
}

struct WatchTrieNode {
  path: PathBuf,
  recursive: bool,
  direct_confs: ConfineRootSet,
  rec_confs: ConfineRootSet,
}

pub(super) struct WatchRefSet {
  watches: FastHashMap<PathBuf, OsWatchRef>,
  trie: crate::local::path_trie::PathTrie<WatchTrieNode>,
}

impl WatchRefSet {
  pub(super) fn new() -> Self {
    Self { watches: FastHashMap::default(), trie: crate::local::path_trie::PathTrie::new() }
  }

  pub(super) fn is_empty(&self) -> bool {
    self.watches.is_empty()
  }

  pub(super) fn get(&self, path: &Path) -> Option<&OsWatchRef> {
    self.watches.get(path)
  }

  pub(super) fn is_recursive(&self, path: &Path) -> bool {
    self.watches.get(path).is_some_and(|rc| rc.recursive > 0)
  }

  pub(super) fn has_recursive_ancestor(&self, path: &Path) -> bool {
    self.trie.any_strict_ancestor(path, |n| n.recursive)
  }

  #[cfg(target_os = "linux")]
  pub(super) fn is_covered_recursive(&self, path: &Path) -> bool {
    self.is_recursive(path) || self.has_recursive_ancestor(path)
  }

  #[cfg(target_os = "linux")]
  pub(super) fn recursive_root_for(&self, path: &Path) -> Option<PathBuf> {
    self.trie.find_deepest_ancestor(path, |n| n.recursive.then(|| n.path.clone()))
  }

  pub(super) fn wider_path<'a>(cur: Option<&'a Path>, cand: Option<&'a Path>) -> Option<&'a Path> {
    match (cur, cand) {
      (Some(a), Some(b)) => Some(if b.components().count() < a.components().count() { b } else { a }),
      (Some(a), None) => Some(a),
      (None, Some(b)) => Some(b),
      (None, None) => None,
    }
  }

  pub(super) fn widest_confine_root_for(&self, path: &Path) -> Option<PathBuf> {
    let mut best: Option<&Path> = None;
    self.trie.visit_ancestors(path, |n, is_exact| {
      best = Self::wider_path(best, n.rec_confs.widest());
      if is_exact {
        best = Self::wider_path(best, n.direct_confs.widest());
      }
    });
    best.map(Path::to_path_buf)
  }

  pub(super) fn widest_strict_recursive_confine_root_for(&self, path: &Path) -> Option<PathBuf> {
    let mut best: Option<&Path> = None;
    self.trie.visit_ancestors(path, |n, is_exact| {
      if !is_exact {
        best = Self::wider_path(best, n.rec_confs.widest());
      }
    });
    best.map(Path::to_path_buf)
  }

  #[cfg(target_os = "linux")]
  pub(super) fn widest_recursive_confine_root_for(&self, path: &Path) -> Option<PathBuf> {
    let mut best: Option<&Path> = None;
    self.trie.visit_ancestors(path, |n, _| {
      best = Self::wider_path(best, n.rec_confs.widest());
    });
    best.map(Path::to_path_buf)
  }

  pub(super) fn maximal_descendants(&self, root: &Path, out: &mut Vec<(PathBuf, bool)>) {
    self.trie.visit_maximal_descendants(root, |n| {
      out.push((n.path.clone(), n.recursive));
      n.recursive
    });
  }

  pub(super) fn record_add(&mut self, root: &Path, recursive: bool, confine_root: Option<&Path>) {
    if let Some(rc) = self.watches.get_mut(root) {
      let promote = recursive && rc.recursive == 0;
      if recursive {
        rc.recursive += 1;
      } else {
        rc.non_recursive += 1;
      }
      if (promote || confine_root.is_some())
        && let Some(node) = self.trie.get_mut(root)
      {
        if promote {
          node.recursive = true;
        }
        if let Some(new_conf) = confine_root {
          if recursive {
            node.rec_confs.add(new_conf);
          } else {
            node.direct_confs.add(new_conf);
          }
        }
      }
    } else {
      self.watches.insert(root.to_path_buf(), OsWatchRef { non_recursive: usize::from(!recursive), recursive: usize::from(recursive) });
      let mut direct_confs = ConfineRootSet::default();
      let mut rec_confs = ConfineRootSet::default();
      if let Some(new_conf) = confine_root {
        if recursive {
          rec_confs.add(new_conf);
        } else {
          direct_confs.add(new_conf);
        }
      }
      self.trie.insert(root, WatchTrieNode { path: root.to_path_buf(), recursive, direct_confs, rec_confs });
    }
  }

  pub(super) fn remove_entry(&mut self, root: &Path) {
    if self.watches.remove(root).is_some() {
      self.trie.remove(root);
    }
  }

  pub(super) fn decrement(&mut self, root: &Path, recursive: bool, confine_root: Option<&Path>) -> (RemoveAction, bool) {
    let action = self.watches.get_mut(root).map_or(RemoveAction::None, |rc| rc.decrement(recursive));
    let covered = self.has_recursive_ancestor(root);
    match action {
      RemoveAction::None => {
        if let Some(conf) = confine_root
          && let Some(node) = self.trie.get_mut(root)
        {
          if recursive {
            node.rec_confs.remove(conf);
          } else {
            node.direct_confs.remove(conf);
          }
        }
      }
      RemoveAction::Unwatch => self.remove_entry(root),
      RemoveAction::Downgrade => {
        if let Some(node) = self.trie.get_mut(root) {
          node.recursive = false;
          if let Some(conf) = confine_root {
            node.rec_confs.remove(conf);
          }
        }
      }
    }
    (action, covered)
  }

  pub(super) fn iter(&self) -> impl Iterator<Item = (&PathBuf, &OsWatchRef)> {
    self.watches.iter()
  }
}

#[derive(Default)]
pub(super) struct IntervalSet(BTreeMap<u64, usize>);

impl IntervalSet {
  pub(super) fn add(&mut self, ms: u64) {
    *self.0.entry(ms).or_insert(0) += 1;
  }

  pub(super) fn remove(&mut self, ms: u64) {
    if let Some(cnt) = self.0.get_mut(&ms) {
      *cnt = cnt.saturating_sub(1);
      if *cnt == 0 {
        self.0.remove(&ms);
      }
    }
  }

  pub(super) fn min_with(&self, ms: u64) -> u64 {
    self.0.keys().next().copied().map_or(ms, |cur| cur.min(ms))
  }

  pub(super) fn min_or(&self, fallback: u64) -> u64 {
    self.0.keys().next().copied().unwrap_or(fallback)
  }
}

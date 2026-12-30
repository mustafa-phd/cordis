//! Reference-counted OS watch table with O(log N + K) descendant reassertion.

use super::*;

struct OsWatchRef {
  non_recursive: usize,
  recursive: usize,
}

pub(super) struct OsWatchTable {
  nw: RecommendedWatcher,
  watches: BTreeMap<PathBuf, OsWatchRef>,
}

impl OsWatchTable {
  pub(super) fn new(nw: RecommendedWatcher) -> Self {
    Self { nw, watches: BTreeMap::new() }
  }

  pub(super) fn add(&mut self, root: &Path, recursive: bool) -> notify::Result<()> {
    if let Some(rc) = self.watches.get_mut(root) {
      if recursive && rc.recursive == 0 {
        self.nw.watch(root, RecursiveMode::Recursive)?;
      }
      if recursive {
        rc.recursive += 1;
      } else {
        rc.non_recursive += 1;
      }
      return Ok(());
    }
    self.nw.watch(root, if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive })?;
    self.watches.insert(root.to_path_buf(), OsWatchRef { non_recursive: usize::from(!recursive), recursive: usize::from(recursive) });
    Ok(())
  }

  fn reassert_descendants(&mut self, root: &Path) {
    let descendants: Vec<(PathBuf, RecursiveMode)> = self
      .watches
      .range::<Path, _>((Bound::Excluded(root), Bound::Unbounded))
      .take_while(|(p, _)| p.starts_with(root))
      .map(|(p, rc)| (p.clone(), if rc.recursive > 0 { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive }))
      .collect();
    for (p, mode) in descendants {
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
    match action {
      Action::None => Ok(()),
      Action::Unwatch => {
        self.watches.remove(root);
        let _ = self.nw.unwatch(root);
        if recursive {
          self.reassert_descendants(root);
        }
        Ok(())
      }
      Action::Downgrade => {
        #[cfg(target_os = "linux")]
        let res = {
          let r = self.nw.watch(root, RecursiveMode::NonRecursive);
          if r.is_ok()
            && let Ok(rd) = std::fs::read_dir(root)
          {
            for entry in rd.flatten() {
              if entry.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()) {
                let child = entry.path();
                if !self.watches.contains_key(&child) {
                  let _ = self.nw.unwatch(&child);
                }
              }
            }
          }
          r
        };
        #[cfg(not(target_os = "linux"))]
        let res = {
          let _ = self.nw.unwatch(root);
          self.nw.watch(root, RecursiveMode::NonRecursive)
        };
        if res.is_err() {
          self.watches.remove(root);
        }
        self.reassert_descendants(root);
        res
      }
    }
  }
}

use super::{
  super::{MK, NativeMode, PRUNE_SLICE_DIRS, RM},
  MAX_OS_WATCHES, OsWatchTable,
  inotify::{LINUX_WATCH_FLAGS, LINUX_WATCH_FLAGS_FOLLOW, errno_to_notify, for_each_subdir, open_confined_dir, resolve_confined_dir_path, wd_map_insert, wd_map_remove_tracked},
  watch_trie::WatchRefSet,
};
use crate::local::confinement::{open_dir_nofollow, proc_fd_cstr};
use cordis_core::{
  FastSet as FastHashSet,
  lock::{lock, write},
};
use notify::{Event, EventKind, event::CreateKind};
use rustix::{fs::inotify, io::Errno};
use std::{
  ops::Bound,
  path::{Path, PathBuf},
  sync::{Arc, atomic::Ordering},
};

impl OsWatchTable {
  fn remove_watch_linux(&self, wd: i32) {
    self.wd_reg.note_removing(wd);
    if inotify::remove_watch(&*self.thread.fd, wd).is_err() {
      self.wd_reg.rollback_removing(wd);
    }
  }

  fn detach_wds_linux<I>(&mut self, entries: I, remove_from_os_dirs: bool)
  where
    I: IntoIterator<Item = (PathBuf, i32)>,
  {
    let iter = entries.into_iter();
    let mut to_remove_wds = Vec::with_capacity(iter.size_hint().0);
    {
      let mut map = write(&self.wd_reg.map);
      for (p, wd) in iter {
        if remove_from_os_dirs {
          self.os_dirs.remove(&p);
        } else if self.os_dirs.get(&p) == Some(&wd) {
          continue;
        }
        if wd_map_remove_tracked(&mut map, &mut self.wd_ref_counts, wd, &p) {
          to_remove_wds.push(wd);
        }
      }
    }
    for wd in to_remove_wds {
      self.remove_watch_linux(wd);
    }
  }

  pub(super) fn detach_wd_linux(&mut self, path: &Path, wd: i32) {
    let emptied = wd_map_remove_tracked(&mut write(&self.wd_reg.map), &mut self.wd_ref_counts, wd, path);
    if emptied {
      self.remove_watch_linux(wd);
    }
  }

  pub(in crate::local::watcher) fn handle_linux_ignored(&mut self, wd: i32, epoch: u64) {
    let paths = {
      let mut map = write(&self.wd_reg.map);
      if map.get(&wd).is_none_or(|e| e.epoch != epoch) {
        return;
      }
      map.remove(&wd).map(|e| e.paths).unwrap_or_default()
    };
    self.wd_ref_counts.remove(&wd);
    for p in paths {
      if self.os_dirs.get(p.as_ref()) == Some(&wd) {
        self.os_dirs.remove(p.as_ref());
      }
    }
  }

  fn add_watch_linux(&self, path: &Path, replacing: Option<i32>, confine_root: Option<&Path>) -> Result<i32, Errno> {
    let wd = match self.mode {
      NativeMode::FollowConfined => {
        let canon_root = confine_root.ok_or(Errno::ACCESS)?;
        let (_canon_target, dir) = open_confined_dir(canon_root, path).ok_or(Errno::ACCESS)?;
        let mut fd_buf = [0u8; 32];
        let fd_path = proc_fd_cstr(&dir, &mut fd_buf).ok_or(Errno::ACCESS)?;
        inotify::add_watch(&*self.thread.fd, fd_path, LINUX_WATCH_FLAGS_FOLLOW)?
      }
      NativeMode::FollowUnconfined => inotify::add_watch(&*self.thread.fd, path, LINUX_WATCH_FLAGS_FOLLOW)?,
      NativeMode::NoFollow => inotify::add_watch(&*self.thread.fd, path, LINUX_WATCH_FLAGS)?,
    };
    let cap = MAX_OS_WATCHES.load(Ordering::Acquire);
    if cap < usize::MAX {
      let already_active = self.wd_ref_counts.contains_key(&wd);
      let frees_old = replacing.is_some_and(|old| old != wd && self.wd_ref_counts.get(&old) == Some(&1));
      let effective_len = if frees_old { self.wd_ref_counts.len().saturating_sub(1) } else { self.wd_ref_counts.len() };
      if !already_active && effective_len >= cap {
        self.remove_watch_linux(wd);
        return Err(Errno::NOSPC);
      }
    }
    Ok(wd)
  }

  fn register_watch_linux(&mut self, path: &Path, confine_root: Option<&Path>) -> Result<i32, Errno> {
    let _reg = lock(&self.wd_reg.reg_gate);
    let wd = self.add_watch_linux(path, None, confine_root)?;
    let mut map = write(&self.wd_reg.map);
    if self.mode.follows_symlinks() && map.get(&wd).is_some_and(|e| e.paths.iter().any(|existing| path != existing.as_ref() && path.starts_with(existing.as_ref()))) {
      return Err(Errno::LOOP);
    }
    let prev = self.os_dirs.insert(path.to_path_buf(), wd);
    debug_assert!(prev.is_none());
    let len = wd_map_insert(&mut map, &mut self.next_wd_gen, wd, Arc::from(path));
    self.wd_ref_counts.insert(wd, len);
    Ok(wd)
  }

  pub(super) fn step_watch_linux(&mut self, budget: usize) -> usize {
    let cap = budget.min(self.pending_watch.len());
    let mut to_scan = Vec::with_capacity(cap);
    while to_scan.len() < budget {
      let Some(dir) = self.pending_watch.pop_front() else { break };
      if !self.refs.is_covered_recursive(&dir) {
        continue;
      }
      let confine_root = (self.mode == NativeMode::FollowConfined).then(|| self.refs.widest_confine_root_for(&dir)).flatten();
      if !self.os_dirs.contains_key(&dir) {
        match self.register_watch_linux(&dir, confine_root.as_deref()) {
          Ok(_) => {}
          Err(Errno::NOSPC) => {
            let drop_prefix = self.refs.recursive_root_for(&dir).unwrap_or_else(|| dir.clone());
            self.pending_watch.remove_subtree(&drop_prefix);
            self.nospc_paths.push(dir);
            break;
          }
          Err(_) => continue,
        }
      }
      to_scan.push((dir, confine_root));
    }
    let stepped = to_scan.len();
    for (dir, confine_root) in to_scan {
      let _ = for_each_subdir::<std::convert::Infallible>(&dir, self.mode, confine_root.as_deref(), |child| {
        if !self.refs.is_recursive(&child) || !self.os_dirs.contains_key(&child) {
          self.pending_watch.push(child);
        }
        Ok(())
      });
    }
    stepped
  }

  fn queue_watch_linux(&mut self, root: PathBuf) {
    self.pending_watch.push(root);
    while self.batch_watch_budget > 0 && !self.pending_watch.is_empty() {
      let used = self.step_watch_linux(self.batch_watch_budget);
      if used == 0 {
        break;
      }
      self.batch_watch_budget = self.batch_watch_budget.saturating_sub(used);
    }
  }

  pub(super) fn step_unwatch_linux(&mut self, budget: usize) {
    let n = budget.min(self.pending_unwatch.len());
    if n == 0 {
      return;
    }
    let batch: Vec<_> = self.pending_unwatch.drain(..n).collect();
    self.detach_wds_linux(batch, false);
  }

  pub(super) fn watch_single_linux(&mut self, path: &Path, confine_root: Option<&Path>) -> notify::Result<()> {
    if self.os_dirs.contains_key(path) {
      return Ok(());
    }
    self.register_watch_linux(path, confine_root).map_err(|e| errno_to_notify(e, (self.mode != NativeMode::FollowConfined).then_some(path)))?;
    Ok(())
  }

  fn rollback_registered_linux(&mut self, registered: Vec<(PathBuf, i32)>) {
    if !registered.is_empty() {
      self.detach_wds_linux(registered.into_iter().rev(), true);
    }
  }

  pub(super) fn effective_confine_for(&self, path: &Path, extra_confine: Option<(&Path, bool)>, is_root: bool) -> Option<PathBuf> {
    if self.mode != NativeMode::FollowConfined {
      return None;
    }
    let existing = self.refs.widest_confine_root_for(path);
    let extra = extra_confine.and_then(|(conf, is_rec)| (is_root || is_rec).then_some(conf));
    WatchRefSet::wider_path(existing.as_deref(), extra).map(Path::to_path_buf)
  }

  fn watch_tree_linux(&mut self, root: &Path, extra_confine: Option<(&Path, bool)>) -> notify::Result<()> {
    let map_open_err = |e: std::io::Error| {
      let err = if e.kind() == std::io::ErrorKind::NotFound { notify::Error::new(notify::ErrorKind::PathNotFound) } else { notify::Error::io(e) };
      if self.mode == NativeMode::FollowConfined { err } else { err.add_path(root.to_path_buf()) }
    };
    let root_conf = self.effective_confine_for(root, extra_confine, true);
    match self.mode {
      NativeMode::FollowConfined => {
        let Some(canon_root) = root_conf.as_deref() else {
          return Err(errno_to_notify(Errno::ACCESS, None));
        };
        let _ = open_confined_dir(canon_root, root).ok_or_else(|| notify::Error::new(notify::ErrorKind::PathNotFound))?;
      }
      NativeMode::FollowUnconfined => {
        let _ = std::fs::read_dir(root).map_err(map_open_err)?;
      }
      NativeMode::NoFollow => {
        let _ = open_dir_nofollow(root).map_err(map_open_err)?;
      }
    }
    let mut registered: Vec<(PathBuf, i32)> = Vec::new();
    if !self.os_dirs.contains_key(root) {
      let wd = self.register_watch_linux(root, root_conf.as_deref()).map_err(|e| errno_to_notify(e, (self.mode != NativeMode::FollowConfined).then_some(root)))?;
      registered.push((root.to_path_buf(), wd));
    }
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut visited: FastHashSet<PathBuf> = FastHashSet::default();
    visited.insert(root.to_path_buf());
    let mut drained_pending: Vec<PathBuf> = Vec::new();
    let mut pending_batch: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    while let Some(dir) = stack.pop() {
      if dir != root && !self.os_dirs.contains_key(&dir) {
        continue;
      }
      let dir_conf = self.effective_confine_for(&dir, extra_confine, dir == root);
      if self.mode == NativeMode::FollowConfined && dir_conf.is_none() {
        continue;
      }
      let mut discovered = Vec::new();
      let _ = for_each_subdir::<std::convert::Infallible>(&dir, self.mode, dir_conf.as_deref(), |child| {
        discovered.push(child);
        Ok(())
      });
      for child in discovered {
        let was_watched = self.os_dirs.contains_key(&child);
        let child_conf = self.effective_confine_for(&child, extra_confine, false);
        let child_widened = self.mode == NativeMode::FollowConfined && child_conf != self.refs.widest_confine_root_for(&child);
        if !was_watched {
          pending_batch.push((child.clone(), child_conf));
        }
        if (!was_watched || !self.refs.is_recursive(&child) || child_widened) && visited.insert(child.clone()) {
          stack.push(child);
        } else if !self.pending_watch.is_empty() {
          let start = drained_pending.len();
          self.pending_watch.drain_subtree(&child, &mut drained_pending);
          for p in &drained_pending[start..] {
            if !self.os_dirs.contains_key(p) {
              pending_batch.push((p.clone(), self.effective_confine_for(p, extra_confine, false)));
            }
            if visited.insert(p.clone()) {
              stack.push(p.clone());
            }
          }
        }
      }
      let mut chunk_err = None;
      for (p, p_conf) in pending_batch.drain(..) {
        if self.os_dirs.contains_key(&p) {
          continue;
        }
        match self.register_watch_linux(&p, p_conf.as_deref()) {
          Ok(wd) => registered.push((p, wd)),
          Err(Errno::NOSPC) => {
            chunk_err = Some(errno_to_notify(Errno::NOSPC, (self.mode != NativeMode::FollowConfined).then_some(p.as_path())));
            break;
          }
          Err(_) => {}
        }
      }
      pending_batch.clear();
      if let Some(err) = chunk_err {
        self.rollback_registered_linux(registered);
        for p in drained_pending {
          self.pending_watch.push(p);
        }
        return Err(err);
      }
    }
    Ok(())
  }

  pub(super) fn queue_prune_linux(&mut self, root: &Path) {
    let refs = &self.refs;
    self.pending_watch.remove_subtree_except(root, |p| refs.is_recursive(p));
    let mut to_remove: Vec<(PathBuf, i32)> = Vec::new();
    let mut skip_prefix: Option<PathBuf> = None;
    for (p, &wd) in self.os_dirs.range::<Path, _>((Bound::Excluded(root), Bound::Unbounded)).take_while(|(p, _)| p.starts_with(root)) {
      if skip_prefix.as_deref().is_some_and(|sp| p.starts_with(sp)) {
        continue;
      }
      skip_prefix = None;
      match self.refs.get(p) {
        Some(rc) if rc.recursive > 0 => skip_prefix = Some(p.clone()),
        Some(_) => {}
        None => to_remove.push((p.clone(), wd)),
      }
    }
    for (p, wd) in to_remove {
      self.os_dirs.remove(&p);
      self.pending_unwatch.push_back((p, wd));
    }
    self.step_unwatch_linux(PRUNE_SLICE_DIRS);
  }

  fn forget_linux_subtree(&mut self, prefix: &Path) {
    self.pending_watch.remove_subtree(prefix);
    if self.os_dirs.is_empty() {
      return;
    }
    let keys: Vec<(PathBuf, i32)> = self.os_dirs.range::<Path, _>((Bound::Included(prefix), Bound::Unbounded)).take_while(|(p, _)| p.starts_with(prefix)).map(|(p, &wd)| (p.clone(), wd)).collect();
    if !keys.is_empty() {
      self.detach_wds_linux(keys, true);
    }
  }

  fn is_watchable_dir_linux(&self, p: &Path) -> bool {
    match self.mode {
      NativeMode::NoFollow => std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()),
      NativeMode::FollowUnconfined => {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() || (m.file_type().is_symlink() && std::fs::canonicalize(p).is_ok_and(|canon| canon.is_dir() && !p.starts_with(&canon))))
      }
      NativeMode::FollowConfined => {
        let Some(canon_root) = self.refs.widest_confine_root_for(p) else { return false };
        open_confined_dir(&canon_root, p).is_some()
      }
    }
  }

  pub(super) fn sync_linux_event_inner(&mut self, ev: &Event) {
    match ev.kind {
      EventKind::Create(CreateKind::Folder) => {
        for p in &ev.paths {
          if self.refs.is_covered_recursive(p) {
            self.queue_watch_linux(p.clone());
          }
        }
      }
      EventKind::Create(CreateKind::File) if self.mode.follows_symlinks() => {
        for p in &ev.paths {
          if self.refs.is_covered_recursive(p) && self.is_watchable_dir_linux(p) {
            self.queue_watch_linux(p.clone());
          }
        }
      }
      EventKind::Create(CreateKind::Any) | EventKind::Modify(MK::Name(RM::To | RM::Any)) => {
        for p in &ev.paths {
          if self.refs.is_covered_recursive(p) && self.is_watchable_dir_linux(p) {
            self.queue_watch_linux(p.clone());
          }
        }
      }
      EventKind::Modify(MK::Name(RM::Both)) => {
        if let Some(src) = ev.paths.first() {
          self.forget_linux_subtree(src);
        }
        if let Some(dst) = ev.paths.get(1)
          && self.refs.is_covered_recursive(dst)
          && self.is_watchable_dir_linux(dst)
        {
          self.queue_watch_linux(dst.clone());
        }
      }
      EventKind::Modify(MK::Name(RM::From)) | EventKind::Remove(_) => {
        for p in &ev.paths {
          self.forget_linux_subtree(p);
        }
      }
      _ => {}
    }
  }

  pub(super) fn ensure_linux_tree_watch(&mut self, root: &Path, covered: bool, extra_confine: Option<(&Path, bool)>) -> notify::Result<()> {
    let widened = self.mode == NativeMode::FollowConfined && self.effective_confine_for(root, extra_confine, true) != self.refs.widest_confine_root_for(root);
    if !covered || widened || !self.os_dirs.contains_key(root) || self.pending_watch.overlaps(root) {
      self.watch_tree_linux(root, extra_confine)?;
      self.pending_watch.remove_subtree(root);
    }
    Ok(())
  }

  fn is_not_found_notify_err(err: &notify::Error) -> bool {
    matches!(err.kind, notify::ErrorKind::PathNotFound) || matches!(&err.kind, notify::ErrorKind::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound)
  }

  pub(super) fn restore_linux_watch_if_stale(&mut self, root: &Path, want_rec: bool, extra_confine: Option<(&Path, bool)>) -> notify::Result<()> {
    let root_conf = self.effective_confine_for(root, extra_confine, true);
    let mut probe_wd = None;
    if let Some(&old_wd) = self.os_dirs.get(root) {
      let _reg = lock(&self.wd_reg.reg_gate);
      let wd = self.add_watch_linux(root, Some(old_wd), root_conf.as_deref()).map_err(|e| errno_to_notify(e, (self.mode != NativeMode::FollowConfined).then_some(root)))?;
      let len = wd_map_insert(&mut write(&self.wd_reg.map), &mut self.next_wd_gen, wd, Arc::from(root));
      if wd == old_wd {
        self.wd_ref_counts.insert(wd, len);
        return Ok(());
      }
      drop(_reg);
      self.forget_linux_subtree(root);
      probe_wd = Some(wd);
    }
    let res = if want_rec {
      self.watch_tree_linux(root, extra_confine).inspect(|()| self.pending_watch.remove_subtree(root))
    } else {
      self.watch_single_linux(root, root_conf.as_deref()).and_then(|()| {
        let mut descendants = Vec::new();
        self.refs.maximal_descendants(root, &mut descendants);
        for (desc, desc_rec) in descendants {
          let desc_conf = (self.mode == NativeMode::FollowConfined).then(|| self.refs.widest_confine_root_for(&desc)).flatten();
          let desc_res = if desc_rec { self.watch_tree_linux(&desc, None).inspect(|()| self.pending_watch.remove_subtree(&desc)) } else { self.watch_single_linux(&desc, desc_conf.as_deref()) };
          match desc_res {
            Ok(()) => {}
            Err(err) if Self::is_not_found_notify_err(&err) => {}
            Err(err) => return Err(err),
          }
        }
        Ok(())
      })
    };
    if let Some(wd) = probe_wd
      && self.os_dirs.get(root) != Some(&wd)
    {
      self.detach_wd_linux(root, wd);
    }
    res
  }

  pub(super) fn reconcile_confined_watches_linux(&mut self, root: &Path) {
    if self.mode != NativeMode::FollowConfined {
      return;
    }
    let stale: Vec<(PathBuf, i32)> = self
      .os_dirs
      .range::<Path, _>((Bound::Included(root), Bound::Unbounded))
      .take_while(|(p, _)| p.starts_with(root))
      .filter(|(p, _)| !self.refs.widest_confine_root_for(p).is_some_and(|conf| resolve_confined_dir_path(&conf, p).is_some()))
      .map(|(p, &wd)| (p.clone(), wd))
      .collect();
    if !stale.is_empty() {
      self.detach_wds_linux(stale, true);
    }
    if self.pending_watch.overlaps(root) {
      let mut drained = Vec::new();
      self.pending_watch.drain_subtree(root, &mut drained);
      for p in drained {
        if self.refs.is_covered_recursive(&p) && self.refs.widest_confine_root_for(&p).is_some_and(|conf| resolve_confined_dir_path(&conf, &p).is_some()) {
          self.pending_watch.push(p);
        }
      }
    }
    if self.refs.is_covered_recursive(root) {
      match self.watch_tree_linux(root, None) {
        Ok(()) => {}
        Err(err) if matches!(err.kind, notify::ErrorKind::MaxFilesWatch) => self.nospc_paths.push(root.to_path_buf()),
        Err(_) => {}
      }
    }
  }
}

//! Reference-counted OS watch table with O(1) exact lookups and O(depth + D) trie descendant reassertion.

mod confined_poll;
#[cfg(target_os = "linux")]
mod inotify;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod pending;
mod poll;
mod watch_trie;

pub use confined_poll::MAX_POLL_HASH_BYTES;
pub(super) use poll::PollWatchTable;

use crate::local::confinement::{CapDir, resolve_rel_in_dir};
#[cfg(target_os = "linux")]
use crate::local::linux_inotify::{InotifyInitError, InotifyThread};
#[cfg(target_os = "linux")]
use cordis_core::lock::write;
#[cfg(target_os = "linux")]
use cordis_integrity::fs_confinement::open_dir_step;
use cordis_integrity::fs_confinement::walk_dirs_nofollow_ref;
#[cfg(not(target_os = "linux"))]
use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher};
#[cfg(target_os = "linux")]
use rustix::fs::inotify as rustix_inotify;
#[cfg(target_os = "linux")]
use std::hash::Hash;

#[cfg(target_os = "linux")]
use inotify::{WdRegistry, errno_to_notify, run_linux_inotify_reader};
#[cfg(target_os = "linux")]
use pending::PendingWatchQueue;
#[cfg(not(target_os = "linux"))]
use watch_trie::reassert_descendants;
use watch_trie::{RemoveAction, WatchRefSet};

use super::*;

pub(super) static MAX_OS_WATCHES: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Sets an optional process-wide cap on Linux inotify watch descriptors managed by `LocalWatchHub`,
/// returning the previous cap. Passing `None` restores the unbounded default.
pub fn set_max_os_watches(limit: Option<usize>) -> Option<usize> {
  let prev = MAX_OS_WATCHES.swap(limit.unwrap_or(usize::MAX), Ordering::AcqRel);
  (prev != usize::MAX).then_some(prev)
}

pub(super) fn send_hub_ev(tx: &mpsc::SyncSender<HubMsg>, overflow_flag: &AtomicBool, overflow_state: &Mutex<OverflowState>, shutdown: &AtomicBool, source: EventSource, res: notify::Result<Event>) {
  if !shutdown.load(Ordering::Acquire)
    && let Err(TrySendError::Full(HubMsg::Ev(_, dropped))) = tx.try_send(HubMsg::Ev(source, res))
  {
    lock(overflow_state).record(dropped);
    overflow_flag.store(true, Ordering::Release);
    let _ = tx.try_send(HubMsg::Overflow);
  }
}

#[cfg(target_os = "linux")]
pub(super) fn decrement_count<K: Eq + Hash>(map: &mut FastHashMap<K, usize>, key: &K) -> bool {
  match map.get_mut(key) {
    Some(cnt) if *cnt > 1 => {
      *cnt -= 1;
      true
    }
    Some(_) => {
      map.remove(key);
      true
    }
    None => false,
  }
}

pub(super) fn resolve_confined_in_cap(root_cap: &CapDir, canon_root: &Path, path: &Path) -> Option<(PathBuf, cap_std::fs::Metadata)> {
  let rel = path.strip_prefix(canon_root).ok()?;
  if rel.as_os_str().is_empty() {
    let meta = root_cap.dir_metadata().ok()?;
    return Some((canon_root.to_path_buf(), meta));
  }
  let Ok(url) = Url::parse("file:///") else { return None };
  let resolved = resolve_rel_in_dir(root_cap, canon_root, canon_root, rel, false, &url, false).ok()?;
  let meta = match resolved.meta {
    Some(m) => m,
    None if resolved.rel.as_os_str().is_empty() => root_cap.dir_metadata().ok()?,
    None => return None,
  };
  let canon_target = if resolved.rel.as_os_str().is_empty() { canon_root.to_path_buf() } else { canon_root.join(&resolved.rel) };
  Some((canon_target, meta))
}

#[cfg(target_os = "linux")]
pub(super) fn open_confined_dir_in_cap(root_cap: &CapDir, canon_root: &Path, path: &Path) -> Option<(PathBuf, CapDir)> {
  let rel = path.strip_prefix(canon_root).ok()?;
  if rel.as_os_str().is_empty() {
    return Some((canon_root.to_path_buf(), root_cap.try_clone().ok()?));
  }
  let Ok(url) = Url::parse("file:///") else { return None };
  let resolved = resolve_rel_in_dir(root_cap, canon_root, canon_root, rel, false, &url, false).ok()?;
  if resolved.rel.as_os_str().is_empty() {
    if canon_root != path && path.starts_with(canon_root) {
      return None;
    }
    return Some((canon_root.to_path_buf(), root_cap.try_clone().ok()?));
  }
  if !resolved.meta.as_ref().is_some_and(cap_std::fs::Metadata::is_dir) {
    return None;
  }
  let canon_target = canon_root.join(&resolved.rel);
  if canon_target != path && path.starts_with(&canon_target) {
    return None;
  }
  let base = resolved.parent_dir.as_ref().unwrap_or(root_cap);
  let leaf = resolved.rel.file_name()?;
  let dir = open_dir_step(base, leaf, false).ok()?;
  Some((canon_target, dir))
}

pub(super) fn reopen_canon_dir_in_cap(root_cap: &CapDir, canon_root: &Path, canon_dir: &Path) -> Option<CapDir> {
  let rel = canon_dir.strip_prefix(canon_root).ok()?;
  if rel.as_os_str().is_empty() {
    return root_cap.try_clone().ok();
  }
  let comps: Vec<&OsStr> = rel
    .components()
    .filter_map(|c| match c {
      std::path::Component::Normal(s) => Some(s),
      _ => None,
    })
    .collect();
  walk_dirs_nofollow_ref(root_cap, &comps, None).ok()?
}

pub(super) struct OsWatchTable {
  #[cfg(not(target_os = "linux"))]
  nw: RecommendedWatcher,
  #[cfg(target_os = "linux")]
  mode: NativeMode,
  #[cfg(target_os = "linux")]
  thread: InotifyThread,
  #[cfg(target_os = "linux")]
  wd_reg: Arc<WdRegistry>,
  #[cfg(target_os = "linux")]
  next_wd_gen: u64,
  #[cfg(target_os = "linux")]
  wd_ref_counts: FastHashMap<i32, usize>,
  refs: WatchRefSet,
  #[cfg(target_os = "linux")]
  os_dirs: BTreeMap<PathBuf, i32>,
  #[cfg(target_os = "linux")]
  pending_watch: PendingWatchQueue,
  #[cfg(target_os = "linux")]
  batch_watch_budget: usize,
  #[cfg(target_os = "linux")]
  pending_unwatch: VecDeque<(PathBuf, i32)>,
  #[cfg(target_os = "linux")]
  nospc_paths: Vec<PathBuf>,
}

#[cfg(target_os = "linux")]
impl Drop for OsWatchTable {
  fn drop(&mut self) {
    self.thread.signal_shutdown();
    self.pending_watch.clear();
    for (_, wd) in std::mem::take(&mut self.os_dirs).into_iter().chain(self.pending_unwatch.drain(..)) {
      let _ = rustix_inotify::remove_watch(&*self.thread.fd, wd);
    }
    write(&self.wd_reg.map).clear();
    self.wd_ref_counts.clear();
  }
}

impl OsWatchTable {
  pub(super) fn start(tx: mpsc::SyncSender<HubMsg>, overflow_flag: Arc<AtomicBool>, overflow_state: Arc<Mutex<OverflowState>>, shutdown: Arc<AtomicBool>, mode: NativeMode) -> notify::Result<Self> {
    #[cfg(target_os = "linux")]
    {
      let wd_reg = Arc::new(WdRegistry::new(mode));
      let r_reg = Arc::clone(&wd_reg);
      let thread = InotifyThread::start("cordis-fs-inotify", shutdown, move |fd, wake_fd, sh| {
        run_linux_inotify_reader(&fd, &wake_fd, &r_reg, &tx, &overflow_flag, &overflow_state, &sh);
      })
      .map_err(|e| match e {
        InotifyInitError::Errno(err) => errno_to_notify(err, None),
        InotifyInitError::Spawn(io_err) => notify::Error::io(io_err),
      })?;
      Ok(Self {
        mode,
        thread,
        wd_reg,
        next_wd_gen: 0,
        wd_ref_counts: FastHashMap::default(),
        refs: WatchRefSet::new(),
        os_dirs: BTreeMap::new(),
        pending_watch: PendingWatchQueue::new(),
        batch_watch_budget: WATCH_SLICE_DIRS,
        pending_unwatch: VecDeque::new(),
        nospc_paths: Vec::new(),
      })
    }
    #[cfg(not(target_os = "linux"))]
    {
      let source = EventSource::Native(mode);
      let follow_symlinks = mode == NativeMode::FollowUnconfined;
      let nw = RecommendedWatcher::new(move |res| send_hub_ev(&tx, &overflow_flag, &overflow_state, &shutdown, source, res), Config::default().with_follow_symlinks(follow_symlinks))?;
      Ok(Self { nw, refs: WatchRefSet::new() })
    }
  }

  pub(super) fn take_nospc_paths(&mut self) -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
      std::mem::take(&mut self.nospc_paths)
    }
    #[cfg(not(target_os = "linux"))]
    {
      Vec::new()
    }
  }

  pub(super) fn reset_watch_budget(&mut self, budget: usize) {
    #[cfg(target_os = "linux")]
    {
      self.batch_watch_budget = budget;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = budget;
  }

  pub(super) fn has_pending_watch(&self) -> bool {
    #[cfg(target_os = "linux")]
    {
      !self.pending_watch.is_empty()
    }
    #[cfg(not(target_os = "linux"))]
    {
      false
    }
  }

  pub(super) fn step_watch(&mut self, budget: usize) -> usize {
    #[cfg(target_os = "linux")]
    {
      self.step_watch_linux(budget)
    }
    #[cfg(not(target_os = "linux"))]
    {
      let _ = budget;
      0
    }
  }

  pub(super) fn has_pending_unwatch(&self) -> bool {
    #[cfg(target_os = "linux")]
    {
      !self.pending_unwatch.is_empty()
    }
    #[cfg(not(target_os = "linux"))]
    {
      false
    }
  }

  pub(super) fn step_unwatch(&mut self, budget: usize) {
    #[cfg(target_os = "linux")]
    self.step_unwatch_linux(budget);
    #[cfg(not(target_os = "linux"))]
    let _ = budget;
  }

  pub(super) fn sync_linux_event(&mut self, ev: &Event) {
    #[cfg(target_os = "linux")]
    self.sync_linux_event_inner(ev);
    #[cfg(not(target_os = "linux"))]
    let _ = ev;
  }

  pub(super) fn add(&mut self, root: &Path, recursive: bool, confine_root: Option<&Path>) -> notify::Result<()> {
    let covered = self.refs.has_recursive_ancestor(root);
    let effective_rec = recursive || covered;
    #[cfg(target_os = "linux")]
    let prev_conf = (self.mode == NativeMode::FollowConfined).then(|| (self.refs.widest_confine_root_for(root), self.refs.widest_recursive_confine_root_for(root)));
    #[cfg(target_os = "linux")]
    let extra_conf = (self.mode == NativeMode::FollowConfined).then_some(confine_root).flatten().map(|c| (c, recursive));
    if let Some((needs_upgrade, _want_rec)) = self.refs.get(root).map(|rc| (recursive && rc.recursive == 0, effective_rec || rc.recursive > 0)) {
      if needs_upgrade {
        #[cfg(target_os = "linux")]
        {
          if self.os_dirs.contains_key(root) {
            self.restore_linux_watch_if_stale(root, true, extra_conf)?;
          }
          self.ensure_linux_tree_watch(root, covered, extra_conf)?;
        }
        #[cfg(not(target_os = "linux"))]
        if !covered {
          self.nw.watch(root, RecursiveMode::Recursive)?;
        }
      } else {
        #[cfg(target_os = "linux")]
        self.restore_linux_watch_if_stale(root, _want_rec, extra_conf)?;
      }
      self.refs.record_add(root, recursive, confine_root);
      #[cfg(target_os = "linux")]
      if self.mode == NativeMode::FollowConfined && prev_conf != Some((self.refs.widest_confine_root_for(root), self.refs.widest_recursive_confine_root_for(root))) {
        self.reconcile_confined_watches_linux(root);
      }
      return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
      if self.os_dirs.contains_key(root) {
        self.restore_linux_watch_if_stale(root, effective_rec, extra_conf)?;
      }
      if recursive {
        self.ensure_linux_tree_watch(root, covered, extra_conf)?;
      } else {
        let single_conf = self.effective_confine_for(root, extra_conf, true);
        self.watch_single_linux(root, single_conf.as_deref())?;
      }
    }
    #[cfg(not(target_os = "linux"))]
    if !covered {
      self.nw.watch(root, if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive })?;
    }
    self.refs.record_add(root, recursive, confine_root);
    #[cfg(target_os = "linux")]
    if self.mode == NativeMode::FollowConfined && prev_conf != Some((self.refs.widest_confine_root_for(root), self.refs.widest_recursive_confine_root_for(root))) {
      self.reconcile_confined_watches_linux(root);
    }
    Ok(())
  }

  pub(super) fn remove(&mut self, root: &Path, recursive: bool, confine_root: Option<&Path>) -> notify::Result<()> {
    #[cfg(target_os = "linux")]
    let prev_conf = (self.mode == NativeMode::FollowConfined).then(|| (self.refs.widest_confine_root_for(root), self.refs.widest_recursive_confine_root_for(root)));
    let (action, covered) = self.refs.decrement(root, recursive, confine_root);
    let res = match action {
      RemoveAction::None => Ok(()),
      RemoveAction::Unwatch => {
        if !covered {
          #[cfg(target_os = "linux")]
          {
            if let Some(wd) = self.os_dirs.remove(root) {
              self.detach_wd_linux(root, wd);
            }
            if recursive {
              self.queue_prune_linux(root);
            }
          }
          #[cfg(not(target_os = "linux"))]
          {
            let _ = self.nw.unwatch(root);
            if recursive {
              reassert_descendants(&self.refs, &mut self.nw, root);
            }
          }
        }
        Ok(())
      }
      RemoveAction::Downgrade => {
        if covered {
          Ok(())
        } else {
          #[cfg(target_os = "linux")]
          {
            let confine_root = (self.mode == NativeMode::FollowConfined).then(|| self.refs.widest_confine_root_for(root)).flatten();
            let res = self.watch_single_linux(root, confine_root.as_deref());
            if res.is_err() {
              self.refs.remove_entry(root);
            }
            self.queue_prune_linux(root);
            res
          }
          #[cfg(not(target_os = "linux"))]
          {
            let _ = self.nw.unwatch(root);
            let res = self.nw.watch(root, RecursiveMode::NonRecursive);
            if res.is_err() {
              self.refs.remove_entry(root);
            }
            reassert_descendants(&self.refs, &mut self.nw, root);
            res
          }
        }
      }
    };
    #[cfg(target_os = "linux")]
    if self.mode == NativeMode::FollowConfined && prev_conf != Some((self.refs.widest_confine_root_for(root), self.refs.widest_recursive_confine_root_for(root))) {
      self.reconcile_confined_watches_linux(root);
    }
    res
  }
}

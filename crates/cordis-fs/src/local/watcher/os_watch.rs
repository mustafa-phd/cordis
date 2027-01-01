//! Reference-counted OS watch table with O(1) exact lookups and O(depth + D) trie descendant reassertion.

#[cfg(target_os = "linux")]
use crate::local::{
  confinement::open_dir_nofollow,
  linux_inotify::{InotifyInitError, InotifyStep, InotifyThread, assemble_event_path, run_inotify_loop},
};
#[cfg(target_os = "linux")]
use cordis_core::lock::{read, write};
#[cfg(target_os = "linux")]
use notify::event::{CreateKind, DataChange, Flag, MetadataKind};
#[cfg(target_os = "linux")]
use rustix::{
  fd::OwnedFd,
  fs::inotify::{self, ReadFlags, WatchFlags},
  io::Errno,
};
#[cfg(target_os = "linux")]
use std::{ops::ControlFlow, sync::RwLock};

use super::*;

static MAX_OS_WATCHES: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Sets an optional process-wide cap on Linux inotify watch descriptors managed by `LocalWatchHub`,
/// returning the previous cap. Passing `None` restores the unbounded default.
pub fn set_max_os_watches(limit: Option<usize>) -> Option<usize> {
  let prev = MAX_OS_WATCHES.swap(limit.unwrap_or(usize::MAX), Ordering::AcqRel);
  (prev != usize::MAX).then_some(prev)
}

#[cfg(target_os = "linux")]
const LINUX_WATCH_FLAGS: WatchFlags = WatchFlags::ATTRIB
  .union(WatchFlags::CREATE)
  .union(WatchFlags::DELETE)
  .union(WatchFlags::DELETE_SELF)
  .union(WatchFlags::MODIFY)
  .union(WatchFlags::MOVE_SELF)
  .union(WatchFlags::MOVED_FROM)
  .union(WatchFlags::MOVED_TO)
  .union(WatchFlags::DONT_FOLLOW);

#[cfg(target_os = "linux")]
fn errno_to_notify(e: Errno, path: Option<&Path>) -> notify::Error {
  let err = match e {
    Errno::NOSPC => notify::Error::new(notify::ErrorKind::MaxFilesWatch),
    Errno::NOENT => notify::Error::new(notify::ErrorKind::PathNotFound),
    _ => notify::Error::io(std::io::Error::from_raw_os_error(e.raw_os_error())),
  };
  match path {
    Some(p) => err.add_path(p.to_path_buf()),
    None => err,
  }
}

fn send_hub_ev(tx: &mpsc::SyncSender<HubMsg>, overflow_flag: &AtomicBool, overflow_state: &Mutex<OverflowState>, shutdown: &AtomicBool, source: EventSource, res: notify::Result<Event>) {
  if !shutdown.load(Ordering::Acquire)
    && let Err(TrySendError::Full(HubMsg::Ev(_, dropped))) = tx.try_send(HubMsg::Ev(source, res))
  {
    lock(overflow_state).record(dropped);
    overflow_flag.store(true, Ordering::Release);
    let _ = tx.try_send(HubMsg::Overflow);
  }
}

#[cfg(target_os = "linux")]
type WdMap = FastHashMap<i32, Vec<Arc<Path>>>;

#[cfg(target_os = "linux")]
fn wd_map_insert(map: &mut WdMap, wd: i32, path: Arc<Path>) {
  let paths = map.entry(wd).or_default();
  if !paths.iter().any(|p| p.as_ref() == path.as_ref()) {
    paths.push(path);
  }
}

#[cfg(target_os = "linux")]
fn wd_map_remove(map: &mut WdMap, wd: i32, path: &Path) -> bool {
  let Some(paths) = map.get_mut(&wd) else { return false };
  if let Some(pos) = paths.iter().position(|p| p.as_ref() == path) {
    paths.swap_remove(pos);
  }
  if paths.is_empty() {
    map.remove(&wd);
    true
  } else {
    false
  }
}

#[cfg(target_os = "linux")]
fn wd_map_remove_tracked(map: &mut WdMap, counts: &mut FastHashMap<i32, usize>, wd: i32, path: &Path) -> bool {
  let emptied = wd_map_remove(map, wd, path);
  if emptied {
    counts.remove(&wd);
  } else if let Some(paths) = map.get(&wd) {
    counts.insert(wd, paths.len());
  }
  emptied
}

#[cfg(target_os = "linux")]
const LINUX_EMIT_FLAGS: ReadFlags = ReadFlags::MOVED_FROM
  .union(ReadFlags::MOVED_TO)
  .union(ReadFlags::MOVE_SELF)
  .union(ReadFlags::CREATE)
  .union(ReadFlags::DELETE)
  .union(ReadFlags::DELETE_SELF)
  .union(ReadFlags::MODIFY)
  .union(ReadFlags::ATTRIB);

#[cfg(target_os = "linux")]
const MAX_PENDING_RENAMES: usize = 64;

#[cfg(target_os = "linux")]
fn for_each_subdir_nofollow<E>(dir: &Path, mut f: impl FnMut(PathBuf) -> Result<(), E>) -> Result<(), E> {
  let Ok(dir_cap) = open_dir_nofollow(dir) else { return Ok(()) };
  let Ok(rd) = dir_cap.entries() else { return Ok(()) };
  for entry in rd.flatten() {
    if entry.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()) {
      f(dir.join(entry.file_name()))?;
    }
  }
  Ok(())
}

#[cfg(target_os = "linux")]
fn run_linux_inotify_reader(
  fd: &OwnedFd, wake_fd: &OwnedFd, wd_to_path: &RwLock<WdMap>, tx: &mpsc::SyncSender<HubMsg>, overflow_flag: &AtomicBool, overflow_state: &Mutex<OverflowState>, shutdown: &AtomicBool,
) {
  let mut pending_renames: VecDeque<(u32, Vec<PathBuf>, bool)> = VecDeque::new();
  let mut paired_dirs_in_batch: Vec<PathBuf> = Vec::new();
  run_inotify_loop(fd, wake_fd, shutdown, |step| {
    let ev = match step {
      InotifyStep::Event(ev) => ev,
      InotifyStep::Again => {
        paired_dirs_in_batch.clear();
        for (_, from_paths, emitted) in &mut pending_renames {
          if !*emitted {
            *emitted = true;
            for from_path in from_paths.iter() {
              send_hub_ev(tx, overflow_flag, overflow_state, shutdown, EventSource::Native, Ok(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(from_path.clone())));
            }
          }
        }
        return ControlFlow::Continue(());
      }
      InotifyStep::Err(e) => {
        send_hub_ev(tx, overflow_flag, overflow_state, shutdown, EventSource::Native, Err(errno_to_notify(e, None)));
        return ControlFlow::Break(());
      }
    };
    let flags = ev.events();
    if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
      send_hub_ev(tx, overflow_flag, overflow_state, shutdown, EventSource::Native, Ok(Event::new(EventKind::Other).set_flag(Flag::Rescan)));
      return ControlFlow::Continue(());
    }
    if flags.contains(ReadFlags::IGNORED) {
      return ControlFlow::Continue(());
    }
    let mut rem = flags & LINUX_EMIT_FLAGS;
    if rem.is_empty() {
      return ControlFlow::Continue(());
    }
    let mut paths: Vec<PathBuf> = {
      let map = read(wd_to_path);
      let Some(bases) = map.get(&ev.wd()) else { return ControlFlow::Continue(()) };
      bases.iter().map(|base| assemble_event_path(base.as_ref(), ev.file_name())).collect()
    };
    let is_dir = flags.contains(ReadFlags::ISDIR);
    let emit = |event: Event| send_hub_ev(tx, overflow_flag, overflow_state, shutdown, EventSource::Native, Ok(event));
    let mut take_paths = |more: bool| if more { paths.clone() } else { std::mem::take(&mut paths) };
    if rem.contains(ReadFlags::MOVED_FROM) {
      rem.remove(ReadFlags::MOVED_FROM | ReadFlags::MOVED_TO);
      let ev_paths = take_paths(!rem.is_empty());
      let cookie = ev.cookie();
      if cookie != 0 {
        let evicted = if let Some(pos) = pending_renames.iter().position(|(c, _, _)| *c == cookie) {
          pending_renames.remove(pos)
        } else if pending_renames.len() >= MAX_PENDING_RENAMES {
          pending_renames.pop_front()
        } else {
          None
        };
        if let Some((_, old_paths, false)) = evicted {
          for old_p in old_paths {
            emit(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(old_p));
          }
        }
        pending_renames.push_back((cookie, ev_paths, false));
      } else {
        for p in ev_paths {
          emit(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(p));
        }
      }
    } else if rem.contains(ReadFlags::MOVED_TO) {
      rem.remove(ReadFlags::MOVED_TO);
      let ev_paths = take_paths(!rem.is_empty());
      let cookie = ev.cookie();
      let paired = (cookie != 0).then(|| pending_renames.iter().position(|(c, _, _)| *c == cookie).and_then(|pos| pending_renames.remove(pos))).flatten();
      if let Some((_, from_paths, emitted)) = paired {
        if from_paths.len() == ev_paths.len() {
          for (from_path, p) in from_paths.into_iter().zip(ev_paths) {
            if is_dir {
              paired_dirs_in_batch.push(from_path.clone());
            }
            emit(Event::new(EventKind::Modify(MK::Name(RM::Both))).add_path(from_path).add_path(p));
          }
        } else {
          if !emitted {
            for from_path in from_paths {
              emit(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(from_path));
            }
          }
          for p in ev_paths {
            emit(Event::new(EventKind::Modify(MK::Name(RM::To))).add_path(p));
          }
        }
      } else {
        for p in ev_paths {
          emit(Event::new(EventKind::Modify(MK::Name(RM::To))).add_path(p));
        }
      }
    }
    if rem.contains(ReadFlags::MOVE_SELF) {
      rem.remove(ReadFlags::MOVE_SELF);
      for p in take_paths(!rem.is_empty()) {
        if !paired_dirs_in_batch.iter().any(|d| d == &p) {
          emit(Event::new(EventKind::Remove(RK::Folder)).add_path(p));
        }
      }
    }
    for (flag, kind) in [
      (ReadFlags::CREATE, EventKind::Create(if is_dir { CreateKind::Folder } else { CreateKind::File })),
      (ReadFlags::DELETE, EventKind::Remove(if is_dir { RK::Folder } else { RK::File })),
      (ReadFlags::DELETE_SELF, EventKind::Remove(RK::Folder)),
      (ReadFlags::MODIFY, EventKind::Modify(MK::Data(DataChange::Any))),
      (ReadFlags::ATTRIB, EventKind::Modify(MK::Metadata(MetadataKind::Any))),
    ] {
      if rem.contains(flag) {
        rem.remove(flag);
        for p in take_paths(!rem.is_empty()) {
          emit(Event::new(kind).add_path(p));
        }
      }
    }
    ControlFlow::Continue(())
  });
}

struct OsWatchRef {
  non_recursive: usize,
  recursive: usize,
}

struct OsWatchTrie(crate::local::path_trie::PathTrie<(PathBuf, bool)>);

impl OsWatchTrie {
  fn new() -> Self {
    Self(crate::local::path_trie::PathTrie::new())
  }

  fn insert(&mut self, path: &Path, recursive: bool) {
    self.0.insert(path, (path.to_path_buf(), recursive));
  }

  fn set_recursive(&mut self, path: &Path, recursive: bool) {
    if let Some((_, rec)) = self.0.get_mut(path) {
      *rec = recursive;
    }
  }

  fn remove(&mut self, path: &Path) {
    self.0.remove(path);
  }

  fn has_recursive_ancestor(&self, path: &Path) -> bool {
    self.0.any_strict_ancestor(path, |(_, rec)| *rec)
  }

  #[cfg(target_os = "linux")]
  fn recursive_root_for(&self, path: &Path) -> Option<PathBuf> {
    self.0.find_deepest_ancestor(path, |(p, rec)| (*rec).then(|| p.clone()))
  }

  fn maximal_descendants(&self, root: &Path, out: &mut Vec<(PathBuf, bool)>) {
    self.0.visit_maximal_descendants(root, |(p, rec)| {
      out.push((p.clone(), *rec));
      *rec
    });
  }
}

#[cfg(target_os = "linux")]
struct PendingSlot {
  path: PathBuf,
  prev: Option<usize>,
  next: Option<usize>,
}

#[cfg(target_os = "linux")]
struct PendingList {
  slots: Vec<Option<PendingSlot>>,
  free: Vec<usize>,
  head: Option<usize>,
  tail: Option<usize>,
  len: usize,
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
struct PendingWatchQueue {
  trie: crate::local::path_trie::PathTrie<usize>,
  list: PendingList,
}

#[cfg(target_os = "linux")]
impl PendingWatchQueue {
  fn new() -> Self {
    Self { trie: crate::local::path_trie::PathTrie::new(), list: PendingList::new() }
  }

  fn is_empty(&self) -> bool {
    self.list.len == 0
  }

  fn len(&self) -> usize {
    self.list.len
  }

  fn clear(&mut self) {
    self.trie.clear();
    self.list.clear();
  }

  fn push(&mut self, path: PathBuf) -> bool {
    let next_idx = self.list.peek_next_idx();
    if self.trie.insert_if_absent(&path, next_idx) {
      let actual = self.list.push_back(path);
      debug_assert_eq!(actual, next_idx);
      true
    } else {
      false
    }
  }

  fn pop_front(&mut self) -> Option<PathBuf> {
    let idx = self.list.head?;
    let path = self.list.unlink(idx)?;
    self.trie.remove(&path);
    Some(path)
  }

  fn overlaps(&self, path: &Path) -> bool {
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

  fn drain_subtree(&mut self, prefix: &Path, out: &mut Vec<PathBuf>) {
    self.drain_subtree_with(prefix, |p| out.push(p));
  }

  fn remove_subtree(&mut self, prefix: &Path) {
    self.drain_subtree_with(prefix, |_| {});
  }

  fn remove_subtree_except(&mut self, prefix: &Path, skip_subtree: impl FnMut(&Path) -> bool) {
    if self.is_empty() {
      return;
    }
    let list = &mut self.list;
    self.trie.drain_subtree_except(prefix, skip_subtree, |idx| {
      let _ = list.unlink(idx);
    });
  }
}

pub(super) struct OsWatchTable {
  #[cfg(not(target_os = "linux"))]
  nw: RecommendedWatcher,
  #[cfg(target_os = "linux")]
  thread: InotifyThread,
  #[cfg(target_os = "linux")]
  wd_to_path: Arc<RwLock<WdMap>>,
  #[cfg(target_os = "linux")]
  wd_ref_counts: FastHashMap<i32, usize>,
  watches: FastHashMap<PathBuf, OsWatchRef>,
  trie: OsWatchTrie,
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
    for (_, wd) in std::mem::take(&mut self.os_dirs) {
      let _ = inotify::remove_watch(&*self.thread.fd, wd);
    }
    for (_, wd) in self.pending_unwatch.drain(..) {
      let _ = inotify::remove_watch(&*self.thread.fd, wd);
    }
    write(&self.wd_to_path).clear();
    self.wd_ref_counts.clear();
  }
}

impl OsWatchTable {
  pub(super) fn start(tx: mpsc::SyncSender<HubMsg>, overflow_flag: Arc<AtomicBool>, overflow_state: Arc<Mutex<OverflowState>>, shutdown: Arc<AtomicBool>) -> notify::Result<Self> {
    #[cfg(target_os = "linux")]
    {
      let wd_to_path = Arc::new(RwLock::new(FastHashMap::default()));
      let r_map = Arc::clone(&wd_to_path);
      let thread = InotifyThread::start("cordis-fs-inotify", shutdown, move |fd, wake_fd, sh| {
        run_linux_inotify_reader(&fd, &wake_fd, &r_map, &tx, &overflow_flag, &overflow_state, &sh);
      })
      .map_err(|e| match e {
        InotifyInitError::Errno(err) => errno_to_notify(err, None),
        InotifyInitError::Spawn(io_err) => notify::Error::io(io_err),
      })?;
      Ok(Self {
        thread,
        wd_to_path,
        wd_ref_counts: FastHashMap::default(),
        watches: FastHashMap::default(),
        trie: OsWatchTrie::new(),
        os_dirs: BTreeMap::new(),
        pending_watch: PendingWatchQueue::new(),
        batch_watch_budget: WATCH_SLICE_DIRS,
        pending_unwatch: VecDeque::new(),
        nospc_paths: Vec::new(),
      })
    }
    #[cfg(not(target_os = "linux"))]
    {
      let nw = RecommendedWatcher::new(move |res| send_hub_ev(&tx, &overflow_flag, &overflow_state, &shutdown, EventSource::Native, res), Config::default().with_follow_symlinks(false))?;
      Ok(Self { nw, watches: FastHashMap::default(), trie: OsWatchTrie::new() })
    }
  }

  fn remove_entry(&mut self, root: &Path) {
    if self.watches.remove(root).is_some() {
      self.trie.remove(root);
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

  #[cfg(target_os = "linux")]
  fn add_watch_linux(&self, path: &Path, replacing: Option<i32>) -> Result<i32, Errno> {
    let wd = inotify::add_watch(&*self.thread.fd, path, LINUX_WATCH_FLAGS)?;
    let cap = MAX_OS_WATCHES.load(Ordering::Acquire);
    if cap < usize::MAX {
      let already_active = self.wd_ref_counts.contains_key(&wd);
      let frees_old = replacing.is_some_and(|old| old != wd && self.wd_ref_counts.get(&old) == Some(&1));
      let effective_len = if frees_old { self.wd_ref_counts.len().saturating_sub(1) } else { self.wd_ref_counts.len() };
      if !already_active && effective_len >= cap {
        let _ = inotify::remove_watch(&*self.thread.fd, wd);
        return Err(Errno::NOSPC);
      }
    }
    Ok(wd)
  }

  #[cfg(target_os = "linux")]
  fn register_watch_linux_unlocked(&mut self, path: &Path) -> Result<i32, Errno> {
    let wd = self.add_watch_linux(path, None)?;
    let prev = self.os_dirs.insert(path.to_path_buf(), wd);
    debug_assert!(prev.is_none());
    *self.wd_ref_counts.entry(wd).or_insert(0) += 1;
    Ok(wd)
  }

  #[cfg(target_os = "linux")]
  fn commit_wd_entries(&self, entries: Vec<(i32, Arc<Path>)>) {
    if entries.is_empty() {
      return;
    }
    let mut map = write(&self.wd_to_path);
    for (wd, path) in entries {
      wd_map_insert(&mut map, wd, path);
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
      let cap = budget.min(self.pending_watch.len());
      let mut to_scan = Vec::with_capacity(cap);
      let mut new_entries = Vec::with_capacity(cap);
      while to_scan.len() < budget {
        let Some(dir) = self.pending_watch.pop_front() else { break };
        if !self.is_covered_recursive(&dir) {
          continue;
        }
        if !self.os_dirs.contains_key(&dir) {
          match self.register_watch_linux_unlocked(&dir) {
            Ok(wd) => new_entries.push((wd, Arc::from(dir.as_path()))),
            Err(Errno::NOSPC) => {
              let drop_prefix = self.trie.recursive_root_for(&dir).unwrap_or_else(|| dir.clone());
              self.pending_watch.remove_subtree(&drop_prefix);
              self.nospc_paths.push(dir);
              break;
            }
            Err(_) => continue,
          }
        }
        to_scan.push(dir);
      }
      self.commit_wd_entries(new_entries);
      let stepped = to_scan.len();
      for dir in to_scan {
        let _ = for_each_subdir_nofollow::<std::convert::Infallible>(&dir, |child| {
          if !self.watches.get(&child).is_some_and(|rc| rc.recursive > 0) || !self.os_dirs.contains_key(&child) {
            self.pending_watch.push(child);
          }
          Ok(())
        });
      }
      stepped
    }
    #[cfg(not(target_os = "linux"))]
    {
      let _ = budget;
      0
    }
  }

  #[cfg(target_os = "linux")]
  fn queue_watch_linux(&mut self, root: PathBuf) {
    self.pending_watch.push(root);
    while self.batch_watch_budget > 0 && !self.pending_watch.is_empty() {
      let used = self.step_watch(self.batch_watch_budget);
      if used == 0 {
        break;
      }
      self.batch_watch_budget = self.batch_watch_budget.saturating_sub(used);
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
    {
      if self.pending_unwatch.is_empty() || budget == 0 {
        return;
      }
      let mut to_remove_wds = Vec::with_capacity(budget.min(self.pending_unwatch.len()));
      {
        let mut map = write(&self.wd_to_path);
        for _ in 0..budget {
          let Some((p, wd)) = self.pending_unwatch.pop_front() else { break };
          if self.os_dirs.get(&p) != Some(&wd) && wd_map_remove_tracked(&mut map, &mut self.wd_ref_counts, wd, &p) {
            to_remove_wds.push(wd);
          }
        }
      }
      for wd in to_remove_wds {
        let _ = inotify::remove_watch(&*self.thread.fd, wd);
      }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = budget;
  }

  #[cfg(target_os = "linux")]
  fn is_covered_recursive(&self, path: &Path) -> bool {
    self.watches.get(path).is_some_and(|rc| rc.recursive > 0) || self.trie.has_recursive_ancestor(path)
  }

  #[cfg(target_os = "linux")]
  fn watch_single_linux(&mut self, path: &Path) -> notify::Result<()> {
    if self.os_dirs.contains_key(path) {
      return Ok(());
    }
    let wd = self.register_watch_linux_unlocked(path).map_err(|e| errno_to_notify(e, Some(path)))?;
    let mut map = write(&self.wd_to_path);
    wd_map_insert(&mut map, wd, Arc::from(path));
    Ok(())
  }

  #[cfg(target_os = "linux")]
  fn rollback_registered_linux(&mut self, registered: Vec<(PathBuf, i32)>) {
    if registered.is_empty() {
      return;
    }
    let mut to_remove_wds = Vec::with_capacity(registered.len());
    {
      let mut map = write(&self.wd_to_path);
      for (p, wd) in registered.into_iter().rev() {
        self.os_dirs.remove(&p);
        if wd_map_remove_tracked(&mut map, &mut self.wd_ref_counts, wd, &p) {
          to_remove_wds.push(wd);
        }
      }
    }
    for wd in to_remove_wds {
      let _ = inotify::remove_watch(&*self.thread.fd, wd);
    }
  }

  #[cfg(target_os = "linux")]
  fn watch_tree_linux(&mut self, root: &Path) -> notify::Result<()> {
    let _ = open_dir_nofollow(root).map_err(|e| {
      if e.kind() == std::io::ErrorKind::NotFound { notify::Error::new(notify::ErrorKind::PathNotFound).add_path(root.to_path_buf()) } else { notify::Error::io(e).add_path(root.to_path_buf()) }
    })?;
    let mut registered: Vec<(PathBuf, i32)> = Vec::new();
    if !self.os_dirs.contains_key(root) {
      let wd = self.register_watch_linux_unlocked(root).map_err(|e| errno_to_notify(e, Some(root)))?;
      {
        let mut map = write(&self.wd_to_path);
        wd_map_insert(&mut map, wd, Arc::from(root));
      }
      registered.push((root.to_path_buf(), wd));
    }
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut drained_pending: Vec<PathBuf> = Vec::new();
    let mut pending_batch: Vec<PathBuf> = Vec::new();
    while let Some(dir) = stack.pop() {
      let mut discovered = Vec::new();
      let _ = for_each_subdir_nofollow::<std::convert::Infallible>(&dir, |child| {
        discovered.push(child);
        Ok(())
      });
      for child in discovered {
        let was_watched = self.os_dirs.contains_key(&child);
        if !was_watched {
          pending_batch.push(child.clone());
        }
        if !was_watched || !self.watches.get(&child).is_some_and(|rc| rc.recursive > 0) {
          stack.push(child);
        } else if !self.pending_watch.is_empty() {
          let start = drained_pending.len();
          self.pending_watch.drain_subtree(&child, &mut drained_pending);
          for p in &drained_pending[start..] {
            if !self.os_dirs.contains_key(p) {
              pending_batch.push(p.clone());
            }
            stack.push(p.clone());
          }
        }
      }
      let mut chunk_err = None;
      for chunk in pending_batch.chunks(WATCH_SLICE_DIRS) {
        let mut new_entries = Vec::with_capacity(chunk.len());
        for p in chunk {
          if self.os_dirs.contains_key(p) {
            continue;
          }
          match self.register_watch_linux_unlocked(p) {
            Ok(wd) => {
              new_entries.push((wd, Arc::from(p.as_path())));
              registered.push((p.clone(), wd));
            }
            Err(Errno::NOSPC) => {
              chunk_err = Some(errno_to_notify(Errno::NOSPC, Some(p)));
              break;
            }
            Err(_) => {}
          }
        }
        self.commit_wd_entries(new_entries);
        if chunk_err.is_some() {
          break;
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

  #[cfg(target_os = "linux")]
  fn queue_prune_linux(&mut self, root: &Path) {
    let watches = &self.watches;
    self.pending_watch.remove_subtree_except(root, |p| watches.get(p).is_some_and(|rc| rc.recursive > 0));
    let mut to_remove: Vec<(PathBuf, i32)> = Vec::new();
    let mut skip_prefix: Option<PathBuf> = None;
    for (p, &wd) in self.os_dirs.range::<Path, _>((Bound::Excluded(root), Bound::Unbounded)).take_while(|(p, _)| p.starts_with(root)) {
      if skip_prefix.as_deref().is_some_and(|sp| p.starts_with(sp)) {
        continue;
      }
      skip_prefix = None;
      match self.watches.get(p) {
        Some(rc) if rc.recursive > 0 => skip_prefix = Some(p.clone()),
        Some(_) => {}
        None => to_remove.push((p.clone(), wd)),
      }
    }
    for (p, wd) in to_remove {
      self.os_dirs.remove(&p);
      self.pending_unwatch.push_back((p, wd));
    }
    self.step_unwatch(PRUNE_SLICE_DIRS);
  }

  #[cfg(target_os = "linux")]
  fn forget_linux_subtree(&mut self, prefix: &Path) {
    self.pending_watch.remove_subtree(prefix);
    if self.os_dirs.is_empty() {
      return;
    }
    let keys: Vec<(PathBuf, i32)> = self.os_dirs.range::<Path, _>((Bound::Included(prefix), Bound::Unbounded)).take_while(|(p, _)| p.starts_with(prefix)).map(|(p, &wd)| (p.clone(), wd)).collect();
    if keys.is_empty() {
      return;
    }
    let mut to_remove_wds = Vec::with_capacity(keys.len());
    {
      let mut map = write(&self.wd_to_path);
      for (p, wd) in keys {
        self.os_dirs.remove(&p);
        if wd_map_remove_tracked(&mut map, &mut self.wd_ref_counts, wd, &p) {
          to_remove_wds.push(wd);
        }
      }
    }
    for wd in to_remove_wds {
      let _ = inotify::remove_watch(&*self.thread.fd, wd);
    }
  }

  pub(super) fn sync_linux_event(&mut self, ev: &Event) {
    #[cfg(target_os = "linux")]
    match ev.kind {
      EventKind::Create(CreateKind::Folder) => {
        for p in &ev.paths {
          if self.is_covered_recursive(p) {
            self.queue_watch_linux(p.clone());
          }
        }
      }
      EventKind::Create(CreateKind::Any) | EventKind::Modify(MK::Name(RM::To | RM::Any)) => {
        for p in &ev.paths {
          if self.is_covered_recursive(p) && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) {
            self.queue_watch_linux(p.clone());
          }
        }
      }
      EventKind::Modify(MK::Name(RM::Both)) => {
        if let Some(src) = ev.paths.first() {
          self.forget_linux_subtree(src);
        }
        if let Some(dst) = ev.paths.get(1)
          && self.is_covered_recursive(dst)
          && std::fs::symlink_metadata(dst).is_ok_and(|m| m.is_dir())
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
    #[cfg(not(target_os = "linux"))]
    let _ = ev;
  }

  #[cfg(target_os = "linux")]
  fn ensure_linux_tree_watch(&mut self, root: &Path, covered: bool) -> notify::Result<()> {
    if !covered || !self.os_dirs.contains_key(root) || self.pending_watch.overlaps(root) {
      self.watch_tree_linux(root)?;
      self.pending_watch.remove_subtree(root);
    }
    Ok(())
  }

  #[cfg(target_os = "linux")]
  fn is_not_found_notify_err(err: &notify::Error) -> bool {
    matches!(err.kind, notify::ErrorKind::PathNotFound) || matches!(&err.kind, notify::ErrorKind::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound)
  }

  #[cfg(target_os = "linux")]
  fn restore_linux_watch_if_stale(&mut self, root: &Path, want_rec: bool) -> notify::Result<()> {
    let mut probe_wd = None;
    if let Some(&old_wd) = self.os_dirs.get(root) {
      let wd = self.add_watch_linux(root, Some(old_wd)).map_err(|e| errno_to_notify(e, Some(root)))?;
      if wd == old_wd {
        return Ok(());
      }
      self.forget_linux_subtree(root);
      probe_wd = Some(wd);
    }
    let res = if want_rec {
      self.watch_tree_linux(root).inspect(|()| self.pending_watch.remove_subtree(root))
    } else {
      self.watch_single_linux(root).and_then(|()| {
        let mut descendants = Vec::new();
        self.trie.maximal_descendants(root, &mut descendants);
        for (desc, desc_rec) in descendants {
          let desc_res = if desc_rec { self.watch_tree_linux(&desc).inspect(|()| self.pending_watch.remove_subtree(&desc)) } else { self.watch_single_linux(&desc) };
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
      && !self.wd_ref_counts.contains_key(&wd)
    {
      let _ = inotify::remove_watch(&*self.thread.fd, wd);
    }
    res
  }

  pub(super) fn add(&mut self, root: &Path, recursive: bool) -> notify::Result<()> {
    let covered = self.trie.has_recursive_ancestor(root);
    let effective_rec = recursive || covered;
    if let Some((needs_upgrade, _want_rec)) = self.watches.get(root).map(|rc| (recursive && rc.recursive == 0, effective_rec || rc.recursive > 0)) {
      if needs_upgrade {
        #[cfg(target_os = "linux")]
        {
          if self.os_dirs.contains_key(root) {
            self.restore_linux_watch_if_stale(root, true)?;
          }
          self.ensure_linux_tree_watch(root, covered)?;
        }
        #[cfg(not(target_os = "linux"))]
        if !covered {
          self.nw.watch(root, RecursiveMode::Recursive)?;
        }
        self.trie.set_recursive(root, true);
      } else {
        #[cfg(target_os = "linux")]
        self.restore_linux_watch_if_stale(root, _want_rec)?;
      }
      if let Some(rc) = self.watches.get_mut(root) {
        if recursive {
          rc.recursive += 1;
        } else {
          rc.non_recursive += 1;
        }
      }
      return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
      if self.os_dirs.contains_key(root) {
        self.restore_linux_watch_if_stale(root, effective_rec)?;
      }
      if recursive {
        self.ensure_linux_tree_watch(root, covered)?;
      } else {
        self.watch_single_linux(root)?;
      }
    }
    #[cfg(not(target_os = "linux"))]
    if !covered {
      self.nw.watch(root, if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive })?;
    }
    self.watches.insert(root.to_path_buf(), OsWatchRef { non_recursive: usize::from(!recursive), recursive: usize::from(recursive) });
    self.trie.insert(root, recursive);
    Ok(())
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
          if let Some(wd) = self.os_dirs.remove(root) {
            let emptied = {
              let mut map = write(&self.wd_to_path);
              wd_map_remove_tracked(&mut map, &mut self.wd_ref_counts, wd, root)
            };
            if emptied {
              let _ = inotify::remove_watch(&*self.thread.fd, wd);
            }
          }
          if recursive {
            self.queue_prune_linux(root);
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
          let res = self.watch_single_linux(root);
          if res.is_err() {
            self.remove_entry(root);
          }
          self.queue_prune_linux(root);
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

const DEFAULT_POLL_INTERVAL_MS: u64 = 1_000;

fn effective_poll_interval_ms(interval_ms: Option<u64>) -> u64 {
  interval_ms.filter(|&ms| ms > 0).unwrap_or(DEFAULT_POLL_INTERVAL_MS)
}

struct PollSink {
  tx: mpsc::SyncSender<HubMsg>,
  overflow_flag: Arc<AtomicBool>,
  overflow_state: Arc<Mutex<OverflowState>>,
  shutdown: Arc<AtomicBool>,
}

struct PollWatchSlot {
  compare_contents: bool,
  pw: Option<PollWatcher>,
  active_interval_ms: Option<u64>,
  watches: FastHashMap<PathBuf, OsWatchRef>,
  trie: OsWatchTrie,
  intervals: BTreeMap<u64, usize>,
}

impl PollWatchSlot {
  fn new(compare_contents: bool) -> Self {
    Self { compare_contents, pw: None, active_interval_ms: None, watches: FastHashMap::default(), trie: OsWatchTrie::new(), intervals: BTreeMap::new() }
  }

  fn spawn_watcher(&self, sink: &PollSink, interval_ms: u64) -> notify::Result<PollWatcher> {
    let (tx, ov_flag, ov_state, sh) = (sink.tx.clone(), Arc::clone(&sink.overflow_flag), Arc::clone(&sink.overflow_state), Arc::clone(&sink.shutdown));
    let cfg = Config::default().with_follow_symlinks(false).with_poll_interval(Duration::from_millis(interval_ms)).with_compare_contents(self.compare_contents);
    PollWatcher::new(move |res| send_hub_ev(&tx, &ov_flag, &ov_state, &sh, EventSource::Poll, res), cfg)
  }

  fn watch_all_maximal(&self, pw: &mut PollWatcher, skip: Option<&Path>) {
    for (p, rc) in &self.watches {
      if skip.is_some_and(|s| s == p.as_path()) {
        continue;
      }
      if !self.trie.has_recursive_ancestor(p) {
        let mode = if rc.recursive > 0 { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
        let _ = pw.watch(p, mode);
      }
    }
  }

  fn reassert_descendants(trie: &OsWatchTrie, pw: &mut PollWatcher, root: &Path) {
    let mut descendants = Vec::new();
    trie.maximal_descendants(root, &mut descendants);
    for (p, rec) in descendants {
      let mode = if rec { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
      let _ = pw.watch(&p, mode);
    }
  }

  fn record_add(&mut self, root: &Path, recursive: bool, eff_ms: u64) {
    if let Some(rc) = self.watches.get_mut(root) {
      if recursive && rc.recursive == 0 {
        self.trie.set_recursive(root, true);
      }
      if recursive {
        rc.recursive += 1;
      } else {
        rc.non_recursive += 1;
      }
    } else {
      self.watches.insert(root.to_path_buf(), OsWatchRef { non_recursive: usize::from(!recursive), recursive: usize::from(recursive) });
      self.trie.insert(root, recursive);
    }
    *self.intervals.entry(eff_ms).or_insert(0) += 1;
  }

  fn add(&mut self, sink: &PollSink, root: &Path, recursive: bool, poll_interval_ms: Option<u64>) -> notify::Result<()> {
    let eff_ms = effective_poll_interval_ms(poll_interval_ms);
    let new_min_ms = self.intervals.keys().next().copied().map_or(eff_ms, |cur| cur.min(eff_ms));
    let covered = self.trie.has_recursive_ancestor(root);
    if self.pw.is_none() || self.active_interval_ms != Some(new_min_ms) {
      let mut new_pw = self.spawn_watcher(sink, new_min_ms)?;
      if !covered {
        let effective_rec = recursive || self.watches.get(root).is_some_and(|rc| rc.recursive > 0);
        let mode = if effective_rec { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
        new_pw.watch(root, mode)?;
      }
      self.record_add(root, recursive, eff_ms);
      self.watch_all_maximal(&mut new_pw, (!covered).then_some(root));
      self.pw = Some(new_pw);
      self.active_interval_ms = Some(new_min_ms);
      return Ok(());
    }
    let needs_watch = self.watches.get(root).is_none_or(|rc| recursive && rc.recursive == 0);
    if !covered
      && needs_watch
      && let Some(pw) = self.pw.as_mut()
    {
      let mode = if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
      pw.watch(root, mode)?;
      if recursive {
        let mut subsumed = Vec::new();
        self.trie.maximal_descendants(root, &mut subsumed);
        for (desc, _) in subsumed {
          let _ = pw.unwatch(&desc);
        }
      }
    }
    self.record_add(root, recursive, eff_ms);
    Ok(())
  }

  fn remove(&mut self, sink: &PollSink, root: &Path, recursive: bool, poll_interval_ms: Option<u64>) {
    let eff_ms = effective_poll_interval_ms(poll_interval_ms);
    if let Some(cnt) = self.intervals.get_mut(&eff_ms) {
      *cnt = cnt.saturating_sub(1);
      if *cnt == 0 {
        self.intervals.remove(&eff_ms);
      }
    }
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
      Action::None => {}
      Action::Unwatch => {
        if self.watches.remove(root).is_some() {
          self.trie.remove(root);
        }
      }
      Action::Downgrade => {
        self.trie.set_recursive(root, false);
      }
    }
    if self.watches.is_empty() {
      self.pw = None;
      self.active_interval_ms = None;
      return;
    }
    let new_min_ms = self.intervals.keys().next().copied().unwrap_or(DEFAULT_POLL_INTERVAL_MS);
    if self.active_interval_ms != Some(new_min_ms)
      && let Ok(mut new_pw) = self.spawn_watcher(sink, new_min_ms)
    {
      self.watch_all_maximal(&mut new_pw, None);
      self.pw = Some(new_pw);
      self.active_interval_ms = Some(new_min_ms);
      return;
    }
    if covered {
      return;
    }
    if let Some(pw) = self.pw.as_mut() {
      match action {
        Action::None => {}
        Action::Unwatch => {
          let _ = pw.unwatch(root);
          if recursive {
            Self::reassert_descendants(&self.trie, pw, root);
          }
        }
        Action::Downgrade => {
          let _ = pw.unwatch(root);
          let _ = pw.watch(root, RecursiveMode::NonRecursive);
          Self::reassert_descendants(&self.trie, pw, root);
        }
      }
    }
  }
}

pub(super) struct PollWatchTable {
  sink: PollSink,
  mtime: PollWatchSlot,
  content: PollWatchSlot,
}

impl PollWatchTable {
  pub(super) fn new(tx: mpsc::SyncSender<HubMsg>, overflow_flag: Arc<AtomicBool>, overflow_state: Arc<Mutex<OverflowState>>, shutdown: Arc<AtomicBool>) -> Self {
    Self { sink: PollSink { tx, overflow_flag, overflow_state, shutdown }, mtime: PollWatchSlot::new(false), content: PollWatchSlot::new(true) }
  }

  pub(super) fn add(&mut self, root: &Path, recursive: bool, poll_interval_ms: Option<u64>, compare_contents: bool) -> notify::Result<()> {
    let slot = if compare_contents { &mut self.content } else { &mut self.mtime };
    slot.add(&self.sink, root, recursive, poll_interval_ms)
  }

  pub(super) fn remove(&mut self, root: &Path, recursive: bool, poll_interval_ms: Option<u64>, compare_contents: bool) {
    let slot = if compare_contents { &mut self.content } else { &mut self.mtime };
    slot.remove(&self.sink, root, recursive, poll_interval_ms);
  }
}

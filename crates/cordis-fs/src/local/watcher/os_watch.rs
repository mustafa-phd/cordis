//! Reference-counted OS watch table with O(1) exact lookups and O(depth + D) trie descendant reassertion.

#[cfg(target_os = "linux")]
use crate::local::confinement::proc_fd_cstr;
#[cfg(target_os = "linux")]
use crate::local::linux_inotify::{InotifyInitError, InotifyStep, InotifyThread, assemble_event_path, run_inotify_loop};
use crate::local::{
  confinement::{CapDir, open_dir_nofollow, open_file_nofollow, resolve_rel_in_dir},
  safe_open::SafeOpenOptions,
};
#[cfg(target_os = "linux")]
use cordis_core::lock::{read, write};
use cordis_integrity::fs_confinement::{open_dir_step, open_leaf_nofollow_in_dir, walk_dirs_nofollow_ref};
#[cfg(target_os = "linux")]
use notify::event::Flag;
use notify::event::{CreateKind, DataChange, MetadataKind};
#[cfg(target_os = "linux")]
use rustix::{
  fd::OwnedFd,
  fs::inotify::{self, ReadFlags, WatchFlags},
  io::Errno,
};
use std::{
  collections::hash_map::RandomState,
  hash::{BuildHasher, Hash, Hasher},
  io::Read,
  sync::Condvar,
  thread::JoinHandle,
  time::{Instant, SystemTime},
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
const LINUX_WATCH_FLAGS_FOLLOW: WatchFlags = WatchFlags::ATTRIB
  .union(WatchFlags::CREATE)
  .union(WatchFlags::DELETE)
  .union(WatchFlags::DELETE_SELF)
  .union(WatchFlags::MODIFY)
  .union(WatchFlags::MOVE_SELF)
  .union(WatchFlags::MOVED_FROM)
  .union(WatchFlags::MOVED_TO);

#[cfg(target_os = "linux")]
const LINUX_WATCH_FLAGS: WatchFlags = LINUX_WATCH_FLAGS_FOLLOW.union(WatchFlags::DONT_FOLLOW);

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

fn decrement_count<K: Eq + Hash>(map: &mut FastHashMap<K, usize>, key: &K) -> bool {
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

fn resolve_confined_in_cap(root_cap: &CapDir, canon_root: &Path, path: &Path) -> Option<(PathBuf, cap_std::fs::Metadata)> {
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

fn open_confined_dir_in_cap(root_cap: &CapDir, canon_root: &Path, path: &Path) -> Option<(PathBuf, CapDir)> {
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

fn reopen_canon_dir_in_cap(root_cap: &CapDir, canon_root: &Path, canon_dir: &Path) -> Option<CapDir> {
  let rel = canon_dir.strip_prefix(canon_root).ok()?;
  if rel.as_os_str().is_empty() {
    return root_cap.try_clone().ok();
  }
  let comps: Vec<&std::ffi::OsStr> = rel
    .components()
    .filter_map(|c| match c {
      std::path::Component::Normal(s) => Some(s),
      _ => None,
    })
    .collect();
  walk_dirs_nofollow_ref(root_cap, &comps, None).ok()?
}

#[cfg(target_os = "linux")]
fn resolve_confined_dir_path(canon_root: &Path, path: &Path) -> Option<PathBuf> {
  let root_cap = open_dir_nofollow(canon_root).ok()?;
  let (canon, meta) = resolve_confined_in_cap(&root_cap, canon_root, path)?;
  (meta.is_dir() && (canon == path || !path.starts_with(&canon))).then_some(canon)
}

#[cfg(target_os = "linux")]
fn open_confined_dir(canon_root: &Path, path: &Path) -> Option<(PathBuf, CapDir)> {
  let root_cap = open_dir_nofollow(canon_root).ok()?;
  open_confined_dir_in_cap(&root_cap, canon_root, path)
}

#[cfg(target_os = "linux")]
fn send_hub_ignored(tx: &mpsc::SyncSender<HubMsg>, overflow_flag: &AtomicBool, overflow_state: &Mutex<OverflowState>, shutdown: &AtomicBool, mode: NativeMode, wd: i32, epoch: u64) {
  if !shutdown.load(Ordering::Acquire)
    && let Err(TrySendError::Full(_)) = tx.try_send(HubMsg::LinuxIgnored { mode, wd, epoch })
  {
    lock(overflow_state).ignored_wds.push((mode, wd, epoch));
    overflow_flag.store(true, Ordering::Release);
    let _ = tx.try_send(HubMsg::Overflow);
  }
}

#[cfg(target_os = "linux")]
struct WdEntry {
  epoch: u64,
  paths: Vec<Arc<Path>>,
}

#[cfg(target_os = "linux")]
type WdMap = FastHashMap<i32, WdEntry>;

#[cfg(target_os = "linux")]
struct WdRegistry {
  mode: NativeMode,
  map: RwLock<WdMap>,
  pending_ignored: Mutex<FastHashMap<i32, usize>>,
  reg_gate: Mutex<()>,
}

#[cfg(target_os = "linux")]
impl WdRegistry {
  fn new(mode: NativeMode) -> Self {
    Self { mode, map: RwLock::new(FastHashMap::default()), pending_ignored: Mutex::new(FastHashMap::default()), reg_gate: Mutex::new(()) }
  }

  fn note_removing(&self, wd: i32) {
    *lock(&self.pending_ignored).entry(wd).or_insert(0) += 1;
  }

  fn rollback_removing(&self, wd: i32) {
    let _ = decrement_count(&mut lock(&self.pending_ignored), &wd);
  }

  fn consume_ignored(&self, wd: i32) -> Option<u64> {
    if decrement_count(&mut lock(&self.pending_ignored), &wd) {
      return None;
    }
    let mut epoch = read(&self.map).get(&wd).map(|e| e.epoch);
    if epoch.is_none() {
      let _reg = lock(&self.reg_gate);
      epoch = read(&self.map).get(&wd).map(|e| e.epoch);
    }
    epoch
  }
}

#[cfg(target_os = "linux")]
fn wd_map_insert(map: &mut WdMap, next_epoch: &mut u64, wd: i32, path: Arc<Path>) -> usize {
  let entry = map.entry(wd).or_insert_with(|| {
    *next_epoch = next_epoch.wrapping_add(1);
    WdEntry { epoch: *next_epoch, paths: Vec::new() }
  });
  if !entry.paths.iter().any(|p| p.as_ref() == path.as_ref()) {
    entry.paths.push(path);
  }
  entry.paths.len()
}

#[cfg(target_os = "linux")]
fn wd_map_remove(map: &mut WdMap, wd: i32, path: &Path) -> bool {
  let Some(entry) = map.get_mut(&wd) else { return false };
  if let Some(pos) = entry.paths.iter().position(|p| p.as_ref() == path) {
    entry.paths.swap_remove(pos);
  }
  if entry.paths.is_empty() {
    map.remove(&wd);
    true
  } else {
    false
  }
}

#[cfg(target_os = "linux")]
fn wd_map_remove_tracked(map: &mut WdMap, counts: &mut FastHashMap<i32, usize>, wd: i32, path: &Path) -> bool {
  let emptied = wd_map_remove(map, wd, path);
  match map.get(&wd) {
    Some(entry) => {
      counts.insert(wd, entry.paths.len());
    }
    None => {
      counts.remove(&wd);
    }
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
fn for_each_subdir<E>(dir: &Path, mode: NativeMode, confine_root: Option<&Path>, mut f: impl FnMut(PathBuf) -> Result<(), E>) -> Result<(), E> {
  match mode {
    NativeMode::NoFollow => {
      let Ok(dir_cap) = open_dir_nofollow(dir) else { return Ok(()) };
      let Ok(rd) = dir_cap.entries() else { return Ok(()) };
      for entry in rd.flatten() {
        if entry.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()) {
          f(dir.join(entry.file_name()))?;
        }
      }
      Ok(())
    }
    NativeMode::FollowConfined => {
      let Some(canon_root) = confine_root else { return Ok(()) };
      let Ok(root_cap) = open_dir_nofollow(canon_root) else { return Ok(()) };
      let Some((_canon_dir, dir_cap)) = open_confined_dir_in_cap(&root_cap, canon_root, dir) else { return Ok(()) };
      let Ok(rd) = dir_cap.entries() else { return Ok(()) };
      for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        let child = dir.join(entry.file_name());
        if ft.is_dir() && !ft.is_symlink() {
          f(child)?;
        } else if ft.is_symlink()
          && let Some((canon_target, target_meta)) = resolve_confined_in_cap(&root_cap, canon_root, &child)
          && target_meta.is_dir()
          && !child.starts_with(&canon_target)
        {
          f(child)?;
        }
      }
      Ok(())
    }
    NativeMode::FollowUnconfined => {
      let Ok(rd) = std::fs::read_dir(dir) else { return Ok(()) };
      for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        let path = entry.path();
        if (ft.is_dir() && !ft.is_symlink()) || (ft.is_symlink() && std::fs::canonicalize(&path).is_ok_and(|canon| canon.is_dir() && !path.starts_with(&canon))) {
          f(path)?;
        }
      }
      Ok(())
    }
  }
}

#[cfg(target_os = "linux")]
fn run_linux_inotify_reader(
  fd: &OwnedFd, wake_fd: &OwnedFd, wd_reg: &WdRegistry, tx: &mpsc::SyncSender<HubMsg>, overflow_flag: &AtomicBool, overflow_state: &Mutex<OverflowState>, shutdown: &AtomicBool,
) {
  let mode = wd_reg.mode;
  let source = EventSource::Native(mode);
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
              send_hub_ev(tx, overflow_flag, overflow_state, shutdown, source, Ok(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(from_path.clone())));
            }
          }
        }
        return ControlFlow::Continue(());
      }
      InotifyStep::Err(e) => {
        send_hub_ev(tx, overflow_flag, overflow_state, shutdown, source, Err(errno_to_notify(e, None)));
        return ControlFlow::Break(());
      }
    };
    let flags = ev.events();
    if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
      send_hub_ev(tx, overflow_flag, overflow_state, shutdown, source, Ok(Event::new(EventKind::Other).set_flag(Flag::Rescan)));
      return ControlFlow::Continue(());
    }
    if flags.contains(ReadFlags::IGNORED) {
      if let Some(epoch) = wd_reg.consume_ignored(ev.wd()) {
        send_hub_ignored(tx, overflow_flag, overflow_state, shutdown, mode, ev.wd(), epoch);
      }
      return ControlFlow::Continue(());
    }
    let mut rem = flags & LINUX_EMIT_FLAGS;
    if rem.is_empty() {
      return ControlFlow::Continue(());
    }
    let resolve_paths = |map: &WdMap| -> Option<Vec<PathBuf>> { map.get(&ev.wd()).map(|entry| entry.paths.iter().map(|base| assemble_event_path(base.as_ref(), ev.file_name())).collect()) };
    let mut paths = {
      let map = read(&wd_reg.map);
      resolve_paths(&map)
    };
    if paths.is_none() {
      let _reg = lock(&wd_reg.reg_gate);
      let map = read(&wd_reg.map);
      paths = resolve_paths(&map);
    }
    let Some(mut paths) = paths else {
      return ControlFlow::Continue(());
    };
    let is_dir = flags.contains(ReadFlags::ISDIR);
    let emit = |event: Event| send_hub_ev(tx, overflow_flag, overflow_state, shutdown, source, Ok(event));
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum RemoveAction {
  None,
  Unwatch,
  Downgrade,
}

struct OsWatchRef {
  non_recursive: usize,
  recursive: usize,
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

fn reassert_descendants<W: NotifyWatcher>(refs: &WatchRefSet, watcher: &mut W, root: &Path) {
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

struct WatchRefSet {
  watches: FastHashMap<PathBuf, OsWatchRef>,
  trie: crate::local::path_trie::PathTrie<WatchTrieNode>,
}

impl WatchRefSet {
  fn new() -> Self {
    Self { watches: FastHashMap::default(), trie: crate::local::path_trie::PathTrie::new() }
  }

  fn is_empty(&self) -> bool {
    self.watches.is_empty()
  }

  fn get(&self, path: &Path) -> Option<&OsWatchRef> {
    self.watches.get(path)
  }

  fn is_recursive(&self, path: &Path) -> bool {
    self.watches.get(path).is_some_and(|rc| rc.recursive > 0)
  }

  fn has_recursive_ancestor(&self, path: &Path) -> bool {
    self.trie.any_strict_ancestor(path, |n| n.recursive)
  }

  #[cfg(target_os = "linux")]
  fn is_covered_recursive(&self, path: &Path) -> bool {
    self.is_recursive(path) || self.has_recursive_ancestor(path)
  }

  #[cfg(target_os = "linux")]
  fn recursive_root_for(&self, path: &Path) -> Option<PathBuf> {
    self.trie.find_deepest_ancestor(path, |n| n.recursive.then(|| n.path.clone()))
  }

  fn wider_path<'a>(cur: Option<&'a Path>, cand: Option<&'a Path>) -> Option<&'a Path> {
    match (cur, cand) {
      (Some(a), Some(b)) => Some(if b.components().count() < a.components().count() { b } else { a }),
      (Some(a), None) => Some(a),
      (None, Some(b)) => Some(b),
      (None, None) => None,
    }
  }

  fn widest_confine_root_for(&self, path: &Path) -> Option<PathBuf> {
    let mut best: Option<&Path> = None;
    self.trie.visit_ancestors(path, |n, is_exact| {
      best = Self::wider_path(best, n.rec_confs.widest());
      if is_exact {
        best = Self::wider_path(best, n.direct_confs.widest());
      }
    });
    best.map(Path::to_path_buf)
  }

  #[cfg(target_os = "linux")]
  fn widest_recursive_confine_root_for(&self, path: &Path) -> Option<PathBuf> {
    let mut best: Option<&Path> = None;
    self.trie.visit_ancestors(path, |n, _| {
      best = Self::wider_path(best, n.rec_confs.widest());
    });
    best.map(Path::to_path_buf)
  }

  fn maximal_descendants(&self, root: &Path, out: &mut Vec<(PathBuf, bool)>) {
    self.trie.visit_maximal_descendants(root, |n| {
      out.push((n.path.clone(), n.recursive));
      n.recursive
    });
  }

  fn record_add(&mut self, root: &Path, recursive: bool, confine_root: Option<&Path>) {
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

  fn remove_entry(&mut self, root: &Path) {
    if self.watches.remove(root).is_some() {
      self.trie.remove(root);
    }
  }

  fn decrement(&mut self, root: &Path, recursive: bool, confine_root: Option<&Path>) -> (RemoveAction, bool) {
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
            if recursive {
              node.rec_confs.remove(conf);
            } else {
              node.direct_confs.remove(conf);
            }
          }
        }
      }
    }
    (action, covered)
  }

  fn iter(&self) -> impl Iterator<Item = (&PathBuf, &OsWatchRef)> {
    self.watches.iter()
  }
}

#[derive(Default)]
struct IntervalSet(BTreeMap<u64, usize>);

impl IntervalSet {
  fn add(&mut self, ms: u64) {
    *self.0.entry(ms).or_insert(0) += 1;
  }

  fn remove(&mut self, ms: u64) {
    if let Some(cnt) = self.0.get_mut(&ms) {
      *cnt = cnt.saturating_sub(1);
      if *cnt == 0 {
        self.0.remove(&ms);
      }
    }
  }

  fn min_with(&self, ms: u64) -> u64 {
    self.0.keys().next().copied().map_or(ms, |cur| cur.min(ms))
  }

  fn min_or(&self, fallback: u64) -> u64 {
    self.0.keys().next().copied().unwrap_or(fallback)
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
      let _ = inotify::remove_watch(&*self.thread.fd, wd);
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

  #[cfg(target_os = "linux")]
  fn remove_watch_linux(&self, wd: i32) {
    self.wd_reg.note_removing(wd);
    if inotify::remove_watch(&*self.thread.fd, wd).is_err() {
      self.wd_reg.rollback_removing(wd);
    }
  }

  #[cfg(target_os = "linux")]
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

  #[cfg(target_os = "linux")]
  fn detach_wd_linux(&mut self, path: &Path, wd: i32) {
    let emptied = wd_map_remove_tracked(&mut write(&self.wd_reg.map), &mut self.wd_ref_counts, wd, path);
    if emptied {
      self.remove_watch_linux(wd);
    }
  }

  #[cfg(target_os = "linux")]
  pub(super) fn handle_linux_ignored(&mut self, wd: i32, epoch: u64) {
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

  #[cfg(target_os = "linux")]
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

  #[cfg(target_os = "linux")]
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
      let n = budget.min(self.pending_unwatch.len());
      if n == 0 {
        return;
      }
      let batch: Vec<_> = self.pending_unwatch.drain(..n).collect();
      self.detach_wds_linux(batch, false);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = budget;
  }

  #[cfg(target_os = "linux")]
  fn watch_single_linux(&mut self, path: &Path, confine_root: Option<&Path>) -> notify::Result<()> {
    if self.os_dirs.contains_key(path) {
      return Ok(());
    }
    self.register_watch_linux(path, confine_root).map_err(|e| errno_to_notify(e, (self.mode != NativeMode::FollowConfined).then_some(path)))?;
    Ok(())
  }

  #[cfg(target_os = "linux")]
  fn rollback_registered_linux(&mut self, registered: Vec<(PathBuf, i32)>) {
    if !registered.is_empty() {
      self.detach_wds_linux(registered.into_iter().rev(), true);
    }
  }

  #[cfg(target_os = "linux")]
  fn effective_confine_for(&self, path: &Path, extra_confine: Option<(&Path, bool)>, is_root: bool) -> Option<PathBuf> {
    if self.mode != NativeMode::FollowConfined {
      return None;
    }
    let existing = self.refs.widest_confine_root_for(path);
    let extra = extra_confine.and_then(|(conf, is_rec)| (is_root || is_rec).then_some(conf));
    WatchRefSet::wider_path(existing.as_deref(), extra).map(Path::to_path_buf)
  }

  #[cfg(target_os = "linux")]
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

  #[cfg(target_os = "linux")]
  fn queue_prune_linux(&mut self, root: &Path) {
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
    self.step_unwatch(PRUNE_SLICE_DIRS);
  }

  #[cfg(target_os = "linux")]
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

  #[cfg(target_os = "linux")]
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

  pub(super) fn sync_linux_event(&mut self, ev: &Event) {
    #[cfg(target_os = "linux")]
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
    #[cfg(not(target_os = "linux"))]
    let _ = ev;
  }

  #[cfg(target_os = "linux")]
  fn ensure_linux_tree_watch(&mut self, root: &Path, covered: bool, extra_confine: Option<(&Path, bool)>) -> notify::Result<()> {
    let widened = self.mode == NativeMode::FollowConfined && self.effective_confine_for(root, extra_confine, true) != self.refs.widest_confine_root_for(root);
    if !covered || widened || !self.os_dirs.contains_key(root) || self.pending_watch.overlaps(root) {
      self.watch_tree_linux(root, extra_confine)?;
      self.pending_watch.remove_subtree(root);
    }
    Ok(())
  }

  #[cfg(target_os = "linux")]
  fn is_not_found_notify_err(err: &notify::Error) -> bool {
    matches!(err.kind, notify::ErrorKind::PathNotFound) || matches!(&err.kind, notify::ErrorKind::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound)
  }

  #[cfg(target_os = "linux")]
  fn restore_linux_watch_if_stale(&mut self, root: &Path, want_rec: bool, extra_confine: Option<(&Path, bool)>) -> notify::Result<()> {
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

  #[cfg(target_os = "linux")]
  fn reconcile_confined_watches_linux(&mut self, root: &Path) {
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

const DEFAULT_POLL_INTERVAL_MS: u64 = 1_000;

fn effective_poll_interval_ms(interval_ms: Option<u64>) -> u64 {
  interval_ms.filter(|&ms| ms > 0).unwrap_or(DEFAULT_POLL_INTERVAL_MS)
}

fn check_poll_root(root: &Path) -> notify::Result<()> {
  std::fs::metadata(root).map(|_| ()).map_err(|e| {
    let err = if e.kind() == std::io::ErrorKind::NotFound { notify::Error::new(notify::ErrorKind::PathNotFound) } else { notify::Error::io(e) };
    err.add_path(root.to_path_buf())
  })
}

struct PollSink {
  tx: mpsc::SyncSender<HubMsg>,
  overflow_flag: Arc<AtomicBool>,
  overflow_state: Arc<Mutex<OverflowState>>,
  shutdown: Arc<AtomicBool>,
}

struct PollWatchSlot {
  compare_contents: bool,
  follow_symlinks: bool,
  pw: Option<PollWatcher>,
  active_interval_ms: Option<u64>,
  refs: WatchRefSet,
  intervals: IntervalSet,
}

impl PollWatchSlot {
  fn new(compare_contents: bool, follow_symlinks: bool) -> Self {
    Self { compare_contents, follow_symlinks, pw: None, active_interval_ms: None, refs: WatchRefSet::new(), intervals: IntervalSet::default() }
  }

  fn spawn_watcher(&self, sink: &PollSink, interval_ms: u64) -> notify::Result<PollWatcher> {
    let (tx, ov_flag, ov_state, sh) = (sink.tx.clone(), Arc::clone(&sink.overflow_flag), Arc::clone(&sink.overflow_state), Arc::clone(&sink.shutdown));
    let source = EventSource::Poll { compare_contents: self.compare_contents, follow_symlinks: self.follow_symlinks, confined: false };
    let cfg = Config::default().with_follow_symlinks(self.follow_symlinks).with_poll_interval(Duration::from_millis(interval_ms)).with_compare_contents(self.compare_contents);
    PollWatcher::new(move |res| send_hub_ev(&tx, &ov_flag, &ov_state, &sh, source, res), cfg)
  }

  fn watch_all_maximal(&self, pw: &mut PollWatcher, skip: Option<&Path>) {
    for (p, rc) in self.refs.iter() {
      if skip.is_some_and(|s| s == p.as_path()) {
        continue;
      }
      if !self.refs.has_recursive_ancestor(p) {
        let mode = if rc.recursive > 0 { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
        let _ = pw.watch(p, mode);
      }
    }
  }

  fn add(&mut self, sink: &PollSink, root: &Path, recursive: bool, poll_interval_ms: Option<u64>) -> notify::Result<()> {
    check_poll_root(root)?;
    let eff_ms = effective_poll_interval_ms(poll_interval_ms);
    let new_min_ms = self.intervals.min_with(eff_ms);
    let covered = self.refs.has_recursive_ancestor(root);
    if self.pw.is_none() || self.active_interval_ms != Some(new_min_ms) {
      let mut new_pw = self.spawn_watcher(sink, new_min_ms)?;
      if !covered {
        let effective_rec = recursive || self.refs.is_recursive(root);
        let mode = if effective_rec { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
        new_pw.watch(root, mode)?;
      }
      self.refs.record_add(root, recursive, None);
      self.intervals.add(eff_ms);
      self.watch_all_maximal(&mut new_pw, (!covered).then_some(root));
      self.pw = Some(new_pw);
      self.active_interval_ms = Some(new_min_ms);
      return Ok(());
    }
    let needs_watch = self.refs.get(root).is_none_or(|rc| recursive && rc.recursive == 0);
    if !covered
      && needs_watch
      && let Some(pw) = self.pw.as_mut()
    {
      let mode = if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
      pw.watch(root, mode)?;
      if recursive {
        let mut subsumed = Vec::new();
        self.refs.maximal_descendants(root, &mut subsumed);
        for (desc, _) in subsumed {
          let _ = pw.unwatch(&desc);
        }
      }
    }
    self.refs.record_add(root, recursive, None);
    self.intervals.add(eff_ms);
    Ok(())
  }

  fn remove(&mut self, sink: &PollSink, root: &Path, recursive: bool, poll_interval_ms: Option<u64>) {
    self.intervals.remove(effective_poll_interval_ms(poll_interval_ms));
    let (action, covered) = self.refs.decrement(root, recursive, None);
    if self.refs.is_empty() {
      self.pw = None;
      self.active_interval_ms = None;
      return;
    }
    let new_min_ms = self.intervals.min_or(DEFAULT_POLL_INTERVAL_MS);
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
        RemoveAction::None => {}
        RemoveAction::Unwatch => {
          let _ = pw.unwatch(root);
          if recursive {
            reassert_descendants(&self.refs, pw, root);
          }
        }
        RemoveAction::Downgrade => {
          let _ = pw.unwatch(root);
          let _ = pw.watch(root, RecursiveMode::NonRecursive);
          reassert_descendants(&self.refs, pw, root);
        }
      }
    }
  }
}

#[derive(Clone, PartialEq, Eq)]
struct ConfinedPathData {
  mtime: Option<SystemTime>,
  len: u64,
  hash: Option<u64>,
}

struct ConfinedPollWatch {
  recursive: bool,
  confine_root: PathBuf,
  entries: FastHashMap<PathBuf, ConfinedPathData>,
}

struct ConfinedPollState {
  stop: bool,
  interval_ms: u64,
  next_tick: Instant,
  watches: FastHashMap<PathBuf, ConfinedPollWatch>,
}

pub const MAX_POLL_HASH_BYTES: u64 = 4 * 1024 * 1024;
const MAX_OPEN_SCAN_DIRS: usize = 64;

fn hash_opened_file(file: std::fs::File, hasher_state: &RandomState) -> Option<u64> {
  let meta = file.metadata().ok()?;
  if !meta.is_file() || meta.len() > MAX_POLL_HASH_BYTES {
    return None;
  }
  let mut limited = file.take(MAX_POLL_HASH_BYTES + 1);
  let mut hasher = hasher_state.build_hasher();
  let mut buf = [0u8; 4096];
  let mut total = 0u64;
  loop {
    match limited.read(&mut buf) {
      Ok(0) => break,
      Ok(n) => {
        total += n as u64;
        if total > MAX_POLL_HASH_BYTES {
          return None;
        }
        hasher.write(&buf[..n]);
      }
      Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
      Err(_) => return None,
    }
  }
  Some(hasher.finish())
}

enum ScanFrame {
  Enter { logical_dir: PathBuf, canon_dir: PathBuf, depth: usize, dir_cap: Option<CapDir> },
  Exit(PathBuf),
}

fn scan_confined_tree(root: &Path, recursive: bool, confine_root: &Path, hasher_state: Option<&RandomState>) -> FastHashMap<PathBuf, ConfinedPathData> {
  let mut out = FastHashMap::default();
  let Ok(root_cap) = open_dir_nofollow(confine_root) else {
    if let Ok(file) = open_file_nofollow(confine_root, SafeOpenOptions::read_only())
      && let Ok(meta) = file.metadata()
      && meta.is_file()
    {
      let mtime = meta.modified().ok();
      let len = meta.len();
      let hash = hasher_state.and_then(|hs| hash_opened_file(file, hs));
      out.insert(confine_root.to_path_buf(), ConfinedPathData { mtime, len, hash });
    }
    return out;
  };
  let Ok(url) = Url::parse("file:///") else { return out };
  let Ok(root_rel) = root.strip_prefix(confine_root) else { return out };
  let (canon_start, start_cap) = if root_rel.as_os_str().is_empty() {
    let Ok(cap) = root_cap.try_clone() else { return out };
    (confine_root.to_path_buf(), cap)
  } else {
    let Ok(resolved) = resolve_rel_in_dir(&root_cap, confine_root, confine_root, root_rel, false, &url, false) else {
      return out;
    };
    if resolved.rel.as_os_str().is_empty() {
      let Ok(cap) = root_cap.try_clone() else { return out };
      (confine_root.to_path_buf(), cap)
    } else {
      let Some(start_meta) = resolved.meta else { return out };
      let base = resolved.parent_dir.as_ref().unwrap_or(&root_cap);
      let Some(leaf) = resolved.rel.file_name() else { return out };
      if !start_meta.is_dir() {
        if start_meta.is_file() {
          let hash = hasher_state.and_then(|hs| open_leaf_nofollow_in_dir(base, leaf, SafeOpenOptions::read_only()).ok().and_then(|f| hash_opened_file(f, hs)));
          out.insert(root.to_path_buf(), ConfinedPathData { mtime: start_meta.modified().ok().map(cap_std::time::SystemTime::into_std), len: start_meta.len(), hash });
        }
        return out;
      }
      let Ok(cap) = open_dir_step(base, leaf, false) else { return out };
      (confine_root.join(&resolved.rel), cap)
    }
  };
  let max_depth = if recursive { usize::MAX } else { 1 };
  let mut active_ancestors = FastHashSet::default();
  let mut scanned_dirs = 0usize;
  let mut open_stack_dirs = 1usize;
  let mut stack = vec![ScanFrame::Enter { logical_dir: root.to_path_buf(), canon_dir: canon_start, depth: 0, dir_cap: Some(start_cap) }];
  let try_preopen = |open_stack_dirs: &mut usize, open: &mut dyn FnMut() -> Option<CapDir>| -> Option<CapDir> {
    if *open_stack_dirs >= MAX_OPEN_SCAN_DIRS {
      return None;
    }
    let cap = open()?;
    *open_stack_dirs += 1;
    Some(cap)
  };
  while let Some(frame) = stack.pop() {
    let (logical_dir, canon_dir, depth, dir_cap) = match frame {
      ScanFrame::Exit(canon_dir) => {
        active_ancestors.remove(&canon_dir);
        continue;
      }
      ScanFrame::Enter { logical_dir, canon_dir, depth, dir_cap } => {
        if dir_cap.is_some() {
          open_stack_dirs = open_stack_dirs.saturating_sub(1);
        }
        if scanned_dirs >= MAX_KNOWN_DIRS {
          break;
        }
        if !active_ancestors.insert(canon_dir.clone()) {
          continue;
        }
        scanned_dirs += 1;
        stack.push(ScanFrame::Exit(canon_dir.clone()));
        (logical_dir, canon_dir, depth, dir_cap)
      }
    };
    out.insert(logical_dir.clone(), ConfinedPathData { mtime: None, len: 0, hash: None });
    if depth >= max_depth {
      continue;
    }
    let Some(dir_cap) = dir_cap.or_else(|| reopen_canon_dir_in_cap(&root_cap, confine_root, &canon_dir)) else {
      continue;
    };
    let Ok(rd) = dir_cap.entries() else { continue };
    for entry in rd.flatten() {
      let Ok(ft) = entry.file_type() else { continue };
      let entry_name = entry.file_name();
      let child_logical = logical_dir.join(&entry_name);
      if ft.is_symlink() {
        let Ok(child_rel) = child_logical.strip_prefix(confine_root) else { continue };
        let Ok(resolved) = resolve_rel_in_dir(&root_cap, confine_root, confine_root, child_rel, false, &url, false) else {
          continue;
        };
        let canon_target = if resolved.rel.as_os_str().is_empty() { confine_root.to_path_buf() } else { confine_root.join(&resolved.rel) };
        let Some(target_meta) = (match resolved.meta {
          Some(m) => Some(m),
          None if resolved.rel.as_os_str().is_empty() => root_cap.dir_metadata().ok(),
          None => None,
        }) else {
          continue;
        };
        if target_meta.is_dir() {
          if !active_ancestors.contains(&canon_target) && !child_logical.starts_with(&canon_target) {
            if depth + 1 < max_depth {
              let child_cap = try_preopen(&mut open_stack_dirs, &mut || {
                if resolved.rel.as_os_str().is_empty() {
                  root_cap.try_clone().ok()
                } else {
                  let base = resolved.parent_dir.as_ref().unwrap_or(&root_cap);
                  resolved.rel.file_name().and_then(|leaf| open_dir_step(base, leaf, false).ok())
                }
              });
              stack.push(ScanFrame::Enter { logical_dir: child_logical, canon_dir: canon_target, depth: depth + 1, dir_cap: child_cap });
            } else {
              out.insert(child_logical, ConfinedPathData { mtime: None, len: 0, hash: None });
            }
          }
        } else if target_meta.is_file() {
          let base = resolved.parent_dir.as_ref().unwrap_or(&root_cap);
          let hash =
            hasher_state.and_then(|hs| resolved.rel.file_name().and_then(|leaf| open_leaf_nofollow_in_dir(base, leaf, SafeOpenOptions::read_only()).ok()).and_then(|f| hash_opened_file(f, hs)));
          out.insert(child_logical, ConfinedPathData { mtime: target_meta.modified().ok().map(cap_std::time::SystemTime::into_std), len: target_meta.len(), hash });
        }
      } else if ft.is_dir() {
        let child_canon = canon_dir.join(&entry_name);
        if !active_ancestors.contains(&child_canon) {
          if depth + 1 < max_depth {
            let child_cap = try_preopen(&mut open_stack_dirs, &mut || open_dir_step(&dir_cap, &entry_name, false).ok());
            stack.push(ScanFrame::Enter { logical_dir: child_logical, canon_dir: child_canon, depth: depth + 1, dir_cap: child_cap });
          } else {
            out.insert(child_logical, ConfinedPathData { mtime: None, len: 0, hash: None });
          }
        }
      } else if ft.is_file() {
        if let Some(hs) = hasher_state {
          if let Ok(file) = open_leaf_nofollow_in_dir(&dir_cap, &entry_name, SafeOpenOptions::read_only())
            && let Ok(meta) = file.metadata()
            && meta.is_file()
          {
            let mtime = meta.modified().ok();
            let len = meta.len();
            let hash = hash_opened_file(file, hs);
            out.insert(child_logical, ConfinedPathData { mtime, len, hash });
          }
        } else if let Ok(meta) = entry.metadata() {
          out.insert(child_logical, ConfinedPathData { mtime: meta.modified().ok().map(cap_std::time::SystemTime::into_std), len: meta.len(), hash: None });
        }
      }
    }
  }
  out
}

fn check_confined_poll_root(root: &Path, confine_root: &Path) -> notify::Result<()> {
  if let Ok(root_cap) = open_dir_nofollow(confine_root) {
    if resolve_confined_in_cap(&root_cap, confine_root, root).is_some() {
      return Ok(());
    }
  } else if std::fs::symlink_metadata(confine_root).is_ok_and(|m| !m.file_type().is_symlink()) {
    return Ok(());
  }
  Err(notify::Error::new(notify::ErrorKind::PathNotFound))
}

struct ConfinedPollSlot {
  compare_contents: bool,
  hasher_state: Option<RandomState>,
  refs: WatchRefSet,
  intervals: IntervalSet,
  shared: Option<Arc<(Mutex<ConfinedPollState>, Condvar)>>,
  thread: Option<JoinHandle<()>>,
}

impl Drop for ConfinedPollSlot {
  fn drop(&mut self) {
    self.stop_worker();
  }
}

impl ConfinedPollSlot {
  fn new(compare_contents: bool) -> Self {
    Self { compare_contents, hasher_state: compare_contents.then(RandomState::default), refs: WatchRefSet::new(), intervals: IntervalSet::default(), shared: None, thread: None }
  }

  fn stop_worker(&mut self) {
    if let Some(shared) = self.shared.take() {
      {
        let mut st = lock(&shared.0);
        st.stop = true;
        st.watches.clear();
      }
      shared.1.notify_all();
    }
    if let Some(handle) = self.thread.take()
      && handle.thread().id() != std::thread::current().id()
    {
      let _ = handle.join();
    }
  }

  fn ensure_worker(&mut self, sink: &PollSink, interval_ms: u64) -> notify::Result<&Arc<(Mutex<ConfinedPollState>, Condvar)>> {
    if let Some(ref shared) = self.shared {
      return Ok(shared);
    }
    let next_tick = Instant::now() + Duration::from_millis(interval_ms);
    let shared = Arc::new((Mutex::new(ConfinedPollState { stop: false, interval_ms, next_tick, watches: FastHashMap::default() }), Condvar::new()));
    let worker_shared = Arc::clone(&shared);
    let (tx, ov_flag, ov_state, shutdown) = (sink.tx.clone(), Arc::clone(&sink.overflow_flag), Arc::clone(&sink.overflow_state), Arc::clone(&sink.shutdown));
    let source = EventSource::Poll { compare_contents: self.compare_contents, follow_symlinks: true, confined: true };
    let hasher_state = self.hasher_state.clone();
    let handle = std::thread::Builder::new()
      .name("notify-rs poll".into())
      .spawn(move || {
        let (mu, cvar) = &*worker_shared;
        loop {
          let targets: Vec<(PathBuf, bool, PathBuf)> = {
            let mut guard = lock(mu);
            loop {
              if guard.stop || shutdown.load(Ordering::Acquire) {
                return;
              }
              let now = Instant::now();
              if now >= guard.next_tick {
                guard.next_tick = now + Duration::from_millis(guard.interval_ms);
                break;
              }
              let dur = guard.next_tick.saturating_duration_since(now);
              guard = cvar.wait_timeout(guard, dur).unwrap_or_else(|e| e.into_inner()).0;
            }
            guard.watches.iter().map(|(r, w)| (r.clone(), w.recursive, w.confine_root.clone())).collect()
          };
          for (root, recursive, confine_root) in targets {
            if shutdown.load(Ordering::Acquire) {
              return;
            }
            let next = scan_confined_tree(&root, recursive, &confine_root, hasher_state.as_ref());
            let events = {
              let mut guard = lock(mu);
              if guard.stop {
                return;
              }
              let Some(entry) = guard.watches.get_mut(&root) else { continue };
              let prev = std::mem::replace(&mut entry.entries, next);
              let mut evs = Vec::new();
              for (path, cur) in &entry.entries {
                match prev.get(path) {
                  None => evs.push(Event::new(EventKind::Create(CreateKind::Any)).add_path(path.clone())),
                  Some(old) => {
                    if cur.mtime != old.mtime || cur.len != old.len {
                      evs.push(Event::new(EventKind::Modify(MK::Metadata(MetadataKind::WriteTime))).add_path(path.clone()));
                    } else if cur.hash != old.hash {
                      evs.push(Event::new(EventKind::Modify(MK::Data(DataChange::Any))).add_path(path.clone()));
                    }
                  }
                }
              }
              for path in prev.keys() {
                if !entry.entries.contains_key(path) {
                  evs.push(Event::new(EventKind::Remove(RK::Any)).add_path(path.clone()));
                }
              }
              evs
            };
            for ev in events {
              send_hub_ev(&tx, &ov_flag, &ov_state, &shutdown, source, Ok(ev));
            }
          }
        }
      })
      .map_err(notify::Error::io)?;
    self.thread = Some(handle);
    Ok(self.shared.insert(shared))
  }

  fn add(&mut self, sink: &PollSink, root: &Path, recursive: bool, poll_interval_ms: Option<u64>, confine_root: &Path) -> notify::Result<()> {
    check_confined_poll_root(root, confine_root)?;
    let eff_ms = effective_poll_interval_ms(poll_interval_ms);
    let new_min_ms = self.intervals.min_with(eff_ms);
    let covered = self.refs.has_recursive_ancestor(root);
    let prev_conf = self.refs.widest_confine_root_for(root);
    let needs_watch = !covered && self.refs.get(root).is_none_or(|rc| recursive && rc.recursive == 0);
    let has_subsumed = needs_watch && recursive;
    let mut subsumed = Vec::new();
    if has_subsumed {
      self.refs.maximal_descendants(root, &mut subsumed);
    }
    let shared = Arc::clone(self.ensure_worker(sink, new_min_ms)?);
    self.refs.record_add(root, recursive, Some(confine_root));
    self.intervals.add(eff_ms);
    let next_conf = self.refs.widest_confine_root_for(root);
    let effective_rec = self.refs.is_recursive(root);
    let snapshot = (needs_watch || next_conf != prev_conf).then(|| {
      let conf = next_conf.clone().unwrap_or_else(|| confine_root.to_path_buf());
      let entries = scan_confined_tree(root, effective_rec, &conf, self.hasher_state.as_ref());
      ConfinedPollWatch { recursive: effective_rec, confine_root: conf, entries }
    });
    let subsumed_to_remove: Vec<PathBuf> =
      if snapshot.is_some() { subsumed.into_iter().filter(|(desc, _)| self.refs.widest_confine_root_for(desc) == next_conf).map(|(desc, _)| desc).collect() } else { Vec::new() };
    let wake = {
      let mut st = lock(&shared.0);
      let was_empty = st.watches.is_empty();
      let prev_interval = st.interval_ms;
      st.interval_ms = new_min_ms;
      if let Some(watch) = snapshot {
        st.watches.insert(root.to_path_buf(), watch);
        for desc in subsumed_to_remove {
          st.watches.remove(&desc);
        }
      }
      let now = Instant::now();
      if was_empty {
        st.next_tick = now + Duration::from_millis(new_min_ms);
        true
      } else if new_min_ms < prev_interval {
        let earlier = now + Duration::from_millis(new_min_ms);
        if earlier < st.next_tick {
          st.next_tick = earlier;
          true
        } else {
          false
        }
      } else {
        false
      }
    };
    if wake {
      shared.1.notify_one();
    }
    Ok(())
  }

  fn remove(&mut self, root: &Path, recursive: bool, poll_interval_ms: Option<u64>, confine_root: Option<&Path>) {
    self.intervals.remove(effective_poll_interval_ms(poll_interval_ms));
    let prev_conf = self.refs.widest_confine_root_for(root);
    let (action, covered) = self.refs.decrement(root, recursive, confine_root);
    if self.refs.is_empty() {
      self.stop_worker();
      return;
    }
    let new_min_ms = self.intervals.min_or(DEFAULT_POLL_INTERVAL_MS);
    let next_conf = self.refs.widest_confine_root_for(root);
    let mut reseed = Vec::new();
    let remove_root = if !covered {
      if matches!(action, RemoveAction::Unwatch | RemoveAction::Downgrade) {
        if action == RemoveAction::Downgrade
          && let Some(conf) = next_conf
        {
          reseed.push((root.to_path_buf(), false, conf));
        }
        if recursive || action == RemoveAction::Downgrade {
          let mut descendants = Vec::new();
          self.refs.maximal_descendants(root, &mut descendants);
          for (desc, desc_rec) in descendants {
            if let Some(conf) = self.refs.widest_confine_root_for(&desc) {
              reseed.push((desc, desc_rec, conf));
            }
          }
        }
        true
      } else {
        if next_conf != prev_conf
          && let Some(conf) = next_conf
        {
          reseed.push((root.to_path_buf(), self.refs.is_recursive(root), conf));
        }
        false
      }
    } else if action == RemoveAction::Unwatch {
      true
    } else if next_conf != prev_conf
      && let Some(conf) = next_conf
    {
      reseed.push((root.to_path_buf(), self.refs.is_recursive(root), conf));
      false
    } else {
      false
    };
    let seeded: Vec<_> = reseed
      .into_iter()
      .map(|(p, rec, conf)| {
        let entries = scan_confined_tree(&p, rec, &conf, self.hasher_state.as_ref());
        (p, ConfinedPollWatch { recursive: rec, confine_root: conf, entries })
      })
      .collect();
    if let Some(ref shared) = self.shared {
      let mut st = lock(&shared.0);
      st.interval_ms = new_min_ms;
      if remove_root {
        st.watches.remove(root);
      }
      for (p, watch) in seeded {
        st.watches.insert(p, watch);
      }
    }
  }
}

const fn poll_slot_idx(compare_contents: bool, follow_symlinks: bool) -> usize {
  ((compare_contents as usize) << 1) | (follow_symlinks as usize)
}

pub(super) struct PollWatchTable {
  sink: PollSink,
  slots: [PollWatchSlot; 4],
  confined_slots: [ConfinedPollSlot; 2],
}

impl PollWatchTable {
  pub(super) fn new(tx: mpsc::SyncSender<HubMsg>, overflow_flag: Arc<AtomicBool>, overflow_state: Arc<Mutex<OverflowState>>, shutdown: Arc<AtomicBool>) -> Self {
    Self {
      sink: PollSink { tx, overflow_flag, overflow_state, shutdown },
      slots: [PollWatchSlot::new(false, false), PollWatchSlot::new(false, true), PollWatchSlot::new(true, false), PollWatchSlot::new(true, true)],
      confined_slots: [ConfinedPollSlot::new(false), ConfinedPollSlot::new(true)],
    }
  }

  pub(super) fn add(&mut self, root: &Path, recursive: bool, poll_interval_ms: Option<u64>, compare_contents: bool, follow_symlinks: bool, confine_root: Option<&Path>) -> notify::Result<()> {
    if follow_symlinks && let Some(conf) = confine_root {
      self.confined_slots[usize::from(compare_contents)].add(&self.sink, root, recursive, poll_interval_ms, conf)
    } else {
      self.slots[poll_slot_idx(compare_contents, follow_symlinks)].add(&self.sink, root, recursive, poll_interval_ms)
    }
  }

  pub(super) fn remove(&mut self, root: &Path, recursive: bool, poll_interval_ms: Option<u64>, compare_contents: bool, follow_symlinks: bool, confine_root: Option<&Path>) {
    if follow_symlinks && let Some(conf) = confine_root {
      self.confined_slots[usize::from(compare_contents)].remove(root, recursive, poll_interval_ms, Some(conf));
    } else {
      self.slots[poll_slot_idx(compare_contents, follow_symlinks)].remove(&self.sink, root, recursive, poll_interval_ms);
    }
  }
}

//! Reference-counted OS watch table with O(1) exact lookups and O(depth + D) trie descendant reassertion.

#[cfg(target_os = "linux")]
use crate::local::confinement::open_dir_nofollow;
#[cfg(target_os = "linux")]
use cordis_core::lock::{read, write};
#[cfg(target_os = "linux")]
use notify::event::{CreateKind, DataChange, Flag, MetadataKind};
#[cfg(target_os = "linux")]
use rustix::{
  event::{EventfdFlags, PollFd, PollFlags, eventfd, poll},
  fd::OwnedFd,
  fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags},
  io::Errno,
};
#[cfg(target_os = "linux")]
use std::{mem::MaybeUninit, os::unix::ffi::OsStrExt, sync::RwLock};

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

#[cfg(target_os = "linux")]
fn send_hub_ev(tx: &mpsc::SyncSender<HubMsg>, overflow_flag: &AtomicBool, overflow_state: &Mutex<OverflowState>, shutdown: &AtomicBool, res: notify::Result<Event>) {
  if !shutdown.load(Ordering::Acquire)
    && let Err(TrySendError::Full(HubMsg::Ev(dropped))) = tx.try_send(HubMsg::Ev(res))
  {
    lock(overflow_state).record(dropped);
    overflow_flag.store(true, Ordering::Release);
    let _ = tx.try_send(HubMsg::Overflow);
  }
}

#[cfg(target_os = "linux")]
type WdMap = FastHashMap<i32, Arc<Path>>;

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
fn run_linux_inotify_reader(
  fd: Arc<OwnedFd>, wake_fd: Arc<OwnedFd>, wd_to_path: Arc<RwLock<WdMap>>, tx: mpsc::SyncSender<HubMsg>, overflow_flag: Arc<AtomicBool>, overflow_state: Arc<Mutex<OverflowState>>,
  shutdown: Arc<AtomicBool>,
) {
  let mut buf = [MaybeUninit::<u8>::uninit(); 16 * 1024];
  let mut pending_renames: VecDeque<(u32, PathBuf)> = VecDeque::new();
  'outer: while !shutdown.load(Ordering::Acquire) {
    let mut reader = inotify::Reader::new(&*fd, &mut buf);
    loop {
      if shutdown.load(Ordering::Acquire) {
        break 'outer;
      }
      let ev = match reader.next() {
        Ok(ev) => ev,
        Err(Errno::INTR) => continue,
        Err(Errno::AGAIN) => break,
        Err(e) => {
          if !shutdown.load(Ordering::Acquire) {
            send_hub_ev(&tx, &overflow_flag, &overflow_state, &shutdown, Err(errno_to_notify(e, None)));
          }
          break 'outer;
        }
      };
      if shutdown.load(Ordering::Acquire) {
        break 'outer;
      }
      let flags = ev.events();
      if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
        send_hub_ev(&tx, &overflow_flag, &overflow_state, &shutdown, Ok(Event::new(EventKind::Other).set_flag(Flag::Rescan)));
        continue;
      }
      if flags.contains(ReadFlags::IGNORED) {
        continue;
      }
      let mut rem = flags & LINUX_EMIT_FLAGS;
      if rem.is_empty() {
        continue;
      }
      let mut path = {
        let Some(base) = read(&wd_to_path).get(&ev.wd()).cloned() else { continue };
        Some(match ev.file_name() {
          Some(name) => {
            let name_bytes = name.to_bytes();
            let mut pb = PathBuf::with_capacity(base.as_os_str().len() + 1 + name_bytes.len());
            pb.push(base.as_ref());
            pb.push(OsStr::from_bytes(name_bytes));
            pb
          }
          None => base.to_path_buf(),
        })
      };
      let is_dir = flags.contains(ReadFlags::ISDIR);
      let emit = |event: Event| send_hub_ev(&tx, &overflow_flag, &overflow_state, &shutdown, Ok(event));
      let mut take_path = |more: bool| if more { path.as_ref().cloned() } else { path.take() };
      if rem.contains(ReadFlags::MOVED_FROM) {
        rem.remove(ReadFlags::MOVED_FROM | ReadFlags::MOVED_TO);
        let cookie = ev.cookie();
        if cookie != 0
          && let Some(p) = take_path(true)
        {
          if let Some(pos) = pending_renames.iter().position(|(c, _)| *c == cookie) {
            pending_renames.remove(pos);
          } else if pending_renames.len() >= MAX_PENDING_RENAMES {
            pending_renames.pop_front();
          }
          pending_renames.push_back((cookie, p));
        }
        if let Some(p) = take_path(!rem.is_empty()) {
          emit(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(p));
        }
      } else if rem.contains(ReadFlags::MOVED_TO) {
        rem.remove(ReadFlags::MOVED_TO);
        let cookie = ev.cookie();
        let paired = (cookie != 0).then(|| pending_renames.iter().position(|(c, _)| *c == cookie).and_then(|pos| pending_renames.remove(pos))).flatten();
        if let Some((_, from_path)) = paired {
          if let Some(p) = take_path(!rem.is_empty()) {
            emit(Event::new(EventKind::Modify(MK::Name(RM::Both))).add_path(from_path).add_path(p));
          }
        } else if let Some(p) = take_path(!rem.is_empty()) {
          emit(Event::new(EventKind::Modify(MK::Name(RM::To))).add_path(p));
        }
      }
      if rem.contains(ReadFlags::MOVE_SELF) {
        rem.remove(ReadFlags::MOVE_SELF);
        if let Some(p) = take_path(!rem.is_empty()) {
          emit(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(p));
        }
      }
      if rem.contains(ReadFlags::CREATE) {
        rem.remove(ReadFlags::CREATE);
        if let Some(p) = take_path(!rem.is_empty()) {
          emit(Event::new(EventKind::Create(if is_dir { CreateKind::Folder } else { CreateKind::File })).add_path(p));
        }
      }
      if rem.contains(ReadFlags::DELETE) {
        rem.remove(ReadFlags::DELETE);
        if let Some(p) = take_path(!rem.is_empty()) {
          emit(Event::new(EventKind::Remove(if is_dir { RK::Folder } else { RK::File })).add_path(p));
        }
      }
      if rem.contains(ReadFlags::DELETE_SELF) {
        rem.remove(ReadFlags::DELETE_SELF);
        if let Some(p) = take_path(!rem.is_empty()) {
          emit(Event::new(EventKind::Remove(RK::Folder)).add_path(p));
        }
      }
      if rem.contains(ReadFlags::MODIFY) {
        rem.remove(ReadFlags::MODIFY);
        if let Some(p) = take_path(!rem.is_empty()) {
          emit(Event::new(EventKind::Modify(MK::Data(DataChange::Any))).add_path(p));
        }
      }
      if rem.contains(ReadFlags::ATTRIB) {
        rem.remove(ReadFlags::ATTRIB);
        if let Some(p) = take_path(false) {
          emit(Event::new(EventKind::Modify(MK::Metadata(MetadataKind::Any))).add_path(p));
        }
      }
    }
    if shutdown.load(Ordering::Acquire) {
      break;
    }
    loop {
      let mut fds = [PollFd::new(&*fd, PollFlags::IN), PollFd::new(&*wake_fd, PollFlags::IN)];
      match poll(&mut fds, None) {
        Ok(_) => {
          if fds[1].revents().contains(PollFlags::IN) || shutdown.load(Ordering::Acquire) {
            break 'outer;
          }
          break;
        }
        Err(Errno::INTR) => {
          if shutdown.load(Ordering::Acquire) {
            break 'outer;
          }
        }
        Err(e) => {
          if !shutdown.load(Ordering::Acquire) {
            send_hub_ev(&tx, &overflow_flag, &overflow_state, &shutdown, Err(errno_to_notify(e, None)));
          }
          break 'outer;
        }
      }
    }
  }
}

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
  fn recursive_root_for(&self, path: &Path) -> Option<PathBuf> {
    let mut cur = 0usize;
    let mut found = None;
    for comp in path.components() {
      if let Some((p, true)) = &self.nodes[cur].watch {
        found = Some(p.clone());
      }
      let Some(&next) = self.nodes[cur].children.get(comp.as_os_str()) else { break };
      cur = next;
    }
    if let Some((p, true)) = &self.nodes[cur].watch {
      found = Some(p.clone());
    }
    found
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
  #[cfg(not(target_os = "linux"))]
  nw: RecommendedWatcher,
  #[cfg(target_os = "linux")]
  fd: Arc<OwnedFd>,
  #[cfg(target_os = "linux")]
  wake_fd: Arc<OwnedFd>,
  #[cfg(target_os = "linux")]
  wd_to_path: Arc<RwLock<WdMap>>,
  #[cfg(target_os = "linux")]
  shutdown: Arc<AtomicBool>,
  watches: FastHashMap<PathBuf, OsWatchRef>,
  trie: PathTrie,
  #[cfg(target_os = "linux")]
  os_dirs: BTreeMap<PathBuf, i32>,
  #[cfg(target_os = "linux")]
  pending_watch: VecDeque<PathBuf>,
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
    self.shutdown.store(true, Ordering::Release);
    self.pending_watch.clear();
    for (_, wd) in std::mem::take(&mut self.os_dirs) {
      let _ = inotify::remove_watch(&*self.fd, wd);
    }
    for (_, wd) in self.pending_unwatch.drain(..) {
      let _ = inotify::remove_watch(&*self.fd, wd);
    }
    write(&self.wd_to_path).clear();
    let _ = rustix::io::write(&*self.wake_fd, &1u64.to_ne_bytes());
  }
}

impl OsWatchTable {
  pub(super) fn start(tx: mpsc::SyncSender<HubMsg>, overflow_flag: Arc<AtomicBool>, overflow_state: Arc<Mutex<OverflowState>>, shutdown: Arc<AtomicBool>) -> notify::Result<Self> {
    #[cfg(target_os = "linux")]
    {
      let fd = Arc::new(inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).map_err(|e| errno_to_notify(e, None))?);
      let wake_fd = Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).map_err(|e| errno_to_notify(e, None))?);
      let wd_to_path = Arc::new(RwLock::new(FastHashMap::default()));
      let (r_fd, r_wake, r_map, r_sh) = (Arc::clone(&fd), Arc::clone(&wake_fd), Arc::clone(&wd_to_path), Arc::clone(&shutdown));
      std::thread::Builder::new().name("cordis-fs-inotify".into()).spawn(move || run_linux_inotify_reader(r_fd, r_wake, r_map, tx, overflow_flag, overflow_state, r_sh)).map_err(notify::Error::io)?;
      Ok(Self {
        fd,
        wake_fd,
        wd_to_path,
        shutdown,
        watches: FastHashMap::default(),
        trie: PathTrie::new(),
        os_dirs: BTreeMap::new(),
        pending_watch: VecDeque::new(),
        batch_watch_budget: WATCH_SLICE_DIRS,
        pending_unwatch: VecDeque::new(),
        nospc_paths: Vec::new(),
      })
    }
    #[cfg(not(target_os = "linux"))]
    {
      let nw = RecommendedWatcher::new(
        move |res| {
          if !shutdown.load(Ordering::Acquire)
            && let Err(TrySendError::Full(HubMsg::Ev(dropped))) = tx.try_send(HubMsg::Ev(res))
          {
            lock(&overflow_state).record(dropped);
            overflow_flag.store(true, Ordering::Release);
            let _ = tx.try_send(HubMsg::Overflow);
          }
        },
        Config::default().with_follow_symlinks(false),
      )?;
      Ok(Self { nw, watches: FastHashMap::default(), trie: PathTrie::new() })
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
  fn add_watch_linux(&self, path: &Path) -> Result<i32, Errno> {
    let wd = inotify::add_watch(&*self.fd, path, LINUX_WATCH_FLAGS)?;
    let cap = MAX_OS_WATCHES.load(Ordering::Acquire);
    if cap < usize::MAX {
      let map = read(&self.wd_to_path);
      if !map.contains_key(&wd) && map.len() >= cap {
        drop(map);
        let _ = inotify::remove_watch(&*self.fd, wd);
        return Err(Errno::NOSPC);
      }
    }
    Ok(wd)
  }

  #[cfg(target_os = "linux")]
  fn register_watch_linux(&mut self, path: PathBuf) -> Result<(i32, Option<Arc<Path>>), Errno> {
    let wd = self.add_watch_linux(&path)?;
    let old_wd = self.os_dirs.insert(path.clone(), wd);
    let mut map = write(&self.wd_to_path);
    if let Some(prev_wd) = old_wd
      && prev_wd != wd
      && map.get(&prev_wd).is_some_and(|cur| cur.as_ref() == path.as_path())
    {
      map.remove(&prev_wd);
      let _ = inotify::remove_watch(&*self.fd, prev_wd);
    }
    let prev_path = map.insert(wd, Arc::from(path.as_path()));
    Ok((wd, prev_path))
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
      let mut to_scan = Vec::with_capacity(budget.min(self.pending_watch.len()));
      while to_scan.len() < budget {
        let Some(dir) = self.pending_watch.pop_front() else { break };
        if !self.is_covered_recursive(&dir) {
          continue;
        }
        if !self.os_dirs.contains_key(&dir) {
          match self.register_watch_linux(dir.clone()) {
            Ok(_) => {}
            Err(Errno::NOSPC) => {
              let drop_prefix = self.trie.recursive_root_for(&dir).unwrap_or_else(|| dir.clone());
              self.pending_watch.retain(|p| !p.starts_with(&drop_prefix));
              self.nospc_paths.push(dir);
              break;
            }
            Err(_) => continue,
          }
        }
        to_scan.push(dir);
      }
      let stepped = to_scan.len();
      for dir in to_scan {
        let Ok(dir_cap) = open_dir_nofollow(&dir) else { continue };
        let Ok(rd) = dir_cap.entries() else { continue };
        for entry in rd.flatten() {
          if !entry.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()) {
            continue;
          }
          let child = dir.join(entry.file_name());
          if !self.watches.get(&child).is_some_and(|rc| rc.recursive > 0) || !self.os_dirs.contains_key(&child) {
            self.pending_watch.push_back(child);
          }
        }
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
    if self.pending_watch.back().is_none_or(|last| last != &root) {
      self.pending_watch.push_back(root);
    }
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
      let mut map = write(&self.wd_to_path);
      for _ in 0..budget {
        let Some((p, wd)) = self.pending_unwatch.pop_front() else { break };
        if !self.os_dirs.contains_key(&p) && map.get(&wd).is_some_and(|cur| cur.as_ref() == p.as_path()) {
          let _ = inotify::remove_watch(&*self.fd, wd);
          map.remove(&wd);
        }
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
    self.register_watch_linux(path.to_path_buf()).map(|_| ()).map_err(|e| errno_to_notify(e, Some(path)))
  }

  #[cfg(target_os = "linux")]
  fn rollback_linux_added(&mut self, added: Vec<(PathBuf, i32, Option<Arc<Path>>)>) {
    let mut map = write(&self.wd_to_path);
    for (p, wd, prev) in added.into_iter().rev() {
      self.os_dirs.remove(&p);
      if let Some(old) = prev {
        map.insert(wd, old);
      } else {
        map.remove(&wd);
        let _ = inotify::remove_watch(&*self.fd, wd);
      }
    }
  }

  #[cfg(target_os = "linux")]
  fn watch_tree_linux(&mut self, root: &Path) -> notify::Result<()> {
    let mut added: Vec<(PathBuf, i32, Option<Arc<Path>>)> = Vec::new();
    let _ = open_dir_nofollow(root).map_err(|e| {
      if e.kind() == std::io::ErrorKind::NotFound { notify::Error::new(notify::ErrorKind::PathNotFound).add_path(root.to_path_buf()) } else { notify::Error::io(e).add_path(root.to_path_buf()) }
    })?;
    if !self.os_dirs.contains_key(root) {
      let pb = root.to_path_buf();
      let (wd, prev) = self.register_watch_linux(pb.clone()).map_err(|e| errno_to_notify(e, Some(root)))?;
      added.push((pb, wd, prev));
    }
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut seeded: Vec<bool> = Vec::new();
    while let Some(dir) = stack.pop() {
      let Ok(dir_cap) = open_dir_nofollow(&dir) else { continue };
      let Ok(rd) = dir_cap.entries() else { continue };
      for entry in rd.flatten() {
        if !entry.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()) {
          continue;
        }
        let child = dir.join(entry.file_name());
        let was_watched = self.os_dirs.contains_key(&child);
        if !was_watched {
          match self.register_watch_linux(child.clone()) {
            Ok((wd, prev)) => added.push((child.clone(), wd, prev)),
            Err(Errno::NOSPC) => {
              self.rollback_linux_added(added);
              return Err(errno_to_notify(Errno::NOSPC, Some(&child)));
            }
            Err(_) => continue,
          }
        }
        if !was_watched || !self.watches.get(&child).is_some_and(|rc| rc.recursive > 0) {
          stack.push(child);
        } else if !self.pending_watch.is_empty() {
          if seeded.is_empty() {
            seeded.resize(self.pending_watch.len(), false);
          }
          for idx in 0..self.pending_watch.len() {
            if seeded[idx] || !self.pending_watch[idx].starts_with(&child) {
              continue;
            }
            seeded[idx] = true;
            let p = self.pending_watch[idx].clone();
            if !self.os_dirs.contains_key(&p) {
              match self.register_watch_linux(p.clone()) {
                Ok((wd, prev)) => added.push((p.clone(), wd, prev)),
                Err(Errno::NOSPC) => {
                  self.rollback_linux_added(added);
                  return Err(errno_to_notify(Errno::NOSPC, Some(&p)));
                }
                Err(_) => continue,
              }
            }
            stack.push(p);
          }
        }
      }
    }
    Ok(())
  }

  #[cfg(target_os = "linux")]
  fn queue_prune_linux(&mut self, root: &Path) {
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
    if self.os_dirs.is_empty() {
      return;
    }
    let keys: Vec<(PathBuf, i32)> = self.os_dirs.range::<Path, _>((Bound::Included(prefix), Bound::Unbounded)).take_while(|(p, _)| p.starts_with(prefix)).map(|(p, &wd)| (p.clone(), wd)).collect();
    if keys.is_empty() {
      return;
    }
    let mut map = write(&self.wd_to_path);
    for (p, wd) in keys {
      self.os_dirs.remove(&p);
      if map.get(&wd).is_some_and(|cur| cur.as_ref() == p.as_path()) {
        let _ = inotify::remove_watch(&*self.fd, wd);
        map.remove(&wd);
      }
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
    if !covered || !self.os_dirs.contains_key(root) || self.pending_watch.iter().any(|p| root.starts_with(p) || p.starts_with(root)) {
      self.watch_tree_linux(root)?;
      self.pending_watch.retain(|p| !p.starts_with(root));
    }
    Ok(())
  }

  #[cfg(target_os = "linux")]
  fn restore_linux_watch_if_stale(&mut self, root: &Path, want_rec: bool) -> notify::Result<()> {
    if let Some(&old_wd) = self.os_dirs.get(root) {
      let wd = self.add_watch_linux(root).map_err(|e| errno_to_notify(e, Some(root)))?;
      if wd == old_wd {
        return Ok(());
      }
      self.forget_linux_subtree(root);
    }
    if want_rec {
      self.watch_tree_linux(root)?;
      self.pending_watch.retain(|p| !p.starts_with(root));
      Ok(())
    } else {
      self.watch_single_linux(root)
    }
  }

  pub(super) fn add(&mut self, root: &Path, recursive: bool) -> notify::Result<()> {
    let covered = self.trie.has_recursive_ancestor(root);
    if let Some((needs_upgrade, _want_rec)) = self.watches.get(root).map(|rc| (recursive && rc.recursive == 0, recursive || rc.recursive > 0)) {
      if needs_upgrade {
        #[cfg(target_os = "linux")]
        self.ensure_linux_tree_watch(root, covered)?;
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
    if recursive {
      self.ensure_linux_tree_watch(root, covered)?;
    } else {
      self.watch_single_linux(root)?;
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
            let mut map = write(&self.wd_to_path);
            if map.get(&wd).is_some_and(|cur| cur.as_ref() == root) {
              let _ = inotify::remove_watch(&*self.fd, wd);
              map.remove(&wd);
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

use super::*;
#[cfg(target_os = "linux")]
use crate::local::linux_inotify::{InotifyStep, InotifyThread, assemble_event_path, run_inotify_loop};
use crate::local::path_trie::PathTrie;
#[cfg(target_os = "linux")]
use rustix::{
  fd::OwnedFd,
  fs::inotify::{self, ReadFlags, WatchFlags},
  io::Errno,
};
#[cfg(target_os = "linux")]
use std::ops::ControlFlow;
use std::sync::LazyLock;

const ROOT_CACHE_MAX: usize = 256;
const RING_NONE: usize = usize::MAX;
pub(super) const WATCH_ACTIVE: u64 = 1 << 0;
pub(super) const WATCH_DIRTY: u64 = 1 << 1;
pub(super) const WATCH_EVICTED: u64 = 1 << 2;
pub(super) const WATCH_DETACHED: u64 = 1 << 3;
const WATCH_GEN_STEP: u64 = 1 << 4;

#[inline]
fn mark_watch_dirty(state: &AtomicU64) {
  let _ = state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| Some(s.wrapping_add(WATCH_GEN_STEP) | WATCH_DIRTY));
}
#[inline]
pub(super) fn mark_watch_detached(state: &AtomicU64) {
  let _ = state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| Some((s.wrapping_add(WATCH_GEN_STEP) & !WATCH_ACTIVE) | WATCH_DIRTY | WATCH_DETACHED));
}
#[inline]
pub(super) fn mark_watch_evicted(state: &AtomicU64) {
  let _ = state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| Some((s.wrapping_add(WATCH_GEN_STEP) & !WATCH_ACTIVE) | WATCH_DIRTY | WATCH_DETACHED | WATCH_EVICTED));
}
#[cfg(not(target_os = "linux"))]
fn is_detaching_event(kind: EventKind) -> bool {
  matches!(kind, EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_) | ModifyKind::Any) | EventKind::Any | EventKind::Other)
}
#[cfg(not(target_os = "linux"))]
fn is_invalidating_event(kind: EventKind) -> bool {
  matches!(kind, EventKind::Create(_)) || is_detaching_event(kind)
}
fn mark_weak_map(map: &mut FastHashMap<u64, Weak<AtomicU64>>, mark: fn(&AtomicU64)) {
  map.retain(|_, w| {
    w.upgrade().is_some_and(|st| {
      mark(&st);
      true
    })
  });
}
pub(super) fn collect_watch_paths(entry_root: &Path, canon_root: &Path, has_distinct_canon: bool) -> Vec<PathBuf> {
  let mut paths = Vec::new();
  let mut push_ancestors = |p: &Path| {
    for anc in p.ancestors() {
      if !anc.as_os_str().is_empty() && !paths.iter().any(|x: &PathBuf| x.as_path() == anc) {
        paths.push(anc.to_path_buf());
      }
    }
  };
  push_ancestors(entry_root);
  if has_distinct_canon {
    push_ancestors(canon_root);
  }
  paths
}

#[derive(Default)]
struct WatchRegistry {
  next_id: u64,
  epoch: u64,
  by_path: FastHashMap<PathBuf, FastHashMap<u64, Weak<AtomicU64>>>,
  os_refs: FastHashMap<PathBuf, usize>,
  live_watches: FastHashSet<PathBuf>,
  live_trie: PathTrie<PathBuf>,
  all: FastHashMap<u64, Weak<AtomicU64>>,
}
impl WatchRegistry {
  fn insert_live_watch(&mut self, p: PathBuf) {
    self.live_trie.insert(&p, p.clone());
    self.live_watches.insert(p);
  }
  fn remove_live_watch(&mut self, p: &Path) -> bool {
    if self.live_watches.remove(p) {
      self.live_trie.remove(p);
      true
    } else {
      false
    }
  }
  fn clear_live_watches(&mut self) {
    self.live_watches.clear();
    self.live_trie.clear();
  }
  #[cfg(not(target_os = "linux"))]
  fn mark_all(&mut self) {
    mark_weak_map(&mut self.all, mark_watch_dirty);
  }
  fn detach_all(&mut self) {
    self.epoch = self.epoch.wrapping_add(1);
    self.clear_live_watches();
    mark_weak_map(&mut self.all, mark_watch_detached);
  }
  fn mark_paths(&mut self, paths: &[PathBuf]) {
    for p in paths {
      let empty = if let Some(entries) = self.by_path.get_mut(p) {
        mark_weak_map(entries, mark_watch_dirty);
        entries.is_empty()
      } else {
        false
      };
      if empty {
        self.by_path.remove(p);
      }
    }
  }
  fn detach_paths(&mut self, paths: &[PathBuf]) {
    let mut changed = false;
    for p in paths {
      changed |= self.remove_live_watch(p);
      let empty = if let Some(entries) = self.by_path.get_mut(p) {
        changed = true;
        mark_weak_map(entries, mark_watch_detached);
        entries.is_empty()
      } else {
        false
      };
      if empty {
        self.by_path.remove(p);
      }
    }
    if changed {
      self.epoch = self.epoch.wrapping_add(1);
    }
  }
  fn missing_paths(&self, paths: &[PathBuf]) -> Vec<PathBuf> {
    paths.iter().filter(|p| !self.live_watches.contains(*p)).cloned().collect()
  }
  fn add_refs(&mut self, paths: &[PathBuf], state: &Arc<AtomicU64>) -> u64 {
    self.next_id = self.next_id.wrapping_add(1);
    let id = self.next_id;
    for p in paths {
      *self.os_refs.entry(p.clone()).or_insert(0) += 1;
      self.by_path.entry(p.clone()).or_default().insert(id, Arc::downgrade(state));
    }
    self.all.insert(id, Arc::downgrade(state));
    id
  }
  fn remove_refs(&mut self, id: u64, paths: &[PathBuf]) -> (Vec<PathBuf>, bool) {
    let mut dropped_paths = Vec::new();
    for p in paths {
      if let Some(entries) = self.by_path.get_mut(p) {
        entries.remove(&id);
        if entries.is_empty() {
          self.by_path.remove(p);
        }
      }
      if let Some(rc) = self.os_refs.get_mut(p) {
        *rc = rc.saturating_sub(1);
        if *rc == 0 {
          self.os_refs.remove(p);
          self.remove_live_watch(p);
          dropped_paths.push(p.clone());
        }
      }
    }
    self.all.remove(&id);
    (dropped_paths, self.os_refs.is_empty())
  }
}

#[cfg(target_os = "linux")]
const LINUX_ROOT_WATCH_FLAGS: WatchFlags =
  WatchFlags::CREATE.union(WatchFlags::DELETE).union(WatchFlags::DELETE_SELF).union(WatchFlags::MOVE_SELF).union(WatchFlags::MOVED_FROM).union(WatchFlags::MOVED_TO).union(WatchFlags::DONT_FOLLOW);

#[cfg(target_os = "linux")]
const LINUX_DETACH_FLAGS: ReadFlags = ReadFlags::DELETE.union(ReadFlags::DELETE_SELF).union(ReadFlags::MOVE_SELF).union(ReadFlags::MOVED_FROM).union(ReadFlags::MOVED_TO).union(ReadFlags::UNMOUNT);

#[cfg(target_os = "linux")]
fn run_linux_root_reader(fd: &OwnedFd, wake_fd: &OwnedFd, wd_to_path: &RwLock<FastHashMap<i32, Vec<PathBuf>>>, registry: &Mutex<WatchRegistry>, shutdown: &AtomicBool, dead: &AtomicBool) {
  let detach_all = || {
    let mut reg = lock(registry);
    if !shutdown.load(Ordering::Acquire) {
      reg.detach_all();
    }
  };
  run_inotify_loop(fd, wake_fd, shutdown, |step| {
    let ev = match step {
      InotifyStep::Event(ev) => ev,
      InotifyStep::Again => return ControlFlow::Continue(()),
      InotifyStep::Err(_) => {
        dead.store(true, Ordering::Release);
        detach_all();
        return ControlFlow::Break(());
      }
    };
    let flags = ev.events();
    if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
      detach_all();
      return ControlFlow::Continue(());
    }
    if flags.contains(ReadFlags::IGNORED) {
      return ControlFlow::Continue(());
    }
    let is_detach = flags.intersects(LINUX_DETACH_FLAGS);
    let is_create = flags.contains(ReadFlags::CREATE);
    if !is_detach && !is_create {
      return ControlFlow::Continue(());
    }
    let paths: Vec<PathBuf> = {
      let map = read(wd_to_path);
      let Some(bases) = map.get(&ev.wd()) else { return ControlFlow::Continue(()) };
      bases.iter().map(|base| assemble_event_path(base, ev.file_name())).collect()
    };
    let mut reg = lock(registry);
    if shutdown.load(Ordering::Acquire) {
      return ControlFlow::Break(());
    }
    if is_detach {
      let mut desc = Vec::new();
      for path in &paths {
        reg.live_trie.visit_subtree(path, false, |cand| desc.push(cand.clone()));
      }
      reg.detach_paths(&paths);
      if !desc.is_empty() {
        reg.detach_paths(&desc);
      }
    } else {
      reg.mark_paths(&paths);
    }
    ControlFlow::Continue(())
  });
}

#[cfg(target_os = "linux")]
struct LinuxRootWatcher {
  thread: InotifyThread,
  wd_to_path: Arc<RwLock<FastHashMap<i32, Vec<PathBuf>>>>,
  path_to_wd: FastHashMap<PathBuf, i32>,
  dead: Arc<AtomicBool>,
}

#[cfg(target_os = "linux")]
impl LinuxRootWatcher {
  fn start(registry: Arc<Mutex<WatchRegistry>>) -> Option<Self> {
    let wd_to_path = Arc::new(RwLock::new(FastHashMap::default()));
    let dead = Arc::new(AtomicBool::new(false));
    let (r_map, r_dead) = (Arc::clone(&wd_to_path), Arc::clone(&dead));
    let thread = InotifyThread::start("cordis-fs-root", Arc::new(AtomicBool::new(false)), move |fd, wake_fd, shutdown| {
      run_linux_root_reader(&fd, &wake_fd, &r_map, &registry, &shutdown, &r_dead);
    })
    .ok()?;
    Some(Self { thread, wd_to_path, path_to_wd: FastHashMap::default(), dead })
  }

  fn is_dead(&self) -> bool {
    self.dead.load(Ordering::Acquire)
  }

  fn watch_path(&mut self, path: &Path) -> Result<(), Errno> {
    self.unwatch_path(path);
    let wd = inotify::add_watch(&*self.thread.fd, path, LINUX_ROOT_WATCH_FLAGS)?;
    let path_buf = path.to_path_buf();
    self.path_to_wd.insert(path_buf.clone(), wd);
    let mut map = write(&self.wd_to_path);
    let paths = map.entry(wd).or_default();
    if !paths.iter().any(|p| p == &path_buf) {
      paths.push(path_buf);
    }
    Ok(())
  }

  fn unwatch_path(&mut self, path: &Path) {
    if let Some(wd) = self.path_to_wd.remove(path) {
      let mut map = write(&self.wd_to_path);
      if let Some(paths) = map.get_mut(&wd) {
        if let Some(pos) = paths.iter().position(|p| p == path) {
          paths.swap_remove(pos);
        }
        if paths.is_empty() {
          map.remove(&wd);
          let _ = inotify::remove_watch(&*self.thread.fd, wd);
        }
      }
    }
  }

  fn signal_shutdown(&self) {
    self.thread.signal_shutdown();
  }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxRootWatcher {
  fn drop(&mut self) {
    self.thread.signal_shutdown();
    self.path_to_wd.clear();
    write(&self.wd_to_path).clear();
  }
}

#[cfg(target_os = "linux")]
type PlatformRootWatcher = LinuxRootWatcher;
#[cfg(not(target_os = "linux"))]
type PlatformRootWatcher = RecommendedWatcher;

static ROOT_WATCH_HUB: LazyLock<RootWatchHub> = LazyLock::new(RootWatchHub::new);

pub(super) struct RootWatchHub {
  watcher: Mutex<Option<PlatformRootWatcher>>,
  registry: Arc<Mutex<WatchRegistry>>,
}
impl RootWatchHub {
  pub(super) fn global() -> &'static Self {
    &ROOT_WATCH_HUB
  }
  fn new() -> Self {
    Self { watcher: Mutex::new(None), registry: Arc::new(Mutex::new(WatchRegistry::default())) }
  }
  #[cfg(not(target_os = "linux"))]
  fn handle_event(registry: &Mutex<WatchRegistry>, res: notify::Result<Event>) {
    match res {
      Err(_) => lock(registry).detach_all(),
      Ok(ev) if ev.need_rescan() || (is_detaching_event(ev.kind) && ev.paths.is_empty()) => lock(registry).detach_all(),
      Ok(ev) if is_detaching_event(ev.kind) => {
        let mut reg = lock(registry);
        let mut desc = Vec::new();
        for p in &ev.paths {
          reg.live_trie.visit_subtree(p, false, |cand| desc.push(cand.clone()));
        }
        reg.detach_paths(&ev.paths);
        if !desc.is_empty() {
          reg.detach_paths(&desc);
        }
      }
      Ok(ev) if is_invalidating_event(ev.kind) && ev.paths.is_empty() => lock(registry).mark_all(),
      Ok(ev) if is_invalidating_event(ev.kind) => lock(registry).mark_paths(&ev.paths),
      Ok(_) => {}
    }
  }
  pub(super) fn register(&self, paths: Vec<PathBuf>, state: &Arc<AtomicU64>) -> Option<RootWatchGuard> {
    if paths.is_empty() {
      return None;
    }
    let mut watcher_slot = lock(&self.watcher);
    #[cfg(target_os = "linux")]
    if watcher_slot.as_ref().is_some_and(LinuxRootWatcher::is_dead) {
      if let Some(nw) = watcher_slot.as_ref() {
        nw.signal_shutdown();
      }
      drop(watcher_slot.take());
      lock(&self.registry).detach_all();
    }
    if watcher_slot.is_none() {
      let reg = Arc::clone(&self.registry);
      #[cfg(target_os = "linux")]
      let nw = LinuxRootWatcher::start(reg)?;
      #[cfg(not(target_os = "linux"))]
      let nw = RecommendedWatcher::new(move |res| Self::handle_event(&reg, res), Config::default().with_follow_symlinks(false)).ok()?;
      *watcher_slot = Some(nw);
    }
    let (to_watch, start_epoch) = {
      let reg = lock(&self.registry);
      (reg.missing_paths(&paths), reg.epoch)
    };
    let mut added = Vec::with_capacity(to_watch.len());
    let mut failed = false;
    if let Some(nw) = watcher_slot.as_mut() {
      for p in &to_watch {
        #[cfg(target_os = "linux")]
        let ok = nw.watch_path(p).is_ok();
        #[cfg(not(target_os = "linux"))]
        let ok = {
          let _ = nw.unwatch(p);
          nw.watch(p, RecursiveMode::NonRecursive).is_ok()
        };
        if ok {
          added.push(p.clone());
        } else {
          failed = true;
          break;
        }
      }
    }
    let commit = {
      let mut reg = lock(&self.registry);
      #[cfg(target_os = "linux")]
      let reader_dead = watcher_slot.as_ref().is_some_and(LinuxRootWatcher::is_dead);
      #[cfg(not(target_os = "linux"))]
      let reader_dead = false;
      if !failed && !reader_dead && reg.epoch == start_epoch && paths.iter().all(|p| reg.live_watches.contains(p) || added.contains(p)) {
        for p in added {
          reg.insert_live_watch(p);
        }
        Ok(reg.add_refs(&paths, state))
      } else {
        if reader_dead {
          reg.detach_all();
        }
        let unwatch = added.into_iter().filter(|p| !reg.os_refs.contains_key(p)).collect::<Vec<_>>();
        Err((unwatch, reader_dead || reg.os_refs.is_empty()))
      }
    };
    match commit {
      Ok(id) => {
        drop(watcher_slot);
        Some(RootWatchGuard { id, paths })
      }
      Err((to_unwatch, drop_watcher)) => {
        if !drop_watcher && let Some(nw) = watcher_slot.as_mut() {
          for p in &to_unwatch {
            #[cfg(target_os = "linux")]
            nw.unwatch_path(p);
            #[cfg(not(target_os = "linux"))]
            let _ = nw.unwatch(p);
          }
        }
        let dropped = if drop_watcher {
          #[cfg(target_os = "linux")]
          if let Some(nw) = watcher_slot.as_ref() {
            nw.signal_shutdown();
          }
          watcher_slot.take()
        } else {
          None
        };
        drop(watcher_slot);
        drop(dropped);
        None
      }
    }
  }
  fn unregister(&self, id: u64, paths: &[PathBuf]) {
    let mut watcher_slot = lock(&self.watcher);
    let (to_unwatch, should_drop) = lock(&self.registry).remove_refs(id, paths);
    if !should_drop && let Some(nw) = watcher_slot.as_mut() {
      for p in &to_unwatch {
        #[cfg(target_os = "linux")]
        nw.unwatch_path(p);
        #[cfg(not(target_os = "linux"))]
        let _ = nw.unwatch(p);
      }
    }
    let dropped = if should_drop {
      #[cfg(target_os = "linux")]
      if let Some(nw) = watcher_slot.as_ref() {
        nw.signal_shutdown();
      }
      watcher_slot.take()
    } else {
      None
    };
    drop(watcher_slot);
    drop(dropped);
  }
}

pub(super) struct RootWatchGuard {
  id: u64,
  paths: Vec<PathBuf>,
}
impl Drop for RootWatchGuard {
  fn drop(&mut self) {
    RootWatchHub::global().unregister(self.id, &self.paths);
  }
}

struct CacheSlot {
  key: Arc<Path>,
  dir: Arc<ConfinedDir>,
  prev: usize,
  next: usize,
}

struct RootCacheInner {
  map: FastHashMap<Arc<Path>, usize>,
  slots: Vec<Option<CacheSlot>>,
  free: Vec<usize>,
  hand: usize,
  path_index: PathTrie<Vec<usize>>,
}

impl RootCacheInner {
  fn new() -> Self {
    Self { map: FastHashMap::with_capacity_and_hasher(ROOT_CACHE_MAX, Default::default()), slots: Vec::with_capacity(ROOT_CACHE_MAX), free: Vec::new(), hand: RING_NONE, path_index: PathTrie::new() }
  }

  fn index_dir_paths(&mut self, idx: usize, dir: &ConfinedDir) {
    let mut insert_one = |p: &Path| {
      let bucket = self.path_index.get_or_insert_with(p, Vec::new);
      if !bucket.contains(&idx) {
        bucket.push(idx);
      }
    };
    insert_one(&dir.root);
    if dir.entry_root != dir.root {
      insert_one(&dir.entry_root);
    }
    if dir.canon_root != dir.root && dir.canon_root != dir.entry_root {
      insert_one(&dir.canon_root);
    }
  }

  fn unindex_dir_paths(&mut self, idx: usize, dir: &ConfinedDir) {
    let mut remove_one = |p: &Path| {
      self.path_index.mutate_or_remove(p, |bucket| {
        if let Some(pos) = bucket.iter().position(|&v| v == idx) {
          bucket.swap_remove(pos);
        }
        bucket.is_empty()
      });
    };
    remove_one(&dir.root);
    if dir.entry_root != dir.root {
      remove_one(&dir.entry_root);
    }
    if dir.canon_root != dir.root && dir.canon_root != dir.entry_root {
      remove_one(&dir.canon_root);
    }
  }

  fn push_slot(&mut self, key: Arc<Path>, dir: Arc<ConfinedDir>) -> usize {
    let idx = if let Some(free_idx) = self.free.pop() {
      free_idx
    } else {
      let next_idx = self.slots.len();
      self.slots.push(None);
      next_idx
    };
    let (prev, next) = if self.hand == RING_NONE {
      self.hand = idx;
      (idx, idx)
    } else {
      let head = self.hand;
      let tail = self.slots[head].as_ref().expect("clock hand points to live slot").prev;
      self.slots[tail].as_mut().expect("ring tail is live").next = idx;
      self.slots[head].as_mut().expect("ring head is live").prev = idx;
      (tail, head)
    };
    self.index_dir_paths(idx, &dir);
    self.map.insert(Arc::clone(&key), idx);
    self.slots[idx] = Some(CacheSlot { key, dir, prev, next });
    idx
  }

  fn remove_slot(&mut self, idx: usize) -> Option<Arc<ConfinedDir>> {
    let slot = self.slots[idx].take()?;
    if slot.prev == idx {
      self.hand = RING_NONE;
    } else {
      self.slots[slot.prev].as_mut().expect("ring prev is live").next = slot.next;
      self.slots[slot.next].as_mut().expect("ring next is live").prev = slot.prev;
      if self.hand == idx {
        self.hand = slot.next;
      }
    }
    self.map.remove(slot.key.as_ref());
    self.unindex_dir_paths(idx, &slot.dir);
    self.free.push(idx);
    Some(slot.dir)
  }

  fn replace_slot(&mut self, idx: usize, new_dir: &Arc<ConfinedDir>) -> Arc<ConfinedDir> {
    let old_dir = {
      let slot = self.slots[idx].as_mut().expect("slot is live");
      std::mem::replace(&mut slot.dir, Arc::clone(new_dir))
    };
    self.unindex_dir_paths(idx, &old_dir);
    self.index_dir_paths(idx, new_dir);
    old_dir
  }
}

pub(in crate::local) struct RootCache {
  inner: RwLock<RootCacheInner>,
  count: AtomicUsize,
  pinned: Option<(Arc<Path>, ArcSwapOption<ConfinedDir>)>,
}
impl RootCache {
  pub(in crate::local) fn new() -> Self {
    Self::with_pinned(None)
  }
  pub(in crate::local) fn new_pinned(root: Arc<Path>) -> Self {
    Self::with_pinned(Some(root))
  }
  fn with_pinned(pinned: Option<Arc<Path>>) -> Self {
    Self { inner: RwLock::new(RootCacheInner::new()), count: AtomicUsize::new(0), pinned: pinned.map(|p| (p, ArcSwapOption::empty())) }
  }
  pub(in crate::local) fn len(&self) -> usize {
    read(&self.inner).map.len()
  }
  #[inline]
  pub(super) fn get_pinned(&self, root: &Path) -> Option<Arc<ConfinedDir>> {
    let (pinned_path, slot) = self.pinned.as_ref()?;
    if pinned_path.as_ref() != root {
      return None;
    }
    let vd = slot.load_full()?;
    (!vd.is_evicted()).then_some(vd)
  }
  pub(in crate::local) fn get(&self, root: &Path) -> Option<Arc<ConfinedDir>> {
    let dir = {
      let inner = read(&self.inner);
      let &idx = inner.map.get(root)?;
      Arc::clone(&inner.slots[idx].as_ref()?.dir)
    };
    if dir.is_evicted() {
      return None;
    }
    dir.touch();
    Some(dir)
  }
  pub(super) fn insert(&self, root: PathBuf, dir: Arc<ConfinedDir>) -> Arc<ConfinedDir> {
    dir.referenced.store(false, Ordering::Relaxed);
    let mut detach = Vec::new();
    let out = {
      let mut inner = write(&self.inner);
      if dir.is_evicted() {
        dir
      } else {
        let mut existing_pinned = None;
        if let Some((ref pinned_path, ref slot)) = self.pinned
          && pinned_path.as_ref() == root.as_path()
        {
          let cur = slot.load();
          if let Some(existing) = cur.as_ref()
            && !existing.is_evicted()
          {
            existing_pinned = Some(Arc::clone(existing));
          } else if let Some(old) = slot.swap(Some(Arc::clone(&dir))) {
            mark_watch_evicted(&old.watch_state);
            detach.push(old);
          }
        }
        if let Some(existing) = existing_pinned {
          detach.push(dir);
          existing
        } else {
          let is_active_pinned = |d: &Arc<ConfinedDir>| self.pinned.as_ref().is_some_and(|(_, slot)| slot.load().as_ref().is_some_and(|p| Arc::ptr_eq(p, d) && !p.is_evicted()));
          if let Some(&idx) = inner.map.get(root.as_path()) {
            let existing_dir = &inner.slots[idx].as_ref().expect("slot is live").dir;
            if is_active_pinned(existing_dir) && !Arc::ptr_eq(existing_dir, &dir) {
              detach.push(dir);
              Arc::clone(existing_dir)
            } else {
              let prev = inner.replace_slot(idx, &dir);
              if !Arc::ptr_eq(&prev, &dir) {
                detach.push(prev);
              }
              dir
            }
          } else {
            let mut scanned = 0usize;
            let max_scans = inner.map.len().saturating_mul(2);
            while inner.map.len() >= ROOT_CACHE_MAX && scanned < max_scans && inner.hand != RING_NONE {
              let idx = inner.hand;
              let (keep, next) = {
                let slot = inner.slots[idx].as_ref().expect("clock hand points to live slot");
                (is_active_pinned(&slot.dir) || slot.dir.referenced.swap(false, Ordering::Relaxed), slot.next)
              };
              if keep {
                inner.hand = next;
                scanned += 1;
              } else if let Some(evicted) = inner.remove_slot(idx) {
                detach.push(evicted);
                scanned = 0;
              }
            }
            let key: Arc<Path> = Arc::from(root.into_boxed_path());
            inner.push_slot(key, Arc::clone(&dir));
            self.count.store(inner.map.len(), Ordering::Release);
            dir
          }
        }
      }
    };
    for prev in detach {
      prev.detach_watch();
    }
    out
  }
  pub(in crate::local) fn invalidate_path(&self, mutated: &Path) {
    let has_pinned = self.pinned.as_ref().is_some_and(|(_, slot)| slot.load().is_some());
    if self.count.load(Ordering::Acquire) == 0 && !has_pinned {
      return;
    }
    let mut removed = Vec::new();
    {
      let mut inner = write(&self.inner);
      if let Some((_, ref slot)) = self.pinned
        && slot.load().as_ref().is_some_and(|vd| vd.matches_ancestor(mutated))
        && let Some(old) = slot.swap(None)
      {
        mark_watch_evicted(&old.watch_state);
        removed.push(old);
      }
      let mut matched = Vec::new();
      inner.path_index.visit_subtree(mutated, true, |bucket| matched.extend_from_slice(bucket));
      matched.sort_unstable();
      matched.dedup();
      for idx in matched {
        if let Some(d) = inner.remove_slot(idx) {
          mark_watch_evicted(&d.watch_state);
          removed.push(d);
        }
      }
      self.count.store(inner.map.len(), Ordering::Release);
    }
    for d in &removed {
      d.detach_watch();
    }
    drop(removed);
  }
  pub(super) fn evict_if(&self, root: &Path, pred: impl Fn(&Arc<ConfinedDir>) -> bool) {
    let (evicted_pinned, evicted_map) = {
      let mut inner = write(&self.inner);
      let evicted_pinned = if let Some((ref pinned_path, ref slot)) = self.pinned
        && pinned_path.as_ref() == root
        && slot.load().as_ref().is_some_and(&pred)
      {
        slot.swap(None).inspect(|d| mark_watch_evicted(&d.watch_state))
      } else {
        None
      };
      let evicted_map = if let Some(&idx) = inner.map.get(root)
        && inner.slots[idx].as_ref().is_some_and(|s| pred(&s.dir))
      {
        let removed = inner.remove_slot(idx).inspect(|d| mark_watch_evicted(&d.watch_state));
        self.count.store(inner.map.len(), Ordering::Release);
        removed
      } else {
        None
      };
      (evicted_pinned, evicted_map)
    };
    if let Some(d) = evicted_pinned {
      d.detach_watch();
    }
    if let Some(d) = evicted_map {
      d.detach_watch();
    }
  }
}

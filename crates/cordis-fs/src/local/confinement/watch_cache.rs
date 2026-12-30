use super::*;

const ROOT_CACHE_MAX: usize = 256;
pub(super) const WATCH_ACTIVE: u64 = 1 << 0;
pub(super) const WATCH_DIRTY: u64 = 1 << 1;
pub(super) const WATCH_EVICTED: u64 = 1 << 2;
pub(super) const WATCH_GEN_STEP: u64 = 1 << 3;

#[inline]
pub(super) fn mark_watch_dirty(state: &AtomicU64) {
  let _ = state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| Some(s.wrapping_add(WATCH_GEN_STEP) | WATCH_DIRTY));
}
#[inline]
pub(super) fn mark_watch_detached(state: &AtomicU64) {
  let _ = state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| Some((s.wrapping_add(WATCH_GEN_STEP) & !WATCH_ACTIVE) | WATCH_DIRTY));
}
#[inline]
pub(super) fn mark_watch_evicted(state: &AtomicU64) {
  let _ = state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| Some((s.wrapping_add(WATCH_GEN_STEP) & !WATCH_ACTIVE) | WATCH_DIRTY | WATCH_EVICTED));
}
#[cfg(not(target_os = "linux"))]
fn is_invalidating_event(kind: &EventKind) -> bool {
  matches!(kind, EventKind::Create(_) | EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_) | ModifyKind::Any) | EventKind::Any | EventKind::Other)
}
fn mark_weak_list_dirty(list: &mut Vec<Weak<AtomicU64>>) {
  list.retain(|w| {
    w.upgrade().is_some_and(|st| {
      mark_watch_dirty(&st);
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
  by_path: FastHashMap<PathBuf, Vec<Weak<AtomicU64>>>,
  os_refs: FastHashMap<PathBuf, usize>,
  all: Vec<Weak<AtomicU64>>,
}
impl WatchRegistry {
  fn mark_all(&mut self) {
    mark_weak_list_dirty(&mut self.all);
  }
  fn mark_paths(&mut self, paths: &[PathBuf]) {
    for p in paths {
      if let Some(list) = self.by_path.get_mut(p) {
        mark_weak_list_dirty(list);
      }
    }
  }
  fn missing_paths(&self, paths: &[PathBuf]) -> Vec<PathBuf> {
    paths.iter().filter(|p| !self.os_refs.contains_key(*p)).cloned().collect()
  }
  fn add_refs(&mut self, paths: &[PathBuf], state: &Arc<AtomicU64>) {
    for p in paths {
      *self.os_refs.entry(p.clone()).or_insert(0) += 1;
      self.by_path.entry(p.clone()).or_default().push(Arc::downgrade(state));
    }
    self.all.push(Arc::downgrade(state));
  }
  fn remove_refs(&mut self, paths: &[PathBuf], state: &Arc<AtomicU64>) -> (Vec<PathBuf>, bool) {
    let target = Arc::downgrade(state);
    let mut dropped_paths = Vec::new();
    for p in paths {
      if let Some(list) = self.by_path.get_mut(p) {
        list.retain(|w| w.strong_count() > 0 && !Weak::ptr_eq(w, &target));
        if list.is_empty() {
          self.by_path.remove(p);
        }
      }
      if let Some(rc) = self.os_refs.get_mut(p) {
        *rc = rc.saturating_sub(1);
        if *rc == 0 {
          self.os_refs.remove(p);
          dropped_paths.push(p.clone());
        }
      }
    }
    self.all.retain(|w| w.strong_count() > 0 && !Weak::ptr_eq(w, &target));
    (dropped_paths, self.os_refs.is_empty())
  }
}

#[cfg(target_os = "linux")]
const LINUX_WATCH_MASK: InotifyWatchFlags = InotifyWatchFlags::from_bits_truncate(
  InotifyWatchFlags::CREATE.bits()
    | InotifyWatchFlags::DELETE.bits()
    | InotifyWatchFlags::DELETE_SELF.bits()
    | InotifyWatchFlags::MOVE_SELF.bits()
    | InotifyWatchFlags::MOVED_FROM.bits()
    | InotifyWatchFlags::MOVED_TO.bits()
    | InotifyWatchFlags::DONT_FOLLOW.bits(),
);

#[cfg(target_os = "linux")]
#[derive(Default)]
struct LinuxWatchState {
  fd: Option<OwnedFd>,
  reg: WatchRegistry,
  path_to_wd: FastHashMap<PathBuf, i32>,
  wd_to_paths: FastHashMap<i32, Vec<PathBuf>>,
}
#[cfg(target_os = "linux")]
pub(super) struct RootWatchHub {
  state: Mutex<LinuxWatchState>,
}
#[cfg(target_os = "linux")]
impl RootWatchHub {
  pub(in crate::local) fn new() -> Self {
    Self { state: Mutex::new(LinuxWatchState::default()) }
  }
  pub(super) fn poll_pending(&self) {
    let mut st = lock(&self.state);
    let Some(fd) = st.fd.as_ref() else { return };
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 1024];
    let mut reader = inotify::Reader::new(fd, &mut buf);
    let first = match reader.next() {
      Err(Errno::AGAIN) => return,
      other => other,
    };
    let (mut dirty_all, mut dirty_paths) = (false, Vec::new());
    let mut cur = Some(first);
    while let Some(next) = cur {
      match next {
        Err(Errno::AGAIN) => break,
        Err(_) => {
          dirty_all = true;
          break;
        }
        Ok(ev) => {
          let flags = ev.events();
          if flags.contains(InotifyReadFlags::QUEUE_OVERFLOW) || flags.contains(InotifyReadFlags::UNMOUNT) {
            dirty_all = true;
          } else if let Some(dirs) = st.wd_to_paths.get(&ev.wd()) {
            if let Some(name) = ev.file_name() {
              let name_os = OsStr::from_bytes(name.to_bytes());
              dirty_paths.extend(dirs.iter().map(|d| d.join(name_os)));
            } else {
              dirty_paths.extend(dirs.iter().cloned());
            }
          }
        }
      }
      cur = Some(reader.next());
    }
    if dirty_all {
      st.reg.mark_all();
    } else if !dirty_paths.is_empty() {
      st.reg.mark_paths(&dirty_paths);
    }
  }
  pub(super) fn register(self: &Arc<Self>, paths: Vec<PathBuf>, state: &Arc<AtomicU64>) -> Option<RootWatchGuard> {
    if paths.is_empty() {
      return None;
    }
    let mut st = lock(&self.state);
    if st.fd.is_none() {
      st.fd = Some(inotify::init(InotifyCreateFlags::NONBLOCK | InotifyCreateFlags::CLOEXEC).ok()?);
    }
    let to_watch = st.reg.missing_paths(&paths);
    let mut added = Vec::with_capacity(to_watch.len());
    let mut failed = false;
    if let Some(fd) = st.fd.as_ref() {
      for p in &to_watch {
        match inotify::add_watch(fd, p, LINUX_WATCH_MASK) {
          Ok(wd) => added.push((p.clone(), wd)),
          Err(_) => {
            failed = true;
            break;
          }
        }
      }
    }
    if failed {
      if let Some(fd) = st.fd.as_ref() {
        for (_, wd) in &added {
          if !st.wd_to_paths.contains_key(wd) {
            let _ = inotify::remove_watch(fd, *wd);
          }
        }
      }
      if st.reg.os_refs.is_empty() {
        st.fd = None;
      }
      return None;
    }
    for (p, wd) in added {
      st.path_to_wd.insert(p.clone(), wd);
      let entry = st.wd_to_paths.entry(wd).or_default();
      if !entry.iter().any(|x| x == &p) {
        entry.push(p);
      }
    }
    st.reg.add_refs(&paths, state);
    drop(st);
    Some(RootWatchGuard { hub: Arc::clone(self), paths, state: Arc::clone(state) })
  }
  fn unregister(&self, paths: &[PathBuf], state: &Arc<AtomicU64>) {
    let mut st = lock(&self.state);
    let (dropped_paths, empty) = st.reg.remove_refs(paths, state);
    let mut rm_wds = Vec::new();
    for p in &dropped_paths {
      if let Some(wd) = st.path_to_wd.remove(p)
        && let Some(dirs) = st.wd_to_paths.get_mut(&wd)
      {
        dirs.retain(|d| d != p);
        if dirs.is_empty() {
          st.wd_to_paths.remove(&wd);
          rm_wds.push(wd);
        }
      }
    }
    if let Some(fd) = st.fd.as_ref() {
      for wd in rm_wds {
        let _ = inotify::remove_watch(fd, wd);
      }
    }
    if empty {
      st.fd = None;
    }
  }
}

#[cfg(not(target_os = "linux"))]
pub(super) struct RootWatchHub {
  pub(super) watcher: Mutex<Option<RecommendedWatcher>>,
  registry: Arc<Mutex<WatchRegistry>>,
}
#[cfg(not(target_os = "linux"))]
impl RootWatchHub {
  pub(in crate::local) fn new() -> Self {
    Self { watcher: Mutex::new(None), registry: Arc::new(Mutex::new(WatchRegistry::default())) }
  }
  #[inline]
  pub(super) fn poll_pending(&self) {}
  fn handle_event(registry: &Mutex<WatchRegistry>, res: notify::Result<Event>) {
    match res {
      Err(_) => lock(registry).mark_all(),
      Ok(ev) if ev.need_rescan() || (is_invalidating_event(&ev.kind) && ev.paths.is_empty()) => lock(registry).mark_all(),
      Ok(ev) if is_invalidating_event(&ev.kind) => lock(registry).mark_paths(&ev.paths),
      Ok(_) => {}
    }
  }
  pub(super) fn register(self: &Arc<Self>, paths: Vec<PathBuf>, state: &Arc<AtomicU64>) -> Option<RootWatchGuard> {
    if paths.is_empty() {
      return None;
    }
    let mut watcher_slot = lock(&self.watcher);
    if watcher_slot.is_none() {
      let reg = Arc::clone(&self.registry);
      let nw = RecommendedWatcher::new(move |res| Self::handle_event(&reg, res), Config::default().with_follow_symlinks(false)).ok()?;
      *watcher_slot = Some(nw);
    }
    let to_watch = lock(&self.registry).missing_paths(&paths);
    let mut added = Vec::with_capacity(to_watch.len());
    let mut failed = false;
    if let Some(nw) = watcher_slot.as_mut() {
      for p in &to_watch {
        if nw.watch(p, RecursiveMode::NonRecursive).is_ok() {
          added.push(p.clone());
        } else {
          failed = true;
          break;
        }
      }
      if failed {
        for p in &added {
          let _ = nw.unwatch(p);
        }
      }
    }
    if failed {
      let dropped = lock(&self.registry).os_refs.is_empty().then(|| watcher_slot.take()).flatten();
      drop(watcher_slot);
      drop(dropped);
      return None;
    }
    lock(&self.registry).add_refs(&paths, state);
    drop(watcher_slot);
    Some(RootWatchGuard { hub: Arc::clone(self), paths, state: Arc::clone(state) })
  }
  fn unregister(&self, paths: &[PathBuf], state: &Arc<AtomicU64>) {
    let mut watcher_slot = lock(&self.watcher);
    let (to_unwatch, should_drop) = lock(&self.registry).remove_refs(paths, state);
    if let Some(nw) = watcher_slot.as_mut() {
      for p in &to_unwatch {
        let _ = nw.unwatch(p);
      }
    }
    let dropped = should_drop.then(|| watcher_slot.take()).flatten();
    drop(watcher_slot);
    drop(dropped);
  }
}

pub(super) struct RootWatchGuard {
  pub(super) hub: Arc<RootWatchHub>,
  paths: Vec<PathBuf>,
  state: Arc<AtomicU64>,
}
impl Drop for RootWatchGuard {
  fn drop(&mut self) {
    self.hub.unregister(&self.paths, &self.state);
  }
}

type RootCacheInner = (FastHashMap<Arc<Path>, Arc<ConfinedDir>>, VecDeque<Arc<Path>>);

pub(in crate::local) struct RootCache {
  inner: RwLock<RootCacheInner>,
  count: AtomicUsize,
  pinned: Option<(Arc<Path>, OnceLock<Arc<ConfinedDir>>)>,
  pub(super) watcher: Arc<RootWatchHub>,
}
impl RootCache {
  pub(in crate::local) fn new() -> Self {
    Self::with_pinned(None)
  }
  pub(in crate::local) fn new_pinned(root: Arc<Path>) -> Self {
    Self::with_pinned(Some(root))
  }
  fn with_pinned(pinned: Option<Arc<Path>>) -> Self {
    Self {
      inner: RwLock::new((FastHashMap::with_capacity_and_hasher(ROOT_CACHE_MAX, Default::default()), VecDeque::with_capacity(ROOT_CACHE_MAX))),
      count: AtomicUsize::new(0),
      pinned: pinned.map(|p| (p, OnceLock::new())),
      watcher: Arc::new(RootWatchHub::new()),
    }
  }
  pub(in crate::local) fn len(&self) -> usize {
    read(&self.inner).0.len()
  }
  #[inline]
  pub(super) fn get_pinned(&self, root: &Path) -> Option<Arc<ConfinedDir>> {
    let (pinned_path, slot) = self.pinned.as_ref()?;
    if pinned_path.as_ref() != root {
      return None;
    }
    let vd = slot.get()?;
    if vd.is_evicted() {
      return None;
    }
    Some(Arc::clone(vd))
  }
  pub(in crate::local) fn get(&self, root: &Path) -> Option<Arc<ConfinedDir>> {
    let dir = Arc::clone(read(&self.inner).0.get(root)?);
    dir.touch();
    Some(dir)
  }
  pub(super) fn insert(&self, root: PathBuf, dir: Arc<ConfinedDir>) -> Arc<ConfinedDir> {
    dir.referenced.store(false, Ordering::Relaxed);
    if let Some((ref pinned_path, ref slot)) = self.pinned
      && pinned_path.as_ref() == root.as_path()
      && slot.set(Arc::clone(&dir)).is_err()
      && let Some(existing) = slot.get()
      && !existing.is_evicted()
    {
      dir.detach_watch();
      return Arc::clone(existing);
    }
    let is_active_pinned = |d: &Arc<ConfinedDir>| self.pinned.as_ref().and_then(|(_, slot)| slot.get()).is_some_and(|p| Arc::ptr_eq(p, d) && !p.is_evicted());
    let (ref mut map, ref mut order) = *write(&self.inner);
    if let Some(slot) = map.get_mut(root.as_path()) {
      if is_active_pinned(slot) {
        dir.detach_watch();
        return Arc::clone(slot);
      }
      let prev = std::mem::replace(slot, Arc::clone(&dir));
      prev.detach_watch();
      return dir;
    }
    let mut scanned = 0usize;
    let max_scans = order.len().saturating_mul(2);
    while map.len() >= ROOT_CACHE_MAX && scanned < max_scans {
      let Some(key) = order.pop_front() else { break };
      if let Some(d) = map.get(key.as_ref()) {
        if is_active_pinned(d) || d.referenced.swap(false, Ordering::Relaxed) {
          order.push_back(key);
          scanned += 1;
        } else if let Some(evicted) = map.remove(key.as_ref()) {
          evicted.detach_watch();
          scanned = 0;
        }
      }
    }
    let key: Arc<Path> = Arc::from(root.into_boxed_path());
    order.push_back(Arc::clone(&key));
    map.insert(key, Arc::clone(&dir));
    self.count.store(map.len(), Ordering::Relaxed);
    dir
  }
  pub(in crate::local) fn invalidate_path(&self, mutated: &Path) {
    let has_pinned = self.pinned.as_ref().is_some_and(|(_, slot)| slot.get().is_some());
    if self.count.load(Ordering::Relaxed) == 0 && !has_pinned {
      return;
    }
    if let Some((_, ref slot)) = self.pinned
      && let Some(vd) = slot.get()
      && vd.matches_ancestor(mutated)
    {
      vd.evict_watch();
    }
    let mut removed = Vec::new();
    {
      let (ref mut map, ref mut order) = *write(&self.inner);
      let keys: Vec<Arc<Path>> = map.iter().filter(|(k, d)| k.starts_with(mutated) || d.matches_ancestor(mutated)).map(|(k, _)| Arc::clone(k)).collect();
      for k in keys {
        if let Some(d) = map.remove(k.as_ref()) {
          d.evict_watch();
          removed.push(d);
        }
        order.iter().position(|o| o.as_ref() == k.as_ref()).map(|pos| order.remove(pos));
      }
      self.count.store(map.len(), Ordering::Relaxed);
    }
    drop(removed);
  }
  pub(super) fn evict_if(&self, root: &Path, pred: impl FnOnce(&Arc<ConfinedDir>) -> bool) {
    let evicted = {
      let (ref mut map, ref mut order) = *write(&self.inner);
      if map.get(root).is_some_and(pred) {
        let removed = map.remove(root);
        order.iter().position(|k| k.as_ref() == root).map(|pos| order.remove(pos));
        self.count.store(map.len(), Ordering::Relaxed);
        removed
      } else {
        None
      }
    };
    if let Some(d) = evicted {
      d.evict_watch();
    }
  }
}

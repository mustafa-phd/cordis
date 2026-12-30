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
fn is_detaching_event(kind: &EventKind) -> bool {
  matches!(kind, EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_) | ModifyKind::Any) | EventKind::Any | EventKind::Other)
}
#[cfg(not(target_os = "linux"))]
fn is_invalidating_event(kind: &EventKind) -> bool {
  matches!(kind, EventKind::Create(_)) || is_detaching_event(kind)
}
fn mark_weak_list(list: &mut Vec<Weak<AtomicU64>>, mark: fn(&AtomicU64)) {
  list.retain(|w| {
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
  by_path: FastHashMap<PathBuf, Vec<Weak<AtomicU64>>>,
  os_refs: FastHashMap<PathBuf, usize>,
  live_watches: FastHashSet<PathBuf>,
  all: Vec<Weak<AtomicU64>>,
}
impl WatchRegistry {
  #[cfg(not(target_os = "linux"))]
  fn mark_all(&mut self) {
    mark_weak_list(&mut self.all, mark_watch_dirty);
  }
  fn detach_all(&mut self) {
    self.live_watches.clear();
    mark_weak_list(&mut self.all, mark_watch_detached);
  }
  fn mark_paths(&mut self, paths: &[PathBuf]) {
    for p in paths {
      if let Some(list) = self.by_path.get_mut(p) {
        mark_weak_list(list, mark_watch_dirty);
      }
    }
  }
  fn detach_paths(&mut self, paths: &[PathBuf]) {
    for p in paths {
      self.live_watches.remove(p);
      if let Some(list) = self.by_path.get_mut(p) {
        mark_weak_list(list, mark_watch_detached);
      }
    }
  }
  fn missing_paths(&self, paths: &[PathBuf]) -> Vec<PathBuf> {
    paths.iter().filter(|p| !self.live_watches.contains(*p)).cloned().collect()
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
          self.live_watches.remove(p);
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
  fn retire_path_watch(st: &mut LinuxWatchState, p: &Path) -> Option<i32> {
    st.reg.live_watches.remove(p);
    let wd = st.path_to_wd.remove(p)?;
    if let Some(dirs) = st.wd_to_paths.get_mut(&wd) {
      dirs.retain(|d| d != p);
      if dirs.is_empty() {
        st.wd_to_paths.remove(&wd);
        return Some(wd);
      }
    }
    None
  }
  fn poll_pending_locked(st: &mut LinuxWatchState) {
    let Some(fd) = st.fd.as_ref() else { return };
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 1024];
    let mut reader = inotify::Reader::new(fd, &mut buf);
    let first = match reader.next() {
      Err(Errno::AGAIN) => return,
      other => other,
    };
    let (mut detach_all, mut dirty_paths, mut detach_wds) = (false, Vec::new(), Vec::new());
    let mut cur = Some(first);
    while let Some(next) = cur {
      match next {
        Err(Errno::AGAIN) => break,
        Err(_) => {
          detach_all = true;
          break;
        }
        Ok(ev) => {
          let flags = ev.events();
          if flags.contains(InotifyReadFlags::QUEUE_OVERFLOW) || flags.contains(InotifyReadFlags::UNMOUNT) {
            detach_all = true;
          } else {
            let wd = ev.wd();
            let is_ignored = flags.contains(InotifyReadFlags::IGNORED);
            let is_self_gone = flags.contains(InotifyReadFlags::DELETE_SELF) || flags.contains(InotifyReadFlags::MOVE_SELF);
            if is_ignored || is_self_gone {
              detach_wds.push((wd, is_self_gone && !is_ignored));
            } else if let Some(dirs) = st.wd_to_paths.get(&wd) {
              if let Some(name) = ev.file_name() {
                let name_os = OsStr::from_bytes(name.to_bytes());
                dirty_paths.extend(dirs.iter().map(|d| d.join(name_os)));
              } else {
                dirty_paths.extend(dirs.iter().cloned());
              }
            }
          }
        }
      }
      cur = Some(reader.next());
    }
    for (wd, remove_watch) in detach_wds {
      if let Some(dirs) = st.wd_to_paths.remove(&wd) {
        for p in &dirs {
          if st.path_to_wd.get(p) == Some(&wd) {
            st.path_to_wd.remove(p);
          }
        }
        let desc_paths: Vec<PathBuf> = st.reg.live_watches.iter().filter(|cand| dirs.iter().any(|d| *cand != d && cand.starts_with(d))).cloned().collect();
        let mut rm_wds = Vec::new();
        for dp in &desc_paths {
          if let Some(dwd) = Self::retire_path_watch(st, dp) {
            rm_wds.push(dwd);
          }
        }
        st.reg.detach_paths(&dirs);
        if !desc_paths.is_empty() {
          st.reg.detach_paths(&desc_paths);
        }
        if let Some(fd) = st.fd.as_ref() {
          if remove_watch {
            let _ = inotify::remove_watch(fd, wd);
          }
          for dwd in rm_wds {
            let _ = inotify::remove_watch(fd, dwd);
          }
        }
      }
    }
    if detach_all {
      st.reg.detach_all();
    } else if !dirty_paths.is_empty() {
      st.reg.mark_paths(&dirty_paths);
    }
  }
  pub(super) fn poll_pending(&self) {
    let mut st = lock(&self.state);
    Self::poll_pending_locked(&mut st);
  }
  pub(super) fn register(self: &Arc<Self>, paths: Vec<PathBuf>, state: &Arc<AtomicU64>) -> Option<RootWatchGuard> {
    if paths.is_empty() {
      return None;
    }
    let mut st = lock(&self.state);
    if st.fd.is_none() {
      st.fd = Some(inotify::init(InotifyCreateFlags::NONBLOCK | InotifyCreateFlags::CLOEXEC).ok()?);
    } else {
      Self::poll_pending_locked(&mut st);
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
      if let Some(old_wd) = st.path_to_wd.insert(p.clone(), wd)
        && old_wd != wd
        && let Some(dirs) = st.wd_to_paths.get_mut(&old_wd)
      {
        dirs.retain(|d| d != &p);
        if dirs.is_empty() {
          st.wd_to_paths.remove(&old_wd);
          if let Some(fd) = st.fd.as_ref() {
            let _ = inotify::remove_watch(fd, old_wd);
          }
        }
      }
      let entry = st.wd_to_paths.entry(wd).or_default();
      if !entry.iter().any(|x| x == &p) {
        entry.push(p.clone());
      }
      st.reg.live_watches.insert(p);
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
      if let Some(wd) = Self::retire_path_watch(&mut st, p) {
        rm_wds.push(wd);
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
      Err(_) => lock(registry).detach_all(),
      Ok(ev) if ev.need_rescan() || (is_detaching_event(&ev.kind) && ev.paths.is_empty()) => lock(registry).detach_all(),
      Ok(ev) if is_detaching_event(&ev.kind) => {
        let mut reg = lock(registry);
        let desc: Vec<PathBuf> = reg.live_watches.iter().filter(|cand| ev.paths.iter().any(|p| *cand != p && cand.starts_with(p))).cloned().collect();
        reg.detach_paths(&ev.paths);
        if !desc.is_empty() {
          reg.detach_paths(&desc);
        }
      }
      Ok(ev) if is_invalidating_event(&ev.kind) && ev.paths.is_empty() => lock(registry).mark_all(),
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
        let _ = nw.unwatch(p);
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
    {
      let mut reg = lock(&self.registry);
      for p in added {
        reg.live_watches.insert(p);
      }
      reg.add_refs(&paths, state);
    }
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
  pinned: Option<(Arc<Path>, ArcSwapOption<ConfinedDir>)>,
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
      pinned: pinned.map(|p| (p, ArcSwapOption::empty())),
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
    let vd = slot.load_full()?;
    (!vd.is_evicted()).then_some(vd)
  }
  pub(in crate::local) fn get(&self, root: &Path) -> Option<Arc<ConfinedDir>> {
    let dir = Arc::clone(read(&self.inner).0.get(root)?);
    dir.touch();
    Some(dir)
  }
  pub(super) fn insert(&self, root: PathBuf, dir: Arc<ConfinedDir>) -> Arc<ConfinedDir> {
    dir.referenced.store(false, Ordering::Relaxed);
    let mut replaced_pinned = None;
    if let Some((ref pinned_path, ref slot)) = self.pinned
      && pinned_path.as_ref() == root.as_path()
    {
      loop {
        let cur = slot.load();
        if let Some(existing) = cur.as_ref()
          && !existing.is_evicted()
        {
          dir.detach_watch();
          return Arc::clone(existing);
        }
        let cur_ptr = cur.as_ref().map(Arc::as_ptr);
        let prev = slot.compare_and_swap(&cur, Some(Arc::clone(&dir)));
        if prev.as_ref().map(Arc::as_ptr) == cur_ptr {
          replaced_pinned = cur.as_ref().map(Arc::clone);
          break;
        }
      }
    }
    if let Some(old) = replaced_pinned {
      old.evict_watch();
    }
    let is_active_pinned = |d: &Arc<ConfinedDir>| self.pinned.as_ref().is_some_and(|(_, slot)| slot.load().as_ref().is_some_and(|p| Arc::ptr_eq(p, d) && !p.is_evicted()));
    let mut dropped = Vec::new();
    let out = {
      let (ref mut map, ref mut order) = *write(&self.inner);
      if dir.is_evicted() {
        dir
      } else if let Some(slot) = map.get_mut(root.as_path()) {
        if is_active_pinned(slot) && !Arc::ptr_eq(slot, &dir) {
          dir.detach_watch();
          Arc::clone(slot)
        } else {
          let prev = std::mem::replace(slot, Arc::clone(&dir));
          if !Arc::ptr_eq(&prev, &dir) {
            dropped.push(prev);
          }
          dir
        }
      } else {
        let mut scanned = 0usize;
        let max_scans = order.len().saturating_mul(2);
        while map.len() >= ROOT_CACHE_MAX && scanned < max_scans {
          let Some(key) = order.pop_front() else { break };
          if let Some(d) = map.get(key.as_ref()) {
            if is_active_pinned(d) || d.referenced.swap(false, Ordering::Relaxed) {
              order.push_back(key);
              scanned += 1;
            } else if let Some(evicted) = map.remove(key.as_ref()) {
              dropped.push(evicted);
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
    };
    for prev in dropped {
      prev.detach_watch();
    }
    out
  }
  pub(in crate::local) fn invalidate_path(&self, mutated: &Path) {
    let has_pinned = self.pinned.as_ref().is_some_and(|(_, slot)| slot.load().is_some());
    if self.count.load(Ordering::Relaxed) == 0 && !has_pinned {
      return;
    }
    let mut removed = Vec::new();
    if let Some((_, ref slot)) = self.pinned {
      loop {
        let cur = slot.load();
        let Some(vd) = cur.as_ref() else { break };
        if !vd.matches_ancestor(mutated) {
          break;
        }
        let prev = slot.compare_and_swap(&cur, None);
        if prev.as_ref().map(Arc::as_ptr) == Some(Arc::as_ptr(vd)) {
          removed.push(Arc::clone(vd));
          break;
        }
      }
    }
    {
      let (ref mut map, ref mut order) = *write(&self.inner);
      let keys: Vec<Arc<Path>> = map.iter().filter(|(k, d)| k.starts_with(mutated) || d.matches_ancestor(mutated)).map(|(k, _)| Arc::clone(k)).collect();
      for k in keys {
        if let Some(d) = map.remove(k.as_ref()) {
          removed.push(d);
        }
        order.iter().position(|o| o.as_ref() == k.as_ref()).map(|pos| order.remove(pos));
      }
      self.count.store(map.len(), Ordering::Relaxed);
    }
    for d in &removed {
      d.evict_watch();
    }
    drop(removed);
  }
  pub(super) fn evict_if(&self, root: &Path, pred: impl Fn(&Arc<ConfinedDir>) -> bool) {
    let mut evicted_pinned = None;
    if let Some((ref pinned_path, ref slot)) = self.pinned
      && pinned_path.as_ref() == root
    {
      loop {
        let cur = slot.load();
        let Some(vd) = cur.as_ref() else { break };
        if !pred(vd) {
          break;
        }
        let prev = slot.compare_and_swap(&cur, None);
        if prev.as_ref().map(Arc::as_ptr) == Some(Arc::as_ptr(vd)) {
          evicted_pinned = Some(Arc::clone(vd));
          break;
        }
      }
    }
    let evicted_map = {
      let (ref mut map, ref mut order) = *write(&self.inner);
      if map.get(root).is_some_and(&pred) {
        let removed = map.remove(root);
        order.iter().position(|k| k.as_ref() == root).map(|pos| order.remove(pos));
        self.count.store(map.len(), Ordering::Relaxed);
        removed
      } else {
        None
      }
    };
    if let Some(d) = evicted_pinned {
      d.evict_watch();
    }
    if let Some(d) = evicted_map {
      d.evict_watch();
    }
  }
}

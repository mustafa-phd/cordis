use super::*;

const ROOT_CACHE_MAX: usize = 256;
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
fn is_detaching_event(kind: &EventKind) -> bool {
  matches!(kind, EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_) | ModifyKind::Any) | EventKind::Any | EventKind::Other)
}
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

pub(super) struct RootWatchHub {
  pub(super) watcher: Mutex<Option<RecommendedWatcher>>,
  registry: Arc<Mutex<WatchRegistry>>,
}
impl RootWatchHub {
  pub(in crate::local) fn new() -> Self {
    Self { watcher: Mutex::new(None), registry: Arc::new(Mutex::new(WatchRegistry::default())) }
  }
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
      let (ref mut map, ref mut order) = *write(&self.inner);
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
          if let Some(slot) = map.get_mut(root.as_path()) {
            if is_active_pinned(slot) && !Arc::ptr_eq(slot, &dir) {
              detach.push(dir);
              Arc::clone(slot)
            } else {
              let prev = std::mem::replace(slot, Arc::clone(&dir));
              if !Arc::ptr_eq(&prev, &dir) {
                detach.push(prev);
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
                  detach.push(evicted);
                  scanned = 0;
                }
              }
            }
            let key: Arc<Path> = Arc::from(root.into_boxed_path());
            order.push_back(Arc::clone(&key));
            map.insert(key, Arc::clone(&dir));
            self.count.store(map.len(), Ordering::Release);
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
      let (ref mut map, ref mut order) = *write(&self.inner);
      if let Some((_, ref slot)) = self.pinned
        && slot.load().as_ref().is_some_and(|vd| vd.matches_ancestor(mutated))
        && let Some(old) = slot.swap(None)
      {
        mark_watch_evicted(&old.watch_state);
        removed.push(old);
      }
      let keys: Vec<Arc<Path>> = map.iter().filter(|(k, d)| k.starts_with(mutated) || d.matches_ancestor(mutated)).map(|(k, _)| Arc::clone(k)).collect();
      for k in keys {
        if let Some(d) = map.remove(k.as_ref()) {
          mark_watch_evicted(&d.watch_state);
          removed.push(d);
        }
        order.iter().position(|o| o.as_ref() == k.as_ref()).map(|pos| order.remove(pos));
      }
      self.count.store(map.len(), Ordering::Release);
    }
    for d in &removed {
      d.detach_watch();
    }
    drop(removed);
  }
  pub(super) fn evict_if(&self, root: &Path, pred: impl Fn(&Arc<ConfinedDir>) -> bool) {
    let (evicted_pinned, evicted_map) = {
      let (ref mut map, ref mut order) = *write(&self.inner);
      let evicted_pinned = if let Some((ref pinned_path, ref slot)) = self.pinned
        && pinned_path.as_ref() == root
        && slot.load().as_ref().is_some_and(&pred)
      {
        slot.swap(None).inspect(|d| mark_watch_evicted(&d.watch_state))
      } else {
        None
      };
      let evicted_map = if map.get(root).is_some_and(&pred) {
        let removed = map.remove(root).inspect(|d| mark_watch_evicted(&d.watch_state));
        order.iter().position(|k| k.as_ref() == root).map(|pos| order.remove(pos));
        self.count.store(map.len(), Ordering::Release);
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

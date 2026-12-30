use super::*;

#[cfg(feature = "template")]
impl WasmHmr {
  fn watcher_roots(watcher: &Watcher, cached_canon: Option<&Path>) -> (PathBuf, PathBuf) {
    let fp = watcher.url().to_file_path();
    let raw = Self::normalize_watch_path(&fp.as_ref().map_or_else(|()| PathBuf::from(watcher.url().path()), Clone::clone));
    let canon = cached_canon.filter(|_| fp.is_ok()).map(Self::normalize_watch_path).unwrap_or_else(|| raw.clone());
    (raw, canon)
  }
  fn normalize_watch_path(path: &Path) -> PathBuf {
    path.components().filter(|c| !matches!(c, std::path::Component::CurDir)).collect()
  }
  fn is_dir_recovery_kind(kind: cordis_fs::WatchEventKind) -> bool {
    matches!(kind, cordis_fs::WatchEventKind::CreateDir | cordis_fs::WatchEventKind::RemoveDir | cordis_fs::WatchEventKind::Any)
  }
  fn strip_template_root<'a>(cp: &'a Path, root_dir: Option<&Path>, watcher_roots: &[(PathBuf, PathBuf)]) -> Option<&'a Path> {
    root_dir.map_or_else(|| watcher_roots.iter().find_map(|(_, c)| cp.strip_prefix(c).ok()), |cr| cp.strip_prefix(cr).ok())
  }
  pub fn attach_template_watcher(&self, watcher: Arc<Watcher>, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>) {
    self.attach_template_watcher_with_service(watcher, cache, None);
  }
  fn reload_template_entry(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, service: Option<&Arc<cordis_template::TemplateService>>, key: &Path, source: &str,
  ) -> Result<(), cordis_template::TemplateError> {
    service.map_or_else(|| cordis_core::lock::write(cache).reload_source(key, source).map(|_| ()), |svc| svc.register_template(key, source).map(|_| ()))
  }
  fn snapshot_template_caches(&self) -> Vec<TemplateCacheSnapshot> {
    lock(&self.inner.template_caches).iter().map(|(&k, e)| (k, Arc::clone(&e.cache), e.service.clone(), e.root_dir.clone(), e.canon_root.clone(), e.known_paths.clone())).collect()
  }
  fn apply_updated_template_known(&self, updated: Vec<(usize, HashSet<PathBuf>)>) {
    let mut map = lock(&self.inner.template_caches);
    updated.into_iter().for_each(|(ckey, known)| _ = map.get_mut(&ckey).map(|e| e.known_paths = known));
  }
  pub(super) fn attach_template_watchers(&self, items: impl IntoIterator<Item = (usize, Arc<Watcher>, Option<PathBuf>, Arc<std::sync::RwLock<cordis_template::TemplateCache>>)>) {
    let mut stale = Vec::new();
    for (cache_key, watcher, root_dir, cache) in items {
      let opts = cordis_template::TemplateWatchOptions { root_dir, eviction: cordis_template::TemplateWatchEviction::OnRemoveOnly, debounce_ms: None };
      let tw = cordis_template::TemplateWatcher::attach_with_options(Arc::clone(&watcher), cache, opts, Some(self.template_invalidation_listener(&watcher)));
      match lock(&self.inner.template_caches).get_mut(&cache_key) {
        Some(entry) => stale.extend(entry.watchers.insert(Arc::as_ptr(&watcher) as usize, tw)),
        None => stale.push(tw),
      }
    }
    stale.iter().for_each(cordis_template::TemplateWatcher::dispose);
  }
  fn template_invalidation_listener(&self, watcher: &Watcher) -> cordis_template::InvalidationListener {
    let (tx, overflow) = self.ensure_debounce_sender();
    let wptr = std::ptr::from_ref(watcher) as usize;
    let cached = lock(&self.inner.watches).iter().find(|(w, _, _)| Arc::as_ptr(w) as usize == wptr).and_then(|(_, r, _)| r.clone());
    let (raw_root, canonical_root) = Self::watcher_roots(watcher, cached.as_deref());
    Arc::new(move |inv| {
      let norm_path = Self::normalize_watch_path(&inv.path);
      let rel = norm_path.strip_prefix(&canonical_root).or_else(|_| norm_path.strip_prefix(&raw_root)).unwrap_or(&norm_path);
      let false = (rel.components().any(|c| c.as_os_str().to_str().is_some_and(crate::runtime::is_default_ignored_watch_dir))
        || (!Self::is_dir_recovery_kind(inv.kind) && inv.invalidated.is_empty() && !cordis_template::is_template_path(&inv.path)))
      else {
        return;
      };
      matches!(tx.try_send(Change::Template(inv.path, inv.kind)), Err(mpsc::error::TrySendError::Full(_))).then(|| overflow.store(true, Ordering::Release));
    })
  }
  fn template_compile_error(key: &Path, path: &Path, message: impl Into<String>) -> ReloadError {
    ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: key.to_string_lossy().into_owned(), path: path.to_string_lossy().into_owned(), message: message.into(), fiber_ids: Vec::new() }
  }
  fn seed_known_paths_in_dir(cache: &std::sync::RwLock<cordis_template::TemplateCache>, root: &Path) -> HashSet<PathBuf> {
    let Ok(canon_root) = std::fs::canonicalize(root) else { return HashSet::new() };
    let Ok(anchor) = cordis_fs::open_dir_nofollow(&canon_root) else { return HashSet::new() };
    let guard = cordis_core::lock::read(cache);
    let max_art = guard.max_artifacts();
    let mut out = HashSet::new();
    for (rel, full) in crate::runtime::collect_template_paths_in_dir(&canon_root, &anchor, max_art) {
      if guard.get_by_path(&rel).is_some() {
        out.insert(rel);
      } else if guard.get_by_path(&full).is_some() {
        out.insert(full);
      }
    }
    out
  }
  pub fn active_watchers(&self) -> Vec<Arc<Watcher>> {
    lock(&self.inner.watches).iter().map(|(w, _, _)| Arc::clone(w)).collect()
  }
  pub(crate) fn record_watch_fs(&self, fs: &Fs) {
    let mut slot = lock(&self.inner.watch_fs);
    if slot.is_none() {
      *slot = Some((fs.clone(), None));
    }
  }
  fn ensure_watch_fs(&self) -> Option<Fs> {
    let mut slot = lock(&self.inner.watch_fs);
    if let Some((ref fs, _)) = *slot {
      return Some(fs.clone());
    }
    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).ok()?;
    *slot = Some((fs.clone(), Some(guard)));
    Some(fs)
  }
  fn ensure_template_root_watched(&self, root_dir: &Path, canon_root: Option<&Path>) {
    let Some(canon_dir) = canon_root.map(Path::to_path_buf).or_else(|| cordis_fs::canonicalize_best_effort(root_dir)) else { return };
    if !canon_dir.is_dir() || self.is_dir_watched(&canon_dir) || tokio::runtime::Handle::try_current().is_err() {
      return;
    }
    if let Some(fs) = self.ensure_watch_fs()
      && let Ok(url) = Url::from_directory_path(&canon_dir)
    {
      let _ = self.watch_dir(&fs, url);
    }
  }
  fn on_template_cache_added(
    &self, cache: &Arc<std::sync::RwLock<cordis_template::TemplateCache>>, service: Option<Arc<cordis_template::TemplateService>>, root_dir: Option<PathBuf>, initial_paths: Vec<PathBuf>,
  ) {
    let (ckey, canon_root) = (Arc::as_ptr(cache) as usize, root_dir.as_deref().and_then(cordis_fs::canonicalize_best_effort));
    let seeded: HashSet<PathBuf> = if !initial_paths.is_empty() {
      initial_paths.into_iter().collect()
    } else if let Some(r) = canon_root.as_deref().or(root_dir.as_deref()) {
      Self::seed_known_paths_in_dir(cache, r)
    } else {
      HashSet::new()
    };
    let (needs_attach, root_updated, effective_root, effective_canon) = {
      let mut map = lock(&self.inner.template_caches);
      match map.get_mut(&ckey) {
        Some(e) => {
          let root_updated = e.root_dir.is_none() && root_dir.is_some();
          root_updated.then(|| e.canon_root = canon_root.clone());
          (e.root_dir, e.service) = (e.root_dir.take().or(root_dir), e.service.take().or(service));
          e.known_paths.extend(seeded);
          let z = e.registry_refs == 0 || root_updated;
          e.registry_refs = e.registry_refs.saturating_add(1);
          (z, root_updated, e.root_dir.clone(), e.canon_root.clone())
        }
        None => {
          let (r, c) = (root_dir.clone(), canon_root.clone());
          map.insert(ckey, TrackedTemplateCache::new(Arc::clone(cache), service, root_dir, canon_root, seeded, 1));
          (true, false, r, c)
        }
      }
    };
    if let Some(ref root) = effective_root {
      self.ensure_template_root_watched(root, effective_canon.as_deref());
    }
    let true = needs_attach else { return };
    let existing: HashSet<usize> = lock(&self.inner.template_caches).get(&ckey).map(|e| e.watchers.keys().copied().collect()).unwrap_or_default();
    let watchers: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().filter(|(w, _, _)| !existing.contains(&(Arc::as_ptr(w) as usize)) || root_updated).map(|(w, _, _)| Arc::clone(w)).collect();
    self.attach_template_watchers(watchers.into_iter().map(|w| (ckey, w, effective_root.clone(), Arc::clone(cache))));
  }
  fn prune_template_cache_watchers(inner: &Inner, ckey: usize, remove_fid: Option<u64>, dec_registry: bool) {
    let to_dispose = {
      let mut map = lock(&inner.template_caches);
      match map.get_mut(&ckey) {
        Some(e) => {
          _ = (remove_fid.and_then(|fid| e.child_disposables.remove(&fid)), dec_registry.then(|| e.registry_refs = e.registry_refs.saturating_sub(1)));
          if e.registry_refs == 0 && e.child_disposables.is_empty() { map.remove(&ckey).map(|e| e.watchers.into_values().collect::<Vec<_>>()).unwrap_or_default() } else { Vec::new() }
        }
        None => Vec::new(),
      }
    };
    to_dispose.iter().for_each(cordis_template::TemplateWatcher::dispose);
  }
  fn register_registry_service(&self, registry: &TemplateServiceRegistry, svc: Arc<cordis_template::TemplateService>) {
    let cache = svc.cache();
    let (root, paths) = registry.cache_info(&cache);
    self.on_template_cache_added(&cache, Some(svc), root, paths);
  }
  fn template_max_source_bytes(service: Option<&Arc<cordis_template::TemplateService>>) -> usize {
    service.map_or(cordis_template::DEFAULT_MAX_SOURCE_BYTES, |s| s.max_source_bytes())
  }
  fn template_scan_roots(root_dir: Option<&PathBuf>, fallback: &[PathBuf]) -> Vec<PathBuf> {
    root_dir.map_or_else(|| fallback.to_vec(), |r| vec![r.clone()])
  }
  pub fn bind_template_registry(&self, registry: &TemplateServiceRegistry) {
    let reg_key = registry.identity_key();
    let false = lock(&self.inner.template_registry_unsubs).contains_key(&reg_key) else { return };
    let (weak, reg_cb) = (Arc::downgrade(&self.inner), registry.clone());
    let (initial, unsub) = registry.subscribe(move |ev| {
      let Some(inner) = weak.upgrade() else { return };
      match ev {
        TemplateServiceEvent::Added(svc) => WasmHmr { inner }.register_registry_service(&reg_cb, svc),
        TemplateServiceEvent::Removed(svc) => Self::prune_template_cache_watchers(&inner, Arc::as_ptr(&svc.cache()) as usize, None, true),
      }
    });
    let mut unsubs = lock(&self.inner.template_registry_unsubs);
    let std::collections::hash_map::Entry::Vacant(v) = unsubs.entry(reg_key) else { return unsub() };
    v.insert(unsub);
    drop(unsubs);
    initial.into_iter().for_each(|svc| self.register_registry_service(registry, svc));
  }
  pub(super) fn attach_template_watcher_with_service(
    &self, watcher: Arc<Watcher>, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>, mut service: Option<Arc<cordis_template::TemplateService>>,
  ) {
    let (ckey, wkey) = (Arc::as_ptr(&cache) as usize, Arc::as_ptr(&watcher) as usize);
    let cached_root = lock(&self.inner.watches).iter().find(|(w, _, _)| Arc::as_ptr(w) as usize == wkey).and_then(|(_, r, _)| r.clone());
    let (_, watcher_canon) = Self::watcher_roots(&watcher, cached_root.as_deref());
    let seeded = Self::seed_known_paths_in_dir(&cache, &watcher_canon);
    let root_dir = {
      let mut map = lock(&self.inner.template_caches);
      let entry = map.entry(ckey).or_insert_with(|| TrackedTemplateCache::new(Arc::clone(&cache), service.take(), None, None, HashSet::new(), 0));
      entry.service.is_none().then(|| entry.service = service.take());
      entry.known_paths.extend(seeded);
      let false = entry.watchers.contains_key(&wkey) else { return };
      entry.root_dir.clone()
    };
    self.attach_template_watchers([(ckey, watcher, root_dir, cache)]);
  }
  pub fn attach_child_template_watchers<I: IntoIterator<Item = cordis_core::Fiber>>(&self, watcher: &Arc<Watcher>, children: I) -> usize {
    let (root_key, wkey, mut seen) =
      (self.inner.ctx.get_service::<cordis_template::TemplateService>().map(|svc| Arc::as_ptr(&svc.cache()) as usize), Arc::as_ptr(watcher) as usize, HashSet::<usize>::new());
    for fiber in children {
      let false = matches!(fiber.state(), cordis_core::FiberState::Disposed | cordis_core::FiberState::Unloading | cordis_core::FiberState::Failed) else { continue };
      let Some(fctx) = self.inner.ctx.fiber_context(&fiber) else { continue };
      let Some(svc) = fctx.get_service::<cordis_template::TemplateService>() else { continue };
      let (cache, fid) = (svc.cache(), fiber.id());
      let ckey = Arc::as_ptr(&cache) as usize;
      let false = root_key == Some(ckey) else { continue };
      let (has_watcher, has_child) = lock(&self.inner.template_caches).get(&ckey).map_or((false, false), |e| (e.watchers.contains_key(&wkey), e.child_disposables.contains_key(&fid)));
      (!has_watcher && seen.insert(ckey)).then(|| self.attach_template_watcher_with_service(Arc::clone(watcher), cache, Some(svc.into_inner())));
      if !has_child {
        let weak = Arc::downgrade(&self.inner);
        match fctx.on_dispose(move || {
          weak.upgrade().into_iter().for_each(|i| Self::prune_template_cache_watchers(&i, ckey, Some(fid), false));
          Ok(())
        }) {
          Ok(disp) => {
            let stale = if let Some(e) = lock(&self.inner.template_caches).get_mut(&ckey) { e.child_disposables.insert(fid, disp) } else { Some(disp) };
            stale.into_iter().for_each(|d| _ = d.dispose_sync());
          }
          Err(_) => Self::prune_template_cache_watchers(&self.inner, ckey, None, false),
        }
      }
    }
    seen.len()
  }
  fn resolve_anchored_read_target(
    norm_path: &Path, canon_path: Option<&Path>, raw_root_dir: Option<&Path>, canon_root_dir: Option<&Path>, watcher_roots: &[(PathBuf, PathBuf)],
  ) -> Option<(PathBuf, PathBuf)> {
    let strip = |p: &Path, base: &Path| p.strip_prefix(base).ok().filter(|r| !r.as_os_str().is_empty()).map(Path::to_path_buf);
    let try_pair = |raw: Option<&Path>, canon: &Path| {
      strip(norm_path, canon).or_else(|| raw.and_then(|r| strip(norm_path, r))).or_else(|| canon_path.and_then(|cp| strip(cp, canon))).map(|rel| (canon.to_path_buf(), rel))
    };
    if let Some(cr) = canon_root_dir { try_pair(raw_root_dir, cr) } else { watcher_roots.iter().find_map(|(raw, canon)| try_pair(Some(raw), canon)) }
  }
  fn resolve_cache_key(cache: &std::sync::RwLock<cordis_template::TemplateCache>, canon_path: Option<&Path>, root_dir: Option<&Path>, watcher_roots: &[(PathBuf, PathBuf)]) -> Option<PathBuf> {
    let cp = canon_path?;
    let false = (root_dir.is_none() && (cordis_core::lock::read(cache).get_by_path(cp).is_some() || watcher_roots.is_empty())) else { return Some(cp.to_path_buf()) };
    Self::strip_template_root(cp, root_dir, watcher_roots).filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf)
  }
  fn evict_removed_dir(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, canon_path: Option<&Path>, root_dir: Option<&Path>, watcher_roots: &[(PathBuf, PathBuf)], known: &mut HashSet<PathBuf>,
  ) {
    let Some(cp) = canon_path else { return };
    let rel_prefix = Self::strip_template_root(cp, root_dir, watcher_roots);
    let evicted: Vec<PathBuf> = known.iter().filter(|k| rel_prefix.is_some_and(|p| p.as_os_str().is_empty() || k.starts_with(p)) || k.starts_with(cp)).cloned().collect();
    let false = evicted.is_empty() else { return };
    let mut guard = cordis_core::lock::write(cache);
    evicted.into_iter().for_each(|k| _ = (guard.remove_path(&k), known.remove(&k)));
  }
  fn apply_template_read(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, service: Option<&Arc<cordis_template::TemplateService>>, key: PathBuf, full_path: &Path,
    read_res: Result<&str, (std::io::ErrorKind, &str)>, known: &mut HashSet<PathBuf>, errors: &mut Vec<ReloadError>,
  ) -> bool {
    match read_res {
      Ok(src) => match Self::reload_template_entry(cache, service, &key, src) {
        Ok(()) => _ = known.insert(key),
        Err(err) => errors.push(Self::template_compile_error(&key, full_path, err.to_string())),
      },
      Err((std::io::ErrorKind::NotFound, _)) => return true,
      Err((_, err)) => errors.push(Self::template_compile_error(&key, full_path, format!("failed to read template: {err}"))),
    }
    false
  }
  fn recovery_cache_key(cache: &std::sync::RwLock<cordis_template::TemplateCache>, root_dir: Option<&Path>, prev_known: &HashSet<PathBuf>, rel: &Path, full_path: &Path) -> PathBuf {
    if root_dir.is_none() && !prev_known.contains(rel) && (prev_known.contains(full_path) || cordis_core::lock::read(cache).get_by_path(full_path).is_some()) {
      full_path.to_path_buf()
    } else {
      rel.to_path_buf()
    }
  }
  fn restore_evicted_templates(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, service: Option<&Arc<cordis_template::TemplateService>>, root_dir: Option<&Path>, scan_roots: &[PathBuf],
    pre_evict_known: Option<&HashSet<PathBuf>>, known: &mut HashSet<PathBuf>, errors: &mut Vec<ReloadError>,
  ) {
    let (max_art, max_source_bytes) = (cordis_core::lock::read(cache).max_artifacts(), Self::template_max_source_bytes(service));
    let (mut disk_paths, mut any_scanned) = (HashSet::new(), false);
    for root in scan_roots {
      let Ok(canon_root) = std::fs::canonicalize(root) else { continue };
      let Ok(anchor) = cordis_fs::open_dir_nofollow(&canon_root) else { continue };
      any_scanned = true;
      for (rel, full_path) in crate::runtime::collect_template_paths_in_dir(&canon_root, &anchor, max_art) {
        let key = Self::recovery_cache_key(cache, root_dir, pre_evict_known.unwrap_or(known), &rel, &full_path);
        disk_paths.insert(rel.clone());
        disk_paths.insert(full_path.clone());
        let read_res = cordis_fs::read_bounded_string_in_dir(&anchor, &rel, &full_path, max_source_bytes).map_err(|e| (e.kind(), e.to_string()));
        let missing = Self::apply_template_read(cache, service, key, &full_path, read_res.as_deref().map_err(|(k, s)| (*k, s.as_str())), known, errors);
        if missing {
          _ = (disk_paths.remove(&rel), disk_paths.remove(&full_path));
        }
      }
    }
    if any_scanned {
      let stale: Vec<PathBuf> = known.iter().filter(|k| !disk_paths.contains(*k)).cloned().collect();
      if !stale.is_empty() {
        let mut guard = cordis_core::lock::write(cache);
        stale.into_iter().for_each(|k| _ = (guard.remove_path(&k), known.remove(&k)));
      }
    }
  }
  pub async fn reload_template_paths(&self, events: &[(PathBuf, cordis_fs::WatchEventKind)]) -> (bool, Vec<ReloadError>) {
    let roots: Vec<(PathBuf, PathBuf)> = lock(&self.inner.watches).iter().map(|(w, cached, _)| Self::watcher_roots(w, cached.as_deref())).collect();
    let caches = self.snapshot_template_caches();
    let false = (caches.is_empty() || events.is_empty()) else { return (false, Vec::new()) };
    let mut raw_seen: cordis_integrity::FxHashSet<(&Path, cordis_fs::WatchEventKind)> = cordis_integrity::FxHashSet::with_capacity_and_hasher(events.len().min(64), Default::default());
    let events_owned: Vec<(PathBuf, cordis_fs::WatchEventKind)> = events.iter().filter(|(p, k)| raw_seen.insert((p.as_path(), *k))).cloned().collect();
    let (updated, outcome) = tokio::task::spawn_blocking(move || {
      let (mut out, mut any_touched, mut errors, watcher_scan_roots) = (Vec::with_capacity(caches.len()), false, Vec::new(), roots.iter().map(|(_, c)| c.clone()).collect::<Vec<_>>());
      let cap = events_owned.len().min(64);
      let (mut canon_cache, mut seen_events, mut prepared) =
        (cordis_integrity::FxHashMap::with_capacity_and_hasher(cap, Default::default()), cordis_integrity::FxHashSet::with_capacity_and_hasher(cap, Default::default()), Vec::with_capacity(cap));
      for (path, kind) in events_owned {
        let norm_path = Self::normalize_watch_path(&path);
        if seen_events.insert((norm_path.clone(), kind)) {
          let canon_path = canon_cache.entry(norm_path.clone()).or_insert_with(|| cordis_fs::canonicalize_best_effort(&path)).clone();
          let is_tpl = cordis_template::is_template_path(&norm_path);
          prepared.push((path, norm_path, canon_path, kind, is_tpl));
        }
      }
      type IoErrInfo = (std::io::ErrorKind, String);
      let mut anchor_cache: cordis_integrity::FxHashMap<PathBuf, Result<cordis_fs::CapDir, IoErrInfo>> = Default::default();
      let mut source_cache: cordis_integrity::FxHashMap<(usize, PathBuf, PathBuf, usize), Result<String, IoErrInfo>> = Default::default();
      for (ckey, cache, service, root_dir, canon_root, mut known) in caches {
        let (mut touched, mut needs_dir_recovery, mut pre_evict_known, raw_root, canon_root) =
          (false, false, None::<HashSet<PathBuf>>, root_dir.as_deref().map(Self::normalize_watch_path), canon_root.or_else(|| root_dir.as_deref().and_then(cordis_fs::canonicalize_best_effort)));
        let root_ref = canon_root.as_deref();
        let false = (root_dir.is_some() && root_ref.is_none()) else { continue };
        let max_source_bytes = Self::template_max_source_bytes(service.as_ref());
        for (ev_idx, (path, norm_path, canon_path, kind, is_tpl)) in prepared.iter().enumerate() {
          if Self::is_dir_recovery_kind(*kind) && root_ref.map_or_else(|| canon_path.is_some(), |cr| canon_path.as_deref().is_some_and(|cp| cp.starts_with(cr))) {
            if root_dir.is_none() && pre_evict_known.is_none() {
              pre_evict_known = Some(known.clone());
            }
            Self::evict_removed_dir(&cache, canon_path.as_deref(), root_ref, &roots, &mut known);
            (needs_dir_recovery, touched) = (true, true);
            let true = *is_tpl else { continue };
          }
          let Some(key) = Self::resolve_cache_key(&cache, canon_path.as_deref(), root_ref, &roots) else { continue };
          let Some((anchor_root, rel_path)) = Self::resolve_anchored_read_target(norm_path, canon_path.as_deref(), raw_root.as_deref(), root_ref, &roots) else { continue };
          touched = true;
          let read_res = source_cache.entry((ev_idx, anchor_root.clone(), rel_path.clone(), max_source_bytes)).or_insert_with(|| {
            let anchor = anchor_cache.entry(anchor_root.clone()).or_insert_with(|| cordis_fs::open_dir_nofollow(&anchor_root).map_err(|e| (e.kind(), e.to_string())));
            match anchor {
              Ok(dir) => cordis_fs::read_bounded_string_in_dir(dir, &rel_path, path, max_source_bytes).map_err(|e| (e.kind(), e.to_string())),
              Err(err) => Err(err.clone()),
            }
          });
          if Self::apply_template_read(&cache, service.as_ref(), key.clone(), path, read_res.as_deref().map_err(|(k, s)| (*k, s.as_str())), &mut known, &mut errors) {
            _ = (cordis_core::lock::write(&cache).remove_path(&key), known.remove(&key));
          }
        }
        needs_dir_recovery.then(|| {
          Self::restore_evicted_templates(
            &cache,
            service.as_ref(),
            root_dir.as_deref(),
            &Self::template_scan_roots(root_dir.as_ref(), &watcher_scan_roots),
            pre_evict_known.as_ref(),
            &mut known,
            &mut errors,
          );
        });
        touched.then(|| _ = (any_touched = true, out.push((ckey, known))));
      }
      (out, (any_touched, errors))
    })
    .await
    .unwrap_or_default();
    self.apply_updated_template_known(updated);
    outcome
  }
  pub async fn rescan_all_template_caches(&self) -> Vec<ReloadError> {
    let roots: Vec<PathBuf> = lock(&self.inner.watches).iter().map(|(w, cached, _)| Self::watcher_roots(w, cached.as_deref()).1).collect();
    let caches = self.snapshot_template_caches();
    let false = caches.is_empty() else { return Vec::new() };
    let (updated, errors) = tokio::task::spawn_blocking(move || {
      let mut all_errors = Vec::new();
      let updated = caches
        .into_iter()
        .map(|(ckey, cache, service, root_dir, _, prev_known)| {
          let scan_roots = Self::template_scan_roots(root_dir.as_ref(), &roots);
          let (max_art, max_source_bytes, mut root_failed, mut disk_files, mut disk_set, mut known_ok) =
            (cordis_core::lock::read(&cache).max_artifacts(), Self::template_max_source_bytes(service.as_ref()), false, Vec::new(), HashSet::new(), HashSet::new());
          for root in &scan_roots {
            let (loaded, read_errs) = crate::runtime::read_templates_under_dir(root, max_art, max_source_bytes);
            for (rel, full_path, err) in read_errs {
              let is_root = rel.as_os_str().is_empty();
              if is_root {
                root_failed = true;
              }
              if err.kind() != std::io::ErrorKind::NotFound {
                let key = if is_root { rel } else { Self::recovery_cache_key(&cache, root_dir.as_deref(), &prev_known, &rel, &full_path) };
                all_errors.push(Self::template_compile_error(&key, &full_path, format!("failed to read template: {err}")));
                if !is_root {
                  if prev_known.contains(&key) {
                    known_ok.insert(key.clone());
                  }
                  disk_set.insert(key);
                }
              }
            }
            for (rel, full_path, src) in loaded {
              let key = Self::recovery_cache_key(&cache, root_dir.as_deref(), &prev_known, &rel, &full_path);
              disk_set.insert(key.clone()).then(|| disk_files.push((key, full_path, src)));
            }
          }
          if !root_failed {
            let mut w = cordis_core::lock::write(&cache);
            prev_known.iter().filter(|old| !disk_set.contains(*old)).for_each(|old| _ = w.remove_path(old));
          }
          for (rel, full_path, src) in disk_files {
            match Self::reload_template_entry(&cache, service.as_ref(), &rel, &src) {
              Ok(()) => _ = known_ok.insert(rel),
              Err(err) => {
                if prev_known.contains(&rel) {
                  known_ok.insert(rel.clone());
                }
                all_errors.push(Self::template_compile_error(&rel, &full_path, err.to_string()));
              }
            }
          }
          if root_failed {
            known_ok.extend(prev_known);
          }
          (ckey, known_ok)
        })
        .collect();
      (updated, all_errors)
    })
    .await
    .unwrap_or_default();
    self.apply_updated_template_known(updated);
    errors.iter().cloned().for_each(|error| _ = self.publish_event(ReloadEvent::Failed { path: error.path.clone(), error }));
    errors
  }
}

impl WasmHmr {
  fn prune_watcher(&self, watcher: &Arc<Watcher>) {
    let removed: Vec<_> = {
      let mut watches = lock(&self.inner.watches);
      let mut out = Vec::new();
      let mut i = 0;
      while i < watches.len() {
        if Arc::ptr_eq(&watches[i].0, watcher) {
          out.push(watches.swap_remove(i));
        } else {
          i += 1;
        }
      }
      out
    };
    #[cfg(feature = "template")]
    {
      let wkey = Arc::as_ptr(watcher) as usize;
      let stale: Vec<_> = lock(&self.inner.template_caches).values_mut().filter_map(|e| e.watchers.remove(&wkey)).collect();
      stale.iter().for_each(cordis_template::TemplateWatcher::dispose);
    }
    removed.into_iter().for_each(|(w, _, u)| _ = (u(), w.dispose()));
    watcher.dispose();
  }
  async fn wait_ready_and_prune(&self, watchers: Vec<Arc<Watcher>>) -> Vec<Arc<Watcher>> {
    let mut ready = Vec::with_capacity(watchers.len());
    for watcher in watchers {
      if watcher.wait_ready().await.is_ok() && !watcher.is_closed() {
        ready.push(watcher);
      } else {
        self.prune_watcher(&watcher);
      }
    }
    ready
  }
  #[cfg(any(feature = "builder", feature = "template"))]
  pub(crate) async fn wait_covering_watchers_ready(&self, canon_dir: &Path) -> Vec<Arc<Watcher>> {
    let covering: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().filter(|(_, root, _)| root.as_deref().is_some_and(|r| canon_dir.starts_with(r))).map(|(w, _, _)| Arc::clone(w)).collect();
    self.wait_ready_and_prune(covering).await
  }
  pub async fn wait_watchers_ready(&self) -> Vec<Arc<Watcher>> {
    let watchers: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().map(|(w, _, _)| Arc::clone(w)).collect();
    self.wait_ready_and_prune(watchers).await
  }
}

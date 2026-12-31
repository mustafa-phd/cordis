use super::*;
#[cfg(feature = "template")]
use std::borrow::Cow;

#[cfg(feature = "template")]
struct TemplateTaskGuard(Arc<tokio::sync::watch::Sender<usize>>);
#[cfg(feature = "template")]
impl TemplateTaskGuard {
  fn acquire(tx: &Arc<tokio::sync::watch::Sender<usize>>) -> Self {
    tx.send_modify(|n| *n = n.saturating_add(1));
    Self(Arc::clone(tx))
  }
}
#[cfg(feature = "template")]
impl Drop for TemplateTaskGuard {
  fn drop(&mut self) {
    self.0.send_modify(|n| *n = n.saturating_sub(1));
  }
}

#[cfg(feature = "template")]
impl WasmHmr {
  pub(super) fn watcher_roots(watcher: &Watcher, cached_canon: Option<&Path>) -> (Arc<Path>, Arc<Path>) {
    let fp = watcher.url().to_file_path();
    let raw_buf = fp.as_ref().map_or_else(|()| PathBuf::from(watcher.url().path()), Clone::clone);
    let raw: Arc<Path> = Arc::from(Self::normalize_watch_path_cow(&raw_buf).as_ref());
    let canon = cached_canon.filter(|_| fp.is_ok()).map_or_else(|| Arc::clone(&raw), |c| Arc::from(Self::normalize_watch_path_cow(c).as_ref()));
    (raw, canon)
  }
  fn normalize_watch_path_cow(path: &Path) -> Cow<'_, Path> {
    if path.components().any(|c| matches!(c, std::path::Component::CurDir)) {
      Cow::Owned(path.components().filter(|c| !matches!(c, std::path::Component::CurDir)).collect())
    } else {
      Cow::Borrowed(path)
    }
  }
  fn is_dir_recovery_kind(kind: cordis_fs::WatchEventKind) -> bool {
    matches!(kind, cordis_fs::WatchEventKind::CreateDir | cordis_fs::WatchEventKind::RemoveDir | cordis_fs::WatchEventKind::RenameDir | cordis_fs::WatchEventKind::Any)
  }
  fn strip_template_root<'a>(cp: &'a Path, root_dir: Option<&Path>, watcher_roots: &[(Arc<Path>, Arc<Path>)]) -> Option<&'a Path> {
    root_dir.map_or_else(|| watcher_roots.iter().find_map(|(_, c)| cp.strip_prefix(c.as_ref()).ok()), |cr| cp.strip_prefix(cr).ok())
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
    lock(&self.inner.template_caches).iter().map(|(&key, e)| TemplateCacheSnapshot { key, meta: e.meta.clone() }).collect()
  }
  fn apply_updated_template_known(&self, updated: Vec<(usize, Arc<HashSet<PathBuf>>)>) {
    if updated.is_empty() {
      return;
    }
    let mut map = lock(&self.inner.template_caches);
    updated.into_iter().for_each(|(ckey, known)| _ = map.get_mut(&ckey).map(|e| e.meta.known_paths = known));
  }
  pub(super) fn attach_template_watchers(&self, items: impl IntoIterator<Item = (usize, Arc<Watcher>, Option<Arc<Path>>, Arc<std::sync::RwLock<cordis_template::TemplateCache>>)>) {
    let mut stale = Vec::new();
    for (cache_key, watcher, root_dir, cache) in items {
      let opts = cordis_template::TemplateWatchOptions { root_dir: root_dir.map(|r| r.to_path_buf()), eviction: cordis_template::TemplateWatchEviction::OnRemoveOnly, debounce_ms: None };
      let tw = cordis_template::TemplateWatcher::attach_with_options(Arc::clone(&watcher), cache, opts, Some(self.template_invalidation_listener(&watcher)));
      match lock(&self.inner.template_caches).get_mut(&cache_key) {
        Some(entry) => stale.extend(entry.watchers.insert(Arc::as_ptr(&watcher) as usize, tw)),
        None => stale.push(tw),
      }
    }
    stale.iter().for_each(cordis_template::TemplateWatcher::dispose);
  }
  fn template_invalidation_listener(&self, watcher: &Watcher) -> cordis_template::InvalidationListener {
    let Ok((tx, overflow)) = self.ensure_debounce_sender() else { return Arc::new(|_| {}) };
    let wptr = std::ptr::from_ref(watcher) as usize;
    let (raw_root, canonical_root) = lock(&self.inner.watches)
      .iter()
      .find(|e| Arc::as_ptr(&e.watcher) as usize == wptr)
      .map_or_else(|| Self::watcher_roots(watcher, None), |e| (Arc::clone(&e.raw_root), Arc::clone(&e.norm_canon_root)));
    Arc::new(move |inv| {
      let norm_path = Self::normalize_watch_path_cow(&inv.path);
      let rel = norm_path.strip_prefix(canonical_root.as_ref()).or_else(|_| norm_path.strip_prefix(raw_root.as_ref())).unwrap_or(norm_path.as_ref());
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
  fn seed_known_paths_in_dir(cache: &std::sync::RwLock<cordis_template::TemplateCache>, root: &Path, already_canon: bool) -> HashSet<PathBuf> {
    let canon_owned;
    let canon_root = if already_canon {
      root
    } else {
      let Ok(c) = std::fs::canonicalize(root) else { return HashSet::new() };
      canon_owned = c;
      canon_owned.as_path()
    };
    let Ok(anchor) = cordis_fs::open_dir_nofollow(canon_root) else { return HashSet::new() };
    let guard = cordis_core::lock::read(cache);
    let max_art = guard.max_artifacts();
    let mut out = HashSet::new();
    for (rel, full) in crate::runtime::collect_template_paths_in_dir(canon_root, &anchor, max_art) {
      if guard.get_by_path(&rel).is_some() {
        out.insert(rel);
      } else if guard.get_by_path(&full).is_some() {
        out.insert(full);
      }
    }
    out
  }
  pub fn active_watchers(&self) -> Vec<Arc<Watcher>> {
    lock(&self.inner.watches).iter().map(|e| Arc::clone(&e.watcher)).collect()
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
  fn track_template_task(&self, handle: tokio::task::AbortHandle) {
    let mut tasks = lock(&self.inner.pending_template_tasks);
    if tasks.0 {
      handle.abort();
      return;
    }
    tasks.1.retain(|h| !h.is_finished());
    tasks.1.push(handle);
  }
  async fn drain_pending_template_tasks(&self) {
    let mut rx = self.inner.active_template_tasks.subscribe();
    let _ = rx.wait_for(|&n| n == 0).await;
  }
  async fn ensure_template_root_watched_async(&self, canon_dir: &Path) {
    if lock(&self.inner.pending_template_tasks).0 || self.is_dir_watched(canon_dir) {
      return;
    }
    if let Some(fs) = self.ensure_watch_fs()
      && let Ok(url) = Url::from_directory_path(canon_dir)
    {
      let _ = self.watch_dir_async(&fs, url).await;
    }
  }
  fn schedule_seed_known_paths(&self, ckey: usize, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>, dir: PathBuf, already_canon: bool) {
    let inner = Arc::clone(&self.inner);
    let task = move || {
      let seeded = Self::seed_known_paths_in_dir(&cache, &dir, already_canon);
      if !seeded.is_empty()
        && let Some(e) = lock(&inner.template_caches).get_mut(&ckey)
      {
        Arc::make_mut(&mut e.meta.known_paths).extend(seeded);
      }
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
      if lock(&self.inner.pending_template_tasks).0 {
        return;
      }
      let guard = TemplateTaskGuard::acquire(&self.inner.active_template_tasks);
      let jh = handle.spawn_blocking(move || {
        let _guard = guard;
        task();
      });
      self.track_template_task(jh.abort_handle());
    } else {
      task();
    }
  }
  fn on_template_cache_added(
    &self, cache: &Arc<std::sync::RwLock<cordis_template::TemplateCache>>, service: Option<Arc<cordis_template::TemplateService>>, root_dir: Option<PathBuf>, initial_paths: Vec<PathBuf>,
  ) {
    let ckey = Arc::as_ptr(cache) as usize;
    let norm_root_dir: Option<Arc<Path>> = root_dir.as_deref().map(|r| Arc::from(Self::normalize_watch_path_cow(r).as_ref()));
    let root_arc: Option<Arc<Path>> = root_dir.map(Arc::from);
    let needs_seed = initial_paths.is_empty();
    let seeded: HashSet<PathBuf> = initial_paths.into_iter().collect();
    let (needs_attach, root_updated, effective_root) = {
      let mut map = lock(&self.inner.template_caches);
      match map.get_mut(&ckey) {
        Some(e) => {
          let root_updated = e.meta.root_dir.is_none() && root_arc.is_some();
          if root_updated {
            (e.meta.norm_root_dir, e.meta.canon_root) = (norm_root_dir, None);
          }
          (e.meta.root_dir, e.meta.service) = (e.meta.root_dir.take().or(root_arc), e.meta.service.take().or(service));
          if !seeded.is_empty() {
            Arc::make_mut(&mut e.meta.known_paths).extend(seeded);
          }
          let z = e.registry_refs == 0 || root_updated;
          e.registry_refs = e.registry_refs.saturating_add(1);
          (z, root_updated, e.meta.root_dir.clone())
        }
        None => {
          let r = root_arc.clone();
          map.insert(ckey, TrackedTemplateCache::new(TemplateCacheMeta { cache: Arc::clone(cache), service, root_dir: root_arc, norm_root_dir, canon_root: None, known_paths: Arc::new(seeded) }, 1));
          (true, false, r)
        }
      }
    };
    if let Some(ref root) = effective_root {
      let weak = Arc::downgrade(&self.inner);
      let cache = Arc::clone(cache);
      let root = Arc::clone(root);
      let compute_root = move || {
        let canon = std::fs::canonicalize(root.as_ref()).ok().map(Arc::<Path>::from);
        let watch_dir = canon.as_deref().map(Path::to_path_buf).or_else(|| cordis_fs::canonicalize_best_effort(root.as_ref())).filter(|p| p.is_dir());
        let seeded = if needs_seed { Self::seed_known_paths_in_dir(&cache, canon.as_deref().unwrap_or(root.as_ref()), canon.is_some()) } else { HashSet::new() };
        (root, canon, watch_dir, seeded)
      };
      let apply_root = move |inner: &Inner, root: &Path, canon: &Option<Arc<Path>>, seeded: HashSet<PathBuf>| -> bool {
        let mut map = lock(&inner.template_caches);
        if let Some(e) = map.get_mut(&ckey) {
          if canon.is_some() && e.meta.root_dir.as_deref() == Some(root) {
            e.meta.canon_root = canon.clone();
          }
          if !seeded.is_empty() {
            Arc::make_mut(&mut e.meta.known_paths).extend(seeded);
          }
          true
        } else {
          false
        }
      };
      if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if !lock(&self.inner.pending_template_tasks).0 {
          let guard = TemplateTaskGuard::acquire(&self.inner.active_template_tasks);
          let blocking = handle.spawn_blocking(compute_root);
          let jh = handle.spawn(async move {
            let _guard = guard;
            let Ok((root, canon, watch_dir, seeded)) = blocking.await else { return };
            let Some(inner) = weak.upgrade() else { return };
            if lock(&inner.pending_template_tasks).0 {
              return;
            }
            if apply_root(&inner, root.as_ref(), &canon, seeded)
              && let Some(dir) = watch_dir
            {
              WasmHmr { inner }.ensure_template_root_watched_async(&dir).await;
            }
          });
          self.track_template_task(jh.abort_handle());
        }
      } else {
        let (root, canon, _watch_dir, seeded) = compute_root();
        if let Some(inner) = weak.upgrade() {
          let _ = apply_root(&inner, root.as_ref(), &canon, seeded);
        }
      }
    }
    let true = needs_attach else { return };
    let existing: HashSet<usize> = lock(&self.inner.template_caches).get(&ckey).map_or_default(|e| e.watchers.keys().copied().collect());
    let watchers: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().filter(|e| !existing.contains(&(Arc::as_ptr(&e.watcher) as usize)) || root_updated).map(|e| Arc::clone(&e.watcher)).collect();
    self.attach_template_watchers(watchers.into_iter().map(|w| (ckey, w, effective_root.clone(), Arc::clone(cache))));
  }
  fn prune_template_cache_watchers(inner: &Inner, ckey: usize, remove_fid: Option<u64>, dec_registry: bool) {
    let to_dispose = {
      let mut map = lock(&inner.template_caches);
      match map.get_mut(&ckey) {
        Some(e) => {
          _ = (remove_fid.and_then(|fid| e.child_disposables.remove(&fid)), dec_registry.then(|| e.registry_refs = e.registry_refs.saturating_sub(1)));
          if e.registry_refs == 0 && e.child_disposables.is_empty() { map.remove(&ckey).map_or_default(|e| e.watchers.into_values().collect::<Vec<_>>()) } else { Vec::new() }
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
    let (watcher_canon, already_canon) = lock(&self.inner.watches)
      .iter()
      .find(|e| Arc::as_ptr(&e.watcher) as usize == wkey)
      .map_or_else(|| (Self::watcher_roots(&watcher, None).1, false), |e| (Arc::clone(&e.norm_canon_root), e.canon_root.is_some()));
    let root_dir = {
      let mut map = lock(&self.inner.template_caches);
      let entry = map.entry(ckey).or_insert_with(|| {
        TrackedTemplateCache::new(
          TemplateCacheMeta { cache: Arc::clone(&cache), service: service.take(), root_dir: None, norm_root_dir: None, canon_root: None, known_paths: Arc::new(HashSet::new()) },
          0,
        )
      });
      entry.meta.service.is_none().then(|| entry.meta.service = service.take());
      let false = entry.watchers.contains_key(&wkey) else {
        drop(map);
        self.schedule_seed_known_paths(ckey, cache, watcher_canon.to_path_buf(), already_canon);
        return;
      };
      entry.meta.root_dir.clone()
    };
    self.schedule_seed_known_paths(ckey, Arc::clone(&cache), watcher_canon.to_path_buf(), already_canon);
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
  fn resolve_anchored_read_target<'a>(
    norm_path: &'a Path, canon_path: Option<&'a Path>, raw_root_dir: Option<&Path>, canon_root_dir: Option<&'a Path>, watcher_roots: &'a [(Arc<Path>, Arc<Path>)],
  ) -> Option<(&'a Path, &'a Path)> {
    let strip = |p: &'a Path, base: &Path| p.strip_prefix(base).ok().filter(|r| !r.as_os_str().is_empty());
    let try_pair =
      |raw: Option<&Path>, canon: &'a Path| strip(norm_path, canon).or_else(|| raw.and_then(|r| strip(norm_path, r))).or_else(|| canon_path.and_then(|cp| strip(cp, canon))).map(|rel| (canon, rel));
    if let Some(cr) = canon_root_dir { try_pair(raw_root_dir, cr) } else { watcher_roots.iter().find_map(|(raw, canon)| try_pair(Some(raw.as_ref()), canon.as_ref())) }
  }
  fn resolve_cache_key<'a>(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, canon_path: Option<&'a Path>, root_dir: Option<&Path>, watcher_roots: &[(Arc<Path>, Arc<Path>)],
  ) -> Option<&'a Path> {
    let cp = canon_path?;
    let false = (root_dir.is_none() && (cordis_core::lock::read(cache).get_by_path(cp).is_some() || watcher_roots.is_empty())) else { return Some(cp) };
    Self::strip_template_root(cp, root_dir, watcher_roots).filter(|p| !p.as_os_str().is_empty())
  }
  fn evict_removed_dir(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, canon_path: Option<&Path>, root_dir: Option<&Path>, watcher_roots: &[(Arc<Path>, Arc<Path>)], known: &mut (Arc<HashSet<PathBuf>>, bool),
  ) {
    let Some(cp) = canon_path else { return };
    let rel_prefix = Self::strip_template_root(cp, root_dir, watcher_roots);
    let evicted: Vec<PathBuf> = known.0.iter().filter(|k| rel_prefix.is_some_and(|p| p.as_os_str().is_empty() || k.starts_with(p)) || k.starts_with(cp)).cloned().collect();
    let false = evicted.is_empty() else { return };
    let mut guard = cordis_core::lock::write(cache);
    let known_mut = Arc::make_mut(&mut known.0);
    known.1 = true;
    evicted.into_iter().for_each(|k| _ = (guard.remove_path(&k), known_mut.remove(&k)));
  }
  fn apply_template_read(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, service: Option<&Arc<cordis_template::TemplateService>>, key: &Path, full_path: &Path,
    read_res: Result<&str, (std::io::ErrorKind, &str)>, known: &mut (Arc<HashSet<PathBuf>>, bool), errors: &mut Vec<ReloadError>,
  ) -> bool {
    match read_res {
      Ok(src) => match Self::reload_template_entry(cache, service, key, src) {
        Ok(()) => {
          if !known.0.contains(key) {
            Arc::make_mut(&mut known.0).insert(key.to_path_buf());
            known.1 = true;
          }
        }
        Err(err) => errors.push(Self::template_compile_error(key, full_path, err.to_string())),
      },
      Err((std::io::ErrorKind::NotFound, _)) => return true,
      Err((_, err)) => errors.push(Self::template_compile_error(key, full_path, format!("failed to read template: {err}"))),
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
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, service: Option<&Arc<cordis_template::TemplateService>>, root_dir: Option<&Path>, scan_roots: &[Arc<Path>],
    pre_evict_known: Option<&HashSet<PathBuf>>, known: &mut (Arc<HashSet<PathBuf>>, bool), errors: &mut Vec<ReloadError>,
  ) {
    let (max_art, max_source_bytes) = (cordis_core::lock::read(cache).max_artifacts(), Self::template_max_source_bytes(service));
    let (mut disk_paths, mut any_scanned) = (HashSet::new(), false);
    for raw_root in scan_roots {
      let resolved = std::fs::canonicalize(raw_root).ok().or_else(|| cordis_fs::canonicalize_best_effort(raw_root)).unwrap_or_else(|| raw_root.to_path_buf());
      let Ok(anchor) = cordis_fs::open_dir_nofollow(&resolved) else { continue };
      any_scanned = true;
      for (rel, full_path) in crate::runtime::collect_template_paths_in_dir(&resolved, &anchor, max_art) {
        let key = Self::recovery_cache_key(cache, root_dir, pre_evict_known.unwrap_or(known.0.as_ref()), &rel, &full_path);
        disk_paths.insert(rel.clone());
        disk_paths.insert(full_path.clone());
        let read_res = cordis_fs::read_bounded_string_in_dir(&anchor, &rel, &full_path, max_source_bytes).map_err(|e| (e.kind(), e.to_string()));
        let missing = Self::apply_template_read(cache, service, &key, &full_path, read_res.as_deref().map_err(|(k, s)| (*k, s.as_str())), known, errors);
        if missing {
          _ = (disk_paths.remove(&rel), disk_paths.remove(&full_path));
        }
      }
    }
    if any_scanned {
      let stale: Vec<PathBuf> = known.0.iter().filter(|k| !disk_paths.contains(*k)).cloned().collect();
      if !stale.is_empty() {
        let mut guard = cordis_core::lock::write(cache);
        let known_mut = Arc::make_mut(&mut known.0);
        known.1 = true;
        stale.into_iter().for_each(|k| _ = (guard.remove_path(&k), known_mut.remove(&k)));
      }
    }
  }
  pub async fn reload_template_paths(&self, events: &[(PathBuf, cordis_fs::WatchEventKind)]) -> (bool, Vec<ReloadError>) {
    self.drain_pending_template_tasks().await;
    let roots: Vec<(Arc<Path>, Arc<Path>)> = lock(&self.inner.watches).iter().map(|e| (Arc::clone(&e.raw_root), Arc::clone(&e.norm_canon_root))).collect();
    let caches = self.snapshot_template_caches();
    let false = (caches.is_empty() || events.is_empty()) else { return (false, Vec::new()) };
    let cap = events.len().min(64);
    let mut raw_seen: cordis_integrity::FxHashSet<(&Path, cordis_fs::WatchEventKind)> = cordis_integrity::FxHashSet::with_capacity_and_hasher(cap, Default::default());
    let mut norm_seen: cordis_integrity::FxHashSet<(PathBuf, cordis_fs::WatchEventKind)> = cordis_integrity::FxHashSet::default();
    let mut events_owned: Vec<(PathBuf, cordis_fs::WatchEventKind)> = Vec::with_capacity(cap);
    for (p, k) in events {
      if !raw_seen.insert((p.as_path(), *k)) {
        continue;
      }
      match Self::normalize_watch_path_cow(p) {
        Cow::Borrowed(_) => {
          if norm_seen.is_empty() || !norm_seen.contains(&(p.clone(), *k)) {
            events_owned.push((p.clone(), *k));
          }
        }
        Cow::Owned(norm) => {
          if !raw_seen.contains(&(norm.as_path(), *k)) && norm_seen.insert((norm.clone(), *k)) {
            events_owned.push((norm, *k));
          }
        }
      }
    }
    let (updated, outcome) = tokio::task::spawn_blocking(move || {
      let (mut out, mut any_touched, mut errors) = (Vec::new(), false, Vec::new());
      let watcher_scan_roots: Vec<Arc<Path>> = roots.iter().map(|(_, c)| Arc::clone(c)).collect();
      let mut canon_cache: cordis_integrity::FxHashMap<&Path, Option<PathBuf>> = cordis_integrity::FxHashMap::with_capacity_and_hasher(events_owned.len(), Default::default());
      for (path, _) in &events_owned {
        canon_cache.entry(path.as_path()).or_insert_with(|| cordis_fs::canonicalize_best_effort(path));
      }
      #[derive(Clone, Copy)]
      struct PreparedTemplateEvent<'a> {
        norm_path: &'a Path,
        canon_path: Option<&'a Path>,
        kind: cordis_fs::WatchEventKind,
        is_tpl: bool,
      }
      #[derive(PartialEq, Eq, Hash)]
      struct TemplateSourceCacheKey<'a> {
        ev_idx: usize,
        anchor_root: &'a Path,
        rel_path: &'a Path,
        max_source_bytes: usize,
      }
      let prepared: Vec<PreparedTemplateEvent<'_>> = events_owned
        .iter()
        .map(|(path, kind)| PreparedTemplateEvent {
          norm_path: path.as_path(),
          canon_path: canon_cache.get(path.as_path()).and_then(|c| c.as_deref()),
          kind: *kind,
          is_tpl: cordis_template::is_template_path(path),
        })
        .collect();
      type IoErrInfo = (std::io::ErrorKind, String);
      let mut anchor_cache: cordis_integrity::FxHashMap<&Path, Result<cordis_fs::CapDir, IoErrInfo>> = Default::default();
      let mut source_cache: cordis_integrity::FxHashMap<TemplateSourceCacheKey<'_>, Result<String, IoErrInfo>> = Default::default();
      let caches: Vec<_> = caches
        .into_iter()
        .map(|mut snap| {
          snap.meta.canon_root = snap.meta.root_dir.as_deref().and_then(|r| std::fs::canonicalize(r).ok().or_else(|| cordis_fs::canonicalize_best_effort(r))).map(Arc::from).or(snap.meta.canon_root);
          snap
        })
        .collect();
      for TemplateCacheSnapshot { key: ckey, meta: TemplateCacheMeta { cache, service, root_dir, norm_root_dir, canon_root, known_paths: known } } in &caches {
        let root_ref = canon_root.as_deref();
        let false = (root_dir.is_some() && root_ref.is_none()) else { continue };
        let (mut known_state, mut touched, mut needs_dir_recovery, mut pre_evict_known) = ((Arc::clone(known), false), false, false, None::<Arc<HashSet<PathBuf>>>);
        let max_source_bytes = Self::template_max_source_bytes(service.as_ref());
        for (ev_idx, &PreparedTemplateEvent { norm_path, canon_path, kind, is_tpl }) in prepared.iter().enumerate() {
          if Self::is_dir_recovery_kind(kind) && root_ref.map_or_else(|| canon_path.is_some(), |cr| canon_path.is_some_and(|cp| cp.starts_with(cr))) {
            if root_dir.is_none() && pre_evict_known.is_none() {
              pre_evict_known = Some(Arc::clone(&known_state.0));
            }
            Self::evict_removed_dir(cache, canon_path, root_ref, &roots, &mut known_state);
            (needs_dir_recovery, touched) = (true, true);
            let true = is_tpl else { continue };
          }
          let Some(key) = Self::resolve_cache_key(cache, canon_path, root_ref, &roots) else { continue };
          let Some((anchor_root, rel_path)) = Self::resolve_anchored_read_target(norm_path, canon_path, norm_root_dir.as_deref(), root_ref, &roots) else { continue };
          touched = true;
          let read_res = source_cache.entry(TemplateSourceCacheKey { ev_idx, anchor_root, rel_path, max_source_bytes }).or_insert_with(|| {
            let anchor = anchor_cache.entry(anchor_root).or_insert_with(|| cordis_fs::open_dir_nofollow(anchor_root).map_err(|e| (e.kind(), e.to_string())));
            match anchor {
              Ok(dir) => cordis_fs::read_bounded_string_in_dir(dir, rel_path, norm_path, max_source_bytes).map_err(|e| (e.kind(), e.to_string())),
              Err(err) => Err(err.clone()),
            }
          });
          if Self::apply_template_read(cache, service.as_ref(), key, norm_path, read_res.as_deref().map_err(|(k, s)| (*k, s.as_str())), &mut known_state, &mut errors) {
            let _ = cordis_core::lock::write(cache).remove_path(key);
            if known_state.0.contains(key) {
              Arc::make_mut(&mut known_state.0).remove(key);
              known_state.1 = true;
            }
          }
        }
        needs_dir_recovery.then(|| {
          let scan_roots = canon_root.as_ref().map_or(watcher_scan_roots.as_slice(), std::slice::from_ref);
          Self::restore_evicted_templates(cache, service.as_ref(), root_dir.as_deref(), scan_roots, pre_evict_known.as_deref(), &mut known_state, &mut errors);
        });
        if touched {
          any_touched = true;
        }
        if known_state.1 {
          out.push((*ckey, known_state.0));
        }
      }
      (out, (any_touched, errors))
    })
    .await
    .unwrap_or_default();
    self.apply_updated_template_known(updated);
    outcome
  }
  pub async fn rescan_all_template_caches(&self) -> Vec<ReloadError> {
    self.drain_pending_template_tasks().await;
    let roots: Vec<(Arc<Path>, bool)> = lock(&self.inner.watches).iter().map(|e| (Arc::clone(&e.norm_canon_root), e.canon_root.is_some())).collect();
    let caches = self.snapshot_template_caches();
    let false = caches.is_empty() else { return Vec::new() };
    let (updated, errors) = tokio::task::spawn_blocking(move || {
      let mut all_errors = Vec::new();
      let updated = caches
        .into_iter()
        .map(|TemplateCacheSnapshot { key: ckey, meta: TemplateCacheMeta { cache, service, root_dir, canon_root, known_paths: prev_known, .. } }| {
          let single;
          let scan_roots: &[(Arc<Path>, bool)] = if let Some(cr) = canon_root {
            single = [(cr, true)];
            &single
          } else if let Some(r) = root_dir.clone() {
            single = [(r, false)];
            &single
          } else {
            &roots
          };
          let (max_art, max_source_bytes, mut root_failed, mut disk_files, mut disk_set, mut known_ok) =
            (cordis_core::lock::read(&cache).max_artifacts(), Self::template_max_source_bytes(service.as_ref()), false, Vec::new(), HashSet::new(), HashSet::new());
          for (root, is_canon) in scan_roots {
            let (loaded, read_errs) = crate::runtime::read_templates_under_dir(root, *is_canon, max_art, max_source_bytes);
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
          let final_known = if root_failed && known_ok.is_empty() {
            prev_known
          } else {
            if root_failed {
              known_ok.extend(prev_known.iter().cloned());
            }
            Arc::new(known_ok)
          };
          (ckey, final_known)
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
        if Arc::ptr_eq(&watches[i].watcher, watcher) {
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
    removed.into_iter().for_each(|e| _ = ((e.unsub)(), e.watcher.dispose()));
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
  #[cfg(feature = "builder")]
  pub(crate) async fn wait_covering_watchers_ready(&self, canon_dir: &Path) -> Vec<Arc<Watcher>> {
    #[cfg(feature = "template")]
    self.drain_pending_template_tasks().await;
    let covering: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().filter(|e| e.canon_root.as_deref().is_some_and(|r| canon_dir.starts_with(r))).map(|e| Arc::clone(&e.watcher)).collect();
    self.wait_ready_and_prune(covering).await
  }
  pub async fn wait_watchers_ready(&self) -> Vec<Arc<Watcher>> {
    #[cfg(feature = "template")]
    self.drain_pending_template_tasks().await;
    let watchers: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().map(|e| Arc::clone(&e.watcher)).collect();
    self.wait_ready_and_prune(watchers).await
  }
}

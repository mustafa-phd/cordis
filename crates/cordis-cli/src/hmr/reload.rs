use super::*;

impl WasmHmr {
  pub fn new(ctx: Context, loader: WasmPluginLoader, config: HmrConfig) -> Self {
    let (events_tx, _) = broadcast::channel(config.channel_capacity.max(1));
    Self {
      inner: Arc::new(Inner {
        ctx,
        loader,
        config,
        plugins: Mutex::new(HashMap::new()),
        dep_to_roots: Mutex::new(HashMap::new()),
        dir_to_plugins: Mutex::new(HashMap::new()),
        reload_lock: AsyncMutex::new(()),
        events_tx,
        next_seq: AtomicU64::new(0),
        watches: Mutex::new(Vec::new()),
        #[cfg(feature = "template")]
        template_caches: Mutex::new(HashMap::new()),
        #[cfg(feature = "template")]
        template_registry_unsubs: Mutex::new(HashMap::new()),
        #[cfg(feature = "template")]
        watch_fs: Mutex::new(None),
        #[cfg(feature = "template")]
        pending_template_tasks: Mutex::new((false, Vec::new())),
        #[cfg(feature = "template")]
        active_template_tasks: Arc::new(tokio::sync::watch::channel(0usize).0),
        debounce: Mutex::new(None),
      }),
    }
  }
  pub fn with_defaults(ctx: Context, loader: WasmPluginLoader) -> Self {
    Self::new(ctx, loader, HmrConfig::default())
  }
  pub fn config(&self) -> &HmrConfig {
    &self.inner.config
  }
  pub fn register(&self, path: impl AsRef<Path>, component: CoreComponent, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>) -> Result<PathBuf, HmrError> {
    self.register_with_reload_context(path, component, manifest, observer, None)
  }
  pub fn dispose(&self) {
    self.inner.dispose();
  }
  pub fn subscribe(&self) -> broadcast::Receiver<HmrEventEnvelope> {
    self.inner.events_tx.subscribe()
  }
  pub fn latest_seq(&self) -> u64 {
    self.inner.next_seq.load(Ordering::Relaxed)
  }
  pub fn register_with_reload_context(
    &self, path: impl AsRef<Path>, component: CoreComponent, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>, reload_context: Option<WasmDeclReloadContext>,
  ) -> Result<PathBuf, HmrError> {
    let p = path.as_ref();
    let s = p.to_string_lossy();
    ensure(!(is_forbidden_native_extension(&s)), || HmrError::ForbiddenNativeExtension(p.to_path_buf()))?;
    ensure(is_wasm_path(&s), || HmrError::Invalid(format!("only .wasm: {}", p.display())))?;
    let l = &self.inner.loader;
    manifest.validate().map_err(HmrError::WasmHost)?;
    let limits = crate::wasm_host::validate_manifest_policy(l, &manifest).map_err(HmrError::WasmHost)?;
    let existing_key = lock(&self.inner.plugins).get_key_value(p).map(|(k, _)| k.clone());
    let key = existing_key.unwrap_or_else(|| crate::canonical_key_path(p));
    let (digest, sig_digest, manifest_digest, prov_digest, tuf_digest) = (
      if manifest.dependencies.is_empty() { Self::hash_bounded_file(&key, limits.max_wasm_module_bytes).unwrap_or(Blake3Hash::ZERO) } else { Blake3Hash::ZERO },
      Self::hash_bounded_file(&wasm_signature_sidecar_path(&key), MAX_SIGNATURE_FILE_BYTES),
      cordis_package_wasm::find_wasm_sidecar_manifest(&key).and_then(|p| Self::hash_bounded_file(&p, MAX_MANIFEST_FILE_BYTES)),
      l.provenance_policy().and_then(|_| Self::hash_bounded_file(&wasm_provenance_sidecar_path(&key), MAX_DSSE_ENVELOPE_BYTES)),
      l.tuf_policy().and_then(|_| Self::compute_tuf_dir_digest(&key)),
    );
    let canon_sidecar_base = reload_context.as_ref().and_then(|rc| rc.base_dir.as_deref()).or_else(|| non_empty_parent(&key)).and_then(|b| std::fs::canonicalize(b).ok()).map(Arc::<Path>::from);
    let manifest_dir =
      reload_context.as_ref().and_then(|rc| rc.manifest_dir.clone()).or_else(|| non_empty_parent(&key).map(Path::to_path_buf)).or_else(|| reload_context.as_ref().and_then(|rc| rc.base_dir.clone()));
    let dep_paths = Self::resolve_dep_paths(&manifest.dependencies, manifest_dir.as_deref());
    let entry = Entry {
      #[cfg(feature = "builder")]
      source_component_id: component.id(),
      component,
      generation: 1,
      manifest: Arc::new(manifest),
      observer,
      digest,
      sig_digest,
      manifest_digest,
      prov_digest,
      tuf_digest,
      canon_sidecar_base,
      manifest_dir,
      dep_paths: dep_paths.clone(),
      reload_context,
    };
    {
      let mut plugins = lock(&self.inner.plugins);
      let prev = plugins.insert(key.clone(), entry);
      let mut dep_idx = lock(&self.inner.dep_to_roots);
      Self::sync_dep_index(&mut dep_idx, &key, prev.as_ref().map_or(&[], |e| &e.dep_paths), &dep_paths);
      let mut dir_idx = lock(&self.inner.dir_to_plugins);
      Self::insert_dir_index(&mut dir_idx, &key);
    }
    Ok(key)
  }
  /// Registers a reverse-dependency edge (`dep_path -> dependent_path`) so reloads of
  /// `dep_path` transitively trigger reloads of `dependent_path` and its dependents.
  pub fn register_dependency(&self, dep_path: impl AsRef<Path>, dependent_path: impl AsRef<Path>) {
    let dep = crate::canonical_key_path(dep_path.as_ref());
    let dependent = crate::canonical_key_path(dependent_path.as_ref());
    lock(&self.inner.dep_to_roots).entry(dep).or_default().insert(dependent);
  }
  pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
    let p = path.as_ref();
    let mut plugins = lock(&self.inner.plugins);
    let removed = plugins.remove_entry(p).or_else(|| {
      let c = crate::canonical_key_path(p);
      (c != p).then(|| plugins.remove_entry(&c)).flatten()
    });
    if let Some((rk, entry)) = removed {
      let mut dep_idx = lock(&self.inner.dep_to_roots);
      Self::sync_dep_index(&mut dep_idx, &rk, &entry.dep_paths, &[]);
      let mut dir_idx = lock(&self.inner.dir_to_plugins);
      Self::remove_dir_index(&mut dir_idx, &rk);
      true
    } else {
      false
    }
  }
  fn resolve_dep_paths(deps: &[cordis_package_wasm::WasmManifestDependency], manifest_dir: Option<&Path>) -> Vec<PathBuf> {
    let Some(mdir) = manifest_dir else { return Vec::new() };
    if deps.is_empty() {
      return Vec::new();
    }
    let base = crate::canonical_key_path(mdir);
    let mut out = Vec::with_capacity(deps.len());
    for d in deps {
      let clean = cordis_package_wasm::manifest::sidecar_io::normalize_wasm_specifier(&d.path);
      let rel = Path::new(clean);
      if clean.is_empty() || clean.contains('\0') || cordis_fs::has_traversal_or_abs(rel) || !is_wasm_path(clean) {
        continue;
      }
      let p = crate::canonical_key_path(&base.join(rel));
      if !out.contains(&p) {
        out.push(p);
      }
    }
    out
  }
  fn sync_dep_index(index: &mut HashMap<PathBuf, HashSet<PathBuf>>, root: &Path, old_deps: &[PathBuf], new_deps: &[PathBuf]) {
    for old in old_deps {
      if !new_deps.contains(old)
        && let Some(roots) = index.get_mut(old)
      {
        roots.remove(root);
        if roots.is_empty() {
          index.remove(old);
        }
      }
    }
    for dep in new_deps {
      if !old_deps.contains(dep) {
        index.entry(dep.clone()).or_default().insert(root.to_path_buf());
      }
    }
  }
  pub fn get_component(&self, path: impl AsRef<Path>) -> Option<CoreComponent> {
    self.with_entry(path.as_ref(), |e| e.component.clone())
  }
  #[cfg(feature = "builder")]
  pub(crate) fn registered_paths(&self) -> Vec<PathBuf> {
    lock(&self.inner.plugins).keys().cloned().collect()
  }
  #[cfg(feature = "template")]
  pub(super) fn is_dir_watched(&self, canon_dir: &Path) -> bool {
    lock(&self.inner.watches).iter().any(|e| e.canon_root.as_deref().is_some_and(|r| canon_dir.starts_with(r)))
  }
  #[cfg(feature = "builder")]
  pub(crate) fn source_component_id(&self, path: impl AsRef<Path>) -> Option<u64> {
    self.with_entry(path.as_ref(), |e| e.source_component_id)
  }
  pub fn component_generation(&self, path: impl AsRef<Path>) -> Option<u64> {
    self.with_entry(path.as_ref(), |e| e.generation)
  }
  pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
    self.with_entry(path.as_ref(), |e| e.observer.clone()).flatten()
  }
  pub fn manifest(&self, path: impl AsRef<Path>) -> Option<Arc<WasmPluginManifest>> {
    self.with_entry(path.as_ref(), |e| Arc::clone(&e.manifest))
  }
  fn with_entry<R>(&self, p: &Path, f: impl FnOnce(&Entry) -> R) -> Option<R> {
    if let Some(entry) = lock(&self.inner.plugins).get(p) {
      return Some(f(entry));
    }
    let c = crate::canonical_key_path(p);
    if c == p {
      return None;
    }
    lock(&self.inner.plugins).get(&c).map(f)
  }
  async fn find_async(&self, p: &Path) -> Option<(PathBuf, Entry)> {
    if let Some((k, v)) = lock(&self.inner.plugins).get_key_value(p) {
      return Some((k.clone(), v.clone()));
    }
    let owned = p.to_path_buf();
    let c = tokio::task::spawn_blocking(move || crate::canonical_key_path(&owned)).await.unwrap_or_else(|_| p.to_path_buf());
    lock(&self.inner.plugins).get_key_value(&c).map(|(k, v)| (k.clone(), v.clone()))
  }
  pub fn publish_event(&self, event: ReloadEvent) -> HmrEventEnvelope {
    let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let env = HmrEventEnvelope { seq, timestamp_ms: now_epoch_ms(), event };
    let _ = self.inner.events_tx.send(env.clone());
    env
  }
  pub fn publish_custom_event(&self, event: impl Into<String>, payload: impl Into<String>) -> Result<HmrEventEnvelope, HmrError> {
    let (event, payload) = (event.into(), payload.into());
    let ok = !event.is_empty() && event.len() <= 128 && event.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'));
    ensure(ok && payload.len() <= 64 * 1024, || HmrError::Invalid(format!("invalid custom event: {event:?}")))?;
    Ok(self.publish_event(ReloadEvent::Custom { event, payload }))
  }
  pub(super) fn ensure_debounce_sender(&self) -> Result<(mpsc::Sender<Change>, Arc<AtomicBool>), HmrError> {
    let mut slot = lock(&self.inner.debounce);
    match slot.as_ref() {
      Some((tx, ov, t)) if !t.is_finished() && !tx.is_closed() => Ok((tx.clone(), Arc::clone(ov))),
      _ => {
        let handle = tokio::runtime::Handle::try_current().map_err(|_| HmrError::Invalid("WasmHmr watcher requires an active Tokio runtime; call watch_dir_async inside a Tokio runtime".into()))?;
        let cap = self.inner.config.channel_capacity.max(1);
        let (tx, rx) = mpsc::channel(cap);
        let ov = Arc::new(AtomicBool::new(false));
        let t = handle.spawn(Self::debounce_loop(Arc::downgrade(&self.inner), rx, Arc::clone(&ov), self.inner.config.clone()));
        *slot = Some((tx.clone(), Arc::clone(&ov), t));
        Ok((tx, ov))
      }
    }
  }
  fn insert_dir_index(index: &mut HashMap<PathBuf, HashSet<PathBuf>>, key: &Path) {
    let dir = non_empty_parent(key).map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let canon = crate::canonical_key_path(&dir);
    index.entry(canon.clone()).or_default().insert(key.to_path_buf());
    if canon != dir {
      index.entry(dir).or_default().insert(key.to_path_buf());
    }
  }
  fn remove_dir_index(index: &mut HashMap<PathBuf, HashSet<PathBuf>>, key: &Path) {
    let dir = non_empty_parent(key).map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let canon = crate::canonical_key_path(&dir);
    for d in [canon, dir] {
      if let Some(set) = index.get_mut(&d) {
        set.remove(key);
        if set.is_empty() {
          index.remove(&d);
        }
      }
    }
  }
  fn is_tuf_metadata_file(name: &str) -> bool {
    name.eq_ignore_ascii_case("timestamp.postcard") || name.eq_ignore_ascii_case("snapshot.postcard") || name.eq_ignore_ascii_case("targets.postcard")
  }
  fn hash_tuf_bundle(bundle: &cordis_package_wasm::TufMetadataBundle) -> Blake3Hash {
    let mut acc = Vec::with_capacity(96);
    acc.extend_from_slice(blake3_hash(&bundle.timestamp_bytes).as_bytes());
    acc.extend_from_slice(blake3_hash(&bundle.snapshot_bytes).as_bytes());
    acc.extend_from_slice(blake3_hash(&bundle.targets_bytes).as_bytes());
    blake3_hash(&acc)
  }
  fn compute_tuf_dir_digest(wasm_path: &Path) -> Option<Blake3Hash> {
    cordis_package_wasm::manifest::sidecar_io::read_confined_wasm_tuf_bundle(wasm_path).ok().flatten().as_ref().map(Self::hash_tuf_bundle)
  }
  fn strip_provenance_suffix(s: &str) -> Option<&str> {
    let ext = b".intoto.json";
    let b = s.as_bytes();
    (b.len() > ext.len() && b[b.len() - ext.len()..].eq_ignore_ascii_case(ext)).then(|| &s[..b.len() - ext.len()])
  }
  fn watch_dir_options(&self) -> WatchOptions {
    let filter = WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| {
      let norm: std::borrow::Cow<'_, str> = if rel.contains('\\') { std::borrow::Cow::Owned(rel.replace('\\', "/")) } else { std::borrow::Cow::Borrowed(rel) };
      let t = norm.trim_start_matches("./").trim_start_matches('/');
      let false = t.split('/').any(crate::runtime::is_default_ignored_watch_dir) else { return false };
      let false = is_dir else { return true };
      #[cfg(feature = "template")]
      let is_tpl = cordis_template::is_template_path(Path::new(t));
      #[cfg(not(feature = "template"))]
      let is_tpl = false;
      !t.is_empty()
        && (is_tpl
          || is_css_path(t)
          || is_wasm_path(t)
          || t.strip_suffix(".sig").or_else(|| t.strip_suffix(".SIG")).is_some_and(is_wasm_path)
          || Self::strip_provenance_suffix(t).is_some_and(is_wasm_path)
          || t.rsplit('/').next().is_some_and(Self::is_tuf_metadata_file)
          || t.rsplit('/').next().and_then(Self::sidecar_manifest_wasm_name).is_some())
    }));
    let d_ms = u64::try_from(self.inner.config.debounce.as_millis()).unwrap_or(u64::MAX);
    WatchOptions { filter: Some(filter), debounce_ms: Some((d_ms / 4).clamp(10, 40).min(d_ms.max(1))), recursive: true, ..Default::default() }
  }
  fn finish_watch_dir(&self, watcher: Arc<Watcher>, root: Option<PathBuf>) -> Result<Arc<Watcher>, HmrError> {
    let (tx, overflow) = self.ensure_debounce_sender()?;
    let weak = Arc::downgrade(&self.inner);
    let root: Option<Arc<Path>> = root.map(Arc::from);
    let closure_root = root.clone();
    let unsub = watcher.on_change(move |url| {
      let Some(inner) = weak.upgrade() else { return };
      let true = url.scheme() == "file" else {
        return drop(WasmHmr { inner }.publish_event(ReloadEvent::Skipped { path: url.to_string(), reason: "non-file:// URL".into() }));
      };
      let Ok(p) = url.to_file_path() else { return };
      let fname = p.file_name().and_then(|n| n.to_str());
      let ch = if let Some(stem) = fname.and_then(|f| f.strip_suffix(".sig").or_else(|| f.strip_suffix(".SIG"))).filter(|s| is_wasm_path(s)) {
        Change::WasmSig(p.with_file_name(stem))
      } else if let Some(stem) = fname.and_then(Self::strip_provenance_suffix).filter(|s| is_wasm_path(s)) {
        Change::WasmProvenance(p.with_file_name(stem))
      } else if let Some(wasm_name) = fname.and_then(Self::sidecar_manifest_wasm_name) {
        Change::WasmManifest(p.with_file_name(wasm_name))
      } else if fname.is_some_and(Self::is_tuf_metadata_file) {
        Change::WasmTuf(non_empty_parent(&p).map_or_else(|| PathBuf::from("."), Path::to_path_buf))
      } else {
        let ps = p.to_string_lossy();
        if is_css_path(&ps) {
          Change::Css(p, closure_root.clone())
        } else if is_wasm_path(&ps) {
          Change::Wasm(p)
        } else {
          return;
        }
      };
      matches!(tx.try_send(ch), Err(mpsc::error::TrySendError::Full(_))).then(|| overflow.store(true, Ordering::Release));
    });
    #[cfg(feature = "template")]
    let (raw_root, norm_canon_root) = Self::watcher_roots(&watcher, root.as_deref());
    lock(&self.inner.watches).push(WatchEntry {
      watcher: Arc::clone(&watcher),
      #[cfg(any(feature = "template", feature = "builder"))]
      canon_root: root,
      #[cfg(feature = "template")]
      raw_root,
      #[cfg(feature = "template")]
      norm_canon_root,
      unsub,
    });
    #[cfg(feature = "template")]
    {
      self.inner.ctx.get_service::<cordis_template::TemplateService>().into_iter().for_each(|s| self.attach_template_watcher_with_service(Arc::clone(&watcher), s.cache(), Some(s.into_inner())));
      let wkey = Arc::as_ptr(&watcher) as usize;
      let caches: Vec<_> = lock(&self.inner.template_caches).iter().filter(|(_, e)| !e.watchers.contains_key(&wkey)).map(|(&k, e)| (k, e.meta.root_dir.clone(), Arc::clone(&e.meta.cache))).collect();
      self.attach_template_watchers(caches.into_iter().map(|(k, r, c)| (k, Arc::clone(&watcher), r, c)));
    }
    Ok(watcher)
  }
  fn resolve_file_root(fs: &Fs, input: &PathInput) -> Option<PathBuf> {
    fs.resolve(input.clone()).ok().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok())
  }
  pub async fn watch_dir_async(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
    struct PendingWatcherGuard {
      watcher: Arc<Watcher>,
      disarmed: bool,
    }
    impl Drop for PendingWatcherGuard {
      fn drop(&mut self) {
        if !self.disarmed {
          self.watcher.dispose();
        }
      }
    }
    let input = dir.into();
    let root = if let Some(p) = Self::resolve_file_root(fs, &input) { tokio::task::spawn_blocking(move || crate::canonical_key_path(&p)).await.ok() } else { None };
    let mut pending = PendingWatcherGuard { watcher: fs.watch_async_with(input, self.watch_dir_options()).await.map_err(HmrError::Fs)?, disarmed: false };
    pending.watcher.wait_ready().await.map_err(HmrError::Fs)?;
    #[cfg(feature = "template")]
    self.record_watch_fs(fs);
    let watcher = self.finish_watch_dir(Arc::clone(&pending.watcher), root)?;
    pending.disarmed = true;
    Ok(watcher)
  }
  fn collect_transitive_dependents(plugins: &HashMap<PathBuf, Entry>, deps: &HashMap<PathBuf, HashSet<PathBuf>>, canon: &Path, raw: &Path) -> Option<Vec<PathBuf>> {
    let direct_canon = deps.get(canon);
    let direct_raw = (raw != canon).then(|| deps.get(raw)).flatten();
    if direct_canon.is_none() && direct_raw.is_none() {
      return None;
    }
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut queue: std::collections::VecDeque<PathBuf> = std::collections::VecDeque::new();
    let mut out: Vec<PathBuf> = Vec::new();
    if let Some((root_key, _)) = plugins.get_key_value(raw).or_else(|| plugins.get_key_value(canon))
      && visited.insert(root_key.clone())
    {
      out.push(root_key.clone());
      queue.push_back(root_key.clone());
    }
    let mut seeds: Vec<PathBuf> = direct_canon.into_iter().flatten().chain(direct_raw.into_iter().flatten()).cloned().collect();
    seeds.sort();
    seeds.dedup();
    for s in seeds {
      if visited.insert(s.clone()) {
        queue.push_back(s);
      }
    }
    while let Some(node) = queue.pop_front() {
      if plugins.contains_key(&node) && !out.contains(&node) {
        out.push(node.clone());
      }
      if let Some(parents) = deps.get(&node) {
        let mut next_parents: Vec<PathBuf> = parents.iter().cloned().collect();
        next_parents.sort();
        for p in next_parents {
          if visited.insert(p.clone()) {
            queue.push_back(p);
          }
        }
      }
    }
    Some(out)
  }
  pub async fn reload_path(&self, path: impl AsRef<Path>) -> ReloadEvent {
    let _g = self.inner.reload_lock.lock().await;
    let raw = path.as_ref().to_path_buf();
    let raw_for_canon = raw.clone();
    let canon = tokio::task::spawn_blocking(move || crate::canonical_key_path(&raw_for_canon)).await.unwrap_or_else(|_| raw.clone());
    let affected = {
      let plugins = lock(&self.inner.plugins);
      let deps = lock(&self.inner.dep_to_roots);
      Self::collect_transitive_dependents(&plugins, &deps, &canon, &raw)
    };
    if let Some(targets) = affected
      && !targets.is_empty()
    {
      let mut first_ev: Option<ReloadEvent> = None;
      let mut first_err: Option<ReloadEvent> = None;
      for target in targets {
        let ev = self.reload_one(&target, false).await;
        let published = self.publish_event(ev).event;
        if first_err.is_none() && matches!(published, ReloadEvent::Failed { .. }) {
          first_err = Some(published.clone());
        }
        if first_ev.is_none() {
          first_ev = Some(published);
        }
      }
      return first_err.or(first_ev).unwrap_or_else(|| ReloadEvent::Skipped { path: raw.to_string_lossy().into_owned(), reason: "not registered".into() });
    }
    let ev = self.reload_one(&raw, false).await;
    self.publish_event(ev).event
  }
  pub async fn reload_paths(&self, paths: &[String]) -> Vec<ReloadEvent> {
    let _g = self.inner.reload_lock.lock().await;
    if paths.is_empty() {
      let mut ks: Vec<_> = lock(&self.inner.plugins).keys().cloned().collect();
      ks.sort();
      let mut out = Vec::with_capacity(ks.len());
      for key in ks {
        let ev = self.reload_one(&key, false).await;
        out.push(self.publish_event(ev).event);
      }
      return out;
    }
    let targets: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    let canonicalized = tokio::task::spawn_blocking(move || targets.into_iter().map(|raw| (crate::canonical_key_path(&raw), raw)).collect::<Vec<_>>()).await.unwrap_or_default();
    let expanded: Vec<Result<PathBuf, PathBuf>> = {
      let plugins = lock(&self.inner.plugins);
      let deps = lock(&self.inner.dep_to_roots);
      let mut seen = HashSet::with_capacity(canonicalized.len());
      let mut plan = Vec::with_capacity(canonicalized.len());
      for (c, raw) in canonicalized {
        if let Some(affected) = Self::collect_transitive_dependents(&plugins, &deps, &c, &raw) {
          let mut added_any = false;
          for rk in affected {
            if seen.insert(rk.clone()) {
              plan.push(Ok(rk));
              added_any = true;
            }
          }
          if !added_any {
            plan.push(Err(raw));
          }
        } else if !seen.insert(c) {
          plan.push(Err(raw));
        } else {
          plan.push(Ok(raw));
        }
      }
      plan
    };
    let mut out = Vec::with_capacity(expanded.len());
    for item in expanded {
      let ev = match item {
        Ok(target) => self.reload_one(&target, false).await,
        Err(dup) => ReloadEvent::Skipped { path: dup.to_string_lossy().into_owned(), reason: "duplicate".into() },
      };
      out.push(self.publish_event(ev).event);
    }
    out
  }
  async fn reload_one(&self, raw: &Path, skip_unchanged: bool) -> ReloadEvent {
    let s = raw.to_string_lossy().into_owned();
    let false = (is_forbidden_native_extension(&s) || !is_wasm_path(&s)) else { return ReloadEvent::Skipped { path: s, reason: "non-.wasm or forbidden ext".into() } };
    let Some((key, e)) = self.find_async(raw).await else { return ReloadEvent::Skipped { path: s, reason: "not registered".into() } };
    let pstr = key.to_string_lossy().into_owned();
    let (loader, comps) = (&self.inner.loader, &self.inner.ctx);
    let fallback_name = Some(e.manifest.name.trim()).filter(|n| !n.is_empty()).unwrap_or("wasm-plugin").to_owned();
    let mk_err = |name: &str, phase, message, fiber_ids| ReloadEvent::Failed { path: pstr.clone(), error: ReloadError { phase, plugin_name: name.to_owned(), path: pstr.clone(), message, fiber_ids } };
    let compile_err = |name: &str, msg| mk_err(name, ReloadErrorPhase::Compile, msg, vec![]);
    let (prep_key, prep_loader, prep_fallback, prep_rc, prep_manifest, prep_manifest_dir) =
      (key.clone(), loader.clone(), fallback_name.clone(), e.reload_context.clone(), Arc::clone(&e.manifest), e.manifest_dir.clone());
    let (prev_generation, prev_sig_digest, prev_manifest_digest, prev_canon_base) = (e.generation, e.sig_digest, e.manifest_digest, e.canon_sidecar_base.clone());
    let prep_res = tokio::task::spawn_blocking(move || {
      let sidecar_base = prep_rc.as_ref().and_then(|rc| rc.base_dir.as_deref()).or_else(|| non_empty_parent(&prep_key));
      let (target, canon_base) =
        match Self::resolve_reload_target(&prep_key, prep_loader.module_root(), prep_rc.as_ref().and_then(|rc| rc.base_dir.as_deref()), sidecar_base, prev_canon_base.as_deref()) {
          Ok(v) => v,
          Err(err) => return (None, None, None, Err(err.to_string())),
        };
      let sidecars = match cordis_package_wasm::manifest::sidecar_io::read_confined_wasm_sidecars(&target, canon_base.as_deref(), MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES) {
        Ok(s) => s,
        Err(err) => return (None, None, None, Err(err.to_string())),
      };
      let resolve_effective = |sig_path: Option<&Path>, sig_bytes: Option<&[u8]>, manifest_path: Option<&Path>, manifest_bytes: Option<&[u8]>| -> Result<_, String> {
        let (cur_sig, cur_man) = (sig_bytes.map(blake3_hash), manifest_bytes.map(blake3_hash));
        let (sig_same, man_same) = (cur_sig == prev_sig_digest, cur_man == prev_manifest_digest);
        let (effective, dep_dir) = if prev_generation > 1 && sig_same && man_same {
          (Arc::clone(&prep_manifest), prep_manifest_dir.clone())
        } else {
          let decoded = cordis_package_wasm::manifest::sidecar_io::decode_optional_sidecar(manifest_path, manifest_bytes)?;
          let disk_won = decoded.as_ref().is_some_and(|(_, sc)| prep_rc.as_ref().is_none_or(|rc| rc.preloaded_manifest.is_none() || sc.signature.is_some() || sig_path.is_some()));
          let sidecar_dir = disk_won.then(|| manifest_path.and_then(non_empty_parent).map(Path::to_path_buf)).flatten();
          let dep_dir = sidecar_dir
            .or_else(|| prep_rc.as_ref().and_then(|rc| rc.manifest_dir.clone()))
            .or_else(|| non_empty_parent(&prep_key).map(Path::to_path_buf))
            .or_else(|| prep_rc.as_ref().and_then(|rc| rc.base_dir.clone()));
          let eff = match (&prep_rc, decoded) {
            (Some(rc), dec) => resolve_wasm_manifest_from_preread((&prep_fallback, &rc.decl), &prep_loader, rc.preloaded_manifest.as_ref(), dec, sig_path, &rc.cli_inject, rc.ignore_decl_id)
              .map(Arc::new)
              .map_err(|er| format!("{}: {}", er.0, er.1))?,
            (None, Some((_, loaded))) => {
              crate::wasm_host::validate_manifest_policy(&prep_loader, &loaded).map_err(|er| er.to_string())?;
              Arc::new(loaded)
            }
            (None, None) => Arc::clone(&prep_manifest),
          };
          (eff, dep_dir)
        };
        let detached_env = (prep_loader.trust_policy() == cordis_package_wasm::WasmTrustPolicy::Strict && effective.signature.is_none())
          .then(|| sig_bytes.map(|b| cordis_package_wasm::decode_wasm_envelope(b).map_err(|e| e.to_string())))
          .flatten()
          .transpose()?;
        let max_bytes = prep_loader.resolve_manifest_limits(&effective).map_or(crate::MAX_WASM_FILE_BYTES, |l| l.max_wasm_module_bytes);
        Ok((cur_sig, cur_man, effective, detached_env, max_bytes, dep_dir))
      };
      let (cur_sig, cur_man, effective, detached_env, max_bytes, dep_dir) =
        match resolve_effective(sidecars.sig_path.as_deref(), sidecars.sig_bytes.as_deref(), sidecars.manifest_path.as_deref(), sidecars.manifest_bytes.as_deref()) {
          Ok(v) => v,
          Err(err) => return (sidecars.sig_bytes.as_deref().map(blake3_hash), sidecars.manifest_bytes.as_deref().map(blake3_hash), None, Err(err)),
        };
      let bundle = match cordis_package_wasm::read_confined_wasm_bundle(&target, canon_base.as_deref(), max_bytes, MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES) {
        Ok(b) => b,
        Err(err) => return (cur_sig, cur_man, None, Err(err.to_string())),
      };
      let (cur_prov, prov_env) = if prep_loader.provenance_policy().is_some() {
        match cordis_package_wasm::manifest::sidecar_io::read_confined_wasm_provenance(&target, canon_base.as_deref(), MAX_DSSE_ENVELOPE_BYTES) {
          Ok(Some((p, bytes))) => {
            let h = blake3_hash(&bytes);
            let json = match std::str::from_utf8(&bytes) {
              Ok(j) => j,
              Err(e) => return (cur_sig, cur_man, Some(h), Err(format!("invalid provenance UTF-8 {}: {e}", p.display()))),
            };
            match DsseEnvelope::from_json(json) {
              Ok(env) => (Some(h), Some(env)),
              Err(e) => return (cur_sig, cur_man, Some(h), Err(format!("invalid provenance envelope {}: {e}", p.display()))),
            }
          }
          Ok(None) => (None, None),
          Err(err) => return (cur_sig, cur_man, Some(Blake3Hash::ZERO), Err(err.to_string())),
        }
      } else {
        (None, None)
      };
      if bundle.sig_bytes == sidecars.sig_bytes && bundle.manifest_bytes == sidecars.manifest_bytes {
        let new_dep_paths = Self::resolve_dep_paths(&effective.dependencies, dep_dir.as_deref());
        (cur_sig, cur_man, cur_prov, Ok((effective, bundle.wasm_bytes, detached_env, prov_env, max_bytes, dep_dir, new_dep_paths)))
      } else {
        match resolve_effective(bundle.sig_path.as_deref(), bundle.sig_bytes.as_deref(), bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref()) {
          Ok((cur_sig, cur_man, effective, detached_env, max_bytes, dep_dir)) => {
            let new_dep_paths = Self::resolve_dep_paths(&effective.dependencies, dep_dir.as_deref());
            let res = ensure(bundle.wasm_bytes.len() <= max_bytes, || WasmHostError::FileTooLarge { path: prep_key.clone(), actual_bytes: bundle.wasm_bytes.len() as u64, max_bytes }.to_string())
              .map(|()| (effective, bundle.wasm_bytes, detached_env, prov_env, max_bytes, dep_dir, new_dep_paths));
            (cur_sig, cur_man, cur_prov, res)
          }
          Err(err) => (bundle.sig_bytes.as_deref().map(blake3_hash), bundle.manifest_bytes.as_deref().map(blake3_hash), cur_prov, Err(err)),
        }
      }
    })
    .await;
    let (cur_sig_digest, cur_manifest_digest, cur_prov_digest, prep_inner) = match prep_res {
      Ok(v) => v,
      Err(e) => return compile_err(&fallback_name, format!("reload preparation task failed: {e}")),
    };
    let (sig_unchanged, manifest_unchanged, prov_unchanged) = (cur_sig_digest == e.sig_digest, cur_manifest_digest == e.manifest_digest, cur_prov_digest == e.prov_digest);
    let invalidate_digests = || {
      if (!sig_unchanged || !manifest_unchanged || !prov_unchanged)
        && let Some(slot) = lock(&self.inner.plugins).get_mut(&key)
      {
        (!sig_unchanged).then(|| slot.sig_digest = Some(Blake3Hash::ZERO));
        (!manifest_unchanged).then(|| slot.manifest_digest = Some(Blake3Hash::ZERO));
        (!prov_unchanged).then(|| slot.prov_digest = Some(Blake3Hash::ZERO));
      }
    };
    let (effective_manifest, preread_wasm, detached_envelope, provenance, max_dep_bytes, dep_dir, new_dep_paths) = match prep_inner {
      Ok(v) => v,
      Err(msg) => return (invalidate_digests(), compile_err(&fallback_name, msg)).1,
    };
    let name = Some(effective_manifest.name.trim()).filter(|n| !n.is_empty()).map_or(fallback_name, str::to_owned);
    let plugin_loader = if effective_manifest.dependencies.is_empty() {
      loader.clone()
    } else {
      let deps_spec = effective_manifest.dependencies.clone();
      let mdir = dep_dir.clone().unwrap_or_else(|| PathBuf::from("."));
      let load_prov = loader.provenance_policy().is_some();
      let load_tuf = loader.tuf_policy().is_some();
      let loaded_deps =
        match crate::blocking(move || crate::wasm_host::load_manifest_wasm_dependencies(&deps_spec, &mdir, max_dep_bytes, load_prov, load_tuf), |err| format!("dependency load task failed: {err}"))
          .await
        {
          Ok(deps) => deps,
          Err(msg) => return (invalidate_digests(), compile_err(&name, msg)).1,
        };
      loader.clone().with_dependencies(loaded_deps)
    };
    let tuf_metadata = if plugin_loader.tuf_policy().is_some() {
      match crate::wasm_host::read_confined_tuf_bundle_async(key.clone()).await {
        Ok(b) => b,
        Err(msg) => return (invalidate_digests(), compile_err(&name, msg)).1,
      }
    } else {
      None
    };
    let cur_tuf_digest = tuf_metadata.as_ref().map(Self::hash_tuf_bundle);
    let tuf_unchanged = cur_tuf_digest == e.tuf_digest;
    let skip = (skip_unchanged && sig_unchanged && manifest_unchanged && prov_unchanged && tuf_unchanged && e.digest != Blake3Hash::ZERO).then_some(e.digest);
    let source = WasmSource::bytes(name.clone(), preread_wasm);
    let comp = match plugin_loader.compile(source, CompileOptions { envelope: detached_envelope, provenance, manifest: Some((*effective_manifest).clone()), skip_if_digest: skip, tuf_metadata }).await
    {
      Ok(Some(c)) => c,
      Ok(None) => return ReloadEvent::Skipped { path: pstr, reason: "artifact digest unchanged".into() },
      Err(er) => {
        invalidate_digests();
        if !tuf_unchanged && let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
          slot.tuf_digest = Some(Blake3Hash::ZERO);
        }
        return compile_err(&name, er.to_string());
      }
    };
    let (digest, obs) = (
      comp.composition_state_digest(),
      (e.observer.is_some() || e.reload_context.as_ref().is_some_and(|rc| !rc.http_routes.is_empty() || !rc.messaging_topics.is_empty())).then(WasmPluginObserver::new),
    );
    let replace_res = (|| -> Result<_, String> {
      let nc =
        plugin_loader.into_component(comp, ComponentOptions { manifest: Some((*effective_manifest).clone()), observer: obs.clone(), ..ComponentOptions::default() }).map_err(|e| e.to_string())?;
      let inj = merge_component_inject(nc.inject_deps(), e.reload_context.as_ref().map_or_else(|| e.component.inject_deps().clone(), |rc| rc.decl_inject.clone()));
      let mut new_comp = nc.with_inject(inj);
      if let (Some(rc), Some(observer)) = (&e.reload_context, &obs) {
        if !rc.http_routes.is_empty() {
          new_comp = crate::wasm_host::wrap_component_with_wasi_http_routes(new_comp, observer.clone(), &rc.http_routes).map_err(|e| e.to_string())?;
        }
        if !rc.messaging_topics.is_empty() {
          crate::wasm_host::validate_decl_wasi_messaging_topics(&rc.messaging_topics, &effective_manifest).map_err(|e| e.to_string())?;
          new_comp = crate::wasm_host::wrap_component_with_wasi_messaging_topics(new_comp, observer.clone(), &rc.messaging_topics);
        }
      }
      Ok((comps.try_replace(&e.component, new_comp.clone()).map_err(|e| e.to_string())?, new_comp))
    })();
    let (fibers, new_comp) = match replace_res {
      Ok(v) => v,
      Err(msg) => return compile_err(&name, msg),
    };
    let snaps = join_all(fibers.iter().map(cordis_core::Fiber::settle)).await;
    let (ids, msgs): (Vec<_>, Vec<_>) = fibers.iter().zip(snaps).filter(|(_, s)| !matches!(s, FiberSnapshot::Active)).map(|(f, s)| (f.id(), format!("fiber #{}: {s:?}", f.id()))).unzip();
    if !ids.is_empty() {
      let rest = comps.replace(&new_comp, e.component);
      let _ = join_all(rest.iter().map(cordis_core::Fiber::settle)).await;
      return mk_err(&name, ReloadErrorPhase::SettleRollback, msgs.join("; "), ids);
    }
    {
      let mut plugins = lock(&self.inner.plugins);
      if let Some(slot) = plugins.get_mut(&key) {
        let old_deps = std::mem::replace(&mut slot.dep_paths, new_dep_paths);
        (slot.component, slot.generation, slot.manifest, slot.observer, slot.digest, slot.sig_digest, slot.manifest_digest, slot.prov_digest, slot.tuf_digest, slot.manifest_dir) =
          (new_comp, slot.generation + 1, effective_manifest, obs, digest, cur_sig_digest, cur_manifest_digest, cur_prov_digest, cur_tuf_digest, dep_dir);
        let mut dep_idx = lock(&self.inner.dep_to_roots);
        Self::sync_dep_index(&mut dep_idx, &key, &old_deps, &slot.dep_paths);
      }
    }
    ReloadEvent::Reloaded { path: pstr, plugin_name: name, replaced_fibers: fibers.len() }
  }
  async fn debounce_loop(hmr: Weak<Inner>, rx: mpsc::Receiver<Change>, overflow: Arc<AtomicBool>, cfg: HmrConfig) {
    let deb = WatchDebouncer::with_limits(cfg.debounce, cfg.max_wait, cfg.max_pending);
    run_debounced_channel_loop(rx, overflow, deb, move |batch| {
      let hmr = hmr.clone();
      async move {
        let Some(inner) = hmr.upgrade() else { return false };
        let h = WasmHmr { inner };
        let _g = h.inner.reload_lock.lock().await;
        if batch.overflowed {
          let mut keys: Vec<PathBuf> = lock(&h.inner.plugins).keys().cloned().collect();
          keys.sort();
          for p in keys {
            h.publish_event(h.reload_one(&p, false).await);
          }
          #[cfg(feature = "template")]
          let _ = h.rescan_all_template_caches().await;
          h.publish_event(ReloadEvent::FullReload { reason: "watch queue overflow".into() });
        } else {
          let mut wasm_events: Vec<PathBuf> = Vec::new();
          let mut tuf_dirs: Vec<PathBuf> = Vec::new();
          let mut css_events: Vec<(PathBuf, Option<Arc<Path>>)> = Vec::new();
          #[cfg(feature = "template")]
          let mut template_events: Vec<(PathBuf, cordis_fs::WatchEventKind)> = Vec::new();
          for ch in batch.items {
            match ch {
              Change::Wasm(p) | Change::WasmSig(p) | Change::WasmManifest(p) | Change::WasmProvenance(p) => wasm_events.push(p),
              Change::WasmTuf(dir) => tuf_dirs.push(dir),
              Change::Css(p, root) => css_events.push((p, root)),
              #[cfg(feature = "template")]
              Change::Template(p, kind) => template_events.push((p, kind)),
            }
          }
          if !wasm_events.is_empty() || !tuf_dirs.is_empty() {
            let (resolved, resolved_tuf_dirs) = tokio::task::spawn_blocking(move || {
              (wasm_events.into_iter().map(|p| (crate::canonical_key_path(&p), p)).collect::<Vec<_>>(), tuf_dirs.into_iter().map(|d| (crate::canonical_key_path(&d), d)).collect::<Vec<_>>())
            })
            .await
            .unwrap_or_default();
            let targets = {
              let plugins = lock(&h.inner.plugins);
              let deps = lock(&h.inner.dep_to_roots);
              let dir_idx = lock(&h.inner.dir_to_plugins);
              let (mut seen, mut out) = (HashSet::with_capacity(resolved.len() + resolved_tuf_dirs.len()), Vec::with_capacity(resolved.len() + resolved_tuf_dirs.len()));
              for (canon, raw) in resolved {
                if let Some(affected) = Self::collect_transitive_dependents(&plugins, &deps, &canon, &raw) {
                  for rk in affected {
                    if seen.insert(rk.clone()) {
                      out.push(rk);
                    }
                  }
                } else if seen.insert(canon) {
                  out.push(raw);
                }
              }
              for (canon_dir, raw_dir) in resolved_tuf_dirs {
                if let Some(keys) = dir_idx.get(&canon_dir).or_else(|| dir_idx.get(&raw_dir)) {
                  let mut sorted_keys: Vec<PathBuf> = keys.iter().cloned().collect();
                  sorted_keys.sort();
                  for pk in sorted_keys {
                    if seen.insert(pk.clone()) {
                      out.push(pk);
                    }
                  }
                }
              }
              out
            };
            for target in targets {
              _ = h.publish_event(h.reload_one(&target, true).await);
            }
          }
          if !css_events.is_empty() {
            let resolved = tokio::task::spawn_blocking(move || {
              let mut seen = HashSet::with_capacity(css_events.len());
              let mut out = Vec::with_capacity(css_events.len());
              for (p, root) in css_events {
                let c = crate::canonical_key_path(&p);
                let cs = c.to_string_lossy();
                if !is_css_path(&cs) || !seen.insert(c.clone()) {
                  continue;
                }
                let rel = root.as_deref().and_then(|r| c.strip_prefix(r).ok()).unwrap_or_else(|| c.file_name().map_or(c.as_path(), Path::new));
                let href = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
                out.push((cs.into_owned(), href));
              }
              out
            })
            .await
            .unwrap_or_default();
            for (path, href) in resolved {
              h.publish_event(ReloadEvent::CssUpdated { path, href, timestamp_ms: now_epoch_ms() });
            }
          }
          #[cfg(feature = "template")]
          if !template_events.is_empty() {
            let (touched, errors) = h.reload_template_paths(&template_events).await;
            if !errors.is_empty() {
              errors.into_iter().for_each(|error| _ = h.publish_event(ReloadEvent::Failed { path: error.path.clone(), error }));
            } else if touched {
              let d = template_events[0].0.display();
              let reason = if template_events.len() == 1 { format!("template invalidated: {d}") } else { format!("{} templates invalidated (including {d})", template_events.len()) };
              h.publish_event(ReloadEvent::FullReload { reason });
            }
          }
        }
        true
      }
    })
    .await;
  }
  fn resolve_reload_target(
    wasm_path: &Path, module_root: Option<&Path>, rc_base_dir: Option<&Path>, sidecar_base: Option<&Path>, prev_canon_base: Option<&Path>,
  ) -> Result<(PathBuf, Option<PathBuf>), WasmHostError> {
    let Some(root) = module_root else {
      let (canon_base, target) = cordis_package_wasm::manifest::sidecar_io::confine_sidecar_with_canon(wasm_path, sidecar_base, prev_canon_base, false).map_err(WasmHostError::CapabilityDenied)?;
      return Ok((target.to_path_buf(), canon_base));
    };
    let canon_root = std::fs::canonicalize(root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize wasm module root {}: {e}", root.display())))?;
    let raw_rel = if !wasm_path.is_absolute() {
      wasm_path
    } else if let Ok(r) = wasm_path.strip_prefix(&canon_root) {
      r
    } else if let Ok(r) = wasm_path.strip_prefix(root) {
      r
    } else {
      let matched = wasm_path.ancestors().skip(1).find_map(|anc| (std::fs::canonicalize(anc).ok().as_deref() == Some(canon_root.as_path())).then(|| wasm_path.strip_prefix(anc).ok()).flatten());
      let Some(r) = matched else {
        return Err(WasmHostError::CapabilityDenied(format!("wasm module path {} escapes configured module root {}", wasm_path.display(), canon_root.display())));
      };
      r
    };
    if let Some(rc_base) = rc_base_dir {
      let (canon_rc, stripped) = cordis_package_wasm::manifest::sidecar_io::confine_sidecar_with_canon(wasm_path, Some(rc_base), prev_canon_base, false).map_err(WasmHostError::CapabilityDenied)?;
      if wasm_path.is_absolute() && stripped == wasm_path {
        let disp = canon_rc.as_deref().unwrap_or(rc_base).display();
        return Err(WasmHostError::CapabilityDenied(format!("wasm module path {} escapes base directory {disp}", wasm_path.display())));
      }
    }
    Ok((raw_rel.to_path_buf(), Some(canon_root)))
  }
  fn hash_bounded_file(path: &Path, max_bytes: usize) -> Option<Blake3Hash> {
    cordis_fs::read_bounded_bytes(path, max_bytes).ok().map(|b| blake3_hash(&b))
  }
  pub fn sidecar_manifest_wasm_name(file_name: &str) -> Option<String> {
    fn strip_suffix_ignore_ascii_case<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
      let idx = s.len().checked_sub(suffix.len())?;
      (s.is_char_boundary(idx) && s[idx..].eq_ignore_ascii_case(suffix)).then(|| &s[..idx])
    }
    let stem = strip_suffix_ignore_ascii_case(file_name, ".postcard")?;
    if is_wasm_path(stem) {
      return Some(stem.to_owned());
    }
    strip_suffix_ignore_ascii_case(stem, ".manifest").filter(|prefix| !prefix.is_empty()).map(|prefix| format!("{prefix}.wasm"))
  }
}

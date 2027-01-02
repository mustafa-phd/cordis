use super::*;

pub(super) type PrevalidatedWasmMap = HashMap<(Vec<String>, Option<String>, String), (std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>;
impl Include {
  pub async fn start(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, None, None, (None, HashMap::new(), None, None)).await
  }
  pub async fn start_with_wasm_loader(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader), None, (None, HashMap::new(), None, None)).await
  }
  fn parse_config_sources(url: &str, content: &str, ov_texts: Vec<(usize, String, String)>) -> Result<(Vec<ConfigValue>, OverlayLayers), IncludeError> {
    let base = crate::yaml::parse_top_level_array(url, content).map_err(LoadReconcileError::Yaml)?;
    let mut layers: OverlayLayers = [None, None, None];
    for (slot, p, t) in ov_texts {
      layers[slot] = Some(parse_overlay_yaml(&p, &t).map_err(|e| IncludeError::from(LoadReconcileError::Yaml(e)))?);
    }
    Ok((base, layers))
  }
  fn active_overlay_layers(layers: &OverlayLayers) -> Vec<Vec<ConfigValue>> {
    layers.iter().flatten().cloned().collect()
  }
  pub(crate) async fn start_with_wasm_loader_and_preloaded(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader, preloaded: PreloadedInclude,
    (manifest_registry, verified_boot, otlp_exporter, oci_materializer): (
      WasmManifestRegistry,
      HashMap<std::path::PathBuf, cordis_package_wasm::VerifiedWasmBundle>,
      Option<cordis_package_wasm::OtlpExporterHandle>,
      Option<OciMaterializer>,
    ),
  ) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader), Some(preloaded), (Some(manifest_registry), verified_boot, otlp_exporter, oci_materializer)).await
  }
  pub(crate) async fn preload_config(fs: &Fs, config: &IncludeConfig) -> Result<PreloadedInclude, IncludeError> {
    let (url, overlay_urls) = Self::resolve_config_urls(fs, config.path.as_str(), config.mode.as_deref())?;
    let (content, base_digest, ov_texts, overlay_digests, digest) = Self::read_config_sources(fs, &url, &overlay_urls).await?;
    let (base_items, overlay_layers) = Self::parse_config_sources(url.as_str(), &content, ov_texts)?;
    let env = config.env.as_deref().map_or_else(|| std::borrow::Cow::Owned(std::env::vars().collect()), std::borrow::Cow::Borrowed);
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { config.env_separator.as_str() };
    let active_layers = Self::active_overlay_layers(&overlay_layers);
    let effective_tree = resolve_effective_tree(&base_items, &active_layers, &config.patches, env.as_ref(), config.env_prefix.as_deref(), env_separator, &config.cli_overrides)?;
    Ok(PreloadedInclude { digest, base_digest, base_items, overlay_layers, overlay_digests, effective_tree })
  }
  pub(crate) fn clear_verified_boot_cache(&self) {
    lock(&lock(&self.state.inner).wasm.verified_boot).clear();
  }
  fn resolve_config_urls(fs: &Fs, path: &str, mode: Option<&str>) -> Result<(Url, [Option<Url>; 3]), IncludeError> {
    let url = fs.resolve(PathInput::from(path))?;
    let p = url.path();
    ensure(p.ends_with(".yml") || p.ends_with(".yaml") || p.ends_with(".json"), || IncludeError::UnsupportedExtension(p.to_owned()))?;
    let overlay_urls = resolve_overlay_paths(p, mode).map_err(|e| IncludeError::InvalidConfig(e.to_string()))?.map(|o| {
      o.map(|ov| {
        let mut u = url.clone();
        (u.set_path(&ov), u).1
      })
    });
    Ok((url, overlay_urls))
  }
  fn serialize_declarations(url: &Url, items: &[ConfigValue]) -> Result<String, IncludeError> {
    if url.path().ends_with(".json") {
      #[cfg(feature = "json")]
      {
        let mut out = crate::yaml::dump_json_array(items);
        if !out.ends_with('\n') {
          out.push('\n');
        }
        return Ok(out);
      }
      #[cfg(not(feature = "json"))]
      return Err(IncludeError::InvalidConfig("writing JSON config files requires the `json` feature".to_owned()));
    }
    let mut out = crate::yaml::dump_yaml(&ConfigValue::Array(items.to_vec()));
    if !out.ends_with('\n') {
      out.push('\n');
    }
    Ok(out)
  }
  async fn write_config_atomic(fs: &Fs, url: &Url, text: &str) -> Result<(), IncludeError> {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let file_name = url.path().rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("cordis.yml");
    let dir_url = url.join("./").unwrap_or_else(|_| url.clone());
    fs.mkdir_all(PathInput::from(dir_url.clone())).await?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.cordis-tmp-{}-{seq}", std::process::id());
    let tmp_url = dir_url.join(&tmp_name).map_err(|e| IncludeError::InvalidConfig(format!("invalid temp path `{tmp_name}`: {e}")))?;
    fs.write_file(PathInput::from(tmp_url.clone()), text.as_bytes().to_vec()).await?;
    if let Err(err) = fs.rename(PathInput::from(tmp_url.clone()), PathInput::from(url.clone())).await {
      let _ = fs.remove(PathInput::from(tmp_url)).await;
      return Err(err.into());
    }
    Ok(())
  }
  async fn read_bounded_config_text(fs: &Fs, url: &Url) -> Result<String, IncludeError> {
    use futures_util::StreamExt;
    let mut stream = fs.file(PathInput::from(url.clone()))?.stream()?;
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
      let bytes = chunk?;
      let next_len = buf.len().saturating_add(bytes.len());
      ensure(!(next_len > MAX_CONFIG_FILE_BYTES), || IncludeError::InvalidConfig(format!("config file `{url}` exceeding maximum allowed size of {MAX_CONFIG_FILE_BYTES} bytes")))?;
      buf.extend_from_slice(&bytes);
    }
    String::from_utf8(buf).map_err(|e| IncludeError::InvalidConfig(format!("config file `{url}` is not valid UTF-8: {e}")))
  }
  async fn read_config_sources(fs: &Fs, url: &Url, overlay_urls: &[Option<Url>; 3]) -> Result<(String, Blake3Hash, Vec<(usize, String, String)>, [Option<Blake3Hash>; 3], Blake3Hash), IncludeError> {
    let content = Self::read_bounded_config_text(fs, url).await?;
    let base_digest = blake3_hash(content.as_bytes());
    let (mut ov_texts, mut ov_digests) = (Vec::new(), [None; 3]);
    for (i, u) in overlay_urls.iter().enumerate() {
      let Some(ov_url) = u else { continue };
      match Self::read_bounded_config_text(fs, ov_url).await {
        Ok(t) => {
          ov_digests[i] = Some(blake3_hash(t.as_bytes()));
          ov_texts.push((i, ov_url.as_str().to_owned(), t));
        }
        Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => {}
        Err(e) => return Err(e),
      }
    }
    let digest = composite_digest(base_digest, &ov_digests);
    Ok((content, base_digest, ov_texts, ov_digests, digest))
  }
  fn canonical_include_key(url: &Url) -> String {
    if url.scheme() == "file"
      && let Ok(path) = url.to_file_path()
    {
      let canon = cordis_fs::canonicalize_best_effort(&path).unwrap_or(path);
      return canon.to_string_lossy().into_owned();
    }
    url.as_str().to_owned()
  }
  async fn start_internal(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>, preloaded: Option<PreloadedInclude>,
    (manifest_registry, verified_boot, otlp_exporter, oci_materializer): (
      Option<WasmManifestRegistry>,
      HashMap<std::path::PathBuf, cordis_package_wasm::VerifiedWasmBundle>,
      Option<cordis_package_wasm::OtlpExporterHandle>,
      Option<OciMaterializer>,
    ),
  ) -> Result<Self, IncludeError> {
    let (url, overlay_urls) = Self::resolve_config_urls(&fs, config.path.as_str(), config.mode.as_deref())?;
    let canon_key = Self::canonical_include_key(&url);
    let mut include_stack: Vec<String> = ctx.meta::<Vec<String>>(INCLUDE_STACK_KEY).map_or_else(Vec::new, |s| (*s).clone());
    if include_stack.iter().any(|entry| entry == &canon_key) {
      include_stack.push(canon_key);
      return Err(IncludeError::InvalidConfig(format!("circular include detected: {}", include_stack.join(" -> "))));
    }
    include_stack.push(canon_key);
    let ctx = ctx.extend_with(INCLUDE_STACK_KEY, include_stack);
    let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
    let fiber_index: FiberIndex = Arc::new(Mutex::new(FxHashMap::default()));
    let base_dir = url.to_file_path().ok().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
    let loader = match (wasm_loader, base_dir.as_ref()) {
      (Some(l), Some(d)) if l.module_root().is_none() => Some(l.with_module_root(d.clone())),
      (l, _) => l,
    };
    let registry = Arc::new(manifest_registry.unwrap_or_else(|| WasmManifestRegistry::from_map(config.wasm_manifests)));
    let wasm = WasmSpawnerState::with_registry(loader, base_dir, registry).with_boot_state(config.wasm_inject, verified_boot).with_otlp_exporter(otlp_exporter);
    let env_map = config.env.unwrap_or_else(|| Arc::new(std::env::vars().collect()));
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR.to_owned() } else { config.env_separator };
    let (reload_tx, _) = tokio::sync::watch::channel(0u64);
    let include = Self {
      state: Arc::new_cyclic(|weak| {
        let spec_env =
          SpecRuntimeEnv { components: components.clone(), global_realms, wasm: wasm.clone(), group_path: Vec::new(), fiber_index: Some(Arc::clone(&fiber_index)), include: Some(weak.clone()) };
        let spawner: SpecSpawner = Arc::new(move |parent_ctx: &Context, decl: ConfigValue| spawn_decl_fiber(parent_ctx, decl, &spec_env));
        let inner = IncludeInner {
          group: Group::with_fiber_index(ctx, spawner, Arc::clone(&fiber_index)),
          components,
          wasm,
          base_items: vec![],
          base_digest: None,
          overlay_layers: [None, None, None],
          overlay_digests: [None; 3],
          effective_tree: vec![],
          programmatic_patches: config.patches,
          patches_dirty: false,
          env: env_map,
          env_prefix: config.env_prefix,
          env_separator,
          cli_overrides: config.cli_overrides,
          env_dirty: false,
          revision: 0,
          cached_digest: None,
          ledger: IntegrityLedger::new(),
          watch: None,
          disposed: false,
        };
        IncludeState {
          fs,
          url,
          overlay_urls,
          dirty_read: AtomicBool::new(false),
          watch_notify: Arc::new(tokio::sync::Notify::new()),
          reload_tx,
          flush_lock: tokio::sync::Mutex::new(()),
          fiber_index,
          oci_materializer,
          inner: Mutex::new(inner),
        }
      }),
    };
    if config.watch {
      include.setup_watch().await?;
    }
    let init_res = if let Some(pre) = preloaded {
      let (revision, components, wasm) = {
        let mut i = lock(&include.state.inner);
        i.base_items = pre.base_items;
        i.base_digest = Some(pre.base_digest);
        i.overlay_layers = pre.overlay_layers;
        i.overlay_digests = pre.overlay_digests;
        (i.revision, i.components.clone(), i.wasm.clone())
      };
      include.finish_reconcile(revision, validate_and_diff(&[], pre.effective_tree, &components)?, components, wasm, Some(pre.digest)).await.map(|_| ())
    } else {
      match include.read_and_reconcile().await {
        Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match config.initial {
          Some(decls) => {
            ensure_valid(&decls)?;
            let text = Self::serialize_declarations(&include.state.url, &decls)?;
            Self::write_config_atomic(&include.state.fs, &include.state.url, &text).await?;
            include.read_and_reconcile().await
          }
          None => Err(IncludeError::NotFound(include.state.url.as_str().to_owned())),
        },
        res => res,
      }
    };
    if let Err(err) = init_res {
      let _ = include.dispose().await;
      return Err(err);
    }
    Ok(include)
  }
  async fn finish_reconcile(
    &self, revision: u64, (effective_tree, actions): (Vec<ConfigValue>, Vec<GroupAction>), components: ComponentMap, wasm: WasmSpawnerState, digest: Option<Blake3Hash>,
  ) -> Result<bool, IncludeError> {
    let st = &self.state;
    let prepared = prevalidate_wasm_actions_async(&actions, wasm, components).await?;
    let mut inner = lock(&st.inner);
    let false = inner.disposed else { return Ok(true) };
    let true = inner.revision == revision else { return Ok(false) };
    let target_rev = revision.wrapping_add(1);
    let prev_active_rev = inner.wasm.active_revision.swap(target_rev, Ordering::AcqRel);
    let mut inserted_keys = Vec::with_capacity(prepared.len());
    {
      let mut pre = lock(&inner.wasm.prevalidated);
      pre.retain(|_, (rev, _, _)| *rev == target_rev);
      prepared.into_iter().for_each(|(k, (p, m))| _ = (inserted_keys.push(k.clone()), pre.insert(k, (target_rev, p, m))));
    }
    if let Err(err) = inner.group.apply_actions(&actions, Some(effective_tree.clone())).map_err(IncludeError::from) {
      inner.wasm.active_revision.store(prev_active_rev, Ordering::Release);
      let mut pre = lock(&inner.wasm.prevalidated);
      inserted_keys.into_iter().for_each(|k| _ = pre.get(&k).is_some_and(|(rev, _, _)| *rev == target_rev).then(|| pre.remove(&k)));
      drop(pre);
      let surviving = inner.group.config_snapshot();
      if inner.effective_tree != surviving {
        (inner.effective_tree, inner.cached_digest) = (surviving, None);
      }
      return Err(err);
    }
    (inner.effective_tree, inner.revision) = (effective_tree, inner.revision.wrapping_add(1));
    digest.map(|d| ((inner.cached_digest, inner.env_dirty, inner.patches_dirty) = (Some(d), false, false), _ = inner.ledger.append_postcard("include.read", &(st.url.as_str(), d))));
    let rev = inner.revision;
    _ = (drop(inner), _ = st.reload_tx.send(rev));
    Ok(true)
  }
  async fn reconcile_items_async(
    &self, base_items: &[ConfigValue], overlay_layers: &OverlayLayers, programmatic_patches: Option<&[PatchOptions]>, digest: Option<Blake3Hash>,
  ) -> Result<(), IncludeError> {
    const MAX_RECONCILE_RETRIES: usize = 16;
    let active_layers = Self::active_overlay_layers(overlay_layers);
    for _ in 0..MAX_RECONCILE_RETRIES {
      let (revision, next_raw) = {
        let i = lock(&self.state.inner);
        let false = i.disposed else { return Ok(()) };
        let patches = programmatic_patches.unwrap_or(&i.programmatic_patches);
        let next = resolve_effective_tree(base_items, &active_layers, patches, i.env.as_ref(), i.env_prefix.as_deref(), &i.env_separator, &i.cli_overrides)?;
        (i.revision, next)
      };
      let next = if let Some(ref materializer) = self.state.oci_materializer { materializer(next_raw).await.map_err(|e| IncludeError::Host(HostError::new("OCI_PULL_FAILED", e)))? } else { next_raw };
      let (staged, components, wasm_ctx) = {
        let i = lock(&self.state.inner);
        let false = i.disposed else { return Ok(()) };
        let true = i.revision == revision else { continue };
        (validate_and_diff(&i.effective_tree, next, &i.components)?, i.components.clone(), i.wasm.clone())
      };
      let false = self.finish_reconcile(revision, staged, components, wasm_ctx, digest).await? else { return Ok(()) };
    }
    Err(IncludeError::InvalidConfig(format!("reconcile exceeded {MAX_RECONCILE_RETRIES} concurrent revision retries")))
  }
  async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let (content, base_digest, ov_texts, overlay_digests, digest) = Self::read_config_sources(&st.fs, &st.url, &st.overlay_urls).await?;
    let false = ({
      let i = lock(&st.inner);
      i.disposed || (!i.env_dirty && !i.patches_dirty && i.cached_digest == Some(digest))
    }) else {
      return Ok(());
    };
    let (base_items, overlay_layers) = Self::parse_config_sources(st.url.as_str(), &content, ov_texts)?;
    self.reconcile_items_async(&base_items, &overlay_layers, None, Some(digest)).await?;
    let mut i = lock(&st.inner);
    if !i.disposed {
      i.base_items = base_items;
      i.base_digest = Some(base_digest);
      i.overlay_layers = overlay_layers;
      i.overlay_digests = overlay_digests;
    }
    Ok(())
  }
  async fn setup_watch(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let names: HashSet<String> = self.watched_urls().into_iter().filter_map(|u| u.path().rsplit('/').next().filter(|s| !s.is_empty()).map(str::to_owned)).collect();
    let dir = st.url.join("./").unwrap_or_else(|_| st.url.clone());
    let watcher = st
      .fs
      .watch_async_with(
        PathInput::from(dir),
        WatchOptions { filter: Some(WatchFilter::Predicate(Arc::new(move |rel, d| !d && names.contains(rel)))), debounce_ms: Some(25), recursive: false, ..Default::default() },
      )
      .await?;
    let weak = Arc::downgrade(&self.state);
    let unsub = watcher.on_event(move |_| _ = weak.upgrade().map(|s| (s.dirty_read.store(true, Ordering::SeqCst), s.watch_notify.notify_one())));
    if let Err(err) = watcher.wait_ready().await {
      unsub();
      watcher.dispose();
      return Err(err.into());
    }
    let (bg, notify) = (self.clone(), Arc::clone(&st.watch_notify));
    let task = Some(tokio::spawn(async move {
      loop {
        notify.notified().await;
        loop {
          let false = lock(&bg.state.inner).disposed else { return };
          let (mut res, deadline) = (bg.flush().await, tokio::time::Instant::now() + std::time::Duration::from_millis(500));
          while res.is_err() && tokio::time::Instant::now() < deadline {
            let false = lock(&bg.state.inner).disposed else { return };
            let next_tick = (tokio::time::Instant::now() + std::time::Duration::from_millis(30)).min(deadline);
            tokio::select! { biased; _ = notify.notified() => {}, _ = tokio::time::sleep_until(next_tick) => {} }
            let false = lock(&bg.state.inner).disposed else { return };
            bg.state.dirty_read.store(true, Ordering::SeqCst);
            res = bg.flush().await;
          }
          let true = (res.is_ok() && bg.state.dirty_read.load(Ordering::SeqCst)) else { break };
        }
      }
    }));
    lock(&st.inner).watch = Some(WatchGuard { watcher, unsub: Some(unsub), task });
    Ok(())
  }
  pub fn url(&self) -> &Url {
    &self.state.url
  }
  pub fn watched_urls(&self) -> Vec<Url> {
    std::iter::once(&self.state.url).chain(self.state.overlay_urls.iter().flatten()).cloned().collect()
  }
  pub fn effective_tree(&self) -> Vec<ConfigValue> {
    lock(&self.state.inner).effective_tree.clone()
  }
  pub fn revision(&self) -> u64 {
    lock(&self.state.inner).revision
  }
  pub fn children(&self) -> Vec<(String, Fiber)> {
    lock(&self.state.inner).group.children()
  }
  pub fn resolve(&self, id: &str) -> Option<Fiber> {
    lock(&self.state.fiber_index).get(id).cloned()
  }
  fn collect_ids(items: &[ConfigValue], out: &mut FxHashSet<String>) {
    for item in items {
      if let Some(id) = item.spec_id() {
        out.insert(id.to_owned());
      }
      if let Some(members) = group_members(item) {
        Self::collect_ids(members, out);
      }
    }
  }
  fn generate_id(items: &[ConfigValue]) -> String {
    static ID_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut existing = FxHashSet::default();
    Self::collect_ids(items, &mut existing);
    loop {
      let n = ID_SEQ.fetch_add(1, Ordering::Relaxed);
      let h = blake3_hash(&n.to_le_bytes());
      let cand = cordis_integrity::encode_hex_lower(&h.as_bytes()[..4]);
      if !existing.contains(&cand) {
        return cand;
      }
    }
  }
  fn insert_into_tree(items: &mut Vec<ConfigValue>, parent: Option<&str>, position: Option<usize>, decl: ConfigValue) -> Result<(), IncludeError> {
    let target = match parent {
      None => items,
      Some(pid) => Self::find_group_members_mut(items, pid).ok_or_else(|| IncludeError::NotFound(format!("group `{pid}`")))?,
    };
    let idx = position.unwrap_or(target.len()).min(target.len());
    target.insert(idx, decl);
    Ok(())
  }
  fn find_group_members_mut<'a>(items: &'a mut [ConfigValue], group_id: &str) -> Option<&'a mut Vec<ConfigValue>> {
    for item in items {
      if item.spec_id() == Some(group_id) {
        return group_members_mut(item);
      }
      if let Some(members) = group_members_mut(item)
        && let Some(found) = Self::find_group_members_mut(members, group_id)
      {
        return Some(found);
      }
    }
    None
  }
  fn remove_from_tree(items: &mut Vec<ConfigValue>, id: &str) -> Option<ConfigValue> {
    if let Some(pos) = items.iter().position(|d| d.spec_id() == Some(id)) {
      return Some(items.remove(pos));
    }
    for item in items.iter_mut() {
      if let Some(members) = group_members_mut(item)
        && let Some(removed) = Self::remove_from_tree(members, id)
      {
        return Some(removed);
      }
    }
    None
  }
  fn find_in_tree_mut<'a>(items: &'a mut [ConfigValue], id: &str) -> Option<&'a mut ConfigValue> {
    for item in items {
      if item.spec_id() == Some(id) {
        return Some(item);
      }
      if let Some(members) = group_members_mut(item)
        && let Some(found) = Self::find_in_tree_mut(members, id)
      {
        return Some(found);
      }
    }
    None
  }
  fn reorder_in_tree_mut<'a>(items: &'a mut Vec<ConfigValue>, id: &str, position: usize) -> Option<&'a mut ConfigValue> {
    if let Some(pos) = items.iter().position(|d| d.spec_id() == Some(id)) {
      let entry = items.remove(pos);
      let idx = position.min(items.len());
      items.insert(idx, entry);
      return items.get_mut(idx);
    }
    for item in items.iter_mut() {
      if let Some(members) = group_members_mut(item)
        && let Some(found) = Self::reorder_in_tree_mut(members, id, position)
      {
        return Some(found);
      }
    }
    None
  }
  fn contains_id(item: &ConfigValue, target: &str) -> bool {
    if item.spec_id() == Some(target) {
      return true;
    }
    group_members(item).is_some_and(|ms| ms.iter().any(|m| Self::contains_id(m, target)))
  }
  fn validate_unique_tree_ids(items: &[ConfigValue], seen: &mut FxHashSet<String>) -> Result<(), IncludeError> {
    ensure_valid(items)?;
    for item in items {
      let Some(id) = item.spec_id() else {
        return Err(IncludeError::InvalidConfig("declaration missing `id`".to_owned()));
      };
      if !seen.insert(id.to_owned()) {
        return Err(IncludeError::InvalidConfig(format!("duplicate declaration id `{id}`")));
      }
      if item.spec_name() == Some(GROUP_NAME) {
        let members = group_items_checked(item).map_err(IncludeError::InvalidConfig)?;
        Self::validate_unique_tree_ids(members, seen)?;
      }
    }
    Ok(())
  }
  async fn check_disk_digest(fs: &Fs, url: &Url, expected: Option<Blake3Hash>) -> Result<Option<String>, IncludeError> {
    let Some(exp) = expected else { return Ok(None) };
    match Self::read_bounded_config_text(fs, url).await {
      Ok(text) if blake3_hash(text.as_bytes()) == exp => Ok(Some(text)),
      Ok(_) => Err(IncludeError::Conflict(format!("external modification detected on `{url}`; call refresh() before committing"))),
      Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => Err(IncludeError::Conflict(format!("config file `{url}` was removed externally; call refresh() before committing"))),
      Err(e) => Err(e),
    }
  }
  fn clear_overlay_overrides(layer: &mut Vec<ConfigValue>, id: &str, patched_keys: &[String]) -> bool {
    let mut changed = false;
    layer.retain_mut(|entry| {
      if entry.spec_id() != Some(id) {
        return true;
      }
      if let Some(obj) = entry.as_object_mut() {
        for k in patched_keys {
          if k != "id" && obj.remove(k).is_some() {
            changed = true;
          }
        }
        obj.iter().any(|(k, _)| k != "id" && k != "name")
      } else {
        true
      }
    });
    changed
  }
  fn clear_patch_overrides(patches: &mut Vec<PatchOptions>, id: &str, patched_keys: &[String]) {
    patches.retain_mut(|p| {
      if p.id.as_deref() == Some(id) && p.insert.is_none() {
        for k in patched_keys {
          p.overrides.remove(k);
        }
        !p.overrides.is_empty()
      } else {
        true
      }
    });
  }
  fn remove_from_patches(patches: &mut Vec<PatchOptions>, id: &str) -> bool {
    let mut removed = false;
    patches.retain_mut(|p| {
      if let Some(ref mut ins) = p.insert {
        if Self::remove_from_tree(ins, id).is_some() {
          removed = true;
        }
        return !ins.is_empty();
      }
      if p.id.as_deref() == Some(id) {
        removed = true;
        return false;
      }
      true
    });
    removed
  }
  async fn apply_mutation<T>(&self, mutate: impl FnOnce(&mut Vec<ConfigValue>, &mut OverlayLayers, &mut Vec<PatchOptions>) -> Result<(T, bool, [bool; 3]), IncludeError>) -> Result<T, IncludeError> {
    let _guard = self.state.flush_lock.lock().await;
    let (prev_base, prev_overlays, prev_patches) = {
      let i = lock(&self.state.inner);
      if i.disposed {
        return Err(IncludeError::InvalidConfig("include instance is disposed".to_owned()));
      }
      (i.base_items.clone(), i.overlay_layers.clone(), i.programmatic_patches.clone())
    };
    let (mut next_base, mut next_overlays, mut next_patches) = (prev_base.clone(), prev_overlays.clone(), prev_patches.clone());
    let (result, base_dirty, overlay_dirty) = mutate(&mut next_base, &mut next_overlays, &mut next_patches)?;
    let mut seen = FxHashSet::default();
    Self::validate_unique_tree_ids(&next_base, &mut seen)?;
    self.reconcile_items_async(&next_base, &next_overlays, Some(&next_patches), None).await?;
    {
      let mut i = lock(&self.state.inner);
      i.base_items = next_base;
      i.overlay_layers = next_overlays;
      i.programmatic_patches = next_patches;
    }
    if (base_dirty || overlay_dirty.iter().any(|&d| d))
      && let Err(err) = self.commit_locked(base_dirty, overlay_dirty, Some((&prev_base, &prev_overlays))).await
    {
      {
        let mut i = lock(&self.state.inner);
        i.base_items = prev_base.clone();
        i.overlay_layers = prev_overlays.clone();
        i.programmatic_patches = prev_patches.clone();
      }
      let _ = self.reconcile_items_async(&prev_base, &prev_overlays, Some(&prev_patches), None).await;
      return Err(err);
    }
    Ok(result)
  }
  pub async fn create(&self, mut decl: ConfigValue, parent: Option<&str>, position: Option<usize>) -> Result<String, IncludeError> {
    if decl.as_object_ref().is_none() {
      return Err(IncludeError::InvalidConfig("declaration must be an object".to_owned()));
    }
    self
      .apply_mutation(move |base, _, _| {
        let Some(obj) = decl.as_object_mut() else {
          return Err(IncludeError::InvalidConfig("declaration must be an object".to_owned()));
        };
        let id = match obj.get("id").and_then(ConfigValue::as_str).filter(|s| !s.is_empty()) {
          Some(existing) => existing.to_owned(),
          None => {
            let generated = Self::generate_id(base);
            obj.insert("id".to_owned(), ConfigValue::String(generated.clone()));
            generated
          }
        };
        Self::insert_into_tree(base, parent, position, decl)?;
        Ok((id, true, [false; 3]))
      })
      .await
  }
  pub async fn update(&self, id: &str, patch: ConfigValue, parent: Option<Option<&str>>, position: Option<usize>) -> Result<(), IncludeError> {
    let Some(patch_obj) = patch.as_object_ref() else {
      return Err(IncludeError::InvalidConfig("update patch must be an object".to_owned()));
    };
    let patched_keys: Vec<String> = patch_obj.iter().filter(|(k, _)| k.as_str() != "id").map(|(k, _)| k.clone()).collect();
    let merge_patch = |target: &mut ConfigValue| -> Result<(), IncludeError> {
      let Some(obj) = target.as_object_mut() else {
        return Err(IncludeError::InvalidConfig(format!("declaration `{id}` is not an object")));
      };
      for (k, v) in patch_obj {
        if k == "id" {
          continue;
        }
        if matches!(v, ConfigValue::Null) {
          obj.remove(k);
        } else {
          obj.insert(k.clone(), v.clone());
        }
      }
      Ok(())
    };
    let apply_in_tree = |items: &mut Vec<ConfigValue>| -> Result<bool, IncludeError> {
      if let Some(target_parent) = parent {
        let Some(mut entry) = Self::remove_from_tree(items, id) else { return Ok(false) };
        if let Some(pid) = target_parent
          && Self::contains_id(&entry, pid)
        {
          return Err(IncludeError::InvalidConfig(format!("cannot move declaration `{id}` into itself")));
        }
        merge_patch(&mut entry)?;
        Self::insert_into_tree(items, target_parent, position, entry)?;
        Ok(true)
      } else if let Some(pos) = position {
        let Some(entry) = Self::reorder_in_tree_mut(items, id, pos) else { return Ok(false) };
        merge_patch(entry)?;
        Ok(true)
      } else {
        let Some(entry) = Self::find_in_tree_mut(items, id) else { return Ok(false) };
        merge_patch(entry)?;
        Ok(true)
      }
    };
    self
      .apply_mutation(|base, overlays, patches| {
        let mut overlay_dirty = [false; 3];
        if apply_in_tree(base)? {
          for (slot, layer_opt) in overlays.iter_mut().enumerate() {
            if let Some(layer) = layer_opt
              && Self::clear_overlay_overrides(layer, id, &patched_keys)
            {
              overlay_dirty[slot] = true;
            }
          }
          Self::clear_patch_overrides(patches, id, &patched_keys);
          return Ok(((), true, overlay_dirty));
        }
        for slot in (0..3).rev() {
          if let Some(ref mut layer) = overlays[slot]
            && apply_in_tree(layer)?
          {
            overlay_dirty[slot] = true;
            for higher in (slot + 1)..3 {
              if let Some(ref mut hi) = overlays[higher]
                && Self::clear_overlay_overrides(hi, id, &patched_keys)
              {
                overlay_dirty[higher] = true;
              }
            }
            Self::clear_patch_overrides(patches, id, &patched_keys);
            return Ok(((), false, overlay_dirty));
          }
        }
        for p in patches.iter_mut() {
          if let Some(ref mut ins) = p.insert
            && apply_in_tree(ins)?
          {
            Self::clear_patch_overrides(patches, id, &patched_keys);
            return Ok(((), false, [false; 3]));
          }
        }
        Err(IncludeError::NotFound(id.to_owned()))
      })
      .await
  }
  pub async fn remove(&self, id: &str) -> Result<(), IncludeError> {
    self
      .apply_mutation(|base, overlays, patches| {
        let base_removed = Self::remove_from_tree(base, id).is_some();
        let mut overlay_dirty = [false; 3];
        for (slot, layer_opt) in overlays.iter_mut().enumerate() {
          if let Some(layer) = layer_opt
            && Self::remove_from_tree(layer, id).is_some()
          {
            overlay_dirty[slot] = true;
          }
        }
        let patch_removed = Self::remove_from_patches(patches, id);
        if !base_removed && !overlay_dirty.iter().any(|&d| d) && !patch_removed {
          return Err(IncludeError::NotFound(id.to_owned()));
        }
        Ok(((), base_removed, overlay_dirty))
      })
      .await
  }
  async fn read_actual_disk_digest(fs: &Fs, url: &Url, fallback: Option<Blake3Hash>) -> Option<Blake3Hash> {
    match Self::read_bounded_config_text(fs, url).await {
      Ok(text) => Some(blake3_hash(text.as_bytes())),
      Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => None,
      Err(_) => fallback,
    }
  }
  async fn commit_locked(&self, write_base: bool, dirty_overlays: [bool; 3], prev_snapshot: Option<(&[ConfigValue], &OverlayLayers)>) -> Result<(), IncludeError> {
    enum CommitSlot {
      Base,
      Overlay(usize),
    }
    struct StagedWrite<'a> {
      slot: CommitSlot,
      url: &'a Url,
      new_text: String,
      new_digest: Blake3Hash,
      prev_text: Option<String>,
      prev_digest: Option<Blake3Hash>,
    }
    let (base_items, base_digest, overlay_layers, orig_overlay_digests) = {
      let i = lock(&self.state.inner);
      if i.disposed {
        return Ok(());
      }
      (i.base_items.clone(), i.base_digest, i.overlay_layers.clone(), i.overlay_digests)
    };
    let mut overlay_digests = orig_overlay_digests;
    let mut staged: Vec<StagedWrite<'_>> = Vec::with_capacity(4);
    if write_base {
      let disk_prev = Self::check_disk_digest(&self.state.fs, &self.state.url, base_digest).await?;
      let new_text = Self::serialize_declarations(&self.state.url, &base_items)?;
      let new_digest = blake3_hash(new_text.as_bytes());
      let prev_text = match (disk_prev, prev_snapshot) {
        (Some(t), _) => Some(t),
        (None, Some((pb, _))) if base_digest.is_some() => Some(Self::serialize_declarations(&self.state.url, pb)?),
        _ => None,
      };
      staged.push(StagedWrite { slot: CommitSlot::Base, url: &self.state.url, new_text, new_digest, prev_text, prev_digest: base_digest });
    }
    for (slot, dirty) in dirty_overlays.iter().enumerate() {
      if *dirty && let Some(ref ov_url) = self.state.overlay_urls[slot] {
        let disk_prev = Self::check_disk_digest(&self.state.fs, ov_url, overlay_digests[slot]).await?;
        if let Some(ref items) = overlay_layers[slot] {
          let new_text = Self::serialize_declarations(ov_url, items)?;
          let new_digest = blake3_hash(new_text.as_bytes());
          let prev_text = match (disk_prev, prev_snapshot) {
            (Some(t), _) => Some(t),
            (None, Some((_, po))) if overlay_digests[slot].is_some() => po[slot].as_deref().map(|items| Self::serialize_declarations(ov_url, items)).transpose()?,
            _ => None,
          };
          staged.push(StagedWrite { slot: CommitSlot::Overlay(slot), url: ov_url, new_text, new_digest, prev_text, prev_digest: overlay_digests[slot] });
        }
      }
    }
    let mut new_base_digest = base_digest;
    let mut written: Vec<usize> = Vec::with_capacity(staged.len());
    for (idx, entry) in staged.iter().enumerate() {
      if let Err(err) = Self::write_config_atomic(&self.state.fs, entry.url, &entry.new_text).await {
        let mut rollback_base_digest = base_digest;
        let mut rollback_overlay_digests = orig_overlay_digests;
        let mut digest_changed = false;
        for w_idx in written.into_iter().rev() {
          let w = &staged[w_idx];
          let restored_digest = match &w.prev_text {
            Some(prev_text) => match Self::write_config_atomic(&self.state.fs, w.url, prev_text).await {
              Ok(()) => w.prev_digest.or_else(|| Some(blake3_hash(prev_text.as_bytes()))),
              Err(_) => Self::read_actual_disk_digest(&self.state.fs, w.url, Some(w.new_digest)).await,
            },
            None => match self.state.fs.remove(PathInput::from(w.url.clone())).await {
              Ok(()) => None,
              Err(e) if e.code == FsErrorCode::NotFound => None,
              Err(_) => Self::read_actual_disk_digest(&self.state.fs, w.url, Some(w.new_digest)).await,
            },
          };
          match w.slot {
            CommitSlot::Base if restored_digest != rollback_base_digest => {
              rollback_base_digest = restored_digest;
              digest_changed = true;
            }
            CommitSlot::Overlay(s) if restored_digest != rollback_overlay_digests[s] => {
              rollback_overlay_digests[s] = restored_digest;
              digest_changed = true;
            }
            _ => {}
          }
        }
        if digest_changed {
          let mut i = lock(&self.state.inner);
          i.base_digest = rollback_base_digest;
          i.overlay_digests = rollback_overlay_digests;
          i.cached_digest = None;
        }
        return Err(err);
      }
      written.push(idx);
      match entry.slot {
        CommitSlot::Base => new_base_digest = Some(entry.new_digest),
        CommitSlot::Overlay(s) => overlay_digests[s] = Some(entry.new_digest),
      }
    }
    let mut i = lock(&self.state.inner);
    i.base_digest = new_base_digest;
    i.overlay_digests = overlay_digests;
    if let Some(bd) = new_base_digest {
      let digest = composite_digest(bd, &overlay_digests);
      i.cached_digest = Some(digest);
      let _ = i.ledger.append_postcard("include.write", &(self.state.url.as_str(), digest));
    }
    Ok(())
  }
  pub async fn commit(&self) -> Result<(), IncludeError> {
    let _guard = self.state.flush_lock.lock().await;
    self.commit_locked(true, [false; 3], None).await
  }
  pub fn wasm_plugins(&self) -> WasmPluginTable {
    lock(&self.state.inner).wasm.plugins.clone()
  }
  pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
    lock(&self.state.inner).ledger.verify()
  }
  pub fn ledger_snapshot(&self) -> IntegrityLedger {
    lock(&self.state.inner).ledger.clone()
  }
  pub fn subscribe_reload(&self) -> tokio::sync::watch::Receiver<u64> {
    self.state.reload_tx.subscribe()
  }
  pub async fn refresh(&self) -> Result<(), IncludeError> {
    self.state.dirty_read.store(true, Ordering::SeqCst);
    self.flush().await
  }
  fn bump_revision_with(&self, f: impl FnOnce(&mut IncludeInner)) {
    let mut i = lock(&self.state.inner);
    f(&mut i);
    i.revision = i.revision.wrapping_add(1);
  }
  pub async fn refresh_with_env(&self, env: Arc<HashMap<String, String>>) -> Result<(), IncludeError> {
    self.bump_revision_with(|i| (i.env, i.env_dirty) = (env, true));
    self.refresh().await
  }
  pub async fn refresh_with_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
    self.bump_revision_with(|i| (i.programmatic_patches, i.patches_dirty) = (patches, true));
    self.refresh().await
  }
  pub async fn flush(&self) -> Result<(), IncludeError> {
    let _guard = self.state.flush_lock.lock().await;
    if self.state.dirty_read.swap(false, Ordering::SeqCst) { self.read_and_reconcile().await } else { Ok(()) }
  }
  pub async fn settle(&self) -> Result<(), IncludeError> {
    let group = lock(&self.state.inner).group.clone();
    group.settle().await.map_err(IncludeError::from)
  }
  pub async fn dispose(&self) -> Result<(), IncludeError> {
    let (group, watch) = {
      let mut i = lock(&self.state.inner);
      let false = i.disposed else { return Ok(()) };
      _ = (i.disposed = true, lock(&i.wasm.prevalidated).clear());
      (i.group.clone(), i.watch.take())
    };
    _ = (self.state.watch_notify.notify_one(), drop(watch));
    group.dispose().await;
    Ok(())
  }
}

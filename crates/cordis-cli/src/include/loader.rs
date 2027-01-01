use super::*;

pub(super) type PrevalidatedWasmMap = HashMap<(Vec<String>, Option<String>, String), (std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>;
impl Include {
  pub async fn start(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, None, None, (None, HashMap::new())).await
  }
  pub async fn start_with_wasm_loader(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader), None, (None, HashMap::new())).await
  }
  fn parse_config_sources(url: &str, content: &str, ov_texts: Vec<(usize, String, String)>) -> Result<(Vec<ConfigValue>, Vec<Vec<ConfigValue>>), IncludeError> {
    let base = crate::yaml::parse_top_level_array(url, content).map_err(LoadReconcileError::Yaml)?;
    let layers = ov_texts.into_iter().map(|(_, p, t)| parse_overlay_yaml(&p, &t).map_err(|e| IncludeError::from(LoadReconcileError::Yaml(e)))).collect::<Result<Vec<_>, _>>()?;
    Ok((base, layers))
  }
  pub(crate) async fn start_with_wasm_loader_and_preloaded(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader, preloaded: PreloadedInclude,
    (manifest_registry, verified_boot): (WasmManifestRegistry, HashMap<std::path::PathBuf, cordis_package_wasm::VerifiedWasmBundle>),
  ) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader), Some(preloaded), (Some(manifest_registry), verified_boot)).await
  }
  pub(crate) async fn preload_config(fs: &Fs, config: &IncludeConfig) -> Result<PreloadedInclude, IncludeError> {
    let (url, overlay_urls) = Self::resolve_config_urls(fs, config.path.as_str(), config.mode.as_deref())?;
    let (content, ov_texts, digest) = Self::read_config_sources(fs, &url, &overlay_urls).await?;
    let (base_items, overlay_layers) = Self::parse_config_sources(url.as_str(), &content, ov_texts)?;
    let env = config.env.as_deref().map_or_else(|| std::borrow::Cow::Owned(std::env::vars().collect()), std::borrow::Cow::Borrowed);
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { config.env_separator.as_str() };
    let effective_tree = resolve_effective_tree(&base_items, &overlay_layers, &config.patches, env.as_ref(), config.env_prefix.as_deref(), env_separator, &config.cli_overrides)?;
    Ok(PreloadedInclude { digest, effective_tree })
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
  async fn read_config_sources(fs: &Fs, url: &Url, overlay_urls: &[Option<Url>; 3]) -> Result<(String, Vec<(usize, String, String)>, Blake3Hash), IncludeError> {
    let content = Self::read_bounded_config_text(fs, url).await?;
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
    let digest = composite_digest(blake3_hash(content.as_bytes()), &ov_digests);
    Ok((content, ov_texts, digest))
  }
  async fn start_internal(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>, preloaded: Option<PreloadedInclude>,
    (manifest_registry, verified_boot): (Option<WasmManifestRegistry>, HashMap<std::path::PathBuf, cordis_package_wasm::VerifiedWasmBundle>),
  ) -> Result<Self, IncludeError> {
    let (url, overlay_urls) = Self::resolve_config_urls(&fs, config.path.as_str(), config.mode.as_deref())?;
    let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
    let (wasm, spawner) = {
      let base_dir = url.to_file_path().ok().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
      let loader = match (wasm_loader, base_dir.as_ref()) {
        (Some(l), Some(d)) if l.module_root().is_none() => Some(l.with_module_root(d.clone())),
        (l, _) => l,
      };
      let registry = Arc::new(manifest_registry.unwrap_or_else(|| WasmManifestRegistry::from_map(config.wasm_manifests)));
      let wasm = WasmSpawnerState::with_registry(loader, base_dir, registry).with_boot_state(config.wasm_inject, verified_boot);
      let env = SpecRuntimeEnv { components: components.clone(), global_realms, wasm: wasm.clone(), group_path: Vec::new() };
      let spawner: SpecSpawner = Arc::new(move |parent_ctx: &Context, decl: ConfigValue| spawn_decl_fiber(parent_ctx, decl, &env));
      (wasm, spawner)
    };
    let env = config.env.unwrap_or_else(|| Arc::new(std::env::vars().collect()));
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR.to_owned() } else { config.env_separator };
    let (reload_tx, _) = tokio::sync::watch::channel(0u64);
    let inner = IncludeInner {
      group: Group::new(ctx, spawner),
      components,
      wasm,
      effective_tree: vec![],
      programmatic_patches: config.patches,
      patches_dirty: false,
      env,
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
    let include = Self {
      state: Arc::new(IncludeState {
        fs,
        url,
        overlay_urls,
        dirty_read: AtomicBool::new(false),
        watch_notify: Arc::new(tokio::sync::Notify::new()),
        reload_tx,
        flush_lock: tokio::sync::Mutex::new(()),
        inner: Mutex::new(inner),
      }),
    };
    if config.watch {
      include.setup_watch().await?;
    }
    let init_res = if let Some(pre) = preloaded {
      let (revision, components, wasm) = {
        let i = lock(&include.state.inner);
        (i.revision, i.components.clone(), i.wasm.clone())
      };
      include.finish_reconcile(revision, validate_and_diff(&[], pre.effective_tree, &components)?, components, wasm, Some(pre.digest)).await.map(|_| ())
    } else {
      match include.read_and_reconcile().await {
        Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match config.initial {
          Some(decls) => include.reconcile_items_async(&decls, &[], None).await,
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
  async fn reconcile_items_async(&self, base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>], digest: Option<Blake3Hash>) -> Result<(), IncludeError> {
    const MAX_RECONCILE_RETRIES: usize = 16;
    for _ in 0..MAX_RECONCILE_RETRIES {
      let (revision, staged, components, wasm_ctx) = {
        let i = lock(&self.state.inner);
        let false = i.disposed else { return Ok(()) };
        let next = resolve_effective_tree(base_items, overlay_layers, &i.programmatic_patches, i.env.as_ref(), i.env_prefix.as_deref(), &i.env_separator, &i.cli_overrides)?;
        (i.revision, validate_and_diff(&i.effective_tree, next, &i.components)?, i.components.clone(), i.wasm.clone())
      };
      let false = self.finish_reconcile(revision, staged, components, wasm_ctx, digest).await? else { return Ok(()) };
    }
    Err(IncludeError::InvalidConfig(format!("reconcile exceeded {MAX_RECONCILE_RETRIES} concurrent revision retries")))
  }
  async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let (content, ov_texts, digest) = Self::read_config_sources(&st.fs, &st.url, &st.overlay_urls).await?;
    let false = ({
      let i = lock(&st.inner);
      i.disposed || (!i.env_dirty && !i.patches_dirty && i.cached_digest == Some(digest))
    }) else {
      return Ok(());
    };
    let (base_items, overlay_layers) = Self::parse_config_sources(st.url.as_str(), &content, ov_texts)?;
    self.reconcile_items_async(&base_items, &overlay_layers, Some(digest)).await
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

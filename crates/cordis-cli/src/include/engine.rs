use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger, blake3_hash};
use cordis_core::lock::lock;
use cordis_core::{Context, Fiber};
use cordis_fs::{FileRef, Fs, FsErrorCode, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_spec::ConfigValue;
use url::Url;

use super::error::{IncludeError, LoadReconcileError};
use super::group::{Group, GroupAction, diff_group};
use super::host::{
    ComponentMap, GlobalRealmMap, SpecRuntimeEnv, build_spec_spawner_from_env, validate_decl_target,
};
use super::interpolate::interpolate_env_items_with_provenance;
use super::patch::{PatchOptions, apply_patches};
use super::patch::{overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths};
use super::provenance::{
    DEFAULT_ENV_SEPARATOR, PRECEDENCE_BASE, PRECEDENCE_ENV_PREFIXED, PRECEDENCE_OVERLAY_BASE,
    ProvenanceMap, ProvenanceSnapshot, ProvenanceSource, ValueProvenance, bind_prefixed_env,
    record_decls_provenance, record_patches_provenance, snapshot_provenance,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use super::wasm::{
    WasmPluginTable, WasmSpawnerState, prevalidate_wasm_actions_async, validate_wasm_actions_sync,
};
use super::yaml::parse_top_level_array;

#[derive(Debug, Clone)]
pub struct IncludeConfig {
    pub path: String,
    pub mode: Option<String>,
    pub initial: Option<Vec<ConfigValue>>,
    pub patches: Vec<PatchOptions>,
    pub watch: bool,
    pub env: Option<Arc<HashMap<String, String>>>,
    pub env_prefix: Option<String>,
    pub env_separator: String,
}

impl Default for IncludeConfig {
    fn default() -> Self {
        Self {
            path: String::new(),
            mode: None,
            initial: None,
            patches: Vec::new(),
            watch: false,
            env: None,
            env_prefix: None,
            env_separator: DEFAULT_ENV_SEPARATOR.to_owned(),
        }
    }
}

impl IncludeConfig {
    #[must_use]
    pub fn with_env(mut self, env: Arc<HashMap<String, String>>) -> Self {
        self.env = Some(env);
        self
    }

    #[must_use]
    pub fn with_env_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.env_prefix = Some(prefix.into());
        self
    }

    #[must_use]
    pub fn with_env_separator(mut self, separator: impl Into<String>) -> Self {
        self.env_separator = separator.into();
        self
    }
}

struct StagedReconcile {
    effective_tree: Vec<ConfigValue>,
    provenance: ProvenanceMap,
    actions: Vec<GroupAction>,
}

struct StageInput<'a> {
    base_source: &'a str,
    base_items: &'a [ConfigValue],
    overlay_layers: &'a [(usize, String, Vec<ConfigValue>)],
    programmatic_patches: &'a [PatchOptions],
    env: &'a HashMap<String, String>,
    env_prefix: Option<&'a str>,
    env_separator: &'a str,
    prev_effective_tree: &'a [ConfigValue],
    components: &'a ComponentMap,
}

fn stage_reconcile(input: StageInput<'_>) -> Result<StagedReconcile, IncludeError> {
    let mut provenance = ProvenanceMap::new();
    let base_prov = ValueProvenance::new(
        ProvenanceSource::BaseFile {
            path: input.base_source.to_owned(),
        },
        PRECEDENCE_BASE,
    );
    record_decls_provenance(input.base_items, &base_prov, &mut provenance);

    let overlay_patches = if input.overlay_layers.is_empty() {
        Vec::new()
    } else {
        for (layer_idx, path, items) in input.overlay_layers {
            let prov = ValueProvenance::new(
                ProvenanceSource::OverlayFile {
                    path: path.clone(),
                    layer: *layer_idx,
                },
                PRECEDENCE_OVERLAY_BASE.saturating_add(*layer_idx as u16),
            );
            record_decls_provenance(items, &prov, &mut provenance);
        }
        let slices: Vec<&[ConfigValue]> = input
            .overlay_layers
            .iter()
            .map(|(_, _, items)| items.as_slice())
            .collect();
        overlay_layers_to_patches(input.base_items, &slices)
    };

    if !input.programmatic_patches.is_empty() {
        record_patches_provenance(input.programmatic_patches, &mut provenance);
    }

    let candidate_owned = if overlay_patches.is_empty() && input.programmatic_patches.is_empty() {
        None
    } else if overlay_patches.is_empty() {
        Some(apply_patches(input.base_items, input.programmatic_patches).data)
    } else if input.programmatic_patches.is_empty() {
        Some(apply_patches(input.base_items, &overlay_patches).data)
    } else {
        let mut combined = overlay_patches;
        combined.extend_from_slice(input.programmatic_patches);
        Some(apply_patches(input.base_items, &combined).data)
    };
    let candidate_slice = candidate_owned.as_deref().unwrap_or(input.base_items);

    let (mut interpolated, issues) = interpolate_env_items_with_provenance(
        candidate_slice,
        input.env,
        &[],
        Some(&mut provenance),
    );
    if !issues.is_empty() {
        return Err(LoadReconcileError::EnvInterpolation(issues).into());
    }

    if let Some(prefix) = input.env_prefix.filter(|p| !p.is_empty()) {
        for (path, var) in
            bind_prefixed_env(&mut interpolated, input.env, prefix, input.env_separator)
        {
            provenance.insert(
                path,
                ValueProvenance::new(
                    ProvenanceSource::EnvPrefixed { var },
                    PRECEDENCE_ENV_PREFIXED,
                ),
            );
        }
    }

    let actions = diff_group(input.prev_effective_tree, &interpolated);
    for a in &actions {
        if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
            validate_decl_target(config, input.components, false)?;
        }
    }

    Ok(StagedReconcile {
        effective_tree: interpolated,
        provenance,
        actions,
    })
}

fn composite_digest(base: Blake3Hash, overlays: &[Option<Blake3Hash>; 3]) -> Blake3Hash {
    if overlays.iter().all(Option::is_none) {
        return base;
    }
    let mut buf = [0u8; 32 + 3 * 33];
    buf[..32].copy_from_slice(base.as_bytes());
    for (i, h) in overlays.iter().enumerate() {
        if let Some(h) = h {
            buf[32 + i * 33] = 1;
            buf[33 + i * 33..65 + i * 33].copy_from_slice(h.as_bytes());
        }
    }
    blake3_hash(&buf)
}

struct WatchGuard {
    watcher: Arc<Watcher>,
    unsub: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(not(target_arch = "wasm32"))]
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for WatchGuard {
    fn drop(&mut self) {
        if let Some(u) = self.unsub.take() {
            u();
        }
        self.watcher.dispose();
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

struct IncludeInner {
    group: Group,
    components: ComponentMap,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    wasm: WasmSpawnerState,
    effective_tree: Vec<ConfigValue>,
    provenance: ProvenanceMap,
    programmatic_patches: Vec<PatchOptions>,
    patches_dirty: bool,
    env: Arc<HashMap<String, String>>,
    env_prefix: Option<String>,
    env_separator: String,
    env_dirty: bool,
    revision: u64,
    cached_digest: Option<Blake3Hash>,
    ledger: IntegrityLedger,
    watch: Option<WatchGuard>,
    disposed: bool,
}

impl IncludeInner {
    fn commit_staged(&mut self, staged: StagedReconcile) -> Result<(), IncludeError> {
        self.group
            .apply_actions_with_config(&staged.actions, staged.effective_tree.clone())?;
        self.effective_tree = staged.effective_tree;
        self.provenance = staged.provenance;
        self.revision = self.revision.wrapping_add(1);
        Ok(())
    }

    fn reconcile_locked(
        &mut self,
        base_source: &str,
        base_items: &[ConfigValue],
        overlay_layers: &[(usize, String, Vec<ConfigValue>)],
    ) -> Result<(), IncludeError> {
        let staged = stage_reconcile(StageInput {
            base_source,
            base_items,
            overlay_layers,
            programmatic_patches: &self.programmatic_patches,
            env: self.env.as_ref(),
            env_prefix: self.env_prefix.as_deref(),
            env_separator: &self.env_separator,
            prev_effective_tree: &self.effective_tree,
            components: &self.components,
        })?;
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        {
            let loader = lock(&self.wasm.loader).clone();
            validate_wasm_actions_sync(
                &staged.actions,
                self.wasm.base_dir.as_deref(),
                loader.as_ref(),
                &self.components,
            )?;
        }
        self.commit_staged(staged)
    }
}

struct IncludeState {
    fs: Fs,
    url: Url,
    overlay_urls: [Option<Url>; 3],
    dirty_read: AtomicBool,
    #[cfg(not(target_arch = "wasm32"))]
    watch_notify: Arc<tokio::sync::Notify>,
    #[cfg(not(target_arch = "wasm32"))]
    flush_lock: tokio::sync::Mutex<()>,
    inner: Mutex<IncludeInner>,
}

impl IncludeState {
    fn file(&self, u: &Url) -> Result<FileRef, IncludeError> {
        Ok(self.fs.file(PathInput::from(u.clone()))?)
    }
}

#[derive(Clone)]
pub struct Include {
    state: Arc<IncludeState>,
}

impl Include {
    pub async fn start(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
    ) -> Result<Self, IncludeError> {
        Self::start_internal(
            ctx,
            fs,
            config,
            components,
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            None,
        )
        .await
    }

    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub async fn start_with_wasm_loader(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
        wasm_loader: cordis_package_wasm::WasmPluginLoader,
        _expr_evaluator: Option<()>,
    ) -> Result<Self, IncludeError> {
        Self::start_internal(ctx, fs, config, components, Some(wasm_loader)).await
    }

    async fn start_internal(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))] wasm_loader: Option<
            cordis_package_wasm::WasmPluginLoader,
        >,
    ) -> Result<Self, IncludeError> {
        let url = fs.resolve(PathInput::from(config.path.as_str()))?;
        let p = url.path();
        if !(p.ends_with(".yml") || p.ends_with(".yaml") || p.ends_with(".json")) {
            return Err(IncludeError::UnsupportedExtension(p.to_owned()));
        }
        let overlay_urls = resolve_overlay_paths(p, config.mode.as_deref())
            .map_err(|e| IncludeError::InvalidConfig(e.to_string()))?
            .map(|o| {
                o.map(|path| {
                    let mut u = url.clone();
                    u.set_path(&path);
                    u
                })
            });
        let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let (wasm, spawner) = {
            let base_dir = url
                .to_file_path()
                .ok()
                .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
            let loader = match (wasm_loader, base_dir.as_ref()) {
                (Some(l), Some(d)) if l.module_root().is_none() => {
                    Some(l.with_module_root(d.clone()))
                }
                (l, _) => l,
            };
            let wasm = WasmSpawnerState::new(loader, base_dir);
            let env = SpecRuntimeEnv {
                components: components.clone(),
                global_realms,
                wasm: wasm.clone(),
            };
            (wasm, build_spec_spawner_from_env(env))
        };
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
        let spawner = build_spec_spawner_from_env(SpecRuntimeEnv {
            components: components.clone(),
            global_realms,
        });
        let env = config
            .env
            .unwrap_or_else(|| Arc::new(std::env::vars().collect()));
        let env_separator = if config.env_separator.is_empty() {
            DEFAULT_ENV_SEPARATOR.to_owned()
        } else {
            config.env_separator
        };
        let group = Group::new(ctx, spawner);
        let include = Self {
            state: Arc::new(IncludeState {
                fs,
                url,
                overlay_urls,
                dirty_read: AtomicBool::new(false),
                #[cfg(not(target_arch = "wasm32"))]
                watch_notify: Arc::new(tokio::sync::Notify::new()),
                #[cfg(not(target_arch = "wasm32"))]
                flush_lock: tokio::sync::Mutex::new(()),
                inner: Mutex::new(IncludeInner {
                    group,
                    components,
                    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                    wasm,
                    effective_tree: Vec::new(),
                    provenance: ProvenanceMap::new(),
                    programmatic_patches: config.patches,
                    patches_dirty: false,
                    env,
                    env_prefix: config.env_prefix,
                    env_separator,
                    env_dirty: false,
                    revision: 0,
                    cached_digest: None,
                    ledger: IntegrityLedger::new(),
                    watch: None,
                    disposed: false,
                }),
            }),
        };
        if config.watch {
            include.setup_watch()?;
        }
        let init_res = match include.read_and_reconcile().await {
            Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match config.initial {
                Some(decls) => {
                    lock(&include.state.inner).reconcile_locked("<initial>", &decls, &[])
                }
                None => Err(IncludeError::NotFound(
                    include.state.url.as_str().to_owned(),
                )),
            },
            res => res,
        };
        if let Err(err) = init_res {
            let _ = include.dispose().await;
            return Err(err);
        }
        Ok(include)
    }

    fn setup_watch(&self) -> Result<(), IncludeError> {
        let st = &self.state;
        let names: HashSet<String> = self
            .watched_urls()
            .into_iter()
            .filter_map(|u| {
                u.path()
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .collect();
        let dir = st.url.join("./").unwrap_or_else(|_| st.url.clone());
        let filter = WatchFilter::Predicate(Arc::new(move |rel, d| !d && names.contains(rel)));
        let watcher = st.fs.watch(
            PathInput::from(dir),
            WatchOptions {
                filter: Some(filter),
                debounce_ms: None,
            },
        )?;
        let weak = Arc::downgrade(&self.state);
        let unsub = watcher.on_event(move |_| {
            if let Some(s) = weak.upgrade() {
                s.dirty_read.store(true, Ordering::SeqCst);
                #[cfg(not(target_arch = "wasm32"))]
                s.watch_notify.notify_one();
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        let task = {
            let (bg, notify) = (self.clone(), Arc::clone(&st.watch_notify));
            Some(tokio::spawn(async move {
                loop {
                    notify.notified().await;
                    if lock(&bg.state.inner).disposed {
                        break;
                    }
                    let _ = bg.flush().await;
                }
            }))
        };
        lock(&st.inner).watch = Some(WatchGuard {
            watcher,
            unsub: Some(unsub),
            #[cfg(not(target_arch = "wasm32"))]
            task,
        });
        Ok(())
    }

    async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
        let st = &self.state;
        let content = st.file(&st.url)?.text(None).await?;
        let (mut ov_texts, mut ov_digests) = (Vec::new(), [None; 3]);
        for (i, u) in st.overlay_urls.iter().enumerate() {
            let Some(url) = u else { continue };
            match st.file(url)?.text(None).await {
                Ok(t) => {
                    ov_digests[i] = Some(blake3_hash(t.as_bytes()));
                    ov_texts.push((i, url.as_str().to_owned(), t));
                }
                Err(e) if e.code == FsErrorCode::NotFound => {}
                Err(e) => return Err(IncludeError::Fs(e)),
            }
        }
        let digest = composite_digest(blake3_hash(content.as_bytes()), &ov_digests);
        {
            let inner = lock(&st.inner);
            if !inner.env_dirty && !inner.patches_dirty && inner.cached_digest == Some(digest) {
                return Ok(());
            }
        }
        let base_items =
            parse_top_level_array(st.url.as_str(), &content).map_err(LoadReconcileError::Yaml)?;
        let overlay_layers = ov_texts
            .into_iter()
            .map(|(layer_idx, path, text)| {
                let items = parse_overlay_yaml(&path, &text).map_err(LoadReconcileError::Yaml)?;
                Ok::<_, IncludeError>((layer_idx, path, items))
            })
            .collect::<Result<Vec<_>, _>>()?;

        struct StageSnapshot {
            revision: u64,
            prev_tree: Vec<ConfigValue>,
            prog_patches: Vec<PatchOptions>,
            env: Arc<HashMap<String, String>>,
            env_prefix: Option<String>,
            env_separator: String,
            components: ComponentMap,
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            wasm_base_dir: Option<std::path::PathBuf>,
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>,
        }

        let snap = {
            let inner = lock(&st.inner);
            if inner.disposed {
                return Ok(());
            }
            StageSnapshot {
                revision: inner.revision,
                prev_tree: inner.effective_tree.clone(),
                prog_patches: inner.programmatic_patches.clone(),
                env: Arc::clone(&inner.env),
                env_prefix: inner.env_prefix.clone(),
                env_separator: inner.env_separator.clone(),
                components: inner.components.clone(),
                #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                wasm_base_dir: inner.wasm.base_dir.clone(),
                #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                wasm_loader: lock(&inner.wasm.loader).clone(),
            }
        };

        let staged = stage_reconcile(StageInput {
            base_source: st.url.as_str(),
            base_items: &base_items,
            overlay_layers: &overlay_layers,
            programmatic_patches: &snap.prog_patches,
            env: snap.env.as_ref(),
            env_prefix: snap.env_prefix.as_deref(),
            env_separator: &snap.env_separator,
            prev_effective_tree: &snap.prev_tree,
            components: &snap.components,
        })?;

        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        prevalidate_wasm_actions_async(
            staged.actions.clone(),
            snap.wasm_base_dir,
            snap.wasm_loader,
            snap.components,
        )
        .await?;

        let mut inner = lock(&st.inner);
        if inner.disposed {
            return Ok(());
        }
        if inner.revision != snap.revision {
            inner.reconcile_locked(st.url.as_str(), &base_items, &overlay_layers)?;
        } else {
            inner.commit_staged(staged)?;
        }
        inner.cached_digest = Some(digest);
        inner.env_dirty = false;
        inner.patches_dirty = false;
        let _ = inner
            .ledger
            .append_postcard("include.read", &(st.url.as_str(), digest));
        Ok(())
    }

    pub fn url(&self) -> &Url {
        &self.state.url
    }
    pub fn watched_urls(&self) -> Vec<Url> {
        std::iter::once(&self.state.url)
            .chain(self.state.overlay_urls.iter().flatten())
            .cloned()
            .collect()
    }
    pub fn has_pending_read(&self) -> bool {
        self.state.dirty_read.load(Ordering::SeqCst)
    }
    pub fn effective_tree(&self) -> Vec<ConfigValue> {
        lock(&self.state.inner).effective_tree.clone()
    }
    pub fn provenance(&self, path: &str) -> Option<ValueProvenance> {
        lock(&self.state.inner).provenance.get(path).cloned()
    }
    pub fn provenance_snapshot(&self) -> ProvenanceSnapshot {
        snapshot_provenance(&lock(&self.state.inner).provenance)
    }
    pub fn revision(&self) -> u64 {
        lock(&self.state.inner).revision
    }
    pub fn children(&self) -> Vec<(String, Fiber)> {
        lock(&self.state.inner).group.children()
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn wasm_plugins(&self) -> WasmPluginTable {
        lock(&self.state.inner).wasm.plugins.clone()
    }
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        lock(&self.state.inner).ledger.verify()
    }
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        lock(&self.state.inner).ledger.clone()
    }
    pub async fn refresh(&self) -> Result<(), IncludeError> {
        self.state.dirty_read.store(true, Ordering::SeqCst);
        self.flush().await
    }
    pub async fn refresh_with_env(
        &self,
        env: Arc<HashMap<String, String>>,
    ) -> Result<(), IncludeError> {
        {
            let mut i = lock(&self.state.inner);
            i.env = env;
            i.env_dirty = true;
            i.revision = i.revision.wrapping_add(1);
        }
        self.refresh().await
    }
    pub async fn refresh_with_patches(
        &self,
        patches: Vec<PatchOptions>,
    ) -> Result<(), IncludeError> {
        {
            let mut i = lock(&self.state.inner);
            i.programmatic_patches = patches;
            i.patches_dirty = true;
            i.revision = i.revision.wrapping_add(1);
        }
        self.refresh().await
    }
    pub async fn flush(&self) -> Result<(), IncludeError> {
        #[cfg(not(target_arch = "wasm32"))]
        let _guard = self.state.flush_lock.lock().await;
        if self.state.dirty_read.swap(false, Ordering::SeqCst) {
            self.read_and_reconcile().await?;
        }
        Ok(())
    }
    pub async fn settle(&self) -> Result<(), IncludeError> {
        let group = lock(&self.state.inner).group.clone();
        group.settle().await?;
        Ok(())
    }
    pub async fn dispose(&self) -> Result<(), IncludeError> {
        let group = {
            let mut i = lock(&self.state.inner);
            if i.disposed {
                return Ok(());
            }
            (i.disposed, i.watch) = (true, None);
            i.group.clone()
        };
        group.dispose().await;
        Ok(())
    }
}

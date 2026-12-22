use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger, blake3_hash};
use cordis_core::lock::lock;
use cordis_core::{Context, Fiber};
use cordis_fs::{FileRef, Fs, FsErrorCode, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_spec::ConfigValue;
use url::Url;

use crate::error::{IncludeError, LoadReconcileError};
use crate::group::{Group, GroupAction, diff_group};
use crate::host::{
    ComponentMap, GlobalRealmMap, SpecRuntimeEnv, build_spec_spawner_from_env, validate_decl_target,
};
use crate::interpolate::interpolate_env_items;
use crate::overlay::{overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths};
use crate::patch::{PatchOptions, apply_patches};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::wasm::{WasmPluginTable, WasmSpawnerState, validate_wasm_actions_sync};
use crate::yaml::parse_top_level_array;

#[derive(Debug, Clone, Default)]
pub struct IncludeConfig {
    pub path: String,
    pub mode: Option<String>,
    pub initial: Option<Vec<ConfigValue>>,
    pub patches: Vec<PatchOptions>,
    pub watch: bool,
    pub env: Option<Arc<HashMap<String, String>>>,
}

impl IncludeConfig {
    #[must_use]
    pub fn with_env(mut self, env: Arc<HashMap<String, String>>) -> Self {
        self.env = Some(env);
        self
    }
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
    programmatic_patches: Vec<PatchOptions>,
    env: Arc<HashMap<String, String>>,
    env_dirty: bool,
    cached_digest: Option<Blake3Hash>,
    ledger: IntegrityLedger,
    watch: Option<WatchGuard>,
    disposed: bool,
}

impl IncludeInner {
    fn apply_pipeline(
        &mut self,
        base: &[ConfigValue],
        overlays: &[PatchOptions],
    ) -> Result<(), IncludeError> {
        let mut combined = overlays.to_vec();
        combined.extend_from_slice(&self.programmatic_patches);
        let candidate = apply_patches(base, &combined).data;
        let (interpolated, issues) = interpolate_env_items(&candidate, self.env.as_ref(), &[]);
        if !issues.is_empty() {
            return Err(LoadReconcileError::EnvInterpolation(issues).into());
        }
        let actions = diff_group(&self.effective_tree, &interpolated);
        for a in &actions {
            if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
                validate_decl_target(config, &self.components, false)?;
            }
        }
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        {
            let loader = lock(&self.wasm.loader).clone();
            validate_wasm_actions_sync(
                &actions,
                self.wasm.base_dir.as_deref(),
                loader.as_ref(),
                &self.components,
            )?;
        }
        self.group.apply_actions(&actions)?;
        self.effective_tree = interpolated;
        Ok(())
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
                    programmatic_patches: config.patches,
                    env,
                    env_dirty: false,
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
                Some(decls) => lock(&include.state.inner).apply_pipeline(&decls, &[]),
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
                    ov_texts.push((url.as_str().to_owned(), t));
                }
                Err(e) if e.code == FsErrorCode::NotFound => {}
                Err(e) => return Err(IncludeError::Fs(e)),
            }
        }
        let digest = composite_digest(blake3_hash(content.as_bytes()), &ov_digests);
        {
            let inner = lock(&st.inner);
            if !inner.env_dirty && inner.cached_digest == Some(digest) {
                return Ok(());
            }
        }
        let base_items =
            parse_top_level_array(st.url.as_str(), &content).map_err(LoadReconcileError::Yaml)?;
        let layers = ov_texts
            .iter()
            .map(|(n, t)| parse_overlay_yaml(n, t).map_err(LoadReconcileError::Yaml))
            .collect::<Result<Vec<_>, _>>()?;
        let slices: Vec<&[ConfigValue]> = layers.iter().map(Vec::as_slice).collect();
        let next_ov = overlay_layers_to_patches(&base_items, &slices);
        let mut inner = lock(&st.inner);
        if inner.disposed {
            return Ok(());
        }
        inner.apply_pipeline(&base_items, &next_ov)?;
        (inner.cached_digest, inner.env_dirty) = (Some(digest), false);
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
            (i.env, i.env_dirty) = (env, true);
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

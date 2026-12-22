use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger, blake3_hash};
use cordis_core::lock::lock;
use cordis_core::{Context, EventKey, Fiber, SyncMode};
use cordis_fs::{
    FileRef, Fs, FsErrorCode, PathInput, RemoveOptions, VersionedText, WatchFilter, WatchOptions,
    Watcher, WriteOptions,
};
use cordis_spec::{ConfigValue, GroupAction, diff_group, dump_json_array};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{IncludeError, IncludeErrorKind, LoadReconcileError};
use crate::group::Group;
use crate::host::{
    ComponentMap, GlobalRealmMap, SpecRuntimeEnv, build_spec_spawner_from_env, validate_decl_target,
};
use crate::interpolate::interpolate_env_items;
use crate::overlay::{overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths};
use crate::patch::{
    ChangeValue, Journal, JournalRecord, PatchOptions, apply_journal, apply_patches,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::wasm::{WasmPluginTable, WasmSpawnerState, validate_wasm_actions_sync};
use crate::yaml::{dump_yaml_array, parse_top_level_array};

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncludeErrorSnapshot {
    pub url: String,
    pub kind: IncludeErrorKind,
    pub message: String,
    pub count: u64,
}

pub struct IncludeErrorEvent;
impl EventKey for IncludeErrorEvent {
    const NAME: &'static str = "include/error";
    type Mode = SyncMode;
    type Payload = IncludeErrorSnapshot;
    type Output = ();
}

fn composite_digest(base: Blake3Hash, overlays: &[Option<Blake3Hash>; 3]) -> Blake3Hash {
    if overlays.iter().all(Option::is_none) {
        return base;
    }
    let mut buf = [0u8; 32 + 3 * 33];
    buf[..32].copy_from_slice(base.as_bytes());
    for (i, d) in overlays.iter().enumerate() {
        if let Some(h) = d {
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

#[derive(Default)]
struct IncludeCache {
    base_data: Vec<ConfigValue>,
    effective_tree: Vec<ConfigValue>,
    overlay_patches: Vec<PatchOptions>,
    programmatic_patches: Vec<PatchOptions>,
    journal: Journal,
    env: Arc<HashMap<String, String>>,
    env_dirty: bool,
    cached_digest: Option<Blake3Hash>,
    cached_version: Option<String>,
    ledger: IntegrityLedger,
    last_error: Option<IncludeErrorSnapshot>,
    watch: Option<WatchGuard>,
    disposed: bool,
}

struct IncludeInner {
    group: Group,
    components: ComponentMap,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    wasm: WasmSpawnerState,
    c: IncludeCache,
}

impl IncludeInner {
    fn apply_pipeline(
        &mut self,
        base: &[ConfigValue],
        overlays: &[PatchOptions],
    ) -> Result<(), IncludeError> {
        let mut combined = overlays.to_vec();
        combined.extend_from_slice(&self.c.programmatic_patches);
        let mut candidate = apply_patches(base, &combined).data;
        if !self.c.journal.is_empty() {
            apply_journal(&mut candidate, &self.c.journal);
        }
        let (interpolated, issues) = interpolate_env_items(&candidate, self.c.env.as_ref(), &[]);
        if !issues.is_empty() {
            return Err(LoadReconcileError::EnvInterpolation(issues).into());
        }
        let actions = diff_group(&self.c.effective_tree, &interpolated);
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
        self.c.effective_tree = interpolated;
        Ok(())
    }
}

struct IncludeState {
    ctx: Context,
    fs: Fs,
    url: Url,
    overlay_urls: [Option<Url>; 3],
    is_json: bool,
    dirty_read: AtomicBool,
    dirty_write: AtomicBool,
    error_count: AtomicU64,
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
    fn record_error(&self, err: &IncludeError) {
        let count = self.error_count.fetch_add(1, Ordering::SeqCst) + 1;
        let snap = IncludeErrorSnapshot {
            url: self.url.as_str().to_owned(),
            kind: err.kind(),
            message: err.to_string(),
            count,
        };
        lock(&self.inner).c.last_error = Some(snap.clone());
        let _ = self.ctx.emit::<IncludeErrorEvent>(&snap);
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
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        {
            Self::start_internal(ctx, fs, config, components, None).await
        }
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
        Self::start_internal(ctx, fs, config, components).await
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
        let is_json = match () {
            _ if p.ends_with(".yml") || p.ends_with(".yaml") => false,
            _ if p.ends_with(".json") => true,
            _ => return Err(IncludeError::UnsupportedExtension(p.to_owned())),
        };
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
            let base_dir = (url.scheme() == "file")
                .then(|| url.to_file_path().ok())
                .flatten()
                .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
            let loader = match (wasm_loader, base_dir.as_ref()) {
                (Some(l), Some(d)) if l.module_root().is_none() => {
                    Some(l.with_module_root(d.clone()))
                }
                (l, _) => l,
            };
            let wasm = WasmSpawnerState {
                loader: Arc::new(Mutex::new(loader)),
                profile: cordis_package_wasm::WasmResourceProfile::Minimal,
                plugins: WasmPluginTable::default(),
                base_dir,
            };
            let sp = build_spec_spawner_from_env(SpecRuntimeEnv {
                components: components.clone(),
                global_realms,
                wasm: wasm.clone(),
            });
            (wasm, sp)
        };
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
        let spawner = build_spec_spawner_from_env(SpecRuntimeEnv {
            components: components.clone(),
            global_realms,
        });

        let env = config
            .env
            .unwrap_or_else(|| Arc::new(std::env::vars().collect()));
        let cache = IncludeCache {
            programmatic_patches: config.patches,
            env,
            ..Default::default()
        };
        let group = Group::new(ctx.clone(), spawner);
        let include = Self {
            state: Arc::new(IncludeState {
                ctx,
                fs,
                url,
                overlay_urls,
                is_json,
                dirty_read: AtomicBool::new(false),
                dirty_write: AtomicBool::new(false),
                error_count: AtomicU64::new(0),
                #[cfg(not(target_arch = "wasm32"))]
                watch_notify: Arc::new(tokio::sync::Notify::new()),
                #[cfg(not(target_arch = "wasm32"))]
                flush_lock: tokio::sync::Mutex::new(()),
                inner: Mutex::new(IncludeInner {
                    group,
                    components,
                    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                    wasm,
                    c: cache,
                }),
            }),
        };
        if config.watch {
            include.setup_watch()?;
        }
        let init_res = match include.read_and_reconcile().await {
            Ok(()) => Ok(()),
            Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match config.initial {
                Some(decls) => {
                    include.write_atomic(&include.dump(&decls), None).await?;
                    include.read_and_reconcile().await
                }
                None => Err(IncludeError::NotFound(
                    include.state.url.as_str().to_owned(),
                )),
            },
            Err(e) => Err(e),
        };
        if let Err(err) = init_res {
            include.state.record_error(&err);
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
        let filter =
            WatchFilter::Predicate(Arc::new(move |rel, is_dir| !is_dir && names.contains(rel)));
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
                    if lock(&bg.state.inner).c.disposed {
                        break;
                    }
                    if let Err(err) = bg.flush().await {
                        bg.state.record_error(&err);
                    }
                }
            }))
        };
        lock(&st.inner).c.watch = Some(WatchGuard {
            watcher,
            unsub: Some(unsub),
            #[cfg(not(target_arch = "wasm32"))]
            task,
        });
        Ok(())
    }

    fn dump(&self, decls: &[ConfigValue]) -> String {
        if self.state.is_json {
            format!("{}\n", dump_json_array(decls))
        } else {
            dump_yaml_array(decls)
        }
    }

    async fn write_atomic(
        &self,
        text: &str,
        expected_ver: Option<&str>,
    ) -> Result<Option<String>, IncludeError> {
        let st = &self.state;
        let target = st.file(&st.url)?;
        if let Some(exp) = expected_ver
            && let Ok(cur) = target.text_with_version(None).await
            && cur.version.as_deref() != Some(exp)
        {
            return Err(IncludeError::StaleWrite);
        }
        let mut tmp = st.url.clone();
        tmp.set_path(&format!(
            "{}.tmp.{}",
            tmp.path(),
            st.error_count.load(Ordering::Relaxed)
        ));
        st.file(&tmp)?.write(text, WriteOptions::default()).await?;
        if let Err(err) = st
            .fs
            .rename(
                PathInput::from(tmp.clone()),
                PathInput::from(st.url.clone()),
            )
            .await
        {
            let _ = st
                .fs
                .remove(PathInput::from(tmp), RemoveOptions::default())
                .await;
            return Err(IncludeError::Fs(err));
        }
        Ok(target
            .text_with_version(None)
            .await
            .ok()
            .and_then(|v| v.version))
    }

    async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
        let st = &self.state;
        let VersionedText {
            text: content,
            version,
        } = st.file(&st.url)?.text_with_version(None).await?;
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
            let mut inner = lock(&st.inner);
            if !inner.c.env_dirty && inner.c.cached_digest == Some(digest) {
                inner.c.cached_version = version;
                return Ok(());
            }
        }
        let base_items =
            parse_top_level_array(st.url.as_str(), &content).map_err(LoadReconcileError::Yaml)?;
        let next_ov = if ov_texts.is_empty() {
            Vec::new()
        } else {
            let layers = ov_texts
                .iter()
                .map(|(n, t)| parse_overlay_yaml(n, t).map_err(LoadReconcileError::Yaml))
                .collect::<Result<Vec<_>, _>>()?;
            let slices: Vec<&[ConfigValue]> = layers.iter().map(Vec::as_slice).collect();
            overlay_layers_to_patches(&base_items, &slices)
        };
        let mut inner = lock(&st.inner);
        if inner.c.disposed {
            return Ok(());
        }
        inner.apply_pipeline(&base_items, &next_ov)?;
        inner.c.base_data = base_items;
        inner.c.overlay_patches = next_ov;
        inner.c.cached_digest = Some(digest);
        inner.c.cached_version = version;
        inner.c.env_dirty = false;
        let _ = inner
            .c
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
        lock(&self.state.inner).c.effective_tree.clone()
    }
    pub fn last_error(&self) -> Option<IncludeErrorSnapshot> {
        lock(&self.state.inner).c.last_error.clone()
    }
    pub fn children(&self) -> Vec<(String, Fiber)> {
        lock(&self.state.inner).group.children()
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn wasm_plugins(&self) -> WasmPluginTable {
        lock(&self.state.inner).wasm.plugins.clone()
    }
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        lock(&self.state.inner).c.ledger.verify()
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
            i.c.env = env;
            i.c.env_dirty = true;
        }
        self.refresh().await
    }
    pub async fn flush(&self) -> Result<(), IncludeError> {
        #[cfg(not(target_arch = "wasm32"))]
        let _guard = self.state.flush_lock.lock().await;
        if self.state.dirty_write.swap(false, Ordering::SeqCst) {
            let pending = {
                let mut inner = lock(&self.state.inner);
                if inner.c.disposed || inner.c.journal.is_empty() {
                    None
                } else {
                    let mut next = inner.c.base_data.clone();
                    apply_journal(&mut next, &inner.c.journal);
                    let text = self.dump(&next);
                    inner.c.base_data = next;
                    inner.c.journal.clear();
                    Some((text, inner.c.cached_version.clone()))
                }
            };
            if let Some((text, expected_ver)) = pending {
                let new_ver = self.write_atomic(&text, expected_ver.as_deref()).await?;
                let digest = blake3_hash(text.as_bytes());
                let mut inner = lock(&self.state.inner);
                inner.c.cached_digest = Some(digest);
                inner.c.cached_version = new_ver;
                let _ = inner
                    .c
                    .ledger
                    .append_postcard("include.write", &(self.state.url.as_str(), digest));
            }
        }
        if self.state.dirty_read.swap(false, Ordering::SeqCst) {
            self.read_and_reconcile().await?;
        }
        Ok(())
    }
    fn mutate(&self, id: &str, record: JournalRecord) -> Result<(), IncludeError> {
        let mut inner = lock(&self.state.inner);
        inner.c.journal.upsert(id, record);
        let (base, overlays) = (inner.c.base_data.clone(), inner.c.overlay_patches.clone());
        inner.apply_pipeline(&base, &overlays)?;
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(())
    }
    pub fn update_entry(
        &self,
        id: &str,
        changes: Vec<(String, ChangeValue)>,
    ) -> Result<(), IncludeError> {
        self.mutate(id, JournalRecord::Update(changes))
    }
    pub fn remove_entry(&self, id: &str) -> Result<(), IncludeError> {
        self.mutate(id, JournalRecord::Remove)
    }
    pub async fn settle(&self) -> Result<(), IncludeError> {
        let group = lock(&self.state.inner).group.clone();
        group.settle().await?;
        Ok(())
    }
    pub async fn dispose(&self) -> Result<(), IncludeError> {
        let group = {
            let mut inner = lock(&self.state.inner);
            if inner.c.disposed {
                return Ok(());
            }
            inner.c.disposed = true;
            inner.c.watch = None;
            inner.group.clone()
        };
        group.dispose().await;
        Ok(())
    }
}

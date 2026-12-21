#![forbid(unsafe_code)]

//! Native Rust `Include` component for Cordis.
//!
//! Coordinates file reading, watching via [`cordis_fs::Watcher`], YAML/JSON parsing,
//! patch overlays, three-way journal reconciliation, atomic temp-file writes with
//! stale-write detection and retry, `settle()` convergence, and pending-spec
//! dependency injection diagnostics on top of [`cordis_config_core::ConfigEngine`],
//! [`cordis_group::Group`], [`cordis_core::Context`], and [`cordis_fs::Fs`].

pub mod host;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cordis_config_core::{
    apply_journal, apply_patches, deep_equal, dump_json, dump_yaml, merge_journal, ChangeValue,
    ConfigEngine, ConfigValue, Conflict, DiagnosticWarning, HostError, Journal, JournalRecord,
    LoadReconcileError, ParentTarget, PatchOptions, SpecHostBoundary as _, GROUP_NAME,
};
use cordis_core::{format_pending_details, AggregateError, Context, CoreError, FiberState};
use cordis_fs::{
    AccessMode, Fs, FsError, FsErrorCode, PathInput, RemoveOptions, WatchOptions, Watcher,
    WriteOptions,
};
use serde::{Deserialize, Serialize};
use url::Url;

pub use host::{
    build_spec_spawner, is_native_dynamic_library, is_wasm_specifier, ActiveIsolateMap,
    ComponentMap, NativeSpecHost, WasmExprEvaluator,
};
#[cfg(not(target_arch = "wasm32"))]
pub use host::{build_spec_spawner_with_wasm, ActiveWasmPlugin, WasmPluginTable};

const RENAME_RETRIES: usize = 10;
const RENAME_BACKOFF_MS: u64 = 20;

/// Supported on-disk configuration file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Yaml,
    Json,
}

impl ConfigFormat {
    fn from_url(url: &Url) -> Result<Self, IncludeError> {
        let path = url.path();
        if path.ends_with(".yml") || path.ends_with(".yaml") {
            Ok(Self::Yaml)
        } else if path.ends_with(".json") {
            Ok(Self::Json)
        } else {
            Err(IncludeError::UnsupportedExtension(path.to_owned()))
        }
    }
}

/// Configuration options for [`Include`].
#[derive(Debug, Clone, Default)]
pub struct IncludeConfig {
    /// Path or URL of the configuration file, resolved against `Fs`.
    pub path: String,
    /// Optional initial declarations written to disk if the file does not yet exist.
    pub initial: Option<Vec<ConfigValue>>,
    /// Overlay patches applied on top of file declarations without modifying disk.
    pub patches: Vec<PatchOptions>,
    /// Whether to watch the file for external changes via [`cordis_fs::Watcher`].
    pub watch: bool,
}

/// Structured diagnostic record for a declarative spec currently in [`FiberState::Pending`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSpecDiagnostic {
    /// Declaration id from the config entry.
    pub id: String,
    /// Declared component/module name from the config entry.
    pub name: String,
    /// Component display name from the pending fiber.
    pub component: String,
    /// Required service tokens currently unavailable.
    pub missing: Vec<String>,
    /// Closest registered service names for missing tokens (Levenshtein <= 2).
    pub suggestions: BTreeMap<String, Vec<String>>,
    /// Detected circular dependency chain, if any.
    pub cycle: Option<Vec<String>>,
    /// Human-readable formatted details (`missing ...; dependency cycle: ...`).
    pub details: String,
}

/// Errors produced by [`Include`] operations.
#[derive(Debug)]
pub enum IncludeError {
    UnsupportedExtension(String),
    Fs(FsError),
    LoadReconcile(LoadReconcileError),
    Host(HostError),
    Core(CoreError),
    Aggregate(AggregateError),
    NotFound(String),
    StaleWrite,
    InvalidConfig(String),
}

impl fmt::Display for IncludeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedExtension(p) => write!(f, "unsupported config file extension: {p}"),
            Self::Fs(err) => write!(f, "fs error: {err}"),
            Self::LoadReconcile(err) => write!(f, "config load/reconcile error: {err}"),
            Self::Host(err) => write!(f, "host error: {err}"),
            Self::Core(err) => write!(f, "core error: {err}"),
            Self::Aggregate(err) => write!(f, "{err}"),
            Self::NotFound(p) => write!(f, "config file not found: {p}"),
            Self::StaleWrite => write!(f, "config file changed before atomic rename"),
            Self::InvalidConfig(msg) => write!(f, "invalid config: {msg}"),
        }
    }
}

impl std::error::Error for IncludeError {}

impl From<FsError> for IncludeError {
    fn from(err: FsError) -> Self {
        Self::Fs(err)
    }
}

impl From<LoadReconcileError> for IncludeError {
    fn from(err: LoadReconcileError) -> Self {
        Self::LoadReconcile(err)
    }
}

impl From<HostError> for IncludeError {
    fn from(err: HostError) -> Self {
        Self::Host(err)
    }
}

impl From<CoreError> for IncludeError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl From<AggregateError> for IncludeError {
    fn from(err: AggregateError) -> Self {
        Self::Aggregate(err)
    }
}

async fn sleep_ms(ms: u64) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = ms;
    }
}

struct IncludeInner {
    engine: ConfigEngine,
    host: NativeSpecHost,
    cached_content: Option<String>,
    patches: Vec<PatchOptions>,
    conflicts: Vec<Conflict>,
    warnings: Vec<DiagnosticWarning>,
    watcher: Option<Arc<Watcher>>,
    watch_unsub: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(not(target_arch = "wasm32"))]
    watch_task: Option<tokio::task::JoinHandle<()>>,
    disposed: bool,
}

struct IncludeState {
    ctx: Context,
    fs: Fs,
    url: Url,
    format: ConfigFormat,
    dirty_read: AtomicBool,
    dirty_write: AtomicBool,
    write_seq: AtomicU64,
    stale_retries: AtomicU64,
    #[cfg(not(target_arch = "wasm32"))]
    watch_notify: Arc<tokio::sync::Notify>,
    #[cfg(not(target_arch = "wasm32"))]
    flush_lock: tokio::sync::Mutex<()>,
    inner: Mutex<IncludeInner>,
}

impl Drop for IncludeState {
    fn drop(&mut self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.disposed = true;
        if let Some(unsub) = inner.watch_unsub.take() {
            unsub();
        }
        if let Some(watcher) = inner.watcher.take() {
            watcher.dispose();
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(task) = inner.watch_task.take() {
            task.abort();
        }
    }
}

/// Native Rust `Include` orchestrator backed by `cordis-config-core::ConfigEngine`,
/// `cordis-fs::Fs`, `cordis-group::Group`, and `cordis-core::Context`.
#[derive(Clone)]
pub struct Include {
    state: Arc<IncludeState>,
}

impl Include {
    /// Start a new [`Include`] instance, performing initial load (or writing `config.initial`
    /// if the file does not exist) and attaching a [`Watcher`] when `config.watch` is true.
    pub async fn start(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
    ) -> Result<Self, IncludeError> {
        Self::start_with_evaluator(ctx, fs, config, components, None).await
    }

    /// Start a new [`Include`] instance with an optional WASM `!!js` expression evaluator.
    pub async fn start_with_evaluator(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
        expr_evaluator: Option<WasmExprEvaluator>,
    ) -> Result<Self, IncludeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self::start_internal(ctx, fs, config, components, expr_evaluator, None).await
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self::start_internal(ctx, fs, config, components, expr_evaluator).await
        }
    }

    /// Start a new [`Include`] instance with an explicit [`cordis_wasm_host::WasmPluginLoader`]
    /// and optional WASM `!!js` expression evaluator.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn start_with_wasm_loader(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
        wasm_loader: cordis_wasm_host::WasmPluginLoader,
        expr_evaluator: Option<WasmExprEvaluator>,
    ) -> Result<Self, IncludeError> {
        Self::start_internal(
            ctx,
            fs,
            config,
            components,
            expr_evaluator,
            Some(wasm_loader),
        )
        .await
    }

    async fn start_internal(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
        expr_evaluator: Option<WasmExprEvaluator>,
        #[cfg(not(target_arch = "wasm32"))] wasm_loader: Option<cordis_wasm_host::WasmPluginLoader>,
    ) -> Result<Self, IncludeError> {
        let url = fs.resolve(PathInput::from(config.path.as_str()))?;
        let format = ConfigFormat::from_url(&url)?;
        let active_isolates: ActiveIsolateMap = Arc::new(Mutex::new(BTreeMap::new()));
        #[cfg(not(target_arch = "wasm32"))]
        let wasm_plugins = WasmPluginTable::new();
        #[cfg(not(target_arch = "wasm32"))]
        let base_dir = url
            .to_file_path()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
        #[cfg(not(target_arch = "wasm32"))]
        let spawner = host::build_spec_spawner_with_wasm_and_isolates(
            components.clone(),
            wasm_loader.clone(),
            wasm_plugins.clone(),
            base_dir.clone(),
            Arc::clone(&active_isolates),
        );
        #[cfg(target_arch = "wasm32")]
        let spawner = host::build_spec_spawner_with_isolates(
            components.clone(),
            Arc::clone(&active_isolates),
        );
        let group = cordis_group::Group::new(ctx.clone(), spawner);
        let mut host = NativeSpecHost::new(group, components).with_active_isolates(active_isolates);
        #[cfg(not(target_arch = "wasm32"))]
        {
            host = host.with_wasm_plugins(wasm_plugins);
            if let Some(loader) = wasm_loader {
                host = host.with_wasm_loader(loader);
            }
            if let Some(dir) = base_dir {
                host = host.with_base_dir(dir);
            }
        }
        if let Some(eval) = expr_evaluator {
            host = host.with_expr_evaluator(eval);
        }

        let mut engine = ConfigEngine::new(url.as_str());
        engine.set_patches(config.patches.clone());

        #[cfg(not(target_arch = "wasm32"))]
        let watch_notify = Arc::new(tokio::sync::Notify::new());

        let state = Arc::new(IncludeState {
            ctx,
            fs: fs.clone(),
            url: url.clone(),
            format,
            dirty_read: AtomicBool::new(false),
            dirty_write: AtomicBool::new(false),
            write_seq: AtomicU64::new(1),
            stale_retries: AtomicU64::new(0),
            #[cfg(not(target_arch = "wasm32"))]
            watch_notify: Arc::clone(&watch_notify),
            #[cfg(not(target_arch = "wasm32"))]
            flush_lock: tokio::sync::Mutex::new(()),
            inner: Mutex::new(IncludeInner {
                engine,
                host,
                cached_content: None,
                patches: config.patches,
                conflicts: Vec::new(),
                warnings: Vec::new(),
                watcher: None,
                watch_unsub: None,
                #[cfg(not(target_arch = "wasm32"))]
                watch_task: None,
                disposed: false,
            }),
        });

        if config.watch {
            let watcher = fs.watch(PathInput::from(url), WatchOptions::default())?;
            let weak_for_cb = Arc::downgrade(&state);
            #[cfg(not(target_arch = "wasm32"))]
            let notify_for_cb = Arc::clone(&watch_notify);
            let unsub = watcher.on_change(move |_changed_url| {
                if let Some(st) = weak_for_cb.upgrade() {
                    st.dirty_read.store(true, Ordering::SeqCst);
                    #[cfg(not(target_arch = "wasm32"))]
                    notify_for_cb.notify_one();
                }
            });
            let mut inner = state.inner.lock().unwrap();
            inner.watcher = Some(watcher);
            inner.watch_unsub = Some(unsub);
        }

        let instance = Self { state };
        instance.read_initial(config.initial).await?;

        #[cfg(not(target_arch = "wasm32"))]
        if config.watch {
            let weak_for_task = Arc::downgrade(&instance.state);
            let notify_for_task = Arc::clone(&instance.state.watch_notify);
            let task = tokio::spawn(async move {
                loop {
                    notify_for_task.notified().await;
                    let Some(st) = weak_for_task.upgrade() else {
                        break;
                    };
                    if st.inner.lock().unwrap_or_else(|e| e.into_inner()).disposed {
                        break;
                    }
                    let include = Include { state: st };
                    if include.has_pending_read() {
                        let _ = include.settle().await;
                    }
                }
            });
            instance.state.inner.lock().unwrap().watch_task = Some(task);
        }

        Ok(instance)
    }

    /// Resolved URL of the included configuration file.
    pub fn url(&self) -> &Url {
        &self.state.url
    }

    /// Context owning this include's root group.
    pub fn ctx(&self) -> &Context {
        &self.state.ctx
    }

    /// Returns the active [`WasmPluginTable`] recording all declarative `.wasm` plugins
    /// spawned by this [`Include`] instance.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn wasm_plugins(&self) -> WasmPluginTable {
        self.state.inner.lock().unwrap().host.wasm_plugins().clone()
    }

    /// Returns a snapshot of child fibers managed by this [`Include`]'s root [`cordis_group::Group`].
    pub fn children(&self) -> Vec<(String, cordis_core::Fiber)> {
        self.state.inner.lock().unwrap().host.group().children()
    }

    /// Returns the number of stale-write retries that have occurred.
    pub fn stale_write_retries(&self) -> u64 {
        self.state.stale_retries.load(Ordering::SeqCst)
    }

    /// Returns the effective declaration tree currently applied.
    pub fn effective_tree(&self) -> Vec<ConfigValue> {
        self.state
            .inner
            .lock()
            .unwrap()
            .engine
            .effective_tree()
            .to_vec()
    }

    /// Returns the accumulated reconciliation conflicts (file wins).
    pub fn conflicts(&self) -> Vec<Conflict> {
        self.state.inner.lock().unwrap().conflicts.clone()
    }

    /// Drain and return accumulated conflicts.
    pub fn take_conflicts(&self) -> Vec<Conflict> {
        std::mem::take(&mut self.state.inner.lock().unwrap().conflicts)
    }

    /// Returns accumulated diagnostic warnings.
    pub fn warnings(&self) -> Vec<DiagnosticWarning> {
        self.state.inner.lock().unwrap().warnings.clone()
    }

    /// Returns whether a watcher event has marked the file dirty for reload.
    pub fn has_pending_read(&self) -> bool {
        self.state.dirty_read.load(Ordering::SeqCst)
    }

    /// Returns whether pending journal mutations await persistence.
    pub fn has_pending_write(&self) -> bool {
        self.state.dirty_write.load(Ordering::SeqCst)
    }

    /// Update the overlay patches and re-reconcile against the current cached file content.
    pub fn set_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
        let mut inner = self.state.inner.lock().unwrap();
        inner.patches = patches.clone();
        inner.engine.set_patches(patches);
        if let Some(content) = inner.cached_content.clone() {
            let IncludeInner {
                engine,
                host,
                conflicts,
                warnings,
                ..
            } = &mut *inner;
            let res = engine.load_and_reconcile(&content, host)?;
            conflicts.extend(res.conflicts);
            warnings.extend(res.warnings);
        }
        Ok(())
    }

    /// Add a new declaration to the journal, apply it to the runtime group, and schedule persistence.
    pub fn create(
        &self,
        id: impl Into<String>,
        changes: Vec<(String, ChangeValue)>,
        parent: ParentTarget,
        position: Option<usize>,
    ) -> Result<String, IncludeError> {
        let id = id.into();
        if id.is_empty() {
            return Err(IncludeError::InvalidConfig("id is required".to_owned()));
        }
        {
            let mut inner = self.state.inner.lock().unwrap();
            merge_journal(
                inner.engine.journal_mut(),
                &id,
                JournalRecord::Upsert {
                    created: true,
                    parent,
                    position,
                    changes,
                },
            );
            Self::apply_in_memory_locked(&mut inner)?;
        }
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(id)
    }

    /// Update an existing declaration by `id` in the journal, apply it to the runtime group,
    /// and schedule persistence.
    pub fn update(
        &self,
        id: impl Into<String>,
        changes: Vec<(String, ChangeValue)>,
        parent: ParentTarget,
        position: Option<usize>,
    ) -> Result<(), IncludeError> {
        let id = id.into();
        {
            let mut inner = self.state.inner.lock().unwrap();
            merge_journal(
                inner.engine.journal_mut(),
                &id,
                JournalRecord::Upsert {
                    created: false,
                    parent,
                    position,
                    changes,
                },
            );
            Self::apply_in_memory_locked(&mut inner)?;
        }
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Remove a declaration by `id` in the journal, apply it to the runtime group,
    /// and schedule persistence.
    pub fn remove(&self, id: impl Into<String>) -> Result<(), IncludeError> {
        let id = id.into();
        {
            let mut inner = self.state.inner.lock().unwrap();
            merge_journal(inner.engine.journal_mut(), &id, JournalRecord::Remove);
            Self::apply_in_memory_locked(&mut inner)?;
        }
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Re-read the configuration file, reconcile pending journal edits, and flush any pending writes.
    pub async fn refresh(&self) -> Result<(), IncludeError> {
        self.state.dirty_read.store(true, Ordering::SeqCst);
        self.flush().await
    }

    /// Drain all pending reads and writes until the file and runtime state are synchronized.
    pub async fn flush(&self) -> Result<(), IncludeError> {
        {
            #[cfg(not(target_arch = "wasm32"))]
            let _flush_guard = self.state.flush_lock.lock().await;

            loop {
                let need_read = self.state.dirty_read.swap(false, Ordering::SeqCst);
                if need_read {
                    self.read_and_reconcile().await?;
                    continue;
                }
                let need_write = self.state.dirty_write.swap(false, Ordering::SeqCst);
                if need_write {
                    self.write_pending_journal().await?;
                    continue;
                }
                break;
            }
        }
        self.state.ctx.tick().await;
        Ok(())
    }

    /// Wait until all pending reads, writes, and child spec fibers have converged.
    pub async fn settle(&self) -> Result<(), IncludeError> {
        loop {
            self.flush().await?;
            let group = self.state.inner.lock().unwrap().host.group().clone();
            group.settle().await?;
            if !self.state.dirty_read.load(Ordering::SeqCst)
                && !self.state.dirty_write.load(Ordering::SeqCst)
            {
                return Ok(());
            }
        }
    }

    /// Return structured dependency-injection diagnostics for all managed specs currently
    /// in [`FiberState::Pending`].
    pub fn pending_specs(&self) -> Vec<PendingSpecDiagnostic> {
        let (effective_tree, children) = {
            let inner = self.state.inner.lock().unwrap();
            (
                inner.engine.effective_tree().to_vec(),
                inner.host.group().children(),
            )
        };

        let decl_names: HashMap<&str, &str> = effective_tree
            .iter()
            .filter_map(|entry| {
                let id = entry.get("id").and_then(ConfigValue::as_str)?;
                let name = entry
                    .get("name")
                    .and_then(ConfigValue::as_str)
                    .unwrap_or_default();
                Some((id, name))
            })
            .collect();

        let mut results = Vec::new();
        for (id, fiber) in children {
            if fiber.state() != FiberState::Pending {
                continue;
            }
            let decl_name = decl_names
                .get(id.as_str())
                .copied()
                .unwrap_or_default()
                .to_owned();
            if decl_name == GROUP_NAME {
                continue;
            }
            if let Some(diag) = self.state.ctx.components().get_pending_diagnostic(&fiber) {
                let details = format_pending_details(
                    &diag.missing,
                    Some(&diag.suggestions),
                    diag.cycle.as_deref(),
                );
                results.push(PendingSpecDiagnostic {
                    id,
                    name: decl_name,
                    component: diag.name,
                    missing: diag.missing,
                    suggestions: diag.suggestions,
                    cycle: diag.cycle,
                    details,
                });
            }
        }
        results.sort_by(|a, b| a.id.cmp(&b.id));
        results
    }

    /// Evaluate a `ConfigValue` tree through `ConfigEngine::interpolate_value` using
    /// this include's [`NativeSpecHost`].
    pub fn interpolate_value(&self, value: &ConfigValue) -> Result<ConfigValue, IncludeError> {
        let mut inner = self.state.inner.lock().unwrap();
        let IncludeInner { engine, host, .. } = &mut *inner;
        Ok(engine.interpolate_value(value, &[], host)?)
    }

    /// Verify a module specifier through [`SpecHostBoundary::import_module`].
    pub fn import_module(
        &self,
        specifier: &str,
        base_url: Option<&str>,
    ) -> Result<cordis_config_core::ModuleHandle, IncludeError> {
        let mut inner = self.state.inner.lock().unwrap();
        Ok(inner.host.import_module(specifier, base_url)?)
    }

    /// Flush any pending changes, close the file watcher, and dispose the managed group.
    pub async fn dispose(&self) -> Result<(), IncludeError> {
        let has_journal = !self.state.inner.lock().unwrap().engine.journal().is_empty();
        if has_journal {
            self.state.dirty_write.store(true, Ordering::SeqCst);
            let _ = self.flush().await;
        }
        #[cfg(not(target_arch = "wasm32"))]
        let (watcher, unsub, watch_task, group) = {
            let mut inner = self.state.inner.lock().unwrap();
            inner.disposed = true;
            (
                inner.watcher.take(),
                inner.watch_unsub.take(),
                inner.watch_task.take(),
                inner.host.group().clone(),
            )
        };
        #[cfg(target_arch = "wasm32")]
        let (watcher, unsub, group) = {
            let mut inner = self.state.inner.lock().unwrap();
            inner.disposed = true;
            (
                inner.watcher.take(),
                inner.watch_unsub.take(),
                inner.host.group().clone(),
            )
        };
        if let Some(unsub) = unsub {
            unsub();
        }
        if let Some(watcher) = watcher {
            watcher.dispose();
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(task) = watch_task {
            task.abort();
        }
        group.dispose().await;
        Ok(())
    }

    async fn read_initial(&self, initial: Option<Vec<ConfigValue>>) -> Result<(), IncludeError> {
        match self.read_and_reconcile().await {
            Ok(()) => Ok(()),
            Err(IncludeError::Fs(err)) if err.code == FsErrorCode::NotFound => {
                let Some(initial_decls) = initial else {
                    return Err(IncludeError::NotFound(self.state.url.as_str().to_owned()));
                };
                let text = self.dump_declarations(&initial_decls)?;
                self.write_atomic(&text, None).await?;
                self.read_and_reconcile().await
            }
            Err(err) => Err(err),
        }
    }

    async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
        let content = self
            .state
            .fs
            .file(PathInput::from(self.state.url.clone()))?
            .text(None)
            .await?;

        let should_write_after = {
            let mut inner = self.state.inner.lock().unwrap();
            if inner.cached_content.as_deref() == Some(content.as_str()) {
                return Ok(());
            }
            let IncludeInner {
                engine,
                host,
                cached_content,
                conflicts,
                warnings,
                ..
            } = &mut *inner;
            let res = engine.load_and_reconcile(&content, host)?;
            *cached_content = Some(content);
            conflicts.extend(res.conflicts);
            warnings.extend(res.warnings);
            warnings.extend(host.take_warnings());
            !engine.journal().is_empty()
        };

        if should_write_after {
            self.state.dirty_write.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn apply_in_memory_locked(inner: &mut IncludeInner) -> Result<(), IncludeError> {
        let base = inner.engine.base_data().to_vec();
        let patch_res = apply_patches(&base, &inner.patches);
        inner.warnings.extend(patch_res.warnings);
        let mut next_tree = patch_res.data;
        let journal = inner.engine.journal().clone();
        let journal_warnings = apply_journal(&mut next_tree, &journal, |_, _| true);
        inner.warnings.extend(journal_warnings);
        let prev_tree = inner.host.group().config();
        let actions = cordis_config_core::diff_group(&prev_tree, &next_tree);
        if !actions.is_empty() {
            inner.host.apply_group_actions(&actions)?;
        }
        Ok(())
    }

    async fn write_pending_journal(&self) -> Result<(), IncludeError> {
        let expected = {
            let inner = self.state.inner.lock().unwrap();
            if inner.engine.journal().is_empty() {
                return Ok(());
            }
            inner.cached_content.clone()
        };
        let Some(expected) = expected else {
            return Ok(());
        };

        // Pre-check whether disk changed before routing the journal.
        let current = match self
            .state
            .fs
            .file(PathInput::from(self.state.url.clone()))?
            .text(None)
            .await
        {
            Ok(text) => text,
            Err(err) if err.code == FsErrorCode::NotFound => return Ok(()),
            Err(err) => return Err(IncludeError::Fs(err)),
        };

        if current != expected {
            // External edit occurred: reconcile first, then retry write.
            self.state.stale_retries.fetch_add(1, Ordering::SeqCst);
            self.state.dirty_read.store(true, Ordering::SeqCst);
            self.state.dirty_write.store(true, Ordering::SeqCst);
            return Ok(());
        }

        // Snapshot and drain the current journal batch.
        let (batch, routed_data, routed_patches, patched, unchanged) = {
            let mut inner = self.state.inner.lock().unwrap();
            let route = inner.engine.route_pending_journal();
            let unchanged = deep_equal(
                &ConfigValue::Array(route.data.clone()),
                &ConfigValue::Array(inner.engine.base_data().to_vec()),
            );
            inner.warnings.extend(route.warnings);
            let batch: Journal = std::mem::take(inner.engine.journal_mut());
            (batch, route.data, route.patches, route.patched, unchanged)
        };

        if unchanged {
            if patched {
                self.set_patches(routed_patches)?;
            }
            return Ok(());
        }

        let text = self.dump_declarations(&routed_data)?;

        // Check write permission before atomic rename (POSIX rename can overwrite read-only files).
        if let Err(err) = self
            .state
            .fs
            .access(PathInput::from(self.state.url.clone()), AccessMode::Write)
            .await
        {
            self.restore_journal(batch);
            return Err(IncludeError::Fs(err));
        }

        match self.write_atomic(&text, Some(&expected)).await {
            Ok(()) => {
                let mut inner = self.state.inner.lock().unwrap();
                if patched {
                    inner.patches = routed_patches.clone();
                    inner.engine.set_patches(routed_patches);
                }
                let IncludeInner {
                    engine,
                    host,
                    cached_content,
                    conflicts,
                    warnings,
                    ..
                } = &mut *inner;
                let res = engine.load_and_reconcile(&text, host)?;
                *cached_content = Some(text);
                conflicts.extend(res.conflicts);
                warnings.extend(res.warnings);
                Ok(())
            }
            Err(IncludeError::StaleWrite) => {
                self.restore_journal(batch);
                self.state.stale_retries.fetch_add(1, Ordering::SeqCst);
                self.state.dirty_read.store(true, Ordering::SeqCst);
                self.state.dirty_write.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(err) => {
                self.restore_journal(batch);
                Err(err)
            }
        }
    }

    fn restore_journal(&self, mut batch: Journal) {
        let mut inner = self.state.inner.lock().unwrap();
        let later = std::mem::take(inner.engine.journal_mut());
        for (id, record) in later.entries {
            merge_journal(&mut batch, &id, record);
        }
        *inner.engine.journal_mut() = batch;
    }

    async fn write_atomic(&self, text: &str, expected: Option<&str>) -> Result<(), IncludeError> {
        let seq = self.state.write_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".cordis-{seq:012x}.tmp");
        let tmp_url = self
            .state
            .url
            .join(&tmp_name)
            .map_err(|err| IncludeError::InvalidConfig(err.to_string()))?;

        let write_res = self
            .state
            .fs
            .file(PathInput::from(tmp_url.clone()))?
            .write(text, WriteOptions::default())
            .await;

        if let Err(err) = write_res {
            let _ = self
                .state
                .fs
                .remove(
                    PathInput::from(tmp_url),
                    RemoveOptions {
                        force: true,
                        recursive: false,
                    },
                )
                .await;
            return Err(IncludeError::Fs(err));
        }

        for attempt in 0..=RENAME_RETRIES {
            if let Some(expected_content) = expected {
                let current = self
                    .state
                    .fs
                    .file(PathInput::from(self.state.url.clone()))?
                    .text(None)
                    .await
                    .ok();
                if current.as_deref() != Some(expected_content) {
                    let _ = self
                        .state
                        .fs
                        .remove(
                            PathInput::from(tmp_url),
                            RemoveOptions {
                                force: true,
                                recursive: false,
                            },
                        )
                        .await;
                    return Err(IncludeError::StaleWrite);
                }
            }

            match self
                .state
                .fs
                .rename(
                    PathInput::from(tmp_url.clone()),
                    PathInput::from(self.state.url.clone()),
                )
                .await
            {
                Ok(()) => return Ok(()),
                Err(err) if err.code == FsErrorCode::Busy && attempt < RENAME_RETRIES => {
                    sleep_ms(RENAME_BACKOFF_MS * (attempt as u64 + 1)).await;
                }
                Err(err) => {
                    let _ = self
                        .state
                        .fs
                        .remove(
                            PathInput::from(tmp_url),
                            RemoveOptions {
                                force: true,
                                recursive: false,
                            },
                        )
                        .await;
                    return Err(IncludeError::Fs(err));
                }
            }
        }

        unreachable!("rename loop always returns")
    }

    fn dump_declarations(&self, data: &[ConfigValue]) -> Result<String, IncludeError> {
        let root = ConfigValue::Array(data.to_vec());
        match self.state.format {
            ConfigFormat::Yaml => Ok(dump_yaml(&root)),
            ConfigFormat::Json => {
                let mut s = dump_json(&root);
                s.push('\n');
                Ok(s)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_core::{Component, EffectOutput, Inject};
    use cordis_fs::{BoxFuture, FsProvider, FsResult};
    use cordis_fs_memory::{MemoryFs, MemoryTree};
    use std::sync::atomic::AtomicUsize;

    fn setup_memory_fs(initial_files: Vec<(&str, &str)>) -> (Fs, Arc<MemoryFs>) {
        let tree: BTreeMap<String, MemoryTree> = initial_files
            .into_iter()
            .map(|(k, v)| (k.to_owned(), MemoryTree::text(v)))
            .collect();
        let mem = Arc::new(MemoryFs::new());
        mem.populate("memory:///", &tree).unwrap();
        let fs = Fs::new();
        let _guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
        std::mem::forget(_guard);
        (fs, mem)
    }

    fn recorder_component(name: &str, values: Arc<Mutex<Vec<i64>>>) -> Component {
        let values_create = Arc::clone(&values);
        Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
            if let Some(ConfigValue::Int(v)) = cfg.get("config").and_then(|c| c.get("value")) {
                values_create.lock().unwrap().push(*v);
            }
            let values_update = Arc::clone(&values_create);
            ctx.fiber().on_update(move |next_cfg, _restart| {
                let values_update = Arc::clone(&values_update);
                Box::pin(async move {
                    if let Ok(decl) = next_cfg.downcast::<ConfigValue>() {
                        if let Some(ConfigValue::Int(v)) =
                            decl.get("config").and_then(|c| c.get("value"))
                        {
                            values_update.lock().unwrap().push(*v);
                        }
                    }
                    Ok(())
                })
            })?;
            Ok(EffectOutput::None)
        })
        .with_name(name)
    }

    #[tokio::test]
    async fn initial_load_and_hot_reload_via_watcher() {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
        let yaml_v2 = "- id: a\n  name: demo\n  config:\n    value: 2\n";
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let components = ComponentMap::new();
        components.register("demo", recorder_component("demo", Arc::clone(&seen)));

        let ctx = Context::new();
        let include = Include::start(
            ctx,
            fs.clone(),
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: true,
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();

        include.settle().await.unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![1]);

        // External write triggers the MemoryFs watcher -> dirty_read -> settle() hot-reloads.
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v2, WriteOptions::default())
            .await
            .unwrap();
        assert!(include.has_pending_read());

        include.settle().await.unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn patch_overlay_and_conflict_resolution_file_wins() {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
        let yaml_v2 = "- id: a\n  name: demo\n  config:\n    value: 99\n";
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let components = ComponentMap::new();
        components.register("demo", recorder_component("demo", Arc::clone(&seen)));

        let patch = PatchOptions {
            id: Some("a".to_owned()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".to_owned(),
                ConfigValue::Object(vec![("value".to_owned(), ConfigValue::Int(10))]),
            )],
        };

        let ctx = Context::new();
        let include = Include::start(
            ctx,
            fs.clone(),
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                patches: vec![patch],
                watch: false,
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();

        include.settle().await.unwrap();
        // Patch overlay replaced value 1 with 10.
        assert_eq!(*seen.lock().unwrap(), vec![10]);

        // Clear patch so `config` is file-owned, then create a runtime mutation and a conflicting external edit.
        include.set_patches(Vec::new()).unwrap();
        include.settle().await.unwrap();

        include
            .update(
                "a",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::Object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(50),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();

        // External edit changes the same field on disk before flush().
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v2, WriteOptions::default())
            .await
            .unwrap();

        include.settle().await.unwrap();

        // Stale-write detection triggered a reconcile, conflict was recorded, and file won (99).
        assert!(include.stale_write_retries() >= 1);
        let conflicts = include.conflicts();
        assert!(!conflicts.is_empty());
        assert_eq!(conflicts[0].id, "a");
        let text = fs
            .file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        assert!(text.contains("99"));
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn stale_write_retry_preserves_non_conflicting_pending_edit() {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
        let yaml_v2 = "- id: a\n  name: demo\n  config:\n    value: 100\n- id: b\n  name: demo\n  config:\n    value: 2\n";
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let components = ComponentMap::new();
        components.register("demo", recorder_component("demo", Arc::clone(&seen)));

        let ctx = Context::new();
        let include = Include::start(
            ctx,
            fs.clone(),
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: false,
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();

        // Runtime mutates `b`, while external writer mutates `a`.
        include
            .update(
                "b",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::Object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(200),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();

        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v2, WriteOptions::default())
            .await
            .unwrap();

        include.settle().await.unwrap();

        assert!(include.stale_write_retries() >= 1);
        assert!(include.conflicts().is_empty());
        let text = fs
            .file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        assert!(
            text.contains("100"),
            "external edit to `a` preserved: {text}"
        );
        assert!(
            text.contains("200"),
            "pending edit to `b` preserved: {text}"
        );
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn pending_spec_diagnostics_reports_missing_and_suggestions() {
        let yaml = "- id: consumer\n  name: needs-db\n";
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

        let ctx = Context::new();
        ctx.provide_named("database", Arc::new(42u32)).unwrap();

        let components = ComponentMap::new();
        let consumer =
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("needs-db")
                .with_inject(Inject::from_names(["databse"]));
        components.register("needs-db", consumer);

        let include = Include::start(
            ctx,
            fs,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();

        include.settle().await.unwrap();
        let pending = include.pending_specs();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "consumer");
        assert_eq!(pending[0].name, "needs-db");
        assert_eq!(pending[0].missing, vec!["databse".to_owned()]);
        assert_eq!(
            pending[0].suggestions.get("databse"),
            Some(&vec!["database".to_owned()])
        );
        assert!(pending[0].details.contains("did you mean \"database\""));
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn enforces_wasm_only_plugins_and_structured_js_expr_error() {
        let yaml = "- id: a\n  name: demo\n  config:\n    expr: !!js \"1 + 2\"\n";
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

        let components = ComponentMap::new();
        let comp = Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("demo");
        components.register("demo", comp);

        let ctx = Context::new();
        let include = Include::start(
            ctx,
            fs,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();

        // Native dynamic libraries must be rejected.
        for bad in ["addon.node", "libplugin.so", "plugin.dylib", "plugin.dll"] {
            let err = include.import_module(bad, None).unwrap_err();
            match err {
                IncludeError::Host(host_err) => assert_eq!(host_err.code, "NATIVE_MODULE_REJECTED"),
                other => panic!("expected HostError, got {other:?}"),
            }
        }

        // WASM modules and registered components are allowed.
        let wasm_handle = include
            .import_module("./plugin.wasm", Some("memory:///"))
            .unwrap();
        assert_eq!(wasm_handle.id, "./plugin.wasm");
        assert!(include.import_module("demo", None).is_ok());

        // !!js without a WASM evaluator returns structured HostError.
        let tree = include.effective_tree();
        let err = include.interpolate_value(&tree[0]).unwrap_err();
        match err {
            IncludeError::Host(host_err) => {
                assert_eq!(host_err.code, "UNSUPPORTED_JS_EXPR");
                assert!(host_err.message.contains("1 + 2"));
            }
            other => panic!("expected HostError, got {other:?}"),
        }

        include.dispose().await.unwrap();
    }

    /// Wrapper provider that injects a concurrent modification right before the first `rename`
    /// to test the pre-rename stale-write detection inside `write_atomic`.
    struct InjectingFs {
        inner: Arc<MemoryFs>,
        injected: AtomicUsize,
        target: Url,
        concurrent_content: String,
    }

    impl FsProvider for InjectingFs {
        fn capabilities(&self) -> cordis_fs::Capabilities {
            self.inner.capabilities()
        }
        fn supported_ops(&self) -> cordis_fs::SupportedOps {
            self.inner.supported_ops()
        }
        fn read(
            &self,
            url: Url,
            options: cordis_fs::ReadOptions,
        ) -> BoxFuture<'_, FsResult<cordis_fs::ReadResult>> {
            self.inner.read(url, options)
        }
        fn write(
            &self,
            url: Url,
            data: cordis_fs::ByteStream,
            options: cordis_fs::TransferOptions,
        ) -> BoxFuture<'_, FsResult<cordis_fs::WriteResult>> {
            self.inner.write(url, data, options)
        }
        fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            self.inner.remove(url, recursive)
        }
        fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
            self.inner.rename(src, dest)
        }
        fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
            let should_inject = mode == AccessMode::Write
                && url == self.target
                && self.injected.fetch_add(1, Ordering::SeqCst) == 0;
            Box::pin(async move {
                self.inner.access(url, mode).await?;
                if should_inject {
                    self.inner
                        .write(
                            self.target.clone(),
                            cordis_fs::bytes_stream(self.concurrent_content.as_bytes().to_vec()),
                            cordis_fs::TransferOptions::default(),
                        )
                        .await?;
                }
                Ok(())
            })
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<cordis_fs::Stats>> {
            self.inner.stat(url, follow)
        }
    }

    #[tokio::test]
    async fn atomic_write_detects_mid_flight_stale_write_and_retries() {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
        let yaml_concurrent = "- id: a\n  name: demo\n  config:\n    value: 77\n- id: b\n  name: demo\n  config:\n    value: 2\n";
        let tree: BTreeMap<String, MemoryTree> =
            [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
                .into_iter()
                .collect();
        let mem = Arc::new(MemoryFs::new());
        mem.populate("memory:///", &tree).unwrap();
        let target = Url::parse("memory:///cordis.yml").unwrap();
        let injecting = Arc::new(InjectingFs {
            inner: Arc::clone(&mem),
            injected: AtomicUsize::new(0),
            target: target.clone(),
            concurrent_content: yaml_concurrent.to_owned(),
        });
        let fs = Fs::new();
        let _guard = fs.mount("memory:", injecting as Arc<dyn FsProvider>);
        std::mem::forget(_guard);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let components = ComponentMap::new();
        components.register("demo", recorder_component("demo", Arc::clone(&seen)));

        let ctx = Context::new();
        let include = Include::start(
            ctx,
            fs.clone(),
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();

        include
            .update(
                "b",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::Object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(88),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();

        include.settle().await.unwrap();
        assert_eq!(include.stale_write_retries(), 1);
        let text = fs
            .file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        assert!(text.contains("77"), "concurrent edit preserved: {text}");
        assert!(text.contains("88"), "retried edit preserved: {text}");
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn json_format_preserves_object_key_order_on_save() {
        let initial = r#"[
  {
    "id": "ordered",
    "name": "demo",
    "config": {
      "zebra": 1,
      "alpha": 2,
      "value": 10
    }
  }
]
"#;
        let (fs, _mem) = setup_memory_fs(vec![("cordis.json", initial)]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let components = ComponentMap::new();
        components.register("demo", recorder_component("demo", Arc::clone(&seen)));

        let ctx = Context::new();
        let include = Include::start(
            ctx,
            fs.clone(),
            IncludeConfig {
                path: "memory:///cordis.json".to_owned(),
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();

        include
            .update(
                "ordered",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::Object(vec![
                        ("zebra".to_owned(), ConfigValue::Int(1)),
                        ("alpha".to_owned(), ConfigValue::Int(2)),
                        ("value".to_owned(), ConfigValue::Int(20)),
                    ])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
        include.settle().await.unwrap();

        let saved = fs
            .file(PathInput::from("memory:///cordis.json"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        let zebra_pos = saved.find("\"zebra\"").expect("zebra key present");
        let alpha_pos = saved.find("\"alpha\"").expect("alpha key present");
        let value_pos = saved.find("\"value\"").expect("value key present");
        assert!(
            zebra_pos < alpha_pos && alpha_pos < value_pos,
            "expected key order zebra < alpha < value, got:\n{saved}"
        );
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn invalid_yaml_propagates_file_location_and_code_frame() {
        let broken = "- id: a\n  name: [unclosed\n  extra: true\n";
        let (fs, _mem) = setup_memory_fs(vec![("broken.yml", broken)]);
        let components = ComponentMap::new();
        let ctx = Context::new();

        let err = match Include::start(
            ctx,
            fs,
            IncludeConfig {
                path: "memory:///broken.yml".to_owned(),
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        {
            Ok(_) => panic!("expected invalid YAML to fail Include::start"),
            Err(err) => err,
        };

        let rendered = err.to_string();
        assert!(
            rendered.starts_with("config load/reconcile error: memory:///broken.yml:"),
            "expected IncludeError prefix with filename, got:\n{rendered}"
        );
        assert!(
            rendered.contains("2 |   name: [unclosed"),
            "expected code frame line, got:\n{rendered}"
        );
        assert!(
            rendered.contains('^'),
            "expected caret pointer in code frame, got:\n{rendered}"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn watched_config_file_reconciles_automatically_without_manual_flush() {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 10\n";
        let yaml_v2 = "- id: a\n  name: demo\n  config:\n    value: 20\n";
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let components = ComponentMap::new();
        components.register("demo", recorder_component("demo", Arc::clone(&seen)));

        let ctx = Context::new();
        let include = Include::start(
            ctx,
            fs.clone(),
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: true,
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();

        include.settle().await.unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![10]);

        // Modify the watched file externally without calling flush() or settle().
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v2, WriteOptions::default())
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while *seen.lock().unwrap() != vec![10, 20] {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for automatic watch reconciliation; seen={:?}",
                *seen.lock().unwrap()
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!include.has_pending_read());

        // Dropping Include without calling dispose() should still release its watcher cleanly.
        let watcher = include
            .state
            .inner
            .lock()
            .unwrap()
            .watcher
            .clone()
            .expect("watcher attached");
        assert!(!watcher.is_closed());
        drop(include);
        assert!(
            watcher.is_closed(),
            "dropping Include must dispose its watcher"
        );
    }

    #[tokio::test]
    async fn pending_specs_resolves_many_entries_via_hashmap_index() {
        let mut yaml = String::new();
        for i in 0..25 {
            yaml.push_str(&format!("- id: active-{i:02}\n  name: ready-comp\n"));
        }
        for i in 0..10 {
            yaml.push_str(&format!("- id: pending-{i:02}\n  name: needs-db\n"));
        }
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", &yaml)]);

        let ctx = Context::new();
        ctx.provide_named("database", Arc::new(1u32)).unwrap();

        let components = ComponentMap::new();
        components.register(
            "ready-comp",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("ready-comp"),
        );
        components.register(
            "needs-db",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("needs-db")
                .with_inject(Inject::from_names(["databse"])),
        );

        let include = Include::start(
            ctx,
            fs,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();

        let pending = include.pending_specs();
        assert_eq!(pending.len(), 10);
        for (idx, diag) in pending.iter().enumerate() {
            assert_eq!(diag.id, format!("pending-{idx:02}"));
            assert_eq!(diag.name, "needs-db");
            assert_eq!(diag.missing, vec!["databse".to_owned()]);
        }

        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn refresh_and_flush_dispose_removed_or_replaced_plugins_eagerly_without_settle() {
        let yaml_v1 = "- id: a\n  name: comp-v1\n- id: b\n  name: comp-v1\n";
        // Replace `a` (comp-v1) with `a2` (comp-v2) and keep `b`.
        let yaml_v2 = "- id: a2\n  name: comp-v2\n- id: b\n  name: comp-v1\n";
        // Remove `a2` from the config file.
        let yaml_v3 = "- id: b\n  name: comp-v1\n";
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

        let v1_disposed = Arc::new(AtomicUsize::new(0));
        let v2_disposed = Arc::new(AtomicUsize::new(0));
        let v1_d = Arc::clone(&v1_disposed);
        let v2_d = Arc::clone(&v2_disposed);

        let components = ComponentMap::new();
        components.register(
            "comp-v1",
            Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
                let d = Arc::clone(&v1_d);
                Ok(EffectOutput::sync(move || {
                    d.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            })
            .with_name("comp-v1"),
        );
        components.register(
            "comp-v2",
            Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
                let d = Arc::clone(&v2_d);
                Ok(EffectOutput::sync(move || {
                    d.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            })
            .with_name("comp-v2"),
        );

        // Cooperative mode: `Context::new()` has no external `Spawner`.
        let ctx = Context::new();
        let include = Include::start(
            ctx,
            fs.clone(),
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: false,
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();
        assert_eq!(v1_disposed.load(Ordering::SeqCst), 0);
        assert_eq!(v2_disposed.load(Ordering::SeqCst), 0);

        // 1. Replace `a` (comp-v1) with `a2` (comp-v2) via `refresh()` without calling `settle()`.
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v2, WriteOptions::default())
            .await
            .unwrap();
        include.refresh().await.unwrap();
        assert_eq!(
            v1_disposed.load(Ordering::SeqCst),
            1,
            "replaced plugin's disposer must run eagerly during refresh() without settle()"
        );
        assert_eq!(v2_disposed.load(Ordering::SeqCst), 0);

        // 2. Remove `a2` (comp-v2) via `refresh()` without calling `settle()`.
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v3, WriteOptions::default())
            .await
            .unwrap();
        include.refresh().await.unwrap();
        assert_eq!(
            v2_disposed.load(Ordering::SeqCst),
            1,
            "removed plugin's disposer must run eagerly during refresh() without settle()"
        );

        // 3. Remove `b` (comp-v1) via `remove()` + `flush()` without calling `settle()`.
        include.remove("b").unwrap();
        include.flush().await.unwrap();
        assert_eq!(
            v1_disposed.load(Ordering::SeqCst),
            2,
            "journal-removed plugin's disposer must run eagerly during flush() without settle()"
        );

        // Calling `settle()` afterwards must not double-dispose any already-disposed plugin.
        include.settle().await.unwrap();
        assert_eq!(v1_disposed.load(Ordering::SeqCst), 2);
        assert_eq!(v2_disposed.load(Ordering::SeqCst), 1);

        include.dispose().await.unwrap();
    }
}

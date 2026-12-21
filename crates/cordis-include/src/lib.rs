#![forbid(unsafe_code)]

//! Native Rust `Include` component for Cordis.
//!
//! Coordinates file reading, watching via [`cordis_fs::Watcher`], YAML/JSON parsing,
//! patch overlays, three-way journal reconciliation, atomic temp-file writes with
//! stale-write detection and retry, `settle()` convergence, and pending-spec
//! dependency injection diagnostics on top of [`cordis_config_core::ConfigEngine`],
//! [`cordis_group::Group`], [`cordis_core::Context`], and [`cordis_fs::Fs`].

use cordis_core::lock::lock;
pub mod host;
mod tree;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use cordis_config_core::{
    ChangeValue, ConfigEngine, ConfigValue, Conflict, DiagnosticWarning, HostError, Journal,
    JournalRecord, LoadReconcileError, ParentTarget, PatchOptions, SpecHostBoundary as _,
    apply_journal_with_ledger, apply_patches, dump_json, dump_yaml, merge_journal,
    overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths,
};
use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger, blake3_hash};
use cordis_core::{
    AggregateError, Context, CoreError, FiberSnapshot, FiberState, PendingDiagnostic,
    format_pending_details,
};
use cordis_fs::{
    AccessMode, Fs, FsError, FsErrorCode, PathInput, StatOptions, WatchFilter, WatchOptions,
    Watcher, WriteOptions,
};
use serde::{Deserialize, Serialize};
use url::Url;

pub use host::{
    ActiveIsolateMap, ComponentMap, NativeSpecHost, WasmExprEvaluator, build_spec_spawner,
    is_native_dynamic_library, is_wasm_specifier,
};
#[cfg(not(target_arch = "wasm32"))]
pub use host::{
    ActiveWasmPlugin, WasmPluginTable, build_spec_spawner_with_wasm, parse_decl_wasm_manifest,
    validate_decl_wasm_config,
};
use tree::{ActiveTree, IncrementalOutcome};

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
    /// Optional mode name for Vite-style config overlays
    /// (`<stem>.local.<ext>`, `<stem>.<mode>.<ext>`, `<stem>.<mode>.local.<ext>`).
    pub mode: Option<String>,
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
    Integrity(IntegrityError),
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
            Self::Integrity(err) => write!(f, "integrity error: {err}"),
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

impl From<IntegrityError> for IncludeError {
    fn from(err: IntegrityError) -> Self {
        Self::Integrity(err)
    }
}

fn resolve_overlay_urls(
    base_url: &Url,
    mode: Option<&str>,
) -> Result<[Option<Url>; 3], IncludeError> {
    let paths = resolve_overlay_paths(base_url.path(), mode)
        .map_err(|err| IncludeError::InvalidConfig(err.to_string()))?;
    let mut urls: [Option<Url>; 3] = [None, None, None];
    for (idx, maybe_path) in paths.into_iter().enumerate() {
        if let Some(path) = maybe_path {
            let mut overlay_url = base_url.clone();
            overlay_url.set_path(&path);
            urls[idx] = Some(overlay_url);
        }
    }
    Ok(urls)
}

fn compute_composite_digest(
    base_digest: Blake3Hash,
    overlay_digests: &[Option<Blake3Hash>; 3],
) -> Blake3Hash {
    if overlay_digests.iter().all(Option::is_none) {
        return base_digest;
    }
    let mut buf = [0u8; 32 + 3 * 33];
    buf[..32].copy_from_slice(base_digest.as_bytes());
    for (idx, maybe_digest) in overlay_digests.iter().enumerate() {
        let offset = 32 + idx * 33;
        if let Some(digest) = maybe_digest {
            buf[offset] = 1;
            buf[offset + 1..offset + 33].copy_from_slice(digest.as_bytes());
        }
    }
    blake3_hash(&buf)
}

fn config_watched_names(base_url: &Url, overlay_urls: &[Option<Url>; 3]) -> HashSet<String> {
    let mut names = HashSet::with_capacity(4);
    if let Some(name) = base_url.path().rsplit('/').next().filter(|s| !s.is_empty()) {
        names.insert(name.to_owned());
    }
    for overlay_url in overlay_urls.iter().flatten() {
        if let Some(name) = overlay_url
            .path()
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
        {
            names.insert(name.to_owned());
        }
    }
    names
}

struct IncludeInner {
    engine: ConfigEngine,
    host: NativeSpecHost,
    active_tree: ActiveTree,
    cached_content: Option<String>,
    cached_base_digest: Option<Blake3Hash>,
    cached_overlay_digests: [Option<Blake3Hash>; 3],
    cached_digest: Option<Blake3Hash>,
    cached_version: Option<String>,
    ledger: IntegrityLedger,
    overlay_patches: Vec<PatchOptions>,
    programmatic_patches: Vec<PatchOptions>,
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
    overlay_urls: [Option<Url>; 3],
    format: ConfigFormat,
    dirty_read: AtomicBool,
    dirty_write: AtomicBool,
    stale_retries: AtomicU64,
    #[cfg(not(target_arch = "wasm32"))]
    watch_notify: Arc<tokio::sync::Notify>,
    #[cfg(not(target_arch = "wasm32"))]
    flush_lock: tokio::sync::Mutex<()>,
    inner: Mutex<IncludeInner>,
}

impl IncludeState {
    fn handle_spec_commit(&self, id: &str, next: &ConfigValue) {
        let changed = {
            let mut inner = lock(&self.inner);
            if inner.disposed || !inner.active_tree.contains(id) {
                return;
            }
            let Some(changes) = inner.active_tree.diff_entry_changes(id, next) else {
                return;
            };
            if changes.is_empty() {
                return;
            }
            let record = JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Unchanged,
                position: None,
                changes: changes.clone(),
            };
            merge_journal(inner.engine.journal_mut(), id, record);
            let outcome =
                inner
                    .active_tree
                    .apply_upsert(id, &changes, &ParentTarget::Unchanged, None);
            if let IncrementalOutcome::Applied { warnings, .. } = outcome {
                inner.warnings.extend(warnings);
            }
            true
        };
        if changed {
            self.dirty_write.store(true, Ordering::SeqCst);
        }
    }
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
        let overlay_urls = resolve_overlay_urls(&url, config.mode.as_deref())?;
        let active_isolates: ActiveIsolateMap = Arc::new(Mutex::new(BTreeMap::new()));
        let global_realms: host::GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
        let state_ref: Arc<OnceLock<Weak<IncludeState>>> = Arc::new(OnceLock::new());
        let commit_state_ref = Arc::clone(&state_ref);
        let on_commit: cordis_group::GroupCommitCallback =
            Arc::new(move |id: &str, next: &ConfigValue| {
                if let Some(weak) = commit_state_ref.get()
                    && let Some(st) = weak.upgrade()
                {
                    st.handle_spec_commit(id, next);
                }
            });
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
            Arc::clone(&global_realms),
            Some(Arc::clone(&on_commit)),
        );
        #[cfg(target_arch = "wasm32")]
        let spawner = host::build_spec_spawner_with_isolates(
            components.clone(),
            Arc::clone(&active_isolates),
            Arc::clone(&global_realms),
            Some(Arc::clone(&on_commit)),
        );
        let group = cordis_group::Group::new(ctx.clone(), spawner).with_on_commit(on_commit);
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
            overlay_urls: overlay_urls.clone(),
            format,
            dirty_read: AtomicBool::new(false),
            dirty_write: AtomicBool::new(false),
            stale_retries: AtomicU64::new(0),
            #[cfg(not(target_arch = "wasm32"))]
            watch_notify: Arc::clone(&watch_notify),
            #[cfg(not(target_arch = "wasm32"))]
            flush_lock: tokio::sync::Mutex::new(()),
            inner: Mutex::new(IncludeInner {
                engine,
                host,
                active_tree: ActiveTree::new(),
                cached_content: None,
                cached_base_digest: None,
                cached_overlay_digests: [None, None, None],
                cached_digest: None,
                cached_version: None,
                ledger: IntegrityLedger::new(),
                overlay_patches: Vec::new(),
                programmatic_patches: config.patches.clone(),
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

        let _ = state_ref.set(Arc::downgrade(&state));

        if config.watch {
            let watch_dir = url.join("./").unwrap_or_else(|_| url.clone());
            let watched_names = Arc::new(config_watched_names(&url, &overlay_urls));
            let filter_names = Arc::clone(&watched_names);
            let watch_opts = WatchOptions {
                filter: Some(WatchFilter::Predicate(Arc::new(
                    move |rel: &str, is_dir: bool| !is_dir && filter_names.contains(rel),
                ))),
                debounce_ms: None,
            };
            let watcher = fs.watch(PathInput::from(watch_dir), watch_opts)?;
            let weak_for_cb = Arc::downgrade(&state);
            #[cfg(not(target_arch = "wasm32"))]
            let notify_for_cb = Arc::clone(&watch_notify);
            let cb_names = Arc::clone(&watched_names);
            let unsub = watcher.on_change(move |changed_url| {
                let changed_name = changed_url.path().rsplit('/').next().unwrap_or("");
                if !cb_names.contains(changed_name) {
                    return;
                }
                if let Some(st) = weak_for_cb.upgrade() {
                    st.dirty_read.store(true, Ordering::SeqCst);
                    #[cfg(not(target_arch = "wasm32"))]
                    notify_for_cb.notify_one();
                }
            });
            let mut inner = lock(&state.inner);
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
            lock(&instance.state.inner).watch_task = Some(task);
        }

        Ok(instance)
    }

    /// Resolved URL of the included configuration file.
    pub fn url(&self) -> &Url {
        &self.state.url
    }

    /// Resolved candidate overlay URLs in Vite precedence order
    /// (`[<stem>.local.<ext>, <stem>.<mode>.<ext>, <stem>.<mode>.local.<ext>]`).
    pub fn overlay_urls(&self) -> &[Option<Url>; 3] {
        &self.state.overlay_urls
    }

    /// Returns the base config URL followed by all resolved candidate overlay URLs.
    pub fn watched_urls(&self) -> Vec<Url> {
        let mut urls = Vec::with_capacity(4);
        urls.push(self.state.url.clone());
        for overlay_url in self.state.overlay_urls.iter().flatten() {
            urls.push(overlay_url.clone());
        }
        urls
    }

    /// Context owning this include's root group.
    pub fn ctx(&self) -> &Context {
        &self.state.ctx
    }

    /// Returns the active [`WasmPluginTable`] recording all declarative `.wasm` plugins
    /// spawned by this [`Include`] instance.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn wasm_plugins(&self) -> WasmPluginTable {
        lock(&self.state.inner).host.wasm_plugins().clone()
    }

    /// Returns a snapshot of child fibers managed by this [`Include`]'s root [`cordis_group::Group`].
    pub fn children(&self) -> Vec<(String, cordis_core::Fiber)> {
        lock(&self.state.inner).host.group().children()
    }

    /// Returns the number of stale-write retries that have occurred.
    pub fn stale_write_retries(&self) -> u64 {
        self.state.stale_retries.load(Ordering::SeqCst)
    }

    /// Returns the effective declaration tree currently applied.
    pub fn effective_tree(&self) -> Vec<ConfigValue> {
        lock(&self.state.inner).active_tree.entries().to_vec()
    }

    /// Returns the accumulated reconciliation conflicts (file wins).
    pub fn conflicts(&self) -> Vec<Conflict> {
        lock(&self.state.inner).conflicts.clone()
    }

    /// Drain and return accumulated conflicts.
    pub fn take_conflicts(&self) -> Vec<Conflict> {
        std::mem::take(&mut lock(&self.state.inner).conflicts)
    }

    /// Returns accumulated diagnostic warnings.
    pub fn warnings(&self) -> Vec<DiagnosticWarning> {
        lock(&self.state.inner).warnings.clone()
    }

    /// Returns whether a watcher event has marked the file dirty for reload.
    pub fn has_pending_read(&self) -> bool {
        self.state.dirty_read.load(Ordering::SeqCst)
    }

    /// Returns whether pending journal mutations await persistence.
    pub fn has_pending_write(&self) -> bool {
        self.state.dirty_write.load(Ordering::SeqCst)
    }

    /// Returns the BLAKE3 digest of the last loaded or written configuration file, if any.
    pub fn cached_digest(&self) -> Option<Blake3Hash> {
        lock(&self.state.inner).cached_digest
    }

    /// Returns a cloned snapshot of this [`Include`]'s BLAKE3 hash-chained [`IntegrityLedger`].
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        lock(&self.state.inner).ledger.clone()
    }

    /// Returns the current head hash of this [`Include`]'s [`IntegrityLedger`] in O(1) time.
    pub fn ledger_head(&self) -> Blake3Hash {
        lock(&self.state.inner).ledger.head()
    }

    /// Verifies both this [`Include`]'s reconciliation/write [`IntegrityLedger`] and the
    /// underlying [`ConfigEngine`] journal's hash-chained ledger.
    pub fn verify_ledger(&self) -> Result<(), IncludeError> {
        let inner = lock(&self.state.inner);
        inner.ledger.verify()?;
        inner.engine.journal().verify_ledger()?;
        Ok(())
    }

    /// Serializes the pending [`Journal`] (including its hash-chained ledger) to `postcard` bytes.
    pub fn export_journal_postcard(&self) -> Result<Vec<u8>, IncludeError> {
        let inner = lock(&self.state.inner);
        inner.engine.journal().verify_ledger()?;
        Ok(inner.engine.journal().to_postcard()?)
    }

    /// Imports a `postcard`-serialized [`Journal`], rejecting tampered or corrupted ledgers
    /// before mutating in-memory state.
    pub fn import_journal_postcard(&self, bytes: &[u8]) -> Result<(), IncludeError> {
        let journal = Journal::from_postcard(bytes)?;
        {
            let mut inner = lock(&self.state.inner);
            *inner.engine.journal_mut() = journal;
            Self::rebuild_in_memory_locked(&mut inner)?;
        }
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Update the programmatic overlay patches (applied after file overlays) and
    /// re-reconcile against the current cached file content.
    pub fn set_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
        let mut inner = lock(&self.state.inner);
        inner.programmatic_patches = patches;
        let mut combined = inner.overlay_patches.clone();
        combined.extend(inner.programmatic_patches.iter().cloned());
        inner.patches = combined.clone();
        inner.engine.set_patches(combined);
        if let Some(content) = inner.cached_content.clone() {
            let IncludeInner {
                engine,
                host,
                active_tree,
                conflicts,
                warnings,
                ..
            } = &mut *inner;
            let res = engine.load_and_reconcile(&content, host)?;
            active_tree.rebuild(res.effective_tree);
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
            let mut inner = lock(&self.state.inner);
            let needs_fallback =
                matches!(inner.engine.journal().get(&id), Some(JournalRecord::Remove))
                    || inner.active_tree.contains(&id);
            let record = JournalRecord::Upsert {
                created: true,
                parent,
                position,
                changes,
            };
            if needs_fallback {
                merge_journal(inner.engine.journal_mut(), &id, record);
                Self::rebuild_in_memory_locked(&mut inner)?;
            } else {
                let outcome = match &record {
                    JournalRecord::Upsert {
                        parent,
                        position,
                        changes,
                        ..
                    } => inner
                        .active_tree
                        .apply_upsert(&id, changes, parent, *position),
                    JournalRecord::Remove => unreachable!(),
                };
                merge_journal(inner.engine.journal_mut(), &id, record);
                Self::finish_incremental_locked(&mut inner, outcome)?;
            }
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
            let mut inner = lock(&self.state.inner);
            let prev_record = inner.engine.journal().get(&id);
            let needs_fallback = matches!(prev_record, Some(JournalRecord::Remove))
                || (matches!(
                    prev_record,
                    Some(JournalRecord::Upsert { created: true, .. })
                ) && matches!(&parent, ParentTarget::Group(g) if !inner.active_tree.contains(g)));
            let record = JournalRecord::Upsert {
                created: false,
                parent,
                position,
                changes,
            };
            if needs_fallback {
                merge_journal(inner.engine.journal_mut(), &id, record);
                Self::rebuild_in_memory_locked(&mut inner)?;
            } else {
                let outcome = match &record {
                    JournalRecord::Upsert {
                        parent,
                        position,
                        changes,
                        ..
                    } => inner
                        .active_tree
                        .apply_upsert(&id, changes, parent, *position),
                    JournalRecord::Remove => unreachable!(),
                };
                merge_journal(inner.engine.journal_mut(), &id, record);
                Self::finish_incremental_locked(&mut inner, outcome)?;
            }
        }
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Remove a declaration by `id` in the journal, apply it to the runtime group,
    /// and schedule persistence.
    pub fn remove(&self, id: impl Into<String>) -> Result<(), IncludeError> {
        let id = id.into();
        {
            let mut inner = lock(&self.state.inner);
            merge_journal(inner.engine.journal_mut(), &id, JournalRecord::Remove);
            let outcome = inner.active_tree.apply_remove(&id);
            Self::finish_incremental_locked(&mut inner, outcome)?;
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
            let group = lock(&self.state.inner).host.group().clone();
            group.settle().await?;
            let mut inner_errors = Vec::new();
            let mut settled_any_inner = false;
            for (_id, fiber) in group.children() {
                if let Some(inner) = host::resolve_inner_fiber(&fiber)
                    && inner.has_inertia()
                {
                    settled_any_inner = true;
                    if let FiberSnapshot::Failed { reason } = inner.settle().await {
                        inner_errors.push(reason);
                    }
                }
            }
            if !inner_errors.is_empty() {
                return Err(AggregateError::new(
                    format!("{} inner spec(s) failed", inner_errors.len()),
                    inner_errors,
                )
                .into());
            }
            if !settled_any_inner
                && !self.state.dirty_read.load(Ordering::SeqCst)
                && !self.state.dirty_write.load(Ordering::SeqCst)
            {
                return Ok(());
            }
        }
    }

    /// Return structured dependency-injection diagnostics for all managed specs currently
    /// in [`FiberState::Pending`].
    pub fn pending_specs(&self) -> Vec<PendingSpecDiagnostic> {
        let pending_children: Vec<(String, String, cordis_core::Fiber)> = {
            let inner = lock(&self.state.inner);
            inner
                .host
                .group()
                .children()
                .into_iter()
                .filter_map(|(id, fiber)| {
                    let effective = if fiber.state() == FiberState::Pending {
                        fiber
                    } else if let Some(inner_fiber) = host::resolve_inner_fiber(&fiber)
                        && inner_fiber.state() == FiberState::Pending
                    {
                        inner_fiber
                    } else {
                        return None;
                    };
                    let decl_name = inner
                        .active_tree
                        .root_decl_name(&id)
                        .unwrap_or_default()
                        .to_owned();
                    Some((id, decl_name, effective))
                })
                .collect()
        };

        if pending_children.is_empty() {
            return Vec::new();
        }

        let components = self.state.ctx.components();
        let mut by_fiber: HashMap<u64, PendingDiagnostic> = components
            .get_pending_diagnostics()
            .into_iter()
            .map(|diag| (diag.fiber_id, diag))
            .collect();

        let mut results = Vec::with_capacity(pending_children.len());
        for (id, decl_name, fiber) in pending_children {
            let diag = by_fiber
                .remove(&fiber.id())
                .or_else(|| components.get_pending_diagnostic(&fiber));
            if let Some(diag) = diag {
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
        let mut inner = lock(&self.state.inner);
        let IncludeInner { engine, host, .. } = &mut *inner;
        Ok(engine.interpolate_value(value, &[], host)?)
    }

    /// Verify a module specifier through [`SpecHostBoundary::import_module`].
    pub fn import_module(
        &self,
        specifier: &str,
        base_url: Option<&str>,
    ) -> Result<cordis_config_core::ModuleHandle, IncludeError> {
        let mut inner = lock(&self.state.inner);
        Ok(inner.host.import_module(specifier, base_url)?)
    }

    /// Flush any pending changes, close the file watcher, and dispose the managed group.
    pub async fn dispose(&self) -> Result<(), IncludeError> {
        let has_journal = !lock(&self.state.inner).engine.journal().is_empty();
        if has_journal {
            self.state.dirty_write.store(true, Ordering::SeqCst);
            let _ = self.flush().await;
        }
        #[cfg(not(target_arch = "wasm32"))]
        let (watcher, unsub, watch_task, group) = {
            let mut inner = lock(&self.state.inner);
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
            let mut inner = lock(&self.state.inner);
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
                self.write_atomic(&text, None, None, None).await?;
                self.read_and_reconcile().await
            }
            Err(err) => Err(err),
        }
    }

    async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
        let version = self
            .state
            .fs
            .stat(
                PathInput::from(self.state.url.clone()),
                StatOptions::default(),
            )
            .await
            .ok()
            .and_then(|stats| stats.version);
        let content = self
            .state
            .fs
            .file(PathInput::from(self.state.url.clone()))?
            .text(None)
            .await?;

        let base_digest = blake3_hash(content.as_bytes());
        let mut overlay_texts: [Option<(String, String)>; 3] = [None, None, None];
        let mut overlay_digests: [Option<Blake3Hash>; 3] = [None, None, None];
        for (idx, maybe_url) in self.state.overlay_urls.iter().enumerate() {
            let Some(overlay_url) = maybe_url else {
                continue;
            };
            match self
                .state
                .fs
                .stat(PathInput::from(overlay_url.clone()), StatOptions::default())
                .await
            {
                Ok(_) => {}
                Err(err) if err.code == FsErrorCode::NotFound => continue,
                Err(err) => return Err(IncludeError::Fs(err)),
            }
            match self
                .state
                .fs
                .file(PathInput::from(overlay_url.clone()))?
                .text(None)
                .await
            {
                Ok(text) => {
                    overlay_digests[idx] = Some(blake3_hash(text.as_bytes()));
                    overlay_texts[idx] = Some((overlay_url.as_str().to_owned(), text));
                }
                Err(err) if err.code == FsErrorCode::NotFound => {}
                Err(err) => return Err(IncludeError::Fs(err)),
            }
        }

        let composite_digest = compute_composite_digest(base_digest, &overlay_digests);
        let should_write_after = {
            let mut inner = lock(&self.state.inner);
            inner.engine.journal().verify_ledger()?;
            if inner.cached_digest == Some(composite_digest)
                && inner.cached_base_digest == Some(base_digest)
                && inner.cached_content.as_deref() == Some(content.as_str())
            {
                inner.cached_version = version;
                return Ok(());
            }

            let next_overlay_patches = if overlay_texts.iter().all(Option::is_none) {
                Vec::new()
            } else {
                let base_items = parse_overlay_yaml(self.state.url.as_str(), &content)
                    .map_err(LoadReconcileError::Yaml)?;
                let mut parsed_layers: Vec<Vec<ConfigValue>> = Vec::with_capacity(3);
                for (overlay_name, overlay_text) in overlay_texts.iter().flatten() {
                    let layer_items = parse_overlay_yaml(overlay_name, overlay_text)
                        .map_err(LoadReconcileError::Yaml)?;
                    parsed_layers.push(layer_items);
                }
                let layer_slices: Vec<&[ConfigValue]> =
                    parsed_layers.iter().map(Vec::as_slice).collect();
                overlay_layers_to_patches(&base_items, &layer_slices)
            };

            let mut combined_patches = next_overlay_patches.clone();
            combined_patches.extend(inner.programmatic_patches.iter().cloned());
            inner.engine.set_patches(combined_patches.clone());

            let IncludeInner {
                engine,
                host,
                active_tree,
                cached_content,
                cached_base_digest,
                cached_overlay_digests,
                cached_digest,
                cached_version,
                ledger,
                overlay_patches,
                patches,
                conflicts,
                warnings,
                ..
            } = &mut *inner;
            let res = engine.load_and_reconcile(&content, host)?;
            active_tree.rebuild(res.effective_tree);
            *cached_content = Some(content);
            *cached_base_digest = Some(base_digest);
            *cached_overlay_digests = overlay_digests;
            *cached_digest = Some(composite_digest);
            *cached_version = version;
            *overlay_patches = next_overlay_patches;
            *patches = combined_patches;

            let mut layer_digests: Vec<(&str, Option<Blake3Hash>)> = Vec::with_capacity(4);
            layer_digests.push((self.state.url.as_str(), Some(base_digest)));
            for (idx, maybe_url) in self.state.overlay_urls.iter().enumerate() {
                if let Some(overlay_url) = maybe_url {
                    layer_digests.push((overlay_url.as_str(), overlay_digests[idx]));
                }
            }
            let _ = ledger.append_postcard(
                "include.reconcile",
                &(self.state.url.as_str(), composite_digest, layer_digests),
            );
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

    fn finish_incremental_locked(
        inner: &mut IncludeInner,
        outcome: IncrementalOutcome,
    ) -> Result<(), IncludeError> {
        match outcome {
            IncrementalOutcome::Applied { actions, warnings } => {
                inner.warnings.extend(warnings);
                if !actions.is_empty()
                    && let Err(err) = inner.host.apply_group_actions(&actions)
                {
                    // Resync active_tree from live group state so state never drifts.
                    let live_tree = inner.host.group().config();
                    inner.active_tree.rebuild(live_tree);
                    return Err(err.into());
                }
                Ok(())
            }
            IncrementalOutcome::Fallback => Self::rebuild_in_memory_locked(inner),
        }
    }

    fn rebuild_in_memory_locked(inner: &mut IncludeInner) -> Result<(), IncludeError> {
        let base = inner.engine.base_data().to_vec();
        let patch_res = apply_patches(&base, &inner.patches);
        inner.warnings.extend(patch_res.warnings);
        let mut next_tree = patch_res.data;
        let journal_warnings =
            apply_journal_with_ledger(&mut next_tree, inner.engine.journal_mut(), |_, _| true)?;
        inner.warnings.extend(journal_warnings);
        let prev_tree = inner.host.group().config();
        let actions = cordis_config_core::diff_group(&prev_tree, &next_tree);
        if !actions.is_empty()
            && let Err(err) = inner.host.apply_group_actions(&actions)
        {
            let live_tree = inner.host.group().config();
            inner.active_tree.rebuild(live_tree);
            return Err(err.into());
        }
        inner.active_tree.rebuild(next_tree);
        Ok(())
    }

    async fn write_pending_journal(&self) -> Result<(), IncludeError> {
        let (expected, expected_base_digest, expected_version) = {
            let inner = lock(&self.state.inner);
            inner.engine.journal().verify_ledger()?;
            if inner.engine.journal().is_empty() {
                return Ok(());
            }
            (
                inner.cached_content.clone(),
                inner.cached_base_digest,
                inner.cached_version.clone(),
            )
        };
        let Some(expected) = expected else {
            return Ok(());
        };

        // Snapshot and drain the current journal batch.
        let (batch, routed_data, routed_patches, patched, unchanged) = {
            let mut inner = lock(&self.state.inner);
            let route = inner.engine.route_pending_journal();
            let unchanged = route.data.as_slice() == inner.engine.base_data();
            inner.warnings.extend(route.warnings);
            let batch: Journal = std::mem::take(inner.engine.journal_mut());
            (batch, route.data, route.patches, route.patched, unchanged)
        };

        if unchanged {
            if patched {
                let mut inner = lock(&self.state.inner);
                let split_at = inner.overlay_patches.len().min(routed_patches.len());
                inner.overlay_patches = routed_patches[..split_at].to_vec();
                inner.programmatic_patches = routed_patches[split_at..].to_vec();
                inner.patches = routed_patches.clone();
                inner.engine.set_patches(routed_patches);
                if let Some(content) = inner.cached_content.clone() {
                    let IncludeInner {
                        engine,
                        host,
                        active_tree,
                        conflicts,
                        warnings,
                        ..
                    } = &mut *inner;
                    let res = engine.load_and_reconcile(&content, host)?;
                    active_tree.rebuild(res.effective_tree);
                    conflicts.extend(res.conflicts);
                    warnings.extend(res.warnings);
                }
            }
            return Ok(());
        }

        let text = self.dump_declarations(&routed_data)?;

        // Check write permission before atomic save (POSIX rename can overwrite read-only files).
        if let Err(err) = self
            .state
            .fs
            .access(PathInput::from(self.state.url.clone()), AccessMode::Write)
            .await
        {
            self.restore_journal(batch);
            if err.code == FsErrorCode::NotFound {
                return Ok(());
            }
            return Err(IncludeError::Fs(err));
        }

        match self
            .write_atomic(
                &text,
                Some(&expected),
                expected_base_digest,
                expected_version.as_deref(),
            )
            .await
        {
            Ok(written_version) => {
                let next_version = match written_version {
                    Some(v) => Some(v),
                    None => self
                        .state
                        .fs
                        .stat(
                            PathInput::from(self.state.url.clone()),
                            StatOptions::default(),
                        )
                        .await
                        .ok()
                        .and_then(|stats| stats.version),
                };
                let written_base_digest = blake3_hash(text.as_bytes());
                let mut inner = lock(&self.state.inner);
                let written_composite_digest =
                    compute_composite_digest(written_base_digest, &inner.cached_overlay_digests);
                let IncludeInner {
                    engine,
                    host,
                    active_tree,
                    cached_content,
                    cached_base_digest,
                    cached_digest,
                    cached_version,
                    ledger,
                    overlay_patches,
                    programmatic_patches,
                    patches,
                    warnings,
                    ..
                } = &mut *inner;
                let res = engine.commit_direct(
                    routed_data,
                    patched.then(|| routed_patches.clone()),
                    text.clone(),
                    host,
                )?;
                if patched {
                    let split_at = overlay_patches.len().min(routed_patches.len());
                    *overlay_patches = routed_patches[..split_at].to_vec();
                    *programmatic_patches = routed_patches[split_at..].to_vec();
                    *patches = routed_patches;
                }
                active_tree.rebuild(res.effective_tree);
                *cached_content = Some(text);
                *cached_base_digest = Some(written_base_digest);
                *cached_digest = Some(written_composite_digest);
                *cached_version = next_version;
                let _ = ledger.append_postcard(
                    "include.write",
                    &(
                        self.state.url.as_str(),
                        written_base_digest,
                        written_composite_digest,
                    ),
                );
                warnings.extend(res.warnings);
                warnings.extend(host.take_warnings());
                Ok(())
            }
            Err(IncludeError::Fs(err)) if err.code == FsErrorCode::NotFound => {
                self.restore_journal(batch);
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
        let mut inner = lock(&self.state.inner);
        let later = std::mem::take(inner.engine.journal_mut());
        for (id, record) in later.into_entries() {
            merge_journal(&mut batch, &id, record);
        }
        *inner.engine.journal_mut() = batch;
    }

    async fn write_atomic(
        &self,
        text: &str,
        expected_content: Option<&str>,
        expected_digest: Option<Blake3Hash>,
        expected_version: Option<&str>,
    ) -> Result<Option<String>, IncludeError> {
        let file = self
            .state
            .fs
            .file(PathInput::from(self.state.url.clone()))?;

        if let Some(version) = expected_version {
            match file
                .write(
                    text,
                    WriteOptions {
                        atomic: true,
                        if_match: Some(version.to_owned()),
                        ..WriteOptions::default()
                    },
                )
                .await
            {
                Ok(res) => return Ok(res.version),
                Err(err) if err.code == FsErrorCode::VersionMismatch => {
                    return Err(IncludeError::StaleWrite);
                }
                Err(err) if err.code == FsErrorCode::NotSupported => {
                    // Provider does not support conditional `if_match` writes; fall back to
                    // digest/content-based stale check + unconditional atomic write below.
                }
                Err(err) => return Err(IncludeError::Fs(err)),
            }
        }

        if expected_digest.is_some() || expected_content.is_some() {
            let current = file.text(None).await?;
            let disk_changed = match (expected_digest, expected_content) {
                (Some(digest), _) => blake3_hash(current.as_bytes()) != digest,
                (None, Some(expected)) => current != expected,
                (None, None) => false,
            };
            if disk_changed {
                return Err(IncludeError::StaleWrite);
            }
        }

        let res = file
            .write(
                text,
                WriteOptions {
                    atomic: true,
                    ..WriteOptions::default()
                },
            )
            .await
            .map_err(|err| {
                if err.code == FsErrorCode::VersionMismatch {
                    IncludeError::StaleWrite
                } else {
                    IncludeError::Fs(err)
                }
            })?;
        Ok(res.version)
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
    use cordis_config_core::apply_journal;
    use cordis_core::{Component, EffectOutput, Inject};
    use cordis_fs::memory::{MemoryFs, MemoryTree};
    use cordis_fs::{BoxFuture, FsProvider, FsResult};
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
                lock(&values_create).push(*v);
            }
            let values_update = Arc::clone(&values_create);
            ctx.fiber().on_update(move |next_cfg, _restart| {
                let values_update = Arc::clone(&values_update);
                Box::pin(async move {
                    if let Ok(decl) = next_cfg.downcast::<ConfigValue>()
                        && let Some(ConfigValue::Int(v)) =
                            decl.get("config").and_then(|c| c.get("value"))
                    {
                        lock(&values_update).push(*v);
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
        assert_eq!(*lock(&seen), vec![1]);

        // External write triggers the MemoryFs watcher -> dirty_read -> settle() hot-reloads.
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v2, WriteOptions::default())
            .await
            .unwrap();
        assert!(include.has_pending_read());

        include.settle().await.unwrap();
        assert_eq!(*lock(&seen), vec![1, 2]);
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
                ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(10))]),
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
        assert_eq!(*lock(&seen), vec![10]);

        // Clear patch so `config` is file-owned, then create a runtime mutation and a conflicting external edit.
        include.set_patches(Vec::new()).unwrap();
        include.settle().await.unwrap();

        include
            .update(
                "a",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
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
                    ChangeValue::Set(ConfigValue::object(vec![(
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
                    ChangeValue::Set(ConfigValue::object(vec![(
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
                    ChangeValue::Set(ConfigValue::object(vec![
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
        assert_eq!(*lock(&seen), vec![10]);

        // Modify the watched file externally without calling flush() or settle().
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v2, WriteOptions::default())
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while *lock(&seen) != vec![10, 20] {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for automatic watch reconciliation; seen={:?}",
                *lock(&seen)
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!include.has_pending_read());

        // Dropping Include without calling dispose() should still release its watcher cleanly.
        let watcher = lock(&include.state.inner)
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

    /// Helper that computes the ground-truth effective tree via full `apply_patches` + `apply_journal`.
    fn full_replay_tree(include: &Include) -> Vec<ConfigValue> {
        let inner = lock(&include.state.inner);
        let base = inner.engine.base_data().to_vec();
        let mut tree = apply_patches(&base, &inner.patches).data;
        let journal = inner.engine.journal().clone();
        let _ = apply_journal(&mut tree, &journal, |_, _| true);
        tree
    }

    #[tokio::test]
    async fn incremental_mutations_match_full_replay_for_flat_and_nested_ops() {
        let yaml = r#"- id: a
  name: demo
  config:
    value: 1
- id: g1
  name: "@cordisjs/group"
  config: !!raw
    - id: g1_child
      name: demo
      config:
        value: 10
- id: g2
  name: "@cordisjs/group"
  config: !!raw
    - id: g2_child
      name: demo
      config:
        value: 20
"#;
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let components = ComponentMap::new();
        components.register("demo", recorder_component("demo", Arc::clone(&seen)));

        let patch = PatchOptions {
            id: Some("a".to_owned()),
            insert: None,
            name: None,
            overrides: vec![(
                "extra".to_owned(),
                ConfigValue::String("patched".to_owned()),
            )],
        };

        let ctx = Context::new();
        let include = Include::start(
            ctx,
            fs,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                patches: vec![patch],
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();
        assert_eq!(include.effective_tree(), full_replay_tree(&include));

        // 1. Flat create
        include
            .create(
                "b",
                vec![
                    (
                        "name".to_owned(),
                        ChangeValue::Set(ConfigValue::String("demo".to_owned())),
                    ),
                    (
                        "config".to_owned(),
                        ChangeValue::Set(ConfigValue::object(vec![(
                            "value".to_owned(),
                            ConfigValue::Int(2),
                        )])),
                    ),
                ],
                ParentTarget::Root,
                None,
            )
            .unwrap();
        include.ctx().tick().await;
        assert_eq!(include.effective_tree(), full_replay_tree(&include));

        // 2. Flat update + no-op update (should not trigger extra on_update)
        let seen_before_noop = lock(&seen).len();
        include
            .update(
                "b",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(2),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
        include.ctx().tick().await;
        assert_eq!(lock(&seen).len(), seen_before_noop);
        assert_eq!(include.effective_tree(), full_replay_tree(&include));

        // 3. Nested create inside g1
        include
            .create(
                "g1_child2",
                vec![
                    (
                        "name".to_owned(),
                        ChangeValue::Set(ConfigValue::String("demo".to_owned())),
                    ),
                    (
                        "config".to_owned(),
                        ChangeValue::Set(ConfigValue::object(vec![(
                            "value".to_owned(),
                            ConfigValue::Int(11),
                        )])),
                    ),
                ],
                ParentTarget::Group("g1".to_owned()),
                Some(0),
            )
            .unwrap();
        assert_eq!(include.effective_tree(), full_replay_tree(&include));

        // 4. Nested update inside g1 + same-parent reorder
        include
            .update(
                "g1_child",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(15),
                    )])),
                )],
                ParentTarget::Unchanged,
                Some(0),
            )
            .unwrap();
        assert_eq!(include.effective_tree(), full_replay_tree(&include));

        // 5. Parent transfer: root -> group (b -> g1)
        include
            .update("b", vec![], ParentTarget::Group("g1".to_owned()), None)
            .unwrap();
        assert_eq!(include.effective_tree(), full_replay_tree(&include));

        // 6. Parent transfer: group -> group across different roots (b: g1 -> g2)
        include
            .update("b", vec![], ParentTarget::Group("g2".to_owned()), Some(0))
            .unwrap();
        assert_eq!(include.effective_tree(), full_replay_tree(&include));

        // 7. Parent transfer: group -> root (b: g2 -> root)
        include
            .update("b", vec![], ParentTarget::Root, Some(0))
            .unwrap();
        assert_eq!(include.effective_tree(), full_replay_tree(&include));

        // 8. Missing-group warnings on create and transfer (on base entry `a`)
        let warnings_before = include.warnings().len();
        include
            .create(
                "orphan",
                vec![(
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("demo".to_owned())),
                )],
                ParentTarget::Group("does-not-exist".to_owned()),
                None,
            )
            .unwrap();
        include
            .update(
                "a",
                vec![],
                ParentTarget::Group("does-not-exist".to_owned()),
                None,
            )
            .unwrap();
        let warnings = include.warnings();
        assert_eq!(warnings.len(), warnings_before + 2);
        assert!(
            warnings[warnings_before]
                .format
                .contains("cannot place entry")
        );
        assert!(
            warnings[warnings_before + 1]
                .format
                .contains("cannot transfer entry")
        );
        assert_eq!(include.effective_tree(), full_replay_tree(&include));

        // 9. Nested remove + flat remove
        include.remove("g1_child2").unwrap();
        assert_eq!(include.effective_tree(), full_replay_tree(&include));

        // 10. Remove-then-upsert revival of `a` (must restore base + patched `extra` field!)
        include.remove("a").unwrap();
        assert_eq!(include.effective_tree(), full_replay_tree(&include));
        include
            .update(
                "a",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(42),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
        let revived_tree = include.effective_tree();
        assert_eq!(revived_tree, full_replay_tree(&include));
        let revived_a = revived_tree
            .iter()
            .find(|v| v.spec_id() == Some("a"))
            .expect("revived entry `a` present");
        assert_eq!(
            revived_a.get("extra"),
            Some(&ConfigValue::String("patched".to_owned())),
            "revival must preserve patched field from base+patches"
        );
        assert_eq!(
            revived_a.get("name"),
            Some(&ConfigValue::String("demo".to_owned())),
            "revival must preserve base `name` field"
        );

        include.settle().await.unwrap();
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn incremental_mutations_scale_and_flush_unchanged_without_rewrite() {
        let mut yaml = String::new();
        for i in 0..300 {
            yaml.push_str(&format!(
                "- id: item-{i:03}\n  name: demo\n  config:\n    value: {i}\n"
            ));
        }
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", &yaml)]);

        let components = ComponentMap::new();
        components.register(
            "demo",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("demo"),
        );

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

        // Record file version before no-op create+remove cycle.
        let version_before = fs
            .stat(
                PathInput::from("memory:///cordis.yml"),
                StatOptions::default(),
            )
            .await
            .unwrap()
            .version;

        // Create and remove a transient entry so routed data == base_data (slice equality fast path).
        include
            .create(
                "transient",
                vec![(
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("demo".to_owned())),
                )],
                ParentTarget::Root,
                None,
            )
            .unwrap();
        include.remove("transient").unwrap();
        include.flush().await.unwrap();
        let version_after_noop = fs
            .stat(
                PathInput::from("memory:///cordis.yml"),
                StatOptions::default(),
            )
            .await
            .unwrap()
            .version;
        assert_eq!(
            version_before, version_after_noop,
            "unchanged routed data must not rewrite the file"
        );

        // Perform 300 incremental updates across the 300-entry tree.
        for i in 0..300 {
            include
                .update(
                    format!("item-{i:03}"),
                    vec![(
                        "config".to_owned(),
                        ChangeValue::Set(ConfigValue::object(vec![(
                            "value".to_owned(),
                            ConfigValue::Int(i + 1000),
                        )])),
                    )],
                    ParentTarget::Unchanged,
                    None,
                )
                .unwrap();
        }
        assert_eq!(include.effective_tree(), full_replay_tree(&include));
        include.settle().await.unwrap();
        include.dispose().await.unwrap();
    }

    /// Wrapper provider that records `TransferOptions` passed to `write()` and can optionally
    /// reject conditional `if_match` writes with `FsErrorCode::NotSupported` (plus optionally
    /// inject a concurrent modification to test the content-based fallback stale check).
    struct RecordingFs {
        inner: Arc<MemoryFs>,
        recorded_writes: Mutex<Vec<cordis_fs::TransferOptions>>,
        reject_if_match: bool,
        inject_before_fallback_write: AtomicUsize,
        target: Url,
        concurrent_content: Option<String>,
    }

    impl FsProvider for RecordingFs {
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
            lock(&self.recorded_writes).push(options.clone());
            if self.reject_if_match && options.if_match.is_some() {
                return Box::pin(async move {
                    Err(FsError::new(
                        FsErrorCode::NotSupported,
                        Some(url),
                        "conditional write not supported",
                    ))
                });
            }
            self.inner.write(url, data, options)
        }
        fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            self.inner.remove(url, recursive)
        }
        fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
            self.inner.rename(src, dest)
        }
        fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
            let should_inject = self.concurrent_content.is_some()
                && mode == AccessMode::Write
                && url == self.target
                && self
                    .inject_before_fallback_write
                    .fetch_add(1, Ordering::SeqCst)
                    == 0;
            Box::pin(async move {
                self.inner.access(url, mode).await?;
                if should_inject && let Some(ref content) = self.concurrent_content {
                    self.inner
                        .write(
                            self.target.clone(),
                            cordis_fs::bytes_stream(content.as_bytes().to_vec()),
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
    async fn atomic_write_delegates_to_cordis_fs_atomic_and_if_match() {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
        let mem = Arc::new(MemoryFs::new());
        let tree: BTreeMap<String, MemoryTree> =
            [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
                .into_iter()
                .collect();
        mem.populate("memory:///", &tree).unwrap();
        let target = Url::parse("memory:///cordis.yml").unwrap();
        let recorder = Arc::new(RecordingFs {
            inner: Arc::clone(&mem),
            recorded_writes: Mutex::new(Vec::new()),
            reject_if_match: false,
            inject_before_fallback_write: AtomicUsize::new(0),
            target,
            concurrent_content: None,
        });
        let fs = Fs::new();
        let _guard = fs.mount("memory:", Arc::clone(&recorder) as Arc<dyn FsProvider>);
        std::mem::forget(_guard);

        let components = ComponentMap::new();
        components.register(
            "demo",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("demo"),
        );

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
        include.settle().await.unwrap();

        include
            .update(
                "a",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(2),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
        include.settle().await.unwrap();

        {
            let writes = lock(&recorder.recorded_writes);
            assert_eq!(writes.len(), 1, "expected a single atomic cordis-fs write");
            assert!(writes[0].atomic, "write must set atomic: true");
            assert!(
                writes[0].if_match.is_some(),
                "write must pass if_match version tag"
            );
        }
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn atomic_write_falls_back_cleanly_when_conditional_write_not_supported() {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
        let yaml_concurrent = "- id: a\n  name: demo\n  config:\n    value: 55\n- id: b\n  name: demo\n  config:\n    value: 2\n";
        let mem = Arc::new(MemoryFs::new());
        let tree: BTreeMap<String, MemoryTree> =
            [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
                .into_iter()
                .collect();
        mem.populate("memory:///", &tree).unwrap();
        let target = Url::parse("memory:///cordis.yml").unwrap();
        let recorder = Arc::new(RecordingFs {
            inner: Arc::clone(&mem),
            recorded_writes: Mutex::new(Vec::new()),
            reject_if_match: true,
            inject_before_fallback_write: AtomicUsize::new(0),
            target,
            concurrent_content: Some(yaml_concurrent.to_owned()),
        });
        let fs = Fs::new();
        let _guard = fs.mount("memory:", Arc::clone(&recorder) as Arc<dyn FsProvider>);
        std::mem::forget(_guard);

        let components = ComponentMap::new();
        components.register(
            "demo",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("demo"),
        );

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
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(66),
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
        assert!(text.contains("55"), "concurrent edit preserved: {text}");
        assert!(
            text.contains("66"),
            "fallback atomic write preserved: {text}"
        );

        {
            let writes = lock(&recorder.recorded_writes);
            assert!(
                writes.iter().any(|w| w.atomic && w.if_match.is_none()),
                "fallback must write with atomic: true and if_match: None"
            );
        }
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn pending_specs_batches_multiple_pending_children_and_returns_empty_when_ready() {
        let yaml = r#"- id: active-1
  name: ready-comp
- id: grp
  name: "@cordisjs/group"
  config: !!raw []
- id: p-zeta
  name: needs-db
- id: p-alpha
  name: needs-cache
"#;
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

        let ctx = Context::new();
        ctx.provide_named("database", Arc::new(1u32)).unwrap();
        ctx.provide_named("cache", Arc::new(2u32)).unwrap();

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
        components.register(
            "needs-cache",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("needs-cache")
                .with_inject(Inject::from_names(["cahce"])),
        );

        let include = Include::start(
            ctx.clone(),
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
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].id, "p-alpha");
        assert_eq!(pending[0].name, "needs-cache");
        assert_eq!(pending[0].missing, vec!["cahce".to_owned()]);
        assert_eq!(
            pending[0].suggestions.get("cahce"),
            Some(&vec!["cache".to_owned()])
        );
        assert_eq!(pending[1].id, "p-zeta");
        assert_eq!(pending[1].name, "needs-db");
        assert_eq!(pending[1].missing, vec!["databse".to_owned()]);
        assert_eq!(
            pending[1].suggestions.get("databse"),
            Some(&vec!["database".to_owned()])
        );

        // Verify exact parity with per-fiber `get_pending_diagnostic`.
        for (id, fiber) in include.children() {
            if let Some(single) = ctx.components().get_pending_diagnostic(&fiber) {
                let batched = pending
                    .iter()
                    .find(|d| d.id == id)
                    .expect("pending child present in batched pending_specs");
                assert_eq!(batched.component, single.name);
                assert_eq!(batched.missing, single.missing);
                assert_eq!(batched.suggestions, single.suggestions);
                assert_eq!(batched.cycle, single.cycle);
            }
        }

        // Satisfy both missing services -> pending_specs() takes early-return empty path.
        ctx.provide_named("databse", Arc::new(3u32)).unwrap();
        ctx.provide_named("cahce", Arc::new(4u32)).unwrap();
        include.settle().await.unwrap();
        assert!(include.pending_specs().is_empty());

        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn per_spec_isolate_local_global_and_live_updates() {
        let yaml_v1 = r#"- id: isolated-local-a
  name: realm-probe
  isolate:
    db: true
- id: isolated-local-b
  name: realm-probe
  isolate:
    db: true
- id: shared-a
  name: realm-probe
  isolate:
    db: sandbox
- id: shared-group
  name: "@cordisjs/group"
  config:
    - id: shared-b
      name: realm-probe
      isolate:
        db: sandbox
- id: unisolated
  name: realm-probe
"#;
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

        let root_ctx = Context::new();
        root_ctx
            .provide_named("db", Arc::new("root-db".to_owned()))
            .unwrap();
        let root_realm = root_ctx.realm_of("db").unwrap();

        let observed: Arc<Mutex<HashMap<String, Vec<Option<cordis_core::RealmId>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let observed_ref = Arc::clone(&observed);

        let components = ComponentMap::new();
        components.register(
            "realm-probe",
            Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
                let id = cfg
                    .get("id")
                    .and_then(ConfigValue::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let realm = ctx.realm_of("db");
                lock(&observed_ref).entry(id).or_default().push(realm);
                Ok(EffectOutput::None)
            })
            .with_name("realm-probe"),
        );

        let include = Include::start(
            root_ctx,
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

        let (local_a, local_b, shared_a, shared_b, unisolated) = {
            let map = lock(&observed);
            (
                map["isolated-local-a"][0].unwrap(),
                map["isolated-local-b"][0].unwrap(),
                map["shared-a"][0].unwrap(),
                map["shared-b"][0].unwrap(),
                map["unisolated"][0].unwrap(),
            )
        };

        assert_eq!(unisolated, root_realm);
        assert_ne!(local_a, root_realm);
        assert_ne!(local_b, root_realm);
        assert_ne!(local_a, local_b, "local isolates must be distinct per spec");
        assert_ne!(shared_a, root_realm);
        assert_eq!(
            shared_a, shared_b,
            "named global isolate labels must share the same RealmId across siblings and nested groups"
        );

        // Live update: move `shared-a` to a different label, then remove isolation.
        let yaml_v2 = r#"- id: shared-a
  name: realm-probe
  isolate:
    db: other-sandbox
"#;
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v2, WriteOptions::default())
            .await
            .unwrap();
        include.refresh().await.unwrap();
        include.settle().await.unwrap();

        let shared_a_v2 = lock(&observed)["shared-a"][1].unwrap();
        assert_ne!(shared_a_v2, shared_a);
        assert_ne!(shared_a_v2, root_realm);

        // Remove `isolate` from `shared-a` -> returns to root realm.
        let yaml_v3 = r#"- id: shared-a
  name: realm-probe
"#;
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v3, WriteOptions::default())
            .await
            .unwrap();
        include.refresh().await.unwrap();
        include.settle().await.unwrap();

        let shared_a_v3 = lock(&observed)["shared-a"][2].unwrap();
        assert_eq!(shared_a_v3, root_realm);

        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn per_spec_intercept_attaches_typed_fs_intercept_and_generic_metadata_with_live_updates()
    {
        #[derive(Clone)]
        struct CustomSvc;
        impl cordis_core::Service for CustomSvc {
            const NAME: &'static str = "custom:svc";
            type Metadata = Option<ConfigValue>;
        }

        let yaml_v1 = r#"- id: fs-sandboxed
  name: fs-probe
  intercept:
    std:fs:
      root: memory:///sandbox-a
      readonly: true
    custom:svc:
      prefix: /v1
- id: fs-sibling
  name: fs-probe
"#;
        let (fs, _mem) = setup_memory_fs(vec![
            ("cordis.yml", yaml_v1),
            ("sandbox-a/hello.txt", "from-a"),
            ("sandbox-b/hello.txt", "from-b"),
            ("secret.txt", "top-secret"),
        ]);

        let ctx = Context::new();
        ctx.provide(Arc::new(fs.clone())).unwrap();
        ctx.provide(Arc::new(CustomSvc)).unwrap();

        struct ProbeResult {
            id: String,
            read_a: String,
            secret_allowed: bool,
            write_allowed: bool,
            custom_prefix: Option<String>,
        }
        let results: Arc<Mutex<Vec<ProbeResult>>> = Arc::new(Mutex::new(Vec::new()));
        let results_ref = Arc::clone(&results);

        let components = ComponentMap::new();
        components.register(
            "fs-probe",
            Component::with_config_async::<ConfigValue, _>(move |child_ctx, cfg| {
                let results_ref = Arc::clone(&results_ref);
                Box::pin(async move {
                    let id = cfg
                        .get("id")
                        .and_then(ConfigValue::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let scoped_fs = child_ctx.get_service::<Fs>().expect("std:fs provided");
                    let derived_fs = Fs::from_scoped(&scoped_fs).unwrap();

                    let read_a = derived_fs
                        .file(PathInput::from("memory:///sandbox-a/hello.txt"))
                        .unwrap()
                        .text(None)
                        .await
                        .ok()
                        .unwrap_or_default();
                    let secret_allowed = derived_fs
                        .file(PathInput::from("memory:///secret.txt"))
                        .unwrap()
                        .text(None)
                        .await
                        .is_ok();
                    let write_allowed = derived_fs
                        .file(PathInput::from("memory:///sandbox-a/out.txt"))
                        .unwrap()
                        .write("nope", WriteOptions::default())
                        .await
                        .is_ok();

                    let scoped_custom = child_ctx
                        .get_service::<CustomSvc>()
                        .expect("custom:svc provided");
                    let custom_meta = scoped_custom.resolve_intercept();
                    let custom_prefix = custom_meta
                        .as_ref()
                        .and_then(|v| v.get("prefix"))
                        .and_then(ConfigValue::as_str)
                        .map(str::to_owned);

                    lock(&results_ref).push(ProbeResult {
                        id,
                        read_a,
                        secret_allowed,
                        write_allowed,
                        custom_prefix,
                    });
                    Ok(EffectOutput::None)
                })
            })
            .with_name("fs-probe"),
        );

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

        {
            let res = lock(&results);
            let sandboxed = res.iter().find(|r| r.id == "fs-sandboxed").unwrap();
            assert_eq!(sandboxed.read_a, "from-a");
            assert!(
                !sandboxed.secret_allowed,
                "sandboxed spec must not read outside root"
            );
            assert!(
                !sandboxed.write_allowed,
                "readonly FsIntercept must deny writes"
            );
            assert_eq!(sandboxed.custom_prefix.as_deref(), Some("/v1"));

            let sibling = res.iter().find(|r| r.id == "fs-sibling").unwrap();
            assert_eq!(sibling.read_a, "from-a");
            assert!(
                sibling.secret_allowed,
                "unintercepted sibling must remain unaffected"
            );
            assert!(sibling.custom_prefix.is_none());
        }

        // Live update: change intercept root to sandbox-b and custom prefix to /v2.
        lock(&results).clear();
        let yaml_v2 = r#"- id: fs-sandboxed
  name: fs-probe
  intercept:
    std:fs:
      root: memory:///sandbox-b
    custom:svc:
      prefix: /v2
"#;
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_v2, WriteOptions::default())
            .await
            .unwrap();
        include.refresh().await.unwrap();
        include.settle().await.unwrap();

        {
            let res = lock(&results);
            assert_eq!(res.len(), 1);
            assert_eq!(res[0].id, "fs-sandboxed");
            assert!(res[0].read_a.is_empty(), "sandbox-a must now be denied");
            assert!(!res[0].secret_allowed, "secret.txt must still be denied");
            assert_eq!(res[0].custom_prefix.as_deref(), Some("/v2"));
        }

        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn universal_inject_gates_native_and_nested_group_and_reloads_on_dependency_loss() {
        let yaml = r#"- id: native-gated
  name: plain-comp
  inject:
    - gate-svc
- id: group-gated
  name: "@cordisjs/group"
  inject:
    - gate-svc
  config:
    - id: child-in-group
      name: plain-comp
"#;
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

        let ctx = Context::new();
        let starts = Arc::new(AtomicUsize::new(0));
        let disposals = Arc::new(AtomicUsize::new(0));
        let s = Arc::clone(&starts);
        let d = Arc::clone(&disposals);

        let components = ComponentMap::new();
        components.register(
            "plain-comp",
            Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
                s.fetch_add(1, Ordering::SeqCst);
                let d = Arc::clone(&d);
                Ok(EffectOutput::sync(move || {
                    d.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            })
            .with_name("plain-comp"),
        );

        let include = Include::start(
            ctx.clone(),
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

        assert_eq!(starts.load(Ordering::SeqCst), 0);
        let pending = include.pending_specs();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].id, "group-gated");
        assert_eq!(pending[0].missing, vec!["gate-svc".to_owned()]);
        assert_eq!(pending[1].id, "native-gated");
        assert_eq!(pending[1].missing, vec!["gate-svc".to_owned()]);

        // Provide `gate-svc` from a removable provider fiber.
        let provider_comp = Component::new(|p_ctx| {
            let disp = p_ctx.provide_named("gate-svc", Arc::new(1u32))?;
            Ok(EffectOutput::from(disp))
        })
        .with_name("gate-provider");

        let provider_fiber = ctx.use_component(provider_comp.clone()).unwrap();
        provider_fiber.await_active().await.unwrap();
        include.settle().await.unwrap();

        assert!(include.pending_specs().is_empty());
        assert_eq!(starts.load(Ordering::SeqCst), 2);
        assert_eq!(disposals.load(Ordering::SeqCst), 0);

        // Dispose provider -> both native and nested group unload.
        provider_fiber.dispose().await.unwrap();
        include.settle().await.unwrap();
        assert_eq!(disposals.load(Ordering::SeqCst), 2);
        assert_eq!(include.pending_specs().len(), 2);

        // Re-provide -> both reload.
        let provider_fiber_2 = ctx.use_component(provider_comp).unwrap();
        provider_fiber_2.await_active().await.unwrap();
        include.settle().await.unwrap();
        assert!(include.pending_specs().is_empty());
        assert_eq!(starts.load(Ordering::SeqCst), 4);

        include.dispose().await.unwrap();
        provider_fiber_2.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn live_disabled_toggles_spawn_and_dispose_native_and_group_without_writeback() {
        let yaml_disabled = r#"- id: a
  name: toggleable
  disabled: true
- id: grp
  name: "@cordisjs/group"
  disabled: true
  config:
    - id: child
      name: toggleable
"#;
        let yaml_enabled = r#"- id: a
  name: toggleable
  disabled: false
- id: grp
  name: "@cordisjs/group"
  disabled: false
  config:
    - id: child
      name: toggleable
"#;
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_disabled)]);

        let starts = Arc::new(AtomicUsize::new(0));
        let disposals = Arc::new(AtomicUsize::new(0));
        let s = Arc::clone(&starts);
        let d = Arc::clone(&disposals);

        let components = ComponentMap::new();
        components.register(
            "toggleable",
            Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
                s.fetch_add(1, Ordering::SeqCst);
                let d = Arc::clone(&d);
                Ok(EffectOutput::sync(move || {
                    d.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            })
            .with_name("toggleable"),
        );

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
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert!(!include.has_pending_write());

        // Toggle disabled: true -> false
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_enabled, WriteOptions::default())
            .await
            .unwrap();
        include.refresh().await.unwrap();
        include.settle().await.unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 2);
        assert_eq!(disposals.load(Ordering::SeqCst), 0);
        assert!(!include.has_pending_write());

        // Toggle disabled: false -> true (must dispose both without triggering self-disposal write-back!)
        fs.file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .write(yaml_disabled, WriteOptions::default())
            .await
            .unwrap();
        include.refresh().await.unwrap();
        include.settle().await.unwrap();
        assert_eq!(disposals.load(Ordering::SeqCst), 2);
        assert!(
            !include.has_pending_write(),
            "declarative disabled teardown must not trigger CommitHook write-back"
        );

        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn commit_hook_persists_self_update_and_self_disposal_without_duplicate_reloads() {
        let yaml = r#"- id: self-updater
  name: mutator
  config:
    value: 1
- id: grp
  name: "@cordisjs/group"
  config: !!raw
    - id: nested-self-updater
      name: mutator
      config:
        value: 10
"#;
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

        let fibers: Arc<Mutex<HashMap<String, cordis_core::Fiber>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let update_counts: Arc<Mutex<HashMap<String, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let fibers_ref = Arc::clone(&fibers);
        let counts_ref = Arc::clone(&update_counts);

        let components = ComponentMap::new();
        components.register(
            "mutator",
            Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
                let id = cfg
                    .get("id")
                    .and_then(ConfigValue::as_str)
                    .unwrap_or_default()
                    .to_owned();
                lock(&fibers_ref).insert(id.clone(), ctx.fiber().clone());
                let counts_update = Arc::clone(&counts_ref);
                ctx.fiber().on_update(move |_next, _restart| {
                    *lock(&counts_update).entry(id.clone()).or_insert(0) += 1;
                    Box::pin(async { Ok(()) })
                })?;
                Ok(EffectOutput::None)
            })
            .with_name("mutator"),
        );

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
        assert!(!include.has_pending_write());

        // 1. Top-level inner fiber self-updates its config -> CommitHook marks Include dirty.
        let top_fiber = lock(&fibers)["self-updater"].clone();
        let next_top_cfg = ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(42))]);
        top_fiber.update(Arc::new(next_top_cfg)).await.unwrap();
        assert!(
            include.has_pending_write(),
            "self-update must mark Include dirty for journal write-back"
        );
        assert_eq!(lock(&update_counts).get("self-updater").copied(), Some(1));

        // 2. Nested group child self-updates its config.
        let nested_fiber = lock(&fibers)["nested-self-updater"].clone();
        let next_nested_cfg = ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(99))]);
        nested_fiber
            .update(Arc::new(next_nested_cfg))
            .await
            .unwrap();
        assert_eq!(
            lock(&update_counts).get("nested-self-updater").copied(),
            Some(1)
        );

        // Flushing writes both self-updates to disk WITHOUT triggering duplicate reloads.
        include.settle().await.unwrap();
        assert!(!include.has_pending_write());
        assert_eq!(
            lock(&update_counts).get("self-updater").copied(),
            Some(1),
            "journal write-back must not trigger duplicate reload on top-level fiber"
        );
        assert_eq!(
            lock(&update_counts).get("nested-self-updater").copied(),
            Some(1),
            "journal write-back must not trigger duplicate reload on nested fiber"
        );

        let persisted = fs
            .file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        assert!(persisted.contains("value: 42"), "persisted:\n{persisted}");
        assert!(persisted.contains("value: 99"), "persisted:\n{persisted}");

        // 3. Inner fiber self-disposes -> CommitHook persists `disabled: true`.
        top_fiber.dispose().await.unwrap();
        assert!(
            include.has_pending_write(),
            "self-disposal must mark Include dirty to persist disabled: true"
        );
        include.settle().await.unwrap();
        assert!(!include.has_pending_write());

        let persisted_after_dispose = fs
            .file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        assert!(
            persisted_after_dispose.contains("disabled: true"),
            "self-disposal must persist disabled: true:\n{persisted_after_dispose}"
        );

        include.dispose().await.unwrap();
    }

    /// Counting wrapper over [`MemoryFs`] for verifying read counts per flush,
    /// `if_match` fallback behavior, and unversioned provider fallback.
    struct CountingFs {
        inner: Arc<MemoryFs>,
        reads: AtomicUsize,
        writes: AtomicUsize,
        reject_if_match: bool,
        strip_version: bool,
    }

    impl CountingFs {
        fn new(inner: Arc<MemoryFs>, reject_if_match: bool, strip_version: bool) -> Self {
            Self {
                inner,
                reads: AtomicUsize::new(0),
                writes: AtomicUsize::new(0),
                reject_if_match,
                strip_version,
            }
        }

        fn reset_counts(&self) {
            self.reads.store(0, Ordering::SeqCst);
            self.writes.store(0, Ordering::SeqCst);
        }

        fn read_count(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }

        fn write_count(&self) -> usize {
            self.writes.load(Ordering::SeqCst)
        }
    }

    impl FsProvider for CountingFs {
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
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.read(url, options)
        }
        fn write(
            &self,
            url: Url,
            data: cordis_fs::ByteStream,
            options: cordis_fs::TransferOptions,
        ) -> BoxFuture<'_, FsResult<cordis_fs::WriteResult>> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            if self.reject_if_match && options.if_match.is_some() {
                return Box::pin(async move {
                    Err(FsError::new(
                        FsErrorCode::NotSupported,
                        Some(url),
                        "conditional write not supported",
                    ))
                });
            }
            let strip = self.strip_version;
            Box::pin(async move {
                let mut res = self.inner.write(url, data, options).await?;
                if strip {
                    res.version = None;
                }
                Ok(res)
            })
        }
        fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            self.inner.remove(url, recursive)
        }
        fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
            self.inner.rename(src, dest)
        }
        fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
            self.inner.access(url, mode)
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<cordis_fs::Stats>> {
            let strip = self.strip_version;
            Box::pin(async move {
                let mut stats = self.inner.stat(url, follow).await?;
                if strip {
                    stats.version = None;
                }
                Ok(stats)
            })
        }
    }

    #[tokio::test]
    async fn optimistic_flush_performs_zero_pre_write_reads_when_if_match_supported() {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
        let mem = Arc::new(MemoryFs::new());
        let tree: BTreeMap<String, MemoryTree> =
            [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
                .into_iter()
                .collect();
        mem.populate("memory:///", &tree).unwrap();
        let counting = Arc::new(CountingFs::new(Arc::clone(&mem), false, false));
        let fs = Fs::new();
        let _guard = fs.mount("memory:", Arc::clone(&counting) as Arc<dyn FsProvider>);
        std::mem::forget(_guard);

        let components = ComponentMap::new();
        components.register(
            "demo",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("demo"),
        );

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

        counting.reset_counts();
        include
            .update(
                "a",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(42),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
        include.flush().await.unwrap();

        assert_eq!(
            counting.read_count(),
            0,
            "optimistic conditional flush must execute zero pre-write reads"
        );
        assert_eq!(counting.write_count(), 1);
        include.verify_ledger().unwrap();
        assert_eq!(include.stale_write_retries(), 0);

        let persisted = fs
            .file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        assert!(persisted.contains("value: 42"), "persisted:\n{persisted}");
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn fallback_flush_performs_at_most_one_read_on_not_supported_and_unversioned_providers() {
        for (reject_if_match, strip_version) in [(true, false), (false, true)] {
            let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
            let mem = Arc::new(MemoryFs::new());
            let tree: BTreeMap<String, MemoryTree> =
                [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
                    .into_iter()
                    .collect();
            mem.populate("memory:///", &tree).unwrap();
            let counting = Arc::new(CountingFs::new(
                Arc::clone(&mem),
                reject_if_match,
                strip_version,
            ));
            let fs = Fs::new();
            let _guard = fs.mount("memory:", Arc::clone(&counting) as Arc<dyn FsProvider>);
            std::mem::forget(_guard);

            let components = ComponentMap::new();
            components.register(
                "demo",
                Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                    .with_name("demo"),
            );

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

            counting.reset_counts();
            include
                .update(
                    "a",
                    vec![(
                        "config".to_owned(),
                        ChangeValue::Set(ConfigValue::object(vec![(
                            "value".to_owned(),
                            ConfigValue::Int(7),
                        )])),
                    )],
                    ParentTarget::Unchanged,
                    None,
                )
                .unwrap();
            include.flush().await.unwrap();

            assert_eq!(
                counting.read_count(),
                1,
                "fallback flush (reject_if_match={reject_if_match}, strip_version={strip_version}) must execute at most one read"
            );
            include.verify_ledger().unwrap();
            include.dispose().await.unwrap();
        }
    }

    #[tokio::test]
    async fn optimistic_flush_preserves_journal_when_config_file_is_deleted() {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

        let components = ComponentMap::new();
        components.register(
            "demo",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("demo"),
        );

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
                "a",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(123),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();

        // Externally delete the config file before flushing.
        fs.remove(
            PathInput::from("memory:///cordis.yml"),
            cordis_fs::RemoveOptions::default(),
        )
        .await
        .unwrap();

        // Flush must not panic or corrupt the journal on NotFound.
        include.flush().await.unwrap();
        include.verify_ledger().unwrap();
        let exported = include.export_journal_postcard().unwrap();
        let restored = Journal::from_postcard(&exported).unwrap();
        assert!(
            restored.get("a").is_some(),
            "pending journal entry must remain intact after NotFound flush"
        );

        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn optimistic_flush_recovers_from_external_edit_via_version_mismatch() {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
        let yaml_external = "- id: a\n  name: demo\n  config:\n    value: 500\n- id: b\n  name: demo\n  config:\n    value: 2\n";
        let mem = Arc::new(MemoryFs::new());
        let tree: BTreeMap<String, MemoryTree> =
            [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
                .into_iter()
                .collect();
        mem.populate("memory:///", &tree).unwrap();
        let counting = Arc::new(CountingFs::new(Arc::clone(&mem), false, false));
        let fs = Fs::new();
        let _guard = fs.mount("memory:", Arc::clone(&counting) as Arc<dyn FsProvider>);
        std::mem::forget(_guard);

        let components = ComponentMap::new();
        components.register(
            "demo",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("demo"),
        );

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

        // External edit directly on backing MemoryFs bumps file version without notifying Include.
        mem.write(
            Url::parse("memory:///cordis.yml").unwrap(),
            cordis_fs::bytes_stream(yaml_external.as_bytes().to_vec()),
            cordis_fs::TransferOptions::default(),
        )
        .await
        .unwrap();

        counting.reset_counts();
        include
            .update(
                "b",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(600),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();

        include.settle().await.unwrap();
        assert_eq!(include.stale_write_retries(), 1);
        // Only the reconciliation read after VersionMismatch should have occurred.
        assert_eq!(counting.read_count(), 1);

        let persisted = fs
            .file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        assert!(
            persisted.contains("value: 500"),
            "external edit preserved:\n{persisted}"
        );
        assert!(
            persisted.contains("value: 600"),
            "retried edit preserved:\n{persisted}"
        );
        include.dispose().await.unwrap();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn concurrent_mutations_during_inflight_flush_are_preserved_after_direct_commit() {
        /// Provider that pauses the first `write()` so a concurrent task can issue
        /// `Include::create`, `Include::update`, and `Include::remove` while `write_atomic`
        /// is awaiting I/O.
        struct PausingWriteFs {
            inner: Arc<MemoryFs>,
            write_started: Arc<tokio::sync::Notify>,
            allow_write: Arc<tokio::sync::Notify>,
            paused_once: AtomicBool,
        }

        impl FsProvider for PausingWriteFs {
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
                let should_pause = !self.paused_once.swap(true, Ordering::SeqCst);
                let write_started = Arc::clone(&self.write_started);
                let allow_write = Arc::clone(&self.allow_write);
                Box::pin(async move {
                    if should_pause {
                        write_started.notify_one();
                        allow_write.notified().await;
                    }
                    self.inner.write(url, data, options).await
                })
            }
            fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
                self.inner.remove(url, recursive)
            }
            fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
                self.inner.rename(src, dest)
            }
            fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
                self.inner.access(url, mode)
            }
            fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<cordis_fs::Stats>> {
                self.inner.stat(url, follow)
            }
        }

        let yaml_v1 = [
            "- id: a",
            "  name: demo",
            "  config:",
            "    value: 1",
            "- id: b",
            "  name: demo",
            "  config:",
            "    value: 2",
            "- id: c",
            "  name: demo",
            "  config:",
            "    value: 3",
            "",
        ]
        .join("\n");
        let mem = Arc::new(MemoryFs::new());
        let tree: BTreeMap<String, MemoryTree> =
            [("cordis.yml".to_owned(), MemoryTree::text(&yaml_v1))]
                .into_iter()
                .collect();
        mem.populate("memory:///", &tree).unwrap();
        let write_started = Arc::new(tokio::sync::Notify::new());
        let allow_write = Arc::new(tokio::sync::Notify::new());
        let pausing = Arc::new(PausingWriteFs {
            inner: Arc::clone(&mem),
            write_started: Arc::clone(&write_started),
            allow_write: Arc::clone(&allow_write),
            paused_once: AtomicBool::new(false),
        });
        let fs = Fs::new();
        let _guard = fs.mount("memory:", pausing as Arc<dyn FsProvider>);
        std::mem::forget(_guard);

        let components = ComponentMap::new();
        components.register(
            "demo",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("demo"),
        );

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

        // Trigger an initial mutation that will pause mid-write.
        include
            .update(
                "a",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(10),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();

        let include_for_flush = include.clone();
        let flush_task = tokio::spawn(async move { include_for_flush.flush().await });

        // Wait until `write_atomic` is awaiting I/O.
        write_started.notified().await;

        // Issue concurrent create, update, and remove while the flush write is in-flight.
        include
            .create(
                "d",
                vec![
                    (
                        "name".to_owned(),
                        ChangeValue::Set(ConfigValue::String("demo".to_owned())),
                    ),
                    (
                        "config".to_owned(),
                        ChangeValue::Set(ConfigValue::object(vec![(
                            "value".to_owned(),
                            ConfigValue::Int(40),
                        )])),
                    ),
                ],
                ParentTarget::Root,
                None,
            )
            .unwrap();
        include
            .update(
                "b",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(20),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
        include.remove("c").unwrap();

        // Resume the in-flight write and wait for flush to converge.
        allow_write.notify_one();
        flush_task.await.unwrap().unwrap();
        include.settle().await.unwrap();

        let tree = include.effective_tree();
        let ids: Vec<&str> = tree
            .iter()
            .filter_map(|e| e.get("id").and_then(ConfigValue::as_str))
            .collect();
        assert_eq!(ids, vec!["a", "b", "d"]);

        let persisted = fs
            .file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        assert!(persisted.contains("value: 10"), "persisted:\n{persisted}");
        assert!(persisted.contains("value: 20"), "persisted:\n{persisted}");
        assert!(persisted.contains("value: 40"), "persisted:\n{persisted}");
        assert!(
            !persisted.contains("id: c"),
            "removed entry must stay removed:\n{persisted}"
        );
        include.verify_ledger().unwrap();
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn locate_expr_returns_accurate_location_after_direct_commit_flush() {
        let yaml_v1 = [
            "- id: a",
            "  name: demo",
            "  config:",
            "    value: 1",
            "- id: b",
            "  name: demo",
            "  config:",
            "    expr: !!js \"1 + 2\"",
            "",
        ]
        .join("\n");
        let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", &yaml_v1)]);

        let components = ComponentMap::new();
        components.register(
            "demo",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("demo"),
        );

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

        // Mutate entry `a` and flush to trigger direct in-memory commit (clearing AST caches).
        include
            .update(
                "a",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![
                        ("value".to_owned(), ConfigValue::Int(2)),
                        ("extra".to_owned(), ConfigValue::Int(3)),
                    ])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
        include.flush().await.unwrap();

        // Verify locate_expr lazily parses the newly committed YAML and returns an accurate location.
        let path = vec![
            cordis_config_core::PathSegment::Index(1),
            cordis_config_core::PathSegment::Key("config".into()),
            cordis_config_core::PathSegment::Key("expr".into()),
        ];
        let loc = {
            let inner = lock(&include.state.inner);
            inner.engine.locate_expr(&path, "1 + 2", 0)
        };
        let loc = loc.expect("locate_expr must lazily parse after direct commit");
        assert_eq!(loc.filename, "memory:///cordis.yml");
        assert!(loc.line >= 8, "expected updated line number, got {loc:?}");

        // Compare against a freshly parsed reference engine on the exact persisted YAML.
        let persisted = fs
            .file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        let mut reference_engine = ConfigEngine::new("memory:///cordis.yml");
        struct NoopHost;
        impl cordis_config_core::SpecHostBoundary for NoopHost {
            fn evaluate_expr(
                &mut self,
                _expr: &str,
                _path: &[cordis_config_core::PathSegment],
                _location: Option<&cordis_config_core::SourceLocation>,
            ) -> Result<ConfigValue, HostError> {
                Ok(ConfigValue::Null)
            }
            fn import_module(
                &mut self,
                specifier: &str,
                _base_url: Option<&str>,
            ) -> Result<cordis_config_core::ModuleHandle, HostError> {
                Ok(cordis_config_core::ModuleHandle {
                    id: specifier.to_owned(),
                    resolved_specifier: specifier.to_owned(),
                })
            }
            fn apply_group_actions(
                &mut self,
                _actions: &[cordis_config_core::GroupAction],
            ) -> Result<(), HostError> {
                Ok(())
            }
            fn apply_isolate_plan(
                &mut self,
                _plan: &cordis_config_core::IsolatePlan,
            ) -> Result<(), HostError> {
                Ok(())
            }
            fn report_warning(&mut self, _warning: &DiagnosticWarning) {}
        }
        reference_engine
            .load_and_reconcile(&persisted, &mut NoopHost)
            .unwrap();
        let expected_loc = reference_engine.locate_expr(&path, "1 + 2", 0).unwrap();
        assert_eq!(loc, expected_loc);

        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn mode_overlays_merge_in_vite_order_and_programmatic_patches_apply_last() {
        let base_yaml = "- id: app\n  name: demo\n  config:\n    value: 1\n    base_only: true\n";
        let local_yaml = "- id: app\n  config:\n    value: 2\n    from_local: true\n";
        let staging_yaml = "- id: app\n  config:\n    value: 3\n    from_staging: true\n- id: extra\n  name: demo\n  config:\n    value: 30\n";
        let staging_local_yaml = "- id: app\n  config:\n    value: 4\n    from_staging_local: true\n- id: extra\n  config:\n    value: 40\n";

        let (fs, _mem) = setup_memory_fs(vec![
            ("cordis.yml", base_yaml),
            ("cordis.local.yml", local_yaml),
            ("cordis.staging.yml", staging_yaml),
            ("cordis.staging.local.yml", staging_local_yaml),
        ]);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let components = ComponentMap::new();
        components.register("demo", recorder_component("demo", Arc::clone(&seen)));

        // Programmatic patch overrides `extra` AFTER all 3 file overlays.
        let prog_patch = PatchOptions {
            id: Some("extra".to_owned()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".to_owned(),
                ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(99))]),
            )],
        };

        let include = Include::start(
            Context::new(),
            fs,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                mode: Some("staging".to_owned()),
                patches: vec![prog_patch],
                watch: false,
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();

        let tree = include.effective_tree();
        assert_eq!(tree.len(), 2);
        let app_cfg = tree[0].get("config").unwrap();
        assert_eq!(app_cfg.get("value"), Some(&ConfigValue::Int(4)));
        assert_eq!(app_cfg.get("base_only"), Some(&ConfigValue::Bool(true)));
        assert_eq!(app_cfg.get("from_local"), Some(&ConfigValue::Bool(true)));
        assert_eq!(app_cfg.get("from_staging"), Some(&ConfigValue::Bool(true)));
        assert_eq!(
            app_cfg.get("from_staging_local"),
            Some(&ConfigValue::Bool(true))
        );

        let extra_cfg = tree[1].get("config").unwrap();
        assert_eq!(extra_cfg.get("value"), Some(&ConfigValue::Int(99)));
        assert_eq!(*lock(&seen), vec![4, 99]);

        include.verify_ledger().unwrap();
        include.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn mode_overlays_skip_missing_files_and_reject_invalid_modes() {
        let base_yaml = "- id: app\n  name: demo\n  config:\n    value: 1\n";
        let staging_yaml = "- id: app\n  config:\n    value: 7\n";
        // Only base and .staging exist; .local and .staging.local are missing.
        let (fs, _mem) = setup_memory_fs(vec![
            ("cordis.yml", base_yaml),
            ("cordis.staging.yml", staging_yaml),
        ]);

        let components = ComponentMap::new();
        components.register(
            "demo",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("demo"),
        );

        let include = Include::start(
            Context::new(),
            fs.clone(),
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                mode: Some("staging".to_owned()),
                ..IncludeConfig::default()
            },
            components.clone(),
        )
        .await
        .unwrap();
        include.settle().await.unwrap();
        assert_eq!(
            include.effective_tree()[0]
                .get("config")
                .and_then(|c| c.get("value")),
            Some(&ConfigValue::Int(7))
        );
        include.dispose().await.unwrap();

        // Invalid mode names must be rejected before resolving paths.
        for bad_mode in ["../prod", "a/b", "a\\b", "..", "prod\0x"] {
            let err = Include::start(
                Context::new(),
                fs.clone(),
                IncludeConfig {
                    path: "memory:///cordis.yml".to_owned(),
                    mode: Some(bad_mode.to_owned()),
                    ..IncludeConfig::default()
                },
                components.clone(),
            )
            .await
            .err()
            .expect("invalid mode must be rejected");
            assert!(
                matches!(err, IncludeError::InvalidConfig(_)),
                "expected InvalidConfig for {bad_mode:?}, got {err:?}"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn mode_overlays_watch_triggers_reconciliation_on_create_edit_and_delete() {
        let dir = std::env::temp_dir().join(format!(
            "cordis-include-overlay-watch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("cordis.yml");
        let overlay_path = dir.join("cordis.staging.yml");
        std::fs::write(
            &base_path,
            "- id: app\n  name: demo\n  config:\n    value: 1\n",
        )
        .unwrap();

        let fs = Fs::new();
        let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new()));
        let base_url = Url::from_file_path(&base_path).unwrap();

        let seen = Arc::new(Mutex::new(Vec::new()));
        let components = ComponentMap::new();
        components.register("demo", recorder_component("demo", Arc::clone(&seen)));

        let include = Include::start(
            Context::new(),
            fs.clone(),
            IncludeConfig {
                path: base_url.as_str().to_owned(),
                mode: Some("staging".to_owned()),
                watch: true,
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();
        assert_eq!(*lock(&seen), vec![1]);

        let digest_base_only = include.cached_digest().unwrap();

        // 1. Create overlay file -> watcher triggers reconciliation.
        std::fs::write(&overlay_path, "- id: app\n  config:\n    value: 10\n").unwrap();
        for _ in 0..100 {
            if lock(&seen).last() == Some(&10) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(lock(&seen).last(), Some(&10));
        let digest_with_overlay = include.cached_digest().unwrap();
        assert_ne!(digest_with_overlay, digest_base_only);

        // 2. Edit overlay file -> watcher triggers reconciliation.
        std::fs::write(&overlay_path, "- id: app\n  config:\n    value: 20\n").unwrap();
        for _ in 0..100 {
            if lock(&seen).last() == Some(&20) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(lock(&seen).last(), Some(&20));

        // 3. Delete overlay file -> watcher triggers reconciliation back to base value.
        std::fs::remove_file(&overlay_path).unwrap();
        for _ in 0..100 {
            if lock(&seen).last() == Some(&1) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(lock(&seen).last(), Some(&1));
        assert_eq!(include.cached_digest(), Some(digest_base_only));

        include.verify_ledger().unwrap();
        include.dispose().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mode_overlays_ledger_verifies_and_journal_writes_only_modify_base_file() {
        let base_yaml = "- id: base_svc\n  name: demo\n  config:\n    value: 1\n- id: overlaid_svc\n  name: demo\n  config:\n    value: 10\n";
        let overlay_yaml = "- id: overlaid_svc\n  config:\n    value: 50\n";
        let (fs, _mem) = setup_memory_fs(vec![
            ("cordis.yml", base_yaml),
            ("cordis.production.yml", overlay_yaml),
        ]);

        let components = ComponentMap::new();
        components.register(
            "demo",
            Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("demo"),
        );

        let include = Include::start(
            Context::new(),
            fs.clone(),
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                mode: Some("production".to_owned()),
                watch: false,
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();

        // Ledger verifies before journal flush and composite digest differs from raw base hash.
        include.verify_ledger().unwrap();
        assert_ne!(
            include.cached_digest(),
            Some(blake3_hash(base_yaml.as_bytes()))
        );

        // Mutate the file-owned base_svc via runtime journal and flush.
        include
            .update(
                "base_svc",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(42),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
        include.settle().await.unwrap();

        // Ledger still verifies cleanly after journal flush.
        include.verify_ledger().unwrap();
        assert!(
            include
                .ledger_snapshot()
                .entries()
                .iter()
                .any(|e| e.kind == "include.write")
        );

        // Base file received the runtime write; overlay file stayed completely untouched on disk.
        let base_after = fs
            .file(PathInput::from("memory:///cordis.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        let overlay_after = fs
            .file(PathInput::from("memory:///cordis.production.yml"))
            .unwrap()
            .text(None)
            .await
            .unwrap();
        assert!(base_after.contains("value: 42"), "base:\n{base_after}");
        assert_eq!(overlay_after, overlay_yaml);
        assert_eq!(
            include.effective_tree()[1]
                .get("config")
                .and_then(|c| c.get("value")),
            Some(&ConfigValue::Int(50))
        );

        include.dispose().await.unwrap();
    }
}

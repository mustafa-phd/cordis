use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_core::{Component, Context, Fiber, FiberSnapshot, Inject};
use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_wasm_host::{
    CompiledWasmPlugin, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
    WasmSignatureEnvelope,
};
use futures_util::future::join_all;
use futures_util::stream::{self, StreamExt};
use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};
use tokio::task::JoinHandle;

use crate::protocol::{
    HmrConfig, HmrError, HmrEventEnvelope, HmrStatusResponse, ReloadError, ReloadErrorPhase,
    ReloadEvent, is_forbidden_native_extension, is_wasm_path, validate_wasm_path,
};

/// A registered `.wasm` plugin entry managed by [`WasmHmr`].
#[derive(Clone)]
pub struct WatchedPlugin {
    /// Canonical filesystem path of the `.wasm` artifact.
    pub path: PathBuf,
    /// Currently active `cordis-core` [`Component`] for this plugin.
    pub component: Component,
    /// Capability injection set derived from [`WatchedPlugin::manifest`] and preserved across hot reloads.
    pub inject: Inject,
    /// Mandatory per-plugin [`WasmPluginManifest`] enforced on every reload.
    pub manifest: Arc<WasmPluginManifest>,
    /// Optional observer tracking live handles and `wasmtime::Store` drops.
    pub observer: Option<WasmPluginObserver>,
    /// BLAKE3 digest of the currently active `.wasm` artifact.
    pub digest: Blake3Hash,
}

struct WatchBinding {
    watcher: Arc<Watcher>,
    unsub: Option<Box<dyn FnOnce() + Send>>,
    task: JoinHandle<()>,
}

impl WatchBinding {
    fn dispose(&mut self) {
        if let Some(unsub) = self.unsub.take() {
            unsub();
        }
        self.watcher.dispose();
        self.task.abort();
    }
}

struct EventReplayState {
    next_seq: u64,
    replay_capacity: usize,
    replay_buffer: VecDeque<HmrEventEnvelope>,
    last_error: Option<ReloadError>,
}

impl EventReplayState {
    fn new(replay_capacity: usize) -> Self {
        Self {
            next_seq: 0,
            replay_capacity,
            replay_buffer: VecDeque::with_capacity(replay_capacity.min(1024)),
            last_error: None,
        }
    }

    fn record(&mut self, event: ReloadEvent) -> HmrEventEnvelope {
        self.next_seq = self.next_seq.saturating_add(1);
        if let ReloadEvent::Failed { ref error, .. } = event {
            self.last_error = Some(error.clone());
        }
        let envelope = HmrEventEnvelope {
            seq: self.next_seq,
            timestamp_ms: now_epoch_ms(),
            event,
        };
        if self.replay_capacity > 0 {
            if self.replay_buffer.len() >= self.replay_capacity {
                self.replay_buffer.pop_front();
            }
            self.replay_buffer.push_back(envelope.clone());
        }
        envelope
    }

    fn replay_since(&self, last_event_id: Option<u64>) -> (Vec<HmrEventEnvelope>, bool, u64) {
        let latest_seq = self.next_seq;
        let Some(cursor) = last_event_id else {
            return (Vec::new(), false, latest_seq);
        };
        if cursor >= latest_seq {
            return (Vec::new(), false, latest_seq);
        }
        let Some(oldest) = self.replay_buffer.front() else {
            return (Vec::new(), true, latest_seq);
        };
        if cursor.saturating_add(1) < oldest.seq {
            return (Vec::new(), true, latest_seq);
        }
        let start_idx = cursor.saturating_add(1).saturating_sub(oldest.seq) as usize;
        let missed = self.replay_buffer.iter().skip(start_idx).cloned().collect();
        (missed, false, latest_seq)
    }
}

struct WasmHmrInner {
    ctx: Context,
    loader: WasmPluginLoader,
    config: HmrConfig,
    plugins: Mutex<HashMap<PathBuf, WatchedPlugin>>,
    reload_lock: AsyncMutex<()>,
    events_tx: broadcast::Sender<HmrEventEnvelope>,
    event_state: Mutex<EventReplayState>,
    reloaded_count: AtomicU64,
    failed_count: AtomicU64,
    skipped_count: AtomicU64,
    dir_watches: Mutex<Vec<WatchBinding>>,
    file_watches: Mutex<HashMap<PathBuf, WatchBinding>>,
    ledger: Mutex<IntegrityLedger>,
}

impl Drop for WasmHmrInner {
    fn drop(&mut self) {
        let mut dir_watches = self.dir_watches.lock().unwrap_or_else(|e| e.into_inner());
        for binding in dir_watches.iter_mut() {
            binding.dispose();
        }
        dir_watches.clear();

        let mut file_watches = self.file_watches.lock().unwrap_or_else(|e| e.into_inner());
        for (_, mut binding) in file_watches.drain() {
            binding.dispose();
        }
    }
}

/// Native Rust hot-module-replacement manager for sandboxed `.wasm` plugins.
///
/// Watches `.wasm` artifacts via [`cordis_fs::Fs::watch`], debounces rapid writes,
/// serializes reload transactions, compiles candidates with
/// [`WasmPluginLoader::compile_file_with_manifest_async`], validates dependency graphs
/// atomically via `ComponentRegistry::try_replace_batch`, and swaps live fibers in place
/// with full per-plugin manifest enforcement and rollback safety.
#[derive(Clone)]
pub struct WasmHmr {
    inner: Arc<WasmHmrInner>,
}

impl WasmHmr {
    /// Creates a new [`WasmHmr`] instance with explicit [`HmrConfig`].
    pub fn new(ctx: Context, loader: WasmPluginLoader, config: HmrConfig) -> Self {
        let cap = config.event_channel_capacity.max(1);
        let replay_cap = config.replay_buffer_capacity;
        let (events_tx, _) = broadcast::channel(cap);
        Self {
            inner: Arc::new(WasmHmrInner {
                ctx,
                loader,
                config,
                plugins: Mutex::new(HashMap::new()),
                reload_lock: AsyncMutex::new(()),
                events_tx,
                event_state: Mutex::new(EventReplayState::new(replay_cap)),
                reloaded_count: AtomicU64::new(0),
                failed_count: AtomicU64::new(0),
                skipped_count: AtomicU64::new(0),
                dir_watches: Mutex::new(Vec::new()),
                file_watches: Mutex::new(HashMap::new()),
                ledger: Mutex::new(IntegrityLedger::new()),
            }),
        }
    }

    /// Creates a new [`WasmHmr`] instance with default [`HmrConfig`].
    pub fn with_defaults(ctx: Context, loader: WasmPluginLoader) -> Self {
        Self::new(ctx, loader, HmrConfig::default())
    }

    /// Subscribes to sequenced [`HmrEventEnvelope`] notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<HmrEventEnvelope> {
        self.inner.events_tx.subscribe()
    }

    /// Atomically snapshots missed events since `last_event_id` from the bounded replay ring
    /// buffer and subscribes to live [`HmrEventEnvelope`] broadcasts without gaps.
    ///
    /// Returns `(missed_envelopes, needs_full_reload, latest_seq, live_rx)`.
    pub fn subscribe_with_replay(
        &self,
        last_event_id: Option<u64>,
    ) -> (
        Vec<HmrEventEnvelope>,
        bool,
        u64,
        broadcast::Receiver<HmrEventEnvelope>,
    ) {
        let state = self
            .inner
            .event_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rx = self.inner.events_tx.subscribe();
        let (missed, needs_full_reload, latest_seq) = state.replay_since(last_event_id);
        (missed, needs_full_reload, latest_seq, rx)
    }

    /// Registers a live `.wasm` plugin path, its active [`Component`], and its mandatory
    /// [`WasmPluginManifest`] for automatic hot reload.
    ///
    /// Validates the path (rejecting forbidden native addon extensions and non-`.wasm` paths)
    /// and validates the manifest via `manifest.validate()`, `loader.resolve_manifest_limits`,
    /// and `loader.resolve_manifest_fs_scope`.
    pub fn register(
        &self,
        path: impl AsRef<Path>,
        component: Component,
        manifest: WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
    ) -> Result<PathBuf, HmrError> {
        self.register_with_digest(path, component, manifest, observer, Blake3Hash::ZERO)
    }

    /// Registers a live `.wasm` plugin path with its mandatory [`WasmPluginManifest`] and
    /// initial BLAKE3 digest for automatic hot reload.
    pub fn register_with_digest(
        &self,
        path: impl AsRef<Path>,
        component: Component,
        manifest: WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
        digest: Blake3Hash,
    ) -> Result<PathBuf, HmrError> {
        let path = path.as_ref();
        validate_wasm_path(path)?;
        self.validate_manifest(&manifest)?;
        let inject = manifest.to_inject();
        let canonical = canonicalize_best_effort(path);
        let entry = WatchedPlugin {
            path: canonical.clone(),
            component,
            inject,
            manifest: Arc::new(manifest),
            observer,
            digest,
        };
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(canonical.clone(), entry);
        Ok(canonical)
    }

    fn validate_manifest(&self, manifest: &WasmPluginManifest) -> Result<(), HmrError> {
        manifest.validate()?;
        self.inner.loader.resolve_manifest_limits(manifest)?;
        self.inner.loader.resolve_manifest_fs_scope(manifest)?;
        Ok(())
    }

    /// Returns the stored [`WasmPluginManifest`] for `path` in O(1) time, if registered.
    pub fn get_manifest(&self, path: impl AsRef<Path>) -> Option<Arc<WasmPluginManifest>> {
        let path = path.as_ref();
        {
            let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = plugins.get(path) {
                return Some(Arc::clone(&entry.manifest));
            }
        }
        let canonical = canonicalize_best_effort(path);
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&canonical)
            .map(|entry| Arc::clone(&entry.manifest))
    }

    /// Validates and atomically replaces the [`WasmPluginManifest`] for a registered plugin path
    /// in O(1) time.
    pub fn update_manifest(
        &self,
        path: impl AsRef<Path>,
        manifest: WasmPluginManifest,
    ) -> Result<Arc<WasmPluginManifest>, HmrError> {
        self.validate_manifest(&manifest)?;
        let inject = manifest.to_inject();
        let manifest_arc = Arc::new(manifest);
        let path = path.as_ref();
        {
            let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = plugins.get_mut(path) {
                slot.manifest = Arc::clone(&manifest_arc);
                slot.inject = inject;
                return Ok(manifest_arc);
            }
        }
        let canonical = canonicalize_best_effort(path);
        let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = plugins.get_mut(&canonical) {
            slot.manifest = Arc::clone(&manifest_arc);
            slot.inject = inject;
            Ok(manifest_arc)
        } else {
            Err(HmrError::NotRegistered(path.to_path_buf()))
        }
    }

    /// Unregisters a previously watched `.wasm` plugin path and disposes any matching
    /// single-file watcher and debounce task in O(1) time.
    pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
        let path = path.as_ref();
        let (removed_plugin, canonical_key) = {
            let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if plugins.remove(path).is_some() {
                (true, Some(path.to_path_buf()))
            } else {
                drop(plugins);
                let canonical = canonicalize_best_effort(path);
                let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
                let removed = plugins.remove(&canonical).is_some();
                (removed, Some(canonical))
            }
        };

        let mut binding = {
            let mut file_watches = self
                .inner
                .file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            file_watches.remove(path).or_else(|| {
                canonical_key
                    .as_ref()
                    .and_then(|canon| file_watches.remove(canon))
            })
        };
        if let Some(ref mut b) = binding {
            b.dispose();
        }

        removed_plugin || binding.is_some()
    }

    /// Returns the sorted canonical paths of all currently registered `.wasm` plugins.
    pub fn watched_paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self
            .inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        paths.sort();
        paths
    }

    /// Returns the number of currently registered `.wasm` plugins in O(1) time.
    pub fn watched_plugin_count(&self) -> usize {
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Returns the total number of successful hot reloads since creation in O(1) time.
    pub fn reloaded_count(&self) -> u64 {
        self.inner.reloaded_count.load(Ordering::Relaxed)
    }

    /// Returns the number of active single-file watchers tracked by this [`WasmHmr`] instance.
    pub fn watched_file_count(&self) -> usize {
        self.inner
            .file_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Returns the currently active [`Component`] for `path`, if registered.
    pub fn get_component(&self, path: impl AsRef<Path>) -> Option<Component> {
        let path = path.as_ref();
        {
            let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = plugins.get(path) {
                return Some(entry.component.clone());
            }
        }
        let canonical = canonicalize_best_effort(path);
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&canonical)
            .map(|entry| entry.component.clone())
    }

    /// Returns the latest [`WasmPluginObserver`] for `path`, if registered with observation enabled.
    pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
        let path = path.as_ref();
        {
            let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = plugins.get(path) {
                return entry.observer.clone();
            }
        }
        let canonical = canonicalize_best_effort(path);
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&canonical)
            .and_then(|entry| entry.observer.clone())
    }

    /// Returns a cloned snapshot of the HMR transition [`IntegrityLedger`].
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        self.inner
            .ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns the current head hash of the HMR transition [`IntegrityLedger`] in O(1) time.
    pub fn ledger_head(&self) -> Blake3Hash {
        self.inner
            .ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .head()
    }

    /// Verifies the hash chain of the HMR transition [`IntegrityLedger`].
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        self.inner
            .ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verify()
    }

    /// Returns a `postcard`-serializable snapshot of HMR status and counters.
    pub fn status(&self) -> HmrStatusResponse {
        let watched_plugins = self
            .watched_paths()
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let (ledger_head, ledger_len) = {
            let ledger = self.inner.ledger.lock().unwrap_or_else(|e| e.into_inner());
            (ledger.head(), ledger.len() as u64)
        };
        let (latest_seq, last_error) = {
            let state = self
                .inner
                .event_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (state.next_seq, state.last_error.clone())
        };
        HmrStatusResponse {
            watched_plugins,
            reloaded_count: self.inner.reloaded_count.load(Ordering::Relaxed),
            failed_count: self.inner.failed_count.load(Ordering::Relaxed),
            skipped_count: self.inner.skipped_count.load(Ordering::Relaxed),
            ledger_head,
            ledger_len,
            latest_seq,
            last_error,
        }
    }

    /// Watches a directory via [`cordis_fs::Fs::watch`] using [`WatchFilter::Patterns`]
    /// and spawns a debounced reload task for changed `.wasm` files.
    pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
        // Keep `debounce_ms` as `None` (default) so `HmrConfig::debounce` in
        // `run_debounce_loop` remains the single debounce window without double-debouncing.
        let options = WatchOptions {
            filter: Some(WatchFilter::Patterns(
                self.inner.config.watch_patterns.clone(),
            )),
            ..WatchOptions::default()
        };
        let (watcher, binding) = self.build_watch_binding(fs, dir, options)?;
        self.inner
            .dir_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(binding);
        Ok(watcher)
    }

    /// Watches a single `.wasm` file via [`cordis_fs::Fs::watch`] and spawns a debounced reload task.
    ///
    /// For local `file://` targets, watches the parent directory filtered to the target file name
    /// and its `.wasm.sig` sidecar so atomic file renames trigger reloads reliably. Virtual URLs
    /// (such as `mem://`) preserve direct `Fs::watch` behavior.
    ///
    /// Tracked in an O(1) `HashMap` keyed by canonical path so [`WasmHmr::unregister`] disposes
    /// the watcher and aborts its debounce task without leaking handles.
    pub fn watch_file(
        &self,
        fs: &Fs,
        file: impl Into<PathInput>,
    ) -> Result<Arc<Watcher>, HmrError> {
        let input = file.into();
        let resolved_url = fs.resolve(input.clone()).ok();

        if let Some(ref url) = resolved_url
            && url.scheme() == "file"
            && let Ok(raw_path) = url.to_file_path()
        {
            let canonical = canonicalize_best_effort(&raw_path);
            let mut parent_url = url.clone();
            if let Ok(mut segments) = parent_url.path_segments_mut() {
                segments.pop();
            }
            let watcher = fs.watch(PathInput::from(parent_url), WatchOptions::default())?;
            let (tx, rx) = mpsc::unbounded_channel::<PathBuf>();
            let watched_path = canonical.clone();
            let watched_sig_path = WasmSignatureEnvelope::sidecar_path_for(&canonical);
            let watched_name = canonical.file_name().map(std::ffi::OsStr::to_os_string);
            let watched_sig_name = watched_sig_path
                .file_name()
                .map(std::ffi::OsStr::to_os_string);

            let unsub = watcher.on_change(move |changed_url| {
                let matches = changed_url.to_file_path().ok().is_some_and(|changed| {
                    changed == watched_path
                        || changed == watched_sig_path
                        || (watched_name.is_some()
                            && changed.file_name() == watched_name.as_deref())
                        || (watched_sig_name.is_some()
                            && changed.file_name() == watched_sig_name.as_deref())
                });
                if matches {
                    let _ = tx.send(watched_path.clone());
                }
            });

            let weak_for_loop = Arc::downgrade(&self.inner);
            let debounce = self.inner.config.debounce;
            let task = tokio::spawn(async move {
                run_debounce_loop(weak_for_loop, rx, debounce).await;
            });

            let binding = WatchBinding {
                watcher: Arc::clone(&watcher),
                unsub: Some(unsub),
                task,
            };
            let mut prev = self
                .inner
                .file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(canonical, binding);
            if let Some(ref mut old) = prev {
                old.dispose();
            }
            return Ok(watcher);
        }

        let (watcher, binding) = self.build_watch_binding(fs, input, WatchOptions::default())?;
        let key = watcher
            .url()
            .to_file_path()
            .map(|p| canonicalize_best_effort(&p))
            .unwrap_or_else(|()| PathBuf::from(watcher.url().as_str()));
        let mut prev = self
            .inner
            .file_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, binding);
        if let Some(ref mut old) = prev {
            old.dispose();
        }
        Ok(watcher)
    }

    fn build_watch_binding(
        &self,
        fs: &Fs,
        target: impl Into<PathInput>,
        options: WatchOptions,
    ) -> Result<(Arc<Watcher>, WatchBinding), HmrError> {
        let watcher = fs.watch(target, options)?;
        let (tx, rx) = mpsc::unbounded_channel::<PathBuf>();
        let weak_for_cb = Arc::downgrade(&self.inner);
        let unsub = watcher.on_change(move |url| {
            if url.scheme() == "file"
                && let Ok(path) = url.to_file_path()
            {
                let _ = tx.send(path);
                return;
            }
            if let Some(inner) = weak_for_cb.upgrade() {
                let hmr = WasmHmr { inner };
                let _ = hmr.emit_event(ReloadEvent::Skipped {
                    path: url.to_string(),
                    reason: format!("non-file:// watch URL ignored (scheme: {})", url.scheme()),
                });
            }
        });

        let weak_for_loop = Arc::downgrade(&self.inner);
        let debounce = self.inner.config.debounce;
        let task = tokio::spawn(async move {
            run_debounce_loop(weak_for_loop, rx, debounce).await;
        });

        let binding = WatchBinding {
            watcher: Arc::clone(&watcher),
            unsub: Some(unsub),
            task,
        };
        Ok((watcher, binding))
    }

    /// Reloads a single `.wasm` path inside a serialized reload transaction.
    ///
    /// - Rejects forbidden native addon extensions and non-`.wasm` paths with [`ReloadEvent::Skipped`].
    /// - Reads and compiles asynchronously via [`WasmPluginLoader::compile_file_with_manifest_async`]
    ///   before atomically validating and swapping fibers via `ComponentRegistry::try_replace_batch`.
    /// - If compilation, manifest validation, cycle detection, or fiber settlement fails, keeps
    ///   the running plugin active and emits [`ReloadEvent::Failed`] with structured [`ReloadError`].
    pub async fn reload_path(&self, path: impl AsRef<Path>) -> ReloadEvent {
        let _guard = self.inner.reload_lock.lock().await;
        let mut events = self
            .reload_batch_locked(vec![path.as_ref().to_path_buf()], false)
            .await;
        events
            .pop()
            .expect("single-path reload batch must produce one event")
    }

    /// Reloads the specified paths (or all registered plugins if `paths` is empty) using
    /// bounded parallel manifest-enforced compilation and atomic batch cycle validation
    /// inside a serialized reload transaction.
    pub async fn reload_paths(&self, paths: &[String]) -> Vec<ReloadEvent> {
        let _guard = self.inner.reload_lock.lock().await;
        let targets: Vec<PathBuf> = if paths.is_empty() {
            self.watched_paths()
        } else {
            paths.iter().map(PathBuf::from).collect()
        };
        self.reload_batch_locked(targets, false).await
    }

    /// Disposes all active filesystem watchers and aborts background debounce tasks.
    pub fn dispose(&self) {
        let mut dir_watches = self
            .inner
            .dir_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for binding in dir_watches.iter_mut() {
            binding.dispose();
        }
        dir_watches.clear();

        let mut file_watches = self
            .inner
            .file_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (_, mut binding) in file_watches.drain() {
            binding.dispose();
        }
    }

    async fn reload_batch_locked(
        &self,
        targets: Vec<PathBuf>,
        skip_unchanged: bool,
    ) -> Vec<ReloadEvent> {
        if targets.is_empty() {
            return Vec::new();
        }

        let total = targets.len();
        let concurrency = reload_concurrency();

        // Phase 1: Bounded-parallel preparation (async canonicalize, registry lookup, manifest-enforced compile).
        let mut prepared: Vec<(usize, PreparedReload)> =
            stream::iter(targets.into_iter().enumerate())
                .map(|(idx, raw_path)| async move {
                    let outcome = self.prepare_reload(raw_path).await;
                    (idx, outcome)
                })
                .buffer_unordered(concurrency)
                .collect()
                .await;

        // Phase 2: Sort by original input order, deduplicate repeated canonical paths in O(1),
        // and build manifest-bound components before atomic `try_replace_batch`.
        prepared.sort_by_key(|(idx, _)| *idx);

        let mut outcomes: Vec<Option<ReloadEvent>> = vec![None; total];
        let mut ready_by_path: HashMap<PathBuf, usize> = HashMap::new();
        let mut ready_items: Vec<(usize, String, Box<WatchedPlugin>, CompiledWasmPlugin)> =
            Vec::new();

        for (idx, item) in prepared {
            match item {
                PreparedReload::Immediate(event) => {
                    outcomes[idx] = Some(event);
                }
                PreparedReload::Ready {
                    canonical_str,
                    entry,
                    compiled,
                } => {
                    if let Some(&prev_ready_pos) = ready_by_path.get(&entry.path) {
                        let prev_idx = ready_items[prev_ready_pos].0;
                        outcomes[prev_idx] = Some(ReloadEvent::Skipped {
                            path: canonical_str.clone(),
                            reason: "duplicate path coalesced in reload batch".to_owned(),
                        });
                        ready_items[prev_ready_pos] = (idx, canonical_str, entry, compiled);
                    } else {
                        ready_by_path.insert(entry.path.clone(), ready_items.len());
                        ready_items.push((idx, canonical_str, entry, compiled));
                    }
                }
            }
        }

        struct BatchCandidate {
            idx: usize,
            canonical_str: String,
            current: WatchedPlugin,
            plugin_name: String,
            new_digest: Blake3Hash,
            next_observer: Option<WasmPluginObserver>,
            new_component: Component,
        }

        let mut candidates: Vec<BatchCandidate> = Vec::with_capacity(ready_items.len());
        for (idx, canonical_str, entry, compiled) in ready_items {
            let current = {
                let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
                plugins.get(&entry.path).cloned()
            };
            let Some(current) = current else {
                outcomes[idx] = Some(ReloadEvent::Skipped {
                    path: canonical_str,
                    reason: "plugin path is not registered".to_owned(),
                });
                continue;
            };

            let plugin_name = if current.manifest.name.trim().is_empty() {
                compiled.name().to_owned()
            } else {
                current.manifest.name.clone()
            };
            let new_digest = compiled.digest();
            if skip_unchanged && current.digest != Blake3Hash::ZERO && current.digest == new_digest
            {
                outcomes[idx] = Some(ReloadEvent::Skipped {
                    path: canonical_str,
                    reason: "artifact digest unchanged".to_owned(),
                });
                continue;
            }
            let next_observer = current.observer.as_ref().map(|_| WasmPluginObserver::new());

            match self.inner.loader.into_component_with_manifest(
                compiled,
                &current.manifest,
                next_observer.clone(),
            ) {
                Ok(new_component) => {
                    candidates.push(BatchCandidate {
                        idx,
                        canonical_str,
                        current,
                        plugin_name,
                        new_digest,
                        next_observer,
                        new_component,
                    });
                }
                Err(err) => {
                    outcomes[idx] = Some(ReloadEvent::Failed {
                        path: canonical_str.clone(),
                        error: ReloadError {
                            phase: ReloadErrorPhase::Compile,
                            plugin_name,
                            path: canonical_str,
                            message: err.to_string(),
                            fiber_ids: Vec::new(),
                        },
                    });
                }
            }
        }

        if !candidates.is_empty() {
            let pairs: Vec<(Component, Component)> = candidates
                .iter()
                .map(|c| (c.current.component.clone(), c.new_component.clone()))
                .collect();

            match self.inner.ctx.components().try_replace_batch(pairs) {
                Err(err) => {
                    // Atomic cycle rejection: no live fibers were unloaded or replaced.
                    let msg = err.to_string();
                    for cand in candidates {
                        outcomes[cand.idx] = Some(ReloadEvent::Failed {
                            path: cand.canonical_str.clone(),
                            error: ReloadError {
                                phase: ReloadErrorPhase::Compile,
                                plugin_name: cand.plugin_name,
                                path: cand.canonical_str,
                                message: msg.clone(),
                                fiber_ids: Vec::new(),
                            },
                        });
                    }
                }
                Ok(_) => {
                    // Collect each candidate's active fibers in O(1) per component and settle concurrently.
                    let candidate_fibers: Vec<Vec<Fiber>> = candidates
                        .iter()
                        .map(|cand| {
                            self.inner
                                .ctx
                                .components()
                                .get(&cand.new_component)
                                .map(|rt| rt.fibers())
                                .unwrap_or_default()
                        })
                        .collect();

                    let all_snapshots: Vec<Vec<FiberSnapshot>> = join_all(
                        candidate_fibers
                            .iter()
                            .map(|fibers| join_all(fibers.iter().map(|fiber| fiber.settle()))),
                    )
                    .await;

                    for ((cand, fibers), snapshots) in candidates
                        .into_iter()
                        .zip(candidate_fibers)
                        .zip(all_snapshots)
                    {
                        let mut settle_failures: Vec<String> = Vec::new();
                        let mut failed_fiber_ids: Vec<u64> = Vec::new();

                        for (fiber, snapshot) in fibers.iter().zip(snapshots) {
                            match snapshot {
                                FiberSnapshot::Active => {}
                                FiberSnapshot::Failed { reason } => {
                                    failed_fiber_ids.push(fiber.id());
                                    settle_failures.push(format!(
                                        "fiber #{} failed to settle after reload: {reason}",
                                        fiber.id()
                                    ));
                                }
                                FiberSnapshot::Pending { missing } => {
                                    failed_fiber_ids.push(fiber.id());
                                    settle_failures.push(format!(
                                        "fiber #{} remained pending after reload (missing: {})",
                                        fiber.id(),
                                        missing.join(", ")
                                    ));
                                }
                                FiberSnapshot::Disposed => {
                                    failed_fiber_ids.push(fiber.id());
                                    settle_failures.push(format!(
                                        "fiber #{} was disposed during reload",
                                        fiber.id()
                                    ));
                                }
                                other => {
                                    failed_fiber_ids.push(fiber.id());
                                    settle_failures.push(format!(
                                        "fiber #{} settled to unexpected state: {other:?}",
                                        fiber.id()
                                    ));
                                }
                            }
                        }

                        if !settle_failures.is_empty() {
                            // Transactional rollback for this plugin: restore previous working
                            // component and settle restored fibers without mutating slot state.
                            let restored_fibers = self
                                .inner
                                .ctx
                                .components()
                                .replace(&cand.new_component, cand.current.component.clone());
                            let _ =
                                join_all(restored_fibers.iter().map(|fiber| fiber.settle())).await;
                            outcomes[cand.idx] = Some(ReloadEvent::Failed {
                                path: cand.canonical_str.clone(),
                                error: ReloadError {
                                    phase: ReloadErrorPhase::SettleRollback,
                                    plugin_name: cand.plugin_name,
                                    path: cand.canonical_str,
                                    message: settle_failures.join("; "),
                                    fiber_ids: failed_fiber_ids,
                                },
                            });
                            continue;
                        }

                        let prev_digest = cand.current.digest;
                        {
                            let mut plugins =
                                self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(slot) = plugins.get_mut(&cand.current.path) {
                                slot.component = cand.new_component;
                                slot.observer = cand.next_observer;
                                slot.digest = cand.new_digest;
                            }
                        }
                        {
                            let mut ledger =
                                self.inner.ledger.lock().unwrap_or_else(|e| e.into_inner());
                            let _ = ledger.append_postcard(
                                "hmr.reload",
                                &(cand.canonical_str.as_str(), prev_digest, cand.new_digest),
                            );
                        }

                        outcomes[cand.idx] = Some(ReloadEvent::Reloaded {
                            path: cand.canonical_str,
                            plugin_name: cand.plugin_name,
                            replaced_fibers: fibers.len(),
                        });
                    }
                }
            }
        }

        let mut results = Vec::with_capacity(total);
        for event in outcomes.into_iter().flatten() {
            results.push(self.emit_event(event));
        }
        results
    }

    async fn prepare_reload(&self, raw_path: PathBuf) -> PreparedReload {
        let display_path = raw_path.to_string_lossy().into_owned();
        if is_forbidden_native_extension(&display_path) {
            return PreparedReload::Immediate(ReloadEvent::Skipped {
                path: display_path,
                reason: "forbidden native addon extension rejected".to_owned(),
            });
        }
        if !is_wasm_path(&display_path) {
            return PreparedReload::Immediate(ReloadEvent::Skipped {
                path: display_path,
                reason: "non-.wasm file ignored".to_owned(),
            });
        }

        let canonical = tokio::fs::canonicalize(&raw_path)
            .await
            .unwrap_or_else(|_| raw_path.clone());
        let canonical_str = canonical.to_string_lossy().into_owned();

        let existing = {
            let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            plugins
                .get(&canonical)
                .or_else(|| plugins.get(&raw_path))
                .cloned()
        };

        let Some(entry) = existing else {
            return PreparedReload::Immediate(ReloadEvent::Skipped {
                path: canonical_str,
                reason: "plugin path is not registered".to_owned(),
            });
        };

        let plugin_name = if entry.manifest.name.trim().is_empty() {
            entry
                .path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("wasm-plugin")
                .to_owned()
        } else {
            entry.manifest.name.clone()
        };

        // Compile asynchronously with mandatory manifest validation BEFORE touching live fibers.
        match self
            .inner
            .loader
            .compile_file_with_manifest_async(&entry.path, &entry.manifest)
            .await
        {
            Ok(compiled) => PreparedReload::Ready {
                canonical_str,
                entry: Box::new(entry),
                compiled,
            },
            Err(err) => PreparedReload::Immediate(ReloadEvent::Failed {
                path: canonical_str.clone(),
                error: ReloadError {
                    phase: ReloadErrorPhase::Compile,
                    plugin_name,
                    path: canonical_str,
                    message: err.to_string(),
                    fiber_ids: Vec::new(),
                },
            }),
        }
    }

    fn emit_event(&self, event: ReloadEvent) -> ReloadEvent {
        match &event {
            ReloadEvent::Reloaded { .. } => {
                self.inner.reloaded_count.fetch_add(1, Ordering::Relaxed);
            }
            ReloadEvent::Failed { .. } => {
                self.inner.failed_count.fetch_add(1, Ordering::Relaxed);
            }
            ReloadEvent::Skipped { .. } => {
                self.inner.skipped_count.fetch_add(1, Ordering::Relaxed);
            }
            ReloadEvent::Connected { .. } | ReloadEvent::FullReload { .. } => {}
        }
        let envelope = {
            let mut state = self
                .inner
                .event_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let env = state.record(event.clone());
            let _ = self.inner.events_tx.send(env.clone());
            env
        };
        envelope.event
    }
}

async fn run_debounce_loop(
    hmr: Weak<WasmHmrInner>,
    mut rx: mpsc::UnboundedReceiver<PathBuf>,
    debounce: std::time::Duration,
) {
    let mut pending: HashSet<PathBuf> = HashSet::new();

    while let Some(first) = rx.recv().await {
        if hmr.strong_count() == 0 {
            return;
        }
        pending.insert(first);

        let mut deadline = tokio::time::Instant::now() + debounce;

        loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(path)) => {
                    if hmr.strong_count() == 0 {
                        return;
                    }
                    pending.insert(path);
                    deadline = tokio::time::Instant::now() + debounce;
                }
                Ok(None) => {
                    // Channel closed; flush any pending paths before exiting.
                    let _ = flush_pending(&hmr, &mut pending).await;
                    return;
                }
                Err(_) => {
                    if !flush_pending(&hmr, &mut pending).await {
                        return;
                    }
                    break;
                }
            }
        }
    }
}

enum PreparedReload {
    Immediate(ReloadEvent),
    Ready {
        canonical_str: String,
        entry: Box<WatchedPlugin>,
        compiled: CompiledWasmPlugin,
    },
}

fn reload_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1)
}

async fn flush_pending(hmr: &Weak<WasmHmrInner>, pending: &mut HashSet<PathBuf>) -> bool {
    let Some(inner) = hmr.upgrade() else {
        pending.clear();
        return false;
    };
    let handle = WasmHmr { inner };
    let mut batch: Vec<PathBuf> = pending.drain().collect();
    batch.sort();
    let _guard = handle.inner.reload_lock.lock().await;
    let _ = handle.reload_batch_locked(batch, true).await;
    true
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

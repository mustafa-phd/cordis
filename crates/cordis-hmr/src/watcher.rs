use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
#[cfg(feature = "ntex")]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_core::lock::lock;
use cordis_core::{Component, Context, Fiber, FiberSnapshot, Inject, encode_hex_lower};
use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_package_wasm::{
    CompiledWasmPlugin, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
    WasmSignatureEnvelope,
};
use futures_util::future::join_all;
use futures_util::stream::{self, StreamExt};
#[cfg(feature = "ntex")]
use ntex::util::Bytes;
use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};
use tokio::task::JoinHandle;

use crate::protocol::{
    HmrConfig, HmrError, HmrEventEnvelope, HmrStatusResponse, ReloadError, ReloadErrorPhase,
    ReloadEvent, is_css_path, is_forbidden_native_extension, is_wasm_path, validate_custom_event,
    validate_wasm_path,
};

const SKIP_REASON_DIGEST_UNCHANGED: &str = "artifact digest unchanged";

/// A registered `.wasm` plugin entry managed by [`WasmHmr`].
#[derive(Clone)]
pub struct WatchedPlugin {
    pub path: PathBuf,
    pub component: Component,
    pub inject: Inject,
    pub manifest: Arc<WasmPluginManifest>,
    pub observer: Option<WasmPluginObserver>,
    pub digest: Blake3Hash,
}

/// Shared HMR event envelope with lazy per-wire-format encoded frame caches.
#[doc(hidden)]
#[derive(Debug)]
pub struct SharedHmrEvent {
    envelope: HmrEventEnvelope,
    #[cfg(feature = "ntex")]
    server_epoch: Option<Arc<str>>,
    #[cfg(feature = "ntex")]
    sse_frame: OnceLock<Bytes>,
    #[cfg(feature = "ntex")]
    postcard_frame: OnceLock<Bytes>,
}

impl SharedHmrEvent {
    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn new(envelope: HmrEventEnvelope) -> Self {
        Self {
            envelope,
            server_epoch: None,
            sse_frame: OnceLock::new(),
            postcard_frame: OnceLock::new(),
        }
    }

    fn with_epoch(envelope: HmrEventEnvelope, server_epoch: Arc<str>) -> Self {
        #[cfg(not(feature = "ntex"))]
        let _ = server_epoch;
        Self {
            envelope,
            #[cfg(feature = "ntex")]
            server_epoch: Some(server_epoch),
            #[cfg(feature = "ntex")]
            sse_frame: OnceLock::new(),
            #[cfg(feature = "ntex")]
            postcard_frame: OnceLock::new(),
        }
    }

    pub(crate) fn envelope(&self) -> &HmrEventEnvelope {
        &self.envelope
    }

    #[cfg(feature = "ntex")]
    pub(crate) fn server_epoch(&self) -> Option<&str> {
        self.server_epoch.as_deref()
    }

    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn sse_frame(&self, encode: impl FnOnce(&HmrEventEnvelope) -> Bytes) -> Bytes {
        self.sse_frame
            .get_or_init(|| encode(&self.envelope))
            .clone()
    }

    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn postcard_frame(&self, encode: impl FnOnce(&HmrEventEnvelope) -> Bytes) -> Bytes {
        self.postcard_frame
            .get_or_init(|| encode(&self.envelope))
            .clone()
    }

    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn has_cached_sse(&self) -> bool {
        self.sse_frame.get().is_some()
    }

    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn has_cached_postcard(&self) -> bool {
        self.postcard_frame.get().is_some()
    }
}

#[cfg(feature = "ntex")]
pub(crate) struct SharedReplaySubscription {
    pub(crate) missed: Vec<Arc<SharedHmrEvent>>,
    pub(crate) needs_full_reload: bool,
    pub(crate) latest_seq: u64,
    pub(crate) active_errors: Vec<(String, ReloadError)>,
    pub(crate) rx: broadcast::Receiver<Arc<SharedHmrEvent>>,
}

struct EventReplayState {
    next_seq: u64,
    server_epoch: Arc<str>,
    replay_capacity: usize,
    replay_buffer: VecDeque<Arc<SharedHmrEvent>>,
    active_errors: HashMap<String, ReloadError>,
    last_error_key: Option<String>,
}

impl EventReplayState {
    fn new(replay_capacity: usize, server_epoch: Arc<str>) -> Self {
        Self {
            next_seq: 0,
            server_epoch,
            replay_capacity,
            replay_buffer: VecDeque::with_capacity(replay_capacity.min(1024)),
            active_errors: HashMap::new(),
            last_error_key: None,
        }
    }

    fn record(&mut self, event: ReloadEvent) -> Arc<SharedHmrEvent> {
        self.next_seq = self.next_seq.saturating_add(1);
        match &event {
            ReloadEvent::Failed { path, error } => {
                self.active_errors.insert(path.clone(), error.clone());
                self.last_error_key = Some(path.clone());
            }
            ReloadEvent::Reloaded { path, .. } => self.remove_active_error(path),
            ReloadEvent::Skipped { path, reason } if reason == SKIP_REASON_DIGEST_UNCHANGED => {
                self.remove_active_error(path);
            }
            _ => {}
        }
        let shared = Arc::new(SharedHmrEvent::with_epoch(
            HmrEventEnvelope {
                seq: self.next_seq,
                timestamp_ms: now_epoch_ms(),
                event,
            },
            Arc::clone(&self.server_epoch),
        ));
        if self.replay_capacity > 0 {
            if self.replay_buffer.len() >= self.replay_capacity {
                self.replay_buffer.pop_front();
            }
            self.replay_buffer.push_back(Arc::clone(&shared));
        }
        shared
    }

    fn remove_active_error(&mut self, path: &str) {
        self.active_errors.remove(path);
        if self.last_error_key.as_deref() == Some(path) {
            self.last_error_key = None;
        }
    }

    fn last_active_error(&self) -> Option<ReloadError> {
        self.last_error_key
            .as_ref()
            .and_then(|k| self.active_errors.get(k))
            .or_else(|| self.active_errors.values().next())
            .cloned()
    }

    fn replay_since(
        &self,
        last_event_epoch: Option<&str>,
        last_event_id: Option<u64>,
    ) -> (Vec<Arc<SharedHmrEvent>>, bool, u64) {
        let latest = self.next_seq;
        let Some(cursor) = last_event_id else {
            return (Vec::new(), false, latest);
        };
        if last_event_epoch.is_some_and(|e| e != self.server_epoch.as_ref()) || cursor > latest {
            return (Vec::new(), true, latest);
        }
        if cursor == latest {
            return (Vec::new(), false, latest);
        }
        let Some(oldest_seq) = self.replay_buffer.front().map(|e| e.envelope().seq) else {
            return (Vec::new(), true, latest);
        };
        if cursor.saturating_add(1) < oldest_seq {
            return (Vec::new(), true, latest);
        }
        let start = cursor.saturating_add(1).saturating_sub(oldest_seq) as usize;
        (
            self.replay_buffer.iter().skip(start).cloned().collect(),
            false,
            latest,
        )
    }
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

struct DirWatchEntry {
    watcher: Arc<Watcher>,
    unsub: Option<Box<dyn FnOnce() + Send>>,
    watched_names: Arc<Mutex<HashMap<OsString, PathBuf>>>,
    watched_plugins: HashSet<PathBuf>,
}

impl DirWatchEntry {
    fn dispose(&mut self) {
        if let Some(unsub) = self.unsub.take() {
            unsub();
        }
        self.watcher.dispose();
        lock(&self.watched_names).clear();
        self.watched_plugins.clear();
    }
}

#[derive(Default)]
struct SharedFileWatches {
    dirs: HashMap<PathBuf, DirWatchEntry>,
    file_parents: HashMap<PathBuf, PathBuf>,
    dispose_epoch: u64,
}

impl SharedFileWatches {
    fn link_parent(&mut self, canonical: &Path, parent_dir: &Path) -> Option<DirWatchEntry> {
        self.file_parents
            .insert(canonical.to_path_buf(), parent_dir.to_path_buf())
            .filter(|old| old != parent_dir)
            .and_then(|old| remove_from_dir_entry(self, &old, canonical))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum PendingChange {
    Wasm(PathBuf),
    Css { path: PathBuf, href: String },
}

struct SharedDebounce {
    tx: mpsc::UnboundedSender<PendingChange>,
    task: JoinHandle<()>,
}

struct WasmHmrInner {
    ctx: Context,
    loader: WasmPluginLoader,
    config: HmrConfig,
    server_epoch: Arc<str>,
    plugins: Mutex<HashMap<PathBuf, WatchedPlugin>>,
    reload_lock: AsyncMutex<()>,
    events_tx: broadcast::Sender<HmrEventEnvelope>,
    shared_events_tx: broadcast::Sender<Arc<SharedHmrEvent>>,
    event_state: Mutex<EventReplayState>,
    reloaded_count: AtomicU64,
    failed_count: AtomicU64,
    skipped_count: AtomicU64,
    dir_watches: Mutex<Vec<WatchBinding>>,
    shared_file_watches: Mutex<SharedFileWatches>,
    shared_debounce: Mutex<Option<SharedDebounce>>,
    file_watches: Mutex<HashMap<PathBuf, WatchBinding>>,
    ledger: Mutex<IntegrityLedger>,
}

impl WasmHmrInner {
    fn dispose(&self) {
        for mut binding in std::mem::take(&mut *lock(&self.dir_watches)) {
            binding.dispose();
        }
        let shared_dirs: Vec<DirWatchEntry> = {
            let mut guard = lock(&self.shared_file_watches);
            guard.dispose_epoch = guard.dispose_epoch.wrapping_add(1);
            guard.file_parents.clear();
            guard.dirs.drain().map(|(_, e)| e).collect()
        };
        for mut entry in shared_dirs {
            entry.dispose();
        }
        if let Some(d) = lock(&self.shared_debounce).take() {
            d.task.abort();
        }
        let file_watches: Vec<WatchBinding> =
            lock(&self.file_watches).drain().map(|(_, b)| b).collect();
        for mut binding in file_watches {
            binding.dispose();
        }
    }
}

impl Drop for WasmHmrInner {
    fn drop(&mut self) {
        self.dispose();
    }
}

/// Native Rust hot-module-replacement manager for sandboxed `.wasm` plugins and `.css` stylesheets.
#[derive(Clone)]
pub struct WasmHmr {
    inner: Arc<WasmHmrInner>,
}

impl WasmHmr {
    /// Creates a new [`WasmHmr`] instance with explicit [`HmrConfig`].
    pub fn new(ctx: Context, loader: WasmPluginLoader, config: HmrConfig) -> Self {
        let cap = config.event_channel_capacity.max(1);
        let replay_cap = config.replay_buffer_capacity;
        let server_epoch = generate_server_epoch();
        let (events_tx, _) = broadcast::channel(cap);
        let (shared_events_tx, _) = broadcast::channel(cap);
        Self {
            inner: Arc::new(WasmHmrInner {
                ctx,
                loader,
                config,
                server_epoch: Arc::clone(&server_epoch),
                plugins: Mutex::new(HashMap::new()),
                reload_lock: AsyncMutex::new(()),
                events_tx,
                shared_events_tx,
                event_state: Mutex::new(EventReplayState::new(replay_cap, server_epoch)),
                reloaded_count: AtomicU64::new(0),
                failed_count: AtomicU64::new(0),
                skipped_count: AtomicU64::new(0),
                dir_watches: Mutex::new(Vec::new()),
                shared_file_watches: Mutex::new(SharedFileWatches::default()),
                shared_debounce: Mutex::new(None),
                file_watches: Mutex::new(HashMap::new()),
                ledger: Mutex::new(IntegrityLedger::new()),
            }),
        }
    }

    /// Creates a new [`WasmHmr`] instance with default [`HmrConfig`].
    pub fn with_defaults(ctx: Context, loader: WasmPluginLoader) -> Self {
        Self::new(ctx, loader, HmrConfig::default())
    }

    /// Returns the unique per-instance server epoch identifier for this [`WasmHmr`] instance.
    pub fn server_epoch(&self) -> &str {
        &self.inner.server_epoch
    }

    // --- Plugin Registry ---

    fn validate_manifest(&self, manifest: &WasmPluginManifest) -> Result<(), HmrError> {
        manifest.validate()?;
        self.inner.loader.resolve_manifest_limits(manifest)?;
        self.inner.loader.resolve_manifest_fs_scope(manifest)?;
        Ok(())
    }

    fn with_plugin<T>(&self, path: &Path, f: impl FnOnce(&WatchedPlugin) -> T) -> Option<T> {
        if let Some(entry) = lock(&self.inner.plugins).get(path) {
            return Some(f(entry));
        }
        let canonical = canonicalize_best_effort(path);
        lock(&self.inner.plugins).get(&canonical).map(f)
    }

    /// Registers a live `.wasm` plugin path, its active [`Component`], and its mandatory [`WasmPluginManifest`].
    pub fn register(
        &self,
        path: impl AsRef<Path>,
        component: Component,
        manifest: WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
    ) -> Result<PathBuf, HmrError> {
        self.register_with_digest(path, component, manifest, observer, Blake3Hash::ZERO)
    }

    /// Registers a live `.wasm` plugin path with its mandatory [`WasmPluginManifest`] and initial BLAKE3 digest.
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
        let manifest_arc = Arc::new(manifest);
        if let Some(slot) = lock(&self.inner.plugins).get_mut(path) {
            let canonical = slot.path.clone();
            slot.component = component;
            slot.inject = inject;
            slot.manifest = manifest_arc;
            slot.observer = observer;
            slot.digest = digest;
            return Ok(canonical);
        }
        let canonical = canonicalize_best_effort(path);
        lock(&self.inner.plugins).insert(
            canonical.clone(),
            WatchedPlugin {
                path: canonical.clone(),
                component,
                inject,
                manifest: manifest_arc,
                observer,
                digest,
            },
        );
        Ok(canonical)
    }

    /// Returns the stored [`WasmPluginManifest`] for `path` in O(1) time, if registered.
    pub fn get_manifest(&self, path: impl AsRef<Path>) -> Option<Arc<WasmPluginManifest>> {
        self.with_plugin(path.as_ref(), |e| Arc::clone(&e.manifest))
    }

    /// Validates and atomically replaces the [`WasmPluginManifest`] for a registered plugin path in O(1) time.
    pub fn update_manifest(
        &self,
        path: impl AsRef<Path>,
        manifest: WasmPluginManifest,
    ) -> Result<Arc<WasmPluginManifest>, HmrError> {
        self.validate_manifest(&manifest)?;
        let inject = manifest.to_inject();
        let manifest_arc = Arc::new(manifest);
        let path = path.as_ref();
        if let Some(slot) = lock(&self.inner.plugins).get_mut(path) {
            slot.manifest = Arc::clone(&manifest_arc);
            slot.inject = inject;
            return Ok(manifest_arc);
        }
        let canonical = canonicalize_best_effort(path);
        let mut plugins = lock(&self.inner.plugins);
        if let Some(slot) = plugins.get_mut(&canonical) {
            slot.manifest = Arc::clone(&manifest_arc);
            slot.inject = inject;
            Ok(manifest_arc)
        } else {
            Err(HmrError::NotRegistered(path.to_path_buf()))
        }
    }

    /// Unregisters a previously watched `.wasm` plugin path and disposes any matching single-file watcher in O(1) time.
    pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
        let path = path.as_ref();
        let (removed_plugin, canonical_key) = if lock(&self.inner.plugins).remove(path).is_some() {
            (true, Some(path.to_path_buf()))
        } else {
            let canonical = canonicalize_best_effort(path);
            let removed = lock(&self.inner.plugins).remove(&canonical).is_some();
            (removed, Some(canonical))
        };

        let removed_local = self.unwatch_local_file(path, canonical_key.as_deref());

        let mut binding = {
            let mut fw = lock(&self.inner.file_watches);
            fw.remove(path)
                .or_else(|| canonical_key.as_ref().and_then(|c| fw.remove(c)))
        };
        if let Some(ref mut b) = binding {
            b.dispose();
        }

        {
            let mut state = lock(&self.inner.event_state);
            state.remove_active_error(&path.to_string_lossy());
            if let Some(ref canon) = canonical_key {
                state.remove_active_error(&canon.to_string_lossy());
            }
        }

        removed_plugin || removed_local || binding.is_some()
    }

    /// Returns the sorted canonical paths of all currently registered `.wasm` plugins.
    pub fn watched_paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = lock(&self.inner.plugins).keys().cloned().collect();
        paths.sort();
        paths
    }

    /// Returns the number of currently registered `.wasm` plugins in O(1) time.
    pub fn watched_plugin_count(&self) -> usize {
        lock(&self.inner.plugins).len()
    }

    /// Returns the total number of successful hot reloads since creation in O(1) time.
    pub fn reloaded_count(&self) -> u64 {
        self.inner.reloaded_count.load(Ordering::Relaxed)
    }

    /// Returns the number of active single-file watchers tracked by this [`WasmHmr`] instance.
    pub fn watched_file_count(&self) -> usize {
        lock(&self.inner.shared_file_watches).file_parents.len()
            + lock(&self.inner.file_watches).len()
    }

    /// Returns the currently active [`Component`] for `path`, if registered.
    pub fn get_component(&self, path: impl AsRef<Path>) -> Option<Component> {
        self.with_plugin(path.as_ref(), |e| e.component.clone())
    }

    /// Returns the latest [`WasmPluginObserver`] for `path`, if registered with observation enabled.
    pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
        self.with_plugin(path.as_ref(), |e| e.observer.clone())
            .flatten()
    }

    /// Returns a cloned snapshot of the HMR transition [`IntegrityLedger`].
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        lock(&self.inner.ledger).clone()
    }

    /// Returns the current head hash of the HMR transition [`IntegrityLedger`] in O(1) time.
    pub fn ledger_head(&self) -> Blake3Hash {
        lock(&self.inner.ledger).head()
    }

    /// Verifies the hash chain of the HMR transition [`IntegrityLedger`].
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        lock(&self.inner.ledger).verify()
    }

    /// Returns a `postcard`-serializable snapshot of HMR status and counters.
    pub fn status(&self) -> HmrStatusResponse {
        let watched_plugins = self
            .watched_paths()
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let (ledger_head, ledger_len) = {
            let l = lock(&self.inner.ledger);
            (l.head(), l.len() as u64)
        };
        let (latest_seq, last_error) = {
            let s = lock(&self.inner.event_state);
            (s.next_seq, s.last_active_error())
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

    // --- Event Stream & Replay ---

    /// Subscribes to sequenced [`HmrEventEnvelope`] notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<HmrEventEnvelope> {
        self.inner.events_tx.subscribe()
    }

    /// Atomically snapshots missed events since `last_event_id` and subscribes to live broadcasts without gaps.
    pub fn subscribe_with_replay(
        &self,
        last_event_id: Option<u64>,
    ) -> (
        Vec<HmrEventEnvelope>,
        bool,
        u64,
        broadcast::Receiver<HmrEventEnvelope>,
    ) {
        let state = lock(&self.inner.event_state);
        let rx = self.inner.events_tx.subscribe();
        let (missed, full, latest) = state.replay_since(None, last_event_id);
        (
            missed.into_iter().map(|e| e.envelope().clone()).collect(),
            full,
            latest,
            rx,
        )
    }

    #[cfg(feature = "ntex")]
    pub(crate) fn subscribe_shared_with_replay(
        &self,
        last_event_epoch: Option<&str>,
        last_event_id: Option<u64>,
    ) -> SharedReplaySubscription {
        let state = lock(&self.inner.event_state);
        let rx = self.inner.shared_events_tx.subscribe();
        let (missed, needs_full_reload, latest_seq) =
            state.replay_since(last_event_epoch, last_event_id);
        let active_errors = if last_event_id.is_none() {
            let mut entries: Vec<_> = state
                .active_errors
                .iter()
                .map(|(p, e)| (p.clone(), e.clone()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries
        } else {
            Vec::new()
        };
        SharedReplaySubscription {
            missed,
            needs_full_reload,
            latest_seq,
            active_errors,
            rx,
        }
    }

    /// Records `event` in the bounded replay buffer, updates counters, and broadcasts to all subscribers.
    pub fn publish_event(&self, event: ReloadEvent) -> HmrEventEnvelope {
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
            _ => {}
        }
        let shared = {
            let mut state = lock(&self.inner.event_state);
            let shared = state.record(event);
            if self.inner.shared_events_tx.receiver_count() > 0 {
                let _ = self.inner.shared_events_tx.send(Arc::clone(&shared));
            }
            if self.inner.events_tx.receiver_count() > 0 {
                let _ = self.inner.events_tx.send(shared.envelope().clone());
            }
            shared
        };
        shared.envelope().clone()
    }

    /// Validates `event` name and `payload` size and broadcasts a [`ReloadEvent::Custom`].
    pub fn publish_custom_event(
        &self,
        event: impl Into<String>,
        payload: impl Into<String>,
    ) -> Result<HmrEventEnvelope, HmrError> {
        let (event, payload) = (event.into(), payload.into());
        validate_custom_event(&event, &payload)?;
        Ok(self.publish_event(ReloadEvent::Custom { event, payload }))
    }

    /// Records and broadcasts a [`ReloadEvent::CssUpdated`] stylesheet hot-swap notification.
    pub fn notify_css_update(
        &self,
        path: impl Into<String>,
        href: impl Into<String>,
    ) -> HmrEventEnvelope {
        self.publish_event(ReloadEvent::CssUpdated {
            path: path.into(),
            href: href.into(),
            timestamp_ms: now_epoch_ms(),
        })
    }

    // --- Filesystem Watching & Debounce ---

    /// Watches a directory via [`cordis_fs::Fs::watch`] using [`WatchFilter::Patterns`].
    pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
        let input = dir.into();
        let watch_root = fs
            .resolve(input.clone())
            .ok()
            .filter(|u| u.scheme() == "file")
            .and_then(|u| u.to_file_path().ok())
            .map(|p| canonicalize_best_effort(&p));
        let options = WatchOptions {
            filter: Some(WatchFilter::Patterns(expand_watch_patterns(
                &self.inner.config.watch_patterns,
            ))),
            ..WatchOptions::default()
        };
        let (watcher, binding) = self.build_watch_binding(fs, input, options, watch_root)?;
        lock(&self.inner.dir_watches).push(binding);
        Ok(watcher)
    }

    /// Watches a single `.wasm` or `.css` file via [`cordis_fs::Fs::watch`].
    pub fn watch_file(
        &self,
        fs: &Fs,
        file: impl Into<PathInput>,
    ) -> Result<Arc<Watcher>, HmrError> {
        let input = file.into();
        if let Ok(url) = fs.resolve(input.clone())
            && url.scheme() == "file"
            && let Ok(raw_path) = url.to_file_path()
        {
            let canonical = canonicalize_best_effort(&raw_path);
            let parent_dir = canonical_parent_dir(&canonical);
            let (wasm_name, sig_name) = watched_file_names(&canonical);

            let initial_epoch = {
                let mut stale_dir = None;
                let (existing, epoch) = {
                    let mut shared = lock(&self.inner.shared_file_watches);
                    if let Some(entry) = shared.dirs.get_mut(&parent_dir) {
                        insert_entry_names(
                            entry,
                            &canonical,
                            wasm_name.as_ref(),
                            sig_name.as_ref(),
                        );
                        let w = Arc::clone(&entry.watcher);
                        stale_dir = shared.link_parent(&canonical, &parent_dir);
                        (Some(w), shared.dispose_epoch)
                    } else {
                        (None, shared.dispose_epoch)
                    }
                };
                if let Some(mut old) = stale_dir {
                    old.dispose();
                }
                if let Some(w) = existing {
                    let _ = self.ensure_shared_debounce();
                    return Ok(w);
                }
                epoch
            };

            let _ = self.ensure_shared_debounce();
            let parent_url = fs.resolve_from(
                PathInput::from(parent_dir.to_string_lossy().into_owned()),
                Some(&url),
            )?;
            let watcher = fs.watch(PathInput::from(parent_url), WatchOptions::default())?;

            let watched_names = Arc::new(Mutex::new(HashMap::with_capacity(2)));
            {
                let mut names = lock(&watched_names);
                if let Some(ref n) = wasm_name {
                    names.insert(n.clone(), canonical.clone());
                }
                if let Some(ref n) = sig_name {
                    names.insert(n.clone(), canonical.clone());
                }
            }

            let names_cb = Arc::clone(&watched_names);
            let weak_cb = Arc::downgrade(&self.inner);
            let unsub = watcher.on_change(move |changed_url| {
                let Some(file_name) = changed_url
                    .to_file_path()
                    .ok()
                    .and_then(|p| p.file_name().map(OsStr::to_os_string))
                else {
                    return;
                };
                let target = lock(&names_cb).get(&file_name).cloned();
                if let Some(target) = target
                    && let Some(inner) = weak_cb.upgrade()
                {
                    WasmHmr { inner }.send_shared_debounce(classify_watched_change(target, None));
                }
            });

            let (mut redundant_dir, mut stale_dir) = (None, None);
            let result_watcher = {
                let mut shared = lock(&self.inner.shared_file_watches);
                let new_entry = DirWatchEntry {
                    watcher: Arc::clone(&watcher),
                    unsub: Some(unsub),
                    watched_names,
                    watched_plugins: HashSet::from([canonical.clone()]),
                };
                if shared.dispose_epoch != initial_epoch {
                    redundant_dir = Some(new_entry);
                    watcher
                } else if let Some(existing) = shared.dirs.get_mut(&parent_dir) {
                    insert_entry_names(existing, &canonical, wasm_name.as_ref(), sig_name.as_ref());
                    let existing_w = Arc::clone(&existing.watcher);
                    stale_dir = shared.link_parent(&canonical, &parent_dir);
                    redundant_dir = Some(new_entry);
                    existing_w
                } else {
                    shared.dirs.insert(parent_dir.clone(), new_entry);
                    stale_dir = shared.link_parent(&canonical, &parent_dir);
                    watcher
                }
            };
            if let Some(mut dup) = redundant_dir {
                dup.dispose();
            }
            if let Some(mut old) = stale_dir {
                old.dispose();
            }
            return Ok(result_watcher);
        }

        let (watcher, binding) =
            self.build_watch_binding(fs, input, WatchOptions::default(), None)?;
        let key = watcher
            .url()
            .to_file_path()
            .map(|p| canonicalize_best_effort(&p))
            .unwrap_or_else(|()| PathBuf::from(watcher.url().as_str()));
        if let Some(mut old) = lock(&self.inner.file_watches).insert(key, binding) {
            old.dispose();
        }
        Ok(watcher)
    }

    fn unwatch_local_file(&self, path: &Path, canonical_key: Option<&Path>) -> bool {
        let (removed, disposed_dir) = {
            let mut shared = lock(&self.inner.shared_file_watches);
            let entry = shared
                .file_parents
                .remove(path)
                .map(|p| (path.to_path_buf(), p))
                .or_else(|| {
                    canonical_key
                        .and_then(|c| shared.file_parents.remove(c).map(|p| (c.to_path_buf(), p)))
                });
            if let Some((watched, parent)) = entry {
                (true, remove_from_dir_entry(&mut shared, &parent, &watched))
            } else {
                (false, None)
            }
        };
        if let Some(mut entry) = disposed_dir {
            entry.dispose();
        }
        removed
    }

    fn send_shared_debounce(&self, change: PendingChange) {
        let existing_tx = lock(&self.inner.shared_debounce)
            .as_ref()
            .filter(|d| !d.task.is_finished() && !d.tx.is_closed())
            .map(|d| d.tx.clone());
        if existing_tx.is_some_and(|tx| tx.send(change.clone()).is_ok()) {
            return;
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            let _ = self.ensure_shared_debounce().send(change);
        }
    }

    fn ensure_shared_debounce(&self) -> mpsc::UnboundedSender<PendingChange> {
        let mut slot = lock(&self.inner.shared_debounce);
        if let Some(ref existing) = *slot
            && !existing.task.is_finished()
            && !existing.tx.is_closed()
        {
            return existing.tx.clone();
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_debounce_loop(
            Arc::downgrade(&self.inner),
            rx,
            self.inner.config.debounce,
        ));
        let sender = tx.clone();
        *slot = Some(SharedDebounce { tx, task });
        sender
    }

    fn build_watch_binding(
        &self,
        fs: &Fs,
        target: impl Into<PathInput>,
        options: WatchOptions,
        watch_root: Option<PathBuf>,
    ) -> Result<(Arc<Watcher>, WatchBinding), HmrError> {
        let watcher = fs.watch(target, options)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let weak_cb = Arc::downgrade(&self.inner);
        let unsub = watcher.on_change(move |url| {
            if url.scheme() == "file"
                && let Ok(path) = url.to_file_path()
            {
                let target = strip_wasm_sig_sidecar(&path).unwrap_or(path);
                let _ = tx.send(classify_watched_change(
                    canonicalize_best_effort(&target),
                    watch_root.as_deref(),
                ));
                return;
            }
            if let Some(inner) = weak_cb.upgrade() {
                WasmHmr { inner }.publish_event(ReloadEvent::Skipped {
                    path: url.to_string(),
                    reason: format!("non-file:// watch URL ignored (scheme: {})", url.scheme()),
                });
            }
        });
        let task = tokio::spawn(run_debounce_loop(
            Arc::downgrade(&self.inner),
            rx,
            self.inner.config.debounce,
        ));
        Ok((
            Arc::clone(&watcher),
            WatchBinding {
                watcher,
                unsub: Some(unsub),
                task,
            },
        ))
    }

    /// Disposes all active filesystem watchers and aborts background debounce tasks.
    pub fn dispose(&self) {
        self.inner.dispose();
    }

    // --- Reload Transactions ---

    /// Reloads a single `.wasm` path inside a serialized reload transaction.
    pub async fn reload_path(&self, path: impl AsRef<Path>) -> ReloadEvent {
        let _guard = self.inner.reload_lock.lock().await;
        self.reload_batch_locked(vec![path.as_ref().to_path_buf()], false)
            .await
            .pop()
            .expect("single-path reload batch must produce one event")
    }

    /// Reloads the specified paths (or all registered plugins if `paths` is empty).
    pub async fn reload_paths(&self, paths: &[String]) -> Vec<ReloadEvent> {
        let _guard = self.inner.reload_lock.lock().await;
        let targets = if paths.is_empty() {
            self.watched_paths()
        } else {
            paths.iter().map(PathBuf::from).collect()
        };
        self.reload_batch_locked(targets, false).await
    }

    #[doc(hidden)]
    pub async fn reload_batch_with_skip(
        &self,
        paths: Vec<PathBuf>,
        skip_unchanged: bool,
    ) -> Vec<ReloadEvent> {
        let _guard = self.inner.reload_lock.lock().await;
        self.reload_batch_locked(paths, skip_unchanged).await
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
        let concurrency = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .max(1);

        let mut prepared: Vec<(usize, PreparedReload)> =
            stream::iter(targets.into_iter().enumerate())
                .map(|(idx, raw_path)| async move {
                    (idx, self.prepare_reload(raw_path, skip_unchanged).await)
                })
                .buffer_unordered(concurrency)
                .collect()
                .await;
        prepared.sort_by_key(|(idx, _)| *idx);

        let mut outcomes: Vec<Option<ReloadEvent>> = vec![None; total];
        let mut ready_by_path: HashMap<PathBuf, usize> = HashMap::new();
        let mut ready_items: Vec<(usize, String, Box<WatchedPlugin>, CompiledWasmPlugin)> =
            Vec::new();

        for (idx, item) in prepared {
            match item {
                PreparedReload::Immediate(ev) => outcomes[idx] = Some(ev),
                PreparedReload::Ready {
                    canonical_str,
                    entry,
                    compiled,
                } => {
                    if let Some(&pos) = ready_by_path.get(&entry.path) {
                        outcomes[ready_items[pos].0] = Some(ReloadEvent::Skipped {
                            path: canonical_str.clone(),
                            reason: "duplicate path coalesced in reload batch".to_owned(),
                        });
                        ready_items[pos] = (idx, canonical_str, entry, compiled);
                    } else {
                        ready_by_path.insert(entry.path.clone(), ready_items.len());
                        ready_items.push((idx, canonical_str, entry, compiled));
                    }
                }
            }
        }

        let mut candidates = Vec::with_capacity(ready_items.len());
        for (idx, canonical_str, entry, compiled) in ready_items {
            let Some(current) = lock(&self.inner.plugins).get(&entry.path).cloned() else {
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
                    reason: SKIP_REASON_DIGEST_UNCHANGED.to_owned(),
                });
                continue;
            }
            let next_observer = current.observer.as_ref().map(|_| WasmPluginObserver::new());
            match self.inner.loader.into_component_with_manifest(
                compiled,
                &current.manifest,
                next_observer.clone(),
            ) {
                Ok(new_component) => candidates.push(BatchCandidate {
                    idx,
                    canonical_str,
                    current,
                    plugin_name,
                    new_digest,
                    next_observer,
                    new_component,
                }),
                Err(err) => {
                    outcomes[idx] =
                        Some(compile_failed(canonical_str, plugin_name, err.to_string()));
                }
            }
        }

        if !candidates.is_empty() {
            let pairs: Vec<_> = candidates
                .iter()
                .map(|c| (c.current.component.clone(), c.new_component.clone()))
                .collect();
            match self.inner.ctx.components().try_replace_batch(pairs) {
                Err(err) => {
                    let msg = err.to_string();
                    for c in candidates {
                        outcomes[c.idx] =
                            Some(compile_failed(c.canonical_str, c.plugin_name, msg.clone()));
                    }
                }
                Ok(_) => {
                    let candidate_fibers: Vec<Vec<Fiber>> = candidates
                        .iter()
                        .map(|c| {
                            self.inner
                                .ctx
                                .components()
                                .get(&c.new_component)
                                .map(|rt| rt.fibers())
                                .unwrap_or_default()
                        })
                        .collect();
                    let all_snapshots: Vec<Vec<FiberSnapshot>> = join_all(
                        candidate_fibers
                            .iter()
                            .map(|fs| join_all(fs.iter().map(|f| f.settle()))),
                    )
                    .await;

                    for ((c, fibers), snapshots) in candidates
                        .into_iter()
                        .zip(candidate_fibers)
                        .zip(all_snapshots)
                    {
                        let (mut failures, mut failed_ids) = (Vec::new(), Vec::new());
                        for (fiber, snap) in fibers.iter().zip(snapshots) {
                            let reason = match snap {
                                FiberSnapshot::Active => continue,
                                FiberSnapshot::Failed { reason } => {
                                    format!(
                                        "fiber #{} failed to settle after reload: {reason}",
                                        fiber.id()
                                    )
                                }
                                FiberSnapshot::Pending { missing } => format!(
                                    "fiber #{} remained pending after reload (missing: {})",
                                    fiber.id(),
                                    missing.join(", ")
                                ),
                                FiberSnapshot::Disposed => {
                                    format!("fiber #{} was disposed during reload", fiber.id())
                                }
                                other => format!(
                                    "fiber #{} settled to unexpected state: {other:?}",
                                    fiber.id()
                                ),
                            };
                            failed_ids.push(fiber.id());
                            failures.push(reason);
                        }

                        if !failures.is_empty() {
                            let restored = self
                                .inner
                                .ctx
                                .components()
                                .replace(&c.new_component, c.current.component.clone());
                            let _ = join_all(restored.iter().map(|f| f.settle())).await;
                            outcomes[c.idx] = Some(ReloadEvent::Failed {
                                path: c.canonical_str.clone(),
                                error: ReloadError {
                                    phase: ReloadErrorPhase::SettleRollback,
                                    plugin_name: c.plugin_name,
                                    path: c.canonical_str,
                                    message: failures.join("; "),
                                    fiber_ids: failed_ids,
                                },
                            });
                            continue;
                        }

                        if let Some(slot) = lock(&self.inner.plugins).get_mut(&c.current.path) {
                            slot.component = c.new_component;
                            slot.observer = c.next_observer;
                            slot.digest = c.new_digest;
                        }
                        let _ = lock(&self.inner.ledger).append_postcard(
                            "hmr.reload",
                            &(c.canonical_str.as_str(), c.current.digest, c.new_digest),
                        );
                        outcomes[c.idx] = Some(ReloadEvent::Reloaded {
                            path: c.canonical_str,
                            plugin_name: c.plugin_name,
                            replaced_fibers: fibers.len(),
                        });
                    }
                }
            }
        }

        outcomes
            .into_iter()
            .flatten()
            .map(|ev| self.publish_event(ev).event)
            .collect()
    }

    async fn prepare_reload(&self, raw_path: PathBuf, skip_unchanged: bool) -> PreparedReload {
        let display = raw_path.to_string_lossy().into_owned();
        if is_forbidden_native_extension(&display) {
            return PreparedReload::Immediate(ReloadEvent::Skipped {
                path: display,
                reason: "forbidden native addon extension rejected".to_owned(),
            });
        }
        if !is_wasm_path(&display) {
            return PreparedReload::Immediate(ReloadEvent::Skipped {
                path: display,
                reason: "non-.wasm file ignored".to_owned(),
            });
        }

        let direct = lock(&self.inner.plugins).get(&raw_path).cloned();
        let (entry, canonical_str) = if let Some(entry) = direct {
            let s = entry.path.to_string_lossy().into_owned();
            (entry, s)
        } else {
            let canonical = tokio::fs::canonicalize(&raw_path)
                .await
                .unwrap_or_else(|_| raw_path.clone());
            let s = canonical.to_string_lossy().into_owned();
            let Some(entry) = lock(&self.inner.plugins).get(&canonical).cloned() else {
                return PreparedReload::Immediate(ReloadEvent::Skipped {
                    path: s,
                    reason: "plugin path is not registered".to_owned(),
                });
            };
            (entry, s)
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
        let skip_digest =
            (skip_unchanged && entry.digest != Blake3Hash::ZERO).then_some(entry.digest);

        match self
            .inner
            .loader
            .compile_file_with_manifest_if_changed_async(&entry.path, &entry.manifest, skip_digest)
            .await
        {
            Ok(Some(compiled)) => PreparedReload::Ready {
                canonical_str,
                entry: Box::new(entry),
                compiled,
            },
            Ok(None) => PreparedReload::Immediate(ReloadEvent::Skipped {
                path: canonical_str,
                reason: SKIP_REASON_DIGEST_UNCHANGED.to_owned(),
            }),
            Err(err) => PreparedReload::Immediate(compile_failed(
                canonical_str,
                plugin_name,
                err.to_string(),
            )),
        }
    }

    #[doc(hidden)]
    pub fn debug_shared_watch_state(&self) -> (usize, usize, u64, bool) {
        let shared = lock(&self.inner.shared_file_watches);
        let has_debounce = lock(&self.inner.shared_debounce).is_some();
        (
            shared.dirs.len(),
            shared.file_parents.len(),
            shared.dispose_epoch,
            has_debounce,
        )
    }

    #[doc(hidden)]
    pub fn abort_shared_debounce_for_test(&self) {
        if let Some(d) = lock(&self.inner.shared_debounce).take() {
            d.task.abort();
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

struct BatchCandidate {
    idx: usize,
    canonical_str: String,
    current: WatchedPlugin,
    plugin_name: String,
    new_digest: Blake3Hash,
    next_observer: Option<WasmPluginObserver>,
    new_component: Component,
}

fn compile_failed(path: String, plugin_name: String, message: String) -> ReloadEvent {
    ReloadEvent::Failed {
        path: path.clone(),
        error: ReloadError {
            phase: ReloadErrorPhase::Compile,
            plugin_name,
            path,
            message,
            fiber_ids: Vec::new(),
        },
    }
}

async fn run_debounce_loop(
    hmr: Weak<WasmHmrInner>,
    mut rx: mpsc::UnboundedReceiver<PendingChange>,
    debounce: Duration,
) {
    let mut pending = HashSet::new();
    while let Some(first) = rx.recv().await {
        if hmr.strong_count() == 0 {
            return;
        }
        pending.insert(first);
        let mut deadline = tokio::time::Instant::now() + debounce;
        loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(change)) => {
                    if hmr.strong_count() == 0 {
                        return;
                    }
                    pending.insert(change);
                    deadline = tokio::time::Instant::now() + debounce;
                }
                Ok(None) => {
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

async fn flush_pending(hmr: &Weak<WasmHmrInner>, pending: &mut HashSet<PendingChange>) -> bool {
    let Some(inner) = hmr.upgrade() else {
        pending.clear();
        return false;
    };
    let handle = WasmHmr { inner };
    let mut batch: Vec<_> = pending.drain().collect();
    batch.sort();
    let mut wasm_batch = Vec::new();
    for item in batch {
        match item {
            PendingChange::Wasm(p) => wasm_batch.push(p),
            PendingChange::Css { path, href } => {
                let _ = handle.notify_css_update(path.to_string_lossy().into_owned(), href);
            }
        }
    }
    if !wasm_batch.is_empty() {
        let _guard = handle.inner.reload_lock.lock().await;
        let _ = handle.reload_batch_locked(wasm_batch, true).await;
    }
    true
}

fn expand_watch_patterns(patterns: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(patterns.len());
    let mut seen = HashSet::with_capacity(patterns.len());
    for pattern in patterns {
        if seen.insert(pattern.clone()) {
            out.push(pattern.clone());
        }
        let b = pattern.as_bytes();
        if b.len() >= 5 && b[b.len() - 5..].eq_ignore_ascii_case(b".wasm") {
            let sidecar = format!("{pattern}.sig");
            if seen.insert(sidecar.clone()) {
                out.push(sidecar);
            }
        }
    }
    out
}

fn strip_wasm_sig_sidecar(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let b = name.as_bytes();
    if b.len() <= 4 || !b[b.len() - 4..].eq_ignore_ascii_case(b".sig") {
        return None;
    }
    let stem = &name[..name.len() - 4];
    is_wasm_path(stem).then(|| path.with_file_name(stem))
}

fn classify_watched_change(canonical: PathBuf, watch_root: Option<&Path>) -> PendingChange {
    if is_css_path(&canonical.to_string_lossy()) {
        let href = css_href_for_path(&canonical, watch_root);
        PendingChange::Css {
            path: canonical,
            href,
        }
    } else {
        PendingChange::Wasm(canonical)
    }
}

fn css_href_for_path(canonical: &Path, watch_root: Option<&Path>) -> String {
    if let Some(root) = watch_root
        && let Ok(rel) = canonical.strip_prefix(root)
        && !rel.as_os_str().is_empty()
    {
        let parts: Vec<_> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect();
        return format!("/{}", parts.join("/"));
    }
    canonical
        .file_name()
        .map(|n| format!("/{}", n.to_string_lossy()))
        .unwrap_or_else(|| canonical.to_string_lossy().into_owned())
}

fn canonical_parent_dir(canonical_file: &Path) -> PathBuf {
    let parent = canonical_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    canonicalize_best_effort(parent)
}

fn watched_file_names(canonical_file: &Path) -> (Option<OsString>, Option<OsString>) {
    let file_name = canonical_file.file_name().map(OsStr::to_os_string);
    let sig_name = is_wasm_path(&canonical_file.to_string_lossy())
        .then(|| {
            WasmSignatureEnvelope::sidecar_path_for(canonical_file)
                .file_name()
                .map(OsStr::to_os_string)
        })
        .flatten();
    (file_name, sig_name)
}

fn insert_entry_names(
    entry: &mut DirWatchEntry,
    canonical: &Path,
    wasm_name: Option<&OsString>,
    sig_name: Option<&OsString>,
) {
    let mut names = lock(&entry.watched_names);
    if let Some(n) = wasm_name {
        names.insert(n.clone(), canonical.to_path_buf());
    }
    if let Some(n) = sig_name {
        names.insert(n.clone(), canonical.to_path_buf());
    }
    entry.watched_plugins.insert(canonical.to_path_buf());
}

fn remove_from_dir_entry(
    shared: &mut SharedFileWatches,
    parent_dir: &Path,
    canonical_file: &Path,
) -> Option<DirWatchEntry> {
    let (wasm_name, sig_name) = watched_file_names(canonical_file);
    let empty = if let Some(entry) = shared.dirs.get_mut(parent_dir) {
        entry.watched_plugins.remove(canonical_file);
        let mut names = lock(&entry.watched_names);
        for name in [wasm_name, sig_name].into_iter().flatten() {
            if names.get(&name).is_some_and(|p| p == canonical_file) {
                names.remove(&name);
            }
        }
        entry.watched_plugins.is_empty()
    } else {
        false
    };
    empty.then(|| shared.dirs.remove(parent_dir)).flatten()
}

fn generate_server_epoch() -> Arc<str> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("OS CSPRNG failed while generating HMR server epoch");
    Arc::from(encode_hex_lower(&bytes))
}

#[doc(hidden)]
pub fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::hash::{BuildHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use cordis_core::integrity::{Blake3Hash, IntegrityLedger, blake3_hash};
use cordis_core::{Component, Context, Inject};
use cordis_fs::Watcher;
use cordis_package_wasm::{WasmPluginLoader, WasmPluginManifest, WasmPluginObserver};
use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};
use tokio::task::JoinHandle;

use crate::protocol::{HmrConfig, HmrEventEnvelope};

use super::events::{EventReplayState, SharedHmrEvent};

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

pub(super) struct WatchBinding {
    pub(super) watcher: Arc<Watcher>,
    pub(super) unsub: Option<Box<dyn FnOnce() + Send>>,
    pub(super) task: JoinHandle<()>,
}

impl WatchBinding {
    pub(super) fn dispose(&mut self) {
        if let Some(unsub) = self.unsub.take() {
            unsub();
        }
        self.watcher.dispose();
        self.task.abort();
    }
}

pub(super) struct DirWatchEntry {
    pub(super) watcher: Arc<Watcher>,
    pub(super) unsub: Option<Box<dyn FnOnce() + Send>>,
    /// Maps watched filenames (`<name>.wasm` and `<name>.wasm.sig`) in this canonical
    /// directory to their canonical `.wasm` path in O(1).
    pub(super) watched_names: Arc<Mutex<HashMap<OsString, PathBuf>>>,
    /// Distinct canonical `.wasm` paths currently watched in this directory.
    pub(super) watched_plugins: HashSet<PathBuf>,
}

impl DirWatchEntry {
    pub(super) fn dispose(&mut self) {
        if let Some(unsub) = self.unsub.take() {
            unsub();
        }
        self.watcher.dispose();
        let mut names = self.watched_names.lock().unwrap_or_else(|e| e.into_inner());
        names.clear();
        self.watched_plugins.clear();
    }
}

#[derive(Default)]
pub(super) struct SharedFileWatches {
    /// Shared parent directory watchers keyed by canonical parent directory path.
    pub(super) dirs: HashMap<PathBuf, DirWatchEntry>,
    /// Maps each watched canonical local `.wasm` file path to its canonical parent directory
    /// key in `dirs` for O(1) `unregister` and exact `watched_file_count`.
    pub(super) file_parents: HashMap<PathBuf, PathBuf>,
    /// Monotonically incremented by `WasmHmr::dispose` so in-flight slow-path `watch_file`
    /// calls detect concurrent disposal before inserting a `DirWatchEntry`.
    pub(super) dispose_epoch: u64,
}

pub(super) struct SharedDebounce {
    pub(super) tx: mpsc::UnboundedSender<PathBuf>,
    pub(super) task: JoinHandle<()>,
}

pub(super) struct WasmHmrInner {
    pub(super) ctx: Context,
    pub(super) loader: WasmPluginLoader,
    pub(super) config: HmrConfig,
    pub(super) server_epoch: Arc<str>,
    pub(super) plugins: Mutex<HashMap<PathBuf, WatchedPlugin>>,
    pub(super) reload_lock: AsyncMutex<()>,
    pub(super) events_tx: broadcast::Sender<HmrEventEnvelope>,
    pub(super) shared_events_tx: broadcast::Sender<Arc<SharedHmrEvent>>,
    pub(super) event_state: Mutex<EventReplayState>,
    pub(super) reloaded_count: AtomicU64,
    pub(super) failed_count: AtomicU64,
    pub(super) skipped_count: AtomicU64,
    pub(super) dir_watches: Mutex<Vec<WatchBinding>>,
    pub(super) shared_file_watches: Mutex<SharedFileWatches>,
    pub(super) shared_debounce: Mutex<Option<SharedDebounce>>,
    /// Per-file bindings for non-`file://` virtual watch URLs (such as `mem://`).
    pub(super) file_watches: Mutex<HashMap<PathBuf, WatchBinding>>,
    pub(super) ledger: Mutex<IntegrityLedger>,
}

impl Drop for WasmHmrInner {
    fn drop(&mut self) {
        let dir_watches: Vec<WatchBinding> = {
            let mut guard = self.dir_watches.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for mut binding in dir_watches {
            binding.dispose();
        }

        let shared_dirs: Vec<DirWatchEntry> = {
            let mut guard = self
                .shared_file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.file_parents.clear();
            guard.dirs.drain().map(|(_, entry)| entry).collect()
        };
        for mut entry in shared_dirs {
            entry.dispose();
        }

        let debounce = self
            .shared_debounce
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(d) = debounce {
            d.task.abort();
        }

        let file_watches: Vec<WatchBinding> = {
            let mut guard = self.file_watches.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, binding)| binding).collect()
        };
        for mut binding in file_watches {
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
    pub(super) inner: Arc<WasmHmrInner>,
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
}

static SERVER_EPOCH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn generate_server_epoch() -> Arc<str> {
    let mut entropy = [0u8; 32];
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = SERVER_EPOCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    for (idx, chunk) in entropy.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        idx.hash(&mut hasher);
        nanos.hash(&mut hasher);
        pid.hash(&mut hasher);
        seq.hash(&mut hasher);
        *chunk = hasher.finish().to_le_bytes();
    }
    let digest = blake3_hash(&entropy);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in &digest.as_bytes()[..8] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Arc::from(out)
}

#[doc(hidden)]
pub fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

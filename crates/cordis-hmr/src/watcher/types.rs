use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use cordis_core::integrity::{Blake3Hash, IntegrityLedger};
use cordis_core::{Component, Context, Inject};
use cordis_fs::Watcher;
use cordis_wasm_host::{WasmPluginLoader, WasmPluginManifest, WasmPluginObserver};
use tokio::sync::{Mutex as AsyncMutex, broadcast};
use tokio::task::JoinHandle;

use crate::protocol::{HmrConfig, HmrEventEnvelope};

use super::events::EventReplayState;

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

pub(super) struct WasmHmrInner {
    pub(super) ctx: Context,
    pub(super) loader: WasmPluginLoader,
    pub(super) config: HmrConfig,
    pub(super) plugins: Mutex<HashMap<PathBuf, WatchedPlugin>>,
    pub(super) reload_lock: AsyncMutex<()>,
    pub(super) events_tx: broadcast::Sender<HmrEventEnvelope>,
    pub(super) event_state: Mutex<EventReplayState>,
    pub(super) reloaded_count: AtomicU64,
    pub(super) failed_count: AtomicU64,
    pub(super) skipped_count: AtomicU64,
    pub(super) dir_watches: Mutex<Vec<WatchBinding>>,
    pub(super) file_watches: Mutex<HashMap<PathBuf, WatchBinding>>,
    pub(super) ledger: Mutex<IntegrityLedger>,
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
    pub(super) inner: Arc<WasmHmrInner>,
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
}

pub(super) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

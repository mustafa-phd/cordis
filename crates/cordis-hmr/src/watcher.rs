use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use cordis_core::{Component, Context, FiberSnapshot, Inject};
use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_wasm_host::{WasmPluginLoader, WasmPluginObserver};
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;

use crate::protocol::{
    is_forbidden_native_extension, is_wasm_path, validate_wasm_path, HmrConfig, HmrError,
    HmrStatusResponse, ReloadEvent,
};

/// A registered `.wasm` plugin entry managed by [`WasmHmr`].
#[derive(Clone)]
pub struct WatchedPlugin {
    /// Canonical filesystem path of the `.wasm` artifact.
    pub path: PathBuf,
    /// Currently active `cordis-core` [`Component`] for this plugin.
    pub component: Component,
    /// Capability injection set preserved across hot reloads.
    pub inject: Inject,
    /// Optional observer tracking live handles and `wasmtime::Store` drops.
    pub observer: Option<WasmPluginObserver>,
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

struct WasmHmrInner {
    ctx: Context,
    loader: WasmPluginLoader,
    config: HmrConfig,
    plugins: Mutex<HashMap<PathBuf, WatchedPlugin>>,
    reload_lock: AsyncMutex<()>,
    events_tx: broadcast::Sender<ReloadEvent>,
    reloaded_count: AtomicU64,
    failed_count: AtomicU64,
    skipped_count: AtomicU64,
    watches: Mutex<Vec<WatchBinding>>,
}

impl Drop for WasmHmrInner {
    fn drop(&mut self) {
        let mut watches = self.watches.lock().unwrap_or_else(|e| e.into_inner());
        for binding in watches.iter_mut() {
            binding.dispose();
        }
        watches.clear();
    }
}

/// Native Rust hot-module-replacement manager for sandboxed `.wasm` plugins.
///
/// Watches `.wasm` artifacts via [`cordis_fs::Fs::watch`], debounces rapid writes,
/// serializes reload transactions, compiles candidates with
/// [`WasmPluginLoader::compile_file_async`], and swaps live fibers in place via
/// [`WasmPluginLoader::reload`] (`ComponentRegistry::replace`) with full rollback safety.
#[derive(Clone)]
pub struct WasmHmr {
    inner: Arc<WasmHmrInner>,
}

impl WasmHmr {
    /// Creates a new [`WasmHmr`] instance with explicit [`HmrConfig`].
    pub fn new(ctx: Context, loader: WasmPluginLoader, config: HmrConfig) -> Self {
        let cap = config.event_channel_capacity.max(1);
        let (events_tx, _) = broadcast::channel(cap);
        Self {
            inner: Arc::new(WasmHmrInner {
                ctx,
                loader,
                config,
                plugins: Mutex::new(HashMap::new()),
                reload_lock: AsyncMutex::new(()),
                events_tx,
                reloaded_count: AtomicU64::new(0),
                failed_count: AtomicU64::new(0),
                skipped_count: AtomicU64::new(0),
                watches: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Creates a new [`WasmHmr`] instance with default [`HmrConfig`].
    pub fn with_defaults(ctx: Context, loader: WasmPluginLoader) -> Self {
        Self::new(ctx, loader, HmrConfig::default())
    }

    /// Subscribes to typed [`ReloadEvent`] notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<ReloadEvent> {
        self.inner.events_tx.subscribe()
    }

    /// Registers a live `.wasm` plugin path and its active [`Component`] for automatic hot reload.
    ///
    /// Rejects forbidden native addon extensions (`.node`, `.so`, `.dylib`, `.dll`, `.pyd`, `.sl`)
    /// and non-`.wasm` paths.
    pub fn register(
        &self,
        path: impl AsRef<Path>,
        component: Component,
        inject: Inject,
        observer: Option<WasmPluginObserver>,
    ) -> Result<PathBuf, HmrError> {
        let path = path.as_ref();
        validate_wasm_path(path)?;
        let canonical = canonicalize_best_effort(path);
        let entry = WatchedPlugin {
            path: canonical.clone(),
            component,
            inject,
            observer,
        };
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(canonical.clone(), entry);
        Ok(canonical)
    }

    /// Unregisters a previously watched `.wasm` plugin path.
    pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
        let path = path.as_ref();
        let canonical = canonicalize_best_effort(path);
        let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
        plugins.remove(&canonical).is_some() || plugins.remove(path).is_some()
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

    /// Returns the currently active [`Component`] for `path`, if registered.
    pub fn get_component(&self, path: impl AsRef<Path>) -> Option<Component> {
        let canonical = canonicalize_best_effort(path.as_ref());
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&canonical)
            .map(|entry| entry.component.clone())
    }

    /// Returns the latest [`WasmPluginObserver`] for `path`, if registered with observation enabled.
    pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
        let canonical = canonicalize_best_effort(path.as_ref());
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&canonical)
            .and_then(|entry| entry.observer.clone())
    }

    /// Returns a `postcard`-serializable snapshot of HMR status and counters.
    pub fn status(&self) -> HmrStatusResponse {
        let watched_plugins = self
            .watched_paths()
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        HmrStatusResponse {
            watched_plugins,
            reloaded_count: self.inner.reloaded_count.load(Ordering::Relaxed),
            failed_count: self.inner.failed_count.load(Ordering::Relaxed),
            skipped_count: self.inner.skipped_count.load(Ordering::Relaxed),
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
        self.attach_watch(fs, dir, options)
    }

    /// Watches a single `.wasm` file via [`cordis_fs::Fs::watch`] and spawns a debounced reload task.
    pub fn watch_file(
        &self,
        fs: &Fs,
        file: impl Into<PathInput>,
    ) -> Result<Arc<Watcher>, HmrError> {
        self.attach_watch(fs, file, WatchOptions::default())
    }

    fn attach_watch(
        &self,
        fs: &Fs,
        target: impl Into<PathInput>,
        options: WatchOptions,
    ) -> Result<Arc<Watcher>, HmrError> {
        let watcher = fs.watch(target, options)?;
        let (tx, rx) = mpsc::unbounded_channel::<PathBuf>();
        let weak_for_cb = Arc::downgrade(&self.inner);
        let unsub = watcher.on_change(move |url| {
            if url.scheme() == "file" {
                if let Ok(path) = url.to_file_path() {
                    let _ = tx.send(path);
                    return;
                }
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

        self.inner
            .watches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(WatchBinding {
                watcher: Arc::clone(&watcher),
                unsub: Some(unsub),
                task,
            });
        Ok(watcher)
    }

    /// Reloads a single `.wasm` path inside a serialized reload transaction.
    ///
    /// - Rejects forbidden native addon extensions and non-`.wasm` paths with [`ReloadEvent::Skipped`].
    /// - Reads and compiles asynchronously via [`WasmPluginLoader::compile_file_async`] before
    ///   calling [`WasmPluginLoader::reload`].
    /// - If compilation or `\0asm` validation fails, keeps the running plugin active and emits
    ///   [`ReloadEvent::Failed`].
    pub async fn reload_path(&self, path: impl AsRef<Path>) -> ReloadEvent {
        let _guard = self.inner.reload_lock.lock().await;
        self.reload_path_locked(path.as_ref()).await
    }

    /// Reloads the specified paths (or all registered plugins if `paths` is empty) sequentially
    /// inside a serialized reload transaction.
    pub async fn reload_paths(&self, paths: &[String]) -> Vec<ReloadEvent> {
        let _guard = self.inner.reload_lock.lock().await;
        let targets: Vec<PathBuf> = if paths.is_empty() {
            self.watched_paths()
        } else {
            paths.iter().map(PathBuf::from).collect()
        };
        let mut results = Vec::with_capacity(targets.len());
        for target in targets {
            results.push(self.reload_path_locked(&target).await);
        }
        results
    }

    /// Disposes all active filesystem watchers and aborts background debounce tasks.
    pub fn dispose(&self) {
        let mut watches = self.inner.watches.lock().unwrap_or_else(|e| e.into_inner());
        for binding in watches.iter_mut() {
            binding.dispose();
        }
        watches.clear();
    }

    async fn reload_path_locked(&self, raw_path: &Path) -> ReloadEvent {
        let display_path = raw_path.to_string_lossy().into_owned();
        if is_forbidden_native_extension(&display_path) {
            return self.emit_event(ReloadEvent::Skipped {
                path: display_path,
                reason: "forbidden native addon extension rejected".to_owned(),
            });
        }
        if !is_wasm_path(&display_path) {
            return self.emit_event(ReloadEvent::Skipped {
                path: display_path,
                reason: "non-.wasm file ignored".to_owned(),
            });
        }

        let canonical = canonicalize_best_effort(raw_path);
        let canonical_str = canonical.to_string_lossy().into_owned();

        let existing = {
            let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            plugins
                .get(&canonical)
                .or_else(|| plugins.get(raw_path))
                .cloned()
        };

        let Some(entry) = existing else {
            return self.emit_event(ReloadEvent::Skipped {
                path: canonical_str,
                reason: "plugin path is not registered".to_owned(),
            });
        };

        // Compile asynchronously BEFORE touching the live component for rollback safety.
        let compiled = match self.inner.loader.compile_file_async(&entry.path).await {
            Ok(compiled) => compiled,
            Err(err) => {
                return self.emit_event(ReloadEvent::Failed {
                    path: canonical_str,
                    error: err.to_string(),
                });
            }
        };

        let plugin_name = compiled.name().to_owned();
        // Create a fresh observer for the new generation so the previous generation's
        // StoreDropTracker deterministically reaches `all_dropped() == true`.
        let next_observer = entry.observer.as_ref().map(|_| WasmPluginObserver::new());

        let (new_component, replaced_fibers) = self.inner.loader.reload(
            &self.inner.ctx.components(),
            &entry.component,
            compiled,
            entry.inject.clone(),
            next_observer.clone(),
        );

        let mut settle_failures: Vec<String> = Vec::new();
        for fiber in &replaced_fibers {
            match fiber.settle().await {
                FiberSnapshot::Active => {}
                FiberSnapshot::Failed { reason } => {
                    settle_failures.push(format!(
                        "fiber #{} failed to settle after reload: {reason}",
                        fiber.id()
                    ));
                }
                FiberSnapshot::Pending { missing } => {
                    settle_failures.push(format!(
                        "fiber #{} remained pending after reload (missing: {})",
                        fiber.id(),
                        missing.join(", ")
                    ));
                }
                FiberSnapshot::Disposed => {
                    settle_failures
                        .push(format!("fiber #{} was disposed during reload", fiber.id()));
                }
                other => {
                    settle_failures.push(format!(
                        "fiber #{} settled to unexpected state: {other:?}",
                        fiber.id()
                    ));
                }
            }
        }

        if !settle_failures.is_empty() {
            // Transactional rollback: restore the previous working component and settle
            // all restored fibers without updating the registered slot state.
            let restored_fibers = self
                .inner
                .ctx
                .components()
                .replace(&new_component, entry.component.clone());
            for fiber in &restored_fibers {
                let _ = fiber.settle().await;
            }
            return self.emit_event(ReloadEvent::Failed {
                path: canonical_str,
                error: settle_failures.join("; "),
            });
        }

        {
            let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = plugins.get_mut(&entry.path) {
                slot.component = new_component;
                slot.observer = next_observer;
            }
        }

        self.emit_event(ReloadEvent::Reloaded {
            path: canonical_str,
            plugin_name,
            replaced_fibers: replaced_fibers.len(),
        })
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
        }
        let _ = self.inner.events_tx.send(event.clone());
        event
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

        let timer = tokio::time::sleep(debounce);
        tokio::pin!(timer);

        loop {
            tokio::select! {
                maybe_path = rx.recv() => {
                    match maybe_path {
                        Some(path) => {
                            if hmr.strong_count() == 0 {
                                return;
                            }
                            pending.insert(path);
                            timer.as_mut().reset(tokio::time::Instant::now() + debounce);
                        }
                        None => {
                            // Channel closed; flush any pending paths before exiting.
                            let _ = flush_pending(&hmr, &mut pending).await;
                            return;
                        }
                    }
                }
                () = &mut timer => {
                    if !flush_pending(&hmr, &mut pending).await {
                        return;
                    }
                    break;
                }
            }
        }
    }
}

async fn flush_pending(hmr: &Weak<WasmHmrInner>, pending: &mut HashSet<PathBuf>) -> bool {
    let Some(inner) = hmr.upgrade() else {
        pending.clear();
        return false;
    };
    let handle = WasmHmr { inner };
    let mut batch: Vec<PathBuf> = pending.drain().collect();
    batch.sort();
    for path in batch {
        let _ = handle.reload_path(&path).await;
    }
    true
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

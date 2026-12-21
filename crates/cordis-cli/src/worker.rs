use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cordis_core::integrity::{Blake3Hash, IntegrityLedger};
use cordis_core::{Component, Context, Fiber, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::local::LocalFs;
use cordis_fs::{Fs, FsProvider, MountGuard, PathInput, WatchOptions, Watcher};
use cordis_include::{Include, IncludeConfig};
use cordis_logger::Logger;
use cordis_wasm_host::{
    ServerRouteRegistry, WasmFsScope, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest,
    WasmPluginObserver, WasmSignatureEnvelope, WasmTrustPolicy,
};
use futures_util::future::join_all;
use futures_util::stream::{self, StreamExt};
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use url::Url;

use crate::builtin_registry::{
    BuiltinServiceContext, WasmRpcBridges, build_builtin_components, register_wasm_rpc_bridges,
};
use crate::config::{
    SignalKind, WorkerConfig, find_wasm_sidecar_manifest, load_wasm_manifest_file,
};
use crate::ipc::async_io::{into_message_stream, read_frame, write_frame};
use crate::ipc::{
    DEFAULT_MAX_FRAME_SIZE, ExitPayload, HeartbeatPayload, IpcError, IpcMessage, StartPayload,
};
use crate::runtime::{build_logger, now_epoch_ms};

const WATCH_DEBOUNCE: Duration = Duration::from_millis(40);

/// Metadata for a `.wasm` plugin explicitly preloaded via `WorkerConfig::wasm_plugins` (`--wasm`).
#[derive(Clone)]
pub struct PreloadedWasmPlugin {
    /// Canonical filesystem path of the preloaded `.wasm` artifact.
    pub path: PathBuf,
    /// Active `cordis-core` [`Component`] backing the preloaded fiber.
    pub component: Component,
    /// Host service capabilities injected into this preloaded plugin and preserved across reloads.
    pub inject: Inject,
    /// Per-plugin [`WasmPluginManifest`] enforced on load and preserved across `--watch` reloads.
    pub manifest: Arc<WasmPluginManifest>,
    /// Observer exposing the live `WasmPluginHandle` and `StoreDropTracker`.
    pub observer: WasmPluginObserver,
    /// Fiber owning the preloaded plugin instance on the root [`Context`].
    pub fiber: Fiber,
}

/// Watched `.wasm` plugin state keyed by canonical path in O(1) `HashMap` inside [`NativeRuntime`].
pub struct WatchedWasmEntry {
    /// Canonical filesystem path of the watched `.wasm` artifact.
    pub path: PathBuf,
    /// Currently active `cordis-core` [`Component`] for this plugin.
    pub component: Component,
    /// Per-plugin [`WasmPluginManifest`] preserved across every `--watch` hot reload.
    pub manifest: Arc<WasmPluginManifest>,
    /// Observer exposing the live `WasmPluginHandle` and `StoreDropTracker`.
    pub observer: WasmPluginObserver,
    watcher: Arc<Watcher>,
    unsub: Option<Box<dyn FnOnce() + Send>>,
}

impl WatchedWasmEntry {
    fn dispose(&mut self) {
        if let Some(unsub) = self.unsub.take() {
            unsub();
        }
        self.watcher.dispose();
    }
}

struct WasmReloadOutcome {
    entry_path: PathBuf,
    reloaded: Option<(Component, WasmPluginObserver)>,
}

/// Live native Rust Cordis runtime shared by both `run_in_process` and `run_supervised_worker`.
pub struct NativeRuntime {
    ctx: Context,
    fs: Fs,
    _fs_mount: MountGuard,
    _rpc_bridges: WasmRpcBridges,
    loader: WasmPluginLoader,
    include: Include,
    preloaded: Vec<PreloadedWasmPlugin>,
    preloaded_paths: HashSet<PathBuf>,
    watched_wasm: HashMap<PathBuf, WatchedWasmEntry>,
    wasm_change_tx: Option<mpsc::UnboundedSender<PathBuf>>,
    wasm_change_rx: Option<mpsc::UnboundedReceiver<PathBuf>>,
    pending_wasm_reloads: HashSet<PathBuf>,
    wasm_debounce_deadline: Option<tokio::time::Instant>,
    in_flight_wasm_reload: Option<tokio::task::JoinHandle<WasmReloadOutcome>>,
    wasm_reload_count: u64,
    config_watcher: Option<Arc<Watcher>>,
    config_watch_unsub: Option<Box<dyn FnOnce() + Send>>,
    config_change_rx: Option<mpsc::UnboundedReceiver<()>>,
    synced_include_components: HashMap<PathBuf, u64>,
}

impl NativeRuntime {
    /// Boots the native Cordis runtime (`Context`, `Fs` + `LocalFs`, `WasmPluginLoader` with
    /// workspace-scoped `WasmFsScope`, preloaded `--wasm` plugins, `Include::start_with_wasm_loader`
    /// + `Include::settle`, and optional `--watch` config & `.wasm` file watchers).
    pub async fn boot(config: &WorkerConfig, logger: &Logger) -> Result<Self, IpcError> {
        // Fail fast on forbidden native addons (.node/.so/.dylib/.dll/.pyd/.sl) or non-.wasm paths.
        config
            .validate_plugins()
            .map_err(|err| io_err(std::io::ErrorKind::InvalidInput, err.to_string()))?;

        let workspace_root_url = resolve_base_url(config.base_url.as_deref())?;
        let fs = Fs::with_base_url(workspace_root_url.clone()).map_err(|err| {
            io_err(
                std::io::ErrorKind::InvalidInput,
                format!("failed to initialize Fs with base URL {workspace_root_url}: {err}"),
            )
        })?;
        let workspace_root_url = fs.base_url().cloned().unwrap_or(workspace_root_url);
        let fs_mount = fs
            .mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>)
            .map_err(|err| {
                io_err(
                    std::io::ErrorKind::Other,
                    format!("failed to mount LocalFs at file:///: {err}"),
                )
            })?;

        let workspace_root_dir = workspace_root_url.to_file_path().ok();
        let ctx = Context::new();
        let fs_scope = WasmFsScope::new(fs.clone(), workspace_root_url).map_err(|err| {
            io_err(
                std::io::ErrorKind::InvalidInput,
                format!("failed to initialize WasmFsScope: {err}"),
            )
        })?;
        let trust_store = crate::integrity_cli::load_trust_store_from_paths(
            &config.trust_keys,
            workspace_root_dir.as_deref(),
        )
        .map_err(|err| io_err(std::io::ErrorKind::InvalidInput, err))?;
        let trust_policy = if config.allow_unsigned_wasm {
            logger.warn(vec![
                "--allow-unsigned-wasm enabled: unsigned .wasm plugins are permitted (development mode only)"
                    .into(),
            ]);
            WasmTrustPolicy::AllowUnsigned
        } else {
            WasmTrustPolicy::Strict
        };
        let loader = WasmPluginLoader::with_defaults()
            .map_err(|err| {
                io_err(
                    std::io::ErrorKind::Other,
                    format!("failed to initialize WasmPluginLoader: {err}"),
                )
            })?
            .with_fs_scope(fs_scope)
            .with_trust_store(trust_store)
            .with_trust_policy(trust_policy);

        // Register binary postcard WASM RPC host bridges on the root Context.
        let server_route_registry = ServerRouteRegistry::new();
        let rpc_bridges = register_wasm_rpc_bridges(
            &ctx,
            logger,
            &config.env_allow,
            &config.wasm_inject,
            server_route_registry.clone(),
        )
        .map_err(|err| {
            io_err(
                std::io::ErrorKind::Other,
                format!("failed to register WASM RPC bridges: {err}"),
            )
        })?;

        // Preload explicit `--wasm` plugins: resolve and validate all manifests BEFORE
        // compiling or spawning the first plugin (fail-fast).
        let mut resolved_specs = Vec::with_capacity(config.wasm_plugins.len());
        for (idx, specifier) in config.wasm_plugins.iter().enumerate() {
            let resolved = resolve_wasm_plugin_path(specifier, workspace_root_dir.as_deref())
                .inspect_err(|_| {
                    rpc_bridges.dispose();
                })?;
            let explicit_manifest = config.wasm_manifests.get(idx).map(String::as_str);
            let manifest = resolve_preload_manifest(
                specifier,
                &resolved,
                explicit_manifest,
                &config.wasm_inject,
                workspace_root_dir.as_deref(),
            )
            .inspect_err(|_| {
                rpc_bridges.dispose();
            })?;
            loader
                .resolve_manifest_limits(&manifest)
                .and_then(|_| loader.resolve_manifest_fs_scope(&manifest))
                .map_err(|err| {
                    rpc_bridges.dispose();
                    io_err(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid manifest for --wasm plugin {specifier:?}: {err}"),
                    )
                })?;
            resolved_specs.push((idx, specifier.clone(), resolved, Arc::new(manifest)));
        }

        struct CompiledPreload {
            idx: usize,
            specifier: String,
            manifest: Arc<WasmPluginManifest>,
            outcome: Result<(PathBuf, cordis_wasm_host::CompiledWasmPlugin), IpcError>,
        }

        let concurrency = boot_concurrency();
        let mut compiled_results: Vec<CompiledPreload> = stream::iter(resolved_specs)
            .map(|(idx, specifier, resolved, manifest)| {
                let loader = loader.clone();
                async move {
                    let canonical = tokio::fs::canonicalize(&resolved)
                        .await
                        .unwrap_or_else(|_| resolved.clone());
                    let res = loader
                        .compile_file_with_manifest_async(&resolved, &manifest)
                        .await
                        .map_err(|err| {
                            io_err(
                                std::io::ErrorKind::InvalidInput,
                                format!("failed to compile --wasm plugin {specifier:?}: {err}"),
                            )
                        });
                    CompiledPreload {
                        idx,
                        specifier,
                        manifest,
                        outcome: res.map(|compiled| (canonical, compiled)),
                    }
                }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;

        compiled_results.sort_by_key(|item| item.idx);

        let mut preloaded = Vec::with_capacity(compiled_results.len());
        let mut preloaded_specs = Vec::with_capacity(compiled_results.len());
        for CompiledPreload {
            specifier,
            manifest,
            outcome,
            ..
        } in compiled_results
        {
            let (canonical, compiled) = match outcome {
                Ok(pair) => pair,
                Err(err) => {
                    dispose_preloaded_and_root(&preloaded, &ctx).await;
                    rpc_bridges.dispose();
                    return Err(err);
                }
            };
            let observer = WasmPluginObserver::new();
            let component = match loader.into_component_with_manifest(
                compiled,
                &manifest,
                Some(observer.clone()),
            ) {
                Ok(comp) => comp,
                Err(err) => {
                    dispose_preloaded_and_root(&preloaded, &ctx).await;
                    rpc_bridges.dispose();
                    return Err(io_err(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid manifest for --wasm plugin {specifier:?}: {err}"),
                    ));
                }
            };
            let inject = manifest.to_inject();
            let fiber = match ctx.use_component_with(
                component.clone(),
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            ) {
                Ok(fiber) => fiber,
                Err(err) => {
                    dispose_preloaded_and_root(&preloaded, &ctx).await;
                    rpc_bridges.dispose();
                    return Err(io_err(
                        std::io::ErrorKind::Other,
                        format!("failed to spawn --wasm plugin {specifier:?}: {err}"),
                    ));
                }
            };
            preloaded.push(PreloadedWasmPlugin {
                path: canonical,
                component,
                inject,
                manifest,
                observer,
                fiber,
            });
            preloaded_specs.push(specifier);
        }

        // Settle all spawned preloaded fibers concurrently while checking failures in CLI order.
        let settle_snapshots = join_all(preloaded.iter().map(|p| p.fiber.settle())).await;
        for (specifier, snapshot) in preloaded_specs.iter().zip(settle_snapshots) {
            if let FiberSnapshot::Failed { reason } = snapshot {
                dispose_preloaded_and_root(&preloaded, &ctx).await;
                rpc_bridges.dispose();
                return Err(io_err(
                    std::io::ErrorKind::Other,
                    format!("--wasm plugin {specifier:?} failed during init: {reason}"),
                ));
            }
        }

        let builtin_components = build_builtin_components(BuiltinServiceContext {
            fs: fs.clone(),
            loader: loader.clone(),
            logger: logger.clone(),
            base_dir: workspace_root_dir,
            server_route_registry,
        });

        // Load declarative configuration via Include with `watch: false` so NativeRuntime
        // owns the sole debounced config watcher without duplicate refreshes.
        let include = match Include::start_with_wasm_loader(
            ctx.clone(),
            fs.clone(),
            IncludeConfig {
                path: config.path.clone(),
                initial: None,
                patches: Vec::new(),
                watch: false,
            },
            builtin_components,
            loader.clone(),
            None,
        )
        .await
        {
            Ok(inc) => inc,
            Err(err) => {
                dispose_preloaded_and_root(&preloaded, &ctx).await;
                rpc_bridges.dispose();
                let detail = err.to_string();
                let kind = classify_io_error_kind(&detail, std::io::ErrorKind::InvalidInput);
                return Err(io_err(
                    kind,
                    format!("failed to load config {:?}: {detail}", config.path),
                ));
            }
        };

        if let Err(err) = include.settle().await {
            let _ = include.dispose().await;
            dispose_preloaded_and_root(&preloaded, &ctx).await;
            rpc_bridges.dispose();
            let detail = err.to_string();
            let kind = classify_io_error_kind(&detail, std::io::ErrorKind::InvalidInput);
            return Err(io_err(
                kind,
                format!("failed to settle config {:?}: {detail}", config.path),
            ));
        }

        let preloaded_paths: HashSet<PathBuf> = preloaded.iter().map(|p| p.path.clone()).collect();

        let mut runtime = Self {
            ctx,
            fs: fs.clone(),
            _fs_mount: fs_mount,
            _rpc_bridges: rpc_bridges,
            loader,
            include,
            preloaded,
            preloaded_paths,
            watched_wasm: HashMap::new(),
            wasm_change_tx: None,
            wasm_change_rx: None,
            pending_wasm_reloads: HashSet::new(),
            wasm_debounce_deadline: None,
            in_flight_wasm_reload: None,
            wasm_reload_count: 0,
            config_watcher: None,
            config_watch_unsub: None,
            config_change_rx: None,
            synced_include_components: HashMap::new(),
        };

        if config.watch {
            let (cfg_tx, cfg_rx) = mpsc::unbounded_channel();
            let (wasm_tx, wasm_rx) = mpsc::unbounded_channel();
            let cfg_watcher = match fs.watch(
                PathInput::from(runtime.include.url().clone()),
                WatchOptions::default(),
            ) {
                Ok(w) => w,
                Err(err) => {
                    runtime.shutdown().await;
                    return Err(io_err(
                        std::io::ErrorKind::Other,
                        format!("failed to watch config file: {err}"),
                    ));
                }
            };
            let cfg_unsub = cfg_watcher.on_change(move |_changed_url| {
                let _ = cfg_tx.send(());
            });

            runtime.config_watcher = Some(cfg_watcher);
            runtime.config_watch_unsub = Some(cfg_unsub);
            runtime.config_change_rx = Some(cfg_rx);
            runtime.wasm_change_tx = Some(wasm_tx);
            runtime.wasm_change_rx = Some(wasm_rx);

            runtime.register_preloaded_wasm_watches(logger);
            runtime.sync_declarative_wasm_watches(logger);
        }

        Ok(runtime)
    }

    /// Returns the root [`Context`] for this runtime.
    pub fn ctx(&self) -> &Context {
        &self.ctx
    }

    /// Returns the mounted [`Fs`] service for this runtime.
    pub fn fs(&self) -> &Fs {
        &self.fs
    }

    /// Returns the active [`Include`] instance managing the entry config file.
    pub fn include(&self) -> &Include {
        &self.include
    }

    /// Returns metadata for all explicitly preloaded `--wasm` plugins.
    pub fn preloaded_plugins(&self) -> &[PreloadedWasmPlugin] {
        &self.preloaded
    }

    /// Returns the number of successful in-place `.wasm` hot reloads performed by this runtime.
    pub fn wasm_reload_count(&self) -> u64 {
        self.wasm_reload_count
    }

    /// Returns the latest [`WasmPluginObserver`] for a watched `.wasm` plugin path, if tracked.
    pub fn latest_wasm_observer(&self, path: &Path) -> Option<WasmPluginObserver> {
        if let Some(entry) = self.watched_wasm.get(path) {
            return Some(entry.observer.clone());
        }
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.watched_wasm
            .get(&canonical)
            .map(|entry| entry.observer.clone())
    }

    /// Returns the stored [`WasmPluginManifest`] for a watched `.wasm` plugin path, if tracked.
    pub fn watched_wasm_manifest(&self, path: &Path) -> Option<Arc<WasmPluginManifest>> {
        if let Some(entry) = self.watched_wasm.get(path) {
            return Some(Arc::clone(&entry.manifest));
        }
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.watched_wasm
            .get(&canonical)
            .map(|entry| Arc::clone(&entry.manifest))
    }

    /// Returns the number of currently watched `.wasm` plugin paths.
    pub fn watched_wasm_count(&self) -> usize {
        self.watched_wasm.len()
    }

    /// Returns a cloned snapshot of the WASM loader's BLAKE3 [`IntegrityLedger`].
    pub fn wasm_ledger_snapshot(&self) -> IntegrityLedger {
        self.loader.ledger_snapshot()
    }

    /// Returns the current head hash of the WASM loader's [`IntegrityLedger`] in O(1) time.
    pub fn wasm_ledger_head(&self) -> Blake3Hash {
        self.loader.ledger_head()
    }

    /// Verifies the WASM loader, declarative `Include`, and `WasmPluginTable` integrity ledgers.
    pub fn verify_ledgers(&self) -> Result<(), String> {
        self.loader
            .verify_ledger()
            .map_err(|err| format!("wasm loader ledger verification failed: {err}"))?;
        self.include
            .verify_ledger()
            .map_err(|err| format!("include config ledger verification failed: {err}"))?;
        self.include
            .wasm_plugins()
            .verify_ledger()
            .map_err(|err| format!("wasm plugin table ledger verification failed: {err}"))?;
        Ok(())
    }

    /// Drives one watch event (either a config file edit or a `.wasm` hot-reload event).
    ///
    /// Resolves only when a watch event is available; pends forever when watching is disabled.
    /// Cancel-safe across `tokio::select!` polls: pending debounced `.wasm` reload paths,
    /// their debounce deadline, and any in-flight Cranelift reload task live on `self` so
    /// cancelling mid-debounce or mid-compile never drops a reload.
    pub async fn next_watch_event(&mut self, logger: &Logger) {
        loop {
            tokio::select! {
                maybe_cfg = async {
                    match self.config_change_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if self.config_change_rx.is_some() => {
                    if maybe_cfg.is_some() {
                        self.handle_config_change(logger).await;
                        return;
                    }
                    self.config_change_rx = None;
                }
                maybe_wasm = async {
                    match self.wasm_change_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if self.wasm_change_rx.is_some() => {
                    if let Some(path) = maybe_wasm {
                        self.pending_wasm_reloads.insert(path);
                        self.wasm_debounce_deadline =
                            Some(tokio::time::Instant::now() + WATCH_DEBOUNCE);
                    } else {
                        self.wasm_change_rx = None;
                        if self.in_flight_wasm_reload.is_none() && !self.pending_wasm_reloads.is_empty() {
                            self.wasm_debounce_deadline = None;
                            self.start_next_pending_wasm_reload(logger);
                        }
                    }
                }
                () = async {
                    match self.wasm_debounce_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                }, if self.wasm_debounce_deadline.is_some() && self.in_flight_wasm_reload.is_none() => {
                    self.wasm_debounce_deadline = None;
                    if !self.start_next_pending_wasm_reload(logger) {
                        return;
                    }
                }
                res = async {
                    match self.in_flight_wasm_reload.as_mut() {
                        Some(handle) => handle.await,
                        None => std::future::pending().await,
                    }
                }, if self.in_flight_wasm_reload.is_some() => {
                    self.in_flight_wasm_reload = None;
                    if let Ok(outcome) = res {
                        self.apply_wasm_reload_outcome(outcome);
                    }
                    if !self.pending_wasm_reloads.is_empty() && self.wasm_debounce_deadline.is_none() {
                        self.start_next_pending_wasm_reload(logger);
                    }
                    return;
                }
            }
        }
    }

    fn start_next_pending_wasm_reload(&mut self, logger: &Logger) -> bool {
        let mut paths: Vec<PathBuf> = self.pending_wasm_reloads.iter().cloned().collect();
        paths.sort();
        for path in paths {
            self.pending_wasm_reloads.remove(&path);
            let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            let Some((entry_path, old_component, manifest)) = self
                .watched_wasm
                .get(&canonical)
                .or_else(|| self.watched_wasm.get(&path))
                .map(|entry| {
                    (
                        entry.path.clone(),
                        entry.component.clone(),
                        Arc::clone(&entry.manifest),
                    )
                })
            else {
                continue;
            };
            let loader = self.loader.clone();
            let components = self.ctx.components();
            let logger_clone = logger.clone();
            self.in_flight_wasm_reload = Some(tokio::spawn(async move {
                execute_wasm_reload(
                    loader,
                    components,
                    entry_path,
                    old_component,
                    manifest,
                    logger_clone,
                )
                .await
            }));
            return true;
        }
        false
    }

    fn apply_wasm_reload_outcome(&mut self, outcome: WasmReloadOutcome) -> bool {
        if let Some((new_component, next_observer)) = outcome.reloaded {
            if let Some(slot) = self.watched_wasm.get_mut(&outcome.entry_path) {
                slot.component = new_component;
                slot.observer = next_observer;
            }
            self.wasm_reload_count += 1;
            true
        } else {
            false
        }
    }

    /// Hot-reloads a watched `.wasm` plugin in place while preserving its stored
    /// [`WasmPluginManifest`] (`inject`, `allowed_events`, `fs_scope`, clamped `limits`,
    /// and integrity pins) via [`WasmPluginLoader::reload_with_manifest`].
    ///
    /// If compilation, SHA-256/signature verification, or fiber settlement fails, the
    /// previous live component remains active and untouched.
    pub async fn reload_wasm_path(&mut self, path: &Path, logger: &Logger) -> bool {
        let canonical = tokio::fs::canonicalize(path)
            .await
            .unwrap_or_else(|_| path.to_path_buf());

        let Some((entry_path, old_component, manifest)) = self
            .watched_wasm
            .get(&canonical)
            .or_else(|| self.watched_wasm.get(path))
            .map(|entry| {
                (
                    entry.path.clone(),
                    entry.component.clone(),
                    Arc::clone(&entry.manifest),
                )
            })
        else {
            return false;
        };

        let outcome = execute_wasm_reload(
            self.loader.clone(),
            self.ctx.components(),
            entry_path,
            old_component,
            manifest,
            logger.clone(),
        )
        .await;
        self.apply_wasm_reload_outcome(outcome)
    }

    /// Coalesces rapid config file notifications, drives `Include::flush` + `Include::settle`,
    /// and watches any newly declared `.wasm` plugins.
    async fn handle_config_change(&mut self, logger: &Logger) {
        if let Some(rx) = self.config_change_rx.as_mut() {
            let timer = tokio::time::sleep(WATCH_DEBOUNCE);
            tokio::pin!(timer);
            loop {
                tokio::select! {
                    maybe_evt = rx.recv() => {
                        if maybe_evt.is_none() {
                            break;
                        }
                        timer.as_mut().reset(tokio::time::Instant::now() + WATCH_DEBOUNCE);
                    }
                    () = &mut timer => break,
                }
            }
        }

        let flush_res = if self.include.has_pending_read() {
            self.include.flush().await
        } else {
            self.include.refresh().await
        };
        if let Err(err) = flush_res {
            logger.warn(vec![
                format!("config reload failed for {}: {err}", self.include.url()).into(),
            ]);
            return;
        }
        if let Err(err) = self.include.settle().await {
            logger.warn(vec![
                format!("config settle failed for {}: {err}", self.include.url()).into(),
            ]);
            return;
        }

        logger.info(vec![
            format!("reloaded config {}", self.include.url()).into(),
        ]);
        self.sync_declarative_wasm_watches(logger);
    }

    fn register_preloaded_wasm_watches(&mut self, logger: &Logger) {
        let entries: Vec<(
            PathBuf,
            Component,
            Arc<WasmPluginManifest>,
            WasmPluginObserver,
        )> = self
            .preloaded
            .iter()
            .map(|plugin| {
                (
                    plugin.path.clone(),
                    plugin.component.clone(),
                    Arc::clone(&plugin.manifest),
                    plugin.observer.clone(),
                )
            })
            .collect();
        for (path, component, manifest, observer) in entries {
            self.watch_wasm_plugin(&path, component, manifest, observer, logger);
        }
    }

    fn sync_declarative_wasm_watches(&mut self, logger: &Logger) {
        let active = self.include.wasm_plugins().all();
        let mut active_paths: HashSet<PathBuf> = HashSet::with_capacity(active.len());

        for plugin in active {
            active_paths.insert(plugin.path.clone());
            let comp_id = plugin.component.id();
            let needs_update = self
                .synced_include_components
                .get(&plugin.path)
                .is_none_or(|&prev_id| prev_id != comp_id);
            if needs_update {
                self.watch_wasm_plugin(
                    &plugin.path,
                    plugin.component,
                    plugin.manifest,
                    plugin.observer,
                    logger,
                );
                self.synced_include_components.insert(plugin.path, comp_id);
            }
        }

        // Prune removed declarative plugins that are not preloaded and dispose their watchers in O(1).
        let removed: Vec<PathBuf> = self
            .synced_include_components
            .keys()
            .filter(|path| !active_paths.contains(*path) && !self.preloaded_paths.contains(*path))
            .cloned()
            .collect();
        for path in removed {
            self.synced_include_components.remove(&path);
            if let Some(mut entry) = self.watched_wasm.remove(&path) {
                entry.dispose();
            }
        }
    }

    fn watch_wasm_plugin(
        &mut self,
        canonical_path: &Path,
        component: Component,
        manifest: Arc<WasmPluginManifest>,
        observer: WasmPluginObserver,
        logger: &Logger,
    ) {
        if let Some(existing) = self.watched_wasm.get_mut(canonical_path) {
            existing.component = component;
            existing.manifest = manifest;
            existing.observer = observer;
            return;
        }

        let Some(tx) = self.wasm_change_tx.as_ref().cloned() else {
            return;
        };
        let watch_target = canonical_path.parent().unwrap_or(canonical_path);
        let watch_input = match Url::from_file_path(watch_target) {
            Ok(url) => PathInput::from(url),
            Err(()) => PathInput::from(watch_target.to_string_lossy().into_owned()),
        };
        let watcher = match self.fs.watch(watch_input, WatchOptions::default()) {
            Ok(w) => w,
            Err(err) => {
                logger.warn(vec![
                    format!(
                        "failed to watch wasm plugin {}: {err}",
                        canonical_path.display()
                    )
                    .into(),
                ]);
                return;
            }
        };
        let watched_path = canonical_path.to_path_buf();
        let watched_sig_path = WasmSignatureEnvelope::sidecar_path_for(canonical_path);
        let watched_name = canonical_path
            .file_name()
            .map(std::ffi::OsStr::to_os_string);
        let watched_sig_name = watched_sig_path
            .file_name()
            .map(std::ffi::OsStr::to_os_string);
        let unsub = watcher.on_change(move |changed_url| {
            let matches = changed_url.to_file_path().ok().is_some_and(|changed| {
                changed == watched_path
                    || changed == watched_sig_path
                    || (watched_name.is_some() && changed.file_name() == watched_name.as_deref())
                    || (watched_sig_name.is_some()
                        && changed.file_name() == watched_sig_name.as_deref())
            });
            if matches {
                let _ = tx.send(watched_path.clone());
            }
        });

        self.watched_wasm.insert(
            canonical_path.to_path_buf(),
            WatchedWasmEntry {
                path: canonical_path.to_path_buf(),
                component,
                manifest,
                observer,
                watcher,
                unsub: Some(unsub),
            },
        );
    }

    /// Cleanly disposes all watchers, `Include`, preloaded fibers, and root `Context`
    /// fibers so all Wasmtime `Store` instances drop deterministically before process exit.
    pub async fn shutdown(mut self) {
        if let Some(unsub) = self.config_watch_unsub.take() {
            unsub();
        }
        if let Some(watcher) = self.config_watcher.take() {
            watcher.dispose();
        }
        self.config_change_rx = None;
        self.wasm_change_tx = None;
        self.wasm_change_rx = None;
        self.pending_wasm_reloads.clear();
        self.wasm_debounce_deadline = None;
        if let Some(handle) = self.in_flight_wasm_reload.take() {
            handle.abort();
        }
        for (_, mut entry) in self.watched_wasm.drain() {
            entry.dispose();
        }
        let _ = self.include.dispose().await;
        dispose_preloaded_and_root(&self.preloaded, &self.ctx).await;
        self._rpc_bridges.dispose();
    }
}

async fn execute_wasm_reload(
    loader: WasmPluginLoader,
    components: cordis_core::ComponentRegistry,
    entry_path: PathBuf,
    old_component: Component,
    manifest: Arc<WasmPluginManifest>,
    logger: Logger,
) -> WasmReloadOutcome {
    let compiled = match loader
        .compile_file_with_manifest_async(&entry_path, &manifest)
        .await
    {
        Ok(compiled) => compiled,
        Err(err) => {
            logger.warn(vec![
                format!(
                    "failed to hot-reload wasm plugin {}: {err}",
                    entry_path.display()
                )
                .into(),
            ]);
            return WasmReloadOutcome {
                entry_path,
                reloaded: None,
            };
        }
    };

    let plugin_name = compiled.name().to_owned();
    let next_observer = WasmPluginObserver::new();
    let (new_component, replaced_fibers) = match loader.reload_with_manifest(
        &components,
        &old_component,
        compiled,
        &manifest,
        Some(next_observer.clone()),
    ) {
        Ok(pair) => pair,
        Err(err) => {
            logger.warn(vec![
                format!(
                    "failed to hot-reload wasm plugin {}: {err}",
                    entry_path.display()
                )
                .into(),
            ]);
            return WasmReloadOutcome {
                entry_path,
                reloaded: None,
            };
        }
    };

    let snapshots = join_all(replaced_fibers.iter().map(|fiber| fiber.settle())).await;
    let mut settle_failures: Vec<String> = Vec::new();
    for (fiber, snapshot) in replaced_fibers.iter().zip(snapshots) {
        match snapshot {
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
                settle_failures.push(format!("fiber #{} was disposed during reload", fiber.id()));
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
        let restored = components.replace(&new_component, old_component);
        let _ = join_all(restored.iter().map(|fiber| fiber.settle())).await;
        logger.warn(vec![
            format!(
                "failed to hot-reload wasm plugin {}: {}",
                entry_path.display(),
                settle_failures.join("; ")
            )
            .into(),
        ]);
        return WasmReloadOutcome {
            entry_path,
            reloaded: None,
        };
    }

    logger.info(vec![
        format!(
            "hot-reloaded wasm plugin {plugin_name} ({}, replaced {} fiber(s))",
            entry_path.display(),
            replaced_fibers.len()
        )
        .into(),
    ]);
    WasmReloadOutcome {
        entry_path,
        reloaded: Some((new_component, next_observer)),
    }
}

/// Runs a Cordis application directly in the current process (`cordis run --in-process`),
/// booting the native runtime and waiting until `SIGINT` or `SIGTERM`.
pub async fn run_in_process(config: WorkerConfig) -> Result<i32, IpcError> {
    let logger_service = build_logger(config.log_level.as_deref());
    let logger = logger_service.logger("app");
    logger.info(vec![
        format!("starting cordis in-process (path: {})", config.path).into(),
    ]);

    let mut runtime = NativeRuntime::boot(&config, &logger).await?;
    logger.info(vec![
        format!(
            "cordis runtime ready (config: {}, watch: {})",
            runtime.include().url(),
            config.watch
        )
        .into(),
    ]);

    loop {
        tokio::select! {
            sig = wait_for_termination_signal() => {
                logger.info(vec![format!("shutting down cordis in-process ({sig})").into()]);
                break;
            }
            () = runtime.next_watch_event(&logger), if config.watch => {}
        }
    }

    runtime.shutdown().await;
    Ok(0)
}

/// Runs a supervised Cordis worker connected to the supervisor's Unix domain socket.
///
/// Protocol:
/// 1. Connect to `socket_path` and read `IpcMessage::ConfigBootstrap`.
/// 2. Boot the native runtime (`Context`, `LocalFs`, `WasmPluginLoader`, preloaded `--wasm`
///    plugins, `Include::start_with_wasm_loader` + `Include::settle`), failing fast before
///    emitting `IpcMessage::Start`.
/// 3. Emit `IpcMessage::Start`.
/// 4. Drive optional `--watch` hot reloads and periodic `IpcMessage::Heartbeat` frames.
/// 5. Gracefully dispose `Include` and root `Context` fibers on `IpcMessage::Exit`, parent
///    disconnect (EOF), or OS signal.
pub async fn run_supervised_worker(
    socket_path: &Path,
    max_frame_size: usize,
) -> Result<i32, IpcError> {
    let stream = UnixStream::connect(socket_path).await?;
    let (mut reader, mut writer) = stream.into_split();

    let bootstrap = match read_frame(&mut reader, max_frame_size).await? {
        Some(IpcMessage::ConfigBootstrap(bs)) => bs,
        Some(other) => {
            return Err(io_err(
                std::io::ErrorKind::InvalidData,
                format!("expected ConfigBootstrap frame, received {other:?}"),
            ));
        }
        None => {
            return Err(io_err(
                std::io::ErrorKind::UnexpectedEof,
                "supervisor closed IPC channel before sending ConfigBootstrap",
            ));
        }
    };

    let logger_service = build_logger(bootstrap.config.log_level.as_deref());
    let logger = logger_service.logger("worker");

    let mut runtime = NativeRuntime::boot(&bootstrap.config, &logger).await?;
    logger.info(vec![
        format!(
            "worker booted (path: {}, watch: {})",
            runtime.include().url(),
            bootstrap.config.watch
        )
        .into(),
    ]);

    // Announce startup completion to the supervisor only after Include::start + settle succeeded.
    if let Err(err) = write_frame(
        &mut writer,
        &IpcMessage::Start(StartPayload {
            daemon: bootstrap.config.daemon.clone(),
        }),
        max_frame_size,
    )
    .await
    {
        runtime.shutdown().await;
        return Err(err);
    }

    let heartbeat_interval = bootstrap
        .config
        .daemon
        .heartbeat_interval_ms
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis);
    let mut heartbeat_timer = heartbeat_interval.map(tokio::time::interval);
    let watch_enabled = bootstrap.config.watch;

    let mut ipc_stream = Box::pin(into_message_stream(reader, max_frame_size));

    loop {
        tokio::select! {
            maybe_msg = ipc_stream.next() => {
                match maybe_msg {
                    Some(Ok(IpcMessage::Exit(payload))) => {
                        let sig = payload.signal.unwrap_or(SignalKind::SigTerm);
                        logger.info(vec![format!("terminated by {sig}").into()]);
                        break;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        logger.warn(vec![format!("worker IPC error: {err}").into()]);
                        break;
                    }
                    None => {
                        // Parent process disconnected; exit cleanly without requesting reload.
                        logger.info(vec!["parent process disconnected".into()]);
                        break;
                    }
                }
            }
            _ = async {
                if let Some(interval) = heartbeat_timer.as_mut() {
                    interval.tick().await;
                }
            }, if heartbeat_timer.is_some() => {
                let hb = IpcMessage::Heartbeat(HeartbeatPayload {
                    timestamp_ms: now_epoch_ms(),
                });
                if write_frame(&mut writer, &hb, max_frame_size).await.is_err() {
                    break;
                }
            }
            () = runtime.next_watch_event(&logger), if watch_enabled => {}
            sig = wait_for_termination_signal() => {
                let _ = write_frame(
                    &mut writer,
                    &IpcMessage::Exit(ExitPayload {
                        signal: Some(sig),
                        reason: Some(format!("worker received {sig}")),
                    }),
                    max_frame_size,
                )
                .await;
                logger.info(vec![format!("terminated by {sig}").into()]);
                break;
            }
        }
    }

    runtime.shutdown().await;
    Ok(0)
}

/// Runs a supervised worker with [`DEFAULT_MAX_FRAME_SIZE`].
pub async fn run_supervised_worker_default(socket_path: &Path) -> Result<i32, IpcError> {
    run_supervised_worker(socket_path, DEFAULT_MAX_FRAME_SIZE).await
}

fn io_err(kind: std::io::ErrorKind, message: impl Into<String>) -> IpcError {
    IpcError::Io(std::io::Error::new(kind, message.into()))
}

fn classify_io_error_kind(detail: &str, default_kind: std::io::ErrorKind) -> std::io::ErrorKind {
    let lower = detail.to_ascii_lowercase();
    if is_not_found_message(&lower) {
        std::io::ErrorKind::NotFound
    } else if is_addr_in_use_message(&lower) {
        std::io::ErrorKind::AddrInUse
    } else if is_permission_denied_message(&lower) {
        std::io::ErrorKind::PermissionDenied
    } else {
        default_kind
    }
}

fn is_not_found_message(lower: &str) -> bool {
    lower.contains("not found")
        || lower.contains("no such file")
        || lower.contains("enoent")
        || lower.contains("does not exist")
        || lower.contains("cannot find the file")
}

fn is_addr_in_use_message(lower: &str) -> bool {
    lower.contains("address already in use")
        || lower.contains("eaddrinuse")
        || lower.contains("addrinuse")
        || lower.contains("port already in use")
        || lower.contains("failed to bind")
}

fn is_permission_denied_message(lower: &str) -> bool {
    lower.contains("permission denied") || lower.contains("eacces")
}

/// Formats a CLI startup or worker error with concise, actionable next-step recovery hints.
pub fn format_startup_error(prefix: &str, err: &IpcError, config_path: Option<&str>) -> String {
    let message = err.to_string();
    let lower = message.to_ascii_lowercase();
    let io_kind = match err {
        IpcError::Io(io) => Some(io.kind()),
        _ => None,
    };

    let mut out = format!("{prefix}: {message}");

    if io_kind == Some(std::io::ErrorKind::AddrInUse) || is_addr_in_use_message(&lower) {
        out.push_str(
            "\nhint: the configured port is already in use.\n  - Stop the process using that port or choose a different port in your config\n  - Configure `max_port` to allow automatic port fallback\n  - Run `cordis doctor` to inspect your environment",
        );
    } else if io_kind == Some(std::io::ErrorKind::NotFound) || is_not_found_message(&lower) {
        match config_path {
            Some(target) => out.push_str(&format!(
                "\nhint: configuration file \"{target}\" was not found."
            )),
            None => out.push_str("\nhint: configuration file was not found."),
        }
        out.push_str(
            "\n  - Run `create-cordis` to scaffold a new project\n  - Pass an explicit config path: `cordis run <path/to/cordis.yml>`\n  - Run `cordis doctor` to diagnose your workspace",
        );
    } else if io_kind == Some(std::io::ErrorKind::PermissionDenied)
        || is_permission_denied_message(&lower)
    {
        out.push_str(
            "\nhint: permission denied while accessing a required file or socket.\n  - Check file and directory permissions\n  - Run `cordis doctor` to verify workspace and IPC temp directory access",
        );
    } else if lower.contains("failed to load config")
        || lower.contains("failed to settle config")
        || lower.contains("yaml")
    {
        let check_cmd = match config_path {
            Some(path) => format!("cordis check {path}"),
            None => "cordis check".to_string(),
        };
        out.push_str(&format!(
            "\nhint: run `{check_cmd}` or `cordis doctor` to validate configuration syntax and plugin paths."
        ));
    }

    out
}

fn resolve_base_url(base_url: Option<&str>) -> Result<Url, IpcError> {
    match base_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) if cordis_fs::is_url(raw) => Url::parse(raw).map_err(|err| {
            io_err(
                std::io::ErrorKind::InvalidInput,
                format!("invalid base URL {raw:?}: {err}"),
            )
        }),
        Some(raw) => {
            let path = Path::new(raw);
            let abs = if path.is_absolute() {
                path.to_path_buf()
            } else {
                std::env::current_dir().map_err(IpcError::Io)?.join(path)
            };
            Url::from_directory_path(&abs).map_err(|()| {
                io_err(
                    std::io::ErrorKind::InvalidInput,
                    format!("failed to convert base directory {:?} to file:// URL", abs),
                )
            })
        }
        None => {
            let cwd = std::env::current_dir().map_err(IpcError::Io)?;
            Url::from_directory_path(&cwd).map_err(|()| {
                io_err(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "failed to convert working directory {:?} to file:// URL",
                        cwd
                    ),
                )
            })
        }
    }
}

fn resolve_wasm_plugin_path(
    specifier: &str,
    workspace_root: Option<&Path>,
) -> Result<PathBuf, IpcError> {
    let without_frag = specifier.split('#').next().unwrap_or(specifier);
    let clean = without_frag
        .split('?')
        .next()
        .unwrap_or(without_frag)
        .trim();
    if clean.starts_with("file://") {
        let parsed = Url::parse(clean).map_err(|err| {
            io_err(
                std::io::ErrorKind::InvalidInput,
                format!("invalid --wasm file URL {specifier:?}: {err}"),
            )
        })?;
        return parsed.to_file_path().map_err(|()| {
            io_err(
                std::io::ErrorKind::InvalidInput,
                format!("invalid --wasm file URL {specifier:?}"),
            )
        });
    }
    let path = Path::new(clean);
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else if let Some(root) = workspace_root {
        Ok(root.join(path))
    } else {
        Ok(path.to_path_buf())
    }
}

fn boot_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1)
}

fn resolve_preload_manifest(
    specifier: &str,
    resolved_wasm_path: &Path,
    explicit_manifest: Option<&str>,
    cli_inject: &[String],
    workspace_root: Option<&Path>,
) -> Result<WasmPluginManifest, IpcError> {
    let mut manifest = if let Some(explicit) = explicit_manifest {
        let manifest_path = resolve_wasm_plugin_path(explicit, workspace_root)?;
        load_wasm_manifest_file(&manifest_path)
            .map_err(|err| io_err(std::io::ErrorKind::InvalidInput, err))?
    } else if let Some(sidecar_path) = find_wasm_sidecar_manifest(resolved_wasm_path) {
        load_wasm_manifest_file(&sidecar_path)
            .map_err(|err| io_err(std::io::ErrorKind::InvalidInput, err))?
    } else {
        let stem = resolved_wasm_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(specifier);
        WasmPluginManifest::new(stem)
    };

    if manifest.name.trim().is_empty() {
        manifest.name = resolved_wasm_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(specifier)
            .to_owned();
    }

    for service in cli_inject {
        let trimmed = service.trim();
        if !trimmed.is_empty() {
            manifest.inject.insert(trimmed.to_owned());
        }
    }

    manifest.validate().map_err(|err| {
        io_err(
            std::io::ErrorKind::InvalidInput,
            format!("invalid manifest for --wasm plugin {specifier:?}: {err}"),
        )
    })?;
    Ok(manifest)
}

async fn dispose_preloaded_and_root(preloaded: &[PreloadedWasmPlugin], ctx: &Context) {
    let _ = join_all(preloaded.iter().map(|plugin| plugin.fiber.dispose())).await;
    let _ = ctx.fiber().dispose().await;
}

pub(crate) async fn wait_for_termination_signal() -> SignalKind {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind as TokioSignalKind, signal};
        let mut sigint = signal(TokioSignalKind::interrupt()).ok();
        let mut sigterm = signal(TokioSignalKind::terminate()).ok();
        tokio::select! {
            _ = async {
                if let Some(s) = sigint.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => SignalKind::SigInt,
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => SignalKind::SigTerm,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        SignalKind::SigInt
    }
}

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::integrity::{Blake3Hash, IntegrityLedger, MlDsa65PublicKey};
use cordis_core::{Component, Context, Fiber, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::local::LocalFs;
use cordis_fs::{Fs, FsProvider, MountGuard, PathInput, WatchFilter, WatchOptions, Watcher};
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
use tokio::task::JoinSet;
use url::Url;

use crate::builtin_registry::{
    BuiltinServiceContext, WasmRpcBridges, build_builtin_components, register_wasm_rpc_bridges,
};
use crate::config::{
    DEFAULT_WASM_BUILD_TARGET, SignalKind, WorkerConfig, find_wasm_sidecar_manifest,
    load_wasm_manifest_file,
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

struct WatchedWasmPlugin {
    component: Component,
    manifest: Arc<WasmPluginManifest>,
    observer: WasmPluginObserver,
}

struct DirWatchEntry {
    watcher: Arc<Watcher>,
    unsub: Option<Box<dyn FnOnce() + Send>>,
    /// Maps watched filenames (`<name>.wasm` and `<name>.wasm.sig`) in this canonical
    /// directory to their pre-canonicalized `.wasm` plugin path in O(1).
    watched_names: Arc<Mutex<HashMap<OsString, PathBuf>>>,
    /// Distinct canonical `.wasm` paths currently watched in this directory.
    watched_plugins: HashSet<PathBuf>,
}

impl DirWatchEntry {
    fn dispose(&mut self) {
        if let Some(unsub) = self.unsub.take() {
            unsub();
        }
        self.watcher.dispose();
        if let Ok(mut names) = self.watched_names.lock() {
            names.clear();
        }
        self.watched_plugins.clear();
    }
}

struct WasmReloadSuccess {
    plugin_name: String,
    new_component: Component,
    new_observer: WasmPluginObserver,
    replaced_fibers: usize,
}

struct WasmReloadOutcome {
    path: PathBuf,
    result: Result<WasmReloadSuccess, String>,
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
    watched_plugins: HashMap<PathBuf, WatchedWasmPlugin>,
    dir_watchers: HashMap<PathBuf, DirWatchEntry>,
    wasm_change_tx: mpsc::UnboundedSender<PathBuf>,
    wasm_change_rx: Option<mpsc::UnboundedReceiver<PathBuf>>,
    pending_wasm_reloads: BTreeSet<PathBuf>,
    wasm_reload_deadline: Option<tokio::time::Instant>,
    in_flight_reloads: JoinSet<WasmReloadOutcome>,
    in_flight_paths: HashSet<PathBuf>,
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
        Self::boot_with_options(config, logger, None, &[]).await
    }

    /// Boots the native Cordis runtime with an optional explicit environment map (avoiding
    /// process-global `std::env` mutation) and optional in-memory ML-DSA-65 public keys injected
    /// into the session [`cordis_wasm_host::WasmTrustStore`] (e.g. for ephemeral dev signing).
    pub async fn boot_with_options(
        config: &WorkerConfig,
        logger: &Logger,
        env_map: Option<&BTreeMap<String, String>>,
        extra_trust_keys: &[MlDsa65PublicKey],
    ) -> Result<Self, IpcError> {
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
        let mut trust_store = crate::integrity_cli::load_trust_store_from_paths(
            &config.trust_keys,
            workspace_root_dir.as_deref(),
        )
        .map_err(|err| io_err(std::io::ErrorKind::InvalidInput, err))?;
        for pk in extra_trust_keys {
            trust_store.insert(pk.clone());
        }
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
        let shared_env_map = env_map.map(|m| Arc::new(m.clone()));
        let server_route_registry = ServerRouteRegistry::new();
        let rpc_bridges = register_wasm_rpc_bridges(
            &ctx,
            logger,
            &config.env_allow,
            shared_env_map.clone(),
            &config.wasm_inject,
            config.allow_loopback_http,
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
                            let msg =
                                format!("failed to compile --wasm plugin {specifier:?}: {err}");
                            if matches!(
                                &err,
                                cordis_wasm_host::WasmHostError::Io { source, .. }
                                    if source.kind() == std::io::ErrorKind::NotFound
                            ) || is_not_found_message(&err.to_string().to_ascii_lowercase())
                            {
                                startup_io_err(
                                    std::io::ErrorKind::NotFound,
                                    StartupErrorKind::MissingWasmPlugin {
                                        path: specifier.clone(),
                                    },
                                    msg,
                                )
                            } else {
                                io_err(std::io::ErrorKind::InvalidInput, msg)
                            }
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
            env_map: shared_env_map,
        });

        // Load declarative configuration via Include with `watch: false` so NativeRuntime
        // owns the sole debounced config watcher without duplicate refreshes.
        let include = match Include::start_with_wasm_loader(
            ctx.clone(),
            fs.clone(),
            IncludeConfig {
                path: config.path.clone(),
                mode: config.mode.clone(),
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
                let msg = format!("failed to load config {:?}: {detail}", config.path);
                return Err(classify_config_startup_error(
                    kind,
                    &config.path,
                    &detail,
                    msg,
                ));
            }
        };

        if let Err(err) = include.settle().await {
            let _ = include.dispose().await;
            dispose_preloaded_and_root(&preloaded, &ctx).await;
            rpc_bridges.dispose();
            let detail = err.to_string();
            let kind = classify_io_error_kind(&detail, std::io::ErrorKind::InvalidInput);
            let msg = format!("failed to settle config {:?}: {detail}", config.path);
            return Err(classify_config_startup_error(
                kind,
                &config.path,
                &detail,
                msg,
            ));
        }

        let preloaded_paths: HashSet<PathBuf> = preloaded.iter().map(|p| p.path.clone()).collect();
        let (wasm_change_tx, wasm_change_rx) = mpsc::unbounded_channel();

        let mut runtime = Self {
            ctx,
            fs: fs.clone(),
            _fs_mount: fs_mount,
            _rpc_bridges: rpc_bridges,
            loader,
            include,
            preloaded,
            preloaded_paths,
            watched_plugins: HashMap::new(),
            dir_watchers: HashMap::new(),
            wasm_change_tx,
            wasm_change_rx: None,
            pending_wasm_reloads: BTreeSet::new(),
            wasm_reload_deadline: None,
            in_flight_reloads: JoinSet::new(),
            in_flight_paths: HashSet::new(),
            wasm_reload_count: 0,
            config_watcher: None,
            config_watch_unsub: None,
            config_change_rx: None,
            synced_include_components: HashMap::new(),
        };

        if config.watch {
            let (cfg_tx, cfg_rx) = mpsc::unbounded_channel();
            let base_url = runtime.include.url().clone();
            let watch_dir = base_url.join("./").unwrap_or_else(|_| base_url.clone());
            let watched_names: Arc<HashSet<String>> = Arc::new(
                runtime
                    .include
                    .watched_urls()
                    .into_iter()
                    .filter_map(|u| {
                        u.path()
                            .rsplit('/')
                            .next()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    })
                    .collect(),
            );
            let filter_names = Arc::clone(&watched_names);
            let watch_opts = WatchOptions {
                filter: Some(WatchFilter::Predicate(Arc::new(
                    move |rel: &str, is_dir: bool| !is_dir && filter_names.contains(rel),
                ))),
                debounce_ms: None,
            };
            let cfg_watcher = match fs.watch(PathInput::from(watch_dir), watch_opts) {
                Ok(w) => w,
                Err(err) => {
                    runtime.shutdown(None).await;
                    return Err(io_err(
                        std::io::ErrorKind::Other,
                        format!("failed to watch config directory: {err}"),
                    ));
                }
            };
            let cb_names = Arc::clone(&watched_names);
            let cfg_unsub = cfg_watcher.on_change(move |changed_url| {
                let changed_name = changed_url.path().rsplit('/').next().unwrap_or("");
                if cb_names.contains(changed_name) {
                    let _ = cfg_tx.send(());
                }
            });

            runtime.config_watcher = Some(cfg_watcher);
            runtime.config_watch_unsub = Some(cfg_unsub);
            runtime.config_change_rx = Some(cfg_rx);
            runtime.wasm_change_rx = Some(wasm_change_rx);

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
        self.resolve_watched_plugin(path)
            .map(|entry| entry.observer.clone())
    }

    /// Returns the stored [`WasmPluginManifest`] for a watched `.wasm` plugin path, if tracked.
    pub fn watched_wasm_manifest(&self, path: &Path) -> Option<Arc<WasmPluginManifest>> {
        self.resolve_watched_plugin(path)
            .map(|entry| Arc::clone(&entry.manifest))
    }

    /// Returns the number of currently watched `.wasm` plugin paths.
    pub fn watched_wasm_count(&self) -> usize {
        self.watched_plugins.len()
    }

    /// Returns the number of active shared directory watchers (one per canonical parent directory).
    pub fn watched_dir_count(&self) -> usize {
        self.dir_watchers.len()
    }

    fn resolve_watched_plugin(&self, path: &Path) -> Option<&WatchedWasmPlugin> {
        if let Some(entry) = self.watched_plugins.get(path) {
            return Some(entry);
        }
        let canonical = canonicalize_best_effort(path);
        self.watched_plugins.get(&canonical)
    }

    fn resolve_watched_key(&self, path: &Path) -> Option<PathBuf> {
        if self.watched_plugins.contains_key(path) {
            return Some(path.to_path_buf());
        }
        let canonical = canonicalize_best_effort(path);
        self.watched_plugins
            .contains_key(&canonical)
            .then_some(canonical)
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

    /// Drives one watch event (either a config file edit or a `.wasm` hot-reload completion).
    ///
    /// Resolves only when a watch event is available; pends forever when watching is disabled.
    /// Cancel-safe across `tokio::select!` polls: pending pre-canonicalized reload paths are
    /// stored in a `BTreeSet` with an explicit debounce deadline, and active reloads execute
    /// concurrently (bounded by `boot_concurrency()`) inside `self.in_flight_reloads`.
    pub async fn next_watch_event(&mut self, logger: &Logger) {
        if self
            .wasm_reload_deadline
            .is_some_and(|deadline| deadline <= tokio::time::Instant::now())
        {
            self.wasm_reload_deadline = None;
            self.launch_ready_wasm_reloads();
        }

        loop {
            let has_config = self.config_change_rx.is_some();
            let has_wasm = self.wasm_change_rx.is_some();
            let deadline = self.wasm_reload_deadline;
            let has_in_flight = !self.in_flight_reloads.is_empty();

            if !has_config && !has_wasm && deadline.is_none() && !has_in_flight {
                std::future::pending::<()>().await;
            }

            tokio::select! {
                maybe_cfg = async {
                    match self.config_change_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if has_config => {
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
                }, if has_wasm => {
                    match maybe_wasm {
                        Some(canonical_path) => {
                            if self.watched_plugins.contains_key(&canonical_path) {
                                self.pending_wasm_reloads.insert(canonical_path);
                                self.wasm_reload_deadline =
                                    Some(tokio::time::Instant::now() + WATCH_DEBOUNCE);
                            }
                        }
                        None => {
                            self.wasm_change_rx = None;
                        }
                    }
                }
                () = async {
                    if let Some(d) = deadline {
                        tokio::time::sleep_until(d).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if deadline.is_some() => {
                    self.wasm_reload_deadline = None;
                    self.launch_ready_wasm_reloads();
                }
                maybe_joined = self.in_flight_reloads.join_next(), if has_in_flight => {
                    if let Some(join_res) = maybe_joined {
                        self.finish_wasm_reload(join_res, logger);
                        return;
                    }
                }
            }
        }
    }

    fn launch_ready_wasm_reloads(&mut self) {
        let max_concurrency = boot_concurrency();
        if self.in_flight_reloads.len() >= max_concurrency || self.pending_wasm_reloads.is_empty() {
            return;
        }

        let mut deferred = Vec::new();
        while self.in_flight_reloads.len() < max_concurrency {
            let Some(path) = self.pending_wasm_reloads.pop_first() else {
                break;
            };
            if self.in_flight_paths.contains(&path) {
                deferred.push(path);
                continue;
            }
            let Some(watched) = self.watched_plugins.get(&path) else {
                continue;
            };
            let old_component = watched.component.clone();
            let manifest = Arc::clone(&watched.manifest);
            let loader = self.loader.clone();
            let ctx = self.ctx.clone();
            self.in_flight_paths.insert(path.clone());
            self.in_flight_reloads.spawn(async move {
                let result =
                    execute_wasm_reload(&ctx, &loader, &path, &old_component, &manifest).await;
                WasmReloadOutcome { path, result }
            });
        }

        for path in deferred {
            self.pending_wasm_reloads.insert(path);
        }
    }

    fn finish_wasm_reload(
        &mut self,
        join_res: Result<WasmReloadOutcome, tokio::task::JoinError>,
        logger: &Logger,
    ) {
        match join_res {
            Ok(outcome) => {
                self.in_flight_paths.remove(&outcome.path);
                match outcome.result {
                    Ok(success) => {
                        if let Some(watched) = self.watched_plugins.get_mut(&outcome.path) {
                            watched.component = success.new_component;
                            watched.observer = success.new_observer;
                        }
                        self.wasm_reload_count = self.wasm_reload_count.saturating_add(1);
                        logger.info(vec![
                            format!(
                                "hot-reloaded wasm plugin {} ({}, replaced {} fiber(s))",
                                success.plugin_name,
                                outcome.path.display(),
                                success.replaced_fibers
                            )
                            .into(),
                        ]);
                    }
                    Err(error) => {
                        logger.warn(vec![
                            format!(
                                "failed to hot-reload wasm plugin {}: {error}",
                                outcome.path.display()
                            )
                            .into(),
                        ]);
                    }
                }
                if self.wasm_reload_deadline.is_none()
                    || self.pending_wasm_reloads.contains(&outcome.path)
                {
                    self.launch_ready_wasm_reloads();
                }
            }
            Err(join_err) => {
                if !join_err.is_cancelled() {
                    logger.warn(vec![
                        format!("wasm hot-reload task panicked: {join_err}").into(),
                    ]);
                }
            }
        }
    }

    /// Hot-reloads a watched `.wasm` plugin in place while preserving its stored
    /// [`WasmPluginManifest`] (`inject`, `allowed_events`, `fs_scope`, clamped `limits`,
    /// and integrity pins).
    ///
    /// If compilation, SHA-256/signature verification, cycle detection, or fiber settlement
    /// fails, the previous live component remains active and untouched.
    pub async fn reload_wasm_path(&mut self, path: &Path, logger: &Logger) -> bool {
        let Some(canonical_path) = self.resolve_watched_key(path) else {
            return false;
        };
        let Some(watched) = self.watched_plugins.get(&canonical_path) else {
            return false;
        };
        let old_component = watched.component.clone();
        let manifest = Arc::clone(&watched.manifest);
        match execute_wasm_reload(
            &self.ctx,
            &self.loader,
            &canonical_path,
            &old_component,
            &manifest,
        )
        .await
        {
            Ok(success) => {
                if let Some(slot) = self.watched_plugins.get_mut(&canonical_path) {
                    slot.component = success.new_component;
                    slot.observer = success.new_observer;
                }
                self.wasm_reload_count = self.wasm_reload_count.saturating_add(1);
                logger.info(vec![
                    format!(
                        "hot-reloaded wasm plugin {} ({}, replaced {} fiber(s))",
                        success.plugin_name,
                        canonical_path.display(),
                        success.replaced_fibers
                    )
                    .into(),
                ]);
                true
            }
            Err(error) => {
                logger.warn(vec![
                    format!(
                        "failed to hot-reload wasm plugin {}: {error}",
                        canonical_path.display()
                    )
                    .into(),
                ]);
                false
            }
        }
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
            let canonical = canonicalize_best_effort(&plugin.path);
            active_paths.insert(canonical.clone());
            let comp_id = plugin.component.id();
            let needs_update = self
                .synced_include_components
                .get(&canonical)
                .is_none_or(|&prev_id| prev_id != comp_id);
            if needs_update {
                self.watch_wasm_plugin(
                    &canonical,
                    plugin.component,
                    plugin.manifest,
                    plugin.observer,
                    logger,
                );
                self.synced_include_components.insert(canonical, comp_id);
            }
        }

        // Prune removed declarative plugins that are not preloaded and refcount-dispose shared
        // directory watchers in O(1).
        let removed: Vec<PathBuf> = self
            .synced_include_components
            .keys()
            .filter(|path| !active_paths.contains(*path) && !self.preloaded_paths.contains(*path))
            .cloned()
            .collect();
        for path in removed {
            self.synced_include_components.remove(&path);
            self.unwatch_wasm_plugin(&path);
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
        let canonical = canonical_path.to_path_buf();
        let already_watched = self.watched_plugins.contains_key(&canonical);
        self.watched_plugins.insert(
            canonical.clone(),
            WatchedWasmPlugin {
                component,
                manifest,
                observer,
            },
        );
        if already_watched {
            return;
        }

        let parent_dir = canonical
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let wasm_name = canonical.file_name().map(OsStr::to_os_string);
        let sig_name = WasmSignatureEnvelope::sidecar_path_for(&canonical)
            .file_name()
            .map(OsStr::to_os_string);

        if let Some(entry) = self.dir_watchers.get_mut(&parent_dir) {
            if let Ok(mut names) = entry.watched_names.lock() {
                if let Some(name) = wasm_name {
                    names.insert(name, canonical.clone());
                }
                if let Some(name) = sig_name {
                    names.insert(name, canonical.clone());
                }
            }
            entry.watched_plugins.insert(canonical);
            return;
        }

        let parent_input = match Url::from_directory_path(&parent_dir) {
            Ok(url) => PathInput::from(url),
            Err(()) => PathInput::from(parent_dir.to_string_lossy().into_owned()),
        };
        let watcher = match self.fs.watch(parent_input, WatchOptions::default()) {
            Ok(w) => w,
            Err(err) => {
                logger.warn(vec![
                    format!(
                        "failed to watch wasm plugin directory {}: {err}",
                        parent_dir.display()
                    )
                    .into(),
                ]);
                return;
            }
        };

        let watched_names = Arc::new(Mutex::new(HashMap::new()));
        if let Ok(mut names) = watched_names.lock() {
            if let Some(name) = wasm_name {
                names.insert(name, canonical.clone());
            }
            if let Some(name) = sig_name {
                names.insert(name, canonical.clone());
            }
        }

        let names_for_cb = Arc::clone(&watched_names);
        let tx = self.wasm_change_tx.clone();
        let unsub = watcher.on_change(move |changed_url| {
            let Some(file_name) = changed_url
                .to_file_path()
                .ok()
                .and_then(|p| p.file_name().map(OsStr::to_os_string))
            else {
                return;
            };
            if let Ok(names) = names_for_cb.lock()
                && let Some(target_canonical) = names.get(&file_name)
            {
                let _ = tx.send(target_canonical.clone());
            }
        });

        let mut watched_plugins = HashSet::with_capacity(1);
        watched_plugins.insert(canonical);
        self.dir_watchers.insert(
            parent_dir,
            DirWatchEntry {
                watcher,
                unsub: Some(unsub),
                watched_names,
                watched_plugins,
            },
        );
    }

    fn unwatch_wasm_plugin(&mut self, canonical_path: &Path) {
        self.watched_plugins.remove(canonical_path);
        self.pending_wasm_reloads.remove(canonical_path);

        let parent_dir = canonical_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let wasm_name = canonical_path.file_name().map(OsStr::to_os_string);
        let sig_name = WasmSignatureEnvelope::sidecar_path_for(canonical_path)
            .file_name()
            .map(OsStr::to_os_string);

        let should_dispose = if let Some(entry) = self.dir_watchers.get_mut(parent_dir) {
            entry.watched_plugins.remove(canonical_path);
            if let Ok(mut names) = entry.watched_names.lock() {
                if let Some(ref name) = wasm_name {
                    names.remove(name);
                }
                if let Some(ref name) = sig_name {
                    names.remove(name);
                }
            }
            entry.watched_plugins.is_empty()
        } else {
            false
        };

        if should_dispose && let Some(mut entry) = self.dir_watchers.remove(parent_dir) {
            entry.dispose();
        }
    }

    /// Cleanly disposes all watchers and active reload tasks, runs `before_shutdown` hooks with
    /// the optional termination signal name, disposes `Include`, preloaded fibers, and root
    /// `Context` fibers so all Wasmtime `Store` instances drop deterministically, and finally runs
    /// `on_shutdown` hooks.
    pub async fn shutdown(mut self, signal: Option<SignalKind>) {
        if let Some(unsub) = self.config_watch_unsub.take() {
            unsub();
        }
        if let Some(watcher) = self.config_watcher.take() {
            watcher.dispose();
        }
        self.config_change_rx = None;
        self.wasm_change_rx = None;
        for (_, mut entry) in self.dir_watchers.drain() {
            entry.dispose();
        }
        self.pending_wasm_reloads.clear();
        self.wasm_reload_deadline = None;
        self.in_flight_reloads.abort_all();
        while self.in_flight_reloads.join_next().await.is_some() {}
        self.in_flight_paths.clear();
        self.watched_plugins.clear();

        let signal_name = signal.map(SignalKind::as_str);
        let include = &self.include;
        let preloaded = &self.preloaded;
        let ctx = &self.ctx;
        let rpc_bridges = &self._rpc_bridges;
        let _ = ctx
            .shutdown_with_teardown(signal_name, || async move {
                let _ = include.dispose().await;
                dispose_preloaded_and_root(preloaded, ctx).await;
                rpc_bridges.dispose();
                Ok(())
            })
            .await;
    }
}

async fn execute_wasm_reload(
    ctx: &Context,
    loader: &WasmPluginLoader,
    path: &Path,
    old_component: &Component,
    manifest: &Arc<WasmPluginManifest>,
) -> Result<WasmReloadSuccess, String> {
    let compiled = loader
        .compile_file_with_manifest_async(path, manifest)
        .await
        .map_err(|err| err.to_string())?;
    let plugin_name = if manifest.name.trim().is_empty() {
        compiled.name().to_owned()
    } else {
        manifest.name.clone()
    };
    let new_observer = WasmPluginObserver::new();
    let (new_component, replaced_fibers) = loader
        .reload_with_manifest(
            &ctx.components(),
            old_component,
            compiled,
            manifest,
            Some(new_observer.clone()),
        )
        .map_err(|err| err.to_string())?;
    let snapshots = join_all(replaced_fibers.iter().map(|f| f.settle())).await;
    if let Some(reason) = snapshots.into_iter().find_map(|snap| match snap {
        FiberSnapshot::Failed { reason } => Some(reason),
        _ => None,
    }) {
        if let Ok(restored) = ctx
            .components()
            .try_replace(&new_component, old_component.clone())
        {
            let _ = join_all(restored.iter().map(|f| f.settle())).await;
        }
        return Err(format!("plugin init failed after reload: {reason}"));
    }
    Ok(WasmReloadSuccess {
        plugin_name,
        new_component,
        new_observer,
        replaced_fibers: replaced_fibers.len(),
    })
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Runs a Cordis application directly in the current process (`cordis run --in-process`),
/// booting the native runtime and waiting until `SIGINT` or `SIGTERM`.
pub async fn run_in_process(config: WorkerConfig) -> Result<i32, IpcError> {
    run_in_process_with_env(config, None).await
}

/// Runs a Cordis application directly in the current process (`cordis run --in-process`)
/// with an explicit resolved environment map (avoiding process-global `std::env` mutation).
pub async fn run_in_process_with_env(
    config: WorkerConfig,
    env_map: Option<&BTreeMap<String, String>>,
) -> Result<i32, IpcError> {
    let logger_service = build_logger(&config, true)?;
    let logger = logger_service.logger("app");
    logger.info(vec![
        format!("starting cordis in-process (path: {})", config.path).into(),
    ]);

    let mut runtime = NativeRuntime::boot_with_options(&config, &logger, env_map, &[]).await?;
    logger.info(vec![
        format!(
            "cordis runtime ready (config: {}, watch: {})",
            runtime.include().url(),
            config.watch
        )
        .into(),
    ]);

    let shutdown_signal = loop {
        tokio::select! {
            sig = wait_for_termination_signal() => {
                logger.info(vec![format!("shutting down cordis in-process ({sig})").into()]);
                break Some(sig);
            }
            () = runtime.next_watch_event(&logger), if config.watch => {}
        }
    };

    runtime.shutdown(shutdown_signal).await;
    logger_service.flush();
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
    let stream = UnixStream::connect(socket_path).await.map_err(|err| {
        let io_kind = err.kind();
        let detail = format!(
            "failed to connect to supervisor IPC socket {}: {err}",
            socket_path.display()
        );
        startup_io_err(
            io_kind,
            StartupErrorKind::IpcSocket {
                detail: detail.clone(),
            },
            detail,
        )
    })?;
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

    let logger_service = build_logger(&bootstrap.config, true)?;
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
        runtime.shutdown(None).await;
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

    let shutdown_signal = loop {
        tokio::select! {
            maybe_msg = ipc_stream.next() => {
                match maybe_msg {
                    Some(Ok(IpcMessage::Exit(payload))) => {
                        let sig = payload.signal.unwrap_or(SignalKind::SigTerm);
                        logger.info(vec![format!("terminated by {sig}").into()]);
                        break Some(sig);
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        logger.warn(vec![format!("worker IPC error: {err}").into()]);
                        break None;
                    }
                    None => {
                        // Parent process disconnected; exit cleanly without requesting reload.
                        logger.info(vec!["parent process disconnected".into()]);
                        break None;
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
                    break None;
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
                break Some(sig);
            }
        }
    };

    runtime.shutdown(shutdown_signal).await;
    logger_service.flush();
    Ok(0)
}

/// Runs a supervised worker with [`DEFAULT_MAX_FRAME_SIZE`].
pub async fn run_supervised_worker_default(socket_path: &Path) -> Result<i32, IpcError> {
    run_supervised_worker(socket_path, DEFAULT_MAX_FRAME_SIZE).await
}

/// Structured startup error classification attached to [`IpcError::Io`] so
/// [`format_startup_error`] emits accurate recovery hints without guessing from generic
/// `io::ErrorKind::NotFound`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupErrorKind {
    MissingConfig { path: String },
    MissingWasmPlugin { path: String },
    MissingManifest { path: String },
    WasmSignature { detail: String },
    IpcSocket { detail: String },
    ConfigLoad { path: String },
}

/// Structured startup error payload wrapped inside `std::io::Error` (and thus `IpcError::Io`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupError {
    pub kind: StartupErrorKind,
    pub message: String,
}

impl StartupError {
    /// Creates a new [`StartupError`] and wraps it in an [`IpcError::Io`].
    pub fn into_ipc_error(self, io_kind: std::io::ErrorKind) -> IpcError {
        IpcError::Io(std::io::Error::new(io_kind, self))
    }
}

impl std::fmt::Display for StartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StartupError {}

fn startup_io_err(
    io_kind: std::io::ErrorKind,
    kind: StartupErrorKind,
    message: impl Into<String>,
) -> IpcError {
    StartupError {
        kind,
        message: message.into(),
    }
    .into_ipc_error(io_kind)
}

fn classify_config_startup_error(
    io_kind: std::io::ErrorKind,
    config_path: &str,
    detail: &str,
    msg: String,
) -> IpcError {
    let lower = detail.to_ascii_lowercase();
    if is_wasm_signature_error(&lower) {
        return startup_io_err(
            std::io::ErrorKind::InvalidInput,
            StartupErrorKind::WasmSignature {
                detail: detail.to_string(),
            },
            msg,
        );
    }
    if io_kind == std::io::ErrorKind::NotFound || is_not_found_message(&lower) {
        if let Some(wasm_path) = extract_wasm_path_from_error(detail) {
            return startup_io_err(
                std::io::ErrorKind::NotFound,
                StartupErrorKind::MissingWasmPlugin { path: wasm_path },
                msg,
            );
        }
        if lower.contains("manifest") {
            return startup_io_err(
                std::io::ErrorKind::NotFound,
                StartupErrorKind::MissingManifest {
                    path: config_path.to_string(),
                },
                msg,
            );
        }
        return startup_io_err(
            std::io::ErrorKind::NotFound,
            StartupErrorKind::MissingConfig {
                path: config_path.to_string(),
            },
            msg,
        );
    }
    startup_io_err(
        io_kind,
        StartupErrorKind::ConfigLoad {
            path: config_path.to_string(),
        },
        msg,
    )
}

fn extract_wasm_path_from_error(detail: &str) -> Option<String> {
    for raw in detail.split_whitespace() {
        let cleaned = raw.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | ',' | ':' | ';' | '(' | ')' | '[' | ']'
            )
        });
        if cleaned.to_ascii_lowercase().ends_with(".wasm") {
            return Some(cleaned.to_string());
        }
    }
    None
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

/// O(1) plain ASCII substring classifier for ML-DSA-65 WASM signature & trust failures (zero regex).
fn is_wasm_signature_error(lower: &str) -> bool {
    lower.contains("ml-dsa-65")
        || lower.contains("missing detached")
        || lower.contains("missing signature")
        || lower.contains("signature envelope")
        || lower.contains("untrusted")
        || lower.contains("digest mismatch")
        || lower.contains("invalid signature")
        || lower.contains("unsigned wasm plugin")
        || lower.contains(".wasm.sig")
}

fn push_wasm_signature_hint(out: &mut String) {
    out.push_str(
        "\nhint: WASM plugin signature or trust verification failed under strict ML-DSA-65 policy.\n  - Sign the artifact: `cordis sign-wasm <plugin.wasm> --key <secret.key>` (or `cordis build --sign-key <secret.key>`)\n  - Trust the signing public key: `cordis run --trust-key <public.pub>`\n  - For local development without signing, run `cordis dev` or pass `--allow-unsigned-wasm`",
    );
}

fn push_missing_config_hint(out: &mut String, target: Option<&str>) {
    match target {
        Some(path) => out.push_str(&format!(
            "\nhint: configuration file \"{path}\" was not found."
        )),
        None => out.push_str("\nhint: configuration file was not found."),
    }
    out.push_str(
        "\n  - Run `cordis init` or `cordis new <name>` (or `create-cordis`) to scaffold a new project\n  - Pass an explicit config path: `cordis run <path/to/cordis.yml>`\n  - Run `cordis doctor` to diagnose your workspace",
    );
}

fn push_missing_wasm_hint(out: &mut String, wasm_path: &str) {
    out.push_str(&format!(
        "\nhint: WebAssembly plugin \"{wasm_path}\" was not found.\n  - Verify the `.wasm` plugin path in your config or `--wasm` flag\n  - Build the plugin component for `{DEFAULT_WASM_BUILD_TARGET}` (`cargo build --target {DEFAULT_WASM_BUILD_TARGET}`)\n  - Run `cordis doctor` to diagnose plugin paths and artifacts"
    ));
}

fn push_missing_manifest_hint(out: &mut String, manifest_path: &str) {
    out.push_str(&format!(
        "\nhint: WASM plugin manifest \"{manifest_path}\" was not found.\n  - Verify the `--wasm-manifest` path or sidecar `.manifest.postcard` file\n  - Run `cordis doctor` to diagnose plugin manifests"
    ));
}

fn push_ipc_socket_hint(out: &mut String) {
    out.push_str(
        "\nhint: failed to communicate over the supervisor/worker IPC socket.\n  - Verify `TMPDIR` is writable and not cleared while Cordis is starting\n  - Run `cordis doctor` to verify IPC temp directory permissions",
    );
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

    // Prefer structured StartupError context when attached to IpcError::Io.
    if let IpcError::Io(io) = err
        && let Some(startup) = io.get_ref().and_then(|e| e.downcast_ref::<StartupError>())
    {
        match &startup.kind {
            StartupErrorKind::MissingWasmPlugin { path } => {
                push_missing_wasm_hint(&mut out, path);
                return out;
            }
            StartupErrorKind::MissingManifest { path } => {
                push_missing_manifest_hint(&mut out, path);
                return out;
            }
            StartupErrorKind::MissingConfig { path } => {
                push_missing_config_hint(&mut out, Some(path.as_str()));
                return out;
            }
            StartupErrorKind::WasmSignature { .. } => {
                push_wasm_signature_hint(&mut out);
                return out;
            }
            StartupErrorKind::IpcSocket { .. } => {
                push_ipc_socket_hint(&mut out);
                return out;
            }
            StartupErrorKind::ConfigLoad { path } => {
                if is_wasm_signature_error(&lower) {
                    push_wasm_signature_hint(&mut out);
                } else if io_kind == Some(std::io::ErrorKind::AddrInUse)
                    || is_addr_in_use_message(&lower)
                {
                    out.push_str(
                        "\nhint: the configured port is already in use.\n  - Stop the process using that port or choose a different port in your config\n  - Configure `max_port` to allow automatic port fallback\n  - Run `cordis doctor` to inspect your environment",
                    );
                } else {
                    out.push_str(&format!(
                        "\nhint: run `cordis check {path}` or `cordis doctor` to validate configuration syntax and plugin paths."
                    ));
                }
                return out;
            }
        }
    }

    if is_wasm_signature_error(&lower) {
        push_wasm_signature_hint(&mut out);
    } else if io_kind == Some(std::io::ErrorKind::AddrInUse) || is_addr_in_use_message(&lower) {
        out.push_str(
            "\nhint: the configured port is already in use.\n  - Stop the process using that port or choose a different port in your config\n  - Configure `max_port` to allow automatic port fallback\n  - Run `cordis doctor` to inspect your environment",
        );
    } else if io_kind == Some(std::io::ErrorKind::NotFound) || is_not_found_message(&lower) {
        if let Some(wasm_path) = extract_wasm_path_from_error(&message) {
            push_missing_wasm_hint(&mut out, &wasm_path);
        } else if lower.contains("manifest") {
            push_missing_manifest_hint(&mut out, config_path.unwrap_or("<manifest>"));
        } else if lower.contains("socket") {
            push_ipc_socket_hint(&mut out);
        } else {
            push_missing_config_hint(&mut out, config_path);
        }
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
        load_wasm_manifest_file(&manifest_path).map_err(|err| {
            if is_not_found_message(&err.to_ascii_lowercase()) {
                startup_io_err(
                    std::io::ErrorKind::NotFound,
                    StartupErrorKind::MissingManifest {
                        path: explicit.to_string(),
                    },
                    err,
                )
            } else {
                io_err(std::io::ErrorKind::InvalidInput, err)
            }
        })?
    } else if let Some(sidecar_path) = find_wasm_sidecar_manifest(resolved_wasm_path) {
        load_wasm_manifest_file(&sidecar_path).map_err(|err| {
            if is_not_found_message(&err.to_ascii_lowercase()) {
                startup_io_err(
                    std::io::ErrorKind::NotFound,
                    StartupErrorKind::MissingManifest {
                        path: sidecar_path.display().to_string(),
                    },
                    err,
                )
            } else {
                io_err(std::io::ErrorKind::InvalidInput, err)
            }
        })?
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

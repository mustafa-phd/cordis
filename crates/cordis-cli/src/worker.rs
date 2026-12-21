use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cordis_core::{Component, Context, Fiber, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::local::LocalFs;
use cordis_fs::{Fs, FsProvider, MountGuard, PathInput, WatchOptions, Watcher};
use cordis_include::{ComponentMap, Include, IncludeConfig};
use cordis_logger::Logger;
use cordis_wasm_host::{WasmFsScope, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver};
use futures_util::StreamExt;
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use url::Url;

use crate::config::{SignalKind, WorkerConfig};
use crate::ipc::async_io::{into_message_stream, read_frame, write_frame};
use crate::ipc::{
    ExitPayload, HeartbeatPayload, IpcError, IpcMessage, StartPayload, DEFAULT_MAX_FRAME_SIZE,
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
    /// Observer exposing the live `WasmPluginHandle` and `StoreDropTracker`.
    pub observer: WasmPluginObserver,
    /// Fiber owning the preloaded plugin instance on the root [`Context`].
    pub fiber: Fiber,
}

struct WatchedWasmEntry {
    component: Component,
    observer: WasmPluginObserver,
    watcher: Arc<Watcher>,
    unsub: Option<Box<dyn FnOnce() + Send>>,
}

impl WatchedWasmEntry {
    fn dispose_watch(&mut self) {
        if let Some(unsub) = self.unsub.take() {
            unsub();
        }
        self.watcher.dispose();
    }
}

/// Live native Rust Cordis runtime shared by both `run_in_process` and `run_supervised_worker`.
pub struct NativeRuntime {
    ctx: Context,
    fs: Fs,
    _fs_mount: MountGuard,
    loader: WasmPluginLoader,
    include: Include,
    preloaded: Vec<PreloadedWasmPlugin>,
    config_watcher: Option<Arc<Watcher>>,
    config_watch_unsub: Option<Box<dyn FnOnce() + Send>>,
    config_change_rx: Option<mpsc::UnboundedReceiver<()>>,
    wasm_change_tx: Option<mpsc::UnboundedSender<PathBuf>>,
    wasm_change_rx: Option<mpsc::UnboundedReceiver<PathBuf>>,
    watched_wasm: HashMap<PathBuf, WatchedWasmEntry>,
    synced_include_components: HashMap<PathBuf, u64>,
    wasm_reloads: u64,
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
        let loader = WasmPluginLoader::with_defaults()
            .map_err(|err| {
                io_err(
                    std::io::ErrorKind::Other,
                    format!("failed to initialize WasmPluginLoader: {err}"),
                )
            })?
            .with_fs_scope(fs_scope);

        // Preload explicit `--wasm` plugins before declarative config so failures abort startup cleanly.
        let mut preloaded = Vec::with_capacity(config.wasm_plugins.len());
        for specifier in &config.wasm_plugins {
            let resolved = match resolve_wasm_plugin_path(specifier, workspace_root_dir.as_deref())
            {
                Ok(path) => path,
                Err(err) => {
                    dispose_preloaded_and_root(&preloaded, &ctx).await;
                    return Err(err);
                }
            };
            let compiled = match loader.compile_file_async(&resolved).await {
                Ok(compiled) => compiled,
                Err(err) => {
                    dispose_preloaded_and_root(&preloaded, &ctx).await;
                    return Err(io_err(
                        std::io::ErrorKind::InvalidInput,
                        format!("failed to compile --wasm plugin {specifier:?}: {err}"),
                    ));
                }
            };
            let observer = WasmPluginObserver::new();
            let component = loader.into_component_with_observer(
                compiled,
                Inject::empty(),
                Some(observer.clone()),
            );
            let fiber = match ctx.use_component_with(
                component.clone(),
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            ) {
                Ok(fiber) => fiber,
                Err(err) => {
                    dispose_preloaded_and_root(&preloaded, &ctx).await;
                    return Err(io_err(
                        std::io::ErrorKind::Other,
                        format!("failed to spawn --wasm plugin {specifier:?}: {err}"),
                    ));
                }
            };
            if let FiberSnapshot::Failed { reason } = fiber.settle().await {
                let _ = fiber.dispose().await;
                dispose_preloaded_and_root(&preloaded, &ctx).await;
                return Err(io_err(
                    std::io::ErrorKind::Other,
                    format!("--wasm plugin {specifier:?} failed during init: {reason}"),
                ));
            }
            let canonical = std::fs::canonicalize(&resolved).unwrap_or(resolved);
            preloaded.push(PreloadedWasmPlugin {
                path: canonical,
                component,
                observer,
                fiber,
            });
        }

        // Load declarative configuration via Include and settle all child fibers before announcing Start.
        let include = match Include::start_with_wasm_loader(
            ctx.clone(),
            fs.clone(),
            IncludeConfig {
                path: config.path.clone(),
                initial: None,
                patches: Vec::new(),
                watch: config.watch,
            },
            ComponentMap::new(),
            loader.clone(),
            None,
        )
        .await
        {
            Ok(inc) => inc,
            Err(err) => {
                dispose_preloaded_and_root(&preloaded, &ctx).await;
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
            let detail = err.to_string();
            let kind = classify_io_error_kind(&detail, std::io::ErrorKind::InvalidInput);
            return Err(io_err(
                kind,
                format!("failed to settle config {:?}: {detail}", config.path),
            ));
        }

        let mut runtime = Self {
            ctx,
            fs: fs.clone(),
            _fs_mount: fs_mount,
            loader,
            include,
            preloaded,
            config_watcher: None,
            config_watch_unsub: None,
            config_change_rx: None,
            wasm_change_tx: None,
            wasm_change_rx: None,
            watched_wasm: HashMap::new(),
            synced_include_components: HashMap::new(),
            wasm_reloads: 0,
        };

        if config.watch {
            let (cfg_tx, cfg_rx) = mpsc::unbounded_channel();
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

            let (wasm_tx, wasm_rx) = mpsc::unbounded_channel();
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
        self.wasm_reloads
    }

    /// Returns the latest [`WasmPluginObserver`] for a watched `.wasm` plugin path, if tracked.
    pub fn latest_wasm_observer(&self, path: &Path) -> Option<WasmPluginObserver> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.watched_wasm
            .get(&canonical)
            .or_else(|| self.watched_wasm.get(path))
            .map(|entry| entry.observer.clone())
    }

    /// Returns the number of currently watched `.wasm` plugin paths.
    pub fn watched_wasm_count(&self) -> usize {
        self.watched_wasm.len()
    }

    /// Drives one watch event (either a config file edit or a `.wasm` file change).
    ///
    /// Resolves only when a watch event is available; pends forever when watching is disabled.
    pub async fn next_watch_event(&mut self, logger: &Logger) {
        tokio::select! {
            maybe_cfg = async {
                match self.config_change_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if self.config_change_rx.is_some() => {
                if maybe_cfg.is_some() {
                    self.handle_config_change(logger).await;
                } else {
                    self.config_change_rx = None;
                }
            }
            maybe_wasm = async {
                match self.wasm_change_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if self.wasm_change_rx.is_some() => {
                match maybe_wasm {
                    Some(first_path) => self.handle_wasm_changes(first_path, logger).await,
                    None => self.wasm_change_rx = None,
                }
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
            logger.warn(vec![format!(
                "config reload failed for {}: {err}",
                self.include.url()
            )
            .into()]);
            return;
        }
        if let Err(err) = self.include.settle().await {
            logger.warn(vec![format!(
                "config settle failed for {}: {err}",
                self.include.url()
            )
            .into()]);
            return;
        }

        logger.info(vec![
            format!("reloaded config {}", self.include.url()).into()
        ]);
        self.sync_declarative_wasm_watches(logger);
    }

    /// Coalesces rapid `.wasm` file notifications and reloads each changed module in place via
    /// `WasmPluginLoader::compile_file_async` + `WasmPluginLoader::reload` (`ComponentRegistry::replace`).
    async fn handle_wasm_changes(&mut self, first_path: PathBuf, logger: &Logger) {
        let mut pending = HashSet::new();
        pending.insert(first_path);

        if let Some(rx) = self.wasm_change_rx.as_mut() {
            let timer = tokio::time::sleep(WATCH_DEBOUNCE);
            tokio::pin!(timer);
            loop {
                tokio::select! {
                    maybe_path = rx.recv() => {
                        match maybe_path {
                            Some(path) => {
                                pending.insert(path);
                                timer.as_mut().reset(tokio::time::Instant::now() + WATCH_DEBOUNCE);
                            }
                            None => break,
                        }
                    }
                    () = &mut timer => break,
                }
            }
        }

        for path in pending {
            self.reload_wasm_path(&path, logger).await;
        }
    }

    async fn reload_wasm_path(&mut self, canonical_path: &Path, logger: &Logger) {
        let Some(old_component) = self
            .watched_wasm
            .get(canonical_path)
            .map(|entry| entry.component.clone())
        else {
            return;
        };

        // Compile asynchronously before touching the live component for rollback safety.
        let compiled = match self.loader.compile_file_async(canonical_path).await {
            Ok(compiled) => compiled,
            Err(err) => {
                logger.warn(vec![format!(
                    "failed to recompile wasm plugin {}: {err}",
                    canonical_path.display()
                )
                .into()]);
                return;
            }
        };

        let plugin_name = compiled.name().to_owned();
        let next_observer = WasmPluginObserver::new();
        let (new_component, replaced_fibers) = self.loader.reload(
            &self.ctx.components(),
            &old_component,
            compiled,
            Inject::empty(),
            Some(next_observer.clone()),
        );

        for fiber in &replaced_fibers {
            let _ = fiber.settle().await;
        }

        if let Some(entry) = self.watched_wasm.get_mut(canonical_path) {
            entry.component = new_component;
            entry.observer = next_observer;
        }
        self.wasm_reloads += 1;

        logger.info(vec![format!(
            "hot-reloaded wasm plugin {plugin_name} ({}, replaced {} fiber(s))",
            canonical_path.display(),
            replaced_fibers.len()
        )
        .into()]);
    }

    fn register_preloaded_wasm_watches(&mut self, logger: &Logger) {
        let preloaded: Vec<(PathBuf, Component, WasmPluginObserver)> = self
            .preloaded
            .iter()
            .map(|p| (p.path.clone(), p.component.clone(), p.observer.clone()))
            .collect();
        for (path, component, observer) in preloaded {
            self.watch_wasm_plugin(path, component, observer, logger);
        }
    }

    fn sync_declarative_wasm_watches(&mut self, logger: &Logger) {
        for plugin in self.include.wasm_plugins().all() {
            let comp_id = plugin.component.id();
            let needs_update = self
                .synced_include_components
                .get(&plugin.path)
                .is_none_or(|&prev_id| prev_id != comp_id);
            if needs_update {
                self.watch_wasm_plugin(
                    plugin.path.clone(),
                    plugin.component,
                    plugin.observer,
                    logger,
                );
                self.synced_include_components.insert(plugin.path, comp_id);
            }
        }
    }

    fn watch_wasm_plugin(
        &mut self,
        canonical_path: PathBuf,
        component: Component,
        observer: WasmPluginObserver,
        logger: &Logger,
    ) {
        if let Some(existing) = self.watched_wasm.get_mut(&canonical_path) {
            existing.component = component;
            existing.observer = observer;
            return;
        }

        let Some(tx) = self.wasm_change_tx.clone() else {
            return;
        };

        let path_str = canonical_path.to_string_lossy();
        match self.fs.watch(path_str.as_ref(), WatchOptions::default()) {
            Ok(watcher) => {
                let notify_path = canonical_path.clone();
                let unsub = watcher.on_change(move |_changed_url| {
                    let _ = tx.send(notify_path.clone());
                });
                self.watched_wasm.insert(
                    canonical_path,
                    WatchedWasmEntry {
                        component,
                        observer,
                        watcher,
                        unsub: Some(unsub),
                    },
                );
            }
            Err(err) => {
                logger.warn(vec![format!(
                    "failed to watch wasm plugin {}: {err}",
                    canonical_path.display()
                )
                .into()]);
            }
        }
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
        for (_, mut entry) in self.watched_wasm.drain() {
            entry.dispose_watch();
        }
        let _ = self.include.dispose().await;
        dispose_preloaded_and_root(&self.preloaded, &self.ctx).await;
    }
}

/// Runs a Cordis application directly in the current process (`cordis run --in-process`),
/// booting the native runtime and waiting until `SIGINT` or `SIGTERM`.
pub async fn run_in_process(config: WorkerConfig) -> Result<i32, IpcError> {
    let logger_service = build_logger(config.log_level.as_deref());
    let logger = logger_service.logger("app");
    logger.info(vec![format!(
        "starting cordis in-process (path: {})",
        config.path
    )
    .into()]);

    let mut runtime = NativeRuntime::boot(&config, &logger).await?;
    logger.info(vec![format!(
        "cordis runtime ready (config: {}, watch: {})",
        runtime.include().url(),
        config.watch
    )
    .into()]);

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
    logger.info(vec![format!(
        "worker booted (path: {}, watch: {})",
        runtime.include().url(),
        bootstrap.config.watch
    )
    .into()]);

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

async fn dispose_preloaded_and_root(preloaded: &[PreloadedWasmPlugin], ctx: &Context) {
    for plugin in preloaded {
        let _ = plugin.fiber.dispose().await;
    }
    let _ = ctx.fiber().dispose().await;
}

async fn wait_for_termination_signal() -> SignalKind {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind as TokioSignalKind};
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

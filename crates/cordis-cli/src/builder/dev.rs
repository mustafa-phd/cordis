use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cordis_core::integrity::{MlDsa65Keypair, MlDsa65PublicKey, MlDsa65SecretKey};
use cordis_fs::{Fs, PathInput, WatchOptions, Watcher};
use cordis_logger::Logger;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use url::Url;

use super::compile::{build_all_plugins_with_signing, build_single_plugin_with_signing};
#[cfg(feature = "hmr")]
use super::hmr::DevHmrServer;
use super::types::{
    BuildError, BuildRunOptions, PluginBuildOutcome, PluginBuildSuccess, ResolvedPluginBuild,
    default_build_concurrency, load_plugin_builds_from_file,
};
use super::watch::{SourceWatchIndex, try_source_watch_filter_for_preset};
use crate::cli::DevOptions;
use crate::integrity_cli::{load_secret_key, load_secret_key_async};
use crate::runtime::build_logger;
use crate::worker::{
    NativeRuntime, SHORTCUT_HELP_HINT, ShortcutCommand, clear_terminal, format_shortcut_help,
    spawn_tty_shortcut_listener, wait_for_termination_signal,
};

/// Lifecycle event emitted by [`DevWatchCoordinator::next_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevBuildEvent {
    /// A rebuild was scheduled and started for `plugin_id`.
    Started { plugin_id: String },
    /// A previous in-flight build for `plugin_id` was cancelled due to a newer edit.
    Cancelled { plugin_id: String },
    /// Plugin rebuild succeeded and atomically updated its `.wasm` artifact.
    Succeeded(PluginBuildSuccess),
    /// Plugin rebuild failed; previous `.wasm` artifact and live Wasmtime fiber remain active.
    Failed {
        plugin_id: String,
        error: BuildError,
    },
}

struct ActiveSourceWatch {
    watcher: Arc<Watcher>,
    unsub: Option<Box<dyn FnOnce() + Send>>,
}

impl ActiveSourceWatch {
    fn dispose(&mut self) {
        if let Some(unsub) = self.unsub.take() {
            unsub();
        }
        self.watcher.dispose();
    }
}

struct InFlightBuild {
    generation: u64,
    handle: JoinHandle<()>,
}

/// Coordinates zero-regex source watching, per-plugin debouncing, stale-build cancellation,
/// and atomic `.wasm` rebuilds during `cordis dev`.
pub struct DevWatchCoordinator {
    specs: Vec<ResolvedPluginBuild>,
    index: SourceWatchIndex,
    debounce: Duration,
    signing_key: Option<Arc<MlDsa65SecretKey>>,
    build_semaphore: Arc<Semaphore>,
    watches: Vec<ActiveSourceWatch>,
    change_rx: mpsc::UnboundedReceiver<PathBuf>,
    change_tx: mpsc::UnboundedSender<PathBuf>,
    build_done_tx: mpsc::UnboundedSender<(usize, u64, PluginBuildOutcome)>,
    build_done_rx: mpsc::UnboundedReceiver<(usize, u64, PluginBuildOutcome)>,
    pending_deadlines: HashMap<usize, tokio::time::Instant>,
    in_flight: HashMap<usize, InFlightBuild>,
    latest_generation: HashMap<usize, u64>,
    next_generation: u64,
    queued_events: std::collections::VecDeque<DevBuildEvent>,
}

impl DevWatchCoordinator {
    /// Attaches `cordis_fs::Fs::watch` watchers for all resolved plugin source directories
    /// and watch targets using zero-regex `WatchFilter::Predicate`.
    pub fn start(
        fs: &Fs,
        specs: Vec<ResolvedPluginBuild>,
        debounce: Duration,
    ) -> Result<Self, BuildError> {
        Self::start_with_signing_and_jobs(fs, specs, debounce, None, None)
    }

    /// Attaches source watchers and signs every rebuilt `.wasm` artifact atomically when
    /// `signing_key` is provided.
    pub fn start_with_signing(
        fs: &Fs,
        specs: Vec<ResolvedPluginBuild>,
        debounce: Duration,
        signing_key: Option<Arc<MlDsa65SecretKey>>,
    ) -> Result<Self, BuildError> {
        Self::start_with_signing_and_jobs(fs, specs, debounce, signing_key, None)
    }

    /// Attaches source watchers, signs every rebuilt `.wasm` artifact atomically when
    /// `signing_key` is provided, and bounds concurrent compiler subprocesses to `jobs`
    /// (defaulting to `default_build_concurrency().max(1)`).
    pub fn start_with_signing_and_jobs(
        fs: &Fs,
        specs: Vec<ResolvedPluginBuild>,
        debounce: Duration,
        signing_key: Option<Arc<MlDsa65SecretKey>>,
        jobs: Option<usize>,
    ) -> Result<Self, BuildError> {
        let concurrency = jobs.unwrap_or_else(default_build_concurrency).max(1);
        let build_semaphore = Arc::new(Semaphore::new(concurrency));
        let index = SourceWatchIndex::from_specs(&specs);
        let (change_tx, change_rx) = mpsc::unbounded_channel();
        let (build_done_tx, build_done_rx) = mpsc::unbounded_channel();
        let mut watches: Vec<ActiveSourceWatch> = Vec::new();

        // Compile all per-root watch filters up front so invalid ignore globs fail fast
        // with `BuildError::Config` before any filesystem watchers are started.
        let mut compiled_dir_watches = Vec::with_capacity(index.root_extra_watch.len());
        for (dir, extra_rel) in index.watched_dirs() {
            let url = Url::from_directory_path(dir).map_err(|()| {
                BuildError::Io(format!(
                    "failed to convert watched source directory {} to file:// URL",
                    dir.display()
                ))
            })?;
            let watch_ignore = index.watch_ignore_for(dir);
            let ignore_dirs = index.ignore_dirs_for(dir).cloned().unwrap_or_default();
            let preset_extensions = index
                .preset_extensions_for(dir)
                .cloned()
                .unwrap_or_default();
            let preset_filenames = index.preset_filenames_for(dir).cloned().unwrap_or_default();
            let watch_extensions = index.watch_extensions_for(dir).cloned().unwrap_or_default();
            let filter = try_source_watch_filter_for_preset(
                extra_rel.clone(),
                watch_ignore,
                ignore_dirs,
                preset_extensions,
                preset_filenames,
                watch_extensions,
            )?;
            compiled_dir_watches.push((dir.clone(), url, filter));
        }

        for (dir, url, filter) in compiled_dir_watches {
            let options = WatchOptions {
                filter: Some(filter),
                debounce_ms: None,
            };
            let watcher = fs.watch(PathInput::from(url), options).map_err(|err| {
                for w in &mut watches {
                    w.dispose();
                }
                BuildError::Io(format!(
                    "failed to watch plugin source directory {}: {err}",
                    dir.display()
                ))
            })?;
            let tx = change_tx.clone();
            let unsub = watcher.on_change(move |changed_url| {
                if changed_url.scheme() == "file"
                    && let Ok(path) = changed_url.to_file_path()
                {
                    let _ = tx.send(path);
                }
            });
            watches.push(ActiveSourceWatch {
                watcher,
                unsub: Some(unsub),
            });
        }

        for file in index.watched_files() {
            let url = Url::from_file_path(file).map_err(|()| {
                BuildError::Io(format!(
                    "failed to convert watched file {} to file:// URL",
                    file.display()
                ))
            })?;
            let watcher = fs
                .watch(PathInput::from(url), WatchOptions::default())
                .map_err(|err| {
                    for w in &mut watches {
                        w.dispose();
                    }
                    BuildError::Io(format!(
                        "failed to watch plugin file {}: {err}",
                        file.display()
                    ))
                })?;
            let tx = change_tx.clone();
            let unsub = watcher.on_change(move |changed_url| {
                if changed_url.scheme() == "file"
                    && let Ok(path) = changed_url.to_file_path()
                {
                    let _ = tx.send(path);
                }
            });
            watches.push(ActiveSourceWatch {
                watcher,
                unsub: Some(unsub),
            });
        }

        Ok(Self {
            specs,
            index,
            debounce,
            signing_key,
            build_semaphore,
            watches,
            change_rx,
            change_tx,
            build_done_tx,
            build_done_rx,
            pending_deadlines: HashMap::new(),
            in_flight: HashMap::new(),
            latest_generation: HashMap::new(),
            next_generation: 0,
            queued_events: std::collections::VecDeque::new(),
        })
    }

    /// Returns the number of active source watchers.
    pub fn watched_count(&self) -> usize {
        self.watches.len()
    }

    /// Waits until all attached source watchers have completed their initial recursive
    /// directory scan and OS watch registration.
    pub async fn wait_ready(&self) {
        struct UnsubGuard(Option<Box<dyn FnOnce() + Send>>);

        impl Drop for UnsubGuard {
            fn drop(&mut self) {
                if let Some(unsub) = self.0.take() {
                    unsub();
                }
            }
        }

        let mut pending = Vec::new();
        for watch in &self.watches {
            if watch.watcher.is_ready() || watch.watcher.is_closed() {
                continue;
            }
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let tx_cell = std::sync::Mutex::new(Some(tx));
            let unsub = UnsubGuard(Some(watch.watcher.on_ready(move || {
                if let Some(tx) = cordis_core::lock::lock(&tx_cell).take() {
                    let _ = tx.send(());
                }
            })));
            if watch.watcher.is_closed() {
                drop(unsub);
                continue;
            }
            pending.push((rx, unsub));
        }

        for (rx, _unsub) in pending {
            let _ = rx.await;
        }
    }

    /// Returns the configured `.wasm` output path for `plugin_id`, if present.
    pub fn plugin_output_path(&self, plugin_id: &str) -> Option<&Path> {
        self.specs
            .iter()
            .find(|spec| spec.id == plugin_id)
            .map(|spec| spec.output_path.as_path())
    }

    /// Manually notifies the coordinator of a changed file path (useful for deterministic tests).
    pub fn notify_path(&self, path: PathBuf) {
        let _ = self.change_tx.send(path);
    }

    /// Drives one source-watch or rebuild lifecycle step.
    ///
    /// Resolves with a [`DevBuildEvent`] whenever a build starts, cancels, succeeds, or fails.
    pub async fn next_event(&mut self, logger: &Logger) -> DevBuildEvent {
        loop {
            if let Some(ev) = self.queued_events.pop_front() {
                return ev;
            }

            let next_deadline = self.pending_deadlines.values().copied().min();

            tokio::select! {
                maybe_path = self.change_rx.recv() => {
                    if let Some(raw_path) = maybe_path {
                        self.handle_changed_path(raw_path, logger).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }
                () = async {
                    if let Some(deadline) = next_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if next_deadline.is_some() => {
                    self.flush_due_builds(logger);
                }
                maybe_done = self.build_done_rx.recv() => {
                    if let Some((plugin_idx, generation, outcome)) = maybe_done {
                        self.handle_build_completion(plugin_idx, generation, outcome, logger);
                    }
                }
            }
        }
    }

    async fn handle_changed_path(&mut self, raw_path: PathBuf, logger: &Logger) {
        let mut plugin_indices = self.index.resolve_plugins(&raw_path);
        if plugin_indices.is_empty() {
            let canonical = tokio::fs::canonicalize(&raw_path)
                .await
                .unwrap_or_else(|_| raw_path.clone());
            if canonical != raw_path {
                plugin_indices = self.index.resolve_plugins(&canonical);
            }
        }
        if plugin_indices.is_empty() {
            return;
        }

        let deadline = tokio::time::Instant::now() + self.debounce;
        for plugin_idx in plugin_indices {
            self.pending_deadlines.insert(plugin_idx, deadline);

            // Cancel any stale in-flight build for this plugin immediately when a newer edit arrives.
            if let Some(stale) = self.in_flight.remove(&plugin_idx) {
                stale.handle.abort();
                self.next_generation += 1;
                self.latest_generation
                    .insert(plugin_idx, self.next_generation);
                let plugin_id = self.specs[plugin_idx].id.clone();
                logger.info(vec![format!(
                    "cancelled stale in-flight build for plugin {plugin_id} (newer edit detected)"
                )
                .into()]);
                self.queued_events
                    .push_back(DevBuildEvent::Cancelled { plugin_id });
            }
        }
    }

    fn flush_due_builds(&mut self, logger: &Logger) {
        let now = tokio::time::Instant::now();
        let mut due: Vec<usize> = self
            .pending_deadlines
            .iter()
            .filter_map(|(&idx, &deadline)| (deadline <= now).then_some(idx))
            .collect();
        due.sort_unstable();

        for plugin_idx in due {
            self.pending_deadlines.remove(&plugin_idx);
            self.spawn_plugin_build(plugin_idx, logger);
        }
    }

    /// Clears any pending debounce deadlines (and drains stale queued file events) and
    /// immediately triggers a rebuild for every configured plugin, cancelling stale in-flight builds.
    ///
    /// Returns the number of plugins scheduled for rebuild.
    pub fn rebuild_all(&mut self, logger: &Logger) -> usize {
        while self.change_rx.try_recv().is_ok() {}
        self.pending_deadlines.clear();
        let count = self.specs.len();
        for plugin_idx in 0..count {
            self.spawn_plugin_build(plugin_idx, logger);
        }
        count
    }

    fn spawn_plugin_build(&mut self, plugin_idx: usize, logger: &Logger) {
        if let Some(stale) = self.in_flight.remove(&plugin_idx) {
            stale.handle.abort();
        }

        self.next_generation += 1;
        let generation = self.next_generation;
        self.latest_generation.insert(plugin_idx, generation);

        let spec = self.specs[plugin_idx].clone();
        let plugin_id = spec.id.clone();
        logger.info(vec![
            format!("rebuilding wasm plugin {plugin_id}...").into(),
        ]);

        let done_tx = self.build_done_tx.clone();
        let signing_key = self.signing_key.clone();
        let semaphore = Arc::clone(&self.build_semaphore);
        let handle = tokio::spawn(async move {
            let Ok(_permit) = semaphore.acquire_owned().await else {
                return;
            };
            let outcome = build_single_plugin_with_signing(&spec, signing_key.as_deref()).await;
            let _ = done_tx.send((plugin_idx, generation, outcome));
        });

        self.in_flight
            .insert(plugin_idx, InFlightBuild { generation, handle });
        self.queued_events
            .push_back(DevBuildEvent::Started { plugin_id });
    }

    fn handle_build_completion(
        &mut self,
        plugin_idx: usize,
        generation: u64,
        outcome: PluginBuildOutcome,
        logger: &Logger,
    ) {
        if self.latest_generation.get(&plugin_idx).copied() != Some(generation) {
            return;
        }
        if self
            .in_flight
            .get(&plugin_idx)
            .is_some_and(|active| active.generation == generation)
        {
            self.in_flight.remove(&plugin_idx);
        }

        match outcome {
            Ok(success) => {
                logger.info(vec![
                    format!(
                        "built wasm plugin {} -> {} ({} bytes in {}ms)",
                        success.plugin_id,
                        success.output_path.display(),
                        success.bytes_written,
                        success.duration.as_millis()
                    )
                    .into(),
                ]);
                self.queued_events
                    .push_back(DevBuildEvent::Succeeded(success));
            }
            Err(err) => {
                let plugin_id = self.specs[plugin_idx].id.clone();
                logger.error(vec![
                    format!("wasm plugin build error (keeping previous .wasm active): {err}")
                        .into(),
                ]);
                self.queued_events.push_back(DevBuildEvent::Failed {
                    plugin_id,
                    error: err,
                });
            }
        }
    }

    /// Disposes all active source watchers and aborts any in-flight compiler tasks.
    pub async fn shutdown(mut self) {
        for watch in &mut self.watches {
            watch.dispose();
        }
        self.watches.clear();
        for (_, active) in self.in_flight.drain() {
            active.handle.abort();
        }
    }
}

impl Drop for DevWatchCoordinator {
    fn drop(&mut self) {
        for watch in &mut self.watches {
            watch.dispose();
        }
        for (_, active) in self.in_flight.drain() {
            active.handle.abort();
        }
    }
}

/// Resolves the active ML-DSA-65 signing session for `cordis dev`.
///
/// - When `--sign-key <path>` is passed, loads that persistent secret key.
/// - When neither `--allow-unsigned-wasm`, `--sign-key`, nor `--trust-key` is provided,
///   generates an ephemeral in-memory [`MlDsa65Keypair`], logs a concise notice, and returns
///   its secret key for build signing plus its public key for injection into the session
///   [`cordis_package_wasm::WasmTrustStore`].
pub fn resolve_dev_signing_session(
    options: &DevOptions,
    logger: &Logger,
) -> Result<(Option<Arc<MlDsa65SecretKey>>, Vec<MlDsa65PublicKey>), BuildError> {
    if let Some(ref key_path) = options.sign_key {
        let sk = load_secret_key(Path::new(key_path)).map_err(BuildError::Config)?;
        return Ok((Some(Arc::new(sk)), Vec::new()));
    }
    if !options.config.allow_unsigned_wasm && options.config.trust_keys.is_empty() {
        let keypair = MlDsa65Keypair::generate().map_err(|err| {
            BuildError::Io(format!(
                "failed to generate ephemeral ML-DSA-65 dev keypair: {err}"
            ))
        })?;
        logger.info(vec![
            format!(
                "ephemeral ML-DSA-65 dev signing enabled for this session (key_id: {}, in-memory only; production runs require `cordis keygen`, `cordis build --sign-key`, and `cordis run --trust-key`)",
                keypair.public_key().key_id()
            )
            .into(),
        ]);
        let pk = keypair.public_key().clone();
        let sk = keypair.secret_key().clone();
        return Ok((Some(Arc::new(sk)), vec![pk]));
    }
    Ok((None, Vec::new()))
}

async fn resolve_dev_signing_session_async(
    options: &DevOptions,
    logger: &Logger,
) -> Result<(Option<Arc<MlDsa65SecretKey>>, Vec<MlDsa65PublicKey>), BuildError> {
    if let Some(ref key_path) = options.sign_key {
        let sk = load_secret_key_async(Path::new(key_path))
            .await
            .map_err(BuildError::Config)?;
        return Ok((Some(Arc::new(sk)), Vec::new()));
    }
    if !options.config.allow_unsigned_wasm && options.config.trust_keys.is_empty() {
        let keypair = tokio::task::spawn_blocking(MlDsa65Keypair::generate)
            .await
            .map_err(|err| {
                BuildError::Io(format!(
                    "ephemeral ML-DSA-65 dev keypair generation task panicked: {err}"
                ))
            })?
            .map_err(|err| {
                BuildError::Io(format!(
                    "failed to generate ephemeral ML-DSA-65 dev keypair: {err}"
                ))
            })?;
        logger.info(vec![
            format!(
                "ephemeral ML-DSA-65 dev signing enabled for this session (key_id: {}, in-memory only; production runs require `cordis keygen`, `cordis build --sign-key`, and `cordis run --trust-key`)",
                keypair.public_key().key_id()
            )
            .into(),
        ]);
        let pk = keypair.public_key().clone();
        let sk = keypair.secret_key().clone();
        return Ok((Some(Arc::new(sk)), vec![pk]));
    }
    Ok((None, Vec::new()))
}

/// Executes `cordis dev [path]`:
/// 1. Loads and validates declared plugin builds and initializes ephemeral/explicit ML-DSA-65 signing.
/// 2. Compiles (and signs) all declared source plugins initially.
/// 3. Boots `NativeRuntime` in watch mode (`watch = true`) with explicit env map & session trust store.
/// 4. Watches plugin source directories and automatically rebuilds, signs, & hot-reloads on edit.
pub async fn run_dev(
    options: DevOptions,
    env_map: &BTreeMap<String, String>,
) -> Result<i32, BuildError> {
    let logger_service =
        build_logger(&options.config, true).map_err(|err| BuildError::Io(err.to_string()))?;
    let logger = logger_service.logger("dev");

    let (signing_key, extra_trust_keys) =
        resolve_dev_signing_session_async(&options, &logger).await?;

    let run_opts = BuildRunOptions {
        release: options.release,
        target: options.target.clone(),
        world: options.world.clone(),
        jobs: options.jobs,
        sign_key: options.sign_key.clone(),
        watch_ignore: options.watch_ignore.clone(),
        watch_extensions: options.watch_extensions.clone(),
    };
    let specs = load_plugin_builds_from_file(
        Path::new(&options.config.path),
        env_map,
        &options.config.plugin_builds,
        &run_opts,
    )?;

    if !specs.is_empty() {
        logger.info(vec![
            format!(
                "building {} WASM plugin(s) before starting dev runtime...",
                specs.len()
            )
            .into(),
        ]);
        let summary =
            build_all_plugins_with_signing(&specs, options.jobs, signing_key.clone()).await;
        for outcome in &summary.results {
            match outcome {
                Ok(success) => {
                    logger.info(vec![
                        format!(
                            "built {} -> {} ({} bytes in {}ms)",
                            success.plugin_id,
                            success.output_path.display(),
                            success.bytes_written,
                            success.duration.as_millis()
                        )
                        .into(),
                    ]);
                }
                Err(err) => {
                    eprintln!("cordis dev initial build error: {err}");
                }
            }
        }
        if !summary.is_ok() {
            return Ok(1);
        }
    }

    let mut worker_config = options.config;
    worker_config.env = options.env.clone();
    if worker_config.mode.is_none() {
        worker_config.mode = Some(crate::env_loader::resolve_effective_mode(
            &options.env,
            env_map,
        ));
    }
    worker_config.watch = true;
    worker_config.daemon.enabled = false;

    let mut runtime =
        NativeRuntime::boot_with_options(&worker_config, &logger, Some(env_map), &extra_trust_keys)
            .await
            .map_err(|err| BuildError::Io(err.to_string()))?;

    let mut coordinator = match DevWatchCoordinator::start_with_signing_and_jobs(
        runtime.fs(),
        specs,
        Duration::from_millis(options.debounce_ms),
        signing_key,
        options.jobs,
    ) {
        Ok(coordinator) => coordinator,
        Err(err) => {
            runtime.shutdown(None).await;
            return Err(err);
        }
    };
    coordinator.wait_ready().await;

    #[cfg(feature = "hmr")]
    let hmr_server = match DevHmrServer::start_for_runtime_with_debounce(
        &runtime,
        options.hmr_port,
        Some(options.debounce_ms),
    )
    .await
    {
        Ok(server) => server,
        Err(err) => {
            coordinator.shutdown().await;
            runtime.shutdown(None).await;
            return Err(err);
        }
    };

    #[cfg(all(feature = "template", not(feature = "hmr")))]
    let mut standalone_template_watchers =
        match attach_standalone_template_watchers(&runtime, Some(options.debounce_ms)) {
            Ok(watchers) => watchers,
            Err(err) => {
                coordinator.shutdown().await;
                runtime.shutdown(None).await;
                return Err(err);
            }
        };

    let watched_template_roots = {
        #[cfg(feature = "hmr")]
        {
            hmr_server.watched_template_root_count()
        }
        #[cfg(all(feature = "template", not(feature = "hmr")))]
        {
            standalone_template_watchers.len()
        }
        #[cfg(all(not(feature = "template"), not(feature = "hmr")))]
        {
            0usize
        }
    };

    let mut shortcut_rx = spawn_tty_shortcut_listener();

    logger.info(vec![
        format!(
            "cordis dev ready (config: {}, watching {} source target(s), {} wasm plugin(s), {} template root(s))",
            runtime.include().url(),
            coordinator.watched_count(),
            runtime.watched_wasm_count(),
            watched_template_roots
        )
        .into(),
    ]);
    #[cfg(feature = "hmr")]
    logger.info(vec![
        format!(
            "cordis dev HMR client ready at {}",
            hmr_server.client_script_url()
        )
        .into(),
    ]);
    if shortcut_rx.is_some() {
        logger.info(vec![SHORTCUT_HELP_HINT.into()]);
    }

    let shutdown_signal = loop {
        tokio::select! {
            sig = wait_for_termination_signal() => {
                logger.info(vec![format!("shutting down cordis dev ({sig})").into()]);
                break Some(sig);
            }
            () = runtime.next_watch_event(&logger) => {}
            event = coordinator.next_event(&logger) => {
                #[cfg(feature = "hmr")]
                {
                    hmr_server.forward_build_event(&event, |plugin_id| {
                        coordinator.plugin_output_path(plugin_id)
                    });
                }
                #[cfg(not(feature = "hmr"))]
                let _ = event;
            }
            maybe_cmd = async {
                match shortcut_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match maybe_cmd {
                    Some(ShortcutCommand::Help) => {
                        logger.info(vec![format_shortcut_help().into()]);
                    }
                    Some(ShortcutCommand::Rebuild) => {
                        let rebuilt = coordinator.rebuild_all(&logger);
                        if rebuilt == 0 {
                            logger.info(vec![
                                "reloading config (no plugin source builds configured)...".into(),
                            ]);
                        }
                        runtime.reload_config(&logger).await;
                    }
                    Some(ShortcutCommand::Status) => {
                        logger.info(vec![
                            format!(
                                "cordis dev status (config: {}, watching {} source target(s), {} wasm plugin(s), {} template root(s))",
                                runtime.include().url(),
                                coordinator.watched_count(),
                                runtime.watched_wasm_count(),
                                watched_template_roots
                            )
                            .into(),
                        ]);
                    }
                    Some(ShortcutCommand::Clear) => {
                        clear_terminal();
                    }
                    Some(ShortcutCommand::Quit) => {
                        logger.info(vec!["shutting down cordis dev (keyboard shortcut)".into()]);
                        break None;
                    }
                    None => {
                        shortcut_rx = None;
                    }
                }
            }
        }
    };

    #[cfg(feature = "hmr")]
    hmr_server.shutdown().await;
    #[cfg(all(feature = "template", not(feature = "hmr")))]
    for watcher in standalone_template_watchers.drain(..) {
        watcher.dispose();
    }
    coordinator.shutdown().await;
    runtime.shutdown(shutdown_signal).await;
    logger_service.flush();
    Ok(0)
}

#[cfg(feature = "template")]
pub(crate) fn resolve_template_watch_roots(runtime: &NativeRuntime) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(config_path) = runtime.include().url().to_file_path()
        && let Some(parent) = config_path.parent()
    {
        let canonical = super::types::canonicalize_best_effort(parent);
        if canonical.is_dir() {
            roots.push(canonical);
        }
    }
    roots
}

#[cfg(all(feature = "template", not(feature = "hmr")))]
fn attach_standalone_template_watchers(
    runtime: &NativeRuntime,
    debounce_ms: Option<u64>,
) -> Result<Vec<cordis_template::TemplateWatcher>, BuildError> {
    let Some(service) = runtime
        .ctx()
        .get_named::<cordis_template::TemplateService>(cordis_template::TEMPLATE_SERVICE_NAME)
    else {
        return Ok(Vec::new());
    };
    let effective_debounce = debounce_ms.or(Some(cordis_template::DEFAULT_TEMPLATE_DEBOUNCE_MS));
    let mut watchers = Vec::new();
    for root in resolve_template_watch_roots(runtime) {
        let url = Url::from_directory_path(&root).map_err(|()| {
            BuildError::Io(format!(
                "failed to convert template root {} to file:// URL",
                root.display()
            ))
        })?;
        let watcher = cordis_template::TemplateWatcher::watch_service(
            runtime.fs(),
            PathInput::from(url),
            &service,
            effective_debounce,
            None,
        )
        .map_err(|err| {
            BuildError::Io(format!(
                "failed to watch template root {}: {err}",
                root.display()
            ))
        })?;
        watchers.push(watcher);
    }
    Ok(watchers)
}

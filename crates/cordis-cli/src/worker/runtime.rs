use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use cordis_core::integrity::{Blake3Hash, IntegrityLedger, MlDsa65PublicKey};
#[cfg(feature = "hmr")]
use cordis_core::lock::lock;
use cordis_core::{Component, Context, Fiber, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::local::LocalFs;
use cordis_fs::{Fs, FsProvider, MountGuard, PathInput, WatchFilter, WatchOptions, Watcher};
#[cfg(feature = "hmr")]
use cordis_hmr::WasmHmr;
use cordis_include::{Include, IncludeConfig};
use cordis_logger::Logger;
use cordis_package_wasm::{
    ServerRouteRegistry, WasmFsScope, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest,
    WasmPluginObserver, WasmTrustPolicy,
};
use futures_util::future::join_all;
use futures_util::stream::{self, StreamExt};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::errors::{
    StartupErrorKind, classify_include_startup_error, classify_io_error_kind, io_err,
    is_not_found_message, startup_io_err,
};
use super::helpers::{
    boot_concurrency, canonicalize_best_effort, dispose_preloaded_and_root, resolve_base_url,
    resolve_preload_manifest, resolve_wasm_plugin_path,
};
use crate::builtin_registry::{
    BuiltinServiceContext, LiveEnvMap, WasmRpcBridges, build_builtin_components,
    register_wasm_rpc_bridges_live,
};
use crate::config::{EnvLoadOptions, SignalKind, WorkerConfig};
use crate::env_loader::build_env_config;
use crate::ipc::IpcError;

pub(super) const WATCH_DEBOUNCE: Duration = Duration::from_millis(40);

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

pub(super) struct WatchedWasmPlugin {
    pub(super) component: Component,
    pub(super) manifest: Arc<WasmPluginManifest>,
    pub(super) observer: WasmPluginObserver,
}

pub(super) struct DirWatchEntry {
    pub(super) watcher: Arc<Watcher>,
    pub(super) unsub: Option<Box<dyn FnOnce() + Send>>,
    /// Maps watched filenames (`<name>.wasm` and `<name>.wasm.sig`) in this canonical
    /// directory to their pre-canonicalized `.wasm` plugin path in O(1).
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
        if let Ok(mut names) = self.watched_names.lock() {
            names.clear();
        }
        self.watched_plugins.clear();
    }
}

pub(super) struct WasmReloadSuccess {
    pub(super) plugin_name: String,
    pub(super) new_component: Component,
    pub(super) new_observer: WasmPluginObserver,
    pub(super) replaced_fibers: usize,
}

pub(super) struct WasmReloadOutcome {
    pub(super) path: PathBuf,
    pub(super) result: Result<WasmReloadSuccess, String>,
}

pub(super) enum ConfigWatchEvent {
    Config,
    Env,
}

pub(super) struct EnvWatchEntry {
    pub(super) watcher: Arc<Watcher>,
    pub(super) unsub: Option<Box<dyn FnOnce() + Send>>,
}

impl EnvWatchEntry {
    pub(super) fn dispose(&mut self) {
        if let Some(unsub) = self.unsub.take() {
            unsub();
        }
        self.watcher.dispose();
    }
}

pub(super) fn effective_env_options(config: &WorkerConfig) -> EnvLoadOptions {
    let mut opts = config.env.clone();
    if opts.mode.is_none() {
        opts.mode = config.mode.clone();
    }
    opts
}

pub(super) enum ConfigReloadError {
    Env(String),
    Reload(String),
    Settle(String),
}

pub(super) struct ResolvedDeclarativePlugin {
    pub(super) canonical_path: PathBuf,
    pub(super) component: Component,
    pub(super) manifest: Arc<WasmPluginManifest>,
    pub(super) observer: WasmPluginObserver,
}

pub(super) struct ConfigReloadOutcome {
    pub(super) env_warnings: Vec<String>,
    pub(super) result: Result<Vec<ResolvedDeclarativePlugin>, ConfigReloadError>,
}

/// Live native Rust Cordis runtime shared by both `run_in_process` and `run_supervised_worker`.
pub struct NativeRuntime {
    pub(super) ctx: Context,
    pub(super) fs: Fs,
    pub(super) _fs_mount: MountGuard,
    pub(super) _rpc_bridges: WasmRpcBridges,
    pub(super) loader: WasmPluginLoader,
    pub(super) include: Include,
    pub(super) preloaded: Vec<PreloadedWasmPlugin>,
    pub(super) preloaded_paths: HashSet<PathBuf>,
    pub(super) watched_plugins: HashMap<PathBuf, WatchedWasmPlugin>,
    pub(super) dir_watchers: HashMap<PathBuf, DirWatchEntry>,
    pub(super) wasm_change_tx: mpsc::UnboundedSender<PathBuf>,
    pub(super) wasm_change_rx: Option<mpsc::UnboundedReceiver<PathBuf>>,
    pub(super) pending_wasm_reloads: BTreeSet<PathBuf>,
    pub(super) wasm_reload_deadline: Option<tokio::time::Instant>,
    pub(super) in_flight_reloads: JoinSet<WasmReloadOutcome>,
    pub(super) in_flight_paths: HashSet<PathBuf>,
    pub(super) in_flight_task_paths: HashMap<tokio::task::Id, PathBuf>,
    pub(super) wasm_reload_count: u64,
    pub(super) config_watcher: Option<Arc<Watcher>>,
    pub(super) config_watch_unsub: Option<Box<dyn FnOnce() + Send>>,
    pub(super) config_change_rx: Option<mpsc::UnboundedReceiver<ConfigWatchEvent>>,
    pub(super) config_reload_deadline: Option<tokio::time::Instant>,
    pub(super) in_flight_config_reload: Option<tokio::task::JoinHandle<ConfigReloadOutcome>>,
    pub(super) config_file_path: PathBuf,
    pub(super) env_options: EnvLoadOptions,
    pub(super) startup_process_env: Arc<BTreeMap<String, String>>,
    pub(super) live_env_map: LiveEnvMap,
    pub(super) watched_env_names: HashSet<String>,
    pub(super) extra_env_watchers: Vec<EnvWatchEntry>,
    pub(super) pending_env_reload: bool,
    pub(super) synced_include_components: HashMap<PathBuf, u64>,
    #[cfg(feature = "hmr")]
    pub(super) hmr: Arc<Mutex<Option<WasmHmr>>>,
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
    /// into the session [`cordis_package_wasm::WasmTrustStore`] (e.g. for ephemeral dev signing).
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
        ctx.provide(Arc::new(fs.clone())).map_err(|err| {
            io_err(
                std::io::ErrorKind::Other,
                format!("failed to provide root std:fs service: {err}"),
            )
        })?;
        ctx.provide_named("std:logger", Arc::new(logger.clone()))
            .map_err(|err| {
                io_err(
                    std::io::ErrorKind::Other,
                    format!("failed to provide root std:logger service: {err}"),
                )
            })?;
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
        let loader = WasmPluginLoader::with_profile(config.wasm_profile)
            .map_err(|err| {
                io_err(
                    std::io::ErrorKind::Other,
                    format!("failed to initialize WasmPluginLoader: {err}"),
                )
            })?
            .with_fs_scope(fs_scope)
            .with_trust_store(trust_store)
            .with_trust_policy(trust_policy);

        // Capture the immutable startup process environment once so every `.env` reload
        // preserves accurate process-over-file precedence.
        let startup_process_env: Arc<BTreeMap<String, String>> =
            Arc::new(std::env::vars().collect());
        let env_options = effective_env_options(config);

        // Register binary postcard WASM RPC host bridges on the root Context with a live
        // lock-guarded environment handle so `.env` reloads propagate in O(1) time.
        let shared_env_map = env_map.map(|m| Arc::new(m.clone()));
        let initial_live_env = shared_env_map
            .as_ref()
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::clone(&startup_process_env));
        let live_env_map: LiveEnvMap = Arc::new(RwLock::new(initial_live_env));
        let server_route_registry = ServerRouteRegistry::new();
        let rpc_bridges = register_wasm_rpc_bridges_live(
            &ctx,
            logger,
            &config.env_allow,
            Some(Arc::clone(&live_env_map)),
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
            outcome: Result<(PathBuf, cordis_package_wasm::CompiledWasmPlugin), IpcError>,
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
                                cordis_package_wasm::WasmHostError::Io { source, .. }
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

        let include_env = shared_env_map.as_ref().map(|m| {
            Arc::new(
                m.iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect::<HashMap<String, String>>(),
            )
        });
        let builtin_components = build_builtin_components(BuiltinServiceContext {
            fs: fs.clone(),
            loader: loader.clone(),
            logger: logger.clone(),
            base_dir: workspace_root_dir,
            server_route_registry,
            env_map: shared_env_map,
            allow_loopback_http: config.allow_loopback_http,
            #[cfg(feature = "http")]
            http_bridge: rpc_bridges.http_bridge().clone(),
            fs_root_override: Some(BuiltinServiceContext::new_root_override_slot()),
            logger_root_override: Some(BuiltinServiceContext::new_root_override_slot()),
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
                env: include_env,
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
                return Err(classify_include_startup_error(
                    &err,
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
            return Err(classify_include_startup_error(
                &err,
                kind,
                &config.path,
                &detail,
                msg,
            ));
        }

        let preloaded_paths: HashSet<PathBuf> = preloaded.iter().map(|p| p.path.clone()).collect();
        let (wasm_change_tx, wasm_change_rx) = mpsc::unbounded_channel();
        let config_file_path = include
            .url()
            .to_file_path()
            .unwrap_or_else(|()| PathBuf::from(&config.path));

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
            in_flight_task_paths: HashMap::new(),
            wasm_reload_count: 0,
            config_watcher: None,
            config_watch_unsub: None,
            config_change_rx: None,
            config_reload_deadline: None,
            in_flight_config_reload: None,
            config_file_path,
            env_options,
            startup_process_env,
            live_env_map,
            watched_env_names: HashSet::new(),
            extra_env_watchers: Vec::new(),
            pending_env_reload: false,
            synced_include_components: HashMap::new(),
            #[cfg(feature = "hmr")]
            hmr: Arc::new(Mutex::new(None)),
        };

        if config.watch {
            let (cfg_tx, cfg_rx) = mpsc::unbounded_channel();
            let base_url = runtime.include.url().clone();
            let watch_dir = base_url.join("./").unwrap_or_else(|_| base_url.clone());
            let watched_cfg_names: Arc<HashSet<String>> = Arc::new(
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

            let mut same_dir_env_names: HashSet<String> = HashSet::new();
            let mut extra_env_dirs: HashMap<PathBuf, HashSet<String>> = HashMap::new();
            if !runtime.env_options.no_env {
                let env_cfg = build_env_config(&runtime.env_options);
                let candidates =
                    cordis_env::resolve_env_files(&env_cfg, &runtime.startup_process_env);
                let config_dir = runtime
                    .config_file_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let config_dir_canon = canonicalize_best_effort(config_dir);

                for cand in candidates {
                    let cand_path = Path::new(&cand);
                    let resolved = if cand_path.is_absolute() {
                        cand_path.to_path_buf()
                    } else {
                        config_dir.join(cand_path)
                    };
                    let Some(file_name) = resolved
                        .file_name()
                        .and_then(|n| n.to_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                    else {
                        continue;
                    };
                    let parent_dir = resolved
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(canonicalize_best_effort)
                        .unwrap_or_else(|| config_dir_canon.clone());
                    if parent_dir == config_dir_canon {
                        same_dir_env_names.insert(file_name.clone());
                        runtime.watched_env_names.insert(file_name);
                    } else {
                        runtime.watched_env_names.insert(cand);
                        extra_env_dirs
                            .entry(parent_dir)
                            .or_default()
                            .insert(file_name);
                    }
                }
            }

            let watched_env_names_arc = Arc::new(same_dir_env_names);
            let filter_cfg_names = Arc::clone(&watched_cfg_names);
            let filter_env_names = Arc::clone(&watched_env_names_arc);
            let watch_opts = WatchOptions {
                filter: Some(WatchFilter::Predicate(Arc::new(
                    move |rel: &str, is_dir: bool| {
                        !is_dir
                            && (filter_cfg_names.contains(rel) || filter_env_names.contains(rel))
                    },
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
            let cb_cfg_names = Arc::clone(&watched_cfg_names);
            let cb_env_names = Arc::clone(&watched_env_names_arc);
            let main_tx = cfg_tx.clone();
            let cfg_unsub = cfg_watcher.on_change(move |changed_url| {
                let changed_name = changed_url.path().rsplit('/').next().unwrap_or("");
                if cb_env_names.contains(changed_name) {
                    let _ = main_tx.send(ConfigWatchEvent::Env);
                } else if cb_cfg_names.contains(changed_name) {
                    let _ = main_tx.send(ConfigWatchEvent::Config);
                }
            });

            for (dir, names) in extra_env_dirs {
                let names_arc = Arc::new(names);
                let filter_names = Arc::clone(&names_arc);
                let dir_input = match url::Url::from_directory_path(&dir) {
                    Ok(url) => PathInput::from(url),
                    Err(()) => PathInput::from(dir.to_string_lossy().into_owned()),
                };
                let env_watch_opts = WatchOptions {
                    filter: Some(WatchFilter::Predicate(Arc::new(
                        move |rel: &str, is_dir: bool| !is_dir && filter_names.contains(rel),
                    ))),
                    debounce_ms: None,
                };
                match fs.watch(dir_input, env_watch_opts) {
                    Ok(watcher) => {
                        let cb_names = Arc::clone(&names_arc);
                        let env_tx = cfg_tx.clone();
                        let unsub = watcher.on_change(move |changed_url| {
                            let changed_name = changed_url.path().rsplit('/').next().unwrap_or("");
                            if cb_names.contains(changed_name) {
                                let _ = env_tx.send(ConfigWatchEvent::Env);
                            }
                        });
                        runtime.extra_env_watchers.push(EnvWatchEntry {
                            watcher,
                            unsub: Some(unsub),
                        });
                    }
                    Err(err) => {
                        logger.warn(vec![
                            format!("failed to watch .env directory {}: {err}", dir.display())
                                .into(),
                        ]);
                    }
                }
            }

            runtime.config_watcher = Some(cfg_watcher);
            runtime.config_watch_unsub = Some(cfg_unsub);
            runtime.config_change_rx = Some(cfg_rx);
            runtime.wasm_change_rx = Some(wasm_change_rx);

            runtime.register_preloaded_wasm_watches(logger);
            runtime.sync_declarative_wasm_watches(logger).await;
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

    /// Returns the active [`WasmPluginLoader`] for this runtime.
    pub fn wasm_loader(&self) -> &WasmPluginLoader {
        &self.loader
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
        #[cfg(feature = "hmr")]
        if let Some(observer) = self.attached_hmr().and_then(|h| h.latest_observer(path)) {
            return Some(observer);
        }
        self.resolve_watched_plugin(path)
            .map(|entry| entry.observer.clone())
    }

    #[cfg(feature = "hmr")]
    pub(crate) fn attach_hmr(&self, hmr: WasmHmr) -> Arc<Mutex<Option<WasmHmr>>> {
        for (canonical_path, watched) in &self.watched_plugins {
            let _ = hmr.register(
                canonical_path,
                watched.component.clone(),
                (*watched.manifest).clone(),
                Some(watched.observer.clone()),
            );
        }
        *lock(&self.hmr) = Some(hmr);
        Arc::clone(&self.hmr)
    }

    #[cfg(feature = "hmr")]
    pub(super) fn attached_hmr(&self) -> Option<WasmHmr> {
        lock(&self.hmr).clone()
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

    /// Returns the O(1) set of active `.env` candidate filenames/paths watched by this runtime
    /// (empty when `watch` is disabled or `--no-env` is set).
    pub fn watched_env_names(&self) -> &HashSet<String> {
        &self.watched_env_names
    }

    /// Returns a cloned snapshot of the live environment map currently served to WASM RPC bridges.
    pub fn env_snapshot(&self) -> Arc<BTreeMap<String, String>> {
        Arc::clone(&self.live_env_map.read().unwrap_or_else(|p| p.into_inner()))
    }

    fn resolve_watched_plugin(&self, path: &Path) -> Option<&WatchedWasmPlugin> {
        if let Some(entry) = self.watched_plugins.get(path) {
            return Some(entry);
        }
        let canonical = canonicalize_best_effort(path);
        self.watched_plugins.get(&canonical)
    }

    pub(super) fn resolve_watched_key(&self, path: &Path) -> Option<PathBuf> {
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
        for mut entry in self.extra_env_watchers.drain(..) {
            entry.dispose();
        }
        self.watched_env_names.clear();
        self.pending_env_reload = false;
        self.config_change_rx = None;
        self.config_reload_deadline = None;
        if let Some(handle) = self.in_flight_config_reload.take() {
            handle.abort();
            let _ = handle.await;
        }
        self.wasm_change_rx = None;
        for (_, mut entry) in self.dir_watchers.drain() {
            entry.dispose();
        }
        self.pending_wasm_reloads.clear();
        self.wasm_reload_deadline = None;
        self.in_flight_reloads.abort_all();
        while self.in_flight_reloads.join_next().await.is_some() {}
        self.in_flight_paths.clear();
        self.in_flight_task_paths.clear();
        self.watched_plugins.clear();
        #[cfg(feature = "hmr")]
        {
            *lock(&self.hmr) = None;
        }

        let signal_name = signal.map(SignalKind::as_str);
        let include = &self.include;
        let preloaded = &self.preloaded;
        let ctx = &self.ctx;
        let rpc_bridges = &self._rpc_bridges;
        let _ = ctx
            .shutdown_with_teardown(signal_name, || async move {
                if let Err(err) = include.dispose().await {
                    let message =
                        format!("failed to dispose include config {}: {err}", include.url());
                    if let Some(logger) = ctx.get_named::<Logger>("std:logger") {
                        logger.error(vec![message.into()]);
                    } else {
                        eprintln!("{message}");
                    }
                }
                dispose_preloaded_and_root(preloaded, ctx).await;
                rpc_bridges.dispose();
                Ok(())
            })
            .await;
    }
}

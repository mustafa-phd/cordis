//! Native Cordis worker runtime, unified debounced watch coordinator,
//! and supervised IPC worker loop.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cordis_core::Context;
use cordis_fs::{Fs, LocalFs};
use cordis_include::{ComponentMap, Include, IncludeConfig};
use cordis_logger::{Logger, LoggerService};
use cordis_package_wasm::{WasmPluginLoader, WasmResourceLimits};
use tokio::net::UnixStream;

use crate::builtin_registry::{
    RegisteredWasmBridges, register_builtin_components, register_wasm_rpc_bridges,
};
use crate::config::{EnvLoadOptions, SignalKind, WorkerConfig};
use crate::env_loader::{load_cli_env_for_config_with_process_env, resolve_cli_env_files};
use crate::ipc::{
    DEFAULT_MAX_FRAME_SIZE, ExitPayload, IpcError, IpcMessage, StartPayload,
    async_io::{read_frame, write_frame},
};

/// Generic bounded debounced watch coordinator shared by `cordis dev` and worker hot-reload.
#[derive(Debug)]
pub struct WatchDebouncer<T: Eq + std::hash::Hash> {
    window: Duration,
    pending: HashSet<T>,
    deadline: Option<Instant>,
}
impl<T: Eq + std::hash::Hash> WatchDebouncer<T> {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            pending: HashSet::new(),
            deadline: None,
        }
    }
    pub fn push(&mut self, item: T, now: Instant) {
        self.pending.insert(item);
        self.deadline = Some(now + self.window);
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
    pub fn drain_ready(&mut self, now: Instant) -> Option<Vec<T>> {
        if now < self.deadline? {
            return None;
        }
        self.deadline = None;
        Some(self.pending.drain().collect())
    }
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn build_logger(config: &WorkerConfig) -> Arc<LoggerService> {
    let svc = LoggerService::new();
    if let Some(ref lvl) = config.log_level {
        svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| lvl.clone()));
    }
    Arc::new(svc)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupErrorKind {
    MissingConfig { path: String },
    BootFailed { message: String },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupError {
    pub kind: StartupErrorKind,
}
impl StartupError {
    fn boot(e: impl fmt::Display) -> Self {
        Self {
            kind: StartupErrorKind::BootFailed {
                message: e.to_string(),
            },
        }
    }
}
impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            StartupErrorKind::MissingConfig { path } => write!(f, "config file not found: {path}"),
            StartupErrorKind::BootFailed { message } => f.write_str(message),
        }
    }
}
impl std::error::Error for StartupError {}

pub fn format_startup_error(prefix: &str, err: &dyn fmt::Display, path: Option<&str>) -> String {
    path.map_or_else(
        || format!("{prefix}: {err}"),
        |p| format!("{prefix} ({p}): {err}"),
    )
}

/// Resolves all `.env` file paths that dev/watch mode should monitor, using `resolve_cli_env_files`
/// so absolute `--env-file` paths are never dropped.
pub fn resolve_watched_env_paths(
    config_file_path: &Path,
    env_options: &EnvLoadOptions,
    process_env: &BTreeMap<String, String>,
) -> Vec<PathBuf> {
    if env_options.no_env {
        return Vec::new();
    }
    let Ok(candidates) = resolve_cli_env_files(env_options, process_env) else {
        return Vec::new();
    };
    let dir = config_file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    candidates
        .into_iter()
        .map(|c| {
            let p = Path::new(&c);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                dir.join(p)
            }
        })
        .collect()
}

pub struct NativeRuntime {
    ctx: Context,
    include: Include,
    bridges: RegisteredWasmBridges,
    watched_env_paths: Vec<PathBuf>,
}
impl NativeRuntime {
    pub fn ctx(&self) -> &Context {
        &self.ctx
    }
    pub fn include(&self) -> &Include {
        &self.include
    }
    pub fn watched_env_paths(&self) -> &[PathBuf] {
        &self.watched_env_paths
    }
    pub async fn boot(config: &WorkerConfig, logger: &Logger) -> Result<Self, StartupError> {
        Self::boot_with_env(config, logger, Some(&std::env::vars().collect())).await
    }

    pub async fn boot_with_env(
        config: &WorkerConfig,
        logger: &Logger,
        explicit_env: Option<&BTreeMap<String, String>>,
    ) -> Result<Self, StartupError> {
        config.validate_plugins().map_err(StartupError::boot)?;
        let cwd = || std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let base_dir = config.base_url.as_ref().map_or_else(cwd, PathBuf::from);
        let cfg_p = Path::new(&config.path);
        let cfg_path = if cfg_p.is_absolute() {
            cfg_p.to_path_buf()
        } else {
            base_dir.join(cfg_p)
        };
        if !cfg_path.exists() {
            let path = cfg_path.display().to_string();
            return Err(StartupError {
                kind: StartupErrorKind::MissingConfig { path },
            });
        }
        let penv = explicit_env
            .cloned()
            .unwrap_or_else(|| std::env::vars().collect());
        let cfg_str = cfg_path.to_string_lossy().into_owned();
        let env_map = Arc::new(
            load_cli_env_for_config_with_process_env(&cfg_str, &config.env, &penv)
                .map_or_else(|_| penv.clone(), |r| r.loaded.env.as_map().clone()),
        );
        let (ctx, fs) = (Context::new(), Fs::new());
        fs.mount("file://", Arc::new(LocalFs::new()))
            .map_err(StartupError::boot)?;
        ctx.provide(Arc::new(fs.clone()))
            .map_err(StartupError::boot)?;
        ctx.provide_named("std:logger", Arc::new(logger.clone()))
            .map_err(StartupError::boot)?;

        let bridges = register_wasm_rpc_bridges(
            &ctx,
            logger,
            &config.env_allow,
            Some(Arc::clone(&env_map)),
            config.allow_loopback_http,
        )
        .map_err(StartupError::boot)?;
        let components = ComponentMap::new();
        register_builtin_components(
            &components,
            fs.clone(),
            logger.clone(),
            Some(base_dir),
            Some(Arc::clone(&env_map)),
            bridges.route_registry.clone(),
            config.allow_loopback_http,
            #[cfg(feature = "http")]
            Some(bridges.http_bridge.clone()),
        );
        let limits = WasmResourceLimits::from_profile(config.wasm_profile);
        let loader = WasmPluginLoader::new(limits).map_err(StartupError::boot)?;
        let ienv: HashMap<String, String> = env_map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let icfg = IncludeConfig {
            path: cfg_str,
            mode: config.mode.clone(),
            initial: None,
            patches: Vec::new(),
            watch: false,
            env: Some(Arc::new(ienv)),
        };
        let include =
            Include::start_with_wasm_loader(ctx.clone(), fs, icfg, components, loader, None)
                .await
                .map_err(StartupError::boot)?;
        include.settle().await.map_err(StartupError::boot)?;
        let watched_env_paths = resolve_watched_env_paths(&cfg_path, &config.env, &penv);
        Ok(Self {
            ctx,
            include,
            bridges,
            watched_env_paths,
        })
    }

    pub async fn shutdown(self, _signal: Option<SignalKind>) {
        let _ = self.include.dispose().await;
        let _ = self.ctx.fiber().dispose().await;
        self.bridges.dispose();
    }
}

pub async fn run_in_process_with_env(
    config: WorkerConfig,
    explicit_env: Option<&BTreeMap<String, String>>,
) -> Result<i32, StartupError> {
    let svc = build_logger(&config);
    let rt = NativeRuntime::boot_with_env(&config, &svc.logger("cordis"), explicit_env).await?;
    let _ = tokio::signal::ctrl_c().await;
    rt.shutdown(Some(SignalKind::SigInt)).await;
    Ok(0)
}

pub async fn run_supervised_worker(socket_path: &Path) -> Result<i32, IpcError> {
    let mut stream = UnixStream::connect(socket_path).await?;
    let Some(IpcMessage::ConfigBootstrap(bs)) =
        read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE).await?
    else {
        return Ok(1);
    };
    let svc = build_logger(&bs.config);
    let rt = match NativeRuntime::boot(&bs.config, &svc.logger("worker")).await {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cordis worker boot error: {e}");
            return Ok(1);
        }
    };
    let start = IpcMessage::Start(StartPayload {
        daemon: bs.config.daemon.clone(),
    });
    write_frame(&mut stream, &start, DEFAULT_MAX_FRAME_SIZE).await?;
    loop {
        tokio::select! {
            msg = read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE) => match msg? {
                Some(IpcMessage::Exit(ExitPayload { signal, .. })) => { rt.shutdown(signal).await; return Ok(0); }
                None => { rt.shutdown(None).await; return Ok(0); }
                _ => {}
            },
            _ = tokio::signal::ctrl_c() => { rt.shutdown(Some(SignalKind::SigInt)).await; return Ok(0); }
        }
    }
}

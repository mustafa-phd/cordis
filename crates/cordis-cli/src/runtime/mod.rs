use crate::config::{WorkerConfig, builtin_service_feature};
use crate::env::{CliEnvResult, EnvConfig, EnvLoadOptions, FsFileReader, load_cli_env_for_config, load_env_with_config, resolve_cli_env_files};
#[cfg(feature = "hmr")]
use crate::hmr::{HmrConfig, WasmHmr};
use crate::include::{ComponentMap, Include, IncludeConfig};
use crate::ipc::{ExitPayload, HeartbeatPayload, IpcError, IpcMessage, ShutdownSignals, StartPayload, read_frame, write_frame};
use crate::signing::{load_trust_store_from_paths_with_fallback, write_file_atomic};
use crate::yaml::PatchOptions;
use crate::{DEFAULT_MAX_FRAME_SIZE, DEFAULT_WATCH_MAX_PENDING, MAX_WASM_FILE_BYTES, ensure, now_epoch_ms, wasm_bridges};
use cordis_core::lock::{lock, read};
use cordis_core::{Component as CoreComponent, Context, CoreError, EffectOutput, FiberState};
use cordis_fs::{
  ConfineError, Fs, LocalFs, MountGuard, WatchFilter, WatchOptions, Watcher, canonicalize_under_canon_root, has_traversal_or_abs, non_empty_parent, parent_dir_or_dot, resolve_relative_path,
};
#[cfg(feature = "http")]
use cordis_http::{Http, HttpConfig};
use cordis_integrity::{FxHashSet, IntegrityLedger, MlDsa65PublicKey, TrustStore};
use cordis_logger::{ConsoleExporter, ExporterConfig, FileExporter, FileExporterConfig, LogValue, Logger, LoggerService, RotationPolicy};
use cordis_package_wasm::{WasmPluginLoader, WasmResourceLimits, WasmTrustPolicy};
use cordis_spec::value::ConfigValue;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::{sync::mpsc, task::JoinHandle};
use url::Url;

pub struct RegisteredWasmBridges {
  pub live_env: LiveEnvMap,
  pub route_registry: wasm_bridges::ServerRouteRegistry,
  pub kv_store: wasm_bridges::KvStore,
  pub variables_store: wasm_bridges::VariablesStore,
  pub messaging_broker: cordis_package_wasm::MessagingBroker,
  pub messaging_backend: Arc<cordis_package_wasm::MemoryMessagingBackend>,
  #[cfg(feature = "http")]
  http_bridge_ctx: Option<Context>,
}
pub struct NativeRuntime {
  ctx: Context,
  prelude_include: Option<Include>,
  include: Include,
  loader: WasmPluginLoader,
  bridges: RegisteredWasmBridges,
  env_reload: EnvReloadRegistry,
  #[cfg(feature = "template")]
  template_services: TemplateServiceRegistry,
  logger: Logger,
  ledger_out: Option<PathBuf>,
  kv_store_path: Option<PathBuf>,
  otlp_exporter: Option<cordis_package_wasm::OtlpExporterHandle>,
  _fs_mount: MountGuard,
  _wasm_fs_mount: MountGuard,
  watched_env_paths: Vec<PathBuf>,
  env_watches: EnvWatchGuard,
  env_watch_task: Option<JoinHandle<()>>,
}

#[cfg(feature = "template")]
type TemplateEntry = (Arc<cordis_template::TemplateService>, Option<PathBuf>, Vec<PathBuf>);
#[cfg(feature = "template")]
#[derive(Default)]
struct State {
  entries: HashMap<u64, TemplateEntry>,
  listeners: HashMap<u64, Arc<dyn Fn(TemplateServiceEvent) + Send + Sync>>,
  archived_ledger: IntegrityLedger,
}
#[cfg(feature = "template")]
#[derive(Clone, Default)]
pub struct TemplateServiceRegistry {
  state: Arc<Mutex<State>>,
  next_id: Arc<AtomicU64>,
}
pub struct BuiltinComponentDeps {
  pub fs: Fs,
  pub logger: Logger,
  pub base_dir: Option<PathBuf>,
  pub env_map: Option<Arc<BTreeMap<String, String>>>,
  pub route_registry: wasm_bridges::ServerRouteRegistry,
  pub allow_loopback_http: bool,
  pub wasm_loader: Option<WasmPluginLoader>,
  pub env_reload: Option<EnvReloadRegistry>,
  #[cfg(feature = "template")]
  pub template_registry: Option<TemplateServiceRegistry>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupError {
  pub kind: StartupErrorKind,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupErrorKind {
  MissingConfig { path: String },
  BootFailed { message: String },
}
#[cfg(feature = "template")]
pub enum TemplateServiceEvent {
  Added(Arc<cordis_template::TemplateService>),
  Removed(Arc<cordis_template::TemplateService>),
}
pub const WASM_HTTP_BRIDGE_SERVICE: &str = "std:wasm-http-bridge";
pub const WASM_MESSAGING_BROKER_SERVICE: &str = "std:wasm-messaging-broker";
pub const SSR_BRIDGE_SERVICE: &str = "std:ssr-bridge";
pub type LiveEnvMap = Arc<RwLock<Arc<BTreeMap<String, String>>>>;

pub fn format_startup_error(prefix: &str, err: &dyn fmt::Display, path: Option<&str>) -> String {
  path.map_or_else(|| format!("{prefix}: {err}"), |p| format!("{prefix} ({p}): {err}"))
}
#[cfg(any(feature = "hmr", feature = "builder", feature = "template"))]
pub(crate) fn is_default_ignored_watch_dir(seg: &str) -> bool {
  crate::signing::DEFAULT_IGNORED_WATCH_DIRS.contains(&seg)
}

impl StartupError {
  fn boot(e: impl fmt::Display) -> Self {
    Self { kind: StartupErrorKind::BootFailed { message: e.to_string() } }
  }
}

impl RegisteredWasmBridges {
  pub fn dispose(&self) {
    #[cfg(feature = "server")]
    self.route_registry.detach_http_bridge();
  }
}

pub fn build_logger(config: &WorkerConfig) -> Result<Arc<LoggerService>, StartupError> {
  let svc = LoggerService::new();
  config.log_level.as_ref().into_iter().for_each(|lvl| svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| lvl.clone())));
  let base_cfg = config.log_format.map_or_else(ExporterConfig::default, |f| ExporterConfig::default().with_format(f));
  let console = Arc::new(ConsoleExporter::try_with_config(base_cfg.clone().with_ansi(config.color.should_color_stderr())).map_err(StartupError::boot)?);
  svc.console_exporter_id().into_iter().for_each(|id| _ = svc.remove_exporter(id));
  svc.try_register_exporter(console).map_err(StartupError::boot)?;
  let rotation = config.log_rotate.as_deref().map_or(Ok(RotationPolicy::None), |s| s.parse::<RotationPolicy>().map_err(StartupError::boot))?;
  ensure(config.log_max_files != Some(0), || StartupError::boot("`--log-max-files` must be greater than zero"))?;
  ensure(!(config.log_file.as_deref().is_none_or(|f| f.trim().is_empty()) && (config.log_rotate.is_some() || config.log_max_files.is_some())), || {
    StartupError::boot("`--log-rotate` and `--log-max-files` require `--log-file`")
  })?;
  if let Some(ref path) = config.log_file {
    let fcfg = FileExporterConfig::new(path).with_exporter_config(base_cfg.with_ansi(false)).with_rotation(rotation).with_max_files(config.log_max_files);
    svc.try_register_exporter(Arc::new(FileExporter::new(fcfg).map_err(|e| StartupError::boot(format!("failed to open log file `{path}`: {e}")))?)).map_err(StartupError::boot)?;
  }
  Ok(Arc::new(svc))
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

pub fn build_runtime_trust_store(trust_keys: &[String], extra_keys: &[MlDsa65PublicKey], primary_base: Option<&Path>, fallback_base: Option<&Path>) -> Result<Option<TrustStore>, String> {
  (!trust_keys.is_empty() || !extra_keys.is_empty())
    .then(|| {
      let mut store = if trust_keys.is_empty() { TrustStore::new() } else { load_trust_store_from_paths_with_fallback(trust_keys, primary_base, fallback_base)? };
      extra_keys.iter().try_for_each(|pk| store.insert_with_roles(pk.clone(), cordis_integrity::KeyRoles::WASM_PLUGIN).map(|_| ()).map_err(|e| e.to_string()))?;
      Ok(store)
    })
    .transpose()
}

#[derive(Default)]
pub struct BootOptions<'a> {
  pub base_process_env: Option<&'a BTreeMap<String, String>>,
  pub preloaded_env: Option<&'a CliEnvResult>,
  pub extra_trust_keys: &'a [MlDsa65PublicKey],
  pub port_fallback: Option<bool>,
  pub inject_hmr_client: bool,
}

mod boot;
mod builtins;
mod cli_service;
mod config;
mod env_reload;
mod in_memory_sql;
mod services;

#[cfg(feature = "builder")]
pub(crate) use boot::flush_logger_async;
pub use boot::{
  WatchBatch, WatchDebouncer, build_logger_async, matches_env_watch_path, next_debounced_batch, run_debounced_channel_loop, run_in_process_with_boot_options, run_in_process_with_env,
  run_supervised_worker,
};
pub(crate) use boot::{build_slsa_provenance_policy, build_tuf_freshness_policy, load_kv_store_snapshot};
use builtins::{boot_blocking, ce, emit_wasm_log, pn, register_builtin_components_internal};
#[cfg(feature = "template")]
pub(crate) use builtins::{collect_template_paths_in_dir, read_templates_under_dir};
pub use builtins::{register_builtin_components_with_live_env, register_builtin_components_with_wasm_loader};
pub use cli_service::{
  CLI_SERVICE_NAME, CliActionHandler, CliArgSpec, CliArgValue, CliCommandHandle, CliErrorEvent, CliErrorPayload, CliExecuteEvent, CliInvocation, CliOptionDef, CliService, CliTypeParser,
  parse_cli_value, register_cli_service,
};
#[cfg(feature = "hmr")]
pub use config::DeclarativeHmrConfig;
#[cfg(feature = "hmr")]
use config::parse_hmr_plugin_config;
#[cfg(feature = "server")]
use config::parse_server_plugin_config;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
pub use config::parse_template_config_value;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
use config::parse_template_plugin_config;
pub use config::{DeclarativeLoggerConfig, parse_env_config_value, validate_builtin_service_config};
pub(crate) use config::{OtlpCliOverrides, build_otlp_exporter_config, decode_cv};
use config::{apply_declarative_logger_config, parse_include_plugin_config, parse_logger_plugin_config, resolve_relative_if_local, start_include_with_opt_loader};
pub(crate) use env_reload::EnvWatchGuard;
use env_reload::{EnvPopulateTracker, load_env_for_context};
pub use env_reload::{EnvReloadRegistry, LiveEnvReader, resolve_watched_env_paths};
use services::{
  EnvWatchCtx, arm_env_watchers, collect_confined_env_watch_targets, emit_log, reg_async, reg_sync, register_wasm_rpc_bridges, resolve_blob_store_path, resolve_kv_store_path, spawn_env_watcher_task,
  sync_disposer, warn_clamped_wasi_preopened_dirs,
};
pub use services::{InMemorySqlLimits, sql_store_with_limits};
pub(crate) use services::{default_sql_store, resolve_host_wasi_preopened_dirs};

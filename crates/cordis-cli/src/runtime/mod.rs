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
struct EnvReloadEntry {
  ctx: Context,
  config: EnvConfig,
  reader_dir: PathBuf,
  has_base_dir: bool,
  process_env: Arc<BTreeMap<String, String>>,
  populate_tracker: Option<Arc<Mutex<EnvPopulateTracker>>>,
}
struct EnvPopulateTracker {
  live_env: LiveEnvMap,
  populated: BTreeMap<String, String>,
}
impl EnvPopulateTracker {
  fn new(live_env: LiveEnvMap) -> Self {
    Self { live_env, populated: BTreeMap::new() }
  }
  fn apply(&mut self, loaded: &crate::env::LoadedEnv) {
    let mut desired = BTreeMap::new();
    for key in &loaded.file_keys {
      if crate::env::is_dangerous_env_key(key) {
        continue;
      }
      if let Some(val) = loaded.env.get(key) {
        desired.insert(key.clone(), val.to_owned());
      }
    }
    let mut guard = cordis_core::lock::write(&self.live_env);
    let mut next_map = (**guard).clone();
    for (k, prev_v) in &self.populated {
      if !desired.contains_key(k) && next_map.get(k) == Some(prev_v) {
        next_map.remove(k);
      }
    }
    let mut next_populated = BTreeMap::new();
    for (k, v) in desired {
      let can_write = match self.populated.get(&k) {
        Some(prev_v) => next_map.get(&k) == Some(prev_v),
        None => !next_map.contains_key(&k),
      };
      if can_write {
        next_map.insert(k.clone(), v.clone());
        next_populated.insert(k, v);
      }
    }
    *guard = Arc::new(next_map);
    self.populated = next_populated;
  }
  fn restore(&mut self) {
    let prev = std::mem::take(&mut self.populated);
    if prev.is_empty() {
      return;
    }
    let mut guard = cordis_core::lock::write(&self.live_env);
    let mut next_map = (**guard).clone();
    for (k, written_v) in prev {
      if next_map.get(&k) == Some(&written_v) {
        next_map.remove(&k);
      }
    }
    *guard = Arc::new(next_map);
  }
}
struct PrefetchedEnvReader(HashMap<String, Result<String, crate::env::EnvError>>);
impl crate::env::FileReader for PrefetchedEnvReader {
  fn read_to_string(&self, path: &str) -> Result<String, crate::env::EnvError> {
    self.0.get(path).cloned().unwrap_or_else(|| Err(crate::env::EnvError::NotFound(path.to_owned())))
  }
}
async fn read_env_file_via_fs(fs: &Fs, path: &str, reader_dir: &Path, has_base_dir: bool) -> Result<String, crate::env::EnvError> {
  use futures_util::StreamExt;
  let input = if has_base_dir && fs.base_url().is_some_and(|u| u.scheme() == "file") {
    Url::from_file_path(resolve_relative_path(reader_dir, path)).map_or_else(|()| cordis_fs::PathInput::from(path), cordis_fs::PathInput::from)
  } else {
    cordis_fs::PathInput::from(path)
  };
  let file = fs.file(input).map_err(|e| map_fs_env_err(path, &e))?;
  let mut stream = file.stream().map_err(|e| map_fs_env_err(path, &e))?;
  let mut buf = Vec::new();
  while let Some(chunk) = stream.next().await {
    let bytes = chunk.map_err(|e| map_fs_env_err(path, &e))?;
    if buf.len().saturating_add(bytes.len()) > crate::env::DEFAULT_MAX_ENV_FILE_BYTES {
      return Err(crate::env::EnvError::Io(format!("env file `{path}` exceeds maximum allowed size of {} bytes", crate::env::DEFAULT_MAX_ENV_FILE_BYTES)));
    }
    buf.extend_from_slice(&bytes);
  }
  String::from_utf8(buf).map_err(|e| crate::env::EnvError::Io(format!("env file `{path}` is not valid UTF-8: {e}")))
}
fn map_fs_env_err(path: &str, err: &cordis_fs::FsError) -> crate::env::EnvError {
  match err.code {
    cordis_fs::FsErrorCode::NotFound => crate::env::EnvError::NotFound(path.to_owned()),
    cordis_fs::FsErrorCode::PermissionDenied => crate::env::EnvError::PermissionDenied(err.to_string()),
    _ => crate::env::EnvError::Io(err.to_string()),
  }
}
async fn load_env_for_context(ctx: &Context, reader_dir: &Path, has_base_dir: bool, process_env: &Arc<BTreeMap<String, String>>, cfg: &EnvConfig) -> Result<crate::env::LoadedEnv, CoreError> {
  if let Some(ctx_fs) = ctx.get_service::<Fs>() {
    let files = crate::env::try_resolve_env_files(cfg, process_env).map_err(|e| ce("@cordisjs/env", e))?;
    let mut prefetched = HashMap::with_capacity(files.len());
    for file in &files {
      let res = read_env_file_via_fs(&ctx_fs, file, reader_dir, has_base_dir).await;
      prefetched.insert(file.clone(), res);
    }
    return crate::env::load_env_from_files(&PrefetchedEnvReader(prefetched), process_env, &files, !cfg.env_file_path.is_empty(), cfg).map_err(|e| ce("@cordisjs/env", e));
  }
  let (rd_b, penv_b, cfg_b) = (reader_dir.to_path_buf(), Arc::clone(process_env), cfg.clone());
  crate::blocking(move || load_env_with_config(&FsFileReader::new(rd_b), &penv_b, &cfg_b).map_err(|e| ce("@cordisjs/env", e)), |e| ce("@cordisjs/env task", e)).await
}
fn resolve_relative_if_local(raw: &str, base_dir: Option<&Path>) -> String {
  if !raw.contains("://")
    && !Path::new(raw).is_absolute()
    && let Some(base) = base_dir
  {
    resolve_relative_path(base, raw).to_string_lossy().into_owned()
  } else {
    raw.to_owned()
  }
}
async fn start_include_with_opt_loader(ctx: Context, cfg: IncludeConfig, fs: Fs, map: ComponentMap, loader: Option<WasmPluginLoader>) -> Result<Include, crate::include::IncludeError> {
  match loader {
    Some(l) => Include::start_with_wasm_loader(ctx, fs, cfg, map, l).await,
    None => Include::start(ctx, fs, cfg, map).await,
  }
}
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
#[derive(Clone, Default)]
pub struct EnvReloadRegistry {
  entries: Arc<Mutex<HashMap<u64, EnvReloadEntry>>>,
  next_id: Arc<AtomicU64>,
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
#[derive(Clone, Copy)]
pub(crate) struct OtlpCliOverrides<'a> {
  pub endpoint: Option<&'a str>,
  pub traces_endpoint: Option<&'a str>,
  pub metrics_endpoint: Option<&'a str>,
  pub logs_endpoint: Option<&'a str>,
  pub headers: &'a [(String, String)],
  pub service_name: Option<&'a str>,
  pub allow_private_ips: bool,
  pub allow_loopback: bool,
}
pub(crate) fn build_otlp_exporter_config(overrides: OtlpCliOverrides<'_>, env_lookup: impl Fn(&str) -> Option<String>) -> Option<cordis_package_wasm::OtlpExporterConfig> {
  let clean = |v: Option<&str>| v.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
  let endpoint = clean(overrides.endpoint);
  let traces_endpoint = clean(overrides.traces_endpoint);
  let metrics_endpoint = clean(overrides.metrics_endpoint);
  let logs_endpoint = clean(overrides.logs_endpoint);
  let has_cli_ep = endpoint.is_some() || traces_endpoint.is_some() || metrics_endpoint.is_some() || logs_endpoint.is_some();
  let mut cfg = cordis_package_wasm::OtlpExporterConfig::from_env_lookup(env_lookup).or_else(|| has_cli_ep.then(cordis_package_wasm::OtlpExporterConfig::default))?;
  if let Some(ep) = endpoint {
    let base = cordis_package_wasm::OtlpExporterConfig::new(ep);
    cfg.endpoint = base.endpoint;
    cfg.allow_loopback |= base.allow_loopback;
  }
  if let Some(ep) = traces_endpoint {
    cfg = cfg.with_traces_endpoint(ep);
  }
  if let Some(ep) = metrics_endpoint {
    cfg = cfg.with_metrics_endpoint(ep);
  }
  if let Some(ep) = logs_endpoint {
    cfg = cfg.with_logs_endpoint(ep);
  }
  for (k, v) in overrides.headers {
    cfg = cfg.with_header(k.clone(), v.clone());
  }
  if let Some(name) = clean(overrides.service_name) {
    cfg = cfg.with_service_name(name);
  }
  if overrides.allow_private_ips {
    cfg = cfg.with_allow_private_ips(true);
  }
  if overrides.allow_loopback {
    cfg = cfg.with_allow_loopback(true);
  }
  Some(cfg)
}
pub fn parse_env_config_value(v: &ConfigValue) -> Result<EnvConfig, String> {
  decode_cv(v)
}
pub fn format_startup_error(prefix: &str, err: &dyn fmt::Display, path: Option<&str>) -> String {
  path.map_or_else(|| format!("{prefix}: {err}"), |p| format!("{prefix} ({p}): {err}"))
}
#[cfg(any(feature = "hmr", feature = "builder", feature = "template"))]
pub(crate) fn is_default_ignored_watch_dir(seg: &str) -> bool {
  crate::signing::DEFAULT_IGNORED_WATCH_DIRS.contains(&seg)
}
fn ce(ctx: &str, e: impl fmt::Display) -> CoreError {
  CoreError::custom(format!("{ctx}: {e}"))
}
async fn boot_blocking<T: Send + 'static>(label: &'static str, f: impl FnOnce() -> Result<T, StartupError> + Send + 'static) -> Result<T, StartupError> {
  crate::blocking(f, move |e| StartupError::boot(format!("{label} task failed: {e}"))).await
}
fn pn<T: Send + Sync + 'static>(ctx: &Context, k: &str, v: T) -> Result<(), CoreError> {
  ctx.provide_named(k, Arc::new(v)).map(|_| ())
}
pub(crate) fn decode_cv<T: Default + serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, String> {
  if matches!(v, ConfigValue::Null) { Ok(T::default()) } else { crate::config::extract_config::<T>(v) }
}
fn emit_wasm_log<L: PartialEq>(logger: &Logger, levels: &[L; 5], level: &L, target: &str, msg: String, fields: Vec<(String, String)>) {
  emit_log(logger, target, levels.iter().position(|x| x == level).unwrap_or(2) as u8, msg, fields);
}
impl StartupError {
  fn boot(e: impl fmt::Display) -> Self {
    Self { kind: StartupErrorKind::BootFailed { message: e.to_string() } }
  }
}
impl EnvWatchGuard {
  pub(crate) fn new() -> Self {
    Self(Vec::new())
  }
  #[cfg(feature = "builder")]
  pub(crate) fn push(&mut self, w: Arc<Watcher>, unsub: Box<dyn FnOnce() + Send>) {
    self.0.push((w, unsub));
  }
}
impl Drop for EnvWatchGuard {
  fn drop(&mut self) {
    self.0.drain(..).for_each(|(w, unsub)| _ = (unsub(), w.dispose()));
  }
}
impl LiveEnvReader {
  pub fn snapshot(&self) -> Arc<BTreeMap<String, String>> {
    Arc::clone(&read(&self.0))
  }
}
impl EnvReloadRegistry {
  pub fn new() -> Self {
    Self { entries: Arc::new(Mutex::new(HashMap::new())), next_id: Arc::new(AtomicU64::new(1)) }
  }
  pub fn register(&self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, process_env: BTreeMap<String, String>) -> u64 {
    self.register_arc(ctx, config, reader_dir, true, Arc::new(process_env), None)
  }
  fn register_arc(
    &self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, has_base_dir: bool, process_env: Arc<BTreeMap<String, String>>, populate_tracker: Option<Arc<Mutex<EnvPopulateTracker>>>,
  ) -> u64 {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    lock(&self.entries).insert(id, EnvReloadEntry { ctx, config, reader_dir, has_base_dir, process_env, populate_tracker });
    id
  }
  pub fn unregister(&self, id: u64) {
    lock(&self.entries).remove(&id);
  }
  pub async fn reload_all(&self) {
    let dead = |c: &Context| matches!(c.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed);
    let snapshot: Vec<_> = {
      let mut entries = lock(&self.entries);
      entries.retain(|_, e| !dead(&e.ctx));
      entries.iter().map(|(&id, e)| (id, e.ctx.clone(), e.config.clone(), e.reader_dir.clone(), e.has_base_dir, Arc::clone(&e.process_env), e.populate_tracker.clone())).collect()
    };
    for (id, ctx, config, reader_dir, has_base_dir, process_env, populate_tracker) in snapshot {
      if dead(&ctx) {
        self.unregister(id);
      } else if let Ok(loaded) = load_env_for_context(&ctx, &reader_dir, has_base_dir, &process_env, &config).await
        && lock(&self.entries).contains_key(&id)
      {
        if let Some(ref tracker) = populate_tracker {
          lock(tracker).apply(&loaded);
        }
        let _ = ctx.set_named("std:env", Arc::new(loaded));
      }
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
type ParsedTemplateCfg = (cordis_template::TemplateConfig, Option<String>, Vec<(String, String, bool)>);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
fn parse_template_plugin_config(v: &ConfigValue) -> Result<ParsedTemplateCfg, String> {
  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum RawTarget {
    Str(String),
    Obj {
      template: String,
      #[serde(default)]
      stream: Option<bool>,
    },
  }
  #[derive(serde::Deserialize)]
  #[serde(deny_unknown_fields)]
  struct RawItem {
    path: String,
    template: String,
    #[serde(default)]
    stream: Option<bool>,
  }
  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum RawRoutes {
    Map(BTreeMap<String, RawTarget>),
    List(Vec<RawItem>),
  }
  let false = matches!(v, ConfigValue::Null) else { return Ok((cordis_template::TemplateConfig::default(), None, Vec::new())) };
  let obj = v.as_object_ref().ok_or_else(|| format!("expected object, got {}", v.kind()))?;
  let (mut dir_raw, mut routes_raw, mut rest) = (None::<&ConfigValue>, None::<&ConfigValue>, cordis_spec::ConfigObject::with_capacity(obj.len()));
  for (k, val) in obj {
    match cordis_integrity::normalize_config_key(k).as_ref() {
      "dir" | "root" => dir_raw = Some(ensure(dir_raw.is_none(), || "duplicate field `dir`".to_owned()).map(|()| val)?),
      "routes" => routes_raw = Some(val),
      _ => rest.insert(k.clone(), val.clone()),
    }
  }
  let config: cordis_template::TemplateConfig = decode_cv(&ConfigValue::Object(rest))?;
  let dir = dir_raw
    .map(decode_cv::<Option<String>>)
    .transpose()?
    .flatten()
    .map(|raw| {
      let t = raw.trim();
      ensure(!t.is_empty(), || "`dir` must be a non-empty relative path".to_owned())?;
      ensure(!t.as_bytes().contains(&0) && !has_traversal_or_abs(Path::new(t)), || format!("`dir` `{t}` must be a relative path confined to the project directory"))?;
      Ok::<_, String>(t.to_owned())
    })
    .transpose()?;
  let mut routes = Vec::new();
  if let Some(raw) = routes_raw.map(decode_cv::<Option<RawRoutes>>).transpose()?.flatten() {
    let mut push_route = |p: &str, tpl: &str, stream: bool| -> Result<(), String> {
      let (path, template) = (p.trim(), tpl.trim());
      ensure(!path.is_empty() && path.starts_with('/'), || format!("template route path `{p}` must start with `/`"))?;
      ensure(!template.is_empty(), || format!("template route `{path}` requires a non-empty template path"))?;
      routes.push((path.to_owned(), template.to_owned(), stream));
      Ok(())
    };
    match raw {
      RawRoutes::Map(m) => m.into_iter().try_for_each(|(p, t)| match t {
        RawTarget::Str(tpl) => push_route(&p, &tpl, false),
        RawTarget::Obj { template, stream } => push_route(&p, &template, stream.unwrap_or(false)),
      })?,
      RawRoutes::List(xs) => xs.into_iter().try_for_each(|r| push_route(&r.path, &r.template, r.stream.unwrap_or(false)))?,
    }
  }
  Ok((config, dir, routes))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
pub fn parse_template_config_value(v: &ConfigValue) -> Result<cordis_template::TemplateConfig, String> {
  parse_template_plugin_config(v).map(|(c, _, _)| c)
}
impl RegisteredWasmBridges {
  pub fn dispose(&self) {
    #[cfg(feature = "server")]
    self.route_registry.detach_http_bridge();
  }
}
#[cfg(feature = "server")]
#[derive(Default)]
struct ServerMiddlewareConfig {
  acl: Option<cordis_server::acl::AclConfig>,
  cors: Option<cordis_server::cors::CorsConfig>,
  rate_limit: Option<cordis_server::rate_limit::RateLimitConfig>,
  static_files: Vec<cordis_server::static_files::StaticConfig>,
  tracing: Option<cordis_server::tracing::TracingConfig>,
}
#[cfg(feature = "server")]
fn parse_server_plugin_config(v: &ConfigValue) -> Result<(cordis_server::ServerConfig, ServerMiddlewareConfig), String> {
  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum OneOrManyStatic {
    One(cordis_server::static_files::StaticConfig),
    Many(Vec<cordis_server::static_files::StaticConfig>),
  }
  let false = matches!(v, ConfigValue::Null) else { return Ok((cordis_server::ServerConfig::default(), ServerMiddlewareConfig::default())) };
  let obj = v.as_object_ref().ok_or_else(|| format!("expected object, got {}", v.kind()))?;
  let (mut acl_raw, mut cors_raw, mut rl_raw, mut sf_raw, mut tr_raw) = (None, None, None, None, None);
  let mut rest = cordis_spec::ConfigObject::with_capacity(obj.len());
  for (k, val) in obj {
    match cordis_integrity::normalize_config_key(k).as_ref() {
      "acl" => acl_raw = Some(val),
      "cors" => cors_raw = Some(val),
      "rate_limit" => rl_raw = Some(val),
      "static_files" => sf_raw = Some(val),
      "tracing" => tr_raw = Some(val),
      _ => rest.insert(k.clone(), val.clone()),
    }
  }
  fn decode_opt_section<T: serde::de::DeserializeOwned>(raw: Option<&ConfigValue>, name: &str, decode: fn(&ConfigValue) -> Result<T, String>) -> Result<Option<T>, String> {
    raw.filter(|v| !matches!(v, ConfigValue::Null)).map(decode).transpose().map_err(|e| format!("{name}: {e}"))
  }
  let config: cordis_server::ServerConfig = decode_cv(&ConfigValue::Object(rest))?;
  let acl = decode_opt_section(acl_raw, "acl", decode_cv::<cordis_server::acl::AclConfig>)?;
  let cors = decode_opt_section(cors_raw, "cors", decode_cv::<cordis_server::cors::CorsConfig>)?;
  if let Some(ref c) = cors {
    ensure(!(c.credentials && matches!(c.origin, cordis_server::cors::OriginPolicy::Any)), || "cors: CORS credentials cannot be combined with wildcard origin '*'".to_owned())?;
  }
  let rate_limit = decode_opt_section(rl_raw, "rate_limit", decode_cv::<cordis_server::rate_limit::RateLimitConfig>)?;
  let static_files = match decode_opt_section(sf_raw, "static_files", crate::config::extract_config::<OneOrManyStatic>)? {
    Some(OneOrManyStatic::One(s)) => vec![s],
    Some(OneOrManyStatic::Many(xs)) => xs,
    None => Vec::new(),
  };
  for sf in &static_files {
    let r = sf.root.trim();
    ensure(!r.is_empty(), || "static_files: `root` cannot be empty".to_owned())?;
    ensure(!r.as_bytes().contains(&0), || "static_files: `root` cannot contain NUL bytes".to_owned())?;
  }
  let tracing = decode_opt_section(tr_raw, "tracing", decode_cv::<cordis_server::tracing::TracingConfig>)?;
  Ok((config, ServerMiddlewareConfig { acl, cors, rate_limit, static_files, tracing }))
}
struct IncludePluginConfig {
  path: String,
  mode: Option<String>,
  watch: bool,
  initial: Option<Vec<ConfigValue>>,
  patches: Vec<PatchOptions>,
}
fn parse_patch_option(v: &ConfigValue) -> Result<PatchOptions, String> {
  let obj = v.as_object_ref().ok_or_else(|| format!("patch entry must be an object, got {}", v.kind()))?;
  let mut patch = PatchOptions::default();
  for (k, val) in obj {
    match k.as_str() {
      "id" => match val {
        ConfigValue::Null => patch.id = None,
        ConfigValue::String(s) => patch.id = Some(s.clone()),
        other => return Err(format!("patch `id` must be a string, got {}", other.kind())),
      },
      "name" => match val {
        ConfigValue::Null => patch.name = None,
        ConfigValue::String(s) => patch.name = Some(s.clone()),
        other => return Err(format!("patch `name` must be a string, got {}", other.kind())),
      },
      "insert" => match val {
        ConfigValue::Null => patch.insert = None,
        ConfigValue::Array(items) => patch.insert = Some(items.clone()),
        other => return Err(format!("patch `insert` must be an array, got {}", other.kind())),
      },
      _ => {
        patch.overrides.insert(k.clone(), val.clone());
      }
    }
  }
  Ok(patch)
}
fn parse_include_plugin_config(v: &ConfigValue) -> Result<IncludePluginConfig, String> {
  let obj = v.as_object_ref().ok_or_else(|| format!("expected object, got {}", v.kind()))?;
  let (mut path, mut mode, mut watch, mut initial, mut patches) = (None, None, false, None, Vec::new());
  for (k, val) in obj {
    match k.as_str() {
      "path" => match val {
        ConfigValue::String(s) => path = Some(s.clone()),
        other => return Err(format!("`path` must be a string, got {}", other.kind())),
      },
      "mode" => match val {
        ConfigValue::Null => mode = None,
        ConfigValue::String(s) => mode = Some(s.clone()),
        other => return Err(format!("`mode` must be a string, got {}", other.kind())),
      },
      "watch" => match val {
        ConfigValue::Null => watch = false,
        ConfigValue::Bool(b) => watch = *b,
        other => return Err(format!("`watch` must be a boolean, got {}", other.kind())),
      },
      "initial" => match val {
        ConfigValue::Null => initial = None,
        ConfigValue::Array(items) => initial = Some(items.clone()),
        other => return Err(format!("`initial` must be an array, got {}", other.kind())),
      },
      "patches" => match val {
        ConfigValue::Null => patches = Vec::new(),
        ConfigValue::Array(items) => patches = items.iter().map(parse_patch_option).collect::<Result<Vec<_>, _>>()?,
        other => return Err(format!("`patches` must be an array, got {}", other.kind())),
      },
      other => return Err(format!("unknown field `{other}`, expected one of `path`, `mode`, `watch`, `initial`, `patches`")),
    }
  }
  let path = path.ok_or_else(|| "missing field `path`".to_owned())?;
  ensure(!path.trim().is_empty(), || "`path` must be a non-empty config file path".to_owned())?;
  Ok(IncludePluginConfig { path, mode, watch, initial, patches })
}
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeclarativeLoggerConfig {
  pub level: Option<String>,
  pub format: Option<cordis_logger::OutputFormat>,
  pub timestamps: Option<bool>,
  pub ansi: Option<bool>,
  pub span_list: Option<bool>,
  pub file: Option<bool>,
  pub line_number: Option<bool>,
  pub thread_ids: Option<bool>,
  pub thread_names: Option<bool>,
  pub stream: Option<String>,
  pub log_file: Option<String>,
  pub log_rotate: Option<String>,
  pub log_max_files: Option<usize>,
}

fn parse_logger_plugin_config(decl: &ConfigValue) -> Result<DeclarativeLoggerConfig, String> {
  let cfg: DeclarativeLoggerConfig = decode_cv(decl)?;
  if let Some(ref rot) = cfg.log_rotate {
    let _ = rot.parse::<RotationPolicy>()?;
  }
  ensure(cfg.log_max_files != Some(0), || "`log_max_files` must be greater than zero".to_owned())?;
  ensure(!(cfg.log_file.as_deref().is_none_or(|f| f.trim().is_empty()) && (cfg.log_rotate.is_some() || cfg.log_max_files.is_some())), || {
    "`log_rotate` and `log_max_files` require `log_file`".to_owned()
  })?;
  if let Some(ref s) = cfg.stream {
    parse_console_stream(s)?;
  }
  if let Some(fmt) = cfg.format {
    ExporterConfig::default().with_format(fmt).validate().map_err(str::to_owned)?;
  }
  Ok(cfg)
}

fn parse_console_stream(raw: &str) -> Result<cordis_logger::ConsoleStream, String> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "stderr" => Ok(cordis_logger::ConsoleStream::Stderr),
    "split" => Ok(cordis_logger::ConsoleStream::Split),
    _ => Err(format!("invalid logger stream `{raw}` (expected `stderr` or `split`)")),
  }
}

fn apply_declarative_logger_config(svc: &LoggerService, cfg: &DeclarativeLoggerConfig, base_dir: Option<&Path>) -> Result<(), String> {
  if let Some(ref lvl) = cfg.level {
    let trimmed = lvl.trim();
    if !trimmed.is_empty() {
      svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| trimmed.to_owned()));
    }
  }
  let has_console_override = cfg.format.is_some()
    || cfg.timestamps.is_some()
    || cfg.ansi.is_some()
    || cfg.span_list.is_some()
    || cfg.file.is_some()
    || cfg.line_number.is_some()
    || cfg.thread_ids.is_some()
    || cfg.thread_names.is_some()
    || cfg.stream.is_some();
  let mut exp_cfg = ExporterConfig::default();
  if let Some(fmt) = cfg.format {
    exp_cfg = exp_cfg.with_format(fmt);
  }
  if let Some(v) = cfg.timestamps {
    exp_cfg = exp_cfg.with_timestamps(v);
  }
  if let Some(v) = cfg.ansi {
    exp_cfg = exp_cfg.with_ansi(v);
  }
  if let Some(v) = cfg.span_list {
    exp_cfg = exp_cfg.with_span_list(v);
  }
  if let Some(v) = cfg.file {
    exp_cfg = exp_cfg.with_file(v);
  }
  if let Some(v) = cfg.line_number {
    exp_cfg = exp_cfg.with_line_number(v);
  }
  if let Some(v) = cfg.thread_ids {
    exp_cfg = exp_cfg.with_thread_ids(v);
  }
  if let Some(v) = cfg.thread_names {
    exp_cfg = exp_cfg.with_thread_names(v);
  }
  if let Some(ref s) = cfg.stream {
    exp_cfg = exp_cfg.with_stream(parse_console_stream(s)?);
  }
  if has_console_override {
    let console = Arc::new(ConsoleExporter::try_with_config(exp_cfg.clone())?);
    if let Some(id) = svc.console_exporter_id() {
      let _ = svc.remove_exporter(id);
    }
    svc.try_register_exporter(console)?;
  }
  if let Some(ref raw_path) = cfg.log_file
    && !raw_path.trim().is_empty()
  {
    let resolved = resolve_relative_if_local(raw_path.trim(), base_dir);
    let rotation = cfg.log_rotate.as_deref().map_or(Ok(RotationPolicy::None), str::parse)?;
    let fcfg = FileExporterConfig::new(&resolved).with_exporter_config(exp_cfg.with_ansi(false)).with_rotation(rotation).with_max_files(cfg.log_max_files);
    svc.try_register_exporter(Arc::new(FileExporter::new(fcfg).map_err(|e| format!("failed to open log file `{resolved}`: {e}"))?))?;
  }
  Ok(())
}

pub fn validate_builtin_service_config(name: &str, cfg: &ConfigValue) -> Result<(), String> {
  if let Some(cap) = builtin_service_feature(name).filter(|c| !c.enabled) {
    return Err(format!("feature_disabled: built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature));
  }
  match name {
    "@cordisjs/env" => decode_cv::<EnvConfig>(cfg).map(|_| ()),
    "@cordisjs/fs" | "@cordisjs/cli" => Ok(()),
    "@cordisjs/logger" => parse_logger_plugin_config(cfg).map(|_| ()),
    "@cordisjs/include" => parse_include_plugin_config(cfg).map(|_| ()),
    #[cfg(feature = "server")]
    "@cordisjs/server" => parse_server_plugin_config(cfg).map(|_| ()),
    #[cfg(feature = "server")]
    "@cordisjs/server-static" => {
      let sf: cordis_server::static_files::StaticConfig = crate::config::extract_config(cfg)?;
      let r = sf.root.trim();
      ensure(!r.is_empty(), || "`root` cannot be empty".to_owned())?;
      ensure(!r.as_bytes().contains(&0), || "`root` cannot contain NUL bytes".to_owned())
    }
    #[cfg(feature = "server")]
    "@cordisjs/server-acl" => decode_cv::<cordis_server::acl::AclConfig>(cfg).map(|_| ()),
    #[cfg(feature = "http")]
    "@cordisjs/http" => decode_cv::<HttpConfig>(cfg).map(|_| ()),
    #[cfg(feature = "timer")]
    "@cordisjs/timer" => Ok(()),
    #[cfg(feature = "ssr")]
    "@cordisjs/ssr" => Ok(()),
    #[cfg(feature = "template")]
    "@cordisjs/template" => parse_template_config_value(cfg).map(|_| ()),
    #[cfg(feature = "hmr")]
    "@cordisjs/hmr" => Ok(()),
    other => {
      const KNOWN: &[&str] = &[
        "@cordisjs/cli", "@cordisjs/env", "@cordisjs/fs", "@cordisjs/include", "@cordisjs/logger", "@cordisjs/server", "@cordisjs/server-static", "@cordisjs/server-acl", "@cordisjs/http",
        "@cordisjs/timer", "@cordisjs/ssr", "@cordisjs/template", "@cordisjs/hmr",
      ];
      let hint = crate::cli::find_closest_match(other, KNOWN).map_or_else(String::new, |m| format!("; did you mean `{m}`?"));
      Err(format!("unknown built-in service `{other}`{hint}"))
    }
  }
}
#[cfg(all(feature = "ssr", feature = "template"))]
struct SsrBridgeSlotResolver(wasm_bridges::SsrBridge);
#[cfg(all(feature = "ssr", feature = "template"))]
impl cordis_template::TemplateSlotResolver for SsrBridgeSlotResolver {
  fn has_providers(&self) -> bool {
    self.0.slot_provider_count() > 0
  }
  fn has_provider_for(&self, slot_name: &str) -> bool {
    self.0.has_slot_provider(slot_name)
  }
  fn resolve_slot(&self, slot_name: &str, props: &[u8]) -> cordis_template::SlotFuture {
    let (br, name, props) = (self.0.clone(), slot_name.to_owned(), props.to_vec());
    Box::pin(async move { br.try_render_slot(&name, &props).await.map_err(|e| cordis_template::TemplateError::Render(format!("WASM slot provider `{name}` failed: {e}"))) })
  }
}
#[cfg(feature = "ssr")]
fn provide_ssr_bridge(ctx: &Context) -> Result<(), CoreError> {
  let None = ctx.service_provider(cordis_package_wasm::wire::services::SERVICE_SSR) else { return Ok(()) };
  let (br, mut head) = (wasm_bridges::SsrBridge::new(), cordis_ssr::RenderHead::new());
  let (bridge_for_pred, hook_br) = (br.clone(), br.clone());
  head.register_fallible_async_fn_when(
    move || bridge_for_pred.head_hook_count() > 0,
    move |info| {
      let (br, path, title) = (hook_br.clone(), info.path.clone(), info.title.clone());
      async move {
        let (els, errs) = br.collect_head_elements_with_errors(&path, &title).await;
        if let Some(first) = errs.into_iter().next() {
          return Err(cordis_ssr::SsrError::from(format!("WASM {first}")));
        }
        Ok(els.into_iter().map(cordis_ssr::IntoHtml::into_html).collect())
      }
    },
  );
  pn(ctx, "std:ssr", head)?;
  #[cfg(feature = "template")]
  pn(ctx, cordis_template::SERVICE_TEMPLATE_SLOT_RESOLVER, cordis_template::TemplateSlotResolverService::new(Arc::new(SsrBridgeSlotResolver(br.clone()))))?;
  pn(ctx, SSR_BRIDGE_SERVICE, br.clone())?;
  pn(ctx, cordis_package_wasm::wire::services::SERVICE_SSR, wasm_bridges::ssr_rpc_service(br))
}
#[cfg(feature = "template")]
pub(crate) fn collect_template_paths_in_dir(canon_root: &Path, anchor: &cordis_fs::CapDir, max_artifacts: usize) -> Vec<(PathBuf, PathBuf)> {
  let Ok(root_dir) = anchor.try_clone() else { return Vec::new() };
  let (mut stack, mut out) = (vec![(PathBuf::new(), root_dir)], Vec::new());
  while let Some((rel_dir, dir)) = stack.pop().filter(|_| out.len() < max_artifacts) {
    let Ok(rd) = dir.entries() else { continue };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).map(|e| (e.file_name(), e)).collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, entry) in entries {
      let true = out.len() < max_artifacts else { break };
      let Some(ft) = entry.file_type().ok().filter(|ft| !ft.is_symlink()) else { continue };
      let rel = rel_dir.join(&name);
      let full = canon_root.join(&rel);
      if ft.is_dir() && !name.to_str().is_some_and(is_default_ignored_watch_dir) {
        cordis_fs::open_dir_nofollow(&full).into_iter().for_each(|sub| stack.push((rel.clone(), sub)));
      } else if ft.is_file() && cordis_template::is_template_path(&full) {
        out.push((rel, full));
      }
    }
  }
  out
}
#[cfg(feature = "template")]
type TemplateReadError = (PathBuf, PathBuf, std::io::Error);
#[cfg(feature = "template")]
pub(crate) fn read_templates_under_dir(root: &Path, already_canon: bool, max_artifacts: usize, max_source_bytes: usize) -> (Vec<(PathBuf, PathBuf, String)>, Vec<TemplateReadError>) {
  let canon_owned;
  let canon_root = if already_canon {
    root
  } else {
    match std::fs::canonicalize(root) {
      Ok(c) => {
        canon_owned = c;
        canon_owned.as_path()
      }
      Err(e) => return (Vec::new(), vec![(PathBuf::new(), root.to_path_buf(), e)]),
    }
  };
  let anchor = match cordis_fs::open_dir_nofollow(canon_root) {
    Ok(a) => a,
    Err(e) => return (Vec::new(), vec![(PathBuf::new(), canon_root.to_path_buf(), e)]),
  };
  let (mut loaded, mut errors) = (Vec::new(), Vec::new());
  for (rel, path) in collect_template_paths_in_dir(canon_root, &anchor, max_artifacts) {
    match cordis_fs::read_bounded_string_in_dir(&anchor, &rel, &path, max_source_bytes) {
      Ok(src) => loaded.push((rel, path, src)),
      Err(e) => errors.push((rel, path, e)),
    }
  }
  (loaded, errors)
}
#[cfg(feature = "template")]
fn preload_templates_from_dir(svc: &cordis_template::TemplateService, root: &Path, max_source_bytes: usize, max_artifacts: usize) -> (Vec<PathBuf>, Vec<(PathBuf, String)>) {
  let (loaded, read_errs) = read_templates_under_dir(root, false, max_artifacts, max_source_bytes);
  let mut errors: Vec<(PathBuf, String)> = read_errs.into_iter().map(|(_, path, err)| (path, format!("failed to read template: {err}"))).collect();
  let mut ok_paths = Vec::with_capacity(loaded.len());
  for (rel, path, source) in loaded {
    match svc.register_template(&rel, &source) {
      Ok(_) => ok_paths.push(rel),
      Err(err) => errors.push((path, err.to_string())),
    }
  }
  (ok_paths, errors)
}
pub fn register_builtin_components_with_wasm_loader(map: &ComponentMap, deps: BuiltinComponentDeps) {
  register_builtin_components_internal(map, deps, None, false, None);
}
pub fn register_builtin_components_with_live_env(map: &ComponentMap, deps: BuiltinComponentDeps, live_env: LiveEnvMap) {
  register_builtin_components_internal(map, deps, None, false, Some(live_env));
}
fn register_builtin_components_internal(map: &ComponentMap, deps: BuiltinComponentDeps, port_fallback: Option<bool>, inject_hmr_client: bool, live_env: Option<LiveEnvMap>) {
  let (fs, logger, base_dir, env_map, route_registry, allow_loopback_http, wasm_loader, env_reload) =
    (deps.fs, deps.logger, deps.base_dir, deps.env_map, deps.route_registry, deps.allow_loopback_http, deps.wasm_loader, deps.env_reload);
  #[cfg(feature = "template")]
  let template_registry = deps.template_registry;
  let (bd, em) = (base_dir.clone(), env_map);
  reg_async(map, "@cordisjs/env", move |ctx, decl| {
    let (bd, em, env_reload, live_env) = (bd.clone(), em.clone(), env_reload.clone(), live_env.clone());
    async move {
      let cfg = parse_env_config_value(&decl).map_err(|e| ce("@cordisjs/env config", e))?;
      let has_base_dir = bd.is_some();
      let (reader_dir, penv) = (bd.unwrap_or_else(|| PathBuf::from(".")), em.unwrap_or_else(|| Arc::new(std::env::vars().collect())));
      let loaded = load_env_for_context(&ctx, &reader_dir, has_base_dir, &penv, &cfg).await?;
      let populate_tracker = if cfg.populate
        && let Some(le) = live_env
      {
        let mut tracker = EnvPopulateTracker::new(le);
        tracker.apply(&loaded);
        Some(Arc::new(Mutex::new(tracker)))
      } else {
        None
      };
      let _ = ctx.provide_named("std:env", Arc::new(loaded))?;
      let reload_id = env_reload.as_ref().map(|reg| reg.register_arc(ctx.clone(), cfg, reader_dir, has_base_dir, penv, populate_tracker.clone()));
      if reload_id.is_none() && populate_tracker.is_none() {
        return Ok(EffectOutput::None);
      }
      Ok(sync_disposer(move || {
        if let (Some(reg), Some(id)) = (env_reload, reload_id) {
          reg.unregister(id);
        }
        if let Some(tracker) = populate_tracker {
          lock(&tracker).restore();
        }
      }))
    }
  });
  let inc_fs = fs.clone();
  let inc_map = map.clone();
  let inc_base_dir = base_dir.clone();
  let inc_wasm_loader = wasm_loader.clone();
  reg_async(map, "@cordisjs/include", move |ctx, decl| {
    let (inc_fs, inc_map, inc_base_dir, inc_wasm_loader) = (inc_fs.clone(), inc_map.clone(), inc_base_dir.clone(), inc_wasm_loader.clone());
    async move {
      let parsed = parse_include_plugin_config(&decl).map_err(|e| ce("@cordisjs/include config", e))?;
      let resolved_path = resolve_relative_if_local(&parsed.path, inc_base_dir.as_deref());
      let cfg = IncludeConfig { path: resolved_path.clone(), mode: parsed.mode.clone(), initial: parsed.initial.clone(), patches: parsed.patches.clone(), watch: parsed.watch, ..Default::default() };
      let inc = start_include_with_opt_loader(ctx.clone(), cfg, inc_fs.clone(), inc_map.clone(), inc_wasm_loader.clone()).await.map_err(|e| ce("@cordisjs/include", e))?;
      struct IncludePluginState {
        resolved_path: String,
        mode: Option<String>,
        watch: bool,
        initial: Option<Vec<ConfigValue>>,
        inc: Option<Include>,
      }
      let state = Arc::new(tokio::sync::Mutex::new(IncludePluginState { resolved_path, mode: parsed.mode, watch: parsed.watch, initial: parsed.initial, inc: Some(inc) }));
      let (st_upd, ctx_upd, fs_upd, map_upd, ldr_upd, base_upd) = (Arc::clone(&state), ctx.clone(), inc_fs, inc_map, inc_wasm_loader, inc_base_dir);
      let _sub = ctx.fiber().on_update(move |next_cfg, _| {
        let (st_upd, ctx_upd, fs_upd, map_upd, ldr_upd, base_upd) = (Arc::clone(&st_upd), ctx_upd.clone(), fs_upd.clone(), map_upd.clone(), ldr_upd.clone(), base_upd.clone());
        Box::pin(async move {
          let next = next_cfg.downcast::<ConfigValue>().map_err(|_| ce("@cordisjs/include update", "config type mismatch"))?;
          let parsed_next = parse_include_plugin_config(&next).map_err(|e| ce("@cordisjs/include update", e))?;
          let next_path = resolve_relative_if_local(&parsed_next.path, base_upd.as_deref());
          let mut st = st_upd.lock().await;
          let structural_same = st.resolved_path == next_path && st.mode == parsed_next.mode && st.watch == parsed_next.watch && st.initial == parsed_next.initial;
          if structural_same && let Some(ref inc) = st.inc {
            return inc.refresh_with_patches(parsed_next.patches).await.map_err(|e| ce("@cordisjs/include update", e));
          }
          if let Some(old) = st.inc.take() {
            let _ = old.dispose().await;
          }
          let cfg = IncludeConfig {
            path: next_path.clone(),
            mode: parsed_next.mode.clone(),
            initial: parsed_next.initial.clone(),
            patches: parsed_next.patches,
            watch: parsed_next.watch,
            ..Default::default()
          };
          let next_inc = start_include_with_opt_loader(ctx_upd, cfg, fs_upd, map_upd, ldr_upd).await.map_err(|e| ce("@cordisjs/include update", e))?;
          st.resolved_path = next_path;
          st.mode = parsed_next.mode;
          st.watch = parsed_next.watch;
          st.initial = parsed_next.initial;
          st.inc = Some(next_inc);
          Ok(())
        })
      })?;
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          let prev = state.lock().await.inc.take();
          if let Some(inc) = prev {
            let _ = inc.dispose().await;
          }
          Ok(())
        })
      }))
    }
  });
  reg_sync(map, "@cordisjs/fs", move |ctx, _| ctx.provide(Arc::new(fs.clone())).map(|_| EffectOutput::None));
  reg_sync(map, "@cordisjs/cli", |ctx, _| cli_service::register_cli_service(&ctx));
  let (log_logger, log_base_dir) = (logger.clone(), base_dir.clone());
  reg_sync(map, "@cordisjs/logger", move |ctx, decl| {
    let parsed = parse_logger_plugin_config(&decl).map_err(|e| ce("@cordisjs/logger config", e))?;
    if let Some(existing) = ctx.get_service::<LoggerService>() {
      apply_declarative_logger_config(&existing, &parsed, log_base_dir.as_deref()).map_err(|e| ce("@cordisjs/logger", e))?;
      return Ok(EffectOutput::None);
    }
    let svc = Arc::new(log_logger.service().clone());
    apply_declarative_logger_config(&svc, &parsed, log_base_dir.as_deref()).map_err(|e| ce("@cordisjs/logger", e))?;
    let d_provide = ctx.provide(Arc::clone(&svc))?;
    let d_attach = svc.attach(&ctx)?;
    Ok(EffectOutput::Children(vec![d_provide, d_attach]))
  });
  #[cfg(feature = "server")]
  {
    let (srv_logger, srv_base_dir) = (logger.clone(), base_dir.clone());
    reg_async(map, "@cordisjs/server", move |ctx, decl| {
      let (rr, srv_logger, srv_base_dir) = (route_registry.clone(), srv_logger.clone(), srv_base_dir.clone());
      async move {
        let (mut cfg, mw) = parse_server_plugin_config(&decl).map_err(|e| ce("@cordisjs/server config", e))?;
        let requested_port = cfg.port;
        match port_fallback {
          Some(true) if cfg.port > 0 && cfg.max_port.is_none() => cfg.max_port = Some(cfg.port.saturating_add(crate::DEFAULT_DEV_PORT_FALLBACK_RANGE)),
          Some(false) => cfg.max_port = None,
          _ => {}
        }
        let server = cordis_server::Server::start(&ctx, cfg).await.map_err(|e| ce("@cordisjs/server", e))?;
        if requested_port > 0 && server.port() != requested_port {
          srv_logger.warn(vec![format!("port {requested_port} is in use, using port {}", server.port()).into()]);
        }
        if let Some(tr) = mw.tracing {
          cordis_server::tracing::register(&ctx, tr).map_err(|e| ce("@cordisjs/server tracing", e))?;
        }
        if let Some(acl) = mw.acl {
          cordis_server::acl::register(&ctx, acl).map_err(|e| ce("@cordisjs/server acl", e))?;
        }
        if let Some(cors) = mw.cors {
          cordis_server::cors::register(&ctx, cors).map_err(|e| ce("@cordisjs/server cors", e))?;
        }
        if let Some(rl) = mw.rate_limit {
          cordis_server::rate_limit::register(&ctx, rl).map_err(|e| ce("@cordisjs/server rate_limit", e))?;
        }
        for mut sf in mw.static_files {
          sf.root = resolve_relative_if_local(&sf.root, srv_base_dir.as_deref());
          cordis_server::static_files::register(&ctx, sf).map_err(|e| ce("@cordisjs/server static_files", e))?;
        }
        let br = Arc::new(wasm_bridges::WasmHttpBridge::new(server));
        ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, Arc::clone(&br))?;
        let id = rr.attach_http_bridge((*br).clone()).map_err(|e| ce("@cordisjs/server attach", e))?;
        Ok(sync_disposer(move || rr.detach_http_bridge_if(id)))
      }
    });
    let static_base_dir = base_dir.clone();
    map.register(
      "@cordisjs/server-static",
      CoreComponent::with_config::<ConfigValue, _>(move |ctx, decl| {
        let mut sf: cordis_server::static_files::StaticConfig = crate::config::extract_config(&decl).map_err(|e| ce("@cordisjs/server-static config", e))?;
        let r = sf.root.trim();
        ensure(!r.is_empty() && !r.as_bytes().contains(&0), || ce("@cordisjs/server-static config", "`root` must be a non-empty path without NUL bytes"))?;
        sf.root = resolve_relative_if_local(&sf.root, static_base_dir.as_deref());
        cordis_server::static_files::register(&ctx, sf).map_err(|e| ce("@cordisjs/server-static", e))?;
        Ok(EffectOutput::None)
      })
      .with_name("@cordisjs/server-static")
      .with_inject(cordis_core::Inject::from_names(["std:server"])),
    );
    map.register(
      "@cordisjs/server-acl",
      CoreComponent::with_config::<ConfigValue, _>(move |ctx, decl| {
        let acl: cordis_server::acl::AclConfig = decode_cv(&decl).map_err(|e| ce("@cordisjs/server-acl config", e))?;
        cordis_server::acl::register(&ctx, acl).map_err(|e| ce("@cordisjs/server-acl", e))?;
        Ok(EffectOutput::None)
      })
      .with_name("@cordisjs/server-acl")
      .with_inject(cordis_core::Inject::from_names(["std:server"])),
    );
  }
  #[cfg(not(feature = "server"))]
  let _ = (route_registry, port_fallback);
  let _ = allow_loopback_http;
  #[cfg(feature = "http")]
  reg_sync(map, "@cordisjs/http", move |ctx, decl| Http::register(&ctx, decode_cv(&decl).map_err(|e| ce("@cordisjs/http config", e))?).map(|_| EffectOutput::None));
  #[cfg(feature = "timer")]
  reg_sync(map, "@cordisjs/timer", |ctx, _| ctx.provide(Arc::new(cordis_timer::TimerService)).map(|_| EffectOutput::None));
  #[cfg(feature = "ssr")]
  reg_sync(map, "@cordisjs/ssr", |ctx, _| provide_ssr_bridge(&ctx).map(|()| EffectOutput::None));
  #[cfg(all(feature = "template", feature = "hmr"))]
  let hmr_tpl_reg = template_registry.clone();
  #[cfg(feature = "template")]
  {
    let tpl_logger = logger;
    reg_async(map, "@cordisjs/template", move |ctx, decl| {
      let (template_registry, tpl_base_dir, tpl_logger) = (template_registry.clone(), base_dir.clone(), tpl_logger.clone());
      async move {
        let (mut cfg, parsed_dir, parsed_routes) = parse_template_plugin_config(&decl).map_err(|e| ce("@cordisjs/template config", e))?;
        if inject_hmr_client && !cfg.render_options.bootstrap_scripts.iter().any(|s| s.src == crate::HMR_CLIENT_ROUTE) {
          cfg.render_options.bootstrap_scripts.push(crate::HMR_CLIENT_ROUTE.into());
        }
        let (max_src, max_art, svc) = (cfg.max_source_bytes, cfg.max_artifacts, Arc::new(cordis_template::TemplateService::with_config(cfg)));
        let (preload_dir, preloaded_paths, preload_errors) = if tpl_base_dir.is_some() || parsed_dir.is_some() {
          let svc_b = Arc::clone(&svc);
          crate::blocking(
            move || {
              let dir = match (tpl_base_dir, parsed_dir) {
                (Some(base), Some(sub)) => {
                  let cb = std::fs::canonicalize(&base).map_err(|e| ce("@cordisjs/template dir", format!("template base dir `{}`: {e}", base.display())))?;
                  canonicalize_under_canon_root(&cb, &base.join(&sub), true).map_err(|e| {
                    ce(
                      "@cordisjs/template dir",
                      match e {
                        ConfineError::Escapes => format!("template dir `{sub}` escapes base directory `{}`", base.display()),
                        ConfineError::BaseIo(io) | ConfineError::TargetIo(io) => format!("template dir `{sub}`: {io}"),
                      },
                    )
                  })?
                }
                (Some(base), None) => std::fs::canonicalize(&base).unwrap_or(base),
                (None, Some(sub)) => std::fs::canonicalize(&sub).unwrap_or_else(|_| PathBuf::from(sub)),
                (None, None) => PathBuf::new(),
              };
              let (paths, errs) = preload_templates_from_dir(&svc_b, &dir, max_src, max_art);
              Ok((Some(dir), paths, errs))
            },
            |e| ce("@cordisjs/template dir task", e),
          )
          .await?
        } else {
          (None, Vec::new(), Vec::new())
        };
        for (path, err) in preload_errors {
          tpl_logger.error(vec![format!("failed to preload template `{}`: {err}", path.display()).into()]);
        }
        #[cfg(feature = "ssr")]
        provide_ssr_bridge(&ctx)?;
        svc.bind_context(&ctx);
        ctx.provide(Arc::clone(&svc))?;
        #[cfg(feature = "server")]
        if !parsed_routes.is_empty() {
          ctx.inject(["std:server"], move |sub_ctx| {
            let props = |req: &cordis_server::Request| req.params().named.iter().map(|(k, v)| (k.clone(), cordis_template::TemplateValue::String(v.clone()))).collect();
            parsed_routes
              .iter()
              .try_for_each(|(p, tpl, stream)| {
                let mount = if *stream { cordis_template::mount_template_stream_route } else { cordis_template::mount_template_route };
                mount(&sub_ctx, p.clone(), tpl.clone(), props).map(|_| ()).map_err(|e| ce("@cordisjs/template route", e))
              })
              .map(|()| EffectOutput::None)
          })?;
        }
        #[cfg(not(feature = "server"))]
        ensure(parsed_routes.is_empty(), || ce("@cordisjs/template route", "template routes require the `server` feature"))?;
        template_registry.as_ref().map_or(Ok(EffectOutput::None), |reg| {
          let (id, reg_c) = (reg.register_with_root_and_paths(svc, preload_dir, preloaded_paths), reg.clone());
          Ok(sync_disposer(move || reg_c.unregister(id)))
        })
      }
    });
  }
  #[cfg(feature = "hmr")]
  reg_sync(map, "@cordisjs/hmr", move |ctx, _| {
    let loader = wasm_loader.clone().ok_or_else(|| ce("@cordisjs/hmr", "WasmPluginLoader is required for @cordisjs/hmr"))?;
    let hmr = WasmHmr::new(ctx.clone(), loader, HmrConfig::default());
    #[cfg(feature = "template")]
    hmr_tpl_reg.as_ref().into_iter().for_each(|reg| hmr.bind_template_registry(reg));
    let h = hmr.clone();
    pn(&ctx, "std:hmr", hmr)?;
    Ok(sync_disposer(move || h.dispose()))
  });
  #[cfg(not(feature = "template"))]
  let _ = inject_hmr_client;
  #[cfg(not(feature = "hmr"))]
  let _ = wasm_loader;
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
pub fn resolve_watched_env_paths(config_file_path: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>) -> Vec<PathBuf> {
  let false = env_options.no_env else { return Vec::new() };
  let dir = parent_dir_or_dot(config_file_path);
  resolve_cli_env_files(env_options, process_env).map_or_else(|_| Vec::new(), |cs| cs.into_iter().map(|c| resolve_relative_path(dir, c)).collect())
}
pub fn build_runtime_trust_store(trust_keys: &[String], extra_keys: &[MlDsa65PublicKey], primary_base: Option<&Path>, fallback_base: Option<&Path>) -> Result<Option<TrustStore>, String> {
  (!trust_keys.is_empty() || !extra_keys.is_empty())
    .then(|| {
      let mut store = if trust_keys.is_empty() { TrustStore::new() } else { load_trust_store_from_paths_with_fallback(trust_keys, primary_base, fallback_base)? };
      extra_keys.iter().try_for_each(|pk| store.insert_with_roles(pk.clone(), cordis_integrity::KeyRoles::WASM_PLUGIN).map(|_| ()).map_err(|e| e.to_string()))?;
      Ok(store)
    })
    .transpose()
}
type WatchHandle = (Arc<Watcher>, Box<dyn FnOnce() + Send>);
pub(crate) struct EnvWatchGuard(Vec<WatchHandle>);
#[derive(Default)]
pub struct BootOptions<'a> {
  pub base_process_env: Option<&'a BTreeMap<String, String>>,
  pub preloaded_env: Option<&'a CliEnvResult>,
  pub extra_trust_keys: &'a [MlDsa65PublicKey],
  pub port_fallback: Option<bool>,
  pub inject_hmr_client: bool,
}
#[derive(Clone)]
pub struct LiveEnvReader(LiveEnvMap);

mod boot;
mod cli_service;
mod in_memory_sql;
mod services;
#[cfg(feature = "builder")]
pub(crate) use boot::flush_logger_async;
pub use boot::{
  WatchBatch, WatchDebouncer, build_logger_async, matches_env_watch_path, next_debounced_batch, run_debounced_channel_loop, run_in_process_with_boot_options, run_in_process_with_env,
  run_supervised_worker,
};
pub(crate) use boot::{build_slsa_provenance_policy, build_tuf_freshness_policy, load_kv_store_snapshot};
pub use cli_service::{
  CLI_SERVICE_NAME, CliActionHandler, CliArgSpec, CliArgValue, CliCommandHandle, CliErrorEvent, CliErrorPayload, CliExecuteEvent, CliInvocation, CliOptionDef, CliService, CliTypeParser,
  parse_cli_value, register_cli_service,
};
use services::{
  EnvWatchCtx, arm_env_watchers, collect_confined_env_watch_targets, emit_log, reg_async, reg_sync, register_wasm_rpc_bridges, resolve_blob_store_path, resolve_kv_store_path, spawn_env_watcher_task,
  sync_disposer, warn_clamped_wasi_preopened_dirs,
};
pub use services::{InMemorySqlLimits, sql_store_with_limits};
pub(crate) use services::{default_sql_store, resolve_host_wasi_preopened_dirs};

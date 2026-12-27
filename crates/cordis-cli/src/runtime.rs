#[cfg(feature = "hmr")]
use crate::hmr::{HmrConfig, WasmHmr};
use crate::{
  DEFAULT_MAX_FRAME_SIZE, DEFAULT_WATCH_MAX_PENDING, MAX_WASM_FILE_BYTES,
  config::{WorkerConfig, builtin_service_feature},
  ensure,
  env::{CliEnvResult, EnvConfig, EnvLoadOptions, FsFileReader, load_cli_env_for_config, load_env_with_config, resolve_cli_env_files},
  include::{ComponentMap, Include, IncludeConfig},
  ipc::{ExitPayload, HeartbeatPayload, IpcError, IpcMessage, ShutdownSignals, StartPayload, read_frame, write_frame},
  now_epoch_ms,
  signing::{load_trust_store_from_paths_with_fallback, write_file_atomic},
  wasm_bridges,
  yaml::PatchOptions,
};
use cordis_core::{
  Component as CoreComponent, Context, CoreError, EffectOutput, FiberState,
  lock::{lock, read},
};
use cordis_fs::{
  ConfineError, Fs, LocalFs, MountGuard, WatchFilter, WatchOptions, Watcher, canonicalize_under_canon_root, has_traversal_or_abs, non_empty_parent, parent_dir_or_dot, resolve_relative_path,
};
#[cfg(feature = "http")]
use cordis_http::{Http, HttpConfig};
use cordis_integrity::{FxHashSet, IntegrityLedger, MlDsa65PublicKey, TrustStore};
use cordis_logger::{ConsoleExporter, ExporterConfig, FileExporter, FileExporterConfig, LogValue, Logger, LoggerService, RotationPolicy};
use cordis_package_wasm::{self as wasm, WasmPluginLoader, WasmResourceLimits, WasmTrustPolicy};
use cordis_spec::value::ConfigValue;
#[cfg(feature = "template")]
use serde::Deserialize;
use std::{
  collections::{BTreeMap, HashMap, HashSet},
  fmt,
  hash::Hash,
  path::{Path, PathBuf},
  sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  time::{Duration, Instant},
};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::{sync::mpsc, task::JoinHandle};
use url::Url;

struct EnvReloadEntry {
  ctx: Context,
  config: EnvConfig,
  reader_dir: PathBuf,
  process_env: Arc<BTreeMap<String, String>>,
}
pub struct RegisteredWasmBridges {
  pub live_env: LiveEnvMap,
  pub route_registry: wasm_bridges::ServerRouteRegistry,
  pub kv_store: wasm_bridges::KvStore,
  pub variables_store: wasm_bridges::VariablesStore,
  #[cfg(feature = "http")]
  http_bridge_ctx: Option<Context>,
}
pub struct NativeRuntime {
  ctx: Context,
  include: Include,
  loader: WasmPluginLoader,
  bridges: RegisteredWasmBridges,
  env_reload: EnvReloadRegistry,
  #[cfg(feature = "template")]
  template_services: TemplateServiceRegistry,
  logger: Logger,
  ledger_out: Option<PathBuf>,
  kv_store_path: Option<PathBuf>,
  _fs_mount: MountGuard,
  _wasm_fs_mount: MountGuard,
  watched_env_paths: Vec<PathBuf>,
  env_watches: EnvWatchGuard,
  env_watch_task: Option<JoinHandle<()>>,
}
struct EnvWatchCtx {
  cfg_str: String,
  env_opts: EnvLoadOptions,
  penv: Arc<BTreeMap<String, String>>,
  include: Include,
  live_env: LiveEnvMap,
  env_reload: EnvReloadRegistry,
  logger: Logger,
}
#[derive(Clone, Default)]
pub struct EnvReloadRegistry {
  entries: Arc<Mutex<HashMap<u64, EnvReloadEntry>>>,
  next_id: Arc<AtomicU64>,
}
#[cfg(feature = "template")]
struct ParsedTemplatePluginConfig {
  config: cordis_template::TemplateConfig,
  dir: Option<String>,
  routes: Vec<(String, String, bool)>,
}
#[cfg(feature = "template")]
#[derive(Default)]
struct State {
  entries: HashMap<u64, Arc<cordis_template::TemplateService>>,
  roots: HashMap<u64, PathBuf>,
  initial_paths: HashMap<u64, Vec<PathBuf>>,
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
  pub wasm_loader: Option<wasm::WasmPluginLoader>,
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
pub const SSR_BRIDGE_SERVICE: &str = "std:ssr-bridge";
pub type LiveEnvMap = Arc<RwLock<Arc<BTreeMap<String, String>>>>;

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
fn ce(ctx: &str, e: impl std::fmt::Display) -> CoreError {
  CoreError::custom(format!("{ctx}: {e}"))
}
fn pn<T: Send + Sync + 'static>(ctx: &Context, k: &str, v: T) -> Result<(), CoreError> {
  ctx.provide_named(k, Arc::new(v)).map(|_| ())
}
fn decode_cv<T: Default + serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, String> {
  if matches!(v, ConfigValue::Null) { Ok(T::default()) } else { crate::config::extract_config::<T>(v).map_err(|e| e.to_string()) }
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
    Arc::clone(&cordis_core::lock::read(&self.0))
  }
}

impl EnvReloadRegistry {
  pub fn new() -> Self {
    Self { entries: Arc::new(Mutex::new(HashMap::new())), next_id: Arc::new(AtomicU64::new(1)) }
  }
  pub fn register(&self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, process_env: BTreeMap<String, String>) -> u64 {
    self.register_arc(ctx, config, reader_dir, Arc::new(process_env))
  }
  fn register_arc(&self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, process_env: Arc<BTreeMap<String, String>>) -> u64 {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    lock(&self.entries).insert(id, EnvReloadEntry { ctx, config, reader_dir, process_env });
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
      entries.iter().map(|(&id, e)| (id, e.ctx.clone(), e.config.clone(), e.reader_dir.clone(), Arc::clone(&e.process_env))).collect()
    };
    for (id, ctx, config, reader_dir, process_env) in snapshot {
      if dead(&ctx) {
        self.unregister(id);
      } else if let Ok(Ok(loaded)) = tokio::task::spawn_blocking(move || load_env_with_config(&FsFileReader::new(reader_dir), &process_env, &config)).await
        && lock(&self.entries).contains_key(&id)
      {
        let _ = ctx.set_named("std:env", Arc::new(loaded));
      }
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
fn parse_template_plugin_config(v: &ConfigValue) -> Result<ParsedTemplatePluginConfig, String> {
  #[derive(Deserialize)]
  #[serde(untagged)]
  enum RouteTargetDto {
    Path(String),
    Detailed {
      template: String,
      #[serde(default)]
      stream: bool,
    },
  }
  #[derive(Deserialize)]
  #[serde(untagged)]
  enum RoutesDto {
    Map(BTreeMap<String, RouteTargetDto>),
    List(Vec<RouteListItemDto>),
  }

  #[derive(Deserialize)]
  #[serde(deny_unknown_fields)]
  struct RouteListItemDto {
    path: String,
    template: String,
    #[serde(default)]
    stream: bool,
  }
  if matches!(v, ConfigValue::Null) {
    return Ok(ParsedTemplatePluginConfig { config: cordis_template::TemplateConfig::default(), dir: None, routes: Vec::new() });
  }
  let obj = v.as_object_ref().ok_or_else(|| format!("expected object, got {}", v.kind()))?;
  let (mut dir_raw, mut routes_raw, mut rest) = (None::<&ConfigValue>, None::<&ConfigValue>, cordis_spec::ConfigObject::with_capacity(obj.len()));
  for (k, val) in obj {
    match cordis_integrity::normalize_config_key(k).as_ref() {
      "dir" | "root" => {
        ensure(dir_raw.is_none(), || "duplicate field `dir`".to_owned())?;
        dir_raw = Some(val);
      }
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
      let trimmed = raw.trim();
      ensure(!trimmed.is_empty(), || "`dir` must be a non-empty relative path".to_owned())?;
      ensure(!trimmed.as_bytes().contains(&0) && !has_traversal_or_abs(Path::new(trimmed)), || format!("`dir` `{trimmed}` must be a relative path confined to the project directory"))?;
      Ok::<_, String>(trimmed.to_owned())
    })
    .transpose()?;
  let mut routes = Vec::new();
  if let Some(rs) = routes_raw.map(decode_cv::<Option<RoutesDto>>).transpose()?.flatten() {
    let raw_routes: Vec<_> = match rs {
      RoutesDto::Map(m) => m
        .into_iter()
        .map(|(p, t)| match t {
          RouteTargetDto::Path(tpl) => (p, tpl, false),
          RouteTargetDto::Detailed { template, stream } => (p, template, stream),
        })
        .collect(),
      RoutesDto::List(l) => l.into_iter().map(|i| (i.path, i.template, i.stream)).collect(),
    };
    for (p, tpl, stream) in raw_routes {
      let (path, template) = (p.trim(), tpl.trim());
      ensure(!path.is_empty() && path.starts_with('/'), || format!("template route path `{p}` must start with `/`"))?;
      ensure(!template.is_empty(), || format!("template route `{path}` requires a non-empty template path"))?;
      routes.push((path.to_owned(), template.to_owned(), stream));
    }
  }
  Ok(ParsedTemplatePluginConfig { config, dir, routes })
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
pub fn parse_template_config_value(v: &ConfigValue) -> Result<cordis_template::TemplateConfig, String> {
  parse_template_plugin_config(v).map(|p| p.config)
}
impl RegisteredWasmBridges {
  pub fn dispose(&self) {
    #[cfg(feature = "server")]
    self.route_registry.detach_http_bridge();
  }
}

pub fn validate_builtin_service_config(name: &str, cfg: &ConfigValue) -> Result<(), String> {
  if let Some(cap) = builtin_service_feature(name)
    && !cap.enabled
  {
    return Err(format!("feature_disabled: built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature));
  }
  match name {
    "@cordisjs/env" => decode_cv::<EnvConfig>(cfg).map(|_| ()),
    #[cfg(feature = "server")]
    "@cordisjs/server" => decode_cv::<cordis_server::ServerConfig>(cfg).map(|_| ()),
    #[cfg(feature = "http")]
    "@cordisjs/http" => decode_cv::<HttpConfig>(cfg).map(|_| ()),
    #[cfg(feature = "template")]
    "@cordisjs/template" => parse_template_config_value(cfg).map(|_| ()),
    _ => Ok(()),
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
  fn has_head_hooks(&self) -> Option<bool> {
    Some(self.0.head_hook_count() > 0)
  }
  fn resolve_slot(&self, slot_name: &str) -> cordis_template::SlotFuture {
    let (br, name) = (self.0.clone(), slot_name.to_owned());
    Box::pin(async move { Ok(br.render_slot(&name, &[]).await) })
  }
}
#[cfg(feature = "ssr")]
fn provide_ssr_bridge(ctx: &Context) -> Result<(), CoreError> {
  if ctx.get_named::<cordis_package_wasm::WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_SSR).is_some() {
    return Ok(());
  }
  let (br, mut head) = (wasm_bridges::SsrBridge::new(), cordis_ssr::RenderHead::new());
  let (bridge_for_pred, hook_br) = (br.clone(), br.clone());
  head.register_async_fn_when(
    move || bridge_for_pred.head_hook_count() > 0,
    move |info| {
      let (br, path, title) = (hook_br.clone(), info.path.clone(), info.title.clone());
      async move { br.collect_head_elements(&path, &title).await.iter().map(|el| cordis_ssr::IntoHtml::into_html(wasm_bridges::ssr::SsrBridge::to_ssr_head_element(el))).collect() }
    },
  );
  pn(ctx, "std:ssr", head)?;
  #[cfg(feature = "template")]
  pn(ctx, cordis_template::SERVICE_TEMPLATE_SLOT_RESOLVER, cordis_template::TemplateSlotResolverService::new(Arc::new(SsrBridgeSlotResolver(br.clone()))))?;
  pn(ctx, SSR_BRIDGE_SERVICE, br.clone())?;
  pn(ctx, cordis_package_wasm::wire::services::SERVICE_SSR, wasm_bridges::ssr_rpc_service(br))?;
  Ok(())
}
#[cfg(feature = "template")]
pub(crate) fn collect_template_paths_in_dir(canon_root: &Path, anchor: &cordis_fs::CapDir, max_artifacts: usize) -> Vec<(PathBuf, PathBuf)> {
  let Ok(root_dir) = anchor.try_clone() else { return Vec::new() };
  let (mut stack, mut out) = (vec![(PathBuf::new(), root_dir)], Vec::new());
  while let Some((rel_dir, dir)) = stack.pop().filter(|_| out.len() < max_artifacts) {
    let Ok(rd) = dir.entries() else { continue };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
      if out.len() >= max_artifacts {
        break;
      }
      let Ok(ft) = entry.file_type() else { continue };
      if ft.is_symlink() {
        continue;
      }
      let name = entry.file_name();
      let rel = rel_dir.join(&name);
      let full = canon_root.join(&rel);
      if ft.is_dir() && !name.to_str().is_some_and(is_default_ignored_watch_dir) {
        if let Ok(sub_dir) = cordis_fs::open_dir_nofollow(&full) {
          stack.push((rel, sub_dir));
        }
      } else if ft.is_file() && cordis_template::is_template_path(&full) {
        out.push((rel, full));
      }
    }
  }
  out
}
#[cfg(feature = "template")]
pub(crate) fn read_templates_under_dir(root: &Path, max_artifacts: usize, max_source_bytes: usize) -> Vec<(PathBuf, String)> {
  let Ok(canon_root) = std::fs::canonicalize(root) else { return Vec::new() };
  let Ok(anchor) = cordis_fs::open_dir_nofollow(&canon_root) else { return Vec::new() };
  collect_template_paths_in_dir(&canon_root, &anchor, max_artifacts)
    .into_iter()
    .filter_map(|(rel, path)| cordis_fs::read_bounded_string_in_dir(&anchor, &rel, &path, max_source_bytes).ok().map(|src| (rel, src)))
    .collect()
}
#[cfg(feature = "template")]
fn preload_templates_from_dir(svc: &cordis_template::TemplateService, root: &Path, max_source_bytes: usize, max_artifacts: usize) -> Vec<PathBuf> {
  read_templates_under_dir(root, max_artifacts, max_source_bytes).into_iter().filter_map(|(rel, source)| svc.register_template(&rel, &source).ok().map(|_| rel)).collect()
}
pub fn register_builtin_components_with_wasm_loader(map: &ComponentMap, deps: BuiltinComponentDeps) {
  let (fs, logger, base_dir, env_map, route_registry, allow_loopback_http, wasm_loader, env_reload) =
    (deps.fs, deps.logger, deps.base_dir, deps.env_map, deps.route_registry, deps.allow_loopback_http, deps.wasm_loader, deps.env_reload);
  #[cfg(feature = "template")]
  let template_registry = deps.template_registry;
  let (bd, em) = (base_dir.clone(), env_map.clone());
  #[cfg(feature = "template")]
  let tpl_base_dir = base_dir;
  #[cfg(not(feature = "template"))]
  let _ = base_dir;
  reg_async(map, "@cordisjs/env", move |ctx, decl| {
    let (bd, em, env_reload) = (bd.clone(), em.clone(), env_reload.clone());
    async move {
      let cfg = parse_env_config_value(&decl).map_err(|e| ce("@cordisjs/env config", e))?;
      let (reader_dir, penv) = (bd.unwrap_or_else(|| PathBuf::from(".")), em.unwrap_or_else(|| Arc::new(std::env::vars().collect())));
      let (rd_b, penv_b, cfg_b) = (reader_dir.clone(), Arc::clone(&penv), cfg.clone());
      let loaded = crate::blocking(move || load_env_with_config(&FsFileReader::new(rd_b), &penv_b, &cfg_b).map_err(|e| ce("@cordisjs/env", e)), |e| ce("@cordisjs/env task", e)).await?;
      let _ = ctx.provide_named("std:env", Arc::new(loaded))?;
      env_reload.as_ref().map_or(Ok(EffectOutput::None), |reg| {
        let (id, reg_c) = (reg.register_arc(ctx.clone(), cfg, reader_dir, penv), reg.clone());
        sync_disposer(move || reg_c.unregister(id))
      })
    }
  });
  reg_sync(map, "@cordisjs/fs", move |ctx, _| ctx.provide(Arc::new(fs.clone())).map(|_| EffectOutput::None));
  reg_sync(map, "@cordisjs/logger", move |ctx, _| {
    let svc = Arc::new(logger.service().clone());
    let d_provide = ctx.provide(Arc::clone(&svc))?;
    let d_attach = svc.attach(&ctx)?;
    Ok(EffectOutput::Children(vec![d_provide, d_attach]))
  });
  #[cfg(feature = "server")]
  reg_async(map, "@cordisjs/server", move |ctx, decl| {
    let rr = route_registry.clone();
    async move {
      let cfg: cordis_server::ServerConfig = decode_cv(&decl).map_err(|e| ce("@cordisjs/server config", e))?;
      let br = Arc::new(wasm_bridges::WasmHttpBridge::new(cordis_server::Server::start(&ctx, cfg).await.map_err(|e| ce("@cordisjs/server", e))?));
      ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, Arc::clone(&br))?;
      let id = rr.attach_http_bridge((*br).clone()).map_err(|e| ce("@cordisjs/server attach", e))?;
      sync_disposer(move || rr.detach_http_bridge_if(id))
    }
  });
  #[cfg(not(feature = "server"))]
  let _ = route_registry;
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
  reg_async(map, "@cordisjs/template", move |ctx, decl| {
    let (template_registry, tpl_base_dir) = (template_registry.clone(), tpl_base_dir.clone());
    async move {
      let parsed = parse_template_plugin_config(&decl).map_err(|e| ce("@cordisjs/template config", e))?;
      let (max_src, max_art, svc) = (parsed.config.max_source_bytes, parsed.config.max_artifacts, Arc::new(cordis_template::TemplateService::with_config(parsed.config)));
      let (preload_dir, preloaded_paths) = if tpl_base_dir.is_some() || parsed.dir.is_some() {
        let svc_b = Arc::clone(&svc);
        crate::blocking(
          move || {
            let dir = match (tpl_base_dir, parsed.dir) {
              (Some(base), Some(sub)) => {
                let cb = std::fs::canonicalize(&base).map_err(|e| ce("@cordisjs/template dir", format!("template base dir `{}`: {e}", base.display())))?;
                canonicalize_under_canon_root(&cb, &base.join(&sub), true).map_err(|e| ce("@cordisjs/template dir", format!("template dir `{sub}`: {e:?}")))?
              }
              (Some(base), None) => std::fs::canonicalize(&base).unwrap_or(base),
              (None, Some(sub)) => std::fs::canonicalize(&sub).unwrap_or_else(|_| PathBuf::from(sub)),
              (None, None) => PathBuf::new(),
            };
            Ok((Some(dir.clone()), preload_templates_from_dir(&svc_b, &dir, max_src, max_art)))
          },
          |e| ce("@cordisjs/template dir task", e),
        )
        .await?
      } else {
        (None, Vec::new())
      };
      #[cfg(feature = "ssr")]
      provide_ssr_bridge(&ctx)?;
      svc.bind_context(&ctx);
      ctx.provide(Arc::clone(&svc))?;
      #[cfg(feature = "server")]
      if !parsed.routes.is_empty() {
        let routes = parsed.routes;
        ctx.inject(["std:server"], move |sub_ctx| {
          let props = |req: &cordis_server::Request| req.params().named.iter().map(|(k, v)| (k.clone(), cordis_template::TemplateValue::String(v.clone()))).collect();
          routes
            .iter()
            .try_for_each(|(p, tpl, stream)| {
              if *stream {
                cordis_template::mount_template_stream_route(&sub_ctx, p.clone(), tpl.clone(), props)
              } else {
                cordis_template::mount_template_route(&sub_ctx, p.clone(), tpl.clone(), props)
              }
              .map(|_| ())
              .map_err(|e| ce("@cordisjs/template route", e))
            })
            .map(|()| EffectOutput::None)
        })?;
      }
      #[cfg(not(feature = "server"))]
      ensure(parsed.routes.is_empty(), || ce("@cordisjs/template route", "template routes require the `server` feature"))?;
      template_registry.as_ref().map_or(Ok(EffectOutput::None), |reg| {
        let (id, reg_c) = (reg.register_with_root_and_paths(svc, preload_dir, preloaded_paths), reg.clone());
        sync_disposer(move || reg_c.unregister(id))
      })
    }
  });
  #[cfg(feature = "hmr")]
  reg_sync(map, "@cordisjs/hmr", move |ctx, _| {
    let loader = wasm_loader.clone().ok_or_else(|| ce("@cordisjs/hmr", "WasmPluginLoader is required for @cordisjs/hmr"))?;
    let hmr = WasmHmr::new(ctx.clone(), loader, HmrConfig::default());
    #[cfg(feature = "template")]
    if let Some(reg) = hmr_tpl_reg.as_ref() {
      hmr.bind_template_registry(reg)
    }
    let h = hmr.clone();
    pn(&ctx, "std:hmr", hmr)?;
    sync_disposer(move || h.dispose())
  });
  #[cfg(not(feature = "hmr"))]
  let _ = wasm_loader;
}
/// Aligns `--wasm-manifest` paths to `--wasm` plugins when counts match so that
/// name-matched manifests bind first and any remaining unmatched manifests fall back
/// positionally to the remaining unmatched plugins (even when passed out of order).
pub fn build_logger(config: &WorkerConfig) -> Result<Arc<LoggerService>, StartupError> {
  let svc = LoggerService::new();
  if let Some(ref lvl) = config.log_level {
    svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| lvl.clone()));
  }
  let base_cfg = config.log_format.map_or_else(ExporterConfig::default, |f| ExporterConfig::default().with_format(f));
  svc.console_exporter_id().map(|id| svc.remove_exporter(id));
  svc.register_exporter(Arc::new(ConsoleExporter::with_config(base_cfg.clone().with_ansi(config.color.should_color_stderr()))));
  let rotation = config.log_rotate.as_deref().map_or(Ok(RotationPolicy::None), |s| s.parse::<RotationPolicy>().map_err(StartupError::boot))?;
  ensure(config.log_max_files != Some(0), || StartupError::boot("`--log-max-files` must be greater than zero"))?;
  let no_file = config.log_file.as_deref().is_none_or(|f| f.trim().is_empty());
  ensure(!(no_file && (config.log_rotate.is_some() || config.log_max_files.is_some())), || StartupError::boot("`--log-rotate` and `--log-max-files` require `--log-file`"))?;
  if let Some(ref path) = config.log_file {
    let fcfg = FileExporterConfig::new(path).with_exporter_config(base_cfg.with_ansi(false)).with_rotation(rotation).with_max_files(config.log_max_files);
    svc.register_exporter(Arc::new(FileExporter::new(fcfg).map_err(|e| StartupError::boot(format!("failed to open log file `{path}`: {e}")))?));
  }
  Ok(Arc::new(svc))
}
impl std::fmt::Display for StartupError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match &self.kind {
      StartupErrorKind::MissingConfig { path } => write!(f, "config file not found: {path}"),
      StartupErrorKind::BootFailed { message } => f.write_str(message),
    }
  }
}
impl std::error::Error for StartupError {}
pub fn resolve_watched_env_paths(config_file_path: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>) -> Vec<PathBuf> {
  if env_options.no_env {
    return Vec::new();
  }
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
}
#[derive(Clone)]
pub struct LiveEnvReader(LiveEnvMap);
impl NativeRuntime {
  pub fn ctx(&self) -> &Context {
    &self.ctx
  }
  pub fn include(&self) -> &Include {
    &self.include
  }
  pub fn wasm_loader(&self) -> &WasmPluginLoader {
    &self.loader
  }
  pub fn watched_env_paths(&self) -> &[PathBuf] {
    &self.watched_env_paths
  }
  pub fn env_watch_count(&self) -> usize {
    self.env_watches.0.len()
  }
  pub fn env_reload(&self) -> &EnvReloadRegistry {
    &self.env_reload
  }
  #[cfg(feature = "template")]
  pub fn template_services(&self) -> &TemplateServiceRegistry {
    &self.template_services
  }
  pub fn live_env(&self) -> LiveEnvReader {
    LiveEnvReader(Arc::clone(&self.bridges.live_env))
  }
  pub fn ledger_out(&self) -> Option<&Path> {
    self.ledger_out.as_deref()
  }
  fn snapshot_template_ledger(&self) -> Option<IntegrityLedger> {
    #[cfg(feature = "template")]
    {
      let root_cache = self.ctx.get_service::<cordis_template::TemplateService>().map(|s| s.cache());
      self.template_services.snapshot_unified_ledger(root_cache)
    }
    #[cfg(not(feature = "template"))]
    {
      None
    }
  }
  fn build_unified_ledger(&self, template_ledger: Option<IntegrityLedger>) -> IntegrityLedger {
    let mut unified = IntegrityLedger::new();
    [Some(self.include.ledger_snapshot()), Some(self.include.wasm_plugins().ledger_snapshot()), Some(self.loader.ledger_snapshot()), template_ledger]
      .into_iter()
      .flatten()
      .for_each(|src| src.iter().for_each(|e| _ = unified.append(e.kind.clone(), e.payload_hash)));
    unified
  }
  pub async fn boot(config: &WorkerConfig, logger: &Logger, opts: BootOptions<'_>) -> Result<Self, StartupError> {
    config.validate_plugins().map_err(StartupError::boot)?;
    let base_dir = config.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
    let cfg_path = resolve_relative_path(&base_dir, &config.path);
    let cfg_dir = non_empty_parent(&cfg_path).unwrap_or(&base_dir).to_path_buf();
    let penv = Arc::new(opts.base_process_env.cloned().unwrap_or_else(|| std::env::vars().collect()));
    let cfg_str = cfg_path.to_string_lossy().into_owned();
    let preloaded_env_map = opts.preloaded_env.map(|e| Arc::new(e.loaded.env.as_map().clone()));
    let (env_map, inserts, wasm_manifests, base_dir_canon, resolved_preopened_dirs) = {
      let (cfg_path_b, cfg_str_b, cfg_dir_b, base_dir_b) = (cfg_path.clone(), cfg_str.clone(), cfg_dir.clone(), base_dir.clone());
      let (env_opts_b, penv_b) = (config.env.clone(), Arc::clone(&penv));
      let (wasm_plugins_b, wasm_manifests_b, wasm_inject_b, preopen_b) = (config.wasm_plugins.clone(), config.wasm_manifests.clone(), config.wasm_inject.clone(), config.wasm_preopened_dirs.clone());
      crate::blocking(
        move || {
          ensure(cfg_path_b.exists(), || StartupError { kind: StartupErrorKind::MissingConfig { path: cfg_path_b.display().to_string() } })?;
          let env_map = match preloaded_env_map {
            Some(m) => m,
            None => Arc::new(load_cli_env_for_config(&cfg_str_b, &env_opts_b, Some(&penv_b)).map_err(StartupError::boot)?.loaded.env.as_map().clone()),
          };
          let resolved_preopened_dirs = resolve_host_wasi_preopened_dirs(&preopen_b, &base_dir_b).map_err(StartupError::boot)?;
          let (inserts, wasm_manifests) =
            crate::wasm_host::build_cli_wasm_inserts(&wasm_plugins_b, &wasm_manifests_b, &wasm_inject_b, &resolved_preopened_dirs, &base_dir_b, &cfg_dir_b).map_err(StartupError::boot)?;
          Ok((env_map, inserts, wasm_manifests, std::fs::canonicalize(&base_dir_b).unwrap_or(base_dir_b), resolved_preopened_dirs))
        },
        |e| StartupError::boot(format!("boot blocking task failed: {e}")),
      )
      .await?
    };
    let patches = inserts.into_iter().map(|v| PatchOptions { insert: Some(vec![v]), ..Default::default() }).collect();
    let base_url = Url::from_directory_path(&base_dir_canon).map_err(|()| StartupError::boot(format!("invalid base directory: {}", base_dir_canon.display())))?;
    let (ctx, fs) = (Context::new(), Fs::with_base_url(base_url.clone()).map_err(StartupError::boot)?);
    let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(StartupError::boot)?;
    ctx.provide(Arc::new(fs.clone())).map_err(StartupError::boot)?;
    let logger_svc = Arc::new(logger.service().clone());
    ctx.provide(Arc::clone(&logger_svc)).map_err(StartupError::boot)?;
    let _logger_attach = logger_svc.attach(&ctx).map_err(StartupError::boot)?;
    let validated_wasm_fs_root = config.wasm_fs_root.as_deref().map(cordis_package_wasm::validate_fs_root).transpose().map_err(StartupError::boot)?;
    let (intercept, wasm_confined_root) = match validated_wasm_fs_root.as_deref() {
      Some(root) => {
        let mut u = cordis_fs::resolve_path(root, Some(&base_url)).map_err(StartupError::boot)?;
        if !u.path().ends_with('/') {
          u.set_path(&format!("{}/", u.path()));
        }
        let confined_path = match u.to_file_path() {
          Ok(p) => {
            let canon = std::fs::canonicalize(&p).unwrap_or(p);
            if let Ok(cu) = Url::from_directory_path(&canon) {
              u = cu;
            }
            canon
          }
          Err(()) => base_dir_canon.clone(),
        };
        (cordis_fs::FsIntercept::allow(u.as_str(), cordis_fs::FsPermissionSet::ALL), confined_path)
      }
      None => (cordis_fs::FsIntercept::deny_all(), base_dir_canon.clone()),
    };
    let wasm_fs = Fs::with_base_url(base_url.clone()).map_err(StartupError::boot)?;
    let _wasm_fs_mount = wasm_fs.mount("file:", Arc::new(LocalFs::confined(wasm_confined_root))).map_err(StartupError::boot)?;
    let fs_scope = crate::wasm_bridges::WasmFsScope::new(wasm_fs.with_intercept(intercept).map_err(StartupError::boot)?, base_url.clone()).map_err(StartupError::boot)?;
    ctx.provide_named(cordis_package_wasm::wire::services::SERVICE_FS, Arc::new(crate::wasm_bridges::fs_rpc_service(fs_scope))).map_err(StartupError::boot)?;
    let (icfg_env, icfg_pfx) =
      (Some(Arc::new(env_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect())), config.env.env_prefix.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned));
    let (mode, watch, ov, wi) = (config.mode.clone(), config.watch, config.config_overrides.clone(), config.wasm_inject.clone());
    let icfg = IncludeConfig { path: cfg_str.clone(), mode, patches, watch, env: icfg_env, env_prefix: icfg_pfx, cli_overrides: ov, wasm_manifests, wasm_inject: wi, ..Default::default() };
    let preloaded = Include::preload_config(&fs, &icfg).await.map_err(StartupError::boot)?;
    let (trust_store, verified_sidecars) = {
      let (trust_keys_b, extra_keys_b, base_dir_b, cfg_dir_b, wasm_plugins_b, wasm_manifests_b, tree_b) =
        (config.trust_keys.clone(), opts.extra_trust_keys.to_vec(), base_dir.clone(), cfg_dir.clone(), config.wasm_plugins.clone(), icfg.wasm_manifests.clone(), preloaded.effective_tree.clone());
      crate::blocking(
        move || {
          let trust_store = build_runtime_trust_store(&trust_keys_b, &extra_keys_b, Some(&base_dir_b), Some(&cfg_dir_b)).map_err(StartupError::boot)?;
          let verified_sidecars =
            crate::wasm_host::collect_verified_sidecars(&wasm_plugins_b, &wasm_manifests_b, &cfg_dir_b, &tree_b, trust_store.as_ref(), MAX_WASM_FILE_BYTES).map_err(StartupError::boot)?;
          Ok((trust_store, verified_sidecars))
        },
        |e| StartupError::boot(format!("trust verification task failed: {e}")),
      )
      .await?
    };
    let sidecar_manifests: Vec<_> = verified_sidecars.iter().filter_map(|(k, b)| b.manifest.clone().map(|m| (k.clone(), m))).collect();
    let signed_no_sidecar_keys: HashSet<String> = verified_sidecars
      .iter()
      .filter(|(_, b)| b.manifest.is_none())
      .flat_map(|(k, b)| [k.as_deref(), b.envelope.body.plugin_name.as_deref()])
      .flatten()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(str::to_owned)
      .collect();
    let effective_profile = crate::wasm_host::resolve_worker_wasm_profile(config.wasm_profile, &preloaded.effective_tree, &icfg.wasm_manifests, &sidecar_manifests);
    let capabilities = crate::wasm_host::resolve_worker_wasm_capabilities_with_signed(
      &config.wasm_inject, &config.env_allow, &preloaded.effective_tree, &icfg.wasm_manifests, &sidecar_manifests, &signed_no_sidecar_keys,
    )
    .map_err(StartupError::boot)?;
    let verified_boot: HashMap<_, _> = verified_sidecars.into_iter().map(|(_, b)| (b.wasm_path.clone(), b)).collect();
    let has_http_decl = preloaded
      .effective_tree
      .iter()
      .any(|item| crate::wasm_host::walk_config_objects(item, &["plugins"], &mut |decl, _, disabled| if !disabled && decl.spec_name() == Some("@cordisjs/http") { Err(()) } else { Ok(()) }).is_err());
    let bridges = register_wasm_rpc_bridges(&ctx, logger, &config.env_allow, &config.variables, Some(Arc::clone(&env_map)), config.allow_loopback_http, !has_http_decl).map_err(StartupError::boot)?;
    let kv_store_path = resolve_kv_store_path(config.kv_store.as_deref(), &base_dir, &cfg_dir);
    if let Some(kv_path) = kv_store_path.clone() {
      let kv_store = bridges.kv_store.clone();
      crate::blocking(
        move || {
          let max_bytes = cordis_package_wasm::bridges::kv::DEFAULT_MAX_TOTAL_BYTES.saturating_mul(2).max(16 * 1024 * 1024);
          match cordis_fs::read_bounded_bytes(&kv_path, max_bytes) {
            Ok(bytes) => kv_store.import_snapshot(&bytes).map_err(|e| StartupError::boot(format!("failed to load kv store snapshot `{}`: {e}", kv_path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(StartupError::boot(format!("failed to read kv store snapshot `{}`: {e}", kv_path.display()))),
          }
        },
        |e| StartupError::boot(format!("kv store snapshot load task failed: {e}")),
      )
      .await?;
    }
    let sink_logger = logger.clone();
    let log_sink: cordis_package_wasm::WasmLogSink = Arc::new(move |plugin, level, msg| {
      use cordis_package_wasm::WasmLogLevel::*;
      let lvl = match level {
        Error => 0,
        Warn => 1,
        Info => 2,
        Debug => 3,
        Trace => 4,
      };
      emit_log(&sink_logger, plugin, lvl, msg.to_owned(), Vec::new());
    });
    #[cfg(any(feature = "http", feature = "server"))]
    let allow_loopback_http = config.allow_loopback_http;
    let (allow_unsigned_wasm, kv_store, variables_store, preopen_for_loader) = (config.allow_unsigned_wasm, bridges.kv_store.clone(), bridges.variables_store.clone(), resolved_preopened_dirs);
    let loader = crate::blocking(
      move || {
        let mut loader = WasmPluginLoader::new(WasmResourceLimits::from_profile(effective_profile))
          .map_err(StartupError::boot)?
          .with_log_sink(log_sink)
          .with_kv_store(kv_store)
          .with_variables_store(variables_store)
          .with_capability_ceiling(capabilities)
          .with_trust_policy(if allow_unsigned_wasm { WasmTrustPolicy::AllowUnsigned } else { WasmTrustPolicy::Strict });
        if !preopen_for_loader.is_empty() {
          let mut wasi_policy = cordis_package_wasm::WasmWasiPolicy::bounded_logger();
          wasi_policy.preopened_dirs = preopen_for_loader;
          loader = loader.with_wasi_policy(wasi_policy);
        }
        #[cfg(any(feature = "http", feature = "server"))]
        {
          loader = loader.with_allow_loopback_http(allow_loopback_http);
        }
        if let Some(root) = validated_wasm_fs_root {
          loader = loader.with_fs_root(root).map_err(StartupError::boot)?;
        }
        if let Some(store) = trust_store {
          loader = loader.with_trust_store(store);
        }
        Ok(loader)
      },
      |e| StartupError::boot(format!("WASM loader init task failed: {e}")),
    )
    .await?;
    warn_clamped_wasi_preopened_dirs(logger, &loader, &preloaded.effective_tree, &icfg.wasm_manifests, &sidecar_manifests);
    let (env_reload, components) = (EnvReloadRegistry::new(), ComponentMap::new());
    #[cfg(feature = "template")]
    let template_services = TemplateServiceRegistry::new();
    let deps = BuiltinComponentDeps {
      fs: fs.clone(),
      logger: logger.clone(),
      base_dir: Some(cfg_dir.clone()),
      env_map: Some(Arc::clone(&penv)),
      route_registry: bridges.route_registry.clone(),
      allow_loopback_http: config.allow_loopback_http,
      wasm_loader: Some(loader.clone()),
      env_reload: Some(env_reload.clone()),
      #[cfg(feature = "template")]
      template_registry: Some(template_services.clone()),
    };
    register_builtin_components_with_wasm_loader(&components, deps);
    let (watched_env_paths, env_watches, env_watch_rx) = if config.watch {
      let (cfg_dir_b, env_opts_b, penv_b, logger_b) = (cfg_dir.clone(), config.env.clone(), Arc::clone(&penv), logger.clone());
      let (paths, by_dir) = tokio::task::spawn_blocking(move || collect_confined_env_watch_targets(&cfg_dir_b, &env_opts_b, &penv_b, &logger_b))
        .await
        .map_err(|e| StartupError::boot(format!("env watch target scan failed: {e}")))?;
      let (watches, rx) = arm_env_watchers(&fs, by_dir).await;
      (paths, EnvWatchGuard(watches), rx)
    } else {
      (Vec::new(), EnvWatchGuard::new(), None)
    };
    let include = Include::start_with_wasm_loader_and_preloaded(ctx.clone(), fs.clone(), icfg, components, loader.clone(), preloaded, verified_boot).await.map_err(StartupError::boot)?;
    include.settle().await.map_err(StartupError::boot)?;
    include.clear_verified_boot_cache();
    let env_watch_task = env_watch_rx.map(|rx| {
      let (env_opts, inc, le, er, lg) = (config.env.clone(), include.clone(), Arc::clone(&bridges.live_env), env_reload.clone(), logger.clone());
      spawn_env_watcher_task(rx, Arc::new(EnvWatchCtx { cfg_str, env_opts, penv, include: inc, live_env: le, env_reload: er, logger: lg }))
    });
    let ledger_out = config.ledger_out.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|raw| resolve_relative_path(&base_dir, raw));
    Ok(Self {
      ctx,
      include,
      loader,
      bridges,
      env_reload,
      #[cfg(feature = "template")]
      template_services,
      logger: logger.clone(),
      ledger_out,
      kv_store_path,
      _fs_mount,
      _wasm_fs_mount,
      watched_env_paths,
      env_watches,
      env_watch_task,
    })
  }
  pub async fn shutdown(mut self) {
    if let Some(t) = self.env_watch_task.take() {
      t.abort()
    }
    self.env_watches = EnvWatchGuard::new();
    let template_ledger = self.ledger_out.is_some().then(|| self.snapshot_template_ledger()).flatten();
    let _ = self.include.dispose().await;
    let _ = self.ctx.fiber().dispose().await;
    self.bridges.dispose();
    #[cfg(feature = "http")]
    if let Some(iso_ctx) = self.bridges.http_bridge_ctx.take() {
      let _ = iso_ctx.fiber().dispose().await;
    }
    if let Some(kv_path) = self.kv_store_path.clone().filter(|p| !self.bridges.kv_store.is_empty() || p.exists()) {
      persist_artifact_async(kv_path, "kv store snapshot", self.bridges.kv_store.export_snapshot(), &self.logger).await;
    }
    if let Some(out_path) = self.ledger_out.clone() {
      let encoded = self.build_unified_ledger(template_ledger).to_postcard().map_err(|e| format!("encode integrity ledger: {e}"));
      persist_artifact_async(out_path, "integrity ledger", encoded, &self.logger).await;
    }
  }
}
async fn persist_artifact_async(path: PathBuf, label: &'static str, encoded: Result<Vec<u8>, String>, logger: &Logger) {
  let res = match encoded {
    Ok(bytes) => {
      let p = path.clone();
      tokio::task::spawn_blocking(move || write_file_atomic(&p, &bytes, label)).await.unwrap_or_else(|e| Err(format!("{label} write task failed: {e}")))
    }
    Err(e) => Err(e),
  };
  if let Err(err) = res {
    logger.error(vec![format!("failed to persist {label} to `{}`: {err}", path.display()).into()]);
  }
}

#[doc(hidden)]
pub fn matches_env_watch_path(names: &HashSet<String>, rel: &str, is_dir: bool) -> bool {
  !is_dir && names.contains(rel)
}
pub async fn build_logger_async(config: &WorkerConfig) -> Result<Arc<LoggerService>, StartupError> {
  if config.log_file.is_none() {
    return build_logger(config);
  }
  let cfg = config.clone();
  tokio::task::spawn_blocking(move || build_logger(&cfg)).await.map_err(|e| StartupError::boot(format!("logger init task failed: {e}")))?
}
pub(crate) async fn flush_logger_async(svc: Arc<LoggerService>) {
  let _ = tokio::task::spawn_blocking(move || svc.flush()).await;
}
pub async fn run_in_process_with_env(config: WorkerConfig, base_process_env: Option<&BTreeMap<String, String>>) -> Result<i32, StartupError> {
  run_in_process_with_boot_options(config, base_process_env, &[]).await
}

pub async fn run_in_process_with_boot_options(
  config: WorkerConfig, base_process_env: Option<&BTreeMap<String, String>>, extra_trust_keys: &[cordis_integrity::MlDsa65PublicKey],
) -> Result<i32, StartupError> {
  let mut signals = ShutdownSignals::new().map_err(StartupError::boot)?;
  let svc = build_logger_async(&config).await?;
  let rt = match NativeRuntime::boot(&config, &svc.logger("cordis"), BootOptions { base_process_env, extra_trust_keys, ..Default::default() }).await {
    Ok(rt) => rt,
    Err(e) => {
      flush_logger_async(svc).await;
      return Err(e);
    }
  };
  let _ = signals.recv().await;
  rt.shutdown().await;
  flush_logger_async(svc).await;
  Ok(0)
}
pub async fn run_supervised_worker(socket_path: &Path) -> Result<i32, IpcError> {
  let mut signals = ShutdownSignals::new()?;
  let mut stream = UnixStream::connect(socket_path).await?;
  let Some(IpcMessage::ConfigBootstrap(bs)) = read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE).await? else {
    return Ok(1);
  };
  let Ok(svc) = build_logger_async(&bs.config).await.inspect_err(|e| eprintln!("cordis worker boot error: {e}")) else {
    return Ok(1);
  };
  let rt = match NativeRuntime::boot(&bs.config, &svc.logger("worker"), BootOptions::default()).await {
    Ok(rt) => rt,
    Err(e) => {
      eprintln!("cordis worker boot error: {e}");
      flush_logger_async(svc).await;
      return Ok(1);
    }
  };
  let exit_code = if let Err(err) = write_frame(&mut stream, &IpcMessage::Start(StartPayload { daemon: bs.config.daemon.clone() }), DEFAULT_MAX_FRAME_SIZE).await {
    eprintln!("cordis worker ipc error: {err}");
    1
  } else {
    let (mut rd, mut wr) = stream.into_split();
    let mut heartbeat = bs.config.daemon.heartbeat_interval_ms.filter(|&ms| ms > 0).or_else(|| bs.config.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(|ms| (ms / 3).max(1))).map(|ms| {
      let period = Duration::from_millis(ms);
      let mut iv = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
      iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
      iv
    });
    loop {
      let mut read_fut = std::pin::pin!(read_frame(&mut rd, DEFAULT_MAX_FRAME_SIZE));
      let msg = loop {
        tokio::select! {
          res = &mut read_fut => break Some(res),
          _ = async { match heartbeat.as_mut() { Some(iv) => { iv.tick().await; } None => std::future::pending::<()>().await } } => {
            if write_frame(&mut wr, &IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: now_epoch_ms() }), DEFAULT_MAX_FRAME_SIZE).await.is_err() { break None; }
          }
          sig = signals.recv() => {
            let _ = write_frame(&mut wr, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None }), DEFAULT_MAX_FRAME_SIZE).await;
            break None;
          }
        }
      };
      match msg {
        None | Some(Ok(Some(IpcMessage::Exit(_)) | None)) => break 0,
        Some(Ok(_)) => {}
        Some(Err(err)) => {
          eprintln!("cordis worker ipc error: {err}");
          break 1;
        }
      }
    }
  };
  rt.shutdown().await;
  flush_logger_async(svc).await;
  Ok(exit_code)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchBatch<T> {
  pub items: Vec<T>,
  pub overflowed: bool,
}
#[derive(Debug)]
pub struct WatchDebouncer<T: Eq + Hash> {
  window: Duration,
  max_wait: Duration,
  max_pending: usize,
  pending: FxHashSet<T>,
  first_event_at: Option<Instant>,
  deadline: Option<Instant>,
  overflowed: bool,
}

impl<T: Eq + Hash> WatchDebouncer<T> {
  pub fn new(window: Duration) -> Self {
    Self::with_limits(window, window.saturating_mul(4), DEFAULT_WATCH_MAX_PENDING)
  }
  pub fn with_limits(window: Duration, max_wait: Duration, max_pending: usize) -> Self {
    Self { window, max_wait: max_wait.max(window), max_pending, pending: FxHashSet::default(), first_event_at: None, deadline: None, overflowed: false }
  }
  fn bump_deadline(&mut self, now: Instant) {
    let first = *self.first_event_at.get_or_insert(now);
    self.deadline = Some((now + self.window).min(first + self.max_wait));
  }
  pub fn push(&mut self, item: T, now: Instant) {
    if self.pending.len() < self.max_pending {
      self.pending.insert(item);
    } else if !self.pending.contains(&item) {
      self.overflowed = true;
    }
    self.bump_deadline(now);
  }
  fn mark_overflow(&mut self, now: Instant) {
    self.overflowed = true;
    self.bump_deadline(now);
  }

  pub fn deadline(&self) -> Option<Instant> {
    self.deadline
  }
  pub fn pending_len(&self) -> usize {
    self.pending.len()
  }
  pub fn is_overflowed(&self) -> bool {
    self.overflowed
  }

  pub fn drain_ready(&mut self, now: Instant) -> Option<WatchBatch<T>> {
    if now < self.deadline? {
      return None;
    }
    (self.deadline, self.first_event_at) = (None, None);
    Some(WatchBatch { items: self.pending.drain().collect(), overflowed: std::mem::take(&mut self.overflowed) })
  }
}
pub async fn next_debounced_batch<T: Eq + Hash>(rx: &mut tokio::sync::mpsc::Receiver<T>, overflow: &AtomicBool, deb: &mut WatchDebouncer<T>) -> Option<WatchBatch<T>> {
  loop {
    if overflow.swap(false, Ordering::AcqRel) {
      deb.mark_overflow(tokio::time::Instant::now().into_std());
    }
    tokio::select! {
      biased;
      _ = async { if let Some(dl) = deb.deadline() { tokio::time::sleep_until(dl.into()).await; } else { std::future::pending::<()>().await; } } => {
        let now = tokio::time::Instant::now().into_std();
        if overflow.swap(false, Ordering::AcqRel) { deb.mark_overflow(now); }
        if let Some(mut batch) = deb.drain_ready(now) {
          batch.overflowed |= overflow.swap(false, Ordering::AcqRel);
          return Some(batch);
        }
      }
      maybe_item = rx.recv() => match maybe_item {
        Some(item) => {
          let now = tokio::time::Instant::now().into_std();
          deb.push(item, now);
          if overflow.swap(false, Ordering::AcqRel) { deb.mark_overflow(now); }
        }
        None => return None,
      }
    }
  }
}

pub async fn run_debounced_channel_loop<T: Eq + Hash, F: FnMut(WatchBatch<T>) -> Fut, Fut: Future<Output = bool>>(
  mut rx: tokio::sync::mpsc::Receiver<T>, overflow: Arc<AtomicBool>, mut deb: WatchDebouncer<T>, mut on_batch: F,
) {
  while let Some(batch) = next_debounced_batch(&mut rx, &overflow, &mut deb).await {
    if !on_batch(batch).await {
      break;
    }
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
impl TemplateServiceRegistry {
  pub fn new() -> Self {
    Self { state: Arc::new(Mutex::new(State::default())), next_id: Arc::new(AtomicU64::new(1)) }
  }
  #[doc(hidden)]
  pub fn identity_key(&self) -> usize {
    Arc::as_ptr(&self.state) as usize
  }
  pub fn active_services(&self) -> Vec<Arc<cordis_template::TemplateService>> {
    lock(&self.state).entries.values().cloned().collect()
  }
  pub fn register(&self, svc: Arc<cordis_template::TemplateService>) -> u64 {
    self.register_with_root_and_paths(svc, None, Vec::new())
  }
  pub fn register_with_root(&self, svc: Arc<cordis_template::TemplateService>, root: Option<PathBuf>) -> u64 {
    let root = root.map(|r| std::fs::canonicalize(&r).unwrap_or(r));
    self.register_with_root_and_paths(svc, root, Vec::new())
  }
  #[cfg(feature = "hmr")]
  pub(crate) fn root_for_cache(&self, cache: &Arc<std::sync::RwLock<cordis_template::TemplateCache>>) -> Option<PathBuf> {
    let st = lock(&self.state);
    st.entries.iter().find_map(|(id, svc)| Arc::ptr_eq(&svc.cache(), cache).then(|| st.roots.get(id).cloned()).flatten())
  }
  #[cfg(feature = "hmr")]
  pub(crate) fn initial_paths_for_cache(&self, cache: &Arc<std::sync::RwLock<cordis_template::TemplateCache>>) -> Vec<PathBuf> {
    let st = lock(&self.state);
    st.entries.iter().find_map(|(id, svc)| Arc::ptr_eq(&svc.cache(), cache).then(|| st.initial_paths.get(id).cloned()).flatten()).unwrap_or_default()
  }

  fn register_with_root_and_paths(&self, svc: Arc<cordis_template::TemplateService>, root: Option<PathBuf>, paths: Vec<PathBuf>) -> u64 {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let listeners: Vec<_> = {
      let mut st = lock(&self.state);
      st.entries.insert(id, Arc::clone(&svc));
      root.map(|r| st.roots.insert(id, r));
      if !paths.is_empty() {
        st.initial_paths.insert(id, paths);
      }
      st.listeners.values().cloned().collect()
    };
    listeners.into_iter().for_each(|cb| cb(TemplateServiceEvent::Added(Arc::clone(&svc))));
    id
  }
  pub fn unregister(&self, id: u64) {
    let Some(svc) = ({
      let mut st = lock(&self.state);
      st.roots.remove(&id);
      st.initial_paths.remove(&id);
      st.entries.remove(&id)
    }) else {
      return;
    };
    let archived: Vec<_> = read(&svc.cache()).ledger().iter().cloned().collect();
    let listeners: Vec<_> = {
      let mut st = lock(&self.state);
      if !st.entries.values().any(|a| Arc::ptr_eq(&a.cache(), &svc.cache())) {
        archived.into_iter().for_each(|e| _ = st.archived_ledger.append(e.kind, e.payload_hash));
      }
      st.listeners.values().cloned().collect()
    };
    listeners.into_iter().for_each(|cb| cb(TemplateServiceEvent::Removed(Arc::clone(&svc))));
  }
  pub fn subscribe<F: Fn(TemplateServiceEvent) + Send + Sync + 'static>(&self, cb: F) -> (Vec<Arc<cordis_template::TemplateService>>, Box<dyn FnOnce() + Send>) {
    let sub_id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let active = {
      let mut st = lock(&self.state);
      st.listeners.insert(sub_id, Arc::new(cb));
      st.entries.values().cloned().collect()
    };
    let state = Arc::clone(&self.state);
    (active, Box::new(move || _ = lock(&state).listeners.remove(&sub_id)))
  }
  fn snapshot_unified_ledger(&self, root_cache: Option<Arc<std::sync::RwLock<cordis_template::TemplateCache>>>) -> Option<cordis_integrity::IntegrityLedger> {
    let (active, mut merged) = {
      let st = lock(&self.state);
      (st.entries.values().cloned().collect::<Vec<_>>(), st.archived_ledger.clone())
    };
    let mut seen = std::collections::HashSet::with_capacity(active.len() + 1);
    let deduped: Vec<_> = root_cache.into_iter().chain(active.into_iter().map(|s| s.cache())).filter(|c| seen.insert(Arc::as_ptr(c) as usize)).collect();
    if merged.is_empty() && deduped.is_empty() {
      return None;
    }
    deduped.into_iter().for_each(|c| read(&c).ledger().iter().for_each(|e| _ = merged.append(e.kind.clone(), e.payload_hash)));
    Some(merged)
  }
}
fn reg_async<F, Fut>(map: &ComponentMap, name: &'static str, f: F)
where
  F: Fn(Context, Arc<ConfigValue>) -> Fut + Send + Sync + 'static,
  Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static,
{
  let f = Arc::new(f);
  map.register(
    name,
    CoreComponent::from_executor(Arc::new(move |ctx, raw| {
      let f = Arc::clone(&f);
      Box::pin(async move {
        let d = raw.downcast::<ConfigValue>().map_err(|_| CoreError::custom(format!("{name} config mismatch")))?;
        f(ctx, d).await
      })
    }))
    .with_name(name),
  );
}

fn emit_log(logger: &Logger, target: &str, level: u8, message: String, fields: Vec<(String, String)>) {
  let mut ch = if fields.is_empty() { logger.clone() } else { logger.child(fields.into_iter().map(|(k, v)| (k, LogValue::String(v)))) };
  let t = target.trim();
  (!t.is_empty()).then(|| ch.name = t.to_owned());
  let args = vec![message.into()];
  match level {
    0 => ch.error(args),
    1 => ch.warn(args),
    2 => ch.info(args),
    3 => ch.debug(args),
    _ => ch.trace(args),
  }
}
fn sync_disposer<R>(f: impl FnOnce() -> R + Send + 'static) -> Result<EffectOutput, CoreError> {
  Ok(EffectOutput::sync(move || {
    let _ = f();
    Ok(())
  }))
}
fn resolve_kv_store_path(kv_store: Option<&str>, base_dir: &Path, cfg_dir: &Path) -> Option<PathBuf> {
  match kv_store.map(str::trim).filter(|s| !s.is_empty()) {
    Some(raw) if raw.eq_ignore_ascii_case("memory") => None,
    Some(raw) => Some(resolve_relative_path(base_dir, raw)),
    None => Some(cfg_dir.join(".cordis").join("kv.postcard")),
  }
}
fn reg_sync<F: Fn(Context, Arc<ConfigValue>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(map: &ComponentMap, name: &'static str, f: F) {
  map.register(name, CoreComponent::with_config::<ConfigValue, _>(f).with_name(name));
}

async fn arm_env_watchers(fs: &Fs, by_dir: HashMap<PathBuf, HashSet<String>>) -> (Vec<(Arc<Watcher>, Box<dyn FnOnce() + Send>)>, Option<mpsc::Receiver<()>>) {
  if by_dir.is_empty() {
    return (Vec::new(), None);
  }
  let ((tx, rx), mut handles) = (mpsc::channel::<()>(1), Vec::new());
  for (dir, names) in by_dir {
    let Ok(url) = Url::from_directory_path(&dir) else { continue };
    let filter = WatchFilter::Predicate(Arc::new(move |rel, is_dir| matches_env_watch_path(&names, rel, is_dir)));
    if let Ok(w) = fs.watch_async_with(url, WatchOptions { debounce_ms: Some(15), filter: Some(filter) }).await {
      let tx_c = tx.clone();
      handles.push((w.clone(), w.on_change(move |_| _ = tx_c.try_send(()))));
    }
  }
  if handles.is_empty() { (Vec::new(), None) } else { (handles, Some(rx)) }
}
fn register_wasm_rpc_bridges(
  ctx: &Context, logger: &Logger, env_allow: &[String], variables_entries: &[(String, String)], initial_env: Option<Arc<BTreeMap<String, String>>>, allow_loopback_http: bool,
  provide_default_http: bool,
) -> Result<RegisteredWasmBridges, CoreError> {
  let allow: HashSet<String> = env_allow.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).map(ToOwned::to_owned).collect();
  let var_allow = allow.clone();
  let live_env: LiveEnvMap = Arc::new(RwLock::new(initial_env.unwrap_or_else(|| Arc::new(std::env::vars().collect()))));
  let (kv, ev, route_registry) = (wasm_bridges::KvStore::new(), Arc::clone(&live_env), wasm_bridges::ServerRouteRegistry::new());
  let variables = wasm_bridges::VariablesStore::new().with_provider(move |_, k| var_allow.contains(k).then(|| read(&ev).get(k).cloned()).flatten());
  variables_entries.iter().for_each(|(k, v)| variables.set(k.clone(), v.clone()));
  let lt = logger.clone();
  let log_svc = wasm_bridges::logger_rpc_service_with_sink(move |e| {
    use cordis_package_wasm::wire::services::logger::LogLevel::*;
    let lvl = match e.level {
      Error => 0,
      Warn => 1,
      Info => 2,
      Debug => 3,
      Trace => 4,
    };
    emit_log(&lt, &e.target, lvl, e.message, e.fields);
  });
  pn(ctx, cordis_package_wasm::wire::services::SERVICE_LOGGER, log_svc)?;
  let er = Arc::clone(&live_env);
  let env_svc = wasm_bridges::env_rpc_service_with_keys(allow, move |k| read(&er).get(k).cloned());
  pn(ctx, cordis_package_wasm::wire::services::SERVICE_ENV, env_svc)?;
  pn(ctx, cordis_package_wasm::wire::services::SERVICE_KV, wasm_bridges::kv_rpc_service(kv.clone()))?;
  pn(ctx, cordis_package_wasm::wire::services::SERVICE_VARIABLES, wasm_bridges::variables_rpc_service(variables.clone()))?;
  #[cfg(feature = "server")]
  pn(ctx, cordis_package_wasm::wire::services::SERVICE_SERVER, wasm_bridges::server_rpc_service(route_registry.clone()))?;
  #[cfg(feature = "timer")]
  pn(ctx, cordis_package_wasm::wire::services::SERVICE_TIMER, wasm_bridges::timer_rpc_service(ctx.clone()))?;
  #[cfg(feature = "http")]
  let http_bridge_ctx = {
    let isolated_ctx = Context::new();
    if let Ok(fb) = Http::register(&isolated_ctx, HttpConfig::default()) {
      if provide_default_http {
        pn(ctx, "std:http", fb.clone())?;
      }
      let pol = wasm_bridges::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http);
      pn(ctx, cordis_package_wasm::wire::services::SERVICE_HTTP, wasm_bridges::http_client_rpc_service_with_policy(Arc::new(fb), pol))?;
      Some(isolated_ctx)
    } else {
      None
    }
  };
  #[cfg(not(feature = "http"))]
  let _ = (allow_loopback_http, provide_default_http);
  #[cfg(feature = "http")]
  let out = RegisteredWasmBridges { live_env, route_registry, kv_store: kv, variables_store: variables, http_bridge_ctx };
  #[cfg(not(feature = "http"))]
  let out = RegisteredWasmBridges { live_env, route_registry, kv_store: kv, variables_store: variables };
  Ok(out)
}
fn collect_confined_env_watch_targets(cfg_dir: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>, logger: &Logger) -> (Vec<PathBuf>, HashMap<PathBuf, HashSet<String>>) {
  let empty = || (Vec::new(), HashMap::new());
  if env_options.no_env {
    return empty();
  }
  let candidates = if !env_options.env_files.is_empty() {
    env_options.env_files.clone()
  } else if let Ok(c) = resolve_cli_env_files(env_options, process_env) {
    c
  } else {
    return empty();
  };
  let Ok(cfg_canon) = std::fs::canonicalize(cfg_dir) else { return empty() };
  let warn = |msg: String| logger.warn(vec![msg.into()]);
  let (mut watched, mut by_dir) = (Vec::new(), HashMap::<PathBuf, HashSet<String>>::new());
  for raw in candidates {
    if raw.as_bytes().contains(&0) {
      warn(format!("skipping .env watcher candidate containing NUL byte: {raw:?}"));
      continue;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      continue;
    }
    let p = Path::new(trimmed);
    if has_traversal_or_abs(p) {
      warn(format!("skipping .env watcher candidate `{trimmed}`: path must be relative to config directory"));
      continue;
    }
    let joined = cfg_dir.join(p);
    let parent_canon = match canonicalize_under_canon_root(&cfg_canon, non_empty_parent(&joined).unwrap_or(cfg_dir), true) {
      Ok(c) => c,
      Err(ConfineError::Escapes) => {
        warn(format!("skipping .env watcher candidate `{trimmed}`: resolved parent escapes config directory `{}`", cfg_canon.display()));
        continue;
      }
      Err(_) => continue,
    };
    if let Some(name) = joined.file_name().and_then(|n| n.to_str()) {
      by_dir.entry(parent_canon.clone()).or_default().insert(name.to_owned());
      watched.push(parent_canon.join(name));
    }
  }
  (watched, by_dir)
}
fn spawn_env_watcher_task(rx: mpsc::Receiver<()>, w: Arc<EnvWatchCtx>) -> JoinHandle<()> {
  tokio::spawn(async move {
    let deb = WatchDebouncer::with_limits(Duration::from_millis(50), Duration::from_millis(250), 1);
    run_debounced_channel_loop(rx, Arc::new(AtomicBool::new(false)), deb, move |_| {
      let w = Arc::clone(&w);
      async move {
        let (cfg_str, env_opts, penv) = (w.cfg_str.clone(), w.env_opts.clone(), Arc::clone(&w.penv));
        match tokio::task::spawn_blocking(move || load_cli_env_for_config(&cfg_str, &env_opts, Some(&penv))).await {
          Ok(Ok(res)) => {
            let next_map = Arc::new(res.loaded.env.as_map().clone());
            let ienv: HashMap<String, String> = next_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let prev_map = std::mem::replace(&mut *cordis_core::lock::write(&w.live_env), next_map);
            match w.include.refresh_with_env(Arc::new(ienv)).await {
              Ok(()) => w.env_reload.reload_all().await,
              Err(err) => {
                *cordis_core::lock::write(&w.live_env) = prev_map;
                w.logger.error(vec![format!("failed to refresh config after .env reload: {err}").into()]);
              }
            }
          }
          Ok(Err(err)) => w.logger.error(vec![format!("failed to reload .env files: {err}").into()]),
          Err(err) => w.logger.error(vec![format!("failed to reload .env files: task failed: {err}").into()]),
        }
        true
      }
    })
    .await;
  })
}
fn resolve_host_wasi_preopened_dirs(dirs: &[cordis_package_wasm::WasmWasiPreopenDir], base_dir: &Path) -> Result<Vec<cordis_package_wasm::WasmWasiPreopenDir>, String> {
  if dirs.is_empty() {
    return Ok(Vec::new());
  }
  let mut seen_guests = HashSet::with_capacity(dirs.len());
  let mut out = Vec::with_capacity(dirs.len());
  for dir in dirs {
    let host = dir.host_path.trim();
    let guest = dir.guest_path.trim();
    ensure(!host.is_empty() && !guest.is_empty(), || format!("`--dir` {} path cannot be empty", if host.is_empty() { "host" } else { "guest" }))?;
    ensure(!host.contains('\0') && !guest.contains('\0'), || "`--dir` path cannot contain NUL bytes".to_owned())?;
    for (lbl, s) in [("host", host), ("guest", guest)] {
      ensure(!s.split(['/', '\\']).any(|seg| seg == ".."), || format!("`--dir` {lbl} path `{s}` cannot contain `..` segments"))?;
    }
    let norm_guest = crate::cli::normalize_wasi_guest_path(guest);
    ensure(seen_guests.insert(norm_guest), || format!("duplicate `--dir` guest path `{guest}`"))?;
    let resolved = resolve_relative_path(base_dir, host);
    let canon = std::fs::canonicalize(&resolved).map_err(|e| format!("WASI `--dir` host path `{host}`: {e}"))?;
    ensure(canon.is_dir(), || format!("WASI `--dir` host path `{host}` is not a directory"))?;
    out.push(cordis_package_wasm::WasmWasiPreopenDir { host_path: canon.to_string_lossy().into_owned(), guest_path: guest.to_owned(), mode: dir.mode });
  }
  Ok(out)
}
fn warn_clamped_wasi_preopened_dirs(
  logger: &Logger, loader: &WasmPluginLoader, effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, cordis_package_wasm::WasmPluginManifest>,
  sidecar_manifests: &[(Option<String>, cordis_package_wasm::WasmPluginManifest)],
) {
  let mut warned = HashSet::new();
  let mut check_manifest = |m: &cordis_package_wasm::WasmPluginManifest| {
    let Some(ref req_wasi) = m.wasi else { return };
    if req_wasi.preopened_dirs.is_empty() {
      return;
    }
    let Ok(eff) = loader.resolve_manifest_wasi_policy(m) else { return };
    for req in &req_wasi.preopened_dirs {
      let norm_guest = crate::cli::normalize_wasi_guest_path(&req.guest_path);
      if !warned.insert((m.name.clone(), norm_guest.clone())) {
        continue;
      }
      let matched = eff.preopened_dirs.iter().find(|e| crate::cli::normalize_wasi_guest_path(&e.guest_path) == norm_guest);
      let msg = match matched {
        None => Some(format!("WASM plugin `{}` requested WASI preopened dir `{}::{}` ({:?}) which was dropped by host `--dir` ceiling", m.name, req.host_path, req.guest_path, req.mode)),
        Some(e) if req.mode == cordis_package_wasm::WasmWasiPreopenMode::ReadWrite && e.mode == cordis_package_wasm::WasmWasiPreopenMode::ReadOnly => {
          Some(format!("WASM plugin `{}` requested read-write WASI preopened dir `{}::{}` which was downgraded to read-only by host `--dir` ceiling", m.name, req.host_path, req.guest_path))
        }
        Some(_) => None,
      };
      if let Some(msg) = msg {
        emit_log(logger, "cordis", 1, msg, Vec::new());
      }
    }
  };
  sidecar_manifests.iter().map(|(_, m)| m).chain(wasm_manifests.values()).for_each(&mut check_manifest);
  _ = crate::wasm_host::walk_wasm_decls(effective_tree, |decl, _| -> Result<(), ()> {
    if let Ok(m) = crate::wasm_host::parse_decl_wasm_manifest(decl) {
      check_manifest(&m);
    }
    Ok(())
  });
}

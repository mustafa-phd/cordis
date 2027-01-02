use super::*;

pub(super) fn resolve_relative_if_local(raw: &str, base_dir: Option<&Path>) -> String {
  if !raw.contains("://")
    && !Path::new(raw).is_absolute()
    && let Some(base) = base_dir
  {
    resolve_relative_path(base, raw).to_string_lossy().into_owned()
  } else {
    raw.to_owned()
  }
}
pub(super) async fn start_include_with_opt_loader(ctx: Context, cfg: IncludeConfig, fs: Fs, map: ComponentMap, loader: Option<WasmPluginLoader>) -> Result<Include, crate::include::IncludeError> {
  match loader {
    Some(l) => Include::start_with_wasm_loader(ctx, fs, cfg, map, l).await,
    None => Include::start(ctx, fs, cfg, map).await,
  }
}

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

pub(crate) fn decode_cv<T: Default + serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, String> {
  if matches!(v, ConfigValue::Null) { Ok(T::default()) } else { crate::config::extract_config::<T>(v) }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
type ParsedTemplateCfg = (cordis_template::TemplateConfig, Option<String>, Vec<(String, String, bool)>);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
pub(super) fn parse_template_plugin_config(v: &ConfigValue) -> Result<ParsedTemplateCfg, String> {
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

#[cfg(feature = "server")]
#[derive(Default)]
pub(super) struct ServerMiddlewareConfig {
  pub(super) acl: Option<cordis_server::acl::AclConfig>,
  pub(super) cors: Option<cordis_server::cors::CorsConfig>,
  pub(super) rate_limit: Option<cordis_server::rate_limit::RateLimitConfig>,
  pub(super) static_files: Vec<cordis_server::static_files::StaticConfig>,
  pub(super) tracing: Option<cordis_server::tracing::TracingConfig>,
}
#[cfg(feature = "server")]
pub(super) fn parse_server_plugin_config(v: &ConfigValue) -> Result<(cordis_server::ServerConfig, ServerMiddlewareConfig), String> {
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
pub(super) struct IncludePluginConfig {
  pub(super) path: String,
  pub(super) mode: Option<String>,
  pub(super) watch: bool,
  pub(super) initial: Option<Vec<ConfigValue>>,
  pub(super) patches: Vec<PatchOptions>,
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
pub(super) fn parse_include_plugin_config(v: &ConfigValue) -> Result<IncludePluginConfig, String> {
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

pub(super) fn parse_logger_plugin_config(decl: &ConfigValue) -> Result<DeclarativeLoggerConfig, String> {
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

pub(super) fn apply_declarative_logger_config(svc: &LoggerService, cfg: &DeclarativeLoggerConfig, base_dir: Option<&Path>) -> Result<(), String> {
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

#[cfg(feature = "hmr")]
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeclarativeHmrConfig {
  #[serde(alias = "debounce", alias = "debounceMs")]
  pub debounce_ms: Option<u64>,
  #[serde(alias = "max_wait", alias = "maxWait", alias = "maxWaitMs")]
  pub max_wait_ms: Option<u64>,
  #[serde(alias = "maxPending")]
  pub max_pending: Option<usize>,
  #[serde(alias = "channelCapacity")]
  pub channel_capacity: Option<usize>,
}

#[cfg(feature = "hmr")]
pub(super) fn parse_hmr_plugin_config(decl: &ConfigValue) -> Result<HmrConfig, String> {
  let raw: DeclarativeHmrConfig = decode_cv(decl)?;
  ensure(raw.debounce_ms != Some(0), || "`debounce_ms` must be greater than zero".to_owned())?;
  ensure(raw.max_wait_ms != Some(0), || "`max_wait_ms` must be greater than zero".to_owned())?;
  ensure(raw.max_pending != Some(0), || "`max_pending` must be greater than zero".to_owned())?;
  ensure(raw.channel_capacity != Some(0), || "`channel_capacity` must be greater than zero".to_owned())?;
  let defaults = HmrConfig::default();
  let debounce = raw.debounce_ms.map_or(defaults.debounce, Duration::from_millis);
  let max_wait = match raw.max_wait_ms {
    Some(ms) => {
      let mw = Duration::from_millis(ms);
      ensure(mw >= debounce, || format!("`max_wait_ms` ({ms}) must be greater than or equal to `debounce_ms` ({})", debounce.as_millis()))?;
      mw
    }
    None => defaults.max_wait.max(debounce),
  };
  Ok(HmrConfig { debounce, max_wait, max_pending: raw.max_pending.unwrap_or(defaults.max_pending), channel_capacity: raw.channel_capacity.unwrap_or(defaults.channel_capacity) })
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
    "@cordisjs/hmr" => parse_hmr_plugin_config(cfg).map(|_| ()),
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

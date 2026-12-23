//! Configuration validation (`check`), inspection (`config`), environment & integrity
//! diagnostics (`doctor`), runtime summary (`info`), dependency graphs, and JSON Schema export.

use std::fmt::Write as _;
use std::sync::OnceLock;

#[cfg(not(target_arch = "wasm32"))]
use crate::env::{EnvError, is_sensitive_key};
use crate::include::GROUP_NAME;
#[cfg(not(target_arch = "wasm32"))]
pub use crate::include::lookup_config_key;
use crate::include::parse_yaml;
#[cfg(not(target_arch = "wasm32"))]
use crate::include::{DiffLeaf, collect_diff_leaves, format_yaml_errors, lookup_config_key_with_paths};
use cordis_spec::{ConfigValue, ObjectBuilder, SchemaType};
use serde::Serialize;

use crate::cli::GraphFormat;
use crate::config::{ConfigValueJson, builtin_service_feature, extract_plugin_builds, validate_wasm_plugin_path, walk_config_objects};
#[cfg(not(target_arch = "wasm32"))]
use crate::env::loader::CliEnvResult;

#[cfg(not(target_arch = "wasm32"))]
pub const WASM_POLICY_STATUS: &str = "WASM-only (native .node/.so/.dylib/.dll forbidden)";
pub const REDACTED_VALUE: &str = "[REDACTED]";
pub const DEFAULT_WIT_VERSION: &str = "1.0.0";
pub const CORDIS_PLUGIN_WIT_V1_0_0: &str = crate::cli::scaffold::CANONICAL_CORDIS_PLUGIN_WIT;

pub fn dump_json(value: &ConfigValue) -> String {
  serde_json::to_string_pretty(&ConfigValueJson::Val(value)).unwrap_or_default()
}

pub fn dump_json_array(items: &[ConfigValue]) -> String {
  serde_json::to_string_pretty(&ConfigValueJson::Arr(items)).unwrap_or_default()
}

pub fn resolve_wit_contract(version: &str) -> Result<(&'static str, &'static str), String> {
  let t = version.trim();
  match t.strip_prefix(['v', 'V']).unwrap_or(t) {
    "1.0.0" | "1.0" => Ok(("1.0.0", CORDIS_PLUGIN_WIT_V1_0_0)),
    o => Err(format!("unsupported WIT version {o:?} (supported: 1.0.0)")),
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
  Pass,
  Warn,
  Fail,
}
impl CheckStatus {
  const fn tag(self) -> &'static str {
    match self {
      Self::Pass => "PASS",
      Self::Warn => "WARN",
      Self::Fail => "FAIL",
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckDiagnostic {
  pub kind: &'static str,
  pub severity: CheckStatus,
  pub path: Option<String>,
  pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
  pub config_path: String,
  pub mode: String,
  pub diagnostics: Vec<CheckDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
  pub name: String,
  pub status: CheckStatus,
  pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
  pub config_path: String,
  pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InfoReport {
  pub version: String,
  pub config_path: String,
  pub mode: String,
  pub log_level: String,
  pub wasm_policy: String,
  pub features: Vec<String>,
  pub env_files_loaded: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DependencyGraphSnapshot {
  pub nodes: Vec<String>,
  pub edges: Vec<(String, String)>,
}

impl CheckReport {
  pub fn is_ok(&self) -> bool {
    !self.diagnostics.iter().any(|d| d.severity == CheckStatus::Fail)
  }
}

impl DoctorReport {
  pub fn has_failures(&self) -> bool {
    self.checks.iter().any(|c| c.status == CheckStatus::Fail)
  }

  pub fn counts(&self) -> (usize, usize, usize) {
    self.checks.iter().fold((0, 0, 0), |(p, w, f), c| match c.status {
      CheckStatus::Pass => (p + 1, w, f),
      CheckStatus::Warn => (p, w + 1, f),
      CheckStatus::Fail => (p, w, f + 1),
    })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigOutput {
  Text(String),
  Binary(Vec<u8>),
}
pub type GraphOutput = ConfigOutput;

fn fdiag(kind: &'static str, path: &str, msg: impl Into<String>) -> CheckDiagnostic {
  CheckDiagnostic { kind, severity: CheckStatus::Fail, path: Some(path.into()), message: msg.into() }
}

#[cfg(not(target_arch = "wasm32"))]
fn dcheck(name: &str, status: CheckStatus, msg: impl Into<String>) -> DoctorCheck {
  DoctorCheck { name: name.into(), status, message: msg.into() }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn redact_config_value(v: &ConfigValue, reveal: bool) -> ConfigValue {
  if reveal {
    return v.clone();
  }
  match v {
    ConfigValue::Object(es) => {
      let m = es.iter().map(|(k, val)| {
        let rv = if is_sensitive_key(k) { ConfigValue::String(REDACTED_VALUE.into()) } else { redact_config_value(val, false) };
        (k.clone(), rv)
      });
      ConfigValue::object(m.collect::<Vec<_>>())
    }
    ConfigValue::Array(xs) => ConfigValue::Array(xs.iter().map(|x| redact_config_value(x, false)).collect()),
    other => other.clone(),
  }
}

fn collect_plugins<'a>(v: &'a ConfigValue, out: &mut Vec<(Option<&'a str>, &'a str, &'a ConfigValue, bool)>) {
  const KEYS: &[&str] = &["plugins", "wasm_plugins", "wasmPlugins"];
  let _ = walk_config_objects(v, KEYS, &mut |_, es, disabled| {
    if let Some(n) = es.get("name").and_then(ConfigValue::as_str)
      && n != GROUP_NAME
    {
      let cfg = es.get("config").unwrap_or(&ConfigValue::Null);
      out.push((es.get("id").and_then(ConfigValue::as_str), n, cfg, disabled));
    }
    Ok::<(), std::convert::Infallible>(())
  });
}

fn check_config_value(value: &ConfigValue, cfg_path: &str, diags: &mut Vec<CheckDiagnostic>) {
  if let Err(e) = extract_plugin_builds(value) {
    diags.push(fdiag("invalid_config", cfg_path, e.to_string()));
  }
  let mut entries = Vec::new();
  collect_plugins(value, &mut entries);
  for (_, name, cfg, disabled) in entries {
    if disabled {
      if cordis_package_wasm::find_forbidden_native_extension(name).is_some()
        && let Err(e) = validate_wasm_plugin_path(name)
      {
        diags.push(fdiag("plugin_policy", name, e.to_string()));
      }
      continue;
    }
    if !name.starts_with("@cordisjs/") {
      if let Err(e) = validate_wasm_plugin_path(name) {
        diags.push(fdiag("plugin_policy", name, e.to_string()));
      }
    } else {
      #[cfg(not(target_arch = "wasm32"))]
      if let Err(e) = crate::worker::builtin_registry::validate_builtin_service_config(name, cfg) {
        let kind = if builtin_service_feature(name).is_some_and(|c| !c.enabled) { "feature_disabled" } else { "invalid_config" };
        diags.push(fdiag(kind, name, format!("{name}: {e}")));
      }
      #[cfg(target_arch = "wasm32")]
      {
        let _ = cfg;
        if let Some(cap) = builtin_service_feature(name)
          && !cap.enabled
        {
          diags.push(fdiag(
            "feature_disabled",
            name,
            format!("{name}: feature_disabled: built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature),
          ));
        }
      }
    }
  }
}

pub fn check_yaml_content(content: &str, cfg_path: &str, mode: &str) -> CheckReport {
  let doc = parse_yaml(content);
  let mut diags: Vec<_> = doc.errors.iter().map(|e| fdiag("yaml_syntax", cfg_path, &e.message)).collect();
  check_config_value(&doc.value, cfg_path, &mut diags);
  CheckReport { config_path: cfg_path.into(), mode: mode.into(), diagnostics: diags }
}

#[cfg(not(target_arch = "wasm32"))]
fn loaded_env_files(loaded: &crate::env::LoadedEnv) -> Vec<String> {
  let mut seen = std::collections::HashSet::new();
  let mut files = Vec::new();
  for src in loaded.sources.values() {
    if let crate::env::EnvValueSource::File { file: p, .. } = src
      && seen.insert(p.as_str())
    {
      files.push(p.clone());
    }
  }
  files
}

#[cfg(not(target_arch = "wasm32"))]
pub fn build_env_doctor_check(result: Result<&CliEnvResult, &EnvError>) -> DoctorCheck {
  use CheckStatus::*;
  let (st, msg) = match result {
    Err(e) => (Fail, format!("failed to load .env files: {e}")),
    Ok(r) if r.disabled => (Pass, format!("mode={}, .env loading disabled (--no-env)", r.mode)),
    Ok(r) => {
      let (fs, w) = (loaded_env_files(&r.loaded), r.loaded.diagnostics.len());
      if fs.is_empty() {
        (Pass, format!("mode={}, no .env files found", r.mode))
      } else {
        let warn = if w > 0 { format!(" with {w} parse warning(s)") } else { String::new() };
        let s = if w > 0 { Warn } else { Pass };
        (s, format!("mode={}, loaded {} file(s) ({}){warn}", r.mode, fs.len(), fs.join(", ")))
      }
    }
  };
  dcheck("env", st, msg)
}

pub fn format_dependency_graph(s: &DependencyGraphSnapshot, fmt: GraphFormat) -> Result<GraphOutput, String> {
  match fmt {
    GraphFormat::Dot => {
      let esc = |x: &str| x.replace('"', "\\\"");
      let mut o = String::from("digraph cordis {\n");
      for n in &s.nodes {
        let _ = writeln!(o, "  \"{}\";", esc(n));
      }
      for (a, b) in &s.edges {
        let _ = writeln!(o, "  \"{}\" -> \"{}\";", esc(a), esc(b));
      }
      o.push_str("}\n");
      Ok(ConfigOutput::Text(o))
    }
    GraphFormat::Mermaid => {
      let fmt_node = |id: &str| {
        if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { id.to_owned() } else { format!("\"{}\"", id.replace('\\', "\\\\").replace('"', "\\\"")) }
      };
      let mut o = String::from("graph TD\n");
      for n in &s.nodes {
        if !s.edges.iter().any(|(a, b)| a == n || b == n) {
          let _ = writeln!(o, "  {}", fmt_node(n));
        }
      }
      for (a, b) in &s.edges {
        let _ = writeln!(o, "  {} --> {}", fmt_node(a), fmt_node(b));
      }
      Ok(ConfigOutput::Text(o))
    }
    GraphFormat::Postcard => cordis_integrity::codec::encode_postcard(s).map(ConfigOutput::Binary).map_err(|e| e.to_string()),
  }
}

pub fn format_check_report(r: &CheckReport) -> String {
  if r.diagnostics.is_empty() {
    return format!("OK: {} (mode: {})", r.config_path, r.mode);
  }
  let mut o = format!("Check report for {} (mode: {})\n", r.config_path, r.mode);
  for d in &r.diagnostics {
    let p = d.path.as_deref().map_or_else(String::new, |s| format!(" [{s}]"));
    let _ = writeln!(o, "  {}{p}: {}", d.severity.tag(), d.message);
  }
  o
}

pub fn format_doctor_report(r: &DoctorReport) -> String {
  let mut o = format!("Cordis Doctor ({})\n", r.config_path);
  for c in &r.checks {
    let _ = writeln!(o, "  [{}] {}: {}", c.status.tag(), c.name, c.message);
  }
  let (p, w, f) = r.counts();
  let _ = write!(o, "Summary: {p} passed, {w} warnings, {f} failed");
  o
}

pub fn format_info(r: &InfoReport) -> String {
  let f = if r.features.is_empty() { "(none)".into() } else { r.features.join(", ") };
  let e = if r.env_files_loaded.is_empty() { "(none)".into() } else { r.env_files_loaded.join(", ") };
  format!(
    "Cordis CLI  : v{}\nConfig      : {}\nMode        : {}\nLog Level   : {}\nWASM Policy : {}\nFeatures    : {f}\nEnv Files   : {e}",
    r.version, r.config_path, r.mode, r.log_level, r.wasm_policy
  )
}

fn schema_str() -> SchemaType {
  SchemaType::String { min_len: None, max_len: None, one_of: None }
}

fn schema_enum(vals: &[&str]) -> SchemaType {
  SchemaType::String { min_len: None, max_len: None, one_of: Some(vals.iter().map(|&v| v.to_owned()).collect()) }
}

fn schema_str_arr() -> SchemaType {
  SchemaType::Array { items: Box::new(schema_str()), max_items: None }
}

fn schema_any_obj() -> SchemaType {
  SchemaType::object().lenient().build()
}

fn schema_u0() -> SchemaType {
  SchemaType::Integer { min: Some(0), max: None }
}

fn schema_u1() -> SchemaType {
  SchemaType::Integer { min: Some(1), max: None }
}

fn add_fields(mut b: ObjectBuilder, keys: &[&str], ty: impl Fn() -> SchemaType) -> ObjectBuilder {
  for &k in keys {
    b = b.field(k, ty(), false);
  }
  b
}

fn cordis_yml_schema() -> &'static SchemaType {
  static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
  SCHEMA.get_or_init(|| {
    let str_or_arr = || SchemaType::Union { variants: vec![schema_str(), schema_str_arr()] };
    let plugin_spec = SchemaType::object()
      .lenient()
      .field("id", schema_str(), false)
      .with_description("Unique plugin instance identifier")
      .field("name", schema_str(), true)
      .with_description("Built-in @cordisjs/* service name or .wasm plugin path")
      .field("disabled", SchemaType::Boolean, false)
      .with_description("Disable this plugin entry")
      .field("config", schema_any_obj(), false)
      .with_description("Plugin or service configuration object")
      .field("inject", SchemaType::Union { variants: vec![schema_str(), schema_str_arr(), schema_any_obj()] }, false)
      .with_description("Host services injected into the plugin")
      .field("profile", schema_enum(&["minimal", "standard", "polyglot"]), false)
      .field("fs_root", schema_str(), false)
      .with_description("Confined filesystem root for WASM plugin")
      .field("limits", schema_any_obj(), false)
      .with_description("WASM resource limit overrides")
      .field("wasi", schema_any_obj(), false)
      .with_description("WASI capability policy")
      .build();
    let plugin_build = add_fields(
      SchemaType::object()
        .lenient()
        .field("id", schema_str(), false)
        .field("source", schema_str(), true)
        .with_description("Plugin source directory")
        .field("toolchain", schema_enum(&["auto", "rust", "c", "cpp", "go", "python", "javascript", "typescript"]), false)
        .field("world", schema_enum(crate::config::SUPPORTED_WIT_WORLDS), false)
        .field("sign_key", schema_str(), false)
        .with_description("ML-DSA-65 signing secret key path")
        .field("output", schema_str(), true)
        .with_description("Output .wasm artifact path")
        .field("artifact", schema_str(), false)
        .with_description("Intermediate built .wasm artifact path"),
      &["watch", "watch_ignore", "ignore_dirs", "watch_extensions", "build"],
      str_or_arr,
    )
    .build();
    let arr_of = |t: SchemaType| SchemaType::Array { items: Box::new(t), max_items: None };
    SchemaType::object()
      .lenient()
      .field("plugins", arr_of(plugin_spec.clone()), false)
      .with_description("Plugin and service declarations")
      .field("wasm_plugins", arr_of(plugin_spec), false)
      .with_description("WASM plugin declarations")
      .field("builds", arr_of(plugin_build.clone()), false)
      .with_description("WASM plugin build targets")
      .field("plugin_builds", arr_of(plugin_build), false)
      .with_description("WASM plugin build targets")
      .build()
  })
}

fn server_config_schema() -> &'static SchemaType {
  static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
  SCHEMA.get_or_init(|| {
    let port = || SchemaType::Integer { min: Some(0), max: Some(65535) };
    add_fields(
      SchemaType::object()
        .lenient()
        .field_with_default("host", schema_str(), ConfigValue::String("127.0.0.1".into()))
        .with_description("Bind host address")
        .field("port", port(), false)
        .with_description("Bind TCP port")
        .field("max_port", port(), false)
        .with_description("Upper port bound for fallback")
        .field("public_url", schema_str(), false)
        .with_description("Externally visible base URL")
        .field("body_limit", schema_u0(), false)
        .with_description("Maximum request body size in bytes")
        .field("force_close_connections", SchemaType::Boolean, false)
        .with_description("Force-close connections on shutdown")
        .field("return_503_on_closing", SchemaType::Boolean, false)
        .with_description("Return HTTP 503 while shutting down")
        .field("workers", schema_u1(), false)
        .with_description("HTTP worker thread count")
        .field("compression", schema_any_obj(), false)
        .with_description("Response compression settings")
        .field("request_id_header", schema_str(), false)
        .field("security_headers", schema_any_obj(), false)
        .with_description("HTTP security response header policy")
        .field("health", schema_any_obj(), false)
        .with_description("Liveness and readiness probe configuration")
        .field("error_format", schema_enum(&["json", "text", "html"]), false)
        .field("tls", schema_any_obj(), false)
        .with_description("TLS certificate and key configuration"),
      &["close_timeout_ms", "max_payload", "heartbeat_interval_ms", "heartbeat_timeout_ms", "keep_alive_ms", "client_request_timeout_ms", "request_timeout_ms", "max_connections", "max_header_bytes"],
      schema_u0,
    )
    .build()
  })
}

fn http_config_schema() -> &'static SchemaType {
  static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
  SCHEMA.get_or_init(|| {
    add_fields(
      SchemaType::object()
        .lenient()
        .field("base_url", schema_str(), false)
        .with_description("Default base URL for outbound requests")
        .field("headers", SchemaType::Map { values: Box::new(schema_str()) }, false)
        .with_description("Default request headers")
        .field("timeout", schema_u0(), false)
        .with_description("Total request timeout in milliseconds")
        .field("connect_timeout", schema_u0(), false)
        .with_description("TCP connect timeout in milliseconds")
        .field("redirect", schema_enum(&["follow", "error", "manual"]), false)
        .field("auto_decompress", SchemaType::Boolean, false)
        .field("max_decompression_ratio", schema_u1(), false)
        .field("keep_alive", SchemaType::Boolean, false)
        .field("proxy_agent", schema_str(), false)
        .field("no_proxy", schema_str_arr(), false)
        .field("retry", schema_any_obj(), false)
        .with_description("Retry policy configuration")
        .field("tls", schema_any_obj(), false)
        .with_description("Outbound TLS configuration")
        .field("block_private_ips", SchemaType::Boolean, false)
        .with_description("SSRF protection blocking private IP ranges")
        .field("allow_loopback", SchemaType::Boolean, false)
        .with_description("Permit requests to loopback addresses"),
      &["headers_timeout", "body_timeout", "max_redirects", "max_body_bytes", "max_sse_event_bytes"],
      schema_u0,
    )
    .build()
  })
}

fn env_config_schema() -> &'static SchemaType {
  static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
  SCHEMA.get_or_init(|| {
    SchemaType::object()
      .lenient()
      .field("mode", schema_str(), false)
      .with_description("Environment mode name (e.g. development, production)")
      .field("env_dir", schema_str(), false)
      .with_description("Directory containing .env files")
      .field("env_file_path", schema_str_arr(), false)
      .with_description("Explicit .env file paths")
      .field("env_prefix", schema_str_arr(), false)
      .with_description("Allowed environment variable prefixes")
      .build()
  })
}

fn template_config_schema() -> &'static SchemaType {
  static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
  SCHEMA.get_or_init(|| {
    let mut b = SchemaType::object().lenient();
    for (k, d) in [
      ("max_fuel", "Maximum VM execution fuel per render"),
      ("max_depth", "Maximum template nesting/call depth"),
      ("max_loop_iterations", "Maximum loop iterations per render"),
      ("max_allocations", "Maximum heap allocations per render"),
      ("max_artifacts", "Maximum compiled templates retained in cache"),
    ] {
      b = b.field(k, schema_u1(), false).with_description(d);
    }
    b.build()
  })
}

/// Resolves the runtime [`SchemaType`], title, and description for `cordis.yml`,
/// built-in services, or the declarative WASM plugin manifest (`wasm-manifest`).
pub fn builtin_config_schema(service: Option<&str>) -> Result<(&'static SchemaType, &'static str, &'static str), String> {
  match service {
    None => Ok((cordis_yml_schema(), "cordis.yml", "Cordis application configuration schema")),
    Some("@cordisjs/server" | "server") => Ok((server_config_schema(), "@cordisjs/server", "Cordis HTTP server service configuration")),
    Some("@cordisjs/http" | "http") => Ok((http_config_schema(), "@cordisjs/http", "Cordis HTTP client service configuration")),
    Some("@cordisjs/env" | "env") => Ok((env_config_schema(), "@cordisjs/env", "Cordis environment service configuration")),
    Some("@cordisjs/template" | "template") => Ok((template_config_schema(), "@cordisjs/template", "Cordis template service configuration")),
    Some("wasm-manifest" | "manifest") => Ok((crate::include::decl_wasm_manifest_schema(), "wasm-manifest", "Declarative WASM plugin manifest configuration")),
    Some(s) => Err(format!("unknown service `{s}` for schema export")),
  }
}

/// Serializes any [`SchemaType`] (including custom plugin schemas) as a
/// pretty-printed JSON Schema Draft 2020-12 document.
pub fn export_schema_type_json_schema(schema: &SchemaType, title: Option<&str>, description: Option<&str>) -> Result<String, String> {
  let doc = schema.to_json_schema(title, description);
  let mut out = serde_json::to_string_pretty(&ConfigValueJson::Val(&doc)).map_err(|e| e.to_string())?;
  out.push('\n');
  Ok(out)
}

pub fn export_config_json_schema(service: Option<&str>) -> Result<String, String> {
  let (schema, title, description) = builtin_config_schema(service)?;
  export_schema_type_json_schema(schema, Some(title), Some(description))
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::*;
  use crate::cli::{CORDIS_VERSION, CheckOptions, ConfigFormat, ConfigOptions, DoctorOptions, InfoOptions};
  use crate::config::{EnvLoadOptions, compiled_features, disabled_optional_features};
  use crate::env::io::{MAX_CONFIG_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, read_bounded_bytes, read_bounded_string};
  use crate::env::loader::{load_cli_env_for_config_with_process_env, resolve_effective_mode};
  use crate::include::{ResolvedConfig, dump_yaml, env_origins_for_path, lookup_winning_file, resolve_config_sync, validate_mode_name};
  use cordis_package_wasm::{WasmSignatureEnvelope, WasmTrustStore, is_wasm_path, validate_wasm_component_header};
  use std::collections::{BTreeMap, HashMap, HashSet};
  use std::path::{Path, PathBuf};

  pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<WasmTrustStore, String> {
    let mut store = WasmTrustStore::new();
    for raw in paths {
      let p = Path::new(raw);
      let res = if p.is_absolute() { p.to_path_buf() } else { base.map_or_else(|| p.to_path_buf(), |b| b.join(p)) };
      store.extend_from(WasmTrustStore::load_from_path(&res).map_err(|e| format!("load trust key: {e}"))?);
    }
    Ok(store)
  }

  pub fn format_report_json<T: Serialize>(r: &T) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(r)
  }
  fn base_dir(p: &Path) -> &Path {
    p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
  }
  fn resolve_rel(base: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
  }
  fn config_wasm_paths_from_value(v: &ConfigValue) -> Vec<String> {
    let mut es = Vec::new();
    collect_plugins(v, &mut es);
    es.into_iter().filter(|(_, _, _, disabled)| !disabled).map(|(_, n, _, _)| n).filter(|n| is_wasm_path(n)).map(String::from).collect()
  }

  #[cfg(feature = "builder")]
  fn executable_exists_in_dir(dir: &Path, prog: &str) -> bool {
    if dir.join(prog).is_file() {
      return true;
    }
    let ext = std::env::consts::EXE_SUFFIX;
    !ext.is_empty() && !prog.ends_with(ext) && dir.join(format!("{prog}{ext}")).is_file()
  }

  #[cfg(feature = "builder")]
  fn executable_available(prog: &str, source_dir: &Path, penv: &BTreeMap<String, String>, check_wasi_sdk_bin: bool) -> bool {
    if prog.contains('/') || prog.contains('\\') {
      let p = resolve_rel(source_dir, prog);
      if p.is_file() {
        return true;
      }
      let ext = std::env::consts::EXE_SUFFIX;
      return !ext.is_empty() && !prog.ends_with(ext) && PathBuf::from(format!("{}{ext}", p.display())).is_file();
    }
    if check_wasi_sdk_bin
      && let Some(sdk) = penv.get("WASI_SDK_PATH").map(String::as_str).map(str::trim).filter(|s| !s.is_empty())
      && executable_exists_in_dir(&Path::new(sdk).join("bin"), prog)
    {
      return true;
    }
    let Some(path_var) = penv.get("PATH").map(String::as_str).filter(|s| !s.is_empty()) else {
      return false;
    };
    std::env::split_paths(path_var).any(|dir| executable_exists_in_dir(&dir, prog))
  }

  #[cfg(feature = "builder")]
  fn check_plugin_build_toolchains(cfg_val: &ConfigValue, base: &Path, penv: &BTreeMap<String, String>, checks: &mut Vec<DoctorCheck>) {
    use crate::config::PluginToolchain;
    use CheckStatus::*;

    let builds = match extract_plugin_builds(cfg_val) {
      Ok(b) => b,
      Err(e) => {
        checks.push(dcheck("builds", Fail, e.to_string()));
        return;
      }
    };
    for (i, build) in builds.iter().enumerate() {
      let build_id = build.id.clone().unwrap_or_else(|| format!("plugin-{i}"));
      let check_name = format!("toolchain:{build_id}");
      let source_dir = resolve_rel(base, &build.source);
      if !build.build.is_empty() {
        let prog = build.build[0].as_str();
        if executable_available(prog, &source_dir, penv, false) {
          checks.push(dcheck(&check_name, Pass, format!("custom build command ready ({prog})")));
        } else {
          checks.push(dcheck(&check_name, Fail, format!("missing custom build binary `{prog}` in PATH")));
        }
        continue;
      }
      let tc = match crate::builder::resolve_plugin_toolchain(build.toolchain, &source_dir) {
        Ok(tc) => tc,
        Err(e) => {
          checks.push(dcheck(&check_name, Fail, e.to_string()));
          continue;
        }
      };
      let required = crate::builder::preset_required_binaries(tc, &source_dir);
      let mut missing = Vec::new();
      for prog in &required {
        let check_sdk_bin = matches!(prog.as_str(), "clang" | "clang++");
        if !executable_available(prog, &source_dir, penv, check_sdk_bin) {
          missing.push(prog.clone());
        }
      }
      if matches!(tc, PluginToolchain::C | PluginToolchain::Cpp) {
        match penv.get("WASI_SDK_PATH").map(String::as_str).map(str::trim).filter(|s| !s.is_empty()) {
          None => missing.push("WASI_SDK_PATH (missing share/wasi-sysroot)".to_owned()),
          Some(sdk) => {
            let sysroot = Path::new(sdk).join("share/wasi-sysroot");
            if !sysroot.is_dir() {
              missing.push(format!("WASI_SDK_PATH/share/wasi-sysroot ({})", sysroot.display()));
            }
          }
        }
      }
      if missing.is_empty() {
        checks.push(dcheck(&check_name, Pass, format!("toolchain={tc} ready ({})", required.join(", "))));
      } else {
        checks.push(dcheck(&check_name, Fail, format!("toolchain={tc} missing required tool(s): {}", missing.join(", "))));
      }
    }
  }

  fn diff_resolved_configs(active: &ResolvedConfig, target: &ResolvedConfig, key: Option<&str>, reveal: bool, show_origins: bool) -> ConfigValue {
    let red_active = redact_config_value(&active.value, reveal);
    let red_target = redact_config_value(&target.value, reveal);

    let mut leaves_a = Vec::new();
    let mut leaves_b = Vec::new();
    match key {
      Some(k) => {
        if let Some((val, sem, mut pos)) = lookup_config_key_with_paths(&red_active, k) {
          collect_diff_leaves(val, &sem, &mut pos, &mut leaves_a);
        }
        if let Some((val, sem, mut pos)) = lookup_config_key_with_paths(&red_target, k) {
          collect_diff_leaves(val, &sem, &mut pos, &mut leaves_b);
        }
      }
      None => {
        collect_diff_leaves(&red_active, "", &mut Vec::new(), &mut leaves_a);
        collect_diff_leaves(&red_target, "", &mut Vec::new(), &mut leaves_b);
      }
    }

    let map_a: HashMap<&str, &DiffLeaf> = leaves_a.iter().map(|leaf| (leaf.path.as_str(), leaf)).collect();
    let map_b: HashMap<&str, &DiffLeaf> = leaves_b.iter().map(|leaf| (leaf.path.as_str(), leaf)).collect();

    let format_side = |resolved: &ResolvedConfig, leaf: &DiffLeaf| {
      if !show_origins {
        return leaf.value.clone();
      }
      let mut fields = vec![("value".to_owned(), leaf.value.clone()), ("origin".to_owned(), ConfigValue::String(lookup_winning_file(&resolved.file_origins, &leaf.positional_path).to_owned()))];
      if let Some(env_src) = env_origins_for_path(&resolved.env_origins, &leaf.positional_path) {
        fields.push(("env_origin".to_owned(), ConfigValue::String(env_src.to_owned())));
      }
      ConfigValue::object(fields)
    };

    let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
    for leaf_b in &leaves_b {
      match map_a.get(leaf_b.path.as_str()) {
        None => added.push((leaf_b.path.clone(), format_side(target, leaf_b))),
        Some(leaf_a) if leaf_a.value != leaf_b.value => {
          let mut fields = vec![("from".to_owned(), leaf_a.value.clone()), ("to".to_owned(), leaf_b.value.clone())];
          if show_origins {
            fields.push(("from_origin".to_owned(), ConfigValue::String(lookup_winning_file(&active.file_origins, &leaf_a.positional_path).to_owned())));
            fields.push(("to_origin".to_owned(), ConfigValue::String(lookup_winning_file(&target.file_origins, &leaf_b.positional_path).to_owned())));
            if let Some(env_a) = env_origins_for_path(&active.env_origins, &leaf_a.positional_path) {
              fields.push(("from_env_origin".to_owned(), ConfigValue::String(env_a.to_owned())));
            }
            if let Some(env_b) = env_origins_for_path(&target.env_origins, &leaf_b.positional_path) {
              fields.push(("to_env_origin".to_owned(), ConfigValue::String(env_b.to_owned())));
            }
          }
          changed.push((leaf_b.path.clone(), ConfigValue::object(fields)));
        }
        Some(_) => {}
      }
    }
    for leaf_a in &leaves_a {
      if !map_b.contains_key(leaf_a.path.as_str()) {
        removed.push((leaf_a.path.clone(), format_side(active, leaf_a)));
      }
    }
    ConfigValue::object(vec![
      ("from_mode".to_owned(), ConfigValue::String(active.mode.clone())),
      ("to_mode".to_owned(), ConfigValue::String(target.mode.clone())),
      ("added".to_owned(), ConfigValue::object(added)),
      ("removed".to_owned(), ConfigValue::object(removed)),
      ("changed".to_owned(), ConfigValue::object(changed)),
    ])
  }

  fn encode_config_output(val: &ConfigValue, fmt: ConfigFormat) -> Result<ConfigOutput, String> {
    match fmt {
      ConfigFormat::Yaml => dump_yaml(val).map(ConfigOutput::Text).map_err(|e| e.to_string()),
      ConfigFormat::Json => Ok(ConfigOutput::Text(dump_json(val))),
      ConfigFormat::Postcard => cordis_integrity::codec::encode_postcard(val).map(ConfigOutput::Binary).map_err(|e| e.to_string()),
    }
  }

  fn build_info_report(o: &InfoOptions, env_res: Option<&crate::env::loader::CliEnvResult>, penv: &BTreeMap<String, String>) -> InfoReport {
    let (mut mode, env_files_loaded) = match env_res {
      Some(r) => (r.mode.clone(), loaded_env_files(&r.loaded)),
      None => (resolve_effective_mode(&o.env, penv), Vec::new()),
    };
    let resolved = env_res.and_then(|er| resolve_config_sync(Path::new(&o.config_path), er, o.env.env_prefix.as_deref(), &o.config_overrides).ok());
    if o.env.mode.is_none()
      && let Some(ref res) = resolved
      && let Some(m) = lookup_config_key(&res.value, "mode").and_then(ConfigValue::as_str).map(str::trim).filter(|s| !s.is_empty())
    {
      mode = m.to_owned();
    }
    let log_level = o
      .log_level
      .clone()
      .or_else(|| {
        resolved.as_ref().and_then(|res| {
          lookup_config_key(&res.value, "log_level")
            .or_else(|| lookup_config_key(&res.value, "logLevel"))
            .or_else(|| lookup_config_key(&res.value, "logger.level"))
            .and_then(ConfigValue::as_str)
            .map(str::to_owned)
        })
      })
      .unwrap_or_else(|| "info".into());
    InfoReport { version: CORDIS_VERSION.into(), config_path: o.config_path.clone(), mode, log_level, wasm_policy: WASM_POLICY_STATUS.into(), features: compiled_features(), env_files_loaded }
  }

  pub fn try_collect_info(o: &InfoOptions) -> Result<InfoReport, String> {
    let penv: BTreeMap<String, String> = std::env::vars().collect();
    let env_res = load_cli_env_for_config_with_process_env(&o.config_path, &o.env, &penv).map_err(|e| format!("failed to load .env files: {e}"))?;
    Ok(build_info_report(o, Some(&env_res), &penv))
  }

  pub fn collect_info(o: &InfoOptions) -> InfoReport {
    let penv: BTreeMap<String, String> = std::env::vars().collect();
    let env_res = load_cli_env_for_config_with_process_env(&o.config_path, &o.env, &penv).ok();
    build_info_report(o, env_res.as_ref(), &penv)
  }

  pub fn run_check(o: &CheckOptions) -> CheckReport {
    let env = std::env::vars().collect();
    run_check_with_env_and_overrides(Path::new(&o.path), &o.extra_plugins, &o.env, &env, &o.config_overrides)
  }

  pub fn run_check_with_env(path: &Path, extra: &[String], env_opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> CheckReport {
    run_check_with_env_and_overrides(path, extra, env_opts, penv, &[])
  }

  pub fn run_check_with_env_and_overrides(path: &Path, extra: &[String], env_opts: &EnvLoadOptions, penv: &BTreeMap<String, String>, cli_overrides: &[(String, String)]) -> CheckReport {
    let ps = path.to_string_lossy().into_owned();
    let (mut mode, mut diags) = (resolve_effective_mode(env_opts, penv), Vec::new());
    let env_res = load_cli_env_for_config_with_process_env(&ps, env_opts, penv);
    match &env_res {
      Ok(r) => mode = r.mode.clone(),
      Err(e) => diags.push(fdiag("env_error", &ps, e.to_string())),
    }
    let content = match read_bounded_string(path, MAX_CONFIG_FILE_BYTES) {
      Ok(c) => c,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
        diags.push(fdiag("missing_file", &ps, format!("config file not found: {ps}")));
        return CheckReport { config_path: ps, mode, diagnostics: diags };
      }
      Err(e) => {
        diags.push(fdiag("config_error", &ps, format!("read {ps}: {e}")));
        return CheckReport { config_path: ps, mode, diagnostics: diags };
      }
    };
    let mut wasm_paths = Vec::new();
    if let Ok(ref er) = env_res {
      match resolve_config_sync(path, er, env_opts.env_prefix.as_deref(), cli_overrides) {
        Ok(resolved) => {
          check_config_value(&resolved.value, &ps, &mut diags);
          wasm_paths = config_wasm_paths_from_value(&resolved.value);
        }
        Err(e) => diags.push(fdiag("config_error", &ps, e)),
      }
    } else {
      let doc = parse_yaml(&content);
      diags.extend(doc.errors.iter().map(|e| fdiag("yaml_syntax", &ps, &e.message)));
      check_config_value(&doc.value, &ps, &mut diags);
      wasm_paths = config_wasm_paths_from_value(&doc.value);
    }
    let base = base_dir(path);
    for n in wasm_paths {
      let wp = resolve_rel(base, &n);
      if !wp.is_file() {
        diags.push(fdiag("missing_file", &n, format!("WASM plugin not found: {}", wp.display())));
      }
    }
    for ep in extra {
      if let Err(e) = validate_wasm_plugin_path(ep) {
        diags.push(fdiag("plugin_policy", ep, e.to_string()));
      } else if !Path::new(ep).is_file() {
        diags.push(fdiag("missing_file", ep, format!("extra WASM plugin not found: {ep}")));
      }
    }
    CheckReport { config_path: ps, mode, diagnostics: diags }
  }

  pub fn run_config(o: &ConfigOptions) -> Result<ConfigOutput, String> {
    run_config_with_process_env(o, &std::env::vars().collect())
  }

  pub fn run_config_with_process_env(o: &ConfigOptions, penv: &BTreeMap<String, String>) -> Result<ConfigOutput, String> {
    let env_res = load_cli_env_for_config_with_process_env(&o.path, &o.env, penv).map_err(|e| format!("failed to load .env files: {e}"))?;
    let active = resolve_config_sync(Path::new(&o.path), &env_res, o.env.env_prefix.as_deref(), &o.config_overrides)?;

    if let Some(ref target_mode_raw) = o.diff {
      let target_mode = validate_mode_name(target_mode_raw).map_err(|e| e.to_string())?.to_owned();
      let mut target_env_opts = o.env.clone();
      target_env_opts.mode = Some(target_mode.clone());
      let target_env = load_cli_env_for_config_with_process_env(&o.path, &target_env_opts, penv).map_err(|e| format!("failed to load .env files for mode `{target_mode}`: {e}"))?;
      let target = resolve_config_sync(Path::new(&o.path), &target_env, target_env_opts.env_prefix.as_deref(), &o.config_overrides)?;
      let diff_val = diff_resolved_configs(&active, &target, o.key.as_deref(), o.reveal, o.origins);
      return encode_config_output(&diff_val, o.format);
    }

    let red = redact_config_value(&active.value, o.reveal);
    if o.origins {
      let mut leaves = Vec::new();
      match o.key.as_deref() {
        Some(k) => {
          let Some((val, sem, mut pos)) = lookup_config_key_with_paths(&red, k) else {
            return Err(format!("config key `{k}` not found"));
          };
          collect_diff_leaves(val, &sem, &mut pos, &mut leaves);
        }
        None => collect_diff_leaves(&red, "", &mut Vec::new(), &mut leaves),
      }
      let entries: Vec<(String, ConfigValue)> = leaves
        .into_iter()
        .map(|leaf| {
          let origin = env_origins_for_path(&active.env_origins, &leaf.positional_path).unwrap_or_else(|| lookup_winning_file(&active.file_origins, &leaf.positional_path)).to_owned();
          (leaf.path, ConfigValue::object(vec![("value".to_owned(), leaf.value), ("origin".to_owned(), ConfigValue::String(origin))]))
        })
        .collect();
      return encode_config_output(&ConfigValue::object(entries), o.format);
    }

    let sel = match o.key.as_deref() {
      Some(k) => lookup_config_key(&red, k).ok_or_else(|| format!("config key `{k}` not found"))?.clone(),
      None => red,
    };
    encode_config_output(&sel, o.format)
  }

  pub fn run_doctor(o: &DoctorOptions) -> DoctorReport {
    let (p, env) = (Path::new(&o.path), std::env::vars().collect());
    run_doctor_with_env_and_overrides(p, &o.env, &env, &o.extra_plugins, &o.trust_keys, o.allow_unsigned_wasm, base_dir(p), &o.config_overrides)
  }

  pub fn run_doctor_with_env(cfg_path: &Path, env_opts: &EnvLoadOptions, penv: &BTreeMap<String, String>, extra: &[String], keys: &[String], unsigned: bool, base: &Path) -> DoctorReport {
    run_doctor_with_env_and_overrides(cfg_path, env_opts, penv, extra, keys, unsigned, base, &[])
  }

  #[allow(clippy::too_many_arguments)]
  pub fn run_doctor_with_env_and_overrides(
    cfg_path: &Path, env_opts: &EnvLoadOptions, penv: &BTreeMap<String, String>, extra: &[String], keys: &[String], unsigned: bool, base: &Path, cli_overrides: &[(String, String)],
  ) -> DoctorReport {
    use CheckStatus::*;
    let cs = cfg_path.to_string_lossy().into_owned();
    let env_res = load_cli_env_for_config_with_process_env(&cs, env_opts, penv);
    let enabled_feats = compiled_features();
    let disabled_feats = disabled_optional_features();
    let features_check = if disabled_feats.is_empty() {
      dcheck("features", Pass, format!("compiled features: {}", enabled_feats.join(", ")))
    } else {
      dcheck(
        "features",
        Warn,
        format!("compiled features: {} (disabled: {}; rebuild with `--features full-services` for all built-in services and HMR)", enabled_feats.join(", "), disabled_feats.join(", ")),
      )
    };
    let mut checks = vec![build_env_doctor_check(env_res.as_ref()), features_check];
    let mut wasm_paths = extra.to_vec();
    let mut resolved_value: Option<ConfigValue> = None;
    match &env_res {
      Ok(er) => match resolve_config_sync(cfg_path, er, env_opts.env_prefix.as_deref(), cli_overrides) {
        Ok(resolved) => {
          checks.push(dcheck("config", Pass, format!("resolved {cs} (mode={})", resolved.mode)));
          wasm_paths.extend(config_wasm_paths_from_value(&resolved.value));
          resolved_value = Some(resolved.value);
        }
        Err(e) => checks.push(dcheck("config", Fail, e)),
      },
      Err(_) => match read_bounded_string(cfg_path, MAX_CONFIG_FILE_BYTES) {
        Ok(raw) => {
          let doc = parse_yaml(&raw);
          if !doc.errors.is_empty() {
            checks.push(dcheck("config", Fail, format_yaml_errors(&cs, &doc.errors)));
          } else {
            checks.push(dcheck("config", Pass, format!("parsed {cs}")));
            wasm_paths.extend(config_wasm_paths_from_value(&doc.value));
            resolved_value = Some(doc.value);
          }
        }
        Err(e) => checks.push(dcheck("config", Fail, format!("config unreadable ({cs}): {e}"))),
      },
    }
    #[cfg(feature = "builder")]
    if let Some(ref cfg_val) = resolved_value {
      check_plugin_build_toolchains(cfg_val, base, penv, &mut checks);
    }
    #[cfg(not(feature = "builder"))]
    let _ = &resolved_value;
    let store = (!keys.is_empty()).then(|| load_trust_store_from_paths(keys, Some(base))).and_then(|r| r.map_err(|e| checks.push(dcheck("trust-store", Fail, e))).ok());
    for raw in wasm_paths {
      let res: Result<&str, String> = (|| {
        validate_wasm_plugin_path(&raw).map_err(|e| e.to_string())?;
        let p = resolve_rel(base, &raw);
        let bytes = read_bounded_bytes(&p, MAX_WASM_FILE_BYTES)
          .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { format!("missing file {}", p.display()) } else { format!("read WASM plugin {}: {e}", p.display()) })?;
        validate_wasm_component_header(Some(&p), &bytes).map_err(|e| format!("invalid WASM component header: {e}"))?;
        if let Some(ref st) = store {
          let se = |e: &dyn std::fmt::Display| format!("signature verification failed: {e}");
          let sb = read_bounded_bytes(&WasmSignatureEnvelope::sidecar_path_for(&p), MAX_SIGNATURE_FILE_BYTES).map_err(|e| se(&e))?;
          let env = WasmSignatureEnvelope::from_postcard(&sb).map_err(|e| se(&e))?;
          st.verify_envelope(&bytes, &env, None).map_err(|e| se(&e))?;
          Ok("valid WASM component and signature")
        } else if unsigned {
          Ok("valid WASM component header (unsigned allowed)")
        } else if !keys.is_empty() {
          Err("trust store failed to load; cannot verify WASM signature under strict trust policy".into())
        } else {
          Err("unsigned WASM plugin rejected under strict trust policy (pass --trust-key <path> or --allow-unsigned-wasm)".into())
        }
      })();
      let lbl = format!("plugin:{raw}");
      checks.push(match res {
        Ok(m) => dcheck(&lbl, Pass, m),
        Err(e) => dcheck(&lbl, Fail, e),
      });
    }
    DoctorReport { config_path: cs, checks }
  }

  pub fn build_dependency_graph_from_value(value: &ConfigValue) -> DependencyGraphSnapshot {
    let mut es = Vec::new();
    collect_plugins(value, &mut es);
    let active: Vec<_> = es.into_iter().filter(|(_, _, _, disabled)| !disabled).collect();
    let mut seen = HashSet::with_capacity(active.len() + 1);
    seen.insert("root".to_string());
    let (mut nodes, mut edges) = (vec!["root".to_string()], Vec::with_capacity(active.len()));
    for (id, name, _, _) in active {
      let l = id.unwrap_or(name).to_string();
      if seen.insert(l.clone()) {
        nodes.push(l.clone());
      }
      edges.push(("root".to_string(), l));
    }
    DependencyGraphSnapshot { nodes, edges }
  }

  pub fn build_dependency_graph_with_env_and_overrides(
    path: &Path, env_opts: &EnvLoadOptions, penv: &BTreeMap<String, String>, cli_overrides: &[(String, String)],
  ) -> Result<DependencyGraphSnapshot, String> {
    let ps = path.to_string_lossy().into_owned();
    let env_res = load_cli_env_for_config_with_process_env(&ps, env_opts, penv).map_err(|e| format!("failed to load .env files: {e}"))?;
    let resolved = resolve_config_sync(path, &env_res, env_opts.env_prefix.as_deref(), cli_overrides)?;
    Ok(build_dependency_graph_from_value(&resolved.value))
  }

  pub fn build_dependency_graph_for_config(path: &Path) -> Result<DependencyGraphSnapshot, String> {
    let penv: BTreeMap<String, String> = std::env::vars().collect();
    build_dependency_graph_with_env_and_overrides(path, &EnvLoadOptions::default(), &penv, &[])
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::*;

/// ML-DSA-65 keygen/signing/verification with zeroization and symlink-safe atomic key
/// writes, plus WIT contract, JSON Schema, and WASM plugin manifest tooling.
#[cfg(feature = "integrity")]
pub mod integrity {
  pub use crate::diagnostics::DEFAULT_WIT_VERSION;
  #[cfg(not(target_arch = "wasm32"))]
  pub use crate::diagnostics::resolve_wit_contract;

  #[cfg(not(target_arch = "wasm32"))]
  mod native {
    use std::fmt;
    use std::path::{Path, PathBuf};

    use cordis_integrity::codec::PostcardCodec;
    use cordis_integrity::{Blake3Hash, IntegrityLedger, LedgerCheckpoint, ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair, MlDsa65SecretKey};
    use cordis_package_wasm::{WasmSignatureEnvelope, decode_postcard, encode_postcard, validate_wasm_component_header};
    use serde::{Deserialize, Serialize};

    use super::resolve_wit_contract;
    use crate::cli::{KeygenOptions, ManifestAction, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions};
    use crate::config::{find_wasm_sidecar_manifest, load_wasm_manifest_file, validate_secret_key_permissions};
    pub use crate::diagnostics::load_trust_store_from_paths;
    use crate::diagnostics::{export_config_json_schema, export_schema_type_json_schema};
    use crate::env::io::{
      MAX_CONFIG_FILE_BYTES, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, ensure_parent, read_bounded_bytes, read_bounded_bytes_async, write_file_atomic,
      write_file_atomic_with_mode,
    };
    use cordis_spec::SchemaType;

    const SECRET_KEY_FILE_VERSION: u16 = 1;

    fn wipe_bytes(buf: &mut [u8]) {
      buf.fill(0);
      std::hint::black_box(buf);
      std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }

    struct SecretBytes(Vec<u8>);

    impl SecretBytes {
      fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
      }
    }

    impl std::ops::Deref for SecretBytes {
      type Target = [u8];

      fn deref(&self) -> &Self::Target {
        &self.0
      }
    }

    impl Drop for SecretBytes {
      fn drop(&mut self) {
        wipe_bytes(&mut self.0);
      }
    }

    #[derive(Serialize, Deserialize)]
    struct SecretKeyFileEnvelope {
      version: u16,
      secret_key_bytes: Vec<u8>,
    }

    impl Drop for SecretKeyFileEnvelope {
      fn drop(&mut self) {
        self.version = 0;
        std::hint::black_box(&mut self.version);
        wipe_bytes(&mut self.secret_key_bytes);
      }
    }

    macro_rules! impl_disp {
      ($($t:ty => |$s:ident, $f:ident| $b:expr;)*) => {
        $(impl fmt::Display for $t { fn fmt(&$s, $f: &mut fmt::Formatter<'_>) -> fmt::Result { $b } })*
      };
    }

    #[derive(Debug, Clone)]
    pub struct KeygenOutput {
      pub secret_key_path: PathBuf,
      pub public_key_path: PathBuf,
      pub key_id: Blake3Hash,
    }

    #[derive(Debug, Clone)]
    pub struct SignWasmOutput {
      pub wasm_path: PathBuf,
      pub signature_path: PathBuf,
      pub digest: Blake3Hash,
      pub signer_key_id: Blake3Hash,
      pub plugin_name: String,
    }

    #[derive(Debug, Clone)]
    pub struct SignLedgerOutput {
      pub ledger_path: PathBuf,
      pub signature_path: PathBuf,
      pub entry_count: u64,
      pub head_hash: Blake3Hash,
      pub signer_key_id: Blake3Hash,
    }

    #[derive(Debug, Clone)]
    pub struct VerifyLedgerOutput {
      pub ledger_path: PathBuf,
      pub signature_path: Option<PathBuf>,
      pub entry_count: u64,
      pub head_hash: Blake3Hash,
      pub signer_key_id: Option<Blake3Hash>,
    }

    #[derive(Debug, Clone)]
    pub struct VerifyWasmOutput {
      pub wasm_path: PathBuf,
      pub signature_path: PathBuf,
      pub digest: Blake3Hash,
      pub signer_key_id: Blake3Hash,
      pub plugin_name: Option<String>,
    }

    impl_disp! {
      KeygenOutput => |self, f| write!(f, "Generated ML-DSA-65 keypair\nSecret key : {}\nPublic key : {}\nKey ID     : {}", self.secret_key_path.display(), self.public_key_path.display(), self.key_id.to_hex());
      SignWasmOutput => |self, f| write!(f, "Signed WASM component\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}", self.wasm_path.display(), self.signature_path.display(), self.plugin_name, self.digest.to_hex(), self.signer_key_id.to_hex());
      SignLedgerOutput => |self, f| write!(f, "Signed integrity ledger\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}", self.ledger_path.display(), self.signature_path.display(), self.entry_count, self.head_hash.to_hex(), self.signer_key_id.to_hex());
      VerifyLedgerOutput => |self, f| match (&self.signature_path, &self.signer_key_id) {
        (Some(sig), Some(kid)) => write!(f, "Verified integrity ledger and checkpoint\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}", self.ledger_path.display(), sig.display(), self.entry_count, self.head_hash.to_hex(), kid.to_hex()),
        _ => write!(f, "Verified integrity ledger\nLedger    : {}\nEntries   : {}\nHead Hash : {}", self.ledger_path.display(), self.entry_count, self.head_hash.to_hex()),
      };
      VerifyWasmOutput => |self, f| write!(f, "Verified WASM signature\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}", self.wasm_path.display(), self.signature_path.display(), self.plugin_name.as_deref().unwrap_or("<unspecified>"), self.digest.to_hex(), self.signer_key_id.to_hex());
    }

    fn em(ctx: &str, e: impl fmt::Display) -> String {
      format!("{ctx}: {e}")
    }
    fn write_out(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
      ensure_parent(p)?;
      std::fs::write(p, b).map_err(|e| em(&format!("write {lbl}"), e))
    }
    fn read_valid_wasm(p: &Path) -> Result<Vec<u8>, String> {
      let b = read_bounded_bytes(p, MAX_WASM_FILE_BYTES).map_err(|e| em("read wasm", e))?;
      validate_wasm_component_header(Some(p), &b).map_err(|e| em("invalid WASM component", e))?;
      Ok(b)
    }

    fn decode_secret_key(b: &SecretBytes, p: &Path) -> Result<MlDsa65SecretKey, String> {
      if b.len() == ML_DSA_65_SECRET_KEY_LEN {
        return MlDsa65SecretKey::try_from_slice(b).map_err(|e| em("invalid raw secret key", e));
      }
      let env: SecretKeyFileEnvelope = decode_postcard(b).map_err(|e| em("invalid secret key envelope", e))?;
      if env.version != SECRET_KEY_FILE_VERSION {
        return Err(format!("unsupported secret key version {} in {}", env.version, p.display()));
      }
      MlDsa65SecretKey::try_from_slice(&env.secret_key_bytes).map_err(|e| em("invalid secret key", e))
    }

    pub fn load_secret_key(p: &Path) -> Result<MlDsa65SecretKey, String> {
      decode_secret_key(&SecretBytes::new(read_bounded_bytes(p, MAX_KEY_FILE_BYTES).map_err(|e| em("read secret key", e))?), p)
    }

    pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
      let raw = read_bounded_bytes_async(p, MAX_KEY_FILE_BYTES).await.map_err(|e| em("read secret key", e))?;
      decode_secret_key(&SecretBytes::new(raw), p)
    }

    pub fn run_keygen(o: &KeygenOptions) -> Result<KeygenOutput, String> {
      let (sk_p, pk_p) = (PathBuf::from(&o.out_secret), PathBuf::from(&o.out_public));
      let kp = MlDsa65Keypair::generate().map_err(|e| em("keygen failed", e))?;
      let key_id = kp.public_key().key_id();
      let env = SecretKeyFileEnvelope { version: SECRET_KEY_FILE_VERSION, secret_key_bytes: kp.secret_key().to_bytes().to_vec() };
      let sk_b = SecretBytes::new(encode_postcard(&env).map_err(|e| em("encode secret key", e))?);
      let pk_b = kp.public_key().to_postcard().map_err(|e| em("encode public key", e))?;
      write_file_atomic_with_mode(&sk_p, &sk_b, 0o600, "secret key", o.force)?;
      if let Err(err) = write_file_atomic_with_mode(&pk_p, &pk_b, 0o644, "public key", o.force) {
        if !o.force {
          let _ = std::fs::remove_file(&sk_p);
        }
        return Err(err);
      }
      Ok(KeygenOutput { secret_key_path: sk_p, public_key_path: pk_p, key_id })
    }

    pub fn run_sign_wasm(o: &SignWasmOptions) -> Result<SignWasmOutput, String> {
      let wp = PathBuf::from(&o.wasm_path);
      let sk_path = Path::new(&o.secret_key_path);
      validate_secret_key_permissions(sk_path)?;
      let (bytes, sk) = (read_valid_wasm(&wp)?, load_secret_key(sk_path)?);
      let plugin_name = o
        .plugin_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| find_wasm_sidecar_manifest(&wp).and_then(|m| load_wasm_manifest_file(&m).ok()).map(|m| m.name))
        .or_else(|| wp.file_stem().and_then(|s| s.to_str()).map(String::from))
        .ok_or_else(|| "unable to determine plugin name (pass --plugin-name)".to_string())?;
      let env = WasmSignatureEnvelope::sign(&sk, &bytes, Some(plugin_name.clone())).map_err(|e| em("sign failed", e))?;
      let sp = o.out_path.as_ref().map_or_else(|| WasmSignatureEnvelope::sidecar_path_for(&wp), PathBuf::from);
      write_file_atomic(&sp, &env.to_postcard().map_err(|e| e.to_string())?, "signature")?;
      let (digest, signer_key_id) = (env.artifact_digest, env.key_id);
      Ok(SignWasmOutput { wasm_path: wp, signature_path: sp, digest, signer_key_id, plugin_name })
    }

    pub fn run_sign_ledger(o: &SignLedgerOptions) -> Result<SignLedgerOutput, String> {
      let lp = PathBuf::from(&o.ledger_path);
      let sk_path = Path::new(&o.secret_key_path);
      validate_secret_key_permissions(sk_path)?;
      let raw = read_bounded_bytes(&lp, MAX_LEDGER_FILE_BYTES).map_err(|e| em("read ledger", e))?;
      let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| em("invalid ledger", e))?;
      let cp = ledger.sign_checkpoint(&load_secret_key(sk_path)?).map_err(|e| em("sign checkpoint", e))?;
      let sp = o.out_path.as_ref().map_or_else(|| PathBuf::from(format!("{}.sig", lp.display())), PathBuf::from);
      write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
      let (entry_count, head_hash, signer_key_id) = (cp.entry_count, cp.head_hash, cp.key_id);
      Ok(SignLedgerOutput { ledger_path: lp, signature_path: sp, entry_count, head_hash, signer_key_id })
    }

    pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
      let lp = PathBuf::from(&o.ledger_path);
      let raw = read_bounded_bytes(&lp, MAX_LEDGER_FILE_BYTES).map_err(|e| em("read ledger", e))?;
      let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| em("invalid ledger", e))?;
      let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
      if o.sig_path.is_none() && o.trust_keys.is_empty() {
        return Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: None, entry_count, head_hash, signer_key_id: None });
      }
      if o.trust_keys.is_empty() {
        return Err("missing required `--trust-key <path>` to verify ledger checkpoint".to_owned());
      }
      let sp = o.sig_path.as_ref().map_or_else(|| LedgerCheckpoint::sidecar_path_for(&lp), PathBuf::from);
      let sig_raw = read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| em("read checkpoint", e))?;
      let cp = LedgerCheckpoint::from_postcard(&sig_raw).map_err(|e| em("invalid checkpoint", e))?;
      let store = load_trust_store_from_paths(&o.trust_keys, None)?;
      let Some(pk) = store.get(&cp.key_id) else {
        return Err(format!("verify checkpoint failed: untrusted signer key {}", cp.key_id.to_hex()));
      };
      ledger.verify_checkpoint(&cp, pk).map_err(|e| em("verify checkpoint failed", e))?;
      Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: Some(sp), entry_count, head_hash, signer_key_id: Some(cp.key_id) })
    }

    pub fn run_verify_wasm(o: &VerifyWasmOptions) -> Result<VerifyWasmOutput, String> {
      if o.trust_keys.is_empty() {
        return Err("missing required `--trust-key <path>` to verify WASM signature".to_owned());
      }
      let wp = PathBuf::from(&o.wasm_path);
      let bytes = read_valid_wasm(&wp)?;
      let sp = o.sig_path.as_ref().map_or_else(|| WasmSignatureEnvelope::sidecar_path_for(&wp), PathBuf::from);
      let raw = read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| em("read sig", e))?;
      let env = WasmSignatureEnvelope::from_postcard(&raw).map_err(|e| em("invalid sig", e))?;
      load_trust_store_from_paths(&o.trust_keys, None)?.verify_envelope(&bytes, &env, o.plugin_name.as_deref()).map_err(|e| em("verify failed", e))?;
      let (digest, signer_key_id, plugin_name) = (env.artifact_digest, env.key_id, env.plugin_name);
      Ok(VerifyWasmOutput { wasm_path: wp, signature_path: sp, digest, signer_key_id, plugin_name })
    }

    pub fn run_wit(version: &str, out_path: Option<&str>) -> Result<String, String> {
      let (v, content) = resolve_wit_contract(version)?;
      let Some(p) = out_path else {
        return Ok(content.to_string());
      };
      write_out(Path::new(p), content.as_bytes(), "WIT")?;
      Ok(format!("Wrote cordis:plugin@{v} WIT contract to {p} ({} bytes)", content.len()))
    }

    fn emit_schema_output(schema: String, out_path: Option<&str>) -> Result<String, String> {
      let Some(p) = out_path else {
        return Ok(schema);
      };
      write_out(Path::new(p), schema.as_bytes(), "schema")?;
      Ok(format!("Wrote JSON Schema to {p} ({} bytes)", schema.len()))
    }

    pub fn run_schema(service: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
      emit_schema_output(export_config_json_schema(service)?, out_path)
    }

    pub fn run_schema_for_type(schema: &SchemaType, title: Option<&str>, description: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
      emit_schema_output(export_schema_type_json_schema(schema, title, description)?, out_path)
    }

    pub fn run_schema_file(schema_path: &str, out_path: Option<&str>) -> Result<String, String> {
      let path = Path::new(schema_path);
      let bytes = read_bounded_bytes(path, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read schema {schema_path}: {e}"))?;
      let schema: SchemaType = serde_json::from_slice(&bytes).map_err(|e| format!("invalid SchemaType JSON {schema_path}: {e}"))?;
      let title = path.file_stem().and_then(|s| s.to_str());
      run_schema_for_type(&schema, title, None, out_path)
    }

    pub fn default_manifest_output_path(input: &Path) -> PathBuf {
      let s = input.to_string_lossy();
      let stem = s.strip_suffix(".manifest.json").or_else(|| s.strip_suffix(".json")).unwrap_or(&s);
      PathBuf::from(format!("{stem}.manifest"))
    }

    pub fn run_manifest(action: &ManifestAction) -> Result<String, String> {
      match action {
        ManifestAction::Compile { input_path, out_path } => {
          let ip = Path::new(input_path);
          let m = load_wasm_manifest_file(ip)?;
          let b = encode_postcard(&m).map_err(|e| em("encode manifest", e))?;
          let op = out_path.as_ref().map_or_else(|| default_manifest_output_path(ip), PathBuf::from);
          write_out(&op, &b, "manifest")?;
          Ok(format!("Compiled WASM manifest\nInput   : {}\nOutput  : {}\nPlugin  : {}\nSize    : {} bytes", ip.display(), op.display(), m.name, b.len()))
        }
        ManifestAction::Inspect { path, json } => {
          let m = load_wasm_manifest_file(Path::new(path))?;
          if *json { serde_json::to_string_pretty(&m).map_err(|e| e.to_string()) } else { Ok(format!("Manifest: {path}\nName    : {}\nInject  : {:?}", m.name, m.inject)) }
        }
        ManifestAction::Validate { path, json } => {
          let m = load_wasm_manifest_file(Path::new(path))?;
          if *json {
            serde_json::to_string(&serde_json::json!({ "path": path, "name": m.name, "valid": true })).map_err(|e| e.to_string())
          } else {
            Ok(format!("OK: valid WASM manifest {path} ({})", m.name))
          }
        }
      }
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub use native::*;
}

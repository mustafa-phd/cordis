//! Configuration validation (`check`), inspection (`config`), environment & integrity
//! diagnostics (`doctor`), runtime summary (`info`), dependency graphs, and JSON Schema export.

use std::fmt::Write as _;

use crate::env::{EnvError, is_sensitive_key};
pub use crate::include::lookup_config_key;
use crate::include::parse_yaml;
#[cfg(not(target_arch = "wasm32"))]
use crate::include::{DiffLeaf, collect_diff_leaves, format_yaml_errors, lookup_config_key_with_paths};
use cordis_spec::{ConfigValue, GROUP_NAME};
use serde::Serialize;

use crate::cli::GraphFormat;
use crate::config::{extract_plugin_builds, validate_wasm_plugin_path};
use crate::env_loader::CliEnvResult;

pub const WASM_POLICY_STATUS: &str = "WASM-only (native .node/.so/.dylib/.dll forbidden)";
pub const REDACTED_VALUE: &str = "[REDACTED]";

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

fn dcheck(name: &str, status: CheckStatus, msg: impl Into<String>) -> DoctorCheck {
  DoctorCheck { name: name.into(), status, message: msg.into() }
}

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
    ConfigValue::RawValue(i) => ConfigValue::RawValue(Box::new(redact_config_value(i, false))),
    other => other.clone(),
  }
}

fn collect_plugins<'a>(v: &'a ConfigValue, out: &mut Vec<(Option<&'a str>, &'a str, &'a ConfigValue)>) {
  match v {
    ConfigValue::Array(xs) => xs.iter().for_each(|i| collect_plugins(i, out)),
    ConfigValue::Object(es) => {
      let get = |k: &str| es.iter().find(|(ek, _)| ek == k).map(|(_, v)| v);
      if let Some(n) = get("name").and_then(ConfigValue::as_str) {
        let cfg = get("config").unwrap_or(&ConfigValue::Null);
        if n == GROUP_NAME {
          collect_plugins(cfg, out);
        } else {
          out.push((get("id").and_then(ConfigValue::as_str), n, cfg));
        }
      }
      for k in ["plugins", "wasm_plugins", "wasmPlugins"] {
        if let Some(s) = get(k) {
          collect_plugins(s, out);
        }
      }
    }
    ConfigValue::RawValue(i) => collect_plugins(i, out),
    _ => {}
  }
}

fn check_config_value(value: &ConfigValue, cfg_path: &str, diags: &mut Vec<CheckDiagnostic>) {
  if let Err(e) = extract_plugin_builds(value) {
    diags.push(fdiag("invalid_config", cfg_path, e.to_string()));
  }
  let mut entries = Vec::new();
  collect_plugins(value, &mut entries);
  for (_, name, cfg) in entries {
    if !name.starts_with("@cordisjs/") {
      if let Err(e) = validate_wasm_plugin_path(name) {
        diags.push(fdiag("plugin_policy", name, e.to_string()));
      }
    } else {
      #[cfg(not(target_arch = "wasm32"))]
      if let Err(e) = crate::builtin_registry::validate_builtin_service_config(name, cfg) {
        diags.push(fdiag("invalid_config", name, format!("{name}: {e}")));
      }
      #[cfg(target_arch = "wasm32")]
      let _ = cfg;
    }
  }
}

pub fn check_yaml_content(content: &str, cfg_path: &str, mode: &str) -> CheckReport {
  let doc = parse_yaml(content);
  let mut diags: Vec<_> = doc.errors.iter().map(|e| fdiag("yaml_syntax", cfg_path, &e.message)).collect();
  check_config_value(&doc.value, cfg_path, &mut diags);
  CheckReport { config_path: cfg_path.into(), mode: mode.into(), diagnostics: diags }
}

fn loaded_env_files(loaded: &crate::env::LoadedEnv) -> Vec<String> {
  let mut files = Vec::new();
  for src in loaded.sources.values() {
    if let crate::env::EnvValueSource::File { file: p, .. } = src
      && !files.contains(p)
    {
      files.push(p.clone());
    }
  }
  files
}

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
    GraphFormat::Postcard => cordis_core::codec::encode_postcard(s).map(ConfigOutput::Binary).map_err(|e| e.to_string()),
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
  let e = if r.env_files_loaded.is_empty() { "(none)".into() } else { r.env_files_loaded.join(", ") };
  format!("Cordis CLI  : v{}\nConfig      : {}\nMode        : {}\nLog Level   : {}\nWASM Policy : {}\nEnv Files   : {e}", r.version, r.config_path, r.mode, r.log_level, r.wasm_policy)
}

fn schema_doc(title: &str, desc: &str, props: serde_json::Map<String, serde_json::Value>, defs: Option<serde_json::Map<String, serde_json::Value>>) -> serde_json::Value {
  let mut root = serde_json::Map::new();
  root.insert("$schema".into(), "https://json-schema.org/draft/2020-12/schema".into());
  root.insert("title".into(), title.into());
  root.insert("description".into(), desc.into());
  root.insert("type".into(), "object".into());
  root.insert("properties".into(), serde_json::Value::Object(props));
  if let Some(d) = defs {
    root.insert("$defs".into(), serde_json::Value::Object(d));
  }
  serde_json::Value::Object(root)
}

fn sp(ty: &str, desc: &str) -> serde_json::Value {
  let mut m = serde_json::Map::new();
  m.insert("type".into(), ty.into());
  if !desc.is_empty() {
    m.insert("description".into(), desc.into());
  }
  serde_json::Value::Object(m)
}

fn sp_int(min: i64, max: Option<i64>, desc: &str) -> serde_json::Value {
  let mut v = sp("integer", desc);
  let m = v.as_object_mut().expect("object");
  m.insert("minimum".into(), min.into());
  if let Some(mx) = max {
    m.insert("maximum".into(), mx.into());
  }
  v
}

fn sp_enum(vals: &[&str]) -> serde_json::Value {
  serde_json::json!({ "type": "string", "enum": vals })
}

fn sp_str_arr(desc: &str) -> serde_json::Value {
  let mut v = sp("array", desc);
  v.as_object_mut().expect("object").insert("items".into(), serde_json::json!({ "type": "string" }));
  v
}

fn sp_ref_arr(r: &str, desc: &str) -> serde_json::Value {
  let mut v = sp("array", desc);
  v.as_object_mut().expect("object").insert("items".into(), serde_json::json!({ "$ref": r }));
  v
}

fn sp_str_or_arr() -> serde_json::Value {
  serde_json::json!({ "oneOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }] })
}

fn props_map(entries: impl IntoIterator<Item = (&'static str, serde_json::Value)>) -> serde_json::Map<String, serde_json::Value> {
  entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

pub fn export_config_json_schema(service: Option<&str>) -> Result<String, String> {
  let schema = match service {
    None => {
      let plugin_spec = serde_json::json!({
        "type": "object",
        "required": ["name"],
        "properties": props_map([
          ("id", sp("string", "Unique plugin instance identifier")),
          ("name", sp("string", "Built-in @cordisjs/* service name or .wasm plugin path")),
          ("disabled", sp("boolean", "Disable this plugin entry")),
          ("config", sp("object", "Plugin or service configuration object")),
          ("inject", serde_json::json!({ "oneOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }, { "type": "object" }], "description": "Host services injected into the plugin" })),
          ("profile", sp_enum(&["minimal", "standard", "polyglot"])),
          ("fs_root", sp("string", "Confined filesystem root for WASM plugin")),
          ("limits", sp("object", "WASM resource limit overrides")),
          ("wasi", sp("object", "WASI capability policy")),
        ])
      });
      let build_cfg = serde_json::json!({
        "type": "object",
        "required": ["source", "output"],
        "properties": props_map([
          ("id", sp("string", "")),
          ("source", sp("string", "Plugin source directory")),
          ("toolchain", sp_enum(&["auto", "rust", "c", "cpp", "go", "python"])),
          ("world", sp_enum(&["plugin", "plugin-with-schema"])),
          ("sign_key", sp("string", "ML-DSA-65 signing secret key path")),
          ("watch", sp_str_or_arr()),
          ("watch_ignore", sp_str_or_arr()),
          ("ignore_dirs", sp_str_or_arr()),
          ("watch_extensions", sp_str_or_arr()),
          ("build", sp_str_or_arr()),
          ("output", sp("string", "Output .wasm artifact path")),
          ("artifact", sp("string", "Intermediate built .wasm artifact path")),
        ])
      });
      let props = props_map([
        ("plugins", sp_ref_arr("#/$defs/PluginSpec", "Plugin and service declarations")),
        ("wasm_plugins", sp_ref_arr("#/$defs/PluginSpec", "WASM plugin declarations")),
        ("builds", sp_ref_arr("#/$defs/PluginBuildConfig", "WASM plugin build targets")),
        ("plugin_builds", sp_ref_arr("#/$defs/PluginBuildConfig", "WASM plugin build targets")),
      ]);
      let defs = props_map([("PluginSpec", plugin_spec), ("PluginBuildConfig", build_cfg)]);
      schema_doc("cordis.yml", "Cordis application configuration schema", props, Some(defs))
    }
    Some("@cordisjs/server" | "server") => {
      let mut host = sp("string", "Bind host address");
      host.as_object_mut().expect("object").insert("default".into(), "127.0.0.1".into());
      let mut props = props_map([
        ("host", host),
        ("port", sp_int(0, Some(65535), "Bind TCP port")),
        ("max_port", sp_int(0, Some(65535), "Upper port bound for fallback")),
        ("public_url", sp("string", "Externally visible base URL")),
        ("body_limit", sp_int(0, None, "Maximum request body size in bytes")),
        ("force_close_connections", sp("boolean", "Force-close connections on shutdown")),
        ("return_503_on_closing", sp("boolean", "Return HTTP 503 while shutting down")),
        ("close_timeout_ms", sp_int(0, None, "")),
        ("workers", sp_int(1, None, "HTTP worker thread count")),
        ("compression", sp("object", "Response compression settings")),
        ("request_id_header", sp("string", "")),
        ("security_headers", sp("object", "HTTP security response header policy")),
        ("health", sp("object", "Liveness and readiness probe configuration")),
        ("error_format", sp_enum(&["json", "text", "html"])),
        ("tls", sp("object", "TLS certificate and key configuration")),
      ]);
      for k in ["max_payload", "heartbeat_interval_ms", "heartbeat_timeout_ms", "keep_alive_ms", "client_request_timeout_ms", "request_timeout_ms", "max_connections", "max_header_bytes"] {
        props.insert(k.into(), sp_int(0, None, ""));
      }
      schema_doc("@cordisjs/server", "Cordis HTTP server service configuration", props, None)
    }
    Some("@cordisjs/http" | "http") => {
      let mut headers = sp("object", "Default request headers");
      headers.as_object_mut().expect("object").insert("additionalProperties".into(), serde_json::json!({ "type": "string" }));
      let mut props = props_map([
        ("base_url", sp("string", "Default base URL for outbound requests")),
        ("headers", headers),
        ("timeout", sp_int(0, None, "Total request timeout in milliseconds")),
        ("connect_timeout", sp_int(0, None, "TCP connect timeout in milliseconds")),
        ("redirect", sp_enum(&["follow", "error", "manual"])),
        ("auto_decompress", sp("boolean", "")),
        ("max_decompression_ratio", sp_int(1, None, "")),
        ("keep_alive", sp("boolean", "")),
        ("proxy_agent", sp("string", "")),
        ("no_proxy", sp_str_arr("")),
        ("retry", sp("object", "Retry policy configuration")),
        ("tls", sp("object", "Outbound TLS configuration")),
        ("block_private_ips", sp("boolean", "SSRF protection blocking private IP ranges")),
        ("allow_loopback", sp("boolean", "Permit requests to loopback addresses")),
      ]);
      for k in ["headers_timeout", "body_timeout", "max_redirects", "max_body_bytes", "max_sse_event_bytes"] {
        props.insert(k.into(), sp_int(0, None, ""));
      }
      schema_doc("@cordisjs/http", "Cordis HTTP client service configuration", props, None)
    }
    Some("@cordisjs/env" | "env") => schema_doc(
      "@cordisjs/env",
      "Cordis environment service configuration",
      props_map([
        ("mode", sp("string", "Environment mode name (e.g. development, production)")),
        ("env_dir", sp("string", "Directory containing .env files")),
        ("env_file_path", sp_str_arr("Explicit .env file paths")),
        ("env_prefix", sp_str_arr("Allowed environment variable prefixes")),
      ]),
      None,
    ),
    Some("@cordisjs/template" | "template") => schema_doc(
      "@cordisjs/template",
      "Cordis template service configuration",
      props_map([
        ("max_fuel", sp_int(1, None, "Maximum VM execution fuel per render")),
        ("max_depth", sp_int(1, None, "Maximum template nesting/call depth")),
        ("max_loop_iterations", sp_int(1, None, "Maximum loop iterations per render")),
        ("max_allocations", sp_int(1, None, "Maximum heap allocations per render")),
      ]),
      None,
    ),
    Some(s) => return Err(format!("unknown service `{s}` for schema export")),
  };
  let mut out = serde_json::to_string_pretty(&schema).map_err(|e| e.to_string())?;
  out.push('\n');
  Ok(out)
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::integrity::load_trust_store_from_paths;
  use super::*;
  use crate::cli::{CORDIS_VERSION, CheckOptions, ConfigFormat, ConfigOptions, DoctorOptions, InfoOptions};
  use crate::config::EnvLoadOptions;
  use crate::env_loader::{load_cli_env_for_config_with_process_env, resolve_effective_mode};
  use crate::include::{ResolvedConfig, dump_yaml, env_origins_for_path, lookup_winning_file, resolve_config_sync, validate_mode_name};
  use cordis_package_wasm::{WasmSignatureEnvelope, is_wasm_path, validate_wasm_component_header};
  use cordis_spec::dump_json;
  use std::collections::{BTreeMap, HashMap, HashSet};
  use std::path::{Path, PathBuf};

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
    es.into_iter().map(|(_, n, _)| n).filter(|n| is_wasm_path(n)).map(String::from).collect()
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
      ConfigFormat::Postcard => cordis_core::codec::encode_postcard(val).map(ConfigOutput::Binary).map_err(|e| e.to_string()),
    }
  }

  fn build_info_report(o: &InfoOptions, env_res: Option<&crate::env_loader::CliEnvResult>, penv: &BTreeMap<String, String>) -> InfoReport {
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
    InfoReport { version: CORDIS_VERSION.into(), config_path: o.config_path.clone(), mode, log_level, wasm_policy: WASM_POLICY_STATUS.into(), env_files_loaded }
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
    let Ok(content) = std::fs::read_to_string(path) else {
      diags.push(fdiag("missing_file", &ps, format!("config file not found: {ps}")));
      return CheckReport { config_path: ps, mode, diagnostics: diags };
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
    let mut checks = vec![build_env_doctor_check(env_res.as_ref())];
    let mut wasm_paths = extra.to_vec();
    match &env_res {
      Ok(er) => match resolve_config_sync(cfg_path, er, env_opts.env_prefix.as_deref(), cli_overrides) {
        Ok(resolved) => {
          checks.push(dcheck("config", Pass, format!("resolved {cs} (mode={})", resolved.mode)));
          wasm_paths.extend(config_wasm_paths_from_value(&resolved.value));
        }
        Err(e) => checks.push(dcheck("config", Fail, e)),
      },
      Err(_) => match std::fs::read_to_string(cfg_path) {
        Ok(raw) => {
          let doc = parse_yaml(&raw);
          if !doc.errors.is_empty() {
            checks.push(dcheck("config", Fail, format_yaml_errors(&cs, &doc.errors)));
          } else {
            checks.push(dcheck("config", Pass, format!("parsed {cs}")));
            wasm_paths.extend(config_wasm_paths_from_value(&doc.value));
          }
        }
        Err(e) => checks.push(dcheck("config", Fail, format!("config unreadable ({cs}): {e}"))),
      },
    }
    let store = (!keys.is_empty()).then(|| load_trust_store_from_paths(keys, Some(base))).and_then(|r| r.map_err(|e| checks.push(dcheck("trust-store", Fail, e))).ok());
    for raw in wasm_paths {
      let res: Result<&str, String> = (|| {
        validate_wasm_plugin_path(&raw).map_err(|e| e.to_string())?;
        let p = resolve_rel(base, &raw);
        let bytes = std::fs::read(&p).map_err(|_| format!("missing file {}", p.display()))?;
        validate_wasm_component_header(Some(&p), &bytes).map_err(|e| format!("invalid WASM component header: {e}"))?;
        if let Some(ref st) = store {
          let se = |e: &dyn std::fmt::Display| format!("signature verification failed: {e}");
          let sb = std::fs::read(WasmSignatureEnvelope::sidecar_path_for(&p)).map_err(|e| se(&e))?;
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
    let mut seen = HashSet::with_capacity(es.len() + 1);
    seen.insert("root".to_string());
    let (mut nodes, mut edges) = (vec!["root".to_string()], Vec::with_capacity(es.len()));
    for (id, name, _) in es {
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
pub mod integrity {
  pub const DEFAULT_WIT_VERSION: &str = "1.0.0";
  pub const SUPPORTED_WIT_VERSIONS: &[&str] = &["1.0.0"];
  pub const CORDIS_PLUGIN_WIT_V1_0_0: &str = include_str!("../../cordis-package-wasm/wit/plugin.wit");
  pub const CORDIS_PLUGIN_WIT: &str = CORDIS_PLUGIN_WIT_V1_0_0;

  pub fn resolve_wit_contract(version: &str) -> Result<(&'static str, &'static str), String> {
    let t = version.trim();
    match t.strip_prefix(['v', 'V']).unwrap_or(t) {
      "1.0.0" | "1.0" => Ok(("1.0.0", CORDIS_PLUGIN_WIT_V1_0_0)),
      o => Err(format!("unsupported WIT version {o:?} (supported: 1.0.0)")),
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod native {
    use std::fmt;
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use cordis_core::PostcardCodec;
    use cordis_integrity::{Blake3Hash, IntegrityLedger, LedgerCheckpoint, ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair, MlDsa65SecretKey};
    use cordis_package_wasm::{WasmSignatureEnvelope, WasmTrustStore, decode_postcard, encode_postcard, validate_wasm_component_header};
    use serde::{Deserialize, Serialize};

    use super::resolve_wit_contract;
    use crate::cli::{KeygenOptions, ManifestAction, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions};
    use crate::config::{find_wasm_sidecar_manifest, load_wasm_manifest_file, validate_secret_key_permissions};
    use crate::diagnostics::export_config_json_schema;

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
    fn ensure_parent(p: &Path) -> Result<(), String> {
      if let Some(d) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d).map_err(|e| em("create dir", e))?;
      }
      Ok(())
    }
    fn write_out(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
      ensure_parent(p)?;
      std::fs::write(p, b).map_err(|e| em(&format!("write {lbl}"), e))
    }
    fn read_valid_wasm(p: &Path) -> Result<Vec<u8>, String> {
      let b = std::fs::read(p).map_err(|e| em("read wasm", e))?;
      validate_wasm_component_header(Some(p), &b).map_err(|e| em("invalid WASM component", e))?;
      Ok(b)
    }

    pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<WasmTrustStore, String> {
      let mut store = WasmTrustStore::new();
      for raw in paths {
        let p = Path::new(raw);
        let res = if p.is_absolute() { p.to_path_buf() } else { base.map_or_else(|| p.to_path_buf(), |b| b.join(p)) };
        store.extend_from(WasmTrustStore::load_from_path(&res).map_err(|e| em("load trust key", e))?);
      }
      Ok(store)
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
      decode_secret_key(&SecretBytes::new(std::fs::read(p).map_err(|e| em("read secret key", e))?), p)
    }

    pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
      let raw = tokio::fs::read(p).await.map_err(|e| em("read secret key", e))?;
      decode_secret_key(&SecretBytes::new(raw), p)
    }

    fn random_temp_sibling(p: &Path) -> Result<PathBuf, String> {
      let mut r = [0u8; 16];
      getrandom::fill(&mut r).map_err(|e| em("CSPRNG failed", e))?;
      let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
      let name = format!(".{}.tmp.{hex}", p.file_name().and_then(|n| n.to_str()).unwrap_or("key"));
      Ok(p.parent().filter(|d| !d.as_os_str().is_empty()).map_or_else(|| PathBuf::from(&name), |d| d.join(&name)))
    }

    fn create_and_write_key(p: &Path, b: &[u8], mode: u32, lbl: &str) -> Result<(), String> {
      let mut opts = OpenOptions::new();
      opts.write(true).create_new(true);
      #[cfg(unix)]
      {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
      }
      #[cfg(not(unix))]
      let _ = mode;
      let mut f: File = opts.open(p).map_err(|e| em(&format!("create {lbl}"), e))?;
      if let Err(e) = f.write_all(b).and_then(|()| f.flush()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(p);
        return Err(em(&format!("write {lbl}"), e));
      }
      Ok(())
    }

    /// Writes a key file atomically via a unique sibling temporary file with strict
    /// permissions (`0o600` for secret keys), rejecting symlink destinations both with
    /// and without `--force`.
    fn write_key_file(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> Result<(), String> {
      ensure_parent(p)?;
      match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => return Err(format!("refusing to overwrite symlink {lbl} {}", p.display())),
        Ok(m) if m.is_dir() => return Err(format!("refusing to overwrite directory {lbl} {}", p.display())),
        Ok(_) if !force => return Err(format!("refusing to overwrite existing {lbl} {} without --force", p.display())),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(em(&format!("inspect {lbl}"), e)),
      }
      let tmp = random_temp_sibling(p)?;
      create_and_write_key(&tmp, b, mode, "temp key")?;
      std::fs::rename(&tmp, p).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        em(&format!("replace {lbl}"), e)
      })
    }

    /// Writes a file atomically via a unique sibling temporary file and rename,
    /// refusing symlink or directory destinations.
    pub(crate) fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
      write_key_file(p, b, 0o644, lbl, true)
    }

    pub fn run_keygen(o: &KeygenOptions) -> Result<KeygenOutput, String> {
      let (sk_p, pk_p) = (PathBuf::from(&o.out_secret), PathBuf::from(&o.out_public));
      let kp = MlDsa65Keypair::generate().map_err(|e| em("keygen failed", e))?;
      let key_id = kp.public_key().key_id();
      let env = SecretKeyFileEnvelope { version: SECRET_KEY_FILE_VERSION, secret_key_bytes: kp.secret_key().to_bytes().to_vec() };
      let sk_b = SecretBytes::new(encode_postcard(&env).map_err(|e| em("encode secret key", e))?);
      let pk_b = kp.public_key().to_postcard().map_err(|e| em("encode public key", e))?;
      write_key_file(&sk_p, &sk_b, 0o600, "secret key", o.force)?;
      if let Err(err) = write_key_file(&pk_p, &pk_b, 0o644, "public key", o.force) {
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
      let raw = std::fs::read(&lp).map_err(|e| em("read ledger", e))?;
      let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| em("invalid ledger", e))?;
      let cp = ledger.sign_checkpoint(&load_secret_key(sk_path)?).map_err(|e| em("sign checkpoint", e))?;
      let sp = o.out_path.as_ref().map_or_else(|| PathBuf::from(format!("{}.sig", lp.display())), PathBuf::from);
      write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
      let (entry_count, head_hash, signer_key_id) = (cp.entry_count, cp.head_hash, cp.key_id);
      Ok(SignLedgerOutput { ledger_path: lp, signature_path: sp, entry_count, head_hash, signer_key_id })
    }

    pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
      let lp = PathBuf::from(&o.ledger_path);
      let raw = std::fs::read(&lp).map_err(|e| em("read ledger", e))?;
      let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| em("invalid ledger", e))?;
      let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
      if o.sig_path.is_none() && o.trust_keys.is_empty() {
        return Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: None, entry_count, head_hash, signer_key_id: None });
      }
      if o.trust_keys.is_empty() {
        return Err("missing required `--trust-key <path>` to verify ledger checkpoint".to_owned());
      }
      let sp = o.sig_path.as_ref().map_or_else(|| LedgerCheckpoint::sidecar_path_for(&lp), PathBuf::from);
      let sig_raw = std::fs::read(&sp).map_err(|e| em("read checkpoint", e))?;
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
      let raw = std::fs::read(&sp).map_err(|e| em("read sig", e))?;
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

    pub fn run_schema(service: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
      let schema = export_config_json_schema(service)?;
      let Some(p) = out_path else {
        return Ok(schema);
      };
      write_out(Path::new(p), schema.as_bytes(), "schema")?;
      Ok(format!("Wrote JSON Schema to {p} ({} bytes)", schema.len()))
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

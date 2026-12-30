use crate::cli::{CheckOptions, ConfigFormat, ConfigOptions, DoctorOptions, GraphFormat, InfoOptions, ManifestAction, SignWasmOptions};
use crate::config::{COMPILED_FEATURES, ResolvedConfig, builtin_service_feature, compiled_features, extract_plugin_builds, lookup_config_key, lookup_config_key_with_paths, resolve_config_sync};
use crate::env::{CliEnvResult, EnvError, EnvLoadOptions, EnvValueSource, LoadedEnv, is_sensitive_key, load_cli_env_for_config, resolve_effective_mode};
#[cfg(feature = "json")]
use crate::read_bounded_bytes;
use crate::runtime::validate_builtin_service_config;
use crate::signing::{PluginBuildConfig, load_trust_store_from_paths_with_fallback, run_sign_wasm, validate_wasm_plugin_path, write_file_atomic};
use crate::wasm_host::load_wasm_manifest_file;
use crate::yaml::{YamlError, dump_yaml, parse_yaml, validate_mode_name};
use crate::{
  CANONICAL_WASI_CLOUD_WIT_FILES, CANONICAL_WASI_CLOUD_WORLD_WIT, CANONICAL_WASI_HTTP_PROXY_WIT, CANONICAL_WASI_HTTP_WIT_FILES, CORDIS_PLUGIN_WIT_V1_0_0, CORDIS_VERSION, DEFAULT_SECRET_KEY_PATH,
  GROUP_NAME, MAX_CONFIG_FILE_BYTES, MAX_WASM_FILE_BYTES, REDACTED_VALUE, SUPPORTED_WIT_WORLDS, WASM_POLICY_STATUS, encode_postcard, read_bounded_string,
};
#[cfg(feature = "json")]
use crate::{config::ConfigValueJson, wasm_host::builtin_config_schema, yaml::dump_json};
use cordis_fs::{parent_dir_or_dot as base_dir, resolve_relative_path as resolve_rel};
use cordis_integrity::{FxHashMap, FxHashSet};
use cordis_package_wasm::{is_wasm_path, validate_wasm_component_header};
#[cfg(feature = "json")]
use cordis_spec::SchemaType;
use cordis_spec::value::ConfigValue;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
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
  #[serde(skip_serializing_if = "Option::is_none")]
  pub fix_hint: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub fix_command: Option<String>,
  #[serde(skip_serializing_if = "std::ops::Not::not")]
  pub fixable: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorFixAction {
  pub check: String,
  pub status: DoctorFixStatus,
  pub command: String,
  pub message: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
  pub config_path: String,
  pub checks: Vec<DoctorCheck>,
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub fixes: Vec<DoctorFixAction>,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorFixStatus {
  Planned,
  Applied,
  Failed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
  Pass,
  Warn,
  Fail,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigOutput {
  Text(String),
  Binary(Vec<u8>),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandOutput {
  Payload(String),
  Status(String),
}
pub fn resolve_wit_contract(version: &str) -> Result<(&'static str, &'static str), String> {
  let t = version.trim();
  match t.strip_prefix(['v', 'V']).unwrap_or(t) {
    "1.0.0" | "1.0" => Ok(("1.0.0", CORDIS_PLUGIN_WIT_V1_0_0)),
    o => Err(format!("unsupported WIT version {o:?} (supported: 1.0.0)")),
  }
}
pub fn check_yaml_content(content: &str, cfg_path: &str, mode: &str) -> CheckReport {
  let doc = parse_yaml(content);
  let mut diags: Vec<_> = doc.errors.iter().map(|e| fdiag("yaml_syntax", cfg_path, &e.message)).collect();
  check_config_value(&doc.value, cfg_path, &mut diags);
  CheckReport { config_path: cfg_path.into(), mode: mode.into(), diagnostics: diags }
}
#[cfg(feature = "json")]
pub fn export_config_json_schema(service: Option<&str>) -> Result<String, String> {
  let (s, t, d) = builtin_config_schema(service)?;
  export_schema_type_json_schema(s, Some(t), Some(d))
}
#[cfg(feature = "json")]
pub fn format_report_json<T: Serialize>(r: &T) -> Result<String, serde_json::Error> {
  serde_json::to_string_pretty(r)
}
fn resolve_penv<'a>(penv: Option<&'a BTreeMap<String, String>>, owned: &'a mut Option<BTreeMap<String, String>>) -> &'a BTreeMap<String, String> {
  penv.unwrap_or_else(|| owned.insert(std::env::vars().collect()))
}
pub fn try_collect_info(o: &InfoOptions) -> Result<InfoReport, String> {
  let penv: BTreeMap<String, String> = std::env::vars().collect();
  let env_res = load_cli_env_for_config(&o.config_path, &o.env, Some(&penv)).map_err(|e| format!("failed to load .env files: {e}"))?;
  Ok(build_info_report(o, Some(&env_res), &penv))
}
pub fn build_dependency_graph(path: &Path, env_opts: &EnvLoadOptions, penv: Option<&BTreeMap<String, String>>, cli_overrides: &[(String, String)]) -> Result<DependencyGraphSnapshot, String> {
  let ps = path.to_string_lossy().into_owned();
  let er = load_cli_env_for_config(&ps, env_opts, penv).map_err(|e| format!("failed to load .env files: {e}"))?;
  Ok(build_dependency_graph_from_value(&resolve_config_sync(path, &er, env_opts.env_prefix.as_deref(), cli_overrides)?.value))
}
pub fn run_wit_for_world(version: &str, world: &str, out_path: Option<&str>) -> Result<String, String> {
  run_wit_for_world_output(version, world, out_path).map(CommandOutput::into_text)
}
pub fn run_schema(service: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
  run_schema_output(service, out_path).map(CommandOutput::into_text)
}
#[cfg(feature = "json")]
pub fn run_schema_for_type(schema: &SchemaType, title: Option<&str>, description: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
  emit_schema_command_output(export_schema_type_json_schema(schema, title, description)?, out_path).map(CommandOutput::into_text)
}
pub fn run_schema_file(schema_path: &str, out_path: Option<&str>) -> Result<String, String> {
  run_schema_file_output(schema_path, out_path).map(CommandOutput::into_text)
}
pub fn run_manifest(action: &ManifestAction) -> Result<String, String> {
  run_manifest_output(action).map(CommandOutput::into_text)
}
fn fdiag(kind: &'static str, path: &str, msg: impl Into<String>) -> CheckDiagnostic {
  CheckDiagnostic { kind, severity: CheckStatus::Fail, path: Some(path.into()), message: msg.into() }
}
pub(crate) fn dcheck(name: &str, status: CheckStatus, msg: impl Into<String>) -> DoctorCheck {
  DoctorCheck { name: name.into(), status, message: msg.into(), fix_hint: None, fix_command: None, fixable: false }
}
pub(crate) fn dcheck_with_fix(name: &str, status: CheckStatus, msg: impl Into<String>, fix_hint: Option<String>, fix_command: Option<String>, fixable: bool) -> DoctorCheck {
  DoctorCheck { name: name.into(), status, message: msg.into(), fix_hint, fix_command, fixable }
}
fn default_manifest_output_path(input: &Path) -> PathBuf {
  let s = input.to_string_lossy();
  let stem = [".manifest.json", ".manifest.yaml", ".manifest.yml", ".json", ".yaml", ".yml"]
    .into_iter()
    .find_map(|ext| s.len().checked_sub(ext.len()).filter(|&i| s.is_char_boundary(i) && s[i..].eq_ignore_ascii_case(ext)).map(|i| &s[..i]))
    .unwrap_or(&s);
  PathBuf::from(format!("{stem}.manifest.{}", cordis_package_wasm::WASM_MANIFEST_SIDECAR_EXT))
}
pub fn resolve_wit_contract_for_world(version: &str, world: &str) -> Result<(&'static str, &'static str), String> {
  let v = version.trim();
  let norm = v.strip_prefix(['v', 'V']).unwrap_or(v);
  match world.trim() {
    "plugin" => resolve_wit_contract(version),
    "wasi-http" => matches!(norm, "0.2.0" | "0.2").then_some(("0.2.0", CANONICAL_WASI_HTTP_PROXY_WIT)).ok_or_else(|| format!("unsupported wasi-http WIT version {norm:?} (supported: 0.2.0)")),
    "wasi-cloud" => matches!(norm, "0.1.0" | "0.1").then_some(("0.1.0", CANONICAL_WASI_CLOUD_WORLD_WIT)).ok_or_else(|| format!("unsupported wasi-cloud WIT version {norm:?} (supported: 0.1.0)")),
    o => Err(format!("unsupported WIT world {o:?} (expected: {})", SUPPORTED_WIT_WORLDS.join(", "))),
  }
}
impl DoctorFixStatus {
  const fn tag(self) -> &'static str {
    [("PLANNED"), ("FIXED"), ("FAILED")][self as usize]
  }
}
impl CheckStatus {
  const fn tag(self) -> &'static str {
    ["PASS", "WARN", "FAIL"][self as usize]
  }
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
    self.checks.iter().fold((0, 0, 0), |(p, w, f), c| (p + usize::from(c.status == CheckStatus::Pass), w + usize::from(c.status == CheckStatus::Warn), f + usize::from(c.status == CheckStatus::Fail)))
  }
}
impl CommandOutput {
  pub fn into_text(self) -> String {
    let (Self::Payload(s) | Self::Status(s)) = self;
    s
  }
}
#[inline]
fn push_mermaid_node(out: &mut String, id: &str) {
  if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') { out.push_str(id) } else { _ = (out.push('"'), push_quoted_escaped(out, id, true), out.push('"')) }
}
pub fn format_info(r: &InfoReport) -> String {
  let f = if r.features.is_empty() { "(none)".into() } else { r.features.join(", ") };
  let e = if r.env_files_loaded.is_empty() { "(none)".into() } else { r.env_files_loaded.join(", ") };
  format!(
    "Cordis CLI  : v{}\nConfig      : {}\nMode        : {}\nLog Level   : {}\nWASM Policy : {}\nFeatures    : {f}\nEnv Files   : {e}",
    r.version, r.config_path, r.mode, r.log_level, r.wasm_policy
  )
}
#[cfg(feature = "json")]
pub fn export_schema_type_json_schema(schema: &SchemaType, title: Option<&str>, description: Option<&str>) -> Result<String, String> {
  let doc = crate::json_schema::to_json_schema(schema, title, description);
  let mut out = serde_json::to_string_pretty(&ConfigValueJson(&doc)).map_err(|e| e.to_string())?;
  out.push('\n');
  Ok(out)
}
pub fn build_dependency_graph_from_value(value: &ConfigValue) -> DependencyGraphSnapshot {
  let mut es = Vec::new();
  collect_plugins(value, &mut es);
  let (mut seen, mut nodes, mut edges) = (FxHashSet::with_capacity_and_hasher(es.len() + 1, Default::default()), Vec::with_capacity(es.len() + 1), Vec::with_capacity(es.len()));
  _ = (seen.insert("root"), nodes.push("root".to_owned()));
  for (id, name, _, _) in es.into_iter().filter(|e| !e.3) {
    let l = id.unwrap_or(name);
    _ = (seen.insert(l).then(|| nodes.push(l.to_owned())), edges.push(("root".to_owned(), l.to_owned())));
  }
  DependencyGraphSnapshot { nodes, edges }
}
fn redact_config_value(v: &ConfigValue, reveal: bool) -> ConfigValue {
  let false = reveal else { return v.clone() };
  match v {
    ConfigValue::Object(es) => ConfigValue::Object(cordis_spec::value::ConfigObject::from_entries(
      es.iter().map(|(k, val)| (k.clone(), if is_sensitive_key(k) { ConfigValue::String(REDACTED_VALUE.into()) } else { redact_config_value(val, false) })).collect(),
    )),
    ConfigValue::Array(xs) => ConfigValue::Array(xs.iter().map(|x| redact_config_value(x, false)).collect()),
    other => other.clone(),
  }
}
fn collect_plugins<'a>(v: &'a ConfigValue, out: &mut Vec<(Option<&'a str>, &'a str, &'a ConfigValue, bool)>) {
  _ = crate::wasm_host::walk_config_objects(v, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, es, disabled| {
    es.get("name").and_then(ConfigValue::as_str).filter(|&n| n != GROUP_NAME).into_iter().for_each(|n| out.push((es.get("id").and_then(ConfigValue::as_str), n, decl, disabled)));
    Ok::<(), std::convert::Infallible>(())
  });
}
fn validate_wasm_decl_entry(name: &str, decl: &ConfigValue, mut on_err: impl FnMut(&'static str, String)) {
  match crate::wasm_host::parse_decl_wasm_manifest(decl) {
    Ok(m) => {
      _ = m.config_schema.as_ref().map(|s| crate::wasm_host::validate_decl_wasm_config(name, decl.get("config"), s).inspect_err(|e| on_err("invalid_config", e.to_string())));
      _ = decl.get("config").map(|c| crate::wasm_host::config_value_to_wire(c).inspect_err(|e| on_err("invalid_config", e.to_string())));
    }
    Err(e) => on_err("invalid_config", e.to_string()),
  }
  _ = crate::wasm_host::parse_decl_wasi_http_routes(decl).inspect_err(|e| on_err("invalid_config", e.to_string()));
  _ = crate::include::parse_decl_intercepts(decl).inspect_err(|(code, msg)| on_err(if *code == "FEATURE_DISABLED" { "feature_disabled" } else { "invalid_config" }, msg.clone()));
}
fn loaded_env_files(loaded: &LoadedEnv) -> Vec<String> {
  let mut seen = FxHashSet::default();
  loaded.sources.values().filter_map(|s| if let EnvValueSource::File { file: p, .. } = s { seen.insert(p.as_str()).then(|| p.clone()) } else { None }).collect()
}
type DiffLeaf<'a> = (String, Vec<cordis_spec::value::PathSegment>, &'a ConfigValue);
fn collect_leaves_for_key<'a>(v: &'a ConfigValue, key: Option<&str>) -> Option<Vec<DiffLeaf<'a>>> {
  let mut leaves = Vec::new();
  let (val, sem, mut pos) = if let Some(k) = key { lookup_config_key_with_paths(v, k)? } else { (v, String::new(), Vec::new()) };
  crate::config::collect_diff_leaf_refs(val, &sem, &mut pos, &mut leaves);
  Some(leaves)
}
#[inline]
fn push_quoted_escaped(out: &mut String, s: &str, escape_backslash: bool) {
  if !s.contains('"') && (!escape_backslash || !s.contains('\\')) {
    out.push_str(s);
  } else if escape_backslash {
    out.push_str(&s.replace('\\', "\\\\").replace('"', "\\\""));
  } else {
    out.push_str(&s.replace('"', "\\\""));
  }
}
pub fn format_dependency_graph(s: &DependencyGraphSnapshot, fmt: GraphFormat) -> Result<ConfigOutput, String> {
  let false = matches!(fmt, GraphFormat::Postcard) else { return encode_postcard(s).map(ConfigOutput::Binary).map_err(|e| e.to_string()) };
  let mut o = String::with_capacity(64 + s.nodes.len() * 32 + s.edges.len() * 48);
  if matches!(fmt, GraphFormat::Dot) {
    o.push_str("digraph cordis {\n");
    s.nodes.iter().for_each(|n| _ = (o.push_str("  \""), push_quoted_escaped(&mut o, n, false), o.push_str("\";\n")));
    s.edges.iter().for_each(|(a, b)| _ = (o.push_str("  \""), push_quoted_escaped(&mut o, a, false), o.push_str("\" -> \""), push_quoted_escaped(&mut o, b, false), o.push_str("\";\n")));
    o.push_str("}\n");
  } else {
    o.push_str("graph TD\n");
    let mut connected: FxHashSet<&str> = FxHashSet::with_capacity_and_hasher(s.nodes.len(), Default::default());
    s.edges.iter().for_each(|(a, b)| _ = (connected.insert(a.as_str()), connected.insert(b.as_str())));
    s.nodes.iter().filter(|n| !connected.contains(n.as_str())).for_each(|n| _ = (o.push_str("  "), push_mermaid_node(&mut o, n), o.push('\n')));
    s.edges.iter().for_each(|(a, b)| _ = (o.push_str("  "), push_mermaid_node(&mut o, a), o.push_str(" --> "), push_mermaid_node(&mut o, b), o.push('\n')));
  }
  Ok(ConfigOutput::Text(o))
}
pub fn format_check_report(r: &CheckReport) -> String {
  if r.diagnostics.is_empty() {
    return format!("OK: {} (mode: {})", r.config_path, r.mode);
  }
  let mut o = format!("Check report for {} (mode: {})\n", r.config_path, r.mode);
  for d in &r.diagnostics {
    let _ = match d.path.as_deref() {
      Some(p) => writeln!(o, "  {} [{p}]: {}", d.severity.tag(), d.message),
      None => writeln!(o, "  {}: {}", d.severity.tag(), d.message),
    };
  }
  o
}
pub fn format_doctor_report(r: &DoctorReport) -> String {
  let mut o = format!("Cordis Doctor ({})\n", r.config_path);
  for c in &r.checks {
    let _ = writeln!(o, "  [{}] {}: {}", c.status.tag(), c.name, c.message);
    if c.status != CheckStatus::Pass {
      c.fix_hint.as_deref().into_iter().for_each(|h| _ = writeln!(o, "    hint: {h}"));
      c.fix_command.as_deref().into_iter().for_each(|cmd| _ = writeln!(o, "    fix : {cmd}{}", if c.fixable { " (auto-fixable with --fix)" } else { "" }));
    }
  }
  if !r.fixes.is_empty() {
    o.push_str(if r.fixes.iter().all(|f| f.status == DoctorFixStatus::Planned) { "Planned fixes (dry-run):\n" } else { "Fixes:\n" });
    r.fixes.iter().for_each(|f| _ = writeln!(o, "  [{}] {}: {} (`{}`)", f.status.tag(), f.check, f.message, f.command));
  }
  let (p, w, f) = r.counts();
  let _ = write!(o, "Summary: {p} passed, {w} warnings, {f} failed");
  o
}
pub fn run_check(o: &CheckOptions, penv: Option<&BTreeMap<String, String>>) -> CheckReport {
  let mut owned = None;
  let env = resolve_penv(penv, &mut owned);
  let (path, ps) = (Path::new(&o.path), o.path.clone());
  let (mut mode, mut diags) = (resolve_effective_mode(&o.env, env), Vec::new());
  let env_res = load_cli_env_for_config(&ps, &o.env, Some(env));
  _ = env_res.as_ref().map(|r| mode = r.mode.clone()).map_err(|e| diags.push(fdiag("env_error", &ps, e.to_string())));
  let missing_report = |mut diags: Vec<CheckDiagnostic>| {
    diags.push(fdiag("missing_file", &ps, format!("config file not found: {ps}")));
    CheckReport { config_path: ps.clone(), mode: mode.clone(), diagnostics: diags }
  };
  let true = path.exists() else { return missing_report(diags) };
  let wasm_paths = match run_check_or_doctor_load(path, &ps, env_res.as_ref(), o.env.env_prefix.as_deref(), &o.config_overrides) {
    Ok((val, _, errs)) => {
      diags.extend(errs.iter().map(|e| fdiag("yaml_syntax", &ps, &e.message)));
      check_config_value(&val, &ps, &mut diags);
      let mut es = Vec::new();
      collect_plugins(&val, &mut es);
      es.into_iter().filter(|(_, n, _, d)| !d && is_wasm_path(n)).map(|(_, n, _, _)| String::from(n)).collect()
    }
    Err((true, _)) => return missing_report(diags),
    Err((false, e)) => (diags.push(fdiag("config_error", &ps, e)), Vec::new()).1,
  };
  let base = base_dir(path);
  for (check_name, p) in wasm_paths.iter().map(|n| (false, n.as_str())).chain(o.extra_plugins.iter().map(|ep| (true, ep.as_str()))) {
    let res = if check_name { validate_wasm_plugin_path(p).map_err(|e| ("plugin_policy", e.to_string())) } else { Ok(()) }
      .and_then(|()| cordis_package_wasm::manifest::sidecar_io::check_confined_wasm_file(base, p));
    _ = res.inspect_err(|(kind, msg)| diags.push(fdiag(kind, p, msg.clone())));
  }
  CheckReport { config_path: ps, mode, diagnostics: diags }
}
pub fn run_config(o: &ConfigOptions, penv: Option<&BTreeMap<String, String>>) -> Result<ConfigOutput, String> {
  let mut owned = None;
  let env = resolve_penv(penv, &mut owned);
  let env_res = load_cli_env_for_config(&o.path, &o.env, Some(env)).map_err(|e| format!("failed to load .env files: {e}"))?;
  let active = resolve_config_sync(Path::new(&o.path), &env_res, o.env.env_prefix.as_deref(), &o.config_overrides)?;
  if let Some(ref target_mode_raw) = o.diff {
    let target_mode = validate_mode_name(target_mode_raw).map_err(|e| e.to_string())?.to_owned();
    let mut target_env_opts = o.env.clone();
    target_env_opts.mode = Some(target_mode.clone());
    let target_env = load_cli_env_for_config(&o.path, &target_env_opts, Some(env)).map_err(|e| format!("failed to load .env files for mode `{target_mode}`: {e}"))?;
    let target = resolve_config_sync(Path::new(&o.path), &target_env, target_env_opts.env_prefix.as_deref(), &o.config_overrides)?;
    let diff_val = diff_resolved_configs(&active, &target, o.key.as_deref(), o.reveal, o.origins)?;
    return encode_config_output(&diff_val, o.format);
  }
  let red = redact_config_value(&active.value, o.reveal);
  if o.origins {
    let leaves = collect_leaves_for_key(&red, o.key.as_deref()).ok_or_else(|| format!("config key `{}` not found", o.key.as_deref().unwrap_or_default()))?;
    let entries: Vec<(String, ConfigValue)> = leaves
      .into_iter()
      .map(|(path, pos_path, val)| {
        let origin = active.env_origins.get(&pos_path).or_else(|| active.file_origins.get(&pos_path)).map_or("base", String::as_str).to_owned();
        (path, ConfigValue::object(vec![("value".into(), val.clone()), ("origin".into(), ConfigValue::String(origin))]))
      })
      .collect();
    return encode_config_output(&ConfigValue::object(entries), o.format);
  }
  let sel = if let Some(k) = o.key.as_deref() { lookup_config_key(&red, k).ok_or_else(|| format!("config key `{k}` not found"))?.clone() } else { red };
  encode_config_output(&sel, o.format)
}
pub fn run_wit_for_world_output(version: &str, world: &str, out_path: Option<&str>) -> Result<CommandOutput, String> {
  let (v, content) = resolve_wit_contract_for_world(version, world)?;
  let Some(p) = out_path else { return Ok(CommandOutput::Payload(content.to_string())) };
  let w = world.trim();
  let path = Path::new(p);
  let is_file_target = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("wit")) || path.is_file();
  let multi = match w {
    "wasi-http" => Some(("wasi:http", CANONICAL_WASI_HTTP_WIT_FILES)),
    "wasi-cloud" => Some(("cordis:wasi-cloud", CANONICAL_WASI_CLOUD_WIT_FILES)),
    _ => None,
  };
  if let Some((pkg, files)) = multi {
    let dir = if is_file_target { base_dir(path) } else { path };
    let mut total_bytes = 0usize;
    for (idx, (rel, body)) in files.iter().enumerate() {
      let target = if idx == 0 && is_file_target { path.to_path_buf() } else { dir.join(rel) };
      write_file_atomic(&target, body.as_bytes(), "WIT")?;
      total_bytes = total_bytes.saturating_add(body.len());
    }
    return Ok(CommandOutput::Status(format!("Wrote {pkg}@{v} WIT contract tree to {} ({} files, {total_bytes} bytes)", dir.display(), files.len())));
  }
  write_file_atomic(path, content.as_bytes(), "WIT")?;
  Ok(CommandOutput::Status(format!("Wrote cordis:plugin@{v} WIT contract to {p} ({} bytes)", content.len())))
}
pub fn run_schema_output(service: Option<&str>, out_path: Option<&str>) -> Result<CommandOutput, String> {
  #[cfg(feature = "json")]
  return emit_schema_command_output(export_config_json_schema(service)?, out_path);
  #[cfg(not(feature = "json"))]
  Err(((service, out_path), "`cordis schema` requires the `json` feature".into()).1)
}
pub fn run_schema_file_output(schema_path: &str, out_path: Option<&str>) -> Result<CommandOutput, String> {
  #[cfg(feature = "json")]
  {
    let path = Path::new(schema_path);
    let schema: SchemaType = serde_json::from_slice(&read_bounded_bytes(path, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read schema {schema_path}: {e}"))?)
      .map_err(|e| format!("invalid SchemaType JSON {schema_path}: {e}"))?;
    emit_schema_command_output(export_schema_type_json_schema(&schema, path.file_stem().and_then(|s| s.to_str()), None)?, out_path)
  }
  #[cfg(not(feature = "json"))]
  Err(((schema_path, out_path), "`cordis schema --schema` requires the `json` feature".into()).1)
}
fn emit_manifest_json(subcmd: &str, val: &impl Serialize, pretty: bool) -> Result<CommandOutput, String> {
  #[cfg(feature = "json")]
  {
    let _ = subcmd;
    (if pretty { serde_json::to_string_pretty(val) } else { serde_json::to_string(val) }).map(CommandOutput::Payload).map_err(|e| e.to_string())
  }
  #[cfg(not(feature = "json"))]
  {
    let _ = (val, pretty);
    Err(format!("`cordis manifest {subcmd} --json` requires the `json` feature"))
  }
}
pub fn run_manifest_output(action: &ManifestAction) -> Result<CommandOutput, String> {
  match action {
    ManifestAction::Compile { input_path, out_path } => {
      let (ip, m) = (Path::new(input_path), load_wasm_manifest_file(Path::new(input_path))?);
      let b = encode_postcard(&m).map_err(|e| format!("encode manifest: {e}"))?;
      let op = out_path.as_ref().map_or_else(|| default_manifest_output_path(ip), PathBuf::from);
      write_file_atomic(&op, &b, "manifest")?;
      Ok(CommandOutput::Status(format!("Compiled WASM manifest\nInput   : {}\nOutput  : {}\nPlugin  : {}\nSize    : {} bytes", ip.display(), op.display(), m.name, b.len())))
    }
    ManifestAction::Inspect { path, json } => {
      let m = load_wasm_manifest_file(Path::new(path))?;
      if *json { emit_manifest_json("inspect", &m, true) } else { Ok(CommandOutput::Payload(format!("Manifest: {path}\nName    : {}\nInject  : {:?}", m.name, m.inject))) }
    }
    ManifestAction::Validate { path, json } => {
      let m = load_wasm_manifest_file(Path::new(path))?;
      if !*json {
        return Ok(CommandOutput::Status(format!("OK: valid WASM manifest {path} ({})", m.name)));
      }
      #[cfg(feature = "json")]
      return emit_manifest_json("validate", &serde_json::json!({ "path": path, "name": m.name, "valid": true }), false);
      #[cfg(not(feature = "json"))]
      emit_manifest_json("validate", &(), false)
    }
  }
}
enum DeclCheckEvent<'a> {
  Disabled(&'a str),
  Wasm(Option<&'a str>, &'a str, &'a ConfigValue),
  Service(&'a str, String, Option<crate::config::BuiltinServiceFeature>),
  Intercept(&'a str, &'static str, String),
}
fn validate_decl_plugins(value: &ConfigValue, mut on_event: impl FnMut(DeclCheckEvent<'_>)) {
  let mut entries = Vec::new();
  collect_plugins(value, &mut entries);
  for (id, name, decl, disabled) in entries {
    if disabled {
      on_event(DeclCheckEvent::Disabled(name));
    } else if !name.starts_with("@cordisjs/") {
      on_event(DeclCheckEvent::Wasm(id, name, decl));
    } else {
      _ = validate_builtin_service_config(name, decl.get("config").unwrap_or(&ConfigValue::Null))
        .inspect_err(|e| on_event(DeclCheckEvent::Service(name, e.clone(), builtin_service_feature(name).filter(|c| !c.enabled))));
      _ = crate::include::parse_decl_intercepts(decl).inspect_err(|(code, msg)| on_event(DeclCheckEvent::Intercept(name, code, msg.clone())));
    }
  }
}
fn check_config_value(value: &ConfigValue, cfg_path: &str, diags: &mut Vec<CheckDiagnostic>) {
  _ = extract_plugin_builds(value).inspect_err(|e| diags.push(fdiag("invalid_config", cfg_path, e.to_string())));
  validate_decl_plugins(value, |ev| match ev {
    DeclCheckEvent::Disabled(name) => {
      _ = cordis_package_wasm::find_forbidden_native_extension(name).map(|_| validate_wasm_plugin_path(name).inspect_err(|e| diags.push(fdiag("plugin_policy", name, e.to_string()))))
    }
    DeclCheckEvent::Wasm(_, name, decl) => {
      _ = validate_wasm_plugin_path(name).inspect_err(|e| diags.push(fdiag("plugin_policy", name, e.to_string())));
      validate_wasm_decl_entry(name, decl, |kind, msg| diags.push(fdiag(kind, name, msg)));
    }
    DeclCheckEvent::Service(name, err, disabled_cap) => diags.push(fdiag(if disabled_cap.is_some() { "feature_disabled" } else { "invalid_config" }, name, format!("{name}: {err}"))),
    DeclCheckEvent::Intercept(name, code, msg) => diags.push(fdiag(if code == "FEATURE_DISABLED" { "feature_disabled" } else { "invalid_config" }, name, msg)),
  });
}
fn build_env_doctor_check(result: Result<&CliEnvResult, &EnvError>) -> DoctorCheck {
  use CheckStatus::*;
  let (st, msg) = match result {
    Err(e) => (Fail, format!("failed to load .env files: {e}")),
    Ok(r) if r.disabled => (Pass, format!("mode={}, .env loading disabled (--no-env)", r.mode)),
    Ok(r) => {
      let (fs, w) = (loaded_env_files(&r.loaded), r.loaded.diagnostics.len());
      if fs.is_empty() {
        (Pass, format!("mode={}, no .env files found", r.mode))
      } else {
        (if w > 0 { Warn } else { Pass }, format!("mode={}, loaded {} file(s) ({}){}", r.mode, fs.len(), fs.join(", "), if w > 0 { format!(" with {w} parse warning(s)") } else { String::new() }))
      }
    }
  };
  dcheck("env", st, msg)
}
fn diff_resolved_configs(active: &ResolvedConfig, target: &ResolvedConfig, key: Option<&str>, reveal: bool, show_origins: bool) -> Result<ConfigValue, String> {
  let (red_a, red_b) = (redact_config_value(&active.value, reveal), redact_config_value(&target.value, reveal));
  let (leaves_a, leaves_b) = match (key, collect_leaves_for_key(&red_a, key), collect_leaves_for_key(&red_b, key)) {
    (Some(k), None, None) => return Err(format!("config key `{k}` not found")),
    (_, a, b) => (a.unwrap_or_default(), b.unwrap_or_default()),
  };
  let (map_a, map_b): (FxHashMap<&str, &DiffLeaf<'_>>, FxHashMap<&str, &DiffLeaf<'_>>) = (leaves_a.iter().map(|l| (l.0.as_str(), l)).collect(), leaves_b.iter().map(|l| (l.0.as_str(), l)).collect());
  let file_orig = |res: &ResolvedConfig, l: &DiffLeaf<'_>| ConfigValue::String(res.file_origins.get(&l.1).map_or("base", String::as_str).into());
  let add_env = |f: &mut cordis_spec::value::ConfigObject, k: &str, res: &ResolvedConfig, l: &DiffLeaf<'_>| {
    res.env_origins.get(&l.1).into_iter().for_each(|e| f.insert(k, ConfigValue::String(e.clone())));
  };
  let format_side = |res: &ResolvedConfig, leaf: &DiffLeaf<'_>| {
    let true = show_origins else { return leaf.2.clone() };
    let mut f = cordis_spec::value::ConfigObject::with_capacity(3);
    _ = (f.insert("value", leaf.2.clone()), f.insert("origin", file_orig(res, leaf)), add_env(&mut f, "env_origin", res, leaf));
    ConfigValue::Object(f)
  };
  let (mut added, mut removed, mut changed) = (cordis_spec::value::ConfigObject::new(), cordis_spec::value::ConfigObject::new(), cordis_spec::value::ConfigObject::new());
  for lb in &leaves_b {
    match map_a.get(lb.0.as_str()) {
      None => added.insert(lb.0.clone(), format_side(target, lb)),
      Some(la) if la.2 != lb.2 => {
        let mut f = cordis_spec::value::ConfigObject::with_capacity(if show_origins { 6 } else { 2 });
        _ = (f.insert("from", la.2.clone()), f.insert("to", lb.2.clone()));
        show_origins.then(|| {
          _ = (f.insert("from_origin", file_orig(active, la)), f.insert("to_origin", file_orig(target, lb)));
          _ = (add_env(&mut f, "from_env_origin", active, la), add_env(&mut f, "to_env_origin", target, lb));
        });
        changed.insert(lb.0.clone(), ConfigValue::Object(f));
      }
      Some(_) => {}
    }
  }
  leaves_a.iter().filter(|la| !map_b.contains_key(la.0.as_str())).for_each(|la| removed.insert(la.0.clone(), format_side(active, la)));
  Ok(ConfigValue::object(vec![
    ("from_mode".into(), active.mode.clone().into()),
    ("to_mode".into(), target.mode.clone().into()),
    ("added".into(), added.into()),
    ("removed".into(), removed.into()),
    ("changed".into(), changed.into()),
  ]))
}
fn encode_config_output(val: &ConfigValue, fmt: ConfigFormat) -> Result<ConfigOutput, String> {
  match fmt {
    ConfigFormat::Yaml => Ok(ConfigOutput::Text(dump_yaml(val))),
    ConfigFormat::Json => {
      #[cfg(feature = "json")]
      return Ok(ConfigOutput::Text(dump_json(val)));
      #[cfg(not(feature = "json"))]
      Err("`--format json` requires the `json` feature".into())
    }
    ConfigFormat::Postcard => encode_postcard(val).map(ConfigOutput::Binary).map_err(|e| e.to_string()),
  }
}
fn build_info_report(o: &InfoOptions, env_res: Option<&CliEnvResult>, penv: &BTreeMap<String, String>) -> InfoReport {
  let (mut mode, env_files_loaded) = match env_res {
    Some(r) => (r.mode.clone(), loaded_env_files(&r.loaded)),
    None => (resolve_effective_mode(&o.env, penv), Vec::new()),
  };
  let resolved = env_res.and_then(|er| resolve_config_sync(Path::new(&o.config_path), er, o.env.env_prefix.as_deref(), &o.config_overrides).ok());
  if o.env.mode.is_none()
    && let Some(m) = resolved.as_ref().and_then(|r| lookup_config_key(&r.value, "mode")).and_then(ConfigValue::as_str).map(str::trim).filter(|s| !s.is_empty())
  {
    mode = m.to_owned();
  }
  let cfg_lvl = resolved.as_ref().and_then(|res| ["log_level", "logLevel", "logger.level"].into_iter().find_map(|k| lookup_config_key(&res.value, k)).and_then(ConfigValue::as_str).map(str::to_owned));
  let log_level = o.log_level.clone().or(cfg_lvl).unwrap_or_else(|| "info".into());
  InfoReport { version: CORDIS_VERSION.into(), config_path: o.config_path.clone(), mode, log_level, wasm_policy: WASM_POLICY_STATUS.into(), features: compiled_features(), env_files_loaded }
}
type ConfigLoadResult = Result<(ConfigValue, Option<String>, Vec<YamlError>), (bool, String)>;
fn run_check_or_doctor_load(path: &Path, ps: &str, env_res: Result<&CliEnvResult, &EnvError>, env_prefix: Option<&str>, cli_overrides: &[(String, String)]) -> ConfigLoadResult {
  if let Ok(er) = env_res {
    resolve_config_sync(path, er, env_prefix, cli_overrides).map(|r| (r.value, Some(r.mode), Vec::new())).map_err(|e| (false, e))
  } else {
    let raw = read_bounded_string(path, MAX_CONFIG_FILE_BYTES).map_err(|e| (e.kind() == std::io::ErrorKind::NotFound, format!("read {ps}: {e}")))?;
    let doc = parse_yaml(&raw);
    Ok((doc.value, None, doc.errors))
  }
}
#[cfg(feature = "json")]
fn emit_schema_command_output(schema: String, out_path: Option<&str>) -> Result<CommandOutput, String> {
  let Some(p) = out_path else { return Ok(CommandOutput::Payload(schema)) };
  write_file_atomic(Path::new(p), schema.as_bytes(), "schema")?;
  Ok(CommandOutput::Status(format!("Wrote JSON Schema to {p} ({} bytes)", schema.len())))
}

mod doctor;
pub use doctor::run_doctor;

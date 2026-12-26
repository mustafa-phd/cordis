use crate::cli::{CheckOptions, ConfigFormat, ConfigOptions, DoctorOptions, GraphFormat, InfoOptions, ManifestAction, SignWasmOptions};
#[cfg(feature = "json")]
use crate::config::ConfigValueJson;
use crate::config::{DiffLeafRef, ResolvedConfig, builtin_service_feature, compiled_features, extract_plugin_builds, lookup_config_key, lookup_config_key_with_paths, resolve_config_sync};
use crate::env::{CliEnvResult, EnvError, EnvLoadOptions, EnvValueSource, LoadedEnv, is_sensitive_key, load_cli_env_for_config, resolve_effective_mode};
use crate::runtime::validate_builtin_service_config;
use crate::signing::{PluginBuildConfig, load_trust_store_from_paths_with_fallback, run_sign_wasm, validate_wasm_plugin_path, write_file_atomic};
#[cfg(feature = "json")]
use crate::wasm_host::builtin_config_schema;
use crate::wasm_host::{load_confined_sidecar_manifest, load_wasm_manifest_file};
#[cfg(feature = "json")]
use crate::yaml::dump_json;
use crate::yaml::{YamlError, dump_yaml, parse_yaml, validate_mode_name};
use crate::{
  CANONICAL_WASI_CLOUD_WIT_FILES, CANONICAL_WASI_CLOUD_WORLD_WIT, CANONICAL_WASI_HTTP_PROXY_WIT, CANONICAL_WASI_HTTP_WIT_FILES, CORDIS_PLUGIN_WIT_V1_0_0, CORDIS_VERSION, DEFAULT_SECRET_KEY_PATH,
  GROUP_NAME, MAX_CONFIG_FILE_BYTES, MAX_WASM_FILE_BYTES, REDACTED_VALUE, SUPPORTED_WIT_WORLDS, WASM_POLICY_STATUS, encode_postcard, read_bounded_bytes, read_bounded_string,
};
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

pub_structs! {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct CheckDiagnostic { kind: &'static str, severity: CheckStatus, path: Option<String>, message: String }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct CheckReport { config_path: String, mode: String, diagnostics: Vec<CheckDiagnostic> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct DoctorCheck {
    name: String,
    status: CheckStatus,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix_command: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    fixable: bool,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct DoctorFixAction { check: String, status: DoctorFixStatus, command: String, message: String }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct DoctorReport {
    config_path: String,
    checks: Vec<DoctorCheck>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fixes: Vec<DoctorFixAction>,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct InfoReport { version: String, config_path: String, mode: String, log_level: String, wasm_policy: String, features: Vec<String>, env_files_loaded: Vec<String> }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
  pub struct DependencyGraphSnapshot { nodes: Vec<String>, edges: Vec<(String, String)> }
}
pub fn resolve_wit_contract(version: &str) -> Result<(&'static str, &'static str), String> {
  let t = version.trim();
  match t.strip_prefix(['v', 'V']).unwrap_or(t) {
    "1.0.0" | "1.0" => Ok(("1.0.0", CORDIS_PLUGIN_WIT_V1_0_0)),
    o => Err(format!("unsupported WIT version {o:?} (supported: 1.0.0)")),
  }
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorFixStatus {
  Planned,
  Applied,
  Failed,
}
impl DoctorFixStatus {
  const fn tag(self) -> &'static str {
    match self {
      Self::Planned => "PLANNED",
      Self::Applied => "FIXED",
      Self::Failed => "FAILED",
    }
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
impl CheckReport {
  pub fn is_ok(&self) -> bool {
    !self.diagnostics.iter().any(|d| d.severity == CheckStatus::Fail)
  }
}
impl DoctorReport {
  pub fn has_failures(&self) -> bool {
    self.checks.iter().any(|c| c.status == CheckStatus::Fail)
  }
  fn counts(&self) -> (usize, usize, usize) {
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandOutput {
  Payload(String),
  Status(String),
}
impl CommandOutput {
  pub fn into_text(self) -> String {
    match self {
      Self::Payload(s) | Self::Status(s) => s,
    }
  }
}
pub fn check_yaml_content(content: &str, cfg_path: &str, mode: &str) -> CheckReport {
  let doc = parse_yaml(content);
  let mut diags: Vec<_> = doc.errors.iter().map(|e| fdiag("yaml_syntax", cfg_path, &e.message)).collect();
  check_config_value(&doc.value, cfg_path, &mut diags);
  CheckReport { config_path: cfg_path.into(), mode: mode.into(), diagnostics: diags }
}
#[inline]
fn push_quoted_escaped(out: &mut String, s: &str, escape_backslash: bool) {
  let (b, mut lit) = (s.as_bytes(), 0);
  for (i, &c) in b.iter().enumerate() {
    let esc = match c {
      b'"' => "\\\"",
      b'\\' if escape_backslash => "\\\\",
      _ => continue,
    };
    if lit < i {
      out.push_str(&s[lit..i]);
    }
    out.push_str(esc);
    lit = i + 1;
  }
  if lit < b.len() {
    out.push_str(&s[lit..]);
  }
}

#[inline]
fn push_mermaid_node(out: &mut String, id: &str) {
  if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
    out.push_str(id);
    return;
  }
  out.push('"');
  push_quoted_escaped(out, id, true);
  out.push('"');
}

pub fn format_dependency_graph(s: &DependencyGraphSnapshot, fmt: GraphFormat) -> Result<ConfigOutput, String> {
  if matches!(fmt, GraphFormat::Postcard) {
    return cordis_integrity::codec::encode_postcard(s).map(ConfigOutput::Binary).map_err(|e| e.to_string());
  }
  let mut o = String::with_capacity(64 + s.nodes.len() * 32 + s.edges.len() * 48);
  if matches!(fmt, GraphFormat::Dot) {
    o.push_str("digraph cordis {\n");
    for n in &s.nodes {
      o.push_str("  \"");
      push_quoted_escaped(&mut o, n, false);
      o.push_str("\";\n");
    }
    for (a, b) in &s.edges {
      o.push_str("  \"");
      push_quoted_escaped(&mut o, a, false);
      o.push_str("\" -> \"");
      push_quoted_escaped(&mut o, b, false);
      o.push_str("\";\n");
    }
    o.push_str("}\n");
  } else {
    o.push_str("graph TD\n");
    let mut connected: FxHashSet<&str> = FxHashSet::with_capacity_and_hasher(s.nodes.len(), Default::default());
    for (a, b) in &s.edges {
      connected.insert(a.as_str());
      connected.insert(b.as_str());
    }
    for n in &s.nodes {
      if !connected.contains(n.as_str()) {
        o.push_str("  ");
        push_mermaid_node(&mut o, n);
        o.push('\n');
      }
    }
    for (a, b) in &s.edges {
      o.push_str("  ");
      push_mermaid_node(&mut o, a);
      o.push_str(" --> ");
      push_mermaid_node(&mut o, b);
      o.push('\n');
    }
  }
  Ok(ConfigOutput::Text(o))
}
pub fn format_check_report(r: &CheckReport) -> String {
  if r.diagnostics.is_empty() {
    return format!("OK: {} (mode: {})", r.config_path, r.mode);
  }
  let mut o = String::with_capacity(64 + r.config_path.len() + r.mode.len() + r.diagnostics.len() * 64);
  let _ = writeln!(o, "Check report for {} (mode: {})", r.config_path, r.mode);
  for d in &r.diagnostics {
    match d.path.as_deref() {
      Some(p) => _ = writeln!(o, "  {} [{p}]: {}", d.severity.tag(), d.message),
      None => _ = writeln!(o, "  {}: {}", d.severity.tag(), d.message),
    }
  }
  o
}
pub fn format_doctor_report(r: &DoctorReport) -> String {
  let mut o = String::with_capacity(96 + r.config_path.len() + r.checks.len() * 96 + r.fixes.len() * 80);
  let _ = writeln!(o, "Cordis Doctor ({})", r.config_path);
  for c in &r.checks {
    let _ = writeln!(o, "  [{}] {}: {}", c.status.tag(), c.name, c.message);
    if c.status != CheckStatus::Pass {
      if let Some(ref hint) = c.fix_hint {
        let _ = writeln!(o, "    hint: {hint}");
      }
      if let Some(ref cmd) = c.fix_command {
        let suffix = if c.fixable { " (auto-fixable with --fix)" } else { "" };
        let _ = writeln!(o, "    fix : {cmd}{suffix}");
      }
    }
  }
  if !r.fixes.is_empty() {
    o.push_str(if r.fixes.iter().all(|f| f.status == DoctorFixStatus::Planned) { "Planned fixes (dry-run):\n" } else { "Fixes:\n" });
    for f in &r.fixes {
      let _ = writeln!(o, "  [{}] {}: {} (`{}`)", f.status.tag(), f.check, f.message, f.command);
    }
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
/// Serializes any [`SchemaType`] (including custom plugin schemas) as a
/// pretty-printed JSON Schema Draft 2020-12 document.
#[cfg(feature = "json")]
pub fn export_schema_type_json_schema(schema: &SchemaType, title: Option<&str>, description: Option<&str>) -> Result<String, String> {
  let doc = schema.to_json_schema(title, description);
  let mut out = serde_json::to_string_pretty(&ConfigValueJson(&doc)).map_err(|e| e.to_string())?;
  out.push('\n');
  Ok(out)
}
#[cfg(feature = "json")]
pub fn export_config_json_schema(service: Option<&str>) -> Result<String, String> {
  let (schema, title, description) = builtin_config_schema(service)?;
  export_schema_type_json_schema(schema, Some(title), Some(description))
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
pub fn run_check(o: &CheckOptions, penv: Option<&BTreeMap<String, String>>) -> CheckReport {
  let mut owned = None;
  let env = resolve_penv(penv, &mut owned);
  let (path, ps) = (Path::new(&o.path), o.path.clone());
  let (mut mode, mut diags) = (resolve_effective_mode(&o.env, env), Vec::new());
  let env_res = load_cli_env_for_config(&ps, &o.env, Some(env));
  match &env_res {
    Ok(r) => mode = r.mode.clone(),
    Err(e) => diags.push(fdiag("env_error", &ps, e.to_string())),
  }
  if !path.exists() {
    diags.push(fdiag("missing_file", &ps, format!("config file not found: {ps}")));
    return CheckReport { config_path: ps, mode, diagnostics: diags };
  }
  let wasm_paths = match run_check_or_doctor_load(path, &ps, env_res.as_ref(), o.env.env_prefix.as_deref(), &o.config_overrides) {
    Ok((val, _, errs)) => {
      diags.extend(errs.iter().map(|e| fdiag("yaml_syntax", &ps, &e.message)));
      check_config_value(&val, &ps, &mut diags);
      config_wasm_paths_from_value(&val)
    }
    Err((true, _)) => {
      diags.push(fdiag("missing_file", &ps, format!("config file not found: {ps}")));
      return CheckReport { config_path: ps, mode, diagnostics: diags };
    }
    Err((false, e)) => {
      diags.push(fdiag("config_error", &ps, e));
      Vec::new()
    }
  };
  let base = base_dir(path);
  for n in wasm_paths {
    let wp = resolve_rel(base, &n);
    if !wp.is_file() {
      diags.push(fdiag("missing_file", &n, format!("WASM plugin not found: {}", wp.display())));
    }
  }
  for ep in &o.extra_plugins {
    if let Err(e) = validate_wasm_plugin_path(ep) {
      diags.push(fdiag("plugin_policy", ep, e.to_string()));
    } else {
      let wp = resolve_rel(base, ep);
      if !wp.is_file() {
        diags.push(fdiag("missing_file", ep, format!("extra WASM plugin not found: {}", wp.display())));
      }
    }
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
    let diff_val = diff_resolved_configs(&active, &target, o.key.as_deref(), o.reveal, o.origins);
    return encode_config_output(&diff_val, o.format);
  }
  let red = redact_config_value(&active.value, o.reveal);
  if o.origins {
    let leaves = collect_leaves_for_key(&red, o.key.as_deref()).ok_or_else(|| format!("config key `{}` not found", o.key.as_deref().unwrap_or_default()))?;
    let entries: Vec<(String, ConfigValue)> = leaves
      .into_iter()
      .map(|leaf| {
        let origin = active.env_origins.get(&leaf.positional_path).or_else(|| active.file_origins.get(&leaf.positional_path)).map_or("base", String::as_str).to_owned();
        (leaf.path, ConfigValue::object(vec![("value".into(), leaf.value.clone()), ("origin".into(), ConfigValue::String(origin))]))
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
pub fn run_doctor(o: &DoctorOptions, penv_opt: Option<&BTreeMap<String, String>>, base_opt: Option<&Path>) -> DoctorReport {
  let mut owned = None;
  let penv = resolve_penv(penv_opt, &mut owned);
  let cfg_path = Path::new(&o.path);
  let base = base_opt.unwrap_or_else(|| base_dir(cfg_path));
  let (mut report, planned, merged_env) = run_doctor_pass(o, penv, base, base_opt, o.fix);
  if !o.fix || planned.is_empty() {
    return report;
  }
  if o.dry_run {
    report.fixes = planned
      .into_iter()
      .map(|p| {
        let message = p.plan_message();
        DoctorFixAction { check: p.check, status: DoctorFixStatus::Planned, command: p.command, message }
      })
      .collect();
    return report;
  }
  let fix_env = merged_env.as_ref().unwrap_or(penv);
  let actions = execute_doctor_fixes(planned, base, fix_env, o.target.as_deref());
  let (mut refreshed, _, _) = run_doctor_pass(o, penv, base, base_opt, false);
  refreshed.fixes = actions;
  refreshed
}

struct PlannedDoctorFix {
  check: String,
  command: String,
  kind: DoctorFixKind,
}

enum DoctorFixKind {
  #[cfg(feature = "builder")]
  InstallRustTarget {
    src: PathBuf,
    target: String,
  },
  #[cfg(feature = "builder")]
  BuildPlugin {
    plugin_id: String,
    cfg: Box<PluginBuildConfig>,
  },
  SignPlugin {
    wasm_path: PathBuf,
    sign_key_path: PathBuf,
    plugin_name: Option<String>,
  },
}

impl PlannedDoctorFix {
  fn plan_message(&self) -> String {
    match &self.kind {
      #[cfg(feature = "builder")]
      DoctorFixKind::InstallRustTarget { target, .. } => format!("would install Rust target `{target}`"),
      #[cfg(feature = "builder")]
      DoctorFixKind::BuildPlugin { plugin_id, cfg } => format!("would build WASM plugin `{plugin_id}` -> `{}`", cfg.output),
      DoctorFixKind::SignPlugin { wasm_path, sign_key_path, .. } => format!("would sign `{}` using `{}`", wasm_path.display(), sign_key_path.display()),
    }
  }
}

fn execute_doctor_fixes(planned: Vec<PlannedDoctorFix>, base: &Path, penv: &BTreeMap<String, String>, target: Option<&str>) -> Vec<DoctorFixAction> {
  #[cfg(feature = "builder")]
  if planned.iter().any(|p| matches!(p.kind, DoctorFixKind::BuildPlugin { .. })) {
    let run_with_rt = |planned: Vec<PlannedDoctorFix>, base: &Path, penv: &BTreeMap<String, String>, target: Option<&str>| -> Vec<DoctorFixAction> {
      let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => Ok(rt),
        Err(e) => Err(format!("tokio runtime: {e}")),
      };
      planned.into_iter().map(|p| execute_doctor_fix(p, base, penv, target, rt.as_ref().ok(), rt.as_ref().err().map(String::as_str))).collect()
    };
    if tokio::runtime::Handle::try_current().is_ok() {
      let (base_owned, penv_owned, target_owned) = (base.to_path_buf(), penv.clone(), target.map(str::to_owned));
      return std::thread::Builder::new()
        .name("cordis-doctor-fix".into())
        .spawn(move || run_with_rt(planned, &base_owned, &penv_owned, target_owned.as_deref()))
        .and_then(|h| h.join().map_err(|_| std::io::Error::other("doctor fix thread panicked")))
        .unwrap_or_else(|e| vec![DoctorFixAction { check: "doctor-fix".into(), status: DoctorFixStatus::Failed, command: String::new(), message: e.to_string() }]);
    }
    return run_with_rt(planned, base, penv, target);
  }
  planned.into_iter().map(|p| execute_doctor_fix(p, base, penv, target, None, None)).collect()
}

fn execute_doctor_fix(
  fix: PlannedDoctorFix, base: &Path, penv: &BTreeMap<String, String>, target: Option<&str>, #[cfg(feature = "builder")] rt: Option<&tokio::runtime::Runtime>,
  #[cfg(not(feature = "builder"))] _rt: Option<&()>, rt_err: Option<&str>,
) -> DoctorFixAction {
  #[cfg(not(feature = "builder"))]
  let _ = (base, penv, target, rt_err);
  let res = match fix.kind {
    #[cfg(feature = "builder")]
    DoctorFixKind::InstallRustTarget { src, target } => crate::builder::install_rust_wasm_target(&src, penv, &target),
    #[cfg(feature = "builder")]
    DoctorFixKind::BuildPlugin { cfg, .. } => match rt {
      Some(rt) => rt.block_on(crate::builder::build_plugin_for_doctor_async(base, &cfg, target, penv)),
      None => Err(rt_err.unwrap_or("tokio runtime unavailable").to_owned()),
    },
    DoctorFixKind::SignPlugin { wasm_path, sign_key_path, plugin_name } => {
      let opts =
        SignWasmOptions { wasm_path: wasm_path.to_string_lossy().into_owned(), secret_key_path: sign_key_path.to_string_lossy().into_owned(), out_path: None, plugin_name, manifest_path: None };
      run_sign_wasm(&opts).map(|out| format!("signed {} -> {}", out.wasm_path.display(), out.signature_path.display()))
    }
  };
  let (status, message) = match res {
    Ok(m) => (DoctorFixStatus::Applied, m),
    Err(m) => (DoctorFixStatus::Failed, m),
  };
  DoctorFixAction { check: fix.check, status, command: fix.command, message }
}

fn run_doctor_pass(
  o: &DoctorOptions, penv: &BTreeMap<String, String>, base: &Path, base_opt: Option<&Path>, collect_fixes: bool,
) -> (DoctorReport, Vec<PlannedDoctorFix>, Option<BTreeMap<String, String>>) {
  use CheckStatus::*;
  let cfg_path = Path::new(&o.path);
  let (env_opts, extra, keys, unsigned, cli_overrides, target) = (&o.env, &o.extra_plugins, &o.trust_keys, o.allow_unsigned_wasm, &o.config_overrides, o.target.as_deref());
  let cs = cfg_path.to_string_lossy().into_owned();
  let env_res = load_cli_env_for_config(&cs, env_opts, Some(penv));
  let enabled_feats = compiled_features();
  let disabled_feats = crate::config::disabled_optional_features();
  let features_check = if disabled_feats.is_empty() {
    dcheck("features", Pass, format!("compiled features: {}", enabled_feats.join(", ")))
  } else {
    dcheck_with_fix(
      "features",
      Warn,
      format!("compiled features: {} (disabled: {}; rebuild with `--features full-services` for all built-in services and HMR)", enabled_feats.join(", "), disabled_feats.join(", ")),
      Some("Rebuild cordis-cli with all built-in services and HMR enabled".into()),
      Some("cargo build -p cordis-cli --features full-services".into()),
      false,
    )
  };
  let mut checks = vec![build_env_doctor_check(env_res.as_ref()), features_check];
  let mut planned = Vec::new();
  let mut wasm_paths: Vec<(Option<String>, String)> = extra.iter().cloned().map(|p| (None, p)).collect();
  let mut resolved_value: Option<ConfigValue> = None;
  match run_check_or_doctor_load(cfg_path, &cs, env_res.as_ref(), env_opts.env_prefix.as_deref(), cli_overrides) {
    Ok((_, None, errs)) if !errs.is_empty() => checks.push(dcheck("config", Fail, crate::yaml::format_yaml_errors(&cs, &errs))),
    Ok((val, mode_opt, _)) => {
      checks.push(dcheck("config", Pass, mode_opt.map_or_else(|| format!("parsed {cs}"), |m| format!("resolved {cs} (mode={m})"))));
      let mut decl_entries = Vec::new();
      collect_plugins(&val, &mut decl_entries);
      for (_, name, decl, disabled) in decl_entries {
        if !disabled {
          if !name.starts_with("@cordisjs/") {
            validate_wasm_decl_entry(name, decl, |_, msg| checks.push(dcheck(&format!("manifest:{name}"), Fail, msg)));
          } else if let Err((_, msg)) = crate::include::parse_decl_intercepts(decl) {
            checks.push(dcheck(&format!("manifest:{name}"), Fail, msg));
          }
        }
      }
      wasm_paths.extend(config_wasm_entries_from_value(&val));
      resolved_value = Some(val);
    }
    Err((missing_file, e)) => {
      let msg = if env_res.is_ok() { e } else { format!("config unreadable ({cs}): {e}") };
      if missing_file || !cfg_path.exists() {
        checks.push(dcheck_with_fix("config", Fail, msg, Some("Initialize a Cordis project configuration or pass an explicit config path".into()), Some("cordis init".into()), false));
      } else {
        checks.push(dcheck("config", Fail, msg));
      }
    }
  }
  let plugin_builds: Vec<PluginBuildConfig> = resolved_value.as_ref().and_then(|v| extract_plugin_builds(v).ok()).unwrap_or_default();
  #[cfg(feature = "builder")]
  if let Some(ref cfg_val) = resolved_value {
    let mut missing_targets = Vec::new();
    crate::builder::check_plugin_build_toolchains(cfg_val, base, penv, target, &mut checks, &mut missing_targets);
    if collect_fixes {
      let mut seen_targets = FxHashSet::default();
      for (check, src, target_triple) in missing_targets {
        if seen_targets.insert(target_triple.clone()) {
          planned.push(PlannedDoctorFix { check, command: format!("rustup target add {target_triple}"), kind: DoctorFixKind::InstallRustTarget { src, target: target_triple } });
        }
      }
    }
  }
  #[cfg(not(feature = "builder"))]
  let _ = target;
  let cwd_owned = std::env::current_dir().ok();
  let primary_trust_base = base_opt.or(cwd_owned.as_deref());
  let store = (!keys.is_empty())
    .then(|| load_trust_store_from_paths_with_fallback(keys, primary_trust_base, Some(base_dir(cfg_path))))
    .and_then(|r| r.map_err(|e| checks.push(dcheck("trust-store", Fail, e))).ok());
  for (decl_id, raw) in wasm_paths {
    let lbl = format!("plugin:{raw}");
    if let Err(e) = validate_wasm_plugin_path(&raw) {
      checks.push(dcheck(&lbl, Fail, e.to_string()));
      continue;
    }
    let p = resolve_rel(base, &raw);
    let matched_build = plugin_builds.iter().enumerate().find(|(_, b)| resolve_rel(base, &b.output) == p);
    let bytes = match read_bounded_bytes(&p, MAX_WASM_FILE_BYTES) {
      Ok(b) => b,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
        let msg = format!("missing file {}", p.display());
        if let Some((idx, build_cfg)) = matched_build {
          let pid = build_cfg.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map_or_else(|| format!("plugin-{idx}"), str::to_owned);
          let cmd = format!("cordis build {} --plugin {pid}", o.path);
          let fixable = cfg!(feature = "builder");
          checks.push(dcheck_with_fix(&lbl, Fail, msg, Some(format!("Build plugin `{pid}` to produce `{raw}`")), Some(cmd.clone()), fixable));
          #[cfg(feature = "builder")]
          if collect_fixes {
            planned.push(PlannedDoctorFix { check: lbl, command: cmd, kind: DoctorFixKind::BuildPlugin { plugin_id: pid, cfg: Box::new(build_cfg.clone()) } });
          }
        } else {
          checks.push(dcheck_with_fix(&lbl, Fail, msg, Some(format!("Provide the compiled WASM component at `{raw}` or configure a `source:` build entry in cordis.yml")), None, false));
        }
        continue;
      }
      Err(e) => {
        checks.push(dcheck(&lbl, Fail, format!("read WASM plugin {}: {e}", p.display())));
        continue;
      }
    };
    if let Err(e) = validate_wasm_component_header(Some(&p), &bytes) {
      checks.push(dcheck(&lbl, Fail, format!("invalid WASM component header: {e}")));
      continue;
    }
    if let Some(ref st) = store {
      let se = |e: &dyn std::fmt::Display| format!("signature verification failed: {e}");
      let sidecar = match load_confined_sidecar_manifest(&p, Some(base)) {
        Ok(s) => s,
        Err(e) => {
          checks.push(dcheck(&lbl, Fail, se(&e)));
          continue;
        }
      };
      let explicit_id = decl_id.as_deref().or_else(|| matched_build.and_then(|(_, b)| b.id.as_deref()));
      let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&p, None, sidecar.as_ref().map(|(_, m)| m), explicit_id);
      let has_sidecar_name = sidecar.as_ref().is_some_and(|(_, m)| !m.name.trim().is_empty());
      let file_stem = p.file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty());
      let name_arg = (!has_sidecar_name).then(|| expected_name.as_deref().filter(|n| Some(*n) != file_stem)).flatten().map_or_else(String::new, |n| format!(" --plugin-name {n}"));
      match crate::signing::verify_wasm_bytes_signature(st, &p, &bytes, None, sidecar.as_ref().map(|(_, m)| m), expected_name.as_deref()) {
        Ok(_) => checks.push(dcheck(&lbl, Pass, "valid WASM component and signature")),
        Err(crate::signing::WasmSigVerifyError::MissingSignature(err)) => {
          if let Some(sk_raw) = matched_build.and_then(|(_, b)| b.sign_key.as_deref()) {
            let cmd = format!("cordis sign-wasm {raw} --key {sk_raw}{name_arg}");
            checks.push(dcheck_with_fix(&lbl, Fail, se(&err), Some(format!("Sign `{raw}` with configured ML-DSA-65 secret key `{sk_raw}`")), Some(cmd.clone()), true));
            if collect_fixes {
              planned.push(PlannedDoctorFix { check: lbl, command: cmd, kind: DoctorFixKind::SignPlugin { wasm_path: p, sign_key_path: resolve_rel(base, sk_raw), plugin_name: expected_name } });
            }
          } else {
            checks.push(dcheck_with_fix(
              &lbl,
              Fail,
              se(&err),
              Some(format!("Sign `{raw}` with a trusted ML-DSA-65 secret key")),
              Some(format!("cordis sign-wasm {raw} --key {DEFAULT_SECRET_KEY_PATH}{name_arg}")),
              false,
            ));
          }
        }
        Err(e @ (crate::signing::WasmSigVerifyError::InvalidSignatureEnvelope(_) | crate::signing::WasmSigVerifyError::VerificationFailed(_))) => {
          checks.push(dcheck_with_fix(
            &lbl,
            Fail,
            se(&e.message()),
            Some(format!("Refusing to auto-re-sign `{raw}`: inspect artifact/manifest provenance for tampering or corruption before manually re-signing")),
            None,
            false,
          ));
        }
        Err(crate::signing::WasmSigVerifyError::SignatureIo(err)) => checks.push(dcheck(&lbl, Fail, se(&err))),
      }
    } else if unsigned {
      checks.push(dcheck(&lbl, Pass, "valid WASM component header (unsigned allowed)"));
    } else if !keys.is_empty() {
      checks.push(dcheck(&lbl, Fail, "trust store failed to load; cannot verify WASM signature under strict trust policy"));
    } else {
      checks.push(dcheck_with_fix(
        &lbl,
        Fail,
        "unsigned WASM plugin rejected under strict trust policy (pass --trust-key <path> or --allow-unsigned-wasm)",
        Some("Pass `--trust-key <path>` to verify signatures or `--allow-unsigned-wasm` for local development".into()),
        None,
        false,
      ));
    }
  }
  let merged_env = collect_fixes.then(|| env_res.as_ref().ok().map(|e| e.loaded.env.as_map().clone())).flatten();
  (DoctorReport { config_path: cs, checks, fixes: Vec::new() }, planned, merged_env)
}
pub fn build_dependency_graph_from_value(value: &ConfigValue) -> DependencyGraphSnapshot {
  let mut es = Vec::new();
  collect_plugins(value, &mut es);
  let mut seen: FxHashSet<&str> = FxHashSet::with_capacity_and_hasher(es.len() + 1, Default::default());
  seen.insert("root");
  let (mut nodes, mut edges) = (Vec::with_capacity(es.len() + 1), Vec::with_capacity(es.len()));
  nodes.push("root".to_owned());
  for (id, name, _, disabled) in es {
    if disabled {
      continue;
    }
    let l = id.unwrap_or(name);
    if seen.insert(l) {
      nodes.push(l.to_owned());
    }
    edges.push(("root".to_owned(), l.to_owned()));
  }
  DependencyGraphSnapshot { nodes, edges }
}
pub fn build_dependency_graph(path: &Path, env_opts: &EnvLoadOptions, penv: Option<&BTreeMap<String, String>>, cli_overrides: &[(String, String)]) -> Result<DependencyGraphSnapshot, String> {
  let ps = path.to_string_lossy().into_owned();
  let env_res = load_cli_env_for_config(&ps, env_opts, penv).map_err(|e| format!("failed to load .env files: {e}"))?;
  let resolved = resolve_config_sync(path, &env_res, env_opts.env_prefix.as_deref(), cli_overrides)?;
  Ok(build_dependency_graph_from_value(&resolved.value))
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
pub fn run_wit_for_world(version: &str, world: &str, out_path: Option<&str>) -> Result<String, String> {
  run_wit_for_world_output(version, world, out_path).map(CommandOutput::into_text)
}
pub fn run_schema_output(service: Option<&str>, out_path: Option<&str>) -> Result<CommandOutput, String> {
  #[cfg(feature = "json")]
  {
    emit_schema_command_output(export_config_json_schema(service)?, out_path)
  }
  #[cfg(not(feature = "json"))]
  {
    let _ = (service, out_path);
    Err("`cordis schema` requires the `json` feature".into())
  }
}
pub fn run_schema(service: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
  run_schema_output(service, out_path).map(CommandOutput::into_text)
}
#[cfg(feature = "json")]
pub fn run_schema_for_type(schema: &SchemaType, title: Option<&str>, description: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
  emit_schema_command_output(export_schema_type_json_schema(schema, title, description)?, out_path).map(CommandOutput::into_text)
}
pub fn run_schema_file_output(schema_path: &str, out_path: Option<&str>) -> Result<CommandOutput, String> {
  #[cfg(feature = "json")]
  {
    let path = Path::new(schema_path);
    let bytes = read_bounded_bytes(path, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read schema {schema_path}: {e}"))?;
    let schema: SchemaType = serde_json::from_slice(&bytes).map_err(|e| format!("invalid SchemaType JSON {schema_path}: {e}"))?;
    emit_schema_command_output(export_schema_type_json_schema(&schema, path.file_stem().and_then(|s| s.to_str()), None)?, out_path)
  }
  #[cfg(not(feature = "json"))]
  {
    let _ = (schema_path, out_path);
    Err("`cordis schema --schema` requires the `json` feature".into())
  }
}
pub fn run_schema_file(schema_path: &str, out_path: Option<&str>) -> Result<String, String> {
  run_schema_file_output(schema_path, out_path).map(CommandOutput::into_text)
}
pub fn run_manifest_output(action: &ManifestAction) -> Result<CommandOutput, String> {
  match action {
    ManifestAction::Compile { input_path, out_path } => {
      let ip = Path::new(input_path);
      let m = load_wasm_manifest_file(ip)?;
      let b = encode_postcard(&m).map_err(|e| format!("encode manifest: {e}"))?;
      let op = out_path.as_ref().map_or_else(|| default_manifest_output_path(ip), PathBuf::from);
      write_file_atomic(&op, &b, "manifest")?;
      Ok(CommandOutput::Status(format!("Compiled WASM manifest\nInput   : {}\nOutput  : {}\nPlugin  : {}\nSize    : {} bytes", ip.display(), op.display(), m.name, b.len())))
    }
    ManifestAction::Inspect { path, json } => {
      let m = load_wasm_manifest_file(Path::new(path))?;
      if *json {
        #[cfg(feature = "json")]
        return serde_json::to_string_pretty(&m).map(CommandOutput::Payload).map_err(|e| e.to_string());
        #[cfg(not(feature = "json"))]
        return Err("`cordis manifest inspect --json` requires the `json` feature".into());
      }
      Ok(CommandOutput::Payload(format!("Manifest: {path}\nName    : {}\nInject  : {:?}", m.name, m.inject)))
    }
    ManifestAction::Validate { path, json } => {
      let m = load_wasm_manifest_file(Path::new(path))?;
      if *json {
        #[cfg(feature = "json")]
        {
          #[derive(serde::Serialize)]
          struct ValidManifest<'a> {
            path: &'a str,
            name: &'a str,
            valid: bool,
          }
          return serde_json::to_string(&ValidManifest { path, name: &m.name, valid: true }).map(CommandOutput::Payload).map_err(|e| e.to_string());
        }
        #[cfg(not(feature = "json"))]
        return Err("`cordis manifest validate --json` requires the `json` feature".into());
      }
      Ok(CommandOutput::Status(format!("OK: valid WASM manifest {path} ({})", m.name)))
    }
  }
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

fn redact_config_value(v: &ConfigValue, reveal: bool) -> ConfigValue {
  if reveal {
    return v.clone();
  }
  match v {
    ConfigValue::Object(es) => {
      let mut obj = cordis_spec::value::ConfigObject::with_capacity(es.len());
      for (k, val) in es {
        obj.insert(k.clone(), if is_sensitive_key(k) { ConfigValue::String(REDACTED_VALUE.into()) } else { redact_config_value(val, false) });
      }
      ConfigValue::Object(obj)
    }
    ConfigValue::Array(xs) => ConfigValue::Array(xs.iter().map(|x| redact_config_value(x, false)).collect()),
    other => other.clone(),
  }
}

fn collect_plugins<'a>(v: &'a ConfigValue, out: &mut Vec<(Option<&'a str>, &'a str, &'a ConfigValue, bool)>) {
  const KEYS: &[&str] = &["plugins", "wasm_plugins", "wasmPlugins"];
  let _ = crate::wasm_host::walk_config_objects(v, KEYS, &mut |decl, es, disabled| {
    if let Some(n) = es.get("name").and_then(ConfigValue::as_str)
      && n != GROUP_NAME
    {
      out.push((es.get("id").and_then(ConfigValue::as_str), n, decl, disabled));
    }
    Ok::<(), std::convert::Infallible>(())
  });
}

fn validate_wasm_decl_entry(name: &str, decl: &ConfigValue, mut on_err: impl FnMut(&'static str, String)) {
  match crate::wasm_host::parse_decl_wasm_manifest(decl) {
    Ok(manifest) => {
      if let Some(ref schema) = manifest.config_schema
        && let Err(e) = crate::wasm_host::validate_decl_wasm_config(name, decl.get("config"), schema)
      {
        on_err("invalid_config", e.to_string());
      }
      if let Some(cfg) = decl.get("config")
        && let Err(e) = crate::wasm_host::config_value_to_wire(cfg)
      {
        on_err("invalid_config", e.to_string());
      }
    }
    Err(e) => on_err("invalid_config", e.to_string()),
  }
  if let Err(e) = crate::wasm_host::parse_decl_wasi_http_routes(decl) {
    on_err("invalid_config", e.to_string());
  }
  if let Err((code, msg)) = crate::include::parse_decl_intercepts(decl) {
    let kind = if code == "FEATURE_DISABLED" { "feature_disabled" } else { "invalid_config" };
    on_err(kind, msg);
  }
}

fn check_config_value(value: &ConfigValue, cfg_path: &str, diags: &mut Vec<CheckDiagnostic>) {
  if let Err(e) = extract_plugin_builds(value) {
    diags.push(fdiag("invalid_config", cfg_path, e.to_string()));
  }
  let mut entries = Vec::new();
  collect_plugins(value, &mut entries);
  for (_, name, decl, disabled) in entries {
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
      validate_wasm_decl_entry(name, decl, |kind, msg| diags.push(fdiag(kind, name, msg)));
    } else {
      if let Err(e) = validate_builtin_service_config(name, decl.get("config").unwrap_or(&ConfigValue::Null)) {
        let kind = if builtin_service_feature(name).is_some_and(|c| !c.enabled) { "feature_disabled" } else { "invalid_config" };
        diags.push(fdiag(kind, name, format!("{name}: {e}")));
      }
      if let Err((code, msg)) = crate::include::parse_decl_intercepts(decl) {
        let kind = if code == "FEATURE_DISABLED" { "feature_disabled" } else { "invalid_config" };
        diags.push(fdiag(kind, name, msg));
      }
    }
  }
}

fn loaded_env_files(loaded: &LoadedEnv) -> Vec<String> {
  let mut seen = std::collections::HashSet::new();
  let mut files = Vec::new();
  for src in loaded.sources.values() {
    if let EnvValueSource::File { file: p, .. } = src
      && seen.insert(p.as_str())
    {
      files.push(p.clone());
    }
  }
  files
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
        let warn = if w > 0 { format!(" with {w} parse warning(s)") } else { String::new() };
        let s = if w > 0 { Warn } else { Pass };
        (s, format!("mode={}, loaded {} file(s) ({}){warn}", r.mode, fs.len(), fs.join(", ")))
      }
    }
  };
  dcheck("env", st, msg)
}

fn config_wasm_paths_from_value(v: &ConfigValue) -> Vec<String> {
  config_wasm_entries_from_value(v).into_iter().map(|(_, n)| n).collect()
}

fn config_wasm_entries_from_value(v: &ConfigValue) -> Vec<(Option<String>, String)> {
  let mut es = Vec::new();
  collect_plugins(v, &mut es);
  es.into_iter().filter(|(_, _, _, disabled)| !disabled).filter(|(_, n, _, _)| is_wasm_path(n)).map(|(id, n, _, _)| (id.map(String::from), String::from(n))).collect()
}

fn collect_leaves_for_key<'a>(v: &'a ConfigValue, key: Option<&str>) -> Option<Vec<DiffLeafRef<'a>>> {
  let mut leaves = Vec::new();
  match key {
    Some(k) => {
      let (val, sem, mut pos) = lookup_config_key_with_paths(v, k)?;
      crate::config::collect_diff_leaf_refs(val, &sem, &mut pos, &mut leaves);
    }
    None => crate::config::collect_diff_leaf_refs(v, "", &mut Vec::new(), &mut leaves),
  }
  Some(leaves)
}

fn diff_resolved_configs(active: &ResolvedConfig, target: &ResolvedConfig, key: Option<&str>, reveal: bool, show_origins: bool) -> ConfigValue {
  let (red_a, red_b) = (redact_config_value(&active.value, reveal), redact_config_value(&target.value, reveal));
  let (leaves_a, leaves_b) = (collect_leaves_for_key(&red_a, key).unwrap_or_default(), collect_leaves_for_key(&red_b, key).unwrap_or_default());
  let map_a: FxHashMap<&str, &DiffLeafRef<'_>> = leaves_a.iter().map(|l| (l.path.as_str(), l)).collect();
  let map_b: FxHashMap<&str, &DiffLeafRef<'_>> = leaves_b.iter().map(|l| (l.path.as_str(), l)).collect();
  let format_side = |res: &ResolvedConfig, leaf: &DiffLeafRef<'_>| {
    if !show_origins {
      return leaf.value.clone();
    }
    let mut f = cordis_spec::value::ConfigObject::with_capacity(3);
    f.insert("value", leaf.value.clone());
    f.insert("origin", ConfigValue::String(res.file_origins.get(&leaf.positional_path).map_or("base", String::as_str).into()));
    if let Some(e) = res.env_origins.get(&leaf.positional_path) {
      f.insert("env_origin", ConfigValue::String(e.clone()));
    }
    ConfigValue::Object(f)
  };
  let (mut added, mut removed, mut changed) = (cordis_spec::value::ConfigObject::new(), cordis_spec::value::ConfigObject::new(), cordis_spec::value::ConfigObject::new());
  for lb in &leaves_b {
    match map_a.get(lb.path.as_str()) {
      None => {
        added.insert(lb.path.clone(), format_side(target, lb));
      }
      Some(la) if la.value != lb.value => {
        let mut f = cordis_spec::value::ConfigObject::with_capacity(if show_origins { 6 } else { 2 });
        f.insert("from", la.value.clone());
        f.insert("to", lb.value.clone());
        if show_origins {
          f.insert("from_origin", ConfigValue::String(active.file_origins.get(&la.positional_path).map_or("base", String::as_str).into()));
          f.insert("to_origin", ConfigValue::String(target.file_origins.get(&lb.positional_path).map_or("base", String::as_str).into()));
          if let Some(ea) = active.env_origins.get(&la.positional_path) {
            f.insert("from_env_origin", ConfigValue::String(ea.clone()));
          }
          if let Some(eb) = target.env_origins.get(&lb.positional_path) {
            f.insert("to_env_origin", ConfigValue::String(eb.clone()));
          }
        }
        changed.insert(lb.path.clone(), ConfigValue::Object(f));
      }
      Some(_) => {}
    }
  }
  for la in &leaves_a {
    if !map_b.contains_key(la.path.as_str()) {
      removed.insert(la.path.clone(), format_side(active, la));
    }
  }
  ConfigValue::object(vec![
    ("from_mode".into(), ConfigValue::String(active.mode.clone())),
    ("to_mode".into(), ConfigValue::String(target.mode.clone())),
    ("added".into(), ConfigValue::Object(added)),
    ("removed".into(), ConfigValue::Object(removed)),
    ("changed".into(), ConfigValue::Object(changed)),
  ])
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
    ConfigFormat::Postcard => cordis_integrity::codec::encode_postcard(val).map(ConfigOutput::Binary).map_err(|e| e.to_string()),
  }
}

fn build_info_report(o: &InfoOptions, env_res: Option<&CliEnvResult>, penv: &BTreeMap<String, String>) -> InfoReport {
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
    .or_else(|| resolved.as_ref().and_then(|res| ["log_level", "logLevel", "logger.level"].into_iter().find_map(|k| lookup_config_key(&res.value, k)).and_then(ConfigValue::as_str).map(str::to_owned)))
    .unwrap_or_else(|| "info".into());
  InfoReport { version: CORDIS_VERSION.into(), config_path: o.config_path.clone(), mode, log_level, wasm_policy: WASM_POLICY_STATUS.into(), features: compiled_features(), env_files_loaded }
}

#[allow(clippy::type_complexity)]
fn run_check_or_doctor_load(
  path: &Path, ps: &str, env_res: Result<&CliEnvResult, &EnvError>, env_prefix: Option<&str>, cli_overrides: &[(String, String)],
) -> Result<(ConfigValue, Option<String>, Vec<YamlError>), (bool, String)> {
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

fn default_manifest_output_path(input: &Path) -> PathBuf {
  let s = input.to_string_lossy();
  PathBuf::from(format!("{}.manifest", s.strip_suffix(".manifest.json").or_else(|| s.strip_suffix(".json")).unwrap_or(&s)))
}

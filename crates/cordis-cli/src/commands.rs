use crate::cli::{CheckOptions, ConfigFormat, ConfigOptions, DoctorOptions, GraphFormat, InfoOptions, ManifestAction};
use crate::config::{
  ConfigValueJson, DiffLeafRef, ResolvedConfig, builtin_service_feature, compiled_features, extract_plugin_builds, lookup_config_key, lookup_config_key_with_paths, resolve_config_sync,
};
use crate::env::{CliEnvResult, EnvError, EnvLoadOptions, EnvValueSource, LoadedEnv, is_sensitive_key, load_cli_env_for_config, resolve_effective_mode};
use crate::runtime::validate_builtin_service_config;
use crate::signing::{load_trust_store_from_paths_with_fallback, validate_wasm_plugin_path, write_file_atomic};
use crate::wasm_host::{builtin_config_schema, load_confined_sidecar_manifest, load_wasm_manifest_file};
use crate::yaml::{YamlError, dump_json, dump_yaml, parse_yaml, validate_mode_name};
use crate::{
  CANONICAL_WASI_HTTP_PROXY_WIT, CORDIS_PLUGIN_WIT_V1_0_0, CORDIS_VERSION, GROUP_NAME, MAX_CONFIG_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, REDACTED_VALUE, WASM_POLICY_STATUS,
  encode_postcard, read_bounded_bytes, read_bounded_string,
};
use cordis_fs::{parent_dir_or_dot as base_dir, resolve_relative_path as resolve_rel};
use cordis_package_wasm::{decode_wasm_envelope, is_wasm_path, validate_wasm_component_header, verify_wasm_envelope, wasm_signature_sidecar_path};
use cordis_spec::SchemaType;
use cordis_spec::value::ConfigValue;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

pub_structs! {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct CheckDiagnostic { kind: &'static str, severity: CheckStatus, path: Option<String>, message: String }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct CheckReport { config_path: String, mode: String, diagnostics: Vec<CheckDiagnostic> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct DoctorCheck { name: String, status: CheckStatus, message: String }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct DoctorReport { config_path: String, checks: Vec<DoctorCheck> }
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
  match world.trim() {
    "plugin" => resolve_wit_contract(version),
    "wasi-http" => {
      let t = version.trim();
      match t.strip_prefix(['v', 'V']).unwrap_or(t) {
        "0.2.0" | "0.2" => Ok(("0.2.0", CANONICAL_WASI_HTTP_PROXY_WIT)),
        o => Err(format!("unsupported wasi-http WIT version {o:?} (supported: 0.2.0)")),
      }
    }
    o => Err(format!("unsupported WIT world {o:?} (expected: plugin, wasi-http)")),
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
pub fn check_yaml_content(content: &str, cfg_path: &str, mode: &str) -> CheckReport {
  let doc = parse_yaml(content);
  let mut diags: Vec<_> = doc.errors.iter().map(|e| fdiag("yaml_syntax", cfg_path, &e.message)).collect();
  check_config_value(&doc.value, cfg_path, &mut diags);
  CheckReport { config_path: cfg_path.into(), mode: mode.into(), diagnostics: diags }
}
pub fn format_dependency_graph(s: &DependencyGraphSnapshot, fmt: GraphFormat) -> Result<ConfigOutput, String> {
  let mut o = String::from(match fmt {
    GraphFormat::Dot => "digraph cordis {\n",
    GraphFormat::Mermaid => "graph TD\n",
    GraphFormat::Postcard => return cordis_integrity::codec::encode_postcard(s).map(ConfigOutput::Binary).map_err(|e| e.to_string()),
  });
  if matches!(fmt, GraphFormat::Dot) {
    let esc = |x: &str| x.replace('"', "\\\"");
    s.nodes.iter().for_each(|n| {
      let _ = writeln!(o, "  \"{}\";", esc(n));
    });
    s.edges.iter().for_each(|(a, b)| {
      let _ = writeln!(o, "  \"{}\" -> \"{}\";", esc(a), esc(b));
    });
    o.push_str("}\n");
  } else {
    let fmt_node =
      |id: &str| if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { id.to_owned() } else { format!("\"{}\"", id.replace('\\', "\\\\").replace('"', "\\\"")) };
    let connected: std::collections::HashSet<&str> = s.edges.iter().flat_map(|(a, b)| [a.as_str(), b.as_str()]).collect();
    s.nodes.iter().filter(|n| !connected.contains(n.as_str())).for_each(|n| {
      let _ = writeln!(o, "  {}", fmt_node(n));
    });
    s.edges.iter().for_each(|(a, b)| {
      let _ = writeln!(o, "  {} --> {}", fmt_node(a), fmt_node(b));
    });
  }
  Ok(ConfigOutput::Text(o))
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
/// Serializes any [`SchemaType`] (including custom plugin schemas) as a
/// pretty-printed JSON Schema Draft 2020-12 document.
pub fn export_schema_type_json_schema(schema: &SchemaType, title: Option<&str>, description: Option<&str>) -> Result<String, String> {
  let doc = schema.to_json_schema(title, description);
  let mut out = serde_json::to_string_pretty(&ConfigValueJson(&doc)).map_err(|e| e.to_string())?;
  out.push('\n');
  Ok(out)
}
pub fn export_config_json_schema(service: Option<&str>) -> Result<String, String> {
  let (schema, title, description) = builtin_config_schema(service)?;
  export_schema_type_json_schema(schema, Some(title), Some(description))
}
pub fn format_report_json<T: Serialize>(r: &T) -> Result<String, serde_json::Error> {
  serde_json::to_string_pretty(r)
}
pub fn try_collect_info(o: &InfoOptions) -> Result<InfoReport, String> {
  let penv: BTreeMap<String, String> = std::env::vars().collect();
  let env_res = load_cli_env_for_config(&o.config_path, &o.env, Some(&penv)).map_err(|e| format!("failed to load .env files: {e}"))?;
  Ok(build_info_report(o, Some(&env_res), &penv))
}
pub fn run_check(o: &CheckOptions, penv: Option<&BTreeMap<String, String>>) -> CheckReport {
  let owned;
  let env = match penv {
    Some(m) => m,
    None => {
      owned = std::env::vars().collect();
      &owned
    }
  };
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
  let owned;
  let env = match penv {
    Some(m) => m,
    None => {
      owned = std::env::vars().collect();
      &owned
    }
  };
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
        let origin =
          crate::config::env_origins_for_path(&active.env_origins, &leaf.positional_path).unwrap_or_else(|| crate::config::lookup_winning_file(&active.file_origins, &leaf.positional_path)).to_owned();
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
  use CheckStatus::*;
  let owned;
  let penv = match penv_opt {
    Some(m) => m,
    None => {
      owned = std::env::vars().collect();
      &owned
    }
  };
  let cfg_path = Path::new(&o.path);
  let base = base_opt.unwrap_or_else(|| base_dir(cfg_path));
  let (env_opts, extra, keys, unsigned, cli_overrides, target) = (&o.env, &o.extra_plugins, &o.trust_keys, o.allow_unsigned_wasm, &o.config_overrides, o.target.as_deref());
  let cs = cfg_path.to_string_lossy().into_owned();
  let env_res = load_cli_env_for_config(&cs, env_opts, Some(penv));
  let enabled_feats = compiled_features();
  let disabled_feats = crate::config::disabled_optional_features();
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
  match run_check_or_doctor_load(cfg_path, &cs, env_res.as_ref(), env_opts.env_prefix.as_deref(), cli_overrides) {
    Ok((_, None, errs)) if !errs.is_empty() => checks.push(dcheck("config", Fail, crate::yaml::format_yaml_errors(&cs, &errs))),
    Ok((val, mode_opt, _)) => {
      checks.push(dcheck("config", Pass, mode_opt.map_or_else(|| format!("parsed {cs}"), |m| format!("resolved {cs} (mode={m})"))));
      wasm_paths.extend(config_wasm_paths_from_value(&val));
      resolved_value = Some(val);
    }
    Err((_, e)) => checks.push(dcheck("config", Fail, if env_res.is_ok() { e } else { format!("config unreadable ({cs}): {e}") })),
  }
  #[cfg(feature = "builder")]
  if let Some(ref cfg_val) = resolved_value {
    crate::builder::check_plugin_build_toolchains(cfg_val, base, penv, target, &mut checks);
  }
  #[cfg(not(feature = "builder"))]
  let _ = (&resolved_value, target);
  let cwd_owned = std::env::current_dir().ok();
  let primary_trust_base = base_opt.or(cwd_owned.as_deref());
  let store = (!keys.is_empty())
    .then(|| load_trust_store_from_paths_with_fallback(keys, primary_trust_base, Some(base_dir(cfg_path))))
    .and_then(|r| r.map_err(|e| checks.push(dcheck("trust-store", Fail, e))).ok());
  for raw in wasm_paths {
    let res: Result<&str, String> = (|| {
      validate_wasm_plugin_path(&raw).map_err(|e| e.to_string())?;
      let p = resolve_rel(base, &raw);
      let bytes = read_bounded_bytes(&p, MAX_WASM_FILE_BYTES)
        .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { format!("missing file {}", p.display()) } else { format!("read WASM plugin {}: {e}", p.display()) })?;
      validate_wasm_component_header(Some(&p), &bytes).map_err(|e| format!("invalid WASM component header: {e}"))?;
      if let Some(ref st) = store {
        let se = |e: &dyn std::fmt::Display| format!("signature verification failed: {e}");
        let sidecar = load_confined_sidecar_manifest(&p, Some(base)).map_err(|e| se(&e))?;
        let sig_path = wasm_signature_sidecar_path(&p);
        let env = match read_bounded_bytes(&sig_path, MAX_SIGNATURE_FILE_BYTES) {
          Ok(sb) => decode_wasm_envelope(&sb).map_err(|e| se(&e))?,
          Err(err) if err.kind() == std::io::ErrorKind::NotFound => sidecar.as_ref().and_then(|(_, m)| m.signature.clone()).ok_or_else(|| se(&err))?,
          Err(err) => return Err(se(&err)),
        };
        verify_wasm_envelope(st, &bytes, &env, None, sidecar.as_ref().map(|(_, m)| m)).map_err(|e| se(&e))?;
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
  seen.insert("root");
  let (mut nodes, mut edges) = (vec!["root".to_owned()], Vec::with_capacity(es.len()));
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
pub fn run_wit(version: &str, out_path: Option<&str>) -> Result<String, String> {
  run_wit_for_world(version, "plugin", out_path)
}
pub fn run_wit_for_world(version: &str, world: &str, out_path: Option<&str>) -> Result<String, String> {
  let (v, content) = resolve_wit_contract_for_world(version, world)?;
  let Some(p) = out_path else { return Ok(content.to_string()) };
  write_file_atomic(Path::new(p), content.as_bytes(), "WIT")?;
  let pkg = if world.trim() == "wasi-http" { "wasi:http" } else { "cordis:plugin" };
  Ok(format!("Wrote {pkg}@{v} WIT contract to {p} ({} bytes)", content.len()))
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
  run_schema_for_type(&schema, path.file_stem().and_then(|s| s.to_str()), None, out_path)
}
pub fn run_manifest(action: &ManifestAction) -> Result<String, String> {
  match action {
    ManifestAction::Compile { input_path, out_path } => {
      let ip = Path::new(input_path);
      let m = load_wasm_manifest_file(ip)?;
      let b = encode_postcard(&m).map_err(|e| format!("encode manifest: {e}"))?;
      let op = out_path.as_ref().map_or_else(|| default_manifest_output_path(ip), PathBuf::from);
      write_file_atomic(&op, &b, "manifest")?;
      Ok(format!("Compiled WASM manifest\nInput   : {}\nOutput  : {}\nPlugin  : {}\nSize    : {} bytes", ip.display(), op.display(), m.name, b.len()))
    }
    ManifestAction::Inspect { path, json } => {
      let m = load_wasm_manifest_file(Path::new(path))?;
      if *json { serde_json::to_string_pretty(&m).map_err(|e| e.to_string()) } else { Ok(format!("Manifest: {path}\nName    : {}\nInject  : {:?}", m.name, m.inject)) }
    }
    ManifestAction::Validate { path, json } => {
      #[derive(serde::Serialize)]
      struct ValidManifest<'a> {
        path: &'a str,
        name: &'a str,
        valid: bool,
      }
      let m = load_wasm_manifest_file(Path::new(path))?;
      if *json { serde_json::to_string(&ValidManifest { path, name: &m.name, valid: true }).map_err(|e| e.to_string()) } else { Ok(format!("OK: valid WASM manifest {path} ({})", m.name)) }
    }
  }
}

fn fdiag(kind: &'static str, path: &str, msg: impl Into<String>) -> CheckDiagnostic {
  CheckDiagnostic { kind, severity: CheckStatus::Fail, path: Some(path.into()), message: msg.into() }
}

pub(crate) fn dcheck(name: &str, status: CheckStatus, msg: impl Into<String>) -> DoctorCheck {
  DoctorCheck { name: name.into(), status, message: msg.into() }
}

fn redact_config_value(v: &ConfigValue, reveal: bool) -> ConfigValue {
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
  let _ = crate::wasm_host::walk_config_objects(v, KEYS, &mut |_, es, disabled| {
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
    } else if let Err(e) = validate_builtin_service_config(name, cfg) {
      let kind = if builtin_service_feature(name).is_some_and(|c| !c.enabled) { "feature_disabled" } else { "invalid_config" };
      diags.push(fdiag(kind, name, format!("{name}: {e}")));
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
  let mut es = Vec::new();
  collect_plugins(v, &mut es);
  es.into_iter().filter(|(_, _, _, disabled)| !disabled).map(|(_, n, _, _)| n).filter(|n| is_wasm_path(n)).map(String::from).collect()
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
  let leaves_a = collect_leaves_for_key(&red_a, key).unwrap_or_default();
  let leaves_b = collect_leaves_for_key(&red_b, key).unwrap_or_default();
  let map_a: HashMap<&str, &DiffLeafRef<'_>> = leaves_a.iter().map(|l| (l.path.as_str(), l)).collect();
  let map_b: HashMap<&str, &DiffLeafRef<'_>> = leaves_b.iter().map(|l| (l.path.as_str(), l)).collect();
  let format_side = |res: &ResolvedConfig, leaf: &DiffLeafRef<'_>| {
    if !show_origins {
      return leaf.value.clone();
    }
    let mut f = vec![("value".into(), leaf.value.clone()), ("origin".into(), ConfigValue::String(crate::config::lookup_winning_file(&res.file_origins, &leaf.positional_path).into()))];
    if let Some(e) = crate::config::env_origins_for_path(&res.env_origins, &leaf.positional_path) {
      f.push(("env_origin".into(), ConfigValue::String(e.into())));
    }
    ConfigValue::object(f)
  };
  let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
  for lb in &leaves_b {
    match map_a.get(lb.path.as_str()) {
      None => added.push((lb.path.clone(), format_side(target, lb))),
      Some(la) if la.value != lb.value => {
        let mut f = vec![("from".into(), la.value.clone()), ("to".into(), lb.value.clone())];
        if show_origins {
          f.push(("from_origin".into(), ConfigValue::String(crate::config::lookup_winning_file(&active.file_origins, &la.positional_path).into())));
          f.push(("to_origin".into(), ConfigValue::String(crate::config::lookup_winning_file(&target.file_origins, &lb.positional_path).into())));
          if let Some(ea) = crate::config::env_origins_for_path(&active.env_origins, &la.positional_path) {
            f.push(("from_env_origin".into(), ConfigValue::String(ea.into())));
          }
          if let Some(eb) = crate::config::env_origins_for_path(&target.env_origins, &lb.positional_path) {
            f.push(("to_env_origin".into(), ConfigValue::String(eb.into())));
          }
        }
        changed.push((lb.path.clone(), ConfigValue::object(f)));
      }
      Some(_) => {}
    }
  }
  for la in &leaves_a {
    if !map_b.contains_key(la.path.as_str()) {
      removed.push((la.path.clone(), format_side(active, la)));
    }
  }
  ConfigValue::object(vec![
    ("from_mode".into(), ConfigValue::String(active.mode.clone())),
    ("to_mode".into(), ConfigValue::String(target.mode.clone())),
    ("added".into(), ConfigValue::object(added)),
    ("removed".into(), ConfigValue::object(removed)),
    ("changed".into(), ConfigValue::object(changed)),
  ])
}

fn encode_config_output(val: &ConfigValue, fmt: ConfigFormat) -> Result<ConfigOutput, String> {
  match fmt {
    ConfigFormat::Yaml => Ok(ConfigOutput::Text(dump_yaml(val))),
    ConfigFormat::Json => Ok(ConfigOutput::Text(dump_json(val))),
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

fn emit_schema_output(schema: String, out_path: Option<&str>) -> Result<String, String> {
  let Some(p) = out_path else { return Ok(schema) };
  write_file_atomic(Path::new(p), schema.as_bytes(), "schema")?;
  Ok(format!("Wrote JSON Schema to {p} ({} bytes)", schema.len()))
}

fn default_manifest_output_path(input: &Path) -> PathBuf {
  let s = input.to_string_lossy();
  PathBuf::from(format!("{}.manifest", s.strip_suffix(".manifest.json").or_else(|| s.strip_suffix(".json")).unwrap_or(&s)))
}

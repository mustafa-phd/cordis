use crate::env::{CliEnvResult, EnvLoadOptions, EnvValueSource, ExpandHooks};
use crate::include::group_members;
use crate::ipc::DaemonConfig;
use crate::signing::{PluginBuildConfig, PluginPolicyError, validate_wasm_plugin_path};
use crate::yaml::{apply_patches, entry_by_path_mut, overlay_layers_to_patches, parse_overlay_yaml, parse_yaml, resolve_overlay_paths, validate_mode_name};
use crate::{DECL_RESERVED_FIELDS, DEFAULT_CONFIG_PATH, DEFAULT_ENV_SEPARATOR, MAX_CONFIG_FILE_BYTES, MAX_INTERPOLATION_DEPTH, ensure, expand_template, read_bounded_string};
use cordis_integrity::{FxHashMap, ascii::push_u64, fx_hash_ascii_lowercase};
use cordis_package_wasm::{WasmResourceProfile, WasmWasiPreopenDir};
use cordis_spec::ConfigObject;
use cordis_spec::value::{ConfigValue, PathSegment};
#[cfg(feature = "json")]
use serde::Serializer;
#[cfg(feature = "json")]
use serde::ser::{SerializeMap as _, SerializeSeq as _};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CliSecretValue {
  String(String),
  Binary(Vec<u8>),
}
impl CliSecretValue {
  pub fn string(s: impl Into<String>) -> Self {
    Self::String(s.into())
  }
  pub fn binary(b: impl Into<Vec<u8>>) -> Self {
    Self::Binary(b.into())
  }
  pub fn as_str(&self) -> Option<&str> {
    match self {
      Self::String(s) => Some(s.as_str()),
      Self::Binary(_) => None,
    }
  }
  pub fn as_bytes(&self) -> &[u8] {
    match self {
      Self::String(s) => s.as_bytes(),
      Self::Binary(b) => b.as_slice(),
    }
  }
  pub fn to_wasm_secret(&self) -> cordis_package_wasm::SecretValue {
    match self {
      Self::String(s) => cordis_package_wasm::SecretValue::string(s.clone()),
      Self::Binary(b) => cordis_package_wasm::SecretValue::binary(b.clone()),
    }
  }
}
impl From<String> for CliSecretValue {
  fn from(s: String) -> Self {
    Self::String(s)
  }
}
impl From<&str> for CliSecretValue {
  fn from(s: &str) -> Self {
    Self::String(s.to_owned())
  }
}
impl From<Vec<u8>> for CliSecretValue {
  fn from(b: Vec<u8>) -> Self {
    Self::Binary(b)
  }
}
impl std::fmt::Debug for CliSecretValue {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::String(_) => f.write_str("CliSecretValue::String(<redacted>)"),
      Self::Binary(b) => write!(f, "CliSecretValue::Binary(<redacted: {} bytes>)", b.len()),
    }
  }
}
impl Drop for CliSecretValue {
  fn drop(&mut self) {
    match self {
      Self::String(s) => {
        let mut bytes = std::mem::take(s).into_bytes();
        bytes.fill(0);
        std::hint::black_box(&mut bytes);
        bytes.clear();
      }
      Self::Binary(b) => {
        b.fill(0);
        std::hint::black_box(&mut *b);
        b.clear();
      }
    }
  }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkerConfig {
  pub base_url: Option<String>,
  pub path: String,
  pub mode: Option<String>,
  pub env: EnvLoadOptions,
  pub daemon: DaemonConfig,
  pub watch: bool,
  pub log_level: Option<String>,
  pub wasm_profile: Option<WasmResourceProfile>,
  pub wasm_plugins: Vec<String>,
  #[serde(default)]
  pub wasm_deps: Vec<String>,
  pub wasm_manifests: Vec<String>,
  pub wasm_inject: Vec<String>,
  pub wasm_fs_root: Option<String>,
  #[serde(default)]
  pub wasm_preopened_dirs: Vec<WasmWasiPreopenDir>,
  pub env_allow: Vec<String>,
  pub plugin_builds: Vec<PluginBuildConfig>,
  pub allow_unsigned_wasm: bool,
  #[serde(default)]
  pub require_provenance: bool,
  #[serde(default)]
  pub provenance_builders: Vec<String>,
  #[serde(default)]
  pub provenance_build_types: Vec<String>,
  #[serde(default)]
  pub provenance_max_age_secs: Option<u64>,
  #[serde(default)]
  pub provenance_min_finished_on_unix_secs: Option<u64>,
  #[serde(default)]
  pub require_tuf: bool,
  #[serde(default)]
  pub tuf_state: Option<String>,
  #[serde(default)]
  pub tuf_targets_threshold: Option<usize>,
  pub allow_loopback_http: bool,
  #[serde(default)]
  pub oci_cache_dir: Option<String>,
  #[serde(default)]
  pub oci_ca_cert: Option<String>,
  #[serde(default)]
  pub oci_insecure_http: bool,
  pub trust_keys: Vec<String>,
  pub log_format: Option<cordis_logger::OutputFormat>,
  pub log_file: Option<String>,
  pub log_rotate: Option<String>,
  pub log_max_files: Option<usize>,
  pub ledger_out: Option<String>,
  pub config_overrides: Vec<(String, String)>,
  #[serde(default)]
  pub variables: Vec<(String, String)>,
  #[serde(default)]
  pub secrets: Vec<(String, CliSecretValue)>,
  #[serde(default)]
  pub kv_store: Option<String>,
  #[serde(default)]
  pub blob_store: Option<String>,
  #[serde(default)]
  pub sql_databases: Vec<String>,
  #[serde(default)]
  pub otlp_endpoint: Option<String>,
  #[serde(default)]
  pub otlp_traces_endpoint: Option<String>,
  #[serde(default)]
  pub otlp_metrics_endpoint: Option<String>,
  #[serde(default)]
  pub otlp_logs_endpoint: Option<String>,
  #[serde(default)]
  pub prelude: Vec<ConfigValue>,
  #[serde(default)]
  pub otlp_headers: Vec<(String, String)>,
  #[serde(default)]
  pub otlp_service_name: Option<String>,
  #[serde(default)]
  pub otlp_allow_private_ips: bool,
  #[serde(default)]
  pub color: crate::cli::ColorChoice,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinServiceFeature {
  pub service: &'static str,
  pub feature: &'static str,
  pub enabled: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
  pub filename: String,
  pub line: usize,
  pub column: usize,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpolationIssue {
  pub key: String,
  pub path: Vec<PathSegment>,
  pub message: String,
  pub location: Option<SourceLocation>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterpolateEnvResponse {
  pub value: ConfigValue,
  pub issues: Vec<InterpolationIssue>,
}
pub struct ResolvedConfig {
  pub value: ConfigValue,
  pub mode: String,
  pub file_origins: OriginMap,
  pub env_origins: OriginMap,
}
use crate::yaml::EntryPath as DeclPos;
#[derive(Clone, Copy)]
enum PathSegRef<'a> {
  Key(&'a str),
  Index(usize),
}
struct DeclPosIndex {
  positions: Vec<DeclPos>,
  by_hash: FxHashMap<u64, usize>,
  server_pos: Option<usize>,
}
pub struct OriginTrack<'a> {
  pub base_pos: &'a [PathSegment],
  pub source: &'a str,
  pub file_origins: &'a mut OriginMap,
  pub env_origins: &'a mut OriginMap,
}
struct Interp<'a, E: EnvLookup> {
  env: &'a E,
  base: &'a [PathSegment],
  path: &'a [PathSegRef<'a>],
  issues: &'a mut Vec<InterpolationIssue>,
  used_vars: Option<&'a mut Vec<String>>,
}
fn decl_pos_to_path_segments(pos: &DeclPos, prefix: &[PathSegment]) -> Vec<PathSegment> {
  let s = pos.as_slice();
  let mut out = Vec::with_capacity(prefix.len() + s.len() * 2);
  out.extend_from_slice(prefix);
  s.iter().enumerate().for_each(|(idx, &i)| _ = ((idx > 0).then(|| out.push(PathSegment::Key("config".into()))), out.push(PathSegment::Index(i))));
  out
}
pub fn normalize_config_keys(v: &ConfigValue) -> ConfigValue {
  match v {
    ConfigValue::Array(xs) => ConfigValue::Array(xs.iter().map(normalize_config_keys).collect()),
    ConfigValue::Object(es) => {
      ConfigValue::Object(ConfigObject::from_entries(es.iter().map(|(k, val)| (cordis_integrity::normalize_config_key(k).into_owned(), normalize_config_keys(val))).collect()))
    }
    other => other.clone(),
  }
}
#[cfg(feature = "json")]
pub(crate) struct ConfigValueJson<'a>(pub(crate) &'a ConfigValue);
#[cfg(feature = "json")]
impl Serialize for ConfigValueJson<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use ConfigValue as V;
    match self.0 {
      V::Bool(b) => s.serialize_bool(*b),
      V::Int(i) => s.serialize_i64(*i),
      V::Float(f) if f.is_finite() => s.serialize_f64(*f),
      V::Null | V::Float(_) => s.serialize_unit(),
      V::String(st) => s.serialize_str(st),
      V::Array(items) => {
        let mut seq = s.serialize_seq(Some(items.len()))?;
        items.iter().try_for_each(|x| seq.serialize_element(&Self(x)))?;
        seq.end()
      }
      V::Object(obj) => {
        let mut m = s.serialize_map(Some(obj.len()))?;
        obj.iter().try_for_each(|(k, v)| m.serialize_entry(k.as_str(), &Self(v)))?;
        m.end()
      }
    }
  }
}
impl Default for WorkerConfig {
  fn default() -> Self {
    Self {
      base_url: None,
      path: DEFAULT_CONFIG_PATH.into(),
      mode: None,
      env: Default::default(),
      daemon: Default::default(),
      watch: false,
      log_level: None,
      wasm_profile: None,
      wasm_plugins: vec![],
      wasm_deps: vec![],
      wasm_manifests: vec![],
      wasm_inject: vec![],
      wasm_fs_root: None,
      wasm_preopened_dirs: vec![],
      env_allow: vec![],
      plugin_builds: vec![],
      allow_unsigned_wasm: false,
      require_provenance: false,
      provenance_builders: vec![],
      provenance_build_types: vec![],
      provenance_max_age_secs: None,
      provenance_min_finished_on_unix_secs: None,
      require_tuf: false,
      tuf_state: None,
      tuf_targets_threshold: None,
      allow_loopback_http: false,
      oci_cache_dir: None,
      oci_ca_cert: None,
      oci_insecure_http: false,
      trust_keys: vec![],
      log_format: None,
      log_file: None,
      log_rotate: None,
      log_max_files: None,
      ledger_out: None,
      config_overrides: vec![],
      variables: vec![],
      secrets: vec![],
      kv_store: None,
      blob_store: None,
      sql_databases: vec![],
      otlp_endpoint: None,
      otlp_traces_endpoint: None,
      otlp_metrics_endpoint: None,
      otlp_logs_endpoint: None,
      prelude: Vec::new(),
      otlp_headers: vec![],
      otlp_service_name: None,
      otlp_allow_private_ips: false,
      color: crate::cli::ColorChoice::default(),
    }
  }
}
impl WorkerConfig {
  pub fn apply_output_log_level(&mut self, output: crate::cli::CliOutputOptions) {
    self.log_level.is_none().then(|| self.log_level = output.quiet.then(|| "error".into()).or_else(|| output.verbose.then(|| "debug".into())));
  }
  pub(crate) fn validate_plugins(&self) -> Result<(), PluginPolicyError> {
    self.wasm_plugins.iter().try_for_each(|p| validate_wasm_plugin_path(p))?;
    self.plugin_builds.iter().try_for_each(PluginBuildConfig::validate)
  }
}
pub fn validate_log_rotate_spec(raw: &str) -> Result<String, String> {
  raw.parse::<cordis_logger::RotationPolicy>().map(|p| p.to_string())
}
const fn bsf(service: &'static str, feature: &'static str, enabled: bool) -> BuiltinServiceFeature {
  BuiltinServiceFeature { service, feature, enabled }
}
pub fn builtin_service_feature(name: &str) -> Option<BuiltinServiceFeature> {
  BUILTIN_SERVICE_FEATURES.iter().find(|f| f.service == name).copied()
}
pub fn compiled_features() -> Vec<String> {
  COMPILED_FEATURES.iter().filter(|&&(_, on)| on).map(|&(name, _)| name.to_owned()).collect()
}
pub fn interpolate_env_with<E: EnvLookup>(v: &ConfigValue, env: &E, base: &[PathSegment]) -> InterpolateEnvResponse {
  let mut issues = Vec::new();
  let value = interpolate_walk(v, env, base, &mut issues, None);
  InterpolateEnvResponse { value, issues }
}
pub fn coerce_env_scalar(raw: &str) -> ConfigValue {
  if raw.is_empty() { ConfigValue::String(String::new()) } else { crate::yaml::parse_scalar(raw, false) }
}
pub fn bind_prefixed_env(items: &mut [ConfigValue], env: &HashMap<String, String>, prefix: &str, separator: &str) -> Vec<(String, String)> {
  if env.is_empty() { Vec::new() } else { bind_prefixed_env_core(items, env.iter().map(|(k, v)| (k.as_str(), v.as_str())), prefix, separator, None) }
}
#[inline]
fn lookup_obj_step<'a>(cur: &'a ConfigValue, es: &'a ConfigObject, seg: &str) -> Option<(&'a ConfigValue, bool)> {
  es.get(seg).map(|v| (v, false)).or_else(|| cur.spec_name().and_then(|_| es.get("config")?.as_object_ref()?.get(seg)).map(|v| (v, true)))
}
pub fn bind_cli_overrides(items: &mut [ConfigValue], overrides: &[(String, String)]) -> Vec<(String, String)> {
  apply_cli_overrides_to_items(items, overrides, None, parse_cli_config_value)
}
fn record_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, source: &str, out: &mut OriginMap) {
  walk_origin_paths(v, pos_path, false, &mut |p| _ = out.insert(p.to_vec(), source.to_owned()));
}
#[cold]
fn push_issue_ref(issues: &mut Vec<InterpolationIssue>, key: &str, base: &[PathSegment], path: &[PathSegRef<'_>], msg: impl Into<String>) {
  issues.push(InterpolationIssue { key: key.to_owned(), path: materialize_path(base, path), message: msg.into(), location: None });
}
fn interpolate_walk<E: EnvLookup>(v: &ConfigValue, env: &E, base: &[PathSegment], issues: &mut Vec<InterpolationIssue>, pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>) -> ConfigValue {
  let mut path = Vec::with_capacity(8);
  interpolate_walk_inner(v, env, base, &mut path, issues, pos_vars, 0).unwrap_or_else(|| v.clone())
}
fn is_var(s: &str) -> bool {
  let b = s.as_bytes();
  !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}
fn resolve_items_idx_path<'a>(items: &'a [ConfigValue], path: &[usize]) -> Option<&'a ConfigValue> {
  let (&first, rest) = path.split_first()?;
  rest.iter().try_fold(items.get(first)?, |cur, &idx| group_members(cur)?.get(idx))
}
fn is_reserved_or_existing_field(decl: &ConfigValue, first: &str) -> bool {
  DECL_RESERVED_FIELDS.iter().any(|f| f.eq_ignore_ascii_case(first)) || decl.as_object_ref().is_some_and(|o| o.iter().any(|(k, _)| k.eq_ignore_ascii_case(first)))
}
fn format_env_source(src: &EnvValueSource) -> String {
  match src {
    EnvValueSource::File { file, line } => format!("{file}:{line}"),
    EnvValueSource::ProcessEnv => "process.env".to_owned(),
  }
}
pub(crate) fn collect_diff_leaf_refs<'a>(v: &'a ConfigValue, prefix: &str, pos: &mut Vec<PathSegment>, out: &mut Vec<(String, Vec<PathSegment>, &'a ConfigValue)>) {
  let mut buf = String::with_capacity(prefix.len() + 64);
  buf.push_str(prefix);
  collect_diff_leaf_refs_buf(v, &mut buf, pos, out);
}
pub(crate) fn deserialize_config_value<T: serde::de::DeserializeOwned>(v: &ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Result<T, String> {
  let opts = cordis_integrity::ConfigDecodeOptions { normalize_keys, skip_null_fields, reject_non_finite_floats: true, ..cordis_integrity::ConfigDecodeOptions::new(crate::MAX_EVAL_DEPTH) };
  cordis_integrity::deserialize_config_node(CliConfigNode(v), opts).map_err(|e| e.to_string())
}
pub(crate) fn extract_config<T: serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, String> {
  deserialize_config_value(v, true, false)
}
impl EnvLookup for BTreeMap<String, String> {
  fn get_var(&self, key: &str) -> Option<&str> {
    self.get(key).map(String::as_str)
  }
}
impl EnvLookup for HashMap<String, String> {
  fn get_var(&self, key: &str) -> Option<&str> {
    self.get(key).map(String::as_str)
  }
}
pub(crate) const PLUGIN_BUILD_KEYS: &[&str] = &["plugins", "wasm_plugins", "wasmPlugins", "builds", "plugin_builds", "pluginBuilds"];
pub fn extract_plugin_builds(value: &ConfigValue) -> Result<Vec<PluginBuildConfig>, PluginPolicyError> {
  let mut out = Vec::new();
  crate::wasm_host::walk_config_objects(value, PLUGIN_BUILD_KEYS, &mut |v, es, _| {
    let Some(_) = es.get("source") else { return Ok(()) };
    let path = es.get("id").and_then(ConfigValue::as_str).or_else(|| es.get("name").and_then(ConfigValue::as_str)).unwrap_or("<plugin>").to_string();
    let cfg = extract_config::<PluginBuildConfig>(v).map_err(|reason| PluginPolicyError { path, reason })?;
    cfg.validate()?;
    out.push(cfg);
    Ok(())
  })?;
  Ok(out)
}
pub fn parse_cli_config_value(raw: &str) -> ConfigValue {
  let t = raw.trim();
  t.starts_with(['"', '[', '{']).then(|| parse_yaml(t)).filter(|d| d.errors.is_empty()).map_or_else(|| coerce_env_scalar(raw), |d| d.value)
}
pub const BUILTIN_SERVICE_FEATURES: &[BuiltinServiceFeature] = &[
  bsf("@cordisjs/server", "server", cfg!(feature = "server")),
  bsf("@cordisjs/server-static", "server", cfg!(feature = "server")),
  bsf("@cordisjs/server-acl", "server", cfg!(feature = "server")),
  bsf("@cordisjs/http", "http", cfg!(feature = "http")),
  bsf("@cordisjs/timer", "timer", cfg!(feature = "timer")),
  bsf("@cordisjs/ssr", "ssr", cfg!(feature = "ssr")),
  bsf("@cordisjs/template", "template", cfg!(feature = "template")),
  bsf("@cordisjs/hmr", "hmr", cfg!(feature = "hmr")),
];
pub const COMPILED_FEATURES: &[(&str, bool)] = &[
  ("runtime", cfg!(feature = "runtime")),
  ("builder", cfg!(feature = "builder")),
  ("server", cfg!(feature = "server")),
  ("http", cfg!(feature = "http")),
  ("timer", cfg!(feature = "timer")),
  ("ssr", cfg!(feature = "ssr")),
  ("template", cfg!(feature = "template")),
  ("hmr", cfg!(feature = "hmr")),
];
pub type OriginMap = HashMap<Vec<PathSegment>, String>;
pub trait EnvLookup {
  fn get_var(&self, key: &str) -> Option<&str>;
}
pub(crate) fn merge_objects_tracked(base: &ConfigValue, overlay: &ConfigValue, pos_path: &mut Vec<PathSegment>, ov_src: &str, mut origins: Option<&mut OriginMap>) -> ConfigValue {
  let (ConfigValue::Object(b), ConfigValue::Object(o)) = (base, overlay) else {
    origins.into_iter().for_each(|orig| record_leaf_origins(overlay, pos_path, ov_src, orig));
    return overlay.clone();
  };
  let false = o.is_empty() else { return base.clone() };
  let mut entries = Vec::with_capacity(b.len() + o.len());
  entries.extend_from_slice(b.as_slice());
  for (k, v) in o {
    origins.is_some().then(|| pos_path.push(PathSegment::Key(k.clone())));
    let next_val = match b.get(k) {
      Some(ex) => merge_objects_tracked(ex, v, pos_path, ov_src, origins.as_deref_mut()),
      None => (origins.as_deref_mut().map(|orig| record_leaf_origins(v, pos_path, ov_src, orig)), v.clone()).1,
    };
    origins.is_some().then(|| pos_path.pop());
    entries.push((k.clone(), next_val));
  }
  ConfigValue::Object(ConfigObject::from_entries(entries))
}
fn materialize_path(base: &[PathSegment], rel: &[PathSegRef<'_>]) -> Vec<PathSegment> {
  let cvt = |&s: &PathSegRef<'_>| match s {
    PathSegRef::Key(k) => PathSegment::Key(k.to_owned()),
    PathSegRef::Index(i) => PathSegment::Index(i),
  };
  base.iter().cloned().chain(rel.iter().map(cvt)).collect()
}
impl<E: EnvLookup> Interp<'_, E> {
  fn record_var(&mut self, var: &str) {
    self.used_vars.as_deref_mut().filter(|v| !v.iter().any(|x| x == var)).into_iter().for_each(|v| v.push(var.to_owned()));
  }
}
impl<E: EnvLookup> ExpandHooks for Interp<'_, E> {
  fn max_depth(&self) -> usize {
    MAX_INTERPOLATION_DEPTH
  }
  fn escape_double_dollar_brace(&self) -> bool {
    true
  }
  fn on_depth_exceeded(&mut self) {
    push_issue_ref(self.issues, "", self.base, self.path, "interpolation recursion depth limit exceeded");
  }
  fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool> {
    let op = expr.as_bytes().windows(2).enumerate().find_map(|(p, w)| (w[0] == b':' && matches!(w[1], b'-' | b'?')).then_some((p, w[1])));
    match op {
      Some((pos, kind)) if is_var(&expr[..pos]) => {
        let var = &expr[..pos];
        self.record_var(var);
        if let Some(v) = self.env.get_var(var).filter(|v| !v.is_empty()) {
          out.push_str(v);
        } else if kind == b'-' {
          let def_raw = &expr[pos + 2..];
          if def_raw.as_bytes().contains(&b'$') { _ = expand_template(def_raw, out, depth + 1, self) } else { out.push_str(def_raw) }
        } else {
          let c = &expr[pos + 2..];
          push_issue_ref(
            self.issues,
            var,
            self.base,
            self.path,
            if c.is_empty() { format!("missing or empty required environment variable {var}") } else { format!("missing required environment variable {var}: {c}") },
          );
        }
        Some(false)
      }
      None if is_var(expr) => {
        self.record_var(expr);
        self.env.get_var(expr).map_or_else(|| push_issue_ref(self.issues, expr, self.base, self.path, format!("missing environment variable {expr}")), |v| out.push_str(v));
        Some(false)
      }
      _ => None,
    }
  }
}
impl DeclPosIndex {
  fn build(items: &[ConfigValue]) -> Self {
    let mut idx = Self { positions: Vec::with_capacity(items.len()), by_hash: FxHashMap::with_capacity_and_hasher(items.len(), Default::default()), server_pos: None };
    idx.visit(items, &mut Vec::with_capacity(4));
    idx
  }
  fn visit(&mut self, items: &[ConfigValue], cur: &mut Vec<usize>) {
    for (i, item) in items.iter().enumerate() {
      cur.push(i);
      let mut slot = None;
      let mut add = |pos: &mut Vec<DeclPos>| *slot.get_or_insert_with(|| (pos.len(), pos.push(DeclPos::from_slice(cur))).0);
      (self.server_pos.is_none() && item.spec_name() == Some("@cordisjs/server")).then(|| self.server_pos = Some(add(&mut self.positions)));
      item.spec_id().map(|id| self.by_hash.entry(fx_hash_ascii_lowercase(id)).or_insert(add(&mut self.positions)));
      group_members(item).into_iter().for_each(|members| self.visit(members, cur));
      cur.pop();
    }
  }
  fn resolve_ci(&self, items: &[ConfigValue], id: &str) -> Option<&DeclPos> {
    let matches_id = |p: &DeclPos| resolve_items_idx_path(items, p.as_slice()).and_then(ConfigValue::spec_id).is_some_and(|s| s.eq_ignore_ascii_case(id));
    if let Some(&pos_idx) = self.by_hash.get(&fx_hash_ascii_lowercase(id)) {
      let pos = &self.positions[pos_idx];
      return if matches_id(pos) { Some(pos) } else { self.positions.iter().find(|p| matches_id(p)) };
    }
    (id.eq_ignore_ascii_case("server") || id.eq_ignore_ascii_case("@cordisjs/server")).then_some(self.server_pos).flatten().map(|i| &self.positions[i])
  }
}
fn bind_prefixed_env_core<'a>(
  items: &mut [ConfigValue], env: impl Iterator<Item = (&'a str, &'a str)>, prefix: &str, separator: &str, mut origin_ctx: Option<(&BTreeMap<String, EnvValueSource>, &[PathSegment], &mut OriginMap)>,
) -> Vec<(String, String)> {
  let false = (prefix.is_empty() || items.is_empty()) else { return Vec::new() };
  let sep = if separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { separator };
  let prefix_has_sep = prefix.ends_with(sep);
  let mut matches: Vec<(&str, &str, &str)> = env
    .filter_map(|(k, v)| {
      let after = k.strip_prefix(prefix)?;
      let rest = if prefix_has_sep { after } else { after.strip_prefix(sep)? };
      (!rest.is_empty() && !rest.contains('\0')).then_some((k, rest, v))
    })
    .collect();
  let false = matches.is_empty() else { return Vec::new() };
  matches.sort_unstable_by_key(|(k, _, _)| *k);
  let (index, mut applied, mut segs) = (DeclPosIndex::build(items), if origin_ctx.is_none() { Vec::with_capacity(matches.len()) } else { Vec::new() }, Vec::with_capacity(6));
  for (env_var, rest, raw_val) in matches {
    segs.clear();
    segs.extend(rest.split(sep));
    let false = (segs.len() < 2 || segs.iter().any(|s| s.is_empty()) || segs[1].eq_ignore_ascii_case("id")) else { continue };
    let Some(decl_pos) = index.resolve_ci(items, segs[0]) else { continue };
    let Some(decl) = entry_by_path_mut(items, decl_pos.as_slice()) else { continue };
    let Some(decl_id_ref) = decl.spec_id() else { continue };
    let mut canonical = origin_ctx.is_none().then(|| {
      let mut s = String::with_capacity(decl_id_ref.len() + rest.len() + 8);
      (s.push_str(decl_id_ref), s).1
    });
    let into_cfg = !is_reserved_or_existing_field(decl, segs[1]) && decl.get("config").and_then(ConfigValue::as_object_ref).is_some();
    let opts = (into_cfg, true, false);
    if let Some((sources, root_prefix, env_origins)) = origin_ctx.as_mut() {
      if let Some(keys) = set_nested_value(decl, &segs[1..], coerce_env_scalar(raw_val), opts, None, None) {
        let mut pos_path = decl_pos_to_path_segments(decl_pos, root_prefix);
        pos_path.extend(keys.into_iter().map(PathSegment::Key));
        let src = sources.get(env_var).map_or_else(|| "process.env".to_owned(), format_env_source);
        env_origins.insert(pos_path, format!("EnvPrefixed({env_var} via {src})"));
      }
    } else if let Some(ref mut canon) = canonical
      && set_nested_value(decl, &segs[1..], coerce_env_scalar(raw_val), opts, None, Some(canon)).is_some()
    {
      applied.push((std::mem::take(canon), env_var.to_owned()));
    }
  }
  applied
}
#[inline]
fn traverse_config_key<'a>(v: &'a ConfigValue, key_path: &str, mut paths: Option<(&mut String, &mut Vec<PathSegment>)>) -> Option<&'a ConfigValue> {
  let mut cur = v;
  for seg in key_path.split('.').filter(|s| !s.is_empty()) {
    cur = match cur {
      ConfigValue::Object(es) => {
        let (val, via_cfg) = lookup_obj_step(cur, es, seg)?;
        if let Some((sem, pos)) = paths.as_mut() {
          for s in via_cfg.then_some("config").into_iter().chain(std::iter::once(seg)) {
            (!sem.is_empty()).then(|| sem.push('.'));
            _ = (sem.push_str(s), pos.push(PathSegment::Key(s.to_owned())));
          }
        }
        val
      }
      ConfigValue::Array(xs) => {
        let (idx, item) = find_array_element(xs, seg)?;
        if let Some((sem, pos)) = paths.as_mut() {
          (!sem.is_empty()).then(|| sem.push('.'));
          let unique = item.spec_id().is_some_and(|id| xs.iter().enumerate().all(|(i, other)| i == idx || other.spec_id() != Some(id)));
          _ = (push_array_seg(item, idx, xs.len(), unique, sem), pos.push(PathSegment::Index(idx)));
        }
        item
      }
      _ => return None,
    };
  }
  Some(cur)
}
pub fn lookup_config_key_with_paths<'a>(v: &'a ConfigValue, key_path: &str) -> Option<(&'a ConfigValue, String, Vec<PathSegment>)> {
  let (mut sem, mut pos) = (String::new(), Vec::new());
  traverse_config_key(v, key_path, Some((&mut sem, &mut pos))).map(|val| (val, sem, pos))
}
pub fn lookup_config_key<'a>(v: &'a ConfigValue, key_path: &str) -> Option<&'a ConfigValue> {
  traverse_config_key(v, key_path, None)
}
pub fn resolve_config_sync(cfg_path: &Path, env_res: &CliEnvResult, env_prefix: Option<&str>, cli_overrides: &[(String, String)]) -> Result<ResolvedConfig, String> {
  resolve_config_sync_with_separator(cfg_path, env_res, env_prefix, DEFAULT_ENV_SEPARATOR, cli_overrides)
}
pub fn resolve_config_sync_with_separator(
  cfg_path: &Path, env_res: &CliEnvResult, env_prefix: Option<&str>, env_separator: &str, cli_overrides: &[(String, String)],
) -> Result<ResolvedConfig, String> {
  let mode = validate_mode_name(&env_res.mode).map_err(|e| e.to_string())?.to_owned();
  let cs = cfg_path.to_string_lossy().into_owned();
  let raw = read_bounded_string(cfg_path, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read {cs}: {e}"))?;
  let doc = parse_yaml(&raw);
  ensure(doc.errors.is_empty(), || crate::yaml::format_yaml_errors(&cs, &doc.errors))?;
  let mut file_origins: OriginMap = HashMap::new();
  record_leaf_origins(&doc.value, &mut Vec::new(), "base", &mut file_origins);
  let mut merged = doc.value;
  for ov_path in resolve_overlay_paths(&cs, Some(&mode)).map_err(|e| e.to_string())?.into_iter().flatten().filter(|p| Path::new(p).exists()) {
    let ov_raw = read_bounded_string(Path::new(&ov_path), MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read overlay {ov_path}: {e}"))?;
    if let ConfigValue::Array(cur_items) = &merged {
      let layer = parse_overlay_yaml(&ov_path, &ov_raw).map_err(|errs| crate::yaml::format_yaml_errors(&ov_path, &errs))?;
      let next_merged = ConfigValue::Array(apply_patches(cur_items, &overlay_layers_to_patches(cur_items, &[layer.as_slice()])).data);
      let (mut before, mut after) = (Vec::new(), Vec::new());
      collect_diff_leaf_refs(&merged, "", &mut Vec::new(), &mut before);
      let before_map: FxHashMap<&str, (&[PathSegment], &ConfigValue)> = before.iter().map(|(p, pp, v)| (p.as_str(), (pp.as_slice(), *v))).collect();
      let prev_origins = std::mem::take(&mut file_origins);
      collect_diff_leaf_refs(&next_merged, "", &mut Vec::new(), &mut after);
      after.into_iter().for_each(|(path, pos_path, val)| {
        let same = before_map.get(path.as_str()).filter(|(_, pv)| *pv == val);
        let origin = same.and_then(|(pp, _)| prev_origins.get(*pp)).cloned().unwrap_or_else(|| if same.is_some() { "base".to_owned() } else { ov_path.clone() });
        file_origins.insert(pos_path, origin);
      });
      merged = next_merged;
    } else {
      let ov_doc = parse_yaml(&ov_raw);
      ensure(ov_doc.errors.is_empty(), || crate::yaml::format_yaml_errors(&ov_path, &ov_doc.errors))?;
      merged = if matches!(merged, ConfigValue::Object(_)) {
        merge_objects_tracked(&merged, &ov_doc.value, &mut Vec::new(), &ov_path, Some(&mut file_origins))
      } else {
        (file_origins.clear(), record_leaf_origins(&ov_doc.value, &mut Vec::new(), &ov_path, &mut file_origins), ov_doc.value).2
      };
    }
  }
  let env_map = env_res.loaded.env.as_map();
  let spec = EnvOverrideSpec { env_sources: Some(&env_res.loaded.sources), env_prefix, env_separator, cli_overrides };
  let (resolved_value, env_origins) = apply_env_and_overrides_generic(&merged, env_map, env_map.iter().map(|(k, v)| (k.as_str(), v.as_str())), spec, Some(&mut file_origins)).map_err(|issues| {
    issues
      .iter()
      .map(|iss| {
        let loc = iss.location.as_ref().map_or_else(|| format!("{cs}:1:1"), |l| format!("{}:{}:{}", if l.filename.is_empty() { cs.as_str() } else { l.filename.as_str() }, l.line, l.column));
        let kp = format_path_segments(&iss.path);
        if kp.is_empty() { format!("{loc}: {}", iss.message) } else { format!("{loc} ({kp}): {}", iss.message) }
      })
      .collect::<Vec<_>>()
      .join("; ")
  })?;
  Ok(ResolvedConfig { value: resolved_value, mode, file_origins, env_origins })
}

mod interp;
use interp::*;
pub(crate) use interp::{EnvOverrideSpec, apply_env_and_overrides_generic};

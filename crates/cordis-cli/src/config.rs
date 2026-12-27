use crate::{
  DECL_RESERVED_FIELDS, DEFAULT_CONFIG_PATH, DEFAULT_ENV_SEPARATOR, MAX_CONFIG_FILE_BYTES, MAX_INTERPOLATION_DEPTH, ensure,
  env::{CliEnvResult, EnvLoadOptions, EnvValueSource, ExpandHooks},
  expand_template,
  include::group_members,
  ipc::DaemonConfig,
  push_u64, read_bounded_string,
  signing::{PluginBuildConfig, PluginPolicyError, validate_wasm_plugin_path},
  yaml::{apply_patches, entry_by_path_mut, overlay_layers_to_patches, parse_overlay_yaml, parse_yaml, resolve_overlay_paths, validate_mode_name},
};
use cordis_integrity::{FxHashMap, fx_hash_ascii_lowercase};
use cordis_package_wasm::{WasmResourceProfile, WasmWasiPreopenDir};
use cordis_spec::{
  ConfigObject,
  value::{ConfigValue, PathSegment},
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "json")]
use serde::{
  Serializer,
  ser::{SerializeMap as _, SerializeSeq as _},
};
use std::{
  collections::{BTreeMap, HashMap},
  path::Path,
};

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
  pub wasm_manifests: Vec<String>,
  pub wasm_inject: Vec<String>,
  pub wasm_fs_root: Option<String>,
  #[serde(default)]
  pub wasm_preopened_dirs: Vec<WasmWasiPreopenDir>,
  pub env_allow: Vec<String>,
  pub plugin_builds: Vec<PluginBuildConfig>,
  pub allow_unsigned_wasm: bool,
  pub allow_loopback_http: bool,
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
  pub kv_store: Option<String>,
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
pub(crate) struct DiffLeafRef<'a> {
  pub(crate) path: String,
  pub(crate) positional_path: Vec<PathSegment>,
  pub(crate) value: &'a ConfigValue,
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
#[derive(Clone, Copy)]
struct SetNestedOpts {
  into_config: bool,
  lowercase_new: bool,
  allow_array_index: bool,
}
pub(crate) struct EnvOverrideOptions<'a> {
  pub(crate) sources: Option<&'a BTreeMap<String, EnvValueSource>>,
  pub(crate) prefix: Option<&'a str>,
  pub(crate) separator: &'a str,
  pub(crate) cli_overrides: &'a [(String, String)],
}

fn decl_pos_to_path_segments(pos: &DeclPos, prefix: &[PathSegment]) -> Vec<PathSegment> {
  let s = pos.as_slice();
  let mut out = Vec::with_capacity(prefix.len() + s.len() * 2);
  out.extend_from_slice(prefix);
  for (idx, &i) in s.iter().enumerate() {
    if idx > 0 {
      out.push(PathSegment::Key("config".to_owned()));
    }
    out.push(PathSegment::Index(i));
  }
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
      V::Null => s.serialize_unit(),
      V::Bool(b) => s.serialize_bool(*b),
      V::Int(i) => s.serialize_i64(*i),
      V::Float(f) if f.is_finite() => s.serialize_f64(*f),
      V::Float(_) => s.serialize_unit(),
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
      wasm_manifests: vec![],
      wasm_inject: vec![],
      wasm_fs_root: None,
      wasm_preopened_dirs: vec![],
      env_allow: vec![],
      plugin_builds: vec![],
      allow_unsigned_wasm: false,
      allow_loopback_http: false,
      trust_keys: vec![],
      log_format: None,
      log_file: None,
      log_rotate: None,
      log_max_files: None,
      ledger_out: None,
      config_overrides: vec![],
      variables: vec![],
      kv_store: None,
      color: crate::cli::ColorChoice::default(),
    }
  }
}
impl WorkerConfig {
  pub fn apply_output_log_level(&mut self, output: crate::cli::CliOutputOptions) {
    if self.log_level.is_none() {
      if output.quiet {
        self.log_level = Some("error".to_owned());
      } else if output.verbose {
        self.log_level = Some("debug".to_owned());
      }
    }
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
pub(crate) fn disabled_optional_features() -> Vec<&'static str> {
  COMPILED_FEATURES[2..].iter().filter(|&&(_, on)| !on).map(|&(name, _)| name).collect()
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
pub(crate) fn collect_diff_leaf_refs<'a>(v: &'a ConfigValue, prefix: &str, pos: &mut Vec<PathSegment>, out: &mut Vec<DiffLeafRef<'a>>) {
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

pub fn extract_plugin_builds(value: &ConfigValue) -> Result<Vec<PluginBuildConfig>, PluginPolicyError> {
  const KEYS: &[&str] = &["plugins", "wasm_plugins", "wasmPlugins", "builds", "plugin_builds", "pluginBuilds"];
  let mut out = Vec::new();
  crate::wasm_host::walk_config_objects(value, KEYS, &mut |v, es, _| {
    if es.get("source").is_some() {
      let path = es.get("id").and_then(ConfigValue::as_str).or_else(|| es.get("name").and_then(ConfigValue::as_str)).unwrap_or("<plugin>").to_string();
      let cfg = extract_config::<PluginBuildConfig>(v).map_err(|e| PluginPolicyError { path, reason: e.to_string() })?;
      cfg.validate()?;
      out.push(cfg);
    }
    Ok(())
  })?;
  Ok(out)
}
pub fn parse_cli_config_value(raw: &str) -> ConfigValue {
  let trimmed = raw.trim();
  if trimmed.starts_with(['"', '[', '{']) {
    let doc = parse_yaml(trimmed);
    if doc.errors.is_empty() {
      return doc.value;
    }
  }
  coerce_env_scalar(raw)
}
pub const BUILTIN_SERVICE_FEATURES: &[BuiltinServiceFeature] = &[
  bsf("@cordisjs/server", "server", cfg!(feature = "server")),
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
    if let Some(orig) = origins {
      record_leaf_origins(overlay, pos_path, ov_src, orig)
    }
    return overlay.clone();
  };
  if o.is_empty() {
    return base.clone();
  }
  let mut entries = Vec::with_capacity(b.len() + o.len());
  entries.extend_from_slice(b.as_slice());
  for (k, v) in o {
    if origins.is_some() {
      pos_path.push(PathSegment::Key(k.clone()));
    }
    let next_val = match b.get(k) {
      Some(ex) => merge_objects_tracked(ex, v, pos_path, ov_src, origins.as_deref_mut()),
      None => {
        if let Some(orig) = origins.as_deref_mut() {
          record_leaf_origins(v, pos_path, ov_src, orig)
        }
        v.clone()
      }
    };
    if origins.is_some() {
      pos_path.pop();
    }
    entries.push((k.clone(), next_val));
  }
  ConfigValue::Object(ConfigObject::from_entries(entries))
}
fn materialize_path(base: &[PathSegment], rel: &[PathSegRef<'_>]) -> Vec<PathSegment> {
  base
    .iter()
    .cloned()
    .chain(rel.iter().map(|&seg| match seg {
      PathSegRef::Key(k) => PathSegment::Key(k.to_owned()),
      PathSegRef::Index(i) => PathSegment::Index(i),
    }))
    .collect()
}
impl<E: EnvLookup> Interp<'_, E> {
  fn record_var(&mut self, var: &str) {
    if let Some(vars) = self.used_vars.as_deref_mut()
      && !vars.iter().any(|existing| existing == var)
    {
      vars.push(var.to_owned());
    }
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
    let (b, mut op, mut scan) = (expr.as_bytes(), None, 0);
    while let Some(rel) = b[scan..].iter().position(|&c| c == b':') {
      let p = scan + rel;
      if let Some(&kind @ (b'-' | b'?')) = b.get(p + 1) {
        op = Some((p, kind));
        break;
      }
      scan = p + 1;
    }
    match op {
      Some((pos, kind)) if is_var(&expr[..pos]) => {
        let var = &expr[..pos];
        self.record_var(var);
        if let Some(v) = self.env.get_var(var).filter(|v| !v.is_empty()) {
          out.push_str(v);
        } else if kind == b'-' {
          let def_raw = &expr[pos + 2..];
          if def_raw.as_bytes().contains(&b'$') {
            _ = expand_template(def_raw, out, depth + 1, self);
          } else {
            out.push_str(def_raw);
          }
        } else {
          let custom = &expr[pos + 2..];
          let msg = if custom.is_empty() { format!("missing or empty required environment variable {var}") } else { format!("missing required environment variable {var}: {custom}") };
          push_issue_ref(self.issues, var, self.base, self.path, msg);
        }
        Some(false)
      }
      None if is_var(expr) => {
        self.record_var(expr);
        match self.env.get_var(expr) {
          Some(v) => out.push_str(v),
          None => push_issue_ref(self.issues, expr, self.base, self.path, format!("missing environment variable {expr}")),
        }
        Some(false)
      }
      _ => None,
    }
  }
}
impl DeclPosIndex {
  fn build(items: &[ConfigValue]) -> Self {
    let mut idx = Self { positions: Vec::with_capacity(items.len()), by_hash: FxHashMap::with_capacity_and_hasher(items.len(), Default::default()), server_pos: None };
    let mut cur = Vec::with_capacity(4);
    idx.visit(items, &mut cur);
    idx
  }
  fn visit(&mut self, items: &[ConfigValue], cur: &mut Vec<usize>) {
    for (i, item) in items.iter().enumerate() {
      cur.push(i);
      let mut slot: Option<usize> = None;
      let mut ensure_slot = |positions: &mut Vec<DeclPos>, cur: &[usize]| -> usize {
        *slot.get_or_insert_with(|| {
          let idx = positions.len();
          positions.push(DeclPos::from_slice(cur));
          idx
        })
      };
      if self.server_pos.is_none() && item.spec_name() == Some("@cordisjs/server") {
        self.server_pos = Some(ensure_slot(&mut self.positions, cur));
      }
      if let Some(id) = item.spec_id() {
        let h = fx_hash_ascii_lowercase(id);
        let pos_idx = ensure_slot(&mut self.positions, cur);
        self.by_hash.entry(h).or_insert(pos_idx);
      }
      if let Some(members) = group_members(item) {
        self.visit(members, cur);
      }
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
  if prefix.is_empty() || items.is_empty() {
    return Vec::new();
  }
  let sep = if separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { separator };
  let prefix_has_sep = prefix.ends_with(sep);
  let mut matches: Vec<(&str, &str, &str)> = env
    .filter_map(|(k, v)| {
      let after = k.strip_prefix(prefix)?;
      let rest = if prefix_has_sep { after } else { after.strip_prefix(sep)? };
      (!rest.is_empty() && !rest.contains('\0')).then_some((k, rest, v))
    })
    .collect();
  if matches.is_empty() {
    return Vec::new();
  }
  matches.sort_unstable_by_key(|(k, _, _)| *k);
  let index = DeclPosIndex::build(items);
  let mut applied = if origin_ctx.is_none() { Vec::with_capacity(matches.len()) } else { Vec::new() };
  let mut segs: Vec<&str> = Vec::with_capacity(6);
  for (env_var, rest, raw_val) in matches {
    segs.clear();
    segs.extend(rest.split(sep));
    if segs.len() < 2 || segs.iter().any(|s| s.is_empty()) || segs[1].eq_ignore_ascii_case("id") {
      continue;
    }
    let Some(decl_pos) = index.resolve_ci(items, segs[0]) else { continue };
    let Some(decl) = entry_by_path_mut(items, decl_pos.as_slice()) else { continue };
    let Some(decl_id_ref) = decl.spec_id() else { continue };
    let mut canonical = if origin_ctx.is_none() {
      let mut s = String::with_capacity(decl_id_ref.len() + rest.len() + 8);
      s.push_str(decl_id_ref);
      Some(s)
    } else {
      None
    };
    let into_cfg = !is_reserved_or_existing_field(decl, segs[1]) && decl.get("config").and_then(ConfigValue::as_object_ref).is_some();
    let opts = SetNestedOpts { into_config: into_cfg, lowercase_new: true, allow_array_index: false };
    if let Some((sources, root_prefix, env_origins)) = origin_ctx.as_mut() {
      if let Some(keys) = set_nested_value(decl, &segs[1..], coerce_env_scalar(raw_val), opts, None, None) {
        let mut pos_path = decl_pos_to_path_segments(decl_pos, root_prefix);
        pos_path.reserve(keys.len());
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
pub fn lookup_config_key_with_paths<'a>(v: &'a ConfigValue, key_path: &str) -> Option<(&'a ConfigValue, String, Vec<PathSegment>)> {
  let (mut cur, mut sem, mut pos) = (v, String::new(), Vec::new());
  let push = |p: &mut String, s: &str| {
    if !p.is_empty() {
      p.push('.');
    }
    p.push_str(s);
  };
  for seg in key_path.split('.').filter(|s| !s.is_empty()) {
    match cur {
      ConfigValue::Object(es) => {
        let (val, via_cfg) = lookup_obj_step(cur, es, seg)?;
        if via_cfg {
          push(&mut sem, "config");
          pos.push(PathSegment::Key("config".into()));
        }
        push(&mut sem, seg);
        pos.push(PathSegment::Key(seg.to_owned()));
        cur = val;
      }
      ConfigValue::Array(xs) => {
        let (idx, item) = find_array_element(xs, seg)?;
        if !sem.is_empty() {
          sem.push('.');
        }
        let unique = item.spec_id().is_some_and(|id| xs.iter().enumerate().all(|(i, other)| i == idx || other.spec_id() != Some(id)));
        push_array_seg(item, idx, xs.len(), unique, &mut sem);
        pos.push(PathSegment::Index(idx));
        cur = item;
      }
      _ => return None,
    }
  }
  Some((cur, sem, pos))
}
pub fn lookup_config_key<'a>(v: &'a ConfigValue, key_path: &str) -> Option<&'a ConfigValue> {
  let mut cur = v;
  for seg in key_path.split('.').filter(|s| !s.is_empty()) {
    cur = match cur {
      ConfigValue::Object(es) => lookup_obj_step(cur, es, seg)?.0,
      ConfigValue::Array(xs) => find_array_element(xs, seg)?.1,
      _ => return None,
    };
  }
  Some(cur)
}
pub fn resolve_config_sync(cfg_path: &Path, env_res: &CliEnvResult, env_prefix: Option<&str>, cli_overrides: &[(String, String)]) -> Result<ResolvedConfig, String> {
  let mode = validate_mode_name(&env_res.mode).map_err(|e| e.to_string())?.to_owned();
  let cs = cfg_path.to_string_lossy().into_owned();
  let raw = read_bounded_string(cfg_path, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read {cs}: {e}"))?;
  let doc = parse_yaml(&raw);
  ensure(doc.errors.is_empty(), || crate::yaml::format_yaml_errors(&cs, &doc.errors))?;
  let mut file_origins: OriginMap = HashMap::new();
  record_leaf_origins(&doc.value, &mut Vec::new(), "base", &mut file_origins);
  let mut merged = doc.value;
  for ov_path in resolve_overlay_paths(&cs, Some(&mode)).map_err(|e| e.to_string())?.into_iter().flatten() {
    let p = Path::new(&ov_path);
    if !p.exists() {
      continue;
    }
    let ov_raw = read_bounded_string(p, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read overlay {ov_path}: {e}"))?;
    if let ConfigValue::Array(cur_items) = &merged {
      let layer = parse_overlay_yaml(&ov_path, &ov_raw).map_err(|errs| crate::yaml::format_yaml_errors(&ov_path, &errs))?;
      let patches = overlay_layers_to_patches(cur_items, &[layer.as_slice()]);
      let next_merged = ConfigValue::Array(apply_patches(cur_items, &patches).data);
      let (mut before, mut after) = (Vec::new(), Vec::new());
      collect_diff_leaf_refs(&merged, "", &mut Vec::new(), &mut before);
      let before_map: FxHashMap<&str, &DiffLeafRef<'_>> = before.iter().map(|l| (l.path.as_str(), l)).collect();
      let prev_origins = std::mem::take(&mut file_origins);
      collect_diff_leaf_refs(&next_merged, "", &mut Vec::new(), &mut after);
      for leaf in after {
        let origin = match before_map.get(leaf.path.as_str()) {
          Some(prev) if prev.value == leaf.value => prev_origins.get(&prev.positional_path).cloned().unwrap_or_else(|| "base".to_owned()),
          _ => ov_path.clone(),
        };
        file_origins.insert(leaf.positional_path, origin);
      }
      merged = next_merged;
    } else {
      let ov_doc = parse_yaml(&ov_raw);
      ensure(ov_doc.errors.is_empty(), || crate::yaml::format_yaml_errors(&ov_path, &ov_doc.errors))?;
      if matches!(merged, ConfigValue::Object(_)) {
        merged = merge_objects_tracked(&merged, &ov_doc.value, &mut Vec::new(), &ov_path, Some(&mut file_origins));
      } else {
        file_origins.clear();
        record_leaf_origins(&ov_doc.value, &mut Vec::new(), &ov_path, &mut file_origins);
        merged = ov_doc.value;
      }
    }
  }
  let env_map = env_res.loaded.env.as_map();
  let (resolved_value, env_origins) = apply_env_and_overrides_generic(
    &merged,
    env_map,
    env_map.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    EnvOverrideOptions { sources: Some(&env_res.loaded.sources), prefix: env_prefix, separator: DEFAULT_ENV_SEPARATOR, cli_overrides },
    Some(&mut file_origins),
  )
  .map_err(|issues| {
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
fn walk_origin_paths(v: &ConfigValue, pos: &mut Vec<PathSegment>, visit_interior: bool, f: &mut impl FnMut(&[PathSegment])) {
  (visit_interior && !pos.is_empty()).then(|| f(pos));
  match v {
    ConfigValue::Object(es) if !es.is_empty() => es.iter().for_each(|(k, val)| {
      pos.push(PathSegment::Key(k.clone()));
      walk_origin_paths(val, pos, visit_interior, f);
      pos.pop();
    }),
    ConfigValue::Array(xs) if !xs.is_empty() => xs.iter().enumerate().for_each(|(i, val)| {
      pos.push(PathSegment::Index(i));
      walk_origin_paths(val, pos, visit_interior, f);
      pos.pop();
    }),
    _ if !visit_interior && !pos.is_empty() => f(pos),
    _ => {}
  }
}
fn interpolate_string<E: EnvLookup>(
  s: &str, env: &E, base: &[PathSegment], path: &[PathSegRef<'_>], issues: &mut Vec<InterpolationIssue>, pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>, depth: usize,
) -> ConfigValue {
  let mut used_vars = Vec::new();
  let mut resolved = String::with_capacity(s.len());
  let mut interp = Interp { env, base, path, issues, used_vars: pos_vars.is_some().then_some(&mut used_vars) };
  expand_template(s, &mut resolved, depth, &mut interp);
  if !used_vars.is_empty()
    && let Some(pv) = pos_vars
    && !(base.is_empty() && path.is_empty())
  {
    pv.insert(materialize_path(base, path), used_vars);
  }
  ConfigValue::String(resolved)
}
#[inline]
fn is_static_leaf(v: &ConfigValue) -> bool {
  match v {
    ConfigValue::String(s) => !s.as_bytes().contains(&b'$'),
    ConfigValue::Null | ConfigValue::Bool(_) | ConfigValue::Int(_) | ConfigValue::Float(_) => true,
    ConfigValue::Array(_) | ConfigValue::Object(_) => false,
  }
}
fn find_obj_key_idx(obj: &ConfigObject, seg: &str) -> Option<usize> {
  let slice = obj.as_slice();
  slice.iter().position(|(k, _)| k.as_bytes() == seg.as_bytes()).or_else(|| slice.iter().position(|(k, _)| k.eq_ignore_ascii_case(seg)))
}
fn apply_origin_leaf(origins: &mut Option<OriginTrack<'_>>, pos_path: &mut Vec<PathSegment>, prev: Option<&ConfigValue>, value: &ConfigValue) {
  if let Some(o) = origins.as_mut() {
    if let Some(old) = prev {
      walk_origin_paths(old, pos_path, true, &mut |p| {
        o.file_origins.remove(p);
        o.env_origins.remove(p);
      });
    }
    record_leaf_origins(value, pos_path, o.source, o.file_origins);
  }
}
fn format_canonical_path(decl_id: &str, keys: &[String]) -> String {
  let mut out = String::with_capacity(decl_id.len() + keys.iter().map(|k| k.len() + 1).sum::<usize>());
  out.push_str(decl_id);
  for k in keys {
    out.push('.');
    out.push_str(k);
  }
  out
}
fn is_numeric_index_collision(id: &str, idx: usize, len: usize) -> bool {
  let b = id.as_bytes();
  if b.is_empty() || (b.len() > 1 && b[0] == b'0') || !b.iter().all(u8::is_ascii_digit) {
    return false;
  }
  id.parse::<usize>().is_ok_and(|n| n < len && n != idx)
}
fn array_spec_id_counts(xs: &[ConfigValue]) -> Option<FxHashMap<&str, usize>> {
  let mut counts: Option<FxHashMap<&str, usize>> = None;
  for id in xs.iter().filter_map(ConfigValue::spec_id) {
    let map = counts.get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(xs.len(), Default::default()));
    *map.entry(id).or_insert(0) += 1;
  }
  counts
}
fn push_array_seg(item: &ConfigValue, idx: usize, len: usize, unique: bool, out: &mut String) {
  if unique
    && let Some(id) = item.spec_id()
    && !is_numeric_index_collision(id, idx, len)
  {
    out.push_str(id);
  } else {
    push_u64(out, idx as u64);
  }
}
fn format_path_segments(segs: &[PathSegment]) -> String {
  let mut out = String::new();
  for seg in segs {
    if !out.is_empty() {
      out.push('.');
    }
    match seg {
      PathSegment::Key(k) => out.push_str(k),
      PathSegment::Index(i) => push_u64(&mut out, *i as u64),
    }
  }
  out
}
fn interpolate_walk_inner<'a, E: EnvLookup>(
  v: &'a ConfigValue, env: &E, base: &[PathSegment], path: &mut Vec<PathSegRef<'a>>, issues: &mut Vec<InterpolationIssue>, mut pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>,
  depth: usize,
) -> Option<ConfigValue> {
  if depth >= MAX_INTERPOLATION_DEPTH {
    push_issue_ref(issues, "", base, path, "interpolation recursion depth limit exceeded");
    return Some(ConfigValue::Null);
  }
  let next_depth = depth + 1;
  match v {
    ConfigValue::String(s) if s.as_bytes().contains(&b'$') => Some(interpolate_string(s, env, base, path, issues, pos_vars, depth)),
    ConfigValue::Array(items) => {
      let mut out: Option<Vec<ConfigValue>> = None;
      for (idx, item) in items.iter().enumerate() {
        let changed = if is_static_leaf(item) && next_depth < MAX_INTERPOLATION_DEPTH {
          None
        } else {
          path.push(PathSegRef::Index(idx));
          let res = interpolate_walk_inner(item, env, base, path, issues, pos_vars.as_deref_mut(), next_depth);
          path.pop();
          res
        };
        if let Some(new_val) = changed {
          let vec = out.get_or_insert_with(|| {
            let mut v = Vec::with_capacity(items.len());
            v.extend_from_slice(&items[..idx]);
            v
          });
          vec.push(new_val);
        } else if let Some(vec) = out.as_mut() {
          vec.push(item.clone());
        }
      }
      out.map(ConfigValue::Array)
    }
    ConfigValue::Object(entries) => {
      let (slice, mut out) = (entries.as_slice(), None::<Vec<(String, ConfigValue)>>);
      for (idx, (k, val)) in slice.iter().enumerate() {
        let changed = if is_static_leaf(val) && next_depth < MAX_INTERPOLATION_DEPTH {
          None
        } else {
          path.push(PathSegRef::Key(k.as_str()));
          let res = interpolate_walk_inner(val, env, base, path, issues, pos_vars.as_deref_mut(), next_depth);
          path.pop();
          res
        };
        if let Some(new_val) = changed {
          let vec = out.get_or_insert_with(|| {
            let mut v = Vec::with_capacity(slice.len());
            v.extend_from_slice(&slice[..idx]);
            v
          });
          vec.push((k.clone(), new_val));
        } else if let Some(vec) = out.as_mut() {
          vec.push((k.clone(), val.clone()));
        }
      }
      out.map(|v| ConfigValue::Object(ConfigObject::from_entries(v)))
    }
    _ => None,
  }
}
fn set_nested_value(
  root: &mut ConfigValue, segments: &[&str], value: ConfigValue, opts: SetNestedOpts, mut origins: Option<OriginTrack<'_>>, mut canonical: Option<&mut String>,
) -> Option<Vec<String>> {
  let SetNestedOpts { into_config, lowercase_new, allow_array_index } = opts;
  if segments.is_empty() {
    return None;
  }
  let total_segs = segments.len() + usize::from(into_config);
  let (mut resolved_keys, mut pos_path, mut cur) =
    (if canonical.is_none() { Vec::with_capacity(total_segs) } else { Vec::new() }, origins.as_ref().map_or_else(Vec::new, |o| o.base_pos.to_vec()), root);
  for (idx, seg) in into_config.then_some("config").into_iter().chain(segments.iter().copied()).enumerate() {
    let is_last = idx + 1 == total_segs;
    match cur {
      ConfigValue::Object(obj) => {
        let pos = find_obj_key_idx(obj, seg);
        let key = pos.map_or_else(|| if lowercase_new { seg.to_ascii_lowercase() } else { seg.to_owned() }, |p| obj.as_slice()[p].0.clone());
        if let Some(canon) = canonical.as_deref_mut() {
          canon.push('.');
          canon.push_str(&key);
        } else {
          resolved_keys.push(key.clone());
        }
        if origins.is_some() {
          pos_path.push(PathSegment::Key(key.clone()));
        }
        if is_last {
          apply_origin_leaf(&mut origins, &mut pos_path, pos.map(|p| &obj.as_slice()[p].1), &value);
          if pos.is_some() {
            if let Some(slot) = obj.get_mut(&key) {
              *slot = value;
            }
          } else {
            obj.insert(key, value);
          }
          return Some(resolved_keys);
        }
        if pos.is_none() {
          obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
        }
        cur = obj.get_mut(&key)?;
        if !allow_array_index {
          cur.as_object_mut()?;
        }
      }
      ConfigValue::Array(xs) if allow_array_index => {
        let i = seg.parse::<usize>().ok().filter(|&i| i < xs.len())?;
        if let Some(canon) = canonical.as_deref_mut() {
          canon.push('.');
          push_u64(canon, i as u64);
        } else {
          resolved_keys.push(i.to_string());
        }
        if origins.is_some() {
          pos_path.push(PathSegment::Index(i));
        }
        if is_last {
          apply_origin_leaf(&mut origins, &mut pos_path, Some(&xs[i]), &value);
          xs[i] = value;
          return Some(resolved_keys);
        }
        cur = xs.get_mut(i)?;
      }
      _ => return None,
    }
  }
  None
}
fn apply_cli_overrides_to_items(
  items: &mut [ConfigValue], overrides: &[(String, String)], mut origins: Option<(&mut OriginMap, &mut OriginMap)>, parse_val: impl Fn(&str) -> ConfigValue,
) -> Vec<(String, String)> {
  if items.is_empty() || overrides.is_empty() {
    return Vec::new();
  }
  let index = DeclPosIndex::build(items);
  let mut applied = Vec::with_capacity(overrides.len());
  for (raw_key, raw_val) in overrides {
    let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 || segs[1].eq_ignore_ascii_case("id") {
      continue;
    }
    let idx_pos;
    let decl_pos: &DeclPos = if let Some(i) = segs[0].parse::<usize>().ok().filter(|&i| i < items.len()) {
      idx_pos = DeclPos::Top(i);
      &idx_pos
    } else if let Some(p) = index.resolve_ci(items, segs[0]) {
      p
    } else {
      continue;
    };
    let Some(target) = entry_by_path_mut(items, decl_pos.as_slice()) else { continue };
    let decl_id = target.spec_id().unwrap_or(segs[0]).to_owned();
    let base_pos_owned = origins.is_some().then(|| decl_pos_to_path_segments(decl_pos, &[]));
    let track = origins.as_mut().and_then(|(fo, eo)| base_pos_owned.as_deref().map(|bp| OriginTrack { base_pos: bp, source: "cli", file_origins: fo, env_origins: eo }));
    let into_cfg = !is_reserved_or_existing_field(target, segs[1]);
    let opts = SetNestedOpts { into_config: into_cfg, lowercase_new: false, allow_array_index: true };
    if let Some(keys) = set_nested_value(target, &segs[1..], parse_val(raw_val), opts, track, None) {
      applied.push((format_canonical_path(&decl_id, &keys), raw_key.clone()));
    }
  }
  applied
}
fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
  let mut by_name = None;
  for (i, it) in xs.iter().enumerate() {
    if let ConfigValue::Object(obj) = it {
      let mut id_match = false;
      let mut name_match = false;
      for (k, v) in obj.as_slice() {
        if k == "id" && v.as_str() == Some(seg) {
          id_match = true;
          break;
        }
        if by_name.is_none() && k == "name" && v.as_str() == Some(seg) {
          name_match = true;
        }
      }
      if id_match {
        return Some((i, it));
      }
      if name_match {
        by_name = Some((i, it));
      }
    }
  }
  by_name.or_else(|| seg.parse::<usize>().ok().and_then(|i| xs.get(i).map(|it| (i, it))))
}
fn collect_diff_leaf_refs_buf<'a>(v: &'a ConfigValue, prefix: &mut String, pos: &mut Vec<PathSegment>, out: &mut Vec<DiffLeafRef<'a>>) {
  match v {
    ConfigValue::Object(es) if !es.is_empty() => {
      let saved = prefix.len();
      for (k, val) in es {
        if saved > 0 {
          prefix.push('.');
        }
        prefix.push_str(k);
        pos.push(PathSegment::Key(k.clone()));
        collect_diff_leaf_refs_buf(val, prefix, pos, out);
        pos.pop();
        prefix.truncate(saved);
      }
    }
    ConfigValue::Array(xs) if !xs.is_empty() => {
      let (counts, saved) = (array_spec_id_counts(xs), prefix.len());
      for (i, val) in xs.iter().enumerate() {
        if saved > 0 {
          prefix.push('.');
        }
        let unique = counts.as_ref().zip(val.spec_id()).is_some_and(|(c, id)| c.get(id) == Some(&1));
        push_array_seg(val, i, xs.len(), unique, prefix);
        pos.push(PathSegment::Index(i));
        collect_diff_leaf_refs_buf(val, prefix, pos, out);
        pos.pop();
        prefix.truncate(saved);
      }
    }
    other if !prefix.is_empty() => out.push(DiffLeafRef { path: prefix.clone(), positional_path: pos.clone(), value: other }),
    _ => {}
  }
}
fn apply_cli_overrides_with_origins(value: &mut ConfigValue, overrides: &[(String, String)], file_origins: &mut OriginMap, env_origins: &mut OriginMap) {
  if let ConfigValue::Array(items) = value {
    let _ = apply_cli_overrides_to_items(items, overrides, Some((file_origins, env_origins)), parse_cli_config_value);
    return;
  }
  for (raw_key, raw_val) in overrides {
    let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
    if !segs.is_empty() {
      let opts = SetNestedOpts { into_config: false, lowercase_new: false, allow_array_index: true };
      let _ = set_nested_value(value, &segs, parse_cli_config_value(raw_val), opts, Some(OriginTrack { base_pos: &[], source: "cli", file_origins, env_origins }), None);
    }
  }
}
pub(crate) fn apply_env_and_overrides_generic<'a, E: EnvLookup>(
  merged: &ConfigValue, env_lookup: &E, env_iter: impl Iterator<Item = (&'a str, &'a str)>, opts: EnvOverrideOptions<'_>, file_origins: Option<&mut OriginMap>,
) -> Result<(ConfigValue, OriginMap), Vec<InterpolationIssue>> {
  let EnvOverrideOptions { sources: env_sources, prefix: env_prefix, separator: env_separator, cli_overrides } = opts;
  let (mut pos_vars, mut issues) = (HashMap::new(), Vec::new());
  let mut resolved = interpolate_walk(merged, env_lookup, &[], &mut issues, env_sources.map(|_| &mut pos_vars));
  ensure(issues.is_empty(), || issues)?;
  let mut env_origins: OriginMap = match env_sources {
    Some(sources) => pos_vars
      .into_iter()
      .filter_map(|(p, vars)| {
        let srcs: Vec<String> = vars.iter().filter_map(|v| sources.get(v).map(format_env_source)).collect();
        (!srcs.is_empty()).then(|| (p, srcs.join(", ")))
      })
      .collect(),
    None => HashMap::new(),
  };
  if let Some(prefix) = env_prefix.map(str::trim).filter(|s| !s.is_empty()) {
    let target = match &mut resolved {
      ConfigValue::Array(items) => Some((items.as_mut_slice(), None)),
      ConfigValue::Object(obj) => obj.get_mut("plugins").and_then(ConfigValue::as_array_mut).map(|items| (items.as_mut_slice(), Some(PathSegment::Key("plugins".to_owned())))),
      _ => None,
    };
    if let Some((items, root_seg)) = target {
      let (sep, ctx) = match env_sources {
        Some(sources) => (DEFAULT_ENV_SEPARATOR, Some((sources, root_seg.as_slice(), &mut env_origins))),
        None => (env_separator, None),
      };
      let _ = bind_prefixed_env_core(items, env_iter, prefix, sep, ctx);
    }
  }
  if !cli_overrides.is_empty() {
    match file_origins {
      Some(fo) => apply_cli_overrides_with_origins(&mut resolved, cli_overrides, fo, &mut env_origins),
      None => {
        if let ConfigValue::Array(items) = &mut resolved {
          let _ = bind_cli_overrides(items, cli_overrides);
        }
      }
    }
  }
  Ok((resolved, env_origins))
}
#[derive(Clone, Copy)]
struct CliConfigNode<'a>(&'a ConfigValue);
impl<'de> cordis_integrity::ConfigNode<'de> for CliConfigNode<'de> {
  #[inline]
  fn kind(self) -> cordis_integrity::ConfigNodeKind<'de> {
    use cordis_integrity::ConfigNodeKind as K;
    match self.0 {
      ConfigValue::Null => K::Null,
      ConfigValue::Bool(b) => K::Bool(*b),
      ConfigValue::Int(i) => K::Int(*i),
      ConfigValue::Float(f) => K::Float(*f),
      ConfigValue::String(s) => K::String(s.as_str()),
      ConfigValue::Array(items) => K::Array(items.len()),
      ConfigValue::Object(obj) => K::Object(obj.as_slice().len()),
    }
  }
  #[inline]
  fn array_get(self, index: usize) -> Option<Self> {
    self.0.as_array().and_then(|items| items.get(index)).map(Self)
  }
  #[inline]
  fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
    self.0.as_object_ref().and_then(|obj| obj.as_slice().get(index)).map(|(k, v)| (k.as_str(), Self(v)))
  }
  #[inline]
  fn type_name(self) -> &'static str {
    self.0.kind()
  }
}

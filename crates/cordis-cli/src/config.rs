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
    let cfg = extract_config::<PluginBuildConfig>(v).map_err(|e| PluginPolicyError { path, reason: e.to_string() })?;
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
  let spec = (Some(&env_res.loaded.sources), env_prefix, env_separator, cli_overrides);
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
fn walk_origin_paths(v: &ConfigValue, pos: &mut Vec<PathSegment>, visit_interior: bool, f: &mut impl FnMut(&[PathSegment])) {
  (visit_interior && !pos.is_empty()).then(|| f(pos));
  match v {
    ConfigValue::Object(es) if !es.is_empty() => es.iter().for_each(|(k, val)| _ = (pos.push(PathSegment::Key(k.clone())), walk_origin_paths(val, pos, visit_interior, f), pos.pop())),
    ConfigValue::Array(xs) if !xs.is_empty() => xs.iter().enumerate().for_each(|(i, val)| _ = (pos.push(PathSegment::Index(i)), walk_origin_paths(val, pos, visit_interior, f), pos.pop())),
    _ if !visit_interior && !pos.is_empty() => f(pos),
    _ => {}
  }
}
fn interpolate_string<E: EnvLookup>(
  s: &str, env: &E, base: &[PathSegment], path: &[PathSegRef<'_>], issues: &mut Vec<InterpolationIssue>, pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>, depth: usize,
) -> ConfigValue {
  let (mut used_vars, mut resolved) = (Vec::new(), String::with_capacity(s.len()));
  let mut interp = Interp { env, base, path, issues, used_vars: pos_vars.is_some().then_some(&mut used_vars) };
  expand_template(s, &mut resolved, depth, &mut interp);
  pos_vars.filter(|_| !used_vars.is_empty() && !(base.is_empty() && path.is_empty())).map(|pv| pv.insert(materialize_path(base, path), used_vars));
  ConfigValue::String(resolved)
}
#[inline]
fn is_static_leaf(v: &ConfigValue) -> bool {
  matches!(v, ConfigValue::Null | ConfigValue::Bool(_) | ConfigValue::Int(_) | ConfigValue::Float(_)) || matches!(v, ConfigValue::String(s) if !s.as_bytes().contains(&b'$'))
}
fn find_obj_key_idx(obj: &ConfigObject, seg: &str) -> Option<usize> {
  let s = obj.as_slice();
  s.iter().position(|(k, _)| k.as_bytes() == seg.as_bytes()).or_else(|| s.iter().position(|(k, _)| k.eq_ignore_ascii_case(seg)))
}
fn apply_origin_leaf(origins: &mut Option<OriginTrack<'_>>, pos_path: &mut Vec<PathSegment>, prev: Option<&ConfigValue>, value: &ConfigValue) {
  if let Some(o) = origins.as_mut() {
    prev.into_iter().for_each(|old| walk_origin_paths(old, pos_path, true, &mut |p| _ = (o.file_origins.remove(p), o.env_origins.remove(p))));
    record_leaf_origins(value, pos_path, o.source, o.file_origins);
  }
}
fn is_numeric_index_collision(id: &str, idx: usize, len: usize) -> bool {
  let b = id.as_bytes();
  !b.is_empty() && (b.len() == 1 || b[0] != b'0') && b.iter().all(u8::is_ascii_digit) && id.parse::<usize>().is_ok_and(|n| n < len && n != idx)
}
fn array_spec_id_counts(xs: &[ConfigValue]) -> Option<FxHashMap<&str, usize>> {
  let mut counts: Option<FxHashMap<&str, usize>> = None;
  xs.iter().filter_map(ConfigValue::spec_id).for_each(|id| *counts.get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(xs.len(), Default::default())).entry(id).or_insert(0) += 1);
  counts
}
fn push_array_seg(item: &ConfigValue, idx: usize, len: usize, unique: bool, out: &mut String) {
  if let Some(id) = item.spec_id().filter(|id| unique && !is_numeric_index_collision(id, idx, len)) { out.push_str(id) } else { push_u64(out, idx as u64) }
}
fn format_path_segments(segs: &[PathSegment]) -> String {
  let mut out = String::new();
  segs.iter().for_each(|seg| {
    (!out.is_empty()).then(|| out.push('.'));
    match seg {
      PathSegment::Key(k) => out.push_str(k),
      PathSegment::Index(i) => push_u64(&mut out, *i as u64),
    }
  });
  out
}
#[inline]
fn cow_step<T: Clone>(out: &mut Option<Vec<T>>, slice: &[T], idx: usize, changed: Option<T>, orig: &T) {
  let Some(new_val) = changed else { return out.as_mut().into_iter().for_each(|vec| vec.push(orig.clone())) };
  let v = out.get_or_insert_with(|| Vec::with_capacity(slice.len()));
  if v.is_empty() {
    v.extend_from_slice(&slice[..idx]);
  }
  v.push(new_val);
}
fn interpolate_walk_inner<'a, E: EnvLookup>(
  v: &'a ConfigValue, env: &E, base: &[PathSegment], path: &mut Vec<PathSegRef<'a>>, issues: &mut Vec<InterpolationIssue>, mut pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>,
  depth: usize,
) -> Option<ConfigValue> {
  let true = depth < MAX_INTERPOLATION_DEPTH else {
    push_issue_ref(issues, "", base, path, "interpolation recursion depth limit exceeded");
    return Some(ConfigValue::Null);
  };
  let next_depth = depth + 1;
  let mut step = |val: &'a ConfigValue, seg: PathSegRef<'a>| -> Option<ConfigValue> {
    let false = (is_static_leaf(val) && next_depth < MAX_INTERPOLATION_DEPTH) else { return None };
    path.push(seg);
    let res = interpolate_walk_inner(val, env, base, path, issues, pos_vars.as_deref_mut(), next_depth);
    path.pop();
    res
  };
  match v {
    ConfigValue::String(s) if s.as_bytes().contains(&b'$') => Some(interpolate_string(s, env, base, path, issues, pos_vars, depth)),
    ConfigValue::Array(items) => {
      let mut out = None;
      items.iter().enumerate().for_each(|(idx, item)| cow_step(&mut out, items, idx, step(item, PathSegRef::Index(idx)), item));
      out.map(ConfigValue::Array)
    }
    ConfigValue::Object(entries) => {
      let (slice, mut out) = (entries.as_slice(), None);
      slice.iter().enumerate().for_each(|(idx, pair @ (k, val))| cow_step(&mut out, slice, idx, step(val, PathSegRef::Key(k.as_str())).map(|nv| (k.clone(), nv)), pair));
      out.map(|v| ConfigValue::Object(ConfigObject::from_entries(v)))
    }
    _ => None,
  }
}
fn set_nested_value(
  root: &mut ConfigValue, segments: &[&str], value: ConfigValue, (into_config, lowercase_new, allow_array_index): (bool, bool, bool), mut origins: Option<OriginTrack<'_>>,
  mut canonical: Option<&mut String>,
) -> Option<Vec<String>> {
  let false = segments.is_empty() else { return None };
  let total_segs = segments.len() + usize::from(into_config);
  let (mut resolved_keys, mut pos_path, mut cur) =
    (if canonical.is_none() { Vec::with_capacity(total_segs) } else { Vec::new() }, origins.as_ref().map_or_else(Vec::new, |o| o.base_pos.to_vec()), root);
  for (idx, seg) in into_config.then_some("config").into_iter().chain(segments.iter().copied()).enumerate() {
    let is_last = idx + 1 == total_segs;
    match cur {
      ConfigValue::Object(obj) => {
        let pos = find_obj_key_idx(obj, seg);
        let key = pos.map_or_else(|| if lowercase_new { seg.to_ascii_lowercase() } else { seg.to_owned() }, |p| obj.as_slice()[p].0.clone());
        canonical.as_deref_mut().map_or_else(|| resolved_keys.push(key.clone()), |c| _ = (c.push('.'), c.push_str(&key)));
        origins.is_some().then(|| pos_path.push(PathSegment::Key(key.clone())));
        if is_last {
          apply_origin_leaf(&mut origins, &mut pos_path, pos.map(|p| &obj.as_slice()[p].1), &value);
          if let Some(slot) = obj.get_mut(&key) {
            *slot = value
          } else {
            obj.insert(key, value)
          }
          return Some(resolved_keys);
        }
        pos.is_none().then(|| obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new())));
        cur = obj.get_mut(&key)?;
        let true = (allow_array_index || cur.as_object_mut().is_some()) else { return None };
      }
      ConfigValue::Array(xs) if allow_array_index => {
        let i = seg.parse::<usize>().ok().filter(|&i| i < xs.len())?;
        canonical.as_deref_mut().map_or_else(|| resolved_keys.push(i.to_string()), |c| _ = (c.push('.'), push_u64(c, i as u64)));
        origins.is_some().then(|| pos_path.push(PathSegment::Index(i)));
        if is_last {
          _ = (apply_origin_leaf(&mut origins, &mut pos_path, Some(&xs[i]), &value), xs[i] = value);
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
  let false = (items.is_empty() || overrides.is_empty()) else { return Vec::new() };
  let (index, mut applied) = (DeclPosIndex::build(items), Vec::with_capacity(overrides.len()));
  for (raw_key, raw_val) in overrides {
    let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
    let false = (segs.len() < 2 || segs[1].eq_ignore_ascii_case("id")) else { continue };
    let idx_pos;
    let decl_pos = if let Some(i) = segs[0].parse::<usize>().ok().filter(|&i| i < items.len()) {
      (idx_pos = DeclPos::Top(i), &idx_pos).1
    } else {
      let Some(p) = index.resolve_ci(items, segs[0]) else { continue };
      p
    };
    let Some(target) = entry_by_path_mut(items, decl_pos.as_slice()) else { continue };
    let mut canon = String::with_capacity(target.spec_id().unwrap_or(segs[0]).len() + raw_key.len() + 8);
    canon.push_str(target.spec_id().unwrap_or(segs[0]));
    let base_pos_owned = origins.is_some().then(|| decl_pos_to_path_segments(decl_pos, &[]));
    let track = origins.as_mut().and_then(|(fo, eo)| base_pos_owned.as_deref().map(|bp| OriginTrack { base_pos: bp, source: "cli", file_origins: fo, env_origins: eo }));
    let opts = (!is_reserved_or_existing_field(target, segs[1]), false, true);
    set_nested_value(target, &segs[1..], parse_val(raw_val), opts, track, Some(&mut canon)).into_iter().for_each(|_| applied.push((canon.clone(), raw_key.clone())));
  }
  applied
}
fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
  let mut by_name = None;
  for (i, it) in xs.iter().enumerate() {
    if let ConfigValue::Object(obj) = it {
      for (k, v) in obj.as_slice() {
        if k == "id" && v.as_str() == Some(seg) {
          return Some((i, it));
        }
        if by_name.is_none() && k == "name" && v.as_str() == Some(seg) {
          by_name = Some((i, it));
        }
      }
    }
  }
  by_name.or_else(|| seg.parse::<usize>().ok().and_then(|i| xs.get(i).map(|it| (i, it))))
}
fn collect_diff_leaf_refs_buf<'a>(v: &'a ConfigValue, prefix: &mut String, pos: &mut Vec<PathSegment>, out: &mut Vec<(String, Vec<PathSegment>, &'a ConfigValue)>) {
  match v {
    ConfigValue::Object(es) if !es.is_empty() => {
      let saved = prefix.len();
      es.iter().for_each(|(k, val)| {
        _ = ((saved > 0).then(|| prefix.push('.')), prefix.push_str(k), pos.push(PathSegment::Key(k.clone())));
        _ = (collect_diff_leaf_refs_buf(val, prefix, pos, out), pos.pop(), prefix.truncate(saved));
      });
    }
    ConfigValue::Array(xs) if !xs.is_empty() => {
      let (counts, saved) = (array_spec_id_counts(xs), prefix.len());
      xs.iter().enumerate().for_each(|(i, val)| {
        (saved > 0).then(|| prefix.push('.'));
        let unique = counts.as_ref().zip(val.spec_id()).is_some_and(|(c, id)| c.get(id) == Some(&1));
        _ = (push_array_seg(val, i, xs.len(), unique, prefix), pos.push(PathSegment::Index(i)));
        _ = (collect_diff_leaf_refs_buf(val, prefix, pos, out), pos.pop(), prefix.truncate(saved));
      });
    }
    other if !prefix.is_empty() => out.push((prefix.clone(), pos.clone(), other)),
    _ => {}
  }
}
type EnvOverrideSpec<'a> = (Option<&'a BTreeMap<String, EnvValueSource>>, Option<&'a str>, &'a str, &'a [(String, String)]);
pub(crate) fn apply_env_and_overrides_generic<'a, E: EnvLookup>(
  merged: &ConfigValue, env_lookup: &E, env_iter: impl Iterator<Item = (&'a str, &'a str)>, (env_sources, env_prefix, env_separator, cli_overrides): EnvOverrideSpec<'_>,
  file_origins: Option<&mut OriginMap>,
) -> Result<(ConfigValue, OriginMap), Vec<InterpolationIssue>> {
  let (mut pos_vars, mut issues) = (HashMap::new(), Vec::new());
  let mut resolved = interpolate_walk(merged, env_lookup, &[], &mut issues, env_sources.map(|_| &mut pos_vars));
  ensure(issues.is_empty(), || issues)?;
  let mut env_origins: OriginMap = env_sources.map_or_else(HashMap::new, |sources| {
    pos_vars
      .into_iter()
      .filter_map(|(p, vars)| {
        let srcs: Vec<String> = vars.iter().filter_map(|v| sources.get(v).map(format_env_source)).collect();
        (!srcs.is_empty()).then(|| (p, srcs.join(", ")))
      })
      .collect()
  });
  if let Some(prefix) = env_prefix.map(str::trim).filter(|s| !s.is_empty())
    && let Some((items, root_seg)) = match &mut resolved {
      ConfigValue::Array(items) => Some((items.as_mut_slice(), None)),
      ConfigValue::Object(obj) => obj.get_mut("plugins").and_then(ConfigValue::as_array_mut).map(|items| (items.as_mut_slice(), Some(PathSegment::Key("plugins".to_owned())))),
      _ => None,
    }
  {
    let ctx = env_sources.map(|sources| (sources, root_seg.as_slice(), &mut env_origins));
    _ = bind_prefixed_env_core(items, env_iter, prefix, env_separator, ctx);
  }
  if !cli_overrides.is_empty() {
    match (&mut resolved, file_origins) {
      (ConfigValue::Array(items), Some(fo)) => _ = apply_cli_overrides_to_items(items, cli_overrides, Some((fo, &mut env_origins)), parse_cli_config_value),
      (ConfigValue::Array(items), None) => _ = bind_cli_overrides(items, cli_overrides),
      (other, Some(fo)) => {
        for (raw_key, raw_val) in cli_overrides {
          let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
          let false = segs.is_empty() else { continue };
          let trk = OriginTrack { base_pos: &[], source: "cli", file_origins: fo, env_origins: &mut env_origins };
          _ = set_nested_value(other, &segs, parse_cli_config_value(raw_val), (false, false, true), Some(trk), None);
        }
      }
      _ => {}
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

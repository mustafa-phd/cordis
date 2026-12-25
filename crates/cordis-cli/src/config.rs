use crate::env::{CliEnvResult, EnvLoadOptions, EnvValueSource, ExpandHooks};
use crate::include::group_members;
use crate::ipc::DaemonConfig;
use crate::macros::{FxHashMap, push_u64};
use crate::signing::{PluginBuildConfig, PluginPolicyError, validate_wasm_plugin_path};
use crate::yaml::{apply_patches, overlay_layers_to_patches, parse_overlay_yaml, parse_yaml, resolve_overlay_paths, validate_mode_name};
use crate::{DECL_RESERVED_FIELDS, DEFAULT_CONFIG_PATH, DEFAULT_ENV_SEPARATOR, MAX_CONFIG_FILE_BYTES, MAX_INTERPOLATION_DEPTH, ensure, expand_template, read_bounded_string};
use cordis_package_wasm::WasmResourceProfile;
use cordis_spec::ConfigObject;
use cordis_spec::value::{ConfigValue, PathSegment};
use serde::ser::{SerializeMap as _, SerializeSeq as _};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::Path;

pub_structs! {
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct WorkerConfig {
    base_url: Option<String>, path: String, mode: Option<String>, env: EnvLoadOptions, daemon: DaemonConfig,
    watch: bool, log_level: Option<String>, wasm_profile: Option<WasmResourceProfile>,
    wasm_plugins: Vec<String>, wasm_manifests: Vec<String>, wasm_inject: Vec<String>,
    wasm_fs_root: Option<String>,
    env_allow: Vec<String>, plugin_builds: Vec<PluginBuildConfig>, allow_unsigned_wasm: bool,
    allow_loopback_http: bool, trust_keys: Vec<String>, log_format: Option<cordis_logger::OutputFormat>,
    log_file: Option<String>, log_rotate: Option<String>, log_max_files: Option<usize>,
    ledger_out: Option<String>, config_overrides: Vec<(String, String)>,
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct BuiltinServiceFeature { service: &'static str, feature: &'static str, enabled: bool }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct SourceLocation { filename: String, line: usize, column: usize }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct InterpolationIssue { key: String, path: Vec<PathSegment>, message: String, location: Option<SourceLocation> }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] pub struct InterpolateEnvResponse { value: ConfigValue, issues: Vec<InterpolationIssue> }
  pub struct ResolvedConfig { value: ConfigValue, mode: String, file_origins: OriginMap, env_origins: OriginMap }
}
priv_structs! {
  struct DeclPosIndex { positions: Vec<Vec<PathSegment>>, exact: FxHashMap<String, usize>, lower: FxHashMap<String, usize>, server_pos: Option<usize> }
}
pub fn normalize_config_keys(v: &ConfigValue) -> ConfigValue {
  match v {
    ConfigValue::Array(xs) => {
      let mut out = Vec::with_capacity(xs.len());
      for x in xs {
        out.push(normalize_config_keys(x));
      }
      ConfigValue::Array(out)
    }
    ConfigValue::Object(es) => {
      let mut obj = ConfigObject::with_capacity(es.len());
      for (k, val) in es {
        obj.insert(normalize_key(k).into_owned(), normalize_config_keys(val));
      }
      ConfigValue::Object(obj)
    }
    other => other.clone(),
  }
}
pub(crate) struct ConfigValueJson<'a>(pub(crate) &'a ConfigValue);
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
    }
  }
}
impl WorkerConfig {
  pub(crate) fn validate_plugins(&self) -> Result<(), PluginPolicyError> {
    self.wasm_plugins.iter().try_for_each(|p| validate_wasm_plugin_path(p))?;
    self.plugin_builds.iter().try_for_each(PluginBuildConfig::validate)
  }
}
pub fn validate_log_rotate_spec(raw: &str) -> Result<String, String> {
  raw.parse::<cordis_logger::RotationPolicy>().map(|p| p.to_string())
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
  BuiltinServiceFeature { service: "@cordisjs/server", feature: "server", enabled: cfg!(feature = "server") },
  BuiltinServiceFeature { service: "@cordisjs/http", feature: "http", enabled: cfg!(feature = "http") },
  BuiltinServiceFeature { service: "@cordisjs/timer", feature: "timer", enabled: cfg!(feature = "timer") },
  BuiltinServiceFeature { service: "@cordisjs/ssr", feature: "ssr", enabled: cfg!(feature = "ssr") },
  BuiltinServiceFeature { service: "@cordisjs/template", feature: "template", enabled: cfg!(feature = "template") },
  BuiltinServiceFeature { service: "@cordisjs/hmr", feature: "hmr", enabled: cfg!(feature = "hmr") },
];
pub const fn builtin_service_feature(name: &str) -> Option<BuiltinServiceFeature> {
  match name.as_bytes() {
    b"@cordisjs/server" => Some(BUILTIN_SERVICE_FEATURES[0]),
    b"@cordisjs/http" => Some(BUILTIN_SERVICE_FEATURES[1]),
    b"@cordisjs/timer" => Some(BUILTIN_SERVICE_FEATURES[2]),
    b"@cordisjs/ssr" => Some(BUILTIN_SERVICE_FEATURES[3]),
    b"@cordisjs/template" => Some(BUILTIN_SERVICE_FEATURES[4]),
    b"@cordisjs/hmr" => Some(BUILTIN_SERVICE_FEATURES[5]),
    _ => None,
  }
}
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
pub fn compiled_features() -> Vec<String> {
  COMPILED_FEATURES.iter().filter(|&&(_, on)| on).map(|&(name, _)| name.to_owned()).collect()
}
pub type OriginMap = HashMap<Vec<PathSegment>, String>;
pub trait EnvLookup {
  fn get_var(&self, key: &str) -> Option<&str>;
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
/// Deep-merges two `ConfigValue::Object`s, optionally recording winning file origins for overwritten/new leaves.
pub(crate) fn merge_objects_tracked(base: &ConfigValue, overlay: &ConfigValue, pos_path: &mut Vec<PathSegment>, ov_src: &str, mut origins: Option<&mut OriginMap>) -> ConfigValue {
  let (ConfigValue::Object(b), ConfigValue::Object(o)) = (base, overlay) else {
    if let Some(orig) = origins {
      record_leaf_origins(overlay, pos_path, ov_src, orig);
    }
    return overlay.clone();
  };
  let mut merged = b.clone();
  for (k, v) in o {
    if origins.is_some() {
      pos_path.push(PathSegment::Key(k.clone()));
    }
    let next_val = match merged.get(k) {
      Some(ex) => merge_objects_tracked(ex, v, pos_path, ov_src, origins.as_deref_mut()),
      None => {
        if let Some(orig) = origins.as_deref_mut() {
          record_leaf_origins(v, pos_path, ov_src, orig);
        }
        v.clone()
      }
    };
    if origins.is_some() {
      pos_path.pop();
    }
    merged.insert(k.clone(), next_val);
  }
  ConfigValue::Object(merged)
}
pub fn interpolate_env_with<E: EnvLookup>(v: &ConfigValue, env: &E, base: &[PathSegment]) -> InterpolateEnvResponse {
  let (mut path, mut issues) = (base.to_vec(), Vec::new());
  let value = interpolate_walk(v, env, &mut path, &mut issues, None, 0);
  InterpolateEnvResponse { value, issues }
}
struct Interp<'a, E: EnvLookup> {
  env: &'a E,
  path: &'a [PathSegment],
  issues: &'a mut Vec<InterpolationIssue>,
  used_vars: Option<&'a mut Vec<String>>,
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
    push_issue(self.issues, "", self.path, "interpolation recursion depth limit exceeded");
  }
  fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool> {
    let b = expr.as_bytes();
    let op = b.windows(2).position(|w| w[0] == b':' && (w[1] == b'-' || w[1] == b'?')).map(|p| (p, b[p + 1]));
    match op {
      Some((pos, kind)) if is_var(&expr[..pos]) => {
        let var = &expr[..pos];
        self.record_var(var);
        if let Some(v) = self.env.get_var(var).filter(|v| !v.is_empty()) {
          out.push_str(v);
          return Some(false);
        }
        if kind == b'-' {
          let def_raw = &expr[pos + 2..];
          if def_raw.as_bytes().contains(&b'$') {
            expand_template(def_raw, out, depth + 1, self);
          } else {
            out.push_str(def_raw);
          }
          Some(false)
        } else {
          let custom = &expr[pos + 2..];
          let msg = if custom.is_empty() { format!("missing or empty required environment variable {var}") } else { format!("missing required environment variable {var}: {custom}") };
          push_issue(self.issues, var, self.path, msg);
          Some(false)
        }
      }
      None if is_var(expr) => {
        self.record_var(expr);
        match self.env.get_var(expr) {
          Some(v) => out.push_str(v),
          None => {
            let msg = format!("missing environment variable {expr}");
            push_issue(self.issues, expr, self.path, msg);
          }
        }
        Some(false)
      }
      _ => None,
    }
  }
}
/// Safely coerces a raw environment variable string into a `ConfigValue` scalar.
pub fn coerce_env_scalar(raw: &str) -> ConfigValue {
  if raw.is_empty() { ConfigValue::String(String::new()) } else { crate::yaml::parse_scalar(raw, false) }
}
impl DeclPosIndex {
  fn build(items: &[ConfigValue], prefix: &[PathSegment]) -> Self {
    let mut idx = Self { positions: Vec::with_capacity(items.len()), exact: FxHashMap::with_capacity_and_hasher(items.len(), Default::default()), lower: FxHashMap::default(), server_pos: None };
    let mut cur = Vec::with_capacity(prefix.len() + 4);
    cur.extend_from_slice(prefix);
    idx.visit(items, &mut cur);
    idx
  }
  fn visit(&mut self, items: &[ConfigValue], cur: &mut Vec<PathSegment>) {
    for (i, item) in items.iter().enumerate() {
      cur.push(PathSegment::Index(i));
      let mut slot: Option<usize> = None;
      let mut ensure_slot = |positions: &mut Vec<Vec<PathSegment>>, cur: &Vec<PathSegment>| -> usize {
        *slot.get_or_insert_with(|| {
          let idx = positions.len();
          positions.push(cur.clone());
          idx
        })
      };
      if self.server_pos.is_none() && item.spec_name() == Some("@cordisjs/server") {
        self.server_pos = Some(ensure_slot(&mut self.positions, cur));
      }
      if let Some(id) = item.spec_id()
        && !self.exact.contains_key(id)
      {
        let pos_idx = ensure_slot(&mut self.positions, cur);
        self.exact.insert(id.to_owned(), pos_idx);
        if id.bytes().any(|b| b.is_ascii_uppercase()) {
          self.lower.entry(id.to_ascii_lowercase()).or_insert(pos_idx);
        }
      }
      if let Some(members) = group_members(item) {
        cur.push(PathSegment::Key("config".to_owned()));
        self.visit(members, cur);
        cur.pop();
      }
      cur.pop();
    }
  }
  fn get_ci(&self, id: &str) -> Option<&[PathSegment]> {
    if let Some(&i) = self.exact.get(id) {
      return Some(self.positions[i].as_slice());
    }
    if id.bytes().any(|b| b.is_ascii_uppercase()) {
      let low = id.to_ascii_lowercase();
      if let Some(&i) = self.exact.get(&low).or_else(|| self.lower.get(&low)) {
        return Some(self.positions[i].as_slice());
      }
    } else if let Some(&i) = self.lower.get(id) {
      return Some(self.positions[i].as_slice());
    }
    (id.eq_ignore_ascii_case("server") || id.eq_ignore_ascii_case("@cordisjs/server")).then_some(self.server_pos).flatten().map(|i| self.positions[i].as_slice())
  }
}
pub struct OriginTrack<'a> {
  pub base_pos: &'a [PathSegment],
  pub source: &'a str,
  pub file_origins: &'a mut OriginMap,
  pub env_origins: &'a mut OriginMap,
}
/// Scans `env` in a single linear pass (no regex) for variables matching `prefix`
/// and binds coerced scalar values into matching declarations in `items`.
pub fn bind_prefixed_env(items: &mut [ConfigValue], env: &HashMap<String, String>, prefix: &str, separator: &str) -> Vec<(String, String)> {
  if env.is_empty() {
    return Vec::new();
  }
  bind_prefixed_env_iter(items, env.iter().map(|(k, v)| (k.as_str(), v.as_str())), prefix, separator)
}

fn bind_prefixed_env_iter<'a>(items: &mut [ConfigValue], env: impl Iterator<Item = (&'a str, &'a str)>, prefix: &str, separator: &str) -> Vec<(String, String)> {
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
  matches.sort_unstable_by_key(|(k, _, _)| *k);
  if matches.is_empty() {
    return Vec::new();
  }
  let index = DeclPosIndex::build(items, &[]);
  let mut applied = Vec::with_capacity(matches.len());
  let mut segs: Vec<&str> = Vec::with_capacity(6);
  for (env_var, rest, raw_val) in matches {
    segs.clear();
    segs.extend(rest.split(sep));
    if segs.len() < 2 || segs.iter().any(|s| s.is_empty()) || segs[1].eq_ignore_ascii_case("id") {
      continue;
    }
    let Some(pos) = index.get_ci(segs[0]) else { continue };
    let Some(decl) = resolve_items_pos_path_mut(items, pos) else { continue };
    let Some(decl_id) = decl.spec_id().map(str::to_owned) else { continue };
    let into_cfg = !is_reserved_or_existing_field(decl, segs[1]) && decl.get("config").and_then(ConfigValue::as_object_ref).is_some();
    if let Some(keys) = set_decl_field(decl, &segs[1..], coerce_env_scalar(raw_val), into_cfg, true, false, None) {
      applied.push((format_canonical_path(&decl_id, &keys), env_var.to_owned()));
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
        if let Some(val) = es.get(seg) {
          push(&mut sem, seg);
          pos.push(PathSegment::Key(seg.to_owned()));
          cur = val;
        } else if cur.spec_name().is_some()
          && let Some(val) = es.get("config").and_then(ConfigValue::as_object_ref).and_then(|c| c.get(seg))
        {
          push(&mut sem, "config");
          push(&mut sem, seg);
          pos.extend([PathSegment::Key("config".into()), PathSegment::Key(seg.to_owned())]);
          cur = val;
        } else {
          return None;
        }
      }
      ConfigValue::Array(xs) => {
        let (idx, item) = find_array_element(xs, seg)?;
        if !sem.is_empty() {
          sem.push('.');
        }
        push_array_semantic_segment_single(xs, item, idx, &mut sem);
        pos.push(PathSegment::Index(idx));
        cur = item;
      }
      _ => return None,
    }
  }
  Some((cur, sem, pos))
}
pub fn lookup_config_key<'a>(v: &'a ConfigValue, key_path: &str) -> Option<&'a ConfigValue> {
  lookup_config_key_with_paths(v, key_path).map(|(val, _, _)| val)
}
pub(crate) struct DiffLeafRef<'a> {
  pub(crate) path: String,
  pub(crate) positional_path: Vec<PathSegment>,
  pub(crate) value: &'a ConfigValue,
}
pub fn bind_cli_overrides(items: &mut [ConfigValue], overrides: &[(String, String)]) -> Vec<(String, String)> {
  apply_cli_overrides_to_items(items, overrides, None, parse_cli_config_value)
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
      let mut before_map: FxHashMap<&str, &DiffLeafRef<'_>> = FxHashMap::with_capacity_and_hasher(before.len(), Default::default());
      for leaf in &before {
        before_map.insert(leaf.path.as_str(), leaf);
      }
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
  let (resolved_value, env_origins) =
    apply_env_and_overrides_to_value(&merged, env_res.loaded.env.as_map(), Some(&env_res.loaded.sources), env_prefix, DEFAULT_ENV_SEPARATOR, cli_overrides, Some(&mut file_origins)).map_err(
      |issues| {
        issues
          .iter()
          .map(|iss| {
            let loc = iss.location.as_ref().map_or_else(|| format!("{cs}:1:1"), |l| format!("{}:{}:{}", if l.filename.is_empty() { cs.as_str() } else { l.filename.as_str() }, l.line, l.column));
            let kp = format_path_segments(&iss.path);
            if kp.is_empty() { format!("{loc}: {}", iss.message) } else { format!("{loc} ({kp}): {}", iss.message) }
          })
          .collect::<Vec<_>>()
          .join("; ")
      },
    )?;
  Ok(ResolvedConfig { value: resolved_value, mode, file_origins, env_origins })
}

pub(crate) fn disabled_optional_features() -> Vec<&'static str> {
  COMPILED_FEATURES[2..].iter().filter(|&&(_, on)| !on).map(|&(name, _)| name).collect()
}

fn record_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, source: &str, out: &mut OriginMap) {
  match v {
    ConfigValue::Object(es) if !es.is_empty() => {
      for (k, val) in es {
        pos_path.push(PathSegment::Key(k.clone()));
        record_leaf_origins(val, pos_path, source, out);
        pos_path.pop();
      }
    }
    ConfigValue::Array(xs) if !xs.is_empty() => {
      for (i, val) in xs.iter().enumerate() {
        pos_path.push(PathSegment::Index(i));
        record_leaf_origins(val, pos_path, source, out);
        pos_path.pop();
      }
    }
    _ if !pos_path.is_empty() => {
      out.insert(pos_path.clone(), source.to_owned());
    }
    _ => {}
  }
}

fn push_issue(issues: &mut Vec<InterpolationIssue>, key: &str, path: &[PathSegment], msg: impl Into<String>) {
  issues.push(InterpolationIssue { key: key.to_owned(), path: path.to_vec(), message: msg.into(), location: None });
}

fn interpolate_walk<E: EnvLookup>(
  v: &ConfigValue, env: &E, path: &mut Vec<PathSegment>, issues: &mut Vec<InterpolationIssue>, mut pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>, depth: usize,
) -> ConfigValue {
  if depth >= MAX_INTERPOLATION_DEPTH {
    push_issue(issues, "", path, "interpolation recursion depth limit exceeded");
    return ConfigValue::Null;
  }
  match v {
    ConfigValue::String(s) if s.as_bytes().contains(&b'$') => {
      let mut used_vars = Vec::new();
      let mut resolved = String::with_capacity(s.len());
      let mut interp = Interp { env, path, issues, used_vars: pos_vars.is_some().then_some(&mut used_vars) };
      expand_template(s, &mut resolved, depth, &mut interp);
      if !used_vars.is_empty()
        && let Some(pv) = pos_vars
        && !path.is_empty()
      {
        pv.insert(path.clone(), used_vars);
      }
      ConfigValue::String(resolved)
    }
    ConfigValue::Array(items) => {
      let next_depth = depth + 1;
      let mut out = Vec::with_capacity(items.len());
      for (idx, item) in items.iter().enumerate() {
        if next_depth < MAX_INTERPOLATION_DEPTH {
          match item {
            ConfigValue::Null | ConfigValue::Bool(_) | ConfigValue::Int(_) | ConfigValue::Float(_) => {
              out.push(item.clone());
              continue;
            }
            ConfigValue::String(s) if !s.as_bytes().contains(&b'$') => {
              out.push(item.clone());
              continue;
            }
            _ => {}
          }
        }
        path.push(PathSegment::Index(idx));
        out.push(interpolate_walk(item, env, path, issues, pos_vars.as_deref_mut(), next_depth));
        path.pop();
      }
      ConfigValue::Array(out)
    }
    ConfigValue::Object(entries) => {
      let next_depth = depth + 1;
      let mut obj = ConfigObject::with_capacity(entries.len());
      for (k, val) in entries {
        if next_depth < MAX_INTERPOLATION_DEPTH {
          match val {
            ConfigValue::Null | ConfigValue::Bool(_) | ConfigValue::Int(_) | ConfigValue::Float(_) => {
              obj.insert(k.clone(), val.clone());
              continue;
            }
            ConfigValue::String(s) if !s.as_bytes().contains(&b'$') => {
              obj.insert(k.clone(), val.clone());
              continue;
            }
            _ => {}
          }
        }
        path.push(PathSegment::Key(k.clone()));
        let resolved_val = interpolate_walk(val, env, path, issues, pos_vars.as_deref_mut(), next_depth);
        let key = match path.pop() {
          Some(PathSegment::Key(k)) => k,
          _ => k.clone(),
        };
        obj.insert(key, resolved_val);
      }
      ConfigValue::Object(obj)
    }
    _ => v.clone(),
  }
}

fn is_var(s: &str) -> bool {
  let b = s.as_bytes();
  !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

fn resolve_pos_path_mut<'a>(mut cur: &'a mut ConfigValue, pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
  for seg in pos_path {
    cur = match (cur, seg) {
      (ConfigValue::Array(xs), PathSegment::Index(i)) => xs.get_mut(*i)?,
      (ConfigValue::Object(o), PathSegment::Key(k)) => o.get_mut(k)?,
      _ => return None,
    };
  }
  Some(cur)
}

fn resolve_items_pos_path_mut<'a>(items: &'a mut [ConfigValue], pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
  let (PathSegment::Index(first), rest) = (pos_path.first()?, &pos_path[1..]) else { return None };
  resolve_pos_path_mut(items.get_mut(*first)?, rest)
}

fn resolve_obj_key(obj: &ConfigObject, seg: &str, lowercase_new: bool) -> String {
  if obj.contains_key(seg) {
    seg.to_owned()
  } else if let Some((k, _)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(seg)) {
    k.clone()
  } else if lowercase_new {
    seg.to_ascii_lowercase()
  } else {
    seg.to_owned()
  }
}

fn remove_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, file_origins: &mut OriginMap, env_origins: &mut OriginMap) {
  if !pos_path.is_empty() {
    file_origins.remove(pos_path);
    env_origins.remove(pos_path);
  }
  match v {
    ConfigValue::Object(es) => {
      for (k, val) in es {
        pos_path.push(PathSegment::Key(k.clone()));
        remove_leaf_origins(val, pos_path, file_origins, env_origins);
        pos_path.pop();
      }
    }
    ConfigValue::Array(xs) => {
      for (i, val) in xs.iter().enumerate() {
        pos_path.push(PathSegment::Index(i));
        remove_leaf_origins(val, pos_path, file_origins, env_origins);
        pos_path.pop();
      }
    }
    _ => {}
  }
}

fn apply_origin_leaf(origins: &mut Option<OriginTrack<'_>>, pos_path: &mut Vec<PathSegment>, prev: Option<&ConfigValue>, value: &ConfigValue) {
  if let Some(o) = origins.as_mut() {
    if let Some(old) = prev {
      remove_leaf_origins(old, pos_path, o.file_origins, o.env_origins);
    }
    record_leaf_origins(value, pos_path, o.source, o.file_origins);
  }
}

fn set_nested_value(root: &mut ConfigValue, segments: &[&str], value: ConfigValue, lowercase_new: bool, allow_array_index: bool, mut origins: Option<OriginTrack<'_>>) -> Option<Vec<String>> {
  if segments.is_empty() {
    return None;
  }
  let (mut resolved_keys, mut pos_path, mut cur) = (Vec::with_capacity(segments.len()), origins.as_ref().map_or_else(Vec::new, |o| o.base_pos.to_vec()), root);
  for (idx, seg) in segments.iter().enumerate() {
    let is_last = idx + 1 == segments.len();
    match cur {
      ConfigValue::Object(obj) => {
        let key = resolve_obj_key(obj, seg, lowercase_new);
        resolved_keys.push(key.clone());
        if origins.is_some() {
          pos_path.push(PathSegment::Key(key.clone()));
        }
        if is_last {
          apply_origin_leaf(&mut origins, &mut pos_path, obj.get(&key), &value);
          obj.insert(key, value);
          return Some(resolved_keys);
        }
        if !obj.contains_key(&key) {
          obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
        }
        cur = obj.get_mut(&key)?;
        if !allow_array_index {
          cur.as_object_mut()?;
        }
      }
      ConfigValue::Array(xs) if allow_array_index => {
        let i = seg.parse::<usize>().ok().filter(|&i| i < xs.len())?;
        resolved_keys.push(i.to_string());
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

fn is_reserved_or_existing_field(decl: &ConfigValue, first: &str) -> bool {
  DECL_RESERVED_FIELDS.iter().any(|f| f.eq_ignore_ascii_case(first)) || decl.as_object_ref().is_some_and(|o| o.iter().any(|(k, _)| k.eq_ignore_ascii_case(first)))
}

fn format_canonical_path(decl_id: &str, keys: &[String]) -> String {
  let mut out = String::with_capacity(decl_id.len() + keys.iter().map(|k| k.len() + 1).sum::<usize>());
  out.push_str(decl_id);
  for key in keys {
    out.push('.');
    out.push_str(key);
  }
  out
}

fn set_decl_field(decl: &mut ConfigValue, segs: &[&str], value: ConfigValue, into_config: bool, lowercase_new: bool, allow_array_index: bool, origins: Option<OriginTrack<'_>>) -> Option<Vec<String>> {
  if into_config {
    let mut path = Vec::with_capacity(segs.len() + 1);
    path.push("config");
    path.extend_from_slice(segs);
    set_nested_value(decl, &path, value, lowercase_new, allow_array_index, origins)
  } else {
    set_nested_value(decl, segs, value, lowercase_new, allow_array_index, origins)
  }
}

fn apply_cli_overrides_to_items(
  items: &mut [ConfigValue], overrides: &[(String, String)], mut origins: Option<(&mut OriginMap, &mut OriginMap)>, parse_val: impl Fn(&str) -> ConfigValue,
) -> Vec<(String, String)> {
  if items.is_empty() || overrides.is_empty() {
    return Vec::new();
  }
  let index = DeclPosIndex::build(items, &[]);
  let mut applied = Vec::with_capacity(overrides.len());
  for (raw_key, raw_val) in overrides {
    let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 || segs[1].eq_ignore_ascii_case("id") {
      continue;
    }
    let idx_pos;
    let pos: &[PathSegment] = if let Some(i) = segs[0].parse::<usize>().ok().filter(|&i| i < items.len()) {
      idx_pos = [PathSegment::Index(i)];
      &idx_pos
    } else if let Some(p) = index.get_ci(segs[0]) {
      p
    } else {
      continue;
    };
    let Some(target) = resolve_items_pos_path_mut(items, pos) else { continue };
    let decl_id = target.spec_id().unwrap_or(segs[0]).to_owned();
    let track = origins.as_mut().map(|(fo, eo)| OriginTrack { base_pos: pos, source: "cli", file_origins: fo, env_origins: eo });
    let into_cfg = !is_reserved_or_existing_field(target, segs[1]);
    if let Some(keys) = set_decl_field(target, &segs[1..], parse_val(raw_val), into_cfg, false, true, track) {
      applied.push((format_canonical_path(&decl_id, &keys), raw_key.clone()));
    }
  }
  applied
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

fn push_array_semantic_segment(item: &ConfigValue, idx: usize, len: usize, counts: Option<&FxHashMap<&str, usize>>, out: &mut String) {
  if let Some(counts) = counts
    && let Some(id) = item.spec_id()
    && counts.get(id) == Some(&1)
    && !is_numeric_index_collision(id, idx, len)
  {
    out.push_str(id);
  } else {
    push_u64(out, idx as u64);
  }
}

fn push_array_semantic_segment_single(xs: &[ConfigValue], item: &ConfigValue, idx: usize, out: &mut String) {
  if let Some(id) = item.spec_id()
    && xs.iter().enumerate().all(|(i, other)| i == idx || other.spec_id() != Some(id))
    && !is_numeric_index_collision(id, idx, xs.len())
  {
    out.push_str(id);
  } else {
    push_u64(out, idx as u64);
  }
}

fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
  xs.iter()
    .enumerate()
    .find(|(_, it)| it.spec_id() == Some(seg))
    .or_else(|| xs.iter().enumerate().find(|(_, it)| it.spec_name() == Some(seg)))
    .or_else(|| seg.parse::<usize>().ok().and_then(|i| xs.get(i).map(|it| (i, it))))
}

pub(crate) fn collect_diff_leaf_refs<'a>(v: &'a ConfigValue, prefix: &str, pos: &mut Vec<PathSegment>, out: &mut Vec<DiffLeafRef<'a>>) {
  let mut buf = String::with_capacity(prefix.len() + 64);
  buf.push_str(prefix);
  collect_diff_leaf_refs_buf(v, &mut buf, pos, out);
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
      let counts = array_spec_id_counts(xs);
      let saved = prefix.len();
      for (i, val) in xs.iter().enumerate() {
        if saved > 0 {
          prefix.push('.');
        }
        push_array_semantic_segment(val, i, xs.len(), counts.as_ref(), prefix);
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

fn format_path_segments(segs: &[PathSegment]) -> String {
  let mut out = String::new();
  for seg in segs {
    if !out.is_empty() {
      out.push('.');
    }
    match seg {
      PathSegment::Key(k) => out.push_str(k),
      PathSegment::Index(i) => {
        let _ = write!(out, "{i}");
      }
    }
  }
  out
}

fn format_env_source(src: &EnvValueSource) -> String {
  match src {
    EnvValueSource::File { file, line } => format!("{file}:{line}"),
    EnvValueSource::ProcessEnv => "process.env".to_owned(),
  }
}

fn apply_prefixed_env_to_items<'a>(
  items: &mut [ConfigValue], env_iter: impl Iterator<Item = (&'a str, &'a str)>, prefix: &str, separator: &str, sources: &BTreeMap<String, EnvValueSource>, root_prefix: &[PathSegment],
  env_origins: &mut OriginMap,
) {
  if prefix.is_empty() || items.is_empty() {
    return;
  }
  let sep = if separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { separator };
  let prefix_has_sep = prefix.ends_with(sep);
  let mut matches: Vec<(&str, &str, &str)> = env_iter
    .filter_map(|(k, v)| {
      let after = k.strip_prefix(prefix)?;
      let rest = if prefix_has_sep { after } else { after.strip_prefix(sep)? };
      (!rest.is_empty() && !rest.contains('\0')).then_some((k, rest, v))
    })
    .collect();
  if matches.is_empty() {
    return;
  }
  matches.sort_unstable_by_key(|(k, _, _)| *k);
  let index = DeclPosIndex::build(items, root_prefix);
  let mut segs: Vec<&str> = Vec::with_capacity(6);
  for (env_var, rest, raw_val) in matches {
    segs.clear();
    segs.extend(rest.split(sep));
    if segs.len() < 2 || segs.iter().any(|s| s.is_empty()) || segs[1].eq_ignore_ascii_case("id") {
      continue;
    }
    let Some(full_pos) = index.get_ci(segs[0]) else { continue };
    let item_pos = &full_pos[root_prefix.len()..];
    let Some(decl) = resolve_items_pos_path_mut(items, item_pos) else { continue };
    if decl.spec_id().is_none() {
      continue;
    }
    let into_cfg = !is_reserved_or_existing_field(decl, segs[1]) && decl.get("config").and_then(ConfigValue::as_object_ref).is_some();
    if let Some(keys) = set_decl_field(decl, &segs[1..], coerce_env_scalar(raw_val), into_cfg, true, false, None) {
      let mut pos_path = Vec::with_capacity(full_pos.len() + keys.len());
      pos_path.extend_from_slice(full_pos);
      pos_path.extend(keys.into_iter().map(PathSegment::Key));
      let src = sources.get(env_var).map_or_else(|| "process.env".to_owned(), format_env_source);
      env_origins.insert(pos_path, format!("EnvPrefixed({env_var} via {src})"));
    }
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
      let _ = set_nested_value(value, &segs, parse_cli_config_value(raw_val), false, true, Some(OriginTrack { base_pos: &[], source: "cli", file_origins, env_origins }));
    }
  }
}

pub(crate) fn apply_env_and_overrides_to_value(
  merged: &ConfigValue, env_map: &BTreeMap<String, String>, env_sources: Option<&BTreeMap<String, EnvValueSource>>, env_prefix: Option<&str>, env_separator: &str, cli_overrides: &[(String, String)],
  file_origins: Option<&mut OriginMap>,
) -> Result<(ConfigValue, OriginMap), Vec<InterpolationIssue>> {
  apply_env_and_overrides_generic(merged, env_map, env_map.iter().map(|(k, v)| (k.as_str(), v.as_str())), env_sources, env_prefix, env_separator, cli_overrides, file_origins)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_env_and_overrides_generic<'a, E: EnvLookup>(
  merged: &ConfigValue, env_lookup: &E, env_iter: impl Iterator<Item = (&'a str, &'a str)>, env_sources: Option<&BTreeMap<String, EnvValueSource>>, env_prefix: Option<&str>, env_separator: &str,
  cli_overrides: &[(String, String)], file_origins: Option<&mut OriginMap>,
) -> Result<(ConfigValue, OriginMap), Vec<InterpolationIssue>> {
  let (mut pos_vars, mut path, mut issues) = (HashMap::new(), Vec::new(), Vec::new());
  let mut resolved = interpolate_walk(merged, env_lookup, &mut path, &mut issues, env_sources.map(|_| &mut pos_vars), 0);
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
      if let Some(sources) = env_sources {
        apply_prefixed_env_to_items(items, env_iter, prefix, DEFAULT_ENV_SEPARATOR, sources, root_seg.as_slice(), &mut env_origins);
      } else {
        let _ = bind_prefixed_env_iter(items, env_iter, prefix, env_separator);
      }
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

#[derive(Debug)]
struct ConfigDeError(String);
impl std::fmt::Display for ConfigDeError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for ConfigDeError {}
impl serde::de::Error for ConfigDeError {
  fn custom<T: std::fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}

struct ConfigValueDeserializer<'de> {
  val: &'de ConfigValue,
  normalize_keys: bool,
  skip_null_fields: bool,
  depth: usize,
}

impl<'de> ConfigValueDeserializer<'de> {
  fn child(&self, val: &'de ConfigValue) -> Result<Self, ConfigDeError> {
    let depth = self.depth + 1;
    if depth > crate::MAX_EVAL_DEPTH {
      return Err(ConfigDeError(format!("config nesting depth exceeds maximum ({})", crate::MAX_EVAL_DEPTH)));
    }
    Ok(Self { val, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields, depth })
  }
}

struct CvSeqAccess<'de> {
  iter: std::slice::Iter<'de, ConfigValue>,
  normalize_keys: bool,
  skip_null_fields: bool,
  depth: usize,
}
impl<'de> serde::de::SeqAccess<'de> for CvSeqAccess<'de> {
  type Error = ConfigDeError;
  fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    self.iter.next().map(|val| seed.deserialize(ConfigValueDeserializer { val, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields, depth: self.depth })).transpose()
  }
  fn size_hint(&self) -> Option<usize> {
    Some(self.iter.len())
  }
}

struct CvDirectMapAccess<'de, I> {
  iter: I,
  next_val: Option<&'de ConfigValue>,
  normalize_keys: bool,
  skip_null_fields: bool,
  depth: usize,
}
impl<'de, I: Iterator<Item = &'de (String, ConfigValue)>> serde::de::MapAccess<'de> for CvDirectMapAccess<'de, I> {
  type Error = ConfigDeError;
  fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    for (k, v) in self.iter.by_ref() {
      if self.skip_null_fields && matches!(v, ConfigValue::Null) {
        continue;
      }
      self.next_val = Some(v);
      let key_de: serde::de::value::StrDeserializer<'de, ConfigDeError> = serde::de::IntoDeserializer::into_deserializer(k.as_str());
      return seed.deserialize(key_de).map(Some);
    }
    Ok(None)
  }
  fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let val = self.next_val.take().ok_or_else(|| ConfigDeError("missing map value".into()))?;
    seed.deserialize(ConfigValueDeserializer { val, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields, depth: self.depth })
  }
}

struct CvMapAccess<'de> {
  entries: std::vec::IntoIter<(std::borrow::Cow<'de, str>, &'de ConfigValue)>,
  next_val: Option<&'de ConfigValue>,
  normalize_keys: bool,
  skip_null_fields: bool,
  depth: usize,
}
impl<'de> serde::de::MapAccess<'de> for CvMapAccess<'de> {
  type Error = ConfigDeError;
  fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    let Some((k, v)) = self.entries.next() else {
      return Ok(None);
    };
    self.next_val = Some(v);
    let key_de: serde::de::value::CowStrDeserializer<'de, ConfigDeError> = serde::de::IntoDeserializer::into_deserializer(k);
    seed.deserialize(key_de).map(Some)
  }
  fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let val = self.next_val.take().ok_or_else(|| ConfigDeError("missing map value".into()))?;
    seed.deserialize(ConfigValueDeserializer { val, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields, depth: self.depth })
  }
  fn size_hint(&self) -> Option<usize> {
    Some(self.entries.len())
  }
}

struct CvEnumAccess<'de> {
  key: &'de str,
  val: ConfigValueDeserializer<'de>,
}
impl<'de> serde::de::EnumAccess<'de> for CvEnumAccess<'de> {
  type Error = ConfigDeError;
  type Variant = ConfigValueDeserializer<'de>;
  fn variant_seed<V: serde::de::DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error> {
    let key_de: serde::de::value::StrDeserializer<'de, ConfigDeError> = serde::de::IntoDeserializer::into_deserializer(self.key);
    Ok((seed.deserialize(key_de)?, self.val))
  }
}
impl<'de> serde::de::VariantAccess<'de> for ConfigValueDeserializer<'de> {
  type Error = ConfigDeError;
  fn unit_variant(self) -> Result<(), Self::Error> {
    match self.val {
      ConfigValue::Null => Ok(()),
      other => Err(ConfigDeError(format!("expected unit variant, got {}", other.kind()))),
    }
  }
  fn newtype_variant_seed<T: serde::de::DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Self::Error> {
    seed.deserialize(self)
  }
  fn tuple_variant<V: serde::de::Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    serde::Deserializer::deserialize_seq(self, visitor)
  }
  fn struct_variant<V: serde::de::Visitor<'de>>(self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    serde::Deserializer::deserialize_map(self, visitor)
  }
}

impl<'de> serde::Deserializer<'de> for ConfigValueDeserializer<'de> {
  type Error = ConfigDeError;
  fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self.val {
      ConfigValue::Null => visitor.visit_unit(),
      ConfigValue::Bool(b) => visitor.visit_bool(*b),
      ConfigValue::Int(i) => visitor.visit_i64(*i),
      ConfigValue::Float(f) => {
        if !f.is_finite() {
          return Err(ConfigDeError(format!("non-finite float `{f}` is not allowed in config")));
        }
        visitor.visit_f64(*f)
      }
      ConfigValue::String(s) => visitor.visit_borrowed_str(s),
      ConfigValue::Array(xs) => {
        let depth = self.depth + 1;
        if depth > crate::MAX_EVAL_DEPTH {
          return Err(ConfigDeError(format!("config nesting depth exceeds maximum ({})", crate::MAX_EVAL_DEPTH)));
        }
        visitor.visit_seq(CvSeqAccess { iter: xs.iter(), normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields, depth })
      }
      ConfigValue::Object(obj) => {
        let depth = self.depth + 1;
        if depth > crate::MAX_EVAL_DEPTH {
          return Err(ConfigDeError(format!("config nesting depth exceeds maximum ({})", crate::MAX_EVAL_DEPTH)));
        }
        if !self.normalize_keys || !obj.iter().any(|(k, _)| needs_normalize_key(k)) {
          return visitor.visit_map(CvDirectMapAccess { iter: obj.iter(), next_val: None, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields, depth });
        }
        let mut entries: Vec<(std::borrow::Cow<'de, str>, &'de ConfigValue)> = Vec::with_capacity(obj.len());
        let mut idx_by_key: FxHashMap<std::borrow::Cow<'de, str>, usize> = FxHashMap::with_capacity_and_hasher(obj.len(), Default::default());
        for (k, v) in obj.iter() {
          let key = normalize_key(k);
          if self.skip_null_fields && matches!(v, ConfigValue::Null) {
            if let Some(pos) = idx_by_key.remove(&key) {
              entries[pos].1 = v;
            }
          } else if let Some(&pos) = idx_by_key.get(&key) {
            entries[pos].1 = v;
          } else {
            idx_by_key.insert(key.clone(), entries.len());
            entries.push((key, v));
          }
        }
        if self.skip_null_fields {
          entries.retain(|(_, v)| !matches!(v, ConfigValue::Null));
        }
        visitor.visit_map(CvMapAccess { entries: entries.into_iter(), next_val: None, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields, depth })
      }
    }
  }
  fn deserialize_option<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    if matches!(self.val, ConfigValue::Null) { visitor.visit_none() } else { visitor.visit_some(self) }
  }
  fn deserialize_newtype_struct<V: serde::de::Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }
  fn deserialize_enum<V: serde::de::Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    match self.val {
      ConfigValue::String(s) => {
        let de: serde::de::value::StrDeserializer<'de, ConfigDeError> = serde::de::IntoDeserializer::into_deserializer(s.as_str());
        visitor.visit_enum(de)
      }
      ConfigValue::Object(obj) if obj.len() == 1 => {
        let (k, v) = obj.iter().next().ok_or_else(|| ConfigDeError("empty enum object".into()))?;
        let child = self.child(v)?;
        visitor.visit_enum(CvEnumAccess { key: k.as_str(), val: child })
      }
      other => Err(ConfigDeError(format!("expected string or single-entry object for enum, got {}", other.kind()))),
    }
  }
  fn deserialize_ignored_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_unit()
  }
  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
    unit unit_struct seq tuple tuple_struct map struct identifier
  }
}

pub(crate) fn deserialize_config_value<T: serde::de::DeserializeOwned>(v: &ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Result<T, String> {
  T::deserialize(ConfigValueDeserializer { val: v, normalize_keys, skip_null_fields, depth: 0 }).map_err(|e| e.0)
}

pub(crate) fn extract_config<T: serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, String> {
  deserialize_config_value(v, true, false)
}

#[inline]
fn needs_normalize_key(k: &str) -> bool {
  k.as_bytes().first().is_some_and(u8::is_ascii_lowercase) && k.bytes().any(|b| b.is_ascii_uppercase())
}

fn normalize_key(k: &str) -> std::borrow::Cow<'_, str> {
  if !needs_normalize_key(k) {
    return std::borrow::Cow::Borrowed(k);
  }
  let mut out = String::with_capacity(k.len() + 4);
  for (i, ch) in k.chars().enumerate() {
    if ch.is_ascii_uppercase() {
      if i > 0 && !out.ends_with('_') {
        out.push('_');
      }
      out.push(ch.to_ascii_lowercase());
    } else {
      out.push(ch);
    }
  }
  std::borrow::Cow::Owned(out)
}

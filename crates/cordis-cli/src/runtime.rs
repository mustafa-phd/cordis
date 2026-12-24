//! Cordis CLI runtime: configuration types, YAML/overlay/include loader,
//! diagnostics & integrity commands, built-in service registry, debouncer, and worker/supervisor.

macro_rules! ref_getters {
  ($($(#[$m:meta])* $fn:ident -> $ty:ty : |$s:ident| $body:expr);* $(;)?) => {
    $($(#[$m])* pub fn $fn(&self) -> $ty { let $s = self; $body })*
  };
}

pub mod config {
  use cordis_package_wasm::WasmResourceProfile;
  use cordis_spec::ConfigValue;
  use serde::ser::{SerializeMap, SerializeSeq, Serializer};
  use serde::{Deserialize, Serialize};
  use std::fmt;
  pub const EXIT_CODE_RELOAD: i32 = 51;
  pub const EXIT_CODE_FATAL: i32 = 52;
  pub const DEFAULT_CONFIG_PATH: &str = "./cordis.yml";
  pub const DEFAULT_DEV_DEBOUNCE_MS: u64 = 150;
  pub const DEFAULT_DEV_HMR_PORT: u16 = 0;
  pub const DEFAULT_SECRET_KEY_PATH: &str = "./cordis.ml-dsa-65.sk";
  pub const DEFAULT_PUBLIC_KEY_PATH: &str = "./cordis.ml-dsa-65.pk";
  pub use crate::cli::env::{DEFAULT_ENV_PREFIX, EnvLoadOptions};
  #[cfg(not(target_arch = "wasm32"))]
  pub use crate::runtime::decl_support::build_types::validate_secret_key_permissions;
  pub use crate::runtime::decl_support::build_types::{
    BuildRunOptions, DEFAULT_IGNORED_WATCH_DIRS, DEFAULT_WASM_BUILD_TARGET, PluginBuildConfig, PluginPolicyError, PluginToolchain, SUPPORTED_WIT_WORLDS, validate_wasm_plugin_path, validate_wit_world,
  };
  pub(super) use crate::runtime::decl_support::decl::{extract_config, normalize_key, walk_config_objects};
  pub use crate::runtime::decl_support::decl::{load_confined_sidecar_manifest, load_wasm_manifest_file};
  pub fn normalize_config_keys(v: &ConfigValue) -> ConfigValue {
    match v {
      ConfigValue::Array(xs) => ConfigValue::Array(xs.iter().map(normalize_config_keys).collect()),
      ConfigValue::Object(es) => ConfigValue::object(es.iter().map(|(k, v)| (normalize_key(k).into_owned(), normalize_config_keys(v))).collect::<Vec<_>>()),
      other => other.clone(),
    }
  }
  pub(super) struct ConfigValueJson<'a>(pub(super) &'a ConfigValue);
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

  macro_rules! signal_kind {
    ($($v:ident => ($s:literal, $c:literal)),* $(,)?) => {
      #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
      #[serde(rename_all = "UPPERCASE")]
      pub enum SignalKind { $($v),* }
      impl SignalKind {
        pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $s),* } }
        pub const fn exit_code(self) -> i32 { match self { $(Self::$v => $c),* } }
      }
      impl fmt::Display for SignalKind { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
    };
  }
  signal_kind!(
    SigInt => ("SIGINT", 130), SigTerm => ("SIGTERM", 143), SigHup => ("SIGHUP", 129), SigKill => ("SIGKILL", 137), SigAbrt => ("SIGABRT", 134),
    SigBus => ("SIGBUS", 135), SigFpe => ("SIGFPE", 136), SigIll => ("SIGILL", 132), SigSegv => ("SIGSEGV", 139), SigStop => ("SIGSTOP", 147),
  );
  pub_structs! {
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct DaemonConfig {
      enabled: bool, auto_restart: bool, heartbeat_interval_ms: Option<u64>, heartbeat_timeout_ms: Option<u64>,
      exit_timeout_ms: u64, restart_delay_ms: u64, max_restart_delay_ms: u64, backoff_multiplier: f64,
      max_restarts: usize, crash_window_ms: u64, stability_threshold_ms: u64,
    }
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
  }
  impl Default for DaemonConfig {
    fn default() -> Self {
      Self {
        enabled: false,
        auto_restart: true,
        heartbeat_interval_ms: None,
        heartbeat_timeout_ms: None,
        exit_timeout_ms: 10_000,
        restart_delay_ms: 1_000,
        max_restart_delay_ms: 30_000,
        backoff_multiplier: 2.0,
        max_restarts: 5,
        crash_window_ms: 60_000,
        stability_threshold_ms: 30_000,
      }
    }
  }
  impl Default for WorkerConfig {
    fn default() -> Self {
      Self {
        base_url: None,
        path: DEFAULT_CONFIG_PATH.into(),
        mode: None,
        env: EnvLoadOptions::default(),
        daemon: DaemonConfig::default(),
        watch: false,
        log_level: None,
        wasm_profile: None,
        wasm_plugins: Vec::new(),
        wasm_manifests: Vec::new(),
        wasm_inject: Vec::new(),
        wasm_fs_root: None,
        env_allow: Vec::new(),
        plugin_builds: Vec::new(),
        allow_unsigned_wasm: false,
        allow_loopback_http: false,
        trust_keys: Vec::new(),
        log_format: None,
        log_file: None,
        log_rotate: None,
        log_max_files: None,
        ledger_out: None,
        config_overrides: Vec::new(),
      }
    }
  }
  impl WorkerConfig {
    pub(in crate::runtime) fn validate_plugins(&self) -> Result<(), PluginPolicyError> {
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
    walk_config_objects(value, KEYS, &mut |v, es, _| {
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
      let doc = crate::runtime::include::parse_yaml(trimmed);
      if doc.errors.is_empty() {
        return doc.value;
      }
    }
    crate::runtime::include::coerce_env_scalar(raw)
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

  #[cfg(not(target_arch = "wasm32"))]
  pub(in crate::runtime) fn disabled_optional_features() -> Vec<&'static str> {
    COMPILED_FEATURES[2..].iter().filter(|&&(_, on)| !on).map(|&(name, _)| name).collect()
  }
}

pub mod include {
  //! Configuration loading, YAML parsing/dumping, env interpolation, mode overlays,
  //! patching, declarative `Group` reconciliation, and `Include` hot-reload.

  mod parse {
    use std::borrow::Cow;
    use std::collections::HashMap;
    use std::fmt::Write as _;

    use std::collections::BTreeMap;

    pub const MAX_INTERPOLATION_DEPTH: usize = 64;
    pub const DEFAULT_ENV_SEPARATOR: &str = "__";
    pub const DECL_RESERVED_FIELDS: &[&str] = &["id", "name", "config", "disabled", "inject", "isolate", "when", "manifest"];
    const DEPTH_MSG: &str = "interpolation recursion depth limit exceeded";

    pub type OriginMap = HashMap<Vec<PathSegment>, String>;

    pub_structs! {
      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct SourceLocation { filename: String, line: usize, column: usize }
      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct InterpolationIssue { key: String, path: Vec<PathSegment>, message: String, location: Option<SourceLocation> }
      #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] pub struct InterpolateEnvResponse { value: ConfigValue, issues: Vec<InterpolationIssue> }
    }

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

    pub(in crate::runtime) fn record_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, source: &str, out: &mut OriginMap) {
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

    /// Deep-merges two `ConfigValue::Object`s, optionally recording winning file origins for overwritten/new leaves.
    pub(in crate::runtime) fn merge_objects_tracked(base: &ConfigValue, overlay: &ConfigValue, pos_path: &mut Vec<PathSegment>, ov_src: &str, mut origins: Option<&mut OriginMap>) -> ConfigValue {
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

    pub fn interpolate_env(v: &ConfigValue, env: &BTreeMap<String, String>, base: &[PathSegment]) -> InterpolateEnvResponse {
      interpolate_env_with(v, env, base)
    }

    pub fn interpolate_env_with<E: EnvLookup>(v: &ConfigValue, env: &E, base: &[PathSegment]) -> InterpolateEnvResponse {
      let (mut path, mut issues) = (base.to_vec(), Vec::new());
      let value = interpolate_walk(v, env, &mut path, &mut issues, None, 0);
      InterpolateEnvResponse { value, issues }
    }

    pub(in crate::runtime) fn interpolate_env_items<E: EnvLookup>(items: &[ConfigValue], env: &E, base: &[PathSegment]) -> (Vec<ConfigValue>, Vec<InterpolationIssue>) {
      let (mut path, mut issues) = (base.to_vec(), Vec::new());
      let mut out = Vec::with_capacity(items.len());
      for (idx, item) in items.iter().enumerate() {
        path.push(PathSegment::Index(idx));
        let val = interpolate_walk(item, env, &mut path, &mut issues, None, 1);
        path.pop();
        out.push(val);
      }
      (out, issues)
    }

    fn push_issue(issues: &mut Vec<InterpolationIssue>, key: &str, path: &[PathSegment], msg: impl Into<String>) {
      issues.push(InterpolationIssue { key: key.to_owned(), path: path.to_vec(), message: msg.into(), location: None });
    }

    pub(in crate::runtime) fn interpolate_walk<E: EnvLookup>(
      v: &ConfigValue, env: &E, path: &mut Vec<PathSegment>, issues: &mut Vec<InterpolationIssue>, mut pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>, depth: usize,
    ) -> ConfigValue {
      if depth >= MAX_INTERPOLATION_DEPTH {
        push_issue(issues, "", path, DEPTH_MSG);
        return ConfigValue::Null;
      }
      match v {
        ConfigValue::String(s) if s.as_bytes().contains(&b'$') => {
          let mut used_vars = Vec::new();
          let mut resolved = String::with_capacity(s.len());
          let mut interp = Interp { env, path, issues, used_vars: pos_vars.is_some().then_some(&mut used_vars) };
          crate::cli::env::expand_template(s, &mut resolved, depth, &mut interp);
          if !used_vars.is_empty()
            && let Some(pv) = pos_vars
            && !path.is_empty()
          {
            pv.insert(path.clone(), used_vars);
          }
          ConfigValue::String(resolved)
        }
        ConfigValue::Array(items) => ConfigValue::Array(
          items
            .iter()
            .enumerate()
            .map(|(idx, item)| {
              path.push(PathSegment::Index(idx));
              let val = interpolate_walk(item, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
              path.pop();
              val
            })
            .collect(),
        ),
        ConfigValue::Object(entries) => ConfigValue::object(
          entries
            .iter()
            .map(|(k, v)| {
              path.push(PathSegment::Key(k.clone()));
              let val = interpolate_walk(v, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
              let key = match path.pop() {
                Some(PathSegment::Key(k)) => k,
                _ => k.clone(),
              };
              (key, val)
            })
            .collect::<Vec<_>>(),
        ),
        _ => v.clone(),
      }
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

    impl<E: EnvLookup> crate::cli::env::ExpandHooks for Interp<'_, E> {
      fn max_depth(&self) -> usize {
        MAX_INTERPOLATION_DEPTH
      }
      fn escape_double_dollar_brace(&self) -> bool {
        true
      }
      fn on_depth_exceeded(&mut self) {
        push_issue(self.issues, "", self.path, DEPTH_MSG);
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
                crate::cli::env::expand_template(def_raw, out, depth + 1, self);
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

    fn is_var(s: &str) -> bool {
      let b = s.as_bytes();
      !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
    }

    /// Safely coerces a raw environment variable string into a `ConfigValue` scalar.
    pub fn coerce_env_scalar(raw: &str) -> ConfigValue {
      if raw.is_empty() { ConfigValue::String(String::new()) } else { parse_scalar(raw, false) }
    }

    pub(in crate::runtime) struct DeclPosIndex {
      exact: HashMap<String, Vec<PathSegment>>,
      lower: HashMap<String, Vec<PathSegment>>,
      server_pos: Option<Vec<PathSegment>>,
    }

    impl DeclPosIndex {
      pub(in crate::runtime) fn build(items: &[ConfigValue], prefix: &[PathSegment]) -> Self {
        let mut idx = Self { exact: HashMap::with_capacity(items.len()), lower: HashMap::with_capacity(items.len()), server_pos: None };
        idx.visit(items, prefix);
        idx
      }

      fn visit(&mut self, items: &[ConfigValue], prefix: &[PathSegment]) {
        for (i, item) in items.iter().enumerate() {
          let mut cur = Vec::with_capacity(prefix.len() + 2);
          cur.extend_from_slice(prefix);
          cur.push(PathSegment::Index(i));
          if self.server_pos.is_none() && item.spec_name() == Some("@cordisjs/server") {
            self.server_pos = Some(cur.clone());
          }
          if let Some(id) = item.spec_id() {
            self.exact.entry(id.to_owned()).or_insert_with(|| cur.clone());
            self.lower.entry(id.to_ascii_lowercase()).or_insert_with(|| cur.clone());
          }
          if let Some(members) = super::group_members(item) {
            cur.push(PathSegment::Key("config".to_owned()));
            self.visit(members, &cur);
          }
        }
      }

      pub(in crate::runtime) fn get_exact(&self, id: &str) -> Option<&[PathSegment]> {
        self.exact.get(id).map(Vec::as_slice)
      }

      fn get_ci(&self, id: &str) -> Option<&[PathSegment]> {
        self
          .exact
          .get(id)
          .or_else(|| self.lower.get(&id.to_ascii_lowercase()))
          .or_else(|| (id.eq_ignore_ascii_case("server") || id.eq_ignore_ascii_case("@cordisjs/server")).then_some(self.server_pos.as_ref()).flatten())
          .map(Vec::as_slice)
      }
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

    pub struct OriginTrack<'a> {
      pub base_pos: &'a [PathSegment],
      pub source: &'a str,
      pub file_origins: &'a mut OriginMap,
      pub env_origins: &'a mut OriginMap,
    }

    fn apply_origin_leaf(origins: &mut Option<OriginTrack<'_>>, pos_path: &mut Vec<PathSegment>, value: &ConfigValue) {
      if let Some(o) = origins.as_mut() {
        o.file_origins.retain(|p, _| !p.starts_with(pos_path));
        o.env_origins.retain(|p, _| !p.starts_with(pos_path));
        record_leaf_origins(value, pos_path, o.source, o.file_origins);
      }
    }

    pub(in crate::runtime) fn set_nested_value(
      root: &mut ConfigValue, segments: &[&str], value: ConfigValue, lowercase_new: bool, allow_array_index: bool, mut origins: Option<OriginTrack<'_>>,
    ) -> Option<Vec<String>> {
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
              apply_origin_leaf(&mut origins, &mut pos_path, &value);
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
              apply_origin_leaf(&mut origins, &mut pos_path, &value);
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

    fn set_decl_field(
      decl: &mut ConfigValue, segs: &[&str], value: ConfigValue, into_config: bool, lowercase_new: bool, allow_array_index: bool, origins: Option<OriginTrack<'_>>,
    ) -> Option<Vec<String>> {
      if into_config {
        let mut path = Vec::with_capacity(segs.len() + 1);
        path.push("config");
        path.extend_from_slice(segs);
        set_nested_value(decl, &path, value, lowercase_new, allow_array_index, origins)
      } else {
        set_nested_value(decl, segs, value, lowercase_new, allow_array_index, origins)
      }
    }

    /// Scans `env` in a single linear pass (no regex) for variables matching `prefix`
    /// and binds coerced scalar values into matching declarations in `items`.
    pub fn bind_prefixed_env(items: &mut [ConfigValue], env: &HashMap<String, String>, prefix: &str, separator: &str) -> Vec<(String, String)> {
      if prefix.is_empty() || env.is_empty() || items.is_empty() {
        return Vec::new();
      }
      let sep = if separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { separator };
      let prefix_has_sep = prefix.ends_with(sep);
      let mut matches: Vec<(&str, &str, &str)> = env
        .iter()
        .filter_map(|(k, v)| {
          let after = k.strip_prefix(prefix)?;
          let rest = if prefix_has_sep { after } else { after.strip_prefix(sep)? };
          (!rest.is_empty() && !rest.contains('\0')).then_some((k.as_str(), rest, v.as_str()))
        })
        .collect();
      matches.sort_unstable_by_key(|(k, _, _)| *k);
      if matches.is_empty() {
        return Vec::new();
      }
      let index = DeclPosIndex::build(items, &[]);
      let mut applied = Vec::with_capacity(matches.len());
      for (env_var, rest, raw_val) in matches {
        let segs: Vec<&str> = rest.split(sep).collect();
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

    pub(in crate::runtime) fn apply_cli_overrides_to_items(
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

    fn array_spec_id_counts(xs: &[ConfigValue]) -> HashMap<&str, usize> {
      let mut counts = HashMap::with_capacity(xs.len());
      for id in xs.iter().filter_map(ConfigValue::spec_id) {
        *counts.entry(id).or_insert(0) += 1;
      }
      counts
    }

    fn array_semantic_segment(item: &ConfigValue, idx: usize, len: usize, counts: &HashMap<&str, usize>) -> String {
      match item.spec_id() {
        Some(id) if counts.get(id) == Some(&1) && !id.parse::<usize>().is_ok_and(|n| n < len && n != idx && n.to_string() == id) => id.to_owned(),
        _ => idx.to_string(),
      }
    }

    fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
      xs.iter()
        .enumerate()
        .find(|(_, it)| it.spec_id() == Some(seg))
        .or_else(|| xs.iter().enumerate().find(|(_, it)| it.spec_name() == Some(seg)))
        .or_else(|| seg.parse::<usize>().ok().and_then(|i| xs.get(i).map(|it| (i, it))))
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
            push(&mut sem, &array_semantic_segment(item, idx, xs.len(), &array_spec_id_counts(xs)));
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

    pub_structs! {
      pub struct DiffLeaf { path: String, positional_path: Vec<PathSegment>, value: ConfigValue }
    }

    pub(in crate::runtime) fn collect_diff_leaves(v: &ConfigValue, prefix: &str, pos: &mut Vec<PathSegment>, out: &mut Vec<DiffLeaf>) {
      let next_p = |seg: &str| if prefix.is_empty() { seg.to_owned() } else { format!("{prefix}.{seg}") };
      match v {
        ConfigValue::Object(es) if !es.is_empty() => {
          for (k, val) in es {
            pos.push(PathSegment::Key(k.clone()));
            collect_diff_leaves(val, &next_p(k), pos, out);
            pos.pop();
          }
        }
        ConfigValue::Array(xs) if !xs.is_empty() => {
          let counts = array_spec_id_counts(xs);
          for (i, val) in xs.iter().enumerate() {
            pos.push(PathSegment::Index(i));
            collect_diff_leaves(val, &next_p(&array_semantic_segment(val, i, xs.len(), &counts)), pos, out);
            pos.pop();
          }
        }
        other if !prefix.is_empty() => out.push(DiffLeaf { path: prefix.to_owned(), positional_path: pos.clone(), value: other.clone() }),
        _ => {}
      }
    }

    use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment};
    use saphyr_parser::{Event, Parser, ScalarStyle, Span};
    use serde::{Deserialize, Serialize};

    use super::DiagnosticWarning;

    pub const MAX_EVAL_DEPTH: usize = 64;
    pub const MAX_EVAL_NODES: usize = 10_000;

    pub_structs! {
      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
      pub struct YamlError { message: String, line: usize, column: usize, filename: Option<String> }
      #[derive(Debug, Clone, PartialEq)]
      pub struct ParsedDocument { value: ConfigValue, errors: Vec<YamlError>, root_pos: Option<(usize, usize)> }
      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
      pub struct InvalidModeError { mode: String, reason: String }
      #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
      pub struct PatchOptions { id: Option<String>, insert: Option<Vec<ConfigValue>>, name: Option<String>, overrides: HashMap<String, ConfigValue> }
      #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
      pub struct PatchResult { data: Vec<ConfigValue>, warnings: Vec<DiagnosticWarning> }
    }
    impl YamlError {
      pub fn new(message: impl Into<String>, line: usize, column: usize) -> Self {
        Self { message: message.into(), line, column, filename: None }
      }
      fn at(message: impl Into<String>, span: Span) -> Self {
        Self::new(message, span.start.line(), span.start.col() + 1)
      }
    }
    impl_err!(YamlError, |s, f| {
      if let Some(file) = &s.filename {
        write!(f, "{file}:")?;
      }
      write!(f, "{}:{}: {}", s.line, s.column, s.message)
    });
    impl_err!(InvalidModeError, |s, f| write!(f, "invalid config mode {:?}: {}", s.mode, s.reason));
    impl PatchOptions {
      pub fn set_override(&mut self, key: String, value: ConfigValue) {
        self.overrides.insert(key, value);
      }
    }

    fn parse_scalar(s: &str, yaml_extras: bool) -> ConfigValue {
      match s {
        "" | "~" | "null" | "Null" | "NULL" => ConfigValue::Null,
        "true" | "True" | "TRUE" => ConfigValue::Bool(true),
        "false" | "False" | "FALSE" => ConfigValue::Bool(false),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" if yaml_extras => ConfigValue::Float(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" if yaml_extras => ConfigValue::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" if yaml_extras => ConfigValue::Float(f64::NAN),
        _ => {
          let int_val = if yaml_extras {
            s.strip_prefix("0x").and_then(|h| i64::from_str_radix(h, 16).ok()).or_else(|| s.strip_prefix("0o").and_then(|o| i64::from_str_radix(o, 8).ok())).or_else(|| s.parse().ok())
          } else {
            s.parse().ok()
          };
          if let Some(v) = int_val {
            return ConfigValue::Int(v);
          }
          if s.contains(['.', 'e', 'E'])
            && let Ok(v) = s.parse::<f64>()
            && v.is_finite()
          {
            return ConfigValue::Float(v);
          }
          ConfigValue::String(s.to_owned())
        }
      }
    }

    pub fn resolve_core_scalar(s: &str) -> ConfigValue {
      parse_scalar(s, true)
    }

    fn scalar_key(val: &ConfigValue) -> String {
      match val {
        ConfigValue::String(s) => s.clone(),
        ConfigValue::Int(i) => i.to_string(),
        ConfigValue::Float(f) => f.to_string(),
        ConfigValue::Bool(b) => b.to_string(),
        _ => String::new(),
      }
    }

    fn apply_merge(target: &mut ConfigObject, val: &ConfigValue) {
      let mut merge = |map: &ConfigObject| {
        for (k, v) in map {
          if !target.contains_key(k) {
            target.insert(k.clone(), v.clone());
          }
        }
      };
      match val {
        ConfigValue::Object(m) => merge(m),
        ConfigValue::Array(items) => items.iter().filter_map(ConfigValue::as_object_ref).for_each(merge),
        _ => {}
      }
    }

    enum Frame {
      Seq(Vec<ConfigValue>, usize),
      Map(Vec<(String, ConfigValue, bool)>, Option<(String, bool)>, usize),
    }

    fn push_val(val: ConfigValue, stack: &mut [Frame], root: &mut Option<ConfigValue>) {
      match stack.last_mut() {
        Some(Frame::Seq(items, ..)) => items.push(val),
        Some(Frame::Map(entries, pk, ..)) => match pk.take() {
          Some((k, m)) => entries.push((k, val, m)),
          None => *pk = Some((scalar_key(&val), val.as_str() == Some("<<"))),
        },
        None => *root = Some(val),
      }
    }

    fn subtree_node_count(val: &ConfigValue, cap: usize) -> usize {
      fn walk(v: &ConfigValue, acc: &mut usize, cap: usize) {
        if *acc >= cap {
          return;
        }
        *acc += 1;
        match v {
          ConfigValue::Array(a) => {
            for item in a {
              walk(item, acc, cap);
              if *acc >= cap {
                return;
              }
            }
          }
          ConfigValue::Object(m) => {
            for (_, item) in m {
              walk(item, acc, cap);
              if *acc >= cap {
                return;
              }
            }
          }
          _ => {}
        }
      }
      let mut count = 0usize;
      walk(val, &mut count, cap);
      count
    }

    fn tag_sfx(tag: Option<&saphyr_parser::Tag>) -> Option<&str> {
      tag.filter(|t| t.handle == "!" || t.handle == "tag:yaml.org,2002:").map(|t| t.suffix.as_str())
    }

    pub fn parse_yaml(content: &str) -> ParsedDocument {
      let (mut errors, mut stack, mut anchors) = (Vec::new(), Vec::with_capacity(8), HashMap::<usize, (ConfigValue, usize)>::new());
      let (mut root, mut root_pos, mut budget) = (None, None, MAX_EVAL_NODES);
      let lim_err = |span| YamlError::at(format!("YAML node limit exceeded (max {MAX_EVAL_NODES})"), span);

      for item in Parser::new_from_str(content) {
        let (event, span) = match item {
          Ok(pair) => pair,
          Err(err) => {
            let (m, info) = (err.marker(), err.info());
            let msg = if info.contains("unknown anchor") { format!("Unresolved alias ({info})") } else { info.to_owned() };
            errors.push(YamlError::new(msg, m.line(), m.col() + 1));
            break;
          }
        };
        if root_pos.is_none() && matches!(event, Event::Scalar(..) | Event::Alias(_) | Event::SequenceStart(..) | Event::MappingStart(..)) {
          root_pos = Some((span.start.line(), span.start.col() + 1));
        }
        match event {
          Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentStart(_) | Event::DocumentEnd => {}
          Event::Alias(aid) => {
            let Some((anchored, node_count)) = anchors.get(&aid) else {
              errors.push(YamlError::at(format!("Unresolved alias #{aid}"), span));
              push_val(ConfigValue::Null, &mut stack, &mut root);
              continue;
            };
            if *node_count > budget {
              errors.push(lim_err(span));
              break;
            }
            budget -= *node_count;
            push_val(anchored.clone(), &mut stack, &mut root);
          }
          Event::Scalar(text, style, aid, tag) => {
            if budget == 0 {
              errors.push(lim_err(span));
              break;
            }
            budget -= 1;
            let raw = text.as_ref();
            let val = match (tag.as_deref(), tag_sfx(tag.as_deref())) {
              (None, _) | (_, Some("raw")) => {
                if style == ScalarStyle::Plain {
                  resolve_core_scalar(raw)
                } else {
                  ConfigValue::String(raw.to_owned())
                }
              }
              (_, Some("str")) => ConfigValue::String(raw.to_owned()),
              (_, Some("null")) => ConfigValue::Null,
              (_, Some("bool" | "int" | "float")) => resolve_core_scalar(raw),
              (Some(t), _) => {
                errors.push(YamlError::at(format!("Unresolved tag: {}{}", t.handle, t.suffix), span));
                ConfigValue::String(raw.to_owned())
              }
            };
            if style != ScalarStyle::Plain
              && val.as_str() == Some("<<")
              && let Some(Frame::Map(_, pk @ None, ..)) = stack.last_mut()
            {
              *pk = Some(("<<".to_owned(), false));
              continue;
            }
            if aid != 0 {
              anchors.insert(aid, (val.clone(), 1));
            }
            push_val(val, &mut stack, &mut root);
          }
          Event::SequenceStart(aid, ref tag) | Event::MappingStart(aid, ref tag) => {
            if stack.len() >= MAX_EVAL_DEPTH {
              errors.push(YamlError::at(format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})"), span));
              break;
            }
            if budget == 0 {
              errors.push(lim_err(span));
              break;
            }
            budget -= 1;
            if let Some(t) = tag.as_deref()
              && !matches!(tag_sfx(Some(t)), Some("raw" | "seq" | "map"))
            {
              errors.push(YamlError::at(format!("Unresolved tag: {}{}", t.handle, t.suffix), span));
            }
            stack.push(if matches!(event, Event::SequenceStart(..)) { Frame::Seq(Vec::new(), aid) } else { Frame::Map(Vec::new(), None, aid) });
          }
          Event::SequenceEnd | Event::MappingEnd => {
            let Some(frame) = stack.pop() else { continue };
            let (val, aid) = match frame {
              Frame::Seq(items, aid) => (ConfigValue::Array(items), aid),
              Frame::Map(entries, _, aid) => {
                let (mut obj, mut merges) = (ConfigObject::new(), Vec::new());
                for (k, v, m) in entries {
                  if m {
                    merges.push(v);
                  } else {
                    obj.insert(k, v);
                  }
                }
                for m in merges {
                  apply_merge(&mut obj, &m);
                }
                (ConfigValue::Object(obj), aid)
              }
            };
            if aid != 0 {
              let count = subtree_node_count(&val, MAX_EVAL_NODES.saturating_add(1));
              anchors.insert(aid, (val.clone(), count));
            }
            push_val(val, &mut stack, &mut root);
          }
        }
      }
      ParsedDocument { value: root.unwrap_or(ConfigValue::Null), errors, root_pos }
    }

    pub(super) fn parse_top_level_array(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
      let mut doc = parse_yaml(content);
      let fname = (!filename.is_empty()).then(|| filename.to_owned());
      if !doc.errors.is_empty() {
        doc.errors.iter_mut().for_each(|e| e.filename = fname.clone());
        return Err(doc.errors);
      }
      match doc.value {
        ConfigValue::Array(items) => Ok(items),
        _ => {
          let (line, col) = doc.root_pos.unwrap_or((1, 1));
          let mut err = YamlError::new("config file must be a top-level array", line, col);
          err.filename = fname;
          Err(vec![err])
        }
      }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(in crate::runtime) fn format_yaml_errors(file: &str, errs: &[YamlError]) -> String {
      errs.iter().map(|e| format!("{file}:{}:{}: {}", e.line, e.column, e.message)).collect::<Vec<_>>().join("; ")
    }

    // ── Mode overlays & patching ────────────────────────────────────────────────

    pub fn validate_mode_name(mode: &str) -> Result<&str, InvalidModeError> {
      let trimmed = mode.trim();
      let reason = if mode.contains('\0') {
        "mode name cannot contain null bytes"
      } else if mode.contains(['/', '\\']) {
        "mode name cannot contain path separators"
      } else if trimmed.is_empty() {
        "mode name cannot be empty"
      } else if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        "mode name cannot contain '..' segments"
      } else {
        return Ok(trimmed);
      };
      Err(InvalidModeError { mode: mode.to_owned(), reason: reason.to_owned() })
    }
    pub fn resolve_overlay_paths(base_path: &str, mode: Option<&str>) -> Result<[Option<String>; 3], InvalidModeError> {
      let mode = mode.map(validate_mode_name).transpose()?;
      let (dir, file) = base_path.rfind(['/', '\\']).map_or(("", base_path), |i| (&base_path[..=i], &base_path[i + 1..]));
      if file.is_empty() {
        return Ok([None, None, None]);
      }
      let (stem, ext) = file.rfind('.').filter(|&i| i > 0).map_or((file, ""), |i| (&file[..i], &file[i..]));
      Ok([Some(format!("{dir}{stem}.local{ext}")), mode.map(|m| format!("{dir}{stem}.{m}{ext}")), mode.map(|m| format!("{dir}{stem}.{m}.local{ext}"))])
    }
    pub fn parse_overlay_yaml(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
      parse_top_level_array(filename, content)
    }
    fn index_entries<'a>(list: &'a [ConfigValue], index: &mut HashMap<&'a str, Cow<'a, ConfigValue>>) {
      for entry in list {
        if let Some(id) = entry.spec_id() {
          index.insert(id, Cow::Borrowed(entry));
        }
        if let Some(children) = super::group_members(entry) {
          index_entries(children, index);
        }
      }
    }
    pub fn overlay_layers_to_patches(base_data: &[ConfigValue], layers: &[&[ConfigValue]]) -> Vec<PatchOptions> {
      let mut known: HashMap<&str, Cow<'_, ConfigValue>> = HashMap::with_capacity(base_data.len());
      index_entries(base_data, &mut known);
      let (mut patches, mut empty_path) = (Vec::new(), Vec::new());
      for &layer in layers {
        for entry in layer {
          let Some(id) = entry.spec_id().filter(|id| known.contains_key(id)) else {
            patches.push(PatchOptions { insert: Some(vec![entry.clone()]), ..Default::default() });
            index_entries(std::slice::from_ref(entry), &mut known);
            continue;
          };
          let (Some(fields), Some(existing)) = (entry.as_object(), known.get_mut(id)) else { continue };
          let mut patch = PatchOptions { id: Some(id.to_owned()), overrides: HashMap::with_capacity(fields.len()), ..Default::default() };
          for (key, value) in fields {
            if key == "id" {
              continue;
            }
            if key == "name" && existing.spec_name() == value.as_str() {
              patch.name = value.as_str().map(str::to_owned);
              continue;
            }
            let eff = match (key.as_str(), existing.get("config")) {
              ("config", Some(ex)) => merge_objects_tracked(ex, value, &mut empty_path, "", None),
              _ => value.clone(),
            };
            patch.overrides.insert(key.clone(), eff.clone());
            existing.to_mut().set_field(key.clone(), eff);
          }
          if !patch.overrides.is_empty() {
            patches.push(patch);
          }
        }
      }
      patches
    }
    fn index_entry_paths(list: &[ConfigValue], prefix: &mut Vec<usize>, start_offset: usize, index: &mut HashMap<String, Vec<usize>>) {
      for (i, item) in list.iter().enumerate() {
        prefix.push(start_offset + i);
        if let Some(id) = item.spec_id() {
          index.entry(id.to_owned()).or_insert_with(|| prefix.clone());
        }
        if let Some(members) = super::group_members(item) {
          index_entry_paths(members, prefix, 0, index);
        }
        prefix.pop();
      }
    }
    fn remove_subtree_paths(list: &[ConfigValue], group_path: &[usize], index: &mut HashMap<String, Vec<usize>>) {
      let mut stack: Vec<&[ConfigValue]> = vec![list];
      while let Some(items) = stack.pop() {
        for item in items {
          if let Some(id) = item.spec_id()
            && index.get(id).is_some_and(|p| p.len() > group_path.len() && p.starts_with(group_path))
          {
            index.remove(id);
          }
          if let Some(members) = super::group_members(item) {
            stack.push(members);
          }
        }
      }
    }
    fn entry_by_path_mut<'a>(list: &'a mut [ConfigValue], path: &[usize]) -> Option<&'a mut ConfigValue> {
      let (&first, rest) = path.split_first()?;
      let mut cur = list.get_mut(first)?;
      for &idx in rest {
        cur = super::group_members_mut(cur)?.get_mut(idx)?;
      }
      Some(cur)
    }
    fn resolve_patch_target<'a>(
      out: &'a mut [ConfigValue], id_index: &HashMap<String, Vec<usize>>, id: &str, exp: Option<&str>, missing_fmt: &str, warnings: &mut Vec<DiagnosticWarning>,
    ) -> Option<(Vec<usize>, &'a mut ConfigValue)> {
      let Some(path) = id_index.get(id).cloned() else {
        warnings.push(DiagnosticWarning::new(missing_fmt, vec![id.to_owned()]));
        return None;
      };
      let Some(entry) = entry_by_path_mut(out, &path) else {
        warnings.push(DiagnosticWarning::new(missing_fmt, vec![id.to_owned()]));
        return None;
      };
      if let Some(e) = exp
        && entry.spec_name() != Some(e)
      {
        warnings.push(DiagnosticWarning::new("patch name mismatch for %C: expected %C", vec![id.to_owned(), e.to_owned()]));
        return None;
      }
      Some((path, entry))
    }
    pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
      if patches.is_empty() {
        return PatchResult { data: data.to_vec(), warnings: Vec::new() };
      }
      let (mut out, mut warnings, mut id_index, mut prefix) = (data.to_vec(), Vec::new(), HashMap::with_capacity(data.len()), Vec::new());
      index_entry_paths(&out, &mut prefix, 0, &mut id_index);
      for p in patches {
        if let Some(ref ins) = p.insert {
          match p.id.as_deref() {
            None => {
              let start = out.len();
              out.extend(ins.iter().cloned());
              prefix.clear();
              index_entry_paths(&out[start..], &mut prefix, start, &mut id_index);
            }
            Some(gid) => {
              let Some((path, entry)) = resolve_patch_target(&mut out, &id_index, gid, p.name.as_deref(), "cannot insert into group %C: not found", &mut warnings) else { continue };
              let Some(m) = super::group_members_mut(entry) else {
                warnings.push(DiagnosticWarning::new("cannot insert into group %C: not a group", vec![gid.to_owned()]));
                continue;
              };
              let start = m.len();
              m.extend(ins.iter().cloned());
              prefix.clear();
              prefix.extend_from_slice(&path);
              index_entry_paths(&m[start..], &mut prefix, start, &mut id_index);
            }
          }
          continue;
        }
        let Some(ref id) = p.id else { continue };
        let Some((path, entry)) = resolve_patch_target(&mut out, &id_index, id, p.name.as_deref(), "cannot patch entry %C: not found", &mut warnings) else { continue };
        let old_id = entry.spec_id().map(str::to_owned);
        let touches_group = p.overrides.contains_key("name") || (entry.spec_name() == Some(super::GROUP_NAME) && p.overrides.contains_key("config"));
        if touches_group && let Some(old_members) = super::group_members(entry) {
          remove_subtree_paths(old_members, &path, &mut id_index);
        }
        for (k, v) in &p.overrides {
          entry.set_field(k.clone(), v.clone());
        }
        let new_id = entry.spec_id();
        if old_id.as_deref() != new_id {
          if let Some(old) = old_id
            && id_index.get(&old).is_some_and(|p| p == &path)
          {
            id_index.remove(&old);
          }
          if let Some(nid) = new_id {
            id_index.entry(nid.to_owned()).or_insert_with(|| path.clone());
          }
        }
        if touches_group && let Some(new_members) = super::group_members(entry) {
          prefix.clear();
          prefix.extend_from_slice(&path);
          index_entry_paths(new_members, &mut prefix, 0, &mut id_index);
        }
      }
      PatchResult { data: out, warnings }
    }
    pub fn bind_cli_overrides(items: &mut [ConfigValue], overrides: &[(String, String)]) -> Vec<(String, String)> {
      apply_cli_overrides_to_items(items, overrides, None, crate::runtime::config::parse_cli_config_value)
    }
    #[cfg(not(target_arch = "wasm32"))]
    mod sync_resolver {
      use super::*;
      use crate::cli::env::EnvValueSource;
      use crate::cli::env::loader::CliEnvResult;
      use crate::runtime::config::parse_cli_config_value;
      use std::collections::{BTreeMap, HashMap};
      use std::path::Path;
      pub_structs! {
        pub struct ResolvedConfig { value: ConfigValue, mode: String, file_origins: OriginMap, env_origins: OriginMap }
      }
      pub(in crate::runtime) fn lookup_winning_file<'a>(file_origins: &'a OriginMap, pos_path: &[PathSegment]) -> &'a str {
        file_origins.get(pos_path).map_or("base", String::as_str)
      }
      pub(in crate::runtime) fn env_origins_for_path<'a>(env_origins: &'a OriginMap, pos_path: &[PathSegment]) -> Option<&'a str> {
        env_origins.get(pos_path).map(String::as_str)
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
      fn apply_prefixed_env_to_items(
        items: &mut [ConfigValue], env_map: &HashMap<String, String>, prefix: &str, sources: &BTreeMap<String, EnvValueSource>, root_prefix: &[PathSegment], env_origins: &mut OriginMap,
      ) {
        let bound = bind_prefixed_env(items, env_map, prefix, DEFAULT_ENV_SEPARATOR);
        if bound.is_empty() {
          return;
        }
        let index = DeclPosIndex::build(items, root_prefix);
        for (canonical, var_name) in bound {
          let src = sources.get(&var_name).map_or_else(|| "process.env".to_owned(), format_env_source);
          let (mut pos_path, rest) = canonical.split_once('.').and_then(|(id, r)| index.get_exact(id).map(|p| (p.to_vec(), r))).unwrap_or_else(|| (root_prefix.to_vec(), canonical.as_str()));
          pos_path.extend(rest.split('.').filter(|s| !s.is_empty()).map(|s| PathSegment::Key(s.to_owned())));
          env_origins.insert(pos_path, format!("EnvPrefixed({var_name} via {src})"));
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
      pub fn resolve_config_sync(cfg_path: &Path, env_res: &CliEnvResult, env_prefix: Option<&str>, cli_overrides: &[(String, String)]) -> Result<ResolvedConfig, String> {
        let mode = validate_mode_name(&env_res.mode).map_err(|e| e.to_string())?.to_owned();
        let cs = cfg_path.to_string_lossy().into_owned();
        let raw = crate::cli::env::io::read_bounded_string(cfg_path, crate::cli::env::io::MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read {cs}: {e}"))?;
        let doc = parse_yaml(&raw);
        if !doc.errors.is_empty() {
          return Err(format_yaml_errors(&cs, &doc.errors));
        }
        let mut file_origins: OriginMap = HashMap::new();
        record_leaf_origins(&doc.value, &mut Vec::new(), "base", &mut file_origins);
        let mut merged = doc.value;
        for ov_path in resolve_overlay_paths(&cs, Some(&mode)).map_err(|e| e.to_string())?.into_iter().flatten() {
          let p = Path::new(&ov_path);
          if !p.exists() {
            continue;
          }
          let ov_raw = crate::cli::env::io::read_bounded_string(p, crate::cli::env::io::MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read overlay {ov_path}: {e}"))?;
          if let ConfigValue::Array(cur_items) = &merged {
            let layer = parse_overlay_yaml(&ov_path, &ov_raw).map_err(|errs| format_yaml_errors(&ov_path, &errs))?;
            let (mut before, mut after) = (Vec::new(), Vec::new());
            collect_diff_leaves(&merged, "", &mut Vec::new(), &mut before);
            let before_map: HashMap<&str, &DiffLeaf> = before.iter().map(|leaf| (leaf.path.as_str(), leaf)).collect();
            let prev_origins = std::mem::take(&mut file_origins);
            let patches = overlay_layers_to_patches(cur_items, &[layer.as_slice()]);
            merged = ConfigValue::Array(apply_patches(cur_items, &patches).data);
            collect_diff_leaves(&merged, "", &mut Vec::new(), &mut after);
            for leaf in after {
              let origin = match before_map.get(leaf.path.as_str()) {
                Some(prev) if prev.value == leaf.value => prev_origins.get(&prev.positional_path).cloned().unwrap_or_else(|| "base".to_owned()),
                _ => ov_path.clone(),
              };
              file_origins.insert(leaf.positional_path, origin);
            }
          } else {
            let ov_doc = parse_yaml(&ov_raw);
            if !ov_doc.errors.is_empty() {
              return Err(format_yaml_errors(&ov_path, &ov_doc.errors));
            }
            if matches!(merged, ConfigValue::Object(_)) {
              merged = merge_objects_tracked(&merged, &ov_doc.value, &mut Vec::new(), &ov_path, Some(&mut file_origins));
            } else {
              file_origins.clear();
              record_leaf_origins(&ov_doc.value, &mut Vec::new(), &ov_path, &mut file_origins);
              merged = ov_doc.value;
            }
          }
        }
        let (mut pos_vars, mut path, mut issues) = (HashMap::new(), Vec::new(), Vec::new());
        let mut resolved_value = interpolate_walk(&merged, env_res.loaded.env.as_map(), &mut path, &mut issues, Some(&mut pos_vars), 0);
        if !issues.is_empty() {
          return Err(
            issues
              .iter()
              .map(|iss| {
                let loc = iss.location.as_ref().map_or_else(|| format!("{cs}:1:1"), |l| format!("{}:{}:{}", if l.filename.is_empty() { cs.as_str() } else { l.filename.as_str() }, l.line, l.column));
                let kp = format_path_segments(&iss.path);
                if kp.is_empty() { format!("{loc}: {}", iss.message) } else { format!("{loc} ({kp}): {}", iss.message) }
              })
              .collect::<Vec<_>>()
              .join("; "),
          );
        }
        let mut env_origins: OriginMap = pos_vars
          .into_iter()
          .filter_map(|(p, vars)| {
            let srcs: Vec<String> = vars.iter().filter_map(|v| env_res.loaded.sources.get(v).map(format_env_source)).collect();
            (!srcs.is_empty()).then(|| (p, srcs.join(", ")))
          })
          .collect();
        if let Some(prefix) = env_prefix.map(str::trim).filter(|s| !s.is_empty()) {
          let target = match &mut resolved_value {
            ConfigValue::Array(items) => Some((items.as_mut_slice(), None)),
            ConfigValue::Object(obj) => obj.get_mut("plugins").and_then(ConfigValue::as_array_mut).map(|items| (items.as_mut_slice(), Some(PathSegment::Key("plugins".to_owned())))),
            _ => None,
          };
          if let Some((items, root_seg)) = target {
            let env_hash: HashMap<String, String> = env_res.loaded.env.as_map().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            apply_prefixed_env_to_items(items, &env_hash, prefix, &env_res.loaded.sources, root_seg.as_slice(), &mut env_origins);
          }
        }
        if !cli_overrides.is_empty() {
          apply_cli_overrides_with_origins(&mut resolved_value, cli_overrides, &mut file_origins, &mut env_origins);
        }
        Ok(ResolvedConfig { value: resolved_value, mode, file_origins, env_origins })
      }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub use sync_resolver::{ResolvedConfig, resolve_config_sync};
    #[cfg(not(target_arch = "wasm32"))]
    pub(in crate::runtime) use sync_resolver::{env_origins_for_path, lookup_winning_file};
  }
  use cordis_core::{AggregateError, Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, Inject, RealmId, Service, lock::lock};
  use cordis_fs::{Fs, FsError, FsErrorCode, PathInput, WatchFilter, WatchOptions, Watcher};
  use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger, blake3_hash};
  #[cfg(all(feature = "template", not(target_arch = "wasm32")))]
  use cordis_template::TEMPLATE_SERVICE_NAME;
  use futures_util::future::join_all;
  use serde::{Deserialize, Serialize};
  use std::any::Any;
  use std::collections::{HashMap, HashSet};
  use std::fmt;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::sync::{Arc, Mutex};
  use url::Url;
  #[cfg(not(all(feature = "template", not(target_arch = "wasm32"))))]
  const TEMPLATE_SERVICE_NAME: &str = "std:template";
  pub const GROUP_NAME: &str = "@cordisjs/group";
  pub fn group_members(value: &ConfigValue) -> Option<&[ConfigValue]> {
    (value.spec_name() == Some(GROUP_NAME)).then(|| value.get("config")?.as_array()).flatten()
  }
  pub(in crate::runtime) fn group_members_mut(value: &mut ConfigValue) -> Option<&mut Vec<ConfigValue>> {
    (value.spec_name() == Some(GROUP_NAME)).then(|| value.get_mut("config")?.as_array_mut()).flatten()
  }
  use cordis_package_wasm::wasm_policy::is_wasm_path;
  pub use cordis_spec::value::{ConfigValue, PathSegment};
  pub use parse::{
    DEFAULT_ENV_SEPARATOR, InterpolationIssue, MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_INTERPOLATION_DEPTH, PatchOptions, YamlError, apply_patches, bind_cli_overrides, bind_prefixed_env,
    coerce_env_scalar, interpolate_env, interpolate_env_with, lookup_config_key, lookup_config_key_with_paths, overlay_layers_to_patches, parse_overlay_yaml, parse_yaml, resolve_core_scalar,
    resolve_overlay_paths, validate_mode_name,
  };
  #[cfg(not(target_arch = "wasm32"))]
  pub use parse::{DiffLeaf, ResolvedConfig, resolve_config_sync};
  #[cfg(not(target_arch = "wasm32"))]
  pub(in crate::runtime) use parse::{collect_diff_leaves, env_origins_for_path, format_yaml_errors, lookup_winning_file};
  use parse::{interpolate_env_items, parse_top_level_array};
  pub use wasm::decl_wasm_manifest_schema;
  #[cfg(not(target_arch = "wasm32"))]
  pub use wasm::{WasmPluginTable, lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config};
  #[cfg(not(target_arch = "wasm32"))]
  use wasm::{WasmSpawnerState, prevalidate_wasm_actions_async, spawn_wasm_inner_fiber};

  // ── Errors & diagnostics ────────────────────────────────────────────────────
  pub use parse::SourceLocation;
  pub_structs! {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct DiagnosticWarning { format: String, args: Vec<String> }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HostError { code: String, message: String, location: Option<SourceLocation> }
  }
  impl DiagnosticWarning {
    pub fn new(format: impl Into<String>, args: Vec<String>) -> Self {
      Self { format: format.into(), args }
    }
  }
  impl HostError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
      Self { code: code.into(), message: message.into(), location: None }
    }
  }
  impl_err!(HostError, |s, f| write!(f, "{}: {}", s.code, s.message));
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum LoadReconcileError {
    Yaml(Vec<YamlError>),
    EnvInterpolation(Vec<InterpolationIssue>),
    Host(HostError),
  }
  fn fmt_path(path: &[PathSegment]) -> String {
    path.iter().fold(String::from("$"), |mut out, s| {
      match s {
        PathSegment::Key(k) => out.push_str(&format!(".{k}")),
        PathSegment::Index(i) => out.push_str(&format!("[{i}]")),
      }
      out
    })
  }
  impl fmt::Display for LoadReconcileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      let (label, items): (&str, Vec<String>) = match self {
        Self::Yaml(e) => ("YAML", e.iter().map(ToString::to_string).collect()),
        Self::EnvInterpolation(i) => ("env interpolation", i.iter().map(|x| format!("{}: {}", fmt_path(&x.path), x.message)).collect()),
        Self::Host(e) => return write!(f, "host error: {e}"),
      };
      match items.as_slice() {
        [] => write!(f, "{label} error"),
        [one] => f.write_str(one),
        many => {
          write!(f, "Found {} {label} errors:", many.len())?;
          for item in many {
            write!(f, "\n  - {item}")?;
          }
          Ok(())
        }
      }
    }
  }
  impl std::error::Error for LoadReconcileError {}

  macro_rules! define_include_errors {
    ($($var:ident $(($ty:ty))? => |$v:ident| $fmt:expr),* $(,)?) => {
      #[derive(Debug)]
      pub enum IncludeError { $($var $(($ty))?),* }
      impl fmt::Display for IncludeError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          match self { $(define_include_errors!(@bind $var $(($ty))? => $v) => write!(f, "{}", $fmt)),* }
        }
      }
    };
    (@bind $var:ident ($ty:ty) => $v:ident) => { Self::$var($v) };
    (@bind $var:ident => $v:ident) => { Self::$var };
  }

  define_include_errors!(
    UnsupportedExtension(String) => |p| format!("unsupported config file extension: {p}"),
    Fs(FsError) => |e| format!("fs error: {e}"),
    LoadReconcile(LoadReconcileError) => |e| format!("config load/reconcile error: {e}"),
    Host(HostError) => |e| format!("host error: {e}"),
    Core(CoreError) => |e| format!("core error: {e}"),
    Aggregate(AggregateError) => |e| format!("{e}"),
    NotFound(String) => |p| format!("config file not found: {p}"),
    InvalidConfig(String) => |m| format!("invalid config: {m}"),
    Integrity(IntegrityError) => |e| format!("integrity error: {e}"),
  );
  impl std::error::Error for IncludeError {}

  macro_rules! impl_from_err {
    ($dst:ty; $($ty:ty => $var:ident),* $(,)?) => {
      $(impl From<$ty> for $dst { fn from(err: $ty) -> Self { Self::$var(err) } })*
    };
  }
  impl_from_err!(LoadReconcileError; Vec<YamlError> => Yaml, HostError => Host);
  impl_from_err!(IncludeError; FsError => Fs, LoadReconcileError => LoadReconcile, HostError => Host, CoreError => Core, AggregateError => Aggregate, IntegrityError => Integrity);

  // ── Group reconciliation ────────────────────────────────────────────────────

  const GROUP_META_KEY: &str = "cordis.group";
  pub type SpecSpawner = Arc<dyn Fn(&Context, ConfigValue) -> Result<Fiber, CoreError> + Send + Sync + 'static>;

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub enum GroupAction {
    Create { id: String, config: ConfigValue },
    Update { id: String, config: ConfigValue },
    Remove { id: String },
  }

  fn diff_group(prev: &[ConfigValue], next: &[ConfigValue]) -> Vec<GroupAction> {
    let prev_map: HashMap<&str, &ConfigValue> = prev.iter().filter_map(|d| d.spec_id().map(|id| (id, d))).collect();
    let mut actions = Vec::new();
    let mut next_ids = HashSet::with_capacity(next.len());
    for d in next {
      let Some(id) = d.spec_id() else { continue };
      next_ids.insert(id);
      match prev_map.get(id) {
        None => actions.push(GroupAction::Create { id: id.to_owned(), config: d.clone() }),
        Some(o) if *o != d => actions.push(GroupAction::Update { id: id.to_owned(), config: d.clone() }),
        Some(_) => {}
      }
    }
    actions.extend(prev.iter().filter_map(ConfigValue::spec_id).filter(|id| !next_ids.contains(id)).map(|id| GroupAction::Remove { id: id.to_owned() }));
    actions
  }

  fn decl_id(decl: &ConfigValue) -> Option<&str> {
    decl.get("id").and_then(ConfigValue::as_str)
  }

  fn ensure_valid(decls: &[ConfigValue]) -> Result<(), CoreError> {
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(decls.len());
    for id in decls.iter().filter_map(decl_id).filter(|s| !s.is_empty()) {
      *counts.entry(id).or_default() += 1;
    }
    let mut issues = Vec::new();
    for (i, d) in decls.iter().enumerate() {
      if d.as_object().is_none() {
        issues.push(format!("declaration must be an object (at {i})"));
      } else if let Some(msg) = match decl_id(d) {
        None | Some("") => Some(format!("id is required (at {i}.id)")),
        Some(id) if counts.get(id).copied().unwrap_or(0) > 1 => Some(format!("duplicate id {id} (at {i}.id)")),
        _ => None,
      } {
        issues.push(msg);
      }
    }
    if issues.is_empty() { Ok(()) } else { Err(CoreError::custom(format!("invalid group config: {}", issues.join("; ")))) }
  }

  priv_structs! {
    #[derive(Default)]
    struct GroupState { config: Vec<ConfigValue>, config_index: HashMap<String, usize>, children: HashMap<String, Fiber>, disposed: bool }
  }

  impl GroupState {
    fn rebuild_config_index(&mut self) {
      self.config_index.clear();
      self.config_index.reserve(self.config.len());
      for (idx, decl) in self.config.iter().enumerate() {
        if let Some(id) = decl_id(decl) {
          self.config_index.insert(id.to_owned(), idx);
        }
      }
    }
    fn upsert_cfg(&mut self, id: &str, cfg: &ConfigValue) {
      if let Some(&idx) = self.config_index.get(id) {
        self.config[idx] = cfg.clone();
      } else {
        let idx = self.config.len();
        self.config.push(cfg.clone());
        self.config_index.insert(id.to_owned(), idx);
      }
    }
    fn compact_removed(&mut self, removed_slots: &HashSet<usize>) {
      let mut write = 0;
      for read in 0..self.config.len() {
        if !removed_slots.contains(&read) {
          if write != read {
            self.config.swap(write, read);
          }
          write += 1;
        }
      }
      self.config.truncate(write);
      self.rebuild_config_index();
    }
  }

  #[derive(Clone)]
  pub struct Group {
    ctx: Context,
    spawner: SpecSpawner,
    state: Arc<Mutex<GroupState>>,
  }

  impl Group {
    pub fn new(ctx: Context, spawner: SpecSpawner) -> Self {
      Self { ctx, spawner, state: Arc::new(Mutex::new(GroupState::default())) }
    }

    pub fn component(spawner: SpecSpawner) -> Component {
      Component::with_config::<Vec<ConfigValue>, _>(move |ctx, init| {
        let group = Group::new(ctx.clone(), Arc::clone(&spawner));
        group.reconcile((*init).clone())?;
        let ug = group.clone();
        let _sub = ctx.fiber().on_update(move |next_cfg, _| {
          let ug = ug.clone();
          Box::pin(async move {
            let list = next_cfg.downcast::<Vec<ConfigValue>>().map_err(|_| CoreError::custom("group update config type mismatch"))?;
            ug.reconcile((*list).clone()).map(|_| ())
          })
        })?;
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            group.dispose().await;
            Ok(())
          })
        }))
      })
      .with_name("@cordisjs/group")
    }

    pub fn child(&self, id: &str) -> Option<Fiber> {
      lock(&self.state).children.get(id).cloned()
    }
    pub fn children(&self) -> Vec<(String, Fiber)> {
      let st = lock(&self.state);
      st.config.iter().filter_map(decl_id).filter_map(|id| st.children.get(id).map(|f| (id.to_owned(), f.clone()))).collect()
    }

    pub fn reconcile(&self, next: Vec<ConfigValue>) -> Result<Vec<GroupAction>, CoreError> {
      ensure_valid(&next)?;
      let actions = diff_group(&lock(&self.state).config, &next);
      self.apply_actions_inner(&actions, Some(next))?;
      Ok(actions)
    }

    pub fn apply_actions(&self, actions: &[GroupAction]) -> Result<(), CoreError> {
      self.apply_actions_inner(actions, None)
    }

    pub(in crate::runtime) fn apply_actions_with_config(&self, actions: &[GroupAction], next_config: Vec<ConfigValue>) -> Result<(), CoreError> {
      self.apply_actions_inner(actions, Some(next_config))
    }

    fn dispose_fibers_bg(&self, fibers: Vec<Fiber>) {
      for f in fibers {
        self.ctx.spawn(Box::pin(async move {
          let _ = f.dispose().await;
        }));
      }
    }

    fn apply_actions_inner(&self, actions: &[GroupAction], next_config: Option<Vec<ConfigValue>>) -> Result<(), CoreError> {
      if lock(&self.state).disposed {
        return Ok(());
      }
      let create_count = actions.iter().filter(|a| matches!(a, GroupAction::Create { .. })).count();
      let mut spawned = Vec::with_capacity(create_count);
      if create_count > 0 {
        let child_ctx = self.ctx.extend_with(GROUP_META_KEY, self.clone());
        for action in actions {
          if let GroupAction::Create { config, .. } = action {
            match (self.spawner)(&child_ctx, config.clone()) {
              Ok(f) => spawned.push(f),
              Err(err) => {
                self.dispose_fibers_bg(spawned);
                return Err(err);
              }
            }
          }
        }
      }

      let (mut to_dispose, mut to_update) = (Vec::new(), Vec::new());
      {
        let mut st = lock(&self.state);
        if st.disposed {
          drop(st);
          self.dispose_fibers_bg(spawned);
          return Ok(());
        }
        let track_config = next_config.is_none();
        let mut removed_slots: HashSet<usize> = HashSet::new();
        let mut spawned_iter = spawned.into_iter();
        for action in actions {
          match action {
            GroupAction::Remove { id } => {
              to_dispose.extend(st.children.remove(id));
              if track_config && let Some(idx) = st.config_index.remove(id) {
                removed_slots.insert(idx);
              }
            }
            GroupAction::Update { id, config } => {
              if track_config {
                st.upsert_cfg(id, config);
              }
              if let Some(f) = st.children.get(id).cloned() {
                to_update.push((f, config.clone()));
              }
            }
            GroupAction::Create { id, config } => {
              let Some(f) = spawned_iter.next() else { return Err(CoreError::custom("missing pre-spawned fiber for GroupAction::Create")) };
              to_dispose.extend(st.children.remove(id));
              st.children.insert(id.clone(), f);
              if track_config {
                st.upsert_cfg(id, config);
              }
            }
          }
        }
        if let Some(next) = next_config {
          st.config = next;
          st.rebuild_config_index();
        } else if !removed_slots.is_empty() {
          st.compact_removed(&removed_slots);
        }
      }
      self.dispose_fibers_bg(to_dispose);
      for (f, cfg) in to_update {
        self.ctx.spawn(Box::pin(async move {
          let _ = f.update(Arc::new(cfg)).await;
        }));
      }
      Ok(())
    }

    pub async fn settle(&self) -> Result<(), AggregateError> {
      let (mut errors, mut seen) = (Vec::new(), HashSet::new());
      loop {
        self.ctx.flush().await;
        let fibers: Vec<Fiber> = lock(&self.state).children.values().cloned().collect();
        let mut progressed = false;
        for f in fibers {
          if seen.insert(f.id()) {
            progressed = true;
            if let Err(err) = f.await_active().await {
              errors.push(err.to_string());
            }
          }
        }
        if !progressed {
          break;
        }
      }
      self.ctx.flush().await;
      if errors.is_empty() { Ok(()) } else { Err(AggregateError::new("group/settle", errors)) }
    }

    pub async fn dispose(&self) {
      let fibers: Vec<Fiber> = {
        let mut st = lock(&self.state);
        if st.disposed {
          return;
        }
        st.disposed = true;
        st.config.clear();
        st.config_index.clear();
        st.children.drain().map(|(_, f)| f).collect()
      };
      let _ = join_all(fibers.into_iter().map(|f| async move {
        let _ = f.dispose().await;
      }))
      .await;
    }
  }

  // ── Host component registry, intercepts & spec spawner ──────────────────────

  type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;

  #[derive(Clone, Default)]
  pub struct ComponentMap {
    entries: Arc<Mutex<HashMap<String, Component>>>,
  }

  impl ComponentMap {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn register(&self, spec: impl Into<String>, comp: Component) {
      lock(&self.entries).insert(spec.into(), comp);
    }
    pub fn get(&self, spec: &str) -> Option<Component> {
      lock(&self.entries).get(spec).cloned()
    }
    pub fn contains(&self, spec: &str) -> bool {
      lock(&self.entries).contains_key(spec)
    }
  }

  use crate::runtime::decl_support::decl::{cerr, decl_name};
  fn is_decl_disabled(d: &ConfigValue) -> bool {
    matches!(d.get("disabled"), Some(ConfigValue::Bool(true)))
  }
  fn extract_group_items_slice(d: &ConfigValue) -> &[ConfigValue] {
    d.get("config").and_then(ConfigValue::as_array).unwrap_or(&[])
  }

  fn parse_decl_inject(decl: &ConfigValue) -> Result<Inject, CoreError> {
    let Some(raw) = decl.get("inject") else { return Ok(Inject::empty()) };
    let mut inject = Inject::empty();
    match raw {
      ConfigValue::String(n) if !n.is_empty() => inject = inject.with_name(n.clone()),
      ConfigValue::Array(items) => {
        for n in items.iter().filter_map(ConfigValue::as_str) {
          if !n.is_empty() {
            inject = inject.with_name(n.to_owned());
          }
        }
      }
      ConfigValue::Object(entries) => {
        for (svc, raw_spec) in entries {
          if svc.is_empty() {
            continue;
          }
          let optional = matches!(raw_spec, ConfigValue::Object(_) if matches!(raw_spec.get("required"), Some(ConfigValue::Bool(false))));
          match raw_spec {
            ConfigValue::Bool(false) | ConfigValue::Null => {}
            ConfigValue::Bool(true) => inject = inject.with_name(svc.clone()),
            ConfigValue::Object(obj) if optional && obj.iter().all(|(k, _)| k == "required") => {
              inject = inject.optional_name(svc.clone());
            }
            other if svc == Fs::NAME => {
              let meta = parse_fs_intercept(other)?;
              inject = if optional { inject.optional_named_meta(svc.clone(), meta) } else { inject.with_named_meta(svc.clone(), meta) };
            }
            other if svc == TEMPLATE_SERVICE_NAME => {
              #[cfg(all(feature = "template", not(target_arch = "wasm32")))]
              {
                let meta = parse_template_intercept(other)?;
                inject = if optional { inject.optional_named_meta(svc.clone(), meta) } else { inject.with_named_meta(svc.clone(), meta) };
              }
              #[cfg(not(all(feature = "template", not(target_arch = "wasm32"))))]
              {
                let _ = other;
                return Err(cerr("built-in service `std:template` is not enabled in this build"));
              }
            }
            other => {
              inject = if optional { inject.optional_named_meta(svc.clone(), other.clone()) } else { inject.with_named_meta(svc.clone(), other.clone()) };
            }
          }
        }
      }
      _ => {}
    }
    Ok(inject)
  }

  #[doc(hidden)]
  pub fn merge_component_inject(comp: &Inject, decl: Inject) -> Inject {
    if decl.names().is_empty() {
      return comp.clone();
    }
    comp.names().into_iter().fold(decl, |m, n| if m.contains(&n) { m } else { m.with_name(n) })
  }

  fn apply_decl_isolates(base_ctx: &Context, decl: &ConfigValue, local_realms: &mut HashMap<String, RealmId>, global_realms: &GlobalRealmMap) -> Result<Context, CoreError> {
    let entries = match decl.get("isolate") {
      None | Some(ConfigValue::Null) => return Ok(base_ctx.clone()),
      Some(ConfigValue::Object(e)) => e,
      Some(o) => return Err(cerr(format!("isolate must be object, got {}", o.kind()))),
    };
    let mut batch = Vec::with_capacity(entries.len());
    for (svc, raw_t) in entries {
      if svc.is_empty() {
        continue;
      }
      let id = match raw_t {
        ConfigValue::Null | ConfigValue::Bool(false) => continue,
        ConfigValue::Bool(true) => *local_realms.entry(svc.clone()).or_default(),
        ConfigValue::String(l) if !l.trim().is_empty() => *lock(global_realms).entry((svc.clone(), l.clone())).or_default(),
        ConfigValue::String(_) => return Err(cerr(format!("isolate.{svc} label empty"))),
        o => return Err(cerr(format!("isolate.{svc} invalid: {}", o.kind()))),
      };
      batch.push((svc.clone(), Some(id)));
    }
    Ok(base_ctx.isolate_named_batch(batch))
  }

  pub use crate::runtime::decl_support::decl::parse_fs_intercept;
  #[cfg(feature = "template")]
  pub use crate::runtime::decl_support::decl::parse_template_intercept;

  fn apply_decl_intercepts(ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
    let entries = match decl.get("intercept") {
      None | Some(ConfigValue::Null) => return Ok(ctx.clone()),
      Some(ConfigValue::Object(e)) => e,
      Some(o) => return Err(cerr(format!("intercept must be object, got {}", o.kind()))),
    };
    let mut batch: Vec<(String, Arc<dyn Any + Send + Sync>)> = Vec::with_capacity(entries.len() * 2);
    for (svc, meta) in entries {
      if svc.is_empty() || matches!(meta, ConfigValue::Null) {
        continue;
      }
      if svc == Fs::NAME {
        batch.push((Fs::NAME.to_owned(), Arc::new(parse_fs_intercept(meta)?)));
      } else if svc == TEMPLATE_SERVICE_NAME {
        #[cfg(all(feature = "template", not(target_arch = "wasm32")))]
        batch.push((TEMPLATE_SERVICE_NAME.to_owned(), Arc::new(parse_template_intercept(meta)?)));
        #[cfg(not(all(feature = "template", not(target_arch = "wasm32"))))]
        return Err(cerr("built-in service `std:template` is not enabled in this build"));
      } else {
        batch.push((svc.clone(), Arc::new(meta.clone())));
        batch.push((svc.clone(), Arc::new(Some(meta.clone()))));
      }
    }
    Ok(ctx.intercept_named_batch(batch))
  }

  fn validate_decl_target(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> Result<(), HostError> {
    let name = decl_name(decl);
    if cordis_package_wasm::wasm_policy::is_forbidden_native_extension(&name) {
      return Err(HostError::new("NATIVE_MODULE_REJECTED", format!("native dynamic library `{name}` is forbidden")));
    }
    let dis = anc_dis || is_decl_disabled(decl);
    if name == GROUP_NAME {
      for item in extract_group_items_slice(decl) {
        validate_decl_target(item, components, dis)?;
      }
      return Ok(());
    }
    if dis || components.contains(&name) {
      return Ok(());
    }
    if is_wasm_path(&name) {
      #[cfg(target_arch = "wasm32")]
      return Err(HostError::new("WASM_HOST_DISABLED", format!("WASM module `{name}` requires a native host")));
      #[cfg(not(target_arch = "wasm32"))]
      return Ok(());
    }
    if let Some(cap) = crate::runtime::config::builtin_service_feature(&name)
      && !cap.enabled
    {
      return Err(HostError::new("FEATURE_DISABLED", format!("built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature)));
    }
    Err(HostError::new("MODULE_NOT_FOUND", format!("component `{name}` is not registered")))
  }

  #[derive(Clone)]
  struct SpecRuntimeEnv {
    components: ComponentMap,
    global_realms: GlobalRealmMap,
    #[cfg(not(target_arch = "wasm32"))]
    wasm: WasmSpawnerState,
  }

  pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
    build_spec_spawner_from_env(SpecRuntimeEnv {
      components,
      global_realms: Arc::new(Mutex::new(HashMap::new())),
      #[cfg(not(target_arch = "wasm32"))]
      wasm: WasmSpawnerState::new(None, None, Arc::new(HashMap::new())),
    })
  }

  fn build_spec_spawner_from_env(env: SpecRuntimeEnv) -> SpecSpawner {
    Arc::new(move |parent_ctx, decl| spawn_decl_fiber(parent_ctx, decl, &env))
  }

  fn spawn_inner(ctx: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
    let name = decl_name(decl);
    let inner_ctx = apply_decl_intercepts(ctx, decl)?;
    let decl_inject = parse_decl_inject(decl)?;
    let (comp, cfg): (Component, Arc<dyn Any + Send + Sync>) = if name == GROUP_NAME {
      let items = extract_group_items_slice(decl).to_vec();
      (Group::component(build_spec_spawner_from_env(env.clone())), Arc::new(items))
    } else if let Some(comp) = env.components.get(&name) {
      (comp, Arc::new(decl.get("config").cloned().unwrap_or(ConfigValue::Null)))
    } else {
      #[cfg(not(target_arch = "wasm32"))]
      if is_wasm_path(&name) {
        return spawn_wasm_inner_fiber(&inner_ctx, decl, &name, decl_inject, &env.wasm);
      }
      return Err(cerr(format!("MODULE_NOT_FOUND: component `{name}` not registered")));
    };
    let merged = merge_component_inject(comp.inject_deps(), decl_inject);
    inner_ctx.use_component_with(comp.with_inject(merged), cfg, FiberOptions::default())
  }

  async fn start_inner(iso: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Option<Fiber>, CoreError> {
    if is_decl_disabled(decl) {
      return Ok(None);
    }
    let f = spawn_inner(iso, decl, env)?;
    f.await_active().await?;
    Ok(Some(f))
  }

  fn spawn_decl_fiber(parent_ctx: &Context, decl: ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
    validate_decl_target(&decl, &env.components, false).map_err(|e| cerr(format!("{}: {}", e.code, e.message)))?;
    let env = env.clone();
    let controller = Component::with_config_async::<ConfigValue, _>(move |ctx, initial_cfg| {
      let env = env.clone();
      Box::pin(async move {
        let init = Arc::unwrap_or_clone(initial_cfg);
        let (base_ctx, mut realms) = (ctx.clone(), HashMap::new());
        let iso = apply_decl_isolates(&base_ctx, &init, &mut realms, &env.global_realms)?;
        let inner = start_inner(&iso, &init, &env).await?;
        let state = Arc::new(Mutex::new((init, realms, inner, false)));
        let ctrl_signal = ctx.fiber().signal();
        let abort_st = Arc::clone(&state);
        ctrl_signal.on_abort(move || {
          lock(&abort_st).3 = true;
        });
        let (u_st, u_env, u_ctx, u_sig) = (Arc::clone(&state), env, base_ctx, ctrl_signal);
        let _sub = ctx.fiber().on_update(move |next_cfg, _| {
          let (u_st, u_env, u_ctx, u_sig) = (Arc::clone(&u_st), u_env.clone(), u_ctx.clone(), u_sig.clone());
          Box::pin(async move {
            let next = Arc::unwrap_or_clone(next_cfg.downcast::<ConfigValue>().map_err(|_| cerr("spec update config type mismatch"))?);
            let (old, iso) = {
              let mut st = lock(&u_st);
              if st.3 || u_sig.is_aborted() || st.0 == next {
                return Ok(());
              }
              let iso = apply_decl_isolates(&u_ctx, &next, &mut st.1, &u_env.global_realms)?;
              st.0 = next.clone();
              (st.2.take(), iso)
            };
            if let Some(prev) = old {
              let _ = prev.dispose().await;
            }
            if lock(&u_st).3 || u_sig.is_aborted() {
              return Ok(());
            }
            let started = start_inner(&iso, &next, &u_env).await?;
            let late_or_replaced = {
              let mut st = lock(&u_st);
              if st.3 || u_sig.is_aborted() { started } else { std::mem::replace(&mut st.2, started) }
            };
            if let Some(f) = late_or_replaced {
              let _ = f.dispose().await;
            }
            Ok(())
          })
        })?;
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            let prev = {
              let mut st = lock(&state);
              st.3 = true;
              st.2.take()
            };
            if let Some(f) = prev {
              let _ = f.dispose().await;
            }
            Ok(())
          })
        }))
      })
    })
    .with_name(format!("spec:{}", decl_name(&decl)));
    parent_ctx.use_component_with(controller, Arc::new(decl), FiberOptions::default())
  }

  // ── Include hot-reload engine ───────────────────────────────────────────────

  pub_structs! {
    #[derive(Debug, Clone)]
    pub struct IncludeConfig {
      path: String, mode: Option<String>, initial: Option<Vec<ConfigValue>>, patches: Vec<PatchOptions>, watch: bool,
      env: Option<Arc<HashMap<String, String>>>, env_prefix: Option<String>, env_separator: String, cli_overrides: Vec<(String, String)>,
      #[cfg(not(target_arch = "wasm32"))] wasm_manifests: HashMap<String, cordis_package_wasm::WasmPluginManifest>,
    }
  }
  impl Default for IncludeConfig {
    fn default() -> Self {
      Self {
        path: String::new(),
        mode: None,
        initial: None,
        patches: Vec::new(),
        watch: false,
        env: None,
        env_prefix: None,
        env_separator: DEFAULT_ENV_SEPARATOR.to_owned(),
        cli_overrides: Vec::new(),
        #[cfg(not(target_arch = "wasm32"))]
        wasm_manifests: HashMap::new(),
      }
    }
  }
  impl IncludeConfig {
    #[must_use]
    pub fn with_env(mut self, env: Arc<HashMap<String, String>>) -> Self {
      self.env = Some(env);
      self
    }
    #[must_use]
    pub fn with_env_prefix(mut self, prefix: impl Into<String>) -> Self {
      self.env_prefix = Some(prefix.into());
      self
    }
    #[must_use]
    pub fn with_cli_overrides(mut self, cli_overrides: Vec<(String, String)>) -> Self {
      self.cli_overrides = cli_overrides;
      self
    }
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn with_wasm_manifests(mut self, wasm_manifests: HashMap<String, cordis_package_wasm::WasmPluginManifest>) -> Self {
      self.wasm_manifests = wasm_manifests;
      self
    }
  }

  struct StagedReconcile {
    effective_tree: Vec<ConfigValue>,
    actions: Vec<GroupAction>,
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(super) struct PreloadedInclude {
    pub(super) digest: Blake3Hash,
    pub(super) effective_tree: Vec<ConfigValue>,
  }

  fn resolve_effective_tree(
    base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>], programmatic_patches: &[PatchOptions], env: &HashMap<String, String>, env_prefix: Option<&str>, env_separator: &str,
    cli_overrides: &[(String, String)],
  ) -> Result<Vec<ConfigValue>, IncludeError> {
    let mut combined = if overlay_layers.is_empty() {
      Vec::new()
    } else {
      let slices: Vec<&[ConfigValue]> = overlay_layers.iter().map(Vec::as_slice).collect();
      overlay_layers_to_patches(base_items, &slices)
    };
    combined.extend_from_slice(programmatic_patches);
    let patched;
    let candidate = if combined.is_empty() {
      base_items
    } else {
      patched = apply_patches(base_items, &combined).data;
      &patched
    };
    let (mut interpolated, issues) = interpolate_env_items(candidate, env, &[]);
    if !issues.is_empty() {
      return Err(LoadReconcileError::EnvInterpolation(issues).into());
    }
    if let Some(prefix) = env_prefix.filter(|p| !p.is_empty()) {
      let _ = bind_prefixed_env(&mut interpolated, env, prefix, env_separator);
    }
    if !cli_overrides.is_empty() {
      let _ = bind_cli_overrides(&mut interpolated, cli_overrides);
    }
    Ok(interpolated)
  }

  fn validate_and_diff(prev: &[ConfigValue], next: Vec<ConfigValue>, components: &ComponentMap) -> Result<StagedReconcile, IncludeError> {
    let actions = diff_group(prev, &next);
    for a in &actions {
      if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
        validate_decl_target(config, components, false)?;
      }
    }
    Ok(StagedReconcile { effective_tree: next, actions })
  }

  fn composite_digest(base: Blake3Hash, overlays: &[Option<Blake3Hash>; 3]) -> Blake3Hash {
    if overlays.iter().all(Option::is_none) {
      return base;
    }
    let mut buf = [0u8; 32 + 3 * 33];
    buf[..32].copy_from_slice(base.as_bytes());
    for (i, h) in overlays.iter().enumerate() {
      if let Some(h) = h {
        buf[32 + i * 33] = 1;
        buf[33 + i * 33..65 + i * 33].copy_from_slice(h.as_bytes());
      }
    }
    blake3_hash(&buf)
  }

  priv_structs! {
    struct WatchGuard { watcher: Arc<Watcher>, unsub: Option<Box<dyn FnOnce() + Send>>, #[cfg(not(target_arch = "wasm32"))] task: Option<tokio::task::JoinHandle<()>> }
    struct IncludeInner {
      group: Group, components: ComponentMap, #[cfg(not(target_arch = "wasm32"))] wasm: WasmSpawnerState, effective_tree: Vec<ConfigValue>,
      programmatic_patches: Vec<PatchOptions>, patches_dirty: bool, env: Arc<HashMap<String, String>>, env_prefix: Option<String>,
      env_separator: String, cli_overrides: Vec<(String, String)>, env_dirty: bool, revision: u64, cached_digest: Option<Blake3Hash>,
      ledger: IntegrityLedger, watch: Option<WatchGuard>, disposed: bool,
    }
    struct IncludeState {
      fs: Fs, url: Url, overlay_urls: [Option<Url>; 3], dirty_read: AtomicBool,
      #[cfg(not(target_arch = "wasm32"))] watch_notify: Arc<tokio::sync::Notify>,
      #[cfg(not(target_arch = "wasm32"))] flush_lock: tokio::sync::Mutex<()>,
      inner: Mutex<IncludeInner>,
    }
  }
  impl Drop for WatchGuard {
    fn drop(&mut self) {
      if let Some(u) = self.unsub.take() {
        u();
      }
      self.watcher.dispose();
      #[cfg(not(target_arch = "wasm32"))]
      if let Some(t) = self.task.take() {
        t.abort();
      }
    }
  }
  impl IncludeInner {
    fn commit_staged(&mut self, staged: StagedReconcile) -> Result<(), IncludeError> {
      self.group.apply_actions_with_config(&staged.actions, staged.effective_tree.clone())?;
      self.effective_tree = staged.effective_tree;
      self.revision = self.revision.wrapping_add(1);
      Ok(())
    }
    fn finish_commit(&mut self, staged: StagedReconcile, url: &str, digest: Blake3Hash) -> Result<(), IncludeError> {
      self.commit_staged(staged)?;
      (self.cached_digest, self.env_dirty, self.patches_dirty) = (Some(digest), false, false);
      let _ = self.ledger.append_postcard("include.read", &(url, digest));
      Ok(())
    }
  }

  #[derive(Clone)]
  pub struct Include {
    state: Arc<IncludeState>,
  }

  impl Include {
    pub async fn start(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap) -> Result<Self, IncludeError> {
      Self::start_internal(
        ctx,
        fs,
        config,
        components,
        #[cfg(not(target_arch = "wasm32"))]
        None,
        #[cfg(not(target_arch = "wasm32"))]
        None,
        #[cfg(not(target_arch = "wasm32"))]
        HashMap::new(),
      )
      .await
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub async fn start_with_wasm_loader(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader) -> Result<Self, IncludeError> {
      Self::start_internal(ctx, fs, config, components, Some(wasm_loader), None, HashMap::new()).await
    }

    fn parse_config_sources(url: &str, content: &str, ov_texts: Vec<(usize, String, String)>) -> Result<(Vec<ConfigValue>, Vec<Vec<ConfigValue>>), IncludeError> {
      let base = parse_top_level_array(url, content).map_err(LoadReconcileError::Yaml)?;
      let layers = ov_texts.into_iter().map(|(_, p, t)| parse_overlay_yaml(&p, &t).map_err(|e| IncludeError::from(LoadReconcileError::Yaml(e)))).collect::<Result<Vec<_>, _>>()?;
      Ok((base, layers))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) async fn preload_config(fs: &Fs, config: &IncludeConfig) -> Result<PreloadedInclude, IncludeError> {
      let (url, overlay_urls) = Self::resolve_config_urls(fs, config.path.as_str(), config.mode.as_deref())?;
      let (content, ov_texts, digest) = Self::read_config_sources(fs, &url, &overlay_urls).await?;
      let (base_items, overlay_layers) = Self::parse_config_sources(url.as_str(), &content, ov_texts)?;
      let fallback_env;
      let env = match config.env.as_deref() {
        Some(e) => e,
        None => {
          fallback_env = std::env::vars().collect();
          &fallback_env
        }
      };
      let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { config.env_separator.as_str() };
      let effective_tree = resolve_effective_tree(&base_items, &overlay_layers, &config.patches, env, config.env_prefix.as_deref(), env_separator, &config.cli_overrides)?;
      Ok(PreloadedInclude { digest, effective_tree })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) async fn start_with_wasm_loader_and_preloaded(
      ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader, preloaded: PreloadedInclude,
      verified_boot: HashMap<std::path::PathBuf, (cordis_package_wasm::WasmPluginManifest, Arc<Vec<u8>>)>,
    ) -> Result<Self, IncludeError> {
      Self::start_internal(ctx, fs, config, components, Some(wasm_loader), Some(preloaded), verified_boot).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn clear_verified_boot_cache(&self) {
      lock(&lock(&self.state.inner).wasm.verified_boot).clear();
    }

    fn resolve_config_urls(fs: &Fs, path: &str, mode: Option<&str>) -> Result<(Url, [Option<Url>; 3]), IncludeError> {
      let url = fs.resolve(PathInput::from(path))?;
      let p = url.path();
      if !(p.ends_with(".yml") || p.ends_with(".yaml") || p.ends_with(".json")) {
        return Err(IncludeError::UnsupportedExtension(p.to_owned()));
      }
      let overlay_urls = resolve_overlay_paths(p, mode).map_err(|e| IncludeError::InvalidConfig(e.to_string()))?.map(|o| {
        o.map(|ov_path| {
          let mut u = url.clone();
          u.set_path(&ov_path);
          u
        })
      });
      Ok((url, overlay_urls))
    }

    async fn read_bounded_config_text(fs: &Fs, url: &Url) -> Result<String, IncludeError> {
      use futures_util::StreamExt;
      const MAX_CONFIG_BYTES: usize = crate::cli::env::io::MAX_CONFIG_FILE_BYTES;
      let mut stream = fs.file(PathInput::from(url.clone()))?.stream()?;
      let mut buf = Vec::new();
      while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        let next_len = buf.len().saturating_add(bytes.len());
        if next_len > MAX_CONFIG_BYTES {
          return Err(IncludeError::InvalidConfig(format!("config file `{url}` exceeding maximum allowed size of {MAX_CONFIG_BYTES} bytes")));
        }
        buf.extend_from_slice(&bytes);
      }
      String::from_utf8(buf).map_err(|e| IncludeError::InvalidConfig(format!("config file `{url}` is not valid UTF-8: {e}")))
    }

    async fn read_config_sources(fs: &Fs, url: &Url, overlay_urls: &[Option<Url>; 3]) -> Result<(String, Vec<(usize, String, String)>, Blake3Hash), IncludeError> {
      let content = Self::read_bounded_config_text(fs, url).await?;
      let (mut ov_texts, mut ov_digests) = (Vec::new(), [None; 3]);
      for (i, u) in overlay_urls.iter().enumerate() {
        let Some(ov_url) = u else { continue };
        match Self::read_bounded_config_text(fs, ov_url).await {
          Ok(t) => {
            ov_digests[i] = Some(blake3_hash(t.as_bytes()));
            ov_texts.push((i, ov_url.as_str().to_owned(), t));
          }
          Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => {}
          Err(e) => return Err(e),
        }
      }
      let digest = composite_digest(blake3_hash(content.as_bytes()), &ov_digests);
      Ok((content, ov_texts, digest))
    }

    async fn start_internal(
      ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, #[cfg(not(target_arch = "wasm32"))] wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>,
      #[cfg(not(target_arch = "wasm32"))] preloaded: Option<PreloadedInclude>,
      #[cfg(not(target_arch = "wasm32"))] verified_boot: HashMap<std::path::PathBuf, (cordis_package_wasm::WasmPluginManifest, Arc<Vec<u8>>)>,
    ) -> Result<Self, IncludeError> {
      let (url, overlay_urls) = Self::resolve_config_urls(&fs, config.path.as_str(), config.mode.as_deref())?;
      let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
      #[cfg(not(target_arch = "wasm32"))]
      let (wasm, spawner) = {
        let base_dir = url.to_file_path().ok().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
        let loader = match (wasm_loader, base_dir.as_ref()) {
          (Some(l), Some(d)) if l.module_root().is_none() => Some(l.with_module_root(d.clone())),
          (l, _) => l,
        };
        let wasm = WasmSpawnerState::new(loader, base_dir, Arc::new(config.wasm_manifests)).with_verified_boot(verified_boot);
        let env = SpecRuntimeEnv { components: components.clone(), global_realms, wasm: wasm.clone() };
        (wasm, build_spec_spawner_from_env(env))
      };
      #[cfg(target_arch = "wasm32")]
      let spawner = build_spec_spawner_from_env(SpecRuntimeEnv { components: components.clone(), global_realms });
      let env = config.env.unwrap_or_else(|| Arc::new(std::env::vars().collect()));
      let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR.to_owned() } else { config.env_separator };
      let group = Group::new(ctx, spawner);
      let include = Self {
        state: Arc::new(IncludeState {
          fs,
          url,
          overlay_urls,
          dirty_read: AtomicBool::new(false),
          #[cfg(not(target_arch = "wasm32"))]
          watch_notify: Arc::new(tokio::sync::Notify::new()),
          #[cfg(not(target_arch = "wasm32"))]
          flush_lock: tokio::sync::Mutex::new(()),
          inner: Mutex::new(IncludeInner {
            group,
            components,
            #[cfg(not(target_arch = "wasm32"))]
            wasm,
            effective_tree: Vec::new(),
            programmatic_patches: config.patches,
            patches_dirty: false,
            env,
            env_prefix: config.env_prefix,
            env_separator,
            cli_overrides: config.cli_overrides,
            env_dirty: false,
            revision: 0,
            cached_digest: None,
            ledger: IntegrityLedger::new(),
            watch: None,
            disposed: false,
          }),
        }),
      };
      if config.watch {
        include.setup_watch().await?;
      }
      #[cfg(not(target_arch = "wasm32"))]
      let init_res = if let Some(pre) = preloaded { include.apply_preloaded(pre).await } else { include.read_or_initial(config.initial).await };
      #[cfg(target_arch = "wasm32")]
      let init_res = include.read_or_initial(config.initial).await;
      if let Err(err) = init_res {
        let _ = include.dispose().await;
        return Err(err);
      }
      Ok(include)
    }

    async fn reconcile_items_async(&self, base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>], digest: Option<Blake3Hash>) -> Result<(), IncludeError> {
      const MAX_RECONCILE_RETRIES: usize = 16;
      let st = &self.state;
      for _ in 0..MAX_RECONCILE_RETRIES {
        let (revision, staged, components, wasm_ctx) = {
          let i = lock(&st.inner);
          if i.disposed {
            return Ok(());
          }
          let next = resolve_effective_tree(base_items, overlay_layers, &i.programmatic_patches, i.env.as_ref(), i.env_prefix.as_deref(), &i.env_separator, &i.cli_overrides)?;
          let staged = validate_and_diff(&i.effective_tree, next, &i.components)?;
          #[cfg(not(target_arch = "wasm32"))]
          let w = i.wasm.clone();
          #[cfg(target_arch = "wasm32")]
          let w = ();
          (i.revision, staged, i.components.clone(), w)
        };
        #[cfg(not(target_arch = "wasm32"))]
        prevalidate_wasm_actions_async(staged.actions.clone(), wasm_ctx, components).await?;
        #[cfg(target_arch = "wasm32")]
        let _ = (components, wasm_ctx);
        let mut inner = lock(&st.inner);
        if inner.disposed {
          return Ok(());
        }
        if inner.revision != revision {
          continue;
        }
        match digest {
          Some(d) => inner.finish_commit(staged, st.url.as_str(), d)?,
          None => inner.commit_staged(staged)?,
        }
        return Ok(());
      }
      Err(IncludeError::InvalidConfig(format!("reconcile exceeded {MAX_RECONCILE_RETRIES} concurrent revision retries")))
    }

    async fn read_or_initial(&self, initial: Option<Vec<ConfigValue>>) -> Result<(), IncludeError> {
      match self.read_and_reconcile().await {
        Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match initial {
          Some(decls) => self.reconcile_items_async(&decls, &[], None).await,
          None => Err(IncludeError::NotFound(self.state.url.as_str().to_owned())),
        },
        res => res,
      }
    }

    async fn setup_watch(&self) -> Result<(), IncludeError> {
      let st = &self.state;
      let names: HashSet<String> = self.watched_urls().into_iter().filter_map(|u| u.path().rsplit('/').next().filter(|s| !s.is_empty()).map(str::to_owned)).collect();
      let dir = st.url.join("./").unwrap_or_else(|_| st.url.clone());
      let filter = WatchFilter::Predicate(Arc::new(move |rel, d| !d && names.contains(rel)));
      let watcher = st.fs.watch_async_with(PathInput::from(dir), WatchOptions { filter: Some(filter), debounce_ms: Some(25) }).await?;
      let weak = Arc::downgrade(&self.state);
      let unsub = watcher.on_event(move |_| {
        if let Some(s) = weak.upgrade() {
          s.dirty_read.store(true, Ordering::SeqCst);
          #[cfg(not(target_arch = "wasm32"))]
          s.watch_notify.notify_one();
        }
      });
      #[cfg(not(target_arch = "wasm32"))]
      let task = {
        let (bg, notify) = (self.clone(), Arc::clone(&st.watch_notify));
        Some(tokio::spawn(async move {
          use std::time::Duration;
          loop {
            notify.notified().await;
            'cycle: loop {
              if lock(&bg.state.inner).disposed {
                return;
              }
              let mut res = bg.flush().await;
              let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
              while res.is_err() {
                if lock(&bg.state.inner).disposed {
                  return;
                }
                let now = tokio::time::Instant::now();
                if now >= deadline {
                  break;
                }
                let next_tick = (now + Duration::from_millis(30)).min(deadline);
                tokio::select! { biased; _ = notify.notified() => {}, _ = tokio::time::sleep_until(next_tick) => {} }
                if lock(&bg.state.inner).disposed {
                  return;
                }
                bg.state.dirty_read.store(true, Ordering::SeqCst);
                res = bg.flush().await;
              }
              if res.is_ok() && bg.state.dirty_read.load(Ordering::SeqCst) {
                continue 'cycle;
              }
              break 'cycle;
            }
          }
        }))
      };
      lock(&st.inner).watch = Some(WatchGuard {
        watcher,
        unsub: Some(unsub),
        #[cfg(not(target_arch = "wasm32"))]
        task,
      });
      Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn apply_preloaded(&self, pre: PreloadedInclude) -> Result<(), IncludeError> {
      let st = &self.state;
      let (components, wasm) = {
        let i = lock(&st.inner);
        (i.components.clone(), i.wasm.clone())
      };
      let staged = validate_and_diff(&[], pre.effective_tree, &components)?;
      prevalidate_wasm_actions_async(staged.actions.clone(), wasm, components).await?;
      let mut inner = lock(&st.inner);
      if !inner.disposed {
        inner.finish_commit(staged, st.url.as_str(), pre.digest)?;
      }
      Ok(())
    }

    async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
      let st = &self.state;
      let (content, ov_texts, digest) = Self::read_config_sources(&st.fs, &st.url, &st.overlay_urls).await?;
      {
        let i = lock(&st.inner);
        if i.disposed || (!i.env_dirty && !i.patches_dirty && i.cached_digest == Some(digest)) {
          return Ok(());
        }
      }
      let (base_items, overlay_layers) = Self::parse_config_sources(st.url.as_str(), &content, ov_texts)?;
      self.reconcile_items_async(&base_items, &overlay_layers, Some(digest)).await
    }

    ref_getters! {
      url -> &Url : |s| &s.state.url;
      watched_urls -> Vec<Url> : |s| std::iter::once(&s.state.url).chain(s.state.overlay_urls.iter().flatten()).cloned().collect();
      effective_tree -> Vec<ConfigValue> : |s| lock(&s.state.inner).effective_tree.clone();
      revision -> u64 : |s| lock(&s.state.inner).revision;
      children -> Vec<(String, Fiber)> : |s| lock(&s.state.inner).group.children();
      #[cfg(not(target_arch = "wasm32"))]
      wasm_plugins -> WasmPluginTable : |s| lock(&s.state.inner).wasm.plugins.clone();
      verify_ledger -> Result<(), IntegrityError> : |s| lock(&s.state.inner).ledger.verify();
      ledger_snapshot -> IntegrityLedger : |s| lock(&s.state.inner).ledger.clone();
    }
    pub async fn refresh(&self) -> Result<(), IncludeError> {
      self.state.dirty_read.store(true, Ordering::SeqCst);
      self.flush().await
    }
    pub async fn refresh_with_env(&self, env: Arc<HashMap<String, String>>) -> Result<(), IncludeError> {
      {
        let mut i = lock(&self.state.inner);
        i.env = env;
        i.env_dirty = true;
        i.revision = i.revision.wrapping_add(1);
      }
      self.refresh().await
    }
    pub async fn refresh_with_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
      {
        let mut i = lock(&self.state.inner);
        i.programmatic_patches = patches;
        i.patches_dirty = true;
        i.revision = i.revision.wrapping_add(1);
      }
      self.refresh().await
    }
    pub async fn flush(&self) -> Result<(), IncludeError> {
      #[cfg(not(target_arch = "wasm32"))]
      let _guard = self.state.flush_lock.lock().await;
      if self.state.dirty_read.swap(false, Ordering::SeqCst) {
        self.read_and_reconcile().await?;
      }
      Ok(())
    }
    pub async fn settle(&self) -> Result<(), IncludeError> {
      let group = lock(&self.state.inner).group.clone();
      group.settle().await?;
      Ok(())
    }
    pub async fn dispose(&self) -> Result<(), IncludeError> {
      let (group, watch) = {
        let mut i = lock(&self.state.inner);
        if i.disposed {
          return Ok(());
        }
        i.disposed = true;
        (i.group.clone(), i.watch.take())
      };
      #[cfg(not(target_arch = "wasm32"))]
      self.state.watch_notify.notify_one();
      drop(watch);
      group.dispose().await;
      Ok(())
    }
  }

  mod wasm {
    pub use crate::runtime::decl_support::decl::decl_wasm_manifest_schema;
    #[cfg(not(target_arch = "wasm32"))]
    pub(in crate::runtime) use crate::runtime::decl_support::decl::spawn_wasm_inner_fiber;
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::runtime::decl_support::decl::{WasmPluginTable, WasmSpawnerState, lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config};
    #[cfg(not(target_arch = "wasm32"))]
    use crate::runtime::include::{ComponentMap, GROUP_NAME, GroupAction, HostError, decl_name, extract_group_items_slice, is_decl_disabled};
    #[cfg(not(target_arch = "wasm32"))]
    use cordis_package_wasm::{WasmPluginLoader, WasmPluginManifest, wasm_policy::is_wasm_path};
    #[cfg(not(target_arch = "wasm32"))]
    use cordis_spec::ConfigValue;
    #[cfg(not(target_arch = "wasm32"))]
    use std::collections::HashMap;
    #[cfg(not(target_arch = "wasm32"))]
    use std::path::{Path, PathBuf};
    #[cfg(not(target_arch = "wasm32"))]
    use std::sync::Arc;

    #[cfg(not(target_arch = "wasm32"))]
    fn herr(c: &str, m: impl std::fmt::Display) -> HostError {
      HostError::new(c, m.to_string())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn actions_have_wasm(actions: &[GroupAction], components: &ComponentMap) -> bool {
      fn has_wasm(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> bool {
        let (dis, name) = (anc_dis || is_decl_disabled(decl), decl_name(decl));
        if name == GROUP_NAME { extract_group_items_slice(decl).iter().any(|item| has_wasm(item, components, dis)) } else { !dis && !components.contains(&name) && is_wasm_path(&name) }
      }
      actions.iter().any(|a| matches!(a, GroupAction::Create { config, .. } | GroupAction::Update { config, .. } if has_wasm(config, components, false)))
    }

    #[cfg(not(target_arch = "wasm32"))]
    type PrevalidatedWasmEntries = HashMap<(Option<String>, String), (PathBuf, WasmPluginManifest)>;

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn validate_wasm_actions_sync(
      actions: &[GroupAction], base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, components: &ComponentMap, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
      verified_manifests: &HashMap<PathBuf, WasmPluginManifest>,
    ) -> Result<PrevalidatedWasmEntries, HostError> {
      let mut out = HashMap::new();
      let ctx = (base_dir, loader, components, preloaded_manifests, verified_manifests);
      #[allow(clippy::type_complexity)]
      fn walk(
        decl: &ConfigValue, ctx: (Option<&Path>, Option<&WasmPluginLoader>, &ComponentMap, &HashMap<String, WasmPluginManifest>, &HashMap<PathBuf, WasmPluginManifest>), anc_dis: bool,
        out: &mut PrevalidatedWasmEntries,
      ) -> Result<(), HostError> {
        let (dis, name) = (anc_dis || is_decl_disabled(decl), decl_name(decl));
        if name == GROUP_NAME {
          for item in extract_group_items_slice(decl) {
            walk(item, ctx, dis, out)?;
          }
        } else if !dis && !ctx.2.contains(&name) && is_wasm_path(&name) {
          let prepared = crate::runtime::decl_support::decl::prepare_wasm_decl_with_verified(decl, &name, ctx.0, ctx.1, ctx.3, ctx.4).map_err(|(c, m)| herr(c, m))?;
          out.insert((decl.spec_id().map(str::to_owned), name), prepared);
        }
        Ok(())
      }
      for a in actions {
        if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
          walk(config, ctx, false, &mut out)?;
        }
      }
      Ok(out)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) async fn prevalidate_wasm_actions_async(actions: Vec<GroupAction>, wasm: WasmSpawnerState, components: ComponentMap) -> Result<(), HostError> {
      if !actions_have_wasm(&actions, &components) {
        return Ok(());
      }
      let loader = wasm.ensure_loader_async().await.map_err(|e| herr("WASM_LOADER_INIT_FAILED", e))?;
      let (base_dir, preloaded_manifests) = (wasm.base_dir.clone(), Arc::clone(&wasm.preloaded_manifests));
      let verified_manifests: HashMap<PathBuf, WasmPluginManifest> = cordis_core::lock::lock(&wasm.verified_boot).iter().map(|(p, (m, _))| (p.clone(), m.clone())).collect();
      let prepared = tokio::task::spawn_blocking(move || validate_wasm_actions_sync(&actions, base_dir.as_deref(), Some(&loader), &components, &preloaded_manifests, &verified_manifests))
        .await
        .map_err(|e| herr("WASM_PREVALIDATE_JOIN_ERROR", e))??;
      if !prepared.is_empty() {
        cordis_core::lock::lock(&wasm.prevalidated).extend(prepared);
      }
      Ok(())
    }
  }
}

pub mod diagnostics {
  //! Configuration validation (`check`), inspection (`config`), environment & integrity
  //! diagnostics (`doctor`), runtime summary (`info`), dependency graphs, and JSON Schema export.

  use std::fmt::Write as _;

  #[cfg(not(target_arch = "wasm32"))]
  use crate::cli::env::{EnvError, is_sensitive_key};
  use crate::runtime::include::GROUP_NAME;
  #[cfg(not(target_arch = "wasm32"))]
  pub use crate::runtime::include::lookup_config_key;
  use crate::runtime::include::parse_yaml;
  #[cfg(not(target_arch = "wasm32"))]
  use crate::runtime::include::{DiffLeaf, collect_diff_leaves, format_yaml_errors, lookup_config_key_with_paths};
  use cordis_spec::{ConfigValue, SchemaType};
  use serde::Serialize;

  use crate::cli::GraphFormat;
  #[cfg(not(target_arch = "wasm32"))]
  use crate::cli::env::loader::CliEnvResult;
  use crate::runtime::config::{ConfigValueJson, builtin_service_feature, extract_plugin_builds, validate_wasm_plugin_path, walk_config_objects};

  #[cfg(not(target_arch = "wasm32"))]
  pub const WASM_POLICY_STATUS: &str = "WASM-only (native .node/.so/.dylib/.dll forbidden)";
  pub const REDACTED_VALUE: &str = "[REDACTED]";
  pub const DEFAULT_WIT_VERSION: &str = "1.0.0";
  pub const CORDIS_PLUGIN_WIT_V1_0_0: &str = crate::cli::scaffold::CANONICAL_CORDIS_PLUGIN_WIT;

  pub fn dump_json(value: &ConfigValue) -> String {
    serde_json::to_string_pretty(&ConfigValueJson(value)).unwrap_or_default()
  }

  pub fn dump_json_array(items: &[ConfigValue]) -> String {
    let wrapped: Vec<ConfigValueJson<'_>> = items.iter().map(ConfigValueJson).collect();
    serde_json::to_string_pretty(&wrapped).unwrap_or_default()
  }

  fn yaml_str(s: &str) -> String {
    let plain = !s.is_empty()
      && s.trim() == s
      && !matches!(
        s,
        "null"
          | "Null"
          | "NULL"
          | "~"
          | "true"
          | "True"
          | "TRUE"
          | "false"
          | "False"
          | "FALSE"
          | ".nan"
          | ".NaN"
          | ".NAN"
          | ".inf"
          | ".Inf"
          | ".INF"
          | "+.inf"
          | "+.Inf"
          | "+.INF"
          | "-.inf"
          | "-.Inf"
          | "-.INF"
      )
      && !s.starts_with(['-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`'])
      && !s.starts_with("0x")
      && !s.starts_with("0o")
      && s.parse::<i64>().is_err()
      && s.parse::<f64>().is_err()
      && !s.ends_with(':')
      && !s.contains(": ")
      && !s.contains(" #")
      && !s.chars().any(|c| c.is_control() || matches!(c, ',' | '[' | ']' | '{' | '}'));
    if plain { s.to_owned() } else { serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")) }
  }

  fn yaml_inline(v: &ConfigValue) -> Option<String> {
    match v {
      ConfigValue::Null => Some("null".into()),
      ConfigValue::Bool(b) => Some(b.to_string()),
      ConfigValue::Int(i) => Some(i.to_string()),
      ConfigValue::Float(f) if f.is_nan() => Some(".nan".into()),
      ConfigValue::Float(f) if f.is_infinite() => Some(if f.is_sign_positive() { ".inf" } else { "-.inf" }.into()),
      ConfigValue::Float(f) => {
        let s = f.to_string();
        Some(if s.contains(['.', 'e', 'E']) { s } else { format!("{s}.0") })
      }
      ConfigValue::String(s) => Some(yaml_str(s)),
      ConfigValue::Array(a) if a.is_empty() => Some("[]".into()),
      ConfigValue::Object(m) if m.is_empty() => Some("{}".into()),
      _ => None,
    }
  }

  fn write_yaml(out: &mut String, val: &ConfigValue, indent: usize) {
    if let Some(s) = yaml_inline(val) {
      let _ = writeln!(out, "{:indent$}{s}", "");
      return;
    }
    let write_kv = |out: &mut String, pfx: &str, k: &str, v: &ConfigValue, next_ind: usize| match yaml_inline(v) {
      Some(s) => {
        let _ = writeln!(out, "{pfx}{}: {s}", yaml_str(k));
      }
      None => {
        let _ = writeln!(out, "{pfx}{}:", yaml_str(k));
        write_yaml(out, v, next_ind);
      }
    };
    match val {
      ConfigValue::Object(es) => es.iter().for_each(|(k, v)| write_kv(out, &format!("{:indent$}", ""), k, v, indent + 2)),
      ConfigValue::Array(xs) => {
        for item in xs {
          if let Some(s) = yaml_inline(item) {
            let _ = writeln!(out, "{:indent$}- {s}", "");
          } else if let ConfigValue::Object(es) = item {
            for (i, (k, v)) in es.iter().enumerate() {
              let pfx = if i == 0 { format!("{:indent$}- ", "") } else { format!("{:pad$}", "", pad = indent + 2) };
              write_kv(out, &pfx, k, v, indent + 4);
            }
          } else {
            let _ = writeln!(out, "{:indent$}-", "");
            write_yaml(out, item, indent + 2);
          }
        }
      }
      _ => {}
    }
  }

  pub fn dump_yaml(value: &ConfigValue) -> String {
    let mut out = String::new();
    write_yaml(&mut out, value, 0);
    if out.ends_with('\n') {
      out.pop();
    }
    out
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

  impl CheckReport {
    pub fn is_ok(&self) -> bool {
      !self.diagnostics.iter().any(|d| d.severity == CheckStatus::Fail)
    }
  }

  impl DoctorReport {
    pub fn has_failures(&self) -> bool {
      self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    pub(in crate::runtime) fn counts(&self) -> (usize, usize, usize) {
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

  fn fdiag(kind: &'static str, path: &str, msg: impl Into<String>) -> CheckDiagnostic {
    CheckDiagnostic { kind, severity: CheckStatus::Fail, path: Some(path.into()), message: msg.into() }
  }

  #[cfg(not(target_arch = "wasm32"))]
  fn dcheck(name: &str, status: CheckStatus, msg: impl Into<String>) -> DoctorCheck {
    DoctorCheck { name: name.into(), status, message: msg.into() }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(in crate::runtime) fn redact_config_value(v: &ConfigValue, reveal: bool) -> ConfigValue {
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
        if let Err(e) = crate::runtime::worker::builtin_registry::validate_builtin_service_config(name, cfg) {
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
  fn loaded_env_files(loaded: &crate::cli::env::LoadedEnv) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut files = Vec::new();
    for src in loaded.sources.values() {
      if let crate::cli::env::EnvValueSource::File { file: p, .. } = src
        && seen.insert(p.as_str())
      {
        files.push(p.clone());
      }
    }
    files
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(in crate::runtime) fn build_env_doctor_check(result: Result<&CliEnvResult, &EnvError>) -> DoctorCheck {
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

  pub use crate::runtime::decl_support::decl::builtin_config_schema;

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

  #[cfg(not(target_arch = "wasm32"))]
  mod native {
    use super::*;
    use crate::cli::env::io::{MAX_CONFIG_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, read_bounded_bytes, read_bounded_string};
    use crate::cli::env::loader::{load_cli_env_for_config_with_process_env, resolve_effective_mode};
    use crate::cli::{CORDIS_VERSION, CheckOptions, ConfigFormat, ConfigOptions, DoctorOptions, InfoOptions};
    use crate::runtime::config::{EnvLoadOptions, compiled_features, disabled_optional_features};
    use crate::runtime::include::{ResolvedConfig, YamlError, env_origins_for_path, lookup_winning_file, resolve_config_sync, validate_mode_name};
    use cordis_package_wasm::{decode_wasm_envelope, is_wasm_path, validate_wasm_component_header, verify_wasm_envelope, wasm_signature_sidecar_path};
    #[cfg(feature = "builder")]
    use std::path::PathBuf;
    use std::{
      collections::{BTreeMap, HashMap, HashSet},
      path::Path,
    };

    pub use crate::runtime::decl_support::build_types::load_trust_store_from_paths;

    pub fn format_report_json<T: Serialize>(r: &T) -> Result<String, serde_json::Error> {
      serde_json::to_string_pretty(r)
    }
    use cordis_fs::{parent_dir_or_dot as base_dir, resolve_relative_path as resolve_rel};
    fn config_wasm_paths_from_value(v: &ConfigValue) -> Vec<String> {
      let mut es = Vec::new();
      collect_plugins(v, &mut es);
      es.into_iter().filter(|(_, _, _, disabled)| !disabled).map(|(_, n, _, _)| n).filter(|n| is_wasm_path(n)).map(String::from).collect()
    }

    #[cfg(feature = "builder")]
    fn find_executable(prog: &str, source_dir: &Path, penv: &BTreeMap<String, String>) -> Option<PathBuf> {
      let with_exe = |p: PathBuf| -> Option<PathBuf> {
        if p.is_file() {
          return Some(p);
        }
        let ext = std::env::consts::EXE_SUFFIX;
        (!ext.is_empty() && !prog.ends_with(ext)).then(|| PathBuf::from(format!("{}{ext}", p.display()))).filter(|q| q.is_file())
      };
      if prog.contains(['/', '\\']) {
        return with_exe(resolve_rel(source_dir, prog));
      }
      penv.get("PATH").filter(|s| !s.is_empty()).and_then(|pv| std::env::split_paths(pv).find_map(|d| with_exe(d.join(prog))))
    }

    #[cfg(feature = "builder")]
    fn check_rust_wasm_target(src: &Path, penv: &BTreeMap<String, String>, target: &str) -> Result<String, String> {
      let rustc_bin = find_executable("rustc", src, penv).ok_or_else(|| format!("missing required tool `rustc` in PATH to verify target `{target}`"))?;
      let out = std::process::Command::new(&rustc_bin)
        .args(["--print", "sysroot"])
        .env_clear()
        .envs(penv)
        .output()
        .map_err(|e| format!("failed to execute `{}` --print sysroot: {e} (ensure `{target}` is installed via `rustup target add {target}`)", rustc_bin.display()))?;
      if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        let d = detail.trim();
        return Err(format!(
          "`rustc --print sysroot` exited with {}{}; ensure target `{target}` is installed (`rustup target add {target}`)",
          out.status,
          if d.is_empty() { String::new() } else { format!(": {d}") }
        ));
      }
      let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_owned();
      if sysroot.is_empty() {
        return Err(format!("`rustc --print sysroot` returned empty output; ensure target `{target}` is installed (`rustup target add {target}`)"));
      }
      if Path::new(&sysroot).join("lib").join("rustlib").join(target).is_dir() {
        Ok(sysroot)
      } else {
        Err(format!("missing Rust target `{target}` in sysroot `{sysroot}`; run `rustup target add {target}`"))
      }
    }

    #[cfg(feature = "builder")]
    fn check_plugin_build_toolchains(cfg_val: &ConfigValue, base: &Path, penv: &BTreeMap<String, String>, target: Option<&str>, checks: &mut Vec<DoctorCheck>) {
      use CheckStatus::*;
      let builds = match extract_plugin_builds(cfg_val) {
        Ok(b) => b,
        Err(e) => return checks.push(dcheck("builds", Fail, e.to_string())),
      };
      let target_triple = target.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(crate::runtime::config::DEFAULT_WASM_BUILD_TARGET);
      for (i, build) in builds.iter().enumerate() {
        let name = format!("toolchain:{}", build.id.as_deref().unwrap_or(&format!("plugin-{i}")));
        let src = resolve_rel(base, &build.source);
        if let Some(prog) = build.build.first() {
          let ok = find_executable(prog, &src, penv).is_some();
          checks.push(dcheck(&name, if ok { Pass } else { Fail }, if ok { format!("custom build command ready ({prog})") } else { format!("missing custom build binary `{prog}` in PATH") }));
          continue;
        }
        let tc = match crate::builder::resolve_plugin_toolchain(build.toolchain, &src) {
          Ok(tc) => tc,
          Err(e) => {
            checks.push(dcheck(&name, Fail, e.to_string()));
            continue;
          }
        };
        let req = crate::builder::preset_required_binaries(tc);
        let missing: Vec<&str> = req.iter().filter(|p| find_executable(p, &src, penv).is_none()).map(String::as_str).collect();
        if !missing.is_empty() {
          checks.push(dcheck(&name, Fail, format!("toolchain={tc} missing required tool(s): {}", missing.join(", "))));
        } else if tc == crate::runtime::config::PluginToolchain::Rust {
          match check_rust_wasm_target(&src, penv, target_triple) {
            Ok(_) => checks.push(dcheck(&name, Pass, format!("toolchain={tc} ready ({}, target={target_triple})", req.join(", ")))),
            Err(msg) => checks.push(dcheck(&name, Fail, format!("toolchain={tc} {msg}"))),
          }
        } else {
          checks.push(dcheck(&name, Pass, format!("toolchain={tc} ready ({})", req.join(", "))));
        }
      }
    }

    fn collect_leaves_for_key(v: &ConfigValue, key: Option<&str>) -> Option<Vec<DiffLeaf>> {
      let mut leaves = Vec::new();
      match key {
        Some(k) => {
          let (val, sem, mut pos) = lookup_config_key_with_paths(v, k)?;
          collect_diff_leaves(val, &sem, &mut pos, &mut leaves);
        }
        None => collect_diff_leaves(v, "", &mut Vec::new(), &mut leaves),
      }
      Some(leaves)
    }

    fn diff_resolved_configs(active: &ResolvedConfig, target: &ResolvedConfig, key: Option<&str>, reveal: bool, show_origins: bool) -> ConfigValue {
      let (red_a, red_b) = (redact_config_value(&active.value, reveal), redact_config_value(&target.value, reveal));
      let leaves_a = collect_leaves_for_key(&red_a, key).unwrap_or_default();
      let leaves_b = collect_leaves_for_key(&red_b, key).unwrap_or_default();
      let map_a: HashMap<&str, &DiffLeaf> = leaves_a.iter().map(|l| (l.path.as_str(), l)).collect();
      let map_b: HashMap<&str, &DiffLeaf> = leaves_b.iter().map(|l| (l.path.as_str(), l)).collect();
      let format_side = |res: &ResolvedConfig, leaf: &DiffLeaf| {
        if !show_origins {
          return leaf.value.clone();
        }
        let mut f = vec![("value".into(), leaf.value.clone()), ("origin".into(), ConfigValue::String(lookup_winning_file(&res.file_origins, &leaf.positional_path).into()))];
        if let Some(e) = env_origins_for_path(&res.env_origins, &leaf.positional_path) {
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
              f.push(("from_origin".into(), ConfigValue::String(lookup_winning_file(&active.file_origins, &la.positional_path).into())));
              f.push(("to_origin".into(), ConfigValue::String(lookup_winning_file(&target.file_origins, &lb.positional_path).into())));
              if let Some(ea) = env_origins_for_path(&active.env_origins, &la.positional_path) {
                f.push(("from_env_origin".into(), ConfigValue::String(ea.into())));
              }
              if let Some(eb) = env_origins_for_path(&target.env_origins, &lb.positional_path) {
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

    fn build_info_report(o: &InfoOptions, env_res: Option<&crate::cli::env::loader::CliEnvResult>, penv: &BTreeMap<String, String>) -> InfoReport {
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
          resolved.as_ref().and_then(|res| ["log_level", "logLevel", "logger.level"].into_iter().find_map(|k| lookup_config_key(&res.value, k)).and_then(ConfigValue::as_str).map(str::to_owned))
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

    type LoadedCfg = (ConfigValue, Option<String>, Vec<YamlError>);

    fn run_check_or_doctor_load(path: &Path, ps: &str, env_res: Result<&CliEnvResult, &EnvError>, env_prefix: Option<&str>, cli_overrides: &[(String, String)]) -> Result<LoadedCfg, (bool, String)> {
      if let Ok(er) = env_res {
        resolve_config_sync(path, er, env_prefix, cli_overrides).map(|r| (r.value, Some(r.mode), Vec::new())).map_err(|e| (false, e))
      } else {
        let raw = read_bounded_string(path, MAX_CONFIG_FILE_BYTES).map_err(|e| (e.kind() == std::io::ErrorKind::NotFound, format!("read {ps}: {e}")))?;
        let doc = parse_yaml(&raw);
        Ok((doc.value, None, doc.errors))
      }
    }

    pub fn run_check_with_env_and_overrides(path: &Path, extra: &[String], env_opts: &EnvLoadOptions, penv: &BTreeMap<String, String>, cli_overrides: &[(String, String)]) -> CheckReport {
      let ps = path.to_string_lossy().into_owned();
      let (mut mode, mut diags) = (resolve_effective_mode(env_opts, penv), Vec::new());
      let env_res = load_cli_env_for_config_with_process_env(&ps, env_opts, penv);
      match &env_res {
        Ok(r) => mode = r.mode.clone(),
        Err(e) => diags.push(fdiag("env_error", &ps, e.to_string())),
      }
      if !path.exists() {
        diags.push(fdiag("missing_file", &ps, format!("config file not found: {ps}")));
        return CheckReport { config_path: ps, mode, diagnostics: diags };
      }
      let wasm_paths = match run_check_or_doctor_load(path, &ps, env_res.as_ref(), env_opts.env_prefix.as_deref(), cli_overrides) {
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
      for ep in extra {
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
        let leaves = collect_leaves_for_key(&red, o.key.as_deref()).ok_or_else(|| format!("config key `{}` not found", o.key.as_deref().unwrap_or_default()))?;
        let entries: Vec<(String, ConfigValue)> = leaves
          .into_iter()
          .map(|leaf| {
            let origin = env_origins_for_path(&active.env_origins, &leaf.positional_path).unwrap_or_else(|| lookup_winning_file(&active.file_origins, &leaf.positional_path)).to_owned();
            (leaf.path, ConfigValue::object(vec![("value".into(), leaf.value), ("origin".into(), ConfigValue::String(origin))]))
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
      run_doctor_with_env_overrides_and_target(p, &o.env, &env, &o.extra_plugins, &o.trust_keys, o.allow_unsigned_wasm, base_dir(p), &o.config_overrides, o.target.as_deref())
    }

    pub fn run_doctor_with_env(cfg_path: &Path, env_opts: &EnvLoadOptions, penv: &BTreeMap<String, String>, extra: &[String], keys: &[String], unsigned: bool, base: &Path) -> DoctorReport {
      run_doctor_with_env_overrides_and_target(cfg_path, env_opts, penv, extra, keys, unsigned, base, &[], None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_doctor_with_env_and_overrides(
      cfg_path: &Path, env_opts: &EnvLoadOptions, penv: &BTreeMap<String, String>, extra: &[String], keys: &[String], unsigned: bool, base: &Path, cli_overrides: &[(String, String)],
    ) -> DoctorReport {
      run_doctor_with_env_overrides_and_target(cfg_path, env_opts, penv, extra, keys, unsigned, base, cli_overrides, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_doctor_with_env_overrides_and_target(
      cfg_path: &Path, env_opts: &EnvLoadOptions, penv: &BTreeMap<String, String>, extra: &[String], keys: &[String], unsigned: bool, base: &Path, cli_overrides: &[(String, String)],
      target: Option<&str>,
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
      match run_check_or_doctor_load(cfg_path, &cs, env_res.as_ref(), env_opts.env_prefix.as_deref(), cli_overrides) {
        Ok((_, None, errs)) if !errs.is_empty() => checks.push(dcheck("config", Fail, format_yaml_errors(&cs, &errs))),
        Ok((val, mode_opt, _)) => {
          checks.push(dcheck("config", Pass, mode_opt.map_or_else(|| format!("parsed {cs}"), |m| format!("resolved {cs} (mode={m})"))));
          wasm_paths.extend(config_wasm_paths_from_value(&val));
          resolved_value = Some(val);
        }
        Err((_, e)) => checks.push(dcheck("config", Fail, if env_res.is_ok() { e } else { format!("config unreadable ({cs}): {e}") })),
      }
      #[cfg(feature = "builder")]
      if let Some(ref cfg_val) = resolved_value {
        check_plugin_build_toolchains(cfg_val, base, penv, target, &mut checks);
      }
      #[cfg(not(feature = "builder"))]
      let _ = (&resolved_value, target);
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
            let sb = read_bounded_bytes(&wasm_signature_sidecar_path(&p), MAX_SIGNATURE_FILE_BYTES).map_err(|e| se(&e))?;
            let env = decode_wasm_envelope(&sb).map_err(|e| se(&e))?;
            verify_wasm_envelope(st, &bytes, &env, None, None).map_err(|e| se(&e))?;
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
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::runtime::decl_support::build_types::{load_secret_key, load_secret_key_async};
    pub use crate::runtime::diagnostics::DEFAULT_WIT_VERSION;
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::runtime::diagnostics::{load_trust_store_from_paths, resolve_wit_contract};

    #[cfg(not(target_arch = "wasm32"))]
    mod native_integrity {
      use super::load_trust_store_from_paths;
      use crate::cli::env::io::{MAX_CONFIG_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, read_bounded_bytes};
      use crate::cli::{KeygenOptions, ManifestAction, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions};
      use crate::runtime::config::load_wasm_manifest_file;
      use crate::runtime::decl_support::build_types::{self as bt, MAX_WASM_FILE_BYTES, SECRET_KEY_FILE_VERSION, SecretKeyFileEnvelope};
      use crate::runtime::diagnostics::{export_config_json_schema, export_schema_type_json_schema, resolve_wit_contract};
      use cordis_integrity::{Blake3Hash, IntegrityLedger, LedgerCheckpoint, MlDsa65Keypair, Zeroizing, codec::PostcardCodec};
      use cordis_package_wasm::{decode_wasm_envelope, encode_postcard, encode_wasm_envelope, sign_wasm_artifact, validate_wasm_component_header, verify_wasm_envelope, wasm_signature_sidecar_path};
      use cordis_spec::SchemaType;
      use std::fmt;
      use std::path::{Path, PathBuf};
      use std::time::{SystemTime, UNIX_EPOCH};

      pub_structs! {
        #[derive(Debug, Clone)] pub struct KeygenOutput { secret_key_path: PathBuf, public_key_path: PathBuf, key_id: Blake3Hash }
        #[derive(Debug, Clone)] pub struct SignWasmOutput { wasm_path: PathBuf, signature_path: PathBuf, digest: Blake3Hash, signer_key_id: Blake3Hash, plugin_name: String }
        #[derive(Debug, Clone)] pub struct SignLedgerOutput { ledger_path: PathBuf, signature_path: PathBuf, entry_count: u64, head_hash: Blake3Hash, signer_key_id: Blake3Hash }
        #[derive(Debug, Clone)] pub struct VerifyLedgerOutput { ledger_path: PathBuf, signature_path: Option<PathBuf>, entry_count: u64, head_hash: Blake3Hash, signer_key_id: Option<Blake3Hash> }
        #[derive(Debug, Clone)] pub struct VerifyWasmOutput { wasm_path: PathBuf, signature_path: PathBuf, digest: Blake3Hash, signer_key_id: Blake3Hash, plugin_name: Option<String> }
      }
      macro_rules! impl_disp {
        ($($ty:ty => |$s:ident, $f:ident| $b:expr;)*) => {
          $(impl fmt::Display for $ty { fn fmt(&$s, $f: &mut fmt::Formatter<'_>) -> fmt::Result { $b } })*
        };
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

      fn read_valid_wasm(p: &Path) -> Result<Vec<u8>, String> {
        let b = read_bounded_bytes(p, MAX_WASM_FILE_BYTES).map_err(|e| format!("read wasm: {e}"))?;
        validate_wasm_component_header(Some(p), &b).map_err(|e| format!("invalid WASM component: {e}"))?;
        Ok(b)
      }
      pub fn run_keygen(o: &KeygenOptions) -> Result<KeygenOutput, String> {
        let (sk_p, pk_p) = (PathBuf::from(&o.out_secret), PathBuf::from(&o.out_public));
        let kp = MlDsa65Keypair::generate().map_err(|e| format!("keygen failed: {e}"))?;
        let key_id = kp.public_key().key_id();
        let env = SecretKeyFileEnvelope { version: SECRET_KEY_FILE_VERSION, secret_key_bytes: Zeroizing::new(kp.secret_key().try_to_bytes().map_err(|e| format!("encode secret key: {e}"))?.to_vec()) };
        let sk_b = Zeroizing::new(encode_postcard(&env).map_err(|e| format!("encode secret key: {e}"))?);
        let pk_b = kp.public_key().to_postcard().map_err(|e| format!("encode public key: {e}"))?;
        bt::write_file_atomic_with_mode(&sk_p, &sk_b, 0o600, "secret key", o.force)?;
        if let Err(err) = bt::write_file_atomic_with_mode(&pk_p, &pk_b, 0o644, "public key", o.force) {
          if !o.force {
            let _ = std::fs::remove_file(&sk_p);
          }
          return Err(err);
        }
        Ok(KeygenOutput { secret_key_path: sk_p, public_key_path: pk_p, key_id })
      }
      pub fn run_sign_wasm(o: &SignWasmOptions) -> Result<SignWasmOutput, String> {
        let (wp, sk_path) = (PathBuf::from(&o.wasm_path), Path::new(&o.secret_key_path));
        bt::validate_secret_key_permissions(sk_path)?;
        let (bytes, sk) = (read_valid_wasm(&wp)?, bt::load_secret_key(sk_path)?);
        let pname = bt::resolve_wasm_signing_plugin_name(&wp, o.plugin_name.as_deref(), None).ok_or_else(|| "unable to determine plugin name (pass --plugin-name)".to_string())?;
        let env = sign_wasm_artifact(&sk, &bytes, Some(pname.clone()), None).map_err(|e| format!("sign failed: {e}"))?;
        let sp = o.out_path.as_deref().map_or_else(|| wasm_signature_sidecar_path(&wp), PathBuf::from);
        bt::write_file_atomic(&sp, &encode_wasm_envelope(&env).map_err(|e| e.to_string())?, "signature")?;
        Ok(SignWasmOutput { wasm_path: wp, signature_path: sp, digest: env.body.artifact_digest, signer_key_id: env.key_id, plugin_name: pname })
      }
      pub fn run_sign_ledger(o: &SignLedgerOptions) -> Result<SignLedgerOutput, String> {
        let (lp, sk_path) = (PathBuf::from(&o.ledger_path), Path::new(&o.secret_key_path));
        bt::validate_secret_key_permissions(sk_path)?;
        let raw = read_bounded_bytes(&lp, MAX_LEDGER_FILE_BYTES).map_err(|e| format!("read ledger: {e}"))?;
        let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))?;
        let cp = ledger.sign_checkpoint(&bt::load_secret_key(sk_path)?).map_err(|e| format!("sign checkpoint: {e}"))?;
        let sp = o.out_path.as_deref().map_or_else(|| PathBuf::from(format!("{}.sig", lp.display())), PathBuf::from);
        bt::write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
        Ok(SignLedgerOutput { ledger_path: lp, signature_path: sp, entry_count: cp.entry_count, head_hash: cp.head_hash, signer_key_id: cp.key_id })
      }
      pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
        let lp = PathBuf::from(&o.ledger_path);
        let raw = read_bounded_bytes(&lp, MAX_LEDGER_FILE_BYTES).map_err(|e| format!("read ledger: {e}"))?;
        let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))?;
        let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
        if o.sig_path.is_none() && o.trust_keys.is_empty() {
          return Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: None, entry_count, head_hash, signer_key_id: None });
        }
        if o.trust_keys.is_empty() {
          return Err("missing required `--trust-key <path>` to verify ledger checkpoint".to_owned());
        }
        let sp = o.sig_path.as_deref().map_or_else(|| LedgerCheckpoint::sidecar_path_for(&lp), PathBuf::from);
        let cp = LedgerCheckpoint::from_postcard(&read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("read checkpoint: {e}"))?).map_err(|e| format!("invalid checkpoint: {e}"))?;
        let store = load_trust_store_from_paths(&o.trust_keys, None)?;
        let now_unix_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "system clock precedes UNIX epoch".to_owned())?.as_secs();
        ledger.verify_checkpoint_with_trust_store_at(&cp, &store, now_unix_secs).map_err(|e| match e {
          cordis_integrity::IntegrityError::UntrustedKey(id) => format!("checkpoint signed by untrusted key {id}"),
          other => format!("verify checkpoint failed: {other}"),
        })?;
        Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: Some(sp), entry_count, head_hash, signer_key_id: Some(cp.key_id) })
      }
      pub fn run_verify_wasm(o: &VerifyWasmOptions) -> Result<VerifyWasmOutput, String> {
        if o.trust_keys.is_empty() {
          return Err("missing required `--trust-key <path>` to verify WASM signature".to_owned());
        }
        let wp = PathBuf::from(&o.wasm_path);
        let bytes = read_valid_wasm(&wp)?;
        let sp = o.sig_path.as_deref().map_or_else(|| wasm_signature_sidecar_path(&wp), PathBuf::from);
        let env = decode_wasm_envelope(&read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("read sig: {e}"))?).map_err(|e| format!("invalid sig: {e}"))?;
        let store = load_trust_store_from_paths(&o.trust_keys, None)?;
        verify_wasm_envelope(&store, &bytes, &env, o.plugin_name.as_deref(), None).map_err(|e| format!("verify failed: {e}"))?;
        Ok(VerifyWasmOutput { wasm_path: wp, signature_path: sp, digest: env.body.artifact_digest, signer_key_id: env.key_id, plugin_name: env.body.plugin_name })
      }
      pub fn run_wit(version: &str, out_path: Option<&str>) -> Result<String, String> {
        let (v, content) = resolve_wit_contract(version)?;
        let Some(p) = out_path else { return Ok(content.to_string()) };
        bt::write_file_atomic(Path::new(p), content.as_bytes(), "WIT")?;
        Ok(format!("Wrote cordis:plugin@{v} WIT contract to {p} ({} bytes)", content.len()))
      }
      fn emit_schema_output(schema: String, out_path: Option<&str>) -> Result<String, String> {
        let Some(p) = out_path else { return Ok(schema) };
        bt::write_file_atomic(Path::new(p), schema.as_bytes(), "schema")?;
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
        run_schema_for_type(&schema, path.file_stem().and_then(|s| s.to_str()), None, out_path)
      }
      pub(in crate::runtime) fn default_manifest_output_path(input: &Path) -> PathBuf {
        let s = input.to_string_lossy();
        PathBuf::from(format!("{}.manifest", s.strip_suffix(".manifest.json").or_else(|| s.strip_suffix(".json")).unwrap_or(&s)))
      }
      pub fn run_manifest(action: &ManifestAction) -> Result<String, String> {
        match action {
          ManifestAction::Compile { input_path, out_path } => {
            let ip = Path::new(input_path);
            let m = load_wasm_manifest_file(ip)?;
            let b = encode_postcard(&m).map_err(|e| format!("encode manifest: {e}"))?;
            let op = out_path.as_ref().map_or_else(|| default_manifest_output_path(ip), PathBuf::from);
            bt::write_file_atomic(&op, &b, "manifest")?;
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
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub use native_integrity::*;
  }
}

pub mod worker {
  //! Unified debounced watch coordinator, native built-in `@cordisjs/*` service registry,
  //! Cordis worker runtime, length-prefixed postcard IPC, and supervised daemon loop.

  pub mod supervisor {
    //! Length-prefixed binary `postcard` IPC framing, deterministic supervisor restart policy,
    //! and native Unix-socket supervisor spawning and monitoring supervised Cordis worker processes.

    pub mod ipc {
      use std::collections::{BTreeMap, VecDeque};

      use cordis_integrity::codec::{decode_postcard, encode_postcard};
      use serde::{Deserialize, Serialize};

      use crate::runtime::config::{DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, SignalKind, WorkerConfig};

      pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;
      pub const FRAME_HEADER_LEN: usize = 4;

      pub_structs! {
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub struct SharedState { start_time_ms: u64, entries: BTreeMap<String, Vec<u8>> }
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        pub struct ConfigBootstrap { config: WorkerConfig, shared: SharedState }
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        pub struct StartPayload { daemon: DaemonConfig }
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub struct HeartbeatPayload { timestamp_ms: u64 }
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct ExitPayload { signal: Option<SignalKind>, reason: Option<String> }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct WorkerExitStatus { code: Option<i32>, signal: Option<SignalKind>, started: bool, uptime_ms: Option<u64>, exiting: bool, heartbeat_timed_out: bool }
      }

      #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
      #[allow(clippy::large_enum_variant)]
      pub enum IpcMessage {
        ConfigBootstrap(ConfigBootstrap),
        Start(StartPayload),
        Shared(SharedState),
        Heartbeat(HeartbeatPayload),
        Exit(ExitPayload),
      }

      #[derive(Debug)]
      pub enum IpcError {
        EmptyFrame,
        FrameTooLarge { len: usize, max: usize },
        TruncatedFrame { expected: usize, actual: usize },
        Encode(postcard::Error),
        Decode(postcard::Error),
        Io(std::io::Error),
      }
      impl_err!(IpcError, |s, f| match s {
        Self::EmptyFrame => f.write_str("IPC frame length must be non-zero"),
        Self::FrameTooLarge { len, max } => write!(f, "IPC frame {len} exceeds max {max}"),
        Self::TruncatedFrame { expected, actual } => write!(f, "IPC frame truncated: {actual}/{expected}"),
        Self::Encode(e) => write!(f, "postcard encode: {e}"),
        Self::Decode(e) => write!(f, "postcard decode: {e}"),
        Self::Io(e) => write!(f, "IPC I/O: {e}"),
      });
      impl From<std::io::Error> for IpcError {
        fn from(err: std::io::Error) -> Self {
          Self::Io(err)
        }
      }

      fn check_len(len: usize, max: usize) -> Result<(), IpcError> {
        if len == 0 {
          Err(IpcError::EmptyFrame)
        } else if len > max {
          Err(IpcError::FrameTooLarge { len, max })
        } else {
          Ok(())
        }
      }

      pub fn encode_frame(message: &IpcMessage, max: usize) -> Result<Vec<u8>, IpcError> {
        let payload = encode_postcard(message).map_err(IpcError::Encode)?;
        check_len(payload.len(), max)?;
        let n = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge { len: payload.len(), max })?;
        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
        frame.extend_from_slice(&n.to_be_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
      }

      pub fn decode_frame(bytes: &[u8], max: usize) -> Result<(IpcMessage, usize), IpcError> {
        if bytes.len() < FRAME_HEADER_LEN {
          return Err(IpcError::TruncatedFrame { expected: FRAME_HEADER_LEN, actual: bytes.len() });
        }
        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        check_len(len, max)?;
        let total = FRAME_HEADER_LEN.saturating_add(len);
        if bytes.len() < total {
          return Err(IpcError::TruncatedFrame { expected: total, actual: bytes.len() });
        }
        Ok((decode_postcard(&bytes[FRAME_HEADER_LEN..total]).map_err(IpcError::Decode)?, total))
      }

      #[cfg(not(target_arch = "wasm32"))]
      pub mod async_io {
        use cordis_integrity::codec::decode_postcard;
        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

        use super::{FRAME_HEADER_LEN, IpcError, IpcMessage, check_len, encode_frame};

        pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, msg: &IpcMessage, max: usize) -> Result<(), IpcError> {
          w.write_all(&encode_frame(msg, max)?).await?;
          w.flush().await?;
          Ok(())
        }

        pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Option<IpcMessage>, IpcError> {
          let (mut hdr, mut filled) = ([0u8; FRAME_HEADER_LEN], 0);
          while filled < FRAME_HEADER_LEN {
            let n = r.read(&mut hdr[filled..]).await?;
            if n == 0 {
              return if filled == 0 { Ok(None) } else { Err(IpcError::TruncatedFrame { expected: FRAME_HEADER_LEN, actual: filled }) };
            }
            filled += n;
          }
          let len = u32::from_be_bytes(hdr) as usize;
          check_len(len, max)?;
          let mut payload = vec![0u8; len];
          r.read_exact(&mut payload).await.map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { IpcError::TruncatedFrame { expected: len, actual: 0 } } else { IpcError::Io(e) })?;
          Ok(Some(decode_postcard(&payload).map_err(IpcError::Decode)?))
        }
      }

      impl WorkerExitStatus {
        pub(in crate::runtime) fn resolved_exit_code(&self, ensure_non_zero: bool) -> i32 {
          let c = self.code.or_else(|| self.signal.map(SignalKind::exit_code)).unwrap_or(1);
          if ensure_non_zero && c == 0 { 1 } else { c }
        }
      }

      #[derive(Debug, Clone, PartialEq, Eq)]
      pub enum ExitDecision {
        Stop { exit_code: i32, reason: String },
        RestartImmediate,
        RestartAfter { delay_ms: u64 },
      }

      priv_structs! {
        #[derive(Debug, Clone)] pub struct SupervisorPolicy { config: DaemonConfig, crash_timestamps: VecDeque<u64> }
      }
      impl SupervisorPolicy {
        pub fn new(config: DaemonConfig) -> Self {
          Self { config, crash_timestamps: VecDeque::new() }
        }
        pub(in crate::runtime) fn set_config(&mut self, config: DaemonConfig) {
          self.config = config;
        }
        ref_getters! { crash_count -> usize : |s| s.crash_timestamps.len(); }

        pub fn evaluate_exit(&mut self, s: WorkerExitStatus, now_ms: u64) -> ExitDecision {
          let auto = self.config.enabled && self.config.auto_restart;
          let stop_reason = if !s.started {
            Some("worker exited before sending Start".into())
          } else if s.exiting {
            Some("worker exited during graceful shutdown".into())
          } else if s.code == Some(0) {
            Some("worker exited cleanly (0)".into())
          } else if s.code == Some(EXIT_CODE_FATAL) {
            Some("worker requested fatal stop (52)".into())
          } else if let Some(sig) = s.signal.filter(|&sig| !s.heartbeat_timed_out || (sig == SignalKind::SigKill && !auto)) {
            Some(format!("worker terminated by {sig}"))
          } else if s.code != Some(EXIT_CODE_RELOAD) && !auto {
            Some(format!("worker exited with code {}", s.code.unwrap_or(1)))
          } else {
            None
          };
          if let Some(reason) = stop_reason {
            return ExitDecision::Stop { exit_code: s.resolved_exit_code(false), reason };
          }
          if s.uptime_ms.is_some_and(|u| u >= self.config.stability_threshold_ms) {
            self.crash_timestamps.clear();
          }
          if s.code == Some(EXIT_CODE_RELOAD) {
            return ExitDecision::RestartImmediate;
          }
          let win = self.config.crash_window_ms;
          while self.crash_timestamps.front().is_some_and(|&t| now_ms.saturating_sub(t) > win) {
            self.crash_timestamps.pop_front();
          }
          self.crash_timestamps.push_back(now_ms);
          let n = self.crash_timestamps.len();
          if n > self.config.max_restarts {
            let reason = format!("daemon: crashed {n} times within {win}ms (limit: {})", self.config.max_restarts);
            return ExitDecision::Stop { exit_code: s.resolved_exit_code(true), reason };
          }
          let max_d = self.config.max_restart_delay_ms.max(self.config.restart_delay_ms) as f64;
          let mult = self.config.backoff_multiplier.max(1.0).powi(n.saturating_sub(1) as i32);
          let raw = (self.config.restart_delay_ms as f64) * mult;
          let delay_ms = if !raw.is_finite() || raw >= max_d { max_d as u64 } else { raw.max(0.0).round() as u64 };
          if delay_ms == 0 { ExitDecision::RestartImmediate } else { ExitDecision::RestartAfter { delay_ms } }
        }
      }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod native {
      use std::path::{Path, PathBuf};
      use std::process::Stdio;
      use std::time::{Duration, Instant};

      use tokio::net::UnixListener;
      use tokio::process::Command;

      use super::ipc::{
        ConfigBootstrap, DEFAULT_MAX_FRAME_SIZE, ExitDecision, ExitPayload, IpcError, IpcMessage, SharedState, SupervisorPolicy, WorkerExitStatus,
        async_io::{read_frame, write_frame},
      };
      use crate::runtime::config::{SignalKind, WorkerConfig};
      use cordis_core::now_epoch_ms;

      pub const WORKER_IPC_FLAG: &str = "--worker-ipc";

      pub_structs! {
        #[derive(Debug, Clone)] pub struct WorkerLaunchSpec { program: PathBuf, pre_args: Vec<String>, extra_env: Vec<(String, String)> }
        #[derive(Debug, Clone, PartialEq, Eq)] pub struct SupervisorOutcome { exit_code: i32, restarts: usize, stop_reason: String }
      }
      impl WorkerLaunchSpec {
        pub fn current_exe() -> std::io::Result<Self> {
          Ok(Self { program: std::env::current_exe()?, pre_args: Vec::new(), extra_env: Vec::new() })
        }
      }

      priv_structs! {
        pub struct ShutdownSignals { #[cfg(unix)] sigint: tokio::signal::unix::Signal, #[cfg(unix)] sigterm: tokio::signal::unix::Signal, #[cfg(unix)] sighup: tokio::signal::unix::Signal }
      }

      impl ShutdownSignals {
        pub fn new() -> std::io::Result<Self> {
          #[cfg(unix)]
          {
            use tokio::signal::unix::{SignalKind as TokioSignalKind, signal};
            Ok(Self { sigint: signal(TokioSignalKind::interrupt())?, sigterm: signal(TokioSignalKind::terminate())?, sighup: signal(TokioSignalKind::hangup())? })
          }
          #[cfg(not(unix))]
          {
            Ok(Self {})
          }
        }

        pub async fn recv(&mut self) -> SignalKind {
          #[cfg(unix)]
          {
            tokio::select! {
              _ = self.sigint.recv() => SignalKind::SigInt,
              _ = self.sigterm.recv() => SignalKind::SigTerm,
              _ = self.sighup.recv() => SignalKind::SigHup,
            }
          }
          #[cfg(not(unix))]
          {
            let _ = tokio::signal::ctrl_c().await;
            SignalKind::SigInt
          }
        }
      }

      struct SocketDirGuard(Option<PathBuf>);

      impl SocketDirGuard {
        fn path(&self) -> &Path {
          self.0.as_deref().unwrap_or_else(|| Path::new(""))
        }
        async fn cleanup_async(mut self) {
          if let Some(dir) = self.0.take() {
            let _ = tokio::task::spawn_blocking(move || {
              let _ = std::fs::remove_dir_all(&dir);
            })
            .await;
          }
        }
      }

      impl Drop for SocketDirGuard {
        fn drop(&mut self) {
          if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(&dir);
          }
        }
      }

      pub fn create_private_socket_dir() -> std::io::Result<PathBuf> {
        const MAX_ATTEMPTS: usize = 16;
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..MAX_ATTEMPTS {
          let mut rnd = [0u8; 8];
          getrandom::fill(&mut rnd).map_err(|e| std::io::Error::other(format!("getrandom failed: {e}")))?;
          let hex = cordis_integrity::codec::encode_hex_lower(&rnd);
          let dir = base.join(format!("cordis-ipc-{pid}-{hex}"));
          let mut builder = std::fs::DirBuilder::new();
          #[cfg(unix)]
          std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
          match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
          }
        }
        Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "failed to create unique private socket directory"))
      }

      pub fn bind_unix_listener(socket_path: &Path) -> std::io::Result<UnixListener> {
        let _ = std::fs::remove_file(socket_path);
        let listener = UnixListener::bind(socket_path)?;
        #[cfg(unix)]
        std::fs::set_permissions(socket_path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        Ok(listener)
      }

      fn exit_status_signal(status: &std::process::ExitStatus) -> Option<SignalKind> {
        #[cfg(unix)]
        {
          use SignalKind::*;
          use std::os::unix::process::ExitStatusExt;
          status.signal().and_then(|n| match n {
            1 => Some(SigHup),
            2 => Some(SigInt),
            4 => Some(SigIll),
            6 => Some(SigAbrt),
            8 => Some(SigFpe),
            9 => Some(SigKill),
            11 => Some(SigSegv),
            15 => Some(SigTerm),
            #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
            10 => Some(SigBus),
            #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
            7 => Some(SigBus),
            #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
            17 => Some(SigStop),
            #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
            19 => Some(SigStop),
            _ => None,
          })
        }
        #[cfg(not(unix))]
        {
          let _ = status;
          None
        }
      }

      const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
      const DEFAULT_IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

      priv_structs! {
        pub struct Supervisor { config: WorkerConfig, launch_spec: WorkerLaunchSpec, max_frame_size: usize, startup_timeout: Duration, ipc_write_timeout: Duration }
      }
      impl Supervisor {
        pub fn new(config: WorkerConfig, launch_spec: WorkerLaunchSpec) -> Self {
          Self { config, launch_spec, max_frame_size: DEFAULT_MAX_FRAME_SIZE, startup_timeout: DEFAULT_STARTUP_TIMEOUT, ipc_write_timeout: DEFAULT_IPC_WRITE_TIMEOUT }
        }
        pub fn with_startup_timeout(mut self, timeout: Duration) -> Self {
          self.startup_timeout = timeout.max(Duration::from_millis(1));
          self
        }
        pub fn with_ipc_write_timeout(mut self, timeout: Duration) -> Self {
          self.ipc_write_timeout = timeout.max(Duration::from_millis(1));
          self
        }
        async fn write_ipc(&self, stream: &mut tokio::net::UnixStream, msg: &IpcMessage) -> Result<(), IpcError> {
          tokio::time::timeout(self.ipc_write_timeout, write_frame(stream, msg, self.max_frame_size))
            .await
            .map_err(|_| IpcError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write timed out")))?
        }

        pub async fn run(self) -> Result<SupervisorOutcome, IpcError> {
          let mut signals = ShutdownSignals::new()?;
          let (sock_dir, expected_uid) = tokio::task::spawn_blocking(|| -> std::io::Result<(PathBuf, u32)> {
            let dir = create_private_socket_dir()?;
            #[cfg(unix)]
            let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&dir)?);
            #[cfg(not(unix))]
            let uid = 0u32;
            Ok((dir, uid))
          })
          .await
          .map_err(|e| IpcError::Io(std::io::Error::other(format!("socket dir task failed: {e}"))))??;
          let sock_dir_guard = SocketDirGuard(Some(sock_dir));
          #[cfg(not(unix))]
          let _ = expected_uid;
          let sock_path = sock_dir_guard.path().join("worker.sock");
          let mut policy = SupervisorPolicy::new(self.config.daemon.clone());
          let mut shared = SharedState { start_time_ms: now_epoch_ms(), entries: Default::default() };
          let mut restarts = 0usize;
          let outcome = loop {
            let rm_path = sock_path.clone();
            let _ = tokio::task::spawn_blocking(move || {
              let _ = std::fs::remove_file(&rm_path);
            })
            .await;
            let listener = UnixListener::bind(&sock_path)?;
            #[cfg(unix)]
            {
              let perm_path = sock_path.clone();
              tokio::task::spawn_blocking(move || std::fs::set_permissions(&perm_path, std::os::unix::fs::PermissionsExt::from_mode(0o600)))
                .await
                .map_err(|e| IpcError::Io(std::io::Error::other(format!("socket chmod task failed: {e}"))))??;
            }
            let mut cmd = Command::new(&self.launch_spec.program);
            cmd.args(&self.launch_spec.pre_args).arg(WORKER_IPC_FLAG).arg(&sock_path).stdin(Stdio::null());
            for (k, v) in &self.launch_spec.extra_env {
              if crate::cli::env::loader::is_dangerous_env_key(k) {
                eprintln!("cordis warning: supervisor skipping dangerous env key `{k}`");
              } else {
                cmd.env(k, v);
              }
            }
            let mut child = cmd.spawn()?;
            let (mut started, mut started_at, mut exiting) = (false, None::<Instant>, false);
            let mut exit_timeout_ms = self.config.daemon.exit_timeout_ms;
            let initial_hb = self.config.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
            let initial_deadline = tokio::time::Instant::now() + initial_hb.map_or(self.startup_timeout, |hb| hb.min(self.startup_timeout));
            let (mut heartbeat_timeout, mut heartbeat_deadline, mut heartbeat_timed_out) = (initial_hb, Some(initial_deadline), false);
            let (mut startup_signal, mut ipc_error) = (None::<SignalKind>, false);

            let accepted = tokio::select! {
              res = listener.accept() => Some(res?),
              _ = tokio::time::sleep(self.startup_timeout) => {
                eprintln!("cordis supervisor ipc error: worker did not connect within {}ms", self.startup_timeout.as_millis());
                ipc_error = true;
                let _ = child.start_kill();
                None
              }
              _ = child.wait() => None,
              sig = signals.recv() => { (exiting, startup_signal) = (true, Some(sig)); let _ = child.start_kill(); None }
            };
            drop(listener);
            if let Some((mut stream, _)) = accepted {
              #[cfg(unix)]
              let peer_ok = match stream.peer_cred() {
                Ok(cred) => {
                  let expected_pid = child.id().map(|id| id as _);
                  if cred.uid() != expected_uid {
                    eprintln!("cordis supervisor ipc error: rejecting worker connection from unexpected uid {} (expected {expected_uid})", cred.uid());
                    false
                  } else if expected_pid.is_none() || cred.pid() != expected_pid {
                    eprintln!("cordis supervisor ipc error: rejecting worker connection from unexpected pid {:?} (expected {expected_pid:?})", cred.pid());
                    false
                  } else {
                    true
                  }
                }
                Err(err) => {
                  eprintln!("cordis supervisor ipc error: failed to inspect peer credentials: {err}");
                  false
                }
              };
              #[cfg(not(unix))]
              let peer_ok = true;
              if !peer_ok {
                ipc_error = true;
                let _ = child.start_kill();
              } else if let Err(err) = self.write_ipc(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config: self.config.clone(), shared: shared.clone() })).await {
                eprintln!("cordis supervisor ipc error: {err}");
                ipc_error = true;
                let _ = child.start_kill();
              } else {
                loop {
                  tokio::select! {
                    frame = read_frame(&mut stream, self.max_frame_size) => match frame {
                      Ok(Some(IpcMessage::Start(s))) => {
                        (started, started_at, exit_timeout_ms) = (true, Some(Instant::now()), s.daemon.exit_timeout_ms);
                        heartbeat_timeout = s.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
                        heartbeat_deadline = heartbeat_timeout.map(|d| tokio::time::Instant::now() + d);
                        policy.set_config(s.daemon);
                      }
                      Ok(Some(IpcMessage::Shared(st))) => shared = st,
                      Ok(Some(IpcMessage::Heartbeat(_))) => if let Some(d) = heartbeat_timeout { heartbeat_deadline = Some(tokio::time::Instant::now() + d); },
                      Ok(Some(IpcMessage::Exit(_))) => { exiting = true; break; }
                      Ok(Some(IpcMessage::ConfigBootstrap(_)) | None) => break,
                      Err(err) => { eprintln!("cordis supervisor ipc error: {err}"); ipc_error = true; break; }
                    },
                    _ = async { match heartbeat_deadline { Some(d) => tokio::time::sleep_until(d).await, None => std::future::pending::<()>().await } } => {
                      heartbeat_timed_out = true;
                      let _ = child.start_kill();
                      break;
                    }
                    sig = signals.recv() => {
                      exiting = true;
                      let _ = self.write_ipc(&mut stream, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None })).await;
                      break;
                    }
                  }
                }
              }
            }
            let mut ipc_killed = false;
            let reap_timeout = if exiting && exit_timeout_ms > 0 {
              Some((Duration::from_millis(exit_timeout_ms), false))
            } else if ipc_error {
              Some((Duration::from_millis(250), true))
            } else {
              None
            };
            let status = match reap_timeout {
              Some((dur, mark_ipc)) => match tokio::time::timeout(dur, child.wait()).await {
                Ok(res) => res?,
                Err(_) => {
                  ipc_killed |= mark_ipc;
                  let _ = child.start_kill();
                  child.wait().await?
                }
              },
              None => child.wait().await?,
            };
            if let Some(sig) = startup_signal {
              break SupervisorOutcome { exit_code: sig.exit_code(), restarts, stop_reason: format!("supervisor received {sig} during startup") };
            }
            let code = if ipc_error && status.code() == Some(0) { Some(1) } else { status.code() };
            let exit_status = WorkerExitStatus {
              code,
              signal: exit_status_signal(&status),
              started,
              uptime_ms: started_at.map(|t| t.elapsed().as_millis() as u64),
              exiting,
              heartbeat_timed_out: heartbeat_timed_out || ipc_killed,
            };
            match policy.evaluate_exit(exit_status, now_epoch_ms()) {
              ExitDecision::Stop { exit_code, reason } => break SupervisorOutcome { exit_code, restarts, stop_reason: reason },
              ExitDecision::RestartImmediate => restarts += 1,
              ExitDecision::RestartAfter { delay_ms } => {
                restarts += 1;
                eprintln!("cordis supervisor: restarting worker in {delay_ms}ms (attempt {restarts})");
                tokio::select! {
                  _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                  sig = signals.recv() => break SupervisorOutcome { exit_code: sig.exit_code(), restarts, stop_reason: format!("supervisor received {sig} during restart backoff") },
                }
              }
            }
          };
          sock_dir_guard.cleanup_async().await;
          Ok(outcome)
        }
      }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub use native::{ShutdownSignals, Supervisor, WORKER_IPC_FLAG, WorkerLaunchSpec, bind_unix_listener, create_private_socket_dir};
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod runtime_worker {
    //! Unified debounced watch coordinator, native built-in `@cordisjs/*` service registry,
    //! Cordis worker runtime, and supervised IPC worker loop.

    pub use crate::runtime::decl_support::debouncer;

    #[cfg(feature = "builder")]
    pub use debouncer::WatchDebouncer;

    #[cfg(feature = "runtime")]
    pub mod builtin_registry {
      //! Native built-in `@cordisjs/*` service registry, unified `serde::Deserialize` config
      //! decoding over `cordis_spec::ConfigValue` (`snake_case` + `camelCase`), and WASM RPC bridges.

      use crate::cli::env::{EnvConfig, FsFileReader, load_env_with_config};
      use crate::runtime::include::ComponentMap;
      use crate::wasm_bridges;
      use cordis_core::lock::{lock, read};
      use cordis_core::{Component, Context, CoreError, EffectOutput, FiberState};
      use cordis_fs::Fs;
      #[cfg(feature = "http")]
      use cordis_http::{Http, HttpConfig};
      use cordis_logger::{LogValue, Logger};
      use cordis_package_wasm as wasm;
      use cordis_spec::ConfigValue;
      #[cfg(feature = "template")]
      use serde::Deserialize;
      use std::collections::{BTreeMap, HashMap, HashSet};
      #[cfg(feature = "server")]
      use std::future::Future;
      use std::path::PathBuf;
      use std::sync::atomic::{AtomicU64, Ordering};
      use std::sync::{Arc, Mutex, RwLock};

      #[cfg(feature = "server")]
      pub const WASM_HTTP_BRIDGE_SERVICE: &str = "std:wasm-http-bridge";
      #[cfg(feature = "ssr")]
      pub const SSR_BRIDGE_SERVICE: &str = "std:ssr-bridge";
      pub type LiveEnvMap = Arc<RwLock<Arc<BTreeMap<String, String>>>>;

      struct EnvReloadEntry {
        ctx: Context,
        config: EnvConfig,
        reader_dir: PathBuf,
        process_env: Arc<BTreeMap<String, String>>,
      }

      /// Tracks active `@cordisjs/env` fibers so watch-mode `.env` hot reloads can refresh `std:env`.
      #[derive(Clone, Default)]
      pub struct EnvReloadRegistry {
        entries: Arc<Mutex<HashMap<u64, EnvReloadEntry>>>,
        next_id: Arc<AtomicU64>,
      }

      impl EnvReloadRegistry {
        pub fn new() -> Self {
          Self { entries: Arc::new(Mutex::new(HashMap::new())), next_id: Arc::new(AtomicU64::new(1)) }
        }

        pub fn register(&self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, process_env: BTreeMap<String, String>) -> u64 {
          self.register_arc(ctx, config, reader_dir, Arc::new(process_env))
        }

        pub(super) fn register_arc(&self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, process_env: Arc<BTreeMap<String, String>>) -> u64 {
          let id = self.next_id.fetch_add(1, Ordering::Relaxed);
          lock(&self.entries).insert(id, EnvReloadEntry { ctx, config, reader_dir, process_env });
          id
        }

        pub fn unregister(&self, id: u64) {
          lock(&self.entries).remove(&id);
        }

        /// Reloads all active `@cordisjs/env` fibers, atomically replacing each fiber's `std:env` registration.
        pub async fn reload_all(&self) {
          let dead = |c: &Context| matches!(c.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed);
          let snapshot: Vec<_> = {
            let mut entries = lock(&self.entries);
            entries.retain(|_, e| !dead(&e.ctx));
            entries.iter().map(|(&id, e)| (id, e.ctx.clone(), e.config.clone(), e.reader_dir.clone(), Arc::clone(&e.process_env))).collect()
          };
          for (id, ctx, config, reader_dir, process_env) in snapshot {
            if dead(&ctx) {
              self.unregister(id);
            } else if let Ok(Ok(loaded)) = tokio::task::spawn_blocking(move || load_env_with_config(&FsFileReader::new(reader_dir), &process_env, &config)).await
              && lock(&self.entries).contains_key(&id)
            {
              let _ = ctx.set_named("std:env", Arc::new(loaded));
            }
          }
        }
      }

      #[cfg(feature = "template")]
      pub use crate::runtime::decl_support::template_registry::TemplateServiceRegistry;

      fn ce(ctx: &str, e: impl std::fmt::Display) -> CoreError {
        CoreError::custom(format!("{ctx}: {e}"))
      }
      fn pn<T: Send + Sync + 'static>(ctx: &Context, k: &str, v: T) -> Result<(), CoreError> {
        ctx.provide_named(k, Arc::new(v)).map(|_| ())
      }
      fn decode_cv<T: Default + serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, String> {
        if matches!(v, ConfigValue::Null) { Ok(T::default()) } else { crate::runtime::config::extract_config::<T>(v).map_err(|e| e.to_string()) }
      }

      #[cfg(feature = "server")]
      pub(in crate::runtime) fn parse_server_config_value(v: &ConfigValue) -> Result<cordis_server::ServerConfig, String> {
        decode_cv(v)
      }
      #[cfg(feature = "http")]
      pub(in crate::runtime) fn parse_http_config_value(v: &ConfigValue) -> Result<HttpConfig, String> {
        decode_cv(v)
      }
      pub fn parse_env_config_value(v: &ConfigValue) -> Result<EnvConfig, String> {
        decode_cv(v)
      }
      #[cfg(feature = "template")]
      pub fn parse_template_config_value(v: &ConfigValue) -> Result<cordis_template::TemplateConfig, String> {
        #[derive(Default, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        struct Dto {
          max_fuel: Option<u64>,
          max_depth: Option<usize>,
          max_loop_iterations: Option<usize>,
          max_allocations: Option<usize>,
          max_artifacts: Option<usize>,
          max_source_bytes: Option<usize>,
          max_scoped_per_shard: Option<usize>,
        }
        fn pos<T: PartialEq + From<u8>>(name: &str, val: Option<T>, default: T) -> Result<T, String> {
          match val {
            Some(v) if v == T::from(0) => Err(format!("`{name}` must be >= 1")),
            Some(v) => Ok(v),
            None => Ok(default),
          }
        }
        let d: Dto = decode_cv(v)?;
        let mut cfg = cordis_template::TemplateConfig::default();
        let l = &mut cfg.limits;
        l.max_fuel = pos("max_fuel", d.max_fuel, l.max_fuel)?;
        l.max_depth = pos("max_depth", d.max_depth, l.max_depth)?;
        l.max_loop_iterations = pos("max_loop_iterations", d.max_loop_iterations, l.max_loop_iterations)?;
        l.max_allocations = pos("max_allocations", d.max_allocations, l.max_allocations)?;
        cfg.max_artifacts = pos("max_artifacts", d.max_artifacts, cfg.max_artifacts)?;
        cfg.max_source_bytes = pos("max_source_bytes", d.max_source_bytes, cfg.max_source_bytes)?;
        cfg.max_scoped_per_shard = pos("max_scoped_per_shard", d.max_scoped_per_shard, cfg.max_scoped_per_shard)?;
        Ok(cfg)
      }

      pub fn validate_builtin_service_config(name: &str, cfg: &ConfigValue) -> Result<(), String> {
        if let Some(cap) = crate::runtime::config::builtin_service_feature(name)
          && !cap.enabled
        {
          return Err(format!("feature_disabled: built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature));
        }
        match name {
          "@cordisjs/env" => parse_env_config_value(cfg).map(|_| ()),
          #[cfg(feature = "server")]
          "@cordisjs/server" => parse_server_config_value(cfg).map(|_| ()),
          #[cfg(feature = "http")]
          "@cordisjs/http" => parse_http_config_value(cfg).map(|_| ()),
          #[cfg(feature = "template")]
          "@cordisjs/template" => parse_template_config_value(cfg).map(|_| ()),
          _ => Ok(()),
        }
      }

      #[cfg(feature = "http")]
      pub use cordis_package_wasm::bridges::LateBindingHttpBridge;

      pub struct RegisteredWasmBridges {
        pub live_env: LiveEnvMap,
        pub route_registry: wasm_bridges::ServerRouteRegistry,
        #[cfg(feature = "http")]
        pub http_bridge: LateBindingHttpBridge,
      }
      impl RegisteredWasmBridges {
        pub fn dispose(&self) {
          #[cfg(feature = "server")]
          self.route_registry.detach_http_bridge();
          #[cfg(feature = "http")]
          self.http_bridge.clear_all();
        }
      }

      pub(super) fn emit_log(logger: &Logger, target: &str, level: u8, message: String, fields: Vec<(String, String)>) {
        let mut ch = if fields.is_empty() { logger.clone() } else { logger.child(fields.into_iter().map(|(k, v)| (k, LogValue::String(v)))) };
        let t = target.trim();
        if !t.is_empty() {
          ch.name = t.to_owned();
        }
        let args = vec![message.into()];
        match level {
          0 => ch.error(args),
          1 => ch.warn(args),
          2 => ch.info(args),
          3 => ch.debug(args),
          _ => ch.trace(args),
        }
      }

      fn sync_disposer<R>(f: impl FnOnce() -> R + Send + 'static) -> Result<EffectOutput, CoreError> {
        Ok(EffectOutput::sync(move || {
          let _ = f();
          Ok(())
        }))
      }

      pub(in crate::runtime) fn register_wasm_rpc_bridges(
        ctx: &Context, logger: &Logger, env_allow: &[String], initial_env: Option<Arc<BTreeMap<String, String>>>, allow_loopback_http: bool,
      ) -> Result<RegisteredWasmBridges, CoreError> {
        let allow: HashSet<String> = env_allow.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).map(ToOwned::to_owned).collect();
        let var_allow = allow.clone();
        let live_env: LiveEnvMap = Arc::new(RwLock::new(initial_env.unwrap_or_else(|| Arc::new(std::env::vars().collect()))));
        let (kv, ev, route_registry) = (wasm_bridges::KvStore::new(), Arc::clone(&live_env), wasm_bridges::ServerRouteRegistry::new());
        let variables = wasm_bridges::VariablesStore::new().with_provider(move |_, k| var_allow.contains(k).then(|| read(&ev).get(k).cloned()).flatten());

        let lt = logger.clone();
        pn(
          ctx,
          cordis_package_wasm::wire::services::SERVICE_LOGGER,
          wasm_bridges::logger_rpc_service_with_sink(move |e| {
            use cordis_package_wasm::wire::services::logger::LogLevel::*;
            let lvl = match e.level {
              Error => 0,
              Warn => 1,
              Info => 2,
              Debug => 3,
              Trace => 4,
            };
            emit_log(&lt, &e.target, lvl, e.message, e.fields);
          }),
        )?;
        let er = Arc::clone(&live_env);
        let env_svc = wasm_bridges::env_rpc_service_with_keys(allow, move |k| read(&er).get(k).cloned());
        pn(ctx, cordis_package_wasm::wire::services::SERVICE_ENV, env_svc)?;
        pn(ctx, cordis_package_wasm::wire::services::SERVICE_KV, wasm_bridges::kv_rpc_service(kv))?;
        pn(ctx, cordis_package_wasm::wire::services::SERVICE_VARIABLES, wasm_bridges::variables_rpc_service(variables))?;
        #[cfg(feature = "server")]
        pn(ctx, cordis_package_wasm::wire::services::SERVICE_SERVER, wasm_bridges::server_rpc_service(route_registry.clone()))?;
        #[cfg(feature = "timer")]
        pn(ctx, cordis_package_wasm::wire::services::SERVICE_TIMER, wasm_bridges::timer_rpc_service(ctx.clone()))?;
        #[cfg(feature = "http")]
        let http_bridge = {
          let bridge = LateBindingHttpBridge::new();
          if let Ok(fb) = Http::register(ctx, HttpConfig::default()) {
            let pol = wasm_bridges::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http);
            bridge.set_fallback(Arc::new(wasm_bridges::http_client_rpc_service_with_policy(Arc::new(fb), pol)));
          }
          pn(ctx, cordis_package_wasm::wire::services::SERVICE_HTTP, bridge.as_rpc_service())?;
          bridge
        };
        #[cfg(not(feature = "http"))]
        let _ = allow_loopback_http;

        Ok(RegisteredWasmBridges {
          live_env,
          route_registry,
          #[cfg(feature = "http")]
          http_bridge,
        })
      }

      fn reg_sync<F>(map: &ComponentMap, name: &'static str, f: F)
      where
        F: Fn(Context, Arc<ConfigValue>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
      {
        map.register(name, Component::with_config::<ConfigValue, _>(f).with_name(name));
      }

      #[cfg(feature = "server")]
      fn reg_async<F, Fut>(map: &ComponentMap, name: &'static str, f: F)
      where
        F: Fn(Context, Arc<ConfigValue>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static,
      {
        let f = Arc::new(f);
        map.register(
          name,
          Component::from_executor(Arc::new(move |ctx, raw| {
            let f = Arc::clone(&f);
            Box::pin(async move {
              let d = raw.downcast::<ConfigValue>().map_err(|_| CoreError::custom(format!("{name} config mismatch")))?;
              f(ctx, d).await
            })
          }))
          .with_name(name),
        );
      }

      #[allow(clippy::too_many_arguments)]
      pub fn register_builtin_components_with_wasm_loader(
        map: &ComponentMap, fs: Fs, logger: Logger, base_dir: Option<PathBuf>, env_map: Option<Arc<BTreeMap<String, String>>>, route_registry: wasm_bridges::ServerRouteRegistry,
        allow_loopback_http: bool, wasm_loader: Option<wasm::WasmPluginLoader>, env_reload: Option<EnvReloadRegistry>, #[cfg(feature = "template")] template_registry: Option<TemplateServiceRegistry>,
        #[cfg(feature = "http")] http_bridge: Option<LateBindingHttpBridge>,
      ) {
        let (bd, em) = (base_dir.clone(), env_map.clone());
        reg_sync(map, "@cordisjs/env", move |ctx, decl| {
          let cfg = parse_env_config_value(&decl).map_err(|e| ce("@cordisjs/env config", e))?;
          let reader_dir = bd.clone().unwrap_or_else(|| PathBuf::from("."));
          let reader = FsFileReader::new(reader_dir.clone());
          let penv = em.as_ref().map_or_else(|| Arc::new(std::env::vars().collect()), Arc::clone);
          let loaded = load_env_with_config(&reader, &penv, &cfg).map_err(|e| ce("@cordisjs/env", e))?;
          let _ = ctx.provide_named("std:env", Arc::new(loaded))?;
          if let Some(ref reg) = env_reload {
            let (id, reg_c) = (reg.register_arc(ctx.clone(), cfg, reader_dir, penv), reg.clone());
            return sync_disposer(move || reg_c.unregister(id));
          }
          Ok(EffectOutput::None)
        });
        reg_sync(map, "@cordisjs/fs", move |ctx, _| {
          ctx.provide(Arc::new(fs.clone()))?;
          Ok(EffectOutput::None)
        });
        reg_sync(map, "@cordisjs/logger", move |ctx, _| {
          pn(&ctx, "std:logger", logger.clone())?;
          Ok(EffectOutput::None)
        });

        #[cfg(feature = "server")]
        {
          let rr = route_registry;
          reg_async(map, "@cordisjs/server", move |ctx, decl| {
            let rr = rr.clone();
            async move {
              let cfg = parse_server_config_value(&decl).map_err(|e| ce("@cordisjs/server config", e))?;
              let srv = cordis_server::Server::start(&ctx, cfg).await.map_err(|e| ce("@cordisjs/server", e))?;
              let br = Arc::new(wasm_bridges::WasmHttpBridge::new(srv));
              ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, Arc::clone(&br))?;
              let id = rr.attach_http_bridge((*br).clone()).map_err(|e| ce("@cordisjs/server attach", e))?;
              sync_disposer(move || rr.detach_http_bridge_if(id))
            }
          });
        }
        #[cfg(not(feature = "server"))]
        let _ = route_registry;

        #[cfg(feature = "http")]
        reg_sync(map, "@cordisjs/http", move |ctx, decl| {
          let cfg = parse_http_config_value(&decl).map_err(|e| ce("@cordisjs/http config", e))?;
          let http = Http::register(&ctx, cfg)?;
          if let Some(ref bridge) = http_bridge {
            let pol = wasm_bridges::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http);
            let rpc = Arc::new(wasm_bridges::http_client_rpc_service_with_policy(Arc::new(http), pol));
            let (gid, b) = (bridge.set_active(rpc), bridge.clone());
            return sync_disposer(move || b.clear_active_if(gid));
          }
          Ok(EffectOutput::None)
        });
        #[cfg(not(feature = "http"))]
        let _ = allow_loopback_http;

        #[cfg(feature = "timer")]
        reg_sync(map, "@cordisjs/timer", |ctx, _| {
          ctx.provide(Arc::new(cordis_timer::TimerService))?;
          Ok(EffectOutput::None)
        });

        #[cfg(feature = "ssr")]
        reg_sync(map, "@cordisjs/ssr", |ctx, _| {
          let br = wasm_bridges::SsrBridge::new();
          let mut head = cordis_ssr::RenderHead::new();
          let hook_br = br.clone();
          head.register_async_fn(move |info| {
            let br = hook_br.clone();
            let (path, title) = (info.path.clone(), info.title.clone());
            async move { br.collect_head_elements(&path, &title).await.iter().map(|el| cordis_ssr::IntoHtml::into_html(wasm_bridges::ssr::SsrBridge::to_ssr_head_element(el))).collect() }
          });
          pn(&ctx, "std:ssr", head)?;
          pn(&ctx, SSR_BRIDGE_SERVICE, br.clone())?;
          pn(&ctx, cordis_package_wasm::wire::services::SERVICE_SSR, wasm_bridges::ssr_rpc_service(br))?;
          Ok(EffectOutput::None)
        });

        #[cfg(all(feature = "template", feature = "hmr"))]
        let hmr_tpl_reg = template_registry.clone();

        #[cfg(feature = "template")]
        {
          let tpl_reg = template_registry;
          reg_sync(map, "@cordisjs/template", move |ctx, decl| {
            let cfg = parse_template_config_value(&decl).map_err(|e| ce("@cordisjs/template config", e))?;
            let svc = Arc::new(cordis_template::TemplateService::with_config(cfg));
            ctx.provide(Arc::clone(&svc))?;
            if let Some(ref reg) = tpl_reg {
              let (id, reg_c) = (reg.register(svc), reg.clone());
              return sync_disposer(move || reg_c.unregister(id));
            }
            Ok(EffectOutput::None)
          });
        }

        #[cfg(feature = "hmr")]
        {
          let hmr_loader = wasm_loader;
          reg_sync(map, "@cordisjs/hmr", move |ctx, _| {
            let loader = hmr_loader.clone().ok_or_else(|| ce("@cordisjs/hmr", "WasmPluginLoader is required for @cordisjs/hmr"))?;
            let hmr = crate::builder::hmr::WasmHmr::new(ctx.clone(), loader, crate::builder::hmr::HmrConfig::default());
            #[cfg(feature = "template")]
            if let Some(ref reg) = hmr_tpl_reg {
              hmr.bind_template_registry(reg);
            }
            let h = hmr.clone();
            pn(&ctx, "std:hmr", hmr)?;
            sync_disposer(move || h.dispose())
          });
        }
        #[cfg(not(feature = "hmr"))]
        let _ = wasm_loader;
      }
    }

    #[cfg(feature = "runtime")]
    mod runtime {
      #[cfg(feature = "template")]
      use super::builtin_registry::TemplateServiceRegistry;
      use super::builtin_registry::{EnvReloadRegistry, LiveEnvMap, RegisteredWasmBridges, register_builtin_components_with_wasm_loader, register_wasm_rpc_bridges};
      use super::debouncer::{WatchDebouncer, run_debounced_channel_loop};
      use crate::cli::env::loader::{load_cli_env_for_config_with_process_env, resolve_cli_env_files};
      use crate::runtime::config::{EnvLoadOptions, WorkerConfig};
      use crate::runtime::decl_support::build_types::write_file_atomic;
      use crate::runtime::decl_support::decl::{build_cli_wasm_inserts, collect_verified_sidecars, resolve_worker_wasm_capabilities, resolve_worker_wasm_profile};
      use crate::runtime::diagnostics::load_trust_store_from_paths;
      use crate::runtime::include::{ComponentMap, Include, IncludeConfig, PatchOptions};
      use crate::runtime::worker::supervisor::ShutdownSignals;
      use crate::runtime::worker::supervisor::ipc::async_io::{read_frame, write_frame};
      use crate::runtime::worker::supervisor::ipc::{DEFAULT_MAX_FRAME_SIZE, ExitPayload, HeartbeatPayload, IpcError, IpcMessage, StartPayload};
      use cordis_core::Context;
      use cordis_fs::{
        ConfineError, Fs, LocalFs, MountGuard, WatchFilter, WatchOptions, Watcher, canonicalize_under_canon_root, has_traversal_or_abs, non_empty_parent, parent_dir_or_dot, resolve_relative_path,
      };
      use cordis_integrity::{IntegrityLedger, MlDsa65PublicKey, TrustStore};
      use cordis_logger::{ConsoleExporter, ExporterConfig, FileExporter, FileExporterConfig, Logger, LoggerService, RotationPolicy};
      use cordis_package_wasm::{WasmPluginLoader, WasmResourceLimits, WasmTrustPolicy};
      use std::collections::{BTreeMap, HashMap, HashSet};
      use std::fmt;
      use std::path::{Path, PathBuf};
      use std::sync::Arc;
      use std::sync::atomic::AtomicBool;
      use std::time::Duration;
      use tokio::{net::UnixStream, sync::mpsc, task::JoinHandle};
      use url::Url;

      pub use cordis_core::now_epoch_ms;

      /// Aligns `--wasm-manifest` paths to `--wasm` plugins when counts match so that
      /// name-matched manifests bind first and any remaining unmatched manifests fall back
      /// positionally to the remaining unmatched plugins (even when passed out of order).
      pub fn build_logger(config: &WorkerConfig) -> Result<Arc<LoggerService>, StartupError> {
        let svc = LoggerService::new();
        if let Some(ref lvl) = config.log_level {
          svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| lvl.clone()));
        }
        let exp_cfg = config.log_format.map_or_else(ExporterConfig::default, |f| ExporterConfig::default().with_format(f));
        if config.log_format.is_some() {
          if let Some(id) = svc.console_exporter_id() {
            svc.remove_exporter(id);
          }
          svc.register_exporter(Arc::new(ConsoleExporter::with_config(exp_cfg.clone())));
        }
        let rotation = match config.log_rotate.as_deref() {
          Some(spec) => spec.parse::<RotationPolicy>().map_err(StartupError::boot)?,
          None => RotationPolicy::None,
        };
        if config.log_max_files == Some(0) {
          return Err(StartupError::boot("`--log-max-files` must be greater than zero"));
        }
        if config.log_file.as_deref().is_none_or(|f| f.trim().is_empty()) && (config.log_rotate.is_some() || config.log_max_files.is_some()) {
          return Err(StartupError::boot("`--log-rotate` and `--log-max-files` require `--log-file`"));
        }
        if let Some(ref path) = config.log_file {
          let fcfg = FileExporterConfig::new(path).with_exporter_config(exp_cfg).with_rotation(rotation).with_max_files(config.log_max_files);
          let exp = FileExporter::new(fcfg).map_err(|e| StartupError::boot(format!("failed to open log file `{path}`: {e}")))?;
          svc.register_exporter(Arc::new(exp));
        }
        Ok(Arc::new(svc))
      }

      #[derive(Debug, Clone, PartialEq, Eq)]
      pub enum StartupErrorKind {
        MissingConfig { path: String },
        BootFailed { message: String },
      }
      pub_structs! { #[derive(Debug, Clone, PartialEq, Eq)] pub struct StartupError { kind: StartupErrorKind } }
      impl StartupError {
        fn boot(e: impl fmt::Display) -> Self {
          Self { kind: StartupErrorKind::BootFailed { message: e.to_string() } }
        }
      }
      impl_err!(StartupError, |s, f| match &s.kind {
        StartupErrorKind::MissingConfig { path } => write!(f, "config file not found: {path}"),
        StartupErrorKind::BootFailed { message } => f.write_str(message),
      });

      pub fn format_startup_error(prefix: &str, err: &dyn fmt::Display, path: Option<&str>) -> String {
        path.map_or_else(|| format!("{prefix}: {err}"), |p| format!("{prefix} ({p}): {err}"))
      }

      /// Resolves all `.env` file paths that dev/watch mode should monitor, using `resolve_cli_env_files`
      /// so absolute `--env-file` paths are never dropped.
      pub fn resolve_watched_env_paths(config_file_path: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>) -> Vec<PathBuf> {
        if env_options.no_env {
          return Vec::new();
        }
        let Ok(candidates) = resolve_cli_env_files(env_options, process_env) else {
          return Vec::new();
        };
        let dir = parent_dir_or_dot(config_file_path);
        candidates.into_iter().map(|c| resolve_relative_path(dir, c)).collect()
      }

      type EnvWatchHandle = (Arc<Watcher>, Box<dyn FnOnce() + Send>);

      struct EnvWatchGuard(Vec<EnvWatchHandle>);
      impl Drop for EnvWatchGuard {
        fn drop(&mut self) {
          for (w, unsub) in self.0.drain(..) {
            unsub();
            w.dispose();
          }
        }
      }

      /// Read-only handle to a runtime's live reloaded environment map.
      #[derive(Clone)]
      pub struct LiveEnvReader(LiveEnvMap);

      impl LiveEnvReader {
        /// Returns the latest environment snapshot after startup and any `.env` reloads.
        pub fn snapshot(&self) -> Arc<BTreeMap<String, String>> {
          Arc::clone(&cordis_core::lock::read(&self.0))
        }
      }

      priv_structs! {
        pub struct NativeRuntime {
          ctx: Context, include: Include, loader: WasmPluginLoader, bridges: RegisteredWasmBridges, env_reload: EnvReloadRegistry,
          #[cfg(feature = "template")] template_services: TemplateServiceRegistry,
          logger: Logger, ledger_out: Option<PathBuf>, _fs_mount: MountGuard, watched_env_paths: Vec<PathBuf>,
          env_watches: EnvWatchGuard, env_watch_task: Option<JoinHandle<()>>,
        }
      }
      impl NativeRuntime {
        ref_getters! {
          ctx -> &Context : |s| &s.ctx;
          include -> &Include : |s| &s.include;
          wasm_loader -> &WasmPluginLoader : |s| &s.loader;
          watched_env_paths -> &[PathBuf] : |s| &s.watched_env_paths;
          env_watch_count -> usize : |s| s.env_watches.0.len();
          env_reload -> &EnvReloadRegistry : |s| &s.env_reload;
          #[cfg(feature = "template")]
          template_services -> &TemplateServiceRegistry : |s| &s.template_services;
          live_env -> LiveEnvReader : |s| LiveEnvReader(Arc::clone(&s.bridges.live_env));
          ledger_out -> Option<&Path> : |s| s.ledger_out.as_deref();
        }
        fn snapshot_template_ledger(&self) -> Option<IntegrityLedger> {
          #[cfg(feature = "template")]
          {
            let root_cache = self.ctx.get_service::<cordis_template::TemplateService>().map(|s| s.cache());
            self.template_services.snapshot_unified_ledger(root_cache)
          }
          #[cfg(not(feature = "template"))]
          {
            None
          }
        }
        fn build_unified_ledger(&self, template_ledger: Option<IntegrityLedger>) -> IntegrityLedger {
          let mut unified = IntegrityLedger::new();
          for src in [Some(self.include.ledger_snapshot()), Some(self.include.wasm_plugins().ledger_snapshot()), Some(self.loader.ledger_snapshot()), template_ledger].into_iter().flatten() {
            for entry in src.iter() {
              unified.append(entry.kind.clone(), entry.payload_hash);
            }
          }
          unified
        }
        pub async fn boot(config: &WorkerConfig, logger: &Logger) -> Result<Self, StartupError> {
          Self::boot_with_env(config, logger, Some(&std::env::vars().collect())).await
        }

        /// Boots a [`NativeRuntime`] with an optional base OS process environment map
        /// (`base_process_env`) before `.env` layering. When `None`, reads `std::env::vars()`.
        pub async fn boot_with_env(config: &WorkerConfig, logger: &Logger, base_process_env: Option<&BTreeMap<String, String>>) -> Result<Self, StartupError> {
          Self::boot_with_env_and_trust_keys(config, logger, base_process_env, &[]).await
        }

        /// Boots a [`NativeRuntime`] with additional ML-DSA-65 trust keys and an optional
        /// base OS process environment map (`base_process_env`) representing the process
        /// environment before `.env` layering.
        ///
        /// Pass `None` to read the real OS process environment (`std::env::vars()`).
        /// Do not pass a pre-layered `.env` map here, or watch-mode `.env` edits and
        /// deletions will be shadowed by `ProcessEnv` precedence.
        pub async fn boot_with_env_and_trust_keys(
          config: &WorkerConfig, logger: &Logger, base_process_env: Option<&BTreeMap<String, String>>, extra_trust_keys: &[MlDsa65PublicKey],
        ) -> Result<Self, StartupError> {
          Self::boot_with_preloaded_env_and_trust_keys(config, logger, base_process_env, None, extra_trust_keys).await
        }

        pub async fn boot_with_preloaded_env_and_trust_keys(
          config: &WorkerConfig, logger: &Logger, base_process_env: Option<&BTreeMap<String, String>>, preloaded_env: Option<&crate::cli::env::loader::CliEnvResult>,
          extra_trust_keys: &[MlDsa65PublicKey],
        ) -> Result<Self, StartupError> {
          config.validate_plugins().map_err(StartupError::boot)?;
          let base_dir = config.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
          let cfg_path = resolve_relative_path(&base_dir, &config.path);
          let cfg_dir = non_empty_parent(&cfg_path).unwrap_or(&base_dir).to_path_buf();
          let penv = Arc::new(base_process_env.cloned().unwrap_or_else(|| std::env::vars().collect()));
          let cfg_str = cfg_path.to_string_lossy().into_owned();
          let preloaded_env_map = preloaded_env.map(|e| Arc::new(e.loaded.env.as_map().clone()));

          let (env_map, inserts, wasm_manifests, base_dir_canon) = {
            let (cfg_path_b, cfg_str_b, cfg_dir_b, base_dir_b) = (cfg_path.clone(), cfg_str.clone(), cfg_dir.clone(), base_dir.clone());
            let (env_opts_b, penv_b) = (config.env.clone(), Arc::clone(&penv));
            let (wasm_plugins_b, wasm_manifests_b, wasm_inject_b) = (config.wasm_plugins.clone(), config.wasm_manifests.clone(), config.wasm_inject.clone());
            tokio::task::spawn_blocking(move || -> Result<_, StartupError> {
              if !cfg_path_b.exists() {
                return Err(StartupError { kind: StartupErrorKind::MissingConfig { path: cfg_path_b.display().to_string() } });
              }
              let env_map = match preloaded_env_map {
                Some(m) => m,
                None => Arc::new(load_cli_env_for_config_with_process_env(&cfg_str_b, &env_opts_b, &penv_b).map_err(StartupError::boot)?.loaded.env.as_map().clone()),
              };
              let (inserts, wasm_manifests) = build_cli_wasm_inserts(&wasm_plugins_b, &wasm_manifests_b, &wasm_inject_b, &base_dir_b, &cfg_dir_b).map_err(StartupError::boot)?;
              let base_dir_canon = std::fs::canonicalize(&base_dir_b).unwrap_or(base_dir_b);
              Ok((env_map, inserts, wasm_manifests, base_dir_canon))
            })
            .await
            .map_err(|e| StartupError::boot(format!("boot blocking task failed: {e}")))??
          };

          let patches: Vec<PatchOptions> = inserts.into_iter().map(|v| PatchOptions { insert: Some(vec![v]), ..Default::default() }).collect();
          let base_url = Url::from_directory_path(&base_dir_canon).map_err(|()| StartupError::boot(format!("invalid base directory: {}", base_dir_canon.display())))?;
          let (ctx, fs) = (Context::new(), Fs::with_base_url(base_url.clone()).map_err(StartupError::boot)?);
          let fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(StartupError::boot)?;
          ctx.provide(Arc::new(fs.clone())).map_err(StartupError::boot)?;
          ctx.provide_named("std:logger", Arc::new(logger.clone())).map_err(StartupError::boot)?;

          let validated_wasm_fs_root = config.wasm_fs_root.as_deref().map(cordis_package_wasm::validate_fs_root).transpose().map_err(StartupError::boot)?;
          let wasm_fs = if let Some(ref root) = validated_wasm_fs_root {
            let mut confined_url = cordis_fs::resolve_path(root.as_str(), Some(&base_url)).map_err(StartupError::boot)?;
            if !confined_url.path().ends_with('/') {
              let next = format!("{}/", confined_url.path());
              confined_url.set_path(&next);
            }
            fs.with_intercept(cordis_fs::FsIntercept::allow(confined_url.as_str(), cordis_fs::FsPermissionSet::ALL)).map_err(StartupError::boot)?
          } else {
            fs.with_intercept(cordis_fs::FsIntercept::deny_all()).map_err(StartupError::boot)?
          };
          let fs_scope = crate::wasm_bridges::WasmFsScope::new(wasm_fs, base_url.clone()).map_err(StartupError::boot)?;
          ctx.provide_named(cordis_package_wasm::wire::services::SERVICE_FS, Arc::new(crate::wasm_bridges::fs_rpc_service(fs_scope))).map_err(StartupError::boot)?;

          let ienv: HashMap<String, String> = env_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
          let env_prefix = config.env.env_prefix.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
          let icfg = IncludeConfig {
            path: cfg_str.clone(),
            mode: config.mode.clone(),
            initial: None,
            patches,
            watch: config.watch,
            env: Some(Arc::new(ienv)),
            env_prefix,
            cli_overrides: config.config_overrides.clone(),
            wasm_manifests,
            ..Default::default()
          };
          let preloaded = Include::preload_config(&fs, &icfg).await.map_err(StartupError::boot)?;

          let (trust_store, verified_sidecars) = {
            let (trust_keys_b, extra_keys_b, base_dir_b, cfg_dir_b, wasm_plugins_b, tree_b) =
              (config.trust_keys.clone(), extra_trust_keys.to_vec(), base_dir.clone(), cfg_dir.clone(), config.wasm_plugins.clone(), preloaded.effective_tree.clone());
            tokio::task::spawn_blocking(move || -> Result<_, StartupError> {
              let trust_store = (!trust_keys_b.is_empty() || !extra_keys_b.is_empty())
                .then(|| {
                  let mut store = if trust_keys_b.is_empty() { TrustStore::new() } else { load_trust_store_from_paths(&trust_keys_b, Some(&base_dir_b)).map_err(StartupError::boot)? };
                  for pk in extra_keys_b {
                    store = store.with_key(pk);
                  }
                  Ok(store)
                })
                .transpose()?;
              let verified_sidecars = collect_verified_sidecars(&wasm_plugins_b, &cfg_dir_b, &tree_b, trust_store.as_ref(), crate::cli::env::io::MAX_WASM_FILE_BYTES);
              Ok((trust_store, verified_sidecars))
            })
            .await
            .map_err(|e| StartupError::boot(format!("trust verification task failed: {e}")))??
          };
          let sidecar_manifests: Vec<(Option<String>, cordis_package_wasm::WasmPluginManifest)> = verified_sidecars.iter().map(|v| (v.decl_key.clone(), v.manifest.clone())).collect();
          let effective_profile = resolve_worker_wasm_profile(config.wasm_profile, &preloaded.effective_tree, &icfg.wasm_manifests, &sidecar_manifests);
          let capabilities =
            resolve_worker_wasm_capabilities(&config.wasm_inject, &config.env_allow, &preloaded.effective_tree, &icfg.wasm_manifests, &sidecar_manifests).map_err(StartupError::boot)?;
          let verified_boot: HashMap<PathBuf, (cordis_package_wasm::WasmPluginManifest, Arc<Vec<u8>>)> = verified_sidecars.into_iter().map(|v| (v.path, (v.manifest, v.bytes))).collect();
          let bridges = register_wasm_rpc_bridges(&ctx, logger, &config.env_allow, Some(Arc::clone(&env_map)), config.allow_loopback_http).map_err(StartupError::boot)?;
          let sink_logger = logger.clone();
          let log_sink: cordis_package_wasm::WasmLogSink = Arc::new(move |plugin, level, msg| {
            use cordis_package_wasm::WasmLogLevel::*;
            let lvl = match level {
              Error => 0,
              Warn => 1,
              Info => 2,
              Debug => 3,
              Trace => 4,
            };
            super::builtin_registry::emit_log(&sink_logger, plugin, lvl, msg.to_owned(), Vec::new());
          });
          let mut loader = WasmPluginLoader::new(WasmResourceLimits::from_profile(effective_profile))
            .map_err(StartupError::boot)?
            .with_log_sink(log_sink)
            .with_capability_ceiling(capabilities)
            .with_trust_policy(if config.allow_unsigned_wasm { WasmTrustPolicy::AllowUnsigned } else { WasmTrustPolicy::Strict });
          if let Some(root) = validated_wasm_fs_root {
            loader = loader.with_fs_root(root).map_err(StartupError::boot)?;
          }
          if let Some(store) = trust_store {
            loader = loader.with_trust_store(store);
          }

          let (env_reload, components) = (EnvReloadRegistry::new(), ComponentMap::new());
          #[cfg(feature = "template")]
          let template_services = TemplateServiceRegistry::new();
          register_builtin_components_with_wasm_loader(
            &components,
            fs.clone(),
            logger.clone(),
            Some(cfg_dir.clone()),
            Some(Arc::clone(&penv)),
            bridges.route_registry.clone(),
            config.allow_loopback_http,
            Some(loader.clone()),
            Some(env_reload.clone()),
            #[cfg(feature = "template")]
            Some(template_services.clone()),
            #[cfg(feature = "http")]
            Some(bridges.http_bridge.clone()),
          );
          let (watched_env_paths, env_watches, env_watch_rx) = if config.watch {
            let (cfg_dir_b, env_opts_b, penv_b, logger_b) = (cfg_dir.clone(), config.env.clone(), Arc::clone(&penv), logger.clone());
            let (paths, by_dir) = tokio::task::spawn_blocking(move || collect_confined_env_watch_targets(&cfg_dir_b, &env_opts_b, &penv_b, &logger_b))
              .await
              .map_err(|e| StartupError::boot(format!("env watch target scan failed: {e}")))?;
            let (watches, rx) = arm_env_watchers(&fs, by_dir).await;
            (paths, EnvWatchGuard(watches), rx)
          } else {
            (Vec::new(), EnvWatchGuard(Vec::new()), None)
          };
          let include = Include::start_with_wasm_loader_and_preloaded(ctx.clone(), fs.clone(), icfg, components, loader.clone(), preloaded, verified_boot).await.map_err(StartupError::boot)?;
          include.settle().await.map_err(StartupError::boot)?;
          include.clear_verified_boot_cache();
          let env_watch_task = env_watch_rx.map(|rx| {
            spawn_env_watcher_task(
              rx,
              Arc::new(EnvWatchCtx {
                cfg_str,
                env_opts: config.env.clone(),
                penv,
                include: include.clone(),
                live_env: Arc::clone(&bridges.live_env),
                env_reload: env_reload.clone(),
                logger: logger.clone(),
              }),
            )
          });
          let ledger_out = config.ledger_out.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|raw| resolve_relative_path(&base_dir, raw));
          Ok(Self {
            ctx,
            include,
            loader,
            bridges,
            env_reload,
            #[cfg(feature = "template")]
            template_services,
            logger: logger.clone(),
            ledger_out,
            _fs_mount: fs_mount,
            watched_env_paths,
            env_watches,
            env_watch_task,
          })
        }

        pub async fn shutdown(mut self) {
          if let Some(task) = self.env_watch_task.take() {
            task.abort();
          }
          self.env_watches = EnvWatchGuard(Vec::new());
          let template_ledger = self.ledger_out.is_some().then(|| self.snapshot_template_ledger()).flatten();
          let _ = self.include.dispose().await;
          let _ = self.ctx.fiber().dispose().await;
          self.bridges.dispose();
          if let Some(out_path) = self.ledger_out.clone() {
            let res = match self.build_unified_ledger(template_ledger).to_postcard().map_err(|e| format!("encode integrity ledger: {e}")) {
              Ok(bytes) => {
                let p = out_path.clone();
                tokio::task::spawn_blocking(move || write_file_atomic(&p, &bytes, "integrity ledger")).await.unwrap_or_else(|e| Err(format!("integrity ledger write task failed: {e}")))
              }
              Err(e) => Err(e),
            };
            if let Err(err) = res {
              self.logger.error(vec![format!("failed to persist integrity ledger to `{}`: {err}", out_path.display()).into()]);
            }
          }
        }
      }

      fn collect_confined_env_watch_targets(
        cfg_dir: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>, logger: &Logger,
      ) -> (Vec<PathBuf>, HashMap<PathBuf, HashSet<String>>) {
        if env_options.no_env {
          return (Vec::new(), HashMap::new());
        }
        let candidates = if !env_options.env_files.is_empty() {
          env_options.env_files.clone()
        } else {
          let Ok(c) = resolve_cli_env_files(env_options, process_env) else { return (Vec::new(), HashMap::new()) };
          c
        };
        let Ok(cfg_canon) = std::fs::canonicalize(cfg_dir) else { return (Vec::new(), HashMap::new()) };
        let (mut watched, mut by_dir) = (Vec::new(), HashMap::<PathBuf, HashSet<String>>::new());
        for raw in candidates {
          if raw.as_bytes().contains(&0) {
            logger.warn(vec![format!("skipping .env watcher candidate containing NUL byte: {raw:?}").into()]);
            continue;
          }
          let trimmed = raw.trim();
          if trimmed.is_empty() {
            continue;
          }
          let p = Path::new(trimmed);
          if has_traversal_or_abs(p) {
            logger.warn(vec![format!("skipping .env watcher candidate `{trimmed}`: path must be relative to config directory").into()]);
            continue;
          }
          let joined = cfg_dir.join(p);
          let parent = non_empty_parent(&joined).unwrap_or(cfg_dir);
          let parent_canon = match canonicalize_under_canon_root(&cfg_canon, parent, true) {
            Ok(c) => c,
            Err(ConfineError::Escapes) => {
              logger.warn(vec![format!("skipping .env watcher candidate `{trimmed}`: resolved parent escapes config directory `{}`", cfg_canon.display()).into()]);
              continue;
            }
            Err(_) => continue,
          };
          if let Some(name) = joined.file_name().and_then(|n| n.to_str()) {
            by_dir.entry(parent_canon.clone()).or_default().insert(name.to_owned());
            watched.push(parent_canon.join(name));
          }
        }
        (watched, by_dir)
      }

      priv_structs! {
        struct EnvWatchCtx { cfg_str: String, env_opts: EnvLoadOptions, penv: Arc<BTreeMap<String, String>>, include: Include, live_env: LiveEnvMap, env_reload: EnvReloadRegistry, logger: Logger }
      }

      async fn arm_env_watchers(fs: &Fs, by_dir: HashMap<PathBuf, HashSet<String>>) -> (Vec<EnvWatchHandle>, Option<mpsc::Receiver<()>>) {
        if by_dir.is_empty() {
          return (Vec::new(), None);
        }
        let ((tx, rx), mut handles) = (mpsc::channel::<()>(1), Vec::new());
        for (dir, names) in by_dir {
          let Ok(url) = Url::from_directory_path(&dir) else { continue };
          let filter = WatchFilter::Predicate(Arc::new(move |rel, is_dir| !is_dir && names.contains(rel.replace('\\', "/").rsplit('/').next().unwrap_or(rel))));
          if let Ok(w) = fs.watch_async_with(url, WatchOptions { debounce_ms: Some(15), filter: Some(filter) }).await {
            let tx_c = tx.clone();
            let unsub = w.on_change(move |_| {
              let _ = tx_c.try_send(());
            });
            handles.push((w, unsub));
          }
        }
        if handles.is_empty() { (Vec::new(), None) } else { (handles, Some(rx)) }
      }

      fn spawn_env_watcher_task(rx: mpsc::Receiver<()>, w: Arc<EnvWatchCtx>) -> JoinHandle<()> {
        tokio::spawn(async move {
          let deb = WatchDebouncer::with_limits(Duration::from_millis(50), Duration::from_millis(250), 1);
          run_debounced_channel_loop(rx, Arc::new(AtomicBool::new(false)), deb, move |_| {
            let w = Arc::clone(&w);
            async move {
              let (cfg_str, env_opts, penv) = (w.cfg_str.clone(), w.env_opts.clone(), Arc::clone(&w.penv));
              match tokio::task::spawn_blocking(move || load_cli_env_for_config_with_process_env(&cfg_str, &env_opts, &penv)).await {
                Ok(Ok(res)) => {
                  let next_map = Arc::new(res.loaded.env.as_map().clone());
                  let ienv: HashMap<String, String> = next_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                  let prev_map = std::mem::replace(&mut *cordis_core::lock::write(&w.live_env), next_map);
                  match w.include.refresh_with_env(Arc::new(ienv)).await {
                    Ok(()) => w.env_reload.reload_all().await,
                    Err(err) => {
                      *cordis_core::lock::write(&w.live_env) = prev_map;
                      w.logger.error(vec![format!("failed to refresh config after .env reload: {err}").into()]);
                    }
                  }
                }
                Ok(Err(err)) => w.logger.error(vec![format!("failed to reload .env files: {err}").into()]),
                Err(err) => w.logger.error(vec![format!("failed to reload .env files: task failed: {err}").into()]),
              }
              true
            }
          })
          .await;
        })
      }

      pub async fn run_in_process_with_env(config: WorkerConfig, base_process_env: Option<&BTreeMap<String, String>>) -> Result<i32, StartupError> {
        let mut signals = ShutdownSignals::new().map_err(StartupError::boot)?;
        let svc = build_logger(&config)?;
        let rt = NativeRuntime::boot_with_env(&config, &svc.logger("cordis"), base_process_env).await?;
        let _ = signals.recv().await;
        rt.shutdown().await;
        Ok(0)
      }

      pub async fn run_supervised_worker(socket_path: &Path) -> Result<i32, IpcError> {
        let mut signals = ShutdownSignals::new()?;
        let mut stream = UnixStream::connect(socket_path).await?;
        let Some(IpcMessage::ConfigBootstrap(bs)) = read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE).await? else {
          return Ok(1);
        };
        let rt = match async {
          let svc = build_logger(&bs.config)?;
          NativeRuntime::boot(&bs.config, &svc.logger("worker")).await
        }
        .await
        {
          Ok(rt) => rt,
          Err(e) => {
            eprintln!("cordis worker boot error: {e}");
            return Ok(1);
          }
        };
        if let Err(err) = write_frame(&mut stream, &IpcMessage::Start(StartPayload { daemon: bs.config.daemon.clone() }), DEFAULT_MAX_FRAME_SIZE).await {
          eprintln!("cordis worker ipc error: {err}");
          rt.shutdown().await;
          return Ok(1);
        }
        let (mut rd, mut wr) = stream.into_split();
        let mut heartbeat = bs.config.daemon.heartbeat_interval_ms.filter(|&ms| ms > 0).or_else(|| bs.config.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(|ms| (ms / 3).max(1))).map(|ms| {
          let period = Duration::from_millis(ms);
          let mut iv = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
          iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
          iv
        });
        loop {
          let mut read_fut = std::pin::pin!(read_frame(&mut rd, DEFAULT_MAX_FRAME_SIZE));
          let msg = loop {
            tokio::select! {
              res = &mut read_fut => break res,
              _ = async { match heartbeat.as_mut() { Some(iv) => { iv.tick().await; } None => std::future::pending::<()>().await } } => {
                if write_frame(&mut wr, &IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: now_epoch_ms() }), DEFAULT_MAX_FRAME_SIZE).await.is_err() { rt.shutdown().await; return Ok(0); }
              }
              sig = signals.recv() => {
                let _ = write_frame(&mut wr, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None }), DEFAULT_MAX_FRAME_SIZE).await;
                rt.shutdown().await;
                return Ok(0);
              }
            }
          };
          match msg {
            Ok(Some(IpcMessage::Exit(_)) | None) => {
              rt.shutdown().await;
              return Ok(0);
            }
            Ok(_) => {}
            Err(err) => {
              eprintln!("cordis worker ipc error: {err}");
              rt.shutdown().await;
              return Ok(1);
            }
          }
        }
      }
    }

    #[cfg(feature = "runtime")]
    pub use runtime::*;
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub use runtime_worker::*;
}

#[doc(hidden)]
pub mod decl_support {
  pub mod debouncer {
    use std::collections::HashSet;
    use std::future::Future;
    use std::hash::Hash;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    pub const DEFAULT_WATCH_MAX_PENDING: usize = 256;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WatchBatch<T> {
      pub items: Vec<T>,
      pub overflowed: bool,
    }

    #[derive(Debug)]
    pub struct WatchDebouncer<T: Eq + Hash> {
      window: Duration,
      max_wait: Duration,
      max_pending: usize,
      pending: HashSet<T>,
      first_event_at: Option<Instant>,
      deadline: Option<Instant>,
      overflowed: bool,
    }
    impl<T: Eq + Hash> WatchDebouncer<T> {
      pub fn new(window: Duration) -> Self {
        Self::with_limits(window, window.saturating_mul(4), DEFAULT_WATCH_MAX_PENDING)
      }
      pub fn with_limits(window: Duration, max_wait: Duration, max_pending: usize) -> Self {
        Self { window, max_wait: max_wait.max(window), max_pending, pending: HashSet::new(), first_event_at: None, deadline: None, overflowed: false }
      }
      pub fn push(&mut self, item: T, now: Instant) {
        let first = *self.first_event_at.get_or_insert(now);
        if !self.pending.contains(&item) {
          if self.pending.len() >= self.max_pending {
            self.overflowed = true;
          } else {
            self.pending.insert(item);
          }
        }
        self.deadline = Some((now + self.window).min(first + self.max_wait));
      }
      pub(in crate::runtime) fn mark_overflow(&mut self, now: Instant) {
        let first = *self.first_event_at.get_or_insert(now);
        self.overflowed = true;
        self.deadline = Some((now + self.window).min(first + self.max_wait));
      }
      ref_getters! {
        deadline -> Option<Instant> : |s| s.deadline;
        pending_len -> usize : |s| s.pending.len();
        is_overflowed -> bool : |s| s.overflowed;
      }
      pub fn drain_ready(&mut self, now: Instant) -> Option<WatchBatch<T>> {
        if now < self.deadline? {
          return None;
        }
        (self.deadline, self.first_event_at) = (None, None);
        Some(WatchBatch { items: self.pending.drain().collect(), overflowed: std::mem::take(&mut self.overflowed) })
      }
    }

    pub async fn next_debounced_batch<T: Eq + Hash>(rx: &mut tokio::sync::mpsc::Receiver<T>, overflow: &AtomicBool, deb: &mut WatchDebouncer<T>) -> Option<WatchBatch<T>> {
      loop {
        if overflow.swap(false, Ordering::AcqRel) {
          deb.mark_overflow(Instant::now());
        }
        tokio::select! {
          biased;
          _ = async { if let Some(dl) = deb.deadline() { tokio::time::sleep_until(dl.into()).await; } else { std::future::pending::<()>().await; } } => {
            let now = Instant::now();
            if overflow.swap(false, Ordering::AcqRel) { deb.mark_overflow(now); }
            if let Some(mut batch) = deb.drain_ready(now) {
              batch.overflowed |= overflow.swap(false, Ordering::AcqRel);
              return Some(batch);
            }
          }
          maybe_item = rx.recv() => match maybe_item {
            Some(item) => {
              let now = Instant::now();
              deb.push(item, now);
              if overflow.swap(false, Ordering::AcqRel) { deb.mark_overflow(now); }
            }
            None => return None,
          }
        }
      }
    }

    pub async fn run_debounced_channel_loop<T: Eq + Hash, F: FnMut(WatchBatch<T>) -> Fut, Fut: Future<Output = bool>>(
      mut rx: tokio::sync::mpsc::Receiver<T>, overflow: Arc<AtomicBool>, mut deb: WatchDebouncer<T>, mut on_batch: F,
    ) {
      while let Some(batch) = next_debounced_batch(&mut rx, &overflow, &mut deb).await {
        if !on_batch(batch).await {
          break;
        }
      }
    }
  }

  #[cfg(feature = "template")]
  pub mod template_registry {
    use cordis_core::lock::{lock, read};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    pub enum TemplateServiceEvent {
      Added(Arc<cordis_template::TemplateService>),
      Removed(Arc<cordis_template::TemplateService>),
    }
    type Listener = Arc<dyn Fn(TemplateServiceEvent) + Send + Sync>;

    priv_structs! {
      #[derive(Default)] struct State { entries: HashMap<u64, Arc<cordis_template::TemplateService>>, listeners: HashMap<u64, Listener>, archived_ledger: cordis_integrity::IntegrityLedger }
      #[derive(Clone, Default)] pub struct TemplateServiceRegistry { state: Arc<Mutex<State>>, next_id: Arc<AtomicU64> }
    }
    impl TemplateServiceRegistry {
      pub fn new() -> Self {
        Self { state: Arc::new(Mutex::new(State::default())), next_id: Arc::new(AtomicU64::new(1)) }
      }
      #[doc(hidden)]
      pub fn identity_key(&self) -> usize {
        Arc::as_ptr(&self.state) as usize
      }
      pub fn active_services(&self) -> Vec<Arc<cordis_template::TemplateService>> {
        lock(&self.state).entries.values().cloned().collect()
      }
      pub fn register(&self, svc: Arc<cordis_template::TemplateService>) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let listeners: Vec<_> = {
          let mut st = lock(&self.state);
          st.entries.insert(id, Arc::clone(&svc));
          st.listeners.values().cloned().collect()
        };
        for cb in listeners {
          cb(TemplateServiceEvent::Added(Arc::clone(&svc)));
        }
        id
      }
      pub fn unregister(&self, id: u64) {
        let Some(svc) = lock(&self.state).entries.remove(&id) else { return };
        let archived: Vec<_> = read(&svc.cache()).ledger().iter().cloned().collect();
        let listeners: Vec<_> = {
          let mut st = lock(&self.state);
          if !st.entries.values().any(|a| Arc::ptr_eq(&a.cache(), &svc.cache())) {
            for e in archived {
              st.archived_ledger.append(e.kind, e.payload_hash);
            }
          }
          st.listeners.values().cloned().collect()
        };
        for cb in listeners {
          cb(TemplateServiceEvent::Removed(Arc::clone(&svc)));
        }
      }
      pub fn subscribe<F: Fn(TemplateServiceEvent) + Send + Sync + 'static>(&self, cb: F) -> (Vec<Arc<cordis_template::TemplateService>>, Box<dyn FnOnce() + Send>) {
        let sub_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let active = {
          let mut st = lock(&self.state);
          st.listeners.insert(sub_id, Arc::new(cb));
          st.entries.values().cloned().collect()
        };
        let state = Arc::clone(&self.state);
        (
          active,
          Box::new(move || {
            lock(&state).listeners.remove(&sub_id);
          }),
        )
      }
      pub(in crate::runtime) fn snapshot_unified_ledger(&self, root_cache: Option<Arc<std::sync::RwLock<cordis_template::TemplateCache>>>) -> Option<cordis_integrity::IntegrityLedger> {
        let (active, archived) = {
          let st = lock(&self.state);
          (st.entries.values().cloned().collect::<Vec<_>>(), st.archived_ledger.clone())
        };
        let (mut seen, mut deduped) = (std::collections::HashSet::with_capacity(active.len() + 1), Vec::with_capacity(active.len() + 1));
        for c in root_cache.into_iter().chain(active.into_iter().map(|s| s.cache())) {
          if seen.insert(Arc::as_ptr(&c) as usize) {
            deduped.push(c);
          }
        }
        if archived.is_empty() && deduped.is_empty() {
          return None;
        }
        let mut merged = cordis_integrity::IntegrityLedger::new();
        for e in archived.iter() {
          merged.append(e.kind.clone(), e.payload_hash);
        }
        for c in deduped {
          for e in read(&c).ledger().iter() {
            merged.append(e.kind.clone(), e.payload_hash);
          }
        }
        Some(merged)
      }
    }
  }

  pub mod decl {
    use cordis_spec::ConfigValue;
    struct ConfigDe<'a> {
      val: &'a ConfigValue,
      normalize_keys: bool,
      skip_null_fields: bool,
    }

    impl<'de> serde::Deserializer<'de> for ConfigDe<'_> {
      type Error = serde::de::value::Error;

      fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.val {
          ConfigValue::Null => visitor.visit_unit(),
          ConfigValue::Bool(b) => visitor.visit_bool(*b),
          ConfigValue::Int(i) => visitor.visit_i64(*i),
          ConfigValue::Float(f) if f.is_finite() => visitor.visit_f64(*f),
          ConfigValue::Float(_) => visitor.visit_unit(),
          ConfigValue::String(s) => visitor.visit_str(s),
          ConfigValue::Array(xs) => visitor.visit_seq(ConfigSeqDe { iter: xs.iter(), normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }),
          ConfigValue::Object(obj) => visitor.visit_map(ConfigMapDe { iter: obj.iter(), pending: None, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }),
        }
      }

      fn deserialize_option<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.val {
          ConfigValue::Null => visitor.visit_none(),
          ConfigValue::Float(f) if !f.is_finite() => visitor.visit_none(),
          _ => visitor.visit_some(self),
        }
      }

      fn deserialize_newtype_struct<V: serde::de::Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
      }

      fn deserialize_enum<V: serde::de::Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
        use serde::de::IntoDeserializer;
        match self.val {
          ConfigValue::String(s) => visitor.visit_enum(s.as_str().into_deserializer()),
          ConfigValue::Object(obj) => visitor.visit_enum(ConfigMapDe { iter: obj.iter(), pending: None, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }),
          _ => Err(serde::de::Error::custom("expected string or object for enum")),
        }
      }

      serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
      }
    }

    struct ConfigSeqDe<'a> {
      iter: std::slice::Iter<'a, ConfigValue>,
      normalize_keys: bool,
      skip_null_fields: bool,
    }

    impl<'de> serde::de::SeqAccess<'de> for ConfigSeqDe<'_> {
      type Error = serde::de::value::Error;

      fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
        self.iter.next().map(|v| seed.deserialize(ConfigDe { val: v, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields })).transpose()
      }
    }

    struct ConfigMapDe<'a> {
      iter: std::slice::Iter<'a, (String, ConfigValue)>,
      pending: Option<&'a ConfigValue>,
      normalize_keys: bool,
      skip_null_fields: bool,
    }

    impl<'de> serde::de::MapAccess<'de> for ConfigMapDe<'_> {
      type Error = serde::de::value::Error;

      fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
        use serde::de::IntoDeserializer;
        for (k, v) in self.iter.by_ref() {
          if self.skip_null_fields && matches!(v, ConfigValue::Null) {
            continue;
          }
          self.pending = Some(v);
          return if self.normalize_keys { seed.deserialize(normalize_key(k).into_deserializer()).map(Some) } else { seed.deserialize(k.as_str().into_deserializer()).map(Some) };
        }
        Ok(None)
      }

      fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
        let v = self.pending.take().ok_or_else(|| serde::de::Error::custom("missing map value"))?;
        seed.deserialize(ConfigDe { val: v, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields })
      }
    }

    impl<'de> serde::de::EnumAccess<'de> for ConfigMapDe<'_> {
      type Error = serde::de::value::Error;
      type Variant = Self;

      fn variant_seed<V: serde::de::DeserializeSeed<'de>>(mut self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error> {
        let val = serde::de::MapAccess::next_key_seed(&mut self, seed)?.ok_or_else(|| serde::de::Error::custom("empty enum map"))?;
        Ok((val, self))
      }
    }

    impl<'de> serde::de::VariantAccess<'de> for ConfigMapDe<'_> {
      type Error = serde::de::value::Error;

      fn unit_variant(mut self) -> Result<(), Self::Error> {
        let v = self.pending.take().ok_or_else(|| serde::de::Error::custom("missing variant value"))?;
        if matches!(v, ConfigValue::Null) { Ok(()) } else { Err(serde::de::Error::custom("expected null for unit variant")) }
      }

      fn newtype_variant_seed<T: serde::de::DeserializeSeed<'de>>(mut self, seed: T) -> Result<T::Value, Self::Error> {
        let v = self.pending.take().ok_or_else(|| serde::de::Error::custom("missing variant value"))?;
        seed.deserialize(ConfigDe { val: v, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields })
      }

      fn tuple_variant<V: serde::de::Visitor<'de>>(mut self, _len: usize, visitor: V) -> Result<V::Value, Self::Error> {
        let v = self.pending.take().ok_or_else(|| serde::de::Error::custom("missing variant value"))?;
        serde::Deserializer::deserialize_seq(ConfigDe { val: v, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }, visitor)
      }

      fn struct_variant<V: serde::de::Visitor<'de>>(mut self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
        let v = self.pending.take().ok_or_else(|| serde::de::Error::custom("missing variant value"))?;
        serde::Deserializer::deserialize_map(ConfigDe { val: v, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }, visitor)
      }
    }

    pub(in crate::runtime) fn deserialize_config_value<T: serde::de::DeserializeOwned>(v: &ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Result<T, serde::de::value::Error> {
      T::deserialize(ConfigDe { val: v, normalize_keys, skip_null_fields })
    }

    pub(in crate::runtime) fn extract_config<T: serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, serde::de::value::Error> {
      deserialize_config_value(v, true, false)
    }

    pub(in crate::runtime) fn normalize_key(k: &str) -> std::borrow::Cow<'_, str> {
      if !k.bytes().any(|b| b.is_ascii_uppercase()) {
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

    pub fn load_confined_sidecar_manifest(wasm_path: &std::path::Path, base_dir: Option<&std::path::Path>) -> Result<Option<(std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>, String> {
      use std::path::Path;
      let (canon_base, target): (std::path::PathBuf, &Path) = match base_dir {
        Some(base) => {
          let canon = std::fs::canonicalize(base).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", base.display()))?;
          let target = if !wasm_path.is_absolute() || wasm_path.starts_with(&canon) {
            wasm_path
          } else if let Ok(rel) = wasm_path.strip_prefix(base) {
            rel
          } else {
            wasm_path
          };
          (canon, target)
        }
        None => {
          let parent = parent_dir_or_dot(wasm_path);
          let canon = std::fs::canonicalize(parent).map_err(|e| format!("failed to canonicalize wasm sidecar directory {}: {e}", parent.display()))?;
          let name = wasm_path.file_name().ok_or_else(|| format!("wasm path {} has no file name", wasm_path.display()))?;
          (canon, Path::new(name))
        }
      };
      cordis_package_wasm::load_wasm_sidecar_manifest_confined(target, Some(&canon_base), MAX_MANIFEST_FILE_BYTES).map_err(|e| e.to_string())
    }

    use cordis_spec::{ObjectBuilder, SchemaType};
    use std::sync::LazyLock;

    #[derive(Clone, Copy)]
    enum F {
      Str,
      Bool,
      U0,
      U1,
      Port,
      AnyObj,
      StrArr,
      StrMap,
      StrOrArr,
      Inject,
      Enum(&'static [&'static str]),
    }

    impl F {
      fn ty(self) -> SchemaType {
        let s = || SchemaType::String { min_len: None, max_len: None, one_of: None };
        let sa = || SchemaType::Array { items: Box::new(s()), max_items: None };
        match self {
          Self::Str => s(),
          Self::Bool => SchemaType::Boolean,
          Self::U0 => SchemaType::Integer { min: Some(0), max: None },
          Self::U1 => SchemaType::Integer { min: Some(1), max: None },
          Self::Port => SchemaType::Integer { min: Some(0), max: Some(65535) },
          Self::AnyObj => SchemaType::object().lenient().build(),
          Self::StrArr => sa(),
          Self::StrMap => SchemaType::Map { values: Box::new(s()) },
          Self::StrOrArr => SchemaType::Union { variants: vec![s(), sa()] },
          Self::Inject => SchemaType::Union { variants: vec![s(), sa(), SchemaType::object().lenient().build()] },
          Self::Enum(vs) => SchemaType::String { min_len: None, max_len: None, one_of: Some(vs.iter().map(|&v| v.to_owned()).collect()) },
        }
      }
    }

    fn obj_table(mut b: ObjectBuilder, fields: &[(&str, F, bool, &str)], extra: &[(&str, F)]) -> ObjectBuilder {
      for &(k, ty, req, desc) in fields {
        b = b.field(k, ty.ty(), req);
        if !desc.is_empty() {
          b = b.with_description(desc);
        }
      }
      for &(keys, ty) in extra {
        for k in keys.split_whitespace() {
          b = b.field(k, ty.ty(), false);
        }
      }
      b
    }

    fn add_opt(mut b: ObjectBuilder, keys: &str, ty: impl Fn() -> SchemaType) -> ObjectBuilder {
      for k in keys.split_whitespace() {
        b = b.field(k, SchemaType::Optional { inner: Box::new(ty()) }, false);
      }
      b
    }

    /// Static, target-independent [`SchemaType`] for declarative `.wasm` manifest fields.
    pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
      static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
        let s = || F::Str.ty();
        let u = || SchemaType::Number { min: Some(0.0), max: None, integer: true };
        let opt = |t| SchemaType::Optional { inner: Box::new(t) };
        let limits = add_opt(
          SchemaType::object().field("max_event_hops", opt(SchemaType::Number { min: Some(0.0), max: Some(255.0), integer: true }), false),
          concat!(
            "max_memory_bytes max_payload_bytes max_stdio_line_bytes max_stdio_buffer_bytes max_subscriptions ",
            "max_provided_services maxProvidedServices max_routes_per_plugin max_head_hooks_per_plugin ", "max_active_timers min_timer_interval_ms event_queue_capacity max_concurrent_instances ",
            "max_table_elements max_instances max_tables max_memories init_fuel initial_fuel dispose_fuel epoch_deadline"
          ),
          u,
        )
        .build();
        let wasi = add_opt(
          add_opt(
            SchemaType::object().field("stdio_mode", opt(F::Enum(&["drop", "bounded_logger"]).ty()), false).field("env", opt(F::StrMap.ty()), false).field("args", opt(F::StrArr.ty()), false),
            "allow_stdout allow_stderr allow_wall_clock allow_monotonic_clock",
            || SchemaType::Boolean,
          ),
          "max_stdio_line_bytes max_stdio_buffer_bytes",
          u,
        )
        .build();
        let sig = add_opt(SchemaType::object().field("algorithm", s(), true).field("signature", s(), true), "public_key publicKey", s).build();
        let b = SchemaType::object().field("inject", opt(F::Inject.ty()), false).field("limits", opt(limits), false).field("wasi", opt(wasi), false).field("signature", opt(sig), false);
        let b = add_opt(
          b,
          "events allowed_events allowed_outbound_hosts allowedOutboundHosts allowed_env allowedEnv allowed_kv_stores allowedKvStores allowed_variables allowedVariables allowed_provides allowedProvides",
          || F::StrOrArr.ty(),
        );
        let b = add_opt(b, "max_provided_services maxProvidedServices", u);
        let b = add_opt(b, "fs_root fsRoot profile blake3 expected_blake3", s);
        add_opt(b, "config_schema configSchema", || F::AnyObj.ty()).build()
      });
      &SCHEMA
    }

    fn builtin_schemas() -> &'static [SchemaType; 5] {
      static SCHEMAS: LazyLock<[SchemaType; 5]> = LazyLock::new(|| {
        let arr_of = |t: SchemaType| SchemaType::Array { items: Box::new(t), max_items: None };
        let plugin_spec = obj_table(
          SchemaType::object().lenient(),
          &[
            ("id", F::Str, false, "Unique plugin instance identifier"),
            ("name", F::Str, true, "Built-in @cordisjs/* service name or .wasm plugin path"),
            ("disabled", F::Bool, false, "Disable this plugin entry"),
            ("config", F::AnyObj, false, "Plugin or service configuration object"),
            ("inject", F::Inject, false, "Host services injected into the plugin"),
            ("profile", F::Enum(&["minimal", "standard", "polyglot"]), false, ""),
            ("fs_root", F::Str, false, "Confined filesystem root for WASM plugin"),
            ("limits", F::AnyObj, false, "WASM resource limit overrides"),
            ("wasi", F::AnyObj, false, "WASI capability policy"),
          ],
          &[],
        )
        .build();
        let plugin_build = obj_table(
          SchemaType::object().lenient(),
          &[
            ("id", F::Str, false, ""),
            ("source", F::Str, true, "Plugin source directory"),
            ("toolchain", F::Enum(&["auto", "rust"]), false, ""),
            ("world", F::Enum(&["plugin"]), false, ""),
            ("sign_key", F::Str, false, "ML-DSA-65 signing secret key path"),
            ("output", F::Str, true, "Output .wasm artifact path"),
            ("artifact", F::Str, false, "Intermediate built .wasm artifact path"),
          ],
          &[("watch watch_ignore ignore_dirs watch_extensions build", F::StrOrArr)],
        )
        .build();
        let cordis_yml = SchemaType::object()
          .lenient()
          .field("plugins", arr_of(plugin_spec.clone()), false)
          .with_description("Plugin and service declarations")
          .field("wasm_plugins", arr_of(plugin_spec), false)
          .with_description("WASM plugin declarations")
          .field("builds", arr_of(plugin_build.clone()), false)
          .with_description("WASM plugin build targets")
          .field("plugin_builds", arr_of(plugin_build), false)
          .with_description("WASM plugin build targets")
          .build();
        let server = obj_table(
          SchemaType::object().lenient().field_with_default("host", F::Str.ty(), ConfigValue::String("127.0.0.1".into())).with_description("Bind host address"),
          &[
            ("port", F::Port, false, "Bind TCP port"),
            ("max_port", F::Port, false, "Upper port bound for fallback"),
            ("public_url", F::Str, false, "Externally visible base URL"),
            ("body_limit", F::U0, false, "Maximum request body size in bytes"),
            ("force_close_connections", F::Bool, false, "Force-close connections on shutdown"),
            ("return_503_on_closing", F::Bool, false, "Return HTTP 503 while shutting down"),
            ("workers", F::U1, false, "HTTP worker thread count"),
            ("compression", F::AnyObj, false, "Response compression settings"),
            ("request_id_header", F::Str, false, ""),
            ("security_headers", F::AnyObj, false, "HTTP security response header policy"),
            ("health", F::AnyObj, false, "Liveness and readiness probe configuration"),
            ("error_format", F::Enum(&["json", "text", "html"]), false, ""),
            ("tls", F::AnyObj, false, "TLS certificate and key configuration"),
          ],
          &[("close_timeout_ms max_payload heartbeat_interval_ms heartbeat_timeout_ms keep_alive_ms client_request_timeout_ms request_timeout_ms max_connections max_header_bytes", F::U0)],
        )
        .build();
        let http = obj_table(
          SchemaType::object().lenient(),
          &[
            ("base_url", F::Str, false, "Default base URL for outbound requests"),
            ("headers", F::StrMap, false, "Default request headers"),
            ("timeout", F::U0, false, "Total request timeout in milliseconds"),
            ("connect_timeout", F::U0, false, "TCP connect timeout in milliseconds"),
            ("redirect", F::Enum(&["follow", "error", "manual"]), false, ""),
            ("auto_decompress", F::Bool, false, ""),
            ("max_decompression_ratio", F::U1, false, ""),
            ("keep_alive", F::Bool, false, ""),
            ("proxy_agent", F::Str, false, ""),
            ("no_proxy", F::StrArr, false, ""),
            ("retry", F::AnyObj, false, "Retry policy configuration"),
            ("tls", F::AnyObj, false, "Outbound TLS configuration"),
            ("block_private_ips", F::Bool, false, "SSRF protection blocking private IP ranges"),
            ("allow_loopback", F::Bool, false, "Permit requests to loopback addresses"),
          ],
          &[("headers_timeout body_timeout max_redirects max_body_bytes max_sse_event_bytes", F::U0)],
        )
        .build();
        let env = obj_table(
          SchemaType::object().lenient(),
          &[
            ("mode", F::Str, false, "Environment mode name (e.g. development, production)"),
            ("env_dir", F::Str, false, "Directory containing .env files"),
            ("env_file_path", F::StrArr, false, "Explicit .env file paths"),
            ("env_prefix", F::StrArr, false, "Allowed environment variable prefixes"),
          ],
          &[],
        )
        .build();
        let template = obj_table(
          SchemaType::object(),
          &[
            ("max_fuel", F::U1, false, "Maximum VM execution fuel per render"),
            ("max_depth", F::U1, false, "Maximum template nesting/call depth"),
            ("max_loop_iterations", F::U1, false, "Maximum loop iterations per render"),
            ("max_allocations", F::U1, false, "Maximum heap allocations per render"),
            ("max_artifacts", F::U1, false, "Maximum compiled templates retained in cache"),
            ("max_source_bytes", F::U1, false, "Maximum template source file size in bytes"),
            ("max_scoped_per_shard", F::U1, false, "Maximum scoped compiled templates per cache shard"),
          ],
          &[],
        )
        .build();
        [cordis_yml, server, http, env, template]
      });
      &SCHEMAS
    }

    pub fn builtin_config_schema(service: Option<&str>) -> Result<(&'static SchemaType, &'static str, &'static str), String> {
      let s = builtin_schemas();
      match service {
        None => Ok((&s[0], "cordis.yml", "Cordis application configuration schema")),
        Some("@cordisjs/server" | "server") => Ok((&s[1], "@cordisjs/server", "Cordis HTTP server service configuration")),
        Some("@cordisjs/http" | "http") => Ok((&s[2], "@cordisjs/http", "Cordis HTTP client service configuration")),
        Some("@cordisjs/env" | "env") => Ok((&s[3], "@cordisjs/env", "Cordis environment service configuration")),
        Some("@cordisjs/template" | "template") => Ok((&s[4], "@cordisjs/template", "Cordis template service configuration")),
        Some("wasm-manifest" | "manifest") => Ok((decl_wasm_manifest_schema(), "wasm-manifest", "Declarative WASM plugin manifest configuration")),
        Some(other) => Err(format!("unknown service `{other}` for schema export")),
      }
    }

    use std::collections::{HashMap, HashSet};
    use std::path::{Component as PathComponent, Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use cordis_core::lock::lock;
    use cordis_core::{Component, CoreError, Inject};
    use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
    use cordis_package_wasm::wasm_policy::{is_wasm_path, strip_query_and_fragment};
    use cordis_package_wasm::{
      WasmConfigEntry, WasmConfigField, WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmConfigValue, WasmManifestLimits, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
      WasmResourceProfile, WasmSignedEnvelope, WasmWasiPolicy, parse_blake3_hex,
    };
    use url::Url;

    pub use crate::cli::env::io::MAX_MANIFEST_FILE_BYTES;
    use cordis_fs::{ConfineError, canonicalize_confined, has_traversal_or_abs, parent_dir_or_dot};

    fn herr(c: &'static str, m: impl std::fmt::Display) -> (&'static str, String) {
      (c, m.to_string())
    }
    pub(in crate::runtime) fn decl_name(decl: &ConfigValue) -> String {
      decl.get("name").and_then(ConfigValue::as_str).unwrap_or("").to_owned()
    }
    pub(in crate::runtime) fn cerr(m: impl std::fmt::Display) -> CoreError {
      CoreError::custom(m.to_string())
    }
    fn merr(s: &str, m: impl std::fmt::Display) -> CoreError {
      CoreError::custom(format!("invalid wasm manifest for `{s}`: {m}"))
    }

    // ── Declarative manifest parsing & config lowering ──────────────────────

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
      One(String),
      Many(Vec<String>),
    }

    impl StringOrVec {
      fn into_set(self) -> HashSet<String> {
        let items = match self {
          Self::One(s) => vec![s],
          Self::Many(v) => v,
        };
        items.into_iter().filter_map(|s| (!s.trim().is_empty()).then(|| s.trim().to_owned())).collect()
      }
    }

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum InjectMapVal {
      Bool(bool),
      Null,
      Other(serde::de::IgnoredAny),
    }

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum InjectSpec {
      List(StringOrVec),
      Map(HashMap<String, InjectMapVal>),
    }

    impl InjectSpec {
      fn into_set(self) -> HashSet<String> {
        match self {
          Self::List(l) => l.into_set(),
          Self::Map(m) => {
            m.into_iter().filter(|(_, v)| !matches!(v, InjectMapVal::Bool(false) | InjectMapVal::Null)).filter_map(|(k, _)| (!k.trim().is_empty()).then(|| k.trim().to_owned())).collect()
          }
        }
      }
    }

    fn parse_field_schema(v: &ConfigValue) -> Result<WasmConfigFieldSchema, String> {
      let parse_ty = |s: &str| WasmConfigFieldType::parse(s).ok_or_else(|| format!("unknown config_schema field type `{}`", s.trim().to_ascii_lowercase()));
      match v {
        ConfigValue::String(s) => Ok(WasmConfigFieldSchema::optional(parse_ty(s)?)),
        ConfigValue::Object(o) => {
          for (k, _) in o {
            if !matches!(k.as_str(), "type" | "required" | "secret" | "default") {
              return Err(format!("unknown field `{k}` in config_schema field"));
            }
          }
          let ty_str = o.get("type").and_then(ConfigValue::as_str).ok_or_else(|| "config_schema field missing string `type`".to_owned())?;
          let mut schema = match o.get("required") {
            Some(ConfigValue::Bool(true)) => WasmConfigFieldSchema::required(parse_ty(ty_str)?),
            None | Some(ConfigValue::Bool(false)) => WasmConfigFieldSchema::optional(parse_ty(ty_str)?),
            Some(_) => return Err("config_schema field `required` must be a boolean".into()),
          };
          schema.secret = match o.get("secret") {
            Some(ConfigValue::Bool(b)) => *b,
            None => false,
            Some(_) => return Err("config_schema field `secret` must be a boolean".into()),
          };
          schema.default = o.get("default").cloned();
          Ok(schema)
        }
        _ => Err("expected type string or field schema object".into()),
      }
    }

    fn parse_config_schema(v: &ConfigValue) -> Result<WasmConfigSchema, String> {
      let obj = v.as_object_ref().ok_or_else(|| "config_schema must be an object".to_owned())?;
      let mut schema = WasmConfigSchema::new();
      if let Some(fields) = obj.get("fields").and_then(ConfigValue::as_object_ref) {
        if let Some(strict) = obj.get("strict") {
          schema.strict = match strict {
            ConfigValue::Bool(b) => *b,
            _ => return Err("config_schema `strict` must be a boolean".into()),
          };
        }
        for (k, fv) in fields {
          schema.fields.insert(k.clone(), parse_field_schema(fv)?);
        }
      } else {
        for (k, entry) in obj {
          match entry {
            ConfigValue::Bool(b) if k == "strict" => schema.strict = *b,
            ConfigValue::Bool(_) => return Err(format!("config_schema field `{k}`: expected type string or field schema object")),
            other => {
              schema.fields.insert(k.clone(), parse_field_schema(other).map_err(|e| format!("config_schema field `{k}`: {e}"))?);
            }
          }
        }
      }
      Ok(schema)
    }

    priv_structs! {
      #[derive(Default, serde::Deserialize)] #[serde(default)]
      struct DeclManifestOverlay {
        inject: Option<InjectSpec>, #[serde(alias = "allowed_events")] events: Option<StringOrVec>,
        #[serde(alias = "allowedOutboundHosts")] allowed_outbound_hosts: Option<StringOrVec>,
        #[serde(alias = "allowedEnv")] allowed_env: Option<StringOrVec>,
        #[serde(alias = "allowedKvStores")] allowed_kv_stores: Option<StringOrVec>,
        #[serde(alias = "allowedVariables")] allowed_variables: Option<StringOrVec>,
        #[serde(alias = "allowedProvides")] allowed_provides: Option<StringOrVec>,
        #[serde(alias = "maxProvidedServices")] max_provided_services: Option<usize>,
        #[serde(alias = "fsRoot")] fs_root: Option<String>, profile: Option<String>,
        signature: Option<WasmSignedEnvelope>, #[serde(alias = "expected_blake3")] blake3: Option<String>,
      }
    }

    pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
      resolve_decl_wasm_manifest_with_sidecar(decl, None)
    }

    fn resolve_decl_wasm_manifest_with_sidecar(decl: &ConfigValue, sidecar: Option<(PathBuf, WasmPluginManifest)>) -> Result<WasmPluginManifest, CoreError> {
      let spec = decl_name(decl);
      let logical = decl.spec_id().map(str::trim).filter(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| {
        if is_wasm_path(&spec) {
          Path::new(strip_query_and_fragment(&spec)).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from).unwrap_or_else(|| spec.clone())
        } else {
          spec.clone()
        }
      });
      let (mut m, signed, sc_path) = match sidecar {
        Some((p, m)) => {
          let s = m.signature.is_some();
          (m, s, Some(p))
        }
        None => (WasmPluginManifest::new(logical.clone()), false, None),
      };
      let overlay: DeclManifestOverlay =
        if matches!(decl, ConfigValue::Object(_)) { deserialize_config_value(decl, false, false).map_err(|e| merr(&spec, e.to_string()))? } else { DeclManifestOverlay::default() };
      let profile = overlay.profile.map(|s| WasmResourceProfile::parse(&s).ok_or_else(|| merr(&spec, format!("unknown profile `{s}`")))).transpose()?;
      let limits: Option<WasmManifestLimits> =
        decl.get("limits").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| deserialize_config_value(v, true, true).map_err(|e| merr(&spec, e.to_string()))).transpose()?;
      let wasi: Option<WasmWasiPolicy> =
        decl.get("wasi").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| deserialize_config_value(v, false, true).map_err(|e| merr(&spec, e.to_string()))).transpose()?;
      let config_schema =
        decl.get("config_schema").or_else(|| decl.get("configSchema")).filter(|v| !matches!(v, ConfigValue::Null)).map(|v| parse_config_schema(v).map_err(|e| merr(&spec, e))).transpose()?;
      let deny = |k: &str| {
        let p = sc_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
        merr(&spec, format!("inline `{k}` cannot alter signed sidecar {p}"))
      };
      let set = |k, v: Option<HashSet<String>>, dst: &mut HashSet<String>| -> Result<(), CoreError> {
        if let Some(v) = v {
          if signed && v != *dst {
            return Err(deny(k));
          }
          if !signed {
            *dst = v;
          }
        }
        Ok(())
      };
      set("inject", overlay.inject.map(InjectSpec::into_set), &mut m.inject)?;
      if !signed && decl.get("intercept").and_then(ConfigValue::as_object).is_some_and(|o| o.iter().any(|(k, _)| k == "std:template" || k == "template")) {
        m.inject.insert("std:template".to_owned());
      }
      set("events", overlay.events.map(StringOrVec::into_set), &mut m.allowed_events)?;
      set("allowed_outbound_hosts", overlay.allowed_outbound_hosts.map(StringOrVec::into_set), &mut m.allowed_outbound_hosts)?;
      set("allowed_env", overlay.allowed_env.map(StringOrVec::into_set), &mut m.allowed_env)?;
      set("allowed_kv_stores", overlay.allowed_kv_stores.map(StringOrVec::into_set), &mut m.allowed_kv_stores)?;
      set("allowed_variables", overlay.allowed_variables.map(StringOrVec::into_set), &mut m.allowed_variables)?;
      set("allowed_provides", overlay.allowed_provides.map(StringOrVec::into_set), &mut m.allowed_provides)?;
      macro_rules! opt {
        ($k:expr, $val:expr => $dst:expr; $fill:expr) => {
          if let Some(v) = $val {
            if signed && $dst.as_ref() != Some(&v) && !($fill && $dst.is_none()) {
              return Err(deny($k));
            }
            $dst = Some(v);
          }
        };
      }
      opt!("fs_root", overlay.fs_root => m.fs_root; false);
      opt!("profile", profile => m.profile; false);
      opt!("limits", limits => m.limits; false);
      if let Some(v) = overlay.max_provided_services {
        let existing = m.limits.as_ref().and_then(|l| l.max_provided_services);
        if signed && existing != Some(v) {
          return Err(deny("max_provided_services"));
        }
        m.limits.get_or_insert_with(Default::default).max_provided_services = Some(v);
      }
      opt!("wasi", wasi => m.wasi; false);
      opt!("config_schema", config_schema => m.config_schema; false);
      opt!("signature", overlay.signature => m.signature; false);
      if let Some(raw) = overlay.blake3 {
        parse_blake3_hex(&raw).map_err(|e| merr(&spec, e))?;
        opt!("blake3", Some(raw.trim().to_ascii_lowercase()) => m.expected_blake3; true);
      }
      if m.name.trim().is_empty() {
        m.name = logical;
      }
      m.validate().map_err(|e| merr(&spec, e))?;
      Ok(m)
    }

    pub fn lower_config_value_to_entries(value: &ConfigValue) -> Result<Vec<WasmConfigEntry>, CoreError> {
      let ConfigValue::Object(entries) = value else { return Ok(Vec::new()) };
      entries
        .iter()
        .map(|(k, v)| {
          let mut nodes = Vec::new();
          let value = lower_val(v, 0, &mut nodes)?;
          Ok(WasmConfigEntry { key: k.clone(), value, nodes })
        })
        .collect()
    }

    fn lower_val(val: &ConfigValue, depth: usize, nodes: &mut Vec<WasmConfigValue>) -> Result<WasmConfigValue, CoreError> {
      if depth > 32 || nodes.len() >= 2_048 {
        return Err(CoreError::custom("WASM config exceeds depth or node limit"));
      }
      let push = |v, ns: &mut Vec<WasmConfigValue>| -> Result<u32, CoreError> {
        let lv = lower_val(v, depth + 1, ns)?;
        let idx = ns.len() as u32;
        ns.push(lv);
        Ok(idx)
      };
      match val {
        ConfigValue::Null => Ok(WasmConfigValue::Null),
        ConfigValue::Bool(b) => Ok(WasmConfigValue::Bool(*b)),
        ConfigValue::Int(i) => Ok(WasmConfigValue::Int(*i)),
        ConfigValue::Float(f) => Ok(WasmConfigValue::Float(*f)),
        ConfigValue::String(s) => Ok(WasmConfigValue::String(s.clone())),
        ConfigValue::Array(items) => Ok(WasmConfigValue::Array(items.iter().map(|it| push(it, nodes)).collect::<Result<_, _>>()?)),
        ConfigValue::Object(entries) => Ok(WasmConfigValue::Object(entries.iter().map(|(k, v)| Ok(WasmConfigField { key: k.clone(), node: push(v, nodes)? })).collect::<Result<_, CoreError>>()?)),
      }
    }

    pub fn validate_decl_wasm_config(spec: &str, cfg: Option<&ConfigValue>, schema: &WasmConfigSchema) -> Result<(), CoreError> {
      schema.validate_config_value(spec, cfg).map_err(|e| merr(spec, e))
    }

    // ── Runtime WASM plugin table & spawner ─────────────────────────────────

    pub_structs! {
      #[derive(Clone)] pub struct WasmDeclReloadContext { decl: ConfigValue, preloaded_manifest: Option<WasmPluginManifest>, decl_inject: Inject, base_dir: Option<PathBuf> }
      #[derive(Clone)] pub struct ActiveWasmPlugin { path: PathBuf, component: Component, manifest: Arc<WasmPluginManifest>, observer: WasmPluginObserver, digest: Blake3Hash, signer_key_id: Option<Blake3Hash>, reload_context: Option<WasmDeclReloadContext> }
    }

    #[derive(Default)]
    struct TableInner {
      by_path: HashMap<PathBuf, (ActiveWasmPlugin, usize)>,
      by_fiber: HashMap<u64, PathBuf>,
      ledger: IntegrityLedger,
    }

    impl TableInner {
      fn evict(&mut self, path: &Path) -> Option<ActiveWasmPlugin> {
        if let Some((_, refs)) = self.by_path.get_mut(path)
          && *refs > 1
        {
          *refs -= 1;
          return None;
        }
        let (p, _) = self.by_path.remove(path)?;
        let _ = self.ledger.append_postcard("include.wasm.unload", &(p.path.to_string_lossy().into_owned(), p.digest));
        Some(p)
      }
    }

    #[derive(Clone, Default)]
    pub struct WasmPluginTable {
      inner: Arc<Mutex<TableInner>>,
    }

    impl WasmPluginTable {
      pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        lock(&self.inner).ledger.verify()
      }
      pub(in crate::runtime) fn ledger_snapshot(&self) -> IntegrityLedger {
        lock(&self.inner).ledger.clone()
      }
      pub fn all(&self) -> Vec<ActiveWasmPlugin> {
        lock(&self.inner).by_path.values().map(|(p, _)| p.clone()).collect()
      }
      pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        if let Some((p, _)) = lock(&self.inner).by_path.get(path) {
          return Some(p.clone());
        }
        let canon = std::fs::canonicalize(path).ok()?;
        lock(&self.inner).by_path.get(&canon).map(|(p, _)| p.clone())
      }
      pub(in crate::runtime) fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
        let mut st = lock(&self.inner);
        let p = st.by_fiber.remove(&fiber_id)?;
        st.evict(&p)
      }
      pub(in crate::runtime) fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
        let mut st = lock(&self.inner);
        let path = plugin.path.clone();
        let rec = (path.to_string_lossy().into_owned(), plugin.digest, plugin.signer_key_id);
        let _ = st.ledger.append_postcard("include.wasm.load", &rec);
        if let Some(prev) = st.by_fiber.insert(fiber_id, path.clone()) {
          if prev == path
            && let Some((slot, _)) = st.by_path.get_mut(&path)
          {
            *slot = plugin;
            return;
          }
          st.evict(&prev);
        }
        st.by_path
          .entry(path)
          .and_modify(|(slot, refs)| {
            *slot = plugin.clone();
            *refs += 1;
          })
          .or_insert((plugin, 1));
      }
    }

    fn ensure_confined(path: &Path, base: &Path, label: &str) -> Result<PathBuf, String> {
      canonicalize_confined(base, path, false).map_err(|e| match e {
        ConfineError::BaseIo(io) => format!("canonicalize {}: {io}", base.display()),
        ConfineError::TargetIo(io) => format!("canonicalize `{label}`: {io}"),
        ConfineError::Escapes => format!("`{label}` escapes {}", base.display()),
      })
    }

    pub(in crate::runtime) fn resolve_confined_wasm_path(spec: &str, base_dir: Option<&Path>) -> Result<PathBuf, String> {
      let clean = strip_query_and_fragment(spec).trim();
      let Some(base) = base_dir else {
        return if clean.starts_with("file://") {
          Url::parse(clean).map_err(|e| format!("INVALID_WASM_URL: `{spec}`: {e}"))?.to_file_path().map_err(|()| format!("INVALID_WASM_URL: `{spec}`"))
        } else {
          Ok(PathBuf::from(clean))
        };
      };
      let is_file = clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:");
      let p = Path::new(clean);
      if clean.is_empty() || clean.contains('\0') || is_file || p.is_absolute() {
        return Err(format!("wasm `{spec}` must be relative to {}", base.display()));
      }
      if has_traversal_or_abs(p) {
        return Err(format!("wasm `{spec}` escapes {}", base.display()));
      }
      if !p.components().any(|c| matches!(c, PathComponent::Normal(_))) {
        return Err(format!("wasm `{spec}` has no file component"));
      }
      ensure_confined(&base.join(clean), base, spec)
    }

    type PrevalidatedWasmMap = Arc<Mutex<HashMap<(Option<String>, String), (PathBuf, WasmPluginManifest)>>>;
    type VerifiedBootWasmMap = Arc<Mutex<HashMap<PathBuf, (WasmPluginManifest, Arc<Vec<u8>>)>>>;

    priv_structs! {
      #[derive(Clone)]
      pub struct WasmSpawnerState {
        pub loader: Arc<tokio::sync::OnceCell<WasmPluginLoader>>,
        profile: WasmResourceProfile,
        pub plugins: WasmPluginTable,
        pub base_dir: Option<PathBuf>,
        pub preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>,
        pub prevalidated: PrevalidatedWasmMap,
        pub verified_boot: VerifiedBootWasmMap,
      }
    }
    impl WasmSpawnerState {
      pub fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>) -> Self {
        let cell = loader.map_or_else(tokio::sync::OnceCell::new, tokio::sync::OnceCell::from);
        Self {
          loader: Arc::new(cell),
          profile: WasmResourceProfile::Minimal,
          plugins: WasmPluginTable::default(),
          base_dir,
          preloaded_manifests,
          prevalidated: Arc::new(Mutex::new(HashMap::new())),
          verified_boot: Arc::new(Mutex::new(HashMap::new())),
        }
      }
      pub(in crate::runtime) fn with_verified_boot(self, verified: HashMap<PathBuf, (WasmPluginManifest, Arc<Vec<u8>>)>) -> Self {
        *lock(&self.verified_boot) = verified;
        self
      }
      pub async fn ensure_loader_async(&self) -> Result<WasmPluginLoader, CoreError> {
        let profile = self.profile;
        self
          .loader
          .get_or_try_init(|| async move {
            tokio::task::spawn_blocking(move || WasmPluginLoader::with_profile(profile))
              .await
              .map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?
              .map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))
          })
          .await
          .cloned()
      }
      pub fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
        if let Some(l) = self.loader.get() {
          return Ok(l.clone());
        }
        let l = WasmPluginLoader::with_profile(self.profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?;
        let _ = self.loader.set(l);
        self.loader.get().cloned().ok_or_else(|| cerr("WASM_LOADER_INIT_FAILED: loader cell empty"))
      }
    }

    #[doc(hidden)]
    pub fn resolve_wasm_manifest_for_path(
      path: &Path, name: &str, decl: &ConfigValue, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>,
    ) -> Result<WasmPluginManifest, (&'static str, String)> {
      resolve_wasm_manifest_with_sidecar_override(path, name, decl, base_dir, loader, preloaded, None)
    }

    fn resolve_wasm_manifest_with_sidecar_override(
      path: &Path, name: &str, decl: &ConfigValue, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>, verified_sidecar: Option<&WasmPluginManifest>,
    ) -> Result<WasmPluginManifest, (&'static str, String)> {
      let disk_sidecar =
        if let Some(vs) = verified_sidecar { Some((path.to_path_buf(), vs.clone())) } else { load_confined_sidecar_manifest(path, base_dir).map_err(|e| herr("INVALID_WASM_MANIFEST", e))? };
      let effective_sidecar = match (disk_sidecar, preloaded) {
        (Some((sp, sc)), Some(pm)) => {
          if sc.signature.is_some() {
            if *pm != sc {
              return Err(herr("INVALID_WASM_MANIFEST", format!("manifest for `{name}` cannot alter signed sidecar {}", sp.display())));
            }
            Some((sp, sc))
          } else {
            Some((PathBuf::from("<cli-manifest>"), pm.clone()))
          }
        }
        (Some(sc), None) => Some(sc),
        (None, Some(pm)) => Some((PathBuf::from("<cli-manifest>"), pm.clone())),
        (None, None) => None,
      };
      let manifest = resolve_decl_wasm_manifest_with_sidecar(decl, effective_sidecar).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
      if let Some(ref s) = manifest.config_schema {
        validate_decl_wasm_config(name, decl.get("config"), s).map_err(|e| herr("INVALID_WASM_CONFIG", e))?;
      }
      if let Some(l) = loader {
        let pe = |e| herr("WASM_POLICY_DENIED", e);
        l.resolve_manifest_limits(&manifest).map_err(pe)?;
        l.resolve_manifest_wasi_policy(&manifest).map_err(pe)?;
        l.resolve_manifest_fs_root(&manifest).map_err(pe)?;
      }
      Ok(manifest)
    }

    pub(in crate::runtime) fn prepare_wasm_decl(
      decl: &ConfigValue, name: &str, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
    ) -> Result<(PathBuf, WasmPluginManifest), (&'static str, String)> {
      let empty = HashMap::new();
      prepare_wasm_decl_with_verified(decl, name, base_dir, loader, preloaded_manifests, &empty)
    }

    pub(in crate::runtime) fn prepare_wasm_decl_with_verified(
      decl: &ConfigValue, name: &str, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
      verified_manifests: &HashMap<PathBuf, WasmPluginManifest>,
    ) -> Result<(PathBuf, WasmPluginManifest), (&'static str, String)> {
      let path = resolve_confined_wasm_path(name, base_dir).map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
      let preloaded = decl.spec_id().and_then(|id| preloaded_manifests.get(id));
      let verified = verified_manifests.get(&path);
      let manifest = resolve_wasm_manifest_with_sidecar_override(&path, name, decl, base_dir, loader, preloaded, verified)?;
      Ok((path, manifest))
    }

    use cordis_fs::{FsIntercept, FsPermissionSet, PathInput, resolve_path};
    use serde::Deserialize;
    #[cfg(feature = "template")]
    fn tplerr(m: impl std::fmt::Display) -> CoreError {
      CoreError::custom(format!("invalid intercept.template: {m}"))
    }
    fn fserr(m: impl std::fmt::Display) -> CoreError {
      CoreError::custom(format!("invalid intercept.fs: {m}"))
    }
    #[cfg(feature = "template")]
    use cordis_template::TemplateInterceptMeta;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum FsPermsSpec {
      Null(()),
      One(String),
      Many(Vec<String>),
    }

    impl FsPermsSpec {
      fn into_perms(self) -> Result<FsPermissionSet, CoreError> {
        let one = |tok: &str| match tok.trim().to_ascii_lowercase().as_str() {
          "read" | "r" => Ok(FsPermissionSet::READ),
          "write" | "w" => Ok(FsPermissionSet::WRITE),
          "watch" => Ok(FsPermissionSet::WATCH),
          "read_watch" | "read-watch" => Ok(FsPermissionSet::READ_WATCH),
          "rw" | "read_write" | "read-write" => Ok(FsPermissionSet::READ | FsPermissionSet::WRITE),
          "all" | "*" => Ok(FsPermissionSet::ALL),
          "none" => Ok(FsPermissionSet::NONE),
          o => Err(fserr(format!("unknown permission `{o}`"))),
        };
        match self {
          Self::Null(()) => Ok(FsPermissionSet::ALL),
          Self::One(s) => one(&s),
          Self::Many(items) => items.iter().try_fold(FsPermissionSet::NONE, |acc, s| Ok(acc | one(s)?)),
        }
      }
    }

    priv_structs! {
      #[derive(Deserialize)] struct FsRuleSpec { prefix: String, #[serde(default)] permissions: Option<FsPermsSpec> }
      #[derive(Default, Deserialize)] #[serde(default)]
      struct FsInterceptObjectSpec {
        #[serde(alias = "denyAll", alias = "deny")] deny_all: Option<bool>,
        #[serde(alias = "readOnly", alias = "read_only")] readonly: Option<bool>,
        permissions: Option<FsPermsSpec>, #[serde(alias = "baseUrl")] base_url: Option<String>,
        root: Option<String>, prefix: Option<String>, scheme: Option<String>, rules: Option<Vec<FsRuleSpec>>,
      }
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum FsInterceptSpec {
      Null(()),
      Root(String),
      Obj(FsInterceptObjectSpec),
    }

    fn norm_fs_dir(raw: &str) -> Result<Url, CoreError> {
      let t = raw.trim();
      if t.is_empty() {
        return Err(fserr("empty path"));
      }
      let mut url = resolve_path(PathInput::from(t), None).map_err(|e| fserr(format!("invalid path `{t}`: {e}")))?;
      url.set_query(None);
      url.set_fragment(None);
      if !url.path().ends_with('/') {
        let p = format!("{}/", url.path());
        url.set_path(&p);
      }
      Ok(url)
    }

    fn deny_with_base(base: Option<Url>) -> FsIntercept {
      let mut d = FsIntercept::deny_all();
      if let Some(u) = base {
        d = d.with_base_url(u);
      }
      d
    }

    pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
      let obj = match deserialize_config_value::<FsInterceptSpec>(spec, false, false).map_err(|e| fserr(e.to_string()))? {
        FsInterceptSpec::Null(()) => return Ok(FsIntercept::unrestricted()),
        FsInterceptSpec::Root(root) => {
          let url = norm_fs_dir(&root)?;
          return Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url));
        }
        FsInterceptSpec::Obj(obj) => obj,
      };
      let base_url = obj.base_url.as_deref().map(norm_fs_dir).transpose()?;
      if obj.deny_all == Some(true) {
        return Ok(deny_with_base(base_url));
      }
      let norm_pfx = |raw: &str| -> Result<String, CoreError> {
        let t = raw.trim();
        if t.is_empty() || cordis_fs::is_scheme_only(t) || t.contains("://") { Ok(t.to_owned()) } else { Ok(norm_fs_dir(t)?.as_str().to_owned()) }
      };
      let has_explicit_perms = obj.permissions.is_some() || obj.readonly == Some(true);
      let perms = match obj.permissions {
        Some(p) => p.into_perms()?,
        None if obj.readonly == Some(true) => FsPermissionSet::READ_WATCH,
        None => FsPermissionSet::ALL,
      };
      let (mut icpt, has_base) = (FsIntercept::unrestricted(), base_url.is_some());
      if let Some(url) = base_url {
        icpt = icpt.with_base_url(url);
      }
      if let Some(s) = obj.root {
        let url = norm_fs_dir(&s)?;
        icpt = icpt.with_rule(url.as_str(), perms);
        if !has_base {
          icpt = icpt.with_base_url(url);
        }
      }
      if let Some(s) = obj.prefix {
        icpt = icpt.with_rule(norm_pfx(&s)?, perms);
      }
      if let Some(s) = obj.scheme.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        icpt = icpt.with_scheme(s, perms);
      }
      let has_explicit_rules = obj.rules.is_some();
      for rule in obj.rules.unwrap_or_default() {
        icpt = icpt.with_rule(norm_pfx(&rule.prefix)?, rule.permissions.map_or(Ok(perms), FsPermsSpec::into_perms)?);
      }
      if icpt.is_unrestricted() {
        if has_explicit_rules || (has_explicit_perms && perms.is_empty()) {
          return Ok(deny_with_base(icpt.base_url().cloned()));
        }
        if has_explicit_perms {
          icpt = icpt.with_rule("", perms);
        }
      }
      Ok(icpt)
    }

    #[cfg(feature = "template")]
    pub fn parse_template_intercept(spec: &ConfigValue) -> Result<TemplateInterceptMeta, CoreError> {
      let raw = match spec {
        ConfigValue::String(ns) => ns.as_str(),
        ConfigValue::Object(obj) => {
          for (k, _) in obj {
            if !matches!(k.as_str(), "namespace" | "required") {
              return Err(tplerr(format!("unknown field `{k}`")));
            }
          }
          if let Some(req) = obj.get("required")
            && !matches!(req, ConfigValue::Bool(_) | ConfigValue::Null)
          {
            return Err(tplerr("`required` must be a boolean"));
          }
          match obj.get("namespace") {
            Some(ConfigValue::String(ns)) => ns.as_str(),
            None if obj.get("required").is_some_and(|v| !matches!(v, ConfigValue::Null)) => return Ok(TemplateInterceptMeta { namespace: None }),
            _ => return Err(tplerr("namespace must be a non-empty string")),
          }
        }
        _ => return Err(tplerr(format!("expected string or object, got {}", spec.kind()))),
      };
      let ns = raw.trim();
      if ns.is_empty() {
        return Err(tplerr("namespace must not be empty"));
      }
      if ns.contains('\0') {
        return Err(tplerr("namespace must not contain null bytes"));
      }
      if ns.contains('\\') {
        return Err(tplerr("namespace must not contain backslashes"));
      }
      let path = Path::new(ns);
      if ns.starts_with('/') || path.is_absolute() {
        return Err(tplerr("namespace must be a relative path"));
      }
      let mut has_normal = false;
      for comp in path.components() {
        match comp {
          PathComponent::CurDir => {}
          PathComponent::Normal(_) => has_normal = true,
          PathComponent::ParentDir => return Err(tplerr("namespace must not contain `..` segments")),
          PathComponent::RootDir | PathComponent::Prefix(_) => return Err(tplerr("namespace must be a relative path")),
        }
      }
      if !has_normal || ns.split('/').any(|seg| seg == "..") {
        return Err(tplerr("invalid namespace path"));
      }
      Ok(TemplateInterceptMeta { namespace: Some(ns.to_owned()) })
    }

    pub(in crate::runtime) fn walk_config_objects<'a, E>(
      v: &'a ConfigValue, extra_keys: &[&str], visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>,
    ) -> Result<(), E> {
      fn inner<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], anc_disabled: bool, visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
        match v {
          ConfigValue::Array(xs) => xs.iter().try_for_each(|i| inner(i, extra_keys, anc_disabled, visit)),
          ConfigValue::Object(es) => {
            let disabled = anc_disabled || matches!(es.get("disabled"), Some(ConfigValue::Bool(true)));
            if es.get("name").and_then(ConfigValue::as_str) == Some("@cordisjs/group")
              && let Some(sub) = es.get("config")
            {
              inner(sub, extra_keys, disabled, visit)?;
            }
            for &k in extra_keys {
              if let Some(sub) = es.get(k) {
                inner(sub, extra_keys, disabled, visit)?;
              }
            }
            visit(v, es, disabled)
          }
          _ => Ok(()),
        }
      }
      inner(v, extra_keys, false, visit)
    }

    fn profile_rank(p: cordis_package_wasm::WasmResourceProfile) -> u8 {
      match p {
        cordis_package_wasm::WasmResourceProfile::Minimal => 0,
        cordis_package_wasm::WasmResourceProfile::Standard => 1,
        cordis_package_wasm::WasmResourceProfile::Polyglot => 2,
      }
    }

    pub fn load_wasm_manifest_file(path: &Path) -> Result<WasmPluginManifest, String> {
      let b = cordis_fs::read_bounded_bytes(path, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
      let is_json = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("json"));
      let m: WasmPluginManifest = if is_json {
        serde_json::from_slice(&b).map_err(|e| format!("invalid JSON manifest {}: {e}", path.display()))?
      } else {
        cordis_package_wasm::decode_postcard(&b).map_err(|e| format!("invalid postcard manifest {}: {e}", path.display()))?
      };
      m.validate().map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
      Ok(m)
    }

    pub(in crate::runtime) struct VerifiedWasmSidecar {
      pub decl_key: Option<String>,
      pub path: PathBuf,
      pub manifest: WasmPluginManifest,
      pub bytes: Arc<Vec<u8>>,
    }

    pub(in crate::runtime) fn load_verified_sidecar(
      cfg_dir: &Path, canon_cfg_dir: Option<&Path>, raw: &str, trust_store: Option<&cordis_package_wasm::TrustStore>, max_wasm_bytes: usize,
    ) -> Option<(PathBuf, WasmPluginManifest, Arc<Vec<u8>>)> {
      let store = trust_store?;
      let canon_dir = canon_cfg_dir?;
      let wp = cordis_fs::resolve_relative_path(cfg_dir, raw);
      let (_, sidecar) = load_confined_sidecar_manifest(&wp, Some(cfg_dir)).ok().flatten()?;
      let sig = sidecar.signature.as_ref()?;
      let raw_rel = if !wp.is_absolute() {
        wp.as_path()
      } else if let Ok(r) = wp.strip_prefix(canon_dir) {
        r
      } else if let Ok(r) = wp.strip_prefix(cfg_dir) {
        r
      } else {
        return None;
      };
      let rel_wasm = cordis_fs::normalize_confined_rel_path(raw_rel)?;
      if rel_wasm.as_os_str().is_empty() {
        return None;
      }
      let anchor = cordis_fs::open_dir_nofollow(canon_dir).ok()?;
      let wasm_bytes = cordis_package_wasm::read_regular_file_relative_bounded_io(&anchor, &rel_wasm, &wp, max_wasm_bytes).ok()?;
      cordis_package_wasm::verify_wasm_envelope(store, &wasm_bytes, sig, None, Some(&sidecar)).ok()?;
      let canon_wasm = std::fs::canonicalize(canon_dir.join(&rel_wasm)).unwrap_or_else(|_| canon_dir.join(&rel_wasm));
      Some((canon_wasm, sidecar, Arc::new(wasm_bytes)))
    }

    pub(in crate::runtime) fn collect_verified_sidecars(
      wasm_plugins: &[String], cfg_dir: &Path, effective_tree: &[ConfigValue], trust_store: Option<&cordis_package_wasm::TrustStore>, max_wasm_bytes: usize,
    ) -> Vec<VerifiedWasmSidecar> {
      if trust_store.is_none() {
        return Vec::new();
      }
      let Ok(canon_cfg_dir) = std::fs::canonicalize(cfg_dir) else {
        return Vec::new();
      };
      let mut verified = Vec::new();
      for (idx, raw) in wasm_plugins.iter().enumerate() {
        if let Some((path, manifest, bytes)) = load_verified_sidecar(cfg_dir, Some(&canon_cfg_dir), raw, trust_store, max_wasm_bytes) {
          let decl_key = Path::new(raw).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(str::to_owned).or_else(|| Some(format!("cli-wasm-{idx}")));
          verified.push(VerifiedWasmSidecar { decl_key, path, manifest, bytes });
        }
      }
      for item in effective_tree {
        let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, es, disabled| -> Result<(), ()> {
          if !disabled
            && let Some(name) = es.get("name").and_then(ConfigValue::as_str)
            && cordis_package_wasm::is_wasm_path(name)
            && let Some((path, manifest, bytes)) = load_verified_sidecar(cfg_dir, Some(&canon_cfg_dir), name, trust_store, max_wasm_bytes)
          {
            let decl_key = decl
              .spec_id()
              .map(str::trim)
              .filter(|s| !s.is_empty())
              .map(str::to_owned)
              .or_else(|| Path::new(name).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(str::to_owned));
            verified.push(VerifiedWasmSidecar { decl_key, path, manifest, bytes });
          }
          Ok(())
        });
      }
      verified
    }

    pub(in crate::runtime) fn resolve_worker_wasm_profile(
      explicit: Option<cordis_package_wasm::WasmResourceProfile>, effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>,
      verified_sidecars: &[(Option<String>, WasmPluginManifest)],
    ) -> cordis_package_wasm::WasmResourceProfile {
      if let Some(p) = explicit {
        return p;
      }
      let mut highest = cordis_package_wasm::WasmResourceProfile::Minimal;
      for m in wasm_manifests.values().chain(verified_sidecars.iter().map(|(_, m)| m)) {
        if let Some(p) = m.profile
          && profile_rank(p) > profile_rank(highest)
        {
          highest = p;
        }
      }
      for item in effective_tree {
        let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |_, es, disabled| -> Result<(), ()> {
          if !disabled
            && let Some(raw) = es.get("profile").and_then(ConfigValue::as_str)
            && let Some(p) = cordis_package_wasm::WasmResourceProfile::parse(raw)
            && profile_rank(p) > profile_rank(highest)
          {
            highest = p;
          }
          Ok(())
        });
      }
      highest
    }

    priv_structs! {
      #[derive(Default)]
      struct PluginCeilingAcc { inject: HashSet<String>, events: HashSet<String>, outbound_hosts: HashSet<String>, env: HashSet<String>, kv_stores: HashSet<String>, variables: HashSet<String>, provides: HashSet<String> }
    }

    impl PluginCeilingAcc {
      fn merge_manifest(&mut self, m: &WasmPluginManifest) {
        self.inject.extend(m.inject.iter().cloned());
        self.events.extend(m.allowed_events.iter().cloned());
        self.outbound_hosts.extend(m.allowed_outbound_hosts.iter().cloned());
        self.env.extend(m.allowed_env.iter().cloned());
        self.kv_stores.extend(m.allowed_kv_stores.iter().cloned());
        self.variables.extend(m.allowed_variables.iter().cloned());
        self.provides.extend(m.allowed_provides.iter().cloned());
      }

      fn into_capability_set(mut self, env_allow: &HashSet<&str>) -> Result<cordis_package_wasm::WasmCapabilitySet, String> {
        self.env.retain(|k| env_allow.contains(k.as_str()));
        let mut caps = cordis_package_wasm::WasmCapabilitySet::deny_all()
          .with_allowed_inject(self.inject)
          .with_allowed_events(self.events)
          .with_allowed_env(self.env)
          .with_allowed_kv_stores(self.kv_stores)
          .with_allowed_variables(self.variables)
          .with_allowed_provides(self.provides);
        if !self.outbound_hosts.is_empty() {
          caps = caps.with_allowed_outbound_hosts(self.outbound_hosts).map_err(|e| e.to_string())?;
        }
        Ok(caps)
      }
    }

    pub fn resolve_worker_wasm_capabilities(
      wasm_inject: &[String], env_allow_list: &[String], effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>,
      verified_sidecars: &[(Option<String>, WasmPluginManifest)],
    ) -> Result<cordis_package_wasm::WasmCapabilityCeilingPolicy, String> {
      let cli_inject: Vec<String> = wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect();
      let env_allow: HashSet<&str> = env_allow_list.iter().map(String::as_str).map(str::trim).filter(|s| !s.is_empty()).collect();
      let mut per_plugin: HashMap<String, PluginCeilingAcc> = HashMap::new();

      let mut merge_for_key = |k: &str, m: &WasmPluginManifest, add_cli_inject: bool| {
        if !k.is_empty() {
          let entry = per_plugin.entry(k.to_owned()).or_default();
          entry.merge_manifest(m);
          if add_cli_inject && m.signature.is_none() {
            entry.inject.extend(cli_inject.iter().cloned());
          }
        }
      };
      for item in effective_tree {
        let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, _es, disabled| -> Result<(), ()> {
          if !disabled && let Ok(m) = parse_decl_wasm_manifest(decl) {
            merge_for_key(m.name.trim(), &m, true);
          }
          Ok(())
        });
      }
      for (id_key, m) in wasm_manifests {
        for k in [m.name.trim(), id_key.trim()] {
          merge_for_key(k, m, true);
        }
      }
      for (decl_key, sidecar) in verified_sidecars {
        let sidecar_name = sidecar.name.trim();
        if let Some(dk) = decl_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
          merge_for_key(dk, sidecar, false);
          if !sidecar_name.is_empty() && sidecar_name != dk {
            merge_for_key(sidecar_name, sidecar, false);
          }
        } else {
          merge_for_key(sidecar_name, sidecar, false);
        }
      }

      let mut ceilings = HashMap::with_capacity(per_plugin.len());
      for (plugin, acc) in per_plugin {
        ceilings.insert(plugin, acc.into_capability_set(&env_allow)?);
      }
      Ok(cordis_package_wasm::WasmCapabilityCeilingPolicy::per_plugin(ceilings))
    }

    pub(in crate::runtime) fn build_cli_wasm_inserts(
      wasm_plugins: &[String], wasm_manifests: &[String], wasm_inject: &[String], base_dir: &Path, cfg_dir: &Path,
    ) -> Result<(Vec<ConfigValue>, HashMap<String, WasmPluginManifest>), String> {
      let mut manifests = Vec::with_capacity(wasm_manifests.len());
      let mut manifests_by_name: HashMap<String, usize> = HashMap::with_capacity(wasm_manifests.len());
      for raw in wasm_manifests {
        let resolved = cordis_fs::resolve_relative_path(base_dir, raw);
        let manifest = load_wasm_manifest_file(&resolved)?;
        if !manifest.name.is_empty() && manifests_by_name.insert(manifest.name.clone(), manifests.len()).is_some() {
          return Err(format!("duplicate --wasm-manifest name {:?}", manifest.name));
        }
        manifests.push(manifest);
      }
      if wasm_plugins.is_empty() {
        let mut typed_manifests = HashMap::with_capacity(manifests.len());
        for (idx, mut manifest) in manifests.into_iter().enumerate() {
          let name = manifest.name.trim();
          if name.is_empty() {
            let label = wasm_manifests.get(idx).map(String::as_str).unwrap_or("<unnamed>");
            return Err(format!("unnamed --wasm-manifest {label:?} cannot match any cordis.yml plugin without a non-empty `name`"));
          }
          if !wasm_inject.is_empty() && manifest.signature.is_none() {
            manifest.inject.extend(wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned));
          }
          typed_manifests.insert(name.to_owned(), manifest);
        }
        return Ok((Vec::new(), typed_manifests));
      }
      let mut used = vec![false; manifests.len()];
      let mut matched_indices: Vec<Option<usize>> = vec![None; wasm_plugins.len()];
      for (idx, raw) in wasm_plugins.iter().enumerate() {
        let stem = Path::new(raw).file_stem().and_then(|s| s.to_str());
        if let Some(&m_idx) = stem.and_then(|st| manifests_by_name.get(st))
          && !used[m_idx]
        {
          used[m_idx] = true;
          matched_indices[idx] = Some(m_idx);
        }
      }
      if manifests.len() == wasm_plugins.len() {
        let remaining: Vec<usize> = used.iter().enumerate().filter_map(|(i, &u)| (!u).then_some(i)).collect();
        let mut rem_iter = remaining.into_iter();
        for slot in &mut matched_indices {
          if slot.is_none()
            && let Some(m_idx) = rem_iter.next()
          {
            used[m_idx] = true;
            *slot = Some(m_idx);
          }
        }
      }
      if let Some(unused_idx) = used.iter().position(|&u| !u) {
        let label = if manifests[unused_idx].name.is_empty() { wasm_manifests.get(unused_idx).map(String::as_str).unwrap_or("<unnamed>") } else { manifests[unused_idx].name.as_str() };
        return Err(format!("unmatched --wasm-manifest {label:?} does not match any --wasm plugin"));
      }
      let canon_cfg_dir = std::fs::canonicalize(cfg_dir).ok();
      let mut inserts = Vec::with_capacity(wasm_plugins.len());
      let mut typed_manifests = HashMap::new();
      for (idx, raw) in wasm_plugins.iter().enumerate() {
        let specifier = {
          let p = Path::new(raw);
          if p.is_absolute()
            && let Some(cb) = canon_cfg_dir.as_deref()
            && let Ok(cp) = cordis_fs::canonicalize_under_canon_root(cb, p, true)
            && let Ok(rel) = cp.strip_prefix(cb)
          {
            rel.to_string_lossy().replace('\\', "/")
          } else {
            raw.clone()
          }
        };
        let matched = matched_indices[idx].map(|m_idx| &manifests[m_idx]);
        let plugin_id = matched.filter(|m| !m.name.is_empty()).map_or_else(|| format!("cli-wasm-{idx}"), |m| m.name.clone());
        let mut fields: Vec<(String, ConfigValue)> = vec![("id".into(), ConfigValue::String(plugin_id.clone())), ("name".into(), ConfigValue::String(specifier))];
        let trimmed_inject = || wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty());
        let push_inject = |fields: &mut Vec<(String, ConfigValue)>, mut base: Vec<String>| {
          let mut seen: HashSet<String> = base.iter().cloned().collect();
          for svc in trimmed_inject() {
            if seen.insert(svc.to_owned()) {
              base.push(svc.to_owned());
            }
          }
          if !base.is_empty() {
            fields.push(("inject".into(), ConfigValue::Array(base.into_iter().map(ConfigValue::String).collect())));
          }
        };
        if let Some(m) = matched {
          let mut manifest = m.clone();
          if !wasm_inject.is_empty() {
            if manifest.signature.is_some() {
              let mut base: Vec<String> = manifest.inject.iter().cloned().collect();
              base.sort();
              push_inject(&mut fields, base);
            } else {
              manifest.inject.extend(trimmed_inject().map(str::to_owned));
            }
          }
          typed_manifests.insert(plugin_id, manifest);
        } else {
          push_inject(&mut fields, Vec::new());
        }
        inserts.push(ConfigValue::object(fields));
      }
      Ok((inserts, typed_manifests))
    }

    pub(in crate::runtime) fn spawn_wasm_inner_fiber(
      inner_ctx: &cordis_core::Context, decl: &ConfigValue, name: &str, decl_inject: Inject, wasm: &WasmSpawnerState,
    ) -> Result<cordis_core::Fiber, CoreError> {
      use cordis_core::{EffectOutput, FiberOptions};
      use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmPluginAbiVersion, WasmPluginConfig, WasmSource};
      let loader = wasm.loader()?;
      let (path, manifest) = match lock(&wasm.prevalidated).remove(&(decl.spec_id().map(str::to_owned), name.to_owned())) {
        Some(pre) => pre,
        None => prepare_wasm_decl(decl, name, wasm.base_dir.as_deref(), Some(&loader), &wasm.preloaded_manifests).map_err(|(c, m)| cerr(format!("{c}: {m}")))?,
      };
      let pre_verified_bytes = (!manifest.name.trim().is_empty()).then(|| lock(&wasm.verified_boot).get(&path).map(|(_, b)| Arc::clone(b))).flatten();
      let manifest = Arc::new(manifest);
      let preloaded_manifest = decl.spec_id().and_then(|id| wasm.preloaded_manifests.get(id)).cloned();
      let inject = crate::runtime::include::merge_component_inject(&loader.resolve_manifest_inject(&manifest), decl_inject.clone());
      let shared = Arc::new((path, manifest, loader, wasm.plugins.clone(), inject.clone(), preloaded_manifest, decl_inject, wasm.base_dir.clone(), pre_verified_bytes));
      let wrapper = Component::from_executor(Arc::new(move |ctx, raw_cfg| {
        let shared = Arc::clone(&shared);
        Box::pin(async move {
          let (path, manifest, loader, table, child_inject, preloaded_manifest, decl_inject, base_dir, pre_verified_bytes) = &*shared;
          let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| cerr("wasm config mismatch"))?;
          if matches!(cur.get("disabled"), Some(ConfigValue::Bool(true))) {
            return Ok(EffectOutput::None);
          }
          let source = match pre_verified_bytes {
            Some(bytes) => WasmSource::Bytes { name: manifest.name.clone(), bytes: (**bytes).clone() },
            None => WasmSource::File(path.clone()),
          };
          let compiled = loader
            .compile(source, CompileOptions { manifest: Some((**manifest).clone()), ..Default::default() })
            .await
            .map_err(|e| cerr(format!("WASM_COMPILE_FAILED: {e}")))?
            .ok_or_else(|| cerr("WASM_COMPILE_FAILED: unexpected cache skip"))?;
          let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());
          let wasm_cfg = match (compiled.abi_version(), cur.get("config")) {
            (WasmPluginAbiVersion::V1_0_0, Some(v)) => WasmPluginConfig::from_entries(&lower_config_value_to_entries(v)?).map_err(|e| cerr(format!("WASM_CONFIG_ENCODE_FAILED: {e}")))?,
            _ => WasmPluginConfig::empty(),
          };
          let observer = WasmPluginObserver::new();
          let component = loader
            .into_component(compiled, ComponentOptions { manifest: Some((**manifest).clone()), observer: Some(observer.clone()), ..Default::default() })
            .map_err(|e| cerr(format!("WASM_POLICY_DENIED: {e}")))?
            .with_inject(child_inject.clone());
          let child = ctx.use_component_with(component.clone(), Arc::new(wasm_cfg), FiberOptions::default())?;
          child.await_active().await?;
          let fid = ctx.fiber().id();
          let reload_context = Some(WasmDeclReloadContext { decl: (*cur).clone(), preloaded_manifest: preloaded_manifest.clone(), decl_inject: decl_inject.clone(), base_dir: base_dir.clone() });
          table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), component, manifest: Arc::clone(manifest), observer, digest, signer_key_id, reload_context });
          let tbl = table.clone();
          Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move {
              let _ = child.dispose().await;
              let _ = tbl.remove_by_fiber(fid);
              Ok(())
            })
          }))
        })
      }))
      .with_name(format!("wasm:{name}"))
      .with_inject(inject);
      inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), FiberOptions::default())
    }
  }

  pub mod build_types {
    use std::fmt;
    use std::path::{Path, PathBuf};

    use cordis_fs::{ensure_parent, non_empty_parent, parent_dir_or_dot, read_bounded_bytes, read_bounded_bytes_async};
    use cordis_integrity::{ML_DSA_65_SECRET_KEY_LEN, MlDsa65SecretKey, Zeroizing};
    use serde::{Deserialize, Serialize};

    use super::decl::load_confined_sidecar_manifest;
    use cordis_package_wasm::{decode_postcard, find_forbidden_native_extension, is_wasm_path};

    pub const DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2";
    pub const DEFAULT_WIT_WORLD: &str = "plugin";
    pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin"];
    pub const SECRET_KEY_FILE_VERSION: u16 = 1;
    #[cfg(feature = "builder")]
    pub use crate::cli::env::io::MAX_CONFIG_FILE_BYTES;
    pub use crate::cli::env::io::{MAX_KEY_FILE_BYTES, MAX_WASM_FILE_BYTES};
    pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] =
      &["target", ".git", ".hg", ".svn", "dist", "build", "out", "gen", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache"];

    pub_structs! {
      #[derive(Serialize, Deserialize)] pub struct SecretKeyFileEnvelope { version: u16, secret_key_bytes: Zeroizing<Vec<u8>> }
      #[derive(Debug, Clone, PartialEq, Eq)] pub struct PluginPolicyError { path: String, reason: String }
      #[derive(Debug, Clone, PartialEq, Eq)] pub struct BuildRunOptions { target: String, world: Option<String>, release: bool, jobs: Option<usize>, sign_key: Option<String> }
      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
      pub struct PluginBuildConfig {
        #[serde(default)] id: Option<String>, source: String, #[serde(default)] toolchain: Option<PluginToolchain>, #[serde(default)] world: Option<String>,
        #[serde(default)] sign_key: Option<String>, #[serde(default, deserialize_with = "de_str_or_vec")] watch: Vec<String>,
        #[serde(default, deserialize_with = "de_str_or_vec")] watch_ignore: Vec<String>, #[serde(default, deserialize_with = "de_str_or_vec")] ignore_dirs: Vec<String>,
        #[serde(default, deserialize_with = "de_str_or_vec")] watch_extensions: Vec<String>, #[serde(default, deserialize_with = "de_str_or_vec")] build: Vec<String>,
        #[serde(alias = "name")] output: String, #[serde(default)] artifact: Option<String>,
      }
    }
    impl_err!(PluginPolicyError, |s, f| write!(f, "plugin policy violation for {:?}: {}", s.path, s.reason));
    impl Default for BuildRunOptions {
      fn default() -> Self {
        Self { target: DEFAULT_WASM_BUILD_TARGET.into(), world: None, release: false, jobs: None, sign_key: None }
      }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum PluginToolchain {
      Auto,
      Rust,
    }

    impl PluginToolchain {
      pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
          "auto" => Ok(Self::Auto),
          "rust" | "rs" | "cargo" => Ok(Self::Rust),
          o => Err(format!(
            "unsupported plugin toolchain \"{o}\" (built-in presets: auto, rust; \
           for other languages, configure an explicit `build: [...]` command in cordis.yml)"
          )),
        }
      }
      pub const fn as_str(self) -> &'static str {
        match self {
          Self::Auto => "auto",
          Self::Rust => "rust",
        }
      }
    }
    impl fmt::Display for PluginToolchain {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
      }
    }
    pub fn validate_wit_world(raw: &str) -> Result<&'static str, String> {
      match raw.trim() {
        "plugin" => Ok("plugin"),
        o => Err(format!("unsupported WIT world \"{o}\" (expected: {})", SUPPORTED_WIT_WORLDS.join(", "))),
      }
    }
    pub fn validate_wasm_plugin_path(path: &str) -> Result<(), PluginPolicyError> {
      let t = path.trim();
      let perr = |r: String| PluginPolicyError { path: path.into(), reason: r };
      if t.is_empty() {
        Err(perr("plugin path cannot be empty".into()))
      } else if let Some(ext) = find_forbidden_native_extension(t) {
        Err(perr(format!("native plugin/addon ({ext}) is forbidden; only .wasm plugins are allowed")))
      } else if !is_wasm_path(t) {
        Err(perr("only .wasm plugin modules are supported".into()))
      } else {
        Ok(())
      }
    }
    fn de_str_or_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
      #[derive(Deserialize)]
      #[serde(untagged)]
      enum OneOrMany {
        One(String),
        Many(Vec<String>),
        Null,
      }
      Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => vec![s],
        OneOrMany::Many(v) => v,
        OneOrMany::Null => Vec::new(),
      })
    }
    impl PluginBuildConfig {
      pub fn validate(&self) -> Result<(), PluginPolicyError> {
        let perr = |r: &str| PluginPolicyError { path: self.output.clone(), reason: r.into() };
        if self.source.trim().is_empty() {
          return Err(perr("plugin build `source` path cannot be empty"));
        }
        validate_wasm_plugin_path(&self.output)?;
        if let Some(ref a) = self.artifact {
          validate_wasm_plugin_path(a)?;
        }
        if let Some(ref w) = self.world {
          validate_wit_world(w).map_err(|r| perr(&r))?;
        }
        if self.sign_key.as_deref().is_some_and(|s| s.trim().is_empty()) {
          return Err(perr("plugin build `sign_key` path cannot be empty"));
        }
        if self.build.first().is_some_and(|p| p.trim().is_empty()) {
          return Err(perr("plugin build command program (argv[0]) cannot be empty"));
        }
        Ok(())
      }
    }
    pub fn resolve_wasm_signing_plugin_name(wasm_path: &Path, explicit_override: Option<&str>, explicit_id: Option<&str>) -> Option<String> {
      explicit_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| load_confined_sidecar_manifest(wasm_path, None).ok().flatten().map(|(_, m)| m.name).filter(|s| !s.trim().is_empty()))
        .or_else(|| explicit_id.map(str::trim).filter(|s| !s.is_empty()).map(String::from))
        .or_else(|| wasm_path.file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from))
    }
    pub fn validate_secret_key_permissions(path: &Path) -> Result<(), String> {
      #[cfg(unix)]
      {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|e| format!("inspect secret key {}: {e}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
          return Err(format!("refusing to load secret key {} with overly permissive mode {:04o} (must not be group/world-accessible; run `chmod 600`)", path.display(), mode));
        }
      }
      #[cfg(not(unix))]
      let _ = path;
      Ok(())
    }
    pub(in crate::runtime) fn decode_secret_key(b: &Zeroizing<Vec<u8>>, p: &Path) -> Result<MlDsa65SecretKey, String> {
      if b.len() == ML_DSA_65_SECRET_KEY_LEN {
        return MlDsa65SecretKey::try_from_slice(b).map_err(|e| format!("invalid raw secret key: {e}"));
      }
      let env: SecretKeyFileEnvelope = decode_postcard(b).map_err(|e| format!("invalid secret key envelope: {e}"))?;
      if env.version != SECRET_KEY_FILE_VERSION {
        return Err(format!("unsupported secret key version {} in {}", env.version, p.display()));
      }
      MlDsa65SecretKey::try_from_slice(&env.secret_key_bytes).map_err(|e| format!("invalid secret key: {e}"))
    }
    pub fn load_secret_key(p: &Path) -> Result<MlDsa65SecretKey, String> {
      decode_secret_key(&Zeroizing::new(read_bounded_bytes(p, MAX_KEY_FILE_BYTES).map_err(|e| format!("read secret key: {e}"))?), p)
    }
    pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
      let raw = read_bounded_bytes_async(p, MAX_KEY_FILE_BYTES).await.map_err(|e| format!("read secret key: {e}"))?;
      decode_secret_key(&Zeroizing::new(raw), p)
    }
    fn random_temp_sibling(p: &Path) -> std::result::Result<PathBuf, String> {
      let mut r = [0u8; 16];
      getrandom::fill(&mut r).map_err(|e| format!("CSPRNG failed: {e}"))?;
      let hex = cordis_integrity::codec::encode_hex_lower(&r);
      let name = format!(".{}.tmp.{hex}", p.file_name().and_then(|n| n.to_str()).unwrap_or("key"));
      Ok(non_empty_parent(p).map_or_else(|| PathBuf::from(&name), |d| d.join(&name)))
    }
    fn create_and_write_file(p: &Path, b: &[u8], mode: u32, lbl: &str) -> std::result::Result<(), String> {
      use std::io::Write;
      let parent = parent_dir_or_dot(p);
      let canon_parent = std::fs::canonicalize(parent).map_err(|e| format!("create {lbl}: {e}"))?;
      let name = p.file_name().ok_or_else(|| format!("create {lbl}: path {} has no file name", p.display()))?;
      let mut f = cordis_fs::open_file_nofollow_in(&canon_parent, Path::new(name), cordis_fs::SafeOpenOptions::write_create_new().with_mode(mode)).map_err(|e| format!("create {lbl}: {e}"))?;
      if let Err(e) = f.write_all(b).and_then(|()| f.flush()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(p);
        return Err(format!("write {lbl}: {e}"));
      }
      Ok(())
    }
    pub(in crate::runtime) fn write_file_atomic_with_mode(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> std::result::Result<(), String> {
      use std::io::ErrorKind;
      ensure_parent(p)?;
      match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => return Err(format!("refusing to overwrite symlink {lbl} {}", p.display())),
        Ok(m) if m.is_dir() => return Err(format!("refusing to overwrite directory {lbl} {}", p.display())),
        Ok(_) if !force => return Err(format!("refusing to overwrite existing {lbl} {} without --force", p.display())),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("inspect {lbl}: {e}")),
      }
      let tmp = random_temp_sibling(p)?;
      create_and_write_file(&tmp, b, mode, "temp key")?;
      std::fs::rename(&tmp, p).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("replace {lbl}: {e}")
      })
    }
    pub fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> std::result::Result<(), String> {
      write_file_atomic_with_mode(p, b, 0o644, lbl, true)
    }
    pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<cordis_package_wasm::TrustStore, String> {
      let mut store = cordis_package_wasm::TrustStore::new();
      for raw in paths {
        let res = match base {
          Some(b) => cordis_fs::resolve_relative_path(b, raw),
          None => PathBuf::from(raw),
        };
        store.extend_from(cordis_package_wasm::TrustStore::load_from_path(&res).map_err(|e| format!("load trust key: {e}"))?);
      }
      Ok(store)
    }
  }
}

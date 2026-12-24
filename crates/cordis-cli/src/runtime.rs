//! Cordis CLI runtime: configuration types, YAML/overlay/include loader,
//! diagnostics & integrity commands, built-in service registry, debouncer, and worker/supervisor.

macro_rules! pub_structs {
  ($($(#[$m:meta])* pub struct $name:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? })*) => {
    $($(#[$m])* pub struct $name { $($(#[$fm])* pub $f: $t),* })*
  };
}

macro_rules! impl_err {
  ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
    impl std::fmt::Display for $ty {
      fn fmt(&self, $f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let $s = self;
        $body
      }
    }
    impl std::error::Error for $ty {}
  };
}

macro_rules! ref_getters {
  ($($(#[$m:meta])* $fn:ident -> $ty:ty : |$s:ident| $body:expr);* $(;)?) => {
    $($(#[$m])* pub fn $fn(&self) -> $ty { let $s = self; $body })*
  };
}

pub mod config {
  use std::fmt;

  use cordis_package_wasm::WasmResourceProfile;
  use cordis_spec::ConfigValue;
  use serde::ser::{SerializeMap, SerializeSeq, Serializer};
  use serde::{Deserialize, Serialize};

  pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] =
    &["target", ".git", ".hg", ".svn", "dist", "build", "out", "gen", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache"];
  pub const EXIT_CODE_RELOAD: i32 = 51;
  pub const EXIT_CODE_FATAL: i32 = 52;
  pub const DEFAULT_CONFIG_PATH: &str = "./cordis.yml";
  pub const DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2";
  pub const DEFAULT_DEV_DEBOUNCE_MS: u64 = 150;
  pub const DEFAULT_DEV_HMR_PORT: u16 = 0;
  pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin"];
  pub const DEFAULT_SECRET_KEY_PATH: &str = "./cordis.ml-dsa-65.sk";
  pub const DEFAULT_PUBLIC_KEY_PATH: &str = "./cordis.ml-dsa-65.pk";
  #[cfg(not(target_arch = "wasm32"))]
  pub use crate::decl::build_types::validate_secret_key_permissions;
  pub use crate::decl::build_types::{BuildRunOptions, PluginBuildConfig, PluginPolicyError, PluginToolchain, validate_wasm_plugin_path, validate_wit_world};
  pub(super) use crate::decl::decl::{extract_config, normalize_key, walk_config_objects};
  pub use crate::decl::decl::{load_confined_sidecar_manifest, load_wasm_manifest_file};
  pub use cordis_fs::env::{DEFAULT_ENV_PREFIX, EnvLoadOptions};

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
    pub fn validate_plugins(&self) -> Result<(), PluginPolicyError> {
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
  pub fn disabled_optional_features() -> Vec<&'static str> {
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

    pub use crate::decl::config_env::{
      DEFAULT_ENV_SEPARATOR, DiffLeaf, InterpolationIssue, MAX_INTERPOLATION_DEPTH, OriginMap, OriginTrack, apply_cli_overrides_to_items, bind_prefixed_env, coerce_env_scalar, collect_diff_leaves,
      find_decl_pos_path_mode, interpolate_env, interpolate_env_items, interpolate_env_with, interpolate_walk, lookup_config_key, lookup_config_key_with_paths, merge_objects_tracked,
      record_leaf_origins, set_nested_value,
    };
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

    pub fn resolve_core_scalar(s: &str) -> ConfigValue {
      match s {
        "" | "~" | "null" | "Null" | "NULL" => ConfigValue::Null,
        "true" | "True" | "TRUE" => ConfigValue::Bool(true),
        "false" | "False" | "FALSE" => ConfigValue::Bool(false),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => ConfigValue::Float(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" => ConfigValue::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => ConfigValue::Float(f64::NAN),
        _ => {
          if let Some(v) = s.strip_prefix("0x").and_then(|h| i64::from_str_radix(h, 16).ok()).or_else(|| s.strip_prefix("0o").and_then(|o| i64::from_str_radix(o, 8).ok())).or_else(|| s.parse().ok()) {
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
    pub fn format_yaml_errors(file: &str, errs: &[YamlError]) -> String {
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
      use std::collections::{BTreeMap, HashMap};
      use std::path::Path;

      use super::*;
      use crate::cli::env::EnvValueSource;
      use crate::cli::env::loader::CliEnvResult;
      use crate::runtime::config::parse_cli_config_value;

      pub struct ResolvedConfig {
        pub value: ConfigValue,
        pub mode: String,
        pub file_origins: OriginMap,
        pub env_origins: OriginMap,
      }

      pub fn lookup_winning_file<'a>(file_origins: &'a OriginMap, pos_path: &[PathSegment]) -> &'a str {
        file_origins.get(pos_path).map_or("base", String::as_str)
      }
      pub fn env_origins_for_path<'a>(env_origins: &'a OriginMap, pos_path: &[PathSegment]) -> Option<&'a str> {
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
        for (canonical, var_name) in bind_prefixed_env(items, env_map, prefix, DEFAULT_ENV_SEPARATOR) {
          let src = sources.get(&var_name).map_or_else(|| "process.env".to_owned(), format_env_source);
          let (mut pos_path, rest) =
            canonical.split_once('.').and_then(|(id, r)| find_decl_pos_path_mode(items, id, root_prefix, true).map(|p| (p, r))).unwrap_or_else(|| (root_prefix.to_vec(), canonical.as_str()));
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
    pub use sync_resolver::{ResolvedConfig, env_origins_for_path, lookup_winning_file, resolve_config_sync};
  }

  use std::any::Any;
  use std::collections::{HashMap, HashSet};
  use std::fmt;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::sync::{Arc, Mutex};

  use cordis_core::lock::lock;
  use cordis_core::{AggregateError, Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, Inject, RealmId, Service};
  use cordis_fs::{Fs, FsError, FsErrorCode, PathInput, WatchFilter, WatchOptions, Watcher};
  use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger, blake3_hash};
  #[cfg(all(feature = "template", not(target_arch = "wasm32")))]
  use cordis_template::TEMPLATE_SERVICE_NAME;
  use futures_util::future::join_all;
  use serde::{Deserialize, Serialize};
  use url::Url;

  #[cfg(not(all(feature = "template", not(target_arch = "wasm32"))))]
  const TEMPLATE_SERVICE_NAME: &str = "std:template";

  pub const GROUP_NAME: &str = "@cordisjs/group";

  pub fn group_members(value: &ConfigValue) -> Option<&[ConfigValue]> {
    (value.spec_name() == Some(GROUP_NAME)).then(|| value.get("config")?.as_array()).flatten()
  }

  pub fn group_members_mut(value: &mut ConfigValue) -> Option<&mut Vec<ConfigValue>> {
    (value.spec_name() == Some(GROUP_NAME)).then(|| value.get_mut("config")?.as_array_mut()).flatten()
  }

  pub use cordis_package_wasm::wasm_policy::is_forbidden_native_extension as is_native_dynamic_library;
  pub use cordis_spec::value::{ConfigValue, PathSegment};
  pub use parse::{
    DEFAULT_ENV_SEPARATOR, InterpolationIssue, MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_INTERPOLATION_DEPTH, PatchOptions, YamlError, apply_patches, bind_cli_overrides, bind_prefixed_env,
    coerce_env_scalar, interpolate_env, interpolate_env_with, lookup_config_key, lookup_config_key_with_paths, overlay_layers_to_patches, parse_overlay_yaml, parse_yaml, resolve_core_scalar,
    resolve_overlay_paths, validate_mode_name,
  };
  #[cfg(not(target_arch = "wasm32"))]
  pub use parse::{DiffLeaf, ResolvedConfig, collect_diff_leaves, env_origins_for_path, format_yaml_errors, lookup_winning_file, resolve_config_sync};
  pub use wasm::decl_wasm_manifest_schema;
  #[cfg(not(target_arch = "wasm32"))]
  pub use wasm::{WasmPluginTable, lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config};

  use cordis_package_wasm::wasm_policy::is_wasm_path;
  use parse::{interpolate_env_items, parse_top_level_array};
  #[cfg(not(target_arch = "wasm32"))]
  use wasm::{WasmSpawnerState, prevalidate_wasm_actions_async, spawn_wasm_inner_fiber, validate_wasm_actions_sync};

  // ── Errors & diagnostics ────────────────────────────────────────────────────

  pub use crate::decl::config_env::SourceLocation;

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

  #[derive(Default)]
  struct GroupState {
    config: Vec<ConfigValue>,
    config_index: HashMap<String, usize>,
    children: HashMap<String, Fiber>,
    disposed: bool,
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

    pub fn apply_actions_with_config(&self, actions: &[GroupAction], next_config: Vec<ConfigValue>) -> Result<(), CoreError> {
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

  fn cerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(m.to_string())
  }
  fn is_decl_disabled(d: &ConfigValue) -> bool {
    matches!(d.get("disabled"), Some(ConfigValue::Bool(true)))
  }
  fn decl_name(d: &ConfigValue) -> String {
    d.get("name").and_then(ConfigValue::as_str).unwrap_or_default().to_owned()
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

  pub use crate::decl::decl::parse_fs_intercept;
  #[cfg(feature = "template")]
  pub use crate::decl::decl::parse_template_intercept;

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
    if is_native_dynamic_library(&name) {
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

  #[derive(Debug, Clone)]
  pub struct IncludeConfig {
    pub path: String,
    pub mode: Option<String>,
    pub initial: Option<Vec<ConfigValue>>,
    pub patches: Vec<PatchOptions>,
    pub watch: bool,
    pub env: Option<Arc<HashMap<String, String>>>,
    pub env_prefix: Option<String>,
    pub env_separator: String,
    pub cli_overrides: Vec<(String, String)>,
    #[cfg(not(target_arch = "wasm32"))]
    pub wasm_manifests: HashMap<String, cordis_package_wasm::WasmPluginManifest>,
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

  struct WatchGuard {
    watcher: Arc<Watcher>,
    unsub: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(not(target_arch = "wasm32"))]
    task: Option<tokio::task::JoinHandle<()>>,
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

  struct IncludeInner {
    group: Group,
    components: ComponentMap,
    #[cfg(not(target_arch = "wasm32"))]
    wasm: WasmSpawnerState,
    effective_tree: Vec<ConfigValue>,
    programmatic_patches: Vec<PatchOptions>,
    patches_dirty: bool,
    env: Arc<HashMap<String, String>>,
    env_prefix: Option<String>,
    env_separator: String,
    cli_overrides: Vec<(String, String)>,
    env_dirty: bool,
    revision: u64,
    cached_digest: Option<Blake3Hash>,
    ledger: IntegrityLedger,
    watch: Option<WatchGuard>,
    disposed: bool,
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
      self.cached_digest = Some(digest);
      self.env_dirty = false;
      self.patches_dirty = false;
      let _ = self.ledger.append_postcard("include.read", &(url, digest));
      Ok(())
    }

    fn reconcile_locked(&mut self, base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>]) -> Result<(), IncludeError> {
      let next = resolve_effective_tree(base_items, overlay_layers, &self.programmatic_patches, self.env.as_ref(), self.env_prefix.as_deref(), &self.env_separator, &self.cli_overrides)?;
      let staged = validate_and_diff(&self.effective_tree, next, &self.components)?;
      #[cfg(not(target_arch = "wasm32"))]
      validate_wasm_actions_sync(&staged.actions, self.wasm.base_dir.as_deref(), lock(&self.wasm.loader).as_ref(), &self.components, &self.wasm.preloaded_manifests)?;
      self.commit_staged(staged)
    }
  }

  struct IncludeState {
    fs: Fs,
    url: Url,
    overlay_urls: [Option<Url>; 3],
    dirty_read: AtomicBool,
    #[cfg(not(target_arch = "wasm32"))]
    watch_notify: Arc<tokio::sync::Notify>,
    #[cfg(not(target_arch = "wasm32"))]
    flush_lock: tokio::sync::Mutex<()>,
    inner: Mutex<IncludeInner>,
  }

  #[derive(Clone)]
  pub struct Include {
    state: Arc<IncludeState>,
  }

  impl Include {
    pub async fn start(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap) -> Result<Self, IncludeError> {
      Self::start_internal(
        ctx, fs, config, components, #[cfg(not(target_arch = "wasm32"))]
        None, #[cfg(not(target_arch = "wasm32"))]
        None,
      )
      .await
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub async fn start_with_wasm_loader(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader) -> Result<Self, IncludeError> {
      Self::start_internal(ctx, fs, config, components, Some(wasm_loader), None).await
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
    ) -> Result<Self, IncludeError> {
      Self::start_internal(ctx, fs, config, components, Some(wasm_loader), Some(preloaded)).await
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
        let wasm = WasmSpawnerState::new(loader, base_dir, Arc::new(config.wasm_manifests));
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
        include.setup_watch()?;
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

    async fn read_or_initial(&self, initial: Option<Vec<ConfigValue>>) -> Result<(), IncludeError> {
      match self.read_and_reconcile().await {
        Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match initial {
          Some(decls) => lock(&self.state.inner).reconcile_locked(&decls, &[]),
          None => Err(IncludeError::NotFound(self.state.url.as_str().to_owned())),
        },
        res => res,
      }
    }

    fn setup_watch(&self) -> Result<(), IncludeError> {
      let st = &self.state;
      let names: HashSet<String> = self.watched_urls().into_iter().filter_map(|u| u.path().rsplit('/').next().filter(|s| !s.is_empty()).map(str::to_owned)).collect();
      let dir = st.url.join("./").unwrap_or_else(|_| st.url.clone());
      let filter = WatchFilter::Predicate(Arc::new(move |rel, d| !d && names.contains(rel)));
      let watcher = st.fs.watch_with(PathInput::from(dir), WatchOptions { filter: Some(filter), debounce_ms: Some(25) })?;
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
      let (components, base_dir, loader, manifests) = {
        let i = lock(&st.inner);
        (i.components.clone(), i.wasm.base_dir.clone(), lock(&i.wasm.loader).clone(), Arc::clone(&i.wasm.preloaded_manifests))
      };
      let staged = validate_and_diff(&[], pre.effective_tree, &components)?;
      prevalidate_wasm_actions_async(staged.actions.clone(), base_dir, loader, components, manifests).await?;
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
      let (revision, staged, components, wasm_ctx) = {
        let i = lock(&st.inner);
        if i.disposed {
          return Ok(());
        }
        let next = resolve_effective_tree(&base_items, &overlay_layers, &i.programmatic_patches, i.env.as_ref(), i.env_prefix.as_deref(), &i.env_separator, &i.cli_overrides)?;
        let staged = validate_and_diff(&i.effective_tree, next, &i.components)?;
        #[cfg(not(target_arch = "wasm32"))]
        let w = (i.wasm.base_dir.clone(), lock(&i.wasm.loader).clone(), Arc::clone(&i.wasm.preloaded_manifests));
        #[cfg(target_arch = "wasm32")]
        let w = ();
        (i.revision, staged, i.components.clone(), w)
      };
      #[cfg(not(target_arch = "wasm32"))]
      prevalidate_wasm_actions_async(staged.actions.clone(), wasm_ctx.0, wasm_ctx.1, components, wasm_ctx.2).await?;
      #[cfg(target_arch = "wasm32")]
      let _ = (components, wasm_ctx);
      let mut inner = lock(&st.inner);
      if inner.disposed {
        return Ok(());
      }
      if inner.revision != revision {
        inner.reconcile_locked(&base_items, &overlay_layers)?;
        inner.cached_digest = Some(digest);
        inner.env_dirty = false;
        inner.patches_dirty = false;
        let _ = inner.ledger.append_postcard("include.read", &(st.url.as_str(), digest));
      } else {
        inner.finish_commit(staged, st.url.as_str(), digest)?;
      }
      Ok(())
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
    pub use crate::decl::decl::decl_wasm_manifest_schema;
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::decl::decl::{
      WasmPluginTable, WasmSpawnerState, lower_config_value_to_entries, parse_decl_wasm_manifest, prepare_wasm_decl as prepare_decl_raw, spawn_wasm_inner_fiber, validate_decl_wasm_config,
    };
    #[cfg(not(target_arch = "wasm32"))]
    use std::{
      collections::HashMap,
      path::{Path, PathBuf},
      sync::Arc,
    };
    #[cfg(not(target_arch = "wasm32"))]
    use {
      crate::runtime::include::{ComponentMap, GROUP_NAME, GroupAction, HostError, decl_name, extract_group_items_slice, is_decl_disabled},
      cordis_package_wasm::{WasmPluginLoader, WasmPluginManifest, wasm_policy::is_wasm_path},
      cordis_spec::ConfigValue,
    };

    #[cfg(not(target_arch = "wasm32"))]
    fn herr(c: &str, m: impl std::fmt::Display) -> HostError {
      HostError::new(c, m.to_string())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn validate_wasm_actions_sync(
      actions: &[GroupAction], base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, components: &ComponentMap, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
    ) -> Result<(), HostError> {
      let ctx = (base_dir, loader, components, preloaded_manifests);
      fn walk(decl: &ConfigValue, ctx: (Option<&Path>, Option<&WasmPluginLoader>, &ComponentMap, &HashMap<String, WasmPluginManifest>), anc_dis: bool) -> Result<(), HostError> {
        let (dis, name) = (anc_dis || is_decl_disabled(decl), decl_name(decl));
        if name == GROUP_NAME {
          for item in extract_group_items_slice(decl) {
            walk(item, ctx, dis)?;
          }
        } else if !dis && !ctx.2.contains(&name) && is_wasm_path(&name) {
          let _ = prepare_decl_raw(decl, &name, ctx.0, ctx.1, ctx.3).map_err(|(c, m)| herr(c, m))?;
        }
        Ok(())
      }
      for a in actions {
        if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
          walk(config, ctx, false)?;
        }
      }
      Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) async fn prevalidate_wasm_actions_async(
      actions: Vec<GroupAction>, base_dir: Option<PathBuf>, loader: Option<WasmPluginLoader>, components: ComponentMap, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>,
    ) -> Result<(), HostError> {
      if !actions.iter().any(|a| matches!(a, GroupAction::Create { .. } | GroupAction::Update { .. })) {
        return Ok(());
      }
      tokio::task::spawn_blocking(move || validate_wasm_actions_sync(&actions, base_dir.as_deref(), loader.as_ref(), &components, &preloaded_manifests))
        .await
        .map_err(|e| herr("WASM_PREVALIDATE_JOIN_ERROR", e))?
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

  fn is_plain_yaml_scalar(s: &str) -> bool {
    if s.is_empty() || s.trim() != s {
      return false;
    }
    if matches!(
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
    ) {
      return false;
    }
    if s.starts_with(['-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`']) {
      return false;
    }
    if s.starts_with("0x") || s.starts_with("0o") || s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok() {
      return false;
    }
    if s.ends_with(':') || s.contains(": ") || s.contains(" #") {
      return false;
    }
    !s.chars().any(|c| c.is_control() || matches!(c, ',' | '[' | ']' | '{' | '}'))
  }

  fn format_yaml_str(s: &str) -> String {
    if is_plain_yaml_scalar(s) { s.to_owned() } else { serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")) }
  }

  fn format_yaml_inline(v: &ConfigValue) -> Option<String> {
    match v {
      ConfigValue::Null => Some("null".into()),
      ConfigValue::Bool(b) => Some(if *b { "true" } else { "false" }.into()),
      ConfigValue::Int(i) => Some(i.to_string()),
      ConfigValue::Float(f) => Some(if f.is_nan() {
        ".nan".into()
      } else if f.is_infinite() {
        if f.is_sign_positive() { ".inf".into() } else { "-.inf".into() }
      } else {
        let s = f.to_string();
        if s.contains(['.', 'e', 'E']) { s } else { format!("{s}.0") }
      }),
      ConfigValue::String(s) => Some(format_yaml_str(s)),
      ConfigValue::Array(items) if items.is_empty() => Some("[]".into()),
      ConfigValue::Object(entries) if entries.is_empty() => Some("{}".into()),
      _ => None,
    }
  }

  fn write_yaml_value(out: &mut String, val: &ConfigValue, indent: usize) {
    if let Some(inline) = format_yaml_inline(val) {
      let _ = writeln!(out, "{:indent$}{inline}", "");
      return;
    }
    match val {
      ConfigValue::Object(entries) => {
        for (k, v) in entries {
          let key = format_yaml_str(k);
          if let Some(inline) = format_yaml_inline(v) {
            let _ = writeln!(out, "{:indent$}{key}: {inline}", "");
          } else {
            let _ = writeln!(out, "{:indent$}{key}:", "");
            write_yaml_value(out, v, indent + 2);
          }
        }
      }
      ConfigValue::Array(items) => {
        for item in items {
          if let Some(inline) = format_yaml_inline(item) {
            let _ = writeln!(out, "{:indent$}- {inline}", "");
          } else if let ConfigValue::Object(entries) = item {
            for (idx, (k, v)) in entries.iter().enumerate() {
              let key = format_yaml_str(k);
              if idx == 0 {
                if let Some(inline) = format_yaml_inline(v) {
                  let _ = writeln!(out, "{:indent$}- {key}: {inline}", "");
                } else {
                  let _ = writeln!(out, "{:indent$}- {key}:", "");
                  write_yaml_value(out, v, indent + 4);
                }
              } else if let Some(inline) = format_yaml_inline(v) {
                let _ = writeln!(out, "{:pad$}{key}: {inline}", "", pad = indent + 2);
              } else {
                let _ = writeln!(out, "{:pad$}{key}:", "", pad = indent + 2);
                write_yaml_value(out, v, indent + 4);
              }
            }
          } else {
            let _ = writeln!(out, "{:indent$}-", "");
            write_yaml_value(out, item, indent + 2);
          }
        }
      }
      _ => {}
    }
  }

  pub fn dump_yaml(value: &ConfigValue) -> String {
    let mut out = String::new();
    write_yaml_value(&mut out, value, 0);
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
        let connected: std::collections::HashSet<&str> = s.edges.iter().flat_map(|(a, b)| [a.as_str(), b.as_str()]).collect();
        let mut o = String::from("graph TD\n");
        for n in &s.nodes {
          if !connected.contains(n.as_str()) {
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

  pub use crate::decl::decl::builtin_config_schema;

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
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::path::Path;
    #[cfg(feature = "builder")]
    use std::path::PathBuf;

    pub use crate::decl::build_types::load_trust_store_from_paths;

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
    fn find_executable_in_dir(dir: &Path, prog: &str) -> Option<PathBuf> {
      let ext = std::env::consts::EXE_SUFFIX;
      let direct = dir.join(prog);
      if direct.is_file() {
        return Some(direct);
      }
      if !ext.is_empty() && !prog.ends_with(ext) {
        let with_ext = dir.join(format!("{prog}{ext}"));
        if with_ext.is_file() {
          return Some(with_ext);
        }
      }
      None
    }

    #[cfg(feature = "builder")]
    fn find_executable(prog: &str, source_dir: &Path, penv: &BTreeMap<String, String>) -> Option<PathBuf> {
      if prog.contains(['/', '\\']) {
        let p = resolve_rel(source_dir, prog);
        if p.is_file() {
          return Some(p);
        }
        let ext = std::env::consts::EXE_SUFFIX;
        if !ext.is_empty() && !prog.ends_with(ext) {
          let with_ext = PathBuf::from(format!("{}{ext}", p.display()));
          if with_ext.is_file() {
            return Some(with_ext);
          }
        }
        return None;
      }
      penv.get("PATH").filter(|s| !s.is_empty()).and_then(|pv| std::env::split_paths(pv).find_map(|d| find_executable_in_dir(&d, prog)))
    }

    #[cfg(feature = "builder")]
    fn executable_available(prog: &str, source_dir: &Path, penv: &BTreeMap<String, String>) -> bool {
      find_executable(prog, source_dir, penv).is_some()
    }

    #[cfg(feature = "builder")]
    fn check_rust_wasm_target(src: &Path, penv: &BTreeMap<String, String>, target: &str) -> Result<String, String> {
      let Some(rustc_bin) = find_executable("rustc", src, penv) else {
        return Err(format!("missing required tool `rustc` in PATH to verify target `{target}`"));
      };
      let out = std::process::Command::new(&rustc_bin)
        .args(["--print", "sysroot"])
        .env_clear()
        .envs(penv)
        .output()
        .map_err(|e| format!("failed to execute `{}` --print sysroot: {e} (ensure `{target}` is installed via `rustup target add {target}`)", rustc_bin.display()))?;
      if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stderr.trim();
        return Err(format!(
          "`rustc --print sysroot` exited with {}{}; ensure target `{target}` is installed (`rustup target add {target}`)",
          out.status,
          if detail.is_empty() { String::new() } else { format!(": {detail}") }
        ));
      }
      let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_owned();
      if sysroot.is_empty() {
        return Err(format!("`rustc --print sysroot` returned empty output; ensure target `{target}` is installed (`rustup target add {target}`)"));
      }
      let target_dir = Path::new(&sysroot).join("lib").join("rustlib").join(target);
      if target_dir.is_dir() { Ok(sysroot) } else { Err(format!("missing Rust target `{target}` in sysroot `{sysroot}`; run `rustup target add {target}`")) }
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
          let ok = executable_available(prog, &src, penv);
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
        let req = crate::builder_core::preset_required_binaries(tc, &src);
        let missing: Vec<&str> = req.iter().filter(|p| !executable_available(p, &src, penv)).map(String::as_str).collect();
        if !missing.is_empty() {
          checks.push(dcheck(&name, Fail, format!("toolchain={tc} missing required tool(s): {}", missing.join(", "))));
          continue;
        }
        if tc == crate::runtime::config::PluginToolchain::Rust {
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
    pub use crate::decl::build_types::{KeygenOutput, SignLedgerOutput, SignWasmOutput, VerifyLedgerOutput, VerifyWasmOutput, load_secret_key, load_secret_key_async};
    pub use crate::runtime::diagnostics::DEFAULT_WIT_VERSION;
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::runtime::diagnostics::{load_trust_store_from_paths, resolve_wit_contract};

    #[cfg(not(target_arch = "wasm32"))]
    use {
      crate::cli::env::io::{MAX_CONFIG_FILE_BYTES, read_bounded_bytes},
      crate::cli::{KeygenOptions, ManifestAction, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions},
      crate::decl::build_types as bt,
      crate::runtime::config::load_wasm_manifest_file,
      crate::runtime::diagnostics::{export_config_json_schema, export_schema_type_json_schema},
      cordis_package_wasm::encode_postcard,
      cordis_spec::SchemaType,
      std::path::{Path, PathBuf},
    };

    #[cfg(not(target_arch = "wasm32"))]
    fn write_out(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
      bt::write_file_atomic(p, b, lbl)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_keygen(o: &KeygenOptions) -> Result<KeygenOutput, String> {
      bt::keygen_to_files(&o.out_secret, &o.out_public, o.force)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_sign_wasm(o: &SignWasmOptions) -> Result<SignWasmOutput, String> {
      bt::sign_wasm_file(&o.wasm_path, &o.secret_key_path, o.plugin_name.as_deref(), o.out_path.as_deref())
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_sign_ledger(o: &SignLedgerOptions) -> Result<SignLedgerOutput, String> {
      bt::sign_ledger_file(&o.ledger_path, &o.secret_key_path, o.out_path.as_deref())
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
      bt::verify_ledger_file(&o.ledger_path, o.sig_path.as_deref(), &o.trust_keys)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_verify_wasm(o: &VerifyWasmOptions) -> Result<VerifyWasmOutput, String> {
      bt::verify_wasm_file(&o.wasm_path, o.sig_path.as_deref(), &o.trust_keys, o.plugin_name.as_deref())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_wit(version: &str, out_path: Option<&str>) -> Result<String, String> {
      let (v, content) = resolve_wit_contract(version)?;
      let Some(p) = out_path else { return Ok(content.to_string()) };
      write_out(Path::new(p), content.as_bytes(), "WIT")?;
      Ok(format!("Wrote cordis:plugin@{v} WIT contract to {p} ({} bytes)", content.len()))
    }
    #[cfg(not(target_arch = "wasm32"))]
    fn emit_schema_output(schema: String, out_path: Option<&str>) -> Result<String, String> {
      let Some(p) = out_path else { return Ok(schema) };
      write_out(Path::new(p), schema.as_bytes(), "schema")?;
      Ok(format!("Wrote JSON Schema to {p} ({} bytes)", schema.len()))
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_schema(service: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
      emit_schema_output(export_config_json_schema(service)?, out_path)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_schema_for_type(schema: &SchemaType, title: Option<&str>, description: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
      emit_schema_output(export_schema_type_json_schema(schema, title, description)?, out_path)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_schema_file(schema_path: &str, out_path: Option<&str>) -> Result<String, String> {
      let path = Path::new(schema_path);
      let bytes = read_bounded_bytes(path, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read schema {schema_path}: {e}"))?;
      let schema: SchemaType = serde_json::from_slice(&bytes).map_err(|e| format!("invalid SchemaType JSON {schema_path}: {e}"))?;
      run_schema_for_type(&schema, path.file_stem().and_then(|s| s.to_str()), None, out_path)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn default_manifest_output_path(input: &Path) -> PathBuf {
      let s = input.to_string_lossy();
      PathBuf::from(format!("{}.manifest", s.strip_suffix(".manifest.json").or_else(|| s.strip_suffix(".json")).unwrap_or(&s)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn run_manifest(action: &ManifestAction) -> Result<String, String> {
      match action {
        ManifestAction::Compile { input_path, out_path } => {
          let ip = Path::new(input_path);
          let m = load_wasm_manifest_file(ip)?;
          let b = encode_postcard(&m).map_err(|e| format!("encode manifest: {e}"))?;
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
            #[derive(serde::Serialize)]
            struct ManifestValidateJson<'a> {
              path: &'a str,
              name: &'a str,
              valid: bool,
            }
            serde_json::to_string(&ManifestValidateJson { path, name: &m.name, valid: true }).map_err(|e| e.to_string())
          } else {
            Ok(format!("OK: valid WASM manifest {path} ({})", m.name))
          }
        }
      }
    }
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
      use std::fmt;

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
      impl fmt::Display for IpcError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          match self {
            Self::EmptyFrame => f.write_str("IPC frame length must be non-zero"),
            Self::FrameTooLarge { len, max } => write!(f, "IPC frame {len} exceeds max {max}"),
            Self::TruncatedFrame { expected, actual } => write!(f, "IPC frame truncated: {actual}/{expected}"),
            Self::Encode(e) => write!(f, "postcard encode: {e}"),
            Self::Decode(e) => write!(f, "postcard decode: {e}"),
            Self::Io(e) => write!(f, "IPC I/O: {e}"),
          }
        }
      }
      impl std::error::Error for IpcError {}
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
        pub fn resolved_exit_code(&self, ensure_non_zero: bool) -> i32 {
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

      #[derive(Debug, Clone)]
      pub struct SupervisorPolicy {
        config: DaemonConfig,
        crash_timestamps: VecDeque<u64>,
      }
      impl SupervisorPolicy {
        pub fn new(config: DaemonConfig) -> Self {
          Self { config, crash_timestamps: VecDeque::new() }
        }
        pub fn set_config(&mut self, config: DaemonConfig) {
          self.config = config;
        }
        pub fn crash_count(&self) -> usize {
          self.crash_timestamps.len()
        }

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

      #[derive(Debug, Clone)]
      pub struct WorkerLaunchSpec {
        pub program: PathBuf,
        pub pre_args: Vec<String>,
        pub extra_env: Vec<(String, String)>,
      }
      impl WorkerLaunchSpec {
        pub fn current_exe() -> std::io::Result<Self> {
          Ok(Self { program: std::env::current_exe()?, pre_args: Vec::new(), extra_env: Vec::new() })
        }
      }

      #[derive(Debug, Clone, PartialEq, Eq)]
      pub struct SupervisorOutcome {
        pub exit_code: i32,
        pub restarts: usize,
        pub stop_reason: String,
      }

      pub struct ShutdownSignals {
        #[cfg(unix)]
        sigint: tokio::signal::unix::Signal,
        #[cfg(unix)]
        sigterm: tokio::signal::unix::Signal,
        #[cfg(unix)]
        sighup: tokio::signal::unix::Signal,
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

      struct SocketDirGuard(PathBuf);

      impl Drop for SocketDirGuard {
        fn drop(&mut self) {
          let _ = std::fs::remove_dir_all(&self.0);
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
          #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
          const MAP: &[(i32, SignalKind)] = &[(1, SigHup), (2, SigInt), (4, SigIll), (6, SigAbrt), (10, SigBus), (8, SigFpe), (9, SigKill), (11, SigSegv), (15, SigTerm), (17, SigStop)];
          #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
          const MAP: &[(i32, SignalKind)] = &[(1, SigHup), (2, SigInt), (4, SigIll), (6, SigAbrt), (7, SigBus), (8, SigFpe), (9, SigKill), (11, SigSegv), (15, SigTerm), (19, SigStop)];
          status.signal().and_then(|n| MAP.iter().find(|&&(k, _)| k == n).map(|&(_, s)| s))
        }
        #[cfg(not(unix))]
        {
          let _ = status;
          None
        }
      }

      pub struct Supervisor {
        config: WorkerConfig,
        launch_spec: WorkerLaunchSpec,
        max_frame_size: usize,
      }
      impl Supervisor {
        pub fn new(config: WorkerConfig, launch_spec: WorkerLaunchSpec) -> Self {
          Self { config, launch_spec, max_frame_size: DEFAULT_MAX_FRAME_SIZE }
        }

        pub async fn run(self) -> Result<SupervisorOutcome, IpcError> {
          let mut signals = ShutdownSignals::new()?;
          let sock_dir_guard = SocketDirGuard(create_private_socket_dir()?);
          #[cfg(unix)]
          let expected_uid = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&sock_dir_guard.0)?.uid()
          };
          let sock_path = sock_dir_guard.0.join("worker.sock");
          let mut policy = SupervisorPolicy::new(self.config.daemon.clone());
          let mut shared = SharedState { start_time_ms: now_epoch_ms(), entries: Default::default() };
          let mut restarts = 0usize;
          const STARTUP_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

          let outcome = loop {
            let listener = bind_unix_listener(&sock_path)?;
            let mut cmd = Command::new(&self.launch_spec.program);
            cmd.args(&self.launch_spec.pre_args).arg(WORKER_IPC_FLAG).arg(&sock_path).stdin(Stdio::null());
            for (k, v) in &self.launch_spec.extra_env {
              if crate::cli::env::loader::is_dangerous_env_key(k) {
                eprintln!("cordis warning: supervisor skipping dangerous env key `{k}`");
                continue;
              }
              cmd.env(k, v);
            }
            let mut child = cmd.spawn()?;
            let (mut started, mut started_at, mut exiting) = (false, None::<Instant>, false);
            let mut exit_timeout_ms = self.config.daemon.exit_timeout_ms;
            let (mut heartbeat_timeout, mut heartbeat_deadline, mut heartbeat_timed_out) = (None::<Duration>, None::<tokio::time::Instant>, false);
            let mut startup_signal = None::<SignalKind>;
            let mut ipc_error = false;

            let accepted = tokio::select! {
                res = listener.accept() => Some(res?),
                _ = tokio::time::sleep(STARTUP_ACCEPT_TIMEOUT) => {
                    eprintln!("cordis supervisor ipc error: worker did not connect within {}s", STARTUP_ACCEPT_TIMEOUT.as_secs());
                    ipc_error = true;
                    let _ = child.start_kill();
                    None
                }
                _ = child.wait() => None,
                sig = signals.recv() => {
                    exiting = true;
                    startup_signal = Some(sig);
                    let _ = child.start_kill();
                    None
                }
            };
            if let Some((mut stream, _)) = accepted {
              #[cfg(unix)]
              let peer_ok = match stream.peer_cred() {
                Ok(cred) if cred.uid() == expected_uid => true,
                Ok(cred) => {
                  eprintln!("cordis supervisor ipc error: rejecting worker connection from unexpected uid {} (expected {expected_uid})", cred.uid());
                  false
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
              } else if let Err(err) = write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config: self.config.clone(), shared: shared.clone() }), self.max_frame_size).await {
                eprintln!("cordis supervisor ipc error: {err}");
                ipc_error = true;
              } else {
                loop {
                  tokio::select! {
                      frame = read_frame(&mut stream, self.max_frame_size) => match frame {
                          Ok(Some(IpcMessage::Start(s))) => {
                              started = true;
                              started_at = Some(Instant::now());
                              heartbeat_timeout = s.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
                              heartbeat_deadline = heartbeat_timeout.map(|d| tokio::time::Instant::now() + d);
                              exit_timeout_ms = s.daemon.exit_timeout_ms;
                              policy.set_config(s.daemon);
                          }
                          Ok(Some(IpcMessage::Shared(st))) => shared = st,
                          Ok(Some(IpcMessage::Heartbeat(_))) => {
                              if let Some(d) = heartbeat_timeout {
                                  heartbeat_deadline = Some(tokio::time::Instant::now() + d);
                              }
                          }
                          Ok(Some(IpcMessage::Exit(_))) => { exiting = true; break; }
                          Ok(Some(IpcMessage::ConfigBootstrap(_)) | None) => break,
                          Err(err) => {
                              eprintln!("cordis supervisor ipc error: {err}");
                              ipc_error = true;
                              break;
                          }
                      },
                      _ = async {
                          match heartbeat_deadline {
                              Some(deadline) => tokio::time::sleep_until(deadline).await,
                              None => std::future::pending::<()>().await,
                          }
                      } => {
                          heartbeat_timed_out = true;
                          let _ = child.start_kill();
                          break;
                      }
                      sig = signals.recv() => {
                          exiting = true;
                          let _ = write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None }), self.max_frame_size).await;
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
              ExitDecision::Stop { exit_code, reason } => {
                break SupervisorOutcome { exit_code, restarts, stop_reason: reason };
              }
              ExitDecision::RestartImmediate => restarts += 1,
              ExitDecision::RestartAfter { delay_ms } => {
                restarts += 1;
                eprintln!("cordis supervisor: restarting worker in {delay_ms}ms (attempt {restarts})");
                tokio::select! {
                  _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                  sig = signals.recv() => {
                    break SupervisorOutcome { exit_code: sig.exit_code(), restarts, stop_reason: format!("supervisor received {sig} during restart backoff") };
                  }
                }
              }
            }
          };
          drop(sock_dir_guard);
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

    pub use crate::decl::debouncer;

    #[cfg(feature = "builder")]
    pub use debouncer::WatchDebouncer;

    #[cfg(feature = "runtime")]
    pub mod builtin_registry {
      //! Native built-in `@cordisjs/*` service registry, unified `serde::Deserialize` config
      //! decoding over `cordis_spec::ConfigValue` (`snake_case` + `camelCase`), and WASM RPC bridges.

      use std::collections::{BTreeMap, HashMap, HashSet};
      #[cfg(feature = "server")]
      use std::future::Future;
      use std::path::PathBuf;
      use std::sync::atomic::{AtomicU64, Ordering};
      use std::sync::{Arc, Mutex, RwLock};

      use crate::cli::env::{EnvConfig, FsFileReader, load_env_with_config};
      use crate::runtime::include::ComponentMap;
      use crate::wasm_bridges;
      use cordis_core::lock::{lock, read};
      use cordis_core::{Component, Context, CoreError, EffectOutput, FiberState};
      use cordis_fs::Fs;
      use cordis_logger::{LogValue, Logger};
      use cordis_package_wasm as wasm;
      use cordis_spec::ConfigValue;
      #[cfg(feature = "template")]
      use serde::Deserialize;

      #[cfg(feature = "http")]
      use cordis_http::{Http, HttpConfig};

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
      pub use crate::decl::template_registry::TemplateServiceRegistry;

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
      pub fn parse_server_config_value(v: &ConfigValue) -> Result<cordis_server::ServerConfig, String> {
        decode_cv(v)
      }
      #[cfg(feature = "http")]
      pub fn parse_http_config_value(v: &ConfigValue) -> Result<HttpConfig, String> {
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
        let d: Dto = decode_cv(v)?;
        let check_u64 = |name: &str, val: Option<u64>, default: u64| -> Result<u64, String> {
          match val {
            Some(0) => Err(format!("`{name}` must be >= 1")),
            Some(v) => Ok(v),
            None => Ok(default),
          }
        };
        let check_usize = |name: &str, val: Option<usize>, default: usize| -> Result<usize, String> {
          match val {
            Some(0) => Err(format!("`{name}` must be >= 1")),
            Some(v) => Ok(v),
            None => Ok(default),
          }
        };
        let mut cfg = cordis_template::TemplateConfig::default();
        let l = &mut cfg.limits;
        l.max_fuel = check_u64("max_fuel", d.max_fuel, l.max_fuel)?;
        l.max_depth = check_usize("max_depth", d.max_depth, l.max_depth)?;
        l.max_loop_iterations = check_usize("max_loop_iterations", d.max_loop_iterations, l.max_loop_iterations)?;
        l.max_allocations = check_usize("max_allocations", d.max_allocations, l.max_allocations)?;
        cfg.max_artifacts = check_usize("max_artifacts", d.max_artifacts, cfg.max_artifacts)?;
        cfg.max_source_bytes = check_usize("max_source_bytes", d.max_source_bytes, cfg.max_source_bytes)?;
        cfg.max_scoped_per_shard = check_usize("max_scoped_per_shard", d.max_scoped_per_shard, cfg.max_scoped_per_shard)?;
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

      pub fn register_wasm_rpc_bridges(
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
      use std::collections::{BTreeMap, HashMap, HashSet};
      use std::fmt;
      use std::path::{Path, PathBuf};
      use std::sync::Arc;
      use std::sync::atomic::AtomicBool;
      use std::time::Duration;

      use crate::decl::decl::{build_cli_wasm_inserts, collect_verified_sidecars, resolve_worker_wasm_capabilities, resolve_worker_wasm_profile};
      use cordis_core::Context;
      use cordis_fs::{Fs, LocalFs, MountGuard, WatchFilter, WatchOptions, Watcher};
      use cordis_integrity::{IntegrityLedger, MlDsa65PublicKey, TrustStore};
      use cordis_logger::{ConsoleExporter, ExporterConfig, FileExporter, FileExporterConfig, Logger, LoggerService, RotationPolicy};
      use cordis_package_wasm::{WasmPluginLoader, WasmResourceLimits, WasmTrustPolicy};
      use tokio::net::UnixStream;
      use tokio::sync::mpsc;
      use tokio::task::JoinHandle;
      use url::Url;

      #[cfg(feature = "template")]
      use super::builtin_registry::TemplateServiceRegistry;
      use super::builtin_registry::{EnvReloadRegistry, LiveEnvMap, RegisteredWasmBridges, register_builtin_components_with_wasm_loader, register_wasm_rpc_bridges};
      use super::debouncer::{WatchDebouncer, run_debounced_channel_loop};
      use crate::cli::env::loader::{load_cli_env_for_config_with_process_env, resolve_cli_env_files};
      use crate::decl::build_types::write_file_atomic;
      use crate::runtime::config::{EnvLoadOptions, WorkerConfig};
      use crate::runtime::diagnostics::load_trust_store_from_paths;
      use crate::runtime::include::{ComponentMap, Include, IncludeConfig, PatchOptions};
      use crate::runtime::worker::supervisor::ShutdownSignals;
      use crate::runtime::worker::supervisor::ipc::{
        DEFAULT_MAX_FRAME_SIZE, ExitPayload, HeartbeatPayload, IpcError, IpcMessage, StartPayload,
        async_io::{read_frame, write_frame},
      };
      use cordis_fs::{ConfineError, canonicalize_under_canon_root, has_traversal_or_abs, non_empty_parent, parent_dir_or_dot, resolve_relative_path};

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
      #[derive(Debug, Clone, PartialEq, Eq)]
      pub struct StartupError {
        pub kind: StartupErrorKind,
      }
      impl StartupError {
        fn boot(e: impl fmt::Display) -> Self {
          Self { kind: StartupErrorKind::BootFailed { message: e.to_string() } }
        }
      }
      impl fmt::Display for StartupError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          match &self.kind {
            StartupErrorKind::MissingConfig { path } => write!(f, "config file not found: {path}"),
            StartupErrorKind::BootFailed { message } => f.write_str(message),
          }
        }
      }
      impl std::error::Error for StartupError {}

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

      pub struct NativeRuntime {
        ctx: Context,
        include: Include,
        loader: WasmPluginLoader,
        bridges: RegisteredWasmBridges,
        env_reload: EnvReloadRegistry,
        #[cfg(feature = "template")]
        template_services: TemplateServiceRegistry,
        logger: Logger,
        ledger_out: Option<PathBuf>,
        _fs_mount: MountGuard,
        watched_env_paths: Vec<PathBuf>,
        env_watches: EnvWatchGuard,
        env_watch_task: Option<JoinHandle<()>>,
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
            let trust_keys_b = config.trust_keys.clone();
            let extra_keys_b = extra_trust_keys.to_vec();
            let base_dir_b = base_dir.clone();
            let cfg_dir_b = cfg_dir.clone();
            let wasm_plugins_b = config.wasm_plugins.clone();
            let tree_b = preloaded.effective_tree.clone();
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
          let effective_profile = resolve_worker_wasm_profile(config.wasm_profile, &preloaded.effective_tree, &icfg.wasm_manifests, &verified_sidecars);
          let capabilities =
            resolve_worker_wasm_capabilities(&config.wasm_inject, &config.env_allow, &preloaded.effective_tree, &icfg.wasm_manifests, &verified_sidecars).map_err(StartupError::boot)?;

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
            let (watches, rx) = arm_env_watchers(&fs, by_dir);
            (paths, EnvWatchGuard(watches), rx)
          } else {
            (Vec::new(), EnvWatchGuard(Vec::new()), None)
          };
          let include = Include::start_with_wasm_loader_and_preloaded(ctx.clone(), fs.clone(), icfg, components, loader.clone(), preloaded).await.map_err(StartupError::boot)?;
          include.settle().await.map_err(StartupError::boot)?;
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

      struct EnvWatchCtx {
        cfg_str: String,
        env_opts: EnvLoadOptions,
        penv: Arc<BTreeMap<String, String>>,
        include: Include,
        live_env: LiveEnvMap,
        env_reload: EnvReloadRegistry,
        logger: Logger,
      }

      fn arm_env_watchers(fs: &Fs, by_dir: HashMap<PathBuf, HashSet<String>>) -> (Vec<EnvWatchHandle>, Option<mpsc::Receiver<()>>) {
        if by_dir.is_empty() {
          return (Vec::new(), None);
        }
        let ((tx, rx), mut handles) = (mpsc::channel::<()>(1), Vec::new());
        for (dir, names) in by_dir {
          let Ok(url) = Url::from_directory_path(&dir) else { continue };
          let filter = WatchFilter::Predicate(Arc::new(move |rel, is_dir| !is_dir && names.contains(rel.replace('\\', "/").rsplit('/').next().unwrap_or(rel))));
          if let Ok(w) = fs.watch_with(url, WatchOptions { debounce_ms: Some(15), filter: Some(filter) }) {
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
        let boot_res = async {
          let svc = build_logger(&bs.config)?;
          NativeRuntime::boot(&bs.config, &svc.logger("worker")).await
        }
        .await;
        let rt = match boot_res {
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
                if write_frame(&mut wr, &IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: now_epoch_ms() }), DEFAULT_MAX_FRAME_SIZE).await.is_err() {
                  rt.shutdown().await;
                  return Ok(0);
                }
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

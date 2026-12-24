//! Cordis CLI runtime: configuration types, YAML/overlay/include loader,
//! diagnostics & integrity commands, built-in service registry, debouncer, and worker/supervisor.

pub mod config {
  use std::fmt;

  use crate::runtime::include::GROUP_NAME;
  use cordis_package_wasm::{WasmResourceProfile, find_forbidden_native_extension, is_wasm_path};
  use cordis_spec::ConfigValue;
  use serde::ser::{SerializeMap, SerializeSeq, Serializer};
  use serde::{Deserialize, Serialize};

  /// Directory names excluded from source and HMR watching by default (including `"gen"` for C/C++ bindings).
  pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] =
    &["target", ".git", ".hg", ".svn", "dist", "build", "out", "gen", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache"];

  pub const EXIT_CODE_RELOAD: i32 = 51;
  pub const EXIT_CODE_FATAL: i32 = 52;
  pub const DEFAULT_CONFIG_PATH: &str = "./cordis.yml";
  pub const DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2";
  pub const DEFAULT_DEV_DEBOUNCE_MS: u64 = 150;
  pub const DEFAULT_DEV_HMR_PORT: u16 = 0;
  #[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
  pub const DEFAULT_WIT_WORLD: &str = "plugin";
  pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin"];
  pub const DEFAULT_SECRET_KEY_PATH: &str = "./cordis.ml-dsa-65.sk";
  pub const DEFAULT_PUBLIC_KEY_PATH: &str = "./cordis.ml-dsa-65.pk";
  pub const DEFAULT_ENV_PREFIX: &str = "CORDIS";

  fn default_env_prefix() -> Option<String> {
    Some(DEFAULT_ENV_PREFIX.into())
  }

  /// Recursively converts `camelCase` object keys in a [`ConfigValue`] to `snake_case`.
  pub fn normalize_config_keys(v: &ConfigValue) -> ConfigValue {
    match v {
      ConfigValue::Array(xs) => ConfigValue::Array(xs.iter().map(normalize_config_keys).collect()),
      ConfigValue::Object(es) => ConfigValue::object(es.iter().map(|(k, v)| (normalize_key(k).into_owned(), normalize_config_keys(v))).collect::<Vec<_>>()),
      other => other.clone(),
    }
  }

  enum ConfigValueTarget<'a> {
    Val(&'a ConfigValue),
    Arr(&'a [ConfigValue]),
  }

  pub(super) struct ConfigValueJson<'a> {
    target: ConfigValueTarget<'a>,
  }

  impl<'a> ConfigValueJson<'a> {
    pub(super) fn val(v: &'a ConfigValue) -> Self {
      Self { target: ConfigValueTarget::Val(v) }
    }
    pub(super) fn arr(items: &'a [ConfigValue]) -> Self {
      Self { target: ConfigValueTarget::Arr(items) }
    }
  }

  impl Serialize for ConfigValueJson<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      use ConfigValue as V;
      match self.target {
        ConfigValueTarget::Arr(items) => {
          let mut seq = s.serialize_seq(Some(items.len()))?;
          items.iter().try_for_each(|x| seq.serialize_element(&Self::val(x)))?;
          seq.end()
        }
        ConfigValueTarget::Val(v) => match v {
          V::Null => s.serialize_unit(),
          V::Bool(b) => s.serialize_bool(*b),
          V::Int(i) => s.serialize_i64(*i),
          V::Float(f) if f.is_finite() => s.serialize_f64(*f),
          V::Float(_) => s.serialize_unit(),
          V::String(st) => s.serialize_str(st),
          V::Array(items) => Self::arr(items).serialize(s),
          V::Object(obj) => {
            let mut m = s.serialize_map(Some(obj.len()))?;
            for (k, v) in obj {
              m.serialize_entry(k.as_str(), &Self::val(v))?;
            }
            m.end()
          }
        },
      }
    }
  }

  struct ConfigValueDeserializer<'a> {
    val: &'a ConfigValue,
    normalize_keys: bool,
    skip_null_fields: bool,
  }

  impl<'a> ConfigValueDeserializer<'a> {
    fn new(val: &'a ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Self {
      Self { val, normalize_keys, skip_null_fields }
    }
  }

  struct ConfigSeqAccess<'a> {
    iter: std::slice::Iter<'a, ConfigValue>,
    normalize_keys: bool,
    skip_null_fields: bool,
  }

  impl<'de> serde::de::SeqAccess<'de> for ConfigSeqAccess<'_> {
    type Error = serde::de::value::Error;

    fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
      self.iter.next().map(|v| seed.deserialize(ConfigValueDeserializer::new(v, self.normalize_keys, self.skip_null_fields))).transpose()
    }

    fn size_hint(&self) -> Option<usize> {
      Some(self.iter.len())
    }
  }

  struct ConfigMapAccess<'a, I> {
    iter: I,
    pending_val: Option<&'a ConfigValue>,
    normalize_keys: bool,
    skip_null_fields: bool,
  }

  impl<'a, 'de, I> serde::de::MapAccess<'de> for ConfigMapAccess<'a, I>
  where
    I: Iterator<Item = &'a (String, ConfigValue)>,
  {
    type Error = serde::de::value::Error;

    fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
      use serde::de::IntoDeserializer;
      for (k, v) in &mut self.iter {
        if self.skip_null_fields && matches!(v, ConfigValue::Null) {
          continue;
        }
        self.pending_val = Some(v);
        return if self.normalize_keys {
          match normalize_key(k) {
            std::borrow::Cow::Borrowed(s) => seed.deserialize(s.into_deserializer()).map(Some),
            std::borrow::Cow::Owned(s) => seed.deserialize(s.into_deserializer()).map(Some),
          }
        } else {
          seed.deserialize(k.as_str().into_deserializer()).map(Some)
        };
      }
      Ok(None)
    }

    fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
      let val = self.pending_val.take().ok_or_else(|| serde::de::Error::custom("value requested before key"))?;
      seed.deserialize(ConfigValueDeserializer::new(val, self.normalize_keys, self.skip_null_fields))
    }
  }

  impl<'de> serde::Deserializer<'de> for ConfigValueDeserializer<'_> {
    type Error = serde::de::value::Error;

    fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.val {
        ConfigValue::Null => visitor.visit_unit(),
        ConfigValue::Bool(b) => visitor.visit_bool(*b),
        ConfigValue::Int(i) => visitor.visit_i64(*i),
        ConfigValue::Float(f) if f.is_finite() => visitor.visit_f64(*f),
        ConfigValue::Float(_) => visitor.visit_unit(),
        ConfigValue::String(s) => visitor.visit_str(s),
        ConfigValue::Array(items) => visitor.visit_seq(ConfigSeqAccess { iter: items.iter(), normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }),
        ConfigValue::Object(obj) => visitor.visit_map(ConfigMapAccess { iter: obj.iter(), pending_val: None, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }),
      }
    }

    fn deserialize_option<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.val {
        ConfigValue::Null => visitor.visit_none(),
        ConfigValue::Float(f) if !f.is_finite() => visitor.visit_none(),
        _ => visitor.visit_some(self),
      }
    }

    fn deserialize_u8<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_u64(visitor)
    }
    fn deserialize_u16<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_u64(visitor)
    }
    fn deserialize_u32<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_u64(visitor)
    }
    fn deserialize_u64<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.val {
        ConfigValue::Int(i) if *i >= 0 => visitor.visit_u64(*i as u64),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_newtype_struct<V: serde::de::Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: serde::de::Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
      use serde::de::IntoDeserializer;
      match self.val {
        ConfigValue::String(s) => visitor.visit_enum(s.as_str().into_deserializer()),
        ConfigValue::Object(obj) => visitor.visit_enum(serde::de::value::MapAccessDeserializer::new(ConfigMapAccess {
          iter: obj.iter(),
          pending_val: None,
          normalize_keys: self.normalize_keys,
          skip_null_fields: self.skip_null_fields,
        })),
        _ => self.deserialize_any(visitor),
      }
    }

    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 f32 f64 char str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
    }
  }

  pub(super) fn deserialize_config_value<T: serde::de::DeserializeOwned>(v: &ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Result<T, serde::de::value::Error> {
    T::deserialize(ConfigValueDeserializer::new(v, normalize_keys, skip_null_fields))
  }

  pub(super) fn extract_config<T: serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, serde::de::value::Error> {
    deserialize_config_value(v, true, false)
  }

  fn normalize_key(k: &str) -> std::borrow::Cow<'_, str> {
    if k.bytes().any(|b| b.is_ascii_uppercase()) { std::borrow::Cow::Owned(camel_to_snake(k)) } else { std::borrow::Cow::Borrowed(k) }
  }

  fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
      if ch.is_ascii_uppercase() {
        if i > 0 && !out.ends_with('_') {
          out.push('_');
        }
        out.push(ch.to_ascii_lowercase());
      } else {
        out.push(ch);
      }
    }
    out
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "UPPERCASE")]
  pub enum SignalKind {
    SigInt,
    SigTerm,
    SigHup,
    SigKill,
    SigAbrt,
    SigBus,
    SigFpe,
    SigIll,
    SigSegv,
    SigStop,
  }
  impl SignalKind {
    pub const fn as_str(self) -> &'static str {
      match self {
        Self::SigInt => "SIGINT",
        Self::SigTerm => "SIGTERM",
        Self::SigHup => "SIGHUP",
        Self::SigKill => "SIGKILL",
        Self::SigAbrt => "SIGABRT",
        Self::SigBus => "SIGBUS",
        Self::SigFpe => "SIGFPE",
        Self::SigIll => "SIGILL",
        Self::SigSegv => "SIGSEGV",
        Self::SigStop => "SIGSTOP",
      }
    }
    pub const fn exit_code(self) -> i32 {
      match self {
        Self::SigHup => 129,
        Self::SigInt => 130,
        Self::SigIll => 132,
        Self::SigAbrt => 134,
        Self::SigBus => 135,
        Self::SigFpe => 136,
        Self::SigKill => 137,
        Self::SigSegv => 139,
        Self::SigTerm => 143,
        Self::SigStop => 147,
      }
    }
  }
  impl fmt::Display for SignalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(self.as_str())
    }
  }

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct DaemonConfig {
    pub enabled: bool,
    pub auto_restart: bool,
    pub heartbeat_interval_ms: Option<u64>,
    pub heartbeat_timeout_ms: Option<u64>,
    pub exit_timeout_ms: u64,
    pub restart_delay_ms: u64,
    pub max_restart_delay_ms: u64,
    pub backoff_multiplier: f64,
    pub max_restarts: usize,
    pub crash_window_ms: u64,
    pub stability_threshold_ms: u64,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvLoadOptions {
    pub mode: Option<String>,
    #[serde(default)]
    pub env_files: Vec<String>,
    #[serde(default)]
    pub no_env: bool,
    #[serde(default = "default_env_prefix")]
    pub env_prefix: Option<String>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct PluginBuildConfig {
    #[serde(default)]
    pub id: Option<String>,
    pub source: String,
    #[serde(default)]
    pub toolchain: Option<PluginToolchain>,
    #[serde(default)]
    pub world: Option<String>,
    #[serde(default)]
    pub sign_key: Option<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch_ignore: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub ignore_dirs: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch_extensions: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub build: Vec<String>,
    #[serde(alias = "name")]
    pub output: String,
    #[serde(default)]
    pub artifact: Option<String>,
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
    pub wasm_manifests: Vec<String>,
    pub wasm_inject: Vec<String>,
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
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct PluginPolicyError {
    pub path: String,
    pub reason: String,
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct BuildRunOptions {
    pub target: String,
    pub world: Option<String>,
    pub release: bool,
    pub jobs: Option<usize>,
    pub sign_key: Option<String>,
  }
  impl Default for BuildRunOptions {
    fn default() -> Self {
      Self { target: DEFAULT_WASM_BUILD_TARGET.into(), world: None, release: false, jobs: None, sign_key: None }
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

  impl Default for EnvLoadOptions {
    fn default() -> Self {
      Self { mode: None, env_files: Vec::new(), no_env: false, env_prefix: default_env_prefix() }
    }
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

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum PluginToolchain {
    Auto,
    Rust,
    C,
    Cpp,
    Go,
    Python,
    #[serde(alias = "js")]
    JavaScript,
    #[serde(alias = "ts")]
    TypeScript,
  }

  impl PluginToolchain {
    pub fn parse(raw: &str) -> Result<Self, String> {
      match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(Self::Auto),
        "rust" | "rs" | "cargo" => Ok(Self::Rust),
        "c" => Ok(Self::C),
        "cpp" | "c++" | "cxx" => Ok(Self::Cpp),
        "go" | "tinygo" => Ok(Self::Go),
        "python" | "py" => Ok(Self::Python),
        "javascript" | "js" | "jco" => Ok(Self::JavaScript),
        "typescript" | "ts" => Ok(Self::TypeScript),
        o => Err(format!(
          "unsupported plugin toolchain \"{o}\" (built-in presets: auto, rust, c, cpp, go, python, javascript, typescript; \
           for other languages, configure an explicit `build: [...]` command in cordis.yml)"
        )),
      }
    }

    pub const fn as_str(self) -> &'static str {
      match self {
        Self::Auto => "auto",
        Self::Rust => "rust",
        Self::C => "c",
        Self::Cpp => "cpp",
        Self::Go => "go",
        Self::Python => "python",
        Self::JavaScript => "javascript",
        Self::TypeScript => "typescript",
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

  impl WorkerConfig {
    pub fn validate_plugins(&self) -> Result<(), PluginPolicyError> {
      self.wasm_plugins.iter().try_for_each(|p| validate_wasm_plugin_path(p))?;
      self.plugin_builds.iter().try_for_each(PluginBuildConfig::validate)
    }
  }

  impl fmt::Display for PluginPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "plugin policy violation for {:?}: {}", self.path, self.reason)
    }
  }
  impl std::error::Error for PluginPolicyError {}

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

  pub fn validate_log_rotate_spec(raw: &str) -> Result<String, String> {
    raw.parse::<cordis_logger::RotationPolicy>().map(|p| p.to_string())
  }

  fn walk_config_objects_inner<'a, E>(
    v: &'a ConfigValue, extra_keys: &[&str], anc_disabled: bool, visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>,
  ) -> Result<(), E> {
    match v {
      ConfigValue::Array(xs) => xs.iter().try_for_each(|i| walk_config_objects_inner(i, extra_keys, anc_disabled, visit)),
      ConfigValue::Object(es) => {
        let disabled = anc_disabled || matches!(es.get("disabled"), Some(ConfigValue::Bool(true)));
        if es.get("name").and_then(ConfigValue::as_str) == Some(GROUP_NAME)
          && let Some(inner) = es.get("config")
        {
          walk_config_objects_inner(inner, extra_keys, disabled, visit)?;
        }
        for &k in extra_keys {
          if let Some(sub) = es.get(k) {
            walk_config_objects_inner(sub, extra_keys, disabled, visit)?;
          }
        }
        visit(v, es, disabled)
      }
      _ => Ok(()),
    }
  }

  pub(super) fn walk_config_objects<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
    walk_config_objects_inner(v, extra_keys, false, visit)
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

  #[cfg(not(target_arch = "wasm32"))]
  pub use cordis_package_wasm::find_wasm_sidecar_manifest;

  #[cfg(not(target_arch = "wasm32"))]
  pub fn load_wasm_manifest_file(path: &std::path::Path) -> Result<cordis_package_wasm::WasmPluginManifest, String> {
    let b = crate::cli::env::io::read_bounded_bytes(path, crate::cli::env::io::MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
    let is_json = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let m: cordis_package_wasm::WasmPluginManifest = if is_json {
      serde_json::from_slice(&b).map_err(|e| format!("invalid JSON manifest {}: {e}", path.display()))?
    } else {
      cordis_package_wasm::decode_postcard(&b).map_err(|e| format!("invalid postcard manifest {}: {e}", path.display()))?
    };
    m.validate().map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
    Ok(m)
  }

  #[cfg(not(target_arch = "wasm32"))]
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
        let parent = crate::cli::internal::parent_dir_or_dot(wasm_path);
        let canon = std::fs::canonicalize(parent).map_err(|e| format!("failed to canonicalize wasm sidecar directory {}: {e}", parent.display()))?;
        let name = wasm_path.file_name().ok_or_else(|| format!("wasm path {} has no file name", wasm_path.display()))?;
        (canon, Path::new(name))
      }
    };
    cordis_package_wasm::load_wasm_sidecar_manifest_confined(target, Some(&canon_base), crate::cli::env::io::MAX_MANIFEST_FILE_BYTES).map_err(|e| e.to_string())
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn resolve_wasm_signing_plugin_name(wasm_path: &std::path::Path, explicit_override: Option<&str>, explicit_id: Option<&str>) -> Option<String> {
    explicit_override
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(String::from)
      .or_else(|| load_confined_sidecar_manifest(wasm_path, None).ok().flatten().map(|(_, m)| m.name).filter(|s| !s.trim().is_empty()))
      .or_else(|| explicit_id.map(str::trim).filter(|s| !s.is_empty()).map(String::from))
      .or_else(|| wasm_path.file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from))
  }

  pub(super) struct UntaggedConfigValue(pub(super) ConfigValue);

  impl<'de> serde::Deserialize<'de> for UntaggedConfigValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      struct Visitor;
      impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = UntaggedConfigValue;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
          f.write_str("any config value")
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
          Ok(UntaggedConfigValue(ConfigValue::Null))
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
          Ok(UntaggedConfigValue(ConfigValue::Null))
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
          Ok(UntaggedConfigValue(ConfigValue::Bool(v)))
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
          Ok(UntaggedConfigValue(ConfigValue::Int(v)))
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
          Ok(UntaggedConfigValue(ConfigValue::Int(i64::try_from(v).unwrap_or(i64::MAX))))
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
          Ok(UntaggedConfigValue(ConfigValue::Float(v)))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
          Ok(UntaggedConfigValue(ConfigValue::String(v.to_owned())))
        }
        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
          Ok(UntaggedConfigValue(ConfigValue::String(v)))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
          let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
          while let Some(v) = seq.next_element::<UntaggedConfigValue>()? {
            items.push(v.0);
          }
          Ok(UntaggedConfigValue(ConfigValue::Array(items)))
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
          let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
          while let Some((k, v)) = map.next_entry::<String, UntaggedConfigValue>()? {
            entries.push((k, v.0));
          }
          Ok(UntaggedConfigValue(ConfigValue::object(entries)))
        }
      }
      deserializer.deserialize_any(Visitor)
    }
  }

  /// Parses a CLI `--config key=value` value using `serde_json::from_str` with fallback to
  /// [`crate::runtime::include::coerce_env_scalar`].
  pub fn parse_cli_config_value(raw: &str) -> ConfigValue {
    serde_json::from_str::<UntaggedConfigValue>(raw).map(|v| v.0).unwrap_or_else(|_| crate::runtime::include::coerce_env_scalar(raw))
  }

  /// Rejects group/world-readable (`0o077`) secret key file permissions on Unix.
  #[cfg(not(target_arch = "wasm32"))]
  pub fn validate_secret_key_permissions(path: &std::path::Path) -> Result<(), String> {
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

  /// Compile-time capability metadata for an optional built-in `@cordisjs/*` service.
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct BuiltinServiceFeature {
    pub service: &'static str,
    pub feature: &'static str,
    pub enabled: bool,
  }

  /// Static table mapping optional built-in services to their Cargo feature flag and compile-time status.
  pub const BUILTIN_SERVICE_FEATURES: &[BuiltinServiceFeature] = &[
    BuiltinServiceFeature { service: "@cordisjs/server", feature: "server", enabled: cfg!(feature = "server") },
    BuiltinServiceFeature { service: "@cordisjs/http", feature: "http", enabled: cfg!(feature = "http") },
    BuiltinServiceFeature { service: "@cordisjs/timer", feature: "timer", enabled: cfg!(feature = "timer") },
    BuiltinServiceFeature { service: "@cordisjs/ssr", feature: "ssr", enabled: cfg!(feature = "ssr") },
    BuiltinServiceFeature { service: "@cordisjs/template", feature: "template", enabled: cfg!(feature = "template") },
    BuiltinServiceFeature { service: "@cordisjs/hmr", feature: "hmr", enabled: cfg!(feature = "hmr") },
  ];

  /// O(1) lookup of an optional built-in service's Cargo feature metadata.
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

  /// Static table of `cordis-cli` Cargo features and their compile-time enabled status.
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

  /// Returns the list of Cargo feature names compiled into this `cordis-cli` build.
  pub fn compiled_features() -> Vec<String> {
    COMPILED_FEATURES.iter().filter(|&&(_, on)| on).map(|&(name, _)| name.to_owned()).collect()
  }

  /// Returns optional `full-services` Cargo feature names that are not enabled in this build.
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
    use std::collections::{BTreeMap, HashMap};
    use std::fmt::{self, Write as _};

    use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment};
    use saphyr_parser::{Event, Parser, ScalarStyle, Span};
    use serde::{Deserialize, Serialize};

    use super::{DiagnosticWarning, SourceLocation};

    // ── YAML parsing & dumping ──────────────────────────────────────────────────

    pub const MAX_EVAL_DEPTH: usize = 64;
    pub const MAX_EVAL_NODES: usize = 10_000;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct YamlError {
      pub message: String,
      pub line: usize,
      pub column: usize,
      pub filename: Option<String>,
    }

    impl YamlError {
      pub fn new(message: impl Into<String>, line: usize, column: usize) -> Self {
        Self { message: message.into(), line, column, filename: None }
      }
      fn at(message: impl Into<String>, span: Span) -> Self {
        Self::new(message, span.start.line(), span.start.col() + 1)
      }
    }

    impl fmt::Display for YamlError {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.filename {
          write!(f, "{file}:")?;
        }
        write!(f, "{}:{}: {}", self.line, self.column, self.message)
      }
    }
    impl std::error::Error for YamlError {}

    #[derive(Debug, Clone, PartialEq)]
    pub struct ParsedDocument {
      pub value: ConfigValue,
      pub errors: Vec<YamlError>,
      pub root_pos: Option<(usize, usize)>,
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
          let int = s.strip_prefix("0x").and_then(|h| i64::from_str_radix(h, 16).ok()).or_else(|| s.strip_prefix("0o").and_then(|o| i64::from_str_radix(o, 8).ok())).or_else(|| s.parse::<i64>().ok());
          if let Some(v) = int {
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
        ConfigValue::Array(items) => {
          for item in items {
            if let ConfigValue::Object(m) = item {
              merge(m);
            }
          }
        }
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

    fn count_nodes(val: &ConfigValue, rem: &mut usize) -> bool {
      if *rem == 0 {
        return false;
      }
      *rem -= 1;
      match val {
        ConfigValue::Array(a) => a.iter().all(|v| count_nodes(v, rem)),
        ConfigValue::Object(m) => m.iter().all(|(_, v)| count_nodes(v, rem)),
        _ => true,
      }
    }

    pub fn parse_yaml(content: &str) -> ParsedDocument {
      let (mut errors, mut stack, mut anchors) = (Vec::new(), Vec::with_capacity(8), HashMap::new());
      let (mut root, mut root_pos, mut budget) = (None, None, MAX_EVAL_NODES);
      fn tag_sfx(tag: Option<&saphyr_parser::Tag>) -> Option<&str> {
        tag.filter(|t| t.handle == "!" || t.handle == "tag:yaml.org,2002:").map(|t| t.suffix.as_str())
      }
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
            let Some(cloned) = anchors.get(&aid).cloned() else {
              errors.push(YamlError::at(format!("Unresolved alias #{aid}"), span));
              push_val(ConfigValue::Null, &mut stack, &mut root);
              continue;
            };
            if !count_nodes(&cloned, &mut budget) {
              errors.push(lim_err(span));
              break;
            }
            push_val(cloned, &mut stack, &mut root);
          }
          Event::Scalar(text, style, aid, tag) => {
            if budget == 0 {
              errors.push(lim_err(span));
              break;
            }
            budget -= 1;
            let raw = text.as_ref();
            let plain = |r| match style {
              ScalarStyle::Plain => resolve_core_scalar(r),
              _ => ConfigValue::String(r.to_owned()),
            };
            let val = match (tag.as_deref(), tag_sfx(tag.as_deref())) {
              (None, _) | (_, Some("raw")) => plain(raw),
              (_, Some("str")) => ConfigValue::String(raw.to_owned()),
              (_, Some("null")) => ConfigValue::Null,
              (_, Some("bool" | "int" | "float")) => resolve_core_scalar(raw),
              (Some(t), _) => {
                let msg = format!("Unresolved tag: {}{}", t.handle, t.suffix);
                errors.push(YamlError::at(msg, span));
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
              anchors.insert(aid, val.clone());
            }
            push_val(val, &mut stack, &mut root);
          }
          Event::SequenceStart(aid, ref tag) | Event::MappingStart(aid, ref tag) => {
            if stack.len() >= MAX_EVAL_DEPTH {
              let msg = format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})");
              errors.push(YamlError::at(msg, span));
              break;
            }
            if budget == 0 {
              errors.push(lim_err(span));
              break;
            }
            budget -= 1;
            let suffix = tag_sfx(tag.as_deref());
            if let Some(t) = tag.as_deref()
              && !matches!(suffix, Some("raw" | "seq" | "map"))
            {
              let msg = format!("Unresolved tag: {}{}", t.handle, t.suffix);
              errors.push(YamlError::at(msg, span));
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
              anchors.insert(aid, val.clone());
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
        for e in &mut doc.errors {
          e.filename = fname.clone();
        }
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

    pub fn dump_yaml(value: &ConfigValue) -> Result<String, YamlError> {
      let mut out = String::new();
      emit_yaml(value, 0, false, 0, &mut out)?;
      if !out.ends_with('\n') {
        out.push('\n');
      }
      Ok(out)
    }

    fn emit_yaml_str(s: &str, out: &mut String) {
      let needs_quote = s.is_empty()
        || s.starts_with(' ')
        || s.ends_with([' ', ':'])
        || s.contains(": ")
        || s.contains(" #")
        || s.bytes().any(|b| b < 0x20)
        || !matches!(resolve_core_scalar(s), ConfigValue::String(_))
        || b"!&*?:-[]{},#|>'\"%@`".contains(&s.as_bytes()[0]);
      if !needs_quote {
        out.push_str(s);
      } else if let Ok(quoted) = serde_json::to_string(s) {
        out.push_str(&quoted);
      }
    }

    fn emit_yaml(val: &ConfigValue, indent: usize, first_inline: bool, depth: usize, out: &mut String) -> Result<(), YamlError> {
      if depth > MAX_EVAL_DEPTH {
        return Err(YamlError::new(format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})"), 1, 1));
      }
      match val {
        ConfigValue::Null => out.push_str("null"),
        ConfigValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        ConfigValue::Int(i) => {
          let _ = write!(out, "{i}");
        }
        ConfigValue::Float(f) if f.is_nan() => out.push_str(".nan"),
        ConfigValue::Float(f) if f.is_infinite() => out.push_str(if f.is_sign_negative() { "-.inf" } else { ".inf" }),
        ConfigValue::Float(f) => {
          let start = out.len();
          let _ = write!(out, "{f}");
          if !out[start..].contains(['.', 'e', 'E']) {
            out.push_str(".0");
          }
        }
        ConfigValue::String(s) => emit_yaml_str(s, out),
        ConfigValue::Array(items) if items.is_empty() => out.push_str("[]"),
        ConfigValue::Array(items) => {
          let pad = " ".repeat(indent);
          for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
              out.push('\n');
            }
            out.push_str(&pad);
            let inline_obj = matches!(item, ConfigValue::Object(o) if !o.is_empty());
            out.push_str(if matches!(item, ConfigValue::Array(a) if !a.is_empty()) { "-\n" } else { "- " });
            emit_yaml(item, indent + 2, inline_obj, depth + 1, out)?;
          }
        }
        ConfigValue::Object(obj) if obj.is_empty() => out.push_str("{}"),
        ConfigValue::Object(obj) => {
          let pad = " ".repeat(indent);
          for (idx, (k, v)) in obj.iter().enumerate() {
            if idx > 0 {
              out.push('\n');
            }
            if idx > 0 || !first_inline {
              out.push_str(&pad);
            }
            emit_yaml_str(k, out);
            let inline = match v {
              ConfigValue::Array(a) => a.is_empty(),
              ConfigValue::Object(o) => o.is_empty(),
              _ => true,
            };
            out.push_str(if inline { ": " } else { ":\n" });
            emit_yaml(v, indent + 2, false, depth + 1, out)?;
          }
        }
      }
      Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn format_yaml_errors(file: &str, errs: &[YamlError]) -> String {
      errs.iter().map(|e| format!("{file}:{}:{}: {}", e.line, e.column, e.message)).collect::<Vec<_>>().join("; ")
    }

    // ── Mode overlays & patching ────────────────────────────────────────────────

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct InvalidModeError {
      pub mode: String,
      pub reason: String,
    }

    impl fmt::Display for InvalidModeError {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid config mode {:?}: {}", self.mode, self.reason)
      }
    }
    impl std::error::Error for InvalidModeError {}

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
      let (dir, file) = match base_path.rfind(['/', '\\']) {
        Some(i) => (&base_path[..=i], &base_path[i + 1..]),
        None => ("", base_path),
      };
      if file.is_empty() {
        return Ok([None, None, None]);
      }
      let (stem, ext) = match file.rfind('.') {
        Some(i) if i > 0 => (&file[..i], &file[i..]),
        _ => (file, ""),
      };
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

    type OriginMap = HashMap<Vec<PathSegment>, String>;

    fn record_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, source: &str, out: &mut OriginMap) {
      match v {
        ConfigValue::Object(es) => {
          if es.is_empty() && !pos_path.is_empty() {
            out.insert(pos_path.clone(), source.to_owned());
          } else {
            for (k, val) in es {
              pos_path.push(PathSegment::Key(k.clone()));
              record_leaf_origins(val, pos_path, source, out);
              pos_path.pop();
            }
          }
        }
        ConfigValue::Array(xs) => {
          if xs.is_empty() && !pos_path.is_empty() {
            out.insert(pos_path.clone(), source.to_owned());
          } else {
            for (i, val) in xs.iter().enumerate() {
              pos_path.push(PathSegment::Index(i));
              record_leaf_origins(val, pos_path, source, out);
              pos_path.pop();
            }
          }
        }
        _ => {
          if !pos_path.is_empty() {
            out.insert(pos_path.clone(), source.to_owned());
          }
        }
      }
    }

    /// Deep-merges two `ConfigValue::Object`s, optionally recording winning file origins for overwritten/new leaves.
    fn merge_objects_tracked(base: &ConfigValue, overlay: &ConfigValue, pos_path: &mut Vec<PathSegment>, ov_src: &str, mut origins: Option<&mut OriginMap>) -> ConfigValue {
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

    pub fn overlay_layers_to_patches(base_data: &[ConfigValue], layers: &[&[ConfigValue]]) -> Vec<PatchOptions> {
      let mut known: HashMap<&str, Cow<'_, ConfigValue>> = HashMap::with_capacity(base_data.len());
      index_entries(base_data, &mut known);
      let mut patches = Vec::new();
      let mut empty_path = Vec::new();
      for &layer in layers {
        for entry in layer {
          let Some(id) = entry.spec_id().filter(|id| known.contains_key(id)) else {
            patches.push(PatchOptions { insert: Some(vec![entry.clone()]), ..Default::default() });
            index_entries(std::slice::from_ref(entry), &mut known);
            continue;
          };
          let Some(fields) = entry.as_object() else {
            continue;
          };
          let existing = known.get_mut(id).expect("checked");
          let mut patch = PatchOptions { id: Some(id.to_owned()), overrides: Vec::with_capacity(fields.len()), ..Default::default() };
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
            patch.overrides.push((key.clone(), eff.clone()));
            existing.to_mut().set_field(key.clone(), eff);
          }
          if !patch.overrides.is_empty() {
            patches.push(patch);
          }
        }
      }
      patches
    }

    fn index_entry_paths(list: &[ConfigValue], prefix: &mut Vec<usize>, start_offset: usize, index: &mut std::collections::HashMap<String, Vec<usize>>) {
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

    fn entry_by_path_mut<'a>(list: &'a mut [ConfigValue], path: &[usize]) -> Option<&'a mut ConfigValue> {
      let (&first, rest) = path.split_first()?;
      let mut cur = list.get_mut(first)?;
      for &idx in rest {
        cur = super::group_members_mut(cur)?.get_mut(idx)?;
      }
      Some(cur)
    }

    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    pub struct PatchOptions {
      pub id: Option<String>,
      pub insert: Option<Vec<ConfigValue>>,
      pub name: Option<String>,
      pub overrides: Vec<(String, ConfigValue)>,
    }

    impl PatchOptions {
      pub fn set_override(&mut self, key: String, value: ConfigValue) {
        self.overrides.push((key, value));
      }
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct PatchResult {
      pub data: Vec<ConfigValue>,
      pub warnings: Vec<DiagnosticWarning>,
    }

    pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
      if patches.is_empty() {
        return PatchResult { data: data.to_vec(), warnings: Vec::new() };
      }
      let mut out = data.to_vec();
      let mut warnings = Vec::new();
      let mut id_index = std::collections::HashMap::with_capacity(out.len());
      let mut prefix = Vec::new();
      index_entry_paths(&out, &mut prefix, 0, &mut id_index);
      let mut warn = |fmt: &str, args| warnings.push(DiagnosticWarning::new(fmt, args));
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
              let Some(path) = id_index.get(gid).cloned() else {
                warn("cannot insert into group %C: not found", vec![gid.to_owned()]);
                continue;
              };
              let Some(entry) = entry_by_path_mut(&mut out, &path) else {
                warn("cannot insert into group %C: not found", vec![gid.to_owned()]);
                continue;
              };
              if let Some(ref exp) = p.name
                && entry.spec_name() != Some(exp.as_str())
              {
                warn("patch name mismatch for %C: expected %C", vec![gid.to_owned(), exp.clone()]);
                continue;
              }
              match super::group_members_mut(entry) {
                Some(m) => {
                  let start = m.len();
                  m.extend(ins.iter().cloned());
                  prefix.clear();
                  prefix.extend_from_slice(&path);
                  index_entry_paths(&m[start..], &mut prefix, start, &mut id_index);
                }
                None => warn("cannot insert into group %C: not a group", vec![gid.to_owned()]),
              }
            }
          }
          continue;
        }
        let Some(ref id) = p.id else { continue };
        let Some(path) = id_index.get(id).cloned() else {
          warn("cannot patch entry %C: not found", vec![id.clone()]);
          continue;
        };
        let Some(entry) = entry_by_path_mut(&mut out, &path) else {
          warn("cannot patch entry %C: not found", vec![id.clone()]);
          continue;
        };
        if let Some(ref exp) = p.name
          && entry.spec_name() != Some(exp.as_str())
        {
          warn("patch name mismatch for %C: expected %C", vec![id.clone(), exp.clone()]);
          continue;
        }
        let mut is_group = entry.spec_name() == Some(super::GROUP_NAME);
        let mut reindex_tree = false;
        for (k, v) in &p.overrides {
          match k.as_str() {
            "id" if entry.spec_id() != v.as_str() => reindex_tree = true,
            "name" => {
              let next_is_group = v.as_str() == Some(super::GROUP_NAME);
              if is_group || next_is_group {
                reindex_tree = true;
              }
              is_group = next_is_group;
            }
            "config" if is_group => reindex_tree = true,
            _ => {}
          }
          entry.set_field(k.clone(), v.clone());
        }
        if reindex_tree {
          id_index.clear();
          prefix.clear();
          index_entry_paths(&out, &mut prefix, 0, &mut id_index);
        }
      }
      PatchResult { data: out, warnings }
    }

    // ── Env interpolation ───────────────────────────────────────────────────────

    pub const MAX_INTERPOLATION_DEPTH: usize = 64;
    const DEPTH_MSG: &str = "interpolation recursion depth limit exceeded";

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

    pub fn interpolate_env(v: &ConfigValue, env: &BTreeMap<String, String>, base: &[PathSegment]) -> InterpolateEnvResponse {
      interpolate_env_with(v, env, base)
    }

    pub fn interpolate_env_with<E: EnvLookup>(v: &ConfigValue, env: &E, base: &[PathSegment]) -> InterpolateEnvResponse {
      let (mut path, mut issues) = (base.to_vec(), Vec::new());
      let value = walk(v, env, &mut path, &mut issues, None, 0);
      InterpolateEnvResponse { value, issues }
    }

    pub(super) fn interpolate_env_items<E: EnvLookup>(items: &[ConfigValue], env: &E, base: &[PathSegment]) -> (Vec<ConfigValue>, Vec<InterpolationIssue>) {
      let (mut path, mut issues) = (base.to_vec(), Vec::new());
      let mut out = Vec::with_capacity(items.len());
      for (idx, item) in items.iter().enumerate() {
        path.push(PathSegment::Index(idx));
        let val = walk(item, env, &mut path, &mut issues, None, 1);
        path.pop();
        out.push(val);
      }
      (out, issues)
    }

    fn push_issue(issues: &mut Vec<InterpolationIssue>, key: &str, path: &[PathSegment], msg: impl Into<String>) {
      issues.push(InterpolationIssue { key: key.to_owned(), path: path.to_vec(), message: msg.into(), location: None });
    }

    fn walk<E: EnvLookup>(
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
          crate::cli::internal::expand_template(s, &mut resolved, depth, &mut interp);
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
              let val = walk(item, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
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
              let val = walk(v, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
              path.pop();
              (k.clone(), val)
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

    impl<E: EnvLookup> crate::cli::internal::ExpandHooks for Interp<'_, E> {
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
                crate::cli::internal::expand_template(def_raw, out, depth + 1, self);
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

    // ── Prefixed env binding, CLI overrides, diff/lookup & sync config resolver ─

    /// Default key-segment separator for prefixed environment variable bindings.
    pub const DEFAULT_ENV_SEPARATOR: &str = "__";

    pub const DECL_RESERVED_FIELDS: &[&str] = &["id", "name", "config", "disabled", "inject", "isolate", "when", "manifest"];

    /// Safely coerces a raw environment variable string into a `ConfigValue` scalar.
    ///
    /// Empty strings remain `ConfigValue::String("")`, non-finite float spellings
    /// (`inf`, `NaN`) remain strings, and overflowing integers fall back to strings.
    pub fn coerce_env_scalar(raw: &str) -> ConfigValue {
      match raw {
        "" => ConfigValue::String(String::new()),
        "~" | "null" | "Null" | "NULL" => ConfigValue::Null,
        "true" | "True" | "TRUE" => ConfigValue::Bool(true),
        "false" | "False" | "FALSE" => ConfigValue::Bool(false),
        _ => {
          if let Ok(n) = raw.parse::<i64>() {
            return ConfigValue::Int(n);
          }
          if raw.contains(['.', 'e', 'E'])
            && let Ok(f) = raw.parse::<f64>()
            && f.is_finite()
          {
            return ConfigValue::Float(f);
          }
          ConfigValue::String(raw.to_owned())
        }
      }
    }

    fn find_decl_pos_path_mode(items: &[ConfigValue], target_id: &str, prefix: &[PathSegment], exact: bool) -> Option<Vec<PathSegment>> {
      for (idx, item) in items.iter().enumerate() {
        let mut cur = prefix.to_vec();
        cur.push(PathSegment::Index(idx));
        if item.spec_id().is_some_and(|id| if exact { id == target_id } else { id.eq_ignore_ascii_case(target_id) }) {
          return Some(cur);
        }
        if let Some(members) = super::group_members(item) {
          cur.push(PathSegment::Key("config".to_owned()));
          if let Some(found) = find_decl_pos_path_mode(members, target_id, &cur, exact) {
            return Some(found);
          }
        }
      }
      None
    }

    fn find_decl_pos_path_ci(items: &[ConfigValue], target_id: &str, prefix: &[PathSegment]) -> Option<Vec<PathSegment>> {
      find_decl_pos_path_mode(items, target_id, prefix, true).or_else(|| find_decl_pos_path_mode(items, target_id, prefix, false))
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

    struct OriginTrack<'a> {
      base_pos: &'a [PathSegment],
      source: &'a str,
      file_origins: &'a mut OriginMap,
      env_origins: &'a mut OriginMap,
    }

    fn set_nested_value(root: &mut ConfigValue, segments: &[&str], value: ConfigValue, lowercase_new: bool, allow_array_index: bool, mut origins: Option<OriginTrack<'_>>) -> Option<Vec<String>> {
      if segments.is_empty() {
        return None;
      }
      let mut resolved_keys = Vec::with_capacity(segments.len());
      let mut pos_path = origins.as_ref().map_or_else(Vec::new, |o| o.base_pos.to_vec());
      let mut cur = root;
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
              if let Some(o) = origins.as_mut() {
                o.file_origins.retain(|p, _| !p.starts_with(&pos_path));
                o.env_origins.retain(|p, _| !p.starts_with(&pos_path));
                record_leaf_origins(&value, &mut pos_path, o.source, o.file_origins);
              }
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
            let i = seg.parse::<usize>().ok()?;
            if i >= xs.len() {
              return None;
            }
            resolved_keys.push(i.to_string());
            if origins.is_some() {
              pos_path.push(PathSegment::Index(i));
            }
            if is_last {
              if let Some(o) = origins.as_mut() {
                o.file_origins.retain(|p, _| !p.starts_with(&pos_path));
                o.env_origins.retain(|p, _| !p.starts_with(&pos_path));
                record_leaf_origins(&value, &mut pos_path, o.source, o.file_origins);
              }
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

    /// Scans `env` in a single linear pass (no regex) for variables matching `prefix`
    /// and binds coerced scalar values into matching declarations in `items`.
    ///
    /// Returns the list of `(canonical_path, env_var_name)` bindings applied.
    pub fn bind_prefixed_env(items: &mut [ConfigValue], env: &HashMap<String, String>, prefix: &str, separator: &str) -> Vec<(String, String)> {
      if prefix.is_empty() || env.is_empty() || items.is_empty() {
        return Vec::new();
      }
      let sep = if separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { separator };
      let prefix_has_sep = prefix.ends_with(sep);

      let mut matches: Vec<(&str, &str, &str)> = Vec::new();
      for (k, v) in env {
        let Some(after_prefix) = k.strip_prefix(prefix) else { continue };
        let rest = if prefix_has_sep {
          after_prefix
        } else {
          let Some(stripped) = after_prefix.strip_prefix(sep) else { continue };
          stripped
        };
        if rest.is_empty() || rest.contains('\0') {
          continue;
        }
        matches.push((k.as_str(), rest, v.as_str()));
      }
      if matches.is_empty() {
        return Vec::new();
      }
      matches.sort_unstable_by_key(|(k, _, _)| *k);

      let mut applied = Vec::with_capacity(matches.len());
      for (env_var, rest, raw_val) in matches {
        let segments: Vec<&str> = rest.split(sep).collect();
        if segments.len() < 2 || segments.iter().any(|s| s.is_empty()) || segments[1].eq_ignore_ascii_case("id") {
          continue;
        }
        let Some(pos_path) = find_decl_pos_path_ci(items, segments[0], &[]) else { continue };
        let Some(decl) = resolve_items_pos_path_mut(items, &pos_path) else { continue };
        let Some(decl_id) = decl.spec_id().map(str::to_owned) else { continue };

        let coerced = coerce_env_scalar(raw_val);
        let bound_keys = if !is_reserved_or_existing_field(decl, segments[1]) && decl.get("config").and_then(ConfigValue::as_object_ref).is_some() {
          let mut path_segs = Vec::with_capacity(segments.len());
          path_segs.push("config");
          path_segs.extend_from_slice(&segments[1..]);
          set_nested_value(decl, &path_segs, coerced, true, false, None)
        } else {
          set_nested_value(decl, &segments[1..], coerced, true, false, None)
        };

        if let Some(keys) = bound_keys {
          let mut canonical = String::with_capacity(decl_id.len() + rest.len() + 2);
          canonical.push_str(&decl_id);
          for key in keys {
            canonical.push('.');
            canonical.push_str(&key);
          }
          applied.push((canonical, env_var.to_owned()));
        }
      }
      applied
    }

    fn find_cli_override_target(items: &[ConfigValue], seg0: &str) -> Option<Vec<PathSegment>> {
      if let Ok(i) = seg0.parse::<usize>()
        && i < items.len()
      {
        Some(vec![PathSegment::Index(i)])
      } else {
        find_decl_pos_path_ci(items, seg0, &[])
      }
    }

    fn apply_cli_override_on_decl(target: &mut ConfigValue, segs: &[&str], parsed: ConfigValue, origins: Option<OriginTrack<'_>>) -> Option<Vec<String>> {
      if !is_reserved_or_existing_field(target, segs[1]) {
        let mut full = Vec::with_capacity(segs.len());
        full.push("config");
        full.extend_from_slice(&segs[1..]);
        set_nested_value(target, &full, parsed, false, true, origins)
      } else {
        set_nested_value(target, &segs[1..], parsed, false, true, origins)
      }
    }

    fn apply_cli_overrides_to_items(items: &mut [ConfigValue], overrides: &[(String, String)], mut origins: Option<(&mut OriginMap, &mut OriginMap)>) -> Vec<(String, String)> {
      if items.is_empty() || overrides.is_empty() {
        return Vec::new();
      }
      let mut applied = Vec::with_capacity(overrides.len());
      for (raw_key, raw_val) in overrides {
        let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
        if segs.len() < 2 || segs[1].eq_ignore_ascii_case("id") {
          continue;
        }
        let Some(pos_path) = find_cli_override_target(items, segs[0]) else { continue };
        let Some(target) = resolve_items_pos_path_mut(items, &pos_path) else { continue };
        let decl_id = target.spec_id().unwrap_or(segs[0]).to_owned();
        let parsed = crate::runtime::config::parse_cli_config_value(raw_val);
        let track = origins.as_mut().map(|(fo, eo)| OriginTrack { base_pos: &pos_path, source: "cli", file_origins: fo, env_origins: eo });
        if let Some(keys) = apply_cli_override_on_decl(target, &segs, parsed, track) {
          let mut canonical = String::with_capacity(decl_id.len() + raw_key.len() + 8);
          canonical.push_str(&decl_id);
          for key in keys {
            canonical.push('.');
            canonical.push_str(&key);
          }
          applied.push((canonical, raw_key.clone()));
        }
      }
      applied
    }

    /// Applies raw CLI `--config key=value` overrides in place onto top-level declarations,
    /// returning applied `(canonical_path, raw_key)` pairs without storing raw values.
    pub fn bind_cli_overrides(items: &mut [ConfigValue], overrides: &[(String, String)]) -> Vec<(String, String)> {
      apply_cli_overrides_to_items(items, overrides, None)
    }

    fn array_spec_id_counts(xs: &[ConfigValue]) -> HashMap<&str, usize> {
      let mut counts = HashMap::with_capacity(xs.len());
      for item in xs {
        if let Some(id) = item.spec_id() {
          *counts.entry(id).or_insert(0) += 1;
        }
      }
      counts
    }

    fn array_semantic_segment(item: &ConfigValue, idx: usize, len: usize, counts: &HashMap<&str, usize>) -> String {
      if let Some(id) = item.spec_id()
        && counts.get(id) == Some(&1)
        && !id.parse::<usize>().is_ok_and(|n| n < len && n != idx && n.to_string() == id)
      {
        return id.to_owned();
      }
      idx.to_string()
    }

    fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
      if let Some(found) = xs.iter().enumerate().find(|(_, item)| item.spec_id() == Some(seg)) {
        return Some(found);
      }
      if let Some(found) = xs.iter().enumerate().find(|(_, item)| item.spec_name() == Some(seg)) {
        return Some(found);
      }
      let idx = seg.parse::<usize>().ok()?;
      xs.get(idx).map(|item| (idx, item))
    }

    pub fn lookup_config_key_with_paths<'a>(v: &'a ConfigValue, key_path: &str) -> Option<(&'a ConfigValue, String, Vec<PathSegment>)> {
      let mut cur = v;
      let mut semantic_prefix = String::new();
      let mut pos_path = Vec::new();
      let push_sem = |prefix: &mut String, seg: &str| {
        if !prefix.is_empty() {
          prefix.push('.');
        }
        prefix.push_str(seg);
      };
      for seg in key_path.split('.').filter(|s| !s.is_empty()) {
        match cur {
          ConfigValue::Object(es) => {
            if let Some(val) = es.get(seg) {
              push_sem(&mut semantic_prefix, seg);
              pos_path.push(PathSegment::Key(seg.to_owned()));
              cur = val;
            } else if cur.spec_name().is_some()
              && let Some(cfg_val) = es.get("config")
              && let ConfigValue::Object(cfg_es) = cfg_val
              && let Some(val) = cfg_es.get(seg)
            {
              push_sem(&mut semantic_prefix, "config");
              pos_path.push(PathSegment::Key("config".to_owned()));
              push_sem(&mut semantic_prefix, seg);
              pos_path.push(PathSegment::Key(seg.to_owned()));
              cur = val;
            } else {
              return None;
            }
          }
          ConfigValue::Array(xs) => {
            let (idx, item) = find_array_element(xs, seg)?;
            let counts = array_spec_id_counts(xs);
            let sem = array_semantic_segment(item, idx, xs.len(), &counts);
            push_sem(&mut semantic_prefix, &sem);
            pos_path.push(PathSegment::Index(idx));
            cur = item;
          }
          _ => return None,
        }
      }
      Some((cur, semantic_prefix, pos_path))
    }

    pub fn lookup_config_key<'a>(v: &'a ConfigValue, key_path: &str) -> Option<&'a ConfigValue> {
      lookup_config_key_with_paths(v, key_path).map(|(val, _, _)| val)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub struct DiffLeaf {
      pub path: String,
      pub positional_path: Vec<PathSegment>,
      pub value: ConfigValue,
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn collect_diff_leaves(v: &ConfigValue, semantic_prefix: &str, pos_path: &mut Vec<PathSegment>, out: &mut Vec<DiffLeaf>) {
      match v {
        ConfigValue::Object(es) => {
          if es.is_empty() && !semantic_prefix.is_empty() {
            out.push(DiffLeaf { path: semantic_prefix.to_owned(), positional_path: pos_path.clone(), value: ConfigValue::object(Vec::<(String, ConfigValue)>::new()) });
          } else {
            for (k, val) in es {
              let next = if semantic_prefix.is_empty() { k.clone() } else { format!("{semantic_prefix}.{k}") };
              pos_path.push(PathSegment::Key(k.clone()));
              collect_diff_leaves(val, &next, pos_path, out);
              pos_path.pop();
            }
          }
        }
        ConfigValue::Array(xs) => {
          if xs.is_empty() && !semantic_prefix.is_empty() {
            out.push(DiffLeaf { path: semantic_prefix.to_owned(), positional_path: pos_path.clone(), value: ConfigValue::Array(Vec::new()) });
          } else {
            let counts = array_spec_id_counts(xs);
            for (i, val) in xs.iter().enumerate() {
              let seg = array_semantic_segment(val, i, xs.len(), &counts);
              let next = if semantic_prefix.is_empty() { seg } else { format!("{semantic_prefix}.{seg}") };
              pos_path.push(PathSegment::Index(i));
              collect_diff_leaves(val, &next, pos_path, out);
              pos_path.pop();
            }
          }
        }
        other => {
          if !semantic_prefix.is_empty() {
            out.push(DiffLeaf { path: semantic_prefix.to_owned(), positional_path: pos_path.clone(), value: other.clone() });
          }
        }
      }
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
        let bound = bind_prefixed_env(items, env_map, prefix, DEFAULT_ENV_SEPARATOR);
        for (canonical, var_name) in bound {
          let src = sources.get(&var_name).map_or_else(|| "process.env".to_owned(), format_env_source);
          let origin = format!("EnvPrefixed({var_name} via {src})");
          if let Some((decl_id, rest)) = canonical.split_once('.')
            && let Some(mut pos_path) = find_decl_pos_path_mode(items, decl_id, root_prefix, true)
          {
            for seg in rest.split('.').filter(|s| !s.is_empty()) {
              pos_path.push(PathSegment::Key(seg.to_owned()));
            }
            env_origins.insert(pos_path, origin);
          } else {
            let mut fallback = root_prefix.to_vec();
            for seg in canonical.split('.').filter(|s| !s.is_empty()) {
              fallback.push(PathSegment::Key(seg.to_owned()));
            }
            env_origins.insert(fallback, origin);
          }
        }
      }

      /// CLI `--config` override applicator used by `resolve_config_sync` with origin tracking.
      fn apply_cli_overrides_with_origins(value: &mut ConfigValue, overrides: &[(String, String)], file_origins: &mut OriginMap, env_origins: &mut OriginMap) {
        if let ConfigValue::Array(items) = value {
          let _ = apply_cli_overrides_to_items(items, overrides, Some((file_origins, env_origins)));
          return;
        }
        for (raw_key, raw_val) in overrides {
          let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
          if segs.is_empty() {
            continue;
          }
          let parsed = parse_cli_config_value(raw_val);
          let track = OriginTrack { base_pos: &[], source: "cli", file_origins, env_origins };
          let _ = set_nested_value(value, &segs, parsed, false, true, Some(track));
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

        let ov_paths = resolve_overlay_paths(&cs, Some(&mode)).map_err(|e| e.to_string())?;
        let mut merged = doc.value;
        for ov_path in ov_paths.into_iter().flatten() {
          let p = Path::new(&ov_path);
          if !p.exists() {
            continue;
          }
          let ov_raw = crate::cli::env::io::read_bounded_string(p, crate::cli::env::io::MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read overlay {ov_path}: {e}"))?;
          match &merged {
            ConfigValue::Array(cur_items) => {
              let layer = parse_overlay_yaml(&ov_path, &ov_raw).map_err(|errs| format_yaml_errors(&ov_path, &errs))?;
              let mut before = Vec::new();
              collect_diff_leaves(&merged, "", &mut Vec::new(), &mut before);
              let before_map: HashMap<&str, &DiffLeaf> = before.iter().map(|leaf| (leaf.path.as_str(), leaf)).collect();
              let prev_origins = std::mem::take(&mut file_origins);
              let patches = overlay_layers_to_patches(cur_items, &[layer.as_slice()]);
              let next_items = apply_patches(cur_items, &patches).data;
              merged = ConfigValue::Array(next_items);
              let mut after = Vec::new();
              collect_diff_leaves(&merged, "", &mut Vec::new(), &mut after);
              for leaf in after {
                let origin = match before_map.get(leaf.path.as_str()) {
                  Some(prev) if prev.value == leaf.value => prev_origins.get(&prev.positional_path).cloned().unwrap_or_else(|| "base".to_owned()),
                  _ => ov_path.clone(),
                };
                file_origins.insert(leaf.positional_path, origin);
              }
            }
            ConfigValue::Object(_) => {
              let ov_doc = parse_yaml(&ov_raw);
              if !ov_doc.errors.is_empty() {
                return Err(format_yaml_errors(&ov_path, &ov_doc.errors));
              }
              merged = merge_objects_tracked(&merged, &ov_doc.value, &mut Vec::new(), &ov_path, Some(&mut file_origins));
            }
            _ => {
              let ov_doc = parse_yaml(&ov_raw);
              if !ov_doc.errors.is_empty() {
                return Err(format_yaml_errors(&ov_path, &ov_doc.errors));
              }
              file_origins.clear();
              record_leaf_origins(&ov_doc.value, &mut Vec::new(), &ov_path, &mut file_origins);
              merged = ov_doc.value;
            }
          }
        }

        let mut pos_vars: HashMap<Vec<PathSegment>, Vec<String>> = HashMap::new();
        let (mut path, mut issues) = (Vec::new(), Vec::new());
        let mut resolved_value = walk(&merged, env_res.loaded.env.as_map(), &mut path, &mut issues, Some(&mut pos_vars), 0);
        if !issues.is_empty() {
          let msg = issues
            .iter()
            .map(|iss| {
              let loc = iss.location.as_ref().map_or_else(
                || format!("{cs}:1:1"),
                |l| {
                  let fname = if l.filename.is_empty() { cs.as_str() } else { l.filename.as_str() };
                  format!("{fname}:{}:{}", l.line, l.column)
                },
              );
              let kp = format_path_segments(&iss.path);
              if kp.is_empty() { format!("{loc}: {}", iss.message) } else { format!("{loc} ({kp}): {}", iss.message) }
            })
            .collect::<Vec<_>>()
            .join("; ");
          return Err(msg);
        }

        let mut env_origins: OriginMap = HashMap::new();
        for (p, vars) in pos_vars {
          let srcs: Vec<String> = vars.iter().filter_map(|v| env_res.loaded.sources.get(v).map(format_env_source)).collect();
          if !srcs.is_empty() {
            env_origins.insert(p, srcs.join(", "));
          }
        }

        if let Some(prefix) = env_prefix.map(str::trim).filter(|s| !s.is_empty()) {
          let env_hash: HashMap<String, String> = env_res.loaded.env.as_map().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
          match &mut resolved_value {
            ConfigValue::Array(items) => {
              apply_prefixed_env_to_items(items, &env_hash, prefix, &env_res.loaded.sources, &[], &mut env_origins);
            }
            ConfigValue::Object(obj) => {
              if let Some(ConfigValue::Array(items)) = obj.get_mut("plugins") {
                apply_prefixed_env_to_items(items, &env_hash, prefix, &env_res.loaded.sources, &[PathSegment::Key("plugins".to_owned())], &mut env_origins);
              }
            }
            _ => {}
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
  use cordis_fs::{Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, PathInput, WatchFilter, WatchOptions, Watcher, resolve_path};
  use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger, blake3_hash};
  use cordis_spec::value::deep_equal;
  #[cfg(all(feature = "template", not(target_arch = "wasm32")))]
  use cordis_template::{TEMPLATE_SERVICE_NAME, TemplateInterceptMeta};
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
    coerce_env_scalar, dump_yaml, interpolate_env, interpolate_env_with, lookup_config_key, lookup_config_key_with_paths, overlay_layers_to_patches, parse_overlay_yaml, parse_yaml,
    resolve_core_scalar, resolve_overlay_paths, validate_mode_name,
  };
  #[cfg(not(target_arch = "wasm32"))]
  pub use parse::{DiffLeaf, ResolvedConfig, collect_diff_leaves, env_origins_for_path, format_yaml_errors, lookup_winning_file, resolve_config_sync};
  pub use wasm::decl_wasm_manifest_schema;
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) use wasm::resolve_wasm_manifest_for_path;
  #[cfg(not(target_arch = "wasm32"))]
  pub use wasm::{WasmDeclReloadContext, WasmPluginTable, lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config};

  use cordis_package_wasm::wasm_policy::is_wasm_path;
  use parse::{interpolate_env_items, parse_top_level_array};
  #[cfg(not(target_arch = "wasm32"))]
  use wasm::{WasmSpawnerState, prevalidate_wasm_actions_async, spawn_wasm_inner_fiber, validate_wasm_actions_sync};

  // ── Errors & diagnostics ────────────────────────────────────────────────────

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct SourceLocation {
    pub filename: String,
    pub line: usize,
    pub column: usize,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct DiagnosticWarning {
    pub format: String,
    pub args: Vec<String>,
  }

  impl DiagnosticWarning {
    pub fn new(format: impl Into<String>, args: Vec<String>) -> Self {
      Self { format: format.into(), args }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HostError {
    pub code: String,
    pub message: String,
    pub location: Option<SourceLocation>,
  }

  impl HostError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
      Self { code: code.into(), message: message.into(), location: None }
    }
  }
  impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "{}: {}", self.code, self.message)
    }
  }
  impl std::error::Error for HostError {}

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
        Some(o) if !deep_equal(o, d) => actions.push(GroupAction::Update { id: id.to_owned(), config: d.clone() }),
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
      let prev = lock(&self.state).config.clone();
      let actions = diff_group(&prev, &next);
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
              let f = spawned_iter.next().expect("pre-spawned fiber for GroupAction::Create");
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
  fn fserr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("intercept.std:fs: {m}"))
  }
  fn tplerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("intercept.std:template: {m}"))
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
                return Err(tplerr("built-in service `std:template` is not enabled in this build"));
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

  pub(crate) fn merge_component_inject(comp: &Inject, decl: Inject) -> Inject {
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

  #[derive(Deserialize)]
  struct FsRuleSpec {
    prefix: String,
    #[serde(default)]
    permissions: Option<FsPermsSpec>,
  }

  #[derive(Deserialize)]
  struct FsInterceptObjectSpec {
    #[serde(default, alias = "denyAll")]
    deny_all: Option<bool>,
    #[serde(default, alias = "readOnly")]
    readonly: Option<bool>,
    #[serde(default)]
    permissions: Option<FsPermsSpec>,
    #[serde(default, alias = "baseUrl")]
    base_url: Option<String>,
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default)]
    rules: Option<Vec<FsRuleSpec>>,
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

  pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
    let parsed: FsInterceptSpec = crate::runtime::config::deserialize_config_value(spec, false, false).map_err(|e| fserr(e.to_string()))?;
    let obj = match parsed {
      FsInterceptSpec::Null(()) => return Ok(FsIntercept::unrestricted()),
      FsInterceptSpec::Root(root) => {
        let url = norm_fs_dir(&root)?;
        return Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url));
      }
      FsInterceptSpec::Obj(obj) => obj,
    };
    if obj.deny_all == Some(true) {
      return Ok(FsIntercept::deny_all());
    }
    let norm_pfx = |raw: &str| -> Result<String, CoreError> {
      let t = raw.trim();
      if t.is_empty() || cordis_fs::is_scheme_only(t) || t.contains("://") { Ok(t.to_owned()) } else { Ok(norm_fs_dir(t)?.as_str().to_owned()) }
    };
    let perms = match obj.permissions {
      Some(p) => p.into_perms()?,
      None if obj.readonly == Some(true) => FsPermissionSet::READ_WATCH,
      None => FsPermissionSet::ALL,
    };
    let (mut icpt, mut has_base) = (FsIntercept::unrestricted(), false);
    if let Some(s) = obj.base_url {
      icpt = icpt.with_base_url(norm_fs_dir(&s)?);
      has_base = true;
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
    for rule in obj.rules.unwrap_or_default() {
      let rperms = rule.permissions.map_or(Ok(perms), FsPermsSpec::into_perms)?;
      icpt = icpt.with_rule(norm_pfx(&rule.prefix)?, rperms);
    }
    Ok(icpt)
  }

  #[cfg(all(feature = "template", not(target_arch = "wasm32")))]
  #[derive(Deserialize)]
  struct TemplateInterceptObjectSpec {
    namespace: String,
  }

  #[cfg(all(feature = "template", not(target_arch = "wasm32")))]
  #[derive(Deserialize)]
  #[serde(untagged)]
  enum TemplateInterceptSpec {
    Namespace(String),
    Obj(TemplateInterceptObjectSpec),
  }

  #[cfg(all(feature = "template", not(target_arch = "wasm32")))]
  pub fn parse_template_intercept(spec: &ConfigValue) -> Result<TemplateInterceptMeta, CoreError> {
    if !matches!(spec, ConfigValue::String(_) | ConfigValue::Object(_)) {
      return Err(tplerr(format!("expected string or object, got {}", spec.kind())));
    }
    let parsed: TemplateInterceptSpec = crate::runtime::config::deserialize_config_value(spec, false, false).map_err(|e| tplerr(e.to_string()))?;
    let raw = match parsed {
      TemplateInterceptSpec::Namespace(ns) => ns,
      TemplateInterceptSpec::Obj(obj) => obj.namespace,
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
    let path = std::path::Path::new(ns);
    if ns.starts_with('/') || path.is_absolute() {
      return Err(tplerr("namespace must be a relative path"));
    }
    let mut has_normal = false;
    for comp in path.components() {
      match comp {
        std::path::Component::CurDir => {}
        std::path::Component::Normal(_) => has_normal = true,
        std::path::Component::ParentDir => return Err(tplerr("namespace must not contain `..` segments")),
        std::path::Component::RootDir | std::path::Component::Prefix(_) => return Err(tplerr("namespace must be a relative path")),
      }
    }
    if !has_normal || ns.split('/').any(|seg| seg == "..") {
      return Err(tplerr("invalid namespace path"));
    }
    Ok(TemplateInterceptMeta { namespace: Some(ns.to_owned()) })
  }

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
        return Err(tplerr("built-in service `std:template` is not enabled in this build"));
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
        let init = (*initial_cfg).clone();
        let (base_ctx, mut realms) = (ctx.clone(), HashMap::new());
        let iso = apply_decl_isolates(&base_ctx, &init, &mut realms, &env.global_realms)?;
        let inner = start_inner(&iso, &init, &env).await?;
        let state = Arc::new(Mutex::new((init, realms, inner, false)));
        let (u_st, u_env, u_ctx) = (Arc::clone(&state), env, base_ctx);
        let _sub = ctx.fiber().on_update(move |next_cfg, _| {
          let (u_st, u_env, u_ctx) = (Arc::clone(&u_st), u_env.clone(), u_ctx.clone());
          Box::pin(async move {
            let next = (*next_cfg.downcast::<ConfigValue>().map_err(|_| cerr("spec update config type mismatch"))?).clone();
            let (old, iso) = {
              let mut st = lock(&u_st);
              if st.3 || st.0 == next {
                return Ok(());
              }
              let iso = apply_decl_isolates(&u_ctx, &next, &mut st.1, &u_env.global_realms)?;
              st.0 = next.clone();
              (st.2.take(), iso)
            };
            if let Some(prev) = old {
              let _ = prev.dispose().await;
            }
            if lock(&u_st).3 {
              return Ok(());
            }
            let started = start_inner(&iso, &next, &u_env).await?;
            let late_or_replaced = {
              let mut st = lock(&u_st);
              if st.3 { started } else { std::mem::replace(&mut st.2, started) }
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

  struct StageInput<'a> {
    base_items: &'a [ConfigValue],
    overlay_layers: &'a [Vec<ConfigValue>],
    programmatic_patches: &'a [PatchOptions],
    env: &'a HashMap<String, String>,
    env_prefix: Option<&'a str>,
    env_separator: &'a str,
    cli_overrides: &'a [(String, String)],
    prev_effective_tree: &'a [ConfigValue],
    components: &'a ComponentMap,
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
    let overlay_patches = if overlay_layers.is_empty() {
      Vec::new()
    } else {
      let slices: Vec<&[ConfigValue]> = overlay_layers.iter().map(Vec::as_slice).collect();
      overlay_layers_to_patches(base_items, &slices)
    };

    let candidate_owned = if overlay_patches.is_empty() && programmatic_patches.is_empty() {
      None
    } else if overlay_patches.is_empty() {
      Some(apply_patches(base_items, programmatic_patches).data)
    } else if programmatic_patches.is_empty() {
      Some(apply_patches(base_items, &overlay_patches).data)
    } else {
      let mut combined = overlay_patches;
      combined.extend_from_slice(programmatic_patches);
      Some(apply_patches(base_items, &combined).data)
    };
    let candidate_slice = candidate_owned.as_deref().unwrap_or(base_items);

    let (mut interpolated, issues) = interpolate_env_items(candidate_slice, env, &[]);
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

  fn stage_reconcile(input: StageInput<'_>) -> Result<StagedReconcile, IncludeError> {
    let interpolated = resolve_effective_tree(input.base_items, input.overlay_layers, input.programmatic_patches, input.env, input.env_prefix, input.env_separator, input.cli_overrides)?;
    let actions = diff_group(input.prev_effective_tree, &interpolated);
    for a in &actions {
      if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
        validate_decl_target(config, input.components, false)?;
      }
    }

    Ok(StagedReconcile { effective_tree: interpolated, actions })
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

    fn reconcile_locked(&mut self, base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>]) -> Result<(), IncludeError> {
      let staged = stage_reconcile(StageInput {
        base_items,
        overlay_layers,
        programmatic_patches: &self.programmatic_patches,
        env: self.env.as_ref(),
        env_prefix: self.env_prefix.as_deref(),
        env_separator: &self.env_separator,
        cli_overrides: &self.cli_overrides,
        prev_effective_tree: &self.effective_tree,
        components: &self.components,
      })?;
      #[cfg(not(target_arch = "wasm32"))]
      {
        let loader = lock(&self.wasm.loader).clone();
        validate_wasm_actions_sync(&staged.actions, self.wasm.base_dir.as_deref(), loader.as_ref(), &self.components, &self.wasm.preloaded_manifests)?;
      }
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

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) async fn preload_config(fs: &Fs, config: &IncludeConfig) -> Result<PreloadedInclude, IncludeError> {
      let (url, overlay_urls) = Self::resolve_config_urls(fs, config.path.as_str(), config.mode.as_deref())?;
      let (content, ov_texts, digest) = Self::read_config_sources(fs, &url, &overlay_urls).await?;
      let base_items = parse_top_level_array(url.as_str(), &content).map_err(LoadReconcileError::Yaml)?;
      let overlay_layers = ov_texts.into_iter().map(|(_, p, text)| parse_overlay_yaml(&p, &text).map_err(|e| IncludeError::from(LoadReconcileError::Yaml(e)))).collect::<Result<Vec<_>, _>>()?;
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

    async fn read_config_sources(fs: &Fs, url: &Url, overlay_urls: &[Option<Url>; 3]) -> Result<(String, Vec<(usize, String, String)>, Blake3Hash), IncludeError> {
      let content = fs.file(PathInput::from(url.clone()))?.text(None).await?;
      let (mut ov_texts, mut ov_digests) = (Vec::new(), [None; 3]);
      for (i, u) in overlay_urls.iter().enumerate() {
        let Some(ov_url) = u else { continue };
        match fs.file(PathInput::from(ov_url.clone()))?.text(None).await {
          Ok(t) => {
            ov_digests[i] = Some(blake3_hash(t.as_bytes()));
            ov_texts.push((i, ov_url.as_str().to_owned(), t));
          }
          Err(e) if e.code == FsErrorCode::NotFound => {}
          Err(e) => return Err(IncludeError::Fs(e)),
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
      let init_res = {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(pre) = preloaded {
          include.apply_preloaded(pre).await
        } else {
          match include.read_and_reconcile().await {
            Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match config.initial {
              Some(decls) => lock(&include.state.inner).reconcile_locked(&decls, &[]),
              None => Err(IncludeError::NotFound(include.state.url.as_str().to_owned())),
            },
            res => res,
          }
        }
        #[cfg(target_arch = "wasm32")]
        match include.read_and_reconcile().await {
          Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match config.initial {
            Some(decls) => lock(&include.state.inner).reconcile_locked(&decls, &[]),
            None => Err(IncludeError::NotFound(include.state.url.as_str().to_owned())),
          },
          res => res,
        }
      };
      if let Err(err) = init_res {
        let _ = include.dispose().await;
        return Err(err);
      }
      Ok(include)
    }

    fn setup_watch(&self) -> Result<(), IncludeError> {
      const INCLUDE_WATCH_DEBOUNCE_MS: u64 = 25;
      #[cfg(not(target_arch = "wasm32"))]
      const INCLUDE_CONFIRM_DELAY: std::time::Duration = std::time::Duration::from_millis(50);
      #[cfg(not(target_arch = "wasm32"))]
      const INCLUDE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(30);
      #[cfg(not(target_arch = "wasm32"))]
      const INCLUDE_RETRY_WINDOW: std::time::Duration = std::time::Duration::from_millis(500);

      let st = &self.state;
      let names: HashSet<String> = self.watched_urls().into_iter().filter_map(|u| u.path().rsplit('/').next().filter(|s| !s.is_empty()).map(str::to_owned)).collect();
      let dir = st.url.join("./").unwrap_or_else(|_| st.url.clone());
      let filter = WatchFilter::Predicate(Arc::new(move |rel, d| !d && names.contains(rel)));
      let watcher = st.fs.watch(PathInput::from(dir), WatchOptions { filter: Some(filter), debounce_ms: Some(INCLUDE_WATCH_DEBOUNCE_MS) })?;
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
          loop {
            notify.notified().await;
            'cycle: loop {
              if lock(&bg.state.inner).disposed {
                return;
              }
              let mut res = bg.flush().await;
              if res.is_err() {
                let deadline = tokio::time::Instant::now() + INCLUDE_RETRY_WINDOW;
                while res.is_err() {
                  if lock(&bg.state.inner).disposed {
                    return;
                  }
                  let now = tokio::time::Instant::now();
                  if now >= deadline {
                    break;
                  }
                  let next_tick = (now + INCLUDE_RETRY_INTERVAL).min(deadline);
                  tokio::select! {
                    biased;
                    _ = notify.notified() => {
                      if lock(&bg.state.inner).disposed {
                        return;
                      }
                    }
                    _ = tokio::time::sleep_until(next_tick) => {
                      if lock(&bg.state.inner).disposed {
                        return;
                      }
                    }
                  }
                  bg.state.dirty_read.store(true, Ordering::SeqCst);
                  res = bg.flush().await;
                }
              }
              if res.is_ok() {
                let new_event = tokio::select! {
                  biased;
                  _ = notify.notified() => true,
                  _ = tokio::time::sleep(INCLUDE_CONFIRM_DELAY) => false,
                };
                if lock(&bg.state.inner).disposed {
                  return;
                }
                bg.state.dirty_read.store(true, Ordering::SeqCst);
                if new_event {
                  continue 'cycle;
                }
                if bg.flush().await.is_err() {
                  bg.state.dirty_read.store(true, Ordering::SeqCst);
                  continue 'cycle;
                }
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
    async fn apply_preloaded(&self, preloaded: PreloadedInclude) -> Result<(), IncludeError> {
      let st = &self.state;
      let (components, wasm_base_dir, wasm_loader, wasm_manifests) = {
        let inner = lock(&st.inner);
        (inner.components.clone(), inner.wasm.base_dir.clone(), lock(&inner.wasm.loader).clone(), Arc::clone(&inner.wasm.preloaded_manifests))
      };
      let actions = diff_group(&[], &preloaded.effective_tree);
      for a in &actions {
        if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
          validate_decl_target(config, &components, false)?;
        }
      }
      prevalidate_wasm_actions_async(actions.clone(), wasm_base_dir, wasm_loader, components, wasm_manifests).await?;
      let mut inner = lock(&st.inner);
      if inner.disposed {
        return Ok(());
      }
      inner.commit_staged(StagedReconcile { effective_tree: preloaded.effective_tree, actions })?;
      inner.cached_digest = Some(preloaded.digest);
      inner.env_dirty = false;
      inner.patches_dirty = false;
      let _ = inner.ledger.append_postcard("include.read", &(st.url.as_str(), preloaded.digest));
      Ok(())
    }

    async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
      let st = &self.state;
      let (content, ov_texts, digest) = Self::read_config_sources(&st.fs, &st.url, &st.overlay_urls).await?;
      {
        let inner = lock(&st.inner);
        if !inner.env_dirty && !inner.patches_dirty && inner.cached_digest == Some(digest) {
          return Ok(());
        }
      }
      let base_items = parse_top_level_array(st.url.as_str(), &content).map_err(LoadReconcileError::Yaml)?;
      let overlay_layers = ov_texts.into_iter().map(|(_, path, text)| parse_overlay_yaml(&path, &text).map_err(|e| IncludeError::from(LoadReconcileError::Yaml(e)))).collect::<Result<Vec<_>, _>>()?;

      struct StageSnapshot {
        revision: u64,
        prev_tree: Vec<ConfigValue>,
        prog_patches: Vec<PatchOptions>,
        env: Arc<HashMap<String, String>>,
        env_prefix: Option<String>,
        env_separator: String,
        cli_overrides: Vec<(String, String)>,
        components: ComponentMap,
        #[cfg(not(target_arch = "wasm32"))]
        wasm_base_dir: Option<std::path::PathBuf>,
        #[cfg(not(target_arch = "wasm32"))]
        wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>,
        #[cfg(not(target_arch = "wasm32"))]
        wasm_manifests: Arc<HashMap<String, cordis_package_wasm::WasmPluginManifest>>,
      }

      let snap = {
        let inner = lock(&st.inner);
        if inner.disposed {
          return Ok(());
        }
        StageSnapshot {
          revision: inner.revision,
          prev_tree: inner.effective_tree.clone(),
          prog_patches: inner.programmatic_patches.clone(),
          env: Arc::clone(&inner.env),
          env_prefix: inner.env_prefix.clone(),
          env_separator: inner.env_separator.clone(),
          cli_overrides: inner.cli_overrides.clone(),
          components: inner.components.clone(),
          #[cfg(not(target_arch = "wasm32"))]
          wasm_base_dir: inner.wasm.base_dir.clone(),
          #[cfg(not(target_arch = "wasm32"))]
          wasm_loader: lock(&inner.wasm.loader).clone(),
          #[cfg(not(target_arch = "wasm32"))]
          wasm_manifests: Arc::clone(&inner.wasm.preloaded_manifests),
        }
      };

      let staged = stage_reconcile(StageInput {
        base_items: &base_items,
        overlay_layers: &overlay_layers,
        programmatic_patches: &snap.prog_patches,
        env: snap.env.as_ref(),
        env_prefix: snap.env_prefix.as_deref(),
        env_separator: &snap.env_separator,
        cli_overrides: &snap.cli_overrides,
        prev_effective_tree: &snap.prev_tree,
        components: &snap.components,
      })?;

      #[cfg(not(target_arch = "wasm32"))]
      prevalidate_wasm_actions_async(staged.actions.clone(), snap.wasm_base_dir, snap.wasm_loader, snap.components, snap.wasm_manifests).await?;

      let mut inner = lock(&st.inner);
      if inner.disposed {
        return Ok(());
      }
      if inner.revision != snap.revision {
        inner.reconcile_locked(&base_items, &overlay_layers)?;
      } else {
        inner.commit_staged(staged)?;
      }
      inner.cached_digest = Some(digest);
      inner.env_dirty = false;
      inner.patches_dirty = false;
      let _ = inner.ledger.append_postcard("include.read", &(st.url.as_str(), digest));
      Ok(())
    }

    pub fn url(&self) -> &Url {
      &self.state.url
    }
    pub fn watched_urls(&self) -> Vec<Url> {
      std::iter::once(&self.state.url).chain(self.state.overlay_urls.iter().flatten()).cloned().collect()
    }
    pub fn effective_tree(&self) -> Vec<ConfigValue> {
      lock(&self.state.inner).effective_tree.clone()
    }
    pub fn revision(&self) -> u64 {
      lock(&self.state.inner).revision
    }
    pub fn children(&self) -> Vec<(String, Fiber)> {
      lock(&self.state.inner).group.children()
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn wasm_plugins(&self) -> WasmPluginTable {
      lock(&self.state.inner).wasm.plugins.clone()
    }
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
      lock(&self.state.inner).ledger.verify()
    }
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
      lock(&self.state.inner).ledger.clone()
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
    use std::sync::LazyLock;

    use cordis_spec::{ObjectBuilder, SchemaType};

    fn add_opt(mut b: ObjectBuilder, keys: &str, ty: impl Fn() -> SchemaType) -> ObjectBuilder {
      for k in keys.split_whitespace() {
        b = b.field(k, SchemaType::Optional { inner: Box::new(ty()) }, false);
      }
      b
    }

    /// Static, target-independent [`SchemaType`] for declarative `.wasm` manifest fields.
    pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
      static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
        let s = || SchemaType::String { min_len: None, max_len: None, one_of: None };
        let u = || SchemaType::Number { min: Some(0.0), max: None, integer: true };
        let opt = |t| SchemaType::Optional { inner: Box::new(t) };
        let arr = || SchemaType::Array { items: Box::new(s()), max_items: None };
        let u8t = SchemaType::Number { min: Some(0.0), max: Some(255.0), integer: true };
        let limits = add_opt(
          SchemaType::object().field("max_event_hops", opt(u8t), false),
          concat!(
            "max_memory_bytes max_payload_bytes max_stdio_line_bytes max_stdio_buffer_bytes ", "max_subscriptions max_provided_services maxProvidedServices max_routes_per_plugin ",
            "max_head_hooks_per_plugin max_active_timers min_timer_interval_ms event_queue_capacity ", "max_concurrent_instances max_table_elements max_instances max_tables max_memories ",
            "init_fuel initial_fuel dispose_fuel epoch_deadline"
          ),
          u,
        )
        .build();
        let stdio = SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["drop".into(), "bounded_logger".into()]) };
        let wasi = add_opt(
          add_opt(
            SchemaType::object().field("stdio_mode", opt(stdio), false).field("env", opt(SchemaType::Map { values: Box::new(s()) }), false).field("args", opt(arr()), false),
            "allow_stdout allow_stderr allow_wall_clock allow_monotonic_clock",
            || SchemaType::Boolean,
          ),
          "max_stdio_line_bytes max_stdio_buffer_bytes",
          u,
        )
        .build();
        let sig = add_opt(SchemaType::object().field("algorithm", s(), true).field("signature", s(), true), "public_key publicKey", s).build();
        let b = SchemaType::object()
          .field("inject", opt(SchemaType::Union { variants: vec![s(), arr(), SchemaType::object().lenient().build()] }), false)
          .field("limits", opt(limits), false)
          .field("wasi", opt(wasi), false)
          .field("signature", opt(sig), false);
        let b = add_opt(
          b,
          concat!(
            "events allowed_events allowed_outbound_hosts allowedOutboundHosts allowed_env allowedEnv ",
            "allowed_kv_stores allowedKvStores allowed_variables allowedVariables allowed_provides allowedProvides"
          ),
          || SchemaType::Union { variants: vec![s(), arr()] },
        );
        let b = add_opt(b, "max_provided_services maxProvidedServices", u);
        let b = add_opt(b, "fs_root fsRoot profile blake3 expected_blake3 sha256 expected_sha256", s);
        add_opt(b, "config_schema configSchema", || SchemaType::object().lenient().build()).build()
      });
      &SCHEMA
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod native {
      use std::collections::{HashMap, HashSet};
      use std::path::{Component as PathComponent, Path, PathBuf};
      use std::sync::{Arc, Mutex};

      use cordis_core::lock::lock;
      use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, Inject};
      use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
      use cordis_package_wasm::wasm_policy::{is_wasm_path, strip_query_and_fragment};
      use cordis_package_wasm::{
        WasmConfigEntry, WasmConfigField, WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmConfigValue, WasmManifestLimits, WasmManifestSignature, WasmPluginAbiVersion,
        WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceProfile, WasmWasiPolicy, parse_blake3_hex, parse_sha256_hex,
      };
      use cordis_spec::ConfigValue;
      use url::Url;

      use crate::cli::internal::{ConfineError, canonicalize_confined, has_traversal_or_abs};
      use crate::runtime::include::{ComponentMap, GROUP_NAME, GroupAction, HostError, decl_name, extract_group_items_slice, is_decl_disabled, merge_component_inject};

      fn cerr(m: impl std::fmt::Display) -> CoreError {
        CoreError::custom(m.to_string())
      }
      fn herr(c: &str, m: impl std::fmt::Display) -> HostError {
        HostError::new(c, m.to_string())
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

      #[derive(serde::Deserialize)]
      #[serde(deny_unknown_fields)]
      struct ConfigFieldSchemaObj {
        #[serde(rename = "type")]
        field_type: String,
        #[serde(default)]
        required: bool,
        #[serde(default)]
        secret: bool,
        #[serde(default)]
        default: Option<crate::runtime::config::UntaggedConfigValue>,
      }

      #[derive(serde::Deserialize)]
      #[serde(untagged)]
      enum ConfigFieldSchemaSpec {
        Type(String),
        Obj(ConfigFieldSchemaObj),
      }

      impl ConfigFieldSchemaSpec {
        fn into_schema(self) -> Result<WasmConfigFieldSchema, String> {
          let parse_ty = |s: &str| WasmConfigFieldType::parse(s).ok_or_else(|| format!("unknown config_schema field type `{}`", s.trim().to_ascii_lowercase()));
          match self {
            Self::Type(s) => Ok(WasmConfigFieldSchema::optional(parse_ty(&s)?)),
            Self::Obj(o) => {
              let ty = parse_ty(&o.field_type)?;
              let mut schema = if o.required { WasmConfigFieldSchema::required(ty) } else { WasmConfigFieldSchema::optional(ty) };
              schema.secret = o.secret;
              schema.default = o.default.map(|v| v.0);
              Ok(schema)
            }
          }
        }
      }

      #[derive(serde::Deserialize)]
      #[serde(untagged)]
      enum ConfigSchemaFlatEntry {
        Bool(bool),
        Spec(ConfigFieldSchemaSpec),
      }

      #[derive(serde::Deserialize)]
      struct ConfigSchemaStructured {
        fields: HashMap<String, ConfigFieldSchemaSpec>,
        #[serde(default)]
        strict: Option<bool>,
      }

      #[derive(serde::Deserialize)]
      #[serde(untagged)]
      enum ConfigSchemaRaw {
        Structured(ConfigSchemaStructured),
        Flat(HashMap<String, ConfigSchemaFlatEntry>),
      }

      fn parse_config_schema(raw: ConfigSchemaRaw) -> Result<WasmConfigSchema, String> {
        let mut schema = WasmConfigSchema::new();
        match raw {
          ConfigSchemaRaw::Structured(s) => {
            if let Some(strict) = s.strict {
              schema.strict = strict;
            }
            for (k, v) in s.fields {
              schema.fields.insert(k, v.into_schema()?);
            }
          }
          ConfigSchemaRaw::Flat(map) => {
            for (k, entry) in map {
              match entry {
                ConfigSchemaFlatEntry::Bool(b) if k == "strict" => schema.strict = b,
                ConfigSchemaFlatEntry::Bool(_) => return Err(format!("config_schema field `{k}`: expected type string or field schema object")),
                ConfigSchemaFlatEntry::Spec(spec) => {
                  schema.fields.insert(k, spec.into_schema()?);
                }
              }
            }
          }
        }
        Ok(schema)
      }

      #[derive(Default, serde::Deserialize)]
      struct DeclManifestOverlayRaw {
        #[serde(default)]
        inject: Option<InjectSpec>,
        #[serde(default, alias = "allowed_events")]
        events: Option<StringOrVec>,
        #[serde(default, alias = "allowedOutboundHosts")]
        allowed_outbound_hosts: Option<StringOrVec>,
        #[serde(default, alias = "allowedEnv")]
        allowed_env: Option<StringOrVec>,
        #[serde(default, alias = "allowedKvStores")]
        allowed_kv_stores: Option<StringOrVec>,
        #[serde(default, alias = "allowedVariables")]
        allowed_variables: Option<StringOrVec>,
        #[serde(default, alias = "allowedProvides")]
        allowed_provides: Option<StringOrVec>,
        #[serde(default, alias = "maxProvidedServices")]
        max_provided_services: Option<usize>,
        #[serde(default, alias = "fsRoot")]
        fs_root: Option<String>,
        #[serde(default)]
        profile: Option<String>,
        #[serde(default, alias = "configSchema")]
        config_schema: Option<ConfigSchemaRaw>,
        #[serde(default)]
        signature: Option<WasmManifestSignature>,
        #[serde(default, alias = "expected_blake3")]
        blake3: Option<String>,
        #[serde(default, alias = "expected_sha256")]
        sha256: Option<String>,
      }

      #[derive(Default)]
      struct DeclManifestOverlay {
        inject: Option<HashSet<String>>,
        events: Option<HashSet<String>>,
        allowed_outbound_hosts: Option<HashSet<String>>,
        allowed_env: Option<HashSet<String>>,
        allowed_kv_stores: Option<HashSet<String>>,
        allowed_variables: Option<HashSet<String>>,
        allowed_provides: Option<HashSet<String>>,
        max_provided_services: Option<usize>,
        fs_root: Option<String>,
        profile: Option<WasmResourceProfile>,
        limits: Option<WasmManifestLimits>,
        wasi: Option<WasmWasiPolicy>,
        config_schema: Option<WasmConfigSchema>,
        signature: Option<WasmManifestSignature>,
        blake3: Option<String>,
        sha256: Option<String>,
      }

      impl DeclManifestOverlay {
        fn from_config_value(decl: &ConfigValue) -> Result<Self, String> {
          if !matches!(decl, ConfigValue::Object(_)) {
            return Ok(Self::default());
          }
          let raw: DeclManifestOverlayRaw = crate::runtime::config::deserialize_config_value(decl, false, false).map_err(|e| e.to_string())?;
          Ok(Self {
            inject: raw.inject.map(InjectSpec::into_set),
            events: raw.events.map(StringOrVec::into_set),
            allowed_outbound_hosts: raw.allowed_outbound_hosts.map(StringOrVec::into_set),
            allowed_env: raw.allowed_env.map(StringOrVec::into_set),
            allowed_kv_stores: raw.allowed_kv_stores.map(StringOrVec::into_set),
            allowed_variables: raw.allowed_variables.map(StringOrVec::into_set),
            allowed_provides: raw.allowed_provides.map(StringOrVec::into_set),
            max_provided_services: raw.max_provided_services,
            fs_root: raw.fs_root,
            profile: raw.profile.map(|s| WasmResourceProfile::parse(&s).ok_or_else(|| format!("unknown profile `{s}`"))).transpose()?,
            limits: decl.get("limits").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| crate::runtime::config::deserialize_config_value(v, true, true).map_err(|e| e.to_string())).transpose()?,
            wasi: decl.get("wasi").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| crate::runtime::config::deserialize_config_value(v, false, true).map_err(|e| e.to_string())).transpose()?,
            config_schema: raw.config_schema.map(parse_config_schema).transpose()?,
            signature: raw.signature,
            blake3: raw.blake3,
            sha256: raw.sha256,
          })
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
        let overlay = DeclManifestOverlay::from_config_value(decl).map_err(|e| merr(&spec, e))?;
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
        set("inject", overlay.inject, &mut m.inject)?;
        set("events", overlay.events, &mut m.allowed_events)?;
        set("allowed_outbound_hosts", overlay.allowed_outbound_hosts, &mut m.allowed_outbound_hosts)?;
        set("allowed_env", overlay.allowed_env, &mut m.allowed_env)?;
        set("allowed_kv_stores", overlay.allowed_kv_stores, &mut m.allowed_kv_stores)?;
        set("allowed_variables", overlay.allowed_variables, &mut m.allowed_variables)?;
        set("allowed_provides", overlay.allowed_provides, &mut m.allowed_provides)?;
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
        opt!("profile", overlay.profile => m.profile; false);
        opt!("limits", overlay.limits => m.limits; false);
        if let Some(v) = overlay.max_provided_services {
          let existing = m.limits.as_ref().and_then(|l| l.max_provided_services);
          if signed && existing != Some(v) {
            return Err(deny("max_provided_services"));
          }
          m.limits.get_or_insert_with(Default::default).max_provided_services = Some(v);
        }
        opt!("wasi", overlay.wasi => m.wasi; false);
        opt!("config_schema", overlay.config_schema => m.config_schema; false);
        opt!("signature", overlay.signature => m.signature; false);
        if let Some(raw) = overlay.blake3 {
          parse_blake3_hex(&raw).map_err(|e| merr(&spec, e))?;
          opt!("blake3", Some(raw.trim().to_ascii_lowercase()) => m.expected_blake3; true);
        }
        if let Some(raw) = overlay.sha256 {
          parse_sha256_hex(&raw).map_err(|e| merr(&spec, e))?;
          opt!("sha256", Some(raw.trim().to_ascii_lowercase()) => m.expected_sha256; true);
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

      #[derive(Clone)]
      pub struct WasmDeclReloadContext {
        pub decl: ConfigValue,
        pub preloaded_manifest: Option<WasmPluginManifest>,
        pub decl_inject: Inject,
        pub base_dir: Option<PathBuf>,
      }

      #[derive(Clone)]
      pub struct ActiveWasmPlugin {
        pub path: PathBuf,
        pub specifier: String,
        pub component: Component,
        pub manifest: Arc<WasmPluginManifest>,
        pub observer: WasmPluginObserver,
        pub digest: Blake3Hash,
        pub signer_key_id: Option<Blake3Hash>,
        pub reload_context: Option<WasmDeclReloadContext>,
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
        pub fn ledger_snapshot(&self) -> IntegrityLedger {
          lock(&self.inner).ledger.clone()
        }
        pub fn all(&self) -> Vec<ActiveWasmPlugin> {
          lock(&self.inner).by_path.values().map(|(p, _)| p.clone()).collect()
        }
        pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
          let st = lock(&self.inner);
          st.by_path.get(path).or_else(|| std::fs::canonicalize(path).ok().and_then(|c| st.by_path.get(&c))).map(|(p, _)| p.clone())
        }
        pub fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
          let mut st = lock(&self.inner);
          let p = st.by_fiber.remove(&fiber_id)?;
          st.evict(&p)
        }
        pub fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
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

      fn resolve_confined_wasm_path(spec: &str, base_dir: Option<&Path>) -> Result<PathBuf, String> {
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

      fn load_confined_sidecar(wasm_path: &Path, base_dir: Option<&Path>) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
        crate::runtime::config::load_confined_sidecar_manifest(wasm_path, base_dir)
      }

      #[derive(Clone)]
      pub(in crate::runtime::include) struct WasmSpawnerState {
        pub(in crate::runtime::include) loader: Arc<Mutex<Option<WasmPluginLoader>>>,
        profile: WasmResourceProfile,
        pub(in crate::runtime::include) plugins: WasmPluginTable,
        pub(in crate::runtime::include) base_dir: Option<PathBuf>,
        pub(in crate::runtime::include) preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>,
      }

      impl WasmSpawnerState {
        pub(in crate::runtime::include) fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>) -> Self {
          Self { loader: Arc::new(Mutex::new(loader)), profile: WasmResourceProfile::Minimal, plugins: WasmPluginTable::default(), base_dir, preloaded_manifests }
        }
        fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
          let mut g = lock(&self.loader);
          if let Some(ref l) = *g {
            return Ok(l.clone());
          }
          let l = WasmPluginLoader::with_profile(self.profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?;
          *g = Some(l.clone());
          Ok(l)
        }
      }

      pub(crate) fn resolve_wasm_manifest_for_path(
        path: &Path, name: &str, decl: &ConfigValue, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>,
      ) -> Result<WasmPluginManifest, HostError> {
        let disk_sidecar = load_confined_sidecar(path, base_dir).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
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

      fn prepare_wasm_decl(
        decl: &ConfigValue, name: &str, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
      ) -> Result<(PathBuf, WasmPluginManifest), HostError> {
        let path = resolve_confined_wasm_path(name, base_dir).map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
        let preloaded = decl.spec_id().and_then(|id| preloaded_manifests.get(id));
        let manifest = resolve_wasm_manifest_for_path(&path, name, decl, base_dir, loader, preloaded)?;
        Ok((path, manifest))
      }

      pub(in crate::runtime::include) fn validate_wasm_actions_sync(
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
            let _ = prepare_wasm_decl(decl, &name, ctx.0, ctx.1, ctx.3)?;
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

      pub(in crate::runtime::include) async fn prevalidate_wasm_actions_async(
        actions: Vec<GroupAction>, base_dir: Option<PathBuf>, loader: Option<WasmPluginLoader>, components: ComponentMap, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>,
      ) -> Result<(), HostError> {
        if !actions.iter().any(|a| matches!(a, GroupAction::Create { .. } | GroupAction::Update { .. })) {
          return Ok(());
        }
        tokio::task::spawn_blocking(move || validate_wasm_actions_sync(&actions, base_dir.as_deref(), loader.as_ref(), &components, &preloaded_manifests))
          .await
          .map_err(|e| herr("WASM_PREVALIDATE_JOIN_ERROR", e))?
      }

      pub(in crate::runtime::include) fn spawn_wasm_inner_fiber(inner_ctx: &Context, decl: &ConfigValue, name: &str, decl_inject: Inject, wasm: &WasmSpawnerState) -> Result<Fiber, CoreError> {
        let loader = wasm.loader()?;
        let (path, manifest) = prepare_wasm_decl(decl, name, wasm.base_dir.as_deref(), Some(&loader), &wasm.preloaded_manifests).map_err(|e| cerr(format!("{}: {}", e.code, e.message)))?;
        let manifest = Arc::new(manifest);
        let preloaded_manifest = decl.spec_id().and_then(|id| wasm.preloaded_manifests.get(id)).cloned();
        let inject = merge_component_inject(&loader.resolve_manifest_inject(&manifest), decl_inject.clone());
        let shared = Arc::new((path, manifest, loader, wasm.plugins.clone(), name.to_owned(), inject.clone(), preloaded_manifest, decl_inject, wasm.base_dir.clone()));
        let wrapper = Component::from_executor(Arc::new(move |ctx, raw_cfg| {
          let shared = Arc::clone(&shared);
          Box::pin(async move {
            let (path, manifest, loader, table, spec, child_inject, preloaded_manifest, decl_inject, base_dir) = &*shared;
            let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| cerr("wasm config mismatch"))?;
            if is_decl_disabled(&cur) {
              return Ok(EffectOutput::None);
            }
            let compiled = loader.compile_file_with_manifest_async(path, manifest).await.map_err(|e| cerr(format!("WASM_COMPILE_FAILED: {e}")))?;
            let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());
            let wasm_cfg = match (compiled.abi_version(), cur.get("config")) {
              (WasmPluginAbiVersion::V1_0_0, Some(v)) => WasmPluginConfig::from_entries(&lower_config_value_to_entries(v)?).map_err(|e| cerr(format!("WASM_CONFIG_ENCODE_FAILED: {e}")))?,
              _ => WasmPluginConfig::empty(),
            };
            let observer = WasmPluginObserver::new();
            let component = loader.into_component_with_manifest(compiled, manifest, Some(observer.clone())).map_err(|e| cerr(format!("WASM_POLICY_DENIED: {e}")))?.with_inject(child_inject.clone());
            let child = ctx.use_component_with(component.clone(), Arc::new(wasm_cfg), FiberOptions::default())?;
            child.await_active().await?;
            let fid = ctx.fiber().id();
            let reload_context = Some(WasmDeclReloadContext { decl: (*cur).clone(), preloaded_manifest: preloaded_manifest.clone(), decl_inject: decl_inject.clone(), base_dir: base_dir.clone() });
            table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), specifier: spec.clone(), component, manifest: Arc::clone(manifest), observer, digest, signer_key_id, reload_context });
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

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) use native::resolve_wasm_manifest_for_path;
    #[cfg(not(target_arch = "wasm32"))]
    pub use native::{WasmDeclReloadContext, WasmPluginTable, lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config};
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) use native::{WasmSpawnerState, prevalidate_wasm_actions_async, spawn_wasm_inner_fiber, validate_wasm_actions_sync};
  }
}

pub mod diagnostics {
  //! Configuration validation (`check`), inspection (`config`), environment & integrity
  //! diagnostics (`doctor`), runtime summary (`info`), dependency graphs, and JSON Schema export.

  use std::fmt::Write as _;
  use std::sync::LazyLock;

  #[cfg(not(target_arch = "wasm32"))]
  use crate::cli::env::{EnvError, is_sensitive_key};
  use crate::runtime::include::GROUP_NAME;
  #[cfg(not(target_arch = "wasm32"))]
  pub use crate::runtime::include::lookup_config_key;
  use crate::runtime::include::parse_yaml;
  #[cfg(not(target_arch = "wasm32"))]
  use crate::runtime::include::{DiffLeaf, collect_diff_leaves, format_yaml_errors, lookup_config_key_with_paths};
  use cordis_spec::{ConfigValue, ObjectBuilder, SchemaType};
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
    serde_json::to_string_pretty(&ConfigValueJson::val(value)).unwrap_or_default()
  }

  pub fn dump_json_array(items: &[ConfigValue]) -> String {
    serde_json::to_string_pretty(&ConfigValueJson::arr(items)).unwrap_or_default()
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
    pub features: Vec<String>,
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

  fn schema_str() -> SchemaType {
    SchemaType::String { min_len: None, max_len: None, one_of: None }
  }

  fn schema_enum(vals: &[&str]) -> SchemaType {
    SchemaType::String { min_len: None, max_len: None, one_of: Some(vals.iter().map(|&v| v.to_owned()).collect()) }
  }

  fn schema_str_arr() -> SchemaType {
    SchemaType::Array { items: Box::new(schema_str()), max_items: None }
  }

  fn schema_any_obj() -> SchemaType {
    SchemaType::object().lenient().build()
  }

  fn schema_u0() -> SchemaType {
    SchemaType::Integer { min: Some(0), max: None }
  }

  fn schema_u1() -> SchemaType {
    SchemaType::Integer { min: Some(1), max: None }
  }

  fn add_fields(mut b: ObjectBuilder, keys: &[&str], ty: impl Fn() -> SchemaType) -> ObjectBuilder {
    for &k in keys {
      b = b.field(k, ty(), false);
    }
    b
  }

  fn cordis_yml_schema() -> &'static SchemaType {
    static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
      let str_or_arr = || SchemaType::Union { variants: vec![schema_str(), schema_str_arr()] };
      let plugin_spec = SchemaType::object()
        .lenient()
        .field("id", schema_str(), false)
        .with_description("Unique plugin instance identifier")
        .field("name", schema_str(), true)
        .with_description("Built-in @cordisjs/* service name or .wasm plugin path")
        .field("disabled", SchemaType::Boolean, false)
        .with_description("Disable this plugin entry")
        .field("config", schema_any_obj(), false)
        .with_description("Plugin or service configuration object")
        .field("inject", SchemaType::Union { variants: vec![schema_str(), schema_str_arr(), schema_any_obj()] }, false)
        .with_description("Host services injected into the plugin")
        .field("profile", schema_enum(&["minimal", "standard", "polyglot"]), false)
        .field("fs_root", schema_str(), false)
        .with_description("Confined filesystem root for WASM plugin")
        .field("limits", schema_any_obj(), false)
        .with_description("WASM resource limit overrides")
        .field("wasi", schema_any_obj(), false)
        .with_description("WASI capability policy")
        .build();
      let plugin_build = add_fields(
        SchemaType::object()
          .lenient()
          .field("id", schema_str(), false)
          .field("source", schema_str(), true)
          .with_description("Plugin source directory")
          .field("toolchain", schema_enum(&["auto", "rust", "c", "cpp", "go", "python", "javascript", "typescript"]), false)
          .field("world", schema_enum(crate::runtime::config::SUPPORTED_WIT_WORLDS), false)
          .field("sign_key", schema_str(), false)
          .with_description("ML-DSA-65 signing secret key path")
          .field("output", schema_str(), true)
          .with_description("Output .wasm artifact path")
          .field("artifact", schema_str(), false)
          .with_description("Intermediate built .wasm artifact path"),
        &["watch", "watch_ignore", "ignore_dirs", "watch_extensions", "build"],
        str_or_arr,
      )
      .build();
      let arr_of = |t: SchemaType| SchemaType::Array { items: Box::new(t), max_items: None };
      SchemaType::object()
        .lenient()
        .field("plugins", arr_of(plugin_spec.clone()), false)
        .with_description("Plugin and service declarations")
        .field("wasm_plugins", arr_of(plugin_spec), false)
        .with_description("WASM plugin declarations")
        .field("builds", arr_of(plugin_build.clone()), false)
        .with_description("WASM plugin build targets")
        .field("plugin_builds", arr_of(plugin_build), false)
        .with_description("WASM plugin build targets")
        .build()
    });
    &SCHEMA
  }

  fn server_config_schema() -> &'static SchemaType {
    static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
      let port = || SchemaType::Integer { min: Some(0), max: Some(65535) };
      add_fields(
        SchemaType::object()
          .lenient()
          .field_with_default("host", schema_str(), ConfigValue::String("127.0.0.1".into()))
          .with_description("Bind host address")
          .field("port", port(), false)
          .with_description("Bind TCP port")
          .field("max_port", port(), false)
          .with_description("Upper port bound for fallback")
          .field("public_url", schema_str(), false)
          .with_description("Externally visible base URL")
          .field("body_limit", schema_u0(), false)
          .with_description("Maximum request body size in bytes")
          .field("force_close_connections", SchemaType::Boolean, false)
          .with_description("Force-close connections on shutdown")
          .field("return_503_on_closing", SchemaType::Boolean, false)
          .with_description("Return HTTP 503 while shutting down")
          .field("workers", schema_u1(), false)
          .with_description("HTTP worker thread count")
          .field("compression", schema_any_obj(), false)
          .with_description("Response compression settings")
          .field("request_id_header", schema_str(), false)
          .field("security_headers", schema_any_obj(), false)
          .with_description("HTTP security response header policy")
          .field("health", schema_any_obj(), false)
          .with_description("Liveness and readiness probe configuration")
          .field("error_format", schema_enum(&["json", "text", "html"]), false)
          .field("tls", schema_any_obj(), false)
          .with_description("TLS certificate and key configuration"),
        &[
          "close_timeout_ms", "max_payload", "heartbeat_interval_ms", "heartbeat_timeout_ms", "keep_alive_ms", "client_request_timeout_ms", "request_timeout_ms", "max_connections", "max_header_bytes",
        ],
        schema_u0,
      )
      .build()
    });
    &SCHEMA
  }

  fn http_config_schema() -> &'static SchemaType {
    static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
      add_fields(
        SchemaType::object()
          .lenient()
          .field("base_url", schema_str(), false)
          .with_description("Default base URL for outbound requests")
          .field("headers", SchemaType::Map { values: Box::new(schema_str()) }, false)
          .with_description("Default request headers")
          .field("timeout", schema_u0(), false)
          .with_description("Total request timeout in milliseconds")
          .field("connect_timeout", schema_u0(), false)
          .with_description("TCP connect timeout in milliseconds")
          .field("redirect", schema_enum(&["follow", "error", "manual"]), false)
          .field("auto_decompress", SchemaType::Boolean, false)
          .field("max_decompression_ratio", schema_u1(), false)
          .field("keep_alive", SchemaType::Boolean, false)
          .field("proxy_agent", schema_str(), false)
          .field("no_proxy", schema_str_arr(), false)
          .field("retry", schema_any_obj(), false)
          .with_description("Retry policy configuration")
          .field("tls", schema_any_obj(), false)
          .with_description("Outbound TLS configuration")
          .field("block_private_ips", SchemaType::Boolean, false)
          .with_description("SSRF protection blocking private IP ranges")
          .field("allow_loopback", SchemaType::Boolean, false)
          .with_description("Permit requests to loopback addresses"),
        &["headers_timeout", "body_timeout", "max_redirects", "max_body_bytes", "max_sse_event_bytes"],
        schema_u0,
      )
      .build()
    });
    &SCHEMA
  }

  fn env_config_schema() -> &'static SchemaType {
    static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
      SchemaType::object()
        .lenient()
        .field("mode", schema_str(), false)
        .with_description("Environment mode name (e.g. development, production)")
        .field("env_dir", schema_str(), false)
        .with_description("Directory containing .env files")
        .field("env_file_path", schema_str_arr(), false)
        .with_description("Explicit .env file paths")
        .field("env_prefix", schema_str_arr(), false)
        .with_description("Allowed environment variable prefixes")
        .build()
    });
    &SCHEMA
  }

  fn template_config_schema() -> &'static SchemaType {
    static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
      let mut b = SchemaType::object().lenient();
      for (k, d) in [
        ("max_fuel", "Maximum VM execution fuel per render"),
        ("max_depth", "Maximum template nesting/call depth"),
        ("max_loop_iterations", "Maximum loop iterations per render"),
        ("max_allocations", "Maximum heap allocations per render"),
        ("max_artifacts", "Maximum compiled templates retained in cache"),
      ] {
        b = b.field(k, schema_u1(), false).with_description(d);
      }
      b.build()
    });
    &SCHEMA
  }

  /// Resolves the runtime [`SchemaType`], title, and description for `cordis.yml`,
  /// built-in services, or the declarative WASM plugin manifest (`wasm-manifest`).
  pub fn builtin_config_schema(service: Option<&str>) -> Result<(&'static SchemaType, &'static str, &'static str), String> {
    match service {
      None => Ok((cordis_yml_schema(), "cordis.yml", "Cordis application configuration schema")),
      Some("@cordisjs/server" | "server") => Ok((server_config_schema(), "@cordisjs/server", "Cordis HTTP server service configuration")),
      Some("@cordisjs/http" | "http") => Ok((http_config_schema(), "@cordisjs/http", "Cordis HTTP client service configuration")),
      Some("@cordisjs/env" | "env") => Ok((env_config_schema(), "@cordisjs/env", "Cordis environment service configuration")),
      Some("@cordisjs/template" | "template") => Ok((template_config_schema(), "@cordisjs/template", "Cordis template service configuration")),
      Some("wasm-manifest" | "manifest") => Ok((crate::runtime::include::decl_wasm_manifest_schema(), "wasm-manifest", "Declarative WASM plugin manifest configuration")),
      Some(s) => Err(format!("unknown service `{s}` for schema export")),
    }
  }

  /// Serializes any [`SchemaType`] (including custom plugin schemas) as a
  /// pretty-printed JSON Schema Draft 2020-12 document.
  pub fn export_schema_type_json_schema(schema: &SchemaType, title: Option<&str>, description: Option<&str>) -> Result<String, String> {
    let doc = schema.to_json_schema(title, description);
    let mut out = serde_json::to_string_pretty(&ConfigValueJson::val(&doc)).map_err(|e| e.to_string())?;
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
    use crate::runtime::include::{ResolvedConfig, dump_yaml, env_origins_for_path, lookup_winning_file, resolve_config_sync, validate_mode_name};
    use cordis_package_wasm::{WasmSignatureEnvelope, WasmTrustStore, is_wasm_path, validate_wasm_component_header};
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::path::{Path, PathBuf};

    pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<WasmTrustStore, String> {
      let mut store = WasmTrustStore::new();
      for raw in paths {
        let res = match base {
          Some(b) => crate::cli::internal::resolve_relative_path(b, raw),
          None => PathBuf::from(raw),
        };
        store.extend_from(WasmTrustStore::load_from_path(&res).map_err(|e| format!("load trust key: {e}"))?);
      }
      Ok(store)
    }

    pub fn format_report_json<T: Serialize>(r: &T) -> Result<String, serde_json::Error> {
      serde_json::to_string_pretty(r)
    }
    use crate::cli::internal::{parent_dir_or_dot as base_dir, resolve_relative_path as resolve_rel};
    fn config_wasm_paths_from_value(v: &ConfigValue) -> Vec<String> {
      let mut es = Vec::new();
      collect_plugins(v, &mut es);
      es.into_iter().filter(|(_, _, _, disabled)| !disabled).map(|(_, n, _, _)| n).filter(|n| is_wasm_path(n)).map(String::from).collect()
    }

    #[cfg(feature = "builder")]
    fn executable_exists_in_dir(dir: &Path, prog: &str) -> bool {
      if dir.join(prog).is_file() {
        return true;
      }
      let ext = std::env::consts::EXE_SUFFIX;
      !ext.is_empty() && !prog.ends_with(ext) && dir.join(format!("{prog}{ext}")).is_file()
    }

    #[cfg(feature = "builder")]
    fn executable_available(prog: &str, source_dir: &Path, penv: &BTreeMap<String, String>, check_wasi_sdk_bin: bool) -> bool {
      if prog.contains('/') || prog.contains('\\') {
        let p = resolve_rel(source_dir, prog);
        if p.is_file() {
          return true;
        }
        let ext = std::env::consts::EXE_SUFFIX;
        return !ext.is_empty() && !prog.ends_with(ext) && PathBuf::from(format!("{}{ext}", p.display())).is_file();
      }
      if check_wasi_sdk_bin
        && let Some(sdk) = penv.get("WASI_SDK_PATH").map(String::as_str).map(str::trim).filter(|s| !s.is_empty())
        && executable_exists_in_dir(&Path::new(sdk).join("bin"), prog)
      {
        return true;
      }
      let Some(path_var) = penv.get("PATH").map(String::as_str).filter(|s| !s.is_empty()) else {
        return false;
      };
      std::env::split_paths(path_var).any(|dir| executable_exists_in_dir(&dir, prog))
    }

    #[cfg(feature = "builder")]
    fn check_plugin_build_toolchains(cfg_val: &ConfigValue, base: &Path, penv: &BTreeMap<String, String>, checks: &mut Vec<DoctorCheck>) {
      use crate::runtime::config::PluginToolchain;
      use CheckStatus::*;

      let builds = match extract_plugin_builds(cfg_val) {
        Ok(b) => b,
        Err(e) => {
          checks.push(dcheck("builds", Fail, e.to_string()));
          return;
        }
      };
      for (i, build) in builds.iter().enumerate() {
        let build_id = build.id.clone().unwrap_or_else(|| format!("plugin-{i}"));
        let check_name = format!("toolchain:{build_id}");
        let source_dir = resolve_rel(base, &build.source);
        if !build.build.is_empty() {
          let prog = build.build[0].as_str();
          if executable_available(prog, &source_dir, penv, false) {
            checks.push(dcheck(&check_name, Pass, format!("custom build command ready ({prog})")));
          } else {
            checks.push(dcheck(&check_name, Fail, format!("missing custom build binary `{prog}` in PATH")));
          }
          continue;
        }
        let tc = match crate::builder::resolve_plugin_toolchain(build.toolchain, &source_dir) {
          Ok(tc) => tc,
          Err(e) => {
            checks.push(dcheck(&check_name, Fail, e.to_string()));
            continue;
          }
        };
        let required = crate::builder::preset_required_binaries(tc, &source_dir);
        let mut missing = Vec::new();
        for prog in &required {
          let check_sdk_bin = matches!(prog.as_str(), "clang" | "clang++");
          if !executable_available(prog, &source_dir, penv, check_sdk_bin) {
            missing.push(prog.clone());
          }
        }
        if matches!(tc, PluginToolchain::C | PluginToolchain::Cpp) {
          match penv.get("WASI_SDK_PATH").map(String::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            None => missing.push("WASI_SDK_PATH (missing share/wasi-sysroot)".to_owned()),
            Some(sdk) => {
              let sysroot = Path::new(sdk).join("share/wasi-sysroot");
              if !sysroot.is_dir() {
                missing.push(format!("WASI_SDK_PATH/share/wasi-sysroot ({})", sysroot.display()));
              }
            }
          }
        }
        if missing.is_empty() {
          checks.push(dcheck(&check_name, Pass, format!("toolchain={tc} ready ({})", required.join(", "))));
        } else {
          checks.push(dcheck(&check_name, Fail, format!("toolchain={tc} missing required tool(s): {}", missing.join(", "))));
        }
      }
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

    pub fn run_check_with_env_and_overrides(path: &Path, extra: &[String], env_opts: &EnvLoadOptions, penv: &BTreeMap<String, String>, cli_overrides: &[(String, String)]) -> CheckReport {
      let ps = path.to_string_lossy().into_owned();
      let (mut mode, mut diags) = (resolve_effective_mode(env_opts, penv), Vec::new());
      let env_res = load_cli_env_for_config_with_process_env(&ps, env_opts, penv);
      match &env_res {
        Ok(r) => mode = r.mode.clone(),
        Err(e) => diags.push(fdiag("env_error", &ps, e.to_string())),
      }
      let content = match read_bounded_string(path, MAX_CONFIG_FILE_BYTES) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
          diags.push(fdiag("missing_file", &ps, format!("config file not found: {ps}")));
          return CheckReport { config_path: ps, mode, diagnostics: diags };
        }
        Err(e) => {
          diags.push(fdiag("config_error", &ps, format!("read {ps}: {e}")));
          return CheckReport { config_path: ps, mode, diagnostics: diags };
        }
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
      match &env_res {
        Ok(er) => match resolve_config_sync(cfg_path, er, env_opts.env_prefix.as_deref(), cli_overrides) {
          Ok(resolved) => {
            checks.push(dcheck("config", Pass, format!("resolved {cs} (mode={})", resolved.mode)));
            wasm_paths.extend(config_wasm_paths_from_value(&resolved.value));
            resolved_value = Some(resolved.value);
          }
          Err(e) => checks.push(dcheck("config", Fail, e)),
        },
        Err(_) => match read_bounded_string(cfg_path, MAX_CONFIG_FILE_BYTES) {
          Ok(raw) => {
            let doc = parse_yaml(&raw);
            if !doc.errors.is_empty() {
              checks.push(dcheck("config", Fail, format_yaml_errors(&cs, &doc.errors)));
            } else {
              checks.push(dcheck("config", Pass, format!("parsed {cs}")));
              wasm_paths.extend(config_wasm_paths_from_value(&doc.value));
              resolved_value = Some(doc.value);
            }
          }
          Err(e) => checks.push(dcheck("config", Fail, format!("config unreadable ({cs}): {e}"))),
        },
      }
      #[cfg(feature = "builder")]
      if let Some(ref cfg_val) = resolved_value {
        check_plugin_build_toolchains(cfg_val, base, penv, &mut checks);
      }
      #[cfg(not(feature = "builder"))]
      let _ = &resolved_value;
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
            let sb = read_bounded_bytes(&WasmSignatureEnvelope::sidecar_path_for(&p), MAX_SIGNATURE_FILE_BYTES).map_err(|e| se(&e))?;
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
      let active: Vec<_> = es.into_iter().filter(|(_, _, _, disabled)| !disabled).collect();
      let mut seen = HashSet::with_capacity(active.len() + 1);
      seen.insert("root".to_string());
      let (mut nodes, mut edges) = (vec!["root".to_string()], Vec::with_capacity(active.len()));
      for (id, name, _, _) in active {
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
    pub use crate::runtime::diagnostics::DEFAULT_WIT_VERSION;
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::runtime::diagnostics::resolve_wit_contract;

    #[cfg(not(target_arch = "wasm32"))]
    mod native {
      use std::fmt;
      use std::path::{Path, PathBuf};

      use cordis_integrity::codec::PostcardCodec;
      use cordis_integrity::{Blake3Hash, IntegrityLedger, LedgerCheckpoint, ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair, MlDsa65SecretKey};
      use cordis_package_wasm::{WasmSignatureEnvelope, decode_postcard, encode_postcard, validate_wasm_component_header};
      use serde::{Deserialize, Serialize};

      use super::resolve_wit_contract;
      use crate::cli::env::io::{MAX_CONFIG_FILE_BYTES, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, read_bounded_bytes, read_bounded_bytes_async};
      use crate::cli::internal::{ensure_parent, write_file_atomic, write_file_atomic_with_mode};
      use crate::cli::{KeygenOptions, ManifestAction, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions};
      use crate::runtime::config::{load_wasm_manifest_file, resolve_wasm_signing_plugin_name, validate_secret_key_permissions};
      pub use crate::runtime::diagnostics::load_trust_store_from_paths;
      use crate::runtime::diagnostics::{export_config_json_schema, export_schema_type_json_schema};
      use cordis_spec::SchemaType;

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
        KeygenOutput => |self, f| write!(
          f,
          "Generated ML-DSA-65 keypair\nSecret key : {}\nPublic key : {}\nKey ID     : {}",
          self.secret_key_path.display(), self.public_key_path.display(), self.key_id.to_hex()
        );
        SignWasmOutput => |self, f| write!(
          f,
          "Signed WASM component\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}",
          self.wasm_path.display(), self.signature_path.display(), self.plugin_name, self.digest.to_hex(), self.signer_key_id.to_hex()
        );
        SignLedgerOutput => |self, f| write!(
          f,
          "Signed integrity ledger\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}",
          self.ledger_path.display(), self.signature_path.display(), self.entry_count, self.head_hash.to_hex(), self.signer_key_id.to_hex()
        );
        VerifyLedgerOutput => |self, f| match (&self.signature_path, &self.signer_key_id) {
          (Some(sig), Some(kid)) => write!(
            f,
            "Verified integrity ledger and checkpoint\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}",
            self.ledger_path.display(), sig.display(), self.entry_count, self.head_hash.to_hex(), kid.to_hex()
          ),
          _ => write!(f, "Verified integrity ledger\nLedger    : {}\nEntries   : {}\nHead Hash : {}", self.ledger_path.display(), self.entry_count, self.head_hash.to_hex()),
        };
        VerifyWasmOutput => |self, f| write!(
          f,
          "Verified WASM signature\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}",
          self.wasm_path.display(), self.signature_path.display(), self.plugin_name.as_deref().unwrap_or("<unspecified>"), self.digest.to_hex(), self.signer_key_id.to_hex()
        );
      }

      fn em(ctx: &str, e: impl fmt::Display) -> String {
        format!("{ctx}: {e}")
      }
      fn write_out(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
        ensure_parent(p)?;
        std::fs::write(p, b).map_err(|e| em(&format!("write {lbl}"), e))
      }
      fn read_valid_wasm(p: &Path) -> Result<Vec<u8>, String> {
        let b = read_bounded_bytes(p, MAX_WASM_FILE_BYTES).map_err(|e| em("read wasm", e))?;
        validate_wasm_component_header(Some(p), &b).map_err(|e| em("invalid WASM component", e))?;
        Ok(b)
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
        decode_secret_key(&SecretBytes::new(read_bounded_bytes(p, MAX_KEY_FILE_BYTES).map_err(|e| em("read secret key", e))?), p)
      }

      pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
        let raw = read_bounded_bytes_async(p, MAX_KEY_FILE_BYTES).await.map_err(|e| em("read secret key", e))?;
        decode_secret_key(&SecretBytes::new(raw), p)
      }

      pub fn run_keygen(o: &KeygenOptions) -> Result<KeygenOutput, String> {
        let (sk_p, pk_p) = (PathBuf::from(&o.out_secret), PathBuf::from(&o.out_public));
        let kp = MlDsa65Keypair::generate().map_err(|e| em("keygen failed", e))?;
        let key_id = kp.public_key().key_id();
        let env = SecretKeyFileEnvelope { version: SECRET_KEY_FILE_VERSION, secret_key_bytes: kp.secret_key().try_to_bytes().map_err(|e| em("encode secret key", e))?.to_vec() };
        let sk_b = SecretBytes::new(encode_postcard(&env).map_err(|e| em("encode secret key", e))?);
        let pk_b = kp.public_key().to_postcard().map_err(|e| em("encode public key", e))?;
        write_file_atomic_with_mode(&sk_p, &sk_b, 0o600, "secret key", o.force)?;
        if let Err(err) = write_file_atomic_with_mode(&pk_p, &pk_b, 0o644, "public key", o.force) {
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
        let plugin_name = resolve_wasm_signing_plugin_name(&wp, o.plugin_name.as_deref(), None).ok_or_else(|| "unable to determine plugin name (pass --plugin-name)".to_string())?;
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
        let raw = read_bounded_bytes(&lp, MAX_LEDGER_FILE_BYTES).map_err(|e| em("read ledger", e))?;
        let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| em("invalid ledger", e))?;
        let cp = ledger.sign_checkpoint(&load_secret_key(sk_path)?).map_err(|e| em("sign checkpoint", e))?;
        let sp = o.out_path.as_ref().map_or_else(|| PathBuf::from(format!("{}.sig", lp.display())), PathBuf::from);
        write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
        let (entry_count, head_hash, signer_key_id) = (cp.entry_count, cp.head_hash, cp.key_id);
        Ok(SignLedgerOutput { ledger_path: lp, signature_path: sp, entry_count, head_hash, signer_key_id })
      }

      pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
        let lp = PathBuf::from(&o.ledger_path);
        let raw = read_bounded_bytes(&lp, MAX_LEDGER_FILE_BYTES).map_err(|e| em("read ledger", e))?;
        let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| em("invalid ledger", e))?;
        let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
        if o.sig_path.is_none() && o.trust_keys.is_empty() {
          return Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: None, entry_count, head_hash, signer_key_id: None });
        }
        if o.trust_keys.is_empty() {
          return Err("missing required `--trust-key <path>` to verify ledger checkpoint".to_owned());
        }
        let sp = o.sig_path.as_ref().map_or_else(|| LedgerCheckpoint::sidecar_path_for(&lp), PathBuf::from);
        let sig_raw = read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| em("read checkpoint", e))?;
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
        let raw = read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| em("read sig", e))?;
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

      fn emit_schema_output(schema: String, out_path: Option<&str>) -> Result<String, String> {
        let Some(p) = out_path else {
          return Ok(schema);
        };
        write_out(Path::new(p), schema.as_bytes(), "schema")?;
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
        let title = path.file_stem().and_then(|s| s.to_str());
        run_schema_for_type(&schema, title, None, out_path)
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

    #[cfg(not(target_arch = "wasm32"))]
    pub use native::*;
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

      #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
      pub struct SharedState {
        pub start_time_ms: u64,
        pub entries: BTreeMap<String, Vec<u8>>,
      }

      #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
      pub struct ConfigBootstrap {
        pub config: WorkerConfig,
        pub shared: SharedState,
      }

      #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
      pub struct StartPayload {
        pub daemon: DaemonConfig,
      }

      #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
      pub struct HeartbeatPayload {
        pub timestamp_ms: u64,
      }

      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
      pub struct ExitPayload {
        pub signal: Option<SignalKind>,
        pub reason: Option<String>,
      }

      #[derive(Debug, Clone, Copy, PartialEq, Eq)]
      pub struct WorkerExitStatus {
        pub code: Option<i32>,
        pub signal: Option<SignalKind>,
        pub started: bool,
        pub uptime_ms: Option<u64>,
        pub exiting: bool,
        pub heartbeat_timed_out: bool,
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
          } else if (!s.heartbeat_timed_out && s.signal.is_some()) || (s.heartbeat_timed_out && s.signal == Some(SignalKind::SigKill) && !auto) {
            Some(format!("worker terminated by {}", s.signal.unwrap()))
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
          use std::os::unix::process::ExitStatusExt;
          #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
          const SIGBUS_NUM: i32 = 10;
          #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
          const SIGBUS_NUM: i32 = 7;
          #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
          const SIGSTOP_NUM: i32 = 17;
          #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
          const SIGSTOP_NUM: i32 = 19;

          match status.signal() {
            Some(1) => Some(SignalKind::SigHup),
            Some(2) => Some(SignalKind::SigInt),
            Some(4) => Some(SignalKind::SigIll),
            Some(6) => Some(SignalKind::SigAbrt),
            Some(n) if n == SIGBUS_NUM => Some(SignalKind::SigBus),
            Some(8) => Some(SignalKind::SigFpe),
            Some(9) => Some(SignalKind::SigKill),
            Some(11) => Some(SignalKind::SigSegv),
            Some(15) => Some(SignalKind::SigTerm),
            Some(n) if n == SIGSTOP_NUM => Some(SignalKind::SigStop),
            _ => None,
          }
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
          let sock_path = sock_dir_guard.0.join("worker.sock");
          let mut policy = SupervisorPolicy::new(self.config.daemon.clone());
          let mut shared = SharedState { start_time_ms: now_epoch_ms(), entries: Default::default() };
          let mut restarts = 0usize;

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
                _ = child.wait() => None,
                sig = signals.recv() => {
                    exiting = true;
                    startup_signal = Some(sig);
                    let _ = child.start_kill();
                    None
                }
            };
            if let Some((mut stream, _)) = accepted {
              if let Err(err) = write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config: self.config.clone(), shared: shared.clone() }), self.max_frame_size).await {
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
            const IPC_ERROR_REAP_TIMEOUT: Duration = Duration::from_millis(250);
            let mut ipc_killed = false;
            let status = if exiting && exit_timeout_ms > 0 {
              match tokio::time::timeout(Duration::from_millis(exit_timeout_ms), child.wait()).await {
                Ok(res) => res?,
                Err(_) => {
                  let _ = child.start_kill();
                  child.wait().await?
                }
              }
            } else if ipc_error {
              match tokio::time::timeout(IPC_ERROR_REAP_TIMEOUT, child.wait()).await {
                Ok(res) => res?,
                Err(_) => {
                  ipc_killed = true;
                  let _ = child.start_kill();
                  child.wait().await?
                }
              }
            } else {
              child.wait().await?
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

    pub mod debouncer {
      //! Bounded O(1) debounced watch coordinator with `max_wait` cap, overflow tracking,
      //! and shared `tokio::select!` channel loop.

      use std::collections::HashSet;
      use std::future::Future;
      use std::hash::Hash;
      use std::sync::Arc;
      use std::sync::atomic::{AtomicBool, Ordering};
      use std::time::{Duration, Instant};

      pub const DEFAULT_WATCH_MAX_PENDING: usize = 256;

      /// Result of draining a ready batch from [`WatchDebouncer`].
      #[derive(Debug, Clone, PartialEq, Eq)]
      pub struct WatchBatch<T> {
        pub items: Vec<T>,
        pub overflowed: bool,
      }

      /// Generic bounded debounced watch coordinator shared by `cordis dev`,
      /// worker env hot-reload, and `WasmHmr`.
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
          self.update_deadline(first, now);
        }

        pub fn mark_overflow(&mut self, now: Instant) {
          let first = *self.first_event_at.get_or_insert(now);
          self.overflowed = true;
          self.update_deadline(first, now);
        }

        pub fn deadline(&self) -> Option<Instant> {
          self.deadline
        }

        pub fn pending_len(&self) -> usize {
          self.pending.len()
        }

        pub fn is_overflowed(&self) -> bool {
          self.overflowed
        }

        pub fn drain_ready(&mut self, now: Instant) -> Option<WatchBatch<T>> {
          if now < self.deadline? {
            return None;
          }
          self.deadline = None;
          self.first_event_at = None;
          let overflowed = std::mem::take(&mut self.overflowed);
          Some(WatchBatch { items: self.pending.drain().collect(), overflowed })
        }

        fn update_deadline(&mut self, first: Instant, now: Instant) {
          let sliding = now + self.window;
          let capped = first + self.max_wait;
          self.deadline = Some(sliding.min(capped));
        }
      }

      /// Shared debounced `tokio::select!` watch loop used by `builder`, `worker`, and `hmr`.
      ///
      /// Invokes `on_batch` for each debounced [`WatchBatch`]. Returning `false` from `on_batch`
      /// or closing `rx` exits the loop cleanly.
      pub async fn run_debounced_channel_loop<T, F, Fut>(mut rx: tokio::sync::mpsc::Receiver<T>, overflow: Arc<AtomicBool>, mut deb: WatchDebouncer<T>, mut on_batch: F)
      where
        T: Eq + Hash,
        F: FnMut(WatchBatch<T>) -> Fut,
        Fut: Future<Output = bool>,
      {
        loop {
          tokio::select! {
            biased;
            _ = async {
              if let Some(dl) = deb.deadline() {
                tokio::time::sleep_until(dl.into()).await;
              } else {
                std::future::pending::<()>().await;
              }
            } => {
              let now = Instant::now();
              if overflow.swap(false, Ordering::AcqRel) {
                deb.mark_overflow(now);
              }
              if let Some(mut batch) = deb.drain_ready(now) {
                if overflow.swap(false, Ordering::AcqRel) {
                  batch.overflowed = true;
                }
                if !on_batch(batch).await {
                  break;
                }
              }
            }
            maybe_item = rx.recv() => {
              match maybe_item {
                Some(item) => {
                  let now = Instant::now();
                  deb.push(item, now);
                  if overflow.swap(false, Ordering::AcqRel) {
                    deb.mark_overflow(now);
                  }
                }
                None => break,
              }
            }
          }
        }
      }
    }

    #[cfg(feature = "builder")]
    pub use debouncer::WatchDebouncer;

    #[cfg(feature = "runtime")]
    pub mod builtin_registry {
      //! Native built-in `@cordisjs/*` service registry, unified `serde::Deserialize` config
      //! decoding over `cordis_spec::ConfigValue` (`snake_case` + `camelCase`), and WASM RPC bridges.

      use std::collections::{BTreeMap, HashMap, HashSet};
      #[cfg(feature = "server")]
      use std::future::Future;
      #[cfg(feature = "server")]
      use std::path::Path;
      use std::path::PathBuf;
      use std::sync::atomic::{AtomicU64, Ordering};
      use std::sync::{Arc, Mutex, RwLock};

      use crate::cli::env::{EnvConfig, FsFileReader, load_env_with_config};
      use crate::runtime::include::ComponentMap;
      use crate::wasm_bridges;
      #[cfg(feature = "http")]
      use cordis_core::lock::write;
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
        process_env: BTreeMap<String, String>,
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
          let id = self.next_id.fetch_add(1, Ordering::Relaxed);
          let mut entries = lock(&self.entries);
          entries.insert(id, EnvReloadEntry { ctx, config, reader_dir, process_env });
          id
        }

        pub fn unregister(&self, id: u64) {
          let mut entries = lock(&self.entries);
          entries.remove(&id);
        }

        /// Reloads all active `@cordisjs/env` fibers, atomically replacing each fiber's `std:env` registration.
        pub async fn reload_all(&self) {
          struct ReloadSnapshot {
            id: u64,
            ctx: Context,
            config: EnvConfig,
            reader_dir: PathBuf,
            process_env: BTreeMap<String, String>,
          }
          let snapshot: Vec<ReloadSnapshot> = {
            let mut entries = lock(&self.entries);
            entries.retain(|_, e| !matches!(e.ctx.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed));
            entries.iter().map(|(&id, e)| ReloadSnapshot { id, ctx: e.ctx.clone(), config: e.config.clone(), reader_dir: e.reader_dir.clone(), process_env: e.process_env.clone() }).collect()
          };

          for item in snapshot {
            let ReloadSnapshot { id, ctx, config, reader_dir, process_env } = item;
            if matches!(ctx.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed) {
              self.unregister(id);
              continue;
            }
            let reader = FsFileReader::new(reader_dir);
            let Ok(loaded) = load_env_with_config(&reader, &process_env, &config) else {
              continue;
            };
            if !lock(&self.entries).contains_key(&id) {
              continue;
            }
            let _ = ctx.set_named("std:env", Arc::new(loaded));
          }
        }
      }

      #[cfg(feature = "template")]
      pub enum TemplateServiceEvent {
        Added(Arc<cordis_template::TemplateService>),
        Removed(Arc<cordis_template::TemplateService>),
      }

      #[cfg(feature = "template")]
      type TemplateServiceListener = Arc<dyn Fn(TemplateServiceEvent) + Send + Sync>;

      #[cfg(feature = "template")]
      #[derive(Default)]
      struct TemplateServiceRegistryState {
        entries: HashMap<u64, Arc<cordis_template::TemplateService>>,
        listeners: HashMap<u64, TemplateServiceListener>,
        archived_ledger: cordis_integrity::IntegrityLedger,
      }

      /// Tracks active and reloaded `@cordisjs/template` services in O(1) for HMR watching and ledger export.
      #[cfg(feature = "template")]
      #[derive(Clone, Default)]
      pub struct TemplateServiceRegistry {
        state: Arc<Mutex<TemplateServiceRegistryState>>,
        next_id: Arc<AtomicU64>,
      }

      #[cfg(feature = "template")]
      impl TemplateServiceRegistry {
        pub fn new() -> Self {
          Self { state: Arc::new(Mutex::new(TemplateServiceRegistryState::default())), next_id: Arc::new(AtomicU64::new(1)) }
        }

        pub(crate) fn identity_key(&self) -> usize {
          Arc::as_ptr(&self.state) as usize
        }

        pub fn register(&self, svc: Arc<cordis_template::TemplateService>) -> u64 {
          let id = self.next_id.fetch_add(1, Ordering::Relaxed);
          let listeners = {
            let mut st = lock(&self.state);
            st.entries.insert(id, Arc::clone(&svc));
            st.listeners.values().cloned().collect::<Vec<_>>()
          };
          for cb in listeners {
            cb(TemplateServiceEvent::Added(Arc::clone(&svc)));
          }
          id
        }

        pub fn unregister(&self, id: u64) {
          let removed = {
            let mut st = lock(&self.state);
            st.entries.remove(&id)
          };
          let Some(svc) = removed else {
            return;
          };
          let archived_entries: Vec<_> = read(&svc.cache()).ledger().iter().cloned().collect();
          let listeners = {
            let mut st = lock(&self.state);
            let still_active = st.entries.values().any(|active| Arc::ptr_eq(&active.cache(), &svc.cache()));
            if !still_active {
              for entry in archived_entries {
                st.archived_ledger.append(entry.kind, entry.payload_hash);
              }
            }
            st.listeners.values().cloned().collect::<Vec<_>>()
          };
          for cb in listeners {
            cb(TemplateServiceEvent::Removed(Arc::clone(&svc)));
          }
        }

        pub fn subscribe<F>(&self, cb: F) -> (Vec<Arc<cordis_template::TemplateService>>, Box<dyn FnOnce() + Send>)
        where
          F: Fn(TemplateServiceEvent) + Send + Sync + 'static,
        {
          let sub_id = self.next_id.fetch_add(1, Ordering::Relaxed);
          let active = {
            let mut st = lock(&self.state);
            st.listeners.insert(sub_id, Arc::new(cb));
            st.entries.values().cloned().collect::<Vec<_>>()
          };
          let state = Arc::clone(&self.state);
          let unsub: Box<dyn FnOnce() + Send> = Box::new(move || {
            lock(&state).listeners.remove(&sub_id);
          });
          (active, unsub)
        }

        pub fn active_services(&self) -> Vec<Arc<cordis_template::TemplateService>> {
          lock(&self.state).entries.values().cloned().collect()
        }

        pub fn snapshot_unified_ledger(&self, root_cache: Option<Arc<std::sync::RwLock<cordis_template::TemplateCache>>>) -> Option<cordis_integrity::IntegrityLedger> {
          let (active, archived) = {
            let st = lock(&self.state);
            (st.entries.values().cloned().collect::<Vec<_>>(), st.archived_ledger.clone())
          };
          let mut deduped: Vec<Arc<std::sync::RwLock<cordis_template::TemplateCache>>> = Vec::new();
          for cache in root_cache.into_iter().chain(active.into_iter().map(|svc| svc.cache())) {
            if !deduped.iter().any(|c| Arc::ptr_eq(c, &cache)) {
              deduped.push(cache);
            }
          }
          if archived.is_empty() && deduped.is_empty() {
            return None;
          }
          let mut merged = cordis_integrity::IntegrityLedger::new();
          for entry in archived.iter() {
            merged.append(entry.kind.clone(), entry.payload_hash);
          }
          for cache in deduped {
            let guard = read(&cache);
            for entry in guard.ledger().iter() {
              merged.append(entry.kind.clone(), entry.payload_hash);
            }
          }
          Some(merged)
        }
      }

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
      pub fn parse_server_config_value(v: &ConfigValue, _: Option<&Path>) -> Result<cordis_server::ServerConfig, String> {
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
        #[serde(default)]
        struct Dto {
          max_fuel: Option<u64>,
          max_depth: Option<usize>,
          max_loop_iterations: Option<usize>,
          max_allocations: Option<usize>,
          max_artifacts: Option<usize>,
        }
        let d: Dto = decode_cv(v)?;
        let mut cfg = cordis_template::TemplateConfig::default();
        let l = &mut cfg.limits;
        l.max_fuel = d.max_fuel.unwrap_or(l.max_fuel);
        l.max_depth = d.max_depth.unwrap_or(l.max_depth);
        l.max_loop_iterations = d.max_loop_iterations.unwrap_or(l.max_loop_iterations);
        l.max_allocations = d.max_allocations.unwrap_or(l.max_allocations);
        cfg.max_artifacts = d.max_artifacts.unwrap_or(cfg.max_artifacts);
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
          "@cordisjs/server" => parse_server_config_value(cfg, None).map(|_| ()),
          #[cfg(feature = "http")]
          "@cordisjs/http" => parse_http_config_value(cfg).map(|_| ()),
          #[cfg(feature = "template")]
          "@cordisjs/template" => parse_template_config_value(cfg).map(|_| ()),
          _ => Ok(()),
        }
      }

      #[cfg(feature = "http")]
      type BridgeSlot = (Option<(u64, Arc<wasm::WasmRpcService>)>, Option<Arc<wasm::WasmRpcService>>);

      #[cfg(feature = "http")]
      #[derive(Clone, Default)]
      pub struct LateBindingHttpBridge {
        inner: Arc<RwLock<BridgeSlot>>,
        next_id: Arc<AtomicU64>,
      }

      #[cfg(feature = "http")]
      impl LateBindingHttpBridge {
        pub fn new() -> Self {
          Self { inner: Arc::default(), next_id: Arc::new(AtomicU64::new(1)) }
        }
        fn w(&self) -> std::sync::RwLockWriteGuard<'_, BridgeSlot> {
          write(&self.inner)
        }
        pub fn set_fallback(&self, s: Arc<wasm::WasmRpcService>) {
          self.w().1 = Some(s);
        }
        pub fn set_active(&self, s: Arc<wasm::WasmRpcService>) -> u64 {
          let g = self.next_id.fetch_add(1, Ordering::Relaxed);
          self.w().0 = Some((g, s));
          g
        }
        pub fn clear_active_if(&self, id: u64) -> bool {
          let mut g = self.w();
          let hit = g.0.as_ref().is_some_and(|(x, _)| *x == id);
          if hit {
            g.0 = None;
          }
          hit
        }
        pub fn clear_all(&self) {
          *self.w() = (None, None);
        }
        pub fn as_rpc_service(&self) -> wasm::WasmRpcService {
          let inner = Arc::clone(&self.inner);
          wasm::WasmRpcService::new_with_context(wasm::SERVICE_HTTP, move |caller, method, payload| {
            let target = {
              let g = read(&inner);
              g.0.as_ref().map(|(_, s)| Arc::clone(s)).or_else(|| g.1.clone())
            };
            let (caller, method) = (caller.clone(), method.to_owned());
            Box::pin(async move {
              match target {
                Some(s) => s.call_with_context(&caller, &method, payload).await,
                None => Err("http service is not currently active".into()),
              }
            })
          })
        }
      }

      pub struct RegisteredWasmBridges {
        pub live_env: LiveEnvMap,
        pub kv: wasm_bridges::KvStore,
        pub variables: wasm_bridges::VariablesStore,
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
          wasm::SERVICE_LOGGER,
          wasm_bridges::logger_rpc_service_with_sink(move |e| {
            let mut ch = if e.fields.is_empty() { lt.clone() } else { lt.child(e.fields.into_iter().map(|(k, v)| (k, LogValue::String(v)))) };
            if !e.target.trim().is_empty() {
              ch.name = e.target.trim().to_owned();
            }
            let args = vec![e.message.into()];
            match e.level {
              wasm::LogRpcLevel::Error => ch.error(args),
              wasm::LogRpcLevel::Warn => ch.warn(args),
              wasm::LogRpcLevel::Info => ch.info(args),
              wasm::LogRpcLevel::Debug => ch.debug(args),
            }
          }),
        )?;
        let er = Arc::clone(&live_env);
        let env_svc = wasm_bridges::env_rpc_service_with_keys(allow, move |k| read(&er).get(k).cloned());
        pn(ctx, wasm::SERVICE_ENV, env_svc)?;
        pn(ctx, wasm::SERVICE_KV, wasm_bridges::kv_rpc_service(kv.clone()))?;
        pn(ctx, wasm::SERVICE_VARIABLES, wasm_bridges::variables_rpc_service(variables.clone()))?;
        #[cfg(feature = "server")]
        pn(ctx, wasm::SERVICE_SERVER, wasm_bridges::server_rpc_service(route_registry.clone()))?;
        #[cfg(feature = "timer")]
        pn(ctx, wasm::SERVICE_TIMER, wasm_bridges::timer_rpc_service(ctx.clone()))?;
        #[cfg(feature = "http")]
        let http_bridge = {
          let bridge = LateBindingHttpBridge::new();
          if let Ok(fb) = Http::register(ctx, HttpConfig::default()) {
            let pol = wasm_bridges::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http);
            bridge.set_fallback(Arc::new(wasm_bridges::http_client_rpc_service_with_policy(Arc::new(fb), pol)));
          }
          pn(ctx, wasm::SERVICE_HTTP, bridge.as_rpc_service())?;
          bridge
        };
        #[cfg(not(feature = "http"))]
        let _ = allow_loopback_http;

        Ok(RegisteredWasmBridges {
          live_env,
          kv,
          variables,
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
      pub fn register_builtin_components(
        map: &ComponentMap, fs: Fs, logger: Logger, base_dir: Option<PathBuf>, env_map: Option<Arc<BTreeMap<String, String>>>, route_registry: wasm_bridges::ServerRouteRegistry,
        allow_loopback_http: bool, #[cfg(feature = "http")] http_bridge: Option<LateBindingHttpBridge>,
      ) {
        register_builtin_components_with_wasm_loader(
          map, fs, logger, base_dir, env_map, route_registry, allow_loopback_http, None, None, #[cfg(feature = "template")]
          None, #[cfg(feature = "http")]
          http_bridge,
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
          let penv = em.as_ref().map_or_else(|| std::env::vars().collect(), |m| (**m).clone());
          let loaded = load_env_with_config(&reader, &penv, &cfg).map_err(|e| ce("@cordisjs/env", e))?;
          let _ = ctx.provide_named("std:env", Arc::new(loaded))?;
          if let Some(ref reg) = env_reload {
            let id = reg.register(ctx.clone(), cfg, reader_dir, penv);
            let reg_c = reg.clone();
            return Ok(EffectOutput::sync(move || {
              reg_c.unregister(id);
              Ok(())
            }));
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
          let (bd, rr) = (base_dir.clone(), route_registry);
          reg_async(map, "@cordisjs/server", move |ctx, decl| {
            let (bd, rr) = (bd.clone(), rr.clone());
            async move {
              let cfg = parse_server_config_value(&decl, bd.as_deref()).map_err(|e| ce("@cordisjs/server config", e))?;
              let srv = cordis_server::Server::start(&ctx, cfg).await.map_err(|e| ce("@cordisjs/server", e))?;
              let br = Arc::new(wasm_bridges::WasmHttpBridge::new(srv));
              ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, Arc::clone(&br))?;
              let id = rr.attach_http_bridge((*br).clone()).map_err(|e| ce("@cordisjs/server attach", e))?;
              Ok(EffectOutput::sync(move || {
                rr.detach_http_bridge_if(id);
                Ok(())
              }))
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
            return Ok(EffectOutput::sync(move || {
              b.clear_active_if(gid);
              Ok(())
            }));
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
            async move { br.collect_head_elements(&path, &title).await.into_iter().map(cordis_ssr::IntoHtml::into_html).collect() }
          });
          pn(&ctx, "std:ssr", head)?;
          pn(&ctx, SSR_BRIDGE_SERVICE, br.clone())?;
          pn(&ctx, wasm::SERVICE_SSR, wasm_bridges::ssr_rpc_service(br))?;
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
              let id = reg.register(svc);
              let reg_c = reg.clone();
              return Ok(EffectOutput::sync(move || {
                reg_c.unregister(id);
                Ok(())
              }));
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
            Ok(EffectOutput::sync(move || {
              h.dispose();
              Ok(())
            }))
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

      use cordis_core::Context;
      use cordis_fs::{Fs, LocalFs, MountGuard, WatchFilter, WatchOptions, Watcher};
      use cordis_integrity::{IntegrityLedger, MlDsa65PublicKey};
      use cordis_logger::{ConsoleExporter, ExporterConfig, FileExporter, FileExporterConfig, Logger, LoggerService, RotationPolicy};
      use cordis_package_wasm::{
        WasmCapabilitySet, WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmResourceProfile, WasmTrustPolicy, WasmTrustStore, is_wasm_path, read_regular_file_relative_bounded_io,
        verify_manifest_ml_dsa_65_signature,
      };
      use cordis_spec::ConfigValue;
      use tokio::net::UnixStream;
      use tokio::sync::mpsc;
      use tokio::task::JoinHandle;
      use url::Url;

      #[cfg(feature = "template")]
      use super::builtin_registry::TemplateServiceRegistry;
      use super::builtin_registry::{EnvReloadRegistry, LiveEnvMap, RegisteredWasmBridges, register_builtin_components_with_wasm_loader, register_wasm_rpc_bridges};
      use super::debouncer::{WatchDebouncer, run_debounced_channel_loop};
      use crate::cli::env::loader::{load_cli_env_for_config_with_process_env, resolve_cli_env_files};
      use crate::cli::internal::write_file_atomic;
      use crate::cli::internal::{ConfineError, canonicalize_under_canon_root, has_traversal_or_abs};
      use crate::runtime::config::{EnvLoadOptions, WorkerConfig, load_confined_sidecar_manifest, load_wasm_manifest_file, walk_config_objects};
      use crate::runtime::diagnostics::load_trust_store_from_paths;
      use crate::runtime::include::{ComponentMap, Include, IncludeConfig, PatchOptions, parse_decl_wasm_manifest};
      use crate::runtime::worker::supervisor::ShutdownSignals;
      use crate::runtime::worker::supervisor::ipc::{
        DEFAULT_MAX_FRAME_SIZE, ExitPayload, HeartbeatPayload, IpcError, IpcMessage, StartPayload,
        async_io::{read_frame, write_frame},
      };

      pub use cordis_core::now_epoch_ms;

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
        let dir = crate::cli::internal::parent_dir_or_dot(config_file_path);
        candidates.into_iter().map(|c| crate::cli::internal::resolve_relative_path(dir, c)).collect()
      }

      fn profile_rank(p: WasmResourceProfile) -> u8 {
        match p {
          WasmResourceProfile::Minimal => 0,
          WasmResourceProfile::Standard => 1,
          WasmResourceProfile::Polyglot => 2,
        }
      }

      fn load_verified_sidecar(cfg_dir: &Path, canon_cfg_dir: Option<&Path>, raw: &str, trust_store: Option<&WasmTrustStore>) -> Option<WasmPluginManifest> {
        let store = trust_store?;
        let canon_dir = canon_cfg_dir?;
        let wp = crate::cli::internal::resolve_relative_path(cfg_dir, raw);
        let (_, sidecar) = load_confined_sidecar_manifest(&wp, Some(cfg_dir)).ok().flatten()?;
        let sig = sidecar.signature.as_ref()?;
        let rel_wasm = if !wp.is_absolute() {
          wp.as_path()
        } else if let Ok(r) = wp.strip_prefix(canon_dir) {
          r
        } else if let Ok(r) = wp.strip_prefix(cfg_dir) {
          r
        } else {
          return None;
        };
        if has_traversal_or_abs(rel_wasm) {
          return None;
        }
        let anchor = cordis_fs::open_dir_nofollow(canon_dir).ok()?;
        let wasm_bytes = read_regular_file_relative_bounded_io(&anchor, rel_wasm, &wp, crate::cli::env::io::MAX_WASM_FILE_BYTES).ok()?;
        verify_manifest_ml_dsa_65_signature(&wasm_bytes, &sidecar, sig, Some(store)).ok()?;
        Some(sidecar)
      }

      fn collect_verified_sidecars(config: &WorkerConfig, cfg_dir: &Path, effective_tree: &[ConfigValue], trust_store: Option<&WasmTrustStore>) -> Vec<WasmPluginManifest> {
        if trust_store.is_none() {
          return Vec::new();
        }
        let Ok(canon_cfg_dir) = std::fs::canonicalize(cfg_dir) else {
          return Vec::new();
        };
        let mut verified = Vec::new();
        for raw in &config.wasm_plugins {
          if let Some(sidecar) = load_verified_sidecar(cfg_dir, Some(&canon_cfg_dir), raw, trust_store) {
            verified.push(sidecar);
          }
        }
        for item in effective_tree {
          let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |_, es, disabled| -> Result<(), ()> {
            if !disabled
              && let Some(name) = es.get("name").and_then(ConfigValue::as_str)
              && is_wasm_path(name)
              && let Some(sidecar) = load_verified_sidecar(cfg_dir, Some(&canon_cfg_dir), name, trust_store)
            {
              verified.push(sidecar);
            }
            Ok(())
          });
        }
        verified
      }

      fn resolve_worker_wasm_profile(
        config: &WorkerConfig, effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[WasmPluginManifest],
      ) -> WasmResourceProfile {
        if let Some(explicit) = config.wasm_profile {
          return explicit;
        }
        let mut highest = WasmResourceProfile::Minimal;
        for m in wasm_manifests.values().chain(verified_sidecars.iter()) {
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
              && let Some(p) = WasmResourceProfile::parse(raw)
              && profile_rank(p) > profile_rank(highest)
            {
              highest = p;
            }
            Ok(())
          });
        }
        highest
      }

      fn resolve_worker_wasm_capabilities(
        config: &WorkerConfig, effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[WasmPluginManifest],
      ) -> Result<WasmCapabilitySet, StartupError> {
        let mut inject = HashSet::new();
        for svc in &config.wasm_inject {
          let t = svc.trim();
          if !t.is_empty() {
            inject.insert(t.to_owned());
          }
        }
        let mut events = HashSet::new();
        let mut outbound_hosts = HashSet::new();
        let mut env = HashSet::new();
        let mut kv_stores = HashSet::new();
        let mut variables = HashSet::new();
        let mut provides = HashSet::new();

        let mut merge = |m: &WasmPluginManifest| {
          inject.extend(m.inject.iter().cloned());
          events.extend(m.allowed_events.iter().cloned());
          outbound_hosts.extend(m.allowed_outbound_hosts.iter().cloned());
          env.extend(m.allowed_env.iter().cloned());
          kv_stores.extend(m.allowed_kv_stores.iter().cloned());
          variables.extend(m.allowed_variables.iter().cloned());
          provides.extend(m.allowed_provides.iter().cloned());
        };

        for m in wasm_manifests.values().chain(verified_sidecars.iter()) {
          merge(m);
        }
        for item in effective_tree {
          let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, _, disabled| -> Result<(), ()> {
            if !disabled && let Ok(m) = parse_decl_wasm_manifest(decl) {
              merge(&m);
            }
            Ok(())
          });
        }
        let env_allow: HashSet<&str> = config.env_allow.iter().map(String::as_str).map(str::trim).filter(|s| !s.is_empty()).collect();
        env.retain(|k| env_allow.contains(k.as_str()));

        let mut caps = WasmCapabilitySet::deny_all()
          .with_allowed_inject(inject)
          .with_allowed_events(events)
          .with_allowed_env(env)
          .with_allowed_kv_stores(kv_stores)
          .with_allowed_variables(variables)
          .with_allowed_provides(provides);
        if !outbound_hosts.is_empty() {
          caps = caps.with_allowed_outbound_hosts(outbound_hosts).map_err(StartupError::boot)?;
        }
        Ok(caps)
      }

      fn build_cli_wasm_patches(config: &WorkerConfig, base_dir: &Path, cfg_dir: &Path) -> Result<(Vec<PatchOptions>, HashMap<String, WasmPluginManifest>), StartupError> {
        let mut manifests = Vec::with_capacity(config.wasm_manifests.len());
        let mut manifests_by_name: HashMap<String, usize> = HashMap::with_capacity(config.wasm_manifests.len());
        for raw in &config.wasm_manifests {
          let resolved = crate::cli::internal::resolve_relative_path(base_dir, raw);
          let manifest = load_wasm_manifest_file(&resolved).map_err(StartupError::boot)?;
          if !manifest.name.is_empty() && manifests_by_name.insert(manifest.name.clone(), manifests.len()).is_some() {
            return Err(StartupError::boot(format!("duplicate --wasm-manifest name {:?}", manifest.name)));
          }
          manifests.push(manifest);
        }
        if config.wasm_plugins.is_empty() {
          let mut typed_manifests = HashMap::with_capacity(manifests.len());
          for (idx, mut manifest) in manifests.into_iter().enumerate() {
            let name = manifest.name.trim();
            if name.is_empty() {
              let label = config.wasm_manifests.get(idx).map(String::as_str).unwrap_or("<unnamed>");
              return Err(StartupError::boot(format!("unnamed --wasm-manifest {label:?} cannot match any cordis.yml plugin without a non-empty `name`")));
            }
            if !config.wasm_inject.is_empty() && manifest.signature.is_none() {
              manifest.inject.extend(config.wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned));
            }
            typed_manifests.insert(name.to_owned(), manifest);
          }
          return Ok((Vec::new(), typed_manifests));
        }
        let mut used = vec![false; manifests.len()];
        let mut matched_indices: Vec<Option<usize>> = vec![None; config.wasm_plugins.len()];
        for (idx, raw) in config.wasm_plugins.iter().enumerate() {
          let stem = Path::new(raw).file_stem().and_then(|s| s.to_str());
          if let Some(&m_idx) = stem.and_then(|st| manifests_by_name.get(st))
            && !used[m_idx]
          {
            used[m_idx] = true;
            matched_indices[idx] = Some(m_idx);
          }
        }
        if manifests.len() == config.wasm_plugins.len() {
          for (idx, slot) in matched_indices.iter_mut().enumerate() {
            if slot.is_none() && !used[idx] {
              used[idx] = true;
              *slot = Some(idx);
            }
          }
        }
        if let Some(unused_idx) = used.iter().position(|&u| !u) {
          let label = if manifests[unused_idx].name.is_empty() { config.wasm_manifests.get(unused_idx).map(String::as_str).unwrap_or("<unnamed>") } else { manifests[unused_idx].name.as_str() };
          return Err(StartupError::boot(format!("unmatched --wasm-manifest {label:?} does not match any --wasm plugin")));
        }
        let canon_cfg_dir = std::fs::canonicalize(cfg_dir).ok();
        let mut patches = Vec::with_capacity(config.wasm_plugins.len());
        let mut typed_manifests = HashMap::new();
        for (idx, raw) in config.wasm_plugins.iter().enumerate() {
          let specifier = {
            let p = Path::new(raw);
            if p.is_absolute()
              && let Some(cb) = canon_cfg_dir.as_deref()
              && let Ok(cp) = canonicalize_under_canon_root(cb, p, true)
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
          let trimmed_inject = || config.wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty());
          let push_inject = |fields: &mut Vec<(String, ConfigValue)>, mut base: Vec<String>| {
            for svc in trimmed_inject() {
              if !base.iter().any(|x| x == svc) {
                base.push(svc.to_owned());
              }
            }
            if !base.is_empty() {
              fields.push(("inject".into(), ConfigValue::Array(base.into_iter().map(ConfigValue::String).collect())));
            }
          };
          if let Some(m) = matched {
            let mut manifest = m.clone();
            if !config.wasm_inject.is_empty() {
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
          patches.push(PatchOptions { insert: Some(vec![ConfigValue::object(fields)]), ..Default::default() });
        }
        Ok((patches, typed_manifests))
      }

      type EnvWatchHandle = (Arc<Watcher>, Box<dyn FnOnce() + Send>);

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
        env_watches: Vec<EnvWatchHandle>,
        env_watch_task: Option<JoinHandle<()>>,
      }
      impl NativeRuntime {
        pub fn ctx(&self) -> &Context {
          &self.ctx
        }
        pub fn include(&self) -> &Include {
          &self.include
        }
        pub fn wasm_loader(&self) -> &WasmPluginLoader {
          &self.loader
        }
        pub fn watched_env_paths(&self) -> &[PathBuf] {
          &self.watched_env_paths
        }
        pub fn env_watch_count(&self) -> usize {
          self.env_watches.len()
        }
        pub fn env_reload(&self) -> &EnvReloadRegistry {
          &self.env_reload
        }
        #[cfg(feature = "template")]
        pub fn template_services(&self) -> &TemplateServiceRegistry {
          &self.template_services
        }
        /// Returns a read-only handle for reading the latest reloaded environment snapshot.
        pub fn live_env(&self) -> LiveEnvReader {
          LiveEnvReader(Arc::clone(&self.bridges.live_env))
        }
        pub fn ledger_out(&self) -> Option<&Path> {
          self.ledger_out.as_deref()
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
          config.validate_plugins().map_err(StartupError::boot)?;
          let cwd = || std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
          let base_dir = config.base_url.as_ref().map_or_else(cwd, PathBuf::from);
          let cfg_path = crate::cli::internal::resolve_relative_path(&base_dir, &config.path);
          if !cfg_path.exists() {
            let path = cfg_path.display().to_string();
            return Err(StartupError { kind: StartupErrorKind::MissingConfig { path } });
          }
          let cfg_dir = crate::cli::internal::non_empty_parent(&cfg_path).unwrap_or(&base_dir);
          let penv = base_process_env.cloned().unwrap_or_else(|| std::env::vars().collect());
          let cfg_str = cfg_path.to_string_lossy().into_owned();
          let env_res = load_cli_env_for_config_with_process_env(&cfg_str, &config.env, &penv).map_err(StartupError::boot)?;
          let env_map = Arc::new(env_res.loaded.env.as_map().clone());
          let (patches, wasm_manifests) = build_cli_wasm_patches(config, &base_dir, cfg_dir)?;
          let base_dir_canon = std::fs::canonicalize(&base_dir).unwrap_or_else(|_| base_dir.clone());
          let base_url = Url::from_directory_path(&base_dir_canon).map_err(|()| StartupError::boot(format!("invalid base directory: {}", base_dir_canon.display())))?;
          let (ctx, fs) = (Context::new(), Fs::with_base_url(base_url.clone()).map_err(StartupError::boot)?);
          let fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(StartupError::boot)?;
          ctx.provide(Arc::new(fs.clone())).map_err(StartupError::boot)?;
          ctx.provide_named("std:logger", Arc::new(logger.clone())).map_err(StartupError::boot)?;
          let wasm_fs = fs.with_intercept(cordis_fs::FsIntercept::allow(base_url.as_str(), cordis_fs::FsPermissionSet::ALL)).map_err(StartupError::boot)?;
          let fs_scope = crate::wasm_bridges::WasmFsScope::new(wasm_fs, base_url.clone()).map_err(StartupError::boot)?;
          ctx.provide_named(cordis_package_wasm::SERVICE_FS, Arc::new(crate::wasm_bridges::fs_rpc_service(fs_scope))).map_err(StartupError::boot)?;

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

          let trust_store = if !config.trust_keys.is_empty() || !extra_trust_keys.is_empty() {
            let mut store = if config.trust_keys.is_empty() { WasmTrustStore::new() } else { load_trust_store_from_paths(&config.trust_keys, Some(&base_dir)).map_err(StartupError::boot)? };
            for pk in extra_trust_keys {
              store = store.with_key(pk.clone());
            }
            Some(store)
          } else {
            None
          };
          let verified_sidecars = collect_verified_sidecars(config, cfg_dir, &preloaded.effective_tree, trust_store.as_ref());
          let effective_profile = resolve_worker_wasm_profile(config, &preloaded.effective_tree, &icfg.wasm_manifests, &verified_sidecars);
          let capabilities = resolve_worker_wasm_capabilities(config, &preloaded.effective_tree, &icfg.wasm_manifests, &verified_sidecars)?;

          let bridges = register_wasm_rpc_bridges(&ctx, logger, &config.env_allow, Some(Arc::clone(&env_map)), config.allow_loopback_http).map_err(StartupError::boot)?;
          let limits = WasmResourceLimits::from_profile(effective_profile);
          let sink_logger = logger.clone();
          let log_sink: cordis_package_wasm::WasmLogSink = Arc::new(move |plugin, level, msg| {
            let mut ch = sink_logger.clone();
            if !plugin.trim().is_empty() {
              ch.name = plugin.trim().to_owned();
            }
            let args = vec![msg.to_owned().into()];
            match level {
              cordis_package_wasm::WasmLogLevel::Error => ch.error(args),
              cordis_package_wasm::WasmLogLevel::Warn => ch.warn(args),
              cordis_package_wasm::WasmLogLevel::Info => ch.info(args),
              cordis_package_wasm::WasmLogLevel::Debug | cordis_package_wasm::WasmLogLevel::Trace => ch.debug(args),
            }
          });
          let mut loader = WasmPluginLoader::new(limits).map_err(StartupError::boot)?.with_log_sink(log_sink).with_capabilities(capabilities);
          if let Some(store) = trust_store {
            loader = loader.with_trust_store(store);
          }
          let policy = if config.allow_unsigned_wasm { WasmTrustPolicy::AllowUnsigned } else { WasmTrustPolicy::Strict };
          loader = loader.with_trust_policy(policy);

          let startup_process_env = Arc::new(penv.clone());
          let env_reload = EnvReloadRegistry::new();
          #[cfg(feature = "template")]
          let template_services = TemplateServiceRegistry::new();
          let components = ComponentMap::new();
          register_builtin_components_with_wasm_loader(
            &components,
            fs.clone(),
            logger.clone(),
            Some(cfg_dir.to_path_buf()),
            Some(Arc::clone(&startup_process_env)),
            bridges.route_registry.clone(),
            config.allow_loopback_http,
            Some(loader.clone()),
            Some(env_reload.clone()),
            #[cfg(feature = "template")]
            Some(template_services.clone()),
            #[cfg(feature = "http")]
            Some(bridges.http_bridge.clone()),
          );
          let (watched_env_paths, mut env_watches, env_watch_rx) = if config.watch {
            let (confined_paths, by_dir) = collect_confined_env_watch_targets(cfg_dir, &config.env, &penv, logger);
            let (watches, rx) = arm_env_watchers(&fs, by_dir);
            (confined_paths, watches, rx)
          } else {
            (Vec::new(), Vec::new(), None)
          };
          let include = match Include::start_with_wasm_loader_and_preloaded(ctx.clone(), fs.clone(), icfg, components, loader.clone(), preloaded).await {
            Ok(inc) => inc,
            Err(e) => {
              dispose_env_watches(&mut env_watches);
              return Err(StartupError::boot(e));
            }
          };
          if let Err(e) = include.settle().await {
            dispose_env_watches(&mut env_watches);
            return Err(StartupError::boot(e));
          }
          let env_watch_task = env_watch_rx.map(|rx| spawn_env_watcher_task(rx, cfg_str, config.env.clone(), penv, include.clone(), Arc::clone(&bridges.live_env), env_reload.clone(), logger.clone()));
          let ledger_out = config.ledger_out.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|raw| crate::cli::internal::resolve_relative_path(&base_dir, raw));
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
          dispose_env_watches(&mut self.env_watches);
          let template_ledger = self.ledger_out.is_some().then(|| self.snapshot_template_ledger()).flatten();
          let _ = self.include.dispose().await;
          let _ = self.ctx.fiber().dispose().await;
          self.bridges.dispose();
          if let Some(ref out_path) = self.ledger_out {
            let unified = self.build_unified_ledger(template_ledger);
            match unified.to_postcard().map_err(|e| format!("encode integrity ledger: {e}")).and_then(|bytes| write_file_atomic(out_path, &bytes, "integrity ledger")) {
              Ok(()) => {}
              Err(err) => {
                self.logger.error(vec![format!("failed to persist integrity ledger to `{}`: {err}", out_path.display()).into()]);
              }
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
        let candidates: Vec<String> = if !env_options.env_files.is_empty() {
          env_options.env_files.clone()
        } else {
          match resolve_cli_env_files(env_options, process_env) {
            Ok(c) => c,
            Err(_) => return (Vec::new(), HashMap::new()),
          }
        };
        let Ok(config_dir_canon) = std::fs::canonicalize(cfg_dir) else {
          return (Vec::new(), HashMap::new());
        };
        let mut watched_paths = Vec::new();
        let mut by_dir: HashMap<PathBuf, HashSet<String>> = HashMap::new();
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
          let parent = crate::cli::internal::non_empty_parent(&joined).unwrap_or(cfg_dir);
          let parent_canon = match canonicalize_under_canon_root(&config_dir_canon, parent, true) {
            Ok(c) => c,
            Err(ConfineError::Escapes) => {
              logger.warn(vec![format!("skipping .env watcher candidate `{trimmed}`: resolved parent escapes config directory `{}`", config_dir_canon.display()).into()]);
              continue;
            }
            Err(_) => continue,
          };
          if let Some(name) = joined.file_name().and_then(|n| n.to_str()) {
            by_dir.entry(parent_canon.clone()).or_default().insert(name.to_owned());
            watched_paths.push(parent_canon.join(name));
          }
        }
        (watched_paths, by_dir)
      }

      fn dispose_env_watches(watches: &mut Vec<EnvWatchHandle>) {
        for (w, unsub) in watches.drain(..) {
          unsub();
          w.dispose();
        }
      }

      fn arm_env_watchers(fs: &Fs, by_dir: HashMap<PathBuf, HashSet<String>>) -> (Vec<EnvWatchHandle>, Option<mpsc::Receiver<()>>) {
        if by_dir.is_empty() {
          return (Vec::new(), None);
        }
        let (tx, rx) = mpsc::channel::<()>(1);
        let mut handles = Vec::new();
        for (dir, names) in by_dir {
          let Ok(url) = Url::from_directory_path(&dir) else {
            continue;
          };
          let filter = WatchFilter::Predicate(Arc::new(move |rel, is_dir| {
            if is_dir {
              return false;
            }
            let norm = rel.replace('\\', "/");
            let fname = norm.rsplit('/').next().unwrap_or(&norm);
            names.contains(fname)
          }));
          if let Ok(w) = fs.watch(url, WatchOptions { debounce_ms: Some(15), filter: Some(filter) }) {
            let tx_c = tx.clone();
            let unsub = w.on_change(move |_| {
              let _ = tx_c.try_send(());
            });
            handles.push((w, unsub));
          }
        }
        drop(tx);
        if handles.is_empty() { (Vec::new(), None) } else { (handles, Some(rx)) }
      }

      #[allow(clippy::too_many_arguments)]
      fn spawn_env_watcher_task(
        rx: mpsc::Receiver<()>, cfg_str: String, env_opts: EnvLoadOptions, penv: BTreeMap<String, String>, include: Include, live_env: LiveEnvMap, env_reload: EnvReloadRegistry, logger: Logger,
      ) -> JoinHandle<()> {
        tokio::spawn(async move {
          let deb = WatchDebouncer::with_limits(Duration::from_millis(50), Duration::from_millis(250), 1);
          run_debounced_channel_loop(rx, Arc::new(AtomicBool::new(false)), deb, move |_batch| {
            let (cfg_str, env_opts, penv, include, live_env, env_reload, logger) =
              (cfg_str.clone(), env_opts.clone(), penv.clone(), include.clone(), Arc::clone(&live_env), env_reload.clone(), logger.clone());
            async move {
              match load_cli_env_for_config_with_process_env(&cfg_str, &env_opts, &penv) {
                Ok(res) => {
                  let next_map = Arc::new(res.loaded.env.as_map().clone());
                  let ienv: HashMap<String, String> = next_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                  let prev_map = std::mem::replace(&mut *cordis_core::lock::write(&live_env), next_map);
                  match include.refresh_with_env(Arc::new(ienv)).await {
                    Ok(()) => {
                      env_reload.reload_all().await;
                    }
                    Err(err) => {
                      *cordis_core::lock::write(&live_env) = prev_map;
                      logger.error(vec![format!("failed to refresh config after .env reload: {err}").into()]);
                    }
                  }
                }
                Err(err) => {
                  logger.error(vec![format!("failed to reload .env files: {err}").into()]);
                }
              }
              true
            }
          })
          .await;
        })
      }

      /// Runs a Cordis worker in-process until a shutdown signal is received.
      ///
      /// `base_process_env` represents the base OS process environment before `.env` layering.
      /// Pass `None` to use the real OS process environment (`std::env::vars()`), allowing
      /// watch-mode `.env` reloads to observe edits and deletions.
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
        let svc = match build_logger(&bs.config) {
          Ok(svc) => svc,
          Err(e) => {
            eprintln!("cordis worker boot error: {e}");
            return Ok(1);
          }
        };
        let rt = match NativeRuntime::boot(&bs.config, &svc.logger("worker")).await {
          Ok(rt) => rt,
          Err(e) => {
            eprintln!("cordis worker boot error: {e}");
            return Ok(1);
          }
        };
        let start = IpcMessage::Start(StartPayload { daemon: bs.config.daemon.clone() });
        if let Err(err) = write_frame(&mut stream, &start, DEFAULT_MAX_FRAME_SIZE).await {
          eprintln!("cordis worker ipc error: {err}");
          rt.shutdown().await;
          return Ok(1);
        }
        let (mut rd, mut wr) = stream.into_split();
        let heartbeat_interval_ms = bs.config.daemon.heartbeat_interval_ms.filter(|&ms| ms > 0).or_else(|| bs.config.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(|ms| (ms / 3).max(1)));
        let mut heartbeat = heartbeat_interval_ms.map(|ms| {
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
                _ = async {
                    match heartbeat.as_mut() {
                        Some(iv) => { iv.tick().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    let hb = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: now_epoch_ms() });
                    if write_frame(&mut wr, &hb, DEFAULT_MAX_FRAME_SIZE).await.is_err() {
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
            Ok(Some(IpcMessage::Exit(ExitPayload { .. }))) => {
              rt.shutdown().await;
              return Ok(0);
            }
            Ok(None) => {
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

use std::fmt;

use crate::include::GROUP_NAME;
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
pub const DEFAULT_WIT_WORLD: &str = "plugin";
pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin"];
pub const DEFAULT_SECRET_KEY_PATH: &str = "./cordis.ml-dsa-65.sk";
pub const DEFAULT_PUBLIC_KEY_PATH: &str = "./cordis.ml-dsa-65.pk";
pub const DEFAULT_ENV_PREFIX: &str = "CORDIS";
pub use cordis_package_wasm::WASM_MANIFEST_SIDECAR_EXT;

fn default_env_prefix() -> Option<String> {
  Some(DEFAULT_ENV_PREFIX.into())
}

/// Recursively converts `camelCase` object keys in a [`ConfigValue`] to `snake_case`.
pub fn normalize_config_keys(v: &ConfigValue) -> ConfigValue {
  match v {
    ConfigValue::Array(xs) => ConfigValue::Array(xs.iter().map(normalize_config_keys).collect()),
    ConfigValue::Object(es) => ConfigValue::object(es.iter().map(|(k, v)| (camel_to_snake(k), normalize_config_keys(v))).collect::<Vec<_>>()),
    other => other.clone(),
  }
}

pub(crate) enum ConfigValueJson<'a> {
  Val(&'a ConfigValue),
  Arr(&'a [ConfigValue]),
}

impl Serialize for ConfigValueJson<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use ConfigValue as V;
    match *self {
      Self::Arr(items) => {
        let mut seq = s.serialize_seq(Some(items.len()))?;
        items.iter().try_for_each(|x| seq.serialize_element(&Self::Val(x)))?;
        seq.end()
      }
      Self::Val(v) => match v {
        V::Null => s.serialize_unit(),
        V::Bool(b) => s.serialize_bool(*b),
        V::Int(i) => s.serialize_i64(*i),
        V::Float(f) if f.is_finite() => s.serialize_f64(*f),
        V::Float(_) => s.serialize_unit(),
        V::String(st) => s.serialize_str(st),
        V::Array(items) => Self::Arr(items).serialize(s),
        V::Object(obj) => {
          let mut m = s.serialize_map(Some(obj.len()))?;
          obj.iter().try_for_each(|(k, v)| m.serialize_entry(k, &Self::Val(v)))?;
          m.end()
        }
      },
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigDeError(String);

impl fmt::Display for ConfigDeError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl std::error::Error for ConfigDeError {}

impl serde::de::Error for ConfigDeError {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}

struct ConfigValueDeserializer<'a> {
  value: &'a ConfigValue,
  normalize_keys: bool,
  skip_null_fields: bool,
}

impl<'a> ConfigValueDeserializer<'a> {
  fn new(value: &'a ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Self {
    Self { value, normalize_keys, skip_null_fields }
  }
}

struct ConfigSeqAccess<'a> {
  iter: std::slice::Iter<'a, ConfigValue>,
  normalize_keys: bool,
  skip_null_fields: bool,
}

impl<'de> serde::de::SeqAccess<'de> for ConfigSeqAccess<'de> {
  type Error = ConfigDeError;

  fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    match self.iter.next() {
      Some(v) => seed.deserialize(ConfigValueDeserializer::new(v, self.normalize_keys, self.skip_null_fields)).map(Some),
      None => Ok(None),
    }
  }

  fn size_hint(&self) -> Option<usize> {
    Some(self.iter.len())
  }
}

struct ConfigMapAccess<'a> {
  iter: std::slice::Iter<'a, (String, ConfigValue)>,
  next_val: Option<&'a ConfigValue>,
  normalize_keys: bool,
  skip_null_fields: bool,
}

impl<'de> serde::de::MapAccess<'de> for ConfigMapAccess<'de> {
  type Error = ConfigDeError;

  fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    use serde::de::IntoDeserializer;
    for (k, v) in &mut self.iter {
      if self.skip_null_fields && matches!(v, ConfigValue::Null) {
        continue;
      }
      self.next_val = Some(v);
      let key =
        if self.normalize_keys && k.bytes().any(|b| b.is_ascii_uppercase()) { seed.deserialize(camel_to_snake(k).into_deserializer())? } else { seed.deserialize(k.as_str().into_deserializer())? };
      return Ok(Some(key));
    }
    Ok(None)
  }

  fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let v = self.next_val.take().ok_or_else(|| ConfigDeError("map value requested without key".into()))?;
    seed.deserialize(ConfigValueDeserializer::new(v, self.normalize_keys, self.skip_null_fields))
  }
}

struct ConfigEnumAccess<'a> {
  variant: &'a str,
  value: &'a ConfigValue,
  normalize_keys: bool,
  skip_null_fields: bool,
}

impl<'de> serde::de::EnumAccess<'de> for ConfigEnumAccess<'de> {
  type Error = ConfigDeError;
  type Variant = ConfigValueDeserializer<'de>;

  fn variant_seed<V: serde::de::DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error> {
    use serde::de::IntoDeserializer;
    let v = seed.deserialize(self.variant.into_deserializer())?;
    Ok((v, ConfigValueDeserializer::new(self.value, self.normalize_keys, self.skip_null_fields)))
  }
}

impl<'de> serde::de::VariantAccess<'de> for ConfigValueDeserializer<'de> {
  type Error = ConfigDeError;

  fn unit_variant(self) -> Result<(), Self::Error> {
    match self.value {
      ConfigValue::Null => Ok(()),
      _ => Err(ConfigDeError("expected null for unit variant".into())),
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
    match self.value {
      ConfigValue::Null => visitor.visit_unit(),
      ConfigValue::Bool(b) => visitor.visit_bool(*b),
      ConfigValue::Int(i) => visitor.visit_i64(*i),
      ConfigValue::Float(f) if f.is_finite() => visitor.visit_f64(*f),
      ConfigValue::Float(_) => visitor.visit_unit(),
      ConfigValue::String(s) => visitor.visit_borrowed_str(s),
      ConfigValue::Array(items) => visitor.visit_seq(ConfigSeqAccess { iter: items.iter(), normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }),
      ConfigValue::Object(entries) => {
        visitor.visit_map(ConfigMapAccess { iter: entries.as_slice().iter(), next_val: None, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields })
      }
    }
  }

  fn deserialize_option<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self.value {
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
    match self.value {
      ConfigValue::String(s) => visitor.visit_enum(s.as_str().into_deserializer()),
      ConfigValue::Object(entries) if entries.len() == 1 => {
        let (variant, value) = &entries.as_slice()[0];
        visitor.visit_enum(ConfigEnumAccess { variant, value, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields })
      }
      _ => Err(ConfigDeError("expected string or single-entry object for enum".into())),
    }
  }

  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
    bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
  }
}

pub(crate) fn deserialize_config_value<T: serde::de::DeserializeOwned>(v: &ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Result<T, ConfigDeError> {
  T::deserialize(ConfigValueDeserializer::new(v, normalize_keys, skip_null_fields))
}

pub(crate) fn extract_config<T: serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, ConfigDeError> {
  deserialize_config_value(v, true, false)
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
  pub wasm_profile: WasmResourceProfile,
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
      wasm_profile: WasmResourceProfile::default(),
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
        "unsupported plugin toolchain \"{o}\" (built-in presets: auto, rust, c, cpp, go, python, javascript, typescript; for other languages, configure an explicit `build: [...]` command in cordis.yml)"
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
  #[cfg(not(target_arch = "wasm32"))]
  {
    let policy = cordis_logger::RotationPolicy::parse(raw)?;
    let t = raw.trim().to_ascii_lowercase();
    Ok(match policy {
      cordis_logger::RotationPolicy::None => "none".into(),
      cordis_logger::RotationPolicy::Daily => "daily".into(),
      cordis_logger::RotationPolicy::Size(_) | cordis_logger::RotationPolicy::DailyOrSize(_) => {
        let (pfx, rest) = t.split_once(':').unwrap_or(("size", ""));
        let s = rest.trim();
        let split = s.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(s.len());
        let (num, unit) = (&s[..split], s[split..].trim());
        let cu = if unit.is_empty() { "b" } else { unit };
        format!("{pfx}:{num}{cu}")
      }
    })
  }
  #[cfg(target_arch = "wasm32")]
  {
    let t = raw.trim().to_ascii_lowercase();
    match t.as_str() {
      "none" | "daily" => Ok(t),
      _ => Err(format!("invalid log rotation policy \"{raw}\"")),
    }
  }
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

pub(crate) fn walk_config_objects<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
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
  let b = crate::io::read_bounded_bytes(path, crate::io::MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
  let is_json = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("json"));
  let m: cordis_package_wasm::WasmPluginManifest = if is_json {
    serde_json::from_slice(&b).map_err(|e| format!("invalid JSON manifest {}: {e}", path.display()))?
  } else {
    cordis_package_wasm::decode_postcard(&b).map_err(|e| format!("invalid postcard manifest {}: {e}", path.display()))?
  };
  m.validate().map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
  Ok(m)
}

fn json_to_config_value(v: serde_json::Value) -> ConfigValue {
  match v {
    serde_json::Value::Null => ConfigValue::Null,
    serde_json::Value::Bool(b) => ConfigValue::Bool(b),
    serde_json::Value::Number(n) => {
      if let Some(i) = n.as_i64() {
        ConfigValue::Int(i)
      } else if let Some(u) = n.as_u64() {
        ConfigValue::Int(i64::try_from(u).unwrap_or(i64::MAX))
      } else {
        ConfigValue::Float(n.as_f64().unwrap_or(0.0))
      }
    }
    serde_json::Value::String(s) => ConfigValue::String(s),
    serde_json::Value::Array(xs) => ConfigValue::Array(xs.into_iter().map(json_to_config_value).collect()),
    serde_json::Value::Object(map) => ConfigValue::object(map.into_iter().map(|(k, val)| (k, json_to_config_value(val))).collect::<Vec<_>>()),
  }
}

/// Parses a CLI `--config key=value` value using `serde_json::from_str` with fallback to
/// [`crate::include::coerce_env_scalar`].
pub fn parse_cli_config_value(raw: &str) -> ConfigValue {
  serde_json::from_str::<serde_json::Value>(raw).map(json_to_config_value).unwrap_or_else(|_| crate::include::coerce_env_scalar(raw))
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
  ("integrity", cfg!(feature = "integrity")),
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
pub fn disabled_optional_features() -> Vec<&'static str> {
  COMPILED_FEATURES[3..].iter().filter(|&&(_, on)| !on).map(|&(name, _)| name).collect()
}

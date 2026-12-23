use crate::abi::{WasmConfigEntry, WasmConfigValue, is_reserved_service_name};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::limits::WasmResourceProfile;
use cordis_core::Inject;
use cordis_spec::ConfigValue;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub use cordis_integrity::constant_time_eq_32;

pub const WASM_MANIFEST_SIDECAR_EXT: &str = "postcard";
pub const DEFAULT_MAX_SIDECAR_MANIFEST_BYTES: usize = 64 * 1024;

macro_rules! opt_builders {
  ($($fn:ident($arg:ident: $ty:ty) => $f:ident = $v:expr;)*) => {
    $(pub fn $fn(mut self, $arg: $ty) -> Self { self.$f = $v; self })*
  };
}
macro_rules! set_builders {
  ($($fn:ident => $f:ident),+ $(,)?) => {
    $(pub fn $fn(mut self, items: impl IntoIterator<Item = impl Into<String>>) -> Self { self.$f.extend(items.into_iter().map(Into::into)); self })+
  };
}

fn inv(msg: impl Into<String>) -> WasmHostError {
  WasmHostError::InvalidManifest(msg.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WasmConfigFieldType {
  #[serde(alias = "str")]
  String,
  #[serde(alias = "integer", alias = "i64")]
  Int,
  #[serde(alias = "f64")]
  Float,
  #[serde(alias = "num")]
  Number,
  #[serde(alias = "boolean")]
  Bool,
  #[serde(alias = "list")]
  Array,
  #[serde(alias = "map")]
  Object,
  Any,
}
impl WasmConfigFieldType {
  pub fn parse(raw: &str) -> Option<Self> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "string" | "str" => Some(Self::String),
      "int" | "integer" | "i64" => Some(Self::Int),
      "float" | "f64" => Some(Self::Float),
      "number" | "num" => Some(Self::Number),
      "bool" | "boolean" => Some(Self::Bool),
      "array" | "list" => Some(Self::Array),
      "object" | "map" => Some(Self::Object),
      "any" => Some(Self::Any),
      _ => None,
    }
  }
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::String => "string",
      Self::Int => "int",
      Self::Float => "float",
      Self::Number => "number",
      Self::Bool => "bool",
      Self::Array => "array",
      Self::Object => "object",
      Self::Any => "any",
    }
  }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WasmConfigFieldSchema {
  #[serde(rename = "type")]
  pub field_type: WasmConfigFieldType,
  #[serde(default)]
  pub required: bool,
  #[serde(default)]
  pub secret: bool,
  #[serde(default)]
  pub default: Option<ConfigValue>,
}
impl Eq for WasmConfigFieldSchema {}
impl WasmConfigFieldSchema {
  pub const fn optional(field_type: WasmConfigFieldType) -> Self {
    Self { field_type, required: false, secret: false, default: None }
  }
  pub const fn required(field_type: WasmConfigFieldType) -> Self {
    Self { field_type, required: true, secret: false, default: None }
  }
  pub const fn with_secret(mut self, secret: bool) -> Self {
    self.secret = secret;
    self
  }
  pub fn with_default(mut self, default: ConfigValue) -> Self {
    self.default = Some(default);
    self
  }
  fn has_non_null_default(&self) -> bool {
    self.default.as_ref().is_some_and(|v| !matches!(v, ConfigValue::Null))
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WasmConfigSchema {
  pub fields: HashMap<String, WasmConfigFieldSchema>,
  pub strict: bool,
}

impl WasmConfigSchema {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_field(mut self, name: impl Into<String>, field_type: WasmConfigFieldType, required: bool) -> Self {
    self.fields.insert(name.into(), WasmConfigFieldSchema { field_type, required, secret: false, default: None });
    self
  }
  pub fn with_strict(mut self, strict: bool) -> Self {
    self.strict = strict;
    self
  }
  pub fn validate(&self) -> Result<(), WasmHostError> {
    for (field, spec) in &self.fields {
      if field.trim().is_empty() {
        return Err(inv("config_schema field name cannot be empty"));
      }
      if let Some(ref d) = spec.default
        && !matches_cv(d, spec.field_type)
      {
        return Err(inv(format!("config_schema field `{field}` default value expected {}, got {}", spec.field_type.as_str(), d.kind())));
      }
    }
    Ok(())
  }
  pub fn validate_config_value(&self, plugin: &str, config: Option<&ConfigValue>) -> Result<(), WasmHostError> {
    let check_req = |present: &dyn Fn(&str) -> bool| -> Result<(), WasmHostError> {
      for (f, s) in &self.fields {
        if s.required && !s.has_non_null_default() && !present(f) {
          return Err(inv(format!("wasm plugin `{plugin}`: missing required config field `{f}` (expected {})", s.field_type.as_str())));
        }
      }
      Ok(())
    };
    match config {
      None | Some(ConfigValue::Null) => check_req(&|_| false),
      Some(ConfigValue::Object(es)) => {
        check_req(&|f| !matches!(es.get(f), None | Some(ConfigValue::Null)))?;
        for (k, v) in es.as_slice() {
          if let Some(s) = self.fields.get(k) {
            if matches!(v, ConfigValue::Null) {
              if s.required && !s.has_non_null_default() {
                return Err(inv(format!("wasm plugin `{plugin}`: required config field `{k}` cannot be null")));
              }
            } else if !matches_cv(v, s.field_type) {
              return Err(inv(format!("wasm plugin `{plugin}`: config field `{k}` expected {}, got {}", s.field_type.as_str(), v.kind())));
            }
          } else if self.strict {
            return Err(inv(format!("wasm plugin `{plugin}`: unknown config field `{k}` rejected by strict config_schema")));
          }
        }
        Ok(())
      }
      Some(o) => Err(inv(format!("wasm plugin `{plugin}`: config must be an object when `config_schema` is declared, got {}", o.kind()))),
    }
  }
  pub fn validate_config_entries(&self, plugin: &str, entries: &[WasmConfigEntry]) -> Result<(), WasmHostError> {
    let wrap = |e: WasmHostError| e.with_context(WasmErrorContext::new(plugin, WasmLifecycleStage::Init));
    if entries.is_empty() || (entries.len() == 1 && entries[0].key.is_empty() && matches!(entries[0].value, WasmConfigValue::Null)) {
      return self.validate_config_value(plugin, None).map_err(wrap);
    }
    let mut seen = HashSet::with_capacity(entries.len());
    let mut pairs = Vec::with_capacity(entries.len());
    for e in entries {
      if e.key.is_empty() {
        return self.validate_config_value(plugin, Some(&wcv_to_shallow_cv(&e.value))).map_err(wrap);
      }
      if !seen.insert(e.key.as_str()) {
        return Err(wrap(inv(format!("wasm plugin `{plugin}`: duplicate config field `{}`", e.key))));
      }
      pairs.push((e.key.clone(), wcv_to_shallow_cv(&e.value)));
    }
    self.validate_config_value(plugin, Some(&ConfigValue::object(pairs))).map_err(wrap)
  }
}

fn wcv_to_shallow_cv(v: &WasmConfigValue) -> ConfigValue {
  match v {
    WasmConfigValue::Null => ConfigValue::Null,
    WasmConfigValue::Bool(b) => ConfigValue::Bool(*b),
    WasmConfigValue::Int(i) => ConfigValue::Int(*i),
    WasmConfigValue::Float(f) => ConfigValue::Float(*f),
    WasmConfigValue::String(_) => ConfigValue::String(String::new()),
    WasmConfigValue::Array(_) => ConfigValue::Array(Vec::new()),
    WasmConfigValue::Object(_) => ConfigValue::object(Vec::new()),
  }
}
fn matches_cv(v: &ConfigValue, t: WasmConfigFieldType) -> bool {
  match t {
    WasmConfigFieldType::String => matches!(v, ConfigValue::String(_)),
    WasmConfigFieldType::Int => matches!(v, ConfigValue::Int(_)),
    WasmConfigFieldType::Float | WasmConfigFieldType::Number => matches!(v, ConfigValue::Int(_) | ConfigValue::Float(_)),
    WasmConfigFieldType::Bool => matches!(v, ConfigValue::Bool(_)),
    WasmConfigFieldType::Array => matches!(v, ConfigValue::Array(_)),
    WasmConfigFieldType::Object => matches!(v, ConfigValue::Object(_)),
    WasmConfigFieldType::Any => true,
  }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmWasiStdioMode {
  #[default]
  Drop,
  BoundedLogger,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmWasiPolicy {
  pub stdio_mode: WasmWasiStdioMode,
  pub allow_stdout: bool,
  pub allow_stderr: bool,
  pub env: HashMap<String, String>,
  pub args: Vec<String>,
  pub allow_wall_clock: bool,
  pub allow_monotonic_clock: bool,
  pub max_stdio_line_bytes: Option<usize>,
  pub max_stdio_buffer_bytes: Option<usize>,
}
impl WasmWasiPolicy {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn bounded_logger() -> Self {
    Self { stdio_mode: WasmWasiStdioMode::BoundedLogger, allow_stdout: true, allow_stderr: true, ..Self::default() }
  }
  opt_builders! {
    with_stdio_mode(m: WasmWasiStdioMode) => stdio_mode = m;
    with_stdout(a: bool) => allow_stdout = a;
    with_stderr(a: bool) => allow_stderr = a;
    with_wall_clock(a: bool) => allow_wall_clock = a;
    with_monotonic_clock(a: bool) => allow_monotonic_clock = a;
    with_max_stdio_line_bytes(b: usize) => max_stdio_line_bytes = Some(b);
    with_max_stdio_buffer_bytes(b: usize) => max_stdio_buffer_bytes = Some(b);
  }
  pub fn with_env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.env.insert(k.into(), v.into());
    self
  }
  pub fn with_arg(mut self, a: impl Into<String>) -> Self {
    self.args.push(a.into());
    self
  }
  pub fn with_args(mut self, a: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.args.extend(a.into_iter().map(Into::into));
    self
  }
  pub const fn effective_allow_stdout(&self) -> bool {
    matches!(self.stdio_mode, WasmWasiStdioMode::BoundedLogger) && self.allow_stdout
  }
  pub const fn effective_allow_stderr(&self) -> bool {
    matches!(self.stdio_mode, WasmWasiStdioMode::BoundedLogger) && self.allow_stderr
  }
  pub fn validate(&self) -> Result<(), WasmHostError> {
    if self.max_stdio_line_bytes == Some(0) {
      return Err(inv("wasi.max_stdio_line_bytes must be greater than 0"));
    }
    if self.max_stdio_buffer_bytes == Some(0) {
      return Err(inv("wasi.max_stdio_buffer_bytes must be greater than 0"));
    }
    if let (Some(l), Some(b)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
      && l > b
    {
      return Err(inv("wasi.max_stdio_line_bytes cannot exceed wasi.max_stdio_buffer_bytes"));
    }
    for (k, v) in &self.env {
      if k.trim().is_empty() {
        return Err(inv("wasi.env key cannot be empty"));
      }
      if k.contains(['=', '\0']) {
        return Err(inv(format!("wasi.env key {k:?} cannot contain '=' or NUL")));
      }
      if v.contains('\0') {
        return Err(inv(format!("wasi.env value for key {k:?} cannot contain NUL")));
      }
    }
    if self.args.iter().any(|a| a.contains('\0')) {
      return Err(inv("wasi.args entry cannot contain NUL"));
    }
    Ok(())
  }
  #[allow(clippy::too_many_arguments)]
  pub fn clamp_to(&self, ceiling: &Self, out_c: bool, err_c: bool, env_c: bool, args_c: bool, wall_c: bool, mono_c: bool, max_env: usize, max_args: usize, line_c: usize, buf_c: usize) -> Self {
    const MAX_ITEM: usize = 4 * 1024;
    const MAX_TOTAL: usize = 64 * 1024;
    let is_log = matches!((ceiling.stdio_mode, self.stdio_mode), (WasmWasiStdioMode::BoundedLogger, WasmWasiStdioMode::BoundedLogger));
    let eff_buf = ceiling.max_stdio_buffer_bytes.map_or(buf_c, |c| c.min(buf_c));
    let res_buf = self.max_stdio_buffer_bytes.map_or(eff_buf, |r| r.min(eff_buf));
    let eff_line = ceiling.max_stdio_line_bytes.map_or(line_c, |c| c.min(line_c)).min(res_buf);
    let res_line = self.max_stdio_line_bytes.map_or(eff_line, |r| r.min(eff_line));
    let mut env = HashMap::new();
    if env_c && max_env > 0 && !ceiling.env.is_empty() {
      let mut el: Vec<_> = self.env.iter().filter(|(k, v)| ceiling.env.contains_key(*k) && k.len() + v.len() <= MAX_ITEM).collect();
      el.sort_unstable_by_key(|(k, _)| *k);
      let mut tot = 0usize;
      for (k, v) in el {
        if env.len() >= max_env {
          break;
        }
        let n = k.len().saturating_add(v.len());
        if tot.saturating_add(n) <= MAX_TOTAL {
          tot += n;
          env.insert(k.clone(), v.clone());
        }
      }
    }
    let mut args = Vec::new();
    if args_c && max_args > 0 && !ceiling.args.is_empty() {
      let allowed: HashSet<&str> = ceiling.args.iter().map(String::as_str).collect();
      let mut tot = 0usize;
      for a in &self.args {
        if args.len() >= max_args {
          break;
        }
        if allowed.contains(a.as_str()) && a.len() <= MAX_ITEM && tot.saturating_add(a.len()) <= MAX_TOTAL {
          tot += a.len();
          args.push(a.clone());
        }
      }
    }
    Self {
      stdio_mode: if is_log { WasmWasiStdioMode::BoundedLogger } else { WasmWasiStdioMode::Drop },
      allow_stdout: is_log && self.allow_stdout && ceiling.allow_stdout && out_c,
      allow_stderr: is_log && self.allow_stderr && ceiling.allow_stderr && err_c,
      env,
      args,
      allow_wall_clock: self.allow_wall_clock && ceiling.allow_wall_clock && wall_c,
      allow_monotonic_clock: self.allow_monotonic_clock && ceiling.allow_monotonic_clock && mono_c,
      max_stdio_line_bytes: Some(res_line),
      max_stdio_buffer_bytes: Some(res_buf),
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmManifestLimits {
  pub max_memory_bytes: Option<usize>,
  pub max_payload_bytes: Option<usize>,
  pub max_stdio_line_bytes: Option<usize>,
  pub max_stdio_buffer_bytes: Option<usize>,
  pub max_subscriptions: Option<usize>,
  pub max_provided_services: Option<usize>,
  pub max_event_hops: Option<u8>,
  pub max_routes_per_plugin: Option<usize>,
  pub max_head_hooks_per_plugin: Option<usize>,
  pub max_active_timers: Option<usize>,
  pub min_timer_interval_ms: Option<u64>,
  pub event_queue_capacity: Option<usize>,
  pub max_concurrent_instances: Option<usize>,
  pub max_table_elements: Option<u32>,
  pub max_instances: Option<usize>,
  pub max_tables: Option<usize>,
  pub max_memories: Option<usize>,
  pub init_fuel: Option<u64>,
  pub initial_fuel: Option<u64>,
  pub dispose_fuel: Option<u64>,
  pub epoch_deadline: Option<u64>,
}
impl WasmManifestLimits {
  pub fn validate(&self) -> Result<(), WasmHostError> {
    macro_rules! nz {
      ($($f:ident),+ $(,)?) => { $(if self.$f == Some(0) { return Err(inv(concat!("limits.", stringify!($f), " must be greater than 0"))); })+ };
    }
    nz!(
      max_memory_bytes, max_payload_bytes, max_stdio_line_bytes, max_stdio_buffer_bytes, max_head_hooks_per_plugin, event_queue_capacity, max_concurrent_instances, max_table_elements, max_instances,
      max_tables, max_memories, init_fuel, initial_fuel, dispose_fuel, epoch_deadline
    );
    if let (Some(l), Some(b)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
      && l > b
    {
      return Err(inv("limits.max_stdio_line_bytes cannot exceed limits.max_stdio_buffer_bytes"));
    }
    Ok(())
  }
}

fn deserialize_hex_or_bytes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
  if !d.is_human_readable() {
    return Vec::<u8>::deserialize(d);
  }
  #[derive(Deserialize)]
  #[serde(untagged)]
  enum HexOrBytes {
    Hex(String),
    Bytes(Vec<u8>),
  }
  match HexOrBytes::deserialize(d)? {
    HexOrBytes::Hex(s) => decode_hex_bytes(&s).map_err(serde::de::Error::custom),
    HexOrBytes::Bytes(b) => Ok(b),
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmManifestSignature {
  pub algorithm: String,
  #[serde(alias = "publicKey", deserialize_with = "deserialize_hex_or_bytes")]
  pub public_key: Vec<u8>,
  #[serde(deserialize_with = "deserialize_hex_or_bytes")]
  pub signature: Vec<u8>,
}
impl WasmManifestSignature {
  pub fn validate(&self) -> Result<(), WasmHostError> {
    if self.algorithm.trim().is_empty() {
      return Err(inv("signature.algorithm cannot be empty"));
    }
    if self.public_key.is_empty() {
      return Err(inv("signature.public_key cannot be empty"));
    }
    if self.signature.is_empty() {
      return Err(inv("signature.signature cannot be empty"));
    }
    Ok(())
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WasmPluginManifest {
  pub name: String,
  pub inject: HashSet<String>,
  pub allowed_events: HashSet<String>,
  pub allowed_outbound_hosts: HashSet<String>,
  pub allowed_env: HashSet<String>,
  pub allowed_kv_stores: HashSet<String>,
  pub allowed_variables: HashSet<String>,
  pub allowed_provides: HashSet<String>,
  pub fs_root: Option<String>,
  pub profile: Option<WasmResourceProfile>,
  pub limits: Option<WasmManifestLimits>,
  pub wasi: Option<WasmWasiPolicy>,
  pub config_schema: Option<WasmConfigSchema>,
  pub expected_sha256: Option<String>,
  pub expected_blake3: Option<String>,
  pub signature: Option<WasmManifestSignature>,
}
impl WasmPluginManifest {
  pub fn new(name: impl Into<String>) -> Self {
    Self { name: name.into(), ..Self::default() }
  }
  set_builders!(
    with_inject => inject,
    with_allowed_events => allowed_events,
    with_allowed_outbound_hosts => allowed_outbound_hosts,
    with_allowed_env => allowed_env,
    with_allowed_kv_stores => allowed_kv_stores,
    with_allowed_variables => allowed_variables,
    with_allowed_provides => allowed_provides,
  );
  opt_builders! {
    with_fs_root(r: impl Into<String>) => fs_root = Some(r.into());
    with_profile(p: WasmResourceProfile) => profile = Some(p);
    with_limits(l: WasmManifestLimits) => limits = Some(l);
    with_wasi(w: WasmWasiPolicy) => wasi = Some(w);
    with_config_schema(s: WasmConfigSchema) => config_schema = Some(s);
    with_expected_sha256(s: impl Into<String>) => expected_sha256 = Some(s.into());
    with_expected_blake3(s: impl Into<String>) => expected_blake3 = Some(s.into());
    with_signature(s: WasmManifestSignature) => signature = Some(s);
  }
  pub fn has_policy_overrides(&self) -> bool {
    !self.inject.is_empty()
      || !self.allowed_events.is_empty()
      || !self.allowed_outbound_hosts.is_empty()
      || !self.allowed_env.is_empty()
      || !self.allowed_kv_stores.is_empty()
      || !self.allowed_variables.is_empty()
      || !self.allowed_provides.is_empty()
      || self.fs_root.is_some()
      || self.profile.is_some()
      || self.limits.is_some()
      || self.wasi.is_some()
      || self.config_schema.is_some()
  }
  pub fn to_inject(&self) -> Inject {
    Inject::from_names(self.inject.iter().cloned())
  }
  pub fn validate(&self) -> Result<(), WasmHostError> {
    for (set, msg) in [
      (&self.inject, "manifest inject service name cannot be empty"),
      (&self.allowed_events, "manifest allowed_events topic cannot be empty"),
      (&self.allowed_outbound_hosts, "manifest allowed_outbound_hosts entry cannot be empty"),
      (&self.allowed_env, "manifest allowed_env key cannot be empty"),
      (&self.allowed_kv_stores, "manifest allowed_kv_stores name cannot be empty"),
      (&self.allowed_variables, "manifest allowed_variables key cannot be empty"),
      (&self.allowed_provides, "manifest allowed_provides service name cannot be empty"),
    ] {
      if set.iter().any(|s| s.trim().is_empty()) {
        return Err(inv(msg));
      }
    }
    for svc in &self.allowed_provides {
      if is_reserved_service_name(svc) {
        return Err(inv(format!("manifest allowed_provides cannot include reserved host service {svc:?}")));
      }
    }
    if self.fs_root.as_deref().is_some_and(|r| r.trim().is_empty()) {
      return Err(inv("manifest fs_root cannot be empty"));
    }
    if let Some(ref l) = self.limits {
      l.validate()?;
    }
    if let Some(ref w) = self.wasi {
      w.validate()?;
    }
    if let Some(ref s) = self.config_schema {
      s.validate()?;
    }
    if let Some(ref h) = self.expected_sha256 {
      parse_sha256_hex(h)?;
    }
    if let Some(ref h) = self.expected_blake3 {
      parse_blake3_hex(h)?;
    }
    if let Some(ref s) = self.signature {
      s.validate()?;
    }
    Ok(())
  }
}

pub fn parse_blake3_hex(hex: &str) -> Result<cordis_integrity::Blake3Hash, WasmHostError> {
  let t = hex.trim();
  cordis_integrity::Blake3Hash::from_hex(t.strip_prefix("blake3:").unwrap_or(t)).map_err(|e| inv(format!("invalid expected_blake3: {e}")))
}
pub fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], WasmHostError> {
  let t = hex.trim();
  cordis_integrity::codec::decode_hex_array::<32>(t.strip_prefix("sha256:").unwrap_or(t)).map_err(|e| inv(format!("invalid expected_sha256: {e}")))
}
pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
  cordis_integrity::codec::encode_hex_lower(digest)
}
pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, WasmHostError> {
  let t = hex.trim();
  if t.is_empty() {
    return Err(inv("hex byte field must be a non-empty even-length hex string"));
  }
  cordis_integrity::codec::decode_hex_bytes(t).map_err(|e| inv(format!("invalid hex byte field: {e}")))
}

#[cfg(not(target_arch = "wasm32"))]
mod sidecar_io {
  use super::{DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, WASM_MANIFEST_SIDECAR_EXT, WasmPluginManifest, inv};
  use crate::abi::decode_postcard;
  use crate::error::WasmHostError;
  #[cfg(any(unix, windows))]
  use cap_std::fs::OpenOptionsExt as _;
  use cap_std::{
    ambient_authority,
    fs::{Dir as CapDir, OpenOptions as CapOpenOptions},
  };
  use std::ffi::OsStr;
  use std::io::{self, Read as _};
  use std::path::{Component, Path, PathBuf};

  #[cfg(windows)]
  const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
  #[cfg(windows)]
  const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

  #[cfg(not(any(unix, windows)))]
  fn unsupported_target() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open is not supported on this target")
  }

  fn relative_components<'a>(rel: &'a Path, display_path: &Path) -> io::Result<Vec<&'a OsStr>> {
    let mut comps = Vec::new();
    for comp in rel.components() {
      match comp {
        Component::CurDir => {}
        Component::Normal(s) => comps.push(s),
        Component::ParentDir => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("parent traversal ('..') disallowed in confined path: {}", display_path.display()))),
        Component::Prefix(_) | Component::RootDir => {
          return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("relative path required under capability directory: {}", display_path.display())));
        }
      }
    }
    Ok(comps)
  }

  fn has_non_file_suffix(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    let bad_unix = bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.ends_with(b"/") || bytes.ends_with(b"/.") || bytes.ends_with(b"/..");
    #[cfg(windows)]
    let bad_win = bytes.ends_with(b"\\") || bytes.ends_with(b"\\.") || bytes.ends_with(b"\\..");
    #[cfg(not(windows))]
    let bad_win = false;
    bad_unix || bad_win
  }

  fn open_dir_step(dir: &CapDir, name: &OsStr) -> io::Result<CapDir> {
    #[cfg(unix)]
    {
      let mut opts = CapOpenOptions::new();
      opts.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
      match dir.open_with(name, &opts) {
        Ok(f) => Ok(CapDir::from_std_file(f.into_std())),
        Err(e) if e.kind() != io::ErrorKind::NotFound && dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()) => Err(io::Error::from_raw_os_error(libc::ELOOP)),
        Err(e) => Err(e),
      }
    }
    #[cfg(windows)]
    {
      let mut opts = CapOpenOptions::new();
      opts.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
      let f = dir.open_with(name, &opts)?;
      let meta = f.metadata()?;
      if meta.file_type().is_symlink() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("symlink directory component rejected: {}", Path::new(name).display())));
      }
      if !meta.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotADirectory, format!("path component is not a directory: {}", Path::new(name).display())));
      }
      Ok(CapDir::from_std_file(f.into_std()))
    }
    #[cfg(not(any(unix, windows)))]
    {
      let _ = (dir, name);
      Err(unsupported_target())
    }
  }

  fn create_dir_step(dir: &CapDir, name: &OsStr, mode: Option<u32>) -> io::Result<CapDir> {
    match open_dir_step(dir, name) {
      Ok(next) => Ok(next),
      Err(e) if e.kind() == io::ErrorKind::NotFound => {
        #[cfg(unix)]
        {
          use cap_std::fs::DirBuilderExt as _;
          let mut b = cap_std::fs::DirBuilder::new();
          if let Some(m) = mode {
            b.mode(m & 0o7777);
          }
          match dir.create_dir_with(name, &b) {
            Ok(()) => {}
            Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {}
            Err(ce) => return Err(ce),
          }
        }
        #[cfg(not(unix))]
        {
          let _ = mode;
          match dir.create_dir(name) {
            Ok(()) => {}
            Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {}
            Err(ce) => return Err(ce),
          }
        }
        open_dir_step(dir, name)
      }
      Err(e) => Err(e),
    }
  }

  fn open_leaf_regular_file_nofollow(dir: &CapDir, leaf: &OsStr, display_path: &Path) -> io::Result<std::fs::File> {
    #[cfg(not(any(unix, windows)))]
    {
      let _ = (dir, leaf, display_path);
      return Err(unsupported_target());
    }
    #[cfg(any(unix, windows))]
    {
      let mut opts = CapOpenOptions::new();
      opts.read(true);
      #[cfg(unix)]
      opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
      #[cfg(windows)]
      opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
      let file = dir.open_with(leaf, &opts)?.into_std();
      let meta = file.metadata()?;
      if meta.file_type().is_symlink() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("symlink file rejected: {}", display_path.display())));
      }
      if !meta.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} is not a regular file", display_path.display())));
      }
      Ok(file)
    }
  }

  pub(crate) fn open_or_create_dir_relative_nofollow(anchor: &CapDir, rel: &Path, mode: Option<u32>) -> io::Result<CapDir> {
    #[cfg(not(any(unix, windows)))]
    {
      let _ = (anchor, rel, mode);
      return Err(unsupported_target());
    }
    #[cfg(any(unix, windows))]
    {
      let comps = relative_components(rel, rel)?;
      let Some((&first, rest)) = comps.split_first() else {
        return anchor.try_clone();
      };
      let mut cur = create_dir_step(anchor, first, mode)?;
      for comp in rest {
        cur = create_dir_step(&cur, comp, mode)?;
      }
      Ok(cur)
    }
  }

  fn open_regular_file_relative_nofollow(anchor: &CapDir, rel: &Path, display_path: &Path) -> io::Result<std::fs::File> {
    #[cfg(not(any(unix, windows)))]
    {
      let _ = (anchor, rel, display_path);
      return Err(unsupported_target());
    }
    #[cfg(any(unix, windows))]
    {
      let comps = relative_components(rel, display_path)?;
      let Some((&leaf, parents)) = comps.split_last() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} has no file name", display_path.display())));
      };
      let Some((&first, rest)) = parents.split_first() else {
        return open_leaf_regular_file_nofollow(anchor, leaf, display_path);
      };
      let mut cur = open_dir_step(anchor, first)?;
      for comp in rest {
        cur = open_dir_step(&cur, comp)?;
      }
      open_leaf_regular_file_nofollow(&cur, leaf, display_path)
    }
  }

  pub(crate) fn open_or_create_dir_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
    #[cfg(not(any(unix, windows)))]
    {
      let _ = (path, mode);
      return Err(unsupported_target());
    }
    #[cfg(any(unix, windows))]
    {
      if path.as_os_str().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "directory path cannot be empty"));
      }
      let normalized: PathBuf = path.components().collect();
      match std::fs::symlink_metadata(&normalized) {
        Ok(meta) => {
          if meta.file_type().is_symlink() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("symlink directory rejected: {}", path.display())));
          }
          if !meta.is_dir() {
            return Err(io::Error::new(io::ErrorKind::NotADirectory, format!("path {} is not a directory", path.display())));
          }
          if let Some(Component::Normal(leaf)) = normalized.components().next_back() {
            let parent = match normalized.parent() {
              Some(p) if !p.as_os_str().is_empty() => p,
              _ => Path::new("."),
            };
            let canon_parent = std::fs::canonicalize(parent)?;
            let parent_dir = CapDir::open_ambient_dir(&canon_parent, ambient_authority())?;
            return open_dir_step(&parent_dir, leaf);
          }
          let canon = std::fs::canonicalize(&normalized)?;
          return CapDir::open_ambient_dir(&canon, ambient_authority());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
      }
      let mut cur_path = normalized.as_path();
      let mut missing = Vec::new();
      let anchor_path = loop {
        match cur_path.components().next_back() {
          Some(Component::Normal(name)) => {
            missing.push(name.to_os_string());
            cur_path = cur_path.parent().unwrap_or_else(|| Path::new(""));
          }
          Some(Component::CurDir) => {
            cur_path = cur_path.parent().unwrap_or_else(|| Path::new(""));
          }
          Some(Component::ParentDir) => {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("parent traversal ('..') disallowed in missing directory suffix: {}", path.display())));
          }
          None | Some(Component::RootDir | Component::Prefix(_)) => {
            break if cur_path.as_os_str().is_empty() { Path::new(".") } else { cur_path };
          }
        }
        let probe = if cur_path.as_os_str().is_empty() { Path::new(".") } else { cur_path };
        match std::fs::symlink_metadata(probe) {
          Ok(_) => break probe,
          Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
          Err(e) => return Err(e),
        }
      };
      let canon_anchor = std::fs::canonicalize(anchor_path)?;
      let anchor = CapDir::open_ambient_dir(&canon_anchor, ambient_authority())?;
      let mut rel = PathBuf::new();
      for seg in missing.into_iter().rev() {
        rel.push(seg);
      }
      open_or_create_dir_relative_nofollow(&anchor, &rel, mode)
    }
  }

  fn open_regular_file_nofollow_read(path: &Path) -> io::Result<std::fs::File> {
    #[cfg(not(any(unix, windows)))]
    {
      let _ = path;
      return Err(unsupported_target());
    }
    #[cfg(any(unix, windows))]
    {
      if has_non_file_suffix(path) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} has no file name", path.display())));
      }
      let Some(leaf) = path.file_name() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} has no file name", path.display())));
      };
      let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
      };
      let canon_parent = std::fs::canonicalize(parent)?;
      let dir = CapDir::open_ambient_dir(&canon_parent, ambient_authority())?;
      open_leaf_regular_file_nofollow(&dir, leaf, path)
    }
  }

  fn sidecar_candidates(p: &Path) -> (PathBuf, Option<PathBuf>) {
    let mut os = p.as_os_str().to_os_string();
    os.push(".");
    os.push(WASM_MANIFEST_SIDECAR_EXT);
    let alt = p.file_stem().and_then(|s| s.to_str()).map(|s| p.with_file_name(format!("{s}.manifest.{WASM_MANIFEST_SIDECAR_EXT}")));
    (PathBuf::from(os), alt)
  }
  pub fn find_wasm_sidecar_manifest(p: &Path) -> Option<PathBuf> {
    let ok = |x: &Path| x.is_file() || std::fs::symlink_metadata(x).is_ok_and(|m| !m.is_dir());
    let (direct, alt) = sidecar_candidates(p);
    if ok(&direct) { Some(direct) } else { alt.filter(|x| ok(x)) }
  }
  fn read_open_regular_file_bounded(file: std::fs::File, path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
    let io_err = |source| WasmHostError::Io { path: path.to_path_buf(), source };
    let meta = file.metadata().map_err(io_err)?;
    if !meta.is_file() {
      return Err(io_err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} is not a regular file", path.display()))));
    }
    let len = meta.len();
    if len > max_bytes as u64 {
      return Err(WasmHostError::FileTooLarge { path: path.to_path_buf(), actual_bytes: len, max_bytes });
    }
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(max_bytes).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf).map_err(io_err)?;
    if buf.len() > max_bytes {
      return Err(WasmHostError::FileTooLarge { path: path.to_path_buf(), actual_bytes: buf.len() as u64, max_bytes });
    }
    Ok(buf)
  }
  pub(crate) fn read_regular_file_relative_bounded_io(anchor: &CapDir, rel: &Path, display_path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
    let file = open_regular_file_relative_nofollow(anchor, rel, display_path).map_err(|source| WasmHostError::Io { path: display_path.to_path_buf(), source })?;
    read_open_regular_file_bounded(file, display_path, max_bytes)
  }
  pub fn read_regular_file_bounded_io(path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
    let file = open_regular_file_nofollow_read(path).map_err(|source| WasmHostError::Io { path: path.to_path_buf(), source })?;
    read_open_regular_file_bounded(file, path, max_bytes)
  }
  pub fn load_wasm_sidecar_manifest_confined(wasm_path: &Path, base_dir: Option<&Path>, max_bytes: usize) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
    let base =
      base_dir.map(|b| std::fs::canonicalize(b).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize wasm sidecar base directory {}: {e}", b.display())))).transpose()?;
    let lookup = match base.as_ref() {
      Some(b) if !wasm_path.is_absolute() => b.join(wasm_path),
      _ => wasm_path.to_path_buf(),
    };
    let (direct, alt) = sidecar_candidates(&lookup);
    let mut sidecar = None;
    for c in std::iter::once(direct).chain(alt) {
      match std::fs::symlink_metadata(&c) {
        Ok(_) => {
          sidecar = Some(c);
          break;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(inv(format!("failed to inspect wasm sidecar manifest {}: {e}", c.display()))),
      }
    }
    let Some(sp) = sidecar else { return Ok(None) };
    let read_path = if let Some(ref b) = base {
      let t =
        std::fs::canonicalize(&sp).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize wasm sidecar manifest {} within base directory {}: {e}", sp.display(), b.display())))?;
      if !t.starts_with(b) || t == *b {
        return Err(WasmHostError::CapabilityDenied(format!("wasm sidecar manifest {} resolves to {} which escapes base directory {}", sp.display(), t.display(), b.display())));
      }
      t
    } else {
      sp
    };
    let bytes = read_regular_file_bounded_io(&read_path, max_bytes).map_err(|e| match e {
      WasmHostError::FileTooLarge { .. } => e,
      WasmHostError::Io { source, .. } => inv(format!("failed to read wasm sidecar manifest {}: {source}", read_path.display())),
      o => o,
    })?;
    let manifest: WasmPluginManifest = decode_postcard(&bytes).map_err(|e| inv(format!("failed to decode postcard wasm sidecar manifest {}: {e}", read_path.display())))?;
    manifest.validate().map_err(|e| inv(format!("invalid wasm sidecar manifest {}: {e}", read_path.display())))?;
    Ok(Some((read_path, manifest)))
  }
  pub fn load_wasm_sidecar_manifest(wasm_path: &Path) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
    load_wasm_sidecar_manifest_confined(wasm_path, None, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES)
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use sidecar_io::{find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, load_wasm_sidecar_manifest_confined, read_regular_file_bounded_io};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use sidecar_io::{open_or_create_dir_nofollow, read_regular_file_relative_bounded_io};

pub mod signature {
  use super::{WasmConfigFieldType, WasmManifestLimits, WasmManifestSignature, WasmPluginManifest, WasmWasiStdioMode};
  use crate::error::WasmHostError;
  use crate::limits::WasmResourceProfile;
  use cordis_integrity::codec::encode_postcard;
  use cordis_integrity::{Blake3Hash, Blake3Hasher, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, TrustStore, blake3_hash, decode_versioned_postcard, sidecar_path_for, sign_digest};
  use cordis_spec::ConfigValue;
  use serde::{Deserialize, Serialize};
  use std::collections::{BTreeMap, BTreeSet};
  use std::path::{Path, PathBuf};
  #[cfg(not(target_arch = "wasm32"))]
  use std::sync::Arc;

  pub const WASM_SIGNATURE_ENVELOPE_VERSION: u16 = 1;
  pub const WASM_SIGNATURE_CONTEXT: &[u8] = b"cordis:wasm:plugin:v1";
  pub const WASM_SIGNATURE_SIDECAR_EXT: &str = "sig";
  const SIGNING_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:sig-envelope:v1\0";
  const MANIFEST_DOMAIN_V2: &[u8] = b"cordis:wasm:manifest-sig:v2\0";

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
  pub enum WasmTrustPolicy {
    #[default]
    Strict,
    AllowUnsigned,
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct VerifiedWasmArtifact {
    pub digest: Blake3Hash,
    pub signer_key_id: Option<Blake3Hash>,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WasmSignatureEnvelope {
    pub version: u16,
    pub key_id: Blake3Hash,
    pub artifact_digest: Blake3Hash,
    pub plugin_name: Option<String>,
    pub signature: MlDsa65Signature,
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct WasmTrustStore {
    inner: TrustStore,
  }

  impl std::ops::Deref for WasmTrustStore {
    type Target = TrustStore;
    #[inline]
    fn deref(&self) -> &Self::Target {
      &self.inner
    }
  }

  impl std::ops::DerefMut for WasmTrustStore {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
      &mut self.inner
    }
  }

  impl WasmSignatureEnvelope {
    pub fn signing_payload(v: u16, key_id: &Blake3Hash, digest: &Blake3Hash, name: Option<&str>) -> Blake3Hash {
      let mut h = Blake3Hasher::new();
      h.update(SIGNING_PAYLOAD_DOMAIN).update(&v.to_le_bytes()).update(key_id.as_bytes()).update(digest.as_bytes());
      match name {
        Some(s) => {
          h.update(&[1]).update_len_prefixed(s.as_bytes());
        }
        None => {
          h.update(&[0]);
        }
      }
      h.finalize()
    }
    fn sign_with(sk: &MlDsa65SecretKey, wasm: &[u8], plugin_name: Option<String>, det: bool) -> Result<Self, WasmHostError> {
      let (key_id, artifact_digest) = (sk.public_key().key_id(), blake3_hash(wasm));
      let p = Self::signing_payload(WASM_SIGNATURE_ENVELOPE_VERSION, &key_id, &artifact_digest, plugin_name.as_deref());
      let signature = sign_digest(sk, &p, WASM_SIGNATURE_CONTEXT, det).map_err(|e| WasmHostError::InvalidSignatureEnvelope { reason: e.to_string() })?;
      Ok(Self { version: WASM_SIGNATURE_ENVELOPE_VERSION, key_id, artifact_digest, plugin_name, signature })
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(sk: &MlDsa65SecretKey, wasm: &[u8], plugin_name: Option<String>) -> Result<Self, WasmHostError> {
      Self::sign_with(sk, wasm, plugin_name, false)
    }
    pub fn sign_deterministic(sk: &MlDsa65SecretKey, wasm: &[u8], plugin_name: Option<String>) -> Result<Self, WasmHostError> {
      Self::sign_with(sk, wasm, plugin_name, true)
    }
    pub fn to_postcard(&self) -> Result<Vec<u8>, WasmHostError> {
      encode_postcard(self).map_err(WasmHostError::Postcard)
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, WasmHostError> {
      decode_versioned_postcard(bytes, WASM_SIGNATURE_ENVELOPE_VERSION, |e: &Self| e.version, "signature envelope").map_err(|e| WasmHostError::InvalidSignatureEnvelope { reason: e.to_string() })
    }
    pub fn sidecar_path_for(wasm_path: &Path) -> PathBuf {
      sidecar_path_for(wasm_path, WASM_SIGNATURE_SIDECAR_EXT)
    }
  }

  impl WasmTrustStore {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn with_key(mut self, pk: MlDsa65PublicKey) -> Self {
      let _ = self.inner.insert(pk);
      self
    }
    pub fn extend_from(&mut self, other: Self) {
      self.inner.extend_from(other.inner);
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, WasmHostError> {
      TrustStore::from_postcard(bytes).map(|inner| Self { inner }).map_err(|e| WasmHostError::InvalidSignatureEnvelope { reason: e.to_string() })
    }
    pub const DEFAULT_MAX_TRUST_STORE_FILE_BYTES: usize = 64 * 1024;
    pub const DEFAULT_MAX_TRUST_STORE_DIR_FILES: usize = 256;

    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_from_path(path: &Path) -> Result<Self, WasmHostError> {
      let io = |p: &Path, source| WasmHostError::Io { path: p.to_path_buf(), source };
      let meta = std::fs::metadata(path).map_err(|e| io(path, e))?;
      if meta.is_file() {
        let bytes = super::read_regular_file_bounded_io(path, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?;
        return Self::from_postcard(&bytes);
      }
      if meta.is_dir() {
        let canon_dir = std::fs::canonicalize(path).map_err(|e| io(path, e))?;
        let cap_dir = cap_std::fs::Dir::open_ambient_dir(&canon_dir, cap_std::ambient_authority()).map_err(|e| io(path, e))?;
        let mut names = Vec::new();
        for (seen, entry) in cap_dir.entries().map_err(|e| io(path, e))?.enumerate() {
          if seen >= Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
            return Err(WasmHostError::InvalidSignatureEnvelope {
              reason: format!("trust key directory {} exceeds maximum entry limit ({})", path.display(), Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES),
            });
          }
          let entry = entry.map_err(|e| io(path, e))?;
          let name = entry.file_name();
          let p = path.join(&name);
          let ok = name.to_str().is_some_and(|n| {
            let l = n.to_ascii_lowercase();
            l.ends_with(".pk") || l.ends_with(".pub") || l.ends_with(".trust.postcard")
          });
          if !ok {
            continue;
          }
          let ft = entry.file_type().map_err(|e| io(&p, e))?;
          if ft.is_dir() {
            continue;
          }
          if ft.is_symlink() {
            return Err(io(&p, std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("trust key path {} must be a regular file, not a symlink", p.display()))));
          }
          names.push(name);
        }
        names.sort();
        let mut store = Self::new();
        for name in names {
          let p = path.join(&name);
          let bytes = super::read_regular_file_relative_bounded_io(&cap_dir, Path::new(&name), &p, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?;
          store.extend_from(Self::from_postcard(&bytes)?);
        }
        return Ok(store);
      }
      Err(WasmHostError::InvalidSignatureEnvelope { reason: format!("trust key path {} is neither a regular file nor a directory", path.display()) })
    }
    pub fn verify_envelope(&self, wasm: &[u8], env: &WasmSignatureEnvelope, expected_name: Option<&str>) -> Result<VerifiedWasmArtifact, WasmHostError> {
      self.verify_envelope_with_digest(blake3_hash(wasm), env, expected_name)
    }
    pub fn verify_envelope_with_digest(&self, actual: Blake3Hash, env: &WasmSignatureEnvelope, expected_name: Option<&str>) -> Result<VerifiedWasmArtifact, WasmHostError> {
      if env.version != WASM_SIGNATURE_ENVELOPE_VERSION {
        return Err(WasmHostError::InvalidSignatureEnvelope { reason: format!("unsupported signature envelope version {} (expected {WASM_SIGNATURE_ENVELOPE_VERSION})", env.version) });
      }
      if actual != env.artifact_digest {
        return Err(WasmHostError::DigestMismatch { expected: env.artifact_digest, actual });
      }
      let pk = self.get(&env.key_id).ok_or(WasmHostError::UntrustedKey { key_id: env.key_id })?;
      let payload = WasmSignatureEnvelope::signing_payload(env.version, &env.key_id, &env.artifact_digest, env.plugin_name.as_deref());
      if !pk.verify(payload.as_bytes(), &env.signature, WASM_SIGNATURE_CONTEXT) {
        return Err(WasmHostError::InvalidSignature { key_id: env.key_id });
      }
      if let Some(exp) = expected_name
        && env.plugin_name.as_deref() != Some(exp)
      {
        return Err(WasmHostError::PluginNameMismatch { expected: exp.to_owned(), actual: env.plugin_name.clone() });
      }
      Ok(VerifiedWasmArtifact { digest: actual, signer_key_id: Some(env.key_id) })
    }
  }

  #[derive(Serialize)]
  enum CanonicalConfigValue<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(u64),
    String(&'a str),
    Array(Vec<CanonicalConfigValue<'a>>),
    Object(BTreeMap<&'a str, CanonicalConfigValue<'a>>),
  }
  impl<'a> CanonicalConfigValue<'a> {
    fn from_value(v: &'a ConfigValue) -> Self {
      match v {
        ConfigValue::Null => Self::Null,
        ConfigValue::Bool(b) => Self::Bool(*b),
        ConfigValue::Int(i) => Self::Int(*i),
        ConfigValue::Float(f) => Self::Float(if *f == 0.0 {
          0.0f64.to_bits()
        } else if f.is_nan() {
          f64::NAN.to_bits()
        } else {
          f.to_bits()
        }),
        ConfigValue::String(s) => Self::String(s.as_str()),
        ConfigValue::Array(items) => Self::Array(items.iter().map(Self::from_value).collect()),
        ConfigValue::Object(obj) => Self::Object(obj.iter().map(|(k, v)| (k.as_str(), Self::from_value(v))).collect()),
      }
    }
  }

  #[derive(Serialize)]
  struct CanonicalConfigFieldSchema<'a> {
    field_type: WasmConfigFieldType,
    required: bool,
    secret: bool,
    default: Option<CanonicalConfigValue<'a>>,
  }

  #[derive(Serialize)]
  struct CanonicalConfigSchema<'a> {
    strict: bool,
    fields: BTreeMap<&'a str, CanonicalConfigFieldSchema<'a>>,
  }

  #[derive(Serialize)]
  struct CanonicalWasi<'a> {
    stdio_mode: WasmWasiStdioMode,
    allow_stdout: bool,
    allow_stderr: bool,
    allow_wall_clock: bool,
    allow_monotonic_clock: bool,
    max_stdio_line_bytes: Option<usize>,
    max_stdio_buffer_bytes: Option<usize>,
    env: BTreeMap<&'a str, &'a str>,
    args: &'a [String],
  }

  #[derive(Serialize)]
  struct CanonicalManifestPayload<'a> {
    key_id: &'a Blake3Hash,
    digest: &'a Blake3Hash,
    name: &'a str,
    inject: BTreeSet<&'a str>,
    allowed_events: BTreeSet<&'a str>,
    allowed_outbound_hosts: BTreeSet<&'a str>,
    allowed_env: BTreeSet<&'a str>,
    allowed_kv_stores: BTreeSet<&'a str>,
    allowed_variables: BTreeSet<&'a str>,
    allowed_provides: BTreeSet<&'a str>,
    fs_root: Option<&'a str>,
    profile: Option<WasmResourceProfile>,
    limits: Option<&'a WasmManifestLimits>,
    wasi: Option<CanonicalWasi<'a>>,
    config_schema: Option<CanonicalConfigSchema<'a>>,
  }

  pub fn manifest_signing_payload(key_id: &Blake3Hash, digest: &Blake3Hash, m: &WasmPluginManifest) -> Blake3Hash {
    fn sorted_set(s: &std::collections::HashSet<String>) -> BTreeSet<&str> {
      s.iter().map(String::as_str).collect()
    }
    let payload = CanonicalManifestPayload {
      key_id,
      digest,
      name: m.name.as_str(),
      inject: sorted_set(&m.inject),
      allowed_events: sorted_set(&m.allowed_events),
      allowed_outbound_hosts: sorted_set(&m.allowed_outbound_hosts),
      allowed_env: sorted_set(&m.allowed_env),
      allowed_kv_stores: sorted_set(&m.allowed_kv_stores),
      allowed_variables: sorted_set(&m.allowed_variables),
      allowed_provides: sorted_set(&m.allowed_provides),
      fs_root: m.fs_root.as_deref(),
      profile: m.profile,
      limits: m.limits.as_ref(),
      wasi: m.wasi.as_ref().map(|w| CanonicalWasi {
        stdio_mode: w.stdio_mode,
        allow_stdout: w.allow_stdout,
        allow_stderr: w.allow_stderr,
        allow_wall_clock: w.allow_wall_clock,
        allow_monotonic_clock: w.allow_monotonic_clock,
        max_stdio_line_bytes: w.max_stdio_line_bytes,
        max_stdio_buffer_bytes: w.max_stdio_buffer_bytes,
        env: w.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect(),
        args: w.args.as_slice(),
      }),
      config_schema: m.config_schema.as_ref().map(|s| CanonicalConfigSchema {
        strict: s.strict,
        fields: s
          .fields
          .iter()
          .map(|(k, f)| {
            (k.as_str(), CanonicalConfigFieldSchema { field_type: f.field_type, required: f.required, secret: f.secret, default: f.default.as_ref().map(CanonicalConfigValue::from_value) })
          })
          .collect(),
      }),
    };
    let encoded = encode_postcard(&payload).expect("canonical manifest payload serializes");
    let mut h = Blake3Hasher::new();
    h.update(MANIFEST_DOMAIN_V2).update(&encoded);
    h.finalize()
  }
  fn sign_manifest_with(sk: &MlDsa65SecretKey, wasm: &[u8], m: &WasmPluginManifest, det: bool) -> Result<WasmManifestSignature, WasmHostError> {
    let pk = sk.public_key();
    let p = manifest_signing_payload(&pk.key_id(), &blake3_hash(wasm), m);
    let sig = sign_digest(sk, &p, WASM_SIGNATURE_CONTEXT, det).map_err(|e| WasmHostError::InvalidSignatureEnvelope { reason: e.to_string() })?;
    Ok(WasmManifestSignature { algorithm: "ml-dsa-65".into(), public_key: pk.to_bytes().to_vec(), signature: sig.as_bytes().to_vec() })
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_manifest_ml_dsa_65_signature(sk: &MlDsa65SecretKey, wasm: &[u8], m: &WasmPluginManifest) -> Result<WasmManifestSignature, WasmHostError> {
    sign_manifest_with(sk, wasm, m, false)
  }
  pub fn sign_manifest_ml_dsa_65_signature_deterministic(sk: &MlDsa65SecretKey, wasm: &[u8], m: &WasmPluginManifest) -> Result<WasmManifestSignature, WasmHostError> {
    sign_manifest_with(sk, wasm, m, true)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn ml_dsa_65_signature_verifier(store: Arc<WasmTrustStore>) -> crate::loader::WasmSignatureVerifier {
    Arc::new(move |w, m, s| verify_manifest_ml_dsa_65_signature(w, m, s, Some(&store)))
  }
  pub fn verify_manifest_ml_dsa_65_signature(wasm: &[u8], m: &WasmPluginManifest, s: &WasmManifestSignature, store: Option<&WasmTrustStore>) -> Result<(), String> {
    verify_manifest_ml_dsa_65_signature_with_digest(blake3_hash(wasm), m, s, store).map(|_| ())
  }
  pub fn verify_manifest_ml_dsa_65_signature_with_digest(digest: Blake3Hash, m: &WasmPluginManifest, ms: &WasmManifestSignature, store: Option<&WasmTrustStore>) -> Result<Blake3Hash, String> {
    if !ms.algorithm.eq_ignore_ascii_case("ml-dsa-65") {
      return Err(format!("unsupported signature algorithm {:?} (expected \"ml-dsa-65\")", ms.algorithm));
    }
    let pk = MlDsa65PublicKey::try_from_slice(&ms.public_key).map_err(|e| format!("invalid ML-DSA-65 public key: {e}"))?;
    let key_id = pk.key_id();
    if let Some(s) = store
      && !s.contains(&key_id)
    {
      return Err(format!("untrusted ML-DSA-65 signing key {key_id}"));
    }
    let sig = MlDsa65Signature::try_from_slice(&ms.signature).map_err(|e| format!("invalid ML-DSA-65 signature: {e}"))?;
    let payload = manifest_signing_payload(&key_id, &digest, m);
    if pk.verify(payload.as_bytes(), &sig, WASM_SIGNATURE_CONTEXT) {
      return Ok(key_id);
    }
    Err(format!("ML-DSA-65 signature verification failed for key {key_id}"))
  }
  pub fn blake3_hex(data: &[u8]) -> String {
    blake3_hash(data).to_hex()
  }
}

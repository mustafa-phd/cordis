macro_rules! set_builders {
  ($($fn:ident => $f:ident),+ $(,)?) => {
    $(pub fn $fn(mut self, items: impl IntoIterator<Item = impl Into<String>>) -> Self { self.$f.extend(items.into_iter().map(Into::into)); self })+
  };
  (insert $($fn:ident($arg:ident) => $f:ident),+ $(,)?) => {
    $(pub fn $fn(mut self, $arg: impl Into<String>) -> Self { self.$f.insert($arg.into()); self })+
  };
  (push $($fn:ident($arg:ident: $ty:ty) => $f:ident($val:expr)),+ $(,)?) => {
    $(pub fn $fn(mut self, $arg: $ty) -> Self { self.$f.push($val); self })+
  };
}

mod schema;
mod wasi_policy;

pub use schema::decl_wasm_manifest_schema;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use wasi_policy::{SocketAddrRule, normalize_dns_host_entry};
pub use wasi_policy::{WasmWasiClampLimits, WasmWasiPolicy, WasmWasiPreopenDir, WasmWasiPreopenMode, WasmWasiStdioMode};

use crate::{abi::is_reserved_service_name, error::WasmHostError, limits::WasmResourceProfile};
pub use cordis_integrity::constant_time_eq_32;
use cordis_spec::ConfigValue;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const WASM_MANIFEST_SIDECAR_EXT: &str = "postcard";
pub const DEFAULT_MAX_SIDECAR_MANIFEST_BYTES: usize = 64 * 1024;

fn inv(msg: impl Into<String>) -> WasmHostError {
  WasmHostError::InvalidManifest(msg.into())
}

#[inline]
fn is_blank(s: &str) -> bool {
  s.is_empty() || (!s.as_bytes()[0].is_ascii_graphic() && s.trim().is_empty())
}

pub use crate::wire::config::ConfigFieldType as WasmConfigFieldType;
pub type WasmConfigFieldSchema = crate::wire::config::ConfigFieldSchema<ConfigValue>;
pub type WasmConfigSchema = crate::wire::config::ConfigSchema<ConfigValue>;

impl WasmConfigFieldSchema {
  fn has_non_null_default(&self) -> bool {
    self.default.as_ref().is_some_and(|v| !matches!(v, ConfigValue::Null))
  }
}

impl WasmConfigSchema {
  pub fn validate(&self) -> Result<(), WasmHostError> {
    for (field, spec) in &self.fields {
      if is_blank(field) {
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
    let entries = match config {
      None | Some(ConfigValue::Null) => None,
      Some(ConfigValue::Object(es)) => Some(es),
      Some(o) => return Err(inv(format!("wasm plugin `{plugin}`: config must be an object when `config_schema` is declared, got {}", o.kind()))),
    };
    for (f, s) in &self.fields {
      if s.required && !s.has_non_null_default() && entries.is_none_or(|es| matches!(es.get(f), None | Some(ConfigValue::Null))) {
        return Err(inv(format!("wasm plugin `{plugin}`: missing required config field `{f}` (expected {})", s.field_type.as_str())));
      }
    }
    if let Some(es) = entries {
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
    }
    Ok(())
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
  pub max_slot_providers_per_plugin: Option<usize>,
  pub max_template_helpers_per_plugin: Option<usize>,
  pub max_active_timers: Option<usize>,
  pub min_timer_interval_ms: Option<u64>,
  pub event_queue_capacity: Option<usize>,
  pub max_table_elements: Option<u32>,
  pub max_instances: Option<usize>,
  pub max_tables: Option<usize>,
  pub max_memories: Option<usize>,
  pub init_fuel: Option<u64>,
  pub initial_fuel: Option<u64>,
  pub dispose_fuel: Option<u64>,
  pub epoch_deadline: Option<u64>,
  pub max_invocations_per_instance: Option<u64>,
  pub max_idle_memory_bytes: Option<usize>,
  pub idle_ttl_ms: Option<u64>,
}

impl WasmManifestLimits {
  pub fn validate(&self) -> Result<(), WasmHostError> {
    macro_rules! nz {
      ($($f:ident),+ $(,)?) => { $(if self.$f == Some(0) { return Err(inv(concat!("limits.", stringify!($f), " must be greater than 0"))); })+ };
    }
    nz!(
      max_memory_bytes, max_payload_bytes, max_stdio_line_bytes, max_stdio_buffer_bytes, max_head_hooks_per_plugin, max_slot_providers_per_plugin, max_template_helpers_per_plugin,
      event_queue_capacity, max_table_elements, max_instances, max_tables, max_memories, init_fuel, initial_fuel, dispose_fuel, epoch_deadline, max_invocations_per_instance, max_idle_memory_bytes,
      idle_ttl_ms
    );
    if let (Some(a), Some(b)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
      && a > b
    {
      return Err(inv("limits.max_stdio_line_bytes cannot exceed limits.max_stdio_buffer_bytes"));
    }
    Ok(())
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmManifestDependency {
  pub name: String,
  pub path: String,
  pub expected_blake3: Option<String>,
}

impl WasmManifestDependency {
  pub fn new(name: impl Into<String>, path: impl Into<String>) -> Self {
    Self { name: name.into(), path: path.into(), expected_blake3: None }
  }
  opt_builders! {
    with_expected_blake3(s: impl Into<String>) => expected_blake3 = Some(s.into());
  }
  pub fn validate(&self) -> Result<(), WasmHostError> {
    if is_blank(&self.name) {
      return Err(inv("manifest dependency name cannot be empty"));
    }
    if is_blank(&self.path) {
      return Err(inv("manifest dependency path cannot be empty"));
    }
    if let Some(ref h) = self.expected_blake3 {
      parse_blake3_hex(h)?;
    }
    Ok(())
  }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmPluginManifest {
  pub name: String,
  pub inject: HashSet<String>,
  pub allowed_events: HashSet<String>,
  pub allowed_outbound_hosts: HashSet<String>,
  pub allowed_env: HashSet<String>,
  pub allowed_kv_stores: HashSet<String>,
  pub allowed_variables: HashSet<String>,
  pub allowed_provides: HashSet<String>,
  pub allowed_blob_containers: HashSet<String>,
  pub allowed_messaging_topics: HashSet<String>,
  pub allowed_sql_databases: HashSet<String>,
  pub allowed_secrets: HashSet<String>,
  pub allowed_secret_reveals: HashSet<String>,
  #[serde(default)]
  pub dependencies: Vec<WasmManifestDependency>,
  pub fs_root: Option<String>,
  pub profile: Option<WasmResourceProfile>,
  pub limits: Option<WasmManifestLimits>,
  pub wasi: Option<WasmWasiPolicy>,
  pub config_schema: Option<WasmConfigSchema>,
  pub expected_blake3: Option<String>,
  pub signature: Option<signature::WasmSignedEnvelope>,
}

impl WasmPluginManifest {
  pub fn new(name: impl Into<String>) -> Self {
    Self { name: name.into(), ..Self::default() }
  }
  pub fn has_policy_overrides(&self) -> bool {
    [
      &self.inject, &self.allowed_events, &self.allowed_outbound_hosts, &self.allowed_env, &self.allowed_kv_stores, &self.allowed_variables, &self.allowed_provides, &self.allowed_blob_containers,
      &self.allowed_messaging_topics, &self.allowed_sql_databases, &self.allowed_secrets, &self.allowed_secret_reveals,
    ]
    .iter()
    .any(|s| !s.is_empty())
      || !self.dependencies.is_empty()
      || self.fs_root.is_some()
      || self.profile.is_some()
      || self.limits.is_some()
      || self.wasi.is_some()
      || self.config_schema.is_some()
  }
  set_builders!(
    with_inject => inject,
    with_allowed_events => allowed_events,
    with_allowed_outbound_hosts => allowed_outbound_hosts,
    with_allowed_env => allowed_env,
    with_allowed_kv_stores => allowed_kv_stores,
    with_allowed_variables => allowed_variables,
    with_allowed_provides => allowed_provides,
    with_allowed_blob_containers => allowed_blob_containers,
    with_allowed_messaging_topics => allowed_messaging_topics,
    with_allowed_sql_databases => allowed_sql_databases,
    with_allowed_secrets => allowed_secrets,
    with_allowed_secret_reveals => allowed_secret_reveals,
  );
  opt_builders! {
    with_fs_root(r: impl Into<String>) => fs_root = Some(r.into());
    with_profile(p: WasmResourceProfile) => profile = Some(p);
    with_limits(l: WasmManifestLimits) => limits = Some(l);
    with_wasi(w: WasmWasiPolicy) => wasi = Some(w);
    with_config_schema(s: WasmConfigSchema) => config_schema = Some(s);
    with_expected_blake3(s: impl Into<String>) => expected_blake3 = Some(s.into());
    with_signature(s: signature::WasmSignedEnvelope) => signature = Some(s);
  }
  pub fn with_dependency(mut self, dep: WasmManifestDependency) -> Self {
    self.dependencies.push(dep);
    self
  }
  pub fn with_dependencies(mut self, deps: impl IntoIterator<Item = WasmManifestDependency>) -> Self {
    self.dependencies.extend(deps);
    self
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
      (&self.allowed_blob_containers, "manifest allowed_blob_containers name cannot be empty"),
      (&self.allowed_messaging_topics, "manifest allowed_messaging_topics topic cannot be empty"),
      (&self.allowed_sql_databases, "manifest allowed_sql_databases name cannot be empty"),
      (&self.allowed_secrets, "manifest allowed_secrets key cannot be empty"),
      (&self.allowed_secret_reveals, "manifest allowed_secret_reveals key cannot be empty"),
    ] {
      if set.iter().any(|s| is_blank(s)) {
        return Err(inv(msg));
      }
    }
    if self.allowed_messaging_topics.len() > crate::topic_trie::DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS {
      return Err(inv(format!("manifest allowed_messaging_topics count {} exceeds maximum ({})", self.allowed_messaging_topics.len(), crate::topic_trie::DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS)));
    }
    for topic in &self.allowed_messaging_topics {
      crate::topic_trie::validate_messaging_topic_pattern(topic).map_err(|e| inv(format!("manifest allowed_messaging_topics: {e}")))?;
    }
    for db in &self.allowed_sql_databases {
      crate::wire::cloud::validate_sql_database_name(db).map_err(|e| inv(format!("manifest allowed_sql_databases: {e}")))?;
    }
    for svc in &self.allowed_provides {
      if is_reserved_service_name(svc) {
        return Err(inv(format!("manifest allowed_provides cannot include reserved host service {svc:?}")));
      }
    }
    for dep in &self.dependencies {
      dep.validate()?;
    }
    if self.fs_root.as_deref().is_some_and(is_blank) {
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
    if let Some(ref h) = self.expected_blake3 {
      parse_blake3_hex(h)?;
    }
    if let Some(ref s) = self.signature
      && s.version != signature::WASM_SIGNATURE_ENVELOPE_VERSION
    {
      return Err(inv(format!("unsupported signature envelope version {} (expected {})", s.version, signature::WASM_SIGNATURE_ENVELOPE_VERSION)));
    }
    Ok(())
  }
}

pub fn parse_blake3_hex(hex: &str) -> Result<cordis_integrity::Blake3Hash, WasmHostError> {
  let t = hex.trim();
  cordis_integrity::Blake3Hash::from_hex(t.strip_prefix("blake3:").unwrap_or(t)).map_err(|e| inv(format!("invalid expected_blake3: {e}")))
}

#[cfg(not(target_arch = "wasm32"))]
pub mod sidecar_io;
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub use sidecar_io::{ConfinedWasmBundle, ConfinedWasmSidecars, read_confined_wasm_bundle, read_confined_wasm_bundle_if_signed, read_confined_wasm_sidecars, read_confined_wasm_sig_bundle_if_signed};
#[cfg(not(target_arch = "wasm32"))]
pub use sidecar_io::{
  decode_and_validate_sidecar, find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, load_wasm_sidecar_manifest_confined, read_regular_file_bounded_io, read_regular_file_relative_bounded_io,
};
pub mod signature;

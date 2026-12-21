use crate::error::WasmHostError;
use cordis_core::Inject;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Supported scalar/structural types in a declarative [`WasmConfigSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WasmConfigFieldType {
    String,
    Int,
    Float,
    Number,
    Bool,
    Array,
    Object,
    Any,
}

impl WasmConfigFieldType {
    /// Parses a schema type name (case-insensitive).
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

    /// Returns the canonical lowercase name of this field type.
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

/// Per-field type and requirement specification inside [`WasmConfigSchema`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmConfigFieldSchema {
    /// Expected configuration value type.
    #[serde(rename = "type")]
    pub field_type: WasmConfigFieldType,
    /// Whether this field must be present and non-null.
    #[serde(default)]
    pub required: bool,
}

impl WasmConfigFieldSchema {
    /// Creates an optional field schema of the given type.
    pub const fn optional(field_type: WasmConfigFieldType) -> Self {
        Self {
            field_type,
            required: false,
        }
    }

    /// Creates a required field schema of the given type.
    pub const fn required(field_type: WasmConfigFieldType) -> Self {
        Self {
            field_type,
            required: true,
        }
    }
}

/// Declarative typed schema validated against a plugin's configuration before
/// `postcard` encoding and before plugin instantiation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmConfigSchema {
    /// Expected configuration fields keyed by name for O(1) lookup.
    #[serde(default)]
    pub fields: HashMap<String, WasmConfigFieldSchema>,
    /// When `true`, reject unknown configuration keys not declared in `fields`.
    #[serde(default)]
    pub strict: bool,
}

impl WasmConfigSchema {
    /// Creates an empty, non-strict [`WasmConfigSchema`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a field schema definition.
    pub fn with_field(
        mut self,
        name: impl Into<String>,
        field_type: WasmConfigFieldType,
        required: bool,
    ) -> Self {
        self.fields.insert(
            name.into(),
            WasmConfigFieldSchema {
                field_type,
                required,
            },
        );
        self
    }

    /// Enables or disables strict mode (rejecting undeclared config fields).
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Validates that all field names in the schema are non-empty.
    pub fn validate(&self) -> Result<(), WasmHostError> {
        for key in self.fields.keys() {
            if key.trim().is_empty() {
                return Err(WasmHostError::InvalidManifest(
                    "config_schema field name cannot be empty".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Optional per-plugin resource limit overrides declared in [`WasmPluginManifest`].
///
/// Every specified field is validated to be non-zero/in-range and clamped against
/// the host loader's [`crate::WasmResourceLimits`] ceilings so a plugin manifest
/// can tighten limits but can never exceed host maximums.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmManifestLimits {
    #[serde(default)]
    pub max_memory_bytes: Option<usize>,
    #[serde(default)]
    pub max_payload_bytes: Option<usize>,
    #[serde(default)]
    pub max_subscriptions: Option<usize>,
    #[serde(default)]
    pub max_event_hops: Option<u8>,
    #[serde(default)]
    pub max_routes_per_plugin: Option<usize>,
    #[serde(default)]
    pub max_head_hooks_per_plugin: Option<usize>,
    #[serde(default)]
    pub max_active_timers: Option<usize>,
    #[serde(default)]
    pub min_timer_interval_ms: Option<u64>,
    #[serde(default)]
    pub event_queue_capacity: Option<usize>,
    #[serde(default)]
    pub max_concurrent_instances: Option<usize>,
    #[serde(default)]
    pub max_table_elements: Option<u32>,
    #[serde(default)]
    pub max_instances: Option<usize>,
    #[serde(default)]
    pub max_tables: Option<usize>,
    #[serde(default)]
    pub max_memories: Option<usize>,
    #[serde(default)]
    pub initial_fuel: Option<u64>,
    #[serde(default)]
    pub dispose_fuel: Option<u64>,
    #[serde(default)]
    pub epoch_deadline: Option<u64>,
}

impl WasmManifestLimits {
    /// Validates that all specified resource limits are in valid non-zero ranges.
    pub fn validate(&self) -> Result<(), WasmHostError> {
        if self.max_memory_bytes == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_memory_bytes must be greater than 0".to_owned(),
            ));
        }
        if self.max_payload_bytes == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_payload_bytes must be greater than 0".to_owned(),
            ));
        }
        if self.max_head_hooks_per_plugin == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_head_hooks_per_plugin must be greater than 0".to_owned(),
            ));
        }
        if self.event_queue_capacity == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.event_queue_capacity must be greater than 0".to_owned(),
            ));
        }
        if self.max_concurrent_instances == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_concurrent_instances must be greater than 0".to_owned(),
            ));
        }
        if self.max_table_elements == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_table_elements must be greater than 0".to_owned(),
            ));
        }
        if self.max_instances == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_instances must be greater than 0".to_owned(),
            ));
        }
        if self.max_tables == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_tables must be greater than 0".to_owned(),
            ));
        }
        if self.max_memories == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_memories must be greater than 0".to_owned(),
            ));
        }
        if self.initial_fuel == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.initial_fuel must be greater than 0".to_owned(),
            ));
        }
        if self.dispose_fuel == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.dispose_fuel must be greater than 0".to_owned(),
            ));
        }
        if self.epoch_deadline == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.epoch_deadline must be greater than 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Optional post-quantum signature metadata (e.g., ML-DSA-65) pinning a `.wasm` binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmManifestSignature {
    /// Signature algorithm identifier (e.g., `"ml-dsa-65"`).
    pub algorithm: String,
    /// Public key bytes used to verify `signature`.
    pub public_key: Vec<u8>,
    /// Detached signature bytes computed over the `.wasm` binary.
    pub signature: Vec<u8>,
}

impl WasmManifestSignature {
    /// Validates that signature metadata fields are non-empty.
    pub fn validate(&self) -> Result<(), WasmHostError> {
        if self.algorithm.trim().is_empty() {
            return Err(WasmHostError::InvalidManifest(
                "signature.algorithm cannot be empty".to_owned(),
            ));
        }
        if self.public_key.is_empty() {
            return Err(WasmHostError::InvalidManifest(
                "signature.public_key cannot be empty".to_owned(),
            ));
        }
        if self.signature.is_empty() {
            return Err(WasmHostError::InvalidManifest(
                "signature.signature cannot be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Host-enforced, per-plugin capability, resource, config schema, and integrity manifest.
///
/// Bound individually to each plugin's `WasmStoreState` so sibling plugins remain
/// strictly isolated to their own declared capabilities and limits across initial load
/// and every `--watch` hot reload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginManifest {
    /// Logical plugin name.
    #[serde(default)]
    pub name: String,
    /// Host service names declared in `Inject` (O(1) exact lookup).
    #[serde(default)]
    pub inject: HashSet<String>,
    /// Permitted event topics for `events::emit` and `events::subscribe`.
    /// Deny-by-default when empty (O(1) exact lookup, zero regex).
    #[serde(default)]
    pub allowed_events: HashSet<String>,
    /// Permitted outbound HTTP host patterns (e.g. `"https://api.example.com"`, `"*.example.com:443"`).
    /// Deny-by-default when empty (compiled to O(1) exact `HashSet` + zero-regex reverse-label suffix trie).
    #[serde(default)]
    pub allowed_outbound_hosts: HashSet<String>,
    /// Permitted environment variable names for `SERVICE_ENV` (intersected with host allowlist).
    /// Deny-by-default when empty (O(1) exact lookup).
    #[serde(default)]
    pub allowed_env: HashSet<String>,
    /// Permitted KV store names for `SERVICE_KV`.
    /// Deny-by-default when empty (O(1) exact lookup).
    #[serde(default)]
    pub allowed_kv_stores: HashSet<String>,
    /// Permitted runtime variable keys for `SERVICE_VARIABLES`.
    /// Deny-by-default when empty (O(1) exact lookup).
    #[serde(default)]
    pub allowed_variables: HashSet<String>,
    /// Optional relative filesystem root confined inside the loader's workspace `WasmFsScope`.
    #[serde(default)]
    pub fs_root: Option<String>,
    /// Optional per-plugin resource limit overrides (clamped against loader ceilings).
    #[serde(default)]
    pub limits: Option<WasmManifestLimits>,
    /// Optional typed configuration schema validated before `postcard` encoding and instantiation.
    #[serde(default)]
    pub config_schema: Option<WasmConfigSchema>,
    /// Optional expected SHA-256 hex digest (64 hex characters) of the `.wasm` binary.
    #[serde(default)]
    pub expected_sha256: Option<String>,
    /// Optional expected BLAKE3 hex digest (64 hex characters) of the `.wasm` binary.
    #[serde(default)]
    pub expected_blake3: Option<String>,
    /// Optional post-quantum signature metadata verified before compiling or reloading.
    #[serde(default)]
    pub signature: Option<WasmManifestSignature>,
}

impl WasmPluginManifest {
    /// Creates a new least-privilege [`WasmPluginManifest`] with empty `inject` and
    /// deny-by-default `allowed_events`.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    /// Declares required host service capabilities in `inject`.
    pub fn with_inject<I, S>(mut self, services: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.inject.extend(services.into_iter().map(Into::into));
        self
    }

    /// Grants exact-match event capabilities in `allowed_events`.
    pub fn with_allowed_events<I, S>(mut self, topics: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_events
            .extend(topics.into_iter().map(Into::into));
        self
    }

    /// Grants outbound HTTP host patterns in `allowed_outbound_hosts`.
    pub fn with_allowed_outbound_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_outbound_hosts
            .extend(hosts.into_iter().map(Into::into));
        self
    }

    /// Grants environment variable keys in `allowed_env`.
    pub fn with_allowed_env<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_env.extend(keys.into_iter().map(Into::into));
        self
    }

    /// Grants KV store names in `allowed_kv_stores`.
    pub fn with_allowed_kv_stores<I, S>(mut self, stores: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_kv_stores
            .extend(stores.into_iter().map(Into::into));
        self
    }

    /// Grants scoped runtime variable keys in `allowed_variables`.
    pub fn with_allowed_variables<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_variables
            .extend(keys.into_iter().map(Into::into));
        self
    }

    /// Sets an optional per-plugin `fs_root` confined inside the loader workspace `WasmFsScope`.
    pub fn with_fs_root(mut self, fs_root: impl Into<String>) -> Self {
        self.fs_root = Some(fs_root.into());
        self
    }

    /// Sets optional per-plugin resource limit overrides.
    pub fn with_limits(mut self, limits: WasmManifestLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    /// Sets an optional typed configuration schema.
    pub fn with_config_schema(mut self, schema: WasmConfigSchema) -> Self {
        self.config_schema = Some(schema);
        self
    }

    /// Pins the expected SHA-256 hex digest of the `.wasm` binary.
    pub fn with_expected_sha256(mut self, sha256: impl Into<String>) -> Self {
        self.expected_sha256 = Some(sha256.into());
        self
    }

    /// Pins the expected BLAKE3 hex digest of the `.wasm` binary.
    pub fn with_expected_blake3(mut self, blake3: impl Into<String>) -> Self {
        self.expected_blake3 = Some(blake3.into());
        self
    }

    /// Pins a post-quantum detached signature over the `.wasm` binary.
    pub fn with_signature(mut self, signature: WasmManifestSignature) -> Self {
        self.signature = Some(signature);
        self
    }

    /// Converts declared `inject` service names into a `cordis-core` [`Inject`] set.
    pub fn to_inject(&self) -> Inject {
        Inject::from_names(self.inject.iter().cloned())
    }

    /// Validates all fields of this manifest before any plugin is compiled or instantiated.
    pub fn validate(&self) -> Result<(), WasmHostError> {
        for service in &self.inject {
            if service.trim().is_empty() {
                return Err(WasmHostError::InvalidManifest(
                    "manifest inject service name cannot be empty".to_owned(),
                ));
            }
        }
        for topic in &self.allowed_events {
            if topic.trim().is_empty() {
                return Err(WasmHostError::InvalidManifest(
                    "manifest allowed_events topic cannot be empty".to_owned(),
                ));
            }
        }
        for host in &self.allowed_outbound_hosts {
            if host.trim().is_empty() {
                return Err(WasmHostError::InvalidManifest(
                    "manifest allowed_outbound_hosts entry cannot be empty".to_owned(),
                ));
            }
        }
        for key in &self.allowed_env {
            if key.trim().is_empty() {
                return Err(WasmHostError::InvalidManifest(
                    "manifest allowed_env key cannot be empty".to_owned(),
                ));
            }
        }
        for store in &self.allowed_kv_stores {
            if store.trim().is_empty() {
                return Err(WasmHostError::InvalidManifest(
                    "manifest allowed_kv_stores name cannot be empty".to_owned(),
                ));
            }
        }
        for key in &self.allowed_variables {
            if key.trim().is_empty() {
                return Err(WasmHostError::InvalidManifest(
                    "manifest allowed_variables key cannot be empty".to_owned(),
                ));
            }
        }
        if let Some(ref fs_root) = self.fs_root
            && fs_root.trim().is_empty()
        {
            return Err(WasmHostError::InvalidManifest(
                "manifest fs_root cannot be empty".to_owned(),
            ));
        }
        if let Some(ref limits) = self.limits {
            limits.validate()?;
        }
        if let Some(ref schema) = self.config_schema {
            schema.validate()?;
        }
        if let Some(ref sha256) = self.expected_sha256 {
            parse_sha256_hex(sha256)?;
        }
        if let Some(ref blake3) = self.expected_blake3 {
            parse_blake3_hex(blake3)?;
        }
        if let Some(ref sig) = self.signature {
            sig.validate()?;
        }
        Ok(())
    }
}

/// Parses a 64-character hexadecimal BLAKE3 digest string into a [`cordis_core::integrity::Blake3Hash`].
pub fn parse_blake3_hex(hex: &str) -> Result<cordis_core::integrity::Blake3Hash, WasmHostError> {
    let trimmed = hex.trim();
    let trimmed = trimmed.strip_prefix("blake3:").unwrap_or(trimmed);
    cordis_core::integrity::Blake3Hash::from_hex(trimmed)
        .map_err(|err| WasmHostError::InvalidManifest(format!("invalid expected_blake3: {err}")))
}

/// Parses a 64-character hexadecimal SHA-256 digest string into 32 raw bytes.
pub fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], WasmHostError> {
    let trimmed = hex.trim();
    let trimmed = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if trimmed.len() != 64 {
        return Err(WasmHostError::InvalidManifest(format!(
            "expected_sha256 must be 64 hex characters, got {}",
            trimmed.len()
        )));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[i * 2]).ok_or_else(|| {
            WasmHostError::InvalidManifest(format!("expected_sha256 contains non-hex char: {hex}"))
        })?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| {
            WasmHostError::InvalidManifest(format!("expected_sha256 contains non-hex char: {hex}"))
        })?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// Formats a 32-byte SHA-256 digest as a 64-character lowercase hexadecimal string.
pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time 32-byte digest comparison.
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Decodes a hexadecimal string into raw bytes (used for signature/key hex fields).
pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, WasmHostError> {
    let trimmed = hex.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(WasmHostError::InvalidManifest(
            "hex byte field must be a non-empty even-length hex string".to_owned(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = decode_hex_nibble(hi_b).ok_or_else(|| {
            WasmHostError::InvalidManifest("hex byte field contains non-hex character".to_owned())
        })?;
        let lo = decode_hex_nibble(lo_b).ok_or_else(|| {
            WasmHostError::InvalidManifest("hex byte field contains non-hex character".to_owned())
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

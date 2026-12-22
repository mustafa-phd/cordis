use crate::abi::{WasmConfigEntry, WasmConfigValue, decode_postcard};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::limits::WasmResourceProfile;
use cordis_core::Inject;
use cordis_spec::ConfigValue;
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

    /// Validates an optional [`ConfigValue`] against this schema, enforcing required fields,
    /// field types, and `strict` mode without regex.
    pub fn validate_config_value(
        &self,
        plugin_name: &str,
        config: Option<&ConfigValue>,
    ) -> Result<(), WasmHostError> {
        let unwrapped = config.map(unwrap_raw_config_value);
        match unwrapped {
            None | Some(ConfigValue::Null) => {
                for (field, spec) in &self.fields {
                    if spec.required {
                        return Err(WasmHostError::InvalidManifest(format!(
                            "wasm plugin `{plugin_name}`: missing required config field `{field}` (expected {})",
                            spec.field_type.as_str()
                        )));
                    }
                }
                Ok(())
            }
            Some(ConfigValue::Object(entries)) => {
                for (field, spec) in &self.fields {
                    if spec.required {
                        match entries.get(field).map(unwrap_raw_config_value) {
                            None | Some(ConfigValue::Null) => {
                                return Err(WasmHostError::InvalidManifest(format!(
                                    "wasm plugin `{plugin_name}`: missing required config field `{field}` (expected {})",
                                    spec.field_type.as_str()
                                )));
                            }
                            Some(_) => {}
                        }
                    }
                }
                for (key, val) in entries.as_slice() {
                    let val = unwrap_raw_config_value(val);
                    if let Some(spec) = self.fields.get(key) {
                        if matches!(val, ConfigValue::Null) {
                            if spec.required {
                                return Err(WasmHostError::InvalidManifest(format!(
                                    "wasm plugin `{plugin_name}`: required config field `{key}` cannot be null"
                                )));
                            }
                            continue;
                        }
                        if !matches_config_value_type(val, spec.field_type) {
                            return Err(WasmHostError::InvalidManifest(format!(
                                "wasm plugin `{plugin_name}`: config field `{key}` expected {}, got {}",
                                spec.field_type.as_str(),
                                val.kind()
                            )));
                        }
                    } else if self.strict {
                        return Err(WasmHostError::InvalidManifest(format!(
                            "wasm plugin `{plugin_name}`: unknown config field `{key}` rejected by strict config_schema"
                        )));
                    }
                }
                Ok(())
            }
            Some(other) => Err(WasmHostError::InvalidManifest(format!(
                "wasm plugin `{plugin_name}`: config must be an object when `config_schema` is declared, got {}",
                other.kind()
            ))),
        }
    }

    /// Decodes non-empty `postcard` configuration bytes as [`ConfigValue`] and validates them
    /// against this schema, returning a contextualized [`WasmHostError`] on failure.
    ///
    /// Empty `config_bytes` pass when no fields are required and fail when any field is required.
    pub fn validate_postcard_config(
        &self,
        plugin_name: &str,
        config_bytes: &[u8],
    ) -> Result<(), WasmHostError> {
        let context = || WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init);
        if config_bytes.is_empty() {
            return self
                .validate_config_value(plugin_name, None)
                .map_err(|err| err.with_context(context()));
        }
        let value: ConfigValue =
            decode_postcard(config_bytes).map_err(|err| err.with_context(context()))?;
        self.validate_config_value(plugin_name, Some(&value))
            .map_err(|err| err.with_context(context()))
    }

    /// Validates typed `0.2.0` [`WasmConfigEntry`] items against this schema with O(1) field
    /// lookup, returning a contextualized [`WasmHostError`] on failure.
    pub fn validate_config_entries(
        &self,
        plugin_name: &str,
        entries: &[WasmConfigEntry],
    ) -> Result<(), WasmHostError> {
        let context = || WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init);
        if entries.is_empty() {
            return self
                .validate_config_value(plugin_name, None)
                .map_err(|err| err.with_context(context()));
        }
        if entries.len() == 1 && entries[0].key.is_empty() {
            if matches!(entries[0].value, WasmConfigValue::Null) {
                return self
                    .validate_config_value(plugin_name, None)
                    .map_err(|err| err.with_context(context()));
            }
            return Err(WasmHostError::InvalidManifest(format!(
                "wasm plugin `{plugin_name}`: config must be an object when `config_schema` is declared, got {}",
                wasm_config_value_kind(&entries[0].value)
            ))
            .with_context(context()));
        }

        let mut by_key: HashMap<&str, &WasmConfigValue> = HashMap::with_capacity(entries.len());
        for entry in entries {
            if entry.key.is_empty() {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasm plugin `{plugin_name}`: config must be an object when `config_schema` is declared, got {}",
                    wasm_config_value_kind(&entry.value)
                ))
                .with_context(context()));
            }
            if by_key.insert(entry.key.as_str(), &entry.value).is_some() {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasm plugin `{plugin_name}`: duplicate config field `{}`",
                    entry.key
                ))
                .with_context(context()));
            }
        }

        for (field, spec) in &self.fields {
            if spec.required {
                match by_key.get(field.as_str()) {
                    None | Some(WasmConfigValue::Null) => {
                        return Err(WasmHostError::InvalidManifest(format!(
                            "wasm plugin `{plugin_name}`: missing required config field `{field}` (expected {})",
                            spec.field_type.as_str()
                        ))
                        .with_context(context()));
                    }
                    Some(_) => {}
                }
            }
        }

        for entry in entries {
            if let Some(spec) = self.fields.get(&entry.key) {
                if matches!(entry.value, WasmConfigValue::Null) {
                    if spec.required {
                        return Err(WasmHostError::InvalidManifest(format!(
                            "wasm plugin `{plugin_name}`: required config field `{}` cannot be null",
                            entry.key
                        ))
                        .with_context(context()));
                    }
                    continue;
                }
                if !matches_wasm_config_value_type(&entry.value, spec.field_type) {
                    return Err(WasmHostError::InvalidManifest(format!(
                        "wasm plugin `{plugin_name}`: config field `{}` expected {}, got {}",
                        entry.key,
                        spec.field_type.as_str(),
                        wasm_config_value_kind(&entry.value)
                    ))
                    .with_context(context()));
                }
            } else if self.strict {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasm plugin `{plugin_name}`: unknown config field `{}` rejected by strict config_schema",
                    entry.key
                ))
                .with_context(context()));
            }
        }
        Ok(())
    }
}

fn wasm_config_value_kind(value: &WasmConfigValue) -> &'static str {
    match value {
        WasmConfigValue::Null => "null",
        WasmConfigValue::Bool(_) => "bool",
        WasmConfigValue::Int(_) => "int",
        WasmConfigValue::Float(_) => "float",
        WasmConfigValue::String(_) => "string",
        WasmConfigValue::Array(_) => "array",
        WasmConfigValue::Object(_) => "object",
    }
}

fn matches_wasm_config_value_type(value: &WasmConfigValue, expected: WasmConfigFieldType) -> bool {
    match expected {
        WasmConfigFieldType::String => matches!(value, WasmConfigValue::String(_)),
        WasmConfigFieldType::Int => matches!(value, WasmConfigValue::Int(_)),
        WasmConfigFieldType::Float => {
            matches!(value, WasmConfigValue::Float(_) | WasmConfigValue::Int(_))
        }
        WasmConfigFieldType::Number => {
            matches!(value, WasmConfigValue::Int(_) | WasmConfigValue::Float(_))
        }
        WasmConfigFieldType::Bool => matches!(value, WasmConfigValue::Bool(_)),
        WasmConfigFieldType::Array => matches!(value, WasmConfigValue::Array(_)),
        WasmConfigFieldType::Object => matches!(value, WasmConfigValue::Object(_)),
        WasmConfigFieldType::Any => true,
    }
}

fn unwrap_raw_config_value(value: &ConfigValue) -> &ConfigValue {
    match value {
        ConfigValue::RawValue(inner) => unwrap_raw_config_value(inner),
        other => other,
    }
}

fn matches_config_value_type(value: &ConfigValue, expected: WasmConfigFieldType) -> bool {
    match expected {
        WasmConfigFieldType::String => matches!(value, ConfigValue::String(_)),
        WasmConfigFieldType::Int => matches!(value, ConfigValue::Int(_)),
        WasmConfigFieldType::Float => {
            matches!(value, ConfigValue::Float(_) | ConfigValue::Int(_))
        }
        WasmConfigFieldType::Number => {
            matches!(value, ConfigValue::Int(_) | ConfigValue::Float(_))
        }
        WasmConfigFieldType::Bool => matches!(value, ConfigValue::Bool(_)),
        WasmConfigFieldType::Array => matches!(value, ConfigValue::Array(_)),
        WasmConfigFieldType::Object => matches!(value, ConfigValue::Object(_)),
        WasmConfigFieldType::Any => true,
    }
}

/// Stdio forwarding mode for a plugin's WASI stdout/stderr streams.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmWasiStdioMode {
    /// Drop all guest stdout/stderr output (deny-by-default).
    #[default]
    Drop,
    /// Capture guest stdout/stderr in bounded per-stream buffers and forward lines to `cordis-logger`.
    BoundedLogger,
}

/// Declarative, deny-by-default WASI policy declared in [`WasmPluginManifest`] and
/// clamped against host ceilings on `WasmPluginLoader`.
///
/// Host process environment variables, host arguments, host stdin, and host filesystem
/// preopens are never inherited into a plugin's `WasiCtx`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmWasiPolicy {
    /// Stdio routing mode (`drop` by default; `bounded_logger` forwards to `cordis-logger`).
    #[serde(default)]
    pub stdio_mode: WasmWasiStdioMode,
    /// Allow capturing/forwarding guest WASI stdout when `stdio_mode` is `bounded_logger`.
    #[serde(default)]
    pub allow_stdout: bool,
    /// Allow capturing/forwarding guest WASI stderr when `stdio_mode` is `bounded_logger`.
    #[serde(default)]
    pub allow_stderr: bool,
    /// Exact key-value environment entries exposed via `wasi:cli/environment` (O(1) lookup).
    /// Never inherits host process environment variables.
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// Explicit CLI arguments exposed via `wasi:cli/environment`.
    /// Never inherits host process arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// Allow access to host wall-clock time via `wasi:clocks/wall-clock`.
    /// When `false`, the guest receives a zeroed wall clock (`Duration::ZERO`).
    #[serde(default)]
    pub allow_wall_clock: bool,
    /// Allow access to host monotonic-clock time via `wasi:clocks/monotonic-clock`.
    /// When `false`, the guest receives a zeroed monotonic clock (`0`).
    #[serde(default)]
    pub allow_monotonic_clock: bool,
    /// Optional per-line byte truncation limit for bounded WASI stdio capture.
    #[serde(default)]
    pub max_stdio_line_bytes: Option<usize>,
    /// Optional per-stream total buffer cap in bytes for bounded WASI stdio capture.
    #[serde(default)]
    pub max_stdio_buffer_bytes: Option<usize>,
}

impl WasmWasiPolicy {
    /// Creates a new deny-by-default [`WasmWasiPolicy`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`WasmWasiPolicy`] with bounded logger capture enabled for stdout and stderr,
    /// empty env/args, and clocks denied by default.
    pub fn bounded_logger() -> Self {
        Self {
            stdio_mode: WasmWasiStdioMode::BoundedLogger,
            allow_stdout: true,
            allow_stderr: true,
            ..Self::default()
        }
    }

    /// Sets the WASI stdio routing mode.
    pub fn with_stdio_mode(mut self, mode: WasmWasiStdioMode) -> Self {
        self.stdio_mode = mode;
        self
    }

    /// Enables or disables stdout capture/forwarding.
    pub fn with_stdout(mut self, allow: bool) -> Self {
        self.allow_stdout = allow;
        self
    }

    /// Enables or disables stderr capture/forwarding.
    pub fn with_stderr(mut self, allow: bool) -> Self {
        self.allow_stderr = allow;
        self
    }

    /// Inserts an exact environment key-value entry exposed to WASI `environment`.
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Inserts multiple exact environment key-value entries exposed to WASI `environment`.
    pub fn with_envs<I, K, V>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.env
            .extend(entries.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }

    /// Appends an explicit argument exposed to WASI `environment`.
    pub fn with_arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Appends explicit arguments exposed to WASI `environment`.
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Enables or disables access to the host wall clock.
    pub fn with_wall_clock(mut self, allow: bool) -> Self {
        self.allow_wall_clock = allow;
        self
    }

    /// Enables or disables access to the host monotonic clock.
    pub fn with_monotonic_clock(mut self, allow: bool) -> Self {
        self.allow_monotonic_clock = allow;
        self
    }

    /// Sets the per-line byte truncation limit for WASI stdio capture.
    pub fn with_max_stdio_line_bytes(mut self, bytes: usize) -> Self {
        self.max_stdio_line_bytes = Some(bytes);
        self
    }

    /// Sets the per-stream total buffer cap in bytes for WASI stdio capture.
    pub fn with_max_stdio_buffer_bytes(mut self, bytes: usize) -> Self {
        self.max_stdio_buffer_bytes = Some(bytes);
        self
    }

    /// Returns `true` when guest stdout should be captured into a bounded logger pipe.
    pub const fn effective_allow_stdout(&self) -> bool {
        matches!(self.stdio_mode, WasmWasiStdioMode::BoundedLogger) && self.allow_stdout
    }

    /// Returns `true` when guest stderr should be captured into a bounded logger pipe.
    pub const fn effective_allow_stderr(&self) -> bool {
        matches!(self.stdio_mode, WasmWasiStdioMode::BoundedLogger) && self.allow_stderr
    }

    /// Validates all WASI policy fields, rejecting zero-byte stdio limits, inconsistent
    /// line/buffer caps, invalid environment keys, or NUL bytes.
    pub fn validate(&self) -> Result<(), WasmHostError> {
        if self.max_stdio_line_bytes == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "wasi.max_stdio_line_bytes must be greater than 0".to_owned(),
            ));
        }
        if self.max_stdio_buffer_bytes == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "wasi.max_stdio_buffer_bytes must be greater than 0".to_owned(),
            ));
        }
        if let (Some(line), Some(buf)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
            && line > buf
        {
            return Err(WasmHostError::InvalidManifest(
                "wasi.max_stdio_line_bytes cannot exceed wasi.max_stdio_buffer_bytes".to_owned(),
            ));
        }
        for (key, value) in &self.env {
            if key.trim().is_empty() {
                return Err(WasmHostError::InvalidManifest(
                    "wasi.env key cannot be empty".to_owned(),
                ));
            }
            if key.contains('=') || key.contains('\0') {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasi.env key {key:?} cannot contain '=' or NUL"
                )));
            }
            if value.contains('\0') {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasi.env value for key {key:?} cannot contain NUL"
                )));
            }
        }
        for arg in &self.args {
            if arg.contains('\0') {
                return Err(WasmHostError::InvalidManifest(
                    "wasi.args entry cannot contain NUL".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Clamps `self` against a host `ceiling` policy and explicit host capability/byte ceilings
    /// so a plugin manifest can tighten WASI permissions but never exceed host maximums.
    #[allow(clippy::too_many_arguments)]
    pub fn clamp_to(
        &self,
        ceiling: &Self,
        allow_stdout_ceiling: bool,
        allow_stderr_ceiling: bool,
        allow_env_ceiling: bool,
        allow_args_ceiling: bool,
        allow_wall_clock_ceiling: bool,
        allow_monotonic_clock_ceiling: bool,
        max_env_entries: usize,
        max_args: usize,
        max_line_bytes_ceiling: usize,
        max_buffer_bytes_ceiling: usize,
    ) -> Self {
        let stdio_mode = match (ceiling.stdio_mode, self.stdio_mode) {
            (WasmWasiStdioMode::BoundedLogger, WasmWasiStdioMode::BoundedLogger) => {
                WasmWasiStdioMode::BoundedLogger
            }
            _ => WasmWasiStdioMode::Drop,
        };
        let allow_stdout = matches!(stdio_mode, WasmWasiStdioMode::BoundedLogger)
            && self.allow_stdout
            && ceiling.allow_stdout
            && allow_stdout_ceiling;
        let allow_stderr = matches!(stdio_mode, WasmWasiStdioMode::BoundedLogger)
            && self.allow_stderr
            && ceiling.allow_stderr
            && allow_stderr_ceiling;

        let effective_buffer_ceiling = match ceiling.max_stdio_buffer_bytes {
            Some(c) => c.min(max_buffer_bytes_ceiling),
            None => max_buffer_bytes_ceiling,
        };
        let resolved_buffer_bytes = match self.max_stdio_buffer_bytes {
            Some(req) => req.min(effective_buffer_ceiling),
            None => effective_buffer_ceiling,
        };
        let max_stdio_buffer_bytes = Some(resolved_buffer_bytes);

        let effective_line_ceiling = match ceiling.max_stdio_line_bytes {
            Some(c) => c.min(max_line_bytes_ceiling),
            None => max_line_bytes_ceiling,
        }
        .min(resolved_buffer_bytes);
        let max_stdio_line_bytes = Some(match self.max_stdio_line_bytes {
            Some(req) => req.min(effective_line_ceiling),
            None => effective_line_ceiling,
        });

        let env = if !allow_env_ceiling || max_env_entries == 0 {
            HashMap::new()
        } else {
            let mut eligible: Vec<(&String, &String)> = self
                .env
                .iter()
                .filter(|(k, _)| ceiling.env.is_empty() || ceiling.env.contains_key(*k))
                .collect();
            eligible.sort_unstable_by_key(|(a, _)| *a);
            eligible
                .into_iter()
                .take(max_env_entries)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

        let args = if !allow_args_ceiling || max_args == 0 {
            Vec::new()
        } else if ceiling.args.is_empty() {
            self.args.iter().take(max_args).cloned().collect()
        } else {
            let allowed_args: HashSet<&str> = ceiling.args.iter().map(String::as_str).collect();
            self.args
                .iter()
                .filter(|arg| allowed_args.contains(arg.as_str()))
                .take(max_args)
                .cloned()
                .collect()
        };

        Self {
            stdio_mode,
            allow_stdout,
            allow_stderr,
            env,
            args,
            allow_wall_clock: self.allow_wall_clock
                && ceiling.allow_wall_clock
                && allow_wall_clock_ceiling,
            allow_monotonic_clock: self.allow_monotonic_clock
                && ceiling.allow_monotonic_clock
                && allow_monotonic_clock_ceiling,
            max_stdio_line_bytes,
            max_stdio_buffer_bytes,
        }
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
    pub max_stdio_line_bytes: Option<usize>,
    #[serde(default)]
    pub max_stdio_buffer_bytes: Option<usize>,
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
    pub init_fuel: Option<u64>,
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
        if self.max_stdio_line_bytes == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_stdio_line_bytes must be greater than 0".to_owned(),
            ));
        }
        if self.max_stdio_buffer_bytes == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_stdio_buffer_bytes must be greater than 0".to_owned(),
            ));
        }
        if let (Some(line), Some(buf)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
            && line > buf
        {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_stdio_line_bytes cannot exceed limits.max_stdio_buffer_bytes"
                    .to_owned(),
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
        if self.init_fuel == Some(0) {
            return Err(WasmHostError::InvalidManifest(
                "limits.init_fuel must be greater than 0".to_owned(),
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
    /// Optional resource profile preset baseline (`minimal`, `standard`, `polyglot`),
    /// applied before explicit `limits` overrides and clamped downward against host ceilings.
    #[serde(default)]
    pub profile: Option<WasmResourceProfile>,
    /// Optional per-plugin resource limit overrides (clamped against loader ceilings).
    #[serde(default)]
    pub limits: Option<WasmManifestLimits>,
    /// Optional per-plugin WASI capability and stdio routing policy (clamped against loader ceilings).
    /// When omitted (`None`), the loader's safe backward-compatible default WASI policy applies.
    #[serde(default)]
    pub wasi: Option<WasmWasiPolicy>,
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

    /// Sets an optional resource profile preset baseline (clamped downward against host ceilings).
    pub fn with_profile(mut self, profile: WasmResourceProfile) -> Self {
        self.profile = Some(profile);
        self
    }

    /// Sets optional per-plugin resource limit overrides.
    pub fn with_limits(mut self, limits: WasmManifestLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    /// Sets an optional per-plugin WASI capability and stdio routing policy.
    pub fn with_wasi(mut self, wasi: WasmWasiPolicy) -> Self {
        self.wasi = Some(wasi);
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
        if let Some(ref wasi) = self.wasi {
            wasi.validate()?;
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
    cordis_core::decode_hex_array::<32>(trimmed).map_err(|err| match err {
        cordis_core::HexDecodeError::InvalidLength { actual, .. }
        | cordis_core::HexDecodeError::OddLength { actual } => WasmHostError::InvalidManifest(
            format!("expected_sha256 must be 64 hex characters, got {actual}"),
        ),
        cordis_core::HexDecodeError::InvalidByte { .. } => {
            WasmHostError::InvalidManifest(format!("expected_sha256 contains non-hex char: {hex}"))
        }
    })
}

/// Formats a 32-byte SHA-256 digest as a 64-character lowercase hexadecimal string.
pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    cordis_core::encode_hex_lower(digest)
}

/// Constant-time 32-byte digest comparison.
pub use cordis_core::integrity::constant_time_eq_32;

/// Default binary `postcard` sidecar suffix for `.wasm` plugin manifests
/// (e.g., `plugin.wasm` -> `plugin.wasm.postcard` or `plugin.manifest.postcard`).
pub const WASM_MANIFEST_SIDECAR_EXT: &str = "postcard";

/// Default maximum adjacent `.wasm.postcard` / `.manifest.postcard` sidecar manifest
/// size in bytes (64 KiB, matching [`crate::limits::DEFAULT_MAX_SIGNATURE_BYTES`]).
pub const DEFAULT_MAX_SIDECAR_MANIFEST_BYTES: usize = 64 * 1024;

/// Discovers an adjacent binary `postcard` sidecar manifest for a `.wasm` plugin path.
///
/// Checks `<path>.postcard` (e.g. `foo.wasm.postcard`) first, then `<stem>.manifest.postcard`
/// (e.g. `foo.manifest.postcard`). Never auto-loads JSON sidecars.
#[cfg(not(target_arch = "wasm32"))]
pub fn find_wasm_sidecar_manifest(wasm_path: &std::path::Path) -> Option<std::path::PathBuf> {
    let is_present_non_dir = |candidate: &std::path::Path| -> bool {
        candidate.is_file()
            || std::fs::symlink_metadata(candidate)
                .map(|meta| !meta.is_dir())
                .unwrap_or(false)
    };

    let mut appended = wasm_path.as_os_str().to_os_string();
    appended.push(".");
    appended.push(WASM_MANIFEST_SIDECAR_EXT);
    let direct = std::path::PathBuf::from(appended);
    if is_present_non_dir(&direct) {
        return Some(direct);
    }

    let stem = wasm_path.file_stem()?.to_str()?;
    let alt = wasm_path.with_file_name(format!("{stem}.manifest.{WASM_MANIFEST_SIDECAR_EXT}"));
    if is_present_non_dir(&alt) {
        Some(alt)
    } else {
        None
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn discover_sidecar_candidate(
    wasm_path: &std::path::Path,
) -> Result<Option<std::path::PathBuf>, WasmHostError> {
    let mut appended = wasm_path.as_os_str().to_os_string();
    appended.push(".");
    appended.push(WASM_MANIFEST_SIDECAR_EXT);
    let direct = std::path::PathBuf::from(appended);
    match std::fs::symlink_metadata(&direct) {
        Ok(_) => return Ok(Some(direct)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(WasmHostError::InvalidManifest(format!(
                "failed to inspect wasm sidecar manifest {}: {err}",
                direct.display()
            )));
        }
    }

    let Some(stem) = wasm_path.file_stem().and_then(|s| s.to_str()) else {
        return Ok(None);
    };
    let alt = wasm_path.with_file_name(format!("{stem}.manifest.{WASM_MANIFEST_SIDECAR_EXT}"));
    match std::fs::symlink_metadata(&alt) {
        Ok(_) => Ok(Some(alt)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(WasmHostError::InvalidManifest(format!(
            "failed to inspect wasm sidecar manifest {}: {err}",
            alt.display()
        ))),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn read_sidecar_regular_file_bounded(
    path: &std::path::Path,
    max_bytes: usize,
) -> Result<Vec<u8>, WasmHostError> {
    use std::io::Read as _;

    let pre_meta = std::fs::metadata(path).map_err(|err| {
        WasmHostError::InvalidManifest(format!(
            "failed to inspect wasm sidecar manifest {}: {err}",
            path.display()
        ))
    })?;
    if !pre_meta.is_file() {
        return Err(WasmHostError::InvalidManifest(format!(
            "wasm sidecar manifest {} is not a regular file",
            path.display()
        )));
    }
    if pre_meta.len() > max_bytes as u64 {
        return Err(WasmHostError::FileTooLarge {
            path: path.to_path_buf(),
            actual_bytes: pre_meta.len(),
            max_bytes,
        });
    }

    let file = std::fs::File::open(path).map_err(|err| {
        WasmHostError::InvalidManifest(format!(
            "failed to read wasm sidecar manifest {}: {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|err| {
        WasmHostError::InvalidManifest(format!(
            "failed to inspect wasm sidecar manifest {}: {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(WasmHostError::InvalidManifest(format!(
            "wasm sidecar manifest {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(WasmHostError::FileTooLarge {
            path: path.to_path_buf(),
            actual_bytes: meta.len(),
            max_bytes,
        });
    }

    let take_limit = (max_bytes as u64).saturating_add(1);
    let capacity = usize::try_from(meta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut bytes = Vec::with_capacity(capacity);
    file.take(take_limit)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            WasmHostError::InvalidManifest(format!(
                "failed to read wasm sidecar manifest {}: {err}",
                path.display()
            ))
        })?;
    if bytes.len() > max_bytes {
        return Err(WasmHostError::FileTooLarge {
            path: path.to_path_buf(),
            actual_bytes: bytes.len() as u64,
            max_bytes,
        });
    }
    Ok(bytes)
}

/// Discovers, confines, reads (bounded by `max_bytes`), decodes, and validates an adjacent
/// binary `postcard` sidecar [`WasmPluginManifest`] for `wasm_path`.
///
/// - Returns `Ok(None)` when neither `<wasm_path>.postcard` nor `<stem>.manifest.postcard`
///   exists at all (checked via `symlink_metadata`, so dangling symlinks fail closed).
/// - When `base_dir` is `Some(base)`, canonicalizes both `base` and the discovered sidecar
///   path and verifies `canonical_target.starts_with(&canonical_base)` (and is not equal to
///   `canonical_base`), rejecting dangling or escaping symlinks with
///   [`WasmHostError::CapabilityDenied`].
/// - Enforces regular-file validation (`meta.is_file()`) and bounded reading via
///   `Read::take((max_bytes + 1) as u64)`, rejecting oversized files with
///   [`WasmHostError::FileTooLarge`].
#[cfg(not(target_arch = "wasm32"))]
pub fn load_wasm_sidecar_manifest_confined(
    wasm_path: &std::path::Path,
    base_dir: Option<&std::path::Path>,
    max_bytes: usize,
) -> Result<Option<(std::path::PathBuf, WasmPluginManifest)>, WasmHostError> {
    let canonical_base = match base_dir {
        Some(base) => Some(std::fs::canonicalize(base).map_err(|err| {
            WasmHostError::CapabilityDenied(format!(
                "failed to canonicalize wasm sidecar base directory {}: {err}",
                base.display()
            ))
        })?),
        None => None,
    };

    let lookup_wasm_path = match canonical_base.as_ref() {
        Some(base) if !wasm_path.is_absolute() => base.join(wasm_path),
        _ => wasm_path.to_path_buf(),
    };

    let Some(sidecar_path) = discover_sidecar_candidate(&lookup_wasm_path)? else {
        return Ok(None);
    };

    let read_path = if let Some(ref canonical_base) = canonical_base {
        let canonical_target = std::fs::canonicalize(&sidecar_path).map_err(|err| {
            WasmHostError::CapabilityDenied(format!(
                "failed to canonicalize wasm sidecar manifest {} within base directory {}: {err}",
                sidecar_path.display(),
                canonical_base.display()
            ))
        })?;
        if !canonical_target.starts_with(canonical_base) || canonical_target == *canonical_base {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm sidecar manifest {} resolves to {} which escapes base directory {}",
                sidecar_path.display(),
                canonical_target.display(),
                canonical_base.display()
            )));
        }
        canonical_target
    } else {
        sidecar_path
    };

    let bytes = read_sidecar_regular_file_bounded(&read_path, max_bytes)?;
    let manifest: WasmPluginManifest = decode_postcard(&bytes).map_err(|err| {
        WasmHostError::InvalidManifest(format!(
            "failed to decode postcard wasm sidecar manifest {}: {err}",
            read_path.display()
        ))
    })?;
    manifest.validate().map_err(|err| {
        WasmHostError::InvalidManifest(format!(
            "invalid wasm sidecar manifest {}: {err}",
            read_path.display()
        ))
    })?;
    Ok(Some((read_path, manifest)))
}

/// Discovers, decodes, and validates an adjacent binary `postcard` sidecar
/// [`WasmPluginManifest`] for `wasm_path`.
///
/// Returns `Ok(None)` when no sidecar file exists alongside `wasm_path`, and
/// `Err(...)` if a sidecar exists but is not a regular file, exceeds
/// [`DEFAULT_MAX_SIDECAR_MANIFEST_BYTES`], or cannot be read, decoded as `postcard`,
/// or validated.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_wasm_sidecar_manifest(
    wasm_path: &std::path::Path,
) -> Result<Option<(std::path::PathBuf, WasmPluginManifest)>, WasmHostError> {
    load_wasm_sidecar_manifest_confined(wasm_path, None, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES)
}

/// Decodes a hexadecimal string into raw bytes (used for signature/key hex fields).
pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, WasmHostError> {
    let trimmed = hex.trim();
    if trimmed.is_empty() {
        return Err(WasmHostError::InvalidManifest(
            "hex byte field must be a non-empty even-length hex string".to_owned(),
        ));
    }
    cordis_core::decode_hex_bytes(trimmed).map_err(|err| match err {
        cordis_core::HexDecodeError::OddLength { .. }
        | cordis_core::HexDecodeError::InvalidLength { .. } => WasmHostError::InvalidManifest(
            "hex byte field must be a non-empty even-length hex string".to_owned(),
        ),
        cordis_core::HexDecodeError::InvalidByte { .. } => {
            WasmHostError::InvalidManifest("hex byte field contains non-hex character".to_owned())
        }
    })
}

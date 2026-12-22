use crate::abi::{WasmConfigEntry, WasmConfigValue, decode_postcard};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::limits::WasmResourceProfile;
use cordis_core::Inject;
use cordis_spec::ConfigValue;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmConfigFieldSchema {
    #[serde(rename = "type")]
    pub field_type: WasmConfigFieldType,
    #[serde(default)]
    pub required: bool,
}

impl WasmConfigFieldSchema {
    pub const fn optional(field_type: WasmConfigFieldType) -> Self {
        Self {
            field_type,
            required: false,
        }
    }
    pub const fn required(field_type: WasmConfigFieldType) -> Self {
        Self {
            field_type,
            required: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmConfigSchema {
    #[serde(default)]
    pub fields: HashMap<String, WasmConfigFieldSchema>,
    #[serde(default)]
    pub strict: bool,
}

impl WasmConfigSchema {
    pub fn new() -> Self {
        Self::default()
    }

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

    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    pub fn validate(&self) -> Result<(), WasmHostError> {
        if self.fields.keys().any(|k| k.trim().is_empty()) {
            return Err(WasmHostError::InvalidManifest(
                "config_schema field name cannot be empty".to_owned(),
            ));
        }
        Ok(())
    }

    fn check_required(
        &self,
        plugin_name: &str,
        is_present_non_null: impl Fn(&str) -> bool,
    ) -> Result<(), WasmHostError> {
        for (field, spec) in &self.fields {
            if spec.required && !is_present_non_null(field) {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasm plugin `{plugin_name}`: missing required config field `{field}` (expected {})",
                    spec.field_type.as_str()
                )));
            }
        }
        Ok(())
    }

    fn check_field(
        &self,
        plugin_name: &str,
        key: &str,
        is_null: bool,
        actual_kind: &str,
        matches_type: impl FnOnce(WasmConfigFieldType) -> bool,
    ) -> Result<(), WasmHostError> {
        if let Some(spec) = self.fields.get(key) {
            if is_null {
                if spec.required {
                    return Err(WasmHostError::InvalidManifest(format!(
                        "wasm plugin `{plugin_name}`: required config field `{key}` cannot be null"
                    )));
                }
            } else if !matches_type(spec.field_type) {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasm plugin `{plugin_name}`: config field `{key}` expected {}, got {actual_kind}",
                    spec.field_type.as_str()
                )));
            }
        } else if self.strict {
            return Err(WasmHostError::InvalidManifest(format!(
                "wasm plugin `{plugin_name}`: unknown config field `{key}` rejected by strict config_schema"
            )));
        }
        Ok(())
    }

    pub fn validate_config_value(
        &self,
        plugin_name: &str,
        config: Option<&ConfigValue>,
    ) -> Result<(), WasmHostError> {
        match config.map(unwrap_raw_config_value) {
            None | Some(ConfigValue::Null) => self.check_required(plugin_name, |_| false),
            Some(ConfigValue::Object(entries)) => {
                self.check_required(plugin_name, |f| {
                    !matches!(
                        entries.get(f).map(unwrap_raw_config_value),
                        None | Some(ConfigValue::Null)
                    )
                })?;
                for (key, val) in entries.as_slice() {
                    let val = unwrap_raw_config_value(val);
                    self.check_field(
                        plugin_name,
                        key,
                        matches!(val, ConfigValue::Null),
                        val.kind(),
                        |t| matches_config_value_type(val, t),
                    )?;
                }
                Ok(())
            }
            Some(other) => Err(WasmHostError::InvalidManifest(format!(
                "wasm plugin `{plugin_name}`: config must be an object when `config_schema` is declared, got {}",
                other.kind()
            ))),
        }
    }

    pub fn validate_postcard_config(
        &self,
        plugin_name: &str,
        config_bytes: &[u8],
    ) -> Result<(), WasmHostError> {
        let ctx = || WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init);
        if config_bytes.is_empty() {
            return self
                .validate_config_value(plugin_name, None)
                .map_err(|e| e.with_context(ctx()));
        }
        let value: ConfigValue =
            decode_postcard(config_bytes).map_err(|e| e.with_context(ctx()))?;
        self.validate_config_value(plugin_name, Some(&value))
            .map_err(|e| e.with_context(ctx()))
    }

    pub fn validate_config_entries(
        &self,
        plugin_name: &str,
        entries: &[WasmConfigEntry],
    ) -> Result<(), WasmHostError> {
        let ctx = || WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init);
        if entries.is_empty() {
            return self
                .validate_config_value(plugin_name, None)
                .map_err(|e| e.with_context(ctx()));
        }
        if entries.len() == 1 && entries[0].key.is_empty() {
            if matches!(entries[0].value, WasmConfigValue::Null) {
                return self
                    .validate_config_value(plugin_name, None)
                    .map_err(|e| e.with_context(ctx()));
            }
            return Err(WasmHostError::InvalidManifest(format!(
                "wasm plugin `{plugin_name}`: config must be an object when `config_schema` is declared, got {}",
                wasm_config_value_kind(&entries[0].value)
            ))
            .with_context(ctx()));
        }
        let mut by_key: HashMap<&str, &WasmConfigValue> = HashMap::with_capacity(entries.len());
        for entry in entries {
            if entry.key.is_empty() {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasm plugin `{plugin_name}`: config must be an object when `config_schema` is declared, got {}",
                    wasm_config_value_kind(&entry.value)
                ))
                .with_context(ctx()));
            }
            if by_key.insert(entry.key.as_str(), &entry.value).is_some() {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasm plugin `{plugin_name}`: duplicate config field `{}`",
                    entry.key
                ))
                .with_context(ctx()));
            }
        }
        self.check_required(plugin_name, |f| {
            !matches!(by_key.get(f), None | Some(WasmConfigValue::Null))
        })
        .map_err(|e| e.with_context(ctx()))?;
        for entry in entries {
            self.check_field(
                plugin_name,
                &entry.key,
                matches!(entry.value, WasmConfigValue::Null),
                wasm_config_value_kind(&entry.value),
                |t| matches_wasm_config_value_type(&entry.value, t),
            )
            .map_err(|e| e.with_context(ctx()))?;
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

fn matches_wasm_config_value_type(v: &WasmConfigValue, expected: WasmConfigFieldType) -> bool {
    match expected {
        WasmConfigFieldType::String => matches!(v, WasmConfigValue::String(_)),
        WasmConfigFieldType::Int => matches!(v, WasmConfigValue::Int(_)),
        WasmConfigFieldType::Float | WasmConfigFieldType::Number => {
            matches!(v, WasmConfigValue::Int(_) | WasmConfigValue::Float(_))
        }
        WasmConfigFieldType::Bool => matches!(v, WasmConfigValue::Bool(_)),
        WasmConfigFieldType::Array => matches!(v, WasmConfigValue::Array(_)),
        WasmConfigFieldType::Object => matches!(v, WasmConfigValue::Object(_)),
        WasmConfigFieldType::Any => true,
    }
}

fn unwrap_raw_config_value(value: &ConfigValue) -> &ConfigValue {
    match value {
        ConfigValue::RawValue(inner) => unwrap_raw_config_value(inner),
        other => other,
    }
}

fn matches_config_value_type(v: &ConfigValue, expected: WasmConfigFieldType) -> bool {
    match expected {
        WasmConfigFieldType::String => matches!(v, ConfigValue::String(_)),
        WasmConfigFieldType::Int => matches!(v, ConfigValue::Int(_)),
        WasmConfigFieldType::Float | WasmConfigFieldType::Number => {
            matches!(v, ConfigValue::Int(_) | ConfigValue::Float(_))
        }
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
pub struct WasmWasiPolicy {
    #[serde(default)]
    pub stdio_mode: WasmWasiStdioMode,
    #[serde(default)]
    pub allow_stdout: bool,
    #[serde(default)]
    pub allow_stderr: bool,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub allow_wall_clock: bool,
    #[serde(default)]
    pub allow_monotonic_clock: bool,
    #[serde(default)]
    pub max_stdio_line_bytes: Option<usize>,
    #[serde(default)]
    pub max_stdio_buffer_bytes: Option<usize>,
}

impl WasmWasiPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bounded_logger() -> Self {
        Self {
            stdio_mode: WasmWasiStdioMode::BoundedLogger,
            allow_stdout: true,
            allow_stderr: true,
            ..Self::default()
        }
    }

    pub fn with_stdio_mode(mut self, mode: WasmWasiStdioMode) -> Self {
        self.stdio_mode = mode;
        self
    }
    pub fn with_stdout(mut self, allow: bool) -> Self {
        self.allow_stdout = allow;
        self
    }
    pub fn with_stderr(mut self, allow: bool) -> Self {
        self.allow_stderr = allow;
        self
    }
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }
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
    pub fn with_arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }
    pub fn with_wall_clock(mut self, allow: bool) -> Self {
        self.allow_wall_clock = allow;
        self
    }
    pub fn with_monotonic_clock(mut self, allow: bool) -> Self {
        self.allow_monotonic_clock = allow;
        self
    }
    pub fn with_max_stdio_line_bytes(mut self, bytes: usize) -> Self {
        self.max_stdio_line_bytes = Some(bytes);
        self
    }
    pub fn with_max_stdio_buffer_bytes(mut self, bytes: usize) -> Self {
        self.max_stdio_buffer_bytes = Some(bytes);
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
        if self.args.iter().any(|a| a.contains('\0')) {
            return Err(WasmHostError::InvalidManifest(
                "wasi.args entry cannot contain NUL".to_owned(),
            ));
        }
        Ok(())
    }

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
        const MAX_ENV_ENTRY_BYTES: usize = 4 * 1024;
        const MAX_ENV_TOTAL_BYTES: usize = 64 * 1024;
        const MAX_ARG_BYTES: usize = 4 * 1024;
        const MAX_ARGS_TOTAL_BYTES: usize = 64 * 1024;

        let stdio_mode = match (ceiling.stdio_mode, self.stdio_mode) {
            (WasmWasiStdioMode::BoundedLogger, WasmWasiStdioMode::BoundedLogger) => {
                WasmWasiStdioMode::BoundedLogger
            }
            _ => WasmWasiStdioMode::Drop,
        };
        let is_logger = matches!(stdio_mode, WasmWasiStdioMode::BoundedLogger);
        let eff_buf = ceiling
            .max_stdio_buffer_bytes
            .map_or(max_buffer_bytes_ceiling, |c| {
                c.min(max_buffer_bytes_ceiling)
            });
        let resolved_buf = self
            .max_stdio_buffer_bytes
            .map_or(eff_buf, |r| r.min(eff_buf));
        let eff_line = ceiling
            .max_stdio_line_bytes
            .map_or(max_line_bytes_ceiling, |c| c.min(max_line_bytes_ceiling))
            .min(resolved_buf);
        let resolved_line = self
            .max_stdio_line_bytes
            .map_or(eff_line, |r| r.min(eff_line));

        let env = if !allow_env_ceiling || max_env_entries == 0 || ceiling.env.is_empty() {
            HashMap::new()
        } else {
            let mut eligible: Vec<(&String, &String)> = self
                .env
                .iter()
                .filter(|(k, v)| {
                    ceiling.env.contains_key(*k)
                        && k.len().saturating_add(v.len()) <= MAX_ENV_ENTRY_BYTES
                })
                .collect();
            eligible.sort_unstable_by_key(|(a, _)| *a);
            let mut total = 0usize;
            let mut out = HashMap::new();
            for (k, v) in eligible {
                if out.len() >= max_env_entries {
                    break;
                }
                let entry_bytes = k.len().saturating_add(v.len());
                if total.saturating_add(entry_bytes) > MAX_ENV_TOTAL_BYTES {
                    continue;
                }
                total = total.saturating_add(entry_bytes);
                out.insert(k.clone(), v.clone());
            }
            out
        };

        let args = if !allow_args_ceiling || max_args == 0 || ceiling.args.is_empty() {
            Vec::new()
        } else {
            let allowed: HashSet<&str> = ceiling.args.iter().map(String::as_str).collect();
            let mut total = 0usize;
            let mut out = Vec::new();
            for arg in &self.args {
                if out.len() >= max_args {
                    break;
                }
                if !allowed.contains(arg.as_str()) || arg.len() > MAX_ARG_BYTES {
                    continue;
                }
                if total.saturating_add(arg.len()) > MAX_ARGS_TOTAL_BYTES {
                    continue;
                }
                total = total.saturating_add(arg.len());
                out.push(arg.clone());
            }
            out
        };

        Self {
            stdio_mode,
            allow_stdout: is_logger
                && self.allow_stdout
                && ceiling.allow_stdout
                && allow_stdout_ceiling,
            allow_stderr: is_logger
                && self.allow_stderr
                && ceiling.allow_stderr
                && allow_stderr_ceiling,
            env,
            args,
            allow_wall_clock: self.allow_wall_clock
                && ceiling.allow_wall_clock
                && allow_wall_clock_ceiling,
            allow_monotonic_clock: self.allow_monotonic_clock
                && ceiling.allow_monotonic_clock
                && allow_monotonic_clock_ceiling,
            max_stdio_line_bytes: Some(resolved_line),
            max_stdio_buffer_bytes: Some(resolved_buf),
        }
    }
}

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
    pub fn validate(&self) -> Result<(), WasmHostError> {
        for (is_zero, name) in [
            (self.max_memory_bytes == Some(0), "limits.max_memory_bytes"),
            (
                self.max_payload_bytes == Some(0),
                "limits.max_payload_bytes",
            ),
            (
                self.max_stdio_line_bytes == Some(0),
                "limits.max_stdio_line_bytes",
            ),
            (
                self.max_stdio_buffer_bytes == Some(0),
                "limits.max_stdio_buffer_bytes",
            ),
            (
                self.max_head_hooks_per_plugin == Some(0),
                "limits.max_head_hooks_per_plugin",
            ),
            (
                self.event_queue_capacity == Some(0),
                "limits.event_queue_capacity",
            ),
            (
                self.max_concurrent_instances == Some(0),
                "limits.max_concurrent_instances",
            ),
            (
                self.max_table_elements == Some(0),
                "limits.max_table_elements",
            ),
            (self.max_instances == Some(0), "limits.max_instances"),
            (self.max_tables == Some(0), "limits.max_tables"),
            (self.max_memories == Some(0), "limits.max_memories"),
            (self.init_fuel == Some(0), "limits.init_fuel"),
            (self.initial_fuel == Some(0), "limits.initial_fuel"),
            (self.dispose_fuel == Some(0), "limits.dispose_fuel"),
            (self.epoch_deadline == Some(0), "limits.epoch_deadline"),
        ] {
            if is_zero {
                return Err(WasmHostError::InvalidManifest(format!(
                    "{name} must be greater than 0"
                )));
            }
        }
        if let (Some(line), Some(buf)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
            && line > buf
        {
            return Err(WasmHostError::InvalidManifest(
                "limits.max_stdio_line_bytes cannot exceed limits.max_stdio_buffer_bytes"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmManifestSignature {
    pub algorithm: String,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl WasmManifestSignature {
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginManifest {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub inject: HashSet<String>,
    #[serde(default)]
    pub allowed_events: HashSet<String>,
    #[serde(default)]
    pub allowed_outbound_hosts: HashSet<String>,
    #[serde(default)]
    pub allowed_env: HashSet<String>,
    #[serde(default)]
    pub allowed_kv_stores: HashSet<String>,
    #[serde(default)]
    pub allowed_variables: HashSet<String>,
    #[serde(default)]
    pub fs_root: Option<String>,
    #[serde(default)]
    pub profile: Option<WasmResourceProfile>,
    #[serde(default)]
    pub limits: Option<WasmManifestLimits>,
    #[serde(default)]
    pub wasi: Option<WasmWasiPolicy>,
    #[serde(default)]
    pub config_schema: Option<WasmConfigSchema>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub expected_blake3: Option<String>,
    #[serde(default)]
    pub signature: Option<WasmManifestSignature>,
}

impl WasmPluginManifest {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }
    pub fn with_inject<I, S>(mut self, services: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.inject.extend(services.into_iter().map(Into::into));
        self
    }
    pub fn with_allowed_events<I, S>(mut self, topics: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_events
            .extend(topics.into_iter().map(Into::into));
        self
    }
    pub fn with_allowed_outbound_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_outbound_hosts
            .extend(hosts.into_iter().map(Into::into));
        self
    }
    pub fn with_allowed_env<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_env.extend(keys.into_iter().map(Into::into));
        self
    }
    pub fn with_allowed_kv_stores<I, S>(mut self, stores: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_kv_stores
            .extend(stores.into_iter().map(Into::into));
        self
    }
    pub fn with_allowed_variables<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_variables
            .extend(keys.into_iter().map(Into::into));
        self
    }
    pub fn with_fs_root(mut self, fs_root: impl Into<String>) -> Self {
        self.fs_root = Some(fs_root.into());
        self
    }
    pub fn with_profile(mut self, profile: WasmResourceProfile) -> Self {
        self.profile = Some(profile);
        self
    }
    pub fn with_limits(mut self, limits: WasmManifestLimits) -> Self {
        self.limits = Some(limits);
        self
    }
    pub fn with_wasi(mut self, wasi: WasmWasiPolicy) -> Self {
        self.wasi = Some(wasi);
        self
    }
    pub fn with_config_schema(mut self, schema: WasmConfigSchema) -> Self {
        self.config_schema = Some(schema);
        self
    }
    pub fn with_expected_sha256(mut self, sha256: impl Into<String>) -> Self {
        self.expected_sha256 = Some(sha256.into());
        self
    }
    pub fn with_expected_blake3(mut self, blake3: impl Into<String>) -> Self {
        self.expected_blake3 = Some(blake3.into());
        self
    }
    pub fn with_signature(mut self, signature: WasmManifestSignature) -> Self {
        self.signature = Some(signature);
        self
    }
    pub fn to_inject(&self) -> Inject {
        Inject::from_names(self.inject.iter().cloned())
    }

    pub fn validate(&self) -> Result<(), WasmHostError> {
        for (set, msg) in [
            (&self.inject, "manifest inject service name cannot be empty"),
            (
                &self.allowed_events,
                "manifest allowed_events topic cannot be empty",
            ),
            (
                &self.allowed_outbound_hosts,
                "manifest allowed_outbound_hosts entry cannot be empty",
            ),
            (
                &self.allowed_env,
                "manifest allowed_env key cannot be empty",
            ),
            (
                &self.allowed_kv_stores,
                "manifest allowed_kv_stores name cannot be empty",
            ),
            (
                &self.allowed_variables,
                "manifest allowed_variables key cannot be empty",
            ),
        ] {
            if set.iter().any(|s| s.trim().is_empty()) {
                return Err(WasmHostError::InvalidManifest(msg.to_owned()));
            }
        }
        if self.fs_root.as_deref().is_some_and(|r| r.trim().is_empty()) {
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

pub fn parse_blake3_hex(hex: &str) -> Result<cordis_core::integrity::Blake3Hash, WasmHostError> {
    let trimmed = hex.trim();
    let trimmed = trimmed.strip_prefix("blake3:").unwrap_or(trimmed);
    cordis_core::integrity::Blake3Hash::from_hex(trimmed)
        .map_err(|err| WasmHostError::InvalidManifest(format!("invalid expected_blake3: {err}")))
}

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

pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    cordis_core::encode_hex_lower(digest)
}

pub use cordis_core::integrity::constant_time_eq_32;

pub const WASM_MANIFEST_SIDECAR_EXT: &str = "postcard";
pub const DEFAULT_MAX_SIDECAR_MANIFEST_BYTES: usize = 64 * 1024;

#[cfg(not(target_arch = "wasm32"))]
fn sidecar_candidates(
    wasm_path: &std::path::Path,
) -> (std::path::PathBuf, Option<std::path::PathBuf>) {
    let mut appended = wasm_path.as_os_str().to_os_string();
    appended.push(".");
    appended.push(WASM_MANIFEST_SIDECAR_EXT);
    let direct = std::path::PathBuf::from(appended);
    let alt = wasm_path.file_stem().and_then(|s| s.to_str()).map(|stem| {
        wasm_path.with_file_name(format!("{stem}.manifest.{WASM_MANIFEST_SIDECAR_EXT}"))
    });
    (direct, alt)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn find_wasm_sidecar_manifest(wasm_path: &std::path::Path) -> Option<std::path::PathBuf> {
    let is_present = |p: &std::path::Path| {
        p.is_file()
            || std::fs::symlink_metadata(p)
                .map(|m| !m.is_dir())
                .unwrap_or(false)
    };
    let (direct, alt) = sidecar_candidates(wasm_path);
    if is_present(&direct) {
        return Some(direct);
    }
    alt.filter(|p| is_present(p))
}

#[cfg(not(target_arch = "wasm32"))]
fn discover_sidecar_candidate(
    wasm_path: &std::path::Path,
) -> Result<Option<std::path::PathBuf>, WasmHostError> {
    let (direct, alt) = sidecar_candidates(wasm_path);
    for candidate in std::iter::once(direct).chain(alt) {
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => return Ok(Some(candidate)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(WasmHostError::InvalidManifest(format!(
                    "failed to inspect wasm sidecar manifest {}: {err}",
                    candidate.display()
                )));
            }
        }
    }
    Ok(None)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn open_regular_file_nofollow(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const FLAGS: i32 = 0x10000 | 0x800; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(all(
            target_os = "linux",
            not(any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        ))]
        const FLAGS: i32 = 0x20000 | 0x800; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        const FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        const FLAGS: i32 = 0;
        if FLAGS != 0 {
            opts.custom_flags(FLAGS);
        }
    }
    opts.open(path)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn read_regular_file_bounded_io(
    path: &std::path::Path,
    max_bytes: usize,
) -> Result<Vec<u8>, WasmHostError> {
    use std::io::Read as _;
    let io_err = |source| WasmHostError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = open_regular_file_nofollow(path).map_err(io_err)?;
    let meta = file.metadata().map_err(io_err)?;
    if !meta.is_file() {
        return Err(io_err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("path {} is not a regular file", path.display()),
        )));
    }
    let meta_len = meta.len();
    if meta_len > max_bytes as u64 {
        return Err(WasmHostError::FileTooLarge {
            path: path.to_path_buf(),
            actual_bytes: meta_len,
            max_bytes,
        });
    }
    let mut buf = Vec::with_capacity(
        usize::try_from(meta_len)
            .unwrap_or(max_bytes)
            .min(max_bytes),
    );
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if buf.len() > max_bytes {
        return Err(WasmHostError::FileTooLarge {
            path: path.to_path_buf(),
            actual_bytes: buf.len() as u64,
            max_bytes,
        });
    }
    Ok(buf)
}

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
    let bytes = read_regular_file_bounded_io(&read_path, max_bytes).map_err(|err| match err {
        WasmHostError::FileTooLarge { .. } => err,
        WasmHostError::Io { source, .. } => WasmHostError::InvalidManifest(format!(
            "failed to read wasm sidecar manifest {}: {source}",
            read_path.display()
        )),
        other => other,
    })?;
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

#[cfg(not(target_arch = "wasm32"))]
pub fn load_wasm_sidecar_manifest(
    wasm_path: &std::path::Path,
) -> Result<Option<(std::path::PathBuf, WasmPluginManifest)>, WasmHostError> {
    load_wasm_sidecar_manifest_confined(wasm_path, None, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES)
}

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

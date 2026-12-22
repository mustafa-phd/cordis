use crate::abi::{WasmConfigEntry, WasmConfigValue, decode_postcard};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::limits::WasmResourceProfile;
use cordis_core::Inject;
use cordis_spec::ConfigValue;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub use cordis_core::integrity::constant_time_eq_32;

pub const WASM_MANIFEST_SIDECAR_EXT: &str = "postcard";
pub const DEFAULT_MAX_SIDECAR_MANIFEST_BYTES: usize = 64 * 1024;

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
        Self {
            field_type,
            required: false,
            secret: false,
            default: None,
        }
    }
    pub const fn required(field_type: WasmConfigFieldType) -> Self {
        Self {
            field_type,
            required: true,
            secret: false,
            default: None,
        }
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
        self.default
            .as_ref()
            .is_some_and(|v| !matches!(unwrap_raw_config_value(v), ConfigValue::Null))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WasmConfigSchema {
    pub fields: HashMap<String, WasmConfigFieldSchema>,
    pub strict: bool,
}

#[derive(Deserialize)]
struct HumanConfigSchema {
    #[serde(default)]
    fields: HashMap<String, WasmConfigFieldSchema>,
    #[serde(default)]
    strict: bool,
}

#[derive(Serialize)]
struct HumanConfigSchemaRef<'a> {
    fields: &'a HashMap<String, WasmConfigFieldSchema>,
    strict: bool,
}

type FieldExtrasMap = HashMap<String, (bool, Option<ConfigValue>)>;

impl Serialize for WasmConfigSchema {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            return HumanConfigSchemaRef {
                fields: &self.fields,
                strict: self.strict,
            }
            .serialize(serializer);
        }
        use serde::ser::SerializeTuple;
        let base: HashMap<&str, (WasmConfigFieldType, bool)> = self
            .fields
            .iter()
            .map(|(k, v)| (k.as_str(), (v.field_type, v.required)))
            .collect();
        let extras: HashMap<&str, (bool, &Option<ConfigValue>)> = self
            .fields
            .iter()
            .filter(|(_, v)| v.secret || v.default.is_some())
            .map(|(k, v)| (k.as_str(), (v.secret, &v.default)))
            .collect();
        let mut tup = serializer.serialize_tuple(3)?;
        tup.serialize_element(&base)?;
        tup.serialize_element(&self.strict)?;
        tup.serialize_element(&extras)?;
        tup.end()
    }
}

impl<'de> Deserialize<'de> for WasmConfigSchema {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let h = HumanConfigSchema::deserialize(deserializer)?;
            return Ok(Self {
                fields: h.fields,
                strict: h.strict,
            });
        }
        struct BinaryVisitor;
        impl<'de> serde::de::Visitor<'de> for BinaryVisitor {
            type Value = WasmConfigSchema;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("binary WasmConfigSchema")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let base: HashMap<String, (WasmConfigFieldType, bool)> = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                let strict: bool = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                let extras: FieldExtrasMap = match seq.next_element::<FieldExtrasMap>() {
                    Ok(Some(map)) => map,
                    _ => HashMap::new(),
                };
                let fields = base
                    .into_iter()
                    .map(|(k, (field_type, required))| {
                        let (secret, default) = extras.get(&k).cloned().unwrap_or((false, None));
                        (
                            k,
                            WasmConfigFieldSchema {
                                field_type,
                                required,
                                secret,
                                default,
                            },
                        )
                    })
                    .collect();
                Ok(WasmConfigSchema { fields, strict })
            }
        }
        deserializer.deserialize_tuple(3, BinaryVisitor)
    }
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
                secret: false,
                default: None,
            },
        );
        self
    }

    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    pub fn validate(&self) -> Result<(), WasmHostError> {
        for (field, spec) in &self.fields {
            if field.trim().is_empty() {
                return Err(WasmHostError::InvalidManifest(
                    "config_schema field name cannot be empty".to_owned(),
                ));
            }
            if let Some(ref default_val) = spec.default {
                let val = unwrap_raw_config_value(default_val);
                if !matches_config_value_type(val, spec.field_type) {
                    return Err(WasmHostError::InvalidManifest(format!(
                        "config_schema field `{field}` default value expected {}, got {}",
                        spec.field_type.as_str(),
                        val.kind()
                    )));
                }
            }
        }
        Ok(())
    }

    fn check_required(
        &self,
        plugin_name: &str,
        is_present_non_null: impl Fn(&str) -> bool,
    ) -> Result<(), WasmHostError> {
        for (field, spec) in &self.fields {
            if spec.required && !spec.has_non_null_default() && !is_present_non_null(field) {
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
                if spec.required && !spec.has_non_null_default() {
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
        let value = if config_bytes.is_empty() {
            None
        } else {
            Some(decode_postcard::<ConfigValue>(config_bytes).map_err(|e| e.with_context(ctx()))?)
        };
        self.validate_config_value(plugin_name, value.as_ref())
            .map_err(|e| e.with_context(ctx()))
    }

    pub fn validate_config_entries(
        &self,
        plugin_name: &str,
        entries: &[WasmConfigEntry],
    ) -> Result<(), WasmHostError> {
        let ctx = || WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init);
        if entries.is_empty()
            || (entries.len() == 1
                && entries[0].key.is_empty()
                && matches!(entries[0].value, WasmConfigValue::Null))
        {
            return self
                .validate_config_value(plugin_name, None)
                .map_err(|e| e.with_context(ctx()));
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
    pub fn with_envs(
        mut self,
        entries: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        self.env
            .extend(entries.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }
    pub fn with_arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }
    pub fn with_args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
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
        for (k, v) in &self.env {
            if k.trim().is_empty() {
                return Err(WasmHostError::InvalidManifest(
                    "wasi.env key cannot be empty".to_owned(),
                ));
            }
            if k.contains('=') || k.contains('\0') {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasi.env key {k:?} cannot contain '=' or NUL"
                )));
            }
            if v.contains('\0') {
                return Err(WasmHostError::InvalidManifest(format!(
                    "wasi.env value for key {k:?} cannot contain NUL"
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
        const MAX_ITEM: usize = 4 * 1024;
        const MAX_TOTAL: usize = 64 * 1024;

        let is_logger = matches!(
            (ceiling.stdio_mode, self.stdio_mode),
            (
                WasmWasiStdioMode::BoundedLogger,
                WasmWasiStdioMode::BoundedLogger
            )
        );
        let stdio_mode = if is_logger {
            WasmWasiStdioMode::BoundedLogger
        } else {
            WasmWasiStdioMode::Drop
        };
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
            let mut eligible: Vec<_> = self
                .env
                .iter()
                .filter(|(k, v)| {
                    ceiling.env.contains_key(*k) && k.len().saturating_add(v.len()) <= MAX_ITEM
                })
                .collect();
            eligible.sort_unstable_by_key(|(k, _)| *k);
            let (mut total, mut out) = (0usize, HashMap::new());
            for (k, v) in eligible {
                if out.len() >= max_env_entries {
                    break;
                }
                let n = k.len().saturating_add(v.len());
                if total.saturating_add(n) <= MAX_TOTAL {
                    total += n;
                    out.insert(k.clone(), v.clone());
                }
            }
            out
        };

        let args = if !allow_args_ceiling || max_args == 0 || ceiling.args.is_empty() {
            Vec::new()
        } else {
            let allowed: HashSet<&str> = ceiling.args.iter().map(String::as_str).collect();
            let (mut total, mut out) = (0usize, Vec::new());
            for arg in &self.args {
                if out.len() >= max_args {
                    break;
                }
                if allowed.contains(arg.as_str())
                    && arg.len() <= MAX_ITEM
                    && total.saturating_add(arg.len()) <= MAX_TOTAL
                {
                    total += arg.len();
                    out.push(arg.clone());
                }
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
    pub fn with_inject(mut self, items: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.inject.extend(items.into_iter().map(Into::into));
        self
    }
    pub fn with_allowed_events(
        mut self,
        items: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_events
            .extend(items.into_iter().map(Into::into));
        self
    }
    pub fn with_allowed_outbound_hosts(
        mut self,
        items: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_outbound_hosts
            .extend(items.into_iter().map(Into::into));
        self
    }
    pub fn with_allowed_env(mut self, items: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.allowed_env.extend(items.into_iter().map(Into::into));
        self
    }
    pub fn with_allowed_kv_stores(
        mut self,
        items: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_kv_stores
            .extend(items.into_iter().map(Into::into));
        self
    }
    pub fn with_allowed_variables(
        mut self,
        items: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_variables
            .extend(items.into_iter().map(Into::into));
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
    let t = hex.trim();
    cordis_core::integrity::Blake3Hash::from_hex(t.strip_prefix("blake3:").unwrap_or(t))
        .map_err(|err| WasmHostError::InvalidManifest(format!("invalid expected_blake3: {err}")))
}

pub fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], WasmHostError> {
    let t = hex.trim();
    cordis_core::decode_hex_array::<32>(t.strip_prefix("sha256:").unwrap_or(t)).map_err(|err| {
        match err {
            cordis_core::HexDecodeError::InvalidLength { actual, .. }
            | cordis_core::HexDecodeError::OddLength { actual } => WasmHostError::InvalidManifest(
                format!("expected_sha256 must be 64 hex characters, got {actual}"),
            ),
            cordis_core::HexDecodeError::InvalidByte { .. } => WasmHostError::InvalidManifest(
                format!("expected_sha256 contains non-hex char: {hex}"),
            ),
        }
    })
}

pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    cordis_core::encode_hex_lower(digest)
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

#[cfg(not(target_arch = "wasm32"))]
mod sidecar_io {
    use super::{
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, WASM_MANIFEST_SIDECAR_EXT, WasmPluginManifest,
        decode_postcard,
    };
    use crate::error::WasmHostError;
    use std::io::Read as _;
    use std::path::{Path, PathBuf};

    fn sidecar_candidates(wasm_path: &Path) -> (PathBuf, Option<PathBuf>) {
        let mut appended = wasm_path.as_os_str().to_os_string();
        appended.push(".");
        appended.push(WASM_MANIFEST_SIDECAR_EXT);
        let alt = wasm_path.file_stem().and_then(|s| s.to_str()).map(|stem| {
            wasm_path.with_file_name(format!("{stem}.manifest.{WASM_MANIFEST_SIDECAR_EXT}"))
        });
        (PathBuf::from(appended), alt)
    }

    pub fn find_wasm_sidecar_manifest(wasm_path: &Path) -> Option<PathBuf> {
        let is_present =
            |p: &Path| p.is_file() || std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_dir());
        let (direct, alt) = sidecar_candidates(wasm_path);
        if is_present(&direct) {
            return Some(direct);
        }
        alt.filter(|p| is_present(p))
    }

    fn discover_sidecar_candidate(wasm_path: &Path) -> Result<Option<PathBuf>, WasmHostError> {
        let (direct, alt) = sidecar_candidates(wasm_path);
        for candidate in std::iter::once(direct).chain(alt) {
            match std::fs::symlink_metadata(&candidate) {
                Ok(_) => return Ok(Some(candidate)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(WasmHostError::InvalidManifest(format!(
                        "failed to inspect wasm sidecar manifest {}: {e}",
                        candidate.display()
                    )));
                }
            }
        }
        Ok(None)
    }

    pub(crate) fn open_regular_file_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
            const FLAGS: i32 = 0x10000 | 0x800;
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
            const FLAGS: i32 = 0x20000 | 0x800;
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "dragonfly"
            ))]
            const FLAGS: i32 = 0x0100 | 0x0004;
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

    pub(crate) fn read_regular_file_bounded_io(
        path: &Path,
        max_bytes: usize,
    ) -> Result<Vec<u8>, WasmHostError> {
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

    pub fn load_wasm_sidecar_manifest_confined(
        wasm_path: &Path,
        base_dir: Option<&Path>,
        max_bytes: usize,
    ) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
        let canonical_base = base_dir
            .map(|base| {
                std::fs::canonicalize(base).map_err(|err| {
                    WasmHostError::CapabilityDenied(format!(
                        "failed to canonicalize wasm sidecar base directory {}: {err}",
                        base.display()
                    ))
                })
            })
            .transpose()?;
        let lookup = match canonical_base.as_ref() {
            Some(base) if !wasm_path.is_absolute() => base.join(wasm_path),
            _ => wasm_path.to_path_buf(),
        };
        let Some(sidecar_path) = discover_sidecar_candidate(&lookup)? else {
            return Ok(None);
        };
        let read_path = if let Some(ref base) = canonical_base {
            let target = std::fs::canonicalize(&sidecar_path).map_err(|err| {
                WasmHostError::CapabilityDenied(format!(
                    "failed to canonicalize wasm sidecar manifest {} within base directory {}: {err}",
                    sidecar_path.display(),
                    base.display()
                ))
            })?;
            if !target.starts_with(base) || target == *base {
                return Err(WasmHostError::CapabilityDenied(format!(
                    "wasm sidecar manifest {} resolves to {} which escapes base directory {}",
                    sidecar_path.display(),
                    target.display(),
                    base.display()
                )));
            }
            target
        } else {
            sidecar_path
        };
        let bytes =
            read_regular_file_bounded_io(&read_path, max_bytes).map_err(|err| match err {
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

    pub fn load_wasm_sidecar_manifest(
        wasm_path: &Path,
    ) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
        load_wasm_sidecar_manifest_confined(wasm_path, None, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use sidecar_io::read_regular_file_bounded_io;
#[cfg(not(target_arch = "wasm32"))]
pub use sidecar_io::{
    find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, load_wasm_sidecar_manifest_confined,
};

pub mod signature {
    use super::{WasmManifestSignature, WasmPluginManifest, WasmWasiStdioMode};
    use crate::error::WasmHostError;
    use cordis_core::integrity::{
        Blake3Hash, Blake3Hasher, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, blake3_hash,
    };
    use serde::{Deserialize, Serialize};
    use std::collections::{HashMap, HashSet};
    use std::path::{Path, PathBuf};
    #[cfg(not(target_arch = "wasm32"))]
    use std::sync::Arc;

    pub const WASM_SIGNATURE_ENVELOPE_VERSION: u16 = 1;
    pub const WASM_SIGNATURE_CONTEXT: &[u8] = b"cordis:wasm:plugin:v1";
    pub const WASM_SIGNATURE_SIDECAR_EXT: &str = "sig";

    const SIGNING_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:sig-envelope:v1\0";
    const MANIFEST_DOMAIN_V1: &[u8] = b"cordis:wasm:manifest-sig:v1\0";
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

    impl WasmSignatureEnvelope {
        pub fn signing_payload(
            version: u16,
            key_id: &Blake3Hash,
            artifact_digest: &Blake3Hash,
            plugin_name: Option<&str>,
        ) -> Blake3Hash {
            let mut h = Blake3Hasher::new();
            h.update(SIGNING_PAYLOAD_DOMAIN)
                .update(&version.to_le_bytes())
                .update(key_id.as_bytes())
                .update(artifact_digest.as_bytes());
            hash_opt_str(&mut h, plugin_name);
            h.finalize()
        }

        fn sign_with(
            secret_key: &MlDsa65SecretKey,
            wasm_bytes: &[u8],
            plugin_name: Option<String>,
            deterministic: bool,
        ) -> Result<Self, WasmHostError> {
            let key_id = secret_key.public_key().key_id();
            let artifact_digest = blake3_hash(wasm_bytes);
            let payload = Self::signing_payload(
                WASM_SIGNATURE_ENVELOPE_VERSION,
                &key_id,
                &artifact_digest,
                plugin_name.as_deref(),
            );
            let signature =
                sign_ml_dsa_65_digest(secret_key, &payload, WASM_SIGNATURE_CONTEXT, deterministic)
                    .map_err(|reason| WasmHostError::InvalidSignatureEnvelope { reason })?;
            Ok(Self {
                version: WASM_SIGNATURE_ENVELOPE_VERSION,
                key_id,
                artifact_digest,
                plugin_name,
                signature,
            })
        }

        #[cfg(not(target_arch = "wasm32"))]
        pub fn sign(
            secret_key: &MlDsa65SecretKey,
            wasm_bytes: &[u8],
            plugin_name: Option<String>,
        ) -> Result<Self, WasmHostError> {
            Self::sign_with(secret_key, wasm_bytes, plugin_name, false)
        }

        pub fn sign_deterministic(
            secret_key: &MlDsa65SecretKey,
            wasm_bytes: &[u8],
            plugin_name: Option<String>,
        ) -> Result<Self, WasmHostError> {
            Self::sign_with(secret_key, wasm_bytes, plugin_name, true)
        }

        pub fn to_postcard(&self) -> Result<Vec<u8>, WasmHostError> {
            postcard::to_allocvec(self).map_err(WasmHostError::Postcard)
        }

        pub fn from_postcard(bytes: &[u8]) -> Result<Self, WasmHostError> {
            decode_versioned_postcard_envelope(
                bytes,
                WASM_SIGNATURE_ENVELOPE_VERSION,
                |e: &Self| e.version,
                "signature envelope",
            )
            .map_err(|reason| WasmHostError::InvalidSignatureEnvelope { reason })
        }

        pub fn sidecar_path_for(wasm_path: &Path) -> PathBuf {
            let mut os = wasm_path.as_os_str().to_os_string();
            os.push(".");
            os.push(WASM_SIGNATURE_SIDECAR_EXT);
            PathBuf::from(os)
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WasmTrustBundle {
        pub keys: Vec<MlDsa65PublicKey>,
    }

    #[derive(Debug, Clone, Default)]
    pub struct WasmTrustStore {
        keys: HashMap<Blake3Hash, MlDsa65PublicKey>,
    }

    impl WasmTrustStore {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn insert(&mut self, public_key: MlDsa65PublicKey) -> Blake3Hash {
            let key_id = public_key.key_id();
            self.keys.insert(key_id, public_key);
            key_id
        }
        pub fn with_key(mut self, public_key: MlDsa65PublicKey) -> Self {
            self.insert(public_key);
            self
        }
        pub fn extend_from(&mut self, other: WasmTrustStore) {
            self.keys.extend(other.keys);
        }
        #[inline]
        pub fn get(&self, key_id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
            self.keys.get(key_id)
        }
        #[inline]
        pub fn contains(&self, key_id: &Blake3Hash) -> bool {
            self.keys.contains_key(key_id)
        }
        pub fn remove(&mut self, key_id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
            self.keys.remove(key_id)
        }
        #[inline]
        pub fn len(&self) -> usize {
            self.keys.len()
        }
        #[inline]
        pub fn is_empty(&self) -> bool {
            self.keys.is_empty()
        }
        pub fn key_ids(&self) -> impl Iterator<Item = &Blake3Hash> {
            self.keys.keys()
        }

        pub fn to_postcard(&self) -> Result<Vec<u8>, WasmHostError> {
            let mut pairs: Vec<_> = self.keys.iter().map(|(&id, pk)| (id, pk)).collect();
            pairs.sort_by_key(|(id, _)| *id);
            let bundle = WasmTrustBundle {
                keys: pairs.into_iter().map(|(_, pk)| pk.clone()).collect(),
            };
            postcard::to_allocvec(&bundle).map_err(WasmHostError::Postcard)
        }

        pub fn from_postcard(bytes: &[u8]) -> Result<Self, WasmHostError> {
            if let Ok((pk, [])) = postcard::take_from_bytes::<MlDsa65PublicKey>(bytes) {
                return Ok(Self::new().with_key(pk));
            }
            if let Ok((bundle, [])) = postcard::take_from_bytes::<WasmTrustBundle>(bytes) {
                let mut store = Self::new();
                for pk in bundle.keys {
                    store.insert(pk);
                }
                return Ok(store);
            }
            if let Ok(pk) = MlDsa65PublicKey::try_from_slice(bytes) {
                return Ok(Self::new().with_key(pk));
            }
            Err(WasmHostError::InvalidSignatureEnvelope {
                reason: "failed to decode ML-DSA-65 public key or trust bundle".to_owned(),
            })
        }

        #[cfg(not(target_arch = "wasm32"))]
        pub fn load_from_path(path: &Path) -> Result<Self, WasmHostError> {
            let io_err = |p: &Path, source| WasmHostError::Io {
                path: p.to_path_buf(),
                source,
            };
            let meta = std::fs::metadata(path).map_err(|e| io_err(path, e))?;
            if meta.is_file() {
                return Self::from_postcard(&std::fs::read(path).map_err(|e| io_err(path, e))?);
            }
            if meta.is_dir() {
                let mut paths: Vec<PathBuf> = std::fs::read_dir(path)
                    .map_err(|e| io_err(path, e))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| io_err(path, e))?
                    .into_iter()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_file()
                            && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                                let l = n.to_ascii_lowercase();
                                l.ends_with(".pk")
                                    || l.ends_with(".pub")
                                    || l.ends_with(".trust.postcard")
                            })
                    })
                    .collect();
                paths.sort();
                let mut store = Self::new();
                for child in paths {
                    let bytes = std::fs::read(&child).map_err(|e| io_err(&child, e))?;
                    store.extend_from(Self::from_postcard(&bytes)?);
                }
                return Ok(store);
            }
            Err(WasmHostError::InvalidSignatureEnvelope {
                reason: format!(
                    "trust key path {} is neither a regular file nor a directory",
                    path.display()
                ),
            })
        }

        pub fn verify_envelope(
            &self,
            wasm_bytes: &[u8],
            envelope: &WasmSignatureEnvelope,
            expected_plugin_name: Option<&str>,
        ) -> Result<VerifiedWasmArtifact, WasmHostError> {
            self.verify_envelope_with_digest(
                blake3_hash(wasm_bytes),
                envelope,
                expected_plugin_name,
            )
        }

        pub fn verify_envelope_with_digest(
            &self,
            actual_digest: Blake3Hash,
            envelope: &WasmSignatureEnvelope,
            expected_plugin_name: Option<&str>,
        ) -> Result<VerifiedWasmArtifact, WasmHostError> {
            if envelope.version != WASM_SIGNATURE_ENVELOPE_VERSION {
                return Err(WasmHostError::InvalidSignatureEnvelope {
                    reason: format!(
                        "unsupported signature envelope version {} (expected {})",
                        envelope.version, WASM_SIGNATURE_ENVELOPE_VERSION
                    ),
                });
            }
            if actual_digest != envelope.artifact_digest {
                return Err(WasmHostError::DigestMismatch {
                    expected: envelope.artifact_digest,
                    actual: actual_digest,
                });
            }
            let pk = self
                .get(&envelope.key_id)
                .ok_or(WasmHostError::UntrustedKey {
                    key_id: envelope.key_id,
                })?;
            let payload = WasmSignatureEnvelope::signing_payload(
                envelope.version,
                &envelope.key_id,
                &envelope.artifact_digest,
                envelope.plugin_name.as_deref(),
            );
            if !pk.verify(
                payload.as_bytes(),
                &envelope.signature,
                WASM_SIGNATURE_CONTEXT,
            ) {
                return Err(WasmHostError::InvalidSignature {
                    key_id: envelope.key_id,
                });
            }
            if let Some(expected) = expected_plugin_name
                && envelope.plugin_name.as_deref() != Some(expected)
            {
                return Err(WasmHostError::PluginNameMismatch {
                    expected: expected.to_owned(),
                    actual: envelope.plugin_name.clone(),
                });
            }
            Ok(VerifiedWasmArtifact {
                digest: actual_digest,
                signer_key_id: Some(envelope.key_id),
            })
        }
    }

    fn hash_sorted_set(h: &mut Blake3Hasher, set: &HashSet<String>) {
        let mut items: Vec<&str> = set.iter().map(String::as_str).collect();
        items.sort_unstable();
        h.update(&(items.len() as u64).to_le_bytes());
        for item in items {
            h.update_len_prefixed(item.as_bytes());
        }
    }

    fn hash_opt_str(h: &mut Blake3Hasher, value: Option<&str>) {
        match value {
            Some(s) => {
                h.update(&[1u8]).update_len_prefixed(s.as_bytes());
            }
            None => {
                h.update(&[0u8]);
            }
        }
    }

    fn hash_opt_u64(h: &mut Blake3Hasher, value: Option<u64>) {
        match value {
            Some(v) => {
                h.update(&[1u8]).update(&v.to_le_bytes());
            }
            None => {
                h.update(&[0u8]);
            }
        }
    }

    fn hash_manifest_signing_fields(
        h: &mut Blake3Hasher,
        domain: &[u8],
        key_id: &Blake3Hash,
        artifact_digest: &Blake3Hash,
        m: &WasmPluginManifest,
    ) {
        h.update(domain)
            .update(key_id.as_bytes())
            .update(artifact_digest.as_bytes())
            .update_len_prefixed(m.name.as_bytes());
        for set in [
            &m.inject,
            &m.allowed_events,
            &m.allowed_outbound_hosts,
            &m.allowed_env,
            &m.allowed_kv_stores,
            &m.allowed_variables,
        ] {
            hash_sorted_set(h, set);
        }
        hash_opt_str(h, m.fs_root.as_deref());
        hash_opt_str(h, m.profile.map(|p| p.as_str()));
        match m.limits.as_ref() {
            Some(l) => {
                h.update(&[1u8]);
                for val in [
                    l.max_memory_bytes.map(|v| v as u64),
                    l.max_payload_bytes.map(|v| v as u64),
                    l.max_stdio_line_bytes.map(|v| v as u64),
                    l.max_stdio_buffer_bytes.map(|v| v as u64),
                    l.max_subscriptions.map(|v| v as u64),
                    l.max_event_hops.map(u64::from),
                    l.max_routes_per_plugin.map(|v| v as u64),
                    l.max_head_hooks_per_plugin.map(|v| v as u64),
                    l.max_active_timers.map(|v| v as u64),
                    l.min_timer_interval_ms,
                    l.event_queue_capacity.map(|v| v as u64),
                    l.max_concurrent_instances.map(|v| v as u64),
                    l.max_table_elements.map(u64::from),
                    l.max_instances.map(|v| v as u64),
                    l.max_tables.map(|v| v as u64),
                    l.max_memories.map(|v| v as u64),
                    l.init_fuel,
                    l.initial_fuel,
                    l.dispose_fuel,
                    l.epoch_deadline,
                ] {
                    hash_opt_u64(h, val);
                }
            }
            None => {
                h.update(&[0u8]);
            }
        }
        match m.wasi.as_ref() {
            Some(w) => {
                let mode = match w.stdio_mode {
                    WasmWasiStdioMode::Drop => 0u8,
                    WasmWasiStdioMode::BoundedLogger => 1u8,
                };
                h.update(&[
                    1u8,
                    mode,
                    u8::from(w.allow_stdout),
                    u8::from(w.allow_stderr),
                    u8::from(w.allow_wall_clock),
                    u8::from(w.allow_monotonic_clock),
                ]);
                hash_opt_u64(h, w.max_stdio_line_bytes.map(|v| v as u64));
                hash_opt_u64(h, w.max_stdio_buffer_bytes.map(|v| v as u64));
                let mut env: Vec<(&str, &str)> = w
                    .env
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                env.sort_unstable_by_key(|(k, _)| *k);
                h.update(&(env.len() as u64).to_le_bytes());
                for (k, v) in env {
                    h.update_len_prefixed(k.as_bytes())
                        .update_len_prefixed(v.as_bytes());
                }
                h.update(&(w.args.len() as u64).to_le_bytes());
                for arg in &w.args {
                    h.update_len_prefixed(arg.as_bytes());
                }
            }
            None => {
                h.update(&[0u8]);
            }
        }
    }

    pub fn manifest_signing_payload(
        key_id: &Blake3Hash,
        artifact_digest: &Blake3Hash,
        manifest: &WasmPluginManifest,
    ) -> Blake3Hash {
        let mut h = Blake3Hasher::new();
        hash_manifest_signing_fields(
            &mut h,
            MANIFEST_DOMAIN_V2,
            key_id,
            artifact_digest,
            manifest,
        );
        match manifest.config_schema.as_ref() {
            Some(schema) => {
                h.update(&[1u8, u8::from(schema.strict)]);
                let mut fields: Vec<_> =
                    schema.fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
                fields.sort_unstable_by_key(|(k, _)| *k);
                h.update(&(fields.len() as u64).to_le_bytes());
                for (k, f) in fields {
                    h.update_len_prefixed(k.as_bytes())
                        .update_len_prefixed(f.field_type.as_str().as_bytes())
                        .update(&[u8::from(f.required)]);
                }
            }
            None => {
                h.update(&[0u8]);
            }
        }
        h.finalize()
    }

    fn sign_manifest_with(
        secret_key: &MlDsa65SecretKey,
        wasm_bytes: &[u8],
        manifest: &WasmPluginManifest,
        deterministic: bool,
    ) -> Result<WasmManifestSignature, WasmHostError> {
        let pk = secret_key.public_key();
        let payload = manifest_signing_payload(&pk.key_id(), &blake3_hash(wasm_bytes), manifest);
        let sig =
            sign_ml_dsa_65_digest(secret_key, &payload, WASM_SIGNATURE_CONTEXT, deterministic)
                .map_err(|reason| WasmHostError::InvalidSignatureEnvelope { reason })?;
        Ok(WasmManifestSignature {
            algorithm: "ml-dsa-65".to_owned(),
            public_key: pk.to_bytes().to_vec(),
            signature: sig.as_bytes().to_vec(),
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_manifest_ml_dsa_65_signature(
        secret_key: &MlDsa65SecretKey,
        wasm_bytes: &[u8],
        manifest: &WasmPluginManifest,
    ) -> Result<WasmManifestSignature, WasmHostError> {
        sign_manifest_with(secret_key, wasm_bytes, manifest, false)
    }

    pub fn sign_manifest_ml_dsa_65_signature_deterministic(
        secret_key: &MlDsa65SecretKey,
        wasm_bytes: &[u8],
        manifest: &WasmPluginManifest,
    ) -> Result<WasmManifestSignature, WasmHostError> {
        sign_manifest_with(secret_key, wasm_bytes, manifest, true)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn ml_dsa_65_signature_verifier(
        trust_store: Arc<WasmTrustStore>,
    ) -> crate::loader::WasmSignatureVerifier {
        Arc::new(move |wasm_bytes, manifest, manifest_sig| {
            verify_manifest_ml_dsa_65_signature(
                wasm_bytes,
                manifest,
                manifest_sig,
                Some(&trust_store),
            )
        })
    }

    pub fn verify_manifest_ml_dsa_65_signature(
        wasm_bytes: &[u8],
        manifest: &WasmPluginManifest,
        manifest_sig: &WasmManifestSignature,
        trust_store: Option<&WasmTrustStore>,
    ) -> Result<(), String> {
        verify_manifest_ml_dsa_65_signature_with_digest(
            blake3_hash(wasm_bytes),
            manifest,
            manifest_sig,
            trust_store,
        )
        .map(|_| ())
    }

    pub fn verify_manifest_ml_dsa_65_signature_with_digest(
        artifact_digest: Blake3Hash,
        manifest: &WasmPluginManifest,
        manifest_sig: &WasmManifestSignature,
        trust_store: Option<&WasmTrustStore>,
    ) -> Result<Blake3Hash, String> {
        if !manifest_sig.algorithm.eq_ignore_ascii_case("ml-dsa-65") {
            return Err(format!(
                "unsupported signature algorithm {:?} (expected \"ml-dsa-65\")",
                manifest_sig.algorithm
            ));
        }
        let pk = MlDsa65PublicKey::try_from_slice(&manifest_sig.public_key)
            .map_err(|err| format!("invalid ML-DSA-65 public key: {err}"))?;
        let key_id = pk.key_id();
        if let Some(store) = trust_store
            && !store.contains(&key_id)
        {
            return Err(format!("untrusted ML-DSA-65 signing key {key_id}"));
        }
        let sig = MlDsa65Signature::try_from_slice(&manifest_sig.signature)
            .map_err(|err| format!("invalid ML-DSA-65 signature: {err}"))?;
        let payload_v2 = manifest_signing_payload(&key_id, &artifact_digest, manifest);
        if pk.verify(payload_v2.as_bytes(), &sig, WASM_SIGNATURE_CONTEXT) {
            return Ok(key_id);
        }
        if manifest.config_schema.is_none() {
            let mut h = Blake3Hasher::new();
            hash_manifest_signing_fields(
                &mut h,
                MANIFEST_DOMAIN_V1,
                &key_id,
                &artifact_digest,
                manifest,
            );
            if pk.verify(h.finalize().as_bytes(), &sig, WASM_SIGNATURE_CONTEXT) {
                return Ok(key_id);
            }
        }
        Err(format!(
            "ML-DSA-65 signature verification failed for key {key_id}"
        ))
    }

    #[inline]
    pub(crate) fn sign_ml_dsa_65_digest(
        secret_key: &MlDsa65SecretKey,
        digest: &Blake3Hash,
        context: &[u8],
        deterministic: bool,
    ) -> Result<MlDsa65Signature, String> {
        #[cfg(not(target_arch = "wasm32"))]
        let res = if deterministic {
            secret_key.sign_deterministic(digest.as_bytes(), context)
        } else {
            secret_key.sign(digest.as_bytes(), context)
        };
        #[cfg(target_arch = "wasm32")]
        let res = {
            let _ = deterministic;
            secret_key.sign_deterministic(digest.as_bytes(), context)
        };
        res.map_err(|e| e.to_string())
    }

    pub(crate) fn decode_versioned_postcard_envelope<T: for<'de> Deserialize<'de>>(
        bytes: &[u8],
        expected_version: u16,
        get_version: impl FnOnce(&T) -> u16,
        label: &str,
    ) -> Result<T, String> {
        let (env, trailing): (T, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|e| format!("failed to decode {label}: {e}"))?;
        if !trailing.is_empty() {
            return Err(format!(
                "{label} has {} unexpected trailing byte(s)",
                trailing.len()
            ));
        }
        let version = get_version(&env);
        if version != expected_version {
            return Err(format!(
                "unsupported {label} version {version} (expected {expected_version})"
            ));
        }
        Ok(env)
    }

    pub fn blake3_bytes(data: &[u8]) -> [u8; 32] {
        *blake3_hash(data).as_bytes()
    }

    #[inline]
    pub fn blake3_hex(data: &[u8]) -> String {
        blake3_hash(data).to_hex()
    }
}

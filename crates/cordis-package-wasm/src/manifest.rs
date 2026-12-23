use crate::abi::{WasmConfigEntry, WasmConfigValue};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::limits::WasmResourceProfile;
use cordis_core::Inject;
use cordis_spec::ConfigValue;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub use cordis_core::integrity::constant_time_eq_32;

pub const WASM_MANIFEST_SIDECAR_EXT: &str = "postcard";
pub const DEFAULT_MAX_SIDECAR_MANIFEST_BYTES: usize = 64 * 1024;

macro_rules! opt_builders {
    ($($fn:ident($arg:ident: $ty:ty) => $f:ident = $v:expr;)*) => {
        $(
            pub fn $fn(mut self, $arg: $ty) -> Self {
                self.$f = $v;
                self
            }
        )*
    };
}
macro_rules! set_builders {
    ($($fn:ident => $f:ident),+ $(,)?) => {
        $(
            pub fn $fn(mut self, items: impl IntoIterator<Item = impl Into<String>>) -> Self {
                self.$f.extend(items.into_iter().map(Into::into));
                self
            }
        )+
    };
}

fn inv(msg: impl Into<String>) -> WasmHostError {
    WasmHostError::InvalidManifest(msg.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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
impl<'de> Deserialize<'de> for WasmConfigFieldType {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            struct V;
            impl serde::de::Visitor<'_> for V {
                type Value = WasmConfigFieldType;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a config_schema field type string")
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    WasmConfigFieldType::parse(v)
                        .ok_or_else(|| E::custom(format!("unknown config_schema type `{v}`")))
                }
            }
            return d.deserialize_str(V);
        }
        #[derive(Deserialize)]
        enum BinaryFieldType {
            String,
            Int,
            Float,
            Number,
            Bool,
            Array,
            Object,
            Any,
        }
        Ok(match BinaryFieldType::deserialize(d)? {
            BinaryFieldType::String => Self::String,
            BinaryFieldType::Int => Self::Int,
            BinaryFieldType::Float => Self::Float,
            BinaryFieldType::Number => Self::Number,
            BinaryFieldType::Bool => Self::Bool,
            BinaryFieldType::Array => Self::Array,
            BinaryFieldType::Object => Self::Object,
            BinaryFieldType::Any => Self::Any,
        })
    }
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
            .is_some_and(|v| !matches!(unwrap_raw(v), ConfigValue::Null))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WasmConfigSchema {
    pub fields: HashMap<String, WasmConfigFieldSchema>,
    pub strict: bool,
}
struct HumanConfigValue(ConfigValue);
impl<'de> Deserialize<'de> for HumanConfigValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ConfigValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON-compatible config default value")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ConfigValue::Null)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ConfigValue::Null)
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(ConfigValue::Bool(v))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(ConfigValue::Int(v))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(i64::try_from(v)
                    .map(ConfigValue::Int)
                    .unwrap_or(ConfigValue::Float(v as f64)))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(ConfigValue::Float(v))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ConfigValue::String(v.to_owned()))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(ConfigValue::String(v))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(item) = seq.next_element::<HumanConfigValue>()? {
                    items.push(item.0);
                }
                Ok(ConfigValue::Array(items))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some((k, v)) = map.next_entry::<String, HumanConfigValue>()? {
                    entries.push((k, v.0));
                }
                Ok(ConfigValue::object(entries))
            }
        }
        d.deserialize_any(V).map(Self)
    }
}
fn deserialize_opt_human_config_value<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ConfigValue>, D::Error> {
    Option::<HumanConfigValue>::deserialize(d).map(|o| o.map(|v| v.0))
}
#[derive(Deserialize)]
struct HumanFieldSchema {
    #[serde(rename = "type")]
    field_type: WasmConfigFieldType,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    secret: bool,
    #[serde(default, deserialize_with = "deserialize_opt_human_config_value")]
    default: Option<ConfigValue>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum HumanFieldSpec {
    Shorthand(WasmConfigFieldType),
    Full(HumanFieldSchema),
}
impl From<HumanFieldSpec> for WasmConfigFieldSchema {
    fn from(spec: HumanFieldSpec) -> Self {
        match spec {
            HumanFieldSpec::Shorthand(ty) => Self::optional(ty),
            HumanFieldSpec::Full(f) => Self {
                field_type: f.field_type,
                required: f.required,
                secret: f.secret,
                default: f.default,
            },
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HumanSchema {
    #[serde(default)]
    fields: HashMap<String, HumanFieldSpec>,
    #[serde(default)]
    strict: bool,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum HumanSchemaInput {
    Full(HumanSchema),
    Flat(HashMap<String, HumanFieldSpec>),
}
#[derive(Serialize)]
struct HumanSchemaRef<'a> {
    fields: &'a HashMap<String, WasmConfigFieldSchema>,
    strict: bool,
}

impl Serialize for WasmConfigSchema {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return HumanSchemaRef {
                fields: &self.fields,
                strict: self.strict,
            }
            .serialize(s);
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
        let mut t = s.serialize_tuple(3)?;
        t.serialize_element(&base)?;
        t.serialize_element(&self.strict)?;
        t.serialize_element(&extras)?;
        t.end()
    }
}
impl<'de> Deserialize<'de> for WasmConfigSchema {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let (raw_fields, strict) = match HumanSchemaInput::deserialize(d)? {
                HumanSchemaInput::Full(h) => (h.fields, h.strict),
                HumanSchemaInput::Flat(fields) => (fields, false),
            };
            let fields = raw_fields
                .into_iter()
                .map(|(k, v)| (k, WasmConfigFieldSchema::from(v)))
                .collect();
            return Ok(Self { fields, strict });
        }
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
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
                let extras: HashMap<String, (bool, Option<ConfigValue>)> =
                    seq.next_element().ok().flatten().unwrap_or_default();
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
        d.deserialize_tuple(3, V)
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
                return Err(inv("config_schema field name cannot be empty"));
            }
            if let Some(ref d) = spec.default {
                let v = unwrap_raw(d);
                if !matches_cv(v, spec.field_type) {
                    return Err(inv(format!(
                        "config_schema field `{field}` default value expected {}, got {}",
                        spec.field_type.as_str(),
                        v.kind()
                    )));
                }
            }
        }
        Ok(())
    }
    fn check_req(&self, plugin: &str, present: impl Fn(&str) -> bool) -> Result<(), WasmHostError> {
        for (f, s) in &self.fields {
            if s.required && !s.has_non_null_default() && !present(f) {
                return Err(inv(format!(
                    "wasm plugin `{plugin}`: missing required config field `{f}` (expected {})",
                    s.field_type.as_str()
                )));
            }
        }
        Ok(())
    }
    fn check_field(
        &self,
        plugin: &str,
        key: &str,
        is_null: bool,
        kind: &str,
        ok: impl FnOnce(WasmConfigFieldType) -> bool,
    ) -> Result<(), WasmHostError> {
        if let Some(s) = self.fields.get(key) {
            if is_null {
                if s.required && !s.has_non_null_default() {
                    return Err(inv(format!(
                        "wasm plugin `{plugin}`: required config field `{key}` cannot be null"
                    )));
                }
            } else if !ok(s.field_type) {
                return Err(inv(format!(
                    "wasm plugin `{plugin}`: config field `{key}` expected {}, got {kind}",
                    s.field_type.as_str()
                )));
            }
        } else if self.strict {
            return Err(inv(format!(
                "wasm plugin `{plugin}`: unknown config field `{key}` rejected by strict config_schema"
            )));
        }
        Ok(())
    }
    pub fn validate_config_value(
        &self,
        plugin: &str,
        config: Option<&ConfigValue>,
    ) -> Result<(), WasmHostError> {
        match config.map(unwrap_raw) {
            None | Some(ConfigValue::Null) => self.check_req(plugin, |_| false),
            Some(ConfigValue::Object(es)) => {
                self.check_req(plugin, |f| {
                    !matches!(es.get(f).map(unwrap_raw), None | Some(ConfigValue::Null))
                })?;
                for (k, v) in es.as_slice() {
                    let v = unwrap_raw(v);
                    self.check_field(plugin, k, matches!(v, ConfigValue::Null), v.kind(), |t| {
                        matches_cv(v, t)
                    })?;
                }
                Ok(())
            }
            Some(o) => Err(inv(format!(
                "wasm plugin `{plugin}`: config must be an object when `config_schema` is declared, got {}",
                o.kind()
            ))),
        }
    }
    pub fn validate_config_entries(
        &self,
        plugin: &str,
        entries: &[WasmConfigEntry],
    ) -> Result<(), WasmHostError> {
        let wrap = |e: WasmHostError| {
            e.with_context(WasmErrorContext::new(plugin, WasmLifecycleStage::Init))
        };
        if entries.is_empty()
            || (entries.len() == 1
                && entries[0].key.is_empty()
                && matches!(entries[0].value, WasmConfigValue::Null))
        {
            return self.validate_config_value(plugin, None).map_err(wrap);
        }
        let mut by_key = HashMap::with_capacity(entries.len());
        for e in entries {
            if e.key.is_empty() {
                return Err(wrap(inv(format!(
                    "wasm plugin `{plugin}`: config must be an object when `config_schema` is declared, got {}",
                    wcv_kind(&e.value)
                ))));
            }
            if by_key.insert(e.key.as_str(), &e.value).is_some() {
                return Err(wrap(inv(format!(
                    "wasm plugin `{plugin}`: duplicate config field `{}`",
                    e.key
                ))));
            }
        }
        self.check_req(plugin, |f| {
            !matches!(by_key.get(f), None | Some(WasmConfigValue::Null))
        })
        .map_err(wrap)?;
        for e in entries {
            self.check_field(
                plugin,
                &e.key,
                matches!(e.value, WasmConfigValue::Null),
                wcv_kind(&e.value),
                |t| matches_wcv(&e.value, t),
            )
            .map_err(wrap)?;
        }
        Ok(())
    }
}

fn wcv_kind(v: &WasmConfigValue) -> &'static str {
    match v {
        WasmConfigValue::Null => "null",
        WasmConfigValue::Bool(_) => "bool",
        WasmConfigValue::Int(_) => "int",
        WasmConfigValue::Float(_) => "float",
        WasmConfigValue::String(_) => "string",
        WasmConfigValue::Array(_) => "array",
        WasmConfigValue::Object(_) => "object",
    }
}
fn matches_wcv(v: &WasmConfigValue, t: WasmConfigFieldType) -> bool {
    match t {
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
fn matches_cv(v: &ConfigValue, t: WasmConfigFieldType) -> bool {
    match t {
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
fn unwrap_raw(mut v: &ConfigValue) -> &ConfigValue {
    while let ConfigValue::RawValue(i) = v {
        v = i;
    }
    v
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
        Self {
            stdio_mode: WasmWasiStdioMode::BoundedLogger,
            allow_stdout: true,
            allow_stderr: true,
            ..Self::default()
        }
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
            return Err(inv(
                "wasi.max_stdio_line_bytes cannot exceed wasi.max_stdio_buffer_bytes",
            ));
        }
        for (k, v) in &self.env {
            if k.trim().is_empty() {
                return Err(inv("wasi.env key cannot be empty"));
            }
            if k.contains(['=', '\0']) {
                return Err(inv(format!("wasi.env key {k:?} cannot contain '=' or NUL")));
            }
            if v.contains('\0') {
                return Err(inv(format!(
                    "wasi.env value for key {k:?} cannot contain NUL"
                )));
            }
        }
        if self.args.iter().any(|a| a.contains('\0')) {
            return Err(inv("wasi.args entry cannot contain NUL"));
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn clamp_to(
        &self,
        ceiling: &Self,
        out_c: bool,
        err_c: bool,
        env_c: bool,
        args_c: bool,
        wall_c: bool,
        mono_c: bool,
        max_env: usize,
        max_args: usize,
        line_c: usize,
        buf_c: usize,
    ) -> Self {
        const MAX_ITEM: usize = 4 * 1024;
        const MAX_TOTAL: usize = 64 * 1024;
        let is_log = matches!(
            (ceiling.stdio_mode, self.stdio_mode),
            (
                WasmWasiStdioMode::BoundedLogger,
                WasmWasiStdioMode::BoundedLogger
            )
        );
        let eff_buf = ceiling
            .max_stdio_buffer_bytes
            .map_or(buf_c, |c| c.min(buf_c));
        let res_buf = self
            .max_stdio_buffer_bytes
            .map_or(eff_buf, |r| r.min(eff_buf));
        let eff_line = ceiling
            .max_stdio_line_bytes
            .map_or(line_c, |c| c.min(line_c))
            .min(res_buf);
        let res_line = self
            .max_stdio_line_bytes
            .map_or(eff_line, |r| r.min(eff_line));
        let mut env = HashMap::new();
        if env_c && max_env > 0 && !ceiling.env.is_empty() {
            let mut el: Vec<_> = self
                .env
                .iter()
                .filter(|(k, v)| ceiling.env.contains_key(*k) && k.len() + v.len() <= MAX_ITEM)
                .collect();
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
                if allowed.contains(a.as_str())
                    && a.len() <= MAX_ITEM
                    && tot.saturating_add(a.len()) <= MAX_TOTAL
                {
                    tot += a.len();
                    args.push(a.clone());
                }
            }
        }
        Self {
            stdio_mode: if is_log {
                WasmWasiStdioMode::BoundedLogger
            } else {
                WasmWasiStdioMode::Drop
            },
            allow_stdout: is_log && self.allow_stdout && ceiling.allow_stdout && out_c,
            allow_stderr: is_log && self.allow_stderr && ceiling.allow_stderr && err_c,
            env,
            args,
            allow_wall_clock: self.allow_wall_clock && ceiling.allow_wall_clock && wall_c,
            allow_monotonic_clock: self.allow_monotonic_clock
                && ceiling.allow_monotonic_clock
                && mono_c,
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
            ($($f:ident),+ $(,)?) => {
                $(
                    if self.$f == Some(0) {
                        return Err(inv(concat!("limits.", stringify!($f), " must be greater than 0")));
                    }
                )+
            };
        }
        nz!(
            max_memory_bytes,
            max_payload_bytes,
            max_stdio_line_bytes,
            max_stdio_buffer_bytes,
            max_head_hooks_per_plugin,
            event_queue_capacity,
            max_concurrent_instances,
            max_table_elements,
            max_instances,
            max_tables,
            max_memories,
            init_fuel,
            initial_fuel,
            dispose_fuel,
            epoch_deadline
        );
        if let (Some(l), Some(b)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
            && l > b
        {
            return Err(inv(
                "limits.max_stdio_line_bytes cannot exceed limits.max_stdio_buffer_bytes",
            ));
        }
        Ok(())
    }
}

fn deserialize_hex_or_bytes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    if !d.is_human_readable() {
        return Vec::<u8>::deserialize(d);
    }
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a hex string or byte sequence")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            decode_hex_bytes(v).map_err(E::custom)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(b) = seq.next_element::<u8>()? {
                out.push(b);
            }
            Ok(out)
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            Ok(v.to_vec())
        }
    }
    d.deserialize_any(V)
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
        Self {
            name: name.into(),
            ..Self::default()
        }
    }
    set_builders!(
        with_inject => inject,
        with_allowed_events => allowed_events,
        with_allowed_outbound_hosts => allowed_outbound_hosts,
        with_allowed_env => allowed_env,
        with_allowed_kv_stores => allowed_kv_stores,
        with_allowed_variables => allowed_variables,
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
                return Err(inv(msg));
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

pub fn parse_blake3_hex(hex: &str) -> Result<cordis_core::integrity::Blake3Hash, WasmHostError> {
    let t = hex.trim();
    cordis_core::integrity::Blake3Hash::from_hex(t.strip_prefix("blake3:").unwrap_or(t))
        .map_err(|e| inv(format!("invalid expected_blake3: {e}")))
}
pub fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], WasmHostError> {
    let t = hex.trim();
    cordis_core::decode_hex_array::<32>(t.strip_prefix("sha256:").unwrap_or(t)).map_err(|e| match e
    {
        cordis_core::HexDecodeError::InvalidLength { actual, .. }
        | cordis_core::HexDecodeError::OddLength { actual } => inv(format!(
            "expected_sha256 must be 64 hex characters, got {actual}"
        )),
        cordis_core::HexDecodeError::InvalidByte { .. } => {
            inv(format!("expected_sha256 contains non-hex char: {hex}"))
        }
    })
}
pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    cordis_core::encode_hex_lower(digest)
}
pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, WasmHostError> {
    let t = hex.trim();
    if t.is_empty() {
        return Err(inv(
            "hex byte field must be a non-empty even-length hex string",
        ));
    }
    cordis_core::decode_hex_bytes(t).map_err(|e| match e {
        cordis_core::HexDecodeError::InvalidByte { .. } => {
            inv("hex byte field contains non-hex character")
        }
        _ => inv("hex byte field must be a non-empty even-length hex string"),
    })
}

#[cfg(not(target_arch = "wasm32"))]
mod sidecar_io {
    use super::{
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, WASM_MANIFEST_SIDECAR_EXT, WasmPluginManifest, inv,
    };
    use crate::abi::decode_postcard;
    use crate::error::WasmHostError;
    use std::io::Read as _;
    use std::path::{Path, PathBuf};

    fn sidecar_candidates(p: &Path) -> (PathBuf, Option<PathBuf>) {
        let mut os = p.as_os_str().to_os_string();
        os.push(".");
        os.push(WASM_MANIFEST_SIDECAR_EXT);
        let alt = p
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| p.with_file_name(format!("{s}.manifest.{WASM_MANIFEST_SIDECAR_EXT}")));
        (PathBuf::from(os), alt)
    }
    pub fn find_wasm_sidecar_manifest(p: &Path) -> Option<PathBuf> {
        let ok = |x: &Path| x.is_file() || std::fs::symlink_metadata(x).is_ok_and(|m| !m.is_dir());
        let (direct, alt) = sidecar_candidates(p);
        if ok(&direct) {
            Some(direct)
        } else {
            alt.filter(|x| ok(x))
        }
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
    pub fn read_regular_file_bounded_io(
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
        let len = meta.len();
        if len > max_bytes as u64 {
            return Err(WasmHostError::FileTooLarge {
                path: path.to_path_buf(),
                actual_bytes: len,
                max_bytes,
            });
        }
        let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(max_bytes).min(max_bytes));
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
        let base = base_dir
            .map(|b| {
                std::fs::canonicalize(b).map_err(|e| {
                    WasmHostError::CapabilityDenied(format!(
                        "failed to canonicalize wasm sidecar base directory {}: {e}",
                        b.display()
                    ))
                })
            })
            .transpose()?;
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
                Err(e) => {
                    return Err(inv(format!(
                        "failed to inspect wasm sidecar manifest {}: {e}",
                        c.display()
                    )));
                }
            }
        }
        let Some(sp) = sidecar else {
            return Ok(None);
        };
        let read_path = if let Some(ref b) = base {
            let t = std::fs::canonicalize(&sp).map_err(|e| {
                WasmHostError::CapabilityDenied(format!(
                    "failed to canonicalize wasm sidecar manifest {} within base directory {}: {e}",
                    sp.display(),
                    b.display()
                ))
            })?;
            if !t.starts_with(b) || t == *b {
                return Err(WasmHostError::CapabilityDenied(format!(
                    "wasm sidecar manifest {} resolves to {} which escapes base directory {}",
                    sp.display(),
                    t.display(),
                    b.display()
                )));
            }
            t
        } else {
            sp
        };
        let bytes = read_regular_file_bounded_io(&read_path, max_bytes).map_err(|e| match e {
            WasmHostError::FileTooLarge { .. } => e,
            WasmHostError::Io { source, .. } => inv(format!(
                "failed to read wasm sidecar manifest {}: {source}",
                read_path.display()
            )),
            o => o,
        })?;
        let manifest: WasmPluginManifest = decode_postcard(&bytes).map_err(|e| {
            inv(format!(
                "failed to decode postcard wasm sidecar manifest {}: {e}",
                read_path.display()
            ))
        })?;
        manifest.validate().map_err(|e| {
            inv(format!(
                "invalid wasm sidecar manifest {}: {e}",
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
pub use sidecar_io::{
    find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, load_wasm_sidecar_manifest_confined,
    read_regular_file_bounded_io,
};

pub mod signature {
    use super::{WasmManifestSignature, WasmPluginManifest, WasmWasiStdioMode};
    use crate::error::WasmHostError;
    use cordis_core::codec::{decode_postcard, encode_postcard};
    use cordis_core::integrity::{
        Blake3Hash, Blake3Hasher, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, blake3_hash,
    };
    use cordis_spec::ConfigValue;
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
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WasmTrustBundle {
        pub keys: Vec<MlDsa65PublicKey>,
    }
    #[derive(Debug, Clone, Default)]
    pub struct WasmTrustStore {
        keys: HashMap<Blake3Hash, MlDsa65PublicKey>,
    }

    impl WasmSignatureEnvelope {
        pub fn signing_payload(
            v: u16,
            key_id: &Blake3Hash,
            digest: &Blake3Hash,
            name: Option<&str>,
        ) -> Blake3Hash {
            let mut h = Blake3Hasher::new();
            h.update(SIGNING_PAYLOAD_DOMAIN)
                .update(&v.to_le_bytes())
                .update(key_id.as_bytes())
                .update(digest.as_bytes());
            hash_opt_str(&mut h, name);
            h.finalize()
        }
        fn sign_with(
            sk: &MlDsa65SecretKey,
            wasm: &[u8],
            plugin_name: Option<String>,
            det: bool,
        ) -> Result<Self, WasmHostError> {
            let (key_id, artifact_digest) = (sk.public_key().key_id(), blake3_hash(wasm));
            let p = Self::signing_payload(
                WASM_SIGNATURE_ENVELOPE_VERSION,
                &key_id,
                &artifact_digest,
                plugin_name.as_deref(),
            );
            let signature = sign_ml_dsa_65_digest(sk, &p, WASM_SIGNATURE_CONTEXT, det)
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
            sk: &MlDsa65SecretKey,
            wasm: &[u8],
            plugin_name: Option<String>,
        ) -> Result<Self, WasmHostError> {
            Self::sign_with(sk, wasm, plugin_name, false)
        }
        pub fn sign_deterministic(
            sk: &MlDsa65SecretKey,
            wasm: &[u8],
            plugin_name: Option<String>,
        ) -> Result<Self, WasmHostError> {
            Self::sign_with(sk, wasm, plugin_name, true)
        }
        pub fn to_postcard(&self) -> Result<Vec<u8>, WasmHostError> {
            encode_postcard(self).map_err(WasmHostError::Postcard)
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

    impl WasmTrustStore {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn insert(&mut self, pk: MlDsa65PublicKey) -> Blake3Hash {
            let id = pk.key_id();
            self.keys.insert(id, pk);
            id
        }
        pub fn with_key(mut self, pk: MlDsa65PublicKey) -> Self {
            self.insert(pk);
            self
        }
        pub fn extend_from(&mut self, other: Self) {
            self.keys.extend(other.keys);
        }
        pub fn get(&self, id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
            self.keys.get(id)
        }
        pub fn contains(&self, id: &Blake3Hash) -> bool {
            self.keys.contains_key(id)
        }
        pub fn remove(&mut self, id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
            self.keys.remove(id)
        }
        pub fn len(&self) -> usize {
            self.keys.len()
        }
        pub fn is_empty(&self) -> bool {
            self.keys.is_empty()
        }
        pub fn key_ids(&self) -> impl Iterator<Item = &Blake3Hash> {
            self.keys.keys()
        }
        pub fn to_postcard(&self) -> Result<Vec<u8>, WasmHostError> {
            let mut pairs: Vec<_> = self.keys.iter().map(|(&id, pk)| (id, pk)).collect();
            pairs.sort_by_key(|(id, _)| *id);
            encode_postcard(&WasmTrustBundle {
                keys: pairs.into_iter().map(|(_, pk)| pk.clone()).collect(),
            })
            .map_err(WasmHostError::Postcard)
        }
        pub fn from_postcard(bytes: &[u8]) -> Result<Self, WasmHostError> {
            if let Ok(pk) = decode_postcard::<MlDsa65PublicKey>(bytes) {
                return Ok(Self::new().with_key(pk));
            }
            if let Ok(b) = decode_postcard::<WasmTrustBundle>(bytes) {
                let mut s = Self::new();
                for pk in b.keys {
                    s.insert(pk);
                }
                return Ok(s);
            }
            if let Ok(pk) = MlDsa65PublicKey::try_from_slice(bytes) {
                return Ok(Self::new().with_key(pk));
            }
            Err(WasmHostError::InvalidSignatureEnvelope {
                reason: "failed to decode ML-DSA-65 public key or trust bundle".into(),
            })
        }
        pub const DEFAULT_MAX_TRUST_STORE_FILE_BYTES: usize = 64 * 1024;
        pub const DEFAULT_MAX_TRUST_STORE_DIR_FILES: usize = 256;

        #[cfg(not(target_arch = "wasm32"))]
        pub fn load_from_path(path: &Path) -> Result<Self, WasmHostError> {
            let io = |p: &Path, source| WasmHostError::Io {
                path: p.to_path_buf(),
                source,
            };
            let meta = std::fs::metadata(path).map_err(|e| io(path, e))?;
            if meta.is_file() {
                let bytes = super::read_regular_file_bounded_io(
                    path,
                    Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES,
                )?;
                return Self::from_postcard(&bytes);
            }
            if meta.is_dir() {
                let mut paths = Vec::new();
                let mut seen_entries = 0usize;
                for entry in std::fs::read_dir(path).map_err(|e| io(path, e))? {
                    seen_entries += 1;
                    if seen_entries > Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
                        return Err(WasmHostError::InvalidSignatureEnvelope {
                            reason: format!(
                                "trust key directory {} exceeds maximum entry limit ({})",
                                path.display(),
                                Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES
                            ),
                        });
                    }
                    let entry = entry.map_err(|e| io(path, e))?;
                    let p = entry.path();
                    let matches_ext = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        let l = n.to_ascii_lowercase();
                        l.ends_with(".pk") || l.ends_with(".pub") || l.ends_with(".trust.postcard")
                    });
                    if !matches_ext {
                        continue;
                    }
                    let ft = entry.file_type().map_err(|e| io(&p, e))?;
                    if ft.is_dir() {
                        continue;
                    }
                    if ft.is_symlink() {
                        return Err(io(
                            &p,
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                format!(
                                    "trust key path {} must be a regular file, not a symlink",
                                    p.display()
                                ),
                            ),
                        ));
                    }
                    paths.push(p);
                }
                paths.sort();
                let mut store = Self::new();
                for p in paths {
                    let bytes = super::read_regular_file_bounded_io(
                        &p,
                        Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES,
                    )?;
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
            wasm: &[u8],
            env: &WasmSignatureEnvelope,
            expected_name: Option<&str>,
        ) -> Result<VerifiedWasmArtifact, WasmHostError> {
            self.verify_envelope_with_digest(blake3_hash(wasm), env, expected_name)
        }
        pub fn verify_envelope_with_digest(
            &self,
            actual: Blake3Hash,
            env: &WasmSignatureEnvelope,
            expected_name: Option<&str>,
        ) -> Result<VerifiedWasmArtifact, WasmHostError> {
            if env.version != WASM_SIGNATURE_ENVELOPE_VERSION {
                return Err(WasmHostError::InvalidSignatureEnvelope {
                    reason: format!(
                        "unsupported signature envelope version {} (expected {WASM_SIGNATURE_ENVELOPE_VERSION})",
                        env.version
                    ),
                });
            }
            if actual != env.artifact_digest {
                return Err(WasmHostError::DigestMismatch {
                    expected: env.artifact_digest,
                    actual,
                });
            }
            let pk = self
                .get(&env.key_id)
                .ok_or(WasmHostError::UntrustedKey { key_id: env.key_id })?;
            let payload = WasmSignatureEnvelope::signing_payload(
                env.version,
                &env.key_id,
                &env.artifact_digest,
                env.plugin_name.as_deref(),
            );
            if !pk.verify(payload.as_bytes(), &env.signature, WASM_SIGNATURE_CONTEXT) {
                return Err(WasmHostError::InvalidSignature { key_id: env.key_id });
            }
            if let Some(exp) = expected_name
                && env.plugin_name.as_deref() != Some(exp)
            {
                return Err(WasmHostError::PluginNameMismatch {
                    expected: exp.to_owned(),
                    actual: env.plugin_name.clone(),
                });
            }
            Ok(VerifiedWasmArtifact {
                digest: actual,
                signer_key_id: Some(env.key_id),
            })
        }
    }

    fn hash_sorted_set(h: &mut Blake3Hasher, set: &HashSet<String>) {
        let mut items: Vec<&str> = set.iter().map(String::as_str).collect();
        items.sort_unstable();
        h.update(&(items.len() as u64).to_le_bytes());
        for s in items {
            h.update_len_prefixed(s.as_bytes());
        }
    }
    fn hash_opt_str(h: &mut Blake3Hasher, v: Option<&str>) {
        match v {
            Some(s) => {
                h.update(&[1]).update_len_prefixed(s.as_bytes());
            }
            None => {
                h.update(&[0]);
            }
        }
    }
    fn hash_opt_u64(h: &mut Blake3Hasher, v: Option<u64>) {
        match v {
            Some(n) => {
                h.update(&[1]).update(&n.to_le_bytes());
            }
            None => {
                h.update(&[0]);
            }
        }
    }
    fn hash_config_value(h: &mut Blake3Hasher, value: &ConfigValue) {
        match value {
            ConfigValue::Null => {
                h.update(&[0]);
            }
            ConfigValue::Bool(b) => {
                h.update(&[1, u8::from(*b)]);
            }
            ConfigValue::Int(i) => {
                h.update(&[2]).update(&i.to_le_bytes());
            }
            ConfigValue::Float(f) => {
                let bits = if *f == 0.0 {
                    0.0f64.to_bits()
                } else if f.is_nan() {
                    f64::NAN.to_bits()
                } else {
                    f.to_bits()
                };
                h.update(&[3]).update(&bits.to_le_bytes());
            }
            ConfigValue::String(s) => {
                h.update(&[4]).update_len_prefixed(s.as_bytes());
            }
            ConfigValue::Array(items) => {
                h.update(&[5]).update(&(items.len() as u64).to_le_bytes());
                for item in items {
                    hash_config_value(h, item);
                }
            }
            ConfigValue::Object(obj) => {
                h.update(&[6]);
                let mut entries: Vec<(&str, &ConfigValue)> =
                    obj.iter().map(|(k, v)| (k.as_str(), v)).collect();
                entries.sort_by_key(|(k, _)| *k);
                h.update(&(entries.len() as u64).to_le_bytes());
                for (k, v) in entries {
                    h.update_len_prefixed(k.as_bytes());
                    hash_config_value(h, v);
                }
            }
            ConfigValue::JsExpr(expr) => {
                h.update(&[7]).update_len_prefixed(expr.as_bytes());
            }
            ConfigValue::RawValue(inner) => {
                h.update(&[8]);
                hash_config_value(h, inner);
            }
            ConfigValue::Opaque(id) => {
                h.update(&[9]).update(&id.to_le_bytes());
            }
        }
    }
    fn hash_manifest_fields(
        h: &mut Blake3Hasher,
        domain: &[u8],
        key_id: &Blake3Hash,
        digest: &Blake3Hash,
        m: &WasmPluginManifest,
    ) {
        h.update(domain)
            .update(key_id.as_bytes())
            .update(digest.as_bytes())
            .update_len_prefixed(m.name.as_bytes());
        for s in [
            &m.inject,
            &m.allowed_events,
            &m.allowed_outbound_hosts,
            &m.allowed_env,
            &m.allowed_kv_stores,
            &m.allowed_variables,
        ] {
            hash_sorted_set(h, s);
        }
        hash_opt_str(h, m.fs_root.as_deref());
        hash_opt_str(h, m.profile.map(|p| p.as_str()));
        match m.limits.as_ref() {
            Some(l) => {
                h.update(&[1]);
                for v in [
                    l.max_memory_bytes.map(|x| x as u64),
                    l.max_payload_bytes.map(|x| x as u64),
                    l.max_stdio_line_bytes.map(|x| x as u64),
                    l.max_stdio_buffer_bytes.map(|x| x as u64),
                    l.max_subscriptions.map(|x| x as u64),
                    l.max_event_hops.map(u64::from),
                    l.max_routes_per_plugin.map(|x| x as u64),
                    l.max_head_hooks_per_plugin.map(|x| x as u64),
                    l.max_active_timers.map(|x| x as u64),
                    l.min_timer_interval_ms,
                    l.event_queue_capacity.map(|x| x as u64),
                    l.max_concurrent_instances.map(|x| x as u64),
                    l.max_table_elements.map(u64::from),
                    l.max_instances.map(|x| x as u64),
                    l.max_tables.map(|x| x as u64),
                    l.max_memories.map(|x| x as u64),
                    l.init_fuel,
                    l.initial_fuel,
                    l.dispose_fuel,
                    l.epoch_deadline,
                ] {
                    hash_opt_u64(h, v);
                }
            }
            None => {
                h.update(&[0]);
            }
        }
        match m.wasi.as_ref() {
            Some(w) => {
                let mode = u8::from(matches!(w.stdio_mode, WasmWasiStdioMode::BoundedLogger));
                h.update(&[
                    1,
                    mode,
                    u8::from(w.allow_stdout),
                    u8::from(w.allow_stderr),
                    u8::from(w.allow_wall_clock),
                    u8::from(w.allow_monotonic_clock),
                ]);
                hash_opt_u64(h, w.max_stdio_line_bytes.map(|x| x as u64));
                hash_opt_u64(h, w.max_stdio_buffer_bytes.map(|x| x as u64));
                let mut env: Vec<_> = w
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
                for a in &w.args {
                    h.update_len_prefixed(a.as_bytes());
                }
            }
            None => {
                h.update(&[0]);
            }
        }
    }
    pub fn manifest_signing_payload(
        key_id: &Blake3Hash,
        digest: &Blake3Hash,
        m: &WasmPluginManifest,
    ) -> Blake3Hash {
        let mut h = Blake3Hasher::new();
        hash_manifest_fields(&mut h, MANIFEST_DOMAIN_V2, key_id, digest, m);
        match m.config_schema.as_ref() {
            Some(s) => {
                h.update(&[1, u8::from(s.strict)]);
                let mut fs: Vec<_> = s.fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
                fs.sort_unstable_by_key(|(k, _)| *k);
                h.update(&(fs.len() as u64).to_le_bytes());
                for (k, f) in fs {
                    h.update_len_prefixed(k.as_bytes())
                        .update_len_prefixed(f.field_type.as_str().as_bytes())
                        .update(&[u8::from(f.required), u8::from(f.secret)]);
                    match f.default.as_ref() {
                        Some(val) => {
                            h.update(&[1]);
                            hash_config_value(&mut h, val);
                        }
                        None => {
                            h.update(&[0]);
                        }
                    }
                }
            }
            None => {
                h.update(&[0]);
            }
        }
        h.finalize()
    }
    fn sign_manifest_with(
        sk: &MlDsa65SecretKey,
        wasm: &[u8],
        m: &WasmPluginManifest,
        det: bool,
    ) -> Result<WasmManifestSignature, WasmHostError> {
        let pk = sk.public_key();
        let p = manifest_signing_payload(&pk.key_id(), &blake3_hash(wasm), m);
        let sig = sign_ml_dsa_65_digest(sk, &p, WASM_SIGNATURE_CONTEXT, det)
            .map_err(|reason| WasmHostError::InvalidSignatureEnvelope { reason })?;
        Ok(WasmManifestSignature {
            algorithm: "ml-dsa-65".into(),
            public_key: pk.to_bytes().to_vec(),
            signature: sig.as_bytes().to_vec(),
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_manifest_ml_dsa_65_signature(
        sk: &MlDsa65SecretKey,
        wasm: &[u8],
        m: &WasmPluginManifest,
    ) -> Result<WasmManifestSignature, WasmHostError> {
        sign_manifest_with(sk, wasm, m, false)
    }
    pub fn sign_manifest_ml_dsa_65_signature_deterministic(
        sk: &MlDsa65SecretKey,
        wasm: &[u8],
        m: &WasmPluginManifest,
    ) -> Result<WasmManifestSignature, WasmHostError> {
        sign_manifest_with(sk, wasm, m, true)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn ml_dsa_65_signature_verifier(
        store: Arc<WasmTrustStore>,
    ) -> crate::loader::WasmSignatureVerifier {
        Arc::new(move |w, m, s| verify_manifest_ml_dsa_65_signature(w, m, s, Some(&store)))
    }
    pub fn verify_manifest_ml_dsa_65_signature(
        wasm: &[u8],
        m: &WasmPluginManifest,
        s: &WasmManifestSignature,
        store: Option<&WasmTrustStore>,
    ) -> Result<(), String> {
        verify_manifest_ml_dsa_65_signature_with_digest(blake3_hash(wasm), m, s, store).map(|_| ())
    }
    pub fn verify_manifest_ml_dsa_65_signature_with_digest(
        digest: Blake3Hash,
        m: &WasmPluginManifest,
        ms: &WasmManifestSignature,
        store: Option<&WasmTrustStore>,
    ) -> Result<Blake3Hash, String> {
        if !ms.algorithm.eq_ignore_ascii_case("ml-dsa-65") {
            return Err(format!(
                "unsupported signature algorithm {:?} (expected \"ml-dsa-65\")",
                ms.algorithm
            ));
        }
        let pk = MlDsa65PublicKey::try_from_slice(&ms.public_key)
            .map_err(|e| format!("invalid ML-DSA-65 public key: {e}"))?;
        let key_id = pk.key_id();
        if let Some(s) = store
            && !s.contains(&key_id)
        {
            return Err(format!("untrusted ML-DSA-65 signing key {key_id}"));
        }
        let sig = MlDsa65Signature::try_from_slice(&ms.signature)
            .map_err(|e| format!("invalid ML-DSA-65 signature: {e}"))?;
        let p2 = manifest_signing_payload(&key_id, &digest, m);
        if pk.verify(p2.as_bytes(), &sig, WASM_SIGNATURE_CONTEXT) {
            return Ok(key_id);
        }
        if m.config_schema.is_none() {
            let mut h = Blake3Hasher::new();
            hash_manifest_fields(&mut h, MANIFEST_DOMAIN_V1, &key_id, &digest, m);
            if pk.verify(h.finalize().as_bytes(), &sig, WASM_SIGNATURE_CONTEXT) {
                return Ok(key_id);
            }
        }
        Err(format!(
            "ML-DSA-65 signature verification failed for key {key_id}"
        ))
    }
    pub(crate) fn sign_ml_dsa_65_digest(
        sk: &MlDsa65SecretKey,
        digest: &Blake3Hash,
        ctx: &[u8],
        det: bool,
    ) -> Result<MlDsa65Signature, String> {
        #[cfg(not(target_arch = "wasm32"))]
        let r = if det {
            sk.sign_deterministic(digest.as_bytes(), ctx)
        } else {
            sk.sign(digest.as_bytes(), ctx)
        };
        #[cfg(target_arch = "wasm32")]
        let r = {
            let _ = det;
            sk.sign_deterministic(digest.as_bytes(), ctx)
        };
        r.map_err(|e| e.to_string())
    }
    pub(crate) fn decode_versioned_postcard_envelope<T: for<'de> Deserialize<'de>>(
        bytes: &[u8],
        expected_v: u16,
        get_v: impl FnOnce(&T) -> u16,
        label: &str,
    ) -> Result<T, String> {
        let env: T = decode_postcard(bytes).map_err(|e| {
            if matches!(e, postcard::Error::DeserializeBadEncoding) {
                format!(
                    "failed to decode {label} (invalid encoding or unexpected trailing byte): {e}"
                )
            } else {
                format!("failed to decode {label}: {e}")
            }
        })?;
        let v = get_v(&env);
        if v != expected_v {
            return Err(format!(
                "unsupported {label} version {v} (expected {expected_v})"
            ));
        }
        Ok(env)
    }
    pub fn blake3_hex(data: &[u8]) -> String {
        blake3_hash(data).to_hex()
    }
}

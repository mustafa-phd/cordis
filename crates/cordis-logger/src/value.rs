mod trace;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::format::{
    TextSink, write_bindings_json_into, write_escaped_json_error, write_escaped_json_string,
    write_js_number,
};
use crate::level::LoggerLevel;

pub(crate) use trace::{SyncTraceContextGuard, enter_sync_trace_context, write_hex_lower};
pub use trace::{TraceContext, current_trace_context, with_sync_trace_context};
#[cfg(not(target_arch = "wasm32"))]
pub use trace::{scope_trace_context, spawn_with_trace_context};

/// Severity method name (`error`, `warn`, `info`, `debug`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LoggerType {
    Error,
    Warn,
    Info,
    Debug,
}

impl LoggerType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }

    pub const fn level(self) -> LoggerLevel {
        match self {
            Self::Error => LoggerLevel::Error,
            Self::Warn => LoggerLevel::Warn,
            Self::Info => LoggerLevel::Info,
            Self::Debug => LoggerLevel::Debug,
        }
    }
}

impl fmt::Display for LoggerType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured error representation supporting `cause`, `AggregateError`, `SuppressedError`,
/// and own enumerable properties.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogError {
    /// Optional identity for deduplicating shared causes or cyclic graphs.
    pub id: Option<u64>,
    pub name: String,
    pub message: String,
    pub stack: Option<String>,
    pub cause: Option<Box<LogError>>,
    /// Non-`None` only for `AggregateError`.
    pub errors: Option<Vec<LogError>>,
    /// Non-`None` only for `SuppressedError`: `(suppressed, error)`.
    pub suppressed: Option<(Box<LogError>, Box<LogError>)>,
    /// Own enumerable properties attached to this error object.
    #[serde(default)]
    pub properties: BTreeMap<String, LogValue>,
}

impl LogError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            id: None,
            name: "Error".to_string(),
            message: message.into(),
            stack: None,
            cause: None,
            errors: None,
            suppressed: None,
            properties: BTreeMap::new(),
        }
    }

    pub fn with_id(mut self, id: u64) -> Self {
        self.id = Some(id);
        self
    }

    pub fn with_stack(mut self, stack: impl Into<String>) -> Self {
        self.stack = Some(stack.into());
        self
    }

    pub fn with_cause(mut self, cause: LogError) -> Self {
        self.cause = Some(Box::new(cause));
        self
    }

    pub fn with_property(mut self, key: impl Into<String>, value: LogValue) -> Self {
        self.properties.insert(key.into(), value);
        self
    }

    pub fn with_properties<K, I>(mut self, properties: I) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        for (k, v) in properties {
            self.properties.insert(k.into(), v);
        }
        self
    }

    pub fn aggregate(errors: Vec<LogError>, message: impl Into<String>) -> Self {
        Self {
            id: None,
            name: "AggregateError".to_string(),
            message: message.into(),
            stack: None,
            cause: None,
            errors: Some(errors),
            suppressed: None,
            properties: BTreeMap::new(),
        }
    }

    pub fn suppressed(error: LogError, suppressed: LogError, message: impl Into<String>) -> Self {
        Self {
            id: None,
            name: "SuppressedError".to_string(),
            message: message.into(),
            stack: None,
            cause: None,
            errors: None,
            suppressed: Some((Box::new(suppressed), Box::new(error))),
            properties: BTreeMap::new(),
        }
    }

    pub fn display_text(&self) -> String {
        if let Some(stack) = &self.stack
            && !stack.is_empty()
        {
            return stack.clone();
        }
        if self.message.is_empty() {
            self.name.clone()
        } else {
            format!("{}: {}", self.name, self.message)
        }
    }
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            f.write_str(&self.name)
        } else {
            write!(f, "{}: {}", self.name, self.message)
        }
    }
}

/// Structured log argument value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LogValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// BigInt decimal representation (serialized as `"<digits>n"` in `%o`/`%O`).
    BigInt(String),
    String(String),
    Error(LogError),
    Array(Vec<LogValue>),
    Object(BTreeMap<String, LogValue>),
    /// Sentinel for circular object references.
    Circular,
    /// Sentinel for values that fail formatting.
    Unformattable,
    /// Non-plain structured object (class instance, custom-prototype object, or tagged map).
    TaggedObject {
        tag: String,
        fields: BTreeMap<String, LogValue>,
    },
    /// Atomic timestamp/date value (ISO-8601 string, never traversed by path redaction).
    Date(String),
    /// Atomic binary byte buffer (e.g., `Uint8Array` / `ArrayBuffer`, never traversed by path redaction).
    Bytes(Vec<u8>),
}

impl From<&str> for LogValue {
    fn from(s: &str) -> Self {
        Self::String(s.to_string())
    }
}

impl From<String> for LogValue {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

impl From<i64> for LogValue {
    fn from(n: i64) -> Self {
        Self::Int(n)
    }
}

impl From<f64> for LogValue {
    fn from(n: f64) -> Self {
        Self::Float(n)
    }
}

impl From<bool> for LogValue {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<LogError> for LogValue {
    fn from(err: LogError) -> Self {
        Self::Error(err)
    }
}

impl LogValue {
    pub fn object<K, I>(fields: I) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        Self::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    pub fn tagged_object<K, I>(tag: impl Into<String>, fields: I) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        Self::TaggedObject {
            tag: tag.into(),
            fields: fields.into_iter().map(|(k, v)| (k.into(), v)).collect(),
        }
    }

    pub fn date(iso: impl Into<String>) -> Self {
        Self::Date(iso.into())
    }

    pub fn bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Bytes(bytes.into())
    }

    pub fn is_object_like(&self) -> bool {
        matches!(
            self,
            Self::Array(_)
                | Self::Object(_)
                | Self::TaggedObject { .. }
                | Self::Error(_)
                | Self::Circular
        )
    }

    pub fn to_display_string(&self) -> String {
        let mut out = String::new();
        self.write_display_into(&mut out);
        out
    }

    pub(crate) fn write_display_into<S: TextSink>(&self, out: &mut S) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Float(n) => write_js_number(out, *n),
            Self::BigInt(s) | Self::String(s) | Self::Date(s) => out.push_str(s),
            Self::Bytes(bytes) => {
                let _ = write!(out, "[Bytes({})]", bytes.len());
            }
            Self::Error(err) => {
                let _ = write!(out, "{err}");
            }
            Self::Array(_) | Self::Object(_) => out.push_str("[object Object]"),
            Self::TaggedObject { tag, .. } => {
                if tag.is_empty() {
                    out.push_str("[object Object]");
                } else {
                    out.push_str("[object ");
                    out.push_str(tag);
                    out.push_char(']');
                }
            }
            Self::Circular => out.push_str("[Circular]"),
            Self::Unformattable => out.push_str("[unformattable]"),
        }
    }

    pub fn to_number(&self) -> f64 {
        match self {
            Self::Null => 0.0,
            Self::Bool(true) => 1.0,
            Self::Bool(false) => 0.0,
            Self::Int(n) => *n as f64,
            Self::Float(n) => *n,
            Self::BigInt(s) => s.parse::<f64>().unwrap_or(f64::NAN),
            Self::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    0.0
                } else {
                    trimmed.parse::<f64>().unwrap_or(f64::NAN)
                }
            }
            _ => f64::NAN,
        }
    }

    /// Serializes a [`LogValue`] to JSON-like string matching `packages/logger/src/index.ts:L63-L74`.
    pub fn stringify(&self) -> Result<String, &'static str> {
        let mut out = String::new();
        self.write_stringify_into(&mut out)?;
        Ok(out)
    }

    pub(crate) fn write_stringify_into<S: TextSink>(
        &self,
        out: &mut S,
    ) -> Result<(), &'static str> {
        match self {
            Self::Null => {
                out.push_str("null");
                Ok(())
            }
            Self::Bool(true) => {
                out.push_str("true");
                Ok(())
            }
            Self::Bool(false) => {
                out.push_str("false");
                Ok(())
            }
            Self::Int(n) => {
                let _ = write!(out, "{n}");
                Ok(())
            }
            Self::Float(n) => {
                if n.is_finite() {
                    write_js_number(out, *n);
                } else {
                    out.push_str("null");
                }
                Ok(())
            }
            Self::BigInt(s) => {
                out.push_char('"');
                out.push_str(s);
                out.push_str("n\"");
                Ok(())
            }
            Self::String(s) | Self::Date(s) => {
                write_escaped_json_string(out, s);
                Ok(())
            }
            Self::Bytes(bytes) => {
                out.push_char('[');
                for (idx, b) in bytes.iter().enumerate() {
                    if idx > 0 {
                        out.push_char(',');
                    }
                    let _ = write!(out, "{b}");
                }
                out.push_char(']');
                Ok(())
            }
            Self::Error(err) => {
                write_escaped_json_error(out, err);
                Ok(())
            }
            Self::Circular => {
                out.push_str("\"[Circular]\"");
                Ok(())
            }
            Self::Unformattable => Err("unformattable"),
            Self::Array(items) => {
                out.push_char('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push_char(',');
                    }
                    item.write_stringify_into(out)?;
                }
                out.push_char(']');
                Ok(())
            }
            Self::Object(map) | Self::TaggedObject { fields: map, .. } => {
                write_bindings_json_into(out, map)
            }
        }
    }
}

/// Structured log record emitted by [`crate::Logger`] and delivered to exporters.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// Monotonically increasing sequence number assigned on dispatch.
    pub sn: u64,
    /// Dispatch timestamp in milliseconds since the Unix epoch.
    pub ts: u64,
    /// Logger name.
    pub name: Arc<str>,
    /// Severity method name.
    pub kind: LoggerType,
    /// Numeric severity level (`LoggerLevel`).
    pub level: u8,
    /// Raw arguments passed to the log call.
    pub args: Vec<LogValue>,
    /// Optional originating fiber identifier.
    pub fiber: Option<String>,
    /// Structured key-value bindings inherited from parent and child loggers.
    pub bindings: Arc<BTreeMap<String, LogValue>>,
    /// Optional W3C trace identifier (32 lowercase hex characters).
    pub trace_id: Option<String>,
    /// Optional W3C span identifier (16 lowercase hex characters).
    pub span_id: Option<String>,
    /// Optional W3C trace flags byte.
    pub trace_flags: Option<u8>,
}

#[derive(Serialize)]
struct MessageHumanRef<'a> {
    sn: u64,
    ts: u64,
    name: &'a str,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: &'a [LogValue],
    fiber: &'a Option<String>,
    bindings: &'a BTreeMap<String, LogValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span_id: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_flags: &'a Option<u8>,
}

#[derive(Serialize)]
struct MessageBinaryRef<'a> {
    sn: u64,
    ts: u64,
    name: &'a str,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: &'a [LogValue],
    fiber: &'a Option<String>,
    bindings: &'a BTreeMap<String, LogValue>,
    trace_id: &'a Option<String>,
    span_id: &'a Option<String>,
    trace_flags: &'a Option<u8>,
}

#[derive(Deserialize)]
struct MessageWire {
    sn: u64,
    ts: u64,
    name: String,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: Vec<LogValue>,
    fiber: Option<String>,
    #[serde(default)]
    bindings: BTreeMap<String, LogValue>,
    #[serde(default)]
    trace_id: Option<String>,
    #[serde(default)]
    span_id: Option<String>,
    #[serde(default)]
    trace_flags: Option<u8>,
}

#[derive(Deserialize)]
struct LegacyMessageWire {
    sn: u64,
    ts: u64,
    name: String,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: Vec<LogValue>,
    fiber: Option<String>,
    #[serde(default)]
    bindings: BTreeMap<String, LogValue>,
}

impl Serialize for Message {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            MessageHumanRef {
                sn: self.sn,
                ts: self.ts,
                name: &self.name,
                kind: self.kind,
                level: self.level,
                args: &self.args,
                fiber: &self.fiber,
                bindings: &self.bindings,
                trace_id: &self.trace_id,
                span_id: &self.span_id,
                trace_flags: &self.trace_flags,
            }
            .serialize(serializer)
        } else {
            MessageBinaryRef {
                sn: self.sn,
                ts: self.ts,
                name: &self.name,
                kind: self.kind,
                level: self.level,
                args: &self.args,
                fiber: &self.fiber,
                bindings: &self.bindings,
                trace_id: &self.trace_id,
                span_id: &self.span_id,
                trace_flags: &self.trace_flags,
            }
            .serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Message {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = MessageWire::deserialize(deserializer)?;
        Ok(Self {
            sn: wire.sn,
            ts: wire.ts,
            name: Arc::from(wire.name),
            kind: wire.kind,
            level: wire.level,
            args: wire.args,
            fiber: wire.fiber,
            bindings: Arc::new(wire.bindings),
            trace_id: wire.trace_id,
            span_id: wire.span_id,
            trace_flags: wire.trace_flags,
        })
    }
}

impl Message {
    /// Encodes this message using compact `postcard` binary serialization.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Decodes a [`Message`] from `postcard` binary bytes, falling back to legacy
    /// payloads encoded without trace context fields.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        match postcard::from_bytes::<Self>(bytes) {
            Ok(msg) => Ok(msg),
            Err(postcard::Error::DeserializeUnexpectedEnd) => {
                let legacy: LegacyMessageWire = postcard::from_bytes(bytes)?;
                Ok(Self {
                    sn: legacy.sn,
                    ts: legacy.ts,
                    name: Arc::from(legacy.name),
                    kind: legacy.kind,
                    level: legacy.level,
                    args: legacy.args,
                    fiber: legacy.fiber,
                    bindings: Arc::new(legacy.bindings),
                    trace_id: None,
                    span_id: None,
                    trace_flags: None,
                })
            }
            Err(err) => Err(err),
        }
    }
}

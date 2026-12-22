#![forbid(unsafe_code)]

//! Structured logging service for Cordis.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Serialize};

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
pub(crate) fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
}
pub(crate) fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(PoisonError::into_inner)
}

mod level;
mod output;
mod service;

pub use level::{LogLevelFilter, LoggerLevel, parse_log_level, resolve_env_log_filter_from};
pub use output::{
    ConsoleExporter, DEFAULT_REDACT_CENSOR, DEFAULT_REDACT_MAX_DEPTH, RedactConfig,
    detect_color_depth, detect_color_depth_from, redact_message, redact_value, render_json,
    render_pretty, sanitize_log_text,
};
#[cfg(not(target_arch = "wasm32"))]
pub use output::{FileExporter, FileExporterConfig, RotationPolicy};
pub use service::{
    C16, C256, DEFAULT_BUFFER_SIZE, DEFAULT_MAX_LENGTH, Exporter, ExporterConfig, Logger,
    LoggerService, OutputFormat, expand_error,
};

/// Severity method tag attached to each log [`Message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LoggerType {
    Error,
    Warn,
    Info,
    Debug,
}

impl LoggerType {
    pub const fn badge(self) -> char {
        match self {
            Self::Error => 'E',
            Self::Warn => 'W',
            Self::Info => 'I',
            Self::Debug => 'D',
        }
    }
}

/// Structured error value supporting `cause` chains and `AggregateError` members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogError {
    pub name: String,
    pub message: String,
    pub stack: Option<String>,
    pub cause: Option<Box<LogError>>,
    pub errors: Vec<LogError>,
}

impl LogError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            name: "Error".to_owned(),
            message: message.into(),
            stack: None,
            cause: None,
            errors: Vec::new(),
        }
    }

    pub fn display_text(&self) -> &str {
        self.stack
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.message)
    }
}

/// Dynamically typed argument or structured binding value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LogValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<LogValue>),
    Object(BTreeMap<String, LogValue>),
    Error(LogError),
}

impl LogValue {
    pub fn as_number(&self) -> f64 {
        match self {
            Self::Int(n) => *n as f64,
            Self::Float(n) => *n,
            Self::Bool(b) => f64::from(u8::from(*b)),
            Self::Null => 0.0,
            Self::String(s) => s.trim().parse::<f64>().unwrap_or(f64::NAN),
            _ => f64::NAN,
        }
    }
}

impl fmt::Display for LogValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Int(n) => write!(f, "{n}"),
            Self::Float(n) => write!(f, "{n}"),
            Self::String(s) => f.write_str(s),
            Self::Error(e) => f.write_str(e.display_text()),
            Self::Array(_) | Self::Object(_) => f.write_str(&output::to_json_value_string(self)),
        }
    }
}

macro_rules! impl_log_value_from {
    ($($ty:ty => $variant:ident ($conv:expr)),* $(,)?) => {
        $(impl From<$ty> for LogValue {
            fn from(v: $ty) -> Self { Self::$variant(($conv)(v)) }
        })*
    };
}

impl_log_value_from!(
    bool => Bool(|v| v),
    i64 => Int(|v| v),
    i32 => Int(i64::from),
    usize => Int(|v| i64::try_from(v).unwrap_or(i64::MAX)),
    f64 => Float(|v| v),
    String => String(|v| v),
    &str => String(str::to_owned),
    LogError => Error(|v| v),
);

mod arc_str_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::sync::Arc;

    pub fn serialize<S: Serializer>(v: &Arc<str>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(v.as_ref())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<str>, D::Error> {
        String::deserialize(d).map(Arc::from)
    }
}

/// Structured log record emitted by [`Logger`] and delivered to [`Exporter`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub sn: u64,
    pub ts: u64,
    #[serde(with = "arc_str_serde")]
    pub name: Arc<str>,
    #[serde(rename = "type")]
    pub kind: LoggerType,
    pub level: u8,
    pub args: Vec<LogValue>,
    pub fiber: Option<String>,
    #[serde(default)]
    pub bindings: BTreeMap<String, LogValue>,
}

impl Message {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

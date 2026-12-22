use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::ser::{Error as _, SerializeMap, SerializeSeq, SerializeStruct};
use serde::{Deserialize, Serialize};

use crate::level::LoggerLevel;

/// Serializes any `Serialize` value to compact JSON using `sonic-rs` on native targets
/// and `serde_json` on `wasm32`.
pub(crate) fn to_json_string<T: Serialize + ?Sized>(value: &T) -> Result<String, &'static str> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        sonic_rs::to_string(value).map_err(|_| "unformattable")
    }
    #[cfg(target_arch = "wasm32")]
    {
        serde_json::to_string(value).map_err(|_| "unformattable")
    }
}

pub(crate) fn write_js_number(out: &mut String, n: f64) {
    if n.is_nan() {
        out.push_str("NaN");
    } else if n.is_infinite() {
        out.push_str(if n.is_sign_positive() {
            "Infinity"
        } else {
            "-Infinity"
        });
    } else if n == 0.0 {
        out.push('0');
    } else if n.fract() == 0.0 && n.abs() < 1e20 {
        let _ = write!(out, "{n:.0}");
    } else {
        let _ = write!(out, "{n}");
    }
}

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
    pub id: Option<u64>,
    pub name: String,
    pub message: String,
    pub stack: Option<String>,
    pub cause: Option<Box<LogError>>,
    pub errors: Option<Vec<LogError>>,
    pub suppressed: Option<(Box<LogError>, Box<LogError>)>,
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

    pub fn with_properties<K: Into<String>, I: IntoIterator<Item = (K, LogValue)>>(
        mut self,
        properties: I,
    ) -> Self {
        for (k, v) in properties {
            self.properties.insert(k.into(), v);
        }
        self
    }

    pub fn aggregate(errors: Vec<LogError>, message: impl Into<String>) -> Self {
        Self {
            name: "AggregateError".to_string(),
            errors: Some(errors),
            ..Self::new(message)
        }
    }

    pub fn suppressed(error: LogError, suppressed: LogError, message: impl Into<String>) -> Self {
        Self {
            name: "SuppressedError".to_string(),
            suppressed: Some((Box::new(suppressed), Box::new(error))),
            ..Self::new(message)
        }
    }

    pub fn display_text(&self) -> String {
        if let Some(stack) = &self.stack
            && !stack.is_empty()
        {
            return stack.clone();
        }
        self.to_string()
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
    /// Atomic binary byte buffer (never traversed by path redaction).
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

/// Serde wrapper serializing [`LogValue`] with JSON semantics matching `@cordisjs/logger`.
pub(crate) struct JsonLogValue<'a>(pub(crate) &'a LogValue);

impl Serialize for JsonLogValue<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            LogValue::Null => serializer.serialize_unit(),
            LogValue::Bool(b) => serializer.serialize_bool(*b),
            LogValue::Int(n) => serializer.serialize_i64(*n),
            LogValue::Float(n) => {
                if !n.is_finite() {
                    serializer.serialize_unit()
                } else if *n == 0.0 {
                    serializer.serialize_i64(0)
                } else if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                    serializer.serialize_i64(*n as i64)
                } else {
                    serializer.serialize_f64(*n)
                }
            }
            LogValue::BigInt(s) => serializer.collect_str(&format_args!("{s}n")),
            LogValue::String(s) | LogValue::Date(s) => serializer.serialize_str(s),
            LogValue::Bytes(bytes) => bytes.serialize(serializer),
            LogValue::Error(err) => serializer.collect_str(err),
            LogValue::Circular => serializer.serialize_str("[Circular]"),
            LogValue::Unformattable => Err(S::Error::custom("unformattable")),
            LogValue::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&JsonLogValue(item))?;
                }
                seq.end()
            }
            LogValue::Object(map) | LogValue::TaggedObject { fields: map, .. } => {
                JsonBindings(map).serialize(serializer)
            }
        }
    }
}

pub(crate) struct JsonBindings<'a>(pub(crate) &'a BTreeMap<String, LogValue>);

impl Serialize for JsonBindings<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in self.0 {
            map.serialize_entry(k, &JsonLogValue(v))?;
        }
        map.end()
    }
}

pub(crate) fn write_bindings_json_or_empty(out: &mut String, map: &BTreeMap<String, LogValue>) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    match to_json_string(&JsonBindings(map)) {
        Ok(json) => out.push_str(&json),
        Err(_) => out.push_str("{}"),
    }
}

impl LogValue {
    pub fn object<K: Into<String>, I: IntoIterator<Item = (K, LogValue)>>(fields: I) -> Self {
        Self::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    pub fn tagged_object<K: Into<String>, I: IntoIterator<Item = (K, LogValue)>>(
        tag: impl Into<String>,
        fields: I,
    ) -> Self {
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

    pub(crate) fn write_display_into(&self, out: &mut String) {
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
                    let _ = write!(out, "[object {tag}]");
                }
            }
            Self::Circular => out.push_str("[Circular]"),
            Self::Unformattable => out.push_str("[unformattable]"),
        }
    }

    pub fn to_number(&self) -> f64 {
        match self {
            Self::Null | Self::Bool(false) => 0.0,
            Self::Bool(true) => 1.0,
            Self::Int(n) => *n as f64,
            Self::Float(n) => *n,
            Self::BigInt(s) => s.parse::<f64>().unwrap_or(f64::NAN),
            Self::String(s) => {
                let t = s.trim();
                if t.is_empty() {
                    0.0
                } else {
                    t.parse::<f64>().unwrap_or(f64::NAN)
                }
            }
            _ => f64::NAN,
        }
    }

    /// Serializes a [`LogValue`] to JSON-like string matching `packages/logger/src/index.ts`.
    pub fn stringify(&self) -> Result<String, &'static str> {
        to_json_string(&JsonLogValue(self))
    }
}

fn deserialize_arc_str<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Arc<str>, D::Error> {
    String::deserialize(d).map(Arc::from)
}

fn deserialize_arc_bindings<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Arc<BTreeMap<String, LogValue>>, D::Error> {
    BTreeMap::<String, LogValue>::deserialize(d).map(Arc::new)
}

/// Structured log record emitted by [`crate::Logger`] and delivered to exporters.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Message {
    pub sn: u64,
    pub ts: u64,
    #[serde(deserialize_with = "deserialize_arc_str")]
    pub name: Arc<str>,
    #[serde(rename = "type")]
    pub kind: LoggerType,
    pub level: u8,
    pub args: Vec<LogValue>,
    pub fiber: Option<String>,
    #[serde(default, deserialize_with = "deserialize_arc_bindings")]
    pub bindings: Arc<BTreeMap<String, LogValue>>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub span_id: Option<String>,
    #[serde(default)]
    pub trace_flags: Option<u8>,
}

impl Serialize for Message {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let human = serializer.is_human_readable();
        let mut s = serializer.serialize_struct("Message", 11)?;
        s.serialize_field("sn", &self.sn)?;
        s.serialize_field("ts", &self.ts)?;
        s.serialize_field("name", self.name.as_ref())?;
        s.serialize_field("type", &self.kind)?;
        s.serialize_field("level", &self.level)?;
        s.serialize_field("args", &self.args)?;
        s.serialize_field("fiber", &self.fiber)?;
        s.serialize_field("bindings", self.bindings.as_ref())?;
        if !human || self.trace_id.is_some() {
            s.serialize_field("trace_id", &self.trace_id)?;
        }
        if !human || self.span_id.is_some() {
            s.serialize_field("span_id", &self.span_id)?;
        }
        if !human || self.trace_flags.is_some() {
            s.serialize_field("trace_flags", &self.trace_flags)?;
        }
        s.end()
    }
}

type LegacyMessageTuple = (
    u64,
    u64,
    String,
    LoggerType,
    u8,
    Vec<LogValue>,
    Option<String>,
    BTreeMap<String, LogValue>,
);

impl Message {
    /// Encodes this message using compact `postcard` binary serialization.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Decodes a [`Message`] from `postcard` binary bytes, falling back to legacy
    /// 8-field payloads encoded without trace context fields.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        match postcard::from_bytes::<Self>(bytes) {
            Ok(msg) => Ok(msg),
            Err(postcard::Error::DeserializeUnexpectedEnd) => {
                let (sn, ts, name, kind, level, args, fiber, bindings): LegacyMessageTuple =
                    postcard::from_bytes(bytes)?;
                Ok(Self {
                    sn,
                    ts,
                    name: Arc::from(name),
                    kind,
                    level,
                    args,
                    fiber,
                    bindings: Arc::new(bindings),
                    trace_id: None,
                    span_id: None,
                    trace_flags: None,
                })
            }
            Err(err) => Err(err),
        }
    }
}

// ---------------------------------------------------------------------------
// W3C Trace Context
// ---------------------------------------------------------------------------

static NEXT_SPAN_ID: AtomicU64 = AtomicU64::new(1);

fn next_nonzero_span_id(parent: [u8; 8]) -> [u8; 8] {
    loop {
        let raw = NEXT_SPAN_ID.fetch_add(1, Ordering::Relaxed);
        if raw != 0 {
            let bytes = raw.to_be_bytes();
            if bytes != parent {
                return bytes;
            }
        }
    }
}

const fn decode_lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_lower_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((decode_lower_hex_nibble(hi)? << 4) | decode_lower_hex_nibble(lo)?)
}

pub(crate) fn write_hex_lower(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

/// Compact W3C Trace Context identifier triple (`trace_id`, `span_id`, `trace_flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TraceContext {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub trace_flags: u8,
}

impl TraceContext {
    pub const fn new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self {
        Self {
            trace_id,
            span_id,
            trace_flags,
        }
    }

    pub const fn is_sampled(&self) -> bool {
        (self.trace_flags & 0x01) != 0
    }

    pub fn trace_id_hex(&self) -> String {
        let mut out = String::with_capacity(32);
        write_hex_lower(&mut out, &self.trace_id);
        out
    }

    pub fn span_id_hex(&self) -> String {
        let mut out = String::with_capacity(16);
        write_hex_lower(&mut out, &self.span_id);
        out
    }

    pub fn trace_flags_hex(&self) -> String {
        let mut out = String::with_capacity(2);
        write_hex_lower(&mut out, &[self.trace_flags]);
        out
    }

    /// Parses a fixed-length 55-byte W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
    pub fn parse_traceparent(header: &str) -> Option<Self> {
        let b = header.as_bytes();
        if b.len() != 55 || b[2] != b'-' || b[35] != b'-' || b[52] != b'-' {
            return None;
        }
        if decode_lower_hex_byte(b[0], b[1])? == 0xff {
            return None;
        }
        let mut trace_id = [0u8; 16];
        for (i, slot) in trace_id.iter_mut().enumerate() {
            *slot = decode_lower_hex_byte(b[3 + i * 2], b[4 + i * 2])?;
        }
        let mut span_id = [0u8; 8];
        for (i, slot) in span_id.iter_mut().enumerate() {
            *slot = decode_lower_hex_byte(b[36 + i * 2], b[37 + i * 2])?;
        }
        if trace_id == [0u8; 16] || span_id == [0u8; 8] {
            return None;
        }
        Some(Self {
            trace_id,
            span_id,
            trace_flags: decode_lower_hex_byte(b[53], b[54])?,
        })
    }

    /// Derives a child [`TraceContext`] with a fresh, non-zero 8-byte `span_id`.
    pub fn child_span(&self) -> Self {
        Self {
            trace_id: self.trace_id,
            span_id: next_nonzero_span_id(self.span_id),
            trace_flags: self.trace_flags,
        }
    }

    pub fn to_traceparent(&self) -> String {
        let mut out = String::with_capacity(55);
        out.push_str("00-");
        write_hex_lower(&mut out, &self.trace_id);
        out.push('-');
        write_hex_lower(&mut out, &self.span_id);
        out.push('-');
        write_hex_lower(&mut out, &[self.trace_flags]);
        out
    }
}

thread_local! {
    static SYNC_TRACE_CONTEXT: RefCell<Option<TraceContext>> = const { RefCell::new(None) };
}

#[cfg(not(target_arch = "wasm32"))]
tokio::task_local! {
    static ASYNC_TRACE_CONTEXT: TraceContext;
}

pub(crate) struct SyncTraceContextGuard {
    prev: Option<TraceContext>,
    _not_send_sync: PhantomData<*const ()>,
}

impl Drop for SyncTraceContextGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        SYNC_TRACE_CONTEXT.with(|cell| {
            if let Ok(mut guard) = cell.try_borrow_mut() {
                *guard = prev;
            }
        });
    }
}

pub(crate) fn enter_sync_trace_context(ctx: TraceContext) -> SyncTraceContextGuard {
    let prev = SYNC_TRACE_CONTEXT.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut guard| guard.replace(ctx))
    });
    SyncTraceContextGuard {
        prev,
        _not_send_sync: PhantomData,
    }
}

pub fn with_sync_trace_context<R>(ctx: TraceContext, f: impl FnOnce() -> R) -> R {
    let _guard = enter_sync_trace_context(ctx);
    f()
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn scope_trace_context<F: std::future::Future>(ctx: TraceContext, fut: F) -> F::Output {
    ASYNC_TRACE_CONTEXT.scope(ctx, fut).await
}

#[cfg(not(target_arch = "wasm32"))]
pub fn spawn_with_trace_context<F>(ctx: TraceContext, fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(scope_trace_context(ctx, fut))
}

pub fn current_trace_context() -> Option<TraceContext> {
    if let Some(ctx) = SYNC_TRACE_CONTEXT.with(|cell| cell.try_borrow().ok().and_then(|g| *g)) {
        return Some(ctx);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        ASYNC_TRACE_CONTEXT.try_with(|ctx| *ctx).ok()
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}

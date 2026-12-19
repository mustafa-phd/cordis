#![forbid(unsafe_code)]

//! Structured logging service for Cordis.
//!
//! Port of `@cordisjs/logger`:
//! - [`LoggerLevel`] and [`LoggerType`] severity thresholds
//! - Deterministic `c16` / `c256` ANSI color hashing with exact JavaScript `i32` wrapping math
//! - Printf-style [`Logger::format`] with custom formatters and per-line truncation
//! - Bounded `VecDeque<Message>` ring buffer
//! - Lazy `sn`/`ts` allocation when all exporters suppress a message
//! - Error expansion (`cause`, `AggregateError`, `SuppressedError`) with cycle deduplication
//! - Per-exporter failure suppression ordered by `sn`

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// ANSI 16-color palette indices used for logger name coloring.
pub const C16: [u8; 6] = [6, 2, 3, 4, 5, 1];

/// ANSI 256-color palette indices used for logger name coloring.
pub const C256: [u8; 75] = [
    20, 21, 26, 27, 32, 33, 38, 39, 40, 41, 42, 43, 44, 45, 56, 57, 62, 63, 68, 69, 74, 75, 76, 77,
    78, 79, 80, 81, 92, 93, 98, 99, 112, 113, 129, 134, 135, 148, 149, 160, 161, 162, 163, 164,
    165, 166, 167, 168, 169, 170, 171, 172, 173, 178, 179, 184, 185, 196, 197, 198, 199, 200, 201,
    202, 203, 204, 205, 206, 207, 208, 209, 214, 215, 220, 221,
];

/// Default maximum line length before truncation in [`Logger::format`].
pub const DEFAULT_MAX_LENGTH: usize = 10_240;

/// Default bounded buffer capacity in [`LoggerService`].
pub const DEFAULT_BUFFER_SIZE: usize = 1_000;

/// Numeric severity thresholds for log filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum LoggerLevel {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl LoggerLevel {
    pub const fn as_u8(self) -> u8 {
        self as u8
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

/// Structured error representation supporting `cause`, `AggregateError`, and `SuppressedError`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

    pub fn aggregate(errors: Vec<LogError>, message: impl Into<String>) -> Self {
        Self {
            id: None,
            name: "AggregateError".to_string(),
            message: message.into(),
            stack: None,
            cause: None,
            errors: Some(errors),
            suppressed: None,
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
        }
    }

    pub fn display_text(&self) -> String {
        if let Some(stack) = &self.stack {
            if !stack.is_empty() {
                return stack.clone();
            }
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
    pub fn is_object_like(&self) -> bool {
        matches!(
            self,
            Self::Array(_) | Self::Object(_) | Self::Error(_) | Self::Circular
        )
    }

    pub fn to_display_string(&self) -> String {
        match self {
            Self::Null => "null".to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Int(n) => n.to_string(),
            Self::Float(n) => format_js_number(*n),
            Self::BigInt(s) => s.clone(),
            Self::String(s) => s.clone(),
            Self::Error(err) => err.to_string(),
            Self::Array(_) | Self::Object(_) => "[object Object]".to_string(),
            Self::Circular => "[Circular]".to_string(),
            Self::Unformattable => "[unformattable]".to_string(),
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
        match self {
            Self::Null => Ok("null".to_string()),
            Self::Bool(b) => Ok(b.to_string()),
            Self::Int(n) => Ok(n.to_string()),
            Self::Float(n) => {
                if n.is_finite() {
                    Ok(format_js_number(*n))
                } else {
                    Ok("null".to_string())
                }
            }
            Self::BigInt(s) => Ok(format!("\"{s}n\"")),
            Self::String(s) => Ok(escape_json_string(s)),
            Self::Error(err) => Ok(escape_json_string(&err.to_string())),
            Self::Circular => Ok("\"[Circular]\"".to_string()),
            Self::Unformattable => Err("unformattable"),
            Self::Array(items) => {
                let mut out = String::from("[");
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    out.push_str(&item.stringify()?);
                }
                out.push(']');
                Ok(out)
            }
            Self::Object(map) => {
                let mut out = String::from("{");
                for (idx, (k, v)) in map.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    out.push_str(&escape_json_string(k));
                    out.push(':');
                    out.push_str(&v.stringify()?);
                }
                out.push('}');
                Ok(out)
            }
        }
    }
}

fn format_js_number(n: f64) -> String {
    if n.is_nan() {
        "NaN".to_string()
    } else if n.is_infinite() {
        if n.is_sign_positive() {
            "Infinity".to_string()
        } else {
            "-Infinity".to_string()
        }
    } else if n == 0.0 {
        "0".to_string()
    } else if n.fract() == 0.0 && n.abs() < 1e20 {
        format!("{:.0}", n)
    } else {
        n.to_string()
    }
}

fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Structured log record emitted by [`Logger`] and delivered to exporters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// Monotonically increasing sequence number assigned on dispatch.
    pub sn: u64,
    /// Dispatch timestamp in milliseconds since the Unix epoch.
    pub ts: u64,
    /// Logger name.
    pub name: String,
    /// Severity method name.
    #[serde(rename = "type")]
    pub kind: LoggerType,
    /// Numeric severity level (`LoggerLevel`).
    pub level: u8,
    /// Raw arguments passed to the log call.
    pub args: Vec<LogValue>,
    /// Optional originating fiber identifier.
    pub fiber: Option<String>,
}

impl Message {
    /// Encodes this message using compact `postcard` binary serialization.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Decodes a [`Message`] from `postcard` binary bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Custom placeholder formatter callback.
pub type FormatterFn =
    Arc<dyn Fn(&LogValue, &ExporterConfig, &Message) -> Result<String, String> + Send + Sync>;

/// Serializable configuration subset for an exporter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExporterMeta {
    /// Color depth (`None` or `Some(0)` to disable, `Some(1)` for 16-color, `Some(2+)` for 256-color).
    pub colors: Option<u8>,
    /// Maximum characters per formatted line before truncation (default `10240`).
    pub max_length: Option<usize>,
    /// Per-logger severity thresholds, with `"default"` as the fallback key.
    pub levels: Option<BTreeMap<String, u8>>,
}

/// Full exporter configuration including optional custom placeholder formatters.
#[derive(Clone, Default)]
pub struct ExporterConfig {
    pub meta: ExporterMeta,
    pub formatters: BTreeMap<char, FormatterFn>,
}

impl ExporterConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_colors(mut self, colors: Option<u8>) -> Self {
        self.meta.colors = colors;
        self
    }

    pub fn with_max_length(mut self, max_length: usize) -> Self {
        self.meta.max_length = Some(max_length);
        self
    }

    pub fn with_default_level(mut self, level: u8) -> Self {
        self.meta
            .levels
            .get_or_insert_with(BTreeMap::new)
            .insert("default".to_string(), level);
        self
    }

    pub fn with_level(mut self, name: impl Into<String>, level: u8) -> Self {
        self.meta
            .levels
            .get_or_insert_with(BTreeMap::new)
            .insert(name.into(), level);
        self
    }

    pub fn with_formatter(mut self, specifier: char, formatter: FormatterFn) -> Self {
        self.formatters.insert(specifier, formatter);
        self
    }
}

/// Outcome of delivering a message to an exporter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportOutcome {
    /// Delivered synchronously.
    Delivered,
    /// Failed synchronously with an error.
    Failed(LogError),
    /// Settling asynchronously; caller will invoke [`LoggerService::resolve_export`]
    /// or [`LoggerService::reject_export`] with the returned `(exporter_id, sn)`.
    Pending,
}

/// Log exporter sink.
pub trait Exporter: Send + Sync {
    #[allow(clippy::result_large_err)]
    fn config(&self) -> Result<ExporterConfig, LogError>;
    fn export(&self, message: &Message) -> ExportOutcome;
}

/// Static utility methods and named logging facade.
#[derive(Clone)]
pub struct Logger {
    pub name: String,
    pub level: Option<u8>,
    pub fiber: Option<String>,
    service: LoggerService,
}

impl Logger {
    /// Wrap `value` in ANSI color escape sequences according to `colors`, or return
    /// `value` unchanged when color output is disabled (`None` or `Some(0)`).
    pub fn color(colors: Option<u8>, code: u8, value: &str, decoration: &str) -> String {
        let Some(depth) = colors else {
            return value.to_string();
        };
        if depth == 0 {
            return value.to_string();
        }
        let color_part = if code < 8 {
            code.to_string()
        } else {
            format!("8;5;{code}")
        };
        let dec = if depth >= 2 { decoration } else { "" };
        format!("\u{001b}[3{color_part}{dec}m{value}\u{001b}[0m")
    }

    /// Compute a deterministic ANSI palette index for `name` based on color depth `level`.
    ///
    /// Preserves exact JavaScript 32-bit signed integer wrapping arithmetic from
    /// `packages/logger/src/index.ts:L301-L309`.
    pub fn code(name: &str, level: Option<u8>) -> Option<u8> {
        let depth = level?;
        if depth == 0 {
            return None;
        }
        let mut hash: i32 = 0;
        for unit in name.encode_utf16() {
            hash = hash
                .wrapping_shl(3)
                .wrapping_sub(hash)
                .wrapping_add(unit as i32)
                .wrapping_add(13);
        }
        let palette: &[u8] = if depth >= 2 { &C256 } else { &C16 };
        let idx = (hash.unsigned_abs() as usize) % palette.len();
        Some(palette[idx])
    }

    /// Format `message` into text using `exporter.formatters` (falling back to
    /// built-in formatters) and truncating each line to `exporter.meta.max_length`
    /// (default `10240`).
    pub fn format(exporter: &ExporterConfig, message: &Message) -> String {
        let mut args: VecDeque<LogValue> = message.args.iter().cloned().collect();
        match args.front() {
            Some(LogValue::Error(err)) => {
                let text = err.display_text();
                args[0] = LogValue::String(text);
                args.push_front(LogValue::String("%s".to_string()));
            }
            Some(LogValue::String(_)) => {}
            _ => {
                args.push_front(LogValue::String("%o".to_string()));
            }
        }

        let template = match args.pop_front() {
            Some(LogValue::String(s)) => s,
            Some(other) => other.to_display_string(),
            None => String::new(),
        };

        let mut output = String::with_capacity(template.len());
        let chars: Vec<char> = template.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '%' && i + 1 < chars.len() {
                let next = chars[i + 1];
                if next == '%' {
                    output.push('%');
                    i += 2;
                    continue;
                }
                if next.is_ascii_alphabetic() {
                    if let Some(custom) = exporter.formatters.get(&next) {
                        let val = args.pop_front().unwrap_or(LogValue::Null);
                        match custom(&val, exporter, message) {
                            Ok(s) => output.push_str(&s),
                            Err(_) => output.push_str("[unformattable]"),
                        }
                        i += 2;
                        continue;
                    }
                    if is_builtin_specifier(next) {
                        let val = args.pop_front().unwrap_or(LogValue::Null);
                        output.push_str(&format_builtin(next, &val, exporter, message));
                        i += 2;
                        continue;
                    }
                }
            }
            output.push(chars[i]);
            i += 1;
        }

        let custom_o = exporter.formatters.get(&'o');
        for arg in args {
            output.push(' ');
            if arg.is_object_like() {
                if let Some(custom) = custom_o {
                    match custom(&arg, exporter, message) {
                        Ok(s) => output.push_str(&s),
                        Err(_) => output.push_str("[unformattable]"),
                    }
                } else {
                    output.push_str(&format_builtin('o', &arg, exporter, message));
                }
            } else {
                output.push_str(&arg.to_display_string());
            }
        }

        let max_length = exporter.meta.max_length.unwrap_or(DEFAULT_MAX_LENGTH);
        output
            .replace("\r\n", "\n")
            .split('\n')
            .map(|line| {
                let char_count = line.chars().count();
                if char_count > max_length {
                    let truncated: String = line.chars().take(max_length).collect();
                    format!("{truncated}...")
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn error(&self, args: Vec<LogValue>) {
        self.service.log(
            LoggerType::Error,
            LoggerLevel::Error.as_u8(),
            args,
            &self.name,
            self.level,
            self.fiber.as_deref(),
        );
    }

    pub fn warn(&self, args: Vec<LogValue>) {
        self.service.log(
            LoggerType::Warn,
            LoggerLevel::Warn.as_u8(),
            args,
            &self.name,
            self.level,
            self.fiber.as_deref(),
        );
    }

    pub fn info(&self, args: Vec<LogValue>) {
        self.service.log(
            LoggerType::Info,
            LoggerLevel::Info.as_u8(),
            args,
            &self.name,
            self.level,
            self.fiber.as_deref(),
        );
    }

    pub fn debug(&self, args: Vec<LogValue>) {
        self.service.log(
            LoggerType::Debug,
            LoggerLevel::Debug.as_u8(),
            args,
            &self.name,
            self.level,
            self.fiber.as_deref(),
        );
    }
}

fn is_builtin_specifier(ch: char) -> bool {
    matches!(ch, 's' | 'd' | 'i' | 'f' | 'o' | 'O' | 'c' | 'C')
}

fn format_builtin(
    specifier: char,
    value: &LogValue,
    exporter: &ExporterConfig,
    message: &Message,
) -> String {
    match specifier {
        's' => value.to_display_string(),
        'd' | 'i' => {
            let n = value.to_number().trunc();
            format_js_number(n)
        }
        'f' => format_js_number(value.to_number()),
        'o' | 'O' => match value.stringify() {
            Ok(s) => s,
            Err(_) => value.to_display_string(),
        },
        'c' => String::new(),
        'C' => {
            let code = Logger::code(&message.name, exporter.meta.colors).unwrap_or(0);
            Logger::color(exporter.meta.colors, code, &value.to_display_string(), "")
        }
        _ => format!("%{specifier}"),
    }
}

/// Flattens nested `cause`, `AggregateError`, and `SuppressedError` structures into
/// occurrence order, visiting each identified error at most once.
pub fn expand_error(error: &LogError) -> Vec<LogError> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    expand_error_inner(error, &mut visited, &mut out);
    out
}

fn expand_error_inner(error: &LogError, visited: &mut HashSet<u64>, out: &mut Vec<LogError>) {
    if let Some(id) = error.id {
        if !visited.insert(id) {
            return;
        }
    }

    if let Some(cause) = &error.cause {
        expand_error_inner(cause, visited, out);
        out.push(error.clone());
        return;
    }

    if error.name == "AggregateError" {
        if let Some(members) = &error.errors {
            for member in members {
                expand_error_inner(member, visited, out);
            }
            return;
        }
    } else if error.name == "SuppressedError" {
        if let Some((suppressed, err)) = &error.suppressed {
            expand_error_inner(suppressed, visited, out);
            expand_error_inner(err, visited, out);
            return;
        }
    }

    out.push(error.clone());
}

/// Hyphenates a camelCase or underscore identifier (matching `cosmokit`'s `hyphenate`).
pub fn hyphenate(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && chars[idx - 1] != '-' && chars[idx - 1] != '_' && chars[idx - 1] != ':' {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' {
            out.push('-');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Clock source for timestamping log messages (injectable for deterministic testing).
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Debug, Default, Clone, Copy)]
struct ExporterState {
    success: u64,
    reported: Option<u64>,
}

struct RegisteredExporter {
    id: u64,
    exporter: Arc<dyn Exporter>,
    state: ExporterState,
}

struct ServiceInner {
    buffer_size: usize,
    buffer: VecDeque<Message>,
    sn_message: u64,
    sn_exporter: u64,
    exporters: Vec<RegisteredExporter>,
    clock: ClockFn,
}

/// Central logging service managing registered exporters, bounded message buffering,
/// lazy sequence allocation, and per-exporter failure suppression.
#[derive(Clone)]
pub struct LoggerService {
    inner: Arc<Mutex<ServiceInner>>,
}

impl Default for LoggerService {
    fn default() -> Self {
        Self::new()
    }
}

impl LoggerService {
    /// Creates a new `LoggerService` with a default 1,000-entry bounded buffer exporter.
    pub fn new() -> Self {
        Self::with_clock(default_clock())
    }

    /// Creates a new `LoggerService` with a custom clock function (useful for tests & WASM).
    pub fn with_clock(clock: ClockFn) -> Self {
        let service = Self {
            inner: Arc::new(Mutex::new(ServiceInner {
                buffer_size: DEFAULT_BUFFER_SIZE,
                buffer: VecDeque::new(),
                sn_message: 0,
                sn_exporter: 0,
                exporters: Vec::new(),
                clock,
            })),
        };

        // Built-in ring-buffer exporter matching packages/logger/src/index.ts:L428-L440.
        let weak_inner = Arc::downgrade(&service.inner);
        struct BufferExporter {
            inner: std::sync::Weak<Mutex<ServiceInner>>,
        }
        impl Exporter for BufferExporter {
            fn config(&self) -> Result<ExporterConfig, LogError> {
                Ok(ExporterConfig::new().with_colors(Some(3)))
            }
            fn export(&self, message: &Message) -> ExportOutcome {
                if let Some(arc) = self.inner.upgrade() {
                    let mut guard = arc.lock().unwrap();
                    let limit = guard.buffer_size;
                    guard.buffer.push_back(message.clone());
                    while guard.buffer.len() > limit {
                        guard.buffer.pop_front();
                    }
                }
                ExportOutcome::Delivered
            }
        }
        service.register_exporter(Arc::new(BufferExporter { inner: weak_inner }));
        service
    }

    /// Creates a named [`Logger`] backed by this service.
    pub fn logger(&self, name: impl Into<String>) -> Logger {
        Logger {
            name: name.into(),
            level: None,
            fiber: None,
            service: self.clone(),
        }
    }

    /// Creates a [`Logger`] with explicit name, default level, and fiber label.
    pub fn logger_with_options(
        &self,
        name: impl Into<String>,
        level: Option<u8>,
        fiber: Option<String>,
    ) -> Logger {
        Logger {
            name: name.into(),
            level,
            fiber,
            service: self.clone(),
        }
    }

    /// Sets the maximum number of messages retained in the built-in ring buffer.
    pub fn set_buffer_size(&self, size: usize) {
        let mut guard = self.inner.lock().unwrap();
        guard.buffer_size = size;
        while guard.buffer.len() > size {
            guard.buffer.pop_front();
        }
    }

    /// Returns a snapshot of the bounded ring buffer in chronological order.
    pub fn buffer_snapshot(&self) -> Vec<Message> {
        self.inner.lock().unwrap().buffer.iter().cloned().collect()
    }

    /// Returns the current sequence number (`_snMessage`).
    pub fn sequence_number(&self) -> u64 {
        self.inner.lock().unwrap().sn_message
    }

    /// Registers an exporter and returns its numeric ID (pass to [`Self::remove_exporter`]).
    pub fn register_exporter(&self, exporter: Arc<dyn Exporter>) -> u64 {
        let mut guard = self.inner.lock().unwrap();
        guard.sn_exporter += 1;
        let id = guard.sn_exporter;
        guard.exporters.push(RegisteredExporter {
            id,
            exporter,
            state: ExporterState::default(),
        });
        id
    }

    /// Removes a previously registered exporter by ID. Returns `true` if removed.
    pub fn remove_exporter(&self, id: u64) -> bool {
        let mut guard = self.inner.lock().unwrap();
        let before = guard.exporters.len();
        guard.exporters.retain(|entry| entry.id != id);
        guard.exporters.len() < before
    }

    /// Removes all registered exporters (including the default buffer exporter).
    pub fn clear_exporters(&self) {
        self.inner.lock().unwrap().exporters.clear();
    }

    /// Marks an asynchronous export `(exporter_id, sn)` as delivered.
    pub fn resolve_export(&self, exporter_id: u64, sn: u64, is_report: bool) {
        if is_report {
            return;
        }
        let mut guard = self.inner.lock().unwrap();
        if let Some(entry) = guard.exporters.iter_mut().find(|e| e.id == exporter_id) {
            entry.state.success = entry.state.success.max(sn);
        }
    }

    /// Marks an asynchronous export `(exporter_id, sn)` as failed and reports the error
    /// if failure suppression allows it.
    pub fn reject_export(&self, exporter_id: u64, sn: u64, is_report: bool, error: LogError) {
        let should_report = {
            let mut guard = self.inner.lock().unwrap();
            if is_report {
                false
            } else if let Some(entry) = guard.exporters.iter_mut().find(|e| e.id == exporter_id) {
                reject_state(&mut entry.state, sn)
            } else {
                false
            }
        };
        if should_report {
            self.report_error(&error);
        }
    }

    pub fn log(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        name: &str,
        logger_level: Option<u8>,
        fiber: Option<&str>,
    ) {
        if args.len() == 1 {
            if let LogValue::Error(err) = &args[0] {
                for expanded in expand_error(err) {
                    self.dispatch(
                        kind,
                        level,
                        vec![LogValue::Error(expanded)],
                        false,
                        name,
                        logger_level,
                        fiber,
                    );
                }
                return;
            }
        }
        self.dispatch(kind, level, args, false, name, logger_level, fiber);
    }

    fn report_error(&self, error: &LogError) {
        for expanded in expand_error(error) {
            self.dispatch(
                LoggerType::Error,
                LoggerLevel::Error.as_u8(),
                vec![LogValue::Error(expanded)],
                true,
                "logger",
                None,
                None,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        is_report: bool,
        name: &str,
        logger_level: Option<u8>,
        fiber: Option<&str>,
    ) {
        // Snapshot exporter list so exporters can run without holding the service lock
        // (allowing re-entrant buffer exporter writes).
        let exporters: Vec<(u64, Arc<dyn Exporter>)> = {
            let guard = self.inner.lock().unwrap();
            guard
                .exporters
                .iter()
                .map(|e| (e.id, Arc::clone(&e.exporter)))
                .collect()
        };

        let mut sn: Option<u64> = None;
        let mut ts: Option<u64> = None;
        let mut errors: Vec<LogError> = Vec::new();

        let alloc_sn_ts = |sn: &mut Option<u64>, ts: &mut Option<u64>| {
            if sn.is_none() {
                let mut guard = self.inner.lock().unwrap();
                guard.sn_message += 1;
                *sn = Some(guard.sn_message);
                let clock = Arc::clone(&guard.clock);
                drop(guard);
                *ts = Some(clock());
            }
        };

        for (id, exporter) in exporters {
            let cfg = match exporter.config() {
                Ok(c) => c,
                Err(err) => {
                    alloc_sn_ts(&mut sn, &mut ts);
                    let cur_sn = sn.unwrap();
                    if self.record_failure(id, cur_sn, is_report) {
                        errors.push(err);
                    }
                    continue;
                }
            };

            let target_level = cfg
                .meta
                .levels
                .as_ref()
                .and_then(|map| map.get(name).or_else(|| map.get("default")).copied())
                .or(logger_level)
                .unwrap_or(LoggerLevel::Info.as_u8());

            if target_level < level {
                continue;
            }

            alloc_sn_ts(&mut sn, &mut ts);
            let cur_sn = sn.unwrap();
            let message = Message {
                sn: cur_sn,
                ts: ts.unwrap(),
                name: name.to_string(),
                kind,
                level,
                args: args.clone(),
                fiber: fiber.map(ToString::to_string),
            };

            match exporter.export(&message) {
                ExportOutcome::Delivered => {
                    self.resolve_export(id, cur_sn, is_report);
                }
                ExportOutcome::Pending => {}
                ExportOutcome::Failed(err) => {
                    if self.record_failure(id, cur_sn, is_report) {
                        errors.push(err);
                    }
                }
            }
        }

        for err in errors {
            self.report_error(&err);
        }
    }

    fn record_failure(&self, exporter_id: u64, sn: u64, is_report: bool) -> bool {
        if is_report {
            return false;
        }
        let mut guard = self.inner.lock().unwrap();
        if let Some(entry) = guard.exporters.iter_mut().find(|e| e.id == exporter_id) {
            reject_state(&mut entry.state, sn)
        } else {
            false
        }
    }
}

fn reject_state(state: &mut ExporterState, sn: u64) -> bool {
    if let Some(reported) = state.reported {
        if !(reported < state.success && state.success < sn) {
            return false;
        }
    }
    state.reported = Some(sn);
    true
}

fn default_clock() -> ClockFn {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Arc::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(|| 0)
    }
}

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::future::Future;
use std::sync::Arc;

#[cfg(target_arch = "wasm32")]
use std::pin::Pin;
#[cfg(target_arch = "wasm32")]
use std::task::{Context, Poll};

use serde::Serialize;

use crate::exporter::{EncodedRecord, ExporterConfig, OutputFormat};
use crate::level::LoggerLevel;
use crate::redact::{merge_bindings, redact_message_compiled};
use crate::service::LoggerService;
#[cfg(not(target_arch = "wasm32"))]
use crate::value::scope_trace_context;
#[cfg(target_arch = "wasm32")]
use crate::value::with_sync_trace_context;
use crate::value::{
    JsonBindings, LogError, LogValue, LoggerType, Message, SyncTraceContextGuard, TraceContext,
    current_trace_context, enter_sync_trace_context, to_json_string, write_hex_lower,
    write_js_number,
};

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

pub(crate) fn write_spaces(out: &mut String, mut count: usize) {
    const SPACES: &str = "                                ";
    while count >= SPACES.len() {
        out.push_str(SPACES);
        count -= SPACES.len();
    }
    if count > 0 {
        out.push_str(&SPACES[..count]);
    }
}

pub(crate) fn write_color_prefix(out: &mut String, colors: Option<u8>, code: u8, decoration: &str) {
    let Some(depth) = colors.filter(|&d| d > 0) else {
        return;
    };
    out.push_str("\u{001b}[3");
    if code < 8 {
        let _ = write!(out, "{code}");
    } else {
        let _ = write!(out, "8;5;{code}");
    }
    if depth >= 2 {
        out.push_str(decoration);
    }
    out.push('m');
}

pub(crate) fn write_color_suffix(out: &mut String, colors: Option<u8>) {
    if colors.is_some_and(|d| d > 0) {
        out.push_str("\u{001b}[0m");
    }
}

pub(crate) fn write_color(
    out: &mut String,
    colors: Option<u8>,
    code: u8,
    value: &str,
    decoration: &str,
) {
    write_color_prefix(out, colors, code, decoration);
    out.push_str(value);
    write_color_suffix(out, colors);
}

// ---------------------------------------------------------------------------
// Minimal ANSI Escape Scanner, Stripper & Line Truncator
// ---------------------------------------------------------------------------

pub(crate) enum AnsiEffect {
    None,
    Sgr(bool),
    Osc8(bool),
}

/// Scans a single CSI (`ESC [ ...`) or OSC (`ESC ] ...`) escape sequence at the start of `s`
/// (which must not contain `\n`). Returns `(byte_len, effect)`.
pub(crate) fn scan_ansi_escape(s: &str) -> Option<(usize, AnsiEffect)> {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != 0x1b {
        return None;
    }
    match bytes[1] {
        b'[' => {
            let mut i = 2;
            while i < bytes.len() && (0x20..=0x3f).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() && (0x40..=0x7e).contains(&bytes[i]) {
                let effect = if bytes[i] == b'm' {
                    let params = &bytes[2..i];
                    AnsiEffect::Sgr(!params.is_empty() && !params.iter().all(|&b| b == b'0'))
                } else {
                    AnsiEffect::None
                };
                Some((i + 1, effect))
            } else {
                Some((i, AnsiEffect::None))
            }
        }
        b']' => {
            let mut i = 2;
            while i < bytes.len() {
                if bytes[i] == 0x07 {
                    return Some((i + 1, osc8_effect(&s[2..i])));
                }
                if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                    return Some((i + 2, osc8_effect(&s[2..i])));
                }
                i += 1;
            }
            Some((bytes.len(), AnsiEffect::None))
        }
        _ => None,
    }
}

fn osc8_effect(body: &str) -> AnsiEffect {
    if let Some(rest) = body.strip_prefix("8;")
        && let Some((_, uri)) = rest.split_once(';')
    {
        return AnsiEffect::Osc8(!uri.is_empty());
    }
    AnsiEffect::None
}

/// Strips ANSI CSI and OSC escape sequences in-place (zero allocation if no `0x1b`).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn strip_ansi_in_place(text: &mut String) {
    if !text.as_bytes().contains(&0x1b) {
        return;
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while !rest.is_empty() {
        if let Some((len, _)) = scan_ansi_escape(rest) {
            rest = &rest[len..];
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    *text = out;
}

/// Splits `raw` on `\r\n` and `\n` (preserving standalone `\r`), truncates each line to
/// `max_length` visible characters while keeping ANSI escapes zero-width and closing open
/// SGR/OSC 8 sequences before `"..."`.
fn truncate_lines_ansi(raw: &str, max_length: usize, indent: usize, out: &mut String) {
    let mut sgr_active = false;
    let mut osc8_active = false;
    let mut rest = raw;
    let mut first_line = true;

    loop {
        if !first_line {
            out.push('\n');
            if indent > 0 {
                write_spaces(out, indent);
            }
        }
        first_line = false;

        let (line, next_rest) = match rest.find('\n') {
            Some(nl) => {
                let line_end = if nl > 0 && rest.as_bytes()[nl - 1] == b'\r' {
                    nl - 1
                } else {
                    nl
                };
                (&rest[..line_end], Some(&rest[nl + 1..]))
            }
            None => (rest, None),
        };

        if !line.as_bytes().contains(&0x1b) && line.len() <= max_length {
            out.push_str(line);
        } else {
            let mut visible = 0usize;
            let mut cur = line;
            while !cur.is_empty() {
                if cur.as_bytes()[0] == 0x1b
                    && let Some((len, effect)) = scan_ansi_escape(cur)
                {
                    out.push_str(&cur[..len]);
                    match effect {
                        AnsiEffect::Sgr(active) => sgr_active = active,
                        AnsiEffect::Osc8(active) => osc8_active = active,
                        AnsiEffect::None => {}
                    }
                    cur = &cur[len..];
                    continue;
                }
                if visible < max_length {
                    let ch = cur.chars().next().unwrap();
                    out.push(ch);
                    visible += 1;
                    cur = &cur[ch.len_utf8()..];
                } else {
                    if osc8_active {
                        out.push_str("\u{001b}]8;;\u{001b}\\");
                        osc8_active = false;
                    }
                    if sgr_active {
                        out.push_str("\u{001b}[0m");
                        sgr_active = false;
                    }
                    out.push_str("...");
                    break;
                }
            }
        }

        match next_rest {
            Some(next) => rest = next,
            None => break,
        }
    }
}

// ---------------------------------------------------------------------------
// Error Expansion & Hyphenate
// ---------------------------------------------------------------------------

/// Flattens nested `cause`, `AggregateError`, and `SuppressedError` structures into
/// occurrence order, visiting each identified error at most once.
pub fn expand_error(error: &LogError) -> Vec<LogError> {
    fn inner(error: &LogError, visited: &mut HashSet<u64>, out: &mut Vec<LogError>) {
        if let Some(id) = error.id
            && !visited.insert(id)
        {
            return;
        }
        if let Some(cause) = &error.cause {
            inner(cause, visited, out);
            out.push(error.clone());
            return;
        }
        if error.name == "AggregateError"
            && let Some(members) = &error.errors
        {
            for member in members {
                inner(member, visited, out);
            }
            return;
        }
        if error.name == "SuppressedError"
            && let Some((suppressed, err)) = &error.suppressed
        {
            inner(suppressed, visited, out);
            inner(err, visited, out);
            return;
        }
        out.push(error.clone());
    }
    let mut out = Vec::new();
    inner(error, &mut HashSet::new(), &mut out);
    out
}

/// Hyphenates a camelCase or underscore identifier (matching `cosmokit`'s `hyphenate`).
pub fn hyphenate(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut prev: Option<char> = None;
    for ch in source.chars() {
        if ch.is_ascii_uppercase() {
            if prev.is_some_and(|p| p != '-' && p != '_' && p != ':') {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' {
            out.push('-');
        } else {
            out.push(ch);
        }
        prev = Some(ch);
    }
    out
}

// ---------------------------------------------------------------------------
// Logger Facade & Formatting
// ---------------------------------------------------------------------------

fn contains_unformattable(v: &LogValue) -> bool {
    match v {
        LogValue::Unformattable => true,
        LogValue::Array(items) => items.iter().any(contains_unformattable),
        LogValue::Object(map) | LogValue::TaggedObject { fields: map, .. } => {
            map.values().any(contains_unformattable)
        }
        _ => false,
    }
}

struct JsonBindingsOrEmpty<'a>(&'a BTreeMap<String, LogValue>);

impl Serialize for JsonBindingsOrEmpty<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.is_empty() || self.0.values().any(contains_unformattable) {
            static EMPTY: BTreeMap<String, LogValue> = BTreeMap::new();
            JsonBindings(&EMPTY).serialize(serializer)
        } else {
            JsonBindings(self.0).serialize(serializer)
        }
    }
}

#[derive(Serialize)]
struct JsonLogRecord<'a> {
    ts: u64,
    level: u8,
    #[serde(rename = "type")]
    kind: LoggerType,
    name: &'a str,
    msg: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span_id: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_flags: Option<u8>,
    bindings: JsonBindingsOrEmpty<'a>,
}

/// Static utility methods and named logging facade.
#[derive(Clone)]
pub struct Logger {
    pub name: String,
    pub level: Option<u8>,
    pub fiber: Option<String>,
    pub bindings: Arc<BTreeMap<String, LogValue>>,
    pub trace_context: Option<TraceContext>,
    pub(crate) shared_name: Arc<str>,
    pub(crate) service: LoggerService,
}

impl Logger {
    /// Wrap `value` in ANSI color escape sequences according to `colors`.
    pub fn color(colors: Option<u8>, code: u8, value: &str, decoration: &str) -> String {
        let mut out = String::with_capacity(value.len() + 16);
        write_color(&mut out, colors, code, value, decoration);
        out
    }

    /// Compute a deterministic ANSI palette index for `name` based on color depth `level`.
    pub fn code(name: &str, level: Option<u8>) -> Option<u8> {
        let depth = level.filter(|&d| d > 0)?;
        let mut hash: i32 = 0;
        for unit in name.encode_utf16() {
            hash = hash
                .wrapping_shl(3)
                .wrapping_sub(hash)
                .wrapping_add(unit as i32)
                .wrapping_add(13);
        }
        let palette: &[u8] = if depth >= 2 { &C256 } else { &C16 };
        Some(palette[(hash.unsigned_abs() as usize) % palette.len()])
    }

    /// Format `message` into text using `exporter.formatters` and per-line truncation.
    pub fn format(exporter: &ExporterConfig, message: &Message) -> String {
        let effective = exporter
            .resolve_compiled_redact()
            .map_or(Cow::Borrowed(message), |c| {
                redact_message_compiled(message, &c)
            });
        let mut out = String::with_capacity(64);
        Self::format_redacted_with_colors_into(
            exporter,
            &effective,
            exporter.meta.colors,
            0,
            &mut out,
        );
        out
    }

    pub(crate) fn format_redacted_with_colors_into(
        exporter: &ExporterConfig,
        message: &Message,
        colors: Option<u8>,
        indent: usize,
        out: &mut String,
    ) {
        let mut raw = String::with_capacity(64);
        let arg_idx = match message.args.first() {
            Some(LogValue::Error(err)) => {
                if let Some(custom) = exporter.formatters.get(&'s') {
                    let val = LogValue::String(err.display_text());
                    match custom(&val, exporter, message) {
                        Ok(s) => raw.push_str(&s),
                        Err(_) => raw.push_str("[unformattable]"),
                    }
                } else {
                    raw.push_str(&err.display_text());
                }
                1
            }
            Some(LogValue::String(template)) => Self::format_template(
                template,
                &message.args,
                1,
                exporter,
                message,
                colors,
                &mut raw,
            ),
            _ => Self::format_template("%o", &message.args, 0, exporter, message, colors, &mut raw),
        };

        let custom_o = exporter.formatters.get(&'o');
        for arg in message.args.iter().skip(arg_idx) {
            raw.push(' ');
            if arg.is_object_like() {
                if let Some(custom) = custom_o {
                    match custom(arg, exporter, message) {
                        Ok(s) => raw.push_str(&s),
                        Err(_) => raw.push_str("[unformattable]"),
                    }
                } else {
                    write_builtin('o', arg, colors, message, &mut raw);
                }
            } else {
                arg.write_display_into(&mut raw);
            }
        }

        let max_length = exporter.meta.max_length.unwrap_or(DEFAULT_MAX_LENGTH);
        truncate_lines_ansi(&raw, max_length, indent, out);
    }

    fn format_template(
        template: &str,
        args: &[LogValue],
        mut arg_idx: usize,
        exporter: &ExporterConfig,
        message: &Message,
        colors: Option<u8>,
        out: &mut String,
    ) -> usize {
        let bytes = template.as_bytes();
        let (mut pos, mut seg_start) = (0, 0);
        while pos + 1 < bytes.len() {
            if bytes[pos] == b'%' {
                let next_byte = bytes[pos + 1];
                if next_byte == b'%' {
                    out.push_str(&template[seg_start..pos]);
                    out.push('%');
                    pos += 2;
                    seg_start = pos;
                    continue;
                }
                if next_byte.is_ascii_alphabetic() {
                    let next = next_byte as char;
                    let custom = exporter.formatters.get(&next);
                    if custom.is_some()
                        || matches!(next, 's' | 'd' | 'i' | 'f' | 'o' | 'O' | 'c' | 'C')
                    {
                        out.push_str(&template[seg_start..pos]);
                        let val = args.get(arg_idx).unwrap_or(&LogValue::Null);
                        if arg_idx < args.len() {
                            arg_idx += 1;
                        }
                        if let Some(custom) = custom {
                            match custom(val, exporter, message) {
                                Ok(s) => out.push_str(&s),
                                Err(_) => out.push_str("[unformattable]"),
                            }
                        } else {
                            write_builtin(next, val, colors, message, out);
                        }
                        pos += 2;
                        seg_start = pos;
                        continue;
                    }
                }
            }
            pos += 1;
        }
        out.push_str(&template[seg_start..]);
        arg_idx
    }

    /// Formats `message` as a single-line NDJSON record, applying `exporter.meta.redact`.
    pub fn format_json(exporter: &ExporterConfig, message: &Message) -> String {
        let effective = exporter
            .resolve_compiled_redact()
            .map_or(Cow::Borrowed(message), |c| {
                redact_message_compiled(message, &c)
            });
        let mut out = String::with_capacity(128);
        Self::format_json_redacted_into(exporter, &effective, &mut out);
        out
    }

    pub(crate) fn format_json_redacted_into(
        exporter: &ExporterConfig,
        message: &Message,
        out: &mut String,
    ) {
        let mut msg_buf = String::with_capacity(64);
        if exporter.formatters.is_empty()
            || (exporter.meta.colors.is_none() && exporter.meta.redact.is_none())
        {
            Self::format_redacted_with_colors_into(exporter, message, None, 0, &mut msg_buf);
        } else {
            let mut plain = exporter.clone();
            plain.meta.colors = None;
            plain.meta.redact = None;
            plain.compiled_redact = None;
            Self::format_redacted_with_colors_into(&plain, message, None, 0, &mut msg_buf);
        }
        let record = JsonLogRecord {
            ts: message.ts,
            level: message.level,
            kind: message.kind,
            name: &message.name,
            msg: &msg_buf,
            trace_id: &message.trace_id,
            span_id: &message.span_id,
            trace_flags: message.trace_flags,
            bindings: JsonBindingsOrEmpty(&message.bindings),
        };
        if let Ok(json) = to_json_string(&record) {
            out.push_str(&json);
        }
    }

    /// Encodes `message` according to `exporter.meta.format`, applying `exporter.meta.redact`.
    pub fn encode(
        exporter: &ExporterConfig,
        message: &Message,
    ) -> Result<EncodedRecord, postcard::Error> {
        let effective = exporter
            .resolve_compiled_redact()
            .map_or(Cow::Borrowed(message), |c| {
                redact_message_compiled(message, &c)
            });
        Self::encode_redacted(exporter, &effective)
    }

    pub(crate) fn encode_redacted(
        exporter: &ExporterConfig,
        message: &Message,
    ) -> Result<EncodedRecord, postcard::Error> {
        match exporter.meta.format {
            OutputFormat::Pretty => {
                let mut out = String::with_capacity(64);
                Self::format_redacted_with_colors_into(
                    exporter,
                    message,
                    exporter.meta.colors,
                    0,
                    &mut out,
                );
                Ok(EncodedRecord::Text(out))
            }
            OutputFormat::Json => {
                let mut out = String::with_capacity(128);
                Self::format_json_redacted_into(exporter, message, &mut out);
                Ok(EncodedRecord::Text(out))
            }
            OutputFormat::Postcard => Ok(EncodedRecord::Binary(message.to_postcard()?)),
        }
    }

    pub fn child<K: Into<String>, I: IntoIterator<Item = (K, LogValue)>>(
        &self,
        bindings: I,
    ) -> Self {
        let overrides: BTreeMap<String, LogValue> =
            bindings.into_iter().map(|(k, v)| (k.into(), v)).collect();
        let merged = if overrides.is_empty() {
            Arc::clone(&self.bindings)
        } else {
            Arc::new(merge_bindings(&self.bindings, &overrides))
        };
        Self {
            name: self.name.clone(),
            level: self.level,
            fiber: self.fiber.clone(),
            bindings: merged,
            trace_context: self.trace_context,
            shared_name: self.resolved_shared_name().into_owned(),
            service: self.service.clone(),
        }
    }

    pub fn child_with_level<K: Into<String>, I: IntoIterator<Item = (K, LogValue)>>(
        &self,
        bindings: I,
        level: Option<u8>,
    ) -> Self {
        let mut child = self.child(bindings);
        child.level = level;
        child
    }

    pub fn with_level(&self, level: Option<u8>) -> Self {
        let mut cloned = self.clone();
        cloned.level = level;
        cloned
    }

    pub fn with_trace_context(&self, ctx: TraceContext) -> Self {
        let mut cloned = self.clone();
        cloned.trace_context = Some(ctx);
        cloned
    }

    pub fn without_trace_context(&self) -> Self {
        let mut cloned = self.clone();
        cloned.trace_context = None;
        cloned
    }

    #[inline]
    fn resolved_shared_name(&self) -> Cow<'_, Arc<str>> {
        if self.shared_name.as_ref() == self.name.as_str() {
            Cow::Borrowed(&self.shared_name)
        } else {
            Cow::Owned(Arc::from(self.name.as_str()))
        }
    }

    fn emit(&self, kind: LoggerType, args: Vec<LogValue>) {
        let name = self.resolved_shared_name();
        self.service.log_shared_with_trace_and_ts(
            kind,
            kind.level().as_u8(),
            args,
            name.as_ref(),
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
            self.trace_context,
            None,
        );
    }

    pub fn error(&self, args: Vec<LogValue>) {
        self.emit(LoggerType::Error, args);
    }
    pub fn warn(&self, args: Vec<LogValue>) {
        self.emit(LoggerType::Warn, args);
    }
    pub fn info(&self, args: Vec<LogValue>) {
        self.emit(LoggerType::Info, args);
    }
    pub fn debug(&self, args: Vec<LogValue>) {
        self.emit(LoggerType::Debug, args);
    }
}

fn write_builtin(
    specifier: char,
    value: &LogValue,
    colors: Option<u8>,
    message: &Message,
    out: &mut String,
) {
    match specifier {
        's' => value.write_display_into(out),
        'd' | 'i' => write_js_number(out, value.to_number().trunc()),
        'f' => write_js_number(out, value.to_number()),
        'o' | 'O' => match value.stringify() {
            Ok(json) => out.push_str(&json),
            Err(_) => value.write_display_into(out),
        },
        'c' => {}
        'C' => {
            let code = Logger::code(&message.name, colors).unwrap_or(0);
            write_color_prefix(out, colors, code, "");
            value.write_display_into(out);
            write_color_suffix(out, colors);
        }
        _ => {
            out.push('%');
            out.push(specifier);
        }
    }
}

// ---------------------------------------------------------------------------
// Scoped Timing Spans
// ---------------------------------------------------------------------------

const fn level_to_logger_type(level: LoggerLevel) -> Option<LoggerType> {
    match level {
        LoggerLevel::Off => None,
        LoggerLevel::Error => Some(LoggerType::Error),
        LoggerLevel::Warn => Some(LoggerType::Warn),
        LoggerLevel::Info => Some(LoggerType::Info),
        LoggerLevel::Debug => Some(LoggerType::Debug),
    }
}

struct ActiveSpan {
    logger: Logger,
    name: String,
    level: LoggerLevel,
    start_ms: u64,
    extra_bindings: Option<BTreeMap<String, LogValue>>,
    active_trace: Option<TraceContext>,
    parent_span_id: Option<[u8; 8]>,
    is_error: bool,
}

struct AsyncSpanGuard {
    inner: Option<ActiveSpan>,
}

impl AsyncSpanGuard {
    fn finish(mut self) {
        self.finish_inner();
    }

    fn finish_inner(&mut self) {
        let Some(active) = self.inner.take() else {
            return;
        };
        let end_ms = active.logger.service.now_ms();
        let duration_ms = end_ms.saturating_sub(active.start_ms);
        let has_status = active
            .extra_bindings
            .as_ref()
            .is_some_and(|m| m.contains_key("status"));

        let mut bindings = if active.logger.bindings.is_empty() {
            active.extra_bindings.unwrap_or_default()
        } else {
            let mut merged = (*active.logger.bindings).clone();
            if let Some(extra) = active.extra_bindings {
                merged.extend(extra);
            }
            merged
        };
        bindings.insert("span".to_string(), LogValue::String(active.name.clone()));
        bindings.insert(
            "duration_ms".to_string(),
            LogValue::Int(i64::try_from(duration_ms).unwrap_or(i64::MAX)),
        );
        if let Some(parent_bytes) = active.parent_span_id {
            let mut hex = String::with_capacity(16);
            write_hex_lower(&mut hex, &parent_bytes);
            bindings.insert("parent_span_id".to_string(), LogValue::String(hex));
        }
        if std::thread::panicking() {
            bindings.insert("status".to_string(), LogValue::String("panic".to_string()));
        } else if active.is_error {
            bindings.insert("status".to_string(), LogValue::String("error".to_string()));
        } else if !has_status {
            bindings.insert("status".to_string(), LogValue::String("ok".to_string()));
        }

        let Some(kind) = level_to_logger_type(active.level) else {
            return;
        };
        let shared_name = active.logger.resolved_shared_name();
        let shared_bindings = Arc::new(bindings);
        active.logger.service.log_shared_with_trace_and_ts(
            kind,
            active.level.as_u8(),
            vec![LogValue::String(active.name)],
            shared_name.as_ref(),
            active.logger.level,
            active.logger.fiber.as_deref(),
            &shared_bindings,
            active.active_trace,
            Some(end_ms),
        );
    }
}

impl Drop for AsyncSpanGuard {
    fn drop(&mut self) {
        self.finish_inner();
    }
}

/// RAII scope guard for measuring operation latency and scoping child W3C [`TraceContext`] spans.
///
/// Holding a `SpanGuard` across an `.await` inside `tokio::spawn` is rejected at compile time:
///
/// ```compile_fail,E0277
/// use cordis_logger::LoggerService;
///
/// fn spawn_with_sync_span(service: LoggerService) {
///     let logger = service.logger("app");
///     tokio::spawn(async move {
///         let _guard = logger.span("invalid.across.await");
///         tokio::task::yield_now().await;
///     });
/// }
/// ```
pub struct SpanGuard {
    inner: AsyncSpanGuard,
    sync_trace_guard: Option<SyncTraceContextGuard>,
}

impl SpanGuard {
    fn disabled() -> Self {
        Self {
            inner: AsyncSpanGuard { inner: None },
            sync_trace_guard: None,
        }
    }

    pub fn record(&mut self, key: impl Into<String>, value: impl Into<LogValue>) {
        if let Some(active) = self.inner.inner.as_mut() {
            active
                .extra_bindings
                .get_or_insert_with(BTreeMap::new)
                .insert(key.into(), value.into());
        }
    }

    pub fn set_error(&mut self) {
        if let Some(active) = self.inner.inner.as_mut() {
            active.is_error = true;
        }
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.inner.inner.as_ref().map_or(0, |active| {
            active
                .logger
                .service
                .now_ms()
                .saturating_sub(active.start_ms)
        })
    }

    pub fn finish(mut self) {
        self.finish_inner();
    }

    fn finish_inner(&mut self) {
        self.inner.finish_inner();
        drop(self.sync_trace_guard.take());
    }
}

impl Drop for SpanGuard {
    fn drop(&mut self) {
        self.finish_inner();
    }
}

#[cfg(target_arch = "wasm32")]
struct WasmScopedFuture<F> {
    ctx: TraceContext,
    fut: Pin<Box<F>>,
}

#[cfg(target_arch = "wasm32")]
impl<F: Future> Future for WasmScopedFuture<F> {
    type Output = F::Output;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let ctx = self.ctx;
        with_sync_trace_context(ctx, || self.fut.as_mut().poll(cx))
    }
}

impl Logger {
    fn enter_async_span(
        &self,
        name: String,
        level: LoggerLevel,
        extra_bindings: Option<BTreeMap<String, LogValue>>,
    ) -> AsyncSpanGuard {
        let start_ms = self.service.now_ms();
        let (active_trace, parent_span_id) = match self.trace_context.or_else(current_trace_context)
        {
            Some(parent) => (Some(parent.child_span()), Some(parent.span_id)),
            None => (None, None),
        };
        AsyncSpanGuard {
            inner: Some(ActiveSpan {
                logger: self.clone(),
                name,
                level,
                start_ms,
                extra_bindings,
                active_trace,
                parent_span_id,
                is_error: false,
            }),
        }
    }

    fn enter_sync_span(
        &self,
        name: String,
        level: LoggerLevel,
        extra_bindings: Option<BTreeMap<String, LogValue>>,
    ) -> SpanGuard {
        let inner = self.enter_async_span(name, level, extra_bindings);
        let sync_trace_guard = inner
            .inner
            .as_ref()
            .and_then(|a| a.active_trace)
            .map(enter_sync_trace_context);
        SpanGuard {
            inner,
            sync_trace_guard,
        }
    }

    pub fn span(&self, name: impl Into<String>) -> SpanGuard {
        self.span_with_level(name, LoggerLevel::Info)
    }

    pub fn span_with_level(&self, name: impl Into<String>, level: LoggerLevel) -> SpanGuard {
        if level_to_logger_type(level).is_none()
            || !self.service.is_level_enabled(level.as_u8(), self.level)
        {
            return SpanGuard::disabled();
        }
        self.enter_sync_span(name.into(), level, None)
    }

    pub fn span_with_bindings<K: Into<String>, I: IntoIterator<Item = (K, LogValue)>>(
        &self,
        name: impl Into<String>,
        bindings: I,
    ) -> SpanGuard {
        if !self
            .service
            .is_level_enabled(LoggerLevel::Info.as_u8(), self.level)
        {
            return SpanGuard::disabled();
        }
        let map: BTreeMap<String, LogValue> =
            bindings.into_iter().map(|(k, v)| (k.into(), v)).collect();
        self.enter_sync_span(
            name.into(),
            LoggerLevel::Info,
            (!map.is_empty()).then_some(map),
        )
    }

    pub fn timed<R>(&self, name: impl Into<String>, f: impl FnOnce() -> R) -> R {
        let _guard = self.span(name);
        f()
    }

    pub async fn timed_async<F: Future>(&self, name: impl Into<String>, fut: F) -> F::Output {
        if !self
            .service
            .is_level_enabled(LoggerLevel::Info.as_u8(), self.level)
        {
            return fut.await;
        }
        let guard = self.enter_async_span(name.into(), LoggerLevel::Info, None);
        let child_trace = guard.inner.as_ref().and_then(|a| a.active_trace);
        let out = {
            #[cfg(not(target_arch = "wasm32"))]
            match child_trace {
                Some(ctx) => scope_trace_context(ctx, fut).await,
                None => fut.await,
            }
            #[cfg(target_arch = "wasm32")]
            match child_trace {
                Some(ctx) => {
                    WasmScopedFuture {
                        ctx,
                        fut: Box::pin(fut),
                    }
                    .await
                }
                None => fut.await,
            }
        };
        guard.finish();
        out
    }
}

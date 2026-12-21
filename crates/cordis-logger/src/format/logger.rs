use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::exporter::{EncodedRecord, ExporterConfig, OutputFormat};
use crate::format::{
    C16, C256, DEFAULT_MAX_LENGTH, LineTruncatingWriter, TextSink, is_builtin_specifier,
    write_bindings_json_or_empty, write_builtin_into, write_color, write_error_display_text,
    write_escaped_json_string,
};
use crate::level::LoggerLevel;
use crate::pool::{MSG_SCRATCH, with_scratch_buf};
use crate::redact::{merge_bindings, redact_message_compiled};
use crate::service::LoggerService;
use crate::value::{LogValue, LoggerType, Message, TraceContext};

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
    /// Wrap `value` in ANSI color escape sequences according to `colors`, or return
    /// `value` unchanged when color output is disabled (`None` or `Some(0)`).
    pub fn color(colors: Option<u8>, code: u8, value: &str, decoration: &str) -> String {
        let mut out = String::with_capacity(value.len() + 16);
        write_color(&mut out, colors, code, value, decoration);
        out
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
    /// (default `10240`). Applies `exporter.meta.redact` before formatting when configured.
    pub fn format(exporter: &ExporterConfig, message: &Message) -> String {
        let effective = match exporter.resolve_compiled_redact() {
            Some(compiled) => redact_message_compiled(message, &compiled),
            None => Cow::Borrowed(message),
        };
        Self::format_redacted(exporter, &effective)
    }

    fn format_redacted(exporter: &ExporterConfig, message: &Message) -> String {
        Self::format_redacted_with_colors(exporter, message, exporter.meta.colors)
    }

    fn format_redacted_with_colors(
        exporter: &ExporterConfig,
        message: &Message,
        colors: Option<u8>,
    ) -> String {
        let mut out = String::with_capacity(64);
        Self::format_redacted_with_colors_into(exporter, message, colors, 0, &mut out);
        out
    }

    pub(crate) fn format_redacted_with_colors_into(
        exporter: &ExporterConfig,
        message: &Message,
        colors: Option<u8>,
        indent: usize,
        out: &mut String,
    ) {
        let max_length = exporter.meta.max_length.unwrap_or(DEFAULT_MAX_LENGTH);
        let mut writer = LineTruncatingWriter::new(out, max_length, indent);

        let arg_idx = match message.args.first() {
            Some(LogValue::Error(err)) => {
                if let Some(custom) = exporter.formatters.get(&'s') {
                    let val = LogValue::String(err.display_text());
                    match custom(&val, exporter, message) {
                        Ok(s) => writer.push_str(&s),
                        Err(_) => writer.push_str("[unformattable]"),
                    }
                } else {
                    write_error_display_text(&mut writer, err);
                }
                1
            }
            Some(LogValue::String(template)) => Self::format_template_into(
                template,
                &message.args,
                1,
                exporter,
                message,
                colors,
                &mut writer,
            ),
            _ => Self::format_template_into(
                "%o",
                &message.args,
                0,
                exporter,
                message,
                colors,
                &mut writer,
            ),
        };

        let custom_o = exporter.formatters.get(&'o');
        for arg in message.args.iter().skip(arg_idx) {
            writer.push_char(' ');
            if arg.is_object_like() {
                if let Some(custom) = custom_o {
                    match custom(arg, exporter, message) {
                        Ok(s) => writer.push_str(&s),
                        Err(_) => writer.push_str("[unformattable]"),
                    }
                } else {
                    write_builtin_into('o', arg, colors, message, &mut writer);
                }
            } else {
                arg.write_display_into(&mut writer);
            }
        }

        writer.finish();
    }

    fn format_template_into(
        template: &str,
        args: &[LogValue],
        mut arg_idx: usize,
        exporter: &ExporterConfig,
        message: &Message,
        colors: Option<u8>,
        writer: &mut LineTruncatingWriter<'_>,
    ) -> usize {
        let bytes = template.as_bytes();
        let mut pos = 0;
        let mut seg_start = 0;
        while pos < bytes.len() {
            if bytes[pos] == b'%' && pos + 1 < bytes.len() {
                let next_byte = bytes[pos + 1];
                if next_byte == b'%' {
                    if seg_start < pos {
                        writer.push_str(&template[seg_start..pos]);
                    }
                    writer.push_char('%');
                    pos += 2;
                    seg_start = pos;
                    continue;
                }
                if next_byte.is_ascii_alphabetic() {
                    let next = next_byte as char;
                    if let Some(custom) = exporter.formatters.get(&next) {
                        if seg_start < pos {
                            writer.push_str(&template[seg_start..pos]);
                        }
                        let val = args.get(arg_idx).unwrap_or(&LogValue::Null);
                        if arg_idx < args.len() {
                            arg_idx += 1;
                        }
                        match custom(val, exporter, message) {
                            Ok(s) => writer.push_str(&s),
                            Err(_) => writer.push_str("[unformattable]"),
                        }
                        pos += 2;
                        seg_start = pos;
                        continue;
                    }
                    if is_builtin_specifier(next) {
                        if seg_start < pos {
                            writer.push_str(&template[seg_start..pos]);
                        }
                        let val = args.get(arg_idx).unwrap_or(&LogValue::Null);
                        if arg_idx < args.len() {
                            arg_idx += 1;
                        }
                        write_builtin_into(next, val, colors, message, writer);
                        pos += 2;
                        seg_start = pos;
                        continue;
                    }
                }
            }
            pos += 1;
        }
        if seg_start < bytes.len() {
            writer.push_str(&template[seg_start..]);
        }
        arg_idx
    }

    /// Formats `message` as a single-line NDJSON record containing `ts`, `level`, `type`, `name`,
    /// `msg`, and merged `bindings`, applying `exporter.meta.redact` before encoding.
    pub fn format_json(exporter: &ExporterConfig, message: &Message) -> String {
        let effective = match exporter.resolve_compiled_redact() {
            Some(compiled) => redact_message_compiled(message, &compiled),
            None => Cow::Borrowed(message),
        };
        Self::format_json_redacted(exporter, &effective)
    }

    fn format_json_redacted(exporter: &ExporterConfig, message: &Message) -> String {
        let mut out = String::with_capacity(128);
        Self::format_json_redacted_into(exporter, message, &mut out);
        out
    }

    pub(crate) fn format_json_redacted_into(
        exporter: &ExporterConfig,
        message: &Message,
        out: &mut String,
    ) {
        use std::fmt::Write as _;
        with_scratch_buf(&MSG_SCRATCH, |msg_buf| {
            if exporter.formatters.is_empty()
                || (exporter.meta.colors.is_none() && exporter.meta.redact.is_none())
            {
                Self::format_redacted_with_colors_into(exporter, message, None, 0, msg_buf);
            } else {
                let mut plain_cfg = exporter.clone();
                plain_cfg.meta.colors = None;
                plain_cfg.meta.redact = None;
                plain_cfg.compiled_redact = None;
                Self::format_redacted_with_colors_into(&plain_cfg, message, None, 0, msg_buf);
            }

            let _ = write!(
                out,
                "{{\"ts\":{},\"level\":{},\"type\":",
                message.ts, message.level
            );
            write_escaped_json_string(out, message.kind.as_str());
            out.push_str(",\"name\":");
            write_escaped_json_string(out, &message.name);
            out.push_str(",\"msg\":");
            write_escaped_json_string(out, msg_buf);
            if let Some(trace_id) = &message.trace_id {
                out.push_str(",\"trace_id\":");
                write_escaped_json_string(out, trace_id);
            }
            if let Some(span_id) = &message.span_id {
                out.push_str(",\"span_id\":");
                write_escaped_json_string(out, span_id);
            }
            if let Some(trace_flags) = message.trace_flags {
                let _ = write!(out, ",\"trace_flags\":{trace_flags}");
            }
            out.push_str(",\"bindings\":");
            write_bindings_json_or_empty(out, &message.bindings);
            out.push('}');
        });
    }

    /// Encodes `message` according to `exporter.meta.format` (`Pretty`, `Json`, or `Postcard`),
    /// applying `exporter.meta.redact` before formatting or encoding.
    pub fn encode(
        exporter: &ExporterConfig,
        message: &Message,
    ) -> Result<EncodedRecord, postcard::Error> {
        let effective = match exporter.resolve_compiled_redact() {
            Some(compiled) => redact_message_compiled(message, &compiled),
            None => Cow::Borrowed(message),
        };
        Self::encode_redacted(exporter, &effective)
    }

    pub(crate) fn encode_redacted(
        exporter: &ExporterConfig,
        message: &Message,
    ) -> Result<EncodedRecord, postcard::Error> {
        match exporter.meta.format {
            OutputFormat::Pretty => Ok(EncodedRecord::Text(Self::format_redacted(
                exporter, message,
            ))),
            OutputFormat::Json => Ok(EncodedRecord::Text(Self::format_json_redacted(
                exporter, message,
            ))),
            OutputFormat::Postcard => Ok(EncodedRecord::Binary(message.to_postcard()?)),
        }
    }

    /// Creates a child [`Logger`] that inherits this logger's bindings and merges `bindings`
    /// without mutating the parent logger.
    pub fn child<K, I>(&self, bindings: I) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        let overrides: BTreeMap<String, LogValue> =
            bindings.into_iter().map(|(k, v)| (k.into(), v)).collect();
        let merged = if overrides.is_empty() {
            Arc::clone(&self.bindings)
        } else {
            Arc::new(merge_bindings(&self.bindings, &overrides))
        };
        let shared_name = if self.shared_name.as_ref() == self.name.as_str() {
            Arc::clone(&self.shared_name)
        } else {
            Arc::from(self.name.as_str())
        };
        Self {
            name: self.name.clone(),
            level: self.level,
            fiber: self.fiber.clone(),
            bindings: merged,
            trace_context: self.trace_context,
            shared_name,
            service: self.service.clone(),
        }
    }

    /// Creates a child [`Logger`] that inherits this logger's bindings, merges `bindings`,
    /// and sets an explicit severity level override (`None` clears any inherited override)
    /// without mutating the parent logger.
    pub fn child_with_level<K, I>(&self, bindings: I, level: Option<u8>) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        let mut child = self.child(bindings);
        child.level = level;
        child
    }

    /// Returns a cloned [`Logger`] with an overridden severity level without mutating `self`.
    pub fn with_level(&self, level: Option<u8>) -> Self {
        let mut cloned = self.clone();
        cloned.level = level;
        cloned
    }

    /// Returns a cloned [`Logger`] bound to an explicit [`TraceContext`] without mutating `self`.
    ///
    /// Explicit logger trace context takes precedence over any active task-local or
    /// thread-local trace context during dispatch.
    pub fn with_trace_context(&self, ctx: TraceContext) -> Self {
        let mut cloned = self.clone();
        cloned.trace_context = Some(ctx);
        cloned
    }

    /// Returns a cloned [`Logger`] with any explicit [`TraceContext`] cleared without mutating `self`.
    pub fn without_trace_context(&self) -> Self {
        let mut cloned = self.clone();
        cloned.trace_context = None;
        cloned
    }

    #[inline]
    pub(super) fn resolved_shared_name(&self) -> Cow<'_, Arc<str>> {
        if self.shared_name.as_ref() == self.name.as_str() {
            Cow::Borrowed(&self.shared_name)
        } else {
            Cow::Owned(Arc::from(self.name.as_str()))
        }
    }

    pub fn error(&self, args: Vec<LogValue>) {
        let name = self.resolved_shared_name();
        self.service.log_shared_with_trace(
            LoggerType::Error,
            LoggerLevel::Error.as_u8(),
            args,
            name.as_ref(),
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
            self.trace_context,
        );
    }

    pub fn warn(&self, args: Vec<LogValue>) {
        let name = self.resolved_shared_name();
        self.service.log_shared_with_trace(
            LoggerType::Warn,
            LoggerLevel::Warn.as_u8(),
            args,
            name.as_ref(),
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
            self.trace_context,
        );
    }

    pub fn info(&self, args: Vec<LogValue>) {
        let name = self.resolved_shared_name();
        self.service.log_shared_with_trace(
            LoggerType::Info,
            LoggerLevel::Info.as_u8(),
            args,
            name.as_ref(),
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
            self.trace_context,
        );
    }

    pub fn debug(&self, args: Vec<LogValue>) {
        let name = self.resolved_shared_name();
        self.service.log_shared_with_trace(
            LoggerType::Debug,
            LoggerLevel::Debug.as_u8(),
            args,
            name.as_ref(),
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
            self.trace_context,
        );
    }
}

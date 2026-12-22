pub(crate) mod writer;

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::console::{LabelAlign, LabelStyle, write_duration_ms, write_timestamp_template};
use crate::exporter::{ExportOutcome, Exporter, ExporterConfig, OutputFormat};
use crate::format::{Logger, write_bindings_json_or_empty, write_spaces};
use crate::lock::lock;
use crate::pool::{acquire_byte_buffer, acquire_format_buffer, release_format_buffer};
use crate::redact::redact_message_compiled;
use crate::value::{LogError, LoggerType, Message, write_hex_lower};

use writer::{BackgroundFileWriter, RotatingFileSink};

/// Default bounded channel capacity for the native [`FileExporter`] background writer.
pub const DEFAULT_FILE_CHANNEL_CAPACITY: usize = 4_096;

/// Number of milliseconds in a UTC day (`24 * 60 * 60 * 1000`).
pub(crate) const UTC_DAY_MS: u64 = 86_400_000;

/// Rotation policy for [`FileExporter`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RotationPolicy {
    /// Never rotate log files.
    #[default]
    None,
    /// Rotate when the UTC day bucket (`message.ts / 86_400_000`) changes.
    Daily,
    /// Rotate before writing a record that would push the active file past `max_bytes`.
    Size(u64),
    /// Rotate when either the UTC day bucket changes or the active file would exceed `max_bytes`.
    DailyOrSize(u64),
}

impl RotationPolicy {
    /// Parses a CLI rotation policy string using O(1) ASCII matching (zero `regex`):
    /// - `none`
    /// - `daily`
    /// - `size:<N>[b|kb|mb|gb]`
    /// - `daily-or-size:<N>[b|kb|mb|gb]`
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("none") {
            return Ok(Self::None);
        }
        if trimmed.eq_ignore_ascii_case("daily") {
            return Ok(Self::Daily);
        }
        if let Some((prefix, rest)) = trimmed.split_once(':') {
            if prefix.eq_ignore_ascii_case("size") {
                let bytes = parse_size_bytes(rest, raw)?;
                return Ok(Self::Size(bytes));
            }
            if prefix.eq_ignore_ascii_case("daily-or-size") {
                let bytes = parse_size_bytes(rest, raw)?;
                return Ok(Self::DailyOrSize(bytes));
            }
        }
        Err(format!(
            "invalid log rotation policy \"{raw}\" (expected one of: none, daily, size:<N>[kb|mb|gb], daily-or-size:<N>[kb|mb|gb])"
        ))
    }
}

fn parse_size_bytes(raw_size: &str, full_raw: &str) -> Result<u64, String> {
    let trimmed = raw_size.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "invalid log rotation policy \"{full_raw}\": size must be a positive integer with optional unit (b, kb, mb, gb)"
        ));
    }

    let bytes = cordis_env::parse_byte_size(trimmed).map_err(|err| match err {
        cordis_env::ParseUnitError::Empty => format!(
            "invalid log rotation policy \"{full_raw}\": size must be a positive integer with optional unit (b, kb, mb, gb)"
        ),
        cordis_env::ParseUnitError::Negative | cordis_env::ParseUnitError::MissingValue => {
            format!("invalid log rotation policy \"{full_raw}\": missing positive size value")
        }
        cordis_env::ParseUnitError::UnknownUnit(unit) => format!(
            "invalid log rotation policy \"{full_raw}\": unknown size unit \"{unit}\" (expected b, kb, mb, or gb)"
        ),
        cordis_env::ParseUnitError::Overflow => {
            format!("invalid log rotation policy \"{full_raw}\": size exceeds maximum u64 bytes")
        }
    })?;

    if bytes == 0 {
        return Err(format!(
            "invalid log rotation policy \"{full_raw}\": rotation size must be greater than zero"
        ));
    }

    let unit_part = trimmed
        .trim_start_matches(|c: char| c.is_ascii_digit())
        .trim();
    if !unit_part.is_empty()
        && !unit_part.eq_ignore_ascii_case("b")
        && !unit_part.eq_ignore_ascii_case("kb")
        && !unit_part.eq_ignore_ascii_case("mb")
        && !unit_part.eq_ignore_ascii_case("gb")
    {
        return Err(format!(
            "invalid log rotation policy \"{full_raw}\": unknown size unit \"{unit_part}\" (expected b, kb, mb, or gb)"
        ));
    }

    Ok(bytes)
}

/// Configuration for [`FileExporter`].
#[derive(Clone)]
pub struct FileExporterConfig {
    /// Destination path for the active log file.
    pub path: PathBuf,
    /// Rotation policy applied on the background writer thread.
    pub rotation: RotationPolicy,
    /// Maximum number of rotated archive files retained alongside the active log file.
    pub max_files: Option<usize>,
    /// Underlying exporter configuration (format, levels, redaction, formatters).
    /// ANSI colors are always disabled when rendering `Pretty` output to disk.
    pub exporter: ExporterConfig,
    /// Bounded channel capacity for non-blocking caller-thread writes.
    pub channel_capacity: usize,
    /// Label layout options for `Pretty` mode.
    pub label: LabelStyle,
    /// Optional timestamp template prefixed to `Pretty` log lines.
    pub show_time: Option<String>,
    /// Whether to append elapsed millisecond deltas in `Pretty` mode.
    pub show_diff: bool,
}

impl FileExporterConfig {
    /// Creates a new [`FileExporterConfig`] targeting `path` with defaults.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            rotation: RotationPolicy::None,
            max_files: None,
            exporter: ExporterConfig::new(),
            channel_capacity: DEFAULT_FILE_CHANNEL_CAPACITY,
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
        }
    }

    /// Sets the file rotation policy.
    pub fn with_rotation(mut self, rotation: RotationPolicy) -> Self {
        self.rotation = rotation;
        self
    }

    /// Sets the maximum number of rotated archive files to keep on disk.
    pub fn with_max_files(mut self, max_files: usize) -> Self {
        self.max_files = Some(max_files);
        self
    }

    /// Replaces the underlying [`ExporterConfig`].
    pub fn with_exporter_config(mut self, exporter: ExporterConfig) -> Self {
        self.exporter = exporter;
        self
    }

    /// Sets the [`OutputFormat`] (`Pretty`, `Json`, or `Postcard`).
    pub fn with_format(mut self, format: OutputFormat) -> Self {
        self.exporter = self.exporter.with_format(format);
        self
    }

    /// Sets the bounded background channel capacity (minimum `1`).
    pub fn with_channel_capacity(mut self, capacity: usize) -> Self {
        self.channel_capacity = capacity.max(1);
        self
    }

    /// Configures label padding, margin, and alignment for `Pretty` mode.
    pub fn with_label(mut self, label: LabelStyle) -> Self {
        self.label = label;
        self
    }

    /// Configures the timestamp template prefixed to each `Pretty` log line.
    pub fn with_show_time(mut self, template: impl Into<String>) -> Self {
        let tpl = template.into();
        self.show_time = if tpl.is_empty() { None } else { Some(tpl) };
        self
    }

    /// Enables or disables appending elapsed deltas in `Pretty` mode.
    pub fn with_show_diff(mut self, show_diff: bool) -> Self {
        self.show_diff = show_diff;
        self
    }
}

/// Non-blocking rotating file log exporter backed by a bounded background writer thread.
///
/// Formats records as:
/// - [`OutputFormat::Pretty`]: plain human-readable text with ANSI escape sequences disabled/stripped.
/// - [`OutputFormat::Json`]: single-line NDJSON via [`Logger::format_json_redacted_into`].
/// - [`OutputFormat::Postcard`]: 4-byte big-endian length-prefixed binary `postcard` frames.
pub struct FileExporter {
    path: PathBuf,
    config: Arc<ExporterConfig>,
    writer: BackgroundFileWriter,
    label: LabelStyle,
    show_time: Option<String>,
    show_diff: bool,
    last_timestamp: Mutex<Option<u64>>,
}

impl Drop for FileExporter {
    fn drop(&mut self) {
        self.writer.shutdown_and_join();
    }
}

impl FileExporter {
    /// Creates a new [`FileExporter`], creating parent directories and opening the active file
    /// in append mode before spawning the background writer thread.
    pub fn new(mut config: FileExporterConfig) -> std::io::Result<Self> {
        // Always disable ANSI colors for file output.
        config.exporter.meta.colors = None;
        config.exporter.sync_compiled_redact();

        let sink = RotatingFileSink::open(&config.path, config.rotation, config.max_files)?;
        let writer = BackgroundFileWriter::spawn(sink, config.channel_capacity);

        Ok(Self {
            path: config.path,
            config: Arc::new(config.exporter),
            writer,
            label: config.label,
            show_time: config.show_time,
            show_diff: config.show_diff,
            last_timestamp: Mutex::new(None),
        })
    }

    /// Returns the active log file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Flushes all queued records to disk and waits until flushing completes.
    pub fn flush(&self) {
        self.writer.flush();
    }

    /// Returns the number of records dropped due to bounded channel backpressure.
    pub fn dropped_count(&self) -> u64 {
        self.writer.dropped_count()
    }

    /// Renders `message` into a single plain text or NDJSON record (without trailing newline),
    /// applying `self.config.meta.redact` when configured.
    pub fn render(&self, message: &Message) -> String {
        let effective = match &self.config.compiled_redact {
            Some(compiled) => redact_message_compiled(message, compiled),
            None => Cow::Borrowed(message),
        };
        let mut out = String::with_capacity(128);
        self.render_pre_redacted_into(&effective, &mut out);
        out
    }

    #[doc(hidden)]
    pub fn render_pre_redacted_into(&self, message: &Message, output: &mut String) {
        if self.config.meta.format == OutputFormat::Json {
            if self.show_diff {
                *lock(&self.last_timestamp) = Some(message.ts);
            }
            Logger::format_json_redacted_into(&self.config, message, output);
            return;
        }

        let prefix = match message.kind {
            LoggerType::Error => "[E]",
            LoggerType::Warn => "[W]",
            LoggerType::Info => "[I]",
            LoggerType::Debug => "[D]",
        };
        let mut indent = 3 + self.label.margin;

        if let Some(tpl) = &self.show_time {
            indent += write_timestamp_template(output, tpl, message.ts);
        }

        let name_width = message.name.chars().count();
        let pad_len = self.label.width.saturating_sub(name_width);

        match self.label.align {
            LabelAlign::Right => {
                write_spaces(output, pad_len);
                output.push_str(&message.name);
                write_spaces(output, self.label.margin);
                output.push_str(prefix);
                write_spaces(output, self.label.margin);
                indent += self.label.width + self.label.margin;
            }
            LabelAlign::Left => {
                output.push_str(prefix);
                write_spaces(output, self.label.margin);
                output.push_str(&message.name);
                write_spaces(output, pad_len);
                write_spaces(output, self.label.margin);
            }
        }

        Logger::format_redacted_with_colors_into(&self.config, message, None, indent, output);

        if !message.bindings.is_empty() {
            output.push(' ');
            write_bindings_json_or_empty(output, &message.bindings);
        }

        if let Some(trace_id) = &message.trace_id {
            output.push_str(" trace_id=");
            output.push_str(trace_id);
        }
        if let Some(span_id) = &message.span_id {
            output.push_str(" span_id=");
            output.push_str(span_id);
        }
        if let Some(trace_flags) = message.trace_flags {
            output.push_str(" trace_flags=");
            write_hex_lower(output, &[trace_flags]);
        }

        if self.show_diff {
            let prev_ts = {
                let mut guard = lock(&self.last_timestamp);
                guard.replace(message.ts)
            };
            if let Some(prev) = prev_ts {
                let diff = message.ts.saturating_sub(prev);
                output.push_str(" +");
                write_duration_ms(output, diff);
            }
        }

        strip_ansi_in_place(output);
    }

    #[doc(hidden)]
    pub fn enqueue_raw(
        &self,
        bytes: Vec<u8>,
        ts_ms: u64,
        sn: u64,
        is_report: bool,
        recycler_id: u64,
    ) -> ExportOutcome {
        self.writer
            .enqueue(bytes, ts_ms, sn, is_report, recycler_id)
    }

    #[doc(hidden)]
    pub fn shutdown_and_join(&self) {
        self.writer.shutdown_and_join();
    }
}

/// Strips ANSI CSI (`ESC [ ... final`) and OSC (`ESC ] ... BEL/ST`) escape sequences in-place.
/// Fast-paths without allocation when no `0x1b` byte is present.
fn strip_ansi_in_place(text: &mut String) {
    if !text.as_bytes().contains(&0x1b) {
        return;
    }
    let src = text.as_bytes();
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        if src[i] == 0x1b {
            if i + 1 < src.len() && src[i + 1] == b'[' {
                // CSI sequence: ESC [ <params/intermediates> <final byte 0x40..=0x7e>
                i += 2;
                while i < src.len() && !(0x40..=0x7e).contains(&src[i]) {
                    i += 1;
                }
                if i < src.len() {
                    i += 1;
                }
                continue;
            }
            if i + 1 < src.len() && src[i + 1] == b']' {
                // OSC sequence: ESC ] ... (BEL | ESC \)
                i += 2;
                while i < src.len() {
                    if src[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if src[i] == 0x1b && i + 1 < src.len() && src[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        out.push(src[i]);
        i += 1;
    }
    if let Ok(cleaned) = String::from_utf8(out) {
        *text = cleaned;
    }
}

impl Exporter for FileExporter {
    fn config(&self) -> Result<ExporterConfig, LogError> {
        Ok((*self.config).clone())
    }

    fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
        Ok(Arc::clone(&self.config))
    }

    fn export(&self, message: &Message) -> ExportOutcome {
        let effective = match &self.config.compiled_redact {
            Some(compiled) => redact_message_compiled(message, compiled),
            None => Cow::Borrowed(message),
        };
        self.export_pre_redacted(&effective)
    }

    fn export_pre_redacted(&self, message: &Message) -> ExportOutcome {
        self.export_pre_redacted_with_context(message, false)
    }

    fn flush(&self) {
        FileExporter::flush(self);
    }

    fn export_pre_redacted_with_context(
        &self,
        message: &Message,
        is_report: bool,
    ) -> ExportOutcome {
        if self.config.meta.format == OutputFormat::Postcard {
            let (mut buf, recycler_id) = acquire_byte_buffer();
            buf.extend_from_slice(&[0u8; 4]);
            return match postcard::to_extend(message, buf) {
                Ok(mut frame) => {
                    let payload_len = frame.len() - 4;
                    let Ok(len_u32) = u32::try_from(payload_len) else {
                        if recycler_id != 0 {
                            release_format_buffer(frame);
                        }
                        return ExportOutcome::Failed(LogError::new(
                            "postcard log frame exceeds u32::MAX bytes",
                        ));
                    };
                    frame[..4].copy_from_slice(&len_u32.to_be_bytes());
                    self.writer
                        .enqueue(frame, message.ts, message.sn, is_report, recycler_id)
                }
                Err(err) => ExportOutcome::Failed(LogError::new(err.to_string())),
            };
        }

        let (mut buf, recycler_id) = acquire_format_buffer();
        self.render_pre_redacted_into(message, &mut buf);
        buf.push('\n');
        self.writer.enqueue(
            buf.into_bytes(),
            message.ts,
            message.sn,
            is_report,
            recycler_id,
        )
    }

    fn attach_settlement(
        &self,
        on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
        on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
    ) {
        self.writer.attach_settlement(on_resolve, on_reject);
    }

    fn detach_settlement(&self) {
        self.writer.detach_settlement();
    }
}

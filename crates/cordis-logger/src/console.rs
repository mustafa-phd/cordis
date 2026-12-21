mod pool;
mod style;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
#[cfg(not(target_arch = "wasm32"))]
mod writer;

use std::borrow::Cow;
use std::io::Write;
#[cfg(target_arch = "wasm32")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::exporter::{EncodedRecord, ExportOutcome, Exporter, ExporterConfig, OutputFormat};
use crate::format::{
    Logger, write_bindings_json_or_empty, write_color, write_color_prefix, write_color_suffix,
    write_spaces,
};
use crate::lock::lock;
use crate::redact::redact_message_compiled;
use crate::value::{LogError, LoggerType, Message, write_hex_lower};

#[cfg(target_arch = "wasm32")]
use pool::FORMAT_SCRATCH;
#[cfg(not(target_arch = "wasm32"))]
use pool::acquire_format_buffer;
pub(crate) use pool::{MSG_SCRATCH, with_scratch_buf};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use style::utc_parts_from_millis;
pub use style::{
    DEFAULT_SHOW_TIME, LabelAlign, LabelStyle, detect_color_depth, detect_color_depth_from,
    detect_stream_color_depths, detect_stream_color_depths_from, format_duration_ms,
    format_timestamp_template,
};
pub(crate) use style::{write_duration_ms, write_timestamp_template};
#[cfg(not(target_arch = "wasm32"))]
use writer::{BackgroundConsoleWriter, ConsoleStream, WorkerSink};

/// Default bounded channel capacity for the native [`ConsoleExporter`] background writer.
pub const DEFAULT_CONSOLE_CHANNEL_CAPACITY: usize = 4_096;

#[cfg(target_arch = "wasm32")]
enum ConsoleTarget {
    Stdio,
    SingleWriter(Mutex<Box<dyn Write + Send>>),
    SplitWriters {
        stdout: Mutex<Box<dyn Write + Send>>,
        stderr: Mutex<Box<dyn Write + Send>>,
    },
}

#[cfg(target_arch = "wasm32")]
fn handle_write_result(result: std::io::Result<()>) -> ExportOutcome {
    match result {
        Ok(()) => ExportOutcome::Delivered,
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => ExportOutcome::Delivered,
        Err(err) => ExportOutcome::Failed(LogError::new(err.to_string())),
    }
}

/// Built-in console exporter that formats log records using [`Logger::format`] (or
/// [`Logger::format_json`] / `postcard` according to [`crate::ExporterMeta::format`]), routes
/// `error`/`warn` to `stderr` and `info`/`debug` to `stdout` on native targets via a
/// bounded non-blocking background writer, swallows `EPIPE` (`BrokenPipe`) errors
/// gracefully, and acts as a safe no-op for stdio on `wasm32`.
pub struct ConsoleExporter {
    config: Arc<ExporterConfig>,
    stdout_colors: Option<u8>,
    stderr_colors: Option<u8>,
    #[cfg(not(target_arch = "wasm32"))]
    writer: BackgroundConsoleWriter,
    #[cfg(target_arch = "wasm32")]
    target: ConsoleTarget,
    #[cfg(target_arch = "wasm32")]
    dropped: AtomicU64,
    label: LabelStyle,
    show_time: Option<String>,
    show_diff: bool,
    last_timestamp: Mutex<Option<u64>>,
}

impl Drop for ConsoleExporter {
    fn drop(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.shutdown_and_join();
        }
    }
}

impl Default for ConsoleExporter {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsoleExporter {
    /// Creates a `ConsoleExporter` with independent auto-detected terminal color depths for
    /// `stdout` and `stderr`, routing `error`/`warn` to `stderr` and `info`/`debug` to `stdout`
    /// on native targets (and acting as a safe no-op on `wasm32`).
    pub fn new() -> Self {
        let (stdout_depth, stderr_depth) = detect_stream_color_depths();
        let stdout_colors = (stdout_depth > 0).then_some(stdout_depth);
        let stderr_colors = (stderr_depth > 0).then_some(stderr_depth);
        let config = if let Some(depth) = stdout_colors {
            ExporterConfig::new().with_colors(Some(depth))
        } else {
            ExporterConfig::new()
        };
        Self::with_config(config).with_stream_colors(stdout_colors, stderr_colors)
    }

    /// Creates a `ConsoleExporter` with an explicit [`ExporterConfig`], routing
    /// `error`/`warn` to `stderr` and `info`/`debug` to `stdout` on native targets
    /// (and acting as a safe no-op on `wasm32`).
    pub fn with_config(mut config: ExporterConfig) -> Self {
        config.sync_compiled_redact();
        let colors = config.meta.colors;
        Self {
            config: Arc::new(config),
            stdout_colors: colors,
            stderr_colors: colors,
            #[cfg(not(target_arch = "wasm32"))]
            writer: BackgroundConsoleWriter::spawn(
                WorkerSink::Stdio {
                    stdout: std::io::BufWriter::new(std::io::stdout()),
                    stderr: std::io::BufWriter::new(std::io::stderr()),
                },
                DEFAULT_CONSOLE_CHANNEL_CAPACITY,
            ),
            #[cfg(target_arch = "wasm32")]
            target: ConsoleTarget::Stdio,
            #[cfg(target_arch = "wasm32")]
            dropped: AtomicU64::new(0),
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
        }
    }

    /// Creates a `ConsoleExporter` backed by a single custom [`Write`] sink (useful for
    /// deterministic tests and custom destinations on both native and `wasm32` targets).
    pub fn with_writer<W: Write + Send + 'static>(config: ExporterConfig, writer: W) -> Self {
        Self::with_writer_capacity(config, writer, DEFAULT_CONSOLE_CHANNEL_CAPACITY)
    }

    /// Creates a `ConsoleExporter` backed by a single custom [`Write`] sink with an explicit
    /// bounded channel capacity on native targets (ignored on `wasm32`).
    pub fn with_writer_capacity<W: Write + Send + 'static>(
        mut config: ExporterConfig,
        writer: W,
        capacity: usize,
    ) -> Self {
        config.sync_compiled_redact();
        let colors = config.meta.colors;
        #[cfg(target_arch = "wasm32")]
        let _ = capacity;
        Self {
            config: Arc::new(config),
            stdout_colors: colors,
            stderr_colors: colors,
            #[cfg(not(target_arch = "wasm32"))]
            writer: BackgroundConsoleWriter::spawn(
                WorkerSink::Single(std::io::BufWriter::new(Box::new(writer))),
                capacity,
            ),
            #[cfg(target_arch = "wasm32")]
            target: ConsoleTarget::SingleWriter(Mutex::new(Box::new(writer))),
            #[cfg(target_arch = "wasm32")]
            dropped: AtomicU64::new(0),
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
        }
    }

    /// Creates a `ConsoleExporter` backed by separate `stdout` and `stderr` [`Write`] sinks,
    /// routing `error`/`warn` records to `stderr` and `info`/`debug` (plus binary `postcard`
    /// records) to `stdout`.
    pub fn with_writers<O, E>(mut config: ExporterConfig, stdout: O, stderr: E) -> Self
    where
        O: Write + Send + 'static,
        E: Write + Send + 'static,
    {
        config.sync_compiled_redact();
        let colors = config.meta.colors;
        Self {
            config: Arc::new(config),
            stdout_colors: colors,
            stderr_colors: colors,
            #[cfg(not(target_arch = "wasm32"))]
            writer: BackgroundConsoleWriter::spawn(
                WorkerSink::Split {
                    stdout: std::io::BufWriter::new(Box::new(stdout)),
                    stderr: std::io::BufWriter::new(Box::new(stderr)),
                },
                DEFAULT_CONSOLE_CHANNEL_CAPACITY,
            ),
            #[cfg(target_arch = "wasm32")]
            target: ConsoleTarget::SplitWriters {
                stdout: Mutex::new(Box::new(stdout)),
                stderr: Mutex::new(Box::new(stderr)),
            },
            #[cfg(target_arch = "wasm32")]
            dropped: AtomicU64::new(0),
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
        }
    }

    /// Overrides the ANSI color depths independently for `stdout` (`info`/`debug`) and
    /// `stderr` (`error`/`warn`).
    pub fn with_stream_colors(
        mut self,
        stdout_colors: Option<u8>,
        stderr_colors: Option<u8>,
    ) -> Self {
        self.stdout_colors = stdout_colors;
        self.stderr_colors = stderr_colors;
        self
    }

    #[inline]
    fn colors_for_kind(&self, kind: LoggerType) -> Option<u8> {
        if matches!(kind, LoggerType::Error | LoggerType::Warn) {
            self.stderr_colors
        } else {
            self.stdout_colors
        }
    }

    /// Configures label padding, margin, and alignment.
    pub fn with_label(mut self, label: LabelStyle) -> Self {
        self.label = label;
        self
    }

    /// Configures the timestamp template prefixed to each pretty-formatted message.
    /// Passing an empty string disables timestamps.
    pub fn with_show_time(mut self, template: impl Into<String>) -> Self {
        let tpl = template.into();
        self.show_time = if tpl.is_empty() { None } else { Some(tpl) };
        self
    }

    /// Enables or disables appending the elapsed delta since the previous rendered message.
    pub fn with_show_diff(mut self, show_diff: bool) -> Self {
        self.show_diff = show_diff;
        self
    }

    /// Seeds the previous timestamp used for `show_diff` calculations.
    pub fn with_initial_timestamp(self, ts_ms: u64) -> Self {
        *lock(&self.last_timestamp) = Some(ts_ms);
        self
    }

    /// Flushes all queued records to the underlying writer(s) and waits until flushing completes.
    pub fn flush(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.flush();
        }
        #[cfg(target_arch = "wasm32")]
        {
            match &self.target {
                ConsoleTarget::Stdio => {}
                ConsoleTarget::SingleWriter(writer) => {
                    let _ = lock(writer).flush();
                }
                ConsoleTarget::SplitWriters { stdout, stderr } => {
                    let _ = lock(stdout).flush();
                    let _ = lock(stderr).flush();
                }
            }
        }
    }

    /// Returns the number of records dropped due to channel backpressure.
    pub fn dropped_count(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.dropped_count()
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.dropped.load(Ordering::Relaxed)
        }
    }

    /// Formats `message` into a single console text record (`Pretty` or `Json`), applying
    /// `self.config.meta.redact` when configured.
    pub fn render(&self, message: &Message) -> String {
        let effective = match &self.config.compiled_redact {
            Some(compiled) => redact_message_compiled(message, compiled),
            None => Cow::Borrowed(message),
        };
        self.render_pre_redacted(&effective)
    }

    fn render_pre_redacted(&self, message: &Message) -> String {
        let mut out = String::with_capacity(128);
        self.render_pre_redacted_into(message, &mut out);
        out
    }

    fn render_pre_redacted_into(&self, message: &Message, output: &mut String) {
        if self.config.meta.format == OutputFormat::Json {
            if self.show_diff {
                *lock(&self.last_timestamp) = Some(message.ts);
            }
            Logger::format_json_redacted_into(&self.config, message, output);
            return;
        }

        let colors = self.colors_for_kind(message.kind);
        let prefix = match message.kind {
            LoggerType::Error => "[E]",
            LoggerType::Warn => "[W]",
            LoggerType::Info => "[I]",
            LoggerType::Debug => "[D]",
        };
        let mut indent = 3 + self.label.margin;

        if let Some(tpl) = &self.show_time {
            write_color_prefix(output, colors, 8, "");
            indent += write_timestamp_template(output, tpl, message.ts);
            write_color_suffix(output, colors);
        }

        let code = Logger::code(&message.name, colors).unwrap_or(0);
        let name_width = message.name.chars().count();
        let pad_len = self.label.width.saturating_sub(name_width);

        match self.label.align {
            LabelAlign::Right => {
                write_spaces(output, pad_len);
                write_color(output, colors, code, &message.name, ";1");
                write_spaces(output, self.label.margin);
                output.push_str(prefix);
                write_spaces(output, self.label.margin);
                indent += self.label.width + self.label.margin;
            }
            LabelAlign::Left => {
                output.push_str(prefix);
                write_spaces(output, self.label.margin);
                write_color(output, colors, code, &message.name, ";1");
                write_spaces(output, pad_len);
                write_spaces(output, self.label.margin);
            }
        }

        Logger::format_redacted_with_colors_into(&self.config, message, colors, indent, output);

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
                write_color_prefix(output, colors, code, "");
                output.push_str(" +");
                write_duration_ms(output, diff);
                write_color_suffix(output, colors);
            }
        }
    }

    fn encode_pre_redacted(&self, message: &Message) -> Result<EncodedRecord, postcard::Error> {
        Logger::encode_redacted(&self.config, message)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn write_owned_line_bytes(
        &self,
        kind: LoggerType,
        bytes: Vec<u8>,
        sn: u64,
        is_report: bool,
        recycler_id: u64,
    ) -> ExportOutcome {
        let stream = if matches!(kind, LoggerType::Error | LoggerType::Warn) {
            ConsoleStream::Stderr
        } else {
            ConsoleStream::Stdout
        };
        self.writer
            .enqueue(stream, bytes, sn, is_report, recycler_id)
    }

    #[cfg(target_arch = "wasm32")]
    fn write_line_bytes(
        &self,
        kind: LoggerType,
        bytes: &[u8],
        sn: u64,
        is_report: bool,
    ) -> ExportOutcome {
        let to_stderr = matches!(kind, LoggerType::Error | LoggerType::Warn);
        let _ = (sn, is_report);
        match &self.target {
            ConsoleTarget::Stdio => {
                let _ = (to_stderr, bytes);
                ExportOutcome::Delivered
            }
            ConsoleTarget::SingleWriter(writer) => {
                let mut guard = lock(writer);
                handle_write_result(guard.write_all(bytes))
            }
            ConsoleTarget::SplitWriters { stdout, stderr } => {
                let target = if to_stderr { stderr } else { stdout };
                let mut guard = lock(target);
                handle_write_result(guard.write_all(bytes))
            }
        }
    }

    fn write_bytes(&self, bytes: Vec<u8>, sn: u64, is_report: bool) -> ExportOutcome {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer
                .enqueue(ConsoleStream::Stdout, bytes, sn, is_report, 0)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (sn, is_report);
            match &self.target {
                ConsoleTarget::Stdio => {
                    let _ = bytes;
                    ExportOutcome::Delivered
                }
                ConsoleTarget::SingleWriter(writer) => {
                    let mut guard = lock(writer);
                    handle_write_result(guard.write_all(&bytes))
                }
                ConsoleTarget::SplitWriters { stdout, .. } => {
                    let mut guard = lock(stdout);
                    handle_write_result(guard.write_all(&bytes))
                }
            }
        }
    }
}

impl Exporter for ConsoleExporter {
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
        ConsoleExporter::flush(self);
    }

    fn export_pre_redacted_with_context(
        &self,
        message: &Message,
        is_report: bool,
    ) -> ExportOutcome {
        if self.config.meta.format == OutputFormat::Postcard {
            return match self.encode_pre_redacted(message) {
                Ok(EncodedRecord::Binary(bytes)) => self.write_bytes(bytes, message.sn, is_report),
                Ok(EncodedRecord::Text(mut text)) => {
                    text.push('\n');
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        self.write_owned_line_bytes(
                            message.kind,
                            text.into_bytes(),
                            message.sn,
                            is_report,
                            0,
                        )
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        self.write_line_bytes(message.kind, text.as_bytes(), message.sn, is_report)
                    }
                }
                Err(err) => ExportOutcome::Failed(LogError::new(err.to_string())),
            };
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (mut buf, recycler_id) = acquire_format_buffer();
            self.render_pre_redacted_into(message, &mut buf);
            buf.push('\n');
            self.write_owned_line_bytes(
                message.kind,
                buf.into_bytes(),
                message.sn,
                is_report,
                recycler_id,
            )
        }
        #[cfg(target_arch = "wasm32")]
        {
            with_scratch_buf(&FORMAT_SCRATCH, |buf| {
                self.render_pre_redacted_into(message, buf);
                buf.push('\n');
                self.write_line_bytes(message.kind, buf.as_bytes(), message.sn, is_report)
            })
        }
    }

    fn attach_settlement(
        &self,
        on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
        on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
    ) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.attach_settlement(on_resolve, on_reject);
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (on_resolve, on_reject);
        }
    }

    fn detach_settlement(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.detach_settlement();
        }
    }
}

use std::borrow::Cow;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::console::{
    BackgroundWriter, LabelStyle, LogWriteSink, SettlementEvent, render_record_into,
    settle_io_flush, utc_parts_from_millis,
};
use crate::exporter::{ExportOutcome, Exporter, ExporterConfig, OutputFormat};
use crate::format::strip_ansi_in_place;
use crate::redact::redact_message_compiled;
use crate::value::{LogError, Message};

/// Default bounded channel capacity for the native [`FileExporter`] background writer.
pub const DEFAULT_FILE_CHANNEL_CAPACITY: usize = 4_096;

const UTC_DAY_MS: u64 = 86_400_000;

/// Rotation policy for [`FileExporter`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RotationPolicy {
    #[default]
    None,
    Daily,
    Size(u64),
    DailyOrSize(u64),
}

impl RotationPolicy {
    /// Parses a CLI rotation policy (`none`, `daily`, `size:<N>[b|kb|mb|gb]`, `daily-or-size:<N>[...]`).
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
                return Ok(Self::Size(parse_size_bytes(rest, raw)?));
            }
            if prefix.eq_ignore_ascii_case("daily-or-size") {
                return Ok(Self::DailyOrSize(parse_size_bytes(rest, raw)?));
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
    let unit = trimmed
        .trim_start_matches(|c: char| c.is_ascii_digit())
        .trim();
    if !unit.is_empty()
        && !["b", "kb", "mb", "gb"]
            .iter()
            .any(|u| unit.eq_ignore_ascii_case(u))
    {
        return Err(format!(
            "invalid log rotation policy \"{full_raw}\": unknown size unit \"{unit}\" (expected b, kb, mb, or gb)"
        ));
    }
    Ok(bytes)
}

/// Configuration for [`FileExporter`].
#[derive(Clone)]
pub struct FileExporterConfig {
    pub path: PathBuf,
    pub rotation: RotationPolicy,
    pub max_files: Option<usize>,
    pub exporter: ExporterConfig,
    pub channel_capacity: usize,
    pub label: LabelStyle,
    pub show_time: Option<String>,
    pub show_diff: bool,
}

impl FileExporterConfig {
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

    pub fn with_rotation(mut self, rotation: RotationPolicy) -> Self {
        self.rotation = rotation;
        self
    }

    pub fn with_max_files(mut self, max_files: usize) -> Self {
        self.max_files = Some(max_files);
        self
    }

    pub fn with_exporter_config(mut self, exporter: ExporterConfig) -> Self {
        self.exporter = exporter;
        self
    }

    pub fn with_format(mut self, format: OutputFormat) -> Self {
        self.exporter = self.exporter.with_format(format);
        self
    }

    pub fn with_channel_capacity(mut self, capacity: usize) -> Self {
        self.channel_capacity = capacity.max(1);
        self
    }

    pub fn with_label(mut self, label: LabelStyle) -> Self {
        self.label = label;
        self
    }

    pub fn with_show_time(mut self, template: impl Into<String>) -> Self {
        let tpl = template.into();
        self.show_time = (!tpl.is_empty()).then_some(tpl);
        self
    }

    pub fn with_show_diff(mut self, show_diff: bool) -> Self {
        self.show_diff = show_diff;
        self
    }
}

// ---------------------------------------------------------------------------
// RotatingFileSink
// ---------------------------------------------------------------------------

pub struct RotatingFileSink {
    path: PathBuf,
    dir: PathBuf,
    file_name: String,
    rotation: RotationPolicy,
    max_files: Option<usize>,
    writer: Option<BufWriter<File>>,
    bytes_written: u64,
    current_day_bucket: Option<u64>,
    archive_seq_day: Option<u64>,
    archive_seq: u64,
}

impl RotatingFileSink {
    pub fn open(
        path: &Path,
        rotation: RotationPolicy,
        max_files: Option<usize>,
    ) -> std::io::Result<Self> {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "log file path must end in a valid filename: {}",
                        path.display()
                    ),
                )
            })?
            .to_string();

        let parent = path.parent().unwrap_or_else(|| Path::new(""));
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
        let dir = if parent.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            parent.to_path_buf()
        };

        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let bytes_written = file.metadata()?.len();
        Ok(Self {
            path: path.to_path_buf(),
            dir,
            file_name,
            rotation,
            max_files,
            writer: Some(BufWriter::new(file)),
            bytes_written,
            current_day_bucket: None,
            archive_seq_day: None,
            archive_seq: 0,
        })
    }

    fn write_record(&mut self, bytes: &[u8], ts_ms: u64) -> std::io::Result<()> {
        let day_bucket = ts_ms / UTC_DAY_MS;
        let record_len = bytes.len() as u64;
        let day_changed = self.current_day_bucket.is_some_and(|c| day_bucket != c);
        let size_exceeded = |limit: u64| {
            limit > 0
                && self.bytes_written > 0
                && self.bytes_written.saturating_add(record_len) > limit
        };
        let should_rotate = match self.rotation {
            RotationPolicy::None => false,
            RotationPolicy::Daily => day_changed,
            RotationPolicy::Size(limit) => size_exceeded(limit),
            RotationPolicy::DailyOrSize(limit) => day_changed || size_exceeded(limit),
        };

        if should_rotate {
            self.rotate(self.current_day_bucket.unwrap_or(day_bucket), day_bucket)?;
        } else if self.current_day_bucket.is_none() {
            self.current_day_bucket = Some(day_bucket);
        }

        if self.writer.is_none() {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            self.bytes_written = file.metadata()?.len();
            self.writer = Some(BufWriter::new(file));
        }
        self.writer.as_mut().unwrap().write_all(bytes)?;
        self.bytes_written = self.bytes_written.saturating_add(record_len);
        Ok(())
    }

    fn rotate(&mut self, archive_day: u64, next_day: u64) -> std::io::Result<()> {
        if let Some(mut w) = self.writer.take() {
            w.flush()?;
        }
        let (y, m, d, _, _, _, _) = utc_parts_from_millis(archive_day.saturating_mul(UTC_DAY_MS));
        let date_str = format!("{y:04}-{m:02}-{d:02}");
        let seq = self.next_archive_seq(archive_day, &date_str);
        let archive_path = self
            .dir
            .join(format!("{}.{}.{:06}", self.file_name, date_str, seq));
        if self.path.exists() {
            std::fs::rename(&self.path, &archive_path)?;
        }
        if let Some(limit) = self.max_files {
            self.prune_archives(limit);
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        self.writer = Some(BufWriter::new(file));
        self.bytes_written = 0;
        self.current_day_bucket = Some(next_day);
        Ok(())
    }

    fn next_archive_seq(&mut self, archive_day: u64, date_str: &str) -> u64 {
        if self.archive_seq_day != Some(archive_day) {
            let prefix = format!("{}.{}.", self.file_name, date_str);
            let mut max_existing = 0u64;
            if let Ok(entries) = std::fs::read_dir(&self.dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str()
                        && let Some(suffix) = name.strip_prefix(&prefix)
                        && !suffix.is_empty()
                        && suffix.bytes().all(|b| b.is_ascii_digit())
                        && let Ok(parsed) = suffix.parse::<u64>()
                    {
                        max_existing = max_existing.max(parsed);
                    }
                }
            }
            self.archive_seq_day = Some(archive_day);
            self.archive_seq = max_existing;
        }
        self.archive_seq = self.archive_seq.saturating_add(1);
        self.archive_seq
    }

    fn prune_archives(&self, limit: usize) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let mut archives: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(ToString::to_string))
            .filter(|name| is_archive_filename(&self.file_name, name))
            .collect();
        if archives.len() > limit {
            archives.sort();
            let excess = archives.len() - limit;
            for name in archives.into_iter().take(excess) {
                let _ = std::fs::remove_file(self.dir.join(name));
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(w) = self.writer.as_mut() {
            w.flush()?;
        }
        Ok(())
    }
}

fn is_archive_filename(base_name: &str, candidate: &str) -> bool {
    let Some(rest) = candidate
        .strip_prefix(base_name)
        .and_then(|s| s.strip_prefix('.'))
    else {
        return false;
    };
    let b = rest.as_bytes();
    b.len() >= 12
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[10] == b'.'
        && b[11..].iter().all(u8::is_ascii_digit)
}

#[derive(Default)]
pub struct FileBatchState {
    dirty: bool,
    pending_sns: Vec<u64>,
}

impl LogWriteSink for RotatingFileSink {
    type Meta = u64;
    type BatchState = FileBatchState;
    const THREAD_NAME: &'static str = "cordis-logger-file";
    const QUEUE_FULL_ERR: &'static str = "file exporter queue full (backpressure): record dropped";
    const DISCONNECTED_ERR: &'static str =
        "file exporter background writer disconnected: record dropped";

    fn apply_write(
        &mut self,
        batch: &mut Self::BatchState,
        ts_ms: u64,
        bytes: &[u8],
        sn: u64,
        is_report: bool,
        events: &mut Vec<SettlementEvent>,
    ) {
        match self.write_record(bytes, ts_ms) {
            Ok(()) => {
                batch.dirty = true;
                if !is_report && sn > 0 {
                    batch.pending_sns.push(sn);
                }
            }
            Err(e) if !is_report && sn > 0 => {
                events.push(SettlementEvent::Reject(sn, LogError::new(e.to_string())));
            }
            Err(_) => {}
        }
    }

    fn flush_batch(
        &mut self,
        batch: &mut Self::BatchState,
        force_flush: bool,
        events: &mut Vec<SettlementEvent>,
    ) {
        if batch.dirty || force_flush {
            let res = self.flush();
            batch.dirty = false;
            settle_io_flush(res, false, &mut batch.pending_sns, events);
        }
    }

    fn final_flush(&mut self) {
        let _ = self.flush();
    }
}

pub type BackgroundFileWriter = BackgroundWriter<RotatingFileSink>;

// ---------------------------------------------------------------------------
// FileExporter
// ---------------------------------------------------------------------------

/// Non-blocking rotating file log exporter backed by a bounded background writer thread.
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
    pub fn new(mut config: FileExporterConfig) -> std::io::Result<Self> {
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

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn flush(&self) {
        self.writer.flush();
    }

    pub fn dropped_count(&self) -> u64 {
        self.writer.dropped_count()
    }

    pub fn render(&self, message: &Message) -> String {
        let effective = self
            .config
            .compiled_redact
            .as_ref()
            .map_or(Cow::Borrowed(message), |c| {
                redact_message_compiled(message, c)
            });
        let mut out = String::with_capacity(128);
        self.render_pre_redacted_into(&effective, &mut out);
        out
    }

    fn render_pre_redacted_into(&self, message: &Message, output: &mut String) {
        render_record_into(
            &self.config,
            message,
            None,
            &self.label,
            self.show_time.as_deref(),
            self.show_diff,
            &self.last_timestamp,
            output,
        );
        if self.config.meta.format != OutputFormat::Json {
            strip_ansi_in_place(output);
        }
    }

    #[doc(hidden)]
    pub fn shutdown_and_join(&self) {
        self.writer.shutdown_and_join();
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
        let effective = self
            .config
            .compiled_redact
            .as_ref()
            .map_or(Cow::Borrowed(message), |c| {
                redact_message_compiled(message, c)
            });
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
            let mut buf = Vec::with_capacity(128);
            buf.extend_from_slice(&[0u8; 4]);
            return match postcard::to_extend(message, buf) {
                Ok(mut frame) => {
                    let Ok(len) = u32::try_from(frame.len() - 4) else {
                        return ExportOutcome::Failed(LogError::new(
                            "postcard log frame exceeds u32::MAX bytes",
                        ));
                    };
                    frame[..4].copy_from_slice(&len.to_be_bytes());
                    self.writer
                        .enqueue(message.ts, frame, message.sn, is_report)
                }
                Err(err) => ExportOutcome::Failed(LogError::new(err.to_string())),
            };
        }
        let mut buf = String::with_capacity(128);
        self.render_pre_redacted_into(message, &mut buf);
        buf.push('\n');
        self.writer
            .enqueue(message.ts, buf.into_bytes(), message.sn, is_report)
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

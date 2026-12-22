use std::borrow::Cow;
use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{self, IsTerminal, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Mutex;

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Serialize, Serializer};

#[cfg(not(target_arch = "wasm32"))]
use crate::lock;
use crate::service::{Exporter, ExporterConfig, Logger, OutputFormat};
use crate::{LogValue, LoggerType, Message};

pub const DEFAULT_REDACT_CENSOR: &str = "[Redacted]";
pub const DEFAULT_REDACT_MAX_DEPTH: usize = 32;

/// Key/path-based secret redaction config (exact keys, dotted paths, `*` wildcards).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactConfig {
    pub paths: Vec<String>,
    pub censor: String,
    pub max_depth: usize,
}

impl RedactConfig {
    pub fn new(paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            paths: paths.into_iter().map(Into::into).collect(),
            censor: DEFAULT_REDACT_CENSOR.to_owned(),
            max_depth: DEFAULT_REDACT_MAX_DEPTH,
        }
    }
}

fn key_matches_any(patterns: &[String], path: &[&str]) -> bool {
    let leaf = path.last().copied().unwrap_or("");
    patterns.iter().any(|p| {
        if !p.contains('.') {
            return p == "*" || p.eq_ignore_ascii_case(leaf);
        }
        let mut i = 0;
        for seg in p.split('.') {
            let Some(&actual) = path.get(i) else {
                return false;
            };
            if seg != "*" && !seg.eq_ignore_ascii_case(actual) {
                return false;
            }
            i += 1;
        }
        i == path.len()
    })
}

fn redact_inner<'a>(
    value: &'a LogValue,
    cfg: &RedactConfig,
    path: &mut Vec<&'a str>,
    depth: usize,
) -> LogValue {
    if depth >= cfg.max_depth {
        return value.clone();
    }
    match value {
        LogValue::Object(map) => LogValue::Object(
            map.iter()
                .map(|(k, v)| {
                    path.push(k.as_str());
                    let val = if key_matches_any(&cfg.paths, path) {
                        LogValue::String(cfg.censor.clone())
                    } else {
                        redact_inner(v, cfg, path, depth + 1)
                    };
                    path.pop();
                    (k.clone(), val)
                })
                .collect(),
        ),
        LogValue::Array(items) => LogValue::Array(
            items
                .iter()
                .map(|item| {
                    path.push("*");
                    let v = redact_inner(item, cfg, path, depth + 1);
                    path.pop();
                    v
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

pub fn redact_value(value: &LogValue, config: &RedactConfig) -> LogValue {
    if config.paths.is_empty() {
        value.clone()
    } else {
        redact_inner(value, config, &mut Vec::new(), 0)
    }
}

pub fn redact_message(message: &Message, config: &RedactConfig) -> Message {
    if config.paths.is_empty() {
        return message.clone();
    }
    let mut out = message.clone();
    if let LogValue::Object(b) = redact_value(&LogValue::Object(message.bindings.clone()), config) {
        out.bindings = b;
    }
    out.args = message
        .args
        .iter()
        .map(|a| redact_value(a, config))
        .collect();
    out
}

/// Neutralizes C0/C1 control characters (`\r`, `\n`, `\x1b`, etc.) to prevent log injection.
pub fn sanitize_log_text(input: &str) -> Cow<'_, str> {
    if !input.chars().any(|c| c.is_control() && c != '\t') {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\x1b' => out.push_str("\\x1b"),
            c if c.is_control() && c != '\t' => {
                let _ =
                    std::fmt::Write::write_fmt(&mut out, format_args!("\\u{{{:04x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

struct JsonLogValue<'a>(&'a LogValue);

impl Serialize for JsonLogValue<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            LogValue::Null => s.serialize_unit(),
            LogValue::Bool(b) => s.serialize_bool(*b),
            LogValue::Int(n) => s.serialize_i64(*n),
            LogValue::Float(n) if n.is_finite() => s.serialize_f64(*n),
            LogValue::Float(n) => s.serialize_str(&n.to_string()),
            LogValue::String(v) => s.serialize_str(v),
            LogValue::Error(e) => s.serialize_str(e.display_text()),
            LogValue::Array(items) => {
                let mut seq = s.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&JsonLogValue(item))?;
                }
                seq.end()
            }
            LogValue::Object(map) => {
                let mut m = s.serialize_map(Some(map.len()))?;
                for (k, v) in map {
                    m.serialize_entry(k, &JsonLogValue(v))?;
                }
                m.end()
            }
        }
    }
}

pub(crate) fn to_json_value_string(value: &LogValue) -> String {
    #[cfg(not(target_arch = "wasm32"))]
    return sonic_rs::to_string(&JsonLogValue(value)).unwrap_or_else(|_| "null".to_owned());
    #[cfg(target_arch = "wasm32")]
    serde_json::to_string(&JsonLogValue(value)).unwrap_or_else(|_| "null".to_owned())
}

fn apply_redaction<'a>(config: &ExporterConfig, message: &'a Message) -> Cow<'a, Message> {
    config.redact.as_ref().map_or(Cow::Borrowed(message), |r| {
        Cow::Owned(redact_message(message, r))
    })
}

/// Renders a [`Message`] as a single pretty-formatted line (`[I] <name> <msg>`).
pub fn render_pretty(config: &ExporterConfig, message: &Message, plain: bool) -> String {
    let eff = apply_redaction(config, message);
    let depth = if plain { 0 } else { config.colors.unwrap_or(0) };
    let name_safe = sanitize_log_text(eff.name.as_ref());
    let name = match Logger::code(eff.name.as_ref(), depth) {
        Some(c) => Logger::color(depth, c, &name_safe, ";1"),
        None => name_safe.into_owned(),
    };
    let mut cfg = config.clone();
    if plain {
        cfg.colors = Some(0);
    }
    let formatted = Logger::format(&cfg, &eff);
    let mut line = format!(
        "[{}] {name} {}",
        eff.kind.badge(),
        sanitize_log_text(&formatted)
    );
    for (k, v) in &eff.bindings {
        let raw_v = v.to_string();
        line.push(' ');
        line.push_str(&sanitize_log_text(k));
        line.push('=');
        line.push_str(&sanitize_log_text(&raw_v));
    }
    line
}

/// Renders a [`Message`] as a single-line NDJSON object (`sonic-rs` native / `serde_json` wasm32).
pub fn render_json(config: &ExporterConfig, message: &Message) -> String {
    #[derive(Serialize)]
    struct JsonRecord<'a> {
        sn: u64,
        ts: u64,
        #[serde(rename = "type")]
        kind: LoggerType,
        level: u8,
        name: &'a str,
        msg: String,
        #[serde(flatten)]
        bindings: BTreeMap<&'a str, JsonLogValue<'a>>,
    }
    let eff = apply_redaction(config, message);
    let rec = JsonRecord {
        sn: eff.sn,
        ts: eff.ts,
        kind: eff.kind,
        level: eff.level,
        name: eff.name.as_ref(),
        msg: Logger::format(config, &eff),
        bindings: eff
            .bindings
            .iter()
            .map(|(k, v)| (k.as_str(), JsonLogValue(v)))
            .collect(),
    };
    #[cfg(not(target_arch = "wasm32"))]
    return sonic_rs::to_string(&rec).unwrap_or_else(|_| "{}".to_owned());
    #[cfg(target_arch = "wasm32")]
    serde_json::to_string(&rec).unwrap_or_else(|_| "{}".to_owned())
}

fn encode_record(
    config: &ExporterConfig,
    message: &Message,
    plain: bool,
) -> Result<Vec<u8>, String> {
    match config.format {
        OutputFormat::Pretty => {
            Ok(format!("{}\n", render_pretty(config, message, plain)).into_bytes())
        }
        OutputFormat::Json => Ok(format!("{}\n", render_json(config, message)).into_bytes()),
        OutputFormat::Postcard => {
            let payload = apply_redaction(config, message)
                .to_postcard()
                .map_err(|e| e.to_string())?;
            let len =
                u32::try_from(payload.len()).map_err(|_| "postcard frame > u32".to_owned())?;
            let mut frame = Vec::with_capacity(4 + payload.len());
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(&payload);
            Ok(frame)
        }
    }
}

/// Detects ANSI color depth (`0..=3`) from TTY status and environment variables.
pub fn detect_color_depth_from<F: Fn(&str) -> Option<String>>(is_tty: bool, get_var: F) -> u8 {
    if get_var("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return 0;
    }
    match get_var("FORCE_COLOR")
        .as_deref()
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("0" | "false") => return 0,
        Some("1") => return 1,
        Some("2") => return 2,
        Some("3" | "true") => return 3,
        _ => {}
    }
    if !is_tty {
        return 0;
    }
    if get_var("COLORTERM")
        .is_some_and(|v| v.eq_ignore_ascii_case("truecolor") || v.eq_ignore_ascii_case("24bit"))
    {
        return 3;
    }
    match get_var("TERM").as_deref() {
        Some("dumb") => 0,
        Some(t) if t.contains("256color") => 2,
        _ => 1,
    }
}

pub fn detect_color_depth() -> u8 {
    #[cfg(not(target_arch = "wasm32"))]
    return detect_color_depth_from(io::stdout().is_terminal(), |k| std::env::var(k).ok());
    #[cfg(target_arch = "wasm32")]
    0
}

/// Console log exporter writing formatted records to stdout/stderr (or a custom writer).
pub struct ConsoleExporter {
    config: ExporterConfig,
    #[cfg(not(target_arch = "wasm32"))]
    custom_writer: Option<Mutex<Box<dyn Write + Send>>>,
}

impl ConsoleExporter {
    pub fn new() -> Self {
        Self::with_config(ExporterConfig::new())
    }

    pub fn with_config(mut config: ExporterConfig) -> Self {
        config.colors.get_or_insert_with(detect_color_depth);
        Self {
            config,
            #[cfg(not(target_arch = "wasm32"))]
            custom_writer: None,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_writer(config: ExporterConfig, writer: Box<dyn Write + Send>) -> Self {
        Self {
            config,
            custom_writer: Some(Mutex::new(writer)),
        }
    }
}

impl Default for ConsoleExporter {
    fn default() -> Self {
        Self::new()
    }
}

impl Exporter for ConsoleExporter {
    fn config(&self) -> ExporterConfig {
        self.config.clone()
    }

    fn export(&self, message: &Message) -> Result<(), String> {
        let bytes = encode_record(&self.config, message, false)?;
        #[cfg(not(target_arch = "wasm32"))]
        {
            let write_all = |w: &mut dyn Write| w.write_all(&bytes).and_then(|()| w.flush());
            let res = if let Some(writer) = &self.custom_writer {
                write_all(lock(writer).as_mut())
            } else if matches!(message.kind, LoggerType::Error | LoggerType::Warn) {
                write_all(&mut io::stderr().lock())
            } else {
                write_all(&mut io::stdout().lock())
            };
            res.map_err(|e| e.to_string())
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = bytes;
            Ok(())
        }
    }

    fn flush(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(writer) = &self.custom_writer {
            let _ = lock(writer).flush();
        } else {
            let _ = io::stdout().flush();
            let _ = io::stderr().flush();
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod file_sink {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufWriter, Write};
    use std::path::PathBuf;
    use std::sync::Mutex;

    use serde::{Deserialize, Serialize};

    use super::encode_record;
    use crate::Message;
    use crate::lock;
    use crate::service::{Exporter, ExporterConfig};

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum RotationPolicy {
        #[default]
        None,
        Daily,
        Size(u64),
        DailyOrSize(u64),
    }

    impl RotationPolicy {
        pub fn parse(raw: &str) -> Result<Self, String> {
            let t = raw.trim();
            if t.eq_ignore_ascii_case("none") {
                return Ok(Self::None);
            }
            if t.eq_ignore_ascii_case("daily") {
                return Ok(Self::Daily);
            }
            if let Some((prefix, rest)) = t.split_once(':') {
                let s = rest.trim();
                let bytes = cordis_env::parse_byte_size(s)
                    .map_err(|_| format!("invalid log rotation policy \"{raw}\""))?;
                let unit = s.trim_start_matches(|c: char| c.is_ascii_digit()).trim();
                let ok = bytes > 0
                    && (unit.is_empty()
                        || ["b", "kb", "mb", "gb"]
                            .iter()
                            .any(|u| unit.eq_ignore_ascii_case(u)));
                if ok && prefix.eq_ignore_ascii_case("size") {
                    return Ok(Self::Size(bytes));
                }
                if ok && prefix.eq_ignore_ascii_case("daily-or-size") {
                    return Ok(Self::DailyOrSize(bytes));
                }
            }
            Err(format!("invalid log rotation policy \"{raw}\""))
        }
    }

    #[derive(Clone)]
    pub struct FileExporterConfig {
        pub path: PathBuf,
        pub rotation: RotationPolicy,
        pub max_files: Option<usize>,
        pub exporter: ExporterConfig,
    }

    impl FileExporterConfig {
        pub fn new(path: impl Into<PathBuf>) -> Self {
            Self {
                path: path.into(),
                rotation: RotationPolicy::None,
                max_files: None,
                exporter: ExporterConfig::new(),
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
    }

    struct SinkState {
        writer: BufWriter<File>,
        written: u64,
        day: u64,
        seq: u64,
    }

    /// Synchronous, mutex-guarded file log exporter with optional size/daily rotation.
    pub struct FileExporter {
        config: FileExporterConfig,
        state: Mutex<SinkState>,
    }

    impl FileExporter {
        pub fn new(config: FileExporterConfig) -> io::Result<Self> {
            if let Some(p) = config.path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(p)?;
            }
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&config.path)?;
            let written = file.metadata().map_or(0, |m| m.len());
            let day = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() / 86_400);
            let state = SinkState {
                writer: BufWriter::new(file),
                written,
                day,
                seq: 0,
            };
            Ok(Self {
                config,
                state: Mutex::new(state),
            })
        }

        fn maybe_rotate(&self, s: &mut SinkState, ts_ms: u64, incoming: usize) -> io::Result<()> {
            let day = ts_ms / 86_400_000;
            let over = |lim: u64| s.written.saturating_add(incoming as u64) > lim;
            let rotate = s.written > 0
                && match self.config.rotation {
                    RotationPolicy::None => false,
                    RotationPolicy::Daily => day > s.day,
                    RotationPolicy::Size(lim) => over(lim),
                    RotationPolicy::DailyOrSize(lim) => day > s.day || over(lim),
                };
            if !rotate {
                return Ok(());
            }
            s.writer.flush()?;
            s.seq += 1;
            let name = self
                .config
                .path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy();
            let _ = fs::rename(
                &self.config.path,
                self.config
                    .path
                    .with_file_name(format!("{name}.{day}.{}", s.seq)),
            );
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.config.path)?;
            *s = SinkState {
                writer: BufWriter::new(file),
                written: 0,
                day,
                seq: s.seq,
            };
            if let (Some(max_files), Some(dir)) = (self.config.max_files, self.config.path.parent())
                && let Ok(entries) = fs::read_dir(dir)
            {
                let prefix = format!("{name}.");
                let mut rotated: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with(&prefix))
                    })
                    .collect();
                rotated.sort();
                for old in rotated.into_iter().rev().skip(max_files) {
                    let _ = fs::remove_file(old);
                }
            }
            Ok(())
        }
    }

    impl Exporter for FileExporter {
        fn config(&self) -> ExporterConfig {
            self.config.exporter.clone()
        }

        fn export(&self, message: &Message) -> Result<(), String> {
            let bytes = encode_record(&self.config.exporter, message, true)?;
            let mut s = lock(&self.state);
            self.maybe_rotate(&mut s, message.ts, bytes.len())
                .map_err(|e| e.to_string())?;
            s.writer.write_all(&bytes).map_err(|e| e.to_string())?;
            s.written = s.written.saturating_add(bytes.len() as u64);
            Ok(())
        }

        fn flush(&self) {
            let _ = lock(&self.state).writer.flush();
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use file_sink::{FileExporter, FileExporterConfig, RotationPolicy};

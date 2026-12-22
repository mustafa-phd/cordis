use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};

use crate::level::{
    LogLevelFilter, LoggerLevel, lookup_hierarchical_level, max_enabled_level,
    resolve_env_log_filter, resolve_env_log_filter_from,
};
use crate::output::{ConsoleExporter, RedactConfig, to_json_value_string};
use crate::{LogError, LogValue, LoggerType, Message, lock, read, write};

pub const DEFAULT_BUFFER_SIZE: usize = 1_000;
pub const DEFAULT_MAX_LENGTH: usize = 10_240;
pub const C16: [u8; 6] = [6, 2, 3, 4, 5, 1];
pub const C256: [u8; 75] = [
    20, 21, 26, 27, 32, 33, 38, 39, 40, 41, 42, 43, 44, 45, 56, 57, 62, 63, 68, 69, 74, 75, 76, 77,
    78, 79, 80, 81, 92, 93, 98, 99, 112, 113, 129, 134, 135, 148, 149, 160, 161, 162, 163, 164,
    165, 166, 167, 168, 169, 170, 171, 172, 173, 178, 179, 184, 185, 196, 197, 198, 199, 200, 201,
    202, 203, 204, 205, 206, 207, 208, 209, 214, 215, 220, 221,
];

/// Output format mode for log exporters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    #[default]
    Pretty,
    Json,
    Postcard,
}

impl OutputFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pretty" => Some(Self::Pretty),
            "json" => Some(Self::Json),
            "postcard" => Some(Self::Postcard),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pretty => "pretty",
            Self::Json => "json",
            Self::Postcard => "postcard",
        }
    }
}

/// Configuration for a log [`Exporter`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExporterConfig {
    pub colors: Option<u8>,
    pub max_length: Option<usize>,
    pub levels: Option<BTreeMap<String, u8>>,
    pub format: OutputFormat,
    pub redact: Option<RedactConfig>,
}

impl ExporterConfig {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_default_level(mut self, level: u8) -> Self {
        self.levels
            .get_or_insert_with(BTreeMap::new)
            .insert("default".to_owned(), level);
        self
    }
    pub fn with_level_filter(mut self, filter: &LogLevelFilter) -> Self {
        let map = self.levels.get_or_insert_with(BTreeMap::new);
        if let Some(default) = filter.default_level() {
            map.insert("default".to_owned(), default);
        }
        map.extend(filter.targets().map(|(t, l)| (t.to_owned(), l)));
        self
    }
    pub fn with_format(mut self, format: OutputFormat) -> Self {
        self.format = format;
        self
    }

    pub fn effective_level(&self, name: &str, fallback: Option<u8>) -> u8 {
        if let Some(levels) = &self.levels {
            if let Some(l) = lookup_hierarchical_level(name, |k| levels.get(k).copied()) {
                return l;
            }
            if let Some(&default) = levels.get("default") {
                return default;
            }
        }
        fallback.unwrap_or(LoggerLevel::Info.as_u8())
    }

    pub(crate) fn max_enabled(&self) -> u8 {
        let Some(levels) = &self.levels else {
            return LoggerLevel::Info.as_u8();
        };
        let init = if levels.contains_key("default") {
            LoggerLevel::Off.as_u8()
        } else {
            LoggerLevel::Info.as_u8()
        };
        levels.values().copied().fold(init, max_enabled_level)
    }
}

/// Sink receiving structured log [`Message`]s from [`LoggerService`].
pub trait Exporter: Send + Sync {
    fn config(&self) -> ExporterConfig {
        ExporterConfig::default()
    }
    fn export(&self, message: &Message) -> Result<(), String>;
    fn flush(&self) {}
}

struct ExporterEntry {
    id: u64,
    exporter: Arc<dyn Exporter>,
    config: ExporterConfig,
    last_success: AtomicU64,
    last_reported: AtomicU64,
}

struct Registry {
    exporters: Vec<Arc<ExporterEntry>>,
    console_exporter_id: Option<u64>,
    env_filter: Option<LogLevelFilter>,
}

struct ServiceState {
    registry: RwLock<Registry>,
    buffer: Mutex<(usize, VecDeque<Message>)>,
    sn_message: AtomicU64,
    sn_exporter: AtomicU64,
    max_level: AtomicU8,
}

/// Central structured logging service (`std:logger`).
#[derive(Clone)]
pub struct LoggerService {
    state: Arc<ServiceState>,
}

impl Default for LoggerService {
    fn default() -> Self {
        Self::new()
    }
}

impl LoggerService {
    pub fn new() -> Self {
        let reg = Registry {
            exporters: Vec::new(),
            console_exporter_id: None,
            env_filter: resolve_env_log_filter(),
        };
        let service = Self {
            state: Arc::new(ServiceState {
                registry: RwLock::new(reg),
                buffer: Mutex::new((DEFAULT_BUFFER_SIZE, VecDeque::new())),
                sn_message: AtomicU64::new(0),
                sn_exporter: AtomicU64::new(0),
                max_level: AtomicU8::new(LoggerLevel::Info.as_u8()),
            }),
        };
        let cid = service.register_exporter(Arc::new(ConsoleExporter::new()));
        write(&service.state.registry).console_exporter_id = Some(cid);
        service
    }

    pub fn console_exporter_id(&self) -> Option<u64> {
        read(&self.state.registry).console_exporter_id
    }

    pub fn has_external_exporter(&self) -> bool {
        !read(&self.state.registry).exporters.is_empty()
    }

    pub fn sequence_number(&self) -> u64 {
        self.state.sn_message.load(Ordering::Acquire)
    }

    pub fn register_exporter(&self, exporter: Arc<dyn Exporter>) -> u64 {
        let id = self.state.sn_exporter.fetch_add(1, Ordering::Relaxed) + 1;
        let entry = Arc::new(ExporterEntry {
            id,
            config: exporter.config(),
            exporter,
            last_success: AtomicU64::new(0),
            last_reported: AtomicU64::new(0),
        });
        let mut reg = write(&self.state.registry);
        reg.exporters.push(entry);
        self.recompute_max(&reg);
        id
    }

    pub fn remove_exporter(&self, id: u64) -> bool {
        let mut reg = write(&self.state.registry);
        let before = reg.exporters.len();
        reg.exporters.retain(|e| e.id != id);
        let removed = reg.exporters.len() != before;
        if removed {
            if reg.console_exporter_id == Some(id) {
                reg.console_exporter_id = None;
            }
            self.recompute_max(&reg);
        }
        removed
    }

    pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(&self, get_var: F) {
        let mut reg = write(&self.state.registry);
        reg.env_filter = resolve_env_log_filter_from(get_var);
        self.recompute_max(&reg);
    }

    pub fn set_buffer_size(&self, capacity: usize) {
        {
            let mut buf = lock(&self.state.buffer);
            buf.0 = capacity;
            while buf.1.len() > capacity {
                buf.1.pop_front();
            }
        }
        self.recompute_max(&read(&self.state.registry));
    }

    pub fn buffer_snapshot(&self) -> Vec<Message> {
        lock(&self.state.buffer).1.iter().cloned().collect()
    }

    pub fn flush(&self) {
        for entry in read(&self.state.registry).exporters.clone() {
            entry.exporter.flush();
        }
    }

    pub fn logger(&self, name: impl Into<String>) -> Logger {
        Logger {
            name: name.into(),
            level: None,
            bindings: BTreeMap::new(),
            service: self.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_with_bindings(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        name: &str,
        fiber: Option<&str>,
        level_override: Option<u8>,
        bindings: &BTreeMap<String, LogValue>,
    ) {
        self.dispatch(
            kind,
            level,
            args,
            name,
            fiber,
            level_override,
            bindings,
            false,
        );
    }

    fn recompute_max(&self, reg: &Registry) {
        let mut max = if reg.exporters.is_empty() && lock(&self.state.buffer).0 > 0 {
            LoggerLevel::Info.as_u8()
        } else {
            LoggerLevel::Off.as_u8()
        };
        for entry in &reg.exporters {
            max = max_enabled_level(max, entry.config.max_enabled());
        }
        if let Some(env) = &reg.env_filter {
            max = max_enabled_level(max, env.max_enabled());
        }
        self.state.max_level.store(max, Ordering::Release);
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        name: &str,
        fiber: Option<&str>,
        level_override: Option<u8>,
        bindings: &BTreeMap<String, LogValue>,
        is_report: bool,
    ) {
        let fast_max = self.state.max_level.load(Ordering::Acquire);
        if fast_max == LoggerLevel::Off.as_u8() || (level_override.is_none() && level > fast_max) {
            return;
        }
        let (exporters, env_filter) = {
            let reg = read(&self.state.registry);
            (reg.exporters.clone(), reg.env_filter.clone())
        };
        let env_level = env_filter.as_ref().and_then(|f| f.effective_level(name));
        let mut msg: Option<Message> = None;
        let mut make_msg = || Message {
            sn: self.state.sn_message.fetch_add(1, Ordering::Relaxed) + 1,
            ts: now_epoch_ms(),
            name: Arc::from(name),
            kind,
            level,
            args: args.clone(),
            fiber: fiber.map(ToOwned::to_owned),
            bindings: bindings.clone(),
        };

        let mut failures = Vec::new();
        for entry in &exporters {
            let target = entry
                .config
                .effective_level(name, env_level.or(level_override));
            if target == LoggerLevel::Off.as_u8() || target < level {
                continue;
            }
            let record = msg.get_or_insert_with(&mut make_msg);
            match entry.exporter.export(record) {
                Ok(()) if !is_report => {
                    entry.last_success.fetch_max(record.sn, Ordering::AcqRel);
                }
                Err(err) if !is_report => {
                    let rep = entry.last_reported.load(Ordering::Acquire);
                    let ok = entry.last_success.load(Ordering::Acquire);
                    if rep == 0 || (rep < ok && ok < record.sn) {
                        entry.last_reported.store(record.sn, Ordering::Release);
                        failures.push(err);
                    }
                }
                _ => {}
            }
        }

        if let mut buf = lock(&self.state.buffer)
            && buf.0 > 0
        {
            if exporters.is_empty() {
                let target = env_level
                    .or(level_override)
                    .unwrap_or(LoggerLevel::Info.as_u8());
                if target != LoggerLevel::Off.as_u8() && target >= level {
                    msg.get_or_insert_with(&mut make_msg);
                }
            }
            if let Some(record) = &msg {
                buf.1.push_back(record.clone());
                while buf.1.len() > buf.0 {
                    buf.1.pop_front();
                }
            }
        }

        for err in failures {
            let args = vec![LogValue::Error(LogError::new(err))];
            self.dispatch(
                LoggerType::Error,
                0,
                args,
                "logger",
                None,
                None,
                &BTreeMap::new(),
                true,
            );
        }
    }
}

fn now_epoch_ms() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    return std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    #[cfg(target_arch = "wasm32")]
    0
}

/// Named logging facade exposing `error`, `warn`, `info`, and `debug` methods.
#[derive(Clone)]
pub struct Logger {
    pub name: String,
    pub level: Option<u8>,
    pub bindings: BTreeMap<String, LogValue>,
    service: LoggerService,
}

impl Logger {
    pub fn child(&self, extra: impl IntoIterator<Item = (String, LogValue)>) -> Self {
        let mut child = self.clone();
        child.bindings.extend(extra);
        child
    }

    pub fn error(&self, args: Vec<LogValue>) {
        self.log(LoggerType::Error, 0, args);
    }
    pub fn warn(&self, args: Vec<LogValue>) {
        self.log(LoggerType::Warn, 1, args);
    }
    pub fn info(&self, args: Vec<LogValue>) {
        self.log(LoggerType::Info, 2, args);
    }
    pub fn debug(&self, args: Vec<LogValue>) {
        self.log(LoggerType::Debug, 3, args);
    }

    pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
        let batches = if args.len() == 1
            && let LogValue::Error(err) = &args[0]
        {
            expand_error(err)
                .into_iter()
                .map(|e| vec![LogValue::Error(e)])
                .collect()
        } else {
            vec![args]
        };
        for batch in batches {
            self.service.dispatch(
                kind,
                level,
                batch,
                &self.name,
                None,
                self.level,
                &self.bindings,
                false,
            );
        }
    }

    /// Computes a deterministic ANSI palette index using exact JavaScript `i32` wrapping math.
    pub fn code(name: &str, color_depth: u8) -> Option<u8> {
        if color_depth == 0 {
            return None;
        }
        let hash = name.encode_utf16().fold(0i32, |h, u| {
            (h << 3)
                .wrapping_sub(h)
                .wrapping_add(i32::from(u))
                .wrapping_add(13)
        });
        let palette: &[u8] = if color_depth >= 2 { &C256 } else { &C16 };
        Some(palette[(hash.unsigned_abs() as usize) % palette.len()])
    }

    /// Wraps `value` in ANSI color escape sequences for `color_depth`.
    pub fn color(color_depth: u8, code: u8, value: &str, decoration: &str) -> String {
        if color_depth == 0 {
            return value.to_owned();
        }
        let deco = if color_depth >= 2 { decoration } else { "" };
        let fg = if code < 8 {
            format!("3{code}")
        } else {
            format!("38;5;{code}")
        };
        format!("\x1b[{fg}{deco}m{value}\x1b[0m")
    }

    /// Formats `message` using printf-style placeholders and per-line truncation.
    pub fn format(config: &ExporterConfig, message: &Message) -> String {
        let mut args = message.args.iter();
        let mut out = String::new();
        let depth = config.colors.unwrap_or(0);

        if let Some(first) = args.next() {
            match first {
                LogValue::String(tpl) => {
                    let mut chars = tpl.chars().peekable();
                    while let Some(ch) = chars.next() {
                        if ch == '%'
                            && let Some(&spec) = chars.peek()
                            && matches!(spec, '%' | 's' | 'd' | 'i' | 'f' | 'o' | 'O' | 'c' | 'C')
                        {
                            chars.next();
                            if spec == '%' {
                                out.push('%');
                            } else {
                                let v = args.next().unwrap_or(&LogValue::Null);
                                let piece = match spec {
                                    's' => v.to_string(),
                                    'd' | 'i' => match v.as_number() {
                                        n if n.is_finite() => (n.trunc() as i64).to_string(),
                                        _ => "NaN".to_owned(),
                                    },
                                    'f' => v.as_number().to_string(),
                                    'o' | 'O' => to_json_value_string(v),
                                    'C' => {
                                        let t = v.to_string();
                                        Logger::code(&message.name, depth)
                                            .map_or(t.clone(), |c| Logger::color(depth, c, &t, ""))
                                    }
                                    _ => String::new(),
                                };
                                out.push_str(&piece);
                            }
                            continue;
                        }
                        out.push(ch);
                    }
                }
                LogValue::Error(err) => out.push_str(err.display_text()),
                other => out.push_str(&to_json_value_string(other)),
            }
        }

        for arg in args {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&match arg {
                LogValue::Array(_) | LogValue::Object(_) | LogValue::Error(_) => {
                    to_json_value_string(arg)
                }
                _ => arg.to_string(),
            });
        }

        let max_len = config.max_length.unwrap_or(DEFAULT_MAX_LENGTH);
        out.split('\n')
            .map(|raw| {
                let mut chars = raw.strip_suffix('\r').unwrap_or(raw).chars();
                let prefix: String = chars.by_ref().take(max_len).collect();
                if chars.next().is_some() {
                    format!("{prefix}...")
                } else {
                    prefix
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Expands nested `cause` chains and `AggregateError` members.
pub fn expand_error(error: &LogError) -> Vec<LogError> {
    fn walk(err: &LogError, depth: usize, out: &mut Vec<LogError>) {
        if depth < 32 {
            if let Some(cause) = &err.cause {
                walk(cause, depth + 1, out);
            } else if err.name == "AggregateError" && !err.errors.is_empty() {
                for m in &err.errors {
                    walk(m, depth + 1, out);
                }
                return;
            }
        }
        out.push(err.clone());
    }
    let mut out = Vec::new();
    walk(error, 0, &mut out);
    out
}
